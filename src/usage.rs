use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// Maximum buffered size for a single SSE line (4 MiB). The final Responses API event
/// repeats the whole answer on one line; the cap stops an upstream that sends endless
/// bytes without `\n` from exhausting RAM.
pub const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes copied from a non-streaming JSON response to look for `usage`.
/// Large embedding batches run to several MiB. The client still receives the full
/// streamed response even if this cap is hit.
const MAX_JSON_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Token usage reported by the provider, in one shape for all API formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    /// Part of `prompt_tokens` that the provider served from its prompt cache.
    pub cached_tokens: u64,
    /// Parts of `prompt_tokens` that Anthropic stored in its cache for 5 minutes or 1 hour,
    /// at a higher price than plain input.
    pub cache_write_5m_tokens: u64,
    pub cache_write_1h_tokens: u64,
    /// Anthropic's fast mode and US-only inference cost more per token.
    pub fast_mode: bool,
    pub us_only: bool,
    /// Searches run by the provider, billed per search.
    pub web_searches: u64,
}

/// One of several billed steps behind a single answer, such as a summary of the older
/// conversation or an attempt by a fallback model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BilledStep {
    pub model: Option<String>,
    pub usage: TokenUsage,
}

/// Optional metadata parsed from an upstream response without storing bodies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub model: Option<String>,
    pub usage: Option<TokenUsage>,
    /// Filled when the provider lists the steps it bills; they add up to `usage`.
    pub steps: Vec<BilledStep>,
    /// `usage` comes from the start of a stream, so its output count is not final.
    pub usage_incomplete: bool,
    /// Tokens generated so far according to a rough count of the streamed text.
    /// Only used to estimate cost when upstream never reports `usage`.
    pub estimated_output_tokens: u64,
    /// The stream sent its final event, so closing the connection afterwards is normal.
    pub stream_completed: bool,
    /// Generated text of a stream, joined per field (such as `choices.0.delta.content`).
    /// Only filled for opt-in body logging: single events may hold half a secret each.
    pub streamed_text: BTreeMap<String, String>,
}

/// Chat, completions and embeddings put `model`/`usage` at the top level; Responses API
/// stream events nest the same fields inside `response`, Anthropic's `message_start` event
/// inside `message`.
///
/// Fields are plain `Value`s so one oddly typed field cannot hide all the others.
#[derive(Deserialize)]
struct RawEnvelope {
    #[serde(default)]
    model: Value,
    #[serde(default)]
    usage: Value,
    /// An object in Responses API events; some gateways put plain text here.
    #[serde(default)]
    response: Value,
    #[serde(default)]
    message: Value,
}

/// Read a token count. Some gateways send `12.0` or `"12"` instead of `12`.
pub fn token_count(value: &Value) -> Option<u64> {
    let number = match value {
        Value::Number(number) => number.as_u64().map(|n| n as f64).or(number.as_f64()),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    (number.is_finite() && number >= 0.0).then_some(number as u64)
}

/// The Responses API renamed `prompt`/`completion` to `input`/`output`; some gateways send both.
fn parse_usage(usage: &Value) -> Option<TokenUsage> {
    let either = |a: &str, b: &str| token_count(&usage[a]).or_else(|| token_count(&usage[b]));
    let prompt = either("prompt_tokens", "input_tokens");
    let completion = either("completion_tokens", "output_tokens");
    let total = token_count(&usage["total_tokens"]);
    // Ignore empty `usage: {}` objects so missing counts stay `None`.
    if prompt.is_none() && completion.is_none() && total.is_none() {
        return None;
    }
    let completion_tokens = completion.unwrap_or(0);
    let mut parsed = TokenUsage {
        prompt_tokens: prompt.unwrap_or(0),
        completion_tokens,
        cached_tokens: token_count(&usage["prompt_tokens_details"]["cached_tokens"])
            .or_else(|| token_count(&usage["input_tokens_details"]["cached_tokens"]))
            .unwrap_or(0),
        fast_mode: usage["speed"] == "fast",
        us_only: usage["inference_geo"] == "us",
        web_searches: token_count(&usage["server_tool_use"]["web_search_requests"]).unwrap_or(0),
        ..TokenUsage::default()
    };
    // Anthropic reports cached input next to `input_tokens`, OpenAI as a part of it.
    if usage["prompt_tokens"].is_null() {
        add_anthropic_cache_tokens(usage, &mut parsed);
    }
    parsed.total_tokens =
        total.unwrap_or_else(|| parsed.prompt_tokens.saturating_add(completion_tokens));
    Some(parsed)
}

fn add_anthropic_cache_tokens(usage: &Value, parsed: &mut TokenUsage) {
    let count = |value: &Value| token_count(value).unwrap_or(0);
    let read = count(&usage["cache_read_input_tokens"]);
    let written = count(&usage["cache_creation_input_tokens"]);
    let written_1h = count(&usage["cache_creation"]["ephemeral_1h_input_tokens"]).min(written);
    parsed.cached_tokens = parsed.cached_tokens.max(read);
    parsed.cache_write_1h_tokens = written_1h;
    parsed.cache_write_5m_tokens = written - written_1h;
    parsed.prompt_tokens = parsed
        .prompt_tokens
        .saturating_add(read)
        .saturating_add(written);
}

/// Anthropic's `usage.iterations` lists every billed step. The counts next to it leave out
/// summaries and fallback attempts.
fn parse_steps(usage: &Value) -> Vec<BilledStep> {
    let Some(iterations) = usage["iterations"].as_array() else {
        return Vec::new();
    };
    iterations
        .iter()
        .filter_map(|step| {
            let mut parsed = parse_usage(step)?;
            // Searches are only counted once, for the whole answer.
            parsed.web_searches = 0;
            parsed.fast_mode |= step["speed"].is_null() && usage["speed"] == "fast";
            parsed.us_only |= usage["inference_geo"] == "us";
            Some(BilledStep {
                model: step["model"].as_str().map(str::to_string),
                usage: parsed,
            })
        })
        .collect()
}

/// Fill `usage` and `steps` of `meta` from one provider usage object.
fn apply_usage(meta: &mut ResponseMeta, usage: &Value) {
    let Some(mut parsed) = parse_usage(usage) else {
        return;
    };
    meta.steps = parse_steps(usage);
    if !meta.steps.is_empty() {
        let sum = |field: fn(&TokenUsage) -> u64| {
            meta.steps
                .iter()
                .fold(0u64, |total, step| total.saturating_add(field(&step.usage)))
        };
        parsed.prompt_tokens = sum(|u| u.prompt_tokens);
        parsed.completion_tokens = sum(|u| u.completion_tokens);
        parsed.total_tokens = sum(|u| u.total_tokens);
        parsed.cached_tokens = sum(|u| u.cached_tokens);
        parsed.cache_write_5m_tokens = sum(|u| u.cache_write_5m_tokens);
        parsed.cache_write_1h_tokens = sum(|u| u.cache_write_1h_tokens);
    }
    meta.usage = Some(parsed);
}

/// Parse `model` and `usage` from a JSON payload in any of the supported API formats.
pub fn parse_response_meta(bytes: &[u8]) -> ResponseMeta {
    let Ok(envelope) = serde_json::from_slice::<RawEnvelope>(bytes) else {
        return ResponseMeta::default();
    };
    let model = [
        &envelope.model,
        &envelope.response["model"],
        &envelope.message["model"],
    ]
    .into_iter()
    .filter_map(Value::as_str)
    .find(|model| !model.trim().is_empty())
    .map(str::to_string);
    let mut meta = ResponseMeta {
        model,
        ..ResponseMeta::default()
    };
    let places = [
        &envelope.usage,
        &envelope.response["usage"],
        &envelope.message["usage"],
    ];
    for usage in places {
        if meta.usage.is_none() {
            apply_usage(&mut meta, usage);
        }
    }
    meta
}

/// Rough token count of a request body: about four bytes per token, a flat charge for
/// inline media, and one token per number (embedding inputs may be token arrays).
pub fn estimate_input_tokens(value: &Value) -> u64 {
    const TOKENS_PER_MEDIA_ITEM: u64 = 1_500;
    match value {
        Value::String(text) if is_inline_media(text) => TOKENS_PER_MEDIA_ITEM,
        Value::String(text) => (text.len() as u64).div_ceil(4),
        Value::Number(_) => 1,
        Value::Array(items) => items.iter().map(estimate_input_tokens).sum(),
        // Anthropic puts images and documents into `{"type": "base64", "data": ...}`.
        Value::Object(map) if map.get("type").is_some_and(|kind| kind == "base64") => {
            let bytes = map.get("data").and_then(Value::as_str).map_or(0, str::len) as u64;
            let is_image = map
                .get("media_type")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.starts_with("image/"));
            // Documents are billed per page; a page takes very roughly 100 KB for 2,000 tokens.
            let document_tokens = if is_image { 0 } else { bytes / 50 };
            document_tokens.max(TOKENS_PER_MEDIA_ITEM)
        }
        Value::Object(map) => map.values().map(estimate_input_tokens).sum(),
        Value::Null | Value::Bool(_) => 0,
    }
}

/// `data:image/png;base64,...`, as opposed to ordinary text that starts with "data:".
fn is_inline_media(text: &str) -> bool {
    text.starts_with("data:")
        && text
            .split_once(";base64,")
            .is_some_and(|(kind, _)| kind.len() < 100 && !kind.contains(char::is_whitespace))
}

/// Call `visit(field_path, text)` for each piece of generated text in a response or event.
fn visit_output_text(value: &Value, visit: &mut dyn FnMut(&str, &str)) {
    // Responses API: only `*.delta` events carry new text, later events repeat it.
    if let Some(kind) = value["type"]
        .as_str()
        .filter(|t| t.starts_with("response."))
    {
        if let Some(text) = value["delta"].as_str() {
            let path = format!(
                "{}.{}.{}",
                kind.trim_end_matches(".delta"),
                value["output_index"],
                value["content_index"]
            );
            visit(&path, text);
        }
        return;
    }
    // Anthropic Messages API stream events.
    if value["type"] == "content_block_delta" {
        for field in ["text", "thinking", "partial_json"] {
            if let Some(text) = value["delta"][field].as_str() {
                visit(&format!("content.{}.{field}", value["index"]), text);
            }
        }
        return;
    }
    walk_output_text(&value["content"], "", "content", visit);
    walk_output_text(&value["choices"], "", "choices", visit);
    walk_output_text(&value["output"], "", "output", visit);
}

fn walk_output_text(value: &Value, key: &str, path: &str, visit: &mut dyn FnMut(&str, &str)) {
    match value {
        Value::String(text) => {
            let is_generated = matches!(
                key,
                "content"
                    | "text"
                    | "thinking"
                    | "arguments"
                    | "reasoning"
                    | "reasoning_content"
                    | "refusal"
            );
            if is_generated {
                visit(path, text);
            }
        }
        Value::Array(items) => {
            for (position, item) in items.iter().enumerate() {
                // Stream events name the choice or tool call they continue with `index`.
                let index = item["index"].as_u64().unwrap_or(position as u64);
                walk_output_text(item, key, &format!("{path}.{index}"), visit);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                walk_output_text(item, key, &format!("{path}.{key}"), visit);
            }
        }
        _ => {}
    }
}

/// Collects streamed text for `LOG_BODIES`, up to a total size.
#[derive(Debug, Default)]
struct TextLog {
    fields: BTreeMap<String, String>,
    bytes: usize,
    full: bool,
}

impl TextLog {
    const MAX_BYTES: usize = 24 * 1024;

    fn push(&mut self, path: &str, text: &str) {
        if self.full {
            return;
        }
        if self.bytes + text.len() > Self::MAX_BYTES {
            self.full = true;
            // The last word of each field may be a secret that was cut in half, which
            // redaction would no longer recognize.
            for field in self.fields.values_mut() {
                let end = field.rfind(char::is_whitespace).unwrap_or(0);
                field.truncate(end);
            }
            return;
        }
        self.bytes += text.len();
        self.fields
            .entry(path.to_string())
            .or_default()
            .push_str(text);
    }
}

/// Incremental SSE parser that extracts `model` and `usage` as chunks flow past.
/// Handles arbitrary TCP chunk splits (a `data:` line split across packets) and
/// caps single-line buffering so memory stays bounded.
#[derive(Debug, Default)]
pub struct SseUsageParser {
    line_buf: Vec<u8>,
    dropping_oversized_line: bool,
    meta: ResponseMeta,
    text_events: u64,
    text_bytes: u64,
    text_log: Option<TextLog>,
    /// Anthropic spreads usage over several events; later counts replace earlier ones.
    messages_usage: serde_json::Map<String, Value>,
}

impl SseUsageParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspect an incoming chunk of SSE bytes without modifying or delaying it.
    pub fn feed(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            if byte == b'\n' {
                if !self.dropping_oversized_line {
                    self.process_line();
                }
                self.line_buf.clear();
                self.dropping_oversized_line = false;
                continue;
            }

            if self.dropping_oversized_line {
                continue;
            }

            if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                self.line_buf.clear();
                self.dropping_oversized_line = true;
                continue;
            }

            self.line_buf.push(byte);
        }
    }

    /// Flush any final line without a trailing newline and return collected metadata.
    pub fn finish(mut self) -> ResponseMeta {
        if !self.dropping_oversized_line && !self.line_buf.is_empty() {
            self.process_line();
        }
        // Providers usually stream one token per event, but some batch several.
        self.meta.streamed_text = self.text_log.map(|log| log.fields).unwrap_or_default();
        self.meta.estimated_output_tokens = self.text_events.max(self.text_bytes.div_ceil(4));
        self.meta
    }

    fn process_line(&mut self) {
        let Ok(raw_line) = std::str::from_utf8(&self.line_buf) else {
            return;
        };
        let line = raw_line.trim_end_matches('\r');
        let Some(data) = line.strip_prefix("data:") else {
            return;
        };
        let payload = data.trim_start();
        if payload == "[DONE]" {
            self.meta.stream_completed = true;
        }
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }

        if let Ok(event) = serde_json::from_str::<Value>(payload) {
            let ends_response = matches!(
                event["type"].as_str(),
                Some(
                    "response.completed"
                        | "response.incomplete"
                        | "response.failed"
                        | "message_stop"
                )
            );
            self.meta.stream_completed |= ends_response;
            let mut bytes = 0;
            let text_log = &mut self.text_log;
            visit_output_text(&event, &mut |path, text| {
                bytes += text.len() as u64;
                if let Some(log) = text_log {
                    log.push(path, text);
                }
            });
            self.text_bytes = self.text_bytes.saturating_add(bytes);
            self.text_events += u64::from(bytes > 0);
            if read_messages_usage(&event, &mut self.messages_usage, &mut self.meta) {
                return;
            }
        }

        // Fast-path: skip the metadata parse for delta chunks that carry neither field
        // once we already know the model.
        if self.meta.model.is_some() && !payload.contains("\"usage\"") {
            return;
        }

        let parsed = parse_response_meta(payload.as_bytes());
        if self.meta.model.is_none() {
            self.meta.model = parsed.model;
        }
        if parsed.usage.is_some() {
            self.meta.usage = parsed.usage;
        }
    }
}

/// Handle the two Anthropic events that carry usage. `message_start` has the input counts,
/// `message_delta` the final output count (and possibly corrected input). `seen` collects the
/// counts of all events so far. Returns whether `event` was one of the two.
fn read_messages_usage(
    event: &Value,
    seen: &mut serde_json::Map<String, Value>,
    meta: &mut ResponseMeta,
) -> bool {
    let is_start = event["type"] == "message_start";
    if !is_start && event["type"] != "message_delta" {
        return false;
    }
    let usage = if is_start {
        meta.model = event["message"]["model"].as_str().map(str::to_string);
        &event["message"]["usage"]
    } else {
        &event["usage"]
    };
    for (key, value) in usage.as_object().into_iter().flatten() {
        if !value.is_null() {
            seen.insert(key.clone(), value.clone());
        }
    }
    apply_usage(meta, &Value::Object(seen.clone()));
    if is_start {
        meta.usage_incomplete = true;
    } else if !usage["output_tokens"].is_null() {
        meta.usage_incomplete = false;
    }
    true
}

/// Bounded tap for non-streaming JSON responses.
#[derive(Debug, Default)]
pub struct JsonUsageCollector {
    buf: Vec<u8>,
    overflowed: bool,
}

impl JsonUsageCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_JSON_CAPTURE_BYTES {
            self.buf.clear();
            self.overflowed = true;
            return;
        }
        self.buf.extend_from_slice(chunk);
    }

    pub fn finish(self) -> ResponseMeta {
        if self.overflowed || self.buf.is_empty() {
            return ResponseMeta::default();
        }
        let mut meta = parse_response_meta(&self.buf);
        if meta.usage.is_none() {
            if let Ok(body) = serde_json::from_slice::<Value>(&self.buf) {
                let mut bytes = 0;
                visit_output_text(&body, &mut |_, text| bytes += text.len() as u64);
                meta.estimated_output_tokens = bytes.div_ceil(4);
            }
        }
        meta
    }
}

/// Unified collector selected based on whether the response is SSE or JSON.
#[derive(Debug)]
pub enum UsageCollector {
    /// Boxed because it is much larger than the other variant.
    Sse(Box<SseUsageParser>),
    Json(JsonUsageCollector),
}

impl UsageCollector {
    /// `keep_text` also collects the text of a stream, for opt-in body logging.
    pub fn for_response(is_sse: bool, keep_text: bool) -> Self {
        if is_sse {
            Self::Sse(Box::new(SseUsageParser {
                text_log: keep_text.then(TextLog::default),
                ..SseUsageParser::default()
            }))
        } else {
            Self::Json(JsonUsageCollector::new())
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        match self {
            Self::Sse(parser) => parser.feed(chunk),
            Self::Json(collector) => collector.feed(chunk),
        }
    }

    pub fn finish(self) -> ResponseMeta {
        match self {
            Self::Sse(parser) => parser.finish(),
            Self::Json(collector) => collector.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_non_streaming_usage_and_computes_total_when_missing() {
        let body = br#"{
            "model": "gpt-4o-mini",
            "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
        }"#;
        let meta = parse_response_meta(body);
        assert_eq!(meta.model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 12,
                completion_tokens: 8,
                total_tokens: 20,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn ignores_null_or_empty_usage() {
        assert_eq!(parse_response_meta(br#"{"usage":null}"#).usage, None);
        assert_eq!(parse_response_meta(br#"{"usage":{}}"#).usage, None);
        assert_eq!(parse_response_meta(b"not-json").usage, None);
    }

    #[test]
    fn parses_sse_usage_split_across_arbitrary_chunks() {
        let mut parser = SseUsageParser::new();
        let part1 = b"data: {\"model\":\"gpt-4o-mini\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\r\n\r\n";
        let part2 = b"data: {\"choices\":[],\"usa";
        let part3 = b"ge\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n";
        let part4 = b"data: [DONE]\n\n";

        parser.feed(part1);
        parser.feed(part2);
        parser.feed(part3);
        parser.feed(part4);

        let meta = parser.finish();
        assert_eq!(meta.model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 10,
                completion_tokens: 5,
                total_tokens: 15,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn flushes_final_sse_line_without_trailing_newline() {
        let mut parser = SseUsageParser::new();
        parser.feed(br#"data: {"usage":{"prompt_tokens":3,"completion_tokens":4}}"#);
        let meta = parser.finish();
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 3,
                completion_tokens: 4,
                total_tokens: 7,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn drops_oversized_sse_line_and_recovers_on_next_line() {
        let mut parser = SseUsageParser::new();
        let huge = vec![b'x'; MAX_SSE_LINE_BYTES + 100];
        parser.feed(&huge);
        parser.feed(b"\n");
        parser.feed(
            br#"data: {"model":"mock-model","usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}
"#,
        );
        let meta = parser.finish();
        assert_eq!(meta.model.as_deref(), Some("mock-model"));
        assert_eq!(meta.usage.map(|u| u.total_tokens), Some(5));
    }

    #[test]
    fn handles_no_space_data_prefix_comments_and_split_utf8() {
        let mut parser = SseUsageParser::new();
        parser.feed(b": keep-alive comment\r\n");
        let full =
            "data:{\"model\":\"gpt-4o-mini\",\"choices\":[{\"delta\":{\"content\":\"🦀\"}}]}\n";
        let bytes = full.as_bytes();
        // Split right inside the 4-byte crab emoji.
        let split_at = bytes.iter().position(|&b| b == 0xF0).expect("emoji byte") + 2;
        parser.feed(&bytes[..split_at]);
        parser.feed(&bytes[split_at..]);
        parser.feed(b"data:{\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}\n");
        let meta = parser.finish();
        assert_eq!(meta.model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 4,
                completion_tokens: 2,
                total_tokens: 6,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn json_collector_stops_buffering_past_cap() {
        let mut collector = JsonUsageCollector::new();
        let oversized = vec![b'a'; MAX_JSON_CAPTURE_BYTES + 1];
        collector.feed(&oversized);
        assert_eq!(collector.finish(), ResponseMeta::default());
    }

    #[test]
    fn parses_responses_api_usage_and_cached_tokens() {
        let mut parser = SseUsageParser::new();
        parser.feed(b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"model\":\"m\",\"usage\":null}}\n\n");
        parser.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n");
        parser.feed(b"data: {\"type\":\"response.completed\",\"response\":{\"model\":\"m\",\"usage\":{\"input_tokens\":9,\"input_tokens_details\":{\"cached_tokens\":4},\"output_tokens\":3,\"total_tokens\":12}}}\n\n");
        let meta = parser.finish();
        assert_eq!(meta.model.as_deref(), Some("m"));
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 9,
                completion_tokens: 3,
                total_tokens: 12,
                cached_tokens: 4,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn estimates_tokens_when_usage_is_missing() {
        let mut parser = SseUsageParser::new();
        for _ in 0..3 {
            parser.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        }
        assert_eq!(parser.finish().estimated_output_tokens, 3);

        let body = serde_json::json!({
            "input": ["12345678", [1, 2, 3]],
            "image_url": format!("data:image/png;base64,{}", "A".repeat(100_000)),
        });
        assert_eq!(estimate_input_tokens(&body), 2 + 3 + 1_500);
    }

    #[test]
    fn tolerates_unusual_usage_shapes() {
        for body in [
            r#"{"usage":{"prompt_tokens":10.0,"completion_tokens":"5"}}"#,
            r#"{"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":[]}}"#,
            r#"{"response":"text","usage":{"prompt_tokens":10,"completion_tokens":5}}"#,
            r#"{"model":7,"usage":{"input_tokens":10,"prompt_tokens":10,"output_tokens":5}}"#,
        ] {
            let usage = parse_response_meta(body.as_bytes()).usage.expect(body);
            assert_eq!((usage.prompt_tokens, usage.completion_tokens), (10, 5));
        }
    }

    #[test]
    fn joins_streamed_text_per_field_and_never_keeps_a_cut_word() {
        let mut collector = UsageCollector::for_response(true, true);
        for (index, text) in [(0, "ab"), (1, "xy"), (0, "cd")] {
            let event = serde_json::json!({"choices":[{"index":index,"delta":{"content":text}}]});
            collector.feed(format!("data: {event}\n\n").as_bytes());
        }
        collector.feed(b"data: [DONE]\n\n");
        let meta = collector.finish();
        assert!(meta.stream_completed);
        assert_eq!(meta.streamed_text["choices.0.delta.content"], "abcd");
        assert_eq!(meta.streamed_text["choices.1.delta.content"], "xy");

        let mut log = TextLog::default();
        log.push("a", "word sec");
        log.push("a", &"r".repeat(TextLog::MAX_BYTES));
        log.push("a", " more");
        assert_eq!(log.fields["a"], "word");
    }

    #[test]
    fn reads_anthropic_stream_usage_across_events() {
        let mut parser = SseUsageParser::new();
        parser.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-x\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":1000,\"cache_creation_input_tokens\":300,\"cache_creation\":{\"ephemeral_5m_input_tokens\":100,\"ephemeral_1h_input_tokens\":200},\"output_tokens\":1}}}\n\n");
        parser.feed(b"event: ping\ndata: {\"type\":\"ping\"}\n\n");
        parser.feed(b"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n");
        assert!(parser.meta.usage_incomplete);
        parser.feed(b"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":50,\"cache_read_input_tokens\":null}}\n\n");
        parser.feed(b"data: {\"type\":\"message_stop\"}\n\n");
        let meta = parser.finish();
        assert_eq!(meta.model.as_deref(), Some("claude-x"));
        assert!(meta.stream_completed && !meta.usage_incomplete);
        assert_eq!(
            meta.usage,
            Some(TokenUsage {
                prompt_tokens: 1310,
                completion_tokens: 50,
                total_tokens: 1360,
                cached_tokens: 1000,
                cache_write_5m_tokens: 100,
                cache_write_1h_tokens: 200,
                ..TokenUsage::default()
            })
        );
    }

    #[test]
    fn adds_up_all_billed_anthropic_steps() {
        let meta = parse_response_meta(
            br#"{"type":"message","model":"b","usage":{"input_tokens":5,"output_tokens":2,"speed":"fast",
                "server_tool_use":{"web_search_requests":3},
                "iterations":[{"type":"compaction","input_tokens":100,"output_tokens":10},
                              {"type":"fallback_message","model":"b","input_tokens":5,"output_tokens":2}]}}"#,
        );
        let usage = meta.usage.expect("usage");
        assert_eq!((usage.prompt_tokens, usage.completion_tokens), (105, 12));
        assert_eq!(usage.web_searches, 3);
        assert_eq!(meta.steps.len(), 2);
        assert_eq!(meta.steps[1].model.as_deref(), Some("b"));
        assert!(meta.steps[0].usage.fast_mode);
    }

    #[test]
    fn openai_usage_is_not_mistaken_for_anthropic_usage() {
        // Some gateways add Anthropic's field to OpenAI usage that already includes it.
        let meta = parse_response_meta(
            br#"{"usage":{"prompt_tokens":100,"completion_tokens":1,"cache_read_input_tokens":80}}"#,
        );
        assert_eq!(meta.usage.expect("usage").prompt_tokens, 100);
    }

    #[test]
    fn base64_documents_are_not_counted_as_text() {
        let source = |kind: &str| serde_json::json!({"type":"base64","media_type":kind,"data":"A".repeat(1_000_000)});
        assert_eq!(estimate_input_tokens(&source("image/png")), 1_500);
        assert_eq!(estimate_input_tokens(&source("application/pdf")), 20_000);
    }
}
