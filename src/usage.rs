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

/// Token usage reported by OpenAI-compatible APIs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    /// Part of `prompt_tokens` that the provider served from its prompt cache.
    pub cached_tokens: u64,
}

/// Optional metadata parsed from an upstream response without storing bodies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub model: Option<String>,
    pub usage: Option<TokenUsage>,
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
/// stream events nest the same fields inside `response`.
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
    let prompt_tokens = prompt.unwrap_or(0);
    let completion_tokens = completion.unwrap_or(0);
    let cached = token_count(&usage["prompt_tokens_details"]["cached_tokens"])
        .or_else(|| token_count(&usage["input_tokens_details"]["cached_tokens"]));
    Some(TokenUsage {
        prompt_tokens,
        completion_tokens,
        total_tokens: total.unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens)),
        cached_tokens: cached.unwrap_or(0),
    })
}

/// Parse `model` and `usage` from an OpenAI-compatible JSON payload.
pub fn parse_response_meta(bytes: &[u8]) -> ResponseMeta {
    let Ok(envelope) = serde_json::from_slice::<RawEnvelope>(bytes) else {
        return ResponseMeta::default();
    };
    let model = [&envelope.model, &envelope.response["model"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|model| !model.trim().is_empty())
        .map(str::to_string);
    ResponseMeta {
        model,
        usage: parse_usage(&envelope.usage).or_else(|| parse_usage(&envelope.response["usage"])),
        ..ResponseMeta::default()
    }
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
    walk_output_text(&value["choices"], "", "choices", visit);
    walk_output_text(&value["output"], "", "output", visit);
}

fn walk_output_text(value: &Value, key: &str, path: &str, visit: &mut dyn FnMut(&str, &str)) {
    match value {
        Value::String(text) => {
            let is_generated = matches!(
                key,
                "content" | "text" | "arguments" | "reasoning" | "reasoning_content" | "refusal"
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
                Some("response.completed" | "response.incomplete" | "response.failed")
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
    Sse(SseUsageParser),
    Json(JsonUsageCollector),
}

impl UsageCollector {
    /// `keep_text` also collects the text of a stream, for opt-in body logging.
    pub fn for_response(is_sse: bool, keep_text: bool) -> Self {
        if is_sse {
            Self::Sse(SseUsageParser {
                text_log: keep_text.then(TextLog::default),
                ..SseUsageParser::default()
            })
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
}
