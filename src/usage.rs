use serde::Deserialize;

/// Maximum buffered size for a single SSE line (256 KiB).
/// Prevents a hostile upstream sending endless bytes without `\n` from exhausting RAM.
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;

/// Maximum bytes copied from a non-streaming JSON response to look for `usage`.
/// The client still receives the full streamed response even if this cap is hit.
const MAX_JSON_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Token usage reported by OpenAI-compatible chat completion APIs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// Optional metadata parsed from an upstream response without storing bodies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub model: Option<String>,
    pub usage: Option<TokenUsage>,
}

#[derive(Deserialize)]
struct RawEnvelope {
    model: Option<String>,
    usage: Option<RawUsage>,
}

#[derive(Deserialize)]
struct RawUsage {
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
    #[serde(default)]
    total_tokens: Option<u64>,
}

/// Parse `model` and `usage` from an OpenAI-compatible JSON payload.
pub fn parse_response_meta(bytes: &[u8]) -> ResponseMeta {
    let Ok(envelope) = serde_json::from_slice::<RawEnvelope>(bytes) else {
        return ResponseMeta::default();
    };

    let usage = envelope.usage.and_then(|u| {
        // Ignore empty `usage: {}` objects so missing counts stay `None`.
        if u.prompt_tokens.is_none() && u.completion_tokens.is_none() && u.total_tokens.is_none() {
            return None;
        }
        let prompt_tokens = u.prompt_tokens.unwrap_or(0);
        let completion_tokens = u.completion_tokens.unwrap_or(0);
        let total_tokens = u
            .total_tokens
            .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));
        Some(TokenUsage {
            prompt_tokens,
            completion_tokens,
            total_tokens,
        })
    });

    ResponseMeta {
        model: envelope.model.filter(|m| !m.trim().is_empty()),
        usage,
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
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }

        // Fast-path: skip JSON parsing for delta chunks that carry neither field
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
        parse_response_meta(&self.buf)
    }
}

/// Unified collector selected based on whether the response is SSE or JSON.
#[derive(Debug)]
pub enum UsageCollector {
    Sse(SseUsageParser),
    Json(JsonUsageCollector),
}

impl UsageCollector {
    pub fn for_response(is_sse: bool) -> Self {
        if is_sse {
            Self::Sse(SseUsageParser::new())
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
}
