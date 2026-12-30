use axum::body::Bytes;
use serde_json::Value;

use crate::usage::MAX_SSE_LINE_BYTES;

/// Removes the extra usage-only event that upstream sends because the proxy (not the
/// client) asked for `stream_options.include_usage`. That event has an empty `choices`
/// list, and clients that read `choices[0]` without checking would crash on it.
///
/// Only an unfinished line is held back between chunks, so complete events are never delayed.
#[derive(Debug, Default)]
pub struct UsageEventFilter {
    line: Vec<u8>,
    /// The blank line that ended a removed event must be removed too.
    skip_blank: bool,
    /// The current line is too long to buffer; pass it through until its newline.
    passthrough: bool,
}

impl UsageEventFilter {
    pub fn feed(&mut self, chunk: &[u8]) -> Bytes {
        let mut out = Vec::with_capacity(chunk.len() + self.line.len());
        for part in chunk.split_inclusive(|&b| b == b'\n') {
            let ends_line = part.ends_with(b"\n");
            if self.passthrough {
                out.extend_from_slice(part);
                self.passthrough = !ends_line;
                continue;
            }
            self.line.extend_from_slice(part);
            if ends_line {
                self.finish_line(&mut out);
            } else if self.line.len() > MAX_SSE_LINE_BYTES {
                out.append(&mut self.line);
                self.passthrough = true;
            }
        }
        Bytes::from(out)
    }

    /// Return whatever is left once the upstream closed without a final newline.
    pub fn finish(mut self) -> Bytes {
        let mut out = Vec::new();
        self.finish_line(&mut out);
        Bytes::from(out)
    }

    fn finish_line(&mut self, out: &mut Vec<u8>) {
        let is_blank = self.line.iter().all(u8::is_ascii_whitespace);
        if is_usage_only_event(&self.line) {
            self.skip_blank = true;
            self.line.clear();
        } else if self.skip_blank && is_blank {
            self.skip_blank = false;
            self.line.clear();
        } else {
            self.skip_blank = false;
            out.append(&mut self.line);
        }
    }
}

fn is_usage_only_event(line: &[u8]) -> bool {
    let Some(payload) = line.strip_prefix(b"data:") else {
        return false;
    };
    // Cheap check first: most events do not need to be parsed.
    if !payload.windows(7).any(|w| w == b"\"usage\"") {
        return false;
    }
    serde_json::from_slice::<Value>(payload).is_ok_and(|event| {
        event["usage"].is_object() && event["choices"].as_array().is_some_and(Vec::is_empty)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &str =
        "data: {\"choices\":[{\"delta\":{\"content\":\"\u{1F980}\"}}],\"usage\":null}\n\n\
        data: {\"choices\":[],\"usage\":{\"total_tokens\":3}}\n\ndata: [DONE]\n\n";
    const EXPECTED: &str =
        "data: {\"choices\":[{\"delta\":{\"content\":\"\u{1F980}\"}}],\"usage\":null}\n\n\
        data: [DONE]\n\n";

    #[test]
    fn removes_only_the_usage_event_for_every_chunk_size_and_line_ending() {
        for (input, expected) in [
            (STREAM.to_string(), EXPECTED.to_string()),
            (STREAM.replace('\n', "\r\n"), EXPECTED.replace('\n', "\r\n")),
        ] {
            for size in 1..=input.len() {
                let mut filter = UsageEventFilter::default();
                let mut out = Vec::new();
                for chunk in input.as_bytes().chunks(size) {
                    out.extend_from_slice(&filter.feed(chunk));
                }
                out.extend_from_slice(&filter.finish());
                assert_eq!(String::from_utf8_lossy(&out), expected, "chunk size {size}");
            }
        }
    }

    #[test]
    fn passes_oversized_and_unterminated_lines_through() {
        let mut input = vec![b'x'; MAX_SSE_LINE_BYTES * 2];
        input.extend_from_slice(b"\ndata: tail");
        let mut filter = UsageEventFilter::default();
        let mut out = Vec::new();
        for chunk in input.chunks(64 * 1024) {
            out.extend_from_slice(&filter.feed(chunk));
        }
        out.extend_from_slice(&filter.finish());
        assert_eq!(out, input);
    }
}
