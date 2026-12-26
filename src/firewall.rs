use std::borrow::Cow;
use std::collections::BTreeSet;

use regex::Regex;
use serde_json::{Map, Value};

use crate::config::FirewallMode;

/// Outcome of scanning (and optionally redacting) an outgoing request body.
/// Intentionally stores ONLY rule names and counts — never matched secret text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallScanResult {
    pub total_matches: usize,
    pub rules_triggered: Vec<&'static str>,
}

impl FirewallScanResult {
    pub fn has_findings(&self) -> bool {
        self.total_matches > 0
    }
}

/// Action returned by `SecretFirewall::inspect_body`.
#[derive(Debug)]
pub enum FirewallDecision {
    /// Body passed unchanged (no findings, or firewall mode is `Off`).
    Pass(Vec<u8>),
    /// Body was rewritten with `[REDACTED:<KIND>]` placeholders.
    Redacted {
        body: Vec<u8>,
        report: FirewallScanResult,
    },
    /// Request must be rejected because mode is `Block` (or safe redaction is impossible).
    Blocked { report: FirewallScanResult },
}

struct Rule {
    name: &'static str,
    placeholder: &'static str,
    regex: Regex,
    /// Require neighboring bytes (if present) NOT to be ASCII alphanumeric.
    /// Unlike `\b`, this still catches underscore-prefixed env keys like `MY_KEY_AKIA...`
    /// while avoiding partial matches inside random words and handling adjacent matches.
    alnum_boundary: bool,
    /// Optional extra validator (used for Luhn-checking credit card candidates).
    validator: Option<fn(&str) -> bool>,
}

struct RuleSpec {
    name: &'static str,
    placeholder: &'static str,
    pattern: &'static str,
    alnum_boundary: bool,
    validator: Option<fn(&str) -> bool>,
}

/// Mutable accumulator shared while walking a JSON tree during firewall scanning.
#[derive(Default)]
struct ScanState {
    triggered: BTreeSet<&'static str>,
    total_matches: usize,
    key_collision: bool,
}

/// Compiled secret & PII scanner built once at startup (zero per-request regex compilation).
/// Uses Rust's linear-time `regex` crate, which is immune to ReDoS backtracking.
pub struct SecretFirewall {
    rules: Vec<Rule>,
    /// Strict data-URI regex allowed ONLY inside `image_url.url` fields.
    safe_data_image_re: Regex,
}

impl SecretFirewall {
    /// Compile all built-in secret and PII rules.
    pub fn new() -> Result<Self, String> {
        let specs = [
            // Order specific prefixes before generic `sk-` so Anthropic keys get labeled accurately.
            RuleSpec {
                name: "anthropic_api_key",
                placeholder: "[REDACTED:ANTHROPIC_API_KEY]",
                pattern: r"sk-ant-[A-Za-z0-9_-]{20,}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "openai_api_key",
                placeholder: "[REDACTED:OPENAI_API_KEY]",
                pattern: r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "aws_access_key",
                placeholder: "[REDACTED:AWS_ACCESS_KEY]",
                pattern: r"(?:AKIA|ASIA)[0-9A-Z]{16}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "github_token",
                placeholder: "[REDACTED:GITHUB_TOKEN]",
                pattern: r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "google_api_key",
                placeholder: "[REDACTED:GOOGLE_API_KEY]",
                pattern: r"AIza[0-9A-Za-z_-]{35}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "slack_token",
                placeholder: "[REDACTED:SLACK_TOKEN]",
                pattern: r"xox[baprs]-[0-9A-Za-z-]{10,}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "private_key",
                placeholder: "[REDACTED:PRIVATE_KEY]",
                pattern: r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)",
                alnum_boundary: false,
                validator: None,
            },
            RuleSpec {
                name: "jwt_token",
                placeholder: "[REDACTED:JWT_TOKEN]",
                pattern: r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "bearer_token",
                placeholder: "[REDACTED:BEARER_TOKEN]",
                pattern: r"(?i)Bearer\s+[A-Za-z0-9._~+/-]{20,}=*",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "email_address",
                placeholder: "[REDACTED:EMAIL]",
                pattern: r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                alnum_boundary: true,
                validator: None,
            },
            // Lightweight US SSN heuristic (NNN-NN-NNNN).
            RuleSpec {
                name: "ssn",
                placeholder: "[REDACTED:SSN]",
                pattern: r"\d{3}-\d{2}-\d{4}",
                alnum_boundary: true,
                validator: None,
            },
            RuleSpec {
                name: "credit_card",
                placeholder: "[REDACTED:CREDIT_CARD]",
                pattern: r"(?:\d[ -]?){12,18}\d",
                alnum_boundary: true,
                validator: Some(passes_luhn),
            },
        ];

        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            let regex = Regex::new(spec.pattern)
                .map_err(|err| format!("Failed to compile firewall rule '{}': {err}", spec.name))?;
            rules.push(Rule {
                name: spec.name,
                placeholder: spec.placeholder,
                regex,
                alnum_boundary: spec.alnum_boundary,
                validator: spec.validator,
            });
        }

        let safe_data_image_re =
            Regex::new(r"^data:image/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+$")
                .map_err(|err| format!("Failed to compile data-image allowlist regex: {err}"))?;

        Ok(Self {
            rules,
            safe_data_image_re,
        })
    }

    /// Sanitize a single short metadata string (e.g. a logged `model` name)
    /// so secrets placed inside `"model"` never leak into logs or SQLite.
    pub fn redact_text(&self, input: &str) -> String {
        let mut triggered = BTreeSet::new();
        let mut total = 0usize;
        self.scan_string(input, FirewallMode::Redact, &mut triggered, &mut total)
            .into_owned()
    }

    /// Inspect an outgoing HTTP request body according to `mode`.
    ///
    /// Security guarantees:
    /// - Valid JSON walks **both keys and values**, including `"model"` at every depth.
    /// - Only strict base64 payloads inside `image_url.url` skip regex scanning.
    /// - If parsed JSON reports zero findings, raw bytes are also checked to catch
    ///   duplicate-key parser differentials (`{"content":"<secret>","content":"safe"}`).
    /// - Malformed or invalid-UTF-8 bodies are scanned via lossy UTF-8; secrets found
    ///   alongside invalid UTF-8 are blocked so raw bytes are never leaked or corrupted.
    pub fn inspect_body(&self, body: &[u8], mode: FirewallMode) -> FirewallDecision {
        if mode == FirewallMode::Off || body.is_empty() {
            return FirewallDecision::Pass(body.to_vec());
        }

        let mut state = ScanState::default();

        if let Ok(mut json_val) = serde_json::from_slice::<Value>(body) {
            self.scan_json_value(&mut json_val, mode, None, false, &mut state);

            if state.total_matches == 0 {
                // Guard against duplicate JSON keys shadowing an earlier secret.
                let raw_lossy = String::from_utf8_lossy(body);
                let mut raw_triggered = BTreeSet::new();
                let mut raw_matches = 0usize;
                self.scan_string(
                    raw_lossy.as_ref(),
                    FirewallMode::Block,
                    &mut raw_triggered,
                    &mut raw_matches,
                );
                if raw_matches > 0 {
                    let report = FirewallScanResult {
                        total_matches: raw_matches,
                        rules_triggered: raw_triggered.into_iter().collect(),
                    };
                    return FirewallDecision::Blocked { report };
                }
                return FirewallDecision::Pass(body.to_vec());
            }

            let report = FirewallScanResult {
                total_matches: state.total_matches,
                rules_triggered: state.triggered.into_iter().collect(),
            };
            if state.key_collision {
                return FirewallDecision::Blocked { report };
            }
            return match mode {
                FirewallMode::Block => FirewallDecision::Blocked { report },
                FirewallMode::Redact => match serde_json::to_vec(&json_val) {
                    Ok(rewritten) => FirewallDecision::Redacted {
                        body: rewritten,
                        report,
                    },
                    // Fail closed rather than leaking unredacted secrets on serialize error.
                    Err(_) => FirewallDecision::Blocked { report },
                },
                FirewallMode::Off => FirewallDecision::Pass(body.to_vec()),
            };
        }

        let triggered = &mut state.triggered;
        let total_matches = &mut state.total_matches;

        // Malformed / non-UTF-8 fallback: scan lossy UTF-8 so secrets cannot bypass via broken bytes.
        match std::str::from_utf8(body) {
            Ok(raw_text) => {
                let rewritten = self.scan_string(raw_text, mode, triggered, total_matches);
                if *total_matches == 0 {
                    return FirewallDecision::Pass(body.to_vec());
                }
                let report = FirewallScanResult {
                    total_matches: state.total_matches,
                    rules_triggered: state.triggered.into_iter().collect(),
                };
                match mode {
                    FirewallMode::Block => FirewallDecision::Blocked { report },
                    FirewallMode::Redact => FirewallDecision::Redacted {
                        body: rewritten.into_owned().into_bytes(),
                        report,
                    },
                    FirewallMode::Off => FirewallDecision::Pass(body.to_vec()),
                }
            }
            Err(_) => {
                let lossy = String::from_utf8_lossy(body);
                self.scan_string(
                    lossy.as_ref(),
                    FirewallMode::Block,
                    triggered,
                    total_matches,
                );
                if *total_matches == 0 {
                    return FirewallDecision::Pass(body.to_vec());
                }
                let report = FirewallScanResult {
                    total_matches: state.total_matches,
                    rules_triggered: state.triggered.into_iter().collect(),
                };
                // Block rather than mutating invalid binary/UTF-8 payloads.
                FirewallDecision::Blocked { report }
            }
        }
    }

    fn scan_json_value(
        &self,
        value: &mut Value,
        mode: FirewallMode,
        parent_key: Option<&str>,
        is_image_url_field: bool,
        state: &mut ScanState,
    ) {
        match value {
            Value::String(s) => {
                // Only skip strict pure-base64 image payloads inside `image_url.url`.
                if is_image_url_field && self.safe_data_image_re.is_match(s) {
                    return;
                }
                let updated =
                    self.scan_string(s, mode, &mut state.triggered, &mut state.total_matches);
                if mode == FirewallMode::Redact {
                    if let Cow::Owned(redacted) = updated {
                        *s = redacted;
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.scan_json_value(item, mode, None, false, state);
                }
            }
            Value::Object(map) => {
                if mode == FirewallMode::Block {
                    for (key, val) in map.iter_mut() {
                        self.scan_string(key, mode, &mut state.triggered, &mut state.total_matches);
                        let is_img_url = parent_key == Some("image_url") && key == "url";
                        self.scan_json_value(val, mode, Some(key.as_str()), is_img_url, state);
                    }
                    return;
                }

                // Redact mode: rebuild map cleanly so both keys and values are sanitized.
                let original = std::mem::take(map);
                let mut rebuilt = Map::with_capacity(original.len());
                for (key, mut val) in original {
                    let is_img_url = parent_key == Some("image_url") && key == "url";
                    let clean_key = self.scan_string(
                        &key,
                        mode,
                        &mut state.triggered,
                        &mut state.total_matches,
                    );
                    let final_key = match clean_key {
                        Cow::Borrowed(_) => key,
                        Cow::Owned(k) => k,
                    };
                    self.scan_json_value(
                        &mut val,
                        mode,
                        Some(final_key.as_str()),
                        is_img_url,
                        state,
                    );
                    if rebuilt.contains_key(&final_key) {
                        state.key_collision = true;
                    }
                    rebuilt.insert(final_key, val);
                }
                *map = rebuilt;
            }
            _ => {}
        }
    }

    fn scan_string<'a>(
        &self,
        input: &'a str,
        mode: FirewallMode,
        triggered: &mut BTreeSet<&'static str>,
        total_matches: &mut usize,
    ) -> Cow<'a, str> {
        let mut current: Cow<'a, str> = Cow::Borrowed(input);

        for rule in &self.rules {
            let text = current.as_ref();
            let mut ranges = Vec::new();
            for m in rule.regex.find_iter(text) {
                if rule.alnum_boundary && !has_non_alnum_boundaries(text, m.start(), m.end()) {
                    continue;
                }
                if rule.validator.is_some_and(|check| !check(m.as_str())) {
                    continue;
                }
                ranges.push((m.start(), m.end()));
            }

            if ranges.is_empty() {
                continue;
            }

            triggered.insert(rule.name);
            *total_matches += ranges.len();

            if mode == FirewallMode::Redact {
                let mut out = String::with_capacity(text.len());
                let mut cursor = 0usize;
                for (start, end) in ranges {
                    out.push_str(&text[cursor..start]);
                    out.push_str(rule.placeholder);
                    cursor = end;
                }
                out.push_str(&text[cursor..]);
                current = Cow::Owned(out);
            }
        }

        current
    }
}

/// Check that bytes immediately before `start` and after `end` are not ASCII alphanumeric.
fn has_non_alnum_boundaries(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

/// Validate a credit card candidate using the standard Luhn checksum.
/// Ignores spaces and hyphens; requires 13–19 ASCII digits.
fn passes_luhn(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate
        .bytes()
        .filter_map(|b| match b {
            b'0'..=b'9' => Some(u32::from(b - b'0')),
            _ => None,
        })
        .collect();

    if !(13..=19).contains(&digits.len()) {
        return false;
    }

    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(idx, &d)| {
            if idx % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 {
                    doubled - 9
                } else {
                    doubled
                }
            } else {
                d
            }
        })
        .sum();

    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Clearly synthetic test values only — never real keys or PII.
    fn fake_openai_key() -> String {
        format!("sk-proj-{}", "a1b2c3d4e5f6g7h8i9j0k1l2")
    }

    fn fake_anthropic_key() -> String {
        format!("sk-ant-{}", "z9y8x7w6v5u4t3s2r1q0p9o8")
    }

    fn fake_aws_key() -> String {
        format!("AKIA{}", "0000000000000000")
    }

    #[test]
    fn redacts_secrets_and_pii_while_keeping_valid_json() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let payload = json!({
            "model": "gpt-4o-mini",
            "messages": [{
                "role": "user",
                "content": format!(
                    "key={} ant={} aws={} email=alice@example.com ssn=123-45-6789 card=4111 1111 1111 1111",
                    fake_openai_key(),
                    fake_anthropic_key(),
                    fake_aws_key()
                )
            }]
        });
        let raw = serde_json::to_vec(&payload).expect("serialize");

        match fw.inspect_body(&raw, FirewallMode::Redact) {
            FirewallDecision::Redacted { body, report } => {
                let out_str = String::from_utf8(body).expect("utf8 JSON");
                assert!(!out_str.contains(&fake_openai_key()));
                assert!(!out_str.contains(&fake_anthropic_key()));
                assert!(!out_str.contains(&fake_aws_key()));
                assert!(!out_str.contains("alice@example.com"));
                assert!(!out_str.contains("123-45-6789"));
                assert!(!out_str.contains("4111 1111 1111 1111"));

                let parsed: Value = serde_json::from_str(&out_str).expect("still valid JSON");
                assert_eq!(parsed["model"], "gpt-4o-mini");
                let content = parsed["messages"][0]["content"].as_str().expect("str");
                assert!(content.contains("[REDACTED:OPENAI_API_KEY]"));
                assert!(content.contains("[REDACTED:ANTHROPIC_API_KEY]"));
                assert!(content.contains("[REDACTED:AWS_ACCESS_KEY]"));
                assert!(content.contains("[REDACTED:EMAIL]"));
                assert!(content.contains("[REDACTED:SSN]"));
                assert!(content.contains("[REDACTED:CREDIT_CARD]"));
                assert_eq!(report.total_matches, 6);
                assert!(report.rules_triggered.contains(&"anthropic_api_key"));
            }
            other => panic!("expected Redacted decision, got {other:?}"),
        }
    }

    #[test]
    fn closes_bypass_vectors_keys_model_data_uri_dup_keys_non_utf8_and_underscores() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let aws = fake_aws_key();
        let oai = fake_openai_key();

        // 1. Secret in JSON object key
        let in_key = format!(r#"{{"model":"m","{oai}":"v"}}"#);
        assert!(matches!(
            fw.inspect_body(in_key.as_bytes(), FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));
        match fw.inspect_body(in_key.as_bytes(), FirewallMode::Redact) {
            FirewallDecision::Redacted { body, .. } => {
                let s = String::from_utf8(body).expect("utf8");
                assert!(!s.contains(&oai));
                assert!(s.contains("[REDACTED:OPENAI_API_KEY]"));
            }
            other => panic!("expected Redacted for key secret, got {other:?}"),
        }

        // 2. Secret in top-level and nested `model`
        let top_model = format!(r#"{{"model":"{aws}","messages":[]}}"#);
        assert!(matches!(
            fw.inspect_body(top_model.as_bytes(), FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));
        let nested_model = format!(r#"{{"content":{{"model":"{oai}"}}}}"#);
        assert!(matches!(
            fw.inspect_body(nested_model.as_bytes(), FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));

        // 3. Secret disguised behind `data:image/` prefix
        let fake_img = format!(r#"{{"url":"data:image/png;base64,{aws}"}}"#);
        assert!(matches!(
            fw.inspect_body(fake_img.as_bytes(), FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));
        let valid_img =
            json!({ "image_url": { "url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==" } });
        assert!(matches!(
            fw.inspect_body(
                &serde_json::to_vec(&valid_img).expect("ser"),
                FirewallMode::Block
            ),
            FirewallDecision::Pass(_)
        ));

        // 4. Duplicate JSON key parser differential
        let dup_key = format!(r#"{{"model":"m","content":"{aws}","content":"safe"}}"#);
        assert!(matches!(
            fw.inspect_body(dup_key.as_bytes(), FirewallMode::Redact),
            FirewallDecision::Blocked { .. }
        ));
        assert!(matches!(
            fw.inspect_body(dup_key.as_bytes(), FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));

        // 5. Non-UTF-8 malformed body containing a secret
        let mut bad_utf8 = b"{\"x\":\"\xff ".to_vec();
        bad_utf8.extend_from_slice(aws.as_bytes());
        bad_utf8.push(b'"');
        assert!(matches!(
            fw.inspect_body(&bad_utf8, FirewallMode::Redact),
            FirewallDecision::Blocked { .. }
        ));
        assert!(matches!(
            fw.inspect_body(&bad_utf8, FirewallMode::Block),
            FirewallDecision::Blocked { .. }
        ));

        // 6. Underscore-prefixed / adjacent secrets
        let underscored = format!(r#"{{"text":"MY_KEY_{aws} {aws}"}}"#);
        match fw.inspect_body(underscored.as_bytes(), FirewallMode::Redact) {
            FirewallDecision::Redacted { body, report } => {
                let s = String::from_utf8(body).expect("utf8");
                assert!(!s.contains(&aws));
                assert_eq!(report.total_matches, 2);
            }
            other => panic!("expected 2 redacted AWS matches, got {other:?}"),
        }
    }

    #[test]
    fn blocks_secrets_in_block_mode_and_passes_in_off_mode() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let payload = json!({
            "model": "mock-model",
            "messages": [{ "role": "user", "content": fake_openai_key() }]
        });
        let raw = serde_json::to_vec(&payload).expect("serialize");

        match fw.inspect_body(&raw, FirewallMode::Block) {
            FirewallDecision::Blocked { report } => {
                assert_eq!(report.rules_triggered, vec!["openai_api_key"]);
                assert_eq!(report.total_matches, 1);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }

        match fw.inspect_body(&raw, FirewallMode::Off) {
            FirewallDecision::Pass(out) => assert_eq!(out, raw),
            other => panic!("expected Pass in Off mode, got {other:?}"),
        }
    }

    #[test]
    fn does_not_false_positive_on_clean_text_or_invalid_luhn() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let payload = json!({
            "model": "gpt-4o-mini",
            "messages": [{
                "role": "user",
                "content": "Summarize invoice 1234567890123456, order 4111 1111 1111 1112, @scope/pkg, 2026-12-26T10:00:00Z."
            }]
        });
        let raw = serde_json::to_vec(&payload).expect("serialize");
        assert!(matches!(
            fw.inspect_body(&raw, FirewallMode::Block),
            FirewallDecision::Pass(_)
        ));
    }

    #[test]
    fn scans_malformed_json_for_secrets_but_passes_harmless_text() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let harmless = b"{broken json".to_vec();
        assert!(matches!(
            fw.inspect_body(&harmless, FirewallMode::Redact),
            FirewallDecision::Pass(_)
        ));

        let leaky = format!("{{broken {}", fake_aws_key()).into_bytes();
        match fw.inspect_body(&leaky, FirewallMode::Redact) {
            FirewallDecision::Redacted { body, report } => {
                let s = String::from_utf8(body).expect("utf8");
                assert!(!s.contains(&fake_aws_key()));
                assert!(s.contains("[REDACTED:AWS_ACCESS_KEY]"));
                assert_eq!(report.total_matches, 1);
            }
            other => panic!("expected Redacted on leaky malformed JSON, got {other:?}"),
        }
    }
}
