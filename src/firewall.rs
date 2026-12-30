use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::fmt;

use regex::Regex;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::config::FirewallMode;
use crate::credentials::{is_placeholder, is_secret_value, CredentialFinder};

/// JSON inside JSON inside JSON... is parsed this many times before it is treated as text.
const MAX_NESTED_JSON_DEPTH: usize = 6;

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
    /// Nothing was found, but the JSON repeated a key. Holds the body with only the
    /// scanned copy of each key, which must be forwarded instead of the original.
    Normalized(Vec<u8>),
    /// Body was rewritten with `[REDACTED:<KIND>]` placeholders.
    Redacted {
        body: Vec<u8>,
        report: FirewallScanResult,
    },
    /// Request must be rejected because mode is `Block` (or safe redaction is impossible).
    Blocked { report: FirewallScanResult },
}

/// Checks one candidate in context: `(full_text, start, end)` of the secret part.
type Validator = fn(&str, usize, usize) -> bool;

struct Rule {
    name: &'static str,
    placeholder: &'static str,
    /// The secret itself is the named group `s`; anything around it is only context
    /// (for example the `password=` before a value) and is kept in the output.
    regex: Regex,
    /// Reject candidates that are directly followed by another letter or digit.
    right_boundary: bool,
    validator: Option<Validator>,
}

struct RuleSpec {
    name: &'static str,
    placeholder: &'static str,
    pattern: String,
    right_boundary: bool,
    validator: Option<Validator>,
    /// Personal data rather than a credential; can be turned off with `FIREWALL_PII=false`.
    pii: bool,
}

/// Left boundary: start of text, an escape sequence, or any byte that is not a letter or
/// digit. Unlike `\b` this accepts `_`, so `MY_KEY_AKIA...` is still caught. Escapes come
/// first because in `\nghp_...` (JSON source inside text) the `n` is not part of a word.
/// The same goes for terminal colors (`ESC[32m`, `ESC[K`) and URL encoding (`%3D`).
const LEFT: &str =
    r"(?:\\[nrtbf]|\\u[0-9A-Fa-f]{4}|\[[0-9;?]*[A-Za-z]|%[0-9A-Fa-f]{2}|^|[^A-Za-z0-9])";

/// Quotes (possibly escaped, as in JSON nested inside a string) around keys and values.
const QUOTES: &str = r#"[\\"'`]*"#;

/// Fields that carry opaque base64 data. Random data matches key patterns now and then,
/// and changing a single byte makes the whole value unusable.
const OPAQUE_FIELDS: [&str; 4] = ["encrypted_content", "file_data", "data", "b64_json"];

/// Mutable accumulator shared while walking a JSON tree during firewall scanning.
#[derive(Default)]
struct ScanState {
    triggered: BTreeSet<&'static str>,
    total_matches: usize,
    /// Redaction cannot make this request safe, so it must be rejected even in redact mode.
    must_block: bool,
}

impl ScanState {
    fn report(self) -> FirewallScanResult {
        FirewallScanResult {
            total_matches: self.total_matches,
            rules_triggered: self.triggered.into_iter().collect(),
        }
    }
}

/// Compiled secret & PII scanner built once at startup (zero per-request regex compilation).
/// Uses Rust's linear-time `regex` crate, which is immune to ReDoS backtracking.
pub struct SecretFirewall {
    rules: Vec<Rule>,
    /// Strict data-URI regex allowed ONLY inside image URL fields.
    safe_data_image_re: Regex,
    /// Long pure base64 (optionally as a data URI) allowed ONLY inside `OPAQUE_FIELDS`.
    opaque_data_re: Regex,
    credentials: CredentialFinder,
}

/// Shorthand for a credential recognized by its own prefix.
fn token_rule(name: &'static str, placeholder: &'static str, token: &str) -> RuleSpec {
    RuleSpec {
        name,
        placeholder,
        pattern: format!("{LEFT}(?P<s>{token})"),
        right_boundary: true,
        validator: None,
        pii: false,
    }
}

fn rule_specs() -> Vec<RuleSpec> {
    // Order matters: specific prefixes come before generic ones so labels are accurate.
    vec![
        token_rule(
            "anthropic_api_key",
            "[REDACTED:ANTHROPIC_API_KEY]",
            r"sk-ant-[A-Za-z0-9_-]{20,}",
        ),
        RuleSpec {
            validator: Some(looks_like_sk_key),
            ..token_rule(
                "openai_api_key",
                "[REDACTED:OPENAI_API_KEY]",
                r"sk-[A-Za-z0-9_-]{20,}",
            )
        },
        // Upper case only, so a lower-case letter right before it is a boundary too.
        RuleSpec {
            pattern: r"(?:\[[0-9;?]*[A-Z]|%[0-9A-F]{2}|^|[^A-Z0-9])(?P<s>(?:AKIA|ASIA)[0-9A-Z]{16})".to_string(),
            ..token_rule("aws_access_key", "[REDACTED:AWS_ACCESS_KEY]", "")
        },
        RuleSpec {
            pattern: format!(
                r"(?i)(?:secret[_ -]?access[_ -]?key|aws[_ -]?secret[_ -]?key){QUOTES}[\s:=]{{1,6}}{QUOTES}(?P<s>[A-Za-z0-9/+]{{40}})"
            ),
            ..token_rule("aws_secret_key", "[REDACTED:AWS_SECRET_KEY]", "")
        },
        token_rule(
            "github_token",
            "[REDACTED:GITHUB_TOKEN]",
            r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        ),
        token_rule(
            "gitlab_token",
            "[REDACTED:GITLAB_TOKEN]",
            r"gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,}",
        ),
        token_rule(
            "google_api_key",
            "[REDACTED:GOOGLE_API_KEY]",
            r"AIza[0-9A-Za-z_-]{35}",
        ),
        token_rule(
            "slack_token",
            "[REDACTED:SLACK_TOKEN]",
            r"(?:xox[abeoprs]-[0-9A-Za-z-]{10,}|xapp-[0-9A-Za-z-]{10,})",
        ),
        token_rule(
            "stripe_key",
            "[REDACTED:STRIPE_KEY]",
            r"(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{20,})",
        ),
        token_rule(
            "huggingface_token",
            "[REDACTED:HUGGINGFACE_TOKEN]",
            r"hf_[A-Za-z0-9]{30,}",
        ),
        token_rule(
            "npm_token",
            "[REDACTED:NPM_TOKEN]",
            r"npm_[A-Za-z0-9]{36,}",
        ),
        token_rule(
            "sendgrid_key",
            "[REDACTED:SENDGRID_KEY]",
            r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        ),
        token_rule(
            "groq_key",
            "[REDACTED:GROQ_KEY]",
            r"gsk_[A-Za-z0-9]{20,}",
        ),
        RuleSpec {
            pattern: r"(?P<s>-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|$))".to_string(),
            right_boundary: false,
            ..token_rule("private_key", "[REDACTED:PRIVATE_KEY]", "")
        },
        token_rule(
            "jwt_token",
            "[REDACTED:JWT_TOKEN]",
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
        RuleSpec {
            pattern: r"(?s)(?P<s>PuTTY-User-Key-File-\d.*?(?:Private-MAC: ?[0-9a-f]+|$))".to_string(),
            right_boundary: false,
            ..token_rule("private_key", "[REDACTED:PRIVATE_KEY]", "")
        },
        RuleSpec {
            validator: Some(contains_digit),
            ..token_rule(
                "bearer_token",
                "[REDACTED:BEARER_TOKEN]",
                r"(?i:Bearer)\s+[A-Za-z0-9._~+/-]{20,}=*",
            )
        },
        RuleSpec {
            pattern: format!(
                r"(?i)authorization{QUOTES}\s*[:=]\s*{QUOTES}(?:basic|token|apikey)\s+(?P<s>[A-Za-z0-9+/]{{8,}}=*)"
            ),
            ..token_rule("basic_auth", "[REDACTED:BASIC_AUTH]", "")
        },
        // Database and mail URLs: everything up to the last `@`, since unescaped `/` and
        // `@` are common in hand-written passwords.
        RuleSpec {
            pattern: r#"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|nats|ldaps?|s?ftp|smtps?|kafka)(?:\+[a-z0-9]+)?://[^\s:/@"'<>`]*:(?P<s>[^\s"'<>`]+)@"#.to_string(),
            right_boundary: false,
            validator: Some(is_url_password),
            ..token_rule("url_password", "[REDACTED:URL_PASSWORD]", "")
        },
        // Only the password part of any other `scheme://user:password@host` is replaced.
        RuleSpec {
            pattern: r#"(?i)[a-z][a-z0-9+.-]{1,20}://[^\s:/@"'<>]*:(?P<s>[^\s/@"'<>]+)@"#.to_string(),
            right_boundary: false,
            validator: Some(is_url_password),
            ..token_rule("url_password", "[REDACTED:URL_PASSWORD]", "")
        },
        RuleSpec {
            pattern: format!(
                r"(?i)\b(?:curl|wget)\b(?:\\\r?\n|[^\n])*?[ \t](?:-[a-z]*u|--user)[ =]*{QUOTES}[^\s:\\\x22']+:(?P<s>[^\s\\\x22'`]+)"
            ),
            right_boundary: false,
            validator: Some(is_url_password),
            ..token_rule("basic_auth", "[REDACTED:BASIC_AUTH]", "")
        },
        // <password>...</password>
        RuleSpec {
            pattern: r"(?i)(?:password|passwd|secret|token|api-?_?key|passphrase)(?:\s[^<>]{0,200})?>\s*(?P<s>[^<\s]{8,})\s*</".to_string(),
            right_boundary: false,
            validator: Some(|text, start, end| is_secret_value(&text[start..end])),
            ..token_rule("credential", "[REDACTED:CREDENTIAL]", "")
        },
        RuleSpec {
            validator: Some(is_personal_email),
            pii: true,
            ..token_rule(
                "email_address",
                "[REDACTED:EMAIL]",
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            )
        },
        RuleSpec {
            validator: Some(is_valid_ssn),
            pii: true,
            ..token_rule("ssn", "[REDACTED:SSN]", r"\d{3}-\d{2}-\d{4}")
        },
        // Issuer prefixes and card groupings keep timestamps and numeric ids out.
        RuleSpec {
            validator: Some(is_card_number),
            pii: true,
            ..token_rule(
                "credit_card",
                "[REDACTED:CREDIT_CARD]",
                r"(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6\d{3}|35\d{2})[ .-]{0,2}\d{4}[ .-]{0,2}\d{4}[ .-]{0,2}\d{4}|3[47]\d{2}[ .-]{0,2}\d{6}[ .-]{0,2}\d{5}|3[068]\d{2}[ .-]{0,2}\d{6}[ .-]{0,2}\d{4})",
            )
        },
    ]
}

impl SecretFirewall {
    /// Compile all built-in secret and PII rules.
    pub fn new() -> Result<Self, String> {
        Self::with_pii(true)
    }

    /// Compile the rules, optionally leaving out the PII ones (email, SSN, card numbers).
    pub fn with_pii(include_pii: bool) -> Result<Self, String> {
        let mut rules = Vec::new();
        for spec in rule_specs() {
            if spec.pii && !include_pii {
                continue;
            }
            let regex = Regex::new(&spec.pattern)
                .map_err(|err| format!("Failed to compile firewall rule '{}': {err}", spec.name))?;
            rules.push(Rule {
                name: spec.name,
                placeholder: spec.placeholder,
                regex,
                right_boundary: spec.right_boundary,
                validator: spec.validator,
            });
        }

        let safe_data_image_re =
            Regex::new(r"^data:image/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+$")
                .map_err(|err| format!("Failed to compile data-image allowlist regex: {err}"))?;
        let opaque_data_re =
            Regex::new(r"^(?:data:[A-Za-z0-9/.+-]+;base64,)?[A-Za-z0-9+/_=-]{200,}$")
                .map_err(|err| format!("Failed to compile opaque-data regex: {err}"))?;

        Ok(Self {
            rules,
            safe_data_image_re,
            opaque_data_re,
            credentials: CredentialFinder::new()?,
        })
    }

    /// Sanitize text before it is logged or stored, such as a `model` name or a body snippet.
    pub fn redact_text(&self, input: &str) -> String {
        let mut state = ScanState::default();
        self.scan_text(input, FirewallMode::Redact, 0, &mut state)
            .into_owned()
    }

    /// Inspect an outgoing HTTP request body according to `mode`.
    ///
    /// - Valid JSON walks **both keys and values**, at every depth, including JSON that is
    ///   itself stored in a string (tool-call arguments and most tool output).
    /// - JSON with duplicate keys is never forwarded as received: parsers disagree on
    ///   which copy wins, so the upstream could read a value that was not scanned.
    /// - Malformed or invalid-UTF-8 bodies are scanned as text, both as received and
    ///   with JSON escapes decoded; anything that cannot be redacted safely is blocked.
    pub fn inspect_body(&self, body: &[u8], mode: FirewallMode) -> FirewallDecision {
        if mode == FirewallMode::Off || body.is_empty() {
            return FirewallDecision::Pass(body.to_vec());
        }
        match serde_json::from_slice::<Value>(body) {
            Ok(mut json) => self.inspect_json(body, &mut json, mode),
            Err(_) => self.inspect_malformed(body, mode),
        }
    }

    /// Like `inspect_body` for a body that was already parsed into `json`. Redacts `json`
    /// in place, so callers do not need a second copy of a large request in memory.
    pub fn inspect_json(
        &self,
        body: &[u8],
        json: &mut Value,
        mode: FirewallMode,
    ) -> FirewallDecision {
        if mode == FirewallMode::Off {
            return FirewallDecision::Pass(body.to_vec());
        }
        let mut state = ScanState::default();
        // A remote MCP tool cannot work without the credentials that the caller put there
        // for exactly that purpose, so these fields are left out of the scan.
        let mut exempt = take_mcp_auth(json);
        exempt.extend(take_signed_turns(json));
        self.scan_json_value(json, mode, 0, &mut state);
        restore(json, exempt);

        if state.total_matches == 0 {
            if !has_duplicate_keys(body) {
                return FirewallDecision::Pass(body.to_vec());
            }
            // A secret may sit in a copy that our parser dropped.
            let mut raw_state = ScanState::default();
            self.scan_hidden_copies(&String::from_utf8_lossy(body), &mut raw_state);
            if raw_state.total_matches > 0 {
                return FirewallDecision::Blocked {
                    report: raw_state.report(),
                };
            }
            return match serde_json::to_vec(json) {
                Ok(clean) => FirewallDecision::Normalized(clean),
                Err(_) => FirewallDecision::Blocked {
                    report: state.report(),
                },
            };
        }

        if mode == FirewallMode::Block || state.must_block {
            return FirewallDecision::Blocked {
                report: state.report(),
            };
        }
        match serde_json::to_vec(json) {
            Ok(body) => FirewallDecision::Redacted {
                body,
                report: state.report(),
            },
            // Fail closed rather than leaking unredacted secrets on serialize error.
            Err(_) => FirewallDecision::Blocked {
                report: state.report(),
            },
        }
    }

    /// Scan JSON source as plain text, as written and with its escapes decoded.
    fn scan_hidden_copies(&self, raw: &str, state: &mut ScanState) {
        self.scan_string(raw, FirewallMode::Block, state);
        self.scan_string(&decode_escapes(raw), FirewallMode::Block, state);
    }

    fn inspect_malformed(&self, body: &[u8], mode: FirewallMode) -> FirewallDecision {
        let mut state = ScanState::default();
        let text = String::from_utf8_lossy(body);
        let rewritten = self.scan_string(&text, mode, &mut state);
        let visible_matches = state.total_matches;

        // A lenient upstream may still decode `\u0041KIA...` or UTF-16, which we cannot
        // rewrite reliably, so a secret that only shows up after decoding is blocked.
        self.scan_string(&decode_escapes(&rewritten), FirewallMode::Block, &mut state);
        let hidden = mode == FirewallMode::Redact && state.total_matches > visible_matches;

        if state.total_matches == 0 {
            return FirewallDecision::Pass(body.to_vec());
        }
        // Invalid UTF-8 cannot be rewritten without corrupting it either.
        let lossy = matches!(text, Cow::Owned(_));
        if mode == FirewallMode::Block || hidden || lossy {
            return FirewallDecision::Blocked {
                report: state.report(),
            };
        }
        FirewallDecision::Redacted {
            body: rewritten.into_owned().into_bytes(),
            report: state.report(),
        }
    }

    /// `depth` counts how many levels of JSON-in-a-string surround `value`.
    fn scan_json_value(
        &self,
        value: &mut Value,
        mode: FirewallMode,
        depth: usize,
        state: &mut ScanState,
    ) {
        match value {
            Value::String(s) => {
                if let Cow::Owned(redacted) = self.scan_text(s, mode, depth, state) {
                    *s = redacted;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.scan_json_value(item, mode, depth, state);
                }
            }
            // Rebuild the map so both keys and values are sanitized.
            Value::Object(map) => {
                self.scan_name_value_pair(map, mode, state);
                let original = std::mem::take(map);
                for (key, mut val) in original {
                    if key == "image_url" {
                        self.scan_image_url(&mut val, mode, depth, state);
                    } else if !self.is_opaque_data(&key, &val) {
                        self.scan_keyed_value(&key, &mut val, mode, state);
                        self.scan_json_value(&mut val, mode, depth, state);
                    }
                    let clean_key = match self.scan_string(&key, mode, state) {
                        Cow::Borrowed(_) => key,
                        Cow::Owned(redacted) => redacted,
                    };
                    // Several redacted keys share one placeholder, so number the later ones.
                    if map.contains_key(&clean_key) {
                        let numbered = format!("{clean_key}#{}", map.len() + 1);
                        state.must_block |= map.insert(numbered, val).is_some();
                    } else {
                        map.insert(clean_key, val);
                    }
                }
            }
            _ => {}
        }
    }

    /// Scan a string value. If it holds JSON, that JSON is parsed and scanned too, so a
    /// secret is found no matter how the inner document escapes it.
    fn scan_text<'a>(
        &self,
        text: &'a str,
        mode: FirewallMode,
        depth: usize,
        state: &mut ScanState,
    ) -> Cow<'a, str> {
        let Some(mut inner) = parse_nested_json(text, depth) else {
            return self.scan_string(text, mode, state);
        };

        let matches_before = state.total_matches;
        self.scan_json_value(&mut inner, mode, depth + 1, state);
        let has_duplicates = has_duplicate_keys(text.as_bytes());
        if has_duplicates && state.total_matches == matches_before {
            // A secret in a dropped copy disappears when the parsed value is written below.
            self.scan_hidden_copies(text, state);
        }
        if state.total_matches == matches_before || mode != FirewallMode::Redact {
            return Cow::Borrowed(text);
        }

        // Prefer editing the original text, because that keeps its whitespace. Accept the
        // result only if it is still valid JSON in which nothing is left to redact.
        let edited = self.scan_string(text, mode, &mut ScanState::default());
        let check = parse_nested_json(&edited, depth)
            .filter(|_| !has_duplicates && !has_duplicate_keys(edited.as_bytes()));
        if let Some(mut check) = check {
            let mut leftover = ScanState::default();
            self.scan_json_value(&mut check, FirewallMode::Block, depth + 1, &mut leftover);
            if leftover.total_matches == 0 {
                return Cow::Owned(edited.into_owned());
            }
        }
        Cow::Owned(inner.to_string())
    }

    /// Chat uses `image_url: {url: "data:..."}`, Responses uses `image_url: "data:..."`.
    fn scan_image_url(
        &self,
        value: &mut Value,
        mode: FirewallMode,
        depth: usize,
        state: &mut ScanState,
    ) {
        let is_image = |v: &Value| {
            v.as_str()
                .is_some_and(|s| self.safe_data_image_re.is_match(s))
        };
        if is_image(value) {
            return;
        }
        // Take a pure image out, scan the rest normally, then put it back in place.
        let image = value
            .get_mut("url")
            .filter(|url| is_image(url))
            .map(Value::take);
        self.scan_json_value(value, mode, depth, state);
        if let (Some(image), Some(slot)) = (image, value.get_mut("url")) {
            *slot = image;
        }
    }

    fn is_opaque_data(&self, key: &str, value: &Value) -> bool {
        OPAQUE_FIELDS.contains(&key)
            && value
                .as_str()
                .is_some_and(|text| self.opaque_data_re.is_match(text))
    }

    /// Catch pairs like `{"db_password": "..."}`, where neither string is suspicious alone.
    fn scan_keyed_value(
        &self,
        key: &str,
        value: &mut Value,
        mode: FirewallMode,
        state: &mut ScanState,
    ) {
        let mut redact = |value: &mut Value, rule, placeholder: &str| {
            state.triggered.insert(rule);
            state.total_matches += 1;
            if mode == FirewallMode::Redact {
                *value = Value::String(placeholder.to_string());
            }
        };

        match value {
            Value::String(text) => {
                let is_auth_header = key.eq_ignore_ascii_case("authorization")
                    || key.eq_ignore_ascii_case("proxy-authorization");
                let has_basic_auth = text.split_once(' ').is_some_and(|(scheme, rest)| {
                    scheme.eq_ignore_ascii_case("basic") && rest.trim().len() >= 8
                });
                if is_auth_header && has_basic_auth {
                    redact(value, "basic_auth", "[REDACTED:BASIC_AUTH]");
                } else if is_secret_value(text)
                    && (is_auth_header || self.credentials.is_sensitive_key(key))
                {
                    redact(value, "credential", "[REDACTED:CREDENTIAL]");
                }
            }
            Value::Array(items) if self.credentials.is_sensitive_key(key) => {
                for item in items {
                    if item.as_str().is_some_and(is_secret_value) {
                        redact(item, "credential", "[REDACTED:CREDENTIAL]");
                    }
                }
            }
            // Ids are often as long as card numbers, so the name has to agree.
            Value::Number(number) if names_a_card(key) && self.is_card(&number.to_string()) => {
                redact(value, "credit_card", "[REDACTED:CREDIT_CARD]");
            }
            _ => {}
        }
    }

    /// `{"name": "DB_PASSWORD", "value": "..."}`, as used for environment variables.
    fn scan_name_value_pair(
        &self,
        map: &mut serde_json::Map<String, Value>,
        mode: FirewallMode,
        state: &mut ScanState,
    ) {
        let name = map.get("name").or_else(|| map.get("key"));
        if let Some(name) = name.and_then(Value::as_str).map(str::to_string) {
            if let Some(value) = map.get_mut("value") {
                self.scan_keyed_value(&name, value, mode, state);
            }
        }
    }

    /// Whether `digits` as a whole is a card number (never true with PII rules off).
    fn is_card(&self, digits: &str) -> bool {
        (14..=16).contains(&digits.len())
            && self
                .rules
                .iter()
                .filter(|rule| rule.name == "credit_card")
                .any(|rule| find_secrets(rule, digits) == [(0, digits.len())])
    }

    fn scan_string<'a>(
        &self,
        input: &'a str,
        mode: FirewallMode,
        state: &mut ScanState,
    ) -> Cow<'a, str> {
        let mut current: Cow<'a, str> = Cow::Borrowed(input);
        for rule in &self.rules {
            let ranges = find_secrets(rule, &current);
            replace_ranges(
                &mut current,
                &ranges,
                rule.name,
                rule.placeholder,
                mode,
                state,
            );
        }
        // Last, so that prefixed keys keep their more specific label.
        let ranges = self.credentials.find(&current);
        replace_ranges(
            &mut current,
            &ranges,
            "credential",
            "[REDACTED:CREDENTIAL]",
            mode,
            state,
        );
        current
    }
}

fn replace_ranges(
    text: &mut Cow<str>,
    ranges: &[(usize, usize)],
    rule: &'static str,
    placeholder: &str,
    mode: FirewallMode,
    state: &mut ScanState,
) {
    if ranges.is_empty() {
        return;
    }
    state.triggered.insert(rule);
    state.total_matches += ranges.len();
    if mode != FirewallMode::Redact {
        return;
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for &(start, end) in ranges {
        out.push_str(&text[cursor..start]);
        out.push_str(placeholder);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    *text = Cow::Owned(out);
}

fn names_a_card(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("card") || key.contains("credit") || key == "pan" || key == "cc"
}

/// Parse a string that itself contains a JSON object or array.
fn parse_nested_json(text: &str, depth: usize) -> Option<Value> {
    let looks_like_json = text.trim_start().starts_with(['{', '[']);
    if depth >= MAX_NESTED_JSON_DEPTH || !looks_like_json || has_too_many_values(text.as_bytes()) {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// A parsed value takes far more memory than its JSON source, so documents with an extreme
/// number of values (over a million) are refused before parsing.
pub fn has_too_many_values(json: &[u8]) -> bool {
    const MAX_JSON_VALUES: usize = 1_000_000;
    let mut separators = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in json {
        if escaped {
            escaped = false;
        } else if in_string {
            match byte {
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b',' | b'[' | b'{' => separators += 1,
                _ => {}
            }
        }
    }
    separators > MAX_JSON_VALUES
}

/// Parts of a request that were taken out before a scan, with the JSON pointer of each.
type Exempt = Vec<(String, Value)>;

/// Hide the MCP credentials that `inspect_json` leaves in place, before a request is logged.
pub fn hide_mcp_auth(json: &mut Value) {
    let hidden = take_mcp_auth(json)
        .into_iter()
        .map(|(pointer, _)| (pointer, Value::from("[REDACTED:MCP_AUTH]")))
        .collect();
    restore(json, hidden);
}

fn take(json: &mut Value, pointers: Vec<String>) -> Exempt {
    let mut taken = Vec::new();
    for pointer in pointers {
        if let Some(value) = json.pointer_mut(&pointer) {
            taken.push((pointer, value.take()));
        }
    }
    taken
}

fn restore(json: &mut Value, taken: Exempt) {
    for (pointer, value) in taken {
        if let Some(slot) = json.pointer_mut(&pointer) {
            *slot = value;
        }
    }
}

/// OpenAI lists MCP servers under `tools`, Anthropic under `mcp_servers`.
fn take_mcp_auth(json: &mut Value) -> Exempt {
    let mut pointers = Vec::new();
    let count = |list: &Value| list.as_array().map_or(0, Vec::len);
    for index in 0..count(&json["tools"]) {
        if json["tools"][index]["type"] == "mcp" {
            for field in ["headers", "authorization", "server_url"] {
                pointers.push(format!("/tools/{index}/{field}"));
            }
        }
    }
    for index in 0..count(&json["mcp_servers"]) {
        for field in ["authorization_token", "url"] {
            pointers.push(format!("/mcp_servers/{index}/{field}"));
        }
    }
    take(json, pointers)
}

/// Claude signs its reasoning together with everything before it, and rejects a conversation
/// in which one of its own answers was changed. The provider wrote those answers, so there is
/// nothing to hide from it. Answers before the first signature are still scanned: they were
/// already scanned when Claude signed, so leaving them alone now would be a change.
fn take_signed_turns(json: &mut Value) -> Exempt {
    let Some(messages) = json["messages"].as_array() else {
        return Vec::new();
    };
    let is_signed = |block: &Value| match block["type"].as_str() {
        Some("thinking") => block["signature"].as_str().is_some_and(|s| !s.is_empty()),
        Some("redacted_thinking") => block["data"].is_string(),
        _ => false,
    };
    let from_model = |message: &Value| message["role"] == "assistant";
    let first_signed = messages.iter().position(|message| {
        let blocks = message["content"].as_array();
        from_model(message) && blocks.is_some_and(|blocks| blocks.iter().any(is_signed))
    });
    let Some(first_signed) = first_signed else {
        return Vec::new();
    };
    let pointers = messages
        .iter()
        .enumerate()
        .skip(first_signed)
        .filter(|(_, message)| from_model(message))
        .map(|(index, _)| format!("/messages/{index}/content"))
        .collect();
    take(json, pointers)
}

/// Byte ranges of every accepted match of `rule` in `text`, in order.
fn find_secrets(rule: &Rule, text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut from = 0usize;
    while let Some(caps) = rule.regex.captures_at(text, from) {
        let Some(m) = caps.name("s") else { break };
        let (start, end) = (m.start(), m.end());
        let bounded = !rule.right_boundary
            || !text
                .as_bytes()
                .get(end)
                .is_some_and(u8::is_ascii_alphanumeric);
        if bounded && rule.validator.is_none_or(|check| check(text, start, end)) {
            ranges.push((start, end));
            from = end;
        } else if rule.name == "credit_card" {
            // "6123 4111 1111 1111 1111": a rejected group may hide a card that starts
            // one group later. Matches are at most 19 bytes, so this stays linear.
            from = start + 1;
        } else {
            from = end;
        }
    }
    ranges
}

fn contains_digit(text: &str, start: usize, end: usize) -> bool {
    text[start..end].bytes().any(|b| b.is_ascii_digit())
}

/// Tell real `sk-` keys apart from kebab-case names like `sk-loading-spinner-container`.
fn looks_like_sk_key(text: &str, start: usize, end: usize) -> bool {
    let body = &text[start + 3..end];
    let mixed =
        body.bytes().any(|b| b.is_ascii_digit()) && body.bytes().any(|b| b.is_ascii_uppercase());
    mixed || body.split(['-', '_']).any(|part| part.len() >= 16)
}

/// Skip `user:${DB_PASS}@host` and `host:5432/path?x=a@b`,
/// where the part before the `@` is a port and a path.
fn is_url_password(text: &str, start: usize, end: usize) -> bool {
    let value = &text[start..end];
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let is_port = (1..=5).contains(&digits) && value.as_bytes().get(digits) == Some(&b'/');
    !is_port && !is_placeholder(value)
}

/// Rule out things that only look like an address.
fn is_personal_email(text: &str, start: usize, end: usize) -> bool {
    let address = &text[start..end];
    let Some((user, domain)) = address.split_once('@') else {
        return false;
    };
    // `\n@pytest.fixture` in JSON source: the "user" is the letter of an escape sequence.
    let is_escape = user.len() == 1 && text[..start].ends_with('\\');
    // `git@host` is the fixed SSH user of Git remotes, not a person.
    let is_git_remote = user == "git";
    // Addresses of machines, as in `Co-Authored-By: Claude <noreply@anthropic.com>`.
    let is_no_reply = matches!(
        user.to_ascii_lowercase().as_str(),
        "noreply" | "no-reply" | "donotreply" | "do-not-reply"
    );
    // `logo@2x.png`
    let is_retina_image = matches!(domain.as_bytes(), [b'1'..=b'9', b'x', b'.', ..]);
    // `user@1000.service` is a systemd unit, `q@k.transpose(` a matrix product.
    let is_unit = [
        ".service", ".socket", ".target", ".timer", ".slice", ".scope", ".mount",
    ]
    .iter()
    .any(|kind| domain.ends_with(kind));
    let is_call = text[end..].starts_with('(');
    !is_escape && !is_git_remote && !is_no_reply && !is_retina_image && !is_unit && !is_call
}

/// Area 000, 666 and 9xx, group 00 and serial 0000 are never issued.
fn is_valid_ssn(text: &str, start: usize, end: usize) -> bool {
    let ssn = &text[start..end];
    let area = &ssn[..3];
    area != "000"
        && area != "666"
        && !area.starts_with('9')
        && &ssn[4..6] != "00"
        && &ssn[7..] != "0000"
}

fn is_card_number(text: &str, start: usize, end: usize) -> bool {
    passes_luhn(&text[start..end])
}

/// Leniently decode JSON escapes and drop NUL bytes (which reveals UTF-16 text).
/// Used only for scanning, never for forwarding.
fn decode_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\0' => {}
            '\\' => match chars.next() {
                Some('u') => {
                    let hex: String = chars.clone().take(4).collect();
                    match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        Some(decoded) if hex.len() == 4 => {
                            out.push(decoded);
                            chars.nth(3);
                        }
                        _ => out.push(' '),
                    }
                }
                Some('n' | 'r' | 't' | 'b' | 'f') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            },
            other => out.push(other),
        }
    }
    out
}

/// Whether any object in a valid JSON document repeats a key.
pub fn has_duplicate_keys(body: &[u8]) -> bool {
    // The only error this visitor adds is the duplicate itself; syntax was checked before.
    serde_json::from_slice::<UniqueKeys>(body).is_err()
}

/// Deserializes any JSON value, failing when an object contains the same key twice.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor)
    }
}

struct UniqueKeysVisitor;

impl<'de> Visitor<'de> for UniqueKeysVisitor {
    type Value = UniqueKeys;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }
    fn visit_bool<E>(self, _: bool) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_i64<E>(self, _: i64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_u64<E>(self, _: u64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_f64<E>(self, _: f64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_str<E>(self, _: &str) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_unit<E>(self) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueKeys, A::Error> {
        while seq.next_element::<UniqueKeys>()?.is_some() {}
        Ok(UniqueKeys)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            map.next_value::<UniqueKeys>()?;
        }
        Ok(UniqueKeys)
    }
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

    sum.is_multiple_of(10)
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

    fn redacted(fw: &SecretFirewall, text: &str) -> String {
        fw.redact_text(text)
    }

    #[test]
    fn catches_common_credentials_beyond_prefixed_keys() {
        let fw = SecretFirewall::new().expect("compile firewall");
        // Assembled at runtime so secret scanners do not flag this synthetic data.
        let cases = [
            (
                "aws_secret_access_key = ",
                "wJalrFAKEfake/bPxRfiCYEXAMPLEKEYfake1234".to_string(),
            ),
            (
                "key ",
                format!("sk_{}_{}", "live", "FAKEfake0000FAKEfake0000"),
            ),
            ("", format!("hf_{}", "FAKEfake00".repeat(3))),
            ("", format!("glpat-{}", "FAKEfake00FAKEfake00")),
            ("password=", "fakeSuperSecret1".to_string()),
            (r#"{\"api_key\": \""#, "fake1234fake".to_string()),
            ("clientSecret: '", "fake!pass9word".to_string()),
            ("postgres://admin:", "hunter2fake".to_string()),
            ("risk-", format!("sk-proj-{}", "a1b2c3d4e5f6g7h8i9j0")),
            ("6123 ", "4111 1111 1111 1111".to_string()),
        ];
        for (prefix, secret) in cases {
            let suffix = if prefix.contains("://") {
                "@db/prod"
            } else {
                ""
            };
            let out = redacted(&fw, &format!("{prefix}{secret}{suffix}"));
            assert!(!out.contains(&secret), "leaked after '{prefix}'");
            assert!(out.starts_with(prefix), "context lost: {out}");
        }
    }

    #[test]
    fn leaves_ordinary_code_and_numbers_alone() {
        let fw = SecretFirewall::new().expect("compile firewall");
        for text in [
            "git clone git@github.com:foo/bar.git",
            "class=\"sk-loading-spinner-container-wrapper\"",
            "const password: string = getPassword2(user)",
            "api_key = os.environ[\"API_KEY_1\"]",
            "token = config.v2.token",
            "max_tokens=4096 total_tokens: 12345678",
            "https://user:${DB_PASS1}@host/",
            "order 900-12-3456",
        ] {
            assert_eq!(redacted(&fw, text), text);
        }
        // Millisecond, microsecond and nanosecond timestamps are never card numbers.
        for i in 0..2_000u64 {
            for scale in [1, 1_000, 1_000_000] {
                let text = format!("t={}", (1_767_052_800_000 + i * 7_919) * scale);
                assert_eq!(redacted(&fw, &text), text);
            }
        }
    }

    #[test]
    fn pii_rules_can_be_disabled_without_disabling_secrets() {
        let fw = SecretFirewall::with_pii(false).expect("compile firewall");
        let text = format!("dev@example.com 4111 1111 1111 1111 {}", fake_aws_key());
        let out = redacted(&fw, &text);
        assert!(out.contains("dev@example.com 4111 1111 1111 1111"));
        assert!(!out.contains(&fake_aws_key()));
    }

    #[test]
    fn redacts_values_of_sensitive_json_keys_and_keeps_key_order() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let body = br#"{"z":1,"db_password":"fake1234fake","a":{"max_tokens":"n/a"}}"#;
        match fw.inspect_body(body, FirewallMode::Redact) {
            FirewallDecision::Redacted { body, .. } => assert_eq!(
                String::from_utf8_lossy(&body),
                r#"{"z":1,"db_password":"[REDACTED:CREDENTIAL]","a":{"max_tokens":"n/a"}}"#
            ),
            other => panic!("expected Redacted, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_keys_never_reach_upstream_and_escapes_cannot_hide_secrets() {
        let fw = SecretFirewall::new().expect("compile firewall");
        match fw.inspect_body(br#"{"a":1,"a":2}"#, FirewallMode::Redact) {
            FirewallDecision::Normalized(body) => assert_eq!(body, br#"{"a":2}"#),
            other => panic!("expected Normalized, got {other:?}"),
        }

        let escaped = format!("\\u0041{}", &fake_aws_key()[1..]);
        let utf16: Vec<u8> = format!("{{\"a\":\"{}\"}}", fake_aws_key())
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for body in [
            format!(r#"{{"a":"{escaped}","a":"safe"}}"#).into_bytes(),
            format!(r#"{{"a":"{escaped}" broken"#).into_bytes(),
            utf16,
        ] {
            assert!(
                matches!(
                    fw.inspect_body(&body, FirewallMode::Redact),
                    FirewallDecision::Blocked { .. }
                ),
                "not blocked: {}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    fn github_token() -> String {
        format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    }

    #[test]
    fn finds_secrets_in_json_stored_inside_strings() {
        let fw = SecretFirewall::new().expect("compile firewall");
        for separator in ["\n", "\t", "\r\n", "\u{1}", " "] {
            let mut nested = json!({ "content": format!("keys{separator}{}\n", github_token()) });
            for _ in 0..3 {
                nested = json!({ "arguments": nested.to_string() });
                let body = nested.to_string();
                assert!(matches!(
                    fw.inspect_body(body.as_bytes(), FirewallMode::Block),
                    FirewallDecision::Blocked { .. }
                ));
                match fw.inspect_body(body.as_bytes(), FirewallMode::Redact) {
                    FirewallDecision::Redacted { body, .. } => {
                        assert!(!String::from_utf8_lossy(&body).contains(&github_token()));
                    }
                    other => panic!("expected Redacted, got {other:?}"),
                }
            }
        }
        // JSON embedded in other text cannot be parsed, but escapes still end a word.
        let log = format!(r#"result: {{"out":"x\n{}"}} done"#, github_token());
        assert!(!fw.redact_text(&log).contains(&github_token()));
    }

    #[test]
    fn redacting_nested_json_keeps_it_valid_and_keeps_its_layout() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let clean = json!({ "content": "import pytest\n@pytest.fixture\n@app.get\n" }).to_string();
        assert_eq!(fw.redact_text(&clean), clean);
        let embedded = format!("file: {clean}");
        assert_eq!(fw.redact_text(&embedded), embedded);

        let pretty = "{\n  \"by\": \"a\\nalice@example.com\\n\",\n  \"n\": 1\n}";
        assert_eq!(
            fw.redact_text(pretty),
            "{\n  \"by\": \"a\\n[REDACTED:EMAIL]\\n\",\n  \"n\": 1\n}"
        );
    }

    #[test]
    fn keeps_mcp_credentials_and_opaque_data_but_catches_them_elsewhere() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let auth = json!({ "Authorization": "Basic dXNlcjpmYWtlcGFzcw==" });
        let blob = format!("{}-{}-{}", "A".repeat(200), github_token(), "B".repeat(20));
        let allowed = json!({
            "input": [{ "type": "reasoning", "encrypted_content": blob }],
            "tools": [{ "type": "mcp", "headers": auth }]
        });
        assert!(matches!(
            fw.inspect_body(allowed.to_string().as_bytes(), FirewallMode::Redact),
            FirewallDecision::Pass(_)
        ));
        for leaking in [
            json!({ "metadata": auth }),
            json!({ "metadata": { "api_keys": ["Hq7xLm2Zp9Kt"] } }),
            json!({ "metadata": { "card": 4_111_111_111_111_111_u64 } }),
            json!({ "content": blob }),
        ] {
            assert!(
                matches!(
                    fw.inspect_body(leaking.to_string().as_bytes(), FirewallMode::Redact),
                    FirewallDecision::Redacted { .. }
                ),
                "{leaking}"
            );
        }
    }

    #[test]
    fn redacts_passwords_in_urls_and_commands_completely() {
        let fw = SecretFirewall::new().expect("compile firewall");
        for (text, secret) in [
            ("postgres://u:Hq7x/Lm2Zp9Kt@db/x", "Lm2Zp9Kt"),
            ("postgres://u:Hq7x@Lm2Zp9Kt@db/x", "Lm2Zp9Kt"),
            ("https://u:$Hq7xLm2Zp9Kt@host/x", "Hq7x"),
            ("curl -s -u admin:Hq7xLm2Zp9Kt https://x", "Hq7x"),
            ("<password>Hq7xLm2Zp9Kt</password>", "Hq7x"),
        ] {
            assert!(!fw.redact_text(text).contains(secret), "{text}");
        }
        for text in [
            "postgres://host:5432/db?mail=a@b",
            "http://localhost:8080/x@y",
        ] {
            assert_eq!(fw.redact_text(text), text);
        }
    }

    #[test]
    fn refuses_documents_with_an_extreme_number_of_values() {
        assert!(has_too_many_values(
            format!("[{}1]", "1,".repeat(1_000_001)).as_bytes()
        ));
        assert!(!has_too_many_values(
            format!("[\"{}\"]", ",".repeat(2_000_000)).as_bytes()
        ));
    }

    #[test]
    fn colors_and_url_encoding_do_not_hide_secrets() {
        let fw = SecretFirewall::new().expect("compile firewall");
        for prefix in [
            "\u{1b}[01;31m\u{1b}[K",
            "\u{1b}[32m",
            r"\x1b[0m",
            r"\033[32m",
            "x%3D",
        ] {
            for secret in [github_token(), fake_aws_key()] {
                let out = fw.redact_text(&format!("{prefix}{secret}\u{1b}[m"));
                assert!(!out.contains(&secret), "{prefix:?}");
                assert!(out.starts_with(prefix));
            }
        }
    }

    #[test]
    fn objects_keyed_by_personal_data_stay_usable() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let text = r#"{"a@example.com":1,"b@example.com":2,"c@example.com":3}"#;
        assert_eq!(
            fw.redact_text(text),
            r#"{"[REDACTED:EMAIL]":1,"[REDACTED:EMAIL]#2":2,"[REDACTED:EMAIL]#3":3}"#
        );
        // A repeated key in nested JSON is reduced to the scanned copy.
        let doubled = format!(r#"{{"x":"{}","x":"a@example.com"}}"#, github_token());
        assert_eq!(fw.redact_text(&doubled), r#"{"x":"[REDACTED:EMAIL]"}"#);
        let hidden = format!(r#"{{"x":"{}","x":"safe"}}"#, github_token());
        assert_eq!(fw.redact_text(&hidden), r#"{"x":"safe"}"#);
    }

    #[test]
    fn covers_more_command_and_config_forms() {
        let fw = SecretFirewall::new().expect("compile firewall");
        for (text, secret) in [
            ("postgres://admin:84736251@db/x", "84736251"),
            ("curl https://x \\\n  -u admin:Hq7xLm2Zp9", "Hq7x"),
            ("curl -sSu admin:Hq7xLm2Zp9 https://x", "Hq7x"),
            ("Authorization: Token Hq7xLm2Zp9Kt", "Hq7x"),
            ("<password type=\"text\">Hq7xLm2Zp9</password>", "Hq7x"),
            (r#"{"name":"DB_PASSWORD","value":"Hq7xLm2Zp9"}"#, "Hq7x"),
        ] {
            assert!(!fw.redact_text(text).contains(secret), "{text}");
        }
        for text in [
            "systemctl status user@1000.service getty@tty1.service",
            "scores = q@k.transpose(-2,-1)",
            r#"{"id":4242424242424242}"#,
        ] {
            assert_eq!(fw.redact_text(text), text);
        }
    }

    #[test]
    fn signed_model_turns_stay_unchanged_but_everything_else_is_scanned() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let request = |block: Value| {
            json!({
                "system": "mail admin@example.com",
                "messages": [
                    {"role": "user", "content": format!("use {}", github_token())},
                    {"role": "assistant", "content": [
                        block,
                        {"type": "text", "text": "write to bob@example.com"},
                        {"type": "tool_use", "id": "t", "name": "Bash",
                         "input": {"password": "Hq7xLm2Zp9"}}
                    ]},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "t", "content": fake_aws_key()}
                    ]}
                ]
            })
        };
        let signed = request(json!({"type": "thinking", "thinking": "", "signature": "c2ln"}));
        let mut json = signed.clone();
        let raw = signed.to_string();
        let decision = fw.inspect_json(raw.as_bytes(), &mut json, FirewallMode::Redact);
        let FirewallDecision::Redacted { report, .. } = decision else {
            panic!("expected a redaction");
        };
        assert_eq!(report.total_matches, 3);
        assert_eq!(json["messages"][1], signed["messages"][1]);
        assert!(!json.to_string().contains(&github_token()));
        assert!(!json.to_string().contains(&fake_aws_key()));

        // An answer from before the first signature was redacted back then, so it still is.
        let mut json = signed.clone();
        let early = json!({"role": "assistant", "content": "write to eve@example.com"});
        if let Some(messages) = json["messages"].as_array_mut() {
            messages.insert(1, early);
        }
        let raw = json.to_string();
        fw.inspect_json(raw.as_bytes(), &mut json, FirewallMode::Redact);
        assert!(!json.to_string().contains("eve@example.com"));
        assert!(json.to_string().contains("bob@example.com"));

        // Without a signature the turn could have been written by anyone.
        let mut json = request(json!({"type": "thinking", "thinking": "", "signature": ""}));
        let raw = json.to_string();
        fw.inspect_json(raw.as_bytes(), &mut json, FirewallMode::Redact);
        assert!(!json.to_string().contains("bob@example.com"));
        assert!(!json.to_string().contains("Hq7xLm2Zp9"));
    }

    #[test]
    fn anthropic_mcp_credentials_are_forwarded_but_not_logged() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let request = json!({"mcp_servers": [{
            "type": "url", "name": "x", "url": "https://m/?api_key=Hq7xLm2Zp9Kt",
            "authorization_token": github_token()
        }]});
        let mut json = request.clone();
        let raw = request.to_string();
        let decision = fw.inspect_json(raw.as_bytes(), &mut json, FirewallMode::Redact);
        assert!(matches!(decision, FirewallDecision::Pass(_)));
        assert_eq!(json, request);
        hide_mcp_auth(&mut json);
        assert!(!json.to_string().contains("Hq7x"));
        assert!(!json.to_string().contains(&github_token()));
    }

    #[test]
    fn no_reply_addresses_are_not_personal() {
        let fw = SecretFirewall::new().expect("compile firewall");
        let text = "Co-Authored-By: Claude <noreply@anthropic.com>";
        assert_eq!(fw.redact_text(text), text);
    }
}
