//! Finds secrets that are only recognizable by the name next to them, such as
//! `db_password = "..."`, `--token ...` or the JSON pair `"api_key": "..."`.

use regex::Regex;

/// Names that usually hold a credential, in `snake_case`, `kebab-case` or `camelCase`.
const SENSITIVE_NAME: &str = r"(?:password|passwd|passphrase|pwd|token|(?:secret|credential|(?:api|access|private|secret|account|encryption|auth)[_-]?key)s?)";

/// Optional rest of such a name, as in `DB_PASSWORD_PROD`, `API_KEY_2` or `SECRET_KEY_BASE`.
const NAME_SUFFIX: &str = r"(?P<suffix>[0-9]{0,3}(?:[_-][A-Za-z0-9]{1,16}){0,3})";

/// The most text there can be between a name and its value.
const MAX_ASSIGNMENT_BYTES: usize = 600;

/// Last name parts that describe a credential instead of holding one (`token_count`).
const HARMLESS_SUFFIXES: [&str; 24] = [
    "count", "type", "name", "url", "uri", "id", "ids", "file", "path", "dir", "endpoint",
    "length", "limit", "limits", "usage", "field", "policy", "env", "var", "ref", "arn", "version",
    "at", "details",
];

/// How much of a value is examined to decide whether it is a secret. Bounding this keeps
/// hostile input such as `password=password=...` from causing quadratic work.
const MAX_JUDGED_BYTES: usize = 512;

/// Searching happens in two steps to stay fast on large source files: `name` finds
/// candidates in the whole text, and the detailed patterns only look at what follows one.
pub struct CredentialFinder {
    name: Regex,
    /// From the end of the name up to where the value starts, for `name = value`.
    assignment: Regex,
    /// The same for `--name value`.
    flag_value: Regex,
    /// A JSON key that ends in a sensitive name.
    key: Regex,
}

impl CredentialFinder {
    pub fn new() -> Result<Self, String> {
        let quotes = r#"[\\"'`]{0,16}"#;
        let space = r"[ \t]{0,80}";
        // `: str =` and `: string =` are type annotations in Python, TypeScript and Rust.
        // `, "x"`, `|| "x"` and `?? "x"` are defaults, as in `getenv("API_KEY", "x")`.
        // `name: API_KEY` followed by `value: x` is how Kubernetes writes variables.
        let separator = format!(
            r"(?:(?P<fallback>,|\|\||\?\?)|,?\s{{0,80}}{quotes}\bvalue{quotes}{space}:|:[ \t]*&?[A-Za-z_][A-Za-z0-9_<>\[\]|. ]{{0,30}}=|=>|:=|={{1,3}}|:)"
        );
        // String prefixes and wrappers: `b"x"`, `Some("x")`, `String::from("x")`.
        let open = format!(r#"(?:(?:Some\(|String::from\(|[bru]{{1,2}})[\\"'`]{{1,16}}|{quotes})"#);
        let compile = |pattern: String| {
            Regex::new(&pattern).map_err(|err| format!("Failed to compile credential rule: {err}"))
        };
        Ok(Self {
            name: compile(format!("(?i){SENSITIVE_NAME}"))?,
            assignment: compile(format!(
                r"(?i)^{NAME_SUFFIX}{quotes}\]?{space}{separator}{space}(?:\\\r?\n{space})?{open}"
            ))?,
            flag_value: compile(format!(r"^{NAME_SUFFIX}[ \t]+{quotes}"))?,
            key: compile(format!(r"(?i){SENSITIVE_NAME}{NAME_SUFFIX}$"))?,
        })
    }

    /// Byte ranges of all assigned secrets in `text`, in order.
    pub fn find(&self, text: &str) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let mut from = 0;
        while let Some(name) = self.name.find_at(text, from) {
            // Continue right after the name if nothing is found, because a rejected
            // value may itself contain the next assignment.
            from = name.end();
            let mut window_end = text.len().min(name.end() + MAX_ASSIGNMENT_BYTES);
            while !text.is_char_boundary(window_end) {
                window_end -= 1;
            }
            let after = &text[name.end()..window_end];
            let is_flag = is_command_line_flag(&text[..name.start()]);
            let caps = self
                .assignment
                .captures(after)
                .or_else(|| self.flag_value.captures(after).filter(|_| is_flag));
            let Some(caps) = caps else { continue };
            if is_page_token(&text[..name.start()]) || has_harmless_suffix(&caps["suffix"]) {
                continue;
            }
            let matched = &caps[0];
            let value_start = name.end() + matched.len();
            let context = Context {
                needs_quotes: caps.name("fallback").is_some(),
                may_be_variable: may_be_variable(name.as_str(), &matched[caps["suffix"].len()..]),
            };
            if let Some(end) = secret_value_end(text, value_start, &context) {
                ranges.push((value_start, end));
                from = end;
            }
        }
        ranges
    }

    /// Whether a JSON key says that its value is a credential.
    pub fn is_sensitive_key(&self, key: &str) -> bool {
        // Keys are short; a long string that merely ends in "token" is not a name.
        key.len() <= 100
            && self.key.captures(key).is_some_and(|caps| {
                let start = caps.get(0).map_or(0, |m| m.start());
                !is_page_token(&key[..start]) && !has_harmless_suffix(&caps["suffix"])
            })
    }
}

fn has_harmless_suffix(suffix: &str) -> bool {
    suffix
        .rsplit(['_', '-'])
        .next()
        .is_some_and(|last| HARMLESS_SUFFIXES.contains(&last.to_ascii_lowercase().as_str()))
}

/// `next_page_token` and `nextPageToken` are cursors that clients must send back unchanged.
fn is_page_token(before_name: &str) -> bool {
    let before = before_name.trim_end_matches(['_', '-']).as_bytes();
    before.len() >= 4 && before[before.len() - 4..].eq_ignore_ascii_case(b"page")
}

/// Whether `before_name` ends in `--` or `--some-prefix-`.
fn is_command_line_flag(before_name: &str) -> bool {
    let bytes = before_name.as_bytes();
    let recent = &bytes[bytes.len().saturating_sub(40)..];
    let start = recent
        .iter()
        .rposition(|b| !b.is_ascii_alphanumeric() && *b != b'-')
        .map_or(0, |i| i + 1);
    recent[start..].starts_with(b"--") && recent.ends_with(b"-")
}

/// What the text around a value says about it.
struct Context {
    /// Only a quoted value makes sense here, as in `getenv("API_KEY", "default")`.
    needs_quotes: bool,
    /// The value could be the name of a variable or type rather than a literal.
    may_be_variable: bool,
}

/// `token = auth2_token` and `token: Auth0Token` are code, while `TOKEN=auth2_token` is a
/// line of an `.env` file, and YAML such as `password: someWord1` holds a real password.
fn may_be_variable(name: &str, separator: &str) -> bool {
    let is_password = name.to_ascii_lowercase().starts_with("pass");
    let is_spaced_assignment = separator.contains('=') && separator.contains([' ', '\t']);
    let is_type_or_field = separator.contains(':') && !separator.contains('=') && !is_password;
    is_spaced_assignment || is_type_or_field
}

/// If a secret starts at `start`, return where it ends.
fn secret_value_end(text: &str, start: usize, context: &Context) -> Option<usize> {
    let before = &text.as_bytes()[..start];
    if let Some(quote) = before.last().filter(|b| b"\"'`".contains(b)) {
        // Two quotes in a row are an empty string (three open a Python docstring).
        let quotes_before = before
            .iter()
            .rev()
            .filter(|&&b| b != b'\\')
            .take(3)
            .take_while(|b| *b == quote)
            .count();
        if quotes_before == 2 {
            return None;
        }
        let escapes = count_trailing_backslashes(&before[..start - 1]);
        if let Some(end) = closing_quote(text, start, *quote, escapes) {
            return is_secret_value(prefix(&text[start..end])).then_some(end);
        }
    }

    // `token == expected1` compares variables; only a quoted literal is interesting there.
    if context.needs_quotes || text[..start].trim_end().ends_with("==") {
        return None;
    }
    // Judge a bounded part first; only an accepted secret is followed to its real end.
    let judged_end = unquoted_end(text, start, start + MAX_JUDGED_BYTES);
    let value = prefix(&text[start..judged_end]);
    (is_secret_value(value) && !looks_like_code(value, context.may_be_variable))
        .then(|| unquoted_end(text, start, text.len()))
}

/// Find the matching quote on the same line. `escapes` is the number of backslashes the
/// opening quote had, so `\"` inside nested JSON ends at the next `\"`.
fn closing_quote(text: &str, start: usize, quote: u8, escapes: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let limit = bytes.len().min(start + 8 * MAX_JUDGED_BYTES);
    for i in start..limit {
        if bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == quote {
            let backslashes = count_trailing_backslashes(&bytes[start..i]);
            if backslashes <= escapes {
                return Some(i - backslashes);
            }
        }
    }
    None
}

fn count_trailing_backslashes(bytes: &[u8]) -> usize {
    bytes.iter().rev().take_while(|&&b| b == b'\\').count()
}

/// End of an unquoted value. `,`, `;` and `&` only end it when a new item follows, because
/// they are also valid inside passwords.
fn unquoted_end(text: &str, start: usize, limit: usize) -> usize {
    let bytes = text.as_bytes();
    let limit = limit.min(bytes.len());
    let mut end = start;
    while end < limit {
        let ends_here = match bytes[end] {
            b'"' | b'\'' | b'`' | b'\\' | b'<' | b'>' => true,
            b',' | b';' | b'&' => starts_new_item(&bytes[end + 1..]),
            b => b.is_ascii_whitespace(),
        };
        if ends_here {
            break;
        }
        end += 1;
    }
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    // Closing brackets belong to the surrounding text: `connect(password=abc12345)`.
    // Brackets opened inside the value stay: `${DB_PASS2}`.
    while let Some((open, close)) = [(b'(', b')'), (b'[', b']'), (b'{', b'}')]
        .into_iter()
        .find(|(_, close)| end > start && bytes[end - 1] == *close)
    {
        let count = |wanted: u8| bytes[start..end].iter().filter(|&&b| b == wanted).count();
        if count(close) <= count(open) || end - start > MAX_JUDGED_BYTES {
            break;
        }
        end -= 1;
    }
    end
}

/// Nothing, whitespace, or `name=` / `name:`.
fn starts_new_item(rest: &[u8]) -> bool {
    let name = rest
        .iter()
        .take(64)
        .take_while(|b| b.is_ascii_alphanumeric() || b"_-. ".contains(b))
        .count();
    match rest.first() {
        None => true,
        Some(b) if b.is_ascii_whitespace() || b"\"'`\\".contains(b) => true,
        _ => name > 0 && matches!(rest.get(name), Some(b'=' | b':')),
    }
}

/// At most `MAX_JUDGED_BYTES` of `value`, cut at a character boundary.
fn prefix(value: &str) -> &str {
    let mut end = value.len().min(MAX_JUDGED_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// A word of 8+ characters with a letter and a digit that is not a placeholder or a path.
pub fn is_secret_value(value: &str) -> bool {
    // Prose such as "at least 8 characters" has digits and letters, but in separate words.
    value.split_whitespace().any(|word| {
        word.len() >= 8
            && word.bytes().any(|b| b.is_ascii_alphabetic())
            && word.bytes().any(|b| b.is_ascii_digit())
    }) && !is_placeholder(value)
        && !is_file_path(value)
}

/// `/home/dev/project2`, `~/keys/id1.pem`, `C:\\keys\\id1.pem`, `projects/12/secrets/db/versions/1`.
fn is_file_path(value: &str) -> bool {
    let value = value.trim();
    let bytes = value.as_bytes();
    let is_windows_path =
        matches!(bytes, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic());
    let slashes = bytes.iter().filter(|&&b| b == b'/').count();
    // `+` and `=` are common in base64, which may contain slashes too, but not in paths.
    if slashes == 0 || value.contains(['+', '=']) {
        return is_windows_path;
    }
    let is_rooted = ["~/", "./", "../"]
        .iter()
        .any(|start| value.starts_with(start))
        || (value.starts_with('/') && slashes >= 2);
    is_windows_path || is_rooted || (slashes >= 2 && reads_like_words(value))
}

/// Whether every part of `text` looks like a name a person chose (`auth2_token`, `sha256`,
/// `Auth0Token`, `v2`, `123`) rather than random characters (`Hq7xLm2`, `s3cr3t`).
fn reads_like_words(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .all(|part| {
            let bytes = part.as_bytes();
            if bytes.iter().all(u8::is_ascii_digit) || (bytes.len() <= 3 && !part.is_empty()) {
                return true;
            }
            // Split into letter groups (at digits and before capitals) and digit groups.
            let (mut digit_groups, mut start) = (0, 0);
            for end in 1..=bytes.len() {
                let boundary = end == bytes.len()
                    || bytes[end].is_ascii_digit() != bytes[end - 1].is_ascii_digit()
                    || (bytes[end].is_ascii_uppercase() && bytes[end - 1].is_ascii_lowercase());
                if !boundary {
                    continue;
                }
                let length = end - start;
                if bytes[start].is_ascii_digit() {
                    digit_groups += 1;
                    if length > 4 || digit_groups > 2 {
                        return false;
                    }
                } else if length < 2 {
                    return false;
                }
                start = end;
            }
            true
        })
}

/// Template variables, references to a secret store, and "fill this in" values.
pub fn is_placeholder(value: &str) -> bool {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    let starts = |options: &[&str]| options.iter().any(|start| lower.starts_with(start));

    let is_template = starts(&["${", "$(", "{{", "[redacted"]);
    let is_wrapped = [("{", "}"), ("<", ">"), ("[", "]"), ("%", "%")]
        .iter()
        .any(|(open, close)| value.starts_with(open) && value.ends_with(close));
    let is_reference = starts(&["http://", "https://", "file://", "op://", "vault:", "arn:"]);
    let is_fill_in = starts(&["your_", "your-", "my_", "my-", "changeme", "placeholder"]);
    let is_masked = value.bytes().all(|b| b"*x.X".contains(&b));
    // `$DB_PASS2` and `$pass1` are variables. A digit in the middle of a lower-case word, as
    // in `$uper5ecret`, or mixed case and digits point to a password.
    let is_shell_variable = value.strip_prefix('$').is_some_and(|name| {
        let is_name = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let is_constant = !name.bytes().any(|b| b.is_ascii_lowercase());
        let digits_at_end = !name
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .contains(|c: char| c.is_ascii_digit());
        is_name && (is_constant || (digits_at_end && reads_like_words(name)))
    });

    is_template
        || is_reference
        || is_masked
        || is_shell_variable
        || ((is_wrapped || is_fill_in) && reads_like_words(value))
}

/// Tell `password = config.v2.password`, `= getSecret2(...)` and `= auth2_token` apart
/// from unquoted literals as found in `.env` files.
fn looks_like_code(value: &str, may_be_variable: bool) -> bool {
    let value = value
        .trim_start_matches(['&', '*', '!'])
        .trim_end_matches(['!', '?', ',', ';', ':'])
        .replace("?.", ".")
        .replace("::", ".");
    let is_identifier = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && reads_like_words(s)
    };
    let is_path = |s: &str| s.split('.').all(is_identifier);
    if let Some(open) = value.find(['(', '[', '{']) {
        let callee = value[..open].trim_end_matches(['!', '.']);
        return callee.len() >= 3 && is_path(callee);
    }
    if value.contains('.') {
        return is_path(&value);
    }
    // One plain word such as `hunter2` is a literal; `auth2_token` and `maxRetries2` are
    // built like names in code.
    let has_inner_capital = value
        .as_bytes()
        .windows(2)
        .any(|pair| !pair[0].is_ascii_uppercase() && pair[1].is_ascii_uppercase());
    may_be_variable && (value.contains('_') || has_inner_capital) && is_identifier(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> String {
        let finder = CredentialFinder::new().expect("compile");
        let mut out = text.to_string();
        for (start, end) in finder.find(text).into_iter().rev() {
            out.replace_range(start..end, "#");
        }
        out
    }

    #[test]
    fn finds_assigned_secrets_completely() {
        for (text, expected) in [
            (
                "password        = \"Hq7xLm2Zp9Kt\"",
                "password        = \"#\"",
            ),
            ("api_key:      Hq7xLm2Zp9Kt", "api_key:      #"),
            (
                "const apiKey: string = \"Hq7xLm2Zp9Kt\";",
                "const apiKey: string = \"#\";",
            ),
            ("password: str = 'Hq7xLm2Zp9Kt'", "password: str = '#'"),
            ("password=\"$Hq7xLm2Zp9Kt\"", "password=\"#\""),
            ("password=\"%Hq7xLm2Zp9Kt\"", "password=\"#\""),
            (
                "?token=$TOKEN&api_key=Hq7xLm2Zp9Kt&x=1",
                "?token=$TOKEN&api_key=#&x=1",
            ),
            ("password=\"Hq7xLm2Zp,9KtTail77\"", "password=\"#\""),
            ("password=\"Hq7(xLm2Zp9Kt\"", "password=\"#\""),
            ("password=\"a1b2://c3d4e5\"", "password=\"#\""),
            ("DB_PASSWORD_PROD=Hq7x,Lm2Zp9Kt", "DB_PASSWORD_PROD=#"),
            ("API_KEY_2=Hq7xLm2Zp9Kt", "API_KEY_2=#"),
            ("SECRET_KEY_BASE=Hq7xLm2Zp9Kt", "SECRET_KEY_BASE=#"),
            (
                "mysql --password Hq7xLm2Zp9Kt -h db",
                "mysql --password # -h db",
            ),
            (
                "tool --db-password 'Hq7xLm2Zp9Kt'",
                "tool --db-password '#'",
            ),
            ("connect(password=Hq7xLm2Zp9Kt)", "connect(password=#)"),
            ("Password=Hq7xLm2Zp9Kt;Server=db", "Password=#;Server=db"),
            (
                "password = \\\n    \"Hq7xLm2Zp9Kt\"",
                "password = \\\n    \"#\"",
            ),
            (
                r#"{\"password\": \"Hq7xLm2Zp9Kt\"}"#,
                r##"{\"password\": \"#\"}"##,
            ),
            (
                "DISCORD_TOKEN=MTk4NjIyNDgzNDcx.Cl2FMQ.ZnCjm1XVW7vRze4b",
                "DISCORD_TOKEN=#",
            ),
            ("token: hvs.CAESIJx8Kq2Lm9", "token: #"),
            ("password=\"my-s3cr3t-p4ssw0rd\"", "password=\"#\""),
            ("DB_PASSWORD=my_Hq7xLm2Zp9", "DB_PASSWORD=#"),
            ("password=\"changeme-Hq7xLm2\"", "password=\"#\""),
            ("password=\"$uper5ecretpw\"", "password=\"#\""),
            ("password=\"[Hq7xLm2Zp9]\"", "password=\"#\""),
            ("DB_PASSWORD=correct_horse7_battery", "DB_PASSWORD=#"),
            (
                "getenv(\"DB_PASSWORD\", \"Hq7xLm2Zp9\")",
                "getenv(\"DB_PASSWORD\", \"#\")",
            ),
            (
                "process.env.API_KEY || 'Hq7xLm2Zp9'",
                "process.env.API_KEY || '#'",
            ),
            (
                "environ[\"API_KEY\"] = \"Hq7xLm2Zp9\"",
                "environ[\"API_KEY\"] = \"#\"",
            ),
            ("SECRET_KEY = b\"Hq7xLm2Zp9\"", "SECRET_KEY = b\"#\""),
            ("token: Some(\"Hq7xLm2Zp9\")", "token: Some(\"#\")"),
            (
                "- name: DB_PASSWORD\n  value: Hq7xLm2Zp9",
                "- name: DB_PASSWORD\n  value: #",
            ),
            (r#"{"password":"ab\"cd1234ef"}"#, r##"{"password":"#"}"##),
        ] {
            assert_eq!(redact(text), expected);
        }
    }

    #[test]
    fn leaves_code_placeholders_and_prose_alone() {
        for text in [
            "password = user2.get_password()",
            "access_token=os.environ['TOKEN2']",
            "token=${{ secrets.GH_TOKEN2 }}",
            "token = auth2_token",
            "if token == b64_value2:",
            "api_key=YOUR_API_KEY_1",
            "password: 8-32 characters, 1 digit",
            "next_page_token=abc12345",
            r#"{"nextPageToken": "abc12345"}"#,
            "PWD=/home/dev/project2",
            "OLDPWD=/home/dev/MyProject2/src",
            "private_key = /etc/ssl/server1.pem",
            "secretKey: /run/secrets/db1.key",
            "secret: projects/123/secrets/foo/versions/1",
            r#""private_key": "C:\\keys\\server1.pem""#,
            "apiKey: process.env.OPENAI_KEY_2!,",
            "token: this.oauth2?.accessToken",
            "token = &config2.token_value",
            "token: Auth0Token",
            "Total tokens: 12,345/200,000k",
            "{ token: '', retries: maxRetries2, name: 'x' }",
            "{ \"token\": \"\", \"retries\": \"abc12345\" }",
            "api_key=your-api-key-1",
            "token_count: 12ab34cd56",
            "secret_name=db-main-2024",
            "password_file=/run/secrets/db1",
            "password=${DB_PASS2}",
            "secret = sha256_hex(x)",
            "password: \"Must contain at least 8 characters\"",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn hostile_repetition_scales_linearly() {
        let finder = CredentialFinder::new().expect("compile");
        let time = |unit: &str, bytes: usize| {
            let text = unit.repeat(bytes / unit.len());
            let started = std::time::Instant::now();
            finder.find(&text);
            started.elapsed().as_secs_f64()
        };
        for unit in [
            "password=",
            "password=\"",
            "token:",
            "--token ",
            "secret='a1",
        ] {
            let (small, large) = (time(unit, 10_000), time(unit, 80_000));
            // Eight times the input: linear is 8x, quadratic would be 64x.
            assert!(large < small * 30.0 + 0.05, "{unit}: {small}s -> {large}s");
        }
    }
}
