use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Reasoning models can stay silent for minutes before a non-streaming answer.
const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 600;

/// Where Anthropic-format requests (`/v1/messages`) go unless configured otherwise.
const DEFAULT_ANTHROPIC_UPSTREAM: &str = "https://api.anthropic.com";

/// 32 MiB leaves room for several base64 images in one request.
const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Behavior of the outgoing secret/PII firewall for request bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirewallMode {
    /// Replace detected secrets/PII with `[REDACTED:<KIND>]` before forwarding.
    #[default]
    Redact,
    /// Reject requests containing secrets/PII with `400 Bad Request`.
    Block,
    /// Disable request body scanning.
    Off,
}

impl FirewallMode {
    /// Parse `SECRET_FIREWALL_MODE` (`redact` | `block` | `off`, case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "redact" => Ok(Self::Redact),
            "block" => Ok(Self::Block),
            "off" => Ok(Self::Off),
            other => Err(format!(
                "Invalid SECRET_FIREWALL_MODE '{other}': expected redact, block, or off"
            )),
        }
    }
}

/// Settings for the optional in-memory exact-match response cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    pub enabled: bool,
    pub ttl_secs: u64,
    pub max_entries: usize,
    pub max_body_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_secs: 300,
            max_entries: 256,
            max_body_bytes: 1_048_576, // 1 MiB
        }
    }
}

/// Runtime configuration loaded from environment variables (with safe defaults).
#[derive(Debug, Clone)]
pub struct Config {
    /// Local address where the proxy listens for incoming HTTP requests.
    pub bind_addr: SocketAddr,
    /// Validated base URL of the upstream OpenAI-compatible API (no trailing slash,
    /// no embedded credentials, no query string, no fragment).
    pub upstream_base_url: String,
    /// The same for requests in Anthropic's format (`/v1/messages`).
    pub anthropic_upstream_base_url: String,
    /// Path to the local SQLite telemetry database.
    pub db_path: PathBuf,
    /// Path to the TOML model pricing table.
    pub pricing_path: PathBuf,
    /// Secret/PII firewall mode (`redact`, `block`, or `off`).
    pub firewall_mode: FirewallMode,
    /// Optional daily UTC spend cap in USD (`None` = unlimited).
    pub daily_budget_usd: Option<f64>,
    /// Optional sliding-window rate limit in requests per minute (`None` = unlimited).
    pub rate_limit_rpm: Option<u32>,
    /// Exact-match non-streaming response cache settings (disabled by default).
    pub cache: CacheConfig,
    /// Opt-in prompt/response body persistence into SQLite (`false` by default).
    pub log_bodies: bool,
    /// Include the PII rules (email, SSN, card numbers) in the firewall.
    pub firewall_pii: bool,
    /// Longest silence tolerated from the upstream, both before and during a response.
    pub upstream_timeout_secs: u64,
    /// Largest accepted request body in bytes.
    pub max_request_body_bytes: usize,
    /// Ask upstream for token usage on streams when the client did not.
    pub inject_stream_usage: bool,
    /// With a daily budget set, reject models that have no price (they cannot be counted).
    pub block_unpriced_models: bool,
    /// Delete telemetry rows older than this many days (`None` = keep forever).
    pub log_retention_days: Option<u32>,
    /// Extra host names under which clients may reach a loopback-bound proxy.
    pub allowed_hosts: Vec<String>,
}

impl Config {
    /// Build configuration from the current process environment.
    pub fn from_env() -> Result<Self, String> {
        let raw_addr = env::var("PROXY_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let raw_upstream =
            env::var("UPSTREAM_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:9090".to_string());
        let db_path = env::var("DB_PATH").unwrap_or_else(|_| "rusty-llmproxy.db".to_string());
        let pricing_path = env::var("PRICING_PATH").unwrap_or_else(|_| "pricing.toml".to_string());
        let raw_mode = env::var("SECRET_FIREWALL_MODE").unwrap_or_else(|_| "redact".to_string());
        let firewall_mode = FirewallMode::parse(&raw_mode)?;
        let daily_budget_usd = parse_optional_budget(env::var("DAILY_BUDGET_USD").ok().as_deref())?;
        let rate_limit_rpm = parse_optional_rpm(env::var("RATE_LIMIT_RPM").ok().as_deref())?;

        let cache = CacheConfig {
            enabled: parse_bool_env("CACHE_ENABLED", env::var("CACHE_ENABLED").ok().as_deref())?,
            ttl_secs: parse_positive_u64(
                "CACHE_TTL_SECS",
                env::var("CACHE_TTL_SECS").ok().as_deref(),
                CacheConfig::default().ttl_secs,
            )?,
            max_entries: parse_positive_usize(
                "CACHE_MAX_ENTRIES",
                env::var("CACHE_MAX_ENTRIES").ok().as_deref(),
                CacheConfig::default().max_entries,
            )?,
            max_body_bytes: parse_positive_usize(
                "CACHE_MAX_BODY_BYTES",
                env::var("CACHE_MAX_BODY_BYTES").ok().as_deref(),
                CacheConfig::default().max_body_bytes,
            )?,
        };
        let log_bodies = parse_bool_env("LOG_BODIES", env::var("LOG_BODIES").ok().as_deref())?;
        let firewall_pii = parse_bool_env_or(
            "FIREWALL_PII",
            env::var("FIREWALL_PII").ok().as_deref(),
            true,
        )?;
        let upstream_timeout_secs = parse_positive_u64(
            "UPSTREAM_TIMEOUT_SECS",
            env::var("UPSTREAM_TIMEOUT_SECS").ok().as_deref(),
            DEFAULT_UPSTREAM_TIMEOUT_SECS,
        )?;
        let max_request_body_bytes = parse_positive_usize(
            "MAX_REQUEST_BODY_BYTES",
            env::var("MAX_REQUEST_BODY_BYTES").ok().as_deref(),
            DEFAULT_MAX_REQUEST_BODY_BYTES,
        )?;
        let inject_stream_usage = parse_bool_env_or(
            "INJECT_STREAM_USAGE",
            env::var("INJECT_STREAM_USAGE").ok().as_deref(),
            true,
        )?;
        let block_unpriced_models =
            parse_unpriced_policy(env::var("UNPRICED_MODELS").ok().as_deref())?;
        let log_retention_days =
            parse_optional_days(env::var("LOG_RETENTION_DAYS").ok().as_deref())?;

        let mut cfg = Self::parse_all(&raw_addr, &raw_upstream, db_path, pricing_path)?;
        if let Some(url) = env::var("ANTHROPIC_UPSTREAM_BASE_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
        {
            cfg.anthropic_upstream_base_url =
                parse_upstream_url("ANTHROPIC_UPSTREAM_BASE_URL", &url)?;
        }
        cfg.reject_loops()?;
        cfg.firewall_mode = firewall_mode;
        cfg.daily_budget_usd = daily_budget_usd;
        cfg.rate_limit_rpm = rate_limit_rpm;
        cfg.cache = cache;
        cfg.log_bodies = log_bodies;
        cfg.firewall_pii = firewall_pii;
        cfg.upstream_timeout_secs = upstream_timeout_secs;
        cfg.max_request_body_bytes = max_request_body_bytes;
        cfg.inject_stream_usage = inject_stream_usage;
        cfg.block_unpriced_models = block_unpriced_models;
        cfg.log_retention_days = log_retention_days;
        cfg.allowed_hosts = env::var("ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(normalize_host)
            .filter(|host| !host.is_empty())
            .collect();
        Ok(cfg)
    }

    /// Parse and validate bind address and upstream URL with default telemetry & policy settings.
    pub fn parse_values(raw_addr: &str, raw_upstream: &str) -> Result<Self, String> {
        Self::parse_all(
            raw_addr,
            raw_upstream,
            "rusty-llmproxy.db".to_string(),
            "pricing.toml".to_string(),
        )
    }

    /// Parse and validate core configuration fields with default policy, cache, and body-log settings.
    ///
    /// Rejects userinfo (`user:pass@`), query strings (`?api_key=...`), and fragments
    /// so secrets cannot leak into startup logs, `/healthz`, or malformed request URLs.
    /// Error messages intentionally avoid echoing the raw `UPSTREAM_BASE_URL` value.
    pub fn parse_all(
        raw_addr: &str,
        raw_upstream: &str,
        db_path: impl Into<PathBuf>,
        pricing_path: impl Into<PathBuf>,
    ) -> Result<Self, String> {
        let bind_addr = raw_addr
            .parse::<SocketAddr>()
            .map_err(|err| format!("Invalid PROXY_BIND_ADDR '{raw_addr}': {err}"))?;

        let upstream_base_url = parse_upstream_url("UPSTREAM_BASE_URL", raw_upstream)?;

        Ok(Self {
            bind_addr,
            upstream_base_url,
            anthropic_upstream_base_url: DEFAULT_ANTHROPIC_UPSTREAM.to_string(),
            db_path: db_path.into(),
            pricing_path: pricing_path.into(),
            firewall_mode: FirewallMode::default(),
            daily_budget_usd: None,
            rate_limit_rpm: None,
            cache: CacheConfig::default(),
            log_bodies: false,
            firewall_pii: true,
            upstream_timeout_secs: DEFAULT_UPSTREAM_TIMEOUT_SECS,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            inject_stream_usage: true,
            block_unpriced_models: true,
            log_retention_days: None,
            allowed_hosts: Vec::new(),
        })
    }

    /// A proxy that is its own upstream would call itself until it runs out of connections.
    fn reject_loops(&self) -> Result<(), String> {
        let upstreams = [
            ("UPSTREAM_BASE_URL", &self.upstream_base_url),
            (
                "ANTHROPIC_UPSTREAM_BASE_URL",
                &self.anthropic_upstream_base_url,
            ),
        ];
        for (name, url) in upstreams {
            let Ok(url) = reqwest::Url::parse(url) else {
                continue;
            };
            let host = url.host_str().unwrap_or_default();
            let is_this_machine = host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback() || ip == self.bind_addr.ip());
            if is_this_machine && url.port_or_known_default() == Some(self.bind_addr.port()) {
                return Err(format!("Invalid {name}: it points at this proxy itself"));
            }
        }
        Ok(())
    }
}

/// Validate the base URL in the environment variable `name`, without repeating its value in
/// error messages.
fn parse_upstream_url(name: &str, raw: &str) -> Result<String, String> {
    let invalid = |reason: &str| Err(format!("Invalid {name}: {reason}"));
    let Ok(parsed) = reqwest::Url::parse(raw.trim()) else {
        return invalid("could not parse as a URL");
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return invalid("scheme must be http:// or https://");
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return invalid("host must not be empty");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return invalid("must not contain embedded credentials");
    }
    if parsed.query().is_some() {
        return invalid("must not contain a query string");
    }
    if parsed.fragment().is_some() {
        return invalid("must not contain a fragment");
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Parse optional `DAILY_BUDGET_USD`; empty/unset means unlimited.
pub fn parse_optional_budget(raw: Option<&str>) -> Result<Option<f64>, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let val = text
        .parse::<f64>()
        .map_err(|_| format!("Invalid DAILY_BUDGET_USD '{text}': must be a number"))?;
    if !val.is_finite() || val < 0.0 {
        return Err(format!(
            "Invalid DAILY_BUDGET_USD '{text}': must be finite and >= 0"
        ));
    }
    Ok(Some(val))
}

/// Parse optional `RATE_LIMIT_RPM`; empty/unset means unlimited.
pub fn parse_optional_rpm(raw: Option<&str>) -> Result<Option<u32>, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let val = text
        .parse::<u32>()
        .map_err(|_| format!("Invalid RATE_LIMIT_RPM '{text}': must be a positive integer"))?;
    if val == 0 {
        return Err("Invalid RATE_LIMIT_RPM '0': must be >= 1 (or unset to disable)".to_string());
    }
    Ok(Some(val))
}

/// Parse a boolean env var (`true/1/yes/on` vs `false/0/no/off`); defaults to `false`.
pub fn parse_bool_env(name: &str, raw: Option<&str>) -> Result<bool, String> {
    parse_bool_env_or(name, raw, false)
}

/// Parse a boolean env var, using `default` when it is unset or empty.
pub fn parse_bool_env_or(name: &str, raw: Option<&str>, default: bool) -> Result<bool, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    match text.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!(
            "Invalid {name} '{other}': expected true/false (or 1/0)"
        )),
    }
}

/// Parse `UNPRICED_MODELS` (`block` default | `allow`) into "should block".
pub fn parse_unpriced_policy(raw: Option<&str>) -> Result<bool, String> {
    match raw
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "block" => Ok(true),
        "allow" => Ok(false),
        other => Err(format!(
            "Invalid UNPRICED_MODELS '{other}': expected block or allow"
        )),
    }
}

/// Reduce an `ALLOWED_HOSTS` entry to its host name, accepting `https://name:443/` as well.
fn normalize_host(raw: &str) -> String {
    let host = raw.trim().to_ascii_lowercase();
    let host = host
        .split_once("://")
        .map_or(host.as_str(), |(_, rest)| rest);
    let host = host.trim_end_matches('/');
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name.to_string(),
        _ => host.to_string(),
    }
}

/// Parse optional `LOG_RETENTION_DAYS`; empty/unset means rows are kept forever.
pub fn parse_optional_days(raw: Option<&str>) -> Result<Option<u32>, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match text.parse::<u32>() {
        Ok(days) if days > 0 => Ok(Some(days)),
        _ => Err(format!(
            "Invalid LOG_RETENTION_DAYS '{text}': must be a positive integer (or unset)"
        )),
    }
}

fn parse_positive_u64(name: &str, raw: Option<&str>, default: u64) -> Result<u64, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    let val = text
        .parse::<u64>()
        .map_err(|_| format!("Invalid {name} '{text}': must be a positive integer"))?;
    if val == 0 {
        return Err(format!("Invalid {name} '0': must be >= 1"));
    }
    Ok(val)
}

fn parse_positive_usize(name: &str, raw: Option<&str>, default: usize) -> Result<usize, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    let val = text
        .parse::<usize>()
        .map_err(|_| format!("Invalid {name} '{text}': must be a positive integer"))?;
    if val == 0 {
        return Err(format!("Invalid {name} '0': must be >= 1"));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_trims_trailing_slash() {
        let cfg = Config::parse_values("127.0.0.1:8080", "http://127.0.0.1:9090/")
            .expect("valid config should parse");
        assert_eq!(cfg.bind_addr.port(), 8080);
        assert_eq!(cfg.upstream_base_url, "http://127.0.0.1:9090");
        assert_eq!(cfg.firewall_mode, FirewallMode::Redact);
        assert_eq!(cfg.daily_budget_usd, None);
        assert_eq!(cfg.rate_limit_rpm, None);
        assert!(!cfg.cache.enabled);
        assert!(!cfg.log_bodies);

        let cfg_with_path = Config::parse_values(
            "127.0.0.1:8080",
            "https://generativelanguage.googleapis.com/v1beta/openai/",
        )
        .expect("valid config with path prefix should parse");
        assert_eq!(
            cfg_with_path.upstream_base_url,
            "https://generativelanguage.googleapis.com/v1beta/openai"
        );
    }

    #[test]
    fn rejects_invalid_upstream_scheme() {
        let err = Config::parse_values("127.0.0.1:8080", "ftp://example.com")
            .expect_err("non-http scheme must be rejected");
        assert!(err.contains("UPSTREAM_BASE_URL"));
    }

    #[test]
    fn rejects_empty_host_and_malformed_urls() {
        for bad in ["http://", "https://", "http://127.0.0.1:99999", "not-a-url"] {
            let err = Config::parse_values("127.0.0.1:8080", bad)
                .expect_err("malformed upstream URL must be rejected");
            assert!(err.contains("UPSTREAM_BASE_URL"));
        }
    }

    #[test]
    fn normalizes_uppercase_scheme_and_ipv6_hosts() {
        let upper = Config::parse_values("127.0.0.1:8080", "HTTP://EXAMPLE.COM:8080/v1///")
            .expect("uppercase scheme should normalize");
        assert_eq!(upper.upstream_base_url, "http://example.com:8080/v1");

        let ipv6 = Config::parse_values("127.0.0.1:8080", "http://[::1]:9090/")
            .expect("IPv6 host should parse");
        assert_eq!(ipv6.upstream_base_url, "http://[::1]:9090");
    }

    #[test]
    fn rejects_credentials_query_and_fragment_without_leaking_secrets() {
        for bad in [
            "http://fakeuser@127.0.0.1:9090",
            "http://:fakepass@127.0.0.1:9090",
            "http://fakeuser:fakepass@127.0.0.1:9090",
            "http://127.0.0.1:9090?api_key=sk-test-fake-0000",
            "http://127.0.0.1:9090?",
            "http://127.0.0.1:9090#secret",
            "http://127.0.0.1:9090#",
        ] {
            let err = Config::parse_values("127.0.0.1:8080", bad)
                .expect_err("unsafe upstream URL must be rejected");
            assert!(!err.contains("fakepass"), "leaked password for {bad}");
            assert!(!err.contains("fakeuser"), "leaked username for {bad}");
            assert!(!err.contains("sk-test-fake-0000"), "leaked key for {bad}");
            assert!(!err.contains("secret"), "leaked fragment for {bad}");
        }
    }

    #[test]
    fn rejects_invalid_bind_addr() {
        let err = Config::parse_values("not-an-addr", "http://127.0.0.1:9090")
            .expect_err("invalid socket addr must be rejected");
        assert!(err.contains("PROXY_BIND_ADDR"));
    }

    #[test]
    fn parses_phase3_and_phase4_policy_flags() {
        assert_eq!(
            FirewallMode::parse("REDACT").ok(),
            Some(FirewallMode::Redact)
        );
        assert_eq!(FirewallMode::parse("block").ok(), Some(FirewallMode::Block));
        assert_eq!(FirewallMode::parse(" off ").ok(), Some(FirewallMode::Off));
        assert!(FirewallMode::parse("warn").is_err());

        assert_eq!(parse_optional_budget(None).ok(), Some(None));
        assert_eq!(parse_optional_budget(Some("  ")).ok(), Some(None));
        assert_eq!(parse_optional_budget(Some("0")).ok(), Some(Some(0.0)));
        assert_eq!(parse_optional_budget(Some("2.50")).ok(), Some(Some(2.5)));
        assert!(parse_optional_budget(Some("-1")).is_err());
        assert!(parse_optional_budget(Some("nan")).is_err());
        assert!(parse_optional_budget(Some("inf")).is_err());

        assert_eq!(parse_optional_rpm(None).ok(), Some(None));
        assert_eq!(parse_optional_rpm(Some("")).ok(), Some(None));
        assert_eq!(parse_optional_rpm(Some("60")).ok(), Some(Some(60)));
        assert!(parse_optional_rpm(Some("0")).is_err());
        assert!(parse_optional_rpm(Some("abc")).is_err());

        assert_eq!(parse_bool_env("CACHE_ENABLED", None).ok(), Some(false));
        assert_eq!(
            parse_bool_env("CACHE_ENABLED", Some("true")).ok(),
            Some(true)
        );
        assert_eq!(parse_bool_env("CACHE_ENABLED", Some("1")).ok(), Some(true));
        assert_eq!(parse_bool_env("LOG_BODIES", Some("off")).ok(), Some(false));
        assert!(parse_bool_env("LOG_BODIES", Some("maybe")).is_err());
        assert_eq!(
            parse_positive_u64("CACHE_TTL_SECS", Some("60"), 300).ok(),
            Some(60)
        );
        assert!(parse_positive_u64("CACHE_TTL_SECS", Some("0"), 300).is_err());
        assert!(parse_positive_usize("CACHE_MAX_ENTRIES", Some("0"), 256).is_err());
    }

    #[test]
    fn parses_policy_flags_and_rejects_typos() {
        for upstream in ["http://localhost:8080/v1", "http://127.0.0.1:8080"] {
            let config = Config::parse_values("127.0.0.1:8080", upstream).expect("valid");
            assert!(config.reject_loops().is_err());
        }
        let config = Config::parse_values("127.0.0.1:8080", "http://127.0.0.1:11434");
        assert!(config.expect("valid").reject_loops().is_ok());
        for entry in ["proxy.lan", " Proxy.lan:443", "https://proxy.lan:443/"] {
            assert_eq!(normalize_host(entry), "proxy.lan");
        }
        assert_eq!(parse_unpriced_policy(None), Ok(true));
        assert_eq!(parse_unpriced_policy(Some("Allow")), Ok(false));
        assert!(parse_unpriced_policy(Some("alow")).is_err());
        assert_eq!(parse_optional_days(Some("")), Ok(None));
        assert_eq!(parse_optional_days(Some("30")), Ok(Some(30)));
        assert!(parse_optional_days(Some("0")).is_err());
        assert_eq!(parse_bool_env_or("X", None, true), Ok(true));
        assert_eq!(parse_bool_env_or("X", Some("off"), true), Ok(false));
    }
}
