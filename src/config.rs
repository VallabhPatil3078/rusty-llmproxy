use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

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

        let mut cfg = Self::parse_all(&raw_addr, &raw_upstream, db_path, pricing_path)?;
        cfg.firewall_mode = firewall_mode;
        cfg.daily_budget_usd = daily_budget_usd;
        cfg.rate_limit_rpm = rate_limit_rpm;
        cfg.cache = cache;
        cfg.log_bodies = log_bodies;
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

        let parsed = reqwest::Url::parse(raw_upstream.trim())
            .map_err(|_| "Invalid UPSTREAM_BASE_URL: could not parse as a URL".to_string())?;

        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(
                "Invalid UPSTREAM_BASE_URL: scheme must be http:// or https://".to_string(),
            );
        }

        if parsed.host_str().is_none_or(str::is_empty) {
            return Err("Invalid UPSTREAM_BASE_URL: host must not be empty".to_string());
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(
                "Invalid UPSTREAM_BASE_URL: must not contain embedded credentials".to_string(),
            );
        }

        if parsed.query().is_some() {
            return Err("Invalid UPSTREAM_BASE_URL: must not contain a query string".to_string());
        }

        if parsed.fragment().is_some() {
            return Err("Invalid UPSTREAM_BASE_URL: must not contain a fragment".to_string());
        }

        let upstream_base_url = parsed.as_str().trim_end_matches('/').to_string();

        Ok(Self {
            bind_addr,
            upstream_base_url,
            db_path: db_path.into(),
            pricing_path: pricing_path.into(),
            firewall_mode: FirewallMode::default(),
            daily_budget_usd: None,
            rate_limit_rpm: None,
            cache: CacheConfig::default(),
            log_bodies: false,
        })
    }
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
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    match text.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!(
            "Invalid {name} '{other}': expected true/false (or 1/0)"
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
}
