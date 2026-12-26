use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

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
}

impl Config {
    /// Build configuration from the current process environment.
    pub fn from_env() -> Result<Self, String> {
        let raw_addr = env::var("PROXY_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let raw_upstream =
            env::var("UPSTREAM_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:9090".to_string());
        let db_path = env::var("DB_PATH").unwrap_or_else(|_| "rusty-llmproxy.db".to_string());
        let pricing_path = env::var("PRICING_PATH").unwrap_or_else(|_| "pricing.toml".to_string());
        Self::parse_all(&raw_addr, &raw_upstream, db_path, pricing_path)
    }

    /// Parse and validate bind address and upstream URL with default telemetry paths.
    pub fn parse_values(raw_addr: &str, raw_upstream: &str) -> Result<Self, String> {
        Self::parse_all(
            raw_addr,
            raw_upstream,
            "rusty-llmproxy.db".to_string(),
            "pricing.toml".to_string(),
        )
    }

    /// Parse and validate all configuration fields (pure helper, easy to unit test).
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
        })
    }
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
}
