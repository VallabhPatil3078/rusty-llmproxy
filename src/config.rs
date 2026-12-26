use std::env;
use std::net::SocketAddr;

/// Runtime configuration loaded from environment variables (with safe defaults).
#[derive(Debug, Clone)]
pub struct Config {
    /// Local address where the proxy listens for incoming HTTP requests.
    pub bind_addr: SocketAddr,
    /// Base URL of the upstream OpenAI-compatible API (no trailing slash).
    pub upstream_base_url: String,
}

impl Config {
    /// Build configuration from the current process environment.
    pub fn from_env() -> Result<Self, String> {
        let raw_addr = env::var("PROXY_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let raw_upstream =
            env::var("UPSTREAM_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:9090".to_string());
        Self::parse_values(&raw_addr, &raw_upstream)
    }

    /// Parse and validate raw configuration strings (pure helper, easy to unit test).
    pub fn parse_values(raw_addr: &str, raw_upstream: &str) -> Result<Self, String> {
        let bind_addr = raw_addr
            .parse::<SocketAddr>()
            .map_err(|err| format!("Invalid PROXY_BIND_ADDR '{raw_addr}': {err}"))?;

        let upstream_base_url = raw_upstream.trim_end_matches('/').to_string();

        if !upstream_base_url.starts_with("http://") && !upstream_base_url.starts_with("https://") {
            return Err(format!(
                "Invalid UPSTREAM_BASE_URL '{upstream_base_url}': must start with http:// or https://"
            ));
        }

        Ok(Self {
            bind_addr,
            upstream_base_url,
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
    }

    #[test]
    fn rejects_invalid_upstream_scheme() {
        let err = Config::parse_values("127.0.0.1:8080", "ftp://example.com")
            .expect_err("non-http scheme must be rejected");
        assert!(err.contains("UPSTREAM_BASE_URL"));
    }

    #[test]
    fn rejects_invalid_bind_addr() {
        let err = Config::parse_values("not-an-addr", "http://127.0.0.1:9090")
            .expect_err("invalid socket addr must be rejected");
        assert!(err.contains("PROXY_BIND_ADDR"));
    }
}
