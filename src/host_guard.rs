//! Keeps web pages in the user's browser away from a proxy that listens on loopback.
//!
//! Any site can point its own domain at 127.0.0.1 (DNS rebinding) or send simple `POST`
//! requests across origins. Both are visible in the `Host` and `Origin` headers.

use axum::{
    extract::{Request, State},
    http::{
        header::{HOST, ORIGIN},
        HeaderMap,
    },
    middleware::Next,
    response::Response,
};

use crate::{proxy::forbidden_host, AppState};

pub async fn require_local_host(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    // When bound to a public address, clients legitimately use many host names.
    let is_local = state.config.bind_addr.ip().is_loopback();
    if is_local && !is_trusted(request.headers(), &state.config.allowed_hosts) {
        return forbidden_host();
    }
    next.run(request).await
}

fn is_trusted(headers: &HeaderMap, allowed: &[String]) -> bool {
    let text = |name| headers.get(name).map(|value| value.to_str().unwrap_or("?"));
    let host_ok = text(HOST).is_none_or(|host| is_allowed_host(host, allowed));
    // Browser extensions and desktop apps send other schemes or `null`; those are not web
    // pages, and a page cannot fake them except for `null`, which is refused.
    let origin_ok = text(ORIGIN).is_none_or(|origin| {
        match origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
        {
            Some(host) => is_allowed_host(host, allowed),
            None => origin != "null",
        }
    });
    host_ok && origin_ok
}

fn is_allowed_host(host: &str, allowed: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    // Remove the port, but not the colons of an IPv6 address such as `[::1]`.
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host.as_str(),
    };
    let is_loopback_ip = name
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    // Docker Desktop and Podman forward these names to the host's loopback interface.
    let is_known = [
        "localhost",
        "host.docker.internal",
        "host.containers.internal",
    ]
    .contains(&name);
    is_loopback_ip || is_known || name.ends_with(".localhost") || allowed.iter().any(|a| a == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn accepts_local_clients_and_rejects_web_pages() {
        let check = |host: &'static str, origin: Option<&'static str>| {
            let mut headers = HeaderMap::new();
            headers.insert(HOST, HeaderValue::from_static(host));
            if let Some(origin) = origin {
                headers.insert(ORIGIN, HeaderValue::from_static(origin));
            }
            is_trusted(&headers, &["proxy.lan".to_string()])
        };
        for host in [
            "127.0.0.1:8080",
            "localhost",
            "[::1]:8080",
            "[::1]",
            "proxy.lan:80",
        ] {
            assert!(check(host, None), "{host}");
        }
        assert!(check("localhost:8080", Some("http://localhost:3000")));
        assert!(check("localhost:8080", Some("vscode-webview://abc")));
        assert!(!check("evil.example:8080", None));
        assert!(!check("127.0.0.1.evil.example", None));
        assert!(!check("localhost:8080", Some("https://evil.example")));
        assert!(!check("localhost:8080", Some("null")));
    }
}
