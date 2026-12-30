use std::net::SocketAddr;

use axum::{
    http::{header::CONTENT_TYPE, StatusCode},
    routing::post,
    Json, Router,
};
use rusty_llmproxy::{
    build_app_with_state, config::Config, pricing::PricingTable, telemetry::TelemetryStore,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

async fn spawn_router(router: Router) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral listener");
    let addr = listener.local_addr().expect("read local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn dashboard_serves_self_contained_html_with_security_headers() {
    let cfg = Config::parse_values("127.0.0.1:0", "http://127.0.0.1:9090").expect("config");
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(cfg, store, PricingTable::default()).expect("app");
    let (addr, task) = spawn_router(app).await;

    let resp = reqwest::get(format!("http://{addr}/dashboard"))
        .await
        .expect("GET /dashboard");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let csp = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("CSP header present");
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("img-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    let html = String::from_utf8(resp.bytes().await.expect("bytes").to_vec()).expect("utf8");
    assert!(html.contains("rusty-llmproxy"));
    assert!(html.contains("open-flow"));
    assert!(
        !html.contains("innerHTML"),
        "dashboard must not use innerHTML"
    );

    task.abort();
}

#[tokio::test]
async fn flow_viewer_and_embedded_diagram_serve_with_security_headers() {
    let cfg = Config::parse_values("127.0.0.1:0", "http://127.0.0.1:9090").expect("config");
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(cfg, store, PricingTable::default()).expect("app");
    let (addr, task) = spawn_router(app).await;

    let html_resp = reqwest::get(format!("http://{addr}/flow"))
        .await
        .expect("GET /flow");
    assert_eq!(html_resp.status(), StatusCode::OK);
    let csp = html_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("CSP header");
    assert!(csp.contains("img-src 'self'"));
    let html = String::from_utf8(html_resp.bytes().await.expect("bytes").to_vec()).expect("utf8");
    assert!(html.contains("zoom-in"));
    assert!(html.contains("zoom-out"));
    assert!(html.contains("pointerdown"));
    assert!(!html.contains("innerHTML"));

    let svg_resp = reqwest::get(format!("http://{addr}/flow.svg"))
        .await
        .expect("GET /flow.svg");
    assert_eq!(svg_resp.status(), StatusCode::OK);
    assert_eq!(
        svg_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml")
    );
    assert_eq!(
        svg_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let svg = svg_resp.text().await.expect("svg text");
    assert!(svg.starts_with("<svg"));
    assert!(html.contains("/flow.svg"));

    task.abort();
}

#[tokio::test]
async fn stats_api_returns_metadata_only_even_when_log_bodies_enabled() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "model": "<script>alert(1)</script>",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "SECRET_RESPONSE_BODY_XYZ" }
                }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
            }))
        }),
    );
    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;

    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.log_bodies = true;
    let store = TelemetryStore::open_in_memory().expect("db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    for _ in 0..2 {
        let r = client
            .post(format!("http://{proxy_addr}/v1/chat/completions"))
            .header(CONTENT_TYPE, "application/json")
            .body(
                b"{\"messages\":[{\"role\":\"user\",\"content\":\"SECRET_PROMPT_XYZ\"}]}".to_vec(),
            )
            .send()
            .await
            .expect("proxy call");
        assert_eq!(r.status(), StatusCode::OK);
        let _ = r.bytes().await.expect("consume");
    }

    let api_resp = reqwest::get(format!("http://{proxy_addr}/api/stats?recent=1"))
        .await
        .expect("GET /api/stats");
    assert_eq!(api_resp.status(), StatusCode::OK);
    assert_eq!(
        api_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let raw = String::from_utf8(api_resp.bytes().await.expect("bytes").to_vec()).expect("utf8");
    assert!(!raw.contains("SECRET_PROMPT_XYZ"));
    assert!(!raw.contains("SECRET_RESPONSE_BODY_XYZ"));
    assert!(!raw.contains("request_body"));
    assert!(!raw.contains("response_body"));

    let parsed: Value = serde_json::from_str(&raw).expect("parse stats JSON");
    assert_eq!(parsed["total_requests"], 2);
    assert_eq!(parsed["total_tokens"], 30);
    assert_eq!(parsed["recent"].as_array().map(Vec::len), Some(1));

    // Oversized `?recent=` query is safely clamped rather than failing.
    let big = reqwest::get(format!("http://{proxy_addr}/api/stats?recent=999999"))
        .await
        .expect("GET /api/stats clamped");
    assert_eq!(big.status(), StatusCode::OK);

    proxy_task.abort();
    upstream_task.abort();
}
