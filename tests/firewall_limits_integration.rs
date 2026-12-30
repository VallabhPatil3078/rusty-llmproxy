use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::{
    body::Bytes,
    http::{header::CONTENT_TYPE, StatusCode},
    routing::post,
    Json, Router,
};
use rusty_llmproxy::{
    build_app_with_state,
    config::{Config, FirewallMode},
    pricing::PricingTable,
    telemetry::{now_unix_ms, RequestLogEntry, TelemetryStore},
};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

// Synthetic fake credentials strictly for tests — never real keys or PII.
fn fake_openai_key() -> String {
    format!("sk-proj-{}", "a1b2c3d4e5f6g7h8i9j0k1l2")
}

fn fake_aws_key() -> String {
    format!("AKIA{}", "0000000000000000")
}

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
async fn redacts_secrets_before_forwarding_and_records_count() {
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let captured = captured.clone();
            move |body: Bytes| async move {
                *captured.lock().await = body.to_vec();
                Json(json!({
                    "id": "chatcmpl-redacted",
                    "model": "mock-model",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "received" },
                        "finish_reason": "stop"
                    }]
                }))
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.firewall_mode = FirewallMode::Redact;
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let key = fake_openai_key();
    let payload = json!({
        "model": "mock-model",
        "messages": [{
            "role": "user",
            "content": format!("token={key} contact=dev@example.com")
        }]
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("serialize"))
        .send()
        .await
        .expect("proxy response");

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-llmproxy-redacted")
            .and_then(|v| v.to_str().ok()),
        Some("2")
    );
    let _ = resp.bytes().await.expect("consume response");

    let forwarded = String::from_utf8(captured.lock().await.clone()).expect("utf8 body");
    assert!(!forwarded.contains(&key), "raw key must never hit upstream");
    assert!(
        !forwarded.contains("dev@example.com"),
        "raw email must never hit upstream"
    );
    assert!(forwarded.contains("[REDACTED:OPENAI_API_KEY]"));
    assert!(forwarded.contains("[REDACTED:EMAIL]"));

    let stats = store.summary(5).expect("query stats");
    assert_eq!(stats.total_redactions, 2);
    assert_eq!(stats.recent[0].redactions, 2);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn blocks_request_in_block_mode_without_calling_upstream() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.firewall_mode = FirewallMode::Block;
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let aws = fake_aws_key();
    let payload = json!({
        "model": "mock-model",
        "messages": [{ "role": "user", "content": format!("aws={aws}") }]
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("serialize"))
        .send()
        .await
        .expect("blocked response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body_bytes = resp.bytes().await.expect("read body");
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(!body_str.contains(&aws), "error must not echo secret value");
    let body_json: Value = serde_json::from_slice(&body_bytes).expect("parse JSON");
    assert_eq!(body_json["error"]["type"], "firewall_blocked");
    assert!(body_json["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("aws_access_key"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let stats = store.summary(5).expect("query stats");
    assert_eq!(stats.error_requests, 1);
    assert_eq!(
        stats.recent[0].error_kind.as_deref(),
        Some("firewall_blocked")
    );

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn enforces_daily_budget_cap_and_returns_429() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.daily_budget_usd = Some(0.50);

    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    store
        .record(&RequestLogEntry {
            ts_ms: now_unix_ms(),
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            stream: false,
            status: 200,
            ttfb_ms: 10,
            duration_ms: 10,
            prompt_tokens: Some(100),
            completion_tokens: Some(50),
            total_tokens: Some(150),
            estimated_cost_usd: Some(0.50),
            error_kind: None,
            redactions: 0,
            cache_hit: false,
            request_body: None,
            response_body: None,
            ..Default::default()
        })
        .expect("seed today's spend");

    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"gpt-4o-mini\"}".to_vec())
        .send()
        .await
        .expect("budget-capped response");

    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = serde_json::from_slice(&resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(body["error"]["type"], "budget_exceeded");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let stats = store.summary(5).expect("query stats");
    assert_eq!(
        stats.recent[0].error_kind.as_deref(),
        Some("budget_exceeded")
    );

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn enforces_rate_limit_rpm_with_retry_after() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "id": "ok", "choices": [] }))
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.rate_limit_rpm = Some(2);

    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    let url = format!("http://{proxy_addr}/v1/chat/completions");

    for _ in 0..2 {
        let ok_resp = client
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(b"{\"model\":\"mock-model\"}".to_vec())
            .send()
            .await
            .expect("allowed request");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let _ = ok_resp.bytes().await.expect("consume body");
    }

    let limited = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"mock-model\"}".to_vec())
        .send()
        .await
        .expect("rate-limited response");
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = limited
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("numeric Retry-After header");
    assert!((1..=60).contains(&retry_after));

    let body: Value = serde_json::from_slice(&limited.bytes().await.expect("bytes")).expect("json");
    assert_eq!(body["error"]["type"], "rate_limit_exceeded");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let stats = store.summary(5).expect("query stats");
    assert_eq!(
        stats.recent[0].error_kind.as_deref(),
        Some("rate_limit_exceeded")
    );

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn blocks_secret_in_top_level_model_without_leaking_to_upstream_or_db() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.firewall_mode = FirewallMode::Block;
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let aws = fake_aws_key();
    let payload = json!({
        "model": aws,
        "messages": []
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("serialize"))
        .send()
        .await
        .expect("blocked response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body_text = String::from_utf8_lossy(&resp.bytes().await.expect("bytes")).to_string();
    assert!(!body_text.contains(&aws));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let stats = store.summary(5).expect("query stats");
    assert_eq!(
        stats.recent[0].error_kind.as_deref(),
        Some("firewall_blocked")
    );
    assert!(
        !stats.recent[0].model.contains(&aws),
        "raw secret from model field leaked into telemetry DB"
    );
    assert!(stats.recent[0].model.contains("[REDACTED:AWS_ACCESS_KEY]"));

    proxy_task.abort();
    upstream_task.abort();
}
