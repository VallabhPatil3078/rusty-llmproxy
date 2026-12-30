//! Anthropic's Messages API format (`/v1/messages`), as used by Claude Code and its SDKs.
//! Everything runs against local mock servers with synthetic keys.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    body::Bytes,
    extract::Request,
    http::{header::CONTENT_TYPE, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use rusty_llmproxy::{
    build_app_with_state,
    config::{Config, FirewallMode},
    pricing::PricingTable,
    telemetry::{StatsSummary, TelemetryStore},
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

const FAKE_KEY: &str = "sk-ant-test-fake-0000";
const MODEL: &str = "claude-opus-5-6";

const STREAM_START: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-6\",\"content\":[],\"usage\":{\"input_tokens\":1000000,\"cache_read_input_tokens\":1000000,\"cache_creation_input_tokens\":0,\"output_tokens\":1}}}\n\nevent: ping\ndata: {\"type\":\"ping\"}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n";
const STREAM_END: &str = "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":100000}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

#[derive(Clone)]
struct Seen {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Value,
}

type Captured = Arc<Mutex<Vec<Seen>>>;

async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

fn mock_answer(path: &str, body: &Value) -> Response {
    if path.ends_with("/count_tokens") {
        return Json(json!({"input_tokens": 42})).into_response();
    }
    if body["fail"] == true {
        let error = r#"{"type":"error","error":{"type":"overloaded_error","message":"busy"},"request_id":"req_1"}"#;
        let headers = [
            (CONTENT_TYPE.as_str(), "application/json"),
            ("request-id", "req_1"),
            ("anthropic-ratelimit-unified-status", "allowed"),
        ];
        let status = StatusCode::from_u16(529).expect("status");
        return (status, headers, error).into_response();
    }
    if body["stream"] == true {
        let end = if body["cut"] == true { "" } else { STREAM_END };
        let sse = format!("{STREAM_START}{end}");
        return ([(CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }
    Json(json!({
        "type": "message", "model": body["model"],
        "content": [{"type": "text", "text": "hi"}],
        "usage": {"input_tokens": 1_000_000, "output_tokens": 0}
    }))
    .into_response()
}

/// A provider that answers every path and remembers what it received.
async fn mock_provider(captured: Captured) -> SocketAddr {
    serve(Router::new().fallback(move |request: Request| {
        let captured = captured.clone();
        async move {
            let (parts, body) = request.into_parts();
            let bytes: Bytes = axum::body::to_bytes(body, usize::MAX).await.expect("body");
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let answer = mock_answer(parts.uri.path(), &body);
            captured.lock().expect("lock").push(Seen {
                method: parts.method,
                uri: parts.uri.to_string(),
                headers: parts.headers,
                body,
            });
            answer
        }
    }))
    .await
}

struct Proxy {
    addr: SocketAddr,
    store: TelemetryStore,
    anthropic: Captured,
    openai: Captured,
}

async fn start(configure: impl FnOnce(&mut Config)) -> Proxy {
    let (anthropic, openai) = (Captured::default(), Captured::default());
    let openai_addr = mock_provider(openai.clone()).await;
    let anthropic_addr = mock_provider(anthropic.clone()).await;
    let mut config =
        Config::parse_values("127.0.0.1:0", &format!("http://{openai_addr}")).expect("config");
    config.anthropic_upstream_base_url = format!("http://{anthropic_addr}");
    configure(&mut config);
    let pricing =
        PricingTable::from_toml_str(include_str!("../pricing.toml")).expect("pricing table");
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(config, store.clone(), pricing).expect("app");
    Proxy {
        addr: serve(app).await,
        store,
        anthropic,
        openai,
    }
}

impl Proxy {
    async fn post(&self, path: &str, body: Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("http://{}{path}", self.addr))
            .header("x-api-key", FAKE_KEY)
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "one-2026-01-01,two-2026-01-01")
            .header("anthropic-new-feature", "on")
            .header("cookie", "private=1")
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .expect("response")
    }

    fn last(&self) -> Seen {
        let seen = self.anthropic.lock().expect("lock");
        seen.last().cloned().expect("an upstream request")
    }

    fn stats(&self) -> StatsSummary {
        self.store.summary(10).expect("stats")
    }
}

fn message(text: &str) -> Value {
    json!({"model": MODEL, "max_tokens": 1000, "messages": [{"role": "user", "content": text}]})
}

#[tokio::test]
async fn messages_reach_anthropic_with_their_headers_and_without_secrets() {
    let proxy = start(|_| {}).await;
    let resp = proxy
        .post(
            "/v1/messages?beta=true&note=secret",
            message("password=Hq7xLm2Zp9"),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-llmproxy-redacted"], "1");

    let seen = proxy.last();
    assert_eq!(seen.uri, "/v1/messages?beta=true");
    assert_eq!(seen.headers["x-api-key"], FAKE_KEY);
    assert_eq!(seen.headers["anthropic-version"], "2023-06-01");
    assert_eq!(
        seen.headers["anthropic-beta"],
        "one-2026-01-01,two-2026-01-01"
    );
    assert_eq!(seen.headers["anthropic-new-feature"], "on");
    assert!(!seen.headers.contains_key("cookie"));
    assert!(!seen.body.to_string().contains("Hq7xLm2Zp9"));
    assert!(proxy.openai.lock().expect("lock").is_empty());
    assert!((proxy.stats().total_cost_usd - 4.0).abs() < 1e-9);
}

#[tokio::test]
async fn both_providers_work_side_by_side() {
    let proxy = start(|_| {}).await;
    // An Anthropic key sent to an OpenAI endpoint by mistake must not reach that provider.
    proxy
        .post("/v1/chat/completions", json!({"model": "gpt-4o-mini"}))
        .await;
    let to_openai = proxy.openai.lock().expect("lock").clone();
    assert_eq!(to_openai.len(), 1);
    assert!(!to_openai[0].headers.contains_key("x-api-key"));
    assert!(!to_openai[0].headers.contains_key("anthropic-version"));

    let client = reqwest::Client::new();
    let url = format!("http://{}/v1/models", proxy.addr);
    client.get(&url).send().await.expect("response");
    client
        .get(format!("{url}?limit=1000&key=secret"))
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .expect("response");
    assert_eq!(proxy.openai.lock().expect("lock").len(), 2);
    let seen = proxy.last();
    assert_eq!(seen.method, Method::GET);
    assert_eq!(seen.uri, "/v1/models?limit=1000");
}

#[tokio::test]
async fn streams_pass_unchanged_and_are_priced() {
    let proxy = start(|_| {}).await;
    let mut body = message("hi");
    body["stream"] = json!(true);
    let text = proxy
        .post("/v1/messages", body.clone())
        .await
        .text()
        .await
        .expect("body");
    assert_eq!(text, format!("{STREAM_START}{STREAM_END}"));
    let stats = proxy.stats();
    assert_eq!(stats.total_tokens, 2_100_000);
    assert_eq!(stats.cached_tokens, 1_000_000);
    assert_eq!(stats.recent[0].prompt_tokens, Some(2_000_000));
    assert_eq!(stats.recent[0].completion_tokens, Some(100_000));
    assert!(!stats.recent[0].usage_estimated);
    // 1M input at $4, 1M from the cache at $0.20, 100k output at $20.
    assert!((stats.total_cost_usd - 6.2).abs() < 1e-9);

    // A stream that breaks off has exact input counts but no final output count.
    let proxy = start(|_| {}).await;
    body["cut"] = json!(true);
    let _ = proxy.post("/v1/messages", body).await.text().await;
    let stats = proxy.stats();
    assert!(stats.recent[0].usage_estimated);
    assert!(stats.total_cost_usd >= 4.2 && stats.total_cost_usd < 4.3);
}

#[tokio::test]
async fn refusals_have_the_shape_anthropic_clients_expect() {
    let proxy = start(|c| c.daily_budget_usd = Some(3.0)).await;
    let first = proxy.post("/v1/messages", message("hi")).await;
    assert_eq!(first.status(), StatusCode::OK);
    let refused = proxy.post("/v1/messages", message("hi")).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()["x-should-retry"], "false");
    let text = refused.text().await.expect("body");
    let body: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "rate_limit_error");
    let text = body["error"]["message"].as_str().expect("message");
    assert!(text.starts_with("rusty-llmproxy: "), "{text}");

    // Counting tokens is free, so a used-up budget does not stop it.
    let count = proxy
        .post("/v1/messages/count_tokens?beta=true", message("hi"))
        .await;
    assert_eq!(count.status(), StatusCode::OK);
    assert_eq!(proxy.last().uri, "/v1/messages/count_tokens?beta=true");
    assert!((proxy.stats().total_cost_usd - 4.0).abs() < 1e-9);
}

#[tokio::test]
async fn counting_tokens_goes_through_the_firewall() {
    let proxy = start(|c| c.firewall_mode = FirewallMode::Block).await;
    let resp = proxy
        .post("/v1/messages/count_tokens", message("password=Hq7xLm2Zp9"))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let text = resp.text().await.expect("body");
    let body: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert!(proxy.anthropic.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn provider_errors_are_passed_on_unchanged() {
    let proxy = start(|_| {}).await;
    let mut body = message("hi");
    body["fail"] = json!(true);
    let resp = proxy.post("/v1/messages", body).await;
    assert_eq!(resp.status().as_u16(), 529);
    assert_eq!(resp.headers()["request-id"], "req_1");
    assert_eq!(
        resp.headers()["anthropic-ratelimit-unified-status"],
        "allowed"
    );
    let text = resp.text().await.expect("body");
    assert!(text.starts_with(r#"{"type":"error","error":{"type":"overloaded_error""#));
}

/// Claude rejects a conversation if anything before a signed answer differs from last time.
#[tokio::test]
async fn a_growing_conversation_keeps_the_same_beginning() {
    let proxy = start(|_| {}).await;
    let mut turns = vec![
        json!({"role": "user", "content": "I am bob@example.com, password=Hq7xLm2Zp9"}),
        json!({"role": "assistant", "content": "hello bob@example.com"}),
        json!({"role": "user", "content": "go on"}),
    ];
    let send = |turns: &[Value]| json!({"model": MODEL, "max_tokens": 10, "system": "ask eve@example.com", "messages": turns});
    proxy.post("/v1/messages", send(&turns)).await;
    let first = proxy.last().body;

    let signed = json!({"role": "assistant", "content": [
        {"type": "thinking", "thinking": "", "signature": "c2lnbmVk"},
        {"type": "text", "text": "mail bob@example.com"}
    ]});
    turns.push(signed.clone());
    turns.push(json!({"role": "user", "content": "token: ghp_"}));
    proxy.post("/v1/messages", send(&turns)).await;
    let second = proxy.last().body;

    assert_eq!(first["system"], second["system"]);
    for index in 0..3 {
        assert_eq!(first["messages"][index], second["messages"][index]);
    }
    assert_eq!(second["messages"][3], signed);
    assert!(!first.to_string().contains("example.com"));
}
