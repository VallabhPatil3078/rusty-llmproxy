//! Budget enforcement, API coverage, and limits that matter when the proxy runs all day.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::Path,
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rusty_llmproxy::{
    build_app_with_state,
    config::Config,
    pricing::PricingTable,
    telemetry::{StatsSummary, TelemetryStore},
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

type Captured = Arc<Mutex<Vec<(HeaderMap, Value)>>>;

const SSE_WITHOUT_USAGE: &str =
    "data: {\"model\":\"paid\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
const SSE_USAGE: &str = "data: {\"model\":\"paid\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":0,\"total_tokens\":1000000}}\n\n";
const SSE_DONE: &str = "data: [DONE]\n\n";

struct Proxy {
    addr: SocketAddr,
    store: TelemetryStore,
    captured: Captured,
}

async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

/// Behaves like a provider: usage appears in streams only when asked for.
async fn mock_generate(captured: Captured, headers: HeaderMap, body: Bytes) -> Response {
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    captured
        .lock()
        .expect("lock")
        .push((headers, request.clone()));
    if let Some(ms) = request["sleep_ms"].as_u64() {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    if request["stream"] == true {
        let usage = if request["stream_options"]["include_usage"] == true {
            SSE_USAGE
        } else {
            ""
        };
        let sse = format!("{SSE_WITHOUT_USAGE}{usage}{SSE_DONE}");
        return ([(CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }
    if request["no_usage"] == true {
        return Json(json!({"choices":[{"message":{"content":"x".repeat(4000)}}]})).into_response();
    }
    Json(json!({
        "model": request["model"],
        "usage": {"input_tokens": 1_000_000, "output_tokens": 0, "total_tokens": 1_000_000}
    }))
    .into_response()
}

async fn start(configure: impl FnOnce(&mut Config)) -> Proxy {
    let captured = Captured::default();
    let generate = || {
        let captured = captured.clone();
        post(move |headers: HeaderMap, body: Bytes| mock_generate(captured, headers, body))
    };
    let upstream = Router::new()
        .route("/v1/chat/completions", generate())
        .route("/v1/completions", generate())
        .route("/v1/embeddings", generate())
        .route("/v1/responses", generate())
        .route(
            "/v1/models",
            get(|| async { Json(json!({"data":[{"id":"paid"}]})) }),
        )
        .route(
            "/v1/models/{*id}",
            get(|Path(id): Path<String>| async move { Json(json!({ "id": id })) }),
        )
        .layer(axum::extract::DefaultBodyLimit::disable());
    let upstream = serve(upstream).await;

    let mut config =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream}")).expect("config");
    configure(&mut config);
    let pricing = PricingTable::from_toml_str(
        r#"
[models."paid"]
input_per_million = 1.0
output_per_million = 1.0
[models."local"]
"#,
    )
    .expect("pricing");
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(config, store.clone(), pricing).expect("app");
    Proxy {
        addr: serve(app).await,
        store,
        captured,
    }
}

impl Proxy {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(self.url(path))
            .header(CONTENT_TYPE, "application/json")
            .header("openai-organization", "org-fake")
            .header("cookie", "private=1")
            .body(body.to_string())
            .send()
            .await
            .expect("response");
        (resp.status(), resp.text().await.expect("body"))
    }

    async fn chat(&self, body: Value) -> StatusCode {
        self.post("/v1/chat/completions", body).await.0
    }

    fn stats(&self) -> StatsSummary {
        self.store.summary(10).expect("stats")
    }

    fn upstream_calls(&self) -> usize {
        self.captured.lock().expect("lock").len()
    }
}

#[tokio::test]
async fn budget_blocks_unpriced_models_but_never_free_ones() {
    let proxy = start(|c| c.daily_budget_usd = Some(0.5)).await;
    let (status, body) = proxy
        .post("/v1/chat/completions", json!({"model":"mystery"}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("model_not_priced") && body.contains("pricing.toml"));
    assert_eq!(
        proxy.chat(json!({"messages":[]})).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(proxy.upstream_calls(), 0);

    assert_eq!(proxy.chat(json!({"model":"paid"})).await, StatusCode::OK);
    assert_eq!(
        proxy.chat(json!({"model":"paid"})).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The budget is spent, but a zero-price local model costs nothing.
    assert_eq!(proxy.chat(json!({"model":"local"})).await, StatusCode::OK);

    let open = start(|c| {
        c.daily_budget_usd = Some(0.5);
        c.block_unpriced_models = false;
    })
    .await;
    assert_eq!(open.chat(json!({"model":"mystery"})).await, StatusCode::OK);
    assert_eq!(open.stats().unpriced_requests, 1);
}

#[tokio::test]
async fn budget_counts_streams_and_hides_the_injected_usage_event() {
    let proxy = start(|c| c.daily_budget_usd = Some(0.5)).await;
    let stream = json!({"model":"paid","stream":true});
    let (status, body) = proxy.post("/v1/chat/completions", stream.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, format!("{SSE_WITHOUT_USAGE}{SSE_DONE}"));
    assert_eq!(proxy.stats().total_tokens, 1_000_000);
    assert_eq!(proxy.chat(stream).await, StatusCode::TOO_MANY_REQUESTS);

    // A client that asked for usage still receives it.
    let proxy = start(|_| {}).await;
    let (_, body) = proxy
        .post(
            "/v1/chat/completions",
            json!({"model":"paid","stream":true,"stream_options":{"include_usage":true}}),
        )
        .await;
    assert_eq!(body, format!("{SSE_WITHOUT_USAGE}{SSE_USAGE}{SSE_DONE}"));
}

#[tokio::test]
async fn cost_is_estimated_when_upstream_reports_no_usage() {
    let proxy = start(|_| {}).await;
    proxy.chat(json!({"model":"paid","no_usage":true})).await;
    let stats = proxy.stats();
    assert!(stats.recent[0].usage_estimated);
    assert!(stats.total_cost_usd >= 0.001, "{}", stats.total_cost_usd);
    assert_eq!(
        stats.total_tokens, 0,
        "guesses are not reported as real tokens"
    );
}

#[tokio::test]
async fn parallel_requests_cannot_all_slip_under_the_cap() {
    // Each request reserves about 0.004 USD, so roughly three fit into 0.01.
    let proxy = Arc::new(start(|c| c.daily_budget_usd = Some(0.01)).await);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let proxy = proxy.clone();
        tasks.push(tokio::spawn(async move {
            proxy.chat(json!({"model":"paid","sleep_ms":300})).await
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        accepted += usize::from(task.await.expect("join") == StatusCode::OK);
    }
    assert!((1..=4).contains(&accepted), "accepted {accepted}");
}

#[tokio::test]
async fn abandoned_requests_are_recorded_with_an_estimated_cost() {
    let proxy = start(|_| {}).await;
    let result = reqwest::Client::new()
        .post(proxy.url("/v1/chat/completions"))
        .timeout(Duration::from_millis(200))
        .body(json!({"model":"paid","sleep_ms":5000,"input":"x".repeat(4000)}).to_string())
        .send()
        .await;
    assert!(result.is_err());
    for _ in 0..50 {
        if proxy.stats().total_requests > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = &proxy.stats().recent[0];
    assert_eq!(row.error_kind.as_deref(), Some("client_disconnected"));
    assert!(row.estimated_cost_usd.is_some_and(|usd| usd >= 0.001));
}

#[tokio::test]
async fn forwards_other_endpoints_with_firewall_and_accounting() {
    let proxy = start(|_| {}).await;
    for path in ["/v1/completions", "/v1/embeddings", "/v1/responses"] {
        let (status, _) = proxy
            .post(path, json!({"model":"paid","input":"mail dev@example.com"}))
            .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let (headers, body) = proxy.captured.lock().expect("lock").pop().expect("call");
        assert_eq!(body["input"], "mail [REDACTED:EMAIL]", "{path}");
        assert_eq!(headers["openai-organization"], "org-fake");
        assert!(!headers.contains_key("cookie"));
    }
    let stats = proxy.stats();
    assert_eq!(stats.total_tokens, 3_000_000);
    assert!((stats.total_cost_usd - 3.0).abs() < 1e-9);

    let get = |path: &str| {
        let url = proxy.url(path);
        async move {
            let resp = reqwest::get(url).await.expect("response");
            (resp.status(), resp.text().await.expect("body"))
        }
    };
    assert!(get("/v1/models").await.1.contains("paid"));
    assert!(get("/v1/models/org/name").await.1.contains("org/name"));
    assert_eq!(
        get("/v1/models/..%2Ffiles").await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, body) = get("/v1/files").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("unsupported_endpoint"));
}

#[tokio::test]
async fn accepts_large_bodies_up_to_the_configured_limit() {
    let proxy = start(|c| c.max_request_body_bytes = 4_000_000).await;
    let body = |size: usize| json!({"model":"paid","input":"a ".repeat(size / 2)});
    assert_eq!(proxy.chat(body(3_000_000)).await, StatusCode::OK);
    let (status, text) = proxy.post("/v1/chat/completions", body(5_000_000)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(text.contains("MAX_REQUEST_BODY_BYTES"));
}

#[tokio::test]
async fn silent_upstream_gives_a_clear_timeout_error() {
    let proxy = start(|c| c.upstream_timeout_secs = 1).await;
    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            json!({"model":"paid","sleep_ms":10_000}),
        )
        .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(body.contains("UPSTREAM_TIMEOUT_SECS"));
}

#[tokio::test]
async fn reservations_follow_the_requested_output_size() {
    // Every request asks for up to 0.15 USD of output against a cap of 0.25 USD.
    let proxy = Arc::new(start(|c| c.daily_budget_usd = Some(0.25)).await);
    let mut tasks = Vec::new();
    for i in 0..20 {
        let proxy = proxy.clone();
        let mut body = json!({"model":"paid","sleep_ms":300});
        if i % 2 == 0 {
            body["max_completion_tokens"] = json!(150_000);
        } else {
            body["max_tokens"] = json!(1_500);
            body["prompt"] = json!(vec!["x"; 100]);
        }
        tasks.push(tokio::spawn(async move {
            proxy.post("/v1/completions", body).await
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        let (status, body) = task.await.expect("join");
        if status == StatusCode::OK {
            accepted += 1;
        } else {
            assert!(body.contains("budget_reserved"), "{body}");
        }
    }
    assert!((1..=2).contains(&accepted), "accepted {accepted}");
}

#[tokio::test]
async fn abandoned_output_is_charged_at_the_requested_maximum() {
    let proxy = start(|c| {
        c.daily_budget_usd = Some(1.0);
        c.upstream_timeout_secs = 1;
    })
    .await;
    let body = json!({"model":"paid","sleep_ms":5000,"max_tokens":200_000,"n":10});
    assert_eq!(proxy.chat(body).await, StatusCode::GATEWAY_TIMEOUT);
    assert!(proxy.stats().total_cost_usd >= 2.0);
    assert_eq!(
        proxy.chat(json!({"model":"paid"})).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn unreadable_bodies_get_a_fitting_error_and_common_defects_are_repaired() {
    let proxy = start(|c| c.daily_budget_usd = Some(100.0)).await;
    let send = |body: Vec<u8>, encoding: &'static str| {
        let request = reqwest::Client::new()
            .post(proxy.url("/v1/chat/completions"))
            .header("content-encoding", encoding)
            .body(body);
        async move {
            let resp = request.send().await.expect("response");
            (resp.status(), resp.text().await.expect("body"))
        }
    };
    let truncated_emoji = br#"{"model":"paid","input":"x \ud83d y"}"#.to_vec();
    assert_eq!(send(truncated_emoji, "identity").await.0, StatusCode::OK);

    let (status, body) = send(br#"{"model":"paid","t":NaN}"#.to_vec(), "identity").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("not valid JSON"));
    assert_eq!(
        send(b"\x1f\x8b".to_vec(), "gzip").await.0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
}

#[tokio::test]
async fn web_pages_cannot_use_a_local_proxy() {
    let proxy = start(|_| {}).await;
    let status = |name: &'static str, value: &'static str| {
        let request = reqwest::Client::new()
            .get(proxy.url("/api/stats"))
            .header(name, value);
        async move { request.send().await.expect("response").status() }
    };
    assert_eq!(status("host", "evil.example").await, StatusCode::FORBIDDEN);
    assert_eq!(
        status("origin", "https://evil.example").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status("host", "localhost:8080").await, StatusCode::OK);
}

#[tokio::test]
async fn logged_streams_do_not_contain_split_secrets() {
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let sse: String = secret
        .as_bytes()
        .chunks(5)
        .map(|part| {
            let text = String::from_utf8_lossy(part);
            let event = json!({"choices":[{"index":0,"delta":{"content":text}}]});
            format!("data: {event}\n\n")
        })
        .collect();
    let upstream = serve(Router::new().route(
        "/v1/chat/completions",
        post(move || async move { ([(CONTENT_TYPE, "text/event-stream")], sse) }),
    ))
    .await;
    let mut config =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream}")).expect("config");
    config.log_bodies = true;
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(config, store.clone(), PricingTable::default()).expect("app");
    let resp = reqwest::Client::new()
        .post(format!("http://{}/v1/chat/completions", serve(app).await))
        .body(r#"{"model":"m","stream":true}"#)
        .send()
        .await
        .expect("response");
    let _ = resp.bytes().await.expect("body");
    let id = store.summary(1).expect("stats").recent[0].id;
    let logged = store
        .body_snapshot(id)
        .expect("query")
        .and_then(|snapshot| snapshot.response_body)
        .expect("body");
    assert_eq!(
        logged,
        r#"{"choices.0.delta.content":"[REDACTED:GITHUB_TOKEN]"}"#
    );
}

#[tokio::test]
async fn connection_lost_before_an_answer_is_still_charged() {
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        // Read the request, then hang up without answering.
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.read(&mut [0u8; 4096]).await;
        }
    });
    let config =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream}")).expect("config");
    let pricing = PricingTable::from_toml_str("[models.\"paid\"]\noutput_per_million = 1.0\n")
        .expect("pricing");
    let store = TelemetryStore::open_in_memory().expect("db");
    let app = build_app_with_state(config, store.clone(), pricing).expect("app");
    let resp = reqwest::Client::new()
        .post(format!("http://{}/v1/chat/completions", serve(app).await))
        .body(r#"{"model":"paid","max_tokens":100000}"#)
        .send()
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let stats = store.summary(1).expect("stats");
    assert!(
        (stats.total_cost_usd - 0.1).abs() < 1e-3,
        "{}",
        stats.total_cost_usd
    );
    assert!(stats.recent[0].usage_estimated);
}
