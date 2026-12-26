use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::{
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
        HeaderValue, StatusCode,
    },
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use rusty_llmproxy::{
    build_app_with_state,
    config::{CacheConfig, Config, FirewallMode},
    pricing::PricingTable,
    telemetry::TelemetryStore,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// Synthetic fake credentials strictly for tests — never real keys.
const FAKE_KEY_A: &str = "Bearer sk-test-fake-aaaa";
const FAKE_KEY_B: &str = "Bearer sk-test-fake-bbbb";

fn fake_openai_key() -> String {
    format!("sk-proj-{}", "a1b2c3d4e5f6g7h8i9j0k1l2")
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
async fn caches_exact_match_non_streaming_and_isolates_by_auth_header() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                Json(json!({
                    "id": format!("chatcmpl-{n}"),
                    "model": "mock-model",
                    "choices": [{ "index": 0, "message": { "role": "assistant", "content": format!("call-{n}") } }],
                    "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
                }))
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.cache = CacheConfig {
        enabled: true,
        ttl_secs: 60,
        max_entries: 16,
        max_body_bytes: 1024 * 64,
    };
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    let url = format!("http://{proxy_addr}/v1/chat/completions");
    let body = serde_json::to_vec(&json!({
        "model": "mock-model",
        "messages": [{ "role": "user", "content": "hello cache" }]
    }))
    .expect("serialize");

    // 1st call with key A -> MISS
    let r1 = client
        .post(&url)
        .header(AUTHORIZATION, FAKE_KEY_A)
        .header(CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers()
            .get("x-llmproxy-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let b1 = String::from_utf8(r1.bytes().await.expect("b1").to_vec()).expect("utf8");
    assert!(b1.contains("call-1"));

    // 2nd identical call with key A -> HIT (upstream not called again)
    let r2 = client
        .post(&url)
        .header(AUTHORIZATION, FAKE_KEY_A)
        .header(CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers()
            .get("x-llmproxy-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let b2 = String::from_utf8(r2.bytes().await.expect("b2").to_vec()).expect("utf8");
    assert_eq!(b1, b2);

    // Same body with key B -> MISS (tenant isolation)
    let r3 = client
        .post(&url)
        .header(AUTHORIZATION, FAKE_KEY_B)
        .header(CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("r3");
    assert_eq!(
        r3.headers()
            .get("x-llmproxy-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let b3 = String::from_utf8(r3.bytes().await.expect("b3").to_vec()).expect("utf8");
    assert!(b3.contains("call-2"));

    // Client Cache-Control: no-cache bypasses cached entry
    let r4 = client
        .post(&url)
        .header(AUTHORIZATION, FAKE_KEY_A)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-cache")
        .body(body)
        .send()
        .await
        .expect("r4");
    assert_eq!(
        r4.headers()
            .get("x-llmproxy-cache")
            .and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    let _ = r4.bytes().await.expect("b4");

    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let stats = store.summary(10).expect("stats");
    assert_eq!(stats.total_requests, 4);
    assert_eq!(stats.cache_hits, 1);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn skips_caching_for_no_store_and_private_upstream_responses() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let mut resp = Json(json!({ "call": n })).into_response();
                let cc = if n == 1 { "no-store" } else { "private" };
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static(cc));
                resp
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.cache.enabled = true;
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    let url = format!("http://{proxy_addr}/v1/chat/completions");
    for _ in 0..2 {
        let resp = client
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(b"{\"model\":\"mock-model\"}".to_vec())
            .send()
            .await
            .expect("resp");
        assert_eq!(
            resp.headers()
                .get("x-llmproxy-cache")
                .and_then(|v| v.to_str().ok()),
            Some("BYPASS")
        );
        let _ = resp.bytes().await.expect("consume");
    }

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(store.summary(5).expect("stats").cache_hits, 0);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn serves_cache_hit_even_after_daily_budget_is_exhausted() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "model": "gpt-4o-mini",
                    "usage": { "prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500 }
                }))
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.cache.enabled = true;
    // 1st call costs $0.00045, exhausting the $0.0001 budget.
    cfg.daily_budget_usd = Some(0.0001);

    let pricing = PricingTable::from_toml_str(
        r#"
[models."gpt-4o-mini"]
input_per_million = 0.15
output_per_million = 0.60
"#,
    )
    .expect("pricing");
    let store = TelemetryStore::open_in_memory().expect("in-memory db");
    let app = build_app_with_state(cfg, store.clone(), pricing).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let client = reqwest::Client::new();
    let url = format!("http://{proxy_addr}/v1/chat/completions");
    let body = b"{\"model\":\"gpt-4o-mini\",\"messages\":[]}".to_vec();

    let r1 = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), StatusCode::OK);
    let _ = r1.bytes().await.expect("b1");

    // 2nd identical request is a $0.00 cache HIT and succeeds even over budget.
    let r2 = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers()
            .get("x-llmproxy-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let _ = r2.bytes().await.expect("b2");

    // A different uncached request IS blocked by the exhausted budget.
    let r3 = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .body(
            b"{\"model\":\"gpt-4o-mini\",\"messages\":[{\"role\":\"user\",\"content\":\"new\"}]}"
                .to_vec(),
        )
        .send()
        .await
        .expect("r3");
    assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);

    assert_eq!(hits.load(Ordering::SeqCst), 1);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn body_logging_is_opt_in_and_never_stores_raw_secrets() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let echoed = fake_openai_key();
            Json(json!({ "model": "mock-model", "reply": format!("hello world {echoed}") }))
        }),
    );
    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;

    // 1. Default (`log_bodies = false`): no bodies stored.
    let cfg_off =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    assert!(!cfg_off.log_bodies);
    let store_off = TelemetryStore::open_in_memory().expect("db");
    let app_off =
        build_app_with_state(cfg_off, store_off.clone(), PricingTable::default()).expect("app");
    let (addr_off, task_off) = spawn_router(app_off).await;

    let client = reqwest::Client::new();
    let r = client
        .post(format!("http://{addr_off}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"mock-model\",\"prompt\":\"private\"}".to_vec())
        .send()
        .await
        .expect("resp");
    let _ = r.bytes().await.expect("consume");
    let id_off = store_off.summary(1).expect("stats").recent[0].id;
    assert_eq!(
        store_off.body_snapshot(id_off).expect("snap"),
        Some(rusty_llmproxy::telemetry::BodySnapshot {
            request_body: None,
            response_body: None,
        })
    );
    task_off.abort();

    // 2. Opt-in (`log_bodies = true`, `Redact` mode): stores redacted request + response.
    let mut cfg_on =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg_on.log_bodies = true;
    cfg_on.firewall_mode = FirewallMode::Redact;
    let store_on = TelemetryStore::open_in_memory().expect("db");
    let app_on =
        build_app_with_state(cfg_on, store_on.clone(), PricingTable::default()).expect("app");
    let (addr_on, task_on) = spawn_router(app_on).await;

    let secret = fake_openai_key();
    let payload = json!({
        "model": "mock-model",
        "messages": [{ "role": "user", "content": format!("my key is {secret}") }]
    });
    let r = client
        .post(format!("http://{addr_on}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("ser"))
        .send()
        .await
        .expect("resp");
    let _ = r.bytes().await.expect("consume");
    let id_on = store_on.summary(1).expect("stats").recent[0].id;
    let snap = store_on
        .body_snapshot(id_on)
        .expect("snap")
        .expect("row exists");
    let req_text = snap.request_body.expect("request body stored");
    let resp_text = snap.response_body.expect("response body stored");
    assert!(
        !req_text.contains(&secret),
        "raw secret must never be logged"
    );
    assert!(req_text.contains("[REDACTED:OPENAI_API_KEY]"));
    assert!(resp_text.contains("hello world"));
    assert!(
        !resp_text.contains(&secret),
        "echoed secret in response_body must be redacted"
    );
    assert!(resp_text.contains("[REDACTED:OPENAI_API_KEY]"));
    task_on.abort();

    // 3. Opt-in (`log_bodies = true`, `Block` mode): blocked request body stays NULL.
    let mut cfg_blk =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg_blk.log_bodies = true;
    cfg_blk.firewall_mode = FirewallMode::Block;
    let store_blk = TelemetryStore::open_in_memory().expect("db");
    let app_blk =
        build_app_with_state(cfg_blk, store_blk.clone(), PricingTable::default()).expect("app");
    let (addr_blk, task_blk) = spawn_router(app_blk).await;

    let r_blk = client
        .post(format!("http://{addr_blk}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("ser"))
        .send()
        .await
        .expect("blocked");
    assert_eq!(r_blk.status(), StatusCode::BAD_REQUEST);
    let _ = r_blk.bytes().await.expect("consume");
    let id_blk = store_blk.summary(1).expect("stats").recent[0].id;
    assert_eq!(
        store_blk.body_snapshot(id_blk).expect("snap"),
        Some(rusty_llmproxy::telemetry::BodySnapshot {
            request_body: None,
            response_body: None,
        })
    );
    task_blk.abort();

    upstream_task.abort();
}

#[tokio::test]
async fn bypasses_cache_when_request_was_redacted_to_prevent_collisions() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = hits.clone();
            move || async move {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                Json(json!({ "call": n }))
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let mut cfg =
        Config::parse_values("127.0.0.1:0", &format!("http://{upstream_addr}")).expect("config");
    cfg.cache.enabled = true;
    cfg.firewall_mode = FirewallMode::Redact;
    let store = TelemetryStore::open_in_memory().expect("db");
    let app =
        build_app_with_state(cfg, store.clone(), PricingTable::default()).expect("build proxy");
    let (proxy_addr, proxy_task) = spawn_router(app).await;

    let key1 = format!("sk-proj-{}", "111111111111111111111111");
    let key2 = format!("sk-proj-{}", "222222222222222222222222");
    let client = reqwest::Client::new();
    let url = format!("http://{proxy_addr}/v1/chat/completions");

    for (expected_call, key) in [(1, key1), (2, key2)] {
        let payload = json!({
            "model": "mock-model",
            "messages": [{ "role": "user", "content": format!("check {key}") }]
        });
        let resp = client
            .post(&url)
            .header(AUTHORIZATION, FAKE_KEY_A)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&payload).expect("ser"))
            .send()
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-llmproxy-cache")
                .and_then(|v| v.to_str().ok()),
            Some("BYPASS")
        );
        let body = String::from_utf8(resp.bytes().await.expect("b").to_vec()).expect("utf8");
        assert!(body.contains(&format!("\"call\":{expected_call}")));
    }

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(store.summary(5).expect("stats").cache_hits, 0);

    proxy_task.abort();
    upstream_task.abort();
}
