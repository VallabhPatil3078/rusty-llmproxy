use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use axum::{http::header::CONTENT_TYPE, routing::post, Json, Router};
use rusty_llmproxy::{
    build_app_with_state, config::Config, pricing::PricingTable, telemetry::TelemetryStore,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn test_pricing() -> PricingTable {
    PricingTable::from_toml_str(
        r#"
[models."gpt-4o-mini"]
input_per_million = 0.15
output_per_million = 0.60
"#,
    )
    .expect("valid test pricing TOML")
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

async fn spawn_proxy_with_store(
    upstream_base_url: String,
    store: TelemetryStore,
) -> (SocketAddr, JoinHandle<()>) {
    let config = Config::parse_values("127.0.0.1:0", &upstream_base_url).expect("valid config");
    let app = build_app_with_state(config, store, test_pricing()).expect("build proxy app");
    spawn_router(app).await
}

async fn write_http_chunk(stream: &mut tokio::net::TcpStream, data: &str) {
    let frame = format!("{:x}\r\n{}\r\n", data.len(), data);
    stream
        .write_all(frame.as_bytes())
        .await
        .expect("write chunk frame");
    stream.flush().await.expect("flush chunk frame");
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut temp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut temp).await.expect("read request bytes");
        assert!(n > 0, "client closed before headers");
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut temp).await.expect("read body bytes");
        assert!(n > 0, "client closed before body");
        buf.extend_from_slice(&temp[..n]);
    }
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test]
async fn records_non_streaming_tokens_cost_and_fallback_model() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "id": "chatcmpl-usage-1",
                "model": "gpt-4o-mini",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "ok" },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 500,
                    "total_tokens": 1500
                }
            }))
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let store = TelemetryStore::open_in_memory().expect("open in-memory db");
    let (proxy_addr, proxy_task) =
        spawn_proxy_with_store(format!("http://{upstream_addr}"), store.clone()).await;

    let client = reqwest::Client::new();
    // Omit `model` or send whitespace so telemetry falls back to response model.
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&json!({ "model": "   ", "messages": [] })).expect("serialize"))
        .send()
        .await
        .expect("proxy request");

    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let _ = resp.bytes().await.expect("consume full response body");

    let stats = store.summary(5).expect("query stats");
    assert_eq!(stats.total_requests, 1);
    assert_eq!(stats.error_requests, 0);
    assert_eq!(stats.prompt_tokens, 1000);
    assert_eq!(stats.completion_tokens, 500);
    assert_eq!(stats.total_tokens, 1500);
    assert!((stats.total_cost_usd - 0.00045).abs() < 1e-12);
    assert_eq!(stats.recent[0].model, "gpt-4o-mini");
    assert_eq!(stats.recent[0].error_kind, None);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn records_streaming_sse_usage_across_split_chunks() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind SSE listener");
    let upstream_addr = listener.local_addr().expect("local addr");

    let upstream_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        socket
            .write_all(headers.as_bytes())
            .await
            .expect("write headers");
        write_http_chunk(
            &mut socket,
            "data: {\"model\":\"gpt-4o-mini\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n",
        )
        .await;
        // Split the final usage JSON event right in the middle across two TCP chunks.
        write_http_chunk(&mut socket, "data: {\"choices\":[],\"usa").await;
        write_http_chunk(
            &mut socket,
            "ge\":{\"prompt_tokens\":2000,\"completion_tokens\":1000,\"total_tokens\":3000}}\n\n",
        )
        .await;
        write_http_chunk(&mut socket, "data: [DONE]\n\n").await;
        socket.write_all(b"0\r\n\r\n").await.expect("write end");
        socket.flush().await.expect("flush end");
    });

    let store = TelemetryStore::open_in_memory().expect("open in-memory db");
    let (proxy_addr, proxy_task) =
        spawn_proxy_with_store(format!("http://{upstream_addr}"), store.clone()).await;

    let client = reqwest::Client::new();
    let payload = json!({
        "model": "gpt-4o-mini",
        "stream": true,
        "stream_options": { "include_usage": true },
        "messages": [{ "role": "user", "content": "Hi" }]
    });
    let mut resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).expect("serialize"))
        .send()
        .await
        .expect("send SSE request");

    while let Some(_chunk) = timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("timeout")
        .expect("read chunk")
    {}

    let stats = store.summary(5).expect("query stats");
    assert_eq!(stats.total_requests, 1);
    assert_eq!(stats.prompt_tokens, 2000);
    assert_eq!(stats.completion_tokens, 1000);
    assert_eq!(stats.total_tokens, 3000);
    // 2000 @ $0.15/M = $0.00030; 1000 @ $0.60/M = $0.00060 -> $0.00090
    assert!((stats.total_cost_usd - 0.00090).abs() < 1e-12);
    assert!(stats.recent[0].stream);

    upstream_task.await.expect("mock task panicked");
    proxy_task.abort();
}

#[tokio::test]
async fn records_mid_stream_disconnect_and_unreachable_errors() {
    // 1. Mid-stream disconnect
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind disconnect listener");
    let disc_addr = listener.local_addr().expect("local addr");
    let disc_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        socket
            .write_all(headers.as_bytes())
            .await
            .expect("write headers");
        write_http_chunk(&mut socket, "data: partial\n\n").await;
        drop(socket);
    });

    let store = TelemetryStore::open_in_memory().expect("open in-memory db");
    let (proxy_addr, proxy_task) =
        spawn_proxy_with_store(format!("http://{disc_addr}"), store.clone()).await;

    let client = reqwest::Client::new();
    let mut resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"unknown-m\",\"stream\":true}".to_vec())
        .send()
        .await
        .expect("initial headers");

    while let Ok(Some(_)) = timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("should end")
    {}

    disc_task.await.expect("disconnect task panicked");
    proxy_task.abort();

    // 2. Unreachable upstream (502)
    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind dead");
    let dead_addr = dead.local_addr().expect("dead addr");
    drop(dead);

    let (proxy2_addr, proxy2_task) =
        spawn_proxy_with_store(format!("http://{dead_addr}"), store.clone()).await;
    let resp502 = client
        .post(format!("http://{proxy2_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"gpt-4o-mini\"}".to_vec())
        .send()
        .await
        .expect("502 response");
    assert_eq!(resp502.status(), axum::http::StatusCode::BAD_GATEWAY);
    proxy2_task.abort();

    let stats = store.summary(10).expect("query stats");
    assert_eq!(stats.total_requests, 2);
    assert_eq!(stats.error_requests, 2);
    assert_eq!(
        stats.recent[0].error_kind.as_deref(),
        Some("upstream_request_error")
    );
    assert_eq!(stats.recent[0].status, 502);
    assert_eq!(
        stats.recent[1].error_kind.as_deref(),
        Some("upstream_stream_error")
    );
    assert_eq!(stats.recent[1].estimated_cost_usd, None);
}

#[test]
fn stats_cli_outputs_json_and_table_and_handles_missing_db() {
    let bin = env!("CARGO_BIN_EXE_rusty-llmproxy");
    let temp_dir = std::env::temp_dir();
    let missing_db = temp_dir.join("rusty-llmproxy-missing-test.db");
    let _ = std::fs::remove_file(&missing_db);

    // Missing DB prints a friendly message and exits 0.
    let out_missing = Command::new(bin)
        .args(["stats", "--db", missing_db.to_str().expect("utf8 path")])
        .output()
        .expect("run stats on missing db");
    assert!(out_missing.status.success());
    let stdout_missing = String::from_utf8_lossy(&out_missing.stdout);
    assert!(stdout_missing.contains("No telemetry database found"));

    // Real DB written to temp path, read back via `stats --json` and table mode.
    let db_path = temp_dir.join(format!("rusty-llmproxy-cli-test-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    let store = TelemetryStore::open(&db_path).expect("create temp db");
    store
        .record(&rusty_llmproxy::telemetry::RequestLogEntry {
            ts_ms: 1_700_000_000_000,
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            stream: false,
            status: 200,
            ttfb_ms: 50,
            duration_ms: 75,
            prompt_tokens: Some(1000),
            completion_tokens: Some(500),
            total_tokens: Some(1500),
            estimated_cost_usd: Some(0.00045),
            error_kind: None,
            redactions: 0,
            cache_hit: false,
            request_body: None,
            response_body: None,
            ..Default::default()
        })
        .expect("seed row");
    drop(store);

    let out_json = Command::new(bin)
        .args([
            "stats",
            "--db",
            db_path.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run stats --json");
    assert!(out_json.status.success());
    let parsed: Value = serde_json::from_slice(&out_json.stdout).expect("parse stats JSON");
    assert_eq!(parsed["total_requests"], 1);
    assert_eq!(parsed["total_tokens"], 1500);
    assert_eq!(parsed["by_model"][0]["model"], "gpt-4o-mini");

    let out_table = Command::new(bin)
        .args(["stats", "--db", db_path.to_str().expect("utf8 path")])
        .output()
        .expect("run stats table");
    assert!(out_table.status.success());
    let table_text = String::from_utf8_lossy(&out_table.stdout);
    assert!(table_text.contains("gpt-4o-mini"));
    assert!(table_text.contains("1500"));

    // Clean up temp SQLite + WAL/SHM files.
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}

#[tokio::test]
async fn records_client_disconnected_when_dropped_mid_sse() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind SSE listener");
    let upstream_addr = listener.local_addr().expect("local addr");
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    let upstream_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        socket
            .write_all(headers.as_bytes())
            .await
            .expect("write headers");
        write_http_chunk(
            &mut socket,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n",
        )
        .await;
        let _ = release_rx.await;
    });

    let store = TelemetryStore::open_in_memory().expect("open in-memory db");
    let (proxy_addr, proxy_task) =
        spawn_proxy_with_store(format!("http://{upstream_addr}"), store.clone()).await;

    let client = reqwest::Client::new();
    let mut resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(b"{\"model\":\"gpt-4o-mini\",\"stream\":true}".to_vec())
        .send()
        .await
        .expect("start SSE");

    // Read the first chunk then drop the response to simulate client cancellation.
    let first = timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("chunk 1 timeout")
        .expect("chunk 1 ok");
    assert!(first.is_some());
    drop(resp);

    // Give the proxy a brief moment to observe TCP close and drop TelemetryStream.
    let mut found = false;
    for _ in 0..20 {
        let stats = store.summary(5).expect("query stats");
        if stats.total_requests == 1 {
            assert_eq!(
                stats.recent[0].error_kind.as_deref(),
                Some("client_disconnected")
            );
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(found, "expected client_disconnected telemetry row");

    let _ = release_tx.send(());
    upstream_task.await.expect("mock task panicked");
    proxy_task.abort();
}

#[test]
fn stats_cli_handles_recent_zero_missing_json_and_corrupt_db() {
    let bin = env!("CARGO_BIN_EXE_rusty-llmproxy");
    let temp_dir = std::env::temp_dir();

    // Missing DB with --json exits 0 and emits valid empty summary JSON.
    let missing_db = temp_dir.join(format!("rusty-llmproxy-missing-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&missing_db);
    let out_missing_json = Command::new(bin)
        .args([
            "stats",
            "--db",
            missing_db.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("stats missing json");
    assert!(out_missing_json.status.success());
    let parsed_empty: Value =
        serde_json::from_slice(&out_missing_json.stdout).expect("valid empty JSON");
    assert_eq!(parsed_empty["total_requests"], 0);

    // Corrupt DB file exits non-zero cleanly.
    let corrupt_db = temp_dir.join(format!("rusty-llmproxy-corrupt-{}.db", std::process::id()));
    std::fs::write(&corrupt_db, b"not a sqlite database").expect("write corrupt file");
    let out_corrupt = Command::new(bin)
        .args(["stats", "--db", corrupt_db.to_str().expect("utf8")])
        .output()
        .expect("stats corrupt db");
    assert!(!out_corrupt.status.success());
    let _ = std::fs::remove_file(&corrupt_db);

    // --recent 0 returns empty recent array.
    let db_path = temp_dir.join(format!("rusty-llmproxy-recent0-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let store = TelemetryStore::open(&db_path).expect("create db");
    store
        .record(&rusty_llmproxy::telemetry::RequestLogEntry {
            ts_ms: 1_700_000_000_000,
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            stream: false,
            status: 200,
            ttfb_ms: 10,
            duration_ms: 20,
            prompt_tokens: Some(10),
            completion_tokens: Some(5),
            total_tokens: Some(15),
            estimated_cost_usd: Some(0.0000045),
            error_kind: None,
            redactions: 0,
            cache_hit: false,
            request_body: None,
            response_body: None,
            ..Default::default()
        })
        .expect("seed row");
    drop(store);

    let out_recent0 = Command::new(bin)
        .args([
            "stats",
            "--db",
            db_path.to_str().expect("utf8"),
            "--recent",
            "0",
            "--json",
        ])
        .output()
        .expect("stats recent 0");
    assert!(out_recent0.status.success());
    let parsed_r0: Value = serde_json::from_slice(&out_recent0.stdout).expect("parse json");
    assert_eq!(parsed_r0["total_requests"], 1);
    assert_eq!(parsed_r0["recent"].as_array().map(Vec::len), Some(0));

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}
