use std::net::SocketAddr;
use std::time::Duration;

use axum::{
    body::Bytes,
    http::{header::AUTHORIZATION, header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use rusty_llmproxy::{build_app, config::Config};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

// Synthetic test API key — never use real credentials in tests.
const FAKE_TEST_KEY: &str = "Bearer sk-test-fake-0000";

/// Start an Axum router on an ephemeral localhost port (`127.0.0.1:0`).
/// Using port 0 lets tests run in parallel without port collisions.
async fn spawn_router(router: Router) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral test listener");
    let addr = listener.local_addr().expect("read local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, handle)
}

/// Start the proxy pointing at `upstream_base_url` on an ephemeral port.
async fn spawn_proxy(upstream_base_url: String) -> (SocketAddr, JoinHandle<()>) {
    let config =
        Config::parse_values("127.0.0.1:0", &upstream_base_url).expect("valid test proxy config");
    let app = build_app(config).expect("build proxy app");
    spawn_router(app).await
}

/// Helper to encode a string as one HTTP/1.1 chunked-transfer-encoding frame.
async fn write_http_chunk(stream: &mut tokio::net::TcpStream, data: &str) {
    let frame = format!("{:x}\r\n{}\r\n", data.len(), data);
    stream
        .write_all(frame.as_bytes())
        .await
        .expect("write chunk frame");
    stream.flush().await.expect("flush chunk frame");
}

/// Read an entire HTTP/1.1 request (headers + Content-Length body) from TCP.
async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut temp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut temp).await.expect("read request bytes");
        assert!(n > 0, "client closed connection before sending headers");
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_length = headers_str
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

    let total_needed = header_end + content_length;
    while buf.len() < total_needed {
        let n = stream.read(&mut temp).await.expect("read request body");
        assert!(n > 0, "client closed connection before sending full body");
        buf.extend_from_slice(&temp[..n]);
    }

    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test]
async fn healthz_endpoint_remains_ok() {
    let (proxy_addr, proxy_task) = spawn_proxy("http://127.0.0.1:9090".to_string()).await;

    let resp = reqwest::get(format!("http://{proxy_addr}/healthz"))
        .await
        .expect("GET /healthz should succeed");
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = resp.bytes().await.expect("read healthz bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("parse healthz JSON");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "rusty-llmproxy");
    assert_eq!(body["upstream_base_url"], "http://127.0.0.1:9090");

    proxy_task.abort();
}

#[tokio::test]
async fn forwards_non_streaming_chat_completion_and_auth_header() {
    let (seen_tx, seen_rx) = oneshot::channel::<(String, String, Value)>();
    let seen_tx = std::sync::Arc::new(tokio::sync::Mutex::new(Some(seen_tx)));

    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post({
            let seen_tx = seen_tx.clone();
            move |headers: HeaderMap, body: Bytes| async move {
                let auth = headers
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let content_type = headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let json_body: Value =
                    serde_json::from_slice(&body).expect("upstream received valid JSON");

                if let Some(tx) = seen_tx.lock().await.take() {
                    let _ = tx.send((auth, content_type, json_body));
                }

                let mut resp = Json(json!({
                    "id": "chatcmpl-test-123",
                    "object": "chat.completion",
                    "model": "mock-model",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "Hello from mock!" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9 }
                }))
                .into_response();
                resp.headers_mut()
                    .insert("x-request-id", HeaderValue::from_static("req-mock-001"));
                resp
            }
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let (proxy_addr, proxy_task) = spawn_proxy(format!("http://{upstream_addr}")).await;

    let request_payload = json!({
        "model": "mock-model",
        "stream": false,
        "messages": [{ "role": "user", "content": "Say hi" }]
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(AUTHORIZATION, FAKE_TEST_KEY)
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&request_payload).expect("serialize request"))
        .send()
        .await
        .expect("proxy request should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("req-mock-001")
    );

    let bytes = resp.bytes().await.expect("read proxied response bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("parse proxied JSON");
    assert_eq!(body["id"], "chatcmpl-test-123");
    assert_eq!(body["choices"][0]["message"]["content"], "Hello from mock!");

    let (seen_auth, seen_ct, seen_body) = seen_rx.await.expect("upstream should receive request");
    assert_eq!(seen_auth, FAKE_TEST_KEY);
    assert!(seen_ct.starts_with("application/json"));
    assert_eq!(seen_body, request_payload);

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn streams_sse_chunks_in_real_time_without_buffering() {
    // Gate channel proves streaming is truly real-time:
    // the mock upstream pauses AFTER sending chunk 1 and will NOT send chunk 2
    // until our test client has already received chunk 1 through the proxy.
    let (release_tx, release_rx) = oneshot::channel::<()>();

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock SSE upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream local addr");

    let upstream_task = tokio::spawn(async move {
        let (mut socket, _) = upstream_listener.accept().await.expect("accept connection");
        let raw_req = read_http_request(&mut socket).await;
        assert!(
            raw_req.starts_with("POST /v1/chat/completions HTTP/1.1"),
            "unexpected request line: {raw_req}"
        );
        assert!(
            raw_req.to_ascii_lowercase().contains(&format!(
                "authorization: {}",
                FAKE_TEST_KEY.to_ascii_lowercase()
            )),
            "expected fake authorization header to be forwarded"
        );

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
            .expect("write SSE headers");

        // Chunk 1 goes out immediately.
        write_http_chunk(
            &mut socket,
            "data: {\"id\":\"chatcmpl-sse-1\",\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n",
        )
        .await;

        // Pause until the client proves it already received chunk 1.
        let _ = release_rx.await;

        write_http_chunk(
            &mut socket,
            "data: {\"id\":\"chatcmpl-sse-1\",\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\n",
        )
        .await;
        write_http_chunk(&mut socket, "data: [DONE]\n\n").await;

        // End of HTTP/1.1 chunked body.
        socket
            .write_all(b"0\r\n\r\n")
            .await
            .expect("write terminator");
        socket.flush().await.expect("flush terminator");
    });

    let (proxy_addr, proxy_task) = spawn_proxy(format!("http://{upstream_addr}")).await;

    let client = reqwest::Client::new();
    let stream_payload = json!({
        "model": "mock-stream-model",
        "stream": true,
        "messages": [{ "role": "user", "content": "Stream hello" }]
    });
    let mut resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(AUTHORIZATION, FAKE_TEST_KEY)
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&stream_payload).expect("serialize stream request"))
        .send()
        .await
        .expect("streaming request should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );

    // Must receive chunk 1 BEFORE releasing the upstream gate.
    let mut first_part = String::new();
    while !first_part.contains("Hello") {
        let maybe_chunk = timeout(Duration::from_secs(3), resp.chunk())
            .await
            .expect("proxy buffered SSE instead of streaming chunk 1 immediately")
            .expect("read stream chunk");
        let chunk = maybe_chunk.expect("stream ended before chunk 1 arrived");
        first_part.push_str(&String::from_utf8_lossy(&chunk));
    }

    // Now unblock chunk 2 and `[DONE]`.
    release_tx
        .send(())
        .expect("release upstream for remaining SSE chunks");

    let mut rest = String::new();
    while let Some(chunk) = timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("timed out waiting for remaining SSE chunks")
        .expect("read remaining stream chunk")
    {
        rest.push_str(&String::from_utf8_lossy(&chunk));
    }

    assert!(rest.contains(" world"), "missing second delta: {rest}");
    assert!(rest.contains("[DONE]"), "missing [DONE] marker: {rest}");

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn preserves_upstream_error_status_and_body() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async move {
            let body = json!({
                "error": {
                    "message": "Rate limit exceeded",
                    "type": "rate_limit_error"
                }
            });
            (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response()
        }),
    );

    let (upstream_addr, upstream_task) = spawn_router(mock_upstream).await;
    let (proxy_addr, proxy_task) = spawn_proxy(format!("http://{upstream_addr}")).await;

    let client = reqwest::Client::new();
    let req_bytes =
        serde_json::to_vec(&json!({ "model": "mock-model", "messages": [] })).expect("serialize");
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(req_bytes)
        .send()
        .await
        .expect("proxy should forward upstream error response");

    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = resp.bytes().await.expect("read error response bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("parse error JSON");
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert_eq!(body["error"]["message"], "Rate limit exceeded");

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn returns_502_when_upstream_is_unreachable() {
    // Bind and immediately drop a listener to grab a port with nothing listening.
    let dead_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral listener");
    let dead_addr = dead_listener.local_addr().expect("read dead addr");
    drop(dead_listener);

    let (proxy_addr, proxy_task) = spawn_proxy(format!("http://{dead_addr}")).await;

    let client = reqwest::Client::new();
    let req_bytes =
        serde_json::to_vec(&json!({ "model": "mock-model", "messages": [] })).expect("serialize");
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .body(req_bytes)
        .send()
        .await
        .expect("proxy should respond with 502 instead of hanging");

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let bytes = resp.bytes().await.expect("read 502 response bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("parse 502 error JSON");
    assert_eq!(body["error"]["type"], "proxy_error");

    proxy_task.abort();
}
