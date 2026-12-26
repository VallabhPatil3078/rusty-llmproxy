use std::time::Instant;

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{
        header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::AppState;

/// Minimal subset of request JSON fields parsed solely for metadata logging.
/// We still forward the original raw bytes unchanged so unknown provider fields
/// (tools, response_format, reasoning options, etc.) pass straight through.
#[derive(Debug, Default, Deserialize)]
struct ChatRequestMeta {
    model: Option<String>,
    #[serde(default)]
    stream: bool,
}

#[derive(Serialize)]
struct ProxyErrorBody {
    error: ProxyErrorDetail,
}

#[derive(Serialize)]
struct ProxyErrorDetail {
    message: String,
    #[serde(rename = "type")]
    error_type: &'static str,
}

/// Headers that are safe to copy back from the upstream LLM API to our client.
/// Hop-by-hop headers (`connection`, `transfer-encoding`, `content-length`) are
/// intentionally skipped so Axum/Hyper can frame the streamed body accurately.
const FORWARDED_RESPONSE_HEADERS: [HeaderName; 4] = [
    CONTENT_TYPE,
    CACHE_CONTROL,
    HeaderName::from_static("x-request-id"),
    HeaderName::from_static("openai-request-id"),
];

/// Forward `POST /v1/chat/completions` to the configured upstream API.
///
/// For streaming (`"stream": true`) responses, `reqwest::Response::bytes_stream()`
/// is passed straight into `axum::body::Body::from_stream(...)`. Each chunk is
/// yielded to the client as soon as it arrives from upstream, preserving
/// real-time Server-Sent Events (SSE) without buffering the full response.
pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started_at = Instant::now();
    let meta = extract_request_meta(&body);
    let model = meta.model.as_deref().unwrap_or("unknown");

    let upstream_url = format!("{}/v1/chat/completions", state.config.upstream_base_url);
    let mut request = state.http_client.post(&upstream_url);

    // Copy only the request headers needed by OpenAI-compatible upstreams.
    // Never log the Authorization header value.
    if let Some(auth) = headers.get(AUTHORIZATION) {
        request = request.header(AUTHORIZATION, auth);
    }
    if let Some(accept) = headers.get(ACCEPT) {
        request = request.header(ACCEPT, accept);
    }
    if let Some(content_type) = headers.get(CONTENT_TYPE) {
        request = request.header(CONTENT_TYPE, content_type);
    } else {
        request = request.header(CONTENT_TYPE, "application/json");
    }

    let upstream_resp = match request.body(body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            let latency_ms = started_at.elapsed().as_millis() as u64;
            // Strip URL details so credentials or query params never appear in logs.
            let safe_err = err.without_url();
            tracing::warn!(
                model,
                stream = meta.stream,
                latency_ms,
                error = %safe_err,
                "Upstream request failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "Upstream request failed");
        }
    };

    let status = upstream_resp.status();
    let latency_ms = started_at.elapsed().as_millis() as u64;

    // Log metadata only; prompt and response bodies stay out of logs by default.
    tracing::info!(
        status = status.as_u16(),
        model,
        stream = meta.stream,
        latency_ms,
        "Forwarded chat completion"
    );

    let mut builder = Response::builder().status(status);
    if let Some(resp_headers) = builder.headers_mut() {
        copy_response_headers(upstream_resp.headers(), resp_headers);
    }

    // Wrap the upstream byte stream directly so Axum flushes SSE chunks live.
    let stream = upstream_resp.bytes_stream();
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|err| {
            tracing::error!(error = %err, "Failed to build proxy response");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to build proxy response",
            )
        })
}

/// Extract `model` and `stream` from JSON without rejecting malformed bodies.
/// If parsing fails, we still forward the raw payload so upstream responds with
/// its own standard validation error.
fn extract_request_meta(body: &[u8]) -> ChatRequestMeta {
    serde_json::from_slice(body).unwrap_or_default()
}

/// Copy selected upstream headers onto the outgoing response.
/// Adds `Cache-Control: no-cache` for SSE streams when the upstream omitted it,
/// discouraging intermediaries from buffering live event chunks.
fn copy_response_headers(source: &HeaderMap, target: &mut HeaderMap) {
    for name in &FORWARDED_RESPONSE_HEADERS {
        if let Some(value) = source.get(name) {
            target.insert(name.clone(), value.clone());
        }
    }

    let is_sse = source
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse && !target.contains_key(CACHE_CONTROL) {
        target.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
}

/// Build a JSON error response in an OpenAI-compatible shape.
/// `Json(...).into_response()` never panics, avoiding `.unwrap()` in handlers.
fn error_response(status: StatusCode, message: &str) -> Response {
    let payload = ProxyErrorBody {
        error: ProxyErrorDetail {
            message: message.to_string(),
            error_type: "proxy_error",
        },
    };
    (status, Json(payload)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_model_and_stream_metadata() {
        let body = br#"{"model":"gpt-4o-mini","stream":true,"messages":[]}"#;
        let meta = extract_request_meta(body);
        assert_eq!(meta.model.as_deref(), Some("gpt-4o-mini"));
        assert!(meta.stream);
    }

    #[test]
    fn defaults_metadata_on_invalid_or_minimal_json() {
        let meta_invalid = extract_request_meta(b"not-json");
        assert_eq!(meta_invalid.model, None);
        assert!(!meta_invalid.stream);

        let meta_minimal = extract_request_meta(br#"{"messages":[]}"#);
        assert_eq!(meta_minimal.model, None);
        assert!(!meta_minimal.stream);
    }

    #[test]
    fn adds_no_cache_header_for_sse_responses() {
        let mut upstream = HeaderMap::new();
        upstream.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        upstream.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("123"),
        );

        let mut outgoing = HeaderMap::new();
        copy_response_headers(&upstream, &mut outgoing);

        assert_eq!(
            outgoing.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/event-stream")
        );
        assert_eq!(
            outgoing.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert!(!outgoing.contains_key("content-length"));
    }
}
