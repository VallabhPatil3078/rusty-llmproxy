use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{
        header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, RETRY_AFTER},
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    Json,
};
use futures_core::Stream;
use serde::{Deserialize, Serialize};

use crate::firewall::FirewallDecision;
use crate::pricing::PricingTable;
use crate::telemetry::{now_unix_ms, RequestLogEntry, TelemetryStore};
use crate::usage::UsageCollector;
use crate::AppState;

/// Cap logged model identifiers so oversized client inputs cannot flood logs.
const MAX_LOG_MODEL_CHARS: usize = 128;

/// Minimal subset of request JSON fields parsed solely for metadata logging.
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
/// Hop-by-hop headers (`connection`, `keep-alive`, `upgrade`, `transfer-encoding`,
/// `content-length`) are intentionally skipped so Axum/Hyper frames bodies safely.
/// Any `x-ratelimit-*` headers are also copied to preserve SDK backoff signals.
const FORWARDED_RESPONSE_HEADERS: [HeaderName; 5] = [
    CONTENT_TYPE,
    CACHE_CONTROL,
    RETRY_AFTER,
    HeaderName::from_static("x-request-id"),
    HeaderName::from_static("openai-request-id"),
];

const REDACTED_COUNT_HEADER: HeaderName = HeaderName::from_static("x-llmproxy-redacted");

/// Forward `POST /v1/chat/completions` to the configured upstream API.
///
/// Order of checks before contacting upstream:
/// 1. Sliding-window rate limit (`RATE_LIMIT_RPM`)
/// 2. Daily UTC spend cap (`DAILY_BUDGET_USD`)
/// 3. Secret/PII firewall (`SECRET_FIREWALL_MODE`: redact / block / off)
///
/// Responses stream immediately via `TelemetryStream` so SSE stays unbuffered
/// while token usage, cost, duration, redaction counts, and errors are logged.
pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started_at = Instant::now();
    let raw_meta = extract_request_meta(&body);
    let stream_flag = raw_meta.stream;
    // Always sanitize the client-supplied `model` before logging or persisting
    // when the firewall is active, so a secret inside `"model"` never leaks.
    let raw_request_model = raw_meta
        .model
        .as_deref()
        .filter(|m| !m.trim().is_empty())
        .map(|m| {
            if state.config.firewall_mode == crate::config::FirewallMode::Off {
                truncate_for_log(m)
            } else {
                truncate_for_log(&state.firewall.redact_text(m))
            }
        });
    let log_model = raw_request_model.as_deref().unwrap_or("unknown");

    // 1. Sliding-window rate limit check (fast, in-memory).
    if let Some(limiter) = &state.rate_limiter {
        if let Err(retry_after_secs) = limiter.check_and_record() {
            let elapsed_ms = started_at.elapsed().as_millis() as u64;
            tracing::warn!(
                model = log_model,
                stream = stream_flag,
                retry_after_secs,
                "Rate limit exceeded"
            );
            record_telemetry(
                &state.telemetry,
                RequestLogEntry {
                    ts_ms: now_unix_ms(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions".to_string(),
                    model: log_model.to_string(),
                    stream: stream_flag,
                    status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    ttfb_ms: elapsed_ms,
                    duration_ms: elapsed_ms,
                    prompt_tokens: None,
                    completion_tokens: None,
                    total_tokens: None,
                    estimated_cost_usd: None,
                    error_kind: Some("rate_limit_exceeded".to_string()),
                    redactions: 0,
                },
            );
            let mut resp = error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded",
                "rate_limit_exceeded",
            );
            if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return resp;
        }
    }

    // 2. Daily UTC spend cap check (offloaded so Tokio workers never block).
    if let Some(budget_usd) = state.config.daily_budget_usd {
        let telemetry = state.telemetry.clone();
        let spent_result = tokio::task::spawn_blocking(move || telemetry.today_cost_usd()).await;
        match spent_result {
            Ok(Ok(spent_usd)) => {
                if spent_usd >= budget_usd {
                    let elapsed_ms = started_at.elapsed().as_millis() as u64;
                    tracing::warn!(
                        model = log_model,
                        stream = stream_flag,
                        spent_usd,
                        budget_usd,
                        "Daily budget cap exceeded"
                    );
                    record_telemetry(
                        &state.telemetry,
                        RequestLogEntry {
                            ts_ms: now_unix_ms(),
                            method: "POST".to_string(),
                            path: "/v1/chat/completions".to_string(),
                            model: log_model.to_string(),
                            stream: stream_flag,
                            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                            ttfb_ms: elapsed_ms,
                            duration_ms: elapsed_ms,
                            prompt_tokens: None,
                            completion_tokens: None,
                            total_tokens: None,
                            estimated_cost_usd: None,
                            error_kind: Some("budget_exceeded".to_string()),
                            redactions: 0,
                        },
                    );
                    return error_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Daily budget cap exceeded",
                        "budget_exceeded",
                    );
                }
            }
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "Budget check failed; failing closed");
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to verify daily budget",
                    "budget_check_error",
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "Budget check task failed; failing closed");
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to verify daily budget",
                    "budget_check_error",
                );
            }
        }
    }

    // 3. Secret/PII firewall check on outgoing request body (never scans Authorization header).
    let (forward_body, redactions): (Bytes, u32) = match state
        .firewall
        .inspect_body(&body, state.config.firewall_mode)
    {
        FirewallDecision::Pass(_) => (body, 0),
        FirewallDecision::Redacted {
            body: clean,
            report,
        } => {
            let count = u32::try_from(report.total_matches).unwrap_or(u32::MAX);
            tracing::info!(
                model = log_model,
                redactions = count,
                rules = ?report.rules_triggered,
                "Redacted secrets/PII from outgoing request body"
            );
            (Bytes::from(clean), count)
        }
        FirewallDecision::Blocked { report } => {
            let elapsed_ms = started_at.elapsed().as_millis() as u64;
            let rule_list = report.rules_triggered.join(", ");
            tracing::warn!(
                model = log_model,
                matches = report.total_matches,
                rules = %rule_list,
                "Blocked outgoing request containing secrets/PII"
            );
            record_telemetry(
                &state.telemetry,
                RequestLogEntry {
                    ts_ms: now_unix_ms(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions".to_string(),
                    model: log_model.to_string(),
                    stream: stream_flag,
                    status: StatusCode::BAD_REQUEST.as_u16(),
                    ttfb_ms: elapsed_ms,
                    duration_ms: elapsed_ms,
                    prompt_tokens: None,
                    completion_tokens: None,
                    total_tokens: None,
                    estimated_cost_usd: None,
                    error_kind: Some("firewall_blocked".to_string()),
                    redactions: 0,
                },
            );
            let msg = format!("Request blocked by secret firewall (matched: {rule_list})");
            return error_response(StatusCode::BAD_REQUEST, &msg, "firewall_blocked");
        }
    };

    let upstream_url = build_chat_completions_url(&state.config.upstream_base_url);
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

    let upstream_resp = match request.body(forward_body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            let elapsed_ms = started_at.elapsed().as_millis() as u64;
            // Strip URL details so credentials or query params never appear in logs.
            let safe_err = err.without_url();
            tracing::warn!(
                model = log_model,
                stream = stream_flag,
                latency_ms = elapsed_ms,
                error = %safe_err,
                "Upstream request failed"
            );
            record_telemetry(
                &state.telemetry,
                RequestLogEntry {
                    ts_ms: now_unix_ms(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions".to_string(),
                    model: log_model.to_string(),
                    stream: stream_flag,
                    status: StatusCode::BAD_GATEWAY.as_u16(),
                    ttfb_ms: elapsed_ms,
                    duration_ms: elapsed_ms,
                    prompt_tokens: None,
                    completion_tokens: None,
                    total_tokens: None,
                    estimated_cost_usd: None,
                    error_kind: Some("upstream_request_error".to_string()),
                    redactions,
                },
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                "Upstream request failed",
                "proxy_error",
            );
        }
    };

    let status = upstream_resp.status();
    let ttfb_ms = started_at.elapsed().as_millis() as u64;
    let is_sse = is_event_stream(upstream_resp.headers());

    let mut builder = Response::builder().status(status);
    if let Some(resp_headers) = builder.headers_mut() {
        copy_response_headers(upstream_resp.headers(), resp_headers);
        // Preserve `Location` on 3xx responses so clients see a usable redirect.
        if status.is_redirection() {
            if let Some(location) = upstream_resp.headers().get(LOCATION) {
                resp_headers.insert(LOCATION, location.clone());
            }
        }
        // Expose redaction count (never matched values) for local debugging.
        if redactions > 0 {
            if let Ok(val) = HeaderValue::from_str(&redactions.to_string()) {
                resp_headers.insert(REDACTED_COUNT_HEADER, val);
            }
        }
    }

    // Wrap the upstream byte stream so SSE chunks flush live while we tap
    // metadata (model, token usage, total duration, stream errors).
    let telemetry_stream = TelemetryStream {
        inner: Box::pin(upstream_resp.bytes_stream()),
        collector: Some(UsageCollector::for_response(is_sse)),
        started_at,
        ttfb_ms,
        status: status.as_u16(),
        request_model: raw_request_model,
        stream: stream_flag,
        redactions,
        telemetry: state.telemetry.clone(),
        pricing: state.pricing.clone(),
        recorded: false,
    };

    builder
        .body(Body::from_stream(telemetry_stream))
        .unwrap_or_else(|err| {
            tracing::error!(error = %err, "Failed to build proxy response");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to build proxy response",
                "proxy_error",
            )
        })
}

/// Pass-through byte stream that records token usage, cost, duration, and errors
/// once the stream finishes, errors mid-flight, or is dropped (client disconnect).
///
/// Boxing the inner stream keeps `TelemetryStream` `Unpin` with zero `unsafe` code.
struct TelemetryStream {
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    collector: Option<UsageCollector>,
    started_at: Instant,
    ttfb_ms: u64,
    status: u16,
    request_model: Option<String>,
    stream: bool,
    redactions: u32,
    telemetry: TelemetryStore,
    pricing: Arc<PricingTable>,
    recorded: bool,
}

impl TelemetryStream {
    fn finalize(&mut self, error_kind: Option<&str>) {
        if self.recorded {
            return;
        }
        self.recorded = true;

        let duration_ms = self.started_at.elapsed().as_millis() as u64;
        let parsed = self
            .collector
            .take()
            .map(UsageCollector::finish)
            .unwrap_or_default();

        // Prefer the client-requested model when present; fall back to the
        // model reported in the response payload if the request omitted it.
        let effective_model = self
            .request_model
            .clone()
            .or_else(|| parsed.model.as_deref().map(truncate_for_log))
            .unwrap_or_else(|| "unknown".to_string());

        let (prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd) =
            match parsed.usage {
                Some(usage) => {
                    let cost = self.pricing.estimate_cost(
                        &effective_model,
                        usage.prompt_tokens,
                        usage.completion_tokens,
                    );
                    (
                        Some(usage.prompt_tokens),
                        Some(usage.completion_tokens),
                        Some(usage.total_tokens),
                        cost,
                    )
                }
                None => (None, None, None, None),
            };

        if let Some(kind) = error_kind {
            tracing::warn!(
                status = self.status,
                model = %effective_model,
                stream = self.stream,
                ttfb_ms = self.ttfb_ms,
                duration_ms,
                redactions = self.redactions,
                error_kind = kind,
                "Chat completion stream ended abnormally"
            );
        } else {
            // Log metadata only; prompt and response bodies stay out of logs by default.
            tracing::info!(
                status = self.status,
                model = %effective_model,
                stream = self.stream,
                ttfb_ms = self.ttfb_ms,
                duration_ms,
                redactions = self.redactions,
                total_tokens = ?total_tokens,
                cost_usd = ?estimated_cost_usd,
                "Forwarded chat completion"
            );
        }

        record_telemetry(
            &self.telemetry,
            RequestLogEntry {
                ts_ms: now_unix_ms(),
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                model: effective_model,
                stream: self.stream,
                status: self.status,
                ttfb_ms: self.ttfb_ms,
                duration_ms,
                prompt_tokens,
                completion_tokens,
                total_tokens,
                estimated_cost_usd,
                error_kind: error_kind.map(str::to_string),
                redactions: self.redactions,
            },
        );
    }
}

impl Stream for TelemetryStream {
    type Item = reqwest::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                if let Some(collector) = self.collector.as_mut() {
                    collector.feed(&chunk);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finalize(Some("upstream_stream_error"));
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.finalize(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for TelemetryStream {
    fn drop(&mut self) {
        if !self.recorded {
            self.finalize(Some("client_disconnected"));
        }
    }
}

/// Write telemetry without ever failing the client's HTTP response on DB errors.
fn record_telemetry(telemetry: &TelemetryStore, entry: RequestLogEntry) {
    if let Err(err) = telemetry.record(&entry) {
        tracing::warn!(error = %err, "Failed to persist telemetry record");
    }
}

/// Build the upstream chat-completions endpoint URL without duplicating `/v1`
/// or breaking provider base URLs that already end in `/openai` (e.g. Gemini).
fn build_chat_completions_url(base_url: &str) -> String {
    let base = base_url.trim_end_matches('/');
    if base.ends_with("/v1") || base.ends_with("/openai") {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    }
}

/// Extract `model` and `stream` from JSON without rejecting malformed bodies.
/// If parsing fails, we still forward the raw payload so upstream responds with
/// its own standard validation error.
fn extract_request_meta(body: &[u8]) -> ChatRequestMeta {
    serde_json::from_slice(body).unwrap_or_default()
}

/// Truncate a string on a UTF-8 character boundary for safe metadata logging.
fn truncate_for_log(value: &str) -> String {
    value.chars().take(MAX_LOG_MODEL_CHARS).collect()
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

/// Copy allowlisted upstream headers (plus `x-ratelimit-*`) onto the outgoing response.
/// Uses `get_all` + `append` to preserve repeated header values.
/// Adds `Cache-Control: no-cache` for SSE streams when the upstream omitted it,
/// discouraging intermediaries from buffering live event chunks.
fn copy_response_headers(source: &HeaderMap, target: &mut HeaderMap) {
    for name in &FORWARDED_RESPONSE_HEADERS {
        for value in source.get_all(name) {
            target.append(name.clone(), value.clone());
        }
    }

    for (name, value) in source {
        if name.as_str().starts_with("x-ratelimit-") {
            target.append(name.clone(), value.clone());
        }
    }

    if is_event_stream(source) && !target.contains_key(CACHE_CONTROL) {
        target.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
}

/// Build a JSON error response in an OpenAI-compatible shape.
/// `Json(...).into_response()` never panics, avoiding `.unwrap()` in handlers.
fn error_response(status: StatusCode, message: &str, error_type: &'static str) -> Response {
    let payload = ProxyErrorBody {
        error: ProxyErrorDetail {
            message: message.to_string(),
            error_type,
        },
    };
    (status, Json(payload)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_chat_completions_url_for_common_base_paths() {
        assert_eq!(
            build_chat_completions_url("http://127.0.0.1:9090"),
            "http://127.0.0.1:9090/v1/chat/completions"
        );
        assert_eq!(
            build_chat_completions_url("https://api.openai.com/v1/"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            build_chat_completions_url("https://generativelanguage.googleapis.com/v1beta/openai"),
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        );
    }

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
    fn truncates_oversized_and_utf8_model_names_safely() {
        let long_ascii = "a".repeat(300);
        assert_eq!(truncate_for_log(&long_ascii).len(), MAX_LOG_MODEL_CHARS);

        let long_utf8 = "🦀".repeat(200);
        assert_eq!(
            truncate_for_log(&long_utf8).chars().count(),
            MAX_LOG_MODEL_CHARS
        );
    }

    #[test]
    fn adds_no_cache_header_for_sse_and_preserves_rate_limit_headers() {
        let mut upstream = HeaderMap::new();
        upstream.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        upstream.insert(RETRY_AFTER, HeaderValue::from_static("42"));
        upstream.append(
            HeaderName::from_static("x-ratelimit-remaining-requests"),
            HeaderValue::from_static("99"),
        );
        upstream.append(
            HeaderName::from_static("x-ratelimit-remaining-requests"),
            HeaderValue::from_static("98"),
        );
        for hop in [
            "content-length",
            "connection",
            "keep-alive",
            "upgrade",
            "transfer-encoding",
        ] {
            upstream.insert(
                HeaderName::from_static(hop),
                HeaderValue::from_static("strip-me"),
            );
        }

        let mut outgoing = HeaderMap::new();
        copy_response_headers(&upstream, &mut outgoing);

        assert_eq!(
            outgoing.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/event-stream; charset=utf-8")
        );
        assert_eq!(
            outgoing.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            outgoing.get(RETRY_AFTER).and_then(|v| v.to_str().ok()),
            Some("42")
        );
        let rl_values: Vec<&str> = outgoing
            .get_all("x-ratelimit-remaining-requests")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(rl_values, vec!["99", "98"]);

        for hop in [
            "content-length",
            "connection",
            "keep-alive",
            "upgrade",
            "transfer-encoding",
        ] {
            assert!(!outgoing.contains_key(hop), "hop header {hop} leaked");
        }
    }

    #[test]
    fn preserves_explicit_cache_control_on_sse() {
        let mut upstream = HeaderMap::new();
        upstream.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        upstream.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

        let mut outgoing = HeaderMap::new();
        copy_response_headers(&upstream, &mut outgoing);

        assert_eq!(
            outgoing.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }
}
