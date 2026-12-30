use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::{
    body::{Body, Bytes},
    extract::{rejection::BytesRejection, Path, RawQuery, State},
    http::{
        header::{
            ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, LOCATION,
            RETRY_AFTER,
        },
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    Json,
};
use futures_core::Stream;
use serde::Serialize;
use serde_json::{json, Value};

use crate::budget::Reservation;
use crate::cache::{cache_control_has_directive, CachedResponse, ResponseCache};
use crate::config::{Config, FirewallMode};
use crate::firewall::{
    has_duplicate_keys, has_too_many_values, hide_mcp_auth, FirewallDecision, SecretFirewall,
};
use crate::pricing::ModelPrice;
use crate::sse_filter::UsageEventFilter;
use crate::telemetry::{now_unix_ms, RequestLogEntry};
use crate::usage::{estimate_input_tokens, token_count, ResponseMeta, TokenUsage, UsageCollector};
use crate::AppState;

/// Cap logged model identifiers so oversized client inputs cannot flood logs.
const MAX_LOG_MODEL_CHARS: usize = 128;

/// Maximum bytes retained per request/response body when opt-in `LOG_BODIES=true`.
const MAX_LOG_BODY_BYTES: usize = 16 * 1024;

/// Response bytes kept until the end for `LOG_BODIES`. Larger than what is stored, so a
/// secret that crosses the storage limit is still whole when it is redacted.
const MAX_LOG_TAP_BYTES: usize = MAX_LOG_BODY_BYTES + 16 * 1024;

/// Output tokens (per answer) set aside from the daily budget while a request runs, if the
/// request does not limit them itself.
const DEFAULT_RESERVED_OUTPUT_TOKENS: u64 = 16_384;

/// More than current models can write in one answer. Clients sometimes send huge limits to
/// mean "no limit", which must not use up a whole day's budget.
const MAX_OUTPUT_TOKENS_PER_ANSWER: u64 = 200_000;

/// Faster than current models generate, so elapsed time limits how much output (including
/// hidden reasoning) an abandoned stream can have produced.
const MAX_TOKENS_PER_SECOND: f64 = 300.0;

/// Bodies above this size are scanned on a blocking thread, so other requests keep moving.
const INLINE_SCAN_BYTES: usize = 256 * 1024;

/// Logged when the client left before upstream answered (nginx's convention).
const STATUS_CLIENT_CLOSED: u16 = 499;

/// The `POST` endpoints that get the full firewall, budget and telemetry treatment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    ChatCompletions,
    Completions,
    Embeddings,
    Responses,
    Messages,
    CountTokens,
}

impl Endpoint {
    /// Path as seen by clients.
    fn path(self) -> &'static str {
        match self {
            Self::ChatCompletions => "/v1/chat/completions",
            Self::Completions => "/v1/completions",
            Self::Embeddings => "/v1/embeddings",
            Self::Responses => "/v1/responses",
            Self::Messages => "/v1/messages",
            Self::CountTokens => "/v1/messages/count_tokens",
        }
    }

    fn is_anthropic(self) -> bool {
        matches!(self, Self::Messages | Self::CountTokens)
    }

    fn upstream_base_url(self, config: &Config) -> &str {
        if self.is_anthropic() {
            &config.anthropic_upstream_base_url
        } else {
            &config.upstream_base_url
        }
    }

    /// Only these two know `stream_options.include_usage`; Responses always reports usage.
    fn has_stream_options(self) -> bool {
        matches!(self, Self::ChatCompletions | Self::Completions)
    }

    /// Responses API answers are stateful (stored, possibly still running), so replaying
    /// one from the cache could be wrong.
    fn is_cacheable(self) -> bool {
        !matches!(self, Self::Responses | Self::CountTokens)
    }
}

/// Minimal subset of request JSON fields used for metadata logging and cost control.
#[derive(Debug, Default)]
struct RequestMeta {
    model: Option<String>,
    stream: bool,
    background: bool,
    /// Continues something stored by the provider, so the same request can mean something else.
    stateful: bool,
    fast_mode: bool,
    us_only: bool,
    input_tokens_estimate: u64,
    reserved_output_tokens: u64,
}

#[derive(Serialize)]
struct ProxyErrorBody {
    /// Always "error". Anthropic clients expect it; OpenAI clients ignore it.
    #[serde(rename = "type")]
    kind: &'static str,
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
/// Any `x-ratelimit-*` and `anthropic-*` headers are also copied to preserve SDK backoff signals.
const FORWARDED_RESPONSE_HEADERS: [HeaderName; 8] = [
    CONTENT_TYPE,
    CACHE_CONTROL,
    RETRY_AFTER,
    // OpenAI SDKs use these two to decide whether and when to retry.
    HeaderName::from_static("retry-after-ms"),
    HeaderName::from_static("x-should-retry"),
    HeaderName::from_static("x-request-id"),
    HeaderName::from_static("request-id"),
    HeaderName::from_static("openai-request-id"),
];

const CACHED_RESPONSE_HEADERS: [HeaderName; 4] = [
    CONTENT_TYPE,
    HeaderName::from_static("x-request-id"),
    HeaderName::from_static("request-id"),
    HeaderName::from_static("openai-request-id"),
];

const REDACTED_COUNT_HEADER: HeaderName = HeaderName::from_static("x-llmproxy-redacted");
const CACHE_STATUS_HEADER: HeaderName = HeaderName::from_static("x-llmproxy-cache");

/// Request headers passed on to upstream. Anthropic-format requests also keep `x-api-key` and
/// all `anthropic-*` headers, because new ones appear with new features.
/// Everything else (cookies, client IPs, ...) is dropped. Never log the credentials.
const FORWARDED_REQUEST_HEADERS: [HeaderName; 9] = [
    AUTHORIZATION,
    ACCEPT,
    CONTENT_TYPE,
    HeaderName::from_static("openai-organization"),
    HeaderName::from_static("openai-project"),
    HeaderName::from_static("openai-beta"),
    HeaderName::from_static("idempotency-key"),
    // OpenRouter app attribution.
    HeaderName::from_static("http-referer"),
    HeaderName::from_static("x-title"),
];

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

struct CacheStoreCtx {
    cache: ResponseCache,
    key: String,
    headers: HeaderMap,
    buf: Vec<u8>,
    overflowed: bool,
}

impl CacheStoreCtx {
    fn feed(&mut self, chunk: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) > self.cache.max_body_bytes() {
            self.buf.clear();
            self.overflowed = true;
            return;
        }
        self.buf.extend_from_slice(chunk);
    }

    fn commit(self) {
        if self.overflowed {
            return;
        }
        self.cache.insert(
            self.key,
            CachedResponse {
                body: Bytes::from(self.buf),
                headers: self.headers,
            },
        );
    }
}

type BodyResult = Result<Bytes, BytesRejection>;

/// `POST /v1/chat/completions`
pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    forward(state, headers, body, Endpoint::ChatCompletions).await
}

/// `POST /v1/completions`
pub async fn completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    forward(state, headers, body, Endpoint::Completions).await
}

/// `POST /v1/embeddings`
pub async fn embeddings(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    forward(state, headers, body, Endpoint::Embeddings).await
}

/// `POST /v1/responses`
pub async fn responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    forward(state, headers, body, Endpoint::Responses).await
}

/// `POST /v1/messages`: Anthropic's native format, used by Claude Code and Anthropic's SDKs.
pub async fn messages(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    let is_beta = is_beta_query(query.as_deref());
    forward_with_query(state, headers, body, Endpoint::Messages, is_beta).await
}

/// `POST /v1/messages/count_tokens`: free, but it carries the same content as a real request.
pub async fn count_tokens(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: BodyResult,
) -> Response {
    let is_beta = is_beta_query(query.as_deref());
    forward_with_query(state, headers, body, Endpoint::CountTokens, is_beta).await
}

/// Anthropic's SDKs mark beta requests with `?beta=true`. Other parameters are not forwarded,
/// because the firewall does not look at the URL.
fn is_beta_query(query: Option<&str>) -> bool {
    query.is_some_and(|query| query.split('&').any(|part| part == "beta=true"))
}

/// `GET /v1/models`: free metadata lookup, so it skips limits, budget and telemetry.
pub async fn list_models(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // Only the paging parameters, so nothing else ends up in the upstream URL.
    let paging: Vec<&str> = query
        .as_deref()
        .unwrap_or_default()
        .split('&')
        .filter(|part| {
            let is_paging = ["limit=", "after_id=", "before_id="]
                .iter()
                .any(|name| part.starts_with(name));
            is_paging
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.=".contains(&b))
        })
        .collect();
    let path = if paging.is_empty() {
        "/v1/models".to_string()
    } else {
        format!("/v1/models?{}", paging.join("&"))
    };
    forward_get(&state, &headers, &path).await
}

/// `GET /v1/models/{id}`
pub async fn get_model(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    // The id becomes part of the upstream URL, so allow only plain model-name characters.
    let is_safe = !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@".contains(&b));
    if !is_safe {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Invalid model id",
            "invalid_request_error",
        );
    }
    forward_get(&state, &headers, &format!("/v1/models/{id}")).await
}

/// JSON 404 for API paths the proxy does not forward.
pub async fn unsupported_endpoint() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "Endpoint not supported by rusty-llmproxy. Supported: /v1/chat/completions, \
         /v1/completions, /v1/embeddings, /v1/responses, /v1/messages, \
         /v1/messages/count_tokens (POST) and /v1/models (GET)",
        "unsupported_endpoint",
    )
}

async fn forward_get(state: &AppState, headers: &HeaderMap, path: &str) -> Response {
    // Both API formats share this path; only Anthropic clients send one of these headers.
    let is_anthropic = headers.contains_key("anthropic-version") || headers.contains_key(X_API_KEY);
    let base_url = if is_anthropic {
        &state.config.anthropic_upstream_base_url
    } else {
        &state.config.upstream_base_url
    };
    let url = build_upstream_url(base_url, path);
    let request = with_forwarded_headers(state.http_client.get(&url), headers, is_anthropic);
    match request.send().await {
        Ok(upstream) => {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = upstream.status();
            copy_response_headers(upstream.headers(), resp.headers_mut());
            *resp.body_mut() = Body::from_stream(upstream.bytes_stream());
            resp
        }
        Err(err) => {
            let (status, kind, message) = classify_upstream_error(&err);
            tracing::warn!(path, error = %err.without_url(), error_kind = kind, "Upstream request failed");
            error_response(status, message, error_type_for(kind))
        }
    }
}

/// Forward a `POST` request to the configured upstream API.
///
/// Order of checks before contacting upstream:
/// 1. Sliding-window rate limit (`RATE_LIMIT_RPM`)
/// 2. Secret/PII firewall (`SECRET_FIREWALL_MODE`: redact / block / off)
/// 3. Exact-match response cache (`CACHE_ENABLED`, non-streaming `200 OK` only)
/// 4. Daily UTC spend cap (`DAILY_BUDGET_USD`), skipped on `$0.00` cache hits
///
/// Responses stream immediately via `TelemetryStream` so SSE stays unbuffered
/// while token usage, cost, duration, redaction counts, opt-in bodies, and errors are logged.
async fn forward(
    state: AppState,
    headers: HeaderMap,
    body: BodyResult,
    endpoint: Endpoint,
) -> Response {
    forward_with_query(state, headers, body, endpoint, false).await
}

async fn forward_with_query(
    state: AppState,
    headers: HeaderMap,
    body: BodyResult,
    endpoint: Endpoint,
    is_beta: bool,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            let mut recorder =
                RequestRecorder::new(&state, endpoint, None, &RequestMeta::default());
            let status = rejection.status();
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                format!(
                    "Request body exceeds {} bytes (raise MAX_REQUEST_BODY_BYTES)",
                    state.config.max_request_body_bytes
                )
            } else {
                "Failed to read request body".to_string()
            };
            return recorder.reject(status, "invalid_request_body", &message);
        }
    };

    if let Some((status, kind, message)) = unsupported_body(&headers, &body) {
        return RequestRecorder::new(&state, endpoint, None, &RequestMeta::default())
            .reject(status, kind, message);
    }

    let (body, mut parsed) = parse_body(body);
    let meta = parsed
        .as_ref()
        .map(extract_request_meta)
        .unwrap_or_default();
    // Sanitize the client-supplied `model` before logging it, so a secret in
    // `"model"` never leaks into logs or SQLite.
    let log_model = meta.model.as_deref().map(|model| {
        if state.config.firewall_mode == FirewallMode::Off {
            truncate_for_log(model)
        } else {
            truncate_for_log(&state.firewall.redact_text(model))
        }
    });
    let mut recorder = RequestRecorder::new(&state, endpoint, log_model, &meta);

    // 1. Sliding-window rate limit check (fast, in-memory).
    if let Some(limiter) = &state.rate_limiter {
        if let Err(retry_after_secs) = limiter.check_and_record() {
            let mut resp = recorder.reject(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "Rate limit exceeded",
            );
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs));
            return resp;
        }
    }

    // 2. Secret/PII firewall check on the request body (never scans the Authorization header).
    let mode = state.config.firewall_mode;
    let scan_body = body.clone();
    let firewall = state.firewall.clone();
    let scan = move || {
        let decision = match &mut parsed {
            Some(json) => firewall.inspect_json(&scan_body, json, mode),
            None => firewall.inspect_body(&scan_body, mode),
        };
        (decision, parsed)
    };
    let scanned = if body.len() <= INLINE_SCAN_BYTES {
        Ok(scan())
    } else {
        tokio::task::spawn_blocking(scan).await
    };
    let (decision, mut parsed) = match scanned {
        Ok(result) => result,
        Err(err) => {
            tracing::error!(error = %err, "Firewall scan failed; failing closed");
            return recorder.reject(
                StatusCode::INTERNAL_SERVER_ERROR,
                "firewall_error",
                "Unable to scan request body",
            );
        }
    };
    let forward_body = match decision {
        // With the firewall off, still make sure upstream sees the same `model` we price:
        // parsers disagree on which copy of a repeated key wins.
        FirewallDecision::Pass(_) => match &parsed {
            Some(json) if mode == FirewallMode::Off && has_duplicate_keys(&body) => {
                serde_json::to_vec(json).map_or(body, Bytes::from)
            }
            _ => body,
        },
        FirewallDecision::Normalized(clean) => Bytes::from(clean),
        FirewallDecision::Redacted {
            body: clean,
            report,
        } => {
            recorder.redactions = u32::try_from(report.total_matches).unwrap_or(u32::MAX);
            tracing::info!(
                model = recorder.log_model(),
                redactions = recorder.redactions,
                rules = ?report.rules_triggered,
                "Redacted secrets/PII from outgoing request body"
            );
            Bytes::from(clean)
        }
        FirewallDecision::Blocked { report } => {
            let msg = format!(
                "Request blocked by secret firewall (matched: {})",
                report.rules_triggered.join(", ")
            );
            // The raw body holds secrets, so it is never persisted.
            return recorder.reject(StatusCode::BAD_REQUEST, "firewall_blocked", &msg);
        }
    };

    // Opt-in body snapshot captures ONLY the post-firewall body (never pre-redaction secrets).
    recorder.request_body = state
        .config
        .log_bodies
        // Redact again: fields that are exempt on the wire (MCP credentials) are not
        // exempt in the log.
        .then(|| log_request_body(&forward_body, &state.firewall, mode));

    // 3. Exact-match response cache lookup (non-streaming only; respects client Cache-Control).
    let client_no_store = cache_control_has_directive(&headers, "no-store");
    let client_bypass = client_no_store || cache_control_has_directive(&headers, "no-cache");
    let mut upstream_url =
        build_upstream_url(endpoint.upstream_base_url(&state.config), endpoint.path());
    if is_beta {
        upstream_url.push_str("?beta=true");
    }
    // Skip caching when redactions occurred so distinct redacted secrets/PII
    // sharing the same template never collide on `[REDACTED:...]` placeholders.
    let may_cache =
        !meta.stream && recorder.redactions == 0 && endpoint.is_cacheable() && !meta.stateful;
    let cache = state.response_cache.as_ref().filter(|_| may_cache);
    let cache_key = cache.map(|_| {
        ResponseCache::compute_key(
            &upstream_url,
            Some(&caller_identity(&headers)),
            headers.get(ACCEPT).map(HeaderValue::as_bytes),
            headers.get(CONTENT_TYPE).map(HeaderValue::as_bytes),
            &forward_body,
        )
    });
    if let (Some(cache), Some(key), false) = (cache, &cache_key, client_bypass) {
        if let Some(hit) = cache.get(key) {
            return recorder.serve_cached(hit);
        }
    }

    // 4. Daily UTC spend cap check.
    if let Err(resp) = check_budget(&state, &meta, parsed.is_some(), &mut recorder).await {
        return *resp;
    }

    // Ask for token usage on streams, otherwise their cost would be unknown.
    let mut usage_filter = None;
    let forward_body =
        if meta.stream && endpoint.has_stream_options() && state.config.inject_stream_usage {
            match parsed.as_mut().and_then(request_stream_usage) {
                Some(rewritten) => {
                    usage_filter = Some(UsageEventFilter::default());
                    rewritten
                }
                None => forward_body,
            }
        } else {
            forward_body
        };

    let mut request = with_forwarded_headers(
        state.http_client.post(&upstream_url),
        &headers,
        endpoint.is_anthropic(),
    );
    if !headers.contains_key(CONTENT_TYPE) {
        request = request.header(CONTENT_TYPE, "application/json");
    }

    recorder.sent_upstream = true;
    let upstream_resp = match request.body(forward_body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            // A refused connection cannot have cost anything; a timeout may have.
            recorder.sent_upstream = !err.is_connect();
            let (status, kind, message) = classify_upstream_error(&err);
            // Strip URL details so credentials or query params never appear in logs.
            tracing::warn!(error = %err.without_url(), "Upstream request failed");
            return recorder.reject(status, kind, message);
        }
    };
    recorder.upstream_responded(upstream_resp.status());
    build_streamed_response(
        &state,
        upstream_resp,
        recorder,
        usage_filter,
        CachePlan {
            key: cache_key,
            client_bypass,
            client_no_store,
            show_status: state.response_cache.is_some() && !meta.stream,
        },
    )
}

/// What the request side decided about caching the response.
struct CachePlan {
    key: Option<String>,
    client_bypass: bool,
    client_no_store: bool,
    show_status: bool,
}

/// Turn the upstream response into a live pass-through response with telemetry attached.
fn build_streamed_response(
    state: &AppState,
    upstream_resp: reqwest::Response,
    recorder: RequestRecorder,
    usage_filter: Option<UsageEventFilter>,
    plan: CachePlan,
) -> Response {
    let status = upstream_resp.status();
    let upstream_headers = upstream_resp.headers();
    let is_sse = is_event_stream(upstream_headers);
    let can_store = !is_sse
        && status == StatusCode::OK
        && !cache_control_has_directive(upstream_headers, "no-store")
        && !cache_control_has_directive(upstream_headers, "private");

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    let resp_headers = resp.headers_mut();
    copy_response_headers(upstream_headers, resp_headers);
    // Preserve `Location` on 3xx responses so clients see a usable redirect.
    if status.is_redirection() {
        if let Some(location) = upstream_headers.get(LOCATION) {
            resp_headers.insert(LOCATION, location.clone());
        }
    }
    recorder.add_redaction_header(resp_headers);
    if plan.show_status && !is_sse {
        let is_miss = plan.key.is_some() && can_store && !plan.client_bypass;
        let label = if is_miss { "MISS" } else { "BYPASS" };
        resp_headers.insert(CACHE_STATUS_HEADER, HeaderValue::from_static(label));
    }

    let cache_store = match (&state.response_cache, plan.key) {
        (Some(cache), Some(key)) if can_store && !plan.client_no_store => Some(CacheStoreCtx {
            cache: cache.clone(),
            key,
            headers: copy_cacheable_headers(upstream_headers),
            buf: Vec::new(),
            overflowed: false,
        }),
        _ => None,
    };

    // Wrap the upstream byte stream so SSE chunks flush live while we tap
    // metadata (model, token usage, total duration, stream errors, opt-in body).
    let stream = TelemetryStream {
        collector: Some(UsageCollector::for_response(
            is_sse,
            state.config.log_bodies,
        )),
        usage_filter: usage_filter.filter(|_| is_sse),
        cache_store,
        resp_body_tap: state.config.log_bodies.then(Vec::new),
        inner: Box::pin(upstream_resp.bytes_stream()),
        finished: false,
        is_sse,
        recorder,
    };
    *resp.body_mut() = Body::from_stream(stream);
    resp
}

/// Enforce `DAILY_BUDGET_USD`. On success the recorder holds a reservation until the
/// request's real cost has been written.
async fn check_budget(
    state: &AppState,
    meta: &RequestMeta,
    is_valid_json: bool,
    recorder: &mut RequestRecorder,
) -> Result<(), Box<Response>> {
    let Some(budget_usd) = state.config.daily_budget_usd else {
        return Ok(());
    };
    if recorder.endpoint == Endpoint::CountTokens {
        return Ok(());
    }
    if !is_valid_json {
        return Err(Box::new(recorder.reject(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body is not valid JSON, so its cost cannot be checked against DAILY_BUDGET_USD",
        )));
    }
    let price = meta.model.as_deref().and_then(|m| state.pricing.find(m));
    if price.is_some_and(ModelPrice::is_free) {
        return Ok(());
    }

    // Reserve before reading the recorded spend: a request finishing in between is then
    // counted twice for a moment instead of not at all.
    let expected_usd = price
        .and_then(|p| {
            p.cost(&TokenUsage {
                prompt_tokens: meta.input_tokens_estimate,
                completion_tokens: meta.reserved_output_tokens,
                fast_mode: meta.fast_mode,
                us_only: meta.us_only,
                ..TokenUsage::default()
            })
        })
        .unwrap_or(0.0);
    let (reservation, in_flight_usd) = state.budget.reserve(expected_usd);

    // Offloaded so Tokio workers never block on SQLite.
    let telemetry = state.telemetry.clone();
    let spent = tokio::task::spawn_blocking(move || telemetry.today_cost_usd()).await;
    let spent_usd = match spent {
        Ok(Ok(spent_usd)) => spent_usd,
        failed => {
            tracing::warn!(result = ?failed, "Budget check failed; failing closed");
            return Err(Box::new(recorder.reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "budget_check_error",
                "Unable to verify daily budget",
            )));
        }
    };

    if spent_usd < budget_usd && spent_usd + in_flight_usd >= budget_usd {
        // Temporary: what the running requests do not use becomes available again.
        let mut resp = recorder.reject(
            StatusCode::TOO_MANY_REQUESTS,
            "budget_reserved",
            "The rest of the daily budget is reserved by requests that are still running. \
             Retry when they finish, or lower max_completion_tokens so each reserves less",
        );
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("5"));
        return Err(Box::new(resp));
    }
    if spent_usd >= budget_usd {
        tracing::warn!(
            spent_usd,
            in_flight_usd,
            budget_usd,
            "Daily budget cap reached"
        );
        return Err(Box::new(recorder.reject(
            StatusCode::TOO_MANY_REQUESTS,
            "budget_exceeded",
            "Daily budget cap exceeded",
        )));
    }
    if price.is_none() && state.config.block_unpriced_models {
        let message = format!(
            "Model '{}' has no price, so DAILY_BUDGET_USD cannot be enforced. \
             Add it to pricing.toml or set UNPRICED_MODELS=allow",
            recorder.log_model()
        );
        return Err(Box::new(recorder.reject(
            StatusCode::FORBIDDEN,
            "model_not_priced",
            &message,
        )));
    }
    if meta.background {
        return Err(Box::new(recorder.reject(
            StatusCode::FORBIDDEN,
            "background_not_supported",
            "Background responses finish without reporting their cost to the proxy, \
             so they are not allowed while DAILY_BUDGET_USD is set",
        )));
    }
    recorder.reservation = Some(reservation);
    Ok(())
}

/// Collects everything known about one request and writes exactly one telemetry row for it.
///
/// If it is dropped before that (the client hung up while we waited for upstream), it
/// records the abandoned request, because the provider may still bill for it.
struct RequestRecorder {
    state: AppState,
    started_at: Instant,
    endpoint: Endpoint,
    request_model: Option<String>,
    stream: bool,
    redactions: u32,
    request_body: Option<String>,
    input_tokens_estimate: u64,
    fast_mode: bool,
    us_only: bool,
    /// Assumed output when a request ends without any sign of how much was generated.
    reserved_output_tokens: u64,
    ttfb_ms: Option<u64>,
    status: u16,
    /// Whether upstream may have received the request, so it may have cost money.
    sent_upstream: bool,
    /// Released only after the row is queued, so the cost is always visible somewhere.
    reservation: Option<Reservation>,
    recorded: bool,
}

/// Outcome details that only some code paths know.
#[derive(Default)]
struct Outcome<'a> {
    error_kind: Option<&'a str>,
    meta: ResponseMeta,
    response_body: Option<String>,
    cache_hit: bool,
}

impl RequestRecorder {
    fn new(
        state: &AppState,
        endpoint: Endpoint,
        log_model: Option<String>,
        meta: &RequestMeta,
    ) -> Self {
        Self {
            state: state.clone(),
            started_at: Instant::now(),
            endpoint,
            request_model: log_model,
            stream: meta.stream,
            redactions: 0,
            request_body: None,
            input_tokens_estimate: meta.input_tokens_estimate,
            fast_mode: meta.fast_mode,
            us_only: meta.us_only,
            reserved_output_tokens: meta.reserved_output_tokens,
            ttfb_ms: None,
            status: STATUS_CLIENT_CLOSED,
            sent_upstream: false,
            reservation: None,
            recorded: false,
        }
    }

    fn log_model(&self) -> &str {
        self.request_model.as_deref().unwrap_or("unknown")
    }

    fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn upstream_responded(&mut self, status: StatusCode) {
        self.status = status.as_u16();
        self.ttfb_ms = Some(self.elapsed_ms());
    }

    fn add_redaction_header(&self, headers: &mut HeaderMap) {
        // Expose the redaction count (never matched values) for local debugging.
        if self.redactions > 0 {
            headers.insert(REDACTED_COUNT_HEADER, HeaderValue::from(self.redactions));
        }
    }

    /// Record a request that the proxy answers itself with an error.
    fn reject(&mut self, status: StatusCode, kind: &'static str, message: &str) -> Response {
        self.status = status.as_u16();
        self.finish(Outcome {
            error_kind: Some(kind),
            ..Outcome::default()
        });
        let mut resp = if self.endpoint.is_anthropic() {
            // Claude Code shows this text as if it came from the API, so say who refused.
            let message = format!("rusty-llmproxy: {message}");
            error_response(status, &message, anthropic_error_type(status))
        } else {
            error_response(status, message, error_type_for(kind))
        };
        if kind == "budget_exceeded" {
            // Clients retry a 429 by default, which cannot help until tomorrow.
            resp.headers_mut()
                .insert("x-should-retry", HeaderValue::from_static("false"));
        }
        resp
    }

    fn serve_cached(&mut self, hit: CachedResponse) -> Response {
        self.upstream_responded(StatusCode::OK);
        let response_body = self.state.config.log_bodies.then(|| {
            sanitize_logged_body(
                &hit.body,
                &self.state.firewall,
                self.state.config.firewall_mode,
            )
        });
        self.finish(Outcome {
            cache_hit: true,
            response_body,
            ..Outcome::default()
        });
        let mut resp = Response::new(Body::from(hit.body));
        *resp.headers_mut() = hit.headers;
        resp.headers_mut()
            .insert(CACHE_STATUS_HEADER, HeaderValue::from_static("HIT"));
        resp
    }

    /// Cost in USD, and whether it is only a guess because usage was never reported.
    fn cost(&self, outcome: &Outcome) -> (Option<f64>, bool) {
        if outcome.cache_hit || self.endpoint == Endpoint::CountTokens {
            return (Some(0.0), false);
        }
        // Routers may answer with another model than requested; assume the pricier one.
        let models = [self.request_model.as_deref(), outcome.meta.model.as_deref()];
        let highest = |usage: &TokenUsage| {
            models
                .iter()
                .flatten()
                .filter_map(|model| self.state.pricing.find(model)?.cost(usage))
                .reduce(f64::max)
        };
        let final_usage = outcome
            .meta
            .usage
            .as_ref()
            .filter(|_| !outcome.meta.usage_incomplete);
        if let Some(usage) = final_usage {
            if !outcome.meta.steps.is_empty() {
                return (self.cost_of_steps(&outcome.meta), false);
            }
            if usage.prompt_tokens == 0 && usage.completion_tokens == 0 {
                // Only a total is known. Assume it was all of the more expensive kind.
                let all_prompt = TokenUsage {
                    prompt_tokens: usage.total_tokens,
                    ..TokenUsage::default()
                };
                let all_completion = TokenUsage {
                    completion_tokens: usage.total_tokens,
                    ..TokenUsage::default()
                };
                let cost = highest(&all_prompt)
                    .into_iter()
                    .chain(highest(&all_completion))
                    .reduce(f64::max);
                return (cost, usage.total_tokens > 0);
            }
            return (highest(usage), false);
        }

        let answered = (200..300).contains(&self.status);
        let interrupted = matches!(
            outcome.error_kind,
            Some(
                "client_disconnected"
                    | "upstream_timeout"
                    | "upstream_stream_error"
                    | "upstream_request_error"
            )
        );
        let never_answered = self.ttfb_ms.is_none();
        if !self.sent_upstream || !(answered || (interrupted && never_answered)) {
            return (None, false);
        }
        // The provider may finish and bill an abandoned request, or may have spent tokens on
        // hidden reasoning. Without a trace of the output, assume the reserved amount; with
        // one, allow for reasoning that fits into the time that passed.
        let seen = outcome.meta.estimated_output_tokens;
        let output_tokens = if !interrupted {
            seen
        } else if seen == 0 && outcome.meta.usage.is_none() {
            self.reserved_output_tokens
        } else {
            let possible = self.started_at.elapsed().as_secs_f64() * MAX_TOKENS_PER_SECOND;
            seen.max(self.reserved_output_tokens.min(possible as u64))
        };
        // Anthropic streams start with the exact input counts.
        let started_with = outcome.meta.usage.unwrap_or(TokenUsage {
            prompt_tokens: self.input_tokens_estimate,
            fast_mode: self.fast_mode,
            us_only: self.us_only,
            ..TokenUsage::default()
        });
        let guess = highest(&TokenUsage {
            completion_tokens: output_tokens.max(started_with.completion_tokens),
            ..started_with
        });
        (guess, guess.is_some())
    }

    /// Every step may have run on another model, at that model's price.
    fn cost_of_steps(&self, meta: &ResponseMeta) -> Option<f64> {
        let price_of = |model: Option<&str>| self.state.pricing.find(model?);
        let mut total = 0.0;
        for step in &meta.steps {
            let price = price_of(step.model.as_deref())
                .or_else(|| price_of(meta.model.as_deref()))
                .or_else(|| price_of(self.request_model.as_deref()))?;
            total += price.cost(&step.usage)?;
        }
        let searches = TokenUsage {
            web_searches: meta.usage.map_or(0, |usage| usage.web_searches),
            ..TokenUsage::default()
        };
        let model = meta.model.as_deref().or(self.request_model.as_deref());
        Some(
            total
                + price_of(model)
                    .and_then(|p| p.cost(&searches))
                    .unwrap_or(0.0),
        )
    }

    fn finish(&mut self, outcome: Outcome) {
        if self.recorded {
            return;
        }
        self.recorded = true;

        let duration_ms = self.elapsed_ms();
        let ttfb_ms = self.ttfb_ms.unwrap_or(duration_ms);
        let (estimated_cost_usd, usage_estimated) = self.cost(&outcome);
        let model = self
            .request_model
            .clone()
            .or_else(|| outcome.meta.model.as_deref().map(truncate_for_log))
            .unwrap_or_else(|| "unknown".to_string());
        let usage = outcome.meta.usage;

        // Log metadata only to stdout even when `LOG_BODIES=true` persists to SQLite.
        if let Some(kind) = outcome.error_kind {
            tracing::warn!(
                path = self.endpoint.path(),
                status = self.status,
                model = %model,
                stream = self.stream,
                ttfb_ms,
                duration_ms,
                redactions = self.redactions,
                error_kind = kind,
                "Request failed"
            );
        } else {
            tracing::info!(
                path = self.endpoint.path(),
                status = self.status,
                model = %model,
                stream = self.stream,
                cache_hit = outcome.cache_hit,
                ttfb_ms,
                duration_ms,
                redactions = self.redactions,
                total_tokens = ?usage.map(|u| u.total_tokens),
                cost_usd = ?estimated_cost_usd,
                "Request completed"
            );
        }

        let entry = RequestLogEntry {
            ts_ms: now_unix_ms(),
            method: "POST".to_string(),
            path: self.endpoint.path().to_string(),
            model,
            stream: self.stream,
            status: self.status,
            ttfb_ms,
            duration_ms,
            prompt_tokens: usage.map(|u| u.prompt_tokens),
            completion_tokens: usage.map(|u| u.completion_tokens),
            total_tokens: usage.map(|u| u.total_tokens),
            cached_tokens: usage.map(|u| u.cached_tokens),
            estimated_cost_usd,
            usage_estimated,
            error_kind: outcome.error_kind.map(str::to_string),
            redactions: self.redactions,
            cache_hit: outcome.cache_hit,
            request_body: self.request_body.take(),
            response_body: outcome.response_body,
        };
        // Never fail the client's HTTP response on DB errors.
        if let Err(err) = self.state.telemetry.record(&entry) {
            tracing::warn!(error = %err, "Failed to persist telemetry record");
        }
        self.reservation = None;
    }
}

impl Drop for RequestRecorder {
    fn drop(&mut self) {
        self.finish(Outcome {
            error_kind: Some("client_disconnected"),
            ..Outcome::default()
        });
    }
}

/// Pass-through byte stream that records token usage, cost, duration, optional
/// bounded body snapshots, and errors once the stream finishes or disconnects.
///
/// Boxing the inner stream keeps `TelemetryStream` `Unpin` with zero `unsafe` code.
struct TelemetryStream {
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    /// Set once `inner` ended, because a finished stream must not be polled again.
    finished: bool,
    collector: Option<UsageCollector>,
    usage_filter: Option<UsageEventFilter>,
    cache_store: Option<CacheStoreCtx>,
    resp_body_tap: Option<Vec<u8>>,
    is_sse: bool,
    recorder: RequestRecorder,
}

impl TelemetryStream {
    fn finalize(&mut self, error_kind: Option<&str>) {
        // Only populate the exact-match cache on clean end-of-stream completion.
        if let (Some(cache_ctx), None) = (self.cache_store.take(), error_kind) {
            cache_ctx.commit();
        }
        let mut meta = self
            .collector
            .take()
            .map(UsageCollector::finish)
            .unwrap_or_default();
        let state = &self.recorder.state;
        let mode = state.config.firewall_mode;
        let response_body = self.resp_body_tap.take().map(|bytes| {
            if self.is_sse {
                let text = std::mem::take(&mut meta.streamed_text);
                sanitize_streamed_text(text, &state.firewall, mode)
            } else {
                sanitize_logged_body(&bytes, &state.firewall, mode)
            }
        });
        // Clients commonly hang up right after the final event.
        let error_kind =
            error_kind.filter(|kind| !(*kind == "client_disconnected" && meta.stream_completed));
        self.recorder.finish(Outcome {
            error_kind,
            meta,
            response_body,
            cache_hit: false,
        });
    }

    fn observe(&mut self, chunk: &[u8]) {
        if let Some(collector) = self.collector.as_mut() {
            collector.feed(chunk);
        }
        if let Some(cache_ctx) = self.cache_store.as_mut() {
            cache_ctx.feed(chunk);
        }
        if let Some(tap) = self.resp_body_tap.as_mut() {
            let remaining = MAX_LOG_TAP_BYTES.saturating_sub(tap.len());
            tap.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        }
    }
}

impl Stream for TelemetryStream {
    type Item = reqwest::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        // Loop because the usage filter may swallow a whole chunk; returning `Pending`
        // then would stall, since nothing would wake this task again.
        loop {
            match self.inner.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.observe(&chunk);
                    let output = match self.usage_filter.as_mut() {
                        Some(filter) => filter.feed(&chunk),
                        None => chunk,
                    };
                    if !output.is_empty() {
                        return Poll::Ready(Some(Ok(output)));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    self.finished = true;
                    let kind = if err.is_timeout() {
                        "upstream_timeout"
                    } else {
                        "upstream_stream_error"
                    };
                    self.finalize(Some(kind));
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    self.finished = true;
                    self.finalize(None);
                    let rest = self.usage_filter.take().map(UsageEventFilter::finish);
                    return Poll::Ready(rest.filter(|bytes| !bytes.is_empty()).map(Ok));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Drop for TelemetryStream {
    fn drop(&mut self) {
        // Runs before the recorder's own `Drop`, which would lose the parsed usage.
        if !self.finished {
            self.finalize(Some("client_disconnected"));
        }
    }
}

/// Copy at most `max_bytes` without cutting inside a multi-byte UTF-8 character.
fn snapshot_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let mut end = bytes.len().min(max_bytes);
    if end < bytes.len() {
        // Walk back over UTF-8 continuation bytes (0b10xxxxxx) to keep valid boundaries.
        while end > 0 && (bytes[end] & 0xC0) == 0x80 {
            end -= 1;
        }
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Prepare a request body for opt-in `LOG_BODIES`, without the MCP credentials that are
/// forwarded on purpose.
fn log_request_body(body: &[u8], firewall: &SecretFirewall, mode: FirewallMode) -> String {
    let has_mcp_tool = mode != FirewallMode::Off && body.windows(4).any(|w| w == b"\"mcp");
    if has_mcp_tool {
        if let Ok(mut json) = serde_json::from_slice::<Value>(body) {
            hide_mcp_auth(&mut json);
            return sanitize_logged_body(json.to_string().as_bytes(), firewall, mode);
        }
    }
    sanitize_logged_body(body, firewall, mode)
}

/// Redact a body for opt-in `LOG_BODIES`, then shorten it. The order matters: a secret cut
/// in half would no longer be recognized.
fn sanitize_logged_body(bytes: &[u8], firewall: &SecretFirewall, mode: FirewallMode) -> String {
    let mut text = snapshot_utf8(bytes, MAX_LOG_TAP_BYTES);
    if bytes.len() >= MAX_LOG_TAP_BYTES {
        // The end was cut off, so its last word may be half a secret.
        let is_separator = |c: char| c.is_whitespace() || "\"'\\,<>".contains(c);
        let end = text.rfind(is_separator).unwrap_or(0);
        text.truncate(end);
    }
    if mode == FirewallMode::Off {
        return snapshot_utf8(text.as_bytes(), MAX_LOG_BODY_BYTES);
    }
    snapshot_utf8(firewall.redact_text(&text).as_bytes(), MAX_LOG_BODY_BYTES)
}

/// Log a stream as its joined text instead of raw events, which may split a secret.
fn sanitize_streamed_text(
    fields: BTreeMap<String, String>,
    firewall: &SecretFirewall,
    mode: FirewallMode,
) -> String {
    if fields.is_empty() {
        return "(stream without recognized text)".to_string();
    }
    let clean: serde_json::Map<String, Value> = fields
        .into_iter()
        .map(|(path, text)| {
            let text = match mode {
                FirewallMode::Off => text,
                _ => firewall.redact_text(&text),
            };
            (path, Value::String(text))
        })
        .collect();
    snapshot_utf8(
        Value::Object(clean).to_string().as_bytes(),
        MAX_LOG_BODY_BYTES,
    )
}

/// Refuse bodies that the proxy cannot inspect or that would exhaust memory when parsed.
fn unsupported_body(
    headers: &HeaderMap,
    body: &[u8],
) -> Option<(StatusCode, &'static str, &'static str)> {
    let is_encoded = headers
        .get(CONTENT_ENCODING)
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    if is_encoded {
        return Some((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_encoding",
            "Compressed request bodies cannot be inspected; send the body uncompressed",
        ));
    }
    if has_too_many_values(body) {
        return Some((
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request_body",
            "Request body contains more than a million JSON values",
        ));
    }
    None
}

/// Parse the body, repairing two common defects that strict parsers reject: a UTF-8 byte
/// order mark, and half of an emoji (`\ud83d` alone) left behind by truncated text.
fn parse_body(body: Bytes) -> (Bytes, Option<Value>) {
    if let Ok(json) = serde_json::from_slice(&body) {
        return (body, Some(json));
    }
    let without_bom = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&body);
    let repaired = replace_lone_surrogates(without_bom);
    match serde_json::from_slice(&repaired) {
        Ok(json) => (Bytes::from(repaired), Some(json)),
        Err(_) => (body, None),
    }
}

/// Replace `\uD800`-`\uDFFF` escapes that are not part of a pair with `\uFFFD`.
fn replace_lone_surrogates(json: &[u8]) -> Vec<u8> {
    let unit_at = |i: usize| -> Option<u16> {
        let escape = json.get(i..i + 6)?.strip_prefix(b"\\u")?;
        u16::from_str_radix(std::str::from_utf8(escape).ok()?, 16).ok()
    };
    let mut out = Vec::with_capacity(json.len());
    let mut i = 0;
    while i < json.len() {
        let step = match (json[i], unit_at(i)) {
            (b'\\', Some(0xD800..=0xDBFF)) if matches!(unit_at(i + 6), Some(0xDC00..=0xDFFF)) => 12,
            (b'\\', Some(0xD800..=0xDFFF)) => {
                out.extend_from_slice(b"\\uFFFD");
                i += 6;
                continue;
            }
            // Skip the escaped character too, so `\\\\u` is not read as an escape.
            (b'\\', _) => 2,
            _ => 1,
        };
        let end = (i + step).min(json.len());
        out.extend_from_slice(&json[i..end]);
        i = end;
    }
    out
}

/// Build the upstream URL for a client path such as `/v1/models`, without duplicating
/// `/v1` or breaking provider base URLs that already end in `/openai` (e.g. Gemini).
fn build_upstream_url(base_url: &str, path: &str) -> String {
    let base = base_url.trim_end_matches('/');
    let has_version = base.ends_with("/v1") || base.ends_with("/openai");
    match path.strip_prefix("/v1") {
        Some(rest) if has_version => format!("{base}{rest}"),
        _ => format!("{base}{path}"),
    }
}

fn with_forwarded_headers(
    mut request: reqwest::RequestBuilder,
    headers: &HeaderMap,
    is_anthropic: bool,
) -> reqwest::RequestBuilder {
    for name in &FORWARDED_REQUEST_HEADERS {
        if let Some(value) = headers.get(name) {
            request = request.header(name, value);
        }
    }
    for (name, value) in headers {
        if is_anthropic && (name.as_str().starts_with("anthropic-") || name == X_API_KEY) {
            request = request.header(name, value);
        }
    }
    request
}

/// Everything besides the body that upstream sees. Cached answers are never shared between
/// requests that differ in it, such as different API keys or beta flags.
fn caller_identity(headers: &HeaderMap) -> Vec<u8> {
    let mut identity = Vec::new();
    for name in FORWARDED_REQUEST_HEADERS {
        // Unique per attempt, and it does not change the answer.
        if name == "idempotency-key" {
            continue;
        }
        if let Some(value) = headers.get(&name) {
            identity.extend_from_slice(value.as_bytes());
        }
        // Header values cannot contain newlines, so this separator is unambiguous.
        identity.push(b'\n');
    }
    for (name, value) in headers {
        if name.as_str().starts_with("anthropic-") || name == X_API_KEY {
            identity.extend_from_slice(name.as_str().as_bytes());
            identity.push(b':');
            identity.extend_from_slice(value.as_bytes());
            identity.push(b'\n');
        }
    }
    identity
}

/// Map a failed upstream call to `(status, error_kind, client message)`.
fn classify_upstream_error(err: &reqwest::Error) -> (StatusCode, &'static str, &'static str) {
    if err.is_timeout() && !err.is_connect() {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
            "Upstream did not respond in time (raise UPSTREAM_TIMEOUT_SECS)",
        )
    } else {
        (
            StatusCode::BAD_GATEWAY,
            "upstream_request_error",
            "Upstream request failed",
        )
    }
}

/// `error.type` sent to clients for a telemetry `error_kind`.
fn error_type_for(kind: &'static str) -> &'static str {
    match kind {
        "upstream_request_error" => "proxy_error",
        "invalid_request_body" | "invalid_json" | "unsupported_encoding" => "invalid_request_error",
        other => other,
    }
}

/// `error.type` in Anthropic's format, which only knows a fixed list.
fn anthropic_error_type(status: StatusCode) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => "permission_error",
        StatusCode::PAYLOAD_TOO_LARGE => "request_too_large",
        StatusCode::TOO_MANY_REQUESTS => "rate_limit_error",
        StatusCode::GATEWAY_TIMEOUT => "timeout_error",
        status if status.is_client_error() => "invalid_request_error",
        _ => "api_error",
    }
}

/// Read the few request fields the proxy cares about.
fn extract_request_meta(body: &Value) -> RequestMeta {
    let count = |key: &str| token_count(&body[key]).unwrap_or(1).max(1);
    // Upstreams differ in which limit they honor, so reserve for the largest one.
    let max_output = ["max_completion_tokens", "max_output_tokens", "max_tokens"]
        .iter()
        .filter_map(|key| token_count(&body[*key]))
        .max()
        .unwrap_or(DEFAULT_RESERVED_OUTPUT_TOKENS)
        .min(MAX_OUTPUT_TOKENS_PER_ANSWER);
    // `/v1/completions` answers every prompt of a list; `best_of` drafts are billed too.
    let prompts = match &body["prompt"] {
        // A list of numbers is one prompt, already split into tokens.
        Value::Array(items) if !items.iter().all(Value::is_number) => items.len() as u64,
        _ => 1,
    };
    let answers = count("n").max(count("best_of")).saturating_mul(prompts);
    RequestMeta {
        model: body["model"]
            .as_str()
            .filter(|model| !model.trim().is_empty())
            .map(str::to_string),
        stream: body["stream"].as_bool().unwrap_or(false),
        background: body["background"].as_bool().unwrap_or(false),
        stateful: !body["thread"].is_null() || !body["container"].is_null(),
        fast_mode: body["speed"] == "fast",
        us_only: body["inference_geo"] == "us",
        input_tokens_estimate: estimate_input_tokens(body),
        reserved_output_tokens: max_output.saturating_mul(answers),
    }
}

/// Set `stream_options.include_usage`, or return `None` if the client already did
/// (then the usage event must also reach the client) or the body has another shape.
fn request_stream_usage(json: &mut Value) -> Option<Bytes> {
    let request = json.as_object_mut()?;
    let options = request.entry("stream_options").or_insert_with(|| json!({}));
    if options.is_null() {
        *options = json!({});
    }
    let options = options.as_object_mut()?;
    if options.get("include_usage") == Some(&Value::Bool(true)) {
        return None;
    }
    options.insert("include_usage".to_string(), Value::Bool(true));
    serde_json::to_vec(json).ok().map(Bytes::from)
}

/// Response of the host check in `host_guard`.
pub fn forbidden_host() -> Response {
    error_response(
        StatusCode::FORBIDDEN,
        "Requests from web pages or unknown host names are refused. Add the host name to ALLOWED_HOSTS if you trust it",
        "forbidden_host",
    )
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

fn copy_cacheable_headers(source: &HeaderMap) -> HeaderMap {
    let mut target = HeaderMap::new();
    for name in &CACHED_RESPONSE_HEADERS {
        for value in source.get_all(name) {
            target.append(name.clone(), value.clone());
        }
    }
    target
}

/// Copy allowlisted upstream headers (plus `x-ratelimit-*`) onto the outgoing response.
fn copy_response_headers(source: &HeaderMap, target: &mut HeaderMap) {
    for name in &FORWARDED_RESPONSE_HEADERS {
        for value in source.get_all(name) {
            target.append(name.clone(), value.clone());
        }
    }

    for (name, value) in source {
        let name_text = name.as_str();
        if name_text.starts_with("x-ratelimit-") || name_text.starts_with("anthropic-") {
            target.append(name.clone(), value.clone());
        }
    }

    if is_event_stream(source) && !target.contains_key(CACHE_CONTROL) {
        target.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
}

/// Build a JSON error response that both OpenAI and Anthropic clients can read.
/// `Json(...).into_response()` never panics, avoiding `.unwrap()` in handlers.
fn error_response(status: StatusCode, message: &str, error_type: &'static str) -> Response {
    let payload = ProxyErrorBody {
        kind: "error",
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
            build_upstream_url("http://127.0.0.1:9090", "/v1/chat/completions"),
            "http://127.0.0.1:9090/v1/chat/completions"
        );
        assert_eq!(
            build_upstream_url("https://api.openai.com/v1/", "/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            build_upstream_url(
                "https://generativelanguage.googleapis.com/v1beta/openai",
                "/v1/chat/completions"
            ),
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        );
    }

    #[test]
    fn extracts_model_and_stream_metadata() {
        let body = br#"{"model":"gpt-4o-mini","stream":true,"messages":[]}"#;
        let meta = extract_request_meta(&serde_json::from_slice(body).expect("json"));
        assert_eq!(meta.model.as_deref(), Some("gpt-4o-mini"));
        assert!(meta.stream);
    }

    #[test]
    fn defaults_metadata_on_minimal_json() {
        let meta_minimal = extract_request_meta(&json!({"messages":[]}));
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

    #[test]
    fn snapshot_utf8_cuts_cleanly_before_split_multibyte_emoji() {
        let text = "ab🦀cd"; // bytes: a(0) b(1) crab(2..6) c(6) d(7)
        assert_eq!(snapshot_utf8(text.as_bytes(), 4), "ab");
        assert_eq!(snapshot_utf8(text.as_bytes(), 6), "ab🦀");
        assert_eq!(snapshot_utf8(text.as_bytes(), 10), "ab🦀cd");
    }

    #[test]
    fn injects_stream_usage_only_when_client_did_not_ask() {
        let mut body = json!({"stream":true,"stream_options":{"include_usage":true}});
        assert_eq!(request_stream_usage(&mut body), None);
        for body in [
            r#"{"model":"m","stream":true}"#,
            r#"{"model":"m","stream":true,"stream_options":null}"#,
            r#"{"model":"m","stream":true,"stream_options":{"include_usage":false}}"#,
        ] {
            assert_eq!(
                request_stream_usage(&mut serde_json::from_str(body).expect("json")).as_deref(),
                Some(
                    br#"{"model":"m","stream":true,"stream_options":{"include_usage":true}}"#
                        .as_slice()
                )
            );
        }
        assert_eq!(request_stream_usage(&mut json!([])), None);
    }

    #[test]
    fn reserves_output_for_every_answer_the_request_can_produce() {
        let reserved = |body: Value| extract_request_meta(&body).reserved_output_tokens;
        assert_eq!(reserved(json!({})), DEFAULT_RESERVED_OUTPUT_TOKENS);
        assert_eq!(
            reserved(json!({"max_completion_tokens": 100_000, "n": 2})),
            200_000
        );
        assert_eq!(
            reserved(json!({"prompt": ["a", "b", "c"], "max_tokens": 10, "best_of": 4})),
            120
        );
        assert_eq!(reserved(json!({"prompt": [1, 2, 3], "max_tokens": 10})), 10);
        assert_eq!(
            reserved(json!({"max_completion_tokens": 1, "max_tokens": 100_000.0})),
            100_000
        );
        assert_eq!(
            reserved(json!({"max_tokens": u64::MAX, "n": 5})),
            5 * MAX_OUTPUT_TOKENS_PER_ANSWER
        );
    }

    #[test]
    fn repairs_lone_surrogates_and_byte_order_marks_only() {
        let parse = |text: &str| parse_body(Bytes::from(text.to_string())).1;
        assert_eq!(parse(r#"["x \ud83d y"]"#), Some(json!(["x \u{FFFD} y"])));
        assert_eq!(
            parse(r#"["\ud83e\udd80 \udd80"]"#),
            Some(json!(["\u{1F980} \u{FFFD}"]))
        );
        assert_eq!(
            parse(r#"["\\ud83d \ud83d"]"#),
            Some(json!(["\\ud83d \u{FFFD}"]))
        );
        assert_eq!(parse("\u{FEFF}{\"a\":1}"), Some(json!({"a": 1})));
        assert_eq!(parse("[NaN]"), None);
    }

    #[test]
    fn logged_bodies_are_redacted_before_they_are_shortened() {
        let firewall = crate::firewall::SecretFirewall::new().expect("firewall");
        let key = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        for padding in MAX_LOG_BODY_BYTES - 45..MAX_LOG_BODY_BYTES + 5 {
            let body = format!("{} {key}", "x".repeat(padding));
            let logged = sanitize_logged_body(body.as_bytes(), &firewall, FirewallMode::Redact);
            assert!(!logged.contains("ghp_a"), "padding {padding}");
            assert!(logged.len() <= MAX_LOG_BODY_BYTES);
        }
    }

    #[test]
    fn request_log_hides_mcp_credentials_and_words_cut_at_the_limit() {
        let firewall = SecretFirewall::new().expect("firewall");
        let mcp = json!({"tools":[{
            "type": "mcp",
            "server_url": "https://x/?key=plainvalue",
            "headers": {"X-Tenant": "plainvalue"}
        }]});
        let logged = log_request_body(mcp.to_string().as_bytes(), &firewall, FirewallMode::Redact);
        assert!(!logged.contains("plainvalue"), "{logged}");

        // Many redactions shrink the text, which moves the cut-off end into the stored part.
        let emails = "someone.with.a.long.name@example.com ".repeat(870);
        let cut = format!(
            "{emails}{}",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx".repeat(100)
        );
        let logged = sanitize_logged_body(cut.as_bytes(), &firewall, FirewallMode::Redact);
        assert!(!logged.contains("eyJ"));
    }
}
