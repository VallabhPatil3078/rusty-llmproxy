pub mod budget;
pub mod cache;
pub mod config;
pub mod credentials;
pub mod dashboard;
pub mod firewall;
pub mod host_guard;
pub mod limiter;
pub mod pricing;
pub mod proxy;
pub mod sse_filter;
pub mod telemetry;
pub mod usage;

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
    Json, Router,
};
use budget::BudgetTracker;
use cache::ResponseCache;
use config::Config;
use firewall::SecretFirewall;
use limiter::RateLimiter;
use pricing::PricingTable;
use serde::Serialize;
use telemetry::TelemetryStore;

/// Shared read-only state accessible to every Axum route handler.
///
/// All fields are cheap to clone per request (`Arc` bumps a refcount;
/// `reqwest::Client` shares its connection pool behind an internal `Arc`).
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub http_client: reqwest::Client,
    pub telemetry: TelemetryStore,
    pub pricing: Arc<PricingTable>,
    pub firewall: Arc<SecretFirewall>,
    pub rate_limiter: Option<RateLimiter>,
    pub response_cache: Option<ResponseCache>,
    pub budget: BudgetTracker,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    upstream_base_url: String,
    anthropic_upstream_base_url: String,
}

/// Simple readiness probe: `GET /healthz`.
async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "rusty-llmproxy",
        upstream_base_url: state.config.upstream_base_url.clone(),
        anthropic_upstream_base_url: state.config.anthropic_upstream_base_url.clone(),
    })
}

/// Build the Axum application router using configured SQLite and pricing paths.
///
/// If the pricing file does not exist yet, logs a warning and starts with an
/// empty table (costs recorded as `NULL`) so local mock testing stays effortless.
pub fn build_app(config: Config) -> Result<Router, String> {
    let telemetry =
        TelemetryStore::open_with_retention(&config.db_path, config.log_retention_days)?;
    let pricing = if config.pricing_path.exists() {
        PricingTable::load_from_path(&config.pricing_path)?
    } else {
        tracing::warn!(
            path = %config.pricing_path.display(),
            "Pricing file not found; continuing with empty pricing table"
        );
        PricingTable::default()
    };
    if config.daily_budget_usd.is_some() && !config.block_unpriced_models {
        tracing::warn!(
            "UNPRICED_MODELS=allow: requests to models missing from the pricing table do not count toward DAILY_BUDGET_USD"
        );
    }
    build_app_with_state(config, telemetry, pricing)
}

/// Build the Axum router with caller-supplied telemetry store and pricing table.
/// Used by integration tests to run against an isolated in-memory SQLite DB.
pub fn build_app_with_state(
    config: Config,
    telemetry: TelemetryStore,
    pricing: PricingTable,
) -> Result<Router, String> {
    let firewall = SecretFirewall::with_pii(config.firewall_pii)?;
    let rate_limiter = config.rate_limit_rpm.map(RateLimiter::new);
    let response_cache = config
        .cache
        .enabled
        .then(|| ResponseCache::new(config.cache));

    let http_client = reqwest::Client::builder()
        // Set connect timeout and per-read idle timeout (not a total request timeout).
        // `read_timeout` resets on every received chunk, so active long SSE streams
        // continue uninterrupted while genuinely stalled connections fail cleanly.
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(config.upstream_timeout_secs))
        // Disable automatic redirect following so the proxy returns 3xx directly
        // instead of replaying POST request bodies to a redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("Failed to build upstream HTTP client: {err}"))?;

    let body_limit = DefaultBodyLimit::max(config.max_request_body_bytes);
    let state = AppState {
        config: Arc::new(config),
        http_client,
        telemetry,
        pricing: Arc::new(pricing),
        firewall: Arc::new(firewall),
        rate_limiter,
        response_cache,
        budget: BudgetTracker::default(),
    };

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/dashboard", get(dashboard::dashboard_page))
        .route("/flow", get(dashboard::flow_page))
        .route("/flow.svg", get(dashboard::flow_svg))
        .route("/api/stats", get(dashboard::stats_api))
        .route("/v1/chat/completions", post(proxy::chat_completions))
        .route("/v1/completions", post(proxy::completions))
        .route("/v1/embeddings", post(proxy::embeddings))
        .route("/v1/responses", post(proxy::responses))
        .route("/v1/messages", post(proxy::messages))
        .route("/v1/messages/count_tokens", post(proxy::count_tokens))
        .route("/v1/models", get(proxy::list_models))
        .route("/v1/models/{*id}", get(proxy::get_model))
        .fallback(proxy::unsupported_endpoint)
        .layer(body_limit)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            host_guard::require_local_host,
        ))
        .with_state(state);

    Ok(router)
}
