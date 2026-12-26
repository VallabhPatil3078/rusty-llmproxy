pub mod config;
pub mod proxy;

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use config::Config;
use serde::Serialize;

/// Shared read-only state accessible to every Axum route handler.
///
/// Both `Arc<Config>` and `reqwest::Client` are cheap to clone per request:
/// `Arc` only bumps a reference count, and `reqwest::Client` manages its own
/// internal connection pool behind an `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub http_client: reqwest::Client,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    upstream_base_url: String,
}

/// Simple readiness probe: `GET /healthz`.
async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "rusty-llmproxy",
        upstream_base_url: state.config.upstream_base_url.clone(),
    })
}

/// Build the Axum application router with shared state.
///
/// Exposed from the library crate so both `src/main.rs` and integration tests
/// in `tests/` exercise the exact same routes and HTTP client configuration.
pub fn build_app(config: Config) -> Result<Router, String> {
    let http_client = reqwest::Client::builder()
        // Set connect timeout and per-read idle timeout (not a total request timeout).
        // `read_timeout` resets on every received chunk, so active long SSE streams
        // continue uninterrupted while genuinely stalled connections fail cleanly.
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(60))
        // Disable automatic redirect following so the proxy returns 3xx directly
        // instead of replaying POST request bodies to a redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("Failed to build upstream HTTP client: {err}"))?;

    let state = AppState {
        config: Arc::new(config),
        http_client,
    };

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/chat/completions", post(proxy::chat_completions))
        .with_state(state);

    Ok(router)
}
