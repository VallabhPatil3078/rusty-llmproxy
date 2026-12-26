mod config;

use std::sync::Arc;

use axum::{extract::State, routing::get, Json, Router};
use config::Config;
use serde::Serialize;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

/// Shared read-only state accessible to every Axum route handler.
/// Wrapped in `Arc` so Axum can cheaply clone the pointer per request
/// without cloning the underlying `Config` data.
#[derive(Clone)]
struct AppState {
    config: Arc<Config>,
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

#[tokio::main]
async fn main() {
    // Load `.env` if present; silently ignore when missing.
    dotenvy::dotenv().ok();

    // Initialize structured logging controlled by RUST_LOG.
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("rusty_llmproxy=info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "Failed to load configuration");
            std::process::exit(1);
        }
    };

    let bind_addr = config.bind_addr;
    tracing::info!(
        %bind_addr,
        upstream = %config.upstream_base_url,
        "Starting rusty-llmproxy"
    );

    let state = AppState {
        config: Arc::new(config),
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .with_state(state);

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(%bind_addr, error = %err, "Failed to bind TCP listener");
            std::process::exit(1);
        }
    };

    if let Err(err) = axum::serve(listener, app).await {
        tracing::error!(error = %err, "HTTP server exited with error");
        std::process::exit(1);
    }
}
