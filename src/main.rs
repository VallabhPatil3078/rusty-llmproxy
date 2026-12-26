use rusty_llmproxy::{build_app, config::Config};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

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

    let app = match build_app(config) {
        Ok(router) => router,
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize proxy router");
            std::process::exit(1);
        }
    };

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
