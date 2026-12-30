use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rusty_llmproxy::{
    build_app,
    config::Config,
    telemetry::{StatsSummary, TelemetryStore},
};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

/// Less than the 10 seconds after which `docker stop` kills a container.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Parser)]
#[command(
    version,
    name = "rusty-llmproxy",
    about = "Local reverse proxy for OpenAI- and Anthropic-format LLM APIs, with a secret firewall and cost tracking"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP proxy server (default when no subcommand is given)
    Serve,
    /// Show aggregated token usage, estimated costs, and recent requests
    Stats {
        /// Path to the SQLite telemetry database (defaults to DB_PATH or rusty-llmproxy.db)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Number of recent requests to display
        #[arg(long, default_value_t = 10)]
        recent: usize,
        /// Emit stats as JSON instead of a formatted table
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    // Load `.env` if present; silently ignore when missing.
    dotenvy::dotenv().ok();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => run_server().await,
        Command::Stats { db, recent, json } => run_stats(db, recent, json),
    }
}

async fn run_server() {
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
        anthropic_upstream = %config.anthropic_upstream_base_url,
        db_path = %config.db_path.display(),
        pricing_path = %config.pricing_path.display(),
        firewall_mode = ?config.firewall_mode,
        daily_budget_usd = ?config.daily_budget_usd,
        rate_limit_rpm = ?config.rate_limit_rpm,
        cache_enabled = config.cache.enabled,
        log_bodies = config.log_bodies,
        "Starting rusty-llmproxy"
    );

    if !bind_addr.ip().is_loopback() {
        tracing::warn!(
            %bind_addr,
            "Proxy is bound to a non-loopback address; /dashboard, /api/stats, and /healthz have no built-in auth"
        );
    }

    if config.log_bodies {
        tracing::warn!(
            "Opt-in body logging is ENABLED (LOG_BODIES=true); sanitized request/response snippets will be stored in SQLite"
        );
    }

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

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = stop_rx.await;
    });
    // First signal: stop accepting and let running requests finish. A second signal or the
    // deadline ends them. Returning drops them, which still records their usage.
    let deadline = async {
        shutdown_signal().await;
        tracing::info!("Shutdown signal received; draining active connections");
        let _ = stop_tx.send(());
        tokio::select! {
            () = shutdown_signal() => {}
            () = tokio::time::sleep(SHUTDOWN_GRACE) => {}
        }
        tracing::warn!("Closing connections that are still open");
    };

    tokio::select! {
        result = server => {
            if let Err(err) = result {
                tracing::error!(error = %err, "HTTP server exited with error");
                std::process::exit(1);
            }
        }
        () = deadline => {}
    }
}

fn run_stats(db_override: Option<PathBuf>, recent: usize, as_json: bool) {
    let db_path = db_override
        .or_else(|| std::env::var("DB_PATH").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("rusty-llmproxy.db"));

    if !db_path.exists() {
        if as_json {
            let empty = serde_json::to_string_pretty(&StatsSummary::default())
                .unwrap_or_else(|_| "{}".to_string());
            println!("{empty}");
        } else {
            println!(
                "No telemetry database found at '{}'. Start the proxy and send a request first.",
                db_path.display()
            );
        }
        return;
    }

    let store = match TelemetryStore::open_read_only(&db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    };

    let stats = match store.summary(recent) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    };

    if as_json {
        match serde_json::to_string_pretty(&stats) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("Error: failed to serialize stats JSON: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    println!("rusty-llmproxy stats ({})", db_path.display());
    println!("==========================================");
    println!(
        "Requests: {} (errors: {}, redactions: {}, cache hits: {})",
        stats.total_requests, stats.error_requests, stats.total_redactions, stats.cache_hits
    );
    println!(
        "Tokens:   {} total ({} new input, {} cached input, {} output)",
        stats.total_tokens,
        new_input(stats.prompt_tokens, stats.cached_tokens),
        stats.cached_tokens,
        stats.completion_tokens
    );
    println!("Cost:     ${:.6} (estimated USD)", stats.total_cost_usd);
    if stats.unpriced_requests > 0 {
        println!(
            "          {} request(s) not included: add their models to pricing.toml",
            stats.unpriced_requests
        );
    }
    println!(
        "Latency:  avg TTFB {:.1} ms | avg total {:.1} ms",
        stats.avg_ttfb_ms, stats.avg_duration_ms
    );

    if !stats.by_model.is_empty() {
        println!("\nBy Model:");
        println!(
            "  {:<28} {:>8} {:>12} {:>12} {:>12} {:>12}",
            "MODEL", "REQS", "NEW IN", "CACHED IN", "OUTPUT", "COST (USD)"
        );
        for m in &stats.by_model {
            println!(
                "  {:<28} {:>8} {:>12} {:>12} {:>12} {:>12.6}",
                truncate_display(&m.model, 28),
                m.requests,
                new_input(m.prompt_tokens, m.cached_tokens),
                m.cached_tokens,
                m.completion_tokens,
                m.total_cost_usd
            );
        }
    }

    if !stats.recent.is_empty() {
        println!("\nRecent Requests:");
        println!(
            "  {:<19} {:<20} {:>6} {:>7} {:>5} {:>5} {:>8} {:>10} {:>10} {:>10}  COST / ERROR",
            "TIMESTAMP (UTC)",
            "MODEL",
            "STATUS",
            "STREAM",
            "CACHE",
            "RED",
            "TOT MS",
            "NEW IN",
            "CACHED IN",
            "OUTPUT"
        );
        for r in &stats.recent {
            let count =
                |tokens: Option<u64>| tokens.map_or_else(|| "-".to_string(), |t| t.to_string());
            let cached = r.cached_tokens.unwrap_or(0);
            // `~` marks a guess: upstream never reported token usage.
            let approx = if r.usage_estimated { "~" } else { "" };
            let tail = match (&r.error_kind, r.estimated_cost_usd) {
                (Some(err), Some(cost)) => format!("{approx}${cost:.6} ({err})"),
                (Some(err), None) => err.clone(),
                (None, Some(cost)) => format!("{approx}${cost:.6}"),
                (None, None) => "-".to_string(),
            };
            println!(
                "  {:<19} {:<20} {:>6} {:>7} {:>5} {:>5} {:>8} {:>10} {:>10} {:>10}  {}",
                r.timestamp_utc,
                truncate_display(&r.model, 20),
                r.status,
                if r.stream { "yes" } else { "no" },
                if r.cache_hit { "HIT" } else { "-" },
                r.redactions,
                r.duration_ms,
                count(r.prompt_tokens.map(|prompt| new_input(prompt, cached))),
                count(r.prompt_tokens.map(|_| cached)),
                count(r.completion_tokens),
                tail
            );
        }
    }
}

/// Input the provider did not already have in its cache.
fn new_input(prompt_tokens: u64, cached_tokens: u64) -> u64 {
    prompt_tokens.saturating_sub(cached_tokens)
}

fn truncate_display(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut s: String = value.chars().take(keep).collect();
    s.push('…');
    s
}

/// Wait for Ctrl+C or SIGTERM (sent by systemd, Docker and `kill`).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "Failed to install Ctrl+C signal handler");
            // Keep serving instead of shutting down because signal setup failed.
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
