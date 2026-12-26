use std::path::Path;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;

/// Bounded queue size for asynchronous SQLite writes.
/// Keeps memory bounded and ensures Tokio workers / `Drop` never block on disk I/O.
const TELEMETRY_QUEUE_CAPACITY: usize = 1024;

/// Metadata-only record written after each proxied request completes.
/// Prompt bodies, response bodies, and Authorization headers are never stored.
#[derive(Debug, Clone)]
pub struct RequestLogEntry {
    pub ts_ms: i64,
    pub method: String,
    pub path: String,
    pub model: String,
    pub stream: bool,
    pub status: u16,
    pub ttfb_ms: u64,
    pub duration_ms: u64,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub estimated_cost_usd: Option<f64>,
    pub error_kind: Option<String>,
}

/// Aggregated statistics returned by `rusty-llmproxy stats`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct StatsSummary {
    pub total_requests: u64,
    pub error_requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub total_cost_usd: f64,
    pub avg_ttfb_ms: f64,
    pub avg_duration_ms: f64,
    pub by_model: Vec<ModelStats>,
    pub recent: Vec<RecentRequest>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelStats {
    pub model: String,
    pub requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub total_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentRequest {
    pub id: i64,
    pub timestamp_utc: String,
    pub model: String,
    pub stream: bool,
    pub status: u16,
    pub ttfb_ms: u64,
    pub duration_ms: u64,
    pub total_tokens: Option<u64>,
    pub estimated_cost_usd: Option<f64>,
    pub error_kind: Option<String>,
}

enum DbCommand {
    Record(Box<RequestLogEntry>),
    Summary {
        recent_limit: usize,
        reply: mpsc::SyncSender<Result<StatsSummary, String>>,
    },
}

/// Thread-safe handle to a dedicated background SQLite worker thread.
///
/// Using a bounded `mpsc` channel avoids blocking Tokio worker threads (or
/// `Drop for TelemetryStream`) on SQLite locks or WAL checkpoints.
/// FIFO ordering ensures `summary()` sees every previously queued `record()`.
#[derive(Clone)]
pub struct TelemetryStore {
    tx: Arc<SyncSender<DbCommand>>,
}

impl TelemetryStore {
    /// Open (or create) a persistent SQLite database at `path` and run migrations.
    /// Creates missing parent directories automatically (except for `:memory:`).
    pub fn open(path: &Path) -> Result<Self, String> {
        if path != Path::new(":memory:") {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!(
                            "Failed to create telemetry directory '{}': {err}",
                            parent.display()
                        )
                    })?;
                }
            }
        }

        let conn = Connection::open(path)
            .map_err(|err| format!("Failed to open SQLite DB '{}': {err}", path.display()))?;
        Self::init(conn)
    }

    /// Open an existing SQLite database in read-only mode (used by `stats` CLI).
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("Failed to open SQLite DB '{}': {err}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        Self::spawn_worker(conn)
    }

    /// Create an isolated in-memory database (handy for unit & integration tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|err| format!("Failed to open in-memory SQLite DB: {err}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS request_logs (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms              INTEGER NOT NULL,
                method             TEXT    NOT NULL,
                path               TEXT    NOT NULL,
                model              TEXT    NOT NULL,
                stream             INTEGER NOT NULL,
                status             INTEGER NOT NULL,
                ttfb_ms            INTEGER NOT NULL,
                duration_ms        INTEGER NOT NULL,
                prompt_tokens      INTEGER,
                completion_tokens  INTEGER,
                total_tokens       INTEGER,
                estimated_cost_usd REAL,
                error_kind         TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_request_logs_ts ON request_logs(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_request_logs_model ON request_logs(model);
            ",
        )
        .map_err(|err| format!("Failed to initialize SQLite schema: {err}"))?;

        Self::spawn_worker(conn)
    }

    fn spawn_worker(conn: Connection) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<DbCommand>(TELEMETRY_QUEUE_CAPACITY);

        // Dedicated OS thread owns the SQLite connection so async runtime workers
        // are never blocked by disk writes or WAL checkpoints.
        thread::Builder::new()
            .name("telemetry-sqlite".to_string())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        DbCommand::Record(entry) => {
                            if let Err(err) = insert_entry(&conn, &entry) {
                                tracing::warn!(error = %err, "Failed to persist telemetry record");
                            }
                        }
                        DbCommand::Summary {
                            recent_limit,
                            reply,
                        } => {
                            let res = query_summary(&conn, recent_limit);
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|err| format!("Failed to spawn telemetry writer thread: {err}"))?;

        Ok(Self { tx: Arc::new(tx) })
    }

    /// Enqueue a single request metadata record without blocking.
    /// Drops the record with a warning only if the bounded queue is full.
    pub fn record(&self, entry: &RequestLogEntry) -> Result<(), String> {
        match self.tx.try_send(DbCommand::Record(Box::new(entry.clone()))) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                Err("Telemetry queue is full; dropping request record".to_string())
            }
            Err(TrySendError::Disconnected(_)) => {
                Err("Telemetry writer thread is stopped".to_string())
            }
        }
    }

    /// Query overall usage totals, per-model breakdown, and recent requests.
    /// Runs after all previously queued `record()` calls on this handle.
    pub fn summary(&self, recent_limit: usize) -> Result<StatsSummary, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbCommand::Summary {
                recent_limit,
                reply: reply_tx,
            })
            .map_err(|_| "Telemetry writer thread is stopped".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "Telemetry writer thread dropped reply".to_string())?
    }
}

fn insert_entry(conn: &Connection, entry: &RequestLogEntry) -> Result<(), String> {
    conn.execute(
        "
        INSERT INTO request_logs (
            ts_ms, method, path, model, stream, status,
            ttfb_ms, duration_ms, prompt_tokens, completion_tokens,
            total_tokens, estimated_cost_usd, error_kind
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ",
        params![
            entry.ts_ms,
            entry.method,
            entry.path,
            entry.model,
            i64::from(entry.stream),
            i64::from(entry.status),
            u64_to_i64(entry.ttfb_ms),
            u64_to_i64(entry.duration_ms),
            opt_u64_to_i64(entry.prompt_tokens),
            opt_u64_to_i64(entry.completion_tokens),
            opt_u64_to_i64(entry.total_tokens),
            entry.estimated_cost_usd,
            entry.error_kind,
        ],
    )
    .map_err(|err| format!("Failed to insert telemetry row: {err}"))?;
    Ok(())
}

fn query_summary(conn: &Connection, recent_limit: usize) -> Result<StatsSummary, String> {
    let mut summary = conn
        .query_row(
            "
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status >= 400 OR error_kind IS NOT NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(prompt_tokens), 0),
                COALESCE(SUM(completion_tokens), 0),
                COALESCE(SUM(total_tokens), 0),
                COALESCE(SUM(estimated_cost_usd), 0.0),
                COALESCE(AVG(ttfb_ms), 0.0),
                COALESCE(AVG(duration_ms), 0.0)
            FROM request_logs
            ",
            [],
            |row| {
                Ok(StatsSummary {
                    total_requests: i64_to_u64(row.get(0)?),
                    error_requests: i64_to_u64(row.get(1)?),
                    prompt_tokens: i64_to_u64(row.get(2)?),
                    completion_tokens: i64_to_u64(row.get(3)?),
                    total_tokens: i64_to_u64(row.get(4)?),
                    total_cost_usd: row.get(5)?,
                    avg_ttfb_ms: row.get(6)?,
                    avg_duration_ms: row.get(7)?,
                    by_model: Vec::new(),
                    recent: Vec::new(),
                })
            },
        )
        .map_err(|err| format!("Failed to query summary stats: {err}"))?;

    let mut model_stmt = conn
        .prepare(
            "
            SELECT
                model,
                COUNT(*),
                COALESCE(SUM(prompt_tokens), 0),
                COALESCE(SUM(completion_tokens), 0),
                COALESCE(SUM(total_tokens), 0),
                COALESCE(SUM(estimated_cost_usd), 0.0)
            FROM request_logs
            GROUP BY model
            ORDER BY COALESCE(SUM(estimated_cost_usd), 0.0) DESC,
                     COALESCE(SUM(total_tokens), 0) DESC,
                     model ASC
            ",
        )
        .map_err(|err| format!("Failed to prepare model stats query: {err}"))?;

    let models = model_stmt
        .query_map([], |row| {
            Ok(ModelStats {
                model: row.get(0)?,
                requests: i64_to_u64(row.get(1)?),
                prompt_tokens: i64_to_u64(row.get(2)?),
                completion_tokens: i64_to_u64(row.get(3)?),
                total_tokens: i64_to_u64(row.get(4)?),
                total_cost_usd: row.get(5)?,
            })
        })
        .map_err(|err| format!("Failed to query model stats: {err}"))?;

    for row in models {
        summary
            .by_model
            .push(row.map_err(|err| format!("Failed to read model stats row: {err}"))?);
    }

    if recent_limit > 0 {
        let mut recent_stmt = conn
            .prepare(
                "
                SELECT
                    id,
                    strftime('%Y-%m-%d %H:%M:%S', ts_ms / 1000, 'unixepoch'),
                    model,
                    stream,
                    status,
                    ttfb_ms,
                    duration_ms,
                    total_tokens,
                    estimated_cost_usd,
                    error_kind
                FROM request_logs
                ORDER BY id DESC
                LIMIT ?1
                ",
            )
            .map_err(|err| format!("Failed to prepare recent requests query: {err}"))?;

        let rows = recent_stmt
            .query_map([u64_to_i64(recent_limit as u64)], |row| {
                let status_raw: i64 = row.get(4)?;
                let stream_raw: i64 = row.get(3)?;
                let total_tokens_raw: Option<i64> = row.get(7)?;
                Ok(RecentRequest {
                    id: row.get(0)?,
                    timestamp_utc: row.get(1)?,
                    model: row.get(2)?,
                    stream: stream_raw != 0,
                    status: u16::try_from(status_raw.max(0)).unwrap_or(0),
                    ttfb_ms: i64_to_u64(row.get(5)?),
                    duration_ms: i64_to_u64(row.get(6)?),
                    total_tokens: total_tokens_raw.map(i64_to_u64),
                    estimated_cost_usd: row.get(8)?,
                    error_kind: row.get(9)?,
                })
            })
            .map_err(|err| format!("Failed to query recent requests: {err}"))?;

        for row in rows {
            summary
                .recent
                .push(row.map_err(|err| format!("Failed to read recent row: {err}"))?);
        }
    }

    Ok(summary)
}

/// Current Unix timestamp in milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64_to_i64(d.as_millis() as u64))
        .unwrap_or(0)
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn opt_u64_to_i64(value: Option<u64>) -> Option<i64> {
    value.map(u64_to_i64)
}

fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_aggregates_request_metadata() {
        let store = TelemetryStore::open_in_memory().expect("open in-memory db");

        store
            .record(&RequestLogEntry {
                ts_ms: 1_700_000_000_000,
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                model: "gpt-4o-mini".to_string(),
                stream: false,
                status: 200,
                ttfb_ms: 120,
                duration_ms: 125,
                prompt_tokens: Some(1000),
                completion_tokens: Some(500),
                total_tokens: Some(1500),
                estimated_cost_usd: Some(0.00045),
                error_kind: None,
            })
            .expect("insert first entry");

        store
            .record(&RequestLogEntry {
                ts_ms: 1_700_000_001_000,
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                model: "mock-model".to_string(),
                stream: true,
                status: 502,
                ttfb_ms: 40,
                duration_ms: 40,
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                estimated_cost_usd: None,
                error_kind: Some("upstream_connect_error".to_string()),
            })
            .expect("insert second entry");

        let stats = store.summary(10).expect("query summary");
        assert_eq!(stats.total_requests, 2);
        assert_eq!(stats.error_requests, 1);
        assert_eq!(stats.prompt_tokens, 1000);
        assert_eq!(stats.completion_tokens, 500);
        assert_eq!(stats.total_tokens, 1500);
        assert!((stats.total_cost_usd - 0.00045).abs() < 1e-12);
        assert_eq!(stats.by_model.len(), 2);
        assert_eq!(stats.recent.len(), 2);
        assert_eq!(stats.recent[0].model, "mock-model");
        assert_eq!(stats.recent[0].status, 502);
        assert_eq!(
            stats.recent[0].error_kind.as_deref(),
            Some("upstream_connect_error")
        );
    }

    #[test]
    fn creates_nested_parent_directories_on_open() {
        let base = std::env::temp_dir().join(format!("rusty-llmproxy-dir-{}", std::process::id()));
        let nested_db = base.join("a").join("b").join("telemetry.db");
        let _ = std::fs::remove_dir_all(&base);

        let store = TelemetryStore::open(&nested_db).expect("open creates parent dirs");
        assert!(nested_db.exists());
        drop(store);

        let _ = std::fs::remove_dir_all(&base);
    }
}
