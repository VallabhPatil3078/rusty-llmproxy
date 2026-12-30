use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;

/// Bounded queue size for asynchronous SQLite writes.
/// Keeps memory bounded and ensures Tokio workers / `Drop` never block on disk I/O.
const TELEMETRY_QUEUE_CAPACITY: usize = 1024;

/// How long to wait before writing again after the database was locked or full.
const BACKLOG_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Rows kept in memory while the database cannot be written.
const MAX_BACKLOG_ROWS: usize = 10_000;

/// How long a single write waits for another process's lock. Short, because rows wait in
/// the backlog anyway and budget checks queue behind the write.
const WRITE_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// How often rows past `LOG_RETENTION_DAYS` are deleted.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Metadata-only record by default; `request_body` and `response_body` stay
/// `None` unless the user explicitly enables `LOG_BODIES=true`.
#[derive(Debug, Clone, Default)]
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
    pub redactions: u32,
    pub cache_hit: bool,
    /// Part of `prompt_tokens` served from the provider's prompt cache.
    pub cached_tokens: Option<u64>,
    /// `estimated_cost_usd` is a rough guess because upstream reported no token usage.
    pub usage_estimated: bool,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

/// Aggregated statistics returned by `rusty-llmproxy stats`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct StatsSummary {
    pub total_requests: u64,
    pub error_requests: u64,
    pub total_redactions: u64,
    pub cache_hits: u64,
    /// Requests that used tokens but have no price, so their cost is missing below.
    pub unpriced_requests: u64,
    pub prompt_tokens: u64,
    /// Part of `prompt_tokens` that the provider read from its own cache, at a lower price.
    pub cached_tokens: u64,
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
    /// Part of `prompt_tokens` that the provider read from its own cache, at a lower price.
    pub cached_tokens: u64,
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
    pub prompt_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub estimated_cost_usd: Option<f64>,
    pub error_kind: Option<String>,
    pub redactions: u32,
    pub cache_hit: bool,
    pub usage_estimated: bool,
}

/// Opt-in request/response body pair retrieved from SQLite (`LOG_BODIES=true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodySnapshot {
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

enum DbCommand {
    Record(Box<RequestLogEntry>),
    Summary {
        recent_limit: usize,
        reply: mpsc::SyncSender<Result<StatsSummary, String>>,
    },
    TodayCost {
        reply: mpsc::SyncSender<Result<f64, String>>,
    },
    BodySnapshot {
        id: i64,
        reply: mpsc::SyncSender<Result<Option<BodySnapshot>, String>>,
    },
}

struct TelemetryInner {
    tx: Mutex<Option<SyncSender<DbCommand>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    /// Cost of rows that were dropped because the queue was full, with their UTC day,
    /// so the daily budget still counts them.
    dropped_cost: Mutex<(i64, f64)>,
}

impl Drop for TelemetryInner {
    fn drop(&mut self) {
        // Close the sender first so the worker thread finishes draining queued
        // writes and exits, then join it so no writes race with process exit.
        if let Ok(mut tx_guard) = self.tx.lock() {
            let _ = tx_guard.take();
        }
        if let Ok(mut worker_guard) = self.worker.lock() {
            if let Some(handle) = worker_guard.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Thread-safe handle to a dedicated background SQLite worker thread.
///
/// Using a bounded `mpsc` channel avoids blocking Tokio worker threads (or
/// `Drop for TelemetryStream`) on SQLite locks or WAL checkpoints.
/// When the last clone drops, queued writes drain cleanly and the thread is joined.
#[derive(Clone)]
pub struct TelemetryStore {
    inner: Arc<TelemetryInner>,
}

impl TelemetryStore {
    /// Open (or create) a persistent SQLite database at `path` and run migrations.
    /// Creates missing parent directories automatically (except for `:memory:`).
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_retention(path, None)
    }

    /// Like `open`, but also deletes rows older than `retention_days` at startup and hourly.
    pub fn open_with_retention(path: &Path, retention_days: Option<u32>) -> Result<Self, String> {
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

        if path != Path::new(":memory:") {
            create_private_file(path)?;
        }
        let conn = Connection::open(path)
            .map_err(|err| format!("Failed to open SQLite DB '{}': {err}", path.display()))?;
        Self::init(conn, retention_days)
    }

    /// Open an existing SQLite database in read-only mode (used by `stats` CLI).
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("Failed to open SQLite DB '{}': {err}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        Self::spawn_worker(conn, None)
    }

    /// Create an isolated in-memory database (handy for unit & integration tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|err| format!("Failed to open in-memory SQLite DB: {err}"))?;
        Self::init(conn, None)
    }

    fn init(conn: Connection, retention_days: Option<u32>) -> Result<Self, String> {
        // Generous while creating or migrating the schema at startup.
        conn.busy_timeout(Duration::from_secs(5))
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
                error_kind         TEXT,
                redactions         INTEGER NOT NULL DEFAULT 0,
                cache_hit          INTEGER NOT NULL DEFAULT 0,
                cached_tokens      INTEGER,
                usage_estimated    INTEGER NOT NULL DEFAULT 0,
                request_body       TEXT,
                response_body      TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_request_logs_ts ON request_logs(ts_ms);
            CREATE INDEX IF NOT EXISTS idx_request_logs_model ON request_logs(model);
            ",
        )
        .map_err(|err| format!("Failed to initialize SQLite schema: {err}"))?;

        ensure_column(&conn, "redactions", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "cache_hit", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "cached_tokens", "INTEGER")?;
        ensure_column(&conn, "usage_estimated", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "request_body", "TEXT")?;
        ensure_column(&conn, "response_body", "TEXT")?;
        conn.busy_timeout(WRITE_BUSY_TIMEOUT)
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        Self::spawn_worker(conn, retention_days)
    }

    fn spawn_worker(conn: Connection, retention_days: Option<u32>) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<DbCommand>(TELEMETRY_QUEUE_CAPACITY);

        let handle = thread::Builder::new()
            .name("telemetry-sqlite".to_string())
            .spawn(move || {
                let mut backlog = Backlog::default();
                let mut last_prune: Option<Instant> = None;
                loop {
                    if let Some(days) = retention_days {
                        if last_prune.is_none_or(|at| at.elapsed() >= PRUNE_INTERVAL) {
                            last_prune = Some(Instant::now());
                            if let Err(err) = prune_old_rows(&conn, days) {
                                tracing::warn!(error = %err, "Failed to prune old telemetry");
                            }
                        }
                    }
                    // Wake up while idle so pruning and retries also happen without traffic.
                    let wait = if backlog.entries.is_empty() {
                        PRUNE_INTERVAL
                    } else {
                        BACKLOG_RETRY_INTERVAL
                    };
                    let cmd = match rx.recv_timeout(wait) {
                        Ok(cmd) => cmd,
                        Err(RecvTimeoutError::Timeout) => {
                            backlog.retry(&conn);
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    match cmd {
                        DbCommand::Record(entry) => {
                            backlog.push(*entry);
                            backlog.retry(&conn);
                        }
                        DbCommand::Summary {
                            recent_limit,
                            reply,
                        } => {
                            let res = query_summary(&conn, recent_limit);
                            let _ = reply.send(res);
                        }
                        DbCommand::TodayCost { reply } => {
                            let res = query_today_cost(&conn).map(|usd| usd + backlog.today_cost());
                            let _ = reply.send(res);
                        }
                        DbCommand::BodySnapshot { id, reply } => {
                            let res = query_body_snapshot(&conn, id);
                            let _ = reply.send(res);
                        }
                    }
                }
                // Shutting down: wait longer for a lock, this is the last chance to save rows.
                let _ = conn.busy_timeout(Duration::from_secs(5));
                backlog.last_failure = None;
                backlog.retry(&conn);
                if !backlog.entries.is_empty() {
                    tracing::error!(
                        rows = backlog.entries.len(),
                        "Telemetry rows lost at shutdown"
                    );
                }
            })
            .map_err(|err| format!("Failed to spawn telemetry writer thread: {err}"))?;

        Ok(Self {
            inner: Arc::new(TelemetryInner {
                tx: Mutex::new(Some(tx)),
                worker: Mutex::new(Some(handle)),
                dropped_cost: Mutex::new((0, 0.0)),
            }),
        })
    }

    /// Enqueue a single request metadata record without blocking.
    /// Drops the record with a warning only if the bounded queue is full.
    pub fn record(&self, entry: &RequestLogEntry) -> Result<(), String> {
        let guard = self
            .inner
            .tx
            .lock()
            .map_err(|_| "Telemetry channel mutex poisoned".to_string())?;
        let Some(tx) = guard.as_ref() else {
            return Err("Telemetry writer thread is stopped".to_string());
        };
        match tx.try_send(DbCommand::Record(Box::new(entry.clone()))) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.count_dropped_cost(entry);
                Err("Telemetry queue is full; dropping request record".to_string())
            }
            Err(TrySendError::Disconnected(_)) => {
                Err("Telemetry writer thread is stopped".to_string())
            }
        }
    }

    fn count_dropped_cost(&self, entry: &RequestLogEntry) {
        let today = utc_day_start_ms(now_unix_ms());
        let mut dropped = self
            .inner
            .dropped_cost
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dropped.0 != today {
            *dropped = (today, 0.0);
        }
        dropped.1 += entry.estimated_cost_usd.unwrap_or(0.0);
    }

    fn dropped_cost_today(&self) -> f64 {
        let dropped = self
            .inner
            .dropped_cost
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dropped.0 == utc_day_start_ms(now_unix_ms()) {
            dropped.1
        } else {
            0.0
        }
    }

    /// Query overall usage totals, per-model breakdown, and recent requests.
    /// Runs after all previously queued `record()` calls on this handle.
    /// Wrap in `tokio::task::spawn_blocking` if called from an async handler.
    pub fn summary(&self, recent_limit: usize) -> Result<StatsSummary, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let guard = self
                .inner
                .tx
                .lock()
                .map_err(|_| "Telemetry channel mutex poisoned".to_string())?;
            let Some(tx) = guard.as_ref() else {
                return Err("Telemetry writer thread is stopped".to_string());
            };
            tx.send(DbCommand::Summary {
                recent_limit,
                reply: reply_tx,
            })
            .map_err(|_| "Telemetry writer thread is stopped".to_string())?;
        }
        reply_rx
            .recv()
            .map_err(|_| "Telemetry writer thread dropped reply".to_string())?
    }

    /// Sum estimated USD spend recorded during the current UTC day.
    /// Wrap in `tokio::task::spawn_blocking` when called from an async handler.
    pub fn today_cost_usd(&self) -> Result<f64, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let guard = self
                .inner
                .tx
                .lock()
                .map_err(|_| "Telemetry channel mutex poisoned".to_string())?;
            let Some(tx) = guard.as_ref() else {
                return Err("Telemetry writer thread is stopped".to_string());
            };
            tx.send(DbCommand::TodayCost { reply: reply_tx })
                .map_err(|_| "Telemetry writer thread is stopped".to_string())?;
        }
        reply_rx
            .recv()
            .map_err(|_| "Telemetry writer thread dropped reply".to_string())?
            .map(|usd| usd + self.dropped_cost_today())
    }

    /// Fetch opt-in logged request and response bodies for a specific row id.
    pub fn body_snapshot(&self, id: i64) -> Result<Option<BodySnapshot>, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let guard = self
                .inner
                .tx
                .lock()
                .map_err(|_| "Telemetry channel mutex poisoned".to_string())?;
            let Some(tx) = guard.as_ref() else {
                return Err("Telemetry writer thread is stopped".to_string());
            };
            tx.send(DbCommand::BodySnapshot {
                id,
                reply: reply_tx,
            })
            .map_err(|_| "Telemetry writer thread is stopped".to_string())?;
        }
        reply_rx
            .recv()
            .map_err(|_| "Telemetry writer thread dropped reply".to_string())?
    }
}

/// Rows that could not be written yet, oldest first. Their cost still counts toward the
/// daily budget, so a locked database cannot hide spending.
#[derive(Default)]
struct Backlog {
    entries: VecDeque<RequestLogEntry>,
    last_failure: Option<Instant>,
}

impl Backlog {
    fn push(&mut self, entry: RequestLogEntry) {
        if self.entries.len() >= MAX_BACKLOG_ROWS {
            // Keep the money, drop the details: fold the oldest row's cost into the next.
            if let Some(oldest) = self.entries.pop_front() {
                let cost = oldest.estimated_cost_usd.unwrap_or(0.0);
                if let Some(next) = self.entries.front_mut().filter(|_| cost > 0.0) {
                    next.estimated_cost_usd = Some(next.estimated_cost_usd.unwrap_or(0.0) + cost);
                }
            }
        }
        self.entries.push_back(entry);
    }

    /// Write as many rows as possible, unless the last attempt failed a moment ago.
    fn retry(&mut self, conn: &Connection) {
        let failed_recently = self
            .last_failure
            .is_some_and(|at| at.elapsed() < BACKLOG_RETRY_INTERVAL);
        if failed_recently {
            return;
        }
        while let Some(entry) = self.entries.front() {
            if let Err(err) = insert_entry(conn, entry) {
                tracing::warn!(error = %err, waiting = self.entries.len(), "Telemetry write failed; will retry");
                self.last_failure = Some(Instant::now());
                return;
            }
            self.entries.pop_front();
        }
        self.last_failure = None;
    }

    fn today_cost(&self) -> f64 {
        let today = utc_day_start_ms(now_unix_ms());
        self.entries
            .iter()
            .filter(|entry| entry.ts_ms >= today)
            .filter_map(|entry| entry.estimated_cost_usd)
            .sum()
    }
}

/// Create the database file readable only by its owner, because it can hold prompts.
/// An existing file keeps the permissions its owner gave it.
fn create_private_file(path: &Path) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            #[cfg(unix)]
            if let Ok(metadata) = std::fs::metadata(path) {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    tracing::warn!(
                        path = %path.display(),
                        "Telemetry database is readable by other users; run `chmod 600` on it"
                    );
                }
            }
            Ok(())
        }
        Err(err) => Err(format!("Failed to create '{}': {err}", path.display())),
    }
}

/// Safe idempotent migration for older DBs missing newer Phase 3/4 columns.
fn ensure_column(conn: &Connection, name: &str, sql_type_and_default: &str) -> Result<(), String> {
    if has_column(conn, name)? {
        return Ok(());
    }
    let stmt = format!("ALTER TABLE request_logs ADD COLUMN {name} {sql_type_and_default}");
    conn.execute(&stmt, [])
        .map_err(|err| format!("Failed to add column '{name}': {err}"))?;
    Ok(())
}

fn has_column(conn: &Connection, name: &str) -> Result<bool, String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(request_logs)")
        .map_err(|err| format!("Failed to inspect request_logs schema: {err}"))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|err| format!("Failed to read table_info rows: {err}"))?;
    for col in cols {
        if col.map_err(|err| format!("Failed to read column name: {err}"))? == name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn insert_entry(conn: &Connection, entry: &RequestLogEntry) -> Result<(), String> {
    conn.execute(
        "
        INSERT INTO request_logs (
            ts_ms, method, path, model, stream, status,
            ttfb_ms, duration_ms, prompt_tokens, completion_tokens,
            total_tokens, estimated_cost_usd, error_kind, redactions,
            cache_hit, cached_tokens, usage_estimated, request_body, response_body
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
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
            i64::from(entry.redactions),
            i64::from(entry.cache_hit),
            opt_u64_to_i64(entry.cached_tokens),
            i64::from(entry.usage_estimated),
            entry.request_body,
            entry.response_body,
        ],
    )
    .map_err(|err| format!("Failed to insert telemetry row: {err}"))?;
    Ok(())
}

/// Delete rows older than `days`. Never touches the current UTC day, which the
/// daily budget is computed from, because `days` is at least 1.
fn prune_old_rows(conn: &Connection, days: u32) -> Result<(), String> {
    let cutoff = now_unix_ms() - i64::from(days.max(1)) * MS_PER_DAY;
    let deleted = conn
        .execute("DELETE FROM request_logs WHERE ts_ms < ?1", [cutoff])
        .map_err(|err| err.to_string())?;
    if deleted > 0 {
        tracing::info!(deleted, days, "Pruned old telemetry rows");
    }
    Ok(())
}

fn query_today_cost(conn: &Connection) -> Result<f64, String> {
    let day_start_ms = utc_day_start_ms(now_unix_ms());
    conn.query_row(
        "
        SELECT COALESCE(SUM(estimated_cost_usd), 0.0)
        FROM request_logs
        WHERE ts_ms >= ?1
        ",
        [day_start_ms],
        |row| row.get(0),
    )
    .map_err(|err| format!("Failed to query daily spend: {err}"))
}

fn query_body_snapshot(conn: &Connection, id: i64) -> Result<Option<BodySnapshot>, String> {
    if !has_column(conn, "request_body")? || !has_column(conn, "response_body")? {
        return Ok(None);
    }
    let mut stmt = conn
        .prepare("SELECT request_body, response_body FROM request_logs WHERE id = ?1")
        .map_err(|err| format!("Failed to prepare body snapshot query: {err}"))?;
    let mut rows = stmt
        .query([id])
        .map_err(|err| format!("Failed to query body snapshot: {err}"))?;
    if let Some(row) = rows
        .next()
        .map_err(|err| format!("Failed to read body snapshot row: {err}"))?
    {
        let request_body: Option<String> = row
            .get(0)
            .map_err(|err| format!("Failed to read request_body: {err}"))?;
        let response_body: Option<String> = row
            .get(1)
            .map_err(|err| format!("Failed to read response_body: {err}"))?;
        return Ok(Some(BodySnapshot {
            request_body,
            response_body,
        }));
    }
    Ok(None)
}

const MS_PER_DAY: i64 = 86_400_000;

/// Start of the current UTC day (00:00:00.000Z) in Unix milliseconds.
/// Enables indexed range lookups on `idx_request_logs_ts`.
fn utc_day_start_ms(now_ms: i64) -> i64 {
    now_ms.div_euclid(MS_PER_DAY) * MS_PER_DAY
}

fn query_summary(conn: &Connection, recent_limit: usize) -> Result<StatsSummary, String> {
    // Allow read-only `stats` to read older Phase 2/3 DBs before they have been migrated.
    let redactions_expr = if has_column(conn, "redactions")? {
        "redactions"
    } else {
        "0"
    };
    let cache_hit_expr = if has_column(conn, "cache_hit")? {
        "cache_hit"
    } else {
        "0"
    };
    let usage_estimated_expr = if has_column(conn, "usage_estimated")? {
        "usage_estimated"
    } else {
        "0"
    };
    // Never more than the prompt, so subtracting it cannot go below zero.
    let cached_tokens_expr = if has_column(conn, "cached_tokens")? {
        "MIN(cached_tokens, prompt_tokens)"
    } else {
        "NULL"
    };

    let summary_sql = format!(
        "
        SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN status >= 400 OR error_kind IS NOT NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM({redactions_expr}), 0),
            COALESCE(SUM({cache_hit_expr}), 0),
            COALESCE(SUM(prompt_tokens), 0),
            COALESCE(SUM(completion_tokens), 0),
            COALESCE(SUM(total_tokens), 0),
            COALESCE(SUM(estimated_cost_usd), 0.0),
            COALESCE(AVG(ttfb_ms), 0.0),
            COALESCE(AVG(duration_ms), 0.0),
            COALESCE(SUM(CASE WHEN total_tokens > 0 AND estimated_cost_usd IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM({cached_tokens_expr}), 0)
        FROM request_logs
        "
    );

    let mut summary = conn
        .query_row(&summary_sql, [], |row| {
            Ok(StatsSummary {
                total_requests: i64_to_u64(row.get(0)?),
                error_requests: i64_to_u64(row.get(1)?),
                total_redactions: i64_to_u64(row.get(2)?),
                cache_hits: i64_to_u64(row.get(3)?),
                prompt_tokens: i64_to_u64(row.get(4)?),
                completion_tokens: i64_to_u64(row.get(5)?),
                total_tokens: i64_to_u64(row.get(6)?),
                total_cost_usd: row.get(7)?,
                avg_ttfb_ms: row.get(8)?,
                avg_duration_ms: row.get(9)?,
                unpriced_requests: i64_to_u64(row.get(10)?),
                cached_tokens: i64_to_u64(row.get(11)?),
                by_model: Vec::new(),
                recent: Vec::new(),
            })
        })
        .map_err(|err| format!("Failed to query summary stats: {err}"))?;

    let mut model_stmt = conn
        .prepare(&format!(
            "
            SELECT
                model,
                COUNT(*),
                COALESCE(SUM(prompt_tokens), 0),
                COALESCE(SUM(completion_tokens), 0),
                COALESCE(SUM(total_tokens), 0),
                COALESCE(SUM(estimated_cost_usd), 0.0),
                COALESCE(SUM({cached_tokens_expr}), 0)
            FROM request_logs
            GROUP BY model
            ORDER BY COALESCE(SUM(estimated_cost_usd), 0.0) DESC,
                     COALESCE(SUM(total_tokens), 0) DESC,
                     model ASC
            "
        ))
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
                cached_tokens: i64_to_u64(row.get(6)?),
            })
        })
        .map_err(|err| format!("Failed to query model stats: {err}"))?;

    for row in models {
        summary
            .by_model
            .push(row.map_err(|err| format!("Failed to read model stats row: {err}"))?);
    }

    if recent_limit > 0 {
        let recent_sql = format!(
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
                error_kind,
                {redactions_expr},
                {cache_hit_expr},
                {usage_estimated_expr},
                prompt_tokens,
                {cached_tokens_expr},
                completion_tokens
            FROM request_logs
            ORDER BY id DESC
            LIMIT ?1
            "
        );
        let mut recent_stmt = conn
            .prepare(&recent_sql)
            .map_err(|err| format!("Failed to prepare recent requests query: {err}"))?;

        let rows = recent_stmt
            .query_map([u64_to_i64(recent_limit as u64)], |row| {
                let status_raw: i64 = row.get(4)?;
                let stream_raw: i64 = row.get(3)?;
                let total_tokens_raw: Option<i64> = row.get(7)?;
                let redactions_raw: i64 = row.get(10)?;
                let cache_hit_raw: i64 = row.get(11)?;
                Ok(RecentRequest {
                    id: row.get(0)?,
                    timestamp_utc: row.get(1)?,
                    model: row.get(2)?,
                    stream: stream_raw != 0,
                    status: u16::try_from(status_raw.max(0)).unwrap_or(0),
                    ttfb_ms: i64_to_u64(row.get(5)?),
                    duration_ms: i64_to_u64(row.get(6)?),
                    prompt_tokens: row.get::<_, Option<i64>>(13)?.map(i64_to_u64),
                    cached_tokens: row.get::<_, Option<i64>>(14)?.map(i64_to_u64),
                    completion_tokens: row.get::<_, Option<i64>>(15)?.map(i64_to_u64),
                    total_tokens: total_tokens_raw.map(i64_to_u64),
                    estimated_cost_usd: row.get(8)?,
                    error_kind: row.get(9)?,
                    redactions: u32::try_from(redactions_raw.max(0)).unwrap_or(u32::MAX),
                    cache_hit: cache_hit_raw != 0,
                    usage_estimated: row.get::<_, i64>(12)? != 0,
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
    fn records_and_aggregates_request_metadata_cache_hits_and_today_cost() {
        let store = TelemetryStore::open_in_memory().expect("open in-memory db");
        let now = now_unix_ms();

        store
            .record(&RequestLogEntry {
                ts_ms: now,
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
                redactions: 2,
                cache_hit: false,
                cached_tokens: Some(600),
                request_body: None,
                response_body: None,
                ..Default::default()
            })
            .expect("insert first entry");

        store
            .record(&RequestLogEntry {
                ts_ms: 1_700_000_001_000,
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                model: "mock-model".to_string(),
                stream: false,
                status: 200,
                ttfb_ms: 1,
                duration_ms: 1,
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                estimated_cost_usd: Some(0.0),
                error_kind: None,
                redactions: 0,
                cache_hit: true,
                request_body: Some("{\"prompt\":\"opt-in\"}".to_string()),
                response_body: Some("{\"reply\":\"cached\"}".to_string()),
                ..Default::default()
            })
            .expect("insert second entry");

        let stats = store.summary(10).expect("query summary");
        assert_eq!(stats.total_requests, 2);
        assert_eq!(stats.cache_hits, 1);
        assert_eq!(stats.total_redactions, 2);
        assert_eq!(stats.prompt_tokens, 1000);
        assert_eq!(stats.completion_tokens, 500);
        assert_eq!(stats.total_tokens, 1500);
        assert_eq!(stats.cached_tokens, 600);
        assert_eq!(stats.by_model[0].cached_tokens, 600);
        assert_eq!(stats.recent[1].cached_tokens, Some(600));
        assert_eq!(stats.recent[0].cached_tokens, None);
        assert!((stats.total_cost_usd - 0.00045).abs() < 1e-12);
        assert!(stats.recent[0].cache_hit);

        let bodies = store
            .body_snapshot(stats.recent[0].id)
            .expect("query bodies")
            .expect("row exists");
        assert_eq!(
            bodies.request_body.as_deref(),
            Some("{\"prompt\":\"opt-in\"}")
        );
        assert_eq!(
            bodies.response_body.as_deref(),
            Some("{\"reply\":\"cached\"}")
        );

        let today = store.today_cost_usd().expect("query today cost");
        assert!((today - 0.00045).abs() < 1e-12);
    }

    #[test]
    fn creates_nested_parent_directories_and_flushes_on_drop() {
        let base = std::env::temp_dir().join(format!("rusty-llmproxy-dir-{}", std::process::id()));
        let nested_db = base.join("a").join("b").join("telemetry.db");
        let _ = std::fs::remove_dir_all(&base);

        let store = TelemetryStore::open(&nested_db).expect("open creates parent dirs");
        store
            .record(&RequestLogEntry {
                ts_ms: now_unix_ms(),
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                model: "gpt-4o-mini".to_string(),
                stream: false,
                status: 200,
                ttfb_ms: 5,
                duration_ms: 5,
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                estimated_cost_usd: None,
                error_kind: None,
                redactions: 1,
                cache_hit: false,
                request_body: None,
                response_body: None,
                ..Default::default()
            })
            .expect("enqueue");
        drop(store);

        let ro = TelemetryStore::open_read_only(&nested_db).expect("reopen read-only");
        let stats = ro.summary(1).expect("read persisted row");
        assert_eq!(stats.total_requests, 1);
        assert_eq!(stats.total_redactions, 1);
        drop(ro);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn migrates_legacy_phase2_schema_without_new_columns() {
        let base =
            std::env::temp_dir().join(format!("rusty-llmproxy-legacy-{}", std::process::id()));
        let db_path = base.join("legacy.db");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp dir");

        let conn = Connection::open(&db_path).expect("create legacy db");
        conn.execute_batch(
            "CREATE TABLE request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                model TEXT NOT NULL,
                stream INTEGER NOT NULL,
                status INTEGER NOT NULL,
                ttfb_ms INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                prompt_tokens INTEGER,
                completion_tokens INTEGER,
                total_tokens INTEGER,
                estimated_cost_usd REAL,
                error_kind TEXT
            );",
        )
        .expect("create legacy table");
        drop(conn);

        let ro = TelemetryStore::open_read_only(&db_path).expect("open legacy read-only");
        let s = ro.summary(5).expect("legacy summary");
        assert_eq!(s.total_redactions, 0);
        assert_eq!(s.cache_hits, 0);
        assert_eq!(s.cached_tokens, 0);
        assert_eq!(ro.body_snapshot(1).expect("legacy body snapshot"), None);
        drop(ro);

        let rw = TelemetryStore::open(&db_path).expect("migrate legacy db");
        assert_eq!(rw.summary(5).expect("migrated summary").cache_hits, 0);
        drop(rw);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn retention_deletes_only_old_rows() {
        let base =
            std::env::temp_dir().join(format!("rusty-llmproxy-prune-{}", std::process::id()));
        let path = base.join("t.db");
        let store = TelemetryStore::open(&path).expect("open db");
        for age_days in [0, 5, 40] {
            store
                .record(&RequestLogEntry {
                    ts_ms: now_unix_ms() - age_days * MS_PER_DAY,
                    ..RequestLogEntry::default()
                })
                .expect("enqueue");
        }
        drop(store);

        let store = TelemetryStore::open_with_retention(&path, Some(30)).expect("reopen");
        assert_eq!(store.summary(0).expect("summary").total_requests, 2);
        drop(store);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn locked_database_neither_loses_rows_nor_hides_cost() {
        let base = std::env::temp_dir().join(format!("rusty-llmproxy-lock-{}", std::process::id()));
        let path = base.join("t.db");
        let store = TelemetryStore::open(&path).expect("open db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "database must be private");
        }

        let blocker = Connection::open(&path).expect("second connection");
        blocker.execute_batch("BEGIN IMMEDIATE").expect("lock");
        for _ in 0..3 {
            store
                .record(&RequestLogEntry {
                    ts_ms: now_unix_ms(),
                    estimated_cost_usd: Some(1.0),
                    ..RequestLogEntry::default()
                })
                .expect("enqueue");
        }
        assert!((store.today_cost_usd().expect("cost") - 3.0).abs() < 1e-9);
        blocker.execute_batch("ROLLBACK").expect("unlock");
        drop(store);

        let store = TelemetryStore::open(&path).expect("reopen");
        assert_eq!(store.summary(0).expect("summary").total_requests, 3);
        drop(store);
        let _ = std::fs::remove_dir_all(&base);
    }
}
