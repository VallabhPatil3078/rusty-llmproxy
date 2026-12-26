use axum::{
    extract::{Query, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::AppState;

const MAX_API_RECENT: usize = 200;
const DEFAULT_API_RECENT: usize = 25;

#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    recent: Option<usize>,
}

#[derive(Serialize)]
struct ApiError {
    error: ApiErrorDetail,
}

#[derive(Serialize)]
struct ApiErrorDetail {
    message: String,
    #[serde(rename = "type")]
    error_type: &'static str,
}

/// Self-contained local dashboard HTML (no external CDNs, offline-ready).
/// Renders all dynamic fields via `textContent` / `createElement` to avoid XSS.
const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>rusty-llmproxy dashboard</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0f1419;
      --card: #161d24;
      --border: #27323d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --ok: #3fb950;
      --warn: #d29922;
      --err: #f85149;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    .wrap { max-width: 1120px; margin: 0 auto; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 1.35rem; font-weight: 600; }
    .sub { color: var(--muted); font-size: 0.85rem; }
    .controls { display: flex; align-items: center; gap: 10px; }
    button {
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 12px;
      cursor: pointer;
      font-size: 0.85rem;
    }
    button:hover { border-color: var(--accent); }
    label { color: var(--muted); font-size: 0.85rem; display: flex; gap: 6px; align-items: center; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 22px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
    }
    .card .k { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .card .v { font-size: 1.35rem; font-weight: 600; margin-top: 4px; font-variant-numeric: tabular-nums; }
    section { margin-bottom: 22px; }
    h2 { font-size: 1rem; margin: 0 0 10px 0; color: var(--text); }
    .table-wrap {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { padding: 9px 12px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
    th { color: var(--muted); font-weight: 500; font-size: 0.78rem; text-transform: uppercase; }
    tr:last-child td { border-bottom: none; }
    td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
    .badge { padding: 2px 7px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
    .ok { color: var(--ok); background: rgba(63,185,80,0.14); }
    .warn { color: var(--warn); background: rgba(210,153,34,0.14); }
    .err { color: var(--err); background: rgba(248,81,73,0.14); }
    .empty { color: var(--muted); padding: 18px; text-align: center; }
    #status { color: var(--muted); font-size: 0.8rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>rusty-llmproxy</h1>
        <div class="sub">Local metadata-only telemetry dashboard (no prompts, responses, or keys)</div>
      </div>
      <div class="controls">
        <span id="status">Loading…</span>
        <label><input id="auto" type="checkbox" checked> Auto (5s)</label>
        <button id="refresh" type="button">Refresh</button>
      </div>
    </header>

    <div class="grid" id="cards"></div>

    <section>
      <h2>By Model</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Model</th>
              <th class="num">Requests</th>
              <th class="num">Prompt Tokens</th>
              <th class="num">Completion Tokens</th>
              <th class="num">Total Tokens</th>
              <th class="num">Est. Cost (USD)</th>
            </tr>
          </thead>
          <tbody id="models-body"></tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Recent Requests</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>UTC Time</th>
              <th>Model</th>
              <th>Status</th>
              <th>Stream</th>
              <th>Cache</th>
              <th class="num">Redactions</th>
              <th class="num">TTFB ms</th>
              <th class="num">Total ms</th>
              <th class="num">Tokens</th>
              <th>Cost / Error</th>
            </tr>
          </thead>
          <tbody id="recent-body"></tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    function td(text, cls) {
      const el = document.createElement('td');
      if (cls) el.className = cls;
      el.textContent = text;
      return el;
    }

    function statusBadge(code) {
      const el = document.createElement('td');
      const span = document.createElement('span');
      span.className = 'badge ' + (code >= 500 ? 'err' : code >= 400 ? 'warn' : 'ok');
      span.textContent = String(code);
      el.appendChild(span);
      return el;
    }

    function renderCards(data) {
      const cards = document.getElementById('cards');
      cards.replaceChildren();
      const items = [
        ['Requests', String(data.total_requests)],
        ['Errors', String(data.error_requests)],
        ['Redactions', String(data.total_redactions)],
        ['Cache Hits', String(data.cache_hits)],
        ['Total Tokens', data.total_tokens.toLocaleString()],
        ['Est. Cost', '$' + data.total_cost_usd.toFixed(6)],
        ['Avg TTFB', data.avg_ttfb_ms.toFixed(1) + ' ms'],
        ['Avg Total', data.avg_duration_ms.toFixed(1) + ' ms'],
      ];
      for (const [k, v] of items) {
        const card = document.createElement('div');
        card.className = 'card';
        const ke = document.createElement('div');
        ke.className = 'k';
        ke.textContent = k;
        const ve = document.createElement('div');
        ve.className = 'v';
        ve.textContent = v;
        card.appendChild(ke);
        card.appendChild(ve);
        cards.appendChild(card);
      }
    }

    function renderModels(models) {
      const body = document.getElementById('models-body');
      body.replaceChildren();
      if (!models.length) {
        const tr = document.createElement('tr');
        const cell = td('No requests recorded yet.', 'empty');
        cell.colSpan = 6;
        tr.appendChild(cell);
        body.appendChild(tr);
        return;
      }
      for (const m of models) {
        const tr = document.createElement('tr');
        tr.appendChild(td(m.model));
        tr.appendChild(td(String(m.requests), 'num'));
        tr.appendChild(td(m.prompt_tokens.toLocaleString(), 'num'));
        tr.appendChild(td(m.completion_tokens.toLocaleString(), 'num'));
        tr.appendChild(td(m.total_tokens.toLocaleString(), 'num'));
        tr.appendChild(td('$' + m.total_cost_usd.toFixed(6), 'num'));
        body.appendChild(tr);
      }
    }

    function renderRecent(rows) {
      const body = document.getElementById('recent-body');
      body.replaceChildren();
      if (!rows.length) {
        const tr = document.createElement('tr');
        const cell = td('No recent requests.', 'empty');
        cell.colSpan = 10;
        tr.appendChild(cell);
        body.appendChild(tr);
        return;
      }
      for (const r of rows) {
        const tr = document.createElement('tr');
        tr.appendChild(td(r.timestamp_utc));
        tr.appendChild(td(r.model));
        tr.appendChild(statusBadge(r.status));
        tr.appendChild(td(r.stream ? 'yes' : 'no'));
        tr.appendChild(td(r.cache_hit ? 'HIT' : '-'));
        tr.appendChild(td(String(r.redactions), 'num'));
        tr.appendChild(td(String(r.ttfb_ms), 'num'));
        tr.appendChild(td(String(r.duration_ms), 'num'));
        tr.appendChild(td(r.total_tokens == null ? '-' : r.total_tokens.toLocaleString(), 'num'));
        let tail = '-';
        if (r.error_kind && r.estimated_cost_usd != null) {
          tail = '$' + r.estimated_cost_usd.toFixed(6) + ' (' + r.error_kind + ')';
        } else if (r.error_kind) {
          tail = r.error_kind;
        } else if (r.estimated_cost_usd != null) {
          tail = '$' + r.estimated_cost_usd.toFixed(6);
        }
        tr.appendChild(td(tail));
        body.appendChild(tr);
      }
    }

    async function load() {
      const st = document.getElementById('status');
      try {
        const res = await fetch('/api/stats?recent=25', { cache: 'no-store' });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        renderCards(data);
        renderModels(data.by_model || []);
        renderRecent(data.recent || []);
        st.textContent = 'Updated ' + new Date().toLocaleTimeString();
      } catch (err) {
        st.textContent = 'Error: ' + err.message;
      }
    }

    document.getElementById('refresh').addEventListener('click', load);
    setInterval(() => {
      if (document.getElementById('auto').checked) load();
    }, 5000);
    load();
  </script>
</body>
</html>
"#;

/// Serve the self-contained local dashboard HTML: `GET /dashboard`.
pub async fn dashboard_page() -> Response {
    let mut resp = (StatusCode::OK, DASHBOARD_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    resp
}

/// Serve aggregated metadata-only telemetry JSON: `GET /api/stats?recent=25`.
/// Never exposes prompt or response bodies even when `LOG_BODIES=true`.
pub async fn stats_api(State(state): State<AppState>, Query(query): Query<StatsQuery>) -> Response {
    let recent = query
        .recent
        .unwrap_or(DEFAULT_API_RECENT)
        .min(MAX_API_RECENT);
    let telemetry = state.telemetry.clone();
    let result = tokio::task::spawn_blocking(move || telemetry.summary(recent)).await;

    match result {
        Ok(Ok(summary)) => {
            let mut resp = (StatusCode::OK, Json(summary)).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "Failed to query telemetry for /api/stats");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load stats")
        }
        Err(err) => {
            tracing::warn!(error = %err, "Stats task panicked or was cancelled");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load stats")
        }
    }
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(ApiError {
            error: ApiErrorDetail {
                message: message.to_string(),
                error_type: "telemetry_error",
            },
        }),
    )
        .into_response()
}
