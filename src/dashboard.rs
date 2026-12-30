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

/// Embedded architecture flow diagram so `/flow` and `/dashboard` work offline.
const FLOW_SVG: &str = include_str!("../docs/flow.svg");

const DASHBOARD_CSP: &str = "default-src 'none'; img-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'";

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
    .wrap { max-width: 1320px; margin: 0 auto; }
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
    .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    button, .btn-link {
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 12px;
      cursor: pointer;
      font-size: 0.85rem;
      text-decoration: none;
    }
    button:hover, .btn-link:hover { border-color: var(--accent); }
    label { color: var(--muted); font-size: 0.85rem; display: flex; gap: 6px; align-items: center; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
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
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { padding: 9px 8px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
    th { color: var(--muted); font-weight: 500; font-size: 0.74rem; text-transform: uppercase; }
    tr:last-child td { border-bottom: none; }
    td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
    .badge { padding: 2px 7px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
    .ok { color: var(--ok); background: rgba(63,185,80,0.14); }
    .warn { color: var(--warn); background: rgba(210,153,34,0.14); }
    .err { color: var(--err); background: rgba(248,81,73,0.14); }
    .empty { color: var(--muted); padding: 18px; text-align: center; }
    #status { color: var(--muted); font-size: 0.8rem; }

    /* Interactive architecture modal viewer */
    .modal {
      position: fixed;
      inset: 0;
      display: none;
      flex-direction: column;
      background: rgba(9, 13, 18, 0.96);
      z-index: 50;
    }
    .modal.open { display: flex; }
    .modal-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 10px 16px;
      border-bottom: 1px solid var(--border);
      background: var(--card);
      flex-wrap: wrap;
    }
    .modal-title { font-weight: 600; font-size: 0.95rem; }
    .modal-tools { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .zoom-readout { color: var(--muted); font-size: 0.82rem; min-width: 48px; text-align: center; font-variant-numeric: tabular-nums; }
    .pan-stage {
      position: relative;
      flex: 1;
      overflow: hidden;
      cursor: grab;
      touch-action: none;
      user-select: none;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .pan-stage.dragging { cursor: grabbing; }
    .pan-stage img {
      max-width: 96%;
      max-height: 92%;
      transform-origin: center center;
      pointer-events: none;
    }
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
        <button id="open-flow" type="button">Architecture Flow</button>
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
              <th class="num" title="Input that was not in the provider's cache yet">New Input</th>
              <th class="num" title="Repeated input the provider read from its cache, at a lower price">Cached Input</th>
              <th class="num">Output</th>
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
              <th class="num">Redacted</th>
              <th class="num">TTFB ms</th>
              <th class="num">Total ms</th>
              <th class="num" title="Input that was not in the provider's cache yet">New Input</th>
              <th class="num" title="Repeated input the provider read from its cache, at a lower price">Cached</th>
              <th class="num">Output</th>
              <th>Cost / Error</th>
            </tr>
          </thead>
          <tbody id="recent-body"></tbody>
        </table>
      </div>
    </section>
  </div>

  <div id="flow-modal" class="modal" role="dialog" aria-modal="true" aria-label="Architecture flow diagram">
    <div class="modal-bar">
      <div class="modal-title">Architecture Flow (drag to move, scroll to zoom)</div>
      <div class="modal-tools">
        <button id="zoom-out" type="button" aria-label="Zoom out">-</button>
        <span id="zoom-pct" class="zoom-readout">100%</span>
        <button id="zoom-in" type="button" aria-label="Zoom in">+</button>
        <button id="zoom-reset" type="button">Reset</button>
        <a class="btn-link" href="/flow">Full Page</a>
        <button id="close-flow" type="button">Close</button>
      </div>
    </div>
    <div id="pan-stage" class="pan-stage">
      <img id="flow-img" src="/flow.svg" alt="rusty-llmproxy architecture flow" draggable="false">
    </div>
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
        ['New Input', (data.prompt_tokens - data.cached_tokens).toLocaleString()],
        ['Cached Input', data.cached_tokens.toLocaleString()],
        ['Output', data.completion_tokens.toLocaleString()],
        ['Est. Cost', '$' + data.total_cost_usd.toFixed(6)],
        ['Unpriced', String(data.unpriced_requests)],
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
        cell.colSpan = 7;
        tr.appendChild(cell);
        body.appendChild(tr);
        return;
      }
      for (const m of models) {
        const tr = document.createElement('tr');
        tr.appendChild(td(m.model));
        tr.appendChild(td(String(m.requests), 'num'));
        tr.appendChild(td((m.prompt_tokens - m.cached_tokens).toLocaleString(), 'num'));
        tr.appendChild(td(m.cached_tokens.toLocaleString(), 'num'));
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
        cell.colSpan = 12;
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
        const cached = r.cached_tokens || 0;
        const input = r.prompt_tokens;
        tr.appendChild(td(input == null ? '-' : (input - cached).toLocaleString(), 'num'));
        tr.appendChild(td(input == null ? '-' : cached.toLocaleString(), 'num'));
        tr.appendChild(td(r.completion_tokens == null ? '-' : r.completion_tokens.toLocaleString(), 'num'));
        let tail = '-';
        // ~ marks a guess: upstream never reported token usage.
        const usd = r.estimated_cost_usd == null ? '' : (r.usage_estimated ? '~$' : '$') + r.estimated_cost_usd.toFixed(6);
        if (r.error_kind && r.estimated_cost_usd != null) {
          tail = usd + ' (' + r.error_kind + ')';
        } else if (r.error_kind) {
          tail = r.error_kind;
        } else if (r.estimated_cost_usd != null) {
          tail = usd;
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

    // Pan + zoom controller for the architecture flow modal.
    const modal = document.getElementById('flow-modal');
    const stage = document.getElementById('pan-stage');
    const img = document.getElementById('flow-img');
    const zoomPct = document.getElementById('zoom-pct');
    let scale = 1, tx = 0, ty = 0, dragging = false, startX = 0, startY = 0;

    function applyTransform() {
      img.style.transform = 'translate(' + tx + 'px, ' + ty + 'px) scale(' + scale + ')';
      zoomPct.textContent = Math.round(scale * 100) + '%';
    }
    function setScale(next) {
      scale = Math.min(5, Math.max(0.4, next));
      applyTransform();
    }
    function resetView() { scale = 1; tx = 0; ty = 0; applyTransform(); }

    document.getElementById('open-flow').addEventListener('click', () => {
      modal.classList.add('open');
      resetView();
    });
    document.getElementById('close-flow').addEventListener('click', () => modal.classList.remove('open'));
    document.getElementById('zoom-in').addEventListener('click', () => setScale(scale * 1.25));
    document.getElementById('zoom-out').addEventListener('click', () => setScale(scale / 1.25));
    document.getElementById('zoom-reset').addEventListener('click', resetView);

    stage.addEventListener('wheel', (e) => {
      e.preventDefault();
      setScale(e.deltaY < 0 ? scale * 1.15 : scale / 1.15);
    }, { passive: false });
    stage.addEventListener('pointerdown', (e) => {
      dragging = true;
      startX = e.clientX - tx;
      startY = e.clientY - ty;
      stage.classList.add('dragging');
      stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      tx = e.clientX - startX;
      ty = e.clientY - startY;
      applyTransform();
    });
    stage.addEventListener('pointerup', () => { dragging = false; stage.classList.remove('dragging'); });
    stage.addEventListener('pointercancel', () => { dragging = false; stage.classList.remove('dragging'); });

    document.addEventListener('keydown', (e) => {
      if (!modal.classList.contains('open')) return;
      if (e.key === 'Escape') modal.classList.remove('open');
      if (e.key === '+' || e.key === '=') setScale(scale * 1.25);
      if (e.key === '-') setScale(scale / 1.25);
      if (e.key === '0') resetView();
    });

    document.getElementById('refresh').addEventListener('click', load);
    setInterval(() => {
      if (document.getElementById('auto').checked) load();
    }, 5000);
    load();
  </script>
</body>
</html>
"#;

/// Standalone full-viewport pan/zoom viewer for the architecture flow diagram: `GET /flow`.
const FLOW_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>rusty-llmproxy architecture flow</title>
  <style>
    :root { color-scheme: dark; --bg: #0f1419; --card: #161d24; --border: #27323d; --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff; }
    * { box-sizing: border-box; }
    html, body { margin: 0; height: 100%; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; }
    body { display: flex; flex-direction: column; }
    header { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 10px 16px; background: var(--card); border-bottom: 1px solid var(--border); flex-wrap: wrap; }
    .title { font-weight: 600; font-size: 0.95rem; }
    .tools { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    button, .btn-link { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 0.85rem; text-decoration: none; }
    button:hover, .btn-link:hover { border-color: var(--accent); }
    .zoom-readout { color: var(--muted); font-size: 0.82rem; min-width: 48px; text-align: center; font-variant-numeric: tabular-nums; }
    .stage { flex: 1; overflow: hidden; cursor: grab; touch-action: none; user-select: none; display: flex; align-items: center; justify-content: center; }
    .stage.dragging { cursor: grabbing; }
    .stage img { max-width: 96%; max-height: 92%; transform-origin: center center; pointer-events: none; }
  </style>
</head>
<body>
  <header>
    <div class="title">rusty-llmproxy — Architecture Flow (drag to move, scroll to zoom)</div>
    <div class="tools">
      <button id="zoom-out" type="button" aria-label="Zoom out">-</button>
      <span id="zoom-pct" class="zoom-readout">100%</span>
      <button id="zoom-in" type="button" aria-label="Zoom in">+</button>
      <button id="zoom-reset" type="button">Reset</button>
      <a class="btn-link" href="/dashboard">Back to Dashboard</a>
    </div>
  </header>
  <main id="stage" class="stage">
    <img id="flow-img" src="/flow.svg" alt="rusty-llmproxy architecture flow" draggable="false">
  </main>
  <script>
    const stage = document.getElementById('stage');
    const img = document.getElementById('flow-img');
    const zoomPct = document.getElementById('zoom-pct');
    let scale = 1, tx = 0, ty = 0, dragging = false, startX = 0, startY = 0;

    function applyTransform() {
      img.style.transform = 'translate(' + tx + 'px, ' + ty + 'px) scale(' + scale + ')';
      zoomPct.textContent = Math.round(scale * 100) + '%';
    }
    function setScale(next) { scale = Math.min(5, Math.max(0.4, next)); applyTransform(); }
    function resetView() { scale = 1; tx = 0; ty = 0; applyTransform(); }

    document.getElementById('zoom-in').addEventListener('click', () => setScale(scale * 1.25));
    document.getElementById('zoom-out').addEventListener('click', () => setScale(scale / 1.25));
    document.getElementById('zoom-reset').addEventListener('click', resetView);
    stage.addEventListener('wheel', (e) => {
      e.preventDefault();
      setScale(e.deltaY < 0 ? scale * 1.15 : scale / 1.15);
    }, { passive: false });
    stage.addEventListener('pointerdown', (e) => {
      dragging = true;
      startX = e.clientX - tx;
      startY = e.clientY - ty;
      stage.classList.add('dragging');
      stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      tx = e.clientX - startX;
      ty = e.clientY - startY;
      applyTransform();
    });
    stage.addEventListener('pointerup', () => { dragging = false; stage.classList.remove('dragging'); });
    stage.addEventListener('pointercancel', () => { dragging = false; stage.classList.remove('dragging'); });
    document.addEventListener('keydown', (e) => {
      if (e.key === '+' || e.key === '=') setScale(scale * 1.25);
      if (e.key === '-') setScale(scale / 1.25);
      if (e.key === '0') resetView();
    });
  </script>
</body>
</html>
"#;

/// Serve the self-contained local dashboard HTML: `GET /dashboard`.
pub async fn dashboard_page() -> Response {
    html_response(DASHBOARD_HTML)
}

/// Serve the full-viewport interactive pan/zoom architecture diagram: `GET /flow`.
pub async fn flow_page() -> Response {
    html_response(FLOW_HTML)
}

/// Serve the embedded architecture flow diagram: `GET /flow.svg`.
pub async fn flow_svg() -> Response {
    let mut resp = (StatusCode::OK, FLOW_SVG).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn html_response(html: &'static str) -> Response {
    let mut resp = (StatusCode::OK, html).into_response();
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
        HeaderValue::from_static(DASHBOARD_CSP),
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
            let headers = resp.headers_mut();
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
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
