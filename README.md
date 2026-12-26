# rusty-llmproxy

A lightweight local **LLM reverse proxy, secret firewall, exact-match cache, and token cost debugger** built in Rust.

## Architecture Flow
![rusty-llmproxy architecture flow](./Flow.png)
*(For interactive zoom, scroll, and drag-to-pan locally, open `http://127.0.0.1:8080/flow` or click **Architecture Flow** inside `http://127.0.0.1:8080/dashboard`.)*

## Features
- **Real-time SSE pass-through proxy** (`POST /v1/chat/completions`) with zero buffering, safe `Location` handling on `3xx` redirects (no auto-follow POST replay), idle `read_timeout`, and graceful Ctrl+C shutdown.
- **Secret & PII firewall** (`redact` default | `block` | `off`) with 12 linear-time regex rules (OpenAI, Anthropic, AWS, GitHub, Google, Slack, PEM private keys, JWT, Bearer tokens, email, SSN, Luhn-checked credit cards), JSON key+value scanning, duplicate-key guard, and strict `image_url.url` base64 allowlist.
- **Rate limits & daily budget caps** (`RATE_LIMIT_RPM` sliding 60s window with ceiling-rounded `Retry-After`; `DAILY_BUDGET_USD` UTC spend cap).
- **Token parsing & USD cost tracking** for both streaming SSE and non-streaming JSON responses via strict `pricing.toml` (`deny_unknown_fields`).
- **Async SQLite WAL telemetry** (metadata only by default — zero prompts, responses, or `Authorization` headers) with clean drain+join on shutdown.
- **Opt-in exact-match response cache** (`CACHE_ENABLED=false` default) keyed by SHA-256 of `(upstream, auth digest, Accept, Content-Type, body)`. Bypasses redacted requests, streaming SSE, non-`200`, `no-store`, and `private` responses.
- **Opt-in body logging** (`LOG_BODIES=false` default) storing firewall-redacted 16 KiB snippets in SQLite only (stdout logs stay metadata-only even at `trace`).
- **Local read-only dashboard & CLI**: `GET /dashboard` (offline self-contained dark UI, strict CSP, zero `innerHTML`), `GET /api/stats?recent=25`, `GET /healthz`, and `rusty-llmproxy stats [--db] [--recent] [--json]`.

## Quick Start
```powershell
copy .env.example .env
cargo test
cargo run              # starts the proxy server (`serve` is default)
```
In another terminal:
```powershell
curl.exe http://127.0.0.1:8080/healthz
start http://127.0.0.1:8080/dashboard
cargo run -- stats     # formatted table
cargo run -- stats --json --recent 5
```

## Release Binary
```powershell
cargo build --release
.\target\release\rusty-llmproxy.exe --help
```

## Configuration (Environment / `.env`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PROXY_BIND_ADDR` | `127.0.0.1:8080` | Local listener address (warns if non-loopback) |
| `UPSTREAM_BASE_URL` | `http://127.0.0.1:9090` | Validated OpenAI-compatible base URL (no userinfo/query/fragment) |
| `DB_PATH` | `rusty-llmproxy.db` | Local SQLite WAL telemetry database path |
| `PRICING_PATH` | `pricing.toml` | TOML model pricing table (USD per 1M tokens) |
| `SECRET_FIREWALL_MODE` | `redact` | `redact` \| `block` \| `off` |
| `DAILY_BUDGET_USD` | *(unset)* | Optional daily UTC spend cap in USD (soft cap under concurrency) |
| `RATE_LIMIT_RPM` | *(unset)* | Optional sliding-window requests-per-minute limit |
| `CACHE_ENABLED` | `false` | Enable exact-match cache for non-streaming `200 OK` calls |
| `CACHE_TTL_SECS` | `300` | Cache entry lifetime in seconds |
| `CACHE_MAX_ENTRIES` | `256` | Maximum cached responses in memory (FIFO + TTL) |
| `CACHE_MAX_BODY_BYTES` | `1048576` | Maximum cacheable response body size (bytes) |
| `LOG_BODIES` | `false` | Opt-in persistence of redacted 16 KiB request/response snippets in SQLite |
| `RUST_LOG` | `rusty_llmproxy=info` | Tracing filter (`error` \| `warn` \| `info` \| `debug` \| `trace`) |

## Project Layout
- `src/main.rs`: `clap` CLI (`serve` default + `stats`), graceful shutdown, startup warnings
- `src/lib.rs`: Shared `AppState` and Axum router (`/healthz`, `/dashboard`, `/api/stats`, `/v1/chat/completions`)
- `src/proxy.rs`: Pass-through handler and non-buffering `TelemetryStream`
- `src/dashboard.rs`: Embedded offline HTML dashboard and `GET /api/stats` handler
- `src/firewall.rs`: Linear-time `regex` secret/PII scanner + Luhn validator
- `src/limiter.rs`: Sliding 60-second window RPM rate limiter
- `src/cache.rs`: SHA-256 exact-match response cache
- `src/usage.rs`: Incremental SSE & bounded JSON token usage parser
- `src/pricing.rs`: Strict `pricing.toml` loader & USD cost estimator
- `src/telemetry.rs`: Background SQLite WAL writer thread + idempotent migrations
- `src/config.rs`: Validated env configuration
- `.agents/skills/`: `proxy-verify` and `add-provider` runbooks
- `.agents/hooks.json` & `.agents/hooks/guard-secrets.ps1`: `PreToolUse` guard blocking accidental reads of real `.env` files

## Roadmap
- [x] Phase 0: Project scaffold, `AGENTS.md`, Git baseline
- [x] Phase 1: Pass-through `/v1/chat/completions` proxy with SSE streaming + mock upstream + `proxy-verify` Skill
- [x] Phase 2: Token parsing, cost tracking, SQLite logging, `stats` CLI + `hooks.json`
- [x] Phase 3: Secret/PII firewall, redaction/blocking, daily budget cap & rate limits
- [x] Phase 4: Exact-match response cache + opt-in body logging + `add-provider` Skill
- [x] Phase 5: Dashboard/polish, release binary, final audit
