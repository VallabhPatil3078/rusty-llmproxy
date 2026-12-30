# rusty-llmproxy

A lightweight local **LLM reverse proxy, secret firewall, exact-match cache, and token cost debugger** built in Rust.

## Architecture Flow
![rusty-llmproxy architecture flow](./Flow.png)
*(For interactive zoom, scroll, and drag-to-pan locally, open `http://127.0.0.1:8080/flow` or click **Architecture Flow** inside `http://127.0.0.1:8080/dashboard`.)*

## Features
- **Drop-in OpenAI-compatible endpoints**: `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/responses` and `GET /v1/models`. Streams pass through live, without buffering.
- **Secret & PII firewall** (`redact` default | `block` | `off`) for request bodies. See [what it catches](#what-the-firewall-does-and-does-not-catch).
- **Daily budget cap** (`DAILY_BUDGET_USD`) that also covers streams, abandoned requests and parallel bursts, and rejects models it has no price for.
- **Rate limit** (`RATE_LIMIT_RPM`, sliding 60 s window with `Retry-After`).
- **Token and cost tracking** from `pricing.toml`, including cached-token discounts.
- **SQLite telemetry**: metadata only by default, with optional retention (`LOG_RETENTION_DAYS`).
- **Opt-in exact-match cache** for non-streaming calls (not for `/v1/responses`), separated by API key and organization.
- **Opt-in body logging** (`LOG_BODIES`) of redacted 16 KiB snippets, in SQLite only. Streams are stored as their joined text.
- **Local dashboard** at `/dashboard`, JSON at `/api/stats`, and a `stats` command.

## Quick Start
Linux / macOS:
```sh
cp .env.example .env          # then set UPSTREAM_BASE_URL, e.g. https://api.openai.com
cargo run --release           # `serve` is the default command
```
Windows (PowerShell):
```powershell
copy .env.example .env
cargo run --release
```

Point any OpenAI SDK at the proxy. Your API key is passed through and never stored:
```sh
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1
```
Then open `http://127.0.0.1:8080/dashboard`, or run:
```sh
cargo run --release -- stats
cargo run --release -- stats --json --recent 5
```

`cargo build --release` leaves a single binary at `target/release/rusty-llmproxy`. It reads `.env` and `pricing.toml` from the directory it is started in.

### Run it as a service (Linux)
```ini
# ~/.config/systemd/user/rusty-llmproxy.service
[Service]
WorkingDirectory=%h/projects/rusty-llmproxy
ExecStart=%h/projects/rusty-llmproxy/target/release/rusty-llmproxy
Restart=on-failure

[Install]
WantedBy=default.target
```
```sh
systemctl --user enable --now rusty-llmproxy
```

## Configuration (Environment / `.env`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PROXY_BIND_ADDR` | `127.0.0.1:8080` | Listener address (warns if non-loopback: there is no built-in auth) |
| `ALLOWED_HOSTS` | *(unset)* | Extra comma-separated host names accepted on a loopback address (e.g. behind a local reverse proxy) |
| `UPSTREAM_BASE_URL` | `http://127.0.0.1:9090` | OpenAI-compatible base URL (no userinfo/query/fragment) |
| `UPSTREAM_TIMEOUT_SECS` | `600` | Longest silence tolerated from upstream before a `504` |
| `MAX_REQUEST_BODY_BYTES` | `33554432` | Largest accepted request body (32 MiB) |
| `SECRET_FIREWALL_MODE` | `redact` | `redact` \| `block` \| `off` |
| `FIREWALL_PII` | `true` | Also match emails, SSNs and card numbers |
| `DAILY_BUDGET_USD` | *(unset)* | Daily UTC spend cap in USD |
| `UNPRICED_MODELS` | `block` | With a budget set: `block` models missing from `pricing.toml`, or `allow` them uncounted |
| `INJECT_STREAM_USAGE` | `true` | Ask upstream for usage on streams; the extra event is hidden from the client |
| `RATE_LIMIT_RPM` | *(unset)* | Requests-per-minute limit |
| `PRICING_PATH` | `pricing.toml` | Model prices (USD per 1M tokens) |
| `DB_PATH` | `rusty-llmproxy.db` | SQLite telemetry database |
| `LOG_RETENTION_DAYS` | *(unset)* | Delete telemetry older than this (unset keeps everything) |
| `CACHE_ENABLED` | `false` | Exact-match cache for non-streaming `200 OK` calls |
| `CACHE_TTL_SECS` | `300` | Cache entry lifetime |
| `CACHE_MAX_ENTRIES` | `256` | Maximum cached responses (FIFO + TTL) |
| `CACHE_MAX_BODY_BYTES` | `1048576` | Maximum cacheable response size |
| `LOG_BODIES` | `false` | Store redacted 16 KiB body snippets in SQLite |
| `RUST_LOG` | `rusty_llmproxy=info` | Log filter |

## Limits Worth Knowing

### What the budget does and does not guarantee
Costs are the token usage upstream reports multiplied by `pricing.toml`. Each running request also reserves its largest possible cost, taken from `max_completion_tokens` / `max_tokens` (16,384 output tokens if unset), so set those to make the reservation accurate and to let more requests run in parallel. Requests that do not fit right now get a `429` with type `budget_reserved` and can be retried.

- The cap is checked before a request starts, so the last one admitted can overshoot it by its own cost. Parallel requests without an output limit can overshoot by more if their answers exceed 16,384 tokens.
- If a request is abandoned, times out or loses its connection, nobody knows what the provider will bill. The proxy then records the reserved maximum, shown with `~`, which can be more than you really pay. If a stream had already produced text, it records what could have been generated in the elapsed time instead.
- Long-context, priority-tier, hosted-tool and audio surcharges, and the hidden context behind `previous_response_id`, are not modelled.

Set a hard limit with your provider as well.

### What the firewall does and does not catch
It scans request bodies, including JSON stored inside strings such as tool-call arguments, for:
- **Keys by format**: OpenAI-style `sk-`, Anthropic, AWS, GitHub, GitLab, Google, Slack, Stripe, Hugging Face, npm, SendGrid, Groq, private keys (PEM, PuTTY), JWTs, bearer and basic auth.
- **Secrets by name**: `password=...`, `"api_key": "..."`, `--token ...`, `<password>...`, `curl -u` and passwords in URLs, when the value has at least 8 characters including a letter and a digit (URLs and `curl -u`: any value). File paths, placeholders such as `your_key_1`, and unquoted values that read like code (`token = auth2_token`) are left alone.
- **Personal data** (`FIREWALL_PII`): emails, SSNs written with dashes, and 14 to 16 digit card numbers (JSON numbers only if the field name says so).

It is a safety net against accidents, not a barrier against someone trying to get data out. Encoded or split-up secrets, passwords mentioned in prose, and text inside images or files all pass. So do a value on the line after its name in YAML, names ending in words like `_ENV` or `_FILE`, web URLs whose password contains a `/`, SSNs without dashes and 19-digit cards. These are left alone on purpose:
- `headers`, `authorization` and `server_url` of `mcp` tools in `/v1/responses`, because the tool cannot work without them. They are hidden in `LOG_BODIES`.
- Long base64 in `encrypted_content`, `file_data`, `data` and `b64_json`, because changing a byte would break it.
- Request headers and the model's answers.

### Who can reach it
There is no login. On a loopback address the proxy refuses unknown `Host` names and requests from web pages, so a site you visit cannot use it or read your stats. On any other address, everyone who can connect can use it.

## Project Layout
- `src/main.rs`: `clap` CLI (`serve` default + `stats`), graceful shutdown, startup warnings
- `src/lib.rs`: Shared `AppState` and Axum router
- `src/proxy.rs`: Forwarding, budget check, `RequestRecorder` and non-buffering `TelemetryStream`
- `src/budget.rs`: Reservations for requests still in flight
- `src/sse_filter.rs`: Hides the usage event the proxy asked for
- `src/dashboard.rs`: Embedded offline HTML dashboard and `GET /api/stats` handler
- `src/firewall.rs`: Linear-time `regex` secret/PII scanner + Luhn validator
- `src/credentials.rs`: Finds secrets by the name next to them (`password = ...`)
- `src/host_guard.rs`: Refuses web pages and unknown host names on loopback
- `src/limiter.rs`: Sliding 60-second window RPM rate limiter
- `src/cache.rs`: SHA-256 exact-match response cache
- `src/usage.rs`: Incremental SSE & bounded JSON token usage parser
- `src/pricing.rs`: Strict `pricing.toml` loader & USD cost estimator
- `src/telemetry.rs`: Background SQLite WAL writer thread + idempotent migrations
- `src/config.rs`: Validated env configuration
- `.agents/skills/`: `proxy-verify` and `add-provider` runbooks
- `.agents/hooks.json` & `.agents/hooks/guard-secrets.{sh,ps1}`: `PreToolUse` guard blocking accidental reads of real `.env` files

## Roadmap
- [x] Phase 0: Project scaffold, `AGENTS.md`, Git baseline
- [x] Phase 1: Pass-through `/v1/chat/completions` proxy with SSE streaming + mock upstream + `proxy-verify` Skill
- [x] Phase 2: Token parsing, cost tracking, SQLite logging, `stats` CLI + `hooks.json`
- [x] Phase 3: Secret/PII firewall, redaction/blocking, daily budget cap & rate limits
- [x] Phase 4: Exact-match response cache + opt-in body logging + `add-provider` Skill
- [x] Phase 5: Dashboard/polish, release binary, final audit
- [x] Daily-use hardening: more endpoints, enforceable budget, broader firewall, CI

## License
[MIT](LICENSE)
