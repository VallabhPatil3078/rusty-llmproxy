# Configuration

Settings come from environment variables or a `.env` file in the directory the proxy is started in. [`.env.example`](../.env.example) lists them all with comments.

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
| `CACHE_ENABLED` | `false` | Exact-match cache for non-streaming `200 OK` calls, kept separate per API key and organization. Not used for `/v1/responses` or for requests with redactions |
| `CACHE_TTL_SECS` | `300` | Cache entry lifetime |
| `CACHE_MAX_ENTRIES` | `256` | Maximum cached responses (FIFO + TTL) |
| `CACHE_MAX_BODY_BYTES` | `1048576` | Maximum cacheable response size |
| `LOG_BODIES` | `false` | Store redacted 16 KiB body snippets in SQLite |
| `RUST_LOG` | `rusty_llmproxy=info` | Log filter |

## Other endpoints

| Path | Purpose |
| :--- | :--- |
| `/dashboard` | Dashboard |
| `/flow` | Diagram of how a request flows |
| `/api/stats` | The same numbers as JSON |
| `/healthz` | Health check |

## Model prices

`pricing.toml` holds prices in USD per million tokens. It ships with OpenAI's prices as copied on the date noted in the file, so compare them with your provider's current price list. To add a model:

```toml
[models."my-model"]
input_per_million = 1.0
cached_input_per_million = 0.1   # optional
output_per_million = 4.0
```

Give local models a price of `0.0`, so a budget never blocks them. Restart the proxy after changing the file.

## Run as a service (Linux)

`cargo build --release` leaves a single binary at `target/release/rusty-llmproxy`. Build it, then create this file, adjusting the paths to where you cloned the project:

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
