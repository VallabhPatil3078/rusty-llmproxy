# Configuration

Settings come from environment variables or a `.env` file in the directory the proxy is started in. [`.env.example`](../.env.example) lists them all with comments.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PROXY_BIND_ADDR` | `127.0.0.1:8080` | Listener address (warns if non-loopback: there is no built-in auth) |
| `ALLOWED_HOSTS` | *(unset)* | Extra comma-separated host names accepted on a loopback address (e.g. behind a local reverse proxy) |
| `UPSTREAM_BASE_URL` | `http://127.0.0.1:9090` | OpenAI-compatible base URL (no userinfo/query/fragment) |
| `ANTHROPIC_UPSTREAM_BASE_URL` | `https://api.anthropic.com` | Where `/v1/messages` requests go. Used side by side with `UPSTREAM_BASE_URL` |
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

## Providers

The path of a request decides where it goes, so both kinds of tools can run at the same time:

| Path | Sent to |
| :--- | :--- |
| `/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/embeddings` | `UPSTREAM_BASE_URL` |
| `/v1/messages`, `/v1/messages/count_tokens` | `ANTHROPIC_UPSTREAM_BASE_URL` |
| `/v1/models` | The Anthropic one if the request has an `x-api-key` or `anthropic-version` header, otherwise the other |

- Each request keeps its own API key. The proxy has none and never sends one provider's request to the other.
- Requests are not translated between the formats: an OpenAI SDK cannot call an Anthropic-only provider through `/v1/messages`, or the other way round.
- There is one upstream per format. To use two OpenAI-format providers at once, run a second proxy with another `PROXY_BIND_ADDR` and `DB_PATH`.
- Gemini works through its OpenAI-compatible API. Its native format, Amazon Bedrock's and Google Cloud's are not supported.

## Other endpoints

| Path | Purpose |
| :--- | :--- |
| `/dashboard` | Dashboard |
| `/flow` | Diagram of how a request flows |
| `/api/stats` | The same numbers as JSON |
| `/healthz` | Health check |

## Token counts

- **New input:** text the provider did not have in its cache yet. Claude's price for storing text in the cache is included in the cost.
- **Cached input:** text sent again that the provider read from its own cache, at a lower price. This is not the proxy's cache, which the *Cache* column shows.
- **Output:** what the model wrote.

Coding agents send the whole conversation with every request, so cached input is often most of the total. In `/api/stats` and `stats --json`, `prompt_tokens` is all input and `cached_tokens` is the cached part of it.

## Model prices

`pricing.toml` holds prices in USD per million tokens. It ships with OpenAI's and Anthropic's prices as copied on the dates noted in the file, so compare them with your provider's current price list. To add a model:

```toml
[models."my-model"]
input_per_million = 1.0
cached_input_per_million = 0.1   # optional
output_per_million = 4.0
long_prompt_above_tokens = 100_000   # optional: longer prompts cost more ...
long_prompt_factor = 5.0             # ... by this factor
```

For Claude, cache writes, fast mode, US-only inference and web searches are added automatically.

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
