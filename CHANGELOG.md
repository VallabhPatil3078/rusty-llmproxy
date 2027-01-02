# Changelog

## 0.2.1 (2027-01-02)

### New
- Ready-made downloads for Linux and Windows, so you no longer need Rust. See [how to run them](docs/download.md).

The proxy itself works the same as in 0.2.0.

## 0.2.0 (2026-12-30)

### New
- Claude Code and Anthropic's SDKs work through `/v1/messages`, at the same time as OpenAI-format providers. Claude prices are included.
- More OpenAI-format endpoints: `/v1/responses`, `/v1/completions`, `/v1/embeddings` and `/v1/models`.
- New input, cached input and output tokens are shown separately in the dashboard and `stats`.
- The budget also covers streams, parallel requests, and requests that were abandoned or lost their connection.
- The firewall finds secrets by name (`password=...`), more key formats, and secrets inside tool-call arguments. It redacts less harmless text, such as git remotes and file paths.
- Web pages and unknown host names can no longer use the proxy on a loopback address.
- New settings for personal data, timeouts, body size, log retention and more. See [all settings](docs/configuration.md).
- `rusty-llmproxy --version` prints the version.

### Before you upgrade
- With `DAILY_BUDGET_USD` set, models missing from `pricing.toml` are now refused. Add a price, or set `UNPRICED_MODELS=allow`.
- If you reach the proxy under a custom host name on a loopback address, add that name to `ALLOWED_HOSTS`.
- The tables printed by `stats` have new token columns instead of a total. `stats --json` keeps its fields and gains new ones.
- The diagram moved from `/flow.png` to `/flow.svg`.
- Existing databases are upgraded automatically.

## 0.1.0 (2026-12-26)

First version: `/v1/chat/completions` proxy with secret firewall, daily budget, rate limit, response cache, cost tracking and dashboard.
