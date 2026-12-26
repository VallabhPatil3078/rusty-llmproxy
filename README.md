# rusty-llmproxy

A lightweight local **LLM reverse proxy, secret firewall, and token cost debugger** built in Rust.

## Current Status
**Phase 3 — Secret/PII Firewall, Budget Cap & Rate Limits**
- `src/main.rs`: `clap` CLI (`serve` default + `stats` subcommand with `--db`, `--recent`, `--json`)
- `src/lib.rs`: Shared `AppState` (`reqwest::Client`, `TelemetryStore`, `PricingTable`, `SecretFirewall`, `RateLimiter`) and `build_app()` router
- `src/proxy.rs`: Pass-through `POST /v1/chat/completions` enforcing rate limit -> daily budget -> secret/PII firewall -> live unbuffered SSE streaming via `TelemetryStream`
- `src/firewall.rs`: Linear-time `regex` secret/PII scanner (`redact` | `block` | `off`) with JSON-aware string walking and Luhn card validation
- `src/limiter.rs`: Sliding 60-second window RPM rate limiter returning `429` + `Retry-After`
- `src/usage.rs`: Streaming SSE and bounded non-streaming JSON token usage parser
- `src/pricing.rs`: Strict `pricing.toml` loader (`deny_unknown_fields`, finite non-negative validation) and USD cost estimator
- `src/telemetry.rs`: Async-friendly SQLite WAL telemetry writer thread with clean drain+join on drop, daily UTC spend query, and redaction counts (metadata only)
- `src/config.rs`: Validated env configuration (`PROXY_BIND_ADDR`, `UPSTREAM_BASE_URL`, `DB_PATH`, `PRICING_PATH`, `SECRET_FIREWALL_MODE`, `DAILY_BUDGET_USD`, `RATE_LIMIT_RPM`)
- `tests/`: Local mock upstream integration tests for proxy streaming, telemetry/`stats` CLI, firewall redaction/blocking, budget caps, and rate limiting
- `.agents/skills/proxy-verify/SKILL.md`: Verification runbook for proxy changes
- `.agents/hooks.json` & `.agents/hooks/guard-secrets.ps1`: `PreToolUse` guard blocking accidental reads of real `.env` files
- `AGENTS.md`: Concise project rules for agentic CLI coding
- `pricing.toml`: Editable placeholder model pricing table
- `.env.example`: Sample configuration for mock, local (Ollama), or OpenAI-compatible endpoints

## Quick Start
```powershell
copy .env.example .env
cargo test
cargo run              # starts the proxy server (`serve` is default)
# In another terminal:
curl.exe http://127.0.0.1:8080/healthz
cargo run -- stats     # view token usage, redactions, estimated USD cost, and recent calls
```

## Roadmap
- [x] Phase 0: Project scaffold, `AGENTS.md`, Git baseline
- [x] Phase 1: Pass-through `/v1/chat/completions` proxy with SSE streaming + mock upstream + `proxy-verify` Skill
- [x] Phase 2: Token parsing, cost tracking, SQLite logging, `stats` CLI + `hooks.json`
- [x] Phase 3: Secret/PII firewall, redaction/blocking, daily budget cap & rate limits
- [ ] Phase 4: Exact-match response cache + opt-in body logging + `add-provider` Skill
- [ ] Phase 5: Dashboard/polish, release binary, final audit
