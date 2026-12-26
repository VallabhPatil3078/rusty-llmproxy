# rusty-llmproxy

A lightweight local **LLM reverse proxy, secret firewall, and token cost debugger** built in Rust.

## Current Status
**Phase 4 — Exact-Match Response Cache, Opt-In Body Logging & `add-provider` Skill**
- `src/main.rs`: `clap` CLI (`serve` default + `stats` subcommand with `--db`, `--recent`, `--json`)
- `src/lib.rs`: Shared `AppState` (`reqwest::Client`, `TelemetryStore`, `PricingTable`, `SecretFirewall`, `RateLimiter`, optional `ResponseCache`) and `build_app()` router
- `src/proxy.rs`: `POST /v1/chat/completions` enforcing rate limit -> secret/PII firewall -> exact-match cache -> daily budget -> live unbuffered SSE streaming via `TelemetryStream`
- `src/cache.rs`: Tenant- and upstream-isolated SHA-256 exact-match response cache (opt-in via `CACHE_ENABLED=true`, non-streaming `200 OK` only, respects `Cache-Control`)
- `src/firewall.rs`: Linear-time `regex` secret/PII scanner (`redact` | `block` | `off`) with JSON key/value walking and Luhn card validation
- `src/limiter.rs`: Sliding 60-second window RPM rate limiter returning `429` + ceiling-rounded `Retry-After`
- `src/usage.rs`: Streaming SSE and bounded non-streaming JSON token usage parser
- `src/pricing.rs`: Strict `pricing.toml` loader (`deny_unknown_fields`, finite non-negative validation) and USD cost estimator
- `src/telemetry.rs`: Async-friendly SQLite WAL telemetry writer thread with clean drain+join on drop, indexed UTC daily spend query, `cache_hit`/`redactions`, and opt-in bounded body logging (`LOG_BODIES=false` default)
- `src/config.rs`: Validated env configuration (`PROXY_BIND_ADDR`, `UPSTREAM_BASE_URL`, `DB_PATH`, `PRICING_PATH`, `SECRET_FIREWALL_MODE`, `DAILY_BUDGET_USD`, `RATE_LIMIT_RPM`, `CACHE_*`, `LOG_BODIES`)
- `tests/`: Local mock upstream integration tests for proxy streaming, telemetry/`stats` CLI, firewall/limits, caching, and opt-in body logging
- `.agents/skills/proxy-verify/SKILL.md` & `.agents/skills/add-provider/SKILL.md`: Verification and provider-onboarding runbooks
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
cargo run -- stats     # view token usage, cache hits, redactions, USD cost, and recent calls
```

## Roadmap
- [x] Phase 0: Project scaffold, `AGENTS.md`, Git baseline
- [x] Phase 1: Pass-through `/v1/chat/completions` proxy with SSE streaming + mock upstream + `proxy-verify` Skill
- [x] Phase 2: Token parsing, cost tracking, SQLite logging, `stats` CLI + `hooks.json`
- [x] Phase 3: Secret/PII firewall, redaction/blocking, daily budget cap & rate limits
- [x] Phase 4: Exact-match response cache + opt-in body logging + `add-provider` Skill
- [ ] Phase 5: Dashboard/polish, release binary, final audit
