# rusty-llmproxy

A lightweight local **LLM reverse proxy, secret firewall, and token cost debugger** built in Rust.

## Current Status
**Phase 1 — Pass-Through Proxy & SSE Streaming**
- `src/main.rs`: Server bootstrap (config, logging, listener)
- `src/lib.rs`: Shared `AppState` (pooled `reqwest::Client`) and `build_app()` router (`GET /healthz`, `POST /v1/chat/completions`)
- `src/proxy.rs`: Pass-through `POST /v1/chat/completions` forwarding with live SSE streaming and metadata-only logging
- `src/config.rs`: Validated environment configuration + unit tests
- `tests/proxy_integration.rs`: Local mock upstream integration tests (non-streaming, real-time SSE, no-redirect `Location`, `Retry-After`/hop-by-hop headers, `no-store`, empty/malformed bodies, disconnect recovery, error passthrough, unreachable `502`)
- `.agents/skills/proxy-verify/SKILL.md`: Verification runbook for proxy changes
- `AGENTS.md`: Concise project rules for agentic CLI coding
- `pricing.toml`: Editable placeholder model pricing table
- `.env.example`: Sample configuration for mock, local (Ollama), or OpenAI-compatible endpoints

## Quick Start
```powershell
copy .env.example .env
cargo test
cargo run
# In another terminal:
curl.exe http://127.0.0.1:8080/healthz
```

## Roadmap
- [x] Phase 0: Project scaffold, `AGENTS.md`, Git baseline
- [x] Phase 1: Pass-through `/v1/chat/completions` proxy with SSE streaming + mock upstream + `proxy-verify` Skill
- [ ] Phase 2: Token parsing, cost tracking, SQLite logging, `stats` CLI + `hooks.json`
- [ ] Phase 3: Secret/PII firewall, redaction/blocking, daily budget cap & rate limits
- [ ] Phase 4: Exact-match response cache + opt-in body logging + `add-provider` Skill
- [ ] Phase 5: Dashboard/polish, release binary, final audit
