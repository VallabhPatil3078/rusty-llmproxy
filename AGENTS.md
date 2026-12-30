# AGENTS.md — rusty-llmproxy

Keep this file concise (< 80 lines). Put multi-step runbooks in `.agents/skills/<name>/SKILL.md` and domain-specific notes in `.agents/rules/`.

## Project Goal
Local LLM reverse proxy for OpenAI- and Anthropic-format APIs, secret firewall, and token cost debugger written in Rust.

## Stack & Layout
- Rust 2021 edition, `tokio`, `axum` 0.8, `reqwest` 0.12 (stream), `rusqlite` 0.32 (bundled), `toml` 0.8, `clap` 4, `futures-core` 0.3, `regex` 1, `sha2` 0.10, `serde`, `serde_json`, `tracing`, `dotenvy`
- Modules: `src/main.rs` (CLI/boot), `src/lib.rs` (router/state), `src/config.rs` (env parsing), `src/proxy.rs` (SSE proxy), `src/dashboard.rs` (dashboard/API), `src/cache.rs` (SHA-256 cache), `src/firewall.rs` (redaction/block), `src/credentials.rs` (`password=...` detection), `src/host_guard.rs` (Host/Origin check), `src/limiter.rs` (RPM limit), `src/budget.rs` (in-flight reservations), `src/sse_filter.rs` (hides injected usage event), `src/usage.rs` (token parser), `src/pricing.rs` (cost table), `src/telemetry.rs` (SQLite writer)

## Coding Conventions
- Write clear, beginner-friendly Rust: avoid clever macros or unnecessary lifetimes.
- Never use `.unwrap()` or `.expect()` inside HTTP request handlers; return proper HTTP error responses.
- Keep diffs scoped to the requested phase/module; do not refactor unrelated code.
- Briefly comment non-obvious async, streaming, or ownership choices.

## Testing & Verification
- Prefer local mock upstream servers inside `tests/` — never require paid API keys to run tests.
- After code changes, run (see `.agents/skills/proxy-verify/SKILL.md` for proxy changes):
  - `cargo test`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo fmt --check`

## Security Guardrails
- NEVER read, print, commit, or hardcode real `.env` files, API keys, or bearer tokens.
- Log metadata (status, model, latency, tokens, cost) by default; prompt/response body logging must stay opt-in.
- Use fake test keys in tests (e.g., `sk-test-fake-0000`) clearly marked as synthetic.
