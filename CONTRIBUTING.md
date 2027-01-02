# Contributing

Run these before opening a pull request. CI runs the same checks on Linux and Windows, and skips them if only documentation changed:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests use local mock servers, so no API key is needed. Coding conventions are in [`AGENTS.md`](AGENTS.md).

## Making a release

1. Set the new version in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and add a section for it to `CHANGELOG.md`.
2. Merge that to `main`, then tag it: `git tag v0.3.0 && git push origin v0.3.0`.

The [release workflow](.github/workflows/release.yml) then tests the tag, builds the Linux and Windows downloads, and publishes them with the notes from the changelog. It stops if the tag and the version in `Cargo.toml` differ.

## Project layout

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
