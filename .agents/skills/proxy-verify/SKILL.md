---
name: proxy-verify
description: >-
  Verify rusty-llmproxy changes including formatting, clippy lints, unit and
  mock-upstream SSE streaming integration tests, and security hygiene checks.
  Use when modifying src/proxy.rs, routing in src/lib.rs or src/main.rs, or
  verifying Phase 1+ proxy behavior.
---

# Proxy Verification Runbook

Run this workflow after modifying proxy forwarding, SSE streaming, headers, or
configuration code in `rusty-llmproxy`.

## 1. Automated Checks

Run all three standard project checks from the repository root:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Expected results:
- `cargo fmt --check` exits `0` with no formatting diffs.
- `cargo clippy --all-targets -- -D warnings` exits `0` with zero warnings.
- `cargo test` passes unit tests (`src/config.rs`, `src/proxy.rs`) and all
  integration tests in `tests/proxy_integration.rs`, including:
  - `healthz_endpoint_remains_ok`
  - `forwards_non_streaming_chat_completion_and_auth_header`
  - `streams_sse_chunks_in_real_time_without_buffering`
  - `does_not_follow_upstream_redirects`
  - `forwards_empty_and_malformed_request_bodies_raw`
  - `preserves_retry_after_and_strips_hop_by_hop_headers`
  - `preserves_upstream_cache_control_no_store_on_sse`
  - `handles_mid_stream_upstream_disconnect_and_stays_healthy`
  - `preserves_upstream_error_status_and_body`
  - `returns_502_when_upstream_is_unreachable`

If `streams_sse_chunks_in_real_time_without_buffering` times out, check whether
a handler or middleware buffered the response body instead of streaming it with
`Body::from_stream(upstream_resp.bytes_stream())`.

## 2. Optional Live Smoke Test (Local Mock or Ollama)

Never use real API keys in committed commands or logs. Use a synthetic key
(`sk-test-fake-0000`) when testing against a local server.

1. Start the proxy pointing at a local OpenAI-compatible server:
   ```powershell
   $env:UPSTREAM_BASE_URL = "http://127.0.0.1:11434"
   $env:PROXY_BIND_ADDR = "127.0.0.1:8080"
   cargo run
   ```
2. In a second terminal, verify readiness:
   ```powershell
   curl.exe -s http://127.0.0.1:8080/healthz
   ```
3. Verify unbuffered SSE streaming (note `-N` disables curl buffering; use a BOM-free temp file in PowerShell 5.1 to avoid quote stripping):
   ```powershell
   $smoke = "$env:TEMP\llmproxy-smoke.json"
   try {
     [System.IO.File]::WriteAllText($smoke, '{"model":"llama3.2","stream":true,"messages":[{"role":"user","content":"Hi"}]}')
     curl.exe -N http://127.0.0.1:8080/v1/chat/completions `
       -H "Content-Type: application/json" `
       -H "Authorization: Bearer sk-test-fake-0000" `
       --data-binary "@$smoke"
   } finally {
     Remove-Item $smoke -ErrorAction SilentlyContinue
   }
   ```
   Confirm chunks appear incrementally and end with `data: [DONE]`.

## 3. Handler & Security Hygiene Check

Before finishing, inspect `src/main.rs`, `src/lib.rs`, `src/config.rs`, and `src/proxy.rs` to confirm:
- No `.unwrap()` or `.expect()` calls appear inside HTTP request handlers.
- Request `Authorization` headers and prompt/response bodies are NOT logged.
- `UPSTREAM_BASE_URL` rejects userinfo, query strings, and fragments so secrets cannot leak into startup logs or `GET /healthz`.
- `reqwest` client sets `connect_timeout` and idle `read_timeout` without a total request `timeout`, and disables automatic redirects (`Policy::none()`).
- Upstream error logging uses `err.without_url()` so query params cannot leak.
