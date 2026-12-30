---
name: add-provider
description: >-
  Configure, price, and verify a new OpenAI- or Anthropic-format upstream LLM
  provider in rusty-llmproxy (e.g., Ollama, OpenAI, Anthropic, Gemini
  OpenAI-compat, Groq, OpenRouter, vLLM, or custom base paths). Use when adding a provider endpoint,
  updating pricing.toml, or testing provider compatibility.
---

# Add a Provider

Use this runbook to connect `rusty-llmproxy` to a new OpenAI- or Anthropic-format API
endpoint safely and verify it without leaking real credentials.

## 1. Check Base URL & Path Mapping

Set `UPSTREAM_BASE_URL` in your local `.env` (never read, print, or commit
real `.env` files — edit locally or use `.env.example` as reference):

| Provider | `UPSTREAM_BASE_URL` | Forwarded Target |
| :--- | :--- | :--- |
| Local mock server | `http://127.0.0.1:9090` | `/v1/chat/completions` |
| Ollama (local, free) | `http://127.0.0.1:11434` | `/v1/chat/completions` |
| OpenAI | `https://api.openai.com` or `https://api.openai.com/v1` | `/v1/chat/completions` |
| Gemini (OpenAI-compat) | `https://generativelanguage.googleapis.com/v1beta/openai` | `/v1beta/openai/chat/completions` |
| Groq | `https://api.groq.com/openai/v1` | `/openai/v1/chat/completions` |
| OpenRouter | `https://openrouter.ai/api/v1` | `/api/v1/chat/completions` |

Providers that offer Anthropic's format (`/v1/messages`) go into
`ANTHROPIC_UPSTREAM_BASE_URL` instead (default `https://api.anthropic.com`). Both
upstreams are active at once; `Endpoint::upstream_base_url()` picks one by path.

URL validation rules enforced by [src/config.rs](../../../src/config.rs):
- Scheme must be `http://` or `https://`.
- Host must be non-empty.
- Embedded credentials (`user:pass@`), query strings (`?api_key=...`), and
  fragments (`#...`) are rejected so secrets cannot leak into logs or `/healthz`.

If the provider uses a non-`/v1` and non-`/openai` version prefix (for example
`/api/paas/v4`), update `build_upstream_url()` in
[src/proxy.rs](../../../src/proxy.rs) and add a unit test for it.

## 2. Check Authentication Headers

`src/proxy.rs` forwards only the headers in `FORWARDED_REQUEST_HEADERS`, plus `x-api-key`
and `anthropic-*` on Anthropic-format requests. If the new provider requires a custom auth header (such as
`api-key` for Azure OpenAI), explicitly allowlist it in `src/proxy.rs` and add
an integration test verifying it is forwarded and **never logged**.

## 3. Add Model Pricing to `pricing.toml`

Add exact model IDs with USD rates per 1,000,000 tokens to
[pricing.toml](../../../pricing.toml):

```toml
[models."llama3.2"]
input_per_million = 0.0
output_per_million = 0.0
```

`PricingTable` uses `#[serde(deny_unknown_fields)]` and rejects negative or
non-finite numbers, so typos fail fast at startup instead of silently logging
`$0.00`.

## 4. Test & Verify

1. Add a mock-upstream test case in `tests/` using synthetic keys only
   (e.g., `Bearer sk-test-fake-0000`) — never require paid API keys in tests.
2. Run the `proxy-verify` runbook:
   ```powershell
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```
3. Confirm in `stats` that the provider's model name, token counts, and
   estimated cost appear accurately (and note `LOG_BODIES=false` keeps prompts
   and responses out of SQLite by default).
