# rusty-llmproxy

[![CI](https://github.com/VallabhPatil3078/rusty-llmproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/VallabhPatil3078/rusty-llmproxy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

LLM tools and coding agents can send your secrets to a provider, or run up a bill, without you noticing. rusty-llmproxy runs on your machine between tools such as Claude Code or the OpenAI SDK and the provider they use. It removes secrets from requests, enforces a daily budget, and shows what each request cost.

Your app sends:
```text
deploy with GITHUB_TOKEN=ghp_FAKEfake0000... and DB_PASSWORD=Hq7xLm2Zp9
```
The provider receives:
```text
deploy with GITHUB_TOKEN=[REDACTED:GITHUB_TOKEN] and DB_PASSWORD=[REDACTED:CREDENTIAL]
```

![Dashboard with request counts, cost per model and recent requests (demo data)](docs/dashboard.png)

## Features
- **Secret firewall:** redacts API keys, passwords and personal data, or blocks the request.
- **Daily budget:** stops requests once your cap is reached, including streams and parallel requests.
- **Any provider:** works with OpenAI- and Anthropic-format APIs at the same time, such as OpenAI, Claude, Gemini, OpenRouter and Ollama.
- **Cost tracking:** new, cached and output tokens, cost and latency per request, in a local dashboard and on the command line.
- **Rate limit and cache:** both optional. The cache answers repeated identical requests for free.
- **Private by default:** stores metadata only, never prompts or API keys, unless you turn on body logging.

## Quick Start

**1. Download the proxy and create your settings file**

Get the file for Linux or Windows from the [latest release](https://github.com/VallabhPatil3078/rusty-llmproxy/releases/latest) and unpack it. Check the [requirements](docs/download.md#requirements) if it does not start. On other systems, [build it from source](#build-from-source).

Open a terminal in the unpacked folder:
```sh
cp .env.example .env
```

**2. Set your budget and provider** in `.env`:
```sh
DAILY_BUDGET_USD=5.00
UPSTREAM_BASE_URL=https://api.openai.com   # or http://127.0.0.1:11434 for Ollama
```
If you only use Claude, leave `UPSTREAM_BASE_URL` as it is. Claude requests always go to Anthropic, [side by side](docs/configuration.md#providers) with the provider you set here.

**3. Start the proxy**
```sh
./rusty-llmproxy
```
On Windows: `.\rusty-llmproxy.exe`

**4. Send a fake secret** from a second terminal, with the tool you use.

Claude Code:
```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8080 claude -p "Repeat exactly: password=Fake1234pass"
```
Claude only receives `password=[REDACTED:CREDENTIAL]`, so that is what it should repeat.

OpenAI, with `OPENAI_API_KEY` set:
```sh
curl -i http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model": "gpt-4o-mini", "max_completion_tokens": 50,
       "messages": [{"role": "user", "content": "Say hi. password=Fake1234pass"}]}'
```
The response headers should include `x-llmproxy-redacted: 1`.

Either way, the request appears at <http://127.0.0.1:8080/dashboard>.

> [!NOTE]
> With a budget set, models missing from [`pricing.toml`](pricing.toml) are refused with a `403`. [Add yours](docs/configuration.md#model-prices), with a price of 0 for local models.

### Build from source

You need [Rust](https://rustup.rs) 1.87 or newer and a C compiler. Linux also needs the OpenSSL headers (on Ubuntu: `sudo apt install build-essential pkg-config libssl-dev`).
```sh
git clone https://github.com/VallabhPatil3078/rusty-llmproxy.git
cd rusty-llmproxy
cp .env.example .env
cargo run --release
```
Wherever this page says `./rusty-llmproxy`, use `cargo run --release --` instead.

## Connect Your Tools

### Claude Code and Anthropic SDKs

```sh
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
claude
```
Your API key or Claude login is passed on to Anthropic. Anthropic's SDKs read the same variable.

To use the proxy in every Claude Code session, add this to `~/.claude/settings.json`. Claude Code then only works while the proxy is running.
```json
{ "env": { "ANTHROPIC_BASE_URL": "http://127.0.0.1:8080" } }
```

### OpenAI SDKs and compatible tools

Most tools only need this variable:
```sh
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1
```
In PowerShell: `$env:OPENAI_BASE_URL = "http://127.0.0.1:8080/v1"`. Or set it in code:
```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8080/v1")
```
```js
import OpenAI from "openai";

const client = new OpenAI({ baseURL: "http://127.0.0.1:8080/v1" });
```

### Supported endpoints

`/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`, `/v1/messages`, `/v1/messages/count_tokens` and `/v1/models`. Batch and file uploads are refused, because the firewall and budget do not cover them.

## Everyday Use

```sh
./rusty-llmproxy stats                     # summary in the terminal
./rusty-llmproxy stats --json --recent 5   # the same as JSON
```

**Why are the token counts so high?** Coding agents send the whole conversation again with every request. Most of that is *cached input*, which costs much less than new input. With a Claude subscription you are not billed per token: the cost shown is what the same usage would cost through the API. [More about token counts](docs/configuration.md#token-counts)

The settings you are most likely to change in `.env`:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SECRET_FIREWALL_MODE` | `redact` | `redact`, `block` or `off` |
| `FIREWALL_PII` | `true` | Also match emails, SSNs and card numbers |
| `DAILY_BUDGET_USD` | *(unset)* | Daily spending cap, reset at midnight UTC |
| `RATE_LIMIT_RPM` | *(unset)* | Requests per minute |
| `CACHE_ENABLED` | `false` | Reuse answers to identical non-streaming requests |
| `LOG_BODIES` | `false` | Store redacted request and response snippets |

See [all settings, model prices and running as a service](docs/configuration.md).

## Know the Limits

- **Keep a hard spending limit with your provider too.** Costs here are estimates, and the cap can be exceeded.
- **Limit the answer length in your own OpenAI-format requests** with `max_completion_tokens`. Without it, parallel requests with very long answers can go well over the budget.
- **The firewall catches accidents, not every secret.** Encoded or unusually written ones get through, and answers from the model are not scanned.
- **Not every provider has been tried for real.** Claude Code has been used with Anthropic's API. Other providers are only tested against simulated servers, so please [report problems](https://github.com/VallabhPatil3078/rusty-llmproxy/issues).
- **There is no login.** Keep the default address `127.0.0.1`, because anyone who can reach the proxy can use it.

The [full list of limits](docs/limits.md) has the details.

## How It Works

![A request passes the host check, rate limit, secret firewall, cache and daily budget before it reaches the provider. The answer is streamed back while tokens and cost are recorded.](docs/flow.svg)

A request that fails a check is refused before it reaches the provider.

## To Do

- [ ] Try a second provider for real, such as Ollama or OpenAI. So far only Claude Code has been used with a real provider.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run and the project layout.

## License

[MIT](LICENSE)
