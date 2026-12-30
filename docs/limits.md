# Limits

What the budget, the firewall and the access checks do, and where they stop.

## Budget

Costs are the token usage your provider reports, multiplied by the prices in `pricing.toml`.

Each running request also reserves its largest possible cost, so parallel requests cannot all slip in under the cap. The reservation uses `max_completion_tokens`, `max_output_tokens` or `max_tokens`, or 16,384 output tokens if none is set. A request that does not fit right now gets a `429` of type `budget_reserved` and can be retried.

**The cap can be exceeded:**
- The last request admitted can overshoot by its own cost.
- Parallel requests without an output limit can overshoot by more if their answers exceed 16,384 tokens. In a test with a $5 cap, 40 parallel requests with 100,000-token answers reached $33.
- OpenAI's long-context, priority-tier, hosted-tool and audio surcharges are not counted, nor is the hidden context behind `previous_response_id`.
- For Claude, web searches and cache writes are counted afterwards but not reserved. Code execution time is not counted.

**With a Claude subscription** you pay a fixed price, not per token. The costs shown are what the same usage would cost through the API, and the budget stops requests on that basis.

**Some costs are guesses, shown with `~`:**
- If a request is abandoned, times out or loses its connection, nobody knows what the provider will bill. The proxy records the reserved maximum, which can be more than you really pay.
- If a stream had already produced text, it records what could have been generated in the elapsed time instead.

## Firewall

It scans request bodies, including JSON stored inside strings such as tool-call arguments.

| Kind | What it finds |
| :--- | :--- |
| Keys by format | OpenAI-style `sk-`, Anthropic, AWS, GitHub, GitLab, Google, Slack, Stripe, Hugging Face, npm, SendGrid, Groq, private keys (PEM, PuTTY), JWTs, bearer and basic auth |
| Secrets by name | `password=...`, `"api_key": "..."`, `--token ...`, `<password>...` if the value has at least 8 characters including a letter and a digit. Any password in a URL or after `curl -u` |
| Personal data | Emails, SSNs with dashes, card numbers of 14 to 16 digits (JSON numbers only if the field name says so). Turn off with `FIREWALL_PII=false` |

**What gets through:**
- Encoded or split-up secrets, passwords mentioned in prose, and text inside images or files
- A YAML value on the line after its name
- Names ending in words like `_ENV` or `_FILE`
- Web URLs whose password contains a `/`
- SSNs without dashes and 19-digit card numbers

**Left alone on purpose:**
- Request headers and the model's answers
- `headers`, `authorization` and `server_url` of `mcp` tools in `/v1/responses`, because the tool cannot work without them. They are hidden in `LOG_BODIES`.
- `authorization_token` and `url` of `mcp_servers` in `/v1/messages`, for the same reason
- Claude's own earlier answers in a conversation, starting with the first one that contains signed thinking. Claude rejects the conversation if they change. Your messages, tool results and the system prompt are still scanned.
- `noreply@` addresses
- Long base64 in `encrypted_content`, `file_data`, `data` and `b64_json`, because changing a byte would break it
- File paths, placeholders such as `your_key_1`, and unquoted values that read like code (`token = auth2_token`)

**Redacted although harmless:** some text only looks sensitive. `ssh deploy@server1.internal` counts as an email, for example.

## Access

There is no login. On a loopback address (the default) the proxy refuses unknown `Host` names and requests from web pages, so a site you visit cannot use it or read your stats. On any other address, everyone who can connect can use it.

## Stored data

The SQLite database holds metadata only: time, model, status, tokens, cost and latency. `LOG_BODIES=true` adds redacted snippets of up to 16 KiB per body, with streams stored as their joined text. API keys are passed to the provider and never stored.
