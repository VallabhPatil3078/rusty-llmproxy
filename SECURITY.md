# Security Policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue: open the repository's **Security** tab and choose **Report a vulnerability**.

Include the steps to reproduce the problem and what an attacker could do with it. Use fake keys and passwords in examples, never real ones.

This is a personal project, so replies may take a few days. Fixes go into the latest version on `main`; older versions are not updated.

## What counts

- Reaching the proxy or its stats from a web page while it listens on `127.0.0.1`
- API keys or request contents ending up in logs or the database when they should not
- A way around the daily budget or the secret firewall that is not listed in [the known limits](docs/limits.md)

A secret format that the firewall does not recognize yet can be reported as a normal issue, with a made-up example.
