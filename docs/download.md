# Running the downloaded version

You do not need Rust or the source code. Open a terminal in the unpacked folder.

**1. Create your settings file**, then set your budget and provider in `.env`.

Linux:
```sh
cp .env.example .env
```
Windows (PowerShell):
```powershell
copy .env.example .env
```

**2. Start the proxy**

Linux:
```sh
./rusty-llmproxy
```
Windows (PowerShell):
```powershell
.\rusty-llmproxy.exe
```

The dashboard is at <http://127.0.0.1:8080/dashboard>. For a summary in the terminal, add `stats` to the command.

Always start it from this folder, because it looks for `.env` and `pricing.toml` in the folder you start it in. Where `README.md` says `cargo run --release --`, use the command above instead. `README.md` also shows how to connect your tools, and `docs/configuration.md` lists all settings.

## Requirements

- **Linux:** x86_64 with glibc 2.35 and OpenSSL 3 or newer, such as Ubuntu 22.04 or Debian 12. On other systems, build from source.
- **Windows:** 64-bit Windows 10 or 11. The program is not signed, so Windows may warn you the first time. `SHA256SUMS` on the release page lets you check the file you downloaded.
