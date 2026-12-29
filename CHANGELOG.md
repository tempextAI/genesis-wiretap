# Changelog

## 1.1.0

Clean-room public source release of Genesis Wiretap.

- **Post-quantum TLS (`rustls-graviola`):** Upgraded `rustls` to `0.23.49` and adopted pure-Rust `rustls-graviola 0.4.6` (`X25519MLKEM768` post-quantum hybrid key exchange preferred first, zero C compiler requirements).
- **Zero-friction onboarding and capture:** Added interactive `shell`, `mcp-setup` (`claude`, `codex`, `cursor`, `vscode`), `doctor --env`, `trust-env --format shell`, positional capture file arguments, ephemeral `0700` CA creation for `intercept`, `exec --browser chrome|firefox`, `exec --docker`, shell `completions`, `man`, and SHA-256-verifying `install.sh` / `install.ps1` scripts.
- **Passive LLM provider streams:** Added non-mutating stream adapters for 15 LLM providers and 9 wire protocols across 3 bounded O(N) framers (SSE, pure-Rust binary AWS EventStream with IEEE CRC32, NDJSON), plus `providers list|check`, `streams inspect`, and pre-router `--harness` capture.
- **Predefined connectors catalog:** Added the 4-tier layered catalog shipping 18 built-in clean-room presets (`acp`, `anthropic`, `bedrock`, `claude-code`, `gemini-vertex`, `genesis`, `graphql-api`, `grpc-service`, `llm-providers`, `mcp`, `ollama-local`, `openai`, `opencode`, `rest-openapi`, `webui-apache`, `webui-axum-tower`, `webui-nginx`, `wirepulse`), 19 shared lint tokens, passive auto-detection, and `connectors init`.
- **Live Web Workbench and Edit & Replay:** Added `--open` and `--console-port` live Workbench on `exec` and `intercept`, `workbench --follow` and `--replay-target`, inline Edit & Replay (`POST /__wiretap/replay`), `POST /__wiretap/export-sanitized`, 1-click Copy as cURL/fetch/Python, and zero-`innerHTML` DOM rendering.
- **Deployment templates and new exports:** Added distroless static musl `deploy/Dockerfile`, hardened Compose and Kubernetes sidecar templates, reusable `deploy/github-action/action.yml`, and zero-dependency `export --format otlp`, `mermaid-svg`, and multi-page `pdf` reports.

## 1.0.0

Initial clean-room public source release of Genesis Wiretap.

- **Capture and interception:** Bounded HTTP/1.1, HTTP/2 (ALPN `h2` and `http/1.1` with H2-to-H1 fallback), WebSocket, TLS MITM (`intercept`), one-shot `exec`, reverse `proxy`/`up`, and stdio protocol tap.
- **Protocol decoders and query filters:** Pure-Rust GraphQL and gRPC/Protobuf wire inspection (`proto:h2`, `proto:ws`, `proto:graphql`, `proto:grpc`), structured query filtering, and deterministic `sanitize` export with unsigned integrity receipts.
- **Declarative rules and active MCP client:** TOML rewrite, mock, Map Local (`O_NOFOLLOW`), and fault-injection rules; active MCP 2026 Streamable HTTP and stdio client with RFC 9728/8414 OAuth diagnostics and pinned-`SocketAddr` SSRF guards.
- **Transfer and web workbench:** Atomic `0600` HAR, cURL, OpenAPI, and JSONL export/import plus an embedded 7-screen web workbench using WCAG 2.1 AA Flexoki tokens.
- **Security defaults:** Loopback-by-default binding, exact same-origin checks (`not_same_origin`), TLS required off loopback, single-use capability leases, and `GENESIS_WIRETAP_*` child environment stripping.
