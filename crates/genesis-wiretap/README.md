<div align="center">

# Genesis Wiretap

**Single-binary protocol analyzer, MITM proxy, traffic rewriter, and active MCP 2026 workbench in Rust.**

HTTP/1.1 · HTTP/2 · WebSocket · SSE · GraphQL · gRPC / Protobuf · MCP 2026 · JSON-RPC Stdio

<!-- wiretap-readme:meta:begin -->
`v1.1.0` · `Rust 1.100.1 (Edition 2024)` · `15 LLM Provider Adapters` · `Zero unwrap / expect / panic! / unsafe` · `Offline-First` · `Bounded Memory & I/O`
<!-- wiretap-readme:meta:end -->

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/web-traffic-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshots/web-traffic-light.png">
  <img alt="Genesis Wiretap Web Workbench showing HTTP/2, GraphQL, gRPC/Protobuf, WebSocket, and MCP capture" src="assets/screenshots/web-traffic-dark.png" width="100%">
</picture>

</div>

---

Genesis Wiretap records, inspects, filters, rewrites, mocks, compares, replays, and sanitizes network and stdio protocol conversations from one fast binary. Every mode shares one additive JSONL evidence schema (`WireEvent`), bounded memory budgets, owner-only `0600` capture files on Unix, and zero-network-CDN local interfaces.

## Install

```sh
# macOS / Linux (Homebrew)
brew install tempextAI/tap/genesis-wiretap

# Rust prebuilt binary (cargo-binstall)
cargo binstall genesis-wiretap

# macOS / Linux (SHA-256 verified release installer)
curl -fsSL https://raw.githubusercontent.com/tempextAI/genesis-wiretap/main/install.sh | sh
```

```powershell
# Windows (Scoop or PowerShell installer)
scoop install genesis-wiretap
irm https://raw.githubusercontent.com/tempextAI/genesis-wiretap/main/install.ps1 | iex
```

Verify installation and check for stale `PATH` binaries or broken proxy/CA variables:

```sh
genesis-wiretap doctor --env
```

For step-by-step plain-language recipes covering **Web UI -> Axum/Tower**, **Apache**, **Nginx**, **local APIs**, **LLM routers**, and **MCP**, see [guides/quickstart-recipes.md](guides/quickstart-recipes.md).

## Key Capabilities

| Area | What Ships Out of the Box |
| --- | --- |
| **Zero-Friction Capture** | Interactive `shell` (fresh terminal with active proxy/CA), one-shot `exec -- <cmd>` (ephemeral `0700` CA + 9-var CA/proxy injection), reverse `proxy`, TLS/plain-HTTP MITM `intercept` (HTTP/1.1 + HTTP/2 + WebSocket), and newline `stdio` tap |
| **Passive LLM Provider Streams** | Non-mutating stream adapters for 15 providers (`Anthropic`, `OpenAI Responses/Chat`, `Google Gemini/Vertex`, `xAI`, `OpenRouter`, `Mistral`, `Amazon Bedrock EventStream`, `DeepSeek`, `Groq`, `Kimi`, `MiniMax`, `Z.AI`, `Qwen`, local routers/Ollama) with pre-router `--harness opencode\|genesis-agent\|claude --router-url URL --stream-log FILE`, `providers list\|check`, `streams inspect`, and transport QoS & env diagnostics |
| **Multi-Protocol Decoders** | Native HTTP/2 with gRPC trailers, bidirectional WebSocket frames (`text`, `binary`, `ping`, `pong`, `close`), zero-dependency GraphQL (operation, APQ, batch, GET, variable types without secret values, HTTP 200 errors), and zero-dependency gRPC / `grpc-web-text` / Protobuf wire decoder |
| **Active MCP 2026 Workbench** | `mcp-setup` client config generator (`claude`, `codex`, `cursor`, `vscode`), `mcp-call` CLI (Streamable HTTP JSON/SSE + CLI-only stdio), and 7th Web Workbench `MCP` screen with live `tools/list`, `tools/call`, `resources/read`, `prompts/get`, and RFC 9728 / RFC 8414 OAuth + session diagnostics |
| **Declarative Rules Engine** | `--rules rules.toml` across `proxy`, `up`, `intercept`, `exec`, `shell`, and `stdio`: inline mocks, `O_NOFOLLOW`-contained Map Local replies, header/body rewrites, MCP tool argument/result patches, delays, rate limits, and fault injection |
| **Structured Filtering & Transfer** | Shared `FilterExpr` (`method`, `path`, `status>=400`, `ms>100`, `proto:h2\|ws\|graphql\|grpc\|mcp`, `has:error`, `side`, `id`, `kind`, globbing, negation) across `tail`, `export`, TUI, and Web Workbench; `export` (`har`, `curl`, `openapi`, `jsonl`, `otlp`, `mermaid-svg`, `pdf`), `import --format har`, 1-click Copy as cURL/fetch/Python, and browser **Export Sanitized** |
| **Diffing, Scoring & Replay** | Dual-server `compare` with red-control divergence detection, stateful scored `run` scripts, single-exchange HTTP and WebSocket frame replay (`/__wiretap/replay`, `/__wiretap/ws-replay`), and deterministic post-capture `sanitize` with SHA-256 integrity receipts |

---

## 60-Second Quickstart

### Interactive Capture Shell (`shell`) or One-Shot Auto-Intercept (`exec`)

Open a terminal with an ephemeral proxy and session CA already wired in, or wrap a single command without touching system trust stores:

```sh
# Open a fresh capture shell ($SHELL with proxy + CA env vars active)
genesis-wiretap shell --log session.jsonl

# Or wrap a single command
genesis-wiretap exec --log session.jsonl -- curl -s https://api.example.com/v1/models
```

`shell` and `exec` start an ephemeral loopback proxy, create a `0700` CA directory, inject uppercase and lowercase proxy plus 9 standard CA trust variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `PIP_CERT`), flush every event on exit, and remove temporary CA material. For shell export snippets with a running `intercept` proxy, run `eval "$(genesis-wiretap trust-env --format shell --ca-dir <dir> --proxy-port <port>)"`.

### Passive LLM Provider Streams (Pre-Model-Router)

Tap streaming LLM responses passively before requests enter a local model router or direct upstream API without editing host harness configs:

```sh
# Capture streams before a local model router (injects proxy, CA trust, and router env vars)
genesis-wiretap exec --harness claude --router-url http://127.0.0.1:4096 \
  --log wire.jsonl --stream-log streams.jsonl -- claude

genesis-wiretap exec --harness opencode --router-url http://127.0.0.1:4096 \
  --log wire.jsonl --stream-log streams.jsonl -- opencode

genesis-wiretap exec --harness genesis-agent --router-url http://127.0.0.1:4096 \
  --log wire.jsonl --stream-log streams.jsonl -- genesis-agent

# List built-in provider adapters, check proxy/CA env diagnostics, or inspect saved captures offline
genesis-wiretap providers list --json
genesis-wiretap providers check --json
genesis-wiretap streams inspect --log wire.jsonl --json
```

### Reverse Proxy, 18 Built-In Connectors, and Live 7-Screen Web Workbench

```sh
# Built-in presets work from any directory (Axum/Tower, Apache, Nginx, GraphQL, gRPC, LLMs, MCP)
genesis-wiretap connectors list
genesis-wiretap connectors show webui-axum-tower
genesis-wiretap connectors init my-axum --from webui-axum-tower

genesis-wiretap proxy \
  --upstream http://127.0.0.1:3000 \
  --listen 4097 \
  --connector webui-axum-tower \
  --log capture.jsonl \
  --open
# Open http://127.0.0.1:4097/__wiretap/

# Run shared connector lint rules in the terminal (or auto-detect)
genesis-wiretap tail capture.jsonl --connector auto
```

### Active MCP 2026 Inspection & OAuth Diagnostics

```sh
# Inspect Streamable HTTP MCP server capabilities, tools, resources, and prompts
genesis-wiretap mcp-call --url http://127.0.0.1:4096/mcp --action inspect --pretty

# Invoke a tool with structured JSON arguments
genesis-wiretap mcp-call --url http://127.0.0.1:4096/mcp --action call \
  --tool search_docs --args '{"query":"http2 trailers"}'

# Run RFC 9728 / RFC 8414 OAuth and session diagnostics
genesis-wiretap mcp-call --url http://127.0.0.1:4096/mcp --action oauth --pretty

# Tap a stdio MCP server in-line while capturing JSON-RPC frames
genesis-wiretap stdio --profile mcp --log mcp.jsonl -- my-mcp-server
```

### Filter, Export, Import, Compare, and Sanitize

```sh
# Structured live or offline filtering
genesis-wiretap tail --log capture.jsonl --filter "proto:grpc status>=200"

# Export filtered traffic to HAR 1.2, POSIX cURL (--http2), or OpenAPI 3.1
genesis-wiretap export --log capture.jsonl --format har --out trace.har
genesis-wiretap export --log capture.jsonl --format curl --filter "proto:graphql"
genesis-wiretap export --log capture.jsonl --format openapi --out api.json

# Import an external HAR file into WireEvent JSONL
genesis-wiretap import --format har --in browser.har --out imported.jsonl

# Compare two server builds against the same request corpus
genesis-wiretap compare --a http://127.0.0.1:8081 --b http://127.0.0.1:8082 --requests corpus.jsonl

# Derive a deterministic sanitized capture and SHA-256 integrity receipt
genesis-wiretap sanitize --capture capture.jsonl --output safe.jsonl --receipt safe.receipt.json
```

---

## Animated Demo & Interactive Slideshow

![Genesis Wiretap animated multi-mode walkthrough covering Web Workbench dark and light themes, WebSocket frames, active MCP workbench, Terminal UI, and CLI pipeline](assets/screenshots/wiretap-demo.gif)

Open [guides/demo.html](guides/demo.html) locally in any browser for the full zero-CDN interactive slideshow (all 14 HiDPI screenshots and all 3 architecture diagrams, keyboard `←`/`→`/`Space` autoplay, dark/light Flexoki toggle, and copyable CLI commands).

---

## Graphical Architecture & Security Flow

### Four-Layer Architecture (Strict Downward Imports)

![Genesis Wiretap four-layer architecture from Layer D interfaces through Layer C analysis and Layer B capture down to Layer A record primitives](assets/diagrams/architecture-layers.svg)

### Zero-Friction Capture, Rules & Non-Blocking Log Pipeline

![End-to-end exec, intercept, and proxy capture pipeline with declarative rules and async non-blocking JSONL logging](assets/diagrams/capture-pipeline.svg)

### Active MCP & Security Boundary

![Active MCP 2025-11-25 and 2026-07-28 client, pre-body origin and lease checks, pinned-SocketAddr SSRF guard, and OAuth diagnostics](assets/diagrams/mcp-security-boundary.svg)

---

## Mode Gallery (All Modes — Dark & Light)

### 1. Web Workbench — Traffic, GraphQL & gRPC / Protobuf

Adaptive Flexoki dark and light palettes meeting WCAG 2.1 AA contrast (`>= 4.5:1`), structured query filtering (`/`), decoded GraphQL operations and variable types, gRPC / Protobuf wire fields, HTTP 200 protocol error banners, and one-click HAR / cURL / JSON export.

| Dark Mode (HTTP/2 & GraphQL Inspector) | Light Mode (Adaptive Flexoki Paper) |
| :---: | :---: |
| ![Web Workbench Traffic dark mode showing HTTP/2 and GraphQL decoding](assets/screenshots/web-traffic-dark.png) | ![Web Workbench Traffic light mode showing HTTP/2 and GraphQL decoding](assets/screenshots/web-traffic-light.png) |

### 2. Web Workbench — WebSocket Frames & Live Replay

Bidirectional WebSocket capture across both `intercept` and `proxy` records 101 upgrades and every `text`, `binary`, `ping`, `pong`, and `close` frame with opcode, masking, byte length, and client-frame replay (`POST /__wiretap/ws-replay`).

![Web Workbench WebSocket frame timeline and replay controls](assets/screenshots/web-websocket-dark.png)

### 3. Web Workbench — Active MCP 2026 & OAuth Diagnostics (`Screen 7`)

Probe live Streamable HTTP MCP servers directly from the browser (`7` shortcut): inspect server metadata, session state, `tools`, `resources`, and `prompts`, execute tools with schema previews, and verify RFC 9728 / RFC 8414 OAuth discovery checks. Bearer tokens stay strictly in memory and are never persisted to storage or URL state.

| Dark Mode (`MCP` Workbench) | Light Mode (`MCP` Workbench) |
| :---: | :---: |
| ![MCP 2026 Web Workbench dark mode with tools and OAuth diagnostics](assets/screenshots/web-mcp-dark.png) | ![MCP 2026 Web Workbench light mode with tools and OAuth diagnostics](assets/screenshots/web-mcp-light.png) |

### 4. Web Workbench — Overview, Conversations, Failures & Mobile

| Overview (`Screen 1`) | Conversations (`Screen 3`) |
| :---: | :---: |
| ![Web Workbench Overview screen with latency and source tables](assets/screenshots/web-overview-dark.png) | ![Web Workbench Conversations screen showing paired spans](assets/screenshots/web-conversations-dark.png) |

| Failures (`Screen 5`) | Responsive Mobile (`390×844`) |
| :---: | :---: |
| ![Web Workbench Failures triage view](assets/screenshots/web-failures-dark.png) | <img alt="Web Workbench mobile responsive viewport" src="assets/screenshots/web-mobile-dark.png" width="320"> |

### 5. Terminal UI (`tui` — Dark, Light, Routes & Conversation)

Keyboard-first terminal inspector (`1` Events, `2` Routes, `3` Conversation, `/` structured filter, `!` errors, `:` command search, `Ctrl+T` theme toggle, `?` help). Automatically matches terminal light or dark polarity or follows `GENESIS_THEME=genesis-dark|genesis-light`.

| Events — Dark Theme | Events — Light Theme |
| :---: | :---: |
| ![Terminal UI Events view dark theme with H2, GraphQL, gRPC, and WS badges](assets/screenshots/tui-events-dark.png) | ![Terminal UI Events view light theme with H2, GraphQL, gRPC, and WS badges](assets/screenshots/tui-events-light.png) |

| Routes & Schema Summary (`2`) | MCP Conversation Drilldown (`3`) |
| :---: | :---: |
| ![Terminal UI Routes view dark theme](assets/screenshots/tui-routes-dark.png) | ![Terminal UI MCP Conversation view dark theme](assets/screenshots/tui-conversation-dark.png) |

### 6. CLI Pipeline (`tail`, `export`, `openapi`)

Structured filtering, single-line POSIX-safe `--http2` cURL generation, and OpenAPI 3.1 schema inference directly in shell scripts and CI pipelines.

![CLI pipeline showing filtered tail, cURL export, and OpenAPI inference](assets/screenshots/cli-showcase-dark.png)

---

## Declarative Rules (`--rules rules.toml`)

Apply deterministic mocks, Map Local files, header or body rewrites, MCP tool argument/result patches, latency injection, rate limits, and aborts across `proxy`, `up`, `intercept`, `exec`, and `stdio`:

```toml
[[rules]]
id = "mock-health"
[rules.match]
method = "GET"
path = "/v1/health"
[rules.action.mock]
status = 200
headers = { "content-type" = "application/json" }
body = '{"status":"ok","source":"rule"}'

[[rules]]
id = "inject-latency"
[rules.match]
host = "*.api.example.com"
path = "/v1/orders/*"
[rules.action.fault]
delay_ms = 250
rate_limit_rps = 10
```

Rules parse strictly (`deny_unknown_fields`), reject invalid RFC 9110 header names or newline-splitting replacements, bound per-rule rate buckets in fixed memory, and confine `map_local` file reads under the rules directory using `O_NOFOLLOW` symlink checks.

---

## Comparison Matrix

| Capability | Genesis Wiretap | mitmproxy | Proxyman / Charles | Whistle | MCP Inspector |
| --- | :---: | :---: | :---: | :---: | :---: |
| Single static native binary (Rust, no JVM / Python / Node runtime) | **Yes** | No (Python) | GUI app | No (Node) | No (Node) |
| One-shot `exec -- <cmd>` ephemeral CA + proxy env injection | **Yes** | Manual | Partial | Manual | No |
| HTTP/1.1 + HTTP/2 MITM + Bidirectional WebSocket + SSE | **Yes** | Yes | Yes | Yes | No |
| Native zero-dep GraphQL + gRPC / Protobuf wire decoder | **Yes** | Addon | Partial | Plugin | No |
| Native MCP 2026 Streamable HTTP + Stdio tap + OAuth diagnostics | **Yes** | No | No | No | Partial (no MITM/proxy) |
| Declarative HTTP + MCP rewrite / mock / Map Local / fault rules | **Yes** | Python script | GUI rules | Rules | No |
| Dual-server `compare` + scored test `run` + deterministic `sanitize` receipt | **Yes** | No | No | No | No |
| Local 7-screen Web Workbench + Terminal UI + CLI | **Yes** | Web + TUI | GUI only | Web only | Web only |

---

## Measured Footprint & Performance

All numbers below come from reproducible `INTERNAL-SYNTHETIC` local loopback runs on Apple Silicon (macOS arm64, Rust 1.100.1, stripped fat-LTO release binary):

- **Capture proxy `--log` latency (12 rounds × 600 HTTP/1.1 requests):** `198.38 µs` median p99 latency at `7,806.9 rps` (direct baseline `99.33 µs`), with `7,344 / 7,344` requests and `7,344 / 7,344` responses persisted across 12 `SIGTERM` stops via dedicated non-blocking async log writers (`sync_channel(1024)` + 64 KiB `BufWriter` + `flush_barrier()`).
- **Memory & dependency footprint:** Global `mimalloc` allocator, 128 MiB global `CaptureByteBudget` semaphore with latched prefix truncation, byte-capped live feed (`0 B` retained with zero subscribers; 16 MiB cap), `trim_idle()` idle reclamation, and `201` locked packages (`reqwest` removed in favor of a direct Layer-A `hyper` / `tokio-rustls` client).
- **Binary size:** `10.24 MiB` stripped fat-LTO release binary (`v1.0.0`, down from `16.30 MiB` pre-optimization despite adding HTTP/2, WebSocket, GraphQL, gRPC/Protobuf, rules, and active MCP 2026 support).

---

## Security Model

- **Loopback by default:** All local consoles, proxies, and sidecars bind `127.0.0.1` by default and enforce exact host+port `not_same_origin` checks on mutating endpoints (`POST /__wiretap/replay`, `POST /__wiretap/ws-replay`, `POST /__wiretap/mcp-invoke`, `GET /__wiretap/ws`, `/mcp`) before reading request bodies.
- **Off-loopback hardening:** Listening off loopback requires TLS (`GENESIS_WIRETAP_TLS_CERT` and `GENESIS_WIRETAP_TLS_KEY`) and single-use HMAC capability leases (`X-Genesis-Lease`) verified before body buffering.
- **SSRF & DNS-rebinding defense:** Active MCP and OAuth discovery fetches resolve DNS once, block loopback/link-local/metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `0.0.0.0/8`, `fe80::/10`), private/CGNAT ranges, and redirects, and dial the validated `SocketAddr` directly. Web `/__wiretap/mcp-invoke` strictly rejects stdio/process execution.
- **Confidentiality & sanitization:** Capture logs and private exports write atomically at `0600` (`atomic_io::replace_private`, refusing symlinks), strip `GENESIS_WIRETAP_*` environment variables from spawned children, scrub sensitive headers across HTTP/H2/WS/trailers, and redact text, JSON, `body_base64`, and base64-encoded binary/ping/pong WebSocket frames in `sanitize`.

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions and supported versions.

---

## Build & Verification

Requires Rust `1.100.1` or newer (Edition 2024).

```sh
# Minimal pure-crates.io build (CLI, proxy, intercept, exec, stdio, rules, mcp-call, export/import, sanitize, 7-screen Web Workbench)
cargo build --release --no-default-features -p genesis-wiretap

# Full workspace verification
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
```

## SDK & Developer Documentation

| Guide | Audience & Contents |
| --- | --- |
| [guides/README.md](guides/README.md) | Documentation index and reading paths |
| [guides/rust-sdk.md](guides/rust-sdk.md) | Embedding `genesis-wiretap` in Rust (`WireLog`, `SessionCa`, `http_client`, `proxy`, `intercept`, `rules`, `mcp_client`, `inspect`, `export`, `sanitize`, `--no-default-features`) |
| [guides/plugin-sdk.md](guides/plugin-sdk.md) | Building external NDJSON v1 analyzer plugins (`plugin inspect`, `plugin run`, `plugin fixture`, data-only observation facets) |
| [guides/connectors-and-rules.md](guides/connectors-and-rules.md) | Authoring `connectors/<id>` libraries with red controls and `--rules rules.toml` rewrite, mock, Map Local, and fault specs |
| [guides/developer-architecture.md](guides/developer-architecture.md) | Four-layer architecture rules, `WireEvent` JSONL schema, memory and security invariants, and recipes for new decoders or exporters |
| [guides/demo.html](guides/demo.html) | Offline interactive slideshow covering all 14 screenshots and 3 architecture diagrams |

## Contributing & License

- Contribution guidelines and anti-slop PR policy: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Release changelog: [CHANGELOG.md](CHANGELOG.md)
- License and third-party notices: [LICENSE](LICENSE), [NOTICE](NOTICE), and [third-party-notices/](third-party-notices/README.md)
