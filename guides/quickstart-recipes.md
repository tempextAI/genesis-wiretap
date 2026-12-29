# Quickstart Recipes

**Date:** 2026-12-27

Pick the recipe that matches the wire you want to watch. Every command runs offline from the single `genesis-wiretap` binary with zero changes to your system certificate store.

## Which Mode Should I Use?

| Traffic shape | Command | Needs CA cert? |
| --- | --- | --- |
| Browser or Web UI talking to one local server (Axum, Express, Apache, Nginx) | `genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --open` | No |
| One CLI command, script, or AI agent calling external HTTPS APIs | `genesis-wiretap exec --log session.jsonl -- <command>` | Automatic (ephemeral) |
| Interactive terminal session capturing multiple commands | `genesis-wiretap shell --log session.jsonl` | Automatic (ephemeral) |
| AI coding agent talking to a local model router | `genesis-wiretap exec --harness claude --router-url http://127.0.0.1:4096 --stream-log streams.jsonl -- claude` | Automatic (ephemeral) |
| Local MCP or ACP tool talking over stdin and stdout | `genesis-wiretap stdio --profile mcp --log mcp.jsonl -- <server-cmd>` | No |
| Saved `.jsonl` capture file | `genesis-wiretap workbench capture.jsonl` or `genesis-wiretap tail capture.jsonl` | No |

---

## 1. Web UI (React / Vite / HTMX) -> Axum / Tower Backend

**Problem:** Requests pass in `curl`, yet the browser fails CORS preflight, rejects uploads over 2 MiB with `413`, buffers Server-Sent Events (SSE), or drops WebSocket `101` upgrades.

**Topology:** `Browser (:5173) -> Wiretap (:4097) -> Axum / Tower (:3000)`

```sh
genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --connector webui-axum-tower --log axum.jsonl --open
```

Point your frontend API base URL (for example Vite's `server.proxy` target) at `http://127.0.0.1:4097`. Open the live Web Workbench at `http://127.0.0.1:4097/__wiretap/` and check:

- Failing `OPTIONS` preflight headers missing from `tower-http`'s `CorsLayer`.
- Axum's default 2 MiB `DefaultBodyLimit` returning `413 Payload Too Large`.
- `CompressionLayer` returning `content-encoding: gzip` on `text/event-stream` responses (which causes SSE buffering).
- WebSocket upgrade `101` frames in the detail drawer.

---

## 2. Browser -> Apache `httpd` Reverse Proxy -> Backend App

**Problem:** Login redirects jump to `http://127.0.0.1:8080/...`, secure cookies drop because the backend sees plain HTTP, SSE freezes, or Apache logs intermittent `502 Bad Gateway` errors on idle keepalive sockets.

**Topology:** `Browser -> Apache (:443) -> ProxyPass http://127.0.0.1:4097/ -> Wiretap (:4097) -> App (:8080)`

```sh
genesis-wiretap proxy --upstream http://127.0.0.1:8080 --listen 4097 --connector webui-apache --log apache.jsonl --open
```

In your Apache `VirtualHost`, point `ProxyPass` at `http://127.0.0.1:4097/` temporarily to inspect the exact headers Apache forwards:

- Verify `X-Forwarded-Proto` and `X-Forwarded-Host` arrive at the backend.
- Catch `3xx Location` headers leaking `127.0.0.1:8080` when `ProxyPassReverse` is missing.
- Spot `mod_deflate` or missing `flushpackets=on` stalling SSE streams.
- Confirm `Upgrade: websocket` reaches the app through `mod_proxy_wstunnel`.

---

## 3. Browser -> Nginx Reverse Proxy -> Backend App

**Problem:** Streaming responses work directly on `localhost:3000`, then hang for 60 seconds behind Nginx before flushing at once; uploads hit `413`; WebSockets return `400`.

**Topology:** `Browser -> Nginx (:443) -> proxy_pass http://127.0.0.1:4097 -> Wiretap (:4097) -> App (:3000)`

```sh
genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --connector webui-nginx --log nginx.jsonl --open
```

---

## 3b. Built-In Connector Library and Customization

Wiretap embeds 18 predefined connectors across AI agents (`opencode`, `genesis`, `claude-code`, `mcp`, `acp`), network probes (`wirepulse`), LLM providers (`llm-providers`, `anthropic`, `openai`, `gemini-vertex`, `bedrock`, `ollama-local`), and web stacks (`webui-axum-tower`, `webui-apache`, `webui-nginx`, `rest-openapi`, `graphql-api`, `grpc-service`). Inspect, check, auto-detect, or fork any preset locally:

```sh
genesis-wiretap connectors list
genesis-wiretap connectors show webui-axum-tower
genesis-wiretap connectors init my-axum --from webui-axum-tower
genesis-wiretap tail capture.jsonl --connector auto
```

Point `proxy_pass` at `http://127.0.0.1:4097` and check:

- `X-Accel-Buffering: no` (or `proxy_buffering off`) on `text/event-stream` replies.
- HTTP/1.1 upgrade headers (`proxy_http_version 1.1`, `Upgrade`, `Connection`) on WebSocket routes.
- Nginx's default 1 MiB `client_max_body_size` triggering `413` before the app ever sees the request.
- Exact latency before `504 Gateway Timeout` matches `proxy_read_timeout`.

---

## 4. Local HTTP APIs and Scripts (Interactive `shell` or One-Shot `exec`)

Start a fresh terminal where every command automatically routes HTTPS through an ephemeral Wiretap proxy and session CA:

```sh
genesis-wiretap shell --log dev.jsonl
```

Or wrap one command:

```sh
genesis-wiretap exec --log api.jsonl -- curl -s https://api.example.com/v1/health
```

**Capturing localhost with `exec` or `shell`:** Default `NO_PROXY` skips `localhost,127.0.0.1,::1` so local tools do not loop. Pass `--no-proxy ""` when you want `exec` or `shell` to capture a local HTTP client, or use `proxy --upstream`.

**On macOS:** Stock `/usr/bin/curl` may ignore `CURL_CA_BUNDLE`. Pass `--cacert "$SSL_CERT_FILE"` or use Homebrew `curl`.

---

## 5. AI Coding Agents -> Local Model Router or Direct LLM Providers

Decode streaming SSE, binary AWS Bedrock EventStream, and Ollama NDJSON passively without modifying host agent config files:

```sh
genesis-wiretap exec --harness claude --router-url http://127.0.0.1:4096 \
  --log wire.jsonl --stream-log streams.jsonl -- claude

genesis-wiretap streams inspect wire.jsonl
```

Check your proxy and CA environment before launching an agent:

```sh
genesis-wiretap doctor --env
genesis-wiretap providers check --harness claude
```

---

## 6. MCP Servers Over Stdio or Streamable HTTP

Generate a ready-to-paste config snippet that wraps any local MCP server through Wiretap's stdio tap:

```sh
genesis-wiretap mcp-setup --client claude --name my-mcp --log mcp.jsonl -- npx -y @modelcontextprotocol/server-everything
```

Or inspect a remote Streamable HTTP MCP server directly (including RFC 9728 / RFC 8414 OAuth checks):

```sh
genesis-wiretap mcp-call --url http://127.0.0.1:7421/mcp --action inspect --pretty
```

---

## 7. Share a Capture Safely

Redact credentials, cookies, and secret query parameters before attaching a capture to a ticket:

```sh
genesis-wiretap sanitize wire.jsonl --output wire.clean.jsonl
```

Or click **export sanitized** in the Web Workbench toolbar to download `wiretap-sanitized.jsonl` directly from your browser.

---

## 8. Live Workbench on `exec` / `intercept`, Browser, Docker, and Completions

Open the live Web Workbench directly while capturing one command, browser, or container:

```sh
# Live Workbench over an ephemeral HTTPS MITM command
genesis-wiretap exec --open --log session.jsonl -- curl https://httpbin.org/get

# Isolated ephemeral Chrome (SPKI-pinned) or Firefox (NSS certutil) profile
genesis-wiretap exec --browser chrome --open --log browser.jsonl -- https://example.com

# Docker container capture with read-only CA mount and proxy env vars
genesis-wiretap exec --docker --open --log container.jsonl -- --rm alpine wget -qO- https://example.com

# Follow a growing capture file and enable Edit & Replay against a local target
genesis-wiretap workbench --log session.jsonl --follow --replay-target http://127.0.0.1:3000

# Install shell completions or generate a man(1) page
genesis-wiretap completions zsh --out ~/.zsh/completions/_genesis-wiretap
genesis-wiretap man --out genesis-wiretap.1

# Export captures as OpenTelemetry traces (OTLP/JSON), Mermaid sequence SVG, or PDF incident report
genesis-wiretap export --log session.jsonl --format otlp --out traces.otlp.json
genesis-wiretap export --log session.jsonl --format mermaid-svg --out sequence.svg
genesis-wiretap export --log session.jsonl --format pdf --out incident-report.pdf
```

See [deploy/README.md](../deploy/README.md) for the distroless `Dockerfile`, Docker Compose sidecars (`axum-webui`, `apache-reverse-proxy`, `nginx-reverse-proxy`), Kubernetes pod sidecar, and reusable GitHub Action template.
