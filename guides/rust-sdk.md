# Rust Library and Embedding SDK Guide

Genesis Wiretap ships as both a standalone binary and a Rust library (`genesis-wiretap = "1.1.0"`).
Embed its capture log, HTTP/2 client, TLS MITM proxy, and reverse proxy inside your Rust services.
You can also call its rule engine, MCP client, protocol decoders, exporters, and sanitizer from test harnesses.

## Requirements and Cargo Configuration

Genesis Wiretap targets Rust Edition 2024 with a minimum supported Rust version of `1.100.1`.

In the public `genesis-wiretap` crate, `default = []` compiles the full core library and CLI with zero private registry dependencies.
Add the crate to `Cargo.toml`:

```toml
[dependencies]
genesis-wiretap = "1.1.0"
tokio = { version = "1", features = ["full"] }
```

If you build from a multi-feature workspace checkout that enables optional integrations by default, disable default features to target the standalone public surface:

```sh
cargo build --no-default-features
cargo test --no-default-features
```

## Public Module Overview

| Layer | Module | Purpose |
| --- | --- | --- |
| A | `log` | `WireEvent` JSONL schema, async `WireLog`, `WireFeed`, header redaction, body bounds. |
| A | `capture` | `LosslessLog` and `LosslessEvent` full-fidelity capture format (`ai.tempext.wiretap.capture.lossless/v1`). |
| A | `http_client` | Bounded HTTP/1.1 + HTTP/2 client over `hyper` and `tokio-rustls` with DNS pinning and zero redirects. |
| A | `atomic_io` | Crash-safe atomic file replacement (`replace`, `replace_private` with `0600` mode). |
| A | `security` | Single-use BLAKE3 capability leases (`LEASE_HEADER`, `LeaseAuthorizer`). |
| A | `contracts` | Shared size, timeout, concurrency, and schema constants. |
| B | `tls_ca` | Ephemeral in-memory `SessionCa` with per-host leaf certificate cache. |
| B | `intercept` | TLS and plain-HTTP MITM forward proxy (`serve_with_config_and_shutdown`, `CaptureByteBudget`). |
| B | `proxy` | Reverse proxy, WebSocket relay, and embedded Web Workbench router (`ProxyState`, `ConsoleRouter`, `router`). |
| B | `rules` | Declarative HTTP and MCP rewrite, mock, Map Local, and fault engine (`RuleEngine`). |
| B | `mcp_client` | Active Streamable HTTP and stdio MCP client, OAuth diagnostics, and SSRF guard. |
| B | `connectors`, `plugin_sdk`, `plugin_host`, `stdio` | Connector loader, v1 plugin codec and host runner, stdio JSON-RPC tap. |
| C | `inspect` | `FilterExpr`, GraphQL and gRPC/Protobuf decoders, route inventory (`write_api`), OpenAPI 3.1 (`write_openapi`). |
| C | `export` | Capture export (`har`, `curl`, `openapi`, `jsonl`, `otlp`, `mermaid-svg`, `pdf`) and HAR 1.2 import (`import_har`). |
| C | `sanitize` | Deterministic capture redaction with BLAKE3 and SHA-256 integrity receipts. |
| C | `compare`, `compare_runner`, `runner`, `replay` | Dual-server diffing, stateful scored scripts, and HTTP capture replay. |

---

## Wire Event Logging and Lossless Capture (`log`, `capture`)

`WireLog` appends one `WireEvent` JSON line per call through a dedicated buffered writer thread.
On Unix, `WireLog::new` creates or tightens the log file to mode `0600` and refuses symlinks and hard links.

Key constants and methods:

- `WireLog::new(path: Option<&str>) -> std::io::Result<WireLog>`
- `WireLog::with_broadcast_byte_cap(path: Option<&str>, max_broadcast_bytes: usize) -> std::io::Result<WireLog>`
- `WireLog::try_emit(&self, event: &WireEvent) -> std::io::Result<()>`
- `WireLog::flush_barrier(&self) -> std::io::Result<()>` — flushes all queued lines to the OS and checks capture health.
- `WireLog::trim_idle(&self)` — reclaims spare broadcast ring capacity when idle or without subscribers.
- `bounded_body(bytes: &[u8], limit: usize) -> Option<String>` and `bounded_body_base64(bytes: &[u8], limit: usize) -> Option<String>`
- `BODY_LOG_LIMIT` (`64 KiB`), `BODY_CAPTURE_LIMIT` (`4 MiB`), `MAX_BROADCAST_EVENTS` (`1024`), `MAX_BROADCAST_BYTES` (`16 MiB`).

```rust
use std::collections::BTreeMap;
use genesis_wiretap::log::{
    BODY_LOG_LIMIT, WireEvent, WireLog, bounded_body, bounded_body_base64,
    is_binary_or_grpc_content_type, redact_header_value,
};

fn record_exchange(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let log = WireLog::new(Some(path))?;
    let id = log.next_id();

    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/grpc".into());
    headers.insert(
        "authorization".into(),
        redact_header_value("authorization", "Bearer secret-token"),
    );

    let raw_payload = b"\x00\x00\x00\x00\x03\x08\x96\x01";
    let body_base64 = is_binary_or_grpc_content_type("application/grpc")
        .then(|| bounded_body_base64(raw_payload, BODY_LOG_LIMIT))
        .flatten();

    log.try_emit(&WireEvent::Request {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        method: "POST".into(),
        path: "/demo.Echo/Ping".into(),
        headers,
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body: bounded_body(raw_payload, BODY_LOG_LIMIT),
        body_base64,
        side: "upstream".into(),
    })?;

    log.flush_barrier()?;
    log.trim_idle();
    Ok(())
}
```

Use `capture::LosslessLog` when you need exact header casing, duplicate header order, and ordered SSE or WebSocket stream frames.
Bodies stay intact up to a configured byte cap (`DEFAULT_MAX_BODY_BYTES = 64 MiB`):

```rust
use genesis_wiretap::capture::{DEFAULT_MAX_BODY_BYTES, LosslessLog, RawHeader};

fn record_lossless(path: &str) -> Result<(), String> {
    let lossless = LosslessLog::create(path, DEFAULT_MAX_BODY_BYTES)?;
    let ex = lossless.next_exchange();
    let headers = vec![RawHeader::new("Content-Type", "application/json")];
    let body = br#"{"ping":true}"#;
    lossless
        .request(ex, "POST", "/ping", "HTTP/1.1", headers, body, body.len())
        .map_err(|e| e.to_string())?;
    lossless.flush_barrier().map_err(|e| e.to_string())?;
    Ok(())
}
```

---

## Bounded HTTP/1.1 and HTTP/2 Client (`http_client`)

`HttpClient` provides pooled HTTP/1.1 and HTTP/2 requests over `hyper` and `tokio-rustls`.
It negotiates `h2` and `http/1.1` via ALPN by default and trusts `webpki-roots` plus extra PEM roots.
Call `.resolve` for DNS pinning.
The client never follows HTTP redirects and never reads ambient proxy environment variables.

```rust
use std::net::SocketAddr;
use std::time::Duration;
use genesis_wiretap::http_client::HttpClient;

async fn fetch_pinned(ca_pem: &[u8], addr: SocketAddr) -> Result<String, Box<dyn std::error::Error>> {
    let client = HttpClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .allow_http2(true)
        .add_root_pem(ca_pem)
        .resolve("api.internal.example", addr)
        .no_proxy()
        .build()?;

    let resp = client
        .get("https://api.internal.example/v1/health")
        .header("accept", "application/json")
        .send()
        .await?
        .error_for_status()?;

    let body = resp.text_bounded(1024 * 1024).await?;
    Ok(body)
}
```

---

## Ephemeral TLS CA and MITM Forward Proxy (`tls_ca`, `intercept`)

`SessionCa::generate()` mints an in-memory root certificate authority using `rcgen`.
Its private key stays inside `Zeroizing<KeyPair>` with no public accessor outside crate tests.
Only `ca_cert_pem()` exposes the public PEM certificate for child-process trust injection.
Per-host leaf `ServerConfig` values are cached up to `1024` distinct hosts and cleared by `trim_idle()`.

`intercept::serve_with_config_and_shutdown` runs a loopback forward proxy that handles:

- HTTPS `CONNECT` tunnels with TLS termination, ALPN `h2` and `http/1.1` negotiation (disable HTTP/2 by setting `allow_http2: false`, matching CLI `--no-http2`), gRPC trailers, and WebSocket upgrades.
- Plain-HTTP absolute-URI proxy requests when `allow_plain_http: true` (default).
- Optional declarative rules (`InterceptConfig.rules`) and optional `LosslessLog`.

```rust
use std::sync::Arc;
use tokio::net::TcpListener;
use genesis_wiretap::intercept::{InterceptConfig, serve_with_config_and_shutdown};
use genesis_wiretap::log::WireLog;
use genesis_wiretap::tls_ca::SessionCa;

async fn run_mitm(
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca = Arc::new(SessionCa::generate()?);
    let log = Arc::new(WireLog::new(Some("intercept.jsonl"))?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;

    let config = InterceptConfig {
        allow_plain_http: true,
        allow_http2: true,
        rules: None,
    };

    serve_with_config_and_shutdown(listener, log, ca, None, config, shutdown).await?;
    Ok(())
}
```

For simpler setups with defaults (`allow_plain_http: true`, `allow_http2: true`, no rules), call `intercept::serve_with_shutdown(listener, log, ca, lossless, shutdown)`.

---

## Reverse Proxy and Embedded Web Workbench (`proxy`)

`ProxyState::new` initializes the reverse proxy with `MAX_CONCURRENCY = 32` and `MAX_RESPONSE_BYTES = 4 MiB`.
Larger response bodies stream through without unbounded buffering.
The replay cache holds at most `1024` recent requests within a `4 MiB` byte budget.

`proxy::router(state)` mounts the embedded Web Workbench routes and reverse-proxy fallback (including WebSocket relay):

- `/__wiretap/` (workbench UI) and `/__wiretap/log` (bounded log download)
- `/__wiretap/ws` (live event feed) and `/__wiretap/mcp-invoke` (active MCP invoker)
- `/__wiretap/replay` and `/__wiretap/ws-replay` (HTTP and WebSocket frame replay)

```rust
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use genesis_wiretap::log::WireLog;
use genesis_wiretap::proxy::{
    ProxyState, apply_bind_policy, load_tls_config, require_off_loopback_tls, router,
    serve_listener_with_shutdown,
};
use genesis_wiretap::rules::RuleEngine;

async fn run_reverse_proxy(
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error>> {
    let log = Arc::new(WireLog::new(Some("proxy.jsonl"))?);
    let rules = Arc::new(RuleEngine::from_file(Path::new("rules.toml"))?);

    let listener = TcpListener::bind("127.0.0.1:4097").await?;
    let bound = listener.local_addr()?;

    let state = ProxyState::new(
        "http://127.0.0.1:8080".into(),
        Arc::clone(&log),
        Some("proxy.jsonl".into()),
    )?
    .with_rules(rules);
    let state = apply_bind_policy(state, bound)?;
    let tls = load_tls_config(require_off_loopback_tls(bound.ip())?).await?;

    let app = router(state);
    serve_listener_with_shutdown(listener, app, tls, shutdown).await?;
    log.flush_barrier()?;
    Ok(())
}
```

To replay WebSocket frames programmatically against a WebSocket target, use `proxy::ws::{WsReplayFrame, replay_ws_frames}`:

```rust
use std::time::Duration;
use genesis_wiretap::proxy::ws::{WsReplayFrame, replay_ws_frames};

async fn replay_ws() -> Result<(), String> {
    let frames = vec![WsReplayFrame {
        opcode: "text".into(),
        body: r#"{"op":"ping"}"#.into(),
    }];
    let report = replay_ws_frames("ws://127.0.0.1:8080/ws", &frames, Duration::from_secs(5)).await?;
    println!("sent={} received={}", report.sent, report.received.len());
    Ok(())
}
```

---

## Declarative Rules Engine (`rules`)

`RuleEngine` compiles strict TOML rules (`deny_unknown_fields`) for both HTTP and MCP JSON-RPC traffic.
Use `RuleEngine::from_file(path)` or `RuleEngine::from_toml_str(toml_text, base_dir)`.

```rust
use std::path::Path;
use genesis_wiretap::rules::{HttpRequestAction, HttpRequestCtx, McpRuleAction, RuleEngine};

fn evaluate_rules() -> Result<(), String> {
    let toml = r#"
[[rules]]
id = "mock-health"
[rules.match]
method = "GET"
path = "/v1/health"
[rules.action.mock]
status = 200
body = '{"status":"mocked"}'
[rules.action.mock.headers]
content-type = "application/json"

[[rules]]
id = "patch-mcp-tool"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "search_*"
[rules.action.rewrite]
mcp_args_patch = { limit = 5 }
"#;

    let engine = RuleEngine::from_toml_str(toml, Path::new("."))?;

    let http_ctx = HttpRequestCtx {
        host: "api.example.com",
        method: "GET",
        path: "/v1/health",
        headers: &[],
        body: &[],
    };
    if let HttpRequestAction::Mock(reply) = engine.eval_http_request(&http_ctx) {
        assert_eq!(reply.status, 200);
    }

    let mcp_line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"query":"tls"}}}"#;
    if let McpRuleAction::DelayAndRewrite { json_line, .. } = engine.eval_mcp_request(mcp_line) {
        assert!(json_line.contains("\"limit\":5"));
    }
    Ok(())
}
```

See [connectors-and-rules.md](connectors-and-rules.md) for the complete TOML schema and containment rules.

---

## Active MCP 2026 Client and OAuth Diagnostics (`mcp_client`)

The `mcp_client` module speaks Streamable HTTP MCP (JSON and SSE responses) and CLI-only stdio MCP.
`DEFAULT_MCP_PROTOCOL_VERSION` defaults to `"2025-11-25"`.

Key functions and types:

- `call_http(req: McpCallRequest) -> McpCallResult` (CLI policy)
- `call_http_with_policy(req: McpCallRequest, policy: TargetPolicy) -> McpCallResult`
- `call_stdio(program: &str, args: &[String], protocol_version: Option<&str>, action: McpAction) -> McpCallResult`
- `validate_web_target_url(raw_url: &str, allowed_upstream: Option<&str>) -> Result<ValidatedTarget, TargetError>`
- `McpAction`: `Inspect`, `ListTools`, `CallTool { name, arguments }`, `ListResources`, `ReadResource { uri }`, `ListPrompts`, `GetPrompt { name, arguments }`, `DiagnoseOAuth`.
- `OAuthDiagnostics` and `OAuthCheck`: structured RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server discovery checks (PKCE S256, DCR, CIMD, protocol version, `Mcp-Session-Id`).

```rust
use genesis_wiretap::mcp_client::{
    DEFAULT_MCP_PROTOCOL_VERSION, McpAction, McpCallRequest, call_http, call_stdio,
    validate_web_target_url,
};
use serde_json::json;

async fn probe_mcp() -> Result<(), Box<dyn std::error::Error>> {
    // Validate a browser-supplied URL against SSRF and DNS rebinding rules.
    let validated = validate_web_target_url("http://127.0.0.1:4096/mcp", None).await?;
    assert!(!validated.resolved_addrs.is_empty());

    // Run RFC 9728 / RFC 8414 OAuth and session diagnostics over Streamable HTTP.
    let oauth_res = call_http(McpCallRequest {
        target_url: "http://127.0.0.1:4096/mcp".into(),
        protocol_version: Some(DEFAULT_MCP_PROTOCOL_VERSION.into()),
        session_id: None,
        bearer_token: None,
        action: McpAction::DiagnoseOAuth,
    })
    .await;
    if let Some(diag) = oauth_res.diagnostics {
        println!("pkce_s256={:?} checks={}", diag.pkce_s256, diag.checks.len());
    }

    // Call a tool over stdio (CLI callers only; never exposed on HTTP endpoints).
    let stdio_res = call_stdio(
        "/usr/local/bin/my-mcp-server",
        &[],
        Some(DEFAULT_MCP_PROTOCOL_VERSION),
        McpAction::CallTool {
            name: "ping".into(),
            arguments: json!({}),
        },
    )
    .await;
    println!("stdio ok={} elapsed_ms={:.1}", stdio_res.ok, stdio_res.elapsed_ms);
    Ok(())
}
```

---

## Filtering, Protocol Decoders, and OpenAPI Inference (`inspect`)

`inspect` exposes bounded filtering (`FilterExpr`), zero-dependency GraphQL and gRPC/Protobuf decoders, route inventory (`write_api`), and OpenAPI 3.1 inference (`write_openapi`).
The internal exchange index (`Capture`) is crate-private; external callers read files through `Source::Log(path)` or call the decoders directly.

```rust
use std::collections::BTreeMap;
use genesis_wiretap::inspect::{
    FilterExpr, FilterSubject, Source, collect_extra_protos, graphql, grpc, write_openapi,
};

fn inspect_examples() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Strict structured filter parsing (enforces 512 byte and 32 term caps).
    let filter = FilterExpr::parse_strict("proto:graphql status>=200 has:error")?;
    let subject = FilterSubject {
        event_kind: "response",
        id: Some(1),
        method: Some("POST"),
        path: Some("/graphql"),
        status: Some(200),
        ms: Some(18.4),
        proto: "http",
        extra_protos: collect_extra_protos(false, true, false, false),
        side: Some("upstream"),
        has_error: true,
        streamed: false,
        has_body: true,
        text: Some("GetUser"),
    };
    assert!(filter.matches(&subject));

    // 2. Decode a GraphQL request and response errors (never logs variable values).
    let headers = BTreeMap::from([("content-type".into(), "application/json".into())]);
    let req_body = r#"{"operationName":"GetUser","query":"query GetUser($id: ID!) { user(id: $id) { name } }","variables":{"id":"u_1"}}"#;
    if let Some(mut info) = graphql::inspect_request("POST", "/graphql", &headers, Some(req_body)) {
        graphql::apply_response(&mut info, Some(r#"{"errors":[{"message":"not found"}]}"#));
        assert!(info.has_errors());
    }

    // 3. Decode a raw 5-byte length-prefixed gRPC frame and its Protobuf fields.
    let frames = grpc::parse_grpc_frames(&[0, 0, 0, 0, 2, 0x08, 0x2a], "application/grpc");
    assert_eq!(frames.len(), 1);

    // 4. Infer an OpenAPI 3.1 document from a capture file.
    let mut openapi_json = Vec::new();
    write_openapi(Source::Log("capture.jsonl".into()), &mut openapi_json)?;
    Ok(())
}
```

---

## Export, HAR Import, and Deterministic Sanitization (`export`, `sanitize`)

`export::export_capture` and `export::export_capture_bytes` convert a `WireEvent` JSONL log to HAR 1.2, POSIX-safe cURL, OpenAPI 3.1, filtered JSONL, OTLP/JSON traces, Mermaid sequence SVG, or a redacted PDF incident report (`ExportFormat::{Har, Curl, OpenApi, Jsonl, Otlp, MermaidSvg, Pdf}`).
`export::import_har` converts a HAR 1.2 archive into a `0600` `WireEvent` JSONL file while redacting sensitive headers.
`sanitize::run` writes a redacted copy of a `WireEvent` or `LosslessEvent` capture plus a hash-bound JSON receipt.
The receipt records BLAKE3 and SHA-256 digests and verifies the source did not change during the run.

```rust
use genesis_wiretap::export::{ExportFormat, ExportOptions, export_capture, import_har};
use genesis_wiretap::inspect::FilterExpr;
use genesis_wiretap::sanitize;
use serde_json::json;

fn export_and_sanitize() -> Result<(), Box<dyn std::error::Error>> {
    let filter = FilterExpr::parse_strict("proto:http !status:404")?;
    let _har = export_capture(&ExportOptions {
        log_path: "capture.jsonl".into(),
        format: ExportFormat::Har,
        out_path: Some("capture.har".into()),
        filter: Some(filter),
    })?;

    let summary = import_har("capture.har", "imported.jsonl")?;
    println!("imported {} entries ({} events)", summary.entries, summary.events);

    let report = sanitize::run(&json!({
        "capture": "capture.jsonl",
        "output": "safe.jsonl",
        "receipt": "safe.receipt.json"
    }))?;
    println!(
        "redactions={} sha256={}",
        report.receipt.redactions.total, report.receipt.output.sha256
    );
    Ok(())
}
```

---

## Differential Testing, Scripted Scoring, and Replay (`compare`, `compare_runner`, `runner`, `replay`)

- `compare::compare(a: &Captured, b: &Captured) -> CompareResult` compares status codes, `HEADER_ALLOWLIST` (`content-type`, `www-authenticate`), and canonical JSON bodies with base64url cursor fields decoded before comparison.
- `compare_runner::run(a, b, requests_path)` executes a JSONL request corpus against two base URLs and returns `{ matched, diverged, errors, verdicts }`.
- `runner::run(target, script_path)` runs a sequential JSONL script with `expect` (`status`, `contains`, `json`), `save` dot-paths, `{{var}}` interpolation, and `sleep_ms` waits, returning `{ target, passed, total, score_percent, steps }`.
- `replay::run(target, capture_path)` replays captured HTTP exchanges against `target`, strips sensitive and framing headers, refuses truncated bodies, and scores responses via `compare::compare`.

```rust
use genesis_wiretap::{compare_runner, replay, runner};

async fn verify_builds() -> Result<(), String> {
    let diff = compare_runner::run(
        "http://127.0.0.1:8081",
        "http://127.0.0.1:8082",
        "corpus.jsonl",
    )
    .await?;
    assert_eq!(diff["diverged"], 0);

    let script_report = runner::run("http://127.0.0.1:8081", "smoke.jsonl").await?;
    assert_eq!(script_report["score_percent"], 100.0);

    let replay_report = replay::run("http://127.0.0.1:8081", "capture.jsonl").await?;
    assert_eq!(replay_report["errors"], 0);
    Ok(())
}
```

---

## Atomic Private Writes, Capability Leases, and Memory Budgets

Three low-level primitives enforce safety invariants across the crate and are available to embedders:

- **Atomic `0600` writes (`atomic_io::replace_private`)**: opens a randomized sibling file with mode `0600` on Unix before writing. It calls `sync_all()`, renames over the target, and syncs the parent directory.
- **Single-use capability leases (`security::{LEASE_HEADER, MAX_LEASE_TTL, LeaseAuthorizer}`)**: issues and verifies `v2:genesis-wiretap:genesis-wiretap:<expiry>:<caps>:<nonce>:<blake3-mac>` tokens carried in `x-genesis-lease`. Leases expire within `MAX_LEASE_TTL` (`900` seconds) and cannot be replayed.
- **Global capture byte budget (`intercept::{CaptureByteBudget, MAX_INFLIGHT_CAPTURE_BYTES}`)**: caps concurrent in-flight capture buffers at `128 MiB` (`64 KiB` quanta). Permits release automatically when `CaptureReservation` drops.

```rust
use std::path::Path;
use std::time::Duration;
use genesis_wiretap::atomic_io::replace_private;
use genesis_wiretap::intercept::CaptureByteBudget;
use genesis_wiretap::security::{LEASE_HEADER, LeaseAuthorizer};

fn primitives_example() -> Result<(), Box<dyn std::error::Error>> {
    replace_private(Path::new("state.json"), br#"{"ok":true}"#)?;

    let auth = LeaseAuthorizer::from_hex_key(&"07".repeat(32))?;
    let lease = auth.issue(&["fs.read", "net.http"], Duration::from_secs(60))?;
    auth.authorize(Some(&lease), &["fs.read"])?;
    assert_eq!(LEASE_HEADER, "x-genesis-lease");

    let budget = CaptureByteBudget::new(4 * 1024 * 1024);
    let reservation = budget
        .try_reserve(128 * 1024)
        .ok_or("capture budget exhausted")?;
    assert!(reservation.reserved_bytes() >= 128 * 1024);
    drop(reservation);
    Ok(())
}
```
