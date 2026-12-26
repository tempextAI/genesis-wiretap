# Developer and Contributor Architecture Guide

This guide explains the module boundaries, wire-event schema, security invariants, memory bounds, verification workflow, and extension recipes for Genesis Wiretap (`crates/genesis-wiretap/`).

---

## Four-Layer Dependency Architecture

Genesis Wiretap enforces a strict four-layer dependency hierarchy from bottom (`A`) to top (`D`).

![Genesis Wiretap four-layer architecture](../assets/diagrams/architecture-layers.svg)

### Downward-Only Import Rule

A module may import only from its own layer or a lower letter (`A < B < C < D`).
Upward imports are forbidden.
Shared limits, schemas, and I/O helpers live once in Layer A; higher layers import them rather than duplicating constants.

| Layer | Role | Modules (`crates/genesis-wiretap/src/`) |
| --- | --- | --- |
| **A — Record, Contracts, I/O** | Shared wire schema, limits, capability checks, bounded I/O, atomic files, internal HTTP/2 client, child process control. | `log`, `capture`, `contracts`, `schema`, `security`, `bounded_io`, `atomic_io`, `child_io`, `http_client`, `server` |
| **B — Capture & Protocols** | Listeners, TLS interception, stdio tapping, connector loading, declarative rules, active MCP client, plugin host and SDK. | `proxy`, `intercept`, `tls_ca`, `stdio`, `connectors`, `rules`, `mcp_client`, `plugin_sdk`, `plugin_host`, `plugin_fixture` |
| **C — Analysis, Verify, Convert** | Capture indexing, structured filtering, protocol decoders, live tail, differential comparison, scripted runner, replay, export, sanitization. | `inspect`, `tail`, `compare`, `compare_runner`, `runner`, `replay`, `output`, `sanitize`, `export` |
| **D — Interfaces** | CLI dispatch, binary entrypoint, `doctor` diagnostics, service registration core, and embedded single-page Web Workbench. | `cli/`, `main`, `doctor`, `service`, `assets/console.html` |

---

## Capture and Processing Pipeline

Every capture surface emits the same `WireEvent` JSONL schema so downstream filtering, inspection, export, replay, and sanitization share one record format.

![Genesis Wiretap capture pipeline](../assets/diagrams/capture-pipeline.svg)

---

## `WireEvent` v1 JSONL Wire Schema Specification

Wire logs are append-only UTF-8 JSON Lines (one event object per `\n`-terminated line).
Every record is tagged on `"ev"` (`snake_case`).
Optional fields use `#[serde(default, skip_serializing_if = "Option::is_none")]`.

### Event Variants

#### 1. `request`

```json
{"ev":"request","seq":0,"t":12,"id":1,"method":"POST","path":"/demo.Echo/Ping","headers":{"content-type":"application/grpc"},"http_version":"HTTP/2.0","body":null,"body_base64":"AAAAAAUIAQ==","side":"upstream"}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `ev` | `"request"` | Yes | Discriminator tag. |
| `seq` | `u64` | Yes | Monotonic per-log event sequence. |
| `t` | `u64` | Yes | Milliseconds elapsed since capture start. |
| `id` | `u64` | Yes | Exchange ID correlating request, response(s), WebSocket frames, and verdicts. |
| `method` | string | Yes | HTTP verb (`GET`, `POST`, ...) or stdio tag (`MCP`, `ACP`, `CODEX`, `CLAUDE`, `RPC`, `NOTIFY`). |
| `path` | string | Yes | Request target path/query, full URL (intercept), or JSON-RPC method name (stdio). |
| `headers` | map<string, string> | Yes | Lowercased redacted header map. Sensitive values are replaced with `[redacted N bytes]`. |
| `raw_headers` | `[[string, string]]` | Optional | Ordered redacted header pairs; emitted only when at least one header name repeats. |
| `http_version` | string | Optional | Negotiated HTTP version when not HTTP/1.1 (for example `"HTTP/2.0"`). |
| `body` | string or `null` | Yes | Bounded UTF-8 body prefix (`BODY_LOG_LIMIT = 64 KiB` in `proxy`, `BODY_CAPTURE_LIMIT = 4 MiB` in `intercept`). Truncated bodies end in `…(N bytes)`. |
| `body_base64` | string | Optional | Bounded standard base64 payload for binary or gRPC media types. |
| `side` | string | Yes | Origin tag (`"upstream"`, `"client"`, `"intercept"`, `"a"`, `"b"`). |

#### 2. `response`

```json
{"ev":"response","seq":1,"t":28,"id":1,"side":"upstream","status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}","ms":15.4,"streamed":false}
```

Fields: `seq`, `t`, `id`, `side`, `status` (`u16`), `headers`, optional `raw_headers`, optional `http_version`, `body`, and optional `body_base64`.
Also records `ms` (`f64` wall time from request start to last byte) and `streamed` (`bool` when `body` holds a stream prefix).

#### 3. `ws_frame`

```json
{"ev":"ws_frame","seq":2,"t":40,"id":1,"frame_index":0,"side":"client","opcode":"text","masked":true,"len":13,"body":"{\"op\":\"ping\"}"}
```

Required fields: `seq`, `t`, `id` (parent HTTP 101 exchange), `frame_index` (`u64`), `side` (`"client"` or `"server"`), `masked` (`bool`), and `len` (`usize` original payload length).
`opcode` is one of `"text"`, `"binary"`, `"ping"`, `"pong"`, or `"close"`.
Optional fields: `body` (bounded at `WS_FRAME_BODY_LIMIT = 64 KiB`) and `close_code` (`u16`).
Logging caps at `MAX_WS_LOGGED_FRAMES = 4096` per tunnel and `MAX_WS_FRAME_BYTES = 1 MiB` per frame.

#### 4. `verdict`

```json
{"ev":"verdict","seq":3,"t":55,"id":1,"outcome":"diverged","reasons":["status 200 vs 500"]}
```

Carries `seq`, `t`, `id`, `outcome` (`"identical"`, `"diverged"`, or `"status-match"`), and `reasons` (`Vec<String>`).

#### 5. `note`

```json
{"ev":"note","seq":4,"t":60,"text":"[intercept] api.example.com: client rejected the session leaf"}
```

Carries `seq`, `t`, and `text` (`String`) for stream chunks (`sse[ID] ...`), lifecycle banners, and diagnostic notes.

### Additive Evolution Rule

Within v1, `WireEvent` schema changes are **additive-only**:

- Never rename, remove, or change the type of an existing field.
- Annotate every new optional field with `#[serde(default, skip_serializing_if = "Option::is_none")]`.
- Older captures lacking new fields must deserialize cleanly, and existing consumers must continue to parse newer logs.

`capture::LosslessEvent` defines a separate versioned schema (`ai.tempext.wiretap.capture.lossless/v1`, tagged on `"kind"`).
Use it for byte-faithful replay corpora with original header casing, bodies up to `64 MiB`, and monotonic microsecond timestamps.

---

## Security and Memory Engineering Invariants

![MCP active invoker security boundary](../assets/diagrams/mcp-security-boundary.svg)

Every pull request must uphold these invariants:

### 1. Zero Panic and Zero `unsafe` in Production Code

- Return typed `Result` values across all production modules.
- Do not use `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `unsafe` in production paths.
- In unit tests, prefer `Result<(), Box<dyn std::error::Error>>` or `Result<(), String>` with `?`.
- Bound every retry, scan, and test loop with a named `SCREAMING_CASE` ceiling constant.

### 2. Bounded I/O, Queues, and Memory Budgets

| Component | Bound | Implementation |
| --- | --- | --- |
| File reads | Stop 1 byte past cap | `bounded_io::read_text`, `read_file`, `stream_jsonl_lines` |
| HTTP request / response | `1 MiB` request / `4 MiB` buffered response (`MAX_REQUEST_BYTES`, `MAX_RESPONSE_BYTES`) | `contracts.rs`; larger proxy responses stream through without unbounded buffering |
| Concurrency & timeout | `32` concurrent exchanges (`MAX_CONCURRENCY`), `30 s` (`REQUEST_TIMEOUT_MS`) | `Semaphore` + `tokio::time::timeout` |
| Async `WireLog` writer | `1024`-message channel, `64 KiB` `BufWriter` | `log.rs`; fails latched on first write error (`CaptureHealth`) |
| Live console broadcast ring | `1024` events, `16 MiB` (`MAX_BROADCAST_BYTES`) | `log.rs`; pins `0` bytes when zero subscribers are attached |
| Concurrent intercept capture | `128 MiB` global budget (`MAX_INFLIGHT_CAPTURE_BYTES`, `64 KiB` quanta) | `intercept::CaptureByteBudget`; releases permits on drop |
| Reverse-proxy replay cache | `1024` entries, `4 MiB` budget | `proxy::ProxyState` |
| Session CA leaf cache | `1024` distinct hosts (`MAX_LEAF_HOSTS`) | `tls_ca::SessionCa` |

### 3. Idle Memory Reclamation (`trim_idle()`)

Long-running proxy and intercept processes reclaim spare container capacity when idle:

- `WireLog::trim_idle()` clears and shrinks the broadcast ring when no subscribers exist or shrinks excess capacity.
- `SessionCa::trim_idle()` clears and shrinks the per-host leaf certificate cache.
- `ProxyState::trim_idle()` invokes `WireLog::trim_idle()` and shrinks the `recents` deque.
- `SseFrameBuffer::trim_idle()` shrinks pending SSE reassembly buffers back to the `64 KiB` floor and releases capture reservations.

### 4. Owner-Only `0600` Files and Atomic Replacement

- `log::capture_file` opens logs with Unix mode `0600` and `O_NOFOLLOW | O_NONBLOCK`. It requires a regular file with link count `1` and tightens looser files to `0600`.
- `atomic_io::replace_private` writes a randomized hidden sibling file with mode `0600` before writing any bytes. It calls `sync_all()`, renames over the target, and fsyncs the parent directory.
- `sanitize` publishes the hash-bound receipt first and the sanitized output second, and reverifies the source file hash before completing so concurrent modification fails closed.

### 5. Same-Origin, Capability Lease, and Pinned-`SocketAddr` SSRF Guards

- **Loopback defense (`security::local`)**: `foreign_host`, `foreign_caller`, and `not_same_origin` reject DNS-rebinding `Host` headers and cross-site `Origin` headers on `/__wiretap/*` routes. Interactive actions (`/__wiretap/ws`, `/__wiretap/replay`, `/__wiretap/ws-replay`, `/__wiretap/mcp-invoke`) require a matching `Origin` header matching the listener's loopback host and port.
- **Off-loopback defense (`security`, `proxy::apply_bind_policy`)**: binding off loopback refuses startup unless both `GENESIS_WIRETAP_TLS_CERT` and `GENESIS_WIRETAP_TLS_KEY` are configured together and `GENESIS_WIRETAP_LEASE_KEY` (64-hex key) is set. Every off-loopback data request must carry a single-use BLAKE3-signed `x-genesis-lease` header (max TTL 15 minutes).
- **Pinned-`SocketAddr` SSRF guard (`mcp_client::validate_web_target_url`)**: `POST /__wiretap/mcp-invoke` checks authorization before reading body bytes and accepts only HTTP/HTTPS targets (never stdio). It resolves DNS once and refuses link-local, unspecified, `0.0.0.0/8`, multicast, and broadcast addresses. Non-loopback targets require matching `allowed_upstream`, and the client connects directly to the pinned `SocketAddr` list without a second DNS lookup.

---

## Local Verification Workflow

Run the full verification suite before opening a pull request:

```sh
# 1. Check formatting
cargo fmt --all -- --check

# 2. Run Clippy across all targets with warnings denied
cargo clippy --all-targets -- -D warnings

# 3. Run the full test suite (serialized to avoid ephemeral port/env races)
cargo test --workspace -- --test-threads=1

# 4. Verify documentation builds with zero warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
```

When verifying the standalone public dependency surface inside a multi-feature workspace, also run:

```sh
cargo test -p genesis-wiretap --no-default-features -- --test-threads=1
```

---

## Contributor Recipes

### Recipe 1: Adding a New Protocol Decoder (Layer C)

Follow the pattern established in `src/inspect/graphql.rs` and `src/inspect/grpc.rs`:

1. **Create a Layer C submodule** at `crates/genesis-wiretap/src/inspect/<proto>.rs`. Import only from Layer A (`log`, `contracts`) and sibling `inspect` helpers.
2. **Define explicit bounds** as `pub const MAX_*` constants (input bytes, frame/token count, nesting depth, string length). Use iterative loops bounded by named constants; avoid recursion and regular expressions.
3. **Preserve privacy**: extract structural metadata (operation names, field types, status codes) without logging raw credential or variable values.
4. **Expose a clean API**: export `inspect_request`, `apply_response`, a metadata struct with `has_error(&self) -> bool` and `summary(&self) -> String`, and re-export key types in `src/inspect/mod.rs`.
5. **Wire into indexing and filtering**:
   - Store the decoded struct on `Exchange` in `src/inspect/mod.rs` and set `exchange.issue |= info.has_error()`.
   - Add the secondary tag to `collect_extra_protos` in `src/inspect/filter_expr.rs` (expanding the stack array if needed) so `proto:<name>` works in `tail`, `export`, and UI filters.
   - Update `EventContext` and `exchange_matches` in `src/export.rs` so filtered exports recognize the new protocol.
6. **Add fail-before-pass unit tests** covering valid inputs, malformed payloads, error detection on HTTP 200 replies, and the first value past every bound (`MAX_* + 1`).

### Recipe 2: Adding a New Export Format (Layer C)

Follow the pattern established in `src/export/har.rs` and `src/export/curl.rs`:

1. **Create a Layer C renderer** at `crates/genesis-wiretap/src/export/<format>.rs` with a `pub(super) fn render(exchanges: &[PairedExchange], filter: Option<&FilterExpr>) -> Result<String, String>` function.
2. **Respect filtering and redaction**: skip non-matching exchanges via `exchange_matches(exchange, expr)`. Use `log::header_pairs` to preserve duplicate headers and strip sensitive or framing headers via `is_sensitive_header`, `is_hop_by_hop`, and `is_request_framing` when emitting executable commands.
3. **Register the format** in `src/export.rs`:
   - Add the variant to `ExportFormat`.
   - Update `ExportFormat::parse` and `ExportFormat::as_str`.
   - Dispatch to your renderer inside `export_capture`. Atomic `0600` output writes (`write_private_atomic`) and distinct-path checks (`ensure_distinct_paths`) apply automatically.
4. **Update CLI help text** in `src/cli/usage.rs` to document the new `--format` token.
5. **Add unit tests** in `src/export/tests.rs` verifying format parsing, filtered output, duplicate header handling, credential stripping, and atomic file creation with mode `0600`.
