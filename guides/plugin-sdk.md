# External NDJSON Analyzer Plugin SDK Guide

Genesis Wiretap supports out-of-process protocol analyzer plugins that read captured frames from stdin and emit structured observations, diagnostics, and data-only UI facets on stdout.
Plugins never touch the raw capture file, never alter proxy routing, and never execute scripts inside the Web Workbench.

---

## Protocol Contract (`plugin_sdk` v1)

All host and plugin traffic uses newline-delimited JSON (NDJSON): one compact JSON object terminated by `\n`.
Every message carries the schema identifier constant `PLUGIN_SCHEMA_V1`:

```text
ai.tempext.genesis-wiretap.plugin/v1
```

### Lifecycle Sequence

```text
Host (stdin)                              Plugin (stdout)
  |---- hello (host descriptor, limits) ---->|
  |<--- ready (plugin descriptor) -----------|
  |---- frame (1..N CaptureFrame) ---------->|
  |<--- observations / diagnostic -----------|
  |---- flush (request_id) ----------------->|
  |<--- flushed (request_id) ----------------|
  |---- shutdown (reason) ------------------>|
  |<--- stopped (LifecycleReceipt) ----------|
```

### Host-to-Plugin Envelopes (`HostMessage`)

Tagged on `"type"` (`snake_case`):

| `type` | Fields | Meaning |
| --- | --- | --- |
| `hello` | `schema`, `host`: `{ name, version, supported_schemas, limits: { max_line_bytes, max_observations_per_frame } }` | Opens the session and advertises negotiated wire limits. |
| `frame` | `schema`, `frame`: `CaptureFrame` | Delivers one read-only capture frame (`id`, `observed_at_ms`, `source`, `direction`, `transport`, `content`, `attributes`). |
| `flush` | `schema`, `request_id` | Requests the plugin to finish pending output and echo `request_id` in `flushed`. |
| `shutdown` | `schema`, `reason` | Requests clean exit and a final `stopped` lifecycle receipt. |

Each `CaptureFrame.content` (`CapturedContent`) holds:

- `encoding`: `"utf8"`, `"json"`, `"base64"`, `"hash_only"`, or `"redacted"`
- `size_bytes`: integer `<= 9_007_199_254_740_991` (`MAX_JSON_SAFE_INTEGER`)
- `hash_blake3`: 64-character lowercase hexadecimal digest
- `redaction`: `"none"`, `"partial"`, `"full"`, or `"unknown"`
- `truncated`: boolean
- `data`: optional string (must be `null` when `encoding` is `hash_only` or `redacted`, or when `redaction` is `full`)

### Plugin-to-Host Envelopes (`PluginMessage`)

Tagged on `"type"` (`snake_case`):

| `type` | Fields | Meaning |
| --- | --- | --- |
| `ready` | `schema`, `plugin`: `PluginDescriptor` | First response after `hello`; declares `id` (reverse-DNS with dot), `name` (1..128 bytes), `version`, non-empty `protocols`, and `capabilities` (`streaming`, `flush`, `facets`). |
| `observations` | `schema`, `frame_id`, `observations: [Observation]` | Emits `0..=max_observations_per_frame` observations with unique `id` values within the message. |
| `diagnostic` | `schema`, `diagnostic`: `Diagnostic` | Reports a warning or error (`severity`, `code`, `message`, `frame_id`, `retryable`). |
| `flushed` | `schema`, `request_id` | Acknowledges a `flush` request with the matching `request_id`. |
| `stopped` | `schema`, `receipt`: `LifecycleReceipt` | Final receipt (`state`: `"completed"`, `"cancelled"`, or `"failed"`, `processed_frames`, `emitted_observations`, `diagnostics`, `reason`). |

### Host Report Envelopes

Running a plugin via the CLI or `plugin_host` produces one JSON report envelope:

- `plugin inspect` returns `PluginInspectReport`: `schema`, `plugin`, `limits`, `policy`, `stderr`, `exit: { code, killed }`, `outcome` (`"complete"` or `"failed"`), `failure`.
- `plugin run` returns `PluginRunReport`: `schema`, `plugin`, `source_capture`, `frames_sent`, `frames_skipped`, `observations`, `diagnostics`, `receipt`, `policy`, `stderr`, `exit: { code, killed }`, `outcome` (`"complete"` or `"failed"`), `failure`.

---

## Observation, Diagnostic, and Facet Schemas

### `Observation`

| Field | Type | Constraints |
| --- | --- | --- |
| `id` | string | Non-empty, unique within its `observations` message, max `128` bytes (`MAX_SHORT_TEXT_BYTES`). |
| `observed_at_ms` | integer | Positive Unix epoch milliseconds (`TimestampMs`, `1..=9_007_199_254_740_991`). |
| `protocol` | string | Lowercase ASCII identifier (`ProtocolId`, `1..=128` chars, e.g. `"wiretap.capture"` or `"mcp"`). |
| `kind` | string | Non-empty, max `128` bytes. |
| `summary` | string | Non-empty, max `4096` bytes (`MAX_FREEFORM_TEXT_BYTES`). |
| `severity` | enum | `"debug"`, `"info"`, `"warning"`, `"error"`, or `"critical"`. |
| `direction` | enum | `"client_to_server"`, `"server_to_client"`, `"coordinator_to_worker"`, `"worker_to_coordinator"`, `"internal"`, or `"unknown"`. |
| `correlation` | object | Optional non-empty fields (`<= 128` bytes each): `request_id`, `message_id`, `parent_id`, `conversation_id`, `task_id`, `trace_id`. |
| `participants` | array | Entries with non-empty `id`, `role`, and `identity` (`"verified"`, `"claimed"`, `"inferred"`, `"unknown"`). |
| `attributes` | map | Arbitrary JSON values; keys max `128` bytes. |
| `facets` | array | Optional list of typed `Facet` objects for data-only Web Workbench rendering. |
| `evidence` | object | Required `EvidenceRef`: `source`, `source_schema`, `source_id`, `sequence`, `captured_at_ms`, `completeness` (`"complete"`, `"partial"`, `"gap"`, `"unknown"`), `redaction`, optional 64-hex `hash_blake3`. |

### `Diagnostic`

| Field | Type | Constraints |
| --- | --- | --- |
| `severity` | enum | `"debug"`, `"info"`, `"warning"`, `"error"`, or `"critical"`. |
| `code` | string | Non-empty, max `128` bytes. |
| `message` | string | Non-empty, max `4096` bytes. |
| `frame_id` | string or `null` | Omit or set `null` rather than `""`. |
| `retryable` | boolean | Whether re-running may succeed. |

### Data-Only Facets (`Facet`)

Facets are tagged on `"kind"` (`snake_case`).
Import a `PluginRunReport` JSON file into the Web Workbench **Evidence** screen.
The UI escapes every value as text and populates protocol, conversation, topology, task, and failure tables.
No HTML or JavaScript from a plugin ever executes.

| `kind` | Required Fields | Optional Fields |
| --- | --- | --- |
| `metric` | `name` (string), `value` (finite number) | `unit` (string) |
| `conversation` | `phase` (string), `state` (string) | — |
| `topology` | `node_id` (string), `role` (string), `state` (string) | `peer_id` (string), `mediated_by` (string) |
| `task` | `task_id` (string), `state` (string) | `repository` (string), `lane` (string) |
| `failure` | `code` (string), `retryable` (boolean) | `cause` (string) |

### Output Content Guards

Both `decode_plugin_message` and `encode_plugin_message` enforce two hard safety checks across the entire JSON tree before data reaches logs or UI state:

1. **Sensitive-field rejection (`ContractError::SensitiveField`)**: rejects credential-shaped keys anywhere in the JSON tree (and values under `*header*` keys). Blocked names include `authorization`, `cookie`, `password`, `secret`, `api_key`, `access_token`, `private_key`, and `x-genesis-lease`.
2. **Control-character rejection (`ContractError::ControlCharacter`)**: rejects C0/C1 control characters and DEL in every key and string value so untrusted plugins cannot inject ANSI or OSC escape sequences. Only `\n`, `\r`, and `\t` are permitted.

---

## Running and Testing Plugins via CLI

All plugin commands require an **absolute executable path** after `--`.
Wiretap launches the executable directly without a shell or `PATH` lookup.

### Handshake Inspection

```sh
genesis-wiretap plugin inspect --timeout-ms 5000 -- /abs/path/to/my-plugin
```

### Run Against a Capture File

```sh
genesis-wiretap plugin run \
  --capture capture.jsonl \
  --frames 1000 \
  --timeout-ms 5000 \
  -- /abs/path/to/my-plugin > report.json
```

Import `report.json` in the Web Workbench (**Evidence** screen -> **import plugin run report**) to view observations, facets, diagnostics, and lifecycle receipts.

### Built-In Reference Fixture (`plugin fixture`)

Genesis Wiretap includes a built-in v1 reference plugin that tests both clean execution and host policy enforcement:

```sh
BIN="$(command -v genesis-wiretap)"

# Inspect the built-in normal fixture
"$BIN" plugin inspect -- "$BIN" plugin fixture --behavior normal

# Run the built-in normal fixture over a capture
"$BIN" plugin run --capture capture.jsonl -- "$BIN" plugin fixture --behavior normal

# Verify host enforcement against fault behaviors
"$BIN" plugin run --capture capture.jsonl --timeout-ms 500 -- "$BIN" plugin fixture --behavior hang
"$BIN" plugin run --capture capture.jsonl -- "$BIN" plugin fixture --behavior flood
"$BIN" plugin run --capture capture.jsonl -- "$BIN" plugin fixture --behavior oversize
```

Supported `--behavior` values: `normal`, `malformed`, `oversize`, `hang`, `deaf`, `crash`, `wrong-schema`, and `flood`.

---

## Security Bounds and Host Policy

`plugin_host` enforces strict limits on every child execution:

| Control | Constant / Default | Enforcement |
| --- | --- | --- |
| Executable allowlist | Absolute regular executable file | Refuses relative paths, directories, non-executable files, and shell invocation. |
| Environment stripping | `env_clear()` + 5-key allowlist | Passes only `PATH` (absolute segments only), `HOME`, `TMPDIR`, `LANG`, and `LC_ALL`. Parent secrets and lease keys never reach the child. |
| Process group cleanup | Unix `process_group(0)` + `kill_on_drop(true)` | Terminates the entire child process group on timeout, contract violation, or cancellation. |
| Line size cap | `MAX_PLUGIN_LINE_BYTES` = `1 MiB` | Oversized stdout lines terminate the plugin with a deterministic contract failure. |
| Frame limit | `MAX_FRAMES_PER_RUN` = `10_000` | Caps frames fed from the capture (configurable via `--frames`). |
| Observation cap | `MAX_OBSERVATIONS_PER_FRAME` = `1024`; `MAX_OBSERVATIONS_PER_RUN` = `65_536` | Terminates flooding plugins immediately. |
| Diagnostic cap | `MAX_DIAGNOSTICS_PER_RUN` = `1_024` | Bounds diagnostic storage per run. |
| Output byte cap | `MAX_COLLECTED_BYTES` = `64 MiB` | Bounds total retained serialized bytes across observations and diagnostics. |
| Capture read cap | `MAX_CAPTURE_FEED_BYTES` = `64 MiB` | Bounds source capture bytes scanned when building `CaptureFeed`. |
| Stderr cap | `MAX_STDERR_LINES` = `256`; `STDERR_LINE_BOUND` = `1024` bytes | Replaces control characters (other than `\t`) with U+FFFD and truncates excess stderr. |
| Timeouts | Handshake `5000 ms`, response/write `5000 ms`, shutdown grace `2000 ms`, total run `120_000 ms` | Detects silent (`hang`), pipe-blocking (`deaf`), and trickle plugins. |
| Exit-code gate | Exit `0` only on `RunOutcome::Complete` | Requires valid `ready`, `LifecycleState::Completed` receipt, zero contract violations, and child exit code `0`. Any failure exits `1`. |

> CAUTION: Environment stripping prevents credential inheritance, but `plugin_host` is not an OS filesystem or network sandbox. Run only allowlisted plugin executables that you trust with read access to the local machine.

---

## Minimal Plugin Examples

### Example 1: Minimal Rust Plugin (`genesis_wiretap::plugin_sdk`)

```rust
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};

use genesis_wiretap::contracts::CAPTURE_SCHEMA;
use genesis_wiretap::plugin_sdk::{
    Completeness, Correlation, EvidenceRef, Facet, FacetKind, HostMessage, LifecycleReceipt,
    LifecycleState, Observation, PLUGIN_SCHEMA_V1, PluginCapabilities, PluginDescriptor, PluginId,
    PluginLimits, PluginMessage, PluginVersion, ProtocolDescriptor, ProtocolId, Severity,
    decode_host_message_with_limits, encode_plugin_message_with_limits,
};

fn send(out: &mut impl Write, msg: &PluginMessage, limits: &PluginLimits) -> Result<(), String> {
    let bytes = encode_plugin_message_with_limits(msg, limits).map_err(|e| e.to_string())?;
    out.write_all(&bytes)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    let stdin = BufReader::new(io::stdin().lock());
    let mut stdout = io::stdout().lock();
    let mut limits = PluginLimits::default();
    let mut processed = 0u64;
    let mut emitted = 0u64;

    for raw in stdin.lines() {
        let mut line = raw.map_err(|e| e.to_string())?.into_bytes();
        if line.is_empty() {
            continue;
        }
        line.push(b'\n');
        match decode_host_message_with_limits(&line, &limits).map_err(|e| e.to_string())? {
            HostMessage::Hello { host, .. } => {
                limits = host.limits;
                let plugin = PluginDescriptor {
                    id: PluginId::new("org.example.latency-checker").map_err(|e| e.to_string())?,
                    name: "Latency checker".into(),
                    version: PluginVersion::new("0.1.0").map_err(|e| e.to_string())?,
                    protocols: vec![ProtocolDescriptor {
                        id: ProtocolId::new("http").map_err(|e| e.to_string())?,
                        name: "HTTP".into(),
                        source_schemas: vec![CAPTURE_SCHEMA.into()],
                    }],
                    capabilities: PluginCapabilities {
                        streaming: true,
                        flush: true,
                        facets: vec![FacetKind::Metric],
                    },
                };
                send(
                    &mut stdout,
                    &PluginMessage::Ready {
                        schema: PLUGIN_SCHEMA_V1.into(),
                        plugin,
                    },
                    &limits,
                )?;
            }
            HostMessage::Frame { frame, .. } => {
                processed += 1;
                let obs = Observation {
                    id: format!("obs-{}", frame.id),
                    observed_at_ms: frame.observed_at_ms,
                    protocol: ProtocolId::new("http").map_err(|e| e.to_string())?,
                    kind: "size_check".into(),
                    summary: format!("frame {} size {} bytes", frame.id, frame.content.size_bytes),
                    severity: Severity::Info,
                    direction: frame.direction,
                    correlation: Correlation::default(),
                    participants: Vec::new(),
                    attributes: BTreeMap::new(),
                    facets: vec![Facet::Metric {
                        name: "payload_bytes".into(),
                        value: frame.content.size_bytes as f64,
                        unit: Some("bytes".into()),
                    }],
                    evidence: EvidenceRef {
                        source: frame.source,
                        source_schema: CAPTURE_SCHEMA.into(),
                        source_id: Some(frame.id.clone()),
                        sequence: None,
                        captured_at_ms: frame.observed_at_ms,
                        completeness: Completeness::Complete,
                        redaction: frame.content.redaction,
                        hash_blake3: Some(frame.content.hash_blake3),
                    },
                };
                emitted += 1;
                send(
                    &mut stdout,
                    &PluginMessage::Observations {
                        schema: PLUGIN_SCHEMA_V1.into(),
                        frame_id: frame.id,
                        observations: vec![obs],
                    },
                    &limits,
                )?;
            }
            HostMessage::Flush { request_id, .. } => {
                send(
                    &mut stdout,
                    &PluginMessage::Flushed {
                        schema: PLUGIN_SCHEMA_V1.into(),
                        request_id,
                    },
                    &limits,
                )?;
            }
            HostMessage::Shutdown { .. } => {
                send(
                    &mut stdout,
                    &PluginMessage::Stopped {
                        schema: PLUGIN_SCHEMA_V1.into(),
                        receipt: LifecycleReceipt {
                            state: LifecycleState::Completed,
                            processed_frames: processed,
                            emitted_observations: emitted,
                            diagnostics: 0,
                            reason: None,
                        },
                    },
                    &limits,
                )?;
                return Ok(());
            }
            _ => {}
        }
    }
    Ok(())
}
```

### Example 2: Language-Agnostic NDJSON Plugin (Python 3)

Any language that reads stdin lines and writes compact JSON lines can implement the v1 contract without importing Rust crates.
Save the script, run `chmod +x /abs/path/to/echo-plugin.py`, and pass its absolute path to `plugin inspect` or `plugin run`:

```python
#!/usr/bin/env python3
import json
import sys

SCHEMA = "ai.tempext.genesis-wiretap.plugin/v1"
CAPTURE_SCHEMA = "ai.tempext.wiretap.capture/v1"


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


processed = 0
emitted = 0

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    kind = msg.get("type")

    if kind == "hello":
        emit({
            "type": "ready",
            "schema": SCHEMA,
            "plugin": {
                "id": "org.example.py-observer",
                "name": "Python example observer",
                "version": "0.1.0",
                "protocols": [{
                    "id": "http",
                    "name": "HTTP",
                    "source_schemas": [CAPTURE_SCHEMA],
                }],
                "capabilities": {"streaming": True, "flush": True, "facets": ["failure"]},
            },
        })
    elif kind == "frame":
        frame = msg["frame"]
        processed += 1
        emitted += 1
        emit({
            "type": "observations",
            "schema": SCHEMA,
            "frame_id": frame["id"],
            "observations": [{
                "id": f"py-{frame['id']}",
                "observed_at_ms": frame["observed_at_ms"],
                "protocol": "http",
                "kind": "frame",
                "summary": f"observed {frame['transport']} frame {frame['id']}",
                "severity": "info",
                "direction": frame["direction"],
                "correlation": {},
                "participants": [],
                "attributes": {},
                "facets": [],
                "evidence": {
                    "source": frame["source"],
                    "source_schema": CAPTURE_SCHEMA,
                    "source_id": frame["id"],
                    "sequence": None,
                    "captured_at_ms": frame["observed_at_ms"],
                    "completeness": "complete",
                    "redaction": frame["content"]["redaction"],
                    "hash_blake3": frame["content"]["hash_blake3"],
                },
            }],
        })
    elif kind == "flush":
        emit({"type": "flushed", "schema": SCHEMA, "request_id": msg["request_id"]})
    elif kind == "shutdown":
        emit({
            "type": "stopped",
            "schema": SCHEMA,
            "receipt": {
                "state": "completed",
                "processed_frames": processed,
                "emitted_observations": emitted,
                "diagnostics": 0,
                "reason": None,
            },
        })
        break
```
