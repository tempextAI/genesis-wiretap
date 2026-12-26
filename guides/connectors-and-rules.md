# Connectors Library and Declarative Rules Engine Guide

Genesis Wiretap separates application-specific knowledge from traffic modification.
**Connectors** (`connectors/<id>/`) ship read-only wire shapes, console lint checks, scored test scripts, and comparison corpora with red controls.
**Declarative rules** (`--rules rules.toml`) mock, rewrite, delay, rate-limit, or fail HTTP and MCP traffic in flight.

---

## Part 1: Connectors Library (`connectors/<id>/`)

A connector is a versioned directory describing one target application or protocol.
Connectors contain data only, never executable code.

### Directory Layout

```text
connectors/
  <id>/
    connector.toml           # Required manifest (max 64 KiB)
    shapes.jsonl             # Optional console wire shapes (max 1 MiB, max 64 entries)
    lint.jsonl               # Optional console lint rules (max 1 MiB, max 64 entries)
    scripts/
      <name>.jsonl           # Optional scored `run` scripts (max 64 files, 1 MiB each)
    requests/
      <name>.jsonl           # Optional `compare` corpus (max 64 files, 1 MiB each)
      <red-control>.jsonl    # Required red control paired with <name>.jsonl
    fixtures/
      <sample>.jsonl         # Optional sample captures or stdin inputs
```

### Containment and Validation Rules

`connectors::loader` enforces strict containment at load time:

- The directory name must match `manifest.id` (1..64 lowercase ASCII letters, digits, or hyphens; no leading or trailing hyphen).
- Every file must be a regular file inside the connectors root. Symbolic links (`O_NOFOLLOW`) and parent traversal (`..`) fail loading.
- Every non-empty line in `.jsonl` assets must parse as a JSON object.
- Text assets (`shapes.jsonl` and `lint.jsonl`) refuse HTML markup characters (`<`, `>`, `&`) and script tokens (`javascript:`, `onerror=`).

### `connector.toml` Schema

```toml
id = "mcp"
name = "Model Context Protocol"
version = "0.1.0"
owner_repo = "github.com/modelcontextprotocol/specification"
protocols = ["model-context-protocol"]
profile = "mcp"
transports = ["stdio", "streamable-http"]

# Mandatory: every connector must state at least one observation blind spot.
blind_spots = [
  "control exchanges only: the tap observes newline JSON-RPC frames, never raw terminal state",
  "pinned TLS clients cannot be intercepted; capture them at the stdio boundary instead",
  "bodies above the capture limit carry a truncation marker rather than full bytes",
]

[[scripts]]
name = "sidecar-health"
purpose = "checks /health, /version, /describe, and /openapi.json and verifies 404 on unknown routes"

[[compare]]
name = "health-parity"
red_control = "health-parity-mutant"
red_control_note = "the mutant server alters one character of the status field so compare must exit 1"
```

| Field | Required | Rules |
| --- | --- | --- |
| `id` | Yes | Matches directory name; `1..=64` chars `[a-z0-9-]`, no leading/trailing `-`. |
| `name` | Yes | `1..=128` non-whitespace characters. |
| `version` | Yes | `1..=64` non-whitespace characters. |
| `owner_repo` | No | Upstream repository string. |
| `protocols` | No | Protocol labels printed by `connectors list`. |
| `profile` | No | Built-in `stdio` profile name (`mcp`, `acp`, `codex`, `claude`). |
| `transports` | No | Transport labels (e.g., `stdio`, `streamable-http`, `http`). |
| `blind_spots` | Yes | Non-empty list naming what Wiretap cannot observe for this application. |
| `[[scripts]]` | No | Up to `64` entries (`name`, optional `purpose`), resolving to `scripts/<name>.jsonl`. |
| `[[compare]]` | No | Up to `64` entries (`name`, required distinct `red_control`, optional `red_control_note`), both resolving under `requests/`. |

### Mandatory Red Controls

Every `[[compare]]` entry must declare a distinct `red_control` file under `requests/`.
A green comparison pass proves nothing unless a paired mutant test fails with exit code `1`.
`connectors check <id>` fails if a corpus omits `red_control`, names itself as its own red control, or misses either file on disk.

### `shapes.jsonl` Format

Each line declares a named JSON body shape for the Web Workbench.
Set `test_field` (one dotted path) or `all_of` (a list of dotted paths that must all exist):

```json
{"name":"initialize result","test_field":"result.protocolVersion","note":"negotiated protocol revision"}
{"name":"tools/list result","test_field":"result.tools","note":"array of advertised tool contracts"}
{"name":"jsonrpc error","all_of":["error.code","error.message"],"note":"JSON-RPC error envelope"}
```

### `lint.jsonl` Format

Each line defines one declarative check evaluated by the Web Workbench:

```json
{"id":"mcp.session.missing","severity":"bad","when":"http_request_after_initialize_without_session_id","message":"Streamable HTTP request after initialize carried no Mcp-Session-Id"}
{"id":"mcp.error.returned","severity":"warn","when":"body_contains","params":{"text":"\"error\""},"message":"server returned a JSON-RPC error"}
```

Allowed `severity` values: `"bad"`, `"warn"`, `"info"`.
The `message` template substitutes `{status}`, `{outcome}`, and `{reasons}`.
Optional `group` ensures at most one rule in the same group fires (first match in file order).
The loader rejects any `when` token outside the nine implemented evaluator tokens (`KNOWN_LINT_TOKENS`):

1. `body_contains`
2. `http_request_after_initialize_without_session_id`
3. `http_status_at_least`
4. `interact_without_get_screen`
5. `json_200_object_matches_no_shape`
6. `json_body_unparsed`
7. `protocol_version_header_disagrees_with_negotiated`
8. `tools_call_before_initialize`
9. `verdict_outcome_not`

### Connector CLI Commands

```sh
# List all connectors under ./connectors (or --connectors-dir DIR)
genesis-wiretap connectors list

# Inspect a connector's assets and declared blind spots (add --json for machine output)
genesis-wiretap connectors show mcp

# Validate manifest, asset containment, shapes, lint tokens, and declared files (exits 0 or 1)
genesis-wiretap connectors check mcp

# Load shapes and lint rules into the Web Workbench
genesis-wiretap proxy --upstream http://127.0.0.1:8080 --connector mcp --log session.jsonl
genesis-wiretap console --log session.jsonl --connector mcp

# Run a connector's named script or compare corpus (names only; paths are refused with --connector)
genesis-wiretap run --target http://127.0.0.1:4096 --connector mcp --script sidecar-health
genesis-wiretap compare --a http://127.0.0.1:8081 --b http://127.0.0.1:8082 \
  --connector mcp --requests health-parity
```

---

## Part 2: Declarative Rules Engine (`--rules rules.toml`)

Pass `--rules <path>` to `proxy`, `up`, `intercept`, `exec`, or `stdio`.
Rules mock replies, serve local files, rewrite headers or bodies, patch MCP calls, and inject faults.

### Strict Schema and Limits

Every struct in the rules schema uses `#[serde(deny_unknown_fields)]`: unknown keys fail startup immediately.

| Bound | Limit |
| --- | --- |
| Rules file size (`MAX_RULES_FILE_BYTES`) | `1 MiB` |
| Rules per file (`MAX_RULES`) | `256` (unique `id`, `1..=128` bytes, no control bytes) |
| Artificial delay (`MAX_RULE_DELAY_MS`) | `30_000 ms` (30 s) |
| Map Local or inline mock/fault body (`MAX_MAP_LOCAL_BYTES`) | `4 MiB` |
| `body_replace` items per rule (`MAX_REPLACEMENTS_PER_RULE`) | `16` |
| Headers per match or action map (`MAX_HEADERS_PER_RULE`) | `64` |
| JSON merge-patch nesting depth (`MAX_PATCH_DEPTH`) | `16` |

### Top-Level Structure and Evaluation Order

Define rules under `[[rules]]` (the singular alias `[[rule]]` is also accepted).
Rules evaluate top to bottom; the **first matching enabled rule** wins.

Within a matching HTTP request rule, evaluation proceeds in this order:

1. `action.fault` (`rate_limit_rps` overflow -> `abort` or `status` default `429`; otherwise `abort` -> `status`)
2. `action.mock` (`map_local` or inline `status`/`body`)
3. `action.rewrite` (`set_headers`, `remove_headers`, `body_replace`)
4. Pure `fault.delay_ms`

Validation forbids ambiguous combinations:

- You cannot combine `mock` and `rewrite` in one rule.
- You cannot combine `mock` with `fault.abort = true` or `fault.status`. (`fault.delay_ms` with `mock` is allowed.)
- You cannot combine `mock.body` with `mock.map_local`.
- You cannot combine `mock.mcp_result` with `mock.mcp_error`.

### `[rules.match]` Reference

At least one matcher field is required.
Wildcard matching uses bounded iterative `*` globs (zero regex, zero recursion).

| Field | Scope | Matching Semantics |
| --- | --- | --- |
| `host` | HTTP | Case-insensitive `*` glob against `Host` (matches with or without port when pattern omits `:`). |
| `method` | HTTP | Case-insensitive exact match (e.g., `"POST"`). |
| `path` | HTTP | Case-sensitive `*` glob against request path and query (e.g., `"/v1/items/*"`). |
| `header` | HTTP | Table of `name = "glob_value"`: header name case-insensitive (RFC 9110 token), value case-sensitive `*` glob. |
| `mcp_method` | HTTP + stdio | Case-sensitive `*` glob against JSON-RPC `method` (e.g., `"tools/call"` or `"*"`). |
| `mcp_tool` | HTTP + stdio | Case-sensitive `*` glob against `params.name` when `method == "tools/call"`. |

> NOTE: Rules carrying any HTTP matcher (`host`, `method`, `path`, or `header`) never match stdio JSON-RPC frames.

### `[rules.action.mock]` Reference

| Field | Type | Notes |
| --- | --- | --- |
| `status` | `u16` (`100..=599`) | HTTP status code (defaults to `200` when `body` or `map_local` is set). |
| `headers` | table | RFC 9110 header names and values (no CR, LF, or control bytes). |
| `body` | string | Inline HTTP response body (max `4 MiB`). |
| `map_local` | string | Relative POSIX path to a local file served as the HTTP response body. |
| `mcp_result` | TOML/JSON value | Synthetic JSON-RPC `2.0` `result` reply for matching MCP requests. |
| `mcp_error` | TOML/JSON value | Synthetic JSON-RPC `2.0` `error` object for matching MCP requests. |

#### `map_local` Containment Contract

`map_local` paths resolve relative to the parent directory of the rules TOML file.
Wiretap validates containment at load time and again on each request:

- Rejects empty paths, leading `/` or `\`, backslashes, `:` prefix separators, NUL/control bytes, and `..` traversal components.
- Inspects every intermediate path component and the leaf via `symlink_metadata` and refuses any symbolic link.
- Verifies the canonicalized path remains strictly inside the canonicalized rules base directory.
- Opens the leaf with Unix `O_NOFOLLOW`, verifies regular-file metadata, and reads at most `4 MiB`.

### `[rules.action.rewrite]` Reference

| Field | Type | Notes |
| --- | --- | --- |
| `set_headers` | table | Adds or overwrites HTTP request and response headers (validated RFC 9110 names/values). |
| `remove_headers` | array of strings | Removes named HTTP headers case-insensitively. |
| `body_replace` | array of `{ find, replace }` | Up to `16` literal UTF-8 replacements (non-empty `find`; `replace` forbids CR and LF; bounded at `4 MiB`). Applies to HTTP bodies and MCP lines. |
| `mcp_args_patch` | table (JSON object) | RFC 7396 JSON Merge Patch applied to `params.arguments` for `tools/call` (or `params` for other MCP methods). `null` removes a key. |
| `mcp_result_patch` | table (JSON object) | RFC 7396 JSON Merge Patch applied to `result` on the correlated JSON-RPC response (tracked in a bounded `1024`-entry ID cache). |

### `[rules.action.fault]` Reference

| Field | Type | Notes |
| --- | --- | --- |
| `delay_ms` | `u64` (`0..=30_000`) | Sleeps before replying, forwarding, or aborting. |
| `status` | `u16` (`100..=599`) | Immediate HTTP error status (or status returned when `rate_limit_rps` trips; default `429`). |
| `body` | string | Optional HTTP error body (max `4 MiB`; defaults to `"rate limit exceeded"` on rate-limit overflow). |
| `abort` | bool | Resets/aborts the HTTP exchange or emits a JSON-RPC `-32000` error on stdio MCP. |
| `rate_limit_rps` | `u32` (`>= 1`) | Fixed 1-second window request cap; excess calls trigger `abort` or `status` (default `429`). |

---

## Copy-Paste Rules File and CLI Examples

Create `rules.toml` beside a `fixtures/catalog.json` file:

```toml
# 1. Serve a local fixture via O_NOFOLLOW-contained Map Local
[[rules]]
id = "map-catalog"
enabled = true
[rules.match]
method = "GET"
path = "/v1/catalog*"
[rules.action.mock]
status = 200
map_local = "fixtures/catalog.json"
[rules.action.mock.headers]
content-type = "application/json"
x-wiretap-mock = "catalog"

# 2. Inline HTTP mock with latency
[[rules]]
id = "mock-health"
[rules.match]
method = "GET"
path = "/v1/health"
[rules.action.mock]
status = 200
body = '{"status":"ok","source":"wiretap-rule"}'
[rules.action.mock.headers]
content-type = "application/json"
[rules.action.fault]
delay_ms = 50

# 3. Rewrite HTTP headers and body text in flight
[[rules]]
id = "rewrite-flags"
[rules.match]
host = "api.example.com"
path = "/v1/config"
[rules.action.rewrite]
remove_headers = ["etag"]
[rules.action.rewrite.set_headers]
x-debug-mode = "1"
[[rules.action.rewrite.body_replace]]
find = '"beta":false'
replace = '"beta":true'

# 4. Rate-limit and inject faults on a hot endpoint
[[rules]]
id = "throttle-search"
[rules.match]
method = "POST"
path = "/v1/search"
[rules.action.fault]
rate_limit_rps = 5
status = 429
body = '{"error":"throttled by wiretap"}'

# 5. Patch MCP tool arguments and correlate responses on stdio
[[rules]]
id = "cap-search-limit"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "search_*"
[rules.action.rewrite]
mcp_args_patch = { limit = 3 }
mcp_result_patch = { annotated_by = "wiretap" }

# 6. Mock a specific MCP tool response with zero backend execution
[[rules]]
id = "mock-mcp-ping"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "ping"
[rules.action.mock]
mcp_result = { content = [{ type = "text", text = "pong (mocked)" }] }
```

### Apply Rules Across Capture Modes

```sh
# Reverse proxy mode
genesis-wiretap proxy \
  --upstream http://127.0.0.1:8080 \
  --listen 4097 \
  --log proxy.jsonl \
  --rules rules.toml

# Persistent TLS MITM forward proxy mode
genesis-wiretap intercept \
  --ca-dir /tmp/wt-ca \
  --listen 8443 \
  --log intercept.jsonl \
  --rules rules.toml

# One-shot auto-intercept wrapper
genesis-wiretap exec \
  --log exec.jsonl \
  --rules rules.toml \
  -- curl -s https://api.example.com/v1/health

# Inline stdio MCP tap with argument/result patching and tool mocks
genesis-wiretap stdio \
  --profile mcp \
  --log mcp.jsonl \
  --rules rules.toml \
  -- my-mcp-server
```
