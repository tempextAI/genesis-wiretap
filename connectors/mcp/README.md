# `mcp` connector

Protocol review: 2026-12-21

What Wiretap can see of a Model Context Protocol server, and what it cannot.

The `mcp` stdio profile frames newline JSON-RPC in both directions, so a tap
sees `initialize`, notifications, `tools/list`, `tools/call`, and their
results as ordered events. A legacy Streamable HTTP session can use the
`Mcp-Session-Id` header returned by `initialize` at `/mcp`. Stateless MCP
`2026-07-28` instead identifies the protocol and client capabilities in each
request's `params._meta`. `server/discover` advertises supported versions;
it does not negotiate a session. Use `stdio --profile mcp --no-console`
for a headless tap. Use a fresh private file with `--log`.

`blind_spots` in `connector.toml` is the honest half of this document and is
the first thing to read. In particular, `tools/list` advertises the SDK
fixture tool `gmcp.echo`, which belongs to the serving framework rather than
to the server under test.

## Assets

| Asset | Use |
|---|---|
| `scripts/sidecar-health.jsonl` | scored `run` gate; carries a `{{ver}}` state carry and a 404 control |
| `requests/health-parity.jsonl` | `compare` corpus for two servers that should agree |
| `requests/health-parity-mutant.jsonl` | its red control; run against a server whose response differs by one character and require exit 1 |
| `shapes.jsonl` | shapes the console labels |
| `lint.jsonl` | six rules: missing session ID, version conflict, missing initialization, `gmcp.echo`, truncation and returned error. The first three exclude recognized stateless calls. |
| `fixtures/handshake-input.jsonl` | the three frames the stdio dogfood gate pipes in: `initialize`, `notifications/initialized`, `tools/list` |

## The three release gates, by command

`AGENTS.md` names these as the live gates. With `$B` as a release binary:

```sh
$B connectors check mcp                                    # exits 0
$B stdio --profile mcp --log F -- $B mcp < connectors/mcp/fixtures/handshake-input.jsonl
$B run --target <sidecar> --connector mcp --script sidecar-health   # 100%, exit 0
python3 crates/genesis-wiretap/qa/fixtures/parity-server.py 17851 plain &   # P
python3 crates/genesis-wiretap/qa/fixtures/parity-server.py 17852 mutant &  # M, one character
$B compare --a P --b P --connector mcp --requests health-parity          # exit 0
$B compare --a P --b M --connector mcp --requests health-parity-mutant   # exit 1
```

The `run` script asserts `build: release`; a debug binary scores 80% by
design, which is the script telling the truth about what it was pointed at.

The mutant corpus is deliberately identical to the parity corpus: the
mutation belongs to the server under test, not to the request. Point `--b` at
the mutant server and the comparator must exit 1. A `compare` run that never
produces that exit code has proved nothing.
