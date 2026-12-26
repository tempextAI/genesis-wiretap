# Agent Client Protocol (ACP) over stdio

2026-12-21

From the repository root, check the connector and inspect a synthetic session:

```sh
genesis-wiretap connectors check acp
genesis-wiretap api --demo acp
genesis-wiretap tui --demo acp
```

The agent sends `session/update` notifications while the prompt is open.
It asks the client for permission, receives a choice, then finishes the turn.
The demo starts no agent or MCP server.

To load the connector rules in the console, use the same wire events:

```sh
genesis-wiretap console --connector acp --log crates/genesis-wiretap/qa/fixtures/acp-session.jsonl
```

For a live capture, configure the client to launch
`genesis-wiretap stdio --profile acp --log session.jsonl -- YOUR_AGENT`.
Replace `YOUR_AGENT` with the agent command and its arguments. Keep logs private.

`shapes.jsonl` describes both directions. Console lint checks agent replies only.
Use the TUI to inspect client permission replies. ACP shows MCP configuration,
not the underlying MCP exchanges.
