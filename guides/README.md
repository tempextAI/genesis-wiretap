# Genesis Wiretap Guides

This directory holds operator, SDK, plugin, connector, and contributor guides for Genesis Wiretap.

For a 60-second CLI quickstart and screenshots of every capture mode, start at the [project README](../README.md).
For an interactive feature walkthrough in a browser, open [demo.html](demo.html).

## Reading Paths

Choose the path that matches your goal.

| Role | Start Here | What You Learn |
| --- | --- | --- |
| **Operators and CLI users** | [quickstart-recipes.md](quickstart-recipes.md) -> [connectors-and-rules.md](connectors-and-rules.md) | Everyday recipes for Web UI -> Axum/Tower, Apache, Nginx, local APIs, LLM routers, and MCP; filtering, mocking, and rewriting with `--rules`. |
| **Rust SDK embedders** | [rust-sdk.md](rust-sdk.md) | Embed `genesis-wiretap = "1.1.0"` with zero private dependencies: `WireLog`, `HttpClient`, `SessionCa`, `intercept`, `proxy`, `RuleEngine`, `mcp_client`, `inspect`, `export`, and `sanitize`. |
| **Plugin authors** | [plugin-sdk.md](plugin-sdk.md) | Implement an out-of-process NDJSON analyzer using the v1 protocol contract, emit observations and data-only facets, and test against `plugin fixture`. |
| **Connector and rules authors** | [connectors-and-rules.md](connectors-and-rules.md) | Ship per-application shapes, console lint rules, scored `run` scripts, and `compare` corpora with red controls, plus write declarative `--rules` TOML files. |
| **Contributors** | [developer-architecture.md](developer-architecture.md) | Follow the 4-layer dependency contract, `WireEvent` v1 schema, security and memory invariants, and recipes for new decoders and export formats. |

## Guide Index

- **[quickstart-recipes.md](quickstart-recipes.md)** — Plain-language recipes for Web UI -> Axum/Tower, Apache, Nginx, interactive `shell`, LLM routers, and MCP.
- **[demo.html](demo.html)** — Interactive browser walkthrough of capture modes, filtering, rules, and MCP diagnostics.
- **[rust-sdk.md](rust-sdk.md)** — Rust library API reference and copyable embedding examples for `genesis-wiretap = "1.1.0"`.
- **[plugin-sdk.md](plugin-sdk.md)** — Out-of-process NDJSON plugin contract, schema reference, security limits, and minimal Rust and Python examples.
- **[connectors-and-rules.md](connectors-and-rules.md)** — Connector directory specification (`connectors/<id>/`) and full `--rules rules.toml` reference.
- **[developer-architecture.md](developer-architecture.md)** — Module layers, wire schema specification, security invariants, and contributor recipes.

## Architecture Diagrams

Three standalone SVG diagrams illustrate the system boundaries and data flows.

| Diagram | Scope |
| --- | --- |
| [architecture-layers.svg](../assets/diagrams/architecture-layers.svg) | Four-layer crate architecture (`A -> B -> C -> D`) and downward-only import rules. |
| [capture-pipeline.svg](../assets/diagrams/capture-pipeline.svg) | End-to-end flow from proxy, intercept, and stdio capture through `WireLog`, filtering, export, and sanitization. |
| [mcp-security-boundary.svg](../assets/diagrams/mcp-security-boundary.svg) | Same-origin loopback checks, single-use capability leases, and pinned-`SocketAddr` SSRF protection for active MCP invocations. |

See [developer-architecture.md](developer-architecture.md) for inline views and architectural notes for each diagram.
