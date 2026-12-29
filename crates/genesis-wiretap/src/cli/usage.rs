//! The help text.

pub(super) fn print_usage() {
    println!(
        "genesis-wiretap — offline protocol debugger for HTTP/1.1, HTTP/2, WebSocket, GraphQL, gRPC, LLM streams, and MCP"
    );
    println!();
    println!("USAGE:");
    println!(
        "  genesis-wiretap proxy   --upstream URL [--listen PORT] [--log FILE] [--max-body-bytes N] [--open]"
    );
    println!("                          [--stream-log FILE] [--providers LIST] [--harness NAME]");
    println!("                          [--connector ID] [--connectors-dir DIR] [--rules FILE]");
    println!(
        "      Capture proxy. Point any client's base URL at the proxy; live console at /__wiretap/"
    );
    println!("  genesis-wiretap console --log FILE [--listen PORT] [--open] [--follow]");
    println!(
        "                          [--replay-target URL] [--connector ID] [--connectors-dir DIR]"
    );
    println!("      Serve the replay console over an existing or growing capture file");
    println!("  genesis-wiretap workbench --log FILE [--listen PORT] [--follow]");
    println!(
        "                          [--replay-target URL] [--connector ID] [--connectors-dir DIR]"
    );
    println!("      Same workbench as a desktop app window (Chromium app mode when");
    println!("      installed, default browser otherwise)");
    println!("      --connector ID loads the console's wire shapes and lint rules from");
    println!("      connectors/<ID>; without it the console renders no shapes");
    println!("  genesis-wiretap connectors list | show <id> | check <id> | init <id>");
    println!("      4-tier predefined connector library (18 built-in presets + local overrides):");
    println!("      manifest, wire shapes, declarative lint, starter rules, scripts, corpora");
    println!(
        "      [--from ID] [--out DIR] [--connectors-dir DIR] [--json | --format human|plain|json]"
    );
    println!(
        "  genesis-wiretap tail    --log FILE [--follow] [--filter EXPR] [--connector ID|auto]"
    );
    println!("      Print capture events to the terminal with optional connector lint rules");
    println!("  genesis-wiretap compare --a URL --b URL --requests FILE|NAME");
    println!("      Replay request JSONL ({{method,path,headers?,body?}}) at two servers and diff");
    println!("  genesis-wiretap run     --target URL --script FILE|NAME");
    println!("      Scripted sequence with scoring: per-step expectations (status/contains/json),");
    println!("      state carry via save + {{{{var}}}} substitution; requires every step to pass.");
    println!("      A step's sleep_ms delays its request; with no path it only waits");
    println!("      --connector ID resolves --script/--requests as a connector asset name");
    println!("      instead of a path (see `connectors list`); the two forms are exclusive");
    #[cfg(not(feature = "internal-fleet"))]
    println!(
        "  genesis-wiretap replay  --target URL --capture FILE [--format json|jsonl] [--output FILE]"
    );
    println!("      Replay captured HTTP exchanges and optionally persist the test-run report");
    println!("  genesis-wiretap up      --backend genesis|opencode [--port N] [--directory DIR]");
    println!("                          [--db FILE] [--listen PORT] [--log FILE] [--open]");
    println!("                          [--connector ID] [--connectors-dir DIR] [--rules FILE]");
    println!(
        "      One command: start the server, put the capture proxy in front, open the console"
    );
    println!(
        "  genesis-wiretap intercept [--listen PORT] [--log FILE] [--lossless FILE] [--ca-dir DIR]"
    );
    println!("                          [--stream-log FILE] [--providers LIST] [--harness NAME]");
    println!("                          [--open] [--console-port PORT]");
    println!(
        "                          [--rules FILE] [--allow-plain-http | --no-plain-http] [--no-http2]"
    );
    println!("      TLS-intercepting forward proxy (MITM with an ephemeral session CA):");
    println!("      decrypts a harness's outbound HTTPS for capture, prints the trust");
    println!("      contract, and writes the shared CA cert to DIR. Loopback only.");
    println!("      Plain HTTP proxy requests pass through by default; use --no-plain-http");
    println!("      to reject non-CONNECT plain HTTP requests.");
    println!("      --lossless writes a full-fidelity capture (headers verbatim, full");
    println!("      bodies, SSE frames as ordered events) for the API Harness tap.");
    println!("      --stream-log writes passive normalized LLM provider stream events and");
    println!("      summaries without mutating or delaying live wire traffic.");
    println!("  genesis-wiretap trust-env --ca-dir DIR [--proxy-port PORT | --listen PORT]");
    println!(
        "                          [--no-proxy LIST] [--format json|shell] [--harness opencode|genesis-agent|claude]"
    );
    println!(
        "                          [--router-url URL] [--router-proxy-port PORT] [--providers LIST]"
    );
    println!("      Emit the zero-config trust contract (CA path + env vars) for the CA");
    println!("      an intercept created under DIR, as JSON or POSIX `export` shell lines.");
    println!("      With --harness, adds pre-router provider base-URL env overrides and");
    println!("      WirePulse proxy/CA environment diagnostics.");
    println!("  genesis-wiretap exec    [--log FILE] [--lossless FILE] [--stream-log FILE]");
    println!(
        "                          [--harness opencode|genesis-agent|claude] [--router-url URL]"
    );
    println!("                          [--providers LIST] [--ca-dir DIR] [--no-proxy LIST]");
    println!("                          [--label NAME] [--rules FILE]");
    println!("                          [--open] [--console-port PORT]");
    println!("                          [--browser chrome|firefox | --docker]");
    println!(
        "                          [--allow-plain-http | --no-plain-http] [--no-http2] -- <command> [args...]"
    );
    println!("      Run one command through an ephemeral intercept proxy and session CA:");
    println!("      strips GENESIS_WIRETAP_* vars, sets proxy/CA/NO_PROXY env vars,");
    println!("      mirrors the child exit code, and removes temporary CA files on exit.");
    println!("      With --router-url and --harness, also starts a loopback pre-router reverse");
    println!("      proxy and points harness provider base URLs at it before the model router.");
    println!(
        "  genesis-wiretap shell   [--shell PATH] [--log FILE] [--lossless FILE] [--stream-log FILE]"
    );
    println!(
        "                          [--harness opencode|genesis-agent|claude] [--router-url URL]"
    );
    println!(
        "                          [--providers LIST] [--ca-dir DIR] [--no-proxy LIST] [--rules FILE]"
    );
    println!(
        "      Open an interactive terminal ($SHELL) with ephemeral proxy and CA trust active"
    );
    println!("  genesis-wiretap providers list | check [--harness opencode|genesis-agent|claude]");
    println!("                          [--json | --format human|plain|json]");
    println!("      List built-in passive LLM provider stream adapters or run WirePulse");
    println!("      proxy and CA environment diagnostics");
    println!("  genesis-wiretap streams inspect --log FILE [--providers LIST] [--harness NAME]");
    println!("                          [--json | --format human|plain|json]");
    println!("      Analyze a saved WireEvent or lossless JSONL capture through the");
    println!("      built-in provider stream adapters offline");
    println!(
        "  genesis-wiretap export  --log FILE --format har|curl|openapi|jsonl|otlp|mermaid-svg|pdf"
    );
    println!("                          [--out FILE] [--filter EXPR]");
    println!(
        "      Export a capture as HAR 1.2, cURL, OpenAPI 3.1, JSONL, OTLP/JSON, Mermaid SVG, or PDF"
    );
    println!("  genesis-wiretap import  --in FILE --format har --out FILE");
    println!("      Import a HAR 1.2 archive into a WireEvent JSONL capture file");
    #[cfg(feature = "gmcp-sidecar")]
    {
        println!("  genesis-wiretap mcp");
        println!("      MCP server over stdio");
    }
    println!(
        "  genesis-wiretap mcp-call (--url URL | --stdio -- <cmd> [args...]) [--action inspect|tools|call|resources|read|prompts|prompt|oauth]"
    );
    println!(
        "                          [--tool NAME] [--uri URI] [--prompt NAME] [--args JSON] [--bearer-env VAR] [--pretty]"
    );
    println!("      Active MCP 2026 client and RFC 9728/8414 OAuth + session diagnostics");
    println!(
        "  genesis-wiretap mcp-setup --client claude|codex|cursor|vscode [--name ID] [--log FILE]"
    );
    println!("                          [--format json|toml] [-- <server-cmd> [args...]]");
    println!("      Generate ready-to-paste MCP client configuration (read-only)");
    #[cfg(feature = "gmcp-sidecar")]
    {
        println!("  genesis-wiretap sidecar [--host IP] [--listen PORT]");
        println!("      HTTP/OpenAPI sidecar plus MCP Streamable HTTP at /mcp");
        println!("      Tools include start/stop server+proxy, tail, summarize, compare,");
        println!("      run_script, replay_capture, versions, and plugin inspect/run");
    }
    println!("  genesis-wiretap describe [--json | --format json]");
    println!("  genesis-wiretap health [--json | --format json]");
    println!("  genesis-wiretap version [--json | --format json|human|plain]");
    println!("      Machine-readable service registration, readiness, and interface version");
    println!("  genesis-wiretap completions bash|zsh|fish|powershell [--out FILE]");
    println!("      Generate shell completion scripts");
    println!("  genesis-wiretap man [--out FILE]");
    println!("      Generate a man(1) roff manual page");
    println!(
        "  genesis-wiretap doctor [--json] [--env] [--manifest FILE] [--host IP] [--listen PORT]"
    );
    println!("                           [--tls-cert FILE] [--tls-key FILE]");
    #[cfg(not(feature = "internal-fleet"))]
    println!("      Read-only manifest, security, dependency, and listener diagnostics");
    println!("  genesis-wiretap sanitize --capture RAW --output DERIVED");
    println!("                           [--receipt FILE] [--policy FILE]");
    println!("      Derive a bounded deterministic sanitized JSONL capture and receipt");
    #[cfg(feature = "tui")]
    {
        println!(
            "  genesis-wiretap tui     --log FILE [--follow] [--replay-target http://127.0.0.1:PORT]"
        );
        println!("                          | --demo opencode|mcp|acp | --tshark FILE");
        println!("                          [--theme genesis-dark|genesis-light] [--no-color]");
        println!("                          [--no-unicode] [--once [--width N] [--height N]]");
        println!("      Run tui alone to choose an offline demo. / filter, ! errors, ? help.");
        println!(
            "      1 events, 2 routes, 3 conversation, Enter details or sample, : commands, q quit"
        );
        println!("      --once prints one plain frame, 80x24 by default, without a terminal.");
    }
    println!(
        "  genesis-wiretap api     (--log FILE | --demo opencode|mcp|acp | --tshark FILE) [--format openapi]"
    );
    println!("      Print observed routes, statuses and top-level JSON field types as JSON.");
    println!(
        "      --tshark reads HTTP/1 fields TSV, not a packet capture. See the operator guide."
    );
    println!("  genesis-wiretap stdio  [--profile auto|mcp|acp|codex|claude]");
    println!(
        "                           [--log FILE] [--rules FILE] [--console PORT | --no-console] -- <command> [args...]"
    );
    println!(
        "      --no-console disables the HTTP listener. Use with --log for terminal inspection."
    );
    println!("      Tap a newline protocol server (MCP, ACP, Codex app-server, stream-json):");
    println!("      newline JSON passthrough, console URL on stderr, exit code mirrors the child");
    println!("  genesis-wiretap plugin inspect [--timeout-ms N] -- /abs/path/plugin [args...]");
    println!("      Launch a protocol plugin (no shell), handshake, and print its descriptor");
    println!("  genesis-wiretap plugin run --capture FILE [--frames N] [--timeout-ms N]");
    println!("                           -- /abs/path/plugin [args...]");
    println!("      Stream capture frames through a plugin; print observations, diagnostics,");
    println!("      receipt, and policy decisions as JSON; exits nonzero unless complete");
    println!("  genesis-wiretap plugin fixture [--behavior normal|malformed|oversize|hang|");
    println!("                           deaf|crash|wrong-schema|flood]");
    println!("      Built-in reference plugin speaking the v1 contract over stdio");
    println!();
    println!("The console color-codes packet types and status classes. With --connector it also");
    println!("shows wire checks, such as JSON that does not parse or a call before initialize.");
}
