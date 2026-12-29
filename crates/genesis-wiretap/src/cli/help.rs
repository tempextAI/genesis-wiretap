//! Focused per-subcommand help text (kept separate from `usage.rs` so the
//! top-level command table stays exact for the architecture infographic).

use super::CliMode;

pub(super) fn print_mode_help(mode: CliMode) {
    match mode {
        CliMode::Proxy => {
            println!("genesis-wiretap proxy — HTTP/HTTPS reverse capture proxy");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap proxy --upstream URL [--listen PORT] [--host IP]");
            println!("                        [--log FILE] [--max-body-bytes N] [--open]");
            println!(
                "                        [--stream-log FILE] [--providers LIST] [--harness NAME]"
            );
            println!(
                "                        [--connector ID] [--connectors-dir DIR] [--rules FILE]"
            );
            println!("                        [--label NAME]");
            println!();
            println!(
                "Point a browser, Web UI, or reverse proxy (Apache/Nginx) at the listen address."
            );
            println!("Live Web Workbench is served at http://<listen>/__wiretap/.");
        }
        CliMode::Up => {
            println!("genesis-wiretap up — launch backend server behind a capture proxy");
            println!();
            println!("USAGE:");
            println!(
                "  genesis-wiretap up --backend genesis|opencode [--port N] [--directory DIR]"
            );
            println!("                     [--db FILE] [--host IP] [--listen PORT] [--log FILE]");
            println!(
                "                     [--label NAME] [--open] [--connector ID] [--connectors-dir DIR]"
            );
            println!("                     [--rules FILE]");
        }
        CliMode::Console => {
            println!("genesis-wiretap console — serve the Web Workbench over a saved capture");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap console [--log FILE | --capture FILE | FILE]");
            println!("                          [--host IP] [--listen PORT] [--open] [--follow]");
            println!(
                "                          [--replay-target URL] [--connector ID] [--connectors-dir DIR]"
            );
        }
        CliMode::Workbench => {
            println!("genesis-wiretap workbench — open the Web Workbench in app mode");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap workbench [--log FILE | --capture FILE | FILE]");
            println!("                            [--host IP] [--listen PORT] [--follow]");
            println!(
                "                            [--replay-target URL] [--connector ID] [--connectors-dir DIR]"
            );
        }
        CliMode::Intercept => {
            println!("genesis-wiretap intercept — ephemeral-CA TLS MITM forward proxy");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap intercept [--listen PORT] [--host IP] [--ca-dir DIR]");
            println!(
                "                            [--log FILE] [--lossless FILE] [--stream-log FILE]"
            );
            println!(
                "                            [--providers LIST] [--harness NAME] [--label NAME]"
            );
            println!(
                "                            [--rules FILE] [--connector ID] [--connectors-dir DIR]"
            );
            println!("                            [--open] [--console-port PORT]");
            println!(
                "                            [--allow-plain-http | --no-plain-http] [--no-http2]"
            );
            println!();
            println!("When --ca-dir is omitted, Wiretap creates a private ephemeral CA directory");
            println!("and removes it on shutdown. Loopback only.");
        }
        CliMode::TrustEnv => {
            println!("genesis-wiretap trust-env — emit proxy and CA trust environment variables");
            println!();
            println!("USAGE:");
            println!(
                "  genesis-wiretap trust-env --ca-dir DIR [--proxy-port PORT | --listen PORT]"
            );
            println!("                            [--no-proxy LIST] [--format json|shell]");
            println!("                            [--harness opencode|genesis-agent|claude]");
            println!("                            [--router-url URL] [--router-proxy-port PORT]");
            println!("                            [--providers LIST]");
            println!();
            println!(
                "Use `--format shell` with `eval \"$(genesis-wiretap trust-env --format shell ...)\"`."
            );
        }
        CliMode::Exec => {
            println!("genesis-wiretap exec — run one command through an ephemeral intercept proxy");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap exec [--log FILE | --capture FILE] [--lossless FILE]");
            println!(
                "                       [--stream-log FILE] [--harness opencode|genesis-agent|claude]"
            );
            println!("                       [--router-url URL] [--providers LIST] [--ca-dir DIR]");
            println!("                       [--no-proxy LIST] [--label NAME] [--rules FILE]");
            println!("                       [--connector ID] [--connectors-dir DIR]");
            println!("                       [--open] [--console-port PORT]");
            println!("                       [--browser chrome|firefox | --docker]");
            println!("                       [--allow-plain-http | --no-plain-http] [--no-http2]");
            println!("                       -- <command> [args...]");
            println!();
            println!("Pass `--no-proxy \"\"` to capture localhost/127.0.0.1 HTTP clients.");
            println!("With --router-url, pass --harness to select the pre-router env contract.");
        }
        CliMode::Shell => {
            println!(
                "genesis-wiretap shell — interactive terminal with ephemeral proxy and CA trust"
            );
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap shell [--shell PATH] [--log FILE | --capture FILE]");
            println!("                        [--lossless FILE] [--stream-log FILE]");
            println!(
                "                        [--harness opencode|genesis-agent|claude] [--router-url URL]"
            );
            println!("                        [--providers LIST] [--ca-dir DIR] [--no-proxy LIST]");
            println!("                        [--label NAME] [--rules FILE]");
            println!("                        [--connector ID] [--connectors-dir DIR]");
            println!("                        [--allow-plain-http | --no-plain-http] [--no-http2]");
            println!();
            println!(
                "Spawns $SHELL with proxy and CA trust env vars active; Ctrl-C stays inside the shell."
            );
            println!(
                "Exit the shell with `exit` or Ctrl-D to flush logs and clean up the ephemeral CA."
            );
        }
        CliMode::McpSetup => {
            println!(
                "genesis-wiretap mcp-setup — generate ready-to-paste MCP client configuration"
            );
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap mcp-setup --client claude|codex|cursor|vscode");
            println!("                            [--name ID] [--log FILE] [--format json|toml]");
            println!("                            [-- <server-command> [args...]]");
            println!();
            println!(
                "Read-only: prints config to stdout and the target config path hint to stderr."
            );
            println!(
                "Pass `-- <server-cmd>` to wrap any local MCP server through `wiretap stdio`."
            );
        }
        CliMode::Stdio => {
            println!("genesis-wiretap stdio — tap newline JSON-RPC over child stdin/stdout");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap stdio [--profile auto|mcp|acp|codex|claude]");
            println!("                        [--log FILE | --capture FILE] [--rules FILE]");
            println!("                        [--connector ID] [--connectors-dir DIR]");
            println!("                        [--console PORT | --listen PORT | --no-console]");
            println!("                        -- <command> [args...]");
        }
        CliMode::Tail => {
            println!("genesis-wiretap tail — print or follow capture events in the terminal");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap tail [--log FILE | --capture FILE | FILE]");
            println!("                       [--follow] [--filter EXPR] [--connector ID|auto]");
            println!("                       [--connectors-dir DIR]");
        }
        CliMode::Export => {
            println!(
                "genesis-wiretap export — convert a capture to HAR, cURL, OpenAPI, JSONL, OTLP, Mermaid SVG, or PDF"
            );
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap export [--log FILE | --capture FILE | FILE]");
            println!(
                "                         --format har|curl|openapi|jsonl|otlp|mermaid-svg|pdf"
            );
            println!("                         [--out FILE | --output FILE] [--filter EXPR]");
        }
        CliMode::Import => {
            println!("genesis-wiretap import — import a HAR 1.2 archive into WireEvent JSONL");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap import (--in FILE | --capture FILE) --format har");
            println!("                         (--out FILE | --output FILE)");
        }
        CliMode::Compare => {
            println!(
                "genesis-wiretap compare — replay request corpus against two servers and diff"
            );
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap compare --a URL --b URL --requests FILE|NAME");
            println!("                          [--connector ID] [--connectors-dir DIR]");
        }
        CliMode::Run => {
            println!("genesis-wiretap run — execute a scored request script");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap run --target URL --script FILE|NAME");
            println!("                      [--connector ID] [--connectors-dir DIR]");
            println!("                      [--format json|jsonl] [--output FILE | --out FILE]");
        }
        CliMode::Replay => {
            println!("genesis-wiretap replay — replay captured HTTP exchanges against a target");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap replay --target URL (--capture FILE | --log FILE)");
            println!("                         [--format json|jsonl] [--output FILE | --out FILE]");
        }
        CliMode::Doctor => {
            println!("genesis-wiretap doctor — read-only runtime, security, and env diagnostics");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap doctor [--json] [--env] [--manifest FILE]");
            println!("                         [--host IP] [--listen PORT]");
            println!("                         [--tls-cert FILE] [--tls-key FILE]");
        }
        CliMode::Sanitize => {
            println!("genesis-wiretap sanitize — derive a redacted JSONL capture and receipt");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap sanitize (--capture RAW | --log RAW | RAW)");
            println!("                           (--output DERIVED | --out DERIVED)");
            println!("                           [--receipt FILE] [--policy FILE]");
        }
        CliMode::Sidecar => {
            println!("genesis-wiretap sidecar — HTTP/OpenAPI sidecar plus MCP Streamable HTTP");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap sidecar [--host IP] [--listen PORT]");
        }
        CliMode::Tui => {
            println!("genesis-wiretap tui — interactive terminal capture inspector");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap tui [--log FILE | --capture FILE | FILE]");
            println!("                      [--demo opencode|mcp|acp] [--tshark FILE]");
            println!("                      [--follow] [--replay-target URL]");
            println!("                      [--theme genesis-dark|genesis-light] [--no-color]");
            println!("                      [--connector ID] [--connectors-dir DIR]");
            println!("                      [--no-unicode] [--once [--width N] [--height N]]");
        }
        CliMode::Api => {
            println!("genesis-wiretap api — infer observed API routes and JSON schemas");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap api [--log FILE | --capture FILE | FILE]");
            println!("                      [--demo opencode|mcp|acp] [--tshark FILE]");
            println!("                      [--format json|openapi]");
        }
        CliMode::Connectors => {
            println!(
                "genesis-wiretap connectors — inspect, check, and scaffold application connectors"
            );
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap connectors list | show <id> | check <id> | init <id>");
            println!("                             [--from ID] [--out DIR] [--connectors-dir DIR]");
            println!("                             [--json | --format human|plain|json]");
            println!();
            println!(
                "Resolves across WIRETAP_CONNECTORS_DIR, ./connectors, ~/.config/genesis-wiretap/connectors,"
            );
            println!(
                "and 18 built-in presets unless --connectors-dir isolates an explicit directory."
            );
        }
        CliMode::Providers => {
            println!("genesis-wiretap providers — list LLM stream adapters and check env");
            println!();
            println!("USAGE:");
            println!(
                "  genesis-wiretap providers list | check [--harness opencode|genesis-agent|claude]"
            );
            println!("                            [--json | --format human|plain|json]");
        }
        CliMode::Streams => {
            println!("genesis-wiretap streams — analyze passive LLM streams from a capture");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap streams inspect [--log FILE | --capture FILE | FILE]");
            println!("                          [--providers LIST] [--harness NAME]");
            println!("                          [--json | --format human|plain|json]");
        }
        CliMode::Plugin => {
            println!("genesis-wiretap plugin — inspect, run, or test protocol plugins");
            println!();
            println!("USAGE:");
            println!(
                "  genesis-wiretap plugin inspect [--timeout-ms N] -- /abs/path/plugin [args...]"
            );
            println!("  genesis-wiretap plugin run (--capture FILE | --log FILE) [--frames N]");
            println!("                             [--timeout-ms N] -- /abs/path/plugin [args...]");
            println!(
                "  genesis-wiretap plugin fixture [--behavior normal|malformed|oversize|hang|deaf|crash|wrong-schema|flood]"
            );
        }
        CliMode::Describe => {
            println!("genesis-wiretap describe — print machine-readable service descriptor");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap describe [--json | --format json]");
        }
        CliMode::Health => {
            println!("genesis-wiretap health — print machine-readable readiness check");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap health [--json | --format json]");
        }
        CliMode::Version => {
            println!("genesis-wiretap version — print binary and interface version");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap version [--json | --format json|human|plain]");
        }
        CliMode::Mcp => {
            println!("genesis-wiretap mcp — run Wiretap MCP server over stdio");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap mcp");
        }
        CliMode::McpCall => {
            println!("genesis-wiretap mcp-call — active MCP 2026 client and OAuth diagnostics");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap mcp-call (--url URL | --stdio -- <cmd> [args...])");
            println!(
                "                           [--action inspect|tools|call|resources|read|prompts|prompt|oauth]"
            );
            println!("                           [--tool NAME] [--uri URI] [--prompt NAME]");
            println!("                           [--args JSON] [--bearer-env VAR] [--pretty]");
        }
        CliMode::Completions => {
            println!("genesis-wiretap completions — generate shell completion scripts");
            println!();
            println!("USAGE:");
            println!(
                "  genesis-wiretap completions (bash|zsh|fish|powershell | --shell NAME) [--out FILE]"
            );
        }
        CliMode::Man => {
            println!("genesis-wiretap man — generate a man(1) roff manual page");
            println!();
            println!("USAGE:");
            println!("  genesis-wiretap man [--out FILE]");
        }
    }
}
