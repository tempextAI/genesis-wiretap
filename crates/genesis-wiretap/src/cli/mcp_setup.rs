//! Read-only MCP client configuration generator (`genesis-wiretap mcp-setup`).
//!
//! Generates ready-to-paste MCP client snippets for Claude, Codex, Cursor,
//! and VS Code without mutating user dotfiles.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum McpClientKind {
    Claude,
    Codex,
    Cursor,
    Vscode,
}

impl McpClientKind {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude-desktop" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "cursor" => Ok(Self::Cursor),
            "vscode" | "vs-code" => Ok(Self::Vscode),
            other => Err(format!(
                "unsupported --client {other:?}: expected claude | codex | cursor | vscode"
            )),
        }
    }

    fn default_format(self) -> &'static str {
        match self {
            Self::Codex => "toml",
            Self::Claude | Self::Cursor | Self::Vscode => "json",
        }
    }

    fn config_path_hint(self) -> &'static str {
        match self {
            Self::Claude => "~/.claude.json (or project .mcp.json)",
            Self::Codex => "~/.codex/config.toml",
            Self::Cursor => "~/.cursor/mcp.json (or project .cursor/mcp.json)",
            Self::Vscode => ".vscode/mcp.json",
        }
    }
}

pub(super) const MCP_SETUP_FLAGS: &[&str] = &["client", "name", "log", "format", "help"];

fn reject_control_bytes(field: &str, value: &str) -> Result<(), String> {
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_server_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("--name must be 1..=64 ASCII characters".to_string());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid --name {name:?}: use only letters, digits, '-', '_', or '.'"
        ));
    }
    Ok(())
}

fn parse_mcp_setup_args(args: &[String]) -> Result<(Flags, Vec<String>), String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flag_args, server_cmd) = match split {
        Some(at) => (&args[..at], args[at + 1..].to_vec()),
        None => (args, Vec::new()),
    };
    let flags = Flags::parse_with_unique(flag_args, &["client", "name", "log", "format"])?;
    flags.ensure_only("mcp-setup", MCP_SETUP_FLAGS)?;
    if flags.has("help") {
        return Ok((flags, server_cmd));
    }
    if split.is_some() && server_cmd.is_empty() {
        return Err("mcp-setup: `--` requires a server command after it".to_string());
    }
    if let Some(log) = flags.get("log") {
        if log.is_empty() {
            return Err("--log must not be empty".to_string());
        }
        if log.len() > 4096 {
            return Err("--log exceeds the 4096 byte limit".to_string());
        }
        reject_control_bytes("--log", log)?;
        if server_cmd.is_empty() {
            return Err(
                "mcp-setup: --log applies only when wrapping a server with `-- <server-cmd>`"
                    .to_string(),
            );
        }
    }
    for arg in &server_cmd {
        reject_control_bytes("server command", arg)?;
    }
    Ok((flags, server_cmd))
}

fn render_mcp_setup_snippet(
    client: McpClientKind,
    server_name: &str,
    format: &str,
    command: &str,
    cmd_args: &[String],
) -> Result<String, String> {
    match format {
        "json" => {
            let entry = serde_json::json!({
                "command": command,
                "args": cmd_args
            });
            let root = match client {
                McpClientKind::Vscode => serde_json::json!({
                    "servers": {
                        server_name: {
                            "type": "stdio",
                            "command": command,
                            "args": cmd_args
                        }
                    }
                }),
                McpClientKind::Claude | McpClientKind::Cursor | McpClientKind::Codex => {
                    serde_json::json!({
                        "mcpServers": {
                            server_name: entry
                        }
                    })
                }
            };
            serde_json::to_string_pretty(&root).map_err(|e| e.to_string())
        }
        "toml" => {
            let mut quoted_args = Vec::with_capacity(cmd_args.len());
            for arg in cmd_args {
                quoted_args.push(serde_json::to_string(arg).map_err(|e| e.to_string())?);
            }
            let quoted_cmd = serde_json::to_string(command).map_err(|e| e.to_string())?;
            let quoted_name = serde_json::to_string(server_name).map_err(|e| e.to_string())?;
            Ok(format!(
                "[mcp_servers.{quoted_name}]\ncommand = {quoted_cmd}\nargs = [{}]\n",
                quoted_args.join(", ")
            ))
        }
        other => Err(format!(
            "unsupported --format {other:?}: expected json | toml"
        )),
    }
}

pub(super) fn mcp_setup_command(args: &[String]) -> ! {
    let (flags, server_cmd) = checked(parse_mcp_setup_args(args));
    if flags.has("help") {
        print_mode_help(CliMode::McpSetup);
        std::process::exit(0);
    }
    match run_mcp_setup(&flags, &server_cmd) {
        Ok((rendered, hint)) => {
            eprintln!("genesis-wiretap mcp-setup: paste into {hint}");
            #[cfg(not(feature = "gmcp-sidecar"))]
            if server_cmd.is_empty() {
                eprintln!(
                    "note: this binary was built without `gmcp-sidecar`; pass `-- <server-cmd>` to tap any local MCP server over stdio."
                );
            }
            println!("{rendered}");
            std::process::exit(0);
        }
        Err(error) => exit_error(2, &error),
    }
}

fn run_mcp_setup(flags: &Flags, server_cmd: &[String]) -> Result<(String, &'static str), String> {
    let client = McpClientKind::parse(flags.require("client")?)?;
    let name = flags.get("name").unwrap_or("wiretap");
    validate_server_name(name)?;
    let format = flags
        .get("format")
        .unwrap_or_else(|| client.default_format());
    let mut cmd_args: Vec<String> = Vec::new();
    if server_cmd.is_empty() {
        cmd_args.push("mcp".to_string());
    } else {
        cmd_args.push("stdio".to_string());
        cmd_args.push("--profile".to_string());
        cmd_args.push("mcp".to_string());
        if let Some(log) = flags.get("log") {
            cmd_args.push("--log".to_string());
            cmd_args.push(log.to_string());
        }
        cmd_args.push("--no-console".to_string());
        cmd_args.push("--".to_string());
        cmd_args.extend(server_cmd.iter().cloned());
    }
    let rendered = render_mcp_setup_snippet(client, name, format, "genesis-wiretap", &cmd_args)?;
    Ok((rendered, client.config_path_hint()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_setup_generates_valid_json_and_toml_for_all_clients() -> Result<(), String> {
        let claude_args = ["--client", "claude"].map(str::to_string);
        let (flags, cmd) = parse_mcp_setup_args(&claude_args)?;
        let (out, hint) = run_mcp_setup(&flags, &cmd)?;
        let parsed: serde_json::Value =
            serde_json::from_str(&out).map_err(|e| format!("json: {e}"))?;
        assert_eq!(
            parsed["mcpServers"]["wiretap"]["command"],
            "genesis-wiretap"
        );
        assert_eq!(parsed["mcpServers"]["wiretap"]["args"][0], "mcp");
        assert!(parsed["mcpServers"]["wiretap"].get("env").is_none());
        assert!(hint.contains(".claude.json"));

        let vscode_args = [
            "--client",
            "vscode",
            "--name",
            "my-mcp",
            "--log",
            "mcp.jsonl",
            "--",
            "npx",
            "-y",
            "demo-mcp",
        ]
        .map(str::to_string);
        let (flags, cmd) = parse_mcp_setup_args(&vscode_args)?;
        let (out, _) = run_mcp_setup(&flags, &cmd)?;
        let parsed: serde_json::Value =
            serde_json::from_str(&out).map_err(|e| format!("json: {e}"))?;
        assert_eq!(parsed["servers"]["my-mcp"]["type"], "stdio");
        assert_eq!(parsed["servers"]["my-mcp"]["args"][0], "stdio");
        assert_eq!(parsed["servers"]["my-mcp"]["args"][4], "mcp.jsonl");

        let codex_args = ["--client", "codex", "--", "my-server"].map(str::to_string);
        let (flags, cmd) = parse_mcp_setup_args(&codex_args)?;
        let (out, hint) = run_mcp_setup(&flags, &cmd)?;
        assert!(out.contains("[mcp_servers.\"wiretap\"]"));
        assert!(out.contains("\"my-server\""));
        assert!(hint.contains(".codex/config.toml"));
        Ok(())
    }

    #[test]
    fn mcp_setup_rejects_bad_client_name_orphan_log_empty_dash_and_control_chars() {
        let bad_client = ["--client", "unknown"].map(str::to_string);
        let (flags, cmd) = parse_mcp_setup_args(&bad_client).unwrap_or_else(|_| unreachable!());
        assert!(run_mcp_setup(&flags, &cmd).is_err());

        let bad_name = ["--client", "claude", "--name", "bad/name"].map(str::to_string);
        let (flags, cmd) = parse_mcp_setup_args(&bad_name).unwrap_or_else(|_| unreachable!());
        assert!(run_mcp_setup(&flags, &cmd).is_err());

        let orphan_log = ["--client", "claude", "--log", "mcp.jsonl"].map(str::to_string);
        assert!(parse_mcp_setup_args(&orphan_log).is_err());

        let empty_dash = ["--client", "claude", "--"].map(str::to_string);
        assert!(parse_mcp_setup_args(&empty_dash).is_err());

        let del_char = ["--client", "codex", "--", "srv\x7fname"].map(str::to_string);
        assert!(parse_mcp_setup_args(&del_char).is_err());
    }
}
