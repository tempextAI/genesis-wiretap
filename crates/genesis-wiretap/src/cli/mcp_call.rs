//! Active MCP 2026 CLI invoker (`genesis-wiretap mcp-call`).

use std::collections::BTreeMap;

use genesis_wiretap::mcp_client::{McpAction, McpCallRequest, call_http, call_stdio};
use serde_json::{Map, Value};

const MAX_ARGS_BYTES: usize = genesis_wiretap::contracts::MAX_REQUEST_BYTES;

const VALUE_FLAGS: &[&str] = &[
    "url",
    "action",
    "tool",
    "uri",
    "prompt",
    "args",
    "protocol-version",
    "session-id",
    "bearer-env",
];

const BOOL_FLAGS: &[&str] = &["stdio", "pretty", "help"];

#[derive(Debug, Clone, PartialEq)]
enum McpTarget {
    Http(String),
    Stdio { program: String, args: Vec<String> },
}

#[derive(Debug, Clone, PartialEq)]
struct ParsedMcpCall {
    help: bool,
    target: Option<McpTarget>,
    action: McpAction,
    protocol_version: Option<String>,
    session_id: Option<String>,
    bearer_env: Option<String>,
    pretty: bool,
}

fn parse_mcp_call_args(args: &[String]) -> Result<ParsedMcpCall, String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flag_args, command) = match split {
        Some(at) => (&args[..at], &args[at + 1..]),
        None => (args, [].as_slice()),
    };

    let mut values: BTreeMap<String, String> = BTreeMap::new();
    let mut bools: BTreeMap<String, bool> = BTreeMap::new();
    let mut i = 0usize;
    let max_iters = flag_args.len().saturating_add(1);

    for _ in 0..max_iters {
        if i >= flag_args.len() {
            break;
        }
        let arg = &flag_args[i];
        let Some(name) = arg.strip_prefix("--") else {
            return Err(format!("unexpected positional argument {arg:?}"));
        };
        if let Some((flag, _)) = name.split_once('=')
            && BOOL_FLAGS.contains(&flag)
        {
            return Err(format!("--{flag} does not accept a value"));
        }
        if BOOL_FLAGS.contains(&name) {
            bools.insert(name.to_string(), true);
            i += 1;
            continue;
        }
        let (key, val) = match name.split_once('=') {
            Some((k, v)) => (k, v),
            None => {
                if !VALUE_FLAGS.contains(&name) {
                    return Err(format!("unexpected mcp-call flag --{name}"));
                }
                i += 1;
                let Some(next) = flag_args.get(i) else {
                    return Err(format!("--{name} requires a value"));
                };
                (name, next.as_str())
            }
        };
        if !VALUE_FLAGS.contains(&key) {
            return Err(format!("unexpected mcp-call flag --{key}"));
        }
        if values.contains_key(key) {
            return Err(format!("duplicate --{key}"));
        }
        values.insert(key.to_string(), val.to_string());
        i += 1;
    }

    if bools.contains_key("help") {
        return Ok(ParsedMcpCall {
            help: true,
            target: None,
            action: McpAction::Inspect,
            protocol_version: None,
            session_id: None,
            bearer_env: None,
            pretty: false,
        });
    }

    let target = resolve_target(&values, bools.contains_key("stdio"), command)?;
    let action = resolve_action(&values)?;

    if let Some(env_var) = values.get("bearer-env")
        && env_var.is_empty()
    {
        return Err("--bearer-env must not be empty".to_string());
    }

    Ok(ParsedMcpCall {
        help: false,
        target: Some(target),
        action,
        protocol_version: values.get("protocol-version").cloned(),
        session_id: values.get("session-id").cloned(),
        bearer_env: values.get("bearer-env").cloned(),
        pretty: bools.contains_key("pretty"),
    })
}

fn resolve_target(
    values: &BTreeMap<String, String>,
    use_stdio: bool,
    command: &[String],
) -> Result<McpTarget, String> {
    let url = values.get("url");
    if url.is_some() && use_stdio {
        return Err("choose --url URL or --stdio -- <cmd> [args...], not both".to_string());
    }
    if use_stdio {
        let Some((program, rest)) = command.split_first() else {
            return Err("--stdio requires `-- <cmd> [args...]`".to_string());
        };
        if program.is_empty() {
            return Err("--stdio command must not be empty".to_string());
        }
        return Ok(McpTarget::Stdio {
            program: program.clone(),
            args: rest.to_vec(),
        });
    }
    if !command.is_empty() {
        return Err("trailing `-- <cmd>` requires --stdio".to_string());
    }
    let Some(target_url) = url else {
        return Err("mcp-call requires --url URL or --stdio -- <cmd> [args...]".to_string());
    };
    if target_url.is_empty() {
        return Err("--url must not be empty".to_string());
    }
    Ok(McpTarget::Http(target_url.clone()))
}

fn parse_json_args(raw: Option<&String>) -> Result<Value, String> {
    let Some(text) = raw else {
        return Ok(Value::Object(Map::new()));
    };
    if text.len() > MAX_ARGS_BYTES {
        return Err(format!("--args exceeds the {MAX_ARGS_BYTES} byte limit"));
    }
    let parsed: Value =
        serde_json::from_str(text).map_err(|error| format!("invalid --args JSON: {error}"))?;
    if !parsed.is_object() {
        return Err("--args must be a JSON object".to_string());
    }
    Ok(parsed)
}

enum ActionKind {
    Inspect,
    Tools,
    Call,
    Resources,
    Read,
    Prompts,
    Prompt,
    OAuth,
}

impl ActionKind {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw == "inspect" {
            Ok(Self::Inspect)
        } else if raw == "tools" {
            Ok(Self::Tools)
        } else if raw == "call" {
            Ok(Self::Call)
        } else if raw == "resources" {
            Ok(Self::Resources)
        } else if raw == "read" {
            Ok(Self::Read)
        } else if raw == "prompts" {
            Ok(Self::Prompts)
        } else if raw == "prompt" {
            Ok(Self::Prompt)
        } else if raw == "oauth" {
            Ok(Self::OAuth)
        } else {
            Err(format!(
                "unknown --action {raw:?}; expected inspect, tools, call, resources, read, prompts, prompt, or oauth"
            ))
        }
    }
}

fn resolve_action(values: &BTreeMap<String, String>) -> Result<McpAction, String> {
    let raw = values
        .get("action")
        .map(String::as_str)
        .unwrap_or("inspect");
    match ActionKind::parse(raw)? {
        ActionKind::Inspect => Ok(McpAction::Inspect),
        ActionKind::Tools => Ok(McpAction::ListTools),
        ActionKind::Call => {
            let name = values
                .get("tool")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "--tool NAME is required for --action call".to_string())?;
            let arguments = parse_json_args(values.get("args"))?;
            Ok(McpAction::CallTool {
                name: name.clone(),
                arguments,
            })
        }
        ActionKind::Resources => Ok(McpAction::ListResources),
        ActionKind::Read => {
            let uri = values
                .get("uri")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "--uri URI is required for --action read".to_string())?;
            Ok(McpAction::ReadResource { uri: uri.clone() })
        }
        ActionKind::Prompts => Ok(McpAction::ListPrompts),
        ActionKind::Prompt => {
            let name = values
                .get("prompt")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "--prompt NAME is required for --action prompt".to_string())?;
            let arguments = parse_json_args(values.get("args"))?;
            Ok(McpAction::GetPrompt {
                name: name.clone(),
                arguments,
            })
        }
        ActionKind::OAuth => Ok(McpAction::DiagnoseOAuth),
    }
}

fn read_bearer_from_env(var_name: Option<&str>) -> Result<Option<String>, String> {
    let Some(name) = var_name else {
        return Ok(None);
    };
    let value = std::env::var(name).map_err(|error| {
        format!("environment variable {name:?} for --bearer-env could not be read: {error}")
    })?;
    if value.is_empty() {
        return Err(format!(
            "environment variable {name:?} for --bearer-env is empty"
        ));
    }
    Ok(Some(value))
}

fn print_mcp_call_usage() {
    println!(
        "Usage:\n  \
         genesis-wiretap mcp-call --url URL [--action inspect|tools|call|resources|read|prompts|prompt|oauth] \
         [--tool NAME] [--uri URI] [--prompt NAME] [--args JSON] [--protocol-version VER] \
         [--session-id ID] [--bearer-env ENV_VAR] [--pretty]\n  \
         genesis-wiretap mcp-call --stdio [--action inspect|tools|call|resources|read|prompts|prompt] \
         [--tool NAME] [--uri URI] [--prompt NAME] [--args JSON] [--protocol-version VER] [--pretty] -- <cmd> [args...]"
    );
}

/// Entrypoint dispatched before generic flag parsing because `--stdio -- <cmd>`
/// forwards remaining arguments verbatim to the child process.
pub(crate) async fn mcp_call_command(args: &[String]) -> ! {
    let parsed = match parse_mcp_call_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("genesis-wiretap: {error}");
            std::process::exit(2);
        }
    };
    if parsed.help {
        print_mcp_call_usage();
        std::process::exit(0);
    }
    match execute_parsed_mcp_call(parsed).await {
        Ok(()) => std::process::exit(0),
        Err(error) => {
            eprintln!("genesis-wiretap: {error}");
            std::process::exit(1);
        }
    }
}

async fn execute_parsed_mcp_call(parsed: ParsedMcpCall) -> Result<(), String> {
    let Some(target) = parsed.target else {
        return Err("missing MCP target".to_string());
    };
    let bearer_token = read_bearer_from_env(parsed.bearer_env.as_deref())?;

    let result = match target {
        McpTarget::Http(target_url) => {
            call_http(McpCallRequest {
                target_url,
                protocol_version: parsed.protocol_version,
                session_id: parsed.session_id,
                bearer_token,
                action: parsed.action,
            })
            .await
        }
        McpTarget::Stdio { program, args } => {
            if bearer_token.is_some() {
                return Err("--bearer-env is only supported with --url".to_string());
            }
            call_stdio(
                &program,
                &args,
                parsed.protocol_version.as_deref(),
                parsed.action,
            )
            .await
        }
    };

    let output = if parsed.pretty {
        serde_json::to_string_pretty(&result)
    } else {
        serde_json::to_string(&result)
    }
    .map_err(|error| format!("serialize mcp-call result: {error}"))?;
    println!("{output}");

    if result.ok {
        Ok(())
    } else {
        Err(result
            .error
            .unwrap_or_else(|| "mcp-call failed".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_http_and_stdio_actions_strictly() -> TestResult {
        let http = parse_mcp_call_args(&vec_s(&[
            "--url",
            "http://127.0.0.1:4096/mcp",
            "--action",
            "call",
            "--tool",
            "gmcp.echo",
            "--args",
            "{\"message\":\"hello\"}",
            "--protocol-version",
            "2026-07-28",
            "--session-id",
            "s-1",
            "--bearer-env",
            "MY_TOKEN",
            "--pretty",
        ]))?;
        assert_eq!(
            http.target,
            Some(McpTarget::Http("http://127.0.0.1:4096/mcp".to_string()))
        );
        assert_eq!(
            http.action,
            McpAction::CallTool {
                name: "gmcp.echo".to_string(),
                arguments: serde_json::json!({"message": "hello"}),
            }
        );
        assert!(http.pretty);

        let stdio = parse_mcp_call_args(&vec_s(&[
            "--stdio",
            "--action",
            "tools",
            "--",
            "my-server",
            "--flag",
            "val",
        ]))?;
        assert_eq!(
            stdio.target,
            Some(McpTarget::Stdio {
                program: "my-server".to_string(),
                args: vec_s(&["--flag", "val"]),
            })
        );
        assert_eq!(stdio.action, McpAction::ListTools);

        let oauth = parse_mcp_call_args(&vec_s(&[
            "--url",
            "http://127.0.0.1:4096/mcp",
            "--action",
            "oauth",
        ]))?;
        assert_eq!(oauth.action, McpAction::DiagnoseOAuth);
        Ok(())
    }

    #[test]
    fn rejects_unknown_flags_missing_target_and_bad_args_json() -> TestResult {
        assert!(parse_mcp_call_args(&vec_s(&["--bogus", "1"])).is_err());
        assert!(parse_mcp_call_args(&vec_s(&["--action", "inspect"])).is_err());
        assert!(
            parse_mcp_call_args(&vec_s(&[
                "--url",
                "http://127.0.0.1:1/mcp",
                "--stdio",
                "--",
                "cmd"
            ]))
            .is_err()
        );
        assert!(parse_mcp_call_args(&vec_s(&["--stdio"])).is_err());
        assert!(
            parse_mcp_call_args(&vec_s(&[
                "--url",
                "http://127.0.0.1:1/mcp",
                "--action",
                "call"
            ]))
            .is_err()
        );
        assert!(
            parse_mcp_call_args(&vec_s(&[
                "--url",
                "http://127.0.0.1:1/mcp",
                "--action",
                "call",
                "--tool",
                "x",
                "--args",
                "not-json"
            ]))
            .is_err()
        );
        assert!(
            parse_mcp_call_args(&vec_s(&[
                "--url",
                "http://127.0.0.1:1/mcp",
                "--action",
                "call",
                "--tool",
                "x",
                "--args",
                "[1,2,3]"
            ]))
            .is_err()
        );
        assert!(
            parse_mcp_call_args(&vec_s(&[
                "--url",
                "http://127.0.0.1:1/mcp",
                "--pretty=true"
            ]))
            .is_err()
        );
        assert!(read_bearer_from_env(Some("WIRETAP_UNSET_TOKEN_TEST_XYZ")).is_err());
        Ok(())
    }
}
