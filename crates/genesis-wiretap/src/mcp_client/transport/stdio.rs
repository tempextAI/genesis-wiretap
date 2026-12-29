//! CLI-only stdio MCP 2026 transport with stripped Wiretap environment and bounded I/O.

use std::process::Stdio;
use std::time::{Duration, Instant as StdInstant};

use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{Instant, timeout, timeout_at};

use crate::bounded_io::{BoundedLine, LineOverflowPolicy, read_bounded_line};
use crate::contracts::REQUEST_TIMEOUT_MS;

use super::super::{
    DEFAULT_MCP_PROTOCOL_VERSION, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINES, McpAction,
    McpCallResult,
};
use super::{ConnDriver, action_to_rpc};

const MAX_STDERR_BYTES: usize = 64 * 1024;

/// CLI-only stdio MCP client. Strips `GENESIS_WIRETAP_*` env vars, uses
/// `kill_on_drop(true)`, and bounds all stdout/stderr reads and waits.
pub(crate) async fn execute_stdio_action(
    program: &str,
    args: &[String],
    protocol_version: Option<&str>,
    action: McpAction,
) -> McpCallResult {
    let started = StdInstant::now();
    let action_name = action.as_str().to_string();
    let requested_version = protocol_version
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION)
        .to_string();

    if matches!(action, McpAction::DiagnoseOAuth) {
        return McpCallResult::failure(
            action_name,
            None,
            Some(requested_version),
            None,
            "OAuth diagnostics require an HTTP or HTTPS target URL".to_string(),
            started,
        );
    }

    let deadline = Instant::now() + Duration::from_millis(REQUEST_TIMEOUT_MS);
    let mut cmd = Command::new(program);
    crate::child_io::strip_wiretap_env_tokio(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            return McpCallResult::failure(
                action_name,
                None,
                Some(requested_version),
                None,
                format!("spawn stdio MCP server {program:?}: {error}"),
                started,
            );
        }
    };

    let outcome = run_stdio_session(&mut child, requested_version.clone(), action, deadline).await;
    if let Err(err) = child.start_kill()
        && err.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("wiretap mcp-client: failed to terminate stdio MCP server: {err}");
    }
    match timeout(Duration::from_secs(2), child.wait()).await {
        Ok(Ok(_status)) => {}
        Ok(Err(err)) => eprintln!("wiretap mcp-client: stdio MCP wait error: {err}"),
        Err(_elapsed) => eprintln!("wiretap mcp-client: stdio MCP server did not exit within 2s"),
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match outcome {
        Ok((negotiated, result)) => {
            let rpc_err = result.get("error").map(ToString::to_string);
            McpCallResult {
                ok: rpc_err.is_none(),
                status: None,
                protocol_version: Some(negotiated),
                session_id: None,
                action: action_name,
                result,
                diagnostics: None,
                elapsed_ms,
                error: rpc_err,
            }
        }
        Err(error) => McpCallResult {
            ok: false,
            status: None,
            protocol_version: Some(requested_version),
            session_id: None,
            action: action_name,
            result: Value::Null,
            diagnostics: None,
            elapsed_ms,
            error: Some(error),
        },
    }
}

struct StdioPipes {
    stdin: tokio::process::ChildStdin,
    reader: BufReader<tokio::process::ChildStdout>,
    _stderr_drain: ConnDriver,
    next_id: u64,
}

impl StdioPipes {
    fn open(child: &mut tokio::process::Child) -> Result<Self, String> {
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "stdio child stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "stdio child stdout unavailable".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "stdio child stderr unavailable".to_string())?;
        let _stderr_drain = ConnDriver(tokio::spawn(async move {
            if let Err(err) = crate::child_io::read_bounded_pipe(stderr, MAX_STDERR_BYTES).await {
                eprintln!("wiretap mcp-client: stdio stderr drain error: {err}");
            }
        }));
        Ok(Self {
            stdin,
            reader: BufReader::new(stdout),
            _stderr_drain,
            next_id: 1,
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }
}

async fn run_stdio_session(
    child: &mut tokio::process::Child,
    mut protocol_version: String,
    action: McpAction,
    deadline: Instant,
) -> Result<(String, Value), String> {
    let mut pipes = StdioPipes::open(child)?;
    let init_id = pipes.alloc_id();
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": "genesis-wiretap",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    });
    let init_resp = stdio_rpc_call(
        &mut pipes.stdin,
        &mut pipes.reader,
        &init_req,
        init_id,
        deadline,
    )
    .await?;
    if let Some(err) = init_resp.get("error") {
        return Err(format!("stdio initialize failed: {err}"));
    }
    if let Some(ver) = init_resp
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
        && !ver.is_empty()
    {
        protocol_version = ver.to_string();
    }
    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    });
    write_stdio_json(&mut pipes.stdin, &initialized, deadline).await?;

    if matches!(action, McpAction::Inspect) {
        return run_stdio_inspect(&mut pipes, protocol_version, &init_resp, deadline).await;
    }

    let (method, params) = action_to_rpc(&action)?;
    let call_id = pipes.alloc_id();
    let frame = json!({
        "jsonrpc": "2.0",
        "id": call_id,
        "method": method,
        "params": params,
    });
    let resp = stdio_rpc_call(
        &mut pipes.stdin,
        &mut pipes.reader,
        &frame,
        call_id,
        deadline,
    )
    .await?;
    Ok((protocol_version, resp))
}

async fn run_stdio_inspect(
    pipes: &mut StdioPipes,
    protocol_version: String,
    init_resp: &Value,
    deadline: Instant,
) -> Result<(String, Value), String> {
    let tools = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "tools/list",
        "tools",
        deadline,
    )
    .await?;
    let resources = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "resources/list",
        "resources",
        deadline,
    )
    .await?;
    let prompts = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "prompts/list",
        "prompts",
        deadline,
    )
    .await?;
    let init_result = init_resp.get("result").cloned().unwrap_or(Value::Null);
    Ok((
        protocol_version.clone(),
        json!({
            "protocolVersion": protocol_version,
            "serverInfo": init_result.get("serverInfo").cloned().unwrap_or(Value::Null),
            "capabilities": init_result.get("capabilities").cloned().unwrap_or(Value::Null),
            "sessionId": Value::Null,
            "tools": tools,
            "resources": resources,
            "prompts": prompts,
        }),
    ))
}

async fn stdio_list_optional(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    next_id: &mut u64,
    method: &str,
    key: &str,
    deadline: Instant,
) -> Result<Value, String> {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let frame = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": {},
    });
    let resp = stdio_rpc_call(stdin, reader, &frame, id, deadline).await?;
    if let Some(err) = resp.get("error") {
        if err.get("code").and_then(Value::as_i64) == Some(-32601) {
            return Ok(Value::Array(Vec::new()));
        }
        return Err(format!("{method} failed: {err}"));
    }
    Ok(resp
        .get("result")
        .and_then(|r| r.get(key))
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new())))
}

async fn write_stdio_json(
    stdin: &mut tokio::process::ChildStdin,
    frame: &Value,
    deadline: Instant,
) -> Result<(), String> {
    let mut line =
        serde_json::to_vec(frame).map_err(|error| format!("encode stdio JSON-RPC: {error}"))?;
    line.push(b'\n');
    timeout_at(deadline, stdin.write_all(&line))
        .await
        .map_err(|elapsed| format!("stdio write timed out ({elapsed})"))?
        .map_err(|error| format!("stdio write failed: {error}"))?;
    timeout_at(deadline, stdin.flush())
        .await
        .map_err(|elapsed| format!("stdio flush timed out ({elapsed})"))?
        .map_err(|error| format!("stdio flush failed: {error}"))?;
    Ok(())
}

async fn stdio_rpc_call(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    frame: &Value,
    expected_id: u64,
    deadline: Instant,
) -> Result<Value, String> {
    write_stdio_json(stdin, frame, deadline).await?;
    for _ in 0..MAX_MCP_STDIO_LINES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("stdio MCP response timed out".to_string());
        }
        let line = read_bounded_line(
            reader,
            MAX_MCP_RESPONSE_BYTES,
            LineOverflowPolicy::FailFast,
            Some(remaining),
        )
        .await
        .map_err(|error| format!("read stdio MCP response: {error}"))?;
        match line {
            BoundedLine::Eof => return Err("stdio MCP server exited before replying".to_string()),
            BoundedLine::Oversized { .. } => {
                return Err(format!(
                    "stdio MCP response exceeded {MAX_MCP_RESPONSE_BYTES} byte limit"
                ));
            }
            BoundedLine::Line { data, .. } => {
                let text = std::str::from_utf8(&data)
                    .map_err(|error| format!("stdio MCP line is not UTF-8: {error}"))?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
                    return Ok(value);
                }
            }
        }
    }
    Err(format!(
        "stdio MCP server exceeded {MAX_MCP_STDIO_LINES} lines without matching response id"
    ))
}
