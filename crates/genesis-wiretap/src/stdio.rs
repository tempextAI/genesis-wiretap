//! Stdio JSON-RPC tap: `genesis-wiretap stdio [flags] -- <command> [args…]`.
//!
//! Sits between a PARENT (the harness/SDK that spawned us) and a CHILD (the
//! real stdio server) and forwards newline-delimited messages while
//! logging every message as wire events. This extends the console, lint, and
//! log tooling to newline-delimited JSON-RPC and typed-message surfaces:
//! MCP (harness↔tool servers), ACP (Zed's Agent Client Protocol),
//! Codex CLI's app-server/proto mode, and Claude Agent SDK `stream-json`.
//!
//! Framing: newline-delimited JSON (one message per line) — what all four
//! protocols above speak. LSP-style `Content-Length` framing is detected but
//! is not byte-faithful because this adapter normalizes line endings to LF.
//!
//! Direction mapping onto the shared schema:
//! - parent→child line with `method`        → `request` (side "client";
//!   `path` = the JSON-RPC method, `id` pairs via the JSON-RPC id)
//! - child→parent line with `result`/`error`→ `response` (side "server";
//!   status 200 for result, 500 for error — a documented semantic mapping)
//! - child→parent line with `method`        → server-initiated `request`
//!   (side "server"; ACP and MCP sampling both do this)
//! - non-JSON lines                         → forwarded with normalized LF, logged as
//!   notes (bounded)
//! - child stderr                           → forwarded line-wise to parent stderr and
//!   teed as notes (bounded)
//!
//! stdout is SACRED (it carries the protocol): the console URL and all tap
//! banners go to stderr. Exit code mirrors the child's if forwarding and capture succeed.

mod events;
mod frames;
mod pairing;
mod profile;

use events::*;
use frames::*;
use pairing::*;
use profile::*;
pub use profile::{StdioProfile, profile_contracts};

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::contracts::{MAX_CONCURRENCY, MAX_RESPONSE_BYTES};
use crate::log::{WireEvent, WireLog, truncation_marker};
use crate::rules::{McpRuleAction, RuleEngine};

const NOTE_BOUND: usize = 4096;
const MAX_OUTSTANDING_REQUESTS: usize = MAX_CONCURRENCY;

/// The tap's console surface: the shared page and bounded log route, plus the
/// live Lagged-tolerant feed. It holds no captured HTTP requests, so replay
/// answers 501 rather than pretending to replay over stdout.
fn console_router_with_options(
    log: Arc<WireLog>,
    log_path: Option<String>,
    sanitizer: Option<crate::proxy::SanitizeLogFn>,
    console_assets: Option<&crate::connectors::ConsoleAssets>,
) -> axum::Router {
    let mut router = crate::proxy::ConsoleRouter::new(crate::proxy::console_html(console_assets))
        .with_log(log_path, "tap started without --log")
        .with_feed(log)
        .with_replay(crate::proxy::ReplayRoute::Unavailable(
            "replay needs a live proxy capture; the stdio tap has no captured HTTP requests",
        ));
    if let Some(sanitizer) = sanitizer {
        router = router.with_sanitizer(sanitizer);
    }
    router.router()
}

#[cfg(test)]
fn console_router(log: Arc<WireLog>, log_path: Option<String>) -> axum::Router {
    console_router_with_options(log, log_path, None, None)
}

pub struct StdioTapConfig {
    pub command: Vec<String>,
    pub log_path: Option<String>,
    pub console_port: Option<u16>,
}

#[derive(Clone, Copy)]
enum TapStream {
    Client,
    Server,
    Stderr,
}

impl TapStream {
    fn side(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
            Self::Stderr => "stderr",
        }
    }

    fn raw_note(self, len: usize) -> String {
        match self {
            Self::Stderr => format!("[stderr] non-UTF-8 line forwarded verbatim ({len} bytes)"),
            Self::Client | Self::Server => format!(
                "[{}] non-UTF-8 stdio frame preserved and forwarded ({len} bytes, not parsed)",
                self.side()
            ),
        }
    }

    fn oversized_note(self, streamed: &std::io::Result<u64>) -> String {
        match (self, streamed) {
            (Self::Stderr, Ok(total)) => format!(
                "[stderr] long line forwarded verbatim ({total} bytes, note limit {NOTE_BOUND} bytes)"
            ),
            (Self::Stderr, Err(error)) => format!("[stderr] long line forwarding failed: {error}"),
            (_, Ok(total)) => format!(
                "[{}] oversized stdio frame streamed through verbatim ({total} bytes, log limit {MAX_RESPONSE_BYTES} bytes, not parsed)",
                self.side()
            ),
            (_, Err(error)) => format!(
                "[{}] oversized stdio frame forwarding failed: {error}",
                self.side()
            ),
        }
    }
}

struct StdioTap {
    log: Arc<WireLog>,
    pairing: Pairing,
    profiles: ProfileState,
    rules: Option<Arc<RuleEngine>>,
}

impl StdioTap {
    #[cfg(test)]
    fn new(log: Arc<WireLog>, profile: StdioProfile) -> Self {
        Self::with_rules(log, profile, None)
    }

    fn with_rules(
        log: Arc<WireLog>,
        profile: StdioProfile,
        rules: Option<Arc<RuleEngine>>,
    ) -> Self {
        Self {
            log,
            pairing: Pairing::new(),
            profiles: ProfileState::new(profile),
            rules,
        }
    }

    fn note(&self, text: String) {
        self.log.emit(&WireEvent::Note {
            seq: self.log.next_seq(),
            t: self.log.now_ms(),
            text,
        });
    }

    /// Forward until EOF or a broken pipe. Parse only bounded UTF-8 protocol lines, never stderr.
    async fn forward(
        &self,
        stream: TapStream,
        input: impl AsyncRead + Unpin,
        mut output: impl AsyncWrite + Unpin,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(input);
        let limit = match stream {
            TapStream::Client | TapStream::Server => MAX_RESPONSE_BYTES,
            TapStream::Stderr => NOTE_BOUND,
        };
        while let Some(frame) = read_bounded_line(&mut reader, limit).await? {
            let bytes = match frame {
                InputLine::Line(line) => {
                    match stream {
                        TapStream::Stderr => self.note(format!("[stderr] {}", bounded(&line))),
                        TapStream::Client | TapStream::Server => log_line(
                            &self.log,
                            &self.pairing,
                            &self.profiles,
                            &line,
                            matches!(stream, TapStream::Client),
                        ),
                    }
                    line.into_bytes()
                }
                InputLine::Raw(bytes) => {
                    self.note(stream.raw_note(bytes.len()));
                    bytes
                }
                InputLine::Oversized(prefix) => {
                    let streamed = stream_remainder(&mut reader, &mut output, &prefix).await;
                    self.note(stream.oversized_note(&streamed));
                    streamed?;
                    // stream_remainder already wrote the delimiter and flushed.
                    continue;
                }
            };
            output.write_all(&bytes).await?;
            output.write_all(b"\n").await?;
            output.flush().await?;
        }
        Ok(())
    }

    /// Forward client-to-child frames while evaluating optional MCP rules.
    /// Mocked or aborted requests answer directly on `parent_stdout` without
    /// reaching `child_stdin`.
    async fn forward_client<W: AsyncWrite + Unpin>(
        &self,
        input: impl AsyncRead + Unpin,
        mut child_stdin: impl AsyncWrite + Unpin,
        parent_stdout: Arc<tokio::sync::Mutex<W>>,
    ) -> std::io::Result<()> {
        let Some(rules) = self.rules.as_ref() else {
            return self.forward(TapStream::Client, input, child_stdin).await;
        };
        let mut reader = BufReader::new(input);
        while let Some(frame) = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES).await? {
            match frame {
                InputLine::Line(line) => {
                    if let Some(outbound) =
                        self.handle_client_rule(rules, line, &parent_stdout).await?
                    {
                        write_line(&mut child_stdin, outbound.as_bytes()).await?;
                    }
                }
                InputLine::Raw(bytes) => {
                    self.note(TapStream::Client.raw_note(bytes.len()));
                    write_line(&mut child_stdin, &bytes).await?;
                }
                InputLine::Oversized(prefix) => {
                    let streamed = stream_remainder(&mut reader, &mut child_stdin, &prefix).await;
                    self.note(TapStream::Client.oversized_note(&streamed));
                    streamed?;
                }
            }
        }
        Ok(())
    }

    async fn handle_client_rule<W: AsyncWrite + Unpin>(
        &self,
        rules: &RuleEngine,
        line: String,
        parent_stdout: &tokio::sync::Mutex<W>,
    ) -> std::io::Result<Option<String>> {
        match rules.eval_mcp_request(&line) {
            McpRuleAction::Pass => {
                log_line(&self.log, &self.pairing, &self.profiles, &line, true);
                Ok(Some(line))
            }
            McpRuleAction::DelayAndRewrite {
                json_line,
                rule_id,
                delay_ms,
            } => {
                log_rule_note(&self.log, &rule_id, "rewrote client MCP frame");
                sleep_if_positive(delay_ms).await;
                log_line(&self.log, &self.pairing, &self.profiles, &json_line, true);
                Ok(Some(json_line))
            }
            McpRuleAction::MockReply {
                json_line,
                rule_id,
                delay_ms,
            } => {
                self.reply_locally(
                    &line,
                    &json_line,
                    &rule_id,
                    "mocked client MCP request",
                    delay_ms,
                    parent_stdout,
                )
                .await?;
                Ok(None)
            }
            McpRuleAction::Abort {
                rule_id,
                delay_ms,
                json_line,
            } => {
                self.reply_locally(
                    &line,
                    &json_line,
                    &rule_id,
                    "aborted client MCP request",
                    delay_ms,
                    parent_stdout,
                )
                .await?;
                Ok(None)
            }
        }
    }

    async fn reply_locally<W: AsyncWrite + Unpin>(
        &self,
        request_line: &str,
        reply_line: &str,
        rule_id: &str,
        reason: &str,
        delay_ms: u64,
        parent_stdout: &tokio::sync::Mutex<W>,
    ) -> std::io::Result<()> {
        log_line(&self.log, &self.pairing, &self.profiles, request_line, true);
        log_rule_note(&self.log, rule_id, reason);
        sleep_if_positive(delay_ms).await;
        log_line(&self.log, &self.pairing, &self.profiles, reply_line, false);
        write_locked_line(parent_stdout, reply_line.as_bytes()).await
    }

    /// Forward child-to-parent frames onto the shared `parent_stdout` sink,
    /// applying response-side MCP rules when configured.
    async fn forward_server<W: AsyncWrite + Unpin>(
        &self,
        input: impl AsyncRead + Unpin,
        parent_stdout: Arc<tokio::sync::Mutex<W>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(input);
        while let Some(frame) = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES).await? {
            match frame {
                InputLine::Line(line) => {
                    let outbound = self.handle_server_rule(line).await;
                    write_locked_line(&parent_stdout, outbound.as_bytes()).await?;
                }
                InputLine::Raw(bytes) => {
                    self.note(TapStream::Server.raw_note(bytes.len()));
                    write_locked_line(&parent_stdout, &bytes).await?;
                }
                InputLine::Oversized(prefix) => {
                    let mut out = parent_stdout.lock().await;
                    let streamed = stream_remainder(&mut reader, &mut *out, &prefix).await;
                    drop(out);
                    self.note(TapStream::Server.oversized_note(&streamed));
                    streamed?;
                }
            }
        }
        Ok(())
    }

    async fn handle_server_rule(&self, line: String) -> String {
        let action = self
            .rules
            .as_ref()
            .map_or(McpRuleAction::Pass, |rules| rules.eval_mcp_response(&line));
        let (outbound, rule_id, detail, delay_ms) = match action {
            McpRuleAction::Pass => {
                log_line(&self.log, &self.pairing, &self.profiles, &line, false);
                return line;
            }
            McpRuleAction::DelayAndRewrite {
                json_line,
                rule_id,
                delay_ms,
            } => (json_line, rule_id, "rewrote server MCP response", delay_ms),
            McpRuleAction::MockReply {
                json_line,
                rule_id,
                delay_ms,
            } => (json_line, rule_id, "mocked server MCP response", delay_ms),
            McpRuleAction::Abort {
                rule_id,
                delay_ms,
                json_line,
            } => (json_line, rule_id, "aborted server MCP response", delay_ms),
        };
        log_rule_note(&self.log, &rule_id, detail);
        sleep_if_positive(delay_ms).await;
        log_line(&self.log, &self.pairing, &self.profiles, &outbound, false);
        outbound
    }
}

async fn sleep_if_positive(delay_ms: u64) {
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
}

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    writer.write_all(bytes).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

async fn write_locked_line<W: AsyncWrite + Unpin>(
    sink: &tokio::sync::Mutex<W>,
    bytes: &[u8],
) -> std::io::Result<()> {
    let mut out = sink.lock().await;
    write_line(&mut *out, bytes).await
}

fn spawn_tapped_child(program: &str, args: &[String]) -> Result<tokio::process::Child, String> {
    let mut cmd = Command::new(program);
    crate::child_io::strip_wiretap_env_tokio(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))
}

/// Run the tap. Returns the child's exit code.
pub async fn run(config: StdioTapConfig) -> Result<i32, String> {
    run_with_profile(config, StdioProfile::Auto).await
}

/// Run the tap with an explicit observational protocol profile.
pub async fn run_with_profile(
    config: StdioTapConfig,
    profile: StdioProfile,
) -> Result<i32, String> {
    run_with_profile_and_rules(config, profile, None).await
}

/// Run the tap with an explicit protocol profile and optional declarative rules.
pub async fn run_with_profile_and_rules(
    config: StdioTapConfig,
    profile: StdioProfile,
    rules: Option<Arc<RuleEngine>>,
) -> Result<i32, String> {
    run_with_profile_rules_and_sanitizer(config, profile, rules, None).await
}

/// Run the tap with an explicit protocol profile, optional declarative rules,
/// and an optional Layer-D sanitizer callback for `/__wiretap/export-sanitized`.
pub async fn run_with_profile_rules_and_sanitizer(
    config: StdioTapConfig,
    profile: StdioProfile,
    rules: Option<Arc<RuleEngine>>,
    sanitizer: Option<crate::proxy::SanitizeLogFn>,
) -> Result<i32, String> {
    run_with_options(config, profile, rules, sanitizer, None).await
}

/// Run the tap with full optional profile, rules, sanitizer, and connector console assets.
pub async fn run_with_options(
    config: StdioTapConfig,
    profile: StdioProfile,
    rules: Option<Arc<RuleEngine>>,
    sanitizer: Option<crate::proxy::SanitizeLogFn>,
    console_assets: Option<Arc<crate::connectors::ConsoleAssets>>,
) -> Result<i32, String> {
    let Some((program, args)) = config.command.split_first() else {
        return Err("stdio: no command given after --".to_string());
    };
    let log = Arc::new(WireLog::new(config.log_path.as_deref()).map_err(|e| e.to_string())?);
    let tap = StdioTap::with_rules(log, profile, rules);
    tap.note(format!(
        "[profile] selected {} protocol={} framing={}",
        profile.id(),
        profile.protocol(),
        profile.framing()
    ));

    tap.log
        .check_health()
        .map_err(|error| format!("stdio capture: {error}"))?;
    let child = async {
        eprintln!(
            "genesis-wiretap stdio: tapping `{}` profile={} protocol={} framing={}",
            config.command.join(" "),
            profile.id(),
            profile.protocol(),
            profile.framing()
        );
        forward_child(&tap, spawn_tapped_child(program, args)?).await
    };
    let Some(port) = config.console_port else {
        return child.await;
    };
    // Keep the one listener in this future so even a failed spawn releases it.
    let app = console_router_with_options(
        Arc::clone(&tap.log),
        config.log_path,
        sanitizer,
        console_assets.as_deref(),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!("genesis-wiretap stdio: live console at http://{bound}/__wiretap/");
    tokio::select! {
        status = child => status,
        result = axum::serve(listener, app).into_future() => {
            result.map_err(|error| format!("stdio console: {error}"))?;
            Err("stdio console stopped before the child exited".to_string())
        }
    }
}

/// One child, three bounded frame readers. No detached forwarding tasks.
async fn forward_child(tap: &StdioTap, mut child: tokio::process::Child) -> Result<i32, String> {
    let child_stdin = child.stdin.take().ok_or("child stdin unavailable")?;
    let child_stdout = child.stdout.take().ok_or("child stdout unavailable")?;
    let child_stderr = child.stderr.take().ok_or("child stderr unavailable")?;
    let parent_stdout = Arc::new(tokio::sync::Mutex::new(tokio::io::stdout()));
    let client_out = Arc::clone(&parent_stdout);

    // Parent EOF closes child stdin. A child exit cancels only the pending
    // input read. Drain both output pipes and check their writes and flushes.
    let wait = async move {
        let status = tokio::select! {
            result = tap.forward_client(tokio::io::stdin(), child_stdin, client_out) => {
                result.map_err(|e| format!("stdio input: {e}"))?;
                child.wait().await
            }
            result = child.wait() => result,
        };
        status.map_err(|e| format!("stdio child: {e}"))
    };
    let output = async {
        tap.forward_server(child_stdout, parent_stdout)
            .await
            .map_err(|e| format!("stdio output: {e}"))
    };
    let errors = async {
        tap.forward(TapStream::Stderr, child_stderr, tokio::io::stderr())
            .await
            .map_err(|e| format!("stdio stderr: {e}"))
    };
    let (status, (), ()) = tokio::try_join!(wait, output, errors)?;
    tap.log
        .flush_barrier()
        .map_err(|error| format!("stdio capture: {error}"))?;
    tap.log
        .check_health()
        .map_err(|error| format!("stdio capture: {error}"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests;
