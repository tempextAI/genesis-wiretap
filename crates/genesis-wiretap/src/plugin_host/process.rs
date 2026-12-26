//! Plugin child process lifecycle, environment stripping, bounded pipe drains, and group reap.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::plugin_sdk::{
    HostMessage, PluginLimits, PluginMessage, decode_plugin_message_with_limits,
    encode_host_message_with_limits,
};

use super::{MAX_STDERR_LINES, PluginExit, PluginHostConfig, STDERR_LINE_BOUND};

/// One decoded item (or terminal condition) from the plugin's stdout.
#[derive(Debug)]
pub(super) enum PluginEvent {
    Message(Box<PluginMessage>),
    /// The plugin broke the wire contract; the message names the violation.
    Contract(String),
    Eof,
}

/// Read one newline-terminated line up to `max_bytes`. Unlike the stdio
/// tap, an untrusted plugin's oversized line is a contract violation: the
/// remainder is consumed and discarded so the error is deterministic, and
/// the caller kills the process.
pub(super) async fn read_plugin_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Result<Vec<u8>, usize>>> {
    use crate::bounded_io::{BoundedLine, LineOverflowPolicy, read_bounded_line};
    match read_bounded_line(reader, max_bytes, LineOverflowPolicy::DrainAndReport, None).await? {
        BoundedLine::Eof => Ok(None),
        BoundedLine::Line { mut data, .. } => {
            data.push(b'\n');
            Ok(Some(Ok(data)))
        }
        BoundedLine::Oversized { observed, .. } => Ok(Some(Err(observed))),
    }
}

/// Continuously decode plugin stdout into events. Runs as its own task so
/// the writer side never deadlocks against a plugin blocked on its own
/// stdout: this reader always drains.
pub(super) async fn pump_plugin_messages<R: AsyncBufRead + Unpin>(
    mut reader: R,
    limits: PluginLimits,
    events: mpsc::Sender<PluginEvent>,
) {
    loop {
        let event = match read_plugin_line(&mut reader, limits.max_line_bytes).await {
            Ok(None) => PluginEvent::Eof,
            Ok(Some(Err(bytes))) => PluginEvent::Contract(format!(
                "plugin line of about {bytes} bytes exceeds the {} byte limit",
                limits.max_line_bytes
            )),
            Ok(Some(Ok(line))) => {
                if line == b"\n" {
                    continue;
                }
                match decode_plugin_message_with_limits(&line, &limits) {
                    Ok(message) => PluginEvent::Message(Box::new(message)),
                    Err(error) => PluginEvent::Contract(error.to_string()),
                }
            }
            Err(error) => PluginEvent::Contract(format!("plugin stdout read failed: {error}")),
        };
        let terminal = !matches!(event, PluginEvent::Message(_));
        if events.send(event).await.is_err() || terminal {
            return;
        }
    }
}

/// Replace control characters (ANSI/OSC escape vectors) so plugin stderr
/// can never repaint a terminal, whatever future consumer prints it.
fn sanitize_stderr(line: &str) -> String {
    line.chars()
        .map(|character| {
            if character.is_control() && character != '\t' {
                '\u{FFFD}'
            } else {
                character
            }
        })
        .collect()
}

/// Collect bounded child stderr lines for the report.
pub(super) async fn pump_plugin_stderr<R: AsyncBufRead + Unpin>(
    mut reader: R,
) -> std::io::Result<Vec<String>> {
    let mut lines = Vec::new();
    let mut truncated = 0usize;
    loop {
        match read_plugin_line(&mut reader, STDERR_LINE_BOUND).await? {
            None => break,
            Some(Err(bytes)) => {
                truncated = truncated.saturating_add(1);
                if lines.len() < MAX_STDERR_LINES {
                    lines.push(format!("[stderr line of about {bytes} bytes dropped]"));
                }
            }
            Some(Ok(mut line)) => {
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if lines.len() < MAX_STDERR_LINES {
                    lines.push(sanitize_stderr(&String::from_utf8_lossy(&line)));
                } else {
                    truncated = truncated.saturating_add(1);
                }
            }
        }
    }
    if truncated > 0 {
        lines.push(format!("[{truncated} additional stderr lines dropped]"));
    }
    Ok(lines)
}

/// Environment variables a plugin child may inherit.
///
/// A plugin is an out-of-process executable the operator allowlisted by
/// absolute path. It has no claim on the parent's secrets — API keys, the
/// sidecar lease, or anything else the harness exported — so the child starts
/// from an empty environment and receives only these names back.
const PLUGIN_ENV_ALLOWLIST: [&str; 5] = ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"];

/// Build a plugin child's environment from the parent's.
///
/// Keeps only [`PLUGIN_ENV_ALLOWLIST`] names, and drops any relative `PATH`
/// component so a plugin cannot be handed a search path that resolves out of
/// the working directory.
pub(super) fn plugin_child_env<I, K, V>(parent: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut kept: Vec<(String, String)> = Vec::new();
    for (key, value) in parent {
        let key = key.as_ref();
        if !PLUGIN_ENV_ALLOWLIST.contains(&key) {
            continue;
        }
        let value = value.as_ref();
        if key == "PATH" {
            let absolute: Vec<&str> = value
                .split(':')
                .filter(|part| Path::new(part).is_absolute())
                .collect();
            if absolute.is_empty() {
                continue;
            }
            kept.push((key.to_string(), absolute.join(":")));
        } else {
            kept.push((key.to_string(), value.to_string()));
        }
    }
    kept
}

pub(super) struct HostSession {
    pub(super) child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    pub(super) events: mpsc::Receiver<PluginEvent>,
    stdout_task: tokio::task::JoinHandle<()>,
    stderr_task: tokio::task::JoinHandle<std::io::Result<Vec<String>>>,
    pub(super) limits: PluginLimits,
    write_timeout_ms: u64,
    pub(super) policy: Vec<String>,
    pub(super) killed: bool,
}

impl Drop for HostSession {
    fn drop(&mut self) {
        // External cancellation bypasses finish. Signal the private group while
        // the child still owns its ID, before Tokio's direct kill-on-drop.
        if let Some(id) = self.child.id() {
            let result = crate::server::kill_child_group(Some(id));
            let result = match self.child.try_wait() {
                Ok(Some(_)) => crate::server::after_reap(id, result),
                Ok(None) => result,
                Err(error) => {
                    crate::child_io::report_cleanup("poll cancelled plugin", &format!(": {error}"));
                    result
                }
            };
            if let Err(error) = result {
                crate::child_io::report_cleanup("stop cancelled plugin", &format!(": {error}"));
            }
        }
        self.stdout_task.abort();
        self.stderr_task.abort();
    }
}

impl HostSession {
    pub(super) async fn spawn(config: &PluginHostConfig) -> Result<HostSession, String> {
        config.validate()?;
        let mut command = Command::new(&config.program);
        command
            .args(&config.args)
            .env_clear()
            .envs(plugin_child_env(std::env::vars()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("spawn {}: {error}", config.program))?;
        let stdin = child.stdin.take().ok_or("plugin stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("plugin stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("plugin stderr unavailable")?;
        let (sender, events) = mpsc::channel(256);
        let stdout_task = tokio::spawn(pump_plugin_messages(
            BufReader::new(stdout),
            config.limits,
            sender,
        ));
        let stderr_task = tokio::spawn(pump_plugin_stderr(BufReader::new(stderr)));
        Ok(HostSession {
            child,
            stdin: Some(stdin),
            events,
            stdout_task,
            stderr_task,
            limits: config.limits,
            write_timeout_ms: config.response_timeout_ms,
            policy: Vec::new(),
            killed: false,
        })
    }

    #[cfg(test)]
    pub(super) async fn replace_drains_with_pending(
        &mut self,
    ) -> (
        tokio::task::AbortHandle,
        tokio::sync::oneshot::Receiver<()>,
        tokio::task::AbortHandle,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (stdout_tx, stdout_rx) = tokio::sync::oneshot::channel::<()>();
        let (stderr_tx, stderr_rx) = tokio::sync::oneshot::channel::<()>();
        let prev_stdout = std::mem::replace(
            &mut self.stdout_task,
            tokio::spawn(async move {
                let _hold = stdout_tx;
                std::future::pending::<()>().await
            }),
        );
        let prev_stderr = std::mem::replace(
            &mut self.stderr_task,
            tokio::spawn(async move {
                let _hold = stderr_tx;
                std::future::pending::<std::io::Result<Vec<String>>>().await
            }),
        );
        prev_stdout.abort();
        prev_stderr.abort();
        let _ = prev_stdout.await;
        let _ = prev_stderr.await;
        (
            self.stdout_task.abort_handle(),
            stdout_rx,
            self.stderr_task.abort_handle(),
            stderr_rx,
        )
    }

    /// Write one host message under a deadline. A plugin that stops reading
    /// its stdin fills the pipe; without this bound the host would block in
    /// `write_all` forever with no reader-side timeout able to fire.
    pub(super) async fn send(&mut self, message: &HostMessage) -> Result<(), String> {
        let line = encode_host_message_with_limits(message, &self.limits)
            .map_err(|error| format!("host message rejected before send: {error}"))?;
        let deadline = Duration::from_millis(self.write_timeout_ms);
        let stdin = self.stdin.as_mut().ok_or("plugin stdin closed")?;
        let write = async {
            stdin
                .write_all(&line)
                .await
                .map_err(|error| format!("plugin stdin write failed: {error}"))?;
            stdin
                .flush()
                .await
                .map_err(|error| format!("plugin stdin flush failed: {error}"))
        };
        match timeout(deadline, write).await {
            Ok(result) => result,
            Err(_) => Err(format!(
                "plugin stopped reading stdin (write blocked over {} ms)",
                self.write_timeout_ms
            )),
        }
    }

    pub(super) async fn next_event(
        &mut self,
        deadline_ms: u64,
        phase: &str,
    ) -> Result<PluginEvent, String> {
        match timeout(Duration::from_millis(deadline_ms), self.events.recv()).await {
            Err(_) => Err(format!(
                "plugin did not respond within {deadline_ms} ms during {phase}"
            )),
            Ok(None) => Ok(PluginEvent::Eof),
            Ok(Some(event)) => Ok(event),
        }
    }

    pub(super) async fn kill(&mut self, reason: &str) {
        self.policy.push(format!("killed plugin: {reason}"));
        self.killed = true;
        terminate_child(&mut self.child, &mut self.policy);
    }

    // The child can exit after the last poll but before the grace deadline.
    pub(super) async fn reap_at_deadline(
        &mut self,
        grace_ms: u64,
        errors: &mut Vec<String>,
    ) -> Result<std::io::Result<std::process::ExitStatus>, tokio::time::error::Elapsed> {
        let id = self.child.id();
        let exited = match exited_at_deadline(&mut self.child) {
            Ok(exited) => exited,
            Err(error) => {
                errors.push(format!("poll plugin at deadline: {error}"));
                false
            }
        };
        let group = crate::server::kill_child_group(id);
        if !exited {
            errors.push(format!("plugin did not exit within {grace_ms} ms grace"));
            self.killed = true;
            stop_direct_child(&mut self.child, errors);
        }
        let wait = timeout(Duration::from_millis(grace_ms), self.child.wait()).await;
        let group = match (id, &wait) {
            (Some(id), Ok(Ok(_))) => crate::server::after_reap(id, group),
            _ => group,
        };
        if let Err(error) = group {
            errors.push(format!("stop plugin process group failed: {error}"));
        }
        wait
    }

    /// Close stdin, wait for exit within the grace period, kill otherwise.
    pub(super) async fn finish(
        mut self,
        grace_ms: u64,
        failure: &mut Option<String>,
    ) -> (PluginExit, Vec<String>, Vec<String>) {
        let mut errors = Vec::new();
        drop(self.stdin.take());
        let grace = Duration::from_millis(grace_ms);
        let mut wait = timeout(grace, wait_for_plugin(&mut self.child, &mut errors)).await;
        if wait.is_err() {
            wait = self.reap_at_deadline(grace_ms, &mut errors).await;
        }
        let status = match wait {
            Ok(Ok(status)) => {
                if !status.success() {
                    errors.push(format!("plugin exited unsuccessfully: {status}"));
                }
                Some(status)
            }
            Ok(Err(error)) => {
                errors.push(format!("wait for plugin child failed: {}", error.kind()));
                None
            }
            Err(_) => {
                errors.push(format!(
                    "plugin wait exceeded {grace_ms} ms after termination request"
                ));
                None
            }
        };
        let stderr = match timeout(grace, &mut self.stderr_task).await {
            Ok(Ok(Ok(lines))) => lines,
            Ok(Ok(Err(error))) => {
                errors.push(format!("read plugin stderr: {}", error.kind()));
                Vec::new()
            }
            Ok(Err(_)) => {
                errors.push("plugin stderr drain task failed".to_string());
                Vec::new()
            }
            Err(_) => {
                errors.push(format!("stderr drain exceeded {grace_ms} ms; abandoned"));
                self.stderr_task.abort();
                Vec::new()
            }
        };
        // Feed notes are not failures. Keep the first protocol error, if any.
        if failure.is_none() {
            *failure = errors.first().cloned();
        }
        self.policy.extend(errors);
        (
            PluginExit {
                code: status.and_then(|status| status.code()),
                killed: self.killed,
            },
            std::mem::take(&mut self.policy),
            stderr,
        )
    }
}

fn exited_at_deadline(child: &mut tokio::process::Child) -> std::io::Result<bool> {
    #[cfg(unix)]
    if let Some(id) = child.id() {
        return crate::server::leader_exited(id);
    }
    Ok(child.try_wait()?.is_some())
}

async fn wait_for_plugin(
    child: &mut tokio::process::Child,
    _errors: &mut Vec<String>,
) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(unix)]
    if let Some(id) = child.id() {
        crate::server::await_leader(id).await?;
        // Close any inherited pipes before releasing the group leader's ID.
        let group = crate::server::kill_child_group(Some(id));
        let status = child.wait().await?;
        if let Err(error) = crate::server::after_reap(id, group) {
            _errors.push(format!("stop plugin process group failed: {error}"));
        }
        return Ok(status);
    }
    child.wait().await
}

fn terminate_child(child: &mut tokio::process::Child, policy: &mut Vec<String>) {
    kill_child_group(child.id(), policy);
    stop_direct_child(child, policy);
}

fn stop_direct_child(child: &mut tokio::process::Child, policy: &mut Vec<String>) {
    if let Err(error) = child.start_kill() {
        // The child may already have exited after the group signal.
        if error.kind() != std::io::ErrorKind::InvalidInput {
            policy.push(format!("stop plugin child failed: {}", error.kind()));
        }
    }
}

pub(super) fn kill_child_group(pid: Option<u32>, policy: &mut Vec<String>) {
    if let Err(error) = crate::server::kill_child_group(pid) {
        policy.push(format!(
            "stop plugin process group failed: {}",
            error.kind()
        ));
    }
}
