//! Bounded pipes for synchronous doctor and OSM commands. The caller starts a
//! private process group on Unix. Only the direct child belongs to this guard.

use std::io::{self, Write};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use crate::server::kill_child_group;

fn append_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(buf, args).is_err() {
        buf.push_str("<fmt-error>");
    }
}

/// Remove all `GENESIS_WIRETAP_*` environment variables (including lease and
/// TLS secrets) before spawning a child process that does not need them.
pub(crate) fn strip_wiretap_env(cmd: &mut std::process::Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|name| name.starts_with("GENESIS_WIRETAP_"))
        {
            cmd.env_remove(key);
        }
    }
}

/// Async-command counterpart to [`strip_wiretap_env`].
pub(crate) fn strip_wiretap_env_tokio(cmd: &mut tokio::process::Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|name| name.starts_with("GENESIS_WIRETAP_"))
        {
            cmd.env_remove(key);
        }
    }
}

/// Bound synchronous probes, OSM writes and standalone servers even when a
/// denied signal outlives the caller. Service servers use their own pool.
pub(crate) fn reserve() -> io::Result<OwnedSemaphorePermit> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let pool = SLOTS.get_or_init(|| Arc::new(Semaphore::new(crate::contracts::MAX_CONCURRENCY)));
    match Arc::clone(pool).try_acquire_owned() {
        Ok(permit) => Ok(permit),
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            Err(io::Error::other("child process limit reached"))
        }
        Err(tokio::sync::TryAcquireError::Closed) => {
            Err(io::Error::other("child process semaphore closed"))
        }
    }
}

pub(crate) struct ProcessCapture {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) struct Failure {
    pub detail: String,
    pub timed_out: bool,
    pub child_reaped: bool,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self {
            detail: format!("process I/O: {error}"),
            timed_out: false,
            child_reaped: false,
        }
    }
}

/// Use one joined driver so synchronous callers inside Tokio never nest a
/// runtime. On Unix dropping a timed-out future closes its nonblocking pipe.
pub(crate) fn capture(
    child: Child,
    resource: OwnedSemaphorePermit,
    input: Option<&[u8]>,
    limit: usize,
    timeout: Duration,
) -> Result<ProcessCapture, Failure> {
    let deadline = Instant::now() + timeout;
    let mut owner = Some(child);
    let mut resource = Some(resource);
    let result = thread::scope(|scope| -> Result<ProcessCapture, Failure> {
        let joined = thread::Builder::new()
            .spawn_scoped(scope, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let result =
                    runtime.block_on(collect(&mut owner, &mut resource, input, limit, deadline));
                runtime.shutdown_background();
                result
            })?
            .join();
        match joined {
            Ok(outcome) => outcome,
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("thread panicked");
                Err(Failure::from(io::Error::other(format!(
                    "process I/O driver failed: {detail}"
                ))))
            }
        }
    });
    result.map_err(|mut error| {
        error.child_reaped = match owner {
            None => true,
            Some(mut child) => {
                let group = kill_child_group(Some(child.id()));
                reap_after_kill(child.kill(), child, &mut resource, group, &mut error.detail)
            }
        };
        error
    })
}

async fn collect(
    owner: &mut Option<Child>,
    resource: &mut Option<OwnedSemaphorePermit>,
    input: Option<&[u8]>,
    limit: usize,
    deadline: Instant,
) -> Result<ProcessCapture, Failure> {
    let process = owner
        .as_mut()
        .ok_or_else(|| io::Error::other("missing child"))?;
    let out = ChildStdout::from_std(
        process
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?,
    )?;
    let err = ChildStderr::from_std(
        process
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr"))?,
    )?;
    let stdin = process.stdin.take();
    let send = async move {
        if let Some(bytes) = input {
            let pipe = stdin.ok_or_else(|| io::Error::other("missing stdin"))?;
            ChildStdin::from_std(pipe)?.write_all(bytes).await?;
        }
        io::Result::Ok(())
    };
    // A broken writer or wait must stop the other operations immediately.
    // A reader limit is different: collect both stream diagnostics.
    let readers = async {
        io::Result::Ok(tokio::join!(
            timeout_at(deadline, read_bounded_pipe(out, limit)),
            timeout_at(deadline, read_bounded_pipe(err, limit)),
        ))
    };
    // Keep a collected nonzero exit even when a later broken pipe short-circuits the join.
    let mut status = None;
    let observe = async {
        status = Some(wait(owner, resource).await?);
        io::Result::Ok(())
    };
    let joined = tokio::try_join!(
        required("wait", deadline, observe),
        required("stdin", deadline, send),
        readers,
    );
    let (exit, sent, (stdout, stderr)) = match joined {
        Ok(result) => result,
        Err(error) => return Failure::from(error).finish(status, None, None, None),
    };
    let mut failure = Failure {
        timed_out: false,
        child_reaped: false,
        detail: String::new(),
    };
    let status = failure.record("wait", exit.map(Ok)).and(status);
    let input = failure.record("stdin", sent.map(Ok));
    let stdout = failure.record("stdout", stdout);
    let stderr = failure.record("stderr", stderr);
    failure.finish(status, input, stdout, stderr)
}

async fn required<T>(
    name: &str,
    deadline: Instant,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<Result<T, tokio::time::error::Elapsed>> {
    match timeout_at(deadline, operation).await {
        Ok(result) => result
            .map(Ok)
            .map_err(|error| io::Error::new(error.kind(), format!("{name}: {error}"))),
        Err(elapsed) => Ok(Err(elapsed)),
    }
}

impl Failure {
    fn finish(
        mut self,
        status: Option<(ExitStatus, io::Result<()>)>,
        input: Option<()>,
        stdout: Option<Vec<u8>>,
        stderr: Option<Vec<u8>>,
    ) -> Result<ProcessCapture, Self> {
        if let Some((status, group)) = status {
            if let Err(error) = group {
                append_fmt(&mut self.detail, format_args!("; stop group: {error}"));
            }
            if input.is_some()
                && self.detail.is_empty()
                && let (Some(stdout), Some(stderr)) = (stdout, stderr)
            {
                return Ok(ProcessCapture {
                    status,
                    stdout,
                    stderr,
                });
            }
            if !status.success() {
                // An observed child failure takes precedence over a stuck drain.
                let detail = self.detail.trim_start_matches("; ");
                self.detail = format!("process exited with {status}; {detail}");
                self.timed_out = false;
            }
        }
        Err(self)
    }

    fn record<T>(
        &mut self,
        stream: &str,
        outcome: Result<io::Result<T>, tokio::time::error::Elapsed>,
    ) -> Option<T> {
        match outcome {
            Ok(Ok(value)) => return Some(value),
            Ok(Err(error)) => append_fmt(&mut self.detail, format_args!("; {stream}: {error}")),
            Err(_) => {
                self.timed_out = true;
                append_fmt(&mut self.detail, format_args!("; {stream}: timed out"));
            }
        }
        None
    }
}

async fn wait(
    owner: &mut Option<Child>,
    resource: &mut Option<OwnedSemaphorePermit>,
) -> io::Result<(ExitStatus, io::Result<()>)> {
    let child = owner
        .as_mut()
        .ok_or_else(|| io::Error::other("missing child"))?;
    #[cfg(unix)]
    crate::server::await_leader(child.id()).await?;
    #[cfg(not(unix))]
    {
        const MAX_POLLS: usize = 12_000;
        for _ in 0..MAX_POLLS {
            if child.try_wait()?.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let id = child.id();
    let group = kill_child_group(Some(id));
    let status = child
        .try_wait()?
        .ok_or_else(|| io::Error::other("child exit not observable"))?;
    *owner = None;
    Ok((status, crate::server::settle_group(id, group, resource)))
}

pub(crate) async fn read_bounded_pipe(
    pipe: impl AsyncRead + Unpin,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.take(crate::bounded_io::read_limit(limit))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!(
            "process output exceeds {limit} bytes"
        )));
    }
    Ok(bytes)
}

pub(crate) fn reap_after_kill(
    signal: io::Result<()>,
    child: Child,
    resource: &mut Option<OwnedSemaphorePermit>,
    group: io::Result<()>,
    issues: &mut String,
) -> bool {
    if let Err(error) = signal {
        append_fmt(issues, format_args!("; kill failed: {}", error.kind()));
    }
    let (wait, group) = crate::server::wait_for_exit(child, resource, group);
    if let Err(error) = group {
        append_fmt(issues, format_args!("; stop group: {error}"));
    }
    match wait {
        Ok(()) => true,
        Err(error) => {
            append_fmt(issues, format_args!("; wait failed: {error}"));
            false
        }
    }
}

/// A full diagnostic pipe must not block shutdown. Only queue cleanup errors,
/// never captured child output. Count losses for the next successful message.
pub(crate) fn report_cleanup(context: &str, issues: &str) {
    static MISSED: AtomicU64 = AtomicU64::new(0);
    static LOG: OnceLock<SyncSender<String>> = OnceLock::new();
    let queue = LOG.get_or_init(|| {
        let (tx, rx) = sync_channel::<String>(16);
        let logger = thread::Builder::new()
            .name("wiretap-cleanup".into())
            .spawn(move || {
                for message in rx {
                    let missed = MISSED.swap(0, Ordering::Relaxed);
                    if writeln!(io::stderr().lock(), "wiretap: {message} (missed={missed})")
                        .is_err()
                    {
                        MISSED.fetch_add(missed.saturating_add(1), Ordering::Relaxed);
                    }
                }
            });
        if logger.is_err() {
            MISSED.fetch_add(1, Ordering::Relaxed);
        }
        tx
    });
    if queue
        .try_send(format!("{context} cleanup{issues}"))
        .is_err()
    {
        MISSED.fetch_add(1, Ordering::Relaxed);
    }
}
