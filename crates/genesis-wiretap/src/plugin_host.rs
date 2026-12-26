//! Out-of-process plugin host for the v1 JSONL plugin contract.
//!
//! The host launches an explicitly named plugin executable directly — never
//! through a shell — negotiates the SDK contract from `plugin_sdk`, streams
//! bounded capture frames, and collects normalized observations,
//! diagnostics, and lifecycle receipts under timeout, backpressure, and
//! kill policy. Plugin output is data only: it is validated by the SDK
//! decoders and reported; it never mutates routing, capture logs, or
//! trusted UI code. The raw capture is read-only input, so enrichment
//! failure can never damage it.

mod feed;
mod process;
mod runner;
#[cfg(test)]
mod tests;

use std::path::Path;

use serde::Serialize;

use crate::plugin_sdk::{
    Diagnostic, LifecycleReceipt, Observation, PluginDescriptor, PluginLimits,
};

pub use feed::{CaptureFeed, frames_from_capture};
pub use runner::{inspect, run};

/// Ceiling on frames fed to a plugin in one run.
pub const MAX_FRAMES_PER_RUN: usize = 10_000;
/// Ceiling on observations collected across a whole run.
pub const MAX_OBSERVATIONS_PER_RUN: usize = 65_536;
/// Ceiling on diagnostics collected across a whole run.
pub const MAX_DIAGNOSTICS_PER_RUN: usize = 1_024;
/// Ceiling on serialized bytes retained from plugin output in one run.
pub const MAX_COLLECTED_BYTES: usize = 64 * 1024 * 1024;
/// Ceiling on capture-file bytes read when building the frame feed.
pub const MAX_CAPTURE_FEED_BYTES: usize = 64 * 1024 * 1024;
/// Ceiling on captured plugin stderr lines.
pub const MAX_STDERR_LINES: usize = 256;
/// Bytes kept per captured stderr line.
pub const STDERR_LINE_BOUND: usize = 1_024;

/// Policy knobs for one plugin execution. Every bound is explicit.
#[derive(Debug, Clone)]
pub struct PluginHostConfig {
    /// Absolute path of the plugin executable. Launched without a shell.
    pub program: String,
    /// Arguments passed verbatim to the executable.
    pub args: Vec<String>,
    /// Negotiated wire limits advertised in `hello` and enforced on reads.
    pub limits: PluginLimits,
    /// Deadline for the hello→ready handshake.
    pub handshake_timeout_ms: u64,
    /// Deadline for each flush/stop response while draining.
    pub response_timeout_ms: u64,
    /// Grace period for the child to exit after shutdown before a kill.
    pub shutdown_grace_ms: u64,
    /// Maximum frames fed from the capture in one run.
    pub max_frames: usize,
    /// Maximum observations retained before the run is cut off.
    pub max_observations: usize,
    /// Maximum diagnostics retained before the run is cut off.
    pub max_diagnostics: usize,
    /// Maximum serialized bytes of retained observations plus diagnostics.
    pub max_collected_bytes: usize,
    /// Overall wall-clock deadline for everything after the spawn.
    pub run_timeout_ms: u64,
}

impl PluginHostConfig {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            limits: PluginLimits::default(),
            handshake_timeout_ms: 5_000,
            response_timeout_ms: 5_000,
            shutdown_grace_ms: 2_000,
            max_frames: MAX_FRAMES_PER_RUN,
            max_observations: MAX_OBSERVATIONS_PER_RUN,
            max_diagnostics: MAX_DIAGNOSTICS_PER_RUN,
            max_collected_bytes: MAX_COLLECTED_BYTES,
            run_timeout_ms: 120_000,
        }
    }

    /// The allowlist gate: the plugin must be named by absolute path and
    /// exist as a regular file. No PATH lookup, no shell interpolation.
    pub fn validate(&self) -> Result<(), String> {
        let path = Path::new(&self.program);
        if !path.is_absolute() {
            return Err(format!(
                "plugin executable must be an absolute path (got {:?})",
                self.program
            ));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|error| format!("plugin executable {}: {error}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!(
                "plugin executable {} is not a regular file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(format!(
                    "plugin executable {} is not executable",
                    path.display()
                ));
            }
        }
        if self.max_frames == 0 || self.max_frames > MAX_FRAMES_PER_RUN {
            return Err(format!("max_frames must be 1..={MAX_FRAMES_PER_RUN}"));
        }
        self.limits.validate().map_err(|error| error.to_string())
    }
}

/// How the plugin process ended, as observed by the host.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PluginExit {
    /// Process exit code when one was observed.
    pub code: Option<i32>,
    /// True when the host killed the process to enforce policy.
    pub killed: bool,
}

/// Typed result of a handshake-only inspection.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInspectReport {
    pub schema: String,
    /// Present when the handshake produced a valid descriptor; null when
    /// the plugin never identified itself (outcome is failed).
    pub plugin: Option<PluginDescriptor>,
    pub limits: PluginLimits,
    /// Policy decisions the host made, in order.
    pub policy: Vec<String>,
    pub stderr: Vec<String>,
    pub exit: PluginExit,
    pub outcome: RunOutcome,
    pub failure: Option<String>,
}

/// Typed result of a full frame-streaming run.
#[derive(Debug, Clone, Serialize)]
pub struct PluginRunReport {
    pub schema: String,
    pub plugin: Option<PluginDescriptor>,
    /// The capture file the frames came from; read-only, always retained.
    pub source_capture: String,
    pub frames_sent: usize,
    pub frames_skipped: usize,
    pub observations: Vec<Observation>,
    pub diagnostics: Vec<Diagnostic>,
    pub receipt: Option<LifecycleReceipt>,
    pub policy: Vec<String>,
    pub stderr: Vec<String>,
    pub exit: PluginExit,
    pub outcome: RunOutcome,
    pub failure: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Complete,
    Failed,
}
