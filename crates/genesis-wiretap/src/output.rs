//! Deterministic JSON and released-binary Genesis OSM output sinks.

use std::fmt;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::{Value, json};

use crate::contracts::TEST_RUN_SCHEMA;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Jsonl,
}

impl OutputFormat {
    pub const fn is_file_format(self) -> bool {
        match self {
            Self::Json | Self::Jsonl => true,
        }
    }

    pub fn parse(value: Option<&str>) -> Result<Self, OutputError> {
        match value.unwrap_or("json") {
            "json" => Ok(Self::Json),
            "jsonl" => Ok(Self::Jsonl),
            #[cfg(not(feature = "internal-fleet"))]
            "osm" => Err(OutputError::InvalidFormat(
                "osm (requires building with --features internal-fleet)".to_string(),
            )),
            other => Err(OutputError::InvalidFormat(other.to_string())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutputOptions {
    pub format: OutputFormat,
    pub output: Option<PathBuf>,
    pub partition: Option<u64>,
    pub osm_path: Option<PathBuf>,
}

#[derive(Debug)]
pub enum OutputError {
    InvalidFormat(String),
    MissingPartition,
    InvalidPartition(u64),
    Serialize(String),
    Io(String),
    Spawn(String),
    Osm(String),
    Timeout { child_reaped: bool },
}

impl fmt::Display for OutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(value) => write!(f, "unknown output format {value:?}"),
            Self::MissingPartition => write!(f, "OSM output requires a partition id"),
            Self::InvalidPartition(value) => {
                write!(f, "OSM partition {value} is reserved; use an id >= 65536")
            }
            Self::Serialize(message) => write!(f, "serialize output: {message}"),
            Self::Io(message) => write!(f, "write output: {message}"),
            Self::Spawn(message) => write!(f, "start Genesis OSM: {message}"),
            Self::Osm(message) => write!(f, "Genesis OSM create failed: {message}"),
            Self::Timeout { child_reaped } => write!(
                f,
                "Genesis OSM create exceeded the 30 second timeout (child_reaped={child_reaped})"
            ),
        }
    }
}

impl std::error::Error for OutputError {}

#[derive(Debug, Serialize)]
pub struct OutputReceipt {
    pub format: String,
    pub run_id: String,
    pub bytes: usize,
    pub output: Option<String>,
    pub osm_result: Option<String>,
}

/// A rounded percentage is display data. It cannot establish a pass.
pub fn all_passed(report: &Value) -> bool {
    report
        .get("total")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0 && report.get("passed").and_then(Value::as_u64) == Some(n))
}

#[test]
fn rounding_does_not_hide_a_failed_step() {
    assert!(!all_passed(
        &json!({"passed":2000,"total":2001,"score_percent":100.0})
    ));
    assert!(!all_passed(&json!({"passed":0,"total":0})));
    assert!(all_passed(&json!({"passed":1,"total":1})));
}

pub fn persist_test_run(
    report: &Value,
    source: &str,
    options: &OutputOptions,
) -> Result<OutputReceipt, OutputError> {
    let report_bytes =
        serde_json::to_vec(report).map_err(|error| OutputError::Serialize(error.to_string()))?;
    let run_id = blake3::hash(&report_bytes).to_hex().to_string();
    let status = if all_passed(report) {
        "passed"
    } else {
        "failed"
    };
    let artifact = json!({
        "schema": TEST_RUN_SCHEMA,
        "kind": "wiretap.test-run",
        "run_id": run_id,
        "status": status,
        "source": source,
        "report": report,
    });
    let bytes =
        serde_json::to_vec(&artifact).map_err(|error| OutputError::Serialize(error.to_string()))?;

    match options.format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            let bytes = if options.format == OutputFormat::Jsonl {
                let mut line = bytes;
                line.push(b'\n');
                line
            } else {
                bytes
            };
            if let Some(path) = &options.output {
                crate::atomic_io::replace(path, &bytes)
                    .map_err(|error| OutputError::Io(error.to_string()))?;
            }
            Ok(OutputReceipt {
                format: match options.format {
                    OutputFormat::Json => "json",
                    OutputFormat::Jsonl => "jsonl",
                }
                .to_string(),
                run_id,
                bytes: bytes.len(),
                output: options
                    .output
                    .as_ref()
                    .map(|path| path.display().to_string()),
                osm_result: None,
            })
        }
    }
}




#[cfg(not(feature = "internal-fleet"))]
#[test]
fn osm_format_is_rejected_when_internal_fleet_is_disabled() {
    let err = OutputFormat::parse(Some("osm"));
    assert!(
        matches!(err, Err(OutputError::InvalidFormat(ref msg)) if msg.contains("internal-fleet"))
    );
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};


    fn shell(script: &str) -> std::io::Result<Child> {
        Command::new("/bin/sh")
            .process_group(0)
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }


    #[test]
    fn denied_kill_reports_unreaped_child_without_blocking() -> std::io::Result<()> {
        let child = shell("exec /bin/sleep 1")?;
        let pid = child.id().to_string();
        let mut issues = String::new();
        let started = Instant::now();
        let denied = Err(std::io::ErrorKind::PermissionDenied.into());
        let slot = crate::child_io::reserve()?;
        let reaped =
            crate::child_io::reap_after_kill(denied, child, &mut Some(slot), Ok(()), &mut issues);
        assert!(!reaped);
        assert!(issues.contains("kill failed") && issues.contains("reap deadline exceeded"));
        assert!(started.elapsed() < Duration::from_secs(1));
        const MAX_REAP_CHECKS: usize = 100;
        for _ in 0..MAX_REAP_CHECKS {
            if !Command::new("/bin/kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()?
                .success()
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Err(std::io::Error::other(
            "deferred reaper left the child behind",
        ))
    }







}
