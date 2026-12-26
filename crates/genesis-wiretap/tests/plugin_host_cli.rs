//! End-to-end plugin host proof against the built binary: the host runs
//! Wiretap's own fixture plugin as a real child process, through both the
//! CLI surface and the service `invoke` surface.

use std::error::Error;
use std::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_genesis-wiretap");

fn temp_capture(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("wiretap-plugin-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(
        &path,
        concat!(
            r#"{"ev":"request","seq":1,"t":1755600000000,"id":1,"method":"POST","path":"/api/message","headers":{},"body":"{\"text\":\"hi\"}","side":"client"}"#,
            "\n",
            r#"{"ev":"response","seq":2,"t":1755600000100,"id":1,"side":"upstream","status":200,"headers":{},"body":"{\"ok\":true}","ms":2.0,"streamed":false}"#,
            "\n",
        ),
    )?;
    Ok(path)
}

#[test]
fn cli_inspect_handshakes_with_the_fixture() -> TestResult {
    let output = Command::new(BIN)
        .args(["plugin", "inspect", "--", BIN, "plugin", "fixture"])
        .output()?;
    assert!(output.status.success(), "inspect must exit 0");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["outcome"], "complete");
    assert_eq!(report["plugin"]["id"], "ai.tempext.wiretap.fixture");
    assert_eq!(report["exit"]["killed"], false);
    Ok(())
}

#[test]
fn cli_run_streams_frames_and_collects_observations() -> TestResult {
    let capture = temp_capture("normal.jsonl")?;
    let output = Command::new(BIN)
        .args([
            "plugin",
            "run",
            "--capture",
            capture.to_str().ok_or("path")?,
            "--",
            BIN,
            "plugin",
            "fixture",
        ])
        .output()?;
    assert!(output.status.success(), "run must exit 0");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["outcome"], "complete");
    assert_eq!(report["frames_sent"], 2);
    assert_eq!(
        report["observations"]
            .as_array()
            .ok_or("observations")?
            .len(),
        2
    );
    assert_eq!(report["receipt"]["state"], "completed");
    assert_eq!(report["receipt"]["processed_frames"], 2);
    // The raw capture is untouched by enrichment.
    assert!(capture.exists());
    Ok(())
}

// Run the real fixture through shutdown, then change only the observed exit.
#[cfg(unix)]
const LATE_FAILURE: [&str; 4] = ["-c", "\"$1\" plugin fixture && exit 7", "fixture", BIN];

#[cfg(unix)]
#[test]
fn cli_rejects_failure_after_plugin_receipt() -> TestResult {
    let capture = temp_capture("late-cli.jsonl")?;
    let output = Command::new(BIN)
        .args(["plugin", "run", "--capture"])
        .arg(capture)
        .args(["--", "/bin/sh"])
        .args(LATE_FAILURE)
        .output()?;
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.pointer("/receipt/state").and_then(|s| s.as_str()),
        Some("completed")
    );
    assert_eq!(
        report.pointer("/exit/code").and_then(|s| s.as_i64()),
        Some(7)
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        report.get("outcome").and_then(|s| s.as_str()),
        Some("failed")
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn service_rejects_failure_after_plugin_receipt() -> TestResult {
    let capture = temp_capture("late-service.jsonl")?;
    let service = genesis_wiretap::service::WiretapService::new();
    let args = serde_json::json!({
        "executable": "/bin/sh", "arguments": LATE_FAILURE, "capture": capture
    });
    let report = service.invoke("wiretap_plugin_run", &args).await?;
    assert_eq!(
        report.pointer("/receipt/state").and_then(|s| s.as_str()),
        Some("completed")
    );
    assert_eq!(
        report.pointer("/exit/code").and_then(|s| s.as_i64()),
        Some(7)
    );
    assert_eq!(
        report.get("outcome").and_then(|s| s.as_str()),
        Some("failed")
    );
    let reason = report
        .get("failure")
        .and_then(|s| s.as_str())
        .ok_or("missing failure")?;
    assert!(reason.contains('7'));
    Ok(())
}

#[test]
fn cli_run_fails_deterministically_on_misbehavior() -> TestResult {
    let capture = temp_capture("misbehavior.jsonl")?;
    for (behavior, failure_marker) in [
        ("malformed", "invalid plugin JSON"),
        ("wrong-schema", "unsupported plugin schema"),
        ("hang", "did not respond within"),
    ] {
        let output = Command::new(BIN)
            .args([
                "plugin",
                "run",
                "--timeout-ms",
                "700",
                "--capture",
                capture.to_str().ok_or("path")?,
                "--",
                BIN,
                "plugin",
                "fixture",
                "--behavior",
                behavior,
            ])
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{behavior} must exit 1 (stderr: {})",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["outcome"], "failed", "{behavior} must fail");
        let failure = report["failure"].as_str().ok_or("failure")?;
        assert!(
            failure.contains(failure_marker),
            "{behavior}: {failure:?} must name {failure_marker:?}"
        );
    }
    Ok(())
}

#[test]
fn cli_run_write_deadline_fires_when_plugin_stops_reading() -> TestResult {
    // A body large enough that streamed frames overrun the OS pipe buffer
    // while the deaf plugin never reads: the host's write deadline must
    // fire instead of blocking forever.
    let dir = std::env::temp_dir().join(format!("wiretap-plugin-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("deaf.jsonl");
    let body = "x".repeat(200_000);
    let mut lines = String::new();
    for seq in 0..8 {
        lines.push_str(&format!(
            "{{\"ev\":\"request\",\"seq\":{seq},\"t\":{},\"id\":{seq},\"method\":\"POST\",\"path\":\"/big\",\"headers\":{{}},\"body\":\"{body}\",\"side\":\"client\"}}\n",
            1000 + seq
        ));
    }
    std::fs::write(&path, lines)?;
    let output = Command::new(BIN)
        .args([
            "plugin",
            "run",
            "--timeout-ms",
            "1000",
            "--capture",
            path.to_str().ok_or("path")?,
            "--",
            BIN,
            "plugin",
            "fixture",
            "--behavior",
            "deaf",
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["outcome"], "failed");
    let failure = report["failure"].as_str().ok_or("failure")?;
    assert!(
        failure.contains("stopped reading stdin") || failure.contains("wall-clock deadline"),
        "deaf plugin must trip the write or run deadline, got {failure:?}"
    );
    assert_eq!(report["exit"]["killed"], true);
    Ok(())
}

#[tokio::test]
async fn service_invoke_exposes_inspect_and_run() -> TestResult {
    let capture = temp_capture("service.jsonl")?;
    let service = genesis_wiretap::service::WiretapService::new();
    let inspect = service
        .invoke(
            "wiretap_plugin_inspect",
            &serde_json::json!({
                "executable": BIN,
                "arguments": ["plugin", "fixture"]
            }),
        )
        .await
        .map_err(|error| format!("inspect: {error:?}"))?;
    assert_eq!(inspect["outcome"], "complete");
    assert_eq!(inspect["plugin"]["id"], "ai.tempext.wiretap.fixture");

    let run = service
        .invoke(
            "wiretap_plugin_run",
            &serde_json::json!({
                "executable": BIN,
                "arguments": ["plugin", "fixture"],
                "capture": capture.to_str().ok_or("path")?,
                "frames": 10
            }),
        )
        .await
        .map_err(|error| format!("run: {error:?}"))?;
    assert_eq!(run["outcome"], "complete");
    assert_eq!(run["frames_sent"], 2);
    assert_eq!(run["receipt"]["state"], "completed");

    // A relative executable path must be rejected by the allowlist gate.
    let rejected = service
        .invoke(
            "wiretap_plugin_inspect",
            &serde_json::json!({ "executable": "plugin" }),
        )
        .await;
    assert!(rejected.is_err(), "relative path must be rejected");
    Ok(())
}
