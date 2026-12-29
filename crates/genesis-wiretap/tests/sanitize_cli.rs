#![cfg(unix)]

//! Built-CLI proof for deterministic sanitized capture export.

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_genesis-wiretap");
static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-sanitize-cli-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(directory: &TestDir) -> TestResult {
    const REDACT_FIELD: &str = "password";
    let body = serde_json::json!({ REDACT_FIELD: "body-secret-canary" }).to_string();
    let event = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "POST",
        "path": "/v1?token=query-secret-canary",
        "headers": { "Authorization": "Bearer header-secret-canary" },
        "body": body,
        "side": "upstream"
    });
    let mut capture = serde_json::to_vec(&event)?;
    capture.push(b'\n');
    std::fs::write(directory.join("raw.jsonl"), capture)?;
    let policy = serde_json::json!({
        "schema": "ai.tempext.wiretap.sanitize-policy/v1",
        "id": "cli-fixture",
        "revision": "1",
        "json_fields": [{ "id": "password", "name": "password" }]
    });
    std::fs::write(directory.join("policy.json"), serde_json::to_vec(&policy)?)?;
    Ok(())
}

#[test]
fn cli_sanitizes_without_mutating_raw_capture() -> TestResult {
    let directory = TestDir::new()?;
    fixture(&directory)?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    let policy = directory.join("policy.json");
    let before = std::fs::read(&capture)?;
    let result = Command::new(BIN)
        .arg("sanitize")
        .arg("--capture")
        .arg(&capture)
        .arg("--output")
        .arg(&output)
        .arg("--receipt")
        .arg(&receipt)
        .arg("--policy")
        .arg(&policy)
        .output()?;
    assert!(
        result.status.success(),
        "sanitize stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        report["receipt"]["schema"],
        "ai.tempext.wiretap.sanitize-receipt/v1"
    );
    assert_eq!(report["receipt"]["source"]["reverified_unchanged"], true);
    assert_eq!(std::fs::read(&capture)?, before);
    let sanitized = std::fs::read_to_string(output)?;
    let stored_receipt = std::fs::read_to_string(receipt)?;
    for canary in [
        "header-secret-canary",
        "query-secret-canary",
        "body-secret-canary",
    ] {
        assert!(!sanitized.contains(canary));
        assert!(!stored_receipt.contains(canary));
    }
    Ok(())
}

#[test]
fn malformed_sanitize_invocations_exit_two() -> TestResult {
    let missing = Command::new(BIN)
        .args(["sanitize", "--capture", "raw.jsonl"])
        .output()?;
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--output is required"));

    let unknown = Command::new(BIN)
        .args([
            "sanitize",
            "--capture",
            "raw.jsonl",
            "--output",
            "derived.jsonl",
            "--inline-secret",
            "secret-canary",
        ])
        .output()?;
    assert_eq!(unknown.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("unexpected sanitize flag --inline-secret"));
    assert!(!stderr.contains("secret-canary"));

    let empty = Command::new(BIN)
        .args(["sanitize", "--capture=", "--output", "derived.jsonl"])
        .output()?;
    assert_eq!(empty.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty.stderr).contains("--capture must not be empty"));
    Ok(())
}
