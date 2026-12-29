#![cfg(unix)]

//! CLI smoke proof for the canonical service-backed doctor operation.

use std::error::Error;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
            "wiretap-doctor-cli-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn install_fixture_tools(directory: &TestDir) -> TestResult {
    let report = serde_json::json!({
        "status": "info",
        "summary": { "ready_for_normal_use": true },
        "findings": []
    })
    .to_string();
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'fixture 1.0 %s\\n' \"${{GENESIS_WIRETAP_LEASE_KEY:-unset}}\"\nelse\n  printf '%s\\n' '{report}'\nfi\n"
    );
    for name in [
        "genesis-serve",
        "opencode",
        "curl",
    ] {
        let path = directory.path().join(name);
        std::fs::write(&path, &script)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn doctor_command(directory: &TestDir) -> Command {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../genesis.toml");
    let mut command = Command::new(BIN);
    command
        .args(["doctor", "--json", "--manifest"])
        .arg(manifest)
        .arg("--osm-path")
        .arg(directory.path())
        .env("PATH", directory.path())
        .env("GENESIS_SERVE_BIN", directory.path().join("genesis-serve"));
    command
        .env_remove("GENESIS_WIRETAP_LEASE_KEY")
        .env_remove("GENESIS_WIRETAP_TLS_CERT")
        .env_remove("GENESIS_WIRETAP_TLS_KEY");
    command
}

#[test]
fn cli_json_smoke_is_all_green() -> TestResult {
    let directory = TestDir::new()?;
    install_fixture_tools(&directory)?;
    let output = doctor_command(&directory).output()?;
    assert!(
        output.status.success(),
        "doctor stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["schema"], "ai.tempext.wiretap.doctor/v1");
    #[cfg(not(feature = "gmcp-sidecar"))]
    {
        assert_eq!(report["status"], "warning");
        assert_eq!(report["summary"]["skipped"], 3);
        assert_eq!(report["summary"]["failed"], 0);
    }
    assert_eq!(report["summary"]["required_failed"], 0);
    Ok(())
}

#[test]
fn cli_exits_one_when_a_required_check_fails() -> TestResult {
    let directory = TestDir::new()?;
    install_fixture_tools(&directory)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port().to_string();
    let output = doctor_command(&directory)
        .args(["--listen", &port])
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["status"], "fail");
    assert_eq!(report["summary"]["required_failed"], 1);
    Ok(())
}

#[test]
fn child_processes_do_not_receive_the_lease_secret() -> TestResult {
    let directory = TestDir::new()?;
    install_fixture_tools(&directory)?;
    let canary = "a".repeat(64);
    let output = doctor_command(&directory)
        .env("GENESIS_WIRETAP_LEASE_KEY", &canary)
        .output()?;
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&canary));
    Ok(())
}

#[test]
fn unknown_doctor_flags_exit_two() -> TestResult {
    let directory = TestDir::new()?;
    install_fixture_tools(&directory)?;
    let output = doctor_command(&directory)
        .args(["--lissten", "43123"])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected doctor flag --lissten"));
    Ok(())
}

#[test]
fn invalid_doctor_values_exit_two_without_reflection() -> TestResult {
    let directory = TestDir::new()?;
    install_fixture_tools(&directory)?;
    let canary = "argument-secret-canary";
    let output = doctor_command(&directory)
        .args(["--listen", canary])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(canary));

    let output = doctor_command(&directory)
        .args(["--host", canary])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(canary));
    Ok(())
}

#[test]
fn positional_doctor_arguments_exit_two_without_reflection() -> TestResult {
    let canary = "argument-secret-canary";
    let output = Command::new(BIN).args(["doctor", canary]).output()?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unexpected positional argument"));
    assert!(!stderr.contains(canary));
    Ok(())
}

#[test]
fn valued_boolean_doctor_flags_exit_two_without_reflection() -> TestResult {
    let canary = "argument-secret-canary";
    let valued_flag = format!("--json={canary}");
    let output = Command::new(BIN)
        .args(["doctor", valued_flag.as_str()])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--json does not accept a value"));
    assert!(!stderr.contains(canary));
    Ok(())
}

#[test]
fn unknown_flags_stop_every_mode() -> TestResult {
    for mode in [
        "proxy",
        "up",
        "console",
        "workbench",
        "intercept",
        "trust-env",
        "shell",
        "mcp-setup",
        "tail",
        "compare",
        "run",
        "replay",
        "doctor",
        "sanitize",
        "sidecar",
        "tui",
        "api",
        "mcp",
        "describe",
        "health",
        "version",
        "stdio",
        "connectors list",
        "plugin fixture",
    ] {
        let output = Command::new(BIN)
            .args(mode.split(' '))
            .args(["--ouput", "report.json"])
            .stdin(std::process::Stdio::null())
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{mode}: {stderr}");
        assert!(stderr.contains("--ouput"), "{mode}: {stderr}");
    }
    let described = Command::new(BIN).args(["describe", "--json"]).output()?;
    assert!(described.status.success());
    Ok(())
}

#[test]
fn version_describe_and_health_accept_format_json_and_reject_invalid() -> TestResult {
    for args in [
        &["version", "--format", "json"][..],
        &["version", "--format=json"][..],
    ] {
        let ver_json = Command::new(BIN).args(args).output()?;
        assert_eq!(ver_json.status.code(), Some(0), "{args:?}");
        let ver_val: serde_json::Value = serde_json::from_slice(&ver_json.stdout)?;
        assert_eq!(
            ver_val.get("version").and_then(serde_json::Value::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    for args in [
        &["version", "--format", "human"][..],
        &["version", "--format=human"][..],
        &["version", "--format", "plain"][..],
    ] {
        let ver_human = Command::new(BIN).args(args).output()?;
        assert_eq!(ver_human.status.code(), Some(0), "{args:?}");
        assert_eq!(
            String::from_utf8(ver_human.stdout)?.trim(),
            format!("genesis-wiretap {}", env!("CARGO_PKG_VERSION"))
        );
    }

    for help_args in [
        &["version", "--help"][..],
        &["version", "-h"][..],
        &["describe", "--help"][..],
        &["describe", "-h"][..],
        &["health", "--help"][..],
        &["health", "-h"][..],
    ] {
        let help = Command::new(BIN).args(help_args).output()?;
        assert_eq!(help.status.code(), Some(0), "{help_args:?}");
        assert!(
            String::from_utf8(help.stdout)?.contains("USAGE:"),
            "{help_args:?}"
        );
    }

    for bad in [
        &["version", "--format"][..],
        &["version", "--format", "xml"][..],
        &["version", "--format", "--help"][..],
        &["version", "--format", "-h"][..],
        &["version", "--format", "yaml", "--help"][..],
        &["version", "--bogus", "--help"][..],
        &["version", "--json=true"][..],
        &["version", "--json", "--format", "human"][..],
        &["version", "--format", "json", "--format", "plain"][..],
        &["describe", "--format", "human"][..],
        &["describe", "--format", "json", "--format", "json"][..],
        &["health", "--format", "plain"][..],
        &["health", "--format", "json", "--format", "json"][..],
    ] {
        let out = Command::new(BIN).args(bad).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for mode in ["describe", "health"] {
        let out = Command::new(BIN)
            .args([mode, "--format", "json"])
            .output()?;
        assert_eq!(out.status.code(), Some(0), "{mode}");
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert!(parsed.is_object(), "{mode}: {parsed}");
    }
    Ok(())
}

#[test]
fn connectors_list_and_check_emit_valid_json_and_handle_help() -> TestResult {
    let dir = TestDir::new()?;
    let empty_dir = dir.path().join("empty");
    let nonexistent_dir = dir.path().join("does-not-exist");
    let conn_dir = dir.path().join("populated");
    let sample_dir = conn_dir.join("sample");
    let broken_dir = conn_dir.join("broken");
    std::fs::create_dir_all(&empty_dir)?;
    std::fs::create_dir_all(&sample_dir)?;
    std::fs::create_dir_all(&broken_dir)?;
    std::fs::write(
        sample_dir.join("connector.toml"),
        concat!(
            "id = \"sample\"\n",
            "name = \"Sample Protocol\"\n",
            "version = \"0.1.0\"\n",
            "protocols = [\"http\"]\n",
            "transports = [\"http\"]\n",
            "blind_spots = [\"encrypted payloads outside loopback\"]\n",
        ),
    )?;
    std::fs::write(
        broken_dir.join("connector.toml"),
        concat!(
            "id = \"broken\"\n",
            "name = \"Broken Protocol\"\n",
            "version = \"0.1.0\"\n",
            "protocols = [\"http\"]\n",
            "blind_spots = [\"missing declared script\"]\n",
            "[[scripts]]\n",
            "name = \"unshipped\"\n",
        ),
    )?;

    let list_json = Command::new(BIN)
        .args(["connectors", "list", "--json", "--connectors-dir"])
        .arg(&conn_dir)
        .output()?;
    assert_eq!(
        list_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&list_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&list_json.stdout)?;
    let arr = parsed
        .as_array()
        .ok_or("connectors list --json must return an array")?;
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], "broken");
    assert_eq!(arr[1]["id"], "sample");
    assert_eq!(arr[1]["version"], "0.1.0");
    assert_eq!(arr[1]["protocols"][0], "http");

    let list_fmt = Command::new(BIN)
        .args(["connectors", "list", "--format", "json", "--connectors-dir"])
        .arg(&conn_dir)
        .output()?;
    assert_eq!(list_fmt.status.code(), Some(0));
    let parsed_fmt: serde_json::Value = serde_json::from_slice(&list_fmt.stdout)?;
    assert_eq!(parsed_fmt, parsed);

    for fmt in ["human", "plain"] {
        let plain = Command::new(BIN)
            .args(["connectors", "list", "--format", fmt, "--connectors-dir"])
            .arg(&conn_dir)
            .output()?;
        assert_eq!(plain.status.code(), Some(0), "{fmt}");
        let stdout = String::from_utf8(plain.stdout)?;
        assert!(stdout.contains("sample"), "{fmt}: {stdout}");
        assert!(serde_json::from_str::<serde_json::Value>(&stdout).is_err());
    }

    for empty_target in [&empty_dir, &nonexistent_dir] {
        let list_empty = Command::new(BIN)
            .args(["connectors", "list", "--json", "--connectors-dir"])
            .arg(empty_target)
            .output()?;
        assert_eq!(list_empty.status.code(), Some(0), "{empty_target:?}");
        let empty_val: serde_json::Value = serde_json::from_slice(&list_empty.stdout)?;
        assert_eq!(empty_val, serde_json::json!([]));
    }

    // `-h` as a flag value to `--connectors-dir` must not trigger help.
    let dir_dash_h = Command::new(BIN)
        .args(["connectors", "list", "--json", "--connectors-dir", "-h"])
        .current_dir(dir.path())
        .output()?;
    assert_eq!(dir_dash_h.status.code(), Some(0));
    let dir_dash_h_val: serde_json::Value = serde_json::from_slice(&dir_dash_h.stdout)?;
    assert_eq!(dir_dash_h_val, serde_json::json!([]));

    let show_fmt = Command::new(BIN)
        .args([
            "connectors",
            "show",
            "sample",
            "--format",
            "json",
            "--connectors-dir",
        ])
        .arg(&conn_dir)
        .output()?;
    assert_eq!(show_fmt.status.code(), Some(0));
    let show_val: serde_json::Value = serde_json::from_slice(&show_fmt.stdout)?;
    assert_eq!(show_val["manifest"]["id"], "sample");

    let check_json = Command::new(BIN)
        .args([
            "connectors",
            "check",
            "sample",
            "--json",
            "--connectors-dir",
        ])
        .arg(&conn_dir)
        .output()?;
    assert_eq!(check_json.status.code(), Some(0));
    let check_val: serde_json::Value = serde_json::from_slice(&check_json.stdout)?;
    assert_eq!(check_val["id"], "sample");
    assert_eq!(check_val["ok"], true);
    assert_eq!(check_val["exit_code"], 0);

    for failing_id in ["missing", "broken"] {
        let check_fail = Command::new(BIN)
            .args([
                "connectors",
                "check",
                failing_id,
                "--json",
                "--connectors-dir",
            ])
            .arg(&conn_dir)
            .output()?;
        assert_eq!(check_fail.status.code(), Some(1), "{failing_id}");
        let fail_val: serde_json::Value = serde_json::from_slice(&check_fail.stdout)?;
        assert_eq!(fail_val["id"], failing_id);
        assert_eq!(fail_val["ok"], false);
        assert_eq!(fail_val["exit_code"], 1);
    }

    for help_args in [
        &["connectors", "--help"][..],
        &["connectors", "-h"][..],
        &["connectors", "help"][..],
        &["connectors", "list", "--help"][..],
        &["connectors", "list", "-h"][..],
        &["connectors", "show", "--help"][..],
        &["connectors", "show", "-h"][..],
        &["connectors", "check", "--help"][..],
        &["connectors", "check", "-h"][..],
    ] {
        let help = Command::new(BIN).args(help_args).output()?;
        assert_eq!(help.status.code(), Some(0), "{help_args:?}");
        assert!(
            String::from_utf8(help.stdout)?.contains("USAGE:"),
            "{help_args:?}"
        );
    }

    for bad in [
        &["connectors", "--help", "extra"][..],
        &["connectors", "bogus", "--help"][..],
        &["connectors", "list", "--format", "yaml"][..],
        &["connectors", "list", "--format", "--help"][..],
        &["connectors", "list", "--format", "-h"][..],
        &["connectors", "list", "--format", "yaml", "--help"][..],
        &["connectors", "list", "--connectors-dir", "--help"][..],
        &["connectors", "list", "--connectors-dir", ""][..],
        &["connectors", "list", "--bogus", "--help"][..],
        &["connectors", "list", "--json=true", "--help"][..],
        &["connectors", "list", "--json", "--format", "human"][..],
        &[
            "connectors",
            "list",
            "--json",
            "--format",
            "human",
            "--help",
        ][..],
        &[
            "connectors",
            "list",
            "--format",
            "json",
            "--format",
            "plain",
        ][..],
        &[
            "connectors",
            "list",
            "--connectors-dir",
            "a",
            "--connectors-dir",
            "b",
        ][..],
        &["connectors", "list", "unexpected-extra"][..],
        &["connectors", "list", "unexpected-extra", "--help"][..],
        &["connectors", "show", "sample", "--bogus", "-h"][..],
        &["connectors", "list", "--from", "mcp"][..],
        &["connectors", "show", "sample", "--out", "tmp"][..],
    ] {
        let out = Command::new(BIN).args(bad).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Without --connectors-dir (from an empty working dir), all built-in connectors load.
    let builtin_list = Command::new(BIN)
        .args(["connectors", "list", "--json"])
        .current_dir(&empty_dir)
        .env_remove("WIRETAP_CONNECTORS_DIR")
        .env("XDG_CONFIG_HOME", &empty_dir)
        .output()?;
    assert_eq!(
        builtin_list.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&builtin_list.stderr)
    );
    let builtin_val: serde_json::Value = serde_json::from_slice(&builtin_list.stdout)?;
    let builtin_arr = builtin_val
        .as_array()
        .ok_or("built-in connectors list must be JSON array")?;
    assert!(
        builtin_arr.len() >= 18,
        "expected >= 18 built-in connectors, got {}",
        builtin_arr.len()
    );
    assert!(
        builtin_arr
            .iter()
            .any(|item| item["id"] == "webui-axum-tower" && item["source"] == "built-in")
    );
    assert!(
        builtin_arr
            .iter()
            .any(|item| item["id"] == "anthropic" && item["source"] == "built-in")
    );

    // `connectors init --from webui-axum-tower` forks locally and passes `connectors check`.
    let init_out = dir.path().join("init-lib");
    let init_cmd = Command::new(BIN)
        .args([
            "connectors",
            "init",
            "my-axum",
            "--from",
            "webui-axum-tower",
            "--json",
            "--out",
        ])
        .arg(&init_out)
        .current_dir(&empty_dir)
        .env_remove("WIRETAP_CONNECTORS_DIR")
        .env("XDG_CONFIG_HOME", &empty_dir)
        .output()?;
    assert_eq!(
        init_cmd.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&init_cmd.stderr)
    );
    let check_fork = Command::new(BIN)
        .args([
            "connectors",
            "check",
            "my-axum",
            "--json",
            "--connectors-dir",
        ])
        .arg(&init_out)
        .output()?;
    assert_eq!(
        check_fork.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&check_fork.stderr)
    );

    Ok(())
}
