//! Exercise the installed-style CLI outside its source tree, without a server.

use serde_json::Value;
use std::error::Error;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_genesis-wiretap");
type TestResult = Result<(), Box<dyn Error>>;

fn inspect(args: &[&str]) -> std::io::Result<Output> {
    Command::new(BIN)
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
}

#[test]
fn opencode_demo_exposes_shapes_without_values() -> TestResult {
    let output = inspect(&["api", "--demo", "opencode"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let routes = report["routes"].as_array().ok_or("missing routes")?;
    assert_eq!(routes.len(), 5);
    let info = routes
        .iter()
        .find(|r| r["path"] == "/api/info")
        .ok_or("missing server info")?;
    assert_eq!(info["calls"], 2);
    assert!(
        routes
            .iter()
            .any(|r| r["path"] == "/api/event" && r["streamed"] == true)
    );
    assert!(routes.iter().any(|r| r["path"] == "/api/session/active"
        && r["response_fields"] == serde_json::json!(["data:object"])));
    assert!(!std::str::from_utf8(&output.stdout)?.contains("directory=demo"));
    Ok(())
}

#[test]
fn legacy_message_exposes_shapes_without_values() -> TestResult {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/fixtures/opencode-message.jsonl"
    );
    let output = inspect(&["api", "--log", file])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let routes = report["routes"].as_array().ok_or("missing routes")?;
    let post = routes
        .iter()
        .find(|r| r["method"] == "POST" && r["path"] == "/session/{sessionID}/message")
        .ok_or("missing message request")?;
    assert_eq!(post["statuses"], serde_json::json!([200]));
    assert_eq!(post["request_fields"], serde_json::json!(["parts:array"]));
    assert_eq!(
        post["response_fields"],
        serde_json::json!(["info:object", "parts:array"])
    );
    assert_eq!(post["query_keys"], serde_json::json!(["directory"]));
    let text = std::str::from_utf8(&output.stdout)?;
    for private in ["ses_demo", "demo prompt", "directory=", "authorization"] {
        assert!(!text.contains(private), "unexpected value: {private}");
    }
    Ok(())
}

#[test]
fn wireshark_rows_pair_by_request_frame_not_response_order() -> TestResult {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/fixtures/http-fields.tsv"
    );
    let output = inspect(&["api", "--tshark", file])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let routes = report["routes"].as_array().ok_or("missing routes")?;
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0]["path"], "/global/health");
    assert_eq!(routes[0]["statuses"], serde_json::json!([200]));
    assert_eq!(routes[1]["path"], "/session");
    assert_eq!(routes[1]["statuses"], serde_json::json!([404]));
    assert_eq!(routes[1]["query_keys"], serde_json::json!(["directory"]));
    assert!(!std::str::from_utf8(&output.stdout)?.contains("private"));
    Ok(())
}

#[test]
fn missing_input_does_not_consume_the_next_flag() -> TestResult {
    for mode in ["api", "tui"] {
        let output = inspect(&[mode, "--log", "--help"])?;
        assert_eq!(output.status.code(), Some(2));
        assert!(std::str::from_utf8(&output.stderr)?.contains("--log requires a value"));
    }
    Ok(())
}

#[test]
fn repeated_sources_fail_before_reading_a_file_or_entering_raw_mode() -> TestResult {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/fixtures/capture.jsonl");
    for mode in ["api", "tui"] {
        for (flag, value) in [("--log", file), ("--demo", "opencode"), ("--tshark", file)] {
            let joined = format!("{flag}={value}");
            for args in [
                &[mode, flag, "missing-input", &joined][..],
                &[mode, &joined, flag, value],
                &[mode, flag, value, flag, value],
                &[mode, &joined, &joined],
            ] {
                let output = inspect(args)?;
                assert_eq!(output.status.code(), Some(2), "{args:?}");
                assert!(output.stdout.is_empty());
                assert!(
                    std::str::from_utf8(&output.stderr)?.contains(&format!("duplicate {flag}"))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn an_empty_comparison_cannot_certify_a_match() -> TestResult {
    let path = std::env::temp_dir().join(format!("empty-compare-{}.jsonl", std::process::id()));
    let file = path.to_str().ok_or("non-UTF8 test path")?;
    for corpus in ["", "  \n // no requests\n"] {
        std::fs::write(&path, corpus)?;
        let output = inspect(&[
            "compare",
            "--a",
            "http://127.0.0.1:1",
            "--b",
            "http://127.0.0.1:1",
            "--requests",
            file,
        ])?;
        std::fs::remove_file(&path)?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(std::str::from_utf8(&output.stderr)?.contains("no executable requests"));
    }
    Ok(())
}

#[test]
fn opencode_openapi_has_paths_and_no_sample_values() -> TestResult {
    let output = inspect(&["api", "--demo", "opencode", "--format", "openapi"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["paths"].as_object().ok_or("missing paths")?.len(), 5);
    assert!(
        report["paths"]["/api/event"]["get"]["responses"]["200"]["content"]["text/event-stream"]
            .is_object()
    );
    let text = std::str::from_utf8(&output.stdout)?;
    assert!(!text.contains("localhost") && !text.contains("directory=demo"));
    Ok(())
}

#[test]
fn rejects_ambiguous_inputs_and_non_tshark_data() -> TestResult {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/fixtures/capture.jsonl");
    for args in [
        &["api", "--tshark", file][..],
        &["api", "--demo", "opencode", "--log", file],
        &["api", "--demo", "unknown"],
        &["tui", "--demo", "opencode", "--follow"],
        &["tui", "--demo", "opencode", "--format", "openapi"],
        &["api", "--demo", "opencode", "--format", "invalid"],
        &[
            "api",
            "--demo",
            "opencode",
            "--replay-target",
            "http://127.0.0.1:1",
        ],
        &[
            "tui",
            "--log",
            file,
            "--replay-target",
            "http://example.org",
        ],
        &[
            "tui",
            "--demo",
            "opencode",
            "--replay-target",
            "http://127.0.0.1:1",
        ],
    ] {
        let output = inspect(args)?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn an_open_console_does_not_start_without_a_lease_key() -> TestResult {
    let log = std::env::temp_dir().join(format!("wiretap-open-{}", std::process::id()));
    std::fs::write(&log, "")?;
    let path = log.to_str().ok_or("path not utf-8")?;
    for mode in ["console", "workbench"] {
        // Documentation address: nothing can bind it, so only the rule can answer.
        let output = Command::new(BIN)
            .env_remove("GENESIS_WIRETAP_LEASE_KEY")
            .env_remove("GENESIS_WIRETAP_TLS_CERT")
            .env_remove("GENESIS_WIRETAP_TLS_KEY")
            .args([mode, "--log", path, "--host", "192.0.2.1"])
            .output()?;
        let error = String::from_utf8(output.stderr)?;
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(
            error.contains("requires GENESIS_WIRETAP_LEASE_KEY"),
            "{mode}: {error}"
        );
    }
    std::fs::remove_file(log)?;
    Ok(())
}

#[test]
fn an_open_console_or_proxy_does_not_start_without_tls() -> TestResult {
    let log = std::env::temp_dir().join(format!("wiretap-open-tls-{}", std::process::id()));
    std::fs::write(&log, "")?;
    let path = log.to_str().ok_or("path not utf-8")?;
    let mut checked = 0usize;
    for mode in ["console", "workbench", "proxy"] {
        let mut command = Command::new(BIN);
        command
            .env("GENESIS_WIRETAP_LEASE_KEY", "ab".repeat(32))
            .env_remove("GENESIS_WIRETAP_TLS_CERT")
            .env_remove("GENESIS_WIRETAP_TLS_KEY")
            .args([mode, "--log", path, "--host", "192.0.2.1"]);
        if mode == "proxy" {
            command.args(["--upstream", "http://127.0.0.1:1"]);
        }
        let output = command.output()?;
        let error = String::from_utf8(output.stderr)?;
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(
            error.contains("GENESIS_WIRETAP_TLS_CERT") && error.contains("GENESIS_WIRETAP_TLS_KEY"),
            "{mode}: {error}"
        );
        checked += 1;
    }
    std::fs::remove_file(log)?;
    assert_eq!(checked, 3);
    Ok(())
}

/// `::ffff:127.0.0.1` reaches only this computer but does not count as
/// loopback, so it takes the path of an open address: TLS plus a lease.
#[cfg(unix)]
#[tokio::test]
async fn an_open_console_serves_tls_and_enforces_single_use_lease() -> TestResult {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, BufReader};

    genesis_wiretap::proxy::ensure_tls_provider()?;

    let dir = std::env::temp_dir().join(format!("wiretap-leased-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log = dir.join("capture.jsonl");
    std::fs::write(&log, "PRIVATE\n")?;
    let cert_file = dir.join("server.crt");
    let key_file = dir.join("server.key");

    // Mint an ephemeral test CA and leaf covering localhost, 127.0.0.1, and spoke.example.
    let ca_key = rcgen::KeyPair::generate()?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let leaf_key = rcgen::KeyPair::generate()?;
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "spoke.example".to_string()])?;
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    std::fs::write(&cert_file, format!("{}{}", leaf_cert.pem(), ca_cert.pem()))?;
    std::fs::write(&key_file, leaf_key.serialize_pem())?;

    let lease_key = "ab".repeat(32);
    let authorizer = genesis_wiretap::security::LeaseAuthorizer::from_hex_key(&lease_key)?;
    let ca_root_pem = ca_cert.pem().into_bytes();
    let path = log.to_str().ok_or("path not utf-8")?;

    let mut checked = 0usize;
    for (mode, forwarded) in [("console", 404u16), ("proxy", 502u16)] {
        let mut command = tokio::process::Command::new(BIN);
        command
            .env("GENESIS_WIRETAP_LEASE_KEY", &lease_key)
            .env("GENESIS_WIRETAP_TLS_CERT", &cert_file)
            .env("GENESIS_WIRETAP_TLS_KEY", &key_file)
            .args([mode, "--log", path, "--host", "::ffff:127.0.0.1"])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true);
        if mode == "proxy" {
            command.args(["--upstream", "http://127.0.0.1:1"]);
        }
        let mut child = command.spawn()?;
        let outcome = async {
            let stdout = child.stdout.take().ok_or("no output")?;
            let mut lines = BufReader::new(stdout).lines();
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await??
                .ok_or("child exited without printing banner")?;
            assert!(
                line.contains("https://"),
                "{mode}: expected https banner, got {line}"
            );
            let port_part = line
                .split("127.0.0.1]:")
                .nth(1)
                .ok_or_else(|| line.clone())?;
            let port: u16 = port_part
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()?;
            let client = genesis_wiretap::http_client::HttpClient::builder()
                .add_root_pem(&ca_root_pem)
                .resolve("spoke.example", SocketAddr::from(([127, 0, 0, 1], port)))
                .timeout(Duration::from_secs(10))
                .build()?;
            let base = format!("https://spoke.example:{port}");

            // Console page accepts its own non-loopback Host without a lease.
            let page = client.get(format!("{base}/__wiretap/")).send().await?;
            assert_eq!(page.status().as_u16(), 200, "{mode}: page status");

            // Log route refuses requests without a lease with 403 and no capture body.
            let denied = client.get(format!("{base}/__wiretap/log")).send().await?;
            let denied_status = denied.status().as_u16();
            let denied_body = denied.text().await?;
            assert_eq!(denied_status, 403, "{mode}: {denied_body}");
            assert!(!denied_body.contains("PRIVATE"));

            // Log route accepts its own non-loopback Host with a valid single-use lease.
            let token = authorizer.issue(&["fs.read"], Duration::from_secs(60))?;
            let allowed = client
                .get(format!("{base}/__wiretap/log"))
                .header(genesis_wiretap::security::LEASE_HEADER, &token)
                .send()
                .await?;
            assert_eq!(allowed.status().as_u16(), 200, "{mode}: leased log");
            assert!(allowed.text().await?.contains("PRIVATE"));

            // Reusing the same lease returns 403.
            let reused = client
                .get(format!("{base}/__wiretap/log"))
                .header(genesis_wiretap::security::LEASE_HEADER, &token)
                .send()
                .await?;
            assert_eq!(reused.status().as_u16(), 403, "{mode}: reused lease");

            let other = client.get(format!("{base}/other")).send().await?;
            assert_eq!(other.status().as_u16(), forwarded, "{mode}: /other");
            Ok::<(), Box<dyn Error>>(())
        }
        .await;
        let _ = child.kill().await; // Stop the test child regardless of assertion outcome.
        let _ = child.wait().await; // Reap the stopped test child before cleanup.
        outcome?;
        checked += 1;
    }
    std::fs::remove_dir_all(&dir)?;
    assert_eq!(checked, 2);
    Ok(())
}

/// `tail` is a view. It skips a bad line, and it stops at a line it cannot hold.
#[test]
fn tail_reader_policy_is_bounded() -> TestResult {
    let path = std::env::temp_dir().join(format!("wiretap-tail-cli-{}", std::process::id()));
    let log = path.to_str().ok_or("path not utf-8")?;
    let note = |text| format!(r#"{{"ev":"note","seq":1,"t":0,"text":"{text}"}}"#);
    std::fs::write(
        &path,
        [&note("one"), "{\"ev\":", &note("two"), ""].join("\n"),
    )?;
    let malformed = inspect(&["tail", "--log", log])?;
    std::fs::File::create(&path)?.set_len(32 * 1024 * 1024 + 1)?;
    let oversized = inspect(&["tail", "--log", log])?;
    std::fs::remove_file(&path)?;
    let shown = String::from_utf8(malformed.stdout)?;
    assert!(malformed.status.success());
    assert_eq!(shown.lines().count(), 2, "{shown}");
    assert!(shown.contains("one") && shown.contains("two"), "{shown}");
    assert!(!oversized.status.success());
    assert!(String::from_utf8(oversized.stderr)?.contains("longer than 33554432 bytes"));
    Ok(())
}

/// The frame checks of `gma tools --conformance --tui`. Those probes pass a
/// repository path. Wiretap reads captures, so these name a source instead.
#[cfg(feature = "tui")]
#[test]
fn one_plain_frame_passes_the_suite_probes() -> TestResult {
    let frame = |extra: &[&str]| -> Result<String, Box<dyn Error>> {
        let mut args = vec!["tui", "--demo", "mcp", "--once"];
        args.extend(extra);
        let output = inspect(&args)?;
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {error}");
        let text = String::from_utf8(output.stdout)?;
        assert!(!text.trim().is_empty() && !text.contains('\x1b'), "{text}");
        Ok(text)
    };
    let floor = frame(&["--width", "32", "--height", "9"])?;
    assert!(
        floor.contains("quit") && floor.lines().count() == 9,
        "{floor}"
    );
    for (width, height) in [(40, 12), (80, 24), (84, 44), (114, 36)] {
        let (w, h) = (width.to_string(), height.to_string());
        let text = frame(&["--width", &w, "--height", &h])?;
        assert_eq!(text.lines().count(), height);
        assert!(
            text.lines().all(|line| line.chars().count() <= width),
            "{text}"
        );
    }
    let plain = frame(&["--no-color", "--no-unicode"])?;
    assert!(plain.is_ascii() && plain.contains("quit"), "{plain}");
    frame(&["--theme", "genesis-light"])?;
    let picker = inspect(&["tui", "--once"])?;
    assert!(String::from_utf8(picker.stdout)?.contains("Offline demos"));
    Ok(())
}

#[cfg(feature = "tui")]
#[test]
fn display_flags_fail_before_the_terminal_changes() -> TestResult {
    let source = ["tui", "--demo", "mcp"];
    for (extra, message) in [
        (
            &["--theme", "dark"][..],
            "--theme must be genesis-dark or genesis-light",
        ),
        (&["--once", "--width", "23"], "--width must be 24 to 240"),
        (&["--once", "--height", "97"], "--height must be 6 to 96"),
        (&["--once", "--width", "wide"], "--width must be 24 to 240"),
        (&["--width", "80"], "--width requires --once"),
        (&["--once=yes"], "--once does not accept a value"),
    ] {
        let output = inspect(&[&source[..], extra].concat())?;
        assert_eq!(output.status.code(), Some(2), "{extra:?}");
        assert!(output.stdout.is_empty(), "{extra:?}");
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(message), "{extra:?}: {error}");
    }
    let log = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/fixtures/capture.jsonl");
    let output = inspect(&["tui", "--log", log, "--follow", "--once"])?;
    assert_eq!(output.status.code(), Some(2));
    // The flags belong to `tui`, not to the JSON inventory.
    let output = inspect(&["api", "--demo", "mcp", "--once"])?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}

#[cfg(feature = "tui")]
#[test]
fn a_pipe_gets_an_instruction_instead_of_control_codes() -> TestResult {
    for args in [&["tui"][..], &["tui", "--demo", "mcp"]] {
        let output = inspect(args)?;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(String::from_utf8(output.stderr)?.contains("--once"));
    }
    Ok(())
}

#[cfg(not(feature = "tui"))]
#[test]
fn tui_cli_reports_feature_requirement_when_disabled() -> TestResult {
    let output = inspect(&["tui", "--demo", "mcp"])?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("--features tui"), "{stderr}");
    Ok(())
}
