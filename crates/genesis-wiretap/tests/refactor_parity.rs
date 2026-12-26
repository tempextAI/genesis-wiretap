#![cfg(unix)]

//! Golden outputs for the modules split under `genesis-wiretap-1fw0c2`.
//!
//! Each test runs the built binary and compares its whole output with a file.
//! Only values that change per run or per build are replaced, and only after a
//! check against the real value or its form. To accept an intended change, run the
//! tests with `WIRETAP_UPDATE_GOLDEN=1`, review the fixture diff, then run them
//! again without it. An update run always fails.

use std::error::Error;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_genesis-wiretap");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/refactor")
        .join(name)
}

fn assert_golden(name: &str, actual: &str) -> TestResult {
    let path = fixture(name);
    if std::env::var_os("WIRETAP_UPDATE_GOLDEN").is_some_and(|value| value == "1") {
        std::fs::write(&path, actual)?;
        return Err(format!("{name} was rewritten; review it and run again").into());
    }
    let expected = std::fs::read_to_string(&path)?;
    for (index, (want, got)) in expected.lines().zip(actual.lines()).enumerate() {
        assert_eq!(got, want, "{name} line {}", index + 1);
    }
    assert_eq!(actual.lines().count(), expected.lines().count(), "{name}");
    Ok(())
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> std::io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("wiretap-golden-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path.canonicalize()?))
    }

    fn text(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap_or_default();
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().unwrap_or_default();
        if let Err(error) = self.0.wait() {
            eprintln!("golden child: {error}");
        }
    }
}

/// Replace the port after a loopback or wildcard address.
fn mask_ports(text: &str) -> String {
    let mut masked = String::new();
    let mut rest = text;
    while let Some(at) = ["127.0.0.1:", "0.0.0.0:"]
        .iter()
        .filter_map(|host| rest.find(host).map(|at| at + host.len()))
        .min()
    {
        masked.push_str(&rest[..at]);
        rest = &rest[at..];
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        if digits > 0 {
            masked.push_str("<PORT>");
            rest = &rest[digits..];
        }
    }
    masked + rest
}


#[test]
fn sanitize_output_matches_golden() -> TestResult {
    let directory = TestDir::new("sanitize")?;
    let policy = directory.0.join("policy.json");
    std::fs::write(
        &policy,
        json!({
            "schema": "ai.tempext.wiretap.sanitize-policy/v1",
            "id": "golden",
            "revision": "1",
            "json_fields": [{ "id": "client-secret", "name": "client_secret" }],
            "query_parameters": [{ "id": "custom", "name": "custom" }],
            "literals": [{ "id": "literal", "value": "CANARY-literal" }]
        })
        .to_string(),
    )?;
    let output = directory.0.join("derived.jsonl");
    let run = Command::new(BIN)
        .arg("sanitize")
        .arg("--capture")
        .arg(fixture("sanitize-input.jsonl"))
        .arg("--output")
        .arg(&output)
        .arg("--policy")
        .arg(&policy)
        .output()?;
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let report = String::from_utf8(run.stdout)?.replace(&directory.text(), "<DIR>");
    let derived = std::fs::read_to_string(&output)?;
    assert!(!derived.contains("CANARY"), "{derived}");
    // Digests stay exact: they prove the bytes, and nothing here varies.
    let golden = json!({
        "report": serde_json::from_str::<Value>(&report)?,
        "derived": derived.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?
    });
    assert_golden(
        "sanitize-output.json",
        &format!("{}\n", serde_json::to_string_pretty(&golden)?),
    )
}


#[test]
fn stdio_output_matches_golden() -> TestResult {
    let directory = TestDir::new("stdio")?;
    let log = directory.0.join("wire.jsonl");
    // Reply only after the input ends, so the event order is fixed.
    let script = r#"cat >/dev/null; echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}'; echo '{"jsonrpc":"2.0","id":"two","error":{"code":-32602,"message":"bad"}}'; echo plain; exit 3"#;
    let run = Command::new(BIN)
        .args(["stdio", "--profile", "mcp", "--no-console", "--log"])
        .arg(&log)
        .args(["--", "/bin/sh", "-c", script])
        .stdin(std::fs::File::open(fixture("stdio-input.jsonl"))?)
        .output()?;
    let mut golden = json!({
        "exit": run.status.code(),
        "stdout": String::from_utf8(run.stdout)?,
        "stderr": String::from_utf8(run.stderr)?.replace(&directory.text(), "<DIR>"),
    })
    .to_string();
    for line in std::fs::read_to_string(&log)?.lines() {
        let mut event: Value = serde_json::from_str(line)?;
        let clock = event.get_mut("t").ok_or("missing clock")?;
        assert!(clock.as_u64().is_some_and(|elapsed| elapsed < 60_000));
        *clock = json!(0);
        golden.push_str(&format!("\n{event}"));
    }
    golden.push('\n');
    assert_golden("stdio-output.jsonl", &golden)
}

type Output = Box<dyn BufRead + Send>;

/// The address a surface announces. Keep the reader: a closed pipe would stop
/// the child at its next line of output.
fn announced(mut stream: Output) -> Result<(String, Output), Box<dyn Error>> {
    let mut line = String::new();
    while stream.read_line(&mut line)? > 0 {
        let port = line.split_whitespace().find_map(|word| {
            let rest = word.strip_prefix("http://127.0.0.1:")?;
            Some(rest.split('/').next().unwrap_or(rest).to_string())
        });
        if let Some(port) = port {
            return Ok((format!("http://127.0.0.1:{port}"), stream));
        }
        line.clear();
    }
    Err("the surface announced no address".into())
}

#[tokio::test]
async fn console_routes_match_golden() -> TestResult {
    let directory = TestDir::new("console")?;
    let log = directory.0.join("wire.jsonl");
    std::fs::write(
        &log,
        "{\"ev\":\"note\",\"seq\":0,\"t\":0,\"text\":\"kept\"}\n",
    )?;
    let mut golden = serde_json::Map::new();
    for surface in ["proxy", "console", "stdio"] {
        let mut command = Command::new(BIN);
        match surface {
            "proxy" => command.args(["proxy", "--listen", "0", "--upstream", "http://127.0.0.1:1"]),
            "console" => command
                .args(["console", "--listen", "0", "--log"])
                .arg(&log),
            _ => command.args(["stdio", "--", "/bin/cat"]),
        };
        let mut child = Running(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let stream: Output = if surface == "stdio" {
            Box::new(BufReader::new(child.0.stderr.take().ok_or("stderr")?))
        } else {
            Box::new(BufReader::new(child.0.stdout.take().ok_or("stdout")?))
        };
        let (url, _open) = announced(stream)?;
        let client = genesis_wiretap::http_client::HttpClient::new()?;
        let mut routes = serde_json::Map::new();
        for (method, path) in [
            ("GET", "/__wiretap/"),
            ("GET", "/__wiretap/log"),
            ("GET", "/__wiretap/ws"),
            ("POST", "/__wiretap/replay?id=99"),
            ("GET", "/__wiretap/missing"),
        ] {
            let response = client
                .request(method.parse()?, format!("{url}{path}"))
                .header("origin", &url)
                .send()
                .await?;
            let status = response.status().as_u16();
            let kind = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let body = response.text().await?;
            let page = genesis_wiretap::proxy::console_html(None);
            let body = if body == page { "<PAGE>" } else { &body };
            routes.insert(
                format!("{method} {path}"),
                json!([status, kind, mask_ports(body)]),
            );
        }
        if let Some(mut stdin) = child.0.stdin.take() {
            stdin.flush()?;
        }
        golden.insert(surface.to_string(), Value::Object(routes));
    }
    assert_golden(
        "console-routes.json",
        &format!("{}\n", serde_json::to_string_pretty(&golden)?),
    )
}
