//! Offline controls for the embedded stdio sessions, outside the checkout.

use std::error::Error;
use std::process::{Command, Output};

use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn run(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
}

fn inventory(demo: &str) -> Result<Value, Box<dyn Error>> {
    let embedded = run(&["api", "--demo", demo])?;
    assert!(
        embedded.status.success(),
        "{}",
        String::from_utf8_lossy(&embedded.stderr)
    );
    let file = format!(
        "{}/assets/fixtures/{demo}-session.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    let capture = run(&["api", "--log", &file])?;
    assert!(
        capture.status.success(),
        "{}",
        String::from_utf8_lossy(&capture.stderr)
    );
    let report: Value = serde_json::from_slice(&embedded.stdout)?;
    assert_eq!(report, serde_json::from_slice::<Value>(&capture.stdout)?);
    assert_eq!(report["orphan_responses"], 0);
    assert_eq!(report["ambiguous_runs"], false);
    Ok(report)
}

fn route<'a>(report: &'a Value, method: &str, path: &str) -> Result<&'a Value, &'static str> {
    report["routes"]
        .as_array()
        .ok_or("missing routes")?
        .iter()
        .find(|r| r["method"] == method && r["path"] == path)
        .ok_or("missing stdio route")
}

#[test]
fn describe_exposes_standard_and_legacy_service_identity() -> TestResult {
    let output = run(&["describe"])?;
    assert!(output.status.success());
    let description: Value = serde_json::from_slice(&output.stdout)?;
    let service = &description["service"];
    assert_eq!(service["id"], "ai.tempext.genesis-wiretap");
    assert_eq!(service["service"], service["id"]);
    assert_eq!(service["name"], "Genesis Wiretap");
    Ok(())
}

#[test]
fn mcp_demo_pairs_tool_results_and_rpc_errors() -> TestResult {
    let report = inventory("mcp")?;
    for path in ["initialize", "tools/list"] {
        assert_eq!(route(&report, "MCP RPC", path)?["statuses"], json!([200]));
    }
    let initialized = route(&report, "MCP NOTIFY", "notifications/initialized")?;
    assert_eq!(initialized["calls"], 1);
    assert_eq!(initialized["statuses"], json!([]));
    let calls = route(&report, "MCP RPC", "tools/call")?;
    assert_eq!(calls["calls"], 3);
    assert_eq!(calls["unanswered"], 0);
    assert_eq!(calls["statuses"], json!([200, 500]));
    Ok(())
}

#[test]
fn acp_demo_pairs_permission_and_prompt_around_notifications() -> TestResult {
    let report = inventory("acp")?;
    for path in [
        "initialize",
        "session/new",
        "session/prompt",
        "session/request_permission",
    ] {
        let rpc = route(&report, "ACP RPC", path)?;
        assert_eq!(rpc["calls"], 1, "{path}");
        assert_eq!(rpc["unanswered"], 0, "{path}");
        assert_eq!(rpc["statuses"], json!([200]), "{path}");
    }
    let updates = route(&report, "ACP NOTIFY", "session/update")?;
    assert_eq!(updates["calls"], 4);
    assert_eq!(updates["statuses"], json!([]));
    Ok(())
}

#[cfg(feature = "tui")]
#[test]
fn tui_recognizes_agent_demos_but_refuses_to_follow_them() -> TestResult {
    for demo in ["mcp", "acp"] {
        let out = run(&["tui", "--demo", demo, "--follow"])?;
        assert!(!out.status.success());
        assert!(std::str::from_utf8(&out.stderr)?.contains("--follow requires tui --log FILE"));
    }
    Ok(())
}

#[test]
fn acp_connector_passes_the_console_asset_checks() -> TestResult {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../connectors");
    let out = run(&["connectors", "check", "acp", "--connectors-dir", root])?;
    let report = std::str::from_utf8(&out.stdout)?;
    assert!(out.status.success(), "{report}");
    assert!(report.contains("connector acp: OK"));
    let roots = genesis_wiretap::connectors::search_roots(Some(root));
    let assets = genesis_wiretap::connectors::console_assets(&roots, "acp")?;
    assert!(
        assets
            .shapes
            .iter()
            .any(|shape| shape.test_field.as_deref() == Some("result.stopReason"))
    );
    assert!(assets.lint.iter().any(|rule| rule.id == "acp.rpc.error"));
    Ok(())
}
