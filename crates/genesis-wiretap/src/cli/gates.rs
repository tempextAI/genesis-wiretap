//! Modes that run service tools, once or as a server.

use super::*;

/// Resolve a `run`/`compare` asset argument, which is a connector asset name
/// when `--connector` is given and a path otherwise.
pub(super) fn resolve_gate_asset(
    flags: &Flags,
    kind: genesis_wiretap::connectors::AssetKind,
    value: &str,
) -> Result<String, String> {
    use genesis_wiretap::connectors;
    match flags.get("connector") {
        None => Ok(value.to_string()),
        Some(id) => {
            let lookup = connectors::LookupRoots::resolve(flags.get("connectors-dir"));
            let path = connectors::resolve_asset_in_catalog(&lookup, id, kind, value)
                .map_err(|error| error.to_string())?;
            Ok(path.to_string_lossy().to_string())
        }
    }
}

fn compare_passed(report: &serde_json::Value) -> Result<bool, String> {
    let diverged = report
        .get("diverged")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "compare report missing diverged/errors counters".to_string())?;
    let errors = report
        .get("errors")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "compare report missing diverged/errors counters".to_string())?;
    Ok(diverged == 0 && errors == 0)
}

pub(super) async fn run_compare(flags: Flags) -> Result<(), String> {
    let a = flags.require("a")?;
    let b = flags.require("b")?;
    let requests = resolve_gate_asset(
        &flags,
        genesis_wiretap::connectors::AssetKind::Requests,
        flags.require("requests")?,
    )?;
    let requests = requests.as_str();
    let service = genesis_wiretap::service::WiretapService::new();
    let report = service
        .invoke(
            "wiretap_compare",
            &serde_json::json!({ "a": a, "b": b, "requests": requests }),
        )
        .await
        .map_err(|error| error.to_string())?;
    println!("{report}");
    if !compare_passed(&report)? {
        std::process::exit(1);
    }
    Ok(())
}

pub(super) async fn run_script(flags: Flags) -> Result<(), String> {
    let target = flags.require("target")?;
    let script = resolve_gate_asset(
        &flags,
        genesis_wiretap::connectors::AssetKind::Script,
        flags.require("script")?,
    )?;
    let script = script.as_str();
    let report = run_test_tool("wiretap_run_script", "script", script, target, &flags).await?;
    println!("{report}");
    if !genesis_wiretap::output::all_passed(&report) {
        std::process::exit(1);
    }
    Ok(())
}

pub(super) async fn run_replay(flags: Flags) -> Result<(), String> {
    let target = flags.require("target")?;
    let capture = flags.require("capture")?;
    let report =
        run_test_tool("wiretap_replay_capture", "capture", capture, target, &flags).await?;
    println!("{report}");
    if !genesis_wiretap::output::all_passed(&report) {
        std::process::exit(1);
    }
    Ok(())
}

pub(super) async fn run_doctor(flags: Flags) -> Result<i32, String> {
    let mut arguments = serde_json::json!({});
    for (flag, field) in [
        ("manifest", "manifest_path"),
        ("host", "host"),
        ("tls-cert", "tls_cert"),
        ("tls-key", "tls_key"),
        ("osm-path", "osm_path"),
        ("project", "project_path"),
    ] {
        if let Some(value) = flags.get(flag) {
            arguments[field] = serde_json::Value::String(value.to_string());
        }
    }
    if let Some(value) = flags.get("listen") {
        // A value that is not a number stays text, and the tool schema rejects it.
        arguments["listen"] = value
            .parse::<u64>()
            .map_or_else(|_| value.into(), serde_json::Value::from);
    }
    if flags.has("env") {
        arguments["env"] = serde_json::Value::Bool(true);
    }
    let value = match genesis_wiretap::service::WiretapService::new()
        .invoke("wiretap_doctor", &arguments)
        .await
    {
        Ok(value) => value,
        Err(ServiceError::InvalidArgument(message)) => exit_error(2, &message),
        Err(error) => return Err(error.to_string()),
    };
    let report: genesis_wiretap::contracts::DoctorReport =
        serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
    if flags.has("json") {
        println!("{value}");
    } else {
        write_stdout(&genesis_wiretap::doctor::render_human(&report))?;
    }
    Ok(i32::from(report.summary.required_failed > 0))
}

pub(super) async fn run_sanitize(flags: Flags) -> Result<(), String> {
    let mut arguments = serde_json::json!({
        "capture": flags.require("capture")?,
        "output": flags.require("output")?
    });
    for name in ["receipt", "policy"] {
        if let Some(value) = flags.get(name) {
            arguments[name] = serde_json::Value::String(value.to_string());
        }
    }
    let report = genesis_wiretap::service::WiretapService::new()
        .invoke("wiretap_sanitize_capture", &arguments)
        .await
        .map_err(|error| error.to_string())?;
    println!("{report}");
    Ok(())
}

pub(super) async fn run_test_tool(
    tool: &str,
    input_name: &str,
    input: &str,
    target: &str,
    flags: &Flags,
) -> Result<serde_json::Value, String> {
    let mut arguments = serde_json::json!({
        "target": target,
        "format": flags.get("format").unwrap_or("json")
    });
    arguments[input_name] = serde_json::Value::String(input.to_string());
    if let Some(output) = flags.get("output") {
        arguments["output"] = serde_json::Value::String(output.to_string());
    }
    if let Some(partition) = flags.get("partition") {
        arguments["partition"] = serde_json::Value::Number(
            partition
                .parse::<u64>()
                .map_err(|_| "--partition must be a whole number".to_string())?
                .into(),
        );
    }
    if let Some(path) = flags.get("osm-path") {
        arguments["osm_path"] = serde_json::Value::String(path.to_string());
    }
    genesis_wiretap::service::WiretapService::new()
        .invoke(tool, &arguments)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(feature = "gmcp-sidecar")]
pub(super) async fn run_sidecar(flags: Flags) -> Result<(), String> {
    let (listener, bound) = bind_flags(&flags).await?;
    let service = Arc::new(genesis_wiretap::service::WiretapService::new());
    let scheme =
        genesis_wiretap::sidecar::transport_scheme(bound).map_err(|error| error.to_string())?;
    println!("genesis-wiretap sidecar on {scheme}://{bound}");
    println!("  OpenAPI: {scheme}://{bound}/openapi.json");
    println!("  MCP: {scheme}://{bound}/mcp");
    genesis_wiretap::sidecar::serve_listener(service, listener)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(not(feature = "gmcp-sidecar"))]
pub(super) async fn run_sidecar(_flags: Flags) -> Result<(), String> {
    Err(
        "sidecar/mcp server mode requires building with --features gmcp-sidecar; use `mcp-call` or `stdio --profile mcp`"
            .to_string(),
    )
}

#[cfg(feature = "gmcp-sidecar")]
pub(super) async fn run_mcp() -> Result<(), String> {
    genesis_wiretap::mcp::serve().await;
    Ok(())
}

#[cfg(not(feature = "gmcp-sidecar"))]
pub(super) async fn run_mcp() -> Result<(), String> {
    Err(
        "sidecar/mcp server mode requires building with --features gmcp-sidecar; use `mcp-call` or `stdio --profile mcp`"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_verdict_fails_closed_on_missing_counters() -> Result<(), String> {
        assert!(compare_passed(
            &serde_json::json!({ "diverged": 0, "errors": 0 })
        )?);
        assert!(!compare_passed(
            &serde_json::json!({ "diverged": 1, "errors": 0 })
        )?);
        assert!(!compare_passed(
            &serde_json::json!({ "diverged": 0, "errors": 2 })
        )?);

        for malformed in [
            serde_json::json!({}),
            serde_json::json!({ "diverged": 0 }),
            serde_json::json!({ "errors": 0 }),
            serde_json::json!({ "diverged": "0", "errors": 0 }),
            serde_json::json!({ "diverged": 0, "errors": "0" }),
            serde_json::json!({ "diverged": -1, "errors": 0 }),
            serde_json::json!({ "diverged": null, "errors": 0 }),
        ] {
            let error = compare_passed(&malformed)
                .err()
                .ok_or_else(|| format!("malformed report must fail closed: {malformed}"))?;
            assert_eq!(error, "compare report missing diverged/errors counters");
        }
        Ok(())
    }

    #[cfg(not(feature = "gmcp-sidecar"))]
    #[tokio::test]
    async fn sidecar_and_mcp_explain_missing_feature_when_disabled() -> Result<(), String> {
        let sidecar_err = run_sidecar(Flags::parse(&[])?)
            .await
            .err()
            .ok_or_else(|| "sidecar must fail without gmcp-sidecar".to_string())?;
        assert!(
            sidecar_err.contains("--features gmcp-sidecar"),
            "{sidecar_err}"
        );
        let mcp_err = run_mcp()
            .await
            .err()
            .ok_or_else(|| "mcp must fail without gmcp-sidecar".to_string())?;
        assert!(mcp_err.contains("--features gmcp-sidecar"), "{mcp_err}");
        Ok(())
    }
}
