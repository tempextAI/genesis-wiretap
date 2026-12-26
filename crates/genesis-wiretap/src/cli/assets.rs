//! Connector and plugin modes.

use super::*;



#[derive(serde::Serialize)]
struct ConnectorListItem<'a> {
    id: &'a str,
    name: &'a str,
    version: &'a str,
    protocols: &'a [String],
    transports: &'a [String],
    root: String,
    assets: &'a [String],
    missing_assets: Vec<String>,
}

fn connectors_list(roots: &[std::path::PathBuf], json_output: bool) -> Result<i32, String> {
    use genesis_wiretap::connectors;
    let mut found = Vec::new();
    for root in roots {
        if root.is_dir() {
            found = connectors::load_all(root).map_err(|e| e.to_string())?;
            break;
        }
    }
    if json_output {
        let items: Vec<ConnectorListItem<'_>> = found
            .iter()
            .map(|connector| ConnectorListItem {
                id: connector.manifest.id.as_str(),
                name: connector.manifest.name.as_str(),
                version: connector.manifest.version.as_str(),
                protocols: connector.manifest.protocols.as_slice(),
                transports: connector.manifest.transports.as_slice(),
                root: connector.root.display().to_string(),
                assets: connector.assets.as_slice(),
                missing_assets: connector.missing_assets(),
            })
            .collect();
        let text = serde_json::to_string_pretty(&items)
            .map_err(|error| format!("serializing connectors: {error}"))?;
        println!("{text}");
        return Ok(0);
    }
    if found.is_empty() {
        println!(
            "no connectors found under {}",
            roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Ok(0);
    }
    for connector in &found {
        println!(
            "{:<16} {:<10} {:<28} {}",
            connector.manifest.id,
            connector.manifest.version,
            connector.manifest.protocols.join(","),
            connector.root.display()
        );
    }
    Ok(0)
}

fn connectors_show(
    roots: &[std::path::PathBuf],
    id: Option<&str>,
    json_output: bool,
) -> Result<i32, String> {
    let id = id.ok_or("connectors show requires a connector id")?;
    let connector = genesis_wiretap::connectors::find(roots, id).map_err(|e| e.to_string())?;
    if json_output {
        let text = serde_json::to_string_pretty(&connector)
            .map_err(|error| format!("serializing connector: {error}"))?;
        println!("{text}");
        return Ok(0);
    }
    let m = &connector.manifest;
    println!("{} {} — {}", m.id, m.version, m.name);
    if !m.owner_repo.is_empty() {
        println!("  owner        {}", m.owner_repo);
    }
    if !m.protocols.is_empty() {
        println!("  protocols    {}", m.protocols.join(", "));
    }
    if let Some(profile) = &m.profile {
        println!("  profile      {profile}");
    }
    if !m.transports.is_empty() {
        println!("  transports   {}", m.transports.join(", "));
    }
    println!("  assets       {}", connector.assets.len());
    for asset in &connector.assets {
        println!("    {asset}");
    }
    // The blind spots are the point of the manifest, so they print
    // last, where a reader actually lands.
    println!("  what wiretap cannot see of this application:");
    for spot in &m.blind_spots {
        println!("    - {spot}");
    }
    let missing = connector.missing_assets();
    if !missing.is_empty() {
        println!("  declared but not shipped:");
        for rel in &missing {
            println!("    - {rel}");
        }
    }
    Ok(0)
}

fn connectors_check(
    roots: &[std::path::PathBuf],
    id: Option<&str>,
    json_output: bool,
) -> Result<i32, String> {
    let id = id.ok_or("connectors check requires a connector id")?;
    let (report, code) = genesis_wiretap::connectors::check(roots, id);
    if json_output {
        let payload = serde_json::json!({
            "id": id,
            "ok": code == 0,
            "exit_code": code,
            "report": report.trim_end(),
        });
        let text = serde_json::to_string_pretty(&payload)
            .map_err(|error| format!("serializing connector check: {error}"))?;
        println!("{text}");
        return Ok(code);
    }
    print!("{report}");
    Ok(code)
}

/// `connectors list|show <id>|check <id>` — read-only inspection of the
/// per-application connector library. Nothing here mutates a connector.
pub(super) fn run_connectors(args: &[String]) -> Result<i32, String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("connectors requires an action: list | show <id> | check <id>".to_string());
    };
    if matches!(action, "--help" | "-h" | "help") {
        if args.len() > 1 {
            return Err("unexpected positional argument".to_string());
        }
        print_usage();
        return Ok(0);
    }
    if !matches!(action, "list" | "show" | "check") {
        return Err(format!(
            "unknown connectors action {action:?}: expected list | show <id> | check <id>"
        ));
    }
    // `show` and `check` take a positional id; every other argument is a flag.
    let (id, flag_args): (Option<&str>, &[String]) = match action {
        "show" | "check" => match args.get(1).map(String::as_str) {
            Some(candidate) if !candidate.starts_with('-') => (Some(candidate), &args[2..]),
            _ => (None, &args[1..]),
        },
        _ => (None, &args[1..]),
    };
    let flags = Flags::parse_with_unique(flag_args, &["connectors-dir", "format"])?;
    flags.ensure_only(
        "connectors",
        CliMode::Connectors.allowed_flags().unwrap_or_default(),
    )?;
    if let Some(dir) = flags.get("connectors-dir") {
        if dir.is_empty() {
            return Err("--connectors-dir must not be empty".to_string());
        }
        if dir.len() > 4096 {
            return Err("--connectors-dir exceeds the 4096 byte limit".to_string());
        }
    }
    let json_output = connectors_want_json(&flags)?;
    if flags.has("help") {
        print_usage();
        return Ok(0);
    }
    let roots = genesis_wiretap::connectors::search_roots(flags.get("connectors-dir"));

    match action {
        "list" => connectors_list(&roots, json_output),
        "show" => connectors_show(&roots, id, json_output),
        "check" => connectors_check(&roots, id, json_output),
        other => Err(format!(
            "unknown connectors action {other:?}: expected list | show <id> | check <id>"
        )),
    }
}

pub(super) async fn run_plugin(args: &[String]) -> Result<i32, String> {
    use genesis_wiretap::plugin_host::{self, PluginHostConfig, RunOutcome};
    let Some(action) = args.first().map(String::as_str) else {
        return Err("plugin requires an action: inspect | run | fixture".to_string());
    };
    let (flags, command) = parse_plugin_args(&args[1..])?;
    flags.ensure_only(
        "plugin",
        CliMode::Plugin.allowed_flags().unwrap_or_default(),
    )?;
    match action {
        "fixture" => {
            let behavior = genesis_wiretap::plugin_fixture::FixtureBehavior::parse(
                flags.get("behavior").unwrap_or("normal"),
            )?;
            tokio::task::spawn_blocking(move || genesis_wiretap::plugin_fixture::run(behavior))
                .await
                .map_err(|join| join.to_string())?
        }
        "inspect" | "run" => {
            let Some((program, plugin_args)) = command.split_first() else {
                return Err(format!(
                    "plugin {action} requires `-- /abs/path/plugin [args...]`"
                ));
            };
            let mut config = PluginHostConfig::new(program.clone());
            config.args = plugin_args.to_vec();
            if let Some(value) = flags.get("timeout-ms") {
                let ms: u64 = value
                    .parse()
                    .ok()
                    .filter(|ms| *ms > 0)
                    .ok_or_else(|| format!("invalid --timeout-ms {value:?}"))?;
                config.handshake_timeout_ms = ms;
                config.response_timeout_ms = ms;
            }
            if action == "inspect" {
                let report = plugin_host::inspect(&config).await?;
                println!("{}", serde_json::json!(report));
                Ok(i32::from(report.outcome != RunOutcome::Complete))
            } else {
                let capture = flags.require("capture")?;
                if let Some(value) = flags.get("frames") {
                    config.max_frames = value
                        .parse()
                        .map_err(|error| format!("invalid --frames {value:?}: {error}"))?;
                }
                config.validate()?;
                let feed = plugin_host::frames_from_capture(capture, config.max_frames)?;
                let report = plugin_host::run(&config, capture, feed).await?;
                println!("{}", serde_json::json!(report));
                Ok(i32::from(report.outcome != RunOutcome::Complete))
            }
        }
        other => Err(format!(
            "unknown plugin action {other:?} (inspect | run | fixture)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plugin_run_preserves_frames_parse_cause() -> Result<(), String> {
        let args = [
            "run",
            "--capture",
            "capture.jsonl",
            "--frames",
            "not-a-count",
            "--",
            "/bin/true",
        ]
        .map(str::to_string);
        let error = run_plugin(&args)
            .await
            .err()
            .ok_or_else(|| "invalid --frames must fail".to_string())?;
        let prefix = "invalid --frames \"not-a-count\": ";
        assert!(error.starts_with(prefix), "{error}");
        assert!(error.len() > prefix.len());
        Ok(())
    }
}
