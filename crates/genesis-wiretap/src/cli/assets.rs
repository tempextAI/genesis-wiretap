//! Connector and plugin modes.

use super::*;



#[derive(serde::Serialize)]
struct ConnectorListItem<'a> {
    id: &'a str,
    name: &'a str,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<&'static str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    summary: &'a str,
    source: &'static str,
    protocols: &'a [String],
    transports: &'a [String],
    root: String,
    assets: &'a [String],
    missing_assets: Vec<String>,
}

fn connectors_list(
    lookup: &genesis_wiretap::connectors::LookupRoots,
    json_output: bool,
) -> Result<i32, String> {
    use genesis_wiretap::connectors;
    let found = connectors::load_catalog(lookup).map_err(|e| e.to_string())?;
    if json_output {
        let items: Vec<ConnectorListItem<'_>> = found
            .iter()
            .map(|connector| ConnectorListItem {
                id: connector.manifest.id.as_str(),
                name: connector.manifest.name.as_str(),
                version: connector.manifest.version.as_str(),
                family: connector.manifest.family.map(|f| f.as_str()),
                summary: connector.manifest.summary.as_str(),
                source: connector.source.as_str(),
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
            lookup
                .fs_roots
                .iter()
                .map(|(_, r)| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Ok(0);
    }
    for connector in &found {
        let family = connector.manifest.family.map_or("-", |f| f.as_str());
        let detail = if connector.manifest.summary.is_empty() {
            connector.manifest.protocols.join(",")
        } else {
            connector.manifest.summary.clone()
        };
        println!(
            "{:<18} {:<10} {:<14} {:<8} {}",
            connector.manifest.id,
            connector.source.as_str(),
            family,
            connector.manifest.version,
            detail
        );
    }
    Ok(0)
}

fn connectors_show(
    lookup: &genesis_wiretap::connectors::LookupRoots,
    id: Option<&str>,
    json_output: bool,
) -> Result<i32, String> {
    let id = id.ok_or("connectors show requires a connector id")?;
    let connector =
        genesis_wiretap::connectors::find_in_catalog(lookup, id).map_err(|e| e.to_string())?;
    if json_output {
        let text = serde_json::to_string_pretty(&connector)
            .map_err(|error| format!("serializing connector: {error}"))?;
        println!("{text}");
        return Ok(0);
    }
    let m = &connector.manifest;
    println!("{} {} — {}", m.id, m.version, m.name);
    println!("  source       {}", connector.source);
    if let Some(family) = m.family {
        println!("  family       {family}");
    }
    if !m.summary.is_empty() {
        println!("  summary      {}", m.summary);
    }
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
    if let Some(defaults) = &m.defaults {
        let mut parts = Vec::new();
        if let Some(mode) = &defaults.mode {
            parts.push(format!("mode={mode}"));
        }
        if let Some(port) = defaults.listen {
            parts.push(format!("listen={port}"));
        }
        if let Some(harness) = &defaults.harness {
            parts.push(format!("harness={harness}"));
        }
        if !defaults.providers.is_empty() {
            parts.push(format!("providers={}", defaults.providers.join(",")));
        }
        if let Some(rules) = &defaults.rules {
            parts.push(format!("rules={rules}"));
        }
        if !parts.is_empty() {
            println!("  defaults     {}", parts.join(" "));
        }
    }
    println!("  assets       {}", connector.assets.len());
    for asset in &connector.assets {
        println!("    {asset}");
    }
    if !m.examples.is_empty() {
        println!("  examples:");
        for ex in &m.examples {
            println!("    # {}", ex.label);
            println!("    {}", ex.command);
        }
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
    lookup: &genesis_wiretap::connectors::LookupRoots,
    id: Option<&str>,
    json_output: bool,
) -> Result<i32, String> {
    let id = id.ok_or("connectors check requires a connector id")?;
    let (report, code) = genesis_wiretap::connectors::check_in_catalog(lookup, id);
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
    write_stdout(&report)?;
    Ok(code)
}

fn connectors_init(
    lookup: &genesis_wiretap::connectors::LookupRoots,
    id: Option<&str>,
    from_id: Option<&str>,
    out_dir: Option<&str>,
    json_output: bool,
) -> Result<i32, String> {
    let id = id.ok_or("connectors init requires a connector id")?;
    let effective_from = from_id.or_else(|| {
        genesis_wiretap::connectors::find_in_catalog(lookup, id)
            .ok()
            .map(|_| id)
    });
    let out = std::path::Path::new(out_dir.unwrap_or("connectors"));
    let dest = genesis_wiretap::connectors::init_connector(lookup, id, from_id, out)
        .map_err(|error| error.to_string())?;
    if json_output {
        let payload = serde_json::json!({
            "id": id,
            "from": effective_from,
            "path": dest.display().to_string(),
        });
        let text = serde_json::to_string_pretty(&payload)
            .map_err(|error| format!("serializing connector init: {error}"))?;
        println!("{text}");
    } else {
        println!("initialized connector {id} at {}", dest.display());
        println!(
            "  verify with: genesis-wiretap connectors check {id} --connectors-dir {}",
            out.display()
        );
    }
    Ok(0)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ConnectorsAction {
    List,
    Show,
    Check,
    Init,
}

impl ConnectorsAction {
    fn parse(raw: &str) -> Option<Self> {
        const ACTIONS: [(&str, ConnectorsAction); 4] = [
            ("list", ConnectorsAction::List),
            ("show", ConnectorsAction::Show),
            ("check", ConnectorsAction::Check),
            ("init", ConnectorsAction::Init),
        ];
        ACTIONS
            .iter()
            .find(|(name, _)| *name == raw)
            .map(|(_, action)| *action)
    }

    fn takes_id(self) -> bool {
        matches!(self, Self::Show | Self::Check | Self::Init)
    }
}

/// `connectors list|show <id>|check <id>|init <id>` — inspect, verify, or
/// scaffold/fork application connectors across the 4-tier catalog.
pub(super) fn run_connectors(args: &[String]) -> Result<i32, String> {
    let Some(raw_action) = args.first().map(String::as_str) else {
        return Err(
            "connectors requires an action: list | show <id> | check <id> | init <id>".to_string(),
        );
    };
    if matches!(raw_action, "--help" | "-h" | "help") {
        if args.len() > 1 {
            return Err("unexpected positional argument".to_string());
        }
        print_mode_help(CliMode::Connectors);
        return Ok(0);
    }
    let Some(action) = ConnectorsAction::parse(raw_action) else {
        return Err(format!(
            "unknown connectors action {raw_action:?}: expected list | show <id> | check <id> | init <id>"
        ));
    };
    // `show`, `check`, and `init` take a positional id; every other argument is a flag.
    let (id, flag_args): (Option<&str>, &[String]) = if action.takes_id() {
        match args.get(1).map(String::as_str) {
            Some(candidate) if !candidate.starts_with('-') => (Some(candidate), &args[2..]),
            _ => (None, &args[1..]),
        }
    } else {
        (None, &args[1..])
    };
    let flags = Flags::parse_with_unique(flag_args, &["connectors-dir", "format", "from", "out"])?;
    flags.ensure_only(
        "connectors",
        CliMode::Connectors.allowed_flags().unwrap_or_default(),
    )?;
    if action != ConnectorsAction::Init && (flags.has("from") || flags.has("out")) {
        return Err("--from and --out are only supported on `connectors init`".to_string());
    }
    for path_flag in ["connectors-dir", "out", "from"] {
        if let Some(val) = flags.get(path_flag) {
            if val.is_empty() {
                return Err(format!("--{path_flag} must not be empty"));
            }
            if val.len() > 4096 {
                return Err(format!("--{path_flag} exceeds the 4096 byte limit"));
            }
        }
    }
    let json_output = connectors_want_json(&flags)?;
    if flags.has("help") {
        print_mode_help(CliMode::Connectors);
        return Ok(0);
    }
    let lookup = genesis_wiretap::connectors::LookupRoots::resolve(flags.get("connectors-dir"));

    match action {
        ConnectorsAction::List => connectors_list(&lookup, json_output),
        ConnectorsAction::Show => connectors_show(&lookup, id, json_output),
        ConnectorsAction::Check => connectors_check(&lookup, id, json_output),
        ConnectorsAction::Init => connectors_init(
            &lookup,
            id,
            flags.get("from"),
            flags.get("out"),
            json_output,
        ),
    }
}

pub(super) async fn run_plugin(args: &[String]) -> Result<i32, String> {
    use genesis_wiretap::plugin_host::{self, PluginHostConfig, RunOutcome};
    let Some(action) = args.first().map(String::as_str) else {
        return Err("plugin requires an action: inspect | run | fixture".to_string());
    };
    if matches!(action, "--help" | "-h" | "help") {
        if args.len() > 1 {
            return Err("unexpected positional argument".to_string());
        }
        print_mode_help(CliMode::Plugin);
        return Ok(0);
    }
    if !matches!(action, "fixture" | "inspect" | "run") {
        return Err(format!(
            "unknown plugin action {action:?} (inspect | run | fixture)"
        ));
    }
    let (mut flags, command) = parse_plugin_args(&args[1..])?;
    flags.ensure_only(
        "plugin",
        CliMode::Plugin.allowed_flags().unwrap_or_default(),
    )?;
    flags.normalize_aliases(&[("capture", "log")])?;
    if flags.has("help") {
        print_mode_help(CliMode::Plugin);
        return Ok(0);
    }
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
