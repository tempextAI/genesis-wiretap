//! CLI handlers for `providers` (adapter registry + WirePulse env diagnostics),
//! `streams` (offline passive-stream analysis), and shared `--stream-log` /
//! `--providers` / `--harness` validation.

use std::path::Path;
use std::sync::Arc;

use genesis_wiretap::provider_streams::{
    HarnessTarget, ProviderFilter, ProviderId, StreamTapSink, analyze_capture_file,
    inspect_current_env, validate_proxy_endpoint, wirepulse_ai_preset_targets, wirepulse_enabled,
};

use super::*;

/// Validate `--stream-log`, `--providers`, `--harness`, and `--router-url` without opening files.
pub(super) fn validate_stream_tap_flags(flags: &Flags) -> Result<(), String> {
    if let Some(path) = flags.get("stream-log") {
        if path.is_empty() {
            return Err("--stream-log must not be empty".to_string());
        }
        if path.len() > 4096 {
            return Err("--stream-log exceeds the 4096 byte limit".to_string());
        }
    }
    if let Some(raw) = flags.get("providers") {
        let _ = ProviderFilter::parse_csv(raw)?;
    }
    if let Some(raw) = flags.get("harness") {
        let _ = HarnessTarget::parse(raw)?;
    }
    if let Some(router_url) = flags.get("router-url") {
        // Do not echo raw --router-url in errors in case credentials were supplied.
        let _ = validate_proxy_endpoint(router_url)
            .map_err(|err| format!("invalid --router-url: {err}"))?;
    }
    Ok(())
}

/// Open a `StreamTapSink` when `--stream-log` or `--providers` or `--harness`
/// is supplied on `proxy`, `intercept`, or `exec`.
pub(super) fn open_stream_tap_from_flags(
    flags: &Flags,
) -> Result<Option<Arc<StreamTapSink>>, String> {
    validate_stream_tap_flags(flags)?;
    let stream_log = flags.get("stream-log");
    let providers_raw = flags.get("providers");
    let harness = flags.get("harness").map(HarnessTarget::parse).transpose()?;
    if stream_log.is_none() && providers_raw.is_none() && harness.is_none() {
        return Ok(None);
    }
    let filter = match providers_raw {
        Some(raw) => ProviderFilter::parse_csv(raw)?,
        None => match harness {
            Some(target) => {
                let csv = target
                    .default_providers()
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                ProviderFilter::parse_csv(&csv)?
            }
            None => ProviderFilter::allow_all(),
        },
    };
    let sink = StreamTapSink::open(stream_log, filter, harness.map(|h| h.as_str().to_string()))?;
    Ok(Some(Arc::new(sink)))
}

/// Dispatch `genesis-wiretap providers list | check ...`.
pub(super) fn run_providers(args: &[String]) -> Result<i32, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "providers requires a subcommand: list | check (see `genesis-wiretap --help`)"
                .to_string(),
        );
    };
    if sub == "--help" || sub == "-h" || sub == "help" {
        if args.len() > 1 {
            return Err("providers: --help does not accept extra arguments".to_string());
        }
        print_mode_help(CliMode::Providers);
        return Ok(0);
    }
    if !matches!(sub, "list" | "check") {
        return Err(format!(
            "unknown providers subcommand {sub:?} (expected list | check)"
        ));
    }
    let flags = Flags::parse_with_unique(&args[1..], &["format", "harness"])?;
    flags.ensure_only("providers", &["harness", "json", "format", "help"])?;
    if flags.has("help") {
        print_mode_help(CliMode::Providers);
        return Ok(0);
    }
    let want_json = format_want_json("providers", &flags)?;

    match sub {
        "list" => providers_list(&flags, want_json),
        "check" => providers_check(&flags, want_json),
        other => Err(format!(
            "unknown providers subcommand {other:?} (expected list | check)"
        )),
    }
}

fn providers_list(flags: &Flags, want_json: bool) -> Result<i32, String> {
    let harness = flags.get("harness").map(HarnessTarget::parse).transpose()?;
    let list: Vec<ProviderId> = match harness {
        Some(h) => h.default_providers().to_vec(),
        None => ProviderId::ALL.to_vec(),
    };
    let specs: Vec<_> = list.into_iter().map(ProviderId::spec).collect();
    if want_json {
        let payload = serde_json::json!({
            "wirepulse_engine": wirepulse_enabled(),
            "harness": harness.map(HarnessTarget::as_str),
            "wirepulse_ai_presets": wirepulse_ai_preset_targets()
                .iter()
                .map(|(name, url)| serde_json::json!({"name": name, "url": url}))
                .collect::<Vec<_>>(),
            "providers": specs,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    println!(
        "{:<18} {:<26} {:<16} HOSTS",
        "PROVIDER", "PROTOCOLS", "FRAMING"
    );
    for spec in &specs {
        let protos = spec
            .protocols
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let framings = spec
            .framings
            .iter()
            .map(|f| f.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let hosts = spec.hosts.join(", ");
        println!(
            "{:<18} {:<26} {:<16} {}",
            spec.id.as_str(),
            protos,
            framings,
            hosts
        );
    }
    Ok(0)
}

fn providers_check(flags: &Flags, want_json: bool) -> Result<i32, String> {
    let harness = flags.get("harness").map(HarnessTarget::parse).transpose()?;
    let diagnostics = inspect_current_env(&[]);
    let ok = !diagnostics.has_errors;
    if want_json {
        let payload = serde_json::json!({
            "ok": ok,
            "wirepulse_engine": wirepulse_enabled(),
            "provider_count": ProviderId::ALL.len(),
            "harness": harness.map(HarnessTarget::as_str),
            "env_diagnostics": diagnostics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "providers: {} built-in adapters (wirepulse-engine={})",
            ProviderId::ALL.len(),
            if wirepulse_enabled() {
                "enabled"
            } else {
                "fallback"
            }
        );
        println!(
            "proxy_env_present={} ca_bundles_checked={} issues={}",
            diagnostics.proxy_env_present,
            diagnostics.ca_bundles_checked,
            diagnostics.issues.len()
        );
        for issue in &diagnostics.issues {
            println!("  [{}] {}: {}", issue.severity, issue.code, issue.message);
        }
    }
    Ok(if ok { 0 } else { 1 })
}

/// Dispatch `genesis-wiretap streams inspect --log FILE ...`.
pub(super) fn run_streams(args: &[String]) -> Result<i32, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "streams requires a subcommand: inspect (see `genesis-wiretap --help`)".to_string(),
        );
    };
    if sub == "--help" || sub == "-h" || sub == "help" {
        if args.len() > 1 {
            return Err("streams: --help does not accept extra arguments".to_string());
        }
        print_mode_help(CliMode::Streams);
        return Ok(0);
    }
    if sub != "inspect" {
        return Err(format!(
            "unknown streams subcommand {sub:?} (expected inspect)"
        ));
    }
    let mut flags = Flags::parse_with_options(
        &args[1..],
        &["log", "capture", "providers", "harness", "format"],
        Some("log"),
    )?;
    flags.ensure_only(
        "streams",
        &[
            "log",
            "capture",
            "providers",
            "harness",
            "json",
            "format",
            "help",
        ],
    )?;
    flags.normalize_aliases(&[("log", "capture")])?;
    if flags.has("help") {
        print_mode_help(CliMode::Streams);
        return Ok(0);
    }
    let want_json = format_want_json("streams", &flags)?;
    match sub {
        "inspect" => {
            validate_stream_tap_flags(&flags)?;
            let log_path = flags.require("log")?;
            let filter = match flags.get("providers") {
                Some(raw) => ProviderFilter::parse_csv(raw)?,
                None => ProviderFilter::allow_all(),
            };
            let harness = flags.get("harness").map(HarnessTarget::parse).transpose()?;
            let report = analyze_capture_file(
                Path::new(log_path),
                &filter,
                harness.map(|h| h.as_str().to_string()),
            )?;
            if want_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "streams: {} captured (in={} out={} reasoning={} buffering_warnings={})",
                    report.streams.len(),
                    report.total_input_tokens,
                    report.total_output_tokens,
                    report.total_reasoning_tokens,
                    report.buffering_warnings
                );
                for s in &report.streams {
                    println!(
                        "  #{} {:<16} {:<22} model={} status={} text={}B reasoning={}B tools={} qos={}({})",
                        s.exchange_id,
                        s.provider.as_str(),
                        s.protocol.as_str(),
                        s.model.as_deref().unwrap_or("-"),
                        s.status,
                        s.text_bytes,
                        s.reasoning_bytes,
                        s.tool_calls.len(),
                        s.transport_qos.score,
                        s.transport_qos.band,
                    );
                }
            }
            Ok(0)
        }
        other => Err(format!(
            "unknown streams subcommand {other:?} (expected inspect)"
        )),
    }
}
