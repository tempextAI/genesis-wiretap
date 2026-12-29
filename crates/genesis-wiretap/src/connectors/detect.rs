//! Passive connector auto-detection over observed [`crate::log::WireEvent`]s.

use std::collections::BTreeSet;

use serde::Serialize;

use super::{Connector, ConnectorDetect};
use crate::log::WireEvent;

const MAX_CANDIDATES: usize = 5;
const MAX_SAMPLE_EVENTS: usize = 512;

/// One ranked passive connector match with explainable reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionCandidate {
    pub id: String,
    pub name: String,
    pub score: u32,
    pub reasons: Vec<String>,
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if pat.is_empty() || h.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == pat
    }
}

fn extract_host_and_port(url_or_host: &str) -> (Option<String>, Option<u16>) {
    let raw = url_or_host.trim();
    let stripped = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
        .unwrap_or(raw);
    let authority = stripped.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let host = host_port[..=end].to_ascii_lowercase();
            let port = host_port[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (Some(host), port);
        }
        return (None, None);
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let host = (!h.is_empty()).then(|| h.to_ascii_lowercase());
        let port = p.parse::<u16>().ok();
        return (host, port);
    }
    let host = (!host_port.is_empty()).then(|| host_port.to_ascii_lowercase());
    (host, None)
}

fn extract_path(raw_path: &str) -> &str {
    let rest = raw_path
        .strip_prefix("http://")
        .or_else(|| raw_path.strip_prefix("https://"));
    if let Some(after_scheme) = rest {
        if let Some(slash) = after_scheme.find('/') {
            return &after_scheme[slash..];
        }
        return "/";
    }
    raw_path
}

fn header_spec_matches(spec: &str, name: &str, value: &str) -> bool {
    if let Some((want_name, want_val)) = spec.split_once(':') {
        name.eq_ignore_ascii_case(want_name.trim())
            && value
                .to_ascii_lowercase()
                .contains(&want_val.trim().to_ascii_lowercase())
    } else {
        name.eq_ignore_ascii_case(spec.trim())
    }
}

struct ObservedSignals {
    headers: Vec<(String, String)>,
    hosts: BTreeSet<String>,
    ports: BTreeSet<u16>,
    paths: BTreeSet<String>,
    content_types: BTreeSet<String>,
    methods: BTreeSet<String>,
    has_graphql_body: bool,
}

fn body_looks_like_graphql(body: &str) -> bool {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("query")
                .and_then(serde_json::Value::as_str)
                .map(|q| !q.trim().is_empty())
        })
        .unwrap_or(false)
}

impl ObservedSignals {
    fn from_events(events: &[WireEvent]) -> Self {
        let mut out = Self {
            headers: Vec::with_capacity(events.len().min(64)),
            hosts: BTreeSet::new(),
            ports: BTreeSet::new(),
            paths: BTreeSet::new(),
            content_types: BTreeSet::new(),
            methods: BTreeSet::new(),
            has_graphql_body: false,
        };
        for event in events.iter().take(MAX_SAMPLE_EVENTS) {
            match event {
                WireEvent::Request {
                    method,
                    path,
                    headers,
                    raw_headers,
                    body,
                    ..
                } => {
                    out.methods.insert(method.to_ascii_uppercase());
                    if !out.has_graphql_body
                        && let Some(text) = body.as_deref()
                        && body_looks_like_graphql(text)
                    {
                        out.has_graphql_body = true;
                    }
                    if path.starts_with("http://") || path.starts_with("https://") {
                        let (h, p) = extract_host_and_port(path);
                        if let Some(host) = h {
                            out.hosts.insert(host);
                        }
                        if let Some(port) = p {
                            out.ports.insert(port);
                        }
                    }
                    let clean_path = extract_path(path).split('?').next().unwrap_or(path);
                    if !clean_path.is_empty() {
                        out.paths.insert(clean_path.to_string());
                    }
                    out.record_headers(headers, raw_headers.as_deref());
                }
                WireEvent::Response {
                    headers,
                    raw_headers,
                    ..
                } => {
                    out.record_headers(headers, raw_headers.as_deref());
                }
                _ => {}
            }
        }
        out
    }

    fn record_headers(
        &mut self,
        headers: &std::collections::BTreeMap<String, String>,
        raw_headers: Option<&[(String, String)]>,
    ) {
        let mut push_pair = |k: &str, v: &str| {
            let lower_k = k.to_ascii_lowercase();
            if lower_k == "host" || lower_k == "x-forwarded-host" {
                let (h, p) = extract_host_and_port(v);
                if let Some(host) = h {
                    self.hosts.insert(host);
                }
                if let Some(port) = p {
                    self.ports.insert(port);
                }
            } else if lower_k == "content-type" {
                let ct = v.split(';').next().unwrap_or(v).trim().to_ascii_lowercase();
                if !ct.is_empty() {
                    self.content_types.insert(ct);
                }
            }
            if self.headers.len() < 1024 {
                self.headers.push((lower_k, v.to_string()));
            }
        };
        if let Some(raw) = raw_headers {
            for (k, v) in raw {
                push_pair(k, v);
            }
        }
        for (k, v) in headers {
            push_pair(k, v);
        }
    }
}

fn score_connector(
    detect: &ConnectorDetect,
    profile: Option<&str>,
    signals: &ObservedSignals,
    env_names: &[&str],
) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if let Some(prof) = profile {
        let prefix = format!("{} ", prof.to_ascii_uppercase());
        if signals.methods.iter().any(|m| m.starts_with(&prefix)) {
            score = score.saturating_add(5);
            reasons.push(format!("stdio profile {prof}"));
        }
    }

    for host_pat in &detect.hosts {
        if signals.hosts.iter().any(|h| host_matches(host_pat, h)) {
            score = score.saturating_add(5);
            reasons.push(format!("host {host_pat}"));
            break;
        }
    }
    for header_spec in &detect.headers {
        if signals
            .headers
            .iter()
            .any(|(k, v)| header_spec_matches(header_spec, k, v))
        {
            score = score.saturating_add(4);
            reasons.push(format!("header {header_spec}"));
            if reasons.len() >= 4 {
                break;
            }
        }
    }
    let mut path_hits = 0u32;
    for path_prefix in &detect.paths {
        if signals.paths.iter().any(|p| p.starts_with(path_prefix)) {
            score = score.saturating_add(if path_hits == 0 { 3 } else { 2 });
            reasons.push(format!("path {path_prefix}"));
            path_hits += 1;
            if path_hits >= 2 {
                break;
            }
        }
    }
    if signals.has_graphql_body
        && (detect
            .paths
            .iter()
            .any(|p| p.to_ascii_lowercase().contains("graphql"))
            || detect
                .content_types
                .iter()
                .any(|ct| ct.to_ascii_lowercase().contains("graphql")))
    {
        score = score.saturating_add(3);
        reasons.push("graphql query payload".to_string());
    }
    for ct_pat in &detect.content_types {
        let lower = ct_pat.to_ascii_lowercase();
        if signals.content_types.iter().any(|ct| ct.contains(&lower)) {
            score = score.saturating_add(3);
            reasons.push(format!("content-type {ct_pat}"));
            break;
        }
    }
    for port in &detect.ports {
        if signals.ports.contains(port) {
            score = score.saturating_add(2);
            reasons.push(format!("port {port}"));
            break;
        }
    }
    for env_var in &detect.env_vars {
        if env_names.iter().any(|present| *present == env_var) {
            score = score.saturating_add(2);
            reasons.push(format!("env {env_var}"));
            break;
        }
    }
    (score, reasons)
}

/// Rank connectors matching observed capture events (and optional present env var names).
pub fn detect_connectors(
    events: &[WireEvent],
    connectors: &[Connector],
    env_names: &[&str],
) -> Vec<DetectionCandidate> {
    if events.is_empty() && env_names.is_empty() {
        return Vec::new();
    }
    let signals = ObservedSignals::from_events(events);
    let mut ranked = Vec::with_capacity(connectors.len());
    for connector in connectors {
        let Some(detect) = &connector.manifest.detect else {
            continue;
        };
        if detect.is_empty() && connector.manifest.profile.is_none() {
            continue;
        }
        let (score, reasons) = score_connector(
            detect,
            connector.manifest.profile.as_deref(),
            &signals,
            env_names,
        );
        if score > 0 {
            ranked.push(DetectionCandidate {
                id: connector.manifest.id.clone(),
                name: connector.manifest.name.clone(),
                score,
                reasons,
            });
        }
    }
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    ranked.truncate(MAX_CANDIDATES);
    ranked
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::connectors::{
        ConnectorError, ConsoleAssets, LookupRoots, Shape, builtin_connectors,
        console_assets_in_catalog, evaluate_events,
    };

    fn test_req(
        id: u64,
        method: &str,
        path: &str,
        hdrs: &[(&str, &str)],
        body: Option<&str>,
    ) -> WireEvent {
        WireEvent::Request {
            seq: id * 2 - 1,
            t: id * 10,
            id,
            method: method.to_string(),
            path: path.to_string(),
            headers: hdrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: body.map(str::to_string),
            side: "client".to_string(),
        }
    }

    fn test_resp(
        id: u64,
        status: u16,
        hdrs: &[(&str, &str)],
        body: Option<&str>,
        ms: f64,
    ) -> WireEvent {
        WireEvent::Response {
            seq: id * 2,
            t: id * 10 + 1,
            id,
            side: "upstream".to_string(),
            status,
            headers: hdrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: body.map(str::to_string),
            ms,
            streamed: false,
        }
    }

    #[test]
    fn passive_detector_ranks_matching_web_and_llm_connectors() -> Result<(), ConnectorError> {
        let builtins = builtin_connectors()?;
        let anthropic_events = vec![test_req(
            1,
            "POST",
            "https://api.anthropic.com/v1/messages",
            &[
                ("host", "api.anthropic.com"),
                ("anthropic-version", "2023-06-01"),
            ],
            None,
        )];
        let matches = detect_connectors(&anthropic_events, &builtins, &[]);
        assert!(!matches.is_empty());
        assert!(
            matches[0].id == "anthropic" || matches[0].id == "claude-code",
            "expected anthropic or claude-code first, got {matches:?}"
        );

        let nginx_events = vec![test_resp(
            2,
            200,
            &[("server", "nginx/1.27.1"), ("x-accel-buffering", "no")],
            None,
            5.0,
        )];
        let nginx_matches = detect_connectors(&nginx_events, &builtins, &[]);
        assert_eq!(
            nginx_matches.first().map(|m| m.id.as_str()),
            Some("webui-nginx"),
            "{nginx_matches:?}"
        );

        // GraphQL over standard application/json must auto-detect with score >= 4.
        let gql_events = vec![test_req(
            3,
            "POST",
            "/graphql",
            &[("content-type", "application/json")],
            Some(r#"{"query":"query { viewer { id } }"}"#),
        )];
        let gql_matches = detect_connectors(&gql_events, &builtins, &[]);
        assert_eq!(
            gql_matches.first().map(|m| m.id.as_str()),
            Some("graphql-api"),
            "{gql_matches:?}"
        );
        assert!(gql_matches[0].score >= 4, "{gql_matches:?}");
        Ok(())
    }

    #[test]
    fn evaluator_handles_full_url_prefix_and_content_length_and_placeholder_isolation()
    -> Result<(), ConnectorError> {
        let lookup = LookupRoots {
            fs_roots: Vec::new(),
            include_builtins: true,
        };
        let anthropic = console_assets_in_catalog(&lookup, "anthropic")?;
        let full_url_events = vec![
            test_req(
                1,
                "POST",
                "https://api.anthropic.com/v1/messages?beta=1",
                &[("host", "api.anthropic.com")],
                Some("{}"),
            ),
            test_resp(1, 200, &[], Some("{}"), 10.0),
        ];
        let findings = evaluate_events(&full_url_events, &anthropic);
        assert!(
            findings[&1]
                .iter()
                .any(|f| f.id == "anthropic.header.version"),
            "full-URL exec path must trigger when_path_prefix: {findings:?}"
        );

        // Truncated body with large Content-Length must still fire request_body_too_large.
        let axum = console_assets_in_catalog(&lookup, "webui-axum-tower")?;
        let big_upload = vec![test_req(
            2,
            "POST",
            "/api/upload",
            &[("content-length", "2500000")],
            Some("truncated"),
        )];
        let big_findings = evaluate_events(&big_upload, &axum);
        assert!(
            big_findings[&2]
                .iter()
                .any(|f| f.when == "request_body_too_large"),
            "{big_findings:?}"
        );

        // Connector assets containing literal `__CONNECTOR_PRESETS__` must never corrupt `#connector-presets`.
        let crafted = ConsoleAssets {
            id: "crafted".to_string(),
            version: "0.1.0".to_string(),
            shapes: vec![Shape {
                name: "__CONNECTOR_PRESETS__".to_string(),
                test_field: Some("ok".to_string()),
                all_of: Vec::new(),
                note: "placeholder literal".to_string(),
            }],
            lint: Vec::new(),
        };
        let html = crate::proxy::console_html(Some(&crafted));
        assert!(
            !html.contains(r#"id="connector-presets">__CONNECTOR_PRESETS__"#),
            "presets placeholder must still be substituted"
        );

        // Parity controls: empty grpc-status falls through to require_trailer,
        // uppercase HTTP:// redirect with empty X-Forwarded-Host falls back to Host,
        // and whitespace-padded Upgrade triggers ws_upgrade_failed.
        let grpc = console_assets_in_catalog(&lookup, "grpc-service")?;
        let grpc_empty = vec![
            test_req(
                3,
                "POST",
                "/acme.Auth/Ping",
                &[("content-type", "application/grpc")],
                None,
            ),
            test_resp(
                3,
                200,
                &[("content-type", "application/grpc"), ("grpc-status", "   ")],
                None,
                2.0,
            ),
        ];
        assert!(
            evaluate_events(&grpc_empty, &grpc)[&3]
                .iter()
                .any(|f| f.when == "grpc_status_nonzero")
        );

        let apache = console_assets_in_catalog(&lookup, "webui-apache")?;
        let redir = vec![
            test_req(
                4,
                "GET",
                "/login",
                &[("x-forwarded-host", "  "), ("host", "app.example.com")],
                None,
            ),
            test_resp(
                4,
                302,
                &[("location", "HTTP://127.0.0.1:8080/dashboard")],
                None,
                2.0,
            ),
        ];
        assert!(
            evaluate_events(&redir, &apache)[&4]
                .iter()
                .any(|f| f.when == "redirect_host_mismatch")
        );

        let ws_padded = vec![
            test_req(5, "GET", "/ws", &[("upgrade", " websocket ")], None),
            test_resp(5, 400, &[], None, 2.0),
        ];
        assert!(
            evaluate_events(&ws_padded, &axum)[&5]
                .iter()
                .any(|f| f.when == "ws_upgrade_failed")
        );
        Ok(())
    }
}
