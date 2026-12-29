//! Optional bridge to `wirepulse-engine` (feature `wirepulse`) for transport
//! QoS scoring, agent proxy/CA environment diagnostics, AI provider presets,
//! and display-text sanitization. Pure-Rust fallbacks keep `--no-default-features`
//! and clean-room builds compiling cleanly.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::framers::StreamCadenceReport;

/// Auditable transport QoS summary attached to completed passive streams.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamTransportQos {
    pub source: String,
    pub score: u8,
    pub band: String,
    pub latency_score: u8,
    pub tail_score: u8,
    pub jitter_score: u8,
    pub handshake_score: u8,
    pub loss_penalty: u8,
    pub reconnect_penalty: u8,
}

/// Diagnostic summary of proxy, `NO_PROXY`, and CA bundle environment variables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEnvDiagnostics {
    pub source: String,
    pub proxy_env_present: bool,
    pub proxy_vars_set: Vec<String>,
    pub proxy_case_conflicts: Vec<(String, String)>,
    pub no_proxy_missing_loopback: Vec<String>,
    pub ca_bundles_checked: usize,
    pub has_errors: bool,
    pub issues: Vec<EnvDiagnosticIssue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvDiagnosticIssue {
    pub severity: String,
    pub code: String,
    pub message: String,
}

/// True when compiled with the `wirepulse-engine` crate enabled.
pub const fn wirepulse_enabled() -> bool {
    cfg!(feature = "wirepulse")
}

/// Compute a transport-only QoS score for a completed passive stream using
/// `wirepulse_engine::compute_transport_qos` when enabled.
pub fn score_stream_cadence(cadence: &StreamCadenceReport, stream_ok: bool) -> StreamTransportQos {
    #[cfg(feature = "wirepulse")]
    {
        let jitter_ms = match (cadence.p95_gap_ms, cadence.p50_gap_ms) {
            (Some(p95), Some(p50)) => Some((p95 - p50).max(0.0)),
            _ => None,
        };
        let input = wirepulse_engine::QosInput {
            transport_ok: stream_ok,
            rtt_ms: cadence.p50_gap_ms.or(cadence.ttfe_ms),
            p95_ms: cadence.p95_gap_ms.or(cadence.ttfe_ms),
            jitter_ms,
            handshake_ms: cadence.ttfe_ms,
            loss_pct: if stream_ok { 0.0 } else { 100.0 },
            reconnects: 0,
        };
        let qos = wirepulse_engine::compute_transport_qos(&input);
        StreamTransportQos {
            source: "wirepulse-engine".to_string(),
            score: qos.score,
            band: qos.band.as_str().to_string(),
            latency_score: qos.factors.latency_score,
            tail_score: qos.factors.tail_score,
            jitter_score: qos.factors.jitter_score,
            handshake_score: qos.factors.handshake_score,
            loss_penalty: qos.factors.loss_penalty,
            reconnect_penalty: qos.factors.reconnect_penalty,
        }
    }

    #[cfg(not(feature = "wirepulse"))]
    {
        if !stream_ok {
            return StreamTransportQos {
                source: "builtin-fallback".to_string(),
                score: 0,
                band: "poor".to_string(),
                latency_score: 0,
                tail_score: 0,
                jitter_score: 0,
                handshake_score: 0,
                loss_penalty: 100,
                reconnect_penalty: 0,
            };
        }
        let latency_score = linear_score(cadence.p50_gap_ms.or(cadence.ttfe_ms), 25.0, 425.0, 40);
        let tail_score = linear_score(cadence.p95_gap_ms.or(cadence.ttfe_ms), 40.0, 540.0, 25);
        let jitter_ms = match (cadence.p95_gap_ms, cadence.p50_gap_ms) {
            (Some(p95), Some(p50)) => Some((p95 - p50).max(0.0)),
            _ => None,
        };
        let jitter_score = match jitter_ms {
            Some(j) => linear_score(Some(j), 2.0, 62.0, 20),
            None => 14,
        };
        let handshake_score = match cadence.ttfe_ms {
            Some(ms) => linear_score(Some(ms), 80.0, 680.0, 15),
            None => 11,
        };
        let score = latency_score
            .saturating_add(tail_score)
            .saturating_add(jitter_score)
            .saturating_add(handshake_score)
            .min(100);
        let band = match score {
            85..=100 => "excellent",
            65..=84 => "good",
            40..=64 => "fair",
            _ => "poor",
        };
        StreamTransportQos {
            source: "builtin-fallback".to_string(),
            score,
            band: band.to_string(),
            latency_score,
            tail_score,
            jitter_score,
            handshake_score,
            loss_penalty: 0,
            reconnect_penalty: 0,
        }
    }
}

#[cfg(not(feature = "wirepulse"))]
fn linear_score(value_ms: Option<f64>, best_ms: f64, worst_ms: f64, max_pts: u8) -> u8 {
    let Some(v) = value_ms.filter(|x| x.is_finite() && *x >= 0.0) else {
        return 0;
    };
    if v <= best_ms {
        return max_pts;
    }
    if v >= worst_ms || worst_ms <= best_ms {
        return 0;
    }
    let ratio = (worst_ms - v) / (worst_ms - best_ms);
    let rounded = (ratio * f64::from(max_pts)).round();
    if !rounded.is_finite() || rounded <= 0.0 {
        return 0;
    }
    if rounded >= f64::from(max_pts) {
        return max_pts;
    }
    let (mut lo, mut hi) = (0_u8, max_pts);
    for _ in 0..u8::BITS {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= rounded {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Inspect a process environment slice for proxy case conflicts, missing
/// loopback `NO_PROXY` entries, and invalid CA PEM bundles.
pub fn inspect_harness_env(
    env_vars: &[(String, String)],
    extra_ca_certs: &[PathBuf],
) -> AgentEnvDiagnostics {
    #[cfg(feature = "wirepulse")]
    {
        let report = wirepulse_engine::inspect_agent_env_from(env_vars, extra_ca_certs, false);
        AgentEnvDiagnostics {
            source: "wirepulse-engine".to_string(),
            proxy_env_present: report.proxy_env_present,
            proxy_vars_set: report.proxy_vars_set,
            proxy_case_conflicts: report
                .proxy_case_conflicts
                .into_iter()
                .map(|c| (c.upper_var, c.lower_var))
                .collect(),
            no_proxy_missing_loopback: report.no_proxy_missing_loopback,
            ca_bundles_checked: report.ca_bundle_checks.len(),
            has_errors: report
                .issues
                .iter()
                .any(|i| i.severity == wirepulse_engine::IssueSeverity::Error),
            issues: report
                .issues
                .into_iter()
                .map(|i| EnvDiagnosticIssue {
                    severity: match i.severity {
                        wirepulse_engine::IssueSeverity::Warning => "warning".to_string(),
                        wirepulse_engine::IssueSeverity::Error => "error".to_string(),
                    },
                    code: i.code,
                    message: i.message,
                })
                .collect(),
        }
    }

    #[cfg(not(feature = "wirepulse"))]
    {
        inspect_harness_env_fallback(env_vars, extra_ca_certs)
    }
}

/// Inspect the current host environment without network I/O.
pub fn inspect_current_env(extra_ca_certs: &[PathBuf]) -> AgentEnvDiagnostics {
    let vars: Vec<(String, String)> = std::env::vars().collect();
    inspect_harness_env(&vars, extra_ca_certs)
}

#[cfg(not(feature = "wirepulse"))]
fn inspect_harness_env_fallback(
    env_vars: &[(String, String)],
    extra_ca_certs: &[PathBuf],
) -> AgentEnvDiagnostics {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env_vars {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            map.insert(k.as_str(), trimmed);
        }
    }
    let proxy_names = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];
    let proxy_vars_set: Vec<String> = proxy_names
        .iter()
        .filter(|&&k| map.contains_key(k))
        .map(|&k| k.to_string())
        .collect();
    let proxy_env_present = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|k| map.contains_key(k));

    let mut issues = Vec::new();
    let mut proxy_case_conflicts = Vec::new();
    for (upper, lower) in [
        ("HTTP_PROXY", "http_proxy"),
        ("HTTPS_PROXY", "https_proxy"),
        ("ALL_PROXY", "all_proxy"),
        ("NO_PROXY", "no_proxy"),
    ] {
        if let (Some(u), Some(l)) = (map.get(upper), map.get(lower))
            && u != l
        {
            proxy_case_conflicts.push((upper.to_string(), lower.to_string()));
            issues.push(EnvDiagnosticIssue {
                severity: "warning".to_string(),
                code: "proxy_case_conflict".to_string(),
                message: format!(
                    "Both {upper} and {lower} are set with different values; tools disagree on case precedence"
                ),
            });
        }
    }

    let mut no_proxy_missing_loopback = Vec::new();
    if proxy_env_present {
        let tokens: Vec<String> = [map.get("NO_PROXY"), map.get("no_proxy")]
            .into_iter()
            .flatten()
            .flat_map(|s| s.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let has_wild = tokens.iter().any(|t| t == "*");
        if !has_wild
            && !tokens
                .iter()
                .any(|t| matches!(t.as_str(), "localhost" | ".localhost"))
        {
            no_proxy_missing_loopback.push("localhost".to_string());
        }
        if !has_wild
            && !tokens
                .iter()
                .any(|t| matches!(t.as_str(), "127.0.0.1" | "127.0.0.0/8" | "127.0.0.1/32"))
        {
            no_proxy_missing_loopback.push("127.0.0.1".to_string());
        }
        if !has_wild
            && !tokens
                .iter()
                .any(|t| matches!(t.as_str(), "::1" | "[::1]" | "::1/128"))
        {
            no_proxy_missing_loopback.push("::1".to_string());
        }
        if !no_proxy_missing_loopback.is_empty() {
            issues.push(EnvDiagnosticIssue {
                severity: "warning".to_string(),
                code: "no_proxy_missing_loopback".to_string(),
                message: format!(
                    "Proxy variables are set, but NO_PROXY does not cover: {}",
                    no_proxy_missing_loopback.join(", ")
                ),
            });
        }
    }

    let ca_vars = crate::tls_ca::CA_ENV_VARS;
    let mut ca_bundles_checked = 0usize;
    let mut has_errors = false;
    for var in ca_vars {
        if let Some(raw) = map.get(var) {
            ca_bundles_checked += 1;
            if let Some((code, msg)) = check_ca_bundle_pem(std::path::Path::new(raw), var) {
                has_errors = true;
                issues.push(EnvDiagnosticIssue {
                    severity: "error".to_string(),
                    code: code.to_string(),
                    message: msg,
                });
            }
        }
    }
    for path in extra_ca_certs {
        ca_bundles_checked += 1;
        if let Some((code, msg)) = check_ca_bundle_pem(path, "--ca-cert") {
            has_errors = true;
            issues.push(EnvDiagnosticIssue {
                severity: "error".to_string(),
                code: code.to_string(),
                message: msg,
            });
        }
    }

    AgentEnvDiagnostics {
        source: "builtin-fallback".to_string(),
        proxy_env_present,
        proxy_vars_set,
        proxy_case_conflicts,
        no_proxy_missing_loopback,
        ca_bundles_checked,
        has_errors,
        issues,
    }
}

/// Curated AI provider endpoints published by WirePulse's `ProbePreset::Ai`.
pub fn wirepulse_ai_preset_targets() -> &'static [(&'static str, &'static str)] {
    #[cfg(feature = "wirepulse")]
    {
        wirepulse_engine::ProbePreset::Ai.targets()
    }
    #[cfg(not(feature = "wirepulse"))]
    {
        &[
            ("Anthropic", "https://api.anthropic.com/v1/models"),
            ("OpenAI", "https://api.openai.com/v1/models"),
            (
                "Google Gemini",
                "https://generativelanguage.googleapis.com/v1beta/models",
            ),
            ("Groq", "https://api.groq.com/openai/v1/models"),
            ("Mistral", "https://api.mistral.ai/v1/models"),
            ("OpenRouter", "https://openrouter.ai/api/v1/models"),
            ("xAI", "https://api.x.ai/v1/models"),
        ]
    }
}

#[cfg(not(feature = "wirepulse"))]
fn check_ca_bundle_pem(path: &std::path::Path, label: &str) -> Option<(&'static str, String)> {
    const MAX_CA_BUNDLE_CHECK_BYTES: usize = 4 * 1024 * 1024;
    if !path.is_file() {
        return Some((
            "ca_bundle_missing",
            format!("{label} points to a missing file"),
        ));
    }
    let Ok(text) = crate::bounded_io::read_text(path, MAX_CA_BUNDLE_CHECK_BYTES) else {
        return Some((
            "ca_bundle_unreadable",
            format!("{label} could not be read as a PEM bundle"),
        ));
    };
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Some((
            "ca_bundle_invalid_pem",
            format!("{label} does not contain a PEM certificate block"),
        ));
    }
    None
}

/// Strip terminal control characters and bound display strings for safe logs.
pub fn sanitize_label(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Sanitize upstream error text and redact inline credential-shaped tokens
/// (`Bearer ...`, `sk-...`, `AIza...`, `xox...`, `ghp_...`, `AKIA...`).
pub fn sanitize_error_text(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_label(raw, max_chars.saturating_mul(2));
    let mut out = String::with_capacity(cleaned.len().min(max_chars));
    let mut prev_bearer = false;
    for (idx, word) in cleaned.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let trimmed = word.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let is_secret = prev_bearer
            || trimmed.starts_with("sk-")
            || trimmed.starts_with("AIza")
            || trimmed.starts_with("ghp_")
            || trimmed.starts_with("github_pat_")
            || trimmed.starts_with("AKIA")
            || trimmed.starts_with("xox");
        if is_secret && trimmed.len() >= 8 {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(word);
        }
        prev_bearer = trimmed.eq_ignore_ascii_case("bearer");
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out.chars().take(max_chars).collect()
}

/// Validate a proxy or upstream URL uniformly across both `wirepulse` and
/// `--no-default-features` builds, rejecting embedded credentials and fragments.
pub fn validate_proxy_endpoint(url: &str) -> Result<String, String> {
    // Always enforce wiretap's strict HTTP/HTTPS URL parser (rejects userinfo,
    // fragments, non-HTTP schemes, and control chars) regardless of feature flags.
    crate::http_client::parse_http_url(url).map_err(|err| err.to_string())?;
    #[cfg(feature = "wirepulse")]
    {
        wirepulse_engine::validate_proxy_url(url).map_err(|err| err.to_string())?;
        if let Some(redacted) = wirepulse_engine::redacted_proxy_url(url) {
            return Ok(redacted);
        }
    }
    Ok(url.to_string())
}
