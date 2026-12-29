//! Additive environment diagnostics (`genesis-wiretap doctor --env`).
//!
//! Checks PATH binary shadowing, WirePulse/built-in proxy & CA env health,
//! CA bundle file permissions, and bind port availability without
//! echoing secret values or mutating system state.

use super::*;
use std::collections::BTreeSet;

/// Allow-listed proxy and NO_PROXY variable names read by `doctor --env`.
const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Run additive environment checks when `--env` is requested.
pub(super) fn check_env(config: &DoctorConfig, deadline: Instant) -> Vec<DoctorCheck> {
    vec![
        check_path_shadowing(deadline),
        check_proxy_and_ca_env(deadline),
        check_ca_bundle_permissions(),
        check_bind_port(config),
    ]
}

fn check_path_shadowing(deadline: Instant) -> DoctorCheck {
    let Ok(current) = std::env::current_exe() else {
        return check(
            "env.path_shadowing",
            "environment",
            false,
            DoctorStatus::Warning,
            "could not resolve current executable path for PATH shadowing check",
            Vec::new(),
            Some("Check process executable permissions and rerun doctor --env."),
        );
    };
    let current_real = current.canonicalize().unwrap_or_else(|_| current.clone());
    let current_hash = hash_file(&current_real, deadline).ok().map(|h| h.sha256);

    let binary_name = if cfg!(windows) {
        "genesis-wiretap.exe"
    } else {
        "genesis-wiretap"
    };

    // Cap PATH entries first so standard install roots are never truncated away.
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|raw| std::env::split_paths(&raw).take(56).collect())
        .unwrap_or_default();
    #[cfg(unix)]
    {
        for standard in ["/usr/local/bin", "/opt/homebrew/bin"] {
            dirs.push(PathBuf::from(standard));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home_path = PathBuf::from(home);
            dirs.push(home_path.join(".cargo/bin"));
            dirs.push(home_path.join(".local/bin"));
        }
    }

    let mut seen_paths = BTreeSet::new();
    let mut distinct_binaries = Vec::new();
    let mut unhashed_binaries = Vec::new();
    let mut evidence = Vec::new();
    if let Some(ref digest) = current_hash {
        evidence.push(format!(
            "running={} sha256={}",
            current_real.display(),
            &digest[..digest.len().min(12)]
        ));
    } else {
        evidence.push(format!(
            "running={} sha256=unhashed",
            current_real.display()
        ));
    }

    for dir in dirs {
        if Instant::now() >= deadline {
            break;
        }
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(binary_name);
        if !candidate.metadata().is_ok_and(|meta| meta.is_file()) {
            continue;
        }
        let resolved = candidate.canonicalize().unwrap_or(candidate.clone());
        if !seen_paths.insert(resolved.clone()) || resolved == current_real {
            continue;
        }
        match hash_file(&resolved, deadline).ok().map(|h| h.sha256) {
            Some(digest) => {
                let differs = current_hash
                    .as_deref()
                    .is_some_and(|cur| cur != digest.as_str());
                let label = if current_hash.is_none() {
                    "uncompared"
                } else if differs {
                    "differs"
                } else {
                    "identical"
                };
                evidence.push(format!(
                    "other={} sha256={} ({label})",
                    candidate.display(),
                    &digest[..digest.len().min(12)],
                ));
                if differs {
                    distinct_binaries.push(candidate.display().to_string());
                } else if current_hash.is_none() {
                    unhashed_binaries.push(candidate.display().to_string());
                }
            }
            None => {
                evidence.push(format!(
                    "other={} sha256=unhashed (unreadable/deadline)",
                    candidate.display()
                ));
                unhashed_binaries.push(candidate.display().to_string());
            }
        }
    }

    if !distinct_binaries.is_empty() {
        check(
            "env.path_shadowing",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!(
                "found {} different genesis-wiretap binary(ies) on PATH or standard roots",
                distinct_binaries.len()
            ),
            evidence,
            Some("Align or remove stale genesis-wiretap installs so every shell runs one version."),
        )
    } else if !unhashed_binaries.is_empty() {
        check(
            "env.path_shadowing",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!(
                "found {} additional genesis-wiretap binary(ies) that could not be hashed within deadline",
                unhashed_binaries.len()
            ),
            evidence,
            Some("Inspect permissions on other genesis-wiretap binaries and rerun doctor --env."),
        )
    } else {
        check(
            "env.path_shadowing",
            "environment",
            false,
            DoctorStatus::Pass,
            "no conflicting genesis-wiretap binaries found on PATH or standard install roots",
            evidence,
            None,
        )
    }
}

/// Strip URL userinfo (`scheme://user:pass@host` -> `scheme://host`) and control
/// characters so proxy credentials can never enter diagnostics or evidence.
fn redact_proxy_url_credentials(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    if let Some(scheme_pos) = cleaned.find("://") {
        let after_scheme = scheme_pos + 3;
        let rest = &cleaned[after_scheme..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}{}{}",
                &cleaned[..after_scheme],
                &authority[at_pos + 1..],
                &rest[auth_end..]
            );
        }
    }
    cleaned
}

/// Sanitize a diagnostic message so neither credentials, raw paths, nor terminal
/// control characters can leak into `DoctorCheck.evidence`.
fn sanitize_env_diagnostic_message(raw: &str) -> String {
    let no_creds = redact_proxy_url_credentials(raw);
    crate::provider_streams::sanitize_error_text(&no_creds, 200)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// Build an allow-listed, credential-scrubbed view of proxy and CA env vars.
pub(super) fn filtered_proxy_and_ca_env(
    source_vars: impl IntoIterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in source_vars {
        if PROXY_ENV_VARS.contains(&key.as_str()) {
            let safe_val = if key.eq_ignore_ascii_case("no_proxy") {
                value.chars().filter(|c| !c.is_control()).collect()
            } else {
                redact_proxy_url_credentials(&value)
            };
            out.push((key, safe_val));
        } else if crate::tls_ca::CA_ENV_VARS.contains(&key.as_str()) {
            // Keep CA paths for existence/readability checks inside inspect_harness_env,
            // never printing raw paths into evidence.
            out.push((key, value));
        }
    }
    out
}

pub(super) fn check_proxy_and_ca_env_from(
    source_vars: impl IntoIterator<Item = (String, String)>,
    deadline: Instant,
) -> DoctorCheck {
    if Instant::now() >= deadline {
        return check(
            "env.proxy_and_ca",
            "environment",
            false,
            DoctorStatus::Warning,
            "proxy and CA environment check skipped: doctor deadline reached",
            Vec::new(),
            Some("Rerun doctor --env when host load is lower."),
        );
    }
    let filtered = filtered_proxy_and_ca_env(source_vars);
    let diag = crate::provider_streams::inspect_harness_env(&filtered, &[]);
    let mut evidence = vec![
        format!("source={}", diag.source),
        format!("proxy_env_present={}", diag.proxy_env_present),
        format!("ca_bundles_checked={}", diag.ca_bundles_checked),
    ];
    for issue in diag.issues.iter().take(10) {
        // Never echo raw CA file paths or credentialed URLs in evidence lines.
        let safe_msg = if issue.code.contains("ca_") {
            format!("CA bundle diagnostic ({})", issue.code)
        } else {
            sanitize_env_diagnostic_message(&issue.message)
        };
        evidence.push(format!("[{}] {}: {}", issue.severity, issue.code, safe_msg));
    }
    if diag.has_errors {
        check(
            "env.proxy_and_ca",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!(
                "proxy or CA environment has {} error(s) ({})",
                diag.issues.len(),
                diag.source
            ),
            evidence,
            Some(
                "Fix broken proxy URLs or missing CA bundle paths before running capture commands.",
            ),
        )
    } else if !diag.issues.is_empty() {
        check(
            "env.proxy_and_ca",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!(
                "proxy or CA environment reported {} warning(s) ({})",
                diag.issues.len(),
                diag.source
            ),
            evidence,
            Some("Review NO_PROXY loopback entries and case-conflicting proxy variables."),
        )
    } else {
        check(
            "env.proxy_and_ca",
            "environment",
            false,
            DoctorStatus::Pass,
            &format!(
                "proxy and CA environment diagnostics clean ({})",
                diag.source
            ),
            evidence,
            None,
        )
    }
}

fn check_proxy_and_ca_env(deadline: Instant) -> DoctorCheck {
    check_proxy_and_ca_env_from(std::env::vars(), deadline)
}

fn check_ca_bundle_permissions() -> DoctorCheck {
    let mut checked = 0usize;
    let mut warnings = Vec::new();
    let mut evidence = Vec::new();
    for var in crate::tls_ca::CA_ENV_VARS {
        let Ok(raw) = std::env::var(var) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        checked += 1;
        let path = Path::new(trimmed);
        match std::fs::metadata(path) {
            Ok(meta) if !meta.is_file() => {
                warnings.push(format!("{var} does not point to a regular file"));
                evidence.push(format!("{var}: not a regular file"));
            }
            #[cfg(unix)]
            Ok(meta) => {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o002 != 0 {
                    warnings.push(format!("{var} is world-writable (mode {mode:04o})"));
                    evidence.push(format!("{var}: world-writable mode {mode:04o}"));
                } else {
                    evidence.push(format!("{var}: regular file mode {mode:04o}"));
                }
            }
            #[cfg(not(unix))]
            Ok(_meta) => {
                evidence.push(format!("{var}: regular file"));
            }
            Err(error) => {
                warnings.push(format!("{var} unreadable: {}", error.kind()));
                evidence.push(format!("{var}: unreadable ({})", error.kind()));
            }
        }
    }
    if warnings.is_empty() {
        check(
            "env.ca_permissions",
            "environment",
            false,
            DoctorStatus::Pass,
            &format!("{checked} configured CA bundle variable(s) verified"),
            evidence,
            None,
        )
    } else {
        check(
            "env.ca_permissions",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!("{} CA bundle permission or path issue(s)", warnings.len()),
            evidence,
            Some("Point CA bundle env vars at readable, non-world-writable PEM files."),
        )
    }
}

fn check_bind_port(config: &DoctorConfig) -> DoctorCheck {
    let port = if config.listen == 0 {
        4097
    } else {
        config.listen
    };
    let addr = SocketAddr::new(config.host, port);
    match TcpListener::bind(addr) {
        Ok(listener) => {
            let local = listener
                .local_addr()
                .map_or_else(|_| addr.to_string(), |a| a.to_string());
            drop(listener);
            check(
                "env.ports",
                "environment",
                false,
                DoctorStatus::Pass,
                &format!("address {local} is available for proxy capture"),
                vec![format!("probe={local} available=true")],
                None,
            )
        }
        Err(error) => check(
            "env.ports",
            "environment",
            false,
            DoctorStatus::Warning,
            &format!("address {addr} is currently in use or unavailable"),
            vec![format!("probe={addr} error={}", error.kind())],
            Some("Pass `--listen 0` or another free port when starting proxy or intercept."),
        ),
    }
}
