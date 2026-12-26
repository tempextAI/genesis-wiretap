//! Service manifest parsing and parity checks.

use super::*;

#[cfg(not(feature = "gmcp-sidecar"))]
pub(super) fn push_skipped_manifest_checks(checks: &mut Vec<DoctorCheck>) {
    for (id, category, message) in [
        (
            "manifest.load",
            "contract",
            "service manifest check skipped; build with --features gmcp-sidecar to enable",
        ),
        (
            "manifest.runtime_parity",
            "contract",
            "manifest runtime parity check skipped; build with --features gmcp-sidecar to enable",
        ),
        (
            "limits.runtime_parity",
            "limits",
            "manifest limit parity check skipped; build with --features gmcp-sidecar to enable",
        ),
    ] {
        checks.push(check(
            id,
            category,
            false,
            DoctorStatus::Skipped,
            message,
            Vec::new(),
            None,
        ));
    }
}

#[cfg(feature = "gmcp-sidecar")]
pub(super) fn load_manifest(
    path: &Path,
    checks: &mut Vec<DoctorCheck>,
) -> Option<gmcp_sdk::ServiceManifest> {
    let text = match read_regular_text(path, MANIFEST_LIMIT) {
        Ok(text) => text,
        Err(error) => {
            checks.push(check(
                "manifest.load",
                "contract",
                true,
                DoctorStatus::Fail,
                "service manifest is missing, unreadable, or oversized",
                vec![error],
                Some(
                    "Restore a readable bounded genesis.toml and pass its path with manifest_path.",
                ),
            ));
            return None;
        }
    };
    match gmcp_sdk::ServiceManifest::from_toml_str(&text) {
        Ok(manifest) => {
            checks.push(check(
                "manifest.load",
                "contract",
                true,
                DoctorStatus::Pass,
                "service manifest loaded and parsed",
                vec![format!("path={}", path.display())],
                None,
            ));
            Some(manifest)
        }
        Err(_) => {
            checks.push(check(
                "manifest.load",
                "contract",
                true,
                DoctorStatus::Fail,
                "service manifest contains invalid TOML",
                vec!["error_class=invalid_toml".to_string()],
                Some("Repair the manifest TOML without placing secrets in it, then rerun doctor."),
            ));
            None
        }
    }
}

#[cfg(feature = "gmcp-sidecar")]
pub(super) fn check_manifest_parity(manifest: &gmcp_sdk::ServiceManifest) -> DoctorCheck {
    let mut drift = Vec::new();
    if manifest.genesis.id != SERVICE_ID {
        drift.push("service_id_mismatch".to_string());
    }
    if manifest.genesis.interface_version != INTERFACE_VERSION {
        drift.push("interface_version_mismatch".to_string());
    }
    if manifest.genesis.version != env!("CARGO_PKG_VERSION") {
        drift.push("service_version_mismatch".to_string());
    }

    let contracts = tool_contracts();
    let manifest_service_capabilities: BTreeSet<&str> = manifest
        .capabilities
        .requires
        .iter()
        .map(String::as_str)
        .collect();
    let runtime_service_capabilities: BTreeSet<&str> = contracts
        .iter()
        .flat_map(|tool| tool.required_capabilities.iter().copied())
        .collect();
    if manifest_service_capabilities != runtime_service_capabilities {
        drift.push("service_capabilities_mismatch".to_string());
    }
    let manifest_tools: BTreeSet<&str> = manifest.tools.keys().map(String::as_str).collect();
    let runtime_tools: BTreeSet<&str> = contracts.iter().map(|tool| tool.name).collect();
    if manifest_tools != runtime_tools {
        drift.push("tool_names_mismatch".to_string());
    }
    for contract in contracts {
        let Some(tool) = manifest.tools.get(contract.name) else {
            continue;
        };
        let manifest_capabilities: BTreeSet<&str> =
            tool.capabilities.iter().map(String::as_str).collect();
        let runtime_capabilities: BTreeSet<&str> =
            contract.required_capabilities.iter().copied().collect();
        let manifest_effects: BTreeSet<&str> =
            tool.side_effects.iter().map(String::as_str).collect();
        let runtime_effects: BTreeSet<&str> = contract.side_effects.iter().copied().collect();
        if manifest_capabilities != runtime_capabilities {
            drift.push(format!("{}.capabilities_mismatch", contract.name));
        }
        if manifest_effects != runtime_effects {
            drift.push(format!("{}.side_effects_mismatch", contract.name));
        }
        if tool.timeout_ms != REQUEST_TIMEOUT_MS {
            drift.push(format!("{}.timeout_ms_mismatch", contract.name));
        }
    }

    if drift.is_empty() {
        check(
            "manifest.runtime_parity",
            "contract",
            true,
            DoctorStatus::Pass,
            "manifest identity, tools, capabilities, side effects, and timeouts match runtime",
            vec![
                format!("tools={}", runtime_tools.len()),
                format!("interface_version={INTERFACE_VERSION}"),
                format!("service_version={}", env!("CARGO_PKG_VERSION")),
            ],
            None,
        )
    } else {
        check(
            "manifest.runtime_parity",
            "contract",
            true,
            DoctorStatus::Fail,
            "manifest and runtime contracts differ",
            drift,
            Some("Update genesis.toml and runtime tool_contracts together, then rerun doctor."),
        )
    }
}

#[cfg(feature = "gmcp-sidecar")]
pub(super) fn check_limits(manifest: &gmcp_sdk::ServiceManifest) -> DoctorCheck {
    let expected = [
        (
            "max_concurrency",
            manifest.limits.max_concurrency,
            u64::try_from(MAX_CONCURRENCY).unwrap_or(u64::MAX),
        ),
        (
            "max_req_bytes",
            manifest.limits.max_req_bytes,
            u64::try_from(MAX_REQUEST_BYTES).unwrap_or(u64::MAX),
        ),
        (
            "max_resp_bytes",
            manifest.limits.max_resp_bytes,
            u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX),
        ),
        ("timeout_ms", manifest.limits.timeout_ms, REQUEST_TIMEOUT_MS),
        (
            "rate_limit_rps",
            manifest.limits.rate_limit_rps,
            RATE_LIMIT_RPS,
        ),
        (
            "rate_limit_burst",
            manifest.limits.rate_limit_burst,
            RATE_LIMIT_RPS,
        ),
        ("max_queue_depth", manifest.limits.max_queue_depth, 0),
        (
            "circuit_breaker_threshold",
            manifest.limits.circuit_breaker_threshold,
            0,
        ),
    ];
    let evidence = expected
        .iter()
        .map(|(name, configured, runtime)| format!("{name}={configured}/{runtime}"))
        .collect::<Vec<_>>();
    let matches = expected
        .iter()
        .all(|(_, configured, runtime)| configured == runtime);
    check(
        "limits.runtime_parity",
        "limits",
        true,
        if matches {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if matches {
            "configured resource limits match the runtime envelope"
        } else {
            "configured resource limits differ from the runtime envelope"
        },
        evidence,
        (!matches).then_some(
            "Align the genesis.toml limits table with the constants enforced by the service.",
        ),
    )
}
