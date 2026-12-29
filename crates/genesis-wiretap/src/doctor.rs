//! Bounded, read-only installation and runtime diagnostics.

mod config;
mod dependencies;
mod env;
mod files;
mod manifest;
mod report;
mod tls;

use config::*;
use dependencies::*;
use files::*;
use manifest::*;
pub use report::render_human;
use report::*;
use tls::*;

#[cfg(feature = "gmcp-sidecar")]
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::child_io::{self, ProcessCapture};
use crate::contracts::{
    DOCTOR_SCHEMA, DoctorCheck, DoctorReport, DoctorRequest, DoctorStatus, DoctorSummary,
    REQUEST_TIMEOUT_MS, SERVICE_ID,
};
#[cfg(feature = "gmcp-sidecar")]
use crate::contracts::{
    INTERFACE_VERSION, MAX_CONCURRENCY, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, RATE_LIMIT_RPS,
    tool_contracts,
};
use crate::security::{KEY_ENV as LEASE_KEY_ENV, TLS_CERT_ENV, TLS_KEY_ENV};

const MAX_PATH_BYTES: usize = 4096;
const MAX_FIELD_CHARS: usize = 512;
const MAX_EVIDENCE_LINES: usize = 16;
#[cfg(any(test, feature = "gmcp-sidecar"))]
const MANIFEST_LIMIT: usize = 1024 * 1024;
const TLS_FILE_LIMIT: usize = 1024 * 1024;
const PROCESS_OUTPUT_LIMIT: usize = 256 * 1024;
const HASH_FILE_LIMIT: u64 = 512 * 1024 * 1024;
const HASH_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_TIMEOUT: Duration = Duration::from_secs(1);
const DOCTOR_TIMEOUT: Duration = Duration::from_millis(REQUEST_TIMEOUT_MS - 1_000);

/// Run every doctor check in a fixed order and return a stable `doctor/v1` report.
pub fn run(args: &Value) -> Result<DoctorReport, String> {
    // Do not echo serde_json's error text: malformed arguments may hold secret values.
    let Ok(request) = serde_json::from_value::<DoctorRequest>(args.clone()) else {
        return Err("invalid doctor arguments".to_string());
    };
    run_config(DoctorConfig::from_request(request)?)
}

fn run_config(config: DoctorConfig) -> Result<DoctorReport, String> {
    let deadline = Instant::now() + DOCTOR_TIMEOUT;
    let mut checks = Vec::with_capacity(16);

    #[cfg(feature = "gmcp-sidecar")]
    {
        let manifest = load_manifest(&config.manifest_path, &mut checks);
        if let Some(manifest) = manifest.as_ref() {
            checks.push(check_manifest_parity(manifest));
            checks.push(check_limits(manifest));
        } else {
            checks.push(check(
                "manifest.runtime_parity",
                "contract",
                true,
                DoctorStatus::Skipped,
                "runtime parity was not checked because the manifest did not load",
                Vec::new(),
                Some("Repair the manifest.load finding, then rerun doctor."),
            ));
            checks.push(check(
                "limits.runtime_parity",
                "limits",
                true,
                DoctorStatus::Skipped,
                "resource limits were not checked because the manifest did not load",
                Vec::new(),
                Some("Repair the manifest.load finding, then rerun doctor."),
            ));
        }
    }
    #[cfg(not(feature = "gmcp-sidecar"))]
    push_skipped_manifest_checks(&mut checks);

    checks.push(check_wiretap_hashes(deadline));
    checks.extend(check_tls(&config));
    checks.push(check_lease(&config));
    checks.push(check_bind(&config));

    for dependency in &config.dependencies {
        let outcome = check_dependency(dependency, deadline);
        checks.push(outcome.check);
    }

    if config.check_env {
        checks.extend(env::check_env(&config, deadline));
    }

    if checks.len() > 32 {
        return Err("doctor produced more than 32 checks".to_string());
    }
    Ok(build_report(checks))
}

fn check_wiretap_hashes(deadline: Instant) -> DoctorCheck {
    let result = std::env::current_exe()
        .map_err(|error| error.to_string())
        .and_then(|path| hash_file(&path, deadline).map(|hashes| (path, hashes)));
    match result {
        Ok((path, hashes)) => check(
            "executable.wiretap_hashes",
            "integrity",
            true,
            DoctorStatus::Pass,
            "running Wiretap executable has streaming BLAKE3 and SHA-256 hashes",
            hash_evidence(&path, &hashes),
            None,
        ),
        Err(error) => check(
            "executable.wiretap_hashes",
            "integrity",
            true,
            DoctorStatus::Fail,
            "running Wiretap executable could not be hashed",
            vec![error],
            Some("Restore read access to the running genesis-wiretap executable."),
        ),
    }
}

fn check_bind(config: &DoctorConfig) -> DoctorCheck {
    let requested = SocketAddr::new(config.host, config.listen);
    match TcpListener::bind(requested) {
        Ok(listener) => {
            let bound = listener.local_addr().ok();
            drop(listener);
            check(
                "bind.address_available",
                "network",
                true,
                DoctorStatus::Pass,
                "requested listener address is available",
                vec![
                    format!("requested={requested}"),
                    format!(
                        "bound={}",
                        bound.map_or_else(|| "unknown".to_string(), |a| a.to_string())
                    ),
                ],
                None,
            )
        }
        Err(error) => check(
            "bind.address_available",
            "network",
            true,
            DoctorStatus::Fail,
            "requested listener address is unavailable",
            vec![format!("requested={requested}"), error.to_string()],
            Some("Choose an available local address/port or stop the process currently using it."),
        ),
    }
}

fn remaining_timeout(deadline: Instant, maximum: Duration) -> Result<Duration, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("doctor operation deadline exhausted".to_string());
    }
    Ok(remaining.min(maximum))
}

#[cfg(test)]
mod tests;
