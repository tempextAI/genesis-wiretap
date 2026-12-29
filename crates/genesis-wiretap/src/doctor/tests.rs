use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Result<Self, String> {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-doctor-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).map_err(|error| error.to_string())?;
        Ok(Self(path))
    }

    fn join(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn fixture_binary(directory: &TestDir, osm_report: &Value) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    let report = serde_json::to_string(osm_report).map_err(|error| error.to_string())?;
    if report.contains('\'') {
        return Err("fixture report contains a shell quote".to_string());
    }
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf '%s\\n' 'fixture 1.0'\nelse\n  printf '%s\\n' '{report}'\nfi\n"
    );
    let path = directory.join("fixture-tool");
    std::fs::write(&path, script).map_err(|error| error.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    Ok(path)
}

#[cfg(unix)]
fn fixture_config(directory: &TestDir, osm_report: &Value) -> Result<DoctorConfig, String> {
    let binary = fixture_binary(directory, osm_report)?;
    let dependencies = [
        ("dependency.genesis_serve", "genesis-serve"),
        ("dependency.opencode", "opencode"),
        ("dependency.curl", "curl"),
    ]
    .into_iter()
    .map(|(id, label)| DependencySpec {
        id,
        label,
        program: binary.as_os_str().to_owned(),
        remediation: "install fixture dependency",
    })
    .collect();
    Ok(DoctorConfig {
        #[cfg(feature = "gmcp-sidecar")]
        manifest_path: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../genesis.toml"),
        host: "127.0.0.1".parse().map_err(|error| format!("{error}"))?,
        listen: 0,
        tls_cert: None,
        tls_key: None,
        lease_key: LeaseKeyState::Missing,
        dependencies,
        check_env: false,
    })
}

fn healthy_osm_report() -> Value {
    serde_json::json!({
        "status": "info",
        "summary": { "ready_for_normal_use": true },
        "findings": []
    })
}

fn report_check<'a>(report: &'a DoctorReport, id: &str) -> Result<&'a DoctorCheck, String> {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .ok_or_else(|| format!("missing check {id}"))
}

#[test]
fn key_reader_keeps_one_buffer_and_checks_the_limit() -> Result<(), String> {
    let directory = TestDir::new("secret")?;
    let path = directory.0.join("key.pem");
    let write = |length: usize| {
        std::fs::write(&path, vec![b'k'; length]).map_err(|error| error.to_string())
    };
    write(5_000)?;
    let key = read_secret(&path, 5_000)?;
    assert_eq!(key.as_slice(), vec![b'k'; 5_000]);
    // The allocation still has its first size, so the reader never moved it.
    assert_eq!(key.capacity(), 5_001);
    write(5_001)?;
    assert!(read_secret(&path, 5_000).is_err_and(|error| error.contains("5000 byte limit")));
    write(0)?;
    assert!(read_secret(&path, 5_000)?.is_empty());
    Ok(())
}


#[cfg(all(unix, not(feature = "gmcp-sidecar")))]
#[test]
fn healthy_fixture_without_sidecar_skips_manifest_checks_and_passes_runtime() -> Result<(), String>
{
    let directory = TestDir::new("healthy-no-sidecar")?;
    let report = run_config(fixture_config(&directory, &healthy_osm_report())?)?;
    assert_eq!(report.status, DoctorStatus::Warning);
    assert_eq!(report.summary.failed, 0);
    assert_eq!(report.summary.required_failed, 0);
    assert_eq!(report.summary.skipped, 3);
    assert_eq!(
        report_check(&report, "manifest.load")?.status,
        DoctorStatus::Skipped
    );
    assert_eq!(
        report_check(&report, "manifest.runtime_parity")?.status,
        DoctorStatus::Skipped
    );
    assert_eq!(
        report_check(&report, "limits.runtime_parity")?.status,
        DoctorStatus::Skipped
    );
    #[cfg(not(feature = "internal-fleet"))]
    assert!(
        !report
            .checks
            .iter()
            .any(|c| c.category == "osm" || c.id.ends_with("_osm"))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn independent_failures_are_classified_by_stable_ids() -> Result<(), String> {
    let directory = TestDir::new("failures")?;
    let mut missing = fixture_config(&directory, &healthy_osm_report())?;
    missing.dependencies[1].program = directory.join("missing-opencode").into_os_string();
    let report = run_config(missing)?;
    assert_eq!(
        report_check(&report, "dependency.opencode")?.status,
        DoctorStatus::Fail
    );

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let mut occupied = fixture_config(&directory, &healthy_osm_report())?;
    occupied.listen = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let report = run_config(occupied)?;
    assert_eq!(
        report_check(&report, "bind.address_available")?.status,
        DoctorStatus::Fail
    );
    Ok(())
}



#[cfg(unix)]
#[test]
fn invalid_lease_is_reported_without_disclosure() -> Result<(), String> {
    let directory = TestDir::new("lease")?;
    let mut config = fixture_config(&directory, &healthy_osm_report())?;
    let canary = "lease-secret-canary";
    config.lease_key = LeaseKeyState::Present(Zeroizing::new(canary.to_string()));
    let report = run_config(config)?;
    assert_eq!(
        report_check(&report, "lease.key_shape")?.status,
        DoctorStatus::Fail
    );
    let serialized = serde_json::to_string(&report).map_err(|error| error.to_string())?;
    assert!(!serialized.contains(canary));
    assert!(!render_human(&report).contains(canary));
    Ok(())
}

#[cfg(all(unix, feature = "gmcp-sidecar"))]
#[test]
fn malformed_manifest_does_not_disclose_source_text() -> Result<(), String> {
    let directory = TestDir::new("manifest-secret")?;
    let canary = "manifest-secret-canary";
    let manifest = directory.join("genesis.toml");
    std::fs::write(&manifest, format!("secret = \"{canary}")).map_err(|error| error.to_string())?;
    let mut config = fixture_config(&directory, &healthy_osm_report())?;
    config.manifest_path = manifest;
    let report = run_config(config)?;
    assert_eq!(
        report_check(&report, "manifest.load")?.status,
        DoctorStatus::Fail
    );
    let serialized = serde_json::to_string(&report).map_err(|error| error.to_string())?;
    assert!(!serialized.contains(canary));
    assert!(!render_human(&report).contains(canary));
    Ok(())
}

#[tokio::test]
async fn bounded_reads_preserve_input_at_usize_max() -> Result<(), String> {
    let directory = TestDir::new("read-limit")?;
    let path = directory.join("input");
    let input = "ok";
    std::fs::write(&path, input).map_err(|error| error.to_string())?;
    assert_eq!(read_regular_text(&path, usize::MAX)?, input);
    assert_eq!(
        child_io::read_bounded_pipe(input.as_bytes(), usize::MAX)
            .await
            .map_err(|error| error.to_string())?,
        input.as_bytes()
    );
    Ok(())
}

#[tokio::test]
async fn bounded_pipe_rejects_one_extra_byte() -> std::io::Result<()> {
    let exact = child_io::read_bounded_pipe(b"ab".as_slice(), 2).await?;
    let overflow = child_io::read_bounded_pipe(b"abc".as_slice(), 2).await;
    assert_eq!(exact, b"ab");
    assert!(overflow.is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn fifo_inputs_are_rejected_without_blocking() -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let directory = TestDir::new("fifo-input")?;
    let fifo = directory.join("manifest.fifo");
    let fifo_name = CString::new(fifo.as_os_str().as_bytes()).map_err(|error| error.to_string())?;
    // SAFETY: fifo_name is a valid NUL-terminated path and mode has no invalid bits.
    let created = unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) };
    if created != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let started = Instant::now();
    let error =
        read_regular_text(&fifo, MANIFEST_LIMIT).expect_err("FIFO manifest input must be rejected");
    assert!(error.contains("not a regular file"));
    assert!(started.elapsed() < Duration::from_secs(1));
    Ok(())
}

#[test]
fn malformed_arguments_do_not_disclose_values() -> Result<(), String> {
    let canary = "argument-secret-canary";
    let error =
        run(&serde_json::json!({ "listen": canary })).expect_err("string listen must be rejected");
    assert_eq!(error, "invalid doctor arguments");
    assert!(!error.contains(canary));
    Ok(())
}

#[cfg(unix)]
#[test]
fn partial_tls_configuration_checks_each_present_file() -> Result<(), String> {
    let directory = TestDir::new("partial-tls")?;
    let certificate_authority = crate::tls_ca::SessionCa::generate()?;
    let cert_path = directory.join("cert.pem");
    let key_path = directory.join("key.pem");
    std::fs::write(&cert_path, certificate_authority.ca_cert_pem())
        .map_err(|error| error.to_string())?;
    std::fs::write(&key_path, certificate_authority.ca_key_pem())
        .map_err(|error| error.to_string())?;

    let mut cert_only = fixture_config(&directory, &healthy_osm_report())?;
    cert_only.tls_cert = Some(cert_path.clone());
    let report = run_config(cert_only)?;
    assert_eq!(
        report_check(&report, "tls.configuration")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(
        report_check(&report, "tls.certificate_readable")?.status,
        DoctorStatus::Pass
    );
    assert_eq!(
        report_check(&report, "tls.private_key_readable")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(
        report_check(&report, "tls.certificate_key_pair")?.status,
        DoctorStatus::Skipped
    );

    let mut key_only = fixture_config(&directory, &healthy_osm_report())?;
    key_only.tls_key = Some(key_path);
    let report = run_config(key_only)?;
    assert_eq!(
        report_check(&report, "tls.certificate_readable")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(
        report_check(&report, "tls.private_key_readable")?.status,
        DoctorStatus::Pass
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn matching_tls_pair_passes_without_global_provider_install() -> Result<(), String> {
    let directory = TestDir::new("matching-tls")?;
    let certificate_authority = crate::tls_ca::SessionCa::generate()?;
    let cert_path = directory.join("cert.pem");
    let key_path = directory.join("key.pem");
    std::fs::write(&cert_path, certificate_authority.ca_cert_pem())
        .map_err(|error| error.to_string())?;
    std::fs::write(&key_path, certificate_authority.ca_key_pem())
        .map_err(|error| error.to_string())?;
    let mut config = fixture_config(&directory, &healthy_osm_report())?;
    config.tls_cert = Some(cert_path);
    config.tls_key = Some(key_path);
    let report = run_config(config)?;
    assert_eq!(
        report_check(&report, "tls.certificate_key_pair")?.status,
        DoctorStatus::Pass
    );
    Ok(())
}

#[test]
fn human_report_keeps_evidence_remediation_and_final_newline() {
    let report = build_report(vec![check(
        "probe",
        "dependency",
        true,
        DoctorStatus::Fail,
        "not ready",
        vec!["exit=7".to_string()],
        Some("retry"),
    )]);
    let rendered = render_human(&report);
    let expected = concat!(
        "Genesis Wiretap Doctor\nstatus: fail\nchecks: 0 pass, 0 warning, 1 fail, 0 skipped\n",
        "[FAIL] probe: not ready\n  evidence: exit=7\n  remediation: retry\n",
    );
    assert_eq!(rendered, expected);
}

#[cfg(unix)]
#[test]
fn probe_timeout_keeps_both_reader_failures() -> Result<(), String> {
    let args = [
        OsString::from("-c"),
        OsString::from("printf canary; printf secret >&2; exec /bin/sleep 5"),
    ];
    let Err(error) = run_bounded(Path::new("/bin/sh"), &args, Duration::from_secs(1), 2) else {
        return Err("probe completed instead of timing out".to_string());
    };
    let timeout_reaped = error.contains("timed out") && error.contains("child_reaped=true");
    assert!(timeout_reaped);
    assert!(error.contains("stdout: process output exceeds 2 bytes"));
    assert!(error.contains("stderr: process output exceeds 2 bytes"));
    assert!(!error.contains("canary") && !error.contains("secret"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn descendant_held_pipes_do_not_outlive_probe_completion() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDir::new("descendant-pipe")?;
    let program = directory.join("spawns-descendant");
    std::fs::write(&program, "#!/bin/sh\n(sleep 30) &\nexit 0\n")
        .map_err(|error| error.to_string())?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let started = Instant::now();
    let capture = run_bounded(&program, &[], Duration::from_secs(1), 1024)?;
    assert!(capture.status.success());
    assert!(started.elapsed() < Duration::from_secs(1));
    Ok(())
}

#[cfg(unix)]
#[test]
fn detached_descendants_are_killed_after_parent_success() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDir::new("detached-descendant")?;
    let program = directory.join("spawns-detached-descendant");
    let pid_file = directory.join("descendant.pid");
    std::fs::write(
        &program,
        "#!/bin/sh\nsleep 30 >/dev/null 2>&1 &\nprintf '%s' \"$!\" > \"$1\"\nexit 0\n",
    )
    .map_err(|error| error.to_string())?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let capture = run_bounded(
        &program,
        &[pid_file.as_os_str().to_owned()],
        Duration::from_secs(1),
        1024,
    )?;
    assert!(capture.status.success());
    let pid = std::fs::read_to_string(&pid_file).map_err(|error| error.to_string())?;
    for _ in 0..50 {
        let alive = Command::new("/bin/kill")
            .args(["-0", pid.trim()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|error| error.to_string())?
            .success();
        if !alive {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = Command::new("/bin/kill")
        .args(["-KILL", pid.trim()])
        .status();
    Err("detached descendant survived a successful probe".to_string())
}

#[test]
fn oversized_executable_hash_is_rejected_before_reading() -> Result<(), String> {
    let directory = TestDir::new("oversized-hash")?;
    let path = directory.join("sparse-binary");
    let file = std::fs::File::create(&path).map_err(|error| error.to_string())?;
    file.set_len(HASH_FILE_LIMIT + 1)
        .map_err(|error| error.to_string())?;
    let error = hash_file(&path, Instant::now() + DOCTOR_TIMEOUT)
        .expect_err("oversized hash input must fail");
    assert!(error.contains("hashing limit"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn mismatched_tls_pair_is_independently_classified() -> Result<(), String> {
    let directory = TestDir::new("tls")?;
    let certificate_authority = crate::tls_ca::SessionCa::generate()?;
    let other_authority = crate::tls_ca::SessionCa::generate()?;
    let cert_path = directory.join("cert.pem");
    let key_path = directory.join("key.pem");
    std::fs::write(&cert_path, certificate_authority.ca_cert_pem())
        .map_err(|error| error.to_string())?;
    std::fs::write(&key_path, other_authority.ca_key_pem()).map_err(|error| error.to_string())?;
    let mut config = fixture_config(&directory, &healthy_osm_report())?;
    config.tls_cert = Some(cert_path);
    config.tls_key = Some(key_path);
    let report = run_config(config)?;
    assert_eq!(
        report_check(&report, "tls.certificate_readable")?.status,
        DoctorStatus::Pass
    );
    assert_eq!(
        report_check(&report, "tls.private_key_readable")?.status,
        DoctorStatus::Pass
    );
    assert_eq!(
        report_check(&report, "tls.certificate_key_pair")?.status,
        DoctorStatus::Fail
    );
    Ok(())
}

#[cfg(all(unix, feature = "gmcp-sidecar"))]
#[test]
fn manifest_version_drift_fails_parity() -> Result<(), String> {
    let directory = TestDir::new("manifest")?;
    let canonical = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../genesis.toml");
    let text = std::fs::read_to_string(canonical).map_err(|error| error.to_string())?;
    let canary = "manifest-value-secret-canary";
    // Derive the version to replace from the crate itself. A literal here
    // silently stops injecting drift on the first release that moves the
    // version, which is how this control rotted at 0.6.0.
    let current = format!("version = \"{}\"", env!("CARGO_PKG_VERSION"));
    let drifted = text.replace(&current, &format!("version = \"{canary}\""));
    assert_ne!(
        drifted, text,
        "the fixture must introduce drift; {current} was not found in the canonical manifest"
    );
    let manifest = directory.join("genesis.toml");
    std::fs::write(&manifest, drifted).map_err(|error| error.to_string())?;
    let mut config = fixture_config(&directory, &healthy_osm_report())?;
    config.manifest_path = manifest;
    let report = run_config(config)?;
    assert_eq!(
        report_check(&report, "manifest.runtime_parity")?.status,
        DoctorStatus::Fail
    );
    let serialized = serde_json::to_string(&report).map_err(|error| error.to_string())?;
    assert!(!serialized.contains(canary));
    assert!(!render_human(&report).contains(canary));
    Ok(())
}


#[cfg(unix)]
#[test]
fn executable_resolution_ignores_relative_path_components() -> Result<(), String> {
    let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let relative = PathBuf::from(format!(
        ".wiretap-doctor-relative-path-{}-{sequence}",
        std::process::id()
    ));
    let directory = TestDir(
        std::env::current_dir()
            .map_err(|error| error.to_string())?
            .join(&relative),
    );
    std::fs::create_dir_all(&directory.0).map_err(|error| error.to_string())?;
    let _binary = fixture_binary(&directory, &healthy_osm_report())?;
    let search_path = std::env::join_paths([relative]).map_err(|error| error.to_string())?;
    let error =
        resolve_executable_with_path(OsStr::new("fixture-tool"), Some(search_path.as_os_str()))
            .expect_err("relative PATH components must not resolve executables");
    assert!(error.contains("was not found"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_env_flag_appends_additive_environment_checks() -> Result<(), String> {
    let dir = TestDir::new("doctor-env")?;
    let mut cfg = fixture_config(&dir, &healthy_osm_report())?;
    let base_report = run_config(cfg)?;
    assert!(
        !base_report.checks.iter().any(|c| c.id.starts_with("env.")),
        "default doctor output must stay unchanged when env is false"
    );

    cfg = fixture_config(&dir, &healthy_osm_report())?;
    cfg.check_env = true;
    let env_report = run_config(cfg)?;
    for id in [
        "env.path_shadowing",
        "env.proxy_and_ca",
        "env.ca_permissions",
        "env.ports",
    ] {
        let found = report_check(&env_report, id)?;
        assert!(!found.required, "{id} must be non-required");
        assert_eq!(found.category, "environment");
    }
    Ok(())
}

#[test]
fn doctor_env_redacts_proxy_credentials_and_never_discloses_secrets() -> Result<(), String> {
    let proxy_canary = "proxy-secret-canary-98765";
    let lease_canary = "lease-secret-canary-54321";
    let ca_canary = "ca-secret-canary-11223";
    let vars = vec![
        (
            "HTTP_PROXY".to_string(),
            format!("http://user:{proxy_canary}@127.0.0.1:8080"),
        ),
        (
            "GENESIS_WIRETAP_LEASE_KEY".to_string(),
            lease_canary.to_string(),
        ),
        (
            "SSL_CERT_FILE".to_string(),
            format!("/nonexistent/{ca_canary}.pem"),
        ),
    ];
    let check_result = env::check_proxy_and_ca_env_from(vars, Instant::now() + DOCTOR_TIMEOUT);
    let rendered = serde_json::to_string(&check_result).map_err(|e| e.to_string())?;
    assert!(
        !rendered.contains(proxy_canary),
        "proxy credential leaked: {rendered}"
    );
    assert!(
        !rendered.contains(lease_canary),
        "lease secret leaked: {rendered}"
    );
    assert!(!rendered.contains(ca_canary), "CA path leaked: {rendered}");
    Ok(())
}
