//! Direct-argv browser and Docker container launch helpers for `genesis-wiretap exec`.

use std::path::{Path, PathBuf};

use super::TempDirGuard;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BrowserTarget {
    Chrome,
    Firefox,
}

impl BrowserTarget {
    pub(super) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            other => Err(format!(
                "invalid --browser {other:?}: expected chrome or firefox"
            )),
        }
    }
}

pub(super) struct BrowserLaunch {
    pub(super) profile_guard: TempDirGuard,
    pub(super) program: String,
    pub(super) args: Vec<String>,
}

fn find_in_path(candidates: &[&str]) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for bin in candidates {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn resolve_browser_binary(target: BrowserTarget) -> Result<String, String> {
    if let Ok(explicit) = std::env::var("WIRETAP_BROWSER_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    match target {
        BrowserTarget::Chrome => {
            #[cfg(target_os = "macos")]
            {
                for app_bin in [
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Chromium.app/Contents/MacOS/Chromium",
                    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                ] {
                    if Path::new(app_bin).is_file() {
                        return Ok(app_bin.to_string());
                    }
                }
            }
            find_in_path(&[
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
                "brave",
                "brave-browser",
                "microsoft-edge",
            ])
            .ok_or_else(|| {
                "could not locate Chrome or Chromium binary; install Chrome or set WIRETAP_BROWSER_BIN"
                    .to_string()
            })
        }
        BrowserTarget::Firefox => {
            #[cfg(target_os = "macos")]
            {
                for app_bin in [
                    "/Applications/Firefox.app/Contents/MacOS/firefox",
                    "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
                ] {
                    if Path::new(app_bin).is_file() {
                        return Ok(app_bin.to_string());
                    }
                }
            }
            find_in_path(&["firefox", "firefox-esr"]).ok_or_else(|| {
                "could not locate Firefox binary; install Firefox or set WIRETAP_BROWSER_BIN"
                    .to_string()
            })
        }
    }
}

fn resolve_certutil_binary() -> Result<String, String> {
    if let Ok(explicit) = std::env::var("WIRETAP_CERTUTIL_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(found) = find_in_path(&["certutil"]) {
        return Ok(found);
    }
    #[cfg(target_os = "macos")]
    {
        for candidate in [
            "/opt/homebrew/bin/certutil",
            "/opt/homebrew/opt/nss/bin/certutil",
            "/usr/local/opt/nss/bin/certutil",
        ] {
            if Path::new(candidate).is_file() {
                return Ok(candidate.to_string());
            }
        }
    }
    Err(
        "exec --browser firefox requires Mozilla NSS certutil to trust the ephemeral session CA in the isolated profile (install with `brew install nss` on macOS or `apt install libnss3-tools` on Debian/Ubuntu, or set WIRETAP_CERTUTIL_BIN)"
            .to_string(),
    )
}

fn run_certutil(certutil_bin: &str, args: &[&str], step: &str) -> Result<(), String> {
    let mut cmd = std::process::Command::new(certutil_bin);
    genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
    let output = cmd
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("firefox NSS {step} ({certutil_bin}): {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(format!(
            "firefox NSS {step} failed ({}): {}",
            output.status,
            if detail.is_empty() {
                "no stderr"
            } else {
                detail
            }
        ));
    }
    Ok(())
}

fn import_firefox_nss_ca_with_bin(
    certutil_bin: &str,
    profile_dir: &Path,
    ca_dest: &Path,
) -> Result<(), String> {
    let profile_text = profile_dir.to_string_lossy();
    let ca_text = ca_dest.to_string_lossy();
    if profile_text.contains('\0') || ca_text.contains('\0') {
        return Err("firefox NSS path contains NUL byte".to_string());
    }
    let db = format!("sql:{profile_text}");
    run_certutil(
        certutil_bin,
        &["-N", "--empty-password", "-d", &db],
        "init cert9.db",
    )?;
    run_certutil(
        certutil_bin,
        &[
            "-A",
            "-n",
            "genesis-wiretap session CA",
            "-t",
            "C,,",
            "-i",
            &ca_text,
            "-d",
            &db,
        ],
        "import session CA",
    )?;
    Ok(())
}

fn write_firefox_profile_with_certutil(
    profile_dir: &Path,
    proxy_port: u16,
    cert_pem: &str,
    certutil_bin: &str,
) -> Result<PathBuf, String> {
    let ca_dest = profile_dir.join("wiretap-ca.pem");
    genesis_wiretap::atomic_io::replace(&ca_dest, cert_pem.as_bytes())
        .map_err(|error| format!("write firefox CA cert {}: {error}", ca_dest.display()))?;
    import_firefox_nss_ca_with_bin(certutil_bin, profile_dir, &ca_dest)?;
    let user_js = format!(
        "user_pref(\"network.proxy.type\", 1);\n\
         user_pref(\"network.proxy.http\", \"127.0.0.1\");\n\
         user_pref(\"network.proxy.http_port\", {proxy_port});\n\
         user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\n\
         user_pref(\"network.proxy.ssl_port\", {proxy_port});\n\
         user_pref(\"network.proxy.allow_hijacking_localhost\", true);\n\
         user_pref(\"browser.shell.checkDefaultBrowser\", false);\n"
    );
    let prefs_path = profile_dir.join("user.js");
    genesis_wiretap::atomic_io::replace(&prefs_path, user_js.as_bytes())
        .map_err(|error| format!("write firefox prefs {}: {error}", prefs_path.display()))?;
    Ok(prefs_path)
}

fn write_firefox_profile(
    profile_dir: &Path,
    proxy_port: u16,
    cert_pem: &str,
) -> Result<PathBuf, String> {
    let certutil = resolve_certutil_binary()?;
    write_firefox_profile_with_certutil(profile_dir, proxy_port, cert_pem, &certutil)
}

/// Prepare an isolated ephemeral browser profile and direct argv list wired
/// to the loopback intercept proxy. Never modifies the user's real profile and
/// never disables global TLS validation (Chromium receives only the ephemeral
/// session CA's exact SPKI SHA-256 pin).
pub(super) fn prepare_browser_launch(
    target: BrowserTarget,
    proxy_port: u16,
    ca: &genesis_wiretap::tls_ca::SessionCa,
    extra_args: &[String],
) -> Result<BrowserLaunch, String> {
    let program = resolve_browser_binary(target)?;
    let profile_guard = TempDirGuard::create_ephemeral()?;
    let profile_dir = profile_guard
        .path()
        .ok_or_else(|| "missing ephemeral browser profile directory".to_string())?;
    let profile_str = profile_dir.to_string_lossy().into_owned();
    let args = match target {
        BrowserTarget::Chrome => {
            let spki = ca.spki_sha256_base64();
            let mut argv = Vec::with_capacity(6 + extra_args.len());
            argv.push(format!("--user-data-dir={profile_str}"));
            argv.push(format!("--proxy-server=http://127.0.0.1:{proxy_port}"));
            argv.push("--no-first-run".to_string());
            argv.push("--no-default-browser-check".to_string());
            argv.push(format!("--ignore-certificate-errors-spki-list={spki}"));
            argv.extend(extra_args.iter().cloned());
            argv
        }
        BrowserTarget::Firefox => {
            let _prefs = write_firefox_profile(profile_dir, proxy_port, ca.ca_cert_pem())?;
            let mut argv = Vec::with_capacity(4 + extra_args.len());
            argv.push("-profile".to_string());
            argv.push(profile_str);
            argv.push("-no-remote".to_string());
            argv.extend(extra_args.iter().cloned());
            argv
        }
    };
    Ok(BrowserLaunch {
        profile_guard,
        program,
        args,
    })
}

fn has_docker_network_flag(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if matches!(arg.as_str(), "--network" | "--net")
            || arg.starts_with("--network=")
            || arg.starts_with("--net=")
        {
            return true;
        }
    }
    false
}

/// Construct direct-argv `docker run` invocation injecting proxy env vars and
/// a read-only bind mount of the ephemeral public CA certificate.
pub(super) fn build_docker_exec_args(
    proxy_port: u16,
    no_proxy: &str,
    cert_path: &Path,
    raw_args: &[String],
) -> Result<(String, Vec<String>), String> {
    build_docker_exec_args_for_os(
        proxy_port,
        no_proxy,
        cert_path,
        raw_args,
        cfg!(target_os = "linux"),
    )
}

fn build_docker_exec_args_for_os(
    proxy_port: u16,
    no_proxy: &str,
    cert_path: &Path,
    raw_args: &[String],
    use_host_network: bool,
) -> Result<(String, Vec<String>), String> {
    let rest = match raw_args.first().map(String::as_str) {
        Some("run") => &raw_args[1..],
        _ => raw_args,
    };
    if rest.is_empty() {
        return Err(
            "exec --docker requires `-- <image> [args...]` or `-- run [docker-flags] <image> [args...]`"
                .to_string(),
        );
    }
    if use_host_network && has_docker_network_flag(rest) {
        return Err(
            "exec --docker on Linux uses --network=host to reach the loopback proxy; remove --network/--net or use `genesis-wiretap intercept` directly"
                .to_string(),
        );
    }
    let abs_cert = cert_path.canonicalize().map_err(|error| {
        format!(
            "exec --docker: canonicalize CA cert {}: {error}",
            cert_path.display()
        )
    })?;
    let abs_cert_str = abs_cert
        .to_str()
        .ok_or_else(|| "exec --docker: CA certificate path must be valid UTF-8".to_string())?;
    let forbidden_mount_byte = |b: u8| {
        #[cfg(not(windows))]
        let bad_colon = b == b':';
        #[cfg(windows)]
        let bad_colon = false;
        bad_colon || matches!(b, b',' | b'"' | b'\r' | b'\n' | 0)
    };
    if abs_cert_str.bytes().any(forbidden_mount_byte) {
        return Err(
            "exec --docker: CA certificate path contains unsupported mount characters (':', ',', '\"', or control bytes)"
                .to_string(),
        );
    }
    let docker_bin = std::env::var("WIRETAP_DOCKER_BIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "docker".to_string());

    let container_proxy = if use_host_network {
        format!("http://127.0.0.1:{proxy_port}")
    } else {
        format!("http://host.docker.internal:{proxy_port}")
    };
    let mount_spec =
        format!("type=bind,source={abs_cert_str},target=/wiretap/ca-cert.pem,readonly");

    let mut argv = Vec::with_capacity(32 + rest.len());
    argv.push("run".to_string());
    if use_host_network {
        argv.push("--network=host".to_string());
    }
    argv.push("--mount".to_string());
    argv.push(mount_spec);
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        argv.push("-e".to_string());
        argv.push(format!("{key}={container_proxy}"));
    }
    for key in ["NO_PROXY", "no_proxy"] {
        argv.push("-e".to_string());
        argv.push(format!("{key}={no_proxy}"));
    }
    for key in genesis_wiretap::tls_ca::CA_ENV_VARS {
        argv.push("-e".to_string());
        argv.push(format!("{key}=/wiretap/ca-cert.pem"));
    }
    argv.extend(rest.iter().cloned());
    Ok((docker_bin, argv))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_target_parses_chrome_chromium_and_firefox() -> Result<(), String> {
        assert_eq!(BrowserTarget::parse("chrome")?, BrowserTarget::Chrome);
        assert_eq!(BrowserTarget::parse("Chromium")?, BrowserTarget::Chrome);
        assert_eq!(BrowserTarget::parse("firefox")?, BrowserTarget::Firefox);
        assert!(BrowserTarget::parse("safari").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn write_firefox_profile_imports_ca_into_nss_and_writes_loopback_proxy() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDirGuard::create_ephemeral()?;
        let root = dir.path().ok_or("missing profile dir")?;
        let profile = root.join("profile");
        std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
        let ca = genesis_wiretap::tls_ca::SessionCa::generate()?;

        // Record invocations with a stub certutil so this test verifies the
        // exact NSS init + CA import commands even on hosts without NSS.
        let calls_log = root.join("certutil-calls.txt");
        let stub = root.join("certutil-stub.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
            calls_log.display()
        );
        std::fs::write(&stub, script).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;

        let prefs = write_firefox_profile_with_certutil(
            &profile,
            4097,
            ca.ca_cert_pem(),
            &stub.to_string_lossy(),
        )?;
        let text = std::fs::read_to_string(&prefs).map_err(|e| e.to_string())?;
        assert!(text.contains("network.proxy.http_port\", 4097"), "{text}");
        assert!(text.contains("network.proxy.ssl_port\", 4097"), "{text}");
        assert!(text.contains("network.proxy.allow_hijacking_localhost\", true"));
        assert!(!text.contains("security.enterprise_roots.enabled"));
        let ca_text =
            std::fs::read_to_string(profile.join("wiretap-ca.pem")).map_err(|e| e.to_string())?;
        assert!(ca_text.contains("BEGIN CERTIFICATE"));
        assert!(!ca_text.contains("PRIVATE KEY"));

        let calls = std::fs::read_to_string(&calls_log).map_err(|e| e.to_string())?;
        assert!(calls.contains("-N --empty-password -d sql:"), "{calls}");
        assert!(
            calls.contains("-A -n genesis-wiretap session CA -t C,, -i"),
            "{calls}"
        );

        // If real NSS certutil is installed on this host, verify cert9.db creation end to end.
        if let Ok(real_certutil) = resolve_certutil_binary() {
            let real_profile = root.join("real-nss-profile");
            std::fs::create_dir_all(&real_profile).map_err(|e| e.to_string())?;
            write_firefox_profile_with_certutil(
                &real_profile,
                4097,
                ca.ca_cert_pem(),
                &real_certutil,
            )?;
            assert!(
                real_profile.join("cert9.db").is_file(),
                "real certutil must create cert9.db"
            );
        }

        // Missing/failing certutil must fail closed.
        assert!(
            write_firefox_profile_with_certutil(
                &profile,
                4097,
                ca.ca_cert_pem(),
                "/nonexistent/wiretap-certutil"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn build_docker_exec_args_injects_proxy_env_and_readonly_mount() -> Result<(), String> {
        let dir = TempDirGuard::create_ephemeral()?;
        let root = dir.path().ok_or("missing docker test dir")?;
        let cert = root.join("ca-cert.pem");
        std::fs::write(&cert, "-----BEGIN CERTIFICATE-----\n").map_err(|e| e.to_string())?;
        let expected_abs = cert.canonicalize().map_err(|e| e.to_string())?;
        let expected_mount = format!(
            "type=bind,source={},target=/wiretap/ca-cert.pem,readonly",
            expected_abs.display()
        );

        let (bin, argv) = build_docker_exec_args_for_os(
            41234,
            "localhost,127.0.0.1",
            &cert,
            &[
                "run".to_string(),
                "--rm".to_string(),
                "alpine".to_string(),
                "curl".to_string(),
                "https://example.com".to_string(),
            ],
            false,
        )?;
        assert!(!bin.is_empty());
        assert_eq!(argv.first().map(String::as_str), Some("run"));
        assert!(argv.contains(&"--mount".to_string()));
        assert!(argv.contains(&expected_mount), "{argv:?}");
        assert!(argv.contains(&"SSL_CERT_FILE=/wiretap/ca-cert.pem".to_string()));
        assert!(argv.contains(&"NO_PROXY=localhost,127.0.0.1".to_string()));
        assert!(argv.contains(&"HTTPS_PROXY=http://host.docker.internal:41234".to_string()));
        assert_eq!(argv.last().map(String::as_str), Some("https://example.com"));

        // Linux host-network mode rejects conflicting --network/--net flags.
        assert!(
            build_docker_exec_args_for_os(
                41234,
                "localhost",
                &cert,
                &["--network=bridge".to_string(), "alpine".to_string(),],
                true,
            )
            .is_err()
        );
        // Reject comma/colon mount-injection characters in CA path.
        let bad_cert = root.join("bad,ca.pem");
        std::fs::write(&bad_cert, "x").map_err(|e| e.to_string())?;
        assert!(
            build_docker_exec_args_for_os(41234, "", &bad_cert, &["alpine".to_string()], false)
                .is_err()
        );
        // Reject empty docker command list.
        assert!(build_docker_exec_args_for_os(41234, "", &cert, &[], false).is_err());
        assert!(
            build_docker_exec_args_for_os(41234, "", &cert, &["run".to_string()], false).is_err()
        );
        Ok(())
    }
}
