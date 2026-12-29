//! Doctor arguments, environment and defaults.

use super::*;

pub(super) struct DoctorConfig {
    #[cfg(feature = "gmcp-sidecar")]
    pub(super) manifest_path: PathBuf,
    pub(super) host: IpAddr,
    pub(super) listen: u16,
    pub(super) tls_cert: Option<PathBuf>,
    pub(super) tls_key: Option<PathBuf>,
    pub(super) lease_key: LeaseKeyState,
    pub(super) dependencies: Vec<DependencySpec>,
    pub(super) check_env: bool,
}

pub(super) enum LeaseKeyState {
    Missing,
    InvalidEncoding,
    Present(Zeroizing<String>),
}

pub(super) struct DependencySpec {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) program: OsString,
    pub(super) remediation: &'static str,
}

impl DoctorConfig {
    pub(super) fn from_request(request: DoctorRequest) -> Result<Self, String> {
        validate_path("manifest_path", request.manifest_path.as_deref())?;
        validate_path("tls_cert", request.tls_cert.as_deref())?;
        validate_path("tls_key", request.tls_key.as_deref())?;
        validate_path("osm_path", request.osm_path.as_deref())?;
        validate_path("project_path", request.project_path.as_deref())?;

        let host_text = request.host.as_deref().unwrap_or("127.0.0.1");
        if host_text.len() > 64 {
            return Err("host exceeds the 64 byte limit".to_string());
        }
        let host = host_text
            .parse::<IpAddr>()
            .map_err(|error| format!("host must be an IP literal: {error}"))?;

        let explicit_tls = request.tls_cert.is_some() || request.tls_key.is_some();
        let (tls_cert, tls_key) = if explicit_tls {
            (
                request.tls_cert.map(PathBuf::from),
                request.tls_key.map(PathBuf::from),
            )
        } else {
            (
                std::env::var_os(TLS_CERT_ENV).map(PathBuf::from),
                std::env::var_os(TLS_KEY_ENV).map(PathBuf::from),
            )
        };

        let lease_key = match std::env::var(LEASE_KEY_ENV) {
            Ok(value) => LeaseKeyState::Present(Zeroizing::new(value)),
            Err(std::env::VarError::NotPresent) => LeaseKeyState::Missing,
            Err(std::env::VarError::NotUnicode(_)) => LeaseKeyState::InvalidEncoding,
        };

        let genesis_serve = configured_program("GENESIS_SERVE_BIN", "genesis-serve");
        Ok(Self {
            #[cfg(feature = "gmcp-sidecar")]
            manifest_path: PathBuf::from(
                request
                    .manifest_path
                    .unwrap_or_else(|| "genesis.toml".to_string()),
            ),
            host,
            listen: request.listen.unwrap_or(0),
            tls_cert,
            tls_key,
            lease_key,
            dependencies: vec![
                DependencySpec {
                    id: "dependency.genesis_serve",
                    label: "genesis-serve",
                    program: genesis_serve,
                    remediation: "Install genesis-serve, add it to PATH, or set GENESIS_SERVE_BIN to its executable path.",
                },
                DependencySpec {
                    id: "dependency.opencode",
                    label: "opencode",
                    program: OsString::from("opencode"),
                    remediation: "Install opencode and ensure its executable is on PATH.",
                },
                DependencySpec {
                    id: "dependency.curl",
                    label: "curl",
                    program: OsString::from("curl"),
                    remediation: "Install curl and ensure its executable is on PATH.",
                },
            ],
            check_env: request.env,
        })
    }
}

pub(super) fn validate_path(name: &str, value: Option<&str>) -> Result<(), String> {
    if value.is_some_and(|value| value.len() > MAX_PATH_BYTES) {
        return Err(format!("{name} exceeds the {MAX_PATH_BYTES} byte limit"));
    }
    Ok(())
}

pub(super) fn configured_program(environment: &str, default: &str) -> OsString {
    std::env::var_os(environment).unwrap_or_else(|| OsString::from(default))
}
