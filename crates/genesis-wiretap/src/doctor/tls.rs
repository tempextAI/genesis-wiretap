//! TLS key-pair and lease-key checks.

use super::*;

pub(super) fn check_tls(config: &DoctorConfig) -> Vec<DoctorCheck> {
    let required = !config.host.is_loopback();
    if config.tls_cert.is_none() && config.tls_key.is_none() && !required {
        return [
            ("tls.configuration", "TLS is optional for a loopback bind"),
            (
                "tls.certificate_readable",
                "no TLS certificate is configured for the loopback bind",
            ),
            (
                "tls.private_key_readable",
                "no TLS private key is configured for the loopback bind",
            ),
            (
                "tls.certificate_key_pair",
                "no TLS pair is required for the loopback bind",
            ),
        ]
        .into_iter()
        .map(|(id, message)| {
            check(
                id,
                "tls",
                true,
                DoctorStatus::Pass,
                message,
                Vec::new(),
                None,
            )
        })
        .collect();
    }

    let paired = config.tls_cert.is_some() && config.tls_key.is_some();
    let mut checks = vec![check(
        "tls.configuration",
        "tls",
        true,
        if paired {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if paired {
            "TLS certificate and private key are configured together"
        } else {
            "TLS certificate and private key must be configured together"
        },
        vec![format!(
            "certificate_configured={},key_configured={}",
            config.tls_cert.is_some(),
            config.tls_key.is_some()
        )],
        (!paired).then_some(
            format!("Set both {TLS_CERT_ENV} and {TLS_KEY_ENV} to a matching pair.").as_str(),
        ),
    )];

    let certs =
        config
            .tls_cert
            .as_deref()
            .and_then(|cert_path| match read_certificates(cert_path) {
                Ok(certs) => {
                    checks.push(check(
                        "tls.certificate_readable",
                        "tls",
                        true,
                        DoctorStatus::Pass,
                        "TLS certificate file is readable, bounded, and valid PEM",
                        vec![
                            format!("path={}", cert_path.display()),
                            format!("certificates={}", certs.len()),
                        ],
                        None,
                    ));
                    Some(certs)
                }
                Err(error) => {
                    checks.push(check(
                        "tls.certificate_readable",
                        "tls",
                        true,
                        DoctorStatus::Fail,
                        "TLS certificate file is unreadable, oversized, or invalid",
                        vec![error],
                        Some("Provide a readable PEM certificate chain no larger than 1 MiB."),
                    ));
                    None
                }
            });
    if config.tls_cert.is_none() {
        checks.push(check(
            "tls.certificate_readable",
            "tls",
            true,
            DoctorStatus::Fail,
            "TLS certificate is not configured",
            Vec::new(),
            Some("Configure a readable PEM certificate file."),
        ));
    }

    let key = config
        .tls_key
        .as_deref()
        .and_then(|key_path| match read_private_key(key_path) {
            Ok(key) => {
                checks.push(check(
                    "tls.private_key_readable",
                    "tls",
                    true,
                    DoctorStatus::Pass,
                    "TLS private-key file is readable, bounded, and valid PEM",
                    vec![format!("path={}", key_path.display())],
                    None,
                ));
                Some(key)
            }
            Err(error) => {
                checks.push(check(
                    "tls.private_key_readable",
                    "tls",
                    true,
                    DoctorStatus::Fail,
                    "TLS private-key file is unreadable, oversized, or invalid",
                    vec![error],
                    Some("Provide one readable PEM private key no larger than 1 MiB."),
                ));
                None
            }
        });
    if config.tls_key.is_none() {
        checks.push(check(
            "tls.private_key_readable",
            "tls",
            true,
            DoctorStatus::Fail,
            "TLS private key is not configured",
            Vec::new(),
            Some("Configure a readable PEM private-key file."),
        ));
    }

    match (certs, key) {
        (Some(certs), Some(key)) => match crate::tls_ca::certify(certs, &key) {
            Ok(_) => checks.push(check(
                "tls.certificate_key_pair",
                "tls",
                true,
                DoctorStatus::Pass,
                "TLS certificate and private key form a valid pair",
                Vec::new(),
                None,
            )),
            Err(error) => checks.push(check(
                "tls.certificate_key_pair",
                "tls",
                true,
                DoctorStatus::Fail,
                "TLS certificate and private key do not form a valid server pair",
                vec![error.to_string()],
                Some("Configure a private key that matches the end-entity certificate."),
            )),
        },
        _ => checks.push(check(
            "tls.certificate_key_pair",
            "tls",
            true,
            DoctorStatus::Skipped,
            "TLS pair validation was skipped because one or both files are missing or invalid",
            Vec::new(),
            Some("Repair the TLS file findings, then rerun doctor."),
        )),
    }
    checks
}

pub(super) fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = read_regular_text(path, TLS_FILE_LIMIT)?;
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if certificates.is_empty() {
        return Err(format!("{} contains no PEM certificates", path.display()));
    }
    Ok(certificates)
}

pub(super) fn read_private_key(path: &Path) -> Result<Zeroizing<PrivateKeyDer<'static>>, String> {
    let pem = read_secret(path, TLS_FILE_LIMIT)?;
    if std::str::from_utf8(&pem).is_err() {
        return Err(format!("{} is not UTF-8", path.display()));
    }
    PrivateKeyDer::from_pem_slice(&pem)
        .map(Zeroizing::new)
        .map_err(|error| format!("{}: {error}", path.display()))
}

pub(super) fn check_lease(config: &DoctorConfig) -> DoctorCheck {
    let replace = format!("Replace {LEASE_KEY_ENV} with exactly 64 hexadecimal characters.");
    match &config.lease_key {
        LeaseKeyState::Missing if config.host.is_loopback() => check(
            "lease.key_shape",
            "security",
            true,
            DoctorStatus::Pass,
            "capability lease key is optional for a loopback bind",
            vec!["configured=false".to_string()],
            None,
        ),
        LeaseKeyState::Missing => check(
            "lease.key_shape",
            "security",
            true,
            DoctorStatus::Fail,
            "non-loopback binding requires a capability lease key",
            vec!["configured=false".to_string()],
            Some(&format!(
                "Set {LEASE_KEY_ENV} to exactly 64 hexadecimal characters."
            )),
        ),
        LeaseKeyState::InvalidEncoding => check(
            "lease.key_shape",
            "security",
            true,
            DoctorStatus::Fail,
            "capability lease key is not valid Unicode hexadecimal text",
            vec!["configured=true".to_string()],
            Some(&replace),
        ),
        LeaseKeyState::Present(value) => {
            let valid = crate::security::validate_key_shape(value).is_ok();
            check(
                "lease.key_shape",
                "security",
                true,
                if valid {
                    DoctorStatus::Pass
                } else {
                    DoctorStatus::Fail
                },
                if valid {
                    "capability lease key has the required shape"
                } else {
                    "capability lease key must be exactly 64 hexadecimal characters"
                },
                vec![
                    "configured=true".to_string(),
                    format!("shape_valid={valid}"),
                ],
                (!valid).then_some(replace.as_str()),
            )
        }
    }
}
