//! Ephemeral certificate authority for TLS interception.
//!
//! A capture session generates one CA in memory. Its private key never
//! touches disk (never logged, never exported, discarded when the process
//! ends); only the public CA certificate is written out, for the harness to
//! trust. The CA mints one leaf certificate per intercepted host, signed and
//! cached. It is trusted only by the spawned harness through injected
//! environment variables (see `docs/TLS-INTERCEPT-DESIGN-2026-08-19.md`),
//! never added to system trust.

//!
//! Wiretap erases the encoded session keys it holds when it drops them. `ring`
//! keeps its own parsed scalars and generation buffer, and does not erase them,
//! so a memory dump of the process can still expose a session key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Maximum distinct hosts a session caches leaves for. Past this, new hosts
/// are still served but not cached, bounding memory for a hostile client
/// that opens CONNECTs to endless distinct names.
const MAX_LEAF_HOSTS: usize = 1024;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring::sign::any_supported_type;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use zeroize::Zeroizing;

/// The session CA and its per-host leaf cache.
///
/// The private key has no accessor outside this crate's tests:
///
/// ```compile_fail,E0599
/// let ca = genesis_wiretap::tls_ca::SessionCa::generate()?;
/// ca.ca_key_pem();
/// # Ok::<(), String>(())
/// ```
///
/// ```
/// let ca = genesis_wiretap::tls_ca::SessionCa::generate()?;
/// ca.ca_cert_pem();
/// # Ok::<(), String>(())
/// ```
pub struct SessionCa {
    ca_cert: Certificate,
    ca_key: Zeroizing<KeyPair>,
    /// PEM of the CA certificate (public only) for the trust-env contract.
    ca_pem: String,
    leaves: Mutex<HashMap<(String, bool), Arc<ServerConfig>>>,
}

impl SessionCa {
    /// Generate a fresh session CA. The private key stays in memory here;
    /// callers persist only what the trust-env contract needs.
    pub fn generate() -> Result<SessionCa, String> {
        let ca_key = generate_key().map_err(|error| format!("CA key: {error}"))?;
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "genesis-wiretap ephemeral session CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Tempext genesis-wiretap");
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|error| format!("CA self-sign: {error}"))?;
        let ca_pem = ca_cert.pem();
        Ok(SessionCa {
            ca_cert,
            ca_key,
            ca_pem,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate in PEM form (public certificate only).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The CA private key in PKCS#8 PEM, for fixtures that need a key pair.
    #[cfg(test)]
    pub(crate) fn ca_key_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(self.ca_key.serialize_pem())
    }

    /// A rustls server config presenting a leaf for `host`, minting and
    /// caching it on first use. `host` is the SNI/authority the client asked
    /// for; it must already be validated as a DNS name or IP literal.
    pub fn server_config_for(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        self.server_config_for_alpn(host, false)
    }

    /// A rustls server config presenting a leaf for `host` with optional HTTP/2
    /// (`h2`) ALPN negotiation alongside `http/1.1`.
    pub fn server_config_for_alpn(
        &self,
        host: &str,
        allow_h2: bool,
    ) -> Result<Arc<ServerConfig>, String> {
        let key = (host.to_string(), allow_h2);
        if let Ok(cache) = self.leaves.lock()
            && let Some(config) = cache.get(&key)
        {
            return Ok(config.clone());
        }
        let config = self.mint_leaf(host, allow_h2)?;
        if let Ok(mut cache) = self.leaves.lock()
            && cache.len() < MAX_LEAF_HOSTS
        {
            cache.insert(key, config.clone());
        }
        Ok(config)
    }

    /// Reclaim cached leaf entries and excess map capacity when idle.
    pub fn trim_idle(&self) {
        if let Ok(mut cache) = self.leaves.lock() {
            cache.clear();
            cache.shrink_to(0);
        }
    }

    fn mint_leaf(&self, host: &str, allow_h2: bool) -> Result<Arc<ServerConfig>, String> {
        let leaf_key = generate_key().map_err(|error| format!("leaf key: {error}"))?;
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
        params
            .subject_alt_names
            .push(san_for(host).ok_or_else(|| format!("invalid intercept host {host:?}"))?);
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(&*leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|error| format!("leaf sign for {host}: {error}"))?;

        let chain: Vec<CertificateDer<'static>> =
            vec![leaf.der().clone(), self.ca_cert.der().clone()];
        let certified = certify(chain, &encode_key(&leaf_key))
            .map_err(|error| format!("leaf server config for {host}: {error}"))?;
        let mut config = ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("leaf TLS versions for {host}: {error}"))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        config.alpn_protocols = if allow_h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        Ok(Arc::new(config))
    }
}

/// Delegate to the single Layer-A crypto provider owner in `security`.
pub(crate) fn tls_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    crate::security::tls_provider()
}

/// Install the shared TLS crypto provider if the process does not already have one.
pub(crate) fn ensure_tls_provider() -> Result<(), String> {
    crate::security::ensure_tls_provider()
}

/// Pair a chain with a key that its caller erases. The signature refuses a
/// plain key, and nothing here depends on how rustls frees one.
pub(crate) fn certify(
    chain: Vec<CertificateDer<'static>>,
    key: &Zeroizing<PrivateKeyDer<'static>>,
) -> Result<CertifiedKey, tokio_rustls::rustls::Error> {
    let certified = CertifiedKey::new(chain, any_supported_type(key)?);
    certified.keys_match()?;
    Ok(certified)
}

fn encode_key(key: &Zeroizing<KeyPair>) -> Zeroizing<PrivateKeyDer<'static>> {
    Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.serialize_der(),
    )))
}

fn generate_key() -> Result<Zeroizing<KeyPair>, rcgen::Error> {
    KeyPair::generate().map(Zeroizing::new)
}

fn san_for(host: &str) -> Option<SanType> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Some(SanType::IpAddress(ip))
    } else {
        SanType::DnsName(host.to_string().try_into().ok()?).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_generates_pem_material() -> Result<(), String> {
        let ca = SessionCa::generate()?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(ca.ca_key_pem().contains("PRIVATE KEY"));
        // The public cert must not carry private key material.
        assert!(!ca.ca_cert_pem().contains("PRIVATE KEY"));
        Ok(())
    }

    #[test]
    fn owned_key_buffers_are_erased_before_release() -> Result<(), String> {
        use zeroize::{Zeroize, ZeroizeOnDrop};
        // Zeroizing runs exactly this erasure on drop. The bound proves the
        // stored types have it. The calls show that it clears the key.
        fn erased_on_drop<T: ZeroizeOnDrop>(_: &T) {}

        let mut ca = SessionCa::generate()?;
        erased_on_drop(&ca.ca_key);
        let mut encoded = encode_key(&ca.ca_key);
        erased_on_drop(&encoded);
        assert!(!encoded.secret_der().is_empty());

        encoded.zeroize();
        assert!(encoded.secret_der().is_empty());
        ca.ca_key.zeroize();
        assert!(ca.ca_key.serialize_der().is_empty());
        Ok(())
    }

    #[test]
    fn leaf_minting_is_cached_per_host() -> Result<(), String> {
        let ca = SessionCa::generate()?;
        let a1 = ca.server_config_for("api.anthropic.com")?;
        let a2 = ca.server_config_for("api.anthropic.com")?;
        let b = ca.server_config_for("example.com")?;
        assert!(
            Arc::ptr_eq(&a1, &a2),
            "same host must reuse the cached leaf"
        );
        assert!(!Arc::ptr_eq(&a1, &b), "distinct hosts get distinct leaves");
        Ok(())
    }

    #[test]
    fn ip_and_dns_hosts_both_mint() -> Result<(), String> {
        let ca = SessionCa::generate()?;
        assert!(ca.server_config_for("127.0.0.1").is_ok());
        assert!(ca.server_config_for("localhost").is_ok());
        assert!(ca.server_config_for("").is_err());
        Ok(())
    }

    #[test]
    fn alpn_configs_cache_independently_and_trim_idle_clears_cache() -> Result<(), String> {
        let ca = SessionCa::generate()?;
        let h1 = ca.server_config_for("api.example.com")?;
        let h2_a = ca.server_config_for_alpn("api.example.com", true)?;
        let h2_b = ca.server_config_for_alpn("api.example.com", true)?;
        assert_eq!(h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(
            h2_a.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(Arc::ptr_eq(&h2_a, &h2_b));
        assert!(!Arc::ptr_eq(&h1, &h2_a));

        ca.trim_idle();
        let after_trim = ca.server_config_for_alpn("api.example.com", true)?;
        assert!(!Arc::ptr_eq(&h2_a, &after_trim));
        Ok(())
    }
}
