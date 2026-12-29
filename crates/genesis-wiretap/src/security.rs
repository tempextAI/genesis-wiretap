//! Capability-lease verification for sidecar and remote MCP invocations.
//!
//! A lease authorizes one request. Each authorizer and its clones share one
//! record of used nonces. That record does not survive a restart or span
//! processes, so give each listener its own key.

pub(crate) mod local;
mod replay;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use replay::ReplayGuard;

/// HTTP header carrying a single-use capability lease.
pub const LEASE_HEADER: &str = "x-genesis-lease";

const LEASE_VERSION: &str = "v2";
pub(crate) const LEASE_ISSUER: &str = "genesis-wiretap";
pub(crate) const LEASE_AUDIENCE: &str = "genesis-wiretap";
pub(crate) const LEASE_FORMAT: &str =
    "v2:issuer:audience:expiry:capabilities:nonce:blake3-keyed-mac";
pub(crate) const KEY_ENV: &str = "GENESIS_WIRETAP_LEASE_KEY";
pub(crate) const TLS_CERT_ENV: &str = "GENESIS_WIRETAP_TLS_CERT";
pub(crate) const TLS_KEY_ENV: &str = "GENESIS_WIRETAP_TLS_KEY";

/// Encode a byte slice as lowercase ASCII hex without temporary allocations.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

/// Single crate owner for the rustls crypto provider, cached once per process.
///
/// Uses `rustls-graviola` so TLS 1.3 negotiations prefer post-quantum hybrid
/// key exchange (`X25519MLKEM768`) without requiring C build toolchains or
/// non-permissive crypto licenses. Requires `x86_64` (`adx`, `avx2`, `aes`,
/// `pclmulqdq`, `bmi1`) or `aarch64` (`neon`, `aes`, `pmull`, `sha2`).
pub(crate) fn tls_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<tokio_rustls::rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls_graviola::default_provider())))
}

/// Install the shared TLS crypto provider if the process does not already have one.
pub(crate) fn ensure_tls_provider() -> Result<(), String> {
    if tokio_rustls::rustls::crypto::CryptoProvider::get_default().is_none() {
        let provider = (*tls_provider()).clone();
        if provider.install_default().is_err()
            && tokio_rustls::rustls::crypto::CryptoProvider::get_default().is_none()
        {
            return Err("no TLS provider available".into());
        }
    }
    Ok(())
}

/// Resolve the configured TLS certificate and private key paths. Both variables
/// must be set together so a half-configured listener fails closed.
pub(crate) fn tls_paths() -> Result<Option<(std::path::PathBuf, std::path::PathBuf)>, String> {
    match (
        std::env::var_os(TLS_CERT_ENV),
        std::env::var_os(TLS_KEY_ENV),
    ) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => Ok(Some((
            std::path::PathBuf::from(cert),
            std::path::PathBuf::from(key),
        ))),
        _ => Err(format!(
            "{TLS_CERT_ENV} and {TLS_KEY_ENV} must be configured together"
        )),
    }
}

/// Require TLS certificate and key material whenever a listener binds off loopback.
pub(crate) fn require_off_loopback_tls(
    ip: std::net::IpAddr,
) -> Result<Option<(std::path::PathBuf, std::path::PathBuf)>, String> {
    let paths = tls_paths()?;
    if !ip.is_loopback() && paths.is_none() {
        return Err(format!(
            "non-loopback binding requires both {TLS_CERT_ENV} and {TLS_KEY_ENV}"
        ));
    }
    Ok(paths)
}

/// Longest lifetime [`LeaseAuthorizer::issue`] grants. Verification allows
/// another minute for clock differences.
pub const MAX_LEASE_TTL: Duration = Duration::from_secs(15 * 60);
/// Allowance for an issuer whose clock runs ahead of this host.
const CLOCK_SKEW_SECS: u64 = 60;
const LIVE_LEASE_BITS: u32 = 16;
const MAX_LIVE_LEASES: usize = 1 << LIVE_LEASE_BITS;
// Room for every lease a caller can spend at the service rate limit. Console
// and MCP session requests have no such limit, so a key holder can still fill
// the guard. It then refuses new leases until old ones expire.
const _: () = assert!(
    (MAX_LEASE_TTL.as_secs() + CLOCK_SKEW_SECS) * crate::contracts::RATE_LIMIT_RPS
        < 1 << LIVE_LEASE_BITS
);

#[derive(Debug)]
pub enum LeaseError {
    InvalidKey,
    Missing,
    Malformed,
    Expired,
    LifetimeTooLong,
    /// The lease already authorized a request.
    Replayed,
    /// Use of the lease cannot be recorded, so it is refused.
    Unavailable(&'static str),
    MissingCapability(String),
    InvalidSignature,
    Clock(String),
    Entropy(String),
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => write!(f, "{KEY_ENV} must be exactly 64 hexadecimal characters"),
            Self::Missing => write!(f, "a capability lease is required"),
            Self::Malformed => write!(f, "capability lease has an invalid v2 envelope"),
            Self::Expired => write!(f, "capability lease has expired"),
            Self::LifetimeTooLong => write!(
                f,
                "capability lease lifetime exceeds {} seconds",
                MAX_LEASE_TTL.as_secs()
            ),
            Self::Replayed => write!(
                f,
                "capability lease was already used; issue one per request"
            ),
            Self::Unavailable(reason) => write!(f, "capability lease refused: {reason}"),
            Self::MissingCapability(capability) => {
                write!(f, "capability lease does not grant {capability}")
            }
            Self::InvalidSignature => write!(f, "capability lease signature is invalid"),
            Self::Clock(message) => write!(f, "system clock error: {message}"),
            Self::Entropy(message) => write!(f, "capability lease entropy error: {message}"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// Clones share the key and the record of used leases.
#[derive(Clone)]
pub struct LeaseAuthorizer {
    inner: Arc<Inner>,
}

struct Inner {
    key: Zeroizing<[u8; 32]>,
    used: ReplayGuard,
}

impl LeaseAuthorizer {
    pub fn from_env() -> Result<Option<Self>, LeaseError> {
        match std::env::var(KEY_ENV) {
            Ok(value) => Ok(Some(Self::from_secret(&Zeroizing::new(value))?)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(LeaseError::InvalidKey),
        }
    }

    pub fn from_hex_key(value: &str) -> Result<Self, LeaseError> {
        let mut inner = Arc::new(Inner {
            key: Zeroizing::new([0; 32]),
            used: ReplayGuard::new(MAX_LIVE_LEASES),
        });
        // Decode into the final allocation. Moving a decoded key leaves a copy.
        Arc::get_mut(&mut inner)
            .and_then(|inner| decode_hex(value, &mut inner.key))
            .ok_or(LeaseError::InvalidKey)?;
        Ok(Self { inner })
    }

    // Accept only a value that is erased on drop.
    fn from_secret(value: &Zeroizing<String>) -> Result<Self, LeaseError> {
        Self::from_hex_key(value)
    }

    /// Issue a lease for one request, valid for at most [`MAX_LEASE_TTL`].
    pub fn issue(&self, capabilities: &[&str], ttl: Duration) -> Result<String, LeaseError> {
        if ttl > MAX_LEASE_TTL {
            return Err(LeaseError::LifetimeTooLong);
        }
        let expiry = now_seconds()?.saturating_add(ttl.as_secs());
        let capabilities: BTreeSet<&str> = capabilities.iter().copied().collect();
        let capabilities = capabilities.into_iter().collect::<Vec<_>>().join(",");
        let mut nonce_bytes = [0u8; 16];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| LeaseError::Entropy(error.to_string()))?;
        let nonce = nonce_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let signed = format!(
            "{LEASE_VERSION}:{LEASE_ISSUER}:{LEASE_AUDIENCE}:{expiry}:{capabilities}:{nonce}"
        );
        let mac = self.mac(&signed).to_hex();
        Ok(format!("{signed}:{mac}"))
    }

    /// Verify and spend `v2:<issuer>:<audience>:<expiry>:<capabilities>:<nonce>:<mac>`.
    ///
    /// Success consumes the lease even if the authorized request later fails.
    /// A rejected lease is not consumed.
    pub fn authorize(&self, token: Option<&str>, required: &[&str]) -> Result<(), LeaseError> {
        let token = token.ok_or(LeaseError::Missing)?;
        let (signed, mac) = token.rsplit_once(':').ok_or(LeaseError::Malformed)?;
        let mut fields = signed.split(':');
        let mut field = || fields.next().ok_or(LeaseError::Malformed);
        let (version, issuer, audience) = (field()?, field()?, field()?);
        let (expiry, capabilities, nonce) = (field()?, field()?, field()?);
        if fields.next().is_some()
            || version != LEASE_VERSION
            || issuer != LEASE_ISSUER
            || audience != LEASE_AUDIENCE
            || nonce.is_empty()
        {
            return Err(LeaseError::Malformed);
        }
        let expiry = expiry.parse::<u64>().map_err(|_| LeaseError::Malformed)?;
        // blake3::Hash compares in constant time. Report nothing about the
        // lease's contents until its signature is known to be valid.
        if self.mac(signed) != blake3::Hash::from_bytes(decode_hash(mac)?) {
            return Err(LeaseError::InvalidSignature);
        }

        let now = now_seconds()?;
        if expiry <= now {
            return Err(LeaseError::Expired);
        }
        if expiry - now > MAX_LEASE_TTL.as_secs() + CLOCK_SKEW_SECS {
            return Err(LeaseError::LifetimeTooLong);
        }
        let granted: BTreeSet<&str> = capabilities.split(',').collect();
        if let Some(missing) = required.iter().find(|name| !granted.contains(*name)) {
            return Err(LeaseError::MissingCapability((*missing).to_string()));
        }
        self.inner.used.consume(nonce, expiry, now)
    }

    fn mac(&self, signed: &str) -> blake3::Hash {
        blake3::keyed_hash(&self.inner.key, signed.as_bytes())
    }
}

fn now_seconds() -> Result<u64, LeaseError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| LeaseError::Clock(error.to_string()))?
        .as_secs())
}

pub(crate) fn validate_key_shape(value: &str) -> Result<(), LeaseError> {
    decode_hex(value, &mut Zeroizing::new([0; 32])).ok_or(LeaseError::InvalidKey)
}

fn decode_hash(value: &str) -> Result<[u8; 32], LeaseError> {
    let mut out = [0u8; 32];
    decode_hex(value, &mut out).ok_or(LeaseError::Malformed)?;
    Ok(out)
}

/// Decode into the caller's buffer so it controls where key bytes live.
fn decode_hex(value: &str, out: &mut [u8; 32]) -> Option<()> {
    if value.len() != 64 {
        return None;
    }
    for (byte, &[hi, lo]) in out.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *byte = (hex_value(hi)? << 4) | hex_value(lo)?;
    }
    Some(())
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TTL: Duration = Duration::from_secs(60);

    fn authorizer() -> Result<LeaseAuthorizer, LeaseError> {
        LeaseAuthorizer::from_hex_key(&"07".repeat(32))
    }

    fn sign(authorizer: &LeaseAuthorizer, expiry: u64, nonce: &str) -> String {
        let signed =
            format!("{LEASE_VERSION}:{LEASE_ISSUER}:{LEASE_AUDIENCE}:{expiry}:fs.read:{nonce}");
        format!("{signed}:{}", authorizer.mac(&signed).to_hex())
    }

    #[test]
    fn lease_is_single_use_across_clones() -> TestResult {
        let first = authorizer()?;
        let second = first.clone();
        let tokens = [
            first.issue(&["net.http", "fs.read"], TTL)?,
            first.issue(&["net.http", "fs.read"], TTL)?,
        ];
        for token in &tokens {
            first.authorize(Some(token), &["fs.read", "net.http"])?;
        }
        for token in &tokens {
            for user in [&first, &second] {
                assert!(matches!(
                    user.authorize(Some(token), &["fs.read"]),
                    Err(LeaseError::Replayed)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn rejected_lease_is_not_consumed() -> TestResult {
        let authorizer = authorizer()?;
        let token = authorizer.issue(&["fs.read"], TTL)?;
        assert!(matches!(
            authorizer.authorize(Some(&token), &["exec"]),
            Err(LeaseError::MissingCapability(capability)) if capability == "exec"
        ));
        let (signed, _) = token.rsplit_once(':').ok_or("missing signature")?;
        let forged = format!("{signed}:{}", "0".repeat(64));
        assert!(matches!(
            authorizer.authorize(Some(&forged), &["fs.read"]),
            Err(LeaseError::InvalidSignature)
        ));
        authorizer.authorize(Some(&token), &["fs.read"])?;
        Ok(())
    }

    #[test]
    fn signature_is_checked_before_lease_contents() -> TestResult {
        let authorizer = authorizer()?;
        let expired = sign(&authorizer, 1, "old");
        assert!(matches!(
            authorizer.authorize(Some(&expired), &["exec"]),
            Err(LeaseError::Expired)
        ));
        let (signed, _) = expired.rsplit_once(':').ok_or("missing signature")?;
        let forged = format!("{signed}:{}", "0".repeat(64));
        assert!(matches!(
            authorizer.authorize(Some(&forged), &["exec"]),
            Err(LeaseError::InvalidSignature)
        ));
        Ok(())
    }

    #[test]
    fn lifetime_is_bounded_when_issued_and_when_used() -> TestResult {
        let authorizer = authorizer()?;
        assert!(matches!(
            authorizer.issue(&["fs.read"], MAX_LEASE_TTL + Duration::from_secs(1)),
            Err(LeaseError::LifetimeTooLong)
        ));
        let longest = authorizer.issue(&["fs.read"], MAX_LEASE_TTL)?;
        authorizer.authorize(Some(&longest), &["fs.read"])?;
        for expiry in [
            now_seconds()? + MAX_LEASE_TTL.as_secs() + CLOCK_SKEW_SECS + 30,
            u64::MAX,
        ] {
            assert!(matches!(
                authorizer.authorize(Some(&sign(&authorizer, expiry, "far")), &["fs.read"]),
                Err(LeaseError::LifetimeTooLong)
            ));
        }
        Ok(())
    }

    #[test]
    fn altered_envelopes_are_malformed() -> TestResult {
        let authorizer = authorizer()?;
        let token = authorizer.issue(&["fs.read"], TTL)?;
        let audience = ":genesis-wiretap:genesis-wiretap:";
        for altered in [
            token.replacen(audience, ":genesis-wiretap:other-service:", 1),
            token.replacen(audience, ":other-service:genesis-wiretap:", 1),
            token.replacen("v2:", "v1:", 1),
            format!("{token}:extra"),
            sign(&authorizer, now_seconds()? + 60, ""),
            String::new(),
        ] {
            assert!(matches!(
                authorizer.authorize(Some(&altered), &[]),
                Err(LeaseError::Malformed)
            ));
        }
        assert!(matches!(
            authorizer.authorize(None, &[]),
            Err(LeaseError::Missing)
        ));
        Ok(())
    }

    #[test]
    fn advertised_format_matches_an_issued_lease() -> TestResult {
        let token = authorizer()?.issue(&["fs.read"], TTL)?;
        assert_eq!(token.split(':').count(), LEASE_FORMAT.split(':').count());
        assert_eq!(LEASE_FORMAT.split(':').next(), Some(LEASE_VERSION));
        Ok(())
    }

    #[cfg(feature = "gmcp-sidecar")]
    #[test]
    fn lease_header_matches_gmcp_sdk() {
        assert_eq!(LEASE_HEADER, gmcp_sdk::LEASE_HEADER);
    }

    #[test]
    fn tls_provider_includes_post_quantum_hybrid_kx() {
        let provider = tls_provider();
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(tokio_rustls::rustls::NamedGroup::X25519MLKEM768),
            "expected post-quantum X25519MLKEM768 as the first-preferred TLS key exchange group"
        );
    }
}
