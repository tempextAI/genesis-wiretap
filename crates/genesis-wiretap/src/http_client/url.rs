//! Strict HTTP and HTTPS URL parser for the internal Layer-A HTTP client.

use std::net::{Ipv4Addr, Ipv6Addr};

use http::uri::{Authority, Parts, PathAndQuery, Scheme};

use super::HttpError;

const MAX_HOST_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// Parsed and validated HTTP or HTTPS target URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Lowercase URL scheme: `"http"` or `"https"`.
    pub scheme: String,
    /// Lowercase bare host (unbracketed for IPv6 literals).
    pub host: String,
    /// Explicit or scheme-default TCP port (`1..=65535`).
    pub port: u16,
    /// Authority string suitable for `Host` headers and `:authority` (brackets IPv6, omits default port).
    pub authority: String,
    /// Normalized request target starting with `'/'`.
    pub path_and_query: String,
}

impl ParsedUrl {
    /// True when the scheme is `"https"`.
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Bare host and port pair.
    pub fn host_port(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    /// Value suitable for an HTTP/1.1 `Host` header.
    pub fn host_for_header(&self) -> &str {
        &self.authority
    }

    /// Authority in `host:port` form (with brackets around IPv6) for `CONNECT` requests.
    pub fn connect_authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Build an origin-form `http::Uri` for direct HTTP/1.1 requests.
    pub fn origin_uri(&self) -> Result<http::Uri, HttpError> {
        let pq: PathAndQuery = self
            .path_and_query
            .parse()
            .map_err(|error| HttpError::InvalidUrl(format!("invalid request target: {error}")))?;
        let mut parts = Parts::default();
        parts.path_and_query = Some(pq);
        http::Uri::from_parts(parts)
            .map_err(|error| HttpError::InvalidUrl(format!("invalid origin URI: {error}")))
    }

    /// Build a full absolute `http::Uri` for HTTP/2 requests.
    pub fn to_uri(&self) -> Result<http::Uri, HttpError> {
        let scheme: Scheme = self
            .scheme
            .parse()
            .map_err(|error| HttpError::InvalidUrl(format!("invalid scheme: {error}")))?;
        let authority: Authority = self
            .authority
            .parse()
            .map_err(|error| HttpError::InvalidUrl(format!("invalid authority: {error}")))?;
        let pq: PathAndQuery = self
            .path_and_query
            .parse()
            .map_err(|error| HttpError::InvalidUrl(format!("invalid request target: {error}")))?;
        let mut parts = Parts::default();
        parts.scheme = Some(scheme);
        parts.authority = Some(authority);
        parts.path_and_query = Some(pq);
        http::Uri::from_parts(parts)
            .map_err(|error| HttpError::InvalidUrl(format!("invalid URI: {error}")))
    }
}

/// Parse and validate an `http://` or `https://` URL.
///
/// Rejects empty input, ASCII whitespace or control bytes, `#` fragments, `@`
/// userinfo, backslashes in authority, invalid IPv6 literals, non-digit or
/// out-of-range ports, and non-HTTP schemes.
pub fn parse_http_url(raw: &str) -> Result<ParsedUrl, HttpError> {
    if raw.is_empty() {
        return Err(HttpError::InvalidUrl("URL is empty".to_string()));
    }
    if raw
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || byte.is_ascii_whitespace())
    {
        return Err(HttpError::InvalidUrl(
            "URL must not contain whitespace or control bytes".to_string(),
        ));
    }
    if raw.contains('#') {
        return Err(HttpError::InvalidUrl(
            "URL must not contain a fragment".to_string(),
        ));
    }
    let Some((raw_scheme, rest)) = raw.split_once("://") else {
        return Err(HttpError::InvalidUrl(
            "URL must start with http:// or https://".to_string(),
        ));
    };
    let (scheme, default_port) = if raw_scheme.eq_ignore_ascii_case("http") {
        ("http".to_string(), 80u16)
    } else if raw_scheme.eq_ignore_ascii_case("https") {
        ("https".to_string(), 443u16)
    } else {
        return Err(HttpError::InvalidUrl(
            "URL scheme must be http or https".to_string(),
        ));
    };

    let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (raw_authority, raw_tail) = rest.split_at(split_at);
    let (host, port, authority) = parse_authority(raw_authority, default_port)?;
    let path_and_query = normalize_path_and_query(raw_tail)?;

    Ok(ParsedUrl {
        scheme,
        host,
        port,
        authority,
        path_and_query,
    })
}

fn parse_authority(
    raw_authority: &str,
    default_port: u16,
) -> Result<(String, u16, String), HttpError> {
    if raw_authority.is_empty() {
        return Err(HttpError::InvalidUrl("URL host is missing".to_string()));
    }
    if raw_authority.contains('@') {
        return Err(HttpError::InvalidUrl(
            "URL must not contain userinfo".to_string(),
        ));
    }
    if raw_authority.contains('\\') {
        return Err(HttpError::InvalidUrl(
            "URL authority must not contain backslash".to_string(),
        ));
    }
    if raw_authority.starts_with('[') {
        return parse_ipv6_authority(raw_authority, default_port);
    }
    if raw_authority.contains('[') || raw_authority.contains(']') {
        return Err(HttpError::InvalidUrl(
            "unexpected bracket in URL host".to_string(),
        ));
    }
    let (raw_host, port) = match raw_authority.split_once(':') {
        Some((host_part, port_part)) => {
            if port_part.contains(':') {
                return Err(HttpError::InvalidUrl(
                    "IPv6 host must be enclosed in brackets".to_string(),
                ));
            }
            (host_part, parse_port(port_part)?)
        }
        None => (raw_authority, default_port),
    };
    validate_host(raw_host)?;
    let host = raw_host.to_ascii_lowercase();
    let authority = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok((host, port, authority))
}

fn parse_ipv6_authority(
    raw_authority: &str,
    default_port: u16,
) -> Result<(String, u16, String), HttpError> {
    let Some(close) = raw_authority.find(']') else {
        return Err(HttpError::InvalidUrl(
            "unclosed IPv6 bracket in URL host".to_string(),
        ));
    };
    let inner = &raw_authority[1..close];
    if inner.parse::<Ipv6Addr>().is_err() {
        return Err(HttpError::InvalidUrl(
            "invalid IPv6 literal in URL host".to_string(),
        ));
    }
    let after = &raw_authority[close + 1..];
    let port = if after.is_empty() {
        default_port
    } else if let Some(port_part) = after.strip_prefix(':') {
        parse_port(port_part)?
    } else {
        return Err(HttpError::InvalidUrl(
            "unexpected characters after IPv6 host".to_string(),
        ));
    };
    let host = inner.to_ascii_lowercase();
    let authority = if port == default_port {
        format!("[{host}]")
    } else {
        format!("[{host}]:{port}")
    };
    Ok((host, port, authority))
}

fn parse_port(raw_port: &str) -> Result<u16, HttpError> {
    if raw_port.is_empty() || !raw_port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::InvalidUrl(
            "URL port must contain ASCII digits only".to_string(),
        ));
    }
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| HttpError::InvalidUrl("URL port is out of range".to_string()))?;
    if port == 0 {
        return Err(HttpError::InvalidUrl(
            "URL port must be 1..=65535".to_string(),
        ));
    }
    Ok(port)
}

fn validate_host(raw_host: &str) -> Result<(), HttpError> {
    if raw_host.is_empty() || raw_host.len() > MAX_HOST_BYTES {
        return Err(HttpError::InvalidUrl(
            "URL host is empty or exceeds 253 bytes".to_string(),
        ));
    }
    if raw_host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    let trimmed = raw_host.strip_suffix('.').unwrap_or(raw_host);
    if trimmed.is_empty() {
        return Err(HttpError::InvalidUrl("URL host is invalid".to_string()));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(HttpError::InvalidUrl(
                "URL host contains an invalid DNS label".to_string(),
            ));
        }
        let bytes = label.as_bytes();
        let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
        let valid_chars = bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-');
        if !valid_edges || !valid_chars {
            return Err(HttpError::InvalidUrl(
                "URL host contains disallowed characters".to_string(),
            ));
        }
    }
    Ok(())
}

fn normalize_path_and_query(raw_tail: &str) -> Result<String, HttpError> {
    let normalized = if raw_tail.is_empty() {
        "/".to_string()
    } else if raw_tail.starts_with('?') {
        format!("/{raw_tail}")
    } else {
        raw_tail.to_string()
    };
    let _parsed = normalized
        .parse::<PathAndQuery>()
        .map_err(|error| HttpError::InvalidUrl(format!("invalid URL path or query: {error}")))?;
    Ok(normalized)
}
