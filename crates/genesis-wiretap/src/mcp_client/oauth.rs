//! MCP 2026 OAuth 2.1 (RFC 9728 + RFC 8414) and session diagnostics.

use std::time::Instant as StdInstant;

use bytes::Bytes;
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::log::redact_header_value;

use super::transport::{
    ParsedUrl, TargetPolicy, ValidatedTarget, parse_sse_jsonrpc, send_http_request,
    validate_target_with_policy,
};
use super::{DEFAULT_MCP_PROTOCOL_VERSION, MAX_OAUTH_AUTH_SERVERS, McpCallRequest, McpCallResult};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCheck {
    pub id: String,
    /// One of `"pass"`, `"warn"`, `"fail"`, or `"info"`.
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthDiagnostics {
    pub target: String,
    pub status: u16,
    pub www_authenticate: Option<String>,
    pub resource_metadata_url: Option<String>,
    pub authorization_servers: Vec<String>,
    pub pkce_s256: Option<bool>,
    pub dcr_endpoint: Option<String>,
    pub cimd_supported: Option<bool>,
    pub negotiated_protocol: Option<String>,
    pub session_id_issued: bool,
    pub checks: Vec<OAuthCheck>,
}

fn check(id: &str, status: &str, detail: impl Into<String>) -> OAuthCheck {
    OAuthCheck {
        id: id.to_string(),
        status: status.to_string(),
        detail: detail.into(),
    }
}

/// Scrub caller bearer tokens from any diagnostic text using the shared
/// credential redaction placeholder.
pub(super) fn scrub_token<'a>(text: &'a str, bearer: Option<&str>) -> std::borrow::Cow<'a, str> {
    let Some(token) = bearer.filter(|tok| !tok.is_empty()) else {
        return std::borrow::Cow::Borrowed(text);
    };
    if !text.contains(token) {
        return std::borrow::Cow::Borrowed(text);
    }
    let placeholder = redact_header_value("authorization", token);
    std::borrow::Cow::Owned(text.replace(token, &placeholder))
}

/// Parse `resource_metadata="..."` (or unquoted token) from `WWW-Authenticate`.
pub(crate) fn parse_resource_metadata_param(header_value: &str) -> Option<String> {
    let lower = header_value.to_ascii_lowercase();
    let needle = "resource_metadata=";
    let pos = lower.find(needle)?;
    let rest = header_value[pos + needle.len()..].trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let candidate = after_quote[..end].trim();
        return (!candidate.is_empty()).then(|| candidate.to_string());
    }
    let end = rest.find([',', ' ', '\t', ';']).unwrap_or(rest.len());
    let candidate = rest[..end].trim();
    (!candidate.is_empty()).then(|| candidate.to_string())
}

/// Build the RFC 8414 well-known authorization-server metadata URL for `issuer`.
pub(crate) fn build_rfc8414_url(issuer: &str) -> Option<String> {
    let parsed = ParsedUrl::parse(issuer).ok()?;
    let path = parsed.path_only().trim_end_matches('/');
    if path.is_empty() || path == "/" {
        Some(format!(
            "{}/.well-known/oauth-authorization-server",
            parsed.origin
        ))
    } else {
        Some(format!(
            "{}/.well-known/oauth-authorization-server{path}",
            parsed.origin
        ))
    }
}

struct OAuthInitPrep {
    requested_version: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    checks: Vec<OAuthCheck>,
}

struct OAuthProbeSummary {
    status: u16,
    www_authenticate: Option<String>,
    session_id: Option<String>,
    session_id_issued: bool,
    negotiated_protocol: Option<String>,
    prm_url: String,
}

fn prepare_oauth_init_probe(req: &McpCallRequest, target: &ValidatedTarget) -> OAuthInitPrep {
    let requested_version = req
        .protocol_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION)
        .to_string();
    let bearer = req.bearer_token.as_deref().filter(|v| !v.is_empty());

    let mut checks = Vec::new();
    let all_loopback = target.resolved_addrs.iter().all(|a| a.ip().is_loopback());
    if target.url.tls {
        checks.push(check(
            "transport.https",
            "pass",
            "Target MCP endpoint uses HTTPS.",
        ));
    } else if all_loopback {
        checks.push(check(
            "transport.https",
            "info",
            "Target uses plain HTTP on loopback; use HTTPS for remote deployments.",
        ));
    } else {
        checks.push(check(
            "transport.https",
            "warn",
            "Target uses plain HTTP off loopback; OAuth 2.1 requires HTTPS.",
        ));
    }

    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        (
            "accept".to_string(),
            "application/json, text/event-stream".to_string(),
        ),
        (
            "mcp-protocol-version".to_string(),
            requested_version.clone(),
        ),
    ];
    if requested_version == "2026-07-28" {
        headers.push(("mcp-method".to_string(), "initialize".to_string()));
    }
    if let Some(sid) = req.session_id.as_deref().filter(|v| !v.is_empty()) {
        headers.push(("mcp-session-id".to_string(), sid.to_string()));
    }
    if let Some(token) = bearer {
        headers.push(("authorization".to_string(), format!("Bearer {token}")));
    }

    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": requested_version,
            "capabilities": {},
            "clientInfo": {
                "name": "genesis-wiretap",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    });
    let body = Bytes::from(serde_json::to_vec(&init_payload).unwrap_or_default());
    OAuthInitPrep {
        requested_version,
        headers,
        body,
        checks,
    }
}

fn summarize_oauth_probe(
    probe: &super::transport::HttpRawResponse,
    origin: &str,
    bearer: Option<&str>,
    checks: &mut Vec<OAuthCheck>,
) -> OAuthProbeSummary {
    let www_authenticate = probe
        .headers
        .get("www-authenticate")
        .map(|val| scrub_token(val, bearer).into_owned());
    let session_id = probe
        .headers
        .get("mcp-session-id")
        .filter(|v| !v.is_empty())
        .cloned();
    let session_id_issued = session_id.is_some();
    let negotiated_protocol = extract_negotiated_protocol(probe);

    if let Some(proto) = &negotiated_protocol {
        checks.push(check(
            "mcp.protocol_version",
            "pass",
            format!("Server negotiated MCP protocol version {proto}."),
        ));
    } else if probe.status == 401 {
        checks.push(check(
            "mcp.protocol_version",
            "info",
            "Endpoint requires OAuth authorization before initialize negotiation.",
        ));
    } else {
        checks.push(check(
            "mcp.protocol_version",
            "warn",
            format!(
                "Endpoint returned HTTP {} without a negotiated protocolVersion.",
                probe.status
            ),
        ));
    }

    if session_id_issued {
        checks.push(check(
            "mcp.session_id",
            "pass",
            "Server issued Mcp-Session-Id response header.",
        ));
    } else {
        checks.push(check(
            "mcp.session_id",
            "info",
            "No Mcp-Session-Id header returned (stateless or unauthorized probe).",
        ));
    }

    let advertised_prm = www_authenticate
        .as_deref()
        .and_then(parse_resource_metadata_param);

    if probe.status == 401 {
        match &advertised_prm {
            Some(url) => checks.push(check(
                "oauth.www_authenticate",
                "pass",
                format!("401 WWW-Authenticate advertises resource_metadata={url}."),
            )),
            None => checks.push(check(
                "oauth.www_authenticate",
                "warn",
                "401 response lacks WWW-Authenticate resource_metadata parameter (RFC 9728).",
            )),
        }
    } else if advertised_prm.is_some() {
        checks.push(check(
            "oauth.www_authenticate",
            "info",
            "WWW-Authenticate header present with resource_metadata.",
        ));
    }

    let prm_url =
        advertised_prm.unwrap_or_else(|| format!("{origin}/.well-known/oauth-protected-resource"));

    OAuthProbeSummary {
        status: probe.status,
        www_authenticate,
        session_id,
        session_id_issued,
        negotiated_protocol,
        prm_url,
    }
}

pub(crate) async fn diagnose_oauth(
    req: &McpCallRequest,
    target: ValidatedTarget,
    policy: &TargetPolicy,
    deadline: Instant,
    started: StdInstant,
) -> McpCallResult {
    let bearer = req.bearer_token.as_deref().filter(|v| !v.is_empty());
    let mut prep = prepare_oauth_init_probe(req, &target);

    let probe =
        match send_http_request(&target, Method::POST, &prep.headers, prep.body, deadline).await {
            Ok(resp) => resp,
            Err(error) => {
                return McpCallResult::failure(
                    "diagnose_oauth".to_string(),
                    None,
                    Some(prep.requested_version),
                    req.session_id.clone(),
                    scrub_token(&error, bearer).into_owned(),
                    started,
                );
            }
        };

    let summary = summarize_oauth_probe(&probe, &target.url.origin, bearer, &mut prep.checks);
    let authorization_servers = fetch_protected_resource_metadata(
        &summary.prm_url,
        policy,
        deadline,
        bearer,
        &mut prep.checks,
    )
    .await;

    let mut as_outcome = AsDiscoveryOutcome::default();
    if let Some(first_as) = authorization_servers.first() {
        as_outcome =
            inspect_authorization_server(first_as, policy, deadline, bearer, &mut prep.checks)
                .await;
    }

    let session_id = summary.session_id;
    let negotiated_protocol = summary.negotiated_protocol;
    let requested_version = prep.requested_version;
    let diag = OAuthDiagnostics {
        target: target.url.origin + &target.url.path_and_query,
        status: summary.status,
        www_authenticate: summary.www_authenticate,
        resource_metadata_url: Some(summary.prm_url),
        authorization_servers,
        pkce_s256: as_outcome.pkce_s256,
        dcr_endpoint: as_outcome.dcr_endpoint,
        cimd_supported: as_outcome.cimd_supported,
        negotiated_protocol: negotiated_protocol.clone(),
        session_id_issued: summary.session_id_issued,
        checks: prep.checks,
    };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let result_json = serde_json::to_value(&diag).unwrap_or(Value::Null);
    McpCallResult {
        ok: true,
        status: Some(probe.status),
        protocol_version: negotiated_protocol.or(Some(requested_version)),
        session_id,
        action: "diagnose_oauth".to_string(),
        result: result_json,
        diagnostics: Some(diag),
        elapsed_ms,
        error: None,
    }
}

fn extract_negotiated_protocol(probe: &super::transport::HttpRawResponse) -> Option<String> {
    if let Some(header_ver) = probe.headers.get("mcp-protocol-version")
        && !header_ver.is_empty()
    {
        return Some(header_ver.clone());
    }
    if !(200..=299).contains(&probe.status) {
        return None;
    }
    let ct = probe
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let parsed = if ct.to_ascii_lowercase().starts_with("text/event-stream") {
        parse_sse_jsonrpc(&probe.body, Some(1)).ok()
    } else {
        serde_json::from_slice::<Value>(&probe.body).ok()
    };
    parsed
        .and_then(|val| {
            val.pointer("/result/protocolVersion")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .filter(|ver| !ver.is_empty())
}

async fn fetch_protected_resource_metadata(
    prm_url: &str,
    policy: &TargetPolicy,
    deadline: Instant,
    bearer: Option<&str>,
    checks: &mut Vec<OAuthCheck>,
) -> Vec<String> {
    let validated = match validate_target_with_policy(prm_url, policy).await {
        Ok(target) => target,
        Err(error) => {
            checks.push(check(
                "oauth.resource_metadata",
                "fail",
                format!(
                    "Protected resource metadata URL blocked or invalid: {}",
                    scrub_token(&error.to_string(), bearer)
                ),
            ));
            return Vec::new();
        }
    };

    let get_headers = vec![("accept".to_string(), "application/json".to_string())];
    let resp = match send_http_request(
        &validated,
        Method::GET,
        &get_headers,
        Bytes::new(),
        deadline,
    )
    .await
    {
        Ok(resp) => resp,
        Err(error) => {
            checks.push(check(
                "oauth.resource_metadata",
                "warn",
                format!(
                    "RFC 9728 metadata request failed: {}",
                    scrub_token(&error, bearer)
                ),
            ));
            return Vec::new();
        }
    };

    if !(200..=299).contains(&resp.status) {
        checks.push(check(
            "oauth.resource_metadata",
            "info",
            format!("RFC 9728 endpoint returned HTTP {}.", resp.status),
        ));
        return Vec::new();
    }

    let Ok(doc) = serde_json::from_slice::<Value>(&resp.body) else {
        checks.push(check(
            "oauth.resource_metadata",
            "fail",
            "RFC 9728 metadata response is not valid JSON.",
        ));
        return Vec::new();
    };

    let mut servers = Vec::new();
    if let Some(arr) = doc.get("authorization_servers").and_then(Value::as_array) {
        for item in arr.iter().take(MAX_OAUTH_AUTH_SERVERS) {
            if let Some(url) = item.as_str()
                && !url.is_empty()
            {
                servers.push(scrub_token(url, bearer).into_owned());
            }
        }
    }

    if servers.is_empty() {
        checks.push(check(
            "oauth.resource_metadata",
            "warn",
            "RFC 9728 metadata parsed, but authorization_servers list is empty.",
        ));
    } else {
        checks.push(check(
            "oauth.resource_metadata",
            "pass",
            format!(
                "RFC 9728 metadata discovered {} authorization server(s).",
                servers.len()
            ),
        ));
    }
    servers
}

#[derive(Default)]
struct AsDiscoveryOutcome {
    pkce_s256: Option<bool>,
    dcr_endpoint: Option<String>,
    cimd_supported: Option<bool>,
}

async fn inspect_authorization_server(
    issuer: &str,
    policy: &TargetPolicy,
    deadline: Instant,
    bearer: Option<&str>,
    checks: &mut Vec<OAuthCheck>,
) -> AsDiscoveryOutcome {
    let mut out = AsDiscoveryOutcome::default();
    let Some(as_meta_url) = build_rfc8414_url(issuer) else {
        checks.push(check(
            "oauth.authorization_server",
            "fail",
            format!("Authorization server URL is invalid: {issuer}"),
        ));
        return out;
    };

    let validated = match validate_target_with_policy(&as_meta_url, policy).await {
        Ok(target) => target,
        Err(error) => {
            checks.push(check(
                "oauth.authorization_server",
                "fail",
                format!(
                    "RFC 8414 metadata URL blocked or invalid: {}",
                    scrub_token(&error.to_string(), bearer)
                ),
            ));
            return out;
        }
    };

    let get_headers = vec![("accept".to_string(), "application/json".to_string())];
    let resp = match send_http_request(
        &validated,
        Method::GET,
        &get_headers,
        Bytes::new(),
        deadline,
    )
    .await
    {
        Ok(resp) => resp,
        Err(error) => {
            checks.push(check(
                "oauth.authorization_server",
                "warn",
                format!(
                    "RFC 8414 metadata request failed: {}",
                    scrub_token(&error, bearer)
                ),
            ));
            return out;
        }
    };

    if !(200..=299).contains(&resp.status) {
        checks.push(check(
            "oauth.authorization_server",
            "warn",
            format!("RFC 8414 metadata endpoint returned HTTP {}.", resp.status),
        ));
        return out;
    }

    let Ok(doc) = serde_json::from_slice::<Value>(&resp.body) else {
        checks.push(check(
            "oauth.authorization_server",
            "fail",
            "RFC 8414 authorization server metadata is not valid JSON.",
        ));
        return out;
    };

    checks.push(check(
        "oauth.authorization_server",
        "pass",
        format!("Loaded RFC 8414 metadata from {as_meta_url}."),
    ));

    let s256 = doc
        .get("code_challenge_methods_supported")
        .and_then(Value::as_array)
        .is_some_and(|methods| methods.iter().any(|m| m.as_str() == Some("S256")));
    out.pkce_s256 = Some(s256);
    checks.push(check(
        "oauth.pkce_s256",
        if s256 { "pass" } else { "fail" },
        if s256 {
            "Authorization server advertises PKCE S256."
        } else {
            "Authorization server does not advertise PKCE S256 (required by MCP OAuth 2.1)."
        },
    ));

    let reg = doc
        .get("registration_endpoint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| scrub_token(s, bearer).into_owned());
    out.dcr_endpoint = reg.clone();
    checks.push(check(
        "oauth.dcr",
        if reg.is_some() { "pass" } else { "info" },
        match reg {
            Some(url) => format!("Dynamic Client Registration endpoint advertised: {url}."),
            None => "No Dynamic Client Registration endpoint advertised.".to_string(),
        },
    ));

    let cimd = doc
        .get("client_id_metadata_document_supported")
        .and_then(Value::as_bool);
    out.cimd_supported = cimd;
    checks.push(check(
        "oauth.cimd",
        if cimd == Some(true) { "pass" } else { "info" },
        match cimd {
            Some(true) => "Client ID Metadata Document (CIMD) is supported.".to_string(),
            Some(false) => "Client ID Metadata Document (CIMD) is explicitly disabled.".to_string(),
            None => "Client ID Metadata Document (CIMD) flag not advertised.".to_string(),
        },
    ));
    out
}
