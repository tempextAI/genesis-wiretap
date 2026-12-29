//! Unit and red-control tests for active MCP 2026 client, OAuth diagnostics, and web guard.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::contracts::MAX_REQUEST_BYTES;
use crate::security::{LEASE_HEADER, LeaseAuthorizer};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestServer {
    addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn spawn(app: Router) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { addr, handle })
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Clone)]
struct MockMcpState {
    use_sse: bool,
    session_id: String,
}

async fn mock_mcp_handler(
    State(state): State<MockMcpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "bad json").into_response();
    };
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();

    if method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }

    let result = if method == "initialize" {
        json!({
            "protocolVersion": "2026-07-28",
            "serverInfo": { "name": "mock-mcp", "version": "1.0.0" },
            "capabilities": { "tools": {}, "resources": {}, "prompts": {} }
        })
    } else if method == "tools/list" {
        json!({
            "tools": [
                {
                    "name": "ping",
                    "description": "Echo ping",
                    "inputSchema": { "type": "object", "properties": { "msg": { "type": "string" } } }
                }
            ]
        })
    } else if method == "tools/call" {
        let tool_name = msg
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg_msg = msg
            .pointer("/params/arguments/msg")
            .and_then(Value::as_str)
            .unwrap_or("");
        let seen_session = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        json!({
            "content": [{ "type": "text", "text": format!("{tool_name}:{arg_msg}:{seen_session}") }]
        })
    } else if method == "resources/list" {
        json!({
            "resources": [{ "uri": "mem://readme", "name": "README", "mimeType": "text/plain" }]
        })
    } else if method == "resources/read" {
        let uri = msg
            .pointer("/params/uri")
            .and_then(Value::as_str)
            .unwrap_or("");
        json!({
            "contents": [{ "uri": uri, "text": "hello resource" }]
        })
    } else if method == "prompts/list" {
        json!({
            "prompts": [{ "name": "summarize", "description": "Summarize input" }]
        })
    } else if method == "prompts/get" {
        let name = msg
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        json!({
            "messages": [{ "role": "user", "content": { "type": "text", "text": format!("prompt:{name}") } }]
        })
    } else {
        let err = json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": { "code": -32601, "message": "method not found" }
        });
        return (StatusCode::OK, axum::Json(err)).into_response();
    };

    let rpc = json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    });
    let mut resp_headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&state.session_id) {
        resp_headers.insert(HeaderName::from_static("mcp-session-id"), val);
    }
    resp_headers.insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static("2026-07-28"),
    );

    if state.use_sse {
        resp_headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("text/event-stream"),
        );
        let sse = format!(
            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}\n\nevent: message\ndata: {}\n\n",
            rpc
        );
        (StatusCode::OK, resp_headers, sse).into_response()
    } else {
        resp_headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        (StatusCode::OK, resp_headers, rpc.to_string()).into_response()
    }
}

#[tokio::test]
async fn streamable_http_json_and_sse_support_inspect_tools_resources_and_prompts() -> TestResult {
    const MODES: [bool; 2] = [false, true];
    const MAX_MODES: usize = 4;
    let mut checked = 0usize;

    for idx in 0..MAX_MODES {
        let Some(&use_sse) = MODES.get(idx) else {
            break;
        };
        let state = MockMcpState {
            use_sse,
            session_id: format!("sess-{idx}"),
        };
        let app = Router::new()
            .route("/mcp", post(mock_mcp_handler))
            .with_state(state);
        let server = TestServer::spawn(app).await?;

        let inspected = call_http(McpCallRequest {
            target_url: server.url("/mcp"),
            protocol_version: None,
            session_id: None,
            bearer_token: None,
            action: McpAction::Inspect,
        })
        .await;
        assert!(
            inspected.ok,
            "inspect failed (sse={use_sse}): {:?}",
            inspected.error
        );
        assert_eq!(inspected.protocol_version.as_deref(), Some("2026-07-28"));
        let expected_sid = format!("sess-{idx}");
        assert_eq!(inspected.session_id.as_deref(), Some(expected_sid.as_str()));
        assert_eq!(inspected.result["tools"][0]["name"], "ping");
        assert_eq!(inspected.result["resources"][0]["uri"], "mem://readme");
        assert_eq!(inspected.result["prompts"][0]["name"], "summarize");

        let called = call_http(McpCallRequest {
            target_url: server.url("/mcp"),
            protocol_version: Some("2026-07-28".to_string()),
            session_id: inspected.session_id.clone(),
            bearer_token: None,
            action: McpAction::CallTool {
                name: "ping".to_string(),
                arguments: json!({ "msg": "hi" }),
            },
        })
        .await;
        assert!(called.ok, "call_tool failed: {:?}", called.error);
        assert_eq!(
            called.result["result"]["content"][0]["text"],
            format!("ping:hi:sess-{idx}")
        );

        let read_res = call_http(McpCallRequest {
            target_url: server.url("/mcp"),
            protocol_version: None,
            session_id: inspected.session_id.clone(),
            bearer_token: None,
            action: McpAction::ReadResource {
                uri: "mem://readme".to_string(),
            },
        })
        .await;
        assert!(read_res.ok);
        assert_eq!(
            read_res.result["result"]["contents"][0]["text"],
            "hello resource"
        );

        let prompt_res = call_http(McpCallRequest {
            target_url: server.url("/mcp"),
            protocol_version: None,
            session_id: inspected.session_id.clone(),
            bearer_token: None,
            action: McpAction::GetPrompt {
                name: "summarize".to_string(),
                arguments: json!({}),
            },
        })
        .await;
        assert!(prompt_res.ok);
        assert_eq!(
            prompt_res.result["result"]["messages"][0]["content"]["text"],
            "prompt:summarize"
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
    Ok(())
}

#[tokio::test]
async fn oauth_diagnostics_fetches_rfc9728_and_rfc8414_and_redacts_bearer_token() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = format!("http://{addr}");
    let prm_url = format!("{origin}/.well-known/oauth-protected-resource");
    let issuer = origin.clone();
    let dcr_url = format!("{origin}/register");
    let canary_token = "secret-bearer-token-canary-998877";

    let prm_header = format!("Bearer resource_metadata=\"{prm_url}\", echo=\"{canary_token}\"");
    let app = Router::new()
        .route(
            "/mcp",
            post(move || {
                let challenge = prm_header.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    if let Ok(v) = HeaderValue::from_str(&challenge) {
                        headers.insert(HeaderName::from_static("www-authenticate"), v);
                    }
                    (StatusCode::UNAUTHORIZED, headers, "unauthorized")
                }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let auth_srv = issuer.clone();
                async move {
                    axum::Json(json!({
                        "resource": format!("{auth_srv}/mcp"),
                        "authorization_servers": [auth_srv],
                    }))
                }
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let reg = dcr_url.clone();
                let issuer_url = origin.clone();
                async move {
                    axum::Json(json!({
                        "issuer": issuer_url,
                        "code_challenge_methods_supported": ["S256"],
                        "registration_endpoint": reg,
                        "client_id_metadata_document_supported": true,
                    }))
                }
            }),
        );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let res = call_http_with_policy(
        McpCallRequest {
            target_url: format!("http://{addr}/mcp"),
            protocol_version: Some("2026-07-28".to_string()),
            session_id: None,
            bearer_token: Some(canary_token.to_string()),
            action: McpAction::DiagnoseOAuth,
        },
        TargetPolicy::Web {
            allowed_upstream: None,
        },
    )
    .await;
    handle.abort();

    assert!(res.ok, "oauth diagnostics failed: {:?}", res.error);
    let diag = res.diagnostics.as_ref().ok_or("missing OAuthDiagnostics")?;
    assert_eq!(diag.status, 401);
    assert_eq!(diag.pkce_s256, Some(true));
    assert_eq!(diag.cimd_supported, Some(true));
    assert!(
        diag.dcr_endpoint
            .as_deref()
            .is_some_and(|u| u.ends_with("/register"))
    );
    assert_eq!(diag.authorization_servers.len(), 1);

    let serialized = serde_json::to_string(&res)?;
    assert!(
        !serialized.contains(canary_token),
        "bearer token leaked in diagnostics output: {serialized}"
    );
    assert!(serialized.contains("[redacted "), "{serialized}");
    Ok(())
}

#[tokio::test]
async fn oauth_diagnostics_blocks_ssrf_in_resource_metadata_url() -> TestResult {
    let app = Router::new().route(
        "/mcp",
        post(|| async {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("www-authenticate"),
                HeaderValue::from_static(
                    "Bearer resource_metadata=\"http://169.254.169.254/latest/meta-data/\"",
                ),
            );
            (StatusCode::UNAUTHORIZED, headers, "unauthorized")
        }),
    );
    let server = TestServer::spawn(app).await?;

    let res = call_http_with_policy(
        McpCallRequest {
            target_url: server.url("/mcp"),
            protocol_version: None,
            session_id: None,
            bearer_token: None,
            action: McpAction::DiagnoseOAuth,
        },
        TargetPolicy::Web {
            allowed_upstream: None,
        },
    )
    .await;

    let diag = res.diagnostics.as_ref().ok_or("missing OAuthDiagnostics")?;
    let blocked = diag
        .checks
        .iter()
        .find(|c| c.id == "oauth.resource_metadata")
        .ok_or("missing resource_metadata check")?;
    assert_eq!(blocked.status, "fail");
    assert!(blocked.detail.contains("SSRF") || blocked.detail.contains("blocked"));
    Ok(())
}

fn make_headers(pairs: &[(&'static str, &str)]) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.insert(
            HeaderName::from_bytes(k.as_bytes())?,
            HeaderValue::from_str(v)?,
        );
    }
    Ok(map)
}

fn make_request(
    uri: &Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::extract::Request, Box<dyn std::error::Error>> {
    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri(uri.clone());
    if let Some(map) = builder.headers_mut() {
        *map = headers;
    }
    Ok(builder.body(axum::body::Body::from(body))?)
}

#[tokio::test]
async fn web_guard_blocks_foreign_origin_missing_or_replayed_lease_ssrf_and_oversized_body()
-> TestResult {
    let mock = TestServer::spawn(
        Router::new()
            .route("/mcp", post(mock_mcp_handler))
            .with_state(MockMcpState {
                use_sse: false,
                session_id: "web-sess".to_string(),
            }),
    )
    .await?;

    let loopback_guard = McpWebGuard {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 4097)),
        lease: None,
        allowed_upstream: None,
        inflight: Arc::new(Semaphore::new(4)),
    };
    let uri = Uri::from_static("/__wiretap/mcp-invoke");
    let valid_body = Bytes::from(serde_json::to_vec(&json!({
        "target_url": mock.url("/mcp"),
        "action": { "type": "inspect" }
    }))?);

    // Red control 1: cross-origin loopback browser page (`Origin: http://localhost:3000`).
    let cross_origin_resp = handle_mcp_invoke(
        loopback_guard.clone(),
        make_request(
            &uri,
            make_headers(&[
                ("host", "127.0.0.1:4097"),
                ("origin", "http://localhost:3000"),
            ])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(cross_origin_resp.status(), StatusCode::FORBIDDEN);

    // Red control 1b: missing Origin header on loopback POST with oversized (>2 MiB) body
    // must fail closed with 403 BEFORE reading body (never 413).
    let oversized_unauth = Bytes::from(vec![b'z'; 2 * 1024 * 1024 + 64]);
    let missing_origin_resp = handle_mcp_invoke(
        loopback_guard.clone(),
        make_request(
            &uri,
            make_headers(&[("host", "127.0.0.1:4097")])?,
            oversized_unauth,
        )?,
    )
    .await;
    assert_eq!(missing_origin_resp.status(), StatusCode::FORBIDDEN);

    // Red control 2: DNS-rebound foreign Host header.
    let foreign_host_resp = handle_mcp_invoke(
        loopback_guard.clone(),
        make_request(
            &uri,
            make_headers(&[("host", "attacker.example:4097")])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(foreign_host_resp.status(), StatusCode::FORBIDDEN);

    // Red control 3: off-loopback listener without lease fails closed.
    let unleased_remote = McpWebGuard {
        listen_addr: SocketAddr::from(([0, 0, 0, 0], 4097)),
        lease: None,
        allowed_upstream: None,
        inflight: Arc::new(Semaphore::new(4)),
    };
    let unleased_resp = handle_mcp_invoke(
        unleased_remote,
        make_request(
            &uri,
            make_headers(&[("host", "127.0.0.1:4097")])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(unleased_resp.status(), StatusCode::FORBIDDEN);

    // Red control 4: off-loopback with lease: missing -> 403, valid -> 200, replayed -> 403.
    let authorizer = Arc::new(LeaseAuthorizer::from_hex_key(&"0b".repeat(32))?);
    let leased_guard = McpWebGuard {
        listen_addr: SocketAddr::from(([0, 0, 0, 0], 4097)),
        lease: Some(Arc::clone(&authorizer)),
        allowed_upstream: None,
        inflight: Arc::new(Semaphore::new(4)),
    };
    let missing_lease_resp = handle_mcp_invoke(
        leased_guard.clone(),
        make_request(
            &uri,
            make_headers(&[("host", "remote.example:4097")])?,
            Bytes::from(vec![b'q'; 2 * 1024 * 1024 + 64]),
        )?,
    )
    .await;
    assert_eq!(missing_lease_resp.status(), StatusCode::FORBIDDEN);

    let wrong_cap_token = authorizer.issue(&["fs.read"], Duration::from_secs(60))?;
    let wrong_cap_resp = handle_mcp_invoke(
        leased_guard.clone(),
        make_request(
            &uri,
            make_headers(&[
                ("host", "remote.example:4097"),
                (LEASE_HEADER, &wrong_cap_token),
            ])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(wrong_cap_resp.status(), StatusCode::FORBIDDEN);

    let single_use = authorizer.issue(&["net.http"], Duration::from_secs(60))?;
    let leased_ok = handle_mcp_invoke(
        leased_guard.clone(),
        make_request(
            &uri,
            make_headers(&[("host", "remote.example:4097"), (LEASE_HEADER, &single_use)])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(leased_ok.status(), StatusCode::OK);

    let replayed = handle_mcp_invoke(
        leased_guard,
        make_request(
            &uri,
            make_headers(&[("host", "remote.example:4097"), (LEASE_HEADER, &single_use)])?,
            valid_body.clone(),
        )?,
    )
    .await;
    assert_eq!(replayed.status(), StatusCode::FORBIDDEN);

    // Red control 5: SSRF targets rejected before any outbound packet is sent.
    let lan_url = format!("http://{}/mcp", std::net::Ipv4Addr::new(192, 168, 1, 1));
    let cgnat_url = format!("http://{}/mcp", std::net::Ipv4Addr::new(100, 64, 0, 1));
    let ssrf_urls: [&str; 6] = [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/mcp",
        &lan_url,
        &cgnat_url,
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0.0.0.0/mcp",
    ];
    const MAX_SSRF: usize = 8;
    let same_origin_headers = make_headers(&[
        ("host", "127.0.0.1:4097"),
        ("origin", "http://127.0.0.1:4097"),
    ])?;
    let mut ssrf_blocked = 0usize;
    for idx in 0..MAX_SSRF {
        let Some(&target) = ssrf_urls.get(idx) else {
            break;
        };
        let payload = Bytes::from(serde_json::to_vec(&json!({
            "target_url": target,
            "action": { "type": "inspect" }
        }))?);
        let resp = handle_mcp_invoke(
            loopback_guard.clone(),
            make_request(&uri, same_origin_headers.clone(), payload)?,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "SSRF must be 403 for {target}"
        );
        ssrf_blocked += 1;
    }
    assert_eq!(ssrf_blocked, ssrf_urls.len());

    // Even when allowed_upstream explicitly names metadata IP, link-local stays blocked.
    let bad_upstream_guard = McpWebGuard {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 4097)),
        lease: None,
        allowed_upstream: Some("http://169.254.169.254:80".to_string()),
        inflight: Arc::new(Semaphore::new(4)),
    };
    let meta_body = Bytes::from(serde_json::to_vec(&json!({
        "target_url": "http://169.254.169.254/latest/meta-data/",
        "action": { "type": "inspect" }
    }))?);
    let meta_resp = handle_mcp_invoke(
        bad_upstream_guard,
        make_request(&uri, same_origin_headers.clone(), meta_body)?,
    )
    .await;
    assert_eq!(meta_resp.status(), StatusCode::FORBIDDEN);

    // Red control 6: oversized body -> 413 Payload Too Large (after same-origin check).
    let huge = Bytes::from(vec![b'x'; MAX_REQUEST_BYTES + 1]);
    let huge_resp = handle_mcp_invoke(
        loopback_guard.clone(),
        make_request(&uri, same_origin_headers.clone(), huge)?,
    )
    .await;
    assert_eq!(huge_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Red control 7: unknown field / stdio attempt -> 400 Bad Request.
    let stdio_attempt = Bytes::from(serde_json::to_vec(&json!({
        "target_url": mock.url("/mcp"),
        "stdio": "/bin/sh",
        "action": { "type": "inspect" }
    }))?);
    let bad_req = handle_mcp_invoke(
        loopback_guard,
        make_request(&uri, same_origin_headers.clone(), stdio_attempt)?,
    )
    .await;
    assert_eq!(bad_req.status(), StatusCode::BAD_REQUEST);

    // Red control 8: exhausted concurrency -> 503 Service Unavailable.
    let full_guard = McpWebGuard {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 4097)),
        lease: None,
        allowed_upstream: None,
        inflight: Arc::new(Semaphore::new(0)),
    };
    let busy_resp = handle_mcp_invoke(
        full_guard,
        make_request(&uri, same_origin_headers, valid_body)?,
    )
    .await;
    assert_eq!(busy_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn call_stdio_inspects_minimal_jsonrpc_child_and_strips_wiretap_env() -> TestResult {
    let script = concat!(
        "if [ -n \"$GENESIS_WIRETAP_LEASE_KEY\" ]; then exit 9; fi; ",
        "read -r line; ",
        "printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"serverInfo\":{\"name\":\"sh-mcp\"},\"capabilities\":{\"tools\":{}}}}'; ",
        "read -r notif; ",
        "read -r tools; ",
        "printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"demo\"}]}}'; ",
        "read -r res; ",
        "printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"resources\":[]}}'; ",
        "read -r prm; ",
        "printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"prompts\":[]}}'"
    );
    let args = vec!["-c".to_string(), script.to_string()];
    let res = call_stdio("/bin/sh", &args, Some("2026-07-28"), McpAction::Inspect).await;
    assert!(res.ok, "stdio inspect failed: {:?}", res.error);
    assert_eq!(res.protocol_version.as_deref(), Some("2026-07-28"));
    assert_eq!(res.result["tools"][0]["name"], "demo");
    Ok(())
}

type RecordedMcpCall = (String, Option<String>, Option<String>);

#[derive(Clone)]
struct StrictMethodState {
    recorded: Arc<std::sync::Mutex<Vec<RecordedMcpCall>>>,
}

async fn strict_2026_mcp_handler(
    State(state): State<StrictMethodState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "bad json").into_response();
    };
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let proto_hdr = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let method_hdr = headers
        .get("mcp-method")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Ok(mut log) = state.recorded.lock() {
        log.push((method.clone(), method_hdr.clone(), proto_hdr.clone()));
    }
    if proto_hdr.as_deref() == Some("2026-07-28") && method_hdr.as_deref() != Some(method.as_str())
    {
        return (
            StatusCode::BAD_REQUEST,
            "Header mismatch: the Mcp-Method header is required",
        )
            .into_response();
    }
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    if method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }
    let negotiated = proto_hdr.as_deref().unwrap_or("2026-07-28").to_string();
    let result = match method.as_str() {
        "initialize" => json!({
            "protocolVersion": negotiated,
            "serverInfo": { "name": "strict-mcp", "version": "1.0.0" },
            "capabilities": { "tools": {} }
        }),
        "tools/list" => json!({
            "tools": [{ "name": "ping", "description": "Echo ping" }]
        }),
        "tools/call" => json!({
            "content": [{ "type": "text", "text": "pong" }]
        }),
        "resources/list" => json!({ "resources": [] }),
        "prompts/list" => json!({ "prompts": [] }),
        _ => {
            let err = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            });
            return (StatusCode::OK, axum::Json(err)).into_response();
        }
    };
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        HeaderName::from_static("mcp-session-id"),
        HeaderValue::from_static("strict-sess"),
    );
    if let Ok(val) = HeaderValue::from_str(&negotiated) {
        resp_headers.insert(HeaderName::from_static("mcp-protocol-version"), val);
    }
    resp_headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    let rpc = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    (StatusCode::OK, resp_headers, rpc.to_string()).into_response()
}

#[tokio::test]
async fn streamable_http_2026_07_28_sends_mcp_method_header() -> TestResult {
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/mcp", post(strict_2026_mcp_handler))
        .with_state(StrictMethodState {
            recorded: Arc::clone(&recorded),
        });
    let server = TestServer::spawn(app).await?;

    let inspected = call_http(McpCallRequest {
        target_url: server.url("/mcp"),
        protocol_version: Some("2026-07-28".to_string()),
        session_id: None,
        bearer_token: None,
        action: McpAction::Inspect,
    })
    .await;
    assert!(
        inspected.ok,
        "2026-07-28 inspect failed: {:?}",
        inspected.error
    );

    let called = call_http(McpCallRequest {
        target_url: server.url("/mcp"),
        protocol_version: Some("2026-07-28".to_string()),
        session_id: inspected.session_id.clone(),
        bearer_token: None,
        action: McpAction::CallTool {
            name: "ping".to_string(),
            arguments: json!({}),
        },
    })
    .await;
    assert!(
        called.ok,
        "2026-07-28 tools/call failed: {:?}",
        called.error
    );

    let oauth = call_http(McpCallRequest {
        target_url: server.url("/mcp"),
        protocol_version: Some("2026-07-28".to_string()),
        session_id: None,
        bearer_token: None,
        action: McpAction::DiagnoseOAuth,
    })
    .await;
    assert!(oauth.ok, "2026-07-28 oauth probe failed: {:?}", oauth.error);
    assert_eq!(oauth.status, Some(200));

    let entries = recorded
        .lock()
        .map_err(|error| format!("lock recorded calls: {error}"))?
        .clone();
    const EXPECTED_METHODS: [&str; 4] = [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
    ];
    const MAX_EXPECTED: usize = 8;
    let mut matched_expected = 0usize;
    for idx in 0..MAX_EXPECTED {
        let Some(&expected_method) = EXPECTED_METHODS.get(idx) else {
            break;
        };
        let seen = entries.iter().any(|(method, header, proto)| {
            method == expected_method
                && header.as_deref() == Some(expected_method)
                && proto.as_deref() == Some("2026-07-28")
        });
        assert!(
            seen,
            "missing MCP-Method={expected_method} in recorded calls: {entries:?}"
        );
        matched_expected += 1;
    }
    assert_eq!(matched_expected, EXPECTED_METHODS.len());

    // Legacy 2025-06-18 calls omit MCP-Method.
    let legacy = call_http(McpCallRequest {
        target_url: server.url("/mcp"),
        protocol_version: Some("2025-06-18".to_string()),
        session_id: None,
        bearer_token: None,
        action: McpAction::ListTools,
    })
    .await;
    assert!(
        legacy.ok,
        "2025-06-18 list_tools failed: {:?}",
        legacy.error
    );
    let all_entries = recorded
        .lock()
        .map_err(|error| format!("lock recorded calls: {error}"))?
        .clone();
    assert!(all_entries.iter().any(|(method, header, proto)| {
        method == "tools/list" && header.is_none() && proto.as_deref() == Some("2025-06-18")
    }));
    Ok(())
}

#[test]
fn mcp_call_request_debug_redacts_bearer_token() {
    let secret = ["mcp", "_secret_token_987654"].concat();
    let req = McpCallRequest {
        target_url: "http://127.0.0.1:4096/mcp".to_string(),
        protocol_version: Some("2025-11-25".to_string()),
        session_id: Some("sess-1".to_string()),
        bearer_token: Some(secret.clone()),
        action: McpAction::ListTools,
    };
    let rendered = format!("{req:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(&secret));
    assert!(rendered.contains("http://127.0.0.1:4096/mcp"));
    assert!(rendered.contains("sess-1"));
}
