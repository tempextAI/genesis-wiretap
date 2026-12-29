//! Shared Layer-B declarative lint and shape evaluator.
//!
//! Evaluates all 19 [`super::KNOWN_LINT_TOKENS`] and [`super::Shape`] definitions
//! directly over [`crate::log::WireEvent`] records so CLI (`tail`), TUI (`tui`),
//! and Web Workbench (`assets/console.html`) share one deterministic truth.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::console::{ConsoleAssets, LintRule, Shape};
use crate::log::WireEvent;

const MAX_TRACKED_EXCHANGES: usize = 8192;
const MAX_RESPONSES_PER_EXCHANGE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Bad,
    Warn,
    Info,
}

impl LintSeverity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "bad" => Some(Self::Bad),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            _ => None,
        }
    }

    pub const fn tag(self) -> &'static str {
        match self {
            Self::Bad => "BAD",
            Self::Warn => "WARN",
            Self::Info => "INFO",
        }
    }
}

/// One diagnostic emitted by evaluating a connector's `lint.jsonl` rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintFinding {
    pub id: String,
    pub severity: LintSeverity,
    pub when: String,
    pub message: String,
    pub exchange_id: u64,
}

#[derive(Debug, Clone, Default)]
struct RequestRecord {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    raw_headers: Option<Vec<(String, String)>>,
    body: String,
    side: String,
}

#[derive(Debug, Clone, Default)]
struct ResponseRecord {
    side: String,
    status: u16,
    headers: BTreeMap<String, String>,
    raw_headers: Option<Vec<(String, String)>>,
    body: String,
    ms: f64,
    streamed: bool,
}

#[derive(Debug, Clone, Default)]
struct VerdictRecord {
    outcome: String,
    reasons: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ExchangeRecord {
    id: u64,
    req: Option<RequestRecord>,
    responses: BTreeMap<String, ResponseRecord>,
    verdict: Option<VerdictRecord>,
    ws_frames: usize,
    req_rpc_method: Option<String>,
    req_rpc_tool: Option<String>,
    req_stateless_mcp: bool,
    req_has_graphql_query: bool,
    negotiated_protocol_version: Option<String>,
}

impl ExchangeRecord {
    fn primary_response(&self) -> Option<&ResponseRecord> {
        for side in ["upstream", "server", "b", "a", "client"] {
            if let Some(resp) = self.responses.get(side) {
                return Some(resp);
            }
        }
        self.responses.values().next()
    }
}

/// Resolve a dotted path inside a JSON value (`None` if absent; `Some(&Value::Null)` if present null).
fn resolve_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut node = root;
    for part in path.split('.') {
        node = node.as_object()?.get(part)?;
    }
    Some(node)
}

/// Match a parsed JSON body against one declarative [`Shape`].
pub fn match_shape(shape: &Shape, parsed: &Value) -> bool {
    if let Some(field) = shape.test_field.as_deref()
        && !field.is_empty()
    {
        return resolve_path(parsed, field).is_some();
    }
    !shape.all_of.is_empty()
        && shape
            .all_of
            .iter()
            .all(|field| !field.is_empty() && resolve_path(parsed, field).is_some())
}

fn lookup_header<'a>(
    headers: &'a BTreeMap<String, String>,
    raw_headers: Option<&'a [(String, String)]>,
    name: &str,
) -> Option<&'a str> {
    if let Some(raw) = raw_headers {
        for (k, v) in raw.iter().rev() {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.as_str());
            }
        }
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            return Some(v.as_str());
        }
    }
    None
}

fn parse_json_object(body: &str) -> Option<Value> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(val) if val.is_object() => Some(val),
        _ => None,
    }
}

fn stateless_mcp(frame: &Value) -> bool {
    if frame.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return false;
    }
    if frame.get("method").and_then(Value::as_str).is_none() {
        return false;
    }
    let Some(meta) = frame
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    meta.get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str)
        == Some("2026-07-28")
        && meta
            .get("io.modelcontextprotocol/clientCapabilities")
            .is_some_and(Value::is_object)
}

fn is_mcp_http(req: Option<&RequestRecord>) -> bool {
    req.is_some_and(|r| matches!(r.method.as_str(), "POST" | "GET" | "DELETE"))
}

fn is_stdio_exchange(ex: &ExchangeRecord) -> bool {
    if let Some(req) = &ex.req {
        let side = req.side.to_ascii_lowercase();
        if matches!(side.as_str(), "stdin" | "stdout" | "stdio") {
            return true;
        }
        let m = req.method.trim().to_ascii_uppercase();
        if matches!(
            m.split_whitespace().next(),
            Some("MCP" | "ACP" | "JSON" | "CODEX" | "CLAUDE" | "RPC" | "NOTIFY")
        ) {
            return true;
        }
    }
    ex.responses.values().any(|r| {
        matches!(
            r.side.to_ascii_lowercase().as_str(),
            "stdin" | "stdout" | "stdio"
        )
    })
}

fn extract_negotiated_version(responses: &BTreeMap<String, ResponseRecord>) -> Option<String> {
    for resp in responses.values() {
        let Some(obj) = parse_json_object(&resp.body) else {
            continue;
        };
        if let Some(ver) = obj
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            return Some(ver.to_string());
        }
    }
    None
}

fn strip_http_scheme(raw: &str) -> Option<&str> {
    if raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        raw.get(7..)
    } else if raw
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        raw.get(8..)
    } else {
        None
    }
}

fn extract_request_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    let stripped = match strip_http_scheme(trimmed) {
        Some(rest) => match rest.find(['/', '?', '#']) {
            Some(0) => trimmed,
            Some(idx) => &rest[idx..],
            None if !rest.is_empty() => "/",
            None => trimmed,
        },
        None => trimmed,
    };
    stripped.split(['?', '#']).next().unwrap_or("")
}

fn extract_host_from_url(url: &str) -> Option<String> {
    let rest = strip_http_scheme(url)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        return Some(host_port[..=end].to_ascii_lowercase());
    }
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        return Some(trimmed[..=end].to_ascii_lowercase());
    }
    let host = trimmed.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "127.0.0.1" | "[::1]" | "::1" | "0.0.0.0"
    )
}

fn is_graphql_exchange(ex: &ExchangeRecord) -> bool {
    let Some(req) = &ex.req else {
        return false;
    };
    if extract_request_path(&req.path)
        .to_ascii_lowercase()
        .contains("graphql")
    {
        return true;
    }
    if let Some(ct) = lookup_header(&req.headers, req.raw_headers.as_deref(), "content-type")
        && ct.to_ascii_lowercase().starts_with("application/graphql")
    {
        return true;
    }
    ex.req_has_graphql_query
}

fn is_grpc_exchange(ex: &ExchangeRecord) -> bool {
    if let Some(req) = &ex.req
        && let Some(ct) = lookup_header(&req.headers, req.raw_headers.as_deref(), "content-type")
        && ct.to_ascii_lowercase().starts_with("application/grpc")
    {
        return true;
    }
    if let Some(resp) = ex.primary_response() {
        if let Some(ct) = lookup_header(&resp.headers, resp.raw_headers.as_deref(), "content-type")
            && ct.to_ascii_lowercase().starts_with("application/grpc")
        {
            return true;
        }
        if lookup_header(&resp.headers, resp.raw_headers.as_deref(), "grpc-status")
            .is_some_and(|v| !v.trim().is_empty())
        {
            return true;
        }
    }
    false
}

struct EvalContext<'a> {
    ex: &'a ExchangeRecord,
    resp: Option<&'a ResponseRecord>,
    status: Option<u16>,
    body: &'a str,
    parsed: Option<Value>,
    json_guard: bool,
    shapes: &'a [Shape],
    exchanges: &'a BTreeMap<u64, ExchangeRecord>,
    order: &'a VecDeque<u64>,
    current_idx: usize,
}

fn fill_message(template: &str, ctx: &EvalContext<'_>) -> String {
    let status_text = ctx.status.map(|s| s.to_string()).unwrap_or_default();
    let (outcome_text, reasons_text) = match &ctx.ex.verdict {
        Some(v) => (v.outcome.as_str(), v.reasons.join("; ")),
        None => ("", String::new()),
    };
    template
        .replace("{status}", &status_text)
        .replace("{outcome}", outcome_text)
        .replace("{reasons}", &reasons_text)
}

fn header_lookup_for_side<'a>(ctx: &'a EvalContext<'_>, side: &str, name: &str) -> Option<&'a str> {
    if side.eq_ignore_ascii_case("request") {
        ctx.ex
            .req
            .as_ref()
            .and_then(|r| lookup_header(&r.headers, r.raw_headers.as_deref(), name))
    } else {
        ctx.resp
            .and_then(|r| lookup_header(&r.headers, r.raw_headers.as_deref(), name))
    }
}

fn eval_header_missing(params: &serde_json::Map<String, Value>, ctx: &EvalContext<'_>) -> bool {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let side = params
        .get("side")
        .and_then(Value::as_str)
        .unwrap_or("response");
    if side.eq_ignore_ascii_case("request") {
        if ctx.ex.req.is_none() || is_stdio_exchange(ctx.ex) {
            return false;
        }
    } else if ctx.resp.is_none() || is_stdio_exchange(ctx.ex) {
        return false;
    }
    if let Some(min_s) = params.get("when_status_min").and_then(Value::as_u64)
        && ctx.status.is_none_or(|s| u64::from(s) < min_s)
    {
        return false;
    }
    if let Some(max_s) = params.get("when_status_max").and_then(Value::as_u64)
        && ctx.status.is_none_or(|s| u64::from(s) > max_s)
    {
        return false;
    }
    if let Some(prefix) = params.get("when_path_prefix").and_then(Value::as_str)
        && !prefix.is_empty()
        && ctx
            .ex
            .req
            .as_ref()
            .is_none_or(|r| !extract_request_path(&r.path).starts_with(prefix))
    {
        return false;
    }
    if let Some(want_ct) = params.get("when_content_type").and_then(Value::as_str)
        && !want_ct.is_empty()
    {
        let ct = header_lookup_for_side(ctx, side, "content-type").unwrap_or("");
        if !ct
            .to_ascii_lowercase()
            .contains(&want_ct.to_ascii_lowercase())
        {
            return false;
        }
    }
    header_lookup_for_side(ctx, side, name)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
}

fn eval_header_matches(params: &serde_json::Map<String, Value>, ctx: &EvalContext<'_>) -> bool {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let side = params
        .get("side")
        .and_then(Value::as_str)
        .unwrap_or("response");
    let Some(val) = header_lookup_for_side(ctx, side, name) else {
        return false;
    };
    let lower = val.to_ascii_lowercase();
    let mut checked = false;
    if let Some(eq) = params.get("equals").and_then(Value::as_str) {
        checked = true;
        if lower != eq.to_ascii_lowercase() {
            return false;
        }
    }
    if let Some(sub) = params.get("contains").and_then(Value::as_str) {
        checked = true;
        if !lower.contains(&sub.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(absent) = params.get("not_contains").and_then(Value::as_str) {
        checked = true;
        if lower.contains(&absent.to_ascii_lowercase()) {
            return false;
        }
    }
    checked
}

fn eval_cors_preflight_failed(ctx: &EvalContext<'_>) -> bool {
    let (Some(req), Some(resp)) = (&ctx.ex.req, ctx.resp) else {
        return false;
    };
    if !req.method.eq_ignore_ascii_case("OPTIONS") {
        return false;
    }
    let has_origin = lookup_header(&req.headers, req.raw_headers.as_deref(), "origin")
        .is_some_and(|v| !v.trim().is_empty());
    let has_acrm = lookup_header(
        &req.headers,
        req.raw_headers.as_deref(),
        "access-control-request-method",
    )
    .is_some_and(|v| !v.trim().is_empty());
    if !has_origin || !has_acrm {
        return false;
    }
    if resp.status >= 400 {
        return true;
    }
    let allow_origin = lookup_header(
        &resp.headers,
        resp.raw_headers.as_deref(),
        "access-control-allow-origin",
    )
    .is_some_and(|v| !v.trim().is_empty());
    let allow_methods = lookup_header(
        &resp.headers,
        resp.raw_headers.as_deref(),
        "access-control-allow-methods",
    )
    .is_some_and(|v| !v.trim().is_empty());
    !allow_origin || !allow_methods
}

fn eval_sse_buffered_stall(params: &serde_json::Map<String, Value>, ctx: &EvalContext<'_>) -> bool {
    let Some(resp) = ctx.resp else {
        return false;
    };
    let ct = lookup_header(&resp.headers, resp.raw_headers.as_deref(), "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ct.contains("text/event-stream") {
        return false;
    }
    if let Some(enc) = lookup_header(
        &resp.headers,
        resp.raw_headers.as_deref(),
        "content-encoding",
    ) {
        let lower = enc.to_ascii_lowercase();
        if ["gzip", "br", "deflate", "zstd"]
            .iter()
            .any(|alg| lower.contains(alg))
        {
            return true;
        }
    }
    if params
        .get("require_no_buffering")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let accel = lookup_header(
            &resp.headers,
            resp.raw_headers.as_deref(),
            "x-accel-buffering",
        )
        .map(|v| v.trim().to_ascii_lowercase());
        if accel.as_deref() != Some("no") {
            return true;
        }
    }
    let floor_ms = params.get("ms").and_then(Value::as_f64).unwrap_or(1000.0);
    !resp.streamed && resp.ms.is_finite() && resp.ms >= floor_ms
}

fn eval_redirect_host_mismatch(
    params: &serde_json::Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    let (Some(req), Some(resp)) = (&ctx.ex.req, ctx.resp) else {
        return false;
    };
    if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        return false;
    }
    let Some(location) = lookup_header(&resp.headers, resp.raw_headers.as_deref(), "location")
    else {
        return false;
    };
    let Some(loc_host) = extract_host_from_url(location.trim()) else {
        return false;
    };
    let req_host_raw = lookup_header(&req.headers, req.raw_headers.as_deref(), "x-forwarded-host")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| lookup_header(&req.headers, req.raw_headers.as_deref(), "host"));
    let req_host = req_host_raw.and_then(normalize_host);
    if params
        .get("match_request_host")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && let Some(ref rh) = req_host
        && rh != &loc_host
    {
        return true;
    }
    is_loopback_host(&loc_host) && req_host.as_deref().is_some_and(|rh| !is_loopback_host(rh))
}

fn eval_grpc_status_nonzero(
    params: &serde_json::Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    let Some(resp) = ctx.resp else {
        return false;
    };
    if !is_grpc_exchange(ctx.ex) {
        return false;
    }
    if let Some(code_raw) = lookup_header(&resp.headers, resp.raw_headers.as_deref(), "grpc-status")
    {
        let trimmed = code_raw.trim();
        if !trimmed.is_empty() {
            if let Ok(code) = trimmed.parse::<i64>() {
                return code != 0;
            }
            return true;
        }
    }
    params
        .get("require_trailer")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && resp.status == 200
}

#[derive(Clone, Copy)]
enum LintToken {
    HttpStatusAtLeast,
    BodyContains,
    JsonBodyUnparsed,
    Json200ObjectMatchesNoShape,
    VerdictOutcomeNot,
    HttpRequestAfterInitializeWithoutSessionId,
    ProtocolVersionHeaderDisagreesWithNegotiated,
    ToolsCallBeforeInitialize,
    InteractWithoutGetScreen,
    HeaderMissing,
    HeaderMatches,
    CorsPreflightFailed,
    SseBufferedStall,
    WsUpgradeFailed,
    RedirectHostMismatch,
    GraphqlErrorsPresent,
    GrpcStatusNonzero,
    ResponseLatencyAtLeast,
    RequestBodyTooLarge,
}

const TOKEN_TABLE: [(&str, LintToken); 19] = [
    ("http_status_at_least", LintToken::HttpStatusAtLeast),
    ("body_contains", LintToken::BodyContains),
    ("json_body_unparsed", LintToken::JsonBodyUnparsed),
    (
        "json_200_object_matches_no_shape",
        LintToken::Json200ObjectMatchesNoShape,
    ),
    ("verdict_outcome_not", LintToken::VerdictOutcomeNot),
    (
        "http_request_after_initialize_without_session_id",
        LintToken::HttpRequestAfterInitializeWithoutSessionId,
    ),
    (
        "protocol_version_header_disagrees_with_negotiated",
        LintToken::ProtocolVersionHeaderDisagreesWithNegotiated,
    ),
    (
        "tools_call_before_initialize",
        LintToken::ToolsCallBeforeInitialize,
    ),
    (
        "interact_without_get_screen",
        LintToken::InteractWithoutGetScreen,
    ),
    ("header_missing", LintToken::HeaderMissing),
    ("header_matches", LintToken::HeaderMatches),
    ("cors_preflight_failed", LintToken::CorsPreflightFailed),
    ("sse_buffered_stall", LintToken::SseBufferedStall),
    ("ws_upgrade_failed", LintToken::WsUpgradeFailed),
    ("redirect_host_mismatch", LintToken::RedirectHostMismatch),
    ("graphql_errors_present", LintToken::GraphqlErrorsPresent),
    ("grpc_status_nonzero", LintToken::GrpcStatusNonzero),
    (
        "response_latency_at_least",
        LintToken::ResponseLatencyAtLeast,
    ),
    ("request_body_too_large", LintToken::RequestBodyTooLarge),
];

impl LintToken {
    fn parse(raw: &str) -> Option<Self> {
        TOKEN_TABLE
            .iter()
            .find(|(name, _)| *name == raw)
            .map(|(_, token)| *token)
    }
}

fn eval_mcp_session_missing(ctx: &EvalContext<'_>) -> bool {
    let Some(req) = &ctx.ex.req else {
        return false;
    };
    if !is_mcp_http(Some(req)) || ctx.ex.req_stateless_mcp {
        return false;
    }
    if lookup_header(&req.headers, req.raw_headers.as_deref(), "mcp-session-id")
        .is_some_and(|v| !v.is_empty())
    {
        return false;
    }
    ctx.order
        .iter()
        .take(ctx.current_idx)
        .filter_map(|id| ctx.exchanges.get(id))
        .any(|prior| prior.negotiated_protocol_version.is_some())
}

fn eval_mcp_protocol_mismatch(ctx: &EvalContext<'_>) -> bool {
    let Some(req) = &ctx.ex.req else {
        return false;
    };
    if !is_mcp_http(Some(req)) || ctx.ex.req_stateless_mcp {
        return false;
    }
    let Some(header_ver) = lookup_header(
        &req.headers,
        req.raw_headers.as_deref(),
        "mcp-protocol-version",
    )
    .filter(|v| !v.is_empty()) else {
        return false;
    };
    ctx.order
        .iter()
        .take(ctx.current_idx)
        .filter_map(|id| ctx.exchanges.get(id))
        .find_map(|prior| prior.negotiated_protocol_version.as_deref())
        .is_some_and(|neg| neg != header_ver)
}

fn eval_tools_call_before_init(ctx: &EvalContext<'_>) -> bool {
    if ctx.ex.req_rpc_method.as_deref() != Some("tools/call") || ctx.ex.req_stateless_mcp {
        return false;
    }
    !ctx.order
        .iter()
        .take(ctx.current_idx)
        .filter_map(|id| ctx.exchanges.get(id))
        .any(|prior| prior.negotiated_protocol_version.is_some())
}

fn eval_interact_without_get_screen(ctx: &EvalContext<'_>) -> bool {
    let method = ctx.ex.req_rpc_method.as_deref().unwrap_or("");
    let tool = ctx.ex.req_rpc_tool.as_deref().unwrap_or("");
    let is_action = matches!(method, "interact" | "send_input")
        || (method == "tools/call" && matches!(tool, "interact" | "send_input"));
    if !is_action {
        return false;
    }
    !ctx.order
        .iter()
        .skip(ctx.current_idx + 1)
        .filter_map(|id| ctx.exchanges.get(id))
        .any(|later| {
            let lm = later.req_rpc_method.as_deref().unwrap_or("");
            let lt = later.req_rpc_tool.as_deref().unwrap_or("");
            lm == "get_screen" || (lm == "tools/call" && lt == "get_screen")
        })
}

fn eval_graphql_errors(ctx: &EvalContext<'_>) -> bool {
    if !is_graphql_exchange(ctx.ex) {
        return false;
    }
    let Some(resp) = ctx.resp else {
        return false;
    };
    parse_json_object(&resp.body)
        .and_then(|obj| {
            obj.get("errors")
                .and_then(Value::as_array)
                .map(|arr| !arr.is_empty())
        })
        .unwrap_or(false)
}

fn eval_ws_upgrade_failed(ctx: &EvalContext<'_>) -> bool {
    let (Some(req), Some(resp)) = (&ctx.ex.req, ctx.resp) else {
        return false;
    };
    let upgrade = lookup_header(&req.headers, req.raw_headers.as_deref(), "upgrade")
        .unwrap_or("")
        .trim();
    upgrade.eq_ignore_ascii_case("websocket") && resp.status != 101
}

fn eval_latency_floor(params: &serde_json::Map<String, Value>, ctx: &EvalContext<'_>) -> bool {
    if is_stdio_exchange(ctx.ex) {
        return false;
    }
    let Some(floor) = params.get("ms").and_then(Value::as_f64) else {
        return false;
    };
    floor.is_finite() && floor >= 0.0 && ctx.resp.is_some_and(|r| r.ms.is_finite() && r.ms >= floor)
}

fn eval_request_body_too_large(
    params: &serde_json::Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    if ctx.status == Some(413) {
        return true;
    }
    let Some(max_bytes) = params.get("max_bytes").and_then(Value::as_f64) else {
        return false;
    };
    if !max_bytes.is_finite() || max_bytes < 0.0 {
        return false;
    }
    let Some(req) = ctx.ex.req.as_ref() else {
        return false;
    };
    let cl_bytes = lookup_header(&req.headers, req.raw_headers.as_deref(), "content-length")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let observed = (req.body.len() as u64).max(cl_bytes);
    (observed as f64) >= max_bytes
}

fn eval_core_token(
    token: LintToken,
    params: &serde_json::Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> Option<bool> {
    Some(match token {
        LintToken::HttpStatusAtLeast => params
            .get("status")
            .and_then(Value::as_u64)
            .is_some_and(|floor| ctx.status.is_some_and(|s| u64::from(s) >= floor)),
        LintToken::BodyContains => params
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty() && ctx.body.contains(text)),
        LintToken::JsonBodyUnparsed => ctx.json_guard && ctx.parsed.is_none(),
        LintToken::Json200ObjectMatchesNoShape => {
            ctx.json_guard
                && ctx.status == Some(200)
                && ctx.parsed.as_ref().is_some_and(|obj| {
                    obj.is_object() && !ctx.shapes.iter().any(|s| match_shape(s, obj))
                })
        }
        LintToken::VerdictOutcomeNot => ctx.ex.verdict.as_ref().is_some_and(|verdict| {
            let want = params.get("outcome").and_then(Value::as_str).unwrap_or("");
            verdict.outcome != want
        }),
        LintToken::HttpRequestAfterInitializeWithoutSessionId => eval_mcp_session_missing(ctx),
        LintToken::ProtocolVersionHeaderDisagreesWithNegotiated => eval_mcp_protocol_mismatch(ctx),
        LintToken::ToolsCallBeforeInitialize => eval_tools_call_before_init(ctx),
        LintToken::InteractWithoutGetScreen => eval_interact_without_get_screen(ctx),
        _ => return None,
    })
}

fn eval_protocol_token(
    token: LintToken,
    params: &serde_json::Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    match token {
        LintToken::HeaderMissing => eval_header_missing(params, ctx),
        LintToken::HeaderMatches => eval_header_matches(params, ctx),
        LintToken::CorsPreflightFailed => eval_cors_preflight_failed(ctx),
        LintToken::SseBufferedStall => eval_sse_buffered_stall(params, ctx),
        LintToken::WsUpgradeFailed => eval_ws_upgrade_failed(ctx),
        LintToken::RedirectHostMismatch => eval_redirect_host_mismatch(params, ctx),
        LintToken::GraphqlErrorsPresent => eval_graphql_errors(ctx),
        LintToken::GrpcStatusNonzero => eval_grpc_status_nonzero(params, ctx),
        LintToken::ResponseLatencyAtLeast => eval_latency_floor(params, ctx),
        LintToken::RequestBodyTooLarge => eval_request_body_too_large(params, ctx),
        _ => false,
    }
}

fn rule_fires(rule: &LintRule, ctx: &EvalContext<'_>) -> bool {
    let Some(token) = LintToken::parse(&rule.when) else {
        return false;
    };
    eval_core_token(token, &rule.params, ctx)
        .unwrap_or_else(|| eval_protocol_token(token, &rule.params, ctx))
}

/// Stateful incremental evaluator over a stream of [`WireEvent`] records.
#[derive(Debug, Clone)]
pub struct ConnectorEvaluator {
    assets: ConsoleAssets,
    exchanges: BTreeMap<u64, ExchangeRecord>,
    order: VecDeque<u64>,
}

impl ConnectorEvaluator {
    pub fn new(assets: ConsoleAssets) -> Self {
        Self {
            assets,
            exchanges: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn assets(&self) -> &ConsoleAssets {
        &self.assets
    }

    /// Record one event in the evaluator's bounded exchange table without running rules.
    pub fn ingest(&mut self, event: &WireEvent) -> Option<u64> {
        let exchange_id = match event {
            WireEvent::Request {
                id,
                method,
                path,
                headers,
                raw_headers,
                body,
                side,
                ..
            } => {
                let body_text = body.clone().unwrap_or_default();
                let parsed = parse_json_object(&body_text);
                let rpc_method = parsed
                    .as_ref()
                    .and_then(|f| f.get("method").and_then(Value::as_str))
                    .map(str::to_string);
                let rpc_tool = parsed
                    .as_ref()
                    .and_then(|f| {
                        f.get("params")
                            .and_then(|p| p.get("name"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_string);
                let is_stateless = parsed.as_ref().is_some_and(stateless_mcp);
                let has_graphql_query = parsed
                    .as_ref()
                    .and_then(|f| f.get("query").and_then(Value::as_str))
                    .is_some_and(|q| !q.trim().is_empty());
                let rec = self.ensure_exchange(*id);
                rec.req = Some(RequestRecord {
                    method: method.clone(),
                    path: path.clone(),
                    headers: headers.clone(),
                    raw_headers: raw_headers.clone(),
                    body: body_text,
                    side: side.clone(),
                });
                rec.req_rpc_method = rpc_method;
                rec.req_rpc_tool = rpc_tool;
                rec.req_stateless_mcp = is_stateless;
                rec.req_has_graphql_query = has_graphql_query;
                rec.negotiated_protocol_version =
                    if rec.req_rpc_method.as_deref() == Some("initialize") {
                        extract_negotiated_version(&rec.responses)
                    } else {
                        None
                    };
                *id
            }
            WireEvent::Response {
                id,
                side,
                status,
                headers,
                raw_headers,
                body,
                ms,
                streamed,
                ..
            } => {
                let rec = self.ensure_exchange(*id);
                if rec.responses.contains_key(side)
                    || rec.responses.len() < MAX_RESPONSES_PER_EXCHANGE
                {
                    rec.responses.insert(
                        side.clone(),
                        ResponseRecord {
                            side: side.clone(),
                            status: *status,
                            headers: headers.clone(),
                            raw_headers: raw_headers.clone(),
                            body: body.clone().unwrap_or_default(),
                            ms: *ms,
                            streamed: *streamed,
                        },
                    );
                    if rec.req_rpc_method.as_deref() == Some("initialize") {
                        rec.negotiated_protocol_version =
                            extract_negotiated_version(&rec.responses);
                    }
                }
                *id
            }
            WireEvent::Verdict {
                id,
                outcome,
                reasons,
                ..
            } => {
                let rec = self.ensure_exchange(*id);
                rec.verdict = Some(VerdictRecord {
                    outcome: outcome.clone(),
                    reasons: reasons.clone(),
                });
                *id
            }
            WireEvent::WsFrame { id, .. } => {
                let rec = self.ensure_exchange(*id);
                rec.ws_frames = rec.ws_frames.saturating_add(1);
                *id
            }
            WireEvent::Note { .. } => return None,
        };
        Some(exchange_id)
    }

    /// Observe one event and return current findings for the affected exchange.
    pub fn observe(&mut self, event: &WireEvent) -> Vec<LintFinding> {
        match self.ingest(event) {
            Some(exchange_id) => self.findings_for_exchange(exchange_id),
            None => Vec::new(),
        }
    }

    /// Evaluate every rule against one tracked exchange id.
    pub fn findings_for_exchange(&self, exchange_id: u64) -> Vec<LintFinding> {
        let Some(current_idx) = self.order.iter().rposition(|id| *id == exchange_id) else {
            return Vec::new();
        };
        evaluate_exchange_at(&self.assets, &self.exchanges, &self.order, current_idx)
    }

    /// Evaluate every tracked exchange in arrival order.
    pub fn evaluate_all(&self) -> BTreeMap<u64, Vec<LintFinding>> {
        let mut out = BTreeMap::new();
        for (idx, id) in self.order.iter().enumerate() {
            let findings = evaluate_exchange_at(&self.assets, &self.exchanges, &self.order, idx);
            if !findings.is_empty() {
                out.insert(*id, findings);
            }
        }
        out
    }

    fn ensure_exchange(&mut self, id: u64) -> &mut ExchangeRecord {
        if !self.exchanges.contains_key(&id) {
            if self.order.len() >= MAX_TRACKED_EXCHANGES
                && let Some(evicted) = self.order.pop_front()
            {
                self.exchanges.remove(&evicted);
            }
            self.order.push_back(id);
            self.exchanges.insert(
                id,
                ExchangeRecord {
                    id,
                    ..ExchangeRecord::default()
                },
            );
        }
        self.exchanges.entry(id).or_insert_with(|| ExchangeRecord {
            id,
            ..ExchangeRecord::default()
        })
    }
}

fn evaluate_exchange_at(
    assets: &ConsoleAssets,
    exchanges: &BTreeMap<u64, ExchangeRecord>,
    order: &VecDeque<u64>,
    current_idx: usize,
) -> Vec<LintFinding> {
    let Some(ex) = order.get(current_idx).and_then(|id| exchanges.get(id)) else {
        return Vec::new();
    };
    let resp = ex.primary_response();
    let status = resp.map(|r| r.status);
    let body = resp.map_or("", |r| r.body.as_str());
    let ct = resp
        .and_then(|r| lookup_header(&r.headers, r.raw_headers.as_deref(), "content-type"))
        .unwrap_or("");
    let json_guard = resp.is_some_and(|r| !r.streamed)
        && ct.to_ascii_lowercase().starts_with("application/json")
        && !body.is_empty();
    let parsed = if json_guard {
        serde_json::from_str::<Value>(body).ok()
    } else {
        None
    };
    let ctx = EvalContext {
        ex,
        resp,
        status,
        body,
        parsed,
        json_guard,
        shapes: &assets.shapes,
        exchanges,
        order,
        current_idx,
    };

    let mut fired_groups: BTreeSet<&str> = BTreeSet::new();
    let mut findings = Vec::with_capacity(assets.lint.len().min(8));
    for rule in &assets.lint {
        let Some(severity) = LintSeverity::parse(&rule.severity) else {
            continue;
        };
        if let Some(group) = rule.group.as_deref()
            && fired_groups.contains(group)
        {
            continue;
        }
        if !rule_fires(rule, &ctx) {
            continue;
        }
        if let Some(group) = rule.group.as_deref() {
            fired_groups.insert(group);
        }
        findings.push(LintFinding {
            id: rule.id.clone(),
            severity,
            when: rule.when.clone(),
            message: fill_message(&rule.message, &ctx),
            exchange_id: ex.id,
        });
    }
    findings
}

/// Batch-evaluate a slice of wire events against `assets`.
pub fn evaluate_events(
    events: &[WireEvent],
    assets: &ConsoleAssets,
) -> BTreeMap<u64, Vec<LintFinding>> {
    let mut evaluator = ConnectorEvaluator::new(assets.clone());
    for event in events {
        evaluator.ingest(event);
    }
    evaluator.evaluate_all()
}
