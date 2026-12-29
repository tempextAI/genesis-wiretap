//! HTTP request and response rule evaluation, body replacement, and fixed-size rate buckets.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::parse::{ReplaceSpec, RuleMatch, RuleSpec, glob_match, read_contained_map_local};
use super::{MAX_MAP_LOCAL_BYTES, RuleEngine};

#[derive(Debug, Clone)]
pub struct HttpRequestCtx<'a> {
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct HttpResponseCtx<'a> {
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMockResponse {
    pub rule_id: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRewriteMutation {
    pub rule_id: String,
    pub delay_ms: u64,
    pub set_headers: BTreeMap<String, String>,
    pub remove_headers: Vec<String>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpRequestAction {
    Pass,
    Mock(HttpMockResponse),
    Rewrite(HttpRewriteMutation),
    Delay { rule_id: String, delay_ms: u64 },
    Abort { rule_id: String, delay_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpResponseAction {
    Pass,
    Rewrite(HttpRewriteMutation),
    Delay { rule_id: String, delay_ms: u64 },
    Abort { rule_id: String, delay_ms: u64 },
}

#[derive(Debug)]
pub(super) struct RateBucket {
    window_start: Instant,
    count: u32,
}

impl RateBucket {
    pub(super) fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    pub(super) fn try_take(&mut self, rps: u32) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= rps {
            return false;
        }
        self.count = self.count.saturating_add(1);
        true
    }
}

pub(super) fn eval_request(engine: &RuleEngine, ctx: &HttpRequestCtx<'_>) -> HttpRequestAction {
    for (idx, rule) in engine.rules.iter().enumerate() {
        if !http_rule_matches(rule, ctx.host, ctx.method, ctx.path, ctx.headers, ctx.body) {
            continue;
        }
        let delay_ms = rule
            .action
            .fault
            .as_ref()
            .and_then(|fault| fault.delay_ms)
            .unwrap_or(0);

        if let Some(fault) = &rule.action.fault {
            if let Some(rps) = fault.rate_limit_rps {
                if !engine.allow_rate(idx, rps) {
                    if fault.abort == Some(true) {
                        return HttpRequestAction::Abort {
                            rule_id: rule.id.clone(),
                            delay_ms,
                        };
                    }
                    let body = fault
                        .body
                        .clone()
                        .unwrap_or_else(|| "rate limit exceeded".to_string())
                        .into_bytes();
                    return HttpRequestAction::Mock(HttpMockResponse {
                        rule_id: rule.id.clone(),
                        status: fault.status.unwrap_or(429),
                        headers: BTreeMap::new(),
                        body,
                        delay_ms,
                    });
                }
            } else {
                if fault.abort == Some(true) {
                    return HttpRequestAction::Abort {
                        rule_id: rule.id.clone(),
                        delay_ms,
                    };
                }
                if let Some(status) = fault.status {
                    return HttpRequestAction::Mock(HttpMockResponse {
                        rule_id: rule.id.clone(),
                        status,
                        headers: BTreeMap::new(),
                        body: fault.body.clone().unwrap_or_default().into_bytes(),
                        delay_ms,
                    });
                }
            }
        }

        if let Some(mock) = &rule.action.mock {
            if let Some(action) = eval_http_mock(engine, rule, mock, delay_ms) {
                return action;
            }
            continue;
        }

        if let Some(rewrite) = &rule.action.rewrite {
            let has_http_rewrite = !rewrite.set_headers.is_empty()
                || !rewrite.remove_headers.is_empty()
                || !rewrite.body_replace.is_empty();
            if has_http_rewrite {
                return HttpRequestAction::Rewrite(HttpRewriteMutation {
                    rule_id: rule.id.clone(),
                    delay_ms,
                    set_headers: rewrite.set_headers.clone(),
                    remove_headers: rewrite.remove_headers.clone(),
                    body: apply_body_replace(ctx.body, &rewrite.body_replace),
                });
            }
        }

        if delay_ms > 0 {
            return HttpRequestAction::Delay {
                rule_id: rule.id.clone(),
                delay_ms,
            };
        }
        return HttpRequestAction::Pass;
    }
    HttpRequestAction::Pass
}

fn eval_http_mock(
    engine: &RuleEngine,
    rule: &RuleSpec,
    mock: &super::parse::InlineReplySpec,
    delay_ms: u64,
) -> Option<HttpRequestAction> {
    if let Some(rel) = &mock.map_local {
        let (status, body) = match read_contained_map_local(&engine.base_dir, rel) {
            Ok(bytes) => (mock.status.unwrap_or(200), bytes),
            Err(_) => (500, b"wiretap: map_local containment check failed".to_vec()),
        };
        return Some(HttpRequestAction::Mock(HttpMockResponse {
            rule_id: rule.id.clone(),
            status,
            headers: mock.headers.clone(),
            body,
            delay_ms,
        }));
    }
    if mock.body.is_some() || mock.status.is_some() {
        return Some(HttpRequestAction::Mock(HttpMockResponse {
            rule_id: rule.id.clone(),
            status: mock.status.unwrap_or(200),
            headers: mock.headers.clone(),
            body: mock.body.clone().unwrap_or_default().into_bytes(),
            delay_ms,
        }));
    }
    None
}

pub(super) fn eval_response(engine: &RuleEngine, ctx: &HttpResponseCtx<'_>) -> HttpResponseAction {
    for rule in &engine.rules {
        if !http_rule_matches(rule, ctx.host, ctx.method, ctx.path, ctx.headers, ctx.body) {
            continue;
        }
        let Some(rewrite) = &rule.action.rewrite else {
            continue;
        };
        let has_http_rewrite = !rewrite.set_headers.is_empty()
            || !rewrite.remove_headers.is_empty()
            || !rewrite.body_replace.is_empty();
        if !has_http_rewrite {
            continue;
        }
        return HttpResponseAction::Rewrite(HttpRewriteMutation {
            rule_id: rule.id.clone(),
            delay_ms: 0,
            set_headers: rewrite.set_headers.clone(),
            remove_headers: rewrite.remove_headers.clone(),
            body: apply_body_replace(ctx.body, &rewrite.body_replace),
        });
    }
    HttpResponseAction::Pass
}

fn http_rule_matches(
    rule: &RuleSpec,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> bool {
    if !rule.enabled {
        return false;
    }
    let m = &rule.matcher;
    if !match_http_fields(m, host, method, path, headers) {
        return false;
    }
    if m.mcp_method.is_some() || m.mcp_tool.is_some() {
        let Ok(text) = std::str::from_utf8(body) else {
            return false;
        };
        let Some((rpc_method, rpc_tool)) = super::mcp::extract_mcp_request_meta(text) else {
            return false;
        };
        if let Some(want) = &m.mcp_method
            && !glob_match(want, &rpc_method, false)
        {
            return false;
        }
        if let Some(want) = &m.mcp_tool {
            let Some(actual) = rpc_tool.as_deref() else {
                return false;
            };
            if !glob_match(want, actual, false) {
                return false;
            }
        }
    }
    true
}

fn match_http_fields(
    m: &RuleMatch,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
) -> bool {
    if let Some(want_host) = &m.host {
        let matched = if want_host.contains(':') {
            glob_match(want_host, host, true)
        } else {
            glob_match(want_host, host, true) || glob_match(want_host, strip_host_port(host), true)
        };
        if !matched {
            return false;
        }
    }
    if let Some(want_method) = &m.method
        && !method.eq_ignore_ascii_case(want_method)
    {
        return false;
    }
    if let Some(want_path) = &m.path
        && !glob_match(want_path, path, false)
    {
        return false;
    }
    for (want_name, want_val) in &m.header {
        let matched = headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(want_name) && glob_match(want_val, v, false));
        if !matched {
            return false;
        }
    }
    true
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((addr, _)) = rest.split_once(']') {
            return addr;
        }
        return host;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

pub(super) fn apply_body_replace(body: &[u8], replacements: &[ReplaceSpec]) -> Option<Vec<u8>> {
    if replacements.is_empty() || body.is_empty() {
        return None;
    }
    let Ok(initial) = std::str::from_utf8(body) else {
        return None;
    };
    let mut current = initial.to_string();
    let mut changed = false;
    for spec in replacements {
        if !current.contains(&spec.find) {
            continue;
        }
        if let std::borrow::Cow::Owned(next) =
            replace_bounded(&current, &spec.find, &spec.replace, MAX_MAP_LOCAL_BYTES)
            && next != current
        {
            current = next;
            changed = true;
        }
    }
    changed.then(|| current.into_bytes())
}

fn replace_bounded<'a>(
    input: &'a str,
    find: &str,
    replace: &str,
    max_bytes: usize,
) -> std::borrow::Cow<'a, str> {
    if find.is_empty() {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut cursor = 0usize;
    let max_iters = input.len().saturating_add(1);
    for _ in 0..max_iters {
        let Some(pos) = input[cursor..].find(find) else {
            let tail = &input[cursor..];
            if out.len().saturating_add(tail.len()) <= max_bytes {
                out.push_str(tail);
            } else {
                return std::borrow::Cow::Borrowed(input);
            }
            return std::borrow::Cow::Owned(out);
        };
        let chunk = &input[cursor..cursor + pos];
        if out
            .len()
            .saturating_add(chunk.len())
            .saturating_add(replace.len())
            > max_bytes
        {
            return std::borrow::Cow::Borrowed(input);
        }
        out.push_str(chunk);
        out.push_str(replace);
        cursor += pos + find.len();
    }
    std::borrow::Cow::Borrowed(input)
}
