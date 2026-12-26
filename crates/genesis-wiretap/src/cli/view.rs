//! Terminal views of a capture.

use super::*;

pub(super) fn inspect(flags: Flags, interactive: bool) -> Result<(), String> {
    use genesis_wiretap::inspect::{Source, write_api, write_openapi};
    use std::io::Write;
    #[cfg(not(feature = "tui"))]
    if interactive {
        return Err(
            "tui mode requires building with --features tui; use `console`, `workbench`, or `tail` instead"
                .to_string(),
        );
    }
    let mode = if interactive { "tui" } else { "api" };
    flags.validate_paths(mode, mode_flags(mode).unwrap_or_default(), &[])?;
    #[cfg(feature = "tui")]
    let display = interactive.then(|| checked(display(&flags)));
    let source = match (flags.get("log"), flags.get("tshark"), flags.get("demo")) {
        (Some(path), None, None) => Source::Log(path.to_owned()),
        (None, Some(path), None) => Source::Tshark(path.to_owned()),
        (None, None, Some("opencode")) => Source::OpenCode,
        (None, None, Some("mcp")) => Source::Mcp,
        (None, None, Some("acp")) => Source::Acp,
        #[cfg(feature = "tui")]
        (None, None, None)
            if interactive && !flags.has("follow") && !flags.has("replay-target") =>
        {
            return open(None, &flags, display);
        }
        _ => {
            return Err(format!(
                "{mode} requires exactly one of --log FILE, --demo opencode|mcp|acp, --tshark FILE"
            ));
        }
    };
    let follow = flags.has("follow");
    if follow && (!interactive || !matches!(source, Source::Log(_))) {
        return Err("--follow requires tui --log FILE".into());
    }
    #[cfg(feature = "tui")]
    if interactive {
        return open(Some(source), &flags, display);
    }
    let mut out = std::io::stdout().lock();
    match flags.get("format") {
        None | Some("json") => write_api(source, &mut out),
        Some("openapi") => write_openapi(source, &mut out),
        _ => return Err("--format must be json or openapi".into()),
    }
    .and_then(|()| writeln!(out))
    .map_err(|e| e.to_string())
}

#[cfg(feature = "tui")]
type Display = (genesis_wiretap::tui::Look, Option<(u32, u32)>);

/// A flag wins over the environment. The size only applies to `--once`.
#[cfg(feature = "tui")]
fn display(flags: &Flags) -> Result<Display, String> {
    let mut look = genesis_wiretap::tui::Look::from_env();
    if let Some(name) = flags.get("theme") {
        look.choose(
            genesis_wiretap::tui::parse_theme(name)
                .ok_or("--theme must be genesis-dark or genesis-light")?,
        );
    }
    look.no_color |= flags.has("no-color");
    look.no_unicode |= flags.has("no-unicode");
    let size = |name, default, limits: std::ops::RangeInclusive<u32>| match flags.get(name) {
        None => Ok(default),
        Some(_) if !flags.has("once") => Err(format!("--{name} requires --once")),
        Some(value) => value
            .parse()
            .ok()
            .filter(|n| limits.contains(n))
            .ok_or_else(|| format!("--{name} must be {} to {}", limits.start(), limits.end())),
    };
    let frame = (size("width", 80, 24..=240)?, size("height", 24, 6..=96)?);
    if flags.has("once") && (flags.has("follow") || flags.has("replay-target")) {
        return Err("--once prints one frame. Remove --follow and --replay-target".into());
    }
    Ok((look, flags.has("once").then_some(frame)))
}

#[cfg(feature = "tui")]
fn open(
    source: Option<genesis_wiretap::inspect::Source>,
    flags: &Flags,
    display: Option<Display>,
) -> Result<(), String> {
    let (look, once) = display.unwrap_or_default();
    let options = genesis_wiretap::tui::Options {
        follow: flags.has("follow"),
        replay_target: flags.get("replay-target"),
        look,
        once,
    };
    genesis_wiretap::tui::open(source, options).map_err(|e| e.to_string())
}

fn color_enabled_for(no_color: Option<&std::ffi::OsStr>, is_tty: bool) -> bool {
    let disabled = no_color.is_some_and(|value| !value.is_empty());
    !disabled && is_tty
}

fn tail_color_enabled() -> bool {
    use std::io::IsTerminal;
    let no_color = std::env::var_os("NO_COLOR");
    color_enabled_for(no_color.as_deref(), std::io::stdout().is_terminal())
}

fn is_unsafe_terminal_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{0080}'..='\u{009f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_terminal_text(text: &str) -> String {
    text.chars()
        .map(|ch| if is_unsafe_terminal_char(ch) { ' ' } else { ch })
        .collect()
}

#[cfg(test)]
fn format_tail_event(event: &WireEvent, color: bool) -> String {
    format_tail_event_with_context(event, color, None)
}

fn format_tail_event_with_context(
    event: &WireEvent,
    color: bool,
    context: Option<&TailExchangeContext>,
) -> String {
    match event {
        WireEvent::Request { .. } => format_tail_request(event, color, context),
        WireEvent::Response { .. } => format_tail_response(event, color, context),
        WireEvent::Verdict {
            seq,
            outcome,
            reasons,
            ..
        } => {
            let (mark, code) = if outcome == "identical" {
                ("✓", "\x1b[32m")
            } else {
                ("✗", "\x1b[31m")
            };
            let outcome = sanitize_terminal_text(outcome);
            let reasons = sanitize_terminal_text(&reasons.join("; "));
            if color {
                format!("\x1b[2m{seq:>5}\x1b[0m {code}{mark} {outcome}\x1b[0m {reasons}")
            } else {
                format!("{seq:>5} {mark} {outcome} {reasons}")
            }
        }
        WireEvent::WsFrame { .. } => format_tail_ws_frame(event, color),
        WireEvent::Note { seq, text, .. } => {
            let text = sanitize_terminal_text(text);
            if color {
                format!("\x1b[2m{seq:>5}\x1b[0m \x1b[2m· {text}\x1b[0m")
            } else {
                format!("{seq:>5} · {text}")
            }
        }
    }
}

fn format_tail_request(
    event: &WireEvent,
    color: bool,
    context: Option<&TailExchangeContext>,
) -> String {
    use genesis_wiretap::inspect::{graphql, grpc, is_http2_version};
    let WireEvent::Request {
        seq,
        id,
        method,
        path,
        headers,
        raw_headers,
        http_version,
        body,
        body_base64,
        ..
    } = event
    else {
        return String::new();
    };
    let h2 = if is_http2_version(http_version.as_deref()) {
        "H2 "
    } else {
        ""
    };
    let paired = context.and_then(|ctx| ctx.requests.get(id));
    let local_gql;
    let gql = match paired {
        Some(info) => info.graphql.as_ref(),
        None => {
            local_gql = graphql::inspect_request(method, path, headers, body.as_deref());
            local_gql.as_ref()
        }
    };
    let local_grpc;
    let grpc_info = match paired {
        Some(info) => info.grpc.as_ref(),
        None => {
            local_grpc = grpc::inspect_request(
                path,
                grpc::GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                },
            );
            local_grpc.as_ref()
        }
    };
    let line = if let Some(info) = gql {
        format!("{h2}{}", sanitize_terminal_text(&info.summary()))
    } else if let Some(info) = grpc_info {
        format!("{h2}gRPC {}", sanitize_terminal_text(&info.path_display()))
    } else {
        let method = sanitize_terminal_text(method);
        let path = sanitize_terminal_text(path);
        format!("{h2}{method} {path}")
    };
    if color {
        format!("\x1b[2m{seq:>5}\x1b[0m \x1b[1m→ {line}\x1b[0m")
    } else {
        format!("{seq:>5} → {line}")
    }
}

fn format_tail_response(
    event: &WireEvent,
    color: bool,
    context: Option<&TailExchangeContext>,
) -> String {
    use genesis_wiretap::inspect::is_http2_version;
    let WireEvent::Response {
        seq,
        id,
        status,
        http_version,
        ms,
        body,
        streamed,
        ..
    } = event
    else {
        return String::new();
    };
    let paired = context.and_then(|ctx| ctx.requests.get(id));
    let is_h2 = is_http2_version(http_version.as_deref()) || paired.is_some_and(|info| info.is_h2);
    let h2 = if is_h2 { "H2 " } else { "" };
    let proto_err = paired.is_some_and(TailRequestInfo::has_protocol_error);
    let summary = if let Some(info) = paired.and_then(|p| p.grpc.as_ref()) {
        sanitize_terminal_text(&info.summary())
    } else if let Some(info) = paired.and_then(|p| p.graphql.as_ref()) {
        sanitize_terminal_text(&info.summary())
    } else {
        let preview = body
            .as_deref()
            .unwrap_or(if *streamed { "(stream)" } else { "" });
        let preview: String = preview.chars().take(100).collect();
        sanitize_terminal_text(&preview)
    };
    if color {
        let code = if proto_err {
            "\x1b[31m"
        } else {
            match status {
                200..=299 => "\x1b[32m",
                400..=499 => "\x1b[33m",
                _ => "\x1b[31m",
            }
        };
        format!(
            "\x1b[2m{seq:>5}\x1b[0m {code}« {h2}{status}\x1b[0m {summary} \x1b[2m{ms:.1} ms\x1b[0m"
        )
    } else {
        format!("{seq:>5} « {h2}{status} {summary} {ms:.1} ms")
    }
}

fn format_tail_ws_frame(event: &WireEvent, color: bool) -> String {
    let WireEvent::WsFrame {
        seq,
        side,
        opcode,
        len,
        body,
        close_code,
        ..
    } = event
    else {
        return String::new();
    };
    let arrow = if side == "client" { "→" } else { "←" };
    let opcode = sanitize_terminal_text(opcode);
    let preview = sanitize_terminal_text(body.as_deref().unwrap_or(""));
    let detail = match (close_code, preview.is_empty()) {
        (Some(code), true) => format!("close {code} ({len} B)"),
        (Some(code), false) => format!("close {code} ({len} B) {preview}"),
        (None, true) => format!("({len} B)"),
        (None, false) => format!("({len} B) {preview}"),
    };
    if color {
        format!("\x1b[2m{seq:>5}\x1b[0m \x1b[36m{arrow} WS {opcode}\x1b[0m {detail}")
    } else {
        format!("{seq:>5} {arrow} WS {opcode} {detail}")
    }
}

#[cfg(test)]
fn render_tail_pass(lines: &[String], color: bool) -> (Vec<String>, usize) {
    let mut context = TailExchangeContext::default();
    render_tail_pass_filtered(lines, color, None, &mut context)
}

const MAX_TAIL_CONTEXT: usize = 16_384;

struct TailRequestInfo {
    method: String,
    path: String,
    proto: &'static str,
    is_h2: bool,
    is_ws: bool,
    graphql: Option<genesis_wiretap::inspect::GraphQlInfo>,
    grpc: Option<genesis_wiretap::inspect::GrpcInfo>,
}

impl TailRequestInfo {
    fn extra_protos(&self) -> [&'static str; 3] {
        genesis_wiretap::inspect::collect_extra_protos(
            self.is_h2,
            self.graphql.is_some(),
            self.grpc.is_some(),
            self.is_ws,
        )
    }

    fn has_protocol_error(&self) -> bool {
        self.graphql
            .as_ref()
            .is_some_and(genesis_wiretap::inspect::GraphQlInfo::has_errors)
            || self
                .grpc
                .as_ref()
                .is_some_and(genesis_wiretap::inspect::GrpcInfo::has_error)
    }
}

#[derive(Default)]
struct TailExchangeContext {
    requests: BTreeMap<u64, TailRequestInfo>,
    order: std::collections::VecDeque<u64>,
}

impl TailExchangeContext {
    fn observe(&mut self, event: &WireEvent) {
        use genesis_wiretap::inspect::{graphql, grpc, is_http2_version, proto_for_method};

        match event {
            WireEvent::Request {
                id,
                method,
                path,
                headers,
                raw_headers,
                http_version,
                body,
                body_base64,
                ..
            } => {
                let proto = proto_for_method(method);
                let is_h2 = is_http2_version(http_version.as_deref());
                let gql = if proto == "http" {
                    graphql::inspect_request(method, path, headers, body.as_deref())
                } else {
                    None
                };
                let grpc_info = if proto == "http" {
                    grpc::inspect_request(
                        path,
                        grpc::GrpcMessage {
                            headers,
                            raw_headers: raw_headers.as_deref(),
                            body: body.as_deref(),
                            body_base64: body_base64.as_deref(),
                        },
                    )
                } else {
                    None
                };
                let entry = TailRequestInfo {
                    method: method.clone(),
                    path: path.clone(),
                    proto,
                    is_h2,
                    is_ws: false,
                    graphql: gql,
                    grpc: grpc_info,
                };
                if self.requests.insert(*id, entry).is_none() {
                    self.order.push_back(*id);
                    if self.order.len() > MAX_TAIL_CONTEXT
                        && let Some(evicted) = self.order.pop_front()
                    {
                        self.requests.remove(&evicted);
                    }
                }
            }
            WireEvent::Response {
                id,
                status,
                headers,
                raw_headers,
                http_version,
                body,
                body_base64,
                ..
            } => {
                if let Some(info) = self.requests.get_mut(id) {
                    info.is_h2 |= is_http2_version(http_version.as_deref());
                    info.is_ws |= *status == 101;
                    if let Some(gql) = &mut info.graphql {
                        graphql::apply_response(gql, body.as_deref());
                    }
                    let resp_msg = grpc::GrpcMessage {
                        headers,
                        raw_headers: raw_headers.as_deref(),
                        body: body.as_deref(),
                        body_base64: body_base64.as_deref(),
                    };
                    if let Some(grpc_info) = &mut info.grpc {
                        grpc::apply_response(grpc_info, resp_msg);
                    } else if info.proto == "http" {
                        let empty_headers = BTreeMap::new();
                        let empty_req = grpc::GrpcMessage {
                            headers: &empty_headers,
                            raw_headers: None,
                            body: None,
                            body_base64: None,
                        };
                        info.grpc = grpc::inspect_exchange(&info.path, empty_req, Some(resp_msg));
                    }
                }
            }
            WireEvent::WsFrame { id, .. } => {
                if let Some(info) = self.requests.get_mut(id) {
                    info.is_ws = true;
                }
            }
            WireEvent::Verdict { .. } | WireEvent::Note { .. } => {}
        }
    }

    fn matches(&self, event: &WireEvent, filter: &genesis_wiretap::inspect::FilterExpr) -> bool {
        use genesis_wiretap::inspect::{
            FilterSubject, collect_extra_protos, grpc, is_http2_version, proto_for_method,
        };
        if filter.is_empty() {
            return true;
        }
        match event {
            WireEvent::Request {
                id,
                method,
                path,
                http_version,
                body,
                side,
                ..
            } => {
                let paired = self.requests.get(id);
                let extra_protos = paired.map_or_else(
                    || {
                        collect_extra_protos(
                            is_http2_version(http_version.as_deref()),
                            false,
                            false,
                            false,
                        )
                    },
                    TailRequestInfo::extra_protos,
                );
                let subject = FilterSubject {
                    event_kind: "request",
                    id: Some(*id),
                    method: Some(method.as_str()),
                    path: Some(path.as_str()),
                    status: None,
                    ms: None,
                    proto: proto_for_method(method),
                    extra_protos,
                    side: Some(side.as_str()),
                    has_error: false,
                    streamed: false,
                    has_body: body.as_deref().is_some_and(|b| !b.is_empty()),
                    text: paired.and_then(|p| p.graphql.as_ref()?.operation_name.as_deref()),
                };
                filter.matches(&subject)
            }
            WireEvent::Response {
                id,
                side,
                status,
                http_version,
                body,
                ms,
                streamed,
                ..
            } => {
                let paired = self.requests.get(id);
                let is_stdio = matches!(side.as_str(), "stdin" | "stdout" | "stdio")
                    || paired.is_some_and(|info| info.proto != "http");
                let proto =
                    paired.map_or(if is_stdio { "json" } else { "http" }, |info| info.proto);
                let extra_protos = paired.map_or_else(
                    || {
                        collect_extra_protos(
                            is_http2_version(http_version.as_deref()),
                            false,
                            false,
                            *status == 101,
                        )
                    },
                    TailRequestInfo::extra_protos,
                );
                let meta_text = paired.and_then(|p| {
                    p.graphql
                        .as_ref()
                        .and_then(|g| g.operation_name.as_deref())
                        .or_else(|| {
                            p.grpc
                                .as_ref()
                                .and_then(|g| g.grpc_status)
                                .map(grpc::grpc_status_name)
                        })
                });
                let subject = FilterSubject {
                    event_kind: "response",
                    id: Some(*id),
                    method: paired.map(|info| info.method.as_str()),
                    path: paired.map(|info| info.path.as_str()),
                    status: (!is_stdio).then_some(*status),
                    ms: (!is_stdio).then_some(*ms),
                    proto,
                    extra_protos,
                    side: Some(side.as_str()),
                    has_error: *status >= 400
                        || paired.is_some_and(TailRequestInfo::has_protocol_error),
                    streamed: *streamed,
                    has_body: body.as_deref().is_some_and(|b| !b.is_empty()),
                    text: meta_text,
                };
                filter.matches(&subject)
            }
            WireEvent::Verdict {
                id,
                outcome,
                reasons,
                ..
            } => {
                let paired = self.requests.get(id);
                let combined = if reasons.is_empty() {
                    outcome.clone()
                } else {
                    format!("{outcome} {}", reasons.join(" "))
                };
                let subject = FilterSubject {
                    event_kind: "verdict",
                    id: Some(*id),
                    method: paired.map(|info| info.method.as_str()),
                    path: paired.map(|info| info.path.as_str()),
                    status: None,
                    ms: None,
                    proto: "verdict",
                    extra_protos: [""; 3],
                    side: None,
                    has_error: outcome != "identical",
                    streamed: false,
                    has_body: false,
                    text: Some(combined.as_str()),
                };
                filter.matches(&subject)
            }
            WireEvent::WsFrame {
                id,
                side,
                opcode,
                body,
                ..
            } => {
                let subject = FilterSubject {
                    event_kind: "ws_frame",
                    id: Some(*id),
                    method: None,
                    path: None,
                    status: None,
                    ms: None,
                    proto: "ws",
                    extra_protos: [""; 3],
                    side: Some(side.as_str()),
                    has_error: false,
                    streamed: true,
                    has_body: body.as_deref().is_some_and(|value| !value.is_empty()),
                    text: body.as_deref().or(Some(opcode.as_str())),
                };
                filter.matches(&subject)
            }
            WireEvent::Note { text, .. } => {
                let subject = FilterSubject {
                    event_kind: "note",
                    id: None,
                    method: None,
                    path: None,
                    status: None,
                    ms: None,
                    proto: "note",
                    extra_protos: [""; 3],
                    side: None,
                    has_error: false,
                    streamed: false,
                    has_body: false,
                    text: Some(text.as_str()),
                };
                filter.matches(&subject)
            }
        }
    }
}

fn render_tail_pass_filtered(
    lines: &[String],
    color: bool,
    filter: Option<&genesis_wiretap::inspect::FilterExpr>,
    context: &mut TailExchangeContext,
) -> (Vec<String>, usize) {
    let mut rendered = Vec::new();
    let mut bad_lines = 0usize;
    for line in lines {
        match serde_json::from_str::<WireEvent>(line) {
            Ok(event) => {
                context.observe(&event);
                if filter.is_none_or(|expr| context.matches(&event, expr)) {
                    rendered.push(format_tail_event_with_context(&event, color, Some(context)));
                }
            }
            Err(_) => bad_lines = bad_lines.saturating_add(1),
        }
    }
    (rendered, bad_lines)
}

/// Terminal tail: one-line-per-event rendering; --follow streams.
pub(super) async fn run_tail(flags: Flags) -> Result<(), String> {
    let filter = flags
        .get("filter")
        .map(genesis_wiretap::inspect::FilterExpr::parse_strict)
        .transpose()?;
    let path = flags.require("log")?.to_string();
    let follow = flags.has("follow");
    let color = tail_color_enabled();
    let mut reader = genesis_wiretap::tail::LineReader::new(&path);
    let mut context = TailExchangeContext::default();
    let mut bad_lines = 0usize;
    loop {
        let pass = reader.pass()?;
        let (rendered, skipped) =
            render_tail_pass_filtered(&pass.lines, color, filter.as_ref(), &mut context);
        bad_lines = bad_lines.saturating_add(skipped);
        for line in rendered {
            println!("{line}");
        }
        if pass.more {
            continue;
        }
        if bad_lines > 0 {
            let unit = if bad_lines == 1 { "line" } else { "lines" };
            eprintln!("genesis-wiretap: skipped {bad_lines} malformed JSONL {unit}");
            bad_lines = 0;
        }
        if !follow {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[cfg(not(feature = "tui"))]
    #[test]
    fn tui_mode_explains_missing_feature_when_disabled() -> Result<(), String> {
        let error = inspect(Flags::parse(&[])?, true)
            .err()
            .ok_or_else(|| "tui must fail without tui feature".to_string())?;
        assert_eq!(
            error,
            "tui mode requires building with --features tui; use `console`, `workbench`, or `tail` instead"
        );
        Ok(())
    }

    #[test]
    fn sanitize_terminal_text_neutralizes_controls_c1_and_bidi_overrides() {
        let input = "ok\x1b[31mred\x07\r\nforged\u{0080}\u{009b}2J\u{009f}\u{202e}rtl\u{2066}iso\u{2069}café";
        let clean = sanitize_terminal_text(input);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.chars().any(is_unsafe_terminal_char));
        assert!(clean.contains("ok"));
        assert!(clean.contains("café"));
        assert_eq!(
            sanitize_terminal_text("GET /v1/café?ok=1"),
            "GET /v1/café?ok=1"
        );
    }

    #[test]
    fn tail_rendering_respects_no_color_sanitizes_fields_and_counts_bad_lines() -> Result<(), String>
    {
        assert!(!color_enabled_for(None, false));
        assert!(color_enabled_for(None, true));
        assert!(color_enabled_for(Some(OsStr::new("")), true));
        assert!(!color_enabled_for(Some(OsStr::new("1")), true));

        let events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 1,
                method: "GET\x1b[31m".to_string(),
                path: "/p\nforged\u{202e}".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 1,
                id: 1,
                side: "server".to_string(),
                status: 200,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("hi\x1b]0;title\x07\u{009b}31m".to_string()),
                ms: 1.5,
                streamed: false,
            },
            WireEvent::Verdict {
                seq: 3,
                t: 2,
                id: 1,
                outcome: "diverged\x1b[1m".to_string(),
                reasons: vec!["bad\nline\u{2066}".to_string()],
            },
            WireEvent::Note {
                seq: 4,
                t: 3,
                text: "note\x1b[2J\r\nfake".to_string(),
            },
        ];

        for event in &events {
            let plain = format_tail_event(event, false);
            assert!(
                !plain.contains('\x1b'),
                "plain output emitted ANSI: {plain:?}"
            );
            assert!(!plain.contains('\n'), "output forged newline: {plain:?}");
            assert!(!plain.chars().any(is_unsafe_terminal_char), "{plain:?}");

            let colored = format_tail_event(event, true);
            assert!(colored.contains('\x1b'), "colored output omitted ANSI");
            assert!(
                !colored.contains('\n'),
                "colored output forged newline: {colored:?}"
            );
        }

        let lines = vec![
            serde_json::to_string(&events[0]).map_err(|error| error.to_string())?,
            "{not valid json".to_string(),
            serde_json::to_string(&events[3]).map_err(|error| error.to_string())?,
            "{\"ev\":".to_string(),
        ];
        let (rendered, skipped) = render_tail_pass(&lines, false);
        assert_eq!(rendered.len(), 2);
        assert_eq!(skipped, 2);
        assert!(!rendered[0].contains('\x1b'));
        assert!(!rendered[1].contains('\x1b'));
        Ok(())
    }

    #[tokio::test]
    async fn tail_filter_validates_strictly_before_opening_log() -> Result<(), String> {
        let flags = Flags::parse(&[
            "--log".to_string(),
            "/nonexistent/wiretap-tail-should-not-open.jsonl".to_string(),
            "--filter".to_string(),
            "ms>abc".to_string(),
        ])?;
        let error = run_tail(flags)
            .await
            .err()
            .ok_or_else(|| "invalid --filter must fail".to_string())?;
        assert!(error.contains("invalid ms value"), "{error}");
        Ok(())
    }

    #[test]
    fn tail_filter_evaluates_structured_queries_with_request_context() -> Result<(), String> {
        let events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 10,
                method: "POST".to_string(),
                path: "/api/orders".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("{}".to_string()),
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 5,
                id: 10,
                side: "upstream".to_string(),
                status: 502,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("bad gateway".to_string()),
                ms: 120.0,
                streamed: false,
            },
            WireEvent::Request {
                seq: 3,
                t: 10,
                id: 11,
                method: "GET".to_string(),
                path: "/health".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 4,
                t: 11,
                id: 11,
                side: "upstream".to_string(),
                status: 200,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                ms: 1.0,
                streamed: false,
            },
            WireEvent::Note {
                seq: 5,
                t: 12,
                text: "startup note".to_string(),
            },
        ];
        let lines: Vec<String> = events
            .iter()
            .map(|event| serde_json::to_string(event).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;

        let expr = genesis_wiretap::inspect::FilterExpr::parse_strict(
            "method:POST path:/api/* status>=500",
        )?;
        let mut ctx = TailExchangeContext::default();
        let (rendered, skipped) = render_tail_pass_filtered(&lines, false, Some(&expr), &mut ctx);
        assert_eq!(skipped, 0);
        assert_eq!(rendered.len(), 1);
        assert!(rendered[0].contains("502"), "{}", rendered[0]);

        let no_notes = genesis_wiretap::inspect::FilterExpr::parse_strict("-kind:note")?;
        let mut ctx2 = TailExchangeContext::default();
        let (rendered_no_notes, _) =
            render_tail_pass_filtered(&lines, false, Some(&no_notes), &mut ctx2);
        assert_eq!(rendered_no_notes.len(), 4);
        Ok(())
    }

    #[test]
    fn tail_renders_and_filters_graphql_grpc_h2_and_ws_events() -> Result<(), String> {
        let events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 1,
                method: "POST".to_string(),
                path: "/graphql".to_string(),
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                raw_headers: None,
                http_version: Some("HTTP/2.0".to_string()),
                body_base64: None,
                body: Some(
                    r#"{"operationName":"GetUser","query":"query GetUser { user { id } }"}"#
                        .to_string(),
                ),
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 2,
                id: 1,
                side: "upstream".to_string(),
                status: 200,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: Some("HTTP/2.0".to_string()),
                body_base64: None,
                body: Some(r#"{"errors":[{"message":"forbidden"}]}"#.to_string()),
                ms: 2.0,
                streamed: false,
            },
            WireEvent::Request {
                seq: 3,
                t: 5,
                id: 2,
                method: "POST".to_string(),
                path: "/acme.Users/GetUser".to_string(),
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/grpc".to_string(),
                )]),
                raw_headers: None,
                http_version: Some("HTTP/2.0".to_string()),
                body_base64: None,
                body: None,
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 4,
                t: 6,
                id: 2,
                side: "upstream".to_string(),
                status: 200,
                headers: BTreeMap::from([
                    ("content-type".to_string(), "application/grpc".to_string()),
                    ("grpc-status".to_string(), "7".to_string()),
                ]),
                raw_headers: None,
                http_version: Some("HTTP/2.0".to_string()),
                body_base64: None,
                body: None,
                ms: 1.0,
                streamed: false,
            },
            WireEvent::WsFrame {
                seq: 5,
                t: 7,
                id: 3,
                frame_index: 0,
                side: "client".to_string(),
                opcode: "text".to_string(),
                masked: true,
                len: 4,
                body: Some("ping".to_string()),
                close_code: None,
            },
            WireEvent::WsFrame {
                seq: 6,
                t: 8,
                id: 3,
                frame_index: 1,
                side: "server".to_string(),
                opcode: "binary".to_string(),
                masked: false,
                len: 2,
                body: None,
                close_code: None,
            },
        ];
        let lines: Vec<String> = events
            .iter()
            .map(|event| serde_json::to_string(event).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;

        let (all, skipped) = render_tail_pass(&lines, false);
        assert_eq!(skipped, 0);
        assert_eq!(all.len(), 6);
        assert!(all[0].contains("H2 GQL query GetUser"), "{}", all[0]);
        assert!(
            all[1].contains("H2 200") && all[1].contains("[1 err]"),
            "{}",
            all[1]
        );
        assert!(
            all[3].contains("/acme.Users/GetUser [PERMISSION_DENIED]"),
            "{}",
            all[3]
        );
        assert!(all[4].contains("→ WS text (4 B) ping"), "{}", all[4]);
        assert!(all[5].contains("← WS binary (2 B)"), "{}", all[5]);

        let grpc_err = genesis_wiretap::inspect::FilterExpr::parse_strict("proto:grpc has:error")?;
        let mut ctx = TailExchangeContext::default();
        let (filtered, _) = render_tail_pass_filtered(&lines, false, Some(&grpc_err), &mut ctx);
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].contains("PERMISSION_DENIED"), "{}", filtered[0]);

        let gql_filter =
            genesis_wiretap::inspect::FilterExpr::parse_strict("proto:graphql proto:h2")?;
        let mut ctx_gql = TailExchangeContext::default();
        let (filtered_gql, _) =
            render_tail_pass_filtered(&lines, false, Some(&gql_filter), &mut ctx_gql);
        assert_eq!(filtered_gql.len(), 2);

        let ws_filter = genesis_wiretap::inspect::FilterExpr::parse_strict("proto:ws")?;
        let mut ctx_ws = TailExchangeContext::default();
        let (filtered_ws, _) =
            render_tail_pass_filtered(&lines, false, Some(&ws_filter), &mut ctx_ws);
        assert_eq!(filtered_ws.len(), 2);
        Ok(())
    }
}
