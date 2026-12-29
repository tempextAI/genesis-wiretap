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
    let connector = console_assets_for(flags)?.map(|arc| (*arc).clone());
    let options = genesis_wiretap::tui::Options {
        follow: flags.has("follow"),
        replay_target: flags.get("replay-target"),
        look,
        once,
        connector,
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

struct TailLintState {
    evaluator: Option<genesis_wiretap::connectors::ConnectorEvaluator>,
    auto_catalog: Option<(
        genesis_wiretap::connectors::LookupRoots,
        Vec<genesis_wiretap::connectors::Connector>,
    )>,
    sample_events: Vec<WireEvent>,
    emitted: std::collections::BTreeSet<(u64, String)>,
}

impl TailLintState {
    fn from_flags(flags: &Flags) -> Result<Option<Self>, String> {
        use genesis_wiretap::connectors;
        let Some(raw) = flags.get("connector") else {
            return Ok(None);
        };
        let lookup = connectors::LookupRoots::resolve(flags.get("connectors-dir"));
        if raw == "auto" {
            let catalog = connectors::load_catalog(&lookup).map_err(|e| e.to_string())?;
            return Ok(Some(Self {
                evaluator: None,
                auto_catalog: Some((lookup, catalog)),
                sample_events: Vec::with_capacity(32),
                emitted: std::collections::BTreeSet::new(),
            }));
        }
        let assets =
            connectors::console_assets_in_catalog(&lookup, raw).map_err(|e| e.to_string())?;
        Ok(Some(Self {
            evaluator: Some(connectors::ConnectorEvaluator::new(assets)),
            auto_catalog: None,
            sample_events: Vec::new(),
            emitted: std::collections::BTreeSet::new(),
        }))
    }

    fn observe(
        &mut self,
        event: &WireEvent,
        color: bool,
        matched: bool,
    ) -> (Option<String>, Vec<String>) {
        use genesis_wiretap::connectors::{
            ConnectorEvaluator, LintSeverity, console_assets_in_catalog, detect_connectors,
        };
        let mut announcement = None;
        let mut just_activated_ex_id = None;
        if self.evaluator.is_none()
            && let Some((lookup, catalog)) = &self.auto_catalog
        {
            if self.sample_events.len() < 64 {
                self.sample_events.push(event.clone());
            }
            if let Some(best) = detect_connectors(&self.sample_events, catalog, &[])
                .into_iter()
                .find(|c| c.score >= 4)
                && let Ok(assets) = console_assets_in_catalog(lookup, &best.id)
            {
                let note = format!(
                    "connector auto-detected: {} ({})",
                    sanitize_terminal_text(&best.id),
                    sanitize_terminal_text(&best.reasons.join(", "))
                );
                announcement = Some(if color {
                    format!("      \x1b[36m[CONNECTOR] {note}\x1b[0m")
                } else {
                    format!("      [CONNECTOR] {note}")
                });
                let mut eval = ConnectorEvaluator::new(assets);
                let mut last_id = None;
                for prev in &self.sample_events {
                    last_id = eval.ingest(prev);
                }
                just_activated_ex_id = Some(last_id);
                self.evaluator = Some(eval);
                self.auto_catalog = None;
                self.sample_events = Vec::new();
            } else if self.sample_events.len() >= 64 {
                // Stop scanning after 64 unmatched events so long sessions do not re-scan forever.
                self.auto_catalog = None;
                self.sample_events = Vec::new();
            }
        }
        let Some(eval) = &mut self.evaluator else {
            return (announcement, Vec::new());
        };
        let findings = match just_activated_ex_id {
            Some(Some(ex_id)) => eval.findings_for_exchange(ex_id),
            Some(None) => Vec::new(),
            None => eval.observe(event),
        };
        if !matched {
            return (announcement, Vec::new());
        }
        let mut lines = Vec::with_capacity(findings.len());
        for finding in findings {
            if self.emitted.len() >= 16_384 {
                self.emitted = std::collections::BTreeSet::new();
            }
            if !self
                .emitted
                .insert((finding.exchange_id, finding.id.clone()))
            {
                continue;
            }
            let msg = sanitize_terminal_text(&finding.message);
            let id = sanitize_terminal_text(&finding.id);
            let tag = finding.severity.tag();
            if color {
                let code = match finding.severity {
                    LintSeverity::Bad => "\x1b[31m",
                    LintSeverity::Warn => "\x1b[33m",
                    LintSeverity::Info => "\x1b[36m",
                };
                lines.push(format!("      {code}[{tag}]\x1b[0m {id}: {msg}"));
            } else {
                lines.push(format!("      [{tag}] {id}: {msg}"));
            }
        }
        (announcement, lines)
    }
}

fn render_tail_pass_filtered_with_lint(
    lines: &[String],
    color: bool,
    filter: Option<&genesis_wiretap::inspect::FilterExpr>,
    context: &mut TailExchangeContext,
    mut lint: Option<&mut TailLintState>,
) -> (Vec<String>, usize) {
    let mut rendered = Vec::new();
    let mut bad_lines = 0usize;
    for line in lines {
        match serde_json::from_str::<WireEvent>(line) {
            Ok(event) => {
                context.observe(&event);
                let matched = filter.is_none_or(|expr| context.matches(&event, expr));
                if matched {
                    rendered.push(format_tail_event_with_context(&event, color, Some(context)));
                }
                if let Some(lint_state) = lint.as_deref_mut() {
                    let (announcement, diag_lines) = lint_state.observe(&event, color, matched);
                    if let Some(note) = announcement {
                        rendered.push(note);
                    }
                    rendered.extend(diag_lines);
                }
            }
            Err(_) => bad_lines = bad_lines.saturating_add(1),
        }
    }
    (rendered, bad_lines)
}

#[cfg(test)]
fn render_tail_pass_filtered(
    lines: &[String],
    color: bool,
    filter: Option<&genesis_wiretap::inspect::FilterExpr>,
    context: &mut TailExchangeContext,
) -> (Vec<String>, usize) {
    render_tail_pass_filtered_with_lint(lines, color, filter, context, None)
}

/// Terminal tail: one-line-per-event rendering; --follow streams.
pub(super) async fn run_tail(flags: Flags) -> Result<(), String> {
    let filter = flags
        .get("filter")
        .map(genesis_wiretap::inspect::FilterExpr::parse_strict)
        .transpose()?;
    let mut lint_state = TailLintState::from_flags(&flags)?;
    let path = flags.require("log")?.to_string();
    let follow = flags.has("follow");
    let color = tail_color_enabled();
    let mut reader = genesis_wiretap::tail::LineReader::new(&path);
    let mut context = TailExchangeContext::default();
    let mut bad_lines = 0usize;
    loop {
        let pass = reader.pass()?;
        let (rendered, skipped) = render_tail_pass_filtered_with_lint(
            &pass.lines,
            color,
            filter.as_ref(),
            &mut context,
            lint_state.as_mut(),
        );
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
#[path = "view_tests.rs"]
mod tests;
