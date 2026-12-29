//! Privacy-safe Mermaid sequence diagram and SVG exporter (`export --format mermaid-svg`).
//!
//! When the optional `scene-export` feature is enabled, renders Mermaid source
//! directly to standalone SVG through `genesis-diagram` (pure Rust, zero
//! browser/Node dependencies). Without `scene-export` (`--no-default-features`
//! or clean-room public builds), emits a clean self-contained pure-Rust SVG
//! sequence and latency diagram directly.
//!
//! Privacy contract: query strings, URL fragments, URL userinfo, raw request
//! and response headers, and raw bodies are never emitted.

use std::collections::BTreeMap;

use super::{PairedExchange, exchange_matches, header_value_ci, is_http_method, primary_response};
use crate::inspect::{FilterExpr, graphql, grpc, proto_for_method};
use crate::log::WireEvent;
use crate::provider_streams::{StreamSummary, sanitize_label, split_host_and_path};

/// Maximum exchanges rendered into one Mermaid sequence SVG.
pub(super) const MAX_MERMAID_EXCHANGES: usize = 64;
/// Maximum unique peer participants drawn as swimlanes.
const MAX_PARTICIPANTS: usize = 16;

#[derive(Clone, Debug)]
pub(super) struct SequenceRow {
    pub(super) session_idx: usize,
    pub(super) id: u64,
    pub(super) peer_id: String,
    pub(super) peer_label: String,
    pub(super) request_label: String,
    pub(super) response_label: Option<String>,
    pub(super) is_error: bool,
    pub(super) latency_ms: Option<f64>,
}

fn append_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(buf, args).is_err() {
        buf.push_str("<fmt-error>");
    }
}

/// Sanitize a string for safe inclusion inside a Mermaid sequence label
/// (stripping newlines, Unicode line terminators, Mermaid directive/comment
/// delimiters `%%{`, `}`, `#`, `;`, `:`, arrows, and control bytes).
fn sanitize_mermaid_text(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_label(raw, max_chars);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            ';' | ':' | '#' | '%' | '{' | '}' | '<' | '>' | '"' | '\\' | '\u{2028}'
            | '\u{2029}' => out.push(' '),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    let collapsed: Vec<&str> = out.split_whitespace().collect();
    collapsed.join(" ")
}

fn participant_ident(index: usize) -> String {
    format!("P{index}")
}

pub(super) fn collect_sequence_rows(
    exchanges: &[PairedExchange],
    streams_by_session: &BTreeMap<(usize, u64), StreamSummary>,
    filter: Option<&FilterExpr>,
    limit: usize,
) -> (Vec<(String, String)>, Vec<SequenceRow>) {
    let mut participants: Vec<(String, String)> = Vec::with_capacity(MAX_PARTICIPANTS.min(8));
    let mut peer_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut rows: Vec<SequenceRow> = Vec::with_capacity(exchanges.len().min(limit));

    for exchange in exchanges {
        if rows.len() >= limit {
            break;
        }
        let WireEvent::Request {
            id,
            method,
            path,
            headers,
            raw_headers,
            body,
            body_base64,
            side,
            ..
        } = &exchange.req
        else {
            continue;
        };
        if let Some(expr) = filter
            && !exchange_matches(exchange, expr)
        {
            continue;
        }

        let proto = proto_for_method(method);
        let is_http = is_http_method(method) && proto == "http";
        let is_stdio = !is_http || matches!(side.as_str(), "stdin" | "stdout" | "stdio");
        let resp = primary_response(exchange);
        let stream = streams_by_session.get(&(exchange.session_idx, *id));

        let (resp_status, resp_ms, resp_body, resp_grpc_msg) = match resp {
            Some(WireEvent::Response {
                status,
                ms,
                headers,
                raw_headers,
                body,
                body_base64,
                ..
            }) => (
                Some(*status),
                Some(*ms),
                body.as_deref(),
                Some(grpc::GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                }),
            ),
            _ => (None, None, None, None),
        };

        let host_hdr = header_value_ci(headers, raw_headers, "host");
        let (peer_label_raw, clean_path) = if is_stdio {
            let label = format!("{} stdio", proto.to_ascii_uppercase());
            let clean = if path.contains("://")
                || path.starts_with("//")
                || (!path.starts_with('/') && path.contains('@'))
            {
                let (_, stripped) = split_host_and_path(path, None);
                sanitize_label(&stripped, 120)
            } else {
                let base = path.split(['?', '#']).next().unwrap_or(path);
                sanitize_label(base, 120)
            };
            (label, clean)
        } else {
            let (host, clean) = split_host_and_path(path, host_hdr);
            let label = if let Some(s) = stream {
                format!(
                    "{} ({})",
                    s.provider.as_str(),
                    if host.is_empty() { "upstream" } else { &host }
                )
            } else if host.is_empty() {
                "upstream".to_string()
            } else {
                host
            };
            (label, clean)
        };

        let peer_label = sanitize_mermaid_text(&peer_label_raw, 48);
        let peer_label = if peer_label.is_empty() {
            "upstream".to_string()
        } else {
            peer_label
        };

        let peer_id = if let Some(existing) = peer_ids.get(&peer_label) {
            existing.clone()
        } else if participants.len() < MAX_PARTICIPANTS.saturating_sub(1) {
            let pid = participant_ident(participants.len() + 1);
            participants.push((pid.clone(), peer_label.clone()));
            peer_ids.insert(peer_label.clone(), pid.clone());
            pid
        } else {
            let other_key = "other".to_string();
            if let Some(existing) = peer_ids.get(&other_key) {
                existing.clone()
            } else {
                let pid = "POther".to_string();
                participants.push((pid.clone(), "other".to_string()));
                peer_ids.insert(other_key, pid.clone());
                pid
            }
        };

        let mut gql = if !is_stdio {
            graphql::inspect_request(method, &clean_path, headers, body.as_deref())
        } else {
            None
        };
        if let Some(info) = &mut gql {
            graphql::apply_response(info, resp_body);
        }
        let grpc_info = if !is_stdio {
            grpc::inspect_exchange(
                &clean_path,
                grpc::GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                },
                resp_grpc_msg,
            )
        } else {
            None
        };

        let req_label_raw = if let Some(info) = &gql {
            info.summary()
        } else if let Some(info) = &grpc_info {
            format!("gRPC {}", info.path_display())
        } else {
            format!("{} {}", sanitize_label(method, 24), clean_path)
        };
        let request_label = sanitize_mermaid_text(&req_label_raw, 72);

        let mut is_error = false;
        let response_label =
            resp.map(|_| {
                let mut text = String::with_capacity(64);
                if let Some(code) = resp_status {
                    if code >= 400 {
                        is_error = true;
                    }
                    append_fmt(&mut text, format_args!("{code}"));
                } else {
                    text.push_str("reply");
                }
                if let Some(info) = &grpc_info
                    && let Some(code) = info.grpc_status
                {
                    if code != 0 {
                        is_error = true;
                    }
                    append_fmt(&mut text, format_args!(" gRPC {code}"));
                }
                if let Some(info) = &gql
                    && info.has_errors()
                {
                    is_error = true;
                    append_fmt(&mut text, format_args!(" {} gql err", info.errors.len()));
                }
                if let Some(ms) = resp_ms.filter(|v| v.is_finite() && *v >= 0.0) {
                    append_fmt(&mut text, format_args!(" {ms:.1}ms"));
                }
                if let Some(s) = stream {
                    if s.error_count > 0 {
                        is_error = true;
                    }
                    if let (Some(inp), Some(out)) = (s.usage.input_tokens, s.usage.output_tokens) {
                        append_fmt(&mut text, format_args!(" {inp}in/{out}out tok"));
                    }
                }
                if exchange.verdicts.iter().any(
                    |v| matches!(v, WireEvent::Verdict { outcome, .. } if outcome != "identical"),
                ) {
                    is_error = true;
                    text.push_str(" diverged");
                }
                sanitize_mermaid_text(&text, 72)
            });

        rows.push(SequenceRow {
            session_idx: exchange.session_idx,
            id: *id,
            peer_id,
            peer_label,
            request_label,
            response_label,
            is_error,
            latency_ms: resp_ms.filter(|v| v.is_finite() && *v >= 0.0),
        });
    }

    (participants, rows)
}

/// Build privacy-safe Mermaid `sequenceDiagram` text from paired exchanges.
#[cfg(feature = "scene-export")]
pub(super) fn build_mermaid_sequence(
    participants: &[(String, String)],
    rows: &[SequenceRow],
) -> String {
    let mut out = String::with_capacity(256 + rows.len().saturating_mul(96));
    out.push_str("sequenceDiagram\n");
    out.push_str("  participant Client as Client\n");
    if participants.is_empty() {
        out.push_str("  participant Upstream as Upstream\n");
        out.push_str("  Note over Client,Upstream: No matching exchanges\n");
        return out;
    }
    for (pid, label) in participants {
        append_fmt(&mut out, format_args!("  participant {pid} as {label}\n"));
    }
    for row in rows {
        let req = if row.request_label.is_empty() {
            "request"
        } else {
            row.request_label.as_str()
        };
        // Avoid literal `#` here because Mermaid sequence lexers treat `#`
        // outside entities as an inline comment delimiter.
        append_fmt(
            &mut out,
            format_args!("  Client->>{}: req {} {}\n", row.peer_id, row.id, req),
        );
        if let Some(resp) = row.response_label.as_deref() {
            let arrow = if row.is_error { "--x" } else { "-->>" };
            append_fmt(
                &mut out,
                format_args!("  {}{arrow}Client: {}\n", row.peer_id, resp),
            );
        }
    }
    out
}

/// Render a standalone SVG sequence diagram of captured exchanges.
pub(super) fn render_svg(
    exchanges: &[PairedExchange],
    streams_by_session: &BTreeMap<(usize, u64), StreamSummary>,
    filter: Option<&FilterExpr>,
) -> Result<String, String> {
    let (participants, rows) =
        collect_sequence_rows(exchanges, streams_by_session, filter, MAX_MERMAID_EXCHANGES);
    render_sequence_svg(&participants, &rows)
}

#[cfg(feature = "scene-export")]
fn render_sequence_svg(
    participants: &[(String, String)],
    rows: &[SequenceRow],
) -> Result<String, String> {
    use genesis_diagram::{Palette, RenderOptions, Source, render};

    let mermaid_src = build_mermaid_sequence(participants, rows);
    let options = RenderOptions {
        resolve_colors: Some(true),
        refine_layout: Some(true),
        max_width: Some(960.0),
        auto_describe: Some(true),
        palette: Some(Palette {
            bg: Some("#FFFCF0".to_string()),
            fg: Some("#100F0F".to_string()),
            line: Some("#6F6E69".to_string()),
            accent: Some("#205EA6".to_string()),
            muted: Some("#575653".to_string()),
            surface: Some("#F2F0E5".to_string()),
            border: Some("#CECDC3".to_string()),
            ..Palette::default()
        }),
        ..RenderOptions::default()
    };
    let rendered = render(Source::Text(&mermaid_src), &options)
        .map_err(|error| format!("render Mermaid SVG diagram: {error}"))?;
    let mut svg = rendered.rendered.svg;
    if !svg.ends_with('\n') {
        svg.push('\n');
    }
    Ok(svg)
}

#[cfg(not(feature = "scene-export"))]
fn render_sequence_svg(
    participants: &[(String, String)],
    rows: &[SequenceRow],
) -> Result<String, String> {
    Ok(render_fallback_svg(participants, rows))
}

#[cfg(any(test, not(feature = "scene-export")))]
pub(super) fn render_fallback_svg(
    participants: &[(String, String)],
    rows: &[SequenceRow],
) -> String {
    let lane_count = participants.len().max(1) + 1;
    let lane_step: usize = 210;
    let margin_x: usize = 70;
    let width = (margin_x * 2 + (lane_count - 1) * lane_step).max(640);
    let row_height: usize = 52;
    let top_y: usize = 76;
    let body_rows = rows.len().max(1);
    let height = top_y + body_rows * row_height + 48;

    let mut lane_x: BTreeMap<&str, usize> = BTreeMap::new();
    let client_x = margin_x;
    for (idx, (pid, _)) in participants.iter().enumerate() {
        lane_x.insert(pid.as_str(), margin_x + (idx + 1) * lane_step);
    }

    let mut svg = String::with_capacity(2048 + rows.len().saturating_mul(512));
    append_fmt(
        &mut svg,
        format_args!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"Genesis Wiretap Sequence Diagram\">\n"
        ),
    );
    svg.push_str("<title>Genesis Wiretap Capture Sequence Diagram</title>\n");
    append_fmt(
        &mut svg,
        format_args!(
            "<desc>Captured protocol sequence across {} exchange(s) with secrets and query strings redacted.</desc>\n",
            rows.len()
        ),
    );
    svg.push_str("<defs><marker id=\"wt-arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#205EA6\"/></marker><marker id=\"wt-arrow-err\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#AF3029\"/></marker></defs>\n");
    append_fmt(
        &mut svg,
        format_args!(
            "<rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"#FFFCF0\"/>\n"
        ),
    );

    // Draw Client + peer participant boxes and vertical lifelines.
    draw_participant(&mut svg, client_x, height, "Client");
    if participants.is_empty() {
        draw_participant(&mut svg, margin_x + lane_step, height, "Upstream");
        let mid_x = (client_x + margin_x + lane_step) / 2;
        append_fmt(
            &mut svg,
            format_args!(
                "<text x=\"{mid_x}\" y=\"{}\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"12\" fill=\"#575653\">No matching exchanges</text>\n",
                top_y + 24
            ),
        );
    } else {
        for (pid, label) in participants {
            let x = lane_x
                .get(pid.as_str())
                .copied()
                .unwrap_or(margin_x + lane_step);
            draw_participant(&mut svg, x, height, label);
        }
    }

    for (idx, row) in rows.iter().enumerate() {
        let y_req = top_y + idx * row_height + 18;
        let peer_x = lane_x
            .get(row.peer_id.as_str())
            .copied()
            .unwrap_or(margin_x + lane_step);
        let mid_x = (client_x + peer_x) / 2;
        let req_text = escape_xml(&format!("#{} {}", row.id, row.request_label));
        append_fmt(
            &mut svg,
            format_args!(
                "<line x1=\"{client_x}\" y1=\"{y_req}\" x2=\"{}\" y2=\"{y_req}\" stroke=\"#205EA6\" stroke-width=\"1.5\" marker-end=\"url(#wt-arrow)\"/>\n",
                peer_x.saturating_sub(4)
            ),
        );
        append_fmt(
            &mut svg,
            format_args!(
                "<text x=\"{mid_x}\" y=\"{}\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"11\" fill=\"#100F0F\">{req_text}</text>\n",
                y_req.saturating_sub(5)
            ),
        );
        if let Some(resp) = row.response_label.as_deref() {
            let y_resp = y_req + 22;
            let (stroke, marker) = if row.is_error {
                ("#AF3029", "url(#wt-arrow-err)")
            } else {
                ("#24837B", "url(#wt-arrow)")
            };
            let resp_text = escape_xml(resp);
            append_fmt(
                &mut svg,
                format_args!(
                    "<line x1=\"{peer_x}\" y1=\"{y_resp}\" x2=\"{}\" y2=\"{y_resp}\" stroke=\"{stroke}\" stroke-width=\"1.5\" stroke-dasharray=\"5,3\" marker-end=\"{marker}\"/>\n",
                    client_x + 4
                ),
            );
            append_fmt(
                &mut svg,
                format_args!(
                    "<text x=\"{mid_x}\" y=\"{}\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"10.5\" fill=\"{stroke}\">{resp_text}</text>\n",
                    y_resp.saturating_sub(4)
                ),
            );
        }
    }

    svg.push_str("</svg>\n");
    svg
}

#[cfg(any(test, not(feature = "scene-export")))]
fn draw_participant(svg: &mut String, center_x: usize, total_h: usize, label: &str) {
    let box_w: usize = 136;
    let box_x = center_x.saturating_sub(box_w / 2);
    let safe_label = escape_xml(label);
    append_fmt(
        svg,
        format_args!(
            "<line x1=\"{center_x}\" y1=\"56\" x2=\"{center_x}\" y2=\"{}\" stroke=\"#CECDC3\" stroke-width=\"1.2\" stroke-dasharray=\"4,4\"/>\n",
            total_h.saturating_sub(20)
        ),
    );
    append_fmt(
        svg,
        format_args!(
            "<rect x=\"{box_x}\" y=\"20\" width=\"{box_w}\" height=\"34\" rx=\"4\" fill=\"#F2F0E5\" stroke=\"#CECDC3\" stroke-width=\"1.2\"/>\n"
        ),
    );
    append_fmt(
        svg,
        format_args!(
            "<text x=\"{center_x}\" y=\"41\" text-anchor=\"middle\" font-family=\"sans-serif\" font-size=\"12\" font-weight=\"600\" fill=\"#100F0F\">{safe_label}</text>\n"
        ),
    );
}

#[cfg(any(test, not(feature = "scene-export")))]
fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
