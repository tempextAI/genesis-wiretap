//! POSIX-shell-safe cURL command exporter.

use super::{
    PairedExchange, exchange_matches, is_http_method, is_http_token, primary_response,
    resolve_http_url,
};
use crate::inspect::{FilterExpr, is_http2_version};
use crate::log::{WireEvent, header_pairs, is_hop_by_hop, is_request_framing, is_sensitive_header};

pub(super) fn render(exchanges: &[PairedExchange], filter: Option<&FilterExpr>) -> String {
    let mut lines = Vec::new();
    for exchange in exchanges {
        let WireEvent::Request {
            method,
            path,
            headers,
            raw_headers,
            http_version,
            body,
            ..
        } = &exchange.req
        else {
            continue;
        };
        if !is_http_method(method) {
            continue;
        }
        if let Some(expr) = filter
            && !exchange_matches(exchange, expr)
        {
            continue;
        }

        let is_h2 = is_http2_version(http_version.as_deref())
            || primary_response(exchange).is_some_and(|event| {
                matches!(
                    event,
                    WireEvent::Response { http_version, .. }
                        if is_http2_version(http_version.as_deref())
                )
            });
        let url = resolve_http_url(path, headers, raw_headers);
        let mut parts = vec!["curl".to_string(), "-g".to_string()];
        if is_h2 {
            parts.push("--http2".to_string());
        }
        parts.push("-X".to_string());
        parts.push(shell_quote(method));

        for (name, value) in header_pairs(headers, raw_headers) {
            if !is_http_token(name)
                || is_hop_by_hop(name)
                || is_request_framing(name)
                || is_sensitive_header(name)
            {
                continue;
            }
            let clean_value = strip_header_controls(value);
            parts.push("-H".to_string());
            parts.push(shell_quote(&format!("{name}: {clean_value}")));
        }

        if let Some(text) = body.as_deref().filter(|text| !text.is_empty()) {
            parts.push("--data-raw".to_string());
            parts.push(shell_quote_single_line(text));
        }

        parts.push("--".to_string());
        parts.push(shell_quote(&url));
        lines.push(parts.join(" "));
    }

    if lines.is_empty() {
        String::new()
    } else {
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }
}

/// POSIX single-quoting: every character except `'` is literal; `'` becomes `'\''`.
pub(super) fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quote a payload strictly on one line: uses plain `'...'` when free of ASCII
/// control bytes, or ANSI-C `$'...'` escaping `\r`, `\n`, `\t`, `'`, `\`, and
/// 3-digit octal `\NNN` (unambiguous in bash, zsh, ksh, and POSIX-2024) so
/// multi-line or escape-bearing bodies never split exported lines.
fn shell_quote_single_line(value: &str) -> String {
    if !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return shell_quote(value);
    }
    let mut out = String::with_capacity(value.len().saturating_add(8));
    out.push_str("$'");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let code = c as u8;
                out.push('\\');
                out.push(char::from(b'0' + ((code >> 6) & 7)));
                out.push(char::from(b'0' + ((code >> 3) & 7)));
                out.push(char::from(b'0' + (code & 7)));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn strip_header_controls(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if code < 0x20 || code == 0x7f { ' ' } else { ch }
        })
        .collect()
}
