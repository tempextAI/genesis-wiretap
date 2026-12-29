//! Zero-dependency OSC 7501 Program Status Protocol emitter for CLI capture modes.
//!
//! Writes strictly to stderr only when stderr is a terminal and GenTerm /
//! `GENESIS_PROGRAM_STATUS` explicitly advertises support. Never emits into
//! stdout or piped captures.

use std::io::{IsTerminal, Write};

use base64::Engine;

/// Maximum message length encoded in an OSC 7501 status badge.
const MAX_MSG_BYTES: usize = 96;

/// RAII guard that emits `state=working` on creation and `state=clear` on Drop.
pub(super) struct ProgramStatusGuard {
    active: bool,
}

impl ProgramStatusGuard {
    /// Emit an OSC 7501 working badge when the controlling terminal supports it.
    pub(super) fn working(message: &str) -> Self {
        let active = should_emit_for(
            std::io::stderr().is_terminal(),
            std::env::var("GENESIS_PROGRAM_STATUS").ok().as_deref(),
            std::env::var("TERM_PROGRAM").ok().as_deref(),
            std::env::var_os("TMUX").is_some()
                || std::env::var_os("ZELLIJ").is_some()
                || std::env::var_os("STY").is_some(),
        );
        if active {
            let seq = format_working_sequence(message);
            let mut err = std::io::stderr().lock();
            if err
                .write_all(seq.as_bytes())
                .and_then(|()| err.flush())
                .is_err()
            {
                return Self { active: false };
            }
        }
        Self { active }
    }
}

impl Drop for ProgramStatusGuard {
    fn drop(&mut self) {
        if self.active {
            let mut err = std::io::stderr().lock();
            if err
                .write_all(b"\x1b]7501;state=clear\x1b\\")
                .and_then(|()| err.flush())
                .is_err()
            {
                self.active = false;
            }
        }
    }
}

fn should_emit_for(
    stderr_is_tty: bool,
    env_override: Option<&str>,
    term_program: Option<&str>,
    in_multiplexer: bool,
) -> bool {
    if !stderr_is_tty {
        return false;
    }
    match env_override.map(str::trim) {
        Some("0" | "false" | "off") => false,
        Some("1" | "true" | "on") => true,
        _ => {
            !in_multiplexer && term_program.is_some_and(|prog| prog.eq_ignore_ascii_case("GenTerm"))
        }
    }
}

fn format_working_sequence(message: &str) -> String {
    let clean: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MSG_BYTES)
        .collect();
    if clean.is_empty() {
        "\x1b]7501;state=working:app=genesis-wiretap\x1b\\".to_string()
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(clean.as_bytes());
        format!("\x1b]7501;state=working:app=genesis-wiretap:msg={encoded}\x1b\\")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc_7501_gating_respects_tty_env_and_multiplexers() {
        assert!(!should_emit_for(false, Some("1"), Some("GenTerm"), false));
        assert!(!should_emit_for(true, Some("0"), Some("GenTerm"), false));
        assert!(should_emit_for(true, Some("1"), None, true));
        assert!(should_emit_for(true, None, Some("GenTerm"), false));
        assert!(!should_emit_for(true, None, Some("GenTerm"), true));
        assert!(!should_emit_for(true, None, Some("Apple_Terminal"), false));
    }

    #[test]
    fn osc_7501_working_sequence_strips_control_chars_and_encodes_msg() {
        let seq = format_working_sequence("proxy :4097\x1b[31m\n");
        assert!(seq.starts_with("\x1b]7501;state=working:app=genesis-wiretap:msg="));
        assert!(seq.ends_with("\x1b\\"));
        let b64 = seq
            .trim_start_matches("\x1b]7501;state=working:app=genesis-wiretap:msg=")
            .trim_end_matches("\x1b\\");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        assert_eq!(decoded.as_deref(), Some("proxy :4097[31m"));
    }
}
