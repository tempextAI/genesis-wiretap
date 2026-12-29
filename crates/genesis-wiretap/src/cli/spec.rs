//! Single-source CLI metadata driving shell completions (`completions`) and
//! `man(1)` roff page generation (`man`), verified bidirectionally against
//! `CliMode::allowed_flags()`.

use std::path::Path;

use super::spec_render::{render_completions, render_man_page};
use super::{CliMode, Flags};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ShellKind {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl ShellKind {
    pub(super) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" | "ps1" => Ok(Self::Powershell),
            other => Err(format!(
                "invalid shell {other:?}: expected bash, zsh, fish, or powershell"
            )),
        }
    }
}

pub(super) struct CommandSpec {
    pub(super) mode: CliMode,
    pub(super) summary: &'static str,
    pub(super) subcommands: &'static [&'static str],
    pub(super) flags: &'static [&'static str],
}

impl CommandSpec {
    pub(super) const fn name(&self) -> &'static str {
        self.mode.as_str()
    }
}

pub(super) const COMMAND_SPECS: &[CommandSpec] = &[
    CommandSpec {
        mode: CliMode::Proxy,
        summary: "HTTP/HTTPS reverse capture proxy with live Workbench at /__wiretap/",
        subcommands: &[],
        flags: &[
            "upstream",
            "host",
            "listen",
            "log",
            "stream-log",
            "providers",
            "harness",
            "max-body-bytes",
            "label",
            "open",
            "connector",
            "connectors-dir",
            "rules",
        ],
    },
    CommandSpec {
        mode: CliMode::Up,
        summary: "Start backend server behind a capture proxy and open the console",
        subcommands: &[],
        flags: &[
            "backend",
            "port",
            "directory",
            "db",
            "host",
            "listen",
            "log",
            "label",
            "open",
            "connector",
            "connectors-dir",
            "rules",
        ],
    },
    CommandSpec {
        mode: CliMode::Console,
        summary: "Serve the Web Workbench over a saved or growing capture file",
        subcommands: &[],
        flags: &[
            "log",
            "capture",
            "host",
            "listen",
            "open",
            "follow",
            "replay-target",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Workbench,
        summary: "Open the Web Workbench in app mode over a saved or growing capture",
        subcommands: &[],
        flags: &[
            "log",
            "capture",
            "host",
            "listen",
            "open",
            "follow",
            "replay-target",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Intercept,
        summary: "Ephemeral-CA TLS MITM forward proxy with optional live Workbench",
        subcommands: &[],
        flags: &[
            "ca-dir",
            "host",
            "listen",
            "log",
            "lossless",
            "stream-log",
            "providers",
            "harness",
            "label",
            "rules",
            "connector",
            "connectors-dir",
            "open",
            "console-port",
            "allow-plain-http",
            "no-plain-http",
            "no-http2",
        ],
    },
    CommandSpec {
        mode: CliMode::TrustEnv,
        summary: "Emit proxy and CA trust environment variables as JSON or POSIX shell",
        subcommands: &[],
        flags: &[
            "ca-dir",
            "proxy-port",
            "listen",
            "no-proxy",
            "format",
            "harness",
            "router-url",
            "router-proxy-port",
            "providers",
        ],
    },
    CommandSpec {
        mode: CliMode::Exec,
        summary: "Run a command, browser, or Docker container through an ephemeral proxy",
        subcommands: &[],
        flags: &[
            "log",
            "capture",
            "lossless",
            "stream-log",
            "providers",
            "harness",
            "router-url",
            "ca-dir",
            "no-proxy",
            "label",
            "rules",
            "connector",
            "connectors-dir",
            "open",
            "console-port",
            "browser",
            "docker",
            "allow-plain-http",
            "no-plain-http",
            "no-http2",
        ],
    },
    CommandSpec {
        mode: CliMode::Shell,
        summary: "Open an interactive terminal ($SHELL) with ephemeral proxy and CA trust",
        subcommands: &[],
        flags: &[
            "shell",
            "log",
            "capture",
            "lossless",
            "stream-log",
            "providers",
            "harness",
            "router-url",
            "ca-dir",
            "no-proxy",
            "label",
            "rules",
            "connector",
            "connectors-dir",
            "allow-plain-http",
            "no-plain-http",
            "no-http2",
        ],
    },
    CommandSpec {
        mode: CliMode::Export,
        summary: "Convert a capture to HAR, cURL, OpenAPI, JSONL, OTLP, Mermaid SVG, or PDF",
        subcommands: &[],
        flags: &["log", "capture", "format", "out", "output", "filter"],
    },
    CommandSpec {
        mode: CliMode::Import,
        summary: "Import a HAR 1.2 archive into a WireEvent JSONL capture",
        subcommands: &[],
        flags: &["in", "capture", "format", "out", "output"],
    },
    CommandSpec {
        mode: CliMode::Tail,
        summary: "Stream or follow capture events in the terminal with optional connector lint",
        subcommands: &[],
        flags: &[
            "log",
            "capture",
            "follow",
            "filter",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Compare,
        summary: "Replay a request corpus against two servers and diff responses",
        subcommands: &[],
        flags: &["a", "b", "requests", "connector", "connectors-dir"],
    },
    CommandSpec {
        mode: CliMode::Run,
        summary: "Execute a scored request script with state carry and assertions",
        subcommands: &[],
        flags: &[
            "target",
            "script",
            "format",
            "output",
            "out",
            "partition",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Replay,
        summary: "Replay captured HTTP exchanges against a target server",
        subcommands: &[],
        flags: &[
            "target",
            "capture",
            "log",
            "format",
            "output",
            "out",
            "partition",
        ],
    },
    CommandSpec {
        mode: CliMode::Doctor,
        summary: "Read-only manifest, security, listener, and environment diagnostics",
        subcommands: &[],
        flags: &[
            "json",
            "env",
            "manifest",
            "host",
            "listen",
            "tls-cert",
            "tls-key",
        ],
    },
    CommandSpec {
        mode: CliMode::Sanitize,
        summary: "Derive a deterministic redacted JSONL capture and integrity receipt",
        subcommands: &[],
        flags: &["capture", "log", "output", "out", "receipt", "policy"],
    },
    CommandSpec {
        mode: CliMode::Sidecar,
        summary: "Run HTTP/OpenAPI sidecar and MCP Streamable HTTP at /mcp",
        subcommands: &[],
        flags: &["host", "listen"],
    },
    CommandSpec {
        mode: CliMode::Tui,
        summary: "Interactive terminal capture inspector and offline demo viewer",
        subcommands: &[],
        flags: &[
            "log",
            "capture",
            "follow",
            "replay-target",
            "demo",
            "tshark",
            "theme",
            "no-color",
            "no-unicode",
            "once",
            "width",
            "height",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Api,
        summary: "Infer observed API routes, statuses, and JSON schemas",
        subcommands: &[],
        flags: &["log", "capture", "demo", "tshark", "follow", "format"],
    },
    CommandSpec {
        mode: CliMode::Connectors,
        summary: "List, inspect, verify, and scaffold 4-tier predefined connectors",
        subcommands: &["list", "show", "check", "init"],
        flags: &["from", "out", "connectors-dir", "json", "format"],
    },
    CommandSpec {
        mode: CliMode::Providers,
        summary: "List passive LLM provider stream adapters and check environment",
        subcommands: &["list", "check"],
        flags: &["harness", "json", "format"],
    },
    CommandSpec {
        mode: CliMode::Streams,
        summary: "Analyze passive LLM provider streams from a saved capture",
        subcommands: &["inspect"],
        flags: &["log", "capture", "providers", "harness", "json", "format"],
    },
    CommandSpec {
        mode: CliMode::Plugin,
        summary: "Inspect, execute, or run the built-in reference protocol plugin",
        subcommands: &["inspect", "run", "fixture"],
        flags: &["capture", "log", "frames", "timeout-ms", "behavior"],
    },
    CommandSpec {
        mode: CliMode::Stdio,
        summary: "Tap newline JSON-RPC protocols (MCP, ACP, Codex, Claude) over stdio",
        subcommands: &[],
        flags: &[
            "profile",
            "log",
            "capture",
            "console",
            "listen",
            "no-console",
            "rules",
            "connector",
            "connectors-dir",
        ],
    },
    CommandSpec {
        mode: CliMode::Describe,
        summary: "Print machine-readable service descriptor JSON",
        subcommands: &[],
        flags: &["json", "format"],
    },
    CommandSpec {
        mode: CliMode::Health,
        summary: "Print machine-readable readiness check JSON",
        subcommands: &[],
        flags: &["json", "format"],
    },
    CommandSpec {
        mode: CliMode::Version,
        summary: "Print binary and interface version",
        subcommands: &[],
        flags: &["json", "format"],
    },
    CommandSpec {
        mode: CliMode::Mcp,
        summary: "Run the genesis-wiretap MCP server over stdio",
        subcommands: &[],
        flags: &[],
    },
    CommandSpec {
        mode: CliMode::McpCall,
        summary: "Active MCP 2026 client and RFC 9728/8414 OAuth diagnostics",
        subcommands: &[],
        flags: &[
            "url",
            "stdio",
            "action",
            "tool",
            "uri",
            "prompt",
            "args",
            "protocol-version",
            "session-id",
            "bearer-env",
            "pretty",
        ],
    },
    CommandSpec {
        mode: CliMode::McpSetup,
        summary: "Generate read-only MCP client configuration snippets",
        subcommands: &[],
        flags: &["client", "name", "log", "format"],
    },
    CommandSpec {
        mode: CliMode::Completions,
        summary: "Generate shell completions for bash, zsh, fish, or powershell",
        subcommands: &["bash", "zsh", "fish", "powershell"],
        flags: &["shell", "out", "output"],
    },
    CommandSpec {
        mode: CliMode::Man,
        summary: "Generate a man(1) roff manual page for genesis-wiretap",
        subcommands: &[],
        flags: &["out", "output"],
    },
];

fn write_or_print(content: &str, out_path: Option<&str>) -> Result<(), String> {
    use std::io::Write as _;

    if let Some(path) = out_path {
        if path.is_empty() {
            return Err("--out must not be empty".to_string());
        }
        if path.len() > 4096 {
            return Err("--out exceeds the 4096 byte limit".to_string());
        }
        let target = Path::new(path);
        match std::fs::symlink_metadata(target) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(format!(
                    "refusing to write non-regular file or symlink: {path}"
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("stat {path}: {error}")),
        }
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create directory {}: {error}", parent.display()))?;
        }
        genesis_wiretap::atomic_io::replace(target, content.as_bytes())
            .map_err(|error| format!("write {path}: {error}"))?;
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    out.write_all(content.as_bytes())
        .map_err(|error| format!("write stdout: {error}"))?;
    Ok(())
}

pub(super) fn run_completions(flags: &Flags) -> Result<(), String> {
    let raw_shell = flags.require("shell")?;
    let shell = ShellKind::parse(raw_shell)?;
    let script = render_completions(shell);
    write_or_print(&script, flags.get("out"))
}

pub(super) fn run_man(flags: &Flags) -> Result<(), String> {
    let page = render_man_page();
    write_or_print(&page, flags.get("out"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::CLI_MODES;

    #[test]
    fn command_specs_match_cli_modes_and_allowed_flags_without_drift() {
        for &(name, mode) in CLI_MODES {
            let spec = COMMAND_SPECS
                .iter()
                .find(|s| s.mode == mode)
                .unwrap_or_else(|| panic!("missing CommandSpec for mode {name}"));
            assert_eq!(spec.name(), name);
            if let Some(allowed) = mode.allowed_flags() {
                for flag in allowed {
                    if *flag == "help" {
                        continue;
                    }
                    #[cfg(not(feature = "internal-fleet"))]
                    if matches!(*flag, "osm-path" | "project")
                        && matches!(mode, CliMode::Run | CliMode::Replay | CliMode::Doctor)
                    {
                        assert!(
                            !spec.flags.contains(flag),
                            "CommandSpec for {name} must omit internal-fleet flag --{flag}"
                        );
                        continue;
                    }
                    assert!(
                        spec.flags.contains(flag),
                        "CommandSpec for {name} is missing allowed flag --{flag}"
                    );
                }
                for flag in spec.flags {
                    assert!(
                        allowed.contains(flag),
                        "CommandSpec for {name} lists phantom flag --{flag} not in allowed_flags()"
                    );
                }
            }
        }
        assert_eq!(COMMAND_SPECS.len(), CLI_MODES.len());
    }

    #[cfg(unix)]
    #[test]
    fn write_or_print_rejects_symlinks_and_directories() -> Result<(), String> {
        let dir = crate::capture::TempDirGuard::create_ephemeral()?;
        let root = dir.path().ok_or("missing spec temp dir")?;
        let real = root.join("target.txt");
        let link = root.join("link.txt");
        std::fs::write(&real, "keep").map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&real, &link).map_err(|e| e.to_string())?;
        assert!(write_or_print("overwrite", link.to_str()).is_err());
        assert_eq!(
            std::fs::read_to_string(&real).map_err(|e| e.to_string())?,
            "keep"
        );
        assert!(write_or_print("overwrite", root.to_str()).is_err());
        Ok(())
    }
}
