//! Argument parsing and validation.

use super::*;

pub(super) struct Flags(pub(super) BTreeMap<String, String>);

/// Flags that take no value in any mode.
const BOOLEAN_FLAGS: &[&str] = &[
    "open",
    "follow",
    "help",
    "json",
    "no-console",
    "once",
    "no-color",
    "no-unicode",
    "allow-plain-http",
    "no-plain-http",
    "no-http2",
];

pub(super) const EXEC_FLAGS: &[&str] = &[
    "log",
    "lossless",
    "ca-dir",
    "no-proxy",
    "label",
    "rules",
    "allow-plain-http",
    "no-plain-http",
    "no-http2",
    "help",
];

pub(super) const DOCTOR_FLAGS: &[&str] = &[
    "json", "manifest", "host", "listen", "tls-cert", "tls-key", "osm-path", "project",
];

pub(super) const SANITIZE_FLAGS: &[&str] = &["capture", "output", "receipt", "policy"];



impl Flags {
    pub(super) fn parse(args: &[String]) -> Result<Flags, String> {
        Self::parse_with_unique(args, &[])
    }
    pub(super) fn parse_with_unique(args: &[String], unique: &[&str]) -> Result<Flags, String> {
        let mut map = BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-h" {
                map.insert("help".to_string(), "true".to_string());
                i += 1;
                continue;
            }
            let Some(name) = arg.strip_prefix("--") else {
                return Err("unexpected positional argument".to_string());
            };
            if let Some((boolean, _)) = name.split_once('=')
                && BOOLEAN_FLAGS.contains(&boolean)
            {
                return Err(format!("--{boolean} does not accept a value"));
            }
            // Boolean flags take no value.
            if BOOLEAN_FLAGS.contains(&name) {
                map.insert(name.to_string(), "true".to_string());
                i += 1;
                continue;
            }
            let (key, value) = match arg.split_once('=') {
                Some((n, v)) => (n.trim_start_matches("--"), v),
                None => {
                    i += 1;
                    let value = args
                        .get(i)
                        .filter(|v| !unique.contains(&name) || !v.starts_with("--"))
                        .ok_or_else(|| format!("--{name} requires a value"))?;
                    (name, value.as_str())
                }
            };
            if unique.contains(&key) && map.contains_key(key) {
                return Err(format!("duplicate --{key}"));
            }
            map.insert(key.to_string(), value.to_string());
            i += 1;
        }
        Ok(Flags(map))
    }
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    pub(super) fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
    pub(super) fn ensure_only(&self, mode: &str, allowed: &[&str]) -> Result<(), String> {
        if let Some(name) = self.0.keys().find(|name| !allowed.contains(&name.as_str())) {
            return Err(format!("unexpected {mode} flag --{name}"));
        }
        Ok(())
    }
    pub(super) fn validate_sanitize(&self) -> Result<(), String> {
        self.ensure_only("sanitize", SANITIZE_FLAGS)?;
        for required in ["capture", "output"] {
            if self.get(required).is_none() {
                return Err(format!("--{required} is required"));
            }
        }
        for name in SANITIZE_FLAGS {
            if let Some(path) = self.get(name) {
                if path.is_empty() {
                    return Err(format!("--{name} must not be empty"));
                }
                if path.len() > 4096 {
                    return Err(format!("--{name} exceeds the 4096 byte limit"));
                }
            }
        }
        Ok(())
    }
    pub(super) fn require(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required"))
    }
    pub(super) fn validate_paths(
        &self,
        mode: &str,
        allowed: &[&str],
        required: &[&str],
    ) -> Result<(), String> {
        self.ensure_only(mode, allowed)?;
        for name in required {
            if self.get(name).is_none() {
                return Err(format!("--{name} is required"));
            }
        }
        for name in allowed {
            if let Some(path) = self.get(name) {
                if path.is_empty() {
                    return Err(format!("--{name} must not be empty"));
                }
                if path.len() > 4096 {
                    return Err(format!("--{name} exceeds the 4096 byte limit"));
                }
            }
        }
        Ok(())
    }
    pub(super) fn port(&self) -> Result<u16, String> {
        match self.get("listen") {
            None => Ok(0),
            Some(v) => v
                .parse::<u16>()
                .map_err(|error| format!("invalid --listen {v:?}: {error}")),
        }
    }
}

pub(super) fn parse_stdio_args(
    args: &[String],
) -> Result<(Flags, Vec<String>, genesis_wiretap::stdio::StdioProfile), String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flag_args, command) = match split {
        Some(at) => (&args[..at], args[at + 1..].to_vec()),
        None => (args, Vec::new()),
    };
    let flags = Flags::parse_with_unique(flag_args, &["profile", "log", "console", "rules"])?;
    flags.ensure_only(
        "stdio",
        &["profile", "log", "console", "no-console", "rules"],
    )?;
    if flags.has("console") && flags.has("no-console") {
        return Err("choose --console PORT or --no-console, not both".into());
    }
    let profile =
        genesis_wiretap::stdio::StdioProfile::parse(flags.get("profile").unwrap_or("auto"))?;
    Ok((flags, command, profile))
}

pub(super) fn parse_exec_args(args: &[String]) -> Result<(Flags, Vec<String>), String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flag_args, command) = match split {
        Some(at) => (&args[..at], args[at + 1..].to_vec()),
        None => (args, Vec::new()),
    };
    let flags = Flags::parse_with_unique(
        flag_args,
        &["log", "lossless", "ca-dir", "no-proxy", "label", "rules"],
    )?;
    flags.ensure_only("exec", EXEC_FLAGS)?;
    if flags.has("help") {
        return Ok((flags, command));
    }
    if flags.has("allow-plain-http") && flags.has("no-plain-http") {
        return Err("choose --allow-plain-http or --no-plain-http, not both".to_string());
    }
    for name in ["log", "lossless", "ca-dir", "rules"] {
        if let Some(path) = flags.get(name) {
            if path.is_empty() {
                return Err(format!("--{name} must not be empty"));
            }
            if path.len() > 4096 {
                return Err(format!("--{name} exceeds the 4096 byte limit"));
            }
        }
    }
    if command.is_empty() {
        return Err(
            "exec requires `-- <command> [args...]` (see `genesis-wiretap --help`)".to_string(),
        );
    }
    Ok((flags, command))
}

pub(super) fn parse_plugin_args(args: &[String]) -> Result<(Flags, Vec<String>), String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flag_args, command) = match split {
        Some(at) => (&args[..at], args[at + 1..].to_vec()),
        None => (args, Vec::new()),
    };
    let flags = Flags::parse(flag_args)?;
    Ok((flags, command))
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CliMode {
    Proxy,
    Up,
    Console,
    Workbench,
    Intercept,
    TrustEnv,
    Exec,
    Export,
    Import,
    Tail,
    Compare,
    Run,
    Replay,
    Doctor,
    Sanitize,
    Sidecar,
    Tui,
    Api,
    Connectors,
    Plugin,
    Stdio,
    Describe,
    Health,
    Version,
    Mcp,
    McpCall,
}

const CLI_MODES: &[(&str, CliMode)] = &[
    ("proxy", CliMode::Proxy),
    ("up", CliMode::Up),
    ("console", CliMode::Console),
    ("workbench", CliMode::Workbench),
    ("intercept", CliMode::Intercept),
    ("trust-env", CliMode::TrustEnv),
    ("exec", CliMode::Exec),
    ("export", CliMode::Export),
    ("import", CliMode::Import),
    ("tail", CliMode::Tail),
    ("compare", CliMode::Compare),
    ("run", CliMode::Run),
    ("replay", CliMode::Replay),
    ("doctor", CliMode::Doctor),
    ("sanitize", CliMode::Sanitize),
    ("sidecar", CliMode::Sidecar),
    ("tui", CliMode::Tui),
    ("api", CliMode::Api),
    ("connectors", CliMode::Connectors),
    ("plugin", CliMode::Plugin),
    ("stdio", CliMode::Stdio),
    ("describe", CliMode::Describe),
    ("health", CliMode::Health),
    ("version", CliMode::Version),
    ("mcp", CliMode::Mcp),
    ("mcp-call", CliMode::McpCall),
];

impl CliMode {
    pub(super) fn parse(name: &str) -> Option<Self> {
        CLI_MODES
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, mode)| *mode)
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Up => "up",
            Self::Console => "console",
            Self::Workbench => "workbench",
            Self::Intercept => "intercept",
            Self::TrustEnv => "trust-env",
            Self::Exec => "exec",
            Self::Export => "export",
            Self::Import => "import",
            Self::Tail => "tail",
            Self::Compare => "compare",
            Self::Run => "run",
            Self::Replay => "replay",
            Self::Doctor => "doctor",
            Self::Sanitize => "sanitize",
            Self::Sidecar => "sidecar",
            Self::Tui => "tui",
            Self::Api => "api",
            Self::Connectors => "connectors",
            Self::Plugin => "plugin",
            Self::Stdio => "stdio",
            Self::Describe => "describe",
            Self::Health => "health",
            Self::Version => "version",
            Self::Mcp => "mcp",
            Self::McpCall => "mcp-call",
        }
    }

    /// Every flag a mode reads. A misspelled flag must stop the command: an
    /// ignored `--ouput` would report success and save nothing.
    pub(super) const fn allowed_flags(self) -> Option<&'static [&'static str]> {
        Some(match self {
            Self::Proxy => &[
                "upstream",
                "host",
                "listen",
                "log",
                "max-body-bytes",
                "label",
                "open",
                "connector",
                "connectors-dir",
                "rules",
            ],
            Self::Up => &[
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
            Self::Console | Self::Workbench => &[
                "log",
                "host",
                "listen",
                "open",
                "connector",
                "connectors-dir",
            ],
            Self::Intercept => &[
                "ca-dir",
                "host",
                "listen",
                "log",
                "lossless",
                "label",
                "rules",
                "allow-plain-http",
                "no-plain-http",
                "no-http2",
            ],
            Self::TrustEnv => &["ca-dir", "proxy-port", "no-proxy"],
            Self::Tail => &["log", "follow", "filter"],
            Self::Export => &["log", "format", "out", "filter"],
            Self::Import => &["in", "format", "out"],
            Self::Compare => &["a", "b", "requests", "connector", "connectors-dir"],
            Self::Run => &[
                "target",
                "script",
                "format",
                "output",
                "partition",
                "osm-path",
                "connector",
                "connectors-dir",
            ],
            Self::Replay => &[
                "target",
                "capture",
                "format",
                "output",
                "partition",
                "osm-path",
            ],
            Self::Doctor => DOCTOR_FLAGS,
            Self::Sanitize => SANITIZE_FLAGS,
            Self::Sidecar => &["host", "listen"],
            Self::Tui => &[
                "log",
                "tshark",
                "demo",
                "follow",
                "replay-target",
                "theme",
                "no-color",
                "no-unicode",
                "once",
                "width",
                "height",
            ],
            Self::Api => &["log", "tshark", "demo", "follow", "format"],
            Self::Connectors => &["connectors-dir", "json", "format", "help"],
            Self::Plugin => &["behavior", "capture", "frames", "timeout-ms", "help"],
            // These always print JSON by default; `--json` and `--format` select output explicitly.
            Self::Describe | Self::Health | Self::Version => &["json", "format", "help"],
            Self::Mcp => &[],
            // `stdio`, `exec`, and `mcp-call` (plus optional fleet commands) check their own flags.
            Self::Stdio | Self::Exec | Self::McpCall => return None,
        })
    }
}

/// Output format for metadata modes (`describe`, `health`, `version`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MetaFormat {
    Json,
    Human,
}

/// Validate `--json` and `--format` for metadata modes.
pub(super) fn parse_meta_format(
    mode: &str,
    flags: &Flags,
    allow_human: bool,
) -> Result<MetaFormat, String> {
    let explicit_json = flags.has("json");
    match flags.get("format") {
        None | Some("json") => Ok(MetaFormat::Json),
        Some("human" | "plain") if allow_human => {
            if explicit_json {
                Err(format!(
                    "{mode}: choose --json or --format human|plain, not both"
                ))
            } else {
                Ok(MetaFormat::Human)
            }
        }
        Some(other) => {
            let expected = if allow_human {
                "json | human | plain"
            } else {
                "json"
            };
            Err(format!(
                "unsupported {mode} --format {other:?}: expected {expected}"
            ))
        }
    }
}

/// Resolve whether `connectors` should emit JSON from `--json` and `--format`.
pub(super) fn connectors_want_json(flags: &Flags) -> Result<bool, String> {
    let explicit_json = flags.has("json");
    match flags.get("format") {
        None => Ok(explicit_json),
        Some("json") => Ok(true),
        Some("human" | "plain") => {
            if explicit_json {
                Err("connectors: choose --json or --format human|plain, not both".to_string())
            } else {
                Ok(false)
            }
        }
        Some(other) => Err(format!(
            "unsupported connectors --format {other:?}: expected human | plain | json"
        )),
    }
}

/// Look up allowed flags for a mode name.
pub(super) fn mode_flags(mode: &str) -> Option<&'static [&'static str]> {
    CliMode::parse(mode).and_then(CliMode::allowed_flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_mode_table_round_trips_and_rejects_unknown_modes() {
        const MAX_MODES: usize = 64;
        assert!(CLI_MODES.len() <= MAX_MODES);
        for index in 0..MAX_MODES {
            let Some(&(name, mode)) = CLI_MODES.get(index) else {
                break;
            };
            assert_eq!(CliMode::parse(name), Some(mode));
            assert_eq!(mode.as_str(), name);
            assert_eq!(mode_flags(name), mode.allowed_flags());
        }
        assert_eq!(CliMode::parse("nonexistent"), None);
        assert_eq!(mode_flags("nonexistent"), None);
        assert_eq!(mode_flags("stdio"), None);
        assert!(mode_flags("proxy").is_some());
    }

    #[test]
    fn listen_port_error_preserves_parse_cause() -> Result<(), String> {
        let flags = Flags::parse(&["--listen".to_string(), "not-a-port".to_string()])?;
        let error = flags
            .port()
            .err()
            .ok_or_else(|| "invalid port must fail".to_string())?;
        assert!(
            error.starts_with("invalid --listen \"not-a-port\": "),
            "{error}"
        );
        assert!(error.len() > "invalid --listen \"not-a-port\": ".len());
        Ok(())
    }
}
