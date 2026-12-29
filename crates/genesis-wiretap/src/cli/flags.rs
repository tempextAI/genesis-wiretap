//! Argument parsing and validation.

use super::*;

pub(super) struct Flags(pub(super) BTreeMap<String, String>);

/// Flags that take no value in any mode.
const BOOLEAN_FLAGS: &[&str] = &[
    "open",
    "follow",
    "help",
    "json",
    "env",
    "no-console",
    "once",
    "no-color",
    "no-unicode",
    "docker",
    "allow-plain-http",
    "no-plain-http",
    "no-http2",
];

pub(super) const EXEC_FLAGS: &[&str] = &[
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
    "help",
];

pub(super) const DOCTOR_FLAGS: &[&str] = &[
    "json", "env", "manifest", "host", "listen", "tls-cert", "tls-key", "osm-path", "project",
];

pub(super) const SANITIZE_FLAGS: &[&str] = &["capture", "output", "receipt", "policy"];



impl Flags {
    pub(super) fn parse(args: &[String]) -> Result<Flags, String> {
        Self::parse_with_unique(args, &[])
    }
    pub(super) fn parse_with_unique(args: &[String], unique: &[&str]) -> Result<Flags, String> {
        Self::parse_with_options(args, unique, None)
    }
    pub(super) fn parse_with_options(
        args: &[String],
        unique: &[&str],
        positional_as: Option<&str>,
    ) -> Result<Flags, String> {
        let mut map = BTreeMap::new();
        let mut saw_positional = false;
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-h" {
                map.insert("help".to_string(), "true".to_string());
                i += 1;
                continue;
            }
            let Some(name) = arg.strip_prefix("--") else {
                if let Some(target_key) = positional_as
                    && !arg.starts_with('-')
                    && !saw_positional
                {
                    if map.contains_key(target_key) {
                        return Err(format!("duplicate --{target_key}"));
                    }
                    saw_positional = true;
                    map.insert(target_key.to_string(), arg.clone());
                    i += 1;
                    continue;
                }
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
            if (unique.contains(&key) || positional_as == Some(key)) && map.contains_key(key) {
                return Err(format!("duplicate --{key}"));
            }
            map.insert(key.to_string(), value.to_string());
            i += 1;
        }
        Ok(Flags(map))
    }
    pub(super) fn normalize_aliases(&mut self, pairs: &[(&str, &str)]) -> Result<(), String> {
        for &(canonical, alias) in pairs {
            if self.0.contains_key(canonical) && self.0.contains_key(alias) {
                return Err(format!("choose --{canonical} or --{alias}, not both"));
            }
            if let Some(value) = self.0.remove(alias) {
                self.0.insert(canonical.to_string(), value);
            }
        }
        Ok(())
    }
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    pub(super) fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
    pub(super) fn insert_default(&mut self, name: &str, value: String) {
        self.0.entry(name.to_string()).or_insert(value);
    }
    pub(super) fn ensure_only(&self, mode: &str, allowed: &[&str]) -> Result<(), String> {
        if let Some(name) = self
            .0
            .keys()
            .find(|name| name.as_str() != "help" && !allowed.contains(&name.as_str()))
        {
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
    let mut flags = Flags::parse_with_unique(
        flag_args,
        &[
            "profile",
            "log",
            "capture",
            "console",
            "listen",
            "rules",
            "connector",
            "connectors-dir",
        ],
    )?;
    flags.ensure_only(
        "stdio",
        &[
            "profile",
            "log",
            "capture",
            "console",
            "listen",
            "no-console",
            "rules",
            "connector",
            "connectors-dir",
            "help",
        ],
    )?;
    flags.normalize_aliases(&[("log", "capture"), ("console", "listen")])?;
    if flags.has("help") {
        return Ok((flags, command, genesis_wiretap::stdio::StdioProfile::Auto));
    }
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
    let mut flags = Flags::parse_with_unique(
        flag_args,
        &[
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
            "console-port",
            "browser",
        ],
    )?;
    flags.ensure_only("exec", EXEC_FLAGS)?;
    flags.normalize_aliases(&[("log", "capture")])?;
    if flags.has("help") {
        return Ok((flags, command));
    }
    if flags.has("allow-plain-http") && flags.has("no-plain-http") {
        return Err("choose --allow-plain-http or --no-plain-http, not both".to_string());
    }
    validate_exec_mode_conflicts(&flags)?;
    validate_console_port_flag(&flags)?;
    if flags.has("router-url") && !flags.has("harness") && !flags.has("connector") {
        return Err("--router-url requires --harness <opencode|genesis-agent|claude>".to_string());
    }
    for name in [
        "log",
        "lossless",
        "stream-log",
        "ca-dir",
        "rules",
        "connector",
        "connectors-dir",
    ] {
        if let Some(path) = flags.get(name) {
            if path.is_empty() {
                return Err(format!("--{name} must not be empty"));
            }
            if path.len() > 4096 {
                return Err(format!("--{name} exceeds the 4096 byte limit"));
            }
        }
    }
    validate_stream_tap_flags(&flags)?;
    if command.is_empty() && !flags.has("browser") {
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
    Shell,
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
    Providers,
    Streams,
    Plugin,
    Stdio,
    Describe,
    Health,
    Version,
    Mcp,
    McpCall,
    McpSetup,
    Completions,
    Man,
}

pub(super) const CLI_MODES: &[(&str, CliMode)] = &[
    ("proxy", CliMode::Proxy),
    ("up", CliMode::Up),
    ("console", CliMode::Console),
    ("workbench", CliMode::Workbench),
    ("intercept", CliMode::Intercept),
    ("trust-env", CliMode::TrustEnv),
    ("exec", CliMode::Exec),
    ("shell", CliMode::Shell),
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
    ("providers", CliMode::Providers),
    ("streams", CliMode::Streams),
    ("plugin", CliMode::Plugin),
    ("stdio", CliMode::Stdio),
    ("describe", CliMode::Describe),
    ("health", CliMode::Health),
    ("version", CliMode::Version),
    ("mcp", CliMode::Mcp),
    ("mcp-call", CliMode::McpCall),
    ("mcp-setup", CliMode::McpSetup),
    ("completions", CliMode::Completions),
    ("man", CliMode::Man),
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
            Self::Shell => "shell",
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
            Self::Providers => "providers",
            Self::Streams => "streams",
            Self::Plugin => "plugin",
            Self::Stdio => "stdio",
            Self::Describe => "describe",
            Self::Health => "health",
            Self::Version => "version",
            Self::Mcp => "mcp",
            Self::McpCall => "mcp-call",
            Self::McpSetup => "mcp-setup",
            Self::Completions => "completions",
            Self::Man => "man",
        }
    }

    /// Alias pairs `(canonical, alias)` normalized for this mode.
    pub(super) const fn flag_aliases(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Console | Self::Workbench | Self::Tail | Self::Tui | Self::Api => {
                &[("log", "capture")]
            }
            Self::Export => &[("log", "capture"), ("out", "output")],
            Self::Completions | Self::Man => &[("out", "output")],
            Self::Import => &[("in", "capture"), ("out", "output")],
            Self::Run => &[("output", "out")],
            Self::Replay | Self::Sanitize => &[("capture", "log"), ("output", "out")],
            Self::TrustEnv => &[("proxy-port", "listen")],
            _ => &[],
        }
    }

    /// When a mode accepts a single positional capture file, return the canonical
    /// flag key it maps to.
    pub(super) const fn positional_flag(self) -> Option<&'static str> {
        match self {
            Self::Console | Self::Workbench | Self::Tail | Self::Export | Self::Tui | Self::Api => {
                Some("log")
            }
            Self::Sanitize => Some("capture"),
            Self::Completions => Some("shell"),
            _ => None,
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
                "capture",
                "host",
                "listen",
                "open",
                "follow",
                "replay-target",
                "connector",
                "connectors-dir",
            ],
            Self::Intercept => &[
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
            Self::TrustEnv => &[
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
            Self::Tail => &[
                "log",
                "capture",
                "follow",
                "filter",
                "connector",
                "connectors-dir",
            ],
            Self::Export => &["log", "capture", "format", "out", "output", "filter"],
            Self::Import => &["in", "capture", "format", "out", "output"],
            Self::Compare => &["a", "b", "requests", "connector", "connectors-dir"],
            Self::Run => &[
                "target",
                "script",
                "format",
                "output",
                "out",
                "partition",
                "osm-path",
                "connector",
                "connectors-dir",
            ],
            Self::Replay => &[
                "target",
                "capture",
                "log",
                "format",
                "output",
                "out",
                "partition",
                "osm-path",
            ],
            Self::Doctor => DOCTOR_FLAGS,
            Self::Sanitize => &["capture", "log", "output", "out", "receipt", "policy"],
            Self::Sidecar => &["host", "listen"],
            Self::Tui => &[
                "log",
                "capture",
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
                "connector",
                "connectors-dir",
            ],
            Self::Api => &["log", "capture", "tshark", "demo", "follow", "format"],
            Self::Connectors => &["connectors-dir", "json", "format", "from", "out", "help"],
            Self::Providers => &["harness", "json", "format", "help"],
            Self::Streams => &[
                "log",
                "capture",
                "providers",
                "harness",
                "json",
                "format",
                "help",
            ],
            Self::Plugin => &["behavior", "capture", "log", "frames", "timeout-ms", "help"],
            // These always print JSON by default; `--json` and `--format` select output explicitly.
            Self::Describe | Self::Health | Self::Version => &["json", "format", "help"],
            Self::Mcp => &[],
            Self::Completions => &["shell", "out", "output"],
            Self::Man => &["out", "output"],
            // `stdio`, `exec`, `shell`, `mcp-call`, and `mcp-setup` check their own flags.
            Self::Stdio | Self::Exec | Self::Shell | Self::McpCall | Self::McpSetup => return None,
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

/// Resolve whether a subcommand should emit JSON from `--json` and `--format`.
pub(super) fn format_want_json(mode: &str, flags: &Flags) -> Result<bool, String> {
    let explicit_json = flags.has("json");
    match flags.get("format") {
        None => Ok(explicit_json),
        Some("json") => Ok(true),
        Some("human" | "plain") => {
            if explicit_json {
                Err(format!(
                    "{mode}: choose --json or --format human|plain, not both"
                ))
            } else {
                Ok(false)
            }
        }
        Some(other) => Err(format!(
            "unsupported {mode} --format {other:?}: expected human | plain | json"
        )),
    }
}

/// Resolve whether `connectors` should emit JSON from `--json` and `--format`.
pub(super) fn connectors_want_json(flags: &Flags) -> Result<bool, String> {
    format_want_json("connectors", flags)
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
