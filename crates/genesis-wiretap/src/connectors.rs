//! Per-application connector library: `connectors list|show|check|init`.
//!
//! A connector is one versioned directory (or compiled-in preset) describing a
//! single application or stack wiretap is pointed at. It carries data, never
//! code: a manifest, wire shapes, declarative lint rules, optional starter
//! rule presets, scored `run` scripts, `compare` corpora, and passive
//! detection hints. Design of record:
//! `docs/plans/connector-library-2026-09-11.md` and
//! `docs/plans/zero-friction-adoption-and-predefined-connectors-2026-12-27.md`.
//!
//! Two rules give the library its value and are enforced at load:
//!
//! - Every declared `compare` corpus names a red control. A corpus whose
//!   mutant nobody committed is a corpus whose green result means nothing.
//! - Nothing is read unbounded, and nothing outside the connectors root is
//!   read at all. A connector may arrive from anywhere a capture can.

mod builtin;
mod builtin_catalog;
mod console;
pub mod detect;
pub mod eval;
mod init;
mod loader;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use builtin::{builtin_connector_ids, builtin_connectors};
pub use console::{
    ConsoleAssets, ConsolePresetSummary, KNOWN_LINT_TOKENS, LintRule, Shape,
    builtin_console_presets, console_assets, console_assets_in_catalog,
};
pub use detect::{DetectionCandidate, detect_connectors};
pub use eval::{ConnectorEvaluator, LintFinding, LintSeverity, evaluate_events, match_shape};
pub use init::init_connector;
pub use loader::{
    LookupRoots, check, check_in_catalog, find, find_in_catalog, load_all, load_catalog,
    load_from_dir, load_rule_preset, resolve_asset_in_catalog, search_roots,
};

/// Manifest byte bound. A manifest is a short description, not a document.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Byte bound for any single asset (shapes, lint, a script, a corpus, rules).
pub const MAX_ASSET_BYTES: usize = 1024 * 1024;
/// Bound on how many assets one connector may declare, per kind.
pub const MAX_ASSETS_PER_KIND: usize = 64;
const MAX_TAGS: usize = 16;
const MAX_EXAMPLES: usize = 8;
const MAX_DETECT_ITEMS: usize = 16;

const MANIFEST_FILE: &str = "connector.toml";

/// Why a connector was refused. Every variant names the connector-relative
/// path at fault so the operator can fix the file rather than guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorError {
    /// The connectors root is missing or is not a directory.
    RootUnusable { root: PathBuf, reason: String },
    /// No connector with this id under any searched root.
    NotFound { id: String },
    /// The id is not a usable directory name.
    InvalidId { id: String, reason: String },
    /// A path left the connectors root, or is not a regular file.
    Containment { path: String, reason: String },
    /// A file was missing, unreadable, or above its byte bound.
    Unreadable { path: String, reason: String },
    /// The manifest parsed as TOML but is not a valid manifest.
    InvalidManifest { path: String, reason: String },
    /// An asset did not parse as the JSONL or TOML its kind requires.
    InvalidAsset { path: String, reason: String },
    /// A declared `compare` corpus has no committed red control.
    MissingRedControl { corpus: String },
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootUnusable { root, reason } => {
                write!(f, "connectors root {}: {reason}", root.display())
            }
            Self::NotFound { id } => write!(f, "no connector named {id}"),
            Self::InvalidId { id, reason } => write!(f, "connector id {id:?}: {reason}"),
            Self::Containment { path, reason } => write!(f, "{path}: {reason}"),
            Self::Unreadable { path, reason } => write!(f, "{path}: {reason}"),
            Self::InvalidManifest { path, reason } => write!(f, "{path}: {reason}"),
            Self::InvalidAsset { path, reason } => write!(f, "{path}: {reason}"),
            Self::MissingRedControl { corpus } => write!(
                f,
                "compare corpus {corpus:?} declares no red control; a corpus without a \
                 committed mutant cannot fail, so its green result proves nothing"
            ),
        }
    }
}

impl std::error::Error for ConnectorError {}

/// High-level stack family for catalog organization (`connector.toml` v1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorFamily {
    AiAgent,
    NetworkProbe,
    LlmProvider,
    WebStack,
}

impl ConnectorFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AiAgent => "ai-agent",
            Self::NetworkProbe => "network-probe",
            Self::LlmProvider => "llm-provider",
            Self::WebStack => "web-stack",
        }
    }
}

impl fmt::Display for ConnectorFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which lookup tier supplied a loaded connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorSource {
    Explicit,
    Workspace,
    User,
    BuiltIn,
}

impl ConnectorSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Workspace => "workspace",
            Self::User => "user",
            Self::BuiltIn => "built-in",
        }
    }
}

impl fmt::Display for ConnectorSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional capture defaults carried by `connector.toml` v1.1 `[defaults]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_intercept: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
}

/// Optional passive traffic-detection signals (`connector.toml` v1.1 `[detect]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorDetect {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_vars: Vec<String>,
}

impl ConnectorDetect {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
            && self.hosts.is_empty()
            && self.paths.is_empty()
            && self.ports.is_empty()
            && self.content_types.is_empty()
            && self.env_vars.is_empty()
    }
}

/// A bundled declarative TOML rule preset (`rules/<name>.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorRulePreset {
    pub name: String,
    #[serde(default)]
    pub purpose: String,
}

/// A copy-pasteable invocation shown in `connectors show <id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorExample {
    pub label: String,
    pub command: String,
}

/// A `compare` corpus and the mutant that proves it can fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareCorpus {
    /// Corpus name, resolved as `requests/<name>.jsonl`.
    pub name: String,
    /// The red control, resolved as `requests/<red_control>.jsonl`.
    pub red_control: String,
    /// What the red control changes, in one plain sentence.
    #[serde(default)]
    pub red_control_note: String,
}

/// A scored `run` script the connector ships.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunScript {
    /// Script name, resolved as `scripts/<name>.jsonl`.
    pub name: String,
    /// What the script proves.
    #[serde(default)]
    pub purpose: String,
}

/// The connector manifest, as written in `connector.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorManifest {
    /// Directory name and lookup key.
    pub id: String,
    /// Human-facing name.
    pub name: String,
    /// Connector version, independent of the wiretap version.
    pub version: String,
    /// Stack family (`ai-agent`, `network-probe`, `llm-provider`, `web-stack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<ConnectorFamily>,
    /// One-line plain-language summary of what this connector watches.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    /// Searchable classification tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Where the application itself is maintained.
    #[serde(default)]
    pub owner_repo: String,
    /// Protocols this connector understands, for `connectors list`.
    #[serde(default)]
    pub protocols: Vec<String>,
    /// The in-binary stdio profile this connector's traffic is framed by, if
    /// any. A connector declares a profile; it never reimplements detection.
    #[serde(default)]
    pub profile: Option<String>,
    /// Transports the application is captured over, for the operator's sake.
    #[serde(default)]
    pub transports: Vec<String>,
    /// What wiretap cannot see of this application, stated plainly. Required,
    /// because a connector that claims no blind spots is the one that misleads.
    pub blind_spots: Vec<String>,
    /// Optional CLI defaults (`connector.toml` v1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<ConnectorDefaults>,
    /// Optional passive traffic-detection rules (`connector.toml` v1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect: Option<ConnectorDetect>,
    /// Optional bundled declarative rule presets (`rules/<name>.toml`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ConnectorRulePreset>,
    /// Optional plain-language CLI examples.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<ConnectorExample>,
    #[serde(default)]
    pub scripts: Vec<RunScript>,
    #[serde(default)]
    pub compare: Vec<CompareCorpus>,
}

const VALID_DEFAULT_MODES: [&str; 7] = [
    "proxy",
    "intercept",
    "exec",
    "shell",
    "stdio",
    "console",
    "tui",
];

fn validate_plain_text(
    text: &str,
    field: &str,
    max_len: usize,
    manifest_path: &str,
) -> Result<(), ConnectorError> {
    if text.len() > max_len {
        return Err(ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: format!("{field} exceeds {max_len} bytes"),
        });
    }
    if text.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: format!("{field} contains a control character"),
        });
    }
    Ok(())
}

impl ConnectorManifest {
    /// Validate the manifest's own fields, before any asset is touched.
    pub(super) fn validate(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        let invalid = |reason: &str| ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: reason.to_string(),
        };
        validate_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(invalid("name must be 1-128 characters"));
        }
        validate_plain_text(&self.name, "name", 128, manifest_path)?;
        if self.version.trim().is_empty() || self.version.len() > 64 {
            return Err(invalid("version must be 1-64 characters"));
        }
        validate_plain_text(&self.version, "version", 64, manifest_path)?;
        validate_plain_text(&self.summary, "summary", 256, manifest_path)?;
        if self.tags.len() > MAX_TAGS {
            return Err(invalid("too many tags (limit 16)"));
        }
        for tag in &self.tags {
            validate_id(tag)?;
        }
        if self.blind_spots.is_empty() {
            return Err(invalid(
                "blind_spots must name at least one thing wiretap cannot see of this application",
            ));
        }
        if self.scripts.len() > MAX_ASSETS_PER_KIND
            || self.compare.len() > MAX_ASSETS_PER_KIND
            || self.rules.len() > MAX_ASSETS_PER_KIND
        {
            return Err(invalid("too many declared assets"));
        }
        self.validate_defaults(manifest_path)?;
        self.validate_detect(manifest_path)?;
        self.validate_examples(manifest_path)?;
        self.validate_declared_assets(manifest_path)?;
        Ok(())
    }

    fn validate_defaults(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        let Some(defaults) = &self.defaults else {
            return Ok(());
        };
        if let Some(mode) = defaults.mode.as_deref()
            && !VALID_DEFAULT_MODES.contains(&mode)
        {
            return Err(ConnectorError::InvalidManifest {
                path: manifest_path.to_string(),
                reason: format!(
                    "defaults.mode {mode:?} is not one of {}",
                    VALID_DEFAULT_MODES.join(", ")
                ),
            });
        }
        if let Some(harness) = defaults.harness.as_deref() {
            crate::provider_streams::HarnessTarget::parse(harness).map_err(|reason| {
                ConnectorError::InvalidManifest {
                    path: manifest_path.to_string(),
                    reason: format!("defaults.harness: {reason}"),
                }
            })?;
        }
        if defaults.providers.len() > MAX_DETECT_ITEMS {
            return Err(ConnectorError::InvalidManifest {
                path: manifest_path.to_string(),
                reason: "defaults.providers exceeds 16 entries".to_string(),
            });
        }
        for provider in &defaults.providers {
            if crate::provider_streams::ProviderId::parse(provider).is_none() {
                return Err(ConnectorError::InvalidManifest {
                    path: manifest_path.to_string(),
                    reason: format!("defaults.providers: unknown provider {provider:?}"),
                });
            }
        }
        if let Some(rule_name) = defaults.rules.as_deref() {
            validate_asset_name(rule_name, manifest_path)?;
        }
        Ok(())
    }

    fn validate_detect(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        let Some(detect) = &self.detect else {
            return Ok(());
        };
        if detect.headers.len() > MAX_DETECT_ITEMS
            || detect.hosts.len() > MAX_DETECT_ITEMS
            || detect.paths.len() > MAX_DETECT_ITEMS
            || detect.ports.len() > MAX_DETECT_ITEMS
            || detect.content_types.len() > MAX_DETECT_ITEMS
            || detect.env_vars.len() > MAX_DETECT_ITEMS
        {
            return Err(ConnectorError::InvalidManifest {
                path: manifest_path.to_string(),
                reason: "detect section exceeds 16 entries per list".to_string(),
            });
        }
        for (field, items) in [
            ("detect.headers", &detect.headers),
            ("detect.hosts", &detect.hosts),
            ("detect.paths", &detect.paths),
            ("detect.content_types", &detect.content_types),
            ("detect.env_vars", &detect.env_vars),
        ] {
            for item in items {
                if item.trim().is_empty() {
                    return Err(ConnectorError::InvalidManifest {
                        path: manifest_path.to_string(),
                        reason: format!("{field} entries must not be empty"),
                    });
                }
                validate_plain_text(item, field, 128, manifest_path)?;
            }
        }
        Ok(())
    }

    fn validate_examples(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        if self.examples.len() > MAX_EXAMPLES {
            return Err(ConnectorError::InvalidManifest {
                path: manifest_path.to_string(),
                reason: "too many examples (limit 8)".to_string(),
            });
        }
        for example in &self.examples {
            if example.label.trim().is_empty() || example.command.trim().is_empty() {
                return Err(ConnectorError::InvalidManifest {
                    path: manifest_path.to_string(),
                    reason: "example label and command must be non-empty".to_string(),
                });
            }
            validate_plain_text(&example.label, "examples.label", 128, manifest_path)?;
            validate_plain_text(&example.command, "examples.command", 512, manifest_path)?;
        }
        Ok(())
    }

    fn validate_declared_assets(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        let invalid = |reason: &str| ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: reason.to_string(),
        };
        let mut seen = BTreeSet::new();
        for script in &self.scripts {
            validate_asset_name(&script.name, manifest_path)?;
            if !seen.insert(script.name.as_str()) {
                return Err(invalid("duplicate script name"));
            }
        }
        let mut seen_rules = BTreeSet::new();
        for rule in &self.rules {
            validate_asset_name(&rule.name, manifest_path)?;
            if !seen_rules.insert(rule.name.as_str()) {
                return Err(invalid("duplicate rule preset name"));
            }
        }
        let mut seen_compare = BTreeSet::new();
        for corpus in &self.compare {
            validate_asset_name(&corpus.name, manifest_path)?;
            if corpus.red_control.trim().is_empty() {
                return Err(ConnectorError::MissingRedControl {
                    corpus: corpus.name.clone(),
                });
            }
            validate_asset_name(&corpus.red_control, manifest_path)?;
            if corpus.red_control == corpus.name {
                return Err(invalid(
                    "a corpus cannot be its own red control; the mutant must be a separate file",
                ));
            }
            if !seen_compare.insert(corpus.name.as_str()) {
                return Err(invalid("duplicate compare corpus name"));
            }
        }
        Ok(())
    }
}

/// A loaded connector: its manifest, origin tier, and assets beside it.
#[derive(Debug, Clone, Serialize)]
pub struct Connector {
    pub manifest: ConnectorManifest,
    /// Lookup tier that supplied this connector (`explicit`, `workspace`, `user`, `built-in`).
    pub source: ConnectorSource,
    /// Directory this connector was loaded from (or `built-in://<id>` for embedded presets).
    pub root: PathBuf,
    /// Assets present, connector-relative, sorted.
    pub assets: Vec<String>,
}

impl Connector {
    /// Assets a connector declares but does not ship, connector-relative.
    pub fn missing_assets(&self) -> Vec<String> {
        let present: BTreeSet<&str> = self.assets.iter().map(String::as_str).collect();
        let mut missing = Vec::new();
        for script in &self.manifest.scripts {
            let rel = format!("scripts/{}.jsonl", script.name);
            if !present.contains(rel.as_str()) {
                missing.push(rel);
            }
        }
        for rule in &self.manifest.rules {
            let rel = format!("rules/{}.toml", rule.name);
            if !present.contains(rel.as_str()) {
                missing.push(rel);
            }
        }
        if let Some(default_rule) = self
            .manifest
            .defaults
            .as_ref()
            .and_then(|d| d.rules.as_deref())
        {
            let rel = format!("rules/{default_rule}.toml");
            if !present.contains(rel.as_str()) && !missing.contains(&rel) {
                missing.push(rel);
            }
        }
        for corpus in &self.manifest.compare {
            for name in [&corpus.name, &corpus.red_control] {
                let rel = format!("requests/{name}.jsonl");
                if !present.contains(rel.as_str()) && !missing.contains(&rel) {
                    missing.push(rel);
                }
            }
        }
        missing
    }
}

/// Which kind of asset a caller wants resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    /// A scored `run` script under `scripts/`.
    Script,
    /// A `compare` corpus under `requests/`.
    Requests,
}

impl AssetKind {
    pub(super) fn dir(self) -> &'static str {
        match self {
            Self::Script => "scripts",
            Self::Requests => "requests",
        }
    }

    pub(super) fn flag(self) -> &'static str {
        match self {
            Self::Script => "--script",
            Self::Requests => "--requests",
        }
    }
}

impl fmt::Display for AssetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.dir())
    }
}

/// Resolve `--connector <id>` plus an asset name to a path on disk.
///
/// With `--connector` the asset argument is a name, not a path. A path there
/// is refused rather than quietly preferred, because silently choosing one of
/// two sources is how a gate ends up proving something about a file nobody
/// meant to run.
pub fn resolve_asset(
    roots: &[PathBuf],
    id: &str,
    kind: AssetKind,
    name: &str,
) -> Result<PathBuf, ConnectorError> {
    if name.contains('/') || name.contains('\\') || name.ends_with(".jsonl") {
        return Err(ConnectorError::InvalidAsset {
            path: name.to_string(),
            reason: format!(
                "with --connector, {} takes an asset name, not a path; drop --connector to run \
                 a file by path",
                kind.flag()
            ),
        });
    }
    let connector = find(roots, id)?;
    validate_asset_name(name, MANIFEST_FILE)?;
    let rel = format!("{}/{name}.jsonl", kind.dir());
    if !connector.assets.iter().any(|asset| asset == &rel) {
        let available: Vec<&str> = connector
            .assets
            .iter()
            .filter(|asset| asset.starts_with(kind.dir()))
            .map(String::as_str)
            .collect();
        return Err(ConnectorError::InvalidAsset {
            path: rel,
            reason: if available.is_empty() {
                format!("connector {id} ships no {} assets", kind.dir())
            } else {
                format!("connector {id} ships {}", available.join(", "))
            },
        });
    }
    Ok(connector.root.join(rel))
}

pub(super) fn validate_id(id: &str) -> Result<(), ConnectorError> {
    let bad = |reason: &str| ConnectorError::InvalidId {
        id: id.to_string(),
        reason: reason.to_string(),
    };
    if id.is_empty() || id.len() > 64 {
        return Err(bad("must be 1-64 characters"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(bad("must be lowercase ascii letters, digits, or hyphens"));
    }
    if id.starts_with('-') || id.ends_with('-') {
        return Err(bad("must not start or end with a hyphen"));
    }
    Ok(())
}

/// An asset name is a plain file stem: no separators, no traversal, no dots.
pub(super) fn validate_asset_name(name: &str, manifest_path: &str) -> Result<(), ConnectorError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: format!(
                "asset name {name:?} must be 1-64 characters of lowercase ascii, digits, \
                 hyphen, or underscore"
            ),
        });
    }
    Ok(())
}
