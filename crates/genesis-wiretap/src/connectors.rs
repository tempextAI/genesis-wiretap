//! Per-application connector library: `connectors list|show|check`.
//!
//! A connector is one versioned directory describing a single application
//! wiretap is pointed at. It carries data, never code: a manifest, the wire
//! shapes the application is known to produce, declarative lint rules, scored
//! `run` scripts, `compare` corpora, and captures. Design of record:
//! `docs/plans/connector-library-2026-09-11.md`.
//!
//! Two rules give the library its value and are enforced at load:
//!
//! - Every declared `compare` corpus names a red control. A corpus whose
//!   mutant nobody committed is a corpus whose green result means nothing.
//! - Nothing is read unbounded, and nothing outside the connectors root is
//!   read at all. A connector may arrive from anywhere a capture can.

mod console;
mod loader;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use console::{ConsoleAssets, KNOWN_LINT_TOKENS, LintRule, Shape, console_assets};
pub use loader::{check, find, load_all, load_from_dir, search_roots};

/// Manifest byte bound. A manifest is a short description, not a document.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Byte bound for any single asset (shapes, lint, a script, a corpus).
pub const MAX_ASSET_BYTES: usize = 1024 * 1024;
/// Bound on how many assets one connector may declare, per kind.
pub const MAX_ASSETS_PER_KIND: usize = 64;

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
    /// An asset did not parse as the JSONL its kind requires.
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
    #[serde(default)]
    pub scripts: Vec<RunScript>,
    #[serde(default)]
    pub compare: Vec<CompareCorpus>,
}

impl ConnectorManifest {
    /// Validate the manifest's own fields, before any asset is touched.
    fn validate(&self, manifest_path: &str) -> Result<(), ConnectorError> {
        let invalid = |reason: &str| ConnectorError::InvalidManifest {
            path: manifest_path.to_string(),
            reason: reason.to_string(),
        };
        validate_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(invalid("name must be 1-128 characters"));
        }
        if self.version.trim().is_empty() || self.version.len() > 64 {
            return Err(invalid("version must be 1-64 characters"));
        }
        if self.blind_spots.is_empty() {
            return Err(invalid(
                "blind_spots must name at least one thing wiretap cannot see of this application",
            ));
        }
        if self.scripts.len() > MAX_ASSETS_PER_KIND || self.compare.len() > MAX_ASSETS_PER_KIND {
            return Err(invalid("too many declared assets"));
        }
        let mut seen = BTreeSet::new();
        for script in &self.scripts {
            validate_asset_name(&script.name, manifest_path)?;
            if !seen.insert(script.name.as_str()) {
                return Err(invalid("duplicate script name"));
            }
        }
        let mut seen = BTreeSet::new();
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
            if !seen.insert(corpus.name.as_str()) {
                return Err(invalid("duplicate compare corpus name"));
            }
        }
        Ok(())
    }
}

/// A loaded connector: its manifest, and the assets found beside it.
#[derive(Debug, Clone, Serialize)]
pub struct Connector {
    pub manifest: ConnectorManifest,
    /// Directory this connector was loaded from.
    pub root: PathBuf,
    /// Assets present on disk, connector-relative, sorted.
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
    fn dir(self) -> &'static str {
        match self {
            Self::Script => "scripts",
            Self::Requests => "requests",
        }
    }

    fn flag(self) -> &'static str {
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

fn validate_id(id: &str) -> Result<(), ConnectorError> {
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
fn validate_asset_name(name: &str, manifest_path: &str) -> Result<(), ConnectorError> {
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
