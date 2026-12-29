//! Bounded discovery, 4-tier layered catalog lookup, containment, and verification.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::builtin::{
    builtin_connector_by_id, builtin_connectors, builtin_console_assets_by_id,
    builtin_rule_preset_toml,
};
use super::console::{read_lint, read_shapes};
use super::{
    AssetKind, Connector, ConnectorError, ConnectorManifest, ConnectorSource, MANIFEST_FILE,
    MAX_ASSET_BYTES, MAX_ASSETS_PER_KIND, MAX_MANIFEST_BYTES, validate_asset_name, validate_id,
};

/// Every JSONL asset directory a connector directory may carry.
const ASSET_DIRS: [&str; 3] = ["scripts", "requests", "fixtures"];
const RULES_DIR: &str = "rules";
const ASSET_FILES: [&str; 2] = ["shapes.jsonl", "lint.jsonl"];

/// Ordered lookup tiers for connector resolution.
///
/// When `--connectors-dir` is passed explicitly, lookup is strictly isolated to
/// that directory (`include_builtins = false`). When omitted, lookup merges
/// across 4 tiers (highest precedence wins per connector id):
/// 1. `WIRETAP_CONNECTORS_DIR` (if set and non-empty)
/// 2. `./connectors` and `./.wiretap/connectors` (workspace overrides)
/// 3. `~/.config/genesis-wiretap/connectors` (or `$XDG_CONFIG_HOME/...`)
/// 4. Built-in embedded presets (`connectors/builtin.rs`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupRoots {
    pub fs_roots: Vec<(ConnectorSource, PathBuf)>,
    pub include_builtins: bool,
}

fn canonicalize_or_raw(dir: &str) -> PathBuf {
    PathBuf::from(dir)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(dir))
}

fn user_connectors_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("genesis-wiretap")
                .join("connectors"),
        );
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    if home.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("genesis-wiretap")
            .join("connectors"),
    )
}

impl LookupRoots {
    /// Resolve lookup tiers from an optional `--connectors-dir` flag.
    pub fn resolve(explicit: Option<&str>) -> Self {
        if let Some(dir) = explicit {
            return Self {
                fs_roots: vec![(ConnectorSource::Explicit, canonicalize_or_raw(dir))],
                include_builtins: false,
            };
        }
        let mut fs_roots = Vec::with_capacity(4);
        if let Ok(env_dir) = std::env::var("WIRETAP_CONNECTORS_DIR")
            && !env_dir.trim().is_empty()
        {
            fs_roots.push((ConnectorSource::Explicit, canonicalize_or_raw(&env_dir)));
        }
        fs_roots.push((ConnectorSource::Workspace, PathBuf::from("connectors")));
        fs_roots.push((
            ConnectorSource::Workspace,
            PathBuf::from(".wiretap/connectors"),
        ));
        if let Some(user_dir) = user_connectors_dir() {
            fs_roots.push((ConnectorSource::User, user_dir));
        }
        Self {
            fs_roots,
            include_builtins: true,
        }
    }

    /// Build a strictly explicit filesystem-only lookup scope (no built-ins).
    pub fn explicit_dir(dir: PathBuf) -> Self {
        Self {
            fs_roots: vec![(ConnectorSource::Explicit, dir)],
            include_builtins: false,
        }
    }
}

/// Read a regular file under a byte bound, refusing anything that is not a
/// regular file. Mirrors the bounded manifest read `doctor` already uses.
pub(super) fn read_bounded(
    path: &Path,
    limit: usize,
    label: &str,
) -> Result<String, ConnectorError> {
    let unreadable = |reason: String| ConnectorError::Unreadable {
        path: label.to_string(),
        reason,
    };
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| unreadable(error.to_string()))?;
    if metadata.file_type().is_symlink() {
        return Err(ConnectorError::Containment {
            path: label.to_string(),
            reason: "is a symbolic link; a connector asset must be a regular file in the \
                     connector directory"
                .to_string(),
        });
    }
    if !metadata.is_file() {
        return Err(unreadable("is not a regular file".to_string()));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| unreadable(error.to_string()))?;
    let opened = file
        .metadata()
        .map_err(|error| unreadable(error.to_string()))?;
    if !opened.is_file() {
        return Err(unreadable("is not a regular file".to_string()));
    }
    let length = opened.len();
    if length > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(unreadable(format!(
            "is {length} bytes, above the {limit} byte bound"
        )));
    }
    // The file can grow between metadata and read. Bound the read itself.
    let mut bytes = Vec::new();
    file.take(crate::bounded_io::read_limit(limit))
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable(error.to_string()))?;
    if bytes.len() > limit {
        return Err(unreadable(format!("above the {limit} byte bound")));
    }
    String::from_utf8(bytes).map_err(|error| unreadable(format!("is not valid UTF-8: {error}")))
}

/// Refuse a path that leaves the containment root once symlinks are resolved.
pub(super) fn ensure_contained(
    root: &Path,
    candidate: &Path,
    label: &str,
) -> Result<(), ConnectorError> {
    let contained = |reason: &str| ConnectorError::Containment {
        path: label.to_string(),
        reason: reason.to_string(),
    };
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(contained("contains a parent-directory component"));
    }
    let real_root = root
        .canonicalize()
        .map_err(|error| contained(&format!("connectors root is unusable: {error}")))?;
    let real = candidate
        .canonicalize()
        .map_err(|error| contained(&error.to_string()))?;
    if !real.starts_with(&real_root) {
        return Err(contained(
            "resolves outside the connectors root; a connector cannot reach beyond its library",
        ));
    }
    Ok(())
}

/// Inspect a subdirectory without following symlinks. Returns `Ok(true)` only
/// when `path` is a real directory; returns `Err(Containment)` on any symlink.
fn require_real_subdir(path: &Path, label: &str) -> Result<bool, ConnectorError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ConnectorError::Containment {
            path: label.to_string(),
            reason: "is a symbolic link; connector subdirectories must be regular directories"
                .to_string(),
        }),
        Ok(meta) => Ok(meta.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ConnectorError::Unreadable {
            path: label.to_string(),
            reason: error.to_string(),
        }),
    }
}

/// Load one connector from a directory, validating the manifest and every
/// asset it ships. The directory name must equal the manifest id.
pub fn load_from_dir(root: &Path, dir: &Path) -> Result<Connector, ConnectorError> {
    load_from_dir_with_source(root, dir, ConnectorSource::Workspace)
}

fn load_from_dir_with_source(
    root: &Path,
    dir: &Path,
    source: ConnectorSource,
) -> Result<Connector, ConnectorError> {
    ensure_contained(root, dir, &dir.display().to_string())?;
    let manifest_path = dir.join(MANIFEST_FILE);
    let label = MANIFEST_FILE.to_string();
    let text = read_bounded(&manifest_path, MAX_MANIFEST_BYTES, &label)?;
    let manifest: ConnectorManifest =
        toml::from_str(&text).map_err(|error| ConnectorError::InvalidManifest {
            path: label.clone(),
            reason: error.message().to_string(),
        })?;
    manifest.validate(&label)?;

    let dir_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();
    if dir_name != manifest.id {
        return Err(ConnectorError::InvalidManifest {
            path: label,
            reason: format!(
                "id {:?} does not match its directory name {dir_name:?}",
                manifest.id
            ),
        });
    }

    let mut assets = Vec::new();
    for file in ASSET_FILES {
        let candidate = dir.join(file);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            ensure_contained(dir, &candidate, file)?;
            let text = read_bounded(&candidate, MAX_ASSET_BYTES, file)?;
            validate_jsonl(&text, file)?;
            assets.push(file.to_string());
        }
    }
    for sub in ASSET_DIRS {
        collect_jsonl_subdir(dir, sub, &mut assets)?;
    }
    collect_rules_subdir(dir, &mut assets)?;
    assets.sort();

    Ok(Connector {
        manifest,
        source,
        root: dir.to_path_buf(),
        assets,
    })
}

fn collect_jsonl_subdir(
    dir: &Path,
    sub: &str,
    assets: &mut Vec<String>,
) -> Result<(), ConnectorError> {
    let subdir = dir.join(sub);
    if !require_real_subdir(&subdir, sub)? {
        return Ok(());
    }
    ensure_contained(dir, &subdir, sub)?;
    let mut entries = Vec::new();
    let listing = std::fs::read_dir(&subdir).map_err(|error| ConnectorError::Unreadable {
        path: sub.to_string(),
        reason: error.to_string(),
    })?;
    for entry in listing {
        let entry = entry.map_err(|error| ConnectorError::Unreadable {
            path: sub.to_string(),
            reason: error.to_string(),
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".jsonl") {
            continue;
        }
        let rel = format!("{sub}/{name}");
        ensure_contained(dir, &path, &rel)?;
        let text = read_bounded(&path, MAX_ASSET_BYTES, &rel)?;
        validate_jsonl(&text, &rel)?;
        entries.push(rel);
        if entries.len() > MAX_ASSETS_PER_KIND {
            return Err(ConnectorError::InvalidAsset {
                path: sub.to_string(),
                reason: format!("more than {MAX_ASSETS_PER_KIND} assets in one directory"),
            });
        }
    }
    entries.sort();
    assets.append(&mut entries);
    Ok(())
}

fn collect_rules_subdir(dir: &Path, assets: &mut Vec<String>) -> Result<(), ConnectorError> {
    let subdir = dir.join(RULES_DIR);
    if !require_real_subdir(&subdir, RULES_DIR)? {
        return Ok(());
    }
    ensure_contained(dir, &subdir, RULES_DIR)?;
    let mut entries = Vec::new();
    let listing = std::fs::read_dir(&subdir).map_err(|error| ConnectorError::Unreadable {
        path: RULES_DIR.to_string(),
        reason: error.to_string(),
    })?;
    for entry in listing {
        let entry = entry.map_err(|error| ConnectorError::Unreadable {
            path: RULES_DIR.to_string(),
            reason: error.to_string(),
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".toml") {
            continue;
        }
        let rel = format!("{RULES_DIR}/{name}");
        ensure_contained(dir, &path, &rel)?;
        let text = read_bounded(&path, MAX_ASSET_BYTES, &rel)?;
        crate::rules::RuleEngine::from_toml_str(&text, &subdir).map_err(|reason| {
            ConnectorError::InvalidAsset {
                path: rel.clone(),
                reason,
            }
        })?;
        entries.push(rel);
        if entries.len() > MAX_ASSETS_PER_KIND {
            return Err(ConnectorError::InvalidAsset {
                path: RULES_DIR.to_string(),
                reason: format!("more than {MAX_ASSETS_PER_KIND} assets in one directory"),
            });
        }
    }
    entries.sort();
    assets.append(&mut entries);
    Ok(())
}

/// Each physical line consumes at least one byte, even a blank line.
pub(super) fn asset_lines<'a>(
    text: &'a str,
    file: &str,
) -> Result<impl Iterator<Item = (usize, &'a str)>, ConnectorError> {
    if text.len() > MAX_ASSET_BYTES {
        return Err(ConnectorError::InvalidAsset {
            path: file.to_string(),
            reason: format!("above the {MAX_ASSET_BYTES} byte bound"),
        });
    }
    Ok(text
        .lines()
        .take(MAX_ASSET_BYTES)
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty()))
}

/// Every non-empty line of an asset must be one JSON object.
pub(super) fn validate_jsonl(text: &str, label: &str) -> Result<(), ConnectorError> {
    for (index, line) in asset_lines(text, label)? {
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|error| ConnectorError::InvalidAsset {
                path: label.to_string(),
                reason: format!("line {}: {error}", index + 1),
            })?;
        if !value.is_object() {
            return Err(ConnectorError::InvalidAsset {
                path: label.to_string(),
                reason: format!("line {}: expected a JSON object", index + 1),
            });
        }
    }
    Ok(())
}

/// List every connector under a single root, in id order. A directory without a
/// manifest is skipped; a directory with a broken manifest is an error, so a
/// malformed connector cannot hide behind a quiet listing.
pub fn load_all(root: &Path) -> Result<Vec<Connector>, ConnectorError> {
    load_all_with_source(root, ConnectorSource::Workspace)
}

fn load_all_with_source(
    root: &Path,
    source: ConnectorSource,
) -> Result<Vec<Connector>, ConnectorError> {
    let metadata = std::fs::metadata(root).map_err(|error| ConnectorError::RootUnusable {
        root: root.to_path_buf(),
        reason: error.to_string(),
    })?;
    if !metadata.is_dir() {
        return Err(ConnectorError::RootUnusable {
            root: root.to_path_buf(),
            reason: "is not a directory".to_string(),
        });
    }
    let mut dirs = Vec::new();
    let listing = std::fs::read_dir(root).map_err(|error| ConnectorError::RootUnusable {
        root: root.to_path_buf(),
        reason: error.to_string(),
    })?;
    for entry in listing {
        let entry = entry.map_err(|error| ConnectorError::RootUnusable {
            root: root.to_path_buf(),
            reason: error.to_string(),
        })?;
        let path = entry.path();
        if path.is_dir() && path.join(MANIFEST_FILE).exists() {
            dirs.push(path);
        }
    }
    dirs.sort();
    let mut loaded = Vec::with_capacity(dirs.len());
    for dir in dirs {
        loaded.push(load_from_dir_with_source(root, &dir, source)?);
    }
    Ok(loaded)
}

/// Load merged connectors across all tiers in `lookup` (highest precedence wins per id).
pub fn load_catalog(lookup: &LookupRoots) -> Result<Vec<Connector>, ConnectorError> {
    let mut by_id: BTreeMap<String, Connector> = BTreeMap::new();
    for (source, root) in &lookup.fs_roots {
        if !root.is_dir() {
            continue;
        }
        for connector in load_all_with_source(root, *source)? {
            by_id
                .entry(connector.manifest.id.clone())
                .or_insert(connector);
        }
    }
    if lookup.include_builtins {
        for connector in builtin_connectors()? {
            by_id
                .entry(connector.manifest.id.clone())
                .or_insert(connector);
        }
    }
    Ok(by_id.into_values().collect())
}

/// Find one connector by id under the searched roots, in precedence order.
pub fn find(roots: &[PathBuf], id: &str) -> Result<Connector, ConnectorError> {
    validate_id(id)?;
    for root in roots {
        let candidate = root.join(id);
        if candidate.join(MANIFEST_FILE).exists() {
            return load_from_dir(root, &candidate);
        }
    }
    Err(ConnectorError::NotFound { id: id.to_string() })
}

/// Find one connector by id across the layered catalog (or isolated explicit dir).
pub fn find_in_catalog(lookup: &LookupRoots, id: &str) -> Result<Connector, ConnectorError> {
    validate_id(id)?;
    for (source, root) in &lookup.fs_roots {
        let candidate = root.join(id);
        if candidate.join(MANIFEST_FILE).exists() {
            return load_from_dir_with_source(root, &candidate, *source);
        }
    }
    if lookup.include_builtins
        && let Some(connector) = builtin_connector_by_id(id)?
    {
        return Ok(connector);
    }
    Err(ConnectorError::NotFound { id: id.to_string() })
}

/// Resolve an asset name for `run`/`compare` across the layered catalog.
pub fn resolve_asset_in_catalog(
    lookup: &LookupRoots,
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
    let connector = find_in_catalog(lookup, id)?;
    validate_asset_name(name, MANIFEST_FILE)?;
    if connector.source == ConnectorSource::BuiltIn {
        return Err(ConnectorError::InvalidAsset {
            path: format!("{}/{name}.jsonl", kind.dir()),
            reason: format!(
                "built-in connector {id} ships no on-disk {} file; run `genesis-wiretap \
                 connectors init {id}` to fork it locally and add custom {}",
                kind.dir(),
                kind.dir()
            ),
        });
    }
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

/// Load a connector's bundled TOML rule preset (`rules/<rule_name>.toml`).
pub fn load_rule_preset(
    lookup: &LookupRoots,
    id: &str,
    rule_name: &str,
) -> Result<crate::rules::RuleEngine, ConnectorError> {
    let connector = find_in_catalog(lookup, id)?;
    validate_asset_name(rule_name, MANIFEST_FILE)?;
    let rel = format!("{RULES_DIR}/{rule_name}.toml");
    if connector.source == ConnectorSource::BuiltIn {
        let Some(toml_str) = builtin_rule_preset_toml(&connector.manifest.id, rule_name) else {
            return Err(ConnectorError::InvalidAsset {
                path: rel,
                reason: format!("built-in connector {id} ships no rule preset {rule_name:?}"),
            });
        };
        return crate::rules::RuleEngine::from_toml_str_without_map_local(toml_str)
            .map_err(|reason| ConnectorError::InvalidAsset { path: rel, reason });
    }
    let rules_dir = connector.root.join(RULES_DIR);
    if !require_real_subdir(&rules_dir, RULES_DIR)? {
        return Err(ConnectorError::InvalidAsset {
            path: rel,
            reason: format!("connector {id} ships no rule preset {rule_name:?}"),
        });
    }
    ensure_contained(&connector.root, &rules_dir, RULES_DIR)?;
    let path = rules_dir.join(format!("{rule_name}.toml"));
    if std::fs::symlink_metadata(&path).is_err() {
        return Err(ConnectorError::InvalidAsset {
            path: rel,
            reason: format!("connector {id} ships no rule preset {rule_name:?}"),
        });
    }
    ensure_contained(&connector.root, &path, &rel)?;
    let text = read_bounded(&path, MAX_ASSET_BYTES, &rel)?;
    crate::rules::RuleEngine::from_toml_str(&text, &rules_dir)
        .map_err(|reason| ConnectorError::InvalidAsset { path: rel, reason })
}

/// Roots to search, in precedence order: an explicit directory, then the
/// repository-local library beside the working directory.
///
/// Kept intact for backwards compatibility; use [`LookupRoots::resolve`] for
/// 4-tier layered catalog lookup including built-in presets.
pub fn search_roots(explicit: Option<&str>) -> Vec<PathBuf> {
    match explicit {
        Some(dir) => vec![canonicalize_or_raw(dir)],
        None => vec![PathBuf::from("connectors")],
    }
}

/// `connectors check <id>` against explicit roots.
pub fn check(roots: &[PathBuf], id: &str) -> (String, i32) {
    let lookup = LookupRoots {
        fs_roots: roots
            .iter()
            .cloned()
            .map(|root| (ConnectorSource::Explicit, root))
            .collect(),
        include_builtins: false,
    };
    check_in_catalog(&lookup, id)
}

/// `connectors check <id>` across the layered catalog (or isolated explicit dir).
pub fn check_in_catalog(lookup: &LookupRoots, id: &str) -> (String, i32) {
    match find_in_catalog(lookup, id) {
        Err(error) => (format!("connector {id}: FAIL\n  {error}\n"), 1),
        Ok(connector) => {
            let missing = connector.missing_assets();
            if !missing.is_empty() {
                let mut report = format!("connector {id}: FAIL\n");
                for rel in &missing {
                    report.push_str("  declared but not shipped: ");
                    report.push_str(rel);
                    report.push('\n');
                }
                return (report, 1);
            }
            let mut failures = Vec::new();
            if connector.source == ConnectorSource::BuiltIn {
                if let Err(error) = builtin_console_assets_by_id(&connector.manifest.id) {
                    failures.push(failure_line(&error));
                }
            } else {
                if let Err(error) = read_shapes(&connector.root) {
                    failures.push(failure_line(&error));
                }
                if let Err(error) = read_lint(&connector.root) {
                    failures.push(failure_line(&error));
                }
            }
            if failures.is_empty() {
                (
                    format!(
                        "connector {id}: OK\n  source {}\n  version {}\n  {} asset(s)\n  {} blind spot(s) declared\n",
                        connector.source,
                        connector.manifest.version,
                        connector.assets.len(),
                        connector.manifest.blind_spots.len()
                    ),
                    0,
                )
            } else {
                let mut report = format!("connector {id}: FAIL\n");
                for line in failures {
                    report.push_str(&line);
                    report.push('\n');
                }
                (report, 1)
            }
        }
    }
}

/// One `check` line for a refusal, keeping the asset's own file name so the
/// operator knows which line to open.
fn failure_line(error: &ConnectorError) -> String {
    match error {
        ConnectorError::InvalidAsset { path, reason }
        | ConnectorError::Unreadable { path, reason }
        | ConnectorError::Containment { path, reason } => format!("  {path}: {reason}"),
        other => format!("  {other}"),
    }
}
