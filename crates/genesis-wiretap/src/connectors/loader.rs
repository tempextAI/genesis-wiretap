//! Bounded discovery, containment, and verification of connector directories.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::console::{read_lint, read_shapes};
use super::{
    Connector, ConnectorError, ConnectorManifest, MANIFEST_FILE, MAX_ASSET_BYTES,
    MAX_ASSETS_PER_KIND, MAX_MANIFEST_BYTES, validate_id,
};

/// Every asset kind a connector directory may carry.
const ASSET_DIRS: [&str; 3] = ["scripts", "requests", "fixtures"];
const ASSET_FILES: [&str; 2] = ["shapes.jsonl", "lint.jsonl"];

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

/// Refuse a path that leaves the connectors root once symlinks are resolved.
fn ensure_contained(root: &Path, candidate: &Path, label: &str) -> Result<(), ConnectorError> {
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

/// Load one connector from a directory, validating the manifest and every
/// asset it ships. The directory name must equal the manifest id.
pub fn load_from_dir(root: &Path, dir: &Path) -> Result<Connector, ConnectorError> {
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
        if candidate.exists() {
            let text = read_bounded(&candidate, MAX_ASSET_BYTES, file)?;
            validate_jsonl(&text, file)?;
            assets.push(file.to_string());
        }
    }
    for sub in ASSET_DIRS {
        let subdir = dir.join(sub);
        if !subdir.is_dir() {
            continue;
        }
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
            ensure_contained(root, &path, &rel)?;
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
    }
    assets.sort();

    Ok(Connector {
        manifest,
        root: dir.to_path_buf(),
        assets,
    })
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

/// List every connector under a root, in id order. A directory without a
/// manifest is skipped; a directory with a broken manifest is an error, so a
/// malformed connector cannot hide behind a quiet listing.
pub fn load_all(root: &Path) -> Result<Vec<Connector>, ConnectorError> {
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
    let mut loaded = Vec::new();
    for dir in dirs {
        loaded.push(load_from_dir(root, &dir)?);
    }
    Ok(loaded)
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

/// Roots to search, in precedence order: an explicit directory, then the
/// repository-local library beside the working directory.
///
/// An explicit root is resolved before use. `--connectors-dir ../lib` is a
/// path an operator can type, and the containment check that keeps a
/// connector's assets inside their library refuses a parent component; that
/// check guards the assets, so the root is resolved first and the check then
/// compares two resolved paths. A root that does not resolve is kept as
/// written, so the error names what the operator typed.
pub fn search_roots(explicit: Option<&str>) -> Vec<PathBuf> {
    match explicit {
        Some(dir) => vec![
            PathBuf::from(dir)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(dir)),
        ],
        None => vec![PathBuf::from("connectors")],
    }
}

/// `connectors check <id>`: load it, report what it declares but does not
/// ship, then parse the console assets. Returns the human report and the exit
/// code.
pub fn check(roots: &[PathBuf], id: &str) -> (String, i32) {
    match find(roots, id) {
        Err(error) => (format!("connector {id}: FAIL\n  {error}\n"), 1),
        Ok(connector) => {
            let missing = connector.missing_assets();
            if !missing.is_empty() {
                let mut report = format!("connector {id}: FAIL\n");
                for rel in &missing {
                    report.push_str(&format!("  declared but not shipped: {rel}\n"));
                }
                return (report, 1);
            }
            let mut failures = Vec::new();
            if let Err(error) = read_shapes(&connector.root) {
                failures.push(failure_line(&error));
            }
            if let Err(error) = read_lint(&connector.root) {
                failures.push(failure_line(&error));
            }
            if failures.is_empty() {
                (
                    format!(
                        "connector {id}: OK\n  version {}\n  {} asset(s)\n  {} blind spot(s) declared\n",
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
