//! Scaffold or fork a connector directory (`genesis-wiretap connectors init`).

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::builtin::{builtin_raw_files, builtin_rule_presets};
use super::loader::{LookupRoots, ensure_contained, find_in_catalog, read_bounded};
use super::{
    ConnectorError, ConnectorManifest, ConnectorSource, MANIFEST_FILE, MAX_ASSET_BYTES,
    MAX_ASSETS_PER_KIND, MAX_MANIFEST_BYTES, validate_id,
};

fn rewrite_manifest_id(manifest_toml: &str, new_id: &str) -> Result<String, ConnectorError> {
    let mut replaced = false;
    let mut in_table = false;
    let mut in_multiline: Option<&'static str> = None;
    let mut out = String::with_capacity(manifest_toml.len() + new_id.len());
    for line in manifest_toml.lines() {
        let trimmed = line.trim_start();
        if let Some(delim) = in_multiline {
            if trimmed.contains(delim) {
                in_multiline = None;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if !in_table && trimmed.starts_with('[') {
            in_table = true;
        }
        if !replaced
            && !in_table
            && let Some(rest) = trimmed.strip_prefix("id")
            && rest.trim_start().starts_with('=')
        {
            out.push_str("id = \"");
            out.push_str(new_id);
            out.push_str("\"\n");
            replaced = true;
            continue;
        }
        for delim in ["\"\"\"", "'''"] {
            if line.matches(delim).count() % 2 == 1 {
                in_multiline = Some(delim);
                break;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if !replaced {
        out = format!("id = \"{new_id}\"\n{out}");
    }
    let parsed: ConnectorManifest =
        toml::from_str(&out).map_err(|error| ConnectorError::InvalidManifest {
            path: MANIFEST_FILE.to_string(),
            reason: format!("rewritten manifest invalid: {}", error.message()),
        })?;
    parsed.validate(MANIFEST_FILE)?;
    if parsed.id != new_id {
        return Err(ConnectorError::InvalidManifest {
            path: MANIFEST_FILE.to_string(),
            reason: format!(
                "rewritten manifest id {:?} did not match requested {new_id:?}",
                parsed.id
            ),
        });
    }
    Ok(out)
}

fn starter_manifest(id: &str) -> String {
    format!(
        "id = \"{id}\"\n\
         name = \"{id} Connector\"\n\
         version = \"0.1.0\"\n\
         family = \"web-stack\"\n\
         summary = \"Custom wiretap connector for {id}\"\n\
         protocols = [\"http\", \"json\"]\n\
         transports = [\"http\"]\n\
         \n\
         blind_spots = [\n\
           \"control and HTTP wire exchanges only; server-internal state is not observed\",\n\
           \"bodies larger than --max-body-bytes are truncated with a capture marker\",\n\
         ]\n\
         \n\
         [defaults]\n\
         mode = \"proxy\"\n\
         \n\
         [[examples]]\n\
         label = \"Watch local HTTP traffic\"\n\
         command = \"genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --connector {id} --open\"\n"
    )
}

const STARTER_SHAPES: &str = "{\"name\":\"health\",\"test_field\":\"status\",\"note\":\"health endpoint payload\"}\n\
{\"name\":\"error object\",\"test_field\":\"error\",\"note\":\"structured error response\"}\n";

const STARTER_LINT: &str = "{\"id\":\"custom.http.server-error\",\"severity\":\"bad\",\"when\":\"http_status_at_least\",\"params\":{\"status\":500},\"group\":\"http-status\",\"message\":\"HTTP {status} server error\"}\n\
{\"id\":\"custom.http.client-error\",\"severity\":\"warn\",\"when\":\"http_status_at_least\",\"params\":{\"status\":400},\"group\":\"http-status\",\"message\":\"HTTP {status} client error\"}\n\
{\"id\":\"custom.json.unparsed\",\"severity\":\"bad\",\"when\":\"json_body_unparsed\",\"message\":\"response declared application/json but body did not parse\"}\n";

fn write_regular_bytes(path: &Path, content: &[u8]) -> Result<(), ConnectorError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| ConnectorError::Unreadable {
            path: parent.display().to_string(),
            reason: error.to_string(),
        })?;
    }
    crate::atomic_io::replace_private(path, content).map_err(|error| ConnectorError::Unreadable {
        path: path.display().to_string(),
        reason: error.to_string(),
    })
}

fn read_bounded_bytes(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, ConnectorError> {
    let unreadable = |reason: String| ConnectorError::Unreadable {
        path: label.to_string(),
        reason,
    };
    let meta = std::fs::symlink_metadata(path).map_err(|error| unreadable(error.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(ConnectorError::Containment {
            path: label.to_string(),
            reason: "is a symbolic link; refusing to copy symlinked connector fixture".to_string(),
        });
    }
    if !meta.is_file() {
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
    if opened.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(unreadable(format!("above the {limit} byte bound")));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0).min(limit));
    file.take(crate::bounded_io::read_limit(limit))
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable(error.to_string()))?;
    if bytes.len() > limit {
        return Err(unreadable(format!("above the {limit} byte bound")));
    }
    Ok(bytes)
}

fn copy_rules_siblings(src_root: &Path, dest: &Path) -> Result<(), ConnectorError> {
    let src_rules = src_root.join("rules");
    let Ok(meta) = std::fs::symlink_metadata(&src_rules) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(ConnectorError::Containment {
            path: "rules".to_string(),
            reason: "rules directory is a symbolic link".to_string(),
        });
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let listing = std::fs::read_dir(&src_rules).map_err(|error| ConnectorError::Unreadable {
        path: "rules".to_string(),
        reason: error.to_string(),
    })?;
    let mut copied = 0usize;
    for entry in listing {
        let entry = entry.map_err(|error| ConnectorError::Unreadable {
            path: "rules".to_string(),
            reason: error.to_string(),
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".toml") {
            continue;
        }
        let rel = format!("rules/{name}");
        ensure_contained(src_root, &path, &rel)?;
        let entry_meta =
            std::fs::symlink_metadata(&path).map_err(|error| ConnectorError::Unreadable {
                path: rel.clone(),
                reason: error.to_string(),
            })?;
        if entry_meta.file_type().is_symlink() {
            return Err(ConnectorError::Containment {
                path: rel,
                reason: "is a symbolic link inside rules/".to_string(),
            });
        }
        if !entry_meta.is_file() {
            continue;
        }
        copied += 1;
        if copied > MAX_ASSETS_PER_KIND {
            return Err(ConnectorError::InvalidAsset {
                path: "rules".to_string(),
                reason: format!("more than {MAX_ASSETS_PER_KIND} sibling fixtures in rules/"),
            });
        }
        let bytes = read_bounded_bytes(&path, MAX_ASSET_BYTES, &rel)?;
        write_regular_bytes(&dest.join(&rel), &bytes)?;
    }
    Ok(())
}

fn validate_output_dir(out_dir: &Path, dest: &Path) -> Result<(), ConnectorError> {
    if out_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ConnectorError::Containment {
            path: out_dir.display().to_string(),
            reason: "output directory must not contain parent-directory (`..`) components"
                .to_string(),
        });
    }
    if let Ok(meta) = std::fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() {
            return Err(ConnectorError::Containment {
                path: out_dir.display().to_string(),
                reason: "output directory must not be a symbolic link".to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(ConnectorError::Containment {
                path: out_dir.display().to_string(),
                reason: "output path exists and is not a directory".to_string(),
            });
        }
    }
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(ConnectorError::Containment {
            path: dest.display().to_string(),
            reason: "connector directory already exists; refusing to overwrite".to_string(),
        });
    }
    Ok(())
}

fn write_builtin_fork(
    connector: &super::Connector,
    target_id: &str,
    dest: &Path,
) -> Result<(), ConnectorError> {
    let Some((manifest_toml, shapes, lint)) = builtin_raw_files(&connector.manifest.id) else {
        return Err(ConnectorError::NotFound {
            id: connector.manifest.id.clone(),
        });
    };
    let manifest_out = if connector.manifest.id == target_id {
        manifest_toml.to_string()
    } else {
        rewrite_manifest_id(manifest_toml, target_id)?
    };
    write_regular_bytes(&dest.join(MANIFEST_FILE), manifest_out.as_bytes())?;
    if !shapes.is_empty() {
        write_regular_bytes(&dest.join("shapes.jsonl"), shapes.as_bytes())?;
    }
    if !lint.is_empty() {
        write_regular_bytes(&dest.join("lint.jsonl"), lint.as_bytes())?;
    }
    for (rule_name, rule_toml) in builtin_rule_presets(&connector.manifest.id) {
        write_regular_bytes(
            &dest.join("rules").join(format!("{rule_name}.toml")),
            rule_toml.as_bytes(),
        )?;
    }
    Ok(())
}

fn write_disk_fork(
    connector: &super::Connector,
    target_id: &str,
    dest: &Path,
) -> Result<(), ConnectorError> {
    let manifest_raw = read_bounded(
        &connector.root.join(MANIFEST_FILE),
        MAX_MANIFEST_BYTES,
        MANIFEST_FILE,
    )?;
    let manifest_out = if connector.manifest.id == target_id {
        manifest_raw
    } else {
        rewrite_manifest_id(&manifest_raw, target_id)?
    };
    write_regular_bytes(&dest.join(MANIFEST_FILE), manifest_out.as_bytes())?;
    for rel in &connector.assets {
        let text = read_bounded(&connector.root.join(rel), MAX_ASSET_BYTES, rel)?;
        write_regular_bytes(&dest.join(rel), text.as_bytes())?;
    }
    copy_rules_siblings(&connector.root, dest)?;
    Ok(())
}

fn write_starter_connector(target_id: &str, dest: &Path) -> Result<(), ConnectorError> {
    write_regular_bytes(
        &dest.join(MANIFEST_FILE),
        starter_manifest(target_id).as_bytes(),
    )?;
    write_regular_bytes(&dest.join("shapes.jsonl"), STARTER_SHAPES.as_bytes())?;
    write_regular_bytes(&dest.join("lint.jsonl"), STARTER_LINT.as_bytes())?;
    Ok(())
}

/// Scaffold a new connector or fork an existing built-in/disk connector into
/// `<out_dir>/<target_id>/`. Refuses to overwrite an existing directory or
/// follow symlinks at `out_dir` or `dest`.
pub fn init_connector(
    lookup: &LookupRoots,
    target_id: &str,
    from_id: Option<&str>,
    out_dir: &Path,
) -> Result<PathBuf, ConnectorError> {
    validate_id(target_id)?;
    if let Some(src_id) = from_id {
        validate_id(src_id)?;
    }
    let dest = out_dir.join(target_id);
    validate_output_dir(out_dir, &dest)?;

    // Determine source connector: explicit `--from <id>`, or implicit fork when
    // `target_id` already exists in the catalog (for customizing a built-in).
    let source_id = from_id.unwrap_or(target_id);
    let existing = match find_in_catalog(lookup, source_id) {
        Ok(connector) => Some(connector),
        Err(ConnectorError::NotFound { .. }) if from_id.is_none() => None,
        Err(error) => return Err(error),
    };

    std::fs::create_dir_all(out_dir).map_err(|error| ConnectorError::Unreadable {
        path: out_dir.display().to_string(),
        reason: error.to_string(),
    })?;
    // Atomic directory creation guarantees `dest` is brand-new before rollback could remove it.
    std::fs::create_dir(&dest).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            ConnectorError::Containment {
                path: dest.display().to_string(),
                reason: "connector directory already exists; refusing to overwrite".to_string(),
            }
        } else {
            ConnectorError::Unreadable {
                path: dest.display().to_string(),
                reason: error.to_string(),
            }
        }
    })?;

    let write_outcome = match existing {
        Some(ref connector) if connector.source == ConnectorSource::BuiltIn => {
            write_builtin_fork(connector, target_id, &dest)
        }
        Some(ref connector) => write_disk_fork(connector, target_id, &dest),
        None => write_starter_connector(target_id, &dest),
    };

    if let Err(error) = write_outcome {
        if let Err(clean_err) = std::fs::remove_dir_all(&dest) {
            eprintln!(
                "genesis-wiretap: cleanup partial connector dir {}: {clean_err}",
                dest.display()
            );
        }
        return Err(error);
    }

    Ok(dest)
}
