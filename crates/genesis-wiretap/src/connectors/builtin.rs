//! Compiled-in Tier-4 predefined connector catalog.
//!
//! All 18 public clean-room presets live inline in `builtin_catalog.rs` (plus
//! internal-fleet presets in `builtin_internal.rs` when compiled with
//! `--features internal-fleet`), so `genesis-wiretap` runs from any directory
//! with zero external runtime files.

use std::path::PathBuf;
use std::sync::OnceLock;

use super::builtin_catalog::PUBLIC_PRESETS;
use super::console::{
    ConsoleAssets, ConsolePresetSummary, parse_lint_checked, parse_shapes_checked,
};
use super::{
    Connector, ConnectorError, ConnectorManifest, ConnectorSource, MANIFEST_FILE, MAX_ASSET_BYTES,
    MAX_MANIFEST_BYTES,
};

pub(super) struct EmbeddedPreset {
    pub id: &'static str,
    pub manifest_toml: &'static str,
    pub shapes_jsonl: &'static str,
    pub lint_jsonl: &'static str,
    pub rules: &'static [(&'static str, &'static str)],
}

fn all_embedded_presets() -> Vec<&'static EmbeddedPreset> {
    #[cfg(not(feature = "internal-fleet"))]
    {
        PUBLIC_PRESETS.iter().collect()
    }
}

fn find_preset(id: &str) -> Option<&'static EmbeddedPreset> {
    all_embedded_presets().into_iter().find(|p| p.id == id)
}

fn build_connector(preset: &EmbeddedPreset) -> Result<Connector, ConnectorError> {
    if preset.manifest_toml.len() > MAX_MANIFEST_BYTES {
        return Err(ConnectorError::InvalidManifest {
            path: MANIFEST_FILE.to_string(),
            reason: format!("built-in {} exceeds {MAX_MANIFEST_BYTES} bytes", preset.id),
        });
    }
    let manifest: ConnectorManifest =
        toml::from_str(preset.manifest_toml).map_err(|error| ConnectorError::InvalidManifest {
            path: format!("built-in://{}/{MANIFEST_FILE}", preset.id),
            reason: error.message().to_string(),
        })?;
    manifest.validate(MANIFEST_FILE)?;
    if manifest.id != preset.id {
        return Err(ConnectorError::InvalidManifest {
            path: MANIFEST_FILE.to_string(),
            reason: format!(
                "built-in id {:?} does not match {:?}",
                manifest.id, preset.id
            ),
        });
    }

    let mut assets = Vec::with_capacity(2 + preset.rules.len());
    if !preset.shapes_jsonl.is_empty() {
        if preset.shapes_jsonl.len() > MAX_ASSET_BYTES {
            return Err(ConnectorError::InvalidAsset {
                path: "shapes.jsonl".to_string(),
                reason: "above asset byte bound".to_string(),
            });
        }
        drop(parse_shapes_checked(preset.shapes_jsonl, "shapes.jsonl")?);
        assets.push("shapes.jsonl".to_string());
    }
    if !preset.lint_jsonl.is_empty() {
        if preset.lint_jsonl.len() > MAX_ASSET_BYTES {
            return Err(ConnectorError::InvalidAsset {
                path: "lint.jsonl".to_string(),
                reason: "above asset byte bound".to_string(),
            });
        }
        drop(parse_lint_checked(preset.lint_jsonl, "lint.jsonl")?);
        assets.push("lint.jsonl".to_string());
    }
    for &(rule_name, rule_toml) in preset.rules {
        let rel = format!("rules/{rule_name}.toml");
        drop(
            crate::rules::RuleEngine::from_toml_str_without_map_local(rule_toml).map_err(
                |reason| ConnectorError::InvalidAsset {
                    path: rel.clone(),
                    reason,
                },
            )?,
        );
        assets.push(rel);
    }
    assets.sort();

    Ok(Connector {
        manifest,
        source: ConnectorSource::BuiltIn,
        root: PathBuf::from(format!("built-in://{}", preset.id)),
        assets,
    })
}

/// Every built-in connector id in sorted order.
pub fn builtin_connector_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = all_embedded_presets().into_iter().map(|p| p.id).collect();
    ids.sort_unstable();
    ids
}

static BUILTIN_CACHE: OnceLock<Result<Vec<Connector>, ConnectorError>> = OnceLock::new();

/// Load and validate all compiled-in predefined connectors (cached after first parse).
pub fn builtin_connectors() -> Result<Vec<Connector>, ConnectorError> {
    BUILTIN_CACHE
        .get_or_init(|| {
            let presets = all_embedded_presets();
            let mut out = Vec::with_capacity(presets.len());
            for preset in presets {
                out.push(build_connector(preset)?);
            }
            out.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
            Ok(out)
        })
        .clone()
}

pub(super) fn builtin_connector_by_id(id: &str) -> Result<Option<Connector>, ConnectorError> {
    let Some(preset) = find_preset(id) else {
        return Ok(None);
    };
    build_connector(preset).map(Some)
}

pub(super) fn builtin_console_assets_by_id(id: &str) -> Result<ConsoleAssets, ConnectorError> {
    let Some(preset) = find_preset(id) else {
        return Err(ConnectorError::NotFound { id: id.to_string() });
    };
    let connector = build_connector(preset)?;
    let shapes = if preset.shapes_jsonl.is_empty() {
        Vec::new()
    } else {
        parse_shapes_checked(preset.shapes_jsonl, "shapes.jsonl")?
    };
    let lint = if preset.lint_jsonl.is_empty() {
        Vec::new()
    } else {
        parse_lint_checked(preset.lint_jsonl, "lint.jsonl")?
    };
    Ok(ConsoleAssets {
        id: connector.manifest.id,
        version: connector.manifest.version,
        shapes,
        lint,
    })
}

pub(super) fn builtin_rule_preset_toml(id: &str, rule_name: &str) -> Option<&'static str> {
    let preset = find_preset(id)?;
    preset
        .rules
        .iter()
        .find(|&&(name, _)| name == rule_name)
        .map(|&(_, toml_str)| toml_str)
}

pub(super) fn builtin_raw_files(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let preset = find_preset(id)?;
    Some((preset.manifest_toml, preset.shapes_jsonl, preset.lint_jsonl))
}

pub(super) fn builtin_rule_presets(id: &str) -> &'static [(&'static str, &'static str)] {
    find_preset(id).map_or(&[], |preset| preset.rules)
}

pub(super) fn builtin_preset_summaries() -> Vec<ConsolePresetSummary> {
    let presets = all_embedded_presets();
    let mut out = Vec::with_capacity(presets.len());
    for preset in presets {
        let Ok(connector) = build_connector(preset) else {
            continue;
        };
        let shapes = parse_shapes_checked(preset.shapes_jsonl, "shapes.jsonl").unwrap_or_default();
        let lint = parse_lint_checked(preset.lint_jsonl, "lint.jsonl").unwrap_or_default();
        out.push(ConsolePresetSummary {
            id: connector.manifest.id,
            name: connector.manifest.name,
            version: connector.manifest.version,
            family: connector.manifest.family.map(|f| f.as_str().to_string()),
            summary: connector.manifest.summary,
            detect: connector.manifest.detect,
            shapes,
            lint,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}
