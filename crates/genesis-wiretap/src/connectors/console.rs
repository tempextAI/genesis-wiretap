//! Console shapes, declarative lint rules, and markup-refusal validation.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::builtin::{builtin_console_assets_by_id, builtin_preset_summaries};
use super::loader::{LookupRoots, asset_lines, find, find_in_catalog, read_bounded};
use super::{
    ConnectorDetect, ConnectorError, ConnectorSource, MAX_ASSET_BYTES, MAX_ASSETS_PER_KIND,
};

const SHAPES_FILE: &str = "shapes.jsonl";
const LINT_FILE: &str = "lint.jsonl";
/// The only severities a lint rule may carry. Anything else is a typo that
/// would render as an unstyled diagnostic, so it is refused at load.
const LINT_SEVERITIES: [&str; 3] = ["bad", "warn", "info"];

/// A wire shape the console labels, declared as data. The console resolves
/// `test_field` (or every path in `all_of`) against a parsed body; it carries
/// no predicates of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shape {
    /// Label shown beside a recognized envelope.
    pub name: String,
    /// Dotted path into the parsed body; the shape matches when it resolves.
    #[serde(default)]
    pub test_field: Option<String>,
    /// Dotted paths, all of which must resolve for the shape to match.
    #[serde(default)]
    pub all_of: Vec<String>,
    /// Why the shape is worth naming, in one plain sentence.
    #[serde(default)]
    pub note: String,
}

/// One declarative console lint rule. `when` names an evaluator token the
/// console knows; there is no expression language and no executable payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintRule {
    /// Stable rule id, for cross-referencing a diagnostic.
    pub id: String,
    /// Exactly one of `bad`, `warn`, `info`.
    pub severity: String,
    /// The evaluator token.
    pub when: String,
    /// Token parameters. Values are literals, never expressions.
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
    /// Rules sharing a group: at most one fires, first match in file order.
    #[serde(default)]
    pub group: Option<String>,
    /// Diagnostic text; `{status}`, `{outcome}`, and `{reasons}` are replaced.
    pub message: String,
}

/// The connector data the console renders: shapes and lint rules, serialized
/// into the served HTML so the page needs no second request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsoleAssets {
    pub id: String,
    pub version: String,
    pub shapes: Vec<Shape>,
    pub lint: Vec<LintRule>,
}

/// Compact built-in preset payload embedded in `#connector-presets` for
/// passive browser auto-detection and one-click connector activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsolePresetSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detect: Option<ConnectorDetect>,
    pub shapes: Vec<Shape>,
    pub lint: Vec<LintRule>,
}

/// Evaluator tokens implemented identically by `assets/console.html` (`ruleFires`)
/// and `connectors::eval`.
///
/// The console's `switch` ends in `default: return false`, so a rule naming a
/// token it does not implement never fires — and a rule that cannot fire is
/// indistinguishable from a clean capture. The loader refuses such a rule
/// here rather than letting the console swallow it. `console_lint_tokens_match`
/// holds this list to the asset.
pub const KNOWN_LINT_TOKENS: [&str; 19] = [
    "body_contains",
    "cors_preflight_failed",
    "graphql_errors_present",
    "grpc_status_nonzero",
    "header_matches",
    "header_missing",
    "http_request_after_initialize_without_session_id",
    "http_status_at_least",
    "interact_without_get_screen",
    "json_200_object_matches_no_shape",
    "json_body_unparsed",
    "protocol_version_header_disagrees_with_negotiated",
    "redirect_host_mismatch",
    "request_body_too_large",
    "response_latency_at_least",
    "sse_buffered_stall",
    "tools_call_before_initialize",
    "verdict_outcome_not",
    "ws_upgrade_failed",
];

/// Built-in preset summaries for passive Web Workbench detection.
pub fn builtin_console_presets() -> Vec<ConsolePresetSummary> {
    builtin_preset_summaries()
}

/// The shapes and lint rules the console renders for one connector from explicit roots.
pub fn console_assets(roots: &[PathBuf], id: &str) -> Result<ConsoleAssets, ConnectorError> {
    let connector = find(roots, id)?;
    Ok(ConsoleAssets {
        id: connector.manifest.id,
        version: connector.manifest.version,
        shapes: read_shapes(&connector.root)?,
        lint: read_lint(&connector.root)?,
    })
}

/// Load console assets across the 4-tier catalog (or isolated explicit dir).
pub fn console_assets_in_catalog(
    lookup: &LookupRoots,
    id: &str,
) -> Result<ConsoleAssets, ConnectorError> {
    let connector = find_in_catalog(lookup, id)?;
    if connector.source == ConnectorSource::BuiltIn {
        return builtin_console_assets_by_id(&connector.manifest.id);
    }
    Ok(ConsoleAssets {
        id: connector.manifest.id,
        version: connector.manifest.version,
        shapes: read_shapes(&connector.root)?,
        lint: read_lint(&connector.root)?,
    })
}

/// Read `shapes.jsonl` if the connector ships it.
pub(super) fn read_shapes(dir: &Path) -> Result<Vec<Shape>, ConnectorError> {
    let path = dir.join(SHAPES_FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(Vec::new());
    }
    let text = read_bounded(&path, MAX_ASSET_BYTES, SHAPES_FILE)?;
    parse_shapes(&text, SHAPES_FILE)
}

/// Read `lint.jsonl` if the connector ships it.
pub(super) fn read_lint(dir: &Path) -> Result<Vec<LintRule>, ConnectorError> {
    let path = dir.join(LINT_FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(Vec::new());
    }
    let text = read_bounded(&path, MAX_ASSET_BYTES, LINT_FILE)?;
    parse_lint(&text, LINT_FILE)
}

pub(super) fn parse_shapes_checked(text: &str, file: &str) -> Result<Vec<Shape>, ConnectorError> {
    parse_shapes(text, file)
}

pub(super) fn parse_lint_checked(text: &str, file: &str) -> Result<Vec<LintRule>, ConnectorError> {
    parse_lint(text, file)
}

fn invalid_line(file: &str, line: usize, reason: impl fmt::Display) -> ConnectorError {
    ConnectorError::InvalidAsset {
        path: file.to_string(),
        reason: format!("line {line}: {reason}"),
    }
}

/// Refuse markup and script payloads anywhere in a connector text asset.
/// Assets are plain text: the console needs no markup from them, and a value
/// that carries markup is the one thing that must never reach the served page.
pub(super) fn refuse_markup(
    value: &serde_json::Value,
    file: &str,
    line: usize,
) -> Result<(), ConnectorError> {
    match value {
        serde_json::Value::String(text) => {
            if let Some(character) = text.chars().find(|c| matches!(c, '<' | '>' | '&')) {
                return Err(ConnectorError::InvalidAsset {
                    path: file.to_string(),
                    reason: format!(
                        "line {line}: markup character {character:?} in a connector text asset; \
                         assets are plain text and the console renders no markup from them"
                    ),
                });
            }
            let lowered = text.to_ascii_lowercase();
            if let Some(payload) = ["javascript:", "onerror="]
                .into_iter()
                .find(|probe| lowered.contains(probe))
            {
                return Err(ConnectorError::InvalidAsset {
                    path: file.to_string(),
                    reason: format!(
                        "line {line}: script payload {payload:?} in a connector text asset; \
                         assets are plain text and the console executes nothing from them"
                    ),
                });
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                refuse_markup(item, file, line)?;
            }
            Ok(())
        }
        serde_json::Value::Object(fields) => {
            for field in fields.values() {
                refuse_markup(field, file, line)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Parse an asset's non-empty lines into `(1-based line number, object)`,
/// refusing markup before any line is typed.
pub(super) fn asset_objects(
    text: &str,
    file: &str,
) -> Result<Vec<(usize, serde_json::Value)>, ConnectorError> {
    let lines: Vec<(usize, &str)> = asset_lines(text, file)?.collect();
    let mut out = Vec::with_capacity(lines.len());
    for (index, line) in lines {
        let line_number = index + 1;
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|error| invalid_line(file, line_number, error))?;
        if !value.is_object() {
            return Err(invalid_line(file, line_number, "expected a JSON object"));
        }
        refuse_markup(&value, file, line_number)?;
        out.push((line_number, value));
    }
    Ok(out)
}

fn parse_shapes(text: &str, file: &str) -> Result<Vec<Shape>, ConnectorError> {
    let objects = asset_objects(text, file)?;
    let mut shapes = Vec::with_capacity(objects.len().min(MAX_ASSETS_PER_KIND));
    for (line_number, value) in objects {
        let shape: Shape = serde_json::from_value(value)
            .map_err(|error| invalid_line(file, line_number, error))?;
        if shape.name.trim().is_empty() {
            return Err(invalid_line(file, line_number, "shape has no name"));
        }
        let named = shape
            .test_field
            .as_deref()
            .is_some_and(|field| !field.trim().is_empty());
        let all_named =
            !shape.all_of.is_empty() && shape.all_of.iter().all(|field| !field.trim().is_empty());
        if !named && !all_named {
            return Err(invalid_line(
                file,
                line_number,
                "shape names no field: give test_field or a non-empty all_of",
            ));
        }
        if shapes.len() >= MAX_ASSETS_PER_KIND {
            return Err(invalid_line(
                file,
                line_number,
                format!("more than {MAX_ASSETS_PER_KIND} shapes"),
            ));
        }
        shapes.push(shape);
    }
    Ok(shapes)
}

fn parse_lint(text: &str, file: &str) -> Result<Vec<LintRule>, ConnectorError> {
    let objects = asset_objects(text, file)?;
    let mut rules = Vec::with_capacity(objects.len().min(MAX_ASSETS_PER_KIND));
    for (line_number, value) in objects {
        let rule: LintRule = serde_json::from_value(value)
            .map_err(|error| invalid_line(file, line_number, error))?;
        if rule.id.trim().is_empty() {
            return Err(invalid_line(file, line_number, "rule has no id"));
        }
        if !LINT_SEVERITIES.contains(&rule.severity.as_str()) {
            return Err(invalid_line(
                file,
                line_number,
                format!("severity {:?} is not one of bad, warn, info", rule.severity),
            ));
        }
        if rule.when.trim().is_empty() {
            return Err(invalid_line(file, line_number, "rule names no when token"));
        }
        if !KNOWN_LINT_TOKENS.contains(&rule.when.as_str()) {
            return Err(invalid_line(
                file,
                line_number,
                format!(
                    "when token {:?} is not one the console evaluates ({}); a rule the \
                     console cannot evaluate never fires, which reads as a clean capture",
                    rule.when,
                    KNOWN_LINT_TOKENS.join(", ")
                ),
            ));
        }
        if rule.message.trim().is_empty() {
            return Err(invalid_line(file, line_number, "rule has no message"));
        }
        if rules.len() >= MAX_ASSETS_PER_KIND {
            return Err(invalid_line(
                file,
                line_number,
                format!("more than {MAX_ASSETS_PER_KIND} rules"),
            ));
        }
        rules.push(rule);
    }
    Ok(rules)
}
