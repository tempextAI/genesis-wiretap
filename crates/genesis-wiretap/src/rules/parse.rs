//! Strict TOML parsing, schema validation, and Map Local containment for wire rules.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use super::{
    MAX_MAP_LOCAL_BYTES, MAX_REPLACEMENTS_PER_RULE, MAX_RULE_DELAY_MS, MAX_RULES,
    MAX_RULES_FILE_BYTES,
};

pub(super) const MAX_HEADERS_PER_RULE: usize = 64;
pub(super) const MAX_RULE_ID_BYTES: usize = 128;
pub(super) const MAX_PATCH_DEPTH: usize = 16;
const MAX_GLOB_STEPS: usize = 16_777_216;
const MAX_PATH_COMPONENTS: usize = 64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    #[serde(default, alias = "rule")]
    pub rules: Vec<RuleSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub header: BTreeMap<String, String>,
    #[serde(default)]
    pub mcp_method: Option<String>,
    #[serde(default)]
    pub mcp_tool: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleAction {
    #[serde(default)]
    pub mock: Option<InlineReplySpec>,
    #[serde(default)]
    pub rewrite: Option<RewriteSpec>,
    #[serde(default)]
    pub fault: Option<FaultSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineReplySpec {
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub map_local: Option<String>,
    #[serde(default)]
    pub mcp_result: Option<serde_json::Value>,
    #[serde(default)]
    pub mcp_error: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteSpec {
    #[serde(default)]
    pub set_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_headers: Vec<String>,
    #[serde(default)]
    pub body_replace: Vec<ReplaceSpec>,
    #[serde(default)]
    pub mcp_args_patch: Option<serde_json::Value>,
    #[serde(default)]
    pub mcp_result_patch: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceSpec {
    pub find: String,
    pub replace: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultSpec {
    #[serde(default)]
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub abort: Option<bool>,
    #[serde(default)]
    pub rate_limit_rps: Option<u32>,
}

fn default_enabled() -> bool {
    true
}

pub(super) fn parse_rules_file(path: &Path) -> Result<(RulesFile, PathBuf), String> {
    let text = crate::bounded_io::read_text(path, MAX_RULES_FILE_BYTES)?;
    let base_dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let parsed = parse_rules_str(&text, &base_dir)?;
    Ok((parsed, base_dir))
}

pub(super) fn parse_rules_str(toml_text: &str, base_dir: &Path) -> Result<RulesFile, String> {
    if toml_text.len() > MAX_RULES_FILE_BYTES {
        return Err(format!(
            "rules input exceeds the {MAX_RULES_FILE_BYTES} byte limit"
        ));
    }
    let file: RulesFile =
        toml::from_str(toml_text).map_err(|error| format!("parse rules TOML: {error}"))?;
    validate_rules_file(&file, base_dir)?;
    Ok(file)
}

fn validate_rules_file(file: &RulesFile, base_dir: &Path) -> Result<(), String> {
    if file.rules.len() > MAX_RULES {
        return Err(format!(
            "rules file defines {} rules; limit is {MAX_RULES}",
            file.rules.len()
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for (index, rule) in file.rules.iter().enumerate() {
        validate_rule_id(&rule.id, index, &mut seen_ids)?;
        validate_match(&rule.id, &rule.matcher)?;
        validate_action(&rule.id, &rule.action, base_dir)?;
    }
    Ok(())
}

fn validate_rule_id(id: &str, index: usize, seen: &mut BTreeSet<String>) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_RULE_ID_BYTES {
        return Err(format!(
            "rule #{index} id must be 1..={MAX_RULE_ID_BYTES} bytes"
        ));
    }
    if id.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(format!("rule {id:?} id contains control characters"));
    }
    if !seen.insert(id.to_string()) {
        return Err(format!("duplicate rule id {id:?}"));
    }
    Ok(())
}

fn validate_match(rule_id: &str, matcher: &RuleMatch) -> Result<(), String> {
    let has_any = matcher.host.is_some()
        || matcher.method.is_some()
        || matcher.path.is_some()
        || !matcher.header.is_empty()
        || matcher.mcp_method.is_some()
        || matcher.mcp_tool.is_some();
    if !has_any {
        return Err(format!(
            "rule {rule_id:?} match block must specify at least one matcher"
        ));
    }
    for (field, value) in [
        ("host", matcher.host.as_deref()),
        ("method", matcher.method.as_deref()),
        ("path", matcher.path.as_deref()),
        ("mcp_method", matcher.mcp_method.as_deref()),
        ("mcp_tool", matcher.mcp_tool.as_deref()),
    ] {
        if let Some(text) = value {
            if text.is_empty() {
                return Err(format!("rule {rule_id:?} match.{field} must not be empty"));
            }
            if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
                return Err(format!(
                    "rule {rule_id:?} match.{field} contains control characters"
                ));
            }
        }
    }
    if matcher.header.len() > MAX_HEADERS_PER_RULE {
        return Err(format!(
            "rule {rule_id:?} match.header exceeds {MAX_HEADERS_PER_RULE} entries"
        ));
    }
    for (name, value) in &matcher.header {
        if !is_valid_header_name(name) {
            return Err(format!(
                "rule {rule_id:?} match.header has invalid RFC 9110 header name {name:?}"
            ));
        }
        if !is_valid_header_value(value) {
            return Err(format!(
                "rule {rule_id:?} match.header {name:?} has invalid header value"
            ));
        }
    }
    Ok(())
}

fn validate_action(rule_id: &str, action: &RuleAction, base_dir: &Path) -> Result<(), String> {
    if action.mock.is_none() && action.rewrite.is_none() && action.fault.is_none() {
        return Err(format!(
            "rule {rule_id:?} action must specify mock, rewrite, or fault"
        ));
    }
    if action.mock.is_some() && action.rewrite.is_some() {
        return Err(format!(
            "rule {rule_id:?} action cannot combine mock and rewrite"
        ));
    }
    if let Some(mock) = &action.mock {
        validate_mock(rule_id, mock, base_dir)?;
    }
    if let Some(rewrite) = &action.rewrite {
        validate_rewrite(rule_id, rewrite)?;
    }
    if let Some(fault) = &action.fault {
        validate_fault(rule_id, fault)?;
        if action.mock.is_some() && (fault.abort == Some(true) || fault.status.is_some()) {
            return Err(format!(
                "rule {rule_id:?} action cannot combine mock with fault abort or status"
            ));
        }
    }
    Ok(())
}

fn validate_mock(rule_id: &str, mock: &InlineReplySpec, base_dir: &Path) -> Result<(), String> {
    let has_any = mock.status.is_some()
        || mock.body.is_some()
        || mock.map_local.is_some()
        || mock.mcp_result.is_some()
        || mock.mcp_error.is_some();
    if !has_any {
        return Err(format!(
            "rule {rule_id:?} mock must set status, body, map_local, mcp_result, or mcp_error"
        ));
    }
    if let Some(status) = mock.status {
        validate_http_status(rule_id, "mock.status", status)?;
    }
    if mock.body.is_some() && mock.map_local.is_some() {
        return Err(format!(
            "rule {rule_id:?} mock cannot set both body and map_local"
        ));
    }
    if mock.mcp_result.is_some() && mock.mcp_error.is_some() {
        return Err(format!(
            "rule {rule_id:?} mock cannot set both mcp_result and mcp_error"
        ));
    }
    if let Some(body) = &mock.body
        && body.len() > MAX_MAP_LOCAL_BYTES
    {
        return Err(format!(
            "rule {rule_id:?} mock.body exceeds {MAX_MAP_LOCAL_BYTES} bytes"
        ));
    }
    validate_header_map(rule_id, "mock.headers", &mock.headers)?;
    if let Some(rel) = &mock.map_local {
        let _ = read_contained_map_local(base_dir, rel)
            .map_err(|error| format!("rule {rule_id:?} mock.map_local: {error}"))?;
    }
    Ok(())
}

fn validate_rewrite(rule_id: &str, rewrite: &RewriteSpec) -> Result<(), String> {
    let has_any = !rewrite.set_headers.is_empty()
        || !rewrite.remove_headers.is_empty()
        || !rewrite.body_replace.is_empty()
        || rewrite.mcp_args_patch.is_some()
        || rewrite.mcp_result_patch.is_some();
    if !has_any {
        return Err(format!(
            "rule {rule_id:?} rewrite must set at least one mutation"
        ));
    }
    validate_header_map(rule_id, "rewrite.set_headers", &rewrite.set_headers)?;
    if rewrite.remove_headers.len() > MAX_HEADERS_PER_RULE {
        return Err(format!(
            "rule {rule_id:?} rewrite.remove_headers exceeds {MAX_HEADERS_PER_RULE} entries"
        ));
    }
    for name in &rewrite.remove_headers {
        if !is_valid_header_name(name) {
            return Err(format!(
                "rule {rule_id:?} rewrite.remove_headers has invalid RFC 9110 header name {name:?}"
            ));
        }
    }
    if rewrite.body_replace.len() > MAX_REPLACEMENTS_PER_RULE {
        return Err(format!(
            "rule {rule_id:?} rewrite.body_replace exceeds {MAX_REPLACEMENTS_PER_RULE} entries"
        ));
    }
    for item in &rewrite.body_replace {
        if item.find.is_empty() {
            return Err(format!(
                "rule {rule_id:?} rewrite.body_replace.find must not be empty"
            ));
        }
        if item.replace.contains('\r') || item.replace.contains('\n') {
            return Err(format!(
                "rule {rule_id:?} rewrite.body_replace.replace must not contain CR or LF"
            ));
        }
    }
    if let Some(patch) = &rewrite.mcp_args_patch {
        validate_json_patch_object(rule_id, "rewrite.mcp_args_patch", patch)?;
    }
    if let Some(patch) = &rewrite.mcp_result_patch {
        validate_json_patch_object(rule_id, "rewrite.mcp_result_patch", patch)?;
    }
    Ok(())
}

fn validate_fault(rule_id: &str, fault: &FaultSpec) -> Result<(), String> {
    let has_any = fault.delay_ms.is_some()
        || fault.status.is_some()
        || fault.abort == Some(true)
        || fault.rate_limit_rps.is_some();
    if !has_any {
        return Err(format!(
            "rule {rule_id:?} fault must set delay_ms, status, abort, or rate_limit_rps"
        ));
    }
    if let Some(delay) = fault.delay_ms
        && delay > MAX_RULE_DELAY_MS
    {
        return Err(format!(
            "rule {rule_id:?} fault.delay_ms ({delay}) exceeds {MAX_RULE_DELAY_MS} ms limit"
        ));
    }
    if let Some(status) = fault.status {
        validate_http_status(rule_id, "fault.status", status)?;
    }
    if let Some(body) = &fault.body
        && body.len() > MAX_MAP_LOCAL_BYTES
    {
        return Err(format!(
            "rule {rule_id:?} fault.body exceeds {MAX_MAP_LOCAL_BYTES} bytes"
        ));
    }
    if let Some(rps) = fault.rate_limit_rps
        && rps == 0
    {
        return Err(format!(
            "rule {rule_id:?} fault.rate_limit_rps must be at least 1"
        ));
    }
    Ok(())
}

fn validate_http_status(rule_id: &str, field: &str, status: u16) -> Result<(), String> {
    if !(100..=599).contains(&status) {
        return Err(format!(
            "rule {rule_id:?} {field} ({status}) must be in 100..=599"
        ));
    }
    Ok(())
}

fn validate_header_map(
    rule_id: &str,
    field: &str,
    headers: &BTreeMap<String, String>,
) -> Result<(), String> {
    if headers.len() > MAX_HEADERS_PER_RULE {
        return Err(format!(
            "rule {rule_id:?} {field} exceeds {MAX_HEADERS_PER_RULE} entries"
        ));
    }
    for (name, value) in headers {
        if !is_valid_header_name(name) {
            return Err(format!(
                "rule {rule_id:?} {field} has invalid RFC 9110 header name {name:?}"
            ));
        }
        if !is_valid_header_value(value) {
            return Err(format!(
                "rule {rule_id:?} {field} header {name:?} contains CR, LF, or control bytes"
            ));
        }
    }
    Ok(())
}

fn validate_json_patch_object(
    rule_id: &str,
    field: &str,
    value: &serde_json::Value,
) -> Result<(), String> {
    if !value.is_object() {
        return Err(format!("rule {rule_id:?} {field} must be a JSON object"));
    }
    if json_nesting_depth(value) > MAX_PATCH_DEPTH {
        return Err(format!(
            "rule {rule_id:?} {field} exceeds nesting depth limit {MAX_PATCH_DEPTH}"
        ));
    }
    Ok(())
}

fn json_nesting_depth(root: &serde_json::Value) -> usize {
    const MAX_WALK_NODES: usize = 4096;
    let mut stack = vec![(root, 1usize)];
    let mut max_depth = 1usize;
    for _ in 0..MAX_WALK_NODES {
        let Some((node, depth)) = stack.pop() else {
            break;
        };
        if depth > max_depth {
            max_depth = depth;
        }
        if depth > MAX_PATCH_DEPTH {
            return depth;
        }
        match node {
            serde_json::Value::Object(map) => {
                for val in map.values() {
                    if stack.len() < MAX_WALK_NODES {
                        stack.push((val, depth + 1));
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for val in items {
                    if stack.len() < MAX_WALK_NODES {
                        stack.push((val, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
    max_depth
}

/// RFC 9110 Section 5.6.2 HTTP field-name token validation.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 {
        return false;
    }
    name.bytes().all(is_tchar)
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Reject CR, LF, NUL, and control characters other than horizontal tab.
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    if value.len() > 8192 {
        return false;
    }
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

/// Validate a relative `map_local` path against `base_dir`, refuse traversal
/// and symlink escapes, verify regular file metadata, and read up to
/// [`MAX_MAP_LOCAL_BYTES`].
pub(crate) fn read_contained_map_local(base_dir: &Path, rel: &str) -> Result<Vec<u8>, String> {
    if rel.is_empty() {
        return Err("path must not be empty".to_string());
    }
    if rel.bytes().any(|byte| byte == 0 || byte < 0x20) {
        return Err("path contains NUL or control characters".to_string());
    }
    if rel.starts_with('/') || rel.starts_with('\\') || rel.contains('\\') {
        return Err("path must be a relative POSIX path without backslashes".to_string());
    }

    let mut normal_segments = Vec::new();
    for component in Path::new(rel).components() {
        if normal_segments.len() >= MAX_PATH_COMPONENTS {
            return Err("path exceeds component depth limit".to_string());
        }
        match component {
            Component::Normal(segment) => {
                if segment.to_str().is_some_and(|s| s.contains(':')) {
                    return Err("path segment contains forbidden prefix separator".to_string());
                }
                normal_segments.push(segment.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err("path traversal ('..') is forbidden".to_string());
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err("absolute or prefixed path is forbidden".to_string());
            }
        }
    }
    if normal_segments.is_empty() {
        return Err("path must name a file".to_string());
    }

    let canonical_base = std::fs::canonicalize(base_dir)
        .map_err(|error| format!("resolve base directory: {error}"))?;

    // Reject symlinks on every intermediate segment as well as the leaf file.
    let mut cursor = canonical_base.clone();
    for segment in &normal_segments {
        cursor.push(segment);
        let meta = std::fs::symlink_metadata(&cursor)
            .map_err(|error| format!("inspect map_local target: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err("symlink escape refused for map_local target".to_string());
        }
    }

    let leaf_meta = std::fs::symlink_metadata(&cursor)
        .map_err(|error| format!("inspect map_local target: {error}"))?;
    if leaf_meta.is_dir() || !leaf_meta.is_file() {
        return Err("map_local target must be a regular file".to_string());
    }

    let canonical_target = std::fs::canonicalize(&cursor)
        .map_err(|error| format!("canonicalize map_local target: {error}"))?;
    if !canonical_target.starts_with(&canonical_base) || canonical_target == canonical_base {
        return Err("map_local target escapes rules base directory".to_string());
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&canonical_target)
        .map_err(|error| format!("open map_local file: {error}"))?;
    let open_meta = file
        .metadata()
        .map_err(|error| format!("stat map_local file: {error}"))?;
    if !open_meta.is_file() {
        return Err("map_local target must be a regular file".to_string());
    }
    let max_u64 = u64::try_from(MAX_MAP_LOCAL_BYTES).unwrap_or(u64::MAX);
    if open_meta.len() > max_u64 {
        return Err(format!(
            "map_local file exceeds the {MAX_MAP_LOCAL_BYTES} byte limit"
        ));
    }

    let mut bytes = Vec::new();
    file.take(crate::bounded_io::read_limit(MAX_MAP_LOCAL_BYTES))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read map_local file: {error}"))?;
    if bytes.len() > MAX_MAP_LOCAL_BYTES {
        return Err(format!(
            "map_local file exceeds the {MAX_MAP_LOCAL_BYTES} byte limit"
        ));
    }
    Ok(bytes)
}

/// Bounded iterative wildcard (`*`) glob matcher. Zero recursion, zero regex.
pub(super) fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let mut pat_chars: Vec<char> = Vec::with_capacity(pattern.len());
    let mut prev_star = false;
    for ch in pattern.chars() {
        if ch == '*' {
            if !prev_star {
                pat_chars.push('*');
                prev_star = true;
            }
        } else {
            pat_chars.push(if case_insensitive {
                ch.to_ascii_lowercase()
            } else {
                ch
            });
            prev_star = false;
        }
    }
    let txt_chars: Vec<char> = text
        .chars()
        .map(|ch| {
            if case_insensitive {
                ch.to_ascii_lowercase()
            } else {
                ch
            }
        })
        .collect();

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let max_steps = pat_chars
        .len()
        .saturating_add(1)
        .saturating_mul(txt_chars.len().saturating_add(1))
        .saturating_add(1)
        .min(MAX_GLOB_STEPS);

    for _ in 0..max_steps {
        if ti >= txt_chars.len() {
            break;
        }
        if pi < pat_chars.len() && pat_chars[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat_chars.len() && pat_chars[pi] == txt_chars[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    for _ in 0..pat_chars.len() {
        if pi < pat_chars.len() && pat_chars[pi] == '*' {
            pi += 1;
        } else {
            break;
        }
    }
    pi == pat_chars.len() && ti == txt_chars.len()
}
