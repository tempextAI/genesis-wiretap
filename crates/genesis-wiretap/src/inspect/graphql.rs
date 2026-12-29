//! Native bounded GraphQL request and response inspector.
//!
//! Parses GraphQL JSON POST, batched JSON POST, raw `application/graphql`, and
//! GET query-string operations without external dependencies or recursion.
//! Summaries record operation metadata and variable type labels only, never raw
//! variable values.

use serde_json::Value;
use std::collections::BTreeMap;

/// Maximum input bytes inspected for a single GraphQL request or response body.
pub const MAX_GQL_BYTES: usize = 64 * 1024;
/// Maximum lexer tokens scanned from a GraphQL document.
pub const MAX_GQL_TOKENS: usize = 4096;
/// Maximum top-level root fields recorded per GraphQL operation.
pub const MAX_ROOT_FIELDS: usize = 16;
/// Maximum batched operations inspected from a JSON array request or response.
pub const MAX_GQL_BATCH: usize = 16;
/// Maximum GraphQL errors extracted from a response payload.
pub const MAX_GQL_ERRORS: usize = 16;

const MAX_GQL_VARIABLES: usize = 64;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_ERROR_MESSAGE_BYTES: usize = 256;
const MAX_QUERY_PARAMS: usize = 64;
const SUMMARY_ROOT_FIELDS: usize = 4;

/// Structured GraphQL error entry extracted from a response `errors` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlError {
    pub message: String,
    pub path: Option<String>,
    pub code: Option<String>,
}

/// Decoded GraphQL operation metadata for one HTTP exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlInfo {
    /// `"query"` | `"mutation"` | `"subscription"` | `"persisted"` | `"batch"`.
    pub operation_type: &'static str,
    pub operation_name: Option<String>,
    pub root_fields: Vec<String>,
    /// Variable names paired with JSON type labels only (never raw values).
    pub variable_keys: Vec<(String, &'static str)>,
    pub persisted_hash: Option<String>,
    pub batch_len: Option<usize>,
    pub errors: Vec<GraphQlError>,
}

impl GraphQlInfo {
    /// True when the paired response reported one or more GraphQL errors.
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Concise privacy-safe summary suitable for tables and CLI tail lines.
    pub fn summary(&self) -> String {
        let mut out = format!("GQL {}", self.operation_type);
        if self.operation_type == "batch"
            && let Some(count) = self.batch_len
        {
            append_fmt(&mut out, format_args!(" [{count}]"));
        }
        if let Some(name) = self.operation_name.as_deref() {
            out.push(' ');
            out.push_str(name);
        }
        if !self.root_fields.is_empty() {
            let shown: Vec<&str> = self
                .root_fields
                .iter()
                .take(SUMMARY_ROOT_FIELDS)
                .map(String::as_str)
                .collect();
            out.push_str(" (");
            out.push_str(&shown.join(", "));
            if self.root_fields.len() > SUMMARY_ROOT_FIELDS {
                append_fmt(
                    &mut out,
                    format_args!(", +{}", self.root_fields.len() - SUMMARY_ROOT_FIELDS),
                );
            }
            out.push(')');
        } else if self.operation_type == "persisted"
            && let Some(hash) = self.persisted_hash.as_deref()
        {
            let prefix_end = hash.floor_char_boundary(8.min(hash.len()));
            out.push_str(" #");
            out.push_str(&hash[..prefix_end]);
        }
        if !self.errors.is_empty() {
            let count = self.errors.len();
            let unit = if count == 1 { "err" } else { "errs" };
            append_fmt(&mut out, format_args!(" [{count} {unit}]"));
        }
        out
    }
}

fn append_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(buf, args).is_err() {
        buf.push_str("<fmt-error>");
    }
}

/// Inspect an HTTP request for GraphQL JSON POST, batched POST, raw
/// `application/graphql`, or GET query-string operations.
pub fn inspect_request(
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
) -> Option<GraphQlInfo> {
    if method.contains(' ') || matches!(method, "RPC" | "NOTIFY") {
        return None;
    }
    if method.eq_ignore_ascii_case("GET") {
        return inspect_get_query(path);
    }
    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let text = body.map(str::trim).filter(|text| !text.is_empty())?;
    if text.len() > MAX_GQL_BYTES {
        return None;
    }
    let content_type = content_type_media(headers);
    if content_type.as_deref() == Some("application/graphql") {
        return inspect_raw_document(text, None, Vec::new(), None);
    }
    if !text.starts_with('{') && !text.starts_with('[') {
        return None;
    }
    let value: Value = serde_json::from_str(text).ok()?;
    match &value {
        Value::Object(map) => inspect_json_object(map),
        Value::Array(items) => inspect_json_batch(items),
        _ => None,
    }
}

/// Extract GraphQL `errors` entries from a single or batched JSON response.
pub fn apply_response(info: &mut GraphQlInfo, body: Option<&str>) {
    let Some(text) = body.map(str::trim).filter(|text| !text.is_empty()) else {
        return;
    };
    if text.len() > MAX_GQL_BYTES {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match &value {
        Value::Object(map) => extract_errors_from_object(map, &mut info.errors),
        Value::Array(items) => {
            for item in items.iter().take(MAX_GQL_BATCH) {
                if info.errors.len() >= MAX_GQL_ERRORS {
                    break;
                }
                if let Value::Object(map) = item {
                    extract_errors_from_object(map, &mut info.errors);
                }
            }
        }
        _ => {}
    }
}

fn content_type_media(headers: &BTreeMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
}

fn inspect_get_query(path: &str) -> Option<GraphQlInfo> {
    let without_fragment = path.split_once('#').map_or(path, |(head, _)| head);
    let (_, query_str) = without_fragment.split_once('?')?;
    if query_str.is_empty() || query_str.len() > MAX_GQL_BYTES {
        return None;
    }
    let mut gql_query: Option<String> = None;
    let mut op_name: Option<String> = None;
    let mut variables: Option<String> = None;
    let mut extensions: Option<String> = None;

    for pair in query_str.split('&').take(MAX_QUERY_PARAMS) {
        let Some((raw_key, raw_val)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode(raw_key);
        if key == "query" {
            gql_query = Some(percent_decode(raw_val));
        } else if key == "operationName" {
            op_name = Some(percent_decode(raw_val));
        } else if key == "variables" {
            variables = Some(percent_decode(raw_val));
        } else if key == "extensions" {
            extensions = Some(percent_decode(raw_val));
        }
    }

    let persisted_hash = extensions
        .as_deref()
        .filter(|text| text.len() <= MAX_GQL_BYTES)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .and_then(|val| persisted_hash_from_extensions(&val));
    let variable_keys = variables
        .as_deref()
        .filter(|text| text.len() <= MAX_GQL_BYTES)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .map(|val| extract_variable_keys(&val))
        .unwrap_or_default();
    let explicit_name = op_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());

    if let Some(doc) = gql_query.as_deref().filter(|text| !text.trim().is_empty()) {
        return inspect_raw_document(doc, explicit_name, variable_keys, persisted_hash);
    }
    persisted_hash.map(|hash| GraphQlInfo {
        operation_type: "persisted",
        operation_name: explicit_name.map(|name| cap_text(name, MAX_IDENTIFIER_BYTES)),
        root_fields: Vec::new(),
        variable_keys,
        persisted_hash: Some(hash),
        batch_len: None,
        errors: Vec::new(),
    })
}

fn inspect_json_object(map: &serde_json::Map<String, Value>) -> Option<GraphQlInfo> {
    let query = map
        .get("query")
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty());
    let persisted_hash = map
        .get("extensions")
        .and_then(persisted_hash_from_extensions);
    if query.is_none() && persisted_hash.is_none() {
        return None;
    }
    let explicit_name = map
        .get("operationName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let variable_keys = map
        .get("variables")
        .map(extract_variable_keys)
        .unwrap_or_default();

    if let Some(doc) = query {
        return inspect_raw_document(doc, explicit_name, variable_keys, persisted_hash);
    }
    persisted_hash.map(|hash| GraphQlInfo {
        operation_type: "persisted",
        operation_name: explicit_name.map(|name| cap_text(name, MAX_IDENTIFIER_BYTES)),
        root_fields: Vec::new(),
        variable_keys,
        persisted_hash: Some(hash),
        batch_len: None,
        errors: Vec::new(),
    })
}

fn inspect_json_batch(items: &[Value]) -> Option<GraphQlInfo> {
    if items.is_empty() {
        return None;
    }
    let mut root_fields = Vec::new();
    let mut variable_keys: Vec<(String, &'static str)> = Vec::new();
    let mut inspected = 0usize;

    for item in items.iter().take(MAX_GQL_BATCH) {
        let obj = item.as_object()?;
        let sub = inspect_json_object(obj)?;
        inspected += 1;
        if sub.root_fields.is_empty() {
            if let Some(name) = sub.operation_name {
                push_unique_field(&mut root_fields, &name);
            }
        } else {
            for field in &sub.root_fields {
                push_unique_field(&mut root_fields, field);
            }
        }
        for (key, kind) in sub.variable_keys {
            if variable_keys.len() >= MAX_GQL_VARIABLES {
                break;
            }
            if !variable_keys.iter().any(|(existing, _)| existing == &key) {
                variable_keys.push((key, kind));
            }
        }
    }
    if inspected == 0 {
        return None;
    }
    Some(GraphQlInfo {
        operation_type: "batch",
        operation_name: None,
        root_fields,
        variable_keys,
        persisted_hash: None,
        batch_len: Some(items.len()),
        errors: Vec::new(),
    })
}

fn inspect_raw_document(
    document: &str,
    explicit_name: Option<&str>,
    variable_keys: Vec<(String, &'static str)>,
    persisted_hash: Option<String>,
) -> Option<GraphQlInfo> {
    if document.len() > MAX_GQL_BYTES {
        return None;
    }
    let tokens = lex_graphql(document);
    let parsed = parse_operation(&tokens, explicit_name)?;
    let operation_name = explicit_name
        .map(|name| cap_text(name, MAX_IDENTIFIER_BYTES))
        .or(parsed.name);
    Some(GraphQlInfo {
        operation_type: parsed.op_type,
        operation_name,
        root_fields: parsed.root_fields,
        variable_keys,
        persisted_hash,
        batch_len: None,
        errors: Vec::new(),
    })
}

fn persisted_hash_from_extensions(extensions: &Value) -> Option<String> {
    let hash = extensions
        .pointer("/persistedQuery/sha256Hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())?;
    Some(cap_text(hash, MAX_IDENTIFIER_BYTES))
}

fn extract_variable_keys(value: &Value) -> Vec<(String, &'static str)> {
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    map.iter()
        .take(MAX_GQL_VARIABLES)
        .map(|(key, val)| (cap_text(key, MAX_IDENTIFIER_BYTES), json_type_label(val)))
        .collect()
}

fn json_type_label(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn extract_errors_from_object(map: &serde_json::Map<String, Value>, out: &mut Vec<GraphQlError>) {
    let Some(errors) = map.get("errors").and_then(Value::as_array) else {
        return;
    };
    for entry in errors {
        if out.len() >= MAX_GQL_ERRORS {
            break;
        }
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .map(|text| cap_text(text, MAX_ERROR_MESSAGE_BYTES))
            .unwrap_or_else(|| "unknown error".to_string());
        let path = obj.get("path").and_then(format_error_path);
        let code = obj
            .get("extensions")
            .and_then(|ext| ext.get("code"))
            .and_then(|val| match val {
                Value::String(s) if !s.is_empty() => Some(cap_text(s, MAX_IDENTIFIER_BYTES)),
                Value::Number(n) => Some(cap_text(&n.to_string(), MAX_IDENTIFIER_BYTES)),
                _ => None,
            });
        out.push(GraphQlError {
            message,
            path,
            code,
        });
    }
}

fn format_error_path(value: &Value) -> Option<String> {
    let segments = value.as_array()?;
    if segments.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(segments.len().min(MAX_ROOT_FIELDS));
    for segment in segments.iter().take(MAX_ROOT_FIELDS) {
        match segment {
            Value::String(s) => parts.push(s.clone()),
            Value::Number(n) => parts.push(n.to_string()),
            _ => {}
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(cap_text(&parts.join("."), MAX_IDENTIFIER_BYTES))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Name(&'a str),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    At,
    Spread,
    Other,
}

fn lex_graphql(input: &str) -> Vec<Token<'_>> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut tokens = Vec::new();

    for _ in 0..MAX_GQL_TOKENS {
        pos = skip_ignored(bytes, pos);
        if pos >= bytes.len() {
            break;
        }
        let byte = bytes[pos];
        match byte {
            b'{' => {
                tokens.push(Token::LBrace);
                pos += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                pos += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                pos += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                pos += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                pos += 1;
            }
            b'@' => {
                tokens.push(Token::At);
                pos += 1;
            }
            b'.' if bytes[pos..].starts_with(b"...") => {
                tokens.push(Token::Spread);
                pos += 3;
            }
            b'"' => {
                pos = skip_string(bytes, pos);
                tokens.push(Token::Other);
            }
            b if is_name_start(b) => {
                let start = pos;
                let rem = bytes.len().saturating_sub(pos);
                for _ in 0..rem {
                    if pos < bytes.len() && is_name_continue(bytes[pos]) {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Name(&input[start..pos]));
            }
            _ => {
                pos += 1;
                tokens.push(Token::Other);
            }
        }
    }
    tokens
}

fn skip_ignored(bytes: &[u8], mut pos: usize) -> usize {
    let max_steps = bytes.len().saturating_sub(pos).saturating_add(1);
    for _ in 0..max_steps {
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => pos += 1,
            0xef if bytes[pos..].starts_with(&[0xef, 0xbb, 0xbf]) => pos += 3,
            b'#' => {
                let rem = bytes.len().saturating_sub(pos);
                for _ in 0..rem {
                    if pos >= bytes.len() || matches!(bytes[pos], b'\n' | b'\r') {
                        break;
                    }
                    pos += 1;
                }
            }
            _ => break,
        }
    }
    pos
}

fn skip_string(bytes: &[u8], start: usize) -> usize {
    if bytes[start..].starts_with(b"\"\"\"") {
        let mut pos = start + 3;
        let rem = bytes.len().saturating_sub(pos);
        for _ in 0..rem {
            if pos >= bytes.len() {
                break;
            }
            if bytes[pos] == b'\\'
                && bytes
                    .get(pos + 1..)
                    .is_some_and(|rest| rest.starts_with(b"\"\"\""))
            {
                pos += 4;
                continue;
            }
            if bytes[pos..].starts_with(b"\"\"\"") {
                return pos + 3;
            }
            pos += 1;
        }
        return bytes.len();
    }
    let mut pos = start + 1;
    let rem = bytes.len().saturating_sub(pos);
    for _ in 0..rem {
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b'\\' => pos = pos.saturating_add(2).min(bytes.len()),
            b'"' => return pos + 1,
            b'\n' | b'\r' => return pos,
            _ => pos += 1,
        }
    }
    bytes.len()
}

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_name_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

struct ParsedOperation {
    op_type: &'static str,
    name: Option<String>,
    root_fields: Vec<String>,
}

fn parse_operation(tokens: &[Token<'_>], wanted_name: Option<&str>) -> Option<ParsedOperation> {
    let mut pos = 0usize;
    let mut first: Option<ParsedOperation> = None;

    for _ in 0..MAX_GQL_TOKENS {
        if pos >= tokens.len() {
            break;
        }
        match tokens[pos] {
            Token::LBrace => {
                let (fields, closed, next) = parse_selection_set(tokens, pos);
                pos = next;
                if !closed || fields.is_empty() {
                    return None;
                }
                let op = ParsedOperation {
                    op_type: "query",
                    name: None,
                    root_fields: fields,
                };
                if wanted_name.is_none() {
                    return Some(op);
                }
                if first.is_none() {
                    first = Some(op);
                }
            }
            Token::Name(keyword @ ("query" | "mutation" | "subscription")) => {
                let op_type = match keyword {
                    "mutation" => "mutation",
                    "subscription" => "subscription",
                    _ => "query",
                };
                pos += 1;
                let name = match tokens.get(pos) {
                    Some(Token::Name(ident)) => {
                        pos += 1;
                        Some(cap_text(ident, MAX_IDENTIFIER_BYTES))
                    }
                    _ => None,
                };
                if matches!(tokens.get(pos), Some(Token::LParen)) {
                    pos = skip_parens(tokens, pos);
                }
                pos = skip_directives(tokens, pos);
                if !matches!(tokens.get(pos), Some(Token::LBrace)) {
                    return first;
                }
                let (fields, closed, next) = parse_selection_set(tokens, pos);
                pos = next;
                if !closed && fields.is_empty() && name.is_none() {
                    return first;
                }
                let matches_wanted = wanted_name.is_some_and(|want| name.as_deref() == Some(want));
                let op = ParsedOperation {
                    op_type,
                    name,
                    root_fields: fields,
                };
                if matches_wanted {
                    return Some(op);
                }
                if first.is_none() {
                    first = Some(op);
                }
            }
            Token::Name("fragment") => {
                pos = skip_fragment_definition(tokens, pos + 1);
            }
            _ => return first,
        }
    }
    first
}

fn parse_selection_set(tokens: &[Token<'_>], open_brace: usize) -> (Vec<String>, bool, usize) {
    let mut fields = Vec::new();
    let mut pos = open_brace + 1;
    let mut depth = 1usize;

    let rem = tokens.len().saturating_sub(pos);
    for _ in 0..rem {
        if pos >= tokens.len() || depth == 0 {
            break;
        }
        if depth > 1 {
            match tokens[pos] {
                Token::LBrace => depth += 1,
                Token::RBrace => depth -= 1,
                _ => {}
            }
            pos += 1;
            continue;
        }
        match tokens[pos] {
            Token::RBrace => {
                depth = 0;
                pos += 1;
            }
            Token::LBrace => {
                depth += 1;
                pos += 1;
            }
            Token::Spread => {
                pos += 1;
                if matches!(tokens.get(pos), Some(Token::Name("on"))) {
                    pos += 1;
                    if matches!(tokens.get(pos), Some(Token::Name(_))) {
                        pos += 1;
                    }
                } else if matches!(tokens.get(pos), Some(Token::Name(_))) {
                    pos += 1;
                }
                pos = skip_directives(tokens, pos);
            }
            Token::At => {
                pos = skip_directives(tokens, pos);
            }
            Token::Name(first_ident) => {
                let field_name = if matches!(tokens.get(pos + 1), Some(Token::Colon))
                    && let Some(Token::Name(actual)) = tokens.get(pos + 2)
                {
                    pos += 3;
                    *actual
                } else {
                    pos += 1;
                    first_ident
                };
                push_unique_field(&mut fields, field_name);
                if matches!(tokens.get(pos), Some(Token::LParen)) {
                    pos = skip_parens(tokens, pos);
                }
                pos = skip_directives(tokens, pos);
            }
            Token::LParen => {
                pos = skip_parens(tokens, pos);
            }
            _ => {
                pos += 1;
            }
        }
    }
    (fields, depth == 0, pos)
}

fn skip_fragment_definition(tokens: &[Token<'_>], mut pos: usize) -> usize {
    let rem = tokens.len().saturating_sub(pos);
    for _ in 0..rem {
        if pos >= tokens.len() {
            return pos;
        }
        if tokens[pos] == Token::LBrace {
            let (_, _, next) = parse_selection_set(tokens, pos);
            return next;
        }
        pos += 1;
    }
    pos
}

fn skip_parens(tokens: &[Token<'_>], start: usize) -> usize {
    let mut pos = start + 1;
    let mut depth = 1usize;
    let rem = tokens.len().saturating_sub(pos);
    for _ in 0..rem {
        if pos >= tokens.len() || depth == 0 {
            break;
        }
        match tokens[pos] {
            Token::LParen => depth += 1,
            Token::RParen => depth -= 1,
            _ => {}
        }
        pos += 1;
    }
    pos
}

fn skip_directives(tokens: &[Token<'_>], mut pos: usize) -> usize {
    let rem = tokens.len().saturating_sub(pos);
    for _ in 0..rem {
        if !matches!(tokens.get(pos), Some(Token::At)) {
            break;
        }
        pos += 1;
        if matches!(tokens.get(pos), Some(Token::Name(_))) {
            pos += 1;
        }
        if matches!(tokens.get(pos), Some(Token::LParen)) {
            pos = skip_parens(tokens, pos);
        }
    }
    pos
}

fn push_unique_field(fields: &mut Vec<String>, name: &str) {
    if fields.len() >= MAX_ROOT_FIELDS || name.is_empty() {
        return;
    }
    let bounded = cap_text(name, MAX_IDENTIFIER_BYTES);
    if !fields.iter().any(|existing| existing == &bounded) {
        fields.push(bounded);
    }
}

fn cap_text(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let end = input.floor_char_boundary(max_bytes);
    input[..end].to_string()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    for _ in 0..bytes.len() {
        if index >= bytes.len() {
            break;
        }
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
        } else if bytes[index] == b'+' {
            out.push(b' ');
            index += 1;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn inspects_json_post_with_comments_block_strings_aliases_and_redacts_variable_values()
    -> TestResult {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let payload = serde_json::json!({
            "operationName": "GetUser",
            "query": "# lead comment\nfragment UserBits on User { id }\nquery GetUser($id: ID!, $note: String = \"\"\"block { ignored }\"\"\") @cached(ttl: 60) {\n  primary: user(id: $id) @include(if: true) { ...UserBits name }\n  settings { theme }\n}",
            "variables": {
                "id": "SECRET_USER_ID_VALUE",
                "limit": 10,
                "active": true,
                "cursor": null,
                "tags": ["a"],
                "filter": {"k": "SECRET_NESTED"}
            }
        })
        .to_string();

        let mut info = inspect_request("POST", "/graphql", &headers, Some(&payload))
            .ok_or("expected GraphQL detection")?;
        assert_eq!(info.operation_type, "query");
        assert_eq!(info.operation_name.as_deref(), Some("GetUser"));
        assert_eq!(info.root_fields, vec!["user", "settings"]);
        assert_eq!(
            info.variable_keys,
            vec![
                ("id".to_string(), "string"),
                ("limit".to_string(), "number"),
                ("active".to_string(), "bool"),
                ("cursor".to_string(), "null"),
                ("tags".to_string(), "array"),
                ("filter".to_string(), "object"),
            ]
        );
        let summary = info.summary();
        assert_eq!(summary, "GQL query GetUser (user, settings)");
        assert!(!summary.contains("SECRET_USER_ID_VALUE"));
        assert!(!summary.contains("SECRET_NESTED"));
        assert!(!info.has_errors());

        let resp = serde_json::json!({
            "data": null,
            "errors": [
                {
                    "message": "forbidden",
                    "path": ["user", 0, "email"],
                    "extensions": { "code": "FORBIDDEN" }
                }
            ]
        })
        .to_string();
        apply_response(&mut info, Some(&resp));
        assert!(info.has_errors());
        assert_eq!(info.errors.len(), 1);
        assert_eq!(info.errors[0].message, "forbidden");
        assert_eq!(info.errors[0].path.as_deref(), Some("user.0.email"));
        assert_eq!(info.errors[0].code.as_deref(), Some("FORBIDDEN"));
        assert_eq!(info.summary(), "GQL query GetUser (user, settings) [1 err]");
        Ok(())
    }

    #[test]
    fn inspects_persisted_batch_raw_and_get_graphql_requests() -> TestResult {
        let json_headers = BTreeMap::new();

        // Persisted query (APQ) without query string.
        let persisted = serde_json::json!({
            "operationName": "ViewerProfile",
            "variables": { "token": "TOP_SECRET" },
            "extensions": { "persistedQuery": { "version": 1, "sha256Hash": "deadbeef12345678" } }
        })
        .to_string();
        let apq = inspect_request("POST", "/graphql", &json_headers, Some(&persisted))
            .ok_or("expected persisted query")?;
        assert_eq!(apq.operation_type, "persisted");
        assert_eq!(apq.operation_name.as_deref(), Some("ViewerProfile"));
        assert_eq!(apq.persisted_hash.as_deref(), Some("deadbeef12345678"));
        assert_eq!(apq.variable_keys, vec![("token".to_string(), "string")]);
        assert!(!apq.summary().contains("TOP_SECRET"));

        // Batched JSON array.
        let batch = serde_json::json!([
            { "query": "query A { alpha { id } }", "variables": { "a": 1 } },
            { "query": "mutation B { beta { ok } }", "variables": { "b": "SECRET" } }
        ])
        .to_string();
        let mut batch_info = inspect_request("POST", "/graphql", &json_headers, Some(&batch))
            .ok_or("expected batched GraphQL")?;
        assert_eq!(batch_info.operation_type, "batch");
        assert_eq!(batch_info.batch_len, Some(2));
        assert_eq!(batch_info.root_fields, vec!["alpha", "beta"]);
        apply_response(
            &mut batch_info,
            Some(r#"[{"data":{"alpha":{"id":1}}},{"errors":[{"message":"boom"}]}]"#),
        );
        assert!(batch_info.has_errors());
        assert_eq!(batch_info.errors.len(), 1);

        // Raw application/graphql.
        let mut raw_headers = BTreeMap::new();
        raw_headers.insert(
            "Content-Type".to_string(),
            "application/graphql; charset=utf-8".to_string(),
        );
        let raw = inspect_request(
            "POST",
            "/graphql",
            &raw_headers,
            Some("subscription OnTick { tick { ts } }"),
        )
        .ok_or("expected raw application/graphql")?;
        assert_eq!(raw.operation_type, "subscription");
        assert_eq!(raw.operation_name.as_deref(), Some("OnTick"));
        assert_eq!(raw.root_fields, vec!["tick"]);

        // GET query-string GraphQL.
        let get_info = inspect_request(
            "GET",
            "/graphql?query=%7B%20viewer%20%7B%20login%20%7D%20%7D&variables=%7B%22secret%22%3A%22RAW%22%7D",
            &json_headers,
            None,
        )
        .ok_or("expected GET GraphQL")?;
        assert_eq!(get_info.operation_type, "query");
        assert_eq!(get_info.root_fields, vec!["viewer"]);
        assert_eq!(
            get_info.variable_keys,
            vec![("secret".to_string(), "string")]
        );
        assert!(!get_info.summary().contains("RAW"));
        Ok(())
    }

    #[test]
    fn rejects_non_graphql_search_json_and_enforces_bounds() -> TestResult {
        let headers = BTreeMap::new();
        // Plain REST search JSON with a "query" field must not be misclassified.
        assert!(
            inspect_request(
                "POST",
                "/search",
                &headers,
                Some(r#"{"query":"rust book"}"#)
            )
            .is_none()
        );
        // Oversized body past MAX_GQL_BYTES fails closed.
        let over = format!(
            r#"{{"query":"query Big {{ {} }}"}}"#,
            "a ".repeat(MAX_GQL_BYTES)
        );
        assert!(over.len() > MAX_GQL_BYTES);
        assert!(inspect_request("POST", "/graphql", &headers, Some(&over)).is_none());

        // Root fields cap at MAX_ROOT_FIELDS.
        let many_fields: String = (0..(MAX_ROOT_FIELDS + 5))
            .map(|i| format!("f{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let doc = format!(r#"{{"query":"query Many {{ {many_fields} }}"}}"#);
        let mut info = inspect_request("POST", "/graphql", &headers, Some(&doc))
            .ok_or("expected bounded GraphQL")?;
        assert_eq!(info.root_fields.len(), MAX_ROOT_FIELDS);

        // Response errors cap at MAX_GQL_ERRORS.
        let errs: Vec<Value> = (0..(MAX_GQL_ERRORS + 4))
            .map(|i| serde_json::json!({ "message": format!("e{i}") }))
            .collect();
        apply_response(
            &mut info,
            Some(&serde_json::json!({ "errors": errs }).to_string()),
        );
        assert_eq!(info.errors.len(), MAX_GQL_ERRORS);
        Ok(())
    }
}
