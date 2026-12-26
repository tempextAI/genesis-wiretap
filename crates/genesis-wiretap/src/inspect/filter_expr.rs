//! Structured query filter shared by the TUI, CLI `tail`, and `export`.
//!
//! Pure standard-library parser and evaluator. All bounds and matching loops
//! are fixed-cost or bounded iterative (zero recursion, zero regex).

use std::collections::BTreeSet;

/// Maximum UTF-8 byte length accepted for a filter expression.
pub const MAX_FILTER_BYTES: usize = 512;
/// Maximum whitespace-separated terms accepted in a filter expression.
pub const MAX_FILTER_TERMS: usize = 32;

const MAX_GLOB_STEPS: usize = 16_777_216;
const MAX_UTF8_CHAR_BYTES: usize = 4;

/// Parsed structured filter expression composed of AND-joined terms.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FilterExpr {
    terms: Vec<Term>,
}

/// Metadata view of one captured wire event evaluated by [`FilterExpr::matches`].
#[derive(Clone, Copy, Debug)]
pub struct FilterSubject<'a> {
    pub event_kind: &'a str,
    pub id: Option<u64>,
    pub method: Option<&'a str>,
    pub path: Option<&'a str>,
    pub status: Option<u16>,
    pub ms: Option<f64>,
    pub proto: &'a str,
    pub extra_protos: [&'a str; 3],
    pub side: Option<&'a str>,
    pub has_error: bool,
    pub streamed: bool,
    pub has_body: bool,
    pub text: Option<&'a str>,
}

/// Pack up to three secondary protocol tags (`h2`, `graphql`, `grpc`, `ws`)
/// without heap allocation.
pub fn collect_extra_protos(
    is_h2: bool,
    is_graphql: bool,
    is_grpc: bool,
    is_ws: bool,
) -> [&'static str; 3] {
    let mut out = [""; 3];
    let mut idx = 0usize;
    for (enabled, tag) in [
        (is_h2, "h2"),
        (is_graphql, "graphql"),
        (is_grpc, "grpc"),
        (is_ws, "ws"),
    ] {
        if enabled && idx < out.len() {
            out[idx] = tag;
            idx += 1;
        }
    }
    out
}

/// True when an optional wire HTTP version denotes HTTP/2.
pub fn is_http2_version(version: Option<&str>) -> bool {
    version.is_some_and(|v| {
        v.eq_ignore_ascii_case("HTTP/2.0")
            || v.eq_ignore_ascii_case("HTTP/2")
            || v.eq_ignore_ascii_case("h2")
    })
}

#[derive(Clone, Debug, PartialEq)]
struct Term {
    negated: bool,
    predicate: Predicate,
}

#[derive(Clone, Debug, PartialEq)]
enum Predicate {
    Method(TextMatch),
    Path(PathMatch),
    Status(StatusMatch),
    Ms(FloatCmp),
    Proto { value: String, equal: bool },
    Has { kind: HasKind, equal: bool },
    Side { value: String, equal: bool },
    Id(U64Cmp),
    Kind { value: String, equal: bool },
    FreeText(String),
}

#[derive(Clone, Debug, PartialEq)]
enum TextMatch {
    /// Case-insensitive substring or glob (when `*` is present).
    Colon { value: String, is_glob: bool },
    /// Case-insensitive exact equality.
    Eq(String),
    /// Case-insensitive inequality.
    Ne(String),
}

#[derive(Clone, Debug, PartialEq)]
enum PathMatch {
    /// Case-insensitive glob (when `*` is present) or case-insensitive substring.
    Colon { value: String, is_glob: bool },
    /// Case-sensitive exact or glob match (when `*` is present).
    Eq { value: String, is_glob: bool },
    /// Negated case-sensitive exact or glob match.
    Ne { value: String, is_glob: bool },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum StatusMatch {
    Class(u16), // 1..=5 representing 100..=199 .. 500..=599
    Cmp(CmpOp, u16),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct FloatCmp {
    op: CmpOp,
    target: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct U64Cmp {
    op: CmpOp,
    target: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HasKind {
    Error,
    Streamed,
    Body,
    Verdict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RawOp {
    Colon,
    Eq,
    Ne,
    Ge,
    Le,
    Gt,
    Lt,
}

impl RawOp {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Colon => ":",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Ge => ">=",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Lt => "<",
        }
    }

    const fn to_cmp(self) -> CmpOp {
        match self {
            Self::Colon | Self::Eq => CmpOp::Eq,
            Self::Ne => CmpOp::Ne,
            Self::Ge => CmpOp::Ge,
            Self::Le => CmpOp::Le,
            Self::Gt => CmpOp::Gt,
            Self::Lt => CmpOp::Lt,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Field {
    Method,
    Path,
    Status,
    Ms,
    Proto,
    Has,
    Side,
    Id,
    Kind,
}

impl Field {
    fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("method") {
            Some(Self::Method)
        } else if name.eq_ignore_ascii_case("path") {
            Some(Self::Path)
        } else if name.eq_ignore_ascii_case("status") {
            Some(Self::Status)
        } else if name.eq_ignore_ascii_case("ms") {
            Some(Self::Ms)
        } else if name.eq_ignore_ascii_case("proto") || name.eq_ignore_ascii_case("protocol") {
            Some(Self::Proto)
        } else if name.eq_ignore_ascii_case("has") || name.eq_ignore_ascii_case("is") {
            Some(Self::Has)
        } else if name.eq_ignore_ascii_case("side") {
            Some(Self::Side)
        } else if name.eq_ignore_ascii_case("id") {
            Some(Self::Id)
        } else if name.eq_ignore_ascii_case("kind") || name.eq_ignore_ascii_case("ev") {
            Some(Self::Kind)
        } else {
            None
        }
    }
}

struct ScannedToken {
    raw: String,
    negated: bool,
    body: String,
    first_quote_at: Option<usize>,
    had_quotes: bool,
}

impl FilterExpr {
    /// Parse a filter expression for live typing without failing.
    ///
    /// Inputs past [`MAX_FILTER_BYTES`] or [`MAX_FILTER_TERMS`] are truncated at
    /// a valid UTF-8 boundary. Partial or unrecognized terms fall back to bare
    /// free-text matches.
    pub fn parse(input: &str) -> Self {
        let bounded = truncate_utf8(input, MAX_FILTER_BYTES);
        parse_internal(bounded, false).unwrap_or_default()
    }

    /// Parse a filter expression strictly for CLI flags and exports.
    ///
    /// Fails closed when the input exceeds [`MAX_FILTER_BYTES`] or
    /// [`MAX_FILTER_TERMS`], contains an unterminated quote, uses an unknown or
    /// unsupported operator on a recognized field, or supplies an invalid value.
    pub fn parse_strict(input: &str) -> Result<Self, String> {
        if input.len() > MAX_FILTER_BYTES {
            return Err(format!(
                "filter exceeds the {MAX_FILTER_BYTES} byte limit ({} bytes)",
                input.len()
            ));
        }
        parse_internal(input, true)
    }

    /// True when the expression contains no filter terms and matches every event.
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Evaluate every AND-composed term against one event subject.
    pub fn matches(&self, subject: &FilterSubject<'_>) -> bool {
        for term in &self.terms {
            let matched = eval_predicate(&term.predicate, subject);
            if term.negated == matched {
                return false;
            }
        }
        true
    }

    /// Evaluate every AND-composed term against an aggregated route row.
    pub fn matches_route(
        &self,
        method: &str,
        path: &str,
        proto: &str,
        statuses: &BTreeSet<u16>,
        has_error: bool,
        streamed: bool,
    ) -> bool {
        self.matches_route_with_protos(method, path, proto, [""; 3], statuses, has_error, streamed)
    }

    /// Evaluate every AND-composed term against an aggregated route row that
    /// carries secondary protocol tags (`h2`, `graphql`, `grpc`, `ws`).
    #[allow(clippy::too_many_arguments)]
    pub fn matches_route_with_protos(
        &self,
        method: &str,
        path: &str,
        proto: &str,
        extra_protos: [&str; 3],
        statuses: &BTreeSet<u16>,
        has_error: bool,
        streamed: bool,
    ) -> bool {
        for term in &self.terms {
            let matched = eval_route_predicate(
                &term.predicate,
                method,
                path,
                proto,
                extra_protos,
                statuses,
                has_error,
                streamed,
            );
            if term.negated == matched {
                return false;
            }
        }
        true
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    for _ in 0..MAX_UTF8_CHAR_BYTES {
        if input.is_char_boundary(end) {
            break;
        }
        end = end.saturating_sub(1);
    }
    &input[..end]
}

fn parse_internal(input: &str, strict: bool) -> Result<FilterExpr, String> {
    let tokens = scan_tokens(input, strict)?;
    let mut terms = Vec::with_capacity(tokens.len());
    for token in tokens {
        terms.push(parse_token(token, strict)?);
    }
    Ok(FilterExpr { terms })
}

fn scan_tokens(input: &str, strict: bool) -> Result<Vec<ScannedToken>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut index = 0usize;
    let mut tokens = Vec::new();
    let max_iters = chars.len().saturating_add(1);

    for _ in 0..max_iters {
        let ws_rem = chars.len().saturating_sub(index);
        for _ in 0..ws_rem {
            if !chars[index].is_whitespace() {
                break;
            }
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        if tokens.len() >= MAX_FILTER_TERMS {
            if strict {
                return Err(format!("filter exceeds the {MAX_FILTER_TERMS} term limit"));
            }
            break;
        }

        let token_start = index;
        let mut negated = false;
        if (chars[index] == '-' || chars[index] == '!')
            && index + 1 < chars.len()
            && !chars[index + 1].is_whitespace()
        {
            negated = true;
            index += 1;
        }

        let mut body = String::new();
        let mut in_quotes = false;
        let mut first_quote_at: Option<usize> = None;
        let mut had_quotes = false;

        let tok_rem = chars.len().saturating_sub(index);
        for _ in 0..tok_rem {
            if index >= chars.len() {
                break;
            }
            let ch = chars[index];
            if in_quotes {
                if ch == '\\' {
                    if let Some(&escaped) = chars.get(index + 1) {
                        body.push(escaped);
                        index += 2;
                    } else {
                        index += 1;
                    }
                } else if ch == '"' {
                    in_quotes = false;
                    index += 1;
                } else {
                    body.push(ch);
                    index += 1;
                }
            } else if ch.is_whitespace() {
                break;
            } else if ch == '"' {
                if first_quote_at.is_none() {
                    first_quote_at = Some(body.len());
                }
                had_quotes = true;
                in_quotes = true;
                index += 1;
            } else {
                body.push(ch);
                index += 1;
            }
        }

        if in_quotes && strict {
            return Err("unterminated quoted string in filter".to_string());
        }

        let raw: String = chars[token_start..index].iter().collect();
        if !had_quotes && !negated && (raw == "-" || raw == "!") {
            if strict {
                return Err(format!("dangling negation operator {raw:?} in filter"));
            }
        }

        tokens.push(ScannedToken {
            raw,
            negated,
            body,
            first_quote_at,
            had_quotes,
        });
    }

    Ok(tokens)
}

fn parse_token(token: ScannedToken, strict: bool) -> Result<Term, String> {
    if token.first_quote_at == Some(0) {
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    }

    let unquoted_end = token.first_quote_at.unwrap_or(token.body.len());
    let prefix = &token.body[..unquoted_end];
    let field_len = prefix
        .bytes()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();

    if field_len == 0 {
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    }

    let field_name = &prefix[..field_len];
    let after_field = &prefix[field_len..];
    let Some(field) = Field::parse(field_name) else {
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    };

    if after_field.is_empty() {
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    }

    let Some((op, op_len)) = parse_operator(after_field) else {
        if is_unrecognized_operator_start(after_field) {
            if strict {
                return Err(format!(
                    "unrecognized operator in filter term {:?}",
                    token.raw
                ));
            }
            return Ok(Term {
                negated: token.negated,
                predicate: Predicate::FreeText(token.body),
            });
        }
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    };

    let value_start = field_len + op_len;
    let value = &token.body[value_start..];
    if value.is_empty() && !token.had_quotes {
        if strict {
            return Err(format!(
                "missing value for field {field_name:?} in filter term {:?}",
                token.raw
            ));
        }
        return Ok(Term {
            negated: token.negated,
            predicate: Predicate::FreeText(token.body),
        });
    }

    match build_predicate(field, field_name, op, value) {
        Ok(predicate) => Ok(Term {
            negated: token.negated,
            predicate,
        }),
        Err(error) => {
            if strict {
                Err(error)
            } else {
                Ok(Term {
                    negated: token.negated,
                    predicate: Predicate::FreeText(token.body),
                })
            }
        }
    }
}

fn parse_operator(rest: &str) -> Option<(RawOp, usize)> {
    if rest.starts_with("==") {
        Some((RawOp::Eq, 2))
    } else if rest.starts_with("!=") {
        Some((RawOp::Ne, 2))
    } else if rest.starts_with(">=") {
        Some((RawOp::Ge, 2))
    } else if rest.starts_with("<=") {
        Some((RawOp::Le, 2))
    } else if rest.starts_with(':') {
        Some((RawOp::Colon, 1))
    } else if rest.starts_with('>') {
        Some((RawOp::Gt, 1))
    } else if rest.starts_with('<') {
        Some((RawOp::Lt, 1))
    } else {
        None
    }
}

fn is_unrecognized_operator_start(rest: &str) -> bool {
    rest.as_bytes()
        .first()
        .is_some_and(|byte| matches!(byte, b'=' | b'~' | b'!' | b'^' | b'$' | b'%'))
}

fn build_predicate(
    field: Field,
    field_name: &str,
    op: RawOp,
    value: &str,
) -> Result<Predicate, String> {
    match field {
        Field::Method => build_method_predicate(field_name, op, value),
        Field::Path => build_path_predicate(field_name, op, value),
        Field::Status => build_status_predicate(op, value),
        Field::Ms => build_ms_predicate(op, value),
        Field::Proto => build_eq_predicate(field_name, op, value, |v, equal| Predicate::Proto {
            value: v,
            equal,
        }),
        Field::Has => build_has_predicate(field_name, op, value),
        Field::Side => build_eq_predicate(field_name, op, value, |v, equal| Predicate::Side {
            value: v,
            equal,
        }),
        Field::Id => build_id_predicate(op, value),
        Field::Kind => build_eq_predicate(field_name, op, value, |v, equal| Predicate::Kind {
            value: v,
            equal,
        }),
    }
}

fn build_method_predicate(field_name: &str, op: RawOp, value: &str) -> Result<Predicate, String> {
    match op {
        RawOp::Colon => Ok(Predicate::Method(TextMatch::Colon {
            is_glob: value.contains('*'),
            value: value.to_string(),
        })),
        RawOp::Eq => Ok(Predicate::Method(TextMatch::Eq(value.to_string()))),
        RawOp::Ne => Ok(Predicate::Method(TextMatch::Ne(value.to_string()))),
        _ => Err(unsupported_op(field_name, op)),
    }
}

fn build_path_predicate(field_name: &str, op: RawOp, value: &str) -> Result<Predicate, String> {
    match op {
        RawOp::Colon => Ok(Predicate::Path(PathMatch::Colon {
            is_glob: value.contains('*'),
            value: value.to_string(),
        })),
        RawOp::Eq => Ok(Predicate::Path(PathMatch::Eq {
            is_glob: value.contains('*'),
            value: value.to_string(),
        })),
        RawOp::Ne => Ok(Predicate::Path(PathMatch::Ne {
            is_glob: value.contains('*'),
            value: value.to_string(),
        })),
        _ => Err(unsupported_op(field_name, op)),
    }
}

fn build_status_predicate(op: RawOp, value: &str) -> Result<Predicate, String> {
    if op == RawOp::Colon
        && let Some(class) = parse_status_class(value)
    {
        return Ok(Predicate::Status(StatusMatch::Class(class)));
    }
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid status value {value:?}: expected unsigned HTTP code or 1xx..5xx"
        ));
    }
    let code = value.parse::<u16>().map_err(|error| {
        format!("invalid status value {value:?}: expected HTTP code or 1xx..5xx ({error})")
    })?;
    Ok(Predicate::Status(StatusMatch::Cmp(op.to_cmp(), code)))
}

fn build_ms_predicate(op: RawOp, value: &str) -> Result<Predicate, String> {
    let target = value
        .parse::<f64>()
        .map_err(|error| format!("invalid ms value {value:?}: {error}"))?;
    if !target.is_finite() {
        return Err(format!("invalid ms value {value:?}: must be finite"));
    }
    Ok(Predicate::Ms(FloatCmp {
        op: op.to_cmp(),
        target,
    }))
}

fn build_has_predicate(field_name: &str, op: RawOp, value: &str) -> Result<Predicate, String> {
    let equal = parse_eq_op(field_name, op)?;
    let kind = if value.eq_ignore_ascii_case("error") {
        HasKind::Error
    } else if value.eq_ignore_ascii_case("stream") || value.eq_ignore_ascii_case("streamed") {
        HasKind::Streamed
    } else if value.eq_ignore_ascii_case("body") {
        HasKind::Body
    } else if value.eq_ignore_ascii_case("verdict") {
        HasKind::Verdict
    } else {
        return Err(format!(
            "unknown {field_name} predicate {value:?}: expected error, stream, streamed, body, or verdict"
        ));
    };
    Ok(Predicate::Has { kind, equal })
}

fn build_id_predicate(op: RawOp, value: &str) -> Result<Predicate, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid id value {value:?}: expected unsigned integer"
        ));
    }
    let target = value
        .parse::<u64>()
        .map_err(|error| format!("invalid id value {value:?}: {error}"))?;
    Ok(Predicate::Id(U64Cmp {
        op: op.to_cmp(),
        target,
    }))
}

fn parse_eq_op(field_name: &str, op: RawOp) -> Result<bool, String> {
    match op {
        RawOp::Colon | RawOp::Eq => Ok(true),
        RawOp::Ne => Ok(false),
        _ => Err(unsupported_op(field_name, op)),
    }
}

fn build_eq_predicate(
    field_name: &str,
    op: RawOp,
    value: &str,
    build: fn(String, bool) -> Predicate,
) -> Result<Predicate, String> {
    let equal = parse_eq_op(field_name, op)?;
    Ok(build(value.to_string(), equal))
}

fn unsupported_op(field: &str, op: RawOp) -> String {
    format!(
        "operator {:?} is not supported for field {field:?}",
        op.as_str()
    )
}

fn parse_status_class(value: &str) -> Option<u16> {
    let bytes = value.as_bytes();
    if bytes.len() == 3
        && (b'1'..=b'5').contains(&bytes[0])
        && bytes[1].eq_ignore_ascii_case(&b'x')
        && bytes[2].eq_ignore_ascii_case(&b'x')
    {
        Some(u16::from(bytes[0] - b'0'))
    } else {
        None
    }
}

fn eval_predicate(predicate: &Predicate, subject: &FilterSubject<'_>) -> bool {
    match predicate {
        Predicate::Method(matcher) => subject.method.is_some_and(|actual| match matcher {
            TextMatch::Colon { value, is_glob } => {
                if *is_glob {
                    glob_match(value, actual, true)
                } else {
                    contains_ci(actual, value)
                }
            }
            TextMatch::Eq(value) => actual.eq_ignore_ascii_case(value),
            TextMatch::Ne(value) => !actual.eq_ignore_ascii_case(value),
        }),
        Predicate::Path(matcher) => subject
            .path
            .is_some_and(|actual| eval_path(matcher, actual)),
        Predicate::Status(matcher) => subject
            .status
            .is_some_and(|actual| eval_status(*matcher, actual)),
        Predicate::Ms(cmp) => subject
            .ms
            .filter(|actual| actual.is_finite())
            .is_some_and(|actual| eval_f64(*cmp, actual)),
        Predicate::Proto { value, equal } => {
            let matched = proto_matches(subject.proto, subject.extra_protos, value);
            if *equal { matched } else { !matched }
        }
        Predicate::Has { kind, equal } => {
            let flag = match kind {
                HasKind::Error => subject.has_error,
                HasKind::Streamed => subject.streamed,
                HasKind::Body => subject.has_body,
                HasKind::Verdict => subject.event_kind.eq_ignore_ascii_case("verdict"),
            };
            if *equal { flag } else { !flag }
        }
        Predicate::Side { value, equal } => subject.side.is_some_and(|actual| {
            let matched = actual.eq_ignore_ascii_case(value);
            if *equal { matched } else { !matched }
        }),
        Predicate::Id(cmp) => subject.id.is_some_and(|actual| eval_u64(*cmp, actual)),
        Predicate::Kind { value, equal } => {
            let matched = subject.event_kind.eq_ignore_ascii_case(value);
            if *equal { matched } else { !matched }
        }
        Predicate::FreeText(needle) => eval_free_text(needle, subject),
    }
}

fn proto_matches(primary: &str, extra: [&str; 3], needle: &str) -> bool {
    primary.eq_ignore_ascii_case(needle)
        || extra
            .iter()
            .any(|tag| !tag.is_empty() && tag.eq_ignore_ascii_case(needle))
}

#[allow(clippy::too_many_arguments)]
fn eval_route_predicate(
    predicate: &Predicate,
    method: &str,
    path: &str,
    proto: &str,
    extra_protos: [&str; 3],
    statuses: &BTreeSet<u16>,
    has_error: bool,
    streamed: bool,
) -> bool {
    match predicate {
        Predicate::Method(matcher) => match matcher {
            TextMatch::Colon { value, is_glob } => {
                if *is_glob {
                    glob_match(value, method, true)
                } else {
                    contains_ci(method, value)
                }
            }
            TextMatch::Eq(value) => method.eq_ignore_ascii_case(value),
            TextMatch::Ne(value) => !method.eq_ignore_ascii_case(value),
        },
        Predicate::Path(matcher) => eval_path(matcher, path),
        Predicate::Status(matcher) => {
            proto.eq_ignore_ascii_case("http")
                && statuses.iter().any(|&code| eval_status(*matcher, code))
        }
        Predicate::Proto { value, equal } => {
            let matched = proto_matches(proto, extra_protos, value);
            if *equal { matched } else { !matched }
        }
        Predicate::Has { kind, equal } => {
            let flag = match kind {
                HasKind::Error => has_error,
                HasKind::Streamed => streamed,
                HasKind::Body | HasKind::Verdict => false,
            };
            if *equal { flag } else { !flag }
        }
        Predicate::Ms(_) | Predicate::Side { .. } | Predicate::Id(_) | Predicate::Kind { .. } => {
            false
        }
        Predicate::FreeText(needle) => {
            contains_ci(method, needle)
                || contains_ci(path, needle)
                || contains_ci(proto, needle)
                || extra_protos
                    .iter()
                    .any(|tag| !tag.is_empty() && contains_ci(tag, needle))
                || (proto.eq_ignore_ascii_case("http")
                    && needle.bytes().all(|b| b.is_ascii_digit())
                    && statuses
                        .iter()
                        .any(|code| contains_ci(&code.to_string(), needle)))
        }
    }
}

fn eval_path(matcher: &PathMatch, actual: &str) -> bool {
    match matcher {
        PathMatch::Colon { value, is_glob } => {
            if *is_glob {
                glob_match(value, actual, true)
            } else {
                contains_ci(actual, value)
            }
        }
        PathMatch::Eq { value, is_glob } => {
            if *is_glob {
                glob_match(value, actual, false)
            } else {
                actual == value
            }
        }
        PathMatch::Ne { value, is_glob } => {
            if *is_glob {
                !glob_match(value, actual, false)
            } else {
                actual != value
            }
        }
    }
}

fn eval_status(matcher: StatusMatch, actual: u16) -> bool {
    match matcher {
        StatusMatch::Class(hundreds) => actual / 100 == hundreds,
        StatusMatch::Cmp(op, target) => match op {
            CmpOp::Eq => actual == target,
            CmpOp::Ne => actual != target,
            CmpOp::Gt => actual > target,
            CmpOp::Ge => actual >= target,
            CmpOp::Lt => actual < target,
            CmpOp::Le => actual <= target,
        },
    }
}

fn eval_f64(cmp: FloatCmp, actual: f64) -> bool {
    match cmp.op {
        CmpOp::Eq => actual == cmp.target,
        CmpOp::Ne => actual != cmp.target,
        CmpOp::Gt => actual > cmp.target,
        CmpOp::Ge => actual >= cmp.target,
        CmpOp::Lt => actual < cmp.target,
        CmpOp::Le => actual <= cmp.target,
    }
}

fn eval_u64(cmp: U64Cmp, actual: u64) -> bool {
    match cmp.op {
        CmpOp::Eq => actual == cmp.target,
        CmpOp::Ne => actual != cmp.target,
        CmpOp::Gt => actual > cmp.target,
        CmpOp::Ge => actual >= cmp.target,
        CmpOp::Lt => actual < cmp.target,
        CmpOp::Le => actual <= cmp.target,
    }
}

fn eval_free_text(needle: &str, subject: &FilterSubject<'_>) -> bool {
    if needle.is_empty() {
        return true;
    }
    if subject.method.is_some_and(|v| contains_ci(v, needle))
        || subject.path.is_some_and(|v| contains_ci(v, needle))
        || contains_ci(subject.proto, needle)
        || subject
            .extra_protos
            .iter()
            .any(|tag| !tag.is_empty() && contains_ci(tag, needle))
        || subject.side.is_some_and(|v| contains_ci(v, needle))
        || subject.text.is_some_and(|v| contains_ci(v, needle))
        || contains_ci(subject.event_kind, needle)
    {
        return true;
    }
    if needle.bytes().all(|byte| byte.is_ascii_digit()) {
        if subject
            .id
            .is_some_and(|id| contains_ci(&id.to_string(), needle))
        {
            return true;
        }
        if subject
            .status
            .is_some_and(|status| contains_ci(&status.to_string(), needle))
        {
            return true;
        }
    }
    false
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle.is_ascii() {
        let needle_bytes = needle.as_bytes();
        return haystack
            .as_bytes()
            .windows(needle_bytes.len())
            .any(|window| window.eq_ignore_ascii_case(needle_bytes));
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Bounded iterative wildcard (`*`) glob matcher.
///
/// Uses a two-pointer star-backtrack scan: O(N * M) worst case, zero recursion,
/// zero regular expressions.
fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let mut pat = Vec::with_capacity(pattern.len());
        let mut prev_star = false;
        for byte in pattern.bytes() {
            if byte == b'*' {
                if !prev_star {
                    pat.push(b'*');
                    prev_star = true;
                }
            } else {
                pat.push(if case_insensitive {
                    byte.to_ascii_lowercase()
                } else {
                    byte
                });
                prev_star = false;
            }
        }
        return glob_match_bytes(&pat, text.as_bytes(), case_insensitive);
    }

    let source_pat = if case_insensitive {
        pattern.to_lowercase()
    } else {
        pattern.to_string()
    };
    let source_text = if case_insensitive {
        text.to_lowercase()
    } else {
        text.to_string()
    };
    let mut pat = Vec::with_capacity(source_pat.len());
    let mut prev_star = false;
    for ch in source_pat.chars() {
        if ch == '*' {
            if !prev_star {
                pat.push('*');
                prev_star = true;
            }
        } else {
            pat.push(ch);
            prev_star = false;
        }
    }
    let txt: Vec<char> = source_text.chars().collect();
    glob_match_slice(&pat, &txt, '*')
}

fn glob_match_bytes(pattern: &[u8], text: &[u8], case_insensitive: bool) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let max_steps = pattern
        .len()
        .saturating_add(1)
        .saturating_mul(text.len().saturating_add(1))
        .saturating_add(1)
        .min(MAX_GLOB_STEPS);

    for _ in 0..max_steps {
        if ti >= text.len() {
            break;
        }
        let text_byte = if case_insensitive {
            text[ti].to_ascii_lowercase()
        } else {
            text[ti]
        };
        if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pattern.len() && pattern[pi] == text_byte {
            pi += 1;
            ti += 1;
        } else if let Some(saved_pi) = star_pi {
            pi = saved_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    for _ in 0..pattern.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            pi += 1;
        } else {
            break;
        }
    }
    pi == pattern.len() && ti == text.len()
}

fn glob_match_slice<T: PartialEq>(pattern: &[T], text: &[T], star: T) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let max_steps = pattern
        .len()
        .saturating_add(1)
        .saturating_mul(text.len().saturating_add(1))
        .saturating_add(1)
        .min(MAX_GLOB_STEPS);

    for _ in 0..max_steps {
        if ti >= text.len() {
            break;
        }
        if pi < pattern.len() && pattern[pi] == star {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(saved_pi) = star_pi {
            pi = saved_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    for _ in 0..pattern.len() {
        if pi < pattern.len() && pattern[pi] == star {
            pi += 1;
        } else {
            break;
        }
    }
    pi == pattern.len() && ti == text.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn http_response<'a>() -> FilterSubject<'a> {
        FilterSubject {
            event_kind: "response",
            id: Some(42),
            method: Some("POST"),
            path: Some("/api/v1/messages"),
            status: Some(502),
            ms: Some(128.5),
            proto: "http",
            extra_protos: [""; 3],
            side: Some("upstream"),
            has_error: true,
            streamed: true,
            has_body: true,
            text: Some("bad gateway"),
        }
    }

    fn stdio_event<'a>() -> FilterSubject<'a> {
        FilterSubject {
            event_kind: "response",
            id: Some(7),
            method: Some("MCP RPC"),
            path: Some("tools/call"),
            status: None,
            ms: None,
            proto: "mcp",
            extra_protos: [""; 3],
            side: Some("server"),
            has_error: false,
            streamed: false,
            has_body: true,
            text: Some("find_files ok"),
        }
    }

    #[test]
    fn matches_every_field_and_operator() -> Result<(), String> {
        let http = http_response();
        assert!(FilterExpr::parse_strict("")?.is_empty());
        assert!(FilterExpr::parse_strict("")?.matches(&http));

        // method
        assert!(FilterExpr::parse_strict("method:pos")?.matches(&http));
        assert!(FilterExpr::parse_strict("method:p*t")?.matches(&http));
        assert!(FilterExpr::parse_strict("method==post")?.matches(&http));
        assert!(!FilterExpr::parse_strict("method==pos")?.matches(&http));
        assert!(FilterExpr::parse_strict("method!=GET")?.matches(&http));
        assert!(!FilterExpr::parse_strict("method!=post")?.matches(&http));

        // path
        assert!(FilterExpr::parse_strict("path:/API/v1")?.matches(&http));
        assert!(FilterExpr::parse_strict("path:/api/*/messages")?.matches(&http));
        assert!(FilterExpr::parse_strict("path==/api/v1/messages")?.matches(&http));
        assert!(!FilterExpr::parse_strict("path==/API/v1/messages")?.matches(&http));
        assert!(FilterExpr::parse_strict("path==/api/*/messages")?.matches(&http));
        assert!(!FilterExpr::parse_strict("path==/API/*/messages")?.matches(&http));
        assert!(FilterExpr::parse_strict("path!=/api/v2/messages")?.matches(&http));
        assert!(!FilterExpr::parse_strict("path!=/api/v1/messages")?.matches(&http));

        // status exact, class, and numeric comparisons
        assert!(FilterExpr::parse_strict("status:502")?.matches(&http));
        assert!(FilterExpr::parse_strict("status:5xx")?.matches(&http));
        assert!(FilterExpr::parse_strict("status:5XX")?.matches(&http));
        assert!(!FilterExpr::parse_strict("status:4xx")?.matches(&http));
        assert!(FilterExpr::parse_strict("status==502")?.matches(&http));
        assert!(FilterExpr::parse_strict("status!=200")?.matches(&http));
        assert!(FilterExpr::parse_strict("status>=500")?.matches(&http));
        assert!(FilterExpr::parse_strict("status>501")?.matches(&http));
        assert!(FilterExpr::parse_strict("status<=502")?.matches(&http));
        assert!(FilterExpr::parse_strict("status<503")?.matches(&http));
        assert!(!FilterExpr::parse_strict("status<502")?.matches(&http));

        // ms comparisons
        assert!(FilterExpr::parse_strict("ms:128.5")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms==128.5")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms!=100")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms>100")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms>=128.5")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms<=128.5")?.matches(&http));
        assert!(FilterExpr::parse_strict("ms<200")?.matches(&http));
        assert!(!FilterExpr::parse_strict("ms<128.5")?.matches(&http));

        // proto / protocol, side, id, kind / ev
        assert!(FilterExpr::parse_strict("proto:HTTP")?.matches(&http));
        assert!(FilterExpr::parse_strict("protocol==http")?.matches(&http));
        assert!(FilterExpr::parse_strict("proto!=mcp")?.matches(&http));
        assert!(FilterExpr::parse_strict("side:UPSTREAM")?.matches(&http));
        assert!(FilterExpr::parse_strict("side!=client")?.matches(&http));
        assert!(FilterExpr::parse_strict("id:42")?.matches(&http));
        assert!(FilterExpr::parse_strict("id>=42")?.matches(&http));
        assert!(FilterExpr::parse_strict("id<100")?.matches(&http));
        assert!(FilterExpr::parse_strict("id!=7")?.matches(&http));
        assert!(FilterExpr::parse_strict("kind:response")?.matches(&http));
        assert!(FilterExpr::parse_strict("ev==response")?.matches(&http));
        assert!(FilterExpr::parse_strict("kind!=note")?.matches(&http));

        // has / is predicates
        assert!(FilterExpr::parse_strict("has:error")?.matches(&http));
        assert!(FilterExpr::parse_strict("is:stream")?.matches(&http));
        assert!(FilterExpr::parse_strict("has:streamed")?.matches(&http));
        assert!(FilterExpr::parse_strict("has:body")?.matches(&http));
        assert!(!FilterExpr::parse_strict("has:verdict")?.matches(&http));
        assert!(FilterExpr::parse_strict("has!=verdict")?.matches(&http));

        let verdict = FilterSubject {
            event_kind: "verdict",
            id: Some(1),
            method: None,
            path: None,
            status: None,
            ms: None,
            proto: "verdict",
            extra_protos: [""; 3],
            side: None,
            has_error: true,
            streamed: false,
            has_body: false,
            text: Some("diverged"),
        };
        assert!(FilterExpr::parse_strict("has:verdict")?.matches(&verdict));
        assert!(FilterExpr::parse_strict("is:error")?.matches(&verdict));
        assert!(!FilterExpr::parse_strict("has:body")?.matches(&verdict));
        Ok(())
    }

    #[test]
    fn absent_status_and_ms_never_match_numeric_predicates() -> Result<(), String> {
        let stdio = stdio_event();
        for query in [
            "status:200",
            "status:2xx",
            "status==200",
            "status!=200",
            "status>=0",
            "status<=999",
            "ms:0",
            "ms==0",
            "ms!=0",
            "ms>=0",
            "ms<1000",
        ] {
            let expr = FilterExpr::parse_strict(query)?;
            assert!(
                !expr.matches(&stdio),
                "expected {query:?} not to match stdio"
            );
        }
        assert!(FilterExpr::parse_strict("-status:200")?.matches(&stdio));
        assert!(FilterExpr::parse_strict("!ms>10")?.matches(&stdio));
        Ok(())
    }

    #[test]
    fn negation_quotes_and_composition_work() -> Result<(), String> {
        let http = http_response();
        assert!(
            FilterExpr::parse_strict(
                "method:POST path:/api/* status>=500 -status:503 !method:GET"
            )?
            .matches(&http)
        );
        assert!(!FilterExpr::parse_strict("method:POST -has:error")?.matches(&http));
        assert!(!FilterExpr::parse_strict("method:POST !status:5xx")?.matches(&http));

        let spaced = FilterSubject {
            event_kind: "note",
            id: None,
            method: None,
            path: Some("/api/hello world"),
            status: None,
            ms: None,
            proto: "note",
            extra_protos: [""; 3],
            side: None,
            has_error: false,
            streamed: false,
            has_body: false,
            text: Some("status:404 \"quoted\" note"),
        };
        assert!(FilterExpr::parse_strict("path:\"/api/hello world\"")?.matches(&spaced));
        assert!(FilterExpr::parse_strict("\"status:404\"")?.matches(&spaced));
        assert!(FilterExpr::parse_strict("\"\\\"quoted\\\"\"")?.matches(&spaced));
        assert!(!FilterExpr::parse_strict("-\"status:404\"")?.matches(&spaced));
        Ok(())
    }

    #[test]
    fn free_text_and_infallible_live_parse_fallback() {
        let http = http_response();
        assert!(FilterExpr::parse("502").matches(&http));
        assert!(FilterExpr::parse("42").matches(&http));
        assert!(FilterExpr::parse("gateway").matches(&http));
        assert!(FilterExpr::parse("upstream").matches(&http));
        assert!(!FilterExpr::parse("nonexistent").matches(&http));

        // Partial and invalid strict expressions degrade to free-text in live `parse`.
        let partial = FilterExpr::parse("status>=");
        assert!(!partial.is_empty());
        assert!(!partial.matches(&http));

        let unclosed = FilterExpr::parse("\"bad gateway");
        assert!(unclosed.matches(&http));

        // Oversized byte length truncates cleanly at a UTF-8 boundary.
        let unicode_over = "é".repeat(MAX_FILTER_BYTES);
        let parsed = FilterExpr::parse(&unicode_over);
        assert!(!parsed.is_empty());

        // Excess term count truncates to MAX_FILTER_TERMS.
        let many_terms = (0..(MAX_FILTER_TERMS + 5))
            .map(|_| "post")
            .collect::<Vec<_>>()
            .join(" ");
        let truncated = FilterExpr::parse(&many_terms);
        assert_eq!(truncated.terms.len(), MAX_FILTER_TERMS);
        assert!(truncated.matches(&http));
    }

    #[test]
    fn glob_matcher_handles_pathological_repeated_stars_quickly() -> Result<(), String> {
        let pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let path = "a".repeat(2048);
        let expr = FilterExpr::parse_strict(&format!("path:{pattern}"))?;
        let subject = FilterSubject {
            event_kind: "request",
            id: Some(1),
            method: Some("GET"),
            path: Some(&path),
            status: None,
            ms: None,
            proto: "http",
            extra_protos: [""; 3],
            side: Some("client"),
            has_error: false,
            streamed: false,
            has_body: false,
            text: None,
        };
        let started = Instant::now();
        let matched = expr.matches(&subject);
        let elapsed = started.elapsed();
        assert!(!matched);
        assert!(
            elapsed < Duration::from_secs(1),
            "glob took {elapsed:?}; expected linear/polynomial bounded execution"
        );
        assert!(glob_match("***", "anything", true));
        assert!(glob_match("/café/*", "/CAFÉ/tea", true));
        assert!(!glob_match("/café/*", "/CAFÉ/tea", false));
        Ok(())
    }

    #[test]
    fn matches_route_respects_protocol_and_status_sets() -> Result<(), String> {
        let mut statuses = BTreeSet::new();
        statuses.insert(200);
        statuses.insert(502);

        let expr = FilterExpr::parse_strict("method:POST path:/api/* status:5xx has:error")?;
        assert!(expr.matches_route("POST", "/api/v1/chat", "http", &statuses, true, false));
        assert!(!expr.matches_route("POST", "/api/v1/chat", "http", &statuses, false, false));

        // Stdio routes ignore synthetic status numbers.
        let status_only = FilterExpr::parse_strict("status:200")?;
        assert!(status_only.matches_route("GET", "/health", "http", &statuses, false, false));
        assert!(!status_only.matches_route(
            "MCP RPC",
            "tools/call",
            "mcp",
            &statuses,
            false,
            false
        ));

        let streamed = FilterExpr::parse_strict("has:stream -status:4xx")?;
        assert!(streamed.matches_route("POST", "/events", "http", &statuses, false, true));
        assert!(!streamed.matches_route("POST", "/events", "http", &statuses, false, false));
        Ok(())
    }

    #[test]
    fn parse_strict_enforces_bounds_and_rejects_bad_expressions() -> Result<(), String> {
        // Exact byte limit passes; one byte over fails.
        let at_byte_limit = "a".repeat(MAX_FILTER_BYTES);
        assert!(FilterExpr::parse_strict(&at_byte_limit).is_ok());
        let over_byte_limit = "a".repeat(MAX_FILTER_BYTES + 1);
        let byte_err = FilterExpr::parse_strict(&over_byte_limit)
            .err()
            .ok_or("expected byte-limit error")?;
        assert!(byte_err.contains("byte limit"), "{byte_err}");

        // Exact term limit passes; one term over fails.
        let at_term_limit = (0..MAX_FILTER_TERMS)
            .map(|_| "a")
            .collect::<Vec<_>>()
            .join(" ");
        assert!(FilterExpr::parse_strict(&at_term_limit).is_ok());
        let over_term_limit = (0..(MAX_FILTER_TERMS + 1))
            .map(|_| "a")
            .collect::<Vec<_>>()
            .join(" ");
        let term_err = FilterExpr::parse_strict(&over_term_limit)
            .err()
            .ok_or("expected term-limit error")?;
        assert!(term_err.contains("term limit"), "{term_err}");

        for bad in [
            "ms>abc",
            "ms>NaN",
            "ms>=inf",
            "status:6xx",
            "status>=abc",
            "id:notanumber",
            "has:unknown",
            "status=404",
            "ms~10",
            "method>GET",
            "path<=foo",
            "proto>http",
            "status>=",
            "\"unclosed",
            "-",
            "!",
        ] {
            assert!(
                FilterExpr::parse_strict(bad).is_err(),
                "expected strict parse to reject {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn extra_protos_match_grpc_h2_graphql_ws_and_http_together() -> Result<(), String> {
        let grpc_h2 = FilterSubject {
            event_kind: "response",
            id: Some(10),
            method: Some("POST"),
            path: Some("/acme.Users/GetUser"),
            status: Some(200),
            ms: Some(3.2),
            proto: "http",
            extra_protos: collect_extra_protos(true, false, true, false),
            side: Some("upstream"),
            has_error: true,
            streamed: false,
            has_body: true,
            text: Some("PERMISSION_DENIED"),
        };
        assert!(FilterExpr::parse_strict("proto:grpc")?.matches(&grpc_h2));
        assert!(FilterExpr::parse_strict("proto:h2")?.matches(&grpc_h2));
        assert!(FilterExpr::parse_strict("proto:http")?.matches(&grpc_h2));
        assert!(FilterExpr::parse_strict("proto:grpc proto:h2 has:error")?.matches(&grpc_h2));
        assert!(!FilterExpr::parse_strict("proto:graphql")?.matches(&grpc_h2));
        assert!(!FilterExpr::parse_strict("proto!=grpc")?.matches(&grpc_h2));
        assert!(!FilterExpr::parse_strict("-proto:h2")?.matches(&grpc_h2));
        assert!(FilterExpr::parse_strict("proto!=graphql")?.matches(&grpc_h2));

        let gql_ws = FilterSubject {
            event_kind: "request",
            id: Some(11),
            method: Some("POST"),
            path: Some("/graphql"),
            status: None,
            ms: None,
            proto: "http",
            extra_protos: collect_extra_protos(false, true, false, true),
            side: Some("upstream"),
            has_error: false,
            streamed: true,
            has_body: true,
            text: Some("GetUser"),
        };
        assert!(FilterExpr::parse_strict("proto:graphql")?.matches(&gql_ws));
        assert!(FilterExpr::parse_strict("proto:ws")?.matches(&gql_ws));
        assert!(!FilterExpr::parse_strict("proto:h2")?.matches(&gql_ws));

        let mut statuses = BTreeSet::new();
        statuses.insert(200);
        assert!(
            FilterExpr::parse_strict("proto:grpc proto:h2")?.matches_route_with_protos(
                "POST",
                "/acme.Users/GetUser",
                "http",
                collect_extra_protos(true, false, true, false),
                &statuses,
                true,
                false,
            )
        );
        assert!(is_http2_version(Some("HTTP/2.0")));
        assert!(!is_http2_version(Some("HTTP/1.1")));
        assert!(!is_http2_version(None));
        Ok(())
    }
}
