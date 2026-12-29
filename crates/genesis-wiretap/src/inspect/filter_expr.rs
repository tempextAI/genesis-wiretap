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
    let mut tokens = Vec::with_capacity(MAX_FILTER_TERMS.min(chars.len() / 2 + 1));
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
        Field::Id => {
            let digits = UnsignedDigits::parse("id", value, "unsigned integer")?;
            build_id_predicate(op, digits)
        }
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

struct UnsignedDigits<'a>(&'a str);

impl<'a> UnsignedDigits<'a> {
    fn parse(field: &str, value: &'a str, expected: &str) -> Result<Self, String> {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!(
                "invalid {field} value {value:?}: expected {expected}"
            ));
        }
        Ok(Self(value))
    }

    fn parse_u16(self, field: &str, expected: &str) -> Result<u16, String> {
        self.0.parse::<u16>().map_err(|error| {
            format!(
                "invalid {field} value {:?}: expected {expected} ({error})",
                self.0
            )
        })
    }

    fn parse_u64(self, field: &str) -> Result<u64, String> {
        self.0
            .parse::<u64>()
            .map_err(|error| format!("invalid {field} value {:?}: {error}", self.0))
    }
}

fn build_status_predicate(op: RawOp, value: &str) -> Result<Predicate, String> {
    if op == RawOp::Colon
        && let Some(class) = parse_status_class(value)
    {
        return Ok(Predicate::Status(StatusMatch::Class(class)));
    }
    let digits = UnsignedDigits::parse("status", value, "unsigned HTTP code or 1xx..5xx")?;
    let code = digits.parse_u16("status", "HTTP code or 1xx..5xx")?;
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

fn build_id_predicate(op: RawOp, digits: UnsignedDigits<'_>) -> Result<Predicate, String> {
    let target = digits.parse_u64("id")?;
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
mod tests;
