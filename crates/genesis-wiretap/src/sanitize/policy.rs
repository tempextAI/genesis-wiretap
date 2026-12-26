//! Built-in and configured redaction rules.

use super::*;

pub(super) const SECRET_QUERY_PARAMETERS: &[&str] = &[
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "client_secret",
    "code",
    "credential",
    "id_token",
    "key",
    "password",
    "refresh_token",
    "samlresponse",
    "saml_response",
    "secret",
    "session_token",
    "sig",
    "signature",
    "token",
    "x-amz-signature",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyFile {
    pub(super) schema: String,
    pub(super) id: String,
    pub(super) revision: String,
    #[serde(default)]
    pub(super) json_fields: Vec<NamedRule>,
    #[serde(default)]
    pub(super) query_parameters: Vec<NamedRule>,
    #[serde(default)]
    pub(super) literals: Vec<LiteralRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NamedRule {
    pub(super) id: String,
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LiteralRule {
    pub(super) id: String,
    pub(super) value: String,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RuleKind {
    CredentialHeader,
    Cookie,
    JsonField,
    QueryParameter,
    Literal,
}

impl RuleKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::CredentialHeader => "credential_header",
            Self::Cookie => "cookie",
            Self::JsonField => "json_field",
            Self::QueryParameter => "query_parameter",
            Self::Literal => "literal",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Rule {
    pub(super) id: String,
    pub(super) kind: RuleKind,
    pub(super) selector: String,
    pub(super) case_insensitive: bool,
}

pub(super) struct PolicyRules {
    pub(super) identity: SanitizePolicyIdentity,
    pub(super) headers: Vec<Rule>,
    pub(super) json_fields: Vec<Rule>,
    pub(super) query_parameters: Vec<Rule>,
    pub(super) literals: Vec<Rule>,
}

pub(super) fn load_policy(path: Option<&Path>) -> Result<PolicyRules, SanitizeError> {
    let Some(path) = path else {
        return policy_rules(None);
    };
    let file = open_regular_readonly(path, MAX_POLICY_BYTES, "policy")?;
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| SanitizeError::Operation(format!("read policy: {error}")))?;
    if byte_count(bytes.len())? > MAX_POLICY_BYTES {
        return Err(SanitizeError::InvalidArgument(format!(
            "policy exceeds the {MAX_POLICY_BYTES} byte limit"
        )));
    }
    let Ok(policy) = serde_json::from_slice::<PolicyFile>(&bytes) else {
        return Err(SanitizeError::InvalidArgument(
            "sanitize policy is invalid".to_string(),
        ));
    };
    policy_rules(Some(policy))
}

pub(super) fn policy_rules(policy: Option<PolicyFile>) -> Result<PolicyRules, SanitizeError> {
    let (identity, json_fields, query_parameters, literals) = match policy {
        Some(policy) => {
            if policy.schema != SANITIZE_POLICY_SCHEMA {
                return Err(SanitizeError::InvalidArgument(
                    "sanitize policy schema is unsupported".to_string(),
                ));
            }
            validate_public_id(&policy.id, "policy id")?;
            validate_public_id(&policy.revision, "policy revision")?;
            (
                SanitizePolicyIdentity {
                    schema: SANITIZE_POLICY_SCHEMA.to_string(),
                    id: policy.id,
                    revision: policy.revision,
                },
                policy.json_fields,
                policy.query_parameters,
                policy.literals,
            )
        }
        None => (
            SanitizePolicyIdentity {
                schema: SANITIZE_POLICY_SCHEMA.to_string(),
                id: BUILTIN_POLICY_ID.to_string(),
                revision: BUILTIN_POLICY_REVISION.to_string(),
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };
    if json_fields.len() + query_parameters.len() + literals.len() > MAX_RULES {
        return Err(SanitizeError::InvalidArgument(format!(
            "sanitize policy exceeds the {MAX_RULES} configured rule limit"
        )));
    }
    if literals.len() > MAX_LITERAL_RULES {
        return Err(SanitizeError::InvalidArgument(format!(
            "sanitize policy exceeds the {MAX_LITERAL_RULES} literal rule limit"
        )));
    }
    let literal_bytes = literals.iter().try_fold(0usize, |total, rule| {
        total.checked_add(rule.value.len()).ok_or_else(|| {
            SanitizeError::InvalidArgument("sanitize policy literal size overflow".to_string())
        })
    })?;
    if literal_bytes > MAX_LITERAL_BYTES {
        return Err(SanitizeError::InvalidArgument(format!(
            "sanitize policy literals exceed the {MAX_LITERAL_BYTES} byte limit"
        )));
    }

    let builtin = |kind: RuleKind| {
        move |name: &&str| Rule {
            id: format!("builtin.header.{name}"),
            kind,
            selector: (*name).to_string(),
            case_insensitive: true,
        }
    };
    let mut headers = CREDENTIAL_HEADERS
        .iter()
        .map(builtin(RuleKind::CredentialHeader))
        .chain(COOKIE_HEADERS.iter().map(builtin(RuleKind::Cookie)))
        .collect::<Vec<_>>();
    headers.push(Rule {
        id: GENERIC_CREDENTIAL_HEADER_RULE_ID.to_string(),
        kind: RuleKind::CredentialHeader,
        selector: String::new(),
        case_insensitive: true,
    });
    let mut query_rules = SECRET_QUERY_PARAMETERS
        .iter()
        .map(|name| Rule {
            id: format!("builtin.query.{name}"),
            kind: RuleKind::QueryParameter,
            selector: (*name).to_string(),
            case_insensitive: true,
        })
        .collect::<Vec<_>>();
    query_rules.push(Rule {
        id: GENERIC_SECRET_QUERY_RULE_ID.to_string(),
        kind: RuleKind::QueryParameter,
        selector: String::new(),
        case_insensitive: true,
    });
    let json_rules = named_rules(json_fields, "policy.json", RuleKind::JsonField, false)?;
    let configured_query = named_rules(
        query_parameters,
        "policy.query",
        RuleKind::QueryParameter,
        false,
    )?;
    for rule in &configured_query {
        if SECRET_QUERY_PARAMETERS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&rule.selector))
        {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy duplicates a built-in query rule".to_string(),
            ));
        }
    }
    query_rules.extend(configured_query);
    let literal_rules = literal_rules(literals)?;
    headers.sort_by(|left, right| left.id.cmp(&right.id));
    query_rules.sort_by(|left, right| left.id.cmp(&right.id));
    let mut all_ids = BTreeSet::new();
    for rule in headers
        .iter()
        .chain(&json_rules)
        .chain(&query_rules)
        .chain(&literal_rules)
    {
        if !all_ids.insert(rule.id.clone()) {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy contains duplicate rule ids".to_string(),
            ));
        }
    }
    Ok(PolicyRules {
        identity,
        headers,
        json_fields: json_rules,
        query_parameters: query_rules,
        literals: literal_rules,
    })
}

pub(super) fn named_rules(
    rules: Vec<NamedRule>,
    prefix: &str,
    kind: RuleKind,
    case_insensitive: bool,
) -> Result<Vec<Rule>, SanitizeError> {
    let mut selectors = BTreeSet::new();
    let mut output = Vec::with_capacity(rules.len());
    for rule in rules {
        validate_public_id(&rule.id, "rule id")?;
        if rule.name.is_empty() || rule.name.len() > 256 || rule.name.chars().any(char::is_control)
        {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy contains an invalid rule selector".to_string(),
            ));
        }
        let comparison = if case_insensitive {
            rule.name.to_ascii_lowercase()
        } else {
            rule.name.clone()
        };
        if !selectors.insert(comparison) {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy contains duplicate rule selectors".to_string(),
            ));
        }
        output.push(Rule {
            id: format!("{prefix}.{}", rule.id),
            kind,
            selector: rule.name,
            case_insensitive,
        });
    }
    output.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(output)
}

pub(super) fn literal_rules(rules: Vec<LiteralRule>) -> Result<Vec<Rule>, SanitizeError> {
    let mut values = BTreeSet::new();
    let mut output = Vec::with_capacity(rules.len());
    for rule in rules {
        validate_public_id(&rule.id, "literal rule id")?;
        if rule.value.is_empty() || rule.value.chars().any(char::is_control) {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy contains an invalid literal rule".to_string(),
            ));
        }
        if !values.insert(rule.value.clone()) {
            return Err(SanitizeError::InvalidArgument(
                "sanitize policy contains duplicate literal rules".to_string(),
            ));
        }
        output.push(Rule {
            id: format!("policy.literal.{}", rule.id),
            kind: RuleKind::Literal,
            selector: rule.value,
            case_insensitive: false,
        });
    }
    output.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(output)
}

pub(super) fn validate_public_id(value: &str, label: &str) -> Result<(), SanitizeError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' => index > 0,
            _ => false,
        });
    if !valid {
        return Err(SanitizeError::InvalidArgument(format!(
            "{label} must use lowercase letters, digits, dot, underscore, or hyphen"
        )));
    }
    Ok(())
}
