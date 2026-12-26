//! Redaction of URL query values.

use super::*;

pub(super) fn sanitize_target(
    target: &str,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<String, SanitizeError> {
    let (without_fragment, fragment) = target
        .split_once('#')
        .map_or((target, None), |(head, tail)| (head, Some(tail)));
    let (base, query) = without_fragment
        .split_once('?')
        .map_or((without_fragment, None), |(head, tail)| (head, Some(tail)));
    let (base, _) = redact_literals(base, &policy.literals, counters)?;
    let mut output = base.into_owned();
    if let Some(query) = query {
        output.push('?');
        sanitize_query_slice(query, policy, counters, &mut output)?;
    }
    if let Some(fragment) = fragment {
        output.push('#');
        if let Some((frag_base, frag_query)) = fragment.split_once('?') {
            let (frag_base, _) = redact_literals(frag_base, &policy.literals, counters)?;
            output.push_str(&frag_base);
            output.push('?');
            sanitize_query_slice(frag_query, policy, counters, &mut output)?;
        } else {
            let (fragment, _) = redact_literals(fragment, &policy.literals, counters)?;
            output.push_str(&fragment);
        }
    }
    Ok(output)
}

pub(super) fn matching_query_rule(name: &str, policy: &PolicyRules) -> Option<Rule> {
    let decoded_name = percent_decode(name);
    policy
        .query_parameters
        .iter()
        .find(|rule| !rule.selector.is_empty() && selector_matches(rule, &decoded_name))
        .or_else(|| {
            if is_sensitive_query_parameter(&decoded_name) {
                policy
                    .query_parameters
                    .iter()
                    .find(|rule| rule.id == GENERIC_SECRET_QUERY_RULE_ID)
            } else {
                None
            }
        })
        .cloned()
}

fn sanitize_query_slice(
    query: &str,
    policy: &PolicyRules,
    counters: &mut Counters,
    output: &mut String,
) -> Result<(), SanitizeError> {
    for (index, component) in query.split('&').enumerate() {
        counters.check_deadline()?;
        if index > 0 {
            output.push('&');
        }
        let (name, value) = component
            .split_once('=')
            .map_or((component, None), |(name, value)| (name, Some(value)));
        output.push_str(name);
        if let Some(value) = value {
            output.push('=');
            if let Some(rule) = matching_query_rule(name, policy) {
                counters.increment(&rule.id)?;
                output.push_str(&placeholder(&rule.id));
            } else {
                let decoded = percent_decode(value);
                let (sanitized, changed) = redact_literals(&decoded, &policy.literals, counters)?;
                if changed {
                    percent_encode(&sanitized, output).map_err(|error| {
                        SanitizeError::Operation(format!("encode sanitized query value: {error}"))
                    })?;
                } else {
                    output.push_str(value);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn is_sensitive_query_parameter(name: &str) -> bool {
    is_credential_shaped_name(name)
        || name
            .split(|character: char| !character.is_ascii_alphanumeric())
            .next_back()
            .is_some_and(|part| part.eq_ignore_ascii_case("signature"))
}

pub(super) fn selector_matches(rule: &Rule, value: &str) -> bool {
    if rule.case_insensitive {
        rule.selector.eq_ignore_ascii_case(value)
    } else {
        rule.selector == value
    }
}

pub(super) fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2]))
        {
            decoded.push((high << 4) | low);
            index += 3;
        } else if bytes[index] == b'+' {
            decoded.push(b' ');
            index += 1;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

pub(super) fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) fn percent_encode(value: &str, output: &mut impl std::fmt::Write) -> std::fmt::Result {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.write_char(char::from(byte))?;
        } else {
            write!(output, "%{byte:02X}")?;
        }
    }
    Ok(())
}
