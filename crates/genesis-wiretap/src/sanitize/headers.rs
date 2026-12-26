//! Header redaction, including cookies and URLs.

use super::*;

pub(super) fn headers_indicate_json_content(headers: &Value) -> bool {
    match headers {
        Value::Object(headers) => headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value.as_str().is_some_and(is_json_content_type)
        }),
        Value::Array(headers) => headers.iter().any(|header| {
            let Some(header) = header.as_object() else {
                return false;
            };
            header
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case("content-type"))
                && header
                    .get("value")
                    .and_then(Value::as_str)
                    .is_some_and(is_json_content_type)
        }),
        _ => false,
    }
}

pub(super) fn raw_headers_indicate_json_content(raw_headers: &Value) -> bool {
    let Some(entries) = raw_headers.as_array() else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.as_array().is_some_and(|pair| {
            let [name, value] = pair.as_slice() else {
                return false;
            };
            name.as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("content-type"))
                && value.as_str().is_some_and(is_json_content_type)
        })
    })
}

pub(super) fn is_json_content_type(value: &str) -> bool {
    let media_type = value.split(';').next().unwrap_or(value).trim();
    media_type.eq_ignore_ascii_case("application/json")
        || media_type.to_ascii_lowercase().ends_with("+json")
}

pub(super) fn sanitize_headers(
    headers: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(), SanitizeError> {
    match headers {
        Value::Object(object) => {
            for (name, value) in object {
                counters.check_deadline()?;
                let Some(text) = value.as_str().map(str::to_string) else {
                    return Err(SanitizeError::InvalidArgument(
                        "capture header value must be a string".to_string(),
                    ));
                };
                *value = Value::String(sanitize_header_value(name, &text, policy, counters)?);
            }
            Ok(())
        }
        Value::Array(array) => {
            for header in array {
                counters.check_deadline()?;
                let header = header.as_object_mut().ok_or_else(|| {
                    SanitizeError::InvalidArgument("lossless header must be an object".to_string())
                })?;
                let name = header
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        SanitizeError::InvalidArgument(
                            "lossless header name must be a string".to_string(),
                        )
                    })?
                    .to_string();
                let value = header
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        SanitizeError::InvalidArgument(
                            "lossless header value must be a string".to_string(),
                        )
                    })?
                    .to_string();
                let value_base64 = header
                    .get("value_base64")
                    .map(|value| {
                        value.as_str().ok_or_else(|| {
                            SanitizeError::InvalidArgument(
                                "lossless header value_base64 must be a string".to_string(),
                            )
                        })
                    })
                    .transpose()?;
                let original_bytes = match value_base64 {
                    Some(encoded) => {
                        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
                        else {
                            return Err(SanitizeError::InvalidArgument(
                                "lossless header value_base64 is invalid".to_string(),
                            ));
                        };
                        Some(decoded)
                    }
                    None => None,
                };
                if let Some(bytes) = &original_bytes
                    && String::from_utf8_lossy(bytes) != value
                {
                    return Err(SanitizeError::InvalidArgument(
                        "lossless header value and value_base64 disagree".to_string(),
                    ));
                }
                match original_bytes {
                    Some(_) if is_sensitive_header(&name) => {
                        let sanitized = sanitize_header_value(&name, &value, policy, counters)?;
                        header.remove("value_base64");
                        header.insert("value".to_string(), Value::String(sanitized));
                    }
                    Some(bytes) => match String::from_utf8(bytes) {
                        Ok(text) => {
                            let sanitized = sanitize_header_value(&name, &text, policy, counters)?;
                            header.insert(
                                "value_base64".to_string(),
                                Value::String(
                                    base64::engine::general_purpose::STANDARD
                                        .encode(sanitized.as_bytes()),
                                ),
                            );
                            header.insert("value".to_string(), Value::String(sanitized));
                        }
                        Err(error) => {
                            let needs_text = is_url_bearing_header(&name)
                                || policy.headers.iter().any(|rule| {
                                    !rule.selector.is_empty() && selector_matches(rule, &name)
                                });
                            if needs_text {
                                return Err(SanitizeError::InvalidArgument(
                                    "non-UTF-8 lossless header requires text sanitization"
                                        .to_string(),
                                ));
                            }
                            let (sanitized, _) =
                                redact_literal_bytes(error.as_bytes(), &policy.literals, counters)?;
                            header.insert(
                                "value_base64".to_string(),
                                Value::String(
                                    base64::engine::general_purpose::STANDARD
                                        .encode(sanitized.as_ref()),
                                ),
                            );
                            header.insert(
                                "value".to_string(),
                                Value::String(
                                    String::from_utf8_lossy(sanitized.as_ref()).into_owned(),
                                ),
                            );
                        }
                    },
                    None => {
                        let sanitized = sanitize_header_value(&name, &value, policy, counters)?;
                        header.insert("value".to_string(), Value::String(sanitized));
                    }
                }
            }
            Ok(())
        }
        _ => Err(SanitizeError::InvalidArgument(
            "capture headers have an unsupported shape".to_string(),
        )),
    }
}

pub(super) fn sanitize_header_value(
    name: &str,
    value: &str,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<String, SanitizeError> {
    let rule = policy
        .headers
        .iter()
        .find(|rule| !rule.selector.is_empty() && selector_matches(rule, name))
        .or_else(|| {
            if is_sensitive_header(name) {
                policy
                    .headers
                    .iter()
                    .find(|rule| rule.id == GENERIC_CREDENTIAL_HEADER_RULE_ID)
            } else {
                None
            }
        })
        .cloned();
    let Some(rule) = rule else {
        if is_url_bearing_header(name) {
            return sanitize_url_bearing_header(name, value, policy, counters);
        }
        return redact_literals(value, &policy.literals, counters)
            .map(|(value, _)| value.into_owned());
    };
    if value.is_empty() {
        return Ok(String::new());
    }
    if rule.selector.eq_ignore_ascii_case("cookie") {
        return redact_cookie(value, &rule, false, policy, counters);
    }
    if rule.selector.eq_ignore_ascii_case("set-cookie") {
        return redact_cookie(value, &rule, true, policy, counters);
    }
    counters.increment(&rule.id)?;
    Ok(placeholder(&rule.id))
}

pub(super) fn is_url_bearing_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-location" | "link" | "location" | "referer" | "referrer"
    )
}

pub(super) fn sanitize_url_bearing_header(
    name: &str,
    value: &str,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<String, SanitizeError> {
    if !name.eq_ignore_ascii_case("link") {
        return sanitize_target(value, policy, counters);
    }
    let mut output = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        counters.check_deadline()?;
        output.push_str(&rest[..=start]);
        rest = &rest[start + 1..];
        let Some(end) = rest.find('>') else {
            return Err(SanitizeError::InvalidArgument(
                "link header contains an unterminated target".to_string(),
            ));
        };
        output.push_str(&sanitize_target(&rest[..end], policy, counters)?);
        output.push('>');
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    Ok(output)
}

pub(super) fn redact_cookie(
    value: &str,
    rule: &Rule,
    first_only: bool,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<String, SanitizeError> {
    let malformed = value.split(';').enumerate().any(|(index, component)| {
        (!first_only || index == 0) && !component.trim().is_empty() && !component.contains('=')
    });
    if malformed {
        counters.increment(&rule.id)?;
        return Ok(placeholder(&rule.id));
    }
    let mut output = String::with_capacity(value.len());
    for (index, chunk) in value.split_inclusive(';').enumerate() {
        counters.check_deadline()?;
        let has_separator = chunk.ends_with(';');
        let core = chunk.strip_suffix(';').unwrap_or(chunk);
        if (!first_only || index == 0)
            && let Some(equal) = core.find('=')
            && !core[equal + 1..].trim().is_empty()
        {
            counters.increment(&rule.id)?;
            output.push_str(&core[..=equal]);
            output.push_str(&placeholder(&rule.id));
        } else {
            let (sanitized, _) = redact_literals(core, &policy.literals, counters)?;
            output.push_str(&sanitized);
        }
        if has_separator {
            output.push(';');
        }
    }
    Ok(output)
}

pub(super) fn sanitize_raw_headers(
    raw_headers: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(), SanitizeError> {
    let entries = raw_headers.as_array_mut().ok_or_else(|| {
        SanitizeError::InvalidArgument(
            "capture raw_headers must be an array of [name, value] pairs".to_string(),
        )
    })?;
    for entry in entries {
        counters.check_deadline()?;
        let pair = entry.as_array_mut().ok_or_else(|| {
            SanitizeError::InvalidArgument(
                "capture raw_headers entry must be a [name, value] pair".to_string(),
            )
        })?;
        let [name_val, value_slot] = pair.as_mut_slice() else {
            return Err(SanitizeError::InvalidArgument(
                "capture raw_headers entry must have exactly 2 elements".to_string(),
            ));
        };
        let name = name_val
            .as_str()
            .ok_or_else(|| {
                SanitizeError::InvalidArgument("capture raw_headers name must be a string".into())
            })?
            .to_string();
        let value = value_slot
            .as_str()
            .ok_or_else(|| {
                SanitizeError::InvalidArgument("capture raw_headers value must be a string".into())
            })?
            .to_string();
        let sanitized = sanitize_header_value(&name, &value, policy, counters)?;
        *value_slot = Value::String(sanitized);
    }
    Ok(())
}

pub(super) fn update_raw_content_length(raw_headers: &mut Value, bytes: usize) {
    let Some(entries) = raw_headers.as_array_mut() else {
        return;
    };
    let length = bytes.to_string();
    for entry in entries {
        if let Some(pair) = entry.as_array_mut()
            && let [name, value_slot] = pair.as_mut_slice()
            && name
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("content-length"))
        {
            *value_slot = Value::String(length.clone());
        }
    }
}

pub(super) fn update_content_length(headers: &mut Value, bytes: usize) {
    let length = bytes.to_string();
    match headers {
        Value::Object(object) => {
            for (name, value) in object {
                if name.eq_ignore_ascii_case("content-length") {
                    *value = Value::String(length.clone());
                }
            }
        }
        Value::Array(array) => {
            for header in array {
                if let Some(object) = header.as_object_mut()
                    && object
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| name.eq_ignore_ascii_case("content-length"))
                {
                    object.insert("value".to_string(), Value::String(length.clone()));
                    if object.contains_key("value_base64") {
                        object.insert(
                            "value_base64".to_string(),
                            Value::String(
                                base64::engine::general_purpose::STANDARD.encode(length.as_bytes()),
                            ),
                        );
                    }
                }
            }
        }
        _ => {}
    }
}
