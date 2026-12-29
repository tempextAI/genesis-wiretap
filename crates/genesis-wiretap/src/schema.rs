//! Checks tool arguments against the input schemas in [`crate::contracts`].
//!
//! This supports only the keywords those schemas use. An unknown keyword is an
//! error, so a contract cannot advertise a rule that nothing enforces.

use std::fmt::Write as _;

use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SchemaKeyword {
    Description,
    Default,
    Required,
    AdditionalProperties,
    Type,
    Properties,
    Enum,
    Minimum,
    Maximum,
    MinLength,
    MaxLength,
    Items,
    Format,
}

const SCHEMA_KEYWORDS: &[(&str, SchemaKeyword)] = &[
    ("description", SchemaKeyword::Description),
    ("default", SchemaKeyword::Default),
    ("required", SchemaKeyword::Required),
    ("additionalProperties", SchemaKeyword::AdditionalProperties),
    ("type", SchemaKeyword::Type),
    ("properties", SchemaKeyword::Properties),
    ("enum", SchemaKeyword::Enum),
    ("minimum", SchemaKeyword::Minimum),
    ("maximum", SchemaKeyword::Maximum),
    ("minLength", SchemaKeyword::MinLength),
    ("maxLength", SchemaKeyword::MaxLength),
    ("items", SchemaKeyword::Items),
    ("format", SchemaKeyword::Format),
];

impl SchemaKeyword {
    fn parse(keyword: &str) -> Option<Self> {
        SCHEMA_KEYWORDS
            .iter()
            .find_map(|(name, parsed)| (*name == keyword).then_some(*parsed))
    }
}

#[derive(Clone, Copy)]
enum RangeBound {
    Minimum,
    Maximum,
}

#[derive(Clone, Copy)]
enum LengthBound {
    Min,
    Max,
}

/// Check `value` against `schema`. Messages name fields, never their values:
/// an argument can hold a path or a token.
pub(crate) fn check(schema: &Value, value: &Value) -> Result<(), String> {
    check_at(schema, value, "arguments")
}

fn check_at(schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let rules = schema.as_object().ok_or("schema is not an object")?;
    for (keyword, rule) in rules {
        let Some(parsed) = SchemaKeyword::parse(keyword) else {
            return Err(format!("unsupported schema keyword {keyword}"));
        };
        match parsed {
            SchemaKeyword::Description | SchemaKeyword::Default => {}
            // Both are applied with `properties`, which must see every field.
            SchemaKeyword::Required | SchemaKeyword::AdditionalProperties => {}
            SchemaKeyword::Type => check_type(rule, value, at)?,
            SchemaKeyword::Properties => {}
            SchemaKeyword::Enum => {
                let allowed = rule.as_array().ok_or("enum is not an array")?;
                if !allowed.contains(value) {
                    return Err(format!("{at} is not one of the allowed values"));
                }
            }
            SchemaKeyword::Minimum => check_range(RangeBound::Minimum, rule, value, at)?,
            SchemaKeyword::Maximum => check_range(RangeBound::Maximum, rule, value, at)?,
            SchemaKeyword::MinLength => check_length(LengthBound::Min, rule, value, at)?,
            SchemaKeyword::MaxLength => check_length(LengthBound::Max, rule, value, at)?,
            SchemaKeyword::Items => {
                let mut item_path = String::new();
                for (index, item) in value.as_array().into_iter().flatten().enumerate() {
                    item_path.clear();
                    // Formatting into a String is infallible.
                    let _ = write!(&mut item_path, "{at}[{index}]");
                    check_at(rule, item, &item_path)?;
                }
            }
            SchemaKeyword::Format => check_format(rule, value, at)?,
        }
    }
    match value.as_object() {
        Some(fields) => check_fields(rules, fields),
        None => Ok(()),
    }
}

fn check_type(rule: &Value, value: &Value, at: &str) -> Result<(), String> {
    let (matches, name) = match rule.as_str() {
        Some("object") => (value.is_object(), "an object"),
        Some("array") => (value.is_array(), "an array"),
        Some("string") => (value.is_string(), "a string"),
        Some("integer") => (value.is_u64() || value.is_i64(), "an integer"),
        Some("boolean") => (value.is_boolean(), "a boolean"),
        _ => return Err("unsupported schema type".to_string()),
    };
    if matches {
        Ok(())
    } else {
        Err(format!("{at} must be {name}"))
    }
}

fn check_fields(rules: &Map<String, Value>, fields: &Map<String, Value>) -> Result<(), String> {
    for name in rules
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !fields.contains_key(name) {
            return Err(format!("{name} is required"));
        }
    }
    let known = rules.get("properties").and_then(Value::as_object);
    let required = |name: &str| {
        rules
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|names| names.iter().any(|required| required == name))
    };
    for (name, value) in fields {
        match known.and_then(|known| known.get(name)) {
            // Clients often send null for an argument they leave out.
            Some(_) if value.is_null() && !required(name) => {}
            Some(rule) => check_at(rule, value, name)?,
            None if rules.get("additionalProperties") == Some(&Value::Bool(false)) => {
                let shown: String = name.chars().take(64).collect();
                return Err(format!("unknown argument {shown:?}"));
            }
            None => {}
        }
    }
    Ok(())
}

fn check_range(bound: RangeBound, rule: &Value, value: &Value, at: &str) -> Result<(), String> {
    let limit = rule.as_u64().ok_or("numeric limit is not an integer")?;
    if !value.is_u64() && !value.is_i64() {
        return Ok(()); // `type` reports this.
    }
    // A negative integer has no u64 form and is below every limit used here.
    let number = value.as_u64();
    match bound {
        RangeBound::Minimum if number.is_none_or(|number| number < limit) => {
            Err(format!("{at} must be at least {limit}"))
        }
        RangeBound::Maximum if number.is_some_and(|number| number > limit) => {
            Err(format!("{at} must be at most {limit}"))
        }
        RangeBound::Minimum | RangeBound::Maximum => Ok(()),
    }
}

fn check_length(bound: LengthBound, rule: &Value, value: &Value, at: &str) -> Result<(), String> {
    let limit = rule.as_u64().ok_or("length limit is not an integer")?;
    let Some(text) = value.as_str() else {
        return Ok(());
    };
    let length = u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
    match bound {
        LengthBound::Min if length < limit => Err(format!("{at} must not be empty")),
        LengthBound::Max if length > limit => Err(format!("{at} exceeds {limit} characters")),
        LengthBound::Min | LengthBound::Max => Ok(()),
    }
}

fn check_format(rule: &Value, value: &Value, at: &str) -> Result<(), String> {
    if rule.as_str() != Some("uri") {
        return Err("unsupported schema format".to_string());
    }
    let Some(text) = value.as_str() else {
        return Ok(());
    };
    // Every URI argument names an HTTP server.
    match crate::http_client::parse_http_url(text) {
        Ok(_) => Ok(()),
        Err(_) => Err(format!("{at} must be an http or https URL")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn each_rule_rejects_its_violation() {
        let schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "minLength": 1, "maxLength": 3 },
                "port": { "type": "integer", "minimum": 1, "maximum": 9 },
                "mode": { "type": "string", "enum": ["a", "b"] },
                "url": { "type": "string", "format": "uri" },
                "list": { "type": "array", "items": { "type": "string" } },
                "flag": { "type": "boolean" }
            },
            "required": ["name"],
            "additionalProperties": false
        });
        let valid = json!({"name": "é€x", "port": 9, "mode": "b", "url": "http://h:1/x", "list": ["y"], "flag": true});
        assert_eq!(check(&schema, &valid), Ok(()));
        let omitted = json!({"name": "a", "port": null, "url": null, "flag": null});
        assert_eq!(check(&schema, &omitted), Ok(()));
        for (arguments, message) in [
            (json!([]), "arguments must be an object"),
            (json!({}), "name is required"),
            (json!({"name": 1}), "name must be a string"),
            (
                json!({"name": "a", "flag": "yes"}),
                "flag must be a boolean",
            ),
            (json!({"name": null}), "name must be a string"),
            (json!({"name": ""}), "name must not be empty"),
            (json!({"name": "abcd"}), "name exceeds 3 characters"),
            (json!({"name": "a", "port": 0}), "port must be at least 1"),
            (json!({"name": "a", "port": -1}), "port must be at least 1"),
            (json!({"name": "a", "port": 10}), "port must be at most 9"),
            (json!({"name": "a", "port": 1.5}), "port must be an integer"),
            (json!({"name": "a", "port": 1.0}), "port must be an integer"),
            (json!({"name": "a", "extra": null}), "unknown argument"),
            (json!({"name": "a", "port": "1"}), "port must be an integer"),
            (json!({"name": "a", "mode": "c"}), "mode is not one of"),
            (json!({"name": "a", "url": "h:1"}), "url must be an http"),
            (
                json!({"name": "a", "url": "file:///x"}),
                "url must be an http",
            ),
            (json!({"name": "a", "list": "y"}), "list must be an array"),
            (
                json!({"name": "a", "list": [1]}),
                "list[0] must be a string",
            ),
            (
                json!({"name": "a", "extra": 1}),
                "unknown argument \"extra\"",
            ),
        ] {
            let error = check(&schema, &arguments).err().unwrap_or_default();
            assert!(error.starts_with(message), "{arguments}: {error}");
        }
    }

    #[test]
    fn unsupported_rules_fail_closed() {
        for schema in [
            json!({"pattern": "x"}),
            json!({"type": "null"}),
            json!({"format": "date"}),
            json!(true),
        ] {
            assert!(check(&schema, &json!("x")).is_err(), "{schema}");
        }
    }

    #[test]
    fn messages_never_repeat_values() {
        let schema = json!({"type": "object", "properties": {"a": {"type": "string", "maxLength": 2, "format": "uri"}}});
        let error = check(&schema, &json!({"a": "SECRET"}))
            .err()
            .unwrap_or_default();
        assert!(!error.is_empty() && !error.contains("SECRET"), "{error}");
    }
}
