
use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn every_input_schema_is_enforceable() -> TestResult {
    for tool in tool_contracts() {
        let properties = tool.input_schema.get("properties");
        let mut arguments = serde_json::Map::new();
        for (name, rule) in properties.and_then(Value::as_object).into_iter().flatten() {
            let value = match rule["type"].as_str() {
                Some("integer") => rule.get("minimum").cloned().unwrap_or(json!(1)),
                Some("boolean") => json!(true),
                Some("array") => json!(["x"]),
                _ if rule.get("enum").is_some() => rule["enum"][0].clone(),
                _ if rule.get("format").is_some() => json!("http://127.0.0.1:1"),
                _ => json!("x"),
            };
            arguments.insert(name.clone(), value);
        }
        let check = |value: Value| check_arguments(tool.name, &value).ok_or("missing tool");
        assert_eq!(check(json!(arguments))?, Ok(()), "{}", tool.name);
        assert_eq!(tool.input_schema["additionalProperties"], false);
        arguments.insert("undeclared".to_string(), json!(1));
        assert!(check(json!(arguments))?.is_err(), "{}", tool.name);
        for required in tool.input_schema["required"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let mut partial = arguments.clone();
            partial.remove("undeclared");
            partial.remove(required.as_str().ok_or("required name")?);
            assert!(check(json!(partial))?.is_err(), "{} {required}", tool.name);
        }
    }
    assert!(check_arguments("missing", &json!({})).is_none());
    Ok(())
}

#[cfg(not(feature = "internal-fleet"))]
#[test]
fn internal_fleet_tools_are_excluded_when_disabled() {
    let contracts = tool_contracts();
    assert_eq!(contracts.len(), 15);
    assert!(!contracts.iter().any(|tool| tool.name.ends_with("_convert")));
}







