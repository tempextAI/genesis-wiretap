//! OpenAPI 3.1 from paired HTTP observations, not the inventory's field unions.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde_json::{Map, Value, json};

use super::{Capture, Reader, Source, kind, route_path, split_target};
use crate::log::{BODY_LOG_LIMIT, WireEvent};

const MAX_FIELDS: usize = 256;
type Types = BTreeSet<&'static str>;
type Content = BTreeMap<String, Shape>;

#[derive(Default)]
struct Shape {
    roots: Types,
    fields: BTreeMap<String, Types>,
    limited: bool,
}

#[derive(Default)]
struct Operation<'a> {
    query: BTreeSet<&'a str>,
    request: Content,
    responses: BTreeMap<u16, Content>,
    unanswered: usize,
}

#[derive(Default)]
struct PathItem<'a> {
    names: Vec<String>,
    methods: BTreeMap<String, Operation<'a>>,
}

/// Write inferred HTTP operations from the bounded inspector input. Hosts, body
/// values and query values are omitted. Literal paths and names can be private.
pub fn write_openapi(source: Source, writer: impl io::Write) -> io::Result<()> {
    let mut capture = Capture::default();
    let tshark = matches!(source, Source::Tshark(_));
    Reader::new(source).refresh(&mut capture, false)?;
    let doc = document(&capture, tshark)?;
    serde_json::to_writer_pretty(writer, &doc)?;
    Ok(())
}

/// Write inferred HTTP operations from an already-loaded (and optionally
/// filtered) capture index.
pub(crate) fn write_openapi_from_capture(
    capture: &Capture,
    writer: impl io::Write,
) -> io::Result<()> {
    let doc = document(capture, false)?;
    serde_json::to_writer_pretty(writer, &doc)?;
    Ok(())
}

fn document(capture: &Capture, tshark: bool) -> io::Result<Value> {
    let mut paths = BTreeMap::<String, PathItem>::new();
    let mut skipped = 0;
    for route in &capture.routes {
        if !matches!(
            route.method.as_str(),
            "GET" | "PUT" | "POST" | "DELETE" | "OPTIONS" | "HEAD" | "PATCH" | "TRACE"
        ) {
            skipped += route.calls;
            continue;
        }
        let method = route.method.to_ascii_lowercase();
        for &sample in &route.samples {
            let Some(WireEvent::Request { path, .. }) = capture.events.get(sample) else {
                return Err(io::Error::other("missing request sample"));
            };
            let (target, query) = split_target(path);
            let Some((key, names)) = template(target) else {
                skipped += 1;
                continue;
            };
            let item = paths.entry(key).or_default();
            item.merge_names(names);
            let op = item.methods.entry(method.clone()).or_default();
            // TShark discards the entire query after indexing its keys.
            if tshark && route.samples.first() == Some(&sample) {
                op.query.extend(route.query_keys.iter().map(String::as_str));
            }
            op.query.extend(query.split('&').filter_map(|pair| {
                let (key, _) = pair.split_once('=')?;
                (!key.is_empty()).then_some(key)
            }));
            op.observe(capture, sample, route.method == "HEAD");
        }
    }
    if paths.is_empty() {
        return Err(io::Error::other(
            "capture contains no supported HTTP requests",
        ));
    }
    let paths = paths
        .into_iter()
        .map(|(key, item)| item.render(&key))
        .collect();
    let info = json!({
        "title": "Observed HTTP API", "version": "observed",
        "description": concat!("Inferred from a capture, not a complete contract. ",
            "Matching paths combine hosts. Complete JSON without a Content-Type suggests application/json.")
    });
    Ok(Value::Object(Map::from_iter([
        ("openapi".into(), json!("3.1.0")),
        ("info".into(), info),
        ("paths".into(), paths),
        ("x-wiretap-skipped-requests".into(), json!(skipped)),
        (
            "x-wiretap-ambiguous-runs".into(),
            json!(capture.ambiguous_runs),
        ),
        (
            "x-wiretap-orphan-responses".into(),
            json!(capture.orphan_responses),
        ),
    ])))
}

// Only the inventory's ID substitutions are templates. Encode literal braces
// (including literal "{sessionID}") and preserve valid percent escapes.
fn template(target: &str) -> Option<(String, Vec<String>)> {
    let path = if target.starts_with('/') {
        target
    } else {
        // Intercept logs absolute HTTPS URLs. Never emit the authority.
        let (scheme, rest) = target.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        let authority = rest.split('/').next()?;
        authority.parse::<axum::http::uri::Authority>().ok()?;
        rest.strip_prefix(authority)?
    };
    let path = if path.is_empty() { "/" } else { path };
    let mut key = String::with_capacity(path.len());
    let mut names = Vec::new();
    let normalized = route_path(path);
    for (raw, part) in path.split('/').zip(normalized.split('/')).skip(1) {
        key.push('/');
        if part != raw {
            names.push(part.strip_prefix('{')?.strip_suffix('}')?.to_owned());
            key.push_str("{}");
        } else {
            for (i, b) in raw.bytes().enumerate() {
                let escaped = b == b'%'
                    && raw.as_bytes().get(i..).is_some_and(|tail| {
                        tail.len() >= 3 && tail.iter().skip(1).take(2).all(u8::is_ascii_hexdigit)
                    });
                if escaped || b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
                    key.push(char::from(b));
                } else {
                    append_fmt(&mut key, format_args!("%{b:02X}"));
                }
            }
        }
    }
    Some((key, names))
}

impl PathItem<'_> {
    // OpenAPI forbids paths differing only by parameter name. Use a positional
    // name if ID families conflict or one family occurs twice in a path.
    fn merge_names(&mut self, names: Vec<String>) {
        if self.names.is_empty() {
            self.names = names;
        } else {
            for (old, new) in self.names.iter_mut().zip(names) {
                if *old != new {
                    old.clear();
                }
            }
        }
    }

    fn render(mut self, key: &str) -> (String, Value) {
        let mut parts = key.split("{}");
        let mut path = parts.next().unwrap_or_default().to_owned();
        let mut used = BTreeSet::new();
        for (index, (name, part)) in self.names.iter_mut().zip(parts).enumerate() {
            if name.is_empty() || used.contains(name.as_str()) {
                *name = format!("param{index}");
            }
            used.insert(name.as_str());
            append_fmt(&mut path, format_args!("{{{name}}}{part}"));
        }
        let methods = self
            .methods
            .into_iter()
            .map(|(method, op)| (method, op.render(&self.names)))
            .collect();
        (path, methods)
    }
}

fn append_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(buf, args).is_err() {
        buf.push_str("<fmt-error>");
    }
}

impl Operation<'_> {
    fn observe(&mut self, capture: &Capture, sample: usize, head: bool) {
        let mut answered = false;
        for event in capture.related(sample) {
            match event {
                WireEvent::Request {
                    headers,
                    body: Some(body),
                    ..
                } if !body.is_empty() => {
                    observe_content(&mut self.request, headers, Some(body));
                }
                WireEvent::Response {
                    status,
                    headers,
                    body,
                    ..
                } if (100..=599).contains(status) => {
                    answered |= *status == 101 || *status >= 200;
                    let content = self.responses.entry(*status).or_default();
                    if !head && *status >= 200 && !matches!(status, 204 | 205 | 304) {
                        observe_content(content, headers, body.as_deref());
                    }
                }
                _ => {}
            }
        }
        self.unanswered += usize::from(!answered);
    }

    fn render(self, names: &[String]) -> Value {
        let path = names.iter().map(|name| ("path", name.as_str()));
        let query = self.query.into_iter().map(|key| ("query", key));
        let parameters = path.chain(query).map(|(location, name)| json!({
            "in":location, "name":name, "required":location == "path", "schema":{"type":"string"}
        })).collect();
        let mut op = Map::new();
        op.insert("parameters".into(), Value::Array(parameters));
        op.insert("x-wiretap-unanswered".into(), json!(self.unanswered));
        if !self.request.is_empty() {
            op.insert(
                "requestBody".into(),
                json!({"content":render_content(self.request)}),
            );
        }
        let mut responses = Map::new();
        if self.responses.is_empty() {
            responses.insert(
                "default".into(),
                json!({"description":"No valid HTTP response observed"}),
            );
        }
        for (status, content) in self.responses {
            let mut response = Map::new();
            response.insert("description".into(), json!("Observed HTTP response"));
            if !content.is_empty() {
                response.insert("content".into(), render_content(content));
            }
            responses.insert(status.to_string(), Value::Object(response));
        }
        op.insert("responses".into(), Value::Object(responses));
        Value::Object(op)
    }
}

fn observe_content(content: &mut Content, headers: &BTreeMap<String, String>, body: Option<&str>) {
    let mut types = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    let media = if let Some((_, value)) = types.next() {
        let essence = value.split(';').next().unwrap_or_default().trim();
        let Some((top, sub)) = essence.split_once('/') else {
            return;
        };
        if types.next().is_some() || !valid_token(top) || !valid_token(sub) {
            return;
        }
        Some(essence.to_ascii_lowercase())
    } else {
        None
    };
    // Intercept can stream any media type. Only the header identifies SSE.
    let json = media
        .as_ref()
        .is_none_or(|m| m == "application/json" || m.ends_with("+json"));
    let value = body
        .filter(|text| json && text.len() <= BODY_LOG_LIMIT)
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    if value.is_none() && media.is_none() {
        return;
    }
    let shape = content
        .entry(media.unwrap_or_else(|| "application/json".into()))
        .or_default();
    let Some(value) = value else { return };
    shape.roots.insert(kind(&value));
    if let Value::Object(fields) = value {
        for (key, value) in fields {
            if shape.fields.len() >= MAX_FIELDS && !shape.fields.contains_key(&key) {
                shape.limited = true;
            } else {
                shape.fields.entry(key).or_default().insert(kind(&value));
            }
        }
    }
}

// RFC 6838 restricted-name, not an arbitrary captured header or its parameters.
fn valid_token(token: &str) -> bool {
    token.len() <= 127
        && token
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

fn render_content(content: Content) -> Value {
    let mut out = Map::new();
    for (media, shape) in content {
        let mut entry = Map::new();
        if !shape.roots.is_empty() {
            let mut schema = type_schema(shape.roots);
            if !shape.fields.is_empty() {
                let properties = shape
                    .fields
                    .into_iter()
                    .map(|(name, types)| (name, Value::Object(type_schema(types))))
                    .collect();
                schema.insert("properties".into(), properties);
            }
            if shape.limited {
                schema.insert("x-wiretap-fields-truncated".into(), json!(true));
            }
            entry.insert("schema".into(), Value::Object(schema));
        }
        out.insert(media, Value::Object(entry));
    }
    Value::Object(out)
}

fn type_schema(types: Types) -> Map<String, Value> {
    let mut schema = Map::new();
    let ty = if types.len() == 1 {
        json!(types.first())
    } else {
        json!(types)
    };
    schema.insert("type".into(), ty);
    if types.contains("array") {
        schema.insert("items".into(), json!({}));
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_stay_with_their_status_and_media_type() -> io::Result<()> {
        let mut capture = Capture::default();
        let sample = include_str!("../../assets/fixtures/opencode-message.jsonl");
        for line in sample.lines().take(2) {
            capture.add(serde_json::from_str(line)?)?;
        }
        for (status, media, body) in [
            (200, "text/event-stream", r#"{"stream":"private"}"#),
            (
                400,
                "Application/Problem+JSON; charset=utf-8",
                r#"{"a:b":null}"#,
            ),
            (400, "application/problem+json", r#"{"a:b":"private"}"#),
        ] {
            capture.add(serde_json::from_value(json!({
                "ev":"response", "seq":3, "id":17, "t":10, "side":"upstream", "ms":1,
                "status":status, "headers":{"Content-Type":media}, "body":body, "streamed":true
            }))?)?;
        }
        let doc = document(&capture, false)?;
        let op = &doc["paths"]["/session/{sessionID}/message"]["post"];
        assert_eq!(op["parameters"][0]["required"], true);
        assert_eq!(op["parameters"][1]["name"], "directory");
        let ok = &op["responses"]["200"]["content"];
        assert_eq!(ok["text/event-stream"], json!({}));
        assert_eq!(
            ok["application/json"]["schema"]["properties"]["parts"]["items"],
            json!({})
        );
        let error = &op["responses"]["400"]["content"]["application/problem+json"]["schema"];
        assert_eq!(
            error["properties"],
            json!({"a:b":{"type":["null","string"]}})
        );
        assert!(!doc.to_string().contains("private"));
        Ok(())
    }

    #[test]
    fn tshark_has_query_keys_but_no_payload_evidence() -> io::Result<()> {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/fixtures/http-fields.tsv"
        );
        let mut bytes = Vec::new();
        write_openapi(Source::Tshark(file.into()), &mut bytes)?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        let get = &doc["paths"]["/session"]["get"];
        assert_eq!(get["parameters"][0]["name"], "directory");
        assert!(get["responses"]["404"].get("content").is_none());
        assert!(!doc.to_string().contains("private"));
        Ok(())
    }

    #[test]
    fn only_inferred_ids_become_parameters() -> io::Result<()> {
        let mut capture = Capture::default();
        for method in ["MCP RPC", "GET"] {
            capture.add(serde_json::from_value(json!({
                "ev":"request", "seq":1, "id":1, "t":0, "method":method, "side":"client",
                "path":"https://host.test/%7Bx%7D/{bad name}/{sessionID}/ses_a/ses_b", "headers":{}
            }))?)?;
        }
        let doc = document(&capture, false)?;
        let op =
            &doc["paths"]["/%7Bx%7D/%7Bbad%20name%7D/%7BsessionID%7D/{sessionID}/{param1}"]["get"];
        assert_eq!(doc["x-wiretap-skipped-requests"], 1);
        assert_eq!(op["parameters"][1]["name"], "param1");
        assert!(op["responses"]["default"].is_object());
        assert!(op["responses"].get("200").is_none());
        Ok(())
    }
}
