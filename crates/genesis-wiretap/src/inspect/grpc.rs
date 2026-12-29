//! Native gRPC HTTP/2, gRPC-Web, and pure-Rust Protobuf wire-format decoder.
//!
//! Decodes 5-byte length-prefixed gRPC frames and schema-less Protobuf wire
//! payloads under strict frame, byte, depth, and field bounds without external
//! protobuf crates or panics.

use base64::Engine as _;
use std::collections::BTreeMap;

/// Maximum gRPC frames decoded from a single request or response payload.
pub const MAX_GRPC_FRAMES: usize = 64;
/// Maximum raw byte length decoded for a single gRPC frame payload.
pub const MAX_GRPC_FRAME_BYTES: usize = 64 * 1024;
/// Maximum nesting depth allowed when decoding embedded Protobuf messages.
pub const MAX_PROTO_DEPTH: usize = 8;
/// Maximum total Protobuf fields decoded across one message tree.
pub const MAX_PROTO_FIELDS: usize = 256;
/// Maximum UTF-8 byte length retained for a decoded Protobuf string value.
pub const MAX_PROTO_STR_BYTES: usize = 1024;

const MAX_VARINT_BYTES: usize = 10;
const HEX_PREVIEW_BYTES: usize = 32;
const MAX_PROTO_FIELD_NUMBER: u32 = 536_870_911;
const MAX_NESTED_HEURISTIC_FIELD_NUMBER: u32 = 10_000;
const MAX_BASE64_CHUNKS: usize = MAX_GRPC_FRAMES * 2;
const MAX_TRAILER_LINES: usize = 32;
const MAX_IDENTIFIER_BYTES: usize = 256;

/// Decoded value of one Protobuf wire field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoValue {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    String(String),
    Bytes { len: usize, hex_preview: String },
    Message(Vec<ProtoField>),
}

/// One decoded Protobuf wire field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoField {
    pub field_number: u32,
    pub wire_type: u8,
    pub value: ProtoValue,
}

/// One decoded 5-byte length-prefixed gRPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcFrame {
    pub compressed: bool,
    pub len: u32,
    pub fields: Vec<ProtoField>,
    pub diagnostic: Option<String>,
}

/// Borrowed wire headers and payload view for one gRPC request or response.
#[derive(Debug, Clone, Copy)]
pub struct GrpcMessage<'a> {
    pub headers: &'a BTreeMap<String, String>,
    pub raw_headers: Option<&'a [(String, String)]>,
    pub body: Option<&'a str>,
    pub body_base64: Option<&'a str>,
}

/// Decoded gRPC service, method, status, and frame summary for one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcInfo {
    pub service: String,
    pub method: String,
    pub encoding: Option<String>,
    pub grpc_status: Option<u16>,
    pub grpc_message: Option<String>,
    pub request_frames: Vec<GrpcFrame>,
    pub response_frames: Vec<GrpcFrame>,
}

impl GrpcInfo {
    /// True when the response reported a non-zero gRPC status code.
    pub fn has_error(&self) -> bool {
        self.grpc_status.is_some_and(|code| code != 0)
    }

    /// Canonical `/package.Service/Method` path string.
    pub fn path_display(&self) -> String {
        if self.method.is_empty() {
            format!("/{}", self.service)
        } else {
            format!("/{}/{}", self.service, self.method)
        }
    }

    /// Bracketed status label such as `[OK]` or `[PERMISSION_DENIED]`.
    pub fn status_badge(&self) -> String {
        match self.grpc_status {
            Some(code) => format!("[{}]", grpc_status_name(code)),
            None => "[pending]".to_string(),
        }
    }

    /// Concise display line for tables and CLI tail output.
    pub fn summary(&self) -> String {
        match self.grpc_status {
            Some(code) => format!("{} [{}]", self.path_display(), grpc_status_name(code)),
            None => self.path_display(),
        }
    }
}

/// True when `ct` names a gRPC or gRPC-Web media type.
pub fn is_grpc_content_type(ct: &str) -> bool {
    let media = media_type(ct);
    matches!(
        media.as_str(),
        "application/grpc"
            | "application/grpc+proto"
            | "application/grpc-web"
            | "application/grpc-web-text"
            | "application/grpc-web+proto"
            | "application/grpc-web-text+proto"
    )
}

/// Canonical gRPC status name for codes `0..=16`, or `"UNKNOWN_CODE"`.
pub fn grpc_status_name(code: u16) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN_CODE",
    }
}

/// Decode a raw Protobuf wire message under bounded depth and field limits.
pub fn decode_protobuf(bytes: &[u8], depth: usize) -> Result<Vec<ProtoField>, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err(format!(
            "protobuf nesting exceeds depth limit {MAX_PROTO_DEPTH}"
        ));
    }
    if bytes.len() > MAX_GRPC_FRAME_BYTES {
        return Err(format!(
            "protobuf payload exceeds {MAX_GRPC_FRAME_BYTES} byte limit"
        ));
    }
    let mut remaining = MAX_PROTO_FIELDS;
    decode_protobuf_bounded(bytes, depth, &mut remaining)
}

/// Parse 5-byte length-prefixed gRPC or gRPC-Web frames into bounded results.
pub fn parse_grpc_frames(bytes: &[u8], content_type: &str) -> Vec<GrpcFrame> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let owned_decoded;
    let raw: &[u8] = if is_grpc_web_text(content_type) {
        match decode_grpc_web_text(bytes) {
            Ok(decoded) => {
                owned_decoded = decoded;
                &owned_decoded
            }
            Err(message) => {
                return vec![diagnostic_frame(false, 0, message)];
            }
        }
    } else {
        bytes
    };

    let mut frames = Vec::with_capacity((raw.len() / 5).clamp(1, MAX_GRPC_FRAMES));
    let mut offset = 0usize;

    for _ in 0..MAX_GRPC_FRAMES {
        if offset >= raw.len() {
            break;
        }
        let rem = raw.len() - offset;
        if rem < 5 {
            frames.push(diagnostic_frame(
                false,
                0,
                format!("truncated gRPC frame header ({rem} bytes remaining)"),
            ));
            break;
        }
        let flag = raw[offset];
        let frame_len = u32::from_be_bytes([
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
        ]);
        offset += 5;
        let len_usize = usize::try_from(frame_len).unwrap_or(usize::MAX);
        let compressed = (flag & 0x01) != 0;
        if len_usize > MAX_GRPC_FRAME_BYTES {
            frames.push(diagnostic_frame(
                compressed,
                frame_len,
                format!("gRPC frame length {frame_len} exceeds {MAX_GRPC_FRAME_BYTES} byte limit"),
            ));
            break;
        }
        let available = raw.len() - offset;
        if available < len_usize {
            frames.push(diagnostic_frame(
                compressed,
                frame_len,
                format!("truncated gRPC frame body: expected {frame_len} bytes, got {available}"),
            ));
            break;
        }
        let payload = &raw[offset..offset + len_usize];
        offset += len_usize;
        frames.push(decode_single_frame(flag, frame_len, payload));
    }
    frames
}

/// Inspect a gRPC request event. Returns `None` unless the request carries a
/// gRPC content-type header.
pub fn inspect_request(path: &str, req: GrpcMessage<'_>) -> Option<GrpcInfo> {
    let ct = header_ci(req.headers, req.raw_headers, "content-type")?;
    if !is_grpc_content_type(ct) {
        return None;
    }
    let (service, method) = split_grpc_path(path);
    let encoding = header_ci(req.headers, req.raw_headers, "grpc-encoding")
        .map(|value| cap_text(value.trim(), MAX_IDENTIFIER_BYTES))
        .filter(|value| !value.is_empty());
    let request_frames = decode_message_frames(req, ct);
    Some(GrpcInfo {
        service,
        method,
        encoding,
        grpc_status: None,
        grpc_message: None,
        request_frames,
        response_frames: Vec::new(),
    })
}

/// Merge response headers, trailers, status, and frames into an existing
/// [`GrpcInfo`].
pub fn apply_response(info: &mut GrpcInfo, resp: GrpcMessage<'_>) {
    if let Some(enc) = header_ci(resp.headers, resp.raw_headers, "grpc-encoding")
        .map(|value| cap_text(value.trim(), MAX_IDENTIFIER_BYTES))
        .filter(|value| !value.is_empty())
    {
        info.encoding = Some(enc);
    }
    if let Some(status_str) = header_ci(resp.headers, resp.raw_headers, "grpc-status")
        && let Ok(code) = status_str.trim().parse::<u16>()
    {
        info.grpc_status = Some(code);
    }
    if let Some(msg) = header_ci(resp.headers, resp.raw_headers, "grpc-message") {
        let decoded = percent_decode_bounded(msg, MAX_PROTO_STR_BYTES);
        if !decoded.is_empty() {
            info.grpc_message = Some(decoded);
        }
    }
    let ct =
        header_ci(resp.headers, resp.raw_headers, "content-type").unwrap_or("application/grpc");
    let raw = match resolve_payload_bytes(resp) {
        Ok(Some(bytes)) => Some(bytes),
        Ok(None) => None,
        Err(diag) => {
            info.response_frames.push(diagnostic_frame(false, 0, diag));
            None
        }
    };
    if let Some(bytes) = raw {
        if info.grpc_status.is_none() || info.grpc_message.is_none() {
            apply_grpc_web_trailers(info, &bytes, ct);
        }
        info.response_frames = parse_grpc_frames(&bytes, ct);
    }
}

/// Inspect a paired gRPC request and optional response exchange.
pub fn inspect_exchange(
    path: &str,
    req: GrpcMessage<'_>,
    resp: Option<GrpcMessage<'_>>,
) -> Option<GrpcInfo> {
    if let Some(mut info) = inspect_request(path, req) {
        if let Some(response) = resp {
            apply_response(&mut info, response);
        }
        return Some(info);
    }
    let response = resp?;
    let resp_ct = header_ci(response.headers, response.raw_headers, "content-type")?;
    if !is_grpc_content_type(resp_ct) {
        return None;
    }
    let (service, method) = split_grpc_path(path);
    let mut info = GrpcInfo {
        service,
        method,
        encoding: None,
        grpc_status: None,
        grpc_message: None,
        request_frames: decode_message_frames(req, resp_ct),
        response_frames: Vec::new(),
    };
    apply_response(&mut info, response);
    Some(info)
}

fn decode_single_frame(flag: u8, frame_len: u32, payload: &[u8]) -> GrpcFrame {
    match flag {
        0x00 => match decode_protobuf(payload, 0) {
            Ok(fields) => GrpcFrame {
                compressed: false,
                len: frame_len,
                fields,
                diagnostic: None,
            },
            Err(error) => diagnostic_frame(false, frame_len, error),
        },
        0x01 => diagnostic_frame(
            true,
            frame_len,
            "compressed gRPC frame; raw decompression not enabled".to_string(),
        ),
        0x80 => {
            let summary = summarize_grpc_web_trailers(payload);
            diagnostic_frame(false, frame_len, summary)
        }
        0x81 => diagnostic_frame(
            true,
            frame_len,
            "compressed gRPC-Web trailer frame; raw decompression not enabled".to_string(),
        ),
        other => diagnostic_frame(
            (other & 0x01) != 0,
            frame_len,
            format!("unsupported gRPC frame flag 0x{other:02x}"),
        ),
    }
}

fn diagnostic_frame(compressed: bool, len: u32, diagnostic: String) -> GrpcFrame {
    GrpcFrame {
        compressed,
        len,
        fields: Vec::new(),
        diagnostic: Some(diagnostic),
    }
}

fn decode_protobuf_bounded(
    bytes: &[u8],
    depth: usize,
    remaining_fields: &mut usize,
) -> Result<Vec<ProtoField>, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err(format!(
            "protobuf nesting exceeds depth limit {MAX_PROTO_DEPTH}"
        ));
    }
    let mut fields = Vec::with_capacity((bytes.len() / 2).clamp(1, MAX_PROTO_FIELDS));
    let mut pos = 0usize;

    for _ in 0..MAX_PROTO_FIELDS {
        if pos >= bytes.len() {
            break;
        }
        if *remaining_fields == 0 {
            return Err(format!(
                "protobuf field count exceeds limit {MAX_PROTO_FIELDS}"
            ));
        }
        let tag = read_varint(bytes, &mut pos)?;
        let wire_type = (tag & 0x07) as u8;
        let field_num_u64 = tag >> 3;
        if field_num_u64 == 0 {
            return Err("invalid protobuf field number 0".to_string());
        }
        let field_number = u32::try_from(field_num_u64)
            .ok()
            .filter(|num| *num <= MAX_PROTO_FIELD_NUMBER)
            .ok_or_else(|| format!("protobuf field number {field_num_u64} out of range"))?;
        *remaining_fields -= 1;

        let value = match wire_type {
            0 => ProtoValue::Varint(read_varint(bytes, &mut pos)?),
            1 => ProtoValue::Fixed64(read_fixed64(bytes, &mut pos)?),
            2 => decode_length_delimited(bytes, &mut pos, depth, remaining_fields)?,
            5 => ProtoValue::Fixed32(read_fixed32(bytes, &mut pos)?),
            3 | 4 => {
                return Err(format!(
                    "deprecated protobuf group wire type {wire_type} is not supported"
                ));
            }
            _ => {
                return Err(format!("invalid protobuf wire type {wire_type}"));
            }
        };
        fields.push(ProtoField {
            field_number,
            wire_type,
            value,
        });
    }

    if pos < bytes.len() {
        return Err(format!(
            "protobuf field count exceeds limit {MAX_PROTO_FIELDS}"
        ));
    }
    Ok(fields)
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for index in 0..MAX_VARINT_BYTES {
        let Some(&byte) = bytes.get(*pos) else {
            return Err("truncated protobuf varint".to_string());
        };
        *pos += 1;
        if index == MAX_VARINT_BYTES - 1 && byte > 1 {
            return Err("protobuf varint overflow".to_string());
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err("protobuf varint overflow".to_string())
}

fn read_fixed64(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let slice = bytes
        .get(*pos..pos.saturating_add(8))
        .ok_or_else(|| "truncated protobuf fixed64 field".to_string())?;
    let array: [u8; 8] = slice
        .try_into()
        .map_err(|error| format!("truncated protobuf fixed64 field: {error}"))?;
    *pos += 8;
    Ok(u64::from_le_bytes(array))
}

fn read_fixed32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let slice = bytes
        .get(*pos..pos.saturating_add(4))
        .ok_or_else(|| "truncated protobuf fixed32 field".to_string())?;
    let array: [u8; 4] = slice
        .try_into()
        .map_err(|error| format!("truncated protobuf fixed32 field: {error}"))?;
    *pos += 4;
    Ok(u32::from_le_bytes(array))
}

fn decode_length_delimited(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
    remaining_fields: &mut usize,
) -> Result<ProtoValue, String> {
    let raw_len = read_varint(bytes, pos)?;
    let len = usize::try_from(raw_len)
        .map_err(|error| format!("protobuf length-delimited size overflow: {error}"))?;
    let available = bytes.len().saturating_sub(*pos);
    if len > available {
        return Err(format!(
            "truncated protobuf length-delimited field: expected {len} bytes, got {available}"
        ));
    }
    let slice = &bytes[*pos..*pos + len];
    *pos += len;

    if !slice.is_empty() && depth < MAX_PROTO_DEPTH {
        let mut trial_remaining = *remaining_fields;
        if let Ok(nested) = decode_protobuf_bounded(slice, depth + 1, &mut trial_remaining)
            && is_plausible_nested_message(&nested, slice)
        {
            *remaining_fields = trial_remaining;
            return Ok(ProtoValue::Message(nested));
        }
    }

    if let Some(text) = printable_utf8(slice) {
        return Ok(ProtoValue::String(cap_text(text, MAX_PROTO_STR_BYTES)));
    }
    Ok(ProtoValue::Bytes {
        len: slice.len(),
        hex_preview: hex_preview(slice),
    })
}

fn is_plausible_nested_message(fields: &[ProtoField], raw: &[u8]) -> bool {
    if fields.is_empty() {
        return false;
    }
    if fields
        .iter()
        .any(|field| field.field_number > MAX_NESTED_HEURISTIC_FIELD_NUMBER)
    {
        return false;
    }
    // Avoid misclassifying short printable ASCII strings (for example "Hi")
    // as a lone high-numbered scalar varint/fixed message.
    let single_line_printable_ascii = raw.iter().all(|&byte| (0x20..=0x7e).contains(&byte));
    let only_high_scalars = fields.iter().all(|field| {
        field.field_number >= 4
            && matches!(
                field.value,
                ProtoValue::Varint(_) | ProtoValue::Fixed32(_) | ProtoValue::Fixed64(_)
            )
    });
    !(single_line_printable_ascii && only_high_scalars)
}

fn printable_utf8(slice: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(slice).ok()?;
    let printable = text
        .chars()
        .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t'));
    printable.then_some(text)
}

fn hex_preview(slice: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let prefix = &slice[..slice.len().min(HEX_PREVIEW_BYTES)];
    let mut out = String::with_capacity(prefix.len() * 2);
    for &byte in prefix {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

fn is_grpc_web_text(content_type: &str) -> bool {
    let media = media_type(content_type);
    matches!(
        media.as_str(),
        "application/grpc-web-text" | "application/grpc-web-text+proto"
    )
}

fn decode_grpc_web_text(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limit = MAX_GRPC_FRAME_BYTES * 2;
    if bytes.len() > limit {
        return Err(format!("grpc-web-text payload exceeds {limit} byte limit"));
    }
    let cleaned: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&cleaned) {
        return Ok(decoded);
    }
    // gRPC-Web text streams concatenate independently padded base64 chunks.
    let mut out = Vec::new();
    let mut pos = 0usize;
    for _ in 0..MAX_BASE64_CHUNKS {
        if pos >= cleaned.len() {
            break;
        }
        let end = find_base64_chunk_end(&cleaned, pos);
        let chunk = base64::engine::general_purpose::STANDARD
            .decode(&cleaned[pos..end])
            .map_err(|error| format!("invalid base64 in grpc-web-text payload: {error}"))?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(format!(
                "decoded grpc-web-text payload exceeds {limit} byte limit"
            ));
        }
        out.extend_from_slice(&chunk);
        pos = end;
    }
    if pos < cleaned.len() {
        return Err("grpc-web-text payload exceeds chunk limit".to_string());
    }
    Ok(out)
}

fn find_base64_chunk_end(cleaned: &[u8], start: usize) -> usize {
    let mut pos = start;
    let rem = cleaned.len().saturating_sub(start);
    for _ in 0..rem {
        if pos >= cleaned.len() {
            return pos;
        }
        if cleaned[pos] == b'=' {
            for _ in 0..2 {
                if cleaned.get(pos) == Some(&b'=') {
                    pos += 1;
                } else {
                    break;
                }
            }
            return pos;
        }
        pos += 1;
    }
    cleaned.len()
}

fn decode_message_frames(msg: GrpcMessage<'_>, content_type: &str) -> Vec<GrpcFrame> {
    match resolve_payload_bytes(msg) {
        Ok(Some(bytes)) => parse_grpc_frames(&bytes, content_type),
        Ok(None) => Vec::new(),
        Err(diag) => vec![diagnostic_frame(false, 0, diag)],
    }
}

fn resolve_payload_bytes(msg: GrpcMessage<'_>) -> Result<Option<Vec<u8>>, String> {
    if let Some(encoded) = msg.body_base64.filter(|text| !text.is_empty()) {
        let limit = MAX_GRPC_FRAME_BYTES * 2;
        if encoded.len() > limit {
            return Err(format!("body_base64 exceeds {limit} byte limit"));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|error| format!("invalid base64 in body_base64: {error}"))?;
        return Ok(Some(decoded));
    }
    Ok(msg
        .body
        .filter(|text| !text.is_empty())
        .map(|text| text.as_bytes().to_vec()))
}

fn apply_grpc_web_trailers(info: &mut GrpcInfo, raw_bytes: &[u8], content_type: &str) {
    let owned;
    let raw: &[u8] = if is_grpc_web_text(content_type) {
        let Ok(decoded) = decode_grpc_web_text(raw_bytes) else {
            return;
        };
        owned = decoded;
        &owned
    } else {
        raw_bytes
    };
    let mut offset = 0usize;
    for _ in 0..MAX_GRPC_FRAMES {
        if raw.len().saturating_sub(offset) < 5 {
            break;
        }
        let flag = raw[offset];
        let len = u32::from_be_bytes([
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
        ]);
        offset += 5;
        let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
        if len_usize > MAX_GRPC_FRAME_BYTES || raw.len().saturating_sub(offset) < len_usize {
            break;
        }
        let payload = &raw[offset..offset + len_usize];
        offset += len_usize;
        if flag != 0x80 {
            continue;
        }
        let Ok(text) = std::str::from_utf8(payload) else {
            continue;
        };
        for line in text.lines().take(MAX_TRAILER_LINES) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if info.grpc_status.is_none()
                && name.eq_ignore_ascii_case("grpc-status")
                && let Ok(code) = value.parse::<u16>()
            {
                info.grpc_status = Some(code);
            } else if info.grpc_message.is_none() && name.eq_ignore_ascii_case("grpc-message") {
                let decoded = percent_decode_bounded(value, MAX_PROTO_STR_BYTES);
                if !decoded.is_empty() {
                    info.grpc_message = Some(decoded);
                }
            }
        }
    }
}

fn summarize_grpc_web_trailers(payload: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(payload) else {
        return format!("grpc-web trailers ({} non-UTF-8 bytes)", payload.len());
    };
    let mut pairs = Vec::new();
    for line in text.lines().take(MAX_TRAILER_LINES) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim();
            if crate::log::is_sensitive_header(key) {
                pairs.push(format!("{key}: [hidden]"));
            } else {
                pairs.push(format!("{key}: {}", value.trim()));
            }
        }
    }
    if pairs.is_empty() {
        "grpc-web trailers (empty)".to_string()
    } else {
        cap_text(
            &format!("grpc-web trailers: {}", pairs.join("; ")),
            MAX_PROTO_STR_BYTES,
        )
    }
}

fn strip_url_scheme_ci(input: &str) -> Option<&str> {
    for prefix in ["https://", "http://", "wss://", "ws://"] {
        if let Some(head) = input.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            return Some(&input[prefix.len()..]);
        }
    }
    input.strip_prefix("//")
}

fn split_grpc_path(path: &str) -> (String, String) {
    let without_fragment = path.split_once('#').map_or(path, |(head, _)| head);
    let without_query = without_fragment
        .split_once('?')
        .map_or(without_fragment, |(head, _)| head);
    let path_only = if let Some(rest) = strip_url_scheme_ci(without_query) {
        rest.find('/').map_or("", |idx| &rest[idx..])
    } else if !without_query.starts_with('/') && without_query.contains('@') {
        let after_userinfo = without_query
            .rsplit_once('@')
            .map_or(without_query, |(_, tail)| tail);
        after_userinfo
            .find('/')
            .map_or("", |idx| &after_userinfo[idx..])
    } else {
        without_query
    };
    let segments: Vec<&str> = path_only
        .trim_start_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.len() >= 2 {
        let service = cap_text(segments[segments.len() - 2], MAX_IDENTIFIER_BYTES);
        let method = cap_text(segments[segments.len() - 1], MAX_IDENTIFIER_BYTES);
        (service, method)
    } else if let Some(&only) = segments.first() {
        (cap_text(only, MAX_IDENTIFIER_BYTES), String::new())
    } else {
        ("unknown".to_string(), String::new())
    }
}

fn header_ci<'a>(
    headers: &'a BTreeMap<String, String>,
    raw_headers: Option<&'a [(String, String)]>,
    want: &str,
) -> Option<&'a str> {
    if let Some(raw) = raw_headers {
        // Iterate from the back so trailing metadata headers (for example
        // HTTP/2 trailers appended after initial headers) take precedence.
        if let Some((_, value)) = raw
            .iter()
            .rev()
            .find(|(name, _)| name.eq_ignore_ascii_case(want))
        {
            return Some(value.as_str());
        }
    }
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(want))
        .map(|(_, value)| value.as_str())
}

fn media_type(ct: &str) -> String {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn cap_text(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let end = input.floor_char_boundary(max_bytes);
    input[..end].to_string()
}

fn percent_decode_bounded(input: &str, max_bytes: usize) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut index = 0usize;
    for _ in 0..bytes.len() {
        if index >= bytes.len() || out.len() >= max_bytes {
            break;
        }
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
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

    fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
        for _ in 0..MAX_VARINT_BYTES {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn encode_grpc_frame(flag: u8, payload: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(flag);
        frame.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    #[test]
    fn decodes_all_protobuf_wire_types_nested_messages_strings_and_bytes() -> TestResult {
        // Nested message: field 1 = "alice", field 2 = varint 7.
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x0a, 0x05]);
        inner.extend_from_slice(b"alice");
        inner.extend_from_slice(&[0x10, 0x07]);

        let mut msg = Vec::new();
        // Field 1: varint 150 (0x96 0x01)
        encode_varint(1 << 3, &mut msg);
        encode_varint(150, &mut msg);
        // Field 2: fixed64 0x0102_0304_0506_0708
        encode_varint((2 << 3) | 1, &mut msg);
        msg.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        // Field 3: length-delimited printable string "Hi" (must stay String, not Message!)
        encode_varint((3 << 3) | 2, &mut msg);
        encode_varint(2, &mut msg);
        msg.extend_from_slice(b"Hi");
        // Field 4: nested message
        encode_varint((4 << 3) | 2, &mut msg);
        encode_varint(inner.len() as u64, &mut msg);
        msg.extend_from_slice(&inner);
        // Field 5: raw non-UTF-8 bytes
        encode_varint((5 << 3) | 2, &mut msg);
        encode_varint(4, &mut msg);
        msg.extend_from_slice(&[0xff, 0xfe, 0x00, 0x01]);
        // Field 6: fixed32 42
        encode_varint((6 << 3) | 5, &mut msg);
        msg.extend_from_slice(&42u32.to_le_bytes());

        let fields = decode_protobuf(&msg, 0)?;
        assert_eq!(fields.len(), 6);
        assert_eq!(fields[0].field_number, 1);
        assert_eq!(fields[0].value, ProtoValue::Varint(150));
        assert_eq!(fields[1].value, ProtoValue::Fixed64(0x0102_0304_0506_0708));
        assert_eq!(fields[2].value, ProtoValue::String("Hi".to_string()));
        assert_eq!(
            fields[3].value,
            ProtoValue::Message(vec![
                ProtoField {
                    field_number: 1,
                    wire_type: 2,
                    value: ProtoValue::String("alice".to_string()),
                },
                ProtoField {
                    field_number: 2,
                    wire_type: 0,
                    value: ProtoValue::Varint(7),
                },
            ])
        );
        assert_eq!(
            fields[4].value,
            ProtoValue::Bytes {
                len: 4,
                hex_preview: "fffe0001".to_string(),
            }
        );
        assert_eq!(fields[5].value, ProtoValue::Fixed32(42));
        Ok(())
    }

    #[test]
    fn protobuf_decoder_rejects_field_zero_groups_overflow_and_depth_limit() -> TestResult {
        // Field number 0 rejected.
        assert!(decode_protobuf(&[0x00, 0x01], 0).is_err());
        // Deprecated group wire types 3 and 4 rejected.
        assert!(decode_protobuf(&[(1 << 3) | 3], 0).is_err());
        assert!(decode_protobuf(&[(1 << 3) | 4], 0).is_err());
        // Invalid wire types 6 and 7 rejected.
        assert!(decode_protobuf(&[(1 << 3) | 6], 0).is_err());
        assert!(decode_protobuf(&[(1 << 3) | 7], 0).is_err());
        // Varint overflow (10th byte > 1) rejected.
        let mut overflow = vec![1 << 3];
        overflow.extend_from_slice(&[0x80; 9]);
        overflow.push(0x02);
        assert!(decode_protobuf(&overflow, 0).is_err());
        // Truncated varint rejected.
        assert!(decode_protobuf(&[1 << 3, 0x80], 0).is_err());
        // Depth past MAX_PROTO_DEPTH rejected.
        assert!(decode_protobuf(&[0x08, 0x01], MAX_PROTO_DEPTH + 1).is_err());
        Ok(())
    }

    #[test]
    fn parses_grpc_frames_compressed_truncated_and_grpc_web_text_trailers() -> TestResult {
        let mut wire = encode_grpc_frame(0x00, &[0x08, 0x2a])?;
        wire.extend_from_slice(&encode_grpc_frame(0x01, &[0x1f, 0x8b, 0x08])?);
        wire.extend_from_slice(&encode_grpc_frame(
            0x80,
            b"grpc-status: 7\r\ngrpc-message: permission%20denied\r\n",
        )?);

        let frames = parse_grpc_frames(&wire, "application/grpc-web+proto");
        assert_eq!(frames.len(), 3);
        assert!(!frames[0].compressed);
        assert_eq!(frames[0].fields.len(), 1);
        assert_eq!(frames[0].fields[0].value, ProtoValue::Varint(42));
        assert!(frames[1].compressed);
        assert!(
            frames[1]
                .diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("raw decompression not enabled"))
        );
        assert!(
            frames[2]
                .diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("grpc-status: 7"))
        );

        // gRPC-Web text with concatenated padded base64 chunks.
        let data_b64 = base64::engine::general_purpose::STANDARD
            .encode(encode_grpc_frame(0x00, &[0x08, 0x09])?);
        let trailer_b64 = base64::engine::general_purpose::STANDARD
            .encode(encode_grpc_frame(0x80, b"grpc-status: 0\r\n")?);
        let combined_b64 = format!("{data_b64}{trailer_b64}");
        let web_text = parse_grpc_frames(combined_b64.as_bytes(), "application/grpc-web-text");
        assert_eq!(web_text.len(), 2);
        assert_eq!(web_text[0].fields[0].value, ProtoValue::Varint(9));

        // Truncated frame produces clean diagnostic without panicking.
        let truncated =
            parse_grpc_frames(&[0x00, 0x00, 0x00, 0x00, 0x0a, 0x08], "application/grpc");
        assert_eq!(truncated.len(), 1);
        assert!(
            truncated[0]
                .diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("truncated"))
        );
        Ok(())
    }

    #[test]
    fn inspects_exchange_with_body_base64_and_canonical_status_codes() -> TestResult {
        assert!(is_grpc_content_type("application/grpc"));
        assert!(is_grpc_content_type(
            "application/grpc+proto; charset=utf-8"
        ));
        assert!(is_grpc_content_type("application/grpc-web-text"));
        assert!(!is_grpc_content_type("application/json"));

        assert_eq!(grpc_status_name(0), "OK");
        assert_eq!(grpc_status_name(7), "PERMISSION_DENIED");
        assert_eq!(grpc_status_name(16), "UNAUTHENTICATED");
        assert_eq!(grpc_status_name(99), "UNKNOWN_CODE");

        let req_frame = encode_grpc_frame(0x00, &[0x0a, 0x03, b'b', b'o', b'b'])?;
        let req_b64 = base64::engine::general_purpose::STANDARD.encode(&req_frame);
        let mut req_headers = BTreeMap::new();
        req_headers.insert(
            "content-type".to_string(),
            "application/grpc+proto".to_string(),
        );
        let mut resp_headers = BTreeMap::new();
        resp_headers.insert(
            "content-type".to_string(),
            "application/grpc+proto".to_string(),
        );
        resp_headers.insert("grpc-status".to_string(), "7".to_string());
        resp_headers.insert("grpc-message".to_string(), "access%20denied".to_string());

        let info = inspect_exchange(
            "/acme.users.v1.UserService/GetUser",
            GrpcMessage {
                headers: &req_headers,
                raw_headers: None,
                body: Some("lossy-utf8-preview-ignored"),
                body_base64: Some(&req_b64),
            },
            Some(GrpcMessage {
                headers: &resp_headers,
                raw_headers: None,
                body: None,
                body_base64: None,
            }),
        )
        .ok_or("expected gRPC exchange")?;
        assert_eq!(info.service, "acme.users.v1.UserService");
        assert_eq!(info.method, "GetUser");
        assert_eq!(info.grpc_status, Some(7));
        assert_eq!(info.grpc_message.as_deref(), Some("access denied"));
        assert!(info.has_error());
        assert_eq!(
            info.summary(),
            "/acme.users.v1.UserService/GetUser [PERMISSION_DENIED]"
        );
        assert_eq!(info.request_frames.len(), 1);
        assert_eq!(
            info.request_frames[0].fields[0].value,
            ProtoValue::String("bob".to_string())
        );
        Ok(())
    }
}
