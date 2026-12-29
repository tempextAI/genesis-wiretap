//! HTTP/1.1 and plain-HTTP forward-proxy request parsing, framing, and body capture.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::log::{BODY_CAPTURE_LIMIT, bounded_prefix, is_sensitive_header, redact_header_value};

use super::budget::{CaptureByteBudget, CaptureReservation, InterceptBudget};
use super::connect::BoxedIo;

/// Maximum decoded request body forwarded through one intercepted exchange.
/// Capture prefixes have their own smaller bound.
pub(super) const MAX_TRANSIT_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Bounded handoff between the client stream and Hyper's upstream body.
pub(super) const BODY_STREAM_CHANNEL: usize = 8;
pub(super) const BODY_READ_CHUNK: usize = 16 * 1024;
/// Maximum request line + headers block.
pub(super) const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Idle deadline waiting for the next request on a keep-alive connection, so a
/// stalled client cannot hold a task forever.
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Deadline for the pre-TLS phase — the CONNECT line/headers and the TLS
/// handshake — so a client that stalls before serving cannot pin its permit.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HttpVersion {
    Http10,
    Http11,
}

impl HttpVersion {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// A parsed HTTP/1.x request head from the client stream.
pub(super) struct RequestHead {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) version: HttpVersion,
    pub(super) headers: Vec<(String, String)>,
}

/// Validated `http://` absolute-URI target for plain-HTTP forward proxying.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PlainHttpTarget {
    pub(super) connect_host: String,
    pub(super) url_authority: String,
    pub(super) port: u16,
    pub(super) origin_target: String,
}

/// Strip userinfo (`user:pass@`), query (`?...`), and fragment (`#...`) before
/// emitting a rejected request target in a note or error response.
pub(super) fn redact_target_for_log(target: &str) -> String {
    let without_suffix = target
        .split_once(['?', '#'])
        .map_or(target, |(prefix, _)| prefix);
    if let Some(scheme_end) = without_suffix.find("://") {
        let scheme = &without_suffix[..scheme_end + 3];
        let rest = &without_suffix[scheme_end + 3..];
        if let Some((_, after_at)) = rest.rsplit_once('@') {
            return format!("{scheme}[redacted]@{after_at}");
        }
        return format!("{scheme}{rest}");
    }
    if without_suffix.contains('@') {
        return "[redacted]".to_string();
    }
    without_suffix.to_string()
}

impl PlainHttpTarget {
    pub(super) fn parse(target: &str) -> Result<Self, String> {
        let safe = redact_target_for_log(target);
        if target.is_empty()
            || target
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
            || target.contains('#')
        {
            return Err(format!("invalid plain-HTTP request target {safe:?}"));
        }
        if !target
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        {
            return Err(format!(
                "plain-HTTP forward proxy requires an http:// absolute URI (got {safe:?})"
            ));
        }
        let uri: hyper::Uri = target
            .parse()
            .map_err(|error| format!("invalid plain-HTTP URI {safe:?}: {error}"))?;
        if !uri
            .scheme_str()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http"))
        {
            return Err(format!(
                "plain-HTTP forward proxy supports only http:// URIs (got {safe:?})"
            ));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| format!("plain-HTTP URI missing authority: {safe:?}"))?;
        if authority.as_str().contains('@') {
            return Err("plain-HTTP URI must not contain userinfo".to_string());
        }
        let (connect_host, url_authority, port) =
            parse_authority_host_port(authority.as_str(), 80, "plain-HTTP")?;
        if uri.host().is_none() {
            return Err(format!("plain-HTTP URI missing host: {safe:?}"));
        }
        let origin_target = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .filter(|pq| !pq.is_empty())
            .map(|pq| normalize_target(pq).into_owned())
            .unwrap_or_else(|| "/".to_string());
        Ok(Self {
            connect_host,
            url_authority,
            port,
            origin_target,
        })
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}{}", self.url_authority, self.origin_target)
    }
}

pub(super) fn parse_authority_host_port(
    target: &str,
    default_port: u16,
    label: &str,
) -> Result<(String, String, u16), String> {
    if target.is_empty()
        || target
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || target
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(format!("invalid {label} authority {target:?}"));
    }

    if let Some(bracketed) = target.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| format!("invalid bracketed {label} authority {target:?}"))?;
        let host = &bracketed[..close];
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|error| format!("invalid IPv6 {label} authority {target:?}: {error}"))?;
        let suffix = &bracketed[close + 1..];
        let (port, explicit_port) = if suffix.is_empty() {
            (default_port, false)
        } else if let Some(value) = suffix.strip_prefix(':') {
            (parse_authority_port(value, label)?, true)
        } else {
            return Err(format!("invalid bracketed {label} authority {target:?}"));
        };
        let url_authority = if explicit_port {
            format!("[{host}]:{port}")
        } else {
            format!("[{host}]")
        };
        return Ok((host.to_string(), url_authority, port));
    }

    if target.contains('[') || target.contains(']') || target.matches(':').count() > 1 {
        return Err(format!("invalid {label} authority {target:?}"));
    }
    let (host, port, explicit_port) = match target.rsplit_once(':') {
        Some((host, value)) => (host, parse_authority_port(value, label)?, true),
        None => (target, default_port, false),
    };
    if host.is_empty() {
        return Err(format!("invalid {label} authority {target:?}"));
    }
    let url_authority = if explicit_port {
        format!("{host}:{port}")
    } else {
        host.to_string()
    };
    Ok((host.to_string(), url_authority, port))
}

fn parse_authority_port(value: &str, label: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("invalid {label} port {value:?}"));
    }
    let port = value
        .parse::<u16>()
        .map_err(|_| format!("invalid {label} port {value:?}"))?;
    if port == 0 {
        return Err(format!("{label} port must be greater than zero"));
    }
    Ok(port)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RequestBodyFraming {
    Empty,
    ContentLength(usize),
    Chunked,
}

impl RequestBodyFraming {
    pub(super) fn has_body(self) -> bool {
        !matches!(self, Self::Empty | Self::ContentLength(0))
    }
}

#[derive(Default)]
pub(super) struct BodyCapture {
    pub(super) bytes: Vec<u8>,
    pub(super) total_len: usize,
    pub(super) reservation: CaptureReservation,
}

impl BodyCapture {
    pub(super) fn record_budgeted(&mut self, bytes: &[u8], cap: usize, budget: &CaptureByteBudget) {
        let prev_total = self.total_len;
        self.total_len = self.total_len.saturating_add(bytes.len());
        // Latch truncation: once any prior byte was omitted by cap or budget,
        // never splice later chunks onto the leading prefix.
        if self.bytes.len() < prev_total {
            return;
        }
        let room = cap.saturating_sub(self.bytes.len());
        let wanted = bytes.len().min(room);
        if wanted == 0 {
            return;
        }
        let target = self.bytes.len().saturating_add(wanted);
        let take = if self.reservation.try_grow_to(budget, target) {
            wanted
        } else {
            wanted.min(
                self.reservation
                    .reserved_bytes()
                    .saturating_sub(self.bytes.len()),
            )
        };
        if take > 0 {
            self.bytes.extend_from_slice(&bytes[..take]);
        }
    }
}

#[cfg(test)]
pub(super) fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub(super) fn has_header_token(
    headers: &[(String, String)],
    header_name: &str,
    token: &str,
) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(header_name)
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

pub(super) fn should_close_plain_http(head: &RequestHead) -> bool {
    // HTTP/1.0 responses cannot use chunked transfer-encoding (RFC 9112 §6.1),
    // so streaming HTTP/1.0 responses are close-delimited and always close.
    if head.version == HttpVersion::Http10 {
        return true;
    }
    has_header_token(&head.headers, "connection", "close")
        || has_header_token(&head.headers, "proxy-connection", "close")
}

pub(super) fn is_connection_nominated(
    name: &str,
    headers: &[(String, String)],
    include_proxy_connection: bool,
) -> bool {
    headers
        .iter()
        .filter(|(header, _)| {
            header.eq_ignore_ascii_case("connection")
                || (include_proxy_connection && header.eq_ignore_ascii_case("proxy-connection"))
        })
        .flat_map(|(_, value)| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(name))
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(super) fn parse_request_line_any_version(
    line: &str,
) -> Result<(String, String, HttpVersion), String> {
    let line = line
        .strip_suffix("\r\n")
        .ok_or_else(|| "unterminated request line".to_string())?;
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    let parsed_version = match version {
        "HTTP/1.1" => HttpVersion::Http11,
        "HTTP/1.0" => HttpVersion::Http10,
        _ => return Err("malformed HTTP/1.1 request line".to_string()),
    };
    if !is_http_token(method)
        || target.is_empty()
        || target.bytes().any(|byte| byte.is_ascii_control())
        || parts.next().is_some()
    {
        return Err("malformed HTTP/1.1 request line".to_string());
    }
    Ok((method.to_string(), target.to_string(), parsed_version))
}

pub(super) fn parse_request_line(line: &str) -> Result<(String, String), String> {
    let (method, target, version) = parse_request_line_any_version(line)?;
    if version != HttpVersion::Http11 {
        return Err("malformed HTTP/1.1 request line".to_string());
    }
    Ok((method, target))
}

pub(super) fn parse_header_line(line: &str) -> Result<(String, String), String> {
    let line = line
        .strip_suffix("\r\n")
        .ok_or_else(|| "unterminated header line".to_string())?;
    if line.starts_with([' ', '\t']) {
        return Err("obsolete folded header is not supported".to_string());
    }
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| "malformed header line".to_string())?;
    if !is_http_token(name) {
        return Err("invalid header name".to_string());
    }
    if value
        .bytes()
        .any(|byte| (byte.is_ascii_control() && byte != b'\t') || byte == 0x7f)
    {
        return Err("invalid control byte in header value".to_string());
    }
    Ok((
        name.to_string(),
        value.trim_matches([' ', '\t']).to_string(),
    ))
}

/// Read the remaining headers after a request line whose byte length was
/// `initial_bytes`, keeping the whole head bounded to [`MAX_HEAD_BYTES`].
pub(super) async fn read_remaining_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    initial_bytes: usize,
) -> Result<Vec<(String, String)>, String> {
    let mut headers = Vec::new();
    let mut total = initial_bytes;
    loop {
        let mut header_line = String::new();
        let n = read_line_bounded(reader, &mut header_line, MAX_HEAD_BYTES).await?;
        total = total
            .checked_add(n)
            .ok_or_else(|| "request head length overflow".to_string())?;
        if total > MAX_HEAD_BYTES {
            return Err("request head exceeds bound".to_string());
        }
        if header_line == "\r\n" {
            break;
        }
        if n == 0 {
            return Err("unexpected EOF in request headers".to_string());
        }
        headers.push(parse_header_line(&header_line)?);
    }
    Ok(headers)
}

/// Read one HTTP/1.1 request head (request line + headers) up to a bound.
/// Returns None at a clean end of stream.
pub(super) async fn read_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<RequestHead>, String> {
    let mut line = String::new();
    let read = read_line_bounded(reader, &mut line, MAX_HEAD_BYTES).await?;
    if read == 0 {
        return Ok(None);
    }
    let (method, target) = parse_request_line(&line)?;
    let headers = read_remaining_headers(reader, read).await?;
    Ok(Some(RequestHead {
        method,
        target,
        version: HttpVersion::Http11,
        headers,
    }))
}

/// Read one HTTP/1.1 or HTTP/1.0 request head up to [`MAX_HEAD_BYTES`].
/// Returns None at a clean end of stream.
pub(super) async fn read_request_head_any_version<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<RequestHead>, String> {
    let mut line = String::new();
    let read = read_line_bounded(reader, &mut line, MAX_HEAD_BYTES).await?;
    if read == 0 {
        return Ok(None);
    }
    let (method, target, version) = parse_request_line_any_version(&line)?;
    let headers = read_remaining_headers(reader, read).await?;
    Ok(Some(RequestHead {
        method,
        target,
        version,
        headers,
    }))
}

fn render_bounded_line(
    out: &mut String,
    line: crate::bounded_io::BoundedLine,
) -> Result<usize, String> {
    use crate::bounded_io::BoundedLine;
    match line {
        BoundedLine::Eof => {
            *out = String::new();
            Ok(0)
        }
        BoundedLine::Line {
            mut data,
            terminated,
        } => {
            if terminated {
                data.push(b'\n');
            }
            let total = data.len();
            *out = String::from_utf8_lossy(&data).into_owned();
            Ok(total)
        }
        BoundedLine::Oversized { .. } => Err("line exceeds bound".to_string()),
    }
}

pub(super) async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max: usize,
) -> Result<usize, String> {
    use crate::bounded_io::{LineOverflowPolicy, read_bounded_line};
    let line = read_bounded_line(reader, max, LineOverflowPolicy::FailFast, None)
        .await
        .map_err(|error| error.to_string())?;
    render_bounded_line(out, line)
}

pub(super) fn request_body_framing(
    headers: &[(String, String)],
) -> Result<RequestBodyFraming, String> {
    let mut lengths = Vec::new();
    let mut transfer_codings = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            for candidate in value.split(',') {
                let candidate = candidate.trim();
                if candidate.is_empty() || !candidate.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(format!("invalid content-length {candidate:?}"));
                }
                let parsed = candidate
                    .parse::<u64>()
                    .map_err(|_| format!("invalid content-length {candidate:?}"))?;
                let length = usize::try_from(parsed)
                    .map_err(|_| "content-length exceeds this platform".to_string())?;
                if length > MAX_TRANSIT_BODY_BYTES {
                    return Err(format!(
                        "content-length {length} exceeds transit bound {MAX_TRANSIT_BODY_BYTES}"
                    ));
                }
                lengths.push(length);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in value.split(',') {
                let coding = coding.trim().to_ascii_lowercase();
                if coding.is_empty() {
                    return Err("empty transfer-encoding".to_string());
                }
                transfer_codings.push(coding);
            }
        }
    }

    if !lengths.is_empty() && !transfer_codings.is_empty() {
        return Err("content-length and transfer-encoding cannot be combined".to_string());
    }
    if !transfer_codings.is_empty() {
        if transfer_codings.as_slice() != ["chunked"] {
            return Err(format!(
                "unsupported transfer-encoding {}",
                transfer_codings.join(", ")
            ));
        }
        return Ok(RequestBodyFraming::Chunked);
    }
    if let Some(first) = lengths.first().copied() {
        if lengths.iter().any(|length| *length != first) {
            return Err("conflicting content-length values".to_string());
        }
        return Ok(RequestBodyFraming::ContentLength(first));
    }
    Ok(RequestBodyFraming::Empty)
}

pub(super) fn expects_continue(headers: &[(String, String)]) -> Result<bool, String> {
    let mut found = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("expect") {
            continue;
        }
        if found || !value.eq_ignore_ascii_case("100-continue") {
            return Err(format!("unsupported expectation {value:?}"));
        }
        found = true;
    }
    Ok(found)
}

async fn read_with_idle(
    reader: &mut (dyn AsyncBufRead + Unpin + Send),
    buffer: &mut [u8],
    idle_timeout: Duration,
) -> Result<usize, String> {
    timeout(idle_timeout, reader.read(buffer))
        .await
        .map_err(|elapsed| format!("request body idle timeout: {elapsed}"))?
        .map_err(|error| error.to_string())
}

async fn read_exact_with_idle(
    reader: &mut (dyn AsyncBufRead + Unpin + Send),
    buffer: &mut [u8],
    idle_timeout: Duration,
) -> Result<(), String> {
    let mut offset = 0;
    while offset < buffer.len() {
        let read = read_with_idle(reader, &mut buffer[offset..], idle_timeout).await?;
        if read == 0 {
            return Err("unexpected EOF in request body".to_string());
        }
        offset += read;
    }
    Ok(())
}

async fn read_line_with_idle(
    mut reader: &mut (dyn AsyncBufRead + Unpin + Send),
    out: &mut String,
    max: usize,
    idle_timeout: Duration,
) -> Result<usize, String> {
    use crate::bounded_io::{LineOverflowPolicy, read_bounded_line};
    let line = match read_bounded_line(
        &mut reader,
        max,
        LineOverflowPolicy::FailFast,
        Some(idle_timeout),
    )
    .await
    {
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            return Err("request body idle timeout".to_string());
        }
        Err(error) => return Err(error.to_string()),
        Ok(line) => line,
    };
    render_bounded_line(out, line)
}

pub(super) fn capture_body_bytes(
    capture: &mut BodyCapture,
    bytes: &[u8],
    capture_limit: usize,
    budget: &CaptureByteBudget,
) -> Result<(), String> {
    let prev_total = capture.total_len;
    capture.total_len = capture
        .total_len
        .checked_add(bytes.len())
        .ok_or_else(|| "request body length overflow".to_string())?;
    if capture.total_len > MAX_TRANSIT_BODY_BYTES {
        return Err(format!(
            "request body exceeds transit bound {MAX_TRANSIT_BODY_BYTES}"
        ));
    }
    // Latch truncation: once any prior byte was omitted by cap or budget,
    // never append later chunks into the leading prefix.
    if capture.bytes.len() < prev_total {
        return Ok(());
    }
    let room = capture_limit.saturating_sub(capture.bytes.len());
    let wanted = bytes.len().min(room);
    if wanted > 0 {
        let target = capture.bytes.len().saturating_add(wanted);
        let take = if capture.reservation.try_grow_to(budget, target) {
            wanted
        } else {
            wanted.min(
                capture
                    .reservation
                    .reserved_bytes()
                    .saturating_sub(capture.bytes.len()),
            )
        };
        if take > 0 {
            capture.bytes.extend_from_slice(&bytes[..take]);
        }
    }
    Ok(())
}

async fn send_body_chunk(
    sender: &mpsc::Sender<Result<Vec<u8>, io::Error>>,
    bytes: Vec<u8>,
    idle_timeout: Duration,
) -> Result<(), String> {
    timeout(idle_timeout, sender.send(Ok(bytes)))
        .await
        .map_err(|elapsed| format!("upstream body handoff idle timeout: {elapsed}"))?
        .map_err(|error| format!("upstream stopped accepting the request body: {error}"))
}

async fn pump_request_body_inner(
    reader: &mut (dyn AsyncBufRead + Unpin + Send),
    framing: RequestBodyFraming,
    sender: &mpsc::Sender<Result<Vec<u8>, io::Error>>,
    capture_limit: usize,
    budget: &InterceptBudget,
) -> Result<BodyCapture, String> {
    let idle_timeout = budget.idle_timeout;
    let mut capture = BodyCapture::default();
    match framing {
        RequestBodyFraming::Empty | RequestBodyFraming::ContentLength(0) => {}
        RequestBodyFraming::ContentLength(length) => {
            let mut remaining = length;
            let mut buffer = vec![0; BODY_READ_CHUNK.min(length)];
            while remaining > 0 {
                let wanted = remaining.min(buffer.len());
                let read = read_with_idle(reader, &mut buffer[..wanted], idle_timeout).await?;
                if read == 0 {
                    return Err(format!(
                        "request body ended after {} of {length} bytes",
                        capture.total_len
                    ));
                }
                let bytes = &buffer[..read];
                capture_body_bytes(&mut capture, bytes, capture_limit, &budget.capture_bytes)?;
                send_body_chunk(sender, bytes.to_vec(), idle_timeout).await?;
                remaining -= read;
            }
        }
        RequestBodyFraming::Chunked => loop {
            let mut size_line = String::new();
            let read = read_line_with_idle(reader, &mut size_line, 64, idle_timeout).await?;
            if read == 0 || !size_line.ends_with("\r\n") {
                return Err("unterminated chunk size".to_string());
            }
            let Some(without_crlf) = size_line.strip_suffix("\r\n") else {
                return Err("unterminated chunk size".to_string());
            };
            let size_text = without_crlf.split(';').next().unwrap_or("").trim();
            if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!("bad chunk size {size_text:?}"));
            }
            let parsed = u64::from_str_radix(size_text, 16)
                .map_err(|error| format!("bad chunk size {size_text:?}: {error}"))?;
            let size = usize::try_from(parsed)
                .map_err(|_| "chunk size exceeds this platform".to_string())?;
            if size > MAX_TRANSIT_BODY_BYTES
                || capture
                    .total_len
                    .checked_add(size)
                    .is_none_or(|total| total > MAX_TRANSIT_BODY_BYTES)
            {
                return Err(format!(
                    "chunk size exceeds transit bound {MAX_TRANSIT_BODY_BYTES}"
                ));
            }
            if size == 0 {
                let mut trailer_bytes = 0usize;
                loop {
                    let mut trailer = String::new();
                    let read =
                        read_line_with_idle(reader, &mut trailer, MAX_HEAD_BYTES, idle_timeout)
                            .await?;
                    if read == 0 || !trailer.ends_with("\r\n") {
                        return Err("unterminated chunk trailer".to_string());
                    }
                    trailer_bytes = trailer_bytes
                        .checked_add(read)
                        .ok_or_else(|| "chunk trailer length overflow".to_string())?;
                    if trailer_bytes > MAX_HEAD_BYTES {
                        return Err("chunk trailers exceed bound".to_string());
                    }
                    if trailer == "\r\n" {
                        break;
                    }
                    parse_header_line(&trailer)
                        .map_err(|error| format!("malformed chunk trailer: {error}"))?;
                }
                break;
            }

            let mut remaining = size;
            let mut buffer = vec![0; BODY_READ_CHUNK.min(size)];
            while remaining > 0 {
                let wanted = remaining.min(buffer.len());
                let read = read_with_idle(reader, &mut buffer[..wanted], idle_timeout).await?;
                if read == 0 {
                    return Err("unexpected EOF in chunk payload".to_string());
                }
                let bytes = &buffer[..read];
                capture_body_bytes(&mut capture, bytes, capture_limit, &budget.capture_bytes)?;
                send_body_chunk(sender, bytes.to_vec(), idle_timeout).await?;
                remaining -= read;
            }
            let mut terminator = [0; 2];
            read_exact_with_idle(reader, &mut terminator, idle_timeout).await?;
            if terminator != *b"\r\n" {
                return Err("invalid chunk terminator".to_string());
            }
        },
    }
    Ok(capture)
}

pub(super) async fn pump_request_body_boxed(
    mut reader: BufReader<BoxedIo>,
    framing: RequestBodyFraming,
    sender: mpsc::Sender<Result<Vec<u8>, io::Error>>,
    capture_limit: usize,
    budget: &InterceptBudget,
) -> (BufReader<BoxedIo>, Result<BodyCapture, String>) {
    let result = pump_request_body_inner(
        &mut reader,
        framing,
        &sender,
        capture_limit.min(MAX_TRANSIT_BODY_BYTES),
        budget,
    )
    .await;
    (reader, result)
}

#[cfg(test)]
pub(super) async fn pump_request_body<R: AsyncBufRead + Unpin + Send>(
    mut reader: R,
    framing: RequestBodyFraming,
    sender: mpsc::Sender<Result<Vec<u8>, io::Error>>,
    idle_timeout: Duration,
    capture_limit: usize,
) -> (R, Result<BodyCapture, String>) {
    let budget = InterceptBudget::new(CONNECT_TIMEOUT, idle_timeout);
    let result = pump_request_body_inner(
        &mut reader,
        framing,
        &sender,
        capture_limit.min(MAX_TRANSIT_BODY_BYTES),
        &budget,
    )
    .await;
    (reader, result)
}

pub(super) fn normalize_target(target: &str) -> std::borrow::Cow<'_, str> {
    if target.starts_with('/') {
        std::borrow::Cow::Borrowed(target)
    } else {
        std::borrow::Cow::Owned(format!("/{target}"))
    }
}

pub(super) fn captured_wire_body(capture: &BodyCapture) -> Option<String> {
    bounded_prefix(&capture.bytes, capture.total_len, BODY_CAPTURE_LIMIT)
}

/// Replace credential-shaped header values with a safe marker before they
/// enter the log. This covers HEADERS only — request and response BODIES are
/// captured as bounded prefixes because they are the payload being debugged,
/// and may carry secrets (OAuth tokens, passwords). The intercept log is
/// therefore tightened to owner-only (0600) and remains sensitive at rest.
pub(super) fn redact_header(name: &str, value: &str) -> String {
    redact_header_value(name, value)
}

pub(super) fn redact_header_bytes<'a>(
    name: &str,
    raw_bytes: &'a [u8],
    text: &'a str,
) -> std::borrow::Cow<'a, str> {
    if let Ok(utf8) = std::str::from_utf8(raw_bytes) {
        crate::log::redact_header_value_cow(name, utf8)
    } else if is_sensitive_header(name) {
        std::borrow::Cow::Owned(format!("[redacted {} bytes]", raw_bytes.len()))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}
