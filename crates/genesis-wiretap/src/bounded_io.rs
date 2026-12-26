//! Shared bounded readers for tool-controlled files and HTTP responses.

use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};
use tokio::time::timeout;

// Match the record budgets for JSONL ledgers and capture inspection.
pub(crate) const MAX_JSONL_RECORDS: usize = 100_000;
/// Reusable line-buffer capacity floor after processing a large JSONL line.
pub(crate) const DEFAULT_LINE_FLOOR_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct JsonlStreamLimits {
    pub max_total_bytes: usize,
    pub max_line_bytes: usize,
    pub max_records: Option<usize>,
    pub line_floor_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamControl {
    Continue,
    Stop,
}

/// Probe one byte past the cap. At u64::MAX no larger buffer can fit in memory.
pub(crate) fn read_limit(max_bytes: usize) -> u64 {
    u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

pub fn read_text(path: impl AsRef<Path>, max_bytes: usize) -> Result<String, String> {
    let path = path.as_ref();
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(read_limit(max_bytes))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    decode_bounded(bytes, max_bytes, &path.display().to_string())
}

/// Keep the error kind so a caller can tell an oversized file
/// (`FileTooLarge`) from one that is missing or unreadable.
pub async fn read_file(path: impl AsRef<Path>, max_bytes: usize) -> io::Result<Vec<u8>> {
    let path = path.as_ref();
    let named =
        |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    let file = tokio::fs::File::open(path).await.map_err(named)?;
    let mut bytes = Vec::new();
    file.take(read_limit(max_bytes))
        .read_to_end(&mut bytes)
        .await
        .map_err(named)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("{} exceeds the {max_bytes} byte limit", path.display()),
        ));
    }
    Ok(bytes)
}

/// Check the whole batch before returning any records. Keep physical line
/// indices for diagnostics. Only scripts and comparison corpora allow comments.
pub(crate) fn jsonl_records<'a>(
    text: &'a str,
    comment_prefix: Option<&'a str>,
) -> Result<impl Iterator<Item = (usize, &'a str)>, String> {
    // Bound even a file of empty lines. The largest caller accepts 4 MiB.
    const MAX_LINES: usize = crate::contracts::MAX_RESPONSE_BYTES;
    if text.len() > MAX_LINES {
        return Err(format!("JSONL input exceeds the {MAX_LINES} byte limit"));
    }
    let lines = text.lines().take(MAX_LINES);
    let records = lines.enumerate().filter(move |(_, line)| {
        let start = line.trim_start();
        !start.is_empty() && !comment_prefix.is_some_and(|prefix| start.starts_with(prefix))
    });
    // Probe the first excess record on a copy of the cursor, not the file.
    if records.clone().nth(MAX_JSONL_RECORDS).is_some() {
        return Err(format!(
            "JSONL input exceeds the {MAX_JSONL_RECORDS} record limit"
        ));
    }
    Ok(records.take(MAX_JSONL_RECORDS))
}

pub async fn response_text(
    response: crate::http_client::HttpResponse,
    max_bytes: usize,
) -> Result<String, String> {
    response
        .text_bounded(max_bytes)
        .await
        .map_err(|error| match error {
            crate::http_client::HttpError::BodyTooLarge { limit } => {
                format!("HTTP response exceeds the {limit} byte limit")
            }
            crate::http_client::HttpError::InvalidUtf8(err) => {
                format!("HTTP response is not UTF-8: {err}")
            }
            other => other.to_string(),
        })
}

fn decode_bounded(bytes: Vec<u8>, max_bytes: usize, source: &str) -> Result<String, String> {
    if bytes.len() > max_bytes {
        return Err(format!("{source} exceeds the {max_bytes} byte limit"));
    }
    String::from_utf8(bytes).map_err(|error| format!("{source} is not UTF-8: {error}"))
}

/// Open a JSONL capture file with an upfront size check on regular files and a
/// byte-capped buffered reader.
pub(crate) fn open_bounded_jsonl_reader(
    path: &str,
    max_bytes: usize,
) -> Result<
    (
        std::io::BufReader<std::io::Take<std::fs::File>>,
        std::fs::Metadata,
    ),
    String,
> {
    let file = std::fs::File::open(path).map_err(|error| format!("{path}: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{path}: {error}"))?;
    if metadata.is_file() && metadata.len() > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(format!("{path} exceeds the {max_bytes} byte limit"));
    }
    Ok((
        std::io::BufReader::new(file.take(read_limit(max_bytes))),
        metadata,
    ))
}

fn strip_crlf(raw: &[u8]) -> &[u8] {
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn reset_line_buffer(buf: &mut Vec<u8>, floor_bytes: usize) {
    buf.clear();
    if buf.capacity() > floor_bytes {
        buf.shrink_to(floor_bytes);
    }
}

type LineCallback<'a> = &'a mut dyn FnMut(usize, &[u8], &[u8]) -> Result<StreamControl, String>;

fn finish_stream_line_dyn(
    buf: &mut Vec<u8>,
    source: &str,
    limits: JsonlStreamLimits,
    line_no: usize,
    records: &mut usize,
    on_line: LineCallback<'_>,
) -> Result<StreamControl, String> {
    let content = strip_crlf(buf);
    if !content.iter().all(u8::is_ascii_whitespace) {
        if let Some(cap) = limits.max_records
            && *records >= cap
        {
            return Err(format!("{source} exceeds the {cap} record limit"));
        }
        *records = records.saturating_add(1);
    }
    let control = on_line(line_no, buf, content)?;
    reset_line_buffer(buf, limits.line_floor_bytes);
    Ok(control)
}

fn stream_jsonl_lines_dyn(
    reader: &mut dyn std::io::BufRead,
    source: &str,
    limits: JsonlStreamLimits,
    buf: &mut Vec<u8>,
    on_line: LineCallback<'_>,
) -> Result<usize, String> {
    const MAX_EINTR_RETRIES: usize = 64;

    reset_line_buffer(buf, limits.line_floor_bytes);
    let mut total_bytes = 0usize;
    let mut lines_seen = 0usize;
    let mut records = 0usize;
    let mut eintr_retries = 0usize;

    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => {
                eintr_retries = 0;
                bytes
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                eintr_retries += 1;
                if eintr_retries > MAX_EINTR_RETRIES {
                    return Err(format!("{source}: {error}"));
                }
                continue;
            }
            Err(error) => return Err(format!("{source}: {error}")),
        };
        if available.is_empty() {
            if !buf.is_empty() {
                lines_seen = lines_seen.saturating_add(1);
                let _ =
                    finish_stream_line_dyn(buf, source, limits, lines_seen, &mut records, on_line)?;
            }
            return Ok(records);
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        let current_line_no = lines_seen.saturating_add(1);
        let rem_total = limits.max_total_bytes.saturating_sub(total_bytes);
        let rem_line = limits.max_line_bytes.saturating_sub(buf.len());
        if take > rem_total || take > rem_line {
            if rem_line < rem_total {
                return Err(format!(
                    "{source} line {current_line_no} exceeds the {} byte limit",
                    limits.max_line_bytes
                ));
            }
            return Err(format!(
                "{source} exceeds the {} byte limit",
                limits.max_total_bytes
            ));
        }
        total_bytes = total_bytes.saturating_add(take);
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            lines_seen = current_line_no;
            let control =
                finish_stream_line_dyn(buf, source, limits, lines_seen, &mut records, on_line)?;
            if control == StreamControl::Stop {
                return Ok(records);
            }
        }
    }
}

fn stream_jsonl_lines_with_buf<E, F>(
    reader: &mut dyn std::io::BufRead,
    source: &str,
    limits: JsonlStreamLimits,
    buf: &mut Vec<u8>,
    mut on_line: F,
) -> Result<usize, E>
where
    E: From<String>,
    F: FnMut(usize, &[u8], &[u8]) -> Result<StreamControl, E>,
{
    let mut callback_error: Option<E> = None;
    let mut adapter =
        |line_no: usize, raw: &[u8], content: &[u8]| match on_line(line_no, raw, content) {
            Ok(control) => Ok(control),
            Err(error) => {
                callback_error = Some(error);
                Err(String::new())
            }
        };
    match stream_jsonl_lines_dyn(reader, source, limits, buf, &mut adapter) {
        Ok(records) => Ok(records),
        Err(message) => Err(callback_error.unwrap_or_else(|| E::from(message))),
    }
}

/// Stream physical `\n`-delimited lines from `reader` using one reusable buffer.
///
/// Calls `on_line(line_no, raw_with_eol, content_without_crlf)` for every physical
/// line, including blank lines, with 1-based `line_no`. Enforces `max_total_bytes`,
/// `max_line_bytes`, and optional non-empty `max_records` before buffering past cap.
/// Returns the number of non-empty records visited.
pub(crate) fn stream_jsonl_lines<E, F>(
    reader: &mut dyn std::io::BufRead,
    source: &str,
    limits: JsonlStreamLimits,
    on_line: F,
) -> Result<usize, E>
where
    E: From<String>,
    F: FnMut(usize, &[u8], &[u8]) -> Result<StreamControl, E>,
{
    let mut buf = Vec::new();
    stream_jsonl_lines_with_buf(reader, source, limits, &mut buf, on_line)
}

/// Stream and parse non-empty [`crate::log::WireEvent`] records from `path`.
///
/// Skips ASCII-whitespace-only lines, reports 1-based physical line diagnostics
/// on UTF-8 or JSON parse errors, and returns the total number of parsed records.
pub(crate) fn stream_wire_events_from_path<F>(
    path: &str,
    max_bytes: usize,
    max_records: usize,
    mut on_event: F,
) -> Result<usize, String>
where
    F: FnMut(usize, crate::log::WireEvent) -> Result<(), String>,
{
    let (mut reader, _metadata) = open_bounded_jsonl_reader(path, max_bytes)?;
    let limits = JsonlStreamLimits {
        max_total_bytes: max_bytes,
        max_line_bytes: max_bytes,
        max_records: Some(max_records),
        line_floor_bytes: DEFAULT_LINE_FLOOR_BYTES,
    };
    stream_jsonl_lines(&mut reader, path, limits, |line_no, _raw, content| {
        if content.iter().all(u8::is_ascii_whitespace) {
            return Ok(StreamControl::Continue);
        }
        let text = std::str::from_utf8(content)
            .map_err(|error| format!("{path} line {line_no}: {error}"))?;
        let event: crate::log::WireEvent = serde_json::from_str(text)
            .map_err(|error| format!("{path} line {line_no}: {error}"))?;
        on_event(line_no, event)?;
        Ok(StreamControl::Continue)
    })
}

/// What happens when a line exceeds `max_bytes` in [`read_bounded_line`].
/// The policy is explicit per caller so unifying the loop cannot silently
/// swap one overflow behavior for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineOverflowPolicy {
    /// Stop before the overflowing chunk and return the in-cap prefix;
    /// the caller streams the remainder. Counts data bytes only.
    PreservePrefix,
    /// Stop before the overflowing chunk and report the overflow; the
    /// caller fails the exchange. Counts bytes including the newline.
    FailFast,
    /// Consume through end-of-line, discard the over-cap bytes, and
    /// report the full line length. Counts data bytes only.
    DrainAndReport,
}

/// One line (or overflow) from [`read_bounded_line`]. `data` never holds
/// the `\n` delimiter; `terminated` records whether one ended the line so
/// callers that log the framing can restore it byte-exactly.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLine {
    Eof,
    Line { data: Vec<u8>, terminated: bool },
    Oversized { prefix: Vec<u8>, observed: usize },
}

struct LineAccumulator {
    max_bytes: usize,
    policy: LineOverflowPolicy,
    data: Vec<u8>,
    dropped: usize,
    oversized: bool,
    observed_any: bool,
}

impl LineAccumulator {
    fn new(max_bytes: usize, policy: LineOverflowPolicy) -> Self {
        Self {
            max_bytes,
            policy,
            data: Vec::new(),
            dropped: 0,
            oversized: false,
            observed_any: false,
        }
    }

    fn step(&mut self, chunk: &[u8]) -> (usize, Option<BoundedLine>) {
        if chunk.is_empty() {
            let result = if !self.observed_any {
                BoundedLine::Eof
            } else if self.oversized {
                let observed = self.data.len().saturating_add(self.dropped);
                BoundedLine::Oversized {
                    prefix: std::mem::take(&mut self.data),
                    observed,
                }
            } else {
                BoundedLine::Line {
                    data: std::mem::take(&mut self.data),
                    terminated: false,
                }
            };
            return (0, Some(result));
        }
        self.observed_any = true;
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let data_len = newline.unwrap_or(chunk.len());
        if self.policy == LineOverflowPolicy::DrainAndReport {
            if self.oversized || self.data.len().saturating_add(data_len) > self.max_bytes {
                self.oversized = true;
                self.dropped = self.dropped.saturating_add(data_len);
            } else {
                self.data.extend_from_slice(&chunk[..data_len]);
            }
            let consumed = data_len + usize::from(newline.is_some());
            if newline.is_some() {
                let result = if self.oversized {
                    let observed = self.data.len().saturating_add(self.dropped);
                    BoundedLine::Oversized {
                        prefix: std::mem::take(&mut self.data),
                        observed,
                    }
                } else {
                    BoundedLine::Line {
                        data: std::mem::take(&mut self.data),
                        terminated: true,
                    }
                };
                return (consumed, Some(result));
            }
            return (consumed, None);
        }
        let take = data_len
            + usize::from(newline.is_some() && self.policy == LineOverflowPolicy::FailFast);
        if self.data.len().saturating_add(take) > self.max_bytes {
            let observed = self.data.len().saturating_add(data_len);
            return (
                0,
                Some(BoundedLine::Oversized {
                    prefix: std::mem::take(&mut self.data),
                    observed,
                }),
            );
        }
        self.data.extend_from_slice(&chunk[..data_len]);
        let consumed = data_len + usize::from(newline.is_some());
        if newline.is_some() {
            return (
                consumed,
                Some(BoundedLine::Line {
                    data: std::mem::take(&mut self.data),
                    terminated: true,
                }),
            );
        }
        (consumed, None)
    }
}

fn line_read_timeout(elapsed: tokio::time::error::Elapsed) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("line read timed out ({elapsed})"),
    )
}

/// Read one `\n`-terminated line capped at `max_bytes`. `data` never grows
/// past the cap; `observed` counts data bytes seen excluding delimiters —
/// the exact line length for [`LineOverflowPolicy::DrainAndReport`], a
/// lower bound for the stop-before-chunk policies. An idle timeout, when
/// given, bounds each underlying fill and surfaces as [`std::io::ErrorKind::TimedOut`].
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    policy: LineOverflowPolicy,
    idle_timeout: Option<Duration>,
) -> std::io::Result<BoundedLine> {
    let mut state = LineAccumulator::new(max_bytes, policy);
    loop {
        let chunk = match idle_timeout {
            Some(limit) => timeout(limit, reader.fill_buf())
                .await
                .map_err(line_read_timeout)??,
            None => reader.fill_buf().await?,
        };
        let (consumed, finished) = state.step(chunk);
        if consumed > 0 {
            reader.consume(consumed);
        }
        if let Some(line) = finished {
            return Ok(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_readers_accept_usize_max_and_detect_one_extra_byte() -> Result<(), String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fixtures/capture.jsonl");
        let text = include_str!("../assets/fixtures/capture.jsonl");
        for limit in [usize::MAX, text.len()] {
            assert_eq!(read_text(&path, limit)?, text);
            let bytes = read_file(&path, limit)
                .await
                .map_err(|error| error.to_string())?;
            assert_eq!(bytes, text.as_bytes());
        }
        let limit = text.len().checked_sub(1).ok_or("empty fixture")?;
        let error = format!("{} exceeds the {limit} byte limit", path.display());
        assert_eq!(read_text(&path, limit).err().as_ref(), Some(&error));
        let refused = read_file(&path, limit).await.err().ok_or("limit ignored")?;
        assert_eq!(refused.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(refused.to_string(), error);
        Ok(())
    }

    #[tokio::test]
    async fn read_bounded_line_enforces_policies_and_preserves_timeout_cause()
    -> Result<(), Box<dyn std::error::Error>> {
        struct PendingReader;

        impl tokio::io::AsyncRead for PendingReader {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        let mut cursor = tokio::io::BufReader::new(b"hello\nworld".as_slice());
        assert_eq!(
            read_bounded_line(&mut cursor, 5, LineOverflowPolicy::PreservePrefix, None).await?,
            BoundedLine::Line {
                data: b"hello".to_vec(),
                terminated: true,
            }
        );
        assert_eq!(
            read_bounded_line(&mut cursor, 5, LineOverflowPolicy::PreservePrefix, None).await?,
            BoundedLine::Line {
                data: b"world".to_vec(),
                terminated: false,
            }
        );
        assert_eq!(
            read_bounded_line(&mut cursor, 5, LineOverflowPolicy::PreservePrefix, None).await?,
            BoundedLine::Eof
        );

        let mut fail_fast = tokio::io::BufReader::new(b"hello\n".as_slice());
        assert_eq!(
            read_bounded_line(&mut fail_fast, 5, LineOverflowPolicy::FailFast, None).await?,
            BoundedLine::Oversized {
                prefix: Vec::new(),
                observed: 5,
            }
        );

        let mut drained = tokio::io::BufReader::new(b"abcdef\nnext\n".as_slice());
        assert_eq!(
            read_bounded_line(&mut drained, 4, LineOverflowPolicy::DrainAndReport, None).await?,
            BoundedLine::Oversized {
                prefix: Vec::new(),
                observed: 6,
            }
        );
        assert_eq!(
            read_bounded_line(&mut drained, 4, LineOverflowPolicy::DrainAndReport, None).await?,
            BoundedLine::Line {
                data: b"next".to_vec(),
                terminated: true,
            }
        );

        let mut stalled = tokio::io::BufReader::new(PendingReader);
        let timed_out = read_bounded_line(
            &mut stalled,
            16,
            LineOverflowPolicy::FailFast,
            Some(Duration::from_millis(1)),
        )
        .await;
        assert!(timed_out.is_err());
        let Err(error) = timed_out else {
            return Err("expected timeout error".into());
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            error.to_string().starts_with("line read timed out ("),
            "timeout error must preserve elapsed cause: {error}"
        );
        Ok(())
    }

    #[test]
    fn stream_jsonl_lines_enforces_exact_total_line_and_record_bounds() -> Result<(), String> {
        let input = b"{\"a\":1}\r\n  \n{\"b\":2}";
        let exact_total = JsonlStreamLimits {
            max_total_bytes: input.len(),
            max_line_bytes: 16,
            max_records: Some(2),
            line_floor_bytes: 64,
        };
        let mut seen = Vec::new();
        let mut cursor = std::io::BufReader::with_capacity(4, std::io::Cursor::new(input));
        let count: usize = stream_jsonl_lines(
            &mut cursor,
            "sample",
            exact_total,
            |line_no, raw, content| -> Result<StreamControl, String> {
                seen.push((line_no, raw.to_vec(), content.to_vec()));
                Ok(StreamControl::Continue)
            },
        )?;
        assert_eq!(count, 2);
        assert_eq!(seen.len(), 3);
        assert_eq!(
            seen[0],
            (1, b"{\"a\":1}\r\n".to_vec(), b"{\"a\":1}".to_vec())
        );
        assert_eq!(seen[1], (2, b"  \n".to_vec(), b"  ".to_vec()));
        assert_eq!(seen[2], (3, b"{\"b\":2}".to_vec(), b"{\"b\":2}".to_vec()));

        // One byte over max_total_bytes fails with total byte error.
        let over_total = JsonlStreamLimits {
            max_total_bytes: input.len() - 1,
            max_line_bytes: 64,
            max_records: None,
            line_floor_bytes: 64,
        };
        let mut cursor_over_total =
            std::io::BufReader::with_capacity(4, std::io::Cursor::new(input));
        let total_err = stream_jsonl_lines(
            &mut cursor_over_total,
            "sample",
            over_total,
            |_, _, _| -> Result<StreamControl, String> { Ok(StreamControl::Continue) },
        )
        .err()
        .ok_or_else(|| "expected total byte cap failure".to_string())?;
        assert_eq!(
            total_err,
            format!("sample exceeds the {} byte limit", input.len() - 1)
        );

        // Exact max_line_bytes passes; +1 fails before buffering past cap.
        let line_exact = b"abcd\nefgh\n";
        let exact_line_limits = JsonlStreamLimits {
            max_total_bytes: 128,
            max_line_bytes: 5,
            max_records: None,
            line_floor_bytes: 64,
        };
        let mut exact_line_reader =
            std::io::BufReader::with_capacity(3, std::io::Cursor::new(line_exact));
        let line_count: usize = stream_jsonl_lines(
            &mut exact_line_reader,
            "sample",
            exact_line_limits,
            |_, _, _| -> Result<StreamControl, String> { Ok(StreamControl::Continue) },
        )?;
        assert_eq!(line_count, 2);

        let line_over = b"abcd\nefghi\n";
        let mut over_line_reader =
            std::io::BufReader::with_capacity(3, std::io::Cursor::new(line_over));
        let mut line_buf = Vec::new();
        let line_err = stream_jsonl_lines_with_buf(
            &mut over_line_reader,
            "sample",
            exact_line_limits,
            &mut line_buf,
            |_, _, _| -> Result<StreamControl, String> { Ok(StreamControl::Continue) },
        )
        .err()
        .ok_or_else(|| "expected line byte cap failure".to_string())?;
        assert_eq!(line_err, "sample line 2 exceeds the 5 byte limit");
        assert!(
            line_buf.len() <= exact_line_limits.max_line_bytes,
            "buffer grew past line cap: {}",
            line_buf.len()
        );

        // Exact max_records passes with blanks; +1 fails with record limit error.
        let three_records = b"{\"a\":1}\n\n{\"b\":2}\n{\"c\":3}\n";
        let mut over_rec_reader =
            std::io::BufReader::with_capacity(8, std::io::Cursor::new(three_records));
        let rec_err = stream_jsonl_lines(
            &mut over_rec_reader,
            "sample",
            JsonlStreamLimits {
                max_total_bytes: 1024,
                max_line_bytes: 128,
                max_records: Some(2),
                line_floor_bytes: 64,
            },
            |_, _, _| -> Result<StreamControl, String> { Ok(StreamControl::Continue) },
        )
        .err()
        .ok_or_else(|| "expected record cap failure".to_string())?;
        assert_eq!(rec_err, "sample exceeds the 2 record limit");

        // Early stop halts before reading trailing records.
        let mut stop_reader = std::io::BufReader::new(std::io::Cursor::new(three_records));
        let mut visited_lines = Vec::new();
        let stopped_count: usize = stream_jsonl_lines(
            &mut stop_reader,
            "sample",
            JsonlStreamLimits {
                max_total_bytes: 1024,
                max_line_bytes: 128,
                max_records: Some(2),
                line_floor_bytes: 64,
            },
            |line_no, _, _| -> Result<StreamControl, String> {
                visited_lines.push(line_no);
                Ok(if line_no == 1 {
                    StreamControl::Stop
                } else {
                    StreamControl::Continue
                })
            },
        )?;
        assert_eq!(stopped_count, 1);
        assert_eq!(visited_lines, vec![1]);
        Ok(())
    }

    #[test]
    fn stream_jsonl_lines_shrinks_buffer_to_floor_after_large_line() -> Result<(), String> {
        const FLOOR_BYTES: usize = 1024;
        const LARGE_LINE_BYTES: usize = FLOOR_BYTES * 4;

        let mut payload = vec![b'x'; LARGE_LINE_BYTES];
        payload.extend_from_slice(b"\r\nshort\n");
        let limits = JsonlStreamLimits {
            max_total_bytes: payload.len() + 64,
            max_line_bytes: LARGE_LINE_BYTES + 2,
            max_records: None,
            line_floor_bytes: FLOOR_BYTES,
        };
        let mut reader = std::io::BufReader::with_capacity(512, std::io::Cursor::new(payload));
        let mut buf = Vec::new();
        let mut lengths = Vec::new();
        let count: usize = stream_jsonl_lines_with_buf(
            &mut reader,
            "large",
            limits,
            &mut buf,
            |line_no, raw, content| -> Result<StreamControl, String> {
                lengths.push((line_no, raw.len(), content.len()));
                Ok(StreamControl::Continue)
            },
        )?;
        assert_eq!(count, 2);
        assert_eq!(
            lengths,
            vec![(1, LARGE_LINE_BYTES + 2, LARGE_LINE_BYTES), (2, 6, 5)]
        );
        assert!(buf.is_empty());
        assert!(
            buf.capacity() <= FLOOR_BYTES,
            "buffer capacity {} exceeded floor {FLOOR_BYTES}",
            buf.capacity()
        );
        Ok(())
    }

    #[test]
    fn stream_wire_events_from_path_parses_records_and_reports_line_numbers()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "wiretap-bounded-stream-{}.jsonl",
            std::process::id()
        ));
        let path_str = path.to_str().ok_or("non-utf8 temp path")?;
        std::fs::write(
            &path,
            concat!(
                "\n",
                "{\"ev\":\"note\",\"seq\":1,\"t\":0,\"text\":\"first\"}\n",
                "   \r\n",
                "{\"ev\":\"note\",\"seq\":2,\"t\":1,\"text\":\"second\"}\n"
            ),
        )?;
        let mut line_numbers = Vec::new();
        let parsed = stream_wire_events_from_path(path_str, 4096, 2, |line_no, _event| {
            line_numbers.push(line_no);
            Ok(())
        })?;
        assert_eq!(parsed, 2);
        assert_eq!(line_numbers, vec![2, 4]);

        std::fs::write(
            &path,
            "\n{\"ev\":\"note\",\"seq\":1,\"t\":0,\"text\":\"ok\"}\nnot-json\n",
        )?;
        let parse_err = stream_wire_events_from_path(path_str, 4096, 10, |_, _| Ok(()))
            .err()
            .ok_or("expected parse error")?;
        assert!(
            parse_err.contains(&format!("{path_str} line 3:")),
            "unexpected parse error: {parse_err}"
        );
        std::fs::remove_file(&path)?;
        Ok(())
    }
}
