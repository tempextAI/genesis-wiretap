//! Bounded lines and pass-through of longer ones.

use super::*;

pub(super) enum InputLine {
    /// A complete UTF-8 line within the cap (newline stripped).
    Line(String),
    /// A complete line within the cap that is not valid UTF-8. The raw bytes
    /// (newline stripped, trailing CR normalized away like every other line)
    /// must be forwarded without being parsed.
    Raw(Vec<u8>),
    /// The line exceeds the cap. `prefix` holds the bytes read so far; the
    /// remainder is still in the reader and must be streamed through with
    /// `stream_remainder` so the frame is preserved on the wire.
    Oversized(Vec<u8>),
}

pub(super) fn bounded(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= NOTE_BOUND {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut end = NOTE_BOUND;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    std::borrow::Cow::Owned(format!("{}{}", &text[..end], truncation_marker(text.len())))
}

pub(super) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<InputLine>> {
    use crate::bounded_io::{BoundedLine, LineOverflowPolicy, read_bounded_line as shared};
    match shared(reader, max_bytes, LineOverflowPolicy::PreservePrefix, None).await? {
        BoundedLine::Eof => Ok(None),
        BoundedLine::Line { mut data, .. } => {
            if data.last() == Some(&b'\r') {
                data.pop();
            }
            match String::from_utf8(data) {
                Ok(line) => Ok(Some(InputLine::Line(line))),
                Err(error) => Ok(Some(InputLine::Raw(error.into_bytes()))),
            }
        }
        // Preserve-and-forward: the overflowing chunk is still in the
        // reader; the caller streams it and the rest through verbatim.
        BoundedLine::Oversized { prefix, .. } => Ok(Some(InputLine::Oversized(prefix))),
    }
}

/// Forward the remainder of an over-cap line (already partially read into
/// `prefix`) verbatim through `writer`, up to and including the newline.
/// Returns the total byte count streamed, including the prefix.
pub(super) async fn stream_remainder<R: AsyncBufRead + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    prefix: &[u8],
) -> std::io::Result<u64> {
    writer.write_all(prefix).await?;
    let mut total = u64::try_from(prefix.len()).map_err(std::io::Error::other)?;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            // EOF mid-line: terminate the forwarded frame so downstream
            // line-based readers are not left waiting.
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            return total
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("stdio line length overflow"));
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |index| index + 1);
        writer.write_all(&buffer[..take]).await?;
        total = total
            .checked_add(u64::try_from(take).map_err(std::io::Error::other)?)
            .ok_or_else(|| std::io::Error::other("stdio line length overflow"))?;
        reader.consume(take);
        if newline.is_some() {
            writer.flush().await?;
            return Ok(total);
        }
    }
}
