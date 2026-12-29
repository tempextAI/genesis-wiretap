//! Incremental reading of a capture that another process may still write.

use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom};

/// Bytes read in one pass, and so the longest line. The inspector has the same
/// limit for a whole capture.
const MAX_PASS_BYTES: usize = 32 * 1024 * 1024;

/// Reads complete lines past the previous position.
///
/// A final line without a newline stays unread until the writer finishes it. A
/// file that becomes shorter starts again from the top. After a rotation the
/// reader finishes the old file before it opens the new one.
pub struct LineReader {
    path: String,
    current: Option<(File, FileId)>,
    offset: u64,
    limit: usize,
}

pub struct Pass {
    pub lines: Vec<String>,
    /// Read again without waiting: the file holds more, or a new one replaced it.
    pub more: bool,
}

impl LineReader {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            current: None,
            offset: 0,
            limit: MAX_PASS_BYTES,
        }
    }

    /// Open `path` positioned at the last complete line boundary so subsequent
    /// [`Self::pass`] calls emit only lines completed after opening (handling
    /// later truncation, rotation, and an in-progress trailing line identically
    /// to [`Self::new`]).
    pub fn open_at_eof(path: impl Into<String>) -> Result<Self, String> {
        Self::open_at_eof_inner(path.into())
    }

    fn open_at_eof_inner(path: String) -> Result<Self, String> {
        let mut reader = Self::new(path);
        let (mut file, id) = reader.open()?;
        let len = file.metadata().map_err(|error| reader.named(error))?.len();
        let offset = if len == 0 {
            0
        } else {
            let window = u64::try_from(reader.limit).unwrap_or(u64::MAX);
            let window_start = len.saturating_sub(window);
            file.seek(SeekFrom::Start(window_start))
                .map_err(|error| reader.named(error))?;
            let mut tail_buf = Vec::new();
            file.by_ref()
                .take(crate::bounded_io::read_limit(reader.limit))
                .read_to_end(&mut tail_buf)
                .map_err(|error| reader.named(error))?;
            if tail_buf.ends_with(b"\n") {
                len
            } else if let Some(last_nl) = tail_buf.iter().rposition(|byte| *byte == b'\n') {
                window_start.saturating_add(u64::try_from(last_nl + 1).unwrap_or(u64::MAX))
            } else if window_start == 0 {
                0
            } else {
                len
            }
        };
        reader.current = Some((file, id));
        reader.offset = offset;
        Ok(reader)
    }

    pub fn pass(&mut self) -> Result<Pass, String> {
        let mut opened = if self.current.is_some() {
            None
        } else {
            Some(self.open()?)
        };
        let initial_offset = if opened.is_some() { 0 } else { self.offset };
        let (pass, next_offset) = {
            let file = match (&mut opened, &mut self.current) {
                (Some((file, _)), _) | (None, Some((file, _))) => file,
                (None, None) => {
                    return Ok(Pass {
                        lines: Vec::new(),
                        more: false,
                    });
                }
            };
            read_from(&self.path, self.limit, file, initial_offset)?
        };
        if pass.more || !pass.lines.is_empty() {
            if let Some(current) = opened {
                self.current = Some(current);
            }
            self.offset = next_offset;
            return Ok(pass);
        }
        // Copy file identity before probing the path so neither handle stays
        // borrowed across the metadata syscall.
        let old_id = opened.as_ref().or(self.current.as_ref()).map(|(_, id)| *id);
        // Nothing is left in this file. A missing path is a rotation in progress.
        let replaced = match (std::fs::metadata(&self.path), old_id) {
            (Ok(now), Some(old)) => old != file_id(&now),
            (Err(error), _) if error.kind() == std::io::ErrorKind::NotFound => false,
            (Err(error), _) => return Err(self.named(error)),
            _ => false,
        };
        if !replaced {
            if let Some(current) = opened {
                self.current = Some(current);
            }
            self.offset = next_offset;
            return Ok(pass);
        }
        // The writer may have added a line after the read above. Look once more
        // now that the path no longer leads here.
        let (last, final_offset) = {
            let file = match (&mut opened, &mut self.current) {
                (Some((file, _)), _) | (None, Some((file, _))) => file,
                (None, None) => {
                    return Ok(Pass {
                        lines: Vec::new(),
                        more: true,
                    });
                }
            };
            read_from(&self.path, self.limit, file, next_offset)?
        };
        self.offset = final_offset;
        if last.lines.is_empty() {
            self.current = None;
        } else if let Some(current) = opened {
            self.current = Some(current);
        }
        Ok(Pass {
            lines: last.lines,
            more: true,
        })
    }

    fn named(&self, error: std::io::Error) -> String {
        format!("{}: {error}", self.path)
    }

    fn open(&self) -> Result<(File, FileId), String> {
        let file = File::open(&self.path).map_err(|error| self.named(error))?;
        let metadata = file.metadata().map_err(|error| self.named(error))?;
        if !metadata.is_file() {
            return Err(format!("{} is not a regular file", self.path));
        }
        Ok((file, file_id(&metadata)))
    }
}

fn read_from(
    path: &str,
    limit: usize,
    file: &mut File,
    offset: u64,
) -> Result<(Pass, u64), String> {
    let (bytes, base_offset) =
        read_bytes_from(file, offset, limit).map_err(|error| format!("{path}: {error}"))?;
    let more = bytes.len() > limit;
    let complete = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    if more && complete == 0 {
        return Err(format!("{path} has a line longer than {limit} bytes"));
    }
    let next_offset = base_offset.saturating_add(u64::try_from(complete).unwrap_or(u64::MAX));
    let lines = String::from_utf8_lossy(bytes.get(..complete).unwrap_or_default())
        .lines()
        .take(limit)
        .map(str::to_string)
        .collect();
    Ok((Pass { lines, more }, next_offset))
}

fn read_bytes_from(file: &mut File, offset: u64, limit: usize) -> std::io::Result<(Vec<u8>, u64)> {
    let next_offset = if file.metadata()?.len() < offset {
        0
    } else {
        offset
    };
    file.seek(SeekFrom::Start(next_offset))?;
    let mut bytes = Vec::new();
    file.take(crate::bounded_io::read_limit(limit))
        .read_to_end(&mut bytes)?;
    Ok((bytes, next_offset))
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId(u64, u64);

#[cfg(unix)]
fn file_id(metadata: &Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId(metadata.dev(), metadata.ino())
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId(Option<std::time::SystemTime>);

#[cfg(not(unix))]
fn file_id(metadata: &Metadata) -> FileId {
    FileId(metadata.created().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Log(std::path::PathBuf);

    impl Log {
        fn new(name: &str) -> std::io::Result<Self> {
            let path =
                std::env::temp_dir().join(format!("wiretap-tail-{name}-{}", std::process::id()));
            std::fs::write(&path, "")?;
            Ok(Self(path))
        }

        fn append(&self, text: &[u8]) -> std::io::Result<()> {
            File::options().append(true).open(&self.0)?.write_all(text)
        }

        fn reader(&self, limit: usize) -> LineReader {
            let mut reader = LineReader::new(self.0.to_string_lossy());
            reader.limit = limit;
            reader
        }
    }

    impl Drop for Log {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).unwrap_or_default();
        }
    }

    #[test]
    fn a_torn_line_appears_once_when_it_is_complete() -> TestResult {
        let log = Log::new("torn")?;
        let mut reader = log.reader(MAX_PASS_BYTES);
        // Split inside a two-byte character as well as inside the line.
        log.append(b"first\r\ntorn \xc3")?;
        assert_eq!(reader.pass()?.lines, ["first"]);
        assert!(reader.pass()?.lines.is_empty());
        log.append(b"\xa9\nlast")?;
        assert_eq!(reader.pass()?.lines, ["torn é"]);
        assert!(reader.pass()?.lines.is_empty());
        Ok(())
    }

    #[test]
    fn a_large_backlog_arrives_in_bounded_passes() -> TestResult {
        let log = Log::new("passes")?;
        let mut reader = log.reader(10);
        log.append(b"aaaa\nbbbb\ncccc\n")?;
        let first = reader.pass()?;
        assert_eq!(
            (first.lines.as_slice(), first.more),
            (["aaaa", "bbbb"].map(String::from).as_slice(), true)
        );
        let second = reader.pass()?;
        assert_eq!(
            (second.lines.as_slice(), second.more),
            (["cccc"].map(String::from).as_slice(), false)
        );
        log.append(b"longer than ten\n")?;
        let error = reader.pass().err().ok_or("limit ignored")?;
        assert!(error.contains("longer than 10 bytes"), "{error}");
        Ok(())
    }

    /// The reader passes a bad line on, so the caller can skip it and continue.
    /// A line over the pass limit stops the reader.
    #[test]
    fn reader_policy_is_bounded() -> TestResult {
        let log = Log::new("policy")?;
        log.append(b"first\n{\"ev\":\xff\nlast\n")?;
        let malformed = log.reader(MAX_PASS_BYTES).pass()?;
        assert_eq!(malformed.lines, ["first", "{\"ev\":\u{fffd}", "last"]);
        File::create(&log.0)?.set_len(u64::try_from(MAX_PASS_BYTES)? + 1)?;
        let oversized = LineReader::new(log.0.to_string_lossy()).pass();
        assert!(oversized.is_err_and(|error| error.contains("longer than 33554432 bytes")));
        Ok(())
    }

    #[test]
    fn a_shorter_or_replaced_file_starts_again() -> TestResult {
        let log = Log::new("rotate")?;
        let mut reader = log.reader(MAX_PASS_BYTES);
        log.append(b"one\ntwo\n")?;
        assert_eq!(reader.pass()?.lines.len(), 2);
        std::fs::write(&log.0, "new\n")?;
        assert_eq!(reader.pass()?.lines, ["new"]);
        #[cfg(unix)]
        {
            let other = Log::new("rotate-next")?;
            other.append(b"replacement line\n")?;
            // The last line lands just before the rotation, and the path is
            // missing for a moment.
            log.append(b"final\n")?;
            let old = log.0.with_extension("old");
            std::fs::rename(&log.0, &old)?;
            assert_eq!(reader.pass()?.lines, ["final"]);
            let waiting = reader.pass()?;
            assert!(waiting.lines.is_empty() && !waiting.more);
            std::fs::rename(&other.0, &log.0)?;
            assert!(reader.pass()?.more);
            assert_eq!(reader.pass()?.lines, ["replacement line"]);
            std::fs::remove_file(old)?;
            // Here the new file is in place before the old one was finished.
            let next = Log::new("rotate-again")?;
            next.append(b"third file\n")?;
            log.append(b"unread\n")?;
            std::fs::rename(&next.0, &log.0)?;
            assert_eq!(reader.pass()?.lines, ["unread"]);
            assert!(reader.pass()?.more);
            assert_eq!(reader.pass()?.lines, ["third file"]);
        }
        Ok(())
    }

    #[test]
    fn open_at_eof_skips_initial_backlog_and_reads_new_lines() -> TestResult {
        let log = Log::new("eof")?;
        log.append(b"backlog-1\nbacklog-2\n")?;
        let mut reader = LineReader::open_at_eof(log.0.to_string_lossy())?;
        assert!(reader.pass()?.lines.is_empty());
        log.append(b"live-1\nlive-2\n")?;
        assert_eq!(reader.pass()?.lines, ["live-1", "live-2"]);
        Ok(())
    }

    #[test]
    fn open_at_eof_waits_for_trailing_partial_line_without_splitting_it() -> TestResult {
        let log = Log::new("eof-partial")?;
        log.append(b"done-1\n{\"ev\":\"no")?;
        let mut reader = LineReader::open_at_eof(log.0.to_string_lossy())?;
        assert!(reader.pass()?.lines.is_empty());
        log.append(b"te\"}\n")?;
        assert_eq!(reader.pass()?.lines, ["{\"ev\":\"note\"}"]);
        Ok(())
    }

    #[test]
    fn a_directory_is_refused() {
        let directory = std::env::temp_dir().to_string_lossy().into_owned();
        assert!(LineReader::new(directory).pass().is_err());
    }

    #[test]
    fn tail_preserves_offset_when_read_fails() -> TestResult {
        let log = Log::new("preserve-offset")?;
        let mut reader = log.reader(6);
        log.append(b"aaaa\nbbbb\n")?;
        assert_eq!(reader.pass()?.lines, ["aaaa"]);
        assert_eq!(reader.pass()?.lines, ["bbbb"]);
        assert_eq!(reader.offset, 10);

        // Shrink below the prior offset with a line that exceeds the pass limit.
        std::fs::write(&log.0, b"1234567\n")?;
        let failed = reader.pass();
        assert!(failed.is_err_and(|error| error.contains("longer than 6 bytes")));
        assert_eq!(
            reader.offset, 10,
            "failed read after shrink must not clobber the prior offset"
        );
        assert!(reader.current.is_some());

        // A fresh reader whose first read fails must not retain an open handle.
        let mut fresh = log.reader(6);
        let initial_fail = fresh.pass();
        assert!(initial_fail.is_err_and(|error| error.contains("longer than 6 bytes")));
        assert!(fresh.current.is_none());
        assert_eq!(fresh.offset, 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn tail_preserves_state_on_rotation_error() -> TestResult {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDir(
            std::env::temp_dir().join(format!("wiretap-tail-rot-err-{}", std::process::id())),
        );
        let sub = dir.0.join("sub");
        std::fs::create_dir_all(&sub)?;
        let path = sub.join("capture.jsonl");
        std::fs::write(&path, b"one\n")?;

        let mut reader = LineReader::new(path.to_string_lossy());
        assert_eq!(reader.pass()?.lines, ["one"]);
        assert_eq!(reader.offset, 4);
        assert!(reader.current.is_some());

        // Truncate the open file below the current offset, then replace its
        // parent directory with a regular file so metadata(&self.path) fails
        // with ENOTDIR instead of NotFound.
        File::create(&path)?;
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&sub)?;
        std::fs::write(&sub, b"not-a-dir")?;

        let failed = reader.pass();
        assert!(failed.is_err());
        assert_eq!(
            reader.offset, 4,
            "rotation metadata error must not commit a reset offset"
        );
        assert!(reader.current.is_some());
        Ok(())
    }
}
