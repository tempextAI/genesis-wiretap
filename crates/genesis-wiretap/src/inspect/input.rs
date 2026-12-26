//! Bounded readers for the terminal and the non-interactive inventory.

use super::{Capture, tshark};
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(any(feature = "tui", test))]
use std::path::Path;

const MAX_BYTES: u64 = 32 * 1024 * 1024;
// gma:allow(MEM-FOOT-002): small built-in fixture required by the offline TUI welcome picker
const STARTUP: &[u8] = include_bytes!("../../assets/fixtures/opencode-startup.jsonl");
// gma:allow(MEM-FOOT-002): small built-in fixture required by the offline TUI welcome picker
const MCP_SESSION: &[u8] = include_bytes!("../../assets/fixtures/mcp-session.jsonl");
// gma:allow(MEM-FOOT-002): small built-in fixture required by the offline TUI welcome picker
const ACP_SESSION: &[u8] = include_bytes!("../../assets/fixtures/acp-session.jsonl");

pub enum Source {
    Log(String),
    Tshark(String),
    OpenCode,
    Mcp,
    Acp,
}

impl Source {
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn label(&self) -> String {
        let basename = |path: &str| {
            Path::new(path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        match self {
            Self::Log(path) => basename(path),
            Self::Tshark(path) => format!("TShark · {}", basename(path)),
            Self::OpenCode => "OpenCode · synthetic startup".into(),
            Self::Mcp => "MCP · synthetic tool calls".into(),
            Self::Acp => "ACP · synthetic prompt".into(),
        }
    }
}

pub(crate) struct Reader {
    source: Source,
    offset: u64,
    previous: Option<Metadata>,
    pub replaced: bool,
    lines: usize,
}

impl Reader {
    pub fn new(source: Source) -> Self {
        Self {
            source,
            offset: 0,
            previous: None,
            replaced: false,
            lines: 0,
        }
    }

    pub fn refresh(&mut self, capture: &mut Capture, live: bool) -> io::Result<bool> {
        let path = match &self.source {
            Source::Log(path) => path,
            _ if !capture.events.is_empty() => return Ok(false),
            Source::OpenCode => return self.append(STARTUP, capture, false),
            Source::Mcp => return self.append(MCP_SESSION, capture, false),
            Source::Acp => return self.append(ACP_SESSION, capture, false),
            Source::Tshark(path) => path,
        };
        let (mut file, meta) = open_source(path)?;
        if matches!(self.source, Source::Tshark(_)) {
            let mut text = String::new();
            file.take(meta.len()).read_to_string(&mut text)?;
            tshark::import(&text, capture)?;
            return Ok(true);
        }
        let reset = self
            .previous
            .as_ref()
            .is_some_and(|old| replaced(old, &meta));
        if !reset
            && self
                .previous
                .as_ref()
                .is_some_and(|old| old.len() == meta.len())
        {
            self.replaced = false;
            return Ok(false);
        }
        let start_offset = if reset { 0 } else { self.offset };
        let start_lines = if reset { 0 } else { self.lines };
        file.seek(SeekFrom::Start(start_offset))?;
        let mut data = Vec::new();
        file.take(meta.len().saturating_sub(start_offset))
            .read_to_end(&mut data)?;
        let (next_offset, next_lines, appended) = if reset {
            let mut next_capture = Capture::default();
            let outcome = append_bytes(&data, &mut next_capture, start_offset, start_lines, live)?;
            *capture = next_capture;
            outcome
        } else {
            append_bytes(&data, capture, start_offset, start_lines, live)?
        };
        self.replaced = reset;
        self.offset = next_offset;
        self.lines = next_lines;
        self.previous = Some(meta);
        Ok(reset || appended)
    }

    fn append(&mut self, bytes: &[u8], capture: &mut Capture, live: bool) -> io::Result<bool> {
        let (next_offset, next_lines, appended) =
            append_bytes(bytes, capture, self.offset, self.lines, live)?;
        self.offset = next_offset;
        self.lines = next_lines;
        Ok(appended)
    }
}

fn append_bytes(
    bytes: &[u8],
    capture: &mut Capture,
    start_offset: u64,
    start_lines: usize,
    live: bool,
) -> io::Result<(u64, usize, bool)> {
    let mut staged = Vec::new();
    let mut offset = start_offset;
    let mut lines = start_lines;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if !line.iter().all(u8::is_ascii_whitespace) {
            match serde_json::from_slice(line) {
                Ok(event) => staged.push(event),
                // Keep the offset before the partial record, including split UTF-8.
                Err(e)
                    if live
                        && !line.ends_with(b"\n")
                        && (e.is_eof()
                            || std::str::from_utf8(line)
                                .is_err_and(|err| err.error_len().is_none())) =>
                {
                    break;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid wire event on line {} (column {})",
                            lines + 1,
                            e.column()
                        ),
                    ));
                }
            }
        }
        offset += u64::try_from(line.len()).map_err(io::Error::other)?;
        lines += 1;
    }
    let appended = !staged.is_empty();
    for event in staged {
        capture.add(event)?;
    }
    Ok((offset, lines, appended))
}

fn open_source(path: &str) -> io::Result<(File, Metadata)> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| io::Error::other(format!("{path:?}: {e}")))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(io::Error::other(
            "inspection requires a regular file of at most 32 MiB",
        ));
    }
    Ok((file, meta))
}

fn replaced(old: &Metadata, new: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (old.dev(), old.ino()) != (new.dev(), new.ino()) {
            return true;
        }
    }
    new.len() < old.len() || (new.len() == old.len() && new.modified().ok() != old.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_refresh_loads_each_synthetic_session_only_once() -> io::Result<()> {
        for (source, label) in [
            (Source::Mcp, "MCP · synthetic"),
            (Source::Acp, "ACP · synthetic"),
        ] {
            assert!(source.label().starts_with(label));
            let mut reader = Reader::new(source);
            let mut capture = Capture::default();
            assert!(reader.refresh(&mut capture, true)?);
            let count = capture.events.len();
            assert!(count > 0);
            assert!(!reader.refresh(&mut capture, true)?);
            assert_eq!(capture.events.len(), count);
        }
        Ok(())
    }

    #[test]
    fn refresh_failure_preserves_reader_state_transactionally() -> io::Result<()> {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "wiretap-input-transactional-{}.jsonl",
            std::process::id()
        ));
        let valid = "{\"ev\":\"note\",\"seq\":0,\"t\":0,\"text\":\"ok\"}\n";
        std::fs::write(&path, valid)?;
        let mut reader = Reader::new(Source::Log(path.to_string_lossy().into_owned()));
        let mut capture = Capture::default();
        assert!(reader.refresh(&mut capture, true)?);
        let saved_offset = reader.offset;
        let saved_lines = reader.lines;
        assert_eq!(
            saved_offset,
            u64::try_from(valid.len()).map_err(io::Error::other)?
        );
        assert_eq!(saved_lines, 1);

        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(b"{\"ev\":\"note\"\n")?;
        let failed = reader.refresh(&mut capture, true);
        std::fs::remove_file(&path)?;
        assert!(failed.is_err());
        assert_eq!(reader.offset, saved_offset);
        assert_eq!(reader.lines, saved_lines);
        assert!(!reader.replaced);
        Ok(())
    }
}
