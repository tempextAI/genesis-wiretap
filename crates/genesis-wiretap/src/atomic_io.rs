//! Replace a file so that readers see the old content or the new, never part.

use std::ffi::OsString;
use std::io::{self, Error, Write};
use std::path::{Path, PathBuf};

/// Write to a new file beside `path`, flush it to disk, then rename it over
/// `path`. On failure the previous file is intact and no temporary file stays.
/// After a power loss the old name can still return if the directory flush was
/// not possible.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with(path, false, |file| {
        file.write_all(bytes)?;
        file.sync_all()
    })
}

/// Same as [`replace`], except the temporary file is opened using owner-only
/// permissions (`0600` on Unix) before any bytes are written or published,
/// closing the pre-chmod confidentiality window.
pub fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with(path, true, |file| {
        file.write_all(bytes)?;
        file.sync_all()
    })
}

fn create_new_file(path: &Path, private: bool) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path)
}

fn replace_with(
    path: &Path,
    private: bool,
    write: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let temporary = beside(path)?;
    let mut file = create_new_file(&temporary, private)?;
    let written = write(&mut file);
    drop(file);
    if let Err(error) = written.and_then(|()| std::fs::rename(&temporary, path)) {
        return Err(match std::fs::remove_file(&temporary) {
            Ok(()) => error,
            Err(cleanup) => Error::other(format!(
                "{error}; clean up {}: {cleanup}",
                temporary.display()
            )),
        });
    }
    // The new file is in place now. Best-effort directory sync must not turn
    // a completed rename into a reported failure.
    sync_directory(path);
    Ok(())
}

fn beside(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|error| Error::other(error.to_string()))?;
    let mut temporary = OsString::from(".");
    temporary.push(name);
    temporary.push(format!(".{:016x}.tmp", u64::from_le_bytes(suffix)));
    Ok(path.with_file_name(temporary))
}

/// The rename itself is durable only once its directory is on disk.
#[cfg(unix)]
fn sync_directory(path: &Path) {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Ok(dir) = std::fs::File::open(parent)
        && let Err(err) = dir.sync_all()
        && !matches!(
            err.kind(),
            io::ErrorKind::InvalidInput
                | io::ErrorKind::Unsupported
                | io::ErrorKind::PermissionDenied
        )
    {
        eprintln!(
            "wiretap: directory fsync warning for {}: {err}",
            parent.display()
        );
    }
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(directory: &Path) -> io::Result<Vec<OsString>> {
        let mut names = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn replaces_content_and_failure_leaves_nothing_behind() -> io::Result<()> {
        let directory = std::env::temp_dir().join(format!("wiretap-atomic-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("occupied/child"))?;
        let path = directory.join("report.json");
        replace(&path, b"old")?;
        replace(&path, b"new")?;
        assert_eq!(std::fs::read(&path)?, b"new");
        // A failed write or flush can leave part of the new content.
        let failed = replace_with(&path, false, |file| {
            file.write_all(b"par")?;
            Err(Error::other("fixture disk full"))
        });
        assert!(failed.is_err_and(|error| error.to_string() == "fixture disk full"));
        assert_eq!(std::fs::read(&path)?, b"new");
        // A rename cannot replace a directory that has content.
        assert!(replace(&directory.join("occupied"), b"x").is_err());
        assert!(replace(&directory.join("missing/report.json"), b"x").is_err());
        assert!(replace(Path::new("/"), b"x").is_err());
        assert!(directory.join("occupied/child").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Writable but unreadable: the rename works, the flush cannot.
            let write_only = directory.join("occupied");
            let mode = |mode| std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&write_only, mode(0o300))?;
            let replaced = replace(&write_only.join("report.json"), b"kept");
            std::fs::set_permissions(&write_only, mode(0o700))?;
            replaced?;
            assert_eq!(std::fs::read(write_only.join("report.json"))?, b"kept");
        }
        let left = names(&directory)?;
        std::fs::remove_dir_all(&directory)?;
        assert_eq!(left, ["occupied", "report.json"]);
        Ok(())
    }

    #[test]
    fn replace_private_creates_owner_only_file_before_rename() -> io::Result<()> {
        let directory =
            std::env::temp_dir().join(format!("wiretap-atomic-priv-{}", std::process::id()));
        std::fs::create_dir_all(&directory)?;
        let path = directory.join("secret.jsonl");
        replace_private(&path, b"private-capture")?;
        assert_eq!(std::fs::read(&path)?, b"private-capture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }
}
