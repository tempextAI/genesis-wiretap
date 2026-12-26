//! Bounded reads and hashes of local files.

use super::*;

#[derive(Debug)]
pub(super) struct FileHashes {
    pub(super) bytes: u64,
    pub(super) blake3: String,
    pub(super) sha256: String,
}

pub(super) fn open_regular(path: &Path, limit: usize) -> Result<std::fs::File, String> {
    let path_metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !path_metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(format!("{} exceeds the {limit} byte limit", path.display()));
    }
    Ok(file)
}

/// Read a key file into one buffer that never grows. A growing buffer would
/// free earlier copies of the key without erasing them.
pub(super) fn read_secret(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut file = open_regular(path, limit)?;
    let mut bytes = Zeroizing::new(vec![0; limit.saturating_add(1)]);
    let mut length = 0;
    while let Some(free) = bytes.get_mut(length..).filter(|free| !free.is_empty()) {
        match file.read(free) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    if length > limit {
        return Err(format!("{} exceeds the {limit} byte limit", path.display()));
    }
    bytes.truncate(length);
    Ok(bytes)
}

pub(super) fn read_regular_text(path: &Path, limit: usize) -> Result<String, String> {
    let file = open_regular(path, limit)?;
    let mut bytes = Vec::new();
    file.take(crate::bounded_io::read_limit(limit))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{} exceeds the {limit} byte limit", path.display()));
    }
    String::from_utf8(bytes).map_err(|error| format!("{} is not UTF-8: {error}", path.display()))
}

pub(super) fn hash_file(path: &Path, operation_deadline: Instant) -> Result<FileHashes, String> {
    let deadline = operation_deadline.min(Instant::now() + HASH_TIMEOUT);
    if Instant::now() >= deadline {
        return Err(format!(
            "doctor deadline exhausted before hashing {}",
            path.display()
        ));
    }
    let mut file =
        std::fs::File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let file_size = file
        .metadata()
        .map_err(|error| format!("metadata {}: {error}", path.display()))?
        .len();
    if file_size > HASH_FILE_LIMIT {
        return Err(format!(
            "{} exceeds the {HASH_FILE_LIMIT} byte hashing limit",
            path.display()
        ));
    }
    let mut blake3 = blake3::Hasher::new();
    let mut sha256 = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(format!(
                "hashing {} exceeded {} ms",
                path.display(),
                HASH_TIMEOUT.as_millis()
            ));
        }
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        if Instant::now() >= deadline {
            return Err(format!(
                "hashing {} exceeded its bounded deadline",
                path.display()
            ));
        }
        if read == 0 {
            break;
        }
        bytes = bytes.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if bytes > HASH_FILE_LIMIT {
            return Err(format!(
                "{} grew beyond the {HASH_FILE_LIMIT} byte hashing limit",
                path.display()
            ));
        }
        blake3.update(&buffer[..read]);
        sha256.update(&buffer[..read]);
    }
    Ok(FileHashes {
        bytes,
        blake3: blake3.finalize().to_hex().to_string(),
        sha256: crate::security::hex_lower(&sha256.finalize()),
    })
}

pub(super) fn hash_evidence(path: &Path, hashes: &FileHashes) -> Vec<String> {
    vec![
        format!("binary={}", path.display()),
        format!("bytes={}", hashes.bytes),
        format!("blake3={}", hashes.blake3),
        format!("sha256={}", hashes.sha256),
    ]
}
