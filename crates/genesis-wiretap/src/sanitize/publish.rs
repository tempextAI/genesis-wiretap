//! Safe destinations, temporary files and the receipt.

use super::*;

pub(super) static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(super) struct TemporaryFile {
    pub(super) path: PathBuf,
    pub(super) active: bool,
}

impl TemporaryFile {
    pub(super) fn cleanup(&mut self, mut diagnostics: impl Write) {
        if !self.active {
            return;
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => self.active = false,
            // The name is already gone. A retry could remove a replacement.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.active = false,
            Err(error) => {
                // Leave the guard armed for Drop. A broken stderr must not panic during unwinding.
                writeln!(
                    diagnostics,
                    "wiretap: remove sanitizer temporary file: {}",
                    error.kind()
                )
                .unwrap_or(());
            }
        }
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        self.cleanup(std::io::stderr());
    }
}

pub(super) fn sync_capture(mut output_writer: BufWriter<File>) -> Result<(), SanitizeError> {
    output_writer
        .flush()
        .map_err(|error| SanitizeError::Operation(format!("flush sanitized capture: {error}")))?;
    let output_file = output_writer.into_inner().map_err(|error| {
        SanitizeError::Operation(format!("finish sanitized capture: {}", error.error()))
    })?;
    output_file
        .sync_all()
        .map_err(|error| SanitizeError::Operation(format!("sync sanitized capture: {error}")))
}

pub(super) fn verified_receipt(
    source_path: &Path,
    capture: CaptureSummary,
    policy: SanitizePolicyIdentity,
    counters: Counters,
) -> Result<SanitizeReceipt, SanitizeError> {
    let reverified = hash_regular_file(
        source_path,
        MAX_SOURCE_BYTES,
        counters.deadline,
        &counters.cancellation,
        "capture",
    )?;
    if capture.source != reverified {
        return Err(SanitizeError::Operation(
            "source capture changed during sanitization".to_string(),
        ));
    }
    let events = SanitizeEventSummary {
        read: capture.events.read,
        written: capture.events.written,
        truncated_bodies: capture.events.truncated_bodies,
        failed_exchanges: capture.events.failed_exchanges,
    };
    let mut receipt = SanitizeReceipt {
        schema: SANITIZE_RECEIPT_SCHEMA.to_string(),
        receipt_id: String::new(),
        sanitizer_version: env!("CARGO_PKG_VERSION").to_string(),
        capture_format: capture.format.as_str().to_string(),
        placeholder_scheme: PLACEHOLDER_SCHEME.to_string(),
        policy,
        source: SanitizeSourceDigest {
            digest: capture.source,
            reverified_unchanged: true,
        },
        output: capture.output,
        events,
        redactions: counters.into_summary(),
        assurance: SanitizeAssurance {
            scope: ASSURANCE_SCOPE.to_string(),
            signature: "none".to_string(),
        },
    };
    receipt.receipt_id = receipt_id(&receipt)?;
    Ok(receipt)
}

pub(super) fn write_receipt(
    receipt_path: &Path,
    receipt: &SanitizeReceipt,
    literals: &[Rule],
    deadline: Instant,
    cancellation: &SanitizeCancellation,
) -> Result<TemporaryFile, SanitizeError> {
    let mut receipt_bytes = serde_json::to_vec(receipt)
        .map_err(|error| SanitizeError::Operation(format!("serialize receipt: {error}")))?;
    receipt_bytes.push(b'\n');
    ensure_no_forbidden_literals(&receipt_bytes, literals, deadline, cancellation)?;
    let (mut receipt_file, receipt_temporary) = create_temporary(receipt_path)?;
    receipt_file
        .write_all(&receipt_bytes)
        .and_then(|()| receipt_file.sync_all())
        .map_err(|error| SanitizeError::Operation(format!("write receipt: {error}")))?;
    drop(receipt_file);
    Ok(receipt_temporary)
}

pub(super) fn validate_path(name: &str, value: &str) -> Result<(), SanitizeError> {
    if value.is_empty() {
        return Err(SanitizeError::InvalidArgument(format!(
            "{name} must not be empty"
        )));
    }
    if value.len() > MAX_PATH_BYTES {
        return Err(SanitizeError::InvalidArgument(format!(
            "{name} exceeds the {MAX_PATH_BYTES} byte limit"
        )));
    }
    Ok(())
}

pub(super) fn default_receipt_path(output: &Path) -> PathBuf {
    let mut value: OsString = output.as_os_str().to_owned();
    value.push(".receipt.json");
    PathBuf::from(value)
}

pub(super) fn validate_destinations(
    source: &Path,
    output: &Path,
    receipt: &Path,
) -> Result<(PathBuf, PathBuf), SanitizeError> {
    let output = normalize_destination("output", output)?;
    let receipt = normalize_destination("receipt", receipt)?;
    if output == receipt {
        return Err(SanitizeError::InvalidArgument(
            "output and receipt must be different paths".to_string(),
        ));
    }
    let source = std::fs::canonicalize(source).ok();
    for (label, destination) in [("output", &output), ("receipt", &receipt)] {
        match std::fs::symlink_metadata(destination) {
            Ok(_) => {
                return Err(SanitizeError::Operation(format!(
                    "{label} destination already exists"
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SanitizeError::Operation(format!(
                    "inspect {label} destination: {error}"
                )));
            }
        }
        if source.as_ref().is_some_and(|source| destination == source) {
            return Err(SanitizeError::InvalidArgument(format!(
                "{label} must not alias the source capture"
            )));
        }
    }
    Ok((output, receipt))
}

pub(super) fn normalize_destination(
    label: &str,
    destination: &Path,
) -> Result<PathBuf, SanitizeError> {
    let name = destination
        .file_name()
        .ok_or_else(|| SanitizeError::InvalidArgument(format!("{label} must name a file")))?;
    let parent = std::fs::canonicalize(parent_directory(destination))
        .map_err(|error| SanitizeError::Operation(format!("resolve {label} parent: {error}")))?;
    Ok(parent.join(name))
}

pub(super) fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn open_regular_readonly(
    path: &Path,
    limit: u64,
    label: &str,
) -> Result<File, SanitizeError> {
    let path_metadata = std::fs::symlink_metadata(path)
        .map_err(|error| SanitizeError::Operation(format!("open {label}: {error}")))?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        return Err(SanitizeError::Operation(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    if path_metadata.len() > limit {
        return Err(SanitizeError::Operation(format!(
            "{label} exceeds the {limit} byte limit"
        )));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| SanitizeError::Operation(format!("open {label}: {error}")))?;
    let metadata = file
        .metadata()
        .map_err(|error| SanitizeError::Operation(format!("inspect {label}: {error}")))?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(SanitizeError::Operation(format!(
            "{label} must be a bounded regular file"
        )));
    }
    Ok(file)
}

pub(super) fn create_temporary(target: &Path) -> Result<(File, TemporaryFile), SanitizeError> {
    let parent = parent_directory(target);
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".wiretap-sanitize-{}-{sequence}.tmp",
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&temporary)
        .map_err(|error| SanitizeError::Operation(format!("create temporary artifact: {error}")))?;
    Ok((
        file,
        TemporaryFile {
            path: temporary,
            active: true,
        },
    ))
}

pub(super) fn publish_temporary(
    temporary: &mut TemporaryFile,
    target: &Path,
) -> Result<(), SanitizeError> {
    std::fs::hard_link(&temporary.path, target)
        .map_err(|error| SanitizeError::Operation(format!("publish artifact: {error}")))?;
    temporary.cleanup(std::io::stderr());
    Ok(())
}

pub(super) fn hash_regular_file(
    path: &Path,
    limit: u64,
    deadline: Instant,
    cancellation: &SanitizeCancellation,
    label: &str,
) -> Result<SanitizeDigest, SanitizeError> {
    let mut file = open_regular_readonly(path, limit, label)?;
    let mut state = HashState::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        check_deadline(deadline, cancellation)?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| SanitizeError::Operation(format!("rehash {label}: {error}")))?;
        if read == 0 {
            break;
        }
        state.update(&buffer[..read])?;
        if state.bytes > limit {
            return Err(SanitizeError::Operation(format!(
                "{label} exceeds the {limit} byte limit"
            )));
        }
    }
    Ok(state.finish())
}

pub(super) fn receipt_id(receipt: &SanitizeReceipt) -> Result<String, SanitizeError> {
    let mut receipt = serde_json::to_value(receipt).map_err(|error| {
        SanitizeError::Operation(format!("serialize receipt identity: {error}"))
    })?;
    let object = receipt
        .as_object_mut()
        .ok_or_else(|| SanitizeError::Operation("receipt identity is not an object".to_string()))?;
    object.remove("receipt_id");
    let identity = serde_json::to_vec(&serde_json::json!({
        "domain": "ai.tempext.wiretap.sanitize-receipt-id/v1",
        "receipt": receipt
    }))
    .map_err(|error| SanitizeError::Operation(format!("serialize receipt identity: {error}")))?;
    Ok(blake3::hash(&identity).to_hex().to_string())
}
