//! Companion executables and their bounded probes.

use super::*;

pub(super) struct DependencyOutcome {
    pub(super) check: DoctorCheck,
}




pub(super) fn check_dependency(spec: &DependencySpec, deadline: Instant) -> DependencyOutcome {
    let binary = match resolve_executable(&spec.program) {
        Ok(path) => path,
        Err(error) => {
            return DependencyOutcome {
                check: check(
                    spec.id,
                    "dependency",
                    true,
                    DoctorStatus::Fail,
                    &format!("{} executable is unavailable", spec.label),
                    vec![error],
                    Some(spec.remediation),
                ),
            };
        }
    };

    let capture = match remaining_timeout(deadline, VERSION_TIMEOUT).and_then(|timeout| {
        run_bounded(
            &binary,
            &[OsString::from("--version")],
            timeout,
            PROCESS_OUTPUT_LIMIT,
        )
    }) {
        Ok(capture) => capture,
        Err(error) => {
            return DependencyOutcome {
                check: check(
                    spec.id,
                    "dependency",
                    true,
                    DoctorStatus::Fail,
                    &format!("{} version probe failed", spec.label),
                    vec![error],
                    Some(spec.remediation),
                ),
            };
        }
    };
    if !capture.status.success() {
        return DependencyOutcome {
            check: check(
                spec.id,
                "dependency",
                true,
                DoctorStatus::Fail,
                &format!("{} version probe exited unsuccessfully", spec.label),
                vec![format!("exit={:?}", capture.status.code())],
                Some(spec.remediation),
            ),
        };
    }
    let version = first_output_line(&capture);
    if version.is_empty() {
        return DependencyOutcome {
            check: check(
                spec.id,
                "dependency",
                true,
                DoctorStatus::Fail,
                &format!("{} returned no version text", spec.label),
                Vec::new(),
                Some(spec.remediation),
            ),
        };
    }
    let hashes = match hash_file(&binary, deadline) {
        Ok(hashes) => hashes,
        Err(error) => {
            return DependencyOutcome {
                check: check(
                    spec.id,
                    "dependency",
                    true,
                    DoctorStatus::Fail,
                    &format!("{} executable could not be hashed", spec.label),
                    vec![error],
                    Some(spec.remediation),
                ),
            };
        }
    };
    let mut evidence = vec![format!("version={version}")];
    evidence.extend(hash_evidence(&binary, &hashes));
    DependencyOutcome {
        check: check(
            spec.id,
            "dependency",
            true,
            DoctorStatus::Pass,
            &format!("{} is executable, versioned, and hashed", spec.label),
            evidence,
            None,
        ),
    }
}

pub(super) fn resolve_executable(program: &OsStr) -> Result<PathBuf, String> {
    let path = std::env::var_os("PATH");
    resolve_executable_with_path(program, path.as_deref())
}

pub(super) fn resolve_executable_with_path(
    program: &OsStr,
    search_path: Option<&OsStr>,
) -> Result<PathBuf, String> {
    let program_path = Path::new(program);
    if program_path.is_absolute()
        || program_path
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty())
    {
        return executable_file(program_path);
    }
    if let Some(path) = search_path {
        for directory in std::env::split_paths(path) {
            if !directory.is_absolute() {
                continue;
            }
            let candidate = directory.join(program_path);
            if let Ok(path) = executable_file(&candidate) {
                return Ok(path);
            }
        }
    }
    Err(format!(
        "{} was not found as a regular file on PATH",
        program.to_string_lossy()
    ))
}

pub(super) fn executable_file(path: &Path) -> Result<PathBuf, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))
}


pub(super) fn run_bounded(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    output_limit: usize,
) -> Result<ProcessCapture, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    if let Some(path) = std::env::var_os("PATH") {
        let absolute_directories = std::env::split_paths(&path)
            .filter(|directory| directory.is_absolute())
            .collect::<Vec<_>>();
        if let Ok(path) = std::env::join_paths(absolute_directories)
            && !path.is_empty()
        {
            command.env("PATH", path);
        }
    }
    let slot =
        child_io::reserve().map_err(|error| format!("probe {}: {error}", program.display()))?;
    let child = command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", program.display()))?;
    child_io::capture(child, slot, None, output_limit, timeout).map_err(|failure| {
        let reason = if failure.timed_out {
            format!("timed out after {} ms", timeout.as_millis())
        } else {
            "probe failed".to_string()
        };
        format!(
            "{} {reason} (child_reaped={}): {}",
            program.display(),
            failure.child_reaped,
            failure.detail.trim_start_matches("; ")
        )
    })
}

pub(super) fn first_output_line(capture: &ProcessCapture) -> String {
    [&capture.stdout, &capture.stderr]
        .into_iter()
        .map(|bytes| String::from_utf8_lossy(bytes))
        .find_map(|text| {
            text.lines()
                .take(PROCESS_OUTPUT_LIMIT)
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(bounded_text)
        })
        .unwrap_or_default()
}
