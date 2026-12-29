//! Capture export and import CLI commands (`export` and `import`).

use super::*;

pub(super) fn validate_export_flags(flags: &Flags) -> Result<(), String> {
    let _ = genesis_wiretap::export::ExportFormat::parse(flags.require("format")?)?;
    if let Some(expr) = flags.get("filter") {
        let _ = genesis_wiretap::inspect::FilterExpr::parse_strict(expr)?;
    }
    for name in ["log", "out"] {
        if let Some(path) = flags.get(name) {
            if path.is_empty() {
                return Err(format!("--{name} must not be empty"));
            }
            if path.len() > 4096 {
                return Err(format!("--{name} exceeds the 4096 byte limit"));
            }
        }
    }
    let _ = flags.require("log")?;
    Ok(())
}

pub(super) fn validate_import_flags(flags: &Flags) -> Result<(), String> {
    flags.validate_paths(
        "import",
        CliMode::Import.allowed_flags().unwrap_or_default(),
        &["in", "format", "out"],
    )?;
    let _ = genesis_wiretap::export::ImportFormat::parse(flags.require("format")?)?;
    Ok(())
}

pub(super) fn run_export(flags: Flags) -> Result<(), String> {
    use std::io::{IsTerminal, Write};

    use genesis_wiretap::export::{ExportFormat, ExportOptions, export_capture_bytes};
    use genesis_wiretap::inspect::FilterExpr;

    validate_export_flags(&flags)?;
    let log_path = flags.require("log")?.to_string();
    let format = ExportFormat::parse(flags.require("format")?)?;
    let out_path = flags.get("out").map(str::to_string);
    if format.is_binary() && out_path.is_none() && std::io::stdout().is_terminal() {
        return Err(format!(
            "refusing to write binary {} output to an interactive terminal; pass --out FILE",
            format.as_str()
        ));
    }
    let filter = flags
        .get("filter")
        .map(FilterExpr::parse_strict)
        .transpose()?;

    let bytes = export_capture_bytes(&ExportOptions {
        log_path,
        format,
        out_path: out_path.clone(),
        filter,
    })?;
    match out_path {
        Some(path) => {
            println!(
                "{}",
                serde_json::json!({
                    "format": format.as_str(),
                    "out": path,
                    "bytes": bytes.len(),
                })
            );
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&bytes)
                .and_then(|()| stdout.flush())
                .map_err(|error| format!("write {} export to stdout: {error}", format.as_str()))?;
        }
    }
    Ok(())
}

pub(super) fn run_import(flags: Flags) -> Result<(), String> {
    use genesis_wiretap::export::{ImportFormat, import_har};

    validate_import_flags(&flags)?;
    let format = ImportFormat::parse(flags.require("format")?)?;
    let summary = match format {
        ImportFormat::Har => import_har(flags.require("in")?, flags.require("out")?)?,
    };
    println!("{}", serde_json::json!(summary));
    Ok(())
}
