//! Check construction, the summary and the text form.

use super::*;

pub(super) fn build_report(checks: Vec<DoctorCheck>) -> DoctorReport {
    let summary = DoctorSummary {
        total: checks.len(),
        passed: count_status(&checks, DoctorStatus::Pass),
        warnings: count_status(&checks, DoctorStatus::Warning),
        failed: count_status(&checks, DoctorStatus::Fail),
        skipped: count_status(&checks, DoctorStatus::Skipped),
        required_failed: checks
            .iter()
            .filter(|check| check.required && check.status == DoctorStatus::Fail)
            .count(),
    };
    let status = if summary.required_failed > 0 {
        DoctorStatus::Fail
    } else if summary.failed > 0 || summary.warnings > 0 || summary.skipped > 0 {
        DoctorStatus::Warning
    } else {
        DoctorStatus::Pass
    };
    DoctorReport {
        schema: DOCTOR_SCHEMA.to_string(),
        service: SERVICE_ID.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        status,
        summary,
        checks,
    }
}

pub(super) fn count_status(checks: &[DoctorCheck], status: DoctorStatus) -> usize {
    checks.iter().filter(|check| check.status == status).count()
}

pub(super) fn check(
    id: &str,
    category: &str,
    required: bool,
    status: DoctorStatus,
    message: &str,
    evidence: Vec<String>,
    remediation: Option<&str>,
) -> DoctorCheck {
    DoctorCheck {
        id: bounded_text(id),
        category: bounded_text(category),
        required,
        status,
        message: bounded_text(message),
        evidence: evidence
            .into_iter()
            .take(MAX_EVIDENCE_LINES)
            .map(bounded_text)
            .collect(),
        remediation: remediation.map(bounded_text),
    }
}

pub(super) fn bounded_text(value: impl AsRef<str>) -> String {
    value
        .as_ref()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(MAX_FIELD_CHARS)
        .collect()
}

/// Render the typed report without consulting configuration or rerunning checks.
pub fn render_human(report: &DoctorReport) -> String {
    let mut output = format!(
        "Genesis Wiretap Doctor\nstatus: {}\nchecks: {} pass, {} warning, {} fail, {} skipped\n",
        report.status.as_str(),
        report.summary.passed,
        report.summary.warnings,
        report.summary.failed,
        report.summary.skipped
    );
    for check in &report.checks {
        output.push('[');
        output.push_str(&check.status.as_str().to_ascii_uppercase());
        output.push_str("] ");
        output.push_str(&check.id);
        output.push_str(": ");
        output.push_str(&check.message);
        output.push('\n');
        for evidence in &check.evidence {
            output.push_str("  evidence: ");
            output.push_str(evidence);
            output.push('\n');
        }
        if let Some(remediation) = &check.remediation {
            output.push_str("  remediation: ");
            output.push_str(remediation);
            output.push('\n');
        }
    }
    output
}
