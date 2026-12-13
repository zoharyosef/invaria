use std::path::Path;

use serde::Serialize;

use crate::engine::RuleRunResult;
use crate::error::{InvariaError, Result};
use crate::report::redact::Redactor;

#[derive(Serialize)]
struct JsonReport<'a> {
    version: u32,
    dry_run: bool,
    total_rules: usize,
    total_requests_sent: usize,
    total_violations: usize,
    results: &'a [RuleRunResult],
}

/// Write a machine-readable JSON verification report to disk.
pub fn write_json_report(
    out: &Path,
    results: &[RuleRunResult],
    dry_run: bool,
    redactor: &Redactor,
) -> Result<()> {
    let total_requests_sent = results.iter().map(|r| r.requests_sent).sum();
    let total_violations = results.iter().map(|r| r.violations.len()).sum();
    let report = JsonReport {
        version: 1,
        dry_run,
        total_rules: results.len(),
        total_requests_sent,
        total_violations,
        results,
    };

    let mut rendered = serde_json::to_string_pretty(&report)
        .map_err(|err| InvariaError::Report(format!("failed to serialize JSON report: {err}")))?;
    rendered = redactor.redact_str(&rendered);
    rendered.push('\n');

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| InvariaError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(out, rendered).map_err(|source| InvariaError::Io {
        path: out.to_path_buf(),
        source,
    })
}
