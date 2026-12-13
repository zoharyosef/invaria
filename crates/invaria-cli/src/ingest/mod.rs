pub mod graph;
pub mod har;
pub mod playwright;
pub mod types;

use std::path::{Path, PathBuf};

use crate::config::model::TraceSource;
use crate::error::{InvariaError, Result};
use graph::RouteNormalizer;
use types::RecordedExchange;

/// Resolve a potentially relative trace path against the directory containing `invariants.yaml`.
pub fn resolve_trace_path(trace_path: &Path, config_path: &Path) -> PathBuf {
    if trace_path.is_absolute() {
        return trace_path.to_path_buf();
    }
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(trace_path),
        _ => trace_path.to_path_buf(),
    }
}

/// Ingest recorded exchanges from a configured [`TraceSource`].
pub fn ingest_trace(
    source: &TraceSource,
    config_path: &Path,
    target_host: Option<&str>,
) -> Result<Vec<RecordedExchange>> {
    let normalizer = RouteNormalizer::new()?;
    let resolved = resolve_trace_path(source.path(), config_path);
    match source {
        TraceSource::Har { .. } => har::parse_har_file(&resolved, target_host, &normalizer),
        TraceSource::PlaywrightZip { .. } => {
            playwright::parse_playwright_zip(&resolved, target_host, &normalizer)
        }
    }
}

/// Auto-detect trace format by extension (`.har` or `.zip`) and ingest exchanges.
pub fn ingest_trace_path(path: &Path, target_host: Option<&str>) -> Result<Vec<RecordedExchange>> {
    let normalizer = RouteNormalizer::new()?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "har" => har::parse_har_file(path, target_host, &normalizer),
        "zip" => playwright::parse_playwright_zip(path, target_host, &normalizer),
        _ => Err(InvariaError::Trace(format!(
            "unsupported trace extension for '{}' (expected .har or .zip)",
            path.display()
        ))),
    }
}
