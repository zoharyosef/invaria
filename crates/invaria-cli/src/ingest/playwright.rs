use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use zip::ZipArchive;

use crate::error::{InvariaError, Result};
use crate::ingest::graph::RouteNormalizer;
use crate::ingest::har::{HarEntry, convert_har_entries};
use crate::ingest::types::RecordedExchange;

#[derive(Debug, Deserialize)]
struct TraceRecord {
    #[serde(rename = "type")]
    record_type: String,
    #[serde(default)]
    snapshot: Option<HarEntry>,
}

/// Parse a Playwright `trace.zip` archive into normalized [`RecordedExchange`] records.
pub fn parse_playwright_zip(
    path: &Path,
    target_host: Option<&str>,
    normalizer: &RouteNormalizer,
) -> Result<Vec<RecordedExchange>> {
    let file = File::open(path).map_err(|source| InvariaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut archive = ZipArchive::new(file)
        .map_err(|err| InvariaError::Trace(format!("failed to open trace.zip: {err}")))?;

    let network_entry_names: Vec<String> = (0..archive.len())
        .filter_map(|idx| {
            let entry = archive.by_index(idx).ok()?;
            let name = entry.name().to_string();
            if name.ends_with(".network") {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    if network_entry_names.is_empty() {
        return Err(InvariaError::Trace(
            "Playwright trace.zip does not contain any *.network entry".to_string(),
        ));
    }

    let mut har_entries = Vec::new();
    for entry_name in network_entry_names {
        let mut entry = archive.by_name(&entry_name).map_err(|err| {
            InvariaError::Trace(format!("failed to read '{entry_name}' in trace.zip: {err}"))
        })?;
        let mut ndjson = String::new();
        entry.read_to_string(&mut ndjson).map_err(|err| {
            InvariaError::Trace(format!("failed to decode '{entry_name}' as UTF-8: {err}"))
        })?;

        for (line_idx, line) in ndjson.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: TraceRecord = serde_json::from_str(trimmed).map_err(|err| {
                InvariaError::Trace(format!(
                    "invalid NDJSON at {entry_name}:{}: {err}",
                    line_idx + 1
                ))
            })?;
            if record.record_type == "resource-snapshot"
                && let Some(snapshot) = record.snapshot
            {
                har_entries.push(snapshot);
            }
        }
    }

    convert_har_entries(har_entries, target_host, normalizer, |sha1| {
        let resource_path = format!("resources/{sha1}");
        match archive.by_name(&resource_path) {
            Ok(mut blob) => {
                let mut bytes = Vec::new();
                blob.read_to_end(&mut bytes).map_err(|err| {
                    InvariaError::Trace(format!(
                        "failed to read blob '{resource_path}' from trace.zip: {err}"
                    ))
                })?;
                Ok(Some(bytes))
            }
            Err(zip::result::ZipError::FileNotFound) => Ok(None),
            Err(err) => Err(InvariaError::Trace(format!(
                "failed to access '{resource_path}' in trace.zip: {err}"
            ))),
        }
    })
}
