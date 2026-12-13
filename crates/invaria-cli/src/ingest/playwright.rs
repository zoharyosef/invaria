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
        let candidates = if sha1.starts_with("resources/") {
            vec![sha1.to_string()]
        } else {
            vec![format!("resources/{sha1}"), sha1.to_string()]
        };

        for resource_path in candidates {
            match archive.by_name(&resource_path) {
                Ok(mut blob) => {
                    let mut bytes = Vec::new();
                    blob.read_to_end(&mut bytes).map_err(|err| {
                        InvariaError::Trace(format!(
                            "failed to read blob '{resource_path}' from trace.zip: {err}"
                        ))
                    })?;
                    return Ok(Some(bytes));
                }
                Err(zip::result::ZipError::FileNotFound) => continue,
                Err(err) => {
                    return Err(InvariaError::Trace(format!(
                        "failed to access '{resource_path}' in trace.zip: {err}"
                    )));
                }
            }
        }
        Ok(None)
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::ingest::graph::EntityIndex;
    use crate::ingest::har::parse_har_str;

    #[test]
    fn decodes_gzip_and_base64_playwright_resource_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("trace.zip");

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"order_id":"ord-gz-777","notes":"ok"}"#)
            .expect("write gz");
        let gz_bytes = gz.finish().expect("finish gz");

        let b64_payload = STANDARD.encode(br#"{"invoice_id":"inv-b64-888"}"#);

        let ndjson = concat!(
            r#"{"type":"resource-snapshot","snapshot":{"request":{"method":"GET","url":"https://staging.internal/api/orders/ord-gz-777","headers":[]},"response":{"status":200,"headers":[],"content":{"_sha1":"sha1_gz","mimeType":"application/json"}}}}"#,
            "\n",
            r#"{"type":"resource-snapshot","snapshot":{"request":{"method":"GET","url":"https://staging.internal/api/invoices/inv-b64-888","headers":[]},"response":{"status":200,"headers":[],"content":{"_sha1":"sha1_b64","encoding":"base64","mimeType":"application/json"}}}}"#,
            "\n"
        );

        let file = File::create(&zip_path).expect("create zip");
        let mut writer = ZipWriter::new(file);
        writer
            .start_file("trace.network", SimpleFileOptions::default())
            .expect("start network");
        writer.write_all(ndjson.as_bytes()).expect("write network");

        writer
            .start_file("resources/sha1_gz", SimpleFileOptions::default())
            .expect("start gz");
        writer.write_all(&gz_bytes).expect("write gz blob");

        writer
            .start_file("resources/sha1_b64", SimpleFileOptions::default())
            .expect("start b64");
        writer
            .write_all(b64_payload.as_bytes())
            .expect("write b64 blob");
        writer.finish().expect("finish zip");

        let normalizer = RouteNormalizer::new().expect("normalizer");
        let exchanges = parse_playwright_zip(&zip_path, None, &normalizer).expect("parse zip");
        assert_eq!(exchanges.len(), 2);
        assert_eq!(
            exchanges[0].response_body.as_deref(),
            Some(r#"{"order_id":"ord-gz-777","notes":"ok"}"#)
        );
        assert_eq!(
            exchanges[1].response_body.as_deref(),
            Some(r#"{"invoice_id":"inv-b64-888"}"#)
        );

        let graph = EntityIndex::from_exchanges(&exchanges, &normalizer);
        assert!(graph.get("ord-gz-777").is_some());
        assert!(graph.get("inv-b64-888").is_some());
    }

    #[test]
    fn decodes_base64_encoded_har_response_body() {
        let b64 = STANDARD.encode(br#"{"id":"inv-123"}"#);
        let har = format!(
            r#"{{"log":{{"version":"1.2","entries":[{{"request":{{"method":"GET","url":"https://staging.internal/api/invoices/inv-123","headers":[]}},"response":{{"status":200,"headers":[],"content":{{"text":"{b64}","encoding":"base64"}}}}}}]}}}}"#
        );
        let normalizer = RouteNormalizer::new().expect("normalizer");
        let exchanges = parse_har_str(&har, None, &normalizer).expect("parse har");
        assert_eq!(
            exchanges[0].response_body.as_deref(),
            Some(r#"{"id":"inv-123"}"#)
        );
    }
}
