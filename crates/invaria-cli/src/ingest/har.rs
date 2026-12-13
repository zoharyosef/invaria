use std::io::Read;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use serde::Deserialize;
use url::Url;

use crate::error::{InvariaError, Result};
use crate::ingest::graph::RouteNormalizer;
use crate::ingest::types::RecordedExchange;

const STATIC_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf",
    ".eot", ".ico", ".map", ".webp",
];

#[derive(Debug, Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Debug, Deserialize)]
struct HarLog {
    #[serde(default)]
    entries: Vec<HarEntry>,
}

/// Shared HAR 1.2 entry model also mirrored by Playwright `resource-snapshot` records.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarEntry {
    pub request: HarRequest,
    pub response: HarResponse,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HarHeader>,
    #[serde(default)]
    pub post_data: Option<HarPostData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<HarHeader>,
    #[serde(default)]
    pub content: Option<HarContent>,
}

#[derive(Debug, Deserialize)]
pub struct HarHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarPostData {
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarContent {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(rename = "_sha1", default)]
    pub sha1: Option<String>,
}

/// Parse a HAR 1.2 file into normalized [`RecordedExchange`] records.
pub fn parse_har_file(
    path: &Path,
    target_host: Option<&str>,
    normalizer: &RouteNormalizer,
) -> Result<Vec<RecordedExchange>> {
    let raw = std::fs::read_to_string(path).map_err(|source| InvariaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_har_str(&raw, target_host, normalizer)
}

/// Parse HAR 1.2 JSON text into normalized [`RecordedExchange`] records.
pub fn parse_har_str(
    json: &str,
    target_host: Option<&str>,
    normalizer: &RouteNormalizer,
) -> Result<Vec<RecordedExchange>> {
    let root: HarRoot = serde_json::from_str(json)
        .map_err(|err| InvariaError::Trace(format!("failed to parse HAR JSON: {err}")))?;
    convert_har_entries(root.log.entries, target_host, normalizer, |_| Ok(None))
}

/// Shared conversion pipeline used by both HAR and Playwright parsers so their output is identical.
pub fn convert_har_entries(
    entries: Vec<HarEntry>,
    target_host: Option<&str>,
    normalizer: &RouteNormalizer,
    mut blob_loader: impl FnMut(&str) -> Result<Option<Vec<u8>>>,
) -> Result<Vec<RecordedExchange>> {
    let mut exchanges = Vec::new();
    let normalized_target_host = target_host.map(|h| h.trim().to_ascii_lowercase());

    for entry in entries {
        let method = entry.request.method.trim().to_ascii_uppercase();
        if method.is_empty() || method == "OPTIONS" {
            continue;
        }

        let Ok(parsed_url) = Url::parse(&entry.request.url) else {
            continue;
        };

        if parsed_url.scheme() != "http" && parsed_url.scheme() != "https" {
            continue;
        }

        let Some(host) = parsed_url.host_str() else {
            continue;
        };

        if let Some(expected_host) = &normalized_target_host {
            if !host.eq_ignore_ascii_case(expected_host) {
                continue;
            }
        } else if is_telemetry_noise(&parsed_url, entry.response.content.as_ref()) {
            continue;
        }

        let path = parsed_url.path().to_string();
        if is_static_asset_path(&path) {
            continue;
        }

        let normalized_path = normalizer.normalize_path(&path);
        let query = parsed_url.query().map(str::to_string);

        let request_headers = entry
            .request
            .headers
            .into_iter()
            .filter(|h| !h.name.starts_with(':'))
            .map(|h| (h.name, h.value))
            .collect();

        let response_headers = entry
            .response
            .headers
            .into_iter()
            .filter(|h| !h.name.starts_with(':'))
            .map(|h| (h.name, h.value))
            .collect();

        let request_body = entry
            .request
            .post_data
            .and_then(|pd| pd.text)
            .filter(|t| !t.is_empty());

        let response_body = extract_response_body(entry.response.content, &mut blob_loader)?;

        exchanges.push(RecordedExchange {
            index: exchanges.len(),
            method,
            url: entry.request.url,
            path,
            normalized_path,
            query,
            request_headers,
            request_body,
            response_status: entry.response.status,
            response_headers,
            response_body,
        });
    }

    Ok(exchanges)
}

fn extract_response_body(
    content: Option<HarContent>,
    blob_loader: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>>,
) -> Result<Option<String>> {
    let Some(content) = content else {
        return Ok(None);
    };

    let is_base64 = content
        .encoding
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("base64"));

    let raw_bytes: Option<Vec<u8>> = if let Some(text) = content.text
        && !text.is_empty()
    {
        if is_base64 {
            match STANDARD.decode(text.trim()) {
                Ok(bytes) => Some(bytes),
                Err(_) => return Ok(Some(text)),
            }
        } else {
            Some(text.into_bytes())
        }
    } else if let Some(sha1) = content.sha1
        && let Some(bytes) = blob_loader(&sha1)?
    {
        if is_base64 {
            let trimmed = String::from_utf8_lossy(&bytes);
            match STANDARD.decode(trimmed.trim()) {
                Ok(decoded) => Some(decoded),
                Err(_) => Some(bytes),
            }
        } else {
            Some(bytes)
        }
    } else {
        None
    };

    let Some(bytes) = raw_bytes else {
        return Ok(None);
    };

    let final_bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = GzDecoder::new(bytes.as_slice());
        let mut decompressed = Vec::new();
        if decoder.read_to_end(&mut decompressed).is_ok() {
            decompressed
        } else {
            bytes
        }
    } else {
        bytes
    };

    Ok(Some(String::from_utf8_lossy(&final_bytes).into_owned()))
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    STATIC_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

fn is_telemetry_noise(url: &Url, content: Option<&HarContent>) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let lower_host = host.to_ascii_lowercase();
    let known_telemetry = lower_host.contains("google-analytics.com")
        || lower_host.contains("googletagmanager.com")
        || lower_host.contains("sentry.io")
        || lower_host.contains("segment.io")
        || lower_host.contains("mixpanel.com");

    if !known_telemetry {
        return false;
    }

    let is_json_or_html = content
        .and_then(|c| c.mime_type.as_deref())
        .is_some_and(|m| m.contains("json") || m.contains("html"));

    !is_json_or_html
}
