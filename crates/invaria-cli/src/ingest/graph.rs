use std::collections::{BTreeMap, BTreeSet};

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde_json::Value;

use crate::error::{InvariaError, Result};
use crate::ingest::types::RecordedExchange;

/// Normalizes dynamic URL path segments into deterministic route templates.
pub struct RouteNormalizer {
    uuid_segment: Regex,
    ulid_segment: Regex,
    numeric_segment: Regex,
    uuid_anywhere: Regex,
}

impl RouteNormalizer {
    /// Compile route-normalization regular expressions.
    pub fn new() -> Result<Self> {
        let uuid_segment =
            Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                .map_err(|err| {
                    InvariaError::Trace(format!("failed to compile uuid regex: {err}"))
                })?;

        let ulid_segment = Regex::new(r"^[0-9A-HJKMNP-TV-Z]{26}$")
            .map_err(|err| InvariaError::Trace(format!("failed to compile ulid regex: {err}")))?;

        let numeric_segment = Regex::new(r"^\d+$").map_err(|err| {
            InvariaError::Trace(format!("failed to compile numeric regex: {err}"))
        })?;

        let uuid_anywhere =
            Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                .map_err(|err| {
                    InvariaError::Trace(format!("failed to compile entity uuid regex: {err}"))
                })?;

        Ok(Self {
            uuid_segment,
            ulid_segment,
            numeric_segment,
            uuid_anywhere,
        })
    }

    /// Normalize path segments containing UUIDs, ULIDs, or integer IDs.
    pub fn normalize_path(&self, path: &str) -> String {
        if path == "/" || path.is_empty() {
            return "/".to_string();
        }

        let leading_slash = path.starts_with('/');
        let mut normalized_segments = Vec::new();

        for seg in path.split('/').filter(|s| !s.is_empty()) {
            if self.uuid_segment.is_match(seg) {
                normalized_segments.push("{uuid}".to_string());
            } else if self.ulid_segment.is_match(seg) {
                normalized_segments.push("{ulid}".to_string());
            } else if self.numeric_segment.is_match(seg) {
                normalized_segments.push("{id}".to_string());
            } else {
                normalized_segments.push(seg.to_string());
            }
        }

        let joined = normalized_segments.join("/");
        if leading_slash {
            format!("/{joined}")
        } else {
            joined
        }
    }

    /// Check whether a string looks like a UUID.
    pub fn is_uuid(&self, value: &str) -> bool {
        self.uuid_anywhere.is_match(value)
    }
}

/// Producer-to-consumer tracking for an extracted entity identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityOccurrence {
    /// Extracted identifier value.
    pub value: String,
    /// JSON field name where the entity was observed (e.g. `order_id`).
    pub field: String,
    /// Index of the exchange that produced this entity in its response.
    pub producer_index: usize,
    /// Indices of downstream exchanges that reference this entity in their request.
    pub consumer_indices: Vec<usize>,
}

/// Graph of entity identifiers extracted from recorded responses and correlated with requests.
#[derive(Debug, Default, Clone)]
pub struct EntityIndex {
    entries: BTreeMap<String, Vec<EntityOccurrence>>,
}

impl EntityIndex {
    /// Build an [`EntityIndex`] from recorded exchanges.
    pub fn from_exchanges(exchanges: &[RecordedExchange], normalizer: &RouteNormalizer) -> Self {
        let mut entries: BTreeMap<String, Vec<EntityOccurrence>> = BTreeMap::new();

        for exchange in exchanges {
            let Some(body) = &exchange.response_body else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<Value>(body) else {
                continue;
            };

            let mut extracted = Vec::new();
            collect_json_entities(&json, normalizer, &mut extracted);

            let mut seen_values = BTreeSet::new();
            for (field, value) in extracted {
                if !seen_values.insert((field.clone(), value.clone())) {
                    continue;
                }
                let consumer_indices: Vec<usize> = exchanges
                    .iter()
                    .filter(|candidate| candidate.index > exchange.index)
                    .filter(|candidate| exchange_references_value(candidate, &value))
                    .map(|candidate| candidate.index)
                    .collect();

                entries
                    .entry(value.clone())
                    .or_default()
                    .push(EntityOccurrence {
                        value,
                        field,
                        producer_index: exchange.index,
                        consumer_indices,
                    });
            }
        }

        Self { entries }
    }

    /// Look up all occurrences of an extracted entity value.
    pub fn get(&self, value: &str) -> Option<&[EntityOccurrence]> {
        self.entries.get(value).map(Vec::as_slice)
    }

    /// Return all extracted entity values in deterministic sorted order.
    pub fn all_values(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }
}

fn exchange_references_value(exchange: &RecordedExchange, value: &str) -> bool {
    if exchange.url.contains(value) {
        return true;
    }
    if let Some(body) = &exchange.request_body
        && body.contains(value)
    {
        return true;
    }
    false
}

fn is_entity_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "id"
        || lower == "uuid"
        || lower.ends_with("_id")
        || lower.ends_with("id") && lower.len() > 2
}

fn collect_json_entities(
    value: &Value,
    normalizer: &RouteNormalizer,
    out: &mut Vec<(String, String)>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                match v {
                    Value::String(s) if !s.is_empty() => {
                        if is_entity_key(k) || normalizer.is_uuid(s) {
                            out.push((k.clone(), s.clone()));
                        }
                    }
                    Value::Number(n) => {
                        if is_entity_key(k) {
                            out.push((k.clone(), n.to_string()));
                        }
                    }
                    Value::Array(_) | Value::Object(_) => {
                        collect_json_entities(v, normalizer, out);
                    }
                    _ => {}
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_entities(item, normalizer, out);
            }
        }
        _ => {}
    }
}

/// Compile `ignore_paths` globs into a [`GlobSet`].
pub fn compile_ignore_globs(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|err| {
            InvariaError::Config(format!("invalid ignore_paths glob '{pattern}': {err}"))
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| InvariaError::Config(format!("failed to build ignore_paths globset: {err}")))
}

/// Parse a `"METHOD /path"` route specification and test whether `exchange` matches it.
pub fn route_matches(exchange: &RecordedExchange, match_spec: &str) -> Result<bool> {
    let mut parts = match_spec.split_whitespace();
    let method = parts.next().ok_or_else(|| {
        InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': missing method"
        ))
    })?;
    let path_pattern = parts.next().ok_or_else(|| {
        InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': missing path"
        ))
    })?;
    if parts.next().is_some() {
        return Err(InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': unexpected extra tokens"
        )));
    }

    if !exchange.method.eq_ignore_ascii_case(method) {
        return Ok(false);
    }

    Ok(path_matches(&exchange.path, path_pattern)
        || path_matches(&exchange.normalized_path, path_pattern))
}

/// Match a concrete path against a template pattern supporting `{param}` placeholders.
pub fn path_matches(actual: &str, pattern: &str) -> bool {
    if actual == pattern {
        return true;
    }

    let actual_segs: Vec<&str> = actual.split('/').filter(|s| !s.is_empty()).collect();
    let pattern_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();

    if actual_segs.len() != pattern_segs.len() {
        return false;
    }

    actual_segs
        .iter()
        .zip(pattern_segs.iter())
        .all(|(a, p)| (p.starts_with('{') && p.ends_with('}') && !a.is_empty()) || a == p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_uuid_ulid_and_numeric_segments() {
        let normalizer = RouteNormalizer::new().expect("normalizer compiles");
        assert_eq!(
            normalizer.normalize_path("/api/invoices/550e8400-e29b-41d4-a716-446655440000"),
            "/api/invoices/{uuid}"
        );
        assert_eq!(
            normalizer.normalize_path("/api/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV/items/42"),
            "/api/orders/{ulid}/items/{id}"
        );
    }

    #[test]
    fn extracts_nested_order_id_and_maps_consumers() {
        let normalizer = RouteNormalizer::new().expect("normalizer compiles");
        let exchanges = vec![
            RecordedExchange {
                index: 0,
                method: "POST".into(),
                url: "http://localhost:4000/api/orders".into(),
                path: "/api/orders".into(),
                normalized_path: "/api/orders".into(),
                query: None,
                request_headers: vec![],
                request_body: Some(r#"{"item":"pro"}"#.into()),
                response_status: 201,
                response_headers: vec![],
                response_body: Some(r#"{"data":{"order":{"order_id":"ord-9981"}}}"#.into()),
            },
            RecordedExchange {
                index: 1,
                method: "POST".into(),
                url: "http://localhost:4000/api/orders/ord-9981/fulfill".into(),
                path: "/api/orders/ord-9981/fulfill".into(),
                normalized_path: "/api/orders/ord-9981/fulfill".into(),
                query: None,
                request_headers: vec![],
                request_body: None,
                response_status: 200,
                response_headers: vec![],
                response_body: None,
            },
        ];

        let graph = EntityIndex::from_exchanges(&exchanges, &normalizer);
        let occs = graph.get("ord-9981").expect("order_id should be extracted");
        assert_eq!(occs[0].field, "order_id");
        assert_eq!(occs[0].producer_index, 0);
        assert_eq!(occs[0].consumer_indices, vec![1]);
    }
}
