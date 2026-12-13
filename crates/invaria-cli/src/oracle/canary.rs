use aho_corasick::AhoCorasick;

use crate::error::{InvariaError, Result};

/// Location where a canary string was detected in an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryLocation {
    Body,
    Header(String),
}

/// Deterministic match emitted by [`CanaryOracle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryMatch {
    pub canary: String,
    pub location: CanaryLocation,
    pub byte_offset: usize,
}

/// Zero-false-positive multi-pattern matcher built from `source_actor.canaries`.
pub struct CanaryOracle {
    canaries: Vec<String>,
    matcher: Option<AhoCorasick>,
}

impl CanaryOracle {
    /// Compile an Aho-Corasick automaton for the given canary strings.
    pub fn new(canaries: &[String]) -> Result<Self> {
        let filtered: Vec<String> = canaries
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();

        if filtered.is_empty() {
            return Ok(Self {
                canaries: Vec::new(),
                matcher: None,
            });
        }

        let matcher = AhoCorasick::new(&filtered).map_err(|err| {
            InvariaError::Config(format!("failed to compile canary oracle: {err}"))
        })?;

        Ok(Self {
            canaries: filtered,
            matcher: Some(matcher),
        })
    }

    /// Scan response headers and body for exact canary matches.
    pub fn scan_response(&self, headers: &[(String, String)], body: &str) -> Vec<CanaryMatch> {
        let Some(matcher) = &self.matcher else {
            return Vec::new();
        };

        let mut matches = Vec::new();

        for (name, value) in headers {
            for m in matcher.find_iter(value) {
                matches.push(CanaryMatch {
                    canary: self.canaries[m.pattern().as_usize()].clone(),
                    location: CanaryLocation::Header(name.clone()),
                    byte_offset: m.start(),
                });
            }
        }

        for m in matcher.find_iter(body) {
            matches.push(CanaryMatch {
                canary: self.canaries[m.pattern().as_usize()].clone(),
                location: CanaryLocation::Body,
                byte_offset: m.start(),
            });
        }

        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_canary_in_body_and_headers_with_byte_offset() {
        let oracle = CanaryOracle::new(&[
            "CANARY_TENANT_A_9941".to_string(),
            "CANARY_SECOND".to_string(),
        ])
        .expect("oracle builds");

        let headers = vec![("X-Leak".to_string(), "prefix-CANARY_SECOND".to_string())];
        let body = r#"{"notes":"secret CANARY_TENANT_A_9941 leaked"}"#;

        let matches = oracle.scan_response(&headers, body);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].canary, "CANARY_SECOND");
        assert_eq!(matches[0].location, CanaryLocation::Header("X-Leak".into()));
        assert_eq!(matches[0].byte_offset, 7);

        assert_eq!(matches[1].canary, "CANARY_TENANT_A_9941");
        assert_eq!(matches[1].location, CanaryLocation::Body);
        assert_eq!(matches[1].byte_offset, 17);
    }

    #[test]
    fn empty_canary_list_never_matches() {
        let oracle = CanaryOracle::new(&[]).expect("empty oracle builds");
        assert!(oracle.scan_response(&[], r#"{"ok":true}"#).is_empty());
    }
}
