use std::collections::BTreeSet;
use std::fmt;

use crate::config::ResolvedSecrets;

const STANDARD_SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api-key",
];

#[derive(Clone)]
struct SecretNeedle {
    raw: String,
    placeholder: String,
}

/// Scrubs resolved secret tokens and sensitive HTTP headers from logs, errors, curl snippets, and reports.
#[derive(Clone)]
pub struct Redactor {
    needles: Vec<SecretNeedle>,
    sensitive_headers: BTreeSet<String>,
}

impl Redactor {
    /// Construct a `Redactor` from resolved actor secrets and standard sensitive header names.
    pub fn from_secrets(secrets: &ResolvedSecrets, extra_sensitive_headers: &[String]) -> Self {
        let needles = build_needles(secrets.entries().map(|(_, env_name, raw)| (env_name, raw)));

        let mut sensitive_headers: BTreeSet<String> = STANDARD_SENSITIVE_HEADERS
            .iter()
            .map(|h| (*h).to_string())
            .collect();
        for header in extra_sensitive_headers {
            let normalized = header.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                sensitive_headers.insert(normalized);
            }
        }

        Self {
            needles,
            sensitive_headers,
        }
    }

    /// Construct a `Redactor` directly from `(env_var_name, raw_token)` pairs.
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let needles = build_needles(pairs.iter().copied());

        let sensitive_headers = STANDARD_SENSITIVE_HEADERS
            .iter()
            .map(|h| (*h).to_string())
            .collect();

        Self {
            needles,
            sensitive_headers,
        }
    }

    /// Scrub all known secret values from an arbitrary string.
    pub fn redact_str(&self, input: &str) -> String {
        let mut out = input.to_string();
        for needle in &self.needles {
            if out.contains(&needle.raw) {
                out = out.replace(&needle.raw, &needle.placeholder);
            }
        }
        out
    }

    /// Scrub a header value; if the header name is sensitive and no exact needle matched, mask it.
    pub fn redact_header_value(&self, header_name: &str, value: &str) -> String {
        let scrubbed = self.redact_str(value);
        let lower = header_name.trim().to_ascii_lowercase();
        if self.sensitive_headers.contains(&lower) && scrubbed == value {
            "[REDACTED]".to_string()
        } else {
            scrubbed
        }
    }

    /// Return a scrubbed copy of `(header_name, value)` pairs.
    pub fn redact_headers(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .map(|(k, v)| (k.clone(), self.redact_header_value(k, v)))
            .collect()
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("pattern_count", &self.needles.len())
            .field("sensitive_headers", &self.sensitive_headers)
            .finish()
    }
}

fn build_needles<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<SecretNeedle> {
    let mut needles: Vec<SecretNeedle> = pairs
        .into_iter()
        .filter(|(_, raw)| !raw.is_empty())
        .map(|(env_name, raw)| SecretNeedle {
            raw: raw.to_string(),
            placeholder: format!("${env_name}"),
        })
        .collect();
    // Replace longest secrets first so shorter substrings cannot leave partial fragments.
    needles.sort_by_key(|n| std::cmp::Reverse(n.raw.len()));
    needles
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretString;

    #[test]
    fn redactor_never_leaks_tokens_in_debug_or_strings() {
        let mut secrets = ResolvedSecrets::default();
        secrets.insert(
            "tenant_b".to_string(),
            "TEST_TOKEN_TENANT_B".to_string(),
            SecretString::new("eyJhbGciOiJIUzI1NiJ9.supersecretpayload".to_string()),
        );

        let redactor = Redactor::from_secrets(&secrets, &[]);
        let redactor_dbg = format!("{redactor:?}");
        assert!(!redactor_dbg.contains("supersecretpayload"));

        let raw_curl = "curl -H \"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecretpayload\" http://localhost:4000/api/invoices/1";
        let scrubbed = redactor.redact_str(raw_curl);
        assert!(!scrubbed.contains("supersecretpayload"));
        assert!(scrubbed.contains("Bearer $TEST_TOKEN_TENANT_B"));
    }

    #[test]
    fn redactor_scrubs_sensitive_headers_even_when_unmatched() {
        let redactor = Redactor::from_pairs(&[("TOKEN_A", "known-token")]);
        let headers = vec![
            (
                "Authorization".to_string(),
                "Bearer known-token".to_string(),
            ),
            ("Set-Cookie".to_string(), "session=unknown-val".to_string()),
            ("X-API-Key".to_string(), "another-unknown".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];

        let scrubbed = redactor.redact_headers(&headers);
        assert_eq!(scrubbed[0].1, "Bearer $TOKEN_A");
        assert_eq!(scrubbed[1].1, "[REDACTED]");
        assert_eq!(scrubbed[2].1, "[REDACTED]");
        assert_eq!(scrubbed[3].1, "application/json");
    }
}
