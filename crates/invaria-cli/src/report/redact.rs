use std::collections::{BTreeSet, HashSet};
use std::fmt;

use crate::config::ResolvedSecrets;
use crate::error::InvariaError;

const STANDARD_SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api-key",
];

const SET_COOKIE_ATTRIBUTES: &[&str] = &[
    "path", "domain", "expires", "max-age", "samesite", "priority",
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

    /// Scrub all known secret values (including URL-encoded variants) from an arbitrary string.
    pub fn redact_str(&self, input: &str) -> String {
        let mut out = input.to_string();
        for needle in &self.needles {
            if out.contains(&needle.raw) {
                out = out.replace(&needle.raw, &needle.placeholder);
            }
        }
        out
    }

    /// Scrub a header value; handles `Cookie`/`Set-Cookie` segments and falls back to `[REDACTED]` for sensitive headers.
    pub fn redact_header_value(&self, header_name: &str, value: &str) -> String {
        let lower = header_name.trim().to_ascii_lowercase();
        if lower == "cookie" {
            return self.redact_cookie_header(value);
        }
        if lower == "set-cookie" {
            return self.redact_set_cookie_header(value);
        }

        let scrubbed = self.redact_str(value);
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

    /// Scrub any secret material from an [`InvariaError`] while preserving its variant and exit code.
    pub fn redact_error(&self, err: InvariaError) -> InvariaError {
        match err {
            InvariaError::Config(msg) => InvariaError::Config(self.redact_str(&msg)),
            InvariaError::SafetyGate(msg) => InvariaError::SafetyGate(self.redact_str(&msg)),
            InvariaError::Trace(msg) => InvariaError::Trace(self.redact_str(&msg)),
            InvariaError::Network(msg) => InvariaError::Network(self.redact_str(&msg)),
            InvariaError::Report(msg) => InvariaError::Report(self.redact_str(&msg)),
            other => other,
        }
    }

    fn redact_cookie_header(&self, value: &str) -> String {
        value
            .split(';')
            .map(|part| {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    let scrubbed_v = self.redact_str(v);
                    if scrubbed_v != v {
                        format!("{k}={scrubbed_v}")
                    } else {
                        format!("{k}=[REDACTED]")
                    }
                } else {
                    "[REDACTED]".to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn redact_set_cookie_header(&self, value: &str) -> String {
        let mut parts = value.split(';');
        let Some(first) = parts.next() else {
            return "[REDACTED]".to_string();
        };

        let mut rendered = Vec::new();
        let first_trimmed = first.trim();
        if let Some((k, v)) = first_trimmed.split_once('=') {
            let scrubbed_v = self.redact_str(v);
            if scrubbed_v != v {
                rendered.push(format!("{k}={scrubbed_v}"));
            } else {
                rendered.push(format!("{k}=[REDACTED]"));
            }
        } else {
            rendered.push("[REDACTED]".to_string());
        }

        for attr in parts {
            let trimmed = attr.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let k_lower = k.trim().to_ascii_lowercase();
                if SET_COOKIE_ATTRIBUTES.contains(&k_lower.as_str()) {
                    rendered.push(format!("{k}={}", self.redact_str(v)));
                } else {
                    let scrubbed_v = self.redact_str(v);
                    if scrubbed_v != v {
                        rendered.push(format!("{k}={scrubbed_v}"));
                    } else {
                        rendered.push(format!("{k}=[REDACTED]"));
                    }
                }
            } else {
                rendered.push(self.redact_str(trimmed));
            }
        }

        rendered.join("; ")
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
    let mut needles: Vec<SecretNeedle> = Vec::new();
    let mut seen = HashSet::new();

    for (env_name, raw) in pairs {
        if raw.is_empty() {
            continue;
        }
        let placeholder = format!("${env_name}");

        let mut push_variant = |variant: String| {
            if !variant.is_empty() && seen.insert(variant.clone()) {
                needles.push(SecretNeedle {
                    raw: variant,
                    placeholder: placeholder.clone(),
                });
            }
        };

        push_variant(raw.to_string());

        let form_encoded: String = url::form_urlencoded::byte_serialize(raw.as_bytes()).collect();
        push_variant(form_encoded.clone());

        if form_encoded.contains('+') {
            push_variant(form_encoded.replace('+', "%20"));
        }
    }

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
    fn redactor_scrubs_url_encoded_tokens_and_error_variants() {
        let redactor = Redactor::from_pairs(&[("API_TOKEN", "a+b/c=d")]);
        let msg = "https://staging.example.com/callback?token=a%2Bb%2Fc%3Dd&ok=1";
        let scrubbed = redactor.redact_str(msg);
        assert!(!scrubbed.contains("a%2Bb%2Fc%3Dd"));
        assert!(scrubbed.contains("token=$API_TOKEN"));

        let err = InvariaError::Network(format!("request failed with bearer a+b/c=d on {msg}"));
        let scrubbed_err = redactor.redact_error(err);
        assert_eq!(scrubbed_err.exit_code_u8(), 2);
        let rendered = scrubbed_err.to_string();
        assert!(!rendered.contains("a+b/c=d"));
        assert!(!rendered.contains("a%2Bb%2Fc%3Dd"));
        assert!(rendered.contains("$API_TOKEN"));
    }

    #[test]
    fn redactor_scrubs_sensitive_headers_and_mixed_cookies() {
        let redactor = Redactor::from_pairs(&[("TOKEN_A", "known-token")]);
        let headers = vec![
            (
                "Authorization".to_string(),
                "Bearer known-token".to_string(),
            ),
            (
                "Cookie".to_string(),
                "session=known-token; csrf=secret-csrf-123".to_string(),
            ),
            (
                "Set-Cookie".to_string(),
                "sid=unknown-sid; Path=/; HttpOnly; SameSite=Lax".to_string(),
            ),
            ("X-API-Key".to_string(), "another-unknown".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];

        let scrubbed = redactor.redact_headers(&headers);
        assert_eq!(scrubbed[0].1, "Bearer $TOKEN_A");
        assert_eq!(scrubbed[1].1, "session=$TOKEN_A; csrf=[REDACTED]");
        assert_eq!(
            scrubbed[2].1,
            "sid=[REDACTED]; Path=/; HttpOnly; SameSite=Lax"
        );
        assert_eq!(scrubbed[3].1, "[REDACTED]");
        assert_eq!(scrubbed[4].1, "application/json");
    }
}
