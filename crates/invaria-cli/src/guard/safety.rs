use std::net::IpAddr;
use std::num::NonZeroU32;

use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use http::Method;
use url::Url;

use crate::error::{InvariaError, Result};

/// Hard cap on synchronized concurrency bursts to prevent accidental DoS.
pub const MAX_CONCURRENCY_HARD_CAP: usize = 50;

/// Mandatory outbound HTTP safety boundary enforcing host allowlisting,
/// read-only method defaults, and rate limiting.
pub struct SafetyGate {
    allowed_hosts: Vec<String>,
    limiter: RateLimiter<NotKeyed, InMemoryState, DefaultClock>,
}

impl SafetyGate {
    /// Construct a [`SafetyGate`] from allowed host patterns and `max_rps`.
    pub fn new(allowed_hosts: Vec<String>, max_rps: u32) -> Result<Self> {
        if allowed_hosts.is_empty() || allowed_hosts.iter().any(|h| h.trim().is_empty()) {
            return Err(InvariaError::SafetyGate(
                "target.allowed_hosts must contain at least one host pattern".to_string(),
            ));
        }

        let nz = NonZeroU32::new(max_rps).ok_or_else(|| {
            InvariaError::SafetyGate("target.max_rps must be greater than 0".to_string())
        })?;
        let limiter = RateLimiter::direct(Quota::per_second(nz));

        Ok(Self {
            allowed_hosts: allowed_hosts
                .into_iter()
                .map(|h| normalize_host(&h))
                .collect(),
            limiter,
        })
    }

    /// Check whether a host matches `target.allowed_hosts`.
    pub fn host_allowed(&self, host: &str) -> bool {
        let candidate = normalize_host(host);
        if candidate.is_empty() {
            return false;
        }

        let is_ip = is_ip_literal(&candidate);

        self.allowed_hosts.iter().any(|pattern| {
            if let Some(suffix) = pattern.strip_prefix("*.") {
                if is_ip || suffix.is_empty() {
                    return false;
                }
                let expected_tail = format!(".{suffix}");
                if let Some(prefix) = candidate.strip_suffix(&expected_tail) {
                    !prefix.is_empty()
                } else {
                    false
                }
            } else {
                normalize_host(pattern) == candidate
            }
        })
    }

    /// Validate URL scheme, host allowlist, and HTTP method mutation policy without waiting.
    pub fn check_url_and_method(
        &self,
        url: &Url,
        method: &Method,
        allow_mutations: bool,
    ) -> Result<()> {
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(InvariaError::SafetyGate(format!(
                "unsupported URL scheme '{}' (only http and https are allowed)",
                url.scheme()
            )));
        }

        let host = url
            .host_str()
            .ok_or_else(|| InvariaError::SafetyGate(format!("URL '{url}' is missing a host")))?;

        if !self.host_allowed(host) {
            return Err(InvariaError::SafetyGate(format!(
                "host '{host}' is not permitted by target.allowed_hosts"
            )));
        }

        if is_unsafe_mutation_method(method) && !allow_mutations {
            return Err(InvariaError::SafetyGate(format!(
                "HTTP method {method} blocked unless allow_mutations is enabled"
            )));
        }

        Ok(())
    }

    /// Enforce safety checks and wait for steady-state rate-limiter capacity before sending.
    pub async fn check_and_wait(
        &self,
        url: &Url,
        method: &Method,
        allow_mutations: bool,
    ) -> Result<()> {
        self.check_url_and_method(url, method, allow_mutations)?;
        self.limiter.until_ready().await;
        Ok(())
    }

    /// Validate safety checks for a synchronized burst without steady-state RPS spacing,
    /// enforcing the `MAX_CONCURRENCY_HARD_CAP`.
    pub fn check_burst_allowed(
        &self,
        url: &Url,
        method: &Method,
        concurrency: usize,
        allow_mutations: bool,
    ) -> Result<()> {
        if concurrency == 0 || concurrency > MAX_CONCURRENCY_HARD_CAP {
            return Err(InvariaError::SafetyGate(format!(
                "concurrency {concurrency} exceeds safety bounds (1..={MAX_CONCURRENCY_HARD_CAP})"
            )));
        }
        self.check_url_and_method(url, method, allow_mutations)
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

fn is_unsafe_mutation_method(method: &Method) -> bool {
    matches!(*method, Method::PUT | Method::PATCH | Method::DELETE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_production_host_when_only_staging_wildcard_allowed() {
        let gate =
            SafetyGate::new(vec!["*.staging.internal".to_string()], 20).expect("valid safety gate");

        let prod_url = Url::parse("https://api.production.com/v1/orders").expect("valid url");
        let err = gate
            .check_url_and_method(&prod_url, &Method::GET, false)
            .expect_err("production host must be blocked");
        assert!(matches!(err, InvariaError::SafetyGate(_)));

        let bare_domain = Url::parse("https://staging.internal/v1/orders").expect("valid url");
        assert!(
            gate.check_url_and_method(&bare_domain, &Method::GET, false)
                .is_err()
        );

        let staging_url = Url::parse("https://api.staging.internal/v1/orders").expect("valid url");
        assert!(
            gate.check_url_and_method(&staging_url, &Method::GET, false)
                .is_ok()
        );
    }

    #[test]
    fn rejects_ip_literals_unless_explicitly_listed() {
        let gate =
            SafetyGate::new(vec!["*.staging.internal".to_string()], 20).expect("valid safety gate");
        let ip_url = Url::parse("http://127.0.0.1:4000/api/invoices").expect("valid url");
        assert!(
            gate.check_url_and_method(&ip_url, &Method::GET, false)
                .is_err()
        );

        for ipv6 in [
            "http://[::1]:4000/api/invoices",
            "http://[::ffff:127.0.0.1]:4000/api/invoices",
        ] {
            let v6_url = Url::parse(ipv6).expect("valid ipv6 url");
            assert!(
                gate.check_url_and_method(&v6_url, &Method::GET, false)
                    .is_err(),
                "wildcard allowlist must reject IPv6 literal {ipv6}"
            );
        }

        let explicit_ip_gate =
            SafetyGate::new(vec!["127.0.0.1".to_string(), "::1".to_string()], 20)
                .expect("valid safety gate");
        assert!(
            explicit_ip_gate
                .check_url_and_method(&ip_url, &Method::GET, false)
                .is_ok()
        );
        let loopback_v6 = Url::parse("http://[::1]:4000/api/invoices").expect("valid ipv6 url");
        assert!(
            explicit_ip_gate
                .check_url_and_method(&loopback_v6, &Method::GET, false)
                .is_ok()
        );
    }

    #[test]
    fn blocks_unsafe_methods_unless_allow_mutations_enabled() {
        let gate = SafetyGate::new(vec!["localhost".to_string()], 20).expect("valid safety gate");
        let url = Url::parse("http://localhost:4000/api/orders/1").expect("valid url");

        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(gate.check_url_and_method(&url, &method, false).is_err());
            assert!(gate.check_url_and_method(&url, &method, true).is_ok());
        }

        assert!(gate.check_url_and_method(&url, &Method::GET, false).is_ok());
        assert!(
            gate.check_url_and_method(&url, &Method::POST, false)
                .is_ok()
        );
    }

    #[test]
    fn burst_check_enforces_concurrency_hard_cap() {
        let gate = SafetyGate::new(vec!["localhost".to_string()], 20).expect("valid safety gate");
        let url = Url::parse("http://localhost:4000/api/coupons/redeem").expect("valid url");

        assert!(
            gate.check_burst_allowed(&url, &Method::POST, 15, false)
                .is_ok()
        );
        assert!(
            gate.check_burst_allowed(&url, &Method::POST, 51, false)
                .is_err()
        );
        assert!(
            gate.check_burst_allowed(&url, &Method::POST, 0, false)
                .is_err()
        );
    }
}
