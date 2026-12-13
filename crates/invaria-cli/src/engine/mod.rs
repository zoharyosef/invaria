pub mod client;
pub mod concurrency;
pub mod isolation;
pub mod workflow;

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Serialize;
use url::Url;

use crate::config::ResolvedSecrets;
use crate::config::model::{ActorConfig, InvariantsConfig};
use crate::error::{InvariaError, Result};
use crate::ingest::types::RecordedExchange;
use crate::report::redact::Redactor;
use client::SafeHttpClient;

/// Single security or business-logic invariant violation emitted by an engine.
#[derive(Debug, Clone, Serialize)]
pub struct Violation {
    /// Configured rule ID from `invariants.yaml`.
    pub rule_id: String,
    /// Standardized SARIF rule identifier (`INV-001`, `INV-002`, `INV-003`).
    pub sarif_rule_id: &'static str,
    /// Engine rule type (`tenant_isolation`, `workflow_order`, `idempotency_concurrency`).
    pub rule_type: &'static str,
    /// Actor under which the violation occurred.
    pub actor: String,
    /// HTTP method executed.
    pub method: String,
    /// Target path executed.
    pub path: String,
    /// Observed HTTP response status code.
    pub status: u16,
    /// Plain-English summary of the violation (already scrubbed).
    pub summary: String,
    /// Deterministic evidence snippet (already scrubbed).
    pub evidence: String,
    /// Copy-pasteable `curl` command using `$ENV_VAR` placeholders (never raw secrets).
    pub curl_repro: String,
}

/// Planned outbound request reported in `--dry-run` mode.
#[derive(Debug, Clone, Serialize)]
pub struct PlannedRequest {
    pub actor: String,
    pub method: String,
    pub url: String,
}

/// Execution summary for a single rule.
#[derive(Debug, Clone, Serialize)]
pub struct RuleRunResult {
    pub rule_id: String,
    pub rule_type: &'static str,
    pub requests_sent: usize,
    pub duration_ms: u64,
    pub planned_requests: Vec<PlannedRequest>,
    pub violations: Vec<Violation>,
}

/// Shared execution context passed to all verification engines.
pub struct EngineContext<'a> {
    pub config: &'a InvariantsConfig,
    pub base_url: Option<&'a Url>,
    pub secrets: &'a ResolvedSecrets,
    pub redactor: &'a Redactor,
    pub client: Option<&'a Arc<SafeHttpClient>>,
    pub exchanges: &'a [RecordedExchange],
    pub dry_run: bool,
    pub cli_allow_mutations: bool,
}

/// Rewrite only scheme/host/port of a recorded URL to the live target `base_url`.
pub fn rewrite_url_to_base(recorded_url: &str, base_url: &Url) -> Result<Url> {
    let parsed_recorded = Url::parse(recorded_url).map_err(|err| {
        InvariaError::Trace(format!("invalid recorded URL '{recorded_url}': {err}"))
    })?;
    let mut target = base_url.clone();
    target.set_path(parsed_recorded.path());
    target.set_query(parsed_recorded.query());
    target.set_fragment(None);
    Ok(target)
}

/// Build target URL from an explicit path/query string relative to `base_url`.
pub fn build_url_from_path(base_url: &Url, path_and_query: &str) -> Result<Url> {
    if path_and_query.starts_with("http://") || path_and_query.starts_with("https://") {
        return Url::parse(path_and_query).map_err(|err| {
            InvariaError::Config(format!("invalid override URL '{path_and_query}': {err}"))
        });
    }
    let normalized = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    base_url.join(&normalized).map_err(|err| {
        InvariaError::Config(format!(
            "failed to join path '{path_and_query}' onto base URL '{base_url}': {err}"
        ))
    })
}

/// Clone non-auth request headers and inject the specified actor's authentication header.
pub fn prepare_actor_headers(
    recorded_headers: &[(String, String)],
    actor_cfg: &ActorConfig,
    secrets: &ResolvedSecrets,
    actor_name: &str,
) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = recorded_headers
        .iter()
        .filter(|(name, _)| !should_strip_request_header(name, &actor_cfg.auth_header))
        .cloned()
        .collect();

    if !actor_cfg.unauthenticated {
        let (_, secret) = secrets.get(actor_name).ok_or_else(|| {
            InvariaError::Config(format!("missing resolved secret for actor '{actor_name}'"))
        })?;
        let prefix = actor_cfg.token_prefix.as_deref().unwrap_or("");
        out.push((
            actor_cfg.auth_header.clone(),
            format!("{prefix}{}", secret.expose()),
        ));
    }

    Ok(out)
}

fn should_strip_request_header(name: &str, actor_auth_header: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "authorization"
        || lower == "cookie"
        || lower == "host"
        || lower == "content-length"
        || lower == "transfer-encoding"
        || lower == "accept-encoding"
        || lower == "connection"
        || (!actor_auth_header.is_empty() && lower == actor_auth_header.trim().to_ascii_lowercase())
}

/// Build a redacted, copy-pasteable `curl` snippet using `$TOKEN_ENV` placeholders.
pub fn build_redacted_curl(
    method: &str,
    url: &Url,
    recorded_headers: &[(String, String)],
    body: Option<&str>,
    actor_name: &str,
    actors: &BTreeMap<String, ActorConfig>,
    redactor: &Redactor,
) -> String {
    let mut parts = vec![format!("curl -i -X {}", method.to_ascii_uppercase())];

    if let Some(actor) = actors.get(actor_name)
        && !actor.unauthenticated
        && !actor.auth_header.trim().is_empty()
    {
        let prefix = actor.token_prefix.as_deref().unwrap_or("");
        let auth_val = format!("{prefix}${}", actor.token_env);
        parts.push(format!(
            "-H \"{}\"",
            escape_double_quotes(&format!("{}: {auth_val}", actor.auth_header))
        ));
    }

    for (k, v) in recorded_headers {
        let lower = k.trim().to_ascii_lowercase();
        if lower == "authorization"
            || lower == "cookie"
            || lower == "host"
            || lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "accept-encoding"
            || lower == "connection"
        {
            continue;
        }
        if actors
            .get(actor_name)
            .is_some_and(|a| lower == a.auth_header.trim().to_ascii_lowercase())
        {
            continue;
        }
        let scrubbed_v = redactor.redact_header_value(k, v);
        parts.push(format!(
            "-H '{}'",
            escape_single_quotes(&format!("{k}: {scrubbed_v}"))
        ));
    }

    if let Some(payload) = body
        && !payload.is_empty()
    {
        let scrubbed_body = redactor.redact_str(payload);
        parts.push(format!("--data '{}'", escape_single_quotes(&scrubbed_body)));
    }

    parts.push(format!("'{}'", escape_single_quotes(url.as_str())));

    redactor.redact_str(&parts.join(" "))
}

fn escape_single_quotes(input: &str) -> String {
    input.replace('\'', "'\\''")
}

fn escape_double_quotes(input: &str) -> String {
    input.replace('"', "\\\"")
}
