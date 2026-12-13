pub mod model;
pub mod schema;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use url::Url;

use crate::error::{InvariaError, Result};
use crate::guard::safety::MAX_CONCURRENCY_HARD_CAP;
use model::{InvariantsConfig, RuleConfig};

/// Wrapper for secret token values that never exposes raw material via `Debug`.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret string value.
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Expose the raw secret string for outbound auth header construction or redactor seeding.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Resolved environment secrets mapped by actor name.
#[derive(Clone, Default)]
pub struct ResolvedSecrets {
    actors: BTreeMap<String, (String, SecretString)>,
}

impl ResolvedSecrets {
    /// Insert an actor's resolved `(token_env, secret)` pair.
    pub fn insert(&mut self, actor: String, token_env: String, secret: SecretString) {
        self.actors.insert(actor, (token_env, secret));
    }

    /// Retrieve `(token_env, secret)` for a given actor name.
    pub fn get(&self, actor: &str) -> Option<(&str, &SecretString)> {
        self.actors
            .get(actor)
            .map(|(env_name, secret)| (env_name.as_str(), secret))
    }

    /// Iterate over all resolved `(token_env, raw_token)` entries.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.actors
            .iter()
            .map(|(actor, (env_name, secret))| (actor.as_str(), env_name.as_str(), secret.expose()))
    }
}

impl fmt::Debug for ResolvedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResolvedSecrets([REDACTED])")
    }
}

/// Validated `invariants.yaml` configuration paired with resolved environment state.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: InvariantsConfig,
    pub config_path: PathBuf,
    pub base_url: Option<Url>,
    pub secrets: ResolvedSecrets,
}

/// Load and validate `invariants.yaml` from disk using process environment variables.
pub fn load_from_path(path: &Path, dry_run: bool) -> Result<LoadedConfig> {
    let raw = std::fs::read_to_string(path).map_err(|source| InvariaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    load_from_str_with_env(&raw, path, dry_run, |key| std::env::var(key).ok())
}

/// Parse, validate, and resolve environment variables using an injectable lookup function.
pub fn load_from_str_with_env(
    yaml: &str,
    config_path: &Path,
    dry_run: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<LoadedConfig> {
    let config: InvariantsConfig = serde_yaml::from_str(yaml)
        .map_err(|err| InvariaError::Config(format!("failed to parse YAML: {err}")))?;

    validate_structure(&config)?;

    let base_url = resolve_base_url(&config, dry_run, &env_lookup)?;
    let secrets = resolve_secrets(&config, dry_run, &env_lookup)?;

    Ok(LoadedConfig {
        config,
        config_path: config_path.to_path_buf(),
        base_url,
        secrets,
    })
}

fn validate_structure(config: &InvariantsConfig) -> Result<()> {
    if config.version != 1 {
        return Err(InvariaError::Config(format!(
            "unsupported config version {} (expected 1)",
            config.version
        )));
    }

    if config.target.base_url_env.trim().is_empty() {
        return Err(InvariaError::Config(
            "target.base_url_env must not be empty".to_string(),
        ));
    }

    if config.target.allowed_hosts.is_empty()
        || config
            .target
            .allowed_hosts
            .iter()
            .any(|h| h.trim().is_empty())
    {
        return Err(InvariaError::Config(
            "target.allowed_hosts must contain at least one non-empty host pattern".to_string(),
        ));
    }

    if config.target.max_rps == 0 {
        return Err(InvariaError::Config(
            "target.max_rps must be greater than 0".to_string(),
        ));
    }

    if config.target.timeout_ms == 0 {
        return Err(InvariaError::Config(
            "target.timeout_ms must be greater than 0".to_string(),
        ));
    }

    let recorded_as = config.trace_source.recorded_as();
    if !config.actors.contains_key(recorded_as) {
        return Err(InvariaError::Config(format!(
            "trace_source.recorded_as references unknown actor '{recorded_as}'"
        )));
    }

    for (name, actor) in &config.actors {
        if !actor.unauthenticated {
            if actor.auth_header.trim().is_empty() {
                return Err(InvariaError::Config(format!(
                    "actor '{name}' must specify auth_header unless unauthenticated: true"
                )));
            }
            if actor.token_env.trim().is_empty() {
                return Err(InvariaError::Config(format!(
                    "actor '{name}' must specify token_env unless unauthenticated: true"
                )));
            }
        }
    }

    if config.rules.is_empty() {
        return Err(InvariaError::Config(
            "rules must contain at least one rule".to_string(),
        ));
    }

    let mut seen_rule_ids = HashSet::new();
    for rule in &config.rules {
        let id = rule.id().trim();
        if id.is_empty() {
            return Err(InvariaError::Config(
                "every rule must specify a non-empty id".to_string(),
            ));
        }
        if !seen_rule_ids.insert(id.to_string()) {
            return Err(InvariaError::Config(format!("duplicate rule id '{id}'")));
        }

        match rule {
            RuleConfig::TenantIsolation(r) => {
                ensure_actor_exists(config, &r.source_actor, id, "source_actor")?;
                if r.test_actors.is_empty() {
                    return Err(InvariaError::Config(format!(
                        "rule '{id}' must define at least one test_actor"
                    )));
                }
                for actor in &r.test_actors {
                    ensure_actor_exists(config, actor, id, "test_actors")?;
                }
                if r.methods.is_empty() {
                    return Err(InvariaError::Config(format!(
                        "rule '{id}' must specify at least one HTTP method"
                    )));
                }
            }
            RuleConfig::WorkflowOrder(r) => {
                ensure_actor_exists(config, &r.actor, id, "actor")?;
                if r.steps.is_empty() {
                    return Err(InvariaError::Config(format!(
                        "rule '{id}' must define at least one workflow step"
                    )));
                }
                let mut step_names = HashSet::new();
                for step in &r.steps {
                    let sname = step.name.trim();
                    if sname.is_empty() {
                        return Err(InvariaError::Config(format!(
                            "rule '{id}' contains a step with an empty name"
                        )));
                    }
                    if !step_names.insert(sname.to_string()) {
                        return Err(InvariaError::Config(format!(
                            "rule '{id}' contains duplicate step name '{sname}'"
                        )));
                    }
                }
                for skip in &r.skip_steps {
                    if !step_names.contains(skip) {
                        return Err(InvariaError::Config(format!(
                            "rule '{id}' skip_steps references unknown step '{skip}'"
                        )));
                    }
                }
                if r.assert.expect_status_in.is_empty() {
                    return Err(InvariaError::Config(format!(
                        "rule '{id}' assert.expect_status_in must not be empty"
                    )));
                }
            }
            RuleConfig::IdempotencyConcurrency(r) => {
                ensure_actor_exists(config, &r.actor, id, "actor")?;
                if r.concurrency == 0 || r.concurrency > MAX_CONCURRENCY_HARD_CAP {
                    return Err(InvariaError::Config(format!(
                        "rule '{id}' concurrency must be between 1 and {MAX_CONCURRENCY_HARD_CAP} (got {})",
                        r.concurrency
                    )));
                }
            }
        }
    }

    Ok(())
}

fn ensure_actor_exists(
    config: &InvariantsConfig,
    actor: &str,
    rule_id: &str,
    field: &str,
) -> Result<()> {
    if !config.actors.contains_key(actor) {
        return Err(InvariaError::Config(format!(
            "rule '{rule_id}' {field} references unknown actor '{actor}'"
        )));
    }
    Ok(())
}

fn resolve_base_url(
    config: &InvariantsConfig,
    dry_run: bool,
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<Url>> {
    let env_name = &config.target.base_url_env;
    match env_lookup(env_name) {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = Url::parse(raw.trim()).map_err(|err| {
                InvariaError::Config(format!(
                    "environment variable '{env_name}' is not a valid URL: {err}"
                ))
            })?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(InvariaError::Config(format!(
                    "base URL in '{env_name}' must use http or https scheme"
                )));
            }
            if parsed.host_str().is_none() {
                return Err(InvariaError::Config(format!(
                    "base URL in '{env_name}' is missing a host"
                )));
            }
            Ok(Some(parsed))
        }
        _ if dry_run => Ok(None),
        _ => Err(InvariaError::Config(format!(
            "missing required environment variable '{env_name}' for target.base_url_env"
        ))),
    }
}

fn resolve_secrets(
    config: &InvariantsConfig,
    dry_run: bool,
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Result<ResolvedSecrets> {
    let mut secrets = ResolvedSecrets::default();
    for (actor_name, actor_cfg) in &config.actors {
        if actor_cfg.unauthenticated {
            continue;
        }
        let env_name = &actor_cfg.token_env;
        match env_lookup(env_name) {
            Some(val) if !val.is_empty() => {
                secrets.insert(actor_name.clone(), env_name.clone(), SecretString::new(val));
            }
            _ if dry_run => {}
            _ => {
                return Err(InvariaError::Config(format!(
                    "missing required environment variable '{env_name}' for actor '{actor_name}'"
                )));
            }
        }
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn sample_yaml() -> &'static str {
        r#"
version: 1
target:
  base_url_env: INVARIA_BASE_URL
  allowed_hosts:
    - localhost
    - "*.staging.internal"
trace_source:
  type: har
  path: trace.har
  recorded_as: tenant_a
actors:
  tenant_a:
    auth_header: Authorization
    token_env: TOKEN_A
    token_prefix: "Bearer "
    canaries:
      - CANARY_A_123
  tenant_b:
    auth_header: Authorization
    token_env: TOKEN_B
    token_prefix: "Bearer "
rules:
  - id: bola-check
    type: tenant_isolation
    source_actor: tenant_a
    test_actors:
      - tenant_b
    methods:
      - GET
    ignore_paths:
      - /health
"#
    }

    #[test]
    fn loads_valid_config_and_redacts_secrets_in_debug() {
        let mut env = HashMap::new();
        env.insert("INVARIA_BASE_URL", "http://localhost:4000");
        env.insert("TOKEN_A", "super-secret-token-a");
        env.insert("TOKEN_B", "super-secret-token-b");

        let loaded =
            load_from_str_with_env(sample_yaml(), Path::new("invariants.yaml"), false, |k| {
                env.get(k).map(|v| (*v).to_string())
            })
            .expect("valid config should load");

        let debug_str = format!("{loaded:?}");
        assert!(!debug_str.contains("super-secret-token-a"));
        assert!(!debug_str.contains("super-secret-token-b"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn dry_run_allows_missing_env_vars() {
        let loaded =
            load_from_str_with_env(sample_yaml(), Path::new("invariants.yaml"), true, |_| None)
                .expect("dry run should allow missing runtime env vars");

        assert!(loaded.base_url.is_none());
    }

    #[test]
    fn rejects_missing_env_vars_when_not_dry_run() {
        let err =
            load_from_str_with_env(sample_yaml(), Path::new("invariants.yaml"), false, |_| None)
                .expect_err("non-dry-run should fail without base_url_env");
        assert!(matches!(err, InvariaError::Config(_)));
    }

    #[test]
    fn rejects_invalid_version_unknown_actor_and_empty_hosts() {
        let bad_version = sample_yaml().replace("version: 1", "version: 2");
        assert!(load_from_str_with_env(&bad_version, Path::new("x.yaml"), true, |_| None).is_err());

        let unknown_actor = sample_yaml().replace("- tenant_b", "- tenant_z");
        assert!(
            load_from_str_with_env(&unknown_actor, Path::new("x.yaml"), true, |_| None).is_err()
        );

        let empty_hosts = sample_yaml().replace(
            "allowed_hosts:\n    - localhost\n    - \"*.staging.internal\"",
            "allowed_hosts: []",
        );
        assert!(load_from_str_with_env(&empty_hosts, Path::new("x.yaml"), true, |_| None).is_err());
    }
}
