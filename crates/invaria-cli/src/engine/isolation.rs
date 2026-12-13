use std::collections::HashSet;
use std::time::Instant;

use http::Method;
use url::Url;

use crate::config::model::TenantIsolationRule;
use crate::engine::{
    EngineContext, PlannedRequest, RuleRunResult, Violation, build_redacted_curl,
    prepare_actor_headers, rewrite_url_to_base,
};
use crate::error::{InvariaError, Result};
use crate::ingest::graph::compile_ignore_globs;
use crate::ingest::types::RecordedExchange;
use crate::oracle::canary::{CanaryLocation, CanaryOracle};

/// Execute a `tenant_isolation` (BOLA/IDOR) rule against candidate recorded exchanges.
pub async fn run_tenant_isolation(
    rule: &TenantIsolationRule,
    ctx: &EngineContext<'_>,
) -> Result<RuleRunResult> {
    let start = Instant::now();
    let ignore_globs = compile_ignore_globs(&rule.ignore_paths)?;

    let source_actor = ctx.config.actors.get(&rule.source_actor).ok_or_else(|| {
        InvariaError::Config(format!(
            "rule '{}' references unknown source_actor '{}'",
            rule.id, rule.source_actor
        ))
    })?;
    let oracle = CanaryOracle::new(&source_actor.canaries)?;

    let candidates = select_candidate_exchanges(ctx.exchanges, &rule.methods, &ignore_globs);
    let allow_mutations = ctx.cli_allow_mutations || rule.allow_mutations;

    let mut planned_requests = Vec::new();
    let mut violations = Vec::new();
    let mut requests_sent = 0usize;

    for exchange in candidates {
        let method = Method::from_bytes(exchange.method.as_bytes()).map_err(|err| {
            InvariaError::Trace(format!("invalid HTTP method '{}': {err}", exchange.method))
        })?;

        let target_url = match ctx.base_url {
            Some(base) => rewrite_url_to_base(&exchange.url, base)?,
            None if ctx.dry_run => Url::parse(&exchange.url).map_err(|err| {
                InvariaError::Trace(format!("invalid recorded URL '{}': {err}", exchange.url))
            })?,
            None => {
                return Err(InvariaError::Config(
                    "missing target base URL for tenant_isolation execution".to_string(),
                ));
            }
        };

        for test_actor_name in &rule.test_actors {
            planned_requests.push(PlannedRequest {
                actor: test_actor_name.clone(),
                method: exchange.method.clone(),
                url: target_url.to_string(),
            });

            if ctx.dry_run {
                continue;
            }

            let client = ctx.client.ok_or_else(|| {
                InvariaError::Config("missing HTTP client for non-dry-run execution".to_string())
            })?;
            let test_actor_cfg = ctx.config.actors.get(test_actor_name).ok_or_else(|| {
                InvariaError::Config(format!(
                    "rule '{}' references unknown test_actor '{test_actor_name}'",
                    rule.id
                ))
            })?;

            let headers = prepare_actor_headers(
                &exchange.request_headers,
                test_actor_cfg,
                ctx.secrets,
                test_actor_name,
            )?;

            let response = client
                .send(
                    &method,
                    &target_url,
                    &headers,
                    exchange.request_body.as_deref(),
                    allow_mutations,
                )
                .await?;
            requests_sent += 1;

            let canary_matches = oracle.scan_response(&response.headers, &response.body);
            let canary_triggered = rule.assert.forbid_source_canaries && !canary_matches.is_empty();
            let status_2xx_triggered =
                rule.assert.forbid_status_2xx && (200..=299).contains(&response.status);

            if canary_triggered || status_2xx_triggered {
                let curl_repro = build_redacted_curl(
                    &exchange.method,
                    &target_url,
                    &exchange.request_headers,
                    exchange.request_body.as_deref(),
                    test_actor_name,
                    &ctx.config.actors,
                    ctx.redactor,
                );

                let (summary, evidence) = if let Some(first_match) = canary_matches.first() {
                    let loc_desc = match &first_match.location {
                        CanaryLocation::Body => "response body".to_string(),
                        CanaryLocation::Header(h) => format!("response header '{h}'"),
                    };
                    (
                        format!(
                            "Tenant leak: actor '{test_actor_name}' received canary '{}' from {} {} (HTTP {})",
                            first_match.canary, exchange.method, exchange.path, response.status
                        ),
                        format!(
                            "Matched canary '{}' in {loc_desc} at byte offset {} (status {})",
                            first_match.canary, first_match.byte_offset, response.status
                        ),
                    )
                } else {
                    (
                        format!(
                            "Unexpected 2xx access: actor '{test_actor_name}' received HTTP {} from {} {}",
                            response.status, exchange.method, exchange.path
                        ),
                        format!(
                            "forbid_status_2xx triggered with HTTP {} on {} {}",
                            response.status, exchange.method, exchange.path
                        ),
                    )
                };

                violations.push(Violation {
                    rule_id: rule.id.clone(),
                    sarif_rule_id: "INV-001",
                    rule_type: "tenant_isolation",
                    actor: test_actor_name.clone(),
                    method: exchange.method.clone(),
                    path: exchange.path.clone(),
                    status: response.status,
                    summary: ctx.redactor.redact_str(&summary),
                    evidence: ctx.redactor.redact_str(&evidence),
                    curl_repro,
                });
            }
        }
    }

    Ok(RuleRunResult {
        rule_id: rule.id.clone(),
        rule_type: "tenant_isolation",
        requests_sent,
        duration_ms: start.elapsed().as_millis() as u64,
        planned_requests,
        violations,
    })
}

fn select_candidate_exchanges<'a>(
    exchanges: &'a [RecordedExchange],
    methods: &[String],
    ignore_globs: &globset::GlobSet,
) -> Vec<&'a RecordedExchange> {
    let mut seen = HashSet::new();
    let mut selected = Vec::new();

    for ex in exchanges {
        if !methods.iter().any(|m| m.eq_ignore_ascii_case(&ex.method)) {
            continue;
        }
        if ignore_globs.is_match(&ex.path) || ignore_globs.is_match(&ex.normalized_path) {
            continue;
        }
        let path_and_query = match &ex.query {
            Some(q) => format!("{}?{q}", ex.path),
            None => ex.path.clone(),
        };
        let dedup_key = (
            ex.method.to_ascii_uppercase(),
            path_and_query,
            ex.request_body.clone(),
        );
        if seen.insert(dedup_key) {
            selected.push(ex);
        }
    }

    selected
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Arc;

    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;

    use super::*;
    use crate::config::load_from_str_with_env;
    use crate::config::model::RuleConfig;
    use crate::engine::client::SafeHttpClient;
    use crate::guard::safety::SafetyGate;
    use crate::report::redact::Redactor;

    #[derive(Clone)]
    struct MockState {
        leak_invoice: bool,
    }

    async fn get_invoice(
        State(state): State<MockState>,
        headers: HeaderMap,
        AxumPath(id): AxumPath<String>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !auth.starts_with("Bearer ") {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            );
        }

        if id == "inv-101" && auth == "Bearer token-b" && !state.leak_invoice {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "forbidden"})));
        }

        (
            StatusCode::OK,
            Json(json!({"id": id, "notes": "CANARY_TENANT_A_9941"})),
        )
    }

    async fn get_public_status() -> (StatusCode, Json<serde_json::Value>) {
        (StatusCode::OK, Json(json!({"status": "healthy"})))
    }

    async fn spawn_mock(leak_invoice: bool) -> Url {
        let app = Router::new()
            .route("/api/invoices/{id}", get(get_invoice))
            .route("/api/public/status", get(get_public_status))
            .with_state(MockState { leak_invoice });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Url::parse(&format!("http://{addr}")).expect("valid mock url")
    }

    fn make_config(base_url: &Url) -> crate::config::LoadedConfig {
        let yaml = r#"
version: 1
target:
  base_url_env: INVARIA_BASE_URL
  allowed_hosts:
    - 127.0.0.1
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
      - CANARY_TENANT_A_9941
  tenant_b:
    auth_header: Authorization
    token_env: TOKEN_B
    token_prefix: "Bearer "
rules:
  - id: bola-invoices
    type: tenant_isolation
    source_actor: tenant_a
    test_actors:
      - tenant_b
    methods:
      - GET
"#;
        let mut env = HashMap::new();
        env.insert("INVARIA_BASE_URL", base_url.as_str().to_string());
        env.insert("TOKEN_A", "token-a".to_string());
        env.insert("TOKEN_B", "token-b".to_string());
        load_from_str_with_env(yaml, Path::new("invariants.yaml"), false, |k| {
            env.get(k).cloned()
        })
        .expect("config loads")
    }

    fn sample_exchanges() -> Vec<RecordedExchange> {
        vec![
            RecordedExchange {
                index: 0,
                method: "GET".into(),
                url: "https://recorded.example/api/invoices/inv-101".into(),
                path: "/api/invoices/inv-101".into(),
                normalized_path: "/api/invoices/inv-101".into(),
                query: None,
                request_headers: vec![("Authorization".into(), "Bearer token-a".into())],
                request_body: None,
                response_status: 200,
                response_headers: vec![],
                response_body: Some(r#"{"id":"inv-101","notes":"CANARY_TENANT_A_9941"}"#.into()),
            },
            RecordedExchange {
                index: 1,
                method: "GET".into(),
                url: "https://recorded.example/api/public/status".into(),
                path: "/api/public/status".into(),
                normalized_path: "/api/public/status".into(),
                query: None,
                request_headers: vec![],
                request_body: None,
                response_status: 200,
                response_headers: vec![],
                response_body: Some(r#"{"status":"healthy"}"#.into()),
            },
        ]
    }

    #[tokio::test]
    async fn leaked_canary_in_200_produces_violation_without_token_leakage() {
        let base_url = spawn_mock(true).await;
        let loaded = make_config(&base_url);
        let redactor = Redactor::from_secrets(&loaded.secrets, &[]);
        let gate = Arc::new(
            SafetyGate::new(loaded.config.target.allowed_hosts.clone(), 50).expect("gate"),
        );
        let client = Arc::new(SafeHttpClient::new(gate, 2000).expect("client"));
        let exchanges = sample_exchanges();

        let RuleConfig::TenantIsolation(rule) = &loaded.config.rules[0] else {
            panic!("expected tenant_isolation rule");
        };

        let ctx = EngineContext {
            config: &loaded.config,
            base_url: loaded.base_url.as_ref(),
            secrets: &loaded.secrets,
            redactor: &redactor,
            client: Some(&client),
            exchanges: &exchanges,
            dry_run: false,
            cli_allow_mutations: false,
        };

        let res = run_tenant_isolation(rule, &ctx)
            .await
            .expect("run succeeds");
        assert_eq!(res.requests_sent, 2);
        assert_eq!(res.violations.len(), 1);
        assert_eq!(res.violations[0].sarif_rule_id, "INV-001");
        assert_eq!(res.violations[0].path, "/api/invoices/inv-101");
        assert!(res.violations[0].curl_repro.contains("$TOKEN_B"));
        assert!(!res.violations[0].curl_repro.contains("token-b"));
    }

    #[tokio::test]
    async fn public_200_without_canary_and_403_produce_zero_violations() {
        let base_url = spawn_mock(false).await;
        let loaded = make_config(&base_url);
        let redactor = Redactor::from_secrets(&loaded.secrets, &[]);
        let gate = Arc::new(
            SafetyGate::new(loaded.config.target.allowed_hosts.clone(), 50).expect("gate"),
        );
        let client = Arc::new(SafeHttpClient::new(gate, 2000).expect("client"));
        let exchanges = sample_exchanges();

        let RuleConfig::TenantIsolation(rule) = &loaded.config.rules[0] else {
            panic!("expected tenant_isolation rule");
        };

        let ctx = EngineContext {
            config: &loaded.config,
            base_url: loaded.base_url.as_ref(),
            secrets: &loaded.secrets,
            redactor: &redactor,
            client: Some(&client),
            exchanges: &exchanges,
            dry_run: false,
            cli_allow_mutations: false,
        };

        let res = run_tenant_isolation(rule, &ctx)
            .await
            .expect("run succeeds");
        assert_eq!(res.requests_sent, 2);
        assert!(res.violations.is_empty());
    }
}
