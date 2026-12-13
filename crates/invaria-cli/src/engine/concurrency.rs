use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use http::Method;
use tokio::sync::Barrier;
use url::Url;

use crate::config::model::IdempotencyConcurrencyRule;
use crate::engine::workflow::{find_template_exchange, parse_match_spec};
use crate::engine::{
    EngineContext, PlannedRequest, RuleRunResult, Violation, build_redacted_curl,
    build_url_from_path, prepare_actor_headers, rewrite_url_to_base,
};
use crate::error::{InvariaError, Result};
use crate::guard::safety::MAX_CONCURRENCY_HARD_CAP;

/// Execute an `idempotency_concurrency` synchronized HTTP burst rule.
pub async fn run_idempotency_concurrency(
    rule: &IdempotencyConcurrencyRule,
    ctx: &EngineContext<'_>,
) -> Result<RuleRunResult> {
    let start = Instant::now();

    if rule.concurrency == 0 || rule.concurrency > MAX_CONCURRENCY_HARD_CAP {
        return Err(InvariaError::SafetyGate(format!(
            "rule '{}' concurrency {} exceeds hard cap {MAX_CONCURRENCY_HARD_CAP}",
            rule.id, rule.concurrency
        )));
    }

    let actor_cfg = ctx.config.actors.get(&rule.actor).ok_or_else(|| {
        InvariaError::Config(format!(
            "rule '{}' references unknown actor '{}'",
            rule.id, rule.actor
        ))
    })?;

    let (method_str, match_path) = parse_match_spec(&rule.match_route)?;
    let method = Method::from_bytes(method_str.as_bytes()).map_err(|err| {
        InvariaError::Config(format!(
            "rule '{}' has invalid HTTP method '{method_str}': {err}",
            rule.id
        ))
    })?;

    let template = find_template_exchange(ctx.exchanges, &rule.match_route)?;
    let allow_mutations = ctx.cli_allow_mutations || rule.allow_mutations;

    let target_url = match ctx.base_url {
        Some(base) => {
            if let Some(override_path) = &rule.path_override {
                build_url_from_path(base, override_path)?
            } else if let Some(ex) = template {
                rewrite_url_to_base(&ex.url, base)?
            } else {
                build_url_from_path(base, match_path)?
            }
        }
        None if ctx.dry_run => {
            if let Some(override_path) = &rule.path_override {
                Url::parse(&format!("http://dry-run.local{override_path}")).map_err(|err| {
                    InvariaError::Config(format!("invalid path_override '{override_path}': {err}"))
                })?
            } else if let Some(ex) = template {
                Url::parse(&ex.url).map_err(|err| {
                    InvariaError::Trace(format!("invalid recorded URL '{}': {err}", ex.url))
                })?
            } else {
                Url::parse(&format!("http://dry-run.local{match_path}")).map_err(|err| {
                    InvariaError::Config(format!("invalid match path '{match_path}': {err}"))
                })?
            }
        }
        None => {
            return Err(InvariaError::Config(
                "missing target base URL for idempotency_concurrency execution".to_string(),
            ));
        }
    };

    let request_body = if let Some(body_override) = &rule.body_override {
        Some(serde_json::to_string(body_override).map_err(|err| {
            InvariaError::Config(format!(
                "failed to serialize body_override for rule '{}': {err}",
                rule.id
            ))
        })?)
    } else {
        template.and_then(|ex| ex.request_body.clone())
    };

    let mut recorded_headers = template
        .map(|ex| ex.request_headers.clone())
        .unwrap_or_default();
    if request_body.is_some()
        && !recorded_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        recorded_headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }

    let planned_requests: Vec<PlannedRequest> = (0..rule.concurrency)
        .map(|_| PlannedRequest {
            actor: rule.actor.clone(),
            method: method_str.to_ascii_uppercase(),
            url: target_url.to_string(),
        })
        .collect();

    if ctx.dry_run {
        return Ok(RuleRunResult {
            rule_id: rule.id.clone(),
            rule_type: "idempotency_concurrency",
            requests_sent: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            planned_requests,
            violations: Vec::new(),
        });
    }

    let client = ctx.client.ok_or_else(|| {
        InvariaError::Config("missing HTTP client for non-dry-run execution".to_string())
    })?;
    let base_url = ctx.base_url.ok_or_else(|| {
        InvariaError::Config("missing target base URL for connection warm-up".to_string())
    })?;

    // Warm up the connection pool through SafetyGate before barrier synchronization.
    client.warm_up(base_url).await?;

    let headers = prepare_actor_headers(&recorded_headers, actor_cfg, ctx.secrets, &rule.actor)?;
    let barrier = Arc::new(Barrier::new(rule.concurrency));
    let mut handles = Vec::with_capacity(rule.concurrency);

    for _ in 0..rule.concurrency {
        let req = client.build_request(
            &method,
            &target_url,
            &headers,
            request_body.as_deref(),
            allow_mutations,
        )?;
        let client_ref = Arc::clone(client);
        let barrier_ref = Arc::clone(&barrier);
        let concurrency = rule.concurrency;
        handles.push(tokio::spawn(async move {
            barrier_ref.wait().await;
            client_ref
                .send_burst_request(req, concurrency, allow_mutations)
                .await
        }));
    }

    let mut statuses = Vec::with_capacity(rule.concurrency);
    for handle in handles {
        let resp = handle.await.map_err(|err| {
            InvariaError::Network(format!("concurrency worker task failed: {err}"))
        })??;
        statuses.push(resp.status);
    }

    let count_2xx = statuses
        .iter()
        .filter(|&&s| (200..=299).contains(&s))
        .count();

    let mut violations = Vec::new();
    if count_2xx > rule.assert.max_2xx_responses {
        let mut histogram: BTreeMap<u16, usize> = BTreeMap::new();
        for status in &statuses {
            *histogram.entry(*status).or_default() += 1;
        }
        let breakdown: Vec<String> = histogram
            .iter()
            .map(|(code, count)| format!("{code}x{count}"))
            .collect();

        let curl_repro = build_redacted_curl(
            &method_str.to_ascii_uppercase(),
            &target_url,
            &recorded_headers,
            request_body.as_deref(),
            &rule.actor,
            &ctx.config.actors,
            ctx.redactor,
        );

        let summary = format!(
            "Race condition / idempotency failure: {} of {} concurrent requests to {} {} returned 2xx (max allowed: {})",
            count_2xx,
            rule.concurrency,
            method_str.to_ascii_uppercase(),
            target_url.path(),
            rule.assert.max_2xx_responses
        );
        let evidence = format!("Status distribution across burst: {}", breakdown.join(", "));
        let primary_2xx = statuses
            .iter()
            .copied()
            .find(|s| (200..=299).contains(s))
            .unwrap_or(200);

        violations.push(Violation {
            rule_id: rule.id.clone(),
            sarif_rule_id: "INV-003",
            rule_type: "idempotency_concurrency",
            actor: rule.actor.clone(),
            method: method_str.to_ascii_uppercase(),
            path: target_url.path().to_string(),
            status: primary_2xx,
            summary: ctx.redactor.redact_str(&summary),
            evidence: ctx.redactor.redact_str(&evidence),
            curl_repro,
        });
    }

    Ok(RuleRunResult {
        rule_id: rule.id.clone(),
        rule_type: "idempotency_concurrency",
        requests_sent: statuses.len(),
        duration_ms: start.elapsed().as_millis() as u64,
        planned_requests,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::json;
    use tokio::sync::Mutex;

    use super::*;
    use crate::config::load_from_str_with_env;
    use crate::config::model::RuleConfig;
    use crate::engine::client::SafeHttpClient;
    use crate::guard::safety::SafetyGate;
    use crate::ingest::types::RecordedExchange;
    use crate::report::redact::Redactor;

    #[derive(Clone)]
    struct CouponState {
        atomic: bool,
        used_racy: Arc<AtomicBool>,
        used_locked: Arc<Mutex<bool>>,
    }

    async fn redeem_coupon(
        State(state): State<CouponState>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        if state.atomic {
            let mut used = state.used_locked.lock().await;
            if *used {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "coupon already redeemed" })),
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            *used = true;
            return (StatusCode::OK, Json(json!({ "redeemed": true })));
        }

        if state.used_racy.load(Ordering::SeqCst) {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "coupon already redeemed" })),
            );
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        state.used_racy.store(true, Ordering::SeqCst);
        (StatusCode::OK, Json(json!({ "redeemed": true })))
    }

    async fn spawn_coupon_mock(atomic: bool) -> Url {
        let state = CouponState {
            atomic,
            used_racy: Arc::new(AtomicBool::new(false)),
            used_locked: Arc::new(Mutex::new(false)),
        };
        let app = Router::new()
            .route("/api/coupons/redeem", post(redeem_coupon))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Url::parse(&format!("http://{addr}")).expect("url")
    }

    fn coupon_config(base_url: &Url) -> crate::config::LoadedConfig {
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
rules:
  - id: coupon-race
    type: idempotency_concurrency
    actor: tenant_a
    match: "POST /api/coupons/redeem"
    concurrency: 15
    assert:
      max_2xx_responses: 1
"#;
        let mut env = HashMap::new();
        env.insert("INVARIA_BASE_URL", base_url.as_str().to_string());
        env.insert("TOKEN_A", "token-a".to_string());
        load_from_str_with_env(yaml, Path::new("invariants.yaml"), false, |k| {
            env.get(k).cloned()
        })
        .expect("config loads")
    }

    fn coupon_exchanges() -> Vec<RecordedExchange> {
        vec![RecordedExchange {
            index: 0,
            method: "POST".into(),
            url: "https://rec.local/api/coupons/redeem".into(),
            path: "/api/coupons/redeem".into(),
            normalized_path: "/api/coupons/redeem".into(),
            query: None,
            request_headers: vec![("Content-Type".into(), "application/json".into())],
            request_body: Some(r#"{"code":"PROMO50"}"#.into()),
            response_status: 200,
            response_headers: vec![],
            response_body: Some(r#"{"redeemed":true}"#.into()),
        }]
    }

    #[tokio::test]
    async fn racy_coupon_triggers_violation_while_mutex_passes() {
        let racy_url = spawn_coupon_mock(false).await;
        let loaded_racy = coupon_config(&racy_url);
        let redactor = Redactor::from_secrets(&loaded_racy.secrets, &[]);
        let gate = Arc::new(SafetyGate::new(vec!["127.0.0.1".into()], 20).expect("gate"));
        let client = Arc::new(SafeHttpClient::new(gate, 5000).expect("client"));
        let exchanges = coupon_exchanges();

        let RuleConfig::IdempotencyConcurrency(rule) = &loaded_racy.config.rules[0] else {
            panic!("expected idempotency_concurrency");
        };

        let ctx_racy = EngineContext {
            config: &loaded_racy.config,
            base_url: loaded_racy.base_url.as_ref(),
            secrets: &loaded_racy.secrets,
            redactor: &redactor,
            client: Some(&client),
            exchanges: &exchanges,
            dry_run: false,
            cli_allow_mutations: false,
        };
        let res_racy = run_idempotency_concurrency(rule, &ctx_racy)
            .await
            .expect("runs");
        assert_eq!(res_racy.requests_sent, 15);
        assert_eq!(res_racy.violations.len(), 1);
        assert_eq!(res_racy.violations[0].sarif_rule_id, "INV-003");
        assert!(res_racy.violations[0].curl_repro.contains("$TOKEN_A"));

        let safe_url = spawn_coupon_mock(true).await;
        let loaded_safe = coupon_config(&safe_url);
        let ctx_safe = EngineContext {
            config: &loaded_safe.config,
            base_url: loaded_safe.base_url.as_ref(),
            secrets: &loaded_safe.secrets,
            redactor: &redactor,
            client: Some(&client),
            exchanges: &exchanges,
            dry_run: false,
            cli_allow_mutations: false,
        };
        let res_safe = run_idempotency_concurrency(rule, &ctx_safe)
            .await
            .expect("runs");
        assert_eq!(res_safe.requests_sent, 15);
        assert!(res_safe.violations.is_empty());
    }
}
