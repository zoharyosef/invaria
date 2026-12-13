use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use http::Method;
use serde_json::Value;
use url::Url;

use crate::config::model::WorkflowOrderRule;
use crate::engine::{
    EngineContext, PlannedRequest, RuleRunResult, Violation, build_redacted_curl,
    build_url_from_path, prepare_actor_headers, rewrite_url_to_base,
};
use crate::error::{InvariaError, Result};
use crate::ingest::graph::route_matches;
use crate::ingest::types::RecordedExchange;

/// Execute a `workflow_order` step-skipping rule.
pub async fn run_workflow_order(
    rule: &WorkflowOrderRule,
    ctx: &EngineContext<'_>,
) -> Result<RuleRunResult> {
    let start = Instant::now();
    let skip_set: HashSet<&str> = rule.skip_steps.iter().map(String::as_str).collect();
    let actor_cfg = ctx.config.actors.get(&rule.actor).ok_or_else(|| {
        InvariaError::Config(format!(
            "rule '{}' references unknown actor '{}'",
            rule.id, rule.actor
        ))
    })?;

    let allow_mutations = ctx.cli_allow_mutations || rule.allow_mutations;
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut planned_requests = Vec::new();
    let mut trace_events: Vec<String> = Vec::new();
    let mut requests_sent = 0usize;

    struct ExecutedStep {
        name: String,
        method: String,
        path: String,
        status: u16,
        url: Url,
        headers: Vec<(String, String)>,
        body: Option<String>,
    }

    let mut last_executed: Option<ExecutedStep> = None;

    for step in &rule.steps {
        if skip_set.contains(step.name.as_str()) {
            trace_events.push(format!("SKIPPED:{}", step.name));
            continue;
        }

        let (method_str, match_path) = parse_match_spec(&step.match_route)?;
        let method = Method::from_bytes(method_str.as_bytes()).map_err(|err| {
            InvariaError::Config(format!(
                "rule '{}' step '{}' has invalid HTTP method '{method_str}': {err}",
                rule.id, step.name
            ))
        })?;

        let template = find_template_exchange(ctx.exchanges, &step.match_route)?;

        let raw_path_and_query = if let Some(override_path) = &step.path_override {
            substitute_vars_str(override_path, &vars)
        } else if match_path.contains('{') && vars_present_for_template(match_path, &vars) {
            let sub = substitute_vars_str(match_path, &vars);
            match template.and_then(|ex| ex.query.as_deref()) {
                Some(q) => format!("{sub}?{}", substitute_vars_str(q, &vars)),
                None => sub,
            }
        } else if let Some(ex) = template {
            let base_path = substitute_vars_str(&ex.path, &vars);
            match ex.query.as_deref() {
                Some(q) => format!("{base_path}?{}", substitute_vars_str(q, &vars)),
                None => base_path,
            }
        } else {
            return Err(InvariaError::Trace(format!(
                "rule '{}' step '{}' ({}) matched no exchange in trace and has no path_override",
                rule.id, step.name, step.match_route
            )));
        };

        let target_url = match ctx.base_url {
            Some(base) => build_url_from_path(base, &raw_path_and_query)?,
            None if ctx.dry_run => match template {
                Some(ex) => {
                    let placeholder = Url::parse(&ex.url).map_err(|err| {
                        InvariaError::Trace(format!("invalid recorded URL '{}': {err}", ex.url))
                    })?;
                    rewrite_url_to_base(
                        &format!(
                            "{}://{}{}",
                            placeholder.scheme(),
                            placeholder.host_str().unwrap_or("localhost"),
                            raw_path_and_query
                        ),
                        &placeholder,
                    )?
                }
                None => Url::parse(&format!("http://dry-run.local{raw_path_and_query}"))
                    .map_err(|err| InvariaError::Config(format!("invalid dry-run path: {err}")))?,
            },
            None => {
                return Err(InvariaError::Config(
                    "missing target base URL for workflow_order execution".to_string(),
                ));
            }
        };

        let request_body = if let Some(body_override) = &step.body_override {
            let substituted = substitute_vars_json(body_override, &vars);
            Some(serde_json::to_string(&substituted).map_err(|err| {
                InvariaError::Config(format!(
                    "failed to serialize body_override for step '{}': {err}",
                    step.name
                ))
            })?)
        } else {
            template
                .and_then(|ex| ex.request_body.as_deref())
                .map(|b| substitute_vars_str(b, &vars))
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

        planned_requests.push(PlannedRequest {
            actor: rule.actor.clone(),
            method: method_str.to_ascii_uppercase(),
            url: target_url.to_string(),
        });

        if ctx.dry_run {
            trace_events.push(format!("{}(dry-run)", step.name));
            continue;
        }

        let client = ctx.client.ok_or_else(|| {
            InvariaError::Config("missing HTTP client for non-dry-run execution".to_string())
        })?;
        let headers =
            prepare_actor_headers(&recorded_headers, actor_cfg, ctx.secrets, &rule.actor)?;

        let response = client
            .send(
                &method,
                &target_url,
                &headers,
                request_body.as_deref(),
                allow_mutations,
            )
            .await?;
        requests_sent += 1;
        trace_events.push(format!("{}({})", step.name, response.status));

        if !step.extract.is_empty()
            && let Ok(json_body) = serde_json::from_str::<Value>(&response.body)
        {
            for (var_name, json_path) in &step.extract {
                if let Some(val) = extract_json_path(&json_body, json_path) {
                    vars.insert(var_name.clone(), val);
                }
            }
        }

        last_executed = Some(ExecutedStep {
            name: step.name.clone(),
            method: method_str.to_ascii_uppercase(),
            path: target_url.path().to_string(),
            status: response.status,
            url: target_url,
            headers: recorded_headers,
            body: request_body,
        });
    }

    let mut violations = Vec::new();
    if !ctx.dry_run
        && let Some(final_step) = last_executed
        && !rule.assert.expect_status_in.contains(&final_step.status)
    {
        let sequence = trace_events.join(" -> ");
        let curl_repro = build_redacted_curl(
            &final_step.method,
            &final_step.url,
            &final_step.headers,
            final_step.body.as_deref(),
            &rule.actor,
            &ctx.config.actors,
            ctx.redactor,
        );

        let summary = format!(
            "Workflow step-skipping accepted: '{}' returned HTTP {} for {} {} (expected one of {:?})",
            final_step.name,
            final_step.status,
            final_step.method,
            final_step.path,
            rule.assert.expect_status_in
        );
        let evidence = format!("Executed sequence: {sequence}");

        violations.push(Violation {
            rule_id: rule.id.clone(),
            sarif_rule_id: "INV-002",
            rule_type: "workflow_order",
            actor: rule.actor.clone(),
            method: final_step.method,
            path: final_step.path,
            status: final_step.status,
            summary: ctx.redactor.redact_str(&summary),
            evidence: ctx.redactor.redact_str(&evidence),
            curl_repro,
        });
    }

    Ok(RuleRunResult {
        rule_id: rule.id.clone(),
        rule_type: "workflow_order",
        requests_sent,
        duration_ms: start.elapsed().as_millis() as u64,
        planned_requests,
        violations,
    })
}

/// Extract a scalar string from a JSON value using lightweight dot/bracket paths
/// such as `$.id`, `$.data.order_id`, or `$.items[0].id`.
pub fn extract_json_path(root: &Value, path: &str) -> Option<String> {
    let trimmed = path.trim();
    let stripped = trimmed
        .strip_prefix("$.")
        .or_else(|| trimmed.strip_prefix('$'))
        .unwrap_or(trimmed);

    if stripped.is_empty() {
        return scalar_to_string(root);
    }

    let mut current = root;
    for segment in stripped.split('.').filter(|s| !s.is_empty()) {
        if let Some(bracket_pos) = segment.find('[') {
            let key = &segment[..bracket_pos];
            if !key.is_empty() {
                current = current.get(key)?;
            }
            let rest = &segment[bracket_pos..];
            let mut idx_slice = rest;
            while let Some(after_open) = idx_slice.strip_prefix('[') {
                let close_pos = after_open.find(']')?;
                let idx_str = &after_open[..close_pos];
                let idx: usize = idx_str.parse().ok()?;
                current = current.get(idx)?;
                idx_slice = &after_open[close_pos + 1..];
            }
        } else {
            current = current.get(segment)?;
        }
    }

    scalar_to_string(current)
}

fn scalar_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn substitute_vars_str(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let placeholder = format!("{{{k}}}");
        if out.contains(&placeholder) {
            out = out.replace(&placeholder, v);
        }
    }
    out
}

fn substitute_vars_json(value: &Value, vars: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(s) => Value::String(substitute_vars_str(s, vars)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| substitute_vars_json(v, vars))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute_vars_json(v, vars)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn vars_present_for_template(path: &str, vars: &BTreeMap<String, String>) -> bool {
    vars.keys().any(|k| path.contains(&format!("{{{k}}}")))
}

pub(crate) fn parse_match_spec(match_spec: &str) -> Result<(&str, &str)> {
    let mut parts = match_spec.split_whitespace();
    let method = parts.next().ok_or_else(|| {
        InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': missing method"
        ))
    })?;
    let path = parts.next().ok_or_else(|| {
        InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': missing path"
        ))
    })?;
    if parts.next().is_some() {
        return Err(InvariaError::Config(format!(
            "invalid route matcher '{match_spec}': unexpected extra tokens"
        )));
    }
    Ok((method, path))
}

pub(crate) fn find_template_exchange<'a>(
    exchanges: &'a [RecordedExchange],
    match_spec: &str,
) -> Result<Option<&'a RecordedExchange>> {
    for ex in exchanges {
        if route_matches(ex, match_spec)? {
            return Ok(Some(ex));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::extract::{Path as AxumPath, State};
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
    use crate::report::redact::Redactor;

    #[derive(Clone)]
    struct WorkflowState {
        enforce_paid: bool,
        next_id: Arc<AtomicU64>,
        orders: Arc<Mutex<HashMap<String, bool>>>,
    }

    async fn create_order(State(state): State<WorkflowState>) -> (StatusCode, Json<Value>) {
        let id = format!("ord-{}", state.next_id.fetch_add(1, Ordering::SeqCst));
        state.orders.lock().await.insert(id.clone(), false);
        (StatusCode::CREATED, Json(json!({ "id": id })))
    }

    async fn pay_order(
        State(state): State<WorkflowState>,
        AxumPath(id): AxumPath<String>,
    ) -> StatusCode {
        if let Some(paid) = state.orders.lock().await.get_mut(&id) {
            *paid = true;
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    }

    async fn fulfill_order(
        State(state): State<WorkflowState>,
        AxumPath(id): AxumPath<String>,
    ) -> (StatusCode, Json<Value>) {
        let orders = state.orders.lock().await;
        let Some(&paid) = orders.get(&id) else {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "missing" })));
        };
        if state.enforce_paid && !paid {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "order must be paid before fulfillment" })),
            );
        }
        (StatusCode::OK, Json(json!({ "status": "fulfilled" })))
    }

    async fn spawn_workflow_mock(enforce_paid: bool) -> Url {
        let state = WorkflowState {
            enforce_paid,
            next_id: Arc::new(AtomicU64::new(1)),
            orders: Arc::new(Mutex::new(HashMap::new())),
        };
        let app = Router::new()
            .route("/api/orders", post(create_order))
            .route("/api/orders/{id}/pay", post(pay_order))
            .route("/api/orders/{id}/fulfill", post(fulfill_order))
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

    fn workflow_config(base_url: &Url) -> crate::config::LoadedConfig {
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
  - id: order-step-skip
    type: workflow_order
    actor: tenant_a
    steps:
      - name: create_order
        match: "POST /api/orders"
        extract:
          order_id: "$.id"
      - name: confirm_payment
        match: "POST /api/orders/{order_id}/pay"
      - name: fulfill_order
        match: "POST /api/orders/{order_id}/fulfill"
    skip_steps:
      - confirm_payment
    assert:
      expect_status_in: [400, 403, 409, 422]
"#;
        let mut env = HashMap::new();
        env.insert("INVARIA_BASE_URL", base_url.as_str().to_string());
        env.insert("TOKEN_A", "token-a".to_string());
        load_from_str_with_env(yaml, Path::new("invariants.yaml"), false, |k| {
            env.get(k).cloned()
        })
        .expect("config loads")
    }

    fn workflow_exchanges() -> Vec<RecordedExchange> {
        vec![
            RecordedExchange {
                index: 0,
                method: "POST".into(),
                url: "https://rec.local/api/orders".into(),
                path: "/api/orders".into(),
                normalized_path: "/api/orders".into(),
                query: None,
                request_headers: vec![("Content-Type".into(), "application/json".into())],
                request_body: Some(r#"{"item":"pro"}"#.into()),
                response_status: 201,
                response_headers: vec![],
                response_body: Some(r#"{"id":"ord-rec-1"}"#.into()),
            },
            RecordedExchange {
                index: 1,
                method: "POST".into(),
                url: "https://rec.local/api/orders/ord-rec-1/fulfill".into(),
                path: "/api/orders/ord-rec-1/fulfill".into(),
                normalized_path: "/api/orders/ord-rec-1/fulfill".into(),
                query: None,
                request_headers: vec![],
                request_body: None,
                response_status: 200,
                response_headers: vec![],
                response_body: None,
            },
        ]
    }

    #[test]
    fn json_path_extractor_handles_nested_and_array_paths() {
        let val = json!({
            "id": "ord-1",
            "data": { "order_id": 42, "items": [{ "sku": "pro-1" }] }
        });
        assert_eq!(extract_json_path(&val, "$.id").as_deref(), Some("ord-1"));
        assert_eq!(
            extract_json_path(&val, "$.data.order_id").as_deref(),
            Some("42")
        );
        assert_eq!(
            extract_json_path(&val, "$.data.items[0].sku").as_deref(),
            Some("pro-1")
        );
    }

    #[tokio::test]
    async fn unguarded_fulfill_triggers_violation_while_409_passes() {
        let vuln_url = spawn_workflow_mock(false).await;
        let loaded = workflow_config(&vuln_url);
        let redactor = Redactor::from_secrets(&loaded.secrets, &[]);
        let gate = Arc::new(SafetyGate::new(vec!["127.0.0.1".into()], 50).expect("gate"));
        let client = Arc::new(SafeHttpClient::new(gate, 2000).expect("client"));
        let exchanges = workflow_exchanges();
        let RuleConfig::WorkflowOrder(rule) = &loaded.config.rules[0] else {
            panic!("expected workflow_order");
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
        let res = run_workflow_order(rule, &ctx).await.expect("runs");
        assert_eq!(res.violations.len(), 1);
        assert_eq!(res.violations[0].sarif_rule_id, "INV-002");
        assert!(
            res.violations[0]
                .evidence
                .contains("SKIPPED:confirm_payment")
        );
        assert!(res.violations[0].curl_repro.contains("$TOKEN_A"));

        let safe_url = spawn_workflow_mock(true).await;
        let loaded_safe = workflow_config(&safe_url);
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
        let res_safe = run_workflow_order(rule, &ctx_safe).await.expect("runs");
        assert!(res_safe.violations.is_empty());
    }
}
