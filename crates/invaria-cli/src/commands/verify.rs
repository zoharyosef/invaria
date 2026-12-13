use std::sync::Arc;

use crate::cli::VerifyArgs;
use crate::config::load_from_path;
use crate::config::model::RuleConfig;
use crate::engine::client::SafeHttpClient;
use crate::engine::concurrency::run_idempotency_concurrency;
use crate::engine::isolation::run_tenant_isolation;
use crate::engine::workflow::run_workflow_order;
use crate::engine::{EngineContext, RuleRunResult};
use crate::error::{InvariaError, Result};
use crate::guard::safety::SafetyGate;
use crate::ingest::ingest_trace;
use crate::report::json::write_json_report;
use crate::report::redact::Redactor;
use crate::report::sarif::write_sarif_report;
use crate::report::terminal::render_terminal_report;

/// Execute `invaria verify` end-to-end.
pub async fn run_verify(args: &VerifyArgs) -> Result<()> {
    let loaded = load_from_path(&args.config, args.dry_run)?;

    let extra_headers: Vec<String> = loaded
        .config
        .actors
        .values()
        .map(|a| a.auth_header.clone())
        .filter(|h| !h.trim().is_empty())
        .collect();
    let redactor = Redactor::from_secrets(&loaded.secrets, &extra_headers);

    run_verify_with_redactor(args, loaded, &redactor)
        .await
        .map_err(|err| redactor.redact_error(err))
}

async fn run_verify_with_redactor(
    args: &VerifyArgs,
    loaded: crate::config::LoadedConfig,
    redactor: &Redactor,
) -> Result<()> {
    let safety_gate = Arc::new(SafetyGate::new(
        loaded.config.target.allowed_hosts.clone(),
        loaded.config.target.max_rps,
    )?);

    let client = if args.dry_run {
        None
    } else {
        Some(Arc::new(SafeHttpClient::new(
            Arc::clone(&safety_gate),
            loaded.config.target.timeout_ms,
        )?))
    };

    let exchanges = ingest_trace(&loaded.config.trace_source, &loaded.config_path, None)?;

    let ctx = EngineContext {
        config: &loaded.config,
        base_url: loaded.base_url.as_ref(),
        secrets: &loaded.secrets,
        redactor,
        client: client.as_ref(),
        exchanges: &exchanges,
        dry_run: args.dry_run,
        cli_allow_mutations: args.allow_mutations,
    };

    let mut results: Vec<RuleRunResult> = Vec::with_capacity(loaded.config.rules.len());
    for rule in &loaded.config.rules {
        let res = match rule {
            RuleConfig::TenantIsolation(r) => run_tenant_isolation(r, &ctx).await?,
            RuleConfig::WorkflowOrder(r) => run_workflow_order(r, &ctx).await?,
            RuleConfig::IdempotencyConcurrency(r) => run_idempotency_concurrency(r, &ctx).await?,
        };
        results.push(res);
    }

    render_terminal_report(&results, args.dry_run);

    if let Some(sarif_path) = &args.sarif {
        write_sarif_report(sarif_path, &results, &loaded.config_path, redactor)?;
    }

    if let Some(json_path) = &args.json {
        write_json_report(json_path, &results, args.dry_run, redactor)?;
    }

    let total_violations: usize = results.iter().map(|r| r.violations.len()).sum();
    if !args.dry_run && total_violations > 0 {
        return Err(InvariaError::ViolationsDetected {
            count: total_violations,
        });
    }

    Ok(())
}
