use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use url::Url;

use crate::error::{InvariaError, Result};
use crate::ingest::ingest_trace_path;
use crate::ingest::types::RecordedExchange;

/// Inspect a recorded `.har` or Playwright `trace.zip` and generate a starter `invariants.yaml`.
pub fn run_init(trace: &Path, out: &Path) -> Result<()> {
    let exchanges = ingest_trace_path(trace, None)?;

    let trace_type = match trace
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("zip") => "playwright_zip",
        _ => "har",
    };

    let detected_host = detect_dominant_host(&exchanges).unwrap_or_else(|| "localhost".to_string());
    let (auth_header, token_prefix) = detect_auth_scheme(&exchanges);
    let discovered_endpoints = collect_normalized_endpoints(&exchanges);
    let trace_display = compute_relative_trace_path(trace, out);

    let mut content = String::new();
    content.push_str("# yaml-language-server: $schema=./schemas/invariants.schema.json\n");
    content.push_str("version: 1\n\n");
    content.push_str("target:\n");
    content.push_str("  base_url_env: INVARIA_BASE_URL\n");
    content.push_str("  allowed_hosts:\n");
    content.push_str(&format!("    - \"{detected_host}\"\n"));
    content.push_str("  max_rps: 20\n");
    content.push_str("  timeout_ms: 5000\n\n");

    content.push_str("trace_source:\n");
    content.push_str(&format!("  type: {trace_type}\n"));
    content.push_str(&format!("  path: \"{trace_display}\"\n"));
    content.push_str("  recorded_as: tenant_a\n\n");

    content.push_str("# Tokens are read exclusively from environment variables at runtime.\n");
    content.push_str("actors:\n");
    content.push_str("  tenant_a:\n");
    content.push_str(&format!("    auth_header: \"{auth_header}\"\n"));
    content.push_str("    token_env: TEST_TOKEN_TENANT_A\n");
    if let Some(prefix) = &token_prefix {
        content.push_str(&format!("    token_prefix: \"{prefix}\"\n"));
    }
    content.push_str("    canaries:\n");
    content.push_str("      - \"CANARY_TENANT_A_REPLACE_ME\"\n");
    content.push_str("  tenant_b:\n");
    content.push_str(&format!("    auth_header: \"{auth_header}\"\n"));
    content.push_str("    token_env: TEST_TOKEN_TENANT_B\n");
    if let Some(prefix) = &token_prefix {
        content.push_str(&format!("    token_prefix: \"{prefix}\"\n"));
    }
    content.push('\n');

    content.push_str("# Discovered API endpoints from trace:\n");
    if discovered_endpoints.is_empty() {
        content.push_str("#   (no API endpoints detected)\n");
    } else {
        for ep in &discovered_endpoints {
            content.push_str(&format!("#   - {ep}\n"));
        }
    }
    content.push('\n');

    content.push_str("rules:\n");
    content.push_str("  - id: tenant-isolation-bola\n");
    content.push_str("    type: tenant_isolation\n");
    content.push_str("    source_actor: tenant_a\n");
    content.push_str("    test_actors:\n");
    content.push_str("      - tenant_b\n");
    content.push_str("    methods:\n");
    content.push_str("      - GET\n");
    content.push_str("    ignore_paths:\n");
    content.push_str("      - \"/health\"\n");
    content.push_str("      - \"/api/public/**\"\n");
    content.push_str("    assert:\n");
    content.push_str("      forbid_source_canaries: true\n\n");

    content.push_str("  # Optional workflow step-skipping rule template:\n");
    content.push_str("  # - id: workflow-order-check\n");
    content.push_str("  #   type: workflow_order\n");
    content.push_str("  #   actor: tenant_a\n");
    content.push_str("  #   steps:\n");
    content.push_str("  #     - name: create_order\n");
    content.push_str("  #       match: \"POST /api/orders\"\n");
    content.push_str("  #       extract:\n");
    content.push_str("  #         order_id: \"$.id\"\n");
    content.push_str("  #     - name: confirm_payment\n");
    content.push_str("  #       match: \"POST /api/orders/{order_id}/pay\"\n");
    content.push_str("  #     - name: fulfill_order\n");
    content.push_str("  #       match: \"POST /api/orders/{order_id}/fulfill\"\n");
    content.push_str("  #   skip_steps:\n");
    content.push_str("  #     - confirm_payment\n");
    content.push_str("  #   assert:\n");
    content.push_str("  #     expect_status_in: [400, 403, 409, 422]\n\n");

    content.push_str("  # Optional HTTP/2 concurrency / idempotency rule template:\n");
    content.push_str("  # - id: idempotency-race-check\n");
    content.push_str("  #   type: idempotency_concurrency\n");
    content.push_str("  #   actor: tenant_a\n");
    content.push_str("  #   match: \"POST /api/coupons/redeem\"\n");
    content.push_str("  #   concurrency: 15\n");
    content.push_str("  #   assert:\n");
    content.push_str("  #     max_2xx_responses: 1\n");

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| InvariaError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(out, content).map_err(|source| InvariaError::Io {
        path: out.to_path_buf(),
        source,
    })?;

    println!(
        "Generated {} from {} ({} endpoint(s) discovered, host: {detected_host}).",
        out.display(),
        trace.display(),
        discovered_endpoints.len()
    );
    Ok(())
}

fn detect_dominant_host(exchanges: &[RecordedExchange]) -> Option<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for ex in exchanges {
        if let Ok(url) = Url::parse(&ex.url)
            && let Some(host) = url.host_str()
        {
            *counts.entry(host.to_ascii_lowercase()).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(host, _)| host)
}

fn detect_auth_scheme(exchanges: &[RecordedExchange]) -> (String, Option<String>) {
    for ex in exchanges {
        for (name, value) in &ex.request_headers {
            if name.eq_ignore_ascii_case("authorization") {
                if value.trim().to_ascii_lowercase().starts_with("bearer ") {
                    return ("Authorization".to_string(), Some("Bearer ".to_string()));
                }
                return ("Authorization".to_string(), None);
            }
            if name.eq_ignore_ascii_case("cookie") {
                return ("Cookie".to_string(), None);
            }
            if name.eq_ignore_ascii_case("x-api-key") {
                return ("X-API-Key".to_string(), None);
            }
        }
    }
    ("Authorization".to_string(), Some("Bearer ".to_string()))
}

fn collect_normalized_endpoints(exchanges: &[RecordedExchange]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ex in exchanges {
        set.insert(format!("{} {}", ex.method, ex.normalized_path));
    }
    set.into_iter().collect()
}

fn compute_relative_trace_path(trace: &Path, out: &Path) -> String {
    let Ok(cwd) = std::env::current_dir() else {
        return trace.to_string_lossy().replace('\\', "/");
    };

    let abs_trace = normalize_lexically(&if trace.is_absolute() {
        trace.to_path_buf()
    } else {
        cwd.join(trace)
    });

    let out_dir_raw = out.parent().filter(|p| !p.as_os_str().is_empty());
    let abs_out_dir = normalize_lexically(&match out_dir_raw {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => cwd.join(p),
        None => cwd,
    });

    let trace_comps: Vec<_> = abs_trace.components().collect();
    let dir_comps: Vec<_> = abs_out_dir.components().collect();

    // If on different Windows drive roots, fall back to absolute path.
    if trace_comps.first() != dir_comps.first() {
        return abs_trace.to_string_lossy().replace('\\', "/");
    }

    let common = trace_comps
        .iter()
        .zip(dir_comps.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let mut rel_parts: Vec<String> = Vec::new();
    for _ in common..dir_comps.len() {
        rel_parts.push("..".to_string());
    }
    for comp in &trace_comps[common..] {
        rel_parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }

    if rel_parts.is_empty() {
        ".".to_string()
    } else {
        rel_parts.join("/")
    }
}

fn normalize_lexically(path: &Path) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else {
                    stack.push(comp);
                }
            }
            _ => stack.push(comp),
        }
    }
    stack.into_iter().collect::<PathBuf>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_from_path;

    #[test]
    fn init_generates_valid_yaml_from_fixture_har() {
        let dir = tempfile::tempdir().expect("tempdir");
        let trace = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.har");
        let out = dir.path().join("invariants.yaml");

        run_init(&trace, &out).expect("init succeeds");
        let raw = std::fs::read_to_string(&out).expect("read generated yaml");
        assert!(
            raw.starts_with("# yaml-language-server: $schema=./schemas/invariants.schema.json")
        );
        assert!(!raw.contains("recorded-demo-token"));
        assert!(raw.contains("staging.example.internal"));

        let loaded = load_from_path(&out, true).expect("generated yaml validates in dry-run");
        assert_eq!(loaded.config.version, 1);
    }
}
