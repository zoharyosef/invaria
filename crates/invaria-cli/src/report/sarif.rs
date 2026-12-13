use std::path::Path;

use serde::Serialize;

use crate::engine::{RuleRunResult, Violation};
use crate::error::{InvariaError, Result};
use crate::report::redact::Redactor;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/zoharyosef/invaria";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'a str,
    information_uri: &'static str,
    rules: Vec<SarifRuleDefinition>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleDefinition {
    id: &'static str,
    name: &'static str,
    short_description: SarifText,
    full_description: SarifText,
    default_configuration: SarifRuleConfig,
}

#[derive(Serialize)]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifText {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    level: &'static str,
    message: SarifText,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
}

/// Convert a config file path into a relative forward-slash URI suitable for GitHub Code Scanning SARIF.
pub fn to_relative_sarif_uri(config_path: &Path) -> String {
    let relative = if config_path.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            let norm_cfg = strip_verbatim_prefix(config_path);
            let norm_cwd = strip_verbatim_prefix(&cwd);
            if let Ok(rel) = norm_cfg.strip_prefix(&norm_cwd) {
                rel.to_path_buf()
            } else {
                config_path
                    .file_name()
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| std::path::PathBuf::from("invariants.yaml"))
            }
        } else {
            config_path
                .file_name()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("invariants.yaml"))
        }
    } else {
        config_path.to_path_buf()
    };

    let raw = relative.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() {
        "invariants.yaml".to_string()
    } else {
        trimmed.to_string()
    }
}

fn strip_verbatim_prefix(path: &Path) -> std::path::PathBuf {
    let s = path.to_string_lossy();
    let without_unc = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if cfg!(windows) {
        let mut chars = without_unc.chars();
        if let (Some(drive), Some(':')) = (chars.next(), chars.next())
            && drive.is_ascii_alphabetic()
        {
            let rest: String = chars.collect();
            return std::path::PathBuf::from(format!("{}:{rest}", drive.to_ascii_uppercase()));
        }
    }
    std::path::PathBuf::from(without_unc)
}

/// Build a SARIF 2.1.0 document string from verification results.
pub fn build_sarif_json(
    results: &[RuleRunResult],
    config_path: &Path,
    redactor: &Redactor,
) -> Result<String> {
    let artifact_uri = to_relative_sarif_uri(config_path);
    let violations: Vec<&Violation> = results.iter().flat_map(|r| r.violations.iter()).collect();

    let sarif_results: Vec<SarifResult> = violations
        .into_iter()
        .map(|v| {
            let text = redactor.redact_str(&format!(
                "{}\nRule: {}\nEvidence: {}\nReproduce: {}",
                v.summary, v.rule_id, v.evidence, v.curl_repro
            ));
            SarifResult {
                rule_id: v.sarif_rule_id,
                level: "error",
                message: SarifText { text },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact_uri.clone(),
                        },
                        region: SarifRegion { start_line: 1 },
                    },
                }],
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Invaria",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: INFORMATION_URI,
                    rules: vec![
                        SarifRuleDefinition {
                            id: "INV-001",
                            name: "TenantIsolationViolation",
                            short_description: SarifText {
                                text: "Tenant Isolation / BOLA / IDOR".to_string(),
                            },
                            full_description: SarifText {
                                text: "A request replayed under another actor returned source-tenant canary data or unexpected 2xx access.".to_string(),
                            },
                            default_configuration: SarifRuleConfig { level: "error" },
                        },
                        SarifRuleDefinition {
                            id: "INV-002",
                            name: "WorkflowOrderViolation",
                            short_description: SarifText {
                                text: "Workflow Order / Step-Skipping Violation".to_string(),
                            },
                            full_description: SarifText {
                                text: "A multi-step API workflow succeeded even though a mandatory prerequisite step was skipped.".to_string(),
                            },
                            default_configuration: SarifRuleConfig { level: "error" },
                        },
                        SarifRuleDefinition {
                            id: "INV-003",
                            name: "IdempotencyConcurrencyViolation",
                            short_description: SarifText {
                                text: "Idempotency / Race Condition".to_string(),
                            },
                            full_description: SarifText {
                                text: "Simultaneous barrier-synchronized requests exceeded the permitted 2xx idempotency threshold.".to_string(),
                            },
                            default_configuration: SarifRuleConfig { level: "error" },
                        },
                    ],
                },
            },
            results: sarif_results,
        }],
    };

    let mut rendered = serde_json::to_string_pretty(&log)
        .map_err(|err| InvariaError::Report(format!("failed to serialize SARIF: {err}")))?;
    rendered = redactor.redact_str(&rendered);
    rendered.push('\n');
    Ok(rendered)
}

/// Write a SARIF 2.1.0 report file to disk.
pub fn write_sarif_report(
    out: &Path,
    results: &[RuleRunResult],
    config_path: &Path,
    redactor: &Redactor,
) -> Result<()> {
    let content = build_sarif_json(results, config_path, redactor)?;
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| InvariaError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(out, content).map_err(|source| InvariaError::Io {
        path: out.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn sarif_contains_required_2_1_0_fields_and_redacts_secrets() {
        let redactor = Redactor::from_pairs(&[("TEST_TOKEN_TENANT_B", "raw-secret-jwt")]);
        let results = vec![RuleRunResult {
            rule_id: "bola-invoices".into(),
            rule_type: "tenant_isolation",
            requests_sent: 1,
            duration_ms: 12,
            planned_requests: vec![],
            violations: vec![Violation {
                rule_id: "bola-invoices".into(),
                sarif_rule_id: "INV-001",
                rule_type: "tenant_isolation",
                actor: "tenant_b".into(),
                method: "GET".into(),
                path: "/api/invoices/inv-101".into(),
                status: 200,
                summary: "Tenant leak for raw-secret-jwt".into(),
                evidence: "Matched CANARY_TENANT_A_9941".into(),
                curl_repro: "curl -H \"Authorization: Bearer $TEST_TOKEN_TENANT_B\" http://localhost:4000/api/invoices/inv-101".into(),
            }],
        }];

        let raw = build_sarif_json(&results, Path::new("invariants.yaml"), &redactor)
            .expect("sarif builds");
        assert!(!raw.contains("raw-secret-jwt"));

        let parsed: Value = serde_json::from_str(&raw).expect("valid sarif json");
        assert_eq!(
            parsed["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "Invaria");
        assert_eq!(
            parsed["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );
        assert_eq!(parsed["runs"][0]["results"][0]["ruleId"], "INV-001");
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "invariants.yaml"
        );
    }

    #[test]
    fn sarif_artifact_uri_is_always_relative() {
        assert_eq!(
            to_relative_sarif_uri(Path::new("./invariants.yaml")),
            "invariants.yaml"
        );
        let cwd = std::env::current_dir().expect("cwd");
        let in_tree = cwd
            .join("examples")
            .join("demo-api")
            .join("invariants.yaml");
        assert_eq!(
            to_relative_sarif_uri(&in_tree),
            "examples/demo-api/invariants.yaml"
        );

        let outside = if cfg!(windows) {
            Path::new(r"C:\outside\dir\custom-invariants.yaml")
        } else {
            Path::new("/tmp/outside/custom-invariants.yaml")
        };
        let uri = to_relative_sarif_uri(outside);
        assert_eq!(uri, "custom-invariants.yaml");
        assert!(!uri.starts_with('/'));
        assert!(!uri.contains(':'));
    }
}
