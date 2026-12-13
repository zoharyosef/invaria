use std::collections::BTreeMap;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn default_max_rps() -> u32 {
    20
}

fn default_timeout_ms() -> u64 {
    5000
}

fn default_isolation_methods() -> Vec<String> {
    vec!["GET".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_expect_status_in() -> Vec<u16> {
    vec![400, 403, 409, 422]
}

fn default_concurrency() -> usize {
    15
}

fn default_max_2xx_responses() -> usize {
    1
}

/// Top-level `invariants.yaml` contract.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InvariantsConfig {
    /// Contract schema version (must be 1).
    pub version: u32,
    /// Target environment configuration and safety boundaries.
    pub target: TargetConfig,
    /// Recorded API traffic source (HAR 1.2 or Playwright trace.zip).
    pub trace_source: TraceSource,
    /// Named actors with their authentication settings and optional canary strings.
    pub actors: BTreeMap<String, ActorConfig>,
    /// Security and business-logic invariant rules to verify.
    pub rules: Vec<RuleConfig>,
}

/// Target environment URL, allowed hosts, and rate/timeout limits.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TargetConfig {
    /// Environment variable holding the target base URL (e.g. `INVARIA_BASE_URL`).
    pub base_url_env: String,
    /// Explicit host allowlist (exact hostnames or leading wildcards like `*.staging.internal`).
    pub allowed_hosts: Vec<String>,
    /// Maximum steady-state requests per second enforced by SafetyGate.
    #[serde(default = "default_max_rps")]
    pub max_rps: u32,
    /// Per-request HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// Source trace used to discover API requests and entity relationships.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceSource {
    /// HAR 1.2 JSON file.
    Har {
        /// Path to the `.har` file (relative to `invariants.yaml` or absolute).
        path: PathBuf,
        /// Actor name whose session was recorded in this trace.
        recorded_as: String,
    },
    /// Playwright `trace.zip` archive containing `.network` NDJSON entries.
    PlaywrightZip {
        /// Path to the `trace.zip` file (relative to `invariants.yaml` or absolute).
        path: PathBuf,
        /// Actor name whose session was recorded in this trace.
        recorded_as: String,
    },
}

impl TraceSource {
    /// Actor name associated with the recorded trace.
    pub fn recorded_as(&self) -> &str {
        match self {
            Self::Har { recorded_as, .. } | Self::PlaywrightZip { recorded_as, .. } => recorded_as,
        }
    }

    /// Path to the recorded trace file.
    pub fn path(&self) -> &PathBuf {
        match self {
            Self::Har { path, .. } | Self::PlaywrightZip { path, .. } => path,
        }
    }
}

/// Actor authentication and canary configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActorConfig {
    /// HTTP header used for authentication (e.g. `Authorization`, `Cookie`, `X-API-Key`).
    #[serde(default)]
    pub auth_header: String,
    /// Environment variable containing this actor's secret token.
    #[serde(default)]
    pub token_env: String,
    /// Optional prefix prepended to the token (e.g. `Bearer `).
    #[serde(default)]
    pub token_prefix: Option<String>,
    /// Unique canary strings belonging exclusively to this actor's data.
    #[serde(default)]
    pub canaries: Vec<String>,
    /// When true, this actor replays requests without injecting auth headers.
    #[serde(default)]
    pub unauthenticated: bool,
}

/// Tagged invariant rule specification.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleConfig {
    /// Cross-tenant BOLA/IDOR authorization verification.
    TenantIsolation(TenantIsolationRule),
    /// Multi-step workflow step-skipping verification.
    WorkflowOrder(WorkflowOrderRule),
    /// Synchronized HTTP/2 concurrency / idempotency verification.
    IdempotencyConcurrency(IdempotencyConcurrencyRule),
}

impl RuleConfig {
    /// Unique rule identifier.
    pub fn id(&self) -> &str {
        match self {
            Self::TenantIsolation(r) => &r.id,
            Self::WorkflowOrder(r) => &r.id,
            Self::IdempotencyConcurrency(r) => &r.id,
        }
    }

    /// Human-readable rule type name.
    pub fn rule_type(&self) -> &'static str {
        match self {
            Self::TenantIsolation(_) => "tenant_isolation",
            Self::WorkflowOrder(_) => "workflow_order",
            Self::IdempotencyConcurrency(_) => "idempotency_concurrency",
        }
    }
}

/// Cross-tenant authorization (`tenant_isolation`) rule.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TenantIsolationRule {
    /// Unique rule identifier.
    pub id: String,
    /// Actor whose data/canaries must not leak.
    pub source_actor: String,
    /// Actors whose credentials are replayed against `source_actor`'s endpoints.
    pub test_actors: Vec<String>,
    /// HTTP methods to include when selecting candidate exchanges.
    #[serde(default = "default_isolation_methods")]
    pub methods: Vec<String>,
    /// Glob patterns for paths excluded from replay (e.g. `/api/public/**`).
    #[serde(default)]
    pub ignore_paths: Vec<String>,
    /// Allow mutating HTTP methods (`PUT`, `PATCH`, `DELETE`) for this rule.
    #[serde(default)]
    pub allow_mutations: bool,
    /// Deterministic assertions evaluated on replayed responses.
    #[serde(default)]
    pub assert: TenantIsolationAssert,
}

/// Assertions for `tenant_isolation`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TenantIsolationAssert {
    /// Fail if any canary belonging to `source_actor` appears in the response.
    #[serde(default = "default_true")]
    pub forbid_source_canaries: bool,
    /// Optionally fail on any 2xx response regardless of canary presence.
    #[serde(default)]
    pub forbid_status_2xx: bool,
}

impl Default for TenantIsolationAssert {
    fn default() -> Self {
        Self {
            forbid_source_canaries: true,
            forbid_status_2xx: false,
        }
    }
}

/// Multi-step state machine (`workflow_order`) rule.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowOrderRule {
    /// Unique rule identifier.
    pub id: String,
    /// Actor executing the workflow sequence.
    pub actor: String,
    /// Ordered workflow steps matched against the trace.
    pub steps: Vec<WorkflowStep>,
    /// Step names intentionally omitted to test server-side state enforcement.
    #[serde(default)]
    pub skip_steps: Vec<String>,
    /// Allow mutating HTTP methods (`PUT`, `PATCH`, `DELETE`) for this rule.
    #[serde(default)]
    pub allow_mutations: bool,
    /// Expected rejection assertion on the post-skip step.
    #[serde(default)]
    pub assert: WorkflowOrderAssert,
}

/// Single step in a `workflow_order` rule.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowStep {
    /// Logical step name (referenced by `skip_steps`).
    pub name: String,
    /// Route matcher in `"METHOD /path"` format (e.g. `"POST /api/orders"`).
    #[serde(rename = "match")]
    pub match_route: String,
    /// Variable extractions from JSON response bodies (`var_name -> "$.path.to.field"`).
    #[serde(default)]
    pub extract: BTreeMap<String, String>,
    /// Optional path template override (supports `{var}` substitution).
    #[serde(default)]
    pub path_override: Option<String>,
    /// Optional JSON request body override (supports `{var}` substitution).
    #[serde(default)]
    pub body_override: Option<serde_json::Value>,
}

/// Assertions for `workflow_order`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowOrderAssert {
    /// Status codes accepted as proper server-side rejection of a skipped prerequisite.
    #[serde(default = "default_expect_status_in")]
    pub expect_status_in: Vec<u16>,
}

impl Default for WorkflowOrderAssert {
    fn default() -> Self {
        Self {
            expect_status_in: default_expect_status_in(),
        }
    }
}

/// Synchronized burst (`idempotency_concurrency`) rule.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IdempotencyConcurrencyRule {
    /// Unique rule identifier.
    pub id: String,
    /// Actor executing the concurrent burst.
    pub actor: String,
    /// Route matcher in `"METHOD /path"` format.
    #[serde(rename = "match")]
    pub match_route: String,
    /// Number of simultaneous requests fired via barrier synchronization (1..=50).
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Optional path override.
    #[serde(default)]
    pub path_override: Option<String>,
    /// Optional JSON request body override.
    #[serde(default)]
    pub body_override: Option<serde_json::Value>,
    /// Allow mutating HTTP methods (`PUT`, `PATCH`, `DELETE`) for this rule.
    #[serde(default)]
    pub allow_mutations: bool,
    /// Concurrency threshold assertion.
    #[serde(default)]
    pub assert: IdempotencyAssert,
}

/// Assertions for `idempotency_concurrency`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IdempotencyAssert {
    /// Maximum number of 2xx responses permitted across the synchronized burst.
    #[serde(default = "default_max_2xx_responses")]
    pub max_2xx_responses: usize,
}

impl Default for IdempotencyAssert {
    fn default() -> Self {
        Self {
            max_2xx_responses: default_max_2xx_responses(),
        }
    }
}
