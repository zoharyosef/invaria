# Invaria Execution Plan

## Phase Progress

| Phase | Name | Status | Gate |
| --- | --- | --- | --- |
| Phase 0 | Workspace Scaffolding & Repo Hygiene | Complete | Passed |
| Phase 1 | Typed Config (`invariants.yaml`), JSON Schema & Safety Gate | Not Started | Pending |
| Phase 2 | Traffic Ingestion (HAR 1.2 + Playwright `trace.zip`) & Entity Graph | Not Started | Pending |
| Phase 3 | HTTP/2 Client, `tenant_isolation` Engine & Canary Oracle | Not Started | Pending |
| Phase 4 | Business Logic Engines (`workflow_order` & `idempotency_concurrency`) | Not Started | Pending |
| Phase 5 | Developer Experience (`init`, Terminal Reports & SARIF 2.1.0) | Not Started | Pending |
| Phase 6 | Self-Contained Vulnerable Demo API & Full E2E Test Suite | Not Started | Pending |
| Phase 7 | GitHub Publishing, Cross-Platform Releases & Developer Docs | Not Started | Pending |

## Target Repository Layout

Use a Cargo workspace so the publishable CLI stays lean while shipping an instant, zero-setup vulnerable API sandbox for developer demos and E2E tests:

```text
invaria/
├── AGENTS.md
├── PLAN.md
├── Cargo.toml                      # Workspace root (members: crates/invaria-cli, examples/demo-api)
├── .editorconfig
├── .gitattributes
├── LICENSE-MIT
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
├── .github/
│   └── workflows/
│       ├── ci.yml                  # fmt, clippy, unit + E2E tests across Linux/macOS/Windows
│       └── release.yml             # cargo-dist / cross-compiled GitHub Releases + checksums
├── schemas/
│   └── invariants.schema.json      # Auto-generated JSON Schema for VS Code YAML autocomplete
├── crates/
│   └── invaria-cli/
│       ├── Cargo.toml
│       ├── src/
│       │   ├── main.rs
│       │   ├── lib.rs
│       │   ├── cli.rs
│       │   ├── error.rs
│       │   ├── config/
│       │   │   ├── mod.rs
│       │   │   ├── model.rs
│       │   │   └── schema.rs
│       │   ├── guard/
│       │   │   ├── mod.rs
│       │   │   └── safety.rs
│       │   ├── ingest/
│       │   │   ├── mod.rs
│       │   │   ├── types.rs
│       │   │   ├── har.rs
│       │   │   ├── playwright.rs
│       │   │   └── graph.rs
│       │   ├── engine/
│       │   │   ├── mod.rs
│       │   │   ├── client.rs
│       │   │   ├── isolation.rs
│       │   │   ├── workflow.rs
│       │   │   └── concurrency.rs
│       │   ├── oracle/
│       │   │   ├── mod.rs
│       │   │   └── canary.rs
│       │   ├── commands/
│       │   │   ├── mod.rs
│       │   │   ├── init.rs
│       │   │   ├── verify.rs
│       │   │   └── schema.rs
│       │   └── report/
│       │       ├── mod.rs
│       │       ├── redact.rs
│       │       ├── terminal.rs
│       │       └── sarif.rs
│       └── tests/
│           ├── fixtures/           # Sample HAR, Playwright trace.zip, valid/invalid YAMLs
│           └── e2e_demo_api.rs     # Full CLI-against-Axum integration tests
└── examples/
    └── demo-api/                   # Self-contained Axum API with 3 toggleable bugs + sample trace
        ├── Cargo.toml
        ├── src/main.rs
        ├── sample-trace.har
        └── invariants.yaml
```

---

## Phased Execution Blueprint

### Phase 0: Workspace Scaffolding & Repo Hygiene

**Status:** Complete

**Objective:** Initialize a clean, cross-platform Rust workspace with pinned core dependencies, lints, and repository hygiene files.

#### Tasks
- [x] Create the root `Cargo.toml` workspace with `crates/invaria-cli` (binary name `invaria`) and `examples/demo-api`.
- [x] Add `.editorconfig` (UTF-8, LF, 4 spaces for `.rs`, 2 spaces for `.yml`/`.yaml`/`.json`) and `.gitattributes` (`* text=auto eol=lf`).
- [x] Configure `crates/invaria-cli/Cargo.toml` with the following core crates:
  - CLI & Errors: `clap` (`derive`, `env`), `thiserror`, `anyhow`
  - Async & HTTP: `tokio` (`macros`, `rt-multi-thread`, `sync`, `time`), `reqwest` (`rustls-tls`, `http2`, `json`, `cookies`, `default-features = false`), `url`, `http`
  - Config & Schema: `serde` (`derive`), `serde_yaml`, `serde_json`, `schemars`
  - Ingestion & Matching: `zip`, `regex`, `globset`, `aho-corasick`
  - Safety & Output: `governor`, `owo-colors`, `comfy-table`, `tracing`, `tracing-subscriber`
- [x] Set up `src/error.rs` with typed error variants that cleanly map to Exit Codes (`0`, `1`, `2`).
- [x] Implement `src/cli.rs` with subcommands:
  - `invaria verify --config <PATH> [--sarif <PATH>] [--json <PATH>] [--dry-run] [--allow-mutations] [--verbose]`
  - `invaria init --trace <PATH> --out <PATH>`
  - `invaria schema --out <PATH>`

#### Verification Gate
- [x] `cargo check --workspace` succeeds with zero warnings.
- [x] `cargo run -p invaria-cli -- --help` renders clear help text for all three subcommands.

---

### Phase 1: Typed Config (`invariants.yaml`), JSON Schema & Safety Gate

**Status:** Not Started

**Objective:** Build the contract parser, IDE JSON schema generator, secret redactor, and hard safety gate before writing any network execution logic.

#### Tasks
- [ ] `src/config/model.rs`: Define `serde` + `schemars::JsonSchema` structs matching the `invariants.yaml` contract:
  - `InvariantsConfig` (`version: u32`, `target`, `trace_source`, `actors`, `rules`)
  - `TargetConfig` (`base_url_env: String`, `allowed_hosts: Vec<String>`, `max_rps: u32` defaulting to `20`, `timeout_ms: u64` defaulting to `5000`)
  - `TraceSource` enum (`Har { path, recorded_as }` | `PlaywrightZip { path, recorded_as }`)
  - `ActorConfig` (`auth_header: String`, `token_env: String`, `token_prefix: Option<String>`, `canaries: Vec<String>`)
  - `RuleConfig` tagged enum (`#[serde(tag = "type")]`):
    - `tenant_isolation` (`id`, `source_actor`, `test_actors`, `methods`, `ignore_paths`, `allow_mutations`, `assert`)
    - `workflow_order` (`id`, `actor`, `steps`, `skip_steps`, `assert`)
    - `idempotency_concurrency` (`id`, `actor`, `match`, `concurrency`, `assert`)
- [ ] `src/config/mod.rs`:
  - Load and validate YAML (verify `version == 1`, verify all actor names referenced in rules exist, verify `allowed_hosts` is non-empty, verify all referenced `token_env` and `base_url_env` variables exist at runtime unless `--dry-run` is set).
  - Resolve secrets into a `ResolvedSecrets` struct whose `Debug` implementation prints `[REDACTED]`.
- [ ] `src/commands/schema.rs`: Generate `schemas/invariants.schema.json` using `schemars::schema_for!(InvariantsConfig)`.
- [ ] `src/report/redact.rs`: Build a `Redactor` utility initialized with all loaded token values + standard sensitive header names (`authorization`, `cookie`, `set-cookie`, `x-api-key`) that scrubs any string or header map before logging or reporting.
- [ ] `src/guard/safety.rs`: Build `SafetyGate`:
  - Host matcher supporting exact hosts (`localhost`, `staging.api.internal`) and leading wildcards (`*.staging.myapp.internal`). Reject IP literals unless explicitly listed.
  - Reject unsafe HTTP methods (`PUT`, `PATCH`, `DELETE`) during replay unless `allow_mutations` is explicitly enabled on the rule or via CLI flag.
  - Token-bucket rate limiter backed by `governor::RateLimiter` enforcing `target.max_rps`.

#### Verification Gate
- [ ] Unit tests prove `SafetyGate` blocks `api.production.com` when only `*.staging.internal` is allowed.
- [ ] Unit tests prove `Redactor` never leaks a resolved bearer token in `Debug` output or formatted strings.
- [ ] `cargo run -p invaria-cli -- schema --out schemas/invariants.schema.json` writes valid JSON Schema.

---

### Phase 2: Traffic Ingestion (HAR 1.2 + Playwright `trace.zip`) & Entity Graph

**Status:** Not Started

**Objective:** Parse real developer test traces without relying on OpenAPI specs, filter out browser noise, normalize routes, and extract live entity IDs.

#### Tasks
- [ ] `src/ingest/types.rs`: Define a unified internal `RecordedExchange` struct (`index`, `method`, `url`, `path`, `normalized_path`, `query`, `request_headers`, `request_body`, `response_status`, `response_headers`, `response_body`).
- [ ] `src/ingest/har.rs`: Parse HAR 1.2 (`log.entries[]`). Handle base64-encoded response bodies gracefully, ignore non-HTTP schemes, and filter out static assets (`.js`, `.css`, `.png`, `.svg`, `.woff2`, `.ico`, `OPTIONS` preflights, and non-JSON/HTML telemetry hosts not matching `target.base_url`).
- [ ] `src/ingest/playwright.rs`:
  - Open Playwright `trace.zip` via `zip::ZipArchive`.
  - Locate `*.network` entry inside the archive and parse it as newline-delimited JSON (NDJSON).
  - Extract `type == "resource-snapshot"` entries whose `snapshot` object mirrors HAR entry structure.
  - If `response.content._sha1` points to an external blob inside `resources/<sha1>` within the zip, load the body from that zip entry so response JSON is fully available for ID extraction.
- [ ] `src/ingest/graph.rs`:
  - Normalize paths using compiled regexes: replace UUIDs (`[0-9a-fA-F-]{36}`), ULIDs, and numeric path segments (`/\d+`) with `{uuid}`, `{ulid}`, `{id}`.
  - Walk JSON response bodies of `recorded_as` (`source_actor`) to build an `EntityIndex` recording extracted values (fields named `id`, `*_id`, `uuid`, or matching UUID regex) along with which exchange produced them (Producer -> Consumer mapping).
  - Match rules against recorded exchanges using `globset` for `ignore_paths` and method + path matching (`POST /api/orders`).

#### Verification Gate
- [ ] Add sample fixture files in `crates/invaria-cli/tests/fixtures/` (one `.har` and one minimal Playwright `trace.zip` including a `resources/<sha1>` body).
- [ ] Unit tests verify both parsers produce identical `RecordedExchange` records, strip static assets, normalize `/api/invoices/550e8400-e29b-41d4-a716-446655440000` to `/api/invoices/{uuid}`, and extract `order_id` from nested JSON.

---

### Phase 3: HTTP/2 Client, `tenant_isolation` Engine & Canary Oracle

**Status:** Not Started

**Objective:** Deliver the core "Headless Autorize + Zero-False-Positive Canary Oracle" engine.

#### Tasks
- [ ] `src/engine/client.rs`:
  - Wrap `reqwest::Client` configured with `rustls`, HTTP/2 support, configurable timeout, and disabled automatic redirect following (so `302` redirects to login pages are visible as `302`, not silently followed to `200`).
  - Enforce `SafetyGate::check_and_wait(&url, &method)` inside the single `send()` choke point so no engine can bypass safety checks.
- [ ] `src/oracle/canary.rs`:
  - Build `CanaryOracle` using `aho_corasick::AhoCorasick` constructed from `source_actor.canaries`.
  - Return exact matched canary labels (never dumping full sensitive payloads unnecessarily) plus response status and byte offset.
- [ ] `src/engine/isolation.rs`:
  - Select all recorded exchanges matching the `tenant_isolation` rule's methods and not excluded by `ignore_paths`.
  - Deduplicate identical `(method, exact_url, request_body)` calls to keep CI runs fast.
  - For each candidate exchange and each `test_actor` (plus an optional unauthenticated actor if listed):
    - Clone request headers, strip original `Authorization` and `Cookie` headers, and inject the `test_actor` auth header.
    - Replay the request against `target.base_url` (rewriting only scheme/host/port from the recorded URL to the live staging `base_url`).
    - Run `CanaryOracle` over the response body and headers.
    - Record a `Violation` only if a deterministic assertion fails (e.g., `forbid_source_canaries: true` triggered a canary match, or an optional `forbid_status_2xx: true` rule was explicitly set).
  - Support `--dry-run`: print the exact planned request count, endpoints, and actors without sending network traffic.

#### Verification Gate
- [ ] Unit/mock tests (using `tokio` + local Axum mock server) confirm:
  - A leaked canary in `200 OK` produces a `Violation` (Exit Code `1`).
  - A public endpoint returning `200 OK` without any canary produces zero false positives (Exit Code `0`).
  - A `403 Forbidden` produces Exit Code `0`.

---

### Phase 4: Business Logic Engines (`workflow_order` & `idempotency_concurrency`)

**Status:** Not Started

**Objective:** Implement the two engines that differentiate Invaria from traditional OpenAPI fuzzers: state-machine step-skipping and synchronized HTTP/2 concurrency testing.

#### Tasks
- [ ] `src/engine/workflow.rs` (`workflow_order`):
  - Find the template requests matching each step's `match: "METHOD /path"` from the ingested trace.
  - Implement a lightweight JSON dot-path extractor (`$.id`, `$.data.order_id`) on `serde_json::Value`.
  - Execute the sequence for the configured actor while omitting any step listed in `skip_steps`:
    - Run step 1 (e.g., `POST /api/orders`), extract variables (`order_id`), substitute `{order_id}` into subsequent step URLs and JSON bodies.
    - Skip `confirm_payment`.
    - Execute `POST /api/orders/{order_id}/fulfill`.
  - Evaluate `assert.expect_status_in` (default `[400, 403, 409, 422]`). If the server responds outside the allowed rejection statuses (e.g., `200 OK`), emit a deterministic `Violation` with the exact executed step sequence.
- [ ] `src/engine/concurrency.rs` (`idempotency_concurrency`):
  - Locate the matching template request from the trace (or explicit body/path override in config).
  - Warm up the shared `reqwest::Client` connection pool to the target host so TCP/TLS/HTTP/2 negotiation is already established before the burst.
  - Spawn `concurrency` (e.g., `15`–`20`) `tokio::spawn` tasks sharing an `Arc<tokio::sync::Barrier>`.
  - Each task prepares its `reqwest::Request` completely, calls `barrier.wait().await`, and fires simultaneously on the same tick.
  - Collect all response statuses, count responses in `200..=299`, and assert `count_2xx <= assert.max_2xx_responses`.
  - Note: Bypass the per-second steady-state governor spacing only inside the synchronized burst after verifying `concurrency <= 50` hard cap and `allowed_hosts` safety check.

#### Verification Gate
- [ ] Mock Axum tests prove:
  - Calling `/fulfill` without `/pay` returning `200` triggers a `workflow_order` violation; returning `409 Conflict` passes.
  - An unprotected coupon handler with an async `tokio::time::sleep(15ms)` between read and write yields multiple `200 OK` responses under `concurrency: 15` and triggers an `idempotency_concurrency` violation; wrapping it in an atomic Mutex/check passes with `max_2xx_responses: 1`.

---

### Phase 5: Developer Experience (`init`, Terminal Reports & SARIF 2.1.0)

**Status:** Not Started

**Objective:** Make the CLI effortless to adopt in under 2 minutes and natively integrated into GitHub Pull Requests.

#### Tasks
- [ ] `src/commands/init.rs` (`invaria init`):
  - Accept `--trace <har-or-zip>` and `--out invariants.yaml`.
  - Inspect the trace automatically: detect base host, list discovered normalized API endpoints, detect auth header type (`Authorization` vs `Cookie`), and generate a heavily commented, ready-to-edit `invariants.yaml` with:
    - Top line `# yaml-language-server: $schema=./schemas/invariants.schema.json`
    - Pre-populated `allowed_hosts` from the trace host
    - Starter `tenant_isolation` rule and commented templates for `workflow_order` and `idempotency_concurrency`.
- [ ] `src/report/terminal.rs`:
  - Render a crisp summary table using `comfy-table` + `owo-colors` (auto-disabling ANSI colors when stdout is not a TTY or `NO_COLOR` is set): Rule ID, Type, Requests Sent, Status (`PASS` / `FAIL`), Duration.
  - For each `Violation`, print:
    - Clear plain-English summary (e.g., `Tenant leak: actor 'tenant_b' received canary 'CANARY_TENANT_A_9941' from GET /api/invoices/inv-101`).
    - A redacted, copy-pasteable `curl` command using `$TEST_TOKEN_TENANT_B` so the developer can reproduce the bug locally in 5 seconds.
- [ ] `src/report/sarif.rs`:
  - Emit valid SARIF 2.1.0 accepted by `github/codeql-action/upload-sarif@v3`:
    - Include `tool.driver.name = "Invaria"`, `version`, `informationUri`, and `rules[]` definitions for `INV-001` (Tenant Isolation / BOLA), `INV-002` (Workflow Order Violation), and `INV-003` (Idempotency / Race Condition).
    - Map every violation to a result with `level: "error"`, redacted evidence snippet, and `physicalLocation.artifactLocation.uri` pointing to `invariants.yaml` (required by GitHub Code Scanning to attach alerts cleanly).
- [ ] Add `--json <PATH>` output for machine consumption in custom CI pipelines.

#### Verification Gate
- [ ] Run `invaria init` against a fixture HAR and validate the generated YAML parses back cleanly via `invaria verify --dry-run`.
- [ ] Validate generated SARIF output against the SARIF 2.1.0 required fields (schema URI, `runs[0].tool.driver.rules`, `results[].ruleId`, non-empty `locations`, zero raw secret tokens).

---

### Phase 6: Self-Contained Vulnerable Demo API & Full E2E Test Suite

**Status:** Not Started

**Objective:** Give every GitHub visitor a "wow" moment in 30 seconds without needing their own Staging environment, while serving as the CLI's automated regression harness.

#### Tasks
- [ ] `examples/demo-api/src/main.rs`: Build a fast, zero-DB in-memory Axum server (`--port 4000`, `--patched` flag to toggle fixes on/off) with two seeded tenants (`tenant_a` with canary `CANARY_TENANT_A_9941` inside invoice notes, and `tenant_b`):
  - **Bug 1 (BOLA/IDOR):** `GET /api/invoices/:id` verifies the JWT/Bearer token is valid, but forgets to check `invoice.tenant_id == user.tenant_id` unless `--patched` is enabled.
  - **Bug 2 (Step-Skipping):** `POST /api/orders` -> `POST /api/orders/:id/pay` -> `POST /api/orders/:id/fulfill`. Without `--patched`, `/fulfill` does not verify `status == Paid` and returns `200 OK`.
  - **Bug 3 (Race Condition):** `POST /api/coupons/redeem` checks `used == false`, yields across a small async boundary (`tokio::time::sleep(Duration::from_millis(20))` simulating a non-transactional DB query), and then sets `used = true`. With `--patched`, it uses an atomic lock/transaction so only 1 of 15 parallel requests returns `200 OK`.
- [ ] `examples/demo-api/sample-trace.har` & `invariants.yaml`: Include a realistic recorded trace of `tenant_a` using the API and a ready-to-run `invariants.yaml` targeting `localhost:4000`.
- [ ] `crates/invaria-cli/tests/e2e_demo_api.rs`:
  - Spawn `demo-api` on an ephemeral local port in vulnerable mode -> invoke compiled `invaria` binary -> assert Exit Code `1` and exactly 3 violations (`INV-001`, `INV-002`, `INV-003`) in both JSON and SARIF outputs.
  - Spawn `demo-api` with `--patched` -> invoke `invaria` -> assert Exit Code `0` and 0 violations.

#### Verification Gate
- [ ] `cargo test --workspace` executes all unit tests + both full E2E runs (vulnerable + patched) in less than 10 seconds with 100% pass rate.

---

### Phase 7: GitHub Publishing, Cross-Platform Releases & Developer Docs

**Status:** Not Started

**Objective:** Package the repository so it looks like a mature, trustworthy open-source security tool on Day 1.

#### Tasks
- [ ] `.github/workflows/ci.yml`: Run on every push and PR across `ubuntu-latest`, `macos-latest`, and `windows-latest`:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - Verify `schemas/invariants.schema.json` matches `invaria schema` output (prevents schema drift).
- [ ] `.github/workflows/release.yml`: Trigger on git tags (`v*.*.*`). Build static binaries for `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, and `x86_64-pc-windows-msvc`, attach `SHA256SUMS.txt`, and publish GitHub Release artifacts (optionally configured via `cargo-dist` or standard Rust cross-compilation matrix + shell/PowerShell one-line installer).
- [ ] `README.md` (Developer-First Structure):
  - **Hero & Problem Statement (3 lines):** "Deterministic CI gate for API authorization (BOLA/IDOR), workflow step-skipping, and race conditions. Zero LLM noise. Single Rust binary."
  - **30-Second Local Demo:** Exact 3-command block to run `demo-api`, run `invaria verify` (see 3 real failures with redacted curl repros), and re-run with `--patched` (green pass).
  - **How It Works (Mermaid diagram):** Playwright/HAR Trace -> Entity Graph -> Safety Gate -> 3 Verifiers -> Canary Oracle -> GitHub SARIF.
  - **Copy-Paste GitHub Actions Workflow:** Ready-to-use YAML showing Playwright trace capture + `invaria verify` + `upload-sarif`.
  - **Safety Guarantees Section:** Explicitly highlight `allowed_hosts`, env-only secrets, automatic redaction, and read-only default to immediately earn CTO/developer trust.
- [ ] `SECURITY.md`, `CONTRIBUTING.md`, and `LICENSE-MIT`: Add standard responsible-disclosure policy, local dev setup guide, and explicit legal/ethical use notice ("Run exclusively against staging, preview, or local environments you own or have written authorization to test").

#### Verification Gate
- [ ] Dry-run all commands listed in `README.md` from a fresh terminal to verify every single command works verbatim.
- [ ] Confirm `cargo publish --dry-run -p invaria-cli` passes cleanly.
