# Invaria

[![CI](https://github.com/zoharyosef/invaria/actions/workflows/ci.yml/badge.svg)](https://github.com/zoharyosef/invaria/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE-MIT)

Deterministic CI gate for API authorization (BOLA/IDOR), workflow step-skipping, and race conditions.
Zero LLM noise.
Single Rust binary.

---

## What It Catches (Example Output)

Point `invaria` at a Playwright `trace.zip` or HAR 1.2 recording and a concise `invariants.yaml` contract:

```yaml
# yaml-language-server: $schema=./schemas/invariants.schema.json
version: 1
target:
  base_url_env: INVARIA_BASE_URL
  allowed_hosts: ["127.0.0.1", "*.staging.internal"]
trace_source:
  type: playwright_zip
  path: trace.zip
  recorded_as: tenant_a
actors:
  tenant_a:
    auth_header: Authorization
    token_env: DEMO_TOKEN_TENANT_A
    token_prefix: "Bearer "
    canaries: ["CANARY_TENANT_A_9941"]
```

When invariants fail, `invaria verify` exits with code `1` and prints redacted, copy-pasteable `curl` reproductions:

```text
┌──────────────────────────────┬─────────────────────────┬───────────────┬────────┬──────────┐
│ Rule ID                      ┆ Type                    ┆ Requests Sent ┆ Status ┆ Duration │
╞══════════════════════════════╪═════════════════════════╪═══════════════╪════════╪══════════╡
│ tenant-isolation-invoices    ┆ tenant_isolation        ┆ 1             ┆ FAIL   ┆ 8 ms     │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┤
│ order-payment-before-fulfill ┆ workflow_order          ┆ 2             ┆ FAIL   ┆ 1 ms     │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌┤
│ coupon-single-use-race       ┆ idempotency_concurrency ┆ 15            ┆ FAIL   ┆ 30 ms    │
└──────────────────────────────┴─────────────────────────┴───────────────┴────────┴──────────┘

Detected 3 invariant violation(s):

  1. [INV-001 / tenant-isolation-invoices] Tenant leak: actor 'tenant_b' received canary 'CANARY_TENANT_A_9941' from GET /api/invoices/inv-101 (HTTP 200)
     Evidence: Matched canary 'CANARY_TENANT_A_9941' in response body at byte offset 67 (status 200)
     Reproduce: curl -i -X GET -H "Authorization: Bearer $DEMO_TOKEN_TENANT_B" 'http://127.0.0.1:4000/api/invoices/inv-101'
```

---

## Installation

### Prebuilt Static Binaries (GitHub Releases)

Download the archive for your platform from [GitHub Releases](https://github.com/zoharyosef/invaria/releases):

```bash
# Linux (x86_64 static musl binary)
curl -fsSL https://github.com/zoharyosef/invaria/releases/download/v0.1.0/invaria-v0.1.0-x86_64-unknown-linux-musl.tar.gz \
  | tar -xz -C /usr/local/bin
```

### Build From Source

```bash
cargo install --locked --git https://github.com/zoharyosef/invaria invaria-cli
```

---

## 30-Second Local Demo

Experience Invaria against the self-contained vulnerable `demo-api` (three real bugs: BOLA/IDOR, payment step-skipping, and a coupon race condition). Pre-build the workspace binaries upfront so startup is instantaneous and the PID belongs directly to `demo-api`:

### Linux / macOS (bash/zsh)

```bash
# 1. Build both binaries once upfront
cargo build --workspace

# 2. Start vulnerable demo-api, then run invaria verify (exits 1 with 3 violations)
./target/debug/demo-api --port 4000 &
DEMO_PID=$!
sleep 1

INVARIA_BASE_URL=http://127.0.0.1:4000 DEMO_TOKEN_TENANT_A=demo-token-tenant-a DEMO_TOKEN_TENANT_B=demo-token-tenant-b \
  ./target/debug/invaria verify --config examples/demo-api/invariants.yaml

kill $DEMO_PID

# 3. Restart with --patched and re-run (exits 0 — green pass)
./target/debug/demo-api --port 4000 --patched &
DEMO_PID=$!
sleep 1

INVARIA_BASE_URL=http://127.0.0.1:4000 DEMO_TOKEN_TENANT_A=demo-token-tenant-a DEMO_TOKEN_TENANT_B=demo-token-tenant-b \
  ./target/debug/invaria verify --config examples/demo-api/invariants.yaml

kill $DEMO_PID
```

### Windows (PowerShell)

```powershell
# 1. Build both binaries once upfront
cargo build --workspace

# 2. Start vulnerable demo-api.exe directly, then run invaria verify (exits 1 with 3 violations)
$demo = Start-Process -PassThru -NoNewWindow .\target\debug\demo-api.exe -ArgumentList "--port 4000"
Start-Sleep -Seconds 1
$env:INVARIA_BASE_URL = "http://127.0.0.1:4000"; $env:DEMO_TOKEN_TENANT_A = "demo-token-tenant-a"; $env:DEMO_TOKEN_TENANT_B = "demo-token-tenant-b"
.\target\debug\invaria.exe verify --config examples/demo-api/invariants.yaml
Stop-Process -Id $demo.Id

# 3. Restart with --patched and re-run (exits 0 — green pass)
$demo = Start-Process -PassThru -NoNewWindow .\target\debug\demo-api.exe -ArgumentList "--port 4000 --patched"
Start-Sleep -Seconds 1
.\target\debug\invaria.exe verify --config examples/demo-api/invariants.yaml
Stop-Process -Id $demo.Id
```

---

## How It Works

Invaria ingests real E2E test traces (Playwright `trace.zip` or HAR 1.2)—requiring zero OpenAPI specs—and deterministically verifies security and business-logic invariants against your staging or local target:

```mermaid
flowchart LR
    Trace["Playwright trace.zip / HAR 1.2"] --> Graph["Entity Graph & Route Normalizer"]
    Graph --> Gate["SafetyGate (allowed_hosts, RPS, read-only default)"]
    Gate --> Isolation["tenant_isolation (BOLA / IDOR)"]
    Gate --> Workflow["workflow_order (Step-Skipping)"]
    Gate --> Concurrency["idempotency_concurrency (HTTP/2 Barrier Burst)"]
    Isolation --> Oracle["Canary Oracle (Aho-Corasick)"]
    Oracle --> Reports["Terminal / JSON / GitHub SARIF 2.1.0"]
    Workflow --> Reports
    Concurrency --> Reports
```

---

## Copy-Paste GitHub Actions Workflow

Install the `invaria` static binary, verify invariants against your staging/preview URL using a Playwright trace captured in CI, and upload SARIF 2.1.0 alerts directly to GitHub Code Scanning:

```yaml
name: API Invariants Gate
on: [pull_request]

jobs:
  invaria:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      # 1. Run your existing Playwright suite with `--trace on` to emit trace.zip

      # 2. Install Invaria static binary (pin to a published release tag, e.g. v0.1.0)
      - name: Install Invaria
        run: |
          curl -fsSL https://github.com/zoharyosef/invaria/releases/download/v0.1.0/invaria-v0.1.0-x86_64-unknown-linux-musl.tar.gz \
            | tar -xz -C /usr/local/bin

      # 3. Run Invaria against your staging/preview URL
      - name: Verify API invariants
        env:
          INVARIA_BASE_URL: ${{ vars.STAGING_BASE_URL }}
          TEST_TOKEN_TENANT_A: ${{ secrets.TEST_TOKEN_TENANT_A }}
          TEST_TOKEN_TENANT_B: ${{ secrets.TEST_TOKEN_TENANT_B }}
        run: |
          invaria verify \
            --config invariants.yaml \
            --sarif invaria.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: invaria.sarif
```

---

## Safety Guarantees

Invaria is designed for safe execution inside CI pipelines:

- **Hard `allowed_hosts` Gate**: Every outbound HTTP request passes through `guard::SafetyGate` with redirects disabled (`Policy::none()`). Any host not matching `target.allowed_hosts` (exact hostnames or `*.domain` wildcards; IP literals blocked unless explicitly listed) hard-fails with **Exit Code 2** before opening a socket.
- **Env-Only Secrets**: Tokens are resolved exclusively from environment variables referenced by `token_env`. Never commit secrets to `invariants.yaml`.
- **Automatic Redaction**: `Redactor` scrubs resolved tokens (including URL-encoded variants) and sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`) from error messages, terminal output, JSON, SARIF, and copy-pasteable `curl` reproductions using `$ENV_VAR_NAME` placeholders.
- **Read-Only Replay Default**: `PUT`, `PATCH`, and `DELETE` requests are blocked unless `allow_mutations: true` or `--allow-mutations` is explicitly specified.
- **Bounded Rate & Concurrency**: Steady-state traffic honors `target.max_rps`, and barrier-synchronized bursts enforce a hard cap of `concurrency <= 50`.

> Run Invaria exclusively against staging, preview, or local environments you own or have written authorization to test. See [SECURITY.md](SECURITY.md).

---

## CLI Commands & Exit Codes

- `invaria init --trace <PATH> --out <PATH>`: Inspect a `.har` or Playwright `trace.zip` and generate a starter `invariants.yaml`.
- `invaria verify --config <PATH> [--sarif <PATH>] [--json <PATH>] [--dry-run] [--allow-mutations] [--verbose]`: Execute configured invariant checks.
- `invaria schema --out <PATH>`: Export JSON Schema for IDE YAML autocomplete (`# yaml-language-server: $schema=./schemas/invariants.schema.json`).

| Exit Code | Meaning |
| --- | --- |
| `0` | All invariant rules passed. |
| `1` | One or more security or business-logic invariant violations detected (`INV-001`, `INV-002`, `INV-003`). |
| `2` | Configuration error, `SafetyGate` block, invalid trace file, or network/runtime failure. |

---

## License

Licensed under the [MIT License](LICENSE-MIT).
