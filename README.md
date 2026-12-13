# Invaria

Deterministic CI gate for API authorization (BOLA/IDOR), workflow step-skipping, and race conditions.
Zero LLM noise.
Single Rust binary.

---

## 30-Second Local Demo

Experience Invaria against the self-contained vulnerable `demo-api` (three real bugs: BOLA/IDOR, payment step-skipping, and a coupon race condition):

### Linux / macOS (bash/zsh)

```bash
# 1. Start the vulnerable demo API in the background
cargo run -p demo-api -- --port 4000 &

# 2. Run invaria verify (exits with code 1 and prints 3 violations + redacted curl repros)
INVARIA_BASE_URL=http://127.0.0.1:4000 DEMO_TOKEN_TENANT_A=demo-token-tenant-a DEMO_TOKEN_TENANT_B=demo-token-tenant-b \
  cargo run -p invaria-cli -- verify --config examples/demo-api/invariants.yaml

# 3. Restart with --patched and re-run (exits with code 0 — green pass)
kill %1 && cargo run -p demo-api -- --port 4000 --patched &
INVARIA_BASE_URL=http://127.0.0.1:4000 DEMO_TOKEN_TENANT_A=demo-token-tenant-a DEMO_TOKEN_TENANT_B=demo-token-tenant-b \
  cargo run -p invaria-cli -- verify --config examples/demo-api/invariants.yaml && kill %1
```

### Windows (PowerShell)

```powershell
# 1. Start the vulnerable demo API in the background
$demo = Start-Process -PassThru -NoNewWindow cargo -ArgumentList "run -p demo-api -- --port 4000"

# 2. Run invaria verify (exits with code 1 and prints 3 violations + redacted curl repros)
$env:INVARIA_BASE_URL = "http://127.0.0.1:4000"; $env:DEMO_TOKEN_TENANT_A = "demo-token-tenant-a"; $env:DEMO_TOKEN_TENANT_B = "demo-token-tenant-b"
cargo run -p invaria-cli -- verify --config examples/demo-api/invariants.yaml

# 3. Restart with --patched and re-run (exits with code 0 — green pass)
Stop-Process -Id $demo.Id
$demo = Start-Process -PassThru -NoNewWindow cargo -ArgumentList "run -p demo-api -- --port 4000 --patched"
cargo run -p invaria-cli -- verify --config examples/demo-api/invariants.yaml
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

Capture a Playwright trace from your normal CI test run, verify invariants against your staging/preview API, and surface findings directly in GitHub Code Scanning:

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
      # 2. Run Invaria against your staging/preview URL
      - name: Verify API invariants
        env:
          INVARIA_BASE_URL: ${{ secrets.STAGING_BASE_URL }}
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

- **Hard `allowed_hosts` Gate**: Every outbound HTTP request passes through `guard::SafetyGate`. Any host not matching `target.allowed_hosts` (exact hostnames or `*.domain` wildcards; IP literals blocked unless explicitly listed) hard-fails with **Exit Code 2** before opening a socket.
- **Env-Only Secrets**: Tokens are resolved exclusively from environment variables referenced by `token_env`. Never commit secrets to `invariants.yaml`.
- **Automatic Redaction**: `Redactor` scrubs resolved tokens and sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`) from logs, terminal output, JSON, SARIF, and copy-pasteable `curl` reproductions using `$ENV_VAR_NAME` placeholders.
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
