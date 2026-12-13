# Security Policy

## Authorized Use Notice

**Run Invaria exclusively against staging, preview, or local environments you own or have written authorization to test.**

Do not point Invaria at production systems or third-party infrastructure without explicit written permission. Invaria enforces a mandatory `target.allowed_hosts` boundary (`guard::SafetyGate`) and blocks requests to unlisted hosts before opening a socket.

## Security Design Guarantees

- **Env-Only Secrets**: Actor credentials are loaded solely from environment variables referenced by `token_env`.
- **Zero Secret Leakage**: Raw `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and resolved token values are scrubbed by `Redactor` and replaced with `$ENV_VAR_NAME` placeholders in terminal output, reproduction `curl` commands, JSON reports, and SARIF 2.1.0 uploads.
- **Read-Only Default**: Mutating HTTP methods (`PUT`, `PATCH`, `DELETE`) are blocked during replay unless explicitly enabled via `allow_mutations: true` or `--allow-mutations`.
- **Rate & Concurrency Caps**: Steady-state traffic is rate-limited via `target.max_rps`, and synchronized concurrency bursts are hard-capped at `50` simultaneous requests.

## Reporting a Vulnerability

If you discover a security vulnerability in Invaria (such as secret redaction bypass or `SafetyGate` bypass), please **do not** open a public issue.

Report it privately via GitHub Security Advisories or email `zoharyosef1@gmail.com` with:
- A clear description of the vulnerability and reproduction steps.
- Affected version or commit SHA.
- Any suggested remediation.

We will acknowledge reports within 48 hours and coordinate a fix before public disclosure.
