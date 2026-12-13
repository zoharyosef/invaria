# Contributing to Invaria

Thank you for contributing to Invaria!

## Local Development Setup

- Install **Rust stable** (Edition 2024, MSRV `1.85`) with `rustfmt` and `clippy`.
- All files must use **UTF-8** and **LF** (`\n`) line endings (enforced by `.editorconfig` and `.gitattributes`).

## Engineering Standards

1. **Zero `.unwrap()` or `.expect()` in `src/`**: Enforced via Clippy (`unwrap_used = "deny"`, `expect_used = "deny"`). Allowed only inside `#[cfg(test)]` and `tests/`.
2. **Typed Errors**: Use `thiserror` in library/domain modules (`crates/invaria-cli/src/error.rs`) and `anyhow` only at the CLI boundary (`main.rs`).
3. **Zero Secret Leakage**: All logs, terminal reports, reproduction `curl` snippets, JSON, and SARIF outputs must pass through `Redactor` and use `$ENV_VAR_NAME` placeholders.
4. **Mandatory `SafetyGate`**: Every outbound HTTP call must pass through `SafeHttpClient` and `guard::SafetyGate`.
5. **No OpenSSL / No LLM Dependencies**: Keep the binary 100% deterministic, offline-capable against local/staging targets, and built with `rustls`.

## Verification Checklist

Run these commands before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

If you modify `crates/invaria-cli/src/config/model.rs`, regenerate the JSON Schema:

```bash
cargo run -p invaria-cli -- schema --out schemas/invariants.schema.json
```
