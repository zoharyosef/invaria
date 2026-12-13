Toolchain & Style: Rust stable (Edition 2024). Strict UTF-8 and LF line endings enforced via .editorconfig and .gitattributes. Run cargo fmt --check and cargo clippy --all-targets -- -D warnings before completing any phase.
Error Handling: Zero .unwrap() or .expect() in src/ (allowed only in #[cfg(test)] and tests/). Use thiserror for typed library/domain errors and anyhow at the CLI boundary (main.rs).
Deterministic Exit Codes:
0 — All invariant rules passed.
1 — One or more security/business-logic invariant violations detected.
2 — Configuration error, safety gate block, invalid trace file, or network/runtime failure.
Zero Secret Leakage: Tokens are loaded exclusively from environment variables referenced by token_env. Never log, serialize, or print raw Authorization, Cookie, Set-Cookie, X-API-Key, or resolved token values in stdout, debug traces, reproduction curl snippets, or SARIF reports. Replace them with $ENV_VAR_NAME placeholders.
Mandatory Safety Gate: Every outbound HTTP request across all engines must pass through guard::SafetyGate. Requests to hosts not listed in target.allowed_hosts must hard-fail with Exit Code 2 before opening a socket.
No AI/LLM Dependencies in Core: The OSS CLI binary must be 100% deterministic, offline-capable (against local/staging targets), and compiled to a single static binary with rustls (no system OpenSSL dependency).