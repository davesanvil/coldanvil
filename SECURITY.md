# Security Policy

## Reporting a Vulnerability

Private vulnerability reporting is enabled on this repository. To report a security issue privately, open the **Security** tab on GitHub, select **Advisories**, and click **Report a vulnerability**.

Please do not report undisclosed vulnerabilities, credentials, tokens, or sensitive logs in public issues or pull requests.

## Scope

This repository contains the `coldanvil` Rust execution interlock CLI and library (`src/`), multi-harness lifecycle hook manifests (`.antigravity-plugin/`, `.claude-plugin/`, `.codex-plugin/`, `hooks.json`), a repository leak hygiene scanner (`src/hygiene.rs`), and secret-scanning CI workflows (`.github/workflows/`). Reports covering symlink/TOCTOU escapes in `freeze.rs`, cross-family or round-cap bypasses in `gate.rs` and `ledger.rs`, evidence-grading bypasses in `witness.rs`, state-corruption bugs in `tx.rs`, or secret-detection bypasses in `hygiene.rs` are welcome.
