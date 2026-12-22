# Changelog

All notable changes to `coldanvil` are documented in this file.
This project follows Semantic Versioning.

## [Unreleased]

## [0.3.0] - 2026-12-22

### Security
- `receipt` is built only from a recorded `apply` decision for the current tree, with the recorded author, reviewer, families, and check output digests. It no longer issues a receipt without a handoff.
- Snapshots refuse file names that are not in canonical form instead of rewriting them, always cover tracked files and every `.gitignore`, and follow git's own ignore rules for untracked ones.
- A handoff cannot be replaced while active. `handoff clear` ends one from an interactive terminal and records the reason.
- Required checks are bound to their `coldanvil.toml` commands when the handoff is locked.
- The gate refuses model families it does not recognise.
- `PostToolUse` no longer records check results. Only `witness`, which runs the check itself, does.
- `Stop` stays blocked at the round cap until a human clears the handoff.
- A missing state file or a shortened ledger blocks both gates. Ledger appends take a lock.
- The pre-tool hook recognises more path arguments and command spellings, follows symlinks, and denies supervisor commands (`handoff`, `gate`, unconfigured `witness`).
- Ed25519 verification requires `--allowed-signers`. `--ed25519` fails if signing fails.
- Key files are created without following links; signature checks use a private temporary directory.
- The leak scanner recognises prefixed names such as `DB_PASSWORD`, more symbols in values, and GitLab, newer GitHub and Slack, and JWT formats.

### Changed
- **Upgrading:** a ledger written by 0.2.x has no recorded head and will not verify. Run `coldanvil handoff clear --reason upgrade` in a terminal to archive it and start a new one. The same applies if you delete a checkout and re-create it at the same path. Snapshot digests may differ where ignore rules were previously misread.
- `handoff init` fails if a required check has no command in `coldanvil.toml`.
- `init` no longer installs a `PostToolUse` hook, and covers `NotebookEdit`.
- Files are hashed in chunks rather than read whole.
- Release builds check that the tag matches the crate version, publish build provenance attestations, and stop at a draft release so the files can be checked before publishing.

## [0.2.0] - 2026-12-05

### Added
- **Node.js polyglot shim & typed SDK (`npm/coldanvil/`):** Zero-dependency Node 22+ ESM wrapper (`freeze`, `hygiene`, `demo`, `bench`, `hook`, `version`) with full TypeScript declarations (`index.d.ts`), `npx coldanvil` CLI shim (`bin/coldanvil.js`), and `node --test` integration suite tested against the compiled binary.
- **Python polyglot shim & typed SDK (`sdk/python/`):** Zero-dependency Python 3.11+ stdlib wrapper (`mypy --strict` clean, PEP 561 `py.typed`), `uvx coldanvil` / `python -m coldanvil` CLI entry point, and `unittest` integration suite tested against the compiled binary.
- **SHA-pinned cross-platform release workflow (`.github/workflows/release.yml`):** Tag-driven (`v*`) builds for Linux (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`) with `SHA256SUMS.txt` generation and automated GitHub Release publishing.
- **Hero terminal demo card (`assets/coldanvil-demo.svg`):** Forged-charcoal and ember-gold vector terminal showcase of `"The Three Lies"` and verified PR receipt embedded in [`README.md`](README.md).
- **Community & contributor files:** [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CHANGELOG.md`](CHANGELOG.md), structured GitHub issue templates (`.github/ISSUE_TEMPLATE/`), and pull request checklist (`.github/PULL_REQUEST_TEMPLATE.md`).

### Changed
- Expanded [`.github/workflows/ci.yml`](.github/workflows/ci.yml) to verify Rust tests, release build, Node SDK tests, Python SDK tests, live demo, and repository hygiene on every push and pull request.
- Added `www.w3.org` to `ALLOWED_HOSTS` in [`src/hygiene.rs`](src/hygiene.rs) so standards-compliant standalone SVG XML namespace declarations pass hygiene scanning cleanly.
- Updated harness plugin manifests (`.claude-plugin/`, `.antigravity-plugin/`, `.codex-plugin/`) and crate version to `0.2.0`.

## [0.1.0] - 2026-12-05

### Added
- Initial zero-dependency, `#![forbid(unsafe_code)]` Rust CLI and library (`src/`).
- `O_NOFOLLOW` SHA-256 Merkle workspace snapshots, exact diffing, and directory-boundary `write_scope` globs (`src/freeze.rs`).
- Cross-model-family review gate with identity normalization, contributor-family exclusion, sticky re-reviewers, and `MAX_ROUNDS = 3` human escalation in an out-of-band HMAC-chained ledger (`src/gate.rs`, `src/ledger.rs`).
- First-hand check witnessing with stale-digest invalidation, impure-check mutation detection, and fail-then-pass flake detection (`src/witness.rs`).
- Durable compare-and-swap transaction journal with `UNKNOWN` timeout quarantine, `reconcile()`, and per-key provenance `PARTIAL` rollback (`src/tx.rs`).
- Null-byte-resilient pre-publish hygiene scanner (`src/hygiene.rs`) and dual `HMAC-SHA256` + OpenSSH `Ed25519` (`SSHSIG`) PR receipts (`src/receipt.rs`).
- Multi-harness lifecycle hooks for Claude Code, Google Antigravity (`agy`), and OpenAI Codex CLI (`src/hook.rs`, `hooks.json`), composite GitHub Action (`action.yml`), and `"The Three Lies"` live demo (`src/demo.rs`).
