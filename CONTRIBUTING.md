# Contributing to `coldanvil`

Thank you for helping harden mechanical execution interlocks for AI coding agents. Read [`CHARTER.md`](CHARTER.md) for the seven design rules and [`AGENTS.md`](AGENTS.md) for house rules.

## House Rules (Ponytail)

1. **Zero external crates, zero `unsafe`.** Keep `[dependencies]` in [`Cargo.toml`](Cargo.toml) completely empty and `#![forbid(unsafe_code)]` intact. Deterministic builds, zero supply-chain bloat, and `<5 ms` hook execution are non-negotiable.
2. **Zero runtime dependencies in polyglot wrappers.** Both [`npm/coldanvil/`](npm/coldanvil/) (Node 22+ ESM) and [`sdk/python/`](sdk/python/) (Python 3.11+ stdlib, `mypy --strict` clean) wrap the compiled native binary directly via `execFile`/`subprocess` with `shell=False`.
3. **Verify mechanically before opening a PR.** Every change must pass the full matrix locally:

```bash
cargo test --all-targets
cargo build --release
node --test npm/coldanvil/test.mjs
python3 -B -m unittest discover -s sdk/python/tests -v
./target/release/coldanvil demo
./target/release/coldanvil hygiene .
```

If `mypy` is installed, also verify strict typing on the Python SDK:

```bash
mypy --strict sdk/python/coldanvil sdk/python/tests
```

## Repository Layout

| Path | Purpose |
|---|---|
| [`src/`](src/) | Zero-dependency Rust CLI & library (`freeze`, `gate`, `ledger`, `witness`, `tx`, `hygiene`, `receipt`, `hook`, `demo`) |
| [`tests/`](tests/) | Soundness and end-to-end integration tests |
| [`npm/coldanvil/`](npm/coldanvil/) | Zero-dep Node 22+ CLI shim (`npx coldanvil`) and typed ESM SDK |
| [`sdk/python/`](sdk/python/) | Zero-dep Python 3.11+ CLI shim (`uvx coldanvil`) and `mypy --strict` SDK |
| [`action.yml`](action.yml) | Composite GitHub Action for building and running `coldanvil` in CI |
| [`.github/workflows/`](.github/workflows/) | SHA-pinned CI, secret scanning, and cross-platform release workflows |

## Commit Hygiene

`coldanvil hygiene .` scans tracked files and `HEAD` commit metadata on every push:

- Use a GitHub noreply email (`@users.noreply.github.com`) for commit author and committer.
- Omit `Co-authored-by:`, `Signed-off-by:`, and `Generated-with:` trailers.
- Never commit secrets, private IP addresses, local user home directories, or external URLs outside the allowlist in [`src/hygiene.rs`](src/hygiene.rs). Use relative links or `example.com` in docs and tests.

## Security Reports

Do not open public issues for undisclosed security bugs. See [`SECURITY.md`](SECURITY.md) for private reporting instructions.
