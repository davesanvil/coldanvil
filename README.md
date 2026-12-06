# coldanvil

![coldanvil live demo](assets/coldanvil-demo.svg)

**Hot prompts bend; cold iron doesn't.**

`coldanvil` is a zero-dependency, `#![forbid(unsafe_code)]` Rust CLI, library, and polyglot SDK (`Rust`, `Node.js`, `Python`, `GitHub Actions`) that puts mechanical execution interlocks around AI coding agents across **Claude Code**, **Google Antigravity (`agy`)**, **OpenAI Codex CLI**, and **OpenClaw**:

1. **Frozen Merkle artifact gates** ([`src/freeze.rs`](src/freeze.rs), [`src/gate.rs`](src/gate.rs), [`src/ledger.rs`](src/ledger.rs)) — `O_NOFOLLOW` SHA-256 workspace snapshots, strict `write_scope` path containment, normalized cross-model-family review (`anthropic` ≠ `google` ≠ `openai` ≠ `xai`), sticky re-reviewers, and a stateful `MAX_ROUNDS = 3` human escalation cap stored in an out-of-band HMAC-chained ledger.
2. **First-hand check witnessing** ([`src/witness.rs`](src/witness.rs)) — Executes required checks (`coldanvil witness unit -- pytest -q`), binds `exit_code` and output SHA-256 blobs to the exact workspace `tree_digest`, catches impure tests that mutate tracked files mid-run, blocks post-test "cleanup" edits (`StaleDigest`), and flags fail-then-pass flake laundering (`FlakeDetected`).
3. **Reconcile-first CAS rollback** ([`src/tx.rs`](src/tx.rs)) — Durable atomic write-ahead journal with per-key compare-and-swap provenance (`target.landed(op_id)`). Write timeouts flip to `Unknown` (forbidding blind retries until `reconcile()` inspects live state), and racing peer conflicts on untouched keys never block `Partial` rollback of keys `coldanvil` actually wrote.
4. **Pre-publish hygiene & signed receipts** ([`src/hygiene.rs`](src/hygiene.rs), [`src/receipt.rs`](src/receipt.rs)) — Null-byte-resilient leak scanner (catching JSON `"api_key"` secrets, private keys, home paths, and unauthorized hosts while exempting `dependabot[bot]` trailers) paired with dual `HMAC-SHA256` + OpenSSH `Ed25519` (`SSHSIG`) PR proof receipts (`-----BEGIN COLDANVIL RECEIPT-----`).

Read the full design rationale in [`CHARTER.md`](CHARTER.md), release notes in [`CHANGELOG.md`](CHANGELOG.md), contributor rules in [`CONTRIBUTING.md`](CONTRIBUTING.md), and vulnerability reporting scope in [`SECURITY.md`](SECURITY.md).

---

## Install & Run Everywhere

### Rust (Source — `0` external crates, `~1.5s` release build)

```bash
cargo build --release
./target/release/coldanvil demo
./target/release/coldanvil bench --iters 2000
./target/release/coldanvil init --root /path/to/repo
```

### Node.js (zero-dep Node 22+ ESM SDK — [`npm/coldanvil/`](npm/coldanvil/))

*(Wraps the compiled native `coldanvil` binary via `COLDANVIL_BIN`, repo `target/release/`, or `PATH`.)*

```bash
node npm/coldanvil/bin/coldanvil.js demo
```

```js
import coldanvil from "coldanvil";

const snap = coldanvil.freeze(".");
const scan = coldanvil.hygiene(".");
const perf = coldanvil.bench({ iters: 500 });
console.log({ digest: snap.digest, clean: scan.clean, meanUs: perf.meanUs });
```

### Python (zero-dep `mypy --strict` SDK — [`sdk/python/`](sdk/python/))

*(Wraps the compiled native `coldanvil` binary via `COLDANVIL_BIN`, repo `target/release/`, or `PATH`.)*

```bash
PYTHONPATH=sdk/python python3 -m coldanvil demo
```

```python
import coldanvil

snap = coldanvil.freeze(".")
scan = coldanvil.hygiene(".")
perf = coldanvil.bench(iters=500)
print(snap.digest, scan.clean, perf.mean_us)
```

### GitHub Actions ([`action.yml`](action.yml))

```yaml
- name: Run coldanvil pre-publish hygiene
  uses: davesanvil/coldanvil@<release-commit-sha>
  with:
    args: hygiene .
```

---

## Core Commands

| Command | Purpose |
|---|---|
| `coldanvil freeze [--root DIR]` | Compute deterministic `O_NOFOLLOW` SHA-256 Merkle tree digest (`mode` + `symlink` + `UTF-8` path + bytes). |
| `coldanvil init [--root DIR]` | Generate `coldanvil.toml` and harness lifecycle hook configs (`.claude/`, `.agents/`, `.codex/`). |
| `coldanvil witness <id> -- <cmd...>` | Run a check first-hand, store output blob, and bind result to the live `tree_digest`. |
| `coldanvil hygiene [ROOT]` | Scan tracked files and `HEAD` commit metadata for secrets, IPs, home paths, and banned trailers. |
| `coldanvil hook <claude\|agy\|codex> <event>` | Evaluate `SessionStart`, `PreToolUse`, `PostToolUse`, or `Stop` hook payloads in `<5ms`. |
| `coldanvil demo` | Run 3 live local filesystem/CAS agent failure traps plus a clean signed-receipt pass. |
| `coldanvil bench [--iters N]` | Measure end-to-end Merkle `freeze` + `write_scope` + `gate` + JSON hook latency. |

---

## Drop-In Harness Hooks

Running `coldanvil init` writes ready-to-use lifecycle hooks, or this repository can be loaded directly as a plugin via [`.antigravity-plugin/plugin.json`](.antigravity-plugin/plugin.json), [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json), [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json), and [`hooks.json`](hooks.json).

### Claude Code (`.claude/settings.json`)

```json
{
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "coldanvil hook claude session-start" }] }],
    "PreToolUse": [{
      "matcher": "Bash|Edit|Write|MultiEdit|mcp__.*",
      "hooks": [{ "type": "command", "command": "coldanvil hook claude pre-tool", "timeout": 5 }]
    }],
    "PostToolUse": [{
      "matcher": "Bash|Edit|Write|MultiEdit|mcp__.*",
      "hooks": [{ "type": "command", "command": "coldanvil hook claude post-tool", "timeout": 10 }]
    }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "coldanvil hook claude stop", "timeout": 15 }] }]
  }
}
```

### Google Antigravity (`.agents/hooks.json`)

See [`hooks.json`](hooks.json) for the complete `SessionStart`, `PreToolUse`, `PostToolUse`, and `Stop` configuration.

### OpenAI Codex CLI (`.codex/config.toml`)

Parses multi-file `apply_patch` payloads to enforce `write_scope` before hunks land on disk, records `PostToolUse` check runs, and blocks `Stop` when required checks are `not_run`, `stale_digest`, or `flake_detected`.

---

## License

MIT — see [`LICENSE`](LICENSE).
