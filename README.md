<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img src="assets/banner-light.svg" width="100%" alt="coldanvil. Hot prompts bend; cold iron doesn't.">
</picture>

[![CI](../../actions/workflows/ci.yml/badge.svg?branch=main)](../../actions/workflows/ci.yml)

AI coding agents say "all tests pass" when a check never ran, or ran before the last edit. `coldanvil` hooks
into the agent, helps record what ran against which files, and can send the agent back when the two don't match.

One Rust binary with no dependencies and no `unsafe`. It has hooks for Claude Code, Google Antigravity (`agy`) and OpenAI Codex CLI.

## See it work

`coldanvil demo` runs three scripted failures and one clean change in a temporary folder:

![Terminal output of coldanvil demo: three traps caught, then a clean change accepted](assets/coldanvil-demo.svg)

## Quick start

Download a binary from the [latest release](../../releases/latest), or build it from a clone:

```sh
cargo build --release
./target/release/coldanvil demo
```

Put the binary on your `PATH`, then add it to a repository:

```sh
coldanvil init                      # writes coldanvil.toml and the hook files
$EDITOR coldanvil.toml              # set `unit` to your own test command
coldanvil handoff init --task fix-404 --owner me --scope 'src/**,tests/**' --require unit
coldanvil witness unit              # runs that command and ties the result to the current files
coldanvil status                    # what passed, what is stale, what never ran
```

`handoff init` locks the scope and the check commands, so run it yourself, not from the agent.

## What it catches

| The shortcut | What happens |
|---|---|
| Editing after the tests ran | The pass goes stale and the check has to run again |
| Leaving a check out of the summary | It shows as `not_run`, which is not a pass |
| Rerunning a failed test until it passes | It is marked as flaky, not green |
| Editing outside the agreed files | The edit is blocked, or flagged when the agent tries to finish |
| Retrying a write that timed out | It has to look at the live state first |

## Commands

| Command | What it does |
|---|---|
| `freeze` | Prints one digest of the folder: tracked files, plus untracked files that no in-tree `.gitignore` excludes, with mode and path |
| `handoff init ...` | Locks a task: scope, required checks and their commands from `coldanvil.toml`. Run by the supervisor, not the agent |
| `handoff clear --reason <text>` | Human override: ends the active handoff from an interactive terminal and records the reason in the ledger |
| `witness <id> [-- <cmd>]` | Runs a check and stores its result against that digest |
| `gate ...` | Records a cross-family review and decides `apply`, `revise`, `escalate_to_human` or `invalid`. Run by the supervisor |
| `receipt [--ed25519]` | Issues a signed receipt from the latest `apply` decision for the current tree |
| `receipt --verify [FILE] [--allowed-signers FILE]` | Verifies with this repository's HMAC key, or with an OpenSSH allowed-signers file you trust |
| `tx` | Applies, reconciles and rolls back a change in a local test store, a stand-in for an outside system |
| `hygiene` | Scans tracked files and the commit history for secrets, addresses and home paths |
| `status` | Shows what was touched and what has been checked |
| `demo`, `bench` | Shows the traps; measures the speed on your machine |

## Limits

> [!IMPORTANT]
> `coldanvil` is a guardrail for agents that cooperate, not a sandbox. An agent with a shell runs as you and can
> work around it. Keep branch protection, CI and a human review. The [threat model](#threat-model) says where it ends.

- The gate takes reviewer names and model families as they are given to it.
- `hygiene` is a second look for leaks. Use it beside a dedicated secret scanner.

## Threat model

`coldanvil` is a cooperative guardrail. It catches the shortcuts agents take under pressure. It does not contain a program that sets out to beat it.

**An agent running as your user can forge everything here.** It can read the HMAC key, rewrite the ledger, or run a copy of the binary under another name. If you need a hard boundary, run the agent as a different user or in a sandbox, and run `gate` and `receipt` outside it.

What is enforced, and where it ends:

- **Shell commands are matched as text.** The hook denies direct access to its state and denies `handoff`, `gate` and unconfigured `witness` calls, but it does not follow variables, scripts or substitutions. `write_scope` is checked before an edit only for tools that name a path; edits made through a shell are caught later, by the tree diff at `Stop` and `gate`.
- **Identities are declared.** Author and reviewer names and model families are whatever the caller of `gate` says. Unknown families are refused; false ones are not detected.
- **Digests cover the visible tree.** Tracked files are always covered. Untracked files that an in-tree `.gitignore` excludes are not, although a check may still read them. The `.gitignore` files themselves always are.
- **A check proves its command exited 0 on that tree.** The command comes from `coldanvil.toml` at lock time, so whoever locks the handoff should read it. The programs it runs come from the caller's `PATH`.
- **Truncation is detected, not prevented.** A signed copy of the ledger head sits next to the key, outside the repository. A missing state file or a shortened ledger blocks both gates until a human runs `handoff clear`. So does deleting a checkout and re-creating it at the same path, because the recorded head outlives it.
- **`Stop` waits for the harness to be idle.** While Claude Code reports background tasks, or `agy` reports it is not fully idle, `Stop` is allowed as a pause unless the handoff has already escalated. `gate` and `receipt` make no such allowance.
- **HMAC receipts are only meaningful to the key holder.** Anyone else should verify the Ed25519 signature against an allowed-signers file obtained from you, not from the receipt. The commit in a receipt is a label from the caller; the tree digest is what was checked.
- **The leak scanner matches patterns.** It will miss secrets that do not look like one.

### When it blocks you

- **Next task refused:** a new handoff needs the previous one to have been applied to exactly the current tree. Any file added or changed since then, even a stray note, means either gating again or `coldanvil handoff clear --reason <text>`. `clear` needs a person at a terminal, so an unattended orchestrator should finish or remove leftovers before locking the next task.
- **Tool caches:** `.gitignore` files are always covered, including ones that tools write into their own cache directories (for example `.pytest_cache/`). List those directories in the root `.gitignore` before `handoff init`. If you're already blocked, run `handoff clear`, add the entry and lock again.
- **Damaged signing key:** the error names the file. Remove it, then run `handoff clear` to archive the ledger it signed.
- **Platforms:** handoffs, `witness` and receipts need a Unix-like system (`/bin/sh`, `/dev/urandom`).

## Read more

- [The Cold Anvil Charter](CHARTER.md): why it exists, and the seven rules behind it
- [Hooks](docs/hooks.md) for Claude Code, Antigravity and Codex
- [Node, Python and GitHub Actions](docs/sdk.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a security problem](SECURITY.md)

## License

[MIT](LICENSE)
