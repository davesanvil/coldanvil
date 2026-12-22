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
coldanvil handoff init --task fix-404 --owner me --scope 'src/**,tests/**' --require unit
coldanvil witness unit -- pytest -q # runs the check and ties the result to the current files
coldanvil status                    # what passed, what is stale, what never ran
```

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
| `freeze` | Prints one digest of the folder: every file it doesn't ignore, with its mode and path |
| `witness <id> -- <cmd>` | Runs a check and stores its result against that digest |
| `gate` | Decides whether a reviewed change can go in |
| `tx` | Applies, reconciles and rolls back a change in a local test store, a stand-in for an outside system |
| `hygiene` | Scans tracked files and the commit history for secrets, addresses and home paths |
| `status` | Shows what was touched and what has been checked |
| `demo`, `bench` | Shows the traps; measures the speed on your machine |

## Limits

> [!IMPORTANT]
> `coldanvil` is a guardrail for agents that cooperate, not a sandbox. An agent with a shell runs as you and can
> work around it. Keep branch protection, CI and a human review.

- The gate takes reviewer names and model families as they are given to it.
- `hygiene` is a second look for leaks. Use it beside a dedicated secret scanner.

## Read more

- [The Cold Anvil Charter](CHARTER.md): why it exists, and the seven rules behind it
- [Hooks](docs/hooks.md) for Claude Code, Antigravity and Codex
- [Node, Python and GitHub Actions](docs/sdk.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a security problem](SECURITY.md)

## License

[MIT](LICENSE)
