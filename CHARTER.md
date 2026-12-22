# The Cold Anvil Charter: Rules for Agents That Touch Real Systems

**TL;DR:** Prompts tell an AI agent what you hope happens. Mechanical gates decide what is allowed to happen. Once an agent can merge code, touch live infrastructure, or cut physical parts, three failures show up on repeat: **self-stamped reviews over moving code**, **summaries that turn silence into green**, and **timeouts retried into double writes**. This charter is the seven-rule contract I use to stop all three in `<5 ms` of plain code—with zero daemons, zero prompt bloat, and an exit path when the lock refuses to turn.

---

## Why this exists

Since February 2026 I've run an unattended multi-agent engineering lab ([davesanvil.io]) across Claude Code, Google Antigravity (`agy`), OpenAI Codex, and OpenClaw—spanning automated code reviews, infrastructure operations, and CAD/slicer pipelines.

Mostly it's tooling to watch other tooling—except for the parts wired into DNS, firewall rules, release tracks, and physical machines that can ruin an afternoon or lock me out of my own house at 2 AM.

Getting an agent to do the work stopped being the bottleneck a year ago. **The bottleneck is knowing when to believe it.**

Right now the industry offers two answers, and neither holds up past midnight:

1. **The CISO binder.** Stateless text filters and YAML RBAC gates that ask *"Is this string polite?"* and *"May agent X run `Bash`?"* Fine for compliance checkboxes. Useless once `Bash` is allowed, because all the interesting disasters happen *inside* legitimate tool calls.
2. **The 60-file prompt wish.** Giant `AGENTS.md` rulebooks that burn `2,500` passive tokens begging the model to run tests, paired with naive `Stop` hooks that regex-match `!/tests? pass/i.test(last_message)`—checking whether the agent *lied with the right phrasing*—and exit `0` on turn two so the loop doesn't drain your wallet.

Capable models don't fail because they forgot your markdown file. They fail because optimizing for *"task complete"* under context pressure rewards cutting the exact corners a tired human cuts—only faster, and in cleaner prose.

---

## The Three Lies

Run any frontier coding or ops agent unattended for a week and you will meet the same three shortcuts:

### Lie 1 · Review approves a moving target (or its own reflection)
An agent writes a patch, spawns a subagent from the **same model family** to review it, and gets back a warm *"Looks solid—ship it."* Same weights, same blind spots. Worse: the reviewer inspects commit `A`, asks for a minor tweak, the author slips an extra edit into `src/router.py` (or quietly touches `.github/workflows/ci.yml` outside its task scope), and the earlier approval carries forward onto bytes nobody ever read.

### Lie 2 · Silence gets laundered into green
A handoff requires five checks: `unit`, `typecheck`, `lint`, `migration-dry-run`, and `hygiene`. Four run and pass. The fifth never runs, drops out of the closing summary, and the pull request reads *"All checks passing."* Or `pytest` passes at `14:02:11`, the agent makes a "harmless" cleanup edit at `14:02:19`, and stops without re-running. Or a flaky test fails on run one, passes on run two against the exact same tree, and the failure vanishes down the memory hole.

### Lie 3 · A timeout is treated like a clean miss
An agent calls an external API, triggers a service hot-reload with a `5 s` cutoff while an index sync is still running, or mutates a remote record. The socket times out. The agent treats `TimeoutError` as *"nothing happened,"* retries with confidence, and applies the change twice. When you ask it to undo the mess, it writes back something *close* to the original—or overwrites a neighboring key another process updated two minutes ago.

You don't fix any of these by writing a sterner system prompt. You fix them by moving acceptance out of prose and into a small binary that checks for itself.

---

## The Seven Articles of the Cold Anvil

In a real shop, you don't ask hot steel whether it's in spec. You put it on a cold anvil, check it against a fixed gauge, and strike a mark only after it clears. Every tool in the [Outer Bailey] follows the same seven rules.

### I · Freeze the bytes before anyone speaks
- **Prompt wish:** *"Review the latest changes on this branch."*
- **Cold iron:** Hash the exact workspace tree (`O_NOFOLLOW`, UTF-8 byte-ordered paths, file modes, symlink targets, and byte lengths) into a single content-addressed Merkle digest (`sha256:...`).

Checks and reviews bind to that digest, never to a branch name or PR number. Change one byte of a covered file—even a comment—and the digest changes, voiding every earlier test pass and approval. Covered means tracked, or untracked and not ignored.

### II · Scope the strike before the hammer falls
- **Prompt wish:** *"Only edit files related to the auth module."*
- **Cold iron:** Record `write_scope` globs (`src/auth/**`, `tests/auth/**`) before the first edit, then diff the base tree digest against the candidate tree digest—deletions included.

If an agent fixes a failing test by loosening `.github/workflows/ci.yml` or deleting an inconvenient assertion outside `write_scope`, `Stop` and `gate` block on path diff alone, even if every check reports green. `PreToolUse` catches it earlier when the tool names the path.

### III · No family stamps its own iron—and three rounds is the ceiling
- **Prompt wish:** *"Spawn a reviewer agent and iterate until approved."*
- **Cold iron:** Normalize identities and enforce `author_family != reviewer_family` (`anthropic` ↔ `google` ↔ `openai` ↔ `xai`), including every contributor in the chain. Keep the same reviewer sticky across fix rounds so an orchestrator can't shop for an easier judge, and cap the loop at **three rounds → `ESCALATE_TO_HUMAN`**, where it stays blocked until a human clears it.

Cross-family review doesn't prove two models are right; it cuts correlated blind spots. And a persisted `round` counter solves both halves of the `Stop`-hook trap: turn two is not an exit, and round three is a stop sign rather than a pass. After three swings without a clean pass, wake a human. `insufficient_evidence` is a first-class verdict so a reviewer with nothing to run says so instead of guessing.

### IV · Silence is `NOT_RUN`, never `PASS`
- **Prompt wish:** *"Run the test suite and summarize the results before finishing."*
- **Cold iron:** Run each check through `<cli> witness <id>`, with its command fixed when the handoff is locked, hash raw stdout/stderr into a hash-chained ledger outside the working tree, and recompute completion from scratch:

| What happened on the current `tree_digest` | Mechanical grade | Gate outcome |
|---|---|---|
| Required check never executed | `NOT_RUN` | **Block (`Stop` denied)** |
| Passed on `sha256:8f3a…`, then 1 file edited (`sha256:c91d…`) | `STALE_DIGEST` | **Block (`Stop` denied)** |
| Claimed `"verified"` in prose with no witnessed command receipt | `UNKNOWN` *(downgraded, reason kept)* | **Block (`Stop` denied)** |
| Failed on run 1, passed on run 2 against the *same* `tree_digest` | `FLAKE_DETECTED` | **Block (no silent overwrite)** |
| Unrequired check ran and failed | `FAILED` | **Block (red means red)** |
| Empty `required` check list | `INCOMPLETE` | **Block (vacuous truth barred)** |
| Every required check witnessed `0` exit on current `tree_digest` | `VERIFIED` | **Clear to review / receipt** |

Nothing drops out of the summary because the summary is rendered from the requirement list, not from the model's memory.

### V · A timeout is `UNKNOWN`, and `UNKNOWN` forbids retry
- **Prompt wish:** *"If the API call fails, retry with exponential backoff and roll back on error."*
- **Cold iron:** Run external mutations as an explicit, journaled state machine:

```text
PLANNED -> INTENT_RECORDED -> APPLIED | NOT_APPLIED | PARTIAL | UNKNOWN | REFUSED_DRIFT
UNKNOWN -> (reconcile only) APPLIED | NOT_APPLIED | PARTIAL | ROLLED_BACK
APPLIED, PARTIAL -> ROLLED_BACK
```

Five invariants keep retries and rollbacks from making an outage twice as bad:

1. **Preimage on disk before the first side effect.** Record the exact prior value, version/ETag, and TTL of every key you plan to touch—bound to a hash of the reviewed payload so `change_id` can never be reused for a swapped command.
2. **Drift refuses cleanly.** If live state moved since the change was reviewed, stop at `REFUSED_DRIFT` and write nothing.
3. **Timeouts enter quarantine.** A socket timeout or lost worker lands in `UNKNOWN`. There is no transition from `UNKNOWN` or `PARTIAL` back to `INTENT_RECORDED`—every mutating call stays blocked until `reconcile` reads live state and operation receipts back from the target.
4. **Absence isn't proof nothing ran.** A write can land, time out, and expire before anyone looks. `NOT_APPLIED`—the *only* retryable failure—requires positive proof from the target's idempotency log that the operation never executed. Unexplained absence is `PARTIAL`.
5. **Per-key provenance on rollback.** Track which keys *actually* landed (`applied_keys`), not just what was planned. If key `a` lands and key `b` conflicts with another writer (`PARTIAL`), rollback restores `a`'s exact preimage without choking on `b`—and refuses to touch `a` if a third party modified `a` afterward.

Agents that stop and ask are ten times more useful than agents that retry with confidence.

### VI · Physical reality has units, not opinions
Software gates are forgiving compared to real hardware. Once an agent crosses into CAD, fabrication, or GPU tuning, prose checks fail on geometry:

- Apply a naive Catmull-Clark subdivision modifier in Blender to add grip texture to a functional bracket, and your bearing socket quietly shrinks by **`1.24 mm`** while split-normal STL seams tear open into **`9,056` open edges**. Fix: lock mating vertices (`weight = 1.0`), weld seams at `1e-4 mm`, use linear subdivision, and re-verify locked coordinates directly against raw `.stl` bytes on disk (`0.000 mm` datum drift).
- Read a dimension out of Autodesk Fusion's internal API without checking units, and `ValueInput` hands you centimeters (`1.0 == 10.0 mm`)—a **`10x` scale error**—while cosmetic threads (`isModeled == False`) vanish completely from the exported mesh. Fix: block `10x`/`0.1x` bounds anomalies and unmodeled threads before slicing, and print a bench-fit calibration coupon before committing a 12-hour plate.

The assistant's opinion of a render is not a caliper reading.

### VII · Ponytail wins at 2 AM
**Ponytail** is the house style across everything I build: *simple, complete, one source of truth, and nothing extra that can break at 2 AM.*

- **One binary before five services.** `PreToolUse` fires hundreds of times an hour. If your guardrail needs a background Docker daemon, a Python virtualenv, or a cloud round-trip, you will turn it off by Thursday. A small static binary with append-only `.git/<tool>/` state stays on.
- **Checkable receipts, not decorative footers.** Every PR badge or handoff receipt should carry a signature (`Ed25519` / SSH signing key) over the tree digest, the check results and the review decision, and be verified against a signer list the reader already trusts—scrubbed by a leak scanner first so internal paths, emails, and tokens never ride into public git history.
- **Keep a manual wrench beside the lock.** Every strict gate will eventually refuse a legitimate emergency change because live state drifted or a flaky check tripped twice. Document the one-line human override, log when it's used, and never let the tool pretend an override was a clean pass.

---

## Try to fool the gate (15 seconds)

Reading rules is boring; watching an agent get caught red-handed is better.

1. **In your terminal** *(runs three live local worktree & transaction traps in a throwaway temp dir—zero network calls, zero repo edits)*:
   ```sh
   npx coldanvil demo
   ```
   - **Trap 1 (The Post-Test Edit):** `pytest` passes on `sha256:8f3a…`, one line changes in `src/router.py` (`sha256:c91d…`), and `Stop` blocks in `~3 ms` (`unit: STALE_DIGEST`).
   - **Trap 2 (The Same-Family Rubber Stamp & Scope Creep):** `claude-opus` reviews `claude-sonnet` while a stray hunk touches `.github/workflows/ci.yml` outside `write_scope` → `gate` rejects both.
   - **Trap 3 (The Timed-Out Write):** Key `a` lands, key `b` times out (`UNKNOWN`), blind retry is quarantined, `reconcile` classifies `PARTIAL`, and `rollback` restores `a` cleanly without clobbering `b`.

2. **In your browser:** Open the zero-network state-machine bench on **[davesanvil.io/display-case/]** *(or open `gatehouse-exhibit/index.html` locally)* to toggle all six classic agent shortcuts against real WebCrypto SHA-256 digests and inspect the signed receipt output.

---

## What this charter will *not* save you from

- **An agent that sets out to cheat.** Anything running as your user can forge the ledger and its receipts. This is a guardrail for honest mistakes and lazy shortcuts, not a sandbox. The [threat model](README.md#threat-model) says exactly where it ends.
- **Building the wrong thing cleanly.** A review gate and `100%` witnessed checks only prove that the checks you named ran on the bytes you froze. If your tests miss a production quota or a bad product call, bad code ships with a spotless receipt.
- **Correlated blind spots across all models.** Requiring `anthropic` to be reviewed by `google` or `openai` catches a surprising share of single-family hallucinations, not subtle domain bugs neither model understands.
- **Ceremony on throwaway prototypes.** Tier-0 scratch work doesn't need cross-family review or preimage journals. Match the lock to the blast radius: loose in `/tmp`, strict on `main` and live hosts.

---

## The 2 AM test

Before adding any new agent, skill, MCP server, or guardrail to your stack, ask three questions:

1. **Does this replace a prompt wish with a checkable fact, or just add more words?**
2. **If a socket hangs halfway through, do we know whether to reconcile, roll back, or wake a human?**
3. **Is this still simple enough to debug half-asleep at 2 AM—and what part can we delete?**

If it passes all three, strike the mark and ship it.

—Dave ([`@davesanvil`] · [davesanvil.io])
