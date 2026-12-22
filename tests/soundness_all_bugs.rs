//! Comprehensive Soundness & Integration Suite for `coldanvil`.
//!
//! Proves deterministic fixes for ALL 17+3 soundness bugs identified in `#9` (`repo-critic`),
//! plus multi-harness lifecycle hooks (Claude Code, Google Antigravity `agy`, OpenAI Codex CLI),
//! cryptographic HMAC + OpenSSH Ed25519 receipts, and 1-line CLI rebranding.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use coldanvil::demo::run_live_demo;
use coldanvil::freeze::{
    diff_snapshots, find_out_of_scope_paths, freeze_in_memory, freeze_workspace, glob_matches,
    EntryKind,
};
use coldanvil::gate::{
    gate, normalize_family, normalize_identity, validate_handoff, Candidate, CheckGateStatus,
    CheckResult, Contributor, Finding, GateInput, Handoff, LedgerGate, Review, Severity,
    Verdict, MAX_ROUNDS,
};
use coldanvil::hook::{extract_apply_patch_paths, handle_hook, Harness, HookEvent};
use coldanvil::hygiene::{load_denylist, scan_bytes, scan_repo, scan_text};
use coldanvil::ledger::{now_epoch_ms, Ledger, LedgerError};
use coldanvil::receipt::{
    issue_receipt, verify_receipt, verify_receipt_with_signers, ReceiptCheckEntry, ReceiptError,
    ReceiptInput,
};
use coldanvil::tx::{
    scoped_state_digest, Change, Executor, Item, KvTarget, Phase, State, TargetError, TargetStore,
    TxError,
};
use coldanvil::witness::{
    grade_claim, render_report, rollup_claims, rollup_from_ledger, validate_check_id,
    witness_command, Claim, EvidenceError, Overall, Status,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "coldanvil_test_{}_{}_{}_{}",
            prefix,
            std::process::id(),
            now_epoch_ms(),
            id
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_isolated_ledger(tmp: &TempDir) -> Ledger {
    let ws = tmp.path().join("ws");
    let state_dir = ws.join(".git/coldanvil");
    let key_path = tmp.path().join("keys/test.key");
    fs::create_dir_all(ws.join(".git")).unwrap();
    Ledger::open_with_paths(ws, state_dir, key_path).unwrap()
}

// ============================================================================
// SECTION A: All 6 `rollback.py` Soundness & Data-Corruption Bugs (`tx.rs`)
// ============================================================================

#[test]
fn bug_a1_partial_rollback_not_bricked_by_conflict_on_untouched_key() {
    let now = 1000.0;
    let mut target = KvTarget::with_items([("a", Item::new("orig-a", 10_000.0))]);
    target.set_after_write_hook(Box::new(|tgt, key, _item, _op| {
        if key == "a" {
            // Concurrent writer sets key "b" = "theirs" before our second write runs!
            tgt.external_write("b", Some(Item::new("theirs", 10_000.0)));
        }
        Ok(())
    }));

    let ch = Change::for_target(&target, "c1", [("a", "1"), ("b", "2")], 60.0, now);
    let mut ex = Executor::new(target);

    // Key "a" lands, key "b" hits Conflict against "theirs" -> State::Partial
    assert_eq!(ex.apply(&ch, now).unwrap(), State::Partial);
    assert_eq!(
        ex.target.read(now).live_items.get("b").unwrap().value,
        "theirs"
    );

    // CRITICAL FIX FOR BUG A1: rollback() MUST succeed for landed key "a" and leave untouched "b" == "theirs"!
    assert_eq!(ex.rollback(&ch, now + 1.0).unwrap(), State::RolledBack);
    let snap = ex.target.read(now + 1.0);
    assert_eq!(snap.live_items.get("a").unwrap().value, "orig-a");
    assert_eq!(snap.live_items.get("b").unwrap().value, "theirs");
}

#[test]
fn bug_a2_lost_conflict_with_identical_item_never_marked_applied_or_deletes_peer() {
    let now = 1000.0;
    let mut target = KvTarget::new();
    let ch = Change::for_target(&target, "c1", [("a", "same-val")], 60.0, now);

    // Concurrent peer writes the EXACT same Item("same-val", now + 60.0) right after review,
    // wait: to reach write loop without RefusedDrift, simulate race inside write or multi-key race:
    // Key "p" lands, and during "p" write hook, peer writes identical Item("same-val", now + 60.0) to "a"!
    let mut target2 = KvTarget::new();
    let deadline = now + 60.0;
    target2.set_after_write_hook(Box::new(move |tgt, key, _item, _op| {
        if key == "p" {
            tgt.external_write("a", Some(Item::new("same-val", deadline)));
        }
        Ok(())
    }));
    let ch2 = Change::for_target(
        &target2,
        "c2",
        [("p", "ours-p"), ("a", "same-val")],
        60.0,
        now,
    );
    let mut ex2 = Executor::new(target2);

    // In buggy rollback.py, live.get("a") == Item("same-val", deadline) made `ours == 2` -> FALSE `State::Applied`,
    // and `rollback()` then DELETED peer's `"a"`!
    // In fixed `tx.rs`, `target.landed(apply_op("c2", "a"))` is FALSE -> `State::Partial`, and `rollback()`
    // undoes ONLY `"p"` while preserving peer's `"a"`!
    assert_eq!(ex2.apply(&ch2, now).unwrap(), State::Partial);
    assert_eq!(ex2.rollback(&ch2, now).unwrap(), State::RolledBack);
    let live = ex2.target.read(now).live_items;
    assert!(!live.contains_key("p"));
    assert_eq!(live.get("a").unwrap().value, "same-val");

    // Also check single-key Refused when key already held identical value: never marked Applied!
    target.refuse_after = Some(0);
    let mut ex1 = Executor::new(target);
    assert_eq!(ex1.apply(&ch, now).unwrap(), State::NotApplied);
    assert!(matches!(
        ex1.rollback(&ch, now),
        Err(TxError::RollbackRefused(_))
    ));
}

#[test]
fn bug_a3_reconcile_rejects_nan_infinity_and_backwards_clock() {
    let now = 1000.0;
    let mut target = KvTarget::new();
    target.hang_after_write = true;
    let ch = Change::for_target(&target, "c-nan", [("a", "live-mutation")], 60.0, now);
    let mut ex = Executor::new(target);

    assert_eq!(ex.apply(&ch, now).unwrap(), State::Unknown);

    for bad_now in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(matches!(
            ex.reconcile(&ch, bad_now),
            Err(TxError::InvalidInput(_))
        ));
        assert_eq!(ex.state("c-nan"), State::Unknown);
    }
    // Clock regression check
    assert!(matches!(
        ex.reconcile(&ch, now - 5.0),
        Err(TxError::ClockRegression(_))
    ));
    assert_eq!(ex.state("c-nan"), State::Unknown);

    // Valid finite monotonic reconcile accurately sees the live write -> Applied
    assert_eq!(ex.reconcile(&ch, now + 1.0).unwrap(), State::Applied);
}

#[test]
fn bug_a4_failed_pre_target_rollback_not_certified_rolled_back_after_ttl_expiry() {
    let now = 1000.0;
    let target = KvTarget::new();
    let ch = Change::for_target(&target, "c-rb-timeout", [("a", "bad-prod-val")], 60.0, now);
    let mut ex = Executor::new(target);

    assert_eq!(ex.apply(&ch, now).unwrap(), State::Applied);

    // Rollback times out BEFORE reaching target (`landed(rollback_op)` == false), leaving bad write live for full TTL!
    ex.target.hang_before_write = true;
    assert_eq!(ex.rollback(&ch, now + 1.0).unwrap(), State::Unknown);

    // Wait past TTL expiry (now + 120 > 1060): in rollback.py, `None == None` falsely stamped `ROLLED_BACK`!
    // In fixed `tx.rs`, `landed(rollback_op)` is false -> `State::Partial`!
    assert_eq!(ex.reconcile(&ch, now + 120.0).unwrap(), State::Partial);

    // Once target recovers, explicit owner rollback completes cleanly -> `State::RolledBack`.
    ex.target.hang_before_write = false;
    assert_eq!(ex.rollback(&ch, now + 121.0).unwrap(), State::RolledBack);
}

#[test]
fn bug_a5_refused_first_rollback_write_resets_phase_to_apply() {
    let now = 1000.0;
    let target = KvTarget::with_items([
        ("a", Item::new("old-a", 10_000.0)),
        ("b", Item::new("old-b", 10_000.0)),
    ]);
    let ch = Change::for_target(&target, "c-phase", [("a", "1"), ("b", "2")], 60.0, now);
    let mut ex = Executor::new(target);
    assert_eq!(ex.apply(&ch, now).unwrap(), State::Applied);
    assert_eq!(ex.intent_phase("c-phase"), Some(Phase::Apply));

    // Refuse the very first rollback write so all `apply` writes remain live:
    ex.target.refuse_after = Some(ex.target.writes);
    assert_eq!(ex.rollback(&ch, now + 1.0).unwrap(), State::Applied);
    // CRITICAL FIX FOR BUG A5: phase MUST be reset to Phase::Apply when returning State::Applied!
    assert_eq!(ex.intent_phase("c-phase"), Some(Phase::Apply));

    // Subsequent rollback succeeds cleanly once refusal clears
    ex.target.refuse_after = None;
    assert_eq!(ex.rollback(&ch, now + 2.0).unwrap(), State::RolledBack);
}

#[test]
fn bug_a6_scoped_cas_payload_binding_and_durable_disk_crash_recovery() {
    let tmp = TempDir::new("bug_a6");
    let target_path = tmp.path().join("target.json");
    let journal_path = tmp.path().join("tx_journal.json");
    let now = 1000.0;

    // 1. Unrelated key write or TTL expiry does NOT cause false RefusedDrift on key "a"!
    let mut target = KvTarget::open_file(&target_path).unwrap();
    target.external_write("unrelated_ephemeral", Some(Item::new("temp", now + 5.0)));
    target.external_write("a", Some(Item::new("orig-a", 9999.0)));

    let ch = Change::for_target(&target, "c-durable", [("a", "new-a")], 60.0, now);
    // Unrelated key changes AND another unrelated key is added before apply:
    target.external_write("other_tenant", Some(Item::new("xyz", 9999.0)));

    // 2. Payload swap test on NOT_APPLIED:
    target.refuse_after = Some(target.writes);
    let mut ex = Executor::open_durable(target, &journal_path).unwrap();
    assert_eq!(ex.apply(&ch, now + 10.0).unwrap(), State::NotApplied);

    let swapped_evil = Change::new("c-durable", [("prod_root", "pwned")], &ch.reviewed_digest, 60.0);
    assert!(matches!(
        ex.apply(&swapped_evil, now + 11.0),
        Err(TxError::PayloadMismatch(_))
    ));

    // 3. Apply hits Timeout -> State::Unknown, then simulate process CRASH by dropping Executor!
    ex.target.refuse_after = None;
    ex.target.hang_after_write = true;
    assert_eq!(ex.apply(&ch, now + 12.0).unwrap(), State::Unknown);
    drop(ex);

    // Reload target and journal from disk after crash: preimage + Unknown state are 100% intact!
    let reloaded_target = KvTarget::open_file(&target_path).unwrap();
    let mut reloaded_ex = Executor::open_durable(reloaded_target, &journal_path).unwrap();
    assert_eq!(reloaded_ex.state("c-durable"), State::Unknown);
    assert_eq!(
        reloaded_ex.quarantined_changes(),
        vec![("c-durable".to_string(), State::Unknown)]
    );

    assert_eq!(reloaded_ex.reconcile(&ch, now + 13.0).unwrap(), State::Applied);
    assert_eq!(
        reloaded_ex.rollback(&ch, now + 14.0).unwrap(),
        State::RolledBack
    );
    let restored = reloaded_ex.target.read(now + 14.0);
    assert_eq!(
        restored.live_items.get("a"),
        Some(&Item::new("orig-a", 9999.0))
    );
}

#[test]
fn tx_preserves_all_original_rollback_py_invariants() {
    let now = 1000.0;
    // Malformed changes rejected before recording anything (including 1e308 + 1e308 overflow!)
    for (writes, ttl, t_now) in [
        (vec![("a", "1"), ("a", "2")], 60.0, now),
        (vec![], 60.0, now),
        (vec![("a", "1")], f64::INFINITY, now),
        (vec![("a", "1")], f64::NAN, now),
        (vec![("a", "1")], 0.0, now),
        (vec![("a", "1")], -5.0, now),
        (vec![("a", "1")], 1e308, 1e308),
    ] {
        let tgt = KvTarget::new();
        let ch = Change::new("bad", writes, scoped_state_digest(&Default::default(), ["a"]), ttl);
        let mut ex = Executor::new(tgt);
        assert!(matches!(ex.apply(&ch, t_now), Err(TxError::InvalidInput(_))));
        assert!(ex.history().is_empty());
        assert_eq!(ex.target.writes, 0);
    }

    // Delimiter collision resistance on op_ids ("a/apply/b" with id "c" vs "b" with id "c/apply/a")
    let tgt = KvTarget::new();
    let first = Change::for_target(&tgt, "c", [("a/apply/b", "one")], 60.0, now);
    let mut ex = Executor::new(tgt);
    assert_eq!(ex.apply(&first, now).unwrap(), State::Applied);
    let second = Change::for_target(&ex.target, "c/apply/a", [("b", "two")], 60.0, now);
    assert_eq!(ex.apply(&second, now).unwrap(), State::Applied);
    assert_eq!(ex.rollback(&second, now).unwrap(), State::RolledBack);
    assert_eq!(ex.rollback(&first, now).unwrap(), State::RolledBack);
    assert!(ex.target.read(now).live_items.is_empty());

    // Landed then expired during Unknown -> Partial (NOT retryable NotApplied!)
    let mut hang_tgt = KvTarget::new();
    hang_tgt.hang_after_write = true;
    let ch_exp = Change::for_target(&hang_tgt, "exp-1", [("a", "1")], 60.0, now);
    let mut ex_exp = Executor::new(hang_tgt);
    assert_eq!(ex_exp.apply(&ch_exp, now).unwrap(), State::Unknown);
    assert_eq!(ex_exp.reconcile(&ch_exp, now + 120.0).unwrap(), State::Partial);
    assert!(matches!(
        ex_exp.apply(&ch_exp, now + 121.0),
        Err(TxError::IllegalTransition(_))
    ));
    ex_exp.target.hang_after_write = false;
    assert_eq!(
        ex_exp.rollback(&ch_exp, now + 122.0).unwrap(),
        State::RolledBack
    );

    // Replayed op_id is no-op; reused op_id for different write errors
    let mut raw_tgt = KvTarget::new();
    let v1 = raw_tgt
        .write_key("a", Some(Item::new("1", 2000.0)), 0, "op-1")
        .unwrap();
    assert_eq!(
        raw_tgt
            .write_key("a", Some(Item::new("1", 2000.0)), 0, "op-1")
            .unwrap(),
        v1
    );
    assert_eq!(
        raw_tgt.write_key("b", Some(Item::new("1", 2000.0)), 0, "op-1"),
        Err(TargetError::OpIdReused(
            "operation id op-1 reused for a different write".to_string()
        ))
    );
}

// ============================================================================
// SECTION B: All 6 `review-gate.ts` & `freeze()` Soundness Bugs (`gate.rs`, `freeze.rs`)
// ============================================================================

fn sample_handoff() -> Handoff {
    Handoff {
        task_id: "t1".to_string(),
        owner: "builder".to_string(),
        contributors: vec![Contributor::with_family("helper", "google")],
        objective: "Return 404 for unknown paths".to_string(),
        acceptance: vec!["unknown path returns 404".to_string()],
        write_scope: vec!["src/router/**".to_string(), "docs/README.md".to_string()],
        required_checks: vec!["unit".to_string(), "lint".to_string()],
        return_to: "lead".to_string(),
    }
}

#[test]
fn bug_b1_write_scope_enforced_for_modifications_and_deletions() {
    let snap = freeze_in_memory([("docs/README.md", b"ok".as_slice())]).unwrap();
    let h = sample_handoff();
    let checks = vec![
        CheckResult {
            check_id: "unit".to_string(),
            digest: snap.digest.clone(),
            status: CheckGateStatus::Pass,
        },
        CheckResult {
            check_id: "lint".to_string(),
            digest: snap.digest.clone(),
            status: CheckGateStatus::Pass,
        },
    ];
    let review = Review {
        reviewer: "openai-rev".to_string(),
        reviewer_family: "openai".to_string(),
        reviewed_digest: snap.digest.clone(),
        verdict: Verdict::Accept,
        findings: vec![],
        uncertainties: vec![],
    };

    // Out-of-scope CI workflow edit -> Invalid!
    let d = gate(
        &GateInput {
            handoff: h.clone(),
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: snap.digest.clone(),
                author: "builder".to_string(),
                author_family: "anthropic".to_string(),
                touched_paths: vec![
                    "docs/README.md".to_string(),
                    ".github/workflows/ci.yml".to_string(),
                ],
            },
            checks: checks.clone(),
            review: review.clone(),
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(d.kind_str(), "invalid");
    assert!(d.reasons().iter().any(|r| r.contains(".github/workflows/ci.yml")));

    // Directory-boundary prefix confusion (`src/router` vs `src/router_backdoor.rs`) blocked!
    assert_eq!(
        find_out_of_scope_paths(&["src/router".to_string()], &["src/router_backdoor.rs".to_string()]),
        vec!["src/router_backdoor.rs".to_string()]
    );
    assert!(glob_matches("src/router", "src/router/mod.rs"));
}

#[test]
fn bug_b2_and_b3_identity_normalization_and_contributor_family_exclusion() {
    assert_eq!(normalize_identity("  Builder \n"), "builder");
    assert_eq!(normalize_family("anthropic/claude-opus-4-6"), "anthropic");
    assert_eq!(normalize_family("Claude-Sonnet"), "anthropic");
    assert_eq!(normalize_family("gemini-4-neon"), "google");
    assert_eq!(normalize_family("gpt-5.5-codex"), "openai");
    assert_eq!(normalize_family("xai/grok-4"), "xai");

    let snap = freeze_in_memory([("docs/README.md", b"hi".as_slice())]).unwrap();
    let h = sample_handoff(); // owner="builder", contributor=("helper", family="google")
    let checks = vec![
        CheckResult {
            check_id: "unit".to_string(),
            digest: snap.digest.clone(),
            status: CheckGateStatus::Pass,
        },
        CheckResult {
            check_id: "lint".to_string(),
            digest: snap.digest.clone(),
            status: CheckGateStatus::Pass,
        },
    ];

    // 1. Whitespace + uppercase self-review (" BUILDER ") caught!
    let self_rev = gate(
        &GateInput {
            handoff: h.clone(),
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: snap.digest.clone(),
                author: " Builder ".to_string(),
                author_family: "anthropic/claude-4".to_string(),
                touched_paths: vec!["docs/README.md".to_string()],
            },
            checks: checks.clone(),
            review: Review {
                reviewer: "BUILDER ".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: snap.digest.clone(),
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(self_rev.kind_str(), "invalid");
    assert!(self_rev
        .reasons()
        .contains(&"reviewer helped build the candidate".to_string()));

    // 2. Provider-alias same-family ("anthropic/claude-4" vs "Claude-Opus") caught!
    let alias_fam = gate(
        &GateInput {
            handoff: h.clone(),
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: snap.digest.clone(),
                author: "builder".to_string(),
                author_family: "anthropic/claude-4".to_string(),
                touched_paths: vec!["docs/README.md".to_string()],
            },
            checks: checks.clone(),
            review: Review {
                reviewer: "other-claude".to_string(),
                reviewer_family: "Claude-Opus".to_string(),
                reviewed_digest: snap.digest.clone(),
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(alias_fam.kind_str(), "invalid");
    assert!(alias_fam
        .reasons()
        .contains(&"reviewer shares the author's model family".to_string()));

    // 3. Bug B3: Contributor's model family ("google" via "gemini-4-neon") cannot review!
    let contrib_fam = gate(
        &GateInput {
            handoff: h,
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: snap.digest.clone(),
                author: "builder".to_string(),
                author_family: "anthropic".to_string(),
                touched_paths: vec!["docs/README.md".to_string()],
            },
            checks,
            review: Review {
                reviewer: "gemini-bot".to_string(),
                reviewer_family: "gemini-4-neon".to_string(),
                reviewed_digest: snap.digest,
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(contrib_fam.kind_str(), "invalid");
    assert!(contrib_fam
        .reasons()
        .iter()
        .any(|r| r.contains("contributor helper's model family (google)")));
}

#[test]
fn bug_b4_and_b5_stateful_ledger_rounds_sticky_reviewer_and_tamper_detection() {
    let tmp = TempDir::new("bug_b4_b5");
    let ledger = open_isolated_ledger(&tmp);
    let ws = &ledger.workspace_root;
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    fs::write(ws.join("PROTECTED.md"), "do not delete\n").unwrap();

    let gate_ctrl = LedgerGate::new(&ledger);
    let h = Handoff {
        task_id: "stateful-1".to_string(),
        owner: "claude".to_string(),
        contributors: vec![],
        objective: "Update lib".to_string(),
        acceptance: vec!["unit passes".to_string()],
        write_scope: vec!["src/**".to_string()],
        required_checks: vec!["unit".to_string()],
        return_to: "dave".to_string(),
    };
    gate_ctrl.lock_handoff(h, 3).unwrap();

    // Out-of-scope file DELETION is caught by snapshot diffing!
    fs::remove_file(ws.join("PROTECTED.md")).unwrap();
    let snap_del = freeze_workspace(ws, &[]).unwrap();
    let (del_dec, _) = gate_ctrl
        .evaluate_live(
            "claude",
            "anthropic",
            Review {
                reviewer: "codex-rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: snap_del.digest,
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
        )
        .unwrap();
    assert_eq!(del_dec.kind_str(), "invalid");
    assert!(del_dec
        .reasons()
        .iter()
        .any(|r| r.contains("PROTECTED.md")));

    // Restore PROTECTED.md, edit src/lib.rs, witness passing check
    fs::write(ws.join("PROTECTED.md"), "do not delete\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
    witness_command(
        &ledger,
        "unit",
        &["/bin/sh".to_string(), "-c".to_string(), "exit 0".to_string()],
    )
    .unwrap();
    let snap1 = freeze_workspace(ws, &[]).unwrap();

    // Round 1: reviewer "codex-rev" asks for Revise -> persisted round becomes 2, sticky_reviewer = "codex-rev"
    let (d1, st1) = gate_ctrl
        .evaluate_live(
            "claude",
            "anthropic",
            Review {
                reviewer: "Codex-Rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: snap1.digest.clone(),
                verdict: Verdict::Revise,
                findings: vec![Finding {
                    severity: Severity::Important,
                    issue: "handle overflow".to_string(),
                    fix: "checked_add".to_string(),
                }],
                uncertainties: vec![],
            },
        )
        .unwrap();
    assert_eq!(d1.kind_str(), "revise");
    assert_eq!(st1.round, 2);
    assert_eq!(st1.sticky_reviewer.as_deref(), Some("codex-rev"));

    // Reviewer-shopping attempt on Round 2 ("gemini-rev" instead of "codex-rev") -> Invalid!
    let (shop_dec, st_shop) = gate_ctrl
        .evaluate_live(
            "claude",
            "anthropic",
            Review {
                reviewer: "gemini-rev".to_string(),
                reviewer_family: "google".to_string(),
                reviewed_digest: snap1.digest.clone(),
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
        )
        .unwrap();
    assert_eq!(shop_dec.kind_str(), "invalid");
    assert_eq!(st_shop.sticky_reviewer.as_deref(), Some("codex-rev"));

    // Round 2 Revise by sticky reviewer -> advances round to 3
    let (d2, st2) = gate_ctrl
        .evaluate_live(
            "claude",
            "anthropic",
            Review {
                reviewer: "codex-rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: snap1.digest.clone(),
                verdict: Verdict::Revise,
                findings: vec![],
                uncertainties: vec!["edge case".to_string()],
            },
        )
        .unwrap();
    assert_eq!(d2.kind_str(), "revise");
    assert_eq!(st2.round, 3);

    // Round 3 Revise -> hits MAX_ROUNDS = 3 -> EscalateToHuman and locks permanently!
    let (d3, st3) = gate_ctrl
        .evaluate_live(
            "claude",
            "anthropic",
            Review {
                reviewer: "codex-rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: snap1.digest,
                verdict: Verdict::InsufficientEvidence,
                findings: vec![],
                uncertainties: vec![],
            },
        )
        .unwrap();
    assert_eq!(d3.kind_str(), "escalate_to_human");
    assert!(st3.escalated);

    // Tampering with ledger.jsonl is immediately caught by HMAC/hash-chain verification!
    let mut raw_ledger = fs::read_to_string(ledger.ledger_file()).unwrap();
    raw_ledger = raw_ledger.replacen("stateful-1", "stateful-X", 1);
    fs::write(ledger.ledger_file(), raw_ledger).unwrap();
    assert!(matches!(
        ledger.read_verified(),
        Err(LedgerError::IntegrityFailure { .. })
    ));
}

#[test]
fn bug_b6_freeze_nofollow_symlinks_exec_modes_and_git_exclusion() {
    let tmp = TempDir::new("bug_b6");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join(".git/objects")).unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/run.sh"), "#!/bin/sh\necho hi\n").unwrap();

    // Outside file that an escaping symlink points to:
    let secret_outside = tmp.path().join("outside_secret.txt");
    fs::write(&secret_outside, "TOP_SECRET_HOST_DATA").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        // Symlink pointing outside root + broken dangling symlink + directory symlink outside root
        symlink(&secret_outside, ws.join("src/escape_link")).unwrap();
        symlink("/nonexistent/dangling/target", ws.join("src/broken_link")).unwrap();
        let outside_dir = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("never_walk.txt"), "secret").unwrap();
        symlink(&outside_dir, ws.join("src/dir_link")).unwrap();

        let snap_644 = freeze_workspace(&ws, &[]).unwrap();
        // .git and outside_dir/never_walk.txt MUST NOT be in snapshot!
        assert!(!snap_644.entries.keys().any(|k| k.contains(".git")));
        assert!(!snap_644.entries.keys().any(|k| k.contains("never_walk")));
        assert_eq!(
            snap_644.entries.get("src/escape_link").unwrap().kind,
            EntryKind::Symlink
        );
        assert_eq!(
            snap_644.entries.get("src/broken_link").unwrap().kind,
            EntryKind::Symlink
        );

        // Changing outside_secret.txt content does NOT change workspace digest because O_NOFOLLOW hashes link target path, NEVER outside file!
        fs::write(&secret_outside, "MUTATED_OUTSIDE_SECRET").unwrap();
        let snap_after_outside_edit = freeze_workspace(&ws, &[]).unwrap();
        assert_eq!(snap_644.digest, snap_after_outside_edit.digest);

        // Changing executable bit (0644 -> 0755) DOES change snapshot digest and shows in diff!
        fs::set_permissions(ws.join("src/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let snap_755 = freeze_workspace(&ws, &[]).unwrap();
        assert_ne!(snap_644.digest, snap_755.digest);
        let diff = diff_snapshots(&snap_644, &snap_755);
        assert_eq!(diff.modified, vec!["src/run.sh".to_string()]);
    }
}

#[test]
fn gate_rejects_malformed_digests_and_deduplicates_unrequired_fails() {
    let h = sample_handoff();
    let valid_snap = freeze_in_memory([("docs/README.md", b"1".as_slice())]).unwrap();

    // Malformed digest "foo" rejected as Invalid
    let bad_dig = gate(
        &GateInput {
            handoff: h.clone(),
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: "foo".to_string(),
                author: "builder".to_string(),
                author_family: "anthropic".to_string(),
                touched_paths: vec!["docs/README.md".to_string()],
            },
            checks: vec![],
            review: Review {
                reviewer: "rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: "foo".to_string(),
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(bad_dig.kind_str(), "invalid");
    assert!(bad_dig
        .reasons()
        .iter()
        .any(|r| r.contains("invalid candidate digest format")));

    // Duplicate unrequired failures deduplicated; validateHandoff checks preserved
    assert_eq!(
        validate_handoff(&Handoff {
            required_checks: vec![],
            ..h.clone()
        }),
        vec!["no required checks".to_string()]
    );

    let d_dup = gate(
        &GateInput {
            handoff: h,
            candidate: Candidate {
                task_id: "t1".to_string(),
                digest: valid_snap.digest.clone(),
                author: "builder".to_string(),
                author_family: "anthropic".to_string(),
                touched_paths: vec!["docs/README.md".to_string()],
            },
            checks: vec![
                CheckResult {
                    check_id: "unit".to_string(),
                    digest: valid_snap.digest.clone(),
                    status: CheckGateStatus::Pass,
                },
                CheckResult {
                    check_id: "lint".to_string(),
                    digest: valid_snap.digest.clone(),
                    status: CheckGateStatus::Pass,
                },
                CheckResult {
                    check_id: "e2e".to_string(),
                    digest: valid_snap.digest.clone(),
                    status: CheckGateStatus::Fail,
                },
                CheckResult {
                    check_id: "e2e".to_string(),
                    digest: valid_snap.digest.clone(),
                    status: CheckGateStatus::Fail,
                },
            ],
            review: Review {
                reviewer: "rev".to_string(),
                reviewer_family: "openai".to_string(),
                reviewed_digest: valid_snap.digest,
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        },
        MAX_ROUNDS,
    )
    .unwrap();
    assert_eq!(d_dup.kind_str(), "revise");
    assert_eq!(
        d_dup.reasons(),
        &["check e2e (not required): fail".to_string()]
    );
}

// ============================================================================
// SECTION C: All 5 `evidence.py` Soundness Bugs (`witness.rs`)
// ============================================================================

#[test]
fn bug_c1_c2_c4_c5_evidence_grading_rumors_digests_rendering_and_sanitization() {
    let snap = freeze_in_memory([("a.rs", b"fn main() {}".as_slice())]).unwrap();
    let other_snap = freeze_in_memory([("a.rs", b"fn main() { 1 }".as_slice())]).unwrap();

    // Bug C5: invalid check_ids rejected
    for bad_id in ["", "   ", "unit,lint", "unit\ninjected", "has space"] {
        assert!(matches!(
            validate_check_id(bad_id),
            Err(EvidenceError::InvalidCheckId(_))
        ));
    }
    assert!(matches!(
        grade_claim(
            &Claim::firsthand("unit", Status::Verified, "bad\nmethod", "ev", &snap.digest),
            &snap.digest
        ),
        Err(EvidenceError::InvalidMethod(_))
    ));

    // Bug C2: Claim::unattested defaults firsthand = false -> downgrades to Unknown!
    let unatt = Claim::unattested("unit", Status::Verified, "pytest");
    let g_unatt = grade_claim(&unatt, &snap.digest).unwrap();
    assert_eq!(g_unatt.status, Status::Unknown);
    assert!(g_unatt.reason.contains("second-hand report"));

    // Stale artifact digest -> Status::StaleDigest!
    let stale_claim =
        Claim::firsthand("unit", Status::Verified, "pytest", "blob:1", &other_snap.digest);
    assert_eq!(
        grade_claim(&stale_claim, &snap.digest).unwrap().status,
        Status::StaleDigest
    );

    // Bug C1: Second-hand unrequired FAILED rumor downgrades to Unknown instead of turning report RED!
    let ok_req = Claim::firsthand("unit", Status::Verified, "cargo test", "blob:ok", &snap.digest);
    let rumor_fail = Claim {
        check_id: "rumor_probe".to_string(),
        status: Status::Failed,
        method: "".to_string(),
        evidence: None,
        tree_digest: None,
        firsthand: false,
    };
    let rep = rollup_claims(&["unit".to_string()], &[ok_req, rumor_fail], &snap.digest).unwrap();
    assert_eq!(rep.overall, Overall::Green);
    assert_eq!(rep.unrequired[0].status, Status::Unknown);

    // Bug C4: render_report preserves reason on unrequired claims!
    let rendered = render_report(&rep);
    assert!(rendered.contains("not required: rumor_probe (unknown: claimed failed:"));

    // Empty requirements -> Incomplete, never Green
    let empty_rep = rollup_claims(&[], &[], &snap.digest).unwrap();
    assert_eq!(empty_rep.overall, Overall::Incomplete);

    // Duplicate claims in single slice -> DuplicateClaim
    let c1 = Claim::firsthand("unit", Status::Failed, "run", "b1", &snap.digest);
    let c2 = Claim::firsthand("unit", Status::Verified, "run", "b2", &snap.digest);
    assert_eq!(
        rollup_claims(&["unit".to_string()], &[c1, c2], &snap.digest),
        Err(EvidenceError::DuplicateClaim(vec!["unit".to_string()]))
    );
}

#[test]
fn bug_c3_ledger_witness_catches_rerun_flake_and_impure_mutating_check() {
    let tmp = TempDir::new("bug_c3");
    let ledger = open_isolated_ledger(&tmp);
    fs::write(ledger.workspace_root.join("lib.txt"), "v1\n").unwrap();

    // Run 1 fails (exit 1), Run 2 passes (exit 0) on IDENTICAL workspace tree!
    let w1 = witness_command(
        &ledger,
        "flaky_suite",
        &["/bin/sh".to_string(), "-c".to_string(), "exit 1".to_string()],
    )
    .unwrap();
    let w2 = witness_command(
        &ledger,
        "flaky_suite",
        &["/bin/sh".to_string(), "-c".to_string(), "exit 0".to_string()],
    )
    .unwrap();
    assert_eq!(w1.tree_digest, w2.tree_digest);

    let rep = rollup_from_ledger(&ledger, &["flaky_suite".to_string()], &w2.tree_digest).unwrap();
    assert_eq!(rep.overall, Overall::Red);
    assert_eq!(rep.results[0].status, Status::FlakeDetected);

    // Impure check that mutates tracked workspace files during execution cannot certify the dirtied tree!
    let impure = witness_command(
        &ledger,
        "impure_check",
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo mutated >> lib.txt".to_string(),
        ],
    )
    .unwrap();
    assert!(impure.mutated_workspace);
    let post_rep = rollup_from_ledger(
        &ledger,
        &["impure_check".to_string()],
        &impure.post_tree_digest,
    )
    .unwrap();
    assert_eq!(post_rep.overall, Overall::Incomplete);
}

// ============================================================================
// SECTION D: All 3 `hygiene_check.py` Soundness Bugs (`hygiene.rs`)
// ============================================================================

#[test]
fn bug_d1_and_d2_null_byte_prefix_json_secrets_protocol_relative_urls_and_masks() {
    let priv_ip = ["10", "1", "2", "3"].join(".");
    let key_hdr = format!("-----BEGIN {}-----", "OPENSSH PRIVATE KEY");
    let json_secret = format!("{{\"api_key\": \"{}\"}}", "abcdefghijklmnop123456");

    // Bug D1: \x00 bytes in first 8 KiB MUST NOT skip scanning rest of buffer!
    let mut payload = b"\x00\x00\x00header\n".to_vec();
    payload.extend_from_slice(format!("ip={}\n{}\n{}\n", priv_ip, key_hdr, json_secret).as_bytes());
    let findings = scan_bytes(&payload, "mixed.dat", &[]);
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"ip-address"));
    assert!(kinds.contains(&"private-key"));
    // Bug D2: JSON quoted `"api_key": "..."` caught!
    assert!(kinds.contains(&"secret"));

    // Masking never prints full leaked IP/secret
    assert!(!findings[0].to_string().contains(&priv_ip));

    // Bug D2: Protocol-relative URLs caught while `//` code comments and `xs[1::2]` slices pass clean!
    let proto_url = format!("fetch(\"//{}/v1/keys\")", ["internal", "corp"].join("."));
    let proto_rel = scan_text(&proto_url, "app.js", &[]);
    assert_eq!(proto_rel.len(), 1);
    assert_eq!(proto_rel[0].kind, "url");

    let clean_doc = "/// Rust doc comment\n// normal comment\nlet y = xs[1::2]; mail dev@example.com; https://example.com/a; http://www.w3.org/2000/svg; 127.0.0.1; 192.0.2.5; 2001:db8::1";
    assert!(scan_text(clean_doc, "lib.rs", &[]).is_empty());

    // Whole-word case-insensitive denylist
    let tmp = TempDir::new("deny");
    let deny_file = tmp.path().join("deny.txt");
    fs::write(&deny_file, "# comment\nProjectBlueberry\n").unwrap();
    let deny = load_denylist(&deny_file).unwrap();
    assert_eq!(scan_text("see projectblueberry docs", "a.md", &deny).len(), 1);
    assert!(scan_text("projectblueberryx", "a.md", &deny).is_empty());
}

#[test]
fn bug_d2_and_d3_broken_symlinks_dependabot_commits_and_unmerged_remote_refs() {
    let tmp = TempDir::new("git_hygiene");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |args: &[&str], name: &str, email: &str| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .args(["-c", &format!("user.name={}", name)])
            .args(["-c", &format!("user.email={}", email)])
            .args(args)
            .status()
            .unwrap();
        assert!(st.success());
    };

    let noreply = "1+dave@users.noreply.github.com";
    let gh_support = ["support", "github.com"].join("@");
    let gh_host = ["github", "com"].join(".");
    let leak_email = ["leak", "personal.invalid"].join("@");

    run_git(&["init", "-q", "-b", "main"], "Dave", noreply);
    fs::write(repo.join("README.md"), "clean file\n").unwrap();
    run_git(&["add", "README.md"], "Dave", noreply);
    run_git(&["commit", "-q", "-m", "Initial clean commit"], "Dave", noreply);

    // 1. Dependabot commit on HEAD with bot signoff + release link -> CLEAN!
    fs::write(repo.join("Cargo.lock"), "# bumped\n").unwrap();
    run_git(&["add", "Cargo.lock"], "dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com");
    let bot_msg = format!(
        "Bump actions/setup-java from 6.2.0 to 6.3.0\n\nRelease notes: https://{}/actions/setup-java/releases\n\nSigned-off-by: dependabot[bot] <{}>",
        gh_host, gh_support
    );
    run_git(
        &["commit", "-q", "-m", &bot_msg],
        "dependabot[bot]",
        "49699333+dependabot[bot]@users.noreply.github.com",
    );
    assert_eq!(scan_repo(&repo, &[]).unwrap(), vec![]);

    // 2. Unmerged remote ref with arbitrary personal email/trailers does NOT poison `HEAD` scan!
    run_git(&["checkout", "-q", "-b", "unmerged-fork"], "External", &leak_email);
    fs::write(repo.join("fork.txt"), "hi\n").unwrap();
    run_git(&["add", "fork.txt"], "External", &leak_email);
    let fork_msg = format!("Fork commit\n\nCo-authored-by: x <{}>", leak_email);
    run_git(
        &["commit", "-q", "-m", &fork_msg],
        "External",
        &leak_email,
    );
    run_git(&["checkout", "-q", "main"], "Dave", noreply);
    // `main` (`HEAD`) stays 100% clean despite `unmerged-fork` existing in `.git/refs`!
    assert_eq!(scan_repo(&repo, &[]).unwrap(), vec![]);

    // 3. Broken tracked symlink does NOT crash `scan_repo`, AND scans symlink target string!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let leaked_home_target = ["", "home", "alice", "dangling_secret"].join("/");
        symlink(&leaked_home_target, repo.join("broken_link")).unwrap();
        run_git(&["add", "broken_link"], "Dave", noreply);
        let sym_findings = scan_repo(&repo, &[]).unwrap();
        assert_eq!(sym_findings.len(), 1);
        assert_eq!(sym_findings[0].kind, "home-path");
    }
}

// ============================================================================
// SECTION E: Multi-Harness Hooks, Signed Receipts & Live Demo / Rebrand
// ============================================================================

#[test]
fn hooks_enforce_self_defense_codex_apply_patch_agy_idle_and_claude_max_rounds() {
    let patch = "*** Begin Patch\n*** Add File: src/new.rs\n+fn a() {}\n*** Update File: src/old.rs\n*** Move to: .github/workflows/pwn.yml\n*** Delete File: docs/obsolete.md\n*** End Patch";
    assert_eq!(
        extract_apply_patch_paths(patch),
        vec![
            "src/new.rs",
            "src/old.rs",
            ".github/workflows/pwn.yml",
            "docs/obsolete.md"
        ]
    );

    let tmp = TempDir::new("hooks");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.rs"), "pub fn a() {}\n").unwrap();

    let ledger = Ledger::open(&ws).unwrap();
    let gate_ctrl = LedgerGate::new(&ledger);
    gate_ctrl
        .lock_handoff(
            Handoff {
                task_id: "hook-t1".to_string(),
                owner: "claude".to_string(),
                contributors: vec![],
                objective: "Edit src/a.rs".to_string(),
                acceptance: vec!["unit passes".to_string()],
                write_scope: vec!["src/**".to_string()],
                required_checks: vec!["unit".to_string()],
                return_to: "dave".to_string(),
            },
            3,
        )
        .unwrap();

    // 1. Claude PreToolUse blocks direct access to `.git/coldanvil/ledger.jsonl`
    let self_def = handle_hook(
        &ws,
        Harness::Claude,
        HookEvent::PreToolUse,
        r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf .git/coldanvil/ledger.jsonl"}}"#,
    )
    .unwrap();
    assert!(!self_def.allowed);

    // 2. Codex PreToolUse blocks out-of-scope `*** Move to:` in `apply_patch`
    let codex_deny = handle_hook(
        &ws,
        Harness::Codex,
        HookEvent::PreToolUse,
        &format!(
            r#"{{"tool_name":"apply_patch","tool_input":{{"patch":{:?}}}}}"#,
            patch
        ),
    )
    .unwrap();
    assert!(!codex_deny.allowed);

    // 3. AGY Stop allows when `fullyIdle: false`, blocks when `fullyIdle: true` and `unit` NOT_RUN!
    let agy_busy =
        handle_hook(&ws, Harness::Agy, HookEvent::Stop, r#"{"fullyIdle":false}"#).unwrap();
    assert!(agy_busy.allowed);

    // Round 1 Stop block
    let stop1 = handle_hook(
        &ws,
        Harness::Claude,
        HookEvent::Stop,
        r#"{"stop_hook_active":false}"#,
    )
    .unwrap();
    assert!(!stop1.allowed);

    // Round 2 Stop STILL blocks even when `stop_hook_active: true` (defeating Turn-2 escape!)
    let stop2 = handle_hook(
        &ws,
        Harness::Claude,
        HookEvent::Stop,
        r#"{"stop_hook_active":true}"#,
    )
    .unwrap();
    assert!(!stop2.allowed);

    // Round 3 Stop hits MAX_ROUNDS = 3 -> escalates (`escalated: true`) and stays blocked for a human.
    let stop3 = handle_hook(
        &ws,
        Harness::Claude,
        HookEvent::Stop,
        r#"{"stop_hook_active":true}"#,
    )
    .unwrap();
    assert!(!stop3.allowed);
    assert!(stop3.escalated);
}

#[test]
fn receipts_scrub_leaks_and_verify_hmac_plus_openssh_ed25519_signatures() {
    let tmp = TempDir::new("receipt");
    let key = [0x42u8; 32];

    let clean_input = ReceiptInput {
        task_id: "pr-42".to_string(),
        commit_sha: "1be3d56".to_string(),
        base_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .to_string(),
        tree_digest: "sha256:77e20b4c77e20b4c77e20b4c77e20b4c77e20b4c77e20b4c77e20b4c77e20b4c"
            .to_string(),
        overall_evidence: "green".to_string(),
        gate_decision: "apply".to_string(),
        round: 1,
        author: "claude-opus".to_string(),
        author_family: "anthropic".to_string(),
        reviewer: "gemini-4-neon".to_string(),
        reviewer_family: "google".to_string(),
        checks: vec![ReceiptCheckEntry {
            check_id: "unit".to_string(),
            status: "verified".to_string(),
            duration_ms: 14,
            output_sha256:
                "sha256:91ac040091ac040091ac040091ac040091ac040091ac040091ac040091ac0400"
                    .to_string(),
        }],
        ledger_head: "sha256:44b19e0044b19e0044b19e0044b19e0044b19e0044b19e0044b19e0044b19e00"
            .to_string(),
    };

    // 1. Leak in receipt field is blocked BEFORE signing!
    let mut leaky = clean_input.clone();
    leaky.author = ["", "home", "dave", "secret"].join("/");
    assert!(matches!(
        issue_receipt(&leaky, &key, None),
        Err(ReceiptError::HygieneViolation(_))
    ));

    // 2. Dual HMAC + OpenSSH Ed25519 signature verifies with AND without shared HMAC key!
    let issued = issue_receipt(&clean_input, &key, Some(tmp.path())).unwrap();
    assert!(issued.armor_block.contains("-----BEGIN COLDANVIL RECEIPT-----"));
    let signers = tmp.path().join("signers");
    let pubkey = issued.ed25519_pubkey.as_ref().unwrap();
    fs::write(&signers, format!("signer@example.com {}\n", pubkey)).unwrap();
    let v_both =
        verify_receipt_with_signers(&issued.markdown_card, Some(&key), Some(&signers)).unwrap();
    assert!(v_both.hmac_verified);
    assert!(v_both.ed25519_verified);

    // Public-key-only verification (no shared HMAC secret — simulates third-party PR reader!)
    assert!(verify_receipt(&issued.armor_block, None).is_err());
    let v_pub_only =
        verify_receipt_with_signers(&issued.armor_block, None, Some(&signers)).unwrap();
    assert!(!v_pub_only.hmac_verified);
    assert!(v_pub_only.ed25519_verified);

    // Wrong HMAC key fails immediately
    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        verify_receipt(&issued.armor_block, Some(&wrong_key)),
        Err(ReceiptError::SignatureInvalid(_))
    ));
}

#[test]
fn live_demo_executes_under_one_second_with_sub_5ms_gate_evaluations() {
    let (text, metrics) = run_live_demo(false).unwrap();
    assert!(metrics.receipt_verified);
    assert!(
        metrics.total_ms < 1000.0,
        "expected demo <1000ms, got {:.2}ms",
        metrics.total_ms
    );
    let budget_us = if cfg!(debug_assertions) { 15_000 } else { 5_000 };
    assert!(
        metrics.clean_gate_us < budget_us,
        "expected clean gate <{}us, got {}us",
        budget_us,
        metrics.clean_gate_us
    );
    assert!(text.contains("TRAP 1:"));
    assert!(text.contains("TRAP 2:"));
    assert!(text.contains("TRAP 3:"));
    assert!(text.contains("ACT IV:"));
    assert!(text.contains("RECEIPT-----"));
}

#[test]
fn cli_rebrand_env_switches_banners_hooks_and_receipts_in_one_setting() {
    let bin = env!("CARGO_BIN_EXE_coldanvil");
    let tmp = TempDir::new("cli_rebrand");
    let repo = tmp.path().join("project");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();

    // 1. Version & init under ANVIL_CLI_NAME=shearpin
    let ver_out = Command::new(bin)
        .env("ANVIL_CLI_NAME", "shearpin")
        .env("ANVIL_KEY_DIR", tmp.path().join("keys"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).starts_with("shearpin "));

    let init_out = Command::new(bin)
        .env("ANVIL_CLI_NAME", "shearpin")
        .env("ANVIL_KEY_DIR", tmp.path().join("keys"))
        .args(["init", "--root"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(init_out.status.success());
    assert!(repo.join("shearpin.toml").exists());
    let claude_cfg = fs::read_to_string(repo.join(".claude/settings.json")).unwrap();
    assert!(claude_cfg.contains("shearpin hook claude pre-tool"));
    let agy_cfg = fs::read_to_string(repo.join(".agents/hooks.json")).unwrap();
    assert!(agy_cfg.contains("shearpin hook agy stop"));

    // A receipt needs an `apply` decision, so take one small task through the gate first.
    fs::write(
        repo.join("shearpin.toml"),
        "[checks]\nunit = { run = \"grep -q main src/main.rs\" }\n",
    )
    .unwrap();
    for args in [
        "handoff init --task t --owner claude --scope src/** --require unit",
        "witness unit",
        "gate --author claude --author-family anthropic --reviewer rev --reviewer-family google",
    ] {
        let out = Command::new(bin)
            .env("ANVIL_CLI_NAME", "shearpin")
            .env("ANVIL_KEY_DIR", tmp.path().join("keys"))
            .args(args.split(' '))
            .arg("--root")
            .arg(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}: {:?}", args, out);
    }

    // 2. Emit & verify `-----BEGIN SHEARPIN RECEIPT-----` via real CLI stdin/stdout!
    let rec_out = Command::new(bin)
        .env("ANVIL_CLI_NAME", "shearpin")
        .env("ANVIL_KEY_DIR", tmp.path().join("keys"))
        .args(["receipt", "--ed25519", "--root"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(rec_out.status.success());
    let armor = String::from_utf8_lossy(&rec_out.stdout).to_string();
    assert!(armor.contains("-----BEGIN SHEARPIN RECEIPT-----"));

    use std::io::Write;
    use std::process::Stdio;
    let pubkey =
        fs::read_to_string(repo.join(".git/shearpin/ed25519_receipt_key.pub")).unwrap();
    let signers = tmp.path().join("signers");
    fs::write(&signers, format!("signer@example.com {}", pubkey)).unwrap();
    // The owner checks the HMAC; anyone else checks Ed25519 against signers they trust.
    for (extra, expected) in [
        (vec![], "hmac=true ed25519=false"),
        (
            vec!["--allowed-signers", signers.to_str().unwrap()],
            "hmac=false ed25519=true",
        ),
    ] {
        let mut verify_child = Command::new(bin)
            .env("ANVIL_CLI_NAME", "shearpin")
            .env("ANVIL_KEY_DIR", tmp.path().join("keys"))
            .args(["receipt", "--verify", "--root"])
            .arg(&repo)
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        verify_child
            .stdin
            .take()
            .unwrap()
            .write_all(armor.as_bytes())
            .unwrap();
        let verify_res = verify_child.wait_with_output().unwrap();
        assert!(verify_res.status.success());
        let verify_stdout = String::from_utf8_lossy(&verify_res.stdout);
        assert!(verify_stdout.contains("RECEIPT VERIFIED:"));
        assert!(verify_stdout.contains(expected), "{}", verify_stdout);
    }
}

#[test]
fn cli_end_to_end_handoff_witness_hooks_gate_and_tx_subcommands() {
    let bin = env!("CARGO_BIN_EXE_coldanvil");
    let tmp = TempDir::new("cli_e2e");
    let repo = tmp.path().join("repo");
    let key_dir = tmp.path().join("keys");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.rs"), "pub fn ok() -> bool { false }\n").unwrap();
    fs::write(
        repo.join("coldanvil.toml"),
        "[checks]\nunit = { run = \"grep -q true src/app.rs\" }\n",
    )
    .unwrap();

    let run = |args: &[&str]| -> (bool, String) {
        let out = Command::new(bin)
            .env("ANVIL_KEY_DIR", &key_dir)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    };

    let root_s = repo.to_str().unwrap();
    let (ok_h, _) = run(&[
        "handoff",
        "init",
        "--task",
        "e2e-1",
        "--owner",
        "claude-opus",
        "--scope",
        "src/**",
        "--require",
        "unit",
        "--root",
        root_s,
    ]);
    assert!(ok_h);

    fs::write(repo.join("src/app.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let (ok_w, w_out) = run(&[
        "witness",
        "unit",
        "--root",
        root_s,
        "--",
        "/bin/sh",
        "-c",
        "grep -q true src/app.rs",
    ]);
    assert!(ok_w, "witness output: {}", w_out);

    // Pipe real JSON to `coldanvil hook agy pre-tool` attempting out-of-scope write
    use std::io::Write;
    use std::process::Stdio;
    let mut hook_proc = Command::new(bin)
        .env("ANVIL_KEY_DIR", &key_dir)
        .args(["hook", "agy", "pre-tool", "--root", root_s])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    hook_proc
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"modelName":"gemini-4-neon","toolCall":{"name":"write_file","arguments":{"TargetFile":"README.md"}}}"#,
        )
        .unwrap();
    let hook_out = hook_proc.wait_with_output().unwrap();
    assert!(hook_out.status.success());
    assert!(String::from_utf8_lossy(&hook_out.stdout).contains("\"decision\":\"deny\""));

    // Cross-family CLI gate -> apply!
    let (ok_g, g_out) = run(&[
        "gate",
        "--author",
        "claude-opus",
        "--author-family",
        "anthropic",
        "--reviewer",
        "gemini-4",
        "--reviewer-family",
        "google",
        "--verdict",
        "accept",
        "--json",
        "--root",
        root_s,
    ]);
    assert!(ok_g, "gate output: {}", g_out);
    assert!(g_out.contains("\"kind\": \"apply\""));

    // CLI tx: apply (with simulated hang) -> unknown -> reconcile -> applied -> rollback -> rolled_back
    let (_, tx1) = run(&[
        "tx",
        "apply",
        "--id",
        "cut-1",
        "--write",
        "flag=on",
        "--hang-after-write",
        "--root",
        root_s,
    ]);
    assert!(tx1.contains("state=unknown"), "tx1={}", tx1);
    let (_, tx2) = run(&[
        "tx",
        "reconcile",
        "--id",
        "cut-1",
        "--write",
        "flag=on",
        "--root",
        root_s,
    ]);
    assert!(tx2.contains("state=applied"), "tx2={}", tx2);
    let (_, tx3) = run(&[
        "tx",
        "rollback",
        "--id",
        "cut-1",
        "--write",
        "flag=on",
        "--root",
        root_s,
    ]);
    assert!(tx3.contains("state=rolled_back"), "tx3={}", tx3);
}

#[test]
fn repo_self_dogfoods_hygiene_with_zero_findings() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if manifest_dir.join(".git").exists() {
        let findings = scan_repo(manifest_dir, &[]).unwrap();
        assert!(
            findings.is_empty(),
            "expected 0 hygiene findings in prototype repo, got: {:?}",
            findings
        );
    }
}


