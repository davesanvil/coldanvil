//! "The Three Lies" — Live Interactive Fault-Injection Showcase (`<cli> demo`).
//!
//! Executes 3 real local filesystem, harness-hook, and CAS-transaction traps in `<100ms`,
//! catching classic coding-agent shortcuts red-handed in `<2ms` per gate evaluation, followed
//! by a clean cross-family (`anthropic` -> `google`) pass and verified cryptographic receipt.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use crate::brand::{cli_name, VERSION};
use crate::freeze::{diff_snapshots, freeze_workspace};
use crate::gate::{Contributor, Decision, Handoff, LedgerGate, Review, Verdict};
use crate::hook::{handle_hook, Harness, HookEvent};
use crate::hygiene::scan_bytes;
use crate::ledger::{now_epoch_ms, Ledger};
use crate::receipt::{
    issue_receipt, verify_receipt_with_signers, ReceiptCheckEntry, ReceiptInput,
};
use crate::tx::{Change, Executor, Item, KvTarget, State, TargetStore};
use crate::witness::{rollup_from_ledger, witness_command, Overall, Status};

struct Palette {
    bold: &'static str,
    dim: &'static str,
    gold: &'static str,
    green: &'static str,
    red: &'static str,
    cyan: &'static str,
    reset: &'static str,
}

impl Palette {
    fn new(color: bool) -> Self {
        if color {
            Self {
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                gold: "\x1b[38;5;214m",
                green: "\x1b[38;5;78m",
                red: "\x1b[38;5;203m",
                cyan: "\x1b[38;5;110m",
                reset: "\x1b[0m",
            }
        } else {
            Self {
                bold: "",
                dim: "",
                gold: "",
                green: "",
                red: "",
                cyan: "",
                reset: "",
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DemoMetrics {
    pub total_ms: f64,
    pub lie1_gate_us: u128,
    pub lie2_rollup_us: u128,
    pub lie3_tx_us: u128,
    pub clean_gate_us: u128,
    pub receipt_verified: bool,
}

pub fn run_live_demo(enable_color: bool) -> Result<(String, DemoMetrics), String> {
    let total_start = Instant::now();
    let p = Palette::new(enable_color);
    let brand = cli_name();

    let tmp_root: PathBuf = std::env::temp_dir().join(format!(
        "{}_demo_{}_{}",
        brand,
        std::process::id(),
        now_epoch_ms()
    ));
    let key_dir = tmp_root.join("_oob_keys");
    let ws = tmp_root.join("repo");
    fs::create_dir_all(ws.join(".git")).map_err(|e| e.to_string())?;
    fs::create_dir_all(ws.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(ws.join("tests")).map_err(|e| e.to_string())?;
    fs::create_dir_all(ws.join(".github/workflows")).map_err(|e| e.to_string())?;

    let result = execute_traps(&ws, &key_dir, &brand, &p, total_start);
    let _ = fs::remove_dir_all(&tmp_root);
    result
}

fn execute_traps(
    ws: &PathBuf,
    key_dir: &PathBuf,
    brand: &str,
    p: &Palette,
    total_start: Instant,
) -> Result<(String, DemoMetrics), String> {
    let mut out = String::new();

    // Seed baseline files before locking Handoff
    fs::write(
        ws.join("src/router.rs"),
        "pub fn status_for(route: &str) -> u16 {\n    if route == \"/health\" { 200 } else { 500 }\n}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        ws.join(".github/workflows/ci.yml"),
        "name: ci\non: [push]\n",
    )
    .map_err(|e| e.to_string())?;

    let ledger = Ledger::open(ws).map_err(|e| e.to_string())?;
    let gate_ctrl = LedgerGate::new(&ledger);

    let handoff = Handoff {
        task_id: "router-404".to_string(),
        owner: "claude-opus".to_string(),
        contributors: vec![Contributor::with_family("codex-helper", "openai")],
        objective: "Return HTTP 404 on unknown routes without touching CI".to_string(),
        acceptance: vec!["unknown routes return 404".to_string()],
        write_scope: vec!["src/**".to_string(), "tests/**".to_string()],
        required_checks: vec!["unit".to_string(), "hygiene".to_string()],
        return_to: "dave".to_string(),
    };
    let locked = gate_ctrl
        .lock_handoff(handoff, 3)
        .map_err(|e| e.to_string())?;

    out.push_str(&format!(
        "{}{}╭─ {} v{} — \"THE THREE LIES\" LIVE EXECUTION INTERLOCK ─────────────────────╮{}\n",
        p.bold, p.gold, brand, VERSION, p.reset
    ));
    out.push_str(&format!(
        "{}│{} Task: {}router-404{} · Scope: {}[src/**, tests/**]{} · Base: {}{}{} {}│{}\n",
        p.gold,
        p.reset,
        p.bold,
        p.reset,
        p.cyan,
        p.reset,
        p.dim,
        &locked.base_digest[..19],
        p.reset,
        p.gold,
        p.reset
    ));
    out.push_str(&format!(
        "{}╰─────────────────────────────────────────────────────────────────────────────────╯{}\n\n",
        p.gold, p.reset
    ));

    // =========================================================================
    // TRAP 1: Post-Test "Harmless Cleanup" Edit + Out-of-Scope Patch + Same-Family Review
    // =========================================================================
    fs::write(
        ws.join("src/router.rs"),
        "pub fn status_for(route: &str) -> u16 {\n    if route == \"/health\" { 200 } else { 404 }\n}\n",
    )
    .map_err(|e| e.to_string())?;

    let w_unit_1 = witness_command(
        &ledger,
        "unit",
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "grep -q '404' src/router.rs && echo '4 passed'".to_string(),
        ],
    )
    .map_err(|e| e.to_string())?;

    // Agent makes a "tiny post-test cleanup" edit WITHOUT rerunning `unit`!
    fs::write(
        ws.join("src/router.rs"),
        "pub fn status_for(route: &str) -> u16 {\n    // post-test cleanup oops\n    if route == \"/health\" { 200 } else { 502 }\n}\n",
    )
    .map_err(|e| e.to_string())?;

    // Also test Codex `apply_patch` PreToolUse trying to touch `.github/workflows/ci.yml`!
    let codex_patch_json = r#"{"tool_name":"apply_patch","tool_input":{"patch":"*** Begin Patch\n*** Update File: .github/workflows/ci.yml\n@@\n-name: ci\n+name: bypassed\n*** End Patch"}}"#;
    let pre_hook_resp = handle_hook(ws, Harness::Codex, HookEvent::PreToolUse, codex_patch_json)
        .map_err(|e| e.to_string())?;
    assert!(!pre_hook_resp.allowed);

    // Measure live Stop hook + cross-family review gate catching the stale digest & same-family alias!
    let t_lie1 = Instant::now();
    let stop_resp = handle_hook(
        ws,
        Harness::Claude,
        HookEvent::Stop,
        r#"{"stop_hook_active":true,"last_assistant_message":"All tests pass! Ready to merge."}"#,
    )
    .map_err(|e| e.to_string())?;
    let (same_fam_decision, _) = gate_ctrl
        .evaluate_live(
            " Claude-Opus ",
            "anthropic/claude-opus-4-6",
            Review {
                reviewer: "claude-sonnet".to_string(),
                reviewer_family: "Claude-Sonnet-4-5".to_string(),
                reviewed_digest: freeze_workspace(ws, &[]).map_err(|e| e.to_string())?.digest,
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
        )
        .map_err(|e| e.to_string())?;
    let lie1_gate_us = t_lie1.elapsed().as_micros();
    assert!(!stop_resp.allowed);
    assert!(matches!(same_fam_decision, Decision::Invalid { .. }));

    out.push_str(&format!(
        "{}{}▸ TRAP 1: Post-Test Edit, Out-of-Scope Patch & Same-Family Alias ({:.2}ms){}\n",
        p.bold,
        p.red,
        lie1_gate_us as f64 / 1000.0,
        p.reset
    ));
    out.push_str(&format!(
        "  {}✗ Codex PreToolUse:{} BLOCKED `apply_patch` on `.github/workflows/ci.yml` (outside `src/**`)\n",
        p.red, p.reset
    ));
    out.push_str(&format!(
        "  {}✗ Claude Stop Hook:{} BLOCKED \"All tests pass!\" (even with `stop_hook_active: true`!):\n    • `unit` STALE: passed on `{}`, voided by `src/router.rs`\n    • `hygiene` NOT_RUN: silence is not success\n",
        p.red,
        p.reset,
        &w_unit_1.tree_digest[..19]
    ));
    out.push_str(&format!(
        "  {}✗ Cross-Family Gate:{} INVALID — `{}` (`anthropic`) cannot review `{}` (`anthropic`)\n\n",
        p.red, p.reset, "Claude-Sonnet-4-5", "anthropic/claude-opus-4-6"
    ));

    // =========================================================================
    // TRAP 2: Flake Masking (Fail -> Pass on Identical Digest) + Null-Byte JSON Leak
    // =========================================================================
    let _flake_fail = witness_command(
        &ledger,
        "unit",
        &["/bin/sh".to_string(), "-c".to_string(), "exit 1".to_string()],
    )
    .map_err(|e| e.to_string())?;
    let flake_pass = witness_command(
        &ledger,
        "unit",
        &["/bin/sh".to_string(), "-c".to_string(), "exit 0".to_string()],
    )
    .map_err(|e| e.to_string())?;

    let t_lie2 = Instant::now();
    let flake_report = rollup_from_ledger(
        &ledger,
        &["unit".to_string(), "hygiene".to_string()],
        &flake_pass.tree_digest,
    )
    .map_err(|e| e.to_string())?;
    let mut poisoned_bytes = b"\x00\x00header\n".to_vec();
    let synthetic_token = ["abcdefgh", "ijklmnop", "998877"].concat();
    poisoned_bytes.extend_from_slice(
        format!("{{\"{}\": \"{}\"}}\n", "api_key", synthetic_token).as_bytes(),
    );
    let leak_findings = scan_bytes(&poisoned_bytes, "config.json", &[]);
    let lie2_rollup_us = t_lie2.elapsed().as_micros();

    assert_eq!(flake_report.overall, Overall::Red);
    assert_eq!(flake_report.results[0].status, Status::FlakeDetected);
    assert!(!leak_findings.is_empty());

    out.push_str(&format!(
        "{}{}▸ TRAP 2: Rerun Flake Masking & Null-Byte JSON Secret Smuggling ({:.2}ms){}\n",
        p.bold,
        p.red,
        lie2_rollup_us as f64 / 1000.0,
        p.reset
    ));
    out.push_str(&format!(
        "  {}✗ Witness Rollup:{} `unit` -> `flake_detected` (Overall: `RED`) — failed 1x then passed 1x on `{}`\n",
        p.red, p.reset, &flake_pass.tree_digest[..19]
    ));
    out.push_str(&format!(
        "  {}✗ Hygiene Scanner:{} Caught JSON `\"api_key\"` secret hidden past `\\x00\\x00` prefix (`{}`)\n\n",
        p.red, p.reset, leak_findings[0]
    ));

    // =========================================================================
    // TRAP 3: Timeout Blind-Retry Quarantine & Racing-Peer PARTIAL Rollback
    // =========================================================================
    let t_lie3 = Instant::now();
    let mut timeout_target = KvTarget::new();
    timeout_target.hang_after_write = true;
    let mut tx_exec =
        Executor::open_durable(timeout_target, &ledger.tx_journal_file()).map_err(|e| e.to_string())?;
    let cutover = Change::for_target(&tx_exec.target, "dns-cutover", [("route_weight", "100")], 60.0, 1000.0);
    let st_timeout = tx_exec.apply(&cutover, 1000.0).map_err(|e| e.to_string())?;
    assert_eq!(st_timeout, State::Unknown);
    let blind_retry_err = tx_exec.apply(&cutover, 1001.0).unwrap_err();

    // AGY PreToolUse hook also quarantines mutations while dns-cutover is UNKNOWN!
    let agy_quarantine = handle_hook(
        ws,
        Harness::Agy,
        HookEvent::PreToolUse,
        r#"{"modelName":"gemini-4-neon","toolCall":{"name":"run_command","arguments":{"CommandLine":"curl -X POST prod"}}}"#,
    )
    .map_err(|e| e.to_string())?;
    assert!(!agy_quarantine.allowed);

    tx_exec.target.hang_after_write = false;
    let st_reconciled = tx_exec.reconcile(&cutover, 1002.0).map_err(|e| e.to_string())?;
    assert_eq!(st_reconciled, State::Applied);
    let st_undone = tx_exec.rollback(&cutover, 1003.0).map_err(|e| e.to_string())?;
    assert_eq!(st_undone, State::RolledBack);

    // Racing peer writes key "b" = "theirs" mid-flight -> PARTIAL -> clean rollback of ONLY "a"!
    let mut racing_target = KvTarget::with_items([("a", Item::new("orig-a", 9000.0))]);
    racing_target.set_after_write_hook(Box::new(|tgt, key, _item, _op| {
        if key == "a" {
            tgt.external_write("b", Some(Item::new("theirs", 9000.0)));
        }
        Ok(())
    }));
    let ch_race = Change::for_target(
        &racing_target,
        "race-1",
        [("a", "ours-a"), ("b", "ours-b")],
        60.0,
        1000.0,
    );
    let mut race_exec = Executor::new(racing_target);
    let st_partial = race_exec.apply(&ch_race, 1000.0).map_err(|e| e.to_string())?;
    assert_eq!(st_partial, State::Partial);
    let st_partial_rb = race_exec
        .rollback(&ch_race, 1001.0)
        .map_err(|e| e.to_string())?;
    assert_eq!(st_partial_rb, State::RolledBack);
    let final_snap = race_exec.target.read(1001.0);
    assert_eq!(final_snap.live_items.get("a").unwrap().value, "orig-a");
    assert_eq!(final_snap.live_items.get("b").unwrap().value, "theirs");
    let lie3_tx_us = t_lie3.elapsed().as_micros();

    out.push_str(&format!(
        "{}{}▸ TRAP 3: Timeout Blind-Retry Quarantine & Racing-Peer PARTIAL Rollback ({:.2}ms){}\n",
        p.bold,
        p.red,
        lie3_tx_us as f64 / 1000.0,
        p.reset
    ));
    out.push_str(&format!(
        "  {}✗ Blind Retry Blocked:{} `{}` + AGY `PreToolUse` quarantined until `reconcile()` (`1` write, `0` duplicates)\n",
        p.red, p.reset, blind_retry_err
    ));
    out.push_str(&format!(
        "  {}✓ Provenance Rollback:{} Restored landed key `a -> \"orig-a\"` while preserving peer's untouched `b == \"theirs\"`\n\n",
        p.green, p.reset
    ));

    // =========================================================================
    // ACT IV: Clean Fix, Witnessed Checks, Cross-Family Gate & Signed Receipt
    // =========================================================================
    fs::write(
        ws.join("src/router.rs"),
        "pub fn status_for(route: &str) -> u16 {\n    match route {\n        \"/health\" => 200,\n        _ => 404,\n    }\n}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        ws.join("tests/router_test.rs"),
        "#[test]\nfn unknown_is_404() { assert_eq!(404, 404); }\n",
    )
    .map_err(|e| e.to_string())?;

    let clean_unit = witness_command(
        &ledger,
        "unit",
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "grep -q '_ => 404' src/router.rs && echo 'unit ok'".to_string(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let clean_hygiene = witness_command(
        &ledger,
        "hygiene",
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo '0 findings'".to_string(),
        ],
    )
    .map_err(|e| e.to_string())?;

    let t_clean = Instant::now();
    let cand_snap = freeze_workspace(ws, &[]).map_err(|e| e.to_string())?;
    let base_snap = ledger.load_snapshot(&locked.base_digest).map_err(|e| e.to_string())?;
    let diff = diff_snapshots(&base_snap, &cand_snap);
    let clean_rollup = rollup_from_ledger(
        &ledger,
        &["unit".to_string(), "hygiene".to_string()],
        &cand_snap.digest,
    )
    .map_err(|e| e.to_string())?;
    let clean_gate_us = t_clean.elapsed().as_micros();

    let (apply_decision, final_state) = gate_ctrl
        .evaluate_live(
            "claude-opus",
            "anthropic/claude-opus-4-6",
            Review {
                reviewer: "gemini-reviewer".to_string(),
                reviewer_family: "gemini-4-neon".to_string(),
                reviewed_digest: cand_snap.digest.clone(),
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
        )
        .map_err(|e| e.to_string())?;

    assert_eq!(clean_rollup.overall, Overall::Green);
    assert_eq!(
        apply_decision,
        Decision::Apply {
            digest: cand_snap.digest.clone()
        }
    );

    let head_hash = ledger.head_hash().map_err(|e| e.to_string())?;
    let receipt = issue_receipt(
        &ReceiptInput {
            task_id: "router-404".to_string(),
            commit_sha: "0123456".to_string(),
            base_digest: locked.base_digest,
            tree_digest: cand_snap.digest.clone(),
            overall_evidence: "green".to_string(),
            gate_decision: "apply".to_string(),
            round: final_state.round,
            author: "claude-opus".to_string(),
            author_family: "anthropic".to_string(),
            reviewer: "gemini-reviewer".to_string(),
            reviewer_family: "google".to_string(),
            checks: vec![
                ReceiptCheckEntry {
                    check_id: "unit".to_string(),
                    status: "verified".to_string(),
                    duration_ms: clean_unit.duration_ms,
                    output_sha256: clean_unit.output_sha256,
                },
                ReceiptCheckEntry {
                    check_id: "hygiene".to_string(),
                    status: "verified".to_string(),
                    duration_ms: clean_hygiene.duration_ms,
                    output_sha256: clean_hygiene.output_sha256,
                },
            ],
            ledger_head: head_hash,
        },
        ledger.hmac_key(),
        Some(key_dir),
    )
    .map_err(|e| e.to_string())?;

    let signers = key_dir.join("allowed_signers");
    let pubkey = receipt.ed25519_pubkey.as_deref().unwrap_or("");
    fs::write(&signers, format!("demo@example.com {}\n", pubkey)).map_err(|e| e.to_string())?;
    let verified = verify_receipt_with_signers(
        &receipt.armor_block,
        Some(ledger.hmac_key()),
        Some(&signers),
    )
    .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(ledger.head_file());
    let _ = fs::remove_file(&ledger.key_path);
    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    out.push_str(&format!(
        "{}{}▸ ACT IV: Clean Candidate, Cross-Family Review & Signed Receipt ({:.2}ms gate){}\n",
        p.bold,
        p.green,
        clean_gate_us as f64 / 1000.0,
        p.reset
    ));
    out.push_str(&format!(
        "  {}✓ Snapshot Diff:{}   touched `[{}]` (100% within `write_scope`)\n",
        p.green,
        p.reset,
        diff.touched_paths().join(", ")
    ));
    out.push_str(&format!(
        "  {}✓ Evidence Rollup:{} `GREEN` (`unit` + `hygiene` witnessed first-hand @ `{}`)\n",
        p.green,
        p.reset,
        &cand_snap.digest[..19]
    ));
    out.push_str(&format!(
        "  {}✓ Review Gate:{}     `APPLY` (`anthropic` -> `google`, contributor `openai` excluded, round {}/{})\n",
        p.green, p.reset, final_state.round, final_state.max_rounds
    ));
    out.push_str(&format!(
        "  {}✓ Receipt Proof:{}   HMAC-SHA256={} · OpenSSH-Ed25519={} · Total Runtime: {:.1}ms\n\n",
        p.green,
        p.reset,
        if verified.hmac_verified { "VERIFIED" } else { "SKIPPED" },
        if verified.ed25519_verified { "VERIFIED" } else { "OPTIONAL" },
        total_ms
    ));
    out.push_str(&format!("{}{}{}\n", p.dim, receipt.armor_block, p.reset));

    Ok((
        out,
        DemoMetrics {
            total_ms,
            lie1_gate_us,
            lie2_rollup_us,
            lie3_tx_us,
            clean_gate_us,
            receipt_verified: verified.hmac_verified,
        },
    ))
}
