//! Regression tests for gate integrity: receipts, snapshots, handoff locking, hook
//! self-protection, signature trust, key storage and the leak scanner.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use coldanvil::crypto::load_or_create_hmac_key;
use coldanvil::freeze::{diff_snapshots, freeze_workspace, TreeSnapshot};
use coldanvil::gate::{is_known_family, Handoff, LedgerGate, Review, Verdict};
use coldanvil::hook::{handle_hook, Harness, HookEvent, HookResponse};
use coldanvil::hygiene::scan_text;
use coldanvil::json::Json;
use coldanvil::ledger::{Ledger, LedgerError};
use coldanvil::receipt::{
    issue_receipt, receipt_from_ledger, verify_receipt, verify_receipt_with_signers, ReceiptError,
};
use coldanvil::witness::{load_check_commands, rollup_from_ledger, witness_command, Overall};

struct Repo {
    base: PathBuf,
    ws: PathBuf,
}

impl Repo {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "coldanvil_integrity_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let repo = Self {
            base: fs::canonicalize(&base).unwrap(),
            ws: fs::canonicalize(&ws).unwrap(),
        };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.write("src/main.rs", "fn main() {}\n");
        repo.write(
            "coldanvil.toml",
            "[checks]\nunit = { run = \"grep -q main src/main.rs\" } # smoke\n\n[gate]\nmax_rounds = 3\n",
        );
        repo.git(&["add", "-A"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.ws)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.ws.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    /// Same paths as the CLI and `handle_hook` use with `ANVIL_KEY_DIR` unset in this process.
    fn ledger(&self) -> Ledger {
        Ledger::open(&self.ws).unwrap()
    }

    fn lock(&self, ledger: &Ledger) {
        LedgerGate::new(ledger)
            .lock_handoff(handoff(&["src/**"]), 3)
            .unwrap();
    }

    fn cli(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_coldanvil"))
            .args(args)
            .arg("--root")
            .arg(&self.ws)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).to_string(),
        )
    }

    fn pre(&self, tool: &str, input: Json) -> HookResponse {
        let payload = Json::object([
            ("tool_name", Json::Str(tool.to_string())),
            ("tool_input", input),
        ]);
        handle_hook(
            &self.ws,
            Harness::Claude,
            HookEvent::PreToolUse,
            &payload.to_canonical_string(),
        )
        .unwrap()
    }

    fn bash(&self, cmd: &str) -> HookResponse {
        self.pre("Bash", arg("command", cmd))
    }

    fn stop(&self) -> HookResponse {
        handle_hook(&self.ws, Harness::Claude, HookEvent::Stop, "{}").unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Ok(l) = Ledger::open(&self.ws) {
            let _ = fs::remove_file(l.head_file());
            let _ = fs::remove_file(l.key_path);
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn arg(key: &str, value: &str) -> Json {
    Json::object([(key, Json::Str(value.to_string()))])
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn unit() -> Vec<String> {
    argv(&["grep", "-q", "main", "src/main.rs"])
}

fn snap(ws: &Path) -> TreeSnapshot {
    freeze_workspace(ws, &[]).unwrap()
}

fn handoff(scope: &[&str]) -> Handoff {
    Handoff {
        task_id: "t1".to_string(),
        owner: "claude".to_string(),
        contributors: vec![],
        objective: "edit".to_string(),
        acceptance: vec!["passes".to_string()],
        write_scope: argv(scope),
        required_checks: argv(&["unit"]),
        return_to: "lead".to_string(),
    }
}

fn evaluate(ledger: &Ledger, author_family: &str, family: &str, verdict: Verdict) -> String {
    let review = Review {
        reviewer: "rev".to_string(),
        reviewer_family: family.to_string(),
        reviewed_digest: snap(&ledger.workspace_root).digest,
        verdict,
        findings: vec![],
        uncertainties: vec![],
    };
    let (d, _) = LedgerGate::new(ledger)
        .evaluate_live("claude", author_family, review)
        .unwrap();
    format!("{} {}", d.kind_str(), d.reasons().join("; "))
}

fn apply(ledger: &Ledger) {
    let d = evaluate(ledger, "anthropic", "gemini-4-neon", Verdict::Accept);
    assert_eq!(d, "apply ");
}

// ---------------- Receipts ----------------

#[test]
fn receipt_needs_an_apply_decision_for_the_live_tree() {
    let r = Repo::new();
    let ledger = r.ledger();
    assert!(receipt_from_ledger(&ledger, "c").unwrap_err().contains("no active handoff"));
    assert!(!r.cli(&["receipt"]).0);

    r.lock(&ledger);
    assert!(receipt_from_ledger(&ledger, "c").unwrap_err().contains("no gate decision"));

    r.write("src/main.rs", "fn main() { /* 2 */ }\n");
    let run = witness_command(&ledger, "unit", &unit()).unwrap();
    assert!(evaluate(&ledger, "anthropic", "openai", Verdict::Revise).starts_with("revise"));
    assert!(receipt_from_ledger(&ledger, "c").unwrap_err().contains("'revise'"));

    apply(&ledger);
    let input = receipt_from_ledger(&ledger, "c").unwrap();
    assert_eq!(input.reviewer_family, "google");
    assert_eq!(input.author, "claude");
    assert_eq!(input.author_family, "anthropic");
    assert_eq!(input.round, 2);
    assert_eq!(input.checks[0].output_sha256, run.output_sha256);
    assert_ne!(input.checks[0].output_sha256, input.tree_digest);
    assert!(r.cli(&["receipt"]).0);

    r.write("src/main.rs", "fn main() { /* 3 */ }\n");
    assert!(receipt_from_ledger(&ledger, "c").unwrap_err().contains("no gate decision"));
}

#[test]
fn receipt_is_refused_when_a_check_fails_after_apply() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "unit", &unit()).unwrap();
    apply(&ledger);
    witness_command(&ledger, "extra", &argv(&["/bin/sh", "-c", "exit 1"])).unwrap();
    assert!(receipt_from_ledger(&ledger, "c").unwrap_err().contains("not green"));
}

#[test]
fn ed25519_is_only_verified_against_an_allowed_signers_file() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "unit", &unit()).unwrap();
    apply(&ledger);
    let input = receipt_from_ledger(&ledger, "c").unwrap();
    let key = *ledger.hmac_key();
    let ours = issue_receipt(&input, &key, Some(&r.base.join("a"))).unwrap();
    let other = issue_receipt(&input, &key, Some(&r.base.join("b"))).unwrap();
    let unsigned = issue_receipt(&input, &key, None).unwrap();
    let signers = r.base.join("signers");
    fs::write(
        &signers,
        format!("dave@example.com {}\n", ours.ed25519_pubkey.clone().unwrap()),
    )
    .unwrap();

    // The key inside the receipt proves nothing by itself.
    assert!(verify_receipt(&ours.armor_block, None).is_err());
    assert!(!verify_receipt(&ours.armor_block, Some(&key)).unwrap().ed25519_verified);

    let ok = verify_receipt_with_signers(&ours.armor_block, None, Some(&signers)).unwrap();
    assert!(ok.ed25519_verified && !ok.hmac_verified);
    for bad in [&other, &unsigned] {
        assert!(matches!(
            verify_receipt_with_signers(&bad.armor_block, None, Some(&signers)),
            Err(ReceiptError::SignatureInvalid(_))
        ));
    }

    // Asking for a signature that cannot be made is an error, not a weaker receipt.
    let not_a_dir = r.base.join("file");
    fs::write(&not_a_dir, "x").unwrap();
    assert!(issue_receipt(&input, &key, Some(&not_a_dir)).is_err());
}

// ---------------- Snapshots ----------------

#[test]
fn a_file_name_that_normalises_to_another_is_refused() {
    for twin in ["src/main.rs ", " src/main.rs", "src\\main.rs"] {
        let r = Repo::new();
        fs::create_dir_all(r.ws.join(" src")).unwrap();
        fs::write(r.ws.join(twin), "fn main() {}\n").unwrap();
        assert!(freeze_workspace(&r.ws, &[]).is_err(), "{:?}", twin);
        // Same rule without git.
        fs::remove_dir_all(r.ws.join(".git")).unwrap();
        assert!(freeze_workspace(&r.ws, &[]).is_err(), "{:?} without git", twin);
    }
}

#[test]
fn stored_snapshots_reject_duplicate_and_non_canonical_paths() {
    let r = Repo::new();
    let good = snap(&r.ws).to_json().to_canonical_string();
    assert!(TreeSnapshot::from_json(&Json::parse(&good).unwrap()).is_ok());
    let bad = good.replacen("\"src/main.rs\"", "\"src/main.rs \"", 1);
    assert_ne!(good, bad);
    assert!(TreeSnapshot::from_json(&Json::parse(&bad).unwrap()).is_err());
}

#[test]
fn ignore_rules_never_hide_tracked_files_and_match_git() {
    let r = Repo::new();
    r.write(".gitignore", "*.log\n!keep.log\n/target/\n");
    r.write("tracked.log", "1");
    r.write("keep.log", "1");
    r.write("noise.log", "1");
    r.write("target/out", "1");
    r.write("src/target/real.rs", "1");
    r.git(&["add", "-f", "tracked.log"]);
    let before = snap(&r.ws);
    let has = |s: &TreeSnapshot, p: &str| s.entries.contains_key(p);
    assert!(has(&before, "tracked.log"));
    assert!(has(&before, "keep.log"));
    assert!(has(&before, "src/target/real.rs"));
    assert!(!has(&before, "noise.log"));
    assert!(!has(&before, "target/out"));

    r.write("tracked.log", "2");
    assert_eq!(diff_snapshots(&before, &snap(&r.ws)).modified, ["tracked.log"]);

    // Excludes that live outside the tree are not honoured.
    r.write("src/hidden.rs", "1");
    fs::create_dir_all(r.ws.join(".git/info")).unwrap();
    fs::write(r.ws.join(".git/info/exclude"), "hidden.rs\n").unwrap();
    assert!(has(&snap(&r.ws), "src/hidden.rs"));

    // Deleting a tracked file is a deletion, not an error.
    fs::remove_file(r.ws.join("tracked.log")).unwrap();
    assert_eq!(diff_snapshots(&before, &snap(&r.ws)).deleted, ["tracked.log"]);
}

#[test]
fn snapshot_covers_nested_repositories_and_linked_worktrees() {
    let r = Repo::new();
    r.write("vendor/lib/x.rs", "1");
    let nested = r.ws.join("vendor/lib");
    assert!(Command::new("git").arg("-C").arg(&nested).args(["init", "-q"]).status().unwrap().success());
    assert!(snap(&r.ws).entries.contains_key("vendor/lib/x.rs"));

    r.git(&["-c", "user.name=a", "-c", "user.email=a@example.com", "commit", "-qm", "x"]);
    let wt = r.base.join("wt");
    r.git(&["worktree", "add", "-q", wt.to_str().unwrap()]);
    fs::write(wt.join(".gitignore"), "junk\n").unwrap();
    fs::write(wt.join("junk"), "1").unwrap();
    let s = snap(&wt);
    assert!(s.entries.contains_key("src/main.rs") && !s.entries.contains_key("junk"));
}

#[test]
fn an_ignore_file_cannot_hide_itself() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "unit", &unit()).unwrap();
    assert!(r.stop().allowed);
    r.write(".github/.gitignore", "*\n");
    r.write(".github/workflows/x.yml", "1");
    assert!(snap(&r.ws).entries.contains_key(".github/.gitignore"));
    assert!(!r.stop().allowed);
    assert!(evaluate(&ledger, "anthropic", "google", Verdict::Accept).starts_with("invalid"));
}

#[test]
fn nested_repositories_follow_their_own_ignore_rules() {
    let r = Repo::new();
    r.write("vendor/lib/.gitignore", "build/\n");
    r.write("vendor/lib/x.rs", "1");
    let init = |dir: &str| {
        let st = Command::new("git").arg("-C").arg(r.ws.join(dir)).args(["init", "-q"]).status();
        assert!(st.unwrap().success());
    };
    init("vendor/lib");
    let before = snap(&r.ws);
    assert!(before.entries.contains_key("vendor/lib/.gitignore"));
    r.write("vendor/lib/build/out", "1");
    assert_eq!(snap(&r.ws).digest, before.digest);
    r.write("vendor/lib/x.rs", "2");
    assert_ne!(snap(&r.ws).digest, before.digest);
}

#[test]
fn a_directory_swapped_for_a_symlink_is_not_read_through() {
    let r = Repo::new();
    let before = snap(&r.ws);
    let outside = r.base.join("outside");
    fs::rename(r.ws.join("src"), &outside).unwrap();
    symlink(&outside, r.ws.join("src")).unwrap();
    let diff = diff_snapshots(&before, &snap(&r.ws));
    assert_eq!(diff.deleted, ["src/main.rs"]);
    assert_eq!(diff.added, ["src"]);
}

#[test]
fn large_files_hash_the_same_in_chunks() {
    let r = Repo::new();
    let body = vec![7u8; 64 * 1024 * 3 + 17];
    fs::write(r.ws.join("big.bin"), &body).unwrap();
    let entry = snap(&r.ws).entries["big.bin"].clone();
    assert_eq!(entry.size, body.len() as u64);
    assert_eq!(entry.content_digest, coldanvil::crypto::sha256_prefixed(&body));
}

// ---------------- Handoff, checks and families ----------------

#[test]
fn an_active_handoff_cannot_be_replaced() {
    let r = Repo::new();
    let ledger = r.ledger();
    let gate = LedgerGate::new(&ledger);
    r.lock(&ledger);
    let err = gate.lock_handoff(handoff(&["**"]), 3).unwrap_err().to_string();
    assert!(err.contains("still active"), "{}", err);
    assert_eq!(gate.load_state().unwrap().unwrap().handoff.write_scope, ["src/**"]);

    // A shell without a terminal cannot clear it.
    let (ok, out) = r.cli(&["handoff", "clear", "--reason", "x"]);
    assert!(!ok && out.contains("interactive terminal"), "{}", out);

    // Applied to exactly this tree: finished, so the next task can start.
    witness_command(&ledger, "unit", &unit()).unwrap();
    apply(&ledger);
    r.write("src/main.rs", "fn main() { /* later */ }\n");
    assert!(gate.lock_handoff(handoff(&["**"]), 3).is_err());
    r.write("src/main.rs", "fn main() {}\n");
    gate.lock_handoff(handoff(&["src/**"]), 3).unwrap();

    gate.clear_handoff("human decision").unwrap();
    assert!(gate.load_state().unwrap().is_none());
    gate.lock_handoff(handoff(&["src/**"]), 3).unwrap();
}

#[test]
fn a_check_id_only_accepts_its_configured_command() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.write("src/main.rs", "broken\n");
    // Recorded before the lock with some other command: must not count afterwards.
    witness_command(&ledger, "unit", &argv(&["true"])).unwrap();
    r.lock(&ledger);
    let digest = snap(&r.ws).digest;
    let rollup = || rollup_from_ledger(&ledger, &argv(&["unit"]), &digest).unwrap().overall;
    assert_eq!(rollup(), Overall::Incomplete);
    assert!(witness_command(&ledger, "unit", &argv(&["true"])).is_err());
    assert!(!r.cli(&["witness", "unit"]).0);
    assert_eq!(rollup(), Overall::Red);

    // Editing the config after the lock changes nothing.
    r.write("coldanvil.toml", "[checks]\nunit = { run = \"true\" }\n");
    assert!(witness_command(&ledger, "unit", &argv(&["true"])).is_err());

    r.write("src/main.rs", "fn main() {}\n");
    let (ok, out) = r.cli(&["witness", "unit"]);
    assert!(ok, "{}", out);
}

#[test]
fn split_argv_cannot_stand_in_for_a_shell_command() {
    let r = Repo::new();
    r.write("coldanvil.toml", "[checks]\nunit = { run = \"sh a.sh && sh b.sh\" }\n");
    r.write("a.sh", "exit 0\n");
    r.write("b.sh", "exit 1\n");
    let ledger = r.ledger();
    let split = argv(&["sh", "a.sh", "&&", "sh", "b.sh"]);
    witness_command(&ledger, "unit", &split).unwrap();
    r.lock(&ledger);
    assert!(witness_command(&ledger, "unit", &split).is_err());
    let rep = rollup_from_ledger(&ledger, &argv(&["unit"]), &snap(&r.ws).digest).unwrap();
    assert_eq!(rep.overall, Overall::Incomplete);
    assert!(!r.cli(&["witness", "unit"]).0);
}

#[test]
fn handoff_init_requires_a_command_for_every_required_check() {
    let r = Repo::new();
    let init = |checks: &str| {
        r.cli(&[
            "handoff", "init", "--task", "t", "--owner", "o", "--scope", "src/**", "--require",
            checks,
        ])
    };
    let (ok, out) = init("unit,lint");
    assert!(!ok && out.contains("lint"), "{}", out);
    assert!(init("unit").0);
}

#[test]
fn check_config_is_parsed_strictly() {
    let r = Repo::new();
    r.write("coldanvil.toml", "[checks]\na = { run = \"echo \\\"x\\\" # y\" }\n[other]\nb = 1\n");
    let cmds = load_check_commands(&r.ws).unwrap();
    assert_eq!(cmds.into_iter().collect::<Vec<_>>(), [("a".into(), "echo \"x\" # y".into())]);
    for bad in ["a = \"x\"", "a = { run = 'x' }", "a = { run = \"\" }", "a = { run = \"x\" } y",
        "a = { run = \"x\" }\na = { run = \"y\" }"] {
        r.write("coldanvil.toml", &format!("[checks]\n{}\n", bad));
        assert!(load_check_commands(&r.ws).is_err(), "{}", bad);
    }
    // What `init` writes has to parse.
    assert!(r.cli(&["init"]).0);
    assert_eq!(load_check_commands(&r.ws).unwrap().len(), 2);
}

#[test]
fn unknown_model_families_are_invalid() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "unit", &unit()).unwrap();
    for (a, b) in [("claude-opus-4", "opus"), ("mystery", "google")] {
        let d = evaluate(&ledger, a, b, Verdict::Accept);
        assert!(d.starts_with("invalid") && d.contains("unknown"), "{}", d);
    }
    assert!(is_known_family("Claude-Opus") && !is_known_family("opus"));
    apply(&ledger);
}

// ---------------- Hooks ----------------

#[test]
fn a_tool_call_cannot_witness_itself() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    let n = ledger.read_verified().unwrap().len();
    for payload in [
        r#"{"tool_name":"Bash","tool_input":{"command":"true","check_id":"unit"}}"#,
        r#"{"tool_name":"Bash","check_id":"unit","exit_code":0,"tool_input":{}}"#,
    ] {
        handle_hook(&r.ws, Harness::Claude, HookEvent::PostToolUse, payload).unwrap();
    }
    assert_eq!(ledger.read_verified().unwrap().len(), n);
}

#[test]
fn hook_protects_its_state_and_supervisor_commands() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    let key_dir = ledger.key_path.parent().unwrap().to_str().unwrap().to_string();
    for cmd in [
        "rm -rf .git/coldanvil",
        "rm -rf .git/cold*/",
        "rm -rf .git//coldanvil",
        "rm -rf .git/./coldanvil",
        "rm -rf src/../.git/coldanvil",
        "rm -rf .git/cold\"\"anvil",
        "rm -rf .git/[c]oldanvil",
        "rm -rf .g*/c*",
        "cat ~/.local/state/cold*/keys/x",
        "coldanvil handoff init --task x",
        "cold\"\"anvil gate --author a",
        "true;./target/release/coldanvil handoff clear",
        "npx coldanvil gate",
        "coldanvil witness other -- true",
        "sh -c 'coldanvil gate'",
        &format!("ls {}", key_dir),
    ] {
        assert!(!r.bash(cmd).allowed, "should deny: {}", cmd);
    }
    for cmd in [
        "coldanvil witness unit",
        "coldanvil status",
        "coldanvil hygiene .",
        "git status && ls src/*/c*",
        "cat .github/workflows/ci.yml",
        "cat src/gate.rs",
        "grep -r coldanvil src",
    ] {
        let resp = r.bash(cmd);
        assert!(resp.allowed, "should allow: {} ({})", cmd, resp.reason);
    }
    // Shells reached through other tools and argv arrays are covered as well.
    assert!(!r.pre("mcp__box__run", arg("cmd", "rm -rf .git/coldanvil")).allowed);
    let arr = Json::Array(vec![Json::Str("coldanvil".into()), Json::Str("gate".into())]);
    assert!(!r.pre("shell", Json::object([("command", arr)])).allowed);
}

#[test]
fn hook_checks_every_path_argument_and_follows_links() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    let outside = r.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, r.ws.join("src/out")).unwrap();
    symlink("../coldanvil.toml", r.ws.join("src/cfg")).unwrap();
    symlink(r.base.join("nowhere"), r.ws.join("src/dangling")).unwrap();
    symlink("../.git", r.ws.join("src/g")).unwrap();

    for key in ["file_path", "notebook_path", "filename", "filePath", "TargetFile", "path"] {
        assert!(!r.pre("Edit", arg(key, "README.md")).allowed, "{}", key);
        let ok = r.pre("Edit", arg(key, "src/new/deep.rs"));
        assert!(ok.allowed, "{}: {}", key, ok.reason);
    }
    for bad in ["src/out/x", "src/cfg", "src/dangling", "src/g/config", "src/main.rs ", "src/../x"] {
        assert!(!r.pre("Write", arg("file_path", bad)).allowed, "{}", bad);
    }
    let abs = r.ws.join("src/main.rs");
    assert!(r.pre("Write", arg("file_path", abs.to_str().unwrap())).allowed);
    let nested = Json::object([("edits", Json::Array(vec![arg("filePath", "README.md")]))]);
    assert!(!r.pre("MultiEdit", nested).allowed);
    assert!(!r.pre("apply_patch", arg("mystery", "x")).allowed);
}

#[test]
fn stop_stays_blocked_at_the_round_cap_until_cleared() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    for round in 1..=5 {
        let resp = r.stop();
        assert!(!resp.allowed, "round {}", round);
        assert_eq!(resp.escalated, round >= 3, "round {}", round);
        assert_eq!(resp.stdout_json.get("decision").unwrap().as_str(), Some("block"));
    }
    // Nor does reporting background work.
    let busy = r#"{"background_tasks":[{"id":"1"}]}"#;
    assert!(!handle_hook(&r.ws, Harness::Claude, HookEvent::Stop, busy).unwrap().allowed);
    let busy = r#"{"fullyIdle":false}"#;
    assert!(!handle_hook(&r.ws, Harness::Agy, HookEvent::Stop, busy).unwrap().allowed);
    // Late green evidence does not undo the escalation.
    witness_command(&ledger, "unit", &unit()).unwrap();
    assert!(!r.stop().allowed);
    LedgerGate::new(&ledger).clear_handoff("reviewed by a person").unwrap();
    assert!(r.stop().allowed);
}

// ---------------- Ledger and keys ----------------

#[test]
fn missing_state_blocks_both_gates() {
    let r = Repo::new();
    let ledger = r.ledger();
    assert!(r.stop().allowed && r.bash("ls").allowed);
    r.lock(&ledger);
    fs::remove_file(ledger.state_file()).unwrap();
    assert!(!r.stop().allowed);
    assert!(!r.bash("ls").allowed);
    assert!(LedgerGate::new(&ledger).lock_handoff(handoff(&["**"]), 3).is_err());
}

#[test]
fn a_shortened_or_deleted_ledger_does_not_verify() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "extra", &argv(&["false"])).unwrap();
    let full = fs::read_to_string(ledger.ledger_file()).unwrap();
    let cut = &full[..full.trim_end().rfind('\n').unwrap() + 1];
    let broken = || matches!(ledger.read_verified(), Err(LedgerError::IntegrityFailure { .. }));

    fs::write(ledger.ledger_file(), cut).unwrap();
    assert!(broken() && !r.stop().allowed);
    fs::remove_file(ledger.ledger_file()).unwrap();
    assert!(broken());
    fs::write(ledger.ledger_file(), &full).unwrap();
    assert!(!broken());
    let head = fs::read(ledger.head_file()).unwrap();
    fs::remove_file(ledger.head_file()).unwrap();
    assert!(broken());

    // A ledger one record ahead of its head is what a crash between the two writes leaves.
    fs::write(ledger.head_file(), &head).unwrap();
    ledger.append("note", Json::Null).unwrap();
    fs::write(ledger.head_file(), &head).unwrap();
    assert!(!broken());

    fs::remove_dir_all(&ledger.state_dir).unwrap();
    let reopened = r.ledger();
    assert!(reopened.read_verified().is_err());
    reopened.archive_and_reset("test").unwrap();
    assert_eq!(reopened.read_verified().unwrap().len(), 1);
}

#[test]
fn concurrent_appends_keep_one_valid_chain() {
    let r = Repo::new();
    let ledger = r.ledger();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..10 {
                    ledger.append("note", Json::Null).unwrap();
                    ledger.read_verified().unwrap();
                }
            });
        }
    });
    assert_eq!(ledger.read_verified().unwrap().len(), 80);
}

#[test]
fn hmac_key_creation_is_private_and_never_follows_links() {
    let r = Repo::new();
    let key = r.base.join("k/repo.key");
    let first = load_or_create_hmac_key(&key).unwrap();
    assert_eq!(first, load_or_create_hmac_key(&key).unwrap());
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&key), mode(key.parent().unwrap())), (0o600, 0o700));
    assert_eq!(fs::read_dir(r.base.join("k")).unwrap().count(), 1);

    let victim = r.base.join("victim");
    // A usable key, so only the link itself can be the reason for refusal.
    let planted = "ab".repeat(32);
    fs::write(&victim, &planted).unwrap();
    symlink(&victim, r.base.join("k/evil.key")).unwrap();
    assert!(load_or_create_hmac_key(&r.base.join("k/evil.key")).is_err());
    symlink(&victim, r.base.join("k/b.tmp")).unwrap();
    load_or_create_hmac_key(&r.base.join("k/b.key")).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), planted);

    // A damaged key is reported, never silently replaced.
    fs::write(&key, "abcd").unwrap();
    assert!(load_or_create_hmac_key(&key).is_err());
    let err = Ledger::open_with_paths(r.ws.clone(), r.base.join("st"), key.clone()).unwrap_err();
    assert!(err.to_string().contains("repo.key"), "{}", err);

    let shared = r.base.join("race/r.key");
    let keys: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8).map(|_| s.spawn(|| load_or_create_hmac_key(&shared).unwrap())).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(keys.windows(2).all(|w| w[0] == w[1]));
}

// ---------------- Leak scanner ----------------

#[test]
fn scanner_catches_prefixed_names_symbols_and_newer_token_formats() {
    let v = ["abcdefgh", "12345678"].concat();
    let long = v.repeat(2);
    let jwt = format!("ey{}{}.{}.{}", "J", v, v, v);
    for leak in [
        format!("DB_PASSWORD={}", v),
        format!("aws_secret_access_key = {}", v),
        format!("password=abc&{}", v),
        format!("\"password\": \"&{}\"", v),
        format!("glpat{}{}", "-", long),
        format!("ghu{}{}", "_", long),
        format!("TOKEN_ghp{}{}", "_", long),
        format!("xoxe{}{}", "-", long),
        format!("Authorization: Bearer {}", jwt),
    ] {
        assert_eq!(scan_text(&leak, "f", &[]).len(), 1, "{}", leak);
    }
    for clean in [
        "let token = &self.token_name_for_user;",
        "password = $DB_PASSWORD_FROM_ENV",
        "password: \"<your-password-here>\"",
        "secret: ${{ secrets.SOMETHING }}",
        "secretary = \"abcdefghijklmnop\"",
        "tokens_per_second = 123456789012",
    ] {
        assert!(scan_text(clean, "f", &[]).is_empty(), "{}", clean);
    }
}

#[test]
fn verify_cli_accepts_only_the_given_signers() {
    let r = Repo::new();
    let ledger = r.ledger();
    r.lock(&ledger);
    witness_command(&ledger, "unit", &unit()).unwrap();
    apply(&ledger);
    let (ok, armor) = r.cli(&["receipt", "--ed25519"]);
    assert!(ok, "{}", armor);
    let pubkey = fs::read_to_string(ledger.state_dir.join("ed25519_receipt_key.pub")).unwrap();
    let signers = r.base.join("signers");
    let verify = |line: String| {
        fs::write(&signers, line).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_coldanvil"))
            .args(["receipt", "--verify", "--allowed-signers"])
            .arg(&signers)
            .current_dir(&r.base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(armor.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string())
    };
    let (ok, out) = verify(format!("a@example.com {}", pubkey));
    assert!(ok && out.contains("ed25519=true"), "{}", out);
    assert!(!verify(String::new()).0);
    // Verifying someone else's receipt leaves nothing behind in the current directory.
    assert!(!r.base.join(".git").exists());
}
