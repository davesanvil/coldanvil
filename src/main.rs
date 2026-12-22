#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use coldanvil::brand::{cli_name, VERSION};
use coldanvil::demo::run_live_demo;
use coldanvil::freeze::{diff_snapshots, freeze_in_memory, freeze_workspace};
use coldanvil::gate::{
    gate, CheckGateStatus, CheckResult, Contributor, Finding, GateInput, Handoff, LedgerGate,
    Review, Severity, Verdict, MAX_ROUNDS,
};
use coldanvil::hook::{handle_hook, Harness, HookEvent};
use coldanvil::hygiene::{load_denylist, scan_repo};
use coldanvil::json::Json;
use coldanvil::ledger::{atomic_write_bytes, Ledger};
use coldanvil::receipt::{
    issue_receipt, receipt_from_ledger, verify_receipt_with_signers,
};
use coldanvil::tx::{Change, Executor, KvTarget};
use coldanvil::witness::{
    bound_argv, load_check_commands, render_report, rollup_from_ledger, witness_command,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {}", err);
            ExitCode::from(2)
        }
    }
}

fn run_cli(args: &[String]) -> Result<u8, String> {
    let bin = cli_name();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help(&bin);
        return Ok(0);
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("{} {}", bin, VERSION);
        return Ok(0);
    }

    match args[0].as_str() {
        "demo" => {
            let no_color = args[1..].iter().any(|a| a == "--no-color")
                || env::var("NO_COLOR").is_ok();
            let (output, _metrics) = run_live_demo(!no_color)?;
            print!("{}", output);
            Ok(0)
        }
        "init" => cmd_init(&bin, &args[1..]),
        "freeze" => cmd_freeze(&args[1..]),
        "handoff" => cmd_handoff(&args[1..]),
        "witness" => cmd_witness(&args[1..]),
        "gate" => cmd_gate(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "hygiene" => cmd_hygiene(&args[1..]),
        "tx" => cmd_tx(&args[1..]),
        "hook" => cmd_hook(&args[1..]),
        "receipt" => cmd_receipt(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{}'; run `{} --help`",
            other, bin
        )),
    }
}

fn print_help(bin: &str) {
    println!(
        "{bin} {ver} — Mechanical execution interlocks & signed receipts for AI coding agents

USAGE:
  {bin} demo [--no-color]                       Run 'The Three Lies' live fault-injection showcase (<100ms)
  {bin} init [--root <dir>]                     Write {bin}.toml + Claude Code, AGY, and Codex hook configs
  {bin} freeze [--scope <globs>] [--json]       Compute O_NOFOLLOW UTF-8 Merkle workspace digest
  {bin} handoff init --task <id> --owner <who> --scope <globs> --require <checks>
  {bin} handoff clear --reason <text>           End the active handoff (interactive terminal only)
  {bin} witness <check_id> [-- <cmd...>]        Execute check first-hand & bind blob to live tree digest
  {bin} gate --author <id> --author-family <f> --reviewer <id> --reviewer-family <f> [--verdict <v>]
  {bin} status [--root <dir>]                   Render ledger integrity, touched paths & evidence rollup
  {bin} hygiene [--denylist <file>] [<root>]    Scan tracked files & HEAD commits for leaks/secrets/IPs
  {bin} tx <apply|reconcile|rollback|status> --id <id> [--write <k=v>] [--ttl <s>]
  {bin} hook <claude|agy|codex> <session-start|pre-tool|post-tool|stop>
  {bin} receipt [--commit <sha>] [--markdown] [--ed25519]
  {bin} receipt --verify [<file>] [--allowed-signers <file>]
  {bin} bench [--iters <n>]                     Benchmark sub-millisecond freeze + gate + hook latency",
        bin = bin,
        ver = VERSION
    );
}

fn parse_root(args: &[String]) -> PathBuf {
    for i in 0..args.len() {
        if args[i] == "--root" && i + 1 < args.len() {
            return PathBuf::from(&args[i + 1]);
        }
    }
    PathBuf::from(".")
}

fn cmd_init(bin: &str, args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let cfg_path = root.join(format!("{}.toml", bin));
    let toml_content = format!(
        "[checks]\nunit = {{ run = \"cargo test\" }}\nhygiene = {{ run = \"{bin} hygiene\" }}\n\n[gate]\nrequired_checks = [\"unit\", \"hygiene\"]\nmax_rounds = 3\n"
    );
    atomic_write_bytes(&cfg_path, toml_content.as_bytes()).map_err(|e| e.to_string())?;

    let claude_hooks = format!(
        r#"{{
  "hooks": {{
    "SessionStart": [{{ "hooks": [{{ "type": "command", "command": "{bin} hook claude session-start" }}] }}],
    "PreToolUse": [{{ "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*", "hooks": [{{ "type": "command", "command": "{bin} hook claude pre-tool", "timeout": 5, "onFailure": "block" }}] }}],
    "Stop": [{{ "hooks": [{{ "type": "command", "command": "{bin} hook claude stop", "timeout": 15 }}] }}]
  }}
}}
"#
    );
    atomic_write_bytes(&root.join(".claude/settings.json"), claude_hooks.as_bytes())
        .map_err(|e| e.to_string())?;

    let agy_hooks = format!(
        r#"{{
  "interlock-session": {{
    "SessionStart": [{{ "type": "command", "command": "{bin} hook agy session-start", "timeout": 5 }}]
  }},
  "interlock-tools": {{
    "PreToolUse": [{{ "matcher": "run_command|write_file|edit_file|replace_file_content|multi_replace_file_content|call_mcp_tool|mcp_.*", "hooks": [{{ "type": "command", "command": "{bin} hook agy pre-tool", "timeout": 5 }}] }}]
  }},
  "interlock-stop": {{
    "Stop": [{{ "type": "command", "command": "{bin} hook agy stop", "timeout": 15 }}]
  }}
}}
"#
    );
    atomic_write_bytes(&root.join(".agents/hooks.json"), agy_hooks.as_bytes())
        .map_err(|e| e.to_string())?;

    let codex_hooks = format!(
        r#"[[hooks.PreToolUse]]
matcher = "^(Bash|apply_patch|mcp__.*)$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "{bin} hook codex pre-tool"
timeout = 5
onFailure = "block"

[[hooks.Stop]]
[[hooks.Stop.hooks]]
type = "command"
command = "{bin} hook codex stop"
onFailure = "block"
"#
    );
    atomic_write_bytes(&root.join(".codex/config.toml"), codex_hooks.as_bytes())
        .map_err(|e| e.to_string())?;

    println!(
        "Initialized {} in {} (.claude/settings.json, .agents/hooks.json, .codex/config.toml)",
        bin,
        root.display()
    );
    Ok(0)
}

fn cmd_freeze(args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);
    let mut scopes = Vec::new();
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" if i + 1 < args.len() => {
                scopes.extend(
                    args[i + 1]
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--root" => i += 2,
            _ => i += 1,
        }
    }
    let started = Instant::now();
    let snap = freeze_workspace(&root, &scopes).map_err(|e| e.to_string())?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!("{}", snap.to_json().to_pretty_string());
    } else {
        println!(
            "{} ({} entries, {:.2}ms)",
            snap.digest,
            snap.entries.len(),
            elapsed_ms
        );
    }
    Ok(0)
}

fn cmd_handoff(args: &[String]) -> Result<u8, String> {
    match args.first().map(|s| s.as_str()) {
        Some("init") => {}
        Some("clear") => return cmd_handoff_clear(&args[1..]),
        _ => return Err("usage: handoff init --task <id> --owner <owner> --scope <globs> --require <checks> | handoff clear --reason <text>".to_string()),
    }
    let root = parse_root(&args[1..]);
    let mut task_id = String::new();
    let mut owner = String::new();
    let mut objective = "Complete locked handoff task".to_string();
    let mut acceptance = vec!["all required checks pass on frozen tree".to_string()];
    let mut write_scope = Vec::new();
    let mut required_checks = Vec::new();
    let mut contributors = Vec::new();
    let mut return_to = "lead".to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--task" if i + 1 < args.len() => {
                task_id = args[i + 1].clone();
                i += 2;
            }
            "--owner" if i + 1 < args.len() => {
                owner = args[i + 1].clone();
                i += 2;
            }
            "--objective" if i + 1 < args.len() => {
                objective = args[i + 1].clone();
                i += 2;
            }
            "--accept" if i + 1 < args.len() => {
                acceptance = vec![args[i + 1].clone()];
                i += 2;
            }
            "--scope" if i + 1 < args.len() => {
                write_scope.extend(
                    args[i + 1]
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
                i += 2;
            }
            "--require" if i + 1 < args.len() => {
                required_checks.extend(
                    args[i + 1]
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
                i += 2;
            }
            "--contributor" if i + 1 < args.len() => {
                contributors.push(Contributor::parse_spec(&args[i + 1]));
                i += 2;
            }
            "--return-to" if i + 1 < args.len() => {
                return_to = args[i + 1].clone();
                i += 2;
            }
            "--root" => i += 2,
            _ => i += 1,
        }
    }

    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let commands = load_check_commands(&ledger.workspace_root)?;
    let unbound: Vec<&String> = required_checks
        .iter()
        .filter(|id| !commands.contains_key(*id))
        .collect();
    if !unbound.is_empty() {
        return Err(format!(
            "no command configured for {:?}: add `id = {{ run = \"command\" }}` under [checks] in {}.toml",
            unbound,
            cli_name()
        ));
    }
    let gate_ctrl = LedgerGate::new(&ledger);
    let st = gate_ctrl
        .lock_handoff(
            Handoff {
                task_id,
                owner,
                contributors,
                objective,
                acceptance,
                write_scope,
                required_checks,
                return_to,
            },
            MAX_ROUNDS,
        )
        .map_err(|e| e.to_string())?;
    println!(
        "Locked handoff '{}' @ base {}",
        st.handoff.task_id, st.base_digest
    );
    Ok(0)
}

/// Asks a person at a terminal to retype `expected`. An agent's piped shell cannot answer.
fn confirm_at_terminal(what: &str, expected: &str) -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("this needs a person at an interactive terminal".to_string());
    }
    eprintln!("{}\nType {:?} to confirm:", what, expected);
    let mut typed = String::new();
    io::stdin().read_line(&mut typed).map_err(|e| e.to_string())?;
    if typed.trim() != expected {
        return Err("not confirmed; nothing changed".to_string());
    }
    Ok(())
}

fn cmd_handoff_clear(args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);
    let reason = args
        .windows(2)
        .find(|w| w[0] == "--reason")
        .map(|w| w[1].trim())
        .filter(|r| !r.is_empty())
        .ok_or("usage: handoff clear --reason <text> [--root <dir>]")?;
    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    if let Err(e) = ledger.read_verified() {
        confirm_at_terminal(
            &format!("The ledger does not verify: {}\nIt will be archived and a new one started.", e),
            "reset",
        )?;
        let archive = ledger.archive_and_reset(reason).map_err(|e| e.to_string())?;
        println!("Archived the old ledger to {}", archive.display());
        return Ok(0);
    }
    let gate_ctrl = LedgerGate::new(&ledger);
    let task = match gate_ctrl.load_state() {
        Ok(Some(st)) => st.handoff.task_id,
        Ok(None) => return Err("no active handoff".to_string()),
        Err(e) => {
            eprintln!("warning: {}", e);
            "clear".to_string()
        }
    };
    confirm_at_terminal("This ends the active handoff without a passing gate.", &task)?;
    gate_ctrl.clear_handoff(reason).map_err(|e| e.to_string())?;
    println!("Cleared handoff '{}'", task);
    Ok(0)
}

fn cmd_witness(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("usage: witness <check_id> [--root <dir>] [-- <cmd...>]".to_string());
    }
    let check_id = &args[0];
    let sep = args.iter().position(|a| a == "--");
    let root = parse_root(&args[1..sep.unwrap_or(args.len())]);
    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let cmd_argv = match sep {
        Some(i) => args[i + 1..].to_vec(),
        None => {
            let commands = match LedgerGate::new(&ledger).load_state().map_err(|e| e.to_string())? {
                Some(st) => st.check_commands,
                None => load_check_commands(&ledger.workspace_root)?,
            };
            let run = commands
                .get(check_id)
                .ok_or_else(|| format!("no command configured for '{}'; pass one after `--`", check_id))?;
            bound_argv(run)
        }
    };
    let out = witness_command(&ledger, check_id, &cmd_argv).map_err(|e| e.to_string())?;
    let badge = if out.exit_code == 0 { "PASS" } else { "FAIL" };
    println!(
        "[{}] check={} exit={} tree={} evidence={} ({}ms)",
        badge,
        out.check_id,
        out.exit_code,
        &out.tree_digest[..19],
        &out.output_sha256[..19],
        out.duration_ms
    );
    Ok(if out.exit_code == 0 { 0 } else { 1 })
}

fn cmd_gate(args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);
    let mut author = String::new();
    let mut author_family = String::new();
    let mut reviewer = String::new();
    let mut reviewer_family = String::new();
    let mut verdict = Verdict::Accept;
    let mut findings = Vec::new();
    let mut uncertainties = Vec::new();
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--author" if i + 1 < args.len() => {
                author = args[i + 1].clone();
                i += 2;
            }
            "--author-family" if i + 1 < args.len() => {
                author_family = args[i + 1].clone();
                i += 2;
            }
            "--reviewer" if i + 1 < args.len() => {
                reviewer = args[i + 1].clone();
                i += 2;
            }
            "--reviewer-family" if i + 1 < args.len() => {
                reviewer_family = args[i + 1].clone();
                i += 2;
            }
            "--verdict" if i + 1 < args.len() => {
                verdict = Verdict::from_str(&args[i + 1])
                    .ok_or_else(|| format!("invalid verdict '{}'", args[i + 1]))?;
                i += 2;
            }
            "--finding" if i + 1 < args.len() => {
                let parts: Vec<&str> = args[i + 1].splitn(3, ':').collect();
                if parts.len() < 2 {
                    return Err("--finding expects <severity>:<issue>[:<fix>]".to_string());
                }
                let sev = Severity::from_str(parts[0])
                    .ok_or_else(|| format!("invalid severity '{}'", parts[0]))?;
                findings.push(Finding {
                    severity: sev,
                    issue: parts[1].to_string(),
                    fix: parts.get(2).copied().unwrap_or("").to_string(),
                });
                i += 2;
            }
            "--uncertain" if i + 1 < args.len() => {
                uncertainties.push(args[i + 1].clone());
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--root" => i += 2,
            _ => i += 1,
        }
    }

    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let snap = freeze_workspace(&ledger.workspace_root, &[]).map_err(|e| e.to_string())?;
    let gate_ctrl = LedgerGate::new(&ledger);
    let (decision, _st) = gate_ctrl
        .evaluate_live(
            &author,
            &author_family,
            Review {
                reviewer,
                reviewer_family,
                reviewed_digest: snap.digest,
                verdict,
                findings,
                uncertainties,
            },
        )
        .map_err(|e| e.to_string())?;

    if json_out {
        println!("{}", decision.to_json().to_pretty_string());
    } else {
        println!("decision: {}", decision.kind_str());
        for r in decision.reasons() {
            println!("  - {}", r);
        }
    }
    Ok(if decision.kind_str() == "apply" { 0 } else { 1 })
}

fn cmd_status(args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);
    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let records = ledger.read_verified().map_err(|e| e.to_string())?;
    let snap = freeze_workspace(&ledger.workspace_root, &[]).map_err(|e| e.to_string())?;
    println!(
        "ledger: VERIFIED ({} signed records, head {})",
        records.len(),
        &ledger.head_hash().map_err(|e| e.to_string())?[..19]
    );
    println!("live_tree: {}", snap.digest);

    let gate_ctrl = LedgerGate::new(&ledger);
    if let Some(st) = gate_ctrl.load_state().map_err(|e| e.to_string())? {
        let base_snap = ledger
            .load_snapshot(&st.base_digest)
            .map_err(|e| e.to_string())?;
        let diff = diff_snapshots(&base_snap, &snap);
        println!(
            "task: {} (owner={}, round={}/{}, sticky_reviewer={:?})",
            st.handoff.task_id, st.handoff.owner, st.round, st.max_rounds, st.sticky_reviewer
        );
        println!("touched_paths: {:?}", diff.touched_paths());
        let report = rollup_from_ledger(&ledger, &st.handoff.required_checks, &snap.digest)
            .map_err(|e| e.to_string())?;
        println!("{}", render_report(&report));
    }
    Ok(0)
}

fn cmd_hygiene(args: &[String]) -> Result<u8, String> {
    let mut denylist_path: Option<PathBuf> = None;
    let mut root = PathBuf::from(".");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--denylist" if i + 1 < args.len() => {
                denylist_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            arg if !arg.starts_with('-') => {
                root = PathBuf::from(arg);
                i += 1;
            }
            _ => i += 1,
        }
    }
    let deny = match denylist_path {
        Some(ref p) => load_denylist(p).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let findings = scan_repo(&root, &deny)?;
    for f in &findings {
        println!("{}", f);
    }
    println!("{} finding(s)", findings.len());
    Ok(if findings.is_empty() { 0 } else { 1 })
}

fn cmd_tx(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("usage: tx <apply|reconcile|rollback|status> --id <change_id> ...".to_string());
    }
    let action = args[0].as_str();
    let root = parse_root(&args[1..]);
    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let mut change_id = String::new();
    let mut writes: Vec<(String, String)> = Vec::new();
    let mut ttl = 300.0f64;
    let mut target_file = ledger.state_dir.join("tx_target_store.json");
    let mut hang_after_write = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--id" if i + 1 < args.len() => {
                change_id = args[i + 1].clone();
                i += 2;
            }
            "--write" if i + 1 < args.len() => {
                let (k, v) = args[i + 1]
                    .split_once('=')
                    .ok_or("--write expects KEY=VALUE")?;
                writes.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                ttl = args[i + 1].parse::<f64>().map_err(|e| e.to_string())?;
                i += 2;
            }
            "--target-file" if i + 1 < args.len() => {
                target_file = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--hang-after-write" => {
                hang_after_write = true;
                i += 1;
            }
            "--root" => i += 2,
            _ => i += 1,
        }
    }

    let mut target = KvTarget::open_file(&target_file)?;
    target.hang_after_write = hang_after_write;
    let mut ex =
        Executor::open_durable(target, &ledger.tx_journal_file()).map_err(|e| e.to_string())?;
    let now = (coldanvil::ledger::now_epoch_ms() as f64) / 1000.0;

    if action == "status" {
        println!("change={} state={}", change_id, ex.state(&change_id));
        return Ok(0);
    }
    let st = match action {
        "apply" => {
            if writes.is_empty() {
                writes.push(("default_key".to_string(), "1".to_string()));
            }
            let ch = Change::for_target(&ex.target, &change_id, writes, ttl, now);
            ex.apply(&ch, now)
        }
        "reconcile" => ex.reconcile_by_id(&change_id, now),
        "rollback" => ex.rollback_by_id(&change_id, now),
        other => return Err(format!("unknown tx subcommand '{}'", other)),
    }
    .map_err(|e| e.to_string())?;
    println!("change={} state={}", change_id, st);
    Ok(0)
}

fn cmd_hook(args: &[String]) -> Result<u8, String> {
    if args.len() < 2 {
        return Err(
            "usage: hook <claude|agy|codex> <session-start|pre-tool|post-tool|stop>".to_string(),
        );
    }
    let harness = Harness::from_str(&args[0])
        .ok_or_else(|| format!("unknown harness '{}'", args[0]))?;
    let event =
        HookEvent::from_str(&args[1]).ok_or_else(|| format!("unknown hook event '{}'", args[1]))?;
    let root = parse_root(&args[2..]);
    let mut stdin_buf = String::new();
    io::stdin()
        .read_to_string(&mut stdin_buf)
        .map_err(|e| e.to_string())?;

    let resp = handle_hook(&root, harness, event, &stdin_buf).map_err(|e| e.to_string())?;
    println!("{}", resp.stdout_json.to_canonical_string());
    Ok(0)
}

fn cmd_receipt(args: &[String]) -> Result<u8, String> {
    let root = parse_root(args);

    if let Some(v_pos) = args.iter().position(|a| a == "--verify") {
        let text = if let Some(path_arg) = args.get(v_pos + 1).filter(|s| !s.starts_with('-')) {
            fs::read_to_string(Path::new(path_arg)).map_err(|e| e.to_string())?
        } else {
            let mut s = String::new();
            io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
            s
        };
        // With an allowed-signers file the reader need not own the repository or its HMAC key.
        let verified = match args.iter().position(|a| a == "--allowed-signers") {
            Some(i) => {
                let signers = args.get(i + 1).ok_or("--allowed-signers expects a file")?;
                verify_receipt_with_signers(&text, None, Some(Path::new(signers)))
            }
            None => {
                let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
                verify_receipt_with_signers(&text, Some(ledger.hmac_key()), None)
            }
        }
        .map_err(|e| e.to_string())?;
        println!(
            "RECEIPT VERIFIED: digest={} hmac={} ed25519={}",
            verified.payload_digest, verified.hmac_verified, verified.ed25519_verified
        );
        return Ok(0);
    }

    let ledger = Ledger::open(&root).map_err(|e| e.to_string())?;
    let markdown = args.iter().any(|a| a == "--markdown");
    let use_ed25519 = args.iter().any(|a| a == "--ed25519");
    let commit_sha = args
        .windows(2)
        .find(|w| w[0] == "--commit")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "HEAD".to_string());

    let input = receipt_from_ledger(&ledger, &commit_sha)?;
    let ed_dir = if use_ed25519 {
        Some(ledger.state_dir.as_path())
    } else {
        None
    };
    let issued = issue_receipt(
        &input,
        ledger.hmac_key(),
        ed_dir,
    )
    .map_err(|e| e.to_string())?;

    if markdown {
        println!("{}", issued.markdown_card);
    } else {
        println!("{}", issued.armor_block);
    }
    Ok(0)
}

fn cmd_bench(args: &[String]) -> Result<u8, String> {
    let iters: usize = args
        .windows(2)
        .find(|w| w[0] == "--iters")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(500);

    let mut samples_us = Vec::with_capacity(iters);
    let handoff = Handoff {
        task_id: "bench-task".to_string(),
        owner: "claude-opus".to_string(),
        contributors: vec![Contributor::with_family("helper", "xai")],
        objective: "Benchmark gate evaluation latency".to_string(),
        acceptance: vec!["sub-5ms gate".to_string()],
        write_scope: vec!["src/**".to_string()],
        required_checks: vec!["unit".to_string(), "hygiene".to_string()],
        return_to: "lead".to_string(),
    };

    for idx in 0..iters {
        let t0 = Instant::now();
        let snap = freeze_in_memory([
            ("src/router.rs", format!("pub const V: usize = {};\n", idx).into_bytes()),
            ("src/auth.rs", b"pub fn verify() -> bool { true }\n".to_vec()),
        ])
        .map_err(|e| e.to_string())?;

        let input = GateInput {
            handoff: handoff.clone(),
            candidate: coldanvil::gate::Candidate {
                task_id: "bench-task".to_string(),
                digest: snap.digest.clone(),
                author: "Claude-Opus".to_string(),
                author_family: "anthropic/claude-opus-4-6".to_string(),
                touched_paths: vec!["src/router.rs".to_string(), "src/auth.rs".to_string()],
            },
            checks: vec![
                CheckResult {
                    check_id: "unit".to_string(),
                    digest: snap.digest.clone(),
                    status: CheckGateStatus::Pass,
                },
                CheckResult {
                    check_id: "hygiene".to_string(),
                    digest: snap.digest.clone(),
                    status: CheckGateStatus::Pass,
                },
            ],
            review: Review {
                reviewer: "gemini-reviewer".to_string(),
                reviewer_family: "gemini-4-neon".to_string(),
                reviewed_digest: snap.digest,
                verdict: Verdict::Accept,
                findings: vec![],
                uncertainties: vec![],
            },
            round: 1,
            previous_reviewer: None,
        };
        let d = gate(&input, MAX_ROUNDS).map_err(|e| e.to_string())?;
        assert_eq!(d.kind_str(), "apply");
        let _ = Json::parse(r#"{"tool_name":"Edit","tool_input":{"file_path":"src/router.rs"}}"#)
            .map_err(|e| e.to_string())?;
        samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }

    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean_us: f64 = samples_us.iter().sum::<f64>() / (iters as f64);
    let p50_us = samples_us[iters / 2];
    let p99_us = samples_us[(iters * 99) / 100];

    println!(
        "Benchmark ({} iterations of freeze + scope-glob + gate + JSON hook parse):",
        iters
    );
    println!(
        "  mean = {:.2} µs ({:.4} ms) | p50 = {:.2} µs | p99 = {:.2} µs  [target: <5,000 µs]",
        mean_us,
        mean_us / 1000.0,
        p50_us,
        p99_us
    );
    Ok(0)
}
