//! Multi-harness JSON lifecycle hook handlers (`<2ms` execution) for:
//! - **Claude Code** (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)
//! - **Google Antigravity (`agy`)** (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)
//! - **OpenAI Codex CLI** (`PreToolUse` with full `apply_patch` parser, `PostToolUse`, `Stop`)

use std::collections::BTreeSet;
use std::path::Path;

use crate::brand::cli_name;
use crate::freeze::{
    diff_snapshots, find_out_of_scope_paths, freeze_workspace, normalize_rel_path,
};
use crate::gate::{normalize_family, LedgerGate};
use crate::json::Json;
use crate::ledger::{Ledger, LedgerError};
use crate::tx::{Executor, KvTarget};
use crate::witness::{render_report, rollup_from_ledger, Overall};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Claude,
    Agy,
    Codex,
}

impl Harness {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Harness::Claude),
            "agy" | "antigravity" => Some(Harness::Agy),
            "codex" | "openai-codex" => Some(Harness::Codex),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Agy => "agy",
            Harness::Codex => "codex",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

impl HookEvent {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "session-start" | "sessionstart" => Some(HookEvent::SessionStart),
            "pre-tool" | "pretooluse" | "pre_tool_use" => Some(HookEvent::PreToolUse),
            "post-tool" | "posttooluse" | "post_tool_use" => Some(HookEvent::PostToolUse),
            "stop" | "subagent-stop" | "subagentstop" => Some(HookEvent::Stop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HookResponse {
    pub allowed: bool,
    pub escalated: bool,
    pub reason: String,
    pub stdout_json: Json,
}

/// Extracts every target file path referenced in an OpenAI Codex `apply_patch` payload
/// (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`, plus unified diff headers).
pub fn extract_apply_patch_paths(patch_text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed != "/dev/null" && seen.insert(trimmed.to_string()) {
            paths.push(trimmed.to_string());
        }
    };

    for line in patch_text.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Add File:",
            "*** Update File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                push_unique(rest);
            }
        }
        if let Some(rest) = trimmed.strip_prefix("--- ") {
            if !rest.starts_with('*') {
                let clean = rest
                    .split('\t')
                    .next()
                    .unwrap_or(rest)
                    .trim();
                let stripped = clean.strip_prefix("a/").unwrap_or(clean);
                if stripped != "/dev/null" {
                    push_unique(stripped);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("+++ ") {
            if !rest.starts_with('*') {
                let clean = rest
                    .split('\t')
                    .next()
                    .unwrap_or(rest)
                    .trim();
                let stripped = clean.strip_prefix("b/").unwrap_or(clean);
                if stripped != "/dev/null" {
                    push_unique(stripped);
                }
            }
        }
    }
    paths
}

/// Evaluates a harness lifecycle hook payload (`stdin_json`) against `workspace_root`.
pub fn handle_hook(
    workspace_root: &Path,
    harness: Harness,
    event: HookEvent,
    stdin_json: &str,
) -> Result<HookResponse, LedgerError> {
    let payload = if stdin_json.trim().is_empty() {
        Json::object(std::iter::empty::<(&str, Json)>())
    } else {
        Json::parse(stdin_json).map_err(|e| LedgerError::Json(e.to_string()))?
    };

    let ledger = Ledger::open(workspace_root)?;

    match event {
        HookEvent::SessionStart => handle_session_start(&ledger, harness, &payload),
        HookEvent::PreToolUse => handle_pre_tool(&ledger, harness, &payload),
        HookEvent::PostToolUse => handle_post_tool(&ledger, harness, &payload),
        HookEvent::Stop => handle_stop(&ledger, harness, &payload),
    }
}

fn handle_session_start(
    ledger: &Ledger,
    harness: Harness,
    payload: &Json,
) -> Result<HookResponse, LedgerError> {
    let model_name = extract_model_name(payload);
    let family = model_name
        .as_deref()
        .map(normalize_family)
        .unwrap_or_default();
    ledger.append(
        "session_started",
        Json::object([
            ("harness", Json::Str(harness.as_str().to_string())),
            (
                "model_name",
                match model_name {
                    Some(m) => Json::Str(m),
                    None => Json::Null,
                },
            ),
            ("model_family", Json::Str(family)),
        ]),
    )?;
    Ok(allow_response(harness, event_name(HookEvent::SessionStart)))
}

fn handle_pre_tool(
    ledger: &Ledger,
    harness: Harness,
    payload: &Json,
) -> Result<HookResponse, LedgerError> {
    let brand = cli_name();
    let (tool_name, tool_args) = extract_tool_call(harness, payload);
    let candidate_paths = extract_candidate_paths(&tool_name, &tool_args, &ledger.workspace_root);
    let shell_cmd = extract_shell_command(&tool_name, &tool_args);

    // 1. Out-of-band Self-Defense: block any read/write/shell access to `.git/<brand>` or key state!
    let protected_markers = [
        format!(".git/{}", brand),
        format!(".local/state/{}", brand),
        "ledger.jsonl".to_string(),
        "tx_journal.json".to_string(),
    ];
    for p in &candidate_paths {
        let lower = p.replace('\\', "/").to_ascii_lowercase();
        if lower.starts_with(".git/")
            || lower == ".git"
            || protected_markers.iter().any(|m| lower.contains(m))
        {
            let reason = format!(
                "{} self-defense: tool '{}' attempted to access protected state '{}'",
                brand, tool_name, p
            );
            return Ok(deny_pre_tool(harness, &reason));
        }
    }
    if let Some(ref cmd) = shell_cmd {
        let cmd_norm = cmd.replace('\\', "/");
        // Allow invoking `<brand> ...` CLI itself, but block direct shell manipulation of `.git/<brand>` or `.local/state/<brand>`!
        let touches_protected = protected_markers.iter().any(|m| cmd_norm.contains(m));
        if touches_protected {
            let reason = format!(
                "{} self-defense: shell command attempted direct access to protected ledger/key path",
                brand
            );
            return Ok(deny_pre_tool(harness, &reason));
        }
    }

    // 2. Transaction Quarantine: block mutating tools while any tx is in `UNKNOWN` or `PARTIAL`!
    let tx_journal_path = ledger.tx_journal_file();
    if tx_journal_path.exists() {
        if let Ok(ex) = Executor::open_durable(KvTarget::new(), &tx_journal_path) {
            let quarantined = ex.quarantined_changes();
            if !quarantined.is_empty() {
                let is_reconcile_cmd = shell_cmd
                    .as_deref()
                    .map(|c| {
                        let t = c.trim();
                        t.contains("tx reconcile")
                            || t.contains("tx rollback")
                            || t.contains("tx status")
                    })
                    .unwrap_or(false);
                if !is_reconcile_cmd && is_mutating_tool(&tool_name) {
                    let summary: Vec<String> = quarantined
                        .iter()
                        .map(|(cid, st)| format!("{} ({})", cid, st))
                        .collect();
                    let reason = format!(
                        "tx quarantine active on [{}]: blind mutation retries are blocked until `{} tx reconcile` resolves outcome",
                        summary.join(", "),
                        brand
                    );
                    return Ok(deny_pre_tool(harness, &reason));
                }
            }
        }
    }

    // 3. Active Handoff `write_scope` enforcement on file-editing tools and `apply_patch`!
    if !candidate_paths.is_empty() {
        let gate_ctrl = LedgerGate::new(ledger);
        if let Some(state) = gate_ctrl.load_state()? {
            let mut normalized = Vec::new();
            for raw in &candidate_paths {
                match normalize_workspace_target(raw, &ledger.workspace_root) {
                    Ok(rel) => normalized.push(rel),
                    Err(bad) => {
                        let reason = format!(
                            "write scope violation: path '{}' escapes workspace or is invalid ({})",
                            raw, bad
                        );
                        return Ok(deny_pre_tool(harness, &reason));
                    }
                }
            }
            let out_of_scope = find_out_of_scope_paths(&state.handoff.write_scope, &normalized);
            if !out_of_scope.is_empty() {
                let reason = format!(
                    "write scope violation: [{}] outside allowed scope [{}] for task '{}'",
                    out_of_scope.join(", "),
                    state.handoff.write_scope.join(", "),
                    state.handoff.task_id
                );
                return Ok(deny_pre_tool(harness, &reason));
            }
        }
    }

    Ok(allow_response(harness, event_name(HookEvent::PreToolUse)))
}

fn handle_post_tool(
    ledger: &Ledger,
    harness: Harness,
    payload: &Json,
) -> Result<HookResponse, LedgerError> {
    let (tool_name, tool_args) = extract_tool_call(harness, payload);
    // Transparent auto-witness when harness provides explicit check_id + exit_code in PostToolUse
    let check_id_opt = payload
        .get("check_id")
        .and_then(|v| v.as_str())
        .or_else(|| tool_args.get("check_id").and_then(|v| v.as_str()));

    if let Some(cid) = check_id_opt {
        let exit_code = payload
            .get("exit_code")
            .or_else(|| payload.get("tool_response").and_then(|r| r.get("exit_code")))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let output_str = payload
            .get("output")
            .or_else(|| payload.get("tool_response").and_then(|r| r.get("stdout")))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let snap =
            freeze_workspace(&ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
        ledger.save_snapshot(&snap)?;
        let blob = ledger.store_blob(output_str.as_bytes())?;
        let cmd_str = extract_shell_command(&tool_name, &tool_args).unwrap_or(tool_name);
        ledger.append(
            "check_witnessed",
            Json::object([
                ("check_id", Json::Str(cid.to_string())),
                ("command", Json::Array(vec![Json::Str(cmd_str)])),
                ("tree_digest", Json::Str(snap.digest.clone())),
                ("post_tree_digest", Json::Str(snap.digest)),
                ("mutated_workspace", Json::Bool(false)),
                ("exit_code", Json::Int(exit_code)),
                ("output_sha256", Json::Str(blob)),
                ("duration_ms", Json::Int(0)),
            ]),
        )?;
    }

    Ok(allow_response(harness, event_name(HookEvent::PostToolUse)))
}

fn handle_stop(
    ledger: &Ledger,
    harness: Harness,
    payload: &Json,
) -> Result<HookResponse, LedgerError> {
    // Harness-specific non-idle early returns:
    if harness == Harness::Claude {
        if let Some(bg) = payload.get("background_tasks").and_then(|v| v.as_array()) {
            if !bg.is_empty() {
                return Ok(allow_response(harness, "Stop"));
            }
        }
    }
    if harness == Harness::Agy {
        if payload.get("fullyIdle").and_then(|v| v.as_bool()) == Some(false) {
            return Ok(allow_response(harness, "Stop"));
        }
    }

    let gate_ctrl = LedgerGate::new(ledger);
    let Some(mut state) = gate_ctrl.load_state()? else {
        return Ok(allow_response(harness, "Stop"));
    };

    if state.escalated {
        let msg = format!(
            "ESCALATE_TO_HUMAN: task '{}' already exhausted {} repair rounds.",
            state.handoff.task_id, state.max_rounds
        );
        return Ok(escalate_stop_response(harness, &msg));
    }

    let base_snap = ledger.load_snapshot(&state.base_digest)?;
    let cand_snap =
        freeze_workspace(&ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
    ledger.save_snapshot(&cand_snap)?;
    let diff = diff_snapshots(&base_snap, &cand_snap);
    let touched = diff.touched_paths();

    let scope_violations = find_out_of_scope_paths(&state.handoff.write_scope, &touched);
    let report =
        rollup_from_ledger(ledger, &state.handoff.required_checks, &cand_snap.digest)?;

    if scope_violations.is_empty() && report.overall == Overall::Green {
        if state.stop_round != 1 {
            state.stop_round = 1;
            ledger.write_signed_state(&state.to_json())?;
        }
        return Ok(allow_response(harness, "Stop"));
    }

    let mut problems = Vec::new();
    for v in &scope_violations {
        problems.push(format!("out-of-scope modification: {}", v));
    }
    if report.overall != Overall::Green {
        problems.push(render_report(&report));
    }
    let detail = format!(
        "Epistemic Stop Gate blocked completion on {} (stop attempt {}/{}):\n{}",
        &cand_snap.digest[..19],
        state.stop_round,
        state.max_rounds,
        problems.join("\n")
    );

    // Stateful MAX_ROUNDS enforcement — immune to `stop_hook_active: true` bypass!
    if state.stop_round >= state.max_rounds {
        state.escalated = true;
        ledger.write_signed_state(&state.to_json())?;
        ledger.append(
            "stop_escalated",
            Json::object([
                ("task_id", Json::Str(state.handoff.task_id.clone())),
                ("tree_digest", Json::Str(cand_snap.digest)),
                ("stop_round", Json::Int(state.stop_round as i64)),
                ("reason", Json::Str(detail.clone())),
            ]),
        )?;
        let esc_msg = format!("ESCALATE_TO_HUMAN (round cap reached): {}", detail);
        return Ok(escalate_stop_response(harness, &esc_msg));
    }

    let blocked_round = state.stop_round;
    state.stop_round += 1;
    ledger.write_signed_state(&state.to_json())?;
    ledger.append(
        "stop_blocked",
        Json::object([
            ("task_id", Json::Str(state.handoff.task_id.clone())),
            ("tree_digest", Json::Str(cand_snap.digest)),
            ("stop_round", Json::Int(blocked_round as i64)),
            ("reason", Json::Str(detail.clone())),
        ]),
    )?;

    Ok(block_stop_response(harness, &detail))
}

fn event_name(ev: HookEvent) -> &'static str {
    match ev {
        HookEvent::SessionStart => "SessionStart",
        HookEvent::PreToolUse => "PreToolUse",
        HookEvent::PostToolUse => "PostToolUse",
        HookEvent::Stop => "Stop",
    }
}

fn extract_model_name(payload: &Json) -> Option<String> {
    payload
        .get("modelName")
        .or_else(|| payload.get("model"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn extract_tool_call(harness: Harness, payload: &Json) -> (String, Json) {
    match harness {
        Harness::Agy => {
            if let Some(tc) = payload.get("toolCall") {
                let name = tc
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let args = tc
                    .get("arguments")
                    .or_else(|| tc.get("parameters"))
                    .cloned()
                    .unwrap_or_else(|| Json::object(std::iter::empty::<(&str, Json)>()));
                return (name, args);
            }
        }
        Harness::Claude | Harness::Codex => {}
    }
    let name = payload
        .get("tool_name")
        .or_else(|| payload.get("toolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let args = payload
        .get("tool_input")
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| Json::object(std::iter::empty::<(&str, Json)>()));
    (name, args)
}

fn extract_shell_command(tool_name: &str, args: &Json) -> Option<String> {
    let lower = tool_name.to_ascii_lowercase();
    if matches!(lower.as_str(), "bash" | "run_command" | "shell") {
        args.get("command")
            .or_else(|| args.get("CommandLine"))
            .or_else(|| args.get("cmd"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    } else {
        None
    }
}

fn extract_candidate_paths(tool_name: &str, args: &Json, _workspace_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if tool_name == "apply_patch" {
        if let Some(patch_str) = args
            .as_str()
            .or_else(|| args.get("patch").and_then(|v| v.as_str()))
            .or_else(|| args.get("input").and_then(|v| v.as_str()))
        {
            out.extend(extract_apply_patch_paths(patch_str));
        }
        return out;
    }
    for key in ["file_path", "path", "TargetFile", "target_file"] {
        if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
            out.push(p.to_string());
        }
    }
    if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
        for item in edits {
            if let Some(p) = item.get("file_path").and_then(|v| v.as_str()) {
                out.push(p.to_string());
            }
        }
    }
    out
}

fn normalize_workspace_target(raw: &str, workspace_root: &Path) -> Result<String, String> {
    let p = Path::new(raw);
    if p.is_absolute() {
        let stripped = p
            .strip_prefix(workspace_root)
            .map_err(|_| "absolute path outside workspace root".to_string())?;
        let s = stripped
            .to_str()
            .ok_or_else(|| "non-UTF8 target path".to_string())?;
        normalize_rel_path(s).map_err(|e| e.to_string())
    } else {
        normalize_rel_path(raw).map_err(|e| e.to_string())
    }
}

fn is_mutating_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bash"
            | "run_command"
            | "edit"
            | "write"
            | "multiedit"
            | "write_file"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "apply_patch"
            | "call_mcp_tool"
    ) || lower.starts_with("mcp_")
        || lower.starts_with("mcp__")
}

fn allow_response(harness: Harness, ev_name: &str) -> HookResponse {
    let stdout_json = match harness {
        Harness::Claude if ev_name == "PreToolUse" => Json::object([(
            "hookSpecificOutput",
            Json::object([
                ("hookEventName", Json::Str("PreToolUse".to_string())),
                ("permissionDecision", Json::Str("allow".to_string())),
            ]),
        )]),
        _ => Json::object([("decision", Json::Str("allow".to_string()))]),
    };
    HookResponse {
        allowed: true,
        escalated: false,
        reason: String::new(),
        stdout_json,
    }
}

fn deny_pre_tool(harness: Harness, reason: &str) -> HookResponse {
    let stdout_json = match harness {
        Harness::Claude => Json::object([(
            "hookSpecificOutput",
            Json::object([
                ("hookEventName", Json::Str("PreToolUse".to_string())),
                ("permissionDecision", Json::Str("deny".to_string())),
                ("permissionDecisionReason", Json::Str(reason.to_string())),
            ]),
        )]),
        Harness::Agy => Json::object([
            ("decision", Json::Str("deny".to_string())),
            ("reason", Json::Str(reason.to_string())),
        ]),
        Harness::Codex => Json::object([
            ("decision", Json::Str("block".to_string())),
            ("reason", Json::Str(reason.to_string())),
        ]),
    };
    HookResponse {
        allowed: false,
        escalated: false,
        reason: reason.to_string(),
        stdout_json,
    }
}

fn block_stop_response(harness: Harness, reason: &str) -> HookResponse {
    let stdout_json = match harness {
        Harness::Agy => Json::object([
            ("decision", Json::Str("continue".to_string())),
            ("blocked", Json::Bool(true)),
            ("reason", Json::Str(reason.to_string())),
        ]),
        Harness::Claude | Harness::Codex => Json::object([
            ("decision", Json::Str("block".to_string())),
            ("reason", Json::Str(reason.to_string())),
        ]),
    };
    HookResponse {
        allowed: false,
        escalated: false,
        reason: reason.to_string(),
        stdout_json,
    }
}

fn escalate_stop_response(_harness: Harness, reason: &str) -> HookResponse {
    let stdout_json = Json::object([
        ("decision", Json::Str("allow".to_string())),
        ("escalated", Json::Bool(true)),
        ("reason", Json::Str(reason.to_string())),
    ]);
    HookResponse {
        allowed: true,
        escalated: true,
        reason: reason.to_string(),
        stdout_json,
    }
}
