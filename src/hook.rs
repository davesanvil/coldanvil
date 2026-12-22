//! Multi-harness JSON lifecycle hook handlers (`<2ms` execution) for:
//! - **Claude Code** (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)
//! - **Google Antigravity (`agy`)** (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)
//! - **OpenAI Codex CLI** (`PreToolUse` with full `apply_patch` parser, `PostToolUse`, `Stop`)

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::brand::cli_name;
use crate::freeze::{
    diff_snapshots, find_out_of_scope_paths, freeze_workspace, match_single_segment,
    normalize_rel_path,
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

    // A gate that cannot read its own state says no in the harness's own format, instead of
    // relying on how each harness treats a hook that exits with an error.
    match event {
        HookEvent::SessionStart => handle_session_start(&ledger, harness, &payload),
        HookEvent::PreToolUse => Ok(handle_pre_tool(&ledger, harness, &payload)
            .unwrap_or_else(|e| deny_pre_tool(harness, &state_error_reason(&e)))),
        // Checks are only recorded by `witness`, which runs them itself. Nothing a tool call
        // says about its own result is evidence.
        HookEvent::PostToolUse => Ok(allow_response(harness, event_name(event))),
        HookEvent::Stop => Ok(handle_stop(&ledger, harness, &payload)
            .unwrap_or_else(|e| block_stop_response(harness, &state_error_reason(&e)))),
    }
}

fn state_error_reason(e: &LedgerError) -> String {
    format!(
        "{}. A human must inspect it and run `{} handoff clear` in a terminal.",
        e,
        cli_name()
    )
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
    let candidate_paths = extract_candidate_paths(&tool_name, &tool_args);
    let state = LedgerGate::new(ledger).load_state()?;
    let shell_cmd = extract_shell_command(&tool_name, &tool_args);

    // 1. Out-of-band Self-Defense: block any read/write/shell access to `.git/<brand>` or key state!
    let protected_markers = [
        format!(".git/{}", brand),
        format!(".local/state/{}", brand),
        "ledger.jsonl".to_string(),
        "tx_journal.json".to_string(),
    ];
    for p in &candidate_paths {
        let lower = clean_segments(p).join("/").to_ascii_lowercase();
        if lower.starts_with(".git/")
            || lower == ".git"
            || protected_markers.iter().any(|m| lower.contains(m))
            || resolves_into_protected_dir(p, ledger)
        {
            let reason = format!(
                "{} self-defense: tool '{}' attempted to access protected state '{}'",
                brand, tool_name, p
            );
            return Ok(deny_pre_tool(harness, &reason));
        }
    }
    if let Some(ref cmd) = shell_cmd {
        let tokens = shell_tokens(cmd);
        let cmd_norm = tokens.join(" ");
        let key_dir = ledger.key_path.parent().map(|d| d.to_string_lossy());
        // Allow invoking `<brand> ...` CLI itself, but block direct shell manipulation of `.git/<brand>` or `.local/state/<brand>`!
        let touches_protected = protected_markers.iter().any(|m| cmd_norm.contains(m))
            || key_dir.is_some_and(|d| cmd_norm.contains(d.as_ref()))
            || tokens.iter().any(|t| token_globs_protected_dir(t, &brand));
        if touches_protected {
            let reason = format!(
                "{} self-defense: shell command attempted direct access to protected ledger/key path",
                brand
            );
            return Ok(deny_pre_tool(harness, &reason));
        }
        // An agent may run a check whose command was fixed when the handoff was locked. Opening
        // a handoff, clearing one and recording a review belong to whoever supervises the agent.
        let bound = |id: &str| {
            state
                .as_ref()
                .is_some_and(|s| s.check_commands.contains_key(id))
        };
        if let Some(sub) = supervisor_subcommand(&tokens, &brand, bound) {
            let reason = format!(
                "`{} {}` must be run by the supervising human or orchestrator, not from an agent session",
                brand, sub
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
    if let Some(state) = state {
        if candidate_paths.is_empty() && tool_name == "apply_patch" {
            let reason = "write scope violation: could not read any file path from apply_patch";
            return Ok(deny_pre_tool(harness, reason));
        }
        if !candidate_paths.is_empty() {
            let mut normalized = Vec::new();
            for raw in &candidate_paths {
                match normalize_workspace_target(raw, &ledger.workspace_root) {
                    Ok(rels) => normalized.extend(rels),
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

fn handle_stop(
    ledger: &Ledger,
    harness: Harness,
    payload: &Json,
) -> Result<HookResponse, LedgerError> {
    let gate_ctrl = LedgerGate::new(ledger);
    let Some(mut state) = gate_ctrl.load_state()? else {
        return Ok(allow_response(harness, "Stop"));
    };

    if state.escalated {
        let msg = format!(
            "ESCALATE_TO_HUMAN: task '{}' already exhausted {} repair rounds. Stop stays blocked until a human runs `{} handoff clear` in a terminal.",
            state.handoff.task_id,
            state.max_rounds,
            cli_name()
        );
        return Ok(escalate_stop_response(harness, &msg));
    }

    // The harness says work is still running, so this is a pause rather than a finish. It asks
    // again when idle.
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
        let esc_msg = format!(
            "ESCALATE_TO_HUMAN (round cap reached; blocked until a human runs `{} handoff clear` in a terminal): {}",
            cli_name(),
            detail
        );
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
    // `apply_patch` may carry its patch text under `command`; any other tool with a command
    // argument (including MCP shells) is treated as a shell.
    if lower == "apply_patch" {
        return None;
    }
    let cmd = ["command", "CommandLine", "cmd"]
        .iter()
        .find_map(|k| args.get(k))?;
    match cmd {
        Json::Array(parts) => {
            let words: Vec<&str> = parts.iter().filter_map(|p| p.as_str()).collect();
            Some(words.join(" "))
        }
        other => other.as_str().map(|s| s.to_string()),
    }
}

fn extract_candidate_paths(tool_name: &str, args: &Json) -> Vec<String> {
    let mut out = Vec::new();
    if tool_name == "apply_patch" {
        if let Some(patch_str) = args.as_str().or_else(|| {
            ["patch", "input", "command"]
                .iter()
                .find_map(|k| args.get(k).and_then(|v| v.as_str()))
        }) {
            out.extend(extract_apply_patch_paths(patch_str));
        }
        return out;
    }
    collect_path_args(args, false, &mut out);
    out
}

/// Collects string values under path-like argument names at any depth, so `file_path`,
/// `TargetFile`, `notebook_path`, `edits[].filePath` and `paths[]` are all seen.
fn collect_path_args(value: &Json, under_path_key: bool, out: &mut Vec<String>) {
    match value {
        Json::Str(s) if under_path_key => out.push(s.clone()),
        Json::Array(items) => {
            for item in items {
                collect_path_args(item, under_path_key, out);
            }
        }
        Json::Object(map) => {
            for (key, item) in map {
                collect_path_args(item, is_path_key(key), out);
            }
        }
        _ => {}
    }
}

fn is_path_key(key: &str) -> bool {
    let key: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        key.as_str(),
        "path"
            | "paths"
            | "file"
            | "files"
            | "filename"
            | "filenames"
            | "filepath"
            | "filepaths"
            | "targetfile"
            | "targetpath"
            | "notebookpath"
            | "absolutepath"
            | "outputpath"
            | "newpath"
            | "oldpath"
            | "destination"
            | "destinationpath"
            | "dest"
    )
}

/// Splits a path on `/` (and `\\`), dropping empty and `.` segments and applying `..`.
fn clean_segments(raw: &str) -> Vec<String> {
    let mut segs: Vec<String> = Vec::new();
    for seg in raw.replace('\\', "/").split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s.to_string()),
        }
    }
    segs
}

/// Splits a shell command into words with quotes and escapes removed and each word's path
/// tidied. This is not a shell parser: variables, substitutions and scripts are not followed.
fn shell_tokens(cmd: &str) -> Vec<String> {
    cmd.replace("\\\n", "")
        .replace(['"', '\'', '\\'], "")
        .split(|c: char| c.is_whitespace() || ";|&()<>`=".contains(c))
        .filter(|t| !t.is_empty())
        .map(|t| {
            let joined = clean_segments(t).join("/");
            if t.starts_with('/') {
                format!("/{}", joined)
            } else {
                joined
            }
        })
        .collect()
}

/// Whether a word such as `.git/cold*` or `.g?t/[c]oldanvil` can expand to a protected directory.
fn token_globs_protected_dir(token: &str, brand: &str) -> bool {
    let segs: Vec<String> = token
        .to_ascii_lowercase()
        .split('/')
        .map(wildcard_brackets)
        .collect();
    segs.windows(2).any(|w| {
        let parent = w[0].as_bytes();
        // An unquoted wildcard never matches a leading dot.
        let is_parent = (parent.starts_with(b".") && match_single_segment(parent, b".git"))
            || match_single_segment(parent, b"state") && !parent.starts_with(b"*");
        is_parent && match_single_segment(w[1].as_bytes(), brand.as_bytes())
    })
}

/// Replaces each `[...]` or `{...}` group with `*`, which matches at least as much.
fn wildcard_brackets(seg: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for c in seg.chars() {
        match c {
            '[' | '{' => {
                if depth == 0 {
                    out.push('*');
                }
                depth += 1;
            }
            ']' | '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Finds a `<brand> handoff|gate|witness` call that an agent session may not make.
fn supervisor_subcommand(
    tokens: &[String],
    brand: &str,
    bound: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    tokens.iter().enumerate().find_map(|(i, tok)| {
        let exe = tok.rsplit('/').next().unwrap_or(tok);
        let exe = exe
            .trim_end_matches(".exe")
            .trim_end_matches(".js")
            .to_ascii_lowercase();
        if exe != brand && exe != crate::brand::CLI_NAME {
            return None;
        }
        match tokens.get(i + 1)?.as_str() {
            "handoff" => Some("handoff"),
            "gate" => Some("gate"),
            "witness" if !tokens.get(i + 2).is_some_and(|id| bound(id)) => Some("witness"),
            _ => None,
        }
    })
}

/// Follows symlinks in the part of `path` that exists and appends the rest unchanged.
fn resolve_existing_prefix(path: &Path) -> Result<PathBuf, String> {
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("path contains '..'".to_string());
    }
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match std::fs::canonicalize(cur) {
            Ok(mut real) => {
                real.extend(missing.iter().rev());
                return Ok(real);
            }
            Err(_) if std::fs::symlink_metadata(cur).is_ok() => {
                return Err("path goes through an unresolvable link".to_string())
            }
            Err(_) => {
                missing.push(cur.file_name().ok_or("path cannot be resolved")?);
                cur = cur.parent().ok_or("path cannot be resolved")?;
            }
        }
    }
}

fn resolves_into_protected_dir(raw: &str, ledger: &Ledger) -> bool {
    let Ok(real) = resolve_existing_prefix(&ledger.workspace_root.join(raw)) else {
        return false;
    };
    [
        Some(ledger.workspace_root.join(".git").as_path()),
        Some(ledger.state_dir.as_path()),
        ledger.key_path.parent(),
    ]
    .into_iter()
    .flatten()
    .any(|dir| real.starts_with(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())))
}

/// Workspace-relative forms of a tool's target: the file the path really leads to, plus the path
/// as written when that differs. Both have to be in scope.
fn normalize_workspace_target(raw: &str, workspace_root: &Path) -> Result<Vec<String>, String> {
    if raw != raw.trim() || (cfg!(unix) && raw.contains('\\')) {
        return Err("surrounding whitespace or backslash in path".to_string());
    }
    let rel_to = |path: &Path, root: &Path| -> Result<String, String> {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| "outside workspace root".to_string())?;
        let rel = rel
            .to_str()
            .ok_or_else(|| "non-UTF8 target path".to_string())?;
        normalize_rel_path(rel).map_err(|e| e.to_string())
    };
    let written = workspace_root.join(raw);
    let real_root = std::fs::canonicalize(workspace_root).map_err(|e| e.to_string())?;
    let mut rels = vec![rel_to(&resolve_existing_prefix(&written)?, &real_root)?];
    if let Ok(lexical) = rel_to(&written, workspace_root) {
        if lexical != rels[0] {
            rels.push(lexical);
        }
    }
    Ok(rels)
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
            | "notebookedit"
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

/// Reports the round cap. Reaching the cap is not a pass, so Stop stays blocked.
fn escalate_stop_response(harness: Harness, reason: &str) -> HookResponse {
    let mut resp = block_stop_response(harness, reason);
    resp.escalated = true;
    if let Json::Object(map) = &mut resp.stdout_json {
        map.insert("escalated".to_string(), Json::Bool(true));
    }
    resp
}
