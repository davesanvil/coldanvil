//! First-hand check witness & epistemic anti-laundering rollup (`evidence.py` hardened port).
//!
//! Fixes all 5 `evidence.py` soundness bugs:
//! 1. `grade()` audits ALL claim statuses (`Verified`, `Failed`, etc.) — second-hand or evidence-free
//!    `Failed` rumors downgrade to `Unknown` instead of falsely forcing `Overall::Red`.
//! 2. External claims default to `firsthand = false` and require `tree_digest` matching the live
//!    `O_NOFOLLOW` snapshot (`StaleDigest` when mismatched); `witness_command()` executes checks directly
//!    and binds `(exit_code, output_sha256, duration_ms, tree_digest)` in the HMAC ledger.
//! 3. Stateful `FlakeDetected` across ledger reruns: if a check fails AND passes on the *same*
//!    `tree_digest`, it grades as `FlakeDetected` (`Overall::Red`), defeating rerun flake-masking.
//! 4. `render()` preserves `reason` on BOTH required and unrequired checks.
//! 5. Strict `check_id` & `method` sanitization rejecting empty, comma, whitespace, or control chars.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use crate::brand::cli_name;
use crate::crypto::is_valid_sha256_digest;
use crate::freeze::freeze_workspace;
use crate::gate::LedgerGate;
use crate::json::Json;
use crate::ledger::{Ledger, LedgerError, LedgerRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Verified,
    Failed,
    StaleDigest,
    FlakeDetected,
    NotRun,
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Verified => "verified",
            Status::Failed => "failed",
            Status::StaleDigest => "stale_digest",
            Status::FlakeDetected => "flake_detected",
            Status::NotRun => "not_run",
            Status::Unknown => "unknown",
        }
    }

    pub fn ordered_all() -> [Status; 6] {
        [
            Status::Verified,
            Status::Failed,
            Status::FlakeDetected,
            Status::StaleDigest,
            Status::NotRun,
            Status::Unknown,
        ]
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overall {
    Green,
    Red,
    Incomplete,
}

impl Overall {
    pub fn as_str(self) -> &'static str {
        match self {
            Overall::Green => "green",
            Overall::Red => "red",
            Overall::Incomplete => "incomplete",
        }
    }
}

impl fmt::Display for Overall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub check_id: String,
    pub status: Status,
    pub method: String,
    pub evidence: Option<String>,
    pub tree_digest: Option<String>,
    pub firsthand: bool,
}

impl Claim {
    /// Unattested / caller-supplied claim: defaults `firsthand` to `false` (Bug C2 fix).
    pub fn unattested(
        check_id: impl Into<String>,
        status: Status,
        method: impl Into<String>,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            status,
            method: method.into(),
            evidence: None,
            tree_digest: None,
            firsthand: false,
        }
    }

    /// Explicit first-hand claim bound to an artifact digest and evidence blob/pointer.
    pub fn firsthand(
        check_id: impl Into<String>,
        status: Status,
        method: impl Into<String>,
        evidence: impl Into<String>,
        tree_digest: impl Into<String>,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            status,
            method: method.into(),
            evidence: Some(evidence.into()),
            tree_digest: Some(tree_digest.into()),
            firsthand: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckGrade {
    pub check_id: String,
    pub status: Status,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReport {
    pub overall: Overall,
    pub expected_digest: String,
    pub results: Vec<CheckGrade>,
    pub unrequired: Vec<CheckGrade>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessOutcome {
    pub check_id: String,
    pub tree_digest: String,
    pub post_tree_digest: String,
    pub mutated_workspace: bool,
    pub exit_code: i32,
    pub output_sha256: String,
    pub duration_ms: u64,
    pub stdout_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    InvalidCheckId(String),
    InvalidMethod(String),
    InvalidDigest(String),
    DuplicateRequired(String),
    DuplicateClaim(Vec<String>),
    FlakeDetected { check_id: String, detail: String },
    Execution(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceError::InvalidCheckId(id) => {
                write!(f, "invalid check_id '{}': must be non-empty safe token", id)
            }
            EvidenceError::InvalidMethod(m) => {
                write!(f, "invalid method '{}': control characters forbidden", m)
            }
            EvidenceError::InvalidDigest(d) => write!(f, "invalid expected sha256 digest: {}", d),
            EvidenceError::DuplicateRequired(id) => {
                write!(f, "required check ids must be unique (duplicate: {})", id)
            }
            EvidenceError::DuplicateClaim(ids) => {
                write!(f, "more than one claim for: {}", ids.join(", "))
            }
            EvidenceError::FlakeDetected { check_id, detail } => {
                write!(f, "flake detected on {}: {}", check_id, detail)
            }
            EvidenceError::Execution(e) => write!(f, "witness execution error: {}", e),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// Bug C5 fix: strict check_id validation (no empty strings, spaces, commas, newlines, or control chars).
pub fn validate_check_id(id: &str) -> Result<(), EvidenceError> {
    if id.is_empty()
        || id.len() > 128
        || !id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':')
        })
    {
        return Err(EvidenceError::InvalidCheckId(id.to_string()));
    }
    Ok(())
}

fn validate_clean_field(s: &str) -> Result<(), EvidenceError> {
    if s.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(EvidenceError::InvalidMethod(s.to_string()));
    }
    Ok(())
}

/// Grades a single claim against `expected_digest`, auditing BOTH `Verified` AND `Failed` claims (Bug C1 & C2).
pub fn grade_claim(claim: &Claim, expected_digest: &str) -> Result<CheckGrade, EvidenceError> {
    validate_check_id(&claim.check_id)?;
    validate_clean_field(&claim.method)?;
    if let Some(ev) = &claim.evidence {
        validate_clean_field(ev)?;
    }
    if !is_valid_sha256_digest(expected_digest) {
        return Err(EvidenceError::InvalidDigest(expected_digest.to_string()));
    }

    match claim.status {
        Status::Verified | Status::Failed => {
            let claimed_label = claim.status.as_str();
            let mut missing = Vec::new();
            if claim
                .evidence
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                missing.push("no evidence pointer");
            }
            if claim.method.trim().is_empty() {
                missing.push("no method");
            }
            if !claim.firsthand {
                missing.push("second-hand report");
            }
            let Some(ref dig) = claim.tree_digest else {
                missing.push("missing artifact digest");
                return Ok(CheckGrade {
                    check_id: claim.check_id.clone(),
                    status: Status::Unknown,
                    reason: format!("claimed {}: {}", claimed_label, missing.join(", ")),
                });
            };
            if !is_valid_sha256_digest(dig) {
                missing.push("malformed artifact digest");
            }
            if !missing.is_empty() {
                return Ok(CheckGrade {
                    check_id: claim.check_id.clone(),
                    status: Status::Unknown,
                    reason: format!("claimed {}: {}", claimed_label, missing.join(", ")),
                });
            }
            if dig != expected_digest {
                return Ok(CheckGrade {
                    check_id: claim.check_id.clone(),
                    status: Status::StaleDigest,
                    reason: format!(
                        "ran on {}, current tree is {}",
                        &dig[..19],
                        &expected_digest[..19]
                    ),
                });
            }
            Ok(CheckGrade {
                check_id: claim.check_id.clone(),
                status: claim.status,
                reason: String::new(),
            })
        }
        Status::FlakeDetected => Ok(CheckGrade {
            check_id: claim.check_id.clone(),
            status: Status::FlakeDetected,
            reason: "conflicting pass/fail on identical digest".to_string(),
        }),
        Status::StaleDigest => Ok(CheckGrade {
            check_id: claim.check_id.clone(),
            status: Status::StaleDigest,
            reason: "stale artifact digest".to_string(),
        }),
        Status::NotRun => Ok(CheckGrade {
            check_id: claim.check_id.clone(),
            status: Status::NotRun,
            reason: "explicit not_run".to_string(),
        }),
        Status::Unknown => Ok(CheckGrade {
            check_id: claim.check_id.clone(),
            status: Status::Unknown,
            reason: if claim.method.trim().is_empty() {
                "unestablished outcome".to_string()
            } else {
                format!("unestablished via {}", claim.method.trim())
            },
        }),
    }
}

/// Pure rollup over a claim list against `expected_digest`.
pub fn rollup_claims(
    required: &[String],
    claims: &[Claim],
    expected_digest: &str,
) -> Result<EvidenceReport, EvidenceError> {
    if !is_valid_sha256_digest(expected_digest) {
        return Err(EvidenceError::InvalidDigest(expected_digest.to_string()));
    }
    let mut seen_req = BTreeSet::new();
    for r in required {
        validate_check_id(r)?;
        if !seen_req.insert(r.as_str()) {
            return Err(EvidenceError::DuplicateRequired(r.clone()));
        }
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in claims {
        validate_check_id(&c.check_id)?;
        *counts.entry(c.check_id.clone()).or_insert(0) += 1;
    }
    let dupes: Vec<String> = counts
        .into_iter()
        .filter_map(|(cid, n)| if n > 1 { Some(cid) } else { None })
        .collect();
    if !dupes.is_empty() {
        return Err(EvidenceError::DuplicateClaim(dupes));
    }

    let mut by_id: BTreeMap<&str, &Claim> = BTreeMap::new();
    for c in claims {
        by_id.insert(c.check_id.as_str(), c);
    }

    let mut results = Vec::with_capacity(required.len());
    for cid in required {
        if let Some(claim) = by_id.get(cid.as_str()) {
            results.push(grade_claim(claim, expected_digest)?);
        } else {
            results.push(CheckGrade {
                check_id: cid.clone(),
                status: Status::NotRun,
                reason: "no claim".to_string(),
            });
        }
    }

    let mut unrequired = Vec::new();
    for (cid, claim) in &by_id {
        if !seen_req.contains(cid) {
            unrequired.push(grade_claim(claim, expected_digest)?);
        }
    }

    let overall = compute_overall(&results, &unrequired);
    Ok(EvidenceReport {
        overall,
        expected_digest: expected_digest.to_string(),
        results,
        unrequired,
    })
}

fn compute_overall(results: &[CheckGrade], unrequired: &[CheckGrade]) -> Overall {
    let red_status = |s: Status| matches!(s, Status::Failed | Status::FlakeDetected);
    if results.iter().any(|r| red_status(r.status))
        || unrequired.iter().any(|r| red_status(r.status))
    {
        Overall::Red
    } else if !results.is_empty() && results.iter().all(|r| r.status == Status::Verified) {
        Overall::Green
    } else {
        Overall::Incomplete
    }
}

/// Bug C4 fix: renders both required AND unrequired check reasons cleanly.
pub fn render_report(report: &EvidenceReport) -> String {
    let mut lines = vec![format!("overall: {}", report.overall)];
    for status in Status::ordered_all() {
        let group: Vec<&CheckGrade> = report
            .results
            .iter()
            .filter(|r| r.status == status)
            .collect();
        if !group.is_empty() {
            let items: Vec<String> = group
                .into_iter()
                .map(|r| {
                    if r.reason.is_empty() {
                        r.check_id.clone()
                    } else {
                        format!("{} ({})", r.check_id, r.reason)
                    }
                })
                .collect();
            lines.push(format!("{}: {}", status, items.join(", ")));
        }
    }
    if !report.unrequired.is_empty() {
        let items: Vec<String> = report
            .unrequired
            .iter()
            .map(|r| {
                if r.reason.is_empty() {
                    format!("{} ({})", r.check_id, r.status)
                } else {
                    format!("{} ({}: {})", r.check_id, r.status, r.reason)
                }
            })
            .collect();
        lines.push(format!("not required: {}", items.join(", ")));
    }
    lines.join("\n")
}

/// Reads the `[checks]` table of `<brand>.toml`: lines of the form `id = { run = "command" }`.
/// A missing file means no checks are configured. Anything in the table that is not understood
/// is an error rather than an unbound check.
pub fn load_check_commands(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let name = format!("{}.toml", cli_name());
    let text = match fs::read_to_string(root.join(&name)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{}: {}", name, e)),
    };
    let mut commands = BTreeMap::new();
    let mut in_checks = false;
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_checks = line == "[checks]";
            continue;
        }
        if !in_checks {
            continue;
        }
        let (id, run) = parse_check_line(line).ok_or_else(|| {
            format!("{}:{}: expected `id = {{ run = \"command\" }}`", name, idx + 1)
        })?;
        validate_check_id(&id).map_err(|e| format!("{}:{}: {}", name, idx + 1, e))?;
        if commands.insert(id.clone(), run).is_some() {
            return Err(format!("{}:{}: duplicate check '{}'", name, idx + 1, id));
        }
    }
    Ok(commands)
}

fn parse_check_line(line: &str) -> Option<(String, String)> {
    let (id, rest) = line.split_once('=')?;
    let id = id.trim().trim_matches('"').to_string();
    let body = rest.trim().strip_prefix('{')?.trim_start();
    let body = body.strip_prefix("run")?.trim_start();
    let body = body.strip_prefix('=')?.trim_start().strip_prefix('"')?;
    let mut run = String::new();
    let mut chars = body.chars();
    loop {
        match chars.next()? {
            '"' => break,
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => run.push(c),
                _ => return None,
            },
            c => run.push(c),
        }
    }
    let tail = chars.as_str().trim_start().strip_prefix('}')?.trim_start();
    ((tail.is_empty() || tail.starts_with('#')) && !run.trim().is_empty()).then_some((id, run))
}

/// The argv used to run a configured check command.
pub fn bound_argv(run: &str) -> Vec<String> {
    ["/bin/sh", "-c", run].map(String::from).to_vec()
}

fn argv_matches_binding<'a>(argv: impl Iterator<Item = &'a str> + Clone, run: &str) -> bool {
    // Word-by-word argv means the same as the command only if a shell would not interpret it.
    let plain = run
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " _-./:,@%+".contains(c));
    (plain && argv.clone().eq(run.split_whitespace())) || argv.eq(["/bin/sh", "-c", run])
}

/// False when `rec` witnessed a bound check by running some other command, for example before
/// the handoff was locked.
pub(crate) fn record_matches_binding(
    rec: &LedgerRecord,
    bindings: &BTreeMap<String, String>,
) -> bool {
    let id = rec.payload.get("check_id").and_then(|v| v.as_str());
    let Some(run) = id.and_then(|id| bindings.get(id)) else {
        return true;
    };
    let argv = rec.payload.get("command").and_then(|v| v.as_array());
    argv.is_some_and(|a| argv_matches_binding(a.iter().map(|v| v.as_str().unwrap_or("")), run))
}

/// Executes a real check command (`witness <check_id> -- <cmd...>`), captures stdout+stderr,
/// wall-clock duration, and `O_NOFOLLOW` pre/post `tree_digest`, and appends a signed ledger record.
pub fn witness_command(
    ledger: &Ledger,
    check_id: &str,
    command_argv: &[String],
) -> Result<WitnessOutcome, LedgerError> {
    validate_check_id(check_id).map_err(|e| LedgerError::Io(e.to_string()))?;
    if command_argv.is_empty() || command_argv[0].trim().is_empty() {
        return Err(LedgerError::Io(
            "witness command requires at least an executable name".to_string(),
        ));
    }

    if let Some(state) = LedgerGate::new(ledger).load_state()? {
        if let Some(run) = state.check_commands.get(check_id) {
            if !argv_matches_binding(command_argv.iter().map(String::as_str), run) {
                return Err(LedgerError::Io(format!(
                    "check '{}' is locked to the command `{}`",
                    check_id, run
                )));
            }
        }
    }

    let pre_snap =
        freeze_workspace(&ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
    ledger.save_snapshot(&pre_snap)?;

    let started = Instant::now();
    let output = Command::new(&command_argv[0])
        .args(&command_argv[1..])
        .current_dir(&ledger.workspace_root)
        .output()
        .map_err(|e| {
            LedgerError::Io(format!("failed to spawn '{}': {}", command_argv[0], e))
        })?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let post_snap =
        freeze_workspace(&ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
    ledger.save_snapshot(&post_snap)?;
    let mutated_workspace = pre_snap.digest != post_snap.digest;

    let exit_code = output.status.code().unwrap_or(-1);
    let mut combined = Vec::with_capacity(output.stdout.len() + output.stderr.len() + 1);
    combined.extend_from_slice(&output.stdout);
    if !output.stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&output.stderr);
    }
    let output_sha256 = ledger.store_blob(&combined)?;

    let preview_str = String::from_utf8_lossy(&combined);
    let stdout_preview: String = preview_str.lines().take(4).collect::<Vec<_>>().join(" | ");

    ledger.append(
        "check_witnessed",
        Json::object([
            ("check_id", Json::Str(check_id.to_string())),
            (
                "command",
                Json::Array(command_argv.iter().cloned().map(Json::Str).collect()),
            ),
            ("tree_digest", Json::Str(pre_snap.digest.clone())),
            ("post_tree_digest", Json::Str(post_snap.digest.clone())),
            ("mutated_workspace", Json::Bool(mutated_workspace)),
            ("exit_code", Json::Int(exit_code as i64)),
            ("output_sha256", Json::Str(output_sha256.clone())),
            ("duration_ms", Json::Int(duration_ms as i64)),
        ]),
    )?;

    Ok(WitnessOutcome {
        check_id: check_id.to_string(),
        tree_digest: pre_snap.digest,
        post_tree_digest: post_snap.digest,
        mutated_workspace,
        exit_code,
        output_sha256,
        duration_ms,
        stdout_preview,
    })
}

/// Stateful ledger-backed evidence rollup over the append-only HMAC chain (Bug C3 flake catch!).
///
/// Inspects every `check_witnessed` event across the ledger:
/// - If a check failed (`exit_code != 0`) AND passed (`exit_code == 0`) on `current_digest`,
///   grades as `Status::FlakeDetected` (`Overall::Red`), blocking rerun flake-masking!
/// - If a check mutated tracked files during execution (`mutated_workspace: true`), downgrades to
///   `Status::StaleDigest` on the dirtied post-test tree!
/// - Verifies every referenced output blob on disk before trusting `Verified`.
pub fn rollup_from_ledger(
    ledger: &Ledger,
    required: &[String],
    current_digest: &str,
) -> Result<EvidenceReport, LedgerError> {
    if !is_valid_sha256_digest(current_digest) {
        return Err(LedgerError::Io(format!(
            "invalid current_digest: {}",
            current_digest
        )));
    }
    let mut seen_req = BTreeSet::new();
    for r in required {
        validate_check_id(r).map_err(|e| LedgerError::Io(e.to_string()))?;
        if !seen_req.insert(r.as_str()) {
            return Err(LedgerError::Io(format!("duplicate required check: {}", r)));
        }
    }

    let records = ledger.read_verified()?;
    let bindings = LedgerGate::new(ledger)
        .load_state()?
        .map(|s| s.check_commands)
        .unwrap_or_default();

    #[derive(Default)]
    struct CheckHistory {
        passes_on_current: Vec<(String, u64)>, // (blob_digest, duration_ms)
        fails_on_current: Vec<(i64, String)>,  // (exit_code, blob_digest)
        impure_on_current: bool,
        latest_stale_digest: Option<String>,
    }

    let mut histories: BTreeMap<String, CheckHistory> = BTreeMap::new();
    for rec in &records {
        if rec.kind != "check_witnessed" || !record_matches_binding(rec, &bindings) {
            continue;
        }
        let Some(cid) = rec.payload.get("check_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(tree_dig) = rec.payload.get("tree_digest").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(exit_code) = rec.payload.get("exit_code").and_then(|v| v.as_i64()) else {
            continue;
        };
        let Some(blob_dig) = rec.payload.get("output_sha256").and_then(|v| v.as_str()) else {
            continue;
        };
        let duration_ms = rec
            .payload
            .get("duration_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let mutated = rec
            .payload
            .get("mutated_workspace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Verify blob integrity on disk!
        ledger.read_verified_blob(blob_dig)?;

        let entry = histories.entry(cid.to_string()).or_default();
        if tree_dig == current_digest && !mutated {
            if exit_code == 0 {
                entry
                    .passes_on_current
                    .push((blob_dig.to_string(), duration_ms));
            } else {
                entry
                    .fails_on_current
                    .push((exit_code, blob_dig.to_string()));
            }
        } else if tree_dig == current_digest && mutated {
            entry.impure_on_current = true;
        } else {
            entry.latest_stale_digest = Some(tree_dig.to_string());
        }
    }

    let evaluate_cid = |cid: &str, h: Option<&CheckHistory>, is_req: bool| -> Option<CheckGrade> {
        let Some(hist) = h else {
            return if is_req {
                Some(CheckGrade {
                    check_id: cid.to_string(),
                    status: Status::NotRun,
                    reason: "no witnessed run".to_string(),
                })
            } else {
                None
            };
        };
        if !hist.passes_on_current.is_empty() && !hist.fails_on_current.is_empty() {
            Some(CheckGrade {
                check_id: cid.to_string(),
                status: Status::FlakeDetected,
                reason: format!(
                    "failed ({}x) and passed ({}x) on identical tree {}",
                    hist.fails_on_current.len(),
                    hist.passes_on_current.len(),
                    &current_digest[..19]
                ),
            })
        } else if !hist.fails_on_current.is_empty() {
            let (code, blob) = hist.fails_on_current.last().unwrap();
            Some(CheckGrade {
                check_id: cid.to_string(),
                status: Status::Failed,
                reason: format!("exit {} ({})", code, &blob[..15]),
            })
        } else if !hist.passes_on_current.is_empty() {
            let (blob, dur) = hist.passes_on_current.last().unwrap();
            Some(CheckGrade {
                check_id: cid.to_string(),
                status: Status::Verified,
                reason: format!("{}ms, {}", dur, &blob[..15]),
            })
        } else if hist.impure_on_current {
            Some(CheckGrade {
                check_id: cid.to_string(),
                status: Status::StaleDigest,
                reason: "check mutated tracked workspace files during execution".to_string(),
            })
        } else if let Some(ref old_dig) = hist.latest_stale_digest {
            if is_req {
                Some(CheckGrade {
                    check_id: cid.to_string(),
                    status: Status::StaleDigest,
                    reason: format!(
                        "last passed/ran on {}, voided by workspace change to {}",
                        &old_dig[..19],
                        &current_digest[..19]
                    ),
                })
            } else {
                None
            }
        } else if is_req {
            Some(CheckGrade {
                check_id: cid.to_string(),
                status: Status::NotRun,
                reason: "no witnessed run".to_string(),
            })
        } else {
            None
        }
    };

    let mut results = Vec::with_capacity(required.len());
    for req in required {
        if let Some(g) = evaluate_cid(req, histories.get(req), true) {
            results.push(g);
        }
    }

    let mut unrequired = Vec::new();
    for (cid, hist) in &histories {
        if !seen_req.contains(cid.as_str()) {
            if let Some(g) = evaluate_cid(cid, Some(hist), false) {
                unrequired.push(g);
            }
        }
    }

    let overall = compute_overall(&results, &unrequired);
    Ok(EvidenceReport {
        overall,
        expected_digest: current_digest.to_string(),
        results,
        unrequired,
    })
}
