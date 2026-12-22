//! Deterministic cross-family review gate (`review-gate` hardened port) + stateful `LedgerGate`.
//!
//! Fixes all 6 `review-gate.ts` soundness bugs:
//! 1. Enforces `Handoff.write_scope` globs against actual touched paths (including deletions!).
//! 2. Case-insensitive, whitespace-trimmed identity & provider-aware model family normalization.
//! 3. Tracks `Contributor` model families so a contributor's model family cannot review the diff.
//! 4. Stateful persistent `round` and `sticky_reviewer` in HMAC-authenticated ledger (`MAX_ROUNDS = 3`).
//! 5. Rejects malformed digest strings, deduplicates unrequired fail reasons, and derives checks
//!    from attested ledger witnesses rather than caller-fabricated structs.
//! 6. Pairs with `freeze.rs` `O_NOFOLLOW` UTF-8 Merkle snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::crypto::is_valid_sha256_digest;
use crate::freeze::{diff_snapshots, find_out_of_scope_paths, freeze_workspace};
use crate::json::Json;
use crate::ledger::{Ledger, LedgerError};
use crate::witness::{load_check_commands, record_matches_binding};

pub const MAX_ROUNDS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contributor {
    pub name: String,
    pub family: Option<String>,
}

impl Contributor {
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            family: None,
        }
    }

    pub fn with_family(name: impl Into<String>, family: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            family: Some(family.into()),
        }
    }

    /// Parses `"alice"` or `"alice:google"` shorthand from CLI flags.
    pub fn parse_spec(spec: &str) -> Self {
        if let Some((name, fam)) = spec.split_once(':') {
            Self {
                name: name.to_string(),
                family: Some(fam.to_string()),
            }
        } else {
            Self::named(spec)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub task_id: String,
    pub owner: String,
    pub contributors: Vec<Contributor>,
    pub objective: String,
    pub acceptance: Vec<String>,
    pub write_scope: Vec<String>,
    pub required_checks: Vec<String>,
    pub return_to: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub task_id: String,
    pub digest: String,
    pub author: String,
    pub author_family: String,
    /// Actual paths added, modified, or deleted relative to `base_digest`.
    pub touched_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckGateStatus {
    Pass,
    Fail,
    NotRun,
    StaleDigest,
    FlakeDetected,
}

impl CheckGateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckGateStatus::Pass => "pass",
            CheckGateStatus::Fail => "fail",
            CheckGateStatus::NotRun => "not_run",
            CheckGateStatus::StaleDigest => "stale_digest",
            CheckGateStatus::FlakeDetected => "flake_detected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub check_id: String,
    pub digest: String,
    pub status: CheckGateStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Blocking,
    Important,
    Suggestion,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Blocking => "blocking",
            Severity::Important => "important",
            Severity::Suggestion => "suggestion",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blocking" => Some(Severity::Blocking),
            "important" => Some(Severity::Important),
            "suggestion" => Some(Severity::Suggestion),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub issue: String,
    pub fix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Revise,
    InsufficientEvidence,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Accept => "accept",
            Verdict::Revise => "revise",
            Verdict::InsufficientEvidence => "insufficient_evidence",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "accept" => Some(Verdict::Accept),
            "revise" => Some(Verdict::Revise),
            "insufficient_evidence" => Some(Verdict::InsufficientEvidence),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    pub reviewer: String,
    pub reviewer_family: String,
    pub reviewed_digest: String,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub uncertainties: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateInput {
    pub handoff: Handoff,
    pub candidate: Candidate,
    pub checks: Vec<CheckResult>,
    pub review: Review,
    pub round: u32,
    pub previous_reviewer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Apply { digest: String },
    Revise { reasons: Vec<String> },
    EscalateToHuman { reasons: Vec<String> },
    Invalid { reasons: Vec<String> },
}

impl Decision {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Decision::Apply { .. } => "apply",
            Decision::Revise { .. } => "revise",
            Decision::EscalateToHuman { .. } => "escalate_to_human",
            Decision::Invalid { .. } => "invalid",
        }
    }

    pub fn reasons(&self) -> &[String] {
        match self {
            Decision::Apply { .. } => &[],
            Decision::Revise { reasons }
            | Decision::EscalateToHuman { reasons }
            | Decision::Invalid { reasons } => reasons,
        }
    }

    pub fn to_json(&self) -> Json {
        match self {
            Decision::Apply { digest } => Json::object([
                ("kind", Json::Str("apply".to_string())),
                ("digest", Json::Str(digest.clone())),
            ]),
            Decision::Revise { reasons }
            | Decision::EscalateToHuman { reasons }
            | Decision::Invalid { reasons } => Json::object([
                ("kind", Json::Str(self.kind_str().to_string())),
                (
                    "reasons",
                    Json::Array(reasons.iter().cloned().map(Json::Str).collect()),
                ),
            ]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRangeError(pub String);

impl fmt::Display for GateRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for GateRangeError {}

fn is_blank(s: &str) -> bool {
    s.trim().is_empty()
}

/// Case-insensitive, whitespace-trimmed identity canonicalization.
pub fn normalize_identity(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Canonicalizes provider/model strings into canonical model families so aliases like
/// `"anthropic/claude-opus-4-6"`, `"Claude"`, and `"claude-sonnet"` all resolve to `"anthropic"`,
/// `"gemini-4-neon"` / `"agy/gemini"` resolve to `"google"`, `"gpt-5.5"` / `"codex"` / `"o3"` to `"openai"`, etc.
pub fn normalize_family(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    let slug = lower
        .split('/')
        .next_back()
        .unwrap_or(lower.as_str())
        .trim();

    if lower.starts_with("anthropic/")
        || lower == "anthropic"
        || slug == "claude"
        || slug.starts_with("claude-")
        || slug.starts_with("claude_")
    {
        return "anthropic".to_string();
    }
    if lower.starts_with("google/")
        || lower == "google"
        || slug == "gemini"
        || slug.starts_with("gemini-")
        || slug.starts_with("gemini_")
    {
        return "google".to_string();
    }
    if lower.starts_with("openai/")
        || lower == "openai"
        || slug == "codex"
        || slug.starts_with("codex-")
        || slug.starts_with("gpt-")
        || slug.starts_with("o1")
        || slug.starts_with("o3")
        || slug.starts_with("o4")
    {
        return "openai".to_string();
    }
    if lower.starts_with("xai/") || lower == "xai" || slug == "grok" || slug.starts_with("grok-") {
        return "xai".to_string();
    }
    if lower.starts_with("meta/")
        || lower == "meta"
        || slug == "llama"
        || slug.starts_with("llama-")
    {
        return "meta".to_string();
    }
    if lower.starts_with("deepseek/") || lower == "deepseek" || slug.starts_with("deepseek-") {
        return "deepseek".to_string();
    }
    if lower.starts_with("mistral/") || lower == "mistral" || slug.starts_with("mistral-") {
        return "mistral".to_string();
    }
    lower
}

const KNOWN_FAMILIES: &[&str] = &[
    "anthropic", "google", "openai", "xai", "meta", "deepseek", "mistral",
];

/// Whether `raw` resolves to a model family the independence check can reason about. Two labels
/// it does not know (say `opus` and `claude-opus-4`) could be the same family, so the gate
/// refuses them.
pub fn is_known_family(raw: &str) -> bool {
    KNOWN_FAMILIES.contains(&normalize_family(raw).as_str())
}

pub fn validate_handoff(h: &Handoff) -> Vec<String> {
    let mut errors = Vec::new();
    if is_blank(&h.task_id) {
        errors.push("no task id".to_string());
    }
    let owner_norm = normalize_identity(&h.owner);
    if owner_norm.is_empty() {
        errors.push("no owner".to_string());
    }
    if h.contributors
        .iter()
        .any(|c| !is_blank(&c.name) && normalize_identity(&c.name) == owner_norm)
    {
        errors.push("owner listed as a contributor".to_string());
    }
    if is_blank(&h.objective) {
        errors.push("no objective".to_string());
    }
    if h.acceptance.is_empty() {
        errors.push("no acceptance criteria".to_string());
    }
    if h.write_scope.is_empty() {
        errors.push("no write scope".to_string());
    }
    if h.required_checks.is_empty() {
        errors.push("no required checks".to_string());
    }
    if h.contributors.iter().any(|c| is_blank(&c.name)) {
        errors.push("blank entry in contributors".to_string());
    }
    if h.contributors
        .iter()
        .any(|c| matches!(&c.family, Some(fam) if is_blank(fam)))
    {
        errors.push("blank contributor family".to_string());
    }
    for (field, list) in [
        ("acceptance", &h.acceptance),
        ("writeScope", &h.write_scope),
        ("requiredChecks", &h.required_checks),
    ] {
        if list.iter().any(|s| is_blank(s)) {
            errors.push(format!("blank entry in {}", field));
        }
    }
    let unique_checks: BTreeSet<String> = h
        .required_checks
        .iter()
        .map(|c| c.trim().to_string())
        .collect();
    if unique_checks.len() != h.required_checks.len() {
        errors.push("duplicate required check".to_string());
    }
    if is_blank(&h.return_to) {
        errors.push("nobody to return the result to".to_string());
    }
    errors
}

fn identity_and_scope_problems(input: &GateInput) -> Vec<String> {
    let mut reasons: Vec<String> = validate_handoff(&input.handoff)
        .into_iter()
        .map(|e| format!("handoff: {}", e))
        .collect();

    for (name, val) in [
        ("candidate digest", input.candidate.digest.as_str()),
        ("candidate author", input.candidate.author.as_str()),
        ("author family", input.candidate.author_family.as_str()),
        ("reviewer", input.review.reviewer.as_str()),
        ("reviewer family", input.review.reviewer_family.as_str()),
        ("reviewed digest", input.review.reviewed_digest.as_str()),
    ] {
        if is_blank(val) {
            reasons.push(format!("missing {}", name));
        }
    }

    if !is_blank(&input.candidate.digest) && !is_valid_sha256_digest(&input.candidate.digest) {
        reasons.push(format!(
            "invalid candidate digest format: {}",
            input.candidate.digest
        ));
    }
    if !is_blank(&input.review.reviewed_digest)
        && !is_valid_sha256_digest(&input.review.reviewed_digest)
    {
        reasons.push(format!(
            "invalid reviewed digest format: {}",
            input.review.reviewed_digest
        ));
    }

    if input.candidate.task_id.trim() != input.handoff.task_id.trim() {
        reasons.push("candidate is for a different task".to_string());
    }

    let owner_norm = normalize_identity(&input.handoff.owner);
    let author_norm = normalize_identity(&input.candidate.author);
    let reviewer_norm = normalize_identity(&input.review.reviewer);

    if !author_norm.is_empty() && !owner_norm.is_empty() && author_norm != owner_norm {
        reasons.push("candidate was not submitted by the owner".to_string());
    }

    let is_contributor = input
        .handoff
        .contributors
        .iter()
        .any(|c| normalize_identity(&c.name) == reviewer_norm);
    if !reviewer_norm.is_empty() && (reviewer_norm == owner_norm || is_contributor) {
        reasons.push("reviewer helped build the candidate".to_string());
    }

    for (who, raw) in [
        ("author".to_string(), input.candidate.author_family.as_str()),
        ("reviewer".to_string(), input.review.reviewer_family.as_str()),
    ]
    .into_iter()
    .chain(input.handoff.contributors.iter().filter_map(|c| {
        let family = c.family.as_deref()?;
        Some((format!("contributor {}", c.name.trim()), family))
    })) {
        if !is_blank(raw) && !is_known_family(raw) {
            reasons.push(format!(
                "unknown {} model family '{}' (known: {})",
                who,
                raw.trim(),
                KNOWN_FAMILIES.join(", ")
            ));
        }
    }

    let author_fam = normalize_family(&input.candidate.author_family);
    let reviewer_fam = normalize_family(&input.review.reviewer_family);
    if !author_fam.is_empty() && !reviewer_fam.is_empty() && reviewer_fam == author_fam {
        reasons.push("reviewer shares the author's model family".to_string());
    }

    // Bug B3 fix: enforce contributor model-family independence too!
    for contrib in &input.handoff.contributors {
        if let Some(cf) = &contrib.family {
            let cf_norm = normalize_family(cf);
            if !cf_norm.is_empty() && !reviewer_fam.is_empty() && cf_norm == reviewer_fam {
                reasons.push(format!(
                    "reviewer shares contributor {}'s model family ({})",
                    contrib.name.trim(),
                    cf_norm
                ));
            }
        }
    }

    if !is_blank(&input.candidate.digest)
        && !is_blank(&input.review.reviewed_digest)
        && input.review.reviewed_digest.trim() != input.candidate.digest.trim()
    {
        reasons.push("review is for a different artifact".to_string());
    }

    if input.round > 1 && input.previous_reviewer.is_none() {
        reasons.push("fix round without the previous reviewer on record".to_string());
    }
    if let Some(prev) = &input.previous_reviewer {
        let prev_norm = normalize_identity(prev);
        if prev_norm.is_empty() {
            reasons.push("blank previous reviewer".to_string());
        } else if !reviewer_norm.is_empty() && prev_norm != reviewer_norm {
            reasons.push("a fix must be rechecked by the reviewer who asked for it".to_string());
        }
    }

    // Bug B1 fix: enforce Handoff.write_scope globs against every touched path (including deletions!).
    if !input.handoff.write_scope.is_empty() && !input.candidate.touched_paths.is_empty() {
        let violations =
            find_out_of_scope_paths(&input.handoff.write_scope, &input.candidate.touched_paths);
        for v in violations {
            reasons.push(format!(
                "write scope violation: '{}' is outside allowed scope [{}]",
                v,
                input.handoff.write_scope.join(", ")
            ));
        }
    }

    reasons
}

fn evidence_problems(input: &GateInput) -> Vec<String> {
    let mut reasons = Vec::new();
    let cand_digest = input.candidate.digest.trim();
    let current: Vec<&CheckResult> = input
        .checks
        .iter()
        .filter(|c| c.digest.trim() == cand_digest)
        .collect();

    for req_raw in &input.handoff.required_checks {
        let req = req_raw.trim();
        let statuses: BTreeSet<CheckGateStatus> = current
            .iter()
            .filter(|c| c.check_id.trim() == req)
            .map(|c| c.status)
            .collect();

        if statuses.is_empty() {
            let ran_stale = input
                .checks
                .iter()
                .any(|c| c.check_id.trim() == req && c.digest.trim() != cand_digest);
            if ran_stale {
                reasons.push(format!(
                    "check {}: stale result from an older artifact (no result for this artifact)",
                    req
                ));
            } else {
                reasons.push(format!("check {}: no result for this artifact", req));
            }
        } else if statuses.contains(&CheckGateStatus::FlakeDetected) || statuses.len() > 1 {
            reasons.push(format!("check {}: conflicting results", req));
        } else if !statuses.contains(&CheckGateStatus::Pass) {
            let only = statuses.iter().next().unwrap();
            reasons.push(format!("check {}: {}", req, only.as_str()));
        }
    }

    let req_set: BTreeSet<&str> = input
        .handoff
        .required_checks
        .iter()
        .map(|s| s.trim())
        .collect();
    // Bug B5 fix: deduplicate unrequired failure reasons via BTreeSet
    let mut unreq_failed = BTreeSet::new();
    for c in &current {
        let cid = c.check_id.trim();
        if !req_set.contains(cid)
            && matches!(
                c.status,
                CheckGateStatus::Fail | CheckGateStatus::FlakeDetected
            )
        {
            unreq_failed.insert((cid.to_string(), c.status.as_str()));
        }
    }
    for (cid, status_label) in unreq_failed {
        reasons.push(format!("check {} (not required): {}", cid, status_label));
    }

    for f in &input.review.findings {
        if f.severity != Severity::Suggestion {
            reasons.push(format!("{}: {}", f.severity.as_str(), f.issue));
        }
    }
    for u in &input.review.uncertainties {
        reasons.push(format!("uncertain: {}", u));
    }
    if input.review.verdict != Verdict::Accept {
        reasons.push(format!("reviewer verdict: {}", input.review.verdict.as_str()));
    }

    reasons
}

pub fn gate(input: &GateInput, max_rounds: u32) -> Result<Decision, GateRangeError> {
    if input.round < 1 {
        return Err(GateRangeError("round must be a positive integer".to_string()));
    }
    if max_rounds < 1 {
        return Err(GateRangeError(
            "maxRounds must be a positive integer".to_string(),
        ));
    }
    let invalid = identity_and_scope_problems(input);
    if !invalid.is_empty() {
        return Ok(Decision::Invalid { reasons: invalid });
    }

    let reasons = evidence_problems(input);
    if reasons.is_empty() {
        return Ok(Decision::Apply {
            digest: input.candidate.digest.trim().to_string(),
        });
    }
    if input.round >= max_rounds {
        return Ok(Decision::EscalateToHuman { reasons });
    }
    Ok(Decision::Revise { reasons })
}

// ---------------- Stateful Ledger-Backed Gate ----------------

#[derive(Debug, Clone)]
pub struct PersistedTaskState {
    pub handoff: Handoff,
    pub base_digest: String,
    pub round: u32,
    pub stop_round: u32,
    pub sticky_reviewer: Option<String>,
    pub escalated: bool,
    pub max_rounds: u32,
    /// `check_id` -> command, copied from `<brand>.toml` when the handoff was locked.
    pub check_commands: BTreeMap<String, String>,
    /// Tree digest of the latest gate decision, if that decision was `apply`.
    pub applied_digest: Option<String>,
}

impl Handoff {
    pub fn to_json(&self) -> Json {
        Json::object([
            ("task_id", Json::Str(self.task_id.clone())),
            ("owner", Json::Str(self.owner.clone())),
            (
                "contributors",
                Json::Array(
                    self.contributors
                        .iter()
                        .map(|c| {
                            Json::object([
                                ("name", Json::Str(c.name.clone())),
                                (
                                    "family",
                                    match &c.family {
                                        Some(f) => Json::Str(f.clone()),
                                        None => Json::Null,
                                    },
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("objective", Json::Str(self.objective.clone())),
            (
                "acceptance",
                Json::Array(self.acceptance.iter().cloned().map(Json::Str).collect()),
            ),
            (
                "write_scope",
                Json::Array(self.write_scope.iter().cloned().map(Json::Str).collect()),
            ),
            (
                "required_checks",
                Json::Array(
                    self.required_checks
                        .iter()
                        .cloned()
                        .map(Json::Str)
                        .collect(),
                ),
            ),
            ("return_to", Json::Str(self.return_to.clone())),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, String> {
        let get_str = |k: &str| -> Result<String, String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing string '{}'", k))
        };
        let get_str_list = |k: &str| -> Result<Vec<String>, String> {
            let arr = v
                .get(k)
                .and_then(|x| x.as_array())
                .ok_or_else(|| format!("missing array '{}'", k))?;
            arr.iter()
                .map(|x| {
                    x.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| format!("non-string in '{}'", k))
                })
                .collect()
        };
        let contribs_arr = v
            .get("contributors")
            .and_then(|x| x.as_array())
            .ok_or_else(|| "missing contributors".to_string())?;
        let mut contributors = Vec::new();
        for item in contribs_arr {
            if let Some(s) = item.as_str() {
                contributors.push(Contributor::parse_spec(s));
            } else {
                let name = item
                    .get("name")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| "missing contributor name".to_string())?
                    .to_string();
                let family = item
                    .get("family")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                contributors.push(Contributor { name, family });
            }
        }
        Ok(Self {
            task_id: get_str("task_id")?,
            owner: get_str("owner")?,
            contributors,
            objective: get_str("objective")?,
            acceptance: get_str_list("acceptance")?,
            write_scope: get_str_list("write_scope")?,
            required_checks: get_str_list("required_checks")?,
            return_to: get_str("return_to")?,
        })
    }
}

impl Review {
    pub fn to_json(&self) -> Json {
        Json::object([
            ("reviewer", Json::Str(self.reviewer.clone())),
            ("reviewer_family", Json::Str(self.reviewer_family.clone())),
            ("reviewed_digest", Json::Str(self.reviewed_digest.clone())),
            ("verdict", Json::Str(self.verdict.as_str().to_string())),
            (
                "findings",
                Json::Array(
                    self.findings
                        .iter()
                        .map(|f| {
                            Json::object([
                                ("severity", Json::Str(f.severity.as_str().to_string())),
                                ("issue", Json::Str(f.issue.clone())),
                                ("fix", Json::Str(f.fix.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "uncertainties",
                Json::Array(self.uncertainties.iter().cloned().map(Json::Str).collect()),
            ),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, String> {
        let reviewer = v
            .get("reviewer")
            .and_then(|x| x.as_str())
            .ok_or("missing reviewer")?
            .to_string();
        let reviewer_family = v
            .get("reviewer_family")
            .and_then(|x| x.as_str())
            .ok_or("missing reviewer_family")?
            .to_string();
        let reviewed_digest = v
            .get("reviewed_digest")
            .and_then(|x| x.as_str())
            .ok_or("missing reviewed_digest")?
            .to_string();
        let verdict_raw = v
            .get("verdict")
            .and_then(|x| x.as_str())
            .ok_or("missing verdict")?;
        let verdict = Verdict::from_str(verdict_raw).ok_or("invalid verdict")?;
        let mut findings = Vec::new();
        if let Some(arr) = v.get("findings").and_then(|x| x.as_array()) {
            for item in arr {
                let sev_s = item
                    .get("severity")
                    .and_then(|x| x.as_str())
                    .ok_or("missing finding severity")?;
                let severity = Severity::from_str(sev_s).ok_or("invalid finding severity")?;
                let issue = item
                    .get("issue")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let fix = item
                    .get("fix")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                findings.push(Finding {
                    severity,
                    issue,
                    fix,
                });
            }
        }
        let mut uncertainties = Vec::new();
        if let Some(arr) = v.get("uncertainties").and_then(|x| x.as_array()) {
            for u in arr {
                if let Some(s) = u.as_str() {
                    uncertainties.push(s.to_string());
                }
            }
        }
        Ok(Self {
            reviewer,
            reviewer_family,
            reviewed_digest,
            verdict,
            findings,
            uncertainties,
        })
    }
}

impl PersistedTaskState {
    pub fn to_json(&self) -> Json {
        Json::object([
            ("handoff", self.handoff.to_json()),
            ("base_digest", Json::Str(self.base_digest.clone())),
            ("round", Json::Int(self.round as i64)),
            ("stop_round", Json::Int(self.stop_round as i64)),
            (
                "sticky_reviewer",
                match &self.sticky_reviewer {
                    Some(r) => Json::Str(r.clone()),
                    None => Json::Null,
                },
            ),
            ("escalated", Json::Bool(self.escalated)),
            ("max_rounds", Json::Int(self.max_rounds as i64)),
            (
                "check_commands",
                Json::object(
                    self.check_commands
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::Str(v.clone()))),
                ),
            ),
            (
                "applied_digest",
                match &self.applied_digest {
                    Some(d) => Json::Str(d.clone()),
                    None => Json::Null,
                },
            ),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, String> {
        let handoff = Handoff::from_json(v.get("handoff").ok_or("missing handoff")?)?;
        let base_digest = v
            .get("base_digest")
            .and_then(|x| x.as_str())
            .ok_or("missing base_digest")?
            .to_string();
        let round = v
            .get("round")
            .and_then(|x| x.as_u64())
            .ok_or("missing round")? as u32;
        let stop_round = v
            .get("stop_round")
            .and_then(|x| x.as_u64())
            .unwrap_or(1) as u32;
        let sticky_reviewer = v
            .get("sticky_reviewer")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let escalated = v
            .get("escalated")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let max_rounds = v
            .get("max_rounds")
            .and_then(|x| x.as_u64())
            .unwrap_or(MAX_ROUNDS as u64) as u32;
        let mut check_commands = BTreeMap::new();
        if let Some(map) = v.get("check_commands").and_then(|x| x.as_object()) {
            for (id, run) in map {
                let run = run.as_str().ok_or("non-string in check_commands")?;
                check_commands.insert(id.clone(), run.to_string());
            }
        }
        let applied_digest = v
            .get("applied_digest")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        Ok(Self {
            handoff,
            base_digest,
            round,
            stop_round,
            sticky_reviewer,
            escalated,
            max_rounds,
            check_commands,
            applied_digest,
        })
    }
}

/// Stateful ledger-backed gate controller preventing round resets, reviewer shopping,
/// unattested check injection, and out-of-scope edits/deletions.
pub struct LedgerGate<'a> {
    pub ledger: &'a Ledger,
}

impl<'a> LedgerGate<'a> {
    pub fn new(ledger: &'a Ledger) -> Self {
        Self { ledger }
    }

    /// Ends the active handoff and records why. The CLI only reaches this from an interactive
    /// terminal; the pre-tool hook denies it to agents.
    pub fn clear_handoff(&self, reason: &str) -> Result<(), LedgerError> {
        let task_id = self
            .ledger
            .read_signed_state()?
            .and_then(|s| PersistedTaskState::from_json(&s).ok())
            .map(|s| s.handoff.task_id)
            .unwrap_or_default();
        self.ledger.append(
            "handoff_cleared",
            Json::object([
                ("task_id", Json::Str(task_id)),
                ("reason", Json::Str(reason.to_string())),
            ]),
        )?;
        self.ledger.remove_signed_state()
    }

    /// Locks a new `Handoff` against the current live `O_NOFOLLOW` workspace snapshot (`base_digest`).
    pub fn lock_handoff(&self, handoff: Handoff, max_rounds: u32) -> Result<PersistedTaskState, LedgerError> {
        let errs = validate_handoff(&handoff);
        if !errs.is_empty() {
            return Err(LedgerError::Io(format!(
                "invalid handoff: {}",
                errs.join("; ")
            )));
        }
        let base_snap =
            freeze_workspace(&self.ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
        // An open handoff keeps its scope, checks and round count until the gate applies it to
        // this exact tree or a human clears it.
        if let Some(active) = self.load_state()? {
            if active.applied_digest.as_deref() != Some(base_snap.digest.as_str()) {
                return Err(LedgerError::Io(format!(
                    "handoff '{}' is still active; a human must clear it first",
                    active.handoff.task_id
                )));
            }
        }
        self.ledger.save_snapshot(&base_snap)?;
        let mut check_commands =
            load_check_commands(&self.ledger.workspace_root).map_err(LedgerError::Io)?;
        check_commands.retain(|id, _| handoff.required_checks.iter().any(|r| r.trim() == id));

        let state = PersistedTaskState {
            handoff: handoff.clone(),
            base_digest: base_snap.digest.clone(),
            round: 1,
            stop_round: 1,
            sticky_reviewer: None,
            escalated: false,
            max_rounds: max_rounds.max(1),
            check_commands,
            applied_digest: None,
        };
        self.ledger.write_signed_state(&state.to_json())?;
        self.ledger.append(
            "handoff_locked",
            Json::object([
                ("task_id", Json::Str(handoff.task_id.clone())),
                ("owner", Json::Str(handoff.owner.clone())),
                ("base_digest", Json::Str(base_snap.digest)),
                ("max_rounds", Json::Int(state.max_rounds as i64)),
            ]),
        )?;
        Ok(state)
    }

    pub fn load_state(&self) -> Result<Option<PersistedTaskState>, LedgerError> {
        let Some(json) = self.ledger.read_signed_state()? else {
            // Deleting state.json must not look the same as never having locked a handoff.
            let records = self.ledger.read_verified()?;
            let last = records.iter().rev().find(|r| {
                matches!(
                    r.kind.as_str(),
                    "handoff_locked" | "handoff_cleared" | "ledger_reset"
                )
            });
            return match last {
                Some(r) if r.kind == "handoff_locked" => Err(LedgerError::IntegrityFailure {
                    seq: r.seq,
                    reason: "a handoff is locked but state.json is missing".to_string(),
                }),
                _ => Ok(None),
            };
        };
        let parsed = PersistedTaskState::from_json(&json).map_err(LedgerError::Json)?;
        Ok(Some(parsed))
    }

    /// Evaluates the live workspace snapshot against the locked `Handoff`, attested ledger
    /// check witnesses, and `review`, advancing persistent `round` & `sticky_reviewer`.
    pub fn evaluate_live(
        &self,
        author: &str,
        author_family: &str,
        review: Review,
    ) -> Result<(Decision, PersistedTaskState), LedgerError> {
        let mut state = self
            .load_state()?
            .ok_or_else(|| LedgerError::Io("no active handoff locked in ledger".to_string()))?;

        if state.escalated {
            let decision = Decision::EscalateToHuman {
                reasons: vec![format!(
                    "task '{}' already reached MAX_ROUNDS ({}) and is locked pending human intervention",
                    state.handoff.task_id, state.max_rounds
                )],
            };
            return Ok((decision, state));
        }

        let base_snap = self.ledger.load_snapshot(&state.base_digest)?;
        let cand_snap =
            freeze_workspace(&self.ledger.workspace_root, &[]).map_err(LedgerError::Freeze)?;
        self.ledger.save_snapshot(&cand_snap)?;
        let diff = diff_snapshots(&base_snap, &cand_snap);
        let touched_paths = diff.touched_paths();

        let records = self.ledger.read_verified()?;
        let mut attested_checks = Vec::new();
        for rec in &records {
            if rec.kind == "check_witnessed" && record_matches_binding(rec, &state.check_commands) {
                if let (Some(cid), Some(tree_dig), Some(exit_code), Some(blob_dig)) = (
                    rec.payload.get("check_id").and_then(|v| v.as_str()),
                    rec.payload.get("tree_digest").and_then(|v| v.as_str()),
                    rec.payload.get("exit_code").and_then(|v| v.as_i64()),
                    rec.payload.get("output_sha256").and_then(|v| v.as_str()),
                ) {
                    // Verify raw output blob still exists and matches its hash!
                    self.ledger.read_verified_blob(blob_dig)?;
                    let status = if exit_code == 0 {
                        CheckGateStatus::Pass
                    } else {
                        CheckGateStatus::Fail
                    };
                    attested_checks.push(CheckResult {
                        check_id: cid.to_string(),
                        digest: tree_dig.to_string(),
                        status,
                    });
                }
            }
        }

        let input = GateInput {
            handoff: state.handoff.clone(),
            candidate: Candidate {
                task_id: state.handoff.task_id.clone(),
                digest: cand_snap.digest.clone(),
                author: author.to_string(),
                author_family: author_family.to_string(),
                touched_paths: touched_paths.clone(),
            },
            checks: attested_checks,
            review: review.clone(),
            round: state.round,
            previous_reviewer: state.sticky_reviewer.clone(),
        };

        let decision =
            gate(&input, state.max_rounds).map_err(|e| LedgerError::Io(e.to_string()))?;

        state.applied_digest = match &decision {
            Decision::Apply { digest } => Some(digest.clone()),
            _ => None,
        };
        match &decision {
            Decision::Apply { .. } => {
                if state.sticky_reviewer.is_none() {
                    state.sticky_reviewer = Some(normalize_identity(&review.reviewer));
                }
            }
            Decision::Revise { .. } => {
                if state.sticky_reviewer.is_none() {
                    state.sticky_reviewer = Some(normalize_identity(&review.reviewer));
                }
                state.round += 1;
            }
            Decision::EscalateToHuman { .. } => {
                if state.sticky_reviewer.is_none() {
                    state.sticky_reviewer = Some(normalize_identity(&review.reviewer));
                }
                state.escalated = true;
            }
            Decision::Invalid { .. } => {
                // Invalid identity/scope submissions do not overwrite sticky_reviewer!
            }
        }

        self.ledger.write_signed_state(&state.to_json())?;
        self.ledger.append(
            "gate_evaluated",
            Json::object([
                ("task_id", Json::Str(state.handoff.task_id.clone())),
                ("candidate_digest", Json::Str(cand_snap.digest)),
                (
                    "touched_paths",
                    Json::Array(touched_paths.into_iter().map(Json::Str).collect()),
                ),
                ("round", Json::Int(input.round as i64)),
                ("author", Json::Str(normalize_identity(author))),
                ("author_family", Json::Str(normalize_family(author_family))),
                ("reviewer", Json::Str(normalize_identity(&review.reviewer))),
                (
                    "reviewer_family",
                    Json::Str(normalize_family(&review.reviewer_family)),
                ),
                ("decision", decision.to_json()),
            ]),
        )?;

        Ok((decision, state))
    }
}
