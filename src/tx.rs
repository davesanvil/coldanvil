//! Durable, rollback-first external state machine (`rollback.py` hardened port).
//!
//! Fixes all 6 `rollback.py` soundness & data-corruption bugs (`#9`):
//! 1. **Per-key `landed(apply_op_id)` provenance in `PARTIAL` rollback**: a mid-apply `Conflict` on
//!    untouched key `"b"` (`"theirs"`) NEVER bricks rollback of landed key `"a"`!
//! 2. **Provenance-verified `_classify()`**: a lost `Conflict`/`Refused` where a concurrent writer
//!    wrote an identical `Item(v, deadline)` (`landed == false`) classifies as `NotApplied`, NEVER
//!    `Applied`, so `rollback()` can never delete another writer's live key!
//! 3. **`now.is_finite()` + monotonic clock check in `reconcile()`**: `NaN` / `±inf` or backwards
//!    clock jumps are rejected before touching state or target.
//! 4. **Rollback op-receipt verification on TTL expiry**: if `rollback()` timed out before reaching
//!    the target (`landed(rollback_op_id) == false`), waiting past TTL expiry classifies as `Partial`,
//!    NEVER falsely certifying an unexecuted rollback as `RolledBack`.
//! 5. **Phase-state synchronization**: a refused first rollback write that leaves all `apply` writes
//!    intact resets `phase = Phase::Apply` when returning `State::Applied`.
//! 6. **Per-key CAS + scoped target digest + `change_id` payload-digest binding + atomic disk WAL**:
//!    unrelated keys changing/expiring never cause false `RefusedDrift`; swapping payload under an
//!    existing `change_id` is rejected; crashes during `Unknown` recover full preimage from disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::sha256_prefixed;
use crate::json::Json;
use crate::ledger::atomic_write_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Planned,
    IntentRecorded,
    RefusedDrift,
    Applied,
    NotApplied,
    Partial,
    Unknown,
    RolledBack,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Planned => "planned",
            State::IntentRecorded => "intent_recorded",
            State::RefusedDrift => "refused_drift",
            State::Applied => "applied",
            State::NotApplied => "not_applied",
            State::Partial => "partial",
            State::Unknown => "unknown",
            State::RolledBack => "rolled_back",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "planned" => Some(State::Planned),
            "intent_recorded" => Some(State::IntentRecorded),
            "refused_drift" => Some(State::RefusedDrift),
            "applied" => Some(State::Applied),
            "not_applied" => Some(State::NotApplied),
            "partial" => Some(State::Partial),
            "unknown" => Some(State::Unknown),
            "rolled_back" => Some(State::RolledBack),
            _ => None,
        }
    }

    pub fn can_transition_to(self, next: State) -> bool {
        match self {
            State::Planned => matches!(next, State::IntentRecorded),
            State::IntentRecorded => matches!(
                next,
                State::Applied
                    | State::NotApplied
                    | State::Partial
                    | State::Unknown
                    | State::RefusedDrift
            ),
            State::Unknown => matches!(
                next,
                State::Applied | State::NotApplied | State::Partial | State::RolledBack
            ),
            State::NotApplied => matches!(next, State::IntentRecorded),
            State::Partial => matches!(next, State::RolledBack | State::Unknown),
            State::Applied => matches!(next, State::RolledBack | State::Unknown),
            State::RefusedDrift | State::RolledBack => false,
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub value: String,
    pub expires_at: f64,
}

impl Eq for Item {}

impl Item {
    pub fn new(value: impl Into<String>, expires_at: f64) -> Self {
        Self {
            value: value.into(),
            expires_at,
        }
    }

    pub fn same_item(&self, other: &Self) -> bool {
        self.value == other.value && self.expires_at.to_bits() == other.expires_at.to_bits()
    }

    pub fn to_json(&self) -> Json {
        Json::object([
            ("value", Json::Str(self.value.clone())),
            ("expires_at_bits", Json::Str(format!("{:016x}", self.expires_at.to_bits()))),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, String> {
        let value = v
            .get("value")
            .and_then(|x| x.as_str())
            .ok_or("missing item value")?
            .to_string();
        let bits_hex = v
            .get("expires_at_bits")
            .and_then(|x| x.as_str())
            .ok_or("missing expires_at_bits")?;
        let bits = u64::from_str_radix(bits_hex, 16).map_err(|e| e.to_string())?;
        let expires_at = f64::from_bits(bits);
        if !expires_at.is_finite() {
            return Err("non-finite expires_at in journal".to_string());
        }
        Ok(Self { value, expires_at })
    }
}

/// Scoped target state digest over ONLY `keys` (sorted, canonical, exact IEEE-754 expiry bits).
/// Unrelated keys changing or expiring elsewhere in the store do NOT invalidate `scoped_state_digest`!
pub fn scoped_state_digest<I, S>(live: &BTreeMap<String, Item>, keys: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let unique_sorted: BTreeSet<String> = keys.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut rows = Vec::with_capacity(unique_sorted.len());
    for k in unique_sorted {
        match live.get(&k) {
            Some(item) => rows.push(Json::Array(vec![
                Json::Str(k),
                Json::Str(item.value.clone()),
                Json::Str(format!("{:016x}", item.expires_at.to_bits())),
            ])),
            None => rows.push(Json::Array(vec![Json::Str(k), Json::Null])),
        }
    }
    sha256_prefixed(Json::Array(rows).to_canonical_string().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    Refused(String),
    Conflict(String),
    Timeout(String),
    OpIdReused(String),
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetError::Refused(m) => write!(f, "Refused: {}", m),
            TargetError::Conflict(m) => write!(f, "Conflict: {}", m),
            TargetError::Timeout(m) => write!(f, "Timeout: {}", m),
            TargetError::OpIdReused(m) => write!(f, "OpIdReused: {}", m),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TargetSnapshot {
    pub key_versions: BTreeMap<String, u64>,
    pub live_items: BTreeMap<String, Item>,
}

/// Abstract external system supporting per-key CAS versions, server-owned expiry, and op-id receipts.
pub trait TargetStore {
    fn read(&self, now: f64) -> TargetSnapshot;
    fn landed(&self, op_id: &str) -> bool;
    fn write_key(
        &mut self,
        key: &str,
        item: Option<Item>,
        if_key_version: u64,
        op_id: &str,
    ) -> Result<u64, TargetError>;
}

pub type PostWriteHook = Box<dyn FnMut(&mut KvTarget, &str, &Option<Item>, &str) -> Result<(), TargetError>>;

/// Per-key versioned CAS target (in-memory or JSON-file backed) with configurable fault injection
/// (`refuse_after`, `hang_after_write`, `fail_before_write_on_rollback`, racing writer hooks).
pub struct KvTarget {
    pub items: BTreeMap<String, Item>,
    pub key_versions: BTreeMap<String, u64>,
    pub refuse_after: Option<usize>,
    pub hang_after_write: bool,
    pub hang_before_write: bool,
    pub writes: usize,
    receipts: BTreeMap<String, (String, Option<Item>)>,
    backing_file: Option<PathBuf>,
    on_after_write: Option<PostWriteHook>,
}

impl Default for KvTarget {
    fn default() -> Self {
        Self::new()
    }
}

impl KvTarget {
    pub fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            key_versions: BTreeMap::new(),
            refuse_after: None,
            hang_after_write: false,
            hang_before_write: false,
            writes: 0,
            receipts: BTreeMap::new(),
            backing_file: None,
            on_after_write: None,
        }
    }

    pub fn with_items<I>(initial: I) -> Self
    where
        I: IntoIterator<Item = (&'static str, Item)>,
    {
        let mut t = Self::new();
        for (k, v) in initial {
            t.items.insert(k.to_string(), v);
            t.key_versions.insert(k.to_string(), 1);
        }
        t
    }

    pub fn open_file(path: &Path) -> Result<Self, String> {
        let mut t = Self::new();
        t.backing_file = Some(path.to_path_buf());
        if path.exists() {
            let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let val = Json::parse(&raw).map_err(|e| e.to_string())?;
            if let Some(items_obj) = val.get("items").and_then(|x| x.as_object()) {
                for (k, iv) in items_obj {
                    t.items.insert(k.clone(), Item::from_json(iv)?);
                }
            }
            if let Some(kv_obj) = val.get("key_versions").and_then(|x| x.as_object()) {
                for (k, vv) in kv_obj {
                    if let Some(ver) = vv.as_u64() {
                        t.key_versions.insert(k.clone(), ver);
                    }
                }
            }
            if let Some(rec_obj) = val.get("receipts").and_then(|x| x.as_object()) {
                for (op_id, rv) in rec_obj {
                    let key = rv
                        .get("key")
                        .and_then(|x| x.as_str())
                        .ok_or("missing receipt key")?
                        .to_string();
                    let item = match rv.get("item") {
                        Some(Json::Null) | None => None,
                        Some(iv) => Some(Item::from_json(iv)?),
                    };
                    t.receipts.insert(op_id.clone(), (key, item));
                }
            }
            t.writes = val.get("writes").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        }
        Ok(t)
    }

    fn flush_if_backed(&self) {
        let Some(ref path) = self.backing_file else {
            return;
        };
        let mut items_map = BTreeMap::new();
        for (k, v) in &self.items {
            items_map.insert(k.clone(), v.to_json());
        }
        let mut kv_map = BTreeMap::new();
        for (k, ver) in &self.key_versions {
            kv_map.insert(k.clone(), Json::Int(*ver as i64));
        }
        let mut rec_map = BTreeMap::new();
        for (op_id, (key, opt_item)) in &self.receipts {
            rec_map.insert(
                op_id.clone(),
                Json::object([
                    ("key", Json::Str(key.clone())),
                    (
                        "item",
                        match opt_item {
                            Some(it) => it.to_json(),
                            None => Json::Null,
                        },
                    ),
                ]),
            );
        }
        let doc = Json::object([
            ("items", Json::Object(items_map)),
            ("key_versions", Json::Object(kv_map)),
            ("receipts", Json::Object(rec_map)),
            ("writes", Json::Int(self.writes as i64)),
        ]);
        let _ = atomic_write_bytes(path, doc.to_pretty_string().as_bytes());
    }

    pub fn set_after_write_hook(&mut self, hook: PostWriteHook) {
        self.on_after_write = Some(hook);
    }

    pub fn key_version(&self, key: &str) -> u64 {
        self.key_versions.get(key).copied().unwrap_or(0)
    }

    pub fn external_write(&mut self, key: &str, item: Option<Item>) {
        let ver = self.key_version(key);
        let op = format!("external/{}/{}", key, ver);
        let _ = self.write_key_internal(key, item, ver, &op, false);
    }

    fn write_key_internal(
        &mut self,
        key: &str,
        item: Option<Item>,
        if_key_version: u64,
        op_id: &str,
        run_hooks: bool,
    ) -> Result<u64, TargetError> {
        if let Some((prev_k, prev_item)) = self.receipts.get(op_id) {
            let same = prev_k == key
                && match (prev_item, &item) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.same_item(b),
                    _ => false,
                };
            if !same {
                return Err(TargetError::OpIdReused(format!(
                    "operation id {} reused for a different write",
                    op_id
                )));
            }
            return Ok(self.key_version(key));
        }

        if run_hooks && self.hang_before_write {
            return Err(TargetError::Timeout(
                "timed out before reaching target; operation did not land".to_string(),
            ));
        }

        let current_ver = self.key_version(key);
        if if_key_version != current_ver {
            return Err(TargetError::Conflict(format!(
                "key '{}': expected version {}, target is at {}",
                key, if_key_version, current_ver
            )));
        }
        if let Some(limit) = self.refuse_after {
            if self.writes >= limit {
                return Err(TargetError::Refused("write refused by target".to_string()));
            }
        }

        match &item {
            Some(v) => {
                self.items.insert(key.to_string(), v.clone());
            }
            None => {
                self.items.remove(key);
            }
        }
        let next_ver = current_ver + 1;
        self.key_versions.insert(key.to_string(), next_ver);
        self.writes += 1;
        self.receipts
            .insert(op_id.to_string(), (key.to_string(), item.clone()));
        self.flush_if_backed();

        if run_hooks {
            if let Some(mut hook) = self.on_after_write.take() {
                let res = hook(self, key, &item, op_id);
                self.on_after_write = Some(hook);
                res?;
            }
            if self.hang_after_write {
                return Err(TargetError::Timeout(
                    "no response; the write may or may not have landed".to_string(),
                ));
            }
        }
        Ok(next_ver)
    }
}

impl TargetStore for KvTarget {
    fn read(&self, now: f64) -> TargetSnapshot {
        let mut live_items = BTreeMap::new();
        if now.is_finite() {
            for (k, v) in &self.items {
                if v.expires_at > now {
                    live_items.insert(k.clone(), v.clone());
                }
            }
        }
        TargetSnapshot {
            key_versions: self.key_versions.clone(),
            live_items,
        }
    }

    fn landed(&self, op_id: &str) -> bool {
        self.receipts.contains_key(op_id)
    }

    fn write_key(
        &mut self,
        key: &str,
        item: Option<Item>,
        if_key_version: u64,
        op_id: &str,
    ) -> Result<u64, TargetError> {
        self.write_key_internal(key, item, if_key_version, op_id, true)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub change_id: String,
    pub writes: Vec<(String, String)>,
    pub reviewed_digest: String,
    pub ttl_s: f64,
}

impl Change {
    pub fn new<I, K, V>(
        change_id: impl Into<String>,
        writes: I,
        reviewed_digest: impl Into<String>,
        ttl_s: f64,
    ) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            change_id: change_id.into(),
            writes: writes
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            reviewed_digest: reviewed_digest.into(),
            ttl_s,
        }
    }

    /// Creates a `Change` pinned to the scoped preimage digest of `writes`'s keys on `target` at `now`.
    pub fn for_target<T: TargetStore, I, K, V>(
        target: &T,
        change_id: impl Into<String>,
        writes: I,
        ttl_s: f64,
        now: f64,
    ) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let vec_writes: Vec<(String, String)> = writes
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let snap = target.read(now);
        let digest = scoped_state_digest(&snap.live_items, vec_writes.iter().map(|(k, _)| k));
        Self {
            change_id: change_id.into(),
            writes: vec_writes,
            reviewed_digest: digest,
            ttl_s,
        }
    }

    pub fn keys(&self) -> Vec<&str> {
        self.writes.iter().map(|(k, _)| k.as_str()).collect()
    }

    /// Cryptographic binding over `(change_id, writes, reviewed_digest, ttl_s_bits)` (Bug A6 fix).
    pub fn payload_digest(&self) -> String {
        let writes_json: Vec<Json> = self
            .writes
            .iter()
            .map(|(k, v)| Json::Array(vec![Json::Str(k.clone()), Json::Str(v.clone())]))
            .collect();
        let doc = Json::object([
            ("change_id", Json::Str(self.change_id.clone())),
            ("writes", Json::Array(writes_json)),
            ("reviewed_digest", Json::Str(self.reviewed_digest.clone())),
            ("ttl_bits", Json::Str(format!("{:016x}", self.ttl_s.to_bits()))),
        ]);
        sha256_prefixed(doc.to_canonical_string().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub change_id: String,
    pub event: String,
    pub state: State,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Apply,
    Rollback,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Apply => "apply",
            Phase::Rollback => "rollback",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "apply" => Some(Phase::Apply),
            "rollback" => Some(Phase::Rollback),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IntentRecord {
    pub payload_digest: String,
    pub preimage: BTreeMap<String, Option<Item>>,
    pub planned: BTreeMap<String, Item>,
    pub rollback_plan_keys: Vec<String>,
    pub phase: Phase,
    pub last_observed_now: f64,
}

impl IntentRecord {
    fn original_at(&self, key: &str, now: f64) -> Option<Item> {
        match self.preimage.get(key).and_then(|opt| opt.as_ref()) {
            Some(pre) if pre.expires_at > now => Some(pre.clone()),
            _ => None,
        }
    }

    fn ours_at(&self, key: &str, now: f64) -> Option<Item> {
        match self.planned.get(key) {
            Some(ours) if ours.expires_at > now => Some(ours.clone()),
            _ => None,
        }
    }

    fn to_json(&self) -> Json {
        let mut pre_map = BTreeMap::new();
        for (k, opt) in &self.preimage {
            pre_map.insert(
                k.clone(),
                match opt {
                    Some(it) => it.to_json(),
                    None => Json::Null,
                },
            );
        }
        let mut plan_map = BTreeMap::new();
        for (k, it) in &self.planned {
            plan_map.insert(k.clone(), it.to_json());
        }
        Json::object([
            ("payload_digest", Json::Str(self.payload_digest.clone())),
            ("preimage", Json::Object(pre_map)),
            ("planned", Json::Object(plan_map)),
            (
                "rollback_plan_keys",
                Json::Array(
                    self.rollback_plan_keys
                        .iter()
                        .cloned()
                        .map(Json::Str)
                        .collect(),
                ),
            ),
            ("phase", Json::Str(self.phase.as_str().to_string())),
            (
                "last_observed_now_bits",
                Json::Str(format!("{:016x}", self.last_observed_now.to_bits())),
            ),
        ])
    }

    fn from_json(v: &Json) -> Result<Self, String> {
        let payload_digest = v
            .get("payload_digest")
            .and_then(|x| x.as_str())
            .ok_or("missing payload_digest")?
            .to_string();
        let mut preimage = BTreeMap::new();
        for (k, pv) in v
            .get("preimage")
            .and_then(|x| x.as_object())
            .ok_or("missing preimage")?
        {
            let opt = match pv {
                Json::Null => None,
                other => Some(Item::from_json(other)?),
            };
            preimage.insert(k.clone(), opt);
        }
        let mut planned = BTreeMap::new();
        for (k, iv) in v
            .get("planned")
            .and_then(|x| x.as_object())
            .ok_or("missing planned")?
        {
            planned.insert(k.clone(), Item::from_json(iv)?);
        }
        let mut rollback_plan_keys = Vec::new();
        if let Some(arr) = v.get("rollback_plan_keys").and_then(|x| x.as_array()) {
            for x in arr {
                if let Some(s) = x.as_str() {
                    rollback_plan_keys.push(s.to_string());
                }
            }
        }
        let phase_str = v
            .get("phase")
            .and_then(|x| x.as_str())
            .ok_or("missing phase")?;
        let phase = Phase::from_str(phase_str).ok_or("invalid phase")?;
        let now_bits_hex = v
            .get("last_observed_now_bits")
            .and_then(|x| x.as_str())
            .ok_or("missing last_observed_now_bits")?;
        let now_bits = u64::from_str_radix(now_bits_hex, 16).map_err(|e| e.to_string())?;
        let last_observed_now = f64::from_bits(now_bits);
        Ok(Self {
            payload_digest,
            preimage,
            planned,
            rollback_plan_keys,
            phase,
            last_observed_now,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    InvalidInput(String),
    IllegalTransition(String),
    RollbackRefused(String),
    PayloadMismatch(String),
    ClockRegression(String),
    TargetBug(String),
    Persistence(String),
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::InvalidInput(m) => write!(f, "invalid input: {}", m),
            TxError::IllegalTransition(m) => write!(f, "illegal transition: {}", m),
            TxError::RollbackRefused(m) => write!(f, "rollback refused: {}", m),
            TxError::PayloadMismatch(m) => write!(f, "change_id payload mismatch: {}", m),
            TxError::ClockRegression(m) => write!(f, "monotonic clock violation: {}", m),
            TxError::TargetBug(m) => write!(f, "target invariant error: {}", m),
            TxError::Persistence(m) => write!(f, "journal persistence error: {}", m),
        }
    }
}

impl std::error::Error for TxError {}

pub struct Executor<T: TargetStore> {
    pub target: T,
    journal_path: Option<PathBuf>,
    history: Vec<JournalEntry>,
    states: BTreeMap<String, State>,
    intents: BTreeMap<String, IntentRecord>,
}

impl<T: TargetStore> Executor<T> {
    pub fn new(target: T) -> Self {
        Self {
            target,
            journal_path: None,
            history: Vec::new(),
            states: BTreeMap::new(),
            intents: BTreeMap::new(),
        }
    }

    /// Opens or creates a durable file-backed WAL journal (`tx_journal.json`) surviving crashes.
    pub fn open_durable(target: T, journal_path: &Path) -> Result<Self, TxError> {
        let mut ex = Self {
            target,
            journal_path: Some(journal_path.to_path_buf()),
            history: Vec::new(),
            states: BTreeMap::new(),
            intents: BTreeMap::new(),
        };
        if journal_path.exists() {
            let raw =
                fs::read_to_string(journal_path).map_err(|e| TxError::Persistence(e.to_string()))?;
            let val = Json::parse(&raw).map_err(|e| TxError::Persistence(e.to_string()))?;
            if let Some(st_obj) = val.get("states").and_then(|x| x.as_object()) {
                for (cid, sv) in st_obj {
                    let s = sv
                        .as_str()
                        .and_then(State::from_str)
                        .ok_or_else(|| TxError::Persistence("corrupt state".to_string()))?;
                    ex.states.insert(cid.clone(), s);
                }
            }
            if let Some(in_obj) = val.get("intents").and_then(|x| x.as_object()) {
                for (cid, iv) in in_obj {
                    ex.intents.insert(
                        cid.clone(),
                        IntentRecord::from_json(iv).map_err(TxError::Persistence)?,
                    );
                }
            }
            if let Some(h_arr) = val.get("history").and_then(|x| x.as_array()) {
                for item in h_arr {
                    let cid = item
                        .get("change_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let event = item
                        .get("event")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let st = item
                        .get("state")
                        .and_then(|x| x.as_str())
                        .and_then(State::from_str)
                        .unwrap_or(State::Planned);
                    let detail = item
                        .get("detail")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    ex.history.push(JournalEntry {
                        change_id: cid,
                        event,
                        state: st,
                        detail,
                    });
                }
            }
        }
        Ok(ex)
    }

    fn flush_journal(&self) -> Result<(), TxError> {
        let Some(ref path) = self.journal_path else {
            return Ok(());
        };
        let mut st_map = BTreeMap::new();
        for (k, v) in &self.states {
            st_map.insert(k.clone(), Json::Str(v.as_str().to_string()));
        }
        let mut in_map = BTreeMap::new();
        for (k, v) in &self.intents {
            in_map.insert(k.clone(), v.to_json());
        }
        let hist_arr: Vec<Json> = self
            .history
            .iter()
            .map(|e| {
                Json::object([
                    ("change_id", Json::Str(e.change_id.clone())),
                    ("event", Json::Str(e.event.clone())),
                    ("state", Json::Str(e.state.as_str().to_string())),
                    ("detail", Json::Str(e.detail.clone())),
                ])
            })
            .collect();
        let doc = Json::object([
            ("states", Json::Object(st_map)),
            ("intents", Json::Object(in_map)),
            ("history", Json::Array(hist_arr)),
        ]);
        atomic_write_bytes(path, doc.to_pretty_string().as_bytes())
            .map_err(|e| TxError::Persistence(e.to_string()))
    }

    pub fn history(&self) -> &[JournalEntry] {
        &self.history
    }

    pub fn state(&self, change_id: &str) -> State {
        self.states.get(change_id).copied().unwrap_or(State::Planned)
    }

    pub fn intent_phase(&self, change_id: &str) -> Option<Phase> {
        self.intents.get(change_id).map(|i| i.phase)
    }

    /// Lists all changes currently quarantined in `Unknown` or `Partial` (used by `PreToolUse` hooks).
    pub fn quarantined_changes(&self) -> Vec<(String, State)> {
        self.states
            .iter()
            .filter_map(|(cid, &st)| {
                if matches!(st, State::Unknown | State::Partial) {
                    Some((cid.clone(), st))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Canonical non-colliding JSON-array operation id: `["<change_id>","<phase>","<key>"]`.
    pub fn op_id(change_id: &str, phase: Phase, key: &str) -> String {
        Json::Array(vec![
            Json::Str(change_id.to_string()),
            Json::Str(phase.as_str().to_string()),
            Json::Str(key.to_string()),
        ])
        .to_canonical_string()
    }

    fn verify_payload_and_clock(&mut self, ch: &Change, now: f64) -> Result<(), TxError> {
        if !now.is_finite() {
            return Err(TxError::InvalidInput("now must be finite".to_string()));
        }
        if let Some(existing) = self.intents.get(&ch.change_id) {
            if existing.payload_digest != ch.payload_digest() {
                return Err(TxError::PayloadMismatch(format!(
                    "change_id '{}' is already bound to a different Change payload",
                    ch.change_id
                )));
            }
            if now < existing.last_observed_now {
                return Err(TxError::ClockRegression(format!(
                    "change_id '{}': now ({}) < last_observed_now ({})",
                    ch.change_id, now, existing.last_observed_now
                )));
            }
        }
        if let Some(existing) = self.intents.get_mut(&ch.change_id) {
            existing.last_observed_now = now;
        }
        Ok(())
    }

    fn move_state(
        &mut self,
        change_id: &str,
        next: State,
        event: &str,
        detail: impl Into<String>,
    ) -> Result<State, TxError> {
        let old = self.state(change_id);
        if !old.can_transition_to(next) {
            return Err(TxError::IllegalTransition(format!(
                "{}: {} -> {}",
                change_id, old, next
            )));
        }
        self.states.insert(change_id.to_string(), next);
        self.history.push(JournalEntry {
            change_id: change_id.to_string(),
            event: event.to_string(),
            state: next,
            detail: detail.into(),
        });
        self.flush_journal()?;
        Ok(next)
    }

    fn add_note(
        &mut self,
        change_id: &str,
        event: &str,
        detail: impl Into<String>,
    ) -> Result<(), TxError> {
        let st = self.state(change_id);
        self.history.push(JournalEntry {
            change_id: change_id.to_string(),
            event: event.to_string(),
            state: st,
            detail: detail.into(),
        });
        self.flush_journal()
    }

    pub fn apply(&mut self, ch: &Change, now: f64) -> Result<State, TxError> {
        if ch.change_id.trim().is_empty() {
            return Err(TxError::InvalidInput("change_id must be non-empty".to_string()));
        }
        if ch.writes.is_empty() {
            return Err(TxError::InvalidInput(
                "a change writes at least one key".to_string(),
            ));
        }
        let mut unique_keys = BTreeSet::new();
        for (k, _) in &ch.writes {
            if k.is_empty() || !unique_keys.insert(k.as_str()) {
                return Err(TxError::InvalidInput(
                    "each key in writes must be non-empty and unique".to_string(),
                ));
            }
        }
        let deadline = now + ch.ttl_s;
        if !(now.is_finite() && ch.ttl_s > 0.0 && deadline.is_finite() && deadline > now) {
            return Err(TxError::InvalidInput(
                "now must be finite, ttl_s positive, and now + ttl_s a finite later time"
                    .to_string(),
            ));
        }

        let current_state = self.state(&ch.change_id);
        if !current_state.can_transition_to(State::IntentRecorded) {
            return Err(TxError::IllegalTransition(format!(
                "{}: cannot apply from {}",
                ch.change_id, current_state
            )));
        }

        // Bug A6 fix: verify payload_digest matches if retrying from NOT_APPLIED!
        self.verify_payload_and_clock(ch, now)?;

        let snap = self.target.read(now);
        let observed = scoped_state_digest(&snap.live_items, ch.keys());

        let mut preimage = BTreeMap::new();
        let mut planned = BTreeMap::new();
        for (k, v) in &ch.writes {
            preimage.insert(k.clone(), snap.live_items.get(k).cloned());
            planned.insert(k.clone(), Item::new(v.clone(), deadline));
        }

        self.intents.insert(
            ch.change_id.clone(),
            IntentRecord {
                payload_digest: ch.payload_digest(),
                preimage,
                planned,
                rollback_plan_keys: Vec::new(),
                phase: Phase::Apply,
                last_observed_now: now,
            },
        );
        // Record durable WAL intent BEFORE any write side-effect!
        self.move_state(
            &ch.change_id,
            State::IntentRecorded,
            "intent",
            format!("observed {}", &observed[..19.min(observed.len())]),
        )?;

        if observed != ch.reviewed_digest {
            return self.move_state(
                &ch.change_id,
                State::RefusedDrift,
                "drift",
                "live state of target keys differs from reviewed state",
            );
        }

        for (k, v) in &ch.writes {
            let expected_ver = snap.key_versions.get(k).copied().unwrap_or(0);
            let item = Item::new(v.clone(), deadline);
            let op = Self::op_id(&ch.change_id, Phase::Apply, k);
            match self
                .target
                .write_key(k, Some(item), expected_ver, &op)
            {
                Ok(_) => {}
                Err(TargetError::Timeout(msg)) => {
                    return self.move_state(&ch.change_id, State::Unknown, "timeout", msg);
                }
                Err(TargetError::Refused(msg)) => {
                    self.add_note(&ch.change_id, "write-stopped", format!("Refused: {}", msg))?;
                    break;
                }
                Err(TargetError::Conflict(msg)) => {
                    self.add_note(&ch.change_id, "write-stopped", format!("Conflict: {}", msg))?;
                    break;
                }
                Err(TargetError::OpIdReused(msg)) => {
                    return Err(TxError::TargetBug(msg));
                }
            }
        }

        self.classify(&ch.change_id, now, "apply")
    }

    /// Bug A3 fix: validates `now.is_finite()` and clock monotonicity BEFORE touching state.
    pub fn reconcile(&mut self, ch: &Change, now: f64) -> Result<State, TxError> {
        self.verify_payload_and_clock(ch, now)?;
        self.reconcile_by_id(&ch.change_id, now)
    }

    /// Reconciles an `Unknown` transaction from its durable WAL `IntentRecord` by `change_id`.
    pub fn reconcile_by_id(&mut self, change_id: &str, now: f64) -> Result<State, TxError> {
        if !now.is_finite() {
            return Err(TxError::InvalidInput("now must be finite".to_string()));
        }
        if self.state(change_id) != State::Unknown {
            return Err(TxError::IllegalTransition(format!(
                "{}: reconcile is for unknown, state is {}",
                change_id,
                self.state(change_id)
            )));
        }
        if let Some(existing) = self.intents.get_mut(change_id) {
            if now < existing.last_observed_now {
                return Err(TxError::ClockRegression(format!(
                    "change_id '{}': now ({}) < last_observed_now ({})",
                    change_id, now, existing.last_observed_now
                )));
            }
            existing.last_observed_now = now;
        }
        self.classify(change_id, now, "reconcile")
    }

    pub fn rollback(&mut self, ch: &Change, now: f64) -> Result<State, TxError> {
        if !now.is_finite() {
            return Err(TxError::InvalidInput("now must be finite".to_string()));
        }
        let st = self.state(&ch.change_id);
        if !matches!(st, State::Applied | State::Partial) {
            return Err(TxError::RollbackRefused(format!(
                "{}: cannot roll back from {}",
                ch.change_id, st
            )));
        }
        self.verify_payload_and_clock(ch, now)?;
        self.rollback_by_id(&ch.change_id, now)
    }

    /// Rolls back an `Applied` or `Partial` transaction from its durable WAL `IntentRecord` by `change_id`.
    pub fn rollback_by_id(&mut self, change_id: &str, now: f64) -> Result<State, TxError> {
        if !now.is_finite() {
            return Err(TxError::InvalidInput("now must be finite".to_string()));
        }
        let st = self.state(change_id);
        if !matches!(st, State::Applied | State::Partial) {
            return Err(TxError::RollbackRefused(format!(
                "{}: cannot roll back from {}",
                change_id, st
            )));
        }
        if let Some(existing) = self.intents.get_mut(change_id) {
            if now < existing.last_observed_now {
                return Err(TxError::ClockRegression(format!(
                    "change_id '{}': now ({}) < last_observed_now ({})",
                    change_id, now, existing.last_observed_now
                )));
            }
            existing.last_observed_now = now;
        }

        let snap = self.target.read(now);
        let mut plan: Vec<(String, Option<Item>, u64)> = Vec::new();
        {
            let intent = self
                .intents
                .get(change_id)
                .ok_or_else(|| TxError::RollbackRefused("missing intent".to_string()))?;

            // Bug A1 & A2 fix: ONLY validate & restore keys where THIS change's apply op actually landed!
            for k in intent.planned.keys() {
                let apply_op = Self::op_id(change_id, Phase::Apply, k);
                if !self.target.landed(&apply_op) {
                    continue;
                }
                let original = intent.original_at(k, now);
                let ours_now = intent.ours_at(k, now);
                let live_val = snap.live_items.get(k);

                let matches_ours = match (live_val, &ours_now) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.same_item(b),
                    _ => false,
                };
                let matches_original = match (live_val, &original) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.same_item(b),
                    _ => false,
                };

                if !matches_ours && !matches_original {
                    let msg = format!("key {} changed since this change wrote it", k);
                    self.add_note(change_id, "rollback-refused", &msg)?;
                    return Err(TxError::RollbackRefused(format!(
                        "{}: {}",
                        change_id, msg
                    )));
                }

                if !matches_original {
                    let ver = snap.key_versions.get(k).copied().unwrap_or(0);
                    plan.push((k.clone(), original, ver));
                }
            }
        }

        {
            let intent = self.intents.get_mut(change_id).unwrap();
            intent.phase = Phase::Rollback;
            intent.rollback_plan_keys = plan.iter().map(|(k, _, _)| k.clone()).collect();
        }
        self.add_note(
            change_id,
            "rollback-intent",
            format!("{} key(s) to restore", plan.len()),
        )?;

        for (k, restore_item, expected_ver) in plan {
            let rb_op = Self::op_id(change_id, Phase::Rollback, &k);
            match self
                .target
                .write_key(&k, restore_item, expected_ver, &rb_op)
            {
                Ok(_) => {}
                Err(TargetError::Timeout(msg)) => {
                    return self.move_state(change_id, State::Unknown, "rollback-timeout", msg);
                }
                Err(TargetError::Refused(msg)) => {
                    self.move_state(
                        change_id,
                        State::Unknown,
                        "rollback-stopped",
                        format!("Refused: {}", msg),
                    )?;
                    return self.classify(change_id, now, "reconcile");
                }
                Err(TargetError::Conflict(msg)) => {
                    self.move_state(
                        change_id,
                        State::Unknown,
                        "rollback-stopped",
                        format!("Conflict: {}", msg),
                    )?;
                    return self.classify(change_id, now, "reconcile");
                }
                Err(TargetError::OpIdReused(msg)) => {
                    return Err(TxError::TargetBug(msg));
                }
            }
        }

        self.move_state(change_id, State::Unknown, "rollback-written", "")?;
        self.classify(change_id, now, "rollback")
    }

    fn classify(&mut self, change_id: &str, now: f64, via: &str) -> Result<State, TxError> {
        let snap = self.target.read(now);
        let (next_state, detail, reset_phase_to_apply) = {
            let intent = self
                .intents
                .get(change_id)
                .ok_or_else(|| TxError::Persistence("missing intent during classify".to_string()))?;

            let mut apply_landed_keys = Vec::new();
            let mut ours_landed_and_live = 0usize;

            for k in intent.planned.keys() {
                let apply_op = Self::op_id(change_id, Phase::Apply, k);
                if self.target.landed(&apply_op) {
                    apply_landed_keys.push(k.clone());
                    if let (Some(live_it), Some(planned_it)) =
                        (snap.live_items.get(k), intent.planned.get(k))
                    {
                        if live_it.same_item(planned_it) {
                            ours_landed_and_live += 1;
                        }
                    }
                }
            }

            let all_planned_rollbacks_landed = intent
                .rollback_plan_keys
                .iter()
                .all(|k| self.target.landed(&Self::op_id(change_id, Phase::Rollback, k)));

            let all_landed_restored_to_original = apply_landed_keys.iter().all(|k| {
                let expected_orig = intent.original_at(k, now);
                match (snap.live_items.get(k), &expected_orig) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.same_item(b),
                    _ => false,
                }
            });

            let total = intent.planned.len();
            let detail_msg = format!("{}/{} landed writes live", ours_landed_and_live, total);

            if intent.phase == Phase::Rollback
                && all_planned_rollbacks_landed
                && all_landed_restored_to_original
            {
                (State::RolledBack, detail_msg, false)
            } else if ours_landed_and_live == total {
                (State::Applied, detail_msg, true)
            } else if intent.phase == Phase::Apply && apply_landed_keys.is_empty() {
                (State::NotApplied, detail_msg, false)
            } else {
                (State::Partial, detail_msg, false)
            }
        };

        if reset_phase_to_apply {
            if let Some(intent) = self.intents.get_mut(change_id) {
                intent.phase = Phase::Apply;
                intent.rollback_plan_keys.clear();
            }
        }

        self.move_state(change_id, next_state, via, detail)
    }
}
