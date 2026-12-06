//! Out-of-band SHA-256 hash-chained ledger (`.git/<brand>/ledger.jsonl`) with per-repo
//! `0600` HMAC witness tags, content-addressed output blobs, and atomic state persistence.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::brand::cli_name;
use crate::crypto::{
    ct_eq, hmac_sha256_hex, is_valid_sha256_digest, load_or_create_hmac_key, sha256_hex,
    sha256_prefixed,
};
use crate::freeze::{FreezeError, TreeSnapshot};
use crate::json::Json;

pub const GENESIS_PREV_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq)]
pub struct LedgerRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub prev_hash: String,
    pub kind: String,
    pub payload: Json,
    pub entry_hash: String,
    pub hmac_tag: String,
}

#[derive(Debug)]
pub enum LedgerError {
    Io(String),
    Json(String),
    IntegrityFailure { seq: u64, reason: String },
    BlobTampered { expected: String, actual: String },
    Freeze(FreezeError),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(e) => write!(f, "ledger I/O error: {}", e),
            LedgerError::Json(e) => write!(f, "ledger JSON error: {}", e),
            LedgerError::IntegrityFailure { seq, reason } => {
                write!(f, "ledger integrity failure at seq {}: {}", seq, reason)
            }
            LedgerError::BlobTampered { expected, actual } => {
                write!(
                    f,
                    "witness blob tampered: expected {}, computed {}",
                    expected, actual
                )
            }
            LedgerError::Freeze(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for LedgerError {}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolves the `.git/<brand>` state directory for `workspace` (or `<workspace>/.<brand>` if not a git repo),
/// and stores the `0600` HMAC witness key in `~/.local/state/<brand>/keys/` outside the workspace tree.
#[derive(Debug, Clone)]
pub struct Ledger {
    pub workspace_root: PathBuf,
    pub state_dir: PathBuf,
    pub key_path: PathBuf,
    hmac_key: [u8; 32],
}

impl Ledger {
    pub fn open(workspace_root: &Path) -> Result<Self, LedgerError> {
        let canon_root = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let brand = cli_name();
        let git_dir = canon_root.join(".git");
        let state_dir = if git_dir.is_dir() {
            git_dir.join(&brand)
        } else {
            canon_root.join(".git").join(&brand)
        };
        let key_dir = resolve_key_dir(&brand, &state_dir);
        let repo_id = &sha256_hex(canon_root.to_string_lossy().as_bytes())[..24];
        let key_path = key_dir.join(format!("{}.key", repo_id));
        Self::open_with_paths(canon_root, state_dir, key_path)
    }

    pub fn open_with_paths(
        workspace_root: PathBuf,
        state_dir: PathBuf,
        key_path: PathBuf,
    ) -> Result<Self, LedgerError> {
        fs::create_dir_all(state_dir.join("blobs")).map_err(|e| LedgerError::Io(e.to_string()))?;
        fs::create_dir_all(state_dir.join("snapshots"))
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        let hmac_key =
            load_or_create_hmac_key(&key_path).map_err(|e| LedgerError::Io(e.to_string()))?;
        Ok(Self {
            workspace_root,
            state_dir,
            key_path,
            hmac_key,
        })
    }

    pub fn hmac_key(&self) -> &[u8; 32] {
        &self.hmac_key
    }

    pub fn ledger_file(&self) -> PathBuf {
        self.state_dir.join("ledger.jsonl")
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    pub fn tx_journal_file(&self) -> PathBuf {
        self.state_dir.join("tx_journal.json")
    }

    /// Verifies the entire hash chain + per-record HMAC witness tags and returns all records.
    pub fn read_verified(&self) -> Result<Vec<LedgerRecord>, LedgerError> {
        let path = self.ledger_file();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| LedgerError::Io(e.to_string()))?;
        let mut records = Vec::new();
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_PREV_HASH.to_string();

        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = Json::parse(trimmed).map_err(|e| {
                LedgerError::IntegrityFailure {
                    seq: expected_seq,
                    reason: format!("corrupt JSON on line {}: {}", line_idx + 1, e),
                }
            })?;
            let seq = val
                .get("seq")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq: expected_seq,
                    reason: "missing seq".to_string(),
                })?;
            if seq != expected_seq {
                return Err(LedgerError::IntegrityFailure {
                    seq,
                    reason: format!("sequence gap: expected {}, got {}", expected_seq, seq),
                });
            }
            let timestamp_ms = val
                .get("timestamp_ms")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing timestamp_ms".to_string(),
                })?;
            let prev_hash = val
                .get("prev_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing prev_hash".to_string(),
                })?
                .to_string();
            if prev_hash != expected_prev {
                return Err(LedgerError::IntegrityFailure {
                    seq,
                    reason: format!(
                        "broken hash link: expected prev_hash {}, got {}",
                        expected_prev, prev_hash
                    ),
                });
            }
            let kind = val
                .get("kind")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing kind".to_string(),
                })?
                .to_string();
            let payload = val
                .get("payload")
                .cloned()
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing payload".to_string(),
                })?;
            let entry_hash = val
                .get("entry_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing entry_hash".to_string(),
                })?
                .to_string();
            let hmac_tag = val
                .get("hmac_tag")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LedgerError::IntegrityFailure {
                    seq,
                    reason: "missing hmac_tag".to_string(),
                })?
                .to_string();

            let computed_hash = compute_entry_hash(seq, timestamp_ms, &prev_hash, &kind, &payload);
            if computed_hash != entry_hash {
                return Err(LedgerError::IntegrityFailure {
                    seq,
                    reason: "entry_hash mismatch (payload edited)".to_string(),
                });
            }
            let computed_hmac = hmac_sha256_hex(&self.hmac_key, entry_hash.as_bytes());
            if !ct_eq(computed_hmac.as_bytes(), hmac_tag.as_bytes()) {
                return Err(LedgerError::IntegrityFailure {
                    seq,
                    reason: "HMAC witness verification failed (forged entry)".to_string(),
                });
            }

            expected_seq += 1;
            expected_prev = entry_hash.clone();
            records.push(LedgerRecord {
                seq,
                timestamp_ms,
                prev_hash,
                kind,
                payload,
                entry_hash,
                hmac_tag,
            });
        }

        Ok(records)
    }

    /// Verifies existing chain first, then atomically appends and fsyncs a signed record.
    pub fn append(&self, kind: &str, payload: Json) -> Result<LedgerRecord, LedgerError> {
        let existing = self.read_verified()?;
        let seq = existing.last().map(|r| r.seq + 1).unwrap_or(1);
        let prev_hash = existing
            .last()
            .map(|r| r.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
        let timestamp_ms = now_epoch_ms();
        let entry_hash = compute_entry_hash(seq, timestamp_ms, &prev_hash, kind, &payload);
        let hmac_tag = hmac_sha256_hex(&self.hmac_key, entry_hash.as_bytes());

        let record_json = Json::object([
            ("seq", Json::Int(seq as i64)),
            ("timestamp_ms", Json::Int(timestamp_ms as i64)),
            ("prev_hash", Json::Str(prev_hash.clone())),
            ("kind", Json::Str(kind.to_string())),
            ("payload", payload.clone()),
            ("entry_hash", Json::Str(entry_hash.clone())),
            ("hmac_tag", Json::Str(hmac_tag.clone())),
        ]);

        let mut line = record_json.to_canonical_string();
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.ledger_file())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        file.write_all(line.as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        file.sync_data()
            .map_err(|e| LedgerError::Io(e.to_string()))?;

        Ok(LedgerRecord {
            seq,
            timestamp_ms,
            prev_hash,
            kind: kind.to_string(),
            payload,
            entry_hash,
            hmac_tag,
        })
    }

    pub fn head_hash(&self) -> Result<String, LedgerError> {
        let records = self.read_verified()?;
        Ok(records
            .last()
            .map(|r| r.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string()))
    }

    /// Stores raw command output in content-addressed `.git/<brand>/blobs/<hex>` and returns `sha256:<hex>`.
    pub fn store_blob(&self, data: &[u8]) -> Result<String, LedgerError> {
        let hex = sha256_hex(data);
        let digest = format!("sha256:{}", hex);
        let blob_path = self.state_dir.join("blobs").join(&hex);
        if !blob_path.exists() {
            atomic_write_bytes(&blob_path, data).map_err(|e| LedgerError::Io(e.to_string()))?;
        }
        Ok(digest)
    }

    /// Reads and cryptographically verifies a stored blob against its `sha256:<hex>` address.
    pub fn read_verified_blob(&self, digest: &str) -> Result<Vec<u8>, LedgerError> {
        if !is_valid_sha256_digest(digest) {
            return Err(LedgerError::Io(format!("invalid blob digest: {}", digest)));
        }
        let hex = &digest["sha256:".len()..];
        let blob_path = self.state_dir.join("blobs").join(hex);
        let bytes = fs::read(&blob_path)
            .map_err(|e| LedgerError::Io(format!("missing blob {}: {}", digest, e)))?;
        let actual = sha256_prefixed(&bytes);
        if actual != digest {
            return Err(LedgerError::BlobTampered {
                expected: digest.to_string(),
                actual,
            });
        }
        Ok(bytes)
    }

    pub fn save_snapshot(&self, snapshot: &TreeSnapshot) -> Result<(), LedgerError> {
        let hex = snapshot
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| LedgerError::Io("invalid snapshot digest".to_string()))?;
        let path = self
            .state_dir
            .join("snapshots")
            .join(format!("{}.json", hex));
        if !path.exists() {
            let encoded = snapshot.to_json().to_canonical_string();
            atomic_write_bytes(&path, encoded.as_bytes())
                .map_err(|e| LedgerError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub fn load_snapshot(&self, digest: &str) -> Result<TreeSnapshot, LedgerError> {
        if !is_valid_sha256_digest(digest) {
            return Err(LedgerError::Io(format!(
                "invalid snapshot digest: {}",
                digest
            )));
        }
        let hex = &digest["sha256:".len()..];
        let path = self
            .state_dir
            .join("snapshots")
            .join(format!("{}.json", hex));
        let raw = fs::read_to_string(&path)
            .map_err(|e| LedgerError::Io(format!("snapshot {} not found: {}", digest, e)))?;
        let val = Json::parse(&raw).map_err(|e| LedgerError::Json(e.to_string()))?;
        TreeSnapshot::from_json(&val).map_err(LedgerError::Freeze)
    }

    /// Saves HMAC-signed state JSON (`state.json`) so agents cannot reset `round` or `sticky_reviewer`.
    pub fn write_signed_state(&self, state_obj: &Json) -> Result<(), LedgerError> {
        let canonical = state_obj.to_canonical_string();
        let mac = hmac_sha256_hex(&self.hmac_key, canonical.as_bytes());
        let envelope = Json::object([
            ("state", state_obj.clone()),
            ("hmac_tag", Json::Str(mac)),
        ]);
        atomic_write_bytes(&self.state_file(), envelope.to_pretty_string().as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))
    }

    pub fn read_signed_state(&self) -> Result<Option<Json>, LedgerError> {
        let path = self.state_file();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path).map_err(|e| LedgerError::Io(e.to_string()))?;
        let env = Json::parse(&raw).map_err(|e| LedgerError::Json(e.to_string()))?;
        let state = env
            .get("state")
            .cloned()
            .ok_or_else(|| LedgerError::IntegrityFailure {
                seq: 0,
                reason: "state.json missing 'state'".to_string(),
            })?;
        let tag = env
            .get("hmac_tag")
            .and_then(|v| v.as_str())
            .ok_or_else(|| LedgerError::IntegrityFailure {
                seq: 0,
                reason: "state.json missing 'hmac_tag'".to_string(),
            })?;
        let expected_mac = hmac_sha256_hex(&self.hmac_key, state.to_canonical_string().as_bytes());
        if !ct_eq(expected_mac.as_bytes(), tag.as_bytes()) {
            return Err(LedgerError::IntegrityFailure {
                seq: 0,
                reason: "state.json HMAC mismatch (tampered round/handoff state)".to_string(),
            });
        }
        Ok(Some(state))
    }
}

fn compute_entry_hash(
    seq: u64,
    timestamp_ms: u64,
    prev_hash: &str,
    kind: &str,
    payload: &Json,
) -> String {
    let preimage = format!(
        "anvil-ledger-v1|{}|{}|{}|{}|{}",
        seq,
        timestamp_ms,
        prev_hash,
        kind,
        payload.to_canonical_string()
    );
    sha256_prefixed(preimage.as_bytes())
}

fn resolve_key_dir(brand: &str, fallback_state_dir: &Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("ANVIL_KEY_DIR") {
        let p = PathBuf::from(explicit);
        if fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home)
            .join(".local")
            .join("state")
            .join(brand)
            .join("keys");
        if fs::create_dir_all(&candidate).is_ok() {
            return candidate;
        }
    }
    fallback_state_dir.join("keys")
}

pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, target)
}
