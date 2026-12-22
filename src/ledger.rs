//! Out-of-band SHA-256 hash-chained ledger (`.git/<brand>/ledger.jsonl`) with per-repo
//! `0600` HMAC witness tags, content-addressed output blobs, and atomic state persistence.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::brand::cli_name;
use crate::crypto::{
    create_private_dir_all, ct_eq, hmac_sha256_hex, is_valid_sha256_digest,
    load_or_create_hmac_key, sha256_hex, sha256_prefixed,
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
            load_or_create_hmac_key(&key_path).map_err(|e| {
                LedgerError::Io(format!("signing key {}: {}", key_path.display(), e))
            })?;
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

    /// Signed copy of the newest record's `seq` + `entry_hash`, kept next to the key rather than
    /// next to the ledger so that a shortened or deleted ledger does not verify.
    pub fn head_file(&self) -> PathBuf {
        self.key_path.with_extension("head")
    }

    fn write_head(&self, seq: u64, entry_hash: &str) -> Result<(), LedgerError> {
        let body = format!("{}|{}", seq, entry_hash);
        let tag = hmac_sha256_hex(&self.hmac_key, format!("head|{}", body).as_bytes());
        atomic_write_bytes(&self.head_file(), format!("{}|{}\n", body, tag).as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))
    }

    fn read_head(&self) -> Result<Option<(u64, String)>, LedgerError> {
        let raw = match fs::read_to_string(self.head_file()) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LedgerError::Io(e.to_string())),
        };
        let parsed = raw.trim().rsplit_once('|').and_then(|(body, tag)| {
            let want = hmac_sha256_hex(&self.hmac_key, format!("head|{}", body).as_bytes());
            let (seq, hash) = body.split_once('|')?;
            ct_eq(want.as_bytes(), tag.as_bytes()).then_some(())?;
            Some((seq.parse().ok()?, hash.to_string()))
        });
        parsed.map(Some).ok_or_else(|| LedgerError::IntegrityFailure {
            seq: 0,
            reason: "ledger head file is not valid".to_string(),
        })
    }

    /// Verifies the entire hash chain + per-record HMAC witness tags and returns all records.
    /// Fails if the ledger is shorter than, or differs from, the last recorded head.
    pub fn read_verified(&self) -> Result<Vec<LedgerRecord>, LedgerError> {
        // Head first: a concurrent append can then only make the ledger longer than the head.
        let head = self.read_head()?;
        let records = self.read_chain()?;
        let matches_head = match &head {
            Some((seq, hash)) => seq
                .checked_sub(1)
                .and_then(|i| records.get(i as usize))
                .is_some_and(|r| r.entry_hash == *hash),
            // The first append writes the ledger, then the head.
            None => records.len() <= 1,
        };
        if !matches_head {
            return Err(LedgerError::IntegrityFailure {
                seq: records.len() as u64,
                reason: match head {
                    Some((seq, _)) => format!(
                        "ledger does not contain recorded head {} (shortened, or this checkout was re-created)",
                        seq
                    ),
                    None => "ledger has records but its head file is missing".to_string(),
                },
            });
        }
        Ok(records)
    }

    fn read_chain(&self) -> Result<Vec<LedgerRecord>, LedgerError> {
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

    /// Takes the exclusive writer lock; released when the returned file is dropped.
    fn lock_writer(&self) -> Result<fs::File, LedgerError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.state_dir.join("ledger.lock"))
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        file.lock().map_err(|e| LedgerError::Io(e.to_string()))?;
        Ok(file)
    }

    /// Moves an unverifiable ledger and state aside and starts a new chain. The CLI only reaches
    /// this from an interactive terminal.
    pub fn archive_and_reset(&self, reason: &str) -> Result<PathBuf, LedgerError> {
        let archive = self.state_dir.join(format!("broken-{}", now_epoch_ms()));
        {
            let _lock = self.lock_writer()?;
            fs::create_dir(&archive).map_err(|e| LedgerError::Io(e.to_string()))?;
            for file in [self.ledger_file(), self.state_file(), self.head_file()] {
                let Some(name) = file.file_name() else { continue };
                match fs::copy(&file, archive.join(name)).and_then(|_| fs::remove_file(&file)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(LedgerError::Io(e.to_string()))
                    }
                    _ => {}
                }
            }
        }
        self.append(
            "ledger_reset",
            Json::object([("reason", Json::Str(reason.to_string()))]),
        )?;
        Ok(archive)
    }

    /// Verifies existing chain first, then appends and fsyncs a signed record under a lock.
    pub fn append(&self, kind: &str, payload: Json) -> Result<LedgerRecord, LedgerError> {
        let _lock = self.lock_writer()?;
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
        self.write_head(seq, &entry_hash)?;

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

    pub fn remove_signed_state(&self) -> Result<(), LedgerError> {
        match fs::remove_file(self.state_file()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(LedgerError::Io(e.to_string()))
            }
            _ => Ok(()),
        }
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
        if create_private_dir_all(&p).is_ok() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home)
            .join(".local")
            .join("state")
            .join(brand)
            .join("keys");
        if create_private_dir_all(&candidate).is_ok() {
            // Older releases created this directory with the default umask.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
            }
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
