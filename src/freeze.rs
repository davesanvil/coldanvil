//! Deterministic `O_NOFOLLOW` SHA-256 Merkle workspace snapshot, symlink-safe traversal,
//! exact tree diffing (additions, modifications, deletions), and path-boundary glob matching.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use crate::brand::TREE_DOMAIN_TAG;
use crate::crypto::{is_valid_sha256_digest, sha256_prefixed, Sha256};
use crate::json::Json;

#[cfg(all(unix, target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(unix, target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(unix, target_os = "macos"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        target_os = "macos"
    ))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    Regular,
    Symlink,
}

impl EntryKind {
    pub fn code(self) -> &'static str {
        match self {
            EntryKind::Regular => "F",
            EntryKind::Symlink => "L",
        }
    }

    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "F" => Some(EntryKind::Regular),
            "L" => Some(EntryKind::Symlink),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub kind: EntryKind,
    pub mode: u32,
    pub size: u64,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSnapshot {
    pub digest: String,
    pub entries: BTreeMap<String, TreeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

impl TreeDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    /// Sorted union of every added, modified, AND deleted path.
    pub fn touched_paths(&self) -> Vec<String> {
        let mut all = BTreeSet::new();
        for p in &self.added {
            all.insert(p.clone());
        }
        for p in &self.modified {
            all.insert(p.clone());
        }
        for p in &self.deleted {
            all.insert(p.clone());
        }
        all.into_iter().collect()
    }
}

#[derive(Debug)]
pub enum FreezeError {
    InvalidPath(String),
    SymlinkRace(String),
    UnsupportedFileType(String),
    Io(String),
    CorruptSnapshot(String),
}

impl fmt::Display for FreezeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FreezeError::InvalidPath(p) => write!(f, "invalid relative path: {}", p),
            FreezeError::SymlinkRace(p) => {
                write!(f, "O_NOFOLLOW rejected symlink swap on regular file: {}", p)
            }
            FreezeError::UnsupportedFileType(p) => write!(f, "unsupported special file: {}", p),
            FreezeError::Io(e) => write!(f, "I/O error during freeze: {}", e),
            FreezeError::CorruptSnapshot(e) => write!(f, "corrupt snapshot JSON: {}", e),
        }
    }
}

impl std::error::Error for FreezeError {}

/// Canonicalizes a relative workspace path (`"./src//a.rs"` -> `"src/a.rs"`),
/// rejecting absolute paths, `..` traversal components, empty paths, and NUL bytes.
pub fn normalize_rel_path(raw: &str) -> Result<String, FreezeError> {
    if raw.contains('\0') {
        return Err(FreezeError::InvalidPath("contains NUL byte".to_string()));
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return Err(FreezeError::InvalidPath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(FreezeError::InvalidPath(raw.to_string())),
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return Err(FreezeError::InvalidPath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Computes the deterministic Merkle digest of a sorted map of `TreeEntry` records.
///
/// Rust's `BTreeMap<String, _>` iterates strictly in UTF-8 byte order (Unicode scalar order),
/// NOT JavaScript UTF-16 code units, and frames every field with explicit byte lengths so
/// boundary collisions (`{"a": "bc"}` vs `{"ab": "c"}`) and mode/symlink swaps are impossible.
pub fn compute_snapshot_digest(entries: &BTreeMap<String, TreeEntry>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(TREE_DOMAIN_TAG);
    for (path, entry) in entries {
        let path_bytes = path.as_bytes();
        let header = format!(
            "{}:{:o}:{}:",
            entry.kind.code(),
            entry.mode,
            path_bytes.len()
        );
        hasher.update(header.as_bytes());
        hasher.update(path_bytes);
        let tail = format!(":{}:{}\n", entry.size, entry.content_digest);
        hasher.update(tail.as_bytes());
    }
    hasher.finalize_prefixed()
}

/// Freezes an in-memory map of `(relative_path, raw_bytes)` without touching disk.
/// Raw byte slices are hashed directly with zero UTF-8/UTF-16 lossy replacement!
pub fn freeze_in_memory<I, P, B>(files: I) -> Result<TreeSnapshot, FreezeError>
where
    I: IntoIterator<Item = (P, B)>,
    P: AsRef<str>,
    B: AsRef<[u8]>,
{
    let mut entries = BTreeMap::new();
    for (raw_path, content) in files {
        let norm = normalize_rel_path(raw_path.as_ref())?;
        if entries.contains_key(&norm) {
            return Err(FreezeError::InvalidPath(format!(
                "duplicate normalized path '{}'",
                norm
            )));
        }
        let bytes = content.as_ref();
        entries.insert(
            norm.clone(),
            TreeEntry {
                path: norm,
                kind: EntryKind::Regular,
                mode: 0o100644,
                size: bytes.len() as u64,
                content_digest: sha256_prefixed(bytes),
            },
        );
    }
    let digest = compute_snapshot_digest(&entries);
    Ok(TreeSnapshot { digest, entries })
}

/// Walks `root` using `symlink_metadata` (`lstat`) + `O_NOFOLLOW` file opens:
/// - Excludes `.git` at root or nested worktrees.
/// - Records symlinks by hashing their raw link target bytes (`read_link`) WITHOUT following them
///   (even if dangling or pointing outside `root`, e.g. `/etc/passwd` or `../../../outside`).
/// - Opens regular files with `O_NOFOLLOW` so a TOCTOU symlink swap fails closed.
/// - Optionally filters by `scopes` (empty slice = full workspace).
pub fn freeze_workspace(root: &Path, scopes: &[String]) -> Result<TreeSnapshot, FreezeError> {
    let ignores = load_root_gitignore(root);
    let mut entries = BTreeMap::new();
    walk_dir_nofollow(root, root, scopes, &ignores, &mut entries)?;
    let digest = compute_snapshot_digest(&entries);
    Ok(TreeSnapshot { digest, entries })
}

fn load_root_gitignore(root: &Path) -> Vec<String> {
    let gi_path = root.join(".gitignore");
    let Ok(meta) = fs::symlink_metadata(&gi_path) else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(bytes) = read_regular_file_nofollow(&gi_path, ".gitignore") else {
        return Vec::new();
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(|l| l.trim_start_matches('/').to_string())
        .collect()
}

fn is_gitignored(patterns: &[String], norm_rel: &str, file_name: &str) -> bool {
    for pat in patterns {
        let dir_clean = pat.trim_end_matches('/');
        if norm_rel == dir_clean || norm_rel.starts_with(&format!("{}/", dir_clean)) {
            return true;
        }
        if glob_matches(pat, norm_rel) || (!pat.contains('/') && glob_matches(pat, file_name)) {
            return true;
        }
    }
    false
}

fn walk_dir_nofollow(
    root: &Path,
    current: &Path,
    scopes: &[String],
    ignores: &[String],
    entries: &mut BTreeMap<String, TreeEntry>,
) -> Result<(), FreezeError> {
    let read_dir = fs::read_dir(current).map_err(|e| FreezeError::Io(e.to_string()))?;
    let mut children = Vec::new();
    for item in read_dir {
        let dir_entry = item.map_err(|e| FreezeError::Io(e.to_string()))?;
        children.push(dir_entry.path());
    }
    children.sort();

    for path in children {
        let Some(name_os) = path.file_name() else {
            continue;
        };
        if name_os == ".git" {
            continue;
        }
        let file_name_str = name_os.to_string_lossy();
        let rel_os = path
            .strip_prefix(root)
            .map_err(|e| FreezeError::InvalidPath(e.to_string()))?;
        let rel_str = rel_os
            .to_str()
            .ok_or_else(|| FreezeError::InvalidPath("non-UTF-8 path in workspace".to_string()))?;
        let norm_rel = normalize_rel_path(rel_str)?;
        if is_gitignored(ignores, &norm_rel, &file_name_str) {
            continue;
        }

        let meta = fs::symlink_metadata(&path).map_err(|e| FreezeError::Io(e.to_string()))?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            if !scopes.is_empty() && !scopes.iter().any(|pat| glob_matches(pat, &norm_rel)) {
                continue;
            }
            let target_path = fs::read_link(&path).map_err(|e| FreezeError::Io(e.to_string()))?;
            #[cfg(unix)]
            let target_bytes: Vec<u8> = {
                use std::os::unix::ffi::OsStrExt;
                target_path.as_os_str().as_bytes().to_vec()
            };
            #[cfg(not(unix))]
            let target_bytes: Vec<u8> = target_path.to_string_lossy().as_bytes().to_vec();

            entries.insert(
                norm_rel.clone(),
                TreeEntry {
                    path: norm_rel,
                    kind: EntryKind::Symlink,
                    mode: 0o120000,
                    size: target_bytes.len() as u64,
                    content_digest: sha256_prefixed(&target_bytes),
                },
            );
        } else if ft.is_dir() {
            // Never entered if it was a symlink (handled above via symlink_metadata).
            walk_dir_nofollow(root, &path, scopes, ignores, entries)?;
        } else if ft.is_file() {
            if !scopes.is_empty() && !scopes.iter().any(|pat| glob_matches(pat, &norm_rel)) {
                continue;
            }
            let bytes = read_regular_file_nofollow(&path, &norm_rel)?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::MetadataExt;
                if (meta.mode() & 0o111) != 0 {
                    0o100755
                } else {
                    0o100644
                }
            };
            #[cfg(not(unix))]
            let mode = 0o100644;

            entries.insert(
                norm_rel.clone(),
                TreeEntry {
                    path: norm_rel,
                    kind: EntryKind::Regular,
                    mode,
                    size: bytes.len() as u64,
                    content_digest: sha256_prefixed(&bytes),
                },
            );
        } else {
            return Err(FreezeError::UnsupportedFileType(norm_rel));
        }
    }
    Ok(())
}

fn read_regular_file_nofollow(path: &Path, rel_label: &str) -> Result<Vec<u8>, FreezeError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut file = opts.open(path).map_err(|e| {
        // Linux ELOOP = 40, macOS ELOOP = 62
        if matches!(e.raw_os_error(), Some(40) | Some(62)) {
            FreezeError::SymlinkRace(rel_label.to_string())
        } else {
            FreezeError::Io(format!("{}: {}", rel_label, e))
        }
    })?;
    let meta = file.metadata().map_err(|e| FreezeError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(FreezeError::SymlinkRace(rel_label.to_string()));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| FreezeError::Io(format!("{}: {}", rel_label, e)))?;
    Ok(buf)
}

/// Computes exact `added`, `modified` (content, mode, or file<->symlink swap), and `deleted` paths.
pub fn diff_snapshots(base: &TreeSnapshot, candidate: &TreeSnapshot) -> TreeDiff {
    let mut diff = TreeDiff::default();
    for (path, cand_entry) in &candidate.entries {
        match base.entries.get(path) {
            None => diff.added.push(path.clone()),
            Some(base_entry) => {
                if base_entry != cand_entry {
                    diff.modified.push(path.clone());
                }
            }
        }
    }
    for path in base.entries.keys() {
        if !candidate.entries.contains_key(path) {
            diff.deleted.push(path.clone());
        }
    }
    diff
}

/// Path-boundary-aware glob matcher supporting:
/// - Exact paths: `"docs/README.md"` -> only `"docs/README.md"`
/// - Directory prefix shorthand (when pattern ends in `/` or matches a directory segment):
///   `"src/router"` matches `"src/router"` and `"src/router/index.ts"`, NEVER `"src/router_evil.ts"`!
/// - Wildcards: `**` (0+ path segments), `*` (within single path segment), `?` (1 non-`/` char).
pub fn glob_matches(pattern: &str, candidate_path: &str) -> bool {
    let Ok(norm_path) = normalize_rel_path(candidate_path) else {
        return false;
    };
    let trimmed_pat = pattern.trim().replace('\\', "/");
    let had_trailing_slash = trimmed_pat.ends_with('/');
    if trimmed_pat == "**" || trimmed_pat == "*" && !norm_path.contains('/') {
        return true;
    }
    let Ok(norm_pat) = normalize_rel_path(&trimmed_pat) else {
        return false;
    };

    let has_glob_meta = norm_pat.contains('*') || norm_pat.contains('?');
    if !has_glob_meta {
        if had_trailing_slash {
            return norm_path.starts_with(&format!("{}/", norm_pat));
        }
        return norm_path == norm_pat || norm_path.starts_with(&format!("{}/", norm_pat));
    }

    let pat_segs: Vec<&str> = norm_pat.split('/').collect();
    let path_segs: Vec<&str> = norm_path.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        // Collapse consecutive "**"
        let mut next_pat = &pat[1..];
        while !next_pat.is_empty() && next_pat[0] == "**" {
            next_pat = &next_pat[1..];
        }
        if next_pat.is_empty() {
            return true;
        }
        for skip in 0..=path.len() {
            if match_segments(next_pat, &path[skip..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    if match_single_segment(pat[0].as_bytes(), path[0].as_bytes()) {
        match_segments(&pat[1..], &path[1..])
    } else {
        false
    }
}

fn match_single_segment(pat: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

/// Returns every path in `touched_paths` that violates `write_scope` (empty return = all within scope).
pub fn find_out_of_scope_paths(write_scope: &[String], touched_paths: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    for path in touched_paths {
        let Ok(norm) = normalize_rel_path(path) else {
            violations.push(path.clone());
            continue;
        };
        if !write_scope.iter().any(|pat| glob_matches(pat, &norm)) {
            violations.push(norm);
        }
    }
    violations
}

impl TreeSnapshot {
    pub fn to_json(&self) -> Json {
        let mut list = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            list.push(Json::object([
                ("path", Json::Str(entry.path.clone())),
                ("kind", Json::Str(entry.kind.code().to_string())),
                ("mode", Json::Int(entry.mode as i64)),
                ("size", Json::Int(entry.size as i64)),
                ("content_digest", Json::Str(entry.content_digest.clone())),
            ]));
        }
        Json::object([
            ("digest", Json::Str(self.digest.clone())),
            ("entries", Json::Array(list)),
        ])
    }

    pub fn from_json(val: &Json) -> Result<Self, FreezeError> {
        let digest = val
            .get("digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FreezeError::CorruptSnapshot("missing digest".to_string()))?
            .to_string();
        if !is_valid_sha256_digest(&digest) {
            return Err(FreezeError::CorruptSnapshot("invalid snapshot digest".to_string()));
        }
        let arr = val
            .get("entries")
            .and_then(|v| v.as_array())
            .ok_or_else(|| FreezeError::CorruptSnapshot("missing entries array".to_string()))?;

        let mut entries = BTreeMap::new();
        for item in arr {
            let raw_path = item
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FreezeError::CorruptSnapshot("missing entry path".to_string()))?;
            let path = normalize_rel_path(raw_path)?;
            let kind_str = item
                .get("kind")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FreezeError::CorruptSnapshot("missing entry kind".to_string()))?;
            let kind = EntryKind::from_code(kind_str)
                .ok_or_else(|| FreezeError::CorruptSnapshot("unknown entry kind".to_string()))?;
            let mode = item
                .get("mode")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| FreezeError::CorruptSnapshot("missing entry mode".to_string()))?
                as u32;
            let size = item
                .get("size")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| FreezeError::CorruptSnapshot("missing entry size".to_string()))?;
            let content_digest = item
                .get("content_digest")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FreezeError::CorruptSnapshot("missing content_digest".to_string()))?
                .to_string();
            if !is_valid_sha256_digest(&content_digest) {
                return Err(FreezeError::CorruptSnapshot(
                    "invalid entry content_digest".to_string(),
                ));
            }
            entries.insert(
                path.clone(),
                TreeEntry {
                    path,
                    kind,
                    mode,
                    size,
                    content_digest,
                },
            );
        }
        let recomputed = compute_snapshot_digest(&entries);
        if recomputed != digest {
            return Err(FreezeError::CorruptSnapshot(format!(
                "snapshot Merkle digest mismatch: stored {}, computed {}",
                digest, recomputed
            )));
        }
        Ok(TreeSnapshot { digest, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefix_and_utf8_byte_order_sorting() {
        let s1 = freeze_in_memory([("a", b"bc".as_slice())]).unwrap();
        let s2 = freeze_in_memory([("ab", b"c".as_slice())]).unwrap();
        assert_ne!(s1.digest, s2.digest);

        // Path normalization collapses "./a.ts" and "a.ts"
        let s_dot = freeze_in_memory([("./src//a.ts", b"1".as_slice())]).unwrap();
        let s_clean = freeze_in_memory([("src/a.ts", b"1".as_slice())]).unwrap();
        assert_eq!(s_dot.digest, s_clean.digest);

        // UTF-8 byte order check: U+FF00 (EF BC 80) MUST sort BEFORE U+10000 (F0 90 80 80),
        // unlike JS Object.keys().sort() which sorts UTF-16 0xD800 before 0xFF00!
        let snap = freeze_in_memory([
            ("\u{10000}", b"astral".as_slice()),
            ("\u{FF00}", b"bmp-high".as_slice()),
        ])
        .unwrap();
        let keys: Vec<&String> = snap.entries.keys().collect();
        assert_eq!(keys, vec!["\u{FF00}", "\u{10000}"]);

        // Raw arbitrary non-UTF-8 byte payloads never collide via U+FFFD replacement!
        let raw_a = freeze_in_memory([("bin.dat", &[0xff, 0x80, 0x01][..])]).unwrap();
        let raw_b = freeze_in_memory([("bin.dat", &[0xff, 0x80, 0x02][..])]).unwrap();
        assert_ne!(raw_a.digest, raw_b.digest);
    }

    #[test]
    fn glob_enforces_directory_boundaries() {
        assert!(glob_matches("src/router", "src/router/index.ts"));
        assert!(!glob_matches("src/router", "src/router_evil.ts"));
        assert!(glob_matches("src/**", "src/nested/deep/file.rs"));
        assert!(glob_matches("src/*.rs", "src/lib.rs"));
        assert!(!glob_matches("src/*.rs", "src/sub/lib.rs"));
    }
}
