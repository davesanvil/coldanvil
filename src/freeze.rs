//! Deterministic `O_NOFOLLOW` SHA-256 Merkle workspace snapshot, symlink-safe traversal,
//! exact tree diffing (additions, modifications, deletions), and path-boundary glob matching.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use std::process::Command;

use crate::brand::TREE_DOMAIN_TAG;
use crate::crypto::{is_valid_sha256_digest, sha256_prefixed, Sha256};
use crate::json::Json;

#[cfg(all(unix, target_os = "linux", target_arch = "x86_64"))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(unix, target_os = "linux", target_arch = "aarch64"))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(unix, target_os = "macos"))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        target_os = "macos"
    ))
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o400000;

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

/// Accepts a path that already exists on disk (or in a stored snapshot) only when it is in
/// canonical form. Rewriting it instead would let two different files share one snapshot key.
fn require_canonical_rel_path(raw: &str) -> Result<String, FreezeError> {
    let norm = normalize_rel_path(raw)?;
    if norm != raw {
        return Err(FreezeError::InvalidPath(format!(
            "{:?} is not in canonical form (rename the file)",
            raw
        )));
    }
    Ok(norm)
}

fn insert_unique(
    entries: &mut BTreeMap<String, TreeEntry>,
    entry: TreeEntry,
) -> Result<(), FreezeError> {
    let path = entry.path.clone();
    if entries.insert(path.clone(), entry).is_some() {
        return Err(FreezeError::InvalidPath(format!("duplicate path '{}'", path)));
    }
    Ok(())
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

/// Snapshots `root` using `symlink_metadata` (`lstat`) + `O_NOFOLLOW` file opens:
/// - In a git repository, covers every tracked file plus every untracked file that no in-tree
///   `.gitignore` excludes. A tracked file is always covered, even if an ignore rule matches it.
///   `.git/info/exclude` and user-level excludes are not honoured, because nothing in the digest
///   would show that they had changed.
/// - Anywhere else (or if git cannot list the tree), covers every file and applies no ignore rules.
/// - Never covers `.git`.
/// - Records symlinks by hashing their raw link target bytes (`read_link`) WITHOUT following them
///   (even if dangling or pointing outside `root`, e.g. `/etc/passwd` or `../../../outside`).
/// - Opens regular files with `O_NOFOLLOW` so a TOCTOU symlink swap fails closed.
/// - Optionally filters by `scopes` (empty slice = full workspace).
pub fn freeze_workspace(root: &Path, scopes: &[String]) -> Result<TreeSnapshot, FreezeError> {
    let mut entries = BTreeMap::new();
    freeze_dir(root, root, scopes, &mut entries)?;
    let digest = compute_snapshot_digest(&entries);
    Ok(TreeSnapshot { digest, entries })
}

/// Covers `dir`: by git's file list if it is a repository (the root, a submodule or a nested
/// checkout), otherwise by walking it.
fn freeze_dir(
    root: &Path,
    dir: &Path,
    scopes: &[String],
    entries: &mut BTreeMap<String, TreeEntry>,
) -> Result<(), FreezeError> {
    let Some(paths) = git_visible_paths(dir)? else {
        return walk_dir_nofollow(root, dir, scopes, entries);
    };
    for rel in paths {
        // `git ls-files` marks an untracked nested repository with a trailing slash.
        let rel = rel.trim_end_matches('/');
        if has_symlinked_parent(dir, rel) {
            // Deleted as far as the tree is concerned; the link itself is listed separately.
            continue;
        }
        freeze_path(root, &dir.join(rel), scopes, entries)?;
    }
    Ok(())
}

/// Lists tracked + unignored paths, or `None` when `root` is not itself a usable git repository.
fn git_visible_paths(root: &Path) -> Result<Option<BTreeSet<String>>, FreezeError> {
    let git_dir = root.join(".git");
    if fs::symlink_metadata(&git_dir).is_err() {
        return Ok(None);
    }
    let mut cmd = Command::new("git");
    // An inherited GIT_DIR, GIT_INDEX_FILE, GIT_CONFIG_* etc. could describe a different tree.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    let out = cmd
        .arg("-C")
        .arg(root)
        .arg("--git-dir=.git")
        .arg("--work-tree=.")
        .args(["-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"])
        .args(["ls-files", "-z", "--cached", "--others"])
        // An ignore file may hide other files, but must itself always show up in the digest.
        .args(["--exclude-per-directory=.gitignore", "--exclude=!.gitignore"])
        .output();
    let Ok(out) = out else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    let mut paths = BTreeSet::new();
    for raw in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let rel = std::str::from_utf8(raw)
            .map_err(|_| FreezeError::InvalidPath("non-UTF-8 path in workspace".to_string()))?;
        paths.insert(rel.to_string());
    }
    Ok(Some(paths))
}

fn has_symlinked_parent(root: &Path, rel: &str) -> bool {
    Path::new(rel)
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
        .any(|p| {
            fs::symlink_metadata(root.join(p))
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        })
}

/// Workspace-relative path with `/` separators, exactly as it is spelled on disk.
fn rel_path_on_disk(root: &Path, path: &Path) -> Result<String, FreezeError> {
    let rel = path
        .strip_prefix(root)
        .map_err(|e| FreezeError::InvalidPath(e.to_string()))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_str().ok_or_else(|| {
                FreezeError::InvalidPath("non-UTF-8 path in workspace".to_string())
            })?),
            _ => return Err(FreezeError::InvalidPath(rel.display().to_string())),
        }
    }
    require_canonical_rel_path(&parts.join("/"))
}

fn walk_dir_nofollow(
    root: &Path,
    current: &Path,
    scopes: &[String],
    entries: &mut BTreeMap<String, TreeEntry>,
) -> Result<(), FreezeError> {
    let read_dir = fs::read_dir(current).map_err(|e| FreezeError::Io(e.to_string()))?;
    for item in read_dir {
        let dir_entry = item.map_err(|e| FreezeError::Io(e.to_string()))?;
        if dir_entry.file_name() == ".git" {
            continue;
        }
        freeze_path(root, &dir_entry.path(), scopes, entries)?;
    }
    Ok(())
}

fn freeze_path(
    root: &Path,
    path: &Path,
    scopes: &[String],
    entries: &mut BTreeMap<String, TreeEntry>,
) -> Result<(), FreezeError> {
    let rel = rel_path_on_disk(root, path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        // Tracked in the index but gone from disk: a deletion.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(())
        }
        Err(e) => return Err(FreezeError::Io(format!("{}: {}", rel, e))),
    };
    let ft = meta.file_type();
    if ft.is_dir() {
        // Never entered if it was a symlink (`symlink_metadata` does not follow).
        return freeze_dir(root, path, scopes, entries);
    }
    if !ft.is_symlink() && !ft.is_file() {
        return Err(FreezeError::UnsupportedFileType(rel));
    }
    if !scopes.is_empty() && !scopes.iter().any(|pat| glob_matches(pat, &rel)) {
        return Ok(());
    }
    if ft.is_symlink() {
        let target_path = fs::read_link(path).map_err(|e| FreezeError::Io(e.to_string()))?;
        #[cfg(unix)]
        let target_bytes: Vec<u8> = {
            use std::os::unix::ffi::OsStrExt;
            target_path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let target_bytes: Vec<u8> = target_path.to_string_lossy().as_bytes().to_vec();
        return insert_unique(
            entries,
            TreeEntry {
                path: rel,
                kind: EntryKind::Symlink,
                mode: 0o120000,
                size: target_bytes.len() as u64,
                content_digest: sha256_prefixed(&target_bytes),
            },
        );
    }
    let (size, content_digest) = hash_regular_file_nofollow(path, &rel)?;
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
    insert_unique(
        entries,
        TreeEntry {
            path: rel,
            kind: EntryKind::Regular,
            mode,
            size,
            content_digest,
        },
    )
}

/// Hashes a file in fixed-size chunks, so memory use does not depend on file size.
fn hash_regular_file_nofollow(path: &Path, rel_label: &str) -> Result<(u64, String), FreezeError> {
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
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FreezeError::Io(format!("{}: {}", rel_label, e))),
        }
    }
    Ok((size, hasher.finalize_prefixed()))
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

pub(crate) fn match_single_segment(pat: &[u8], text: &[u8]) -> bool {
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
            let path = require_canonical_rel_path(raw_path)?;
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
            insert_unique(
                &mut entries,
                TreeEntry {
                    path,
                    kind,
                    mode,
                    size,
                    content_digest,
                },
            )?;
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
