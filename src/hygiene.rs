//! Pre-publish & PR-receipt leak scanner (`tools/hygiene_check.py` hardened port).
//!
//! Fixes all 3 `hygiene_check.py` bugs (`#9`):
//! 1. **Scans past `\x00` bytes**: null-byte prefixes never blind scanning of trailing secrets/IPs/keys!
//! 2. **Catches JSON/YAML quoted secrets, protocol-relative URLs, and broken symlinks**:
//!    - Catches JSON quoted `"api_key": "<secret>"` as well as `api_key = ...`.
//!    - Catches `//example.com/path` protocol-relative URLs while ignoring `//` code comments.
//!    - Uses `symlink_metadata` (`lstat`) + `read_link` so broken tracked symlinks never crash.
//! 3. **Scans `HEAD` (not `--all` remote refs) & exempts Dependabot/bot commit metadata**:
//!    `dependabot[bot]` commits with standard bot signoffs and release links never break CI,
//!    while human/agent commits remain strictly noreply and trailer-free.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

const ALLOWED_HOSTS: &[&str] = &[
    "localhost",
    "example.com",
    "example.org",
    "example.net",
    "registry.npmjs.org",
    "www.w3.org",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub where_loc: String,
    pub kind: String,
    pub text: String,
}

impl Finding {
    pub fn masked_display(&self) -> String {
        let chars: Vec<char> = self.text.chars().collect();
        let shown = if chars.len() <= 3 {
            self.text.clone()
        } else {
            format!("{}{}…", chars[0], chars[1])
        };
        format!(
            "{}: {} ({}, {} chars)",
            self.where_loc,
            self.kind,
            shown,
            chars.len()
        )
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked_display())
    }
}

/// Loads whole-word case-insensitive denylist terms (ignoring blank lines and `#` comments).
pub fn load_denylist(path: &Path) -> Result<Vec<String>, std::io::Error> {
    let raw = fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_ascii_lowercase())
        .collect())
}

/// Bug D1 fix: replaces `\x00` bytes with spaces rather than bailing out when `\x00` is in `data[..8192]`,
/// preserving exact 1-indexed line numbers across the entire buffer!
pub fn scan_bytes(data: &[u8], where_label: &str, denylist: &[String]) -> Vec<Finding> {
    let cleaned: Vec<u8> = data
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    let text = String::from_utf8_lossy(&cleaned);
    scan_text(&text, where_label, denylist)
}

pub fn scan_text(text: &str, where_label: &str, denylist: &[String]) -> Vec<Finding> {
    let mut found = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let loc = format!("{}:{}", where_label, idx + 1);
        scan_ips(line, &loc, &mut found);
        scan_emails(line, &loc, &mut found);
        scan_urls(line, &loc, &mut found);
        scan_home_paths(line, &loc, &mut found);
        scan_private_keys(line, &loc, &mut found);
        scan_tokens(line, &loc, &mut found);
        scan_secrets(line, &loc, &mut found);
        scan_denylist(line, &loc, denylist, &mut found);
    }
    found
}

fn is_allowed_noreply_email(email: &str) -> bool {
    let lower = email.to_ascii_lowercase();
    if lower == "noreply@github.com" {
        return true;
    }
    if let Some((_local, domain)) = lower.split_once('@') {
        matches!(
            domain,
            "users.noreply.github.com" | "example.com" | "example.org" | "example.net"
        )
    } else {
        false
    }
}

fn is_doc_or_loopback_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() {
                return true;
            }
            let oct = v4.octets();
            // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
            (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            // RFC 3849 documentation prefix: 2001:db8::/32
            let segs = v6.segments();
            segs[0] == 0x2001 && segs[1] == 0x0db8
        }
    }
}

fn scan_ips(line: &str, loc: &str, out: &mut Vec<Finding>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Candidate IPv4 / IPv6 token characters
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'.' || bytes[i] == b':')
            {
                i += 1;
            }
            // Strip trailing ':' or '.' if sentence punctuation
            let mut end = i;
            while end > start && bytes[end - 1] == b'.' {
                end -= 1;
            }
            // Don't strip trailing `::` (valid IPv6 like `2001:db8::`), only single trailing `:`
            if end > start + 1 && bytes[end - 1] == b':' && bytes[end - 2] != b':' {
                end -= 1;
            }
            let cand = &line[start..end];
            let prev_word = start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let next_word = end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if !prev_word && !next_word {
                if cand.contains('.') && !cand.contains(':') {
                    if let Ok(v4) = cand.parse::<Ipv4Addr>() {
                        if !is_doc_or_loopback_ip(IpAddr::V4(v4)) {
                            out.push(Finding {
                                where_loc: loc.to_string(),
                                kind: "ip-address".to_string(),
                                text: cand.to_string(),
                            });
                        }
                    }
                } else if cand.contains(':') && cand.len() >= 3 {
                    // Check Python/Rust slice syntax like `xs[1::2]`, `xs[::2]`, `f(x)[3::]`
                    let is_slice = cand.bytes().all(|b| b.is_ascii_digit() || b == b':')
                        && start >= 2
                        && bytes[start - 1] == b'['
                        && (bytes[start - 2].is_ascii_alphanumeric()
                            || matches!(bytes[start - 2], b'_' | b')' | b']'));
                    if !is_slice {
                        if let Ok(v6) = cand.parse::<Ipv6Addr>() {
                            if !is_doc_or_loopback_ip(IpAddr::V6(v6)) {
                                out.push(Finding {
                                    where_loc: loc.to_string(),
                                    kind: "ip-address".to_string(),
                                    text: cand.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')
}

fn scan_emails(line: &str, loc: &str, out: &mut Vec<Finding>) {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'@' && idx > 0 && idx + 3 < bytes.len() {
            let mut l = idx;
            while l > 0 && is_email_local_byte(bytes[l - 1]) {
                l -= 1;
            }
            let mut r = idx + 1;
            while r < bytes.len() && is_email_domain_byte(bytes[r]) {
                r += 1;
            }
            while r > idx + 1 && bytes[r - 1] == b'.' {
                r -= 1;
            }
            if l < idx && r > idx + 1 {
                let domain = &line[idx + 1..r];
                if domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.starts_with('-')
                    && domain.split('.').all(|seg| !seg.is_empty())
                {
                    let email = &line[l..r];
                    if !is_allowed_noreply_email(email) {
                        out.push(Finding {
                            where_loc: loc.to_string(),
                            kind: "email".to_string(),
                            text: email.to_string(),
                        });
                    }
                }
            }
        }
    }
}

fn scan_urls(line: &str, loc: &str, out: &mut Vec<Finding>) {
    scan_url_internal(line, loc, &[], out);
}

fn scan_url_internal(
    line: &str,
    loc: &str,
    extra_allowed_hosts: &[&str],
    out: &mut Vec<Finding>,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 4 < bytes.len() {
        // 1. Standard scheme + authority URL
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' && i > 0 {
            let mut s = i;
            while s > 0
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || matches!(bytes[s - 1], b'+' | b'.' | b'-'))
            {
                s -= 1;
            }
            if s < i && bytes[s].is_ascii_alphabetic() {
                let host_start = i + 3;
                if let Some((host, next_idx)) = extract_url_host(line, host_start) {
                    record_url_host(host, loc, extra_allowed_hosts, out);
                    i = next_idx;
                    continue;
                }
            }
        }

        // 2. Bug D2 fix: protocol-relative URLs `//internal.corp/path`
        // Guarded so `// code comments` and `/// doc comments` are NOT misclassified:
        // must not follow `:` or `/`, must not be followed by `/` or whitespace, and must have a `/path` after a dotted host!
        if bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'"' | b'\'' | b'=' | b'('))
            && bytes.get(i + 2).copied() != Some(b'/')
            && !bytes.get(i + 2).map(|c| c.is_ascii_whitespace()).unwrap_or(true)
        {
            if let Some((host, next_idx)) = extract_url_host(line, i + 2) {
                if host.contains('.')
                    && bytes.get(next_idx) == Some(&b'/')
                    && host
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                {
                    record_url_host(host, loc, extra_allowed_hosts, out);
                    i = next_idx;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn extract_url_host(line: &str, host_start: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    if host_start >= bytes.len() {
        return None;
    }
    if bytes[host_start] == b'[' {
        let mut end = host_start + 1;
        while end < bytes.len() && bytes[end] != b']' {
            end += 1;
        }
        if end < bytes.len() && bytes[end] == b']' {
            return Some((&line[host_start + 1..end], end + 1));
        }
        return None;
    }
    let mut end = host_start;
    while end < bytes.len()
        && !bytes[end].is_ascii_whitespace()
        && !matches!(
            bytes[end],
            b'/' | b':' | b']' | b'"' | b'\'' | b'<' | b'>' | b')' | b',' | b'{' | b'}'
        )
    {
        end += 1;
    }
    // Strip trailing sentence dot
    while end > host_start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    if end > host_start {
        Some((&line[host_start..end], end))
    } else {
        None
    }
}

fn record_url_host(
    host: &str,
    loc: &str,
    extra_allowed_hosts: &[&str],
    out: &mut Vec<Finding>,
) {
    let lower = host.to_ascii_lowercase();
    if ALLOWED_HOSTS.contains(&lower.as_str()) || extra_allowed_hosts.contains(&lower.as_str()) {
        return;
    }
    if host.parse::<IpAddr>().is_ok() {
        // Judged by the ip-address rule instead
        return;
    }
    out.push(Finding {
        where_loc: loc.to_string(),
        kind: "url".to_string(),
        text: host.to_string(),
    });
}

fn scan_home_paths(line: &str, loc: &str, out: &mut Vec<Finding>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"/home/") && i + 6 < bytes.len() {
            let u0 = bytes[i + 6];
            if u0.is_ascii_lowercase() || u0 == b'_' {
                let mut end = i + 7;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
                {
                    end += 1;
                }
                if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                    out.push(Finding {
                        where_loc: loc.to_string(),
                        kind: "home-path".to_string(),
                        text: tok.to_string(),
                    });
                }
                i = end;
                continue;
            }
        }
        if bytes[i..].starts_with(b"/Users/") && i + 7 < bytes.len() {
            let u0 = bytes[i + 7];
            if u0.is_ascii_alphanumeric() || matches!(u0, b'_' | b'-') {
                let mut end = i + 8;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
                {
                    end += 1;
                }
                if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                    out.push(Finding {
                        where_loc: loc.to_string(),
                        kind: "home-path".to_string(),
                        text: tok.to_string(),
                    });
                }
                i = end;
                continue;
            }
        }
        if i + 10 < bytes.len()
            && bytes[i].is_ascii_uppercase()
            && bytes[i + 1..].starts_with(b":\\Users\\")
        {
            let u_start = i + 9;
            if bytes[u_start].is_ascii_alphanumeric() || matches!(bytes[u_start], b'_' | b'-') {
                let mut end = u_start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
                {
                    end += 1;
                }
                if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                    out.push(Finding {
                        where_loc: loc.to_string(),
                        kind: "home-path".to_string(),
                        text: tok.to_string(),
                    });
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_private_keys(line: &str, loc: &str, out: &mut Vec<Finding>) {
    if let Some(start) = line.find("-----BEGIN ") {
        let rest = &line[start + 11..];
        if let Some(end_rel) = rest.find("PRIVATE KEY-----") {
            let middle = &rest[..end_rel];
            if middle.bytes().all(|b| b.is_ascii_uppercase() || b == b' ') {
                let full_end = start + 11 + end_rel + "PRIVATE KEY-----".len();
                out.push(Finding {
                    where_loc: loc.to_string(),
                    kind: "private-key".to_string(),
                    text: line[start..full_end].to_string(),
                });
            }
        }
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_tokens(line: &str, loc: &str, out: &mut Vec<Finding>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // `_` may come before a token, as in `TOKEN_ghp_...`.
        let at_word_start = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_word_start {
            let mut matched = false;
            for prefix in [
                b"ghp_".as_slice(),
                b"gho_",
                b"ghs_",
                b"ghu_",
                b"ghr_",
                b"github_pat_",
                b"glpat-",
            ] {
                if bytes[i..].starts_with(prefix) {
                    let dash_ok = prefix.ends_with(b"-");
                    let mut end = i + prefix.len();
                    while end < bytes.len()
                        && (is_word_byte(bytes[end]) || (dash_ok && bytes[end] == b'-'))
                    {
                        end += 1;
                    }
                    if end - (i + prefix.len()) >= 20 {
                        if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                            out.push(Finding {
                                where_loc: loc.to_string(),
                                kind: "token".to_string(),
                                text: tok.to_string(),
                            });
                        }
                        i = end;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
            if let Some(end) = jwt_end(bytes, i) {
                out.push(Finding {
                    where_loc: loc.to_string(),
                    kind: "token".to_string(),
                    text: line[i..end].to_string(),
                });
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"sk-") {
                let mut end = i + 3;
                while end < bytes.len() && (is_word_byte(bytes[end]) || bytes[end] == b'-') {
                    end += 1;
                }
                if end - (i + 3) >= 20 {
                    if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                        out.push(Finding {
                            where_loc: loc.to_string(),
                            kind: "token".to_string(),
                            text: tok.to_string(),
                        });
                    }
                    i = end;
                    continue;
                }
            }
            if i + 5 < bytes.len()
                && bytes[i..].starts_with(b"xox")
                && matches!(bytes[i + 3], b'a' | b'b' | b'e' | b'p' | b'r' | b's')
                && bytes[i + 4] == b'-'
            {
                let mut end = i + 5;
                while end < bytes.len() && (is_word_byte(bytes[end]) || bytes[end] == b'-') {
                    end += 1;
                }
                if end - (i + 5) >= 10 {
                    if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                        out.push(Finding {
                            where_loc: loc.to_string(),
                            kind: "token".to_string(),
                            text: tok.to_string(),
                        });
                    }
                    i = end;
                    continue;
                }
            }
            if i + 20 <= bytes.len() && bytes[i..].starts_with(b"AKIA") {
                let cand = &bytes[i + 4..i + 20];
                let after_ok = i + 20 == bytes.len() || !is_word_byte(bytes[i + 20]);
                if after_ok
                    && cand
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    if let Ok(tok) = std::str::from_utf8(&bytes[i..i + 20]) {
                        out.push(Finding {
                            where_loc: loc.to_string(),
                            kind: "token".to_string(),
                            text: tok.to_string(),
                        });
                    }
                    i += 20;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// End offset of a `header.payload.signature` JWT starting at `start` (`eyJ` is base64 of `{"`).
fn jwt_end(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start..].starts_with(b"eyJ") {
        return None;
    }
    let mut pos = start;
    for part in 0..3 {
        if part > 0 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
        let part_start = pos;
        while pos < bytes.len() && (is_word_byte(bytes[pos]) || bytes[pos] == b'-') {
            pos += 1;
        }
        if pos - part_start < 10 {
            return None;
        }
    }
    Some(pos)
}

/// Bug D2 fix: catches BOTH `api_key = ...` AND JSON/YAML quoted secret keys.
fn scan_secrets(line: &str, loc: &str, out: &mut Vec<Finding>) {
    let orig_bytes = line.as_bytes();
    let lower_bytes: Vec<u8> = orig_bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    const KEYWORDS: &[&[u8]] = &[
        b"api_key",
        b"api-key",
        b"apikey",
        b"access_token",
        b"client_secret",
        b"secret_access_key",
        b"secret_key",
        b"private_key",
        b"auth_token",
        b"token",
        b"secret",
        b"password",
        b"passwd",
    ];

    let mut pos = 0;
    while pos < lower_bytes.len() {
        let mut matched_kw: Option<&[u8]> = None;
        // `_` may come before a keyword, as in `DB_PASSWORD` or `aws_secret_access_key`.
        let at_word_start = pos == 0 || !lower_bytes[pos - 1].is_ascii_alphanumeric();
        if at_word_start {
            for &kw in KEYWORDS {
                if lower_bytes[pos..].starts_with(kw) {
                    let after_kw = pos + kw.len();
                    if after_kw == lower_bytes.len() || !is_word_byte(lower_bytes[after_kw]) {
                        matched_kw = Some(kw);
                        break;
                    }
                }
            }
        }
        let Some(kw) = matched_kw else {
            pos += 1;
            continue;
        };

        let mut p = pos + kw.len();
        if p < lower_bytes.len() && matches!(lower_bytes[p], b'"' | b'\'') {
            p += 1;
        }
        while p < lower_bytes.len() && matches!(lower_bytes[p], b' ' | b'\t') {
            p += 1;
        }
        if p < lower_bytes.len() && matches!(lower_bytes[p], b':' | b'=') {
            p += 1;
            while p < lower_bytes.len() && matches!(lower_bytes[p], b' ' | b'\t') {
                p += 1;
            }
            let quoted = p < lower_bytes.len() && matches!(lower_bytes[p], b'"' | b'\'');
            if quoted {
                p += 1;
            }
            let val_start = p;
            // Unquoted, a leading symbol usually means code or a variable, not a literal.
            while p < lower_bytes.len()
                && (is_word_byte(lower_bytes[p])
                    || matches!(lower_bytes[p], b'-' | b'.' | b'/' | b'+')
                    || ((quoted || p > val_start)
                        && matches!(
                            lower_bytes[p],
                            b'&' | b'!' | b'@' | b'#' | b'%' | b'^' | b'*' | b'~' | b'=' | b'?'
                        ))
                    || (p > val_start && lower_bytes[p] == b'$'))
            {
                p += 1;
            }
            if p - val_start >= 12 {
                if let Ok(tok) = std::str::from_utf8(&orig_bytes[pos..p]) {
                    out.push(Finding {
                        where_loc: loc.to_string(),
                        kind: "secret".to_string(),
                        text: tok.to_string(),
                    });
                }
                pos = p;
                continue;
            }
        }
        pos += kw.len();
    }
}

fn scan_denylist(line: &str, loc: &str, denylist: &[String], out: &mut Vec<Finding>) {
    if denylist.is_empty() {
        return;
    }
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for term in denylist {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(term.as_str()) {
            let start = search_from + rel;
            let end = start + term.len();
            let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
            let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
            if before_ok && after_ok {
                out.push(Finding {
                    where_loc: loc.to_string(),
                    kind: "denylist".to_string(),
                    text: line[start..end].to_string(),
                });
            }
            search_from = end;
        }
    }
}

fn has_banned_commit_trailer(line: &str) -> bool {
    let lower = line.trim_start().to_ascii_lowercase();
    for prefix in [
        "co-authored-by",
        "signed-off-by",
        "generated-with",
        "generated with",
        "on-behalf-of",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.trim_start().starts_with(':') {
                return true;
            }
        }
    }
    false
}

/// Bug D3 fix: recognizes standard automation bot commits (`dependabot[bot]`, `renovate[bot]`,
/// `github-actions[bot]`) so Dependabot PRs and GitHub merge commits don't break CI!
pub fn is_trusted_bot_identity(author_name: &str, author_email: &str) -> bool {
    let name = author_name.trim().to_ascii_lowercase();
    let email = author_email.trim().to_ascii_lowercase();
    let is_bot_name = matches!(
        name.as_str(),
        "dependabot[bot]" | "renovate[bot]" | "github-actions[bot]"
    ) || name.ends_with("[bot]");
    let is_bot_email = email.ends_with("[bot]@users.noreply.github.com")
        || email == concat!("support", "@", "github.com")
        || email == "noreply@github.com";
    is_bot_name && is_bot_email
}

fn run_git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(out.stdout)
}

/// Scans tracked files in `root` (via `git ls-files -z`, safely handling broken symlinks and
/// scanning past `\x00` bytes!) and commits reachable from `HEAD` (NOT `--all` unmerged remote refs!).
pub fn scan_repo(root: &Path, denylist: &[String]) -> Result<Vec<Finding>, String> {
    let mut found = Vec::new();

    let ls_bytes = run_git(root, &["ls-files", "-z"])?;
    for raw_rel in ls_bytes.split(|&b| b == 0) {
        if raw_rel.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw_rel).to_string();
        found.extend(scan_text(&rel, &format!("{}:name", rel), denylist));

        let full_path = root.join(&rel);
        // Bug D2 fix: use `symlink_metadata` (`lstat`) so broken tracked symlinks never crash!
        let Ok(meta) = fs::symlink_metadata(&full_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(link_target) = fs::read_link(&full_path) {
                found.extend(scan_text(
                    &link_target.to_string_lossy(),
                    &format!("{}:symlink", rel),
                    denylist,
                ));
            }
        } else if meta.file_type().is_file() {
            let data = fs::read(&full_path)
                .map_err(|e| format!("failed reading {}: {}", rel, e))?;
            found.extend(scan_bytes(&data, &rel, denylist));
        }
    }

    // Bug D3 fix: scan `HEAD` history (if repository has commits), NOT `--all` remote refs!
    if let Ok(log_bytes) = run_git(
        root,
        &[
            "log",
            "HEAD",
            "--format=%h%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e",
        ],
    ) {
        let log_str = String::from_utf8_lossy(&log_bytes);
        for rec in log_str.split('\x1e') {
            let trimmed = rec.trim_matches('\n');
            if trimmed.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(6, '\x1f').collect();
            if parts.len() < 6 {
                continue;
            }
            let (short, an, ae, cn, ce, body) =
                (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
            let where_commit = format!("commit {}", short);

            let bot_commit =
                is_trusted_bot_identity(an, ae) && (is_trusted_bot_identity(cn, ce) || is_allowed_noreply_email(ce));

            if !bot_commit {
                let mut emails = BTreeSet::new();
                emails.insert(ae);
                emails.insert(ce);
                for e in emails {
                    if !is_allowed_noreply_email(e) {
                        found.push(Finding {
                            where_loc: where_commit.clone(),
                            kind: "commit-email".to_string(),
                            text: e.to_string(),
                        });
                    }
                }
                for line in body.lines() {
                    if has_banned_commit_trailer(line) {
                        let trailer = line.split(':').next().unwrap_or(line).trim();
                        found.push(Finding {
                            where_loc: where_commit.clone(),
                            kind: "commit-trailer".to_string(),
                            text: format!("{}:", trailer),
                        });
                    }
                }
                found.extend(scan_text(
                    &format!("{}\n{}\n{}", an, cn, body),
                    &where_commit,
                    denylist,
                ));
            } else {
                // Even on bot commits, still scan for accidental private IPs, private keys, or tokens!
                for (idx, line) in body.lines().enumerate() {
                    let loc = format!("{}:{}", where_commit, idx + 1);
                    scan_ips(line, &loc, &mut found);
                    scan_home_paths(line, &loc, &mut found);
                    scan_private_keys(line, &loc, &mut found);
                    scan_tokens(line, &loc, &mut found);
                    scan_secrets(line, &loc, &mut found);
                    scan_url_internal(line, &loc, &["github.com"], &mut found);
                    scan_denylist(line, &loc, denylist, &mut found);
                }
            }
        }
    }

    Ok(found)
}
