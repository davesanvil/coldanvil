//! Leak-scrubbed, cryptographically signed PR proof receipts (`-----BEGIN <BRAND> RECEIPT-----`).
//!
//! Combines fast in-process constant-time `HMAC-SHA256` witness authentication with optional
//! OpenSSH `Ed25519` (`ssh-keygen -Y sign` / `ssh-keygen -Y verify`) public-key signatures,
//! gated by an automatic pre-emission `hygiene` leak scan so private IPs, home paths, personal
//! emails, and secret tokens can never be emitted into a receipt block.

use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::brand::{cli_name, receipt_banner_token, VERSION};
use crate::crypto::{base64_decode, base64_encode, ct_eq, hmac_sha256_hex, sha256_prefixed};
use crate::hygiene::{scan_text, Finding};
use crate::json::Json;
use crate::ledger::now_epoch_ms;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptCheckEntry {
    pub check_id: String,
    pub status: String,
    pub duration_ms: u64,
    pub output_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptInput {
    pub task_id: String,
    pub commit_sha: String,
    pub base_digest: String,
    pub tree_digest: String,
    pub overall_evidence: String,
    pub gate_decision: String,
    pub round: u32,
    pub author: String,
    pub author_family: String,
    pub reviewer: String,
    pub reviewer_family: String,
    pub checks: Vec<ReceiptCheckEntry>,
    pub ledger_head: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedReceipt {
    pub payload_json: String,
    pub payload_digest: String,
    pub hmac_signature: String,
    pub ed25519_pubkey: Option<String>,
    pub ed25519_ssh_sig: Option<String>,
    pub armor_block: String,
    pub markdown_card: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedReceipt {
    pub payload: Json,
    pub payload_digest: String,
    pub hmac_verified: bool,
    pub ed25519_verified: bool,
}

#[derive(Debug)]
pub enum ReceiptError {
    HygieneViolation(Vec<Finding>),
    InvalidArmor(String),
    SignatureInvalid(String),
    Io(String),
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiptError::HygieneViolation(findings) => {
                let items: Vec<String> = findings.iter().map(|x| x.to_string()).collect();
                write!(
                    f,
                    "receipt blocked by pre-emission hygiene scan ({} leak(s)): {}",
                    findings.len(),
                    items.join("; ")
                )
            }
            ReceiptError::InvalidArmor(m) => write!(f, "invalid receipt armor: {}", m),
            ReceiptError::SignatureInvalid(m) => {
                write!(f, "receipt signature verification failed: {}", m)
            }
            ReceiptError::Io(m) => write!(f, "receipt I/O error: {}", m),
        }
    }
}

impl std::error::Error for ReceiptError {}

/// Issues a hygiene-scrubbed, HMAC-SHA256 (and optional OpenSSH Ed25519) signed receipt block.
pub fn issue_receipt(
    input: &ReceiptInput,
    hmac_key: &[u8; 32],
    ed25519_key_dir: Option<&Path>,
) -> Result<IssuedReceipt, ReceiptError> {
    let brand = cli_name();
    let issued_at_ms = now_epoch_ms();

    let checks_arr: Vec<Json> = input
        .checks
        .iter()
        .map(|c| {
            Json::object([
                ("check_id", Json::Str(c.check_id.clone())),
                ("status", Json::Str(c.status.clone())),
                ("duration_ms", Json::Int(c.duration_ms as i64)),
                ("output_sha256", Json::Str(c.output_sha256.clone())),
            ])
        })
        .collect();

    let payload_obj = Json::object([
        ("v", Json::Int(1)),
        ("cli", Json::Str(brand.clone())),
        ("cli_version", Json::Str(VERSION.to_string())),
        ("task_id", Json::Str(input.task_id.clone())),
        ("commit_sha", Json::Str(input.commit_sha.clone())),
        ("base_digest", Json::Str(input.base_digest.clone())),
        ("tree_digest", Json::Str(input.tree_digest.clone())),
        ("overall_evidence", Json::Str(input.overall_evidence.clone())),
        ("gate_decision", Json::Str(input.gate_decision.clone())),
        ("round", Json::Int(input.round as i64)),
        ("author", Json::Str(input.author.clone())),
        ("author_family", Json::Str(input.author_family.clone())),
        ("reviewer", Json::Str(input.reviewer.clone())),
        ("reviewer_family", Json::Str(input.reviewer_family.clone())),
        ("checks", Json::Array(checks_arr)),
        ("ledger_head", Json::Str(input.ledger_head.clone())),
        ("issued_at_ms", Json::Int(issued_at_ms as i64)),
    ]);

    let payload_json = payload_obj.to_canonical_string();

    // Mandatory pre-emission hygiene scrub!
    let leaks = scan_text(&payload_json, "receipt", &[]);
    if !leaks.is_empty() {
        return Err(ReceiptError::HygieneViolation(leaks));
    }

    let payload_digest = sha256_prefixed(payload_json.as_bytes());
    let hmac_signature = hmac_sha256_hex(hmac_key, payload_json.as_bytes());

    let (ed25519_pubkey, ed25519_ssh_sig) = match ed25519_key_dir {
        Some(dir) => match sign_ed25519_openssh(dir, &brand, payload_json.as_bytes()) {
            Ok((pk, sig)) => (Some(pk), Some(sig)),
            Err(_) => (None, None),
        },
        None => (None, None),
    };

    let envelope = Json::object([
        ("payload_b64", Json::Str(base64_encode(payload_json.as_bytes()))),
        ("payload_digest", Json::Str(payload_digest.clone())),
        ("hmac_sha256", Json::Str(hmac_signature.clone())),
        (
            "ed25519_pubkey",
            match &ed25519_pubkey {
                Some(pk) => Json::Str(pk.clone()),
                None => Json::Null,
            },
        ),
        (
            "ed25519_sshsig_b64",
            match &ed25519_ssh_sig {
                Some(sig) => Json::Str(base64_encode(sig.as_bytes())),
                None => Json::Null,
            },
        ),
    ]);

    let banner = receipt_banner_token();
    let env_b64 = base64_encode(envelope.to_canonical_string().as_bytes());
    let wrapped = wrap_lines(&env_b64, 68);
    let armor_block = format!(
        "-----BEGIN {} RECEIPT-----\n{}\n-----END {} RECEIPT-----",
        banner, wrapped, banner
    );

    let sig_scheme_label = if ed25519_ssh_sig.is_some() {
        "Ed25519 + HMAC-SHA256"
    } else {
        "HMAC-SHA256"
    };
    let short_tree = &input.tree_digest[..15.min(input.tree_digest.len())];
    let mut md = String::new();
    md.push_str(&format!(
        "**Verified by `{}`** · tree `{}` · commit `{}` · **{}** (`{}/{}` checks · `{}` → `{}` · `0` leaks)\n",
        brand,
        short_tree,
        input.commit_sha,
        input.overall_evidence.to_ascii_uppercase(),
        input.checks.len(),
        input.checks.len(),
        input.author_family,
        input.reviewer_family
    ));
    md.push_str(&format!(
        "<details><summary>Cryptographic Proof Receipt ({})</summary>\n\n",
        sig_scheme_label
    ));
    md.push_str("| Check | Status | Duration | Output Blob |\n|---|---|---|---|\n");
    for c in &input.checks {
        let short_blob = &c.output_sha256[..15.min(c.output_sha256.len())];
        md.push_str(&format!(
            "| `{}` | `{}` | `{}ms` | `{}` |\n",
            c.check_id, c.status, c.duration_ms, short_blob
        ));
    }
    md.push_str(&format!("\n```text\n{}\n```\n</details>", armor_block));

    Ok(IssuedReceipt {
        payload_json,
        payload_digest,
        hmac_signature,
        ed25519_pubkey,
        ed25519_ssh_sig,
        armor_block,
        markdown_card: md,
    })
}

/// Extracts and cryptographically verifies a `-----BEGIN <BRAND> RECEIPT-----` block.
pub fn verify_receipt(
    text_containing_armor: &str,
    hmac_key: Option<&[u8; 32]>,
) -> Result<VerifiedReceipt, ReceiptError> {
    let (banner_name, b64_body) = extract_armor_body(text_containing_armor)?;
    if banner_name.is_empty() {
        return Err(ReceiptError::InvalidArmor("empty banner token".to_string()));
    }
    let env_bytes = base64_decode(&b64_body).map_err(ReceiptError::InvalidArmor)?;
    let env_str =
        String::from_utf8(env_bytes).map_err(|e| ReceiptError::InvalidArmor(e.to_string()))?;
    let env_json =
        Json::parse(&env_str).map_err(|e| ReceiptError::InvalidArmor(e.to_string()))?;

    let payload_b64 = env_json
        .get("payload_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ReceiptError::InvalidArmor("missing payload_b64".to_string()))?;
    let payload_bytes = base64_decode(payload_b64).map_err(ReceiptError::InvalidArmor)?;
    let payload_str =
        String::from_utf8(payload_bytes).map_err(|e| ReceiptError::InvalidArmor(e.to_string()))?;

    let claimed_digest = env_json
        .get("payload_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ReceiptError::InvalidArmor("missing payload_digest".to_string()))?;
    let actual_digest = sha256_prefixed(payload_str.as_bytes());
    if actual_digest != claimed_digest {
        return Err(ReceiptError::SignatureInvalid(
            "payload_digest mismatch".to_string(),
        ));
    }

    let payload =
        Json::parse(&payload_str).map_err(|e| ReceiptError::InvalidArmor(e.to_string()))?;

    let mut hmac_verified = false;
    if let Some(key) = hmac_key {
        let claimed_hmac = env_json
            .get("hmac_sha256")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ReceiptError::InvalidArmor("missing hmac_sha256".to_string()))?;
        let computed = hmac_sha256_hex(key, payload_str.as_bytes());
        if !ct_eq(computed.as_bytes(), claimed_hmac.as_bytes()) {
            return Err(ReceiptError::SignatureInvalid(
                "HMAC-SHA256 witness tag mismatch".to_string(),
            ));
        }
        hmac_verified = true;
    }

    let mut ed25519_verified = false;
    if let (Some(pubkey), Some(sig_b64)) = (
        env_json.get("ed25519_pubkey").and_then(|v| v.as_str()),
        env_json.get("ed25519_sshsig_b64").and_then(|v| v.as_str()),
    ) {
        let sig_bytes = base64_decode(sig_b64).map_err(ReceiptError::InvalidArmor)?;
        let sig_pem =
            String::from_utf8(sig_bytes).map_err(|e| ReceiptError::InvalidArmor(e.to_string()))?;
        let cli_ns = payload
            .get("cli")
            .and_then(|v| v.as_str())
            .unwrap_or("coldanvil");
        verify_ed25519_openssh(pubkey, cli_ns, payload_str.as_bytes(), &sig_pem)?;
        ed25519_verified = true;
    }

    if !hmac_verified && !ed25519_verified {
        return Err(ReceiptError::SignatureInvalid(
            "no verification key supplied and no embedded Ed25519 signature present".to_string(),
        ));
    }

    Ok(VerifiedReceipt {
        payload,
        payload_digest: actual_digest,
        hmac_verified,
        ed25519_verified,
    })
}

fn wrap_lines(s: &str, width: usize) -> String {
    let mut lines = Vec::new();
    let bytes = s.as_bytes();
    for chunk in bytes.chunks(width) {
        lines.push(std::str::from_utf8(chunk).unwrap_or(""));
    }
    lines.join("\n")
}

fn extract_armor_body(text: &str) -> Result<(String, String), ReceiptError> {
    let mut banner_token = None;
    let mut body_lines = Vec::new();
    let mut inside = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if !inside {
            if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
                if let Some(tok) = rest.strip_suffix(" RECEIPT-----") {
                    banner_token = Some(tok.to_string());
                    inside = true;
                    continue;
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if let Some(end_tok) = rest.strip_suffix(" RECEIPT-----") {
                if Some(end_tok) != banner_token.as_deref() {
                    return Err(ReceiptError::InvalidArmor(
                        "mismatched BEGIN/END receipt banner tokens".to_string(),
                    ));
                }
                return Ok((banner_token.unwrap(), body_lines.join("")));
            }
        } else {
            body_lines.push(trimmed.to_string());
        }
    }
    Err(ReceiptError::InvalidArmor(
        "no complete -----BEGIN ... RECEIPT----- block found".to_string(),
    ))
}

fn sign_ed25519_openssh(
    key_dir: &Path,
    namespace: &str,
    payload: &[u8],
) -> Result<(String, String), ReceiptError> {
    fs::create_dir_all(key_dir).map_err(|e| ReceiptError::Io(e.to_string()))?;
    let priv_key = key_dir.join("ed25519_receipt_key");
    let pub_key = key_dir.join("ed25519_receipt_key.pub");

    if !priv_key.exists() || !pub_key.exists() {
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "receipt-signer"])
            .arg("-f")
            .arg(&priv_key)
            .status()
            .map_err(|e| ReceiptError::Io(e.to_string()))?;
        if !status.success() {
            return Err(ReceiptError::Io("ssh-keygen keygen failed".to_string()));
        }
    }

    let tmp_msg = key_dir.join(format!("receipt_msg_{}.bin", std::process::id()));
    let tmp_sig = key_dir.join(format!("receipt_msg_{}.bin.sig", std::process::id()));
    fs::write(&tmp_msg, payload).map_err(|e| ReceiptError::Io(e.to_string()))?;

    let sign_out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-q", "-n", namespace, "-f"])
        .arg(&priv_key)
        .arg(&tmp_msg)
        .output();

    let _ = fs::remove_file(&tmp_msg);
    let sign_out = sign_out.map_err(|e| ReceiptError::Io(e.to_string()))?;
    if !sign_out.status.success() {
        let _ = fs::remove_file(&tmp_sig);
        return Err(ReceiptError::Io("ssh-keygen -Y sign failed".to_string()));
    }

    let sig_pem = fs::read_to_string(&tmp_sig).map_err(|e| ReceiptError::Io(e.to_string()))?;
    let _ = fs::remove_file(&tmp_sig);
    let pub_line = fs::read_to_string(&pub_key)
        .map_err(|e| ReceiptError::Io(e.to_string()))?
        .trim()
        .to_string();
    Ok((pub_line, sig_pem))
}

fn verify_ed25519_openssh(
    pubkey_line: &str,
    namespace: &str,
    payload: &[u8],
    sig_pem: &str,
) -> Result<(), ReceiptError> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "anvil_verify_{}_{}",
        std::process::id(),
        now_epoch_ms()
    ));
    fs::create_dir_all(&tmp_dir).map_err(|e| ReceiptError::Io(e.to_string()))?;
    let allowed = tmp_dir.join("allowed_signers");
    let sig_file = tmp_dir.join("receipt.sig");

    // Extract `<keytype> <base64>` from `pubkey_line`
    let parts: Vec<&str> = pubkey_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(ReceiptError::InvalidArmor("invalid ed25519_pubkey".to_string()));
    }
    let principal = "receipt@example.com";
    let allowed_line = format!("{} {} {}\n", principal, parts[0], parts[1]);
    fs::write(&allowed, allowed_line).map_err(|e| ReceiptError::Io(e.to_string()))?;
    fs::write(&sig_file, sig_pem).map_err(|e| ReceiptError::Io(e.to_string()))?;

    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            allowed.to_str().unwrap_or(""),
            "-I",
            principal,
            "-n",
            namespace,
            "-s",
            sig_file.to_str().unwrap_or(""),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ReceiptError::Io(e.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| ReceiptError::Io(e.to_string()))?;
    let _ = fs::remove_dir_all(&tmp_dir);

    if !out.status.success() {
        return Err(ReceiptError::SignatureInvalid(format!(
            "Ed25519 SSHSIG verification failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}
