//! Single source of truth for CLI / brand naming.
//!
//! Canonical brand and CLI naming for `coldanvil` (with optional `ANVIL_CLI_NAME` runtime override).

/// Default canonical brand & directory slug (`.git/<brand>/`, `~/.local/state/<brand>/`).
pub const BRAND_NAME: &str = "coldanvil";

/// Default CLI binary name shown in help text, hook configs, and receipts.
pub const CLI_NAME: &str = "coldanvil";

/// Version string embedded in receipts and manifests.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Domain separation prefix for canonical workspace Merkle snapshots.
/// Kept invariant across CLI rebrands so existing artifact digests remain valid.
pub const TREE_DOMAIN_TAG: &[u8] = b"anvil-merkle-tree-v1\n";

/// Active CLI / state slug, configurable via `ANVIL_CLI_NAME` (sanitized to `[a-z0-9_-]`).
pub fn cli_name() -> String {
    if let Ok(raw) = std::env::var("ANVIL_CLI_NAME") {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return trimmed.to_ascii_lowercase();
        }
    }
    CLI_NAME.to_string()
}

/// Uppercase armor banner token, e.g. `COLDANVIL` -> `-----BEGIN COLDANVIL RECEIPT-----`.
pub fn receipt_banner_token() -> String {
    cli_name()
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

/// Relative state directory under `.git/` (e.g., `.git/coldanvil`).
pub fn repo_state_rel_dir() -> String {
    format!(".git/{}", cli_name())
}
