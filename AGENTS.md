# Agent Instructions (`coldanvil`)

## House Rules (Ponytail)

1. **Zero `unsafe`, zero external crates.** Keep `#![forbid(unsafe_code)]` enabled and `Cargo.toml` `[dependencies]` empty so `coldanvil` compiles from clean source in seconds with zero supply-chain surface and `<5ms` hook latency.
2. **Mechanical verification before completion.** Run all three checks before declaring any task done:
   - `cargo test`
   - `cargo build --release`
   - `./target/release/coldanvil hygiene .`
3. **Commit hygiene.** Author and committer emails must use `@users.noreply.github.com` with no `Co-authored-by:`, `Signed-off-by:`, or `Generated-with:` trailers, and no external URLs outside the `src/hygiene.rs` allowlist.
