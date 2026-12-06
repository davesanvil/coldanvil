## Summary

- What changed and why:
- Related issue (if any):

## Verification

Run all local checks before requesting review:

- [ ] `cargo test --all-targets`
- [ ] `cargo build --release`
- [ ] `node --test npm/coldanvil/test.mjs`
- [ ] `python3 -B -m unittest discover -s sdk/python/tests -v`
- [ ] `./target/release/coldanvil demo`
- [ ] `./target/release/coldanvil hygiene .` (`0` findings)

## House Rules Checklist

- [ ] `Cargo.toml` `[dependencies]` remains empty (zero external crates) and `#![forbid(unsafe_code)]` is intact
- [ ] Zero runtime dependencies in `npm/coldanvil/` and `sdk/python/`
- [ ] Commits use a `@users.noreply.github.com` address with no banned trailers
- [ ] No secrets, personal paths, private IPs, or unauthorized external URLs in tracked files
