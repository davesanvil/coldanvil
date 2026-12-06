#![forbid(unsafe_code)]
//! `coldanvil` — Mechanical execution interlocks, `O_NOFOLLOW` Merkle snapshots,
//! hash-chained check witnessing, cross-family review gates, CAS rollback journals,
//! leak-scrubbed hygiene checks, multi-harness lifecycle hooks, and signed PR receipts.

pub mod brand;
pub mod crypto;
pub mod demo;
pub mod freeze;
pub mod gate;
pub mod hook;
pub mod hygiene;
pub mod json;
pub mod ledger;
pub mod receipt;
pub mod tx;
pub mod witness;
