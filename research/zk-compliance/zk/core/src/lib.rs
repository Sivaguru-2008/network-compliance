//! Core of the zero-knowledge configuration auditor.
//!
//! Everything the zkVM guest proves lives here, as plain Rust with no zkVM
//! dependency, so the same code runs natively for the differential test against
//! the Python reference auditor and inside the guest for proving.
//!
//! * [`pytext`]: Python-compatible string primitives (the reference is Python).
//! * [`ios`], [`junos`]: vendor parsers, config text -> vendor-neutral
//!   [`model::Baseline`]. The rule pack's platform selects one.
//! * [`eval`]: rule packs and the Kleene three-valued evaluator.
//! * [`fleet`]: aggregating per-device proofs over a committed inventory.
//! * [`tpm`], [`ima`]: TPM 2.0 quote parsing, IMA log replay and golden-policy
//!   appraisal (the in-proof half of device attestation).
//! * [`rulepack`]: the compiled rule-pack form the guest decodes.
//! * [`statement`]: what the proof commits to, and the disclosure policies.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod eval;
pub mod fleet;
pub mod ima;
pub mod ios;
pub mod junos;
pub mod model;
pub mod pytext;
pub mod rulepack;
pub mod statement;
pub mod tpm;
