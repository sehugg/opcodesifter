//! OpcodeSifter core: pure domain logic, no IO, no emulator crate.
//!
//! Modules:
//! - [`opcode`] — 256-entry NMOS decode table + one-line disassembly
//! - [`validate`] — fragment legality / branch containment
//! - [`canon`] — address canonicalization for deduplication
//! - [`vector`] — deterministic 64 KiB test vectors
//! - [`fingerprint`] — symbols, outputs, fingerprints, boring filter
//! - [`executor`] — the `Executor` trait seam + `SimError`
//! - [`provenance`] — source file + offset for every fragment

pub mod canon;
pub mod executor;
pub mod fingerprint;
pub mod opcode;
pub mod provenance;
pub mod validate;
pub mod vector;

pub use executor::{Executor, SimError, MAX_CYCLES, MAX_STEPS};
pub use fingerprint::{
    cluster_id, fingerprints, is_boring, is_too_much, noop_fingerprints, Fingerprint, Outputs,
    Symbol,
};
pub use provenance::{LocatedFragment, Provenance};
pub use vector::{test_vectors, TestVector};
