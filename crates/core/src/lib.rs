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

pub use canon::{canonicalize, canonicalize_for};
pub use executor::{Executor, SimError, MAX_CYCLES, MAX_STEPS};
pub use opcode::{disassemble, disassemble_for, disassemble_fragment, disassemble_fragment_for, opcode, opcode_for, CpuVariant};
pub use validate::{discover_boundaries, validate_fragment, validate_fragment_for};
pub use fingerprint::{
    cluster_id, fingerprints, is_boring, is_too_much, noop_fingerprints, Fingerprint, Outputs,
    Symbol,
};
pub use provenance::{LocatedFragment, Provenance};
pub use validate::ValidateError;
pub use vector::{test_vectors, TestVector};
