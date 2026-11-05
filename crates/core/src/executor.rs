//! Executor seam: the trait every 6502 implementation must satisfy.
//!
//! `core` knows nothing about `mos6502`; the adapter crate
//! (`executor-6502`) provides the only implementation in v1.

use crate::fingerprint::Outputs;
use crate::vector::TestVector;

pub const MAX_CYCLES: u64 = 2000;
pub const MAX_STEPS: u64 = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimError {
    /// PC left the fragment bounds.
    PcEscape,
    /// Cycle or step budget exceeded.
    Timeout,
    /// Stack pointer differs from entry.
    StackMismatch,
    /// Decimal flag set at exit.
    DecimalMode,
    /// Opcode could not be decoded (validator should prevent this).
    InvalidOpcode,
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SimError {}

pub trait Executor: Send {
    /// Run a canonicalized fragment on a test vector.
    ///
    /// Must place the fragment at `$FF00`, seed registers from the
    /// vector, run until PC reaches the fragment end, and return
    /// all output symbols (including final A/X/Y/C/Z/N/V).
    fn run(&mut self, frag: &[u8], vec: &TestVector) -> Result<Outputs, SimError>;
}
