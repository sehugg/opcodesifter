//! Source provenance: where a fragment originated.
//!
//! Every fragment that enters the system must carry provenance from
//! the moment it is discovered in a corpus file. It is part of the
//! core domain model (not a store-layer afterthought) so that:
//!
//! - the scanner cannot accidentally drop it,
//! - fingerprint/store code keys rows by it (`sources` table PK),
//! - hits returned by a query can always be traced back to
//!   `(source file, offset)` for inspection and licensing.
//!
//! `source` is the path exactly as supplied to the scanner
//! (relative or absolute, as the user passed it) — we never reduce
//! it to a bare basename, so two files with the same name in
//! different directories stay distinguishable. `offset` is the byte
//! offset of the fragment start within that file.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Provenance {
    /// Path of the corpus file as supplied to the scanner.
    pub source: String,
    /// Byte offset of the fragment start within `source`.
    pub offset: u32,
}

impl Provenance {
    pub fn new(source: impl Into<String>, offset: u32) -> Self {
        Provenance { source: source.into(), offset }
    }
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}+0x{:x}", self.source, self.offset)
    }
}

/// A fragment together with where it came from. This is the unit
/// that flows through validate → canonicalize → execute → fingerprint
/// → store. Canonicalization/execution must never strip `provenance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatedFragment {
    /// Canonical (or, before canonicalization, raw) instruction bytes.
    pub insns: Vec<u8>,
    pub provenance: Provenance,
}

impl LocatedFragment {
    pub fn new(insns: Vec<u8>, provenance: Provenance) -> Self {
        LocatedFragment { insns, provenance }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_display_and_eq() {
        let p = Provenance::new("roms/game.bin", 0x1234);
        assert_eq!(p.to_string(), "roms/game.bin+0x1234");
        assert_eq!(p, Provenance::new("roms/game.bin", 0x1234));
        // Same basename, different directory: distinct provenance.
        assert_ne!(p, Provenance::new("other/game.bin", 0x1234));
    }

    #[test]
    fn located_fragment_keeps_provenance() {
        let f = LocatedFragment::new(vec![0xea], Provenance::new("a.bin", 7));
        assert_eq!(f.provenance.offset, 7);
        assert_eq!(f.provenance.source, "a.bin");
    }
}
