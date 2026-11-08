//! Source provenance: where a fragment originated.
//!
//! Every fragment that enters the system must carry provenance from
//! the moment it is discovered in a corpus file. It is part of the
//! core domain model (not a store-layer afterthought) so that:
//!
//! - the scanner cannot accidentally drop it,
//! - fingerprint/store code keys rows by it (`sources` table PK),
//! - hits returned by a query can always be traced back to the
//!   source file for inspection and licensing.
//!
//! `source` is the path exactly as supplied to the scanner
//! (relative or absolute, as the user passed it) — we never reduce
//! it to a bare basename, so two files with the same name in
//! different directories stay distinguishable. Per-occurrence
//! byte offsets are not retained: provenance is file-level.

use std::fmt;

/// One concrete place a fragment was found: lets the store keep an
/// exemplar in its original (pre-canonicalization) form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Occurrence {
    /// Byte offset within the image.
    pub offset: u32,
    /// CPU address of the first byte (image base + offset).
    pub addr: u16,
    /// The raw, un-canonicalized bytes.
    pub raw: Vec<u8>,
    /// Hardware regions the raw bytes touch (`platform::hw_mask`);
    /// 0 when the platform is unknown or nothing is touched.
    pub hw_mask: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Provenance {
    /// Locator of the corpus image (a path, or `path#member`) as
    /// supplied by the scanner.
    pub source: String,
    /// Where in the image, when known (scanner-produced records).
    pub occurrence: Option<Occurrence>,
}

impl Provenance {
    pub fn new(source: impl Into<String>) -> Self {
        Provenance { source: source.into(), occurrence: None }
    }

    pub fn with_occurrence(mut self, occ: Occurrence) -> Self {
        self.occurrence = Some(occ);
        self
    }
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source)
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
        let p = Provenance::new("roms/game.bin");
        assert_eq!(p.to_string(), "roms/game.bin");
        assert_eq!(p, Provenance::new("roms/game.bin"));
        // Same basename, different directory: distinct provenance.
        assert_ne!(p, Provenance::new("other/game.bin"));
    }

    #[test]
    fn located_fragment_keeps_provenance() {
        let f = LocatedFragment::new(vec![0xea], Provenance::new("a.bin"));
        assert_eq!(f.provenance.source, "a.bin");
    }
}
