//! Symbols, outputs, fingerprints, and the boring/too-much filters.
//!
//! Fresh format (DESIGN.md §4.3): a fingerprint is a map from a
//! typed [`Symbol`] to one output byte per test vector — structured
//! and binary, not a hex string.

use crate::vector::TestVector;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Symbol {
    A,
    X,
    Y,
    C,
    Z,
    N,
    V,
    Zp(u8),
    Abs(u16),
    IndexedAbs(u8, u16), // (page-class, offset-within-page)
}

impl Symbol {
    /// Canonical address → symbol, mirroring the legacy RunState
    /// classification: < $100 zp, < $300 abs, < $900 indexed, else abs.
    pub fn of_address(addr: u16) -> Symbol {
        match addr {
            0x0000..=0x00ff => Symbol::Zp(addr as u8),
            0x0100..=0x02ff => Symbol::Abs(addr),
            0x0300..=0x08ff => Symbol::IndexedAbs((addr >> 8) as u8, (addr & 0xff) as u16),
            _ => Symbol::Abs(addr),
        }
    }

    /// Parse the serialization produced by [`Symbol::as_str`]
    /// (inverse of `as_str`; used by the query DSL and the store's
    /// `prints` reconstruction).
    pub fn parse(s: &str) -> Option<Symbol> {
        match s {
            "A" => return Some(Symbol::A),
            "X" => return Some(Symbol::X),
            "Y" => return Some(Symbol::Y),
            "C" => return Some(Symbol::C),
            "Z" => return Some(Symbol::Z),
            "N" => return Some(Symbol::N),
            "V" => return Some(Symbol::V),
            _ => {}
        }
        let lower = s.to_ascii_lowercase();
        if let Some(hex) = lower.strip_prefix('z') {
            if hex.len() == 2 {
                return u8::from_str_radix(hex, 16).ok().map(Symbol::Zp);
            }
            return None;
        }
        if let Some(hex) = lower.strip_prefix('a') {
            if hex.len() == 4 {
                return u16::from_str_radix(hex, 16).ok().map(Symbol::Abs);
            }
            return None;
        }
        if let Some(hex) = lower.strip_prefix('n') {
            if hex.len() == 4 {
                let page = u8::from_str_radix(&hex[..2], 16).ok()?;
                let off = u16::from_str_radix(&hex[2..], 16).ok()?;
                return Some(Symbol::IndexedAbs(page, off));
            }
            return None;
        }
        None
    }

    /// Human-readable serialization for the store layer (`"A"`, `"z20"`, …).
    pub fn as_str(&self) -> String {
        match self {
            Symbol::A => "A".into(),
            Symbol::X => "X".into(),
            Symbol::Y => "Y".into(),
            Symbol::C => "C".into(),
            Symbol::Z => "Z".into(),
            Symbol::N => "N".into(),
            Symbol::V => "V".into(),
            Symbol::Zp(b) => format!("z{b:02x}"),
            Symbol::Abs(a) => format!("a{a:04x}"),
            Symbol::IndexedAbs(p, o) => format!("n{p:02x}{o:02x}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outputs {
    pub values: HashMap<Symbol, u8>,
    pub cycles: u32,
    /// Symbols read during execution (inputs). Recorded for the
    /// optimizer dataset; not part of the fingerprint key.
    pub inputs: Vec<Symbol>,
    /// Final-SP class (DESIGN-phase2.md §3.7): `0` = caller frame
    /// intact (fell off the end), `1` = consumed by `RTS`
    /// (`SP == seeded`). Not part of the fingerprint key, but
    /// promotion requires agreement (stack depth is observable
    /// state after the fragment).
    pub sp_class: u8,
}

pub type Fingerprint = BTreeMap<Symbol, Vec<u8>>;

/// Build fingerprints from per-vector outputs. Every symbol seen in
/// any output gets a default value (from the vector's base image /
/// seeded registers) for vectors where it was not written — exactly
/// the legacy `ensureSymbol` behaviour, made explicit.
pub fn fingerprints(vecs: &[TestVector], results: &[Outputs]) -> Fingerprint {
    assert_eq!(vecs.len(), results.len());
    let mut symbols: Vec<Symbol> = Vec::new();
    for r in results {
        for s in r.values.keys() {
            if !symbols.contains(s) {
                symbols.push(*s);
            }
        }
    }
    symbols.sort();

    let mut out: Fingerprint = BTreeMap::new();
    for sym in symbols {
        let column: Vec<u8> = vecs
            .iter()
            .zip(results.iter())
            .map(|(vec, r)| match r.values.get(&sym) {
                Some(&v) => v,
                None => default_value(vec, sym),
            })
            .collect();
        out.insert(sym, column);
    }
    out
}

/// Value of `sym` in a test vector's base image / seeded registers
/// before any fragment runs. This is both the fingerprint default
/// and the query DSL's input value for a symbol.
pub fn default_value(vec: &TestVector, sym: Symbol) -> u8 {
    let regs = vec.registers();
    match sym {
        Symbol::A => regs.a,
        Symbol::X => regs.x,
        Symbol::Y => regs.y,
        Symbol::C => regs.c as u8,
        Symbol::Z => regs.z as u8,
        Symbol::N => regs.n as u8,
        Symbol::V => regs.v as u8,
        Symbol::Zp(b) => vec.mem_at(b as u16),
        Symbol::Abs(a) => vec.mem_at(a),
        Symbol::IndexedAbs(p, o) => vec.mem_at(((p as u16) << 8) | o),
    }
}

/// Fingerprint of the empty (noop) fragment: every symbol at its
/// default value. A fragment is boring if its fingerprint equals
/// this on every symbol.
pub fn noop_fingerprints(vecs: &[TestVector]) -> Fingerprint {
    let all: Vec<Symbol> = vec![
        Symbol::A,
        Symbol::X,
        Symbol::Y,
        Symbol::C,
        Symbol::Z,
        Symbol::N,
        Symbol::V,
    ];
    let mut out = Fingerprint::new();
    for sym in all {
        out.insert(sym, vecs.iter().map(|v| default_value(v, sym)).collect());
    }
    out
}

/// Cluster ID: a deterministic 64-bit FNV-1a hash over the sorted
/// `(symbol, vector-bytes)` pairs of a fingerprint. Two fragments
/// with the same fingerprint get the same cluster ID on every
/// platform and every run (unlike `DefaultHasher`, whose keys are
/// not guaranteed stable). The store casts this to `i64` for SQLite.
pub fn cluster_id(fp: &Fingerprint) -> u64 {
    const OFFSET: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(PRIME);
        }
    };
    for (sym, col) in fp {
        mix(&sym.as_str().into_bytes());
        mix(&[0xff]); // separator so ("A",[1,2]) != ("A1",[2]) etc.
        mix(col);
    }
    hash
}

pub const MAX_FINGERPRINT_SYMBOLS: usize = 100;

pub fn is_too_much(fp: &Fingerprint) -> bool {
    fp.len() > MAX_FINGERPRINT_SYMBOLS
}

/// Boring = no symbol differs from the noop fingerprint, or every
/// symbol's column is a single repeated byte (e.g. all `0x00`).
pub fn is_boring(fp: &Fingerprint, noop: &Fingerprint) -> bool {
    for (sym, col) in fp {
        if noop.get(sym) != Some(col) && !col.iter().all(|&b| b == col[0]) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector::test_vectors;

    fn outputs(pairs: &[(Symbol, u8)]) -> Outputs {
        Outputs {
            values: pairs.iter().copied().collect(),
            cycles: 0,
            inputs: vec![],
            sp_class: 0,
        }
    }

    #[test]
    fn symbol_parse_roundtrip() {
        for sym in [
            Symbol::A, Symbol::X, Symbol::Y, Symbol::C, Symbol::Z, Symbol::N, Symbol::V,
            Symbol::Zp(0x20), Symbol::Zp(0xff), Symbol::Abs(0x0200), Symbol::Abs(0x9000),
            Symbol::IndexedAbs(3, 5), Symbol::IndexedAbs(8, 0xff),
        ] {
            assert_eq!(Symbol::parse(&sym.as_str()), Some(sym), "{}", sym.as_str());
        }
        assert_eq!(Symbol::parse("z20"), Some(Symbol::Zp(0x20)));
        assert_eq!(Symbol::parse("Z20"), Some(Symbol::Zp(0x20)));
        assert_eq!(Symbol::parse("n0305"), Some(Symbol::IndexedAbs(3, 5)));
        assert_eq!(Symbol::parse("bogus"), None);
        assert_eq!(Symbol::parse("z123"), None);
        assert_eq!(Symbol::parse("a123"), None);
        assert_eq!(Symbol::parse(""), None);
    }

    #[test]
    fn symbol_of_address_classification() {
        assert_eq!(Symbol::of_address(0x0020), Symbol::Zp(0x20));
        assert_eq!(Symbol::of_address(0x0200), Symbol::Abs(0x0200));
        assert_eq!(Symbol::of_address(0x0305), Symbol::IndexedAbs(3, 5));
        assert_eq!(Symbol::of_address(0x9000), Symbol::Abs(0x9000));
    }

    #[test]
    fn fingerprints_fill_defaults() {
        let vecs = test_vectors();
        // A written in every result; Zp(0x20) written in none.
        let results: Vec<Outputs> = vecs.iter().map(|_| outputs(&[(Symbol::A, 0x42)])).collect();
        let fp = fingerprints(&vecs, &results);
        assert_eq!(fp[&Symbol::A], vec![0x42; 16]);
        // Default for Zp from the base image is *not* in the map
        // because no result wrote it — symbols only come from outputs.
        assert!(!fp.contains_key(&Symbol::Zp(0x20)));
    }

    #[test]
    fn cluster_id_is_deterministic_and_sensitive() {
        let vecs = test_vectors();
        let mk = |a: u8| {
            let results: Vec<Outputs> =
                vecs.iter().map(|_| outputs(&[(Symbol::A, a)])).collect();
            fingerprints(&vecs, &results)
        };
        assert_eq!(cluster_id(&mk(1)), cluster_id(&mk(1)));
        assert_ne!(cluster_id(&mk(1)), cluster_id(&mk(2)));
    }

    #[test]
    fn boring_detection() {
        let vecs = test_vectors();
        let noop = noop_fingerprints(&vecs);
        // Empty outputs == noop.
        let results: Vec<Outputs> = vecs.iter().map(|_| outputs(&[])).collect();
        let fp = fingerprints(&vecs, &results);
        assert!(is_boring(&fp, &noop));
        // A = 0x42 in every vector: constant column -> still boring.
        let results: Vec<Outputs> = vecs.iter().map(|_| outputs(&[(Symbol::A, 0x42)])).collect();
        let fp = fingerprints(&vecs, &results);
        assert!(is_boring(&fp, &noop));
        // A = seed A unchanged == noop -> still boring, even though
        // the column varies across vectors.
        let results: Vec<Outputs> =
            vecs.iter().map(|v| outputs(&[(Symbol::A, v.registers().a)])).collect();
        let fp = fingerprints(&vecs, &results);
        assert!(is_boring(&fp, &noop));
        // A = seed A + 1 differs from noop -> not boring.
        let results: Vec<Outputs> = vecs
            .iter()
            .map(|v| outputs(&[(Symbol::A, v.registers().a.wrapping_add(1))]))
            .collect();
        let fp = fingerprints(&vecs, &results);
        assert!(!is_boring(&fp, &noop));
    }
}
