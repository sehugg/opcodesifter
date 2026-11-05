//! Test vectors: deterministic 64 KiB memory images with registers
//! seeded from `$FF00..$FF04`, exactly as in the legacy design.
//!
//! The RNG is a versioned xorshift (DESIGN.md §4.2). Changing the
//! algorithm or the vector set changes every fingerprint —
//! acceptable on a fresh start, but it must be a deliberate,
//! documented change. The current set is [`VECTOR_SET`]; databases
//! record it in `meta` and the scanner refuses to mix sets.

/// Versioned name of the current vector set. Recorded in the
/// store's `meta` table at scan time (DESIGN.md §7); a database
/// scanned with a different set must be rescanned, because
/// fingerprint columns would otherwise compare different inputs.
pub const VECTOR_SET: &str = "v2-structured";

pub const MEM_SIZE: usize = 0x10000;
pub const REG_SEED_BASE: usize = 0xff00;

#[derive(Clone, Debug)]
pub struct TestVector {
    pub mem: Box<[u8; MEM_SIZE]>,
}

impl TestVector {
    pub fn constant(seed: u8) -> Self {
        let mut mem = Box::new([0u8; MEM_SIZE]);
        mem.fill(seed);
        TestVector { mem }
    }

    pub fn random(seed: u32) -> Self {
        let mut mem = Box::new([0u8; MEM_SIZE]);
        let mut state = seed;
        for byte in mem.iter_mut() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = (state & 0xff) as u8;
        }
        TestVector { mem }
    }

    /// Address-correlated fill: `mem[a] = a` (or its inverse with
    /// `invert`). A read at address `a` returns `a`, so functions
    /// that compute addresses from data (table bases, offsets)
    /// leave a signature in their outputs.
    pub fn ramp(invert: bool) -> Self {
        let mut mem = Box::new([0u8; MEM_SIZE]);
        for (a, byte) in mem.iter_mut().enumerate() {
            let v = (a & 0xff) as u8;
            *byte = if invert { !v } else { v };
        }
        TestVector { mem }
    }

    /// Alternating `0xAA` / `0x55`: every bit is set in half the
    /// bytes. Bit-twiddling fragments (masks, shifts, rotates)
    /// that agree on uniform data often differ here.
    pub fn checkerboard() -> Self {
        let mut mem = Box::new([0u8; MEM_SIZE]);
        for (a, byte) in mem.iter_mut().enumerate() {
            *byte = if a % 2 == 0 { 0xaa } else { 0x55 };
        }
        TestVector { mem }
    }

    /// Block fill: `mem[a] = a >> 4` — each 16-byte block is
    /// constant, so block-boundary behavior (page/block crossings,
    /// `(zp),y` pointer reads) is exercised at every scale.
    pub fn block_ramp() -> Self {
        let mut mem = Box::new([0u8; MEM_SIZE]);
        for (a, byte) in mem.iter_mut().enumerate() {
            *byte = ((a >> 4) & 0xff) as u8;
        }
        TestVector { mem }
    }

    /// Override the register seed bytes at `$FF00..$FF04`
    /// (A, X, Y, flags, SP). The adversarial vectors use this to
    /// place edge-case register values on top of a random memory
    /// image, keeping the seeded-from-memory convention intact.
    pub fn with_registers(mut self, regs: [u8; 5]) -> Self {
        for (i, &r) in regs.iter().enumerate() {
            self.mem[REG_SEED_BASE + i] = r;
        }
        self
    }

    /// Registers seeded from memory at $FF00..$FF04 (legacy layout):
    /// A, X, Y, flags(N=0x80,V=0x40,C=0x01,Z=0x02), SP.
    pub fn registers(&self) -> Registers {
        let flags = self.mem[REG_SEED_BASE + 3];
        Registers {
            a: self.mem[REG_SEED_BASE],
            x: self.mem[REG_SEED_BASE + 1],
            y: self.mem[REG_SEED_BASE + 2],
            n: (flags & 0x80) != 0,
            v: (flags & 0x40) != 0,
            c: (flags & 0x01) != 0,
            z: (flags & 0x02) != 0,
            sp: self.mem[REG_SEED_BASE + 4],
        }
    }

    /// Default value of a memory symbol from the base image.
    pub fn mem_at(&self, addr: u16) -> u8 {
        self.mem[addr as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers {
    pub a: u8,
    pub x: u8,
    pub y: u8,
    pub n: bool,
    pub v: bool,
    pub c: bool,
    pub z: bool,
    pub sp: u8,
}

/// The v2 vector set ([`VECTOR_SET`]): 5 constant fills +
/// 4 structured patterns + 3 seeded random fills + 4 adversarial
/// register seeds on random images = 16 total (same count and
/// cost as v1; the composition changes, not the size).
///
/// Rationale (DESIGN.md §4.2/§13): uniform random data is weak at
/// distinguishing fragments that differ only on rare inputs —
/// ADC overflow (`A=0x7F` + 1), carry-out shifts (`A=0x80`),
/// zp-index wrap (`X=0xFF`), SBC borrow (`C=0`). The adversarial
/// seeds pin those register combinations deterministically so a
/// false equivalence has to survive them; the patterns pin
/// address- and bit-correlated behavior that random fills blur.
pub fn test_vectors() -> Vec<TestVector> {
    let mut vecs = Vec::with_capacity(16);
    // 5 constant fills: every register and every memory byte equal.
    for seed in [0x00u8, 0x01, 0x80, 0xfe, 0xff] {
        vecs.push(TestVector::constant(seed));
    }
    // 4 structured patterns.
    vecs.push(TestVector::ramp(false));
    vecs.push(TestVector::ramp(true));
    vecs.push(TestVector::checkerboard());
    vecs.push(TestVector::block_ramp());
    // 3 seeded random fills (general data-flow coverage).
    for i in 1..=3u32 {
        vecs.push(TestVector::random(i));
    }
    // 4 adversarial register seeds on random images.
    // Flags byte bits: N=0x80 V=0x40 Z=0x02 C=0x01 (see registers()).
    vecs.push(TestVector::random(4).with_registers([0x7f, 0x01, 0x80, 0x41, 0xfd])); // A=7F C+V: ADC overflow cases
    vecs.push(TestVector::random(5).with_registers([0x80, 0xff, 0x00, 0x01, 0xff])); // A=80 C: ASL carry-out; X=FF zp wrap
    vecs.push(TestVector::random(6).with_registers([0xff, 0x00, 0x01, 0x00, 0x01])); // C=0: SBC borrow; X=0; SP near wrap
    vecs.push(TestVector::random(7).with_registers([0x00, 0x80, 0x7f, 0x82, 0x80])); // A=0 Z+N: zero/branch cases; mid-stack SP
    vecs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_count_and_determinism() {
        let vecs = test_vectors();
        assert_eq!(vecs.len(), 16);
        let again = test_vectors();
        for (a, b) in vecs.iter().zip(again.iter()) {
            assert_eq!(a.mem, b.mem);
        }
    }

    #[test]
    fn adversarial_seeds_present() {
        let vecs = test_vectors();
        let has = |a: u8, c: bool| vecs.iter().any(|v| {
            let r = v.registers();
            r.a == a && r.c == c
        });
        // ADC overflow requires A=0x7F with a carry-in to add.
        assert!(has(0x7f, true));
        // ASL carry-out requires A=0x80.
        assert!(has(0x80, true));
        // SBC borrow requires C=0.
        assert!(has(0xff, false));
        // Zero/branch cases require A=0 with Z set.
        assert!(vecs.iter().any(|v| {
            let r = v.registers();
            r.a == 0 && r.z
        }));
        // Zp-index wrap requires X=0xFF.
        assert!(vecs.iter().any(|v| v.registers().x == 0xff));
    }

    #[test]
    fn pattern_vectors_shape() {
        let ramp = TestVector::ramp(false);
        assert_eq!(ramp.mem_at(0x20), 0x20);
        assert_eq!(ramp.mem_at(0xff), 0xff);
        assert_eq!(ramp.mem_at(0x100), 0x00); // wraps in the low byte
        let inv = TestVector::ramp(true);
        assert_eq!(inv.mem_at(0x20), !0x20);
        let check = TestVector::checkerboard();
        assert_eq!(check.mem_at(0x20), 0xaa);
        assert_eq!(check.mem_at(0x21), 0x55);
        let block = TestVector::block_ramp();
        assert_eq!(block.mem_at(0x00), 0);
        assert_eq!(block.mem_at(0x0f), 0);
        assert_eq!(block.mem_at(0x10), 1);
        assert_eq!(block.mem_at(0x100), 0x10);
        // with_registers overrides the seed bytes only.
        let v = TestVector::random(4).with_registers([0x7f, 0x01, 0x80, 0x41, 0xfd]);
        let r = v.registers();
        assert_eq!((r.a, r.x, r.y, r.sp), (0x7f, 0x01, 0x80, 0xfd));
        assert!(r.v && r.c && !r.n && !r.z);
    }

    #[test]
    fn constant_vector_registers() {
        let v = TestVector::constant(0xff);
        let r = v.registers();
        assert_eq!((r.a, r.x, r.y, r.sp), (0xff, 0xff, 0xff, 0xff));
        assert!(r.n && r.v && r.c && r.z);
        let v = TestVector::constant(0x00);
        let r = v.registers();
        assert_eq!((r.a, r.x, r.sp), (0, 0, 0));
        assert!(!r.n && !r.v && !r.c && !r.z);
    }
}
