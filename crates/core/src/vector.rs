//! Test vectors: deterministic 64 KiB memory images with registers
//! seeded from `$FF00..$FF04`, exactly as in the legacy design.
//!
//! The RNG is a versioned xorshift (DESIGN.md §4.2). Changing the
//! algorithm or the vector set changes every fingerprint —
//! acceptable on a fresh start, but it must be a deliberate,
//! documented change.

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

/// The v1 vector set: 5 constant fills + 11 seeded random fills.
pub fn test_vectors() -> Vec<TestVector> {
    let mut vecs = Vec::with_capacity(16);
    for seed in [0x00u8, 0x01, 0x80, 0xfe, 0xff] {
        vecs.push(TestVector::constant(seed));
    }
    for i in 1..=11u32 {
        vecs.push(TestVector::random(i));
    }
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
