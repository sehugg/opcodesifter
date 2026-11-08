//! Canonicalization: rewrite addresses so the same logic at
//! different locations collides to the same byte string.
//!
//! Rules (DESIGN.md §5), ported from the legacy
//! `canonicalizeSequence` but with two fixes:
//! - `aa,y` (e.g. `LDX $aa,y`) is handled like `aa,x` (single $00
//!   base, fail on a second distinct base) instead of being silently
//!   left uncanonicalized;
//! - `(AAAA)` indirect JMP is left alone (its target is control
//!   flow, and such fragments fail at execution anyway).

use crate::opcode::{opcode_for, AddrMode, CpuVariant};

pub const ZP_START: u8 = 0x20;
const ABS_START: u16 = 0x0200;
const ABS_MAX: u16 = 0x02FF; // ABS_START + 256
const INDEXED_START: u16 = 0x0300;
const INDEXED_MAX: u16 = 0x08FF; // exclusive upper bound in the legacy code (ENDPG=8)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonResult {
    /// Instruction-boundary offsets (as in the legacy `offsets`).
    pub offsets: Vec<usize>,
    /// Canonicalization address map: `(original_addr, canon_addr)`
    /// pairs, in first-appearance order. Zero-page, absolute and
    /// indexed-base addresses are recorded; zp,X/Y and (aa,x)
    /// bases canonicalize implicitly to a zero operand. The
    /// liveness analysis (DESIGN-phase2.md §2) uses this to map
    /// original addresses back to canonical symbols.
    pub map: Vec<(u16, u16)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonError {
    ZeroPageOverflow,
    AbsoluteOverflow,
    IndexedOverflow,
    SecondIndirectBase,
}

/// Canonicalize `insns` in place (NMOS table). Assumes the
/// fragment has already passed
/// [`crate::validate::validate_fragment`]; overruns are treated as
/// `ZeroPageOverflow`-style failures only insofar as the caller
/// should not call this on invalid input — we return
/// `SecondIndirectBase` never, but guard against panics by checking
/// bounds and returning an overflow error.
pub fn canonicalize(insns: &mut [u8]) -> Result<CanonResult, CanonError> {
    canonicalize_for(CpuVariant::Nmos, insns)
}

/// Canonicalize `insns` in place for a CPU variant. Assumes the
/// fragment has already passed
/// [`crate::validate::validate_fragment_for`].
pub fn canonicalize_for(variant: CpuVariant, insns: &mut [u8]) -> Result<CanonResult, CanonError> {
    let mut zp_next: u16 = ZP_START as u16;
    let mut abs_next: u16 = ABS_START;
    let mut indexed_next: u16 = INDEXED_START;
    // Address maps are tiny (a handful of entries per fragment);
    // a linear-scan Vec beats a HashMap allocation in the hot loop.
    let mut map: Vec<(u16, u16)> = Vec::new();
    fn map_get(map: &[(u16, u16)], k: u16) -> Option<u16> {
        map.iter().find(|(key, _)| *key == k).map(|(_, v)| *v)
    }
    let mut indirect_base: Option<u8> = None;
    let mut offsets = Vec::new();

    let mut i = 0usize;
    while i < insns.len() {
        offsets.push(i);
        let op = opcode_for(variant, insns[i]);
        // Defensive: validator guarantees these, but never panic.
        if i + (op.len as usize) > insns.len() {
            return Err(CanonError::ZeroPageOverflow);
        }
        match op.mode {
            AddrMode::ZeroPage | AddrMode::IndirectY | AddrMode::ZeroPageIndirect
            | AddrMode::ZeroPageBit | AddrMode::ZeroPageBitBranch => {
                let orig = insns[i + 1];
                let canon = if let Some(c) = map_get(&map, orig as u16) {
                    c
                } else {
                    if zp_next >= 0x100 {
                        return Err(CanonError::ZeroPageOverflow);
                    }
                    let c = zp_next;
                    map.push((orig as u16, c));
                    zp_next += 1;
                    if op.mode == AddrMode::IndirectY {
                        zp_next += 1; // pointer occupies a second slot
                    }
                    c
                };
                // For (aa),y the legacy code bumps zp_next even on a
                // cache hit only via the slot reservation above on first
                // sight; subsequent hits reuse the same slot. (Matches
                // legacy behaviour exercised by the ported tests.)
                insns[i + 1] = canon as u8;
            }
            AddrMode::Absolute => {
                let orig = insns[i + 1] as u16 | ((insns[i + 2] as u16) << 8);
                let canon = if let Some(c) = map_get(&map, orig) {
                    c
                } else {
                    if abs_next > ABS_MAX {
                        return Err(CanonError::AbsoluteOverflow);
                    }
                    let c = abs_next;
                    map.push((orig, c));
                    abs_next += 1;
                    c
                };
                insns[i + 1] = (canon & 0xff) as u8;
                insns[i + 2] = (canon >> 8) as u8;
            }
            AddrMode::AbsoluteX | AddrMode::AbsoluteY => {
                let orig = insns[i + 1] as u16 | ((insns[i + 2] as u16) << 8);
                let canon = if let Some(c) = map_get(&map, orig) {
                    c
                } else {
                    if indexed_next >= INDEXED_MAX {
                        return Err(CanonError::IndexedOverflow);
                    }
                    let c = indexed_next;
                    map.push((orig, c));
                    indexed_next += 256;
                    c
                };
                insns[i + 1] = (canon & 0xff) as u8;
                insns[i + 2] = (canon >> 8) as u8;
            }
            AddrMode::ZeroPageX | AddrMode::ZeroPageY | AddrMode::IndirectX => {
                let orig = insns[i + 1];
                match indirect_base {
                    Some(base) if base != orig => return Err(CanonError::SecondIndirectBase),
                    _ => {
                        indirect_base = Some(orig);
                        insns[i + 1] = 0;
                    }
                }
            }
            AddrMode::Immediate | AddrMode::Implied | AddrMode::Branch | AddrMode::Indirect => {
                // unchanged
            }
        }
        i += op.len as usize;
    }
    Ok(CanonResult { offsets, map })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(src: &[u8]) -> Result<Vec<u8>, CanonError> {
        let mut v = src.to_vec();
        canonicalize(&mut v)?;
        Ok(v)
    }

    #[test]
    fn cmos65_zp_indirect_and_bit_ops_remap() {
        use crate::opcode::CpuVariant;
        let mut v = vec![0xb2, 0x99, 0x07, 0x42, 0x2f, 0x55, 0x01];
        // LDA ($99); RMB $42,0; BBR $55,2,+1
        canonicalize_for(CpuVariant::Cmos65, &mut v).unwrap();
        assert_eq!(v, vec![0xb2, 0x20, 0x07, 0x21, 0x2f, 0x22, 0x01]);
        // BRA offset is untouched (branch-relative, like Branch)
        let mut v = vec![0x80, 0x02];
        canonicalize_for(CpuVariant::Cmos65, &mut v).unwrap();
        assert_eq!(v, vec![0x80, 0x02]);
    }

    // --- Ported from test/test.ts `canonizer` cases ---

    #[test]
    fn zp_and_absolute() {
        assert_eq!(canon(&[0xa5, 0x00]).unwrap(), vec![0xa5, 0x20]);
        assert_eq!(canon(&[0xa9, 0x12]).unwrap(), vec![0xa9, 0x12]);
        assert_eq!(canon(&[0xa5, 0x12, 0xa5, 0xff]).unwrap(), vec![0xa5, 0x20, 0xa5, 0x21]);
        assert_eq!(
            canon(&[0xa5, 0x12, 0x6d, 0x12, 0x13, 0x2d, 0xff, 0xff, 0x2d, 0x12, 0x13]).unwrap(),
            vec![0xa5, 0x20, 0x6d, 0x00, 0x02, 0x2d, 0x01, 0x02, 0x2d, 0x00, 0x02]
        );
    }

    #[test]
    fn indirect_y() {
        assert_eq!(canon(&[0x71, 0x71, 0xa5, 0x71]).unwrap(), vec![0x71, 0x20, 0xa5, 0x20]);
        assert_eq!(canon(&[0x71, 0x71, 0xa5, 0x72]).unwrap(), vec![0x71, 0x20, 0xa5, 0x22]);
        assert_eq!(canon(&[0xa5, 0x72, 0x71, 0x71]).unwrap(), vec![0xa5, 0x20, 0x71, 0x21]);
    }

    #[test]
    fn indirect_x_single_base() {
        assert_eq!(canon(&[0x36, 0x88, 0x36, 0x88]).unwrap(), vec![0x36, 0x00, 0x36, 0x00]);
        assert_eq!(canon(&[0x36, 0x88, 0x36, 0x89]), Err(CanonError::SecondIndirectBase));
    }

    #[test]
    fn indexed_absolute() {
        assert_eq!(
            canon(&[0x19, 0x88, 0x20, 0xde, 0x88, 0x20]).unwrap(),
            vec![0x19, 0x00, 0x03, 0xde, 0x00, 0x03]
        );
        assert_eq!(
            canon(&[0x19, 0x88, 0x20, 0xde, 0x88, 0x21]).unwrap(),
            vec![0x19, 0x00, 0x03, 0xde, 0x00, 0x04]
        );
        assert_eq!(
            canon(&[0x19, 0x88, 0x20, 0xde, 0x89, 0x20]).unwrap(),
            vec![0x19, 0x00, 0x03, 0xde, 0x00, 0x04]
        );
    }

    #[test]
    fn branch_unchanged() {
        assert_eq!(canon(&[0xd0, 0x02, 0xa9, 0x01]).unwrap(), vec![0xd0, 0x02, 0xa9, 0x01]);
        assert_eq!(canon(&[0xc8, 0xd0, 0xfd]).unwrap(), vec![0xc8, 0xd0, 0xfd]);
    }

    #[test]
    fn zp_y_uses_indirect_base_rule() {
        // LDX $aa,y (0xb6) — legacy left this uncanonicalized; we
        // now apply the single-base rule like aa,x.
        assert_eq!(canon(&[0xb6, 0x88]).unwrap(), vec![0xb6, 0x00]);
        assert_eq!(
            canon(&[0xb6, 0x88, 0xb6, 0x89]),
            Err(CanonError::SecondIndirectBase)
        );
    }

    /// Phase 3.2 soundness: canonicalization erases *which* address was
    /// touched, so a VIC register write and a plain RAM write are the
    /// same fragment. Anything downstream that treats a cluster as
    /// "pure RAM semantics" must know the hardware mask was lost here.
    #[test]
    fn hardware_and_ram_addresses_canonicalize_identically() {
        let vic = canon(&[0xa9, 0x01, 0x8d, 0x20, 0xd0]).unwrap(); // LDA #1; STA $D020
        let ram = canon(&[0xa9, 0x01, 0x8d, 0x00, 0x04]).unwrap(); // LDA #1; STA $0400
        assert_eq!(vic, ram);
        // Zero page too: C64 $01 (bank switching) vs. plain $55.
        assert_eq!(canon(&[0xa5, 0x01]).unwrap(), canon(&[0xa5, 0x55]).unwrap());
    }
}
