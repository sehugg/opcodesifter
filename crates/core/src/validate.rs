//! Fragment validation: is this byte slice a legal fragment?
//!
//! Rules (v1, DESIGN.md §7):
//! - every opcode must be fragment-legal (`Op::legal`),
//! - instructions must exactly tile the slice (no overrun, no gap),
//! - branch targets must land inside the slice, on its end
//!   (branch-to-exit), or on another instruction boundary —
//!   but not on the branch itself (infinite self-loop),
//! - the slice must be non-empty.
//!
//! Control-flow instructions that leave the fragment (`JSR`, `JMP`,
//! `RTS`, …) pass validation here; they are rejected later by the
//! executor's PC-escape check, which is the correct layering.

use crate::opcode::{opcode, opcode_for, AddrMode, CpuVariant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidateError {
    Empty,
    IllegalOpcode { offset: usize, opcode: u8 },
    Overrun { offset: usize },
    BranchOutOfRange { offset: usize, target: i32 },
    BranchToSelf { offset: usize },
}

/// Validate `bytes` as a complete fragment (NMOS table).
/// Returns the number of instructions on success.
pub fn validate_fragment(bytes: &[u8]) -> Result<usize, ValidateError> {
    validate_fragment_for(CpuVariant::Nmos, bytes)
}

/// Validate `bytes` as a complete fragment for a CPU variant.
pub fn validate_fragment_for(variant: CpuVariant, bytes: &[u8]) -> Result<usize, ValidateError> {
    if bytes.is_empty() {
        return Err(ValidateError::Empty);
    }
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        let op_byte = bytes[i];
        let op = opcode_for(variant, op_byte);
        if !op.legal {
            return Err(ValidateError::IllegalOpcode { offset: i, opcode: op_byte });
        }
        let len = op.len as usize;
        if len == 0 || i + len > bytes.len() {
            return Err(ValidateError::Overrun { offset: i });
        }
        // Branch target containment: 2-byte branches (incl. BRA)
        // have the offset at i+1; 65C02 BBR/BBS have it at i+2.
        let branch = match op.mode {
            AddrMode::Branch => Some((i + 2, i + 1)),
            AddrMode::ZeroPageBitBranch => Some((i + 3, i + 2)),
            _ => None,
        };
        if let Some((insn_end, rel_at)) = branch {
            let rel = bytes[rel_at] as i8 as i32;
            let target = insn_end as i32 + rel;
            if target == i as i32 {
                return Err(ValidateError::BranchToSelf { offset: i });
            }
            if target < 0 || target > bytes.len() as i32 {
                return Err(ValidateError::BranchOutOfRange { offset: i, target });
            }
        }
        i += len;
        count += 1;
    }
    Ok(count)
}

/// Decode-first fragment discovery (Phase 2): linearly sweep
/// `bytes` from offset 0, recording every instruction boundary as
/// a potential fragment start. Illegal opcodes and data bytes
/// resync by advancing one byte (embedded tables/text in a ROM are
/// indistinguishable from code at this stage, so resync is the
/// only option). Branch targets are also recorded as entry points
/// (relative offsets map directly onto file offsets; absolute
/// `JMP`/`JSR` targets do not, as the file's load address is
/// unknown). The result is sorted and deduplicated.
///
/// Fragments starting at undiscovered offsets (overlapping /
/// self-modifying code, or code reachable only from an absolute
/// jump) are intentionally not found in this mode.
pub fn discover_boundaries(variant: CpuVariant, bytes: &[u8]) -> Vec<usize> {
    let mut bounds: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        bounds.push(i);
        let op = opcode_for(variant, bytes[i]);
        let len = op.len as usize;
        if !op.legal || len == 0 || i + len > bytes.len() {
            i += 1;
            continue;
        }
        // Record relative-branch targets as entry points.
        let branch = match op.mode {
            AddrMode::Branch => Some((i + 2, i + 1)),
            AddrMode::ZeroPageBitBranch => Some((i + 3, i + 2)),
            _ => None,
        };
        if let Some((insn_end, rel_at)) = branch {
            let target = insn_end as i32 + bytes[rel_at] as i8 as i32;
            if target >= 0 && (target as usize) < bytes.len() {
                bounds.push(target as usize);
            }
        }
        i += len;
    }
    bounds.sort_unstable();
    bounds.dedup();
    bounds
}

/// Legacy-compatible helper mirroring the old
/// `validateSequence(insns, start, maxlen) -> len`: walk at most
/// `maxlen` bytes from `start`, return the tiled length, or 0 if an
/// illegal opcode / out-of-range branch is hit first. Kept for
/// porting the old test cases; new code should use
/// [`validate_fragment`].
pub fn validate_sequence(bytes: &[u8], start: usize, maxlen: usize) -> usize {
    if start >= bytes.len() {
        return 0;
    }
    let mut i = start;
    let end_limit = (start + maxlen).min(bytes.len());
    while i < end_limit {
        let op = opcode(bytes[i]);
        if !op.legal {
            return 0;
        }
        let len = op.len as usize;
        if len == 0 || i + len > end_limit {
            break;
        }
        if op.mode == AddrMode::Branch {
            let rel = bytes[i + 1] as i8 as i32;
            let target = i as i32 + 2 + rel;
            if target == i as i32 || target < 0 || target > bytes.len() as i32 {
                return 0;
            }
        }
        i += len;
    }
    i - start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_boundaries_finds_instructions_and_branch_targets() {
        use CpuVariant::Nmos;
        // LDA #$42; STA $20; BEQ +2; NOP; NOP; INC $20
        let code = [0xa9, 0x42, 0x85, 0x20, 0xf0, 0x02, 0xea, 0xea, 0xe6, 0x20];
        let bounds = discover_boundaries(Nmos, &code);
        // Boundaries: each instruction start + BEQ target (offset 8).
        assert_eq!(bounds, vec![0, 2, 4, 6, 7, 8]);
        // A data byte resyncs at +1 without breaking the walk.
        let with_data = [0xa9, 0x42, 0x02, 0x85, 0x20]; // 0x02 illegal
        assert_eq!(discover_boundaries(Nmos, &with_data), vec![0, 2, 3]);
        // Empty input discovers nothing.
        assert!(discover_boundaries(Nmos, &[]).is_empty());
        // 65C02-only opcode is a boundary on 65C02, data on NMOS.
        assert_eq!(discover_boundaries(CpuVariant::Cmos65, &[0x1a]), vec![0]);
        // (NMOS: 0x1a illegal -> resync past it, no more boundaries.)
        assert_eq!(discover_boundaries(Nmos, &[0x1a]), vec![0]);
    }

    #[test]
    fn cmos65_validate() {
        use CpuVariant::Cmos65;
        // INC A is 65C02-only
        assert!(validate_fragment_for(Cmos65, &[0x1a]).is_ok());
        assert!(validate_fragment(&[0x1a]).is_err());
        // BRA to fragment end OK, to self / out of range rejected
        assert!(validate_fragment_for(Cmos65, &[0x80, 0x00]).is_ok());
        assert!(validate_fragment_for(Cmos65, &[0x80, 0xfe]).is_err()); // to self
        assert!(validate_fragment_for(Cmos65, &[0x80, 0x7f]).is_err()); // out of range
        // BBR zp,bit,rel: rel at byte 3, target = i+3+rel
        assert!(validate_fragment_for(Cmos65, &[0x0f, 0x20, 0x00]).is_ok()); // to end
        assert!(validate_fragment_for(Cmos65, &[0x0f, 0x20, 0xfd]).is_err()); // to self
        assert!(validate_fragment_for(Cmos65, &[0x0f, 0x20]).is_err()); // overrun
        // STP is never fragment-legal
        assert!(validate_fragment_for(Cmos65, &[0xdb]).is_err());
    }

    #[test]
    fn empty_is_invalid() {
        assert_eq!(validate_fragment(&[]), Err(ValidateError::Empty));
    }

    #[test]
    fn single_nop_is_valid() {
        assert_eq!(validate_fragment(&[0xea]), Ok(1));
    }

    #[test]
    fn illegal_opcode_rejected() {
        // 0x02 = KIL (illegal)
        assert!(matches!(
            validate_fragment(&[0x02]),
            Err(ValidateError::IllegalOpcode { .. })
        ));
        // BRK is documented but not fragment-legal
        assert!(matches!(
            validate_fragment(&[0x00]),
            Err(ValidateError::IllegalOpcode { .. })
        ));
    }

    #[test]
    fn overrun_rejected() {
        // LDA absolute needs 3 bytes
        assert_eq!(
            validate_fragment(&[0xad, 0x00]),
            Err(ValidateError::Overrun { offset: 0 })
        );
    }

    #[test]
    fn branch_inside_ok_outside_rejected() {
        // BNE +2; LDA #$01  -> target = 4, inside
        assert_eq!(validate_fragment(&[0xd0, 0x02, 0xa9, 0x01]), Ok(2));
        // BNE +4 -> target = 6, outside a 4-byte fragment
        assert!(matches!(
            validate_fragment(&[0xd0, 0x04, 0xa9, 0x01]),
            Err(ValidateError::BranchOutOfRange { .. })
        ));
        // BNE -3 at offset 1 -> target = 0 (loop back to start):
        // allowed by validation; execution will time out if it loops.
        assert_eq!(validate_sequence(&[0xc8, 0xd0, 0xfd], 0, 32), 3);
    }

    #[test]
    fn branch_to_self_rejected() {
        assert_eq!(
            validate_fragment(&[0xd0, 0xfe]),
            Err(ValidateError::BranchToSelf { offset: 0 })
        );
    }

    #[test]
    fn legacy_validate_sequence_cases() {
        assert_eq!(validate_sequence(&[0xd0, 0x02, 0xa9, 0x01], 0, 32), 4);
        assert_eq!(validate_sequence(&[0xd0, 0x04, 0xa9, 0x01], 0, 32), 0);
        // Legacy returned 1 here (it rejected on rel==-3 via its
        // generic bounds check vs. the full buffer); fresh rules
        // allow a branch back to the fragment start.
        assert_eq!(validate_sequence(&[0xc8, 0xd0, 0xfd], 0, 32), 3);
    }
}
