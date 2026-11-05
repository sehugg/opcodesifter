//! Adapter: the `mos6502` crate behind `opcodesifter_core::Executor`.
//!
//! Design notes (DESIGN.md §6.2):
//! - `CPU<RunState, Nmos6502>` owns the bus, so `RunState` is a plain
//!   struct implementing `mos6502::memory::Bus` — no closures, no
//!   `Box<dyn Bus>`.
//! - Registers are seeded directly; `reset()` is never called (it
//!   would decrement SP three times and read $FFFC, tagging spurious
//!   symbols and desyncing the SP check).
//! - Code fetches at $FF00.. return fragment bytes *untagged*,
//!   matching the legacy `RunState::read` early-return; every other
//!   read tags an input symbol, every write tags an output symbol.
//!   Reads of previously-written addresses return the written value
//!   (legacy readback behaviour).
//! - Interrupts are never pending (defaults), and `BRK` is excluded
//!   by the validator, so no interrupt path can run.
//! - **Caller frame (RTS support):** execution simulates being
//!   called as a subroutine. SP is seeded two bytes below the
//!   vector's SP and a return address of `end - 1` is placed in
//!   the two frame slots, so `RTS` lands exactly at the fragment
//!   end. The final SP check therefore accepts `seeded - 2`
//!   (fell off the end, frame intact) or `seeded` (frame consumed
//!   by `RTS`); anything else is a `StackMismatch`. This makes
//!   `RTS`-terminated routines and internal `JSR`/`RTS` pairs
//!   discoverable instead of dying as `PcEscape`.

use mos6502::cpu::CPU;
use mos6502::instruction::{Nmos6502, W65C02S};
use mos6502::memory::Bus;
use mos6502::registers::{Registers, StackPointer, Status};
use mos6502::Variant;
use opcodesifter_core::executor::{Executor, SimError, MAX_CYCLES, MAX_STEPS};
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_core::fingerprint::{Outputs, Symbol};
use opcodesifter_core::vector::TestVector;
use std::collections::{HashMap, HashSet};

pub const FRAGMENT_BASE: u16 = 0xff00;

pub struct RunState {
    base: Box<[u8; 65536]>,
    frag: Vec<u8>,
    outputs: HashMap<Symbol, u8>,
    inputs: HashSet<Symbol>,
}

impl RunState {
    pub fn new() -> Self {
        RunState {
            base: Box::new([0u8; 65536]),
            frag: Vec::new(),
            outputs: HashMap::new(),
            inputs: HashSet::new(),
        }
    }

    fn load(&mut self, frag: &[u8], vec: &TestVector) {
        self.base = vec.mem.clone();
        self.frag = frag.to_vec();
        self.outputs.clear();
        self.inputs.clear();
    }
}

impl Default for RunState {
    fn default() -> Self {
        Self::new()
    }
}

impl Bus for RunState {
    fn get_byte(&mut self, addr: u16) -> u8 {
        let off = addr.wrapping_sub(FRAGMENT_BASE);
        if (off as usize) < self.frag.len() && addr >= FRAGMENT_BASE {
            return self.frag[off as usize];
        }
        let sym = Symbol::of_address(addr);
        self.inputs.insert(sym);
        if let Some(&v) = self.outputs.get(&sym) {
            return v;
        }
        // Legacy special cases at the top of memory.
        if addr >= 0xfffa {
            return match addr {
                0xfffc => 0x00,
                0xfffd => 0xff,
                _ => 0x00,
            };
        }
        self.base[addr as usize]
    }

    fn set_byte(&mut self, addr: u16, value: u8) {
        self.outputs.insert(Symbol::of_address(addr), value);
    }
}

pub type SifterCpu = CPU<RunState, Nmos6502>;

/// Newtype wrapper around the crate's `CPU`, generic over the
/// mos6502 variant so NMOS and 65C02 share one adapter.
///
/// Required for two reasons:
/// 1. Orphan rule: `Executor` (defined in `core`) cannot be
///    implemented for `CPU` (defined in `mos6502`) in this crate —
///    neither trait nor type is local. A local newtype fixes this.
/// 2. Name collision: `CPU` already has an inherent `run()` method,
///    which would shadow the trait method at every call site.
pub struct Mos6502Executor<V: Variant> {
    pub cpu: CPU<RunState, V>,
}

pub fn new_executor() -> Mos6502Executor<Nmos6502> {
    Mos6502Executor { cpu: CPU::new(RunState::new(), Nmos6502) }
}

/// 65C02 executor: the modern W65C02S flavor (`Mos65C02<true, true>`,
/// WDC + Rockwell), which includes the BBR/BBS/RMB/SMB bit
/// instructions. (The crate's `Cmos6502` alias is WDC-only and
/// decodes those opcodes as NMOS `SLO` — a trap we avoid here.)
pub fn new_executor_65c02() -> Mos6502Executor<W65C02S> {
    Mos6502Executor { cpu: CPU::new(RunState::new(), W65C02S) }
}

/// Executor for either CPU variant, for call sites that pick the
/// variant at runtime (scan workers, export/optimize re-execution).
pub enum AnyExecutor {
    Nmos(Mos6502Executor<Nmos6502>),
    Cmos65(Mos6502Executor<W65C02S>),
}

impl AnyExecutor {
    pub fn for_variant(variant: CpuVariant) -> AnyExecutor {
        match variant {
            CpuVariant::Nmos => AnyExecutor::Nmos(new_executor()),
            CpuVariant::Cmos65 => AnyExecutor::Cmos65(new_executor_65c02()),
        }
    }
}

impl Executor for AnyExecutor {
    fn run(&mut self, frag: &[u8], vec: &TestVector) -> Result<Outputs, SimError> {
        match self {
            AnyExecutor::Nmos(exec) => exec.run(frag, vec),
            AnyExecutor::Cmos65(exec) => exec.run(frag, vec),
        }
    }
}

impl<V: Variant + Send + Sync> Executor for Mos6502Executor<V> {
    fn run(&mut self, frag: &[u8], vec: &TestVector) -> Result<Outputs, SimError> {
        let cpu = &mut self.cpu;
        let regs = vec.registers();
        let mut status = Status::empty();
        status.set(Status::PS_UNUSED, true);
        status.set(Status::PS_DISABLE_INTERRUPTS, true);
        if regs.n {
            status.set(Status::PS_NEGATIVE, true);
        }
        if regs.v {
            status.set(Status::PS_OVERFLOW, true);
        }
        if regs.z {
            status.set(Status::PS_ZERO, true);
        }
        if regs.c {
            status.set(Status::PS_CARRY, true);
        }
        // D is always clear on entry (DESIGN.md §6.3).

        // Simulate a caller frame: SP two below the vector's SP,
        // with return address `end - 1` in the frame slots so that
        // RTS computes PC = (end - 1) + 1 = end. Base-image writes
        // bypass input/output tagging (the frame is not a symbol).
        let initial_sp = regs.sp;
        let frame_sp = initial_sp.wrapping_sub(2);
        cpu.registers = Registers {
            accumulator: regs.a,
            index_x: regs.x,
            index_y: regs.y,
            stack_pointer: StackPointer(frame_sp),
            program_counter: FRAGMENT_BASE,
            status,
            mpr: [0; 8],
        };
        cpu.memory.load(frag, vec);
        cpu.cycles = 0;

        let end = FRAGMENT_BASE + frag.len() as u16;
        let ret = end.wrapping_sub(1);
        cpu.memory.base[(0x100 | frame_sp.wrapping_add(1) as u16) as usize] = ret as u8;
        cpu.memory.base[(0x100 | frame_sp.wrapping_add(2) as u16) as usize] = (ret >> 8) as u8;
        let mut steps: u64 = 0;
        while cpu.registers.program_counter != end {
            let pc = cpu.registers.program_counter;
            if pc < FRAGMENT_BASE || pc >= end {
                return Err(SimError::PcEscape);
            }
            if cpu.cycles > MAX_CYCLES || steps > MAX_STEPS {
                return Err(SimError::Timeout);
            }
            let Some(decoded) = cpu.fetch_next_and_decode() else {
                return Err(SimError::InvalidOpcode);
            };
            cpu.execute_instruction(decoded);
            steps += 1;
        }

        // Fell off the end (frame intact) or returned via RTS
        // (frame consumed) are both legal; anything else means
        // the fragment left the stack unbalanced.
        let sp = cpu.registers.stack_pointer.0;
        let sp_class = if sp == frame_sp {
            0
        } else if sp == initial_sp {
            1
        } else {
            return Err(SimError::StackMismatch);
        };
        if cpu.registers.status.contains(Status::PS_DECIMAL_MODE) {
            return Err(SimError::DecimalMode);
        }

        let mut values = cpu.memory.outputs.clone();
        let st = cpu.registers.status;
        values.insert(Symbol::A, cpu.registers.accumulator);
        values.insert(Symbol::X, cpu.registers.index_x);
        values.insert(Symbol::Y, cpu.registers.index_y);
        values.insert(Symbol::C, st.contains(Status::PS_CARRY) as u8);
        values.insert(Symbol::Z, st.contains(Status::PS_ZERO) as u8);
        values.insert(Symbol::N, st.contains(Status::PS_NEGATIVE) as u8);
        values.insert(Symbol::V, st.contains(Status::PS_OVERFLOW) as u8);

        let mut inputs: Vec<Symbol> = cpu.memory.inputs.iter().copied().collect();
        inputs.sort();
        Ok(Outputs { values, cycles: cpu.cycles as u32, inputs, sp_class })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::fingerprint::{fingerprints, is_boring, noop_fingerprints};
    use opcodesifter_core::vector::test_vectors;

    fn run_all(frag: &[u8]) -> Vec<Outputs> {
        let vecs = test_vectors();
        let mut cpu = new_executor();
        vecs.iter().map(|v| cpu.run(frag, v).expect("fragment should run")).collect()
    }

    #[test]
    fn nop_is_noop_and_boring() {
        let vecs = test_vectors();
        let results = run_all(&[0xea]);
        let fp = fingerprints(&vecs, &results);
        assert!(is_boring(&fp, &noop_fingerprints(&vecs)));
        assert!(results.iter().all(|r| r.cycles == 2));
    }

    #[test]
    fn nop_nop_equivalent_to_nop() {
        let vecs = test_vectors();
        let a = fingerprints(&vecs, &run_all(&[0xea]));
        let b = fingerprints(&vecs, &run_all(&[0xea, 0xea]));
        assert_eq!(a, b);
    }

    #[test]
    fn lda_immediate_sets_a_and_cycles() {
        let results = run_all(&[0xa9, 0x42]);
        assert!(results.iter().all(|r| r.values[&Symbol::A] == 0x42));
        assert!(results.iter().all(|r| r.cycles == 2));
    }

    #[test]
    fn inc_zp_reads_and_writes_symbol() {
        // INC $20 : read zp20, write zp20+1 (mod 256), 5 cycles
        let results = run_all(&[0xe6, 0x20]);
        for (vec, r) in test_vectors().iter().zip(results.iter()) {
            let expected = vec.mem_at(0x20).wrapping_add(1);
            assert_eq!(r.values[&Symbol::Zp(0x20)], expected);
            assert!(r.inputs.contains(&Symbol::Zp(0x20)));
            assert_eq!(r.cycles, 5);
        }
    }

    #[test]
    fn adc_adds_with_carry_and_reports_cycles() {
        // CLC; ADC #$01  -> A+1, 4 cycles total
        let vecs = test_vectors();
        let mut cpu = new_executor();
        for v in &vecs {
            let r = cpu.run(&[0x18, 0x69, 0x01], v).unwrap();
            assert_eq!(r.values[&Symbol::A], v.registers().a.wrapping_add(1));
            assert_eq!(r.cycles, 4);
        }
    }

    #[test]
    fn tax_copies_a_to_x() {
        let results = run_all(&[0xaa]);
        for (vec, r) in test_vectors().iter().zip(results.iter()) {
            assert_eq!(r.values[&Symbol::X], vec.registers().a);
        }
    }

    #[test]
    fn pc_escape_rejected() {
        // JMP $9000 leaves the fragment
        let vecs = test_vectors();
        let mut cpu = new_executor();
        assert_eq!(cpu.run(&[0x4c, 0x00, 0x90], &vecs[0]), Err(SimError::PcEscape));
    }

    #[test]
    fn stack_mismatch_rejected() {
        // PHA without PLA
        let vecs = test_vectors();
        let mut cpu = new_executor();
        assert_eq!(cpu.run(&[0x48], &vecs[0]), Err(SimError::StackMismatch));
    }

    #[test]
    fn pha_pla_balanced_ok() {
        let vecs = test_vectors();
        let mut cpu = new_executor();
        assert!(cpu.run(&[0x48, 0x68], &vecs[0]).is_ok());
    }

    #[test]
    fn rts_terminated_fragment_runs() {
        // LDA #$42; STA $20; RTS — returns via the caller frame,
        // 2 + 3 + 6 = 11 cycles.
        let results = run_all(&[0xa9, 0x42, 0x85, 0x20, 0x60]);
        assert!(results.iter().all(|r| r.values[&Symbol::A] == 0x42));
        assert!(results.iter().all(|r| r.values[&Symbol::Zp(0x20)] == 0x42));
        assert!(results.iter().all(|r| r.cycles == 11));
    }

    #[test]
    fn bare_rts_is_a_noop_return() {
        // A lone RTS just consumes the caller frame.
        let results = run_all(&[0x60]);
        assert!(results.iter().all(|r| r.cycles == 6));
    }

    #[test]
    fn pha_pla_then_rts_balanced_ok() {
        let vecs = test_vectors();
        let mut cpu = new_executor();
        assert!(cpu.run(&[0x48, 0x68, 0x60], &vecs[0]).is_ok());
    }

    #[test]
    fn jsr_rts_internal_subroutine() {
        // JSR $FF04; RTS; LDA #$42; RTS — internal call/return
        // inside the fragment, then return to the caller frame.
        // 6 + 6 + 2 + 6 = 20 cycles.
        let frag = [0x20, 0x04, 0xff, 0x60, 0xa9, 0x42, 0x60];
        let results = run_all(&frag);
        assert!(results.iter().all(|r| r.values[&Symbol::A] == 0x42));
        assert!(results.iter().all(|r| r.cycles == 20));
    }

    #[test]
    fn push_then_rts_is_stack_mismatch_or_escape() {
        // PHA; RTS pops the pushed byte as a return address: the
        // fragment cannot both steal the frame and return cleanly.
        let vecs = test_vectors();
        let mut cpu = new_executor();
        let r = cpu.run(&[0x48, 0x60], &vecs[0]);
        assert!(r.is_err(), "PHA;RTS must not return cleanly: {r:?}");
    }

    #[test]
    fn cmos65_inc_a_and_stz() {
        // INC A; STA $20 — 65C02-only INC A (2) + STA (3) = 5 cycles.
        let vecs = test_vectors();
        let mut cpu = new_executor_65c02();
        for v in &vecs {
            let r = cpu.run(&[0x1a, 0x85, 0x20], v).unwrap();
            assert_eq!(r.values[&Symbol::A], v.registers().a.wrapping_add(1));
            assert_eq!(r.values[&Symbol::Zp(0x20)], v.registers().a.wrapping_add(1));
            assert_eq!(r.cycles, 5);
        }
        // STZ $20 stores zero (3 cycles).
        let r = cpu.run(&[0x64, 0x20], &vecs[0]).unwrap();
        assert_eq!(r.values[&Symbol::Zp(0x20)], 0);
        assert_eq!(r.cycles, 3);
    }

    #[test]
    fn cmos65_phx_plx_balanced() {
        // PHX; PLX; RTS — 65C02 extended stack registers, balanced.
        let vecs = test_vectors();
        let mut cpu = new_executor_65c02();
        let r = cpu.run(&[0xda, 0xfa, 0x60], &vecs[0]).unwrap();
        assert_eq!(r.values[&Symbol::X], vecs[0].registers().x);
        assert_eq!(r.cycles, 3 + 4 + 6);
    }

    #[test]
    fn cmos65_bra_and_rmb() {
        let vecs = test_vectors();
        let mut cpu = new_executor_65c02();
        // BRA +0 (to end)
        assert!(cpu.run(&[0x80, 0x00], &vecs[0]).is_ok());
        // RMB $20,0 clears bit 0 of $20; needs a known $20: seed via INC
        let r = cpu.run(&[0xe6, 0x20, 0x07, 0x20], &vecs[0]).unwrap();
        let expected = vecs[0].mem_at(0x20).wrapping_add(1) & !1;
        assert_eq!(r.values[&Symbol::Zp(0x20)], expected);
    }

    #[test]
    fn nmos_rejects_cmos65_opcodes() {
        // INC A is illegal on NMOS: the mos6502 NMOS decoder must
        // not execute it as INC A (it decodes as an undocumented
        // NOP there, which would fall through... so just assert
        // the NMOS executor does not produce A+1).
        let vecs = test_vectors();
        let mut cpu = new_executor();
        let r = cpu.run(&[0x1a], &vecs[0]);
        match r {
            Ok(out) => assert_ne!(out.values[&Symbol::A], vecs[0].registers().a.wrapping_add(1)),
            Err(_) => {}
        }
    }

    #[test]
    fn inx_increments_x() {
        // INX: X+1, 2 cycles
        let results = run_all(&[0xe8]);
        for (vec, r) in test_vectors().iter().zip(results.iter()) {
            assert_eq!(r.values[&Symbol::X], vec.registers().x.wrapping_add(1));
            assert_eq!(r.cycles, 2);
        }
    }

    // --- Ported equivalence cases from test/test.ts ---

    #[test]
    fn equiv_inc_inc_vs_adc_adc() {
        // INC $20 / skip / INC $21 sequence vs explicit ADC version.
        // Both: $20+=1, $21+=1 — they must fingerprint identically
        // *after canonicalization* (the ADC version uses $30/$31 for
        // the same logical slots; canon maps them to $20/$21).
        use opcodesifter_core::canon::canonicalize;
        fn canon_run(frag: &[u8]) -> Vec<Outputs> {
            let mut v = frag.to_vec();
            canonicalize(&mut v).unwrap();
            run_all(&v)
        }
        let vecs = test_vectors();
        let a = fingerprints(&vecs, &canon_run(&[
            0xe6, 0x20, 0xd0, 0x02, 0xe6, 0x21, 0xa5, 0x21, 0x18, 0xb8,
        ]));
        let b = fingerprints(&vecs, &canon_run(&[
            0xa5, 0x30, 0x18, 0x69, 0x01, 0x85, 0x30, 0xa5, 0x31, 0x69, 0x00, 0x85, 0x31,
            0x18, 0xb8,
        ]));
        assert_eq!(a, b);
    }
}
