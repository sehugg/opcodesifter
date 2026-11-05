//! 6502 (NMOS) opcode decode table.
//!
//! Generated from the legacy TypeScript table in
//! `src/cpu/disasm6502.ts` (`OPS_6502`) plus the fragment-legality
//! table in `src/main.ts` (`validinsns_6502`). Regenerate with the
//! script in `crates/core/README.md` if the source tables change.
//!
//! `legal` means "documented NMOS opcode, allowed inside a scanned
//! fragment" (`il == 0` in the legacy table, minus `BRK`, whose
//! interrupt semantics a fragment cannot contain). Note the legacy
//! `validinsns_6502` table in `src/main.ts` had this backwards for
//! two opcodes (it excluded `NOP`/`$EA` and included `TXS`/`$9A`);
//! we deliberately do not reproduce that bug — `TXS` is legal here
//! and is rejected at execution by the SP-balance check instead.
//! `len` is derived from the addressing mode, not the legacy `nb`
//! field (which was wrong for e.g. `SAX $aa,y`).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrMode {
    Implied,
    Immediate,
    ZeroPage,
    ZeroPageX,
    ZeroPageY,
    Absolute,
    AbsoluteX,
    AbsoluteY,
    Indirect,
    IndirectX,
    IndirectY,
    Branch,
    /// 65C02 `(zp)` — pointer in zero page, operand is the zp address.
    ZeroPageIndirect,
    /// 65C02 `RMB/SMB zp,bit` — 2 bytes; bit is in the opcode
    /// (bits 4–6), operand is the zp address.
    ZeroPageBit,
    /// 65C02 `BBR/BBS zp,bit,rel` — 3 bytes; bit is in the opcode
    /// (bits 4–6), operands are zp address then relative offset.
    ZeroPageBitBranch,
}

/// CPU variant: selects the opcode table and the executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CpuVariant {
    #[default]
    Nmos,
    Cmos65,
}

impl CpuVariant {
    pub fn name(self) -> &'static str {
        match self {
            CpuVariant::Nmos => "nmos",
            CpuVariant::Cmos65 => "65c02",
        }
    }

    pub fn parse(text: &str) -> Option<CpuVariant> {
        match text {
            "nmos" => Some(CpuVariant::Nmos),
            "65c02" | "cmos65" | "65C02" => Some(CpuVariant::Cmos65),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op {
    pub mnemonic: &'static str,
    pub mode: AddrMode,
    pub len: u8,
    pub cycles: u8,
    pub extra_cycles: u8,
    pub legal: bool,
}

pub const OPS: [Op; 256] = [
    Op { mnemonic: "BRK", mode: AddrMode::Implied, len: 1, cycles: 7, extra_cycles: 0, legal: false }, // 00
    Op { mnemonic: "ORA", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 01
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 02
    Op { mnemonic: "SLO", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 03
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: false }, // 04
    Op { mnemonic: "ORA", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 05
    Op { mnemonic: "ASL", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // 06
    Op { mnemonic: "SLO", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // 07
    Op { mnemonic: "PHP", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: true }, // 08
    Op { mnemonic: "ORA", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // 09
    Op { mnemonic: "ASL", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 0a
    Op { mnemonic: "ANC", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: false }, // 0b
    Op { mnemonic: "NOP", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: false }, // 0c
    Op { mnemonic: "ORA", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 0d
    Op { mnemonic: "ASL", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // 0e
    Op { mnemonic: "SLO", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // 0f
    Op { mnemonic: "BPL", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // 10
    Op { mnemonic: "ORA", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // 11
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 12
    Op { mnemonic: "SLO", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 13
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // 14
    Op { mnemonic: "ORA", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 15
    Op { mnemonic: "ASL", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 16
    Op { mnemonic: "SLO", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // 17
    Op { mnemonic: "CLC", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 18
    Op { mnemonic: "ORA", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 19
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 1a
    Op { mnemonic: "SLO", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 1b
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // 1c
    Op { mnemonic: "ORA", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 1d
    Op { mnemonic: "ASL", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // 1e
    Op { mnemonic: "SLO", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 1f
    Op { mnemonic: "JSR", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // 20
    Op { mnemonic: "AND", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 21
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 22
    Op { mnemonic: "RLA", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 23
    Op { mnemonic: "BIT", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 24
    Op { mnemonic: "AND", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 25
    Op { mnemonic: "ROL", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // 26
    Op { mnemonic: "RLA", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // 27
    Op { mnemonic: "PLP", mode: AddrMode::Implied, len: 1, cycles: 4, extra_cycles: 0, legal: true }, // 28
    Op { mnemonic: "AND", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // 29
    Op { mnemonic: "ROL", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 2a
    Op { mnemonic: "ANC", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: false }, // 2b
    Op { mnemonic: "BIT", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 2c
    Op { mnemonic: "AND", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 2d
    Op { mnemonic: "ROL", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // 2e
    Op { mnemonic: "RLA", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // 2f
    Op { mnemonic: "BMI", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // 30
    Op { mnemonic: "AND", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // 31
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 32
    Op { mnemonic: "RLA", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 33
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // 34
    Op { mnemonic: "AND", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 35
    Op { mnemonic: "ROL", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 36
    Op { mnemonic: "RLA", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // 37
    Op { mnemonic: "SEC", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 38
    Op { mnemonic: "AND", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 39
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 3a
    Op { mnemonic: "RLA", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 3b
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // 3c
    Op { mnemonic: "AND", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 3d
    Op { mnemonic: "ROL", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // 3e
    Op { mnemonic: "RLA", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 3f
    Op { mnemonic: "RTI", mode: AddrMode::Implied, len: 1, cycles: 6, extra_cycles: 0, legal: true }, // 40
    Op { mnemonic: "EOR", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 41
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 42
    Op { mnemonic: "SRE", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 43
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: false }, // 44
    Op { mnemonic: "EOR", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 45
    Op { mnemonic: "LSR", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // 46
    Op { mnemonic: "SRE", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // 47
    Op { mnemonic: "PHA", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: true }, // 48
    Op { mnemonic: "EOR", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // 49
    Op { mnemonic: "LSR", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 4a
    Op { mnemonic: "ASR", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: false }, // 4b
    Op { mnemonic: "JMP", mode: AddrMode::Absolute, len: 3, cycles: 3, extra_cycles: 0, legal: true }, // 4c
    Op { mnemonic: "EOR", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 4d
    Op { mnemonic: "LSR", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // 4e
    Op { mnemonic: "SRE", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // 4f
    Op { mnemonic: "BVC", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // 50
    Op { mnemonic: "EOR", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // 51
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 52
    Op { mnemonic: "SRE", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 53
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // 54
    Op { mnemonic: "EOR", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 55
    Op { mnemonic: "LSR", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 56
    Op { mnemonic: "SRE", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // 57
    Op { mnemonic: "CLI", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 58
    Op { mnemonic: "EOR", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 59
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 5a
    Op { mnemonic: "SRE", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 5b
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // 5c
    Op { mnemonic: "EOR", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 5d
    Op { mnemonic: "LSR", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // 5e
    Op { mnemonic: "SRE", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 5f
    Op { mnemonic: "RTS", mode: AddrMode::Implied, len: 1, cycles: 6, extra_cycles: 0, legal: true }, // 60
    Op { mnemonic: "ADC", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 61
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 62
    Op { mnemonic: "RRA", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 63
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: false }, // 64
    Op { mnemonic: "ADC", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 65
    Op { mnemonic: "ROR", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // 66
    Op { mnemonic: "RRA", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // 67
    Op { mnemonic: "PLA", mode: AddrMode::Implied, len: 1, cycles: 4, extra_cycles: 0, legal: true }, // 68
    Op { mnemonic: "ADC", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // 69
    Op { mnemonic: "ROR", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 6a
    Op { mnemonic: "ARR", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: false }, // 6b
    Op { mnemonic: "JMP", mode: AddrMode::Indirect, len: 3, cycles: 5, extra_cycles: 0, legal: true }, // 6c
    Op { mnemonic: "ADC", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 6d
    Op { mnemonic: "ROR", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // 6e
    Op { mnemonic: "RRA", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // 6f
    Op { mnemonic: "BVS", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // 70
    Op { mnemonic: "ADC", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // 71
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 72
    Op { mnemonic: "RRA", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // 73
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // 74
    Op { mnemonic: "ADC", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 75
    Op { mnemonic: "ROR", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 76
    Op { mnemonic: "RRA", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // 77
    Op { mnemonic: "SEI", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 78
    Op { mnemonic: "ADC", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 79
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 7a
    Op { mnemonic: "RRA", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 7b
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // 7c
    Op { mnemonic: "ADC", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // 7d
    Op { mnemonic: "ROR", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // 7e
    Op { mnemonic: "RRA", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // 7f
    Op { mnemonic: "NOP", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // 80
    Op { mnemonic: "STA", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 81
    Op { mnemonic: "NOP", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // 82
    Op { mnemonic: "SAX", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // 83
    Op { mnemonic: "STY", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 84
    Op { mnemonic: "STA", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 85
    Op { mnemonic: "STX", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // 86
    Op { mnemonic: "SAX", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: false }, // 87
    Op { mnemonic: "DEY", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 88
    Op { mnemonic: "NOP", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // 89
    Op { mnemonic: "TXA", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 8a
    Op { mnemonic: "ANE", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // 8b
    Op { mnemonic: "STY", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 8c
    Op { mnemonic: "STA", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 8d
    Op { mnemonic: "STX", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // 8e
    Op { mnemonic: "SAX", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: false }, // 8f
    Op { mnemonic: "BCC", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // 90
    Op { mnemonic: "STA", mode: AddrMode::IndirectY, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // 91
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // 92
    Op { mnemonic: "SHA", mode: AddrMode::IndirectY, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // 93
    Op { mnemonic: "STY", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 94
    Op { mnemonic: "STA", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 95
    Op { mnemonic: "STX", mode: AddrMode::ZeroPageY, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // 96
    Op { mnemonic: "SAX", mode: AddrMode::ZeroPageY, len: 2, cycles: 4, extra_cycles: 1, legal: false }, // 97
    Op { mnemonic: "TYA", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 98
    Op { mnemonic: "STA", mode: AddrMode::AbsoluteY, len: 3, cycles: 5, extra_cycles: 0, legal: true }, // 99
    Op { mnemonic: "TXS", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // 9a
    Op { mnemonic: "SHS", mode: AddrMode::AbsoluteY, len: 3, cycles: 0, extra_cycles: 0, legal: false }, // 9b
    Op { mnemonic: "SHY", mode: AddrMode::AbsoluteX, len: 3, cycles: 0, extra_cycles: 0, legal: false }, // 9c
    Op { mnemonic: "STA", mode: AddrMode::AbsoluteX, len: 3, cycles: 5, extra_cycles: 0, legal: true }, // 9d
    Op { mnemonic: "SHX", mode: AddrMode::AbsoluteY, len: 3, cycles: 0, extra_cycles: 0, legal: false }, // 9e
    Op { mnemonic: "SHA", mode: AddrMode::AbsoluteY, len: 3, cycles: 0, extra_cycles: 0, legal: false }, // 9f
    Op { mnemonic: "LDY", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // a0
    Op { mnemonic: "LDA", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // a1
    Op { mnemonic: "LDX", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // a2
    Op { mnemonic: "LAX", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // a3
    Op { mnemonic: "LDY", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // a4
    Op { mnemonic: "LDA", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // a5
    Op { mnemonic: "LDX", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // a6
    Op { mnemonic: "LAX", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: false }, // a7
    Op { mnemonic: "TAY", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // a8
    Op { mnemonic: "LDA", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // a9
    Op { mnemonic: "TAX", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // aa
    Op { mnemonic: "LXA", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // ab
    Op { mnemonic: "LDY", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // ac
    Op { mnemonic: "LDA", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // ad
    Op { mnemonic: "LDX", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // ae
    Op { mnemonic: "LAX", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: false }, // af
    Op { mnemonic: "BCS", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // b0
    Op { mnemonic: "LDA", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // b1
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // b2
    Op { mnemonic: "LAX", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: false }, // b3
    Op { mnemonic: "LDY", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // b4
    Op { mnemonic: "LDA", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // b5
    Op { mnemonic: "LDX", mode: AddrMode::ZeroPageY, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // b6
    Op { mnemonic: "LAX", mode: AddrMode::ZeroPageY, len: 2, cycles: 4, extra_cycles: 1, legal: false }, // b7
    Op { mnemonic: "CLV", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // b8
    Op { mnemonic: "LDA", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // b9
    Op { mnemonic: "TSX", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // ba
    Op { mnemonic: "LAS", mode: AddrMode::AbsoluteY, len: 3, cycles: 0, extra_cycles: 0, legal: false }, // bb
    Op { mnemonic: "LDY", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // bc
    Op { mnemonic: "LDA", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // bd
    Op { mnemonic: "LDX", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // be
    Op { mnemonic: "LAX", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // bf
    Op { mnemonic: "CPY", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // c0
    Op { mnemonic: "CMP", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // c1
    Op { mnemonic: "NOP", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // c2
    Op { mnemonic: "DCP", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // c3
    Op { mnemonic: "CPY", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // c4
    Op { mnemonic: "CMP", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // c5
    Op { mnemonic: "DEC", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // c6
    Op { mnemonic: "DCP", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // c7
    Op { mnemonic: "INY", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // c8
    Op { mnemonic: "CMP", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // c9
    Op { mnemonic: "DEX", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // ca
    Op { mnemonic: "SBX", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: false }, // cb
    Op { mnemonic: "CPY", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // cc
    Op { mnemonic: "CMP", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // cd
    Op { mnemonic: "DEC", mode: AddrMode::Absolute, len: 3, cycles: 3, extra_cycles: 0, legal: true }, // ce
    Op { mnemonic: "DCP", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // cf
    Op { mnemonic: "BNE", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // d0
    Op { mnemonic: "CMP", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // d1
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // d2
    Op { mnemonic: "DCP", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // d3
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // d4
    Op { mnemonic: "CMP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // d5
    Op { mnemonic: "DEC", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // d6
    Op { mnemonic: "DCP", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // d7
    Op { mnemonic: "CLD", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // d8
    Op { mnemonic: "CMP", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // d9
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // da
    Op { mnemonic: "DCP", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // db
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // dc
    Op { mnemonic: "CMP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // dd
    Op { mnemonic: "DEC", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // de
    Op { mnemonic: "DCP", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // df
    Op { mnemonic: "CPX", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // e0
    Op { mnemonic: "SBC", mode: AddrMode::IndirectX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // e1
    Op { mnemonic: "NOP", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // e2
    Op { mnemonic: "ISB", mode: AddrMode::IndirectX, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // e3
    Op { mnemonic: "CPX", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // e4
    Op { mnemonic: "SBC", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }, // e5
    Op { mnemonic: "INC", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: true }, // e6
    Op { mnemonic: "ISB", mode: AddrMode::ZeroPage, len: 2, cycles: 5, extra_cycles: 0, legal: false }, // e7
    Op { mnemonic: "INX", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // e8
    Op { mnemonic: "SBC", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }, // e9
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // ea
    Op { mnemonic: "SBC", mode: AddrMode::Immediate, len: 2, cycles: 0, extra_cycles: 0, legal: false }, // eb
    Op { mnemonic: "CPX", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // ec
    Op { mnemonic: "SBC", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }, // ed
    Op { mnemonic: "INC", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: true }, // ee
    Op { mnemonic: "ISB", mode: AddrMode::Absolute, len: 3, cycles: 6, extra_cycles: 0, legal: false }, // ef
    Op { mnemonic: "BEQ", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }, // f0
    Op { mnemonic: "SBC", mode: AddrMode::IndirectY, len: 2, cycles: 5, extra_cycles: 1, legal: true }, // f1
    Op { mnemonic: "KIL", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // f2
    Op { mnemonic: "ISB", mode: AddrMode::IndirectY, len: 2, cycles: 8, extra_cycles: 1, legal: false }, // f3
    Op { mnemonic: "NOP", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: false }, // f4
    Op { mnemonic: "SBC", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }, // f5
    Op { mnemonic: "INC", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 0, legal: true }, // f6
    Op { mnemonic: "ISB", mode: AddrMode::ZeroPageX, len: 2, cycles: 6, extra_cycles: 1, legal: false }, // f7
    Op { mnemonic: "SED", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }, // f8
    Op { mnemonic: "SBC", mode: AddrMode::AbsoluteY, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // f9
    Op { mnemonic: "NOP", mode: AddrMode::Implied, len: 1, cycles: 0, extra_cycles: 0, legal: false }, // fa
    Op { mnemonic: "ISB", mode: AddrMode::AbsoluteY, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // fb
    Op { mnemonic: "NOP", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: false }, // fc
    Op { mnemonic: "SBC", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }, // fd
    Op { mnemonic: "INC", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 0, legal: true }, // fe
    Op { mnemonic: "ISB", mode: AddrMode::AbsoluteX, len: 3, cycles: 7, extra_cycles: 1, legal: false }, // ff
];

impl Op {
    pub fn is_branch(self) -> bool {
        self.mode == AddrMode::Branch
    }
}

/// 65C02 overrides: opcodes whose mnemonic/mode/cycles differ from
/// the NMOS table. Everything not listed decodes exactly as NMOS.
/// Deliberately conservative choices:
/// - undocumented opcodes that WDC/Rockwell treat as NOPs stay
///   illegal (we only accept official 65C02 instructions);
/// - `STP`/`WAI` (halt the CPU) and `JMP (abs,X)` are present for
///   disassembly but not fragment-legal.
const CMOS_OVERRIDES: &[(u8, Op)] = &[
    (0x1a, Op { mnemonic: "INC", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }), // INC A
    (0x3a, Op { mnemonic: "DEC", mode: AddrMode::Implied, len: 1, cycles: 2, extra_cycles: 0, legal: true }), // DEC A
    (0x80, Op { mnemonic: "BRA", mode: AddrMode::Branch, len: 2, cycles: 2, extra_cycles: 2, legal: true }),
    (0xb2, Op { mnemonic: "LDA", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x92, Op { mnemonic: "STA", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0xd2, Op { mnemonic: "CMP", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x12, Op { mnemonic: "ORA", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x32, Op { mnemonic: "AND", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x52, Op { mnemonic: "EOR", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x72, Op { mnemonic: "ADC", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0xf2, Op { mnemonic: "SBC", mode: AddrMode::ZeroPageIndirect, len: 2, cycles: 5, extra_cycles: 0, legal: true }),
    (0x64, Op { mnemonic: "STZ", mode: AddrMode::ZeroPage, len: 2, cycles: 3, extra_cycles: 0, legal: true }),
    (0x74, Op { mnemonic: "STZ", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }),
    (0x9c, Op { mnemonic: "STZ", mode: AddrMode::Absolute, len: 3, cycles: 4, extra_cycles: 0, legal: true }),
    (0x89, Op { mnemonic: "BIT", mode: AddrMode::Immediate, len: 2, cycles: 2, extra_cycles: 0, legal: true }),
    (0x34, Op { mnemonic: "BIT", mode: AddrMode::ZeroPageX, len: 2, cycles: 4, extra_cycles: 0, legal: true }),
    (0x3c, Op { mnemonic: "BIT", mode: AddrMode::AbsoluteX, len: 3, cycles: 4, extra_cycles: 1, legal: true }),
    (0xda, Op { mnemonic: "PHX", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: true }),
    (0xfa, Op { mnemonic: "PLX", mode: AddrMode::Implied, len: 1, cycles: 4, extra_cycles: 0, legal: true }),
    (0x5a, Op { mnemonic: "PHY", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: true }),
    (0x7a, Op { mnemonic: "PLY", mode: AddrMode::Implied, len: 1, cycles: 4, extra_cycles: 0, legal: true }),
    (0xdb, Op { mnemonic: "STP", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: false }),
    (0xcb, Op { mnemonic: "WAI", mode: AddrMode::Implied, len: 1, cycles: 3, extra_cycles: 0, legal: false }),
    (0x7c, Op { mnemonic: "JMP", mode: AddrMode::AbsoluteX, len: 3, cycles: 6, extra_cycles: 0, legal: false }), // JMP (abs,X)
];

/// 65C02 bit instructions: bit number lives in opcode bits 4–6
/// (recovered from the opcode byte at disassembly time).
fn bit_op(mnemonic: &'static str, mode: AddrMode, len: u8) -> Op {
    // WDC: RMB/SMB 5 cycles; BBR/BBS 5 (+1 if branch taken).
    Op { mnemonic, mode, len, cycles: 5, extra_cycles: 0, legal: true }
}

pub fn opcode(op: u8) -> Op {
    OPS[op as usize]
}

/// Opcode decode for a CPU variant. The 65C02 table is the NMOS
/// table plus [`CMOS_OVERRIDES`] and the bit instructions.
pub fn opcode_for(variant: CpuVariant, op: u8) -> Op {
    match variant {
        CpuVariant::Nmos => OPS[op as usize],
        CpuVariant::Cmos65 => {
            for (byte, override_op) in CMOS_OVERRIDES {
                if *byte == op {
                    return *override_op;
                }
            }
            // BBR/BBS (branch) and RMB/SMB, bit in opcode bits 4–6.
            match op & 0x0f {
                0x0f => return bit_op(if op & 0x80 != 0 { "BBS" } else { "BBR" }, AddrMode::ZeroPageBitBranch, 3),
                0x07 => return bit_op(if op & 0x80 != 0 { "SMB" } else { "RMB" }, AddrMode::ZeroPageBit, 2),
                _ => {}
            }
            OPS[op as usize]
        }
    }
}

/// Minimal one-line disassembly, e.g. `LDA $20`. Branch targets are
/// shown as absolute addresses relative to `pc` (fragment-relative).
pub fn disassemble(pc: usize, bytes: &[u8]) -> Option<String> {
    disassemble_for(CpuVariant::Nmos, pc, bytes)
}

/// Variant-aware disassembly (the 65C02 table for `CpuVariant::Cmos65`).
pub fn disassemble_for(variant: CpuVariant, pc: usize, bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let op = opcode_for(variant, bytes[0]);
    if !op.legal {
        return Some(format!("{:<4} ${:02x} ??illegal", op.mnemonic, bytes[0]));
    }
    let b1 = bytes.get(1).copied().unwrap_or(0);
    let b2 = bytes.get(2).copied().unwrap_or(0);
    let operand = match op.mode {
        AddrMode::Implied => String::new(),
        AddrMode::Immediate => format!(" #${b1:02x}"),
        AddrMode::ZeroPage => format!(" ${b1:02x}"),
        AddrMode::ZeroPageX => format!(" ${b1:02x},x"),
        AddrMode::ZeroPageY => format!(" ${b1:02x},y"),
        AddrMode::Absolute => format!(" ${:04x}", b1 as u16 | ((b2 as u16) << 8)),
        AddrMode::AbsoluteX => format!(" ${:04x},x", b1 as u16 | ((b2 as u16) << 8)),
        AddrMode::AbsoluteY => format!(" ${:04x},y", b1 as u16 | ((b2 as u16) << 8)),
        AddrMode::Indirect => format!(" (${:04x})", b1 as u16 | ((b2 as u16) << 8)),
        AddrMode::IndirectX => format!(" (${b1:02x},x)"),
        AddrMode::IndirectY => format!(" (${b1:02x}),y"),
        AddrMode::Branch => {
            let target = (pc as i32) + 2 + (b1 as i8 as i32);
            format!(" ${target:04x}")
        }
        AddrMode::ZeroPageIndirect => format!(" (${b1:02x})"),
        AddrMode::ZeroPageBit => format!(" ${b1:02x},{}", (bytes[0] >> 4) & 7),
        AddrMode::ZeroPageBitBranch => {
            let target = (pc as i32) + 3 + (b2 as i8 as i32);
            format!(" ${b1:02x},{},${target:04x}", (bytes[0] >> 4) & 7)
        }
    };
    Some(format!("{}{}", op.mnemonic, operand))
}

/// Disassemble a whole fragment, one line per instruction:
/// `"0000: LDA #$42"`, `"0002: STA $20"`, …
///
/// pc is fragment-relative, so branch targets line up with the
/// line offsets. Truncated trailing bytes are shown with a zero
/// operand rather than panicking — fragments in the DB are valid,
/// but `disasm <hex>` accepts arbitrary user input.
pub fn disassemble_fragment(bytes: &[u8]) -> Vec<String> {
    disassemble_fragment_for(CpuVariant::Nmos, bytes)
}

/// Variant-aware fragment disassembly.
pub fn disassemble_fragment_for(variant: CpuVariant, bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let op = opcode_for(variant, bytes[pc]);
        let len = (op.len as usize).max(1);
        let line = disassemble_for(variant, pc, &bytes[pc..]).unwrap_or_else(|| "??".to_string());
        out.push(format!("{pc:04x}: {line}"));
        pc += len;
    }
    out
}

// ---------------------------------------------------------------- use/def
//
// DESIGN-phase2.md §1: register/flag use-def masks and a
// mode-based memory access classification. Both Phase 2 features
// (liveness, promotion domain) need these; they are derived from
// (mnemonic, mode) at decode time rather than stored in the
// 256-row table, so the decode table stays unchanged.

/// Register/flag bit positions in [`UseDef`] masks.
pub const BIT_A: u8 = 1 << 0;
pub const BIT_X: u8 = 1 << 1;
pub const BIT_Y: u8 = 1 << 2;
pub const BIT_C: u8 = 1 << 3;
pub const BIT_Z: u8 = 1 << 4;
pub const BIT_N: u8 = 1 << 5;
pub const BIT_V: u8 = 1 << 6;
pub const BIT_SP: u8 = 1 << 7;

/// Register/flag use-def masks for one opcode, derived from the
/// mnemonic and addressing mode (DESIGN-phase2.md §1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UseDef {
    pub reads: u8,
    pub writes: u8,
}

/// Register/flag use-def for `op`. Derived from the mnemonic
/// family; irregulars have explicit arms. The default arm
/// (undocumented mnemonics) reads and writes every tracked
/// bit — maximally conservative, and consumers additionally
/// treat illegal opcodes as analysis barriers, so the catch-
/// all is never load-bearing.
///
/// The I and D flags are not tracked (no [`Symbol`] for them);
/// `CLI`/`SEI`/`CLD`/`SED` therefore have empty masks.
pub fn reg_use_def(op: Op) -> UseDef {
    let (mut reads, mut writes) = (0u8, 0u8);
    match op.mnemonic {
        "LDA" => writes = BIT_A | BIT_Z | BIT_N,
        "LDX" => writes = BIT_X | BIT_Z | BIT_N,
        "LDY" => writes = BIT_Y | BIT_Z | BIT_N,
        "STA" => reads = BIT_A,
        "STX" => reads = BIT_X,
        "STY" => reads = BIT_Y,
        "STZ" => {}
        "ADC" | "SBC" => {
            reads = BIT_A | BIT_C;
            writes = BIT_A | BIT_C | BIT_Z | BIT_N | BIT_V;
        }
        "AND" | "ORA" | "EOR" => {
            reads = BIT_A;
            writes = BIT_A | BIT_Z | BIT_N;
        }
        "CMP" => {
            reads = BIT_A;
            writes = BIT_C | BIT_Z | BIT_N;
        }
        "CPX" => {
            reads = BIT_X;
            writes = BIT_C | BIT_Z | BIT_N;
        }
        "CPY" => {
            reads = BIT_Y;
            writes = BIT_C | BIT_Z | BIT_N;
        }
        // Accumulator forms (mode Implied) also touch A; memory
        // forms act on the accessed byte instead.
        "ASL" | "LSR" => {
            if op.mode == AddrMode::Implied {
                reads = BIT_A;
                writes = BIT_A;
            }
            writes |= BIT_C | BIT_Z | BIT_N;
        }
        "ROL" | "ROR" => {
            reads = BIT_C;
            if op.mode == AddrMode::Implied {
                reads |= BIT_A;
                writes = BIT_A;
            }
            writes |= BIT_C | BIT_Z | BIT_N;
        }
        "INC" | "DEC" => {
            if op.mode == AddrMode::Implied {
                reads = BIT_A;
                writes = BIT_A;
            }
            writes |= BIT_Z | BIT_N;
        }
        "TAX" => {
            reads = BIT_A;
            writes = BIT_X | BIT_Z | BIT_N;
        }
        "TAY" => {
            reads = BIT_A;
            writes = BIT_Y | BIT_Z | BIT_N;
        }
        "TXA" => {
            reads = BIT_X;
            writes = BIT_A | BIT_Z | BIT_N;
        }
        "TYA" => {
            reads = BIT_Y;
            writes = BIT_A | BIT_Z | BIT_N;
        }
        "TSX" => {
            reads = BIT_SP;
            writes = BIT_X | BIT_Z | BIT_N;
        }
        // TXS is the register-transfer exception: it writes SP
        // but sets no flags.
        "TXS" => {
            reads = BIT_X;
            writes = BIT_SP;
        }
        "INX" | "DEX" => {
            reads = BIT_X;
            writes = BIT_X | BIT_Z | BIT_N;
        }
        "INY" | "DEY" => {
            reads = BIT_Y;
            writes = BIT_Y | BIT_Z | BIT_N;
        }
        "PHA" => {
            reads = BIT_A | BIT_SP;
            writes = BIT_SP;
        }
        "PHP" => {
            reads = BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP;
            writes = BIT_SP;
        }
        "PHX" => {
            reads = BIT_X | BIT_SP;
            writes = BIT_SP;
        }
        "PHY" => {
            reads = BIT_Y | BIT_SP;
            writes = BIT_SP;
        }
        "PLA" => {
            reads = BIT_SP;
            writes = BIT_A | BIT_Z | BIT_N | BIT_SP;
        }
        "PLP" => {
            reads = BIT_SP;
            writes = BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP;
        }
        "PLX" => {
            reads = BIT_SP;
            writes = BIT_X | BIT_Z | BIT_N | BIT_SP;
        }
        "PLY" => {
            reads = BIT_SP;
            writes = BIT_Y | BIT_Z | BIT_N | BIT_SP;
        }
        "BCC" | "BCS" => reads = BIT_C,
        "BEQ" | "BNE" => reads = BIT_Z,
        "BPL" | "BMI" => reads = BIT_N,
        "BVC" | "BVS" => reads = BIT_V,
        "BRA" => {}
        // 65C02 bit instructions: memory bit test/modify, no
        // register or flag effects.
        "RMB" | "SMB" | "BBR" | "BBS" => {}
        // BIT # sets only Z (no memory bits to copy from); the
        // zp/abs forms also set N and V.
        "BIT" => {
            reads = BIT_A;
            writes = if op.mode == AddrMode::Immediate {
                BIT_Z
            } else {
                BIT_Z | BIT_N | BIT_V
            };
        }
        "JSR" => {
            reads = BIT_SP;
            writes = BIT_SP;
        }
        "RTS" => {
            reads = BIT_SP;
            writes = BIT_SP;
        }
        "RTI" => {
            reads = BIT_SP;
            writes = BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP;
        }
        "JMP" => {}
        "CLC" | "SEC" => writes = BIT_C,
        "CLV" => writes = BIT_V,
        "CLI" | "SEI" | "CLD" | "SED" => {}
        "NOP" => {}
        "BRK" => {
            reads = BIT_SP;
            writes = BIT_SP;
        }
        "STP" | "WAI" => {}
        _ => {
            // Undocumented / unknown mnemonics: conservative
            // catch-all (see doc comment).
            reads = 0xff;
            writes = 0xff;
        }
    }
    UseDef { reads, writes }
}

/// One memory reference class for [`MemAccess`]: an exact
/// address, or a data-dependent class (any zp byte, one
/// absolute page, or any absolute address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemRef {
    Exact(u16),
    AnyZp,
    Page(u16),
    AnyAbs,
}

/// Memory reads and writes of one instruction, as reference
/// classes (DESIGN-phase2.md §1.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemAccess {
    pub reads: Vec<MemRef>,
    pub writes: Vec<MemRef>,
}

/// Memory accesses performed by the instruction whose bytes
/// start at `bytes` (opcode + operands). Pointer reads of
/// indirect addressing are separate `reads` entries (exact zp
/// for `(aa),y` / `(zp)`, data-dependent [`MemRef::AnyZp`]
/// for `(aa,x)`). `JMP`/`JSR` absolute targets are not memory
/// reads and yield no access. Truncated input (fewer bytes
/// than `op.len`) yields an empty access.
pub fn mem_access(op: Op, bytes: &[u8]) -> MemAccess {
    let mut out = MemAccess::default();
    if bytes.is_empty() || bytes.len() < op.len as usize {
        return out;
    }
    // Store vs read-modify-write vs load: decides whether the
    // main operand reference is a write, both, or a read.
    // Undocumented mnemonics default to "rmw" (conservative).
    let class = match op.mnemonic {
        "STA" | "STX" | "STY" | "STZ" => "store",
        "ASL" | "ROL" | "LSR" | "ROR" | "INC" | "DEC" => "rmw",
        "ADC" | "AND" | "BIT" | "BBR" | "BBS" | "CMP" | "CPX" | "CPY" | "EOR" | "JMP" | "LDA"
        | "LDX" | "LDY" | "ORA" | "SBC" => "read",
        _ => "rmw",
    };
    fn main_ref(out: &mut MemAccess, r: MemRef, class: &str) {
        match class {
            "store" => out.writes.push(r),
            "rmw" => {
                out.reads.push(r);
                out.writes.push(r);
            }
            _ => out.reads.push(r),
        }
    }
    let zp = if bytes.len() >= 2 { bytes[1] as u16 } else { 0 };
    let abs = if bytes.len() >= 3 {
        bytes[1] as u16 | ((bytes[2] as u16) << 8)
    } else {
        zp
    };
    match op.mode {
        AddrMode::Immediate | AddrMode::Implied | AddrMode::Branch => {}
        AddrMode::ZeroPage => main_ref(&mut out, MemRef::Exact(zp), class),
        AddrMode::Absolute => {
            if op.mnemonic != "JMP" && op.mnemonic != "JSR" {
                main_ref(&mut out, MemRef::Exact(abs), class);
            }
        }
        AddrMode::ZeroPageX | AddrMode::ZeroPageY => main_ref(&mut out, MemRef::AnyZp, class),
        AddrMode::AbsoluteX | AddrMode::AbsoluteY => main_ref(&mut out, MemRef::Page(abs), class),
        AddrMode::IndirectX => {
            out.reads.push(MemRef::AnyZp); // pointer (zp+X)
            main_ref(&mut out, MemRef::AnyAbs, class);
        }
        AddrMode::IndirectY | AddrMode::ZeroPageIndirect => {
            out.reads.push(MemRef::Exact(zp)); // pointer (zp)
            main_ref(&mut out, MemRef::AnyAbs, class);
        }
        AddrMode::Indirect => out.reads.push(MemRef::Exact(abs)),
        AddrMode::ZeroPageBit => {
            out.reads.push(MemRef::Exact(zp));
            out.writes.push(MemRef::Exact(zp));
        }
        AddrMode::ZeroPageBitBranch => out.reads.push(MemRef::Exact(zp)),
    }
    out
}

impl AddrMode {
    /// True for modes whose effective address is data-dependent
    /// (indexed or indirect). Promotion's exhaustive tier
    /// excludes fragments using these (DESIGN-phase2.md §3.4).
    pub fn is_indexed_or_indirect(self) -> bool {
        matches!(
            self,
            AddrMode::ZeroPageX
                | AddrMode::ZeroPageY
                | AddrMode::AbsoluteX
                | AddrMode::AbsoluteY
                | AddrMode::Indirect
                | AddrMode::IndirectX
                | AddrMode::IndirectY
                | AddrMode::ZeroPageIndirect
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_covers_all_opcodes() {
        assert_eq!(OPS.len(), 256);
    }

    #[test]
    fn known_opcodes() {
        assert_eq!(opcode(0xa9).mnemonic, "LDA");
        assert_eq!(opcode(0xa9).mode, AddrMode::Immediate);
        assert_eq!(opcode(0xa9).len, 2);
        assert!(opcode(0xa9).legal);
        assert_eq!(opcode(0xea).mnemonic, "NOP");
        assert_eq!(opcode(0xd0).mode, AddrMode::Branch);
        // BRK is documented but not fragment-legal (interrupt)
        assert!(!opcode(0x00).legal);
        // NOP is legal (legacy validinsns table wrongly excluded it)
        assert!(opcode(0xea).legal);
        // TXS is legal to decode; fragments containing it are
        // rejected at execution by the SP-balance check.
        assert!(opcode(0x9a).legal);
        // Illegal opcode
        assert!(!opcode(0x02).legal);
    }

    #[test]
    fn cmos65_overrides() {
        use CpuVariant::Cmos65;
        // New instructions are legal only on 65C02.
        for byte in [0x1a, 0x3a, 0x80, 0xb2, 0x92, 0x64, 0xda, 0xfa, 0x5a, 0x7a, 0x89] {
            assert!(opcode_for(Cmos65, byte).legal, "{byte:#04x} should be 65C02-legal");
            assert!(!opcode(byte).legal, "{byte:#04x} should stay NMOS-illegal");
        }
        assert_eq!(opcode_for(Cmos65, 0x1a).mnemonic, "INC");
        assert_eq!(opcode_for(Cmos65, 0x80).mnemonic, "BRA");
        assert_eq!(opcode_for(Cmos65, 0xb2).mode, AddrMode::ZeroPageIndirect);
        assert_eq!(opcode_for(Cmos65, 0x89).mnemonic, "BIT");
        // Bit instructions decode by low nibble; bit in opcode bits 4-6.
        assert_eq!(opcode_for(Cmos65, 0x0f).mnemonic, "BBR");
        assert_eq!(opcode_for(Cmos65, 0xff).mnemonic, "BBS");
        assert_eq!(opcode_for(Cmos65, 0x07).mnemonic, "RMB");
        assert_eq!(opcode_for(Cmos65, 0xf7).mnemonic, "SMB");
        assert_eq!(opcode_for(Cmos65, 0x0f).len, 3);
        assert_eq!(opcode_for(Cmos65, 0x07).len, 2);
        // Shared opcodes are unchanged.
        assert_eq!(opcode_for(Cmos65, 0xa9), opcode(0xa9));
        assert_eq!(opcode_for(CpuVariant::Nmos, 0x1a), opcode(0x1a));
        // STP/WAI/JMP(abs,X) are known but not fragment-legal.
        assert!(!opcode_for(Cmos65, 0xdb).legal);
        assert!(!opcode_for(Cmos65, 0xcb).legal);
        assert!(!opcode_for(Cmos65, 0x7c).legal);
        // Variant names round-trip.
        assert_eq!(CpuVariant::parse("65c02"), Some(Cmos65));
        assert_eq!(CpuVariant::parse("nmos"), Some(CpuVariant::Nmos));
        assert_eq!(CpuVariant::parse("z80"), None);
        assert_eq!(Cmos65.name(), "65c02");
    }

    #[test]
    fn disassemble_cmos65() {
        use CpuVariant::Cmos65;
        assert_eq!(disassemble_for(Cmos65, 0, &[0x1a]).unwrap(), "INC");
        assert_eq!(disassemble_for(Cmos65, 0, &[0xb2, 0x20]).unwrap(), "LDA ($20)");
        assert_eq!(disassemble_for(Cmos65, 0, &[0x07, 0x20]).unwrap(), "RMB $20,0");
        assert_eq!(disassemble_for(Cmos65, 0, &[0x2f, 0x20, 0x02]).unwrap(), "BBR $20,2,$0005");
        let lines = disassemble_fragment_for(Cmos65, &[0xda, 0xa9, 0x42, 0xfa]);
        assert_eq!(lines, vec!["0000: PHX", "0001: LDA #$42", "0003: PLX"]);
    }

    #[test]
    fn disassemble_basic() {
        assert_eq!(disassemble(0, &[0xa5, 0x20]).unwrap(), "LDA $20");
        assert_eq!(disassemble(0, &[0xa9, 0x12]).unwrap(), "LDA #$12");
        assert_eq!(disassemble(0, &[0xea]).unwrap(), "NOP");
        assert_eq!(disassemble(0, &[0xd0, 0x02]).unwrap(), "BNE $0004");
    }

    #[test]
    fn disassemble_fragment_walks_instructions() {
        let lines = disassemble_fragment(&[0xa9, 0x42, 0x85, 0x20, 0xea]);
        assert_eq!(lines, vec!["0000: LDA #$42", "0002: STA $20", "0004: NOP"]);
        assert!(disassemble_fragment(&[]).is_empty());
    }

    // --- Use/def (DESIGN-phase2.md §1) ---

    fn ud(byte: u8) -> UseDef {
        reg_use_def(opcode(byte))
    }

    #[test]
    fn reg_use_def_families() {
        use CpuVariant::Cmos65;
        let no = UseDef { reads: 0, writes: 0 };
        // Loads/stores
        assert_eq!(ud(0xa9), UseDef { reads: 0, writes: BIT_A | BIT_Z | BIT_N }); // LDA #
        assert_eq!(ud(0xa5), UseDef { reads: 0, writes: BIT_A | BIT_Z | BIT_N }); // LDA zp
        assert_eq!(ud(0x85), UseDef { reads: BIT_A, writes: 0 }); // STA zp
        assert_eq!(ud(0xa2), UseDef { reads: 0, writes: BIT_X | BIT_Z | BIT_N }); // LDX #
        assert_eq!(ud(0x86), UseDef { reads: BIT_X, writes: 0 }); // STX zp
        assert_eq!(ud(0x84), UseDef { reads: BIT_Y, writes: 0 }); // STY zp
        // ALU
        assert_eq!(ud(0x69), UseDef { reads: BIT_A | BIT_C, writes: BIT_A | BIT_C | BIT_Z | BIT_N | BIT_V }); // ADC #
        assert_eq!(ud(0xe9), UseDef { reads: BIT_A | BIT_C, writes: BIT_A | BIT_C | BIT_Z | BIT_N | BIT_V }); // SBC #
        assert_eq!(ud(0x29), UseDef { reads: BIT_A, writes: BIT_A | BIT_Z | BIT_N }); // AND #
        assert_eq!(ud(0xc9), UseDef { reads: BIT_A, writes: BIT_C | BIT_Z | BIT_N }); // CMP #
        assert_eq!(ud(0xe0), UseDef { reads: BIT_X, writes: BIT_C | BIT_Z | BIT_N }); // CPX #
        assert_eq!(ud(0xc0), UseDef { reads: BIT_Y, writes: BIT_C | BIT_Z | BIT_N }); // CPY #
        // Shifts: A-form reads A, mem form does not; ROL/ROR read C.
        assert_eq!(ud(0x0a), UseDef { reads: BIT_A, writes: BIT_A | BIT_C | BIT_Z | BIT_N }); // ASL A
        assert_eq!(ud(0x06), UseDef { reads: 0, writes: BIT_C | BIT_Z | BIT_N }); // ASL zp
        assert_eq!(ud(0x2a), UseDef { reads: BIT_A | BIT_C, writes: BIT_A | BIT_C | BIT_Z | BIT_N }); // ROL A
        assert_eq!(ud(0x26), UseDef { reads: BIT_C, writes: BIT_C | BIT_Z | BIT_N }); // ROL zp
        assert_eq!(ud(0x4a), UseDef { reads: BIT_A, writes: BIT_A | BIT_C | BIT_Z | BIT_N }); // LSR A
        // INC/DEC
        assert_eq!(ud(0xe6), UseDef { reads: 0, writes: BIT_Z | BIT_N }); // INC zp
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x1a)), UseDef { reads: BIT_A, writes: BIT_A | BIT_Z | BIT_N }); // INC A
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x3a)), UseDef { reads: BIT_A, writes: BIT_A | BIT_Z | BIT_N }); // DEC A
        // Transfers
        assert_eq!(ud(0xaa), UseDef { reads: BIT_A, writes: BIT_X | BIT_Z | BIT_N }); // TAX
        assert_eq!(ud(0xba), UseDef { reads: BIT_SP, writes: BIT_X | BIT_Z | BIT_N }); // TSX
        assert_eq!(ud(0x9a), UseDef { reads: BIT_X, writes: BIT_SP }); // TXS (no flags!)
        assert_eq!(ud(0xe8), UseDef { reads: BIT_X, writes: BIT_X | BIT_Z | BIT_N }); // INX
        assert_eq!(ud(0xca), UseDef { reads: BIT_X, writes: BIT_X | BIT_Z | BIT_N }); // DEX
        // Stack
        assert_eq!(ud(0x48), UseDef { reads: BIT_A | BIT_SP, writes: BIT_SP }); // PHA
        assert_eq!(ud(0x08), UseDef { reads: BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP, writes: BIT_SP }); // PHP
        assert_eq!(ud(0x68), UseDef { reads: BIT_SP, writes: BIT_A | BIT_Z | BIT_N | BIT_SP }); // PLA
        assert_eq!(ud(0x28), UseDef { reads: BIT_SP, writes: BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP }); // PLP
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0xda)), UseDef { reads: BIT_X | BIT_SP, writes: BIT_SP }); // PHX
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0xfa)), UseDef { reads: BIT_SP, writes: BIT_X | BIT_Z | BIT_N | BIT_SP }); // PLX
        // Branches read exactly one flag.
        assert_eq!(ud(0xf0), UseDef { reads: BIT_Z, writes: 0 }); // BEQ
        assert_eq!(ud(0xd0), UseDef { reads: BIT_Z, writes: 0 }); // BNE
        assert_eq!(ud(0x90), UseDef { reads: BIT_C, writes: 0 }); // BCC
        assert_eq!(ud(0x10), UseDef { reads: BIT_N, writes: 0 }); // BPL
        assert_eq!(ud(0x50), UseDef { reads: BIT_V, writes: 0 }); // BVC
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x80)), no); // BRA
        // BIT: zp/abs set N,V; immediate only Z.
        assert_eq!(ud(0x24), UseDef { reads: BIT_A, writes: BIT_Z | BIT_N | BIT_V }); // BIT zp
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x89)), UseDef { reads: BIT_A, writes: BIT_Z }); // BIT #
        // Control flow
        assert_eq!(ud(0x20), UseDef { reads: BIT_SP, writes: BIT_SP }); // JSR
        assert_eq!(ud(0x60), UseDef { reads: BIT_SP, writes: BIT_SP }); // RTS
        assert_eq!(ud(0x40), UseDef { reads: BIT_SP, writes: BIT_C | BIT_Z | BIT_N | BIT_V | BIT_SP }); // RTI
        assert_eq!(ud(0x4c), no); // JMP abs
        assert_eq!(ud(0x18), UseDef { reads: 0, writes: BIT_C }); // CLC
        assert_eq!(ud(0x38), UseDef { reads: 0, writes: BIT_C }); // SEC
        assert_eq!(ud(0xb8), UseDef { reads: 0, writes: BIT_V }); // CLV
        assert_eq!(ud(0xea), no); // NOP
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x64)), no); // STZ zp (65C02)
        assert_eq!(reg_use_def(opcode_for(Cmos65, 0x0f)), no); // BBR zp
    }

    #[test]
    fn reg_use_def_txs_sets_no_flags() {
        // The classic TXS exception: SP written, flags untouched.
        let d = ud(0x9a);
        assert_eq!(d.writes & (BIT_Z | BIT_N | BIT_C | BIT_V), 0);
        assert_eq!(d.writes, BIT_SP);
    }

    #[test]
    fn mem_access_modes() {
        use MemRef::{AnyAbs, AnyZp, Exact, Page};
        let acc = |b: u8, bytes: &[u8]| mem_access(opcode(b), bytes);
        assert_eq!(acc(0xa5, &[0xa5, 0x20]), MemAccess { reads: vec![Exact(0x20)], writes: vec![] });
        assert_eq!(acc(0x85, &[0x85, 0x20]), MemAccess { reads: vec![], writes: vec![Exact(0x20)] });
        assert_eq!(acc(0xe6, &[0xe6, 0x20]), MemAccess { reads: vec![Exact(0x20)], writes: vec![Exact(0x20)] }); // INC zp (RMW)
        assert_eq!(acc(0x95, &[0x95, 0x20]), MemAccess { reads: vec![], writes: vec![AnyZp] }); // STA zp,X
        assert_eq!(acc(0xbd, &[0xbd, 0x34, 0x12]), MemAccess { reads: vec![Page(0x1234)], writes: vec![] }); // LDA abs,X
        assert_eq!(acc(0x9d, &[0x9d, 0x34, 0x12]), MemAccess { reads: vec![], writes: vec![Page(0x1234)] }); // STA abs,X
        // (aa,x): pointer is a data-dependent zp read + data-dependent target.
        assert_eq!(acc(0xa1, &[0xa1, 0x20]), MemAccess { reads: vec![AnyZp, AnyAbs], writes: vec![] });
        // (aa),y: pointer is an exact zp read + data-dependent target.
        assert_eq!(acc(0xb1, &[0xb1, 0x20]), MemAccess { reads: vec![Exact(0x20), AnyAbs], writes: vec![] });
        assert_eq!(acc(0x91, &[0x91, 0x20]), MemAccess { reads: vec![Exact(0x20)], writes: vec![AnyAbs] }); // STA (aa),y
        // JMP/JSR absolute targets are not memory reads.
        assert_eq!(acc(0x4c, &[0x4c, 0x00, 0x80]), MemAccess::default());
        assert_eq!(acc(0x20, &[0x20, 0x00, 0x80]), MemAccess::default());
        // JMP (abs) reads the pointer.
        assert_eq!(acc(0x6c, &[0x6c, 0x34, 0x12]), MemAccess { reads: vec![Exact(0x1234)], writes: vec![] });
        // Immediate/implied/branch: no memory access.
        assert_eq!(acc(0xa9, &[0xa9, 0x42]), MemAccess::default());
        assert_eq!(acc(0xea, &[0xea]), MemAccess::default());
        assert_eq!(acc(0xd0, &[0xd0, 0x02]), MemAccess::default());
        // 65C02 bit ops and (zp).
        use CpuVariant::Cmos65;
        assert_eq!(
            mem_access(opcode_for(Cmos65, 0x07), &[0x07, 0x20]), // RMB zp
            MemAccess { reads: vec![Exact(0x20)], writes: vec![Exact(0x20)] }
        );
        assert_eq!(
            mem_access(opcode_for(Cmos65, 0x0f), &[0x0f, 0x20, 0x02]), // BBR zp
            MemAccess { reads: vec![Exact(0x20)], writes: vec![] }
        );
        assert_eq!(
            mem_access(opcode_for(Cmos65, 0xb2), &[0xb2, 0x20]), // LDA (zp)
            MemAccess { reads: vec![Exact(0x20), AnyAbs], writes: vec![] }
        );
    }

    #[test]
    fn use_def_defined_for_every_opcode_and_variant() {
        // Every documented (legal, or BRK) opcode in both
        // variants has a family-derived mask — i.e. does not
        // fall into the undocumented catch-all.
        for variant in [CpuVariant::Nmos, CpuVariant::Cmos65] {
            for byte in 0..=255u8 {
                let op = opcode_for(variant, byte);
                if op.legal || op.mnemonic == "BRK" {
                    let d = reg_use_def(op);
                    assert!(
                        !(d.reads == 0xff && d.writes == 0xff),
                        "{byte:#04x} {} fell into the catch-all",
                        op.mnemonic
                    );
                }
            }
        }
        // Indexed/indirect classification.
        assert!(!AddrMode::ZeroPage.is_indexed_or_indirect());
        assert!(!AddrMode::Absolute.is_indexed_or_indirect());
        assert!(!AddrMode::Immediate.is_indexed_or_indirect());
        assert!(AddrMode::ZeroPageX.is_indexed_or_indirect());
        assert!(AddrMode::AbsoluteX.is_indexed_or_indirect());
        assert!(AddrMode::IndirectX.is_indexed_or_indirect());
        assert!(AddrMode::IndirectY.is_indexed_or_indirect());
        assert!(AddrMode::ZeroPageIndirect.is_indexed_or_indirect());
        assert!(AddrMode::Indirect.is_indexed_or_indirect());
    }
}
