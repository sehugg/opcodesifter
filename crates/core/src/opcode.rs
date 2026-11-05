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

pub fn opcode(op: u8) -> Op {
    OPS[op as usize]
}

/// Minimal one-line disassembly, e.g. `LDA $20`. Branch targets are
/// shown as absolute addresses relative to `pc` (fragment-relative).
pub fn disassemble(pc: usize, bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let op = opcode(bytes[0]);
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
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let op = opcode(bytes[pc]);
        let len = (op.len as usize).max(1);
        let line = disassemble(pc, &bytes[pc..]).unwrap_or_else(|| "??".to_string());
        out.push(format!("{pc:04x}: {line}"));
        pc += len;
    }
    out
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
}
