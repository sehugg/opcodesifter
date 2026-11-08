//! Hardware regions per machine (DESIGN-phase3.md §2).
//!
//! Canonicalization maps every operand address to `$20+`/`$200+`, so
//! `STA $D020` and `STA $0400` become the same fragment. This module
//! classifies the *raw* addresses a fragment touches into named
//! hardware regions, so the scanner can record what canonicalization
//! erased. It is pure address arithmetic: no emulation.
//!
//! A region id is < [`MAX_REGIONS`]; the mask has a read bit
//! (`1 << 2*id`) and a write bit (`1 << 2*id+1`) per region, plus
//! [`HW_INDIRECT`] for accesses whose target can't be resolved
//! statically (`(zp),y`, `(zp,x)`, `zp,x`).

use crate::opcode::{mem_access, opcode_for, CpuVariant, MemRef};

/// Machines with a region table. (The loader's `Platform` maps onto
/// this; `Flat` has no table.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    Apple2,
    C64,
    A26,
    Nes,
}

/// Region ids use bits 0..62; bit 63 is [`HW_INDIRECT`].
pub const MAX_REGIONS: usize = 31;
pub const HW_INDIRECT: u64 = 1 << 63;

impl Machine {
    pub fn parse(s: &str) -> Option<Machine> {
        match s {
            "apple2" => Some(Machine::Apple2),
            "c64" => Some(Machine::C64),
            "a26" => Some(Machine::A26),
            "nes" => Some(Machine::Nes),
            _ => None,
        }
    }

    /// Region names; the index is the region id used in masks.
    pub fn regions(self) -> &'static [&'static str] {
        match self {
            Machine::Apple2 => &[
                "keyboard", "speaker", "video", "gameio", "langcard", "slotio", "slotrom",
            ],
            Machine::C64 => &["cpuport", "vic", "sid", "colorram", "cia1", "cia2", "ioexp"],
            Machine::A26 => &["tia_wsync", "tia", "riot_io", "bankswitch"],
            Machine::Nes => &["ppu", "apu", "oamdma", "joypad", "mapper"],
        }
    }

    /// Region id touched by `addr` (`is_write` matters only where a
    /// region is write-sensitive, e.g. NES mapper registers, which
    /// are ordinary ROM reads).
    pub fn region_of(self, addr: u16, is_write: bool) -> Option<u8> {
        let a = addr;
        match self {
            Machine::Apple2 => match a {
                0xC000..=0xC01F => Some(0),
                0xC030..=0xC03F => Some(1),
                0xC050..=0xC05F => Some(2),
                0xC060..=0xC07F => Some(3),
                0xC080..=0xC08F => Some(4),
                0xC090..=0xC0FF => Some(5),
                0xC100..=0xCFFF => Some(6),
                _ => None,
            },
            Machine::C64 => match a {
                0x0000..=0x0001 => Some(0),
                0xD000..=0xD3FF => Some(1),
                0xD400..=0xD7FF => Some(2),
                0xD800..=0xDBFF => Some(3),
                0xDC00..=0xDCFF => Some(4),
                0xDD00..=0xDDFF => Some(5),
                0xDE00..=0xDFFF => Some(6),
                _ => None,
            },
            Machine::A26 => {
                // 13-bit address bus: TIA when A12=0 and A7=0, RIOT
                // I/O when A12=0, A9=1, A7=1; cartridge when A12=1.
                let a = a & 0x1FFF;
                if a & 0x1080 == 0 {
                    // WSYNC ($02, write) is the one register worth naming.
                    if is_write && a & 0x7F == 0x02 { Some(0) } else { Some(1) }
                } else if a & 0x1280 == 0x0280 {
                    Some(2)
                } else if (0x1FE0..=0x1FFB).contains(&a) {
                    Some(3) // F8/F6/F4/FA/E0/E7 bank-switch hotspots
                } else {
                    None
                }
            }
            Machine::Nes => match a {
                0x2000..=0x3FFF => Some(0),
                0x4014 => Some(2),
                0x4016..=0x4017 => Some(3),
                0x4000..=0x401F => Some(1),
                0x8000..=0xFFFF if is_write => Some(4),
                _ => None,
            },
        }
    }
}

/// Hardware mask of the *raw* (pre-canonicalization) `raw` fragment.
/// Walks instructions with their documented memory accesses
/// ([`mem_access`]): exact addresses are classified; indexed absolute
/// accesses are classified by their base address; truly unresolvable
/// targets set [`HW_INDIRECT`].
pub fn hw_mask(machine: Machine, variant: CpuVariant, raw: &[u8]) -> u64 {
    let mut mask = 0u64;
    let mut pc = 0;
    while pc < raw.len() {
        let op = opcode_for(variant, raw[pc]);
        let len = (op.len as usize).max(1);
        let acc = mem_access(op, &raw[pc..]);
        for (refs, is_write) in [(&acc.reads, false), (&acc.writes, true)] {
            for r in refs {
                let addr = match *r {
                    MemRef::Exact(a) | MemRef::Page(a) => a,
                    MemRef::AnyZp | MemRef::AnyAbs => {
                        mask |= HW_INDIRECT;
                        continue;
                    }
                };
                if let Some(id) = machine.region_of(addr, is_write) {
                    mask |= 1 << (2 * id as u32 + is_write as u32);
                }
            }
        }
        pc += len;
    }
    mask
}

/// Names for a mask, e.g. `["vic:w", "cia1:r", "indirect"]`, ordered
/// by region id.
pub fn mask_names(machine: Machine, mask: u64) -> Vec<String> {
    let mut out = Vec::new();
    for (id, name) in machine.regions().iter().enumerate() {
        for (bit, suffix) in [(0, "r"), (1, "w")] {
            if mask & (1 << (2 * id + bit)) != 0 {
                out.push(format!("{name}:{suffix}"));
            }
        }
    }
    if mask & HW_INDIRECT != 0 {
        out.push("indirect".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: CpuVariant = CpuVariant::Nmos;

    fn names(m: Machine, raw: &[u8]) -> Vec<String> {
        mask_names(m, hw_mask(m, N, raw))
    }

    #[test]
    fn region_tables_fit_the_mask() {
        for m in [Machine::Apple2, Machine::C64, Machine::A26, Machine::Nes] {
            assert!(m.regions().len() <= MAX_REGIONS);
        }
    }

    #[test]
    fn c64_vic_write_vs_plain_ram() {
        // LDA #1; STA $D020 — tagged; the same bytes at $0400 are not.
        assert_eq!(names(Machine::C64, &[0xa9, 1, 0x8d, 0x20, 0xd0]), ["vic:w"]);
        assert!(names(Machine::C64, &[0xa9, 1, 0x8d, 0x00, 0x04]).is_empty());
    }

    #[test]
    fn c64_zero_page_port_is_hardware() {
        // LDA $01 reads the CPU port; LDA $02 is plain RAM.
        assert_eq!(names(Machine::C64, &[0xa5, 0x01]), ["cpuport:r"]);
        assert!(names(Machine::C64, &[0xa5, 0x02]).is_empty());
        // INC $01 is read+write.
        assert_eq!(names(Machine::C64, &[0xe6, 0x01]), ["cpuport:r", "cpuport:w"]);
    }

    #[test]
    fn apple_speaker_and_keyboard() {
        // BIT $C030 toggles the speaker via a read; LDA $C000 reads the key.
        assert_eq!(names(Machine::Apple2, &[0x2c, 0x30, 0xc0]), ["speaker:r"]);
        assert_eq!(names(Machine::Apple2, &[0xad, 0x00, 0xc0]), ["keyboard:r"]);
    }

    #[test]
    fn a26_tia_mirrors_and_wsync() {
        // STA WSYNC ($02) names the register; STA COLUBK ($09) is generic TIA.
        assert_eq!(names(Machine::A26, &[0x85, 0x02]), ["tia_wsync:w"]);
        assert_eq!(names(Machine::A26, &[0x85, 0x09]), ["tia:w"]);
        // Mirror at $0102 is still WSYNC; $80 is RIOT RAM (plain).
        assert_eq!(names(Machine::A26, &[0x8d, 0x02, 0x01]), ["tia_wsync:w"]);
        assert!(names(Machine::A26, &[0x85, 0x80]).is_empty());
        // SWCHA at $0280 is RIOT I/O; $1FF8 is an F8 hotspot.
        assert_eq!(names(Machine::A26, &[0xad, 0x80, 0x02]), ["riot_io:r"]);
        assert_eq!(names(Machine::A26, &[0xad, 0xf8, 0x1f]), ["bankswitch:r"]);
        // Cartridge reads at $F000 mirror to $1000: plain ROM.
        assert!(names(Machine::A26, &[0xad, 0x00, 0xf0]).is_empty());
    }

    #[test]
    fn nes_mapper_only_on_writes() {
        assert_eq!(names(Machine::Nes, &[0x8d, 0x00, 0x20]), ["ppu:w"]);
        assert_eq!(names(Machine::Nes, &[0x8d, 0x14, 0x40]), ["oamdma:w"]);
        assert_eq!(names(Machine::Nes, &[0x8d, 0x00, 0x80]), ["mapper:w"]);
        assert!(names(Machine::Nes, &[0xad, 0x00, 0x80]).is_empty());
    }

    #[test]
    fn indexed_absolute_uses_base_and_indirect_sets_flag() {
        // STA $D400,X is SID by its base; LDA ($FB),Y is unresolvable.
        assert_eq!(names(Machine::C64, &[0x9d, 0x00, 0xd4]), ["sid:w"]);
        assert_eq!(names(Machine::C64, &[0xb1, 0xfb]), ["indirect"]);
    }
}
