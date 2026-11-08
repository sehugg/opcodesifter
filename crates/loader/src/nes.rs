//! iNES / basic NES 2.0 cartridges. Only PRG ROM is emitted (CHR is
//! graphics). Banks are laid out at the addresses the mapper puts them.

use crate::{Image, Platform};

const PRG_16K: usize = 16 * 1024;
const PRG_8K: usize = 8 * 1024;

pub fn load(path: &str, bytes: &[u8]) -> Vec<Image> {
    if bytes.len() < 16 || !bytes.starts_with(b"NES\x1a") {
        return Vec::new();
    }
    let (f6, f7) = (bytes[6], bytes[7]);
    let nes2 = f7 & 0x0C == 0x08;
    let mut mapper = (f6 >> 4) as u32 | (f7 & 0xF0) as u32;
    let mut prg_units = bytes[4] as usize;
    if nes2 {
        mapper |= ((bytes[8] & 0x0F) as u32) << 8;
        let msb = (bytes[9] & 0x0F) as usize;
        if msb == 0x0F {
            return Vec::new(); // exponent-multiplier size form: unsupported
        }
        prg_units |= msb << 8;
    }
    let trainer = if f6 & 0x04 != 0 { 512 } else { 0 };
    let start = 16 + trainer;
    let Some(avail) = bytes.len().checked_sub(start) else { return Vec::new() };
    let prg = &bytes[start..start + avail.min(prg_units * PRG_16K)];
    if prg.is_empty() {
        return Vec::new();
    }

    // (base, bytes) per image.
    let mut parts: Vec<(u16, &[u8])> = Vec::new();
    match mapper {
        // NROM / CNROM: PRG is not switched. 16K mirrors; map it high.
        0 | 3 if prg.len() <= PRG_16K => parts.push((0xC000, prg)),
        0 | 3 => parts.push((0x8000, prg)),
        // AxROM: 32K banks.
        7 => parts.extend(prg.chunks(2 * PRG_16K).map(|c| (0x8000, c))),
        // MMC3 family: 8K switchable banks; last 16K fixed at $C000.
        4 | 118 | 119 if prg.len() > PRG_16K => {
            let (sw, fixed) = prg.split_at(prg.len() - PRG_16K);
            parts.extend(sw.chunks(PRG_8K).map(|c| (0x8000, c)));
            parts.push((0xC000, fixed));
        }
        // MMC1, UxROM and anything unknown: 16K banks, last one fixed
        // at $C000 (the most common arrangement).
        _ => {
            let n = prg.len().div_ceil(PRG_16K);
            for (i, c) in prg.chunks(PRG_16K).enumerate() {
                parts.push((if i + 1 == n { 0xC000 } else { 0x8000 }, c));
            }
        }
    }
    let scheme = format!("mapper{mapper}");
    parts
        .into_iter()
        .enumerate()
        .map(|(i, (base, c))| {
            Image::new(
                format!("{path}#prg:{i}"),
                Platform::Nes,
                base,
                c.to_vec(),
                Some(&scheme),
                Some(format!("prg{i}")),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rom(mapper: u8, prg_16k: u8, trainer: bool) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v[..4].copy_from_slice(b"NES\x1a");
        v[4] = prg_16k;
        v[5] = 1;
        v[6] = (mapper & 0x0F) << 4 | if trainer { 4 } else { 0 };
        v[7] = mapper & 0xF0;
        if trainer {
            v.extend(vec![0xFF; 512]);
        }
        for b in 0..prg_16k {
            v.extend(vec![b + 1; PRG_16K]);
        }
        v.extend(vec![0xCC; 8192]); // CHR, must not appear
        v
    }

    #[test]
    fn nrom_16k_maps_high() {
        let i = load("g.nes", &rom(0, 1, false));
        assert_eq!(i.len(), 1);
        assert_eq!((i[0].base, i[0].bytes.len()), (0xC000, PRG_16K));
        assert_eq!(i[0].locator, "g.nes#prg:0");
        assert!(!i[0].bytes.contains(&0xCC));
    }

    #[test]
    fn nrom_32k_maps_at_8000() {
        let i = load("g.nes", &rom(0, 2, false));
        assert_eq!((i.len(), i[0].base, i[0].bytes.len()), (1, 0x8000, 2 * PRG_16K));
    }

    #[test]
    fn uxrom_last_bank_is_fixed() {
        let i = load("g.nes", &rom(2, 4, false));
        assert_eq!(i.len(), 4);
        assert_eq!([i[0].base, i[2].base, i[3].base], [0x8000, 0x8000, 0xC000]);
        assert_eq!(i[3].bytes[0], 4);
        assert_eq!(i[0].container.as_deref(), Some("mapper2"));
    }

    #[test]
    fn mmc3_splits_8k_with_fixed_tail() {
        let i = load("g.nes", &rom(4, 4, false)); // 64K
        assert_eq!(i.len(), 6 + 1); // 48K of 8K banks + fixed 16K
        assert_eq!(i[0].bytes.len(), PRG_8K);
        assert_eq!((i[6].base, i[6].bytes.len()), (0xC000, PRG_16K));
    }

    #[test]
    fn trainer_is_skipped() {
        let i = load("g.nes", &rom(0, 1, true));
        assert_eq!(i[0].bytes[0], 1);
    }

    #[test]
    fn truncated_file_and_bad_magic() {
        let mut r = rom(0, 2, false);
        r.truncate(16 + PRG_16K + 100);
        let i = load("g.nes", &r);
        assert_eq!(i[0].bytes.len(), PRG_16K + 100);
        assert!(load("g.nes", b"nope").is_empty());
    }
}
