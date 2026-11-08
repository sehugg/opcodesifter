//! Atari 2600 cartridges. The cart sees a 4K window at $F000
//! (2K ROMs at $F800); bigger ROMs are bank-switched by touching
//! hotspot addresses. We split the ROM into per-bank images; the
//! scheme is guessed from size and hotspot references.

use crate::{Image, Platform};

/// Addresses (mod 8K) of 3-byte absolute-mode accesses in the
/// $1FE0-$1FFF hotspot area, found by a naive sweep.
fn hotspots(rom: &[u8]) -> Vec<u16> {
    // LDA/LDX/LDY/STA/STX/STY/BIT abs, and JMP/JSR abs.
    const OPS: [u8; 9] = [0xAD, 0xAE, 0xAC, 0x8D, 0x8E, 0x8C, 0x2C, 0x4C, 0x20];
    let mut found = Vec::new();
    for w in rom.windows(3) {
        if OPS.contains(&w[0]) {
            let addr = u16::from_le_bytes([w[1], w[2]]) & 0x1FFF;
            if (0x1FE0..=0x1FFF).contains(&addr) {
                found.push(addr);
            }
        }
    }
    found
}

fn image(path: &str, kind: &str, i: usize, base: u16, bytes: &[u8], scheme: &str) -> Image {
    Image::new(
        format!("{path}#{kind}:{i}"),
        Platform::A26,
        base,
        bytes.to_vec(),
        Some(scheme),
        Some(format!("{kind}{i}")),
    )
}

pub fn load(path: &str, bytes: &[u8]) -> Vec<Image> {
    let single = |base: u16, scheme: &str| {
        vec![Image::new(
            path.to_string(),
            Platform::A26,
            base,
            bytes.to_vec(),
            Some(scheme),
            None,
        )]
    };
    match bytes.len() {
        0 => return Vec::new(),
        2048 => return single(0xF800, "2K"),
        4096 => return single(0xF000, "4K"),
        _ => {}
    }
    let hs = hotspots(bytes);
    let any = |r: std::ops::RangeInclusive<u16>| hs.iter().any(|a| r.contains(a));
    let banks_4k = |scheme: &str| -> Vec<Image> {
        bytes
            .chunks(4096)
            .enumerate()
            .map(|(i, c)| image(path, "bank", i, 0xF000, c, scheme))
            .collect()
    };
    match bytes.len() {
        // E0 (Parker Bros): 8 x 1K; segments 0-6 map into three
        // 1K slots from $F000, segment 7 is fixed at $FC00.
        8192 if any(0x1FE0..=0x1FE7) && !any(0x1FF8..=0x1FF9) => bytes
            .chunks(1024)
            .enumerate()
            .map(|(i, c)| image(path, "seg", i, if i == 7 { 0xFC00 } else { 0xF000 }, c, "E0"))
            .collect(),
        8192 => banks_4k("F8"),
        12288 => banks_4k("FA"),
        // E7 (M-Network): 8 x 2K; bank 7 is fixed at $F800.
        16384 if any(0x1FE0..=0x1FEB) && !any(0x1FF6..=0x1FF9) => bytes
            .chunks(2048)
            .enumerate()
            .map(|(i, c)| image(path, "bank", i, if i == 7 { 0xF800 } else { 0xF000 }, c, "E7"))
            .collect(),
        16384 => banks_4k("F6"),
        32768 => banks_4k("F4"),
        // 3F, FE, DPC, odd sizes: unknown layout, plain 4K chunks.
        _ => banks_4k("unk"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_roms_are_single_images() {
        let i = load("a.a26", &vec![0xEA; 2048]);
        assert_eq!((i.len(), i[0].base, i[0].locator.as_str()), (1, 0xF800, "a.a26"));
        let i = load("a.a26", &vec![0xEA; 4096]);
        assert_eq!((i.len(), i[0].base), (1, 0xF000));
    }

    #[test]
    fn f8_splits_into_banks() {
        let mut rom = vec![0xEA; 8192];
        rom[0..3].copy_from_slice(&[0xAD, 0xF8, 0xFF]); // LDA $FFF8
        let i = load("g.a26", &rom);
        assert_eq!(i.len(), 2);
        assert_eq!(i[1].locator, "g.a26#bank:1");
        assert_eq!(i[1].container.as_deref(), Some("F8"));
        assert_eq!(i[1].base, 0xF000);
    }

    #[test]
    fn e0_detected_by_hotspots() {
        let mut rom = vec![0xEA; 8192];
        rom[0..3].copy_from_slice(&[0x8D, 0xE0, 0xFF]); // STA $FFE0
        let i = load("e.a26", &rom);
        assert_eq!(i.len(), 8);
        assert_eq!(i[0].bytes.len(), 1024);
        assert_eq!(i[7].base, 0xFC00);
        assert_eq!(i[0].container.as_deref(), Some("E0"));
    }

    #[test]
    fn odd_size_falls_back_to_chunks_with_tail() {
        let i = load("x.a26", &vec![0xEA; 4096 * 2 + 100]);
        assert_eq!(i.len(), 3);
        assert_eq!(i[2].bytes.len(), 100);
        assert_eq!(i[0].container.as_deref(), Some("unk"));
    }

    #[test]
    fn sixteen_k_is_f6_unless_e7_hotspots() {
        assert_eq!(load("a", &vec![0xEA; 16384])[0].container.as_deref(), Some("F6"));
        let mut rom = vec![0xEA; 16384];
        rom[0..3].copy_from_slice(&[0xAD, 0xE3, 0xFF]); // LDA $FFE3
        let i = load("a", &rom);
        assert_eq!((i.len(), i[0].container.as_deref()), (8, Some("E7")));
    }
}
