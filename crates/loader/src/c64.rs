//! C64 loaders: D64 disk images (PRG files at their load addresses)
//! and bare `.prg` files.

use crate::{Image, Platform};
use std::collections::HashSet;

/// Sectors per track (1-based track numbers).
fn sectors_in_track(t: usize) -> usize {
    match t {
        1..=17 => 21,
        18..=24 => 19,
        25..=30 => 18,
        _ => 17,
    }
}

fn sector<'a>(d: &'a [u8], tracks: usize, t: usize, s: usize) -> Option<&'a [u8]> {
    if t < 1 || t > tracks || s >= sectors_in_track(t) {
        return None;
    }
    let before: usize = (1..t).map(sectors_in_track).sum();
    let off = (before + s) * 256;
    d.get(off..off + 256)
}

fn petscii_name(raw: &[u8]) -> String {
    let s: String = raw
        .iter()
        .take_while(|&&b| b != 0xA0)
        .map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '?' })
        .collect();
    s.trim_end().to_string()
}

/// Follow a file's sector chain; the last sector's second link byte is
/// the index of its last used byte.
fn read_chain(d: &[u8], tracks: usize, t: usize, s: usize) -> Option<Vec<u8>> {
    let (mut t, mut s) = (t, s);
    let mut seen = HashSet::new();
    let mut v = Vec::new();
    loop {
        let sec = sector(d, tracks, t, s)?;
        if !seen.insert((t, s)) {
            return None; // loop in the chain: corrupt
        }
        let (nt, ns) = (sec[0] as usize, sec[1] as usize);
        if nt == 0 {
            if ns >= 2 {
                v.extend_from_slice(&sec[2..=ns]);
            }
            return Some(v);
        }
        v.extend_from_slice(&sec[2..]);
        t = nt;
        s = ns;
    }
}

/// Split a PRG into (load address, payload).
fn prg_parts(data: &[u8]) -> Option<(u16, &[u8])> {
    if data.len() < 3 {
        return None; // address plus at least one byte
    }
    Some((u16::from_le_bytes([data[0], data[1]]), &data[2..]))
}

pub fn load_d64(path: &str, bytes: &[u8]) -> Vec<Image> {
    let tracks = if bytes.len() >= 196_608 { 40 } else { 35 };
    let mut out = Vec::new();
    let (mut t, mut s) = (18usize, 1usize);
    let mut seen = HashSet::new();
    let mut index = 0usize;
    while let Some(dir) = sector(bytes, tracks, t, s) {
        if !seen.insert((t, s)) {
            break;
        }
        for i in 0..8 {
            // 32-byte slots from offset 0; slot 0's first two bytes
            // double as the directory-sector link, so fields start at +2.
            let e = &dir[32 * i + 2..32 * (i + 1)];
            let this = index;
            index += 1;
            // Low nibble of the type byte: 2 = PRG (closed or "splat").
            if e[0] & 0x0F != 2 {
                continue;
            }
            let Some(data) = read_chain(bytes, tracks, e[1] as usize, e[2] as usize) else { continue };
            let Some((base, payload)) = prg_parts(&data) else { continue };
            out.push(Image::new(
                format!("{path}#prg:{this}"),
                Platform::C64,
                base,
                payload.to_vec(),
                Some("d64"),
                Some(petscii_name(&e[3..19])),
            ));
        }
        let (nt, ns) = (dir[0] as usize, dir[1] as usize);
        if nt == 0 {
            break;
        }
        t = nt;
        s = ns;
    }
    out
}

pub fn load_prg(path: &str, bytes: &[u8]) -> Vec<Image> {
    match prg_parts(bytes) {
        Some((base, payload)) => vec![Image::new(
            path.to_string(),
            Platform::C64,
            base,
            payload.to_vec(),
            Some("prg"),
            None,
        )],
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(img: &mut [u8], t: usize, s: usize, data: &[u8]) {
        let before: usize = (1..t).map(sectors_in_track).sum();
        let off = (before + s) * 256;
        img[off..off + data.len()].copy_from_slice(data);
    }

    /// Directory: entry 0 = deleted, entry 1 = SEQ (skipped),
    /// entry 2 = PRG "GAME" over two sectors, loading at $0801.
    fn image() -> Vec<u8> {
        let mut d = vec![0u8; 174_848];
        let mut dir = [0u8; 256];
        dir[0] = 0; // last directory sector
        dir[1] = 0xFF;
        // entry 1 (slot 1): SEQ
        dir[2 + 32] = 0x81;
        // entry 2 (slot 2): PRG at T17 S0
        let e = 2 + 64;
        dir[e] = 0x82;
        dir[e + 1] = 17;
        dir[e + 2] = 0;
        for (i, c) in b"GAME".iter().enumerate() {
            dir[e + 3 + i] = *c;
        }
        for i in 4..16 {
            dir[e + 3 + i] = 0xA0;
        }
        put(&mut d, 18, 1, &dir);
        // First data sector chains to T17 S1; second is last with 3 bytes
        // used (link byte 1 = index of last byte = 4).
        let mut s0 = [0xEAu8; 256];
        s0[0] = 17;
        s0[1] = 1;
        s0[2] = 0x01; // load address $0801
        s0[3] = 0x08;
        put(&mut d, 17, 0, &s0);
        let mut s1 = [0u8; 256];
        s1[0] = 0;
        s1[1] = 4;
        s1[2..5].copy_from_slice(&[0xA9, 0x00, 0x60]);
        put(&mut d, 17, 1, &s1);
        d
    }

    #[test]
    fn d64_prg_chain() {
        let imgs = load_d64("g.d64", &image());
        assert_eq!(imgs.len(), 1);
        let i = &imgs[0];
        assert_eq!(i.locator, "g.d64#prg:2");
        assert_eq!(i.base, 0x0801);
        assert_eq!(i.member.as_deref(), Some("GAME"));
        // 254 bytes of the first sector minus the 2 address bytes,
        // plus 3 from the last sector.
        assert_eq!(i.bytes.len(), 252 + 3);
        assert_eq!(&i.bytes[252..], &[0xA9, 0x00, 0x60]);
    }

    #[test]
    fn d64_chain_loop_is_skipped() {
        let mut d = image();
        let mut s1 = [0u8; 256];
        s1[0] = 17;
        s1[1] = 0; // points back at the first sector
        put(&mut d, 17, 1, &s1);
        assert!(load_d64("g.d64", &d).is_empty());
    }

    #[test]
    fn track_offsets() {
        // T18 S1 starts after 17*21 + 1 sectors.
        assert_eq!((1..18).map(sectors_in_track).sum::<usize>() + 1, 358);
        assert!(sector(&vec![0; 174_848], 35, 36, 0).is_none());
        assert!(sector(&vec![0; 174_848], 35, 1, 21).is_none());
    }

    #[test]
    fn bare_prg() {
        let imgs = load_prg("x.prg", &[0x00, 0xC0, 0x60]);
        assert_eq!(imgs[0].base, 0xC000);
        assert_eq!(imgs[0].bytes, vec![0x60]);
        assert!(load_prg("x.prg", &[0, 0xC0]).is_empty());
    }
}
