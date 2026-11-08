//! Apple ][ 5.25" disk images (.dsk/.do/.po, 143360 bytes).
//!
//! Sector order differs between DOS-order (`.dsk`/`.do`) and
//! ProDOS-order (`.po`) files, and the filesystem is independent of
//! the order (ProDOS disks are often stored DOS-ordered). So we try
//! both orders against both filesystems and use the first valid one.
//!
//! Emitted images: `#boot` (T0S0 at $0800), then each DOS 3.3 `B` file
//! (`#dos:N`) or ProDOS `BIN`/`SYS` file (`#pd:N`) at its load address.
//! A disk with no recognizable filesystem is one flat `raw` image.

use crate::{Image, Platform};
use std::collections::HashSet;

/// Position `k` within a track of a ProDOS-ordered file -> DOS logical
/// sector (an involution, so it also maps DOS sector -> file slot).
const PO_MAP: [usize; 16] = [0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15];
/// ProDOS block within a track -> its two DOS logical sectors.
const BLOCK_SECTORS: [(usize, usize); 8] =
    [(0, 14), (13, 12), (11, 10), (9, 8), (7, 6), (5, 4), (3, 2), (1, 15)];

struct Disk<'a> {
    data: &'a [u8],
    prodos_order: bool,
}

impl Disk<'_> {
    /// DOS-logical sector `s` of track `t`.
    fn sector(&self, t: usize, s: usize) -> Option<&[u8]> {
        if t >= 35 || s >= 16 {
            return None;
        }
        let slot = if self.prodos_order { PO_MAP[s] } else { s };
        let off = t * 4096 + slot * 256;
        self.data.get(off..off + 256)
    }

    fn block(&self, b: usize) -> Option<Vec<u8>> {
        let (t, n) = (b / 8, b % 8);
        let (s0, s1) = BLOCK_SECTORS[n];
        let mut v = self.sector(t, s0)?.to_vec();
        v.extend_from_slice(self.sector(t, s1)?);
        Some(v)
    }

    fn is_dos33(&self) -> bool {
        match self.sector(17, 0) {
            Some(v) => v[1] < 35 && v[2] < 16 && v[0x34] == 35 && v[0x35] == 16,
            None => false,
        }
    }

    fn is_prodos(&self) -> bool {
        match self.block(2) {
            Some(b) => b[0] == 0 && b[1] == 0 && b[4] >> 4 == 0xF && b[4] & 0xF != 0,
            None => false,
        }
    }
}

enum Fs {
    Dos33,
    ProDos,
}

fn detect(data: &[u8]) -> Option<(Disk<'_>, Fs)> {
    for prodos_order in [false, true] {
        let d = Disk { data, prodos_order };
        if d.is_dos33() {
            return Some((d, Fs::Dos33));
        }
        if d.is_prodos() {
            return Some((d, Fs::ProDos));
        }
    }
    None
}

pub fn load(path: &str, bytes: &[u8]) -> Vec<Image> {
    let Some((disk, fs)) = detect(bytes) else {
        return vec![Image::new(
            path.to_string(),
            Platform::Apple2,
            0,
            bytes.to_vec(),
            Some("raw"),
            None,
        )];
    };
    let mut out = Vec::new();
    // The boot ROM loads T0S0 to $0800 and jumps to it.
    if let Some(s) = disk.sector(0, 0) {
        out.push(Image::new(
            format!("{path}#boot"),
            Platform::Apple2,
            0x0800,
            s.to_vec(),
            Some(match fs {
                Fs::Dos33 => "dos33",
                Fs::ProDos => "prodos",
            }),
            Some("boot".to_string()),
        ));
    }
    match fs {
        Fs::Dos33 => dos33_files(path, &disk, &mut out),
        Fs::ProDos => prodos_files(path, &disk, &mut out),
    }
    out
}

// ---- DOS 3.3 ----

fn dos33_files(path: &str, d: &Disk, out: &mut Vec<Image>) {
    let vtoc = d.sector(17, 0).unwrap();
    let (mut t, mut s) = (vtoc[1] as usize, vtoc[2] as usize);
    let mut seen = HashSet::new();
    let mut index = 0usize;
    while let Some(cat) = d.sector(t, s) {
        if !seen.insert((t, s)) {
            break;
        }
        for i in 0..7 {
            let e = &cat[0x0B + 35 * i..0x0B + 35 * (i + 1)];
            let this = index;
            index += 1;
            // 0 = never used, 0xFF = deleted.
            if e[0] == 0 || e[0] == 0xFF {
                continue;
            }
            // Low 7 bits: file type; 0x04 = binary.
            if e[2] & 0x7F != 0x04 {
                continue;
            }
            let Some(data) = dos33_read(d, e[0] as usize, e[1] as usize) else { continue };
            if data.len() < 4 {
                continue;
            }
            let addr = u16::from_le_bytes([data[0], data[1]]);
            let len = u16::from_le_bytes([data[2], data[3]]) as usize;
            let payload = &data[4..data.len().min(4 + len)];
            if payload.len() < 2 {
                continue;
            }
            out.push(Image::new(
                format!("{path}#dos:{this}"),
                Platform::Apple2,
                addr,
                payload.to_vec(),
                Some("dos33"),
                Some(dos33_name(&e[3..33])),
            ));
        }
        let (nt, ns) = (cat[1] as usize, cat[2] as usize);
        if nt == 0 {
            break;
        }
        t = nt;
        s = ns;
    }
}

fn dos33_name(raw: &[u8]) -> String {
    let s: String = raw
        .iter()
        .map(|&b| {
            let c = b & 0x7F;
            if (0x20..0x7F).contains(&c) { c as char } else { '?' }
        })
        .collect();
    s.trim_end().to_string()
}

/// Concatenate a DOS 3.3 file's data sectors via its track/sector lists.
fn dos33_read(d: &Disk, t: usize, s: usize) -> Option<Vec<u8>> {
    let (mut t, mut s) = (t, s);
    let mut seen = HashSet::new();
    // None = hole (sparse sector), kept so interior holes read as zeros.
    let mut sectors: Vec<Option<&[u8]>> = Vec::new();
    loop {
        let list = d.sector(t, s)?;
        if !seen.insert((t, s)) {
            break;
        }
        for i in 0..122 {
            let (dt, ds) = (list[0x0C + 2 * i] as usize, list[0x0D + 2 * i] as usize);
            sectors.push(if dt == 0 && ds == 0 { None } else { d.sector(dt, ds) });
        }
        let (nt, ns) = (list[1] as usize, list[2] as usize);
        if nt == 0 {
            break;
        }
        t = nt;
        s = ns;
    }
    while matches!(sectors.last(), Some(None)) {
        sectors.pop();
    }
    let mut v = Vec::new();
    for sec in sectors {
        match sec {
            Some(b) => v.extend_from_slice(b),
            None => v.extend_from_slice(&[0u8; 256]),
        }
    }
    Some(v)
}

// ---- ProDOS ----

struct PdEntry {
    name: String,
    storage: u8,
    ftype: u8,
    key: usize,
    eof: usize,
    aux: u16,
}

fn prodos_files(path: &str, d: &Disk, out: &mut Vec<Image>) {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    pd_walk(d, 2, "", 0, &mut seen, &mut entries);
    for (index, e) in entries.iter().enumerate() {
        // BIN loads at its aux type; SYS at $2000.
        let base = match e.ftype {
            0x06 => e.aux,
            0xFF => 0x2000,
            _ => continue,
        };
        let Some(mut data) = pd_read(d, e) else { continue };
        data.truncate(e.eof);
        if data.len() < 2 {
            continue;
        }
        out.push(Image::new(
            format!("{path}#pd:{index}"),
            Platform::Apple2,
            base,
            data,
            Some("prodos"),
            Some(e.name.clone()),
        ));
    }
}

fn pd_walk(
    d: &Disk,
    key: usize,
    prefix: &str,
    depth: usize,
    seen: &mut HashSet<usize>,
    out: &mut Vec<PdEntry>,
) {
    let mut block = key;
    let mut first = true;
    while let Some(b) = d.block(block) {
        if !seen.insert(block) {
            return;
        }
        // 13 entries of 39 bytes after a 4-byte link header; entry 0 of
        // a directory's key block is the directory header itself.
        for i in (if first { 1 } else { 0 })..13 {
            let e = &b[4 + 39 * i..4 + 39 * (i + 1)];
            let storage = e[0] >> 4;
            let nl = (e[0] & 0xF) as usize;
            if storage == 0 {
                continue;
            }
            let name: String = e[1..1 + nl]
                .iter()
                .map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '?' })
                .collect();
            let full = format!("{prefix}{name}");
            let kp = e[0x11] as usize | (e[0x12] as usize) << 8;
            match storage {
                1..=3 => out.push(PdEntry {
                    name: full,
                    storage,
                    ftype: e[0x10],
                    key: kp,
                    eof: e[0x15] as usize | (e[0x16] as usize) << 8 | (e[0x17] as usize) << 16,
                    aux: u16::from_le_bytes([e[0x1F], e[0x20]]),
                }),
                0xD if depth < 8 => {
                    pd_walk(d, kp, &format!("{full}/"), depth + 1, seen, out);
                }
                _ => {}
            }
        }
        first = false;
        let next = b[2] as usize | (b[3] as usize) << 8;
        if next == 0 {
            return;
        }
        block = next;
    }
}

fn pd_read(d: &Disk, e: &PdEntry) -> Option<Vec<u8>> {
    // Cap at 128K: no 6502 image is bigger, and a corrupt EOF
    // must not make us allocate wildly.
    let eof = e.eof.min(0x20000);
    let needed = eof.div_ceil(512).max(1);
    let mut v = Vec::new();
    let push_block = |v: &mut Vec<u8>, ptr: usize| -> Option<()> {
        if ptr == 0 {
            v.extend_from_slice(&[0u8; 512]); // sparse block
        } else {
            v.extend_from_slice(&d.block(ptr)?);
        }
        Some(())
    };
    let index_ptrs = |ptr: usize| -> Option<Vec<usize>> {
        let b = d.block(ptr)?;
        Some((0..256).map(|i| b[i] as usize | (b[256 + i] as usize) << 8).collect())
    };
    match e.storage {
        1 => push_block(&mut v, e.key)?,
        2 => {
            for p in index_ptrs(e.key)?.into_iter().take(needed) {
                push_block(&mut v, p)?;
            }
        }
        3 => {
            'outer: for mp in index_ptrs(e.key)? {
                if mp == 0 {
                    // A missing index block covers 256 sparse blocks.
                    for _ in 0..256 {
                        if v.len() / 512 >= needed {
                            break 'outer;
                        }
                        v.extend_from_slice(&[0u8; 512]);
                    }
                    continue;
                }
                for p in index_ptrs(mp)? {
                    if v.len() / 512 >= needed {
                        break 'outer;
                    }
                    push_block(&mut v, p)?;
                }
            }
        }
        _ => return None,
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a DOS-ordered image: `sectors[(t,s)] = data`.
    struct Builder {
        img: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Builder { img: vec![0; DSK] }
        }
        fn put(&mut self, t: usize, s: usize, data: &[u8]) {
            let off = t * 4096 + s * 256;
            self.img[off..off + data.len()].copy_from_slice(data);
        }
        /// Re-layout a DOS-ordered image as ProDOS-ordered.
        fn into_po(self) -> Vec<u8> {
            let mut po = vec![0; DSK];
            for t in 0..35 {
                for k in 0..16 {
                    let src = t * 4096 + PO_MAP[k] * 256;
                    let dst = t * 4096 + k * 256;
                    po[dst..dst + 256].copy_from_slice(&self.img[src..src + 256]);
                }
            }
            po
        }
    }
    const DSK: usize = 143_360;

    /// DOS 3.3: catalog at T17S15, one deleted entry, one BASIC, one
    /// binary "HELLO" at $0300 with payload [0xA9,0x01,0x60].
    fn dos33_image() -> Builder {
        let mut b = Builder::new();
        let mut vtoc = [0u8; 256];
        vtoc[1] = 17;
        vtoc[2] = 15;
        vtoc[3] = 3;
        vtoc[0x34] = 35;
        vtoc[0x35] = 16;
        b.put(17, 0, &vtoc);
        let mut cat = [0u8; 256];
        // entry 0: deleted
        cat[0x0B] = 0xFF;
        // entry 1: Applesoft file (type 2), skipped
        cat[0x0B + 35] = 18;
        cat[0x0B + 35 + 1] = 0;
        cat[0x0B + 35 + 2] = 0x02;
        // entry 2: binary
        let e = 0x0B + 70;
        cat[e] = 19; // T/S list at T19 S0
        cat[e + 1] = 0;
        cat[e + 2] = 0x84; // locked binary
        for (i, c) in b"HELLO".iter().enumerate() {
            cat[e + 3 + i] = c | 0x80;
        }
        for i in 5..30 {
            cat[e + 3 + i] = 0xA0;
        }
        b.put(17, 15, &cat);
        let mut list = [0u8; 256];
        list[0x0C] = 20; // data at T20 S0
        list[0x0D] = 0;
        b.put(19, 0, &list);
        let mut data = [0u8; 256];
        data[..7].copy_from_slice(&[0x00, 0x03, 0x03, 0x00, 0xA9, 0x01, 0x60]);
        b.put(20, 0, &data);
        // boot sector marker
        b.put(0, 0, &[0x01, 0xA5, 0x27]);
        b
    }

    #[test]
    fn dos33_dos_order() {
        let imgs = load("d.dsk", &dos33_image().img);
        assert_eq!(imgs.len(), 2);
        assert_eq!(imgs[0].locator, "d.dsk#boot");
        assert_eq!(imgs[0].base, 0x0800);
        assert_eq!(&imgs[0].bytes[..3], &[0x01, 0xA5, 0x27]);
        assert_eq!(imgs[1].locator, "d.dsk#dos:2");
        assert_eq!(imgs[1].base, 0x0300);
        assert_eq!(imgs[1].bytes, vec![0xA9, 0x01, 0x60]);
        assert_eq!(imgs[1].member.as_deref(), Some("HELLO"));
        assert_eq!(imgs[1].container.as_deref(), Some("dos33"));
    }

    #[test]
    fn dos33_prodos_order_file() {
        let imgs = load("d.po", &dos33_image().into_po());
        assert_eq!(imgs.len(), 2);
        assert_eq!(imgs[1].bytes, vec![0xA9, 0x01, 0x60]);
    }

    /// ProDOS volume with: a seedling BIN "TINY" (aux $0800), a sapling
    /// SYS "SYSTEM" (loads $2000), and a subdirectory holding a BIN.
    fn prodos_image() -> Builder {
        let mut b = Builder::new();
        // Place ProDOS blocks through the DOS-order sector mapping.
        let put_block = |b: &mut Builder, blk: usize, data: &[u8]| {
            let (t, n) = (blk / 8, blk % 8);
            let (s0, s1) = BLOCK_SECTORS[n];
            let mut full = [0u8; 512];
            full[..data.len()].copy_from_slice(data);
            b.put(t, s0, &full[..256]);
            b.put(t, s1, &full[256..]);
        };
        let entry = |buf: &mut [u8], i: usize, st: u8, name: &str, ftype: u8, key: u16, eof: u32, aux: u16| {
            let o = 4 + 39 * i;
            buf[o] = st << 4 | name.len() as u8;
            buf[o + 1..o + 1 + name.len()].copy_from_slice(name.as_bytes());
            buf[o + 0x10] = ftype;
            buf[o + 0x11] = key as u8;
            buf[o + 0x12] = (key >> 8) as u8;
            buf[o + 0x15] = eof as u8;
            buf[o + 0x16] = (eof >> 8) as u8;
            buf[o + 0x17] = (eof >> 16) as u8;
            buf[o + 0x1F] = aux as u8;
            buf[o + 0x20] = (aux >> 8) as u8;
        };
        let mut root = [0u8; 512];
        // prev=0, next=0; header entry 0
        root[4] = 0xF0 | 4;
        root[5..9].copy_from_slice(b"TEST");
        entry(&mut root, 1, 1, "TINY", 0x06, 10, 3, 0x0800);
        entry(&mut root, 2, 2, "SYSTEM", 0xFF, 11, 600, 0);
        entry(&mut root, 3, 0xD, "SUB", 0x0F, 14, 512, 0);
        put_block(&mut b, 2, &root);
        put_block(&mut b, 10, &[0xA2, 0x05, 0x60]);
        // sapling index block 11 -> data blocks 12, 13
        let mut idx = [0u8; 512];
        idx[0] = 12;
        idx[1] = 13;
        put_block(&mut b, 11, &idx);
        put_block(&mut b, 12, &[0xEA; 512]);
        put_block(&mut b, 13, &[0xE8; 100]);
        // subdirectory key block 14: header + BIN "INNER" seedling at 15
        let mut sub = [0u8; 512];
        sub[4] = 0xE0 | 3;
        sub[5..8].copy_from_slice(b"SUB");
        entry(&mut sub, 1, 1, "INNER", 0x06, 15, 2, 0x4000);
        put_block(&mut b, 14, &sub);
        put_block(&mut b, 15, &[0xCA, 0x60]);
        b
    }

    #[test]
    fn prodos_in_both_orders() {
        for img in [prodos_image().img.clone(), prodos_image().into_po()] {
            let imgs = load("p.dsk", &img);
            let names: Vec<_> = imgs.iter().map(|i| i.member.clone().unwrap()).collect();
            assert_eq!(names, ["boot", "TINY", "SYSTEM", "SUB/INNER"]);
            assert_eq!(imgs[1].base, 0x0800);
            assert_eq!(imgs[1].bytes, vec![0xA2, 0x05, 0x60]);
            assert_eq!(imgs[2].base, 0x2000);
            assert_eq!(imgs[2].bytes.len(), 600);
            assert_eq!(imgs[2].bytes[511], 0xEA);
            assert_eq!(imgs[2].bytes[512], 0xE8);
            assert_eq!(imgs[3].base, 0x4000);
            assert_eq!(imgs[3].container.as_deref(), Some("prodos"));
        }
    }

    #[test]
    fn unknown_filesystem_is_one_raw_image() {
        let imgs = load("junk.dsk", &vec![0x55; DSK]);
        assert_eq!(imgs.len(), 1);
        assert_eq!(imgs[0].locator, "junk.dsk");
        assert_eq!(imgs[0].container.as_deref(), Some("raw"));
        assert_eq!(imgs[0].bytes.len(), DSK);
    }

    #[test]
    fn circular_catalog_terminates() {
        let mut b = dos33_image();
        // Catalog sector links to itself.
        let mut cat = b.img[17 * 4096 + 15 * 256..17 * 4096 + 16 * 256].to_vec();
        cat[1] = 17;
        cat[2] = 15;
        b.put(17, 15, &cat);
        assert_eq!(load("c.dsk", &b.img).len(), 2);
    }
}
