//! Corpus loaders (DESIGN-phase3.md §1): turn a path into addressed
//! [`Image`]s — the units the scanner fingerprints.
//!
//! A *locator* names one image stably so it can be re-resolved later
//! (the liveness post-pass re-reads corpus bytes through it):
//! `path` for a flat file, `path#kind:index` for a member of a
//! container (disk image, banked cartridge, iNES file).

pub mod a26;
pub mod apple;
pub mod c64;
pub mod nes;

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Platform {
    Apple2,
    C64,
    A26,
    Nes,
    /// Unknown / plain bytes.
    Flat,
}

impl Platform {
    pub fn name(self) -> &'static str {
        match self {
            Platform::Apple2 => "apple2",
            Platform::C64 => "c64",
            Platform::A26 => "a26",
            Platform::Nes => "nes",
            Platform::Flat => "flat",
        }
    }

    pub fn parse(s: &str) -> Option<Platform> {
        match s.to_ascii_lowercase().as_str() {
            "apple2" | "apple" | "a2" => Some(Platform::Apple2),
            "c64" => Some(Platform::C64),
            "a26" | "2600" | "atari2600" => Some(Platform::A26),
            "nes" => Some(Platform::Nes),
            "flat" => Some(Platform::Flat),
            _ => None,
        }
    }
}

/// How an image was obtained. Phase 3.4 adds unpacked/dumped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Static,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Static => "static",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Image {
    /// Stable, re-resolvable id (see module docs).
    pub locator: String,
    pub bytes: Vec<u8>,
    /// CPU address of `bytes[0]`.
    pub base: u16,
    pub platform: Platform,
    pub origin: Origin,
    /// Container kind: "dos33", "prodos", "d64", "F8", "mapper4", ...
    pub container: Option<String>,
    /// Member name inside the container, e.g. a file name or "bank2".
    pub member: Option<String>,
    /// Hex SHA-256 of `base` (LE) followed by `bytes`, for dedup.
    pub sha256: String,
}

impl Image {
    pub fn new(
        locator: String,
        platform: Platform,
        base: u16,
        bytes: Vec<u8>,
        container: Option<&str>,
        member: Option<String>,
    ) -> Image {
        let mut h = Sha256::new();
        h.update(base.to_le_bytes());
        h.update(&bytes);
        let sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Image {
            locator,
            bytes,
            base,
            platform,
            origin: Origin::Static,
            container: container.map(str::to_string),
            member,
            sha256,
        }
    }
}

/// Container file kinds we know how to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Dsk,
    D64,
    A26,
    Nes,
    Prg,
    Flat(Platform),
}

const DSK_SIZE: usize = 143_360;
const D64_SIZES: [usize; 4] = [174_848, 175_531, 196_608, 197_376];
const KNOWN_EXTS: [&str; 9] = ["dsk", "do", "po", "d64", "prg", "a26", "nes", "bin", "rom"];

/// Platform implied by a directory component of the path
/// (`.../Atari 2600/...`, `.../c64/...`). Only the parents count.
pub fn platform_hint(path: &Path) -> Option<Platform> {
    let parent = path.parent()?;
    for comp in parent.components() {
        let c = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        let c = c.trim();
        if c.contains("2600") || c == "a26" {
            return Some(Platform::A26);
        }
        if c == "nes" || c == "famicom" {
            return Some(Platform::Nes);
        }
        if c.contains("apple2") || c.contains("appleii") || c.contains("apple ii") || c == "a2" {
            return Some(Platform::Apple2);
        }
        if c == "c64" || c.contains("commodore64") || c.contains("commodore 64") {
            return Some(Platform::C64);
        }
    }
    None
}

fn detect(path: &Path, bytes: &[u8], forced: Option<Platform>) -> Format {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let has_nes_magic = bytes.starts_with(b"NES\x1a");
    let is_d64 = D64_SIZES.contains(&bytes.len());
    let hint = forced.or_else(|| platform_hint(path));

    if has_nes_magic && matches!(forced, None | Some(Platform::Nes)) {
        return Format::Nes;
    }
    match ext.as_str() {
        "nes" if has_nes_magic => return Format::Nes,
        "d64" if is_d64 => return Format::D64,
        "dsk" | "do" | "po" if bytes.len() == DSK_SIZE => return Format::Dsk,
        "a26" => return Format::A26,
        "prg" if bytes.len() >= 2 && matches!(forced, None | Some(Platform::C64)) => {
            return Format::Prg
        }
        _ => {}
    }
    match hint {
        Some(Platform::A26) => Format::A26,
        Some(Platform::Apple2) if bytes.len() == DSK_SIZE => Format::Dsk,
        Some(Platform::C64) if is_d64 => Format::D64,
        Some(p) => Format::Flat(p),
        None => Format::Flat(Platform::Flat),
    }
}

/// Load every image in one corpus file. `forced` overrides platform
/// detection (`scan --platform`).
pub fn load_path(path: &Path, forced: Option<Platform>) -> Result<Vec<Image>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read failed: {e}"))?;
    Ok(load_bytes(path, &bytes, forced))
}

/// [`load_path`] on bytes already in memory (the path only supplies the
/// extension, platform hint and locator prefix).
pub fn load_bytes(path: &Path, bytes: &[u8], forced: Option<Platform>) -> Vec<Image> {
    let p = path.display().to_string();
    match detect(path, bytes, forced) {
        Format::Dsk => apple::load(&p, bytes),
        Format::D64 => c64::load_d64(&p, bytes),
        Format::A26 => a26::load(&p, bytes),
        Format::Nes => nes::load(&p, bytes),
        Format::Prg => c64::load_prg(&p, bytes),
        Format::Flat(platform) => {
            vec![Image::new(p, platform, 0, bytes.to_vec(), None, None)]
        }
    }
}

/// Re-resolve a locator produced by [`load_path`]. `forced` must be
/// the platform the image was originally loaded with (it is stored in
/// `files.platform`), since it can change how a container splits.
pub fn load_locator(locator: &str, forced: Option<Platform>) -> Result<Image, String> {
    let mut candidates: Vec<&str> = vec![locator];
    if let Some((prefix, _)) = locator.rsplit_once('#') {
        candidates.push(prefix);
    }
    let mut last_err = String::new();
    for cand in candidates {
        if !Path::new(cand).is_file() {
            continue;
        }
        match load_path(Path::new(cand), forced) {
            Ok(imgs) => {
                if let Some(img) = imgs.into_iter().find(|i| i.locator == locator) {
                    return Ok(img);
                }
                last_err = format!("{locator}: no such member");
            }
            Err(e) => last_err = format!("{cand}: {e}"),
        }
    }
    if last_err.is_empty() {
        last_err = format!("{locator}: read failed: no such file");
    }
    Err(last_err)
}

/// Expand directories (recursively, sorted, known extensions only,
/// no symlink following) into files. Explicit files pass through.
pub fn expand_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                walk(&p, out);
            } else if ft.is_file() {
                let ext = p
                    .extension()
                    .map(|x| x.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if KNOWN_EXTS.contains(&ext.as_str()) {
                    out.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out);
        } else {
            out.push(p.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_file_is_one_image_with_plain_locator() {
        let imgs = load_bytes(Path::new("x/foo.bin"), &[1, 2, 3], None);
        assert_eq!(imgs.len(), 1);
        assert_eq!(imgs[0].locator, "x/foo.bin");
        assert_eq!(imgs[0].platform, Platform::Flat);
        assert_eq!(imgs[0].base, 0);
    }

    #[test]
    fn sha_covers_base_and_bytes() {
        let a = Image::new("a".into(), Platform::Flat, 0, vec![1, 2], None, None);
        let b = Image::new("b".into(), Platform::Flat, 0, vec![1, 2], None, None);
        let c = Image::new("c".into(), Platform::Flat, 0x100, vec![1, 2], None, None);
        assert_eq!(a.sha256, b.sha256);
        assert_ne!(a.sha256, c.sha256);
    }

    #[test]
    fn path_hint_uses_parent_dirs_only() {
        assert_eq!(platform_hint(Path::new("/r/Atari 2600/x.bin")), Some(Platform::A26));
        assert_eq!(platform_hint(Path::new("/r/c64/x.bin")), Some(Platform::C64));
        assert_eq!(platform_hint(Path::new("/r/misc/nes.bin")), None);
    }

    #[test]
    fn platform_parse_roundtrip() {
        for p in [Platform::Apple2, Platform::C64, Platform::A26, Platform::Nes, Platform::Flat] {
            assert_eq!(Platform::parse(p.name()), Some(p));
        }
        assert_eq!(Platform::parse("zx"), None);
    }
}
