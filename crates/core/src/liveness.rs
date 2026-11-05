//! Liveness-aware contexts (DESIGN-phase2.md §2): which of a
//! fragment's outputs are observed by the code following a site.
//!
//! For an occurrence at `(file, offset)` of fragment `F`, the
//! live-out set is computed by forward definite-assignment
//! analysis over a bounded window of the bytes after the
//! fragment: a symbol is live if it is read on some path before
//! being definitely written on every path. Control that leaves
//! the visible stream (absolute/indirect `JMP`, `JSR`, `RTS`,
//! `RTI`, `BRK`), uncovered paths (branch target outside the
//! window), illegal opcodes, and window exhaustion all mark the
//! result `truncated` — a *lower bound*, never a claim of
//! deadness the consumer may rely on.
//!
//! Results are recorded per occurrence in the store's
//! `contexts` table (a fragment's live-out depends on its
//! site, not just its bytes).

use crate::canon::canonicalize_for;
use crate::fingerprint::Symbol;
use crate::opcode::{
    mem_access, opcode_for, reg_use_def, AddrMode, BIT_A, BIT_C, BIT_N, BIT_SP, BIT_V, BIT_X, BIT_Y,
    BIT_Z, CpuVariant, MemRef,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Forward-analysis window after the fragment, in bytes.
/// Tuning: fewer truncations at bigger windows, more analysis
/// cost per site — 64 covers the bulk of straight-line
/// followers in practice (DESIGN-phase2.md §6).
pub const LIVENESS_WINDOW: usize = 64;

/// A data-dependent class of addresses that may be live
/// (e.g. a zp,X read after the fragment).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LiveClass {
    /// Any zero-page byte.
    Zp,
    /// Any absolute address (indirect target).
    Abs,
    /// All addresses of one canonical indexed page.
    Indexed(u8),
}

impl LiveClass {
    /// Compact tag for the store (`"zp"`, `"abs"`, `"n03"`).
    pub fn tag(self) -> String {
        match self {
            LiveClass::Zp => "zp".to_string(),
            LiveClass::Abs => "abs".to_string(),
            LiveClass::Indexed(p) => format!("n{p:02x}"),
        }
    }

    pub fn from_tag(tag: &str) -> Option<LiveClass> {
        match tag {
            "zp" => Some(LiveClass::Zp),
            "abs" => Some(LiveClass::Abs),
            _ => tag
                .strip_prefix('n')
                .filter(|h| h.len() == 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .map(LiveClass::Indexed),
        }
    }

    /// Whether this class covers the concrete symbol `sym`
    /// (a requested live-out is satisfied by a live class).
    pub fn covers(self, sym: Symbol) -> bool {
        match (self, sym) {
            (LiveClass::Zp, Symbol::Zp(_)) => true,
            (LiveClass::Abs, Symbol::Abs(_)) => true,
            (LiveClass::Indexed(p), Symbol::IndexedAbs(q, _)) => p == q,
            _ => false,
        }
    }
}

/// Live-out of one occurrence: concrete canonical symbols,
/// data-dependent classes, and whether the analysis ran out of
/// view (`truncated = true` ⇒ lower bound only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveOut {
    pub syms: BTreeSet<Symbol>,
    pub classes: BTreeSet<LiveClass>,
    pub truncated: bool,
}

/// Writes to memory, tracked in *original* address space so the
/// fragment and the following code share one space. Used both
/// as the fragment's candidate output set and as the per-path
/// "definitely written" state (merged by intersection — a
/// must-analysis: a class or exact write survives a merge only
/// if it happens on every incoming path).
#[derive(Clone, Debug, Default)]
struct WrittenMem {
    zp: BTreeSet<u8>,
    abs: BTreeSet<u16>,
    zp_class: bool,
    abs_class: bool,
    /// Original indexed bases written (`abs,X/Y` operand);
    /// each covers the 256-byte range starting at the base.
    indexed: BTreeSet<u16>,
}

impl WrittenMem {
    fn intersect(a: &WrittenMem, b: &WrittenMem) -> WrittenMem {
        WrittenMem {
            zp: a.zp.intersection(&b.zp).copied().collect(),
            abs: a.abs.intersection(&b.abs).copied().collect(),
            zp_class: a.zp_class && b.zp_class,
            abs_class: a.abs_class && b.abs_class,
            indexed: a.indexed.intersection(&b.indexed).copied().collect(),
        }
    }

    fn same(&self, other: &WrittenMem) -> bool {
        self.zp == other.zp
            && self.abs == other.abs
            && self.zp_class == other.zp_class
            && self.abs_class == other.abs_class
            && self.indexed == other.indexed
    }

    fn apply_write(&mut self, r: MemRef) {
        match r {
            MemRef::Exact(a) => {
                if a < 0x100 {
                    self.zp.insert(a as u8);
                } else {
                    self.abs.insert(a);
                }
            }
            MemRef::AnyZp => self.zp_class = true,
            MemRef::Page(base) => {
                self.indexed.insert(base);
            }
            MemRef::AnyAbs => self.abs_class = true,
        }
    }

    /// Whether the candidate set may have written the original
    /// address `a`.
    fn covers(&self, a: u16) -> bool {
        if a < 0x100 {
            self.zp.contains(&(a as u8)) || self.zp_class
        } else {
            self.abs.contains(&a)
                || self.abs_class
                || self.indexed.iter().any(|&b| a >= b && a < b + 256)
        }
    }

    /// Whether the candidate set may have written any absolute
    /// address (indirect-target reads).
    fn any_abs(&self) -> bool {
        !self.abs.is_empty() || !self.indexed.is_empty() || self.abs_class
    }
}

/// Mapped indexed bases: entries in the canon map whose canon
/// address is page-aligned at or above `$0300` (true for every
/// `AbsoluteX/Y` base the canonicalizer records).
fn is_indexed_canon(cb: u16) -> bool {
    cb >= 0x0300 && cb % 256 == 0
}

/// Canonical ranges of all indexed writes whose original
/// range overlaps `[base, base + 256)`, as `(canon_base, page)`
/// pairs.
fn canon_indexed_overlapping(base: u16, map: &[(u16, u16)]) -> Vec<(u16, u8)> {
    map.iter()
        .filter(|(b, cb)| {
            *b >= 0x100
                && is_indexed_canon(*cb)
                && *b < base + 256
                && base < *b + 256
        })
        .map(|(_, cb)| (*cb, (cb >> 8) as u8))
        .collect()
}

/// Map an original address back to a canonical symbol the
/// fragment could have written. `None` if the fragment never
/// touched this address (or its class) — the value there is
/// not a fragment output and cannot be live.
fn canon_symbol(a: u16, map: &[(u16, u16)], cand: &WrittenMem) -> Option<Symbol> {
    if !cand.covers(a) {
        return None;
    }
    if let Some(&c) = map.iter().find(|(k, _)| *k == a).map(|(_, v)| v) {
        return Some(Symbol::of_address(c));
    }
    // Indexed-base arithmetic: the fragment's indexed write
    // with base `b` rewrites to a page-aligned canonical base;
    // the original address at the same in-range offset maps to
    // `canon_base + (a - b)`.
    if a >= 0x100 {
        for (b, cb) in map {
            if *b >= 0x100 && is_indexed_canon(*cb) && a >= *b && a < *b + 256 {
                return Some(Symbol::of_address(cb + (a - b)));
            }
        }
    }
    None
}

/// Record a read of `r` (original space) into `live` if it may
/// observe a fragment output and was not definitely written by
/// preceding following-code on all paths.
fn note_read(r: MemRef, state: &WrittenMem, cand: &WrittenMem, map: &[(u16, u16)], live: &mut LiveOut) {
    match r {
        MemRef::Exact(a) => {
            // An exact write kills the read; class writes never
            // definitely cover an exact address.
            if a < 0x100 {
                if state.zp.contains(&(a as u8)) {
                    return;
                }
            } else if state.abs.contains(&a) {
                return;
            }
            if let Some(sym) = canon_symbol(a, map, cand) {
                live.syms.insert(sym);
            } else if a < 0x100 {
                if cand.zp_class {
                    live.classes.insert(LiveClass::Zp);
                }
            } else if cand.abs_class {
                live.classes.insert(LiveClass::Abs);
            }
        }
        MemRef::AnyZp => {
            if !cand.zp.is_empty() || cand.zp_class {
                live.classes.insert(LiveClass::Zp);
            }
        }
        MemRef::Page(base) => {
            let overlap = cand.indexed.iter().any(|&b| b < base + 256 && base < b + 256)
                || cand.abs_class
                || cand.abs.iter().any(|&a| a >= base && a < base + 256);
            if overlap {
                let pages = canon_indexed_overlapping(base, map);
                if pages.is_empty() {
                    // No mapped indexed base overlaps: the only
                    // candidates are exact absolute writes.
                    for a in cand
                        .abs
                        .iter()
                        .filter(|a| **a >= base && **a < base + 256)
                    {
                        if let Some(&c) = map.iter().find(|(k, _)| k == a).map(|(_, v)| v) {
                            live.syms.insert(Symbol::of_address(c));
                        }
                    }
                } else {
                    for (_, p) in pages {
                        live.classes.insert(LiveClass::Indexed(p));
                    }
                }
            }
        }
        MemRef::AnyAbs => {
            if cand.any_abs() {
                live.classes.insert(LiveClass::Abs);
            }
        }
    }
}

/// Mark every candidate output live (control-exit barrier:
/// values may be observed by code we cannot see).
fn mark_all_candidates(live: &mut LiveOut, cand: &WrittenMem, map: &[(u16, u16)]) {
    for sym in [Symbol::A, Symbol::X, Symbol::Y, Symbol::C, Symbol::Z, Symbol::N, Symbol::V] {
        live.syms.insert(sym);
    }
    for a in &cand.zp {
        if let Some(&c) = map.iter().find(|(k, _)| k == &(*a as u16)).map(|(_, v)| v) {
            live.syms.insert(Symbol::of_address(c));
        }
    }
    for a in &cand.abs {
        if let Some(&c) = map.iter().find(|(k, _)| k == a).map(|(_, v)| v) {
            live.syms.insert(Symbol::of_address(c));
        }
    }
    if !cand.zp.is_empty() || cand.zp_class {
        live.classes.insert(LiveClass::Zp);
    }
    if cand.any_abs() {
        live.classes.insert(LiveClass::Abs);
    }
    for b in &cand.indexed {
        for (_, p) in canon_indexed_overlapping(*b, map) {
            live.classes.insert(LiveClass::Indexed(p));
        }
    }
}

/// The fragment's static candidate output set in original
/// address space: everything it may have written.
fn fragment_candidates(variant: CpuVariant, frag: &[u8]) -> WrittenMem {
    let mut cand = WrittenMem::default();
    let mut i = 0usize;
    while i < frag.len() {
        let op = opcode_for(variant, frag[i]);
        let len = op.len as usize;
        if len == 0 || i + len > frag.len() {
            break;
        }
        for w in &mem_access(op, &frag[i..i + len]).writes {
            cand.apply_write(*w);
        }
        i += len;
    }
    cand
}

fn bit_symbol(bit: u8) -> Option<Symbol> {
    match bit {
        BIT_A => Some(Symbol::A),
        BIT_X => Some(Symbol::X),
        BIT_Y => Some(Symbol::Y),
        BIT_C => Some(Symbol::C),
        BIT_Z => Some(Symbol::Z),
        BIT_N => Some(Symbol::N),
        BIT_V => Some(Symbol::V),
        _ => None, // SP is not a fingerprint symbol
    }
}

/// Compute the live-out set of `frag` (original bytes, as
/// found in the corpus) given the `following` bytes that come
/// after it in the file. Only the first [`LIVENESS_WINDOW`]
/// following bytes are analyzed.
pub fn live_out(variant: CpuVariant, frag: &[u8], following: &[u8]) -> LiveOut {
    // Canonicalize a copy to recover the orig->canon address
    // map used for reporting symbols.
    let mut canon = frag.to_vec();
    let map: Vec<(u16, u16)> = match canonicalize_for(variant, &mut canon) {
        Ok(res) => res.map,
        Err(_) => Vec::new(),
    };
    let cand = fragment_candidates(variant, frag);

    let mut live = LiveOut::default();
    if following.is_empty() {
        return live;
    }
    // Per-offset (regs-written, mem-written) in-state.
    type State = (u8, WrittenMem);
    let mut states: BTreeMap<usize, State> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    states.insert(0, (0, WrittenMem::default()));
    queue.push_back(0);

    while let Some(off) = queue.pop_front() {
        let Some((regs, mem)) = states.get(&off).cloned() else {
            continue;
        };
        if off >= following.len() {
            continue;
        }
        let op = opcode_for(variant, following[off]);
        let len = op.len as usize;
        if !op.legal || len == 0 || off + len > following.len() {
            live.truncated = true;
            continue;
        }
        // Reads (before writes: RMW form).
        let ud = reg_use_def(op);
        let mut bits = ud.reads & !BIT_SP;
        while bits != 0 {
            let bit = bits & bits.wrapping_neg();
            bits &= bits - 1;
            if regs & bit == 0 {
                if let Some(sym) = bit_symbol(bit) {
                    live.syms.insert(sym);
                }
            }
        }
        let access = mem_access(op, &following[off..off + len]);
        for r in &access.reads {
            note_read(*r, &mem, &cand, &map, &mut live);
        }
        // Writes update the definitely-written state.
        let regs = regs | ud.writes;
        let mut mem = mem;
        for w in &access.writes {
            mem.apply_write(*w);
        }
        // Successor offsets by control-flow shape.
        let mut succ: Vec<usize> = Vec::new();
        let is_exit = matches!(op.mnemonic, "JMP" | "JSR" | "RTS" | "RTI" | "BRK");
        if is_exit {
            live.truncated = true;
            mark_all_candidates(&mut live, &cand, &map);
        } else if op.mode == AddrMode::Branch || op.mode == AddrMode::ZeroPageBitBranch {
            let rel = following[off + 1] as i8 as isize;
            let fall = off + len;
            let taken = (off as isize + len as isize + rel) as usize;
            if op.mnemonic == "BRA" {
                succ.push(taken);
            } else {
                succ.push(fall);
                succ.push(taken);
            }
        } else {
            succ.push(off + len);
        }
        for s in succ {
            if s > following.len() {
                // Branch target beyond the available bytes:
                // a path we cannot cover.
                live.truncated = true;
                continue;
            }
            if s == following.len() {
                continue; // falls off the analyzed code
            }
            if s >= LIVENESS_WINDOW {
                live.truncated = true;
                continue;
            }
            match states.get(&s) {
                None => {
                    states.insert(s, (regs, mem.clone()));
                    queue.push_back(s);
                }
                Some(existing) => {
                    let merged = (existing.0 & regs, WrittenMem::intersect(&existing.1, &mem));
                    if merged.0 != existing.0 || !merged.1.same(&existing.1) {
                        states.insert(s, merged);
                        if !queue.contains(&s) {
                            queue.push_back(s);
                        }
                    }
                }
            }
        }
    }
    live
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::CpuVariant;

    fn lo(frag: &[u8], following: &[u8]) -> LiveOut {
        live_out(CpuVariant::Nmos, frag, following)
    }

    #[test]
    fn empty_followers_means_nothing_live() {
        let out = lo(&[0xa9, 0x42], &[]);
        assert!(out.syms.is_empty() && out.classes.is_empty() && !out.truncated);
    }

    #[test]
    fn following_read_of_written_output_is_live() {
        // Fragment writes $20; following code reads it.
        let out = lo(&[0xa9, 0x42, 0x85, 0x20], &[0xa5, 0x20]);
        assert!(out.syms.contains(&Symbol::Zp(0x20)), "{:?}", out);
        assert!(!out.truncated);
    }

    #[test]
    fn following_overwrite_before_read_is_dead() {
        // Fragment writes $20; following code writes $20 then
        // reads it — the fragment's byte is never observed.
        let out = lo(&[0xa9, 0x42, 0x85, 0x20], &[0xa9, 0x00, 0x85, 0x20, 0xa5, 0x20]);
        assert!(!out.syms.contains(&Symbol::Zp(0x20)), "{:?}", out);
        assert!(!out.truncated);
    }

    #[test]
    fn registers_and_flags_read_by_followers_are_live() {
        // Fragment sets A; following compares it — CMP reads A.
        // (Its flag writes make the fragment's flags dead here.)
        let out = lo(&[0xa9, 0x42], &[0xc9, 0x00, 0xf0, 0x00]);
        assert!(out.syms.contains(&Symbol::A), "{:?}", out);
        assert!(!out.syms.contains(&Symbol::Z), "{:?}", out);
        // A branch first: BEQ observes the fragment's Z.
        let out = lo(&[0xa9, 0x42], &[0xf0, 0x00, 0xc9, 0x00]);
        assert!(out.syms.contains(&Symbol::Z), "{:?}", out);
    }

    #[test]
    fn control_exit_marks_truncated() {
        let out = lo(&[0xa9, 0x42], &[0x60]); // RTS
        assert!(out.truncated, "{:?}", out);
        // Values are all possibly live after a return.
        assert!(out.syms.contains(&Symbol::A), "{:?}", out);
    }

    #[test]
    fn branch_targets_within_window_are_walked() {
        // LDA $20 is on the not-taken path (taken path skips
        // it) — still live on the fall-through path.
        let frag = [0xa9, 0x42, 0x85, 0x20];
        let following = [0xd0, 0x02, 0xa5, 0x20, 0xea, 0xea, 0xa5, 0x24];
        let out = lo(&frag, &following);
        assert!(out.syms.contains(&Symbol::Zp(0x20)), "{:?}", out);
        assert!(!out.truncated);
    }

    #[test]
    fn indexed_read_marks_page_class() {
        // Fragment writes indexed page; following reads it
        // indexed too.
        let frag = [0x9d, 0x00, 0x40]; // STA $4000,X
        let following = [0xbd, 0x00, 0x40]; // LDA $4000,X
        let out = lo(&frag, &following);
        assert!(out.classes.contains(&LiveClass::Indexed(0x03)), "{:?}", out);
        assert!(!out.truncated);
    }

    #[test]
    fn window_exhaustion_truncates() {
        let mut following = vec![0xea]; // NOPs for the whole window
        following.resize(LIVENESS_WINDOW + 10, 0xea);
        let out = lo(&[0xa9, 0x42], &following);
        assert!(out.truncated, "{:?}", out);
    }
}
