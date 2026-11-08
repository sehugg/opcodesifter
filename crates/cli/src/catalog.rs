//! Catalog tagging (DESIGN-phase3.md §3): `catalog tag` derives tags for
//! every cluster from the database alone (no rescan) and writes them
//! with `source = auto:<pass>`, replacing all earlier `auto:*` rows so
//! the command is idempotent. `manual` tags are never touched.
//!
//! Passes: `spread` (platforms, file/title counts), `shape` (loop,
//! branchy, ends-rts, const-time), `hw` (regions from `sources.hw_mask`),
//! `path` (titles), and `probe` (canned function specs).

use crate::promote::{verify_spec, SpecVerdict};
use crate::query::{parse_spec, run_query, QuerySpec};
use opcodesifter_core::opcode::{opcode_for, CpuVariant};
use opcodesifter_core::platform::{mask_names, Machine};
use opcodesifter_store::{ClusterMember, SourceRow, Store, TagRow};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Starter probes shipped with the binary; `--probes DIR` adds more.
const STARTER_PROBES: &str = include_str!("../../../probes/starter.json");

/// A cluster mentioning more titles than this is generic code and gets
/// no `title:*` tags (they would just be noise).
const MAX_TITLE_TAGS: usize = 3;

/// Score of a probe tag whose realization passed `promote::verify_spec`
/// (exhaustive or dense check against the spec).
const PROBE_VERIFIED_SCORE: f64 = 1.0;

/// Probes constrain only the outputs they list, so any fragment that
/// computes the same value *and then does more* also matches. A
/// realization must be at most `max_len` bytes (probe field, default
/// [`DEFAULT_PROBE_MAX_LEN`]) to count: a short match is the routine
/// itself, a long one is usually that routine buried in other code.
const DEFAULT_PROBE_MAX_LEN: i64 = 12;

pub struct Probe {
    pub name: String,
    pub tag: String,
    pub spec: QuerySpec,
    pub max_len: i64,
}

#[derive(Debug, Default)]
pub struct TagReport {
    pub clusters: usize,
    pub tags_written: usize,
    /// (probe name, clusters tagged)
    pub probe_hits: Vec<(String, usize)>,
    /// (probe name, fragments that matched the test vectors but failed
    /// verification: false positives of the 16-vector filter)
    pub probe_refuted: Vec<(String, usize)>,
}

/// Parse a probe file: a JSON array of `{name, tag, spec}`.
pub fn parse_probes(text: &str) -> Result<Vec<Probe>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("probes: invalid JSON: {e}"))?;
    let arr = v.as_array().ok_or("probes: expected a JSON array")?;
    let mut out = Vec::new();
    for item in arr {
        let field = |k: &str| {
            item.get(k)
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("probe is missing string field \"{k}\""))
        };
        let name = field("name")?;
        let tag = field("tag")?;
        let spec = item.get("spec").ok_or_else(|| format!("probe {name}: missing \"spec\""))?;
        let spec = parse_spec(&spec.to_string()).map_err(|e| format!("probe {name}: {e}"))?;
        let max_len = item.get("max_len").and_then(|x| x.as_i64()).unwrap_or(DEFAULT_PROBE_MAX_LEN);
        out.push(Probe { name, tag, spec, max_len });
    }
    Ok(out)
}

/// Starter probes plus every `*.json` in `dir` (sorted by file name).
pub fn load_probes(dir: Option<&Path>) -> Result<Vec<Probe>, String> {
    let mut probes = parse_probes(STARTER_PROBES)?;
    if let Some(dir) = dir {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            probes.extend(parse_probes(&text).map_err(|e| format!("{}: {e}", f.display()))?);
        }
    }
    Ok(probes)
}

/// `Gorf (USA).a26#bank:1` -> `Gorf`: strip directories, the `#member`
/// suffix, the extension and parenthetical groups.
pub fn title_of(filename: &str) -> String {
    let base = filename.split('#').next().unwrap_or(filename);
    let base = base.rsplit('/').next().unwrap_or(base);
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    let mut out = String::new();
    let mut depth = 0;
    for c in stem.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = (depth - 1).max(0),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// Shape tags from one realization's (canonical) bytes.
pub fn shape_tags(variant: CpuVariant, m: &ClusterMember) -> Vec<&'static str> {
    let (mut branch, mut backward, mut call) = (false, false, false);
    let mut last = 0u8;
    let mut pc = 0;
    while pc < m.insns.len() {
        let op = opcode_for(variant, m.insns[pc]);
        last = m.insns[pc];
        if op.is_branch() {
            branch = true;
            // Offset byte is signed; negative = jumps backwards = loop.
            backward |= m.insns.get(pc + 1).is_some_and(|&b| b & 0x80 != 0);
        }
        call |= op.mnemonic == "JSR";
        pc += (op.len as usize).max(1);
    }
    let mut t = Vec::new();
    t.push(if backward {
        "shape:loop"
    } else if branch {
        "shape:branchy"
    } else {
        "shape:straight"
    });
    if opcode_for(variant, last).mnemonic == "RTS" {
        t.push("shape:ends-rts");
    }
    if call {
        t.push("shape:calls");
    }
    if m.cycles_min == m.cycles_max {
        t.push("shape:const-time");
    }
    t
}

/// Derive and store all tags. `probes` come from [`load_probes`].
pub fn run_tag(db_path: &Path, probes: &[Probe]) -> Result<TagReport, String> {
    let mut store = Store::open(db_path).map_err(|e| e.to_string())?;
    let variant = store
        .db_variant()
        .ok()
        .and_then(|v| CpuVariant::parse(&v))
        .unwrap_or_default();
    let mut rows: Vec<TagRow> = Vec::new();
    let mut push = |cluster_id: i64, tag: String, pass: &str, score: f64| {
        rows.push(TagRow { cluster_id, tag, source: format!("auto:{pass}"), score });
    };

    // Per-cluster aggregation of occurrence data.
    #[derive(Default)]
    struct Agg {
        platforms: BTreeSet<String>,
        files: BTreeSet<String>,
        titles: BTreeSet<String>,
        hw: BTreeSet<String>,
    }
    let mut aggs: BTreeMap<i64, Agg> = BTreeMap::new();
    let sources: Vec<SourceRow> = store.cluster_source_rows().map_err(|e| e.to_string())?;
    for s in &sources {
        let a = aggs.entry(s.cluster_id).or_default();
        a.platforms.insert(s.platform.clone());
        a.files.insert(s.filename.clone());
        a.titles.insert(title_of(&s.filename));
        if let Some(m) = Machine::parse(&s.platform) {
            for n in mask_names(m, s.hw_mask) {
                a.hw.insert(n);
            }
        }
    }
    drop(sources);

    let clusters = store.export_clusters().map_err(|e| e.to_string())?;
    let mut report = TagReport { clusters: clusters.len(), ..Default::default() };
    for c in &clusters {
        let id = c.cluster_id;
        // Members are ordered shortest/fastest first.
        if let Some(best) = c.members.first() {
            for t in shape_tags(variant, best) {
                push(id, t.to_string(), "shape", 1.0);
            }
        }
        let Some(a) = aggs.get(&id) else { continue };
        for p in &a.platforms {
            push(id, format!("platform:{p}"), "spread", 1.0);
        }
        if a.platforms.len() > 1 {
            push(id, "spread:multi-platform".into(), "spread", 1.0);
        }
        let spread = match a.titles.len() {
            0 | 1 => "single",
            2..=9 => "few",
            _ => "common",
        };
        push(id, format!("spread:{spread}"), "spread", 1.0);
        if a.hw.is_empty() {
            push(id, "hw:none".into(), "hw", 1.0);
        }
        for n in &a.hw {
            push(id, format!("hw:{n}"), "hw", 1.0);
        }
        if a.titles.len() <= MAX_TITLE_TAGS {
            for t in a.titles.iter().filter(|t| !t.is_empty()) {
                push(id, format!("title:{t}"), "path", 1.0);
            }
        }
    }

    for p in probes {
        // The vectors only filter (DESIGN.md §2); each short candidate is
        // checked against the spec and a cluster is tagged iff one of its
        // realizations holds up.
        let hits = run_query(&store, &p.spec, None)?;
        let mut ids: BTreeSet<i64> = BTreeSet::new();
        let mut refuted = 0;
        for h in hits.iter().filter(|h| h.len <= p.max_len) {
            if ids.contains(&h.cluster_id) {
                continue;
            }
            match verify_spec(&h.insns, variant, &p.spec) {
                SpecVerdict::Verified(_) => {
                    ids.insert(h.cluster_id);
                }
                SpecVerdict::Refuted(_) => refuted += 1,
            }
        }
        for id in &ids {
            push(*id, p.tag.clone(), "probe", PROBE_VERIFIED_SCORE);
        }
        report.probe_hits.push((p.name.clone(), ids.len()));
        report.probe_refuted.push((p.name.clone(), refuted));
    }

    report.tags_written = store.replace_auto_tags(&rows).map_err(|e| e.to_string())?;
    Ok(report)
}

/// Human-readable lines for the clusters carrying `tag`: id, best
/// realization (disassembly), its original location, and all tags.
pub fn list_by_tag(db_path: &Path, tag: &str, limit: Option<usize>) -> Result<Vec<String>, String> {
    let store = Store::open(db_path).map_err(|e| e.to_string())?;
    let variant = store
        .db_variant()
        .ok()
        .and_then(|v| CpuVariant::parse(&v))
        .unwrap_or_default();
    let wanted: BTreeSet<i64> =
        store.clusters_with_tag(tag).map_err(|e| e.to_string())?.into_iter().collect();
    let mut out = Vec::new();
    for c in store.export_clusters().map_err(|e| e.to_string())? {
        if !wanted.contains(&c.cluster_id) {
            continue;
        }
        let Some(best) = c.members.first() else { continue };
        let asm = opcodesifter_core::opcode::disassemble_fragment_for(variant, &best.insns)
            .join("; ");
        let at = match store.exemplar_for(best.fragid).map_err(|e| e.to_string())? {
            Some(e) => format!("{} @${:04X}", e.filename, e.orig_addr),
            None => "?".to_string(),
        };
        let tags: Vec<String> = store
            .tags_for(c.cluster_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|t| t.tag)
            .collect();
        out.push(format!("cluster {}: {asm}\n  at {at}\n  tags: {}", c.cluster_id, tags.join(" ")));
        if limit.is_some_and(|n| out.len() >= n) {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(insns: &[u8], c: (i64, i64)) -> ClusterMember {
        ClusterMember {
            fragid: 1,
            insns: insns.to_vec(),
            len: insns.len() as i64,
            cycles_min: c.0,
            cycles_max: c.1,
            n_inputs: 0,
            freq: 1,
        }
    }

    #[test]
    fn titles_strip_dirs_members_ext_and_parens() {
        assert_eq!(title_of("/r/unzipped/Gorf (USA).a26#bank:1"), "Gorf");
        assert_eq!(title_of("x/Pitfall! (1982) (Activision) [!].bin"), "Pitfall!");
        assert_eq!(title_of("d/GAME.DSK#dos:3"), "GAME");
    }

    #[test]
    fn shape_loop_vs_branchy_vs_straight() {
        let n = CpuVariant::Nmos;
        // DEX; BNE -3 ; RTS
        let l = shape_tags(n, &member(&[0xca, 0xd0, 0xfd, 0x60], (4, 4)));
        assert_eq!(l, ["shape:loop", "shape:ends-rts", "shape:const-time"]);
        // BEQ +1; INX
        let b = shape_tags(n, &member(&[0xf0, 0x01, 0xe8], (3, 4)));
        assert_eq!(b, ["shape:branchy"]);
        // LDA #1; JSR $0200
        let s = shape_tags(n, &member(&[0xa9, 1, 0x20, 0, 2], (8, 8)));
        assert_eq!(s, ["shape:straight", "shape:calls", "shape:const-time"]);
    }

    /// End to end: scan a C64 PRG, tag it, check derived + probe tags,
    /// idempotence, and that `manual` tags survive a retag.
    #[test]
    fn tag_end_to_end_is_idempotent_and_keeps_manual_tags() {
        use crate::scan::{scan_files, ScanOptions};
        let dir = std::env::temp_dir().join(format!("opcodesifter-catalog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prg = dir.join("Demo (PD).prg");
        let db = dir.join("cat.db");
        let _ = std::fs::remove_file(&db);
        // $C000: ASL; STA $55; ASL; ASL; CLC; ADC $55 (A*10); STA $D020; RTS
        std::fs::write(&prg, [0x00, 0xc0, 0x0a, 0x85, 0x55, 0x0a, 0x0a, 0x18, 0x65, 0x55, 0x8d, 0x20, 0xd0, 0x60])
            .unwrap();
        let o = ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![prg.clone()],
            verbose: false,
            jobs: 2,
            min_len: 2,
            max_len: 32,
            variant: CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        };
        scan_files(&o).unwrap();

        let probes = load_probes(None).unwrap();
        let first = run_tag(&db, &probes).unwrap();
        assert_eq!(first.probe_refuted.iter().map(|(_, n)| n).sum::<usize>(), 0);
        let mut store = Store::open(&db).unwrap();
        let mul10 = store.clusters_with_tag("algo:mul10").unwrap();
        assert!(!mul10.is_empty(), "mul10 probe should hit {:?}", first.probe_hits);
        assert!(!store.clusters_with_tag("hw:vic:w").unwrap().is_empty());
        assert!(!store.clusters_with_tag("platform:c64").unwrap().is_empty());
        assert!(!store.clusters_with_tag("title:Demo").unwrap().is_empty());

        // A manual tag must survive; a second run must not duplicate rows.
        let manual = TagRow { cluster_id: mul10[0], tag: "keep".into(), source: "manual".into(), score: 1.0 };
        store.replace_auto_tags(&[manual.clone()]).unwrap();
        drop(store);
        let again = run_tag(&db, &probes).unwrap();
        assert_eq!(again.tags_written, first.tags_written);
        let store = Store::open(&db).unwrap();
        assert!(store.tags_for(mul10[0]).unwrap().contains(&manual));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Hand-assembled positive case for every starter probe: (tag, code).
    /// Operands use the canonical zero-page numbering ($20, $21, ...).
    const PROBE_CASES: &[(&str, &[u8])] = &[
        // EOR #$FF; CLC; ADC #1
        ("algo:neg8", &[0x49, 0xff, 0x18, 0x69, 0x01]),
        // ORA #0 (set N); BPL +5; EOR #$FF; CLC; ADC #1
        ("algo:abs8", &[0x09, 0x00, 0x10, 0x05, 0x49, 0xff, 0x18, 0x69, 0x01]),
        // 4x (ASL A; ADC #0): rotate left 4
        ("algo:nibble-swap", &[0x0a, 0x69, 0, 0x0a, 0x69, 0, 0x0a, 0x69, 0, 0x0a, 0x69, 0]),
        // ASL; STA $20; ASL; ASL; CLC; ADC $20
        ("algo:mul10", &[0x0a, 0x85, 0x20, 0x0a, 0x0a, 0x18, 0x65, 0x20]),
        // STA $20; ASL; CLC; ADC $20
        ("algo:mul3", &[0x85, 0x20, 0x0a, 0x18, 0x65, 0x20]),
        // AND #$0F; CMP #$0A; BCC +2; ADC #6; ADC #$30
        ("algo:hex-to-ascii", &[0x29, 0x0f, 0xc9, 0x0a, 0x90, 0x02, 0x69, 0x06, 0x69, 0x30]),
        // STA $20; LDX #8; LDA #0; loop: LSR $20; ADC #0; DEX; BNE loop
        ("algo:popcount", &[0x85, 0x20, 0xa2, 0x08, 0xa9, 0x00, 0x46, 0x20, 0x69, 0x00, 0xca, 0xd0, 0xf9]),
        // CMP $20; BCC +2; LDA $20
        ("algo:min8", &[0xc5, 0x20, 0x90, 0x02, 0xa5, 0x20]),
        // CMP $20; BCS +2; LDA $20
        ("algo:max8", &[0xc5, 0x20, 0xb0, 0x02, 0xa5, 0x20]),
        // INC $20; BNE +2; INC $21
        ("algo:inc16", &[0xe6, 0x20, 0xd0, 0x02, 0xe6, 0x21]),
        // LDA $20; BNE +2; DEC $21; DEC $20
        ("algo:dec16", &[0xa5, 0x20, 0xd0, 0x02, 0xc6, 0x21, 0xc6, 0x20]),
        // STA $20; STX $21; LDA #0; LDY #8; loop: LSR $21; BCC +3; CLC; ADC $20;
        // ASL $20; DEY; BNE loop   (shift-and-add, A = A*X mod 256)
        ("algo:mul8", &[0x85, 0x20, 0x86, 0x21, 0xa9, 0x00, 0xa0, 0x08, 0x46, 0x21, 0x90, 0x03,
                        0x18, 0x65, 0x20, 0x06, 0x20, 0x88, 0xd0, 0xf4]),
        // CLC; LDA $20; ADC $21; STA $20; LDA $22; ADC $23; STA $22
        ("algo:add16", &[0x18, 0xa5, 0x20, 0x65, 0x21, 0x85, 0x20, 0xa5, 0x22, 0x65, 0x23, 0x85, 0x22]),
        // SEC; LDA $20; SBC $21; STA $20; LDA $22; SBC $23; STA $22
        ("algo:sub16", &[0x38, 0xa5, 0x20, 0xe5, 0x21, 0x85, 0x20, 0xa5, 0x22, 0xe5, 0x23, 0x85, 0x22]),
        // LDA $20; CMP $21; LDA $22; SBC $23   (C = a >= b)
        ("algo:cmp16", &[0xa5, 0x20, 0xc5, 0x21, 0xa5, 0x22, 0xe5, 0x23]),
        // SEC; LDA #0; SBC $20; STA $20; LDA #0; SBC $21; STA $21
        ("algo:neg16", &[0x38, 0xa9, 0x00, 0xe5, 0x20, 0x85, 0x20, 0xa9, 0x00, 0xe5, 0x21, 0x85, 0x21]),
        // STA $20; LDA #0; LDX #8; loop: ASL $20; ROR A; DEX; BNE loop
        ("algo:bit-reverse", &[0x85, 0x20, 0xa9, 0x00, 0xa2, 0x08, 0x06, 0x20, 0x6a, 0xca, 0xd0, 0xfa]),
        // SED; CLC; ADC $20; CLD
        ("algo:bcd-add", &[0xf8, 0x18, 0x65, 0x20, 0xd8]),
        // LDA $20; LSR A; BCC +2; EOR #$B8; STA $20
        ("algo:lfsr8", &[0xa5, 0x20, 0x4a, 0x90, 0x02, 0x49, 0xb8, 0x85, 0x20]),
        // LDA $20; ASL A; BCC +2; EOR #$1D; STA $20
        ("algo:lfsr8", &[0xa5, 0x20, 0x0a, 0x90, 0x02, 0x49, 0x1d, 0x85, 0x20]),
        // STA $20; STA $21; LDA #0; STA $22; (ASL $20; ROL $22) x2; CLC; LDA $20;
        // ADC $21; STA $20; LDA $22; ADC #0; STA $22; (ASL $20; ROL $22) x3   (y*5*8)
        ("algo:row40", &[0x85, 0x20, 0x85, 0x21, 0xa9, 0x00, 0x85, 0x22,
                         0x06, 0x20, 0x26, 0x22, 0x06, 0x20, 0x26, 0x22,
                         0x18, 0xa5, 0x20, 0x65, 0x21, 0x85, 0x20, 0xa5, 0x22, 0x69, 0x00, 0x85, 0x22,
                         0x06, 0x20, 0x26, 0x22, 0x06, 0x20, 0x26, 0x22, 0x06, 0x20, 0x26, 0x22]),
    ];

    /// Every starter probe finds its hand-assembled routine, with a
    /// verified (score 1.0) tag, and every probe has a case.
    #[test]
    fn every_starter_probe_has_a_verified_positive_case() {
        use crate::scan::{scan_files, ScanOptions};
        let dir = std::env::temp_dir().join(format!("opcodesifter-probes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let probes = load_probes(None).unwrap();
        for p in &probes {
            assert!(PROBE_CASES.iter().any(|(t, _)| *t == p.tag), "no positive case for {}", p.name);
        }
        for (i, (tag, code)) in PROBE_CASES.iter().enumerate() {
            let prg = dir.join(format!("case{i}.prg"));
            let db = dir.join(format!("case{i}.db"));
            let _ = std::fs::remove_file(&db);
            let mut bytes = vec![0x00, 0xc0];
            bytes.extend_from_slice(code);
            bytes.push(0x60); // RTS: a branch past the last insn lands on it
            std::fs::write(&prg, bytes).unwrap();
            let o = ScanOptions {
                db: db.clone(), create: true, files: vec![prg], verbose: false, jobs: 2,
                min_len: 2, max_len: 48, variant: CpuVariant::Nmos, decode_first: false, platform: None,
            };
            scan_files(&o).unwrap();
            run_tag(&db, &probes).unwrap();
            let store = Store::open(&db).unwrap();
            let ids = store.clusters_with_tag(tag).unwrap();
            assert!(!ids.is_empty(), "{tag}: case {i} was not tagged");
            let verified = ids.iter().any(|id| {
                store.tags_for(*id).unwrap().iter().any(|t| t.tag == *tag && t.score == PROBE_VERIFIED_SCORE)
            });
            assert!(verified, "{tag}: case {i} tagged without a verified score");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fragment that equals `A*10` except where the result is `$0A`
    /// (inputs 1 and 129) passes the 16 vectors, but the exhaustive
    /// check refutes it.
    #[test]
    fn verify_spec_refutes_a_near_miss() {
        let spec = parse_spec(r#"{"inputs":{"A":"reg"},"outputs":{"A":"A*10"}}"#).unwrap();
        let mul10 = [0x0a, 0x85, 0x20, 0x0a, 0x0a, 0x18, 0x65, 0x20];
        assert_eq!(
            verify_spec(&mul10, CpuVariant::Nmos, &spec),
            SpecVerdict::Verified("exhaustive:256".into())
        );
        // ...; CMP #$0A; BNE +2; LDA #0
        let mut bad = mul10.to_vec();
        bad.extend_from_slice(&[0xc9, 0x0a, 0xd0, 0x02, 0xa9, 0x00]);
        match verify_spec(&bad, CpuVariant::Nmos, &spec) {
            SpecVerdict::Refuted(why) => assert!(why.contains("A=0x01"), "{why}"),
            v => panic!("expected refutation, got {v:?}"),
        }
    }

    #[test]
    fn starter_probes_parse() {
        let p = load_probes(None).unwrap();
        assert!(p.len() >= 10);
        assert!(p.iter().all(|p| p.tag.starts_with("algo:")));
    }

    #[test]
    fn probe_max_len_defaults_and_overrides() {
        let spec = r#""spec":{"inputs":{"A":"reg"},"outputs":{"A":"A"}}"#;
        let p = parse_probes(&format!(r#"[{{"name":"a","tag":"t",{spec}}},{{"name":"b","tag":"t","max_len":5,{spec}}}]"#))
            .unwrap();
        assert_eq!((p[0].max_len, p[1].max_len), (DEFAULT_PROBE_MAX_LEN, 5));
    }

    #[test]
    fn bad_probe_reports_its_name() {
        let e = parse_probes(r#"[{"name":"x","tag":"t","spec":{"outputs":{"A":"B"}}}]"#)
            .err()
            .unwrap();
        assert!(e.contains("probe x"), "{e}");
    }
}
