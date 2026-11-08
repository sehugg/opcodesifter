//! Liveness post-pass (DESIGN-phase2.md §2.9 L4): fills the
//! `contexts` table for every stored occurrence.
//!
//! The pass rereads each corpus image exactly once (through the
//! `sources` provenance; `files.filename` is a loader locator, so
//! container members resolve too), computes the live-out set of every
//! occurrence via [`opcodesifter_core::liveness::live_out`],
//! and writes one row per occurrence. It is idempotent —
//! rerunning replaces rows (`INSERT OR REPLACE`).
//!
//! `sources` stores file-level provenance only (no offsets), so
//! occurrences are recovered by re-canonicalizing candidate
//! windows of the file (same validate → canonicalize pipeline
//! as the scanner) and keeping those whose canonical form
//! equals the stored fragment bytes. This recovers exactly
//! the occurrences the scanner found, at the cost of redoing
//! that canonicalization work in this pass.
//!
//! Corpus files that cannot be read are reported, not fatal:
//! their occurrences are skipped and tallied.

use opcodesifter_core::canon::canonicalize_for;
use opcodesifter_core::liveness::live_out;
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_core::validate::validate_fragment_for;
use opcodesifter_store::{ContextRecord, Store};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::Path;

pub struct LivenessReport {
    /// Occurrences computed.
    pub computed: usize,
    /// Of those, how many ended `truncated` (lower bound only).
    pub truncated: usize,
    /// Per-file errors (unreadable corpus files).
    pub file_errors: Vec<String>,
}

pub fn run_liveness(db_path: &Path, jobs: Option<usize>) -> Result<LivenessReport, String> {
    let mut store = Store::open(db_path).map_err(|e| e.to_string())?;
    let variant = store
        .db_variant()
        .ok()
        .and_then(|v| CpuVariant::parse(&v))
        .unwrap_or_default();
    let rows = store.all_sources().map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok(LivenessReport { computed: 0, truncated: 0, file_errors: Vec::new() });
    }
    // Group fragments by filename so each file is read once.
    let mut by_file: BTreeMap<String, Vec<(i64, Vec<u8>)>> = BTreeMap::new();
    for (fragid, insns, filename) in rows {
        by_file.entry(filename).or_default().push((fragid, insns));
    }
    // Containers must be split the way the scan split them, which can
    // depend on a forced platform: it is stored per image.
    let platforms = store.file_platforms().map_err(|e| e.to_string())?;
    let files: Vec<(String, Vec<(i64, Vec<u8>)>)> = by_file.into_iter().collect();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.unwrap_or(0).max(1))
        .build()
        .map_err(|e| e.to_string())?;
    let results: Vec<(Vec<ContextRecord>, Option<String>)> = pool.install(|| {
        files
            .par_iter()
            .map(|(filename, occs)| {
                let forced = platforms
                    .get(filename)
                    .and_then(|p| opcodesifter_loader::Platform::parse(p));
                compute_file(filename, occs, variant, forced)
            })
            .collect()
    });

    let mut all: Vec<ContextRecord> = Vec::new();
    let mut file_errors = Vec::new();
    let mut computed = 0usize;
    let mut truncated = 0usize;
    for (records, error) in results {
        computed += records.len();
        truncated += records.iter().filter(|r| r.truncated).count();
        all.extend(records);
        if let Some(e) = error {
            file_errors.push(e);
        }
    }
    store.insert_contexts(&all).map_err(|e| e.to_string())?;
    Ok(LivenessReport { computed, truncated, file_errors })
}

fn compute_file(
    filename: &str,
    occs: &[(i64, Vec<u8>)],
    variant: CpuVariant,
    forced: Option<opcodesifter_loader::Platform>,
) -> (Vec<ContextRecord>, Option<String>) {
    let bytes = match opcodesifter_loader::load_locator(filename, forced) {
        Ok(img) => img.bytes,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let mut out: Vec<ContextRecord> = Vec::new();
    for (fragid, insns) in occs {
        if insns.is_empty() || insns.len() > bytes.len() {
            continue;
        }
        // Recover every (possibly overlapping) occurrence: a
        // window is an occurrence iff validate + canonicalize
        // maps it to the stored canonical bytes (the scanner's
        // own pipeline). The opcode byte is never rewritten,
        // so only windows starting with it are candidates.
        for off in 0..=bytes.len() - insns.len() {
            if bytes[off] != insns[0] {
                continue;
            }
            let end = off + insns.len();
            let raw = &bytes[off..end];
            if validate_fragment_for(variant, raw).is_err() {
                continue;
            }
            let mut canon = raw.to_vec();
            if canonicalize_for(variant, &mut canon).is_err() || canon != *insns {
                continue;
            }
            let live = live_out(variant, raw, &bytes[end..]);
            out.push(ContextRecord {
                fragid: *fragid,
                filename: filename.to_string(),
                offset: off as i64,
                live_syms: live.syms.into_iter().collect(),
                live_classes: live.classes.into_iter().collect(),
                truncated: live.truncated,
            });
        }
    }
    (out, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::fingerprint::{Fingerprint, Symbol};
    use opcodesifter_core::provenance::Provenance;
    use opcodesifter_core::vector::test_vectors;
    use opcodesifter_store::FragmentRecord;

    #[test]
    fn liveness_pass_fills_contexts() {
        let dir = std::env::temp_dir();
        let tag = format!("opcodesifter-liveness-{}", std::process::id());
        let corpus = dir.join(format!("{tag}.bin"));
        let db = dir.join(format!("{tag}.db"));
        // LDA #$42; STA $20  |  LDA $20  — the site's live-out
        // includes the written z20 (canonical $20).
        std::fs::write(&corpus, [0xa9, 0x42, 0x85, 0x99, 0xa5, 0x99]).unwrap();
        let mut store = Store::create(&db).unwrap();
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::Zp(0x20), vecs.iter().map(|_| 0x42).collect());
        let (id, _, _) = store
            .insert_record(&FragmentRecord {
                insns: vec![0xa9, 0x42, 0x85, 0x20], // canonical
                cycles_min: 5,
                cycles_max: 5,
                n_inputs: 0,
                fingerprint: fp,
                provenance: Provenance::new(corpus.to_str().unwrap()),
            })
            .unwrap();
        drop(store);

        let report = run_liveness(&db, Some(1)).unwrap();
        assert_eq!(report.computed, 1);
        assert_eq!(report.truncated, 0);
        assert!(report.file_errors.is_empty());

        let store = Store::open(&db).unwrap();
        let ctxs = store.contexts_for(id).unwrap();
        assert_eq!(ctxs.len(), 1);
        assert!(ctxs[0].offset == 0);
        assert!(ctxs[0].live_syms.contains(&Symbol::Zp(0x20)), "{:?}", ctxs[0].live_syms);
        assert!(!ctxs[0].truncated);

        // Idempotent rerun.
        let report = run_liveness(&db, Some(1)).unwrap();
        assert_eq!(report.computed, 1);
        let store = Store::open(&db).unwrap();
        assert_eq!(store.contexts_for(id).unwrap().len(), 1);

        let _ = std::fs::remove_file(&corpus);
        let _ = std::fs::remove_file(&db);
    }

    use std::collections::BTreeMap;

    #[test]
    fn liveness_pipeline_scan_then_query_live_out() {
        use crate::query::{apply_live_out, parse_spec, run_query};
        use crate::scan::{scan_files, ScanOptions};
        use opcodesifter_core::opcode::CpuVariant;

        let dir = std::env::temp_dir();
        let tag = format!("opcodesifter-liveness-e2e-{}", std::process::id());
        let corpus = dir.join(format!("{tag}.bin"));
        let db = dir.join(format!("{tag}.db"));
        // CLC; ADC $20; STA $20 | LDA $20 — the ADC fragment at
        // offset 0 has z20 live-out (read by the follower).
        std::fs::write(&corpus, [0x18, 0x65, 0x20, 0x85, 0x20, 0xa5, 0x20]).unwrap();
        let out = scan_files(&ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![corpus.clone()],
            verbose: false,
            jobs: 1,
            min_len: 2,
            max_len: 32,
            variant: CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        })
        .unwrap();
        assert!(out.tallies.stored > 0);

        let report = run_liveness(&db, Some(1)).unwrap();
        assert!(report.computed > 0);

        let store = Store::open(&db).unwrap();
        let spec = parse_spec(
            r#"{"inputs":{"A":"reg","z20":"mem8"},"outputs":{"z20":"A+z20","C":"carry(A+z20)"}}"#,
        )
        .unwrap();
        let hits = run_query(&store, &spec, None).unwrap();
        assert!(hits.iter().any(|h| h.insns == vec![0x18, 0x65, 0x20, 0x85, 0x20]));

        // Filter by the live output: the hit survives.
        let filtered = apply_live_out(&store, hits, &[Symbol::Zp(0x20)]).unwrap();
        assert!(filtered.iter().any(|h| h.insns == vec![0x18, 0x65, 0x20, 0x85, 0x20]));
        // A is clobbered by the follower (LDA $20), so an A-bit
        // request filters the hit out.
        let hits = run_query(&store, &spec, None).unwrap();
        let filtered = apply_live_out(&store, hits, &[Symbol::A]).unwrap();
        assert!(!filtered.iter().any(|h| h.insns == vec![0x18, 0x65, 0x20, 0x85, 0x20]));

        let _ = std::fs::remove_file(&corpus);
        let _ = std::fs::remove_file(&db);
    }
}
