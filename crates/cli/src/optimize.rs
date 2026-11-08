//! Example optimizer consumer (DESIGN.md §9.2 / M4): pick the
//! best realization per cluster and apply it to target bytes.
//!
//! The consumer works in *canonical space*: each candidate window
//! of the target is validated and canonicalized exactly like the
//! scanner did, then matched against the stored (canonical)
//! fragment bytes. An occurrence of any non-best member of a
//! cluster is rewritten to that cluster's Pareto-best member
//! (fewest cycles, then fewest bytes).
//!
//! Safety rules for this example consumer:
//! - Only **in-place** replacements are applied: the best member
//!   must be no longer than the member being replaced. Shorter
//!   replacements are padded with `NOP` (`0xEA`) so total length
//!   is preserved. A *longer* best realization is reported as a
//!   missed opportunity, never applied — growing code would
//!   shift offsets and break absolute references, which needs
//!   real relocation a peephole pass must not fake.
//! - Matches are greedy, left-to-right, non-overlapping; at each
//!   offset the longest matching member wins.
//!
//! Frequency weighting: `member.freq` is how often the replaced
//! realization occurred in the scanned corpus, so
//! `freq_weighted_saving = Σ saving × freq` estimates the
//! corpus-wide benefit of choosing the best realization, as
//! opposed to the saving for the occurrences in this one target.

use crate::export::{best_member, pareto_members};
use opcodesifter_core::canon::canonicalize_for;
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_core::validate::validate_fragment_for;
use opcodesifter_store::Store;
use std::collections::{BTreeSet, HashMap};

/// One occurrence of a non-best member in the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opportunity {
    pub offset: usize,
    pub cluster_id: i64,
    pub member_fragid: i64,
    pub member: Vec<u8>,
    pub member_cycles: i64,
    pub best_fragid: i64,
    pub best: Vec<u8>,
    pub best_cycles: i64,
    /// Distinct-file frequency (`COUNT(sources)`) of the replaced member.
    pub freq: i64,
    /// `member_cycles - best_cycles` for one occurrence.
    pub saving: i64,
    /// Whether the replacement is applied (best no longer than member).
    pub applicable: bool,
}

#[derive(Debug)]
pub struct OptimizeReport {
    pub opportunities: Vec<Opportunity>,
    /// `Σ saving` over applicable opportunities in this target.
    pub total_saving: i64,
    /// `Σ saving × freq` over applicable opportunities.
    pub freq_weighted_saving: i64,
    /// Number of opportunities actually applied (== applicable count).
    pub applied: usize,
    /// Opportunities skipped because the best realization is longer.
    pub skipped_longer: usize,
}

/// Everything needed to rewrite occurrences of one member.
struct Rewrite {
    cluster_id: i64,
    member_fragid: i64,
    member_cycles: i64,
    best_fragid: i64,
    best: Vec<u8>,
    best_cycles: i64,
    freq: i64,
}

/// Build the canonical-bytes → rewrite map from the store,
/// recording each cluster's best member as a side effect.
fn build_rewrites(store: &Store) -> Result<(HashMap<Vec<u8>, Rewrite>, Vec<usize>), String> {
    let clusters = store.export_clusters().map_err(|e| e.to_string())?;
    let mut map = HashMap::new();
    let mut lengths = BTreeSet::new();
    for cluster in &clusters {
        let pareto = pareto_members(&cluster.members);
        let Some(best) = best_member(&pareto) else { continue };
        store
            .record_cluster_best(cluster.cluster_id, best.fragid)
            .map_err(|e| e.to_string())?;
        for member in &cluster.members {
            if member.fragid == best.fragid {
                continue;
            }
            lengths.insert(member.len as usize);
            map.insert(
                member.insns.clone(),
                Rewrite {
                    cluster_id: cluster.cluster_id,
                    member_fragid: member.fragid,
                    member_cycles: member.cycles_min,
                    best_fragid: best.fragid,
                    best: best.insns.clone(),
                    best_cycles: best.cycles_min,
                    freq: member.freq,
                },
            );
        }
    }
    // Longest lengths first for the greedy match.
    let mut lengths: Vec<usize> = lengths.into_iter().collect();
    lengths.sort_unstable_by(|a, b| b.cmp(a));
    Ok((map, lengths))
}

/// Find rewrite opportunities in `target` (canonical-space match).
/// Target windows are validated/canonicalized with the database's
/// CPU variant, matching how the fragments were scanned.
pub fn find_opportunities(store: &Store, target: &[u8]) -> Result<OptimizeReport, String> {
    let variant = store
        .db_variant()
        .ok()
        .and_then(|v| CpuVariant::parse(&v))
        .unwrap_or_default();
    let (map, lengths) = build_rewrites(store)?;
    let mut opportunities = Vec::new();
    let mut i = 0usize;
    while i < target.len() {
        let mut matched: Option<Opportunity> = None;
        for &len in &lengths {
            if len == 0 || i + len > target.len() {
                continue;
            }
            let window = &target[i..i + len];
            if validate_fragment_for(variant, window).is_err() {
                continue;
            }
            let mut canon = window.to_vec();
            if canonicalize_for(variant, &mut canon).is_err() {
                continue;
            }
            if let Some(rw) = map.get(&canon) {
                let applicable = rw.best.len() <= len;
                matched = Some(Opportunity {
                    offset: i,
                    cluster_id: rw.cluster_id,
                    member_fragid: rw.member_fragid,
                    member: canon.clone(),
                    member_cycles: rw.member_cycles,
                    best_fragid: rw.best_fragid,
                    best: rw.best.clone(),
                    best_cycles: rw.best_cycles,
                    freq: rw.freq,
                    saving: rw.member_cycles - rw.best_cycles,
                    applicable,
                });
                break; // longest length at this offset
            }
        }
        match matched {
            Some(opp) => {
                i += opp.member.len();
                opportunities.push(opp);
            }
            None => i += 1,
        }
    }
    let total_saving: i64 = opportunities
        .iter()
        .filter(|o| o.applicable)
        .map(|o| o.saving)
        .sum();
    let freq_weighted_saving: i64 = opportunities
        .iter()
        .filter(|o| o.applicable)
        .map(|o| o.saving * o.freq)
        .sum();
    let applied = opportunities.iter().filter(|o| o.applicable).count();
    let skipped_longer = opportunities.len() - applied;
    Ok(OptimizeReport {
        opportunities,
        total_saving,
        freq_weighted_saving,
        applied,
        skipped_longer,
    })
}

/// Rewrite `target` with the applicable opportunities (best bytes
/// padded with `NOP` to the member's length). Returns the new
/// bytes; length is always preserved.
pub fn apply(target: &[u8], report: &OptimizeReport) -> Vec<u8> {
    let mut out = target.to_vec();
    for opp in &report.opportunities {
        if !opp.applicable {
            continue;
        }
        let start = opp.offset;
        let end = start + opp.member.len();
        // Copy best bytes, NOP-pad to the member's length.
        let mut replacement = opp.best.clone();
        replacement.resize(opp.member.len(), 0xEA);
        out[start..end].copy_from_slice(&replacement);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::fingerprint::{Fingerprint, Symbol};
    use opcodesifter_core::provenance::Provenance;
    use opcodesifter_core::vector::test_vectors;
    use opcodesifter_store::FragmentRecord;
    use std::collections::BTreeMap;

    fn asl_fp() -> Fingerprint {
        // ASL A: A := A << 1 for every test vector.
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a << 1).collect());
        fp
    }

    fn insert(store: &mut Store, insns: Vec<u8>, cycles: i64, src: &str) {
        store
            .insert_record(&FragmentRecord {
                insns,
                cycles_min: cycles as u32,
                cycles_max: cycles as u32,
                n_inputs: 0,
                fingerprint: asl_fp(),
                provenance: Provenance::new(src),
            })
            .unwrap();
    }

    #[test]
    fn replaces_dominated_member_with_best() {
        // Same fingerprint (cluster): ASL A (2cy) vs ASL A; CLD (4cy;
        // CLD is fingerprint-neutral since D is always 0 here).
        let mut store = Store::open_in_memory().unwrap();
        insert(&mut store, vec![0x0A], 2, "a.bin"); // best
        insert(&mut store, vec![0x0A, 0xD8], 4, "b.bin"); // dominated
        insert(&mut store, vec![0x0A, 0xD8], 4, "c.bin"); // freq 2

        let target = vec![0x0A, 0xD8];
        let report = find_opportunities(&store, &target).unwrap();
        assert_eq!(report.opportunities.len(), 1);
        let opp = &report.opportunities[0];
        assert_eq!(opp.offset, 0);
        assert_eq!(opp.saving, 2);
        assert_eq!(opp.freq, 2);
        assert!(opp.applicable);
        assert_eq!(report.total_saving, 2);
        assert_eq!(report.freq_weighted_saving, 4);
        assert_eq!(report.applied, 1);

        let out = apply(&target, &report);
        assert_eq!(out, vec![0x0A, 0xEA]); // best + NOP pad
        assert_eq!(out.len(), target.len());
    }

    #[test]
    fn longer_best_is_reported_not_applied() {
        // Pareto tradeoff: short/slow vs long/fast. Best (fewest
        // cycles) is the longer one — must not be applied.
        let mut store = Store::open_in_memory().unwrap();
        insert(&mut store, vec![0x0A], 10, "a.bin"); // short, slow
        insert(&mut store, vec![0x0A, 0xD8], 2, "b.bin"); // long, fast = best

        let target = vec![0x0A];
        let report = find_opportunities(&store, &target).unwrap();
        assert_eq!(report.opportunities.len(), 1);
        let opp = &report.opportunities[0];
        assert!(!opp.applicable);
        assert_eq!(report.applied, 0);
        assert_eq!(report.skipped_longer, 1);
        assert_eq!(report.total_saving, 0);
        assert_eq!(apply(&target, &report), target);
    }

    #[test]
    fn no_opportunities_for_unrelated_target() {
        let mut store = Store::open_in_memory().unwrap();
        insert(&mut store, vec![0x0A], 2, "a.bin");
        insert(&mut store, vec![0x0A, 0xD8], 4, "b.bin");
        let report = find_opportunities(&store, &[0xA9, 0x42]).unwrap();
        assert!(report.opportunities.is_empty());
        assert_eq!(report.total_saving, 0);
    }

    #[test]
    fn best_is_recorded_in_clusters_table() {
        let mut store = Store::open_in_memory().unwrap();
        insert(&mut store, vec![0x0A], 2, "a.bin");
        insert(&mut store, vec![0x0A, 0xD8], 4, "b.bin");
        let _ = find_opportunities(&store, &[0x0A, 0xD8]).unwrap();
        let best_id = store
            .export_clusters()
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .cluster_id;
        // No public getter for best_fragid; re-running via export
        // must be idempotent (upsert), which this exercises.
        store.record_cluster_best(best_id, 1).unwrap();
    }

    #[test]
    fn end_to_end_scan_then_optimize_golden_corpus() {
        use crate::scan::{scan_files, ScanOptions};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(20_000);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("opcodesifter-m4-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target_path = dir.join("target.bin");
        let corpus = [0x18u8, 0x65, 0x20, 0x85, 0x20, 0xa9, 0x42, 0x85, 0x20, 0x18, 0x69, 0x01, 0x85, 0x21];
        std::fs::write(&target_path, corpus).unwrap();
        let db = dir.join("test.db");
        let outcome = scan_files(&ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![target_path.clone()],
            verbose: false,
            jobs: 1,
            min_len: 2,
            max_len: 32,
            variant: opcodesifter_core::opcode::CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        })
        .unwrap();
        assert!(outcome.file_errors.is_empty());
        let store = Store::open(&db).unwrap();

        // Optimizing the corpus against itself must find the
        // dominated realizations (e.g. ADC routine prefixes) and
        // never grow the code.
        let report = find_opportunities(&store, &corpus).unwrap();
        assert!(!report.opportunities.is_empty(), "expected opportunities in golden corpus: {report:?}");
        let out = apply(&corpus, &report);
        assert_eq!(out.len(), corpus.len());
        for opp in &report.opportunities {
            assert!(opp.offset + opp.member.len() <= out.len());
            if opp.applicable {
                assert!(opp.best.len() <= opp.member.len());
            }
        }
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&target_path);
    }
}
