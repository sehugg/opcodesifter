//! Optimizer export (DESIGN.md §9.2): one JSON object per cluster.
//!
//! ```json
//! {"cluster": 918273,
//!  "fingerprint": {"A": [..16 bytes..], "z20": [..], "C": [..]},
//!  "inputs": ["A", "z20"], "outputs": ["z20", "C"],
//!  "pareto": [{"insns": [165,32,133,33], "bytes": 4, "cycles": 6, "freq": 412}] }
//! ```
//!
//! `freq` is `COUNT(sources)`. Pareto members are the non-dominated
//! realizations (bytes vs cycles_min). The `inputs` list is *not*
//! persisted by scan (only `n_inputs` is), so it is recomputed
//! here by executing each unique stored fragment once over the
//! standard vectors — cheap (unique fragments only, not the whole
//! corpus). "Inputs" means what the executor tags: memory
//! symbols read via the bus. Register dependencies (e.g. a
//! fragment reading A) are *not* tagged — the CPU reads registers
//! internally — but they are visible as fingerprint variation
//! across vectors. The Pareto-best fragment per cluster is
//! recorded into the `clusters` table.

use opcodesifter_core::executor::Executor;
use opcodesifter_core::fingerprint::Symbol;
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_core::vector::test_vectors;
use opcodesifter_executor_6502::AnyExecutor;
use opcodesifter_store::{ClusterMember, Store};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

pub struct ExportSummary {
    pub clusters: usize,
    pub members: usize,
    pub pareto_members: usize,
}

/// Non-dominated members: `m` is dominated iff another member has
/// `<=` bytes and `<=` cycles_min with at least one strict.
/// Duplicates in (bytes, cycles) are all kept.
pub fn pareto_members(members: &[ClusterMember]) -> Vec<&ClusterMember> {
    members
        .iter()
        .filter(|m| {
            !members.iter().any(|o| {
                o.fragid != m.fragid
                    && o.len <= m.len
                    && o.cycles_min <= m.cycles_min
                    && (o.len < m.len || o.cycles_min < m.cycles_min)
            })
        })
        .collect()
}

/// Best = fewest cycles, then fewest bytes, then lowest id.
pub fn best_member<'a>(pareto: &[&'a ClusterMember]) -> Option<&'a ClusterMember> {
    pareto
        .iter()
        .min_by_key(|m| (m.cycles_min, m.len, m.fragid))
        .copied()
}

/// Union of input symbols across all members (re-executed with
/// the database's CPU variant).
fn cluster_inputs(members: &[ClusterMember], variant: CpuVariant) -> BTreeSet<Symbol> {
    let vecs = test_vectors();
    let mut exec = AnyExecutor::for_variant(variant);
    let mut inputs = BTreeSet::new();
    for m in members {
        for vec in &vecs {
            match exec.run(&m.insns, vec) {
                Ok(r) => inputs.extend(r.inputs),
                Err(_) => {
                    // Stored fragments succeeded at scan time and
                    // execution is deterministic; this is defensive.
                    eprintln!(
                        "warning: fragment {} failed re-execution during export",
                        m.fragid
                    );
                    break;
                }
            }
        }
    }
    inputs
}

/// Fraction of occurrences (contexts) where each symbol/class
/// is live, plus the truncated fraction. `None` when the
/// liveness pass has not run on this database.
fn liveness_histogram(
    store: &Store,
    members: &[ClusterMember],
) -> Result<Option<serde_json::Value>, String> {
    use std::collections::BTreeMap;
    let ids: Vec<i64> = members.iter().map(|m| m.fragid).collect();
    let contexts = store
        .contexts_for_fragids(&ids)
        .map_err(|e| e.to_string())?;
    if contexts.is_empty() {
        return Ok(None);
    }
    let total = contexts.len() as f64;
    let mut sym_freq: BTreeMap<String, f64> = BTreeMap::new();
    let mut class_freq: BTreeMap<String, f64> = BTreeMap::new();
    let mut truncated = 0usize;
    for ctx in &contexts {
        for sym in &ctx.live_syms {
            *sym_freq.entry(sym.as_str()).or_insert(0.0) += 1.0;
        }
        for class in &ctx.live_classes {
            *class_freq.entry(class.tag()).or_insert(0.0) += 1.0;
        }
        if ctx.truncated {
            truncated += 1;
        }
    }
    for v in sym_freq.values_mut() {
        *v /= total;
    }
    for v in class_freq.values_mut() {
        *v /= total;
    }
    Ok(Some(serde_json::json!({
        "syms": sym_freq,
        "classes": class_freq,
        "occurrences": total as i64,
        "truncated_frac": truncated as f64 / total,
    })))
}

pub fn export_jsonl(store: &Store, out_path: &Path) -> Result<ExportSummary, String> {
    export_jsonl_inner(store, out_path, false)
}

/// JSONL export of *trusted* clusters only (`rules` level
/// `exhaustive` or `dense`, DESIGN-phase2.md §3.7).
pub fn export_trusted(store: &Store, out_path: &Path) -> Result<ExportSummary, String> {
    export_jsonl_inner(store, out_path, true)
}

fn export_jsonl_inner(
    store: &Store,
    out_path: &Path,
    trusted_only: bool,
) -> Result<ExportSummary, String> {
    let clusters = store.export_clusters().map_err(|e| e.to_string())?;
    let mut file = std::fs::File::create(out_path)
        .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
    let mut summary = ExportSummary {
        clusters: clusters.len(),
        members: 0,
        pareto_members: 0,
    };

    for cluster in &clusters {
        summary.members += cluster.members.len();
        let pareto = pareto_members(&cluster.members);
        summary.pareto_members += pareto.len();
        if let Some(best) = best_member(&pareto) {
            store
                .record_cluster_best(cluster.cluster_id, best.fragid)
                .map_err(|e| e.to_string())?;
        }
        let rule = store
            .rule_for_cluster(cluster.cluster_id)
            .map_err(|e| e.to_string())?;
        if trusted_only {
            let trusted = matches!(
                rule.as_ref().map(|r| r.level.as_str()),
                Some("exhaustive") | Some("dense")
            );
            if !trusted {
                continue;
            }
        }
        let variant = store
            .db_variant()
            .ok()
            .and_then(|v| CpuVariant::parse(&v))
            .unwrap_or_default();
        let inputs = cluster_inputs(&cluster.members, variant);
        let liveness = liveness_histogram(store, &cluster.members)?;

        let fingerprint = serde_json::Value::Object(
            cluster
                .fingerprint
                .iter()
                .map(|(sym, col)| {
                    (
                        sym.as_str(),
                        serde_json::Value::Array(
                            col.iter().map(|b| serde_json::json!(*b)).collect(),
                        ),
                    )
                })
                .collect(),
        );
        let obj = serde_json::json!({
            "cluster": cluster.cluster_id,
            "fingerprint": fingerprint,
            "inputs": inputs.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            "outputs": cluster.fingerprint.keys().map(|s| s.as_str()).collect::<Vec<_>>(),
            "liveness_freq": liveness,
            "proof": proof_json(&rule),
            "pareto": pareto.iter().map(|m| serde_json::json!({
                "fragid": m.fragid,
                "insns": m.insns,
                "bytes": m.len,
                "cycles": m.cycles_min,
                "cycles_max": m.cycles_max,
                "n_inputs": m.n_inputs,
                "freq": m.freq,
            })).collect::<Vec<_>>(),
        });
        writeln!(file, "{obj}").map_err(|e| format!("write failed: {e}"))?;
    }
    if trusted_only {
        // Skipped clusters were never accumulated; correct the
        // upfront count to the number of lines written.
        summary.clusters = count_lines(out_path);
    }
    Ok(summary)
}

fn count_lines(out_path: &Path) -> usize {
    std::fs::read_to_string(out_path)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

/// Promotion verdict (DESIGN-phase2.md §3.7): the domain and
/// method for verified clusters, the counterexample for
/// refuted ones, `null` when promotion has not run.
fn proof_json(rule: &Option<opcodesifter_store::Rule>) -> serde_json::Value {
    match rule {
        Some(r) if r.level != "refuted" => serde_json::json!({
            "level": r.level,
            "domain": r.inputs,
            "method": r.method,
        }),
        Some(r) => serde_json::json!({
            "level": "refuted",
            "domain": r.inputs,
            "counterexample": r.counterexample,
        }),
        None => serde_json::Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::fingerprint::Fingerprint;
    use opcodesifter_core::provenance::Provenance;
    use opcodesifter_store::FragmentRecord;
    use std::collections::BTreeMap;

    fn member(fragid: i64, len: i64, cycles: i64) -> ClusterMember {
        ClusterMember {
            fragid,
            insns: vec![0xea; len as usize],
            len,
            cycles_min: cycles,
            cycles_max: cycles,
            n_inputs: 0,
            freq: 1,
        }
    }

    #[test]
    fn pareto_drops_dominated() {
        let members = vec![
            member(1, 4, 6), // pareto
            member(2, 6, 8), // dominated by 1
            member(3, 6, 4), // pareto (fewer cycles, more bytes)
            member(4, 4, 6), // tie with 1: both kept
            member(5, 8, 4), // dominated by 3 (more bytes, same cycles)
        ];
        let ids: Vec<i64> = pareto_members(&members).iter().map(|m| m.fragid).collect();
        assert_eq!(ids, vec![1, 3, 4]);
        assert_eq!(best_member(&pareto_members(&members)).unwrap().fragid, 3);
    }

    #[test]
    fn export_writes_one_line_per_cluster() {
        let mut store = Store::open_in_memory().unwrap();
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a).collect());
        store
            .insert_record(&FragmentRecord {
                insns: vec![0xea, 0xea],
                cycles_min: 0,
                cycles_max: 0,
                n_inputs: 0,
                fingerprint: fp.clone(),
                provenance: Provenance::new("x.bin", 0),
            })
            .unwrap();
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "opcodesifter-export-test-{}.jsonl",
            std::process::id()
        ));
        let summary = export_jsonl(&store, &path).unwrap();
        assert_eq!(summary.clusters, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert!(v.get("cluster").is_some());
        assert_eq!(v["pareto"].as_array().unwrap().len(), 1);
        assert_eq!(v["pareto"][0]["freq"], 1);
        assert!(v["fingerprint"].get("A").is_some());
        // No liveness pass ran: histogram is null.
        assert!(v["liveness_freq"].is_null());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_includes_liveness_histogram() {
        use opcodesifter_core::liveness::LiveClass;
        use opcodesifter_store::{ContextRecord, FragmentRecord};
        let mut store = Store::open_in_memory().unwrap();
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a).collect());
        let (id, _, _) = store
            .insert_record(&FragmentRecord {
                insns: vec![0xea, 0xea],
                cycles_min: 0,
                cycles_max: 0,
                n_inputs: 0,
                fingerprint: fp,
                provenance: Provenance::new("x.bin", 0),
            })
            .unwrap();
        // Two more occurrences of the same fragment (same canonical
        // bytes ⇒ same fragid, two more provenance rows).
        store
            .insert_record(&FragmentRecord {
                insns: vec![0xea, 0xea],
                cycles_min: 0,
                cycles_max: 0,
                n_inputs: 0,
                fingerprint: Fingerprint::new(),
                provenance: Provenance::new("x.bin", 1),
            })
            .unwrap();
        store
            .insert_contexts(&[
                ContextRecord {
                    fragid: id,
                    filename: "x.bin".to_string(),
                    offset: 0,
                    live_syms: vec![Symbol::A],
                    live_classes: vec![LiveClass::Zp],
                    truncated: false,
                },
                ContextRecord {
                    fragid: id,
                    filename: "x.bin".to_string(),
                    offset: 1,
                    live_syms: vec![],
                    live_classes: vec![],
                    truncated: true,
                },
            ])
            .unwrap();
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "opcodesifter-export-liveness-{}.jsonl",
            std::process::id()
        ));
        export_jsonl(&store, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(v["liveness_freq"]["occurrences"], 2);
        assert!((v["liveness_freq"]["syms"]["A"].as_f64().unwrap() - 0.5).abs() < 1e-9);
        assert!((v["liveness_freq"]["classes"]["zp"].as_f64().unwrap() - 0.5).abs() < 1e-9);
        assert!((v["liveness_freq"]["truncated_frac"].as_f64().unwrap() - 0.5).abs() < 1e-9);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_trusted_skips_unverified_and_carries_proof() {
        use opcodesifter_store::Rule;
        let mut store = Store::open_in_memory().unwrap();
        let vecs = test_vectors();
        // One verified cluster (A=reg out), one unverified.
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a).collect());
        let (id, _, _) = store
            .insert_record(&FragmentRecord {
                insns: vec![0xea, 0xea],
                cycles_min: 0,
                cycles_max: 0,
                n_inputs: 0,
                fingerprint: fp.clone(),
                provenance: Provenance::new("x.bin", 0),
            })
            .unwrap();
        let cid = opcodesifter_core::cluster_id(&fp) as i64;
        let _ = id;
        store
            .record_rule(&Rule {
                cluster_id: cid,
                level: "exhaustive".to_string(),
                inputs: vec!["A".to_string(), "SP".to_string()],
                method: "exhaustive:65536".to_string(),
                counterexample: None,
            })
            .unwrap();
        // Unverified cluster: second fragment, no rule.
        let mut fp2: Fingerprint = BTreeMap::new();
        fp2.insert(Symbol::Z, vecs.iter().map(|_| 1u8).collect());
        store
            .insert_record(&FragmentRecord {
                insns: vec![0x0a, 0xea],
                cycles_min: 0,
                cycles_max: 0,
                n_inputs: 0,
                fingerprint: fp2,
                provenance: Provenance::new("x.bin", 2),
            })
            .unwrap();
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "opcodesifter-export-trusted-{}.jsonl",
            std::process::id()
        ));
        let summary = export_trusted(&store, &path).unwrap();
        assert_eq!(summary.clusters, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["proof"]["level"], "exhaustive");
        assert_eq!(v["proof"]["domain"], serde_json::json!(["A", "SP"]));
        // The full export carries proof fields too (null for
        // unverified clusters).
        let path2 = dir.join(format!(
            "opcodesifter-export-all-{}.jsonl",
            std::process::id()
        ));
        export_jsonl(&store, &path2).unwrap();
        let text2 = std::fs::read_to_string(&path2).unwrap();
        assert_eq!(text2.lines().count(), 2);
        for line in text2.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("proof").is_some());
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&path2);
    }
}
