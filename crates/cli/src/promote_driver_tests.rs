//! Driver-level tests for promotion (DESIGN-phase2.md §3):
//! build a real database via `scan_files`, run `run_promote`,
//! check `rules` rows and idempotence.

use super::*;
use crate::scan::{scan_files, ScanOptions};
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_store::Store;
use std::path::{Path, PathBuf};

fn temp_db(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("opcodesifter-promote-tests");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn temp_corpus(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join("opcodesifter-promote-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn scan(db: &Path, corpus: &[u8]) -> PromoteReport {
    // Genuine fragments: write a tiny corpus file, scan it.
    let file = temp_corpus(
        &format!("corpus-{}.bin", db.file_stem().unwrap().to_str().unwrap()),
        corpus,
    );
    let opts = ScanOptions {
        db: db.to_path_buf(),
        create: true,
        files: vec![file],
        verbose: false,
        jobs: 1,
        min_len: 1,
        max_len: 8,
        variant: CpuVariant::Nmos,
        decode_first: false,
        platform: None,
    };
    let _outcome = scan_files(&opts).unwrap();
    run_promote(db, &PromoteOptions::default()).unwrap()
}

#[test]
fn promote_verifies_asl_nop_cluster() {
    let db = temp_db("asl.db");
    let _ = std::fs::remove_file(&db);
    // ASL A / ASL A; NOP alternate — must cluster operationally.
    let corpus: Vec<u8> = [0x0a, 0xea, 0x0a, 0xea, 0xea, 0xea].to_vec();
    let report = scan(&db, &corpus);
    let store = Store::open(&db).unwrap();
    let rules = store.all_rules().unwrap();
    // Something must have been proven or refuted; the ASL cluster
    // (highest freq) should be verified exhaustively.
    assert!(
        rules.iter().any(|r| r.level == "exhaustive"),
        "expected an exhaustive rule, got {rules:?} (report exhaustive={} dense={} refuted={})",
        report.exhaustive,
        report.dense,
        report.refuted
    );
    // Rerun is idempotent: nothing new is attempted.
    let report2 = run_promote(&db, &PromoteOptions::default()).unwrap();
    assert_eq!(report2.exhaustive + report2.dense + report2.refuted, 0);
    let _ = std::fs::remove_file(&db);
}

#[test]
fn promote_records_inputs_and_domain() {
    let db = temp_db("adc.db");
    let _ = std::fs::remove_file(&db);
    // CLC; ADC $20; STA $20 repeated → the cluster domain should
    // contain A, C and z20, and the rule must say so.
    let corpus: Vec<u8> = [0x18, 0x65, 0x20, 0x85, 0x20].repeat(8);
    let _report = scan(&db, &corpus);
    let store = Store::open(&db).unwrap();
    let rules = store.all_rules().unwrap();
    let adc_rule = rules
        .iter()
        .find(|r| r.inputs.iter().any(|t| t == "z20") && r.inputs.iter().any(|t| t == "C"))
        .expect("ADC cluster should have been promoted");
    assert_eq!(adc_rule.level, "exhaustive");
    assert!(adc_rule.inputs.iter().any(|t| t == "A"));
    assert!(adc_rule.inputs.iter().any(|t| t == "C"));
    let _ = std::fs::remove_file(&db);
}

#[test]
fn promote_level_filter_dense_skips_exhaustive() {
    let db = temp_db("lvl.db");
    let _ = std::fs::remove_file(&db);
    let corpus: Vec<u8> = [0x0a, 0xea].repeat(8);
    let file_db = temp_corpus("lvl-corpus.bin", &corpus);
    let opts = ScanOptions {
        db: db.clone(),
        create: true,
        files: vec![file_db],
        verbose: false,
        jobs: 1,
        min_len: 1,
        max_len: 8,
        variant: CpuVariant::Nmos,
        decode_first: false,
        platform: None,
    };
    scan_files(&opts).unwrap();
    let report = run_promote(
        &db,
        &PromoteOptions {
            level: LevelFilter::Dense,
            ..Default::default()
        },
    )
    .unwrap();
    // The ASL cluster is exhaustive-eligible; --level dense
    // must leave it unattempted.
    assert!(
        report.skipped_level >= 1,
        "dense filter should skip exhaustive clusters: {report:?}"
    );
    assert_eq!(report.dense, 0);
    let _ = std::fs::remove_file(&db);
}
