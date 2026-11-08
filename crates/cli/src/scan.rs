//! Parallel corpus scanner (M2).
//!
//! Corpus paths are first turned into addressed images by
//! `opcodesifter-loader` (disk images, banked carts and iNES files
//! yield several; directories are walked; byte-identical images are
//! scanned once). For each image, for each offset, for each candidate
//! length in `min_len..=max_len`: validate → canonicalize → execute
//! on all test vectors → fingerprint → boring/too-much filter.
//! Survivors become [`FragmentRecord`]s carrying [`Provenance`] (the
//! image locator plus the occurrence's offset/address/raw bytes), are
//! sent in per-image batches to a single writer thread, and are
//! stored with dedup.

use opcodesifter_core::canon::{canonicalize_for, CanonError};
use opcodesifter_core::executor::{Executor, SimError};
use opcodesifter_core::fingerprint::{fingerprints, is_boring, is_too_much, noop_fingerprints, Fingerprint};
use opcodesifter_core::opcode::CpuVariant;
use opcodesifter_core::platform::{hw_mask, Machine};
#[cfg(test)]
use opcodesifter_core::platform::HW_INDIRECT;
use opcodesifter_core::provenance::{Occurrence, Provenance};
use opcodesifter_core::validate::{discover_boundaries, validate_fragment_for, ValidateError};
use opcodesifter_core::vector::{test_vectors, TestVector, VECTOR_SET};
use opcodesifter_core::Outputs;
use opcodesifter_executor_6502::AnyExecutor;
use opcodesifter_store::{BatchStats, FileMeta, FragmentRecord, Store};
use opcodesifter_loader::{expand_paths, load_path, Image, Platform};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc;

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub db: PathBuf,
    pub create: bool,
    pub files: Vec<PathBuf>,
    pub verbose: bool,
    pub jobs: usize,
    pub min_len: usize,
    pub max_len: usize,
    /// CPU variant whose decode table + executor semantics apply.
    pub variant: CpuVariant,
    /// Decode-first mode: only try fragments starting at discovered
    /// instruction boundaries (linear sweep + branch targets)
    /// instead of every byte offset. Faster and fewer false
    /// fragments, but overlapping code is not found. Default off.
    pub decode_first: bool,
    /// Force the platform used to interpret containers
    /// (`scan --platform`); `None` = detect from extension, magic
    /// bytes and directory names.
    pub platform: Option<Platform>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tallies {
    pub considered: u64,
    pub validated: u64,
    pub canon_failed: u64,
    pub exec_failed: u64,
    pub boring: u64,
    pub too_much: u64,
    pub stored: u64,
    // breakdowns for tuning (DESIGN.md §10)
    pub illegal_opcode: u64,
    pub overrun: u64,
    pub branch_bad: u64,
    pub canon_overflow: u64,
    pub second_indirect_base: u64,
    pub pc_escape: u64,
    pub timeout: u64,
    pub stack_mismatch: u64,
    pub decimal_mode: u64,
    pub invalid_opcode: u64,
}

impl Tallies {
    fn add(&mut self, other: &Tallies) {
        self.considered += other.considered;
        self.validated += other.validated;
        self.canon_failed += other.canon_failed;
        self.exec_failed += other.exec_failed;
        self.boring += other.boring;
        self.too_much += other.too_much;
        self.stored += other.stored;
        self.illegal_opcode += other.illegal_opcode;
        self.overrun += other.overrun;
        self.branch_bad += other.branch_bad;
        self.canon_overflow += other.canon_overflow;
        self.second_indirect_base += other.second_indirect_base;
        self.pc_escape += other.pc_escape;
        self.timeout += other.timeout;
        self.stack_mismatch += other.stack_mismatch;
        self.decimal_mode += other.decimal_mode;
        self.invalid_opcode += other.invalid_opcode;
    }

    pub fn print(&self) {
        eprintln!(
            "scan: considered={} validated={} canon_failed={} exec_failed={} boring={} too_much={} stored={}",
            self.considered,
            self.validated,
            self.canon_failed,
            self.exec_failed,
            self.boring,
            self.too_much,
            self.stored
        );
        eprintln!(
            "  validate: illegal={} overrun={} branch={} | canon: overflow={} 2nd-indirect={} | exec: pc_escape={} timeout={} stack={} decimal={} invalid={}",
            self.illegal_opcode,
            self.overrun,
            self.branch_bad,
            self.canon_overflow,
            self.second_indirect_base,
            self.pc_escape,
            self.timeout,
            self.stack_mismatch,
            self.decimal_mode,
            self.invalid_opcode
        );
    }
}

pub struct ScanOutcome {
    /// Images found in the corpus (members of containers count
    /// individually).
    pub images: usize,
    /// Of those, skipped because identical content (same bytes and
    /// base address) was already scanned or stored.
    pub duplicate_images: usize,
    pub tallies: Tallies,
    pub writer: BatchStats,
    pub file_errors: Vec<String>,
}

/// Cached outcome of executing one canonical fragment. Execution is
/// deterministic (same canonical bytes + same vectors), so a hit
/// only needs to clone the fingerprint — still emitting a record
/// per occurrence so provenance is preserved for every file.
#[derive(Clone)]
enum CachedOutcome {
    Stored { fp: Fingerprint, cycles_min: u32, cycles_max: u32, n_inputs: usize },
    Boring,
    TooMuch,
    ExecFailed(SimError),
}

struct FileResult {
    source: String,
    /// Image metadata to register before the records (None for a
    /// failed read).
    meta: Option<FileMeta>,
    records: Vec<FragmentRecord>,
    tallies: Tallies,
    error: Option<String>,
}

/// Scan one image's bytes. Pure with respect to the DB — returns
/// records + tallies; the writer thread does all SQL.
/// Loader platform -> core region table (`Flat` has none).
fn machine_of(p: Platform) -> Option<Machine> {
    match p {
        Platform::Apple2 => Some(Machine::Apple2),
        Platform::C64 => Some(Machine::C64),
        Platform::A26 => Some(Machine::A26),
        Platform::Nes => Some(Machine::Nes),
        Platform::Flat => None,
    }
}

fn scan_bytes(
    img: &Image,
    vecs: &[TestVector],
    noop: &Fingerprint,
    min_len: usize,
    max_len: usize,
    variant: CpuVariant,
    decode_first: bool,
) -> (Vec<FragmentRecord>, Tallies) {
    let bytes = &img.bytes[..];
    // Where this window sits in the image, for the exemplar table.
    let machine = machine_of(img.platform);
    let provenance_at = |offset: usize, raw: &[u8]| {
        // Hardware touches are read off the raw bytes here, before
        // canonicalization erases the addresses (DESIGN-phase3.md §2).
        let hw_mask = machine.map_or(0, |m| hw_mask(m, variant, raw));
        Provenance::new(img.locator.clone()).with_occurrence(Occurrence {
            offset: offset as u32,
            addr: img.base.wrapping_add(offset as u16),
            raw: raw.to_vec(),
            hw_mask,
        })
    };
    let mut executor = AnyExecutor::for_variant(variant);
    let mut records = Vec::new();
    let mut t = Tallies::default();
    // Canonical bytes -> execution outcome. Real corpora repeat the
    // same routines constantly; without this cache we would
    // re-emulate identical fragments thousands of times.
    let mut cache: std::collections::HashMap<Vec<u8>, CachedOutcome> =
        std::collections::HashMap::new();

    if bytes.len() < min_len {
        return (records, t);
    }

    // Candidate fragment starts. Every-offset mode is the default;
    // decode-first restricts to discovered instruction boundaries.
    let starts: Vec<usize> = if decode_first {
        discover_boundaries(variant, bytes)
    } else {
        (0..bytes.len()).collect()
    };
    for offset in starts {
        for len in min_len..=max_len {
            let end = offset + len;
            if end > bytes.len() {
                break;
            }
            let raw = &bytes[offset..end];
            t.considered += 1;

            // 1. validate
            match validate_fragment_for(variant, raw) {
                Ok(_) => t.validated += 1,
                Err(ValidateError::IllegalOpcode { .. }) => {
                    t.illegal_opcode += 1;
                    continue;
                }
                Err(ValidateError::Overrun { .. }) => {
                    t.overrun += 1;
                    continue;
                }
                Err(ValidateError::BranchOutOfRange { .. } | ValidateError::BranchToSelf { .. }) => {
                    t.branch_bad += 1;
                    continue;
                }
                Err(ValidateError::Empty) => continue,
            }

            // 2. canonicalize (on a copy; raw bytes stay untouched)
            let mut canon = raw.to_vec();
            if let Err(e) = canonicalize_for(variant, &mut canon) {
                t.canon_failed += 1;
                match e {
                    CanonError::SecondIndirectBase => t.second_indirect_base += 1,
                    _ => t.canon_overflow += 1,
                }
                continue;
            }

            // 3. cache lookup: identical canonical bytes were
            // already executed (or rejected) earlier in this file.
            if let Some(cached) = cache.get(&canon) {
                match cached {
                    CachedOutcome::Stored { fp, cycles_min, cycles_max, n_inputs } => {
                        records.push(FragmentRecord {
                            insns: canon.clone(),
                            cycles_min: *cycles_min,
                            cycles_max: *cycles_max,
                            n_inputs: *n_inputs,
                            fingerprint: fp.clone(),
                            provenance: provenance_at(offset, raw),
                        });
                        t.stored += 1;
                    }
                    CachedOutcome::Boring => t.boring += 1,
                    CachedOutcome::TooMuch => t.too_much += 1,
                    CachedOutcome::ExecFailed(e) => {
                        t.exec_failed += 1;
                        match e {
                            SimError::PcEscape => t.pc_escape += 1,
                            SimError::Timeout => t.timeout += 1,
                            SimError::StackMismatch => t.stack_mismatch += 1,
                            SimError::DecimalMode => t.decimal_mode += 1,
                            SimError::InvalidOpcode => t.invalid_opcode += 1,
                        }
                    }
                }
                continue;
            }

            // 4. execute on all vectors (cache miss)
            let mut results: Vec<Outputs> = Vec::with_capacity(vecs.len());
            let mut exec_err: Option<SimError> = None;
            for vec in vecs {
                match executor.run(&canon, vec) {
                    Ok(r) => results.push(r),
                    Err(e) => {
                        exec_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = exec_err {
                t.exec_failed += 1;
                match e {
                    SimError::PcEscape => t.pc_escape += 1,
                    SimError::Timeout => t.timeout += 1,
                    SimError::StackMismatch => t.stack_mismatch += 1,
                    SimError::DecimalMode => t.decimal_mode += 1,
                    SimError::InvalidOpcode => t.invalid_opcode += 1,
                }
                cache.insert(canon.clone(), CachedOutcome::ExecFailed(e));
                continue;
            }

            // 5. fingerprint + filters
            let fp = fingerprints(vecs, &results);
            if is_too_much(&fp) {
                t.too_much += 1;
                cache.insert(canon.clone(), CachedOutcome::TooMuch);
                continue;
            }
            if is_boring(&fp, noop) {
                t.boring += 1;
                cache.insert(canon.clone(), CachedOutcome::Boring);
                continue;
            }

            let cycles_min = results.iter().map(|r| r.cycles).min().unwrap_or(0);
            let cycles_max = results.iter().map(|r| r.cycles).max().unwrap_or(0);
            let mut input_set: HashSet<_> = HashSet::new();
            for r in &results {
                input_set.extend(r.inputs.iter().copied());
            }
            cache.insert(
                canon.clone(),
                CachedOutcome::Stored {
                    fp: fp.clone(),
                    cycles_min,
                    cycles_max,
                    n_inputs: input_set.len(),
                },
            );

            let provenance = provenance_at(offset, raw);
            records.push(FragmentRecord {
                insns: canon,
                cycles_min,
                cycles_max,
                n_inputs: input_set.len(),
                fingerprint: fp,
                provenance,
            });
            t.stored += 1;
        }
    }
    (records, t)
}

pub fn scan_files(opts: &ScanOptions) -> Result<ScanOutcome, String> {
    // Open/create the DB here so a bad path fails before any scanning.
    // A database is bound to one CPU variant: fingerprints from NMOS
    // and 65C02 must not mix (same bytes can mean different things,
    // e.g. decimal ADC). Mismatch is a hard error, not a silent merge.
    {
        let store = if opts.create {
            Store::create(&opts.db).map_err(|e| e.to_string())?
        } else {
            Store::open(&opts.db).map_err(|e| e.to_string())?
        };
        // No key yet = fresh database, any variant is fine.
        if let Some(existing) = store.get_meta("variant").map_err(|e| e.to_string())? {
            if existing != opts.variant.name() {
                return Err(format!(
                    "database {} was scanned with variant '{existing}', not '{}' — use a separate database per variant",
                    opts.db.display(),
                    opts.variant.name()
                ));
            }
        }
        store
            .set_meta("variant", opts.variant.name())
            .map_err(|e| e.to_string())?;
        // Fingerprints are only meaningful relative to their vector
        // set. If the set changes (v1 -> v2), old columns would be
        // compared against new-vector queries: refuse to mix.
        match store.get_meta("vectors").map_err(|e| e.to_string())? {
            Some(existing) if existing != VECTOR_SET => {
                return Err(format!(
                    "database {} was scanned with vector set '{existing}', not '{VECTOR_SET}' — fingerprints are not comparable; rescan with --create",
                    opts.db.display()
                ));
            }
            Some(_) => {}
            None => {
                // No key: either a fresh DB (fine) or a pre-meta DB
                // scanned with v1 vectors (not fine if it has data).
                if store.fragment_count().map_err(|e| e.to_string())? > 0 {
                    return Err(format!(
                        "database {} predates vector-set tracking (scanned with v1 vectors) — rescan with --create",
                        opts.db.display()
                    ));
                }
            }
        }
        store
            .set_meta("vectors", VECTOR_SET)
            .map_err(|e| e.to_string())?;
        drop(store);
    }

    // Phase A: find every image and decide which to scan. Only
    // (locator, hash) pairs are kept, so memory stays bounded for
    // large corpora; duplicates are resolved in input order so the
    // surviving locator (and thus each exemplar) is deterministic.
    let paths = expand_paths(&opts.files);
    let forced = opts.platform;
    let listed: Vec<Result<Vec<(String, String)>, String>> = paths
        .par_iter()
        .map(|p| {
            load_path(p, forced)
                .map(|imgs| imgs.into_iter().map(|i| (i.locator, i.sha256)).collect())
        })
        .collect();
    let mut outcome = ScanOutcome {
        images: 0,
        duplicate_images: 0,
        tallies: Tallies::default(),
        writer: BatchStats::default(),
        file_errors: Vec::new(),
    };
    let known = Store::open(&opts.db).map_err(|e| e.to_string())?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut keep: HashSet<String> = HashSet::new();
    for (path, res) in paths.iter().zip(&listed) {
        let items = match res {
            Ok(items) => items,
            Err(e) => {
                outcome.file_errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        for (locator, sha) in items {
            outcome.images += 1;
            let dup_in_run = !seen.insert(sha.clone());
            // Same content already stored under a *different* locator
            // (e.g. the ROM was scanned from another directory). The
            // same locator is rescanned, which keeps rescans idempotent.
            let dup_in_db = known
                .file_with_sha(sha)
                .map_err(|e| e.to_string())?
                .is_some_and(|existing| existing != *locator);
            if dup_in_run || dup_in_db {
                outcome.duplicate_images += 1;
            } else {
                keep.insert(locator.clone());
            }
        }
    }
    drop(known);

    let vecs = test_vectors();
    let noop = noop_fingerprints(&vecs);
    let (tx, rx) = mpsc::channel::<FileResult>();
    let db_path = opts.db.clone();

    // Single writer thread: owns the Store, one transaction per image.
    let writer = std::thread::spawn(move || -> Result<BatchStats, String> {
        let mut store = if std::path::Path::new(&db_path).exists() {
            Store::open(&db_path).map_err(|e| e.to_string())?
        } else {
            Store::create(&db_path).map_err(|e| e.to_string())?
        };
        let mut total = BatchStats::default();
        while let Ok(fr) = rx.recv() {
            if let Some(meta) = &fr.meta {
                // Register even fragment-less images so the catalog
                // knows they were scanned.
                store.register_file(meta).map_err(|e| e.to_string())?;
            }
            if fr.records.is_empty() {
                continue;
            }
            let stats = store
                .insert_batch(&fr.records)
                .map_err(|e| e.to_string())?;
            total.new_fragments += stats.new_fragments;
            total.existing_fragments += stats.existing_fragments;
            total.new_sources += stats.new_sources;
        }
        Ok(total)
    });

    // Phase B (rayon workers): reload each path that has a selected
    // image and scan those images, each with its own executor.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(opts.jobs.max(1))
        .build()
        .map_err(|e| e.to_string())?;

    let verbose = opts.verbose;
    let min_len = opts.min_len;
    let max_len = opts.max_len;
    let variant = opts.variant;
    let decode_first = opts.decode_first;
    let keep = &keep;

    let results: Vec<Vec<FileResult>> = pool.install(|| {
        paths
            .par_iter()
            .zip(listed.par_iter())
            .filter(|(_, l)| l.as_ref().is_ok_and(|v| v.iter().any(|(loc, _)| keep.contains(loc))))
            .map(|(path, _)| {
                let images = match load_path(path, forced) {
                    Ok(i) => i,
                    Err(e) => {
                        return vec![FileResult {
                            source: path.display().to_string(),
                            meta: None,
                            records: Vec::new(),
                            tallies: Tallies::default(),
                            error: Some(e),
                        }]
                    }
                };
                images
                    .into_iter()
                    .filter(|img| keep.contains(&img.locator))
                    .map(|img| {
                        let (records, tallies) =
                            scan_bytes(&img, &vecs, &noop, min_len, max_len, variant, decode_first);
                        if verbose {
                            eprintln!(
                                "#file {} bytes={} stored={} considered={}",
                                img.locator,
                                img.bytes.len(),
                                tallies.stored,
                                tallies.considered
                            );
                        }
                        FileResult {
                            source: img.locator.clone(),
                            meta: Some(FileMeta {
                                filename: img.locator,
                                platform: img.platform.name().to_string(),
                                sha256: img.sha256,
                                container: img.container,
                                member: img.member,
                                load_addr: img.base,
                                origin: img.origin.name().to_string(),
                                parent_id: None,
                            }),
                            records,
                            tallies,
                            error: None,
                        }
                    })
                    .collect()
            })
            .collect()
    });

    // Hand batches to the writer (in input order), then close the channel.
    for fr in results.into_iter().flatten() {
        outcome.tallies.add(&fr.tallies);
        if let Some(ref e) = fr.error {
            outcome.file_errors.push(format!("{}: {}", fr.source, e));
        }
        let _ = tx.send(fr);
    }
    drop(tx);

    outcome.writer = writer.join().map_err(|_| "writer thread panicked".to_string())??;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_store::Store;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_db() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "opcodesifter-scan-test-{}-{}.db",
            std::process::id(),
            n
        ))
    }

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "opcodesifter-scan-src-{}-{}",
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn opts(db: PathBuf, files: Vec<PathBuf>) -> ScanOptions {
        ScanOptions {
            db,
            create: true,
            files,
            verbose: false,
            jobs: 2,
            min_len: 2,
            max_len: 32,
            variant: CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        }
    }

    #[test]
    fn scan_65c02_finds_cmos65_only_opcodes() {
        // testdata/c02.bin: INC A; STA $20 | PHX; INC A; PLX
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/c02.bin");
        assert!(src.exists());
        let db = temp_db();
        let mut o = opts(db.clone(), vec![src.clone()]);
        o.variant = CpuVariant::Cmos65;
        let outcome = scan_files(&o).unwrap();
        assert!(outcome.file_errors.is_empty());
        let store = Store::open(&db).unwrap();
        assert_eq!(store.db_variant().unwrap(), "65c02");
        // INC A; STA $20 was stored with provenance from this file.
        let frags = store.export_clusters().unwrap();
        let found = frags.iter().flat_map(|c| &c.members).any(|m| m.insns == vec![0x1a, 0x85, 0x20]);
        assert!(found, "INC A; STA $20 must be stored under 65c02");
        // The variant guard rejects an NMOS scan into this DB.
        let mut guard_o = opts(db.clone(), vec![src.clone()]);
        guard_o.create = false;
        let err = match scan_files(&guard_o) {
            Err(e) => e,
            Ok(_) => panic!("expected variant guard error"),
        };
        assert!(err.contains("65c02"), "guard must mention stored variant: {err}");
        // And the same corpus under NMOS stores no INC A fragment
        // (0x1A is illegal there).
        let db2 = temp_db();
        let outcome2 = scan_files(&opts(db2.clone(), vec![src.clone()])).unwrap();
        let store2 = Store::open(&db2).unwrap();
        let _ = outcome2;
        let found2 = store2
            .export_clusters()
            .unwrap()
            .iter()
            .flat_map(|c| &c.members)
            .any(|m| m.insns == vec![0x1a, 0x85, 0x20]);
        assert!(!found2);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&db2);
    }

    #[test]
    fn vector_set_guard_rejects_stale_databases() {
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/golden.bin");
        let db = temp_db();
        scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        // Tamper: claim the DB was scanned with the v1 set.
        let store = Store::open(&db).unwrap();
        store.set_meta("vectors", "v1-random").unwrap();
        drop(store);
        let mut guard_o = opts(db.clone(), vec![src.clone()]);
        guard_o.create = false;
        let err = match scan_files(&guard_o) {
            Err(e) => e,
            Ok(_) => panic!("expected vector-set guard error"),
        };
        assert!(err.contains("v1-random") && err.contains("rescan"), "{err}");
        let _ = err;
        // --create wipes the slate and rescans cleanly.
        let mut o = opts(db.clone(), vec![src.clone()]);
        o.create = true;
        scan_files(&o).unwrap();
        let store = Store::open(&db).unwrap();
        assert_eq!(store.get_meta("vectors").unwrap().as_deref(), Some(VECTOR_SET));
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn decode_first_is_a_subset_of_every_offset() {
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/golden.bin");
        // Default scan collects every fragment.
        let db_all = temp_db();
        scan_files(&opts(db_all.clone(), vec![src.clone()])).unwrap();
        let all = Store::open(&db_all).unwrap().export_clusters().unwrap();
        let all_set: std::collections::HashSet<Vec<u8>> =
            all.iter().flat_map(|c| c.members.iter().map(|m| m.insns.clone())).collect();
        // Decode-first scan must find a subset (never anything new).
        let db_df = temp_db();
        let mut o = opts(db_df.clone(), vec![src.clone()]);
        o.decode_first = true;
        let outcome = scan_files(&o).unwrap();
        let df = Store::open(&db_df).unwrap().export_clusters().unwrap();
        let df_set: std::collections::HashSet<Vec<u8>> =
            df.iter().flat_map(|c| c.members.iter().map(|m| m.insns.clone())).collect();
        assert!(!df_set.is_empty());
        assert!(df_set.is_subset(&all_set));
        // It did skip some work: fewer windows considered.
        let db_all2 = temp_db();
        let outcome_all = scan_files(&opts(db_all2.clone(), vec![src.clone()])).unwrap();
        assert!(outcome.tallies.considered < outcome_all.tallies.considered);
        // The fragment at offset 0 (a real instruction start) is found.
        assert!(df_set.iter().any(|ins| ins.starts_with(&[0x18]))); // CLC first
        let _ = std::fs::remove_file(&db_all);
        let _ = std::fs::remove_file(&db_all2);
        let _ = std::fs::remove_file(&db_df);
    }

    #[test]
    fn scan_stores_fragments_with_provenance() {
        // LDA #$42 ; STA $20 ; INC $20 ; NOP-pad
        let src = temp_file("sample.bin", &[0xa9, 0x42, 0x85, 0x20, 0xe6, 0x20, 0xea, 0xea]);
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        assert!(outcome.file_errors.is_empty(), "{:?}", outcome.file_errors);
        assert!(outcome.tallies.stored > 0);
        assert!(outcome.writer.new_fragments > 0);

        let store = Store::open(&db).unwrap();
        assert!(store.fragment_count().unwrap() > 0);
        // Every stored fragment must have at least one source row
        // pointing at the file we scanned.
        let conn_count: i64 = {
            // query via a fresh connection through Store internals is
            // not exposed; use sources_for on id 1..=count instead.
            // (Single-file scan: ids are contiguous from 1.)
            store.fragment_count().unwrap()
        };
        let mut total_sources = 0usize;
        for id in 1..=conn_count {
            for filename in store.sources_for(id).unwrap() {
                total_sources += 1;
                assert_eq!(filename, src.display().to_string());
            }
        }
        assert!(total_sources > 0);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn scan_missing_file_is_reported_not_fatal() {
        let db = temp_db();
        let missing = PathBuf::from("/nonexistent/definitely-not-here.bin");
        let outcome = scan_files(&opts(db.clone(), vec![missing])).unwrap();
        assert_eq!(outcome.file_errors.len(), 1);
        assert!(outcome.file_errors[0].contains("read failed"));
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn scan_empty_file_stores_nothing() {
        let src = temp_file("empty.bin", &[]);
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        assert_eq!(outcome.tallies.stored, 0);
        assert_eq!(outcome.writer.new_fragments, 0);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn rescan_is_idempotent_for_fragments_but_keeps_provenance() {
        let src = temp_file("dup.bin", &[0xa9, 0x42, 0x85, 0x20]);
        let db = temp_db();
        let first = scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        let second = scan_files(&ScanOptions { create: false, ..opts(db.clone(), vec![src.clone()]) })
            .unwrap();
        assert!(first.writer.new_fragments > 0);
        assert_eq!(second.writer.new_fragments, 0);
        assert!(second.writer.existing_fragments > 0);
        // Same file already recorded: no duplicate sources.
        assert_eq!(second.writer.new_sources, 0);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn scan_records_file_metadata_and_exemplar_in_original_form() {
        // PRG loading at $C000: LDA $55 ; CLC ; ADC #1 ; STA $55
        // (the zero-page operand canonicalizes to $20).
        let routine = [0xa5, 0x55, 0x18, 0x69, 0x01, 0x85, 0x55];
        let mut prg = vec![0x00, 0xc0];
        prg.extend(routine);
        let src = temp_file("meta.prg", &prg);
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        assert!(outcome.file_errors.is_empty(), "{:?}", outcome.file_errors);
        assert_eq!((outcome.images, outcome.duplicate_images), (1, 0));

        let store = Store::open(&db).unwrap();
        let plats = store.file_platforms().unwrap();
        assert_eq!(plats.get(&src.display().to_string()).map(String::as_str), Some("c64"));

        // The fragment is stored canonically (operand $20), but its
        // exemplar keeps the real operand and the real address.
        let mut found = None;
        for id in 1..=store.fragment_count().unwrap() {
            if let Some(e) = store.exemplar_for(id).unwrap() {
                if e.orig_bytes == routine {
                    found = Some(e);
                }
            }
        }
        let e = found.expect("exemplar with original operand");
        assert_eq!((e.offset, e.orig_addr), (0, 0xc000));
        assert_eq!(e.filename, src.display().to_string());
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&src);
    }

    /// The soundness hazard behind Phase 3.2: `STA $D020` and `STA $0400`
    /// share one canonical fragment, but each file's `sources.hw_mask`
    /// remembers whether *its* occurrence touched hardware.
    #[test]
    fn hw_mask_distinguishes_canonically_identical_fragments() {
        // LDA $55; CLC; ADC #1; STA <target>   (PRG at $C000)
        let build = |name: &str, target: [u8; 2]| {
            let mut prg = vec![0x00, 0xc0, 0xa5, 0x55, 0x18, 0x69, 0x01, 0x8d];
            prg.extend(target);
            temp_file(name, &prg)
        };
        let vic = build("hw_vic.prg", [0x20, 0xd0]);
        let ram = build("hw_ram.prg", [0x00, 0x04]);
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![vic.clone(), ram.clone()])).unwrap();
        assert!(outcome.file_errors.is_empty(), "{:?}", outcome.file_errors);

        let store = Store::open(&db).unwrap();
        let vic_bit = 1u64 << 3; // vic is region 1: write bit = 2*1+1
        let mut shared = 0;
        for id in 1..=store.fragment_count().unwrap() {
            let masks = store.hw_masks_for(id).unwrap();
            // Ignore the indirect flag: misaligned windows can set it.
            let m: Vec<u64> = masks.iter().map(|(_, m)| *m & !HW_INDIRECT).collect();
            // Prefixes without the STA occur in both files with mask 0;
            // the ones including it must differ per file.
            if m.len() == 2 && m.iter().any(|&x| x != 0) {
                shared += 1;
                assert!(m.contains(&vic_bit) && m.contains(&0), "{m:?}");
            }
        }
        assert!(shared > 0, "expected a fragment occurring in both files");
        for p in [vic, ram, db] {
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn identical_images_are_scanned_once_even_across_scans() {
        let bytes = [0xa9, 0x42, 0x85, 0x20, 0xe6, 0x20];
        let a = temp_file("same_a.bin", &bytes);
        let b = temp_file("same_b.bin", &bytes);
        let c = temp_file("same_c.bin", &bytes);
        let db = temp_db();
        let first = scan_files(&opts(db.clone(), vec![a.clone(), b.clone()])).unwrap();
        assert_eq!((first.images, first.duplicate_images), (2, 1));
        // Another path with the same content, scanned into the existing DB.
        let second = scan_files(&ScanOptions { create: false, ..opts(db.clone(), vec![c.clone()]) })
            .unwrap();
        assert_eq!((second.images, second.duplicate_images), (1, 1));
        assert_eq!(second.writer.new_fragments + second.writer.existing_fragments, 0);
        let store = Store::open(&db).unwrap();
        // Only the first path was registered; first-listed wins.
        let plats = store.file_platforms().unwrap();
        assert_eq!(plats.len(), 1);
        assert!(plats.contains_key(&a.display().to_string()));
        for p in [a, b, c, db] {
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn container_members_scan_and_resolve_for_liveness() {
        // iNES mapper 0, 1x16K PRG: CLC; ADC $20; STA $20; LDA $20.
        let mut rom = vec![0u8; 16];
        rom[..4].copy_from_slice(b"NES\x1a");
        rom[4] = 1;
        let mut prg = vec![0xeau8; 16 * 1024];
        prg[..7].copy_from_slice(&[0x18, 0x65, 0x20, 0x85, 0x20, 0xa5, 0x20]);
        rom.extend(prg);
        let src = temp_file("cart.nes", &rom);
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![src.clone()])).unwrap();
        assert!(outcome.file_errors.is_empty(), "{:?}", outcome.file_errors);
        assert!(outcome.tallies.stored > 0);

        let store = Store::open(&db).unwrap();
        let locator = format!("{}#prg:0", src.display());
        assert_eq!(store.file_platforms().unwrap().get(&locator).map(String::as_str), Some("nes"));
        drop(store);

        // Liveness re-reads the image through its locator.
        let report = crate::liveness::run_liveness(&db, Some(1)).unwrap();
        assert!(report.file_errors.is_empty(), "{:?}", report.file_errors);
        assert!(report.computed > 0);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn directories_are_walked_for_known_extensions() {
        let dir = std::env::temp_dir().join(format!(
            "opcodesifter-dirscan-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.bin"), [0xa9, 0x01, 0x85, 0x20]).unwrap();
        std::fs::write(dir.join("sub").join("b.bin"), [0xa9, 0x02, 0x85, 0x20]).unwrap();
        std::fs::write(dir.join("notes.txt"), b"ignore me").unwrap();
        let db = temp_db();
        let outcome = scan_files(&opts(db.clone(), vec![dir.clone()])).unwrap();
        assert_eq!(outcome.images, 2);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&db);
    }
}
