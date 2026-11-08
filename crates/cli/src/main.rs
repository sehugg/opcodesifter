//! `opcodesifter` CLI.
//!
//! Exit codes (DESIGN.md §10): 0 ok, 1 usage/query error, 2 scan error.

use clap::{Parser, Subcommand};
use opcodesifter_cli::catalog::{list_by_tag, load_probes, run_tag};
use opcodesifter_cli::export::{export_jsonl, export_trusted};
use opcodesifter_cli::liveness::run_liveness;
use opcodesifter_cli::promote::{run_promote, LevelFilter, PromoteOptions};
use opcodesifter_cli::query::{apply_live_out, parse_spec, run_query};
use opcodesifter_cli::scan::{scan_files, ScanOptions};
use opcodesifter_core::fingerprint::Symbol;
use opcodesifter_core::opcode::disassemble_fragment;
use opcodesifter_store::Store;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "opcodesifter",
    about = "Mine 6502 corpora for reusable, behaviorally-fingerprinted snippets"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum CatalogCmd {
    /// Derive tags for every cluster (idempotent: replaces all
    /// `auto:*` tags, keeps `manual` ones; needs no rescan).
    Tag {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Extra directory of probe `*.json` files (a JSON array of
        /// {name, tag, spec}); the starter set is always included.
        #[arg(long)]
        probes: Option<PathBuf>,
    },
    /// List the clusters carrying a tag (e.g. `algo:mul10`, `hw:vic:w`).
    List {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Tag to list.
        #[arg(long)]
        tag: String,
        /// Maximum clusters to print.
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan corpus files into the fingerprint database.
    Scan {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Create the database schema before scanning.
        #[arg(long)]
        create: bool,
        /// Verbose per-file progress (stderr).
        #[arg(short, long)]
        verbose: bool,
        /// Worker threads (default: rayon default = #CPUs).
        #[arg(long)]
        jobs: Option<usize>,
        /// Minimum fragment length in bytes.
        #[arg(long, default_value_t = 2)]
        min_len: usize,
        /// Maximum fragment length in bytes.
        #[arg(long, default_value_t = 32)]
        max_len: usize,
        /// CPU variant: "nmos" (default) or "65c02". A database is
        /// bound to one variant; scanning with a different one errors.
        #[arg(long, default_value = "nmos")]
        variant: String,
        /// Decode-first discovery: only try fragments starting at
        /// discovered instruction boundaries (linear sweep + branch
        /// targets) instead of every byte offset.
        #[arg(long)]
        decode_first: bool,
        /// Force the platform used to open containers: apple2, c64,
        /// a26, nes or flat (default: detect from extension, magic
        /// bytes and directory names such as `c64/` or `Atari 2600/`).
        #[arg(long)]
        platform: Option<String>,
        /// Corpus files or directories to scan (directories are walked
        /// recursively for dsk/do/po/d64/prg/a26/nes/bin/rom).
        files: Vec<PathBuf>,
    },
    /// Query the database by function spec (JSON, DESIGN.md §9.1).
    Query {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Print a disassembly of each hit.
        #[arg(long)]
        disasm: bool,
        /// Maximum number of hits.
        #[arg(long)]
        limit: Option<usize>,
        /// Keep only hits live-out at some site (non-truncated)
        /// for these symbols, e.g. "A,z20" (DESIGN-phase2.md §2).
        #[arg(long)]
        live_out: Option<String>,
        /// Spec JSON, e.g. '{"inputs":{"A":"reg"},"outputs":{"A":"A+1"}}'
        spec: String,
    },
    /// Liveness post-pass (DESIGN-phase2.md §2.9 L4): fill the
    /// `contexts` table for all stored occurrences.
    Liveness {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Worker threads (default: rayon default = #CPUs).
        #[arg(long)]
        jobs: Option<usize>,
    },
    /// Catalog of interesting routines (DESIGN-phase3.md §3).
    Catalog {
        #[command(subcommand)]
        cmd: CatalogCmd,
    },
    /// Export clusters for optimizer consumers (JSONL, DESIGN.md §9.2).
    Export {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Output .jsonl file (one object per cluster).
        #[arg(long)]
        out: PathBuf,
        /// Export only clusters with a verified promotion rule
        /// (`exhaustive` or `dense`), with the proof included.
        #[arg(long)]
        trusted: bool,
    },
    /// Trusted-rule promotion (DESIGN-phase2.md §3.9 P4): prove
    /// cluster equivalence over explicit domains and record
    /// the verdicts in the `rules` table.
    Promote {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Worker threads (default: rayon default = #CPUs).
        #[arg(long)]
        jobs: Option<usize>,
        /// Only verify clusters with summed member freq >= this.
        #[arg(long)]
        freq_min: Option<i64>,
        /// Verify at most this many clusters (highest freq first).
        #[arg(long)]
        max_clusters: Option<usize>,
        /// Tier to attempt: "all" (default), "exhaustive", or "dense".
        #[arg(long)]
        level: Option<String>,
    },
    /// Disassemble hex bytes.
    Disasm {
        /// Hex bytes, e.g. "a9428520" (optional 0x prefix / spaces).
        hex: String,
    },
    /// List clusters with their Pareto-best member (M4).
    Clusters {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
    },
    /// Example optimizer consumer: rewrite target bytes to each
    /// cluster's best realization (M4). In-place only.
    Optimize {
        /// SQLite database path.
        #[arg(long)]
        db: PathBuf,
        /// Target file to rewrite (raw 6502 bytes).
        target: PathBuf,
        /// Write rewritten bytes here (default: report only).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write a JSON report here (default: stdout summary).
        #[arg(long)]
        json: Option<PathBuf>,
    },
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or(text.trim())
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if cleaned.len() % 2 != 0 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("\"{text}\" is not valid hex bytes"));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).map_err(|_| format!("bad hex pair {pair}"))?);
    }
    Ok(out)
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Scan {
            db,
            create,
            verbose,
            jobs,
            min_len,
            max_len,
            variant,
            decode_first,
            platform,
            files,
        } => {
            if min_len > max_len || min_len == 0 {
                eprintln!("error: require 1 <= --min-len <= --max-len");
                std::process::exit(2);
            }
            let Some(variant) = opcodesifter_core::opcode::CpuVariant::parse(&variant) else {
                eprintln!("error: unknown variant '{variant}' (expected nmos or 65c02)");
                std::process::exit(2);
            };
            let platform = match platform.as_deref() {
                None => None,
                Some(name) => match opcodesifter_loader::Platform::parse(name) {
                    Some(p) => Some(p),
                    None => {
                        eprintln!("error: unknown platform '{name}' (expected apple2, c64, a26, nes or flat)");
                        std::process::exit(2);
                    }
                },
            };
            let opts = ScanOptions {
                db,
                create,
                files,
                verbose,
                jobs: jobs.unwrap_or(0),
                min_len,
                max_len,
                variant,
                decode_first,
                platform,
            };
            match scan_files(&opts) {
                Ok(outcome) => {
                    outcome.tallies.print();
                    eprintln!(
                        "images: {} found, {} duplicate (skipped)",
                        outcome.images, outcome.duplicate_images
                    );
                    eprintln!(
                        "writer: new_fragments={} existing={} new_sources={}",
                        outcome.writer.new_fragments,
                        outcome.writer.existing_fragments,
                        outcome.writer.new_sources
                    );
                    for e in &outcome.file_errors {
                        eprintln!("error: {e}");
                    }
                    if !outcome.file_errors.is_empty() {
                        std::process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Query {
            db,
            disasm,
            limit,
            live_out: live_out_text,
            spec,
        } => {
            let live_out: Option<Vec<Symbol>> = match live_out_text {
                Some(text) => {
                    let mut syms = Vec::new();
                    for name in text.split(',') {
                        match Symbol::parse(name.trim()) {
                            Some(s) => syms.push(s),
                            None => {
                                eprintln!("error: unknown live-out symbol \"{name}\"");
                                std::process::exit(1);
                            }
                        }
                    }
                    if syms.is_empty() {
                        eprintln!("error: --live-out needs at least one symbol");
                        std::process::exit(1);
                    }
                    Some(syms)
                }
                None => None,
            };
            let spec = match parse_spec(&spec) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let store = match Store::open(&db) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let db_variant = store
                .db_variant()
                .ok()
                .and_then(|v| opcodesifter_core::opcode::CpuVariant::parse(&v))
                .unwrap_or_default();
            match run_query(&store, &spec, limit) {
                Ok(hits) => {
                    let hits = match &live_out {
                        Some(req) => match apply_live_out(&store, hits, req) {
                            Ok(h) => h,
                            Err(e) => {
                                eprintln!("error: {e}");
                                std::process::exit(1);
                            }
                        },
                        None => hits,
                    };
                    if hits.is_empty() {
                        println!("(no hits)");
                    }
                    for hit in hits {
                        let hex: String = hit.insns.iter().map(|b| format!("{b:02x}")).collect();
                        let sources: Vec<String> = hit.sources.clone();
                        println!(
                            "id={} len={} cycles={}-{} cluster={} insns={} sources=[{}]",
                            hit.id,
                            hit.len,
                            hit.cycles_min,
                            hit.cycles_max,
                            hit.cluster_id,
                            hex,
                            sources.join(", ")
                        );
                        if disasm {
                            for line in opcodesifter_core::opcode::disassemble_fragment_for(
                                db_variant, &hit.insns,
                            ) {
                                println!("  {line}");
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Liveness { db, jobs } => match run_liveness(&db, jobs) {
            Ok(report) => {
                println!(
                    "computed={} truncated={}",
                    report.computed, report.truncated
                );
                for e in &report.file_errors {
                    eprintln!("error: {e}");
                }
                if !report.file_errors.is_empty() {
                    std::process::exit(2);
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        },
        Cmd::Catalog { cmd } => match cmd {
            CatalogCmd::Tag { db, probes } => {
                let result = load_probes(probes.as_deref()).and_then(|p| run_tag(&db, &p));
                match result {
                    Ok(r) => {
                        println!("clusters={} tags_written={}", r.clusters, r.tags_written);
                        for ((name, n), (_, bad)) in r.probe_hits.iter().zip(&r.probe_refuted) {
                            println!("  probe {name}: {n} cluster(s) verified, {bad} refuted");
                        }
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                }
            }
            CatalogCmd::List { db, tag, limit } => match list_by_tag(&db, &tag, limit) {
                Ok(lines) => {
                    for l in &lines {
                        println!("{l}");
                    }
                    println!("{} cluster(s)", lines.len());
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            },
        },
        Cmd::Export { db, out, trusted } => {
            let store = match Store::open(&db) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let result = if trusted {
                export_trusted(&store, &out)
            } else {
                export_jsonl(&store, &out)
            };
            match result {
                Ok(summary) => {
                    eprintln!(
                        "export: clusters={} members={} pareto_members={} -> {}",
                        summary.clusters,
                        summary.members,
                        summary.pareto_members,
                        out.display()
                    );
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Promote {
            db,
            jobs,
            freq_min,
            max_clusters,
            level,
        } => {
            let filter = match level.as_deref() {
                None | Some("all") => LevelFilter::All,
                Some("exhaustive") => LevelFilter::Exhaustive,
                Some("dense") => LevelFilter::Dense,
                Some(other) => {
                    eprintln!(
                        "error: unknown level '{other}' (expected all, exhaustive, or dense)"
                    );
                    std::process::exit(2);
                }
            };
            let opts = PromoteOptions {
                jobs,
                freq_min,
                max_clusters,
                level: filter,
            };
            match run_promote(&db, &opts) {
                Ok(report) => {
                    println!(
                        "promote: exhaustive={} dense={} refuted={} already={} level-skipped={}",
                        report.exhaustive,
                        report.dense,
                        report.refuted,
                        report.skipped_already_verified,
                        report.skipped_level
                    );
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Clusters { db } => {
            let store = match Store::open(&db) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            match store.export_clusters() {
                Ok(clusters) => {
                    for cluster in &clusters {
                        let pareto = opcodesifter_cli::export::pareto_members(&cluster.members);
                        let best = opcodesifter_cli::export::best_member(&pareto);
                        let best_text = best
                            .map(|b| format!("best=frag{} {}B/{}cy", b.fragid, b.len, b.cycles_min))
                            .unwrap_or_else(|| "best=none".to_string());
                        let total_freq: i64 = cluster.members.iter().map(|m| m.freq).sum();
                        let outputs: Vec<String> =
                            cluster.fingerprint.keys().map(|s| s.as_str()).collect();
                        println!(
                            "cluster={} members={} pareto={} total_freq={} outputs=[{}] {}",
                            cluster.cluster_id,
                            cluster.members.len(),
                            pareto.len(),
                            total_freq,
                            outputs.join(","),
                            best_text
                        );
                    }
                    if clusters.is_empty() {
                        println!("(no clusters)");
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Optimize {
            db,
            target,
            out,
            json,
        } => {
            let store = match Store::open(&db) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let bytes = match std::fs::read(&target) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {}: read failed: {e}", target.display());
                    std::process::exit(1);
                }
            };
            match opcodesifter_cli::find_opportunities(&store, &bytes) {
                Ok(report) => {
                    for opp in &report.opportunities {
                        println!(
                            "offset={} cluster={} member=frag{} {}B/{}cy -> best=frag{} {}B/{}cy saving={} freq={} applicable={}",
                            opp.offset,
                            opp.cluster_id,
                            opp.member_fragid,
                            opp.member.len(),
                            opp.member_cycles,
                            opp.best_fragid,
                            opp.best.len(),
                            opp.best_cycles,
                            opp.saving,
                            opp.freq,
                            opp.applicable
                        );
                    }
                    println!(
                        "opportunities={} applied={} skipped_longer={} total_saving={} freq_weighted_saving={}",
                        report.opportunities.len(),
                        report.applied,
                        report.skipped_longer,
                        report.total_saving,
                        report.freq_weighted_saving
                    );
                    if let Some(json_path) = &json {
                        let value = serde_json::json!({
                            "target": target.display().to_string(),
                            "opportunities": report.opportunities.iter().map(|o| serde_json::json!({
                                "offset": o.offset,
                                "cluster": o.cluster_id,
                                "member_fragid": o.member_fragid,
                                "member": o.member,
                                "member_cycles": o.member_cycles,
                                "best_fragid": o.best_fragid,
                                "best": o.best,
                                "best_cycles": o.best_cycles,
                                "saving": o.saving,
                                "freq": o.freq,
                                "applicable": o.applicable,
                            })).collect::<Vec<_>>(),
                            "total_saving": report.total_saving,
                            "freq_weighted_saving": report.freq_weighted_saving,
                            "applied": report.applied,
                            "skipped_longer": report.skipped_longer,
                        });
                        let text = serde_json::to_string_pretty(&value).unwrap();
                        if let Err(e) = std::fs::write(json_path, format!("{text}\n")) {
                            eprintln!("error: {}: {e}", json_path.display());
                            std::process::exit(1);
                        }
                    }
                    if let Some(out_path) = &out {
                        let rewritten = opcodesifter_cli::apply(&bytes, &report);
                        if let Err(e) = std::fs::write(out_path, &rewritten) {
                            eprintln!("error: {}: {e}", out_path.display());
                            std::process::exit(1);
                        }
                        eprintln!("wrote {} bytes -> {}", rewritten.len(), out_path.display());
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Disasm { hex } => match hex_bytes(&hex) {
            Ok(bytes) => {
                if bytes.is_empty() {
                    eprintln!("error: no bytes given");
                    std::process::exit(1);
                }
                for line in disassemble_fragment(&bytes) {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        },
    }
}
