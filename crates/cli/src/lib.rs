//! CLI library: scan (M2), query + export (M3), liveness +
//! promotion (Phase 2).
//!
//! Layout (DESIGN.md §7/§9): rayon workers scan files (each with
//! its own executor), send per-file batches of [`FragmentRecord`]s
//! over a channel to a single writer thread, which owns the
//! [`Store`] and inserts each batch in one transaction. Reject
//! reasons are tallied per file and aggregated.
//!
//! Query: [`query::parse_spec`] → [`query::fingerprint_for_spec`]
//! → SQL intersection in [`Store::query_by_fingerprint`].
//! Export: [`Store::export_clusters`] → Pareto filter → JSONL.

pub mod catalog;
pub mod export;
pub mod liveness;
pub mod optimize;
pub mod promote;
pub mod query;
pub mod scan;

pub use export::{export_jsonl, ExportSummary};
pub use liveness::{run_liveness, LivenessReport};
pub use optimize::{apply, find_opportunities, Opportunity, OptimizeReport};
pub use promote::{
    run_promote, Domain, LevelFilter, PromoteOptions, PromoteReport, MAX_EXHAUSTIVE,
};
pub use query::{fingerprint_for_spec, parse_spec, run_query, QuerySpec};
pub use scan::{scan_files, ScanOptions, ScanOutcome};
