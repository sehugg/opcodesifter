//! Trusted-rule promotion (DESIGN-phase2.md §3): verify that
//! every member of a cluster is equivalent over an explicit
//! domain, and record the verdict as a `rules` row.
//!
//! The claim (see §3.2): for all assignments to the domain
//! symbols, with all memory outside the domain set to the base
//! pattern (zero for exhaustive), every member executes
//! successfully (terminates, balanced SP, D clear), agrees on
//! all output symbols, and agrees on the final-SP class.
//!
//! Tiers: **exhaustive** (domain ≤ 2^20, no indexed/indirect
//! addressing) and **dense** (structured sampling, everything
//! else). A mismatch — output byte, SP class, or a member
//! failing where another succeeds — is a **refutation** and
//! is recorded with the counterexample assignment.

use crate::query::QuerySpec;
use opcodesifter_core::executor::Executor;
use opcodesifter_core::fingerprint::{default_value, Outputs, Symbol};
use opcodesifter_core::opcode::{mem_access, opcode_for, reg_use_def, CpuVariant, MemRef, BIT_SP};
use opcodesifter_core::vector::{test_vectors, TestVector, REG_SEED_BASE};
use opcodesifter_executor_6502::AnyExecutor;
use opcodesifter_store::{ClusterMember, Rule, Store};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// Exhaustive-tier assignment cap (DESIGN-phase2.md §6).
pub const MAX_EXHAUSTIVE: u64 = 1 << 20;
/// Dense-tier sample budget per cluster.
pub const DENSE_SAMPLES: u64 = 1 << 18;

/// The static equivalence domain of a cluster (§3.3).
#[derive(Clone, Debug)]
pub struct Domain {
    /// Register/flag read mask (static, over all members).
    pub regs: u8,
    /// Scalar memory symbols (canonical space) in the domain.
    pub mem: Vec<Symbol>,
    /// Whether SP is enumerated as a domain dimension.
    pub sp: bool,
    /// Whether any member uses indexed/indirect addressing
    /// (dense-only; the touched byte is outside any scalar
    /// domain, so exhaustive would prove a weaker claim).
    pub indexed: bool,
}

impl Domain {
    /// Total number of assignments in the domain.
    pub fn size(&self) -> u64 {
        let mut size: u64 = 1;
        for sym in domain_symbols(self) {
            size = size.saturating_mul(sym_width(sym));
        }
        if self.sp {
            size = size.saturating_mul(256);
        }
        size
    }

    /// Eligible for the exhaustive tier: small domain and no
    /// indexed/indirect addressing.
    pub fn exhaustive_eligible(&self) -> bool {
        !self.indexed && self.size() <= MAX_EXHAUSTIVE
    }

    /// The domain as storable tokens (`Symbol::as_str` plus
    /// `"SP"`).
    pub fn tokens(&self) -> Vec<String> {
        let mut tokens: Vec<String> = domain_symbols(self).iter().map(|s| s.as_str()).collect();
        if self.sp {
            tokens.push("SP".to_string());
        }
        tokens
    }
}

fn sym_width(sym: Symbol) -> u64 {
    match sym {
        Symbol::C | Symbol::Z | Symbol::N | Symbol::V => 2,
        _ => 256,
    }
}

/// Scalar domain symbols: read registers/flags + memory.
fn domain_symbols(domain: &Domain) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut add = |bit: u8, sym: Symbol| {
        if domain.regs & bit != 0 {
            out.push(sym);
        }
    };
    add(opcodesifter_core::opcode::BIT_A, Symbol::A);
    add(opcodesifter_core::opcode::BIT_X, Symbol::X);
    add(opcodesifter_core::opcode::BIT_Y, Symbol::Y);
    add(opcodesifter_core::opcode::BIT_C, Symbol::C);
    add(opcodesifter_core::opcode::BIT_Z, Symbol::Z);
    add(opcodesifter_core::opcode::BIT_N, Symbol::N);
    add(opcodesifter_core::opcode::BIT_V, Symbol::V);
    out.extend(domain.mem.iter().copied());
    out
}

/// Static domain of `members` (canonical bytes) under `variant`:
/// the register/flag read set (§1 use/def) plus exact memory
/// references. `observed` adds runtime-tagged inputs from the
/// standard vectors (dense tier only; for exhaustive-eligible
/// clusters the static set is already a superset of runtime
/// reads, so observed is ignored there — callers pass `&[]`).
pub fn domain_for(members: &[ClusterMember], variant: CpuVariant, observed: &[Symbol]) -> Domain {
    let indexed = members.iter().any(|m| has_indexed(m, variant));
    let mut regs = 0u8;
    let mut sp = false;
    let mut mem = BTreeSet::new();
    for member in members {
        let bytes = &member.insns;
        let mut i = 0usize;
        while i < bytes.len() {
            let op = opcode_for(variant, bytes[i]);
            let len = op.len as usize;
            if len == 0 || i + len > bytes.len() {
                break;
            }
            let ud = reg_use_def(op);
            regs |= ud.reads & !BIT_SP;
            if (ud.reads | ud.writes) & BIT_SP != 0 {
                sp = true;
            }
            let access = mem_access(op, &bytes[i..i + len]);
            for r in access.reads.iter().chain(access.writes.iter()) {
                if let MemRef::Exact(addr) = r {
                    mem.insert(Symbol::of_address(*addr));
                }
            }
            i += len;
        }
    }
    let mut mem: Vec<Symbol> = mem.into_iter().collect();
    for sym in observed {
        if matches!(
            sym,
            Symbol::Zp(_) | Symbol::Abs(_) | Symbol::IndexedAbs(_, _)
        ) && !mem.contains(sym)
        {
            mem.push(*sym);
        }
    }
    mem.sort();
    Domain {
        regs,
        mem,
        sp,
        indexed,
    }
}

fn has_indexed(member: &ClusterMember, variant: CpuVariant) -> bool {
    let bytes = &member.insns;
    let mut i = 0usize;
    while i < bytes.len() {
        let op = opcode_for(variant, bytes[i]);
        let len = op.len as usize;
        if len == 0 || i + len > bytes.len() {
            break;
        }
        if op.mode.is_indexed_or_indirect() {
            return true;
        }
        i += len;
    }
    false
}

// ---------------------------------------------------------------- assignments

#[derive(Clone, Debug)]
struct Assignment {
    /// Value for each domain symbol (in domain order).
    values: Vec<u8>,
    sp: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    Zero,
    Ramp,
    Checker,
    Random(u32),
}

fn base_image(kind: Base) -> TestVector {
    match kind {
        Base::Zero => TestVector::constant(0),
        Base::Ramp => TestVector::ramp(false),
        Base::Checker => TestVector::checkerboard(),
        Base::Random(seed) => TestVector::random(seed),
    }
}

/// Poke an assignment into a reusable base vector: registers
/// from the assignment (non-domain regs 0), memory at domain
/// symbols. Returns the saved (offset, value) slots for
/// [`restore`]. Recomputing a 64 KiB pattern per assignment
/// (e.g. a ramp) is ~100x slower than the run itself, so the
/// base patterns are built once and poked/restored.
fn vec_for(base: &mut TestVector, domain: &Domain, assign: &Assignment) -> Vec<(usize, u8)> {
    let syms = domain_symbols(domain);
    let mut saved: Vec<(usize, u8)> = (0..5)
        .map(|i| (REG_SEED_BASE + i, base.mem[REG_SEED_BASE + i]))
        .collect();
    let mut a = 0u8;
    let mut x = 0u8;
    let mut y = 0u8;
    let mut flags = 0u8;
    let poke = |base: &mut TestVector, saved: &mut Vec<(usize, u8)>, addr: usize, val: u8| {
        saved.push((addr, base.mem[addr]));
        base.mem[addr] = val;
    };
    for (sym, val) in syms.iter().zip(assign.values.iter()) {
        match sym {
            Symbol::A => a = *val,
            Symbol::X => x = *val,
            Symbol::Y => y = *val,
            Symbol::C => flags |= (*val).clamp(0, 1),
            Symbol::Z => flags |= (*val).clamp(0, 1) << 1,
            Symbol::N => flags |= (*val).clamp(0, 1) << 7,
            Symbol::V => flags |= (*val).clamp(0, 1) << 6,
            Symbol::Zp(b) => poke(base, &mut saved, *b as usize, *val),
            Symbol::Abs(addr) => poke(base, &mut saved, *addr as usize, *val),
            Symbol::IndexedAbs(p, o) => {
                poke(base, &mut saved, ((*p as usize) << 8) | (*o as usize), *val)
            }
        }
    }
    let sp = if domain.sp { assign.sp } else { 0xff };
    for (i, r) in [a, x, y, flags, sp].iter().enumerate() {
        base.mem[REG_SEED_BASE + i] = *r;
    }
    saved
}

fn restore(base: &mut TestVector, saved: &[(usize, u8)]) {
    for (addr, val) in saved {
        base.mem[*addr] = *val;
    }
}

/// The `i`-th assignment in mixed-radix order (SP is the
/// outermost dimension when present).
fn assignment_at(domain: &Domain, i: u64) -> Assignment {
    let syms = domain_symbols(domain);
    let mut rest = i;
    let mut values = Vec::with_capacity(syms.len());
    for sym in &syms {
        let w = sym_width(*sym);
        values.push((rest % w) as u8);
        rest /= w;
    }
    let sp = if domain.sp { (rest % 256) as u8 } else { 0xff };
    Assignment { values, sp }
}

// ---------------------------------------------------------------- comparison

/// First output symbol on which two results disagree (union
/// of keys; missing = base-image default, like fingerprints).
fn outputs_disagree(a: &Outputs, b: &Outputs, vec: &TestVector) -> Option<Symbol> {
    let mut keys: Vec<&Symbol> = a.values.keys().collect();
    for k in b.values.keys() {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    for sym in keys {
        let va = a
            .values
            .get(sym)
            .copied()
            .unwrap_or_else(|| default_value(vec, *sym));
        let vb = b
            .values
            .get(sym)
            .copied()
            .unwrap_or_else(|| default_value(vec, *sym));
        if va != vb {
            return Some(*sym);
        }
    }
    None
}

#[derive(Clone, Debug)]
enum Verdict {
    Verified,
    Refuted(String),
}

/// Run all members on one assignment; compare against the
/// first member. `None` = agreement.
fn check_assignment(
    exec: &mut AnyExecutor,
    members: &[ClusterMember],
    domain: &Domain,
    assign: &Assignment,
    base: &mut TestVector,
) -> Option<String> {
    let saved = vec_for(base, domain, assign);
    let mut results: Vec<Outputs> = Vec::with_capacity(members.len());
    for member in members {
        match exec.run(&member.insns, &*base) {
            Ok(out) => results.push(out),
            Err(e) => {
                return Some(format!("frag {} failed ({e:?})", member.fragid));
            }
        }
    }
    if members.is_empty() {
        return None;
    }
    for (idx, other) in results.iter().enumerate().skip(1) {
        if let Some(sym) = outputs_disagree(&results[0], other, &*base) {
            return Some(format!(
                "symbol {sym:?} differs: frag {} vs frag {}",
                members[0].fragid, members[idx].fragid
            ));
        }
        if results[0].sp_class != other.sp_class {
            return Some(format!(
                "SP class differs: frag {} ({}) vs frag {} ({})",
                members[0].fragid, results[0].sp_class, members[idx].fragid, other.sp_class
            ));
        }
    }
    restore(base, &saved);
    None
}

fn fmt_assignment(domain: &Domain, assign: &Assignment) -> String {
    let syms = domain_symbols(domain);
    let mut parts: Vec<String> = syms
        .iter()
        .zip(assign.values.iter())
        .map(|(s, v)| format!("{}={:#04x}", s.as_str(), v))
        .collect();
    if domain.sp {
        parts.push(format!("SP={:#04x}", assign.sp));
    }
    parts.join(", ")
}

// ---------------------------------------------------------------- tiers

fn verify_exhaustive(
    exec: &mut AnyExecutor,
    members: &[ClusterMember],
    domain: &Domain,
) -> Verdict {
    let n = domain.size();
    let mut base = base_image(Base::Zero);
    for i in 0..n {
        let assign = assignment_at(domain, i);
        if let Some(why) = check_assignment(exec, members, domain, &assign, &mut base) {
            return Verdict::Refuted(format!(
                "assignment {{{}}} -> {why}",
                fmt_assignment(domain, &assign)
            ));
        }
    }
    Verdict::Verified
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0.max(1);
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn verify_dense(exec: &mut AnyExecutor, members: &[ClusterMember], domain: &Domain) -> Verdict {
    let syms = domain_symbols(domain);
    let mut samples = 0u64;
    let mut base = base_image(Base::Zero);
    // Structured corners: all-0x00, all-0xff, all-0x80, all-0x01.
    for fill in [0x00u8, 0xff, 0x80, 0x01] {
        let assign = Assignment {
            values: vec![fill & 1; syms.len()],
            sp: fill,
        };
        samples += 1;
        if let Some(why) = check_assignment(exec, members, domain, &assign, &mut base) {
            return Verdict::Refuted(format!(
                "assignment {{{}}} -> {why}",
                fmt_assignment(domain, &assign)
            ));
        }
    }
    // Single-dimension sweeps.
    for dim in 0..syms.len() {
        for v in 0..=255u8 {
            let mut values = vec![0u8; syms.len()];
            if sym_width(syms[dim]) == 2 {
                for bit in [0u8, 1] {
                    values[dim] = bit;
                    let assign = Assignment {
                        values: values.clone(),
                        sp: v,
                    };
                    samples += 1;
                    if let Some(why) = check_assignment(exec, members, domain, &assign, &mut base) {
                        return Verdict::Refuted(format!(
                            "assignment {{{}}} -> {why}",
                            fmt_assignment(domain, &assign)
                        ));
                    }
                }
            } else {
                values[dim] = v;
                let assign = Assignment { values, sp: v };
                samples += 1;
                if let Some(why) = check_assignment(exec, members, domain, &assign, &mut base) {
                    return Verdict::Refuted(format!(
                        "assignment {{{}}} -> {why}",
                        fmt_assignment(domain, &assign)
                    ));
                }
            }
        }
    }
    // Uniform samples with rotated base patterns (indexed reads
    // see varied data outside the domain).
    let mut rng = XorShift(0x9e3779b97f4a7c15 ^ domain.size().wrapping_mul(0x85ebca6b));
    // Precomputed base images (zero / ramp / checkerboard /
    // random) so indexed reads see varied data outside the
    // domain without paying a 64 KiB pattern fill per sample.
    let mut bases: Vec<TestVector> = [Base::Zero, Base::Ramp, Base::Checker, Base::Random(7)]
        .iter()
        .map(|b| base_image(*b))
        .collect();
    let mut k = 0u64;
    while samples < DENSE_SAMPLES {
        let values: Vec<u8> = syms
            .iter()
            .map(|s| (rng.next() % sym_width(*s)) as u8)
            .collect();
        let assign = Assignment {
            values,
            sp: (rng.next() % 256) as u8,
        };
        k += 1;
        samples += 1;
        let idx = (k % bases.len() as u64) as usize;
        if let Some(why) = check_assignment(exec, members, domain, &assign, &mut bases[idx]) {
            return Verdict::Refuted(format!(
                "assignment {{{}}} -> {why}",
                fmt_assignment(domain, &assign)
            ));
        }
    }
    Verdict::Verified
}

// ---------------------------------------------------------------- spec check

/// Spec verification (DESIGN-phase3.md §3): unlike the tiers above, which
/// compare cluster members *with each other*, this checks one fragment
/// against a query-DSL spec: every listed output must equal the spec
/// expression on every sampled assignment of the spec's inputs.
/// Spaces up to this size are enumerated; larger ones are sampled.
pub const SPEC_EXHAUSTIVE_MAX: u64 = 1 << 18;
/// Random samples drawn for a space too large to enumerate (on top of
/// corner and single-dimension sweeps).
pub const SPEC_SAMPLES: u64 = 1 << 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecVerdict {
    /// Holds on the whole space (`exhaustive:N`) or on all samples.
    Verified(String),
    /// Counterexample description.
    Refuted(String),
}

/// Domain made of exactly the spec's declared inputs (not derived from
/// the fragment): other memory stays at the base-image value.
fn spec_domain(spec: &QuerySpec) -> Domain {
    let mut regs = 0u8;
    let mut mem = Vec::new();
    for sym in spec.inputs.keys() {
        use opcodesifter_core::opcode::{BIT_A, BIT_C, BIT_N, BIT_V, BIT_X, BIT_Y, BIT_Z};
        match sym {
            Symbol::A => regs |= BIT_A,
            Symbol::X => regs |= BIT_X,
            Symbol::Y => regs |= BIT_Y,
            Symbol::C => regs |= BIT_C,
            Symbol::Z => regs |= BIT_Z,
            Symbol::N => regs |= BIT_N,
            Symbol::V => regs |= BIT_V,
            _ => mem.push(*sym),
        }
    }
    mem.sort();
    Domain { regs, mem, sp: false, indexed: false }
}

/// Run `insns` on one assignment and compare with the spec.
fn check_spec_assignment(
    exec: &mut AnyExecutor,
    insns: &[u8],
    spec: &QuerySpec,
    domain: &Domain,
    assign: &Assignment,
    base: &mut TestVector,
) -> Option<String> {
    let saved = vec_for(base, domain, assign);
    let env: std::collections::HashMap<Symbol, u32> = domain_symbols(domain)
        .into_iter()
        .zip(assign.values.iter().map(|v| *v as u32))
        .collect();
    let why = match exec.run(insns, &*base) {
        Err(e) => Some(format!("run failed ({e:?})")),
        Ok(out) => spec.outputs.iter().find_map(|(sym, expr)| {
            let want = expr.eval(&env) as u8;
            let got = out.values.get(sym).copied().unwrap_or_else(|| default_value(&*base, *sym));
            (want != got).then(|| format!("{} = {got:#04x}, spec says {want:#04x}", sym.as_str()))
        }),
    };
    restore(base, &saved);
    why.map(|w| format!("assignment {{{}}} -> {w}", fmt_assignment(domain, assign)))
}

/// Verify `insns` against `spec`. Memory outside the spec's inputs takes
/// each of four base images in rotation, so a fragment that depends on
/// scratch state it never initialized is caught.
pub fn verify_spec(insns: &[u8], variant: CpuVariant, spec: &QuerySpec) -> SpecVerdict {
    let domain = spec_domain(spec);
    let syms = domain_symbols(&domain);
    let mut exec = AnyExecutor::for_variant(variant);
    let mut bases: Vec<TestVector> = [Base::Zero, Base::Ramp, Base::Checker, Base::Random(7)]
        .iter()
        .map(|b| base_image(*b))
        .collect();
    let mut k = 0usize;
    let mut check = |assign: Assignment| {
        let idx = k % bases.len();
        k += 1;
        check_spec_assignment(&mut exec, insns, spec, &domain, &assign, &mut bases[idx])
    };
    let n = domain.size();
    if n <= SPEC_EXHAUSTIVE_MAX {
        for i in 0..n {
            if let Some(why) = check(assignment_at(&domain, i)) {
                return SpecVerdict::Refuted(why);
            }
        }
        return SpecVerdict::Verified(format!("exhaustive:{n}"));
    }
    let mut samples = 0u64;
    let mut run = |values: Vec<u8>, samples: &mut u64| {
        *samples += 1;
        check(Assignment { values, sp: 0xff })
    };
    // Corners: every dimension at the same edge value.
    for fill in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
        let values = syms.iter().map(|s| (fill as u64 % sym_width(*s)) as u8).collect();
        if let Some(why) = run(values, &mut samples) {
            return SpecVerdict::Refuted(why);
        }
    }
    // One dimension swept, the rest at 0 and at 0xff (flags: 0 and 1).
    for dim in 0..syms.len() {
        for rest in [0x00u8, 0xff] {
            for v in 0..sym_width(syms[dim]) {
                let mut values: Vec<u8> =
                    syms.iter().map(|s| (rest as u64 % sym_width(*s)) as u8).collect();
                values[dim] = v as u8;
                if let Some(why) = run(values, &mut samples) {
                    return SpecVerdict::Refuted(why);
                }
            }
        }
    }
    let mut rng = XorShift(0x9e3779b97f4a7c15 ^ n.wrapping_mul(0x85ebca6b));
    for _ in 0..SPEC_SAMPLES {
        let values = syms.iter().map(|s| (rng.next() % sym_width(*s)) as u8).collect();
        if let Some(why) = run(values, &mut samples) {
            return SpecVerdict::Refuted(why);
        }
    }
    SpecVerdict::Verified(format!("dense:{samples} samples"))
}

// ---------------------------------------------------------------- driver

#[derive(Clone, Copy, Default)]
pub struct PromoteOptions {
    pub jobs: Option<usize>,
    /// Verify only clusters whose summed member freq ≥ this.
    pub freq_min: Option<i64>,
    /// Cap the number of clusters attempted (highest freq first).
    pub max_clusters: Option<usize>,
    /// Which tiers to attempt.
    pub level: LevelFilter,
}

#[derive(Clone, Copy, Default)]
pub enum LevelFilter {
    #[default]
    All,
    Exhaustive,
    Dense,
}

#[derive(Debug)]
pub struct PromoteReport {
    pub exhaustive: usize,
    pub dense: usize,
    pub refuted: usize,
    pub skipped_already_verified: usize,
    /// Skipped by the `--level` filter.
    pub skipped_level: usize,
}

enum ClusterOutcome {
    Rule(Rule),
    SkipAlready,
    SkipLevel,
}

pub fn run_promote(db_path: &Path, opts: &PromoteOptions) -> Result<PromoteReport, String> {
    let store = Store::open(db_path).map_err(|e| e.to_string())?;
    let variant = store
        .db_variant()
        .ok()
        .and_then(|v| CpuVariant::parse(&v))
        .unwrap_or_default();
    let existing: HashSet<i64> = store
        .all_rules()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| r.cluster_id)
        .collect();
    let clusters = store.export_clusters().map_err(|e| e.to_string())?;

    let mut work: Vec<(i64, i64, Vec<ClusterMember>)> = clusters
        .into_iter()
        .map(|c| {
            let freq: i64 = c.members.iter().map(|m| m.freq).sum();
            (c.cluster_id, freq, c.members)
        })
        .filter(|(_, freq, _)| opts.freq_min.map(|m| *freq >= m).unwrap_or(true))
        .collect();
    // Highest frequency first (budget-limited runs prove the
    // most valuable clusters); stable tie-break for determinism.
    work.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if let Some(n) = opts.max_clusters {
        work.truncate(n);
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(opts.jobs.unwrap_or(0).max(1))
        .build()
        .map_err(|e| e.to_string())?;
    let queue: Vec<(i64, Vec<ClusterMember>)> = work
        .into_iter()
        .map(|(cid, _, members)| (cid, members))
        .collect();
    let outcomes: Vec<ClusterOutcome> = pool.install(|| {
        queue
            .par_iter()
            .map(|(cluster_id, members)| {
                verify_cluster(*cluster_id, members, variant, opts.level, &existing)
            })
            .collect()
    });

    let mut report = PromoteReport {
        exhaustive: 0,
        dense: 0,
        refuted: 0,
        skipped_already_verified: 0,
        skipped_level: 0,
    };
    for outcome in outcomes {
        match outcome {
            ClusterOutcome::Rule(rule) => {
                match rule.level.as_str() {
                    "exhaustive" => report.exhaustive += 1,
                    "dense" => report.dense += 1,
                    _ => report.refuted += 1,
                }
                store.record_rule(&rule).map_err(|e| e.to_string())?;
            }
            ClusterOutcome::SkipAlready => report.skipped_already_verified += 1,
            ClusterOutcome::SkipLevel => report.skipped_level += 1,
        }
    }
    Ok(report)
}

fn verify_cluster(
    cluster_id: i64,
    members: &[ClusterMember],
    variant: CpuVariant,
    filter: LevelFilter,
    existing: &HashSet<i64>,
) -> ClusterOutcome {
    if existing.contains(&cluster_id) {
        return ClusterOutcome::SkipAlready;
    }
    let indexed = members.iter().any(|m| has_indexed(m, variant));
    let observed = observed_inputs(members, variant);
    let domain = domain_for(members, variant, &observed);
    let eligible = domain.exhaustive_eligible();
    match filter {
        LevelFilter::Exhaustive => {
            if !eligible {
                return ClusterOutcome::SkipLevel;
            }
        }
        LevelFilter::Dense => {
            if eligible {
                return ClusterOutcome::SkipLevel;
            }
        }
        LevelFilter::All => {}
    }
    let mut exec = AnyExecutor::for_variant(variant);
    let (level, verdict, method) = if eligible {
        let v = verify_exhaustive(&mut exec, members, &domain);
        ("exhaustive", v, format!("exhaustive:{}", domain.size()))
    } else {
        let v = verify_dense(&mut exec, members, &domain);
        ("dense", v, format!("dense:{} samples", DENSE_SAMPLES))
    };
    let _ = indexed;
    let (level, method, counterexample) = match verdict {
        Verdict::Verified => (level.to_string(), method, None),
        Verdict::Refuted(why) => ("refuted".to_string(), method, Some(why)),
    };
    ClusterOutcome::Rule(Rule {
        cluster_id,
        level: level.to_string(),
        inputs: domain.tokens(),
        method,
        counterexample,
    })
}

/// Runtime-tagged inputs over the standard vectors.
fn observed_inputs(members: &[ClusterMember], variant: CpuVariant) -> Vec<Symbol> {
    let vecs = test_vectors();
    let mut exec = AnyExecutor::for_variant(variant);
    let mut inputs = BTreeSet::new();
    for member in members {
        for vec in &vecs {
            if let Ok(out) = exec.run(&member.insns, vec) {
                inputs.extend(out.inputs);
            }
        }
    }
    inputs.into_iter().collect()
}

#[cfg(test)]
#[path = "promote_driver_tests.rs"]
mod promote_driver_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::opcode::CpuVariant;

    fn member(insns: Vec<u8>) -> ClusterMember {
        ClusterMember {
            fragid: 0,
            insns,
            len: 0,
            cycles_min: 0,
            cycles_max: 0,
            n_inputs: 0,
            freq: 1,
        }
    }

    #[test]
    fn domain_of_adc_fragment() {
        let members = vec![member(vec![0x18, 0x65, 0x20, 0x85, 0x20])];
        let domain = domain_for(&members, CpuVariant::Nmos, &[]);
        // CLC; ADC $20; STA $20 reads A, C and z20($20).
        assert_eq!(domain.size(), 256 * 2 * 256);
        assert!(domain.exhaustive_eligible());
        let tokens = domain.tokens();
        assert!(tokens.iter().any(|t| t == "A"));
        assert!(tokens.iter().any(|t| t == "C"));
        assert!(tokens.iter().any(|t| t == "z20"));
        assert!(!domain.sp);
    }

    #[test]
    fn indexed_fragment_is_dense_only() {
        let members = vec![member(vec![0xbd, 0x00, 0x40])]; // LDA $4000,X
        let domain = domain_for(&members, CpuVariant::Nmos, &[]);
        assert!(domain.indexed);
        assert!(!domain.exhaustive_eligible());
    }

    #[test]
    fn exhaustive_verifies_equivalent_pair() {
        let members = vec![member(vec![0x0a]), member(vec![0x0a, 0xea])]; // ASL A / ASL A; NOP
        let domain = domain_for(&members, CpuVariant::Nmos, &[]);
        let mut exec = AnyExecutor::for_variant(CpuVariant::Nmos);
        match verify_exhaustive(&mut exec, &members, &domain) {
            Verdict::Verified => {}
            Verdict::Refuted(why) => panic!("should verify: {why}"),
        }
    }

    #[test]
    fn exhaustive_refutes_sp_class_difference() {
        // LDA $20; RTS vs LDA $20: identical fingerprints
        // (sp_class is not fingerprinted) but different final-SP
        // classes — promotion separates them.
        let members = vec![member(vec![0xa5, 0x20, 0x60]), member(vec![0xa5, 0x20])];
        let domain = domain_for(&members, CpuVariant::Nmos, &[]);
        let mut exec = AnyExecutor::for_variant(CpuVariant::Nmos);
        match verify_exhaustive(&mut exec, &members, &domain) {
            Verdict::Refuted(why) => assert!(why.contains("SP class"), "{why}"),
            Verdict::Verified => panic!("must refute"),
        }
    }

    #[test]
    fn exhaustive_verifies_branch_pair() {
        // BEQ over; over: vs BRA over; over: (0x80 is BRA only
        // on 65C02) — same outputs for both Z values (branch
        // reads Z, in domain).
        let members = vec![member(vec![0xf0, 0x00]), member(vec![0x80, 0x00])];
        let domain = domain_for(&members, CpuVariant::Cmos65, &[]);
        let mut exec = AnyExecutor::for_variant(CpuVariant::Cmos65);
        match verify_exhaustive(&mut exec, &members, &domain) {
            Verdict::Verified => {}
            Verdict::Refuted(why) => panic!("should verify: {why}"),
        }
    }

    #[test]
    fn dense_verifies_indexed_pair() {
        let members = vec![
            member(vec![0xbd, 0x00, 0x40]),             // LDA $4000,X
            member(vec![0xbd, 0x00, 0x40, 0x29, 0xff]), // LDA $4000,X; AND #$FF
        ];
        let domain = domain_for(&members, CpuVariant::Nmos, &[]);
        assert!(!domain.exhaustive_eligible());
        let mut exec = AnyExecutor::for_variant(CpuVariant::Nmos);
        match verify_dense(&mut exec, &members, &domain) {
            Verdict::Verified => {}
            Verdict::Refuted(why) => panic!("should verify: {why}"),
        }
    }
}
