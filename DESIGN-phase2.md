# Phase 2 Designs: Liveness-Aware Contexts & Trusted-Rule Promotion

**Status:** Implemented (§1 use/def ✓, §2 liveness ✓, §3 promotion ✓).
The §4 optimizer composition deliberately remains a follow-up.
**Date:** 2026-11-05
**Audience:** implementers of the remaining Phase 2 items in `DESIGN.md` §12
**Companion to:** `DESIGN.md` (architecture, M1–M4, completed Phase 2 items)

This document designs the two remaining Phase 2 items:

1. **Liveness-aware contexts** — which symbols are live-out at each
   stored fragment occurrence (site).
2. **Exhaustive/SMT promotion** — turning fingerprint *candidates*
   into provably-equivalent *trusted rewrite rules*
   (`DESIGN.md` §2: "Vectors filter, they do not prove").

Both items share one foundation (§1, a register/memory use–def
table) and compose (§5). §6 lists decisions and open questions.

---

## 1. Shared foundation: use/def table (`core::opcode`)

Both features need to know, per opcode, which registers/flags it
reads and writes. Today `Op` carries only
`mnemonic/mode/len/cycles/legal`; use/def must be added.

### 1.1 Representation

Two bitmasks over a small register universe:

```rust
// bits: 0=A 1=X 2=Y 3=C 4=Z 5=N 6=V 7=SP
pub struct UseDef { pub reads: u8, pub writes: u8 }
```

Rather than storing 256 more table rows, derive masks from
`(mnemonic, mode)` at decode time via a family table plus
per-opcode overrides for the irregulars. Memory use/def is
mode-based (§1.3) and handled separately.

### 1.2 Mnemonic families (illustrative, not exhaustive)

| Family | Reads | Writes |
|---|---|---|
| `LDA/LDX/LDY` | A/X/Y target; operand | reg, Z, N |
| `STA/STX/STY` | A/X/Y | memory |
| `ADC/SBC` | A, C; operand | A, C, Z, N, V |
| `AND/ORA/EOR` | A; operand | A, Z, N |
| `CMP/CPX/CPY` | A/X/Y; operand | C, Z, N |
| `ASL/LSR/ROL/ROR` | A or memory (+C for ROL/ROR) | A or memory, C, Z, N |
| `INC/DEC` (mem) | memory | memory, Z, N |
| `INC A / DEC A` (65C02) | A | A, Z, N |
| transfers (`TAX`, `TXA`, …) | source reg | dest reg, Z, N — **except `TXS`: writes no flags** |
| `INX/DEX/TXA/…` | reg | reg, Z, N |
| `PHA/PHP/PHX/PHY` | A/flags/reg, SP | SP |
| `PLA` | SP | A, Z, N |
| `PLP` | SP | C, Z, N, V (+ D/I, ignored in v1) |
| branches (`BEQ`, …) | the flag named by the opcode | — |
| `BIT` | A; operand | Z, N, V |
| `JSR` | SP | SP, PC |
| `RTS/RTI` | SP | SP, PC |
| `BRA`, `BBR/BBS` | flags / memory bit | — |
| `RMB/SMB` | memory | memory |
| `STZ` | — | memory |

Overrides (family rule would be wrong): `BIT` (writes only flags
from memory bits), `TXS` (no flags), `PLP` (all flags), `CMP`
family (no result register), `ASL A` vs `ASL mem` (C source only
for rotates), `LSR` (N always clear — still "writes" N).

### 1.3 Memory use/def (mode-based)

| Mode class | Possible memory access |
|---|---|
| `Implied`, `Immediate` | none |
| `ZeroPage`, `Absolute` | operand address; read unless store, write if store/RMW |
| `ZeroPageX/Y`, `AbsoluteX/Y` | one address in the indexed class (data-dependent) |
| `IndirectX`, `IndirectY`, `ZeroPageIndirect` | zp pointer read + target read/write |
| `ZeroPageBit` (RMB/SMB) | zp, read **and** write |
| `ZeroPageBitBranch` (BBR/BBS) | zp read |

Store vs RMW vs load is a mnemonic property (`STA` writes,
`INC` reads+writes, `LDA` reads), so the function signature is
`mem_access(op, mode) -> (reads_mem: bool, writes_mem: bool)`.

### 1.4 Tests

- Golden use/def for ~30 representative opcodes across families
  and both variants (65C02 `INC A`, `PHX`, `BBR` included).
- Property: every *legal* opcode in both variant tables has a
  defined mask; no mask has bits outside `0..8`.
- The masks must not change decode behavior (`opcode_for` output
  unchanged apart from the new fields).

### 1.5 What it costs

Pure data in `core` (zero dependencies preserved). The masks are
used by both consumers below; building the table once amortizes
the effort.

---

## 2. Liveness-aware contexts

### 2.1 Problem

Today every stored occurrence is described by its fragment's
*fingerprint*, which covers **all** output symbols
(A/X/Y/C/Z/N/V plus every written memory symbol — the executor
always reports final registers/flags). Nothing records which
outputs the code *following* the site actually consumes.

Consequences:

- A consumer rewriting a site with a shorter equivalent must
  preserve *all* outputs, including ones that are dead at that
  site. Rewriting opportunities are missed, and subset matches
  from `query` (which already constrains only the spec's output
  symbols, `Store::query_by_fingerprint`) cannot be checked for
  soundness: the hit may safely clobber dead symbols but may
  unsoundly clobber live ones, and nothing distinguishes the two.
- Export's `inputs`/`outputs` (§9.2) are site-independent; the
  per-site liveness fact is exactly the context that would make
  the dataset safe for a rewriting consumer.

### 2.2 Definition

For an occurrence at `(file, offset)` of fragment `F` (canonical
bytes `C`, address map `M: original addr → canonical addr`):

> **live-out(F, site)** = symbols (canonical memory symbols +
> A/X/Y/C/Z/N/V) whose post-fragment value is read by code
> following `offset + len` before being redefined, computed over
> a bounded forward window.

The forward scan starts at the fragment end and decodes
instructions over a worklist of offsets within the first
`LIVENESS_WINDOW = 64` bytes. Conditional branches enqueue
both fall-through and taken paths; paths merge by
intersection (must-analysis: a symbol is live only if read
before being written on *every* path). The analysis marks
`truncated = true` when: control leaves the visible stream
(unconditional `JMP`, `JSR`, `RTS`, `RTI`, `BRK` — values may
be observed by unseen callers/callees, so all candidates are
also marked live), a branch target falls outside the window,
an illegal opcode or truncated instruction is met, or the
window is exhausted. Reaching end-of-file ends analysis
cleanly (not truncated).

Original addresses are then translated to canonical symbols
through `M`. (Registers/flags need no translation.)

### 2.3 Two implementation facts the design depends on

1. **`CanonResult` currently discards the address map** (only
   `offsets` is returned). Liveness composition needs `M`, so
   `CanonResult` gains a field:
   `pub map: Vec<(u16 /*orig*/, u16 /*canon*/)>` (the existing
   linear-scan `Vec` — expose it, don't rebuild a `HashMap`).
   The contexts pass re-canonicalizes the original bytes (a
   copy) at each site; canonicalization is deterministic, so
   `M` matches the scanned fragment exactly.
2. **The scan is not where liveness runs.** Liveness is a
   **post-pass command** (like the one proposed for promotion in
   §4.6), not a scan flag: scan behavior, tallies, and speed are
   unchanged; the pass reads corpus files through the existing
   `sources` provenance and fills a new table. It can be rerun
   and can be incremental (only sources missing a `contexts`
   row). Corpus paths in `sources` are the exact paths as
   supplied (`core::Provenance`), so rereading is exact.

### 2.4 Storage

```sql
CREATE TABLE contexts (
    fragid       INTEGER NOT NULL REFERENCES fragments(id),
    filename     TEXT NOT NULL,
    offset       INTEGER NOT NULL,
    live_syms    TEXT NOT NULL,   -- CSV of Symbol::as_str, e.g. 'A,z20,C'
    live_classes TEXT NOT NULL,   -- CSV of LiveClass tags, e.g. 'n03,zp'
    truncated    INTEGER NOT NULL, -- 1 = truncated (lower bound only)
    PRIMARY KEY (fragid, filename, offset)
) WITHOUT ROWID;
```

`live_syms` uses the same text serialization as `prints.sym`;
`live_classes` holds the data-dependent classes (`zp`/`abs`/
`n03`) that concrete symbols alone cannot express, so a
requested `IndexedAbs(p, off)` is satisfied by a live `n{p:02x}`
class. Old databases gain the table automatically on `open`
(the same in-place upgrade as `meta`).

### 2.5 Semantics of `truncated`

`truncated = true` means the live set is a **lower bound**:
symbols read beyond the window are unknown. Consumers must
treat truncated sites conservatively — as if everything were
possibly live (fall back to full-fingerprint equivalence or
refuse subset rewriting). The flag exists precisely so this
choice is explicit and auditable.

### 2.6 Consumers

1. **`query --live-out A,z20`** — after `query_by_fingerprint`,
   join `contexts` for each hit's sources and keep only
   `(hit, source)` pairs where
   `requested ⊆ live_syms(source)` and `truncated = 0`, or
   report the truncated ones separately. Output gains a
   `live=` annotation per source. If a DB has no `contexts`,
   the flag errors with a hint to run the pass.
2. **`export`** — per-cluster `live_out_freq`: fraction of
   occurrences where each symbol is live (e.g.
   `{"A": 0.81, "z20": 0.47}`). Compact (no per-occurrence
   explosion in the training file) and directly usable as a
   weighting/splitting signal. Fragments with no contexts emit
   `"live_out_freq": null`.
3. **Sound subset rewriting (follow-up, not in the first cut)** —
   with liveness + a trusted rule (§4), rewriting occurrence `O`
   of member `M` with better realization `G` is sound iff `G`
   agrees with `M` on `live-out(O)` (non-truncated). Note the
   current optimizer only rewrites *within* a full-equivalence
   cluster, where liveness buys nothing; the composition that
   matters is *query-subset match + liveness filter + trusted
   rule*. Document the composition; implement after both halves
   exist.

### 2.7 Known caveats (accepted, documented)

- **Alignment**: in every-offset corpora, many sites are
  mid-instruction relative to the real decode; liveness there
  is meaningless garbage. Mitigation by construction: run the
  pass on `--decode-first` corpora (or linearly-decoded ROMs).
  The `truncated` flag does not cover this — misalignment is a
  corpus-quality issue, not a window issue.
- **Indexed/indirect reads are class-conservative**: an indexed
  read marks the whole page class live even if the fragment
  only wrote one byte of it. Precision loss, not unsoundness.
- **JSR callees are invisible**: a `JSR` barrier stops the
  scan; live-out at a call site is truncated-era behavior
  (everything read after the call is unknown). Inter-procedural
  liveness is a non-goal.
- **Self-modifying code**: forward decode assumes the bytes are
  the code. If the site region rewrites its own following
  bytes, the observed liveness is wrong. Documented; fragments
  that write into their own code window are rare and typically
  PcEscape-rejected anyway.

### 2.8 Alternatives considered

| Alternative | Why not |
|---|---|
| Exact liveness over a whole-file CFG | Needs basic-block graph + indirect-jump resolution over arbitrary ROMs. The windowed forward approximation covers the dominant case (straight-line following code) at a fraction of the cost. |
| Liveness inside the fingerprint | Fingerprint must stay a pure function of the fragment (it is the dedup/cluster key). Liveness is a function of (fragment, site). |
| Per-fragid (site-independent) liveness | Same canonical fragment occurs at many sites with different following code. Union over sites is conservative but loses rewrite soundness; intersection is unsound. |
| Scan-integrated computation | Couples liveness cost to every scan and bloats every DB even when unused; the corpus is already reread cheaply via provenance. Post-pass wins. |

### 2.9 Milestones & tests — ✅ done

- **L1**: use/def table (§1) + unit tests.
- **L2**: `core::liveness::live_out(original_frag, following,
  canon_map) -> LiveOut { syms: BTreeSet<Symbol>, truncated: bool }`
  with hand-assembled tests: write-then-read (`live`), write-
  then-overwrite (`dead`), register/flag cases, branch-target
  within window, barrier (`JSR`/`JMP`) stops, window exhaustion
  sets `truncated`, indexed read marks class.
- **L3**: `CanonResult.map` exposed (no behavior change; the
  canonicalizer's internal `Vec` is returned).
- **L4**: `liveness` CLI post-pass (rayon over sources,
  read file per `(filename)` group, group-by-file to avoid
  reopening), `contexts` table + `Store::{record_contexts,
  contexts_for}`, tallies (computed / truncated / skipped-
  unreadable-file), idempotent rerun test.
- **L5**: `query --live-out` filter + `export` histogram +
  end-to-end test on `testdata/golden.bin` (a site where `z20`
  is read by following code is live; one overwritten before
  read is dead).

---

## 3. Trusted-rule promotion (exhaustive / dense / SMT)

### 3.1 Problem

Principle (`DESIGN.md` §2): *"Vectors filter, they do not prove."*
§9.2 export emits candidate clusters, and §13 names false
equivalences from 16 vectors as the top risk for optimizer use.
A superoptimizer/peephole pass cannot safely apply a cluster
rewrite until its members are *provably equivalent* over the
full relevant input space — not just the 16 test vectors
(`v2-structured` narrowed the gap; it did not close it).

`promote` is the pass that closes it: for each cluster, attempt
a proof (or a dense refutation search) and record the verdict
in the DB as a **trusted rule**.

### 3.2 The claim (read this first)

A promoted rule states:

> For **all** assignments to the domain symbols `D`, with all
> memory **outside** `D` equal to 0, every member of the cluster
> (a) executes successfully — terminates, balanced SP, D clear —
> (b) agrees on **all** output symbols, and (c) agrees on the
> **final-SP class** (frame intact vs. consumed by `RTS`).

The rule records `D`, the level, and the method. `D` is part of
the claim, not an implementation detail: equivalence is only
asserted inside `D`.

### 3.3 Domain derivation (where the use/def table pays off)

`D` = static read set of the cluster ∪ {SP}, where:

- **Registers/flags**: the use/def read masks (§1) over all
  members, over-read included (`A, X, Y, C, Z, N, V` — a flag
  read by a branch counts; a register never read by any
  instruction cannot influence execution, by construction).
- **Memory**: union of symbols tagged as inputs by the executor
  over the 16 vectors **plus** every statically-referenced
  operand address. (Observed tagging alone would miss
  data-dependent reads; see §3.5 for how indexed addressing is
  handled.)
- **SP**: always included (final-SP check depends on it; the
  caller-frame seeds `SP - 2`).

Domain size = `256^(#byte symbols) × 2^(#flag symbols)`
(`SP` counts as a byte). Example: `CLC; ADC $20; STA $20`
reads `{A, C, z20}` → `256 × 2 × 256 = 131,072` assignments.

### 3.4 Tiers

| Tier | Eligibility | Method | Level recorded |
|---|---|---|---|
| **Exhaustive** | Domain size ≤ budget (default `2^20`), **and** no member uses indexed/indirect memory addressing | Enumerate every assignment; execute every member; compare outputs + SP class; any `SimError` or mismatch → refuted | `exhaustive` |
| **Dense** | Everything else (large domain or indexed/indirect) | Sample `2^18` assignments per cluster: uniform over `D`, structured corners (all-`0x00`, all-`0x80`, …), single-dimension `0..=255` sweeps, plus rotated base patterns (zero/ramp/checkerboard/random) so indexed reads see varied data | `dense` |
| **SMT** | Future | Counterexample search via a solver | `smt` (reserved) |

**Why the no-indexed/indirect condition on exhaustive:** with
an indexed read (`LDA $20,X`), the address actually read varies
with `X`; the touched byte is outside any fixed scalar domain.
The equivalence claim would silently become "when everything
outside `D` is 0", which is both weak and misleading. Such
clusters demote to dense, where the base *pattern* varies and
indexed reads see varied data. (This is a deliberate soundness
line: exhaustive must be a proof, not a sampling with 100%
coverage of a too-small domain.)

### 3.5 Refutation is a first-class outcome

If any tier finds a mismatch (different output byte, different
SP class, or a member failing where another succeeds), the
cluster is **refuted**: the counterexample assignment (domain
values + which pair disagreed) is recorded, and the cluster is
excluded from trusted export. Refutation also feeds future
work: the counterexample is a ready-made local "17th vector"
for splitting the cluster (not implemented in v1; recorded so
it can be).

### 3.6 Execution mechanics

- Assignments become `TestVector`s directly (no executor
  changes for this part): `TestVector::constant(0)` (zero base),
  `with_registers([A, X, Y, flags, SP])`, poke memory symbols
  via the public `mem`. Dense tier additionally rotates the
  base pattern (`ramp`/`checkerboard`/`random(seed)`).
- Rayon over clusters, each worker owning an `AnyExecutor` for
  the DB's variant (same pattern as scan).
- **Ordering**: highest `freq` (Σ `COUNT(sources)`) first, so
  budget-limited runs prove the most valuable clusters.
  CLI: `promote --db [--max-clusters N] [--freq-min N]
  [--level exhaustive|dense|all]`.
- **Idempotence**: rerunning `promote` skips clusters already
  in `rules` (unless `--force`-style reverify is added later).
- **Cost to measure** (first implementation task): runs/sec for
  one executor on 64 KiB-clone-per-run. Budget defaults above
  assume ≥10k runs/s/thread; adjust after measuring. Worst
  case per exhaustive cluster: `2^20 × #members`.

### 3.7 Required core change: SP class in `Outputs`

`Outputs` gains `sp_class: u8` (`0` = frame intact
(`SP == seeded - 2`), `1` = consumed (`SP == seeded`)),
populated by `executor-6502` from the final-SP check it already
performs. Fingerprints **ignore** it (no format change, no
rescan); promotion **requires** agreement. This surfaces a
known fingerprint limitation for free: two fragments differing
only in whether they consume the caller frame merge at scan
time and are separated at promotion time. (Additive field;
`Outputs` is constructed only in the adapter and tests.)

### 3.8 Storage & export

```sql
CREATE TABLE rules (
    cluster_id   INTEGER PRIMARY KEY,
    level        TEXT NOT NULL,   -- 'exhaustive' | 'dense' | 'refuted'
    inputs       TEXT NOT NULL,   -- CSV symbol list = domain D (for refuted: domain too)
    method       TEXT NOT NULL,   -- e.g. 'exhaustive:131072', 'dense:262144 samples'
    counterexample TEXT           -- NULL unless refuted: 'A=0x7f,C=1,z20=0x01 -> A: 0x80 vs 0x7e'
);
```

- `export --trusted out.jsonl`: only clusters with
  `level IN ('exhaustive','dense')`, each object carrying the
  §9.2 shape plus `"trusted": true, "proof": {"level", "inputs",
  "method"}`. Refuted clusters are excluded and reported.
- `clusters` command gains a `rule=exhaustive|dense|refuted|-`
  column.
- Guards follow existing precedent: `rules` are bound to the
  DB's variant + vector set (promotion re-executes with the
  DB's `AnyExecutor`); a DB scanned under another variant can
  still be *queried* but promotion uses its stored variant.

### 3.9 Alternatives considered

| Alternative | Why not (for v1) |
|---|---|
| SMT solver (`z3` crate) | C-dependency, version churn, and — decisively — symbolic execution over `mos6502` needs a fork or a reimplementation of decode+execute over symbolic state, which re-owns the semantics `DESIGN.md` deliberately outsourced. Revisit only if exhaustive+dense leaves too much cluster mass unproven (measure first: % of freq reaching exhaustive). Keep `level='smt'` reserved. |
| Coverage-guided counterexample fuzzing | A strong *refutation* search, but not a proof tier. Folded into dense (structured corners + sweeps + samples). |
| Symbolically tag register reads in `RunState` | Impossible: `mos6502` reads registers internally; the use/def table is the only way to bound register dependence. (§1 again.) |
| Require exact cycle equality | Cycles are a cost model, not semantics; Pareto handles cost. Promotion ignores cycles. |

### 3.10 Milestones & tests

- **P1**: use/def table (§1); `sp_class` in `Outputs` (+ adapter
  test: `RTS` fragment → class 1; fall-through → class 0).
- **P2**: domain computation (`static_read_set(members)`,
  `domain_size`, eligibility incl. indexed check) + unit tests
  (known domain for `CLC; ADC $20`, indexed fragment ineligible,
  flag read by `BEQ` in domain).
- **P3**: exhaustive engine (`promote.rs`): assignment
  enumerator, `TestVector` construction, pairwise comparison,
  early-exit counterexample capture; rayon driver; tallies.
  Tests: known-equivalent pair → `exhaustive` (e.g. `ASL A`
  vs a padded equivalent); known false-merge (crafted via
  direct store insert: members differing only on overflow) →
  `refuted` with a counterexample; member failing on one
  assignment (bounded loop that times out) → refuted.
- **P4**: dense tier (sampler) + `rules` table +
  `Store::{record_rule, trusted_clusters}` + `export --trusted`
  + `clusters` column + idempotent-rerun test.
- **P5**: benchmark + budget tuning; report exhaustive-mass
  coverage on a real corpus (informs whether SMT is ever
  needed — §3.9). DONE: measured executor throughput
  (~290k runs/sec/thread, run-only; the dense tier uses
  poke/restore on precomputed base images — recomputing a
  64 KiB ramp per sample measured only 2.3k runs/sec, ~100x
  slower than the run itself). On the golden+framebuffer
  fixtures: 137 exhaustive / 968 dense / 2 refuted of 1,107
  clusters attempted — the exhaustive tier covers ~12% of
  clusters (indexed/indirect/denser-domain fragments fall to
  dense), and the 2 refutations are real v2-vector blind
  spots (`A=0x7f, C=1` → `V` differs), closed by SMT only
  if dense-sample refutations keep showing through.

---

## 4. Interaction of the two features

They are independently useful, and compose at the optimizer:

- **Liveness alone**: site annotation; `query --live-out`
  filtering; export histogram. No soundness upgrade for
  rewriting (current optimizer rewrites within full-equivalence
  clusters).
- **Promotion alone**: trusted full-equivalence rules;
  `export --trusted` is safe to apply anywhere the rule's
  domain covers the site's inputs (domain = the rule's `D`).
- **Both**: subset rewriting becomes sound —
  *trusted rule + live-out(site) ⊆ rule inputs/…* i.e. rewrite
  member `M` → realization `G` at site `O` iff `G ≡ M` on
  `live-out(O)` for all assignments in the rule's domain, with
  non-truncated liveness. Full equivalence implies subset
  agreement, so trusted full rules apply w.r.t. any live-out
  subset automatically. This is the composition a real
  peephole consumer wants; implementing it in `optimize` is a
  follow-up after both halves exist.

Sequencing: §1 (shared) → liveness L2–L5 and promotion P2–P4 in
either order (they touch different modules) → composition
last. (Done: §1+L2..L5+P2..P5 implemented; composition — subset
rewriting in `optimize` driven by trusted rules + live-out —
is the remaining follow-up.)

---

## 5. Decisions taken in this doc (summary)

1. Liveness runs as a **post-pass CLI command** (`liveness`),
   not inside scan (scan behavior/perf unchanged; provenance
   already makes corpus reread exact).
2. `CanonResult` exposes the address map `Vec` (additive).
3. Live sets stored per-**occurrence** (`contexts` table);
   `truncated` sites are treated as unknown (lower bound),
   always.
4. Promotion proves equivalence over an **explicit recorded
   domain** `D`; exhaustive tier requires no indexed/indirect
   addressing (soundness line, §3.4); everything else is dense
   with a recorded method.
5. Refutation (with counterexample) is a recorded verdict, not
   a silent skip.
6. No SMT dependency in v1; `level='smt'` reserved.
7. `sp_class` added to `Outputs` (additive); fingerprints
   unchanged.

## 6. Open questions

1. **Liveness window size** (`64` proposed) — measure hit rate of
   `truncated` on a real corpus before finalizing.
2. **Promotion budgets** (`2^20` exhaustive, `2^18` dense) —
   measured (§3.9 P5): a worst-case 2^20 exhaustive cluster
   costs ~7s single-threaded; dense ~25k samples/2-member
   cluster ~2.6s. Kept as proposed.
3. **Should `liveness`/`promote` be one command** (`analyze`)
   or two? Two is proposed, matching `export`/`optimize`'s
   one-verb-per-pass style.
4. **Cluster splitting on refutation** — use the recorded
   counterexample as a local extra vector and re-cluster only
   the refuted cluster? Proposed for later; v1 records only.
5. **`live_syms` encoding** — CSV text (proposed, consistent
   with `prints`) vs. a compact binary encoding if contexts
   ever become large.
