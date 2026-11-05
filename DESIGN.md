# OpcodeSifter — Design Doc (Fresh Start, Rust)

Status: Implemented (M1–M4 + Phase 2 RTS item); legacy TypeScript
implementation retired in the same change that replaced the README
(it remains in git history at commit `0e1720f`)
Date: 2026-11-05
Audience: implementers of the Rust rewrite and future optimizer consumers

## 1. Context and constraints

OpcodeSifter mines a corpus of 6502 machine code for small, reusable,
behaviorally-characterized snippets (math, address calculation, bit
twiddling, graphics helpers) and indexes them by observed input→output
behavior, so a caller can retrieve a snippet by *describing a function*
rather than by matching bytes.

This document describes a **fresh start**. Explicitly **not** constrained by:

- the existing TypeScript implementation (`src/main.ts`, `src/cpu/MOS6502.ts`),
- the existing SQLite schema (`create.sql`) or any existing `.db` files,
- the existing fingerprint format (hex strings concatenated over 16 vectors),
- the existing JS-`eval` query language (`new Function('i','o', ...)`),
- the cycle-accurate, closure-based emulator design.

We keep only the *ideas* that proved sound:
sliding-window fragment discovery, address canonicalization for
deduplication, execution on multiple test vectors, fingerprint-based
equivalence clustering, and SQL intersection for query.

### Goals

1. **Correctness over newness.** Use a well-tested 6502 core; do not
   hand-roll flag/decimal/page-crossing semantics.
2. **Speed.** Scanning is `fragments × vectors` emulations; it must be
   parallel and allocation-light. Single binary, no Node runtime.
3. **Optimizer-ready data.** The output must be usable as training /
   lookup data for a peephole / superoptimizer, not just as a human
   browsing tool. That means structured fingerprints, costs, clobber
   sets, and an export path — not opaque hex strings.
4. **Replaceable parts.** Executor, store, and query language must be
   swappable without touching canonicalization or clustering.
5. **Testability.** Every stage (validate, canonicalize, execute,
   fingerprint, query) is unit-testable in isolation.

### Non-goals (v1)

- Z80 (the old `ZilogZ80.ts` is dropped entirely).
- Cycle-accurate / pin-level emulation. We need architectural results
  plus a cycle *count*, not per-cycle bus traces.
- Illegal opcodes. v1 accepts documented NMOS opcodes only.
- Full subroutines (`JSR`/`RTS` routines), loops with back-edges,
  self-modifying code, and memory-mapped I/O semantics. These are
  Phase-2 extensions (see §11); the architecture must not preclude them.
- A general-purpose disassembler / debugger UI. We need just enough
  disassembly to show hits to a human.

## 2. Principles

- **Behavior is the key.** Two fragments are equivalent iff they produce
  identical outputs (registers, flags, written memory) on all test
  vectors, for all *outputs*. Inputs are recorded separately.
- **Canonicalize before you execute and store.** Address rewriting is
  what makes the same routine at different locations collapse to one row.
- **Vectors filter, they do not prove.** A fingerprint match is a
  candidate; promotion to a trusted rewrite rule requires a second,
  denser validation pass (and, eventually, exhaustive/SMT checks).
- **No `eval`, no stringly-typed seams.** Queries are a typed DSL or
  structured document. Symbols are an enum, not strings. Costs are
  integers, not derived from formatting.
- **Reuse buffers; avoid the heap in the hot loop.** One executor +
  one 64 KiB bus per worker thread, reused across fragments/vectors.

## 3. Architecture

### 3.1 Workspace layout

```
opcodesifter/
  Cargo.toml                  # workspace root
  DESIGN.md                   # this document
  crates/
    core/                     # pure, no IO, no emu crate
      src/lib.rs
      src/opcode.rs           #    256-entry NMOS decode table (mnemonic, len, cycles)
      src/validate.rs         #    fragment legality / branch containment
      src/canon.rs            #    canonicalization
      src/vector.rs           #    TestVector, deterministic RNG
      src/fingerprint.rs      #    Symbol, Outputs, fingerprint, boring/toomuch
      src/executor.rs         #    trait Executor, SimError, RunState-agnostic types
    executor-6502/            # adapter: mos6502 crate behind trait Executor
      src/lib.rs              #    RunState: Bus, Executor impl
    store/                    # rusqlite persistence + JSONL export
      src/lib.rs
    cli/                      # clap binary: scan / query / export / disasm
      src/main.rs
  testdata/                   # small golden corpora + expected outputs
```

Dependencies (only where needed):

| crate      | used by        | why                                            |
|------------|----------------|------------------------------------------------|
| `mos6502`  | executor-6502  | instruction-level NMOS core, `Bus` trait, cycle counts, passes Klaus Dormann suite |
| `rusqlite` | store, cli     | SQLite with `bundled` feature; schema is ours fresh |
| `clap`     | cli            | `--db/--scan/--query/--export/--create/-v`     |
| `rayon`    | cli (scan)     | parallel scan over files / offsets             |
| `serde`, `serde_json` | store, cli | JSONL export for optimizer consumers     |

`core` depends on **none** of the above. That is deliberate: it keeps
canonicalization/fingerprinting testable without an emulator or a DB,
and it lets us swap `mos6502` for a hand-written interpreter later by
reimplementing only `executor-6502`.

### 3.2 Data flow

```
corpus files
   │  (cli: read bytes)
   ▼
validate ──► canonicalize ──► execute (× N vectors, parallel)
   │                │                │
   │                │                ▼
   │                │          fingerprint ──► cluster / Pareto filter
   │                │                │
   ▼                ▼                ▼
 (reject)      canonical bytes   store: fragments + prints + sources
                                        │
                     query (DSL → fingerprint → SQL intersect)
                                        │
                     export (JSONL) ──► optimizer / ML consumers
```

Every arrow is a function boundary. In particular, *scanning* and
*optimizing* are decoupled: the optimizer never reopens the corpus.

## 4. Core domain model

### 4.1 Symbols (typed, not strings)

```rust
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Symbol {
    A, X, Y, C, Z, N, V,           // registers + flags (D, I excluded in v1, see §6.3)
    Zp(u8),                        // canonical zero-page byte
    Abs(u16),                      // canonical absolute byte (scalar)
    IndexedAbs(u8, u16),           // (page-class, offset) for AAAA,x/y — see §5
    // Fresh start: no separate "i.." indirect class; (aa),y and (aa,x)
    // are canonicalized into Zp/Abs before execution, so symbols suffice.
}
```

The old stringly scheme (`"z20"`, `"a200"`, `"n300"`, `"i…"`) is abandoned.
A hashable enum makes fingerprints cheap to compare, store, and hash
into cluster IDs.

### 4.2 Test vectors

```rust
pub struct TestVector {
    pub mem: Box<[u8; 65536]>,  // full 64 KiB image; regs seeded from $FF00..$FF04
}
```

- Deterministic xorshift (same algorithm family as the old `noise()`,
  but specified and versioned here — a bump changes all fingerprints,
  which is fine on a fresh start).
- v1 set: constant fills `00, 01, 80, FE, FF` + 11 seeded random fills
  (16 total), matching the old *count* for familiarity, not for compat.
- **v2 set (`v2-structured`, Phase 2)** — same count, same cost,
  better discrimination: 5 constant fills + 4 structured patterns
  (address ramp `mem[a]=a`, inverse ramp, `AA/55` checkerboard,
  16-byte block ramp — these pin address- and bit-correlated
  behavior random fills blur) + 3 seeded random fills + 4
  adversarial register seeds on random images (`A=0x7F,C=V` for ADC
  overflow; `A=0x80,C` for ASL carry-out; `A=0xFF,C=0` for SBC
  borrow; `A=0x00,Z,N` for zero/branch cases; `X=0xFF` for zp-index
  wrap). Uniform random data is weak exactly on these rare-input
  cases, which is where false equivalences come from (§13).
- Vectors are generated once per process and shared read-only across
  rayon threads (`Arc<Vec<TestVector>>`); each run copies the image
  into its thread-local bus (memcpy of 64 KiB is cheaper than the old
  per-run allocation churn and is easily fast enough).
- The set is versioned (`core::vector::VECTOR_SET`) and recorded in
  the store's `meta` table at scan time. `scan` refuses to mix sets
  in one database (fingerprints would compare different inputs);
  `--create` starts a fresh database (the file is removed first),
  which is now the documented recovery path for a stale DB.

### 4.3 Outputs and fingerprints

```rust
pub struct Outputs {
    pub values: HashMap<Symbol, u8>,   // every output symbol + A/X/Y/C/Z/N/V
    pub cycles: u32,                   // total cycles (from executor)
}

pub struct Fingerprint {
    pub per_symbol: Vec<(Symbol, Vec<u8>)>,  // values across vectors, in vector order
}
```

- A fingerprint is `HashMap<Symbol, Vec<u8>>` with one byte per vector —
  structured and binary, not a hex string. Hex was only a storage
  convenience in the TS version.
- **Cluster key** = the full fingerprint. Two fragments with equal
  fingerprints are vector-equivalent. Clusters are the unit of
  deduplication and of the optimizer's Pareto table.
- **Boring filter** (kept, retuned): reject if outputs equal the
  empty-fragment outputs on every symbol, or if every output is
  constant across vectors (e.g. `LDA #$00`). Reject if symbol count
  exceeds a cap (v1: 100, same as before).
- **Pareto filter** (new, cheap): within a cluster keep only fragments
  that are not dominated on `(bytes, cycles, #clobbered symbols)`.
  This is what turns a pile of equivalents into a rewrite table.

## 5. Canonicalization (fresh specification)

Applied to a validated fragment, in instruction order, rewriting
operand bytes in place and building a `map: original_addr → canonical`:

| Addressing mode     | Rule                                                        |
|---------------------|-------------------------------------------------------------|
| `aa` (zp)           | assign `$20, $21, …` in first-seen order                    |
| `(aa),y`            | same zp counter (+1 extra slot for the pointer high byte)   |
| `AAAA` (abs)        | assign `$0200, $0201, …` in first-seen order                 |
| `AAAA,x`, `AAAA,y`  | assign page-aligned `$0300, $0400, …` (256-stride) so indexed stores to "the same array" collide |
| `(aa,x)`, `aa,x`    | assign `$00`; **fail** if a second distinct zp base appears (only one indirect base is representable) |
| `#aa` (immediate)   | unchanged                                                   |
| branches            | unchanged (validator already guarantees targets stay inside)  |
| implied/accumulator | unchanged                                                   |

Overflow of any counter ⇒ fragment rejected (`CanonicalizeError`), as
before. The canonical byte string is the primary key of `fragments`.

Note the deliberate simplification vs. the old code: no separate
indirect class. `(aa),y` pointers live in canonical ZP, so a read
through them tags a `Zp` symbol, and the *target* addresses they
contain at runtime are just `Abs`/`IndexedAbs` symbols as usual.

## 6. Execution

### 6.1 Executor trait (the seam)

```rust
pub trait Executor: Send {
    /// Run `frag` (already canonicalized) on `vec`.
    /// Ok(outputs) on clean termination exactly at fragment end;
    /// Err(SimError) on timeout, PC escape, SP imbalance, or D set.
    fn run(&mut self, frag: &[u8], vec: &TestVector) -> Result<Outputs, SimError>;
}
```

`core` knows nothing about `mos6502`. The only implementation in v1
lives in `executor-6502`.

### 6.2 Adapter over the `mos6502` crate

Why this crate: `CPU<M: Bus, V: Variant>` **owns** its memory, so our
tagging bus is a plain struct, not a closure fighting the borrow
checker; it reports a real cycle count per instruction; it passes the
Klaus Dormann functional suite; it is `no_std`-capable and BSD-3.

```rust
use mos6502::{cpu::CPU, instruction::Nmos6502, memory::Bus,
              registers::{Registers, Status, StackPointer}};

pub struct RunState {
    base: Vec<u8>,            // 64 KiB image from the TestVector
    frag: Vec<u8>,            // canonical fragment bytes
    outputs: HashMap<Symbol, u8>,
    inputs:  HashSet<Symbol>, // recorded for the optimizer dataset (§9)
}

impl Bus for RunState {
    fn get_byte(&mut self, addr: u16) -> u8 {
        if (0xff00..0xff00 + self.frag.len() as u16).contains(&addr) {
            return self.frag[(addr - 0xff00) as usize];   // code fetch: untagged
        }
        let sym = symbol_of(addr);
        self.inputs.insert(sym);
        self.outputs.get(&sym).copied().unwrap_or(self.base[addr as usize])
    }
    fn set_byte(&mut self, addr: u16, val: u8) {
        self.outputs.insert(symbol_of(addr), val);
    }
    // nmi_pending / irq_pending default to false — correct for us.
}

pub type SifterCpu = CPU<RunState, Nmos6502>;

// Newtype wrapper — required, not cosmetic: (1) the orphan rule
// forbids implementing `Executor` (from `core`) for `CPU` (from
// `mos6502`) here, since neither is local; (2) `CPU` has an inherent
// `run()` method that would shadow the trait method.
pub struct Mos6502Executor { pub cpu: SifterCpu }

impl Executor for Mos6502Executor {
    fn run(&mut self, frag: &[u8], vec: &TestVector) -> Result<Outputs, SimError> {
        let cpu = &mut self.cpu;
        // Seed registers directly. Do NOT call reset(): it decrements SP
        // three times and reads $FFFC, which would tag spurious symbols
        // and desync SP checks.
        cpu.registers = Registers {
            accumulator: vec.a, index_x: vec.x, index_y: vec.y,
            stack_pointer: StackPointer(vec.sp),
            program_counter: 0xff00,
            status: Status::from_bits_truncate(vec.flags),
            mpr: [0; 8],
        };
        cpu.memory.load(frag, vec);   // sets base + frag
        cpu.cycles = 0;
        let end = 0xff00 + frag.len() as u16;
        let mut steps = 0;
        while cpu.registers.program_counter != end {
            let pc = cpu.registers.program_counter;
            if !(0xff00..end).contains(&pc) { return Err(SimError::PcEscape); }
            if cpu.cycles > MAX_CYCLES || steps > MAX_STEPS { return Err(SimError::Timeout); }
            let Some(decoded) = cpu.fetch_next_and_decode() else {
                return Err(SimError::InvalidOpcode);   // validator should prevent this
            };
            cpu.execute_instruction(decoded);
            steps += 1;
        }
        if cpu.registers.stack_pointer.0 != vec.sp { return Err(SimError::Stack); }
        if cpu.registers.status.contains(Status::PS_DECIMAL) { return Err(SimError::Decimal); }
        Ok(Outputs { values: cpu.memory.outputs.clone(), cycles: cpu.cycles as u32 })
    }
}
```

Design notes:

- `fetch_next_and_decode` **panics** on undecodable opcodes in the
  crate. Our validator (§7) only admits documented NMOS opcodes, so
  this cannot fire on scanner input; the `Option` arm is belt-and-braces.
  `validate` and `execute` must stay in sync — the decode table in
  `core::opcode` is the single source of truth for legality.
- `V = Nmos6502` (not 65C02/Ricoh/HuC6280). NMOS decimal/overflow
  behavior is the reference for Apple II / C64 / Atari corpora.
- Interrupts are never pending; `BRK` is excluded by the validator
  (length-0 in the legality table), so no interrupt path can run.
- The crate's extra variants/cycle penalties (e.g. 65C02 decimal
  penalty) are simply not selected.

### 6.3 Flags and decimal mode

v1 forces `D = 0` at entry (seeded flags have `D` clear) and rejects
fragments that set it. Rationale: decimal-mode ADC/SBC is the least
portable, least-tested corner across emulators, and the corpora we
care about (graphics/math in binary mode) don't need it. `D` is
therefore not a fingerprint symbol in v1. Revisit in Phase 2 if the
optimizer needs BCD routines.

### 6.4 Alternatives considered for the executor

| Option          | Verdict |
|-----------------|---------|
| `mos6502` (chosen) | Tested, generic `Bus`, cycle counts, `no_std`. Only cost: semantics differ from the old TS emulator — acceptable, we are not preserving its DB. |
| `yamos6502`     | Clean, passes functional tests, but **no cycle counting** (fatal for the optimizer cost model) and jam/fault semantics we would have to work around. |
| `lib6502`       | `Box<dyn Bus>` (dynamic dispatch in the hot loop), no cycle accuracy, self-described experimental. Rejected. |
| Hand-written    | Full control, no dependency — but we would re-own flag/decimal/overflow edge cases the crate already passes Klaus on. The `Executor` trait keeps this door open. |
| Port TS closure emulator | Worst of both: borrow-checker-hostile design, re-implements what the crate gives us. Rejected. |

## 7. Fragment discovery (v1)

For each file, for each offset `i`, for each length `L` in
`2..=32` (descending preference is unnecessary — we store all):

1. **Validate** (`core::validate`): walk instructions using the decode
   table. Reject on: unknown/illegal opcode, instruction overrunning
   `L`, branch target outside `[i, i+L)`, branch-to-self.
   (`JSR`/`JMP`/`RTS`/`RTI`/`BRK` are *legal* opcodes; they will
   normally fail at execution with `PcEscape`, which is the correct
   outcome for v1 — no cross-boundary control flow.)
2. **Canonicalize** (§5). Reject on counter overflow.
3. **Execute** on all 16 vectors. Reject on any `SimError`.
4. **Fingerprint + filter** (§4.3). Reject boring / too-many-symbols.
5. **Store** canonical bytes (dedup by `UNIQUE`), fingerprint rows,
   and provenance `(file, offset)`.

**Provenance is a core type, not a store afterthought**
(`core::Provenance { source, offset }`, carried by
`core::LocatedFragment` through every stage). `source` is the path
exactly as supplied to the scanner — never reduced to a basename,
so same-named files in different directories stay distinguishable —
and `offset` is the fragment's byte offset in that file. The
store layer keys `sources` by `(fragid, filename, offset)`, 
and every query hit must be traceable back through it.

This is the old algorithm, kept because it is simple and produces a
dense equivalence index. Its known weakness — every-byte sliding
window finds many non-aligned, non-meaningful fragments — is accepted
in v1 and addressed by the decode-first mode in Phase 2 (§11). The
`validate`/`canonicalize`/`execute` pipeline is identical either way.

### Parallelism

- `rayon` parallel iterator over `(file, offset)` pairs, or over files
  first and offsets within a file (better DB locality).
- Each rayon thread owns one `Mos6502Executor` (wrapping `SifterCpu` with its `RunState`) and
  reuses it across all fragments/vectors.
- SQLite writes are serialized through a single writer: workers send
  finished `(canonical, fingerprint, provenance)` records over a
  channel; one thread does prepared-statement inserts inside a single
  transaction per file. (`rusqlite` connections are not `Sync` for
  shared writes; this avoids connection-per-thread complexity.)
- Progress reporting on stderr; the old `symsum/symcnt` debug metric
  is dropped.

## 8. Storage

Fresh schema (no compat with `create.sql`):

```sql
CREATE TABLE fragments (
    id          INTEGER PRIMARY KEY,
    insns       BLOB NOT NULL UNIQUE,          -- canonical bytes
    len         INTEGER NOT NULL,              -- = LENGTH(insns), stored for indexing
    cycles_min  INTEGER NOT NULL,              -- min cycles over vectors
    cycles_max  INTEGER NOT NULL,
    n_inputs    INTEGER NOT NULL,              -- distinct input symbols
    n_outputs   INTEGER NOT NULL,              -- distinct output symbols
    cluster_id  INTEGER NOT NULL               -- fingerprint hash (see below)
);
CREATE INDEX idx_fragments_len ON fragments(len DESC);

CREATE TABLE sources (
    fragid   INTEGER NOT NULL REFERENCES fragments(id),
    filename TEXT NOT NULL,
    offset   INTEGER NOT NULL,
    PRIMARY KEY (fragid, filename, offset)
) WITHOUT ROWID;

CREATE TABLE prints (                            -- the fingerprint, structured
    fragid INTEGER NOT NULL REFERENCES fragments(id),
    sym    TEXT NOT NULL,                        -- 'A','X','C', 'z20', 'a200', ...
    vec    BLOB NOT NULL,                        -- one byte per vector, in vector order
    PRIMARY KEY (fragid, sym)
) WITHOUT ROWID;
CREATE INDEX idx_prints_lookup ON prints(sym, vec, fragid);

-- Optimizer-facing (§9), populated by the export/cluster pass, not by scan:
CREATE TABLE clusters (
    cluster_id  INTEGER PRIMARY KEY,             -- content hash of fingerprint
    best_fragid INTEGER REFERENCES fragments(id) -- Pareto-optimal member
);
```

- `sym` is stored as text (`"A"`, `"z20"`) purely as a serialization of
  the `Symbol` enum — a human-readable index key. The enum remains the
  in-memory type.
- `cluster_id` is a 64-bit hash (e.g. FNV-1a or SipHash via
  `std::hash`) over the sorted `(sym, vec)` pairs. Because the schema
  is fresh, we can pick a real hash instead of the old approach of
  joining on every `(sym, hex-string)` pair — the query path still
  intersects `prints`, but clustering and export use the hash.
- `vec BLOB` (16 bytes) replaces the old hex-string encoding.

## 9. Query and optimizer export

### 9.1 Query (fresh DSL — no JS eval)

The old `--query "var A=i.get(['A']); o.write16(0x20, ...)"` is
replaced by a small, typed spec. Two equivalent surfaces:

- **CLI/JSON form** (primary, scriptable):
  ```json
  { "inputs":  { "A": "reg", "z20": "mem8", "z21": "mem8" },
    "outputs": { "z20": "A + z20", "C": "carry(A + z20)" } }
  ```
- **Rust API form** for library users: a builder over the same AST.

The query engine fingerprints the spec exactly as the scanner
fingerprints fragments (same vectors, same `Executor` semantics for
the *expression* — expressions are evaluated directly, not emulated),
then runs the SQL intersection over `prints` and returns hits ordered
by `len DESC, cycles_min ASC`. A `--disasm` flag prints hits using
`core::opcode` (the old `disasm6502.ts` logic ported, ~150 lines).

Example (Apple II framebuffer address, from the old README):

```sh
opcodesifter query --db 6502.db --disasm \
  '{ "inputs": {"A":"reg"},
     "outputs": {"z20":"0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28",
                 "z21":"(0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28)>>8 }'
```

The expression language needs: integer literals, `+ - * & | ^ << >>`,
comparisons, and `carry()`/flag projections. It is deliberately *not*
Turing-complete — that is what makes it safe and parseable without a
JS engine. If richer queries are ever needed, embed `rhai` behind the
same AST boundary; do not go back to `eval`.

### 9.2 Export for the optimizer

```sh
opcodesifter export --db 6502.db --out optimizer.jsonl
```

One JSON object per **cluster** (not per occurrence):

```json
{"cluster": 918273,
 "fingerprint": {"A": [..16 bytes..], "z20": [..], "C": [..]},
 "inputs": ["A", "z20"], "outputs": ["z20", "C"],
 "pareto": [{"insns": [165,32,133,33], "bytes": 4, "cycles": 6, "freq": 412}] }
```

`freq` comes from `COUNT(sources)`. This is the dataset a
superoptimizer / learned rewriter trains on: semantics → Pareto set of
realizations, weighted by real-world frequency. Train/val/test splits
must be by `cluster_id` (splitting by occurrence leaks duplicates).

## 10. CLI

```
opcodesifter scan   --db DB --create? <files...> [-v] [--jobs N]
opcodesifter query  --db DB '<spec-json>' [--disasm] [--limit N]
opcodesifter export --db DB --out FILE.jsonl
opcodesifter disasm <hex-bytes>
```

`--create` runs the §8 DDL. Exit codes: 0 ok, 1 usage error, 2 scan
error. `-v` prints per-file progress and reject-reason tallies
(timeouts, pc-escape, boring, canonicalize-overflow) — these tallies
are how we tune `MAX_CYCLES`, length caps, and vector sets.

## 11. Testing strategy

| Layer | What | How |
|-------|------|-----|
| `core` unit | canonicalization table (§5), validator branch containment, boring filter, RNG determinism | port the old `test/test.ts` canon/equiv cases to `#[test]`; they were good cases, just re-expressed |
| Executor | flag semantics, ADC/SBC overflow, page-crossing cycles, stack ops | rely on the crate's Klaus Dormann + solid65 suites; add our `RunState` tagging tests (code fetch untagged, writes tagged, prior-output readback) |
| End-to-end | scan a tiny golden corpus → assert exact `fragments`/`prints` rows | `testdata/` fixtures with checked-in expected JSONL; run in CI |
| Query | spec → fingerprint → hit set | fixture queries with known answers (e.g. the framebuffer example) |
| Fuzzing | validator/executor never panic on arbitrary bytes | `cargo fuzz` target over random 2–32 byte inputs (guards the `fetch_next_and_decode` panic path in particular) |

No golden-DB comparison against the TS version — there is no compat
requirement. Correctness is established by the crate's upstream
suites plus our own tagging/termination tests.

## 12. Milestones

**M1 — Core + executor (the hard part).**
Workspace skeleton; `core` (opcode table, validate, canon, vectors,
fingerprint); `executor-6502` with the §6.2 adapter; unit tests for
canon/validate/tagging. Exit criterion: `Executor::run` on hand-written
fragments matches hand-computed outputs/cycles.

**M2 — Scan + store.** ✅ (implemented)
`store` crate, `cli scan` with rayon + single-writer channel, reject
tallies. Exit criterion: scanning `testdata/` produces the checked-in
expected DB rows; scan of a few MB of corpus completes in seconds
(see the decode-first Phase-2 item below for measured numbers).

M2 implementation notes:
- Per-worker **canonical→outcome cache**: execution is deterministic
  in (canonical bytes, vectors), so identical canonical fragments
  are executed once and the fingerprint cloned per occurrence —
  provenance records are still emitted for *every* offset.
  (24 KB of repetitive code: 26 s → 1.8 s, identical DB contents.)
- Canonicalizer uses a linear-scan `Vec` map, not a `HashMap`
  (fragments have a handful of addresses; allocation dominated).
- Benchmarks (release, M-series): 64 KB random corpus in 1.6 s
  (26k unique fragments, 57k source rows). ~1 MB ≈ 25 s worst case;
  a single-walk boundary enumeration is the Phase-2 speedup if
  needed.
- `Store::insert_batch` prepares statements once per file and runs
  in one transaction per file; dedup is by `fragments.insns UNIQUE`
  with `INSERT OR IGNORE` for `sources`/`prints`.

**M3 — Query + export.** ✅ (implemented)
DSL parser/evaluator, SQL intersection, `--disasm`, JSONL export.
Exit criterion: the framebuffer query and 2–3 math queries return
known-good fragments from the golden corpus.

M3 implementation notes:
- DSL lives in `crates/cli/src/query.rs`: typed JSON spec
  (`inputs` with `reg`/`flag`/`mem8` kinds checked against the
  symbol, `outputs` as expression strings), a hand-written
  lexer + recursive-descent parser (no `eval`), and an evaluator
  in wrapping `u32`. Functions: `carry`, `zero`, `negative`,
  `low`, `high`, `overflow`. Specs are fingerprinted with the
  same vectors and `fingerprint::default_value` as scanned
  fragments, then intersected over `prints`
  (`Store::query_by_fingerprint`, ordered `len DESC, cycles_min
  ASC`), with provenance attached to every hit.
- `Symbol::parse` (inverse of `as_str`) and
  `opcode::disassemble_fragment` (multi-instruction, pc-relative
  branch targets) were added to `core`; `Store::open_in_memory`
  is now public for cross-crate tests.
- Export (`crates/cli/src/export.rs`): one JSONL line per
  cluster with Pareto (bytes vs cycles_min) members and
  `freq = COUNT(sources)`; records `clusters.best_fragid`
  (fewest cycles, then bytes). The `inputs` list is recomputed
  by executing each unique stored fragment once — it means
  *memory* reads tagged by the executor; register dependencies
  show up as fingerprint variation, not in `inputs`.
- Golden corpus: `testdata/golden.bin` (ADC/STA, LDA/STA,
  CLC/ADC imm) and `testdata/framebuffer.bin` (105-byte
  hand-assembled framebuffer-address routine). The DESIGN §9.1
  framebuffer query and three math queries return the expected
  fragments as integration tests. Two subtleties found while
  writing them: canonicalization remaps a fragment's first zp
  address to `$20` (so a lone `STA $21` is stored as `STA $20`),
  and constant-output fragments are filtered as boring at scan
  time, so constant specs never hit.
- `disasm <hex>` subcommand implemented (exit 1 on bad hex).

**M4 — Optimizer handoff.** ✅ (implemented)
Cluster/Pareto pass, `export`, frequency weighting; a small example
consumer that picks the best realization per cluster. This validates
that the dataset shape actually serves its second purpose.

M4 implementation notes:
- `clusters --db` lists every cluster with member count, Pareto
  size, total frequency, outputs, and best member (fewest cycles,
  then bytes). Pareto/best computation lives in
  `crates/cli/src/export.rs` and is shared by `export` and the
  consumer below; `clusters.best_fragid` is recorded by both.
- Example consumer `crates/cli/src/optimize.rs` (`optimize --db
  --out --json <target>`): works in canonical space (target
  windows are validated + canonicalized exactly like the scanner),
  finds occurrences of non-best members, and rewrites them to the
  cluster's best realization. Greedy, non-overlapping,
  longest-match-first.
- Safety rule: only in-place replacements are applied (best no
  longer than the member, NOP-padded otherwise). Longer best
  realizations are reported as `applicable=false` / `skipped_longer`
  and never written — code growth would shift offsets and break
  absolute references without real relocation.
- Frequency weighting: `freq_weighted_saving = Σ (cycles saved ×
  member freq)`, where `freq = COUNT(sources)` in the scanned
  corpus — an estimate of corpus-wide benefit, distinct from the
  saving inside the one target file.
- Verified end-to-end: optimizing the golden corpus against its
  own DB rewrites the 10B/15cy `CLC;ADC $20;STA $20;LDA #$42;
  STA $20;CLC` window to the 9B/13cy best realization (1 NOP pad,
  2 cycles saved); the framebuffer corpus rewrites 105B/168cy to
  103B/165cy (3 cycles saved) — both are the *same cluster*, i.e.
  provably equivalent under the fingerprint, with length preserved.
- Tests: dominated-member replacement (`ASL A;CLD` → `ASL A` + pad,
  freq-weighted saving asserted), longer-best not applied, empty
  target, and scan→optimize on the golden corpus.

**Phase 2 (explicitly later, architecturally anticipated):**
liveness-aware contexts (which symbols are live-out at a site);
SMT/exhaustive promotion of clusters to trusted rules.
(Decode-first discovery and structured/adversarial vectors are
done, below.)

Both remaining items are **designed** in the companion document
[`DESIGN-phase2.md`](DESIGN-phase2.md): liveness as a post-pass
`liveness` command writing per-occurrence `contexts` rows (with an
explicit `truncated` lower-bound flag), and promotion as a
`promote` command proving equivalence over a recorded domain
`D` (exhaustive tier with a no-indexed-addressing soundness
line, dense tier otherwise, refutation with counterexample).
The two share a use/def table in `core::opcode` (§1 of the
companion doc) and compose into sound subset rewriting.

Phase 2, item: **structured + adversarial vector sets** ✅
(implemented) — `v2-structured`: 5 constants + 4 patterns +
3 random + 4 adversarial register seeds (§4.2). The scanner records
the set in `meta` and refuses to mix sets (or pre-tracking v1 DBs)
in one database; `Store::create` now removes the file first, so
`--create` is a true fresh start and the guard's recovery advice.

Phase 2, item: **65C02 variant as a second `Executor` impl** ✅
(implemented) — `scan --variant nmos|65c02` (default `nmos`) selects
both the decode table and the executor; `--disasm` in `query` and
`optimize`'s window matching follow the database's variant.
- Core: `CpuVariant` + `opcode_for()` — the 65C02 table is the NMOS
  table plus an explicit override list (`INC A`, `BRA`, `(zp)`
  indirect, `STZ`, `BIT` imm/zpx/absx, `PHX/PLX/PHY/PLY`, and
  `BBR/BBS/RMB/SMB` decoded by low nibble with the bit in opcode
  bits 4–6) and three new addressing modes
  (`ZeroPageIndirect`, `ZeroPageBit`, `ZeroPageBitBranch`).
  Conservative: undocumented opcodes WDC/Rockwell treat as NOPs
  stay illegal; `STP`/`WAI` and `JMP (abs,X)` decode but are not
  fragment-legal.
- Executor: `Mos6502Executor<V: Variant>` generic adapter over
  mos6502; the 65C02 executor uses `W65C02S` (`Mos65C02<true,true>`,
  WDC+Rockwell) — the crate's `Cmos6502` alias is WDC-only and
  silently decodes bit instructions as NMOS `SLO`.
- Store: `meta` table records the database's variant
  (`Store::db_variant` / `get_meta` / `set_meta`); `scan` refuses
  to mix variants in one DB (exit 2). Pre-meta databases count as
  `nmos` and are stamped on first scan. Fingerprints themselves
  are executor-derived, so no per-fragment variant column is needed
  in v1.
- `testdata/c02.bin` (`INC A; STA $20 | PHX; INC A; PLX`) is the
  golden fixture: it stores under `65c02` and rejects under `nmos`.

Phase 2, item: **`RTS`-terminated routines and bounded loops** ✅
(implemented) — executor simulates a caller frame: SP is seeded
two below the vector SP with a return address of `end - 1` in the
frame slots, so `RTS` lands exactly at the fragment end. The final
SP check accepts `seeded - 2` (fell off the end) or `seeded`
(frame consumed by `RTS`); other values are `StackMismatch`.
Internal `JSR`/`RTS` pairs work the same way. Policy stands as
specified: a fragment that does not terminate within
`MAX_CYCLES`/`MAX_STEPS` on *any* vector is rejected
(`exec_failed: timeout`) — a partial fingerprint cannot be stored
in the current schema, so input-bounded loops that exceed the
budget on some vector (e.g. `DEX; BNE` with X seeded 0x00 → 256
iterations ≈ 2560 cycles) are excluded, while loops bounded
inside the fragment (e.g. `LDX #$04; …; DEX; BNE`) are stored
with exact cycle counts. Known limitation: `JSR` absolute targets
are canonicalized like any absolute operand, so internal `JSR`
byte strings do not survive `canonicalize` — such fragments fail
as `PcEscape` at scan time (direct execution supports them).
`testdata/rts.bin` is the golden fixture; golden-corpus scan
tallies are unchanged by the caller-frame change.

## 13. Risks and mitigations

- **`mos6502` API churn / panics.** Mitigated by the `Executor` trait
  and by fuzzing (§11). The crate is the largest dependency risk; the
  trait bounds it to one crate.
- **False equivalences from 16 vectors.** Real risk for optimizer use.
  Mitigated by design: fingerprints are *candidates*; §9.2 export
  marks them as such. Phase 2 (done): the v2 vector set targets the
  rare-input cases where uniform random data merges distinct
  functions (overflow/carry/borrow/wrap/zero). Remaining: SMT/
  exhaustive promotion of clusters to *trusted* rules before any
  rule is applied without re-validation.
- **SQLite write throughput.** Single-writer + one transaction per
  file + prepared statements. If this saturates, the escape hatch is
  JSONL-first scanning (workers write JSONL, a loader ingests) — the
  store trait boundary allows it.
- **Canonicalization collisions.** Page-aligned `AAAA,x/y` mapping can
  merge genuinely different arrays. This is inherent to the approach;
  the `inputs` record in §9.2 lets consumers detect aliasing-sensitive
  fragments.
- **Scope creep into a full emulator.** `devices.ts` (video/audio/
  probes) is not ported. If a future use needs PPU/VIC-aware
  fragments, that is a new `Bus` implementation, not a reason to
  resurrect the TS device framework.

## 14. Open questions

1. Vector count and composition — **answered in Phase 2**: keep 16,
   but make them structured + adversarial (`v2-structured`). The
   fingerprint format made this a one-line change; the cost was a
   rescan, enforced by the `meta`-based guard.
2. Should `inputs` be fingerprinted/stored per fragment (as in §9.2)
   from the start, or added when the optimizer lands at M4? (This
   doc's recommendation: record them during scan — `RunState` already
   sees every read; retrofitting means re-scanning.)
3. Query DSL: JSON-only, or also a Rust builder API in v1? (Leaning
   JSON-only for M3; builder is library sugar on the same AST.)

---

*Appendix: the old codebase is retained in git history (`master`
pre-rewrite) as reference for the canonicalization rules, the test
cases in `test/test.ts`, and the README example query — not as a
compatibility target.*
