OpcodeSifter
------------

This was inspired by
[Automatic Generation of Peephole Superoptimizers](https://theory.stanford.edu/~aiken/publications/papers/asplos06.pdf)
(PDF)
and this [GitHub project](https://github.com/RussellSprouts/6502-enumerator).

This program builds a database of searchable machine-language routines.

1. Scan a corpus of 6502 code
2. Pick out the legal fragments (including `RTS`-terminated routines
   and bounded loops)
3. Canonicalize the code, i.e. change memory addresses to predictable values
4. Execute the code on a series of test data vectors
5. Generate fingerprints (record the outputs)
6. Put the results in a SQLite database

You can then search the database for code fragments which meet a certain
fingerprint, export them as clusters for optimizer consumers, or run an
example optimizer that rewrites a target to each cluster's best
realization.

> **Implementation:** this is a Rust workspace (`crates/core`,
> `crates/executor-6502`, `crates/store`, `crates/cli`). See
> `DESIGN.md` for the architecture, data model, and project history.
> The original TypeScript implementation has been retired; it is
> preserved in git history (commit `0e1720f`) for reference. The Rust
> version is a fresh start: it does not read the old SQLite schema
> and its query language is a typed JSON DSL, not JavaScript `eval`.

Canonicalization
================

~~~
aa       starts at $20
(aa),y   starts at $20, increments by 2
aaaa     starts at $200
aaaa,x/y starts at $300/$400/$500/$600/$700
(aa,x) and aa,x     starts at $00, only one unique address allowed
#aa      left alone
~~~

Usage
=====

Build:

~~~
cargo build --release
# binary: target/release/opcodesifter
~~~

Scan a binary file into a new database:

~~~
opcodesifter scan --db 6502.db --create file.bin
~~~

Scan more files, or whole directories (walked recursively for
`dsk/do/po/d64/prg/a26/nes/bin/rom`). Each corpus file is opened by
format into one or more addressed *images*:

| Input | Images |
|---|---|
| Apple ][ `.dsk/.do/.po` | boot sector (`$0800`), each DOS 3.3 binary / ProDOS `BIN`/`SYS` file at its load address (unrecognized filesystem: one raw image) |
| C64 `.d64` | each PRG at its load address; bare `.prg` likewise |
| Atari 2600 `.a26` (or `.bin`/`.rom` under a `2600/`-style directory) | one image per bank (F8/FA/F6/F4/E0/E7; unknown layouts in 4K chunks) |
| NES `.nes` | PRG banks at the addresses their mapper maps them (CHR skipped) |
| anything else | flat bytes |

~~~
opcodesifter scan --db 6502.db "Atari 2600/" c64/*.d64 apple2/*.dsk *.nes
~~~

Use `--platform apple2|c64|a26|nes|flat` to force the interpretation
(e.g. `.bin` files that are 2600 ROMs). Byte-identical images are
scanned once (`images: N found, M duplicate`). Provenance is
file-level: every image is a `files` row (platform, container,
member, load address, SHA-256) and `sources` says which images a
fragment occurs in; the first occurrence of each fragment is also
kept in original, un-canonicalized form in `exemplars` (see
`DESIGN-phase3.md`).

Databases carry a `schema_version`; an older database is refused
with a message to rescan with `--create`.

Flags: `--min-len` (default 2), `--max-len` (default 32; raise it for
long routines), `--jobs`, `-v`, `--variant nmos|65c02` (default
`nmos`). A database is bound to one CPU variant and one test-vector
set (`v2-structured`, 16 vectors: 5 constants, 4 structured patterns,
3 seeded random, 4 adversarial register seeds); scanning with a
different variant or into a stale database is an error — use
`--create` (which starts a fresh database, removing any existing
file) to rescan. `--decode-first` restricts candidate fragment
starts to discovered instruction boundaries (linear sweep + branch
targets) — about 1.8× faster on data-heavy corpora, retaining most
fragments on real code, but missing overlapping code. Exit code 2 if
any file fails to read or a guard trips.

Query the database with a JSON spec (typed expressions, no `eval`):

~~~
opcodesifter query --db 6502.db \
  '{"inputs":{"A":"reg","z20":"mem8"},
    "outputs":{"z20":"A + z20","C":"carry(A + z20)"}}'
~~~

Expression language: integer literals, `+ - * / % & | ^ << >>`,
comparisons, and the functions `carry(e)`, `carry(a,b)`, `zero(e)`,
`negative(e)`, `low(e)`, `high(e)`, `overflow(a,b)`. Inputs are
`A/X/Y` (`reg`), `C/Z/N/V` (`flag`), or memory (`mem8`, written
`zXX` / `aXXXX` / `nXXXX`); every variable must be a declared input.
Add `--disasm` to print each hit, `--limit N` to cap the results.
Hits are ordered by length (desc) then cycles (asc).

Searching
=========

For example, the Apple ][ has a strange frame buffer layout which requires a
complex calculation:

~~~
0x2000 + (scanline&7)*0x400 + ((scanline>>3) & 7)*0x80 + (scanline>>6)*0x28
~~~

This is usually done with a lookup table, but some programs calculate this
value. We'll look for a routine which computes this value and places the
result in a 16-bit (two-byte) zero-page address. Our canonicalization
converts zero-page addresses to $20, $21, $22, etc., so we'll look for it
in $20/$21. (Note: a fragment's *first* zero-page address maps to `$20`,
so canonical symbol names depend on order of first use.)

The checked-in fixture `testdata/framebuffer.bin` contains a 105-byte
hand-written routine computing exactly this (scanned with
`--max-len 128`, since it exceeds the default window). Querying for it:

~~~
opcodesifter query --db fb.db --disasm \
  '{"inputs":{"A":"reg"},
    "outputs":{"z20":"0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28",
               "z21":"(0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28) >> 8"}}'
~~~

finds the routine (and its 103-byte equivalent prefix, same cluster).

Export & optimize
=================

Clusters group fragments by identical fingerprint (one semantic
function). For optimizer consumers:

~~~
opcodesifter clusters --db 6502.db          # cluster list + best member
opcodesifter export --db 6502.db --out optimizer.jsonl
~~~

`export` writes one JSON object per cluster with Pareto-optimal
members (bytes vs cycles), `freq = COUNT(sources)`, and the
recomputed input/output symbols.

The example optimizer consumer rewrites a target file to each
cluster's best realization (in-place only; longer realizations are
reported, never applied):

~~~
opcodesifter optimize --db 6502.db --out rewritten.bin --json report.json target.bin
~~~

Liveness-aware contexts
=======================

Each stored fragment occurrence is annotated with the symbols it
leaves *live-out*: what code following the occurrence reads before
redefining it. Run the post-pass after scanning (it rereads the
corpus files via the recorded provenance — no rescanning):

~~~
opcodesifter liveness --db 6502.db
~~~

Results land in the `contexts` table (per-occurrence live sets, plus
`truncated` when the forward window of 64 bytes runs out — those
sites are treated as unknown, never as empty). Two consumers:

- `query --live-out A,z20` keeps only hits with at least one
  non-truncated context covering those symbols (errors if the pass
  has not run).
- `export` gains a per-cluster `liveness_freq` histogram (fraction
  of occurrences where each symbol/class is live-out, and the
  truncated fraction), `null` when the pass has not run.

Trusted-rule promotion
======================

Fingerprints are only candidates: two fragments can agree on all 16
test vectors and still differ elsewhere. `promote` proves cluster
equivalence over an explicit domain instead — every assignment to
the domain (register/flag reads from the static use/def tables plus
exact memory references), checking that all members execute,
agree on every output, and agree on the final-SP class:

~~~
opcodesifter promote --db 6502.db [--max-clusters N --freq-min N --level exhaustive|dense]
~~~

Two tiers (DESIGN-phase2.md §3): **exhaustive** when the domain is
≤ 2^20 assignments and no member uses indexed/indirect addressing
(the touched byte would fall outside any scalar domain);
**dense** otherwise — corner fills, single-dimension sweeps, and
uniform samples (2^18 total) over rotated base patterns. Verdicts
land in the `rules` table: `exhaustive`/`dense` with the recorded
domain and method, or `refuted` with a counterexample assignment
(the first real refutations found a v2 blind spot: `A=0x7f, C=1`
where `V` disagrees). Reruns skip already-verified clusters.
`export --trusted` emits only verified clusters, each with a
`proof` field (`level`, `domain`, `method`).

Other commands: `opcodesifter disasm a9428520` prints a disassembly
of hex bytes.

Development
===========

~~~
cargo test --workspace     # 108 tests
~~~

Fixtures in `testdata/`: `sample.bin`, `golden.bin` (ADC/LDA math
routines), `framebuffer.bin` (105-byte framebuffer routine),
`rts.bin` (`RTS`-terminated routine + bounded loop), `c02.bin`
(65C02-only opcodes, scanned with `--variant 65c02`). The query and
optimize test suites scan them end-to-end (scan → query / export /
optimize) as regression tests.
