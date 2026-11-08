# Phase 3 Design: Corpus Catalog (images, provenance, tags, in-situ unpacking)

**Status:** 3.1 done; 3.2 tagger done (guards in promote/optimize pending); 3.3 done except Apple hires probe and memcpy/memset; 3.4 designed.
**Date:** 2026-11-08
**Audience:** implementers of the catalog work
**Companion to:** `DESIGN.md` (architecture), `DESIGN-phase2.md` (liveness, promotion)

Goal: turn the fingerprint database into a **catalog of interesting
routines** that can be turned into functions or macros, mined across
Apple ][ (DSK), Atari 2600 (A26/ROM), C64 (D64) and NES corpora.
A catalog entry is a *cluster* plus: where it came from (platform,
title, original address and bytes), what hardware it touches, what
algorithm it implements, and how it is called.

Four work items, in dependency order:

| # | Item | Depends on |
|---|------|-----------|
| 3.1 | Images, provenance, schema (loaders, `files` metadata, `exemplars`, `tags`) | — |
| 3.2 | Hardware-touch tagger (pre-canonicalization) | 3.1 |
| 3.3 | Derived tags + canned probes (`catalog tag`) | 3.1, 3.2 |
| 3.4 | In-situ unpacker (spike, then tiers) | 3.1 |

---

## 1. Phase 3.1 — Images, provenance, schema

### 1.1 Problem

Today a corpus file is flat bytes with no address. That loses the
base address (needed to resolve `JSR` targets and to show real
addresses in an exemplar), cannot look inside containers (disk
images, banked cartridges, iNES), and records nothing about the
platform.

### 1.2 `Image`

A new crate `crates/loader` turns a corpus path into `Vec<Image>`:

```rust
pub struct Image {
    pub locator: String,        // stable, re-resolvable id (see 1.3)
    pub bytes: Vec<u8>,
    pub base: u16,              // address of bytes[0] in the CPU space
    pub platform: Platform,     // apple2 | c64 | a26 | nes | flat
    pub origin: Origin,         // Static (v1); Unpacked/Dumped in 3.4
    pub container: Option<String>, // "dos33", "prodos", "d64", "F8", "mapper4", ...
    pub member: Option<String>,    // file name inside the container / "bank2"
    pub sha256: String,         // of base||bytes, for dedup
}
```

| Format | Detection | Images emitted |
|---|---|---|
| **DSK/DO/PO** (143360 B) | Try DOS-order and ProDOS-order sector layouts × {DOS 3.3 VTOC, ProDOS volume header}; first valid wins | `boot` (T0S0 at `$0800`); each DOS 3.3 `B` file / ProDOS `BIN`/`SYS` file at its load address. No recognizable filesystem → whole disk as one flat `raw` image |
| **A26** | Extension `a26`, or `bin`/`rom` under a platform-hinted directory | By size/heuristic: 2K, 4K single image; F8/FA/F6/F4 as 4K banks at `$F000`; E0 as 1K segments; anything unrecognized as 4K chunks |
| **D64** (35/40 tracks, ±error bytes) | Extension + size | Each `PRG` in the directory at its 2-byte load address |
| **NES** | `NES\x1A` magic (iNES and basic NES 2.0) | PRG only (CHR skipped). Mapper 0/3: one image; 7: 32K banks at `$8000`; 4 (MMC3 family): 8K banks plus the fixed last 16K at `$C000`; others: 16K banks at `$8000` with the last bank at `$C000` |
| `.prg` | Extension | Single image at its 2-byte load address |
| anything else | — | Flat image, base 0, platform from `--platform` / path hint else `flat` |

Directories are walked recursively in sorted order (known extensions
only; symlinks not followed). Files named explicitly are always
loaded. Platform may be forced with `scan --platform`.

Not handled (documented, tracked for later): 2MG headers, WOZ/NIB,
DPC/3F/FE/E7 bank layouts (fall back to chunks), NSF, FDS, T64/TAP/CRT.

### 1.3 Locators

`files.filename` becomes a **locator**: `path` for a flat file, or
`path#kind:index` for a member (`#boot`, `#dos:3`, `#pd:7`, `#prg:2`,
`#bank:1`, `#seg:5`, `#prgrom:0`). The index is the position in the
container's deterministic traversal order. `loader::load_locator`
re-resolves a locator by loading the container and picking the member
— this is what the liveness post-pass uses instead of `fs::read`.

### 1.4 Dedup

Images with equal `sha256` are scanned once (first wins); later
duplicates are skipped and counted. The check also consults
`files.sha256` already in the DB, so incremental scans don't rescan
the same ROM under a different path.

### 1.5 Schema (`schema_version = 4`)

```sql
files(id, filename UNIQUE,            -- locator
      platform, sha256, container, member,
      load_addr INTEGER, origin TEXT, parent_id INTEGER);

exemplars(fragid PRIMARY KEY, fileid, offset, orig_addr, orig_bytes BLOB);

tags(cluster_id, tag, source, score REAL,
     PRIMARY KEY (cluster_id, tag, source));
```

- `exemplars` holds the **first-seen occurrence of each new
  fragment**. The writer thread receives images in input order, so
  "first" is deterministic; incremental scans keep the earliest.
  Bytes are stored so the catalog never needs the corpus.
- `tags` is created empty in 3.1 and filled by 3.3. `source` is
  `auto:<pass>` (rebuildable) or `manual`.
- A database without `meta.schema_version = 4` is refused with a
  "rescan with --create" message (the same convention as vector-set
  mismatches). `sources` keeps file-level provenance only, as decided
  in the last commit; per-occurrence data lives in `contexts` and the
  exemplar.
- Occurrence data (`offset`, original address, raw bytes) travels in
  `core::Provenance` as an optional field, so existing call sites that
  build `Provenance::new(path)` are unchanged.

### 1.6 Tests

Hand-built tiny images per container (DOS 3.3 and ProDOS in both
sector orders, a D64 with a two-sector PRG chain, 2K/4K/8K-F8 cartridge,
iNES mapper 0/2/4 headers): assert member list, base addresses,
payload bytes, and dedup. Plus scan→DB tests for `files` metadata,
`exemplars`, locator round-trip through liveness, and schema refusal.

---

## 2. Phase 3.2 — Hardware-touch tagger

### 2.1 Why before canonicalization

Canonicalization maps every absolute operand to `$200…`, so
`STA $D020` and `STA $0400` become the same fragment. The tagger runs in
`scan_bytes` on the raw bytes.

### 2.2 Platform tables

`core/platform.rs`: per platform, address range + access direction →
named region id (u8, ≤ 32 per platform; read and write bits give a
u64 mask).

- **Apple ][**: keyboard `$C000/$C010`, speaker `$C030`, video
  switches `$C050–$C057`, buttons/paddles `$C061–$C070`, language card
  `$C080–$C08F`, slot I/O `$C090–$C0FF` (Disk II slot 6), slot ROM
  `$C100–$CFFF`.
- **C64**: VIC `$D000–$D3FF`, SID `$D400–$D7FF`, color RAM, CIA1/CIA2,
  and **zero-page `$00/$01`** (port/bank switching — canonicalization
  hides these too).
- **2600**: TIA (write and read maps, with mirrors), RIOT RAM, RIOT I/O
  `$280–$297`, bank-switch hotspots. TIA registers are in zero page, so
  named registers (`WSYNC`, `COLUBK`, …) come out of the table.
- **NES**: PPU `$2000–$2007`, APU `$4000–$4017`, OAM DMA `$4014`,
  controllers, PRG-RAM, and writes into `$8000+` (mapper writes).

### 2.3 Storage

`sources.hw_mask INTEGER` (OR-ed per `(frag, file)`; interpreted via
the file's platform). `(zp),y`-style indirect accesses can't be
resolved statically and set an `indirect` bit instead.

### 2.4 Soundness check (do first)

I/O-touching fragments are fingerprinted as plain RAM, so clusters that
differ only in a hardware address may merge. Before building the
tagger: a test asserting `STA $D020` and `STA $0400` canonicalize to the
same bytes; then determine what `promote` / `optimize` do with such
clusters. If it is a real hazard, fragments with `hw_mask != 0` are
excluded or flagged in those paths.

---

## 3. Phase 3.3 — Derived tags and probes

`opcodesifter catalog tag --db …` is idempotent: it deletes
`source LIKE 'auto:%'` rows and recomputes from the DB alone (no
rescan).

- **Derived:** platform spread and file count; shape (loop, nesting,
  RTS-terminated, straight-line, constant-cycle); ABI from `prints`;
  cost; `hw:*` names from `hw_mask`; path tags (platform, title, year,
  publisher from TOSEC/No-Intro-style names).
- **Probes:** `probes/*.json`, each `{name, tag, spec}` using the
  existing query DSL. Starter set: mul8, add16, sub16, cmp16, abs, neg16,
  nibble swap, bit-reverse, popcount, BCD add, hex→ASCII, min/max, LFSR,
  Apple hires address, C64 row×40.
- **Verification:** vectors filter, they do not prove
  (`DESIGN.md` §2). The promotion verifier compares members with each
  other, so it did not fit; `promote::verify_spec` checks one fragment
  against the spec (exhaustive ≤ 2^18, else sampled) and reuses its base
  images and assignment helpers. Verified tags score 1.0; refuted
  candidates are dropped. Each probe has a hand-assembled positive test.
- **Gap:** memcpy/memset need multi-byte memory outputs that the
  scalar `zXX` DSL can't express; deferred as a DSL extension.
- **Later (not in 3.x):** function-vs-macro scoring (JSR call-site
  counts, immediate-abstracted clustering) and catalog export.

---

## 4. Phase 3.4 — In-situ unpacker

Static scanning misses code that exists only after a decompressor or
loader runs. Where it matters differs by platform:

- **2600, NES:** code is uncompressed in ROM. Static scanning is
  enough for v1. (Stella and FCEUX are installed and could later supply
  executed-address ground truth; not needed to start.)
- **C64, Apple ][:** crunchers, custom loaders and boot-only disks.

### 4.1 Spike first (measure before building)

Pick ~5 disks (≥3 D64 incl. crunched, ≥2 DSK incl. a boot-only one).
For each, compare fragments/clusters found by static scan vs. from a
dump. If the gain is small, stop.

### 4.2 Tiers

- **Tier 1 — own tracer** (`crates/tracer`, `mos6502` with a tracing
  `Bus`): for D64 PRGs that don't need the disk after load. Run from the
  SYS entry with VIC raster/CIA/KERNAL stubs and a written-bytes bitmap;
  first execution of a byte written during the run = unpacked code.
  Stop on a cycle budget or when entry into fresh written regions
  settles. Needs KERNAL/BASIC ROM images (VICE data directory).
- **Tier 2 — real emulators:** VICE `x64sc` (multi-load C64) and MAME
  `apple2e`/`apple2p` with a Lua script (DSK boot), headless/warp, RAM
  dumps on a schedule. Open question for the spike: can the executed
  address set be extracted (MAME debugger `trace`/Lua; VICE monitor)? If
  not, tier 2 is snapshots only (noisier; tagged `dumped`).

### 4.3 Output

`opcodesifter unpack` writes dump images + JSON sidecar (ranges,
executed/written flags, timepoint, parent SHA). `scan` reads them as
images with `origin = unpacked@t` and `parent_id`; `--executed-only`
restricts to provably executed ranges.

---

## 5. Decisions

1. File-level `sources` stays; per-occurrence offsets live only in
   `contexts` and the first-seen `exemplars`.
2. `files.filename` is a re-resolvable **locator**, not just a path.
3. Tags attach to **clusters** and are rebuildable from the DB.
4. Hardware tagging happens pre-canonicalization, stored per
   `(frag, file)`.
5. 2600/NES are static-only in v1; unpacking targets C64/Apple.

## 6. Open questions

- `CHANGELOG.md` doesn't exist (global rule says to update it). Created
  as part of 3.1 unless told otherwise.
- Exact corpus paths and a set of crunched C64 disks for the 3.4 spike.
- Whether VICE KERNAL/BASIC and MAME Apple ROM sets are present
  (first step of the spike).
