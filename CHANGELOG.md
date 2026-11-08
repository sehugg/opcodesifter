# Changelog

## Unreleased

### Phase 3.3 — catalog tags and probes (DESIGN-phase3.md §3)

- `opcodesifter catalog tag --db DB [--probes DIR]`: derives per-cluster
  tags from the database alone (no rescan) into the `tags` table:
  `platform:*`, `spread:*`, `shape:*` (loop/branchy/straight/ends-rts/
  calls/const-time), `hw:<region>:<r|w>` / `hw:none` / `hw:indirect`,
  `title:*` (only for clusters in <= 3 titles) and `algo:*` from probes.
  Idempotent: replaces `auto:*` rows, keeps `manual` ones.
- `opcodesifter catalog list --db DB --tag T`: best realization, original
  location (file @addr) and all tags of each matching cluster.
- `probes/starter.json` (embedded in the binary): neg8, abs8, nibble-swap,
  mul3, mul10, hex-to-ascii, popcount, min8, max8, inc16, dec16. Probes
  constrain only the outputs they list, so a realization longer than the
  probe's `max_len` (default 12 bytes) does not count.
- Probe hits are verified: each candidate fragment is checked against the
  probe's spec by `promote::verify_spec` (exhaustive up to 2^18 input
  assignments, otherwise corner/sweep/random sampling) over rotating base
  images. A cluster gets its `algo:*` tag (score 1.0) only if a short
  realization passes; vector-only false positives are dropped and
  reported as "refuted" by `catalog tag`.
- New starter probes: mul8, add16, sub16, cmp16, neg16, bit-reverse,
  bcd-add (NMOS decimal ADC after CLC), lfsr8-r/-l (Galois $B8/$1D),
  row40 (C64 row*40). 16-bit probes assume the operand order lo/lo/hi/hi
  of canonical zero-page numbering (z20 a.lo, z21 b.lo, z22 a.hi, z23 b.hi).
  Every starter probe has a hand-assembled positive test.
- Not done: Apple hires row address (real code is mostly table-driven,
  and a hand-assembled case is >40 bytes) and memcpy/memset (needs
  multi-byte memory outputs in the DSL).

### Phase 3.2 — hardware-touch tagging (DESIGN-phase3.md §2)

- New `core::platform`: region tables for Apple ][, C64, 2600 (TIA/RIOT
  mirrors, WSYNC, bank-switch hotspots) and NES, and `hw_mask`, computed
  by the scanner on the *raw* bytes before canonicalization.
- Schema version 4: `sources.hw_mask` (ORed per fragment/file). Version 3
  databases are refused; rescan with `--create`.
- Confirmed hazard: `STA $D020` and `STA $0400` canonicalize to identical
  bytes (test in `canon.rs`), so such fragments share a cluster; neither
  `optimize` nor `promote` yet looks at `hw_mask`.

### Phase 3.1 — corpus images and catalog schema (DESIGN-phase3.md §1)

- New `opcodesifter-loader` crate: opens Apple ][ DSK/DO/PO (DOS 3.3 and
  ProDOS, either sector order), C64 D64 and PRG, Atari 2600 cartridges
  (2K/4K, F8/FA/F6/F4/E0/E7, chunked fallback) and iNES/NES 2.0 (PRG only)
  into addressed `Image`s with stable locators (`path#member`).
- `scan` accepts directories (recursive) and `--platform`; byte-identical
  images are scanned once, including against images already in the DB.
- Schema version 3: `files` gains platform/sha256/container/member/
  load_addr/origin/parent_id; new `exemplars` (first-seen occurrence in
  original form) and `tags` tables. Older databases are refused; rescan
  with `--create`.
- `liveness` re-resolves container members through the loader instead of
  re-reading raw files.
- Behavior change: a `.prg` file is now loaded at its 2-byte address
  (the address bytes are no longer scanned as code).
