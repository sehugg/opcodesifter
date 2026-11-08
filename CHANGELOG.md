# Changelog

## Unreleased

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
