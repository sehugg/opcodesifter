# opcodesifter-core

Pure domain logic: opcode table, validation, canonicalization,
test vectors, fingerprints, provenance, executor trait.

## Regenerating `src/opcode.rs`

The table was generated from the retired legacy TypeScript sources
(preserved in git history at commit `0e1720f`):

- `src/cpu/disasm6502.ts` — `OPS_6502` (mnemonic, addressing mode, cycles)
- `src/main.ts` — `validinsns_6502` (fragment-legality + length)

The generated table in `src/opcode.rs` is checked in and is the
source of truth; regeneration is only needed if the table itself
changes.

Parse both with a regex for `{mn:"…",am:"…",nb:…,il:…,c1:…,c2:…}`
and the `validinsns_6502` array, map `am` strings to `AddrMode`,
and emit `Op { mnemonic, mode, len, cycles, extra_cycles, legal }`
with `len = validinsns[i]` for legal opcodes.
