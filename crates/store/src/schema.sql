CREATE TABLE IF NOT EXISTS fragments(
  id INTEGER PRIMARY KEY,
  insns BLOB NOT NULL UNIQUE,
  len INTEGER NOT NULL,
  cycles_min INTEGER NOT NULL,
  cycles_max INTEGER NOT NULL,
  n_inputs INTEGER NOT NULL,
  n_outputs INTEGER NOT NULL,
  cluster_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fragments_len ON fragments(len DESC);

-- One row per corpus *image* (DESIGN-phase3.md §1). Filenames are
-- stored once; sources/contexts refer by id. `filename` is a locator:
-- a path, or `path#member` for a member of a container.
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY,
  filename TEXT NOT NULL UNIQUE,
  platform TEXT NOT NULL DEFAULT 'flat',
  sha256 TEXT,
  container TEXT,
  member TEXT,
  load_addr INTEGER NOT NULL DEFAULT 0,
  origin TEXT NOT NULL DEFAULT 'static',
  parent_id INTEGER REFERENCES files(id)
);
CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);

-- First-seen occurrence of each fragment in its original form, so the
-- catalog can show real addresses/operands without the corpus.
CREATE TABLE IF NOT EXISTS exemplars(
  fragid     INTEGER PRIMARY KEY REFERENCES fragments(id),
  fileid     INTEGER NOT NULL REFERENCES files(id),
  offset     INTEGER NOT NULL,
  orig_addr  INTEGER NOT NULL,
  orig_bytes BLOB NOT NULL
);

-- Catalog tags attach to clusters. `source` is 'auto:<pass>'
-- (rebuildable by `catalog tag`) or 'manual'.
CREATE TABLE IF NOT EXISTS tags(
  cluster_id INTEGER NOT NULL,
  tag        TEXT NOT NULL,
  source     TEXT NOT NULL,
  score      REAL,
  PRIMARY KEY (cluster_id, tag, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_tags_tag ON tags(tag);

-- File-level provenance only: which corpus files a fragment
-- occurs in (no per-occurrence offset).
CREATE TABLE IF NOT EXISTS sources(
  fragid INTEGER NOT NULL REFERENCES fragments(id),
  fileid INTEGER NOT NULL REFERENCES files(id),
  -- OR of platform::hw_mask over this file's occurrences of the
  -- fragment (regions the raw bytes touch; canonicalization hides them).
  hw_mask INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (fragid, fileid)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS prints(
  fragid INTEGER NOT NULL REFERENCES fragments(id),
  sym TEXT NOT NULL,
  vec BLOB NOT NULL,
  PRIMARY KEY (fragid, sym)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_prints_lookup ON prints(sym, vec, fragid);

CREATE TABLE IF NOT EXISTS clusters(
  cluster_id INTEGER PRIMARY KEY,
  best_fragid INTEGER REFERENCES fragments(id)
);

CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Per-occurrence liveness (offset is the occurrence identity here).
CREATE TABLE IF NOT EXISTS contexts(
  fragid       INTEGER NOT NULL REFERENCES fragments(id),
  fileid       INTEGER NOT NULL REFERENCES files(id),
  offset       INTEGER NOT NULL,
  live_syms    TEXT NOT NULL,
  live_classes TEXT NOT NULL,
  truncated    INTEGER NOT NULL,
  PRIMARY KEY (fragid, fileid, offset)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS rules(
  cluster_id     INTEGER PRIMARY KEY,
  level          TEXT NOT NULL,
  inputs         TEXT NOT NULL,
  method         TEXT NOT NULL,
  counterexample TEXT
);
