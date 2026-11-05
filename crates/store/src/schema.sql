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

-- Filenames are stored once; sources/contexts refer by id.
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY,
  filename TEXT NOT NULL UNIQUE
);

-- File-level provenance only: which corpus files a fragment
-- occurs in (no per-occurrence offset).
CREATE TABLE IF NOT EXISTS sources(
  fragid INTEGER NOT NULL REFERENCES fragments(id),
  fileid INTEGER NOT NULL REFERENCES files(id),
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
