//! SQLite store: fragments, fingerprints, and provenance.
//!
//! The schema (DESIGN.md §8) keys every row by provenance
//! (`sources.fragid + fileid`), so provenance tracking is
//! enforced at this layer, not just in `core`.
//!
//! Usage pattern (single writer): the scanner's writer thread owns
//! one `Store` and calls [`Store::insert_batch`] once per corpus
//! file. That method runs in one transaction, prepares statements
//! once, and deduplicates canonical `insns` against the
//! `fragments.insns UNIQUE` index.

use opcodesifter_core::fingerprint::{Fingerprint, Symbol};
use opcodesifter_core::liveness::LiveClass;
use opcodesifter_core::provenance::Provenance;
use rusqlite::{params, Connection};
use std::fmt;
use std::path::Path;

pub const SCHEMA: &str = include_str!("schema.sql");

/// Bumped when the table shapes change incompatibly. Databases with
/// any other value (or none) are refused: rescan with `--create`.
pub const SCHEMA_VERSION: &str = "4";

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    MissingSchema,
    /// Database was written by an older schema (found version or "none").
    StaleSchema(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Sqlite(e) => write!(f, "sqlite: {e}"),
            StoreError::Io(e) => write!(f, "io: {e}"),
            StoreError::MissingSchema => {
                write!(
                    f,
                    "database has no fragments table (run with --create first)"
                )
            }
            StoreError::StaleSchema(found) => write!(
                f,
                "database schema version is {found}, expected {SCHEMA_VERSION} — rescan with --create"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sqlite(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// One scanned fragment, ready to store. `provenance` is required —
/// there is no way to construct a record without a source file.
pub struct FragmentRecord {
    /// Canonical instruction bytes.
    pub insns: Vec<u8>,
    pub cycles_min: u32,
    pub cycles_max: u32,
    pub n_inputs: usize,
    pub fingerprint: Fingerprint,
    pub provenance: Provenance,
}

impl FragmentRecord {
    pub fn cluster_id(&self) -> i64 {
        opcodesifter_core::fingerprint::cluster_id(&self.fingerprint) as i64
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    /// Fragments whose canonical bytes were new to the DB.
    pub new_fragments: usize,
    /// Fragments whose bytes already existed (dedup hit).
    pub existing_fragments: usize,
    /// Provenance rows actually inserted (new fragid+file pairs).
    pub new_sources: usize,
}

/// One fragment matching a fingerprint query, with provenance.
pub struct FragmentHit {
    pub id: i64,
    pub insns: Vec<u8>,
    pub len: i64,
    pub cycles_min: i64,
    pub cycles_max: i64,
    pub n_inputs: i64,
    pub n_outputs: i64,
    pub cluster_id: i64,
    /// Filenames this fragment occurs in, ordered by filename.
    pub sources: Vec<String>,
}

/// A row of the `tags` table.
#[derive(Clone, Debug, PartialEq)]
pub struct TagRow {
    pub cluster_id: i64,
    pub tag: String,
    /// `auto:<pass>` (rebuildable) or `manual`.
    pub source: String,
    pub score: f64,
}

/// One (cluster, file) occurrence set with its hardware mask.
#[derive(Clone, Debug)]
pub struct SourceRow {
    pub cluster_id: i64,
    pub platform: String,
    pub filename: String,
    pub member: Option<String>,
    pub hw_mask: u64,
}

/// One fragment in a cluster (export view).
pub struct ClusterMember {
    pub fragid: i64,
    pub insns: Vec<u8>,
    pub len: i64,
    pub cycles_min: i64,
    pub cycles_max: i64,
    pub n_inputs: i64,
    /// `COUNT(sources)` — number of distinct corpus files this
    /// realization occurs in.
    pub freq: i64,
}

/// One cluster = one fingerprint = one semantic function.
pub struct ClusterRecord {
    pub cluster_id: i64,
    pub fingerprint: Fingerprint,
    pub members: Vec<ClusterMember>,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open an existing database. Fails with `MissingSchema` if the
    /// `fragments` table does not exist.
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)?;
        Self::check_schema(&conn)?;
        let store = Store { conn };
        match store.get_meta("schema_version")? {
            Some(v) if v == SCHEMA_VERSION => Ok(store),
            other => Err(StoreError::StaleSchema(other.unwrap_or_else(|| "none".into()))),
        }
    }

    /// Create a new database at `path` and apply the schema.
    /// Create a **fresh** database: any existing file at `path` is
    /// removed first. This is the correct way to rescan after a
    /// vector-set or variant change (see the scan guards).
    pub fn create(path: &Path) -> Result<Store> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Self::finish_setup(&conn)?;
        let store = Store { conn };
        store.set_meta("schema_version", SCHEMA_VERSION)?;
        Ok(store)
    }

    /// In-memory store (tests and ephemeral queries).
    pub fn open_in_memory() -> Result<Store> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Self::finish_setup(&conn)?;
        let store = Store { conn };
        store.set_meta("schema_version", SCHEMA_VERSION)?;
        Ok(store)
    }

    fn check_schema(conn: &Connection) -> Result<()> {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='fragments'",
            [],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(StoreError::MissingSchema);
        }
        Self::finish_setup(conn)
    }

    fn finish_setup(conn: &Connection) -> Result<()> {
        // Scan-time pragmas (DESIGN.md §7): the writer does bulk
        // inserts in one transaction per file, so durability tuning
        // is safe and buys a large speedup.
        conn.execute_batch(
            "PRAGMA journal_mode=MEMORY;
             PRAGMA synchronous=OFF;
             PRAGMA temp_store=MEMORY;
             CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS contexts(
               fragid INTEGER NOT NULL REFERENCES fragments(id),
               fileid INTEGER NOT NULL REFERENCES files(id),
               offset INTEGER NOT NULL,
               live_syms TEXT NOT NULL,
               live_classes TEXT NOT NULL,
               truncated INTEGER NOT NULL,
               PRIMARY KEY (fragid, fileid, offset)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS rules(
               cluster_id INTEGER PRIMARY KEY,
               level TEXT NOT NULL,
               inputs TEXT NOT NULL,
               method TEXT NOT NULL,
               counterexample TEXT
             );",
        )?;
        Ok(())
    }

    /// Read a `meta` key (`None` if absent). Tolerant of
    /// pre-meta databases: a missing table counts as absent.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare("SELECT value FROM meta WHERE key = ?1")?;
        let mut rows = stmt.query([key])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, String>(0)?)),
            None => Ok(None),
        }
    }

    /// Write a `meta` key (upsert). Raises `MissingSchema` if the
    /// database predates the `meta` table and cannot be upgraded
    /// in place (callers should `open`/`create` first, which
    /// creates the table in `finish_setup`).
    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(StoreError::MissingSchema);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            [key, value],
        )?;
        Ok(())
    }

    /// The CPU variant this database was scanned with, as stored
    /// in `meta` (`"nmos"` / `"65c02"`). Databases created before
    /// variants existed have no key and count as `nmos`.
    pub fn db_variant(&self) -> Result<String> {
        Ok(self
            .get_meta("variant")?
            .unwrap_or_else(|| "nmos".to_string()))
    }

    /// Insert one record (in its own implicit transaction).
    /// Returns `(fragid, was_new_fragment, was_new_source)`.
    pub fn insert_record(&mut self, rec: &FragmentRecord) -> Result<(i64, bool, bool)> {
        let stats = self.insert_batch(std::slice::from_ref(rec))?;
        // insert_batch can't distinguish per-record, so re-derive:
        // was_new is true iff new_fragments == 1 for a 1-record batch.
        Ok((
            self.last_fragid(rec)?,
            stats.new_fragments == 1,
            stats.new_sources == 1,
        ))
    }

    fn last_fragid(&self, rec: &FragmentRecord) -> Result<i64> {
        let id: i64 = self.conn.query_row(
            "SELECT id FROM fragments WHERE insns = ?",
            params![rec.insns],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Insert a batch (one corpus file's worth) in a single
    /// transaction. Statements are prepared once for the batch.
    pub fn insert_batch(&mut self, records: &[FragmentRecord]) -> Result<BatchStats> {
        let tx = self.conn.transaction()?;
        let mut stats = BatchStats::default();
        {
            let mut select = tx.prepare_cached("SELECT id FROM fragments WHERE insns = ?")?;
            let mut insert_frag = tx.prepare_cached(
                "INSERT INTO fragments (insns, len, cycles_min, cycles_max, n_inputs, n_outputs, cluster_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )?;
            let mut insert_file = tx.prepare_cached(
                "INSERT OR IGNORE INTO files (filename) VALUES (?)",
            )?;
            let mut select_file = tx.prepare_cached(
                "SELECT id FROM files WHERE filename = ?",
            )?;
            let mut insert_source = tx.prepare_cached(
                "INSERT OR IGNORE INTO sources (fragid, fileid) VALUES (?, ?)",
            )?;
            // Filenames repeat across a whole batch (one file per
            // batch from the scanner): resolve each to its files.id
            // once instead of inserting/selecting per record.
            let mut file_ids: std::collections::HashMap<String, i64> =
                std::collections::HashMap::new();
            let mut or_mask = tx.prepare_cached(
                "UPDATE sources SET hw_mask = hw_mask | ? WHERE fragid = ? AND fileid = ?",
            )?;
            let mut insert_print = tx.prepare_cached(
                "INSERT OR IGNORE INTO prints (fragid, sym, vec) VALUES (?, ?, ?)",
            )?;
            let mut insert_exemplar = tx.prepare_cached(
                "INSERT OR IGNORE INTO exemplars (fragid, fileid, offset, orig_addr, orig_bytes) \
                 VALUES (?, ?, ?, ?, ?)",
            )?;

            for rec in records {
                let existing: Option<i64> = select
                    .query_row(params![rec.insns], |r| r.get(0))
                    .optional()?;
                let fragid = if let Some(id) = existing {
                    stats.existing_fragments += 1;
                    id
                } else {
                    stats.new_fragments += 1;
                    insert_frag.execute(params![
                        rec.insns,
                        rec.insns.len() as i64,
                        rec.cycles_min as i64,
                        rec.cycles_max as i64,
                        rec.n_inputs as i64,
                        rec.fingerprint.len() as i64,
                        rec.cluster_id(),
                    ])?;
                    tx.last_insert_rowid()
                };

                let fileid = match file_ids.get(&rec.provenance.source) {
                    Some(&id) => id,
                    None => {
                        insert_file.execute(params![rec.provenance.source])?;
                        let id: i64 = select_file
                            .query_row(params![rec.provenance.source], |r| r.get(0))?;
                        file_ids.insert(rec.provenance.source.clone(), id);
                        id
                    }
                };
                let n = insert_source.execute(params![fragid, fileid])?;
                if n == 1 {
                    stats.new_sources += 1;
                }
                // Masks are ORed across occurrences (the same canonical
                // fragment may touch different regions in one file).
                if let Some(occ) = &rec.provenance.occurrence {
                    if occ.hw_mask != 0 {
                        // u64 bit pattern stored in SQLite's signed integer.
                        or_mask.execute(params![occ.hw_mask as i64, fragid, fileid])?;
                    }
                }
                // The first occurrence that creates a fragment is its
                // exemplar. Records arrive in image order, so this is
                // deterministic (DESIGN-phase3.md §1.5).
                if existing.is_none() {
                    if let Some(occ) = &rec.provenance.occurrence {
                        insert_exemplar.execute(params![
                            fragid,
                            fileid,
                            occ.offset as i64,
                            occ.addr as i64,
                            occ.raw
                        ])?;
                    }
                }

                // Prints are only needed for new fragments; for a
                // dedup hit they already exist (INSERT OR IGNORE
                // keeps this correct regardless).
                for (sym, col) in &rec.fingerprint {
                    insert_print.execute(params![fragid, sym.as_str(), col])?;
                }
            }
        }
        tx.commit()?;
        Ok(stats)
    }

    /// Number of fragment rows (test / diagnostics helper).
    pub fn fragment_count(&self) -> Result<i64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM fragments", [], |r| r.get(0))?;
        Ok(n)
    }

    /// Find fragments whose fingerprint matches `fp` on *every*
    /// symbol (SQL intersection over `prints`, implemented as
    /// per-symbol candidate sets intersected in Rust — `prints.vec`
    /// is a 16-byte BLOB, so equality is exact).
    ///
    /// Ordered `len DESC, cycles_min ASC, id ASC` (DESIGN.md §9.1),
    /// capped at `limit` hits (provenance is fetched only for the
    /// returned rows). An empty fingerprint matches nothing.
    pub fn query_by_fingerprint(
        &self,
        fp: &Fingerprint,
        limit: Option<usize>,
    ) -> Result<Vec<FragmentHit>> {
        if fp.is_empty() {
            return Ok(Vec::new());
        }
        let mut candidates: Option<std::collections::HashSet<i64>> = None;
        {
            let mut stmt = self
                .conn
                .prepare("SELECT fragid FROM prints WHERE sym = ? AND vec = ?")?;
            for (sym, col) in fp {
                let rows = stmt.query_map(params![sym.as_str(), col], |r| r.get::<_, i64>(0))?;
                let mut set = std::collections::HashSet::new();
                for r in rows {
                    set.insert(r?);
                }
                candidates = Some(match candidates {
                    None => set,
                    Some(prev) => prev.intersection(&set).copied().collect(),
                });
                if candidates.as_ref().unwrap().is_empty() {
                    return Ok(Vec::new());
                }
            }
        }
        let ids: Vec<i64> = candidates.unwrap().into_iter().collect();
        // Fetch + order the matching fragments (ids are few after
        // intersection; a placeholder list keeps this simple and
        // avoids dynamic SQL entirely).
        let mut hits = Vec::new();
        {
            let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql = format!(
                "SELECT id, insns, len, cycles_min, cycles_max, n_inputs, n_outputs, cluster_id \
                 FROM fragments WHERE id IN ({placeholders}) \
                 ORDER BY len DESC, cycles_min ASC, id ASC"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(ids.iter()), |r| {
                Ok(FragmentHit {
                    id: r.get(0)?,
                    insns: r.get(1)?,
                    len: r.get(2)?,
                    cycles_min: r.get(3)?,
                    cycles_max: r.get(4)?,
                    n_inputs: r.get(5)?,
                    n_outputs: r.get(6)?,
                    cluster_id: r.get(7)?,
                    sources: Vec::new(),
                })
            })?;
            for r in rows {
                hits.push(r?);
            }
        }
        if let Some(n) = limit {
            hits.truncate(n);
        }
        for hit in &mut hits {
            hit.sources = self.sources_for(hit.id)?;
        }
        Ok(hits)
    }

    /// All clusters with their member fragments and fingerprints,
    /// for the optimizer export (DESIGN.md §9.2). `freq` is
    /// `COUNT(sources)` — number of distinct corpus files the
    /// fragment occurs in. Clusters are ordered by `cluster_id`, members by
    /// `(len, cycles_min, id)`.
    pub fn export_clusters(&self) -> Result<Vec<ClusterRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT cluster_id, id, insns, len, cycles_min, cycles_max, n_inputs, \
             (SELECT COUNT(*) FROM sources WHERE fragid = fragments.id) \
             FROM fragments ORDER BY cluster_id ASC, len ASC, cycles_min ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                ClusterMember {
                    fragid: r.get(1)?,
                    insns: r.get(2)?,
                    len: r.get(3)?,
                    cycles_min: r.get(4)?,
                    cycles_max: r.get(5)?,
                    n_inputs: r.get(6)?,
                    freq: r.get(7)?,
                },
            ))
        })?;
        let mut flat: Vec<(i64, ClusterMember)> = Vec::new();
        for r in rows {
            flat.push(r?);
        }
        drop(stmt);

        let mut out: Vec<ClusterRecord> = Vec::new();
        for (cluster_id, member) in flat {
            if out.last().map(|c: &ClusterRecord| c.cluster_id) != Some(cluster_id) {
                out.push(ClusterRecord {
                    cluster_id,
                    fingerprint: Fingerprint::new(),
                    members: Vec::new(),
                });
            }
            out.last_mut().unwrap().members.push(member);
        }
        for cluster in &mut out {
            // All members of a cluster share one fingerprint by
            // construction (cluster_id is its hash); load it once
            // from the first member's prints rows.
            let first = cluster.members[0].fragid;
            let mut pmap = self
                .conn
                .prepare("SELECT sym, vec FROM prints WHERE fragid = ?")?;
            let prows = pmap.query_map(params![first], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for r in prows {
                let (sym, vec) = r?;
                if let Some(s) = opcodesifter_core::fingerprint::Symbol::parse(&sym) {
                    cluster.fingerprint.insert(s, vec);
                }
            }
        }
        Ok(out)
    }

    /// Record the Pareto-best fragment for a cluster (called by
    /// the export pass; the `clusters` table is optimizer-facing,
    /// not populated by scan — DESIGN.md §8).
    pub fn record_cluster_best(&self, cluster_id: i64, best_fragid: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO clusters (cluster_id, best_fragid) VALUES (?, ?) \
             ON CONFLICT(cluster_id) DO UPDATE SET best_fragid = excluded.best_fragid",
            params![cluster_id, best_fragid],
        )?;
        Ok(())
    }

    /// All filenames a fragment occurs in, ordered by filename.
    pub fn sources_for(&self, fragid: i64) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.filename FROM sources s JOIN files f ON f.id = s.fileid \
             WHERE s.fragid = ? ORDER BY f.filename",
        )?;
        let rows = stmt.query_map(params![fragid], |r| Ok(r.get::<_, String>(0)?))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// All `(fragid, insns, filename)` provenance rows for the
    /// liveness pass, ordered by filename so the pass can read
    /// each corpus file once. No offset is stored: occurrences
    /// are recovered by searching the file for `insns`.
    pub fn all_sources(&self) -> Result<Vec<(i64, Vec<u8>, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.id, f.insns, fl.filename \
             FROM sources s JOIN fragments f ON f.id = s.fragid \
             JOIN files fl ON fl.id = s.fileid \
             ORDER BY fl.filename, s.fragid",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Register (upsert) an image's metadata; returns its `files.id`.
    pub fn register_file(&mut self, m: &FileMeta) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO files (filename, platform, sha256, container, member, load_addr, origin, parent_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(filename) DO UPDATE SET platform = excluded.platform, \
               sha256 = excluded.sha256, container = excluded.container, \
               member = excluded.member, load_addr = excluded.load_addr, \
               origin = excluded.origin, parent_id = excluded.parent_id",
            params![
                m.filename,
                m.platform,
                m.sha256,
                m.container,
                m.member,
                m.load_addr as i64,
                m.origin,
                m.parent_id
            ],
        )?;
        Ok(self.conn.query_row(
            "SELECT id FROM files WHERE filename = ?",
            params![m.filename],
            |r| r.get(0),
        )?)
    }

    /// Locator of an already-registered image with this content hash
    /// (incremental-scan dedup).
    pub fn file_with_sha(&self, sha256: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT filename FROM files WHERE sha256 = ? ORDER BY id LIMIT 1",
                params![sha256],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// `filename -> platform` for every registered image (the liveness
    /// pass needs it to re-resolve locators the way the scan did).
    pub fn file_platforms(&self) -> Result<std::collections::HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT filename, platform FROM files")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let (f, p) = r?;
            out.insert(f, p);
        }
        Ok(out)
    }

    /// The stored exemplar for a fragment, if any.
    pub fn exemplar_for(&self, fragid: i64) -> Result<Option<Exemplar>> {
        Ok(self
            .conn
            .query_row(
                "SELECT f.filename, e.offset, e.orig_addr, e.orig_bytes \
                 FROM exemplars e JOIN files f ON f.id = e.fileid WHERE e.fragid = ?",
                params![fragid],
                |r| {
                    Ok(Exemplar {
                        filename: r.get(0)?,
                        offset: r.get(1)?,
                        orig_addr: r.get::<_, i64>(2)? as u16,
                        orig_bytes: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Replace every rebuildable (`auto:*`) tag with `tags`, in one
    /// transaction; `manual` tags are untouched. Returns rows written.
    pub fn replace_auto_tags(&mut self, tags: &[TagRow]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM tags WHERE source LIKE 'auto:%'", [])?;
        let mut n = 0;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO tags (cluster_id, tag, source, score) VALUES (?, ?, ?, ?)",
            )?;
            for t in tags {
                n += ins.execute(params![t.cluster_id, t.tag, t.source, t.score])?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    /// Tags of one cluster, ordered by tag then source.
    pub fn tags_for(&self, cluster_id: i64) -> Result<Vec<TagRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT cluster_id, tag, source, score FROM tags WHERE cluster_id = ? \
             ORDER BY tag, source",
        )?;
        let rows = stmt.query_map(params![cluster_id], |r| {
            Ok(TagRow { cluster_id: r.get(0)?, tag: r.get(1)?, source: r.get(2)?, score: r.get(3)? })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Cluster ids carrying `tag`, ascending.
    pub fn clusters_with_tag(&self, tag: &str) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT cluster_id FROM tags WHERE tag = ? ORDER BY cluster_id",
        )?;
        let rows = stmt.query_map(params![tag], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// One row per (fragment, file) occurrence set: the inputs the
    /// catalog tagger needs (platform spread, hardware, titles).
    pub fn cluster_source_rows(&self) -> Result<Vec<SourceRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT fr.cluster_id, f.platform, f.filename, f.member, s.hw_mask \
             FROM sources s JOIN fragments fr ON fr.id = s.fragid \
             JOIN files f ON f.id = s.fileid ORDER BY fr.cluster_id, f.filename",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SourceRow {
                cluster_id: r.get(0)?,
                platform: r.get(1)?,
                filename: r.get(2)?,
                member: r.get(3)?,
                hw_mask: r.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Per-file hardware masks of a fragment, as `(platform, mask)`
    /// (masks are interpreted via that platform's region table).
    pub fn hw_masks_for(&self, fragid: i64) -> Result<Vec<(String, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.platform, s.hw_mask FROM sources s JOIN files f ON f.id = s.fileid \
             WHERE s.fragid = ? ORDER BY f.filename",
        )?;
        let rows = stmt.query_map(params![fragid], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Insert (or replace) liveness contexts in one transaction.
    /// Returns the number of rows written. Idempotent: safe to
    /// rerun the pass.
    pub fn insert_contexts(&mut self, records: &[ContextRecord]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO contexts (fragid, fileid, offset, live_syms, live_classes, truncated) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )?;
        let mut insert_file = tx.prepare(
            "INSERT OR IGNORE INTO files (filename) VALUES (?)",
        )?;
        let mut select_file = tx.prepare(
            "SELECT id FROM files WHERE filename = ?",
        )?;
        let mut file_ids: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        let mut n = 0usize;
        for rec in records {
            let fileid = match file_ids.get(&rec.filename) {
                Some(&id) => id,
                None => {
                    insert_file.execute(params![rec.filename])?;
                    let id: i64 =
                        select_file.query_row(params![rec.filename], |r| r.get(0))?;
                    file_ids.insert(rec.filename.clone(), id);
                    id
                }
            };
            stmt.execute(params![
                rec.fragid,
                fileid,
                rec.offset,
                encode_syms(&rec.live_syms),
                encode_classes(&rec.live_classes),
                rec.truncated as i64,
            ])?;
            n += 1;
        }
        drop(stmt);
        drop(insert_file);
        drop(select_file);
        tx.commit()?;
        Ok(n)
    }

    /// Liveness contexts for one fragment (all its sources).
    /// Empty if the liveness pass has not run on this DB.
    pub fn contexts_for(&self, fragid: i64) -> Result<Vec<ContextRecord>> {
        self.contexts_for_fragids(&[fragid])
    }

    /// Liveness contexts for many fragments, ordered by
    /// (fragid, filename, offset).
    pub fn contexts_for_fragids(&self, fragids: &[i64]) -> Result<Vec<ContextRecord>> {
        if fragids.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = fragids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT c.fragid, f.filename, c.offset, c.live_syms, c.live_classes, c.truncated \
             FROM contexts c JOIN files f ON f.id = c.fileid \
             WHERE c.fragid IN ({placeholders}) ORDER BY c.fragid, f.filename, c.offset"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(fragids.iter()), |r| {
            let live_syms_text: String = r.get(3)?;
            let live_classes_text: String = r.get(4)?;
            Ok(ContextRecord {
                fragid: r.get(0)?,
                filename: r.get(1)?,
                offset: r.get(2)?,
                live_syms: decode_syms(&live_syms_text),
                live_classes: decode_classes(&live_classes_text),
                truncated: r.get::<_, i64>(5)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

/// One promotion verdict (DESIGN-phase2.md §3): the
/// equivalence domain `inputs` over which all cluster members
/// agree, and how it was established. `level` is one of
/// `"exhaustive"`, `"dense"`, or `"refuted"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub cluster_id: i64,
    pub level: String,
    /// The domain `D`: CSV of [`Symbol::as_str`] tokens plus the
    /// literal `"SP"` when the stack pointer is in the domain.
    pub inputs: Vec<String>,
    /// How the verdict was reached, e.g. `"exhaustive:131072"`.
    pub method: String,
    /// Human-readable counterexample, present iff refuted.
    pub counterexample: Option<String>,
}

/// Per-image metadata (DESIGN-phase3.md §1.5), registered before the
/// image's fragments are stored.
#[derive(Clone, Debug)]
pub struct FileMeta {
    /// Locator (see `opcodesifter-loader`).
    pub filename: String,
    pub platform: String,
    pub sha256: String,
    pub container: Option<String>,
    pub member: Option<String>,
    pub load_addr: u16,
    pub origin: String,
    pub parent_id: Option<i64>,
}

/// First-seen occurrence of a fragment, in original form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exemplar {
    pub filename: String,
    pub offset: i64,
    pub orig_addr: u16,
    pub orig_bytes: Vec<u8>,
}

/// One liveness context row: the live-out set of one
/// occurrence (DESIGN-phase2.md §2).
pub struct ContextRecord {
    pub fragid: i64,
    pub filename: String,
    pub offset: i64,
    pub live_syms: Vec<Symbol>,
    pub live_classes: Vec<LiveClass>,
    pub truncated: bool,
}

fn encode_syms(syms: &[Symbol]) -> String {
    syms.iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

impl Store {
    /// Record a promotion verdict (upsert). Raises
    /// `MissingSchema` if the database predates the `rules`
    /// table (open() upgrades in place, so this is defensive).
    pub fn record_rule(&self, rule: &Rule) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO rules (cluster_id, level, inputs, method, counterexample) 
             VALUES (?, ?, ?, ?, ?)",
            params![
                rule.cluster_id,
                rule.level,
                rule.inputs.join(","),
                rule.method,
                rule.counterexample,
            ],
        )?;
        Ok(())
    }

    /// The promotion verdict for one cluster, if any.
    pub fn rule_for_cluster(&self, cluster_id: i64) -> Result<Option<Rule>> {
        let mut stmt = self.conn.prepare(
            "SELECT level, inputs, method, counterexample FROM rules WHERE cluster_id = ?",
        )?;
        let mut rows = stmt.query(params![cluster_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(Rule {
                cluster_id,
                level: row.get(0)?,
                inputs: decode_tokens(&row.get::<_, String>(1)?),
                method: row.get(2)?,
                counterexample: row.get(3)?,
            })),
            None => Ok(None),
        }
    }

    /// All recorded promotion verdicts.
    pub fn all_rules(&self) -> Result<Vec<Rule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT cluster_id, level, inputs, method, counterexample FROM rules ORDER BY cluster_id")?;
        let rows = stmt.query_map([], |r| {
            Ok(Rule {
                cluster_id: r.get(0)?,
                level: r.get(1)?,
                inputs: decode_tokens(&r.get::<_, String>(2)?),
                method: r.get(3)?,
                counterexample: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn encode_classes(classes: &[LiveClass]) -> String {
    classes
        .iter()
        .map(|c| c.tag())
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_syms(text: &str) -> Vec<Symbol> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(',').filter_map(Symbol::parse).collect()
}

fn decode_classes(text: &str) -> Vec<LiveClass> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(',').filter_map(LiveClass::from_tag).collect()
}

fn decode_tokens(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(',').map(|t| t.to_string()).collect()
}

// `query_row(...).optional()` needs this trait in scope.
use rusqlite::OptionalExtension;

#[cfg(test)]
mod tests {
    use super::*;
    use opcodesifter_core::fingerprint::Symbol;
    use opcodesifter_core::vector::test_vectors;
    use std::collections::BTreeMap;

    fn record(insns: Vec<u8>, source: &str) -> FragmentRecord {
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a).collect());
        FragmentRecord {
            insns,
            cycles_min: 2,
            cycles_max: 2,
            n_inputs: 1,
            fingerprint: fp,
            provenance: Provenance::new(source),
        }
    }

    #[test]
    fn schema_mentions_provenance() {
        assert!(SCHEMA.contains("sources"));
        assert!(SCHEMA.contains("files"));
        assert!(SCHEMA.contains("fileid"));
        assert!(SCHEMA.contains("filename"));
    }

    #[test]
    fn meta_roundtrip_and_default_variant() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.db_variant().unwrap(), "nmos");
        assert_eq!(store.get_meta("absent").unwrap(), None);
        store.set_meta("variant", "65c02").unwrap();
        assert_eq!(store.db_variant().unwrap(), "65c02");
        store.set_meta("variant", "nmos").unwrap();
        assert_eq!(store.db_variant().unwrap(), "nmos");
    }

    #[test]
    fn insert_and_dedup_with_provenance() {
        let mut store = Store::open_in_memory().unwrap();
        let (id1, new1, src1) = store
            .insert_record(&record(vec![0xa9, 0x42], "roms/game.bin"))
            .unwrap();
        assert!(new1 && src1);
        assert_eq!(store.fragment_count().unwrap(), 1);

        // Same canonical bytes, different file: dedup hit, but
        // provenance must be recorded as a second source row.
        let (id2, new2, src2) = store
            .insert_record(&record(vec![0xa9, 0x42], "roms/other.bin"))
            .unwrap();
        assert_eq!(id1, id2);
        assert!(!new2 && src2);
        assert_eq!(store.fragment_count().unwrap(), 1);
        assert_eq!(
            store.sources_for(id1).unwrap(),
            vec!["roms/game.bin".to_string(), "roms/other.bin".to_string()]
        );
    }

    #[test]
    fn same_file_twice_is_idempotent() {
        let mut store = Store::open_in_memory().unwrap();
        let rec = record(vec![0xea], "a.bin");
        store.insert_record(&rec).unwrap();
        let (_, new2, src2) = store.insert_record(&rec).unwrap();
        assert!(!new2 && !src2);
        assert_eq!(store.sources_for(1).unwrap().len(), 1);
    }

    fn record_with_a(insns: Vec<u8>, source: &str, a: u8) -> FragmentRecord {
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vec![a; vecs.len()]);
        FragmentRecord {
            insns,
            cycles_min: 2,
            cycles_max: 2,
            n_inputs: 1,
            fingerprint: fp,
            provenance: Provenance::new(source),
        }
    }

    #[test]
    fn query_intersects_prints_and_keeps_provenance() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .insert_record(&record_with_a(vec![0xa9, 0x42], "a.bin", 0x42))
            .unwrap();
        store
            .insert_record(&record_with_a(vec![0xa9, 0x99], "b.bin", 0x99))
            .unwrap();
        // Same bytes as the first fragment: dedup, second source.
        store
            .insert_record(&record_with_a(vec![0xa9, 0x42], "c.bin", 0x42))
            .unwrap();

        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vec![0x42; vecs.len()]);
        let hits = store.query_by_fingerprint(&fp, None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].insns, vec![0xa9, 0x42]);
        assert_eq!(hits[0].sources.len(), 2);

        // A symbol the fragment never wrote matches nothing.
        let mut fp2: Fingerprint = BTreeMap::new();
        fp2.insert(Symbol::Zp(0x20), vec![0x00; vecs.len()]);
        assert!(store.query_by_fingerprint(&fp2, None).unwrap().is_empty());
        assert!(store
            .query_by_fingerprint(&Fingerprint::new(), None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn export_groups_by_cluster_with_freq() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .insert_record(&record_with_a(vec![0xa9, 0x42], "a.bin", 0x42))
            .unwrap();
        // Distinct bytes, identical fingerprint -> same cluster.
        store
            .insert_record(&record_with_a(vec![0xa9, 0x42, 0xea], "b.bin", 0x42))
            .unwrap();
        store
            .insert_record(&record_with_a(vec![0xa9, 0x99], "a.bin", 0x99))
            .unwrap();
        let clusters = store.export_clusters().unwrap();
        assert_eq!(clusters.len(), 2);
        let big = clusters.iter().find(|c| c.members.len() == 1).unwrap();
        assert_eq!(big.members[0].freq, 1);
        let shared = clusters.iter().find(|c| c.members.len() == 2).unwrap();
        assert!(shared.members.iter().all(|m| m.freq == 1));
        assert_eq!(shared.fingerprint[&Symbol::A], vec![0x42; 16]);
        store
            .record_cluster_best(shared.cluster_id, shared.members[0].fragid)
            .unwrap();
    }

    #[test]
    fn contexts_roundtrip() {
        let mut store = Store::open_in_memory().unwrap();
        let (id, _, _) = store
            .insert_record(&record(vec![0xa9, 0x01], "a.bin"))
            .unwrap();
        store
            .insert_contexts(&[ContextRecord {
                fragid: id,
                filename: "a.bin".to_string(),
                offset: 3,
                live_syms: vec![Symbol::A, Symbol::Zp(0x20)],
                live_classes: vec![LiveClass::Indexed(0x03)],
                truncated: true,
            }])
            .unwrap();
        let ctxs = store.contexts_for(id).unwrap();
        assert_eq!(ctxs.len(), 1);
        assert_eq!(ctxs[0].offset, 3);
        assert_eq!(ctxs[0].live_syms, vec![Symbol::A, Symbol::Zp(0x20)]);
        assert_eq!(ctxs[0].live_classes, vec![LiveClass::Indexed(0x03)]);
        assert!(ctxs[0].truncated);
        // all_sources carries the fragment bytes for the pass.
        let srcs = store.all_sources().unwrap();
        assert_eq!(srcs, vec![(id, vec![0xa9, 0x01], "a.bin".to_string())]);
        // Rerun is idempotent (INSERT OR REPLACE).
        store
            .insert_contexts(&[ContextRecord {
                fragid: id,
                filename: "a.bin".to_string(),
                offset: 3,
                live_syms: vec![],
                live_classes: vec![],
                truncated: false,
            }])
            .unwrap();
        let ctxs = store.contexts_for(id).unwrap();
        assert_eq!(ctxs.len(), 1);
        assert!(!ctxs[0].truncated);
    }

    #[test]
    fn fingerprint_roundtrip_via_prints() {
        let mut store = Store::open_in_memory().unwrap();
        let (id, _, _) = store
            .insert_record(&record(vec![0xa9, 0x01], "a.bin"))
            .unwrap();
        let (sym, vec): (String, Vec<u8>) = store
            .conn
            .query_row(
                "SELECT sym, vec FROM prints WHERE fragid = ? AND sym = 'A'",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sym, "A");
        assert_eq!(vec.len(), 16); // one byte per test vector
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("opcodesifter-store-{tag}-{}.db", std::process::id()))
    }

    #[test]
    fn stale_schema_version_is_refused() {
        let path = temp_path("stale");
        {
            let store = Store::create(&path).unwrap();
            assert_eq!(store.get_meta("schema_version").unwrap().as_deref(), Some(SCHEMA_VERSION));
            store.set_meta("schema_version", "2").unwrap();
        }
        match Store::open(&path) {
            Err(StoreError::StaleSchema(v)) => assert_eq!(v, "2"),
            other => panic!("expected StaleSchema, got {:?}", other.map(|_| ())),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn catalog_tables_exist_and_file_meta_upserts() {
        let mut store = Store::open_in_memory().unwrap();
        for t in ["exemplars", "tags"] {
            let n: i64 = store
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
                    params![t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{t}");
        }
        let meta = FileMeta {
            filename: "g.nes#prg:0".into(),
            platform: "nes".into(),
            sha256: "abc".into(),
            container: Some("mapper0".into()),
            member: Some("prg0".into()),
            load_addr: 0xC000,
            origin: "static".into(),
            parent_id: None,
        };
        let id = store.register_file(&meta).unwrap();
        // Re-registering the same locator updates in place, same id.
        let id2 = store.register_file(&FileMeta { sha256: "def".into(), ..meta.clone() }).unwrap();
        assert_eq!(id, id2);
        assert_eq!(store.file_with_sha("def").unwrap().as_deref(), Some("g.nes#prg:0"));
        assert_eq!(store.file_with_sha("abc").unwrap(), None);
    }
}
