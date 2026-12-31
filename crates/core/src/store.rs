//! The local store: SQLite, one file per profile. Waves' drops, the serial
//! ranges known complete, deletion tombstones, the outbox of pending sends,
//! and the media cache index. Schema version 1.
//!
//! The merge rules mirror the web's `lib/chat-store`: records by key, a
//! serial belongs to one record, stale revisions are rejected, and deleted
//! keys are tombstoned so late copies cannot bring them back.

use crate::api::{DropRecord, MediaRef};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// The store's schema version.
pub const SCHEMA_VERSION: i64 = 1;

/// A store failure.
#[derive(Debug)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "store: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// The stale revision rule (web `lib/chat-store/revision.ts`), on two copies'
/// `updated_at`: whether `new` is older than `held`. Equal revisions are not
/// stale, and an unedited copy is older than an edited one.
pub fn stale_revision(new: Option<i64>, held: Option<i64>) -> bool {
    held.is_some_and(|held| new.is_none_or(|new| new < held))
}

/// What a merge did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeStats {
    pub inserted: usize,
    pub updated: usize,
    /// Older revisions than the stored copy (rejected).
    pub stale: usize,
    /// Copies of tombstoned keys (ignored).
    pub tombstoned: usize,
}

/// A pending send as stored in the outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRow {
    pub client_id: String,
    pub wave_id: String,
    pub client_drop_id: String,
    /// The exact request body; retries resend it unchanged.
    pub request: String,
    /// The lifecycle state as JSON.
    pub state: String,
    pub created_at: i64,
    pub server_drop_id: Option<String>,
}

/// A cached media file's verified identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRow {
    pub url: String,
    pub sha256: String,
    pub bytes: i64,
    pub mime: String,
    /// How the bytes were verified: "cid", "sha256" or "first-fetch".
    pub verified_by: String,
}

/// The store.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    /// Learned this session: the server refuses `client_drop_id` (before
    /// R11-5). Not stored, so every new session tries the id again.
    pub server_lacks_client_drop_id: bool,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS drops(
  wave_id TEXT NOT NULL, id TEXT NOT NULL, serial_no INTEGER NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER, author TEXT,
  content TEXT NOT NULL, media TEXT NOT NULL, is_signed INTEGER NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY(wave_id, id));
CREATE UNIQUE INDEX IF NOT EXISTS drops_by_serial ON drops(wave_id, serial_no);
CREATE TABLE IF NOT EXISTS tombstones(wave_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(wave_id, id));
CREATE TABLE IF NOT EXISTS coverage(wave_id TEXT NOT NULL, lo INTEGER NOT NULL, hi INTEGER NOT NULL,
  PRIMARY KEY(wave_id, lo));
CREATE TABLE IF NOT EXISTS pending_sends(
  client_id TEXT PRIMARY KEY, wave_id TEXT NOT NULL, client_drop_id TEXT NOT NULL UNIQUE,
  request TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL, server_drop_id TEXT);
CREATE TABLE IF NOT EXISTS pending_accounts(
  client_id TEXT PRIMARY KEY, account TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS forget_pending_account AFTER DELETE ON pending_sends
BEGIN DELETE FROM pending_accounts WHERE client_id=OLD.client_id; END;
CREATE TABLE IF NOT EXISTS media(
  url TEXT PRIMARY KEY, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, mime TEXT NOT NULL,
  verified_by TEXT NOT NULL);
";

fn row_to_drop(r: &rusqlite::Row<'_>) -> rusqlite::Result<DropRecord> {
    let media: String = r.get(7)?;
    Ok(DropRecord {
        wave_id: r.get(0)?,
        id: r.get(1)?,
        serial_no: r.get(2)?,
        created_at: r.get(3)?,
        updated_at: r.get(4)?,
        author: r.get(5)?,
        content: r.get(6)?,
        media: serde_json::from_str::<Vec<MediaRef>>(&media).unwrap_or_default(),
        is_signed: r.get::<_, i64>(8)? != 0,
        client_drop_id: None,
        json: r.get(9)?,
    })
}

const DROP_COLUMNS: &str =
    "wave_id, id, serial_no, created_at, updated_at, author, content, media, is_signed, json";

impl Store {
    /// Opens (or creates) the store file.
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| StoreError(e.to_string()))?;
        }
        Self::init(Connection::open(path)?)
    }

    /// A store in memory (tests).
    pub fn open_in_memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match version {
            None => {
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )?;
            }
            Some(v) if v == SCHEMA_VERSION.to_string() => {}
            Some(v) => return Err(StoreError(format!("unknown store schema version {v}"))),
        }
        Ok(Store {
            conn,
            server_lacks_client_drop_id: false,
        })
    }

    /// Merges drops into a wave. Later copies in one batch win.
    pub fn merge(&mut self, wave_id: &str, drops: &[DropRecord]) -> Result<MergeStats> {
        let tx = self.conn.transaction()?;
        let mut stats = MergeStats::default();
        {
            let mut tomb =
                tx.prepare_cached("SELECT 1 FROM tombstones WHERE wave_id=?1 AND id=?2")?;
            let mut existing =
                tx.prepare_cached("SELECT updated_at FROM drops WHERE wave_id=?1 AND id=?2")?;
            let mut holder =
                tx.prepare_cached("SELECT id FROM drops WHERE wave_id=?1 AND serial_no=?2")?;
            let mut delete = tx.prepare_cached("DELETE FROM drops WHERE wave_id=?1 AND id=?2")?;
            let mut upsert = tx.prepare_cached(&format!(
                "INSERT INTO drops({DROP_COLUMNS}) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(wave_id, id) DO UPDATE SET serial_no=excluded.serial_no, created_at=excluded.created_at,
                 updated_at=excluded.updated_at, author=excluded.author, content=excluded.content,
                 media=excluded.media, is_signed=excluded.is_signed, json=excluded.json"
            ))?;
            for d in drops {
                if tomb.exists(params![wave_id, d.id])? {
                    stats.tombstoned += 1;
                    continue;
                }
                let stored: Option<Option<i64>> = existing
                    .query_row(params![wave_id, d.id], |r| r.get(0))
                    .optional()?;
                if stored.is_some_and(|held| stale_revision(d.updated_at, held)) {
                    stats.stale += 1;
                    continue;
                }
                // A serial belongs to one record: a later record replaces another holder.
                let other: Option<String> = holder
                    .query_row(params![wave_id, d.serial_no], |r| r.get(0))
                    .optional()?;
                if let Some(other) = other.filter(|o| *o != d.id) {
                    delete.execute(params![wave_id, other])?;
                }
                let media =
                    serde_json::to_string(&d.media).map_err(|e| StoreError(e.to_string()))?;
                upsert.execute(params![
                    wave_id,
                    d.id,
                    d.serial_no,
                    d.created_at,
                    d.updated_at,
                    d.author,
                    d.content,
                    media,
                    i64::from(d.is_signed),
                    d.json
                ])?;
                if stored.is_some() {
                    stats.updated += 1;
                } else {
                    stats.inserted += 1;
                }
            }
        }
        tx.commit()?;
        Ok(stats)
    }

    /// Forget only the revision we checked. A later page may show it again
    /// if the reader regains access. Only a deletion event is permanent.
    pub(crate) fn evict_revision(&mut self, d: &DropRecord) -> Result<()> {
        self.conn.execute(
            "DELETE FROM drops WHERE wave_id=?1 AND id=?2 AND serial_no=?3 AND updated_at IS ?4",
            params![d.wave_id, d.id, d.serial_no, d.updated_at],
        )?;
        Ok(())
    }

    /// Removes drops and tombstones their ids.
    pub fn remove(&mut self, wave_id: &str, ids: &[String]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut removed = 0;
        for id in ids {
            tx.execute(
                "INSERT OR IGNORE INTO tombstones(wave_id, id) VALUES(?1, ?2)",
                params![wave_id, id],
            )?;
            removed += tx.execute(
                "DELETE FROM drops WHERE wave_id=?1 AND id=?2",
                params![wave_id, id],
            )?;
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Newest first: drops below `before_serial` (or the newest), at most `limit`.
    pub fn page(
        &self,
        wave_id: &str,
        before_serial: Option<i64>,
        limit: u32,
    ) -> Result<Vec<DropRecord>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {DROP_COLUMNS} FROM drops WHERE wave_id=?1 AND serial_no < ?2 ORDER BY serial_no DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![wave_id, before_serial.unwrap_or(i64::MAX), limit],
            row_to_drop,
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get(&self, wave_id: &str, id: &str) -> Result<Option<DropRecord>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {DROP_COLUMNS} FROM drops WHERE wave_id=?1 AND id=?2"
        ))?;
        Ok(stmt
            .query_row(params![wave_id, id], row_to_drop)
            .optional()?)
    }

    pub fn holds_serial(&self, wave_id: &str, serial: i64) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM drops WHERE wave_id=?1 AND serial_no=?2")?;
        Ok(stmt.exists(params![wave_id, serial])?)
    }

    pub fn count(&self, wave_id: &str) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM drops WHERE wave_id=?1",
            [wave_id],
            |r| r.get(0),
        )?)
    }

    /// How many drops are held after serial `lo`, up to and including `hi`.
    pub(crate) fn count_between(&self, wave_id: &str, lo: i64, hi: i64) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM drops WHERE wave_id=?1 AND serial_no>?2 AND serial_no<=?3",
            params![wave_id, lo, hi],
            |r| r.get(0),
        )?)
    }

    /// Serial ranges known complete, ascending.
    pub fn coverage(&self, wave_id: &str) -> Result<Vec<(i64, i64)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT lo, hi FROM coverage WHERE wave_id=?1 ORDER BY lo")?;
        let rows = stmt.query_map([wave_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Records `[lo, hi]` as complete, merging it with ranges it overlaps.
    /// Ranges that only touch stay apart: serials are global, so the space
    /// between two ranges is unknown until fetched.
    pub fn add_coverage(&mut self, wave_id: &str, lo: i64, hi: i64) -> Result<()> {
        if hi < lo {
            return Ok(());
        }
        let (mut lo, mut hi) = (lo, hi);
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "SELECT lo, hi FROM coverage WHERE wave_id=?1 AND lo <= ?3 AND hi >= ?2",
            )?;
            let overlapping: Vec<(i64, i64)> = stmt
                .query_map(params![wave_id, lo, hi], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (l, h) in overlapping {
                lo = lo.min(l);
                hi = hi.max(h);
                tx.execute(
                    "DELETE FROM coverage WHERE wave_id=?1 AND lo=?2",
                    params![wave_id, l],
                )?;
            }
            tx.execute(
                "INSERT INTO coverage(wave_id, lo, hi) VALUES(?1, ?2, ?3)",
                params![wave_id, lo, hi],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // Refresh points ---------------------------------------------------------

    /// Serials at which a catch-up began, ascending. The page that ends at
    /// each has to be read again, because edits do not advance the serial.
    pub(crate) fn refresh_points(&self, wave_id: &str) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key=?1 || value ORDER BY 1",
        )?;
        let rows = stmt.query_map([format!("refresh:{wave_id}:")], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn add_refresh_point(&mut self, wave_id: &str, serial: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES(?1, ?2)",
            [format!("refresh:{wave_id}:{serial}"), serial.to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn remove_refresh_point(&mut self, wave_id: &str, serial: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM meta WHERE key=?1",
            [format!("refresh:{wave_id}:{serial}")],
        )?;
        Ok(())
    }

    // Outbox -----------------------------------------------------------------

    pub fn insert_pending(&mut self, row: &PendingRow) -> Result<()> {
        self.insert_pending_for(row, None)
    }

    pub(crate) fn insert_pending_for(
        &mut self,
        row: &PendingRow,
        account: Option<&str>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO pending_sends(client_id, wave_id, client_drop_id, request, state, created_at, server_drop_id)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                row.client_id,
                row.wave_id,
                row.client_drop_id,
                row.request,
                row.state,
                row.created_at,
                row.server_drop_id
            ],
        )?;
        if let Some(account) = account {
            tx.execute(
                "INSERT INTO pending_accounts(client_id, account) VALUES(?1, ?2)",
                params![row.client_id, account],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn pending_account(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT account FROM pending_accounts WHERE client_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn update_pending(
        &mut self,
        client_id: &str,
        state: &str,
        server_drop_id: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE pending_sends SET state=?2, server_drop_id=COALESCE(?3, server_drop_id) WHERE client_id=?1",
            params![client_id, state, server_drop_id],
        )?;
        Ok(())
    }

    /// Replaces a pending send's request body (only before it was accepted).
    pub fn update_request(&mut self, client_id: &str, request: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE pending_sends SET request=?2 WHERE client_id=?1",
            params![client_id, request],
        )?;
        Ok(())
    }

    pub fn delete_pending(&mut self, client_id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM pending_sends WHERE client_id=?1", [client_id])?;
        Ok(())
    }

    fn pending_where(&self, clause: &str, arg: &str) -> Result<Vec<PendingRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT client_id, wave_id, client_drop_id, request, state, created_at, server_drop_id
             FROM pending_sends WHERE {clause} ORDER BY created_at"
        ))?;
        let rows = stmt.query_map([arg], |r| {
            Ok(PendingRow {
                client_id: r.get(0)?,
                wave_id: r.get(1)?,
                client_drop_id: r.get(2)?,
                request: r.get(3)?,
                state: r.get(4)?,
                created_at: r.get(5)?,
                server_drop_id: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn pending(&self, client_id: &str) -> Result<Option<PendingRow>> {
        Ok(self
            .pending_where("client_id=?1", client_id)?
            .into_iter()
            .next())
    }

    pub fn pending_by_client_drop_id(&self, client_drop_id: &str) -> Result<Option<PendingRow>> {
        Ok(self
            .pending_where("client_drop_id=?1", &client_drop_id.to_ascii_lowercase())?
            .into_iter()
            .next())
    }

    pub fn pending_in_wave(&self, wave_id: &str) -> Result<Vec<PendingRow>> {
        self.pending_where("wave_id=?1", wave_id)
    }

    // Media ------------------------------------------------------------------

    pub fn media(&self, url: &str) -> Result<Option<MediaRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT url, sha256, bytes, mime, verified_by FROM media WHERE url=?1",
        )?;
        Ok(stmt
            .query_row([url], |r| {
                Ok(MediaRow {
                    url: r.get(0)?,
                    sha256: r.get(1)?,
                    bytes: r.get(2)?,
                    mime: r.get(3)?,
                    verified_by: r.get(4)?,
                })
            })
            .optional()?)
    }

    pub fn put_media(&mut self, row: &MediaRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO media(url, sha256, bytes, mime, verified_by) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(url) DO UPDATE SET sha256=excluded.sha256, bytes=excluded.bytes, mime=excluded.mime,
             verified_by=excluded.verified_by",
            params![row.url, row.sha256, row.bytes, row.mime, row.verified_by],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn drop_at(id: &str, serial: i64, updated_at: Option<i64>) -> DropRecord {
        DropRecord {
            id: id.into(),
            wave_id: "w".into(),
            serial_no: serial,
            created_at: serial * 1000,
            updated_at,
            author: Some("a".into()),
            content: format!("drop {id}"),
            media: vec![],
            is_signed: false,
            client_drop_id: None,
            json: "{}".into(),
        }
    }

    #[test]
    fn refresh_points_are_kept_per_wave() {
        let mut s = Store::open_in_memory().unwrap();
        for (wave, serial) in [("w", 100), ("w", 9), ("w", 9), ("w:1", 7), ("W", 5)] {
            s.add_refresh_point(wave, serial).unwrap();
        }
        assert_eq!(s.refresh_points("w").unwrap(), [9, 100]);
        s.remove_refresh_point("w", 9).unwrap();
        assert_eq!(s.refresh_points("w").unwrap(), [100]);
        assert_eq!(s.refresh_points("w:1").unwrap(), [7]);
        assert_eq!(s.refresh_points("W").unwrap(), [5]);
        assert_eq!(s.refresh_points("other").unwrap(), [0i64; 0]);
    }

    #[test]
    fn merge_rules() {
        let mut s = Store::open_in_memory().unwrap();
        let st = s
            .merge("w", &[drop_at("a", 1, None), drop_at("b", 2, None)])
            .unwrap();
        assert_eq!(st.inserted, 2);
        // An edit is newer; an unedited copy after it is stale.
        let edited = DropRecord {
            content: "edited".into(),
            ..drop_at("a", 1, Some(50))
        };
        assert_eq!(s.merge("w", &[edited]).unwrap().updated, 1);
        assert_eq!(s.merge("w", &[drop_at("a", 1, None)]).unwrap().stale, 1);
        assert_eq!(s.get("w", "a").unwrap().unwrap().content, "edited");
        // A serial belongs to one record.
        s.merge("w", &[drop_at("c", 2, None)]).unwrap();
        assert!(s.get("w", "b").unwrap().is_none());
        // Tombstones keep deleted drops out.
        s.remove("w", &["c".into()]).unwrap();
        assert_eq!(
            s.merge("w", &[drop_at("c", 2, None)]).unwrap().tombstoned,
            1
        );
        assert_eq!(s.count("w").unwrap(), 1);
    }

    #[test]
    fn pages_newest_first() {
        let mut s = Store::open_in_memory().unwrap();
        let drops: Vec<_> = (1..=10)
            .map(|i| drop_at(&format!("d{i}"), i * 3, None))
            .collect();
        s.merge("w", &drops).unwrap();
        let first = s.page("w", None, 4).unwrap();
        assert_eq!(
            first.iter().map(|d| d.serial_no).collect::<Vec<_>>(),
            vec![30, 27, 24, 21]
        );
        let next = s.page("w", Some(21), 4).unwrap();
        assert_eq!(next[0].serial_no, 18);
        assert!(s.holds_serial("w", 3).unwrap());
    }

    #[test]
    fn coverage_merges_overlaps_only() {
        let mut s = Store::open_in_memory().unwrap();
        s.add_coverage("w", 10, 20).unwrap();
        s.add_coverage("w", 30, 40).unwrap();
        s.add_coverage("w", 21, 29).unwrap();
        assert_eq!(s.coverage("w").unwrap(), vec![(10, 20), (21, 29), (30, 40)]);
        s.add_coverage("w", 15, 35).unwrap();
        assert_eq!(s.coverage("w").unwrap(), vec![(10, 40)]);
    }

    #[test]
    fn schema_version_is_checked() {
        let dir = std::env::temp_dir().join(format!("client-core-store-{}", std::process::id()));
        let path = dir.join("store.db");
        let _ = std::fs::remove_dir_all(&dir);
        drop(Store::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        conn.execute("UPDATE meta SET value='99' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(Store::open(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
