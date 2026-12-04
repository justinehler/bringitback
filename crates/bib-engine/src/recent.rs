//! The registry of recent scan sessions, for "resume where you left off".
//!
//! [`RecentSessions`] keeps a small JSON index (`recent-sessions.json`) in a workspace
//! or cache folder, with one [`RecentSession`] per `.bibscan` file: what was scanned,
//! how far the scan got and its status. The index is rewritten atomically (temporary
//! file + rename), so a crash never leaves it half-written; if it is missing or corrupt
//! it is rebuilt by scanning the workspace (and any extra folders) for `.bibscan` files,
//! which are also picked up when they were created without the registry.
//!
//! A scan that is still marked [`ScanStatus::Running`] but is not running in this process
//! was interrupted by a crash or a forced quit: [`RecentSessions::list_recent`] flags it
//! as [`RecentSession::interrupted`] so the UI can offer to resume it.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::devices::TargetSpec;
use crate::error::Result;
use crate::scanner::{ScanMode, ScanStatus};
use crate::session::ScanSession;

/// File name of the index in the workspace folder.
pub const INDEX_FILE: &str = "recent-sessions.json";
/// Extension of session files.
pub const SESSION_EXTENSION: &str = "bibscan";
/// Most sessions the index keeps (oldest dropped first).
pub const MAX_RECENT: usize = 200;

const INDEX_VERSION: u32 = 1;

/// One scan session in the registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecentSession {
    /// The `.bibscan` file.
    pub session_path: PathBuf,
    /// Path (or name) of the scanned source.
    pub source_path: String,
    /// Size of the source in bytes.
    pub source_size: u64,
    /// Partition (or whole device) scanned.
    pub target: TargetSpec,
    /// Requested scan mode.
    pub mode: ScanMode,
    /// Filesystem identifier (`apfs`, `ntfs`, ...), if one was recognized.
    pub fs_kind: Option<String>,
    /// Volume label, if any.
    pub volume_label: Option<String>,
    /// Recorded scan status.
    pub status: ScanStatus,
    /// Files recovered from filesystem metadata.
    pub entries_found: u64,
    /// Raw carved hits.
    pub carved_found: u64,
    /// Bytes of the target covered so far.
    pub bytes_scanned: u64,
    /// Bytes of the target to cover.
    pub bytes_total: u64,
    /// Scan start (ms since the Unix epoch).
    #[serde(default)]
    pub started_at: i64,
    /// Last update (ms since the Unix epoch).
    pub updated_at: i64,
    /// Error that stopped the scan, if it failed.
    #[serde(default)]
    pub error: Option<String>,
    /// `true` when the session says [`ScanStatus::Running`] but no scan in this process
    /// is writing it: it was interrupted (crash, forced quit) and can be resumed.
    /// Computed by [`RecentSessions::list_recent`]; not stored.
    #[serde(default, skip_deserializing)]
    pub interrupted: bool,
}

impl RecentSession {
    /// The registry record of `session`, or `None` for an in-memory session or one that
    /// holds no scan yet.
    pub fn from_session(session: &ScanSession) -> Result<Option<Self>> {
        let Some(path) = session.path() else {
            return Ok(None);
        };
        let Some(meta) = session.scan_meta()? else {
            return Ok(None);
        };
        let volume = session.volume()?;
        let (entries_found, carved_found) = session.found_counts()?;
        let target_len = meta.target.len_bytes;
        let (bytes_scanned, bytes_total) = if meta.mode.carves() {
            let total = if meta.carve_total > 0 {
                meta.carve_total
            } else {
                target_len
            };
            let done = if meta.carve_done {
                total
            } else {
                meta.carve_checkpoint.min(total)
            };
            (done, total)
        } else {
            let done = meta.metadata_mode.is_some() || meta.status == ScanStatus::Completed;
            (if done { target_len } else { 0 }, target_len)
        };
        Ok(Some(Self {
            session_path: normalize(path),
            source_path: meta.source_path,
            source_size: meta.source_size,
            target: meta.target,
            mode: meta.mode,
            fs_kind: volume.as_ref().map(|v| v.kind.as_str().to_string()),
            volume_label: volume.and_then(|v| v.label),
            status: meta.status,
            entries_found,
            carved_found,
            bytes_scanned,
            bytes_total,
            started_at: meta.started_at,
            updated_at: meta.updated_at,
            error: meta.error,
            interrupted: false,
        }))
    }

    /// `true` when the scan can be continued (anything but a completed scan, or an
    /// interrupted one).
    pub fn is_resumable(&self) -> bool {
        self.interrupted || self.status != ScanStatus::Completed
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct IndexFile {
    version: u32,
    sessions: Vec<RecentSession>,
}

/// The registry of recent sessions (see the [module docs](self)).
///
/// Methods take `&self` and are safe to call from several threads; each change is a
/// read-modify-write of the index under an internal lock.
#[derive(Debug)]
pub struct RecentSessions {
    dir: PathBuf,
    scan_dirs: Vec<PathBuf>,
    /// Sessions a scan in this process is currently writing.
    active: Mutex<HashSet<PathBuf>>,
    lock: Mutex<()>,
}

/// Canonical form of a session path (as given when it cannot be resolved).
fn normalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn same_path(a: &Path, b: &Path) -> bool {
    a == b || normalize(a) == normalize(b)
}

impl RecentSessions {
    /// A registry whose index lives in `dir` (created if missing). `dir` is also scanned
    /// for `.bibscan` files the index does not know yet.
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            scan_dirs: vec![dir.clone()],
            dir,
            active: Mutex::new(HashSet::new()),
            lock: Mutex::new(()),
        })
    }

    /// Also discovers `.bibscan` files in `dir` (not recursive).
    pub fn with_scan_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        if !self.scan_dirs.contains(&dir) {
            self.scan_dirs.push(dir);
        }
        self
    }

    /// The workspace folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of the JSON index.
    pub fn index_path(&self) -> PathBuf {
        self.dir.join(INDEX_FILE)
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn active(&self) -> std::sync::MutexGuard<'_, HashSet<PathBuf>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads the index; `None` when it is missing or unreadable (rebuilt by scanning).
    fn load(&self) -> Option<Vec<RecentSession>> {
        let bytes = std::fs::read(self.index_path()).ok()?;
        let idx: IndexFile = serde_json::from_slice(&bytes).ok()?;
        (idx.version <= INDEX_VERSION).then_some(idx.sessions)
    }

    fn save(&self, sessions: &[RecentSession]) -> Result<()> {
        let idx = IndexFile {
            version: INDEX_VERSION,
            sessions: sessions.to_vec(),
        };
        let json = serde_json::to_vec_pretty(&idx)?;
        let path = self.index_path();
        let tmp = self
            .dir
            .join(format!(".{INDEX_FILE}.{}.tmp", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// `.bibscan` files in the scan folders that `known` does not list.
    fn discover(&self, known: &[RecentSession]) -> Vec<RecentSession> {
        let mut found = Vec::new();
        for dir in &self.scan_dirs {
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let is_session_ext = path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(SESSION_EXTENSION));
                if !is_session_ext || !path.is_file() {
                    continue;
                }
                let norm = normalize(&path);
                if known
                    .iter()
                    .chain(found.iter())
                    .any(|r: &RecentSession| r.session_path == norm)
                {
                    continue;
                }
                if !ScanSession::is_session_file(&path) {
                    continue;
                }
                let rec = ScanSession::open(&path)
                    .ok()
                    .and_then(|s| RecentSession::from_session(&s).ok().flatten());
                if let Some(rec) = rec {
                    found.push(rec);
                }
            }
        }
        found
    }

    fn sort_and_cap(list: &mut Vec<RecentSession>) {
        list.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.session_path.cmp(&b.session_path))
        });
        list.truncate(MAX_RECENT);
    }

    /// Every known session, most recently updated first. Sessions found on disk but
    /// missing from the index are added to it; interrupted scans are flagged.
    pub fn list_recent(&self) -> Result<Vec<RecentSession>> {
        let _g = self.guard();
        let loaded = self.load();
        let corrupt = loaded.is_none() && self.index_path().exists();
        let mut list = loaded.unwrap_or_default();
        let found = self.discover(&list);
        let changed = !found.is_empty() || corrupt;
        list.extend(found);
        Self::sort_and_cap(&mut list);
        if changed {
            self.save(&list)?;
        }
        let active = self.active();
        for r in &mut list {
            r.interrupted = r.status == ScanStatus::Running && !active.contains(&r.session_path);
        }
        Ok(list)
    }

    /// Sessions that were interrupted while scanning (see [`RecentSession::interrupted`]).
    pub fn interrupted(&self) -> Result<Vec<RecentSession>> {
        Ok(self
            .list_recent()?
            .into_iter()
            .filter(|r| r.interrupted)
            .collect())
    }

    /// The record of `session_path`, if registered.
    pub fn get(&self, session_path: &Path) -> Result<Option<RecentSession>> {
        Ok(self
            .list_recent()?
            .into_iter()
            .find(|r| same_path(&r.session_path, session_path)))
    }

    /// Adds or refreshes the record of `session` (call it when a scan starts, at its
    /// checkpoints and when it stops). While the session is [`ScanStatus::Running`] it
    /// counts as active in this process, so it is not reported as interrupted. Returns
    /// the record, or `None` for an in-memory session or one without a scan.
    pub fn upsert_from_session(&self, session: &ScanSession) -> Result<Option<RecentSession>> {
        let Some(rec) = RecentSession::from_session(session)? else {
            return Ok(None);
        };
        {
            let mut active = self.active();
            if rec.status == ScanStatus::Running {
                active.insert(rec.session_path.clone());
            } else {
                active.remove(&rec.session_path);
            }
        }
        self.upsert(rec.clone())?;
        Ok(Some(rec))
    }

    /// Adds or replaces a record (matched by session path).
    pub fn upsert(&self, mut rec: RecentSession) -> Result<()> {
        let _g = self.guard();
        rec.session_path = normalize(&rec.session_path);
        rec.interrupted = false;
        let mut list = self.load().unwrap_or_default();
        list.retain(|r| !same_path(&r.session_path, &rec.session_path));
        list.push(rec);
        Self::sort_and_cap(&mut list);
        self.save(&list)
    }

    /// Forgets `session_path` (the file itself is left alone). Returns `true` if it was
    /// registered.
    pub fn remove(&self, session_path: &Path) -> Result<bool> {
        let _g = self.guard();
        let mut list = self.load().unwrap_or_default();
        let before = list.len();
        list.retain(|r| !same_path(&r.session_path, session_path));
        self.active().retain(|p| !same_path(p, session_path));
        let removed = list.len() != before;
        if removed {
            self.save(&list)?;
        }
        Ok(removed)
    }

    /// Drops records whose `.bibscan` file no longer exists. Returns how many.
    pub fn prune_missing(&self) -> Result<usize> {
        let _g = self.guard();
        let mut list = self.load().unwrap_or_default();
        let before = list.len();
        list.retain(|r| r.session_path.is_file());
        let pruned = before - list.len();
        if pruned > 0 {
            self.save(&list)?;
        }
        Ok(pruned)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::session::ScanMeta;
    use crate::util::now_ms;

    fn meta(status: ScanStatus, mode: ScanMode, updated_at: i64) -> ScanMeta {
        ScanMeta {
            source_path: "/dev/disk4".into(),
            source_size: 1 << 30,
            target: TargetSpec {
                partition: Some(2),
                offset_bytes: 1 << 20,
                len_bytes: 1 << 29,
            },
            mode,
            history_id: None,
            status,
            started_at: updated_at - 1000,
            updated_at,
            finished_at: None,
            metadata_mode: None,
            carve_done: false,
            carve_checkpoint: 1 << 27,
            carve_total: 1 << 29,
            error: None,
        }
    }

    fn make_session(path: &Path, status: ScanStatus, updated_at: i64) -> ScanSession {
        let mut s = ScanSession::create(path).unwrap();
        s.put_scan_meta(&meta(status, ScanMode::FullWithCarve, updated_at))
            .unwrap();
        s
    }

    #[test]
    fn records_session_details_and_orders_by_update() {
        let ws = tempfile::tempdir().unwrap();
        let reg = RecentSessions::new(ws.path().join("cache")).unwrap();
        let a = make_session(&ws.path().join("a.bibscan"), ScanStatus::Completed, 1_000);
        let b = make_session(&ws.path().join("b.bibscan"), ScanStatus::Cancelled, 2_000);
        let rec = reg.upsert_from_session(&a).unwrap().unwrap();
        assert_eq!(rec.source_path, "/dev/disk4");
        assert_eq!(rec.target.partition, Some(2));
        assert_eq!(rec.mode, ScanMode::FullWithCarve);
        assert_eq!(rec.bytes_scanned, 1 << 27);
        assert_eq!(rec.bytes_total, 1 << 29);
        assert_eq!((rec.entries_found, rec.carved_found), (0, 0));
        assert_eq!(rec.fs_kind, None);
        reg.upsert_from_session(&b).unwrap();
        // Upserting again replaces, not duplicates.
        reg.upsert_from_session(&a).unwrap();
        let list = reg.list_recent().unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].session_path.ends_with("b.bibscan"));
        assert!(list[0].is_resumable());
        assert!(!list[1].is_resumable());
        assert!(reg.index_path().is_file());
        // In-memory sessions are not registered.
        assert!(reg
            .upsert_from_session(&ScanSession::in_memory().unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn running_sessions_from_a_previous_run_are_interrupted() {
        let ws = tempfile::tempdir().unwrap();
        let path = ws.path().join("crash.bibscan");
        let s = make_session(&path, ScanStatus::Running, now_ms());
        let reg = RecentSessions::new(ws.path()).unwrap();
        reg.upsert_from_session(&s).unwrap();
        // Still running in this process: not interrupted.
        assert!(reg.interrupted().unwrap().is_empty());
        assert!(!reg.list_recent().unwrap()[0].interrupted);
        // "Restart": a fresh registry over the same folder sees a dead running scan.
        drop(reg);
        let reg = RecentSessions::new(ws.path()).unwrap();
        let interrupted = reg.interrupted().unwrap();
        assert_eq!(interrupted.len(), 1);
        assert!(interrupted[0].is_resumable());
        assert!(same_path(&interrupted[0].session_path, &path));
        // The stored index never persists the computed flag.
        let raw = std::fs::read_to_string(reg.index_path()).unwrap();
        let idx: IndexFile = serde_json::from_str(&raw).unwrap();
        assert!(!idx.sessions[0].interrupted);
    }

    #[test]
    fn discovers_unindexed_sessions_and_rebuilds_a_corrupt_index() {
        let ws = tempfile::tempdir().unwrap();
        let extra = tempfile::tempdir().unwrap();
        drop(make_session(
            &ws.path().join("one.bibscan"),
            ScanStatus::Failed,
            5,
        ));
        drop(make_session(
            &extra.path().join("two.bibscan"),
            ScanStatus::Completed,
            6,
        ));
        // Not sessions: ignored.
        std::fs::write(ws.path().join("junk.bibscan"), b"not sqlite").unwrap();
        drop(ScanSession::create(ws.path().join("empty.bibscan")).unwrap());
        let reg = RecentSessions::new(ws.path())
            .unwrap()
            .with_scan_dir(extra.path());
        let list = reg.list_recent().unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(list[0].status, ScanStatus::Completed);
        assert_eq!(list[1].status, ScanStatus::Failed);
        // Corrupt index: rebuilt from disk.
        std::fs::write(reg.index_path(), b"{ truncated").unwrap();
        assert_eq!(reg.list_recent().unwrap().len(), 2);
        let raw = std::fs::read(reg.index_path()).unwrap();
        assert!(serde_json::from_slice::<IndexFile>(&raw).is_ok());
    }

    #[test]
    fn remove_and_prune_missing() {
        let ws = tempfile::tempdir().unwrap();
        let cache = ws.path().join("cache");
        let reg = RecentSessions::new(&cache).unwrap();
        let p1 = ws.path().join("keep.bibscan");
        let p2 = ws.path().join("gone.bibscan");
        let p3 = ws.path().join("forget.bibscan");
        for (p, t) in [(&p1, 1), (&p2, 2), (&p3, 3)] {
            let s = make_session(p, ScanStatus::Cancelled, t);
            reg.upsert_from_session(&s).unwrap();
        }
        assert!(reg.remove(&p3).unwrap());
        assert!(!reg.remove(&p3).unwrap());
        std::fs::remove_file(&p2).unwrap();
        assert_eq!(reg.prune_missing().unwrap(), 1);
        assert_eq!(reg.prune_missing().unwrap(), 0);
        let list = reg.list_recent().unwrap();
        assert_eq!(list.len(), 1);
        assert!(same_path(&list[0].session_path, &p1));
        assert!(reg.get(&p1).unwrap().is_some());
        assert!(reg.get(&p2).unwrap().is_none());
    }
}
