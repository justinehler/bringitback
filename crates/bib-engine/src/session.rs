//! The scan session store: one SQLite file (`.bibscan`) per scan.
//!
//! A session records which source and partition were scanned, the volume's probe result,
//! every entry found (filesystem metadata and carved hits), history points, warnings and
//! the carving checkpoint. Sessions can be closed, reopened, queried page by page while
//! a scan is still writing (WAL mode), and resumed.
//!
//! SQLite is compiled into the binary (`rusqlite` `bundled`), so no system library is
//! needed on any platform.
//!
//! Entry ids are session ids (SQLite row ids), stable for the life of the session. The
//! driver's own id is kept internally to read content back.
//!
//! While a scan writes a session file it holds an advisory lock file next to it
//! (`<name>.bibscan.lock`, see [`ScanSession::lock_for_scan`]) naming the process, so a
//! second scan of the same file is refused and other processes can tell a scan that is
//! running ([`ScanSession::scan_lock_holder`]) from one that was interrupted.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use bib_carver::{CarvedFile, Confidence};
use bib_fs::{
    EntryKind, EntrySource, ExtentRun, FsEntry, HistoryKind, HistoryPoint, ProbeResult,
    RecoveryHealth,
};
use rusqlite::types::ToSql;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row, Transaction};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::category::{extension_of, EntryCategory};
use crate::devices::TargetSpec;
use crate::error::{EngineError, Result};
use crate::scanner::{ScanMode, ScanStatus};
use crate::util::{db_to_size, db_to_u64, now_ms, size_to_db, u64_to_db};
use crate::verify::ContentStatus;

/// Advisory lock held while a scan writes a session file (see
/// [`ScanSession::lock_for_scan`]). Dropping it removes the lock file.
#[derive(Debug)]
pub struct ScanLock {
    path: PathBuf,
}

/// The lock file of session `session`: `<session>.lock`.
pub fn scan_lock_path(session: &Path) -> PathBuf {
    let mut name = session.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    session.with_file_name(name)
}

impl ScanLock {
    fn acquire(session: &Path) -> Result<Option<Self>> {
        use std::io::Write as _;
        let path = scan_lock_path(session);
        let me = format!(
            "{} {}\n",
            std::process::id(),
            process_start_marker(std::process::id())
        );
        for _ in 0..4 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let lock = ScanLock { path };
                    if f.write_all(me.as_bytes()).and_then(|()| f.flush()).is_err() {
                        return Ok(None);
                    }
                    return Ok(Some(lock));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    if let Some(pid) = lock_holder(&path, &text) {
                        return Err(EngineError::InvalidArgument(format!(
                            "{} is being scanned by another process (PID {pid}); wait for it \
                             to finish or stop it first",
                            session.display()
                        )));
                    }
                    // Stale: move it aside, then make sure what was moved is the stale
                    // lock read above and not one a racing process just created.
                    let aside = path.with_extension(format!("stale-{}", std::process::id()));
                    if std::fs::rename(&path, &aside).is_ok() {
                        let moved = std::fs::read_to_string(&aside).unwrap_or_default();
                        if moved != text {
                            let _ = std::fs::rename(&aside, &path);
                        } else {
                            let _ = std::fs::remove_file(&aside);
                        }
                    }
                }
                // Read-only folders and the like: scanning proceeds without the lock.
                Err(_) => return Ok(None),
            }
        }
        Err(EngineError::InvalidArgument(format!(
            "could not take the scan lock of {}",
            session.display()
        )))
    }
}

impl Drop for ScanLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The live process holding lock file `lock` whose content is `text` (`"<pid>
/// <start marker>"`).
fn lock_holder(lock: &Path, text: &str) -> Option<u32> {
    let mut it = text.split_whitespace();
    let Some(pid) = it.next().and_then(|p| p.parse::<u32>().ok()) else {
        // Being written right now, or garbage: trust it only while it is fresh.
        let fresh = std::fs::metadata(lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < std::time::Duration::from_secs(10));
        return fresh.then_some(0);
    };
    let marker = it.next().unwrap_or("0");
    if !process_alive(pid) {
        return None;
    }
    // A recorded start time that no longer matches means the PID was reused.
    let now = process_start_marker(pid);
    if marker != "0" && now != "0" && marker != now {
        return None;
    }
    Some(pid)
}

/// When process `pid` started, as a single whitespace-free token, or `"0"` when
/// unknown. Distinguishes a reused PID from the original process, so a stale lock never
/// blocks a session for good. Linux: clock ticks since boot (`/proc`); macOS and other
/// Unix systems: `ps -o lstart=`; Windows: the process start time from PowerShell.
fn process_start_marker(pid: u32) -> String {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // Field 22 (starttime); fields after the parenthesized command name start at 3.
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .unwrap_or("0")
            .to_string()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let out = crate::util::run_command(
            "ps",
            &["-o", "lstart=", "-p", &pid.to_string()],
            std::time::Duration::from_secs(2),
        );
        marker_token(out.as_deref())
    }
    #[cfg(windows)]
    {
        let script =
            format!("(Get-Process -Id {pid} -ErrorAction Stop).StartTime.ToUniversalTime().Ticks");
        let out = crate::util::run_command(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            std::time::Duration::from_secs(10),
        );
        marker_token(out.as_deref())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        "0".to_string()
    }
}

/// A command's output as one lock-file token (`"0"` when empty or unavailable).
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn marker_token(out: Option<&[u8]>) -> String {
    let text = out.map(String::from_utf8_lossy).unwrap_or_default();
    let token: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    if token.is_empty() {
        "0".into()
    } else {
        token
    }
}

/// Whether process `pid` exists.
fn process_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        crate::util::run_command(
            "ps",
            &["-p", &pid.to_string(), "-o", "pid="],
            std::time::Duration::from_secs(2),
        )
        .is_some()
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        crate::util::run_command(
            "tasklist",
            &["/FI", &filter, "/NH", "/FO", "CSV"],
            std::time::Duration::from_secs(5),
        )
        .is_some_and(|out| String::from_utf8_lossy(&out).contains(&format!("\"{pid}\"")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// `PRAGMA application_id` of `.bibscan` files ("BIBS").
const APPLICATION_ID: i32 = 0x4249_4253;
/// Current schema version.
const SCHEMA_VERSION: i64 = 1;
/// Top-level folder holding carved hits.
pub const CARVED_DIR: &str = "/$Carved";
/// Largest page [`ScanSession::query_entries`] returns.
pub const MAX_PAGE: u64 = 10_000;
/// Page size when [`SessionFilter::limit`] is `0`.
pub const DEFAULT_PAGE: u64 = 500;
/// Warnings kept per session.
const MAX_WARNINGS: i64 = 10_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source_path TEXT NOT NULL,
    source_size INTEGER NOT NULL,
    partition INTEGER,
    target_offset INTEGER NOT NULL,
    target_len INTEGER NOT NULL,
    mode TEXT NOT NULL,
    history_id TEXT,
    status TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    finished_at INTEGER,
    metadata_mode TEXT,
    carve_done INTEGER NOT NULL DEFAULT 0,
    carve_checkpoint INTEGER NOT NULL DEFAULT 0,
    carve_total INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE TABLE IF NOT EXISTS volume (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    kind TEXT NOT NULL,
    info TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    fs_id INTEGER UNIQUE,
    parent_fs_id INTEGER,
    parent_id INTEGER,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    category TEXT NOT NULL,
    extension TEXT,
    size INTEGER NOT NULL,
    created INTEGER,
    modified INTEGER,
    accessed INTEGER,
    deleted INTEGER NOT NULL,
    source TEXT NOT NULL,
    health TEXT NOT NULL,
    health_ratio REAL,
    carved_offset INTEGER UNIQUE,
    carved_kind TEXT,
    mime TEXT,
    confidence TEXT,
    size_validated INTEGER,
    overlap_bytes INTEGER NOT NULL DEFAULT 0,
    extents TEXT NOT NULL DEFAULT '[]',
    fs_meta TEXT NOT NULL DEFAULT 'null'
);
CREATE INDEX IF NOT EXISTS idx_entries_parent ON entries(parent_id, kind, name);
CREATE INDEX IF NOT EXISTS idx_entries_unresolved ON entries(parent_fs_id) WHERE parent_id IS NULL;
CREATE TABLE IF NOT EXISTS history_points (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    timestamp INTEGER,
    entry_count INTEGER
);
CREATE TABLE IF NOT EXISTS warnings (id INTEGER PRIMARY KEY, message TEXT NOT NULL);
";

/// Secondary indexes for browsing and filtering. They slow bulk ingest down, so a new
/// session is created without them and they are built once a scan ends
/// ([`ScanSession::ensure_query_indexes`]); sessions from older versions already have
/// them.
const QUERY_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS idx_entries_path ON entries(path);
CREATE INDEX IF NOT EXISTS idx_entries_name ON entries(name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_entries_deleted ON entries(deleted, kind);
CREATE INDEX IF NOT EXISTS idx_entries_health ON entries(health);
CREATE INDEX IF NOT EXISTS idx_entries_source ON entries(source);
CREATE INDEX IF NOT EXISTS idx_entries_category ON entries(category);
CREATE INDEX IF NOT EXISTS idx_entries_view ON entries(parent_id, (kind = 'directory') DESC, name COLLATE NOCASE ASC, id ASC);
";

/// The trigram full-text index of entry names (external content: `entries`), used by
/// [`ScanSession::query_viewport`] searches once built and up to date.
const FTS_SCHEMA: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(name, content='entries', content_rowid='id', tokenize='trigram');
";

/// Tables added after schema version 1. They are additive (older readers ignore them),
/// so they are created on open instead of bumping [`SCHEMA_VERSION`].
const EXT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS content_checks (
    entry_id INTEGER PRIMARY KEY,
    status TEXT NOT NULL,
    checked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS duplicates (
    entry_id INTEGER PRIMARY KEY,
    canonical_id INTEGER NOT NULL,
    group_key TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_duplicates_canonical ON duplicates(canonical_id);
CREATE TABLE IF NOT EXISTS recovered_entries (
    entry_id INTEGER PRIMARY KEY,
    destination TEXT,
    recovered_at INTEGER
);
";

const ENTRY_COLS: &str = "id, parent_id, name, path, kind, category, extension, size, created, \
    modified, accessed, deleted, source, health, health_ratio, carved_offset, carved_kind, mime, \
    confidence, size_validated, overlap_bytes";

const ENTRY_COLS_E: &str = "e.id, e.parent_id, e.name, e.path, e.kind, e.category, e.extension, \
    e.size, e.created, e.modified, e.accessed, e.deleted, e.source, e.health, e.health_ratio, \
    e.carved_offset, e.carved_kind, e.mime, e.confidence, e.size_validated, e.overlap_bytes";

const ENTRY_COL_COUNT: usize = 21;

/// Coarse recovery-health state, for filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// Every byte believed intact.
    Intact,
    /// Partly overwritten.
    Partial,
    /// Fully overwritten.
    Overwritten,
    /// Not known.
    #[default]
    Unknown,
}

impl ContentLocation {
    /// Target offset of the first byte of content, when known (for reading in disk
    /// order).
    pub(crate) fn first_phys(&self) -> Option<u64> {
        match self {
            ContentLocation::Carved { offset, .. } => Some(*offset),
            ContentLocation::Fs(e) => e.extents.iter().find_map(|x| x.phys_offset),
        }
    }
}

impl HealthState {
    /// The state of a health value.
    pub fn of(h: &RecoveryHealth) -> Self {
        match h {
            RecoveryHealth::Intact => HealthState::Intact,
            RecoveryHealth::Partial { .. } => HealthState::Partial,
            RecoveryHealth::Overwritten => HealthState::Overwritten,
            RecoveryHealth::Unknown => HealthState::Unknown,
        }
    }
}

/// How a scan's state is recorded in its session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanMeta {
    /// Path (or name) of the scanned source.
    pub source_path: String,
    /// Size of the source in bytes (checked when the session is reopened).
    pub source_size: u64,
    /// Partition (or whole device) scanned.
    pub target: TargetSpec,
    /// Requested scan mode.
    pub mode: ScanMode,
    /// History point scanned instead of the current state.
    pub history_id: Option<String>,
    /// Current status.
    pub status: ScanStatus,
    /// Start time (ms since the Unix epoch).
    pub started_at: i64,
    /// Last update (ms since the Unix epoch).
    pub updated_at: i64,
    /// End time, once finished.
    pub finished_at: Option<i64>,
    /// Deepest mode whose metadata pass has completed, if any.
    pub metadata_mode: Option<ScanMode>,
    /// `true` once carving covered the whole target.
    pub carve_done: bool,
    /// Carving resumes from this target offset.
    pub carve_checkpoint: u64,
    /// Bytes to carve in total.
    pub carve_total: u64,
    /// Error that stopped the scan, if it failed.
    pub error: Option<String>,
}

/// Details of a carved hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedInfo {
    /// Byte offset of the file on the scanned target.
    pub offset: u64,
    /// Detector family (`jpeg`, `zip`, ...).
    pub signature: String,
    /// MIME type.
    pub mime_type: String,
    /// `low`, `medium` or `high`.
    pub confidence: String,
    /// `true` when the end of the file was confirmed structurally.
    pub size_validated: bool,
    /// Bytes of the hit covered by extents of files recovered from metadata.
    pub overlap_bytes: u64,
    /// `true` when the hit overlaps a file already recovered from metadata (likely a
    /// duplicate).
    pub overlaps_known_extent: bool,
}

/// One entry of a session, as shown to users.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionEntry {
    /// Session id.
    pub id: i64,
    /// Session id of the containing folder.
    pub parent_id: Option<i64>,
    /// File name.
    pub name: String,
    /// Absolute path.
    pub path: String,
    /// Entry type.
    pub kind: EntryKind,
    /// Content category.
    pub category: EntryCategory,
    /// Lowercase extension.
    pub extension: Option<String>,
    /// Size in bytes.
    pub size: u64,
    /// Creation time (ms since the Unix epoch).
    pub created: Option<i64>,
    /// Modification time (ms since the Unix epoch).
    pub modified: Option<i64>,
    /// Access time (ms since the Unix epoch).
    pub accessed: Option<i64>,
    /// No longer present in the live filesystem.
    pub deleted: bool,
    /// How it was found.
    pub source: EntrySource,
    /// How much content is believed intact.
    pub health: RecoveryHealth,
    /// Carving details for raw carved hits.
    pub carved: Option<CarvedInfo>,
}

impl SessionEntry {
    /// `true` for raw carved hits.
    pub fn is_carved(&self) -> bool {
        self.carved.is_some()
    }
}

/// Sort order of [`ScanSession::query_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortKey {
    /// By path.
    #[default]
    Path,
    /// By name (case-insensitive).
    Name,
    /// By size.
    Size,
    /// By modification time.
    Modified,
    /// By creation time.
    Created,
}

/// Filters for [`ScanSession::query_entries`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionFilter {
    /// Only direct children of this folder.
    pub parent_id: Option<i64>,
    /// Only top-level entries (no parent).
    pub roots_only: bool,
    /// Case-insensitive substring of the name (of the path when it contains `/`).
    pub search: Option<String>,
    /// Only deleted entries (including carved hits).
    pub deleted_only: bool,
    /// Only this health state.
    pub health: Option<HealthState>,
    /// Only this category.
    pub category: Option<EntryCategory>,
    /// Only this source (`raw_carved` for carved hits).
    pub source: Option<EntrySource>,
    /// Only this entry type.
    pub kind: Option<EntryKind>,
    /// Hide carved hits that overlap files recovered from metadata (deduplicated view).
    pub hide_duplicates: bool,
    /// Sort key.
    pub sort: SortKey,
    /// Sort descending.
    pub descending: bool,
    /// Rows to skip.
    pub offset: u64,
    /// Rows to return (`0` = [`DEFAULT_PAGE`], capped at [`MAX_PAGE`]).
    pub limit: u64,
}

/// One page of [`ScanSession::query_entries`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionPage {
    /// Matching entries in total.
    pub total: u64,
    /// Offset of this page.
    pub offset: u64,
    /// Requested page size.
    pub limit: u64,
    /// The entries.
    pub entries: Vec<SessionEntry>,
}

/// A folder in [`ScanSession::get_folder_tree`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FolderNode {
    /// Session id.
    pub id: i64,
    /// Folder name.
    pub name: String,
    /// Absolute path.
    pub path: String,
    /// Deleted folder.
    pub deleted: bool,
    /// How it was found.
    pub source: EntrySource,
    /// Direct non-folder children.
    pub file_count: u64,
    /// Direct non-folder children that are deleted.
    pub deleted_file_count: u64,
    /// Sub-folders, sorted by name.
    pub children: Vec<FolderNode>,
}

/// Aggregate numbers of a session.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SessionStats {
    /// Every entry.
    pub total_entries: u64,
    /// Folders.
    pub folders: u64,
    /// Files (and links) from filesystem metadata.
    pub files: u64,
    /// Deleted files from filesystem metadata.
    pub deleted_files: u64,
    /// Bytes in all files.
    pub total_bytes: u64,
    /// Bytes in deleted files.
    pub deleted_bytes: u64,
    /// Carved hits.
    pub carved_files: u64,
    /// Carved hits overlapping files recovered from metadata.
    pub carved_duplicates: u64,
    /// Non-folder entries per category.
    pub by_category: HashMap<String, u64>,
    /// Entries per source.
    pub by_source: HashMap<String, u64>,
    /// Non-folder entries per health state.
    pub by_health: HashMap<String, u64>,
    /// History points.
    pub history_points: u64,
    /// Warnings.
    pub warnings: u64,
}

/// What a [`ViewportQuery`] lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ViewScope {
    /// Every file (folders left out).
    #[default]
    All,
    /// Deleted files, carved hits included (folders left out).
    Deleted,
    /// Raw carved hits.
    Carved,
    /// Direct children of one folder (`None`: the top level), folders first.
    Folder {
        /// Session id of the folder.
        parent_id: Option<i64>,
    },
}

/// Sort order of a [`ViewportQuery`]; ties are broken by name, then id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewSortKey {
    /// By name (case-insensitive).
    #[default]
    Name,
    /// By size.
    Size,
    /// By modification time.
    Modified,
    /// By health: intact, partial, unknown, overwritten.
    Health,
    /// By category.
    Category,
}

/// A page request of [`ScanSession::query_viewport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewportQuery {
    /// What to list.
    pub scope: ViewScope,
    /// Case-insensitive substring of the name (of the path when it contains `/`).
    pub search: Option<String>,
    /// Only these categories (empty: all).
    pub categories: Vec<EntryCategory>,
    /// Only these health states (empty: all).
    pub health: Vec<HealthState>,
    /// Hide carved copies of named files and folded content duplicates.
    pub hide_duplicates: bool,
    /// Sort key.
    pub sort: ViewSortKey,
    /// Sort descending.
    pub descending: bool,
    /// Rows to skip.
    pub offset: u64,
    /// Rows to return (`0` = [`DEFAULT_PAGE`], capped at [`MAX_PAGE`]).
    pub limit: u64,
}

/// One page of [`ScanSession::query_viewport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportPage {
    /// Matching rows in total.
    pub total: u64,
    /// Offset of this page.
    pub offset: u64,
    /// Page size used.
    pub limit: u64,
    /// The rows.
    pub entries: Vec<SessionEntry>,
    /// `true` when the search used the trigram index (`false`: no search, a query
    /// shorter than three characters, or the index is not built yet).
    pub search_indexed: bool,
}

/// Files of one category in [`ViewSummaryCounts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewCategoryCount {
    /// Category.
    pub category: EntryCategory,
    /// Files.
    pub files: u64,
    /// Deleted files.
    pub deleted_files: u64,
    /// Bytes in those files.
    pub bytes: u64,
}

/// Files last modified in one calendar month (UTC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineBucket {
    /// `YYYY-MM`.
    pub month: String,
    /// Files.
    pub files: u64,
    /// Deleted files.
    pub deleted_files: u64,
    /// Bytes in those files.
    pub bytes: u64,
}

/// Counts of [`ScanSession::view_summary_counts`] (folders are counted separately;
/// every other number is about non-folder entries).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ViewSummaryCounts {
    /// Files (carved hits included).
    pub files: u64,
    /// Bytes in all files.
    pub bytes: u64,
    /// Deleted files (carved hits included).
    pub deleted_files: u64,
    /// Bytes in deleted files.
    pub deleted_bytes: u64,
    /// Carved hits.
    pub carved_files: u64,
    /// Bytes in carved hits.
    pub carved_bytes: u64,
    /// Folders.
    pub folders: u64,
    /// Per category, most files first.
    pub by_category: Vec<ViewCategoryCount>,
    /// Files per health state (`intact`, `partial`, `overwritten`, `unknown`).
    pub by_health: HashMap<String, u64>,
    /// Files per modification month, oldest first.
    pub timeline: Vec<TimelineBucket>,
}

/// Where an entry's content lives and what the engine learned about it after the scan.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct EntryDetails {
    /// Content location on the scanned target, sorted by logical offset (empty for
    /// carved hits, inline/resident data and compressed files).
    pub extents: Vec<ExtentRun>,
    /// Driver-specific metadata (inode numbers, transaction ids, flags...).
    pub fs_meta: serde_json::Value,
    /// Result of [`verify_entry_content`](crate::verify::verify_entry_content), if run.
    pub content_status: Option<ContentStatus>,
    /// Session id of the entry this one duplicates (see [`crate::dedup`]).
    pub duplicate_of: Option<i64>,
}

/// One candidate of the cross-tier duplicate search.
#[derive(Debug, Clone)]
pub(crate) struct DedupCandidate {
    pub id: i64,
    pub source: EntrySource,
    pub size: u64,
    pub path: String,
    /// Target offset of the file's first byte, when known.
    pub primary_phys: Option<u64>,
    pub carved: bool,
    /// Coarse recovery health.
    pub health: HealthState,
    /// The complete extent list (serialized) of a metadata entry with physical extents;
    /// two entries with equal lists read exactly the same bytes.
    pub extents: Option<String>,
}

/// Grouping of [`ScanSession::health_tallies`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TallyGroup {
    /// One row for the whole session.
    All,
    /// Per [`EntryCategory`].
    Category,
    /// Per parent folder (`None`: top level).
    Folder,
}

/// What a session entry's content is read from.
#[derive(Debug, Clone)]
pub(crate) enum ContentLocation {
    /// Through the filesystem driver.
    Fs(Box<FsEntry>),
    /// Raw bytes of the target at `offset`.
    Carved { offset: u64, size: u64 },
}

/// An open `.bibscan` session (or an in-memory one).
pub struct ScanSession {
    conn: Connection,
    path: Option<PathBuf>,
    fs_ids: HashMap<u64, i64>,
    dirs: HashMap<String, i64>,
    /// Driver ids of folders stored since the last parent resolution.
    pending_dirs: Vec<u64>,
    /// Resolve every unresolved row once (sessions opened from disk).
    full_resolve_pending: bool,
}

impl std::fmt::Debug for ScanSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanSession")
            .field("path", &self.path)
            .finish()
    }
}

fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn parse_enum<T: DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

fn kind_str(k: EntryKind) -> &'static str {
    match k {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink => "symlink",
        EntryKind::Other => "other",
    }
}

fn parse_kind(s: &str) -> EntryKind {
    match s {
        "file" => EntryKind::File,
        "directory" => EntryKind::Directory,
        "symlink" => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

fn source_str(s: EntrySource) -> &'static str {
    match s {
        EntrySource::Live => "live",
        EntrySource::DeletedFast => "deleted_fast",
        EntrySource::DeletedCheckpoint => "deleted_checkpoint",
        EntrySource::DeletedSnapshot => "deleted_snapshot",
        EntrySource::DeletedJournal => "deleted_journal",
        EntrySource::DeletedOrphan => "deleted_orphan",
        EntrySource::RawCarved => "raw_carved",
    }
}

fn parse_source(s: &str) -> EntrySource {
    match s {
        "live" => EntrySource::Live,
        "deleted_fast" => EntrySource::DeletedFast,
        "deleted_checkpoint" => EntrySource::DeletedCheckpoint,
        "deleted_snapshot" => EntrySource::DeletedSnapshot,
        "deleted_journal" => EntrySource::DeletedJournal,
        "deleted_orphan" => EntrySource::DeletedOrphan,
        "raw_carved" => EntrySource::RawCarved,
        _ => EntrySource::default(),
    }
}

fn health_state_str(h: HealthState) -> &'static str {
    match h {
        HealthState::Intact => "intact",
        HealthState::Partial => "partial",
        HealthState::Overwritten => "overwritten",
        HealthState::Unknown => "unknown",
    }
}

fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

fn health_from_db(state: &str, ratio: Option<f64>) -> RecoveryHealth {
    match state {
        "intact" => RecoveryHealth::Intact,
        "overwritten" => RecoveryHealth::Overwritten,
        "partial" => RecoveryHealth::Partial {
            intact_ratio: ratio.unwrap_or(0.5) as f32,
        },
        _ => RecoveryHealth::Unknown,
    }
}

fn row_to_entry(r: &Row<'_>) -> rusqlite::Result<SessionEntry> {
    let kind = parse_kind(r.get_ref(4)?.as_str()?);
    let category = EntryCategory::parse(r.get_ref(5)?.as_str()?).unwrap_or_default();
    let source = parse_source(r.get_ref(12)?.as_str()?);
    let health = health_from_db(r.get_ref(13)?.as_str()?, r.get(14)?);
    let carved_offset: Option<i64> = r.get(15)?;
    let carved = match carved_offset {
        Some(off) => {
            let overlap: i64 = r.get(20)?;
            Some(CarvedInfo {
                offset: db_to_size(off),
                signature: r.get::<_, Option<String>>(16)?.unwrap_or_default(),
                mime_type: r.get::<_, Option<String>>(17)?.unwrap_or_default(),
                confidence: r.get::<_, Option<String>>(18)?.unwrap_or_default(),
                size_validated: r.get::<_, Option<i64>>(19)?.unwrap_or(0) != 0,
                overlap_bytes: db_to_size(overlap),
                overlaps_known_extent: overlap > 0,
            })
        }
        None => None,
    };
    Ok(SessionEntry {
        id: r.get(0)?,
        parent_id: r.get(1)?,
        name: r.get(2)?,
        path: r.get(3)?,
        kind,
        category,
        extension: r.get(6)?,
        size: db_to_size(r.get(7)?),
        created: r.get(8)?,
        modified: r.get(9)?,
        accessed: r.get(10)?,
        deleted: r.get::<_, i64>(11)? != 0,
        source,
        health,
        carved,
    })
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('%');
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

fn category_dir(c: EntryCategory) -> &'static str {
    match c {
        EntryCategory::Photo => "Photos",
        EntryCategory::Video => "Videos",
        EntryCategory::Audio => "Audio",
        EntryCategory::Document => "Documents",
        EntryCategory::Archive => "Archives",
        EntryCategory::Database => "Databases",
        EntryCategory::Text => "Text",
        EntryCategory::Folder | EntryCategory::Other => "Other",
    }
}

/// Result of [`ScanSession::insert_fs_entries_detailed`].
#[derive(Debug, Default)]
pub(crate) struct InsertFsOutcome {
    /// Newly inserted rows plus any `deleted_orphan` rows upgraded in place.
    pub entries: Vec<SessionEntry>,
    /// Number of brand-new rows inserted (excludes in-place upgrades).
    pub inserted: u64,
    /// Number of brand-new deleted rows inserted.
    pub inserted_deleted: u64,
    /// `true` if any inserted or upgraded entry is a directory or has an unresolved parent.
    pub needs_parent_resolve: bool,
}

struct ExistingRow {
    id: i64,
    parent_fs_id: Option<u64>,
    parent_id: Option<i64>,
    name: String,
    path: String,
    extents: String,
    fs_meta: String,
    health: RecoveryHealth,
}

fn meta_bool(v: &serde_json::Value, key: &str) -> bool {
    v.get(key).and_then(serde_json::Value::as_bool) == Some(true)
}

fn meta_u64(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0)
}

/// How good a `deleted_orphan` version of an entry is, compared lexicographically:
/// real (non-synthetic) before synthetic, fresh before stale records, newer
/// transaction, content located (extents) and not lost, more content bytes and runs, a
/// real name, a known parent, a place in the tree, fewer placeholder components and a
/// longer path. A total preorder, so "strictly better" can never cycle (`A < B < A`).
type OrphanRank = (
    bool,
    bool,
    u64,
    bool,
    bool,
    u64,
    usize,
    bool,
    bool,
    bool,
    std::cmp::Reverse<usize>,
    usize,
);

fn orphan_rank(
    meta: &serde_json::Value,
    extents: &[ExtentRun],
    name: &str,
    has_parent: bool,
    path: &str,
) -> OrphanRank {
    (
        !meta_bool(meta, "synthetic"),
        !meta_bool(meta, "stale_record"),
        meta_u64(meta, "xid"),
        !extents.is_empty(),
        !meta_bool(meta, "content_lost"),
        extents.iter().map(|r| r.len).sum(),
        extents.len(),
        !name.starts_with('#'),
        has_parent,
        !path.starts_with(bib_fs::ORPHAN_DIR),
        std::cmp::Reverse(path.matches("/#").count()),
        path.len(),
    )
}

fn parse_meta(s: &str) -> serde_json::Value {
    if s == "null" {
        serde_json::Value::Null
    } else {
        serde_json::from_str(s).unwrap_or(serde_json::Value::Null)
    }
}

fn parse_extents(s: &str) -> Vec<ExtentRun> {
    if s == "[]" {
        Vec::new()
    } else {
        serde_json::from_str(s).unwrap_or_default()
    }
}

/// Returns `true` when incoming `e` is strictly better than an existing `deleted_orphan`
/// row and should upgrade it in place (see [`OrphanRank`]). Any other tier (live,
/// deleted record, checkpoint, snapshot) always wins over an orphan.
fn should_upgrade_orphan(existing: &ExistingRow, e: &FsEntry) -> bool {
    if e.source != EntrySource::DeletedOrphan {
        return true;
    }
    let ex = orphan_rank(
        &parse_meta(&existing.fs_meta),
        &parse_extents(&existing.extents),
        &existing.name,
        existing.parent_fs_id.is_some(),
        &existing.path,
    );
    let inc = orphan_rank(
        &e.fs_meta,
        &e.extents,
        &e.name,
        e.parent_id.is_some(),
        &e.path,
    );
    inc > ex
}

/// [`should_upgrade_orphan`] for an existing row given as the entry it was stored from.
pub(crate) fn orphan_upgrade_wins(existing: &FsEntry, e: &FsEntry) -> bool {
    let row = ExistingRow {
        id: 0,
        parent_fs_id: existing.parent_id,
        parent_id: None,
        name: existing.name.clone(),
        path: existing.path.clone(),
        extents: serde_json::to_string(&existing.extents).unwrap_or_else(|_| "[]".into()),
        fs_meta: if existing.fs_meta.is_null() {
            "null".into()
        } else {
            existing.fs_meta.to_string()
        },
        health: existing.health,
    };
    should_upgrade_orphan(&row, e)
}

/// The incoming version `e` merged over the existing orphan row: fields the newcomer
/// lacks (located content, a real name and its path, a parent, a newer transaction
/// id) are kept from the existing row instead of being overwritten with empty or
/// placeholder values.
fn merge_orphan(existing: &ExistingRow, e: &FsEntry) -> FsEntry {
    let mut m = e.clone();
    if m.extents.is_empty() && existing.extents != "[]" {
        let ext = parse_extents(&existing.extents);
        if !ext.is_empty() {
            m.extents = ext;
            m.health = existing.health;
            // The content was located after all: it is not lost.
            if let Some(obj) = m.fs_meta.as_object_mut() {
                obj.remove("content_lost");
            }
        }
    }
    if m.name.starts_with('#') && !existing.name.starts_with('#') {
        m.name = existing.name.clone();
        m.path = existing.path.clone();
    }
    if m.parent_id.is_none() && existing.parent_fs_id.is_some() {
        m.parent_id = existing.parent_fs_id;
    }
    let ex_xid = meta_u64(&parse_meta(&existing.fs_meta), "xid");
    if ex_xid > meta_u64(&m.fs_meta, "xid") {
        if let Some(obj) = m.fs_meta.as_object_mut() {
            obj.insert("xid".into(), serde_json::Value::from(ex_xid));
        }
    }
    m
}

/// The session id of the folder with driver id `p`, from the cache or the database
/// (`missing` remembers ids not stored yet).
fn resolve_parent(
    fs_ids: &mut HashMap<u64, i64>,
    missing: &mut HashSet<u64>,
    sel: &mut rusqlite::CachedStatement<'_>,
    p: u64,
) -> rusqlite::Result<Option<i64>> {
    if let Some(id) = fs_ids.get(&p) {
        return Ok(Some(*id));
    }
    if missing.contains(&p) {
        return Ok(None);
    }
    match sel
        .query_row([u64_to_db(p)], |r| r.get::<_, i64>(0))
        .optional()?
    {
        Some(id) => {
            fs_ids.insert(p, id);
            Ok(Some(id))
        }
        None => {
            missing.insert(p);
            Ok(None)
        }
    }
}

/// Records that the name search index no longer matches `entries`.
fn mark_fts_dirty(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES ('fts_dirty', '1')")?
        .execute([])?;
    Ok(())
}

/// The FTS5 phrase query matching `q` anywhere in a name (trigram tokenizer), or
/// `None` when `q` is too short for trigrams (fewer than 3 characters).
fn fts_phrase(q: &str) -> Option<String> {
    (q.chars().count() >= 3).then(|| format!("\"{}\"", q.replace('"', "\"\"")))
}

/// Folder levels walked at most when checking a new parent link for a cycle.
const MAX_CYCLE_WALK: usize = 100_000;

/// `true` when making `parent` the parent of `child` would create a cycle (`parent` is
/// `child` or one of its descendants), or the chain is too deep to tell.
fn would_cycle(tx: &Transaction<'_>, child: i64, parent: i64) -> rusqlite::Result<bool> {
    if child == parent {
        return Ok(true);
    }
    let mut st = tx.prepare_cached("SELECT parent_id FROM entries WHERE id = ?1")?;
    let mut cur = parent;
    for _ in 0..MAX_CYCLE_WALK {
        let up: Option<Option<i64>> = st.query_row([cur], |r| r.get(0)).optional()?;
        match up.flatten() {
            None => return Ok(false),
            Some(p) if p == child => return Ok(true),
            Some(p) => cur = p,
        }
    }
    Ok(true)
}

impl ScanSession {
    /// Creates a new session file. Fails if `path` already exists.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path.exists() {
            return Err(EngineError::InvalidArgument(format!(
                "{} already exists",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::init(conn, Some(path.to_path_buf()), true)
    }

    /// Opens an existing session file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(EngineError::NotFound(format!(
                "scan session {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let session = Self::init(conn, Some(path.to_path_buf()), false)?;
        session.ensure_indexes_if_idle();
        Ok(session)
    }

    /// Opens `path` if it exists, otherwise creates it.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        if path.as_ref().exists() {
            Self::open(path)
        } else {
            Self::create(path)
        }
    }

    /// A session that lives only in memory (one-shot scans and tests).
    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, None, true)
    }

    /// `true` when `path` looks like a session file (SQLite with the BringItBack
    /// application id).
    pub fn is_session_file(path: impl AsRef<Path>) -> bool {
        use std::io::Read;
        let mut head = [0u8; 72];
        let ok = std::fs::File::open(path.as_ref())
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok();
        ok && head.get(..16) == Some(b"SQLite format 3\0".as_slice())
            && head.get(68..72) == Some(APPLICATION_ID.to_be_bytes().as_slice())
    }

    /// Opens an existing session file, waiting at most `busy` for a lock held by another
    /// connection (instead of the usual 10 s): for quick, non-essential lookups such as
    /// discovering sessions in a folder.
    pub(crate) fn open_with_busy_timeout(
        path: impl AsRef<Path>,
        busy: std::time::Duration,
    ) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(EngineError::NotFound(format!(
                "scan session {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::init_with(conn, Some(path.to_path_buf()), false, busy)
    }

    fn init(conn: Connection, path: Option<PathBuf>, new: bool) -> Result<Self> {
        Self::init_with(conn, path, new, std::time::Duration::from_secs(10))
    }

    fn init_with(
        conn: Connection,
        path: Option<PathBuf>,
        new: bool,
        busy: std::time::Duration,
    ) -> Result<Self> {
        conn.busy_timeout(busy)?;
        let app_id: i32 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        if !new && app_id != APPLICATION_ID {
            return Err(EngineError::InvalidArgument(
                "not a BringItBack scan session".into(),
            ));
        }
        if new {
            // Larger pages halve B-tree depth and page splits for wide path/extent rows.
            let _ = conn.pragma_update(None, "page_size", 8192i64);
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "OFF")?;
        conn.pragma_update(None, "cache_size", -64_000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        if new {
            // Create the full schema and set `application_id` inside one atomic
            // transaction BEFORE switching to WAL mode. That guarantees:
            //   1. `is_session_file` sees `application_id` in the main file right away;
            //   2. no concurrent `ScanSession::open` can ever observe a matching
            //      `application_id` while `meta` or other tables don't exist yet.
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let init_res = (|| -> std::result::Result<(), rusqlite::Error> {
                conn.execute_batch(SCHEMA)?;
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )?;
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('created_at', ?1)",
                    [now_ms().to_string()],
                )?;
                conn.execute_batch(EXT_SCHEMA)?;
                conn.pragma_update(None, "application_id", APPLICATION_ID)?;
                Ok(())
            })();
            match init_res {
                Ok(()) => conn.execute_batch("COMMIT")?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e.into());
                }
            }
            if path.is_some() {
                // WAL lets the UI read pages while a scan writes. SQLite folds the WAL
                // back into the main file when the last connection closes.
                conn.pragma_update(None, "journal_mode", "WAL")?;
                let _ = conn.pragma_update(None, "wal_autocheckpoint", 4000i64);
                let _ = conn.pragma_update(None, "mmap_size", 268_435_456i64);
                let _ = conn.pragma_update(None, "journal_size_limit", 67_108_864i64);
            }
        } else {
            if path.is_some() {
                conn.pragma_update(None, "journal_mode", "WAL")?;
                let _ = conn.pragma_update(None, "wal_autocheckpoint", 4000i64);
                let _ = conn.pragma_update(None, "mmap_size", 268_435_456i64);
                let _ = conn.pragma_update(None, "journal_size_limit", 67_108_864i64);
            }
            let v: Option<String> = conn
                .query_row(
                    "SELECT value FROM meta WHERE key = 'schema_version'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if v.as_deref() != Some(SCHEMA_VERSION.to_string().as_str()) {
                return Err(EngineError::Unsupported(format!(
                    "scan session schema version {} (expected {SCHEMA_VERSION})",
                    v.unwrap_or_else(|| "unknown".into())
                )));
            }
            conn.execute_batch(EXT_SCHEMA)?;
        }
        Ok(Self {
            conn,
            path,
            fs_ids: HashMap::new(),
            dirs: HashMap::new(),
            pending_dirs: Vec::new(),
            full_resolve_pending: !new,
        })
    }

    /// The session file, or `None` for an in-memory session.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Takes the scan lock of this session file (see the [module docs](self)); `None`
    /// for an in-memory session, or when the lock file cannot be created at all (the
    /// lock is advisory). Released when the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidArgument`] when a live process (this one included) is
    /// already scanning the session.
    pub fn lock_for_scan(&self) -> Result<Option<ScanLock>> {
        match &self.path {
            Some(p) => ScanLock::acquire(p),
            None => Ok(None),
        }
    }

    /// The process id of the live process scanning the session file `path`, if any.
    /// A lock left behind by a process that is gone (crash, forced quit) is ignored.
    pub fn scan_lock_holder(path: impl AsRef<Path>) -> Option<u32> {
        let lock = scan_lock_path(path.as_ref());
        let text = std::fs::read_to_string(&lock).ok()?;
        lock_holder(&lock, &text)
    }

    // ------------------------------------------------------------------ scan state

    /// The recorded scan state, if a scan was started in this session.
    pub fn scan_meta(&self) -> Result<Option<ScanMeta>> {
        Ok(self
            .conn
            .query_row(
                "SELECT source_path, source_size, partition, target_offset, target_len, mode, \
                 history_id, status, started_at, updated_at, finished_at, metadata_mode, \
                 carve_done, carve_checkpoint, carve_total, error FROM scan WHERE id = 1",
                [],
                |r| {
                    let mode: String = r.get(5)?;
                    let status: String = r.get(7)?;
                    let md: Option<String> = r.get(11)?;
                    Ok(ScanMeta {
                        source_path: r.get(0)?,
                        source_size: db_to_size(r.get(1)?),
                        target: TargetSpec {
                            partition: r
                                .get::<_, Option<i64>>(2)?
                                .and_then(|p| u32::try_from(p).ok()),
                            offset_bytes: db_to_size(r.get(3)?),
                            len_bytes: db_to_size(r.get(4)?),
                        },
                        mode: parse_enum(&mode).unwrap_or_default(),
                        history_id: r.get(6)?,
                        status: parse_enum(&status).unwrap_or(ScanStatus::Failed),
                        started_at: r.get(8)?,
                        updated_at: r.get(9)?,
                        finished_at: r.get(10)?,
                        metadata_mode: md.as_deref().and_then(parse_enum),
                        carve_done: r.get::<_, i64>(12)? != 0,
                        carve_checkpoint: db_to_size(r.get(13)?),
                        carve_total: db_to_size(r.get(14)?),
                        error: r.get(15)?,
                    })
                },
            )
            .optional()?)
    }

    /// Records (or replaces) the scan state.
    pub(crate) fn put_scan_meta(&mut self, m: &ScanMeta) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO scan (id, source_path, source_size, partition, target_offset, \
             target_len, mode, history_id, status, started_at, updated_at, finished_at, \
             metadata_mode, carve_done, carve_checkpoint, carve_total, error) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                m.source_path,
                size_to_db(m.source_size),
                m.target.partition.map(i64::from),
                size_to_db(m.target.offset_bytes),
                size_to_db(m.target.len_bytes),
                enum_str(&m.mode),
                m.history_id,
                enum_str(&m.status),
                m.started_at,
                m.updated_at,
                m.finished_at,
                m.metadata_mode.as_ref().map(enum_str),
                i64::from(m.carve_done),
                size_to_db(m.carve_checkpoint),
                size_to_db(m.carve_total),
                m.error,
            ],
        )?;
        Ok(())
    }

    /// Saves the carving checkpoint (all hits before `offset` are stored).
    pub(crate) fn set_carve_checkpoint(&mut self, offset: u64, total: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE scan SET carve_checkpoint = ?1, carve_total = ?2, updated_at = ?3 WHERE id = 1",
            params![size_to_db(offset), size_to_db(total), now_ms()],
        )?;
        Ok(())
    }

    /// The volume's probe result, if one was recorded.
    pub fn volume(&self) -> Result<Option<ProbeResult>> {
        let info: Option<String> = self
            .conn
            .query_row("SELECT info FROM volume WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        Ok(match info {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    pub(crate) fn set_volume(&mut self, info: &ProbeResult) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO volume (id, kind, info) VALUES (1, ?1, ?2)",
            params![info.kind.as_str(), serde_json::to_string(info)?],
        )?;
        Ok(())
    }

    pub(crate) fn add_history_points(&mut self, points: &[HistoryPoint]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO history_points (id, kind, label, sequence, timestamp, entry_count) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for p in points {
                st.execute(params![
                    p.id,
                    enum_str(&p.kind),
                    p.label,
                    u64_to_db(p.sequence),
                    p.timestamp,
                    p.entry_count.map(size_to_db),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// History points found by the scan, oldest first.
    pub fn history_points(&self) -> Result<Vec<HistoryPoint>> {
        let mut st = self.conn.prepare(
            "SELECT id, kind, label, sequence, timestamp, entry_count FROM history_points ORDER BY sequence",
        )?;
        let rows = st.query_map([], |r| {
            let kind: String = r.get(1)?;
            Ok(HistoryPoint {
                id: r.get(0)?,
                kind: parse_enum(&kind).unwrap_or(HistoryKind::Checkpoint),
                label: r.get(2)?,
                sequence: db_to_u64(r.get(3)?),
                timestamp: r.get(4)?,
                entry_count: r.get::<_, Option<i64>>(5)?.map(db_to_size),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn add_warning(&mut self, message: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO warnings (message) SELECT ?1 WHERE (SELECT COUNT(*) FROM warnings) < ?2",
            params![message, MAX_WARNINGS],
        )?;
        Ok(())
    }

    /// Warnings recorded during the scan.
    pub fn warnings(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT message FROM warnings ORDER BY id")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ------------------------------------------------------------------ writing entries

    /// Stores a batch of filesystem entries. Entries already in the session (same driver
    /// id) are skipped unless the existing row is a `deleted_orphan` and the incoming
    /// entry is strictly better (in which case it is upgraded in place). Returns all
    /// newly inserted and in-place upgraded entries.
    #[cfg(test)]
    pub(crate) fn insert_fs_entries(&mut self, entries: &[FsEntry]) -> Result<Vec<SessionEntry>> {
        Ok(self.insert_fs_entries_detailed(entries)?.entries)
    }

    /// Like [`Self::insert_fs_entries`], also reporting how many rows were newly inserted
    /// (so callers don't double-count in-place orphan upgrades) and whether any directory
    /// or unresolved parent was touched.
    pub(crate) fn insert_fs_entries_detailed(
        &mut self,
        entries: &[FsEntry],
    ) -> Result<InsertFsOutcome> {
        let mut out = Vec::with_capacity(entries.len());
        let mut inserted = 0u64;
        let mut inserted_deleted = 0u64;
        let mut needs_parent_resolve = false;
        let Self {
            conn,
            fs_ids,
            pending_dirs,
            ..
        } = self;
        let tx = conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO entries (fs_id, parent_fs_id, parent_id, name, path, kind, category, \
                 extension, size, created, modified, accessed, deleted, source, health, \
                 health_ratio, extents, fs_meta) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18) \
                 ON CONFLICT(fs_id) DO NOTHING",
            )?;
            // Only folders can be parents.
            let mut sel = tx
                .prepare_cached("SELECT id FROM entries WHERE fs_id = ?1 AND kind = 'directory'")?;
            // Cheap conflict check first: most re-emitted entries are not orphans and
            // are skipped without serializing anything.
            let mut sel_light =
                tx.prepare_cached("SELECT id, source, kind FROM entries WHERE fs_id = ?1")?;
            let mut sel_conflict = tx.prepare_cached(
                "SELECT id, parent_fs_id, parent_id, name, path, extents, fs_meta, health, \
                 health_ratio FROM entries WHERE id = ?1",
            )?;
            let mut upd = tx.prepare_cached(
                "UPDATE entries \
                 SET parent_fs_id = ?2, parent_id = ?3, name = ?4, path = ?5, kind = ?6, \
                     category = ?7, extension = ?8, size = ?9, created = ?10, modified = ?11, \
                     accessed = ?12, deleted = ?13, source = ?14, health = ?15, \
                     health_ratio = ?16, extents = ?17, fs_meta = ?18 \
                 WHERE id = ?1",
            )?;
            let mut missing_parents: HashSet<u64> = HashSet::new();
            let mut ext_buf: Vec<u8> = Vec::with_capacity(256);
            let mut meta_buf: Vec<u8> = Vec::with_capacity(512);
            for e in entries {
                let existing: Option<(i64, String, String)> = sel_light
                    .query_row([u64_to_db(e.id)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .optional()?;
                // An entry that names itself as its parent has none.
                let self_parent = e.parent_id == Some(e.id);
                match existing {
                    None => {
                        let parent_fs = e.parent_id.filter(|_| !self_parent);
                        let parent_id = match parent_fs {
                            Some(p) => resolve_parent(fs_ids, &mut missing_parents, &mut sel, p)?,
                            None => None,
                        };
                        let category = EntryCategory::for_entry(e.kind, &e.name);
                        let extension = match e.kind {
                            EntryKind::File => extension_of(&e.name),
                            _ => None,
                        };
                        let extents_str = if e.extents.is_empty() {
                            "[]"
                        } else {
                            ext_buf.clear();
                            serde_json::to_writer(&mut ext_buf, &e.extents)?;
                            std::str::from_utf8(&ext_buf).unwrap_or("[]")
                        };
                        let meta_str = if e.fs_meta.is_null() {
                            "null"
                        } else {
                            meta_buf.clear();
                            serde_json::to_writer(&mut meta_buf, &e.fs_meta)?;
                            std::str::from_utf8(&meta_buf).unwrap_or("null")
                        };
                        let n = ins.execute(params![
                            u64_to_db(e.id),
                            parent_fs.map(u64_to_db),
                            parent_id,
                            e.name,
                            e.path,
                            kind_str(e.kind),
                            category.as_str(),
                            extension,
                            size_to_db(e.size),
                            e.created,
                            e.modified,
                            e.accessed,
                            i64::from(e.deleted),
                            source_str(e.source),
                            health_state_str(HealthState::of(&e.health)),
                            e.health.ratio().map(f64::from),
                            extents_str,
                            meta_str,
                        ])?;
                        if n != 1 {
                            continue;
                        }
                        let id = tx.last_insert_rowid();
                        inserted += 1;
                        if e.deleted {
                            inserted_deleted += 1;
                        }
                        if e.kind == EntryKind::Directory {
                            fs_ids.insert(e.id, id);
                            missing_parents.remove(&e.id);
                            pending_dirs.push(e.id);
                            needs_parent_resolve = true;
                        }
                        if parent_fs.is_some() && parent_id.is_none() {
                            needs_parent_resolve = true;
                        }
                        out.push(SessionEntry {
                            id,
                            parent_id,
                            name: e.name.clone(),
                            path: e.path.clone(),
                            kind: e.kind,
                            category,
                            extension,
                            size: e.size,
                            created: e.created,
                            modified: e.modified,
                            accessed: e.accessed,
                            deleted: e.deleted,
                            source: e.source,
                            health: e.health,
                            carved: None,
                        });
                    }
                    Some((row_id, source, kind)) => {
                        if kind == "directory" {
                            fs_ids.insert(e.id, row_id);
                            missing_parents.remove(&e.id);
                        }
                        if source != "deleted_orphan" {
                            continue;
                        }
                        let Some(ex) = sel_conflict
                            .query_row([row_id], |r| {
                                let health: String = r.get(7)?;
                                Ok(ExistingRow {
                                    id: r.get(0)?,
                                    parent_fs_id: r.get::<_, Option<i64>>(1)?.map(db_to_u64),
                                    parent_id: r.get(2)?,
                                    name: r.get(3)?,
                                    path: r.get(4)?,
                                    extents: r.get(5)?,
                                    fs_meta: r.get(6)?,
                                    health: health_from_db(&health, r.get(8)?),
                                })
                            })
                            .optional()?
                        else {
                            continue;
                        };
                        if !should_upgrade_orphan(&ex, e) {
                            continue;
                        }
                        let m = merge_orphan(&ex, e);
                        let mut parent_fs = m.parent_id.filter(|&p| p != m.id);
                        let mut parent_id = match parent_fs {
                            Some(p) => resolve_parent(fs_ids, &mut missing_parents, &mut sel, p)?,
                            None => None,
                        };
                        // Never drop a parent link already resolved: a better version
                        // whose own parent folder is not (yet) known keeps the row's
                        // place in the tree instead of re-orphaning it.
                        if parent_id.is_none() && ex.parent_id.is_some() {
                            parent_fs = ex.parent_fs_id;
                            parent_id = ex.parent_id;
                        }
                        if let Some(p) = parent_id {
                            if m.kind == EntryKind::Directory && would_cycle(&tx, ex.id, p)? {
                                parent_id = ex.parent_id.filter(|&q| q != p);
                            }
                        }
                        let category = EntryCategory::for_entry(m.kind, &m.name);
                        let extension = match m.kind {
                            EntryKind::File => extension_of(&m.name),
                            _ => None,
                        };
                        let extents_str = if m.extents.is_empty() {
                            "[]".to_string()
                        } else {
                            serde_json::to_string(&m.extents)?
                        };
                        let meta_str = if m.fs_meta.is_null() {
                            "null".to_string()
                        } else {
                            serde_json::to_string(&m.fs_meta)?
                        };
                        upd.execute(params![
                            ex.id,
                            parent_fs.map(u64_to_db),
                            parent_id,
                            m.name,
                            m.path,
                            kind_str(m.kind),
                            category.as_str(),
                            extension,
                            size_to_db(m.size),
                            m.created,
                            m.modified,
                            m.accessed,
                            i64::from(m.deleted),
                            source_str(m.source),
                            health_state_str(HealthState::of(&m.health)),
                            m.health.ratio().map(f64::from),
                            extents_str,
                            meta_str,
                        ])?;
                        if m.kind == EntryKind::Directory {
                            fs_ids.insert(m.id, ex.id);
                            pending_dirs.push(m.id);
                            needs_parent_resolve = true;
                        }
                        if parent_fs.is_some() && parent_id.is_none() {
                            needs_parent_resolve = true;
                        }
                        out.push(SessionEntry {
                            id: ex.id,
                            parent_id,
                            name: m.name,
                            path: m.path,
                            kind: m.kind,
                            category,
                            extension,
                            size: m.size,
                            created: m.created,
                            modified: m.modified,
                            accessed: m.accessed,
                            deleted: m.deleted,
                            source: m.source,
                            health: m.health,
                            carved: None,
                        });
                    }
                }
            }
            if !entries.is_empty() {
                mark_fts_dirty(&tx)?;
            }
        }
        tx.commit()?;
        Ok(InsertFsOutcome {
            entries: out,
            inserted,
            inserted_deleted,
            needs_parent_resolve,
        })
    }

    /// Links entries whose parent arrived after them. Run after a metadata pass.
    #[cfg(test)]
    pub(crate) fn resolve_parents(&mut self) -> Result<u64> {
        Ok(self.resolve_parents_returning()?.len() as u64)
    }

    /// Links entries whose parent arrived after them, returning every row whose
    /// `parent_id` was newly populated so live listeners can refresh re-parented entries.
    ///
    /// Only children of folders stored since the last call are looked at (plus, once
    /// per opened session, every unresolved row, in case an earlier process stopped
    /// before linking them), so the work per batch is proportional to the batch, not
    /// to the number of permanently unresolved orphans. A parent must be a folder,
    /// never the entry itself or one of its descendants.
    pub(crate) fn resolve_parents_returning(&mut self) -> Result<Vec<SessionEntry>> {
        let full = std::mem::take(&mut self.full_resolve_pending);
        let mut pending = std::mem::take(&mut self.pending_dirs);
        if pending.is_empty() && !full {
            return Ok(Vec::new());
        }
        pending.sort_unstable();
        pending.dedup();
        let tx = self.conn.transaction()?;
        let mut links: Vec<(i64, i64, bool)> = Vec::new();
        {
            let collect = |st: &mut rusqlite::CachedStatement<'_>,
                           arg: &dyn ToSql,
                           links: &mut Vec<(i64, i64, bool)>|
             -> rusqlite::Result<()> {
                let rows = st.query_map([arg], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                })?;
                for row in rows {
                    links.push(row?);
                }
                Ok(())
            };
            if full {
                let mut st = tx.prepare_cached(
                    "SELECT e.id, p.id, e.kind = 'directory' FROM entries e \
                     JOIN entries p ON p.fs_id = e.parent_fs_id AND p.kind = 'directory' \
                     WHERE e.parent_id IS NULL AND e.parent_fs_id IS NOT NULL AND p.id != e.id \
                     AND ?1 = 1",
                )?;
                collect(&mut st, &1i64, &mut links)?;
            } else {
                let mut st = tx.prepare_cached(
                    "SELECT e.id, p.id, e.kind = 'directory' FROM entries e \
                     JOIN entries p ON p.fs_id = e.parent_fs_id AND p.kind = 'directory' \
                     WHERE e.parent_id IS NULL \
                     AND e.parent_fs_id IN (SELECT value FROM json_each(?1)) AND p.id != e.id",
                )?;
                for chunk in pending.chunks(4096) {
                    let ids: Vec<i64> = chunk.iter().map(|&f| u64_to_db(f)).collect();
                    let json = serde_json::to_string(&ids)?;
                    collect(&mut st, &json, &mut links)?;
                }
            }
        }
        if links.is_empty() {
            tx.commit()?;
            return Ok(Vec::new());
        }
        let mut updated = Vec::with_capacity(links.len());
        {
            let mut upd = tx.prepare_cached(&format!(
                "UPDATE entries SET parent_id = ?2 WHERE id = ?1 AND parent_id IS NULL \
                 RETURNING {ENTRY_COLS}"
            ))?;
            for (entry_id, parent_id, is_dir) in links {
                if is_dir && would_cycle(&tx, entry_id, parent_id)? {
                    continue;
                }
                if let Some(entry) = upd
                    .query_row(params![entry_id, parent_id], row_to_entry)
                    .optional()?
                {
                    updated.push(entry);
                }
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    fn synthetic_dir(
        tx: &Transaction<'_>,
        cache: &mut HashMap<String, i64>,
        path: &str,
        name: &str,
        parent: Option<i64>,
        created: &mut Vec<SessionEntry>,
    ) -> Result<i64> {
        if let Some(id) = cache.get(path) {
            return Ok(*id);
        }
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM entries WHERE path = ?1 AND fs_id IS NULL AND carved_offset IS NULL \
                 AND kind = 'directory'",
                [path],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT INTO entries (parent_id, name, path, kind, category, size, deleted, source, health) \
                     VALUES (?1, ?2, ?3, 'directory', 'folder', 0, 1, 'raw_carved', 'unknown')",
                    params![parent, name, path],
                )?;
                let id = tx.last_insert_rowid();
                mark_fts_dirty(tx)?;
                created.push(SessionEntry {
                    id,
                    parent_id: parent,
                    name: name.to_string(),
                    path: path.to_string(),
                    kind: EntryKind::Directory,
                    category: EntryCategory::Folder,
                    extension: None,
                    size: 0,
                    created: None,
                    modified: None,
                    accessed: None,
                    deleted: true,
                    source: EntrySource::RawCarved,
                    health: RecoveryHealth::Unknown,
                    carved: None,
                });
                id
            }
        };
        cache.insert(path.to_string(), id);
        Ok(id)
    }

    /// Stores carved hits (`(hit, bytes overlapping known extents)`) under
    /// `/$Carved/<Category>/`. Hits already stored at the same offset are skipped.
    /// Returns the new entries, including newly created folders.
    pub(crate) fn insert_carved(
        &mut self,
        hits: &[(CarvedFile, u64)],
    ) -> Result<Vec<SessionEntry>> {
        let mut out = Vec::with_capacity(hits.len());
        let Self { conn, dirs, .. } = self;
        let tx = conn.transaction()?;
        {
            let root_name = CARVED_DIR.trim_start_matches('/');
            let root = Self::synthetic_dir(&tx, dirs, CARVED_DIR, root_name, None, &mut out)?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO entries (parent_id, name, path, kind, category, extension, size, \
                 deleted, source, health, carved_offset, carved_kind, mime, confidence, \
                 size_validated, overlap_bytes) \
                 VALUES (?1, ?2, ?3, 'file', ?4, ?5, ?6, 1, 'raw_carved', 'unknown', ?7, ?8, ?9, ?10, ?11, ?12) \
                 ON CONFLICT(carved_offset) DO NOTHING",
            )?;
            for (hit, overlap) in hits {
                let category = EntryCategory::from_carved(hit.category);
                let dir_name = category_dir(category);
                let dir_path = format!("{CARVED_DIR}/{dir_name}");
                let dir =
                    Self::synthetic_dir(&tx, dirs, &dir_path, dir_name, Some(root), &mut out)?;
                let path = format!("{dir_path}/{}", hit.suggested_name);
                let n = ins.execute(params![
                    dir,
                    hit.suggested_name,
                    path,
                    category.as_str(),
                    hit.extension,
                    size_to_db(hit.size),
                    size_to_db(hit.offset),
                    hit.kind.name(),
                    hit.mime_type,
                    confidence_str(hit.confidence),
                    i64::from(hit.size_validated),
                    size_to_db(*overlap),
                ])?;
                if n == 1 {
                    let id = tx.last_insert_rowid();
                    mark_fts_dirty(&tx)?;
                    out.push(SessionEntry {
                        id,
                        parent_id: Some(dir),
                        name: hit.suggested_name.clone(),
                        path,
                        kind: EntryKind::File,
                        category,
                        extension: Some(hit.extension.to_string()),
                        size: hit.size,
                        created: None,
                        modified: None,
                        accessed: None,
                        deleted: true,
                        source: EntrySource::RawCarved,
                        health: RecoveryHealth::Unknown,
                        carved: Some(CarvedInfo {
                            offset: hit.offset,
                            signature: hit.kind.name().to_string(),
                            mime_type: hit.mime_type.to_string(),
                            confidence: confidence_str(hit.confidence).to_string(),
                            size_validated: hit.size_validated,
                            overlap_bytes: *overlap,
                            overlaps_known_extent: *overlap > 0,
                        }),
                    });
                }
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// `(id, offset, size, overlap_bytes)` of every carved hit.
    pub(crate) fn carved_ranges(&self) -> Result<Vec<(i64, u64, u64, u64)>> {
        let mut st = self.conn.prepare(
            "SELECT id, carved_offset, size, overlap_bytes FROM entries WHERE carved_offset IS NOT NULL",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                db_to_size(r.get(1)?),
                db_to_size(r.get(2)?),
                db_to_size(r.get(3)?),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Updates the overlap of carved hits: `(id, overlap_bytes)`.
    pub(crate) fn update_overlaps(&mut self, updates: &[(i64, u64)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st =
                tx.prepare_cached("UPDATE entries SET overlap_bytes = ?2 WHERE id = ?1")?;
            for (id, overlap) in updates {
                st.execute(params![id, size_to_db(*overlap)])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Calls `f(phys_offset, len)` for every non-sparse extent of every entry recovered
    /// from metadata.
    pub(crate) fn for_each_extent(&self, f: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let mut st = self.conn.prepare_cached(
            "SELECT extents FROM entries WHERE fs_id IS NOT NULL AND extents != '[]'",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let s = r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            if let Ok(ext) = serde_json::from_str::<Vec<ExtentRun>>(s) {
                for e in ext {
                    if let Some(p) = e.phys_offset {
                        f(p, e.len);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn for_each_live_extent(&self, f: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let mut st = self.conn.prepare_cached(
            "SELECT extents FROM entries WHERE fs_id IS NOT NULL AND deleted = 0 AND extents != '[]'",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let s = r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            if let Ok(ext) = serde_json::from_str::<Vec<ExtentRun>>(s) {
                for e in ext {
                    if let Some(p) = e.phys_offset {
                        f(p, e.len);
                    }
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ queries

    /// One page of entries matching `filter`.
    pub fn query_entries(&self, filter: &SessionFilter) -> Result<SessionPage> {
        let mut clauses: Vec<String> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(p) = filter.parent_id {
            args.push(Box::new(p));
            clauses.push(format!("parent_id = ?{}", args.len()));
        }
        if filter.roots_only {
            clauses.push("parent_id IS NULL".into());
        }
        if let Some(q) = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            let col = if q.contains('/') { "path" } else { "name" };
            args.push(Box::new(escape_like(q)));
            clauses.push(format!("{col} LIKE ?{} ESCAPE '\\'", args.len()));
        }
        if filter.deleted_only {
            clauses.push("deleted = 1".into());
        }
        if let Some(h) = filter.health {
            args.push(Box::new(enum_str(&h)));
            clauses.push(format!("health = ?{}", args.len()));
        }
        if let Some(c) = filter.category {
            args.push(Box::new(c.as_str()));
            clauses.push(format!("category = ?{}", args.len()));
        }
        if let Some(s) = filter.source {
            args.push(Box::new(enum_str(&s)));
            clauses.push(format!("source = ?{}", args.len()));
        }
        if let Some(k) = filter.kind {
            args.push(Box::new(enum_str(&k)));
            clauses.push(format!("kind = ?{}", args.len()));
        }
        if filter.hide_duplicates {
            clauses.push("NOT (carved_offset IS NOT NULL AND overlap_bytes > 0)".into());
            clauses.push("id NOT IN (SELECT entry_id FROM duplicates)".into());
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM entries{where_sql}"),
            rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
            |r| r.get(0),
        )?;
        let dir = if filter.descending { "DESC" } else { "ASC" };
        let key = match filter.sort {
            SortKey::Path => format!("path {dir}"),
            SortKey::Name => format!("name COLLATE NOCASE {dir}"),
            SortKey::Size => format!("size {dir}"),
            SortKey::Modified => format!("modified {dir}"),
            SortKey::Created => format!("created {dir}"),
        };
        let folders_first = if filter.parent_id.is_some() || filter.roots_only {
            "(kind = 'directory') DESC, "
        } else {
            ""
        };
        let limit = match filter.limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        };
        args.push(Box::new(size_to_db(limit)));
        let li = args.len();
        args.push(Box::new(size_to_db(filter.offset)));
        let oi = args.len();
        let sql = format!(
            "SELECT {ENTRY_COLS} FROM entries{where_sql} ORDER BY {folders_first}{key}, id ASC LIMIT ?{li} OFFSET ?{oi}"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(
            rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
            row_to_entry,
        )?;
        Ok(SessionPage {
            total: db_to_size(total),
            offset: filter.offset,
            limit,
            entries: rows.collect::<rusqlite::Result<_>>()?,
        })
    }

    /// One entry by session id.
    pub fn get_entry(&self, id: i64) -> Result<Option<SessionEntry>> {
        let mut st = self
            .conn
            .prepare_cached(&format!("SELECT {ENTRY_COLS} FROM entries WHERE id = ?1"))?;
        Ok(st.query_row([id], row_to_entry).optional()?)
    }

    /// Entries whose path is exactly `path` (a live file and its deleted versions can
    /// share a path).
    pub fn find_by_path(&self, path: &str) -> Result<Vec<SessionEntry>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {ENTRY_COLS} FROM entries WHERE path = ?1 ORDER BY deleted, id"
        ))?;
        let rows = st.query_map([path], row_to_entry)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Direct children of folder `id`, folders first.
    pub fn children(&self, id: i64) -> Result<Vec<SessionEntry>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {ENTRY_COLS} FROM entries WHERE parent_id = ?1 ORDER BY (kind = 'directory') DESC, name, id"
        ))?;
        let rows = st.query_map([id], row_to_entry)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Where the content of entry `id` is read from.
    pub(crate) fn content_location(&self, id: i64) -> Result<ContentLocation> {
        let mut st = self.conn.prepare_cached(
            "SELECT fs_id, parent_fs_id, name, path, kind, size, created, modified, accessed, \
             deleted, source, health, health_ratio, extents, fs_meta, carved_offset \
             FROM entries WHERE id = ?1",
        )?;
        let row = st
            .query_row([id], |r| {
                let fs_id: Option<i64> = r.get(0)?;
                let carved: Option<i64> = r.get(15)?;
                let size = db_to_size(r.get(5)?);
                if let Some(off) = carved {
                    return Ok(Some(ContentLocation::Carved {
                        offset: db_to_size(off),
                        size,
                    }));
                }
                let Some(fs_id) = fs_id else {
                    return Ok(None);
                };
                let kind = parse_kind(r.get_ref(4)?.as_str()?);
                let source = parse_source(r.get_ref(10)?.as_str()?);
                let health = health_from_db(r.get_ref(11)?.as_str()?, r.get(12)?);
                let extents_s = r.get_ref(13)?.as_str()?;
                let meta_s = r.get_ref(14)?.as_str()?;
                let extents = if extents_s == "[]" {
                    Vec::new()
                } else {
                    serde_json::from_str(extents_s).unwrap_or_default()
                };
                let fs_meta = if meta_s == "null" {
                    serde_json::Value::Null
                } else {
                    serde_json::from_str(meta_s).unwrap_or(serde_json::Value::Null)
                };
                Ok(Some(ContentLocation::Fs(Box::new(FsEntry {
                    id: db_to_u64(fs_id),
                    parent_id: r.get::<_, Option<i64>>(1)?.map(db_to_u64),
                    name: r.get(2)?,
                    path: r.get(3)?,
                    kind,
                    size,
                    created: r.get(6)?,
                    modified: r.get(7)?,
                    accessed: r.get(8)?,
                    deleted: r.get::<_, i64>(9)? != 0,
                    source,
                    health,
                    extents,
                    fs_meta,
                }))))
            })
            .optional()?;
        match row {
            Some(Some(loc)) => Ok(loc),
            Some(None) => Err(EngineError::InvalidArgument(format!(
                "entry {id} has no content"
            ))),
            None => Err(EngineError::NotFound(format!("entry {id}"))),
        }
    }

    fn details_from_row(r: &Row<'_>, base: usize) -> rusqlite::Result<EntryDetails> {
        let extents_s = r.get_ref(base)?.as_str()?;
        let meta_s = r.get_ref(base + 1)?.as_str()?;
        let status = r.get_ref(base + 2)?.as_str_or_null()?;
        let extents = if extents_s == "[]" {
            Vec::new()
        } else {
            serde_json::from_str(extents_s).unwrap_or_default()
        };
        let fs_meta = if meta_s == "null" {
            serde_json::Value::Null
        } else {
            serde_json::from_str(meta_s).unwrap_or(serde_json::Value::Null)
        };
        Ok(EntryDetails {
            extents,
            fs_meta,
            content_status: status.and_then(ContentStatus::parse),
            duplicate_of: r.get(base + 3)?,
        })
    }

    fn details_sql(where_sql: &str) -> String {
        format!(
            "SELECT {ENTRY_COLS_E}, e.extents, e.fs_meta, c.status, d.canonical_id FROM entries e \
             LEFT JOIN content_checks c ON c.entry_id = e.id \
             LEFT JOIN duplicates d ON d.entry_id = e.id {where_sql}"
        )
    }

    fn details_summary_sql(where_sql: &str) -> String {
        format!(
            "SELECT {ENTRY_COLS_E}, '[]', e.fs_meta, c.status, d.canonical_id FROM entries e \
             LEFT JOIN content_checks c ON c.entry_id = e.id \
             LEFT JOIN duplicates d ON d.entry_id = e.id {where_sql}"
        )
    }

    /// Extents, driver metadata, content check and duplicate link of entry `id`.
    pub fn entry_details(&self, id: i64) -> Result<Option<EntryDetails>> {
        let mut st = self
            .conn
            .prepare_cached(&Self::details_sql("WHERE e.id = ?1"))?;
        Ok(st
            .query_row([id], |r| Self::details_from_row(r, ENTRY_COL_COUNT))
            .optional()?)
    }

    /// Up to `limit` entries with an id greater than `after_id`, in id order, with their
    /// details (keyset pagination over the whole session: parents come before children
    /// for everything a scan stored in one pass).
    pub fn entries_after(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<(SessionEntry, EntryDetails)>> {
        let mut st = self
            .conn
            .prepare_cached(&Self::details_sql("WHERE e.id > ?1 ORDER BY e.id LIMIT ?2"))?;
        let rows = st.query_map(params![after_id, size_to_db(limit.min(MAX_PAGE))], |r| {
            Ok((
                row_to_entry(r)?,
                Self::details_from_row(r, ENTRY_COL_COUNT)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Like [`ScanSession::entries_after`], but leaves [`EntryDetails::extents`] empty to
    /// skip reading and parsing per-file extent lists when callers only need list metadata.
    pub fn entries_after_summary(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<(SessionEntry, EntryDetails)>> {
        let mut st = self.conn.prepare_cached(&Self::details_summary_sql(
            "WHERE e.id > ?1 ORDER BY e.id LIMIT ?2",
        ))?;
        let rows = st.query_map(params![after_id, size_to_db(limit.min(MAX_PAGE))], |r| {
            Ok((
                row_to_entry(r)?,
                Self::details_from_row(r, ENTRY_COL_COUNT)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Up to `limit` deleted non-empty files with id > `after_id` (live entries are
    /// never scanned), each with its content location (`None`: no content to read).
    pub(crate) fn verify_deleted_locations(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<(SessionEntry, Option<ContentLocation>)>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {ENTRY_COLS}, fs_id, parent_fs_id, extents, fs_meta FROM entries \
             WHERE id > ?1 AND deleted = 1 AND kind = 'file' AND size > 0 \
             ORDER BY id LIMIT ?2"
        ))?;
        let rows = st.query_map(params![after_id, size_to_db(limit.min(MAX_PAGE))], |r| {
            let e = row_to_entry(r)?;
            let loc = if let Some(c) = &e.carved {
                Some(ContentLocation::Carved {
                    offset: c.offset,
                    size: e.size,
                })
            } else {
                match r.get::<_, Option<i64>>(ENTRY_COL_COUNT)? {
                    None => None,
                    Some(fs_id) => Some(ContentLocation::Fs(Box::new(FsEntry {
                        id: db_to_u64(fs_id),
                        parent_id: r.get::<_, Option<i64>>(ENTRY_COL_COUNT + 1)?.map(db_to_u64),
                        name: e.name.clone(),
                        path: e.path.clone(),
                        kind: e.kind,
                        size: e.size,
                        created: e.created,
                        modified: e.modified,
                        accessed: e.accessed,
                        deleted: e.deleted,
                        source: e.source,
                        health: e.health,
                        extents: parse_extents(r.get_ref(ENTRY_COL_COUNT + 2)?.as_str()?),
                        fs_meta: parse_meta(r.get_ref(ENTRY_COL_COUNT + 3)?.as_str()?),
                    }))),
                }
            };
            Ok((e, loc))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Best-effort WAL checkpoint so the journal file shrinks once a scan settles.
    pub fn checkpoint_wal(&self) {
        if self.path.is_some() {
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    /// The entries with these session ids (unknown ids are left out), with details.
    pub fn entries_by_ids(&self, ids: &[i64]) -> Result<Vec<(SessionEntry, EntryDetails)>> {
        let mut st = self
            .conn
            .prepare_cached(&Self::details_sql("WHERE e.id = ?1"))?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(row) = st
                .query_row([id], |r| {
                    Ok((
                        row_to_entry(r)?,
                        Self::details_from_row(r, ENTRY_COL_COUNT)?,
                    ))
                })
                .optional()?
            {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Records content-check results (see [`crate::verify`]).
    pub fn set_content_statuses(&self, statuses: &[(i64, ContentStatus)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO content_checks (entry_id, status, checked_at) VALUES (?1, ?2, ?3)",
            )?;
            let now = now_ms();
            for (id, status) in statuses {
                st.execute(params![id, status.as_str(), now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The recorded content check of entry `id`, if any.
    pub fn content_status(&self, id: i64) -> Result<Option<ContentStatus>> {
        let s: Option<String> = self
            .conn
            .query_row(
                "SELECT status FROM content_checks WHERE entry_id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(s.as_deref().and_then(ContentStatus::parse))
    }

    /// Number of entries per recorded content status.
    pub fn content_status_counts(&self) -> Result<HashMap<String, u64>> {
        let mut st = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM content_checks GROUP BY status")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, db_to_size(r.get(1)?))))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records that entries `ids` were recovered (exported), so the UI can badge them as
    /// "already recovered" across reloads. Re-marking an entry updates its time.
    pub fn mark_recovered(&self, ids: &[i64]) -> Result<()> {
        self.mark_recovered_to(ids, None)
    }

    /// Like [`ScanSession::mark_recovered`], also recording the destination folder.
    pub fn mark_recovered_to(&self, ids: &[i64], destination: Option<&str>) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO recovered_entries (entry_id, destination, recovered_at) \
                 VALUES (?1, ?2, ?3)",
            )?;
            let now = now_ms();
            for id in ids {
                st.execute(params![id, destination, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Session ids of every entry recorded as recovered.
    pub fn recovered_entry_ids(&self) -> Result<HashSet<i64>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT entry_id FROM recovered_entries")?;
        let rows = st.query_map([], |r| r.get::<_, i64>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Where and when (ms since the Unix epoch) entry `id` was recovered, if it was.
    pub fn recovered_info(&self, id: i64) -> Result<Option<(Option<String>, Option<i64>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT destination, recovered_at FROM recovered_entries WHERE entry_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Forgets the recovered marks of `ids`.
    pub fn clear_recovered(&self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached("DELETE FROM recovered_entries WHERE entry_id = ?1")?;
            for id in ids {
                st.execute([id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Files recovered from metadata (directories and carved hits excluded) and carved
    /// hits, for session summaries.
    pub fn found_counts(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(SUM(kind != 'directory' AND carved_offset IS NULL), 0), \
             COALESCE(SUM(carved_offset IS NOT NULL), 0) FROM entries",
            [],
            |r| Ok((db_to_size(r.get(0)?), db_to_size(r.get(1)?))),
        )?)
    }

    /// Files that are candidates for cross-tier deduplication.
    pub(crate) fn dedup_candidates(&self) -> Result<Vec<DedupCandidate>> {
        let mut st = self.conn.prepare_cached(
            "SELECT id, source, size, path, carved_offset, extents, health FROM entries \
             WHERE kind = 'file' AND size > 0",
        )?;
        let rows = st.query_map([], |r| {
            let source = parse_source(r.get_ref(1)?.as_str()?);
            let carved: Option<i64> = r.get(4)?;
            let extents = r.get_ref(5)?.as_str()?;
            let health = HealthState::of(&health_from_db(r.get_ref(6)?.as_str()?, None));
            let primary_phys = match carved {
                Some(off) => Some(db_to_size(off)),
                None if extents == "[]" => None,
                None => serde_json::from_str::<Vec<ExtentRun>>(extents)
                    .ok()
                    .and_then(|ext| {
                        ext.into_iter()
                            .find(|x| x.logical_offset == 0)
                            .and_then(|x| x.phys_offset)
                    }),
            };
            Ok(DedupCandidate {
                id: r.get(0)?,
                source,
                size: db_to_size(r.get(2)?),
                path: r.get(3)?,
                carved: carved.is_some(),
                health,
                extents: (carved.is_none() && primary_phys.is_some()).then(|| extents.to_string()),
                primary_phys,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Replaces the duplicate links: `(duplicate id, canonical id, group key)`.
    pub(crate) fn replace_duplicates(&self, links: &[(i64, i64, String)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM duplicates", [])?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO duplicates (entry_id, canonical_id, group_key) VALUES (?1, ?2, ?3)",
            )?;
            for (dup, canonical, key) in links {
                st.execute(params![dup, canonical, key])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The entry that `id` duplicates, if it was flagged as a duplicate.
    pub fn duplicate_of(&self, id: i64) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT canonical_id FROM duplicates WHERE entry_id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Every duplicate link: duplicate id -> canonical id.
    pub fn duplicate_links(&self) -> Result<HashMap<i64, i64>> {
        let mut st = self
            .conn
            .prepare("SELECT entry_id, canonical_id FROM duplicates")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Writes a consistent, standalone copy of the session to `dest` (which must not
    /// exist). Safe while a scan is still writing through another connection.
    pub fn save_copy(&self, dest: impl AsRef<Path>) -> Result<()> {
        let dest = dest.as_ref();
        if dest.exists() {
            return Err(EngineError::InvalidArgument(format!(
                "{} already exists",
                dest.display()
            )));
        }
        let target = dest.to_str().ok_or_else(|| {
            EngineError::InvalidArgument(format!("{} is not valid UTF-8", dest.display()))
        })?;
        self.conn.execute("VACUUM INTO ?1", [target])?;
        Ok(())
    }

    /// Every folder as a tree (roots first, children sorted by name). Folders whose
    /// parent chain is broken or cyclic become roots.
    pub fn get_folder_tree(&self) -> Result<Vec<FolderNode>> {
        struct Flat {
            parent: Option<i64>,
            node: FolderNode,
        }
        let mut counts: HashMap<i64, (u64, u64)> = HashMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT parent_id, COUNT(*), SUM(deleted) FROM entries \
                 WHERE kind != 'directory' AND parent_id IS NOT NULL GROUP BY parent_id",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let p: i64 = r.get(0)?;
                counts.insert(p, (db_to_size(r.get(1)?), db_to_size(r.get(2)?)));
            }
        }
        let mut flat: HashMap<i64, Flat> = HashMap::new();
        let mut order: Vec<i64> = Vec::new();
        {
            let mut st = self.conn.prepare(
                "SELECT id, parent_id, name, path, deleted, source FROM entries \
                 WHERE kind = 'directory' ORDER BY name COLLATE NOCASE, id",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                let source: String = r.get(5)?;
                let (file_count, deleted_file_count) = counts.get(&id).copied().unwrap_or((0, 0));
                order.push(id);
                flat.insert(
                    id,
                    Flat {
                        parent: r.get(1)?,
                        node: FolderNode {
                            id,
                            name: r.get(2)?,
                            path: r.get(3)?,
                            deleted: r.get::<_, i64>(4)? != 0,
                            source: parse_enum(&source).unwrap_or_default(),
                            file_count,
                            deleted_file_count,
                            children: Vec::new(),
                        },
                    },
                );
            }
        }
        let mut kids: HashMap<i64, Vec<i64>> = HashMap::new();
        let mut roots: Vec<i64> = Vec::new();
        for id in &order {
            match flat.get(id).and_then(|f| f.parent) {
                Some(p) if p != *id && flat.contains_key(&p) => {
                    kids.entry(p).or_default().push(*id)
                }
                _ => roots.push(*id),
            }
        }
        // Iterative DFS for a pre-order of reachable folders; cycles leave nodes
        // unvisited, which then become extra roots.
        let mut visited: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let mut pre: Vec<i64> = Vec::new();
        let mut tops: Vec<i64> = Vec::new();
        let mut candidates = roots.clone();
        candidates.extend(order.iter().copied());
        for start in candidates {
            if visited.contains(&start) {
                continue;
            }
            tops.push(start);
            let mut stack = vec![start];
            while let Some(n) = stack.pop() {
                if !visited.insert(n) {
                    continue;
                }
                pre.push(n);
                if let Some(ch) = kids.get(&n) {
                    stack.extend(ch.iter().rev().filter(|c| !visited.contains(c)));
                }
            }
        }
        // Build bottom-up: children are finished before their parents in reverse pre-order.
        let mut built: HashMap<i64, FolderNode> = HashMap::new();
        for id in pre.iter().rev() {
            let Some(mut f) = flat.remove(id) else {
                continue;
            };
            if let Some(ch) = kids.get(id) {
                f.node.children = ch.iter().filter_map(|c| built.remove(c)).collect();
            }
            built.insert(*id, f.node);
        }
        Ok(tops.into_iter().filter_map(|t| built.remove(&t)).collect())
    }

    /// Recoverability tallies of files (carved copies of named files and folded content
    /// duplicates left out), one row per `group` key (category name or parent folder
    /// id), largest byte total first, at most `limit` rows.
    #[allow(clippy::type_complexity)]
    pub(crate) fn health_tallies(
        &self,
        group: TallyGroup,
        limit: u64,
    ) -> Result<Vec<(Option<String>, Option<i64>, crate::report::HealthTally)>> {
        let (col, group_by) = match group {
            TallyGroup::Category => ("category", " GROUP BY category"),
            TallyGroup::Folder => ("parent_id", " GROUP BY parent_id"),
            // One aggregate row (also for an empty session).
            TallyGroup::All => ("NULL", ""),
        };
        let sql = format!(
            "SELECT {col}, COUNT(*), TOTAL(size), \
             TOTAL(health = 'intact'), TOTAL(CASE WHEN health = 'intact' THEN size ELSE 0 END), \
             TOTAL(health = 'partial'), TOTAL(CASE WHEN health = 'partial' THEN size ELSE 0 END), \
             TOTAL(health = 'overwritten'), \
             TOTAL(CASE WHEN health = 'overwritten' THEN size ELSE 0 END), \
             TOTAL(deleted), TOTAL(CASE WHEN deleted = 1 THEN size ELSE 0 END) \
             FROM entries WHERE kind = 'file' \
             AND NOT (carved_offset IS NOT NULL AND overlap_bytes > 0) \
             AND id NOT IN (SELECT entry_id FROM duplicates) \
             {group_by} ORDER BY TOTAL(size) DESC LIMIT ?1"
        );
        let mut st = self.conn.prepare(&sql)?;
        let f = |v: f64| -> u64 {
            if v.is_finite() && v > 0.0 {
                v as u64
            } else {
                0
            }
        };
        let rows = st.query_map([size_to_db(limit)], |r| {
            let key = r.get_ref(0)?;
            let (name, id) = match key {
                rusqlite::types::ValueRef::Integer(i) => (None, Some(i)),
                rusqlite::types::ValueRef::Text(t) => {
                    (Some(String::from_utf8_lossy(t).into_owned()), None)
                }
                _ => (None, None),
            };
            let files = db_to_size(r.get(1)?);
            let mut t = crate::report::HealthTally {
                files,
                bytes: f(r.get(2)?),
                intact_files: f(r.get(3)?),
                intact_bytes: f(r.get(4)?),
                partial_files: f(r.get(5)?),
                partial_bytes: f(r.get(6)?),
                overwritten_files: f(r.get(7)?),
                overwritten_bytes: f(r.get(8)?),
                deleted_files: f(r.get(9)?),
                deleted_bytes: f(r.get(10)?),
                ..Default::default()
            };
            t.unknown_files = files
                .saturating_sub(t.intact_files)
                .saturating_sub(t.partial_files)
                .saturating_sub(t.overwritten_files);
            t.unknown_bytes = t
                .bytes
                .saturating_sub(t.intact_bytes)
                .saturating_sub(t.partial_bytes)
                .saturating_sub(t.overwritten_bytes);
            Ok((name, id, t))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Aggregate numbers for the UI and CLI summaries (one pass over the entries).
    pub fn get_stats(&self) -> Result<SessionStats> {
        let mut s = SessionStats::default();
        let mut st = self.conn.prepare(
            "SELECT kind = 'directory', carved_offset IS NOT NULL, \
             carved_offset IS NOT NULL AND overlap_bytes > 0, deleted, category, source, health, \
             COUNT(*), TOTAL(size) \
             FROM entries GROUP BY 1, 2, 3, 4, 5, 6, 7",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let dir: bool = r.get(0)?;
            let carved: bool = r.get(1)?;
            let carved_dup: bool = r.get(2)?;
            let deleted: bool = r.get(3)?;
            let category: String = r.get(4)?;
            let source: String = r.get(5)?;
            let health: String = r.get(6)?;
            let n = db_to_size(r.get(7)?);
            let total: f64 = r.get(8)?;
            let bytes = if total.is_finite() && total > 0.0 {
                total as u64
            } else {
                0
            };
            s.total_entries += n;
            *s.by_source.entry(source).or_default() += n;
            if dir {
                s.folders += n;
                continue;
            }
            s.total_bytes = s.total_bytes.saturating_add(bytes);
            if deleted {
                s.deleted_bytes = s.deleted_bytes.saturating_add(bytes);
            }
            if carved {
                s.carved_files += n;
                if carved_dup {
                    s.carved_duplicates += n;
                }
            } else {
                s.files += n;
                if deleted {
                    s.deleted_files += n;
                }
            }
            *s.by_category.entry(category).or_default() += n;
            *s.by_health.entry(health).or_default() += n;
        }
        s.history_points = db_to_size(self.conn.query_row(
            "SELECT COUNT(*) FROM history_points",
            [],
            |r| r.get(0),
        )?);
        s.warnings = db_to_size(
            self.conn
                .query_row("SELECT COUNT(*) FROM warnings", [], |r| r.get(0))?,
        );
        Ok(s)
    }

    // ------------------------------------------------------------------ indexes

    /// Builds the browsing indexes and the trigram name-search index (`entries_fts`) if
    /// they are missing or out of date. A scan calls this when it ends; call it before
    /// browsing a session whose scan was interrupted (opening one with no live scan
    /// does the b-tree part automatically). Idempotent and cheap once built.
    pub fn ensure_query_indexes(&self) -> Result<()> {
        self.conn.execute_batch(QUERY_INDEXES)?;
        self.ensure_fts();
        Ok(())
    }

    /// `true` when the name search index exists and matches the entries.
    pub fn search_index_ready(&self) -> bool {
        self.fts_ready().unwrap_or(false)
    }

    fn fts_ready(&self) -> Result<bool> {
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'entries_fts')",
            [],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(false);
        }
        let dirty: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'fts_dirty'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(dirty.as_deref() == Some("0"))
    }

    /// (Re)builds `entries_fts` when stale. Best effort: without FTS5 searches fall
    /// back to `LIKE`.
    fn ensure_fts(&self) -> bool {
        if self.fts_ready().unwrap_or(false) {
            return true;
        }
        let build = || -> rusqlite::Result<()> {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(FTS_SCHEMA)?;
            tx.execute(
                "INSERT INTO entries_fts(entries_fts) VALUES ('rebuild')",
                [],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('fts_dirty', '0')",
                [],
            )?;
            tx.commit()
        };
        build().is_ok()
    }

    /// Creates missing browsing indexes of a session no live process is scanning (an
    /// interrupted scan never reached [`Self::ensure_query_indexes`]). Best effort.
    fn ensure_indexes_if_idle(&self) {
        let Some(path) = &self.path else {
            return;
        };
        let have: bool = self
            .conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'idx_entries_view')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !have && Self::scan_lock_holder(path).is_none() {
            let _ = self.conn.execute_batch(QUERY_INDEXES);
        }
    }

    // ------------------------------------------------------------------ physical order

    /// Target offset of the first byte of each entry's content (carved offset, or the
    /// first extent's physical offset), for reading in disk order. Entries without a
    /// known location are left out.
    pub(crate) fn first_phys_offsets(&self, ids: &[i64]) -> Result<HashMap<i64, u64>> {
        let mut out = HashMap::with_capacity(ids.len());
        let mut st = self.conn.prepare_cached(
            "SELECT id, COALESCE(carved_offset, json_extract(extents, '$[0].phys_offset')) \
             FROM entries WHERE id IN (SELECT value FROM json_each(?1))",
        )?;
        for chunk in ids.chunks(8192) {
            let json = serde_json::to_string(chunk)?;
            let rows = st.query_map([json], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?))
            })?;
            for row in rows {
                if let (id, Some(off)) = row? {
                    out.insert(id, db_to_size(off));
                }
            }
        }
        Ok(out)
    }

    /// `(id, size, first physical offset)` of every regular file (only deleted ones
    /// with `deleted_only`).
    pub(crate) fn file_sizes_with_phys(
        &self,
        deleted_only: bool,
    ) -> Result<Vec<(i64, u64, Option<u64>)>> {
        let sql = format!(
            "SELECT id, size, COALESCE(carved_offset, json_extract(extents, '$[0].phys_offset')) \
             FROM entries WHERE kind = 'file'{}",
            if deleted_only { " AND deleted = 1" } else { "" }
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                db_to_size(r.get(1)?),
                r.get::<_, Option<i64>>(2)?.map(db_to_size),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ------------------------------------------------------------------ viewport

    /// One page of a browsing view: a flat list (every file, deleted files, carved
    /// hits) or one folder's children (folders first), optionally narrowed by a name
    /// search (trigram index when built, `LIKE` otherwise), categories and health
    /// states. Built for virtualized lists: `total` sizes the scrollbar and only
    /// `limit` rows are read.
    pub fn query_viewport(&self, q: &ViewportQuery) -> Result<ViewportPage> {
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let mut clauses: Vec<String> = Vec::new();
        let folder = match q.scope {
            ViewScope::All => {
                clauses.push("kind != 'directory'".into());
                false
            }
            ViewScope::Deleted => {
                clauses.push("kind != 'directory' AND deleted = 1".into());
                false
            }
            ViewScope::Carved => {
                clauses.push("carved_offset IS NOT NULL".into());
                false
            }
            ViewScope::Folder { parent_id: Some(p) } => {
                args.push(Box::new(p));
                clauses.push(format!("parent_id = ?{}", args.len()));
                true
            }
            ViewScope::Folder { parent_id: None } => {
                clauses.push("parent_id IS NULL".into());
                true
            }
        };
        let mut search_indexed = false;
        if let Some(text) = q.search.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            let phrase = (!text.contains('/'))
                .then(|| fts_phrase(text))
                .flatten()
                .filter(|_| self.fts_ready().unwrap_or(false));
            if let Some(phrase) = phrase {
                args.push(Box::new(phrase));
                clauses.push(format!(
                    "id IN (SELECT rowid FROM entries_fts WHERE entries_fts MATCH ?{})",
                    args.len()
                ));
                search_indexed = true;
            } else {
                let col = if text.contains('/') { "path" } else { "name" };
                args.push(Box::new(escape_like(text)));
                clauses.push(format!("{col} LIKE ?{} ESCAPE '\\'", args.len()));
            }
        }
        if !q.categories.is_empty() {
            let list: Vec<&str> = q.categories.iter().map(|c| c.as_str()).collect();
            args.push(Box::new(serde_json::to_string(&list)?));
            clauses.push(format!(
                "category IN (SELECT value FROM json_each(?{}))",
                args.len()
            ));
        }
        if !q.health.is_empty() {
            let list: Vec<&str> = q.health.iter().map(|h| health_state_str(*h)).collect();
            args.push(Box::new(serde_json::to_string(&list)?));
            clauses.push(format!(
                "health IN (SELECT value FROM json_each(?{}))",
                args.len()
            ));
        }
        if q.hide_duplicates {
            clauses.push("NOT (carved_offset IS NOT NULL AND overlap_bytes > 0)".into());
            clauses.push("id NOT IN (SELECT entry_id FROM duplicates)".into());
        }
        let where_sql = format!(" WHERE {}", clauses.join(" AND "));
        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM entries{where_sql}"),
            rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
            |r| r.get(0),
        )?;
        let dir = if q.descending { "DESC" } else { "ASC" };
        let key = match q.sort {
            ViewSortKey::Name => format!("name COLLATE NOCASE {dir}"),
            ViewSortKey::Size => format!("size {dir}, name COLLATE NOCASE ASC"),
            ViewSortKey::Modified => format!("modified {dir}, name COLLATE NOCASE ASC"),
            ViewSortKey::Health => format!(
                "CASE health WHEN 'intact' THEN 0 WHEN 'partial' THEN 1 WHEN 'unknown' THEN 2 \
                 ELSE 3 END {dir}, name COLLATE NOCASE ASC"
            ),
            ViewSortKey::Category => format!("category {dir}, name COLLATE NOCASE ASC"),
        };
        let folders_first = if folder {
            "(kind = 'directory') DESC, "
        } else {
            ""
        };
        let limit = match q.limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        };
        args.push(Box::new(size_to_db(limit)));
        let li = args.len();
        args.push(Box::new(size_to_db(q.offset)));
        let oi = args.len();
        let sql = format!(
            "SELECT {ENTRY_COLS} FROM entries{where_sql} \
             ORDER BY {folders_first}{key}, id ASC LIMIT ?{li} OFFSET ?{oi}"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(
            rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
            row_to_entry,
        )?;
        Ok(ViewportPage {
            total: db_to_size(total),
            offset: q.offset,
            limit,
            entries: rows.collect::<rusqlite::Result<_>>()?,
            search_indexed,
        })
    }

    /// Counts for the browsing sidebar and timeline, in two passes over the entries:
    /// files, deleted files and carved hits with their bytes, per category, per health
    /// state, and modification months.
    pub fn view_summary_counts(&self) -> Result<ViewSummaryCounts> {
        let mut out = ViewSummaryCounts::default();
        let to_u64 = |v: f64| -> u64 {
            if v.is_finite() && v > 0.0 {
                v as u64
            } else {
                0
            }
        };
        {
            let mut st = self.conn.prepare(
                "SELECT deleted, carved_offset IS NOT NULL, category, health, COUNT(*), \
                 TOTAL(size) FROM entries WHERE kind != 'directory' GROUP BY 1, 2, 3, 4",
            )?;
            let mut rows = st.query([])?;
            let mut cats: HashMap<String, ViewCategoryCount> = HashMap::new();
            while let Some(r) = rows.next()? {
                let deleted: bool = r.get(0)?;
                let carved: bool = r.get(1)?;
                let category: String = r.get(2)?;
                let health: String = r.get(3)?;
                let n = db_to_size(r.get(4)?);
                let bytes = to_u64(r.get(5)?);
                out.files += n;
                out.bytes = out.bytes.saturating_add(bytes);
                if deleted {
                    out.deleted_files += n;
                    out.deleted_bytes = out.deleted_bytes.saturating_add(bytes);
                }
                if carved {
                    out.carved_files += n;
                    out.carved_bytes = out.carved_bytes.saturating_add(bytes);
                }
                *out.by_health.entry(health).or_default() += n;
                let c = cats
                    .entry(category.clone())
                    .or_insert_with(|| ViewCategoryCount {
                        category: EntryCategory::parse(&category).unwrap_or_default(),
                        files: 0,
                        deleted_files: 0,
                        bytes: 0,
                    });
                c.files += n;
                c.bytes = c.bytes.saturating_add(bytes);
                if deleted {
                    c.deleted_files += n;
                }
            }
            let mut cats: Vec<ViewCategoryCount> = cats.into_values().collect();
            cats.sort_by(|a, b| {
                b.files
                    .cmp(&a.files)
                    .then(a.category.as_str().cmp(b.category.as_str()))
            });
            out.by_category = cats;
        }
        out.folders = db_to_size(self.conn.query_row(
            "SELECT COUNT(*) FROM entries WHERE kind = 'directory'",
            [],
            |r| r.get(0),
        )?);
        let mut st = self.conn.prepare(
            "SELECT strftime('%Y-%m', modified / 1000, 'unixepoch') AS month, COUNT(*), \
             TOTAL(deleted), TOTAL(size) FROM entries \
             WHERE kind != 'directory' AND modified IS NOT NULL AND modified > 0 \
             GROUP BY month ORDER BY month",
        )?;
        let rows = st.query_map([], |r| {
            Ok(TimelineBucket {
                month: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                files: db_to_size(r.get(1)?),
                deleted_files: to_u64(r.get(2)?),
                bytes: to_u64(r.get(3)?),
            })
        })?;
        for b in rows {
            let b = b?;
            if !b.month.is_empty() {
                out.timeline.push(b);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn recovered_marks_persist_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.bibscan");
        {
            let s = ScanSession::create(&path).unwrap();
            assert!(s.recovered_entry_ids().unwrap().is_empty());
            s.mark_recovered(&[3, 7]).unwrap();
            s.mark_recovered_to(&[7, 9], Some("/Volumes/Rescue"))
                .unwrap();
            s.mark_recovered(&[]).unwrap();
        }
        let s = ScanSession::open(&path).unwrap();
        let ids = s.recovered_entry_ids().unwrap();
        assert_eq!(ids, HashSet::from([3, 7, 9]));
        let (dest, at) = s.recovered_info(7).unwrap().unwrap();
        assert_eq!(dest.as_deref(), Some("/Volumes/Rescue"));
        assert!(at.unwrap() > 0);
        assert_eq!(s.recovered_info(3).unwrap().unwrap().0, None);
        assert!(s.recovered_info(4).unwrap().is_none());
        s.clear_recovered(&[3]).unwrap();
        assert_eq!(s.recovered_entry_ids().unwrap(), HashSet::from([7, 9]));
    }

    #[test]
    fn scan_lock_refuses_a_second_scan_and_ignores_stale_locks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.bibscan");
        let s = ScanSession::create(&path).unwrap();
        assert!(ScanSession::scan_lock_holder(&path).is_none());
        let lock = s.lock_for_scan().unwrap().unwrap();
        assert_eq!(
            ScanSession::scan_lock_holder(&path),
            Some(std::process::id())
        );
        // A second scan of the same file (here: this very process) is refused.
        let other = ScanSession::open(&path).unwrap();
        assert!(matches!(
            other.lock_for_scan(),
            Err(EngineError::InvalidArgument(_))
        ));
        drop(lock);
        assert!(ScanSession::scan_lock_holder(&path).is_none());
        assert!(!scan_lock_path(&path).exists());
        // A lock left by a process that is gone is stale and taken over.
        std::fs::write(scan_lock_path(&path), format!("{} 0\n", u32::MAX - 7)).unwrap();
        assert!(ScanSession::scan_lock_holder(&path).is_none());
        let lock = other.lock_for_scan().unwrap();
        assert!(lock.is_some());
        assert!(ScanSession::in_memory()
            .unwrap()
            .lock_for_scan()
            .unwrap()
            .is_none());
    }

    #[test]
    fn older_sessions_gain_the_recovered_table_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.bibscan");
        drop(ScanSession::create(&path).unwrap());
        {
            // Simulate a session written before the table existed.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("DROP TABLE recovered_entries;").unwrap();
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE name = 'recovered_entries'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0);
        }
        let s = ScanSession::open(&path).unwrap();
        assert!(s.recovered_entry_ids().unwrap().is_empty());
        s.mark_recovered(&[1]).unwrap();
        assert_eq!(s.recovered_entry_ids().unwrap(), HashSet::from([1]));
        assert_eq!(s.found_counts().unwrap(), (0, 0));
    }

    fn make_fs_entry(
        id: u64,
        parent_id: Option<u64>,
        name: &str,
        path: &str,
        kind: EntryKind,
        source: EntrySource,
    ) -> FsEntry {
        FsEntry {
            id,
            parent_id,
            name: name.to_string(),
            path: path.to_string(),
            kind,
            size: if kind == EntryKind::Directory {
                0
            } else {
                4096
            },
            created: None,
            modified: None,
            accessed: None,
            deleted: source != EntrySource::Live,
            source,
            health: if source == EntrySource::Live {
                RecoveryHealth::Intact
            } else {
                RecoveryHealth::Unknown
            },
            extents: Vec::new(),
            fs_meta: serde_json::Value::Null,
        }
    }

    #[test]
    fn insert_fs_entries_upgrades_orphans_in_place_without_duplicating_or_downgrading_live() {
        let mut s = ScanSession::in_memory().unwrap();

        let live_root = make_fs_entry(
            10,
            None,
            "Vol",
            "/Vol",
            EntryKind::Directory,
            EntrySource::Live,
        );
        let mut live_file = make_fs_entry(
            11,
            Some(10),
            "keep.txt",
            "/Vol/keep.txt",
            EntryKind::File,
            EntrySource::Live,
        );
        live_file.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(8192),
            len: 4096,
        }];
        let mut syn_dir = make_fs_entry(
            100,
            None,
            "#100",
            "/$Orphans/Vol/#100",
            EntryKind::Directory,
            EntrySource::DeletedOrphan,
        );
        syn_dir.fs_meta = serde_json::json!({"orphan": true, "synthetic": true});
        let mut extentless_file = make_fs_entry(
            200,
            Some(100),
            "doc.bin",
            "/$Orphans/Vol/#100/doc.bin",
            EntryKind::File,
            EntrySource::DeletedOrphan,
        );
        extentless_file.fs_meta =
            serde_json::json!({"orphan": true, "content_lost": true, "xid": 5});

        let first = s
            .insert_fs_entries_detailed(&[
                live_root,
                live_file,
                syn_dir.clone(),
                extentless_file.clone(),
            ])
            .unwrap();
        assert_eq!(first.inserted, 4);
        assert_eq!(first.inserted_deleted, 2);
        let root_row_id = first.entries[0].id;
        let live_file_row_id = first.entries[1].id;
        let dir_row_id = first.entries[2].id;
        let file_row_id = first.entries[3].id;

        // Now send:
        // 1) A deleted_orphan colliding with live_file -> MUST be ignored!
        // 2) Real folder replacing synthetic #100 -> MUST upgrade in place keeping dir_row_id!
        // 3) Extent-bearing doc.bin -> MUST upgrade in place keeping file_row_id!
        let mut orphan_vs_live = make_fs_entry(
            11,
            Some(10),
            "keep.txt",
            "/Vol/keep.txt",
            EntryKind::File,
            EntrySource::DeletedOrphan,
        );
        orphan_vs_live.fs_meta = serde_json::json!({"orphan": true, "xid": 999});

        let mut real_dir = make_fs_entry(
            100,
            Some(10),
            "Vacation",
            "/Vol/Vacation",
            EntryKind::Directory,
            EntrySource::DeletedOrphan,
        );
        real_dir.fs_meta = serde_json::json!({"orphan": true, "xid": 5});

        let mut upgraded_file = make_fs_entry(
            200,
            Some(100),
            "doc.bin",
            "/Vol/Vacation/doc.bin",
            EntryKind::File,
            EntrySource::DeletedOrphan,
        );
        upgraded_file.health = RecoveryHealth::Intact;
        upgraded_file.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(16384),
            len: 4096,
        }];
        upgraded_file.fs_meta =
            serde_json::json!({"orphan": true, "xid": 5, "extents_from": "file_extent"});

        let second = s
            .insert_fs_entries_detailed(&[orphan_vs_live, real_dir, upgraded_file])
            .unwrap();
        assert_eq!(second.inserted, 0, "upgrades must not count as new inserts");
        assert_eq!(second.inserted_deleted, 0);
        assert_eq!(
            second.entries.len(),
            2,
            "only the two upgraded orphans should return"
        );
        assert_eq!(second.entries[0].id, dir_row_id);
        assert_eq!(second.entries[0].name, "Vacation");
        assert_eq!(second.entries[0].path, "/Vol/Vacation");
        assert_eq!(second.entries[0].parent_id, Some(root_row_id));
        assert_eq!(second.entries[1].id, file_row_id);
        assert_eq!(second.entries[1].path, "/Vol/Vacation/doc.bin");
        assert_eq!(second.entries[1].health, RecoveryHealth::Intact);

        // Total row count stays 4 (zero duplicates).
        let stats = s.get_stats().unwrap();
        assert_eq!(stats.total_entries, 4);

        // Live entry was NOT overwritten.
        let kept = s.get_entry(live_file_row_id).unwrap().unwrap();
        assert_eq!(kept.source, EntrySource::Live);
        assert!(!kept.deleted);

        // Upgraded file has persisted extents in DB.
        let details = s.entry_details(file_row_id).unwrap().unwrap();
        assert_eq!(details.extents.len(), 1);
        assert_eq!(details.extents[0].phys_offset, Some(16384));

        // Sending the older synthetic dir or extentless file again must NEVER downgrade.
        let downgrade = s
            .insert_fs_entries_detailed(&[syn_dir, extentless_file])
            .unwrap();
        assert!(downgrade.entries.is_empty());
        assert_eq!(s.get_entry(dir_row_id).unwrap().unwrap().name, "Vacation");
    }

    #[test]
    fn resolve_parents_returning_links_late_arriving_parents() {
        let mut s = ScanSession::in_memory().unwrap();

        // Child arrives BEFORE parent folder 100 exists in the session.
        let child = make_fs_entry(
            200,
            Some(100),
            "late.txt",
            "/Vol/Docs/late.txt",
            EntryKind::File,
            EntrySource::DeletedOrphan,
        );
        let c_stored = s.insert_fs_entries(&[child]).unwrap();
        assert_eq!(c_stored.len(), 1);
        assert_eq!(c_stored[0].parent_id, None);
        let child_id = c_stored[0].id;

        // Parent folder arrives in a later batch.
        let parent = make_fs_entry(
            100,
            None,
            "Docs",
            "/Vol/Docs",
            EntryKind::Directory,
            EntrySource::DeletedOrphan,
        );
        let p_stored = s.insert_fs_entries(&[parent]).unwrap();
        let parent_id = p_stored[0].id;

        let reparented = s.resolve_parents_returning().unwrap();
        assert_eq!(reparented.len(), 1);
        assert_eq!(reparented[0].id, child_id);
        assert_eq!(reparented[0].parent_id, Some(parent_id));

        // Calling again is a no-op.
        assert_eq!(s.resolve_parents().unwrap(), 0);
        assert_eq!(
            s.get_entry(child_id).unwrap().unwrap().parent_id,
            Some(parent_id)
        );
    }

    fn file_at(id: u64, parent: Option<u64>, name: &str, phys: u64, modified: i64) -> FsEntry {
        let mut e = make_fs_entry(
            id,
            parent,
            name,
            &format!("/Vol/{name}"),
            EntryKind::File,
            EntrySource::Live,
        );
        e.size = 4096;
        e.modified = Some(modified);
        e.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(phys),
            len: 4096,
        }];
        e
    }

    #[test]
    fn viewport_queries_page_filter_and_search_by_trigram() {
        let mut s = ScanSession::in_memory().unwrap();
        let root = make_fs_entry(
            1,
            None,
            "Vol",
            "/Vol",
            EntryKind::Directory,
            EntrySource::Live,
        );
        let mut entries = vec![root];
        // 2024-01-15 and 2024-03-10 (ms since the epoch).
        let (jan, mar) = (1_705_276_800_000i64, 1_710_028_800_000i64);
        for i in 0..30u64 {
            let name = if i % 3 == 0 {
                format!("Holiday-{i:02}.jpg")
            } else {
                format!("report-{i:02}.pdf")
            };
            let mut e = file_at(
                10 + i,
                Some(1),
                &name,
                4096 * (100 - i),
                if i < 10 { jan } else { mar },
            );
            e.deleted = i % 2 == 0;
            if e.deleted {
                e.source = EntrySource::DeletedFast;
            }
            entries.push(e);
        }
        s.insert_fs_entries(&entries).unwrap();
        let root_id = s.find_by_path("/Vol").unwrap()[0].id;

        // Without the search index, searches fall back to LIKE.
        assert!(!s.search_index_ready());
        let q = ViewportQuery {
            search: Some("holiday".into()),
            ..ViewportQuery::default()
        };
        let like = s.query_viewport(&q).unwrap();
        assert_eq!(like.total, 10);
        assert!(!like.search_indexed);

        s.ensure_query_indexes().unwrap();
        assert!(s.search_index_ready());
        let fts = s.query_viewport(&q).unwrap();
        assert!(fts.search_indexed);
        assert_eq!(fts.total, 10);
        assert_eq!(
            fts.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            like.entries.iter().map(|e| e.id).collect::<Vec<_>>()
        );
        // Middle-of-name, case-insensitive; quotes cannot break the query.
        let mid = s
            .query_viewport(&ViewportQuery {
                search: Some("DAY-0".into()),
                ..ViewportQuery::default()
            })
            .unwrap();
        assert_eq!(mid.total, 4);
        let quoted = s
            .query_viewport(&ViewportQuery {
                search: Some("\"x\" OR name".into()),
                ..ViewportQuery::default()
            })
            .unwrap();
        assert_eq!(quoted.total, 0);
        // Two characters: LIKE fallback.
        let short = s
            .query_viewport(&ViewportQuery {
                search: Some("df".into()),
                ..ViewportQuery::default()
            })
            .unwrap();
        assert!(!short.search_indexed);
        assert_eq!(short.total, 20);

        // New rows make the index stale until rebuilt.
        s.insert_fs_entries(&[file_at(99, Some(1), "holiday-new.jpg", 1 << 30, mar)])
            .unwrap();
        assert!(!s.search_index_ready());
        assert_eq!(s.query_viewport(&q).unwrap().total, 11);
        s.ensure_query_indexes().unwrap();
        assert_eq!(s.query_viewport(&q).unwrap().total, 11);

        // Scopes, filters, sorting and paging.
        let deleted = s
            .query_viewport(&ViewportQuery {
                scope: ViewScope::Deleted,
                categories: vec![EntryCategory::Photo],
                sort: ViewSortKey::Name,
                descending: true,
                limit: 3,
                offset: 1,
                ..ViewportQuery::default()
            })
            .unwrap();
        assert_eq!(deleted.total, 5);
        let names: Vec<&str> = deleted.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["Holiday-18.jpg", "Holiday-12.jpg", "Holiday-06.jpg"]
        );
        let folder = s
            .query_viewport(&ViewportQuery {
                scope: ViewScope::Folder { parent_id: None },
                ..ViewportQuery::default()
            })
            .unwrap();
        assert_eq!(folder.total, 1);
        assert_eq!(folder.entries[0].id, root_id);
        let children = s
            .query_viewport(&ViewportQuery {
                scope: ViewScope::Folder {
                    parent_id: Some(root_id),
                },
                sort: ViewSortKey::Size,
                limit: 5,
                ..ViewportQuery::default()
            })
            .unwrap();
        assert_eq!(children.total, 31);
        assert_eq!(children.entries.len(), 5);

        let counts = s.view_summary_counts().unwrap();
        assert_eq!(counts.files, 31);
        assert_eq!(counts.deleted_files, 15);
        assert_eq!(counts.folders, 1);
        assert_eq!(counts.bytes, 31 * 4096);
        let photos = counts
            .by_category
            .iter()
            .find(|c| c.category == EntryCategory::Photo)
            .unwrap();
        assert_eq!(photos.files, 11);
        let months: Vec<(&str, u64)> = counts
            .timeline
            .iter()
            .map(|b| (b.month.as_str(), b.files))
            .collect();
        assert_eq!(months, [("2024-01", 10), ("2024-03", 21)]);

        // Disk order of the content.
        let ids: Vec<i64> = children.entries.iter().map(|e| e.id).collect();
        let phys = s.first_phys_offsets(&ids).unwrap();
        assert_eq!(phys.len(), ids.len());
    }

    #[test]
    fn parents_must_be_folders_and_never_create_cycles() {
        let mut s = ScanSession::in_memory().unwrap();
        // A file that names itself as its parent has none.
        let selfish = make_fs_entry(
            5,
            Some(5),
            "loop",
            "/loop",
            EntryKind::File,
            EntrySource::Live,
        );
        let stored = s.insert_fs_entries(&[selfish]).unwrap();
        assert_eq!(stored[0].parent_id, None);
        // A file is never a parent.
        let child = make_fs_entry(
            6,
            Some(5),
            "c",
            "/loop/c",
            EntryKind::File,
            EntrySource::Live,
        );
        let stored = s.insert_fs_entries(&[child]).unwrap();
        assert_eq!(stored[0].parent_id, None);
        assert!(s.resolve_parents_returning().unwrap().is_empty());

        // Folders A (fs 20) and B (fs 21) claim each other as parent: only one link
        // is made, so the tree stays acyclic.
        let a = make_fs_entry(
            20,
            Some(21),
            "A",
            "/A",
            EntryKind::Directory,
            EntrySource::DeletedOrphan,
        );
        let b = make_fs_entry(
            21,
            Some(20),
            "B",
            "/B",
            EntryKind::Directory,
            EntrySource::DeletedOrphan,
        );
        s.insert_fs_entries(&[a, b]).unwrap();
        s.resolve_parents_returning().unwrap();
        let a = s.find_by_path("/A").unwrap()[0].clone();
        let b = s.find_by_path("/B").unwrap()[0].clone();
        assert!(
            !(a.parent_id == Some(b.id) && b.parent_id == Some(a.id)),
            "cycle between {a:?} and {b:?}"
        );
        assert!(a.parent_id == Some(b.id) || b.parent_id == Some(a.id));
        // The folder tree still terminates.
        s.get_folder_tree().unwrap();
    }

    #[test]
    fn orphan_versions_never_flip_flop_and_keep_located_content() {
        let mut s = ScanSession::in_memory().unwrap();
        let mut located = make_fs_entry(
            300,
            None,
            "photo.jpg",
            "/$Orphans/photo.jpg",
            EntryKind::File,
            EntrySource::DeletedOrphan,
        );
        located.fs_meta = serde_json::json!({"orphan": true, "xid": 7});
        located.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(65536),
            len: 4096,
        }];
        let mut newer_lost = located.clone();
        newer_lost.extents.clear();
        newer_lost.fs_meta = serde_json::json!({"orphan": true, "xid": 9, "content_lost": true});
        newer_lost.name = "#300".into();
        newer_lost.path = "/$Orphans/#300".into();

        s.insert_fs_entries(&[located.clone()]).unwrap();
        // The newer transaction wins, but keeps the located content and real name.
        let up = s.insert_fs_entries_detailed(&[newer_lost.clone()]).unwrap();
        assert_eq!(up.entries.len(), 1);
        let id = up.entries[0].id;
        assert_eq!(up.entries[0].name, "photo.jpg");
        let loc = s.content_location(id).unwrap();
        assert_eq!(loc.first_phys(), Some(65536));
        // Re-offering either version changes nothing (no ping-pong).
        assert!(s
            .insert_fs_entries_detailed(&[located])
            .unwrap()
            .entries
            .is_empty());
        assert!(s
            .insert_fs_entries_detailed(&[newer_lost])
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn stats_are_computed_in_one_pass() {
        let mut s = ScanSession::in_memory().unwrap();
        let root = make_fs_entry(
            1,
            None,
            "Vol",
            "/Vol",
            EntryKind::Directory,
            EntrySource::Live,
        );
        let mut gone = file_at(3, Some(1), "b.txt", 8192, 0);
        gone.deleted = true;
        gone.source = EntrySource::DeletedFast;
        s.insert_fs_entries(&[root, file_at(2, Some(1), "a.jpg", 4096, 0), gone])
            .unwrap();
        let st = s.get_stats().unwrap();
        assert_eq!(st.total_entries, 3);
        assert_eq!(st.folders, 1);
        assert_eq!(st.files, 2);
        assert_eq!(st.deleted_files, 1);
        assert_eq!(st.total_bytes, 8192);
        assert_eq!(st.deleted_bytes, 4096);
        assert_eq!(st.carved_files, 0);
        assert_eq!(st.by_source.get("live"), Some(&2));
        assert_eq!(st.by_category.values().sum::<u64>(), 2);
        assert_eq!(st.by_health.values().sum::<u64>(), 2);
    }
}
