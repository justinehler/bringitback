//! Hooks for the crate's own integration and property tests (`tests/prop_*.rs`).
//!
//! Not a stable API: these reach scan-time session writers that only the scanner
//! calls, so tests can build sessions from generated entries without a filesystem
//! image. Hidden from the documentation; nothing outside this repository should use it.

use bib_carver::CarvedFile;
use bib_fs::FsEntry;

use crate::error::Result;
use crate::session::{ScanMeta, ScanSession, SessionEntry};

/// What one [`insert_fs_entries`] batch did.
#[derive(Debug, Default)]
pub struct InsertOutcome {
    /// Newly inserted rows plus `deleted_orphan` rows upgraded in place.
    pub entries: Vec<SessionEntry>,
    /// Brand-new rows.
    pub inserted: u64,
    /// Brand-new deleted rows.
    pub inserted_deleted: u64,
    /// A folder or an unresolved parent was touched.
    pub needs_parent_resolve: bool,
}

/// Stores a batch of filesystem entries as a metadata pass does.
pub fn insert_fs_entries(session: &mut ScanSession, entries: &[FsEntry]) -> Result<InsertOutcome> {
    let o = session.insert_fs_entries_detailed(entries)?;
    Ok(InsertOutcome {
        entries: o.entries,
        inserted: o.inserted,
        inserted_deleted: o.inserted_deleted,
        needs_parent_resolve: o.needs_parent_resolve,
    })
}

/// Links entries whose parent folder arrived after them; returns the re-parented rows.
pub fn resolve_parents(session: &mut ScanSession) -> Result<Vec<SessionEntry>> {
    session.resolve_parents_returning()
}

/// `true` when `incoming` would replace a stored `deleted_orphan` row equal to
/// `existing` (the orphan upgrade order; any other tier always wins).
pub fn orphan_upgrade_wins(existing: &FsEntry, incoming: &FsEntry) -> bool {
    crate::session::orphan_upgrade_wins(existing, incoming)
}

/// Stores carved hits (`(hit, bytes overlapping known extents)`) under `/$Carved`.
pub fn insert_carved(
    session: &mut ScanSession,
    hits: &[(CarvedFile, u64)],
) -> Result<Vec<SessionEntry>> {
    session.insert_carved(hits)
}

/// Records the scan's metadata (source, target, status).
pub fn put_scan_meta(session: &mut ScanSession, meta: &ScanMeta) -> Result<()> {
    session.put_scan_meta(meta)
}
