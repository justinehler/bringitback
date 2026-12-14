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

// ------------------------------------------------------------------ viewport oracle

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use bib_fs::{EntryKind, EntrySource};

use crate::session::{
    HealthState, SessionFilter, ViewDateBasis, ViewGroupCount, ViewScope, ViewSortKey, ViewportKey,
    ViewportQuery, ViewportTimeline, DEFAULT_PAGE, MAX_ID_PAGE, MAX_PAGE, SYSTEM_FILE_NAMES,
    SYSTEM_FOLDER_NAMES, VIEW_TIME_MAX, VIEW_TIME_MIN,
};
use crate::verify::ContentStatus;

/// One entry as the oracle sees it.
#[derive(Debug, Clone)]
struct OracleRow {
    e: SessionEntry,
    /// `fs_meta.dtime` (seconds) when it is a positive integer.
    dtime: Option<i64>,
    status: Option<ContentStatus>,
    duplicate: bool,
}

/// A brute-force model of [`ScanSession::query_viewport`] and its siblings over every
/// entry of a session held in memory: what the desktop listing computes when it holds
/// every entry, written independently of the SQL so tests can compare the two.
#[derive(Debug)]
pub struct ViewportOracle {
    rows: Vec<OracleRow>,
    by_id: HashMap<i64, usize>,
    /// Folder id -> sub-folder ids.
    subdirs: HashMap<i64, Vec<i64>>,
    /// System folders and every folder below them.
    system: HashSet<i64>,
}

fn nocase(s: &str) -> Vec<u8> {
    s.to_ascii_lowercase().into_bytes()
}

fn health_rank(h: HealthState) -> u8 {
    match h {
        HealthState::Intact => 0,
        HealthState::Partial => 1,
        HealthState::Unknown => 2,
        HealthState::Overwritten => 3,
    }
}

fn source_rank(e: &SessionEntry) -> u8 {
    match e.source {
        EntrySource::Live => 0,
        EntrySource::DeletedFast | EntrySource::DeletedJournal => 1,
        EntrySource::DeletedCheckpoint => 2,
        EntrySource::DeletedSnapshot => 3,
        EntrySource::DeletedOrphan => 4,
        EntrySource::RawCarved => {
            if e.carved.is_some() {
                5
            } else {
                4
            }
        }
    }
}

fn norm_exts(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

impl ViewportOracle {
    /// Loads every entry of `session` with its deletion time, content check and
    /// duplicate link.
    pub fn load(session: &ScanSession) -> Result<Self> {
        let mut entries = Vec::new();
        loop {
            let page = session.query_entries(&SessionFilter {
                offset: entries.len() as u64,
                limit: MAX_PAGE,
                ..SessionFilter::default()
            })?;
            let done = page.entries.is_empty() || entries.len() as u64 + MAX_PAGE >= page.total;
            entries.extend(page.entries);
            if done {
                break;
            }
        }
        let ids: Vec<i64> = entries.iter().map(|e| e.id).collect();
        let mut rows = Vec::with_capacity(ids.len());
        for (e, d) in session.entries_by_ids(&ids)? {
            rows.push(OracleRow {
                dtime: d
                    .fs_meta
                    .get("dtime")
                    .and_then(serde_json::Value::as_i64)
                    .filter(|t| *t > 0),
                status: d.content_status,
                duplicate: d.duplicate_of.is_some(),
                e,
            });
        }
        let by_id: HashMap<i64, usize> =
            rows.iter().enumerate().map(|(i, r)| (r.e.id, i)).collect();
        let mut subdirs: HashMap<i64, Vec<i64>> = HashMap::new();
        for r in rows.iter().filter(|r| r.e.kind == EntryKind::Directory) {
            if let Some(p) = r.e.parent_id {
                subdirs.entry(p).or_default().push(r.e.id);
            }
        }
        let mut system = HashSet::new();
        let mut stack: Vec<i64> = rows
            .iter()
            .filter(|r| {
                r.e.kind == EntryKind::Directory
                    && SYSTEM_FOLDER_NAMES.contains(&r.e.name.to_ascii_lowercase().as_str())
            })
            .map(|r| r.e.id)
            .collect();
        while let Some(id) = stack.pop() {
            if system.insert(id) {
                stack.extend(subdirs.get(&id).into_iter().flatten().copied());
            }
        }
        Ok(Self {
            rows,
            by_id,
            subdirs,
            system,
        })
    }

    fn effective_health(r: &OracleRow) -> HealthState {
        if r.status == Some(ContentStatus::ZeroedTrim) {
            return HealthState::Overwritten;
        }
        match HealthState::of(&r.e.health) {
            HealthState::Unknown if !r.e.deleted => HealthState::Intact,
            h => h,
        }
    }

    fn time(r: &OracleRow, basis: ViewDateBasis) -> Option<i64> {
        match (basis, r.dtime) {
            (ViewDateBasis::Deleted, Some(t)) if r.e.deleted => Some(t.saturating_mul(1000)),
            _ => r.e.modified,
        }
    }

    fn usable(t: Option<i64>) -> Option<i64> {
        t.filter(|&t| t != 0 && (VIEW_TIME_MIN..=VIEW_TIME_MAX).contains(&t))
    }

    fn is_system_file(&self, r: &OracleRow) -> bool {
        if r.e.carved.is_some() {
            return false;
        }
        let name = r.e.name.to_ascii_lowercase();
        SYSTEM_FILE_NAMES.contains(&name.as_str())
            || name.starts_with("._")
            || r.e.parent_id.is_some_and(|p| self.system.contains(&p))
    }

    /// `true` when any file filter of `q` is set.
    fn filtered(q: &ViewportQuery) -> bool {
        q.search.as_deref().is_some_and(|t| !t.trim().is_empty())
            || !q.categories.is_empty()
            || !norm_exts(&q.exclude_text_extensions).is_empty()
            || !norm_exts(&q.only_text_extensions).is_empty()
            || !q.health.is_empty()
            || !q.sources.is_empty()
            || q.min_size.is_some()
            || q.max_size.is_some()
            || q.date_from.is_some()
            || q.date_to.is_some()
            || !norm_exts(&q.extensions).is_empty()
            || q.only_verified
            || q.only_deleted
            || q.only_ids.is_some()
            || (q.hide_system && q.scope != ViewScope::Folders)
    }

    /// The file filters of `q`.
    fn matches(&self, r: &OracleRow, q: &ViewportQuery) -> bool {
        let e = &r.e;
        if let Some(t) = q.search.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            let hay = if t.contains('/') { &e.path } else { &e.name };
            if !hay.to_ascii_lowercase().contains(&t.to_ascii_lowercase()) {
                return false;
            }
        }
        if !q.categories.is_empty() && !q.categories.contains(&e.category) {
            return false;
        }
        let ext = e.extension.clone().unwrap_or_default();
        let is_text = e.category == crate::category::EntryCategory::Text;
        if is_text && norm_exts(&q.exclude_text_extensions).contains(&ext) {
            return false;
        }
        let only_text = norm_exts(&q.only_text_extensions);
        if is_text && !only_text.is_empty() && !only_text.contains(&ext) {
            return false;
        }
        if !q.health.is_empty() && !q.health.contains(&Self::effective_health(r)) {
            return false;
        }
        if !q.sources.is_empty() && !q.sources.contains(&e.source) {
            return false;
        }
        if q.min_size.is_some_and(|m| e.size < m) || q.max_size.is_some_and(|m| e.size > m) {
            return false;
        }
        if q.date_from.is_some() || q.date_to.is_some() {
            let Some(t) = Self::usable(Self::time(r, q.date_basis)) else {
                return false;
            };
            if q.date_from.is_some_and(|f| t < f) || q.date_to.is_some_and(|to| t > to) {
                return false;
            }
        }
        let exts = norm_exts(&q.extensions);
        if !exts.is_empty() && !exts.contains(&ext) {
            return false;
        }
        if q.only_verified && r.status != Some(ContentStatus::Verified) {
            return false;
        }
        if q.only_deleted && !e.deleted {
            return false;
        }
        if q.only_ids.as_ref().is_some_and(|ids| !ids.contains(&e.id)) {
            return false;
        }
        !(q.hide_system && self.is_system_file(r))
    }

    fn hidden(r: &OracleRow, q: &ViewportQuery) -> bool {
        q.hide_duplicates
            && (r.duplicate || r.e.carved.as_ref().is_some_and(|c| c.overlap_bytes > 0))
    }

    fn shown_file(&self, r: &OracleRow, q: &ViewportQuery) -> bool {
        self.matches(r, q) && !Self::hidden(r, q) && !q.exclude_ids.contains(&r.e.id)
    }

    /// Folders reachable from `top` (included), not entering system folders when `q`
    /// hides them.
    fn folders_below(&self, top: i64, q: &ViewportQuery) -> HashSet<i64> {
        let mut seen = HashSet::from([top]);
        let mut stack = vec![top];
        while let Some(id) = stack.pop() {
            for &c in self.subdirs.get(&id).into_iter().flatten() {
                if q.hide_system && self.system.contains(&c) {
                    continue;
                }
                if seen.insert(c) {
                    stack.push(c);
                }
            }
        }
        seen
    }

    fn in_scope(&self, r: &OracleRow, q: &ViewportQuery, tree: &HashSet<i64>) -> bool {
        let e = &r.e;
        let dir = e.kind == EntryKind::Directory;
        match q.scope {
            ViewScope::All => !dir && self.shown_file(r, q),
            ViewScope::Deleted => !dir && e.deleted && self.shown_file(r, q),
            ViewScope::Carved => e.carved.is_some() && self.shown_file(r, q),
            ViewScope::Folders => dir,
            ViewScope::Subtree { .. } => {
                !dir && e.parent_id.is_some_and(|p| tree.contains(&p)) && self.shown_file(r, q)
            }
            ViewScope::Folder { parent_id } => {
                if e.parent_id != parent_id {
                    return false;
                }
                if !dir {
                    return self.shown_file(r, q);
                }
                if q.hide_system && self.system.contains(&e.id) {
                    return false;
                }
                if !Self::filtered(q) {
                    return true;
                }
                let below = self.folders_below(e.id, q);
                self.rows.iter().any(|f| {
                    f.e.kind != EntryKind::Directory
                        && f.e.parent_id.is_some_and(|p| below.contains(&p))
                        && self.matches(f, q)
                        && !Self::hidden(f, q)
                })
            }
        }
    }

    fn order(&self, a: &OracleRow, b: &OracleRow, q: &ViewportQuery) -> Ordering {
        let dir = |o: Ordering| if q.descending { o.reverse() } else { o };
        let by_name = || dir(nocase(&a.e.name).cmp(&nocase(&b.e.name)));
        let (ad, bd) = (
            a.e.kind == EntryKind::Directory,
            b.e.kind == EntryKind::Directory,
        );
        let key = || match q.sort {
            ViewSortKey::Name => Ordering::Equal,
            ViewSortKey::Size => dir(a.e.size.cmp(&b.e.size)),
            ViewSortKey::Modified => dir(a.e.modified.unwrap_or(0).cmp(&b.e.modified.unwrap_or(0))),
            ViewSortKey::Health => {
                dir(health_rank(Self::effective_health(a))
                    .cmp(&health_rank(Self::effective_health(b))))
            }
            ViewSortKey::Category => dir(a.e.category.as_str().cmp(b.e.category.as_str())),
            ViewSortKey::Source => dir(source_rank(&a.e).cmp(&source_rank(&b.e))),
        };
        if matches!(q.scope, ViewScope::Folder { .. }) {
            let first = bd.cmp(&ad);
            if first != Ordering::Equal {
                return first;
            }
            if ad && q.sort != ViewSortKey::Name {
                return nocase(&a.e.name)
                    .cmp(&nocase(&b.e.name))
                    .then(a.e.id.cmp(&b.e.id));
            }
        }
        key().then_with(by_name).then(a.e.id.cmp(&b.e.id))
    }

    fn sorted(&self, q: &ViewportQuery) -> Vec<&OracleRow> {
        let tree = match q.scope {
            ViewScope::Subtree { root_id } => self.folders_below(root_id, q),
            _ => HashSet::new(),
        };
        let mut out: Vec<&OracleRow> = self
            .rows
            .iter()
            .filter(|r| self.in_scope(r, q, &tree))
            .collect();
        out.sort_by(|a, b| self.order(a, b, q));
        out
    }

    /// Session ids of every row of `q` in order (offset and limit ignored).
    pub fn ids(&self, q: &ViewportQuery) -> Vec<i64> {
        self.sorted(q).into_iter().map(|r| r.e.id).collect()
    }

    /// `(total, folders, page ids)` as [`ScanSession::query_viewport`] must return.
    pub fn page(&self, q: &ViewportQuery) -> (u64, u64, Vec<i64>) {
        let all = self.sorted(q);
        let folders = all
            .iter()
            .filter(|r| r.e.kind == EntryKind::Directory)
            .count() as u64;
        let limit = match q.limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        };
        let page = all
            .iter()
            .skip(usize::try_from(q.offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|r| r.e.id)
            .collect();
        (all.len() as u64, folders, page)
    }

    /// What [`ScanSession::query_viewport_keys`] must return.
    pub fn keys(&self, q: &ViewportQuery, offset: u64, limit: u64) -> Vec<ViewportKey> {
        let limit = if limit == 0 {
            MAX_ID_PAGE
        } else {
            limit.min(MAX_ID_PAGE)
        };
        self.sorted(q)
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|r| ViewportKey {
                id: r.e.id,
                parent_id: r.e.parent_id,
                name: r.e.name.clone(),
                is_dir: r.e.kind == EntryKind::Directory,
                size: r.e.size,
                health: Self::effective_health(r),
            })
            .collect()
    }

    fn groups<K: Ord + Clone>(
        &self,
        q: &ViewportQuery,
        key: impl Fn(&SessionEntry) -> K,
    ) -> Vec<ViewGroupCount<K>> {
        let mut map: std::collections::BTreeMap<K, (u64, u64)> = std::collections::BTreeMap::new();
        for r in self.sorted(q) {
            if r.e.kind == EntryKind::Directory {
                continue;
            }
            let t = map.entry(key(&r.e)).or_default();
            t.0 += 1;
            t.1 += r.e.size;
        }
        map.into_iter()
            .map(|(key, (files, bytes))| ViewGroupCount { key, files, bytes })
            .collect()
    }

    /// What [`ScanSession::viewport_parent_counts`] must return.
    pub fn parent_counts(&self, q: &ViewportQuery) -> Vec<ViewGroupCount<Option<i64>>> {
        self.groups(q, |e| e.parent_id)
    }

    /// What [`ScanSession::viewport_extension_counts`] must return.
    pub fn extension_counts(&self, q: &ViewportQuery) -> Vec<ViewGroupCount<Option<String>>> {
        self.groups(q, |e| e.extension.clone())
    }

    /// What [`ScanSession::viewport_timeline`] must return.
    pub fn timeline(
        &self,
        q: &ViewportQuery,
        from: i64,
        to: i64,
        edges: &[i64],
    ) -> ViewportTimeline {
        let mut out = ViewportTimeline {
            counts: vec![0; edges.len()],
            ..ViewportTimeline::default()
        };
        for r in self.sorted(q) {
            if r.e.kind == EntryKind::Directory {
                continue;
            }
            match Self::usable(Self::time(r, q.date_basis)).filter(|t| (from..=to).contains(t)) {
                None => out.undated += 1,
                Some(t) => {
                    out.dated += 1;
                    out.min = Some(out.min.map_or(t, |m| m.min(t)));
                    out.max = Some(out.max.map_or(t, |m| m.max(t)));
                    let i = edges.iter().filter(|&&e| e <= t).count().saturating_sub(1);
                    if let Some(c) = out.counts.get_mut(i) {
                        *c += 1;
                    }
                }
            }
        }
        out
    }

    /// The entry with session id `id`, if loaded.
    pub fn entry(&self, id: i64) -> Option<&SessionEntry> {
        self.by_id
            .get(&id)
            .and_then(|&i| self.rows.get(i))
            .map(|r| &r.e)
    }
}
