//! Browsable views of a scan (the merged tree and history points), their SQLite
//! reader pools and recovery contexts, and entry paging.

use super::*;

/// Concurrent SQLite WAL reader pool for a single `.bibscan` file so fast point lookups
/// (`stream_info`, `get_entry`, `get_preview`) never queue behind a bulk `get_entries_page`
/// scan, `refresh_from_db`, or `save_session` (`VACUUM INTO`), while capping active
/// connections so scroll bursts never open unbounded 64 MiB SQLite page caches.
pub(super) struct SessionPool {
    pub(super) path: PathBuf,
    pub(super) state: Mutex<SessionPoolState>,
    pub(super) cv: std::sync::Condvar,
}

pub(super) struct SessionPoolState {
    pub(super) gen: u64,
    pub(super) idle: Vec<EngineSession>,
    pub(super) active: usize,
}

impl SessionPool {
    pub(super) const MAX_IDLE: usize = 6;
    pub(super) const MAX_ACTIVE: usize = 6;

    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(SessionPoolState {
                gen: 0,
                idle: Vec::new(),
                active: 0,
            }),
            cv: std::sync::Condvar::new(),
        }
    }

    pub(super) fn with_session<T>(
        &self,
        f: impl FnOnce(&EngineSession) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let (gen, pooled) = {
            let mut g = lock(&self.state);
            while g.active >= Self::MAX_ACTIVE {
                g = self.cv.wait(g).unwrap_or_else(|p| p.into_inner());
            }
            g.active += 1;
            (g.gen, g.idle.pop())
        };
        struct ActiveGuard<'a>(&'a SessionPool);
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                let mut g = lock(&self.0.state);
                g.active = g.active.saturating_sub(1);
                self.0.cv.notify_one();
            }
        }
        let _active = ActiveGuard(self);
        let session = match pooled {
            Some(s) => s,
            None => EngineSession::open(&self.path)?,
        };
        let result = f(&session);
        {
            let mut g = lock(&self.state);
            if g.gen == gen && g.idle.len() < Self::MAX_IDLE {
                g.idle.push(session);
            }
        }
        result
    }

    pub(super) fn reset(&self) {
        let mut g = lock(&self.state);
        g.gen = g.gen.wrapping_add(1);
        g.idle.clear();
        self.cv.notify_all();
    }
}

/// One browsable tree of a scan: the main (merged) results, or one history point.
pub(super) struct View {
    pub(super) xid: Option<u64>,
    pub(super) path: PathBuf,
    /// Concurrent SQLite WAL reader pool for metadata/page queries so they never block
    /// behind slow disk preview reads or each other.
    pub(super) sessions: SessionPool,
    /// Cached volume metadata for this view so page pulls avoid repeated SQLite lookups.
    pub(super) vol: Mutex<Option<VolumeCtx>>,
    /// Already-opened unpaced `Source` seeded by `scan_pass`, avoiding redundant partition
    /// table reads on slow spinning drives when the first preview opens.
    pub(super) shared_source: Mutex<Option<Source>>,
    /// Already-mounted `(Source, Target, MountedFs)` shared between `interactive_conn` and
    /// `thumb_conn` so the filesystem is mounted at most once per session instead of twice
    /// in parallel on cold start.
    pub(super) shared_target: Mutex<Option<RecoveryTarget>>,
    /// Dedicated recovery context for high-priority interactive requests (`get_preview`,
    /// `/file/...`, `read_hex`) so they never queue behind a slow grid thumbnail read.
    pub(super) interactive_conn: Mutex<ViewConn>,
    /// Dedicated recovery context for low-priority grid thumbnail reads (`/thumb/...`).
    pub(super) thumb_conn: Mutex<ViewConn>,
}

pub(super) enum ViewConn {
    Closed,
    /// Source reopened and filesystem mounted: previews, hex and export work.
    Ctx(Box<RecoveryContext>),
    /// Source could not be opened (missing drive, nothing scanned yet...).
    Unavailable(String),
}

impl View {
    pub(super) fn new(xid: Option<u64>, path: PathBuf) -> Self {
        Self {
            xid,
            sessions: SessionPool::new(path.clone()),
            path,
            vol: Mutex::new(None),
            shared_source: Mutex::new(None),
            shared_target: Mutex::new(None),
            interactive_conn: Mutex::new(ViewConn::Closed),
            thumb_conn: Mutex::new(ViewConn::Closed),
        }
    }

    pub(super) fn seed_source(&self, source: Source) {
        *lock(&self.shared_source) = Some(source);
    }

    pub(super) fn seed_target(&self, target: RecoveryTarget) {
        let mut shared = lock(&self.shared_target);
        if shared.is_none() {
            *shared = Some(target);
        }
    }

    pub(super) fn open(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        conn: &mut ViewConn,
        want_ctx: bool,
    ) -> BridgeResult<()> {
        let retry = match conn {
            ViewConn::Closed => true,
            ViewConn::Unavailable(..) => want_ctx,
            ViewConn::Ctx(_) => false,
        };
        if !retry {
            return Ok(());
        }
        let session = EngineSession::open(&self.path)?;
        let mut shared = lock(&self.shared_target);
        if let Some(target) = shared.clone() {
            *conn = ViewConn::Ctx(Box::new(RecoveryContext::from_target(session, target)));
            return Ok(());
        }
        let seeded_source = lock(&self.shared_source).clone();
        *conn = match open_recovery_ctx_with_source(b, session, seeded_source, creds) {
            Ok(ctx) => {
                *shared = Some(ctx.share_target());
                ViewConn::Ctx(Box::new(ctx))
            }
            Err(e) => ViewConn::Unavailable(e.to_string()),
        };
        Ok(())
    }

    pub(super) fn with_session<T>(
        &self,
        _b: &Inner,
        _creds: Option<&UnlockCredentials>,
        f: impl FnOnce(&EngineSession) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        self.sessions.with_session(f)
    }

    pub(super) fn with_ctx<T>(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        f: impl FnOnce(&RecoveryContext) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        self.with_ctx_for(b, creds, false, f)
    }

    pub(super) fn with_ctx_for<T>(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        thumb: bool,
        f: impl FnOnce(&RecoveryContext) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let slot = if thumb {
            &self.thumb_conn
        } else {
            &self.interactive_conn
        };
        let mut conn = lock(slot);
        self.open(b, creds, &mut conn, true)?;
        match &*conn {
            ViewConn::Ctx(ctx) => f(ctx),
            ViewConn::Unavailable(why) => Err(BridgeError::Unsupported(format!(
                "The scanned drive can't be read right now: {why}"
            ))),
            ViewConn::Closed => Err(BridgeError::NotFound("The scan session is closed.".into())),
        }
    }

    /// Drops the connections so the next access reopens them (after an unlock).
    pub(super) fn reset(&self) {
        self.sessions.reset();
        *lock(&self.shared_target) = None;
        *lock(&self.shared_source) = None;
        *lock(&self.interactive_conn) = ViewConn::Closed;
        *lock(&self.thumb_conn) = ViewConn::Closed;
    }
}

impl Backend {
    pub(super) fn view_rows(
        &self,
        h: &ScanHandle,
        view: &View,
    ) -> BridgeResult<Vec<(SessionEntry, EntryDetails)>> {
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            let mut out = Vec::new();
            let mut after = 0i64;
            loop {
                let page = s.entries_after_summary(after, 8000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                out.extend(page);
            }
            Ok(out)
        })
    }

    pub(super) fn view_vol(&self, h: &ScanHandle, view: &View) -> VolumeCtx {
        if let Some(cached) = *lock(&view.vol) {
            return cached;
        }
        if view.xid.is_none() {
            if let Some(v) = lock(&h.live).vol {
                *lock(&view.vol) = Some(v);
                return v;
            }
        }
        let creds = h.creds();
        let fetched = view
            .with_session(&self.inner, creds.as_ref(), |s| {
                let meta = s.scan_meta()?;
                let vol = s.volume()?;
                if meta.is_none() && vol.is_none() {
                    return Ok(None);
                }
                Ok(Some(VolumeCtx {
                    fs: vol.map_or(EngineFs::Raw, |v| v.kind),
                    target_offset: meta.map_or(0, |m| m.target.offset_bytes),
                }))
            })
            .ok()
            .flatten();
        if let Some(v) = fetched {
            *lock(&view.vol) = Some(v);
            v
        } else {
            VolumeCtx {
                fs: EngineFs::Raw,
                target_offset: 0,
            }
        }
    }

    /// The deduplicated entry list of a view.
    pub(super) fn view_entries(&self, h: &ScanHandle, view: &View) -> BridgeResult<Vec<FsEntry>> {
        let rows = self.view_rows(h, view)?;
        let vol = self.view_vol(h, view);
        let inode_of: HashMap<i64, u64> = rows
            .iter()
            .filter_map(|(e, d)| {
                d.fs_meta
                    .get("inode")
                    .and_then(serde_json::Value::as_u64)
                    .map(|i| (e.id, i))
            })
            .collect();
        Ok(rows
            .iter()
            .filter(|(e, d)| !convert::is_hidden_duplicate(e, d))
            .map(|(e, d)| {
                let parent = e
                    .parent_id
                    .and_then(|p| inode_of.get(&p).copied())
                    .unwrap_or(0);
                fs_entry(e, d, vol, view.xid, parent)
            })
            .collect())
    }

    /// Every entry of the visible tree (duplicates hidden).
    pub fn get_entries(&self, session_id: &str) -> BridgeResult<Vec<FsEntry>> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        self.view_entries(&h, &view)
    }

    /// One cursor-paged slice of entries from the active view (`id > after_id`, ordered by
    /// `id ASC`). Used by the desktop UI in pull mode so streaming never floods IPC memory.
    pub fn get_entries_page(
        &self,
        session_id: &str,
        after_id: i64,
        limit: u32,
    ) -> BridgeResult<EntriesPage> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        // Clamp below `bib_engine::session::MAX_PAGE` (10_000) so `lim + 1` is never
        // clamped down to `lim`, which would falsely report `has_more = false`.
        let lim = u64::from(limit.clamp(1, 9_999));
        let creds = h.creds();
        let mut rows = view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok(s.entries_after_summary(after_id, lim.saturating_add(1))?)
        })?;
        let has_more = rows.len() as u64 > lim;
        if has_more {
            rows.truncate(usize::try_from(lim).unwrap_or(9_999));
        }
        let next_cursor = rows.last().map(|(e, _)| e.id).unwrap_or(after_id);
        let vol = self.view_vol(&h, &view);
        // Update/read parent inodes under a short lock, then build wire entries unlocked.
        let parent_inodes: Vec<u64> = {
            let mut live = lock(&h.live);
            let mut out = Vec::with_capacity(rows.len());
            for (e, d) in &rows {
                if let Some(inode) = d.fs_meta.get("inode").and_then(serde_json::Value::as_u64) {
                    live.inode_of.insert(e.id, inode);
                }
                let parent = e
                    .parent_id
                    .and_then(|p| live.inode_of.get(&p).copied())
                    .unwrap_or(0);
                out.push(parent);
            }
            out
        };
        let mut entries = Vec::with_capacity(rows.len());
        for ((e, d), parent) in rows.iter().zip(parent_inodes) {
            if convert::is_hidden_duplicate(e, d) {
                continue;
            }
            entries.push(fs_entry(e, d, vol, view.xid, parent));
        }
        Ok(EntriesPage {
            entries,
            next_cursor,
            has_more,
        })
    }

    /// The engine query of `req` on `view` (wire ids of another view never match).
    fn engine_viewport_query(
        h: &ScanHandle,
        view: &View,
        req: &ViewportRequest,
    ) -> BridgeResult<bib_engine::ViewportQuery> {
        use bib_engine::{EntryCategory, HealthState, ViewDateBasis, ViewScope, ViewSortKey};
        use bib_fs::EntrySource;
        let local = |wire: &str| match parse_entry_id(wire) {
            Some((xid, id)) if xid == view.xid => Some(id),
            _ => None,
        };
        let scope = match &req.scope {
            ViewportScope::All => ViewScope::All,
            ViewportScope::Deleted => ViewScope::Deleted,
            ViewportScope::Carved => ViewScope::Carved,
            ViewportScope::Folders => ViewScope::Folders,
            ViewportScope::Folder { parent_id: None } => ViewScope::Folder { parent_id: None },
            ViewportScope::Folder { parent_id: Some(p) } => ViewScope::Folder {
                parent_id: Some(
                    local(p).ok_or_else(|| BridgeError::InvalidInput("Unknown folder.".into()))?,
                ),
            },
            ViewportScope::Subtree { root_id } => ViewScope::Subtree {
                root_id: local(root_id)
                    .ok_or_else(|| BridgeError::InvalidInput("Unknown folder.".into()))?,
            },
        };
        let mut categories: Vec<EntryCategory> = req
            .categories
            .iter()
            .map(|c| convert::engine_category(*c))
            .collect();
        categories.sort_by_key(|c| c.as_str());
        categories.dedup();
        // `text` and `code` are both stored as text, told apart by extension.
        let text = req.categories.contains(&FileCategory::Text);
        let code = req.categories.contains(&FileCategory::Code);
        let code_exts = || {
            convert::CODE_EXTENSIONS
                .iter()
                .map(|x| (*x).to_string())
                .collect::<Vec<_>>()
        };
        let health = req
            .health
            .iter()
            .map(|h| match h {
                RecoveryHealth::Intact => HealthState::Intact,
                RecoveryHealth::Partial => HealthState::Partial,
                RecoveryHealth::Overwritten => HealthState::Overwritten,
                RecoveryHealth::Unknown => HealthState::Unknown,
            })
            .collect();
        let mut sources: Vec<EntrySource> = Vec::new();
        for tier in &req.sources {
            sources.extend_from_slice(match tier {
                SourceTier::Live => &[EntrySource::Live][..],
                SourceTier::DeletedRecord => {
                    &[EntrySource::DeletedFast, EntrySource::DeletedJournal][..]
                }
                SourceTier::Checkpoint => &[EntrySource::DeletedCheckpoint][..],
                SourceTier::Snapshot => &[EntrySource::DeletedSnapshot][..],
                SourceTier::Orphan => &[EntrySource::DeletedOrphan][..],
                SourceTier::Carved => &[EntrySource::RawCarved][..],
            });
        }
        let mut exclude_ids = if req.fold_duplicates && view.xid.is_none() {
            lock(&h.folded_duplicates).as_ref().clone()
        } else {
            Vec::new()
        };
        if !req.exclude_ids.is_empty() {
            exclude_ids.extend(req.exclude_ids.iter().filter_map(|i| local(i)));
            exclude_ids.sort_unstable();
            exclude_ids.dedup();
        }
        Ok(bib_engine::ViewportQuery {
            scope,
            search: req.search.clone().filter(|s| !s.trim().is_empty()),
            categories,
            exclude_text_extensions: if text && !code {
                code_exts()
            } else {
                Vec::new()
            },
            only_text_extensions: if code && !text {
                code_exts()
            } else {
                Vec::new()
            },
            health,
            sources,
            min_size: req.min_size,
            max_size: req.max_size,
            date_basis: match req.date_basis {
                ViewportDateBasis::Modified => ViewDateBasis::Modified,
                ViewportDateBasis::Deleted => ViewDateBasis::Deleted,
            },
            date_from: req.date_from,
            date_to: req.date_to,
            extensions: req.extensions.clone(),
            hide_system: req.hide_system,
            only_verified: req.only_verified,
            only_deleted: req.only_deleted,
            only_ids: req
                .only_ids
                .as_ref()
                .map(|ids| ids.iter().filter_map(|i| local(i)).collect()),
            exclude_ids,
            hide_duplicates: req.hide_duplicates,
            sort: match req.sort {
                ViewportSort::Name => ViewSortKey::Name,
                ViewportSort::Size => ViewSortKey::Size,
                ViewportSort::Modified => ViewSortKey::Modified,
                ViewportSort::Health => ViewSortKey::Health,
                ViewportSort::Category => ViewSortKey::Category,
                ViewportSort::Source => ViewSortKey::Source,
            },
            descending: req.descending,
            offset: req.offset,
            limit: req.limit,
            skip_count: req.skip_count,
            after_id: req.after_id.as_deref().and_then(local),
        })
    }

    /// One page of the active view, filtered and sorted by the session database, for
    /// lists too large to hold in the webview.
    pub fn query_viewport(
        &self,
        session_id: &str,
        req: ViewportRequest,
    ) -> BridgeResult<ViewportResult> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let q = Self::engine_viewport_query(&h, &view, &req)?;
        let creds = h.creds();
        let (page, details) = view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok(s.query_viewport_with_details(&q)?)
        })?;
        let vol = self.view_vol(&h, &view);
        // Update/resolve parent inodes under a brief lock, then construct up to 10,000
        // wire `FsEntry` structs outside `h.live` so progress updates and other views
        // never stall behind serialization/allocation work.
        let parent_inodes: Vec<u64> = {
            let mut live = lock(&h.live);
            for (e, d) in page.entries.iter().zip(&details) {
                if let Some(i) = d.fs_meta.get("inode").and_then(serde_json::Value::as_u64) {
                    live.inode_of.insert(e.id, i);
                }
            }
            page.entries
                .iter()
                .map(|e| {
                    e.parent_id
                        .and_then(|p| live.inode_of.get(&p).copied())
                        .unwrap_or(0)
                })
                .collect()
        };
        let mut entries = Vec::with_capacity(page.entries.len());
        for ((e, d), parent) in page.entries.iter().zip(&details).zip(parent_inodes) {
            entries.push(fs_entry(e, d, vol, view.xid, parent));
        }
        Ok(ViewportResult {
            total: page.total,
            folder_total: page.folder_total,
            offset: page.offset,
            limit: page.limit,
            entries,
            search_indexed: page.search_indexed,
        })
    }

    /// The rows of a viewport query from `req.offset` on (at most 100,000; `limit` 0
    /// means as many), as columns, for selecting whole views and ranges.
    pub fn query_viewport_ids(
        &self,
        session_id: &str,
        req: ViewportRequest,
    ) -> BridgeResult<ViewportIdsResult> {
        use bib_engine::HealthState;
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let q = Self::engine_viewport_query(&h, &view, &req)?;
        let creds = h.creds();
        let (total, keys) = view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok((
                s.count_viewport(&q)?,
                s.query_viewport_keys(&q, req.offset, req.limit)?,
            ))
        })?;
        let mut out = ViewportIdsResult {
            total,
            offset: req.offset,
            ..ViewportIdsResult::default()
        };
        for k in keys {
            out.ids.push(convert::entry_wire_id(view.xid, k.id));
            out.parent_ids
                .push(k.parent_id.map(|p| convert::entry_wire_id(view.xid, p)));
            out.names.push(k.name);
            out.kinds.push(if k.is_dir {
                crate::models::EntryKind::Folder
            } else {
                crate::models::EntryKind::File
            });
            out.sizes.push(k.size);
            out.health.push(match k.health {
                HealthState::Intact => RecoveryHealth::Intact,
                HealthState::Partial => RecoveryHealth::Partial,
                HealthState::Overwritten => RecoveryHealth::Overwritten,
                HealthState::Unknown => RecoveryHealth::Unknown,
            });
        }
        Ok(out)
    }

    /// Files and bytes of a viewport query per parent folder or per extension.
    pub fn query_viewport_groups(
        &self,
        session_id: &str,
        req: ViewportRequest,
        by: ViewportGroupBy,
    ) -> BridgeResult<Vec<ViewportGroup>> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let q = Self::engine_viewport_query(&h, &view, &req)?;
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok(match by {
                ViewportGroupBy::Parent => s
                    .viewport_parent_counts(&q)?
                    .into_iter()
                    .map(|g| ViewportGroup {
                        key: g.key.map(|p| convert::entry_wire_id(view.xid, p)),
                        files: g.files,
                        bytes: g.bytes,
                    })
                    .collect(),
                ViewportGroupBy::Extension => s
                    .viewport_extension_counts(&q)?
                    .into_iter()
                    .map(|g| ViewportGroup {
                        key: g.key,
                        files: g.files,
                        bytes: g.bytes,
                    })
                    .collect(),
            })
        })
    }

    /// A date histogram of the files of a viewport query.
    pub fn query_viewport_timeline(
        &self,
        session_id: &str,
        req: ViewportTimelineRequest,
    ) -> BridgeResult<ViewportTimelineResult> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let q = Self::engine_viewport_query(&h, &view, &req.query)?;
        let creds = h.creds();
        let t = view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok(s.viewport_timeline(&q, req.valid_from_ms, req.valid_to_ms, &req.edges)?)
        })?;
        Ok(ViewportTimelineResult {
            dated: t.dated,
            undated: t.undated,
            min_ms: t.min,
            max_ms: t.max,
            counts: t.counts,
        })
    }

    /// Counts of the active view by category, health and month, from the session
    /// database without loading the entries.
    pub fn get_view_summary(&self, session_id: &str) -> BridgeResult<ViewSummary> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let (c, sb) = view.with_session(&self.inner, h.creds().as_ref(), |s| {
            Ok((s.view_summary_counts()?, s.sidebar_counts(true)?))
        })?;
        Ok(ViewSummary {
            files: c.files,
            bytes: c.bytes,
            deleted_files: c.deleted_files,
            deleted_bytes: c.deleted_bytes,
            carved_files: c.carved_files,
            carved_bytes: c.carved_bytes,
            folders: c.folders,
            by_category: c
                .by_category
                .iter()
                .map(|x| ViewCategorySummary {
                    category: convert::ui_category(x.category),
                    files: x.files,
                    deleted_files: x.deleted_files,
                    bytes: x.bytes,
                })
                .collect(),
            by_health: c.by_health.into_iter().collect(),
            timeline: c
                .timeline
                .into_iter()
                .map(|b| ViewMonthSummary {
                    month: b.month,
                    files: b.files,
                    deleted_files: b.deleted_files,
                    bytes: b.bytes,
                })
                .collect(),
            sidebar: Some(ViewSidebarSummary {
                all: sb.all,
                deleted: sb.deleted,
                by_category: ViewSidebarCategoryCounts {
                    photo: sb.photo,
                    video: sb.video,
                    document: sb.document,
                    audio: sb.audio,
                    archive: sb.archive,
                },
                carved: sb.carved,
                carved_by: ViewSidebarCategoryCounts {
                    photo: sb.carved_photo,
                    video: sb.carved_video,
                    document: sb.carved_document,
                    audio: sb.carved_audio,
                    archive: sb.carved_archive,
                },
                checkpoints: sb.checkpoints,
                lost: sb.lost,
            }),
        })
    }

    /// Switches the visible tree to the state of history point `xid` (a checkpoint,
    /// snapshot, journal transaction or generation), scanning it on first use; `None`
    /// returns to the merged latest view.
    pub fn set_checkpoint(
        &self,
        session_id: &str,
        xid: Option<u64>,
    ) -> BridgeResult<crate::models::ScanSession> {
        let h = self.handle(session_id)?;
        let Some(x) = xid else {
            *lock(&h.active) = None;
            let entries = if self.inner.pull_mode {
                Vec::new()
            } else {
                self.view_entries(&h, &h.main)?
            };
            self.inner.sink.scan_event(
                &h.id,
                &ScanEvent::Reset {
                    session_id: h.id.clone(),
                    entries,
                },
            );
            return Ok(h.snapshot());
        };
        if lock(&h.live).state == ScanState::Running {
            return Err(BridgeError::Busy(
                "Wait for the scan to finish (or pause it) before opening a checkpoint.".into(),
            ));
        }
        let view = self.history_view(&h, x)?;
        if h.closed.load(Ordering::Acquire) {
            return Err(BridgeError::NotFound("This scan was closed.".into()));
        }
        *lock(&h.active) = Some(x);
        let entries = if self.inner.pull_mode {
            Vec::new()
        } else {
            self.view_entries(&h, &view)?
        };
        self.inner.sink.scan_event(
            &h.id,
            &ScanEvent::Reset {
                session_id: h.id.clone(),
                entries,
            },
        );
        Ok(h.snapshot())
    }

    /// The view of history point `xid`, scanned on first use. Requests for the same
    /// point wait for one scan instead of each scanning it.
    pub(super) fn history_view(&self, h: &Arc<ScanHandle>, xid: u64) -> BridgeResult<Arc<View>> {
        if let Some(v) = lock(&h.views).get(&xid).cloned() {
            return Ok(v);
        }
        let gate = Arc::clone(lock(&h.history_scans).entry(xid).or_default());
        let _one = lock(&gate);
        if let Some(v) = lock(&h.views).get(&xid).cloned() {
            return Ok(v);
        }
        let path = self
            .inner
            .work_dir
            .join(format!("{}-x{xid}-{}.bibscan", h.id, now_ms()));
        let res = self.scan_history_point(h, xid, &path);
        if res.is_err() || h.closed.load(Ordering::Acquire) {
            // A failed, stopped or orphaned history scan leaves no file behind.
            remove_session_files(&path);
        }
        res
    }

    fn scan_history_point(
        &self,
        h: &Arc<ScanHandle>,
        xid: u64,
        path: &Path,
    ) -> BridgeResult<Arc<View>> {
        let point = lock(&h.live)
            .history
            .iter()
            .find(|p| p.sequence == xid)
            .cloned()
            .ok_or_else(|| BridgeError::NotFound(format!("This scan has no checkpoint {xid}.")))?;
        let main_session = EngineSession::open(&h.main.path)?;
        let (_, source) = open_session_source(&self.inner, &main_session, Some(&h.source_path()))?;
        drop(main_session);
        let mut session = EngineSession::create(path)?;
        let config = ScanConfig {
            target: h.target,
            mode: bib_engine::ScanMode::FastOnly,
            credentials: h.creds(),
            history_id: Some(point.id.clone()),
            stop_flag: Arc::clone(&h.history_stop),
            carve_text: false,
            ..ScanConfig::default()
        };
        let summary = Scanner::new(self.inner.registry.clone()).run(
            &source,
            &config,
            &mut session,
            &mut |_| {},
        )?;
        drop(session);
        if h.history_stop.load(Ordering::Acquire) || summary.status == ScanStatus::Cancelled {
            return Err(BridgeError::Engine(
                "Opening this checkpoint was stopped.".into(),
            ));
        }
        let view = Arc::new(View::new(Some(xid), path.to_path_buf()));
        // Files visible at this point that the merged view doesn't show as live, streamed
        // in pages to avoid doubling memory on large drives.
        let creds = h.creds();
        let mut live_paths: HashSet<String> = HashSet::new();
        h.main.with_session(&self.inner, creds.as_ref(), |s| {
            let mut after = 0i64;
            loop {
                let page = s.entries_after_summary(after, 8000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                for (e, _) in page {
                    if !e.deleted {
                        live_paths.insert(e.path);
                    }
                }
            }
            Ok(())
        })?;
        let mut recoverable = 0u64;
        view.with_session(&self.inner, creds.as_ref(), |s| {
            let mut after = 0i64;
            loop {
                let page = s.entries_after_summary(after, 8000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                for (e, _) in &page {
                    if e.kind != EntryKind::Directory && !live_paths.contains(&e.path) {
                        recoverable += 1;
                    }
                }
            }
            Ok(())
        })?;
        lock(&h.live).view_recoverable.insert(xid, recoverable);
        lock(&h.views).insert(xid, Arc::clone(&view));
        Ok(view)
    }
}

/// Deletes a session database and its SQLite sidecar files (best effort: a file still
/// open elsewhere on Windows stays until the next cleanup).
pub(super) fn remove_session_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    for ext in ["-wal", "-shm", "-journal"] {
        let mut side = path.as_os_str().to_owned();
        side.push(ext);
        let _ = std::fs::remove_file(PathBuf::from(side));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_testgen::{BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};

    #[test]
    fn viewport_request_exclude_ids_deserializes_camel_case_and_filters_rows() {
        let parsed: ViewportRequest = serde_json::from_value(serde_json::json!({
            "scope": { "kind": "all" },
            "sort": "name",
            "excludeIds": ["10", "20"]
        }))
        .unwrap();
        assert_eq!(parsed.exclude_ids, vec!["10", "20"]);

        let dir = tempfile::tempdir().unwrap();
        let mut cb = ContainerBuilder::new(BuilderOptions {
            block_count: 512,
            ..Default::default()
        });
        let mut v = VolumeBuilder::new(&mut cb, "ExclVol", true);
        v.add_file(&mut cb, "keep.jpg", b"keep-bytes", Layout::Contiguous);
        v.add_file(&mut cb, "dup.jpg", b"dup-bytes", Layout::Contiguous);
        cb.commit(&mut [&mut v]);
        let img = dir.path().join("excl.img");
        std::fs::write(
            &img,
            apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Excl-Test-000001", *b"Excl-Test-Part01"),
        )
        .unwrap();

        let backend = Backend::new(dir.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();

        let all = backend
            .query_viewport(
                &done.id,
                ViewportRequest::new(ViewportScope::All, ViewportSort::Name),
            )
            .unwrap();
        let dup = all
            .entries
            .iter()
            .find(|e| e.name == "dup.jpg")
            .expect("dup.jpg");
        let keep = all
            .entries
            .iter()
            .find(|e| e.name == "keep.jpg")
            .expect("keep.jpg");

        let mut req = ViewportRequest::new(ViewportScope::All, ViewportSort::Name);
        req.exclude_ids = vec![dup.id.clone()];
        let filtered = backend.query_viewport(&done.id, req.clone()).unwrap();
        assert_eq!(filtered.total, all.total - 1);
        assert!(filtered.entries.iter().any(|e| e.id == keep.id));
        assert!(!filtered.entries.iter().any(|e| e.id == dup.id));

        let filtered_ids = backend.query_viewport_ids(&done.id, req).unwrap();
        assert!(filtered_ids.ids.contains(&keep.id));
        assert!(!filtered_ids.ids.contains(&dup.id));
    }
}
