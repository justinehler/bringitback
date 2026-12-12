//! Inspection: entry lookups, previews (raster, RAW, video, text, PDF, audio,
//! archives), history, extents and hex reads, with their in-memory caches.

use super::*;

/// Files up to this size are cached in RAM when previewed so `bib-preview://` serves
/// them instantly without going back to a busy disk a second time.
pub(super) const PREVIEW_CACHE_MAX_BYTES: u64 = 4 << 20;
pub(super) const PREVIEW_CACHE_MAX_ENTRIES: usize = 64;
pub(super) const PREVIEW_CACHE_MAX_TOTAL_BYTES: usize = 32 << 20;

#[derive(Clone)]
pub(super) struct RawThumbCacheEntry {
    pub(super) jpeg_bytes: Vec<u8>,
    pub(super) width: Option<u32>,
    pub(super) height: Option<u32>,
    pub(super) source_format: &'static str,
}

pub(super) type RawThumbEntry = ((String, String), RawThumbCacheEntry);
pub(super) type PreviewBytesEntry = ((String, String), Vec<u8>);

/// What the preview protocol needs to stream an entry.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamInfo {
    pub size: u64,
    pub mime: &'static str,
    pub preview: PreviewKind,
    pub is_raw_image: bool,
    /// Served decoded to PNG (or as an embedded JPEG) via
    /// [`Backend::read_transcoded_preview`]; the original bytes when that fails.
    pub transcode: bool,
}

/// Longest side of transcoded raster previews.
pub const TRANSCODE_MAX_DIM: u32 = 2048;
/// Largest source file decoded for a transcoded preview.
pub const TRANSCODE_MAX_SOURCE: u64 = 256 << 20;
pub(super) const TRANSCODE_CACHE_ENTRIES: usize = 8;

/// Adapts a single recovered entry to `bib_carver::ReadAt` so RAW thumbnail
/// extraction, Archive Peek and SQLite deleted-record carving stream straight
/// from the source without copying the file to disk or re-querying SQLite on
/// every read.
pub(super) struct EntryReadAt<'a> {
    pub(super) reader: bib_engine::EntryReader<'a>,
}

impl<'a> EntryReadAt<'a> {
    pub(super) fn open(ctx: &'a RecoveryContext, id: i64) -> BridgeResult<Self> {
        Ok(Self {
            reader: ctx.open_entry_reader(id)?,
        })
    }
}

impl bib_carver::ReadAt for EntryReadAt<'_> {
    fn len(&self) -> u64 {
        self.reader.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader
            .read_at(offset, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

pub(super) fn format_sqlite_value(v: &bib_carver::sqlite_carve::SqliteValue) -> String {
    use bib_carver::sqlite_carve::SqliteValue;
    match v {
        SqliteValue::Null => "NULL".into(),
        SqliteValue::Integer(n) => n.to_string(),
        SqliteValue::Real(x) => format!("{x}"),
        SqliteValue::Text(s) => {
            let clean: String = s.chars().take(120).collect();
            if s.chars().count() > 120 {
                format!("{clean:?}…")
            } else {
                format!("{clean:?}")
            }
        }
        SqliteValue::Blob(b) => format!("<blob {} B>", b.len()),
    }
}

pub(super) fn format_archive_preview(summary: &bib_carver::archive_peek::ArchiveSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} archive · {} entries ({} uncompressed){}\n",
        summary.kind.extension().to_ascii_uppercase(),
        summary.total_entries,
        bib_engine::format_bytes(summary.total_uncompressed_size()),
        if summary.recovered_from_local_headers {
            " · rebuilt from local headers"
        } else {
            ""
        }
    );
    for e in &summary.entries {
        if e.is_dir {
            let _ = writeln!(out, "{:>10}  {}/", "dir", e.name.trim_end_matches('/'));
        } else {
            let _ = writeln!(
                out,
                "{:>10}  {}",
                bib_engine::format_bytes(e.uncompressed_size),
                e.name
            );
        }
    }
    if summary.truncated {
        let _ = writeln!(
            out,
            "\n… showing first {} of {} entries",
            summary.entries.len(),
            summary.total_entries
        );
    }
    out
}

pub(super) fn format_sqlite_preview(res: &bib_carver::sqlite_carve::SqliteCarveResult) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "SQLite 3 database · {} byte pages · {} tables · {} deleted rows recovered\n",
        res.page_size,
        res.tables.len(),
        res.records.len()
    );
    if !res.tables.is_empty() {
        let _ = writeln!(out, "Tables:");
        for t in res.tables.iter().take(30) {
            let _ = writeln!(out, "  {} ({})", t.name, t.columns.join(", "));
        }
        let _ = writeln!(out);
    }
    if res.records.is_empty() {
        let _ = writeln!(
            out,
            "No deleted rows found in freeblocks or freelist pages."
        );
    } else {
        let _ = writeln!(out, "Recovered deleted rows:");
        for r in &res.records {
            let vals: Vec<String> = r.values.iter().map(format_sqlite_value).collect();
            let rowid = r.rowid.map(|id| format!(" rowid={id}")).unwrap_or_default();
            let _ = writeln!(
                out,
                "  [{} · page {}{rowid}] {}",
                r.table_name,
                r.page_num,
                vals.join(" | ")
            );
        }
        if res.truncated {
            let _ = writeln!(
                out,
                "\n… showing first {} recovered rows",
                res.records.len()
            );
        }
    }
    out
}

impl Backend {
    /* ------------------------------ inspection ----------------------------- */

    pub(super) fn entry_view(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<(Arc<ScanHandle>, Arc<View>, i64)> {
        let h = self.handle(session_id)?;
        let (xid, id) = parse_entry_id(entry_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown file.".into()))?;
        let view = h.view_for(xid)?;
        Ok((h, view, id))
    }

    /// Returns a single entry by id (used by pop-out preview windows).
    pub fn get_entry(&self, session_id: &str, entry_id: &str) -> BridgeResult<FsEntry> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let parent = e
            .parent_id
            .and_then(|p| lock(&h.live).inode_of.get(&p).copied())
            .unwrap_or(0);
        Ok(fs_entry(&e, &d, vol, view.xid, parent))
    }

    pub(super) fn cached_preview_slice(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
    ) -> Option<Vec<u8>> {
        let mut cache = lock(&self.inner.preview_bytes_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let bytes = &item.1;
        let start = usize::try_from(offset).ok();
        let slice = match start {
            None => None,
            Some(s) if s >= bytes.len() => Some(Vec::new()),
            Some(s) => {
                let end = s.saturating_add(len).min(bytes.len());
                bytes.get(s..end).map(|b| b.to_vec())
            }
        };
        cache.push(item);
        slice
    }

    pub(super) fn cached_preview_full(&self, session_id: &str, entry_id: &str) -> Option<Vec<u8>> {
        let mut cache = lock(&self.inner.preview_bytes_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    pub(super) fn cache_preview_bytes(&self, session_id: &str, entry_id: &str, bytes: Vec<u8>) {
        if bytes.is_empty() || bytes.len() as u64 > PREVIEW_CACHE_MAX_BYTES {
            return;
        }
        let mut cache = lock(&self.inner.preview_bytes_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        let mut total: usize = cache.iter().map(|(_, b)| b.len()).sum();
        while !cache.is_empty()
            && (cache.len() >= PREVIEW_CACHE_MAX_ENTRIES
                || total.saturating_add(bytes.len()) > PREVIEW_CACHE_MAX_TOTAL_BYTES)
        {
            let evicted = cache.remove(0);
            total = total.saturating_sub(evicted.1.len());
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), bytes));
    }

    pub(super) fn cached_transcode(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> Option<TranscodedPreview> {
        let mut cache = lock(&self.inner.transcode_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    pub(super) fn cache_transcode(&self, session_id: &str, entry_id: &str, v: TranscodedPreview) {
        let mut cache = lock(&self.inner.transcode_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= TRANSCODE_CACHE_ENTRIES {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), v));
    }

    pub(super) fn cached_raw_thumb(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> Option<RawThumbCacheEntry> {
        let mut cache = lock(&self.inner.raw_thumb_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    pub(super) fn cache_raw_thumb(
        &self,
        session_id: &str,
        entry_id: &str,
        entry: RawThumbCacheEntry,
    ) {
        const MAX_CACHED_RAW_THUMBS: usize = 16;
        let mut cache = lock(&self.inner.raw_thumb_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= MAX_CACHED_RAW_THUMBS {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), entry));
    }

    /// Reads up to `len` bytes of an entry at `offset` (previews, the preview protocol).
    pub fn read_entry(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
    ) -> BridgeResult<Vec<u8>> {
        self.read_entry_priority(session_id, entry_id, offset, len, false, 0)
    }

    /// Priority-aware entry read used by `bib-preview://` so grid thumbnails (`thumb=true`)
    /// use the dedicated thumbnail context/gate and never block full `/file/...` previews.
    pub(crate) fn read_entry_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
        thumb: bool,
        entry_size: u64,
    ) -> BridgeResult<Vec<u8>> {
        if let Some(hit) = self.cached_preview_slice(session_id, entry_id, offset, len) {
            return Ok(hit);
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let bytes = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(ctx.read_entry_range(id, offset, len)?)
            })?
        };
        if offset == 0
            && entry_size > 0
            && entry_size <= PREVIEW_CACHE_MAX_BYTES
            && bytes.len() as u64 == entry_size
        {
            self.cache_preview_bytes(session_id, entry_id, bytes.clone());
        }
        Ok(bytes)
    }

    /// Size, MIME type and preview kind of an entry, for the preview protocol.
    pub fn stream_info(&self, session_id: &str, entry_id: &str) -> BridgeResult<StreamInfo> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        if e.kind != EntryKind::File {
            return Err(BridgeError::InvalidInput(
                "Only files can be streamed.".into(),
            ));
        }
        let is_raw_image = convert::is_camera_raw(e.extension.as_deref());
        Ok(StreamInfo {
            size: e.size,
            mime: if is_raw_image {
                "image/jpeg"
            } else {
                convert::mime_type(e.extension.as_deref())
            },
            preview: preview_kind(e.kind, e.extension.as_deref()),
            is_raw_image,
            transcode: !is_raw_image && convert::needs_raster_transcode(e.extension.as_deref()),
        })
    }

    /// A display-ready PNG (or embedded JPEG) of a TIFF, PSD, EXR, HDR, WebP, HEIC or
    /// AVIF entry, decoded once and cached: `(mime, bytes, width, height)`. `None` when
    /// the format needs no transcoding or the data can't be decoded.
    pub fn read_transcoded_preview(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<Option<TranscodedPreview>> {
        self.read_transcoded_preview_priority(session_id, entry_id, false)
    }

    pub(crate) fn read_transcoded_preview_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<TranscodedPreview>> {
        if let Some(hit) = self.cached_transcode(session_id, entry_id) {
            return Ok(Some(hit));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let ext = e.extension.clone().unwrap_or_default();
        if !convert::needs_raster_transcode(Some(&ext))
            || e.size == 0
            || e.size > TRANSCODE_MAX_SOURCE
        {
            return Ok(None);
        }
        // Hold `DeviceGate` and `View`'s recovery context ONLY for the disk read; release
        // both before CPU raster decoding and PNG encoding so other previews and the
        // background scanner never stall behind pure CPU work.
        let bytes = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(ctx.read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))?)
            })?
        };
        let decoded =
            bib_carver::raster_preview::transcode_preview_to_png(&ext, &bytes, TRANSCODE_MAX_DIM)
                .map(|p| {
                    (
                        p.mime,
                        p.bytes,
                        p.source_width.unwrap_or(p.width),
                        p.source_height.unwrap_or(p.height),
                    )
                });
        if let Some(ref d) = decoded {
            self.cache_transcode(session_id, entry_id, d.clone());
        }
        Ok(decoded)
    }

    /// Extracts the largest embedded JPEG preview from a camera RAW entry (cached so
    /// `get_preview` + `bib-preview://` don't parse the same RAW file twice).
    pub fn read_raw_preview_jpeg(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<Option<Vec<u8>>> {
        self.read_raw_preview_jpeg_priority(session_id, entry_id, false)
    }

    pub(crate) fn read_raw_preview_jpeg_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Vec<u8>>> {
        if let Some(hit) = self.cached_raw_thumb(session_id, entry_id) {
            return Ok(Some(hit.jpeg_bytes));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        if !convert::is_camera_raw(e.extension.as_deref()) {
            return Ok(None);
        }
        let extracted = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                let reader = EntryReadAt::open(ctx, id)?;
                Ok(
                    bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(|p| {
                        RawThumbCacheEntry {
                            jpeg_bytes: p.jpeg_bytes,
                            width: p.width,
                            height: p.height,
                            source_format: p.source_format,
                        }
                    }),
                )
            })?
        };
        if let Some(ref entry) = extracted {
            self.cache_raw_thumb(session_id, entry_id, entry.clone());
        }
        Ok(extracted.map(|p| p.jpeg_bytes))
    }

    /// Extracts an embedded JPEG/PNG cover-art or camera thumbnail atom from an MP4/M4V/MOV
    /// entry without writing anything to disk. Returns `Ok(None)` when the file is another
    /// container or carries no embedded thumbnail.
    pub(crate) fn read_video_embedded_thumb_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<(&'static str, Vec<u8>)>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let ext = e
            .extension
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "mp4" | "m4v" | "mov") || e.size == 0 {
            return Ok(None);
        }
        let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
        view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
            let mut reader = |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
            Ok(media::movie_thumbnail(e.size, &mut reader))
        })
    }

    /// Classifies content status from an already-read full buffer in RAM (avoiding
    /// redundant head + tail disk seeks for deleted files during preview).
    pub(super) fn classify_from_full_bytes(
        entry: &SessionEntry,
        bytes: &[u8],
    ) -> EngineContentStatus {
        if bytes.is_empty() {
            return EngineContentStatus::Unchecked;
        }
        let probe = bib_engine::verify::PROBE_LEN;
        let head = bytes.get(..bytes.len().min(probe)).unwrap_or(bytes);
        let tail = bytes
            .get(bytes.len().saturating_sub(probe)..)
            .unwrap_or(bytes);
        bib_engine::verify::classify_content(entry.extension.as_deref(), entry.deleted, head, tail)
    }

    pub(super) fn persist_content_status(
        &self,
        view: &View,
        creds: Option<&UnlockCredentials>,
        is_running: bool,
        id: i64,
        status: EngineContentStatus,
    ) {
        if !is_running {
            let _ = view.with_session(&self.inner, creds, |s| {
                let _ = s.set_content_statuses(&[(id, status)]);
                Ok(())
            });
        }
    }

    /// What the preview pane shows for an entry. Media is streamed separately through
    /// the `bib-preview` protocol; text comes back inline.
    pub fn get_preview(&self, session_id: &str, entry_id: &str) -> BridgeResult<PreviewPayload> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let url = |kind: &str| format!("bib-preview:{kind}/{session_id}/{entry_id}");
        let (entry, stored_status) = view.with_session(&self.inner, creds.as_ref(), |s| {
            let e = s
                .get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))?;
            let st = s.content_status(id)?;
            Ok((e, st))
        })?;
        if entry.kind == EntryKind::Directory {
            return Ok(PreviewPayload::None {
                reason: "Folders don't have a preview. Open it to see what's inside.".into(),
            });
        }
        if entry.size == 0 {
            return Ok(PreviewPayload::None {
                reason: "This file is empty.".into(),
            });
        }
        let ext = entry.extension.clone().unwrap_or_default();
        let kind = preview_kind(entry.kind, entry.extension.as_deref());
        let is_running = lock(&h.live).state == ScanState::Running;
        let pre_status = stored_status.or_else(|| {
            ((!entry.deleted && is_running) || entry.carved.is_some())
                .then_some(EngineContentStatus::Verified)
        });
        if let Some(early) = Self::early_reject_preview(pre_status, kind, &ext) {
            return Ok(early);
        }

        // Fast-path RAM cache hits: zero disk I/O, zero `View` ctx lock, zero `DeviceGate`.
        if kind == PreviewKind::Image {
            if convert::is_camera_raw(Some(&ext)) {
                if let Some(raw) = self.cached_raw_thumb(session_id, entry_id) {
                    return Ok(PreviewPayload::Image {
                        url: url("file"),
                        width: raw.width.unwrap_or(0),
                        height: raw.height.unwrap_or(0),
                        format: format!("{} RAW", raw.source_format),
                        exif: None,
                        damaged_from_row: None,
                    });
                }
            } else if convert::needs_raster_transcode(Some(&ext))
                && entry.size <= TRANSCODE_MAX_SOURCE
            {
                if let Some((_, _, width, height)) = self.cached_transcode(session_id, entry_id) {
                    return Ok(PreviewPayload::Image {
                        url: url("file"),
                        width,
                        height,
                        format: ext.to_ascii_uppercase(),
                        exif: None,
                        damaged_from_row: None,
                    });
                }
            } else if entry.size <= PREVIEW_CACHE_MAX_BYTES {
                if let Some(cached_bytes) = self.cached_preview_full(session_id, entry_id) {
                    let status = pre_status.unwrap_or_else(|| {
                        let s = Self::classify_from_full_bytes(&entry, &cached_bytes);
                        self.persist_content_status(&view, creds.as_ref(), is_running, id, s);
                        s
                    });
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    return Ok(Self::finalize_raster_preview(
                        &cached_bytes,
                        &ext,
                        status,
                        &url,
                    ));
                }
            }
        }

        let res = self.build_preview_unlocked(
            &h,
            &view,
            creds.as_ref(),
            session_id,
            entry_id,
            &entry,
            kind,
            pre_status,
            is_running,
            &url,
        );
        Ok(match res {
            Ok(p) => p,
            Err(BridgeError::Unsupported(m)) => PreviewPayload::None { reason: m },
            Err(e) => PreviewPayload::None {
                reason: format!("This file can't be read right now: {e}"),
            },
        })
    }

    pub(super) fn early_reject_preview(
        status: Option<EngineContentStatus>,
        kind: PreviewKind,
        ext: &str,
    ) -> Option<PreviewPayload> {
        let status = status?;
        if status == EngineContentStatus::ZeroedTrim {
            return Some(PreviewPayload::None {
                reason: "This file's blocks read back as zeros: the drive erased them after the \
                         file was deleted (TRIM). Its name and details are known, but its \
                         contents can't be recovered."
                    .into(),
            });
        }
        // Best-effort previews for photos and text: even when `HeaderMismatch` is flagged
        // (e.g. a misnamed image, a partially damaged photo, or text with a few stray bytes),
        // still attempt to preview if the bytes look decodable; the detail pane shows a
        // caution banner alongside the preview.
        if status == EngineContentStatus::HeaderMismatch
            && !matches!(
                kind,
                PreviewKind::None | PreviewKind::Image | PreviewKind::Text
            )
        {
            return Some(PreviewPayload::None {
                reason: format!(
                    "The data where this file was no longer looks like a .{ext} file; its \
                     blocks were probably reused. Recovering it may give a damaged file."
                ),
            });
        }
        None
    }

    pub(super) fn finalize_raster_preview(
        head_bytes: &[u8],
        ext: &str,
        status: EngineContentStatus,
        url: &dyn Fn(&str) -> String,
    ) -> PreviewPayload {
        let parsed = media::image_info(head_bytes);
        // If the header failed verification AND we don't recognize any raster image
        // signature in the first 256 KiB, fall back cleanly instead of sending
        // garbage to `<img>`.
        if status == EngineContentStatus::HeaderMismatch
            && parsed.is_none()
            && media::sniff_image_mime(head_bytes).is_none()
        {
            return PreviewPayload::None {
                reason: format!(
                    "The data where this file was no longer looks like a .{ext} image; its \
                     blocks were probably reused. You can still inspect raw bytes in Hex \
                     view or try recovering it."
                ),
            };
        }
        let (width, height, format) = parsed.map(|(w, h, f)| (w, h, f.to_string())).unwrap_or((
            0,
            0,
            ext.to_ascii_uppercase(),
        ));
        PreviewPayload::Image {
            url: url("file"),
            width,
            height,
            format,
            exif: None,
            damaged_from_row: None,
        }
    }

    /// Reads the minimal bytes needed under `DeviceGate` + `View::interactive_conn`, then
    /// drops both BEFORE running CPU-heavy decoding, PNG transcoding, or parsing.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_preview_unlocked(
        &self,
        h: &ScanHandle,
        view: &View,
        creds: Option<&UnlockCredentials>,
        session_id: &str,
        entry_id: &str,
        e: &SessionEntry,
        kind: PreviewKind,
        pre_status: Option<EngineContentStatus>,
        is_running: bool,
        url: &dyn Fn(&str) -> String,
    ) -> BridgeResult<PreviewPayload> {
        let ext = e.extension.clone().unwrap_or_default();
        let id = e.id;

        match kind {
            PreviewKind::Image => {
                if convert::is_camera_raw(Some(&ext)) {
                    let (status, raw) = {
                        let _io = self.inner.io_priority.enter(&h.source_path);
                        view.with_ctx(&self.inner, creds, |ctx| {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, None));
                            }
                            let extracted = EntryReadAt::open(ctx, id).ok().and_then(|reader| {
                                bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(
                                    |p| RawThumbCacheEntry {
                                        jpeg_bytes: p.jpeg_bytes,
                                        width: p.width,
                                        height: p.height,
                                        source_format: p.source_format,
                                    },
                                )
                            });
                            Ok((st, extracted))
                        })?
                    };
                    if pre_status.is_none() {
                        self.persist_content_status(view, creds, is_running, id, status);
                    }
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    if let Some(raw) = raw {
                        let width = raw.width.unwrap_or(0);
                        let height = raw.height.unwrap_or(0);
                        let format = format!("{} RAW", raw.source_format);
                        self.cache_raw_thumb(session_id, entry_id, raw);
                        return Ok(PreviewPayload::Image {
                            url: url("file"),
                            width,
                            height,
                            format,
                            exif: None,
                            damaged_from_row: None,
                        });
                    }
                    return Ok(PreviewPayload::None {
                        reason: format!(
                            "No embedded JPEG preview was found in this .{} RAW file. Recover it to open it.",
                            ext.to_ascii_uppercase()
                        ),
                    });
                }

                if convert::needs_raster_transcode(Some(&ext)) && e.size <= TRANSCODE_MAX_SOURCE {
                    // Single disk read under lock+gate, then release BOTH before CPU decode & PNG encode!
                    let bytes = {
                        let _io = self.inner.io_priority.enter(&h.source_path);
                        view.with_ctx(&self.inner, creds, |ctx| {
                            Ok(ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default())
                        })?
                    };
                    let status = pre_status.unwrap_or_else(|| {
                        let s = Self::classify_from_full_bytes(e, &bytes);
                        self.persist_content_status(view, creds, is_running, id, s);
                        s
                    });
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    let decoded = bib_carver::raster_preview::transcode_preview_to_png(
                        &ext,
                        &bytes,
                        TRANSCODE_MAX_DIM,
                    )
                    .map(|p| {
                        (
                            p.mime,
                            p.bytes,
                            p.source_width.unwrap_or(p.width),
                            p.source_height.unwrap_or(p.height),
                        )
                    });
                    if let Some(v) = decoded {
                        let (_, _, width, height) = v;
                        self.cache_transcode(session_id, entry_id, v);
                        return Ok(PreviewPayload::Image {
                            url: url("file"),
                            width,
                            height,
                            format: ext.to_ascii_uppercase(),
                            exif: None,
                            damaged_from_row: None,
                        });
                    }
                    if !matches!(
                        ext.as_str(),
                        "webp" | "avif" | "heic" | "heif" | "tif" | "tiff"
                    ) {
                        return Ok(PreviewPayload::None {
                            reason: format!(
                                "This .{ext} file couldn't be decoded for a preview; it may be \
                                 damaged or use an unsupported variant. Recover it to open it."
                            ),
                        });
                    }
                    if e.size <= PREVIEW_CACHE_MAX_BYTES && bytes.len() as u64 == e.size {
                        self.cache_preview_bytes(session_id, entry_id, bytes.clone());
                    }
                    return Ok(Self::finalize_raster_preview(&bytes, &ext, status, url));
                }

                // Regular raster image (JPEG, PNG, GIF, BMP, WebP, ...):
                // For files <= 4 MiB, read the whole file ONCE (classifying deleted files
                // from the same buffer with ZERO extra head/tail seeks!) and cache it in RAM.
                let read_full = e.size <= PREVIEW_CACHE_MAX_BYTES;
                let (status, head_bytes) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        if read_full {
                            let full = ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default();
                            let st = pre_status
                                .unwrap_or_else(|| Self::classify_from_full_bytes(e, &full));
                            Ok((st, full))
                        } else {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, Vec::new()));
                            }
                            let head = ctx
                                .read_entry_range(
                                    id,
                                    0,
                                    usize::try_from(e.size.min(256 * 1024)).unwrap_or(0),
                                )
                                .unwrap_or_default();
                            Ok((st, head))
                        }
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if read_full && !head_bytes.is_empty() && head_bytes.len() as u64 == e.size {
                    self.cache_preview_bytes(session_id, entry_id, head_bytes.clone());
                }
                Ok(Self::finalize_raster_preview(
                    &head_bytes,
                    &ext,
                    status,
                    url,
                ))
            }

            PreviewKind::Text => {
                let read_full = e.size <= MAX_TEXT_PREVIEW;
                let (status, bytes) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        if read_full {
                            let full = ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default();
                            let st = pre_status
                                .unwrap_or_else(|| Self::classify_from_full_bytes(e, &full));
                            Ok((st, full))
                        } else {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, Vec::new()));
                            }
                            let head = ctx
                                .read_entry_range(
                                    id,
                                    0,
                                    usize::try_from(e.size.min(MAX_TEXT_PREVIEW)).unwrap_or(0),
                                )
                                .unwrap_or_default();
                            Ok((st, head))
                        }
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if status == EngineContentStatus::HeaderMismatch {
                    let printable = bytes
                        .iter()
                        .filter(|&&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
                        .count();
                    if bytes.is_empty() || printable * 4 < bytes.len() * 3 {
                        return Ok(PreviewPayload::None {
                            reason: format!(
                                "The data where this file was no longer looks like a .{ext} text \
                                 file; its blocks were probably reused. Inspect it in Hex view or \
                                 recover it to check."
                            ),
                        });
                    }
                }
                let language = match ext.as_str() {
                    "md" | "markdown" => TextLanguage::Markdown,
                    "json" => TextLanguage::Json,
                    "ts" | "tsx" | "js" | "jsx" | "mjs" => TextLanguage::Typescript,
                    "rs" => TextLanguage::Rust,
                    "csv" | "tsv" => TextLanguage::Csv,
                    _ => TextLanguage::Plain,
                };
                Ok(PreviewPayload::Text {
                    language,
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                    truncated: e.size > MAX_TEXT_PREVIEW,
                })
            }

            PreviewKind::Pdf => {
                // Probe only the first and last 256 KiB (not 8 MiB) so large PDFs open
                // instantly; pdf.js streams exact pages via HTTP Range requests.
                const PDF_PROBE: u64 = 256 * 1024;
                let (status, probe) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let head_len = usize::try_from(e.size.min(PDF_PROBE)).unwrap_or(0);
                        let mut buf = ctx.read_entry_range(id, 0, head_len).unwrap_or_default();
                        let tail = if e.size > PDF_PROBE {
                            let tail_off = e.size.saturating_sub(PDF_PROBE);
                            ctx.read_entry_range(id, tail_off, PDF_PROBE as usize).ok()
                        } else {
                            None
                        };
                        let st = pre_status.unwrap_or_else(|| {
                            let probe_n = bib_engine::verify::PROBE_LEN;
                            let h_slice = buf.get(..buf.len().min(probe_n)).unwrap_or(&buf);
                            let t_slice = match &tail {
                                Some(t) => t.get(t.len().saturating_sub(probe_n)..).unwrap_or(t),
                                None => {
                                    buf.get(buf.len().saturating_sub(probe_n)..).unwrap_or(&buf)
                                }
                            };
                            bib_engine::verify::classify_content(
                                e.extension.as_deref(),
                                e.deleted,
                                h_slice,
                                t_slice,
                            )
                        });
                        if let Some(t) = tail {
                            buf.extend_from_slice(&t);
                        }
                        Ok((st, buf))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                Ok(PreviewPayload::Pdf {
                    url: url("file"),
                    page_count: if e.size <= PDF_PROBE * 2 {
                        media::pdf_page_count(&probe)
                    } else {
                        None
                    },
                    title: media::pdf_title(&probe),
                })
            }

            PreviewKind::Video => {
                let (status, info) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if matches!(
                            st,
                            EngineContentStatus::ZeroedTrim | EngineContentStatus::HeaderMismatch
                        ) {
                            return Ok((st, None));
                        }
                        let mut reader =
                            |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
                        let info = matches!(ext.as_str(), "mp4" | "m4v" | "mov")
                            .then(|| media::movie_info(e.size, &mut reader))
                            .flatten();
                        Ok((st, info))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                Ok(PreviewPayload::Video {
                    url: Some(url("file")),
                    poster_url: url("thumb"),
                    duration_sec: info.as_ref().map_or(0.0, |i| i.duration_sec),
                    width: info.as_ref().map_or(0, |i| i.width),
                    height: info.as_ref().map_or(0, |i| i.height),
                    codec: info
                        .and_then(|i| i.video_codec)
                        .unwrap_or_else(|| ext.to_ascii_uppercase()),
                    damaged: Vec::new(),
                })
            }

            PreviewKind::Audio => {
                let is_mp4_audio = matches!(ext.as_str(), "m4a" | "aac" | "mp4");
                let (status, head_bytes, movie) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if matches!(
                            st,
                            EngineContentStatus::ZeroedTrim | EngineContentStatus::HeaderMismatch
                        ) {
                            return Ok((st, Vec::new(), None));
                        }
                        let head = ctx
                            .read_entry_range(
                                id,
                                0,
                                usize::try_from(e.size.min(1 << 20)).unwrap_or(0),
                            )
                            .unwrap_or_default();
                        let mv = if is_mp4_audio {
                            let mut reader =
                                |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
                            media::movie_info(e.size, &mut reader)
                        } else {
                            None
                        };
                        Ok((st, head, mv))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                let (duration, codec) = if is_mp4_audio {
                    movie
                        .map(|i| {
                            (
                                i.duration_sec,
                                i.audio_codec.unwrap_or_else(|| "AAC".into()),
                            )
                        })
                        .unwrap_or((0.0, ext.to_ascii_uppercase()))
                } else {
                    media::audio_info(&head_bytes, e.size)
                        .unwrap_or((0.0, ext.to_ascii_uppercase()))
                };
                Ok(PreviewPayload::Audio {
                    url: Some(url("file")),
                    duration_sec: duration,
                    codec,
                    peaks: if ext == "wav" {
                        media::wav_peaks(&head_bytes, 64)
                    } else {
                        Vec::new()
                    },
                    damaged: Vec::new(),
                })
            }

            PreviewKind::None => {
                let (status, payload) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if st == EngineContentStatus::ZeroedTrim {
                            return Ok((st, None));
                        }
                        // Structured archive listings and Office text first.
                        if convert::has_document_preview(&ext, &e.name) {
                            if let Ok(Some(doc)) = ctx.document_preview(id) {
                                return Ok((st, Some(convert::document_preview_payload(doc))));
                            }
                        }
                        if let Ok(reader) = EntryReadAt::open(ctx, id) {
                            if matches!(
                                ext.as_str(),
                                "zip"
                                    | "docx"
                                    | "xlsx"
                                    | "pptx"
                                    | "pages"
                                    | "numbers"
                                    | "key"
                                    | "epub"
                                    | "tar"
                                    | "tgz"
                                    | "gz"
                            ) {
                                if let Ok(summary) =
                                    bib_carver::archive_peek::peek_archive(&reader, 500)
                                {
                                    return Ok((
                                        st,
                                        Some(PreviewPayload::Text {
                                            language: TextLanguage::Plain,
                                            text: format_archive_preview(&summary),
                                            truncated: summary.truncated,
                                        }),
                                    ));
                                }
                            }
                            if matches!(ext.as_str(), "sqlite" | "sqlite3" | "db") {
                                // Cap preview scan to the first 16 MiB so previewing a 500 MB
                                // database stays fast without holding the session lock.
                                struct BoundedReadAt<'a, R>(&'a R, u64);
                                impl<R: bib_carver::ReadAt> bib_carver::ReadAt
                                    for BoundedReadAt<'_, R>
                                {
                                    fn len(&self) -> u64 {
                                        self.0.len().min(self.1)
                                    }
                                    fn read_at(
                                        &self,
                                        offset: u64,
                                        buf: &mut [u8],
                                    ) -> std::io::Result<usize> {
                                        let cap = self.len();
                                        if offset >= cap {
                                            return Ok(0);
                                        }
                                        let want = usize::try_from(cap - offset)
                                            .unwrap_or(usize::MAX)
                                            .min(buf.len());
                                        self.0.read_at(offset, &mut buf[..want])
                                    }
                                }
                                let bounded = BoundedReadAt(&reader, 16 << 20);
                                let res = bib_carver::sqlite_carve::carve_sqlite_deleted(
                                    &bounded, None, 200,
                                );
                                if res.page_size > 0 {
                                    return Ok((
                                        st,
                                        Some(PreviewPayload::Text {
                                            language: TextLanguage::Plain,
                                            text: format_sqlite_preview(&res),
                                            truncated: res.truncated || e.size > 16 << 20,
                                        }),
                                    ));
                                }
                            }
                        }
                        Ok((st, None))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if let Some(p) = payload {
                    return Ok(p);
                }
                Ok(PreviewPayload::None {
                    reason: if ext.is_empty() {
                        "There's no built-in preview for this file. Recover it to open it.".into()
                    } else {
                        format!(
                            "There's no built-in preview for .{ext} files. Recover it to open it \
                             with its app."
                        )
                    },
                })
            }
        }
    }

    /// Every known version of an entry's path across the merged view and the opened
    /// history points, oldest first.
    pub fn get_history(&self, session_id: &str, entry_id: &str) -> BridgeResult<Vec<HistoryPoint>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let entry = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let mut views: Vec<Arc<View>> = vec![Arc::clone(&h.main)];
        views.extend(lock(&h.views).values().cloned());
        let history = lock(&h.live).history.clone();
        let mut versions: Vec<(SessionEntry, EntryDetails, Option<u64>)> = Vec::new();
        for v in &views {
            let rows = v.with_session(&self.inner, creds.as_ref(), |s| {
                let found = s.find_by_path(&entry.path)?;
                let ids: Vec<i64> = found.iter().map(|e| e.id).collect();
                Ok(s.entries_by_ids(&ids)?)
            });
            for (e, d) in rows.unwrap_or_default() {
                if e.kind == entry.kind {
                    versions.push((e, d, v.xid));
                }
            }
        }
        let xid_of = |d: &EntryDetails, view: Option<u64>| {
            ["snapshot_xid", "xid", "transid", "journal_tid"]
                .iter()
                .find_map(|k| d.fs_meta.get(*k).and_then(serde_json::Value::as_u64))
                .or(view)
                .unwrap_or(0)
        };
        let mut points: Vec<(i64, HistoryPoint)> = Vec::new();
        let mut seen: HashSet<(i64, u64, &'static str)> = HashSet::new();
        let mut push = |ms: i64, p: HistoryPoint, tag: &'static str| {
            if seen.insert((ms, p.size, tag)) {
                points.push((ms, p));
            }
        };
        for (e, d, v) in &versions {
            let xid = xid_of(d, *v);
            let point = |ms: i64, event| HistoryPoint {
                xid,
                timestamp: iso_ms(ms),
                event,
                size: e.size,
                name: e.name.clone(),
            };
            if let Some(c) = e.created {
                push(c, point(c, HistoryEvent::Created), "created");
            }
            if let Some(m) = e.modified.filter(|m| Some(*m) != e.created) {
                push(m, point(m, HistoryEvent::Modified), "modified");
            }
            if e.source == bib_fs::EntrySource::DeletedSnapshot {
                let ms = e.modified.or(e.created).unwrap_or(0);
                push(ms, point(ms, HistoryEvent::Snapshot), "snapshot");
            }
            if e.deleted && e.carved.is_none() {
                // The deletion happened after the last state seen: the newest history
                // point holding it, else its last modification.
                let ms = d
                    .fs_meta
                    .get("dtime")
                    .and_then(serde_json::Value::as_i64)
                    .filter(|t| *t > 0)
                    .map(|t| t.saturating_mul(1000))
                    .or_else(|| {
                        history
                            .iter()
                            .find(|p| p.sequence == xid)
                            .and_then(|p| p.timestamp)
                    })
                    .or(e.modified)
                    .unwrap_or(0);
                push(ms, point(ms, HistoryEvent::Deleted), "deleted");
            }
        }
        points.sort_by_key(|(ms, p)| (*ms, p.event == HistoryEvent::Deleted));
        Ok(points.into_iter().map(|(_, p)| p).collect())
    }

    pub(super) fn details(
        &self,
        h: &ScanHandle,
        view: &View,
        id: i64,
    ) -> BridgeResult<(SessionEntry, EntryDetails)> {
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            s.entries_by_ids(&[id])?
                .pop()
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })
    }

    /// Where an entry's content lives on the device.
    pub fn get_extents(&self, session_id: &str, entry_id: &str) -> BridgeResult<Vec<ExtentRun>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let lost = d.content_status == Some(EngineContentStatus::ZeroedTrim);
        let state = |sparse: bool| {
            if sparse {
                ExtentState::Sparse
            } else if lost {
                ExtentState::Overwritten
            } else {
                match e.health {
                    bib_fs::RecoveryHealth::Intact => ExtentState::Intact,
                    bib_fs::RecoveryHealth::Overwritten => ExtentState::Overwritten,
                    bib_fs::RecoveryHealth::Unknown if !e.deleted => ExtentState::Intact,
                    _ => ExtentState::Unknown,
                }
            }
        };
        if let Some(c) = &e.carved {
            return Ok(vec![ExtentRun {
                logical_offset: 0,
                physical_offset: vol.target_offset.saturating_add(c.offset),
                length: e.size,
                state: if d.content_status == Some(EngineContentStatus::Verified) {
                    ExtentState::Intact
                } else {
                    ExtentState::Unknown
                },
            }]);
        }
        Ok(d.extents
            .iter()
            .map(|x| ExtentRun {
                logical_offset: x.logical_offset,
                physical_offset: x
                    .phys_offset
                    .map_or(0, |p| vol.target_offset.saturating_add(p)),
                length: x.len,
                state: state(x.is_sparse()),
            })
            .collect())
    }

    /// Raw bytes of an entry for the hex viewer. Content is read through the filesystem
    /// (decompressed and decrypted); when that fails, the raw blocks are shown instead.
    pub fn read_hex(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        length: u64,
    ) -> BridgeResult<HexBlock> {
        if length == 0 || length > MAX_HEX_READ {
            return Err(BridgeError::InvalidInput(format!(
                "Hex reads must be between 1 and {MAX_HEX_READ} bytes."
            )));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let len = usize::try_from(length.min(e.size.saturating_sub(offset))).unwrap_or(0);
        // Target offset of `offset`, when the content maps to the device one to one.
        let phys = match &e.carved {
            Some(c) => c.offset.checked_add(offset),
            None => d
                .extents
                .iter()
                .find(|x| offset >= x.logical_offset && offset < x.logical_end())
                .and_then(|x| Some(x.phys_offset? + (offset - x.logical_offset))),
        };
        let _io = self.inner.io_priority.enter(&h.source_path);
        let creds = h.creds();
        let bytes = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            match ctx.read_entry_range(id, offset, len) {
                Ok(b) => Ok(b),
                Err(err) => match phys {
                    Some(p) => Ok(ctx.read_hex_block(p, len)?),
                    None => Err(err.into()),
                },
            }
        })?;
        Ok(HexBlock {
            offset,
            physical_offset: phys.map(|p| vol.target_offset.saturating_add(p)),
            bytes,
            file_size: e.size,
        })
    }
}
