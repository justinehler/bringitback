//! Inspection: entry lookups, previews (raster, RAW, video, text, PDF, audio,
//! archives), grid thumbnails, history, extents and hex reads, with their in-memory
//! caches.

use std::io::Cursor;

use super::*;

/// Files up to this size are cached in RAM when previewed so `bib-preview://` serves
/// them instantly without going back to a busy disk a second time.
pub(super) const PREVIEW_CACHE_MAX_BYTES: u64 = 4 << 20;
const PREVIEW_CACHE_MAX_ENTRIES: usize = 64;
const PREVIEW_CACHE_MAX_TOTAL_BYTES: usize = 32 << 20;
const TRANSCODE_CACHE_ENTRIES: usize = 8;
const TRANSCODE_CACHE_MAX_BYTES: usize = 32 << 20;
const RAW_CACHE_ENTRIES: usize = 16;
const RAW_CACHE_MAX_BYTES: usize = 64 << 20;
const THUMB_CACHE_ENTRIES: usize = 512;
const THUMB_CACHE_MAX_BYTES: usize = 24 << 20;
const VIDEO_REMUX_CACHE_ENTRIES: usize = 4;
const VIDEO_REMUX_CACHE_MAX_BYTES: usize = 64 << 20;

/// Smallest grid thumbnail served (longest side, pixels).
pub const THUMB_MIN_SIZE: u32 = 64;
/// Largest grid thumbnail served (longest side, pixels).
pub const THUMB_MAX_SIZE: u32 = 512;
/// Largest image file decoded for a grid thumbnail.
pub const THUMB_MAX_SOURCE: u64 = 16 << 20;
/// Head of a JPEG read to find its EXIF thumbnail (APP1 holds at most 64 KiB).
const EXIF_THUMB_PROBE: u64 = 72 << 10;
/// Largest width/height accepted for an EXIF IFD1 thumbnail before decoding.
const EXIF_THUMB_MAX_DIM: u32 = 4096;
/// Most memory one EXIF thumbnail decode may allocate.
const EXIF_THUMB_DECODE_MAX_ALLOC: u64 = 32 << 20;
/// Most memory one thumbnail decode may allocate (about 64 megapixels of RGBA).
const THUMB_DECODE_MAX_ALLOC: u64 = 256 << 20;
const THUMB_JPEG_QUALITY: u8 = 80;

/// A camera RAW's embedded JPEG preview.
pub(super) struct RawThumbCacheEntry {
    pub(super) jpeg_bytes: Arc<[u8]>,
    pub(super) width: Option<u32>,
    pub(super) height: Option<u32>,
    pub(super) source_format: &'static str,
}

/// A grid thumbnail ready to serve.
pub(super) struct GridThumb {
    pub(super) mime: &'static str,
    pub(super) bytes: Vec<u8>,
}

/// `(session id, entry id)`.
pub(super) type PreviewKey = (String, String);

fn preview_key(session_id: &str, entry_id: &str) -> PreviewKey {
    (session_id.to_string(), entry_id.to_string())
}

/// The bounded in-memory preview caches of every open scan. Values are `Arc`s, so a
/// hit never copies a multi-megabyte buffer.
pub(super) struct PreviewCaches {
    /// The whole content of recently previewed small files (<= 4 MiB).
    bytes: Mutex<LruCache<PreviewKey, Arc<[u8]>>>,
    /// Raster previews decoded to PNG (TIFF, PSD, EXR, HEIC, ...).
    transcoded: Mutex<LruCache<PreviewKey, Arc<TranscodedPreview>>>,
    /// Embedded JPEG previews of camera RAW files, so `get_preview` and the preview
    /// protocol don't extract the same RAW file twice.
    raw: Mutex<LruCache<PreviewKey, Arc<RawThumbCacheEntry>>>,
    /// Grid thumbnails, keyed by `(session, "<entry>@<size>")`.
    thumbs: Mutex<LruCache<PreviewKey, Arc<GridThumb>>>,
    /// Bounded MKV->MP4 remuxed preview clips, keyed by `(session, entry)` or
    /// `(session, "<entry>#thumb")`.
    video_remux: Mutex<LruCache<PreviewKey, Arc<[u8]>>>,
}

impl PreviewCaches {
    pub(super) fn new() -> Self {
        Self {
            bytes: Mutex::new(LruCache::new(
                PREVIEW_CACHE_MAX_ENTRIES,
                PREVIEW_CACHE_MAX_TOTAL_BYTES,
                |b| b.len(),
            )),
            transcoded: Mutex::new(LruCache::new(
                TRANSCODE_CACHE_ENTRIES,
                TRANSCODE_CACHE_MAX_BYTES,
                |t| t.1.len(),
            )),
            raw: Mutex::new(LruCache::new(RAW_CACHE_ENTRIES, RAW_CACHE_MAX_BYTES, |r| {
                r.jpeg_bytes.len()
            })),
            thumbs: Mutex::new(LruCache::new(
                THUMB_CACHE_ENTRIES,
                THUMB_CACHE_MAX_BYTES,
                |t| t.bytes.len(),
            )),
            video_remux: Mutex::new(LruCache::new(
                VIDEO_REMUX_CACHE_ENTRIES,
                VIDEO_REMUX_CACHE_MAX_BYTES,
                |b| b.len(),
            )),
        }
    }

    /// Forgets everything cached for a scan (decrypted content must not linger in
    /// memory once its source is closed or locked).
    pub(super) fn purge_session(&self, session_id: &str) {
        let keep = |(s, _): &PreviewKey| s != session_id;
        lock(&self.bytes).retain(keep);
        lock(&self.transcoded).retain(keep);
        lock(&self.raw).retain(keep);
        lock(&self.thumbs).retain(keep);
        lock(&self.video_remux).retain(keep);
    }
}

/// What the preview protocol needs to stream an entry.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamInfo {
    pub size: u64,
    pub mime: &'static str,
    pub preview: PreviewKind,
    pub is_raw_image: bool,
    /// Served decoded to PNG (or as an embedded JPEG) through the transcoded preview;
    /// the original bytes when that fails.
    pub transcode: bool,
    /// Served remuxed into a fast-start MP4 clip (e.g. `.mkv`).
    pub remux_video: bool,
}

/// Longest side of transcoded raster previews.
pub const TRANSCODE_MAX_DIM: u32 = 2048;
/// Largest source file decoded for a transcoded preview.
pub const TRANSCODE_MAX_SOURCE: u64 = 256 << 20;

/// Decodes a TIFF, PSD, EXR, HDR, WebP, HEIC or AVIF file to a display-ready PNG (or its
/// embedded JPEG): `(mime, bytes, source width, source height)`.
fn transcode(ext: &str, bytes: &[u8]) -> Option<TranscodedPreview> {
    bib_carver::raster_preview::transcode_preview_to_png(ext, bytes, TRANSCODE_MAX_DIM).map(|p| {
        (
            p.mime,
            p.bytes,
            p.source_width.unwrap_or(p.width),
            p.source_height.unwrap_or(p.height),
        )
    })
}

/// The embedded JPEG preview of a camera RAW entry, streamed from the source.
fn extract_raw(ctx: &RecoveryContext, id: i64) -> Option<RawThumbCacheEntry> {
    let reader = EntryReadAt::open(ctx, id).ok()?;
    bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(|p| RawThumbCacheEntry {
        jpeg_bytes: Arc::from(p.jpeg_bytes),
        width: p.width,
        height: p.height,
        source_format: p.source_format,
    })
}

/// Up to `len` bytes at `offset` of an entry through an already-open reader (fewer at
/// the end), for the media parsers. One reader serves every box of an MP4, instead of
/// looking the entry's extents up again for each read.
fn read_reader_range(
    reader: &bib_engine::EntryReader<'_>,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let avail = usize::try_from(reader.len().saturating_sub(offset)).unwrap_or(usize::MAX);
    let mut buf = vec![0u8; avail.min(len)];
    let mut done = 0usize;
    while let Some(rest) = buf.get_mut(done..).filter(|r| !r.is_empty()) {
        match reader.read_at(offset.saturating_add(done as u64), rest) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(_) => return None,
        }
    }
    buf.truncate(done);
    Some(buf)
}

/// The first `cap` bytes of an entry of `size` bytes (empty when unreadable).
fn read_head(ctx: &RecoveryContext, id: i64, size: u64, cap: u64) -> Vec<u8> {
    ctx.read_entry_range(id, 0, usize::try_from(size.min(cap)).unwrap_or(0))
        .unwrap_or_default()
}

/// Decodes `bytes` (any raster format the engine links, with the file's own codec for
/// PSD composites and HEIF thumbnails as a fallback) and scales it to at most `size`
/// pixels on its longest side, honouring the EXIF orientation: a small JPEG, or a PNG
/// when the image has transparency.
pub(super) fn scale_to_thumb(bytes: &[u8], ext: &str, size: u32) -> Option<GridThumb> {
    use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};
    let mut limits = Limits::default();
    limits.max_alloc = Some(THUMB_DECODE_MAX_ALLOC);
    let decoded = (|| {
        let mut reader = ImageReader::new(Cursor::new(bytes))
            .with_guessed_format()
            .ok()?;
        reader.limits(limits.clone());
        let mut decoder = reader.into_decoder().ok()?;
        let orientation = decoder.orientation().ok();
        let mut img = DynamicImage::from_decoder(decoder).ok()?;
        if let Some(o) = orientation {
            img.apply_orientation(o);
        }
        Some(img)
    })();
    let img = match decoded {
        Some(img) => img,
        None => {
            let p = bib_carver::raster_preview::transcode_preview_to_png(ext, bytes, size)?;
            let mut reader = ImageReader::with_format(
                Cursor::new(p.bytes.as_slice()),
                match p.mime {
                    "image/jpeg" => ImageFormat::Jpeg,
                    _ => ImageFormat::Png,
                },
            );
            reader.limits(limits);
            reader.decode().ok()?
        }
    };
    encode_thumb(img, size)
}

/// Scales an image down to `size` and encodes it (JPEG, or PNG when it has
/// transparent pixels).
fn encode_thumb(img: image::DynamicImage, size: u32) -> Option<GridThumb> {
    use image::ImageFormat;
    if img.width() == 0 || img.height() == 0 {
        return None;
    }
    let img = if img.width() > size || img.height() > size {
        img.thumbnail(size, size)
    } else {
        img
    };
    let mut out = Vec::new();
    // Decoders often hand back RGBA for fully opaque images: only real transparency
    // needs a PNG (checked on the already-small thumbnail).
    let transparent = img.color().has_alpha() && img.to_rgba8().pixels().any(|p| p[3] < u8::MAX);
    if transparent {
        img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .ok()?;
        return Some(GridThumb {
            mime: "image/png",
            bytes: out,
        });
    }
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, THUMB_JPEG_QUALITY)
        .encode_image(&img.to_rgb8())
        .ok()?;
    Some(GridThumb {
        mime: "image/jpeg",
        bytes: out,
    })
}

/// A JPEG's EXIF thumbnail when it is big enough for a `size` tile (at least half of
/// it: tiles are drawn at half their pixel size on high-density screens), rotated to
/// the image's EXIF orientation (the thumbnail itself carries none).
fn exif_thumb(head: &[u8], size: u32) -> Option<GridThumb> {
    let (thumb, orientation) = media::jpeg_exif_thumbnail(head)?;
    let (w, h, _) = media::image_info(thumb)?;
    if w.max(h) > EXIF_THUMB_MAX_DIM || w.max(h).saturating_mul(2) < size {
        return None;
    }
    match orientation.and_then(image::metadata::Orientation::from_exif) {
        None | Some(image::metadata::Orientation::NoTransforms) => Some(GridThumb {
            mime: "image/jpeg",
            bytes: thumb.to_vec(),
        }),
        Some(o) => {
            let mut limits = image::Limits::default();
            limits.max_alloc = Some(EXIF_THUMB_DECODE_MAX_ALLOC);
            let mut reader =
                image::ImageReader::with_format(Cursor::new(thumb), image::ImageFormat::Jpeg);
            reader.limits(limits);
            let mut img = reader.decode().ok()?;
            img.apply_orientation(o);
            encode_thumb(img, size)
        }
    }
}

/// What every preview arm needs: the scan, its view, the entry and what is known of
/// its content.
pub(super) struct PreviewJob<'a> {
    pub(super) h: &'a ScanHandle,
    pub(super) view: &'a View,
    pub(super) creds: Option<&'a UnlockCredentials>,
    pub(super) e: &'a SessionEntry,
    pub(super) ext: String,
    pub(super) kind: PreviewKind,
    /// The content status already known (stored, or implied), if any.
    pub(super) pre_status: Option<EngineContentStatus>,
    pub(super) is_running: bool,
}

impl PreviewJob<'_> {
    /// The known status, else one classified from the whole content in `bytes`.
    fn status_from(&self, bytes: &[u8]) -> EngineContentStatus {
        self.pre_status
            .unwrap_or_else(|| Backend::classify_from_full_bytes(self.e, bytes))
    }

    /// The known status, else one probed from the head and tail of the content.
    fn probe_status(&self, ctx: &RecoveryContext) -> EngineContentStatus {
        self.pre_status
            .unwrap_or_else(|| verify_entry_content(ctx, self.e))
    }

    /// The whole content when it is at most `full_limit` bytes (classified from it),
    /// else the status probed and the first `head_cap` bytes (nothing once the blocks
    /// are known to be zeroed).
    fn full_or_head(
        &self,
        ctx: &RecoveryContext,
        full_limit: u64,
        head_cap: u64,
    ) -> (EngineContentStatus, Vec<u8>) {
        if self.e.size <= full_limit {
            let full = read_head(ctx, self.e.id, self.e.size, u64::MAX);
            return (self.status_from(&full), full);
        }
        let st = self.probe_status(ctx);
        if st == EngineContentStatus::ZeroedTrim {
            return (st, Vec::new());
        }
        (st, read_head(ctx, self.e.id, self.e.size, head_cap))
    }
}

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

/// `true` when the content can't be parsed at all (erased, or other data now).
fn is_unusable(st: EngineContentStatus) -> bool {
    matches!(
        st,
        EngineContentStatus::ZeroedTrim | EngineContentStatus::HeaderMismatch
    )
}

/// Duration, size and codecs of an MP4/MOV entry, read through one entry reader.
fn movie_info(ctx: &RecoveryContext, id: i64, size: u64) -> Option<media::MovieInfo> {
    let reader = ctx.open_entry_reader(id).ok()?;
    media::movie_info(size, &mut |off, len| read_reader_range(&reader, off, len))
}

/// Structured previews of entries with no media preview: Office text and archive
/// listings, and the deleted rows of SQLite databases.
fn structured_preview(
    ctx: &RecoveryContext,
    e: &SessionEntry,
    ext: &str,
) -> Option<PreviewPayload> {
    if convert::has_document_preview(ext, &e.name) {
        if let Ok(Some(doc)) = ctx.document_preview(e.id) {
            return Some(convert::document_preview_payload(doc));
        }
    }
    let reader = EntryReadAt::open(ctx, e.id).ok()?;
    if matches!(
        ext,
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
        if let Ok(summary) = bib_carver::archive_peek::peek_archive(&reader, 500) {
            return Some(PreviewPayload::Text {
                language: TextLanguage::Plain,
                text: format_archive_preview(&summary),
                truncated: summary.truncated,
            });
        }
    }
    if matches!(ext, "sqlite" | "sqlite3" | "db") {
        // Cap the scan to the first 16 MiB so previewing a 500 MB database stays fast
        // without holding the session lock.
        struct BoundedReadAt<'a, R>(&'a R, u64);
        impl<R: bib_carver::ReadAt> bib_carver::ReadAt for BoundedReadAt<'_, R> {
            fn len(&self) -> u64 {
                self.0.len().min(self.1)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                let cap = self.len();
                if offset >= cap {
                    return Ok(0);
                }
                let want = usize::try_from(cap - offset)
                    .unwrap_or(usize::MAX)
                    .min(buf.len());
                self.0
                    .read_at(offset, buf.get_mut(..want).unwrap_or_default())
            }
        }
        let res = bib_carver::sqlite_carve::carve_sqlite_deleted(
            &BoundedReadAt(&reader, 16 << 20),
            None,
            200,
        );
        if res.page_size > 0 {
            return Some(PreviewPayload::Text {
                language: TextLanguage::Plain,
                text: format_sqlite_preview(&res),
                truncated: res.truncated || e.size > 16 << 20,
            });
        }
    }
    None
}

/// The `Image` payload of the preview pane.
fn image_payload(
    url: &dyn Fn(&str) -> String,
    width: u32,
    height: u32,
    format: String,
) -> PreviewPayload {
    PreviewPayload::Image {
        url: url("file"),
        width,
        height,
        format,
    }
}

fn raw_payload(raw: &RawThumbCacheEntry, url: &dyn Fn(&str) -> String) -> PreviewPayload {
    image_payload(
        url,
        raw.width.unwrap_or(0),
        raw.height.unwrap_or(0),
        format!("{} RAW", raw.source_format),
    )
}

/// `len` bytes of `bytes` at `offset` (fewer at the end, none past it).
fn slice_at(bytes: &[u8], offset: u64, len: usize) -> Vec<u8> {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let end = start.saturating_add(len).min(bytes.len());
    bytes.get(start..end).unwrap_or_default().to_vec()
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

    /// The stored row of an entry of a view.
    pub(super) fn entry_row(
        &self,
        view: &View,
        creds: Option<&UnlockCredentials>,
        id: i64,
    ) -> BridgeResult<SessionEntry> {
        view.with_session(&self.inner, creds, |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })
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
        let mut entry = fs_entry(&e, &d, vol, view.xid, parent);
        if e.kind == EntryKind::File && e.size > 0 && lock(&h.live).state != ScanState::Running {
            let creds = h.creds();
            if let Ok(report) = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
                let _io = self.inner.io_priority.enter(&h.source_path);
                Ok(bib_engine::verify_entry_deep(ctx, &e))
            }) {
                if report.verdict.is_some()
                    || report.repair_hint.is_some()
                    || report.dimensions.is_some()
                {
                    entry.verify = Some(VerifyResult {
                        verdict: report.verdict,
                        repair_hint: report.repair_hint,
                        dimensions: report.dimensions,
                    });
                }
            }
        }
        Ok(entry)
    }

    /// Runs deep structural verification (`bib_engine::verify_entry_deep`) on one entry.
    pub fn verify_entry_deep(
        &self,
        session_id: &str,
        entry_id: impl Into<EntryIdArg>,
    ) -> BridgeResult<VerifyResult> {
        let arg = entry_id.into();
        let (h, view, id) = self.entry_view(session_id, arg.as_str())?;
        let (e, _) = self.details(&h, &view, id)?;
        let creds = h.creds();
        let report = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let _io = self.inner.io_priority.enter(&h.source_path);
            Ok(bib_engine::verify_entry_deep(ctx, &e))
        })?;
        Ok(VerifyResult {
            verdict: report.verdict,
            repair_hint: report.repair_hint,
            dimensions: report.dimensions,
        })
    }

    /* -------------------------------- caches ------------------------------- */

    fn caches(&self) -> &PreviewCaches {
        &self.inner.preview_caches
    }

    fn cached_bytes(&self, session_id: &str, entry_id: &str) -> Option<Arc<[u8]>> {
        lock(&self.caches().bytes).get(&preview_key(session_id, entry_id))
    }

    /// Keeps the whole content of a small file (`bytes` must be all of it).
    fn cache_bytes(&self, session_id: &str, entry_id: &str, bytes: &[u8]) {
        if !bytes.is_empty() && bytes.len() as u64 <= PREVIEW_CACHE_MAX_BYTES {
            lock(&self.caches().bytes).insert(preview_key(session_id, entry_id), Arc::from(bytes));
        }
    }

    fn cached_transcode(&self, session_id: &str, entry_id: &str) -> Option<Arc<TranscodedPreview>> {
        lock(&self.caches().transcoded).get(&preview_key(session_id, entry_id))
    }

    fn cache_transcode(&self, session_id: &str, entry_id: &str, v: TranscodedPreview) {
        lock(&self.caches().transcoded).insert(preview_key(session_id, entry_id), Arc::new(v));
    }

    fn cached_raw(&self, session_id: &str, entry_id: &str) -> Option<Arc<RawThumbCacheEntry>> {
        lock(&self.caches().raw).get(&preview_key(session_id, entry_id))
    }

    fn cache_raw(
        &self,
        session_id: &str,
        entry_id: &str,
        raw: RawThumbCacheEntry,
    ) -> Arc<RawThumbCacheEntry> {
        let raw = Arc::new(raw);
        lock(&self.caches().raw).insert(preview_key(session_id, entry_id), Arc::clone(&raw));
        raw
    }

    /* ------------------------------- streaming ----------------------------- */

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
        if let Some(hit) = self.cached_bytes(session_id, entry_id) {
            return Ok(slice_at(&hit, offset, len));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let bytes = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(ctx.read_entry_range(id, offset, len)?)
            })?
        };
        if offset == 0 && entry_size > 0 && bytes.len() as u64 == entry_size {
            self.cache_bytes(session_id, entry_id, &bytes);
        }
        Ok(bytes)
    }

    /// Size, MIME type and preview kind of an entry, for the preview protocol.
    pub fn stream_info(&self, session_id: &str, entry_id: &str) -> BridgeResult<StreamInfo> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let e = self.entry_row(&view, h.creds().as_ref(), id)?;
        if e.kind != EntryKind::File {
            return Err(BridgeError::InvalidInput(
                "Only files can be streamed.".into(),
            ));
        }
        let is_raw_image = convert::is_camera_raw(e.extension.as_deref());
        let remux_video = convert::needs_video_remux(e.extension.as_deref());
        Ok(StreamInfo {
            size: e.size,
            mime: if is_raw_image {
                "image/jpeg"
            } else if remux_video {
                "video/mp4"
            } else {
                convert::mime_type(e.extension.as_deref())
            },
            preview: preview_kind(e.kind, e.extension.as_deref()),
            is_raw_image,
            transcode: !is_raw_image && convert::needs_raster_transcode(e.extension.as_deref()),
            remux_video,
        })
    }

    /// Remuxes a Matroska (`.mkv`) video into a bounded fast-start MP4 buffer in RAM
    /// (cached per session/entry) so `<video>` playback and thumbnails work natively
    /// across macOS, Windows, and Linux without bundling FFmpeg.
    pub(crate) fn read_remuxed_video_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Arc<[u8]>>> {
        let full_key = preview_key(session_id, entry_id);
        if let Some(hit) = lock(&self.caches().video_remux).get(&full_key) {
            return Ok(Some(hit));
        }
        let thumb_key = (session_id.to_string(), format!("{entry_id}#thumb"));
        if thumb {
            if let Some(hit) = lock(&self.caches().video_remux).get(&thumb_key) {
                return Ok(Some(hit));
            }
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = self.entry_row(&view, creds.as_ref(), id)?;
        let ext = e
            .extension
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !convert::needs_video_remux(Some(&ext)) || e.size == 0 {
            return Ok(None);
        }
        let opts = if thumb {
            bib_carver::mkv_preview::MkvRemuxOptions::thumbnail()
        } else {
            bib_carver::mkv_preview::MkvRemuxOptions::full_preview()
        };
        let remuxed = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                let reader = EntryReadAt::open(ctx, id)?;
                Ok(bib_carver::mkv_preview::remux_mkv_preview(&reader, &opts))
            })?
        };
        Ok(remuxed.map(|r| {
            let bytes: Arc<[u8]> = Arc::from(r.mp4_bytes);
            let cache_key = if thumb { thumb_key } else { full_key };
            lock(&self.caches().video_remux).insert(cache_key, Arc::clone(&bytes));
            bytes
        }))
    }

    /// A display-ready PNG (or embedded JPEG) of a TIFF, PSD, EXR, HDR, WebP, HEIC or
    /// AVIF entry, decoded once and cached. `None` when the format needs no
    /// transcoding or the data can't be decoded.
    pub(crate) fn read_transcoded_preview_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Arc<TranscodedPreview>>> {
        if let Some(hit) = self.cached_transcode(session_id, entry_id) {
            return Ok(Some(hit));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = self.entry_row(&view, creds.as_ref(), id)?;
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
        Ok(transcode(&ext, &bytes).map(|d| {
            let d = Arc::new(d);
            lock(&self.caches().transcoded)
                .insert(preview_key(session_id, entry_id), Arc::clone(&d));
            d
        }))
    }

    /// The largest embedded JPEG preview of a camera RAW entry (cached so
    /// `get_preview`, the protocol and grid thumbnails extract each RAW file once).
    pub(super) fn read_raw_preview_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Arc<RawThumbCacheEntry>>> {
        if let Some(hit) = self.cached_raw(session_id, entry_id) {
            return Ok(Some(hit));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = self.entry_row(&view, creds.as_ref(), id)?;
        if !convert::is_camera_raw(e.extension.as_deref()) {
            return Ok(None);
        }
        let extracted = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(extract_raw(ctx, id))
            })?
        };
        Ok(extracted.map(|raw| self.cache_raw(session_id, entry_id, raw)))
    }

    /// The embedded JPEG of a camera RAW entry, for the preview protocol.
    pub(crate) fn read_raw_preview_jpeg_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Vec<u8>>> {
        Ok(self
            .read_raw_preview_priority(session_id, entry_id, thumb)?
            .map(|raw| raw.jpeg_bytes.to_vec()))
    }

    /// A grid thumbnail of an image entry, at most `size` pixels on its longest side
    /// (clamped to `THUMB_MIN_SIZE..=THUMB_MAX_SIZE`): a JPEG's own EXIF thumbnail
    /// when it is big enough (one small read), else the image (or a RAW file's
    /// embedded preview) decoded and scaled down, so the webview never decodes a
    /// full-size photo per tile. `None` for other entries and undecodable data (the
    /// protocol then streams the original bytes).
    pub(crate) fn read_thumbnail_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        size: u32,
    ) -> BridgeResult<Option<(&'static str, Vec<u8>)>> {
        let size = size.clamp(THUMB_MIN_SIZE, THUMB_MAX_SIZE);
        let key = (session_id.to_string(), format!("{entry_id}@{size}"));
        let serve = |t: &GridThumb| (t.mime, t.bytes.clone());
        if let Some(hit) = lock(&self.caches().thumbs).get(&key) {
            return Ok(Some(serve(&hit)));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = self.entry_row(&view, creds.as_ref(), id)?;
        let ext = e
            .extension
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if e.kind != EntryKind::File
            || e.size == 0
            || preview_kind(e.kind, Some(&ext)) != PreviewKind::Image
        {
            return Ok(None);
        }
        let thumb = if convert::is_camera_raw(Some(&ext)) {
            match self.read_raw_preview_priority(session_id, entry_id, true)? {
                Some(raw) => scale_to_thumb(&raw.jpeg_bytes, "jpg", size),
                None => None,
            }
        } else if let Some(t) = self.cached_transcode(session_id, entry_id) {
            scale_to_thumb(&t.1, "png", size)
        } else if e.size > THUMB_MAX_SOURCE {
            None
        } else {
            let is_jpeg = matches!(ext.as_str(), "jpg" | "jpeg" | "jpe" | "jfif");
            let read = |len: u64| -> BridgeResult<Vec<u8>> {
                let _io = self.inner.io_priority.enter_for(&h.source_path, true);
                view.with_ctx_for(&self.inner, creds.as_ref(), true, |ctx| {
                    Ok(ctx.read_entry_range(id, 0, usize::try_from(len).unwrap_or(0))?)
                })
            };
            let mut found = None;
            let full = match self.cached_bytes(session_id, entry_id) {
                Some(b) => Some(b),
                None => {
                    if is_jpeg && e.size > EXIF_THUMB_PROBE {
                        found = exif_thumb(&read(EXIF_THUMB_PROBE)?, size);
                    }
                    if found.is_none() {
                        let bytes = read(e.size)?;
                        if bytes.len() as u64 == e.size {
                            self.cache_bytes(session_id, entry_id, &bytes);
                        }
                        Some(Arc::from(bytes))
                    } else {
                        None
                    }
                }
            };
            found.or_else(|| {
                let full = full?;
                is_jpeg
                    .then(|| exif_thumb(&full, size))
                    .flatten()
                    .or_else(|| scale_to_thumb(&full, &ext, size))
            })
        };
        Ok(thumb.map(|t| {
            let out = serve(&t);
            lock(&self.caches().thumbs).insert(key, Arc::new(t));
            out
        }))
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
        let e = self.entry_row(&view, creds.as_ref(), id)?;
        let ext = e
            .extension
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "mp4" | "m4v" | "mov" | "mkv") || e.size == 0 {
            return Ok(None);
        }
        let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
        view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
            if ext == "mkv" {
                let reader = EntryReadAt::open(ctx, id)?;
                return Ok(
                    bib_carver::mkv_preview::inspect_mkv(&reader).and_then(|i| i.cover_art)
                );
            }
            let reader = ctx.open_entry_reader(id)?;
            Ok(media::movie_thumbnail(e.size, &mut |off, len| {
                read_reader_range(&reader, off, len)
            }))
        })
    }

    /* ------------------------------- previews ------------------------------ */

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
        let is_running = lock(&h.live).state == ScanState::Running;
        let job = PreviewJob {
            h: &h,
            view: &view,
            creds: creds.as_ref(),
            e: &entry,
            ext: entry.extension.clone().unwrap_or_default(),
            kind: preview_kind(entry.kind, entry.extension.as_deref()),
            pre_status: stored_status.or_else(|| {
                ((!entry.deleted && is_running) || entry.carved.is_some())
                    .then_some(EngineContentStatus::Verified)
            }),
            is_running,
        };
        if let Some(early) = Self::early_reject_preview(job.pre_status, job.kind, &job.ext) {
            return Ok(early);
        }
        // RAM cache hits: zero disk I/O, zero `View` ctx lock, zero `DeviceGate`.
        if job.kind == PreviewKind::Image {
            if let Some(hit) = self.cached_image_preview(&job, session_id, entry_id, &url) {
                return Ok(hit);
            }
        }
        Ok(
            match self.build_preview_unlocked(&job, session_id, entry_id, &url) {
                Ok(p) => p,
                Err(BridgeError::Unsupported(m)) => PreviewPayload::None { reason: m },
                Err(e) => PreviewPayload::None {
                    reason: format!("This file can't be read right now: {e}"),
                },
            },
        )
    }

    /// The image preview of an entry served from the RAM caches, if they hold it.
    fn cached_image_preview(
        &self,
        job: &PreviewJob<'_>,
        session_id: &str,
        entry_id: &str,
        url: &dyn Fn(&str) -> String,
    ) -> Option<PreviewPayload> {
        let ext = job.ext.as_str();
        if convert::is_camera_raw(Some(ext)) {
            let raw = self.cached_raw(session_id, entry_id)?;
            return Some(raw_payload(&raw, url));
        }
        if convert::needs_raster_transcode(Some(ext)) && job.e.size <= TRANSCODE_MAX_SOURCE {
            let t = self.cached_transcode(session_id, entry_id)?;
            return Some(image_payload(url, t.2, t.3, ext.to_ascii_uppercase()));
        }
        if job.e.size > PREVIEW_CACHE_MAX_BYTES {
            return None;
        }
        let bytes = self.cached_bytes(session_id, entry_id)?;
        let status = job.pre_status.unwrap_or_else(|| {
            let s = Self::classify_from_full_bytes(job.e, &bytes);
            self.persist_content_status(job.view, job.creds, job.is_running, job.e.id, s);
            s
        });
        Some(
            Self::early_reject_preview(Some(status), job.kind, ext)
                .unwrap_or_else(|| Self::finalize_raster_preview(&bytes, ext, status, url)),
        )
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
        image_payload(url, width, height, format)
    }

    /// Runs `read` under the drive's interactive gate and the view's recovery context
    /// (both released before any decoding), stores a newly classified content status,
    /// and turns a status that rules the preview out into the payload explaining why.
    fn read_and_classify<T>(
        &self,
        job: &PreviewJob<'_>,
        read: impl FnOnce(&RecoveryContext) -> BridgeResult<(EngineContentStatus, T)>,
    ) -> BridgeResult<Result<(EngineContentStatus, T), PreviewPayload>> {
        let (status, value) = {
            let _io = self.inner.io_priority.enter(&job.h.source_path);
            job.view.with_ctx(&self.inner, job.creds, read)?
        };
        if job.pre_status.is_none() {
            self.persist_content_status(job.view, job.creds, job.is_running, job.e.id, status);
        }
        Ok(
            match Self::early_reject_preview(Some(status), job.kind, &job.ext) {
                Some(early) => Err(early),
                None => Ok((status, value)),
            },
        )
    }

    /// Reads the minimal bytes needed under `DeviceGate` + `View::interactive_conn`, then
    /// drops both BEFORE running CPU-heavy decoding, PNG transcoding, or parsing.
    pub(super) fn build_preview_unlocked(
        &self,
        job: &PreviewJob<'_>,
        session_id: &str,
        entry_id: &str,
        url: &dyn Fn(&str) -> String,
    ) -> BridgeResult<PreviewPayload> {
        let e = job.e;
        let ext = job.ext.as_str();
        let id = e.id;
        macro_rules! classified {
            ($read:expr) => {
                match self.read_and_classify(job, $read)? {
                    Ok(v) => v,
                    Err(early) => return Ok(early),
                }
            };
        }

        match job.kind {
            PreviewKind::Image if convert::is_camera_raw(Some(ext)) => {
                let (_, raw) = classified!(|ctx| {
                    let st = job.probe_status(ctx);
                    Ok((
                        st,
                        (st != EngineContentStatus::ZeroedTrim)
                            .then(|| extract_raw(ctx, id))
                            .flatten(),
                    ))
                });
                Ok(match raw {
                    Some(raw) => raw_payload(&self.cache_raw(session_id, entry_id, raw), url),
                    None => PreviewPayload::None {
                        reason: format!(
                            "No embedded JPEG preview was found in this .{} RAW file. Recover it to open it.",
                            ext.to_ascii_uppercase()
                        ),
                    },
                })
            }

            PreviewKind::Image
                if convert::needs_raster_transcode(Some(ext)) && e.size <= TRANSCODE_MAX_SOURCE =>
            {
                // One disk read under the gate, then decode and encode without it.
                let (status, bytes) = classified!(|ctx| {
                    let bytes = read_head(ctx, id, e.size, u64::MAX);
                    Ok((job.status_from(&bytes), bytes))
                });
                if let Some(v) = transcode(ext, &bytes) {
                    let (width, height) = (v.2, v.3);
                    self.cache_transcode(session_id, entry_id, v);
                    return Ok(image_payload(url, width, height, ext.to_ascii_uppercase()));
                }
                if !matches!(ext, "webp" | "avif" | "heic" | "heif" | "tif" | "tiff") {
                    return Ok(PreviewPayload::None {
                        reason: format!(
                            "This .{ext} file couldn't be decoded for a preview; it may be \
                             damaged or use an unsupported variant. Recover it to open it."
                        ),
                    });
                }
                if bytes.len() as u64 == e.size {
                    self.cache_bytes(session_id, entry_id, &bytes);
                }
                Ok(Self::finalize_raster_preview(&bytes, ext, status, url))
            }

            // Regular raster image (JPEG, PNG, GIF, BMP, WebP, ...): files up to 4 MiB are
            // read whole ONCE (classified from the same buffer, with no extra head/tail
            // seeks) and kept in RAM; larger ones only need their header.
            PreviewKind::Image => {
                let (status, bytes) = classified!(|ctx| Ok(job.full_or_head(
                    ctx,
                    PREVIEW_CACHE_MAX_BYTES,
                    256 << 10
                )));
                if bytes.len() as u64 == e.size {
                    self.cache_bytes(session_id, entry_id, &bytes);
                }
                Ok(Self::finalize_raster_preview(&bytes, ext, status, url))
            }

            PreviewKind::Text => {
                let (status, bytes) = classified!(|ctx| Ok(job.full_or_head(
                    ctx,
                    MAX_TEXT_PREVIEW,
                    MAX_TEXT_PREVIEW
                )));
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
                let language = match ext {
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
                let (_, probe) = classified!(|ctx| {
                    let mut buf = read_head(ctx, id, e.size, PDF_PROBE);
                    let tail = (e.size > PDF_PROBE)
                        .then(|| {
                            ctx.read_entry_range(id, e.size - PDF_PROBE, PDF_PROBE as usize)
                                .ok()
                        })
                        .flatten();
                    let st = job.pre_status.unwrap_or_else(|| {
                        let n = bib_engine::verify::PROBE_LEN;
                        let head = buf.get(..buf.len().min(n)).unwrap_or(&buf);
                        let last = tail.as_deref().unwrap_or(&buf);
                        let last = last.get(last.len().saturating_sub(n)..).unwrap_or(last);
                        bib_engine::verify::classify_content(
                            e.extension.as_deref(),
                            e.deleted,
                            head,
                            last,
                        )
                    });
                    if let Some(t) = tail {
                        buf.extend_from_slice(&t);
                    }
                    Ok((st, buf))
                });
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

            PreviewKind::Video if ext == "mkv" => {
                let (_, info) = classified!(|ctx| {
                    let st = job.probe_status(ctx);
                    if is_unusable(st) {
                        return Ok((st, None));
                    }
                    let reader = EntryReadAt::open(ctx, id)?;
                    Ok((st, bib_carver::mkv_preview::inspect_mkv(&reader)))
                });
                let playable = info.as_ref().is_some_and(|i| i.playable_preview);
                let codec = info
                    .as_ref()
                    .and_then(|i| match (&i.video_codec, &i.audio_codec) {
                        (Some(v), Some(a)) => Some(format!("{v} · {a}")),
                        (Some(v), None) => Some(v.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "MKV".into());
                Ok(PreviewPayload::Video {
                    url: playable.then(|| url("file")),
                    poster_url: url("thumb"),
                    duration_sec: info.as_ref().map_or(0.0, |i| i.duration_sec),
                    width: info.as_ref().map_or(0, |i| i.width),
                    height: info.as_ref().map_or(0, |i| i.height),
                    codec,
                    damaged: Vec::new(),
                })
            }

            PreviewKind::Video => {
                let (_, info) = classified!(|ctx| {
                    let st = job.probe_status(ctx);
                    if is_unusable(st) || !matches!(ext, "mp4" | "m4v" | "mov") {
                        return Ok((st, None));
                    }
                    Ok((st, movie_info(ctx, id, e.size)))
                });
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
                let is_mp4_audio = matches!(ext, "m4a" | "aac" | "mp4");
                let (_, (head, movie)) = classified!(|ctx| {
                    let st = job.probe_status(ctx);
                    if is_unusable(st) {
                        return Ok((st, (Vec::new(), None)));
                    }
                    let head = read_head(ctx, id, e.size, 1 << 20);
                    let movie = if is_mp4_audio {
                        movie_info(ctx, id, e.size)
                    } else {
                        None
                    };
                    Ok((st, (head, movie)))
                });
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
                    media::audio_info(&head, e.size).unwrap_or((0.0, ext.to_ascii_uppercase()))
                };
                Ok(PreviewPayload::Audio {
                    url: Some(url("file")),
                    duration_sec: duration,
                    codec,
                    peaks: if ext == "wav" {
                        media::wav_peaks(&head, 64)
                    } else {
                        Vec::new()
                    },
                    damaged: Vec::new(),
                })
            }

            PreviewKind::None => {
                let (_, payload) = classified!(|ctx| {
                    let st = job.probe_status(ctx);
                    if st == EngineContentStatus::ZeroedTrim {
                        return Ok((st, None));
                    }
                    Ok((st, structured_preview(ctx, e, ext)))
                });
                Ok(payload.unwrap_or_else(|| PreviewPayload::None {
                    reason: if ext.is_empty() {
                        "There's no built-in preview for this file. Recover it to open it.".into()
                    } else {
                        format!(
                            "There's no built-in preview for .{ext} files. Recover it to open it \
                             with its app."
                        )
                    },
                }))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([x as u8, y as u8, 128]));
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90)
            .encode_image(&img)
            .unwrap();
        out
    }

    fn dims(t: &GridThumb) -> (u32, u32) {
        let img = image::load_from_memory(&t.bytes).unwrap();
        (img.width(), img.height())
    }

    #[test]
    fn images_are_scaled_down_never_up_and_keep_transparency() {
        let t = scale_to_thumb(&jpeg(800, 400), "jpg", 200).unwrap();
        assert_eq!(t.mime, "image/jpeg");
        assert_eq!(dims(&t), (200, 100));
        let t = scale_to_thumb(&jpeg(40, 30), "jpg", 200).unwrap();
        assert_eq!(dims(&t), (40, 30));

        let rgba = image::RgbaImage::from_pixel(300, 300, image::Rgba([10, 20, 30, 40]));
        let mut png = Vec::new();
        rgba.write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let t = scale_to_thumb(&png, "png", 64).unwrap();
        assert_eq!(t.mime, "image/png");
        assert_eq!(dims(&t), (64, 64));

        assert!(scale_to_thumb(b"not an image at all", "jpg", 64).is_none());
    }

    #[test]
    fn exif_thumbnails_are_used_when_big_enough_and_rotated_upright() {
        let small = jpeg(160, 120);
        let photo = media::tests::jpeg_with_exif_thumb(true, 1, &small);
        let t = exif_thumb(&photo, 300).unwrap();
        assert_eq!(t.bytes, small, "an upright thumbnail is served as is");
        // Too small for a 512 tile (even at half density): decode the photo instead.
        assert!(exif_thumb(&photo, 512).is_none());
        // Orientation 6 (rotate 90° clockwise) swaps width and height.
        let rotated = media::tests::jpeg_with_exif_thumb(false, 6, &small);
        assert_eq!(dims(&exif_thumb(&rotated, 300).unwrap()), (120, 160));
        assert!(exif_thumb(&small, 64).is_none(), "no EXIF block");
    }

    #[test]
    fn exif_thumb_rejects_oversized_dimensions() {
        // Minimal JPEG header advertising 5000x100 in SOF0 (exceeds EXIF_THUMB_MAX_DIM).
        let huge_sof = [
            0xFF, 0xD8, // SOI
            0xFF, 0xC0, 0x00, 0x0B, // SOF0, length 11
            0x08, // 8-bit precision
            0x00, 0x64, // height = 100
            0x13, 0x88, // width = 5000
            0x01, 0x01, 0x11, 0x00, // 1 component
            0xFF, 0xD9, // EOI
        ];
        assert_eq!(media::image_info(&huge_sof), Some((5000, 100, "JPEG")));
        let photo_upright = media::tests::jpeg_with_exif_thumb(true, 1, &huge_sof);
        assert!(exif_thumb(&photo_upright, 256).is_none());
        let photo_rotated = media::tests::jpeg_with_exif_thumb(true, 6, &huge_sof);
        assert!(exif_thumb(&photo_rotated, 256).is_none());
    }

    #[test]
    fn preview_caches_enforce_byte_caps_on_raw_and_transcoded() {
        let caches = PreviewCaches::new();

        // RAW cache: 64 MiB byte cap across up to 16 entries.
        {
            let mut raw = lock(&caches.raw);
            for i in 0..6u32 {
                raw.insert(
                    ("s".into(), format!("r{i}")),
                    Arc::new(RawThumbCacheEntry {
                        jpeg_bytes: Arc::from(vec![0u8; 16 << 20]),
                        width: Some(100),
                        height: Some(100),
                        source_format: "CR2",
                    }),
                );
            }
            assert_eq!(raw.len(), 4);
            assert_eq!(raw.weight(), RAW_CACHE_MAX_BYTES);
            // Entries > 64 MiB are not stored.
            raw.insert(
                ("s".into(), "huge".into()),
                Arc::new(RawThumbCacheEntry {
                    jpeg_bytes: Arc::from(vec![0u8; RAW_CACHE_MAX_BYTES + 1]),
                    width: None,
                    height: None,
                    source_format: "CR2",
                }),
            );
            assert!(raw.get(&("s".into(), "huge".into())).is_none());
            assert_eq!(raw.weight(), RAW_CACHE_MAX_BYTES);
        }

        // Transcoded cache: 32 MiB byte cap across up to 8 entries.
        {
            let mut tr = lock(&caches.transcoded);
            for i in 0..5u32 {
                tr.insert(
                    ("s".into(), format!("t{i}")),
                    Arc::new(("image/png", vec![0u8; 10 << 20], 100, 100)),
                );
            }
            assert_eq!(tr.len(), 3);
            assert!(tr.weight() <= TRANSCODE_CACHE_MAX_BYTES);
            tr.insert(
                ("s".into(), "huge".into()),
                Arc::new((
                    "image/png",
                    vec![0u8; TRANSCODE_CACHE_MAX_BYTES + 1],
                    100,
                    100,
                )),
            );
            assert!(tr.get(&("s".into(), "huge".into())).is_none());
            assert!(tr.weight() <= TRANSCODE_CACHE_MAX_BYTES);
        }
    }

    #[test]
    fn slices_of_cached_bytes_stop_at_the_end() {
        let b = [1u8, 2, 3, 4];
        assert_eq!(slice_at(&b, 1, 2), vec![2, 3]);
        assert_eq!(slice_at(&b, 3, 10), vec![4]);
        assert!(slice_at(&b, 9, 1).is_empty());
        assert!(slice_at(&b, u64::MAX, usize::MAX).is_empty());
    }
}
