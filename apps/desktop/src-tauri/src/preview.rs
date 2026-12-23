//! The `bib-preview` URI scheme streams recovered bytes (images, PDFs, audio and video)
//! straight from the engine to the webview, without base64 over IPC and without
//! extracting anything first.
//!
//! URL shape (the UI builds them with `convertFileSrc`, which percent-encodes the path):
//!   bib-preview://localhost/file/<session>/<entry>          full content, `Range` supported
//!   bib-preview://localhost/thumb/<session>/<entry>?size=N  grid thumbnail
//!   bib-preview://localhost/thumb-media/<session>/<entry>   low-priority ranged video stream for frame extraction
//! On Windows/Android the same paths are served from http://bib-preview.localhost/.
//!
//! [`serve`] is plain Rust (tested without a webview); [`handle`] adapts it to Tauri.

use crate::backend::{Backend, StreamInfo};
use crate::error::BridgeResult;
use crate::models::PreviewKind;

pub const SCHEME: &str = "bib-preview";

/// The label of the app's main window (`tauri.conf.json`).
pub const MAIN_WINDOW: &str = "main";

fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Prefix shared by all pop-out preview windows for `session_id`.
pub fn preview_session_prefix(session_id: &str) -> String {
    format!("preview-{:x}-", fnv1a(session_id))
}

/// The label of the pop-out preview window of one entry.
pub fn preview_label(session_id: &str, entry_id: &str) -> String {
    format!("preview-{:x}-{:x}", fnv1a(session_id), fnv1a(entry_id))
}

/// `true` when `webview_label` is allowed to inspect `(session_id, entry_id)`:
/// the main window may inspect anything; a pop-out preview window may inspect only
/// the single entry it was opened for.
pub fn is_authorized_for_entry(webview_label: &str, session_id: &str, entry_id: &str) -> bool {
    webview_label == MAIN_WINDOW || webview_label == preview_label(session_id, entry_id)
}

/// `true` when `webview_label` is the main window or any pop-out preview window for
/// `session_id`.
pub fn is_authorized_for_session(webview_label: &str, session_id: &str) -> bool {
    webview_label == MAIN_WINDOW || webview_label.starts_with(&preview_session_prefix(session_id))
}

/// Largest body of one response. Media elements and pdf.js ask for ranges and follow
/// up for the rest.
pub const MAX_CHUNK: u64 = 8 << 20;
/// Largest body of one video-thumbnail media response, keeping `<video>` frame
/// extraction bounded to small ranged reads (`moov` + first keyframe).
pub const MAX_THUMB_MEDIA_CHUNK: u64 = 2 << 20;
/// Files up to this size are sent whole when no `Range` is given.
pub const MAX_WHOLE: u64 = 64 << 20;
/// Largest image streamed directly as a grid thumbnail without blowing up webview RAM.
pub const MAX_THUMB: u64 = 16 << 20;

#[derive(Debug, PartialEq, Eq)]
pub enum PreviewRoute {
    File {
        session: String,
        entry: String,
    },
    Thumb {
        session: String,
        entry: String,
        size: u32,
    },
    ThumbMedia {
        session: String,
        entry: String,
    },
}

/// Decodes `%XX` escapes; `None` for malformed escapes or invalid UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && s != "."
        && s != ".."
}

/// Parses the request path (percent-encoded as a whole by `convertFileSrc`, so the
/// query may arrive inside the path). Only the known shapes are accepted; anything
/// else (including `..` segments) is rejected.
pub fn route(path: &str, query: Option<&str>) -> Option<PreviewRoute> {
    let decoded = percent_decode(path.trim_start_matches('/'))?;
    let (path, inner_query) = match decoded.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (decoded, None),
    };
    let query = inner_query.or_else(|| query.map(str::to_string));
    let mut parts = path.split('/');
    let kind = parts.next()?;
    let session = parts.next().filter(|s| valid_id(s))?.to_string();
    let entry = parts.next().filter(|s| valid_id(s))?.to_string();
    if parts.next().is_some() {
        return None;
    }
    match kind {
        "file" => Some(PreviewRoute::File { session, entry }),
        "thumb" => {
            let size = query
                .as_deref()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("size=")))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(256)
                .clamp(
                    crate::backend::THUMB_MIN_SIZE,
                    crate::backend::THUMB_MAX_SIZE,
                );
            Some(PreviewRoute::Thumb {
                session,
                entry,
                size,
            })
        }
        "thumb-media" => Some(PreviewRoute::ThumbMedia { session, entry }),
        _ => None,
    }
}

/// `true` when a preview request should run on the bounded low-priority thumbnail lane
/// (`execute_low_bounded`) so grid tile bursts (including `HEAD` retry probes) never
/// preempt full `/file/...` previews.
pub fn is_low_priority_request(method: &str, path: &str, query: Option<&str>) -> bool {
    (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        && matches!(
            route(path, query),
            Some(PreviewRoute::Thumb { .. } | PreviewRoute::ThumbMedia { .. })
        )
}

/// A parsed `Range: bytes=...` header against a body of `size` bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum RangeSpec {
    /// No (or an unsupported) range header: the whole body.
    Whole,
    /// Inclusive byte range.
    Bytes(u64, u64),
    /// Not satisfiable (416).
    Unsatisfiable,
}

/// Parses the first range of a `Range` header (RFC 9110 `bytes=a-b`, `a-`, `-n`).
pub fn parse_range(header: Option<&str>, size: u64) -> RangeSpec {
    let Some(h) = header else {
        return RangeSpec::Whole;
    };
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return RangeSpec::Whole;
    };
    let first = spec.split(',').next().unwrap_or("").trim();
    let Some((a, b)) = first.split_once('-') else {
        return RangeSpec::Whole;
    };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        // Suffix: the last `n` bytes.
        let Ok(n) = b.parse::<u64>() else {
            return RangeSpec::Whole;
        };
        if n == 0 || size == 0 {
            return RangeSpec::Unsatisfiable;
        }
        return RangeSpec::Bytes(size.saturating_sub(n), size - 1);
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeSpec::Whole;
    };
    if start >= size {
        return RangeSpec::Unsatisfiable;
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        match b.parse::<u64>() {
            Ok(e) if e >= start => e.min(size - 1),
            _ => return RangeSpec::Whole,
        }
    };
    RangeSpec::Bytes(start, end)
}

/// The parts of a request [`serve`] looks at.
#[derive(Debug, Clone, Copy)]
pub struct PreviewRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub range: Option<&'a str>,
    /// The request's `Origin` header (CORS is granted only to the app's own pages).
    pub origin: Option<&'a str>,
}

/// A protocol response, independent of the HTTP library.
#[derive(Debug)]
pub struct PreviewResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl PreviewResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Origins of BringItBack's own pages: `tauri://localhost` (macOS, Linux),
/// `http(s)://tauri.localhost` (Windows), and the Vite dev server in debug builds.
pub fn is_allowed_origin(origin: &str) -> bool {
    matches!(
        origin,
        "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
    ) || (cfg!(debug_assertions) && origin == "http://localhost:1420")
}

/// Adds the CORS headers for `origin` when it is one of the app's own pages. Media
/// is loaded cross-origin (app page, `bib-preview` resource); any other origin gets no
/// `Access-Control-Allow-Origin`, so no other page can read recovered bytes.
fn apply_cors(r: &mut PreviewResponse, origin: Option<&str>) {
    r.headers.push(("Vary", "Origin".into()));
    if let Some(o) = origin.filter(|o| is_allowed_origin(o)) {
        r.headers
            .push(("Access-Control-Allow-Origin", o.to_string()));
        r.headers.push((
            "Access-Control-Expose-Headers",
            "Content-Range, Accept-Ranges, Content-Length".into(),
        ));
    }
}

fn base_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cross-Origin-Resource-Policy", "cross-origin".into()),
        (
            "Content-Security-Policy",
            "default-src 'none'; sandbox".into(),
        ),
        ("X-Content-Type-Options", "nosniff".into()),
        ("Cache-Control", "no-store".into()),
    ]
}

fn text(status: u16, body: &str) -> PreviewResponse {
    let mut headers = base_headers();
    headers.push(("Content-Type", "text/plain; charset=utf-8".into()));
    headers.push(("Content-Length", body.len().to_string()));
    PreviewResponse {
        status,
        headers,
        body: body.as_bytes().to_vec(),
    }
}

/// A whole image body (headers only for `HEAD`).
fn image(mime: &str, bytes: Vec<u8>, head_only: bool) -> PreviewResponse {
    let mut headers = base_headers();
    headers.push(("Content-Type", mime.into()));
    headers.push(("Content-Length", bytes.len().to_string()));
    PreviewResponse {
        status: 200,
        headers,
        body: if head_only { Vec::new() } else { bytes },
    }
}

const VIDEO_POSTER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 90"><rect width="160" height="90" fill="#1f2328"/><circle cx="80" cy="45" r="20" fill="#ffffff" fill-opacity="0.18"/><path d="M73 34 L93 45 L73 56 Z" fill="#ffffff" fill-opacity="0.85"/></svg>"##;

/// Runs `f`, turning a panic (a decoder or parser bug on corrupt recovered data) into
/// a 500 response, so the webview always gets an answer instead of waiting forever.
pub fn guarded(f: impl FnOnce() -> PreviewResponse) -> PreviewResponse {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| text(500, "This file couldn't be previewed (internal error)."))
}

/// The answer to a thumbnail request shed by a full queue: `503` with `Retry-After`,
/// which the grid retries while the tile is still on screen.
pub fn busy_response(origin: Option<&str>) -> PreviewResponse {
    let mut r = text(503, "Thumbnail queue busy");
    r.headers.push(("Retry-After", "1".into()));
    apply_cors(&mut r, origin);
    r
}

/// `true` when a grid thumbnail of this entry would read too much: images are scaled
/// by the webview from the original, and transcoded formats (TIFF, PSD, EXR, HEIC, ...)
/// are decoded from the whole file, so both are capped at [`MAX_THUMB`]. Camera RAW
/// files stream only their embedded preview, and videos get a poster, so neither is.
pub fn thumb_too_large(info: &crate::backend::StreamInfo) -> bool {
    !info.is_raw_image && info.preview != PreviewKind::Video && info.size > MAX_THUMB
}

/// A ready-to-serve image: `(mime, bytes)`.
type Served = (&'static str, Vec<u8>);

/// Internal storage adapter so [`serve_unguarded`] can be unit-tested without mounting
/// a real disk image.
trait PreviewStore {
    fn stream_info(&self, session: &str, entry: &str) -> BridgeResult<StreamInfo>;
    fn read_raw_preview_jpeg_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Vec<u8>>>;
    fn read_transcoded_preview_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Served>>;
    fn read_video_embedded_thumb_priority(
        &self,
        _session: &str,
        _entry: &str,
        _thumb: bool,
    ) -> BridgeResult<Option<Served>> {
        Ok(None)
    }
    fn read_remuxed_video_priority(
        &self,
        _session: &str,
        _entry: &str,
        _thumb: bool,
    ) -> BridgeResult<Option<std::sync::Arc<[u8]>>> {
        Ok(None)
    }
    /// A downscaled grid thumbnail of an image; `None` to stream the original.
    fn read_thumbnail_priority(
        &self,
        _session: &str,
        _entry: &str,
        _size: u32,
    ) -> BridgeResult<Option<Served>> {
        Ok(None)
    }
    fn read_entry_priority(
        &self,
        session: &str,
        entry: &str,
        offset: u64,
        len: usize,
        thumb: bool,
        entry_size: u64,
    ) -> BridgeResult<Vec<u8>>;
}

impl PreviewStore for Backend {
    fn stream_info(&self, session: &str, entry: &str) -> BridgeResult<StreamInfo> {
        Backend::stream_info(self, session, entry)
    }

    fn read_raw_preview_jpeg_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Vec<u8>>> {
        Backend::read_raw_preview_jpeg_priority(self, session, entry, thumb)
    }

    fn read_transcoded_preview_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Served>> {
        Ok(
            Backend::read_transcoded_preview_priority(self, session, entry, thumb)?
                .map(|t| (t.0, t.1.clone())),
        )
    }

    fn read_video_embedded_thumb_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Served>> {
        Backend::read_video_embedded_thumb_priority(self, session, entry, thumb)
    }

    fn read_remuxed_video_priority(
        &self,
        session: &str,
        entry: &str,
        thumb: bool,
    ) -> BridgeResult<Option<std::sync::Arc<[u8]>>> {
        Backend::read_remuxed_video_priority(self, session, entry, thumb)
    }

    fn read_thumbnail_priority(
        &self,
        session: &str,
        entry: &str,
        size: u32,
    ) -> BridgeResult<Option<Served>> {
        Backend::read_thumbnail_priority(self, session, entry, size)
    }

    fn read_entry_priority(
        &self,
        session: &str,
        entry: &str,
        offset: u64,
        len: usize,
        thumb: bool,
        entry_size: u64,
    ) -> BridgeResult<Vec<u8>> {
        Backend::read_entry_priority(self, session, entry, offset, len, thumb, entry_size)
    }
}

/// Answers one protocol request (a panic while answering becomes a 500).
pub fn serve(backend: &Backend, req: PreviewRequest<'_>) -> PreviewResponse {
    let mut r = guarded(|| serve_unguarded(backend, None, req));
    apply_cors(&mut r, req.origin);
    r
}

/// Like [`serve`], enforcing that a pop-out preview webview (`preview-*`) may only
/// fetch its own `(session, entry)` while the main window may fetch any entry.
pub fn serve_for_webview(
    backend: &Backend,
    webview_label: &str,
    req: PreviewRequest<'_>,
) -> PreviewResponse {
    let mut r = guarded(|| serve_unguarded(backend, Some(webview_label), req));
    apply_cors(&mut r, req.origin);
    r
}

fn serve_unguarded(
    backend: &dyn PreviewStore,
    webview_label: Option<&str>,
    req: PreviewRequest<'_>,
) -> PreviewResponse {
    if req.method.eq_ignore_ascii_case("OPTIONS") {
        let mut headers = base_headers();
        headers.push(("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS".into()));
        headers.push(("Access-Control-Allow-Headers", "Range".into()));
        headers.push(("Access-Control-Max-Age", "600".into()));
        return PreviewResponse {
            status: 204,
            headers,
            body: Vec::new(),
        };
    }
    let head_only = req.method.eq_ignore_ascii_case("HEAD");
    if !head_only && !req.method.eq_ignore_ascii_case("GET") {
        return text(405, "Method not allowed");
    }
    let Some(route) = route(req.path, req.query) else {
        return text(404, "Unknown preview path");
    };
    let (session, entry, thumb_size, is_thumb_media) = match &route {
        PreviewRoute::File { session, entry } => (session, entry, None, false),
        PreviewRoute::Thumb {
            session,
            entry,
            size,
        } => (session, entry, Some(*size), false),
        PreviewRoute::ThumbMedia { session, entry } => (session, entry, None, true),
    };
    if let Some(label) = webview_label {
        if !is_authorized_for_entry(label, session, entry) {
            return text(403, "This preview window may only view its own file.");
        }
    }
    let is_thumb_image = thumb_size.is_some();
    let low_priority_read = is_thumb_image || is_thumb_media;
    let info = match backend.stream_info(session, entry) {
        Ok(i) => i,
        Err(e) => return text(404, &e.to_string()),
    };
    if is_thumb_media {
        if info.preview != PreviewKind::Video {
            return text(404, "Not a video file");
        }
    } else {
        // Check the thumbnail budget before anything is read or decoded: a grid of large
        // TIFF / PSD / EXR / HEIC files must never pull up to TRANSCODE_MAX_SOURCE each
        // into memory just to draw small tiles.
        if is_thumb_image && thumb_too_large(&info) {
            return text(404, "Too large for a thumbnail");
        }
        // Grid tiles get a small JPEG/PNG decoded and scaled here (or a photo's EXIF
        // thumbnail), never the full-size original for the webview to decode.
        // Skip expensive disk reads + raster decoding on `HEAD` probes (used by the UI
        // to detect 503 vs 404 on thumbnail retries).
        if head_only && is_thumb_image {
            return match info.preview {
                PreviewKind::Image => image(info.mime, Vec::new(), true),
                PreviewKind::Video => image("image/svg+xml", Vec::new(), true),
                _ => text(404, "No thumbnail for this file"),
            };
        }
        if let (Some(size), PreviewKind::Image) = (thumb_size, info.preview) {
            if let Ok(Some((mime, bytes))) = backend.read_thumbnail_priority(session, entry, size) {
                return image(mime, bytes, head_only);
            }
        }
        if info.is_raw_image {
            return match backend.read_raw_preview_jpeg_priority(session, entry, is_thumb_image) {
                Ok(Some(jpeg)) => image("image/jpeg", jpeg, head_only),
                Ok(None) => text(404, "No embedded preview in this RAW file"),
                Err(e) => text(404, &e.to_string()),
            };
        }
        if info.transcode {
            match backend.read_transcoded_preview_priority(session, entry, is_thumb_image) {
                Ok(Some((mime, bytes))) => {
                    return image(mime, bytes, head_only);
                }
                // Not decodable: fall back to the original bytes (WebP/AVIF/HEIC/TIFF render
                // natively in some webviews).
                Ok(None) => {}
                Err(e) => return text(404, &e.to_string()),
            }
        }
        if is_thumb_image {
            match info.preview {
                // The webview scales the original (size capped above, so giant uncompressed
                // images never exhaust webview memory when scrolling a photo grid).
                PreviewKind::Image => {}
                PreviewKind::Video => {
                    if let Ok(Some((mime, bytes))) =
                        backend.read_video_embedded_thumb_priority(session, entry, true)
                    {
                        return image(mime, bytes, head_only);
                    }
                    let mut headers = base_headers();
                    headers.push(("Content-Type", "image/svg+xml".into()));
                    headers.push(("Content-Length", VIDEO_POSTER.len().to_string()));
                    return PreviewResponse {
                        status: 200,
                        headers,
                        body: if head_only {
                            Vec::new()
                        } else {
                            VIDEO_POSTER.as_bytes().to_vec()
                        },
                    };
                }
                _ => return text(404, "No thumbnail for this file"),
            }
        }
    }
    if info.remux_video && !is_thumb_image {
        let mp4 = match backend.read_remuxed_video_priority(session, entry, is_thumb_media) {
            Ok(Some(b)) => b,
            Ok(None) => return text(404, "No playable preview for this video"),
            Err(e) => return text(500, &e.to_string()),
        };
        let size = mp4.len() as u64;
        let range = parse_range(req.range, size);
        let (max_chunk, max_whole) = if is_thumb_media {
            (MAX_THUMB_MEDIA_CHUNK, MAX_THUMB_MEDIA_CHUNK)
        } else {
            (MAX_CHUNK, MAX_WHOLE)
        };
        let (status, start, end) = match range {
            RangeSpec::Unsatisfiable => {
                let mut r = text(416, "Range not satisfiable");
                r.headers.push(("Content-Range", format!("bytes */{size}")));
                r.headers.push(("Accept-Ranges", "bytes".into()));
                return r;
            }
            RangeSpec::Bytes(a, b) => (206, a, b.min(a.saturating_add(max_chunk - 1))),
            RangeSpec::Whole if size == 0 => (200, 0, 0),
            RangeSpec::Whole if size <= max_whole => (200, 0, size - 1),
            RangeSpec::Whole => (206, 0, max_chunk - 1),
        };
        let len = if size == 0 { 0 } else { end - start + 1 };
        let body = if head_only || len == 0 {
            Vec::new()
        } else {
            let s = usize::try_from(start).unwrap_or(mp4.len()).min(mp4.len());
            let e = s
                .saturating_add(usize::try_from(len).unwrap_or(0))
                .min(mp4.len());
            mp4.get(s..e).unwrap_or_default().to_vec()
        };
        let sent = if head_only { len } else { body.len() as u64 };
        let mut headers = base_headers();
        headers.push(("Content-Type", "video/mp4".into()));
        headers.push(("Accept-Ranges", "bytes".into()));
        headers.push(("Content-Length", sent.to_string()));
        if status == 206 && sent > 0 {
            headers.push((
                "Content-Range",
                format!("bytes {start}-{}/{size}", start + sent - 1),
            ));
        }
        return PreviewResponse {
            status,
            headers,
            body,
        };
    }
    let size = info.size;
    let range = if is_thumb_image {
        RangeSpec::Whole
    } else {
        parse_range(req.range, size)
    };
    let (max_chunk, max_whole) = if is_thumb_media {
        (MAX_THUMB_MEDIA_CHUNK, MAX_THUMB_MEDIA_CHUNK)
    } else {
        (MAX_CHUNK, MAX_WHOLE)
    };
    let (status, start, end) = match range {
        RangeSpec::Unsatisfiable => {
            let mut r = text(416, "Range not satisfiable");
            r.headers.push(("Content-Range", format!("bytes */{size}")));
            r.headers.push(("Accept-Ranges", "bytes".into()));
            return r;
        }
        RangeSpec::Bytes(a, b) => (206, a, b.min(a.saturating_add(max_chunk - 1))),
        RangeSpec::Whole if size == 0 => (200, 0, 0),
        RangeSpec::Whole if size <= max_whole => (200, 0, size - 1),
        // Too large to send whole: start a ranged exchange.
        RangeSpec::Whole => (206, 0, max_chunk - 1),
    };
    let len = if size == 0 { 0 } else { end - start + 1 };
    let body = if head_only || len == 0 {
        Vec::new()
    } else {
        match backend.read_entry_priority(
            session,
            entry,
            start,
            usize::try_from(len).unwrap_or(0),
            low_priority_read,
            size,
        ) {
            Ok(b) => b,
            Err(e) => return text(500, &e.to_string()),
        }
    };
    // The content may end early (damaged or shorter than recorded): say what was sent.
    let sent = if head_only { len } else { body.len() as u64 };
    let mut headers = base_headers();
    // For images starting at byte 0, prefer sniffed magic MIME so misnamed photos still
    // decode in the webview (best-effort preview).
    let mime = if info.preview == PreviewKind::Image && start == 0 {
        crate::backend::media::sniff_image_mime(&body).unwrap_or(info.mime)
    } else {
        info.mime
    };
    headers.push(("Content-Type", mime.into()));
    headers.push(("Accept-Ranges", "bytes".into()));
    headers.push(("Content-Length", sent.to_string()));
    if status == 206 && sent > 0 {
        headers.push((
            "Content-Range",
            format!("bytes {start}-{}/{size}", start + sent - 1),
        ));
    }
    PreviewResponse {
        status,
        headers,
        body,
    }
}

/// Preview requests served at once. Engine reads can be slow on failing drives, so
/// they never run on the protocol thread; a burst of grid thumbnails queues for these
/// workers instead of spawning (and parking) one OS thread per request.
pub const MAX_CONCURRENT_PREVIEWS: usize = 6;
/// Maximum queued low-priority grid thumbnails; further requests are shed at once
/// (with a 503 response) so scrolling past hundreds of tiles never builds an unbounded
/// backlog behind slow drives.
pub const MAX_QUEUED_THUMBS: usize = 64;

type PoolJob = Box<dyn FnOnce() + Send + 'static>;

struct LowTask {
    job: PoolJob,
    on_shed: PoolJob,
}

struct PoolState {
    high: std::collections::VecDeque<PoolJob>,
    low: std::collections::VecDeque<LowTask>,
    active_low: usize,
    max_low: usize,
    closed: bool,
}

struct PoolShared {
    state: std::sync::Mutex<PoolState>,
    cv: std::sync::Condvar,
}

struct ActiveLowGuard<'a> {
    shared: &'a PoolShared,
}

impl Drop for ActiveLowGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        st.active_low = st.active_low.saturating_sub(1);
        self.shared.cv.notify_one();
    }
}

/// A fixed set of worker threads fed by two priority lanes (`high` for full `/file/...`
/// previews and metadata, `low` for `/thumb/...` grid tiles). At most a fraction of the
/// workers execute low-priority thumbnails concurrently so interactive full previews
/// start immediately even during a 50-thumbnail storm. A panicking job never takes its
/// worker down.
pub struct WorkerPool {
    shared: std::sync::Arc<PoolShared>,
    workers: usize,
}

impl WorkerPool {
    /// Starts up to `workers` threads named `<name>-<n>`.
    pub fn new(workers: usize, name: &str) -> Self {
        let target = workers.max(1);
        // Reserve the majority of workers for high-priority interactive requests when
        // multiple workers exist so a clicked photo never waits for an in-flight thumb.
        let max_low = if target <= 2 { 1 } else { (target / 2).min(2) };
        let shared = std::sync::Arc::new(PoolShared {
            state: std::sync::Mutex::new(PoolState {
                high: std::collections::VecDeque::new(),
                low: std::collections::VecDeque::new(),
                active_low: 0,
                max_low,
                closed: false,
            }),
            cv: std::sync::Condvar::new(),
        });
        let mut started = 0;
        for i in 0..target {
            let shared = std::sync::Arc::clone(&shared);
            let spawned = std::thread::Builder::new()
                .name(format!("{name}-{i}"))
                .spawn(move || loop {
                    let next: Option<(PoolJob, bool)> = {
                        let mut st = shared.state.lock().unwrap_or_else(|p| p.into_inner());
                        loop {
                            if let Some(job) = st.high.pop_front() {
                                break Some((job, false));
                            }
                            if st.active_low < st.max_low {
                                // LIFO: serve the most recently requested (currently visible)
                                // grid tiles first instead of stale off-screen tiles.
                                if let Some(low) = st.low.pop_back() {
                                    st.active_low += 1;
                                    break Some((low.job, true));
                                }
                            }
                            if st.closed {
                                break None;
                            }
                            st = shared.cv.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                    };
                    let Some((job, is_low)) = next else {
                        return;
                    };
                    let _guard = is_low.then_some(ActiveLowGuard { shared: &shared });
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                });
            if spawned.is_ok() {
                started += 1;
            }
        }
        Self {
            shared,
            workers: started,
        }
    }

    /// Queues a high-priority `job` (full `/file/...` preview, `HEAD`, `OPTIONS`),
    /// preempting queued thumbnails and running on reserved capacity.
    pub fn execute(&self, job: impl FnOnce() + Send + 'static) {
        if self.workers == 0 {
            job();
            return;
        }
        let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.closed {
            drop(st);
            job();
            return;
        }
        st.high.push_back(Box::new(job));
        self.shared.cv.notify_one();
    }

    /// Queues a low-priority `job` (grid thumbnail) with a queue cap
    /// ([`MAX_QUEUED_THUMBS`]). Serves newest (visible) tiles LIFO; when a scroll burst
    /// overflows the queue, the OLDEST queued (scrolled-past) task is shed with its
    /// `on_shed` (typically a 503) so currently visible tiles run promptly.
    pub fn execute_low_bounded(
        &self,
        job: impl FnOnce() + Send + 'static,
        on_shed: impl FnOnce() + Send + 'static,
    ) {
        if self.workers == 0 {
            job();
            return;
        }
        let evicted: Option<PoolJob> = {
            let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.closed {
                Some(Box::new(on_shed))
            } else {
                let oldest = if st.low.len() >= MAX_QUEUED_THUMBS {
                    st.low.pop_front().map(|t| t.on_shed)
                } else {
                    None
                };
                st.low.push_back(LowTask {
                    job: Box::new(job),
                    on_shed: Box::new(on_shed),
                });
                self.shared.cv.notify_one();
                oldest
            }
        };
        if let Some(shed_fn) = evicted {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(shed_fn));
        }
    }

    /// Queued and running work: `(high queued, low queued, low running)`.
    pub fn load(&self) -> (usize, usize, usize) {
        let st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        (st.high.len(), st.low.len(), st.active_low)
    }

    /// Worker threads actually started.
    pub fn workers(&self) -> usize {
        self.workers
    }

    /// Most low-priority (thumbnail) jobs run at once; the other workers stay free for
    /// full previews.
    pub fn low_slots(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .max_low
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        st.closed = true;
        self.shared.cv.notify_all();
    }
}

#[cfg(feature = "desktop")]
static PREVIEW_POOL: std::sync::OnceLock<WorkerPool> = std::sync::OnceLock::new();

#[cfg(feature = "desktop")]
fn send_response(responder: tauri::UriSchemeResponder, r: PreviewResponse) {
    let mut b = tauri::http::Response::builder().status(r.status);
    for (k, v) in r.headers {
        b = b.header(k, v);
    }
    responder.respond(b.body(r.body).unwrap_or_default());
}

#[cfg(feature = "desktop")]
pub fn handle<R: tauri::Runtime>(
    ctx: tauri::UriSchemeContext<'_, R>,
    request: tauri::http::Request<Vec<u8>>,
    responder: tauri::UriSchemeResponder,
) {
    use tauri::http::header;
    use tauri::Manager;

    let Some(backend) = ctx
        .app_handle()
        .try_state::<Backend>()
        .map(|s| s.inner().clone())
    else {
        send_response(responder, text(503, "BringItBack is still starting"));
        return;
    };
    let method = request.method().as_str().to_string();
    let uri = request.uri().clone();
    let webview_label = ctx.webview_label().to_string();
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Reject cross-entry requests from pop-out preview windows immediately without
    // consuming a worker slot or touching the backend.
    if !method.eq_ignore_ascii_case("OPTIONS") {
        if let Some(
            PreviewRoute::File { session, entry }
            | PreviewRoute::Thumb { session, entry, .. }
            | PreviewRoute::ThumbMedia { session, entry },
        ) = route(uri.path(), uri.query())
        {
            if !is_authorized_for_entry(&webview_label, &session, &entry) {
                let mut r = text(403, "This preview window may only view its own file.");
                apply_cors(&mut r, origin.as_deref());
                send_response(responder, r);
                return;
            }
        }
    }
    let low_priority = is_low_priority_request(&method, uri.path(), uri.query());
    // Engine reads can be slow on failing drives; never block the protocol thread, and
    // prioritize full `/file/...` previews ahead of grid `/thumb/...` and `/thumb-media/...` storms.
    let pool = PREVIEW_POOL.get_or_init(|| WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "bib-preview"));
    if low_priority {
        let responder = std::sync::Arc::new(std::sync::Mutex::new(Some(responder)));
        let shed_responder = std::sync::Arc::clone(&responder);
        let shed_origin = origin.clone();
        pool.execute_low_bounded(
            move || {
                let r = serve_for_webview(
                    &backend,
                    &webview_label,
                    PreviewRequest {
                        method: &method,
                        path: uri.path(),
                        query: uri.query(),
                        range: range.as_deref(),
                        origin: origin.as_deref(),
                    },
                );
                if let Some(resp) = responder.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    send_response(resp, r);
                }
            },
            move || {
                if let Some(resp) = shed_responder
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    let r = busy_response(shed_origin.as_deref());
                    send_response(resp, r);
                }
            },
        );
    } else {
        pool.execute(move || {
            let r = serve_for_webview(
                &backend,
                &webview_label,
                PreviewRequest {
                    method: &method,
                    path: uri.path(),
                    query: uri.query(),
                    range: range.as_deref(),
                    origin: origin.as_deref(),
                },
            );
            send_response(responder, r);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(s: &str, e: &str) -> Option<PreviewRoute> {
        Some(PreviewRoute::File {
            session: s.into(),
            entry: e.into(),
        })
    }

    #[test]
    fn parses_routes() {
        assert_eq!(route("/file/scan-1/abc", None), file("scan-1", "abc"));
        // convertFileSrc percent-encodes the whole path, query included.
        assert_eq!(
            route("/file%2Fscan-1%2Fx7-42", None),
            file("scan-1", "x7-42")
        );
        assert_eq!(
            route("/thumb%2Fscan-1%2F42%3Fsize%3D300", None),
            Some(PreviewRoute::Thumb {
                session: "scan-1".into(),
                entry: "42".into(),
                size: 300
            })
        );
        assert_eq!(
            route("/thumb/s/e", Some("size=99999")),
            Some(PreviewRoute::Thumb {
                session: "s".into(),
                entry: "e".into(),
                size: crate::backend::THUMB_MAX_SIZE
            })
        );
        assert_eq!(
            route("/thumb-media/scan-1/vid_42", None),
            Some(PreviewRoute::ThumbMedia {
                session: "scan-1".into(),
                entry: "vid_42".into(),
            })
        );
        assert_eq!(
            route("/thumb-media%2Fscan-1%2Fvid-42", None),
            Some(PreviewRoute::ThumbMedia {
                session: "scan-1".into(),
                entry: "vid-42".into(),
            })
        );
        assert_eq!(route("/thumb-media/../etc", None), None);
        assert_eq!(route("/thumb-media/s/e/extra", None), None);
        assert_eq!(route("/file/../etc", None), None);
        assert_eq!(route("/file%2F..%2Fetc", None), None);
        assert_eq!(route("/file/s/e/extra", None), None);
        assert_eq!(route("/other/s/e", None), None);
        assert_eq!(route("/file/s/e%ZZ", None), None);
    }

    #[test]
    fn low_priority_classification() {
        assert!(is_low_priority_request(
            "GET",
            "/thumb/s/e",
            Some("size=300")
        ));
        assert!(is_low_priority_request("GET", "/thumb-media/s/e", None));
        assert!(is_low_priority_request("get", "/thumb-media%2Fs%2Fe", None));
        assert!(is_low_priority_request("HEAD", "/thumb/s/e", Some("size=300")));
        assert!(is_low_priority_request("HEAD", "/thumb-media/s/e", None));
        assert!(!is_low_priority_request("GET", "/file/s/e", None));
        assert!(!is_low_priority_request("HEAD", "/file/s/e", None));
        assert!(!is_low_priority_request(
            "OPTIONS",
            "/thumb-media/s/e",
            None
        ));
        assert!(!is_low_priority_request("GET", "/unknown/s/e", None));
    }

    #[test]
    fn a_panic_while_serving_becomes_a_500() {
        let r = guarded(|| panic!("decoder bug"));
        assert_eq!(r.status, 500);
        assert_eq!(guarded(|| text(204, "")).status, 204);
    }

    #[test]
    fn thumbnails_are_capped_before_transcoding() {
        let info = |size, preview, is_raw_image, transcode| crate::backend::StreamInfo {
            size,
            mime: "image/tiff",
            preview,
            is_raw_image,
            transcode,
            remux_video: false,
        };
        let big = MAX_THUMB + 1;
        assert!(thumb_too_large(&info(big, PreviewKind::Image, false, true)));
        assert!(thumb_too_large(&info(
            big,
            PreviewKind::Image,
            false,
            false
        )));
        assert!(!thumb_too_large(&info(
            MAX_THUMB,
            PreviewKind::Image,
            false,
            true
        )));
        // RAW files stream only their embedded JPEG; videos get a poster.
        assert!(!thumb_too_large(&info(
            big,
            PreviewKind::Image,
            true,
            false
        )));
        assert!(!thumb_too_large(&info(
            big,
            PreviewKind::Video,
            false,
            false
        )));
    }

    #[test]
    fn worker_pool_bounds_concurrency_and_survives_panics() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{mpsc, Arc};
        let pool = WorkerPool::new(3, "test-pool");
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = mpsc::channel();
        pool.execute(|| panic!("job bug"));
        for _ in 0..24 {
            let (active, peak, done) = (Arc::clone(&active), Arc::clone(&peak), done_tx.clone());
            pool.execute(move || {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(5));
                active.fetch_sub(1, Ordering::SeqCst);
                let _ = done.send(());
            });
        }
        for _ in 0..24 {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("every queued job runs, even after a panicking one");
        }
        assert!(peak.load(Ordering::SeqCst) <= 3);
    }

    #[test]
    fn worker_pool_prioritizes_high_over_low_and_sheds_overflow() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{mpsc, Arc};
        let pool = WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "test-prio");
        let (high_tx, high_rx) = mpsc::channel();
        let (low_tx, low_rx) = mpsc::channel();
        let shed = Arc::new(AtomicUsize::new(0));
        let total_low = MAX_QUEUED_THUMBS + 20;
        for _ in 0..total_low {
            let tx = low_tx.clone();
            let shed_tx = low_tx.clone();
            let shed_c = Arc::clone(&shed);
            pool.execute_low_bounded(
                move || {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    let _ = tx.send(false);
                },
                move || {
                    shed_c.fetch_add(1, Ordering::Relaxed);
                    let _ = shed_tx.send(true);
                },
            );
        }
        let t0 = std::time::Instant::now();
        pool.execute(move || {
            let _ = high_tx.send(t0.elapsed());
        });
        let high_dt = high_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("high-priority job must run immediately");
        assert!(
            high_dt < std::time::Duration::from_millis(100),
            "high job stalled behind low queue: {high_dt:?}"
        );
        for _ in 0..total_low {
            low_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("every bounded low job must either run or shed");
        }
        assert!(shed.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range(None, 100), RangeSpec::Whole);
        assert_eq!(parse_range(Some("bytes=0-"), 100), RangeSpec::Bytes(0, 99));
        assert_eq!(
            parse_range(Some("bytes=10-19"), 100),
            RangeSpec::Bytes(10, 19)
        );
        assert_eq!(
            parse_range(Some("bytes=90-500"), 100),
            RangeSpec::Bytes(90, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=-10"), 100),
            RangeSpec::Bytes(90, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=-500"), 100),
            RangeSpec::Bytes(0, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=100-"), 100),
            RangeSpec::Unsatisfiable
        );
        assert_eq!(parse_range(Some("bytes=5-1"), 100), RangeSpec::Whole);
        assert_eq!(parse_range(Some("items=0-1"), 100), RangeSpec::Whole);
        assert_eq!(
            parse_range(Some("bytes=0-0, 5-9"), 100),
            RangeSpec::Bytes(0, 0)
        );
    }

    struct FakeStore {
        entries: std::collections::HashMap<String, StreamInfo>,
        reads: std::sync::Mutex<Vec<(String, u64, usize, bool)>>,
    }

    impl FakeStore {
        fn new(entries: impl IntoIterator<Item = (&'static str, StreamInfo)>) -> Self {
            Self {
                entries: entries
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                reads: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn take_reads(&self) -> Vec<(String, u64, usize, bool)> {
            std::mem::take(&mut *self.reads.lock().unwrap())
        }
    }

    impl PreviewStore for FakeStore {
        fn stream_info(&self, _session: &str, entry: &str) -> BridgeResult<StreamInfo> {
            self.entries
                .get(entry)
                .cloned()
                .ok_or_else(|| crate::error::BridgeError::NotFound("missing".into()))
        }

        fn read_raw_preview_jpeg_priority(
            &self,
            _session: &str,
            _entry: &str,
            _thumb: bool,
        ) -> BridgeResult<Option<Vec<u8>>> {
            Ok(None)
        }

        fn read_transcoded_preview_priority(
            &self,
            _session: &str,
            _entry: &str,
            _thumb: bool,
        ) -> BridgeResult<Option<Served>> {
            Ok(None)
        }

        fn read_entry_priority(
            &self,
            _session: &str,
            entry: &str,
            offset: u64,
            len: usize,
            thumb: bool,
            entry_size: u64,
        ) -> BridgeResult<Vec<u8>> {
            self.reads
                .lock()
                .unwrap()
                .push((entry.to_string(), offset, len, thumb));
            let avail = entry_size.saturating_sub(offset).min(len as u64) as usize;
            Ok(vec![0xAB; avail])
        }
    }

    #[test]
    fn thumb_media_caps_chunks_and_rejects_non_video() {
        let big_size = 10 << 20; // 10 MiB (> 2 MiB MAX_THUMB_MEDIA_CHUNK, < 64 MiB MAX_WHOLE)
        let small_size = 512 << 10; // 512 KiB (<= 2 MiB)
        let store = FakeStore::new([
            (
                "big-vid",
                StreamInfo {
                    size: big_size,
                    mime: "video/mp4",
                    preview: PreviewKind::Video,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
            (
                "small-vid",
                StreamInfo {
                    size: small_size,
                    mime: "video/mp4",
                    preview: PreviewKind::Video,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
            (
                "photo",
                StreamInfo {
                    size: 1024,
                    mime: "image/jpeg",
                    preview: PreviewKind::Image,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
            (
                "doc",
                StreamInfo {
                    size: 1024,
                    mime: "application/pdf",
                    preview: PreviewKind::Pdf,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
        ]);

        // Non-video entries are rejected with 404 without issuing any reads.
        for non_vid in ["photo", "doc"] {
            let r = serve_unguarded(
                &store,
                None,
                PreviewRequest {
                    method: "GET",
                    path: &format!("/thumb-media/s1/{non_vid}"),
                    query: None,
                    range: None,
                    origin: None,
                },
            );
            assert_eq!(r.status, 404);
        }
        assert!(store.take_reads().is_empty());

        // Unranged GET on a > 2 MiB video returns 206 capped to 2 MiB with low priority + no-store.
        let r = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "GET",
                path: "/thumb-media/s1/big-vid",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(r.status, 206);
        assert_eq!(r.body.len() as u64, MAX_THUMB_MEDIA_CHUNK);
        assert_eq!(r.header("Accept-Ranges"), Some("bytes"));
        assert_eq!(r.header("Cache-Control"), Some("no-store"));
        assert_eq!(r.header("Content-Type"), Some("video/mp4"));
        assert_eq!(
            r.header("Content-Range"),
            Some(format!("bytes 0-{}/{big_size}", MAX_THUMB_MEDIA_CHUNK - 1).as_str())
        );
        assert_eq!(
            store.take_reads(),
            vec![("big-vid".into(), 0, MAX_THUMB_MEDIA_CHUNK as usize, true)]
        );

        // Ranged GET requesting more than 2 MiB is also capped at MAX_THUMB_MEDIA_CHUNK.
        let r_range = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "GET",
                path: "/thumb-media/s1/big-vid",
                query: None,
                range: Some("bytes=100-9000000"),
                origin: None,
            },
        );
        assert_eq!(r_range.status, 206);
        assert_eq!(r_range.body.len() as u64, MAX_THUMB_MEDIA_CHUNK);
        assert_eq!(r_range.header("Cache-Control"), Some("no-store"));
        assert_eq!(
            r_range.header("Content-Range"),
            Some(format!("bytes 100-{}/{big_size}", 100 + MAX_THUMB_MEDIA_CHUNK - 1).as_str())
        );
        assert_eq!(
            store.take_reads(),
            vec![("big-vid".into(), 100, MAX_THUMB_MEDIA_CHUNK as usize, true)]
        );

        // Unranged GET on a <= 2 MiB video returns 200 OK with full body, no-store, low priority.
        let r_small = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "GET",
                path: "/thumb-media/s1/small-vid",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(r_small.status, 200);
        assert_eq!(r_small.body.len() as u64, small_size);
        assert_eq!(r_small.header("Cache-Control"), Some("no-store"));
        assert_eq!(r_small.header("Accept-Ranges"), Some("bytes"));
        assert_eq!(
            store.take_reads(),
            vec![("small-vid".into(), 0, small_size as usize, true)]
        );

        // HEAD returns 206 headers without reading the body.
        let r_head = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "HEAD",
                path: "/thumb-media/s1/big-vid",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(r_head.status, 206);
        assert!(r_head.body.is_empty());
        assert_eq!(
            r_head.header("Content-Length"),
            Some(MAX_THUMB_MEDIA_CHUNK.to_string().as_str())
        );
        assert!(store.take_reads().is_empty());

        // /thumb/<session>/<video> keeps serving the SVG poster cleanly.
        let r_poster = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "GET",
                path: "/thumb/s1/big-vid",
                query: Some("size=300"),
                range: None,
                origin: None,
            },
        );
        assert_eq!(r_poster.status, 200);
        assert_eq!(r_poster.header("Content-Type"), Some("image/svg+xml"));
        assert_eq!(r_poster.body, VIDEO_POSTER.as_bytes());

        // /file/<session>/<video> still uses high-priority reads (thumb = false) and MAX_WHOLE.
        let r_file = serve_unguarded(
            &store,
            None,
            PreviewRequest {
                method: "GET",
                path: "/file/s1/big-vid",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(r_file.status, 200);
        assert_eq!(r_file.body.len() as u64, big_size);
        assert_eq!(
            store.take_reads(),
            vec![("big-vid".into(), 0, big_size as usize, false)]
        );
    }

    #[test]
    fn preview_protocol_scopes_popout_windows_to_their_own_entry() {
        let store = FakeStore::new([
            (
                "entry-a",
                StreamInfo {
                    size: 16,
                    mime: "image/jpeg",
                    preview: PreviewKind::Image,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
            (
                "entry-b",
                StreamInfo {
                    size: 16,
                    mime: "image/jpeg",
                    preview: PreviewKind::Image,
                    is_raw_image: false,
                    transcode: false,
                    remux_video: false,
                },
            ),
        ]);
        let own_label = preview_label("s1", "entry-a");

        // Main window can read any entry.
        let main_ok = serve_unguarded(
            &store,
            Some(MAIN_WINDOW),
            PreviewRequest {
                method: "GET",
                path: "/file/s1/entry-b",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(main_ok.status, 200);

        // Pop-out preview window can read its own entry.
        let own_ok = serve_unguarded(
            &store,
            Some(&own_label),
            PreviewRequest {
                method: "GET",
                path: "/file/s1/entry-a",
                query: None,
                range: None,
                origin: None,
            },
        );
        assert_eq!(own_ok.status, 200);
        let _ = store.take_reads();

        // Pop-out preview window is refused (403) for another entry or another session,
        // without issuing any backend reads.
        for path in [
            "/file/s1/entry-b",
            "/thumb/s1/entry-b",
            "/thumb-media/s1/entry-b",
            "/file/s2/entry-a",
        ] {
            let denied = serve_unguarded(
                &store,
                Some(&own_label),
                PreviewRequest {
                    method: "GET",
                    path,
                    query: None,
                    range: None,
                    origin: None,
                },
            );
            assert_eq!(denied.status, 403, "{path}");
        }
        assert!(store.take_reads().is_empty());
        assert!(is_authorized_for_session(&own_label, "s1"));
        assert!(!is_authorized_for_session(&own_label, "s2"));
    }
}
