//! Metadata-driven automatic naming and virtual folder grouping for carved files.
//!
//! When raw signature carving recovers a file without filesystem metadata, it
//! normally receives a synthetic name such as `carved_000412.jpg`. This module
//! inspects bounded metadata headers in pure Rust to derive human-readable
//! filenames and relative virtual folders:
//!
//! * **Photos / RAW / HEIC** — EXIF IFD0 + ExifIFD (`DateTimeOriginal`, `DateTime`,
//!   `Make`, `Model`) → `2024-07-14_152301_iPhone_15_Pro.jpg` in `Photos/2024-07`.
//! * **Audio** — ID3v2 (`TIT2`/`TPE1`/`TALB`), FLAC `VORBIS_COMMENT`, Ogg
//!   Vorbis/Opus comment headers, and MP4 `moov/udta/meta/ilst`
//!   (`©nam`/`©ART`/`©alb`) → `Artist - Title.mp3` in `Audio/Artist`.
//! * **Office Documents** — OOXML `docProps/core.xml` and ODF `meta.xml` via
//!   [`crate::archive_peek::ZipArchive`] + `miniz_oxide` → `Q3_Budget_2025.xlsx`
//!   in `Documents/Author`.
//! * **PDF** — `/Info` dictionary `/Title`, `/Author`, and `/CreationDate`
//!   (literal strings with escapes and UTF-16BE hex strings) →
//!   `Tax_Return_2024.pdf` in `Documents/Author`.
//! * **Video (MP4/MOV)** — `mvhd` creation time (QuickTime 1904 epoch → UTC)
//!   plus `udta`/`meta` camera model or title → `2024-08-03_110422_GoPro.mp4`
//!   in `Videos/2024-08`.
//!
//! All produced filenames and folder components are sanitized with
//! [`sanitize_filename`] to neutralize path traversal (`..`, `/`, `\`), control
//! characters, trailing dots/spaces, and Windows reserved device names.

use std::collections::HashSet;
use std::io;

use crate::archive_peek::ZipArchive;
use crate::bmff;
use crate::reader::ReadAt;
use crate::util::{
    be16_at, be32_at, be64_at, le16_at, le32_at, read_array, read_exact_vec, read_upto_vec,
};

/// Maximum metadata box / header bytes read for EXIF/audio/PDF parsing.
const MAX_HEADER_READ: usize = 512 * 1024;
/// Maximum `moov` or `meta` box payload read from ISOBMFF containers.
const MAX_BMFF_META_READ: u64 = 16 << 20;
/// Maximum uncompressed size of `docProps/core.xml` or `meta.xml`.
const MAX_XML_INFLATE: usize = 256 * 1024;
/// Maximum whole-archive read before switching to tail central-directory reads.
const MAX_ZIP_WHOLE_READ: u64 = 16 << 20;
/// Maximum PDF size read completely into memory.
const MAX_PDF_WHOLE_READ: u64 = 8 << 20;
/// Default maximum filename stem length (excluding `.ext`).
const MAX_STEM_LEN: usize = 120;
/// Seconds between QuickTime/MP4 epoch (1904-01-01) and Unix epoch (1970-01-01).
const QUICKTIME_TO_UNIX_EPOCH: u64 = 2_082_844_800;

/// Metadata-derived filename and virtual folder suggestion for a carved file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoNameSuggestion {
    /// Sanitized filename including the normalized lowercase extension.
    pub filename: String,
    /// Optional relative virtual folder path (forward-slash separated),
    /// e.g. `"Photos/2024-07"`, `"Audio/Artist"`, `"Documents/Author"`, `"Videos/2024-08"`.
    pub folder: Option<String>,
    /// Short tag identifying the metadata source (`"exif"`, `"id3v2"`,
    /// `"vorbis"`, `"mp4_ilst"`, `"ooxml_core"`, `"odf_meta"`, `"pdf_info"`,
    /// `"mp4_mvhd"`, or `"mp4_meta"`).
    pub source_tag: &'static str,
    /// Normalized date or timestamp string when extracted.
    pub date: Option<String>,
    /// Extracted title when present.
    pub title: Option<String>,
    /// Extracted camera model, artist, or document author when present.
    pub camera_or_artist: Option<String>,
}

/// Bounded positional window `src[offset..offset + size]` implementing [`ReadAt`].
struct SubRead<'a> {
    src: &'a dyn ReadAt,
    offset: u64,
    len: u64,
}

impl<'a> SubRead<'a> {
    fn new(src: &'a dyn ReadAt, offset: u64, size: u64) -> Self {
        let len = src.len().saturating_sub(offset).min(size);
        Self { src, offset, len }
    }
}

impl ReadAt for SubRead<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let max = (self.len - offset).min(buf.len() as u64) as usize;
        self.src.read_at(self.offset + offset, &mut buf[..max])
    }

    fn len(&self) -> u64 {
        self.len
    }
}

/// Sanitizes an arbitrary metadata string into a safe single filename or folder
/// component across Linux, macOS, and Windows.
///
/// * Strips NULs, ASCII/Unicode control characters, path separators (`/`, `\`),
///   and Windows forbidden characters (`<`, `>`, `:`, `"`, `|`, `?`, `*`).
/// * Removes any `..` path-traversal sequences.
/// * Strips leading and trailing dots and whitespace, and collapses runs of
///   whitespace.
/// * Prefixes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
///   `COM1`..=`COM9`, `LPT1`..=`LPT9`, with or without an extension) with `_`.
/// * Truncates on a valid UTF-8 character boundary to at most `max_len` bytes.
pub fn sanitize_filename(raw: &str, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }

    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch == '\0' || ch.is_control() {
            continue;
        }
        if matches!(ch, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*') {
            if !out.is_empty() && !prev_space && !out.ends_with('_') {
                out.push('_');
            }
            prev_space = false;
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        out.push(ch);
        prev_space = false;
    }

    // Neutralize any `..` path-traversal runs repeatedly until none remain.
    while out.contains("..") {
        out = out.replace("..", "_");
    }

    // Strip leading/trailing dots, whitespace, and stray boundary underscores caused by stripped paths.
    let trimmed = out.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let mut clean = trimmed.to_owned();

    // Collapse repeated underscores cleanly, and strip stray boundary underscores/dots/spaces
    // left over from stripped path-traversal prefixes (before Windows reserved-name prefixing).
    while clean.contains("__") {
        clean = clean.replace("__", "_");
    }
    clean = clean
        .trim_matches(|c: char| c == '.' || c == '_' || c.is_whitespace())
        .to_owned();

    if clean.is_empty() {
        return String::new();
    }

    // Truncate to `max_len` bytes on a UTF-8 char boundary.
    truncate_utf8(&mut clean, max_len);
    clean = clean
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned();

    // Neutralize Windows reserved device names (check stem before first `.` as well).
    if is_windows_reserved(&clean) {
        if clean.len() + 1 > max_len {
            truncate_utf8(&mut clean, max_len.saturating_sub(1));
        }
        clean.insert(0, '_');
    }

    // Final safety cleanup after any prefix/truncation.
    while clean.contains("..") {
        clean = clean.replace("..", "_");
    }
    clean = clean
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned();
    if is_windows_reserved(&clean) {
        clean.insert(0, '_');
        truncate_utf8(&mut clean, max_len);
    }
    clean
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    s.truncate(idx);
}

fn is_windows_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim();
    if stem.is_empty() || stem.len() > 4 {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitizes a token for underscore-joined filenames (`2024-07-14_iPhone_15_Pro`).
fn sanitize_token(raw: &str, max_len: usize) -> String {
    let s = sanitize_filename(raw, max_len);
    let replaced = s.replace(' ', "_");
    sanitize_filename(&replaced, max_len)
        .trim_matches('_')
        .to_owned()
}

/// Builds a final sanitized filename `"{stem}.{ext}"`.
fn build_filename(stem: &str, ext: &str) -> Option<String> {
    let clean_stem = sanitize_filename(stem, MAX_STEM_LEN);
    if clean_stem.is_empty() {
        return None;
    }
    let clean_ext = ext
        .trim_start_matches('.')
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    if clean_ext.is_empty() {
        Some(clean_stem)
    } else {
        Some(format!("{clean_stem}.{clean_ext}"))
    }
}

/// Extracts metadata from `src[offset..offset + size]` for file extension `ext`
/// and returns a human-readable filename and virtual folder suggestion.
///
/// Returns `None` if `ext` is unsupported or no usable metadata fields were
/// present.
pub fn suggest_name(
    src: &dyn ReadAt,
    offset: u64,
    size: u64,
    ext: &str,
) -> Option<AutoNameSuggestion> {
    let sub = SubRead::new(src, offset, size);
    if sub.is_empty() {
        return None;
    }
    let ext_norm = ext.trim_start_matches('.').to_ascii_lowercase();
    match ext_norm.as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" => suggest_jpeg_exif(&sub, &ext_norm),
        "tif" | "tiff" | "dng" | "cr2" | "nef" | "arw" | "orf" | "pef" | "rw2" => {
            suggest_tiff_exif(&sub, 0, &ext_norm)
        }
        "heic" | "heif" | "hif" | "avif" => suggest_heic_exif(&sub, &ext_norm),
        "mp3" => suggest_mp3(&sub, &ext_norm),
        "flac" => suggest_flac(&sub, &ext_norm),
        "ogg" | "oga" | "opus" => suggest_ogg(&sub, &ext_norm),
        "m4a" | "m4b" => suggest_m4a(&sub, &ext_norm),
        "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" => suggest_ooxml(&sub, &ext_norm),
        "odt" | "ods" | "odp" | "odg" => suggest_odf(&sub, &ext_norm),
        "pdf" => suggest_pdf(&sub, &ext_norm),
        "mp4" | "mov" | "m4v" | "qt" | "3gp" | "3g2" => suggest_mp4_mov(&sub, &ext_norm),
        _ => None,
    }
}

// ------------------------------------------------ EXIF (JPEG / RAW / HEIC) --

#[derive(Default)]
struct ExifMeta {
    make: Option<String>,
    model: Option<String>,
    date_original: Option<String>,
    date_fallback: Option<String>,
}

/// Normalizes an EXIF timestamp `"YYYY:MM:DD HH:MM:SS"` into
/// `("YYYY-MM-DD_HHMMSS", "YYYY-MM")`.
fn normalize_exif_date(raw: &str) -> Option<(String, String)> {
    let s = raw.trim().trim_end_matches('\0').trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    let y: u32 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    if !(1970..=2100).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if !matches!(bytes.get(4), Some(b':' | b'-' | b'/'))
        || !matches!(bytes.get(7), Some(b':' | b'-' | b'/'))
    {
        return None;
    }
    let ym = format!("{y:04}-{m:02}");
    if let (Some(hh_s), Some(mm_s), Some(ss_s)) = (s.get(11..13), s.get(14..16), s.get(17..19))
        && let (Ok(hh), Ok(mm), Ok(ss)) = (
            hh_s.parse::<u32>(),
            mm_s.parse::<u32>(),
            ss_s.parse::<u32>(),
        )
        && hh <= 23
        && mm <= 59
        && ss <= 59
    {
        return Some((format!("{y:04}-{m:02}-{d:02}_{hh:02}{mm:02}{ss:02}"), ym));
    }
    Some((format!("{y:04}-{m:02}-{d:02}"), ym))
}

fn suggest_jpeg_exif(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let head = read_upto_vec(r, 0, MAX_HEADER_READ);
    if head.len() < 4 || head[..2] != [0xFF, 0xD8] {
        return None;
    }
    let mut pos = 2usize;
    for _ in 0..256 {
        if *head.get(pos)? != 0xFF {
            return None;
        }
        while head.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let m = *head.get(pos + 1)?;
        if m == 0xD9 || m == 0xDA {
            return None;
        }
        if matches!(m, 0x01 | 0xD0..=0xD7) {
            pos += 2;
            continue;
        }
        let len = usize::from(be16_at(&head, pos + 2)?);
        if len < 2 {
            return None;
        }
        let seg_start = pos + 4;
        let seg_end = pos + 2 + len;
        let seg = head.get(seg_start..seg_end)?;
        if m == 0xE1 && seg.starts_with(b"Exif\0\0") {
            let tiff_slice = &seg[6..];
            return suggest_tiff_exif(&tiff_slice, 0, ext);
        }
        pos = seg_end;
    }
    None
}

fn suggest_heic_exif(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let (meta_off, meta_len) = find_top_bmff_box(r, b"meta")?;
    if !(4..=MAX_BMFF_META_READ).contains(&meta_len) {
        return None;
    }
    let meta = read_upto_vec(r, meta_off, meta_len as usize);
    let body = meta.get(4..)?;
    let iinf = bmff::child(body, b"iinf")?;
    let exif_id = find_heic_exif_item_id(iinf)?;
    let iloc = bmff::child(body, b"iloc")?;
    let (method, item_off, item_len) = find_heic_item_location(iloc, exif_id)?;
    let exif_bytes = if method == 1 {
        let idat = bmff::child(body, b"idat")?;
        let s = usize::try_from(item_off).ok()?;
        let l = if item_len == 0 {
            idat.len().checked_sub(s)?
        } else {
            usize::try_from(item_len).ok()?
        };
        idat.get(s..s.checked_add(l)?)?.to_vec()
    } else {
        let l = if item_len == 0 {
            r.len().saturating_sub(item_off)
        } else {
            item_len
        };
        if l < 12 || l > MAX_HEADER_READ as u64 {
            return None;
        }
        read_exact_vec(r, item_off, l as usize)?
    };
    let skip = be32_at(&exif_bytes, 0)? as usize;
    let tiff_start = 4usize.checked_add(skip)?;
    let tiff = exif_bytes.get(tiff_start..)?;
    suggest_tiff_exif(&tiff, 0, ext)
}

fn find_heic_exif_item_id(iinf: &[u8]) -> Option<u32> {
    let version = *iinf.first()?;
    let start = if version == 0 { 6 } else { 8 };
    let body = iinf.get(start..)?;
    for b in bmff::boxes(body).take(4096) {
        if &b.typ != b"infe" {
            continue;
        }
        let v = *b.payload.first()?;
        let (id, typ) = match v {
            2 => (u32::from(be16_at(b.payload, 4)?), b.payload.get(8..12)?),
            3 => (be32_at(b.payload, 4)?, b.payload.get(10..14)?),
            _ => continue,
        };
        if typ == b"Exif" {
            return Some(id);
        }
    }
    None
}

fn find_heic_item_location(iloc: &[u8], target_id: u32) -> Option<(u8, u64, u64)> {
    let version = *iloc.first()?;
    let a = *iloc.get(4)?;
    let b = *iloc.get(5)?;
    let (off_sz, len_sz) = (usize::from(a >> 4), usize::from(a & 15));
    let base_sz = usize::from(b >> 4);
    let idx_sz = if version >= 1 { usize::from(b & 15) } else { 0 };
    let mut p = 6usize;
    let read_u = |p: &mut usize, n: usize| -> Option<u64> {
        let v = match n {
            0 => 0,
            2 => u64::from(be16_at(iloc, *p)?),
            4 => u64::from(be32_at(iloc, *p)?),
            8 => be64_at(iloc, *p)?,
            _ => return None,
        };
        *p += n;
        Some(v)
    };
    let count = read_u(&mut p, if version < 2 { 2 } else { 4 })?;
    for _ in 0..count.min(4096) {
        let id = read_u(&mut p, if version < 2 { 2 } else { 4 })? as u32;
        let method = if version >= 1 {
            (read_u(&mut p, 2)? & 15) as u8
        } else {
            0
        };
        let _dref = read_u(&mut p, 2)?;
        let base = read_u(&mut p, base_sz)?;
        let ext_count = read_u(&mut p, 2)?;
        for _ in 0..ext_count.min(64) {
            if idx_sz > 0 {
                read_u(&mut p, idx_sz)?;
            }
            let off = read_u(&mut p, off_sz)?;
            let len = read_u(&mut p, len_sz)?;
            if id == target_id {
                return Some((method, base.saturating_add(off), len));
            }
        }
    }
    None
}

fn suggest_tiff_exif(r: &dyn ReadAt, base: u64, ext: &str) -> Option<AutoNameSuggestion> {
    let meta = parse_tiff_exif(r, base)?;
    let date_raw = meta
        .date_original
        .as_deref()
        .or(meta.date_fallback.as_deref());
    let parsed_date = date_raw.and_then(normalize_exif_date);
    let camera_raw = meta
        .model
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| meta.make.as_deref().filter(|s| !s.is_empty()));

    let camera_clean = camera_raw
        .map(|c| sanitize_filename(c, 64))
        .filter(|s| !s.is_empty());
    let camera_tok = camera_raw
        .map(|c| sanitize_token(c, 64))
        .filter(|s| !s.is_empty());

    let (stem, date_out, folder) = match (parsed_date, camera_tok) {
        (Some((dt, ym)), Some(cam)) => (
            format!("{dt}_{cam}"),
            Some(dt),
            Some(format!("Photos/{ym}")),
        ),
        (Some((dt, ym)), None) => (dt.clone(), Some(dt), Some(format!("Photos/{ym}"))),
        (None, Some(cam)) => (cam, None, Some("Photos".to_owned())),
        (None, None) => return None,
    };

    let filename = build_filename(&stem, ext)?;
    Some(AutoNameSuggestion {
        filename,
        folder,
        source_tag: "exif",
        date: date_out,
        title: None,
        camera_or_artist: camera_clean,
    })
}

fn parse_tiff_exif(r: &dyn ReadAt, base: u64) -> Option<ExifMeta> {
    let hdr = read_array::<8>(r, base)?;
    let le = match &hdr[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_read = |b: &[u8]| {
        if le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    };
    let u32_read = |b: &[u8]| {
        if le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let magic = u16_read(&hdr[2..4]);
    if !matches!(magic, 42 | 0x4F52 | 0x5352 | 0x55) {
        return None;
    }
    let ifd0 = u32_read(&hdr[4..8]);
    let mut meta = ExifMeta::default();
    let mut queue = vec![ifd0];
    let mut seen = HashSet::new();

    while let Some(off) = queue.pop() {
        if off < 8 || !seen.insert(off) || seen.len() > 16 {
            continue;
        }
        let abs = base.checked_add(u64::from(off))?;
        let count_bytes = match read_array::<2>(r, abs) {
            Some(b) => b,
            None => continue,
        };
        let n = usize::from(u16_read(&count_bytes));
        if n == 0 || n > 512 {
            continue;
        }
        let Some(entries) = read_exact_vec(r, abs + 2, n * 12) else {
            continue;
        };
        for i in 0..n {
            let e = &entries[i * 12..i * 12 + 12];
            let tag = u16_read(&e[0..2]);
            let typ = u16_read(&e[2..4]);
            let cnt = u32_read(&e[4..8]);
            let raw = [e[8], e[9], e[10], e[11]];

            match tag {
                0x010F | 0x0110 | 0x0132 | 0x9003 | 0x9004 if typ == 2 && cnt > 0 => {
                    let len = (cnt as usize).min(128);
                    let bytes = if len <= 4 {
                        raw[..len].to_vec()
                    } else {
                        let ptr = u32_read(&raw);
                        read_upto_vec(r, base.saturating_add(u64::from(ptr)), len)
                    };
                    let val = decode_c_ascii(&bytes);
                    if val.is_empty() {
                        continue;
                    }
                    match tag {
                        0x010F if meta.make.is_none() => meta.make = Some(val),
                        0x0110 if meta.model.is_none() => meta.model = Some(val),
                        0x0132 if meta.date_fallback.is_none() => meta.date_fallback = Some(val),
                        0x9003 => meta.date_original = Some(val),
                        0x9004 if meta.date_original.is_none() => meta.date_original = Some(val),
                        _ => {}
                    }
                }
                0x8769 if matches!(typ, 4 | 13) && cnt >= 1 => {
                    let ptr = u32_read(&raw);
                    queue.push(ptr);
                }
                _ => {}
            }
        }
    }

    (meta.make.is_some()
        || meta.model.is_some()
        || meta.date_original.is_some()
        || meta.date_fallback.is_some())
    .then_some(meta)
}

fn decode_c_ascii(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_owned()
}

// ------------------------------------------ Audio (MP3 / FLAC / OGG / M4A) --

#[derive(Default)]
struct AudioMeta {
    title: Option<String>,
    artist: Option<String>,
    album: Option<String>,
    date: Option<String>,
}

fn finish_audio(
    meta: AudioMeta,
    ext: &str,
    source_tag: &'static str,
) -> Option<AutoNameSuggestion> {
    let title = meta
        .title
        .map(|s| sanitize_filename(&s, 80))
        .filter(|s| !s.is_empty());
    let artist = meta
        .artist
        .map(|s| sanitize_filename(&s, 64))
        .filter(|s| !s.is_empty());
    let album = meta
        .album
        .map(|s| sanitize_filename(&s, 64))
        .filter(|s| !s.is_empty());
    let date = meta
        .date
        .map(|s| sanitize_filename(&s, 32))
        .filter(|s| !s.is_empty());

    let stem = match (&artist, &title, &album) {
        (Some(a), Some(t), _) => format!("{a} - {t}"),
        (None, Some(t), _) => t.clone(),
        (Some(a), None, Some(al)) => format!("{a} - {al}"),
        (Some(a), None, None) => a.clone(),
        (None, None, Some(al)) => al.clone(),
        (None, None, None) => return None,
    };

    let folder = match &artist {
        Some(a) => Some(format!("Audio/{a}")),
        None => Some("Audio".to_owned()),
    };

    let filename = build_filename(&stem, ext)?;
    Some(AutoNameSuggestion {
        filename,
        folder,
        source_tag,
        date,
        title,
        camera_or_artist: artist,
    })
}

fn synchsafe32(b: &[u8]) -> Option<u32> {
    if b.len() < 4 || b[..4].iter().any(|&x| x & 0x80 != 0) {
        return None;
    }
    Some(
        (u32::from(b[0]) << 21)
            | (u32::from(b[1]) << 14)
            | (u32::from(b[2]) << 7)
            | u32::from(b[3]),
    )
}

fn decode_id3_text(payload: &[u8]) -> Option<String> {
    let (&enc, body) = payload.split_first()?;
    let decoded = match enc {
        0 => {
            // ISO-8859-1 (Latin-1).
            let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            body[..end]
                .iter()
                .map(|&b| char::from(b))
                .collect::<String>()
        }
        1 => {
            // UTF-16 with BOM.
            decode_utf16_with_bom(body)
        }
        2 => {
            // UTF-16BE without BOM.
            decode_utf16(body, false)
        }
        3 => {
            // UTF-8.
            let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            String::from_utf8_lossy(&body[..end]).into_owned()
        }
        _ => return None,
    };
    let trimmed = decoded.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn decode_utf16_with_bom(bytes: &[u8]) -> String {
    if bytes.len() < 2 {
        return String::new();
    }
    match (bytes[0], bytes[1]) {
        (0xFF, 0xFE) => decode_utf16(&bytes[2..], true),
        (0xFE, 0xFF) => decode_utf16(&bytes[2..], false),
        _ => decode_utf16(bytes, false),
    }
}

fn decode_utf16(bytes: &[u8], le: bool) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let u = if le {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn suggest_mp3(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let hdr = read_array::<10>(r, 0)?;
    if &hdr[..3] != b"ID3" {
        return None;
    }
    let version = hdr[3];
    if !(2..=4).contains(&version) {
        return None;
    }
    let flags = hdr[5];
    let tag_size = synchsafe32(&hdr[6..10])? as usize;
    let read_len = tag_size.min(MAX_HEADER_READ);
    let data = read_upto_vec(r, 10, read_len);
    let mut pos = 0usize;

    // Skip extended header when present (bit 6).
    if flags & 0x40 != 0 && data.len() >= 4 {
        let ext_sz = if version == 4 {
            synchsafe32(&data[..4]).unwrap_or(0) as usize
        } else {
            be32_at(&data, 0).unwrap_or(0) as usize + 4
        };
        pos = ext_sz.min(data.len());
    }

    let mut meta = AudioMeta::default();
    if version == 2 {
        // ID3v2.2: 3-byte frame ID + 3-byte big-endian size.
        while pos + 6 <= data.len() {
            let id = &data[pos..pos + 3];
            if id[0] == 0 {
                break;
            }
            let sz = (usize::from(data[pos + 3]) << 16)
                | (usize::from(data[pos + 4]) << 8)
                | usize::from(data[pos + 5]);
            pos += 6;
            if sz == 0 || pos + sz > data.len() {
                break;
            }
            let payload = &data[pos..pos + sz];
            match id {
                b"TT2" if meta.title.is_none() => meta.title = decode_id3_text(payload),
                b"TP1" if meta.artist.is_none() => meta.artist = decode_id3_text(payload),
                b"TAL" if meta.album.is_none() => meta.album = decode_id3_text(payload),
                b"TYE" if meta.date.is_none() => meta.date = decode_id3_text(payload),
                _ => {}
            }
            pos += sz;
        }
    } else {
        // ID3v2.3 / v2.4: 4-byte frame ID + 4-byte size + 2-byte flags.
        while pos + 10 <= data.len() {
            let id = &data[pos..pos + 4];
            if id[0] == 0 {
                break;
            }
            if !id
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break;
            }
            let sz = if version == 4 {
                synchsafe32(&data[pos + 4..pos + 8])
                    .or_else(|| be32_at(&data, pos + 4))
                    .unwrap_or(0) as usize
            } else {
                be32_at(&data, pos + 4).unwrap_or(0) as usize
            };
            pos += 10;
            if sz == 0 || pos.checked_add(sz).is_none_or(|e| e > data.len()) {
                break;
            }
            let payload = &data[pos..pos + sz];
            match id {
                b"TIT2" if meta.title.is_none() => meta.title = decode_id3_text(payload),
                b"TPE1" if meta.artist.is_none() => meta.artist = decode_id3_text(payload),
                b"TALB" if meta.album.is_none() => meta.album = decode_id3_text(payload),
                b"TDRC" | b"TYER" if meta.date.is_none() => meta.date = decode_id3_text(payload),
                _ => {}
            }
            pos += sz;
        }
    }

    finish_audio(meta, ext, "id3v2")
}

fn parse_vorbis_comment_block(d: &[u8]) -> Option<AudioMeta> {
    let vendor_len = le32_at(d, 0)? as usize;
    let mut pos = 4usize.checked_add(vendor_len)?;
    let count = le32_at(d, pos)? as usize;
    pos += 4;
    let mut meta = AudioMeta::default();
    for _ in 0..count.min(256) {
        let len = le32_at(d, pos)? as usize;
        pos += 4;
        let entry = d.get(pos..pos.checked_add(len)?)?;
        pos += len;
        let text = String::from_utf8_lossy(entry);
        if let Some((k, v)) = text.split_once('=') {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if k.eq_ignore_ascii_case("TITLE") && meta.title.is_none() {
                meta.title = Some(val.to_owned());
            } else if k.eq_ignore_ascii_case("ARTIST") && meta.artist.is_none() {
                meta.artist = Some(val.to_owned());
            } else if k.eq_ignore_ascii_case("ALBUM") && meta.album.is_none() {
                meta.album = Some(val.to_owned());
            } else if k.eq_ignore_ascii_case("DATE") && meta.date.is_none() {
                meta.date = Some(val.to_owned());
            }
        }
    }
    Some(meta)
}

fn suggest_flac(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let data = read_upto_vec(r, 0, MAX_HEADER_READ);
    if data.get(..4) != Some(b"fLaC") {
        return None;
    }
    let mut pos = 4usize;
    for _ in 0..64 {
        let hdr = data.get(pos..pos + 4)?;
        let is_last = hdr[0] & 0x80 != 0;
        let btype = hdr[0] & 0x7F;
        let len = (usize::from(hdr[1]) << 16) | (usize::from(hdr[2]) << 8) | usize::from(hdr[3]);
        pos += 4;
        let body = data.get(pos..pos.checked_add(len)?)?;
        if btype == 4 {
            let meta = parse_vorbis_comment_block(body)?;
            return finish_audio(meta, ext, "vorbis");
        }
        pos += len;
        if is_last {
            break;
        }
    }
    None
}

fn suggest_ogg(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let data = read_upto_vec(r, 0, 128 * 1024);
    if data.get(..4) != Some(b"OggS") {
        return None;
    }
    // Reassemble logical Ogg packets from the opening pages (bounded to 64 KiB).
    let mut pos = 0usize;
    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for _ in 0..32 {
        if pos + 27 > data.len() || &data[pos..pos + 4] != b"OggS" {
            break;
        }
        let nseg = usize::from(data[pos + 26]);
        let table_start = pos + 27;
        let body_start = table_start + nseg;
        if body_start > data.len() {
            break;
        }
        let lacing = &data[table_start..body_start];
        let mut body_pos = body_start;
        for &seg_len in lacing {
            let n = usize::from(seg_len);
            if body_pos + n > data.len() {
                break;
            }
            if current.len() + n <= 64 * 1024 {
                current.extend_from_slice(&data[body_pos..body_pos + n]);
            }
            body_pos += n;
            if seg_len < 255 {
                packets.push(std::mem::take(&mut current));
                if packets.len() >= 8 {
                    break;
                }
            }
        }
        pos = body_pos;
        if packets.len() >= 8 {
            break;
        }
    }
    if !current.is_empty() {
        packets.push(current);
    }

    for pkt in &packets {
        if let Some(rest) = pkt.strip_prefix(b"\x03vorbis")
            && let Some(meta) = parse_vorbis_comment_block(rest)
            && let Some(s) = finish_audio(meta, ext, "vorbis")
        {
            return Some(s);
        }
        if let Some(rest) = pkt.strip_prefix(b"OpusTags")
            && let Some(meta) = parse_vorbis_comment_block(rest)
            && let Some(s) = finish_audio(meta, ext, "vorbis")
        {
            return Some(s);
        }
    }
    None
}

fn suggest_m4a(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let (moov_off, moov_len) = find_top_bmff_box(r, b"moov")?;
    if moov_len > MAX_BMFF_META_READ {
        return None;
    }
    let moov = read_upto_vec(r, moov_off, moov_len as usize);
    let ilst = find_bmff_ilst(&moov)?;
    let mut meta = AudioMeta::default();
    for item in bmff::boxes(ilst).take(128) {
        let Some(val) = decode_ilst_data_box(item.payload) else {
            continue;
        };
        match &item.typ {
            b"\xA9nam" if meta.title.is_none() => meta.title = Some(val),
            b"\xA9ART" => meta.artist = Some(val),
            b"aART" if meta.artist.is_none() => meta.artist = Some(val),
            b"\xA9alb" if meta.album.is_none() => meta.album = Some(val),
            b"\xA9day" if meta.date.is_none() => meta.date = Some(val),
            _ => {}
        }
    }
    finish_audio(meta, ext, "mp4_ilst")
}

// ----------------------------------------- Office Documents (OOXML / ODF) --

fn extract_zip_member_bounded(r: &dyn ReadAt, member_name: &str) -> Option<Vec<u8>> {
    let len = r.len();
    if len < 22 {
        return None;
    }
    if len <= MAX_ZIP_WHOLE_READ {
        let data = read_upto_vec(r, 0, len as usize);
        let archive = ZipArchive::parse(&data, 0, 4096).ok()?;
        let member = archive.find(member_name)?;
        return archive.read(member, MAX_XML_INFLATE).ok();
    }
    // Large archive (> 16 MiB): read tail 128 KiB for EOCD + Central Directory,
    // then fetch only the target member's local header + compressed payload.
    let tail_len = len.min(128 * 1024) as usize;
    let tail_base = len - tail_len as u64;
    let tail = read_upto_vec(r, tail_base, tail_len);
    let archive = ZipArchive::parse(&tail, tail_base, 4096).ok()?;
    let member = archive.find(member_name)?;
    if member.is_encrypted()
        || member.uncompressed_size > MAX_XML_INFLATE as u64
        || member.compressed_size > MAX_XML_INFLATE as u64
    {
        return None;
    }
    let lfh = read_array::<30>(r, member.local_header_offset)?;
    if &lfh[..4] != b"PK\x03\x04" {
        return None;
    }
    let name_len = u64::from(le16_at(&lfh, 26)?);
    let extra_len = u64::from(le16_at(&lfh, 28)?);
    let data_off = member
        .local_header_offset
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;
    let raw = read_exact_vec(r, data_off, member.compressed_size as usize)?;
    match member.method {
        0 => Some(raw),
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, MAX_XML_INFLATE).ok(),
        _ => None,
    }
}

/// Extracts the inner text of the first matching XML tag (e.g. `"dc:title"`),
/// handling attributes on the opening tag and unescaping standard XML entities.
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find(&open_prefix) {
        let start = search_from + rel;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied()?;
        if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            search_from = after_name;
            continue;
        }
        let gt_rel = xml[after_name..].find('>')?;
        let gt_pos = after_name + gt_rel;
        if xml.as_bytes()[gt_pos - 1] == b'/' {
            // Self-closing empty element `<dc:title/>`.
            search_from = gt_pos + 1;
            continue;
        }
        let content_start = gt_pos + 1;
        let end_rel = xml[content_start..].find(&close_tag)?;
        let raw = xml[content_start..content_start + end_rel].trim();
        let decoded = unescape_xml(raw);
        let trimmed = decoded.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
        search_from = content_start + end_rel + close_tag.len();
    }
    None
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut ent = String::new();
        let mut closed = false;
        for c in chars.by_ref() {
            if c == ';' {
                closed = true;
                break;
            }
            ent.push(c);
            if ent.len() > 12 {
                break;
            }
        }
        if !closed {
            out.push('&');
            out.push_str(&ent);
            continue;
        }
        match ent.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Some(c) = u32::from_str_radix(&num[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(c);
                }
            }
            num if num.starts_with('#') => {
                if let Some(c) = num[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            _ => {
                out.push('&');
                out.push_str(&ent);
                out.push(';');
            }
        }
    }
    out
}

fn normalize_iso_date(raw: &str) -> Option<String> {
    let s = raw.trim();
    let prefix = s.get(..10)?;
    if !prefix.is_ascii() {
        return None;
    }
    let bytes = prefix.as_bytes();
    if bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && prefix.get(0..4)?.parse::<u32>().is_ok()
        && prefix.get(5..7)?.parse::<u32>().is_ok()
        && prefix.get(8..10)?.parse::<u32>().is_ok()
    {
        return Some(prefix.to_owned());
    }
    None
}

fn finish_document(
    title: Option<String>,
    author: Option<String>,
    date: Option<String>,
    ext: &str,
    source_tag: &'static str,
) -> Option<AutoNameSuggestion> {
    let title_clean = title
        .as_deref()
        .map(|s| sanitize_filename(s, 80))
        .filter(|s| !s.is_empty());
    let title_tok = title
        .as_deref()
        .map(|s| sanitize_token(s, 80))
        .filter(|s| !s.is_empty());
    let author_clean = author
        .as_deref()
        .map(|s| sanitize_filename(s, 64))
        .filter(|s| !s.is_empty());
    let author_tok = author
        .as_deref()
        .map(|s| sanitize_token(s, 64))
        .filter(|s| !s.is_empty());

    let stem = match (&title_tok, &author_tok, &date) {
        (Some(t), _, _) => t.clone(),
        (None, Some(a), Some(d)) => format!("{d}_{a}"),
        (None, Some(a), None) => a.clone(),
        (None, None, Some(d)) => d.clone(),
        (None, None, None) => return None,
    };
    let folder = match &author_clean {
        Some(a) => Some(format!("Documents/{a}")),
        None => Some("Documents".to_owned()),
    };
    let filename = build_filename(&stem, ext)?;
    Some(AutoNameSuggestion {
        filename,
        folder,
        source_tag,
        date,
        title: title_clean,
        camera_or_artist: author_clean,
    })
}

fn suggest_ooxml(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let xml_bytes = extract_zip_member_bounded(r, "docProps/core.xml")?;
    let xml = String::from_utf8_lossy(&xml_bytes);
    let title = extract_xml_tag(&xml, "dc:title");
    let creator = extract_xml_tag(&xml, "dc:creator");
    let created = extract_xml_tag(&xml, "dcterms:created").and_then(|d| normalize_iso_date(&d));
    finish_document(title, creator, created, ext, "ooxml_core")
}

fn suggest_odf(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let xml_bytes = extract_zip_member_bounded(r, "meta.xml")?;
    let xml = String::from_utf8_lossy(&xml_bytes);
    let title = extract_xml_tag(&xml, "dc:title");
    let creator = extract_xml_tag(&xml, "dc:creator")
        .or_else(|| extract_xml_tag(&xml, "meta:initial-creator"));
    let created = extract_xml_tag(&xml, "meta:creation-date")
        .or_else(|| extract_xml_tag(&xml, "dc:date"))
        .and_then(|d| normalize_iso_date(&d));
    finish_document(title, creator, created, ext, "odf_meta")
}

// -------------------------------------------------------------------- PDF --

fn suggest_pdf(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let head = read_upto_vec(r, 0, 1024);
    memchr::memmem::find(&head, b"%PDF-")?;

    let len = r.len();
    let data = if len <= MAX_PDF_WHOLE_READ {
        read_upto_vec(r, 0, len as usize)
    } else {
        // For huge PDFs, inspect the last 256 KiB (trailer & trailing objects).
        let tail_len = len.min(256 * 1024) as usize;
        read_upto_vec(r, len - tail_len as u64, tail_len)
    };

    let info_dict = find_pdf_info_dict(&data)?;
    let title = pdf_dict_string(info_dict, b"/Title");
    let author = pdf_dict_string(info_dict, b"/Author");
    let date = pdf_dict_string(info_dict, b"/CreationDate").and_then(|d| parse_pdf_date(&d));

    finish_document(title, author, date, ext, "pdf_info")
}

/// Locates the `/Info` dictionary slice (`<< ... >>`) in `data`.
fn find_pdf_info_dict(data: &[u8]) -> Option<&[u8]> {
    let tail_start = data.len().saturating_sub(64 * 1024);
    let tail = &data[tail_start..];
    let info_rel = memchr::memmem::rfind(tail, b"/Info")?;
    let mut pos = tail_start + info_rel + 5;
    pos = pdf_skip_ws(data, pos);

    // Direct inline dictionary `/Info << ... >>`.
    if data.get(pos..pos + 2) == Some(b"<<") {
        return pdf_extract_dict(data, pos);
    }

    // Indirect object reference `/Info N G R`.
    let (obj_num, after_num) = pdf_uint(data, pos)?;
    let pos2 = pdf_skip_ws(data, after_num);
    let (gen_num, after_gen) = pdf_uint(data, pos2)?;
    let pos3 = pdf_skip_ws(data, after_gen);
    if data.get(pos3) != Some(&b'R') {
        return None;
    }

    let needle = format!("{obj_num} {gen_num} obj");
    let mut from = 0;
    while let Some(rel) = memchr::memmem::find(&data[from..], needle.as_bytes()) {
        let at = from + rel;
        let boundary_ok = at == 0 || !data[at - 1].is_ascii_digit();
        if boundary_ok {
            let obj_body = pdf_skip_ws(data, at + needle.len());
            if data.get(obj_body..obj_body + 2) == Some(b"<<") {
                return pdf_extract_dict(data, obj_body);
            }
        }
        from = at + needle.len();
    }
    None
}

fn pdf_extract_dict(d: &[u8], start: usize) -> Option<&[u8]> {
    if d.get(start..start + 2) != Some(b"<<") {
        return None;
    }
    let mut depth = 0i32;
    let mut i = start;
    let limit = d.len().min(start + 64 * 1024);
    while i < limit {
        match d[i] {
            b'(' => {
                // Skip literal string so `>>` inside a string doesn't close the dict.
                let (_, end) = parse_pdf_literal_string(d, i)?;
                i = end;
            }
            b'<' if i + 1 < limit && d[i + 1] == b'<' => {
                depth += 1;
                i += 2;
            }
            b'>' if i + 1 < limit && d[i + 1] == b'>' => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(&d[start..i]);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn pdf_dict_string(dict: &[u8], key: &[u8]) -> Option<String> {
    let mut from = 0;
    while let Some(rel) = memchr::memmem::find(&dict[from..], key) {
        let at = from + rel;
        let after = at + key.len();
        // Ensure key isn't a prefix of a longer PDF name (e.g. `/TitleFoo`).
        if let Some(&b) = dict.get(after)
            && !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<')
        {
            from = after;
            continue;
        }
        let val_start = pdf_skip_ws(dict, after);
        match dict.get(val_start) {
            Some(b'(') => {
                let (raw, _) = parse_pdf_literal_string(dict, val_start)?;
                let s = decode_pdf_string_bytes(&raw);
                if !s.is_empty() {
                    return Some(s);
                }
            }
            Some(b'<') if dict.get(val_start + 1) != Some(&b'<') => {
                let raw = parse_pdf_hex_string(dict, val_start)?;
                let s = decode_pdf_string_bytes(&raw);
                if !s.is_empty() {
                    return Some(s);
                }
            }
            _ => {}
        }
        from = after;
    }
    None
}

/// Parses a PDF literal string `(...)`, handling nested parens and escapes.
fn parse_pdf_literal_string(d: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    if d.get(start) != Some(&b'(') {
        return None;
    }
    let mut out = Vec::new();
    let mut depth = 1u32;
    let mut i = start + 1;
    while i < d.len() && out.len() < 4096 {
        let b = d[i];
        match b {
            b'\\' => {
                i += 1;
                let esc = *d.get(i)?;
                match esc {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0C),
                    b'(' => out.push(b'('),
                    b')' => out.push(b')'),
                    b'\\' => out.push(b'\\'),
                    b'\r' => {
                        if d.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut oct = u32::from(esc - b'0');
                        for _ in 0..2 {
                            if let Some(&n) = d.get(i + 1)
                                && (b'0'..=b'7').contains(&n)
                            {
                                oct = (oct << 3) | u32::from(n - b'0');
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((oct & 0xFF) as u8);
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some((out, i));
                }
                out.push(b')');
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    None
}

/// Parses a PDF hex string `<FEFF...>`.
fn parse_pdf_hex_string(d: &[u8], start: usize) -> Option<Vec<u8>> {
    if d.get(start) != Some(&b'<') {
        return None;
    }
    let mut nibbles = Vec::new();
    let mut i = start + 1;
    while i < d.len() && nibbles.len() < 8192 {
        let b = d[i];
        i += 1;
        if b == b'>' {
            if nibbles.len() % 2 == 1 {
                nibbles.push(0);
            }
            let out = nibbles
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| (c[0] << 4) | c[1])
                .collect();
            return Some(out);
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C) {
            continue;
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibbles.push(nib);
    }
    None
}

fn decode_pdf_string_bytes(raw: &[u8]) -> String {
    let s = if raw.starts_with(&[0xFE, 0xFF]) {
        decode_utf16(&raw[2..], false)
    } else if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&raw[3..]).into_owned()
    } else if let Ok(utf8) = std::str::from_utf8(raw) {
        utf8.to_owned()
    } else {
        raw.iter().map(|&b| char::from(b)).collect()
    };
    s.trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_owned()
}

fn parse_pdf_date(raw: &str) -> Option<String> {
    let s = raw.trim().strip_prefix("D:").unwrap_or(raw.trim());
    if s.len() >= 8 {
        let y: u32 = s.get(0..4)?.parse().ok()?;
        let m: u32 = s.get(4..6)?.parse().ok()?;
        let d: u32 = s.get(6..8)?.parse().ok()?;
        if (1970..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
            return Some(format!("{y:04}-{m:02}-{d:02}"));
        }
    }
    None
}

fn pdf_skip_ws(d: &[u8], mut i: usize) -> usize {
    while i < d.len() && matches!(d[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0) {
        i += 1;
    }
    i
}

fn pdf_uint(d: &[u8], i: usize) -> Option<(u64, usize)> {
    let mut j = i;
    let mut v = 0u64;
    while j < d.len() && d[j].is_ascii_digit() && j - i < 12 {
        v = v * 10 + u64::from(d[j] - b'0');
        j += 1;
    }
    (j > i).then_some((v, j))
}

// --------------------------------------------------- Video (MP4 / MOV) --

/// Locates the payload `(offset, length)` of the first top-level ISOBMFF box
/// matching `target` via bounded positional reads.
fn find_top_bmff_box(r: &dyn ReadAt, target: &[u8; 4]) -> Option<(u64, u64)> {
    let len = r.len();
    let mut pos = 0u64;
    for _ in 0..1024 {
        if pos + 8 > len {
            return None;
        }
        let h = read_upto_vec(r, pos, 16);
        if h.len() < 8 {
            return None;
        }
        let size32 = be32_at(&h, 0)?;
        let typ: [u8; 4] = h[4..8].try_into().ok()?;
        if !bmff::printable_type(&typ) {
            return None;
        }
        let (hdr, size) = match size32 {
            0 => (8u64, len - pos),
            1 => {
                if h.len() < 16 {
                    return None;
                }
                (16u64, be64_at(&h, 8)?)
            }
            n => (8u64, u64::from(n)),
        };
        if size < hdr || pos.checked_add(size).is_none_or(|e| e > len) {
            return None;
        }
        if &typ == target {
            return Some((pos + hdr, size - hdr));
        }
        pos += size;
    }
    None
}

/// Converts QuickTime/MP4 creation time (seconds since 1904-01-01 00:00:00 UTC)
/// into `("YYYY-MM-DD_HHMMSS", "YYYY-MM")`.
fn quicktime_epoch_to_utc(qt_secs: u64) -> Option<(String, String)> {
    let unix = qt_secs.checked_sub(QUICKTIME_TO_UNIX_EPOCH)?;
    // Reject implausible dates outside 1990..=2100.
    const MIN_UNIX_1990: u64 = 631_152_000;
    const MAX_UNIX_2100: u64 = 4_102_444_800;
    if !(MIN_UNIX_1990..=MAX_UNIX_2100).contains(&unix) {
        return None;
    }
    let days = (unix / 86_400) as i64;
    let rem = unix % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    Some((
        format!("{y:04}-{m:02}-{d:02}_{hh:02}{mm:02}{ss:02}"),
        format!("{y:04}-{m:02}"),
    ))
}

/// Howard Hinnant's proleptic Gregorian calendar conversion from days since
/// 1970-01-01 to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Locates `ilst` inside `moov` (checking `moov/udta/meta/ilst` and `moov/meta/ilst`,
/// supporting both ISO fullbox `meta` and QuickTime non-fullbox `meta`).
fn find_bmff_ilst(moov: &[u8]) -> Option<&[u8]> {
    let meta_containers = [
        bmff::child(moov, b"udta").and_then(|u| bmff::child(u, b"meta")),
        bmff::child(moov, b"meta"),
    ];
    for meta in meta_containers.into_iter().flatten() {
        // ISO BMFF `meta` is a full box (4 bytes of version/flags before children).
        if let Some(after) = meta.get(4..)
            && let Some(ilst) = bmff::child(after, b"ilst")
        {
            return Some(ilst);
        }
        // QuickTime `.mov` sometimes omits the 4-byte full-box header on `meta`.
        if let Some(ilst) = bmff::child(meta, b"ilst") {
            return Some(ilst);
        }
    }
    None
}

fn decode_ilst_data_box(item_payload: &[u8]) -> Option<String> {
    let data = bmff::child(item_payload, b"data")?;
    if data.len() < 8 {
        return None;
    }
    let dtype = be32_at(data, 0)? & 0x00FF_FFFF;
    let raw = &data[8..];
    let s = match dtype {
        1 => String::from_utf8_lossy(raw).into_owned(),
        2 => decode_utf16(raw, false),
        _ => return None,
    };
    let trimmed = s.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Parses QuickTime `moov/meta` `keys` + `ilst` (used by iPhone/macOS `.mov`).
fn parse_quicktime_keys_meta(moov: &[u8]) -> (Option<String>, Option<String>) {
    let Some(meta) = bmff::child(moov, b"meta") else {
        return (None, None);
    };
    let body = if let Some(after) = meta.get(4..)
        && bmff::child(after, b"keys").is_some()
    {
        after
    } else {
        meta
    };
    let (Some(keys_box), Some(ilst_box)) = (bmff::child(body, b"keys"), bmff::child(body, b"ilst"))
    else {
        return (None, None);
    };
    let count = be32_at(keys_box, 4).unwrap_or(0).min(256) as usize;
    let mut keys = Vec::with_capacity(count);
    let mut pos = 8usize;
    for _ in 0..count {
        let Some(sz) = be32_at(keys_box, pos).map(|s| s as usize) else {
            break;
        };
        if sz < 8 || pos + sz > keys_box.len() {
            break;
        }
        let key_str = String::from_utf8_lossy(&keys_box[pos + 8..pos + sz]).into_owned();
        keys.push(key_str);
        pos += sz;
    }

    let mut model = None;
    let mut title = None;
    for item in bmff::boxes(ilst_box).take(256) {
        let idx = u32::from_be_bytes(item.typ) as usize;
        let Some(key_name) = idx.checked_sub(1).and_then(|i| keys.get(i)) else {
            continue;
        };
        let Some(val) = decode_ilst_data_box(item.payload) else {
            continue;
        };
        match key_name.as_str() {
            "com.apple.quicktime.model" if model.is_none() => model = Some(val),
            "com.apple.quicktime.make" if model.is_none() => model = Some(val),
            "com.apple.quicktime.title" | "com.apple.quicktime.displayname" if title.is_none() => {
                title = Some(val);
            }
            _ => {}
        }
    }
    (model, title)
}

/// Decodes a classic QuickTime `udta` string atom (`2-byte len + 2-byte lang + text`).
fn decode_qt_udta_string(payload: &[u8]) -> Option<String> {
    if payload.len() >= 4 {
        let slen = usize::from(be16_at(payload, 0)?);
        if slen > 0 && 4 + slen <= payload.len() {
            let s = String::from_utf8_lossy(&payload[4..4 + slen])
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_owned();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    let fallback = String::from_utf8_lossy(payload)
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_owned();
    (!fallback.is_empty() && fallback.chars().all(|c| !c.is_control())).then_some(fallback)
}

fn suggest_mp4_mov(r: &dyn ReadAt, ext: &str) -> Option<AutoNameSuggestion> {
    let (moov_off, moov_len) = find_top_bmff_box(r, b"moov")?;
    if moov_len > MAX_BMFF_META_READ {
        return None;
    }
    let moov = read_upto_vec(r, moov_off, moov_len as usize);

    // 1. Creation time from `mvhd`.
    let mvhd_date = bmff::child(&moov, b"mvhd").and_then(|mvhd| {
        let qt = if mvhd.first() == Some(&1) {
            be64_at(mvhd, 4)?
        } else {
            u64::from(be32_at(mvhd, 4)?)
        };
        quicktime_epoch_to_utc(qt)
    });

    // 2. Camera model / title from QuickTime keys+ilst, standard ilst, or udta atoms.
    let (mut camera, mut title) = parse_quicktime_keys_meta(&moov);
    if let Some(ilst) = find_bmff_ilst(&moov) {
        for item in bmff::boxes(ilst).take(128) {
            let Some(val) = decode_ilst_data_box(item.payload) else {
                continue;
            };
            match &item.typ {
                b"\xA9nam" if title.is_none() => title = Some(val),
                b"\xA9mod" => camera = Some(val),
                b"\xA9mak" | b"\xA9too" if camera.is_none() => camera = Some(val),
                _ => {}
            }
        }
    }
    if let Some(udta) = bmff::child(&moov, b"udta") {
        for b in bmff::boxes(udta).take(64) {
            match &b.typ {
                b"\xA9mod" if camera.is_none() => camera = decode_qt_udta_string(b.payload),
                b"\xA9mak" | b"\xA9too" if camera.is_none() => {
                    camera = decode_qt_udta_string(b.payload);
                }
                b"\xA9nam" if title.is_none() => title = decode_qt_udta_string(b.payload),
                b"FIRM" | b"HMMT" | b"GPMF" if camera.is_none() => {
                    if b.typ == *b"FIRM"
                        && let Some(fw) = decode_qt_udta_string(b.payload)
                        && fw.to_ascii_uppercase().contains("GOPRO")
                    {
                        camera = Some("GoPro".to_owned());
                    } else if matches!(&b.typ, b"HMMT" | b"GPMF") {
                        camera = Some("GoPro".to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    let camera_clean = camera
        .as_deref()
        .map(|s| sanitize_filename(s, 64))
        .filter(|s| !s.is_empty());
    let title_clean = title
        .as_deref()
        .map(|s| sanitize_filename(s, 80))
        .filter(|s| !s.is_empty());
    let label_tok = title
        .as_deref()
        .or(camera.as_deref())
        .map(|s| sanitize_token(s, 64))
        .filter(|s| !s.is_empty());

    let (stem, date_out, folder, source_tag) = match (mvhd_date, label_tok) {
        (Some((dt, ym)), Some(lbl)) => (
            format!("{dt}_{lbl}"),
            Some(dt),
            Some(format!("Videos/{ym}")),
            "mp4_mvhd",
        ),
        (Some((dt, ym)), None) => (
            dt.clone(),
            Some(dt),
            Some(format!("Videos/{ym}")),
            "mp4_mvhd",
        ),
        (None, Some(lbl)) => (lbl, None, Some("Videos".to_owned()), "mp4_meta"),
        (None, None) => return None,
    };

    let filename = build_filename(&stem, ext)?;
    Some(AutoNameSuggestion {
        filename,
        folder,
        source_tag,
        date: date_out,
        title: title_clean,
        camera_or_artist: camera_clean,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bmff::build::{bx, cat, full};
    use crate::crc::crc32;

    // --------------------------------------------------- Sanitization tests

    #[test]
    fn sanitize_strips_traversal_controls_and_reserved_names() {
        assert_eq!(sanitize_filename("../../etc/passwd", 64), "etc_passwd");
        assert_eq!(
            sanitize_filename("..\\..\\Windows\\System32\\cmd.exe", 64),
            "Windows_System32_cmd.exe"
        );
        assert_eq!(
            sanitize_filename("hello\0world\x07\x1F!", 64),
            "helloworld!"
        );
        assert_eq!(sanitize_filename("  ...report...  ", 64), "report");
        assert_eq!(sanitize_filename("a<b>c:d\"e|f?g*h", 64), "a_b_c_d_e_f_g_h");
        assert!(!sanitize_filename("foo..bar....baz", 64).contains(".."));

        // Windows reserved device names (bare, lowercase, and with extensions).
        for reserved in [
            "CON", "con", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "lpt9",
        ] {
            let s = sanitize_filename(reserved, 64);
            assert!(s.starts_with('_'), "{reserved} -> {s}");
            let with_ext = sanitize_filename(&format!("{reserved}.txt"), 64);
            assert!(with_ext.starts_with('_'), "{reserved}.txt -> {with_ext}");
        }

        // UTF-8 safe truncation.
        let truncated = sanitize_filename("日本語ファイル名テスト", 10);
        assert!(truncated.len() <= 10);
        assert!(!truncated.is_empty());
        assert_eq!(sanitize_filename("anything", 0), "");
    }

    // ------------------------------------------------------- EXIF builders

    fn build_exif_tiff(make: &str, model: &str, dt_orig: &str) -> Vec<u8> {
        // Minimal little-endian TIFF with IFD0 (Make, Model, ExifIFD) + ExifIFD (DateTimeOriginal).
        let mut t = Vec::new();
        t.extend_from_slice(b"II*\0");
        t.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8

        // Layout:
        // 8..8+2+3*12+4 = 8..50 (IFD0: 3 entries)
        // 50..50+2+1*12+4 = 50..68 (ExifIFD: 1 entry)
        // 68.. strings
        let exif_ifd_off = 50u32;
        let make_off = 68u32;
        let make_bytes = format!("{make}\0");
        let model_off = make_off + make_bytes.len() as u32;
        let model_bytes = format!("{model}\0");
        let dt_off = model_off + model_bytes.len() as u32;
        let dt_bytes = format!("{dt_orig}\0");

        // IFD0
        t.extend_from_slice(&3u16.to_le_bytes());
        // Make (0x010F)
        t.extend_from_slice(&0x010Fu16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&(make_bytes.len() as u32).to_le_bytes());
        t.extend_from_slice(&make_off.to_le_bytes());
        // Model (0x0110)
        t.extend_from_slice(&0x0110u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&(model_bytes.len() as u32).to_le_bytes());
        t.extend_from_slice(&model_off.to_le_bytes());
        // ExifIFDPointer (0x8769)
        t.extend_from_slice(&0x8769u16.to_le_bytes());
        t.extend_from_slice(&4u16.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&exif_ifd_off.to_le_bytes());
        // next IFD = 0
        t.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(t.len(), exif_ifd_off as usize);

        // ExifIFD
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&0x9003u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&(dt_bytes.len() as u32).to_le_bytes());
        t.extend_from_slice(&dt_off.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(t.len(), make_off as usize);

        t.extend_from_slice(make_bytes.as_bytes());
        t.extend_from_slice(model_bytes.as_bytes());
        t.extend_from_slice(dt_bytes.as_bytes());
        t
    }

    #[test]
    fn jpeg_and_tiff_and_heic_exif_naming() {
        let tiff = build_exif_tiff("Apple", "iPhone 15 Pro", "2024:07:14 15:23:01");

        // JPEG with APP1 Exif.
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);
        jpg.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        jpg.extend_from_slice(&app1);
        jpg.extend_from_slice(&[0xFF, 0xD9]);

        let s = suggest_name(&jpg, 0, jpg.len() as u64, "jpg").unwrap();
        assert_eq!(s.filename, "2024-07-14_152301_iPhone_15_Pro.jpg");
        assert_eq!(s.folder.as_deref(), Some("Photos/2024-07"));
        assert_eq!(s.source_tag, "exif");
        assert_eq!(s.date.as_deref(), Some("2024-07-14_152301"));
        assert_eq!(s.camera_or_artist.as_deref(), Some("iPhone 15 Pro"));

        // Direct TIFF/DNG/CR2/NEF/ARW.
        let dng = suggest_name(&tiff, 0, tiff.len() as u64, "dng").unwrap();
        assert_eq!(dng.filename, "2024-07-14_152301_iPhone_15_Pro.dng");
        assert_eq!(dng.folder.as_deref(), Some("Photos/2024-07"));

        // HEIC with Exif item stored in `idat`.
        let mut exif_payload = 0u32.to_be_bytes().to_vec();
        exif_payload.extend_from_slice(&tiff);
        let infe = full(
            b"infe",
            0x0200_0000,
            &[0, 2, 0, 0, b'E', b'x', b'i', b'f', 0],
        );
        let iinf = full(b"iinf", 0, &[&1u16.to_be_bytes()[..], &infe].concat());
        // iloc v1: method=1 (idat), 1 item (id=2), off_sz=4, len_sz=4, base_sz=0, idx_sz=0.
        let mut iloc_body = vec![0x44, 0x00];
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // item count
        iloc_body.extend_from_slice(&2u16.to_be_bytes()); // item_id = 2
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // construction_method = 1 (idat)
        iloc_body.extend_from_slice(&0u16.to_be_bytes()); // dref
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // extent count
        iloc_body.extend_from_slice(&0u32.to_be_bytes()); // extent offset
        iloc_body.extend_from_slice(&(exif_payload.len() as u32).to_be_bytes());
        let iloc = full(b"iloc", 0x0100_0000, &iloc_body);
        let idat = bx(b"idat", &exif_payload);
        let meta = full(b"meta", 0, &cat(&[iinf, iloc, idat]));
        let heic = cat(&[bx(b"ftyp", b"heic\0\0\0\0mif1heic"), meta]);
        let h = suggest_name(&heic, 0, heic.len() as u64, "heic").unwrap();
        assert_eq!(h.filename, "2024-07-14_152301_iPhone_15_Pro.heic");
        assert_eq!(h.folder.as_deref(), Some("Photos/2024-07"));
    }

    // -------------------------------------------------------- Audio tests

    fn id3_frame(id: &[u8; 4], encoding: u8, text: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(id);
        f.extend_from_slice(&((1 + text.len()) as u32).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.push(encoding);
        f.extend_from_slice(text);
        f
    }

    fn encode_synchsafe(n: u32) -> [u8; 4] {
        [
            ((n >> 21) & 0x7F) as u8,
            ((n >> 14) & 0x7F) as u8,
            ((n >> 7) & 0x7F) as u8,
            (n & 0x7F) as u8,
        ]
    }

    fn vorbis_comments(entries: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&4u32.to_le_bytes());
        v.extend_from_slice(b"test");
        v.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            v.extend_from_slice(&(e.len() as u32).to_le_bytes());
            v.extend_from_slice(e.as_bytes());
        }
        v
    }

    #[test]
    fn mp3_id3v2_utf8_latin1_and_utf16_bom() {
        // UTF-16LE with BOM for artist, UTF-8 for title.
        let mut artist_u16 = vec![0xFF, 0xFE];
        for cu in "Daft Punk".encode_utf16() {
            artist_u16.extend_from_slice(&cu.to_le_bytes());
        }
        let body = [
            id3_frame(b"TPE1", 1, &artist_u16),
            id3_frame(b"TIT2", 3, b"Around the World"),
            id3_frame(b"TALB", 0, b"Homework"),
        ]
        .concat();
        let mut mp3 = b"ID3\x03\x00\x00".to_vec();
        mp3.extend_from_slice(&encode_synchsafe(body.len() as u32));
        mp3.extend_from_slice(&body);

        let s = suggest_name(&mp3, 0, mp3.len() as u64, "mp3").unwrap();
        assert_eq!(s.filename, "Daft Punk - Around the World.mp3");
        assert_eq!(s.folder.as_deref(), Some("Audio/Daft Punk"));
        assert_eq!(s.source_tag, "id3v2");
        assert_eq!(s.title.as_deref(), Some("Around the World"));
        assert_eq!(s.camera_or_artist.as_deref(), Some("Daft Punk"));
    }

    #[test]
    fn flac_ogg_and_m4a_audio_naming() {
        // FLAC
        let vc = vorbis_comments(&["ARTIST=Miles Davis", "TITLE=So What"]);
        let mut flac = b"fLaC".to_vec();
        flac.push(0x84); // last block + type 4 (VORBIS_COMMENT)
        flac.push(((vc.len() >> 16) & 0xFF) as u8);
        flac.push(((vc.len() >> 8) & 0xFF) as u8);
        flac.push((vc.len() & 0xFF) as u8);
        flac.extend_from_slice(&vc);
        let f = suggest_name(&flac, 0, flac.len() as u64, "flac").unwrap();
        assert_eq!(f.filename, "Miles Davis - So What.flac");
        assert_eq!(f.folder.as_deref(), Some("Audio/Miles Davis"));
        assert_eq!(f.source_tag, "vorbis");

        // Ogg Vorbis
        let mut pkt = b"\x03vorbis".to_vec();
        pkt.extend_from_slice(&vc);
        let mut ogg = b"OggS".to_vec();
        ogg.extend_from_slice(&[0u8; 22]); // version..seq..crc
        ogg.push(1); // 1 segment
        ogg.push(pkt.len() as u8);
        ogg.extend_from_slice(&pkt);
        let o = suggest_name(&ogg, 0, ogg.len() as u64, "ogg").unwrap();
        assert_eq!(o.filename, "Miles Davis - So What.ogg");
        assert_eq!(o.folder.as_deref(), Some("Audio/Miles Davis"));

        // M4A (moov/udta/meta/ilst)
        let data_box = |txt: &str| {
            let mut p = vec![0, 0, 0, 1, 0, 0, 0, 0];
            p.extend_from_slice(txt.as_bytes());
            bx(b"data", &p)
        };
        let ilst = bx(
            b"ilst",
            &cat(&[
                bx(b"\xA9ART", &data_box("Boards of Canada")),
                bx(b"\xA9nam", &data_box("Roygbiv")),
            ]),
        );
        let meta = full(b"meta", 0, &ilst);
        let moov = bx(b"moov", &bx(b"udta", &meta));
        let m4a = cat(&[bx(b"ftyp", b"M4A \0\0\0\0M4A isom"), moov]);
        let m = suggest_name(&m4a, 0, m4a.len() as u64, "m4a").unwrap();
        assert_eq!(m.filename, "Boards of Canada - Roygbiv.m4a");
        assert_eq!(m.folder.as_deref(), Some("Audio/Boards of Canada"));
        assert_eq!(m.source_tag, "mp4_ilst");
    }

    // ------------------------------------------------ Office / ODF tests

    fn build_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in members {
            let off = v.len() as u32;
            let crc = crc32(data);
            let comp = miniz_oxide::deflate::compress_to_vec(data, 6);
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            common.extend_from_slice(&8u16.to_le_bytes()); // deflate
            common.extend_from_slice(&[0; 4]);
            common.extend_from_slice(&crc.to_le_bytes());
            common.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(name.len() as u16).to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&common);
            v.extend_from_slice(name.as_bytes());
            v.extend_from_slice(&comp);
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&common);
            cd.extend_from_slice(&[0u8; 10]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = v.len() as u32;
        v.extend_from_slice(&cd);
        v.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        v.extend_from_slice(&(members.len() as u16).to_le_bytes());
        v.extend_from_slice(&(members.len() as u16).to_le_bytes());
        v.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        v.extend_from_slice(&cd_off.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    #[test]
    fn ooxml_and_odt_document_naming() {
        let core_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>Q3 Budget &amp; Forecast 2025</dc:title>
  <dc:creator>Jane Doe</dc:creator>
  <dcterms:created xsi:type="dcterms:W3CDTF">2025-07-01T09:30:00Z</dcterms:created>
</cp:coreProperties>"#;
        let xlsx = build_zip(&[("docProps/core.xml", core_xml)]);
        let s = suggest_name(&xlsx, 0, xlsx.len() as u64, "xlsx").unwrap();
        assert_eq!(s.filename, "Q3_Budget_&_Forecast_2025.xlsx");
        assert_eq!(s.folder.as_deref(), Some("Documents/Jane Doe"));
        assert_eq!(s.source_tag, "ooxml_core");
        assert_eq!(s.date.as_deref(), Some("2025-07-01"));

        let meta_xml = br#"<office:document-meta>
<office:meta><dc:title>Project Proposal</dc:title><dc:creator>Alex</dc:creator>
<meta:creation-date>2024-11-20T12:00:00</meta:creation-date></office:meta></office:document-meta>"#;
        let odt = build_zip(&[("meta.xml", meta_xml)]);
        let o = suggest_name(&odt, 0, odt.len() as u64, "odt").unwrap();
        assert_eq!(o.filename, "Project_Proposal.odt");
        assert_eq!(o.folder.as_deref(), Some("Documents/Alex"));
        assert_eq!(o.source_tag, "odf_meta");
    }

    // ---------------------------------------------------------- PDF tests

    #[test]
    fn pdf_info_literal_and_utf16be_hex_strings() {
        // Indirect /Info with escaped literal string & UTF-16BE hex string.
        // "Tax Return 2024" in UTF-16BE hex with FEFF BOM.
        let mut hex = String::from("FEFF");
        for cu in "Tax Return 2024".encode_utf16() {
            hex.push_str(&format!("{cu:04X}"));
        }
        let pdf = format!(
            "%PDF-1.7\n1 0 obj\n<< /Title <{hex}> /Author (Alice \\(CPA\\)) /CreationDate (D:20250410120000Z) >>\nendobj\ntrailer\n<< /Size 2 /Info 1 0 R >>\n%%EOF\n"
        );
        let bytes = pdf.into_bytes();
        let s = suggest_name(&bytes, 0, bytes.len() as u64, "pdf").unwrap();
        assert_eq!(s.filename, "Tax_Return_2024.pdf");
        assert_eq!(s.folder.as_deref(), Some("Documents/Alice (CPA)"));
        assert_eq!(s.source_tag, "pdf_info");
        assert_eq!(s.date.as_deref(), Some("2025-04-10"));
    }

    // ------------------------------------------------------ MP4/MOV tests

    #[test]
    fn mp4_mvhd_epoch_and_camera_model_naming() {
        // 2024-08-03 11:04:22 UTC in Unix seconds:
        // 2024-08-03 = 19938 days since 1970-01-01 -> 19938*86400 + 11*3600 + 4*60 + 22 = 1_722_683_062.
        let unix_secs: u64 = 1_722_683_062;
        let qt_secs = (unix_secs + QUICKTIME_TO_UNIX_EPOCH) as u32;
        let mut mvhd = vec![0u8; 96];
        mvhd[0..4].copy_from_slice(&qt_secs.to_be_bytes());
        let mvhd_box = full(b"mvhd", 0, &mvhd);

        let mut data_payload = vec![0, 0, 0, 1, 0, 0, 0, 0];
        data_payload.extend_from_slice(b"GoPro");
        let ilst = bx(b"ilst", &bx(b"\xA9mod", &bx(b"data", &data_payload)));
        let udta = bx(b"udta", &full(b"meta", 0, &ilst));
        let moov = bx(b"moov", &cat(&[mvhd_box, udta]));
        let mp4 = cat(&[bx(b"ftyp", b"isom\0\0\x02\0isommp41"), moov]);

        let s = suggest_name(&mp4, 0, mp4.len() as u64, "mp4").unwrap();
        assert_eq!(s.filename, "2024-08-03_110422_GoPro.mp4");
        assert_eq!(s.folder.as_deref(), Some("Videos/2024-08"));
        assert_eq!(s.source_tag, "mp4_mvhd");
        assert_eq!(s.date.as_deref(), Some("2024-08-03_110422"));
        assert_eq!(s.camera_or_artist.as_deref(), Some("GoPro"));
    }

    #[test]
    fn corrupt_multibyte_utf8_dates_never_panic() {
        // Valid date prefix followed by multi-byte UTF-8 whose byte indices 11..19 split codepoints.
        let exif_utf8 = "2024:05:12 \u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}";
        assert_eq!(
            normalize_exif_date(exif_utf8),
            Some(("2024-05-12".to_owned(), "2024-05".to_owned()))
        );
        // Multi-byte UTF-8 inside the first 10 bytes of ISO & EXIF dates.
        assert_eq!(normalize_exif_date("20\u{2603}:05:12 10:20:30"), None);
        assert_eq!(normalize_iso_date("20\u{00E9}\u{00E9}-05-12"), None);
        assert_eq!(normalize_iso_date("2024-05-\u{2603}1"), None);
        assert_eq!(normalize_iso_date("\u{1F4C5}2024-05-12"), None);
        // Valid ASCII dates still normalize cleanly.
        assert_eq!(
            normalize_iso_date("2025-07-01T09:30:00Z"),
            Some("2025-07-01".to_owned())
        );
        assert_eq!(
            normalize_exif_date("2025:07:01 09:30:00"),
            Some(("2025-07-01_093000".to_owned(), "2025-07".to_owned()))
        );
    }
}
