//! Content verification: does a recovered file still hold its data?
//!
//! Metadata can describe a deleted file perfectly while its blocks are long gone. The
//! classic case is an SSD with TRIM: once a file is deleted, the drive discards its
//! blocks and they read back as zeros. [`verify_entry_content`] probes the first and
//! last 4 KiB of an entry's content, straight from the source, and classifies it:
//!
//! - [`ContentStatus::ZeroedTrim`]: a deleted file whose probed bytes are all zero.
//! - [`ContentStatus::Verified`]: the header matches what the extension promises (JPEG
//!   `FF D8 FF`, PNG, PDF, ZIP/Office, MP4/MOV `ftyp`, SQLite, FLAC, WAV, GIF, WebP,
//!   TIFF, ...), or a text file looks like text.
//! - [`ContentStatus::HeaderMismatch`]: the extension has a known signature and the
//!   bytes do not carry it (reused blocks, or a misnamed file).
//! - [`ContentStatus::Unchecked`]: folders, empty files, unknown formats and unreadable
//!   content (for example a locked encrypted volume).
//!
//! Results can be stored in the session ([`verify_entries`], [`verify_deleted`]) so the
//! UI and exports can use them without probing again.

use bib_carver::validate::{validate_payload_deep, FullValidationReport, ValidationVerdict};
use bib_carver::ReadAt;
use bib_fs::EntryKind;
use serde::{Deserialize, Serialize};

use crate::category::extension_of;
use crate::error::Result;
use crate::preview::RecoveryContext;
use crate::session::{ContentLocation, SessionEntry};

/// Bytes probed at each end of a file.
pub const PROBE_LEN: usize = 4096;

/// What a content probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStatus {
    /// The content carries the signature its extension promises (or reads as text).
    Verified,
    /// A deleted file whose probed blocks read back as zeros: almost always an SSD that
    /// discarded them after deletion (TRIM). The content cannot be recovered.
    ZeroedTrim,
    /// The extension has a known signature and the content does not carry it.
    HeaderMismatch,
    /// Not checked: folders, empty files, unknown formats or unreadable content.
    Unchecked,
}

impl ContentStatus {
    /// Stable lowercase identifier (identical to the serde name).
    pub fn as_str(self) -> &'static str {
        match self {
            ContentStatus::Verified => "verified",
            ContentStatus::ZeroedTrim => "zeroed_trim",
            ContentStatus::HeaderMismatch => "header_mismatch",
            ContentStatus::Unchecked => "unchecked",
        }
    }

    /// Parses [`as_str`](Self::as_str) output.
    pub fn parse(s: &str) -> Option<Self> {
        [
            ContentStatus::Verified,
            ContentStatus::ZeroedTrim,
            ContentStatus::HeaderMismatch,
            ContentStatus::Unchecked,
        ]
        .into_iter()
        .find(|c| c.as_str() == s)
    }

    /// `true` when the content is known to be unusable.
    pub fn is_lost(self) -> bool {
        self == ContentStatus::ZeroedTrim
    }
}

impl std::fmt::Display for ContentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Totals of a [`verify_deleted`] run, or detailed deep-verification metadata for a
/// single entry ([`verify_entry_deep`], [`verify_bytes_deep`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Files probed.
    pub checked: u64,
    /// [`ContentStatus::Verified`].
    pub verified: u64,
    /// [`ContentStatus::ZeroedTrim`].
    pub zeroed: u64,
    /// [`ContentStatus::HeaderMismatch`].
    pub mismatched: u64,
    /// [`ContentStatus::Unchecked`].
    pub unchecked: u64,
    /// Deep-verification verdict (`"intact"`, `"repairable"`, `"truncated"`, `"corrupt"`,
    /// `"trim_zeroed"`, or `"unverified"`), populated by [`verify_entry_deep`] and
    /// [`verify_bytes_deep`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    /// Actionable repair hint when a file is repairable or partially damaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_hint: Option<String>,
    /// Decoded or parsed `(width, height)` in pixels, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<(u32, u32)>,
}

impl VerifyReport {
    /// Builds a single-entry [`VerifyReport`] from a [`ContentStatus`] and deep
    /// validation report.
    pub fn from_deep(
        status: ContentStatus,
        deep: &FullValidationReport,
        ext: Option<&str>,
    ) -> Self {
        let mut r = Self {
            verdict: Some(verdict_as_str(deep.verdict).to_string()),
            repair_hint: repair_hint_for(ext, deep),
            dimensions: deep.dimensions,
            ..Self::default()
        };
        r.add(status);
        r
    }

    /// The [`ContentStatus`] summarized by a single-entry report.
    pub fn status(&self) -> ContentStatus {
        if self.verified > 0 {
            ContentStatus::Verified
        } else if self.zeroed > 0 {
            ContentStatus::ZeroedTrim
        } else if self.mismatched > 0 {
            ContentStatus::HeaderMismatch
        } else {
            ContentStatus::Unchecked
        }
    }

    fn add(&mut self, s: ContentStatus) {
        self.checked += 1;
        match s {
            ContentStatus::Verified => self.verified += 1,
            ContentStatus::ZeroedTrim => self.zeroed += 1,
            ContentStatus::HeaderMismatch => self.mismatched += 1,
            ContentStatus::Unchecked => self.unchecked += 1,
        }
    }
}

/// Stable snake_case identifier for a [`ValidationVerdict`]:
/// `"intact"`, `"repairable"`, `"truncated"`, `"corrupt"`, `"trim_zeroed"`, or
/// `"unverified"`.
pub fn verdict_as_str(verdict: ValidationVerdict) -> &'static str {
    match verdict {
        ValidationVerdict::Intact => "intact",
        ValidationVerdict::Repairable => "repairable",
        ValidationVerdict::Truncated => "truncated",
        ValidationVerdict::Corrupt => "corrupt",
        ValidationVerdict::TrimZeroed => "trim_zeroed",
        ValidationVerdict::Unverified => "unverified",
    }
}

/// Maps a deep [`ValidationVerdict`] onto the existing [`ContentStatus`] variants without
/// introducing breaking enum variants.
pub fn verdict_to_content_status(
    verdict: ValidationVerdict,
    deleted: bool,
    ext: Option<&str>,
) -> ContentStatus {
    match verdict {
        ValidationVerdict::Intact => ContentStatus::Verified,
        ValidationVerdict::TrimZeroed => {
            if deleted {
                ContentStatus::ZeroedTrim
            } else if ext.is_some_and(|e| header_matches(e, &[]).is_some()) {
                ContentStatus::HeaderMismatch
            } else {
                ContentStatus::Unchecked
            }
        }
        ValidationVerdict::Repairable
        | ValidationVerdict::Truncated
        | ValidationVerdict::Corrupt => ContentStatus::HeaderMismatch,
        ValidationVerdict::Unverified => ContentStatus::Unchecked,
    }
}

/// Builds a human-readable repair hint from a [`FullValidationReport`] when the payload
/// is repairable or truncated.
pub fn repair_hint_for(ext: Option<&str>, deep: &FullValidationReport) -> Option<String> {
    let ext_lower = ext.map(|e| e.trim_start_matches('.').to_ascii_lowercase());
    match deep.verdict {
        ValidationVerdict::Repairable => {
            let hint = match ext_lower.as_deref() {
                Some("mp4" | "mov" | "m4v" | "m4a" | "m4b" | "qt" | "3gp" | "3g2") => format!(
                    "Unfinalized video container ({}): repair by rebuilding the moov atom \
                     from a reference clip recorded on the same device.",
                    deep.detail
                ),
                Some("heic" | "heif" | "avif" | "hif") => format!(
                    "Incomplete HEIF/HEIC container ({}): media payload is present and \
                     may be recoverable by rebuilding the meta box.",
                    deep.detail
                ),
                Some("jpg" | "jpeg" | "jpe" | "jfif") => format!(
                    "Incomplete JPEG framing ({}): repairable by restoring missing \
                     DHT/DQT tables or appending an EOI marker.",
                    deep.detail
                ),
                _ => format!("Repairable file structure ({}).", deep.detail),
            };
            Some(hint)
        }
        ValidationVerdict::Truncated => Some(format!(
            "Truncated payload ({}): partial content may still be viewable or repairable.",
            deep.detail
        )),
        _ => None,
    }
}

fn at(buf: &[u8], offset: usize, magic: &[u8]) -> bool {
    buf.get(offset..offset + magic.len()) == Some(magic)
}

fn within(buf: &[u8], limit: usize, magic: &[u8]) -> bool {
    let hay = buf.get(..limit.min(buf.len())).unwrap_or_default();
    hay.windows(magic.len()).any(|w| w == magic)
}

/// ISO base media (MP4, MOV, HEIC, ...): a `ftyp` box first (or after a leading
/// `free`/`skip`/`wide` box), or a QuickTime atom.
fn iso_bmff(head: &[u8], quicktime: bool) -> bool {
    if at(head, 4, b"ftyp") {
        return true;
    }
    if quicktime
        && [b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"]
            .iter()
            .any(|a| at(head, 4, *a))
    {
        return true;
    }
    // Some cameras/muxers place a small `free`/`skip`/`wide` box before `ftyp`.
    if [b"free", b"skip", b"wide"].iter().any(|a| at(head, 4, *a)) {
        if let Some(arr) = head.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()) {
            let sz = u32::from_be_bytes(arr) as usize;
            if sz >= 8 && sz + 8 <= head.len() && at(head, sz + 4, b"ftyp") {
                return true;
            }
        }
    }
    false
}

fn riff(head: &[u8], form: &[u8; 4]) -> bool {
    (at(head, 0, b"RIFF") || at(head, 0, b"RF64")) && at(head, 8, form)
}

fn tiff(head: &[u8]) -> bool {
    at(head, 0, b"II*\0") || at(head, 0, b"MM\0*") || at(head, 0, b"II+\0") || at(head, 0, b"MM\0+")
}

fn zip(head: &[u8]) -> bool {
    at(head, 0, b"PK\x03\x04") || at(head, 0, b"PK\x05\x06") || at(head, 0, b"PK\x07\x08")
}

fn mp3(head: &[u8]) -> bool {
    at(head, 0, b"ID3") || matches!(head, [0xFF, b, ..] if b & 0xE0 == 0xE0 && (b >> 1) & 0x03 != 0)
}

/// Extensions whose content is plain text.
fn is_text_extension(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "md"
            | "markdown"
            | "csv"
            | "tsv"
            | "log"
            | "json"
            | "xml"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "mjs"
            | "jsx"
            | "ts"
            | "tsx"
            | "py"
            | "rs"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "java"
            | "kt"
            | "swift"
            | "go"
            | "rb"
            | "php"
            | "sh"
            | "bash"
            | "zsh"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "conf"
            | "cfg"
            | "sql"
            | "svg"
            | "srt"
            | "vtt"
    )
}

/// `true` when `buf` reads as text: UTF-16 with a byte-order mark, or no NUL bytes and
/// almost no control characters (UTF-8 and legacy 8-bit encodings both pass).
pub fn looks_like_text(buf: &[u8]) -> bool {
    if at(buf, 0, b"\xFF\xFE") || at(buf, 0, b"\xFE\xFF") {
        return true;
    }
    if buf.is_empty() || buf.contains(&0) {
        return false;
    }
    let control = buf
        .iter()
        .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B))
        .count();
    control * 50 <= buf.len()
}

/// Whether `head` carries the signature of extension `ext`: `Some(true)` / `Some(false)`,
/// or `None` when the extension has no signature this module knows.
pub fn header_matches(ext: &str, head: &[u8]) -> Option<bool> {
    let ok = match ext {
        "jpg" | "jpeg" | "jpe" | "jfif" => at(head, 0, b"\xFF\xD8\xFF"),
        "png" => at(head, 0, b"\x89PNG\r\n\x1a\n"),
        "gif" => at(head, 0, b"GIF87a") || at(head, 0, b"GIF89a"),
        "webp" => riff(head, b"WEBP"),
        "bmp" => at(head, 0, b"BM"),
        "tif" | "tiff" | "dng" | "nef" | "nrw" | "cr2" | "arw" | "srw" | "pef" => tiff(head),
        "orf" => at(head, 0, b"IIRO") || at(head, 0, b"IIRS") || tiff(head),
        "rw2" => at(head, 0, b"IIU\0") || tiff(head),
        "raf" => at(head, 0, b"FUJIFILMCCD-RAW"),
        "psd" => at(head, 0, b"8BPS"),
        "ico" => at(head, 0, b"\0\0\x01\0"),
        "icns" => at(head, 0, b"icns"),
        "heic" | "heif" | "avif" | "cr3" | "3gp" | "3g2" | "m4a" | "m4b" | "m4v" | "mp4" => {
            iso_bmff(head, false)
        }
        "mov" | "qt" => iso_bmff(head, true),
        "mkv" | "webm" | "mka" => at(head, 0, b"\x1A\x45\xDF\xA3"),
        "avi" => riff(head, b"AVI "),
        "wav" => riff(head, b"WAVE"),
        "flac" => at(head, 0, b"fLaC"),
        "mp3" => mp3(head),
        "ogg" | "oga" | "ogv" | "opus" => at(head, 0, b"OggS"),
        "aif" | "aiff" | "aifc" => {
            at(head, 0, b"FORM") && (at(head, 8, b"AIFF") || at(head, 8, b"AIFC"))
        }
        "caf" => at(head, 0, b"caff"),
        "mpg" | "mpeg" | "vob" | "vro" => {
            at(head, 0, b"\0\0\x01\xBA") || at(head, 0, b"\0\0\x01\xB3")
        }
        "pdf" => within(head, 1024, b"%PDF-"),
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "zip" | "jar" | "apk"
        | "pages" | "numbers" | "key" | "ipa" | "xpi" => zip(head),
        "doc" | "xls" | "ppt" | "msg" | "msi" => at(head, 0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
        "rtf" => at(head, 0, b"{\\rtf"),
        "sqlite" | "sqlite3" | "db" => at(head, 0, b"SQLite format 3\0"),
        "gz" | "tgz" => at(head, 0, b"\x1F\x8B"),
        "bz2" | "tbz2" => at(head, 0, b"BZh"),
        "xz" | "txz" => at(head, 0, b"\xFD7zXZ\0"),
        "zst" => at(head, 0, b"\x28\xB5\x2F\xFD"),
        "7z" => at(head, 0, b"7z\xBC\xAF\x27\x1C"),
        "rar" => at(head, 0, b"Rar!\x1A\x07"),
        "tar" => at(head, 257, b"ustar"),
        "exe" | "dll" => at(head, 0, b"MZ"),
        "class" => at(head, 0, b"\xCA\xFE\xBA\xBE"),
        "wasm" => at(head, 0, b"\0asm"),
        "woff" => at(head, 0, b"wOFF"),
        "woff2" => at(head, 0, b"wOF2"),
        "otf" => at(head, 0, b"OTTO"),
        "ttf" => at(head, 0, b"\0\x01\0\0") || at(head, 0, b"true"),
        e if is_text_extension(e) => looks_like_text(head),
        _ => return None,
    };
    Some(ok)
}

/// Classifies probed bytes: `head` and `tail` are the first and last bytes of the
/// content (the same buffer for small files), `ext` the lowercase extension.
pub fn classify_content(
    ext: Option<&str>,
    deleted: bool,
    head: &[u8],
    tail: &[u8],
) -> ContentStatus {
    if head.is_empty() {
        return ContentStatus::Unchecked;
    }
    let zero = head.iter().all(|&b| b == 0) && tail.iter().all(|&b| b == 0);
    if zero && deleted {
        return ContentStatus::ZeroedTrim;
    }
    match ext.and_then(|e| header_matches(e, head)) {
        Some(true) => ContentStatus::Verified,
        Some(false) => ContentStatus::HeaderMismatch,
        None => ContentStatus::Unchecked,
    }
}

/// Probes the first and last [`PROBE_LEN`] bytes of `entry` from the source and
/// classifies its content. Never fails: unreadable content is
/// [`ContentStatus::Unchecked`].
pub fn verify_entry_content(ctx: &RecoveryContext, entry: &SessionEntry) -> ContentStatus {
    if entry.kind != EntryKind::File || entry.size == 0 {
        return ContentStatus::Unchecked;
    }
    match ctx.session().content_location(entry.id) {
        Ok(loc) => verify_location(ctx, entry, &loc),
        Err(_) => ContentStatus::Unchecked,
    }
}

/// Reads `len` bytes (fewer at the end) of `loc` at `offset`.
fn read_probe(
    ctx: &RecoveryContext,
    loc: &ContentLocation,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while let Some(dst) = out.get_mut(done..).filter(|d| !d.is_empty()) {
        let n = ctx.read_location(loc, offset.saturating_add(done as u64), dst)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    out.truncate(done);
    Ok(out)
}

/// [`verify_entry_content`] for an already-resolved content location.
fn verify_location(
    ctx: &RecoveryContext,
    entry: &SessionEntry,
    loc: &ContentLocation,
) -> ContentStatus {
    if entry.kind != EntryKind::File || entry.size == 0 {
        return ContentStatus::Unchecked;
    }
    let head_len = usize::try_from(entry.size.min(PROBE_LEN as u64)).unwrap_or(PROBE_LEN);
    let Ok(head) = read_probe(ctx, loc, 0, head_len) else {
        return ContentStatus::Unchecked;
    };
    let tail = if entry.size > PROBE_LEN as u64 {
        match read_probe(ctx, loc, entry.size - PROBE_LEN as u64, PROBE_LEN) {
            Ok(t) => t,
            Err(_) => return ContentStatus::Unchecked,
        }
    } else {
        head.clone()
    };
    let ext = entry
        .extension
        .clone()
        .or_else(|| extension_of(&entry.name));
    classify_content(ext.as_deref(), entry.deleted, &head, &tail)
}

/// Positional [`ReadAt`] adapter over a [`RecoveryContext`] and [`ContentLocation`].
struct LocationReadAt<'a> {
    ctx: &'a RecoveryContext,
    loc: &'a ContentLocation,
    len: u64,
}

impl ReadAt for LocationReadAt<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max = usize::try_from(self.len - offset)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(dst) = buf.get_mut(..max) else {
            return Ok(0);
        };
        self.ctx
            .read_location(self.loc, offset, dst)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn len(&self) -> u64 {
        self.len
    }
}

/// Runs bounded full-decode verification on in-memory `data` using
/// [`bib_carver::validate::validate_payload_deep`], returning a [`VerifyReport`] with
/// `verdict`, `repair_hint`, and `dimensions` populated.
pub fn verify_bytes_deep(ext: Option<&str>, deleted: bool, data: &[u8]) -> VerifyReport {
    if data.is_empty() {
        let mut r = VerifyReport {
            verdict: Some("unverified".into()),
            ..VerifyReport::default()
        };
        r.add(ContentStatus::Unchecked);
        return r;
    }
    let ext_str = ext.unwrap_or("");
    let deep = validate_payload_deep(&data, 0, data.len() as u64, ext_str);
    let status = if deep.verdict == ValidationVerdict::Unverified {
        let head = data.get(..data.len().min(PROBE_LEN)).unwrap_or_default();
        let tail = data
            .get(data.len().saturating_sub(PROBE_LEN)..)
            .unwrap_or_default();
        classify_content(ext, deleted, head, tail)
    } else {
        verdict_to_content_status(deep.verdict, deleted, ext)
    };
    VerifyReport::from_deep(status, &deep, ext)
}

/// Runs bounded full-decode verification on `entry` via
/// [`bib_carver::validate::validate_payload_deep`], returning a [`VerifyReport`] carrying
/// the deep `verdict`, actionable `repair_hint`, and decoded `dimensions`.
///
/// For formats without a deep decoder (such as plain text or WAV), falls back to the
/// fast head/tail header probe while reporting `verdict = Some("unverified")` (or
/// `"trim_zeroed"` when all bytes are uniformly wiped).
pub fn verify_entry_deep(ctx: &RecoveryContext, entry: &SessionEntry) -> VerifyReport {
    if entry.kind != EntryKind::File || entry.size == 0 {
        let mut r = VerifyReport {
            verdict: Some("unverified".into()),
            ..VerifyReport::default()
        };
        r.add(ContentStatus::Unchecked);
        return r;
    }
    let Ok(loc) = ctx.session().content_location(entry.id) else {
        let mut r = VerifyReport {
            verdict: Some("unverified".into()),
            ..VerifyReport::default()
        };
        r.add(ContentStatus::Unchecked);
        return r;
    };
    let ext = entry
        .extension
        .clone()
        .or_else(|| extension_of(&entry.name));
    let reader = LocationReadAt {
        ctx,
        loc: &loc,
        len: entry.size,
    };
    let deep = validate_payload_deep(&reader, 0, entry.size, ext.as_deref().unwrap_or(""));
    let status = if deep.verdict == ValidationVerdict::Unverified {
        verify_location(ctx, entry, &loc)
    } else {
        verdict_to_content_status(deep.verdict, entry.deleted, ext.as_deref())
    };
    VerifyReport::from_deep(status, &deep, ext.as_deref())
}

/// Verifies entries `ids` and records the results in the session. Unknown ids are
/// skipped.
pub fn verify_entries(ctx: &RecoveryContext, ids: &[i64]) -> Result<Vec<(i64, ContentStatus)>> {
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if let Some(e) = ctx.session().get_entry(id)? {
            out.push((id, verify_entry_content(ctx, &e)));
        }
    }
    ctx.session().set_content_statuses(&out)?;
    Ok(out)
}

/// Deleted files read per page of [`verify_deleted`] (in disk order within a page).
const VERIFY_PAGE: u64 = 1000;

/// Verifies up to `limit` deleted files of the session (filesystem entries and carved
/// hits), records the results and returns the totals. Each page of files is probed in
/// on-disk order, so a spinning disk reads forward instead of seeking back and forth.
/// `stop` is checked between files.
pub fn verify_deleted(
    ctx: &RecoveryContext,
    limit: u64,
    stop: &dyn Fn() -> bool,
) -> Result<VerifyReport> {
    let mut report = VerifyReport::default();
    let mut after = 0i64;
    'pages: loop {
        if report.checked >= limit || stop() {
            break;
        }
        let want = VERIFY_PAGE.min(limit - report.checked);
        let mut page = ctx.session().verify_deleted_locations(after, want)?;
        let Some(last) = page.last() else {
            break;
        };
        after = last.0.id;
        page.sort_by_key(|(e, loc)| {
            (
                loc.as_ref()
                    .and_then(ContentLocation::first_phys)
                    .unwrap_or(u64::MAX),
                e.id,
            )
        });
        let mut batch = Vec::with_capacity(page.len());
        for (e, loc) in &page {
            if report.checked >= limit || stop() {
                ctx.session().set_content_statuses(&batch)?;
                break 'pages;
            }
            let s = match loc {
                Some(loc) => verify_location(ctx, e, loc),
                None => ContentStatus::Unchecked,
            };
            report.add(s);
            batch.push((e.id, s));
        }
        ctx.session().set_content_statuses(&batch)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        let jpeg = b"\xFF\xD8\xFF\xE0\0\x10JFIF";
        assert_eq!(header_matches("jpg", jpeg), Some(true));
        assert_eq!(header_matches("jpg", b"\x89PNG\r\n\x1a\n"), Some(false));
        assert_eq!(header_matches("png", b"\x89PNG\r\n\x1a\n...."), Some(true));
        assert_eq!(header_matches("pdf", b"junk\n%PDF-1.7\n"), Some(true));
        assert_eq!(header_matches("docx", b"PK\x03\x04...."), Some(true));
        assert_eq!(header_matches("mp4", b"\0\0\0\x20ftypisom"), Some(true));
        assert_eq!(header_matches("mov", b"\0\0\0\x08wide...."), Some(true));
        assert_eq!(header_matches("mp4", b"\0\0\0\x08wide...."), Some(false));
        assert_eq!(
            header_matches("sqlite", b"SQLite format 3\0..."),
            Some(true)
        );
        assert_eq!(header_matches("flac", b"fLaC\0\0\0\x22"), Some(true));
        assert_eq!(header_matches("wav", b"RIFF\x24\0\0\0WAVEfmt "), Some(true));
        assert_eq!(
            header_matches("webp", b"RIFF\x24\0\0\0WEBPVP8 "),
            Some(true)
        );
        assert_eq!(
            header_matches("webp", b"RIFF\x24\0\0\0WAVEfmt "),
            Some(false)
        );
        assert_eq!(header_matches("gif", b"GIF89a.."), Some(true));
        assert_eq!(header_matches("tiff", b"MM\0*...."), Some(true));
        assert_eq!(header_matches("mp3", b"\xFF\xFB\x90\x44"), Some(true));
        assert_eq!(header_matches("mp3", b"\xFF\x00\x90\x44"), Some(false));
        assert_eq!(
            header_matches("txt", "héllo wörld\n".as_bytes()),
            Some(true)
        );
        assert_eq!(header_matches("txt", b"\0\0\x01\x02binary"), Some(false));
        assert_eq!(header_matches("xyz", b"anything"), None);
    }

    #[test]
    fn classification() {
        let zero = [0u8; 4096];
        assert_eq!(
            classify_content(Some("jpg"), true, &zero, &zero),
            ContentStatus::ZeroedTrim
        );
        assert_eq!(
            classify_content(None, true, &zero, &zero),
            ContentStatus::ZeroedTrim
        );
        // A live file of zeros is real content, not TRIM.
        assert_eq!(
            classify_content(Some("jpg"), false, &zero, &zero),
            ContentStatus::HeaderMismatch
        );
        assert_eq!(
            classify_content(Some("bin"), false, &zero, &zero),
            ContentStatus::Unchecked
        );
        // Zeroed head but data at the end: partly reused, not TRIM.
        assert_eq!(
            classify_content(Some("png"), true, &zero, b"IEND"),
            ContentStatus::HeaderMismatch
        );
        assert_eq!(
            classify_content(Some("png"), true, b"\x89PNG\r\n\x1a\n", b"IEND"),
            ContentStatus::Verified
        );
        assert_eq!(
            classify_content(Some("png"), true, &[], &[]),
            ContentStatus::Unchecked
        );
        for s in [
            ContentStatus::Verified,
            ContentStatus::ZeroedTrim,
            ContentStatus::HeaderMismatch,
            ContentStatus::Unchecked,
        ] {
            assert_eq!(ContentStatus::parse(s.as_str()), Some(s));
            assert_eq!(
                serde_json::to_string(&s).unwrap_or_default(),
                format!("\"{}\"", s.as_str())
            );
        }
    }

    fn test_crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        let crc = test_crc32(out.get(start..).unwrap_or_default());
        out.extend_from_slice(&crc.to_be_bytes());
    }

    fn valid_rgb_png(w: u32, h: u32) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
        png_chunk(&mut out, b"IHDR", &ihdr);
        let mut raw = Vec::with_capacity(h as usize * (1 + w as usize * 3));
        for y in 0..h {
            raw.push(0); // filter None
            for x in 0..w {
                raw.push((x.wrapping_mul(17) & 0xFF) as u8);
                raw.push((y.wrapping_mul(31) & 0xFF) as u8);
                raw.push(((x ^ y).wrapping_mul(13) & 0xFF) as u8);
            }
        }
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
        png_chunk(&mut out, b"IDAT", &z);
        png_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn bmff_box(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn deep_verification_intact_repairable_and_trim_zeroed() {
        // 1. Intact PNG -> verified + "intact" + dimensions
        let png = valid_rgb_png(16, 12);
        let r_intact = verify_bytes_deep(Some("png"), true, &png);
        assert_eq!(r_intact.status(), ContentStatus::Verified);
        assert_eq!(r_intact.verified, 1);
        assert_eq!(r_intact.verdict.as_deref(), Some("intact"));
        assert_eq!(r_intact.dimensions, Some((16, 12)));
        assert!(r_intact.repair_hint.is_none());

        // 2. Unfinalized MP4 missing `moov` (ftyp + mdat with valid H.264 NAL) -> repairable
        let ftyp = bmff_box(b"ftyp", b"isom\0\0\x02\0isommp41");
        let mut nal = Vec::new();
        nal.extend_from_slice(&20u32.to_be_bytes());
        nal.push(0x65); // H.264 IDR slice NAL
        nal.extend_from_slice(&[0x33; 19]);
        let unfinalized_mp4 = [ftyp, bmff_box(b"mdat", &nal)].concat();
        let r_rep = verify_bytes_deep(Some("mp4"), true, &unfinalized_mp4);
        assert_eq!(r_rep.status(), ContentStatus::HeaderMismatch);
        assert_eq!(r_rep.mismatched, 1);
        assert_eq!(r_rep.verdict.as_deref(), Some("repairable"));
        let hint = r_rep.repair_hint.as_deref().unwrap_or("");
        assert!(
            hint.to_ascii_lowercase().contains("moov"),
            "expected moov repair hint, got {hint:?}"
        );

        // 3. TRIM-zeroed deleted file -> ZeroedTrim + "trim_zeroed"
        let zeros = vec![0u8; 8192];
        let r_trim = verify_bytes_deep(Some("jpg"), true, &zeros);
        assert_eq!(r_trim.status(), ContentStatus::ZeroedTrim);
        assert_eq!(r_trim.zeroed, 1);
        assert_eq!(r_trim.verdict.as_deref(), Some("trim_zeroed"));
        assert!(r_trim.repair_hint.is_none());

        // 4. Backward-compatible serde deserialization of legacy VerifyReport JSON
        let legacy_json = r#"{"checked":4,"verified":2,"zeroed":1,"mismatched":1,"unchecked":0}"#;
        let parsed: VerifyReport = serde_json::from_str(legacy_json).unwrap_or_default();
        assert_eq!(parsed.checked, 4);
        assert_eq!(parsed.verified, 2);
        assert_eq!(parsed.verdict, None);
        assert_eq!(parsed.repair_hint, None);
        assert_eq!(parsed.dimensions, None);
    }

    #[test]
    fn verify_entry_deep_reads_from_recovery_context() {
        use std::sync::Arc;

        use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
        use bib_io::MemoryBlockDevice;

        use crate::devices::{Source, TargetSpec};
        use crate::scanner::{ScanMode, ScanStatus};
        use crate::session::{ScanMeta, ScanSession};

        let png = valid_rgb_png(20, 10);
        let ftyp = bmff_box(b"ftyp", b"isom\0\0\x02\0isommp41");
        let mut nal = Vec::new();
        nal.extend_from_slice(&20u32.to_be_bytes());
        nal.push(0x65);
        nal.extend_from_slice(&[0x44; 19]);
        let mp4 = [ftyp, bmff_box(b"mdat", &nal)].concat();

        let mut img = vec![0u8; 64 * 1024];
        if let Some(dst) = img.get_mut(4096..4096 + png.len()) {
            dst.copy_from_slice(&png);
        }
        if let Some(dst) = img.get_mut(16384..16384 + mp4.len()) {
            dst.copy_from_slice(&mp4);
        }
        // Offset 32768..40960 stays all-zero (TRIM-zeroed carved entry).

        let dev = Arc::new(MemoryBlockDevice::new(img));
        let source = Source::from_device("deep-verify-test", dev).ok();
        assert!(source.is_some());
        let Some(source) = source else { return };

        let mut session = match ScanSession::in_memory() {
            Ok(s) => s,
            Err(_) => return,
        };
        let meta = ScanMeta {
            source_path: source.origin().display(),
            source_size: source.len(),
            target: TargetSpec {
                partition: None,
                offset_bytes: 0,
                len_bytes: source.len(),
            },
            mode: ScanMode::CarveOnly,
            history_id: None,
            status: ScanStatus::Completed,
            started_at: 1,
            updated_at: 1,
            finished_at: Some(1),
            metadata_mode: None,
            carve_done: true,
            carve_checkpoint: source.len(),
            carve_total: source.len(),
            error: None,
        };
        assert!(session.put_scan_meta(&meta).is_ok());

        let hits = vec![
            (
                CarvedFile {
                    id: 1,
                    kind: SignatureKind::Png,
                    category: FileCategory::Photo,
                    extension: "png",
                    mime_type: "image/png",
                    offset: 4096,
                    size: png.len() as u64,
                    confidence: Confidence::High,
                    size_validated: true,
                    suggested_name: "ok.png".into(),
                    overlaps_known_extent: false,
                    known_extent_overlap_bytes: 0,
                },
                0u64,
            ),
            (
                CarvedFile {
                    id: 2,
                    kind: SignatureKind::Isobmff,
                    category: FileCategory::Video,
                    extension: "mp4",
                    mime_type: "video/mp4",
                    offset: 16384,
                    size: mp4.len() as u64,
                    confidence: Confidence::Medium,
                    size_validated: false,
                    suggested_name: "unfinalized.mp4".into(),
                    overlaps_known_extent: false,
                    known_extent_overlap_bytes: 0,
                },
                0u64,
            ),
            (
                CarvedFile {
                    id: 3,
                    kind: SignatureKind::Jpeg,
                    category: FileCategory::Photo,
                    extension: "jpg",
                    mime_type: "image/jpeg",
                    offset: 32768,
                    size: 8192,
                    confidence: Confidence::Low,
                    size_validated: false,
                    suggested_name: "trimmed.jpg".into(),
                    overlaps_known_extent: false,
                    known_extent_overlap_bytes: 0,
                },
                0u64,
            ),
        ];
        let inserted = session.insert_carved(&hits).ok().unwrap_or_default();
        let files: Vec<SessionEntry> = inserted
            .into_iter()
            .filter(|e| e.kind == EntryKind::File)
            .collect();
        assert_eq!(files.len(), 3);

        let reg = crate::default_registry();
        let ctx = RecoveryContext::with_source(&reg, session, source, None).ok();
        assert!(ctx.is_some());
        let Some(ctx) = ctx else { return };

        let png_entry = files.iter().find(|e| e.name == "ok.png");
        let mp4_entry = files.iter().find(|e| e.name == "unfinalized.mp4");
        let trim_entry = files.iter().find(|e| e.name == "trimmed.jpg");

        let r_png = png_entry.map(|e| verify_entry_deep(&ctx, e));
        let r_mp4 = mp4_entry.map(|e| verify_entry_deep(&ctx, e));
        let r_trim = trim_entry.map(|e| verify_entry_deep(&ctx, e));

        assert_eq!(
            r_png.as_ref().and_then(|r| r.verdict.as_deref()),
            Some("intact")
        );
        assert_eq!(r_png.as_ref().and_then(|r| r.dimensions), Some((20, 10)));
        assert_eq!(
            r_png.as_ref().map(VerifyReport::status),
            Some(ContentStatus::Verified)
        );

        assert_eq!(
            r_mp4.as_ref().and_then(|r| r.verdict.as_deref()),
            Some("repairable")
        );
        assert!(r_mp4
            .as_ref()
            .and_then(|r| r.repair_hint.as_ref())
            .is_some());
        assert_eq!(
            r_mp4.as_ref().map(VerifyReport::status),
            Some(ContentStatus::HeaderMismatch)
        );

        assert_eq!(
            r_trim.as_ref().and_then(|r| r.verdict.as_deref()),
            Some("trim_zeroed")
        );
        assert_eq!(
            r_trim.as_ref().map(VerifyReport::status),
            Some(ContentStatus::ZeroedTrim)
        );
    }
}
