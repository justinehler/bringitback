//! Deep structural payload validation.
//!
//! The carver's detectors prove that a hit *starts* like a file and find its
//! end. [`validate_payload`] goes further on a recovered (or carved) byte
//! range and checks that the content is structurally decodable, so a UI can
//! separate intact recoveries from files whose clusters were reused:
//!
//! * **JPEG** — every marker segment through each `SOS` scan to `EOI`; the
//!   entropy-coded data must only contain stuffed bytes and in-order restart
//!   markers, and long zero-filled runs (wiped or never-written sectors) are
//!   reported.
//! * **PNG** — every chunk and its CRC-32, `IHDR`/`PLTE`/`IDAT`/`IEND` order,
//!   and the `IDAT` zlib stream is inflated to check the exact image data
//!   length and (non-interlaced) row filter bytes.
//! * **ISOBMFF** (MP4, MOV, M4V, M4A, 3GP, CR3, HEIC, HEIF, AVIF) — the
//!   top-level box chain, `ftyp`, `moov`/`mdat` (or `meta`/`iloc`) presence,
//!   and that every `stco`/`co64` chunk offset and `iloc` extent lands inside
//!   the data.
//! * **PDF** — `%PDF-` header, final `startxref` and `%%EOF`, and the
//!   cross-reference table (or stream) it points at, whose in-use entries
//!   must point at the objects they name.
//! * **ZIP** and ZIP packages (DOCX, XLSX, PPTX, EPUB, ODF, Procreate,
//!   Sketch, iWork, JAR, APK) — `EOCD` (and ZIP64), central directory
//!   bounds, every local header, stored and deflated member CRC-32s, and
//!   the members each package type requires.
//! * **SQLite** — the 100-byte header, page size and count against the data
//!   length, the page-1 b-tree header and cell pointers, and the root page
//!   of every table and index in `sqlite_schema`.
//!
//! Everything is pure Rust over a byte slice, bounded (decompression work is
//! capped) and panic-free.

use std::fmt;
use std::io::Cursor;

use image::{ImageFormat, ImageReader, Limits};
use miniz_oxide::DataFormat;

use crate::archive_peek::{ZipArchive, ZipError, ZipMember};
use crate::bmff::{self, BoxSpan as Bx, WalkError};
use crate::crc::crc32;
use crate::reader::ReadAt;
use crate::sqlite_carve;
use crate::util::{be16_at, be32_at, be64_at, inflate_all, le16_at, le32_at, read_upto_vec};

/// Result of [`validate_payload`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PayloadValidation {
    /// The structure was walked completely and is consistent.
    Valid,
    /// The data ends before the structure does (missing tail).
    Truncated {
        /// What was missing.
        reason: String,
    },
    /// The structure is present but inconsistent (overwritten or damaged).
    Corrupt {
        /// What was wrong.
        reason: String,
    },
    /// No deep validator exists for this extension.
    Unsupported,
}

impl PayloadValidation {
    /// Whether the payload passed validation.
    pub fn is_valid(&self) -> bool {
        matches!(self, PayloadValidation::Valid)
    }

    /// The reason of a [`PayloadValidation::Truncated`] or
    /// [`PayloadValidation::Corrupt`] result.
    pub fn reason(&self) -> Option<&str> {
        match self {
            PayloadValidation::Truncated { reason } | PayloadValidation::Corrupt { reason } => {
                Some(reason)
            }
            _ => None,
        }
    }
}

impl fmt::Display for PayloadValidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadValidation::Valid => f.write_str("valid"),
            PayloadValidation::Truncated { reason } => write!(f, "truncated: {reason}"),
            PayloadValidation::Corrupt { reason } => write!(f, "corrupt: {reason}"),
            PayloadValidation::Unsupported => f.write_str("unsupported"),
        }
    }
}

/// High-level post-carve verification verdict produced by [`validate_payload_deep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidationVerdict {
    /// Full decode and/or bitstream verification succeeded cleanly.
    Intact,
    /// Container framing or tables are missing or incomplete (for example a JPEG
    /// missing `EOI` or `DHT`/`DQT`, or an MP4/MOV/HEIC missing `moov`/`meta`),
    /// but valid media payloads were found and are eligible for repair.
    Repairable,
    /// Leading headers are valid, but the payload ends prematurely.
    Truncated,
    /// Bitstream decoding, checksums, or container structures failed verification.
    Corrupt,
    /// The entire payload is a single repeated byte value (all `0x00`, all `0xFF`,
    /// or another uniform TRIM/wipe fill).
    TrimZeroed,
    /// No deep verifier exists for this extension, or the file exceeded bounded
    /// decode/inflate limits.
    Unverified,
}

impl ValidationVerdict {
    /// Whether the payload passed full verification as intact.
    pub const fn is_intact(self) -> bool {
        matches!(self, ValidationVerdict::Intact)
    }

    /// Whether the payload is damaged in a way that recovery/repair tools can fix.
    pub const fn is_repairable(self) -> bool {
        matches!(self, ValidationVerdict::Repairable)
    }
}

impl fmt::Display for ValidationVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationVerdict::Intact => f.write_str("intact"),
            ValidationVerdict::Repairable => f.write_str("repairable"),
            ValidationVerdict::Truncated => f.write_str("truncated"),
            ValidationVerdict::Corrupt => f.write_str("corrupt"),
            ValidationVerdict::TrimZeroed => f.write_str("trim-zeroed"),
            ValidationVerdict::Unverified => f.write_str("unverified"),
        }
    }
}

/// Detailed post-carve verification report returned by [`validate_payload_deep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullValidationReport {
    /// Honest classification verdict from deep verification.
    pub verdict: ValidationVerdict,
    /// Human-readable summary of what passed or why verification failed.
    pub detail: String,
    /// Backward-compatible structural result from [`validate_payload`].
    pub legacy: PayloadValidation,
    /// Decoded or parsed `(width, height)` in pixels, when known.
    pub dimensions: Option<(u32, u32)>,
    /// Number of decoded images, video frames/samples, PDF pages, ZIP members,
    /// or SQLite pages verified.
    pub decoded_frames: u32,
}

/// Maximum pixel area (`width * height`) allowed for bounded image decoding.
pub const MAX_DECODE_PIXELS: u64 = 64_000_000;
/// Maximum uncompressed bytes allowed for bounded inflate/LZW verification.
pub const MAX_DEEP_INFLATE: u64 = 32 << 20;
/// Maximum bytes read into memory for full-file deep decode verification.
const MAX_DEEP_READ: u64 = 64 << 20;
/// Maximum allocation budget handed to the `image` crate decoders.
const MAX_IMAGE_ALLOC: u64 = 256 << 20;

/// Validators, selected by file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Jpeg,
    Png,
    WebP,
    Bmp,
    Tiff,
    Gif,
    Bmff(BmffFlavour),
    Pdf,
    Zip(Package),
    Sqlite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BmffFlavour {
    /// MP4/MOV/M4A/3GP: `moov` (or fragments) and `mdat`.
    Movie,
    /// Canon CR3: `moov` or `meta` with `mdat`.
    Cr3,
    /// HEIC/HEIF/AVIF: `meta` (image items) or `moov` (sequences).
    Image,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Package {
    Plain,
    Docx,
    Xlsx,
    Pptx,
    Epub,
    Odf,
    Procreate,
    Sketch,
    IWork,
    Apk,
}

fn kind_of(ext: &str) -> Option<Kind> {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    Some(match ext.as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" => Kind::Jpeg,
        "png" => Kind::Png,
        "webp" => Kind::WebP,
        "bmp" | "dib" => Kind::Bmp,
        "tif" | "tiff" => Kind::Tiff,
        "gif" => Kind::Gif,
        "mp4" | "m4v" | "m4a" | "m4b" | "mov" | "qt" | "3gp" | "3g2" => {
            Kind::Bmff(BmffFlavour::Movie)
        }
        "cr3" => Kind::Bmff(BmffFlavour::Cr3),
        "heic" | "heif" | "avif" | "hif" => Kind::Bmff(BmffFlavour::Image),
        "pdf" => Kind::Pdf,
        "zip" | "jar" => Kind::Zip(Package::Plain),
        "docx" | "docm" => Kind::Zip(Package::Docx),
        "xlsx" | "xlsm" => Kind::Zip(Package::Xlsx),
        "pptx" | "pptm" => Kind::Zip(Package::Pptx),
        "epub" => Kind::Zip(Package::Epub),
        "odt" | "ods" | "odp" | "odg" => Kind::Zip(Package::Odf),
        "procreate" => Kind::Zip(Package::Procreate),
        "sketch" => Kind::Zip(Package::Sketch),
        "pages" | "numbers" | "key" => Kind::Zip(Package::IWork),
        "apk" => Kind::Zip(Package::Apk),
        "sqlite" | "sqlite3" | "db" => Kind::Sqlite,
        _ => return None,
    })
}

/// Whether [`validate_payload`] has a deep validator for `ext` (with or
/// without a leading dot, case-insensitive).
pub fn is_supported(ext: &str) -> bool {
    kind_of(ext).is_some()
}

/// Validates the structure of `data`, a complete file of type `ext` (the
/// extension, with or without a leading dot, case-insensitive).
///
/// ```
/// use bib_carver::validate::{PayloadValidation, validate_payload};
///
/// assert_eq!(validate_payload("png", b"\x89PNG\r\n\x1a\n"), PayloadValidation::Truncated {
///     reason: "data ends before the IEND chunk".into(),
/// });
/// assert_eq!(validate_payload("txt", b"hello"), PayloadValidation::Unsupported);
/// ```
pub fn validate_payload(ext: &str, data: &[u8]) -> PayloadValidation {
    let Some(kind) = kind_of(ext) else {
        return PayloadValidation::Unsupported;
    };
    let r = match kind {
        Kind::Jpeg => jpeg(data),
        Kind::Png => png(data),
        Kind::WebP => raster_legacy(ImageFormat::WebP, data),
        Kind::Bmp => raster_legacy(ImageFormat::Bmp, data),
        Kind::Tiff => raster_legacy(ImageFormat::Tiff, data),
        Kind::Gif => gif_verify(data).map(|_| ()),
        Kind::Bmff(f) => bmff(data, f),
        Kind::Pdf => pdf(data),
        Kind::Zip(p) => zip(data, p),
        Kind::Sqlite => sqlite(data),
    };
    match r {
        Ok(()) => PayloadValidation::Valid,
        Err(Fail::Truncated(reason)) => PayloadValidation::Truncated { reason },
        Err(Fail::Corrupt(reason)) => PayloadValidation::Corrupt { reason },
    }
}

enum Fail {
    Truncated(String),
    Corrupt(String),
}

type R<T = ()> = Result<T, Fail>;

fn truncated<T>(reason: impl Into<String>) -> R<T> {
    Err(Fail::Truncated(reason.into()))
}

fn corrupt<T>(reason: impl Into<String>) -> R<T> {
    Err(Fail::Corrupt(reason.into()))
}

/// `d[at..at + n]`, or a truncation naming `what`.
fn need<'a>(d: &'a [u8], at: usize, n: usize, what: &str) -> R<&'a [u8]> {
    match at.checked_add(n).and_then(|e| d.get(at..e)) {
        Some(s) => Ok(s),
        None => truncated(format!("data ends inside {what}")),
    }
}

fn fourcc(t: &[u8]) -> String {
    t.iter()
        .map(|&b| {
            if (0x20..0x7F).contains(&b) {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

// ------------------------------------------------------------------ JPEG --

/// Shortest run of zero bytes inside entropy-coded data treated as a wiped
/// region (real Huffman data essentially never contains one).
const JPEG_ZERO_RUN: usize = 4096;

fn jpeg(d: &[u8]) -> R {
    if d.len() < 4 {
        return truncated("data ends inside the JPEG header");
    }
    if d[..2] != [0xFF, 0xD8] {
        return corrupt("missing SOI marker");
    }
    let mut pos = 2usize;
    let mut frame = false;
    let mut scans = 0u32;
    loop {
        let Some(&ff) = d.get(pos) else {
            return truncated("data ends before the EOI marker");
        };
        if ff != 0xFF {
            return corrupt(format!("expected a marker at offset {pos}"));
        }
        // Fill bytes.
        while d.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let Some(&m) = d.get(pos + 1) else {
            return truncated("data ends inside a marker");
        };
        match m {
            0xD9 => {
                if !frame {
                    return corrupt("no frame header (SOF) before EOI");
                }
                if scans == 0 {
                    return corrupt("no scan (SOS) before EOI");
                }
                return Ok(());
            }
            0xD8 => return corrupt(format!("unexpected SOI marker at offset {pos}")),
            0x01 | 0xD0..=0xD7 => pos += 2,
            0x02..=0xBF | 0x00 => {
                return corrupt(format!("invalid marker 0xFF{m:02X} at offset {pos}"));
            }
            _ => {
                let len = usize::from(u16::from_be_bytes(
                    need(d, pos + 2, 2, "a segment length")?
                        .try_into()
                        .unwrap_or([0, 0]),
                ));
                if len < 2 {
                    return corrupt(format!("segment length {len} at offset {pos}"));
                }
                let body = need(d, pos + 4, len - 2, "a marker segment")?;
                let end = pos + 2 + len;
                match m {
                    0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                        check_sof(body, pos)?;
                        frame = true;
                        pos = end;
                    }
                    0xDA => {
                        if !frame {
                            return corrupt("scan (SOS) before the frame header");
                        }
                        let ns = usize::from(*body.first().unwrap_or(&0));
                        if !(1..=4).contains(&ns) || body.len() != 4 + 2 * ns {
                            return corrupt(format!("malformed SOS header at offset {pos}"));
                        }
                        scans += 1;
                        pos = entropy_end(d, end)?;
                    }
                    _ => pos = end,
                }
            }
        }
    }
}

fn check_sof(body: &[u8], at: usize) -> R {
    if body.len() < 6 {
        return corrupt(format!("short frame header at offset {at}"));
    }
    let precision = body[0];
    let width = u16::from_be_bytes([body[3], body[4]]);
    let comps = usize::from(body[5]);
    if !(2..=16).contains(&precision)
        || width == 0
        || !(1..=4).contains(&comps)
        || body.len() != 6 + 3 * comps
    {
        return corrupt(format!("invalid frame header at offset {at}"));
    }
    Ok(())
}

/// Walks entropy-coded data from `start` to the next real marker.
fn entropy_end(d: &[u8], start: usize) -> R<usize> {
    let mut i = start;
    let mut zero_run = 0usize;
    let mut wiped = false;
    let mut next_rst = 0u8;
    while i < d.len() {
        let b = d[i];
        if b == 0 {
            zero_run += 1;
            wiped |= zero_run >= JPEG_ZERO_RUN;
            i += 1;
            continue;
        }
        zero_run = 0;
        if b != 0xFF {
            i += 1;
            continue;
        }
        let Some(&n) = d.get(i + 1) else {
            break;
        };
        match n {
            0x00 => i += 2,
            0xFF => i += 1,
            0xD0..=0xD7 => {
                if n - 0xD0 != next_rst {
                    return corrupt(format!(
                        "restart marker RST{} out of sequence at offset {i}",
                        n - 0xD0
                    ));
                }
                next_rst = (next_rst + 1) % 8;
                i += 2;
            }
            _ => {
                if wiped {
                    return corrupt("zero-filled region inside the scan data");
                }
                return Ok(i);
            }
        }
    }
    if zero_run >= JPEG_ZERO_RUN.min(d.len() - start) && zero_run > 0 {
        truncated("scan data ends in zero fill (missing tail)")
    } else {
        truncated("data ends inside the scan data before EOI")
    }
}

// ------------------------------------------------------------------- PNG --

/// Largest decompressed image data checked by inflating it.
const MAX_INFLATE: u64 = MAX_DEEP_INFLATE;

#[derive(Clone, Copy)]
struct Ihdr {
    width: u32,
    height: u32,
    depth: u8,
    color: u8,
    interlace: u8,
}

impl Ihdr {
    fn parse(b: &[u8]) -> R<Ihdr> {
        let width = be32_at(b, 0).unwrap_or(0);
        let height = be32_at(b, 4).unwrap_or(0);
        let (depth, color, comp, filter, interlace) = (b[8], b[9], b[10], b[11], b[12]);
        let ok_depth = match color {
            0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
            3 => matches!(depth, 1 | 2 | 4 | 8),
            2 | 4 | 6 => matches!(depth, 8 | 16),
            _ => false,
        };
        if width == 0
            || height == 0
            || width > i32::MAX as u32
            || height > i32::MAX as u32
            || !ok_depth
            || comp != 0
            || filter != 0
            || interlace > 1
        {
            return corrupt("invalid IHDR fields");
        }
        Ok(Ihdr {
            width,
            height,
            depth,
            color,
            interlace,
        })
    }

    fn bits_per_pixel(self) -> u64 {
        let channels = match self.color {
            0 | 3 => 1,
            4 => 2,
            2 => 3,
            _ => 4,
        };
        channels * u64::from(self.depth)
    }

    fn row_bytes(self, w: u64) -> u64 {
        (w * self.bits_per_pixel()).div_ceil(8)
    }

    /// Exact length of the decompressed (filtered) image data.
    fn data_len(self) -> u64 {
        let (w, h) = (u64::from(self.width), u64::from(self.height));
        if self.interlace == 0 {
            return h * (1 + self.row_bytes(w));
        }
        const PASSES: [(u64, u64, u64, u64); 7] = [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ];
        PASSES
            .iter()
            .map(|&(x0, y0, dx, dy)| {
                let pw = w.saturating_sub(x0).div_ceil(dx);
                let ph = h.saturating_sub(y0).div_ceil(dy);
                if pw == 0 || ph == 0 {
                    0
                } else {
                    ph * (1 + self.row_bytes(pw))
                }
            })
            .sum()
    }
}

fn png(d: &[u8]) -> R {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if d.len() < 8 {
        return if SIG.starts_with(d) {
            truncated("data ends inside the PNG signature")
        } else {
            corrupt("missing PNG signature")
        };
    }
    if &d[..8] != SIG {
        return corrupt("missing PNG signature");
    }
    let mut pos = 8usize;
    let mut ihdr: Option<Ihdr> = None;
    let mut cgbi = false;
    let mut plte = false;
    let mut idat: Vec<(usize, usize)> = Vec::new();
    let mut idat_done = false;
    loop {
        if pos + 8 > d.len() {
            return truncated("data ends before the IEND chunk");
        }
        let len = be32_at(d, pos).unwrap_or(u32::MAX);
        if len > i32::MAX as u32 {
            return corrupt(format!("invalid chunk length at offset {pos}"));
        }
        let typ: [u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or([0; 4]);
        if !typ.iter().all(u8::is_ascii_alphabetic) {
            return corrupt(format!("invalid chunk type at offset {pos}"));
        }
        let len = len as usize;
        let Some(end) = (pos + 12).checked_add(len).filter(|e| *e <= d.len()) else {
            return truncated(format!(
                "{} chunk runs past the end of the data",
                fourcc(&typ)
            ));
        };
        let stored = be32_at(d, pos + 8 + len).unwrap_or(0);
        if crc32(&d[pos + 4..pos + 8 + len]) != stored {
            return corrupt(format!(
                "CRC mismatch in {} chunk at offset {pos}",
                fourcc(&typ)
            ));
        }
        let body = &d[pos + 8..pos + 8 + len];
        let first = ihdr.is_none();
        match &typ {
            b"CgBI" if first && !cgbi => cgbi = true,
            b"IHDR" => {
                if !first || len != 13 {
                    return corrupt("misplaced or malformed IHDR");
                }
                ihdr = Some(Ihdr::parse(body)?);
            }
            _ if first => return corrupt("first chunk is not IHDR"),
            b"PLTE" => {
                if !idat.is_empty() || len == 0 || !len.is_multiple_of(3) || len > 768 {
                    return corrupt("misplaced or malformed PLTE");
                }
                plte = true;
            }
            b"IDAT" => {
                if idat_done {
                    return corrupt("IDAT chunks are not consecutive");
                }
                idat.push((pos + 8, pos + 8 + len));
            }
            b"IEND" => {
                if len != 0 {
                    return corrupt("IEND chunk has data");
                }
                break;
            }
            t if t[0].is_ascii_uppercase() && !matches!(t, b"CgBI") => {
                return corrupt(format!("unknown critical chunk {}", fourcc(t)));
            }
            _ => {
                if !idat.is_empty() {
                    idat_done = true;
                }
            }
        }
        pos = end;
    }
    let Some(ihdr) = ihdr else {
        return corrupt("no IHDR chunk");
    };
    if ihdr.color == 3 && !plte {
        return corrupt("palette image without PLTE");
    }
    if idat.is_empty() {
        return corrupt("no IDAT chunk");
    }
    let expected = ihdr.data_len();
    if expected > MAX_INFLATE {
        return Ok(());
    }
    let row_len = if ihdr.interlace == 0 {
        Some(1 + ihdr.row_bytes(u64::from(ihdr.width)))
    } else {
        None
    };
    let format = if cgbi {
        DataFormat::Raw
    } else {
        DataFormat::Zlib
    };
    let inputs = idat.iter().map(|&(s, e)| &d[s..e]);
    let mut bad_filter = false;
    let (ended, total) = inflate_all(format, inputs, expected + 1, |off, chunk| {
        if let Some(rl) = row_len {
            let mut next = off.div_ceil(rl) * rl;
            while next < off + chunk.len() as u64 {
                if chunk[(next - off) as usize] > 4 {
                    bad_filter = true;
                }
                next += rl;
            }
        }
    })
    .map_err(|_| Fail::Corrupt("IDAT stream does not decompress".into()))?;
    if bad_filter {
        return corrupt("invalid row filter type in the image data");
    }
    if total < expected {
        return corrupt(format!(
            "image data decompresses to {total} bytes, expected {expected}"
        ));
    }
    if !ended && total <= expected {
        return corrupt("IDAT stream is not terminated");
    }
    Ok(())
}

// ---------------------------------------------------------------- ISOBMFF --

/// Boxes tiling `d[start..end]`, walked by [`bmff::walk_strict`]. `top`
/// reports truncation instead of corruption for a box that runs past the end.
fn boxes_in(d: &[u8], start: usize, end: usize, top: bool) -> R<Vec<Bx>> {
    bmff::walk_strict(d, start, end, 100_000).or_else(|e| match e {
        WalkError::TooMany => corrupt("too many boxes"),
        WalkError::ShortHeader { at } => {
            if top {
                truncated("data ends inside a box header")
            } else {
                corrupt(format!("stray bytes at offset {at}"))
            }
        }
        WalkError::BadType { at } => corrupt(format!("invalid box type at offset {at}")),
        WalkError::ShortLarge { at } => {
            if top {
                truncated("data ends inside a box header")
            } else {
                corrupt(format!("malformed box at offset {at}"))
            }
        }
        WalkError::BadSize { at, typ, size } => corrupt(format!(
            "{} box at offset {at} has invalid size {size}",
            fourcc(&typ)
        )),
        WalkError::Overrun { at, typ } => {
            if top {
                truncated(format!(
                    "{} box at offset {at} runs past the end of the data",
                    fourcc(&typ)
                ))
            } else {
                corrupt(format!(
                    "{} box at offset {at} overruns its parent",
                    fourcc(&typ)
                ))
            }
        }
    })
}

fn find<'a>(bs: &'a [Bx], typ: &[u8; 4]) -> Option<&'a Bx> {
    bs.iter().find(|b| &b.typ == typ)
}

fn bmff(d: &[u8], flavour: BmffFlavour) -> R {
    if d.len() < 8 {
        return truncated("data ends inside the first box");
    }
    let top = boxes_in(d, 0, d.len(), true)?;
    let first = &top[0].typ;
    let mov_start = matches!(
        first,
        b"wide" | b"mdat" | b"moov" | b"free" | b"skip" | b"pnot"
    );
    if first != b"ftyp" && !(matches!(flavour, BmffFlavour::Movie | BmffFlavour::Cr3) && mov_start)
    {
        return corrupt("first box is not ftyp");
    }
    if let Some(f) = find(&top, b"ftyp")
        && f.end - f.payload < 8
    {
        return corrupt("ftyp box too short");
    }
    let mdats: Vec<(usize, usize)> = top
        .iter()
        .filter(|b| &b.typ == b"mdat")
        .map(|b| (b.payload, b.end))
        .collect();
    let moov = find(&top, b"moov");
    let meta = find(&top, b"meta");
    match flavour {
        BmffFlavour::Movie => {
            let Some(moov) = moov else {
                return if find(&top, b"moof").is_some() {
                    Ok(())
                } else {
                    corrupt("no moov box (unfinalized or damaged recording)")
                };
            };
            check_moov(d, moov, &mdats)
        }
        BmffFlavour::Cr3 => {
            if let Some(moov) = moov {
                check_moov(d, moov, &mdats)
            } else if let Some(meta) = meta {
                check_meta(d, meta)
            } else {
                corrupt("no moov or meta box")
            }
        }
        BmffFlavour::Image => {
            if let Some(meta) = meta {
                check_meta(d, meta)
            } else if let Some(moov) = moov {
                check_moov(d, moov, &mdats)
            } else {
                corrupt("no meta box")
            }
        }
    }
}

fn check_moov(d: &[u8], moov: &Bx, mdats: &[(usize, usize)]) -> R {
    let kids = boxes_in(d, moov.payload, moov.end, false)?;
    if find(&kids, b"mvhd").is_none() {
        return corrupt("moov has no mvhd");
    }
    let traks: Vec<&Bx> = kids.iter().filter(|b| &b.typ == b"trak").collect();
    if traks.is_empty() && find(&kids, b"mvex").is_none() {
        return corrupt("moov has no tracks");
    }
    let mut samples = 0u64;
    for trak in traks {
        let t = boxes_in(d, trak.payload, trak.end, false)?;
        let Some(mdia) = find(&t, b"mdia") else {
            return corrupt("track without mdia");
        };
        let m = boxes_in(d, mdia.payload, mdia.end, false)?;
        let Some(minf) = find(&m, b"minf") else {
            return corrupt("track without minf");
        };
        let mi = boxes_in(d, minf.payload, minf.end, false)?;
        let Some(stbl) = find(&mi, b"stbl") else {
            return corrupt("track without stbl");
        };
        let st = boxes_in(d, stbl.payload, stbl.end, false)?;
        for b in st.iter().filter(|b| matches!(&b.typ, b"stco" | b"co64")) {
            let wide = &b.typ == b"co64";
            let body = &d[b.payload..b.end];
            let n = be32_at(body, 4).unwrap_or(0) as usize;
            let w = if wide { 8 } else { 4 };
            if n.checked_mul(w).is_none_or(|x| 8 + x > body.len()) {
                return corrupt("chunk offset table overruns its box");
            }
            for i in 0..n {
                let off = if wide {
                    be64_at(body, 8 + 8 * i).unwrap_or(u64::MAX)
                } else {
                    u64::from(be32_at(body, 8 + 4 * i).unwrap_or(u32::MAX))
                };
                if off >= d.len() as u64 {
                    return truncated(format!(
                        "chunk offset {off} lies beyond the end of the data"
                    ));
                }
                let off = off as usize;
                if !mdats.is_empty() && !mdats.iter().any(|&(s, e)| off >= s && off < e) {
                    return corrupt(format!("chunk offset {off} is outside every mdat"));
                }
                samples += 1;
            }
        }
    }
    if samples > 0 && mdats.is_empty() {
        return corrupt("sample data referenced but no mdat box");
    }
    Ok(())
}

fn check_meta(d: &[u8], meta: &Bx) -> R {
    // `meta` is a full box: 4 bytes of version/flags before its children.
    if meta.end - meta.payload < 4 {
        return corrupt("meta box too short");
    }
    let kids = boxes_in(d, meta.payload + 4, meta.end, false)?;
    let Some(hdlr) = find(&kids, b"hdlr") else {
        return corrupt("meta has no hdlr");
    };
    if d.get(hdlr.payload + 8..hdlr.payload + 12) != Some(b"pict") {
        return corrupt("meta handler is not 'pict'");
    }
    if find(&kids, b"pitm").is_none() {
        return corrupt("meta has no primary item (pitm)");
    }
    let Some(iloc) = find(&kids, b"iloc") else {
        return corrupt("meta has no item locations (iloc)");
    };
    check_iloc(&d[iloc.payload..iloc.end], d.len() as u64)
}

fn check_iloc(b: &[u8], file_len: u64) -> R {
    let bad = || Fail::Corrupt("malformed iloc box".into());
    let version = *b.first().ok_or_else(bad)?;
    if version > 2 {
        return Err(bad());
    }
    let s1 = *b.get(4).ok_or_else(bad)?;
    let s2 = *b.get(5).ok_or_else(bad)?;
    let (off_sz, len_sz, base_sz) = (s1 >> 4, s1 & 15, s2 >> 4);
    let idx_sz = if version >= 1 { s2 & 15 } else { 0 };
    for s in [off_sz, len_sz, base_sz, idx_sz] {
        if !matches!(s, 0 | 4 | 8) {
            return Err(bad());
        }
    }
    let mut p = 6usize;
    let read = |p: &mut usize, n: u8| -> R<u64> {
        let v = match n {
            0 => 0,
            4 => u64::from(be32_at(b, *p).ok_or_else(bad)?),
            8 => be64_at(b, *p).ok_or_else(bad)?,
            2 => u64::from(be16_at(b, *p).ok_or_else(bad)?),
            _ => return Err(bad()),
        };
        *p += usize::from(n);
        Ok(v)
    };
    let items = read(&mut p, if version < 2 { 2 } else { 4 })?;
    for _ in 0..items {
        read(&mut p, if version < 2 { 2 } else { 4 })?;
        let method = if version >= 1 {
            read(&mut p, 2)? & 15
        } else {
            0
        };
        let dref = read(&mut p, 2)?;
        let base = read(&mut p, base_sz)?;
        let extents = read(&mut p, 2)?;
        for _ in 0..extents {
            read(&mut p, idx_sz)?;
            let off = read(&mut p, off_sz)?;
            let len = read(&mut p, len_sz)?;
            if method == 0 && dref == 0 {
                let start = base.saturating_add(off);
                if start.saturating_add(len) > file_len || (len == 0 && start >= file_len) {
                    return truncated(format!(
                        "item extent at {start} (+{len}) lies beyond the end of the data"
                    ));
                }
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------- PDF --

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::rfind(h, n)
}

fn skip_ws(d: &[u8], mut i: usize) -> usize {
    while i < d.len() && matches!(d[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0) {
        i += 1;
    }
    i
}

/// Parses an unsigned decimal at `i`; returns `(value, end)`.
fn number(d: &[u8], i: usize) -> Option<(u64, usize)> {
    let mut j = i;
    let mut v = 0u64;
    while j < d.len() && d[j].is_ascii_digit() && j - i < 19 {
        v = v * 10 + u64::from(d[j] - b'0');
        j += 1;
    }
    (j > i).then_some((v, j))
}

/// Whether `N G obj` for object `num` starts at `at` (after whitespace).
fn object_at(d: &[u8], at: usize, num: u64) -> bool {
    let i = skip_ws(d, at);
    let Some((n, j)) = number(d, i) else {
        return false;
    };
    let j = skip_ws(d, j);
    let Some((_, k)) = number(d, j) else {
        return false;
    };
    let k = skip_ws(d, k);
    n == num && d.get(k..k + 3) == Some(b"obj")
}

fn pdf(d: &[u8]) -> R {
    let head = &d[..d.len().min(1024)];
    let Some(h) = memchr::memmem::find(head, b"%PDF-") else {
        return if d.len() < 8 {
            truncated("data ends inside the PDF header")
        } else {
            corrupt("missing %PDF- header")
        };
    };
    let v = d.get(h + 5..h + 8).unwrap_or(b"");
    if v.len() < 3 || !v[0].is_ascii_digit() || v[1] != b'.' || !v[2].is_ascii_digit() {
        return corrupt("malformed PDF version");
    }
    let tail_from = d.len().saturating_sub(4096);
    let Some(eof) = rfind(&d[tail_from..], b"%%EOF").map(|i| i + tail_from) else {
        return truncated("no %%EOF marker at the end of the data");
    };
    let sx_from = eof.saturating_sub(1024);
    let Some(sx) = rfind(&d[sx_from..eof], b"startxref").map(|i| i + sx_from) else {
        return corrupt("no startxref before %%EOF");
    };
    let Some((xref, _)) = number(d, skip_ws(d, sx + 9)) else {
        return corrupt("startxref has no offset");
    };
    let xref = usize::try_from(xref).unwrap_or(usize::MAX);
    if xref >= sx {
        return corrupt(format!("startxref offset {xref} points past itself"));
    }
    let at = skip_ws(d, xref);
    if d[at..].starts_with(b"xref") {
        return xref_table(d, at + 4);
    }
    // Cross-reference stream: `N G obj << /Type /XRef ... >> stream`.
    if let Some((n, _)) = number(d, at)
        && object_at(d, at, n)
    {
        let dict = &d[at..d.len().min(at + 2048)];
        if memchr::memmem::find(dict, b"/XRef").is_some() {
            return Ok(());
        }
        return corrupt("startxref object is not a cross-reference stream");
    }
    corrupt(format!(
        "startxref offset {xref} does not point at a cross-reference section"
    ))
}

/// Checks a classic `xref` table starting just after the keyword.
fn xref_table(d: &[u8], mut i: usize) -> R {
    let mut checked = 0u32;
    loop {
        i = skip_ws(d, i);
        if d[i..].starts_with(b"trailer") {
            return Ok(());
        }
        let Some((first, j)) = number(d, i) else {
            return corrupt(format!("malformed xref subsection at offset {i}"));
        };
        let j = skip_ws(d, j);
        let Some((count, k)) = number(d, j) else {
            return corrupt(format!("malformed xref subsection at offset {i}"));
        };
        i = k;
        for e in 0..count {
            i = skip_ws(d, i);
            if d[i..].starts_with(b"trailer") {
                // Lenient: some writers declare more entries than they emit.
                return Ok(());
            }
            let ent = d.get(i..i + 18).unwrap_or(b"");
            let ok = ent.len() == 18
                && ent[..10].iter().all(u8::is_ascii_digit)
                && ent[10] == b' '
                && ent[11..16].iter().all(u8::is_ascii_digit)
                && ent[16] == b' '
                && matches!(ent[17], b'n' | b'f');
            if !ok {
                return corrupt(format!("malformed xref entry at offset {i}"));
            }
            if ent[17] == b'n' && checked < 4096 {
                checked += 1;
                let off = number(ent, 0).map_or(0, |(v, _)| v);
                let num = first.saturating_add(e);
                let off = usize::try_from(off).unwrap_or(usize::MAX);
                if off >= d.len() {
                    return corrupt(format!("object {num} offset {off} is past the end"));
                }
                if !object_at(d, off, num) {
                    return corrupt(format!(
                        "xref entry for object {num} does not point at it (offset {off})"
                    ));
                }
            }
            i += 18;
        }
    }
}

// ------------------------------------------------------------------- ZIP --

/// Most member bytes decompressed to verify CRC-32s.
const MAX_ZIP_INFLATE: u64 = MAX_DEEP_INFLATE;

fn zip_fail(e: ZipError) -> Fail {
    match e {
        ZipError::Truncated(reason) => Fail::Truncated(reason),
        other => Fail::Corrupt(other.to_string()),
    }
}

fn zip(d: &[u8], package: Package) -> R {
    if d.len() < 22 {
        return truncated("data ends before the end of central directory record");
    }
    if !(d.starts_with(b"PK\x03\x04")
        || d.starts_with(b"PK\x05\x06")
        || d.starts_with(b"PK\x07\x08"))
    {
        return corrupt("missing local file header signature");
    }
    let archive = ZipArchive::parse_strict(d).map_err(zip_fail)?;
    let mut budget = MAX_ZIP_INFLATE;
    for m in &archive.members {
        archive.verify(m, &mut budget).map_err(zip_fail)?;
    }
    check_package(&archive.members, package)
}

fn check_package(members: &[ZipMember], package: Package) -> R {
    let has = |n: &str| members.iter().any(|m| m.raw_name == n.as_bytes());
    let prefix = |n: &str| members.iter().any(|m| m.raw_name.starts_with(n.as_bytes()));
    let require = |names: &[&str]| -> R {
        for n in names {
            if !has(n) {
                return corrupt(format!("missing required member {n}"));
            }
        }
        Ok(())
    };
    match package {
        Package::Plain => Ok(()),
        Package::Docx => require(&["[Content_Types].xml", "word/document.xml"]),
        Package::Xlsx => require(&["[Content_Types].xml", "xl/workbook.xml"]),
        Package::Pptx => require(&["[Content_Types].xml", "ppt/presentation.xml"]),
        Package::Epub | Package::Odf => {
            if members.first().is_none_or(|m| m.raw_name != b"mimetype") {
                return corrupt("first member is not mimetype");
            }
            if package == Package::Odf {
                require(&["content.xml"])
            } else {
                Ok(())
            }
        }
        Package::Procreate => require(&["Document.archive"]),
        Package::Sketch => require(&["document.json"]),
        Package::IWork => {
            if prefix("Index/") {
                Ok(())
            } else {
                corrupt("missing required member Index/")
            }
        }
        Package::Apk => require(&["AndroidManifest.xml"]),
    }
}

// ---------------------------------------------------------------- SQLite --

/// Reads a SQLite varint at `i`; returns `(value, next)`.
fn varint(b: &[u8], i: usize) -> Option<(u64, usize)> {
    sqlite_carve::varint(b, i).map(|(v, n)| (v, i + n))
}

fn is_btree(t: u8) -> bool {
    matches!(t, 0x02 | 0x05 | 0x0A | 0x0D)
}

fn sqlite(d: &[u8]) -> R {
    if d.len() < 100 {
        return truncated("data ends inside the 100-byte header");
    }
    if &d[..16] != b"SQLite format 3\0" {
        return corrupt("missing SQLite header string");
    }
    let Some(ps) = sqlite_carve::page_size_from_header(be16_at(d, 16).unwrap_or(0)) else {
        return corrupt("invalid page size");
    };
    if !(1..=2).contains(&d[18]) || !(1..=2).contains(&d[19]) {
        return corrupt("invalid file format version numbers");
    }
    let usable = ps - usize::from(d[20]);
    if usable < 480 || d[21] != 64 || d[22] != 32 || d[23] != 32 {
        return corrupt("invalid reserved space or payload fractions");
    }
    if be32_at(d, 44).unwrap_or(0) > 4 || be32_at(d, 56).unwrap_or(0) > 3 {
        return corrupt("invalid schema format or text encoding");
    }
    let header_pages = u64::from(be32_at(d, 28).unwrap_or(0));
    let header_valid =
        header_pages > 0 && be32_at(d, 24).unwrap_or(0) == be32_at(d, 92).unwrap_or(1);
    let pages = if header_valid {
        let need_len = header_pages.saturating_mul(ps as u64);
        if (d.len() as u64) < need_len {
            return truncated(format!(
                "{} bytes but the header declares {header_pages} pages of {ps} bytes",
                d.len()
            ));
        }
        header_pages
    } else {
        if d.len() < ps {
            return truncated("data ends inside page 1");
        }
        (d.len() / ps) as u64
    };
    if !header_valid && !d.len().is_multiple_of(ps) {
        return truncated("data is not a whole number of pages");
    }
    let trunk = u64::from(be32_at(d, 32).unwrap_or(0));
    if trunk > pages || u64::from(be32_at(d, 36).unwrap_or(0)) > pages {
        return corrupt("freelist points beyond the last page");
    }
    let page = |n: u64| -> Option<&[u8]> {
        let n = usize::try_from(n).ok()?.checked_sub(1)?;
        d.get(n * ps..(n + 1) * ps)
    };
    // Page 1: sqlite_schema table b-tree, header at offset 100.
    let p1 = &d[..ps];
    let typ = p1[100];
    if typ != 0x0D && typ != 0x05 {
        return corrupt("page 1 is not a table b-tree page");
    }
    let hdr_len = if typ == 0x05 { 12 } else { 8 };
    let cells = usize::from(be16_at(p1, 103).unwrap_or(0));
    let content = match be16_at(p1, 105).unwrap_or(0) {
        0 => 65_536,
        n => usize::from(n),
    };
    let ptrs = 100 + hdr_len;
    if ptrs + 2 * cells > content.min(usable) || content > usable {
        return corrupt("page 1 cell pointer array overlaps its content area");
    }
    let check_child = |n: u64, what: &str| -> R {
        if n < 2 || n > pages {
            return corrupt(format!("{what} {n} is outside the database"));
        }
        match page(n) {
            Some(p) => {
                if !is_btree(p[0]) {
                    return corrupt(format!("{what} {n} is not a b-tree page"));
                }
                Ok(())
            }
            None => truncated(format!("{what} {n} is beyond the end of the data")),
        }
    };
    if typ == 0x05 {
        check_child(
            u64::from(be32_at(p1, 108).unwrap_or(0)),
            "page 1 right child",
        )?;
    }
    for c in 0..cells {
        let cp = usize::from(be16_at(p1, ptrs + 2 * c).unwrap_or(0));
        if cp < content || cp >= usable {
            return corrupt(format!("page 1 cell pointer {c} is out of range"));
        }
        if typ == 0x05 {
            check_child(u64::from(be32_at(p1, cp).unwrap_or(0)), "page 1 child")?;
            continue;
        }
        // Leaf cell: payload length, rowid, record.
        let Some((plen, i)) = varint(p1, cp) else {
            return corrupt("malformed sqlite_schema cell");
        };
        let Some((_, i)) = varint(p1, i) else {
            return corrupt("malformed sqlite_schema cell");
        };
        // Records that spill to overflow pages are not parsed here.
        if plen as usize > usable - 35 || i + plen as usize > usable {
            continue;
        }
        let rec = &p1[i..i + plen as usize];
        if let Some((name, root)) = schema_root(rec) {
            if root != 0 {
                check_child(root, &format!("root page of {name}"))?;
            }
        } else {
            return corrupt("malformed sqlite_schema record");
        }
    }
    Ok(())
}

/// `(name, rootpage)` of a `sqlite_schema` record
/// (`type, name, tbl_name, rootpage, sql`).
fn schema_root(rec: &[u8]) -> Option<(String, u64)> {
    let (hlen, mut h) = varint(rec, 0)?;
    let hlen = usize::try_from(hlen).ok()?;
    if hlen > rec.len() {
        return None;
    }
    let mut types = Vec::new();
    while h < hlen && types.len() < 5 {
        let (t, n) = varint(rec, h)?;
        types.push(t);
        h = n;
    }
    if types.len() < 4 {
        return None;
    }
    let mut at = hlen;
    let mut name = String::new();
    let mut root = 0u64;
    for (k, &t) in types.iter().enumerate().take(4) {
        let n = sqlite_carve::serial_len(t)?;
        let v = rec.get(at..at.checked_add(n)?)?;
        match k {
            1 if t >= 13 && t % 2 == 1 => name = String::from_utf8_lossy(v).into_owned(),
            3 => {
                root = match t {
                    0 | 8 => 0,
                    9 => 1,
                    1..=6 => v.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)),
                    _ => return None,
                };
            }
            _ => {}
        }
        at += n;
    }
    Some((name, root))
}

// ------------------------------------------------ Raster & GIF validators --

fn decode_limits() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(65_536);
    l.max_image_height = Some(65_536);
    l.max_alloc = Some(MAX_IMAGE_ALLOC);
    l
}

/// Checks whether a raster image failed because of truncation (header claims
/// more bytes than present, or unexpected EOF) vs genuine corruption.
fn raster_is_truncated(format: ImageFormat, d: &[u8], err: &image::ImageError) -> bool {
    match format {
        ImageFormat::Bmp => {
            if d.len() < 26 {
                return d.is_empty() || b"BM".starts_with(&d[..d.len().min(2)]);
            }
            if &d[..2] != b"BM" {
                return false;
            }
            if let Some(declared) = le32_at(d, 2)
                && u64::from(declared) > d.len() as u64
            {
                return true;
            }
        }
        ImageFormat::WebP => {
            if d.len() < 12 {
                return d.is_empty() || b"RIFF".starts_with(&d[..d.len().min(4)]);
            }
            if &d[..4] != b"RIFF" || &d[8..12] != b"WEBP" {
                return false;
            }
            if let Some(riff_sz) = le32_at(d, 4)
                && u64::from(riff_sz).saturating_add(8) > d.len() as u64
            {
                return true;
            }
        }
        ImageFormat::Tiff => {
            if d.len() < 8 {
                return d.is_empty()
                    || b"II*\0".starts_with(&d[..d.len().min(4)])
                    || b"MM\0*".starts_with(&d[..d.len().min(4)]);
            }
            if !(&d[..4] == b"II*\0" || &d[..4] == b"MM\0*") {
                return false;
            }
        }
        _ => {}
    }
    match err {
        image::ImageError::IoError(io_err) => io_err.kind() == std::io::ErrorKind::UnexpectedEof,
        other => {
            let msg = other.to_string().to_ascii_lowercase();
            msg.contains("unexpected eof")
                || msg.contains("eof")
                || msg.contains("truncated")
                || msg.contains("failed to fill whole buffer")
        }
    }
}

fn raster_legacy(format: ImageFormat, d: &[u8]) -> R {
    match decode_raster_bounded(format, d) {
        RasterOutcome::Intact(_) | RasterOutcome::LimitExceeded(_) => Ok(()),
        RasterOutcome::Truncated(r) => truncated(r),
        RasterOutcome::Corrupt(r) => corrupt(r),
    }
}

enum RasterOutcome {
    Intact((u32, u32)),
    LimitExceeded(String),
    Truncated(String),
    Corrupt(String),
}

fn decode_raster_bounded(format: ImageFormat, d: &[u8]) -> RasterOutcome {
    match format {
        ImageFormat::Bmp => {
            if d.len() < 2 {
                return RasterOutcome::Truncated("data ends inside BMP header".into());
            }
            if &d[..2] != b"BM" {
                return RasterOutcome::Corrupt("missing BMP signature".into());
            }
            if d.len() < 26 {
                return RasterOutcome::Truncated("data ends inside BMP DIB header".into());
            }
            if let Some(declared) = le32_at(d, 2)
                && declared >= 26
                && (d.len() as u64) < u64::from(declared)
            {
                return RasterOutcome::Truncated(format!(
                    "BMP truncated: {} bytes present, header declares {declared}",
                    d.len()
                ));
            }
        }
        ImageFormat::WebP => {
            if d.len() < 12 {
                return if d.len() < 4 && b"RIFF".starts_with(d) {
                    RasterOutcome::Truncated("data ends inside WebP RIFF header".into())
                } else if d.len() >= 4 && &d[..4] == b"RIFF" {
                    RasterOutcome::Truncated("data ends inside WebP header".into())
                } else {
                    RasterOutcome::Corrupt("missing WebP RIFF signature".into())
                };
            }
            if &d[..4] != b"RIFF" || &d[8..12] != b"WEBP" {
                return RasterOutcome::Corrupt("missing WebP RIFF/WEBP signature".into());
            }
            if let Some(riff_sz) = le32_at(d, 4) {
                let expected = u64::from(riff_sz).saturating_add(8);
                if (d.len() as u64) < expected {
                    return RasterOutcome::Truncated(format!(
                        "WebP truncated: {} bytes present, RIFF declares {expected}",
                        d.len()
                    ));
                }
            }
        }
        ImageFormat::Tiff => {
            if d.len() < 8 {
                return if b"II*\0".starts_with(d) || b"MM\0*".starts_with(d) {
                    RasterOutcome::Truncated("data ends inside TIFF header".into())
                } else {
                    RasterOutcome::Corrupt("missing TIFF signature".into())
                };
            }
            if !(&d[..4] == b"II*\0" || &d[..4] == b"MM\0*") {
                return RasterOutcome::Corrupt("missing TIFF signature".into());
            }
        }
        _ => {}
    }

    let mut probe = ImageReader::with_format(Cursor::new(d), format);
    probe.limits(decode_limits());
    let (w, h) = match probe.into_dimensions() {
        Ok(dims) => dims,
        Err(e) => {
            if matches!(e, image::ImageError::Limits(_)) {
                return RasterOutcome::LimitExceeded(format!("image exceeds decode limits: {e}"));
            }
            return if raster_is_truncated(format, d, &e) {
                RasterOutcome::Truncated(format!("truncated image data: {e}"))
            } else {
                RasterOutcome::Corrupt(format!("image header decode failed: {e}"))
            };
        }
    };
    if w == 0 || h == 0 {
        return RasterOutcome::Corrupt("image has zero width or height".into());
    }
    if u64::from(w) * u64::from(h) > MAX_DECODE_PIXELS {
        return RasterOutcome::LimitExceeded(format!(
            "image dimensions {w}x{h} exceed {MAX_DECODE_PIXELS}-pixel decode limit"
        ));
    }

    let mut reader = ImageReader::with_format(Cursor::new(d), format);
    reader.limits(decode_limits());
    match reader.decode() {
        Ok(img) => RasterOutcome::Intact((img.width(), img.height())),
        Err(e) => {
            if matches!(e, image::ImageError::Limits(_)) {
                RasterOutcome::LimitExceeded(format!("image exceeds decode limits: {e}"))
            } else if raster_is_truncated(format, d, &e) {
                RasterOutcome::Truncated(format!("truncated image payload: {e}"))
            } else {
                RasterOutcome::Corrupt(format!("image decode failed: {e}"))
            }
        }
    }
}

/// Pure-Rust GIF87a / GIF89a structural and bounded LZW bitstream verifier.
fn gif_verify(d: &[u8]) -> R<(u32, u32, u32)> {
    if d.len() < 6 {
        return if b"GIF87a".starts_with(d) || b"GIF89a".starts_with(d) {
            truncated("data ends inside GIF signature")
        } else {
            corrupt("missing GIF signature")
        };
    }
    if &d[..6] != b"GIF87a" && &d[..6] != b"GIF89a" {
        return corrupt("missing GIF signature");
    }
    if d.len() < 13 {
        return truncated("data ends inside GIF logical screen descriptor");
    }
    let width = u32::from(le16_at(d, 6).unwrap_or(0));
    let height = u32::from(le16_at(d, 8).unwrap_or(0));
    if width == 0 || height == 0 {
        return corrupt("GIF logical screen has zero dimensions");
    }
    if u64::from(width) * u64::from(height) > MAX_DECODE_PIXELS {
        return corrupt("GIF dimensions exceed bounded decode limit");
    }
    let packed = d[10];
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        let gct_len = 3usize << ((packed & 0x07) + 1);
        if pos.checked_add(gct_len).is_none_or(|e| e > d.len()) {
            return truncated("data ends inside GIF global color table");
        }
        pos += gct_len;
    }

    let mut frames = 0u32;
    let mut total_pixels = 0u64;
    loop {
        let Some(&intro) = d.get(pos) else {
            return truncated("GIF ends before trailer (0x3B)");
        };
        pos += 1;
        match intro {
            0x3B => {
                if frames == 0 {
                    return corrupt("GIF has no image frames before trailer");
                }
                return Ok((width, height, frames));
            }
            0x21 => {
                // Extension block: label + length-prefixed sub-blocks.
                if pos >= d.len() {
                    return truncated("GIF ends inside extension header");
                }
                pos += 1;
                pos = skip_gif_sub_blocks(d, pos)?;
            }
            0x2C => {
                if pos + 9 > d.len() {
                    return truncated("GIF ends inside image descriptor");
                }
                let fw = u32::from(le16_at(d, pos + 4).unwrap_or(0));
                let fh = u32::from(le16_at(d, pos + 6).unwrap_or(0));
                let ipacked = d[pos + 8];
                pos += 9;
                if fw == 0 || fh == 0 {
                    return corrupt("GIF frame has zero dimensions");
                }
                if ipacked & 0x80 != 0 {
                    let lct_len = 3usize << ((ipacked & 0x07) + 1);
                    if pos.checked_add(lct_len).is_none_or(|e| e > d.len()) {
                        return truncated("GIF ends inside local color table");
                    }
                    pos += lct_len;
                }
                let Some(&min_code_size) = d.get(pos) else {
                    return truncated("GIF ends before LZW minimum code size");
                };
                pos += 1;
                if !(2..=11).contains(&min_code_size) {
                    return corrupt(format!("invalid GIF LZW min code size {min_code_size}"));
                }
                let (lzw_stream, next_pos) = collect_gif_sub_blocks(d, pos)?;
                pos = next_pos;

                let frame_pixels = u64::from(fw) * u64::from(fh);
                total_pixels = total_pixels.saturating_add(frame_pixels);
                if total_pixels <= MAX_DEEP_INFLATE {
                    verify_gif_lzw(&lzw_stream, min_code_size, frame_pixels)?;
                }
                frames = frames.saturating_add(1);
            }
            0x00 => {
                // Some encoders emit stray padding zero bytes between blocks.
            }
            other => {
                return corrupt(format!(
                    "unexpected GIF block introducer 0x{other:02X} at offset {}",
                    pos - 1
                ));
            }
        }
    }
}

fn skip_gif_sub_blocks(d: &[u8], mut pos: usize) -> R<usize> {
    loop {
        let Some(&len) = d.get(pos) else {
            return truncated("GIF ends inside sub-block");
        };
        pos += 1;
        if len == 0 {
            return Ok(pos);
        }
        let next = pos.checked_add(usize::from(len));
        if next.is_none_or(|e| e > d.len()) {
            return truncated("GIF sub-block runs past end of data");
        }
        pos = next.unwrap_or(d.len());
    }
}

fn collect_gif_sub_blocks(d: &[u8], mut pos: usize) -> R<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    loop {
        let Some(&len) = d.get(pos) else {
            return truncated("GIF ends inside LZW sub-block");
        };
        pos += 1;
        if len == 0 {
            return Ok((out, pos));
        }
        let n = usize::from(len);
        let Some(slice) = d.get(pos..pos.saturating_add(n)) else {
            return truncated("GIF LZW sub-block runs past end of data");
        };
        if out.len().saturating_add(n) as u64 > MAX_DEEP_INFLATE {
            return corrupt("GIF LZW compressed stream exceeds bounded limit");
        }
        out.extend_from_slice(slice);
        pos += n;
    }
}

/// Bounded GIF LZW bitstream decoder that verifies dictionary integrity and
/// produces at least `expected_pixels` decoded palette indices (or terminates
/// cleanly at EOI).
fn verify_gif_lzw(stream: &[u8], min_code_size: u8, expected_pixels: u64) -> R {
    let clear_code = 1u16 << min_code_size;
    let eoi_code = clear_code + 1;
    let mut code_size = min_code_size + 1;
    let mut next_code = eoi_code + 1;
    let mut lengths = [0u32; 4096];
    for slot in lengths.iter_mut().take(clear_code as usize) {
        *slot = 1;
    }
    let mut prev_code: Option<u16> = None;
    let mut bit_buf = 0u64;
    let mut bit_count = 0u32;
    let mut byte_idx = 0usize;
    let mut pixels = 0u64;
    let pixel_cap = expected_pixels.saturating_add(16);

    loop {
        while bit_count < u32::from(code_size) {
            if byte_idx >= stream.len() {
                return if pixels >= expected_pixels {
                    Ok(())
                } else {
                    corrupt("GIF LZW stream ended prematurely before EOI")
                };
            }
            bit_buf |= u64::from(stream[byte_idx]) << bit_count;
            bit_count += 8;
            byte_idx += 1;
        }
        let mask = (1u64 << code_size) - 1;
        let code = (bit_buf & mask) as u16;
        bit_buf >>= code_size;
        bit_count -= u32::from(code_size);

        if code == clear_code {
            code_size = min_code_size + 1;
            next_code = eoi_code + 1;
            prev_code = None;
            continue;
        }
        if code == eoi_code {
            return if pixels >= expected_pixels {
                Ok(())
            } else {
                corrupt(format!(
                    "GIF LZW stream produced {pixels} pixels, expected {expected_pixels}"
                ))
            };
        }

        let entry_len = if code < next_code {
            let l = lengths[code as usize];
            if l == 0 {
                return corrupt("invalid GIF LZW dictionary code");
            }
            if let Some(prev) = prev_code
                && next_code < 4096
            {
                lengths[next_code as usize] = lengths[prev as usize].saturating_add(1);
                next_code += 1;
                if next_code == (1u16 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
            l
        } else if code == next_code {
            let Some(prev) = prev_code else {
                return corrupt("GIF LZW KwKwK code with no previous code");
            };
            let l = lengths[prev as usize].saturating_add(1);
            if next_code < 4096 {
                lengths[next_code as usize] = l;
                next_code += 1;
                if next_code == (1u16 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
            l
        } else {
            return corrupt(format!("out-of-range GIF LZW code {code} >= {next_code}"));
        };

        pixels = pixels.saturating_add(u64::from(entry_len));
        if pixels > pixel_cap {
            return corrupt("GIF LZW decoded output exceeds frame dimensions");
        }
        prev_code = Some(code);
    }
}

// -------------------------------------------- Full-decode deep validator --

/// Performs bounded, full-decode post-carve verification over `src[offset..offset + size]`.
///
/// Unlike [`validate_payload`] (which performs fast structural verification on
/// an in-memory slice), `validate_payload_deep`:
///
/// * detects TRIM / zeroed / `0xFF` / uniform-fill payloads immediately as
///   [`ValidationVerdict::TrimZeroed`];
/// * runs genuine pure-Rust decoding for JPEG, PNG, WebP, BMP, TIFF and GIF
///   (with strict 64M-pixel and 32 MiB inflate caps);
/// * spot-checks H.264/HEVC NAL unit framing and audio samples inside MP4/MOV
///   `mdat` boxes, and classifies unfinalized recordings (valid `ftyp` + `mdat`
///   without `moov`/`meta`) as [`ValidationVerdict::Repairable`];
/// * distinguishes repairable JPEGs (missing `EOI` or missing `DHT`/`DQT`
///   tables with intact scan data) from truly truncated or corrupt bitstreams;
/// * verifies OOXML `[Content_Types].xml` inflation, PDF `/Root` + `/Pages`
///   reachability, and SQLite B-tree page 1 consistency.
pub fn validate_payload_deep(
    src: &dyn ReadAt,
    offset: u64,
    size: u64,
    ext: &str,
) -> FullValidationReport {
    let avail = src.len().saturating_sub(offset).min(size);
    if avail == 0 {
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: "empty payload".into(),
            legacy: validate_payload(ext, &[]),
            dimensions: None,
            decoded_frames: 0,
        };
    }

    if avail <= MAX_DEEP_READ {
        let data = read_upto_vec(src, offset, avail as usize);
        if data.is_empty() {
            return FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail: "unreadable or empty payload".into(),
                legacy: validate_payload(ext, &[]),
                dimensions: None,
                decoded_frames: 0,
            };
        }
        if let Some(fill) = is_uniform_fill(&data) {
            return trim_report(fill, validate_payload(ext, &data));
        }
        let legacy = validate_payload(ext, &data);
        let Some(kind) = kind_of(ext) else {
            return FullValidationReport {
                verdict: ValidationVerdict::Unverified,
                detail: format!("no deep verifier for .{ext}"),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        };
        return match kind {
            Kind::Jpeg => deep_jpeg(&data, legacy),
            Kind::Png => deep_png(&data, legacy),
            Kind::WebP => deep_raster(ImageFormat::WebP, "WebP", &data, legacy),
            Kind::Bmp => deep_raster(ImageFormat::Bmp, "BMP", &data, legacy),
            Kind::Tiff => deep_raster(ImageFormat::Tiff, "TIFF", &data, legacy),
            Kind::Gif => deep_gif(&data, legacy),
            Kind::Bmff(flavour) => deep_bmff(&data, flavour, legacy),
            Kind::Pdf => deep_pdf(&data, legacy),
            Kind::Zip(pkg) => deep_zip(&data, pkg, legacy),
            Kind::Sqlite => deep_sqlite(&data, legacy),
        };
    }

    // Large payload (> 64 MiB): sample head/mid/tail for uniform TRIM fill first.
    if let Some(fill) = sample_uniform_fill(src, offset, avail) {
        return trim_report(
            fill,
            PayloadValidation::Corrupt {
                reason: "payload is uniformly filled".into(),
            },
        );
    }

    let Some(kind) = kind_of(ext) else {
        return FullValidationReport {
            verdict: ValidationVerdict::Unverified,
            detail: format!("no deep verifier for .{ext}"),
            legacy: PayloadValidation::Unsupported,
            dimensions: None,
            decoded_frames: 0,
        };
    };

    if let Kind::Bmff(flavour) = kind {
        return deep_bmff_stream(src, offset, avail, flavour);
    }

    FullValidationReport {
        verdict: ValidationVerdict::Unverified,
        detail: format!(
            "payload ({avail} bytes) exceeds {} MiB bounded deep-decode read limit",
            MAX_DEEP_READ >> 20
        ),
        legacy: PayloadValidation::Unsupported,
        dimensions: None,
        decoded_frames: 0,
    }
}

fn is_uniform_fill(data: &[u8]) -> Option<u8> {
    let first = *data.first()?;
    data.iter().all(|&b| b == first).then_some(first)
}

fn sample_uniform_fill(src: &dyn ReadAt, offset: u64, avail: u64) -> Option<u8> {
    const SAMPLE: usize = 64 * 1024;
    let head = read_upto_vec(src, offset, SAMPLE);
    let fill = is_uniform_fill(&head)?;
    let mid_off = offset.saturating_add(avail / 2);
    let mid = read_upto_vec(src, mid_off, SAMPLE);
    if is_uniform_fill(&mid) != Some(fill) {
        return None;
    }
    let tail_off = offset.saturating_add(avail.saturating_sub(SAMPLE as u64));
    let tail = read_upto_vec(src, tail_off, SAMPLE);
    (is_uniform_fill(&tail) == Some(fill)).then_some(fill)
}

fn trim_report(fill: u8, legacy: PayloadValidation) -> FullValidationReport {
    let detail = match fill {
        0x00 => "payload is all-zero (TRIM / wiped sectors)".to_owned(),
        0xFF => "payload is all-0xFF (erased flash / wiped sectors)".to_owned(),
        b => format!("payload is uniform 0x{b:02X} fill (wiped sectors)"),
    };
    FullValidationReport {
        verdict: ValidationVerdict::TrimZeroed,
        detail,
        legacy,
        dimensions: None,
        decoded_frames: 0,
    }
}

// --------------------------------------------------- Deep JPEG verifier --

#[derive(Default)]
struct JpegInspection {
    dimensions: Option<(u32, u32)>,
    has_sof: bool,
    has_dqt: bool,
    has_dht: bool,
    has_sos: bool,
    has_eoi: bool,
    sos_entropy_len: usize,
    zero_wiped_mid: bool,
    bad_rst: Option<String>,
    bad_marker: Option<String>,
    truncated_header: Option<String>,
}

fn inspect_jpeg(d: &[u8]) -> JpegInspection {
    let mut info = JpegInspection::default();
    if d.len() < 2 {
        info.truncated_header = Some("data ends inside JPEG SOI marker".into());
        return info;
    }
    if d[..2] != [0xFF, 0xD8] {
        info.bad_marker = Some("missing JPEG SOI marker".into());
        return info;
    }
    let mut pos = 2usize;
    loop {
        let Some(&ff) = d.get(pos) else {
            return info;
        };
        if ff != 0xFF {
            info.bad_marker = Some(format!("expected JPEG marker at offset {pos}"));
            return info;
        }
        while d.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let Some(&m) = d.get(pos + 1) else {
            return info;
        };
        match m {
            0xD9 => {
                info.has_eoi = true;
                return info;
            }
            0xD8 => {
                info.bad_marker = Some(format!("unexpected SOI marker at offset {pos}"));
                return info;
            }
            0x01 | 0xD0..=0xD7 => pos += 2,
            0x02..=0xBF | 0x00 => {
                info.bad_marker = Some(format!("invalid marker 0xFF{m:02X} at offset {pos}"));
                return info;
            }
            _ => {
                let Some(len_bytes) = d.get(pos + 2..pos + 4) else {
                    info.truncated_header = Some("data ends inside JPEG segment length".into());
                    return info;
                };
                let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                if len < 2 {
                    info.bad_marker = Some(format!("invalid segment length {len} at offset {pos}"));
                    return info;
                }
                let Some(end) = pos.checked_add(2 + len) else {
                    info.truncated_header = Some("JPEG segment length overflow".into());
                    return info;
                };
                let Some(body) = d.get(pos + 4..end) else {
                    info.truncated_header = Some("data ends inside JPEG marker segment".into());
                    return info;
                };
                match m {
                    0xDB => info.has_dqt = true,
                    0xC4 => info.has_dht = true,
                    0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                        if check_sof(body, pos).is_err() {
                            info.bad_marker = Some(format!("invalid SOF header at offset {pos}"));
                            return info;
                        }
                        let h = u32::from(be16_at(body, 1).unwrap_or(0));
                        let w = u32::from(be16_at(body, 3).unwrap_or(0));
                        if w > 0 && h > 0 {
                            info.dimensions = Some((w, h));
                        }
                        info.has_sof = true;
                    }
                    0xDA => {
                        if !info.has_sof {
                            info.bad_marker = Some("SOS scan before SOF frame header".into());
                            return info;
                        }
                        let ns = usize::from(*body.first().unwrap_or(&0));
                        if !(1..=4).contains(&ns) || body.len() != 4 + 2 * ns {
                            info.bad_marker = Some(format!("malformed SOS header at offset {pos}"));
                            return info;
                        }
                        info.has_sos = true;
                        let scan_start = end;
                        match scan_jpeg_entropy(d, scan_start) {
                            EntropyScan::MarkerAt { at, zero_wiped } => {
                                info.sos_entropy_len =
                                    info.sos_entropy_len.saturating_add(at - scan_start);
                                info.zero_wiped_mid |= zero_wiped;
                                pos = at;
                                continue;
                            }
                            EntropyScan::Eof { zero_wiped } => {
                                info.sos_entropy_len =
                                    info.sos_entropy_len.saturating_add(d.len() - scan_start);
                                info.zero_wiped_mid |= zero_wiped;
                                return info;
                            }
                            EntropyScan::BadRst(msg) => {
                                info.bad_rst = Some(msg);
                                return info;
                            }
                        }
                    }
                    _ => {}
                }
                pos = end;
            }
        }
    }
}

enum EntropyScan {
    MarkerAt { at: usize, zero_wiped: bool },
    Eof { zero_wiped: bool },
    BadRst(String),
}

fn scan_jpeg_entropy(d: &[u8], start: usize) -> EntropyScan {
    let mut i = start;
    let mut zero_run = 0usize;
    let mut wiped = false;
    let mut next_rst = 0u8;
    while i < d.len() {
        let b = d[i];
        if b == 0 {
            zero_run += 1;
            wiped |= zero_run >= JPEG_ZERO_RUN;
            i += 1;
            continue;
        }
        zero_run = 0;
        if b != 0xFF {
            i += 1;
            continue;
        }
        let Some(&n) = d.get(i + 1) else {
            break;
        };
        match n {
            0x00 => i += 2,
            0xFF => i += 1,
            0xD0..=0xD7 => {
                if n - 0xD0 != next_rst {
                    return EntropyScan::BadRst(format!(
                        "restart marker RST{} out of sequence at offset {i}",
                        n - 0xD0
                    ));
                }
                next_rst = (next_rst + 1) % 8;
                i += 2;
            }
            _ => {
                return EntropyScan::MarkerAt {
                    at: i,
                    zero_wiped: wiped,
                };
            }
        }
    }
    // Trailing zeros are truncation/wipe, not necessarily mid-scan zero wipe if short.
    EntropyScan::Eof { zero_wiped: wiped }
}

fn deep_jpeg(d: &[u8], legacy: PayloadValidation) -> FullValidationReport {
    let info = inspect_jpeg(d);
    if let Some(reason) = info.bad_marker {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: reason,
            legacy,
            dimensions: info.dimensions,
            decoded_frames: 0,
        };
    }
    if let Some(reason) = info.bad_rst {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: reason,
            legacy,
            dimensions: info.dimensions,
            decoded_frames: 0,
        };
    }
    if info.zero_wiped_mid {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "zero-filled wiped region inside JPEG scan data".into(),
            legacy,
            dimensions: info.dimensions,
            decoded_frames: 0,
        };
    }
    if let Some((w, h)) = info.dimensions
        && u64::from(w) * u64::from(h) > MAX_DECODE_PIXELS
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Unverified,
            detail: format!(
                "JPEG dimensions {w}x{h} exceed {MAX_DECODE_PIXELS}-pixel bounded decode limit"
            ),
            legacy,
            dimensions: Some((w, h)),
            decoded_frames: 0,
        };
    }
    if !info.has_eoi {
        if info.has_sof && info.has_sos && info.sos_entropy_len > 0 {
            return FullValidationReport {
                verdict: ValidationVerdict::Repairable,
                detail: "JPEG has valid SOF/SOS scan data but is missing EOI (FF D9) — eligible for repair"
                    .into(),
                legacy,
                dimensions: info.dimensions,
                decoded_frames: 0,
            };
        }
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: info
                .truncated_header
                .unwrap_or_else(|| "JPEG ends before scan data / EOI".into()),
            legacy,
            dimensions: info.dimensions,
            decoded_frames: 0,
        };
    }
    if !info.has_sof || !info.has_sos {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "JPEG missing SOF or SOS before EOI".into(),
            legacy,
            dimensions: info.dimensions,
            decoded_frames: 0,
        };
    }

    // Genuine Huffman / MCU entropy decoding via pure-Rust `image` JPEG decoder.
    let mut reader = ImageReader::with_format(Cursor::new(d), ImageFormat::Jpeg);
    reader.limits(decode_limits());
    match reader.decode() {
        Ok(img) => FullValidationReport {
            verdict: ValidationVerdict::Intact,
            detail: format!(
                "JPEG Huffman/MCU decode succeeded ({}x{})",
                img.width(),
                img.height()
            ),
            legacy,
            dimensions: Some((img.width(), img.height())),
            decoded_frames: 1,
        },
        Err(err) => {
            if matches!(err, image::ImageError::Limits(_)) {
                return FullValidationReport {
                    verdict: ValidationVerdict::Unverified,
                    detail: format!("JPEG exceeded bounded decoder limits: {err}"),
                    legacy,
                    dimensions: info.dimensions,
                    decoded_frames: 0,
                };
            }
            if (!info.has_dht || !info.has_dqt) && info.sos_entropy_len > 0 {
                return FullValidationReport {
                    verdict: ValidationVerdict::Repairable,
                    detail:
                        "JPEG scan missing DHT/DQT tables — eligible for reference-guided repair"
                            .into(),
                    legacy,
                    dimensions: info.dimensions,
                    decoded_frames: 0,
                };
            }
            FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: format!("JPEG Huffman/MCU decode failed: {err}"),
                legacy,
                dimensions: info.dimensions,
                decoded_frames: 0,
            }
        }
    }
}

// ---------------------------------------------------- Deep PNG verifier --

fn deep_png(d: &[u8], legacy: PayloadValidation) -> FullValidationReport {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if d.len() < 8 {
        let verdict = if SIG.starts_with(d) {
            ValidationVerdict::Truncated
        } else {
            ValidationVerdict::Corrupt
        };
        return FullValidationReport {
            verdict,
            detail: "missing or truncated PNG signature".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }
    if &d[..8] != SIG {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "missing PNG signature".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    // Parse chunks, verifying every CRC-32 and collecting IHDR + IDAT spans.
    let mut pos = 8usize;
    let mut ihdr: Option<Ihdr> = None;
    let mut cgbi = false;
    let mut plte = false;
    let mut idat: Vec<(usize, usize)> = Vec::new();
    let mut idat_done = false;
    loop {
        if pos + 8 > d.len() {
            return FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail: "PNG ends before IEND chunk".into(),
                legacy,
                dimensions: ihdr.map(|h| (h.width, h.height)),
                decoded_frames: 0,
            };
        }
        let len = be32_at(d, pos).unwrap_or(u32::MAX);
        if len > i32::MAX as u32 {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: format!("invalid PNG chunk length at offset {pos}"),
                legacy,
                dimensions: ihdr.map(|h| (h.width, h.height)),
                decoded_frames: 0,
            };
        }
        let typ: [u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or([0; 4]);
        if !typ.iter().all(u8::is_ascii_alphabetic) {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: format!("invalid PNG chunk type at offset {pos}"),
                legacy,
                dimensions: ihdr.map(|h| (h.width, h.height)),
                decoded_frames: 0,
            };
        }
        let len = len as usize;
        let Some(end) = (pos + 12).checked_add(len).filter(|e| *e <= d.len()) else {
            return FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail: format!("{} chunk runs past end of PNG data", fourcc(&typ)),
                legacy,
                dimensions: ihdr.map(|h| (h.width, h.height)),
                decoded_frames: 0,
            };
        };
        let stored = be32_at(d, pos + 8 + len).unwrap_or(0);
        if crc32(&d[pos + 4..pos + 8 + len]) != stored {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: format!("CRC-32 mismatch in {} chunk at offset {pos}", fourcc(&typ)),
                legacy,
                dimensions: ihdr.map(|h| (h.width, h.height)),
                decoded_frames: 0,
            };
        }
        let body = &d[pos + 8..pos + 8 + len];
        let first = ihdr.is_none();
        match &typ {
            b"CgBI" if first && !cgbi => cgbi = true,
            b"IHDR" => {
                if !first || len != 13 {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail: "misplaced or malformed IHDR".into(),
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    };
                }
                match Ihdr::parse(body) {
                    Ok(h) => ihdr = Some(h),
                    Err(Fail::Corrupt(r) | Fail::Truncated(r)) => {
                        return FullValidationReport {
                            verdict: ValidationVerdict::Corrupt,
                            detail: r,
                            legacy,
                            dimensions: None,
                            decoded_frames: 0,
                        };
                    }
                }
            }
            _ if first => {
                return FullValidationReport {
                    verdict: ValidationVerdict::Corrupt,
                    detail: "first PNG chunk is not IHDR".into(),
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                };
            }
            b"PLTE" => {
                if !idat.is_empty() || len == 0 || !len.is_multiple_of(3) || len > 768 {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail: "misplaced or malformed PLTE chunk".into(),
                        legacy,
                        dimensions: ihdr.map(|h| (h.width, h.height)),
                        decoded_frames: 0,
                    };
                }
                plte = true;
            }
            b"IDAT" => {
                if idat_done {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail: "IDAT chunks are not consecutive".into(),
                        legacy,
                        dimensions: ihdr.map(|h| (h.width, h.height)),
                        decoded_frames: 0,
                    };
                }
                idat.push((pos + 8, pos + 8 + len));
            }
            b"IEND" => {
                if len != 0 {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail: "IEND chunk has non-zero payload".into(),
                        legacy,
                        dimensions: ihdr.map(|h| (h.width, h.height)),
                        decoded_frames: 0,
                    };
                }
                break;
            }
            t if t[0].is_ascii_uppercase() && !matches!(t, b"CgBI") => {
                return FullValidationReport {
                    verdict: ValidationVerdict::Corrupt,
                    detail: format!("unknown critical PNG chunk {}", fourcc(t)),
                    legacy,
                    dimensions: ihdr.map(|h| (h.width, h.height)),
                    decoded_frames: 0,
                };
            }
            _ => {
                if !idat.is_empty() {
                    idat_done = true;
                }
            }
        }
        pos = end;
    }

    let Some(ihdr) = ihdr else {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "PNG has no IHDR chunk".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    };
    let dims = Some((ihdr.width, ihdr.height));
    if ihdr.color == 3 && !plte {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "indexed-color PNG missing PLTE chunk".into(),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }
    if idat.is_empty() {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "PNG has no IDAT chunk".into(),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }
    let expected = ihdr.data_len();
    if u64::from(ihdr.width) * u64::from(ihdr.height) > MAX_DECODE_PIXELS
        || expected > MAX_DEEP_INFLATE
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Unverified,
            detail: format!(
                "PNG {}x{} ({expected} raw bytes) exceeds bounded inflate/pixel limit",
                ihdr.width, ihdr.height
            ),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }

    // Bounded miniz_oxide inflate verification.
    let row_len = if ihdr.interlace == 0 {
        Some(1 + ihdr.row_bytes(u64::from(ihdr.width)))
    } else {
        None
    };
    let format = if cgbi {
        DataFormat::Raw
    } else {
        DataFormat::Zlib
    };
    let mut bad_filter = false;
    let inflate_res = inflate_all(
        format,
        idat.iter().map(|&(s, e)| &d[s..e]),
        expected + 1,
        |off, chunk| {
            if let Some(rl) = row_len {
                let mut next = off.div_ceil(rl) * rl;
                while next < off + chunk.len() as u64 {
                    if chunk[(next - off) as usize] > 4 {
                        bad_filter = true;
                    }
                    next += rl;
                }
            }
        },
    );
    let (ended, total) = match inflate_res {
        Ok(v) => v,
        Err(()) => {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: "PNG IDAT zlib/deflate stream is corrupt".into(),
                legacy,
                dimensions: dims,
                decoded_frames: 0,
            };
        }
    };
    if bad_filter {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "invalid PNG scanline filter type".into(),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }
    if total < expected {
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: format!("PNG IDAT stream incomplete: {total} of {expected} bytes inflated"),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }
    if !ended && total <= expected {
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: "PNG IDAT zlib stream is not terminated".into(),
            legacy,
            dimensions: dims,
            decoded_frames: 0,
        };
    }

    // Full pixel decode via `image` for standard PNGs.
    if !cgbi {
        let mut reader = ImageReader::with_format(Cursor::new(d), ImageFormat::Png);
        reader.limits(decode_limits());
        if let Err(err) = reader.decode() {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: format!("PNG full image decode failed: {err}"),
                legacy,
                dimensions: dims,
                decoded_frames: 0,
            };
        }
    }

    FullValidationReport {
        verdict: ValidationVerdict::Intact,
        detail: format!(
            "PNG CRC + full decode succeeded ({}x{})",
            ihdr.width, ihdr.height
        ),
        legacy,
        dimensions: dims,
        decoded_frames: 1,
    }
}

fn deep_raster(
    format: ImageFormat,
    label: &str,
    d: &[u8],
    legacy: PayloadValidation,
) -> FullValidationReport {
    match decode_raster_bounded(format, d) {
        RasterOutcome::Intact((w, h)) => FullValidationReport {
            verdict: ValidationVerdict::Intact,
            detail: format!("{label} full decode succeeded ({w}x{h})"),
            legacy,
            dimensions: Some((w, h)),
            decoded_frames: 1,
        },
        RasterOutcome::LimitExceeded(detail) => FullValidationReport {
            verdict: ValidationVerdict::Unverified,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        },
        RasterOutcome::Truncated(detail) => FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        },
        RasterOutcome::Corrupt(detail) => FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        },
    }
}

fn deep_gif(d: &[u8], legacy: PayloadValidation) -> FullValidationReport {
    match gif_verify(d) {
        Ok((w, h, frames)) => FullValidationReport {
            verdict: ValidationVerdict::Intact,
            detail: format!("GIF LZW decode succeeded ({w}x{h}, {frames} frame(s))"),
            legacy,
            dimensions: Some((w, h)),
            decoded_frames: frames,
        },
        Err(Fail::Truncated(detail)) => FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        },
        Err(Fail::Corrupt(detail)) => FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        },
    }
}

// ------------------------------------------------ Deep ISOBMFF verifier --

/// Checks whether `sample` contains plausible length-prefixed H.264 or HEVC
/// NAL units (given `nal_len_size` in `1..=4`).
fn sample_has_valid_nals(sample: &[u8], nal_len_size: u8, is_hevc: bool) -> bool {
    let nls = usize::from(nal_len_size);
    if !(1..=4).contains(&nls) || sample.len() <= nls {
        return false;
    }
    let mut pos = 0usize;
    let mut nals = 0u32;
    while pos + nls < sample.len() && nals < 64 {
        let len = match nls {
            1 => usize::from(sample[pos]),
            2 => usize::from(be16_at(sample, pos).unwrap_or(0)),
            3 => {
                (usize::from(sample[pos]) << 16)
                    | (usize::from(sample[pos + 1]) << 8)
                    | usize::from(sample[pos + 2])
            }
            4 => be32_at(sample, pos).unwrap_or(0) as usize,
            _ => return false,
        };
        if len == 0 || pos + nls + len > sample.len() {
            return false;
        }
        let hdr = sample[pos + nls];
        if hdr & 0x80 != 0 {
            // Forbidden zero bit must be 0 in both H.264 and HEVC.
            return false;
        }
        if is_hevc {
            if len < 2 {
                return false;
            }
            let nal_type = (hdr >> 1) & 0x3F;
            let tid = sample[pos + nls + 1] & 0x07;
            if nal_type > 40 || tid == 0 {
                return false;
            }
        } else {
            let nal_type = hdr & 0x1F;
            if !(1..=23).contains(&nal_type) {
                return false;
            }
        }
        pos += nls + len;
        nals += 1;
    }
    nals > 0 && pos == sample.len()
}

/// Scans an unindexed `mdat` prefix (bounded) for plausible length-prefixed
/// H.264/HEVC NAL units or Annex-B start codes, proving recoverable video media.
fn mdat_has_plausible_video_nals(mdat: &[u8]) -> bool {
    if mdat.len() < 8 {
        return false;
    }
    if is_uniform_fill(mdat).is_some() {
        return false;
    }
    let scan = &mdat[..mdat.len().min(256 * 1024)];
    // 1. Check 4-byte length-prefixed NAL chain starting near the front of `mdat`.
    for start in [0usize, 4, 8, 16] {
        if start + 6 > scan.len() {
            break;
        }
        let mut pos = start;
        let mut valid_h264 = 0u32;
        let mut valid_hevc = 0u32;
        for _ in 0..8 {
            let Some(len) = be32_at(scan, pos).map(|n| n as usize) else {
                break;
            };
            if len == 0 || len > 16 << 20 || pos + 4 + len > mdat.len() {
                break;
            }
            let Some(&b0) = scan.get(pos + 4) else {
                break;
            };
            if b0 & 0x80 != 0 {
                break;
            }
            let h264_type = b0 & 0x1F;
            if (1..=12).contains(&h264_type) {
                valid_h264 += 1;
            }
            if len >= 2
                && let Some(&b1) = scan.get(pos + 5)
            {
                let hevc_type = (b0 >> 1) & 0x3F;
                if hevc_type <= 40 && (b1 & 0x07) != 0 {
                    valid_hevc += 1;
                }
            }
            pos = match pos.checked_add(4 + len) {
                Some(p) if p < scan.len() => p,
                _ => break,
            };
        }
        if valid_h264 >= 1 || valid_hevc >= 1 {
            return true;
        }
    }
    // 2. Check Annex-B start codes (`00 00 00 01 <valid NAL>`).
    let mut from = 0;
    while let Some(i) = memchr::memmem::find(&scan[from..], &[0, 0, 0, 1]) {
        let at = from + i + 4;
        if let Some(&b0) = scan.get(at)
            && b0 & 0x80 == 0
            && (1..=12).contains(&(b0 & 0x1F))
        {
            return true;
        }
        from = at;
    }
    false
}

/// Top-level box span with 64-bit offsets (for both in-memory and streaming BMFF).
#[derive(Clone, Copy)]
struct TopBox {
    typ: [u8; 4],
    payload: u64,
    end: u64,
}

fn verify_moov_deep(
    moov_bytes: &[u8],
    mdats: &[(u64, u64)],
    file_len: u64,
    read_sample: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Result<(Option<(u32, u32)>, u32), Fail> {
    let kids = boxes_in(moov_bytes, 0, moov_bytes.len(), false)?;
    if find(&kids, b"mvhd").is_none() {
        return corrupt("moov has no mvhd");
    }
    let traks: Vec<&Bx> = kids.iter().filter(|b| &b.typ == b"trak").collect();
    if traks.is_empty() && find(&kids, b"mvex").is_none() {
        return corrupt("moov has no tracks");
    }
    for trak in &traks {
        let t = boxes_in(moov_bytes, trak.payload, trak.end, false)?;
        let Some(mdia) = find(&t, b"mdia") else {
            return corrupt("track without mdia");
        };
        let m = boxes_in(moov_bytes, mdia.payload, mdia.end, false)?;
        let Some(minf) = find(&m, b"minf") else {
            return corrupt("track without minf");
        };
        let mi = boxes_in(moov_bytes, minf.payload, minf.end, false)?;
        let Some(stbl) = find(&mi, b"stbl") else {
            return corrupt("track without stbl");
        };
        let st = boxes_in(moov_bytes, stbl.payload, stbl.end, false)?;
        if find(&st, b"stsd").is_none() {
            return corrupt("track stbl missing stsd");
        }
        let has_offsets = find(&st, b"stco").is_some() || find(&st, b"co64").is_some();
        if !has_offsets {
            return corrupt("track stbl missing stco/co64");
        }
        // Validate chunk offset bounds strictly.
        for b in st.iter().filter(|b| matches!(&b.typ, b"stco" | b"co64")) {
            let wide = &b.typ == b"co64";
            let body = &moov_bytes[b.payload..b.end];
            let n = be32_at(body, 4).unwrap_or(0) as usize;
            let w = if wide { 8 } else { 4 };
            if n.checked_mul(w).is_none_or(|x| 8 + x > body.len()) {
                return corrupt("chunk offset table overruns its box");
            }
            for i in 0..n {
                let off = if wide {
                    be64_at(body, 8 + 8 * i).unwrap_or(u64::MAX)
                } else {
                    u64::from(be32_at(body, 8 + 4 * i).unwrap_or(u32::MAX))
                };
                if off >= file_len {
                    return truncated(format!(
                        "chunk offset {off} lies beyond end of data ({file_len})"
                    ));
                }
                if !mdats.is_empty() && !mdats.iter().any(|&(s, e)| off >= s && off < e) {
                    return corrupt(format!("chunk offset {off} is outside every mdat"));
                }
            }
        }
    }

    let Some(movie) = bmff::parse_movie(moov_bytes) else {
        return corrupt("failed to parse moov track tables");
    };

    let dims = movie
        .tracks
        .iter()
        .filter(|t| t.width > 0 && t.height > 0)
        .max_by_key(|t| u64::from(t.width) * u64::from(t.height))
        .map(|t| (t.width, t.height));

    let mut verified_samples = 0u64;
    let mut video_samples = 0u64;
    for track in &movie.tracks {
        let count = track.sample_sizes.len();
        if count == 0 || track.chunks.is_empty() {
            continue;
        }
        if mdats.is_empty() {
            return corrupt("sample data referenced by track but no mdat box exists");
        }
        if track.handler == *b"vide" || track.nal_length_size.is_some() {
            video_samples = video_samples.saturating_add(count as u64);
        }
        verified_samples = verified_samples.saturating_add(count as u64);

        // Compute first and last sample (offset, size).
        let first_chunk = track.chunks[0];
        let first_sz = track
            .sample_sizes
            .get(first_chunk.first_sample as usize)
            .unwrap_or(0);
        let first_sample = (first_chunk.offset, first_sz);

        let last_chunk = track.chunks[track.chunks.len() - 1];
        let last_in_chunk = last_chunk.samples.saturating_sub(1);
        let pre_len = track.sample_sizes.sum(
            last_chunk.first_sample as usize,
            (last_chunk.first_sample as usize).saturating_add(last_in_chunk as usize),
        );
        let last_idx = (last_chunk.first_sample as usize).saturating_add(last_in_chunk as usize);
        let last_sz = track.sample_sizes.get(last_idx).unwrap_or(0);
        let last_sample = (last_chunk.offset.saturating_add(pre_len), last_sz);

        let is_hevc = matches!(&track.codec, b"hvc1" | b"hev1");
        let is_nal_video = track.nal_length_size.is_some()
            && matches!(&track.codec, b"avc1" | b"avc3" | b"hvc1" | b"hev1");

        for (label, (soff, ssz)) in [("first", first_sample), ("last", last_sample)] {
            if ssz == 0 {
                continue;
            }
            let send = soff.saturating_add(u64::from(ssz));
            if send > file_len {
                return truncated(format!(
                    "{label} sample at {soff} (+{ssz}) runs past end of file"
                ));
            }
            if !mdats.iter().any(|&(s, e)| soff >= s && send <= e) {
                return corrupt(format!(
                    "{label} sample at {soff} (+{ssz}) lies outside mdat"
                ));
            }
            // Spot-check sample payload (bounded to 4 MiB per sample).
            if ssz <= 4 << 20
                && let Some(bytes) = read_sample(soff, ssz as usize)
            {
                if is_nal_video {
                    let nls = track.nal_length_size.unwrap_or(4);
                    if !sample_has_valid_nals(&bytes, nls, is_hevc) {
                        return corrupt(format!(
                            "{label} video sample at offset {soff} failed H.264/HEVC NAL check"
                        ));
                    }
                } else if bytes.len() >= 16 && bytes.iter().all(|&b| b == 0) {
                    return corrupt(format!(
                        "{label} media sample at offset {soff} is all-zero wiped"
                    ));
                }
            }
        }
    }

    let frames = if video_samples > 0 {
        video_samples
    } else {
        verified_samples.max(1)
    };
    Ok((dims, frames.min(u64::from(u32::MAX)) as u32))
}

/// Deep verification of an ISOBMFF `meta` box (`heic`/`heif`/`avif`/`cr3`),
/// validating `hdlr` (`pict`), `pitm`, `iloc` primary item resolution + bounds,
/// and `iprp` (`ipco`/`ispe` dimensions).
fn verify_meta_deep(
    meta_bytes: &[u8],
    file_len: u64,
    read_extent: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Result<Option<(u32, u32)>, Fail> {
    if meta_bytes.len() < 4 {
        return corrupt("meta box too short");
    }
    let kids = boxes_in(meta_bytes, 4, meta_bytes.len(), false)?;
    let Some(hdlr) = find(&kids, b"hdlr") else {
        return corrupt("meta has no hdlr");
    };
    if meta_bytes.get(hdlr.payload + 8..hdlr.payload + 12) != Some(b"pict") {
        return corrupt("meta handler is not 'pict'");
    }
    let Some(pitm) = find(&kids, b"pitm") else {
        return corrupt("meta has no primary item (pitm)");
    };
    let pitm_body = &meta_bytes[pitm.payload..pitm.end];
    let primary_id = match pitm_body.first() {
        Some(0) => be16_at(pitm_body, 4).map(u32::from),
        Some(_) => be32_at(pitm_body, 4),
        None => None,
    }
    .ok_or_else(|| Fail::Corrupt("malformed pitm box".into()))?;

    let Some(iloc) = find(&kids, b"iloc") else {
        return corrupt("meta has no item locations (iloc)");
    };
    let iloc_body = &meta_bytes[iloc.payload..iloc.end];
    check_iloc(iloc_body, file_len)?;

    // Check `iprp` -> `ipco` -> `ispe` dimensions if present.
    let mut dims = None;
    if let Some(iprp) = find(&kids, b"iprp") {
        let iprp_kids = boxes_in(meta_bytes, iprp.payload, iprp.end, false)?;
        if let Some(ipco) = find(&iprp_kids, b"ipco") {
            let props = boxes_in(meta_bytes, ipco.payload, ipco.end, false)?;
            if let Some(ispe) = find(&props, b"ispe") {
                let sb = &meta_bytes[ispe.payload..ispe.end];
                if let (Some(w), Some(h)) = (be32_at(sb, 4), be32_at(sb, 8))
                    && w > 0
                    && h > 0
                {
                    dims = Some((w, h));
                }
            }
        }
    }

    // Verify the primary item resolves in `iloc` and has readable, non-wiped data.
    let idat = find(&kids, b"idat").map(|b| &meta_bytes[b.payload..b.end]);
    let primary_extents = find_iloc_item_extents(iloc_body, primary_id)?;
    if primary_extents.is_empty() {
        return corrupt(format!("primary item {primary_id} not found in iloc"));
    }
    let mut total_bytes = 0u64;
    for (method, start, len) in primary_extents {
        let actual_len = if len == 0 {
            if method == 1 {
                idat.map_or(0, |s| s.len().saturating_sub(start as usize) as u64)
            } else {
                file_len.saturating_sub(start)
            }
        } else {
            len
        };
        if actual_len == 0 {
            continue;
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        let probe_len = actual_len.min(4096) as usize;
        let sample = if method == 1 {
            idat.and_then(|s| {
                s.get(start as usize..start as usize + probe_len)
                    .map(<[u8]>::to_vec)
            })
        } else {
            read_extent(start, probe_len)
        };
        let Some(bytes) = sample else {
            return truncated(format!(
                "primary item {primary_id} extent at {start} (+{actual_len}) is unreadable"
            ));
        };
        if bytes.len() >= 64 && is_uniform_fill(&bytes).is_some() {
            return corrupt(format!(
                "primary item {primary_id} payload at {start} is uniformly wiped"
            ));
        }
    }
    if total_bytes == 0 {
        return corrupt(format!("primary item {primary_id} has zero-length extents"));
    }

    Ok(dims)
}

/// Extracts `(construction_method, start, len)` extents for `target_id` from `iloc`.
fn find_iloc_item_extents(b: &[u8], target_id: u32) -> R<Vec<(u8, u64, u64)>> {
    let bad = || Fail::Corrupt("malformed iloc box".into());
    let version = *b.first().ok_or_else(bad)?;
    let s1 = *b.get(4).ok_or_else(bad)?;
    let s2 = *b.get(5).ok_or_else(bad)?;
    let (off_sz, len_sz, base_sz) = (s1 >> 4, s1 & 15, s2 >> 4);
    let idx_sz = if version >= 1 { s2 & 15 } else { 0 };
    let mut p = 6usize;
    let read = |p: &mut usize, n: u8| -> R<u64> {
        let v = match n {
            0 => 0,
            2 => u64::from(be16_at(b, *p).ok_or_else(bad)?),
            4 => u64::from(be32_at(b, *p).ok_or_else(bad)?),
            8 => be64_at(b, *p).ok_or_else(bad)?,
            _ => return Err(bad()),
        };
        *p += usize::from(n);
        Ok(v)
    };
    let items = read(&mut p, if version < 2 { 2 } else { 4 })?;
    for _ in 0..items.min(8192) {
        let id = read(&mut p, if version < 2 { 2 } else { 4 })? as u32;
        let method = if version >= 1 {
            (read(&mut p, 2)? & 15) as u8
        } else {
            0
        };
        let dref = read(&mut p, 2)?;
        let base = read(&mut p, base_sz)?;
        let extents = read(&mut p, 2)?;
        let mut out = Vec::new();
        for _ in 0..extents.min(256) {
            read(&mut p, idx_sz)?;
            let off = read(&mut p, off_sz)?;
            let len = read(&mut p, len_sz)?;
            if id == target_id && dref == 0 {
                out.push((method, base.saturating_add(off), len));
            }
        }
        if id == target_id {
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

fn deep_bmff(d: &[u8], flavour: BmffFlavour, legacy: PayloadValidation) -> FullValidationReport {
    if d.len() < 8 {
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: "data ends inside the first ISOBMFF box".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    // Walk top-level boxes leniently enough to detect unfinalized/truncated `mdat`
    // without `moov`/`meta` (which is `Repairable`!).
    let mut top = Vec::new();
    let mut walk_err: Option<Fail> = None;
    let mut pos = 0usize;
    while pos < d.len() {
        if top.len() >= 100_000 {
            walk_err = Some(Fail::Corrupt("too many top-level boxes".into()));
            break;
        }
        if pos + 8 > d.len() {
            walk_err = Some(Fail::Truncated("data ends inside a box header".into()));
            break;
        }
        let typ: [u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or([0; 4]);
        if !bmff::printable_type(&typ) {
            walk_err = Some(Fail::Corrupt(format!("invalid box type at offset {pos}")));
            break;
        }
        match bmff::header_at(d, pos, d.len()) {
            Ok((_, hdr, size)) => {
                let end = pos + size as usize;
                top.push(TopBox {
                    typ,
                    payload: (pos + hdr) as u64,
                    end: end as u64,
                });
                pos = end;
            }
            Err(bmff::HeaderError::Overrun) => {
                // Record a truncated `mdat` payload so we can still check if it is repairable!
                let hdr = if be32_at(d, pos) == Some(1) { 16 } else { 8 };
                if &typ == b"mdat" && pos + hdr < d.len() {
                    top.push(TopBox {
                        typ,
                        payload: (pos + hdr) as u64,
                        end: d.len() as u64,
                    });
                }
                walk_err = Some(Fail::Truncated(format!(
                    "{} box at offset {pos} runs past the end of the data",
                    fourcc(&typ)
                )));
                break;
            }
            Err(bmff::HeaderError::Short | bmff::HeaderError::ShortLarge) => {
                walk_err = Some(Fail::Truncated("data ends inside a box header".into()));
                break;
            }
            Err(bmff::HeaderError::TooSmall(sz)) => {
                walk_err = Some(Fail::Corrupt(format!(
                    "{} box at offset {pos} has invalid size {sz}",
                    fourcc(&typ)
                )));
                break;
            }
        }
    }

    if top.is_empty() {
        let (verdict, detail) = match walk_err {
            Some(Fail::Truncated(r)) => (ValidationVerdict::Truncated, r),
            Some(Fail::Corrupt(r)) => (ValidationVerdict::Corrupt, r),
            None => (ValidationVerdict::Corrupt, "no ISOBMFF boxes found".into()),
        };
        return FullValidationReport {
            verdict,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    let first = &top[0].typ;
    let mov_start = matches!(
        first,
        b"wide" | b"mdat" | b"moov" | b"free" | b"skip" | b"pnot"
    );
    if first != b"ftyp" && !(matches!(flavour, BmffFlavour::Movie | BmffFlavour::Cr3) && mov_start)
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "first box is not ftyp".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    let has_ftyp = top.iter().any(|b| &b.typ == b"ftyp");
    let mdats: Vec<(u64, u64)> = top
        .iter()
        .filter(|b| &b.typ == b"mdat")
        .map(|b| (b.payload, b.end))
        .collect();
    let moov = top.iter().find(|b| &b.typ == b"moov").copied();
    let meta = top.iter().find(|b| &b.typ == b"meta").copied();
    let has_moof = top.iter().any(|b| &b.typ == b"moof");

    let read_slice = |off: u64, len: usize| -> Option<Vec<u8>> {
        let s = usize::try_from(off).ok()?;
        let e = s.checked_add(len)?;
        d.get(s..e).map(<[u8]>::to_vec)
    };

    // Unfinalized / missing moov or meta check -> Repairable!
    match flavour {
        BmffFlavour::Movie if moov.is_none() && !has_moof => {
            if !mdats.is_empty() && (has_ftyp || mov_start) {
                let has_nals = mdats.iter().any(|&(s, e)| {
                    d.get(s as usize..e as usize)
                        .is_some_and(mdat_has_plausible_video_nals)
                });
                if has_nals {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Repairable,
                        detail: "missing moov atom — eligible for reference-guided MP4 repair"
                            .into(),
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    };
                }
            }
            if let Some(Fail::Truncated(r)) = walk_err {
                return FullValidationReport {
                    verdict: ValidationVerdict::Truncated,
                    detail: r,
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                };
            }
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: "missing moov atom and no recognizable video frames in mdat".into(),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        BmffFlavour::Image
            if meta.is_none()
                && moov.is_none()
                && has_ftyp
                && mdats.iter().any(|&(s, e)| e > s) =>
        {
            return FullValidationReport {
                verdict: ValidationVerdict::Repairable,
                detail: "missing meta box — mdat payload present and eligible for repair".into(),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        BmffFlavour::Cr3
            if moov.is_none()
                && meta.is_none()
                && has_ftyp
                && mdats.iter().any(|&(s, e)| e > s) =>
        {
            return FullValidationReport {
                verdict: ValidationVerdict::Repairable,
                detail: "missing moov/meta box — mdat payload present and eligible for repair"
                    .into(),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        _ => {}
    }

    if let Some(err) = walk_err {
        let (verdict, detail) = match err {
            Fail::Truncated(r) => (ValidationVerdict::Truncated, r),
            Fail::Corrupt(r) => (ValidationVerdict::Corrupt, r),
        };
        return FullValidationReport {
            verdict,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    match flavour {
        BmffFlavour::Movie => {
            if let Some(moov) = moov {
                match verify_moov_deep(
                    &d[moov.payload as usize..moov.end as usize],
                    &mdats,
                    d.len() as u64,
                    &read_slice,
                ) {
                    Ok((dims, frames)) => FullValidationReport {
                        verdict: ValidationVerdict::Intact,
                        detail: format!(
                            "ISOBMFF moov + mdat sample verification succeeded ({frames} sample(s))"
                        ),
                        legacy,
                        dimensions: dims,
                        decoded_frames: frames,
                    },
                    Err(Fail::Truncated(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Truncated,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                    Err(Fail::Corrupt(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                }
            } else {
                // Fragmented MP4 (`moof`).
                FullValidationReport {
                    verdict: ValidationVerdict::Intact,
                    detail: "fragmented ISOBMFF (moof) structure verified".into(),
                    legacy,
                    dimensions: None,
                    decoded_frames: top.iter().filter(|b| &b.typ == b"moof").count() as u32,
                }
            }
        }
        BmffFlavour::Image => {
            if let Some(meta) = meta {
                match verify_meta_deep(
                    &d[meta.payload as usize..meta.end as usize],
                    d.len() as u64,
                    &read_slice,
                ) {
                    Ok(dims) => FullValidationReport {
                        verdict: ValidationVerdict::Intact,
                        detail: "ISOBMFF still image meta/iloc/iprp verification succeeded".into(),
                        legacy,
                        dimensions: dims,
                        decoded_frames: 1,
                    },
                    Err(Fail::Truncated(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Truncated,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                    Err(Fail::Corrupt(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                }
            } else if let Some(moov) = moov {
                match verify_moov_deep(
                    &d[moov.payload as usize..moov.end as usize],
                    &mdats,
                    d.len() as u64,
                    &read_slice,
                ) {
                    Ok((dims, frames)) => FullValidationReport {
                        verdict: ValidationVerdict::Intact,
                        detail: "ISOBMFF image sequence moov verification succeeded".into(),
                        legacy,
                        dimensions: dims,
                        decoded_frames: frames,
                    },
                    Err(Fail::Truncated(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Truncated,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                    Err(Fail::Corrupt(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                }
            } else {
                FullValidationReport {
                    verdict: ValidationVerdict::Corrupt,
                    detail: "no meta or moov box".into(),
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                }
            }
        }
        BmffFlavour::Cr3 => {
            if let Some(moov) = moov {
                match verify_moov_deep(
                    &d[moov.payload as usize..moov.end as usize],
                    &mdats,
                    d.len() as u64,
                    &read_slice,
                ) {
                    Ok((dims, frames)) => FullValidationReport {
                        verdict: ValidationVerdict::Intact,
                        detail: "CR3 moov + mdat verification succeeded".into(),
                        legacy,
                        dimensions: dims,
                        decoded_frames: frames,
                    },
                    Err(Fail::Truncated(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Truncated,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                    Err(Fail::Corrupt(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                }
            } else if let Some(meta) = meta {
                match verify_meta_deep(
                    &d[meta.payload as usize..meta.end as usize],
                    d.len() as u64,
                    &read_slice,
                ) {
                    Ok(dims) => FullValidationReport {
                        verdict: ValidationVerdict::Intact,
                        detail: "CR3 meta verification succeeded".into(),
                        legacy,
                        dimensions: dims,
                        decoded_frames: 1,
                    },
                    Err(Fail::Truncated(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Truncated,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                    Err(Fail::Corrupt(detail)) => FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail,
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    },
                }
            } else {
                FullValidationReport {
                    verdict: ValidationVerdict::Corrupt,
                    detail: "CR3 has no moov or meta box".into(),
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                }
            }
        }
    }
}

/// Positional `ReadAt` BMFF verifier for large (> 64 MiB) videos and stills.
fn deep_bmff_stream(
    src: &dyn ReadAt,
    offset: u64,
    avail: u64,
    flavour: BmffFlavour,
) -> FullValidationReport {
    let mut top = Vec::new();
    let mut pos = 0u64;
    let mut walk_err: Option<Fail> = None;
    while pos < avail && top.len() < 10_000 {
        let hdr_buf = read_upto_vec(src, offset + pos, 16);
        if hdr_buf.len() < 8 {
            walk_err = Some(Fail::Truncated("data ends inside a box header".into()));
            break;
        }
        let typ: [u8; 4] = hdr_buf[4..8].try_into().unwrap_or([0; 4]);
        if !bmff::printable_type(&typ) {
            walk_err = Some(Fail::Corrupt(format!("invalid box type at offset {pos}")));
            break;
        }
        let size32 = be32_at(&hdr_buf, 0).unwrap_or(0);
        let (hdr, size) = match size32 {
            0 => (8u64, avail - pos),
            1 => {
                if hdr_buf.len() < 16 {
                    walk_err = Some(Fail::Truncated("data ends inside 64-bit box header".into()));
                    break;
                }
                (16u64, be64_at(&hdr_buf, 8).unwrap_or(0))
            }
            n => (8u64, u64::from(n)),
        };
        if size < hdr {
            walk_err = Some(Fail::Corrupt(format!(
                "{} box at offset {pos} has invalid size {size}",
                fourcc(&typ)
            )));
            break;
        }
        let Some(end) = pos.checked_add(size) else {
            walk_err = Some(Fail::Corrupt("box size overflow".into()));
            break;
        };
        if end > avail {
            if &typ == b"mdat" && pos + hdr < avail {
                top.push(TopBox {
                    typ,
                    payload: pos + hdr,
                    end: avail,
                });
            }
            walk_err = Some(Fail::Truncated(format!(
                "{} box at offset {pos} runs past end of file",
                fourcc(&typ)
            )));
            break;
        }
        top.push(TopBox {
            typ,
            payload: pos + hdr,
            end,
        });
        pos = end;
    }

    let mdats: Vec<(u64, u64)> = top
        .iter()
        .filter(|b| &b.typ == b"mdat")
        .map(|b| (b.payload, b.end))
        .collect();
    let moov = top.iter().find(|b| &b.typ == b"moov").copied();
    let meta = top.iter().find(|b| &b.typ == b"meta").copied();
    let has_ftyp = top.iter().any(|b| &b.typ == b"ftyp");

    let read_at_file = |rel: u64, len: usize| -> Option<Vec<u8>> {
        if rel.checked_add(len as u64)? > avail {
            return None;
        }
        let v = read_upto_vec(src, offset + rel, len);
        (v.len() == len).then_some(v)
    };

    if matches!(flavour, BmffFlavour::Movie) && moov.is_none() && !mdats.is_empty() && has_ftyp {
        let has_nals = mdats.iter().any(|&(s, e)| {
            let probe = read_upto_vec(src, offset + s, (e - s).min(256 * 1024) as usize);
            mdat_has_plausible_video_nals(&probe)
        });
        if has_nals {
            return FullValidationReport {
                verdict: ValidationVerdict::Repairable,
                detail: "missing moov atom — eligible for reference-guided MP4 repair".into(),
                legacy: PayloadValidation::Corrupt {
                    reason: "no moov box (unfinalized or damaged recording)".into(),
                },
                dimensions: None,
                decoded_frames: 0,
            };
        }
    }

    if let Some(err) = walk_err {
        let (verdict, detail, legacy) = match err {
            Fail::Truncated(r) => (
                ValidationVerdict::Truncated,
                r.clone(),
                PayloadValidation::Truncated { reason: r },
            ),
            Fail::Corrupt(r) => (
                ValidationVerdict::Corrupt,
                r.clone(),
                PayloadValidation::Corrupt { reason: r },
            ),
        };
        return FullValidationReport {
            verdict,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    if let Some(moov) = moov {
        let moov_len = moov.end - moov.payload;
        if moov_len > MAX_DEEP_READ {
            return FullValidationReport {
                verdict: ValidationVerdict::Unverified,
                detail: "moov atom exceeds 64 MiB bounded read limit".into(),
                legacy: PayloadValidation::Unsupported,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        let moov_bytes = read_upto_vec(src, offset + moov.payload, moov_len as usize);
        return match verify_moov_deep(&moov_bytes, &mdats, avail, &read_at_file) {
            Ok((dims, frames)) => FullValidationReport {
                verdict: ValidationVerdict::Intact,
                detail: format!(
                    "streaming ISOBMFF moov + mdat verification succeeded ({frames} sample(s))"
                ),
                legacy: PayloadValidation::Valid,
                dimensions: dims,
                decoded_frames: frames,
            },
            Err(Fail::Truncated(detail)) => FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail: detail.clone(),
                legacy: PayloadValidation::Truncated { reason: detail },
                dimensions: None,
                decoded_frames: 0,
            },
            Err(Fail::Corrupt(detail)) => FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: detail.clone(),
                legacy: PayloadValidation::Corrupt { reason: detail },
                dimensions: None,
                decoded_frames: 0,
            },
        };
    }

    if let Some(meta) = meta {
        let meta_len = meta.end - meta.payload;
        if meta_len > MAX_DEEP_READ {
            return FullValidationReport {
                verdict: ValidationVerdict::Unverified,
                detail: "meta atom exceeds 64 MiB bounded read limit".into(),
                legacy: PayloadValidation::Unsupported,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        let meta_bytes = read_upto_vec(src, offset + meta.payload, meta_len as usize);
        return match verify_meta_deep(&meta_bytes, avail, &read_at_file) {
            Ok(dims) => FullValidationReport {
                verdict: ValidationVerdict::Intact,
                detail: "streaming ISOBMFF meta verification succeeded".into(),
                legacy: PayloadValidation::Valid,
                dimensions: dims,
                decoded_frames: 1,
            },
            Err(Fail::Truncated(detail)) => FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail: detail.clone(),
                legacy: PayloadValidation::Truncated { reason: detail },
                dimensions: None,
                decoded_frames: 0,
            },
            Err(Fail::Corrupt(detail)) => FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: detail.clone(),
                legacy: PayloadValidation::Corrupt { reason: detail },
                dimensions: None,
                decoded_frames: 0,
            },
        };
    }

    FullValidationReport {
        verdict: ValidationVerdict::Corrupt,
        detail: "missing moov/meta atom".into(),
        legacy: PayloadValidation::Corrupt {
            reason: "missing moov/meta atom".into(),
        },
        dimensions: None,
        decoded_frames: 0,
    }
}

// --------------------------------------------------- Deep ZIP verifier --

fn deep_zip(d: &[u8], package: Package, legacy: PayloadValidation) -> FullValidationReport {
    if d.len() < 22 {
        return FullValidationReport {
            verdict: ValidationVerdict::Truncated,
            detail: "data ends before ZIP end-of-central-directory record".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }
    if !(d.starts_with(b"PK\x03\x04")
        || d.starts_with(b"PK\x05\x06")
        || d.starts_with(b"PK\x07\x08"))
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "missing ZIP local file header signature".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }
    let archive = match ZipArchive::parse_strict(d) {
        Ok(a) => a,
        Err(ZipError::Truncated(detail)) => {
            return FullValidationReport {
                verdict: ValidationVerdict::Truncated,
                detail,
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
        Err(other) => {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: other.to_string(),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
    };
    let mut budget = MAX_DEEP_INFLATE;
    for m in &archive.members {
        if let Err(e) = archive.verify(m, &mut budget) {
            let (verdict, detail) = match e {
                ZipError::Truncated(r) => (ValidationVerdict::Truncated, r),
                other => (ValidationVerdict::Corrupt, other.to_string()),
            };
            return FullValidationReport {
                verdict,
                detail,
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        }
    }
    if let Err(Fail::Corrupt(detail) | Fail::Truncated(detail)) =
        check_package(&archive.members, package)
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    // For OOXML, verify `[Content_Types].xml` inflates cleanly and contains `<Types`.
    if matches!(package, Package::Docx | Package::Xlsx | Package::Pptx) {
        let Some(ct) = archive.find("[Content_Types].xml") else {
            return FullValidationReport {
                verdict: ValidationVerdict::Corrupt,
                detail: "OOXML package missing [Content_Types].xml".into(),
                legacy,
                dimensions: None,
                decoded_frames: 0,
            };
        };
        match archive.read(ct, 1 << 20) {
            Ok(xml) => {
                let ok_xml = std::str::from_utf8(&xml)
                    .is_ok_and(|s| s.contains("<Types") || s.contains(":Types"));
                if !ok_xml {
                    return FullValidationReport {
                        verdict: ValidationVerdict::Corrupt,
                        detail: "[Content_Types].xml does not contain valid OOXML Types root"
                            .into(),
                        legacy,
                        dimensions: None,
                        decoded_frames: 0,
                    };
                }
            }
            Err(ZipError::Truncated(detail)) => {
                return FullValidationReport {
                    verdict: ValidationVerdict::Truncated,
                    detail,
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                };
            }
            Err(e) => {
                return FullValidationReport {
                    verdict: ValidationVerdict::Corrupt,
                    detail: format!("[Content_Types].xml inflate failed: {e}"),
                    legacy,
                    dimensions: None,
                    decoded_frames: 0,
                };
            }
        }
    }

    // For ODF, verify `content.xml` inflates cleanly.
    if package == Package::Odf
        && let Some(content) = archive.find("content.xml")
        && let Err(e) = archive.read(content, 4 << 20)
        && !matches!(e, ZipError::TooLarge { .. })
    {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: format!("ODF content.xml inflate failed: {e}"),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    let members = archive.members.len().min(u32::MAX as usize) as u32;
    FullValidationReport {
        verdict: ValidationVerdict::Intact,
        detail: format!("ZIP central directory + member CRC-32 verified ({members} member(s))"),
        legacy,
        dimensions: None,
        decoded_frames: members,
    }
}

// --------------------------------------------------- Deep PDF verifier --

fn deep_pdf(d: &[u8], legacy: PayloadValidation) -> FullValidationReport {
    if let Err(err) = pdf(d) {
        let (verdict, detail) = match err {
            Fail::Truncated(r) => (ValidationVerdict::Truncated, r),
            Fail::Corrupt(r) => (ValidationVerdict::Corrupt, r),
        };
        return FullValidationReport {
            verdict,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    // Verify `/Root` catalog reference and `/Pages` tree presence.
    let tail_from = d.len().saturating_sub(16 * 1024);
    let tail = &d[tail_from..];
    let has_root = memchr::memmem::find(tail, b"/Root").is_some()
        || memchr::memmem::find(d, b"/Root").is_some();
    if !has_root {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "PDF trailer / XRef stream missing /Root catalog entry".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }
    let has_pages = memchr::memmem::find(d, b"/Pages").is_some();
    let has_objstm = memchr::memmem::find(d, b"/ObjStm").is_some();
    if !has_pages && !has_objstm {
        return FullValidationReport {
            verdict: ValidationVerdict::Corrupt,
            detail: "PDF document missing /Pages object".into(),
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }

    // Try to extract page `/Count N` from the `/Pages` object for `decoded_frames`.
    let pages = extract_pdf_page_count(d).unwrap_or(1);
    let detail = if has_pages {
        format!("PDF xref + /Root + /Pages + %%EOF verified ({pages} page(s))")
    } else {
        format!("PDF xref + /Root + /ObjStm + %%EOF verified ({pages} page(s))")
    };
    FullValidationReport {
        verdict: ValidationVerdict::Intact,
        detail,
        legacy,
        dimensions: None,
        decoded_frames: pages,
    }
}

fn extract_pdf_page_count(d: &[u8]) -> Option<u32> {
    let mut from = 0;
    while let Some(i) = memchr::memmem::find(&d[from..], b"/Type") {
        let at = from + i;
        let window = &d[at..d.len().min(at + 512)];
        let after_type = skip_ws(window, 5);
        if window.get(after_type..after_type + 6) == Some(b"/Pages")
            && let Some(ci) = memchr::memmem::find(window, b"/Count")
            && let Some((n, _)) = number(window, skip_ws(window, ci + 6))
        {
            return Some(n.min(u64::from(u32::MAX)) as u32);
        }
        from = at + 5;
    }
    None
}

// ------------------------------------------------ Deep SQLite verifier --

fn deep_sqlite(d: &[u8], legacy: PayloadValidation) -> FullValidationReport {
    if let Err(err) = sqlite(d) {
        let (verdict, detail) = match err {
            Fail::Truncated(r) => (ValidationVerdict::Truncated, r),
            Fail::Corrupt(r) => (ValidationVerdict::Corrupt, r),
        };
        return FullValidationReport {
            verdict,
            detail,
            legacy,
            dimensions: None,
            decoded_frames: 0,
        };
    }
    let ps = sqlite_carve::page_size_from_header(be16_at(d, 16).unwrap_or(0)).unwrap_or(4096);
    let pages = (d.len() / ps).max(1).min(u32::MAX as usize) as u32;
    FullValidationReport {
        verdict: ValidationVerdict::Intact,
        detail: format!("SQLite header + page 1 B-tree + schema roots verified ({pages} page(s))"),
        legacy,
        dimensions: None,
        decoded_frames: pages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_trunc(v: &PayloadValidation) -> bool {
        matches!(v, PayloadValidation::Truncated { .. })
    }

    fn is_corrupt(v: &PayloadValidation) -> bool {
        matches!(v, PayloadValidation::Corrupt { .. })
    }

    // -------------------------------------------------------------- JPEG

    fn seg(out: &mut Vec<u8>, m: u8, body: &[u8]) {
        out.extend_from_slice(&[0xFF, m]);
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
    }

    fn sample_jpeg() -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        seg(&mut v, 0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        seg(&mut v, 0xDB, &[0u8; 65]);
        seg(
            &mut v,
            0xC0,
            &[8, 0, 16, 0, 16, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1],
        );
        seg(&mut v, 0xC4, &[0u8; 29]);
        seg(&mut v, 0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]);
        let mut x = 0x1234_5678u32;
        for i in 0..20_000u32 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let b = (x as u8) | 1;
            v.push(b);
            if b == 0xFF {
                v.push(0);
            }
            if i > 0 && i % 2000 == 0 {
                v.extend_from_slice(&[0xFF, 0xD0 + ((i / 2000 - 1) % 8) as u8]);
            }
        }
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    #[test]
    fn jpeg_cases() {
        let v = sample_jpeg();
        assert_eq!(validate_payload("JPG", &v), PayloadValidation::Valid);
        assert_eq!(validate_payload(".jpeg", &v), PayloadValidation::Valid);
        assert!(is_trunc(&validate_payload("jpg", &v[..v.len() / 2])));
        // Tail wiped with zeros.
        let mut z = v.clone();
        let n = z.len();
        z[n - 6000..].fill(0);
        let r = validate_payload("jpg", &z);
        assert!(is_trunc(&r), "{r}");
        // Zeroed block in the middle.
        let mut mid = v.clone();
        mid[8000..14000].fill(0);
        assert!(is_corrupt(&validate_payload("jpg", &mid)));
        // Overwritten mid-file with other data containing a bogus marker.
        let mut ow = v.clone();
        ow[9000..9004].copy_from_slice(&[0xFF, 0x12, 0x34, 0x56]);
        assert!(is_corrupt(&validate_payload("jpg", &ow)));
        // Out-of-order restart markers.
        let mut rst = v.clone();
        let p = rst.windows(2).position(|w| w == [0xFF, 0xD0]).unwrap();
        rst[p + 1] = 0xD3;
        assert!(is_corrupt(&validate_payload("jpg", &rst)));
        assert!(is_corrupt(&validate_payload("jpg", &[0x42; 300])));
    }

    // --------------------------------------------------------------- PNG

    fn chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let s = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let c = crc32(&out[s..]);
        out.extend_from_slice(&c.to_be_bytes());
    }

    fn sample_png(interlace: u8) -> Vec<u8> {
        let (w, h) = (37u32, 23u32);
        let mut ihdr = w.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, interlace]);
        let info = Ihdr::parse(&ihdr).ok().unwrap();
        let len = info.data_len() as usize;
        let mut raw = vec![0u8; len];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i * 7 % 251) as u8;
        }
        if interlace == 0 {
            let rl = 1 + info.row_bytes(u64::from(w)) as usize;
            for r in 0..h as usize {
                raw[r * rl] = (r % 5) as u8;
            }
        } else {
            raw.iter_mut().for_each(|b| *b %= 5);
        }
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        chunk(&mut v, b"IHDR", &ihdr);
        chunk(&mut v, b"tEXt", b"Comment\0test");
        let half = z.len() / 2;
        chunk(&mut v, b"IDAT", &z[..half]);
        chunk(&mut v, b"IDAT", &z[half..]);
        chunk(&mut v, b"IEND", &[]);
        v
    }

    #[test]
    fn png_cases() {
        for il in [0, 1] {
            let v = sample_png(il);
            assert_eq!(
                validate_payload("png", &v),
                PayloadValidation::Valid,
                "interlace {il}"
            );
            assert!(is_trunc(&validate_payload("png", &v[..v.len() - 5])));
            let mut bad = v.clone();
            bad[70] ^= 0x55;
            assert!(is_corrupt(&validate_payload("png", &bad)));
        }
        // IHDR claims a bigger image than the IDAT stream holds.
        let mut v = sample_png(0);
        v[16..20].copy_from_slice(&40u32.to_be_bytes());
        let c = crc32(&v[12..29]);
        v[29..33].copy_from_slice(&c.to_be_bytes());
        assert!(is_corrupt(&validate_payload("png", &v)));
        assert!(is_corrupt(&validate_payload("png", b"not a png at all")));
    }

    // ----------------------------------------------------------- ISOBMFF

    fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }

    fn sample_mp4(chunk_off: Option<u32>) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"isom\0\0\x02\0isommp41");
        let mdat = bx(b"mdat", &[7u8; 4000]);
        let off = chunk_off.unwrap_or((ftyp.len() + 8) as u32);
        let mut stco = vec![0u8; 4];
        stco.extend_from_slice(&1u32.to_be_bytes());
        stco.extend_from_slice(&off.to_be_bytes());
        let stbl = bx(
            b"stbl",
            &[bx(b"stsd", &[0u8; 8]), bx(b"stco", &stco)].concat(),
        );
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &[bx(b"mdhd", &[0u8; 24]), minf].concat());
        let trak = bx(b"trak", &[bx(b"tkhd", &[0u8; 84]), mdia].concat());
        let moov = bx(b"moov", &[bx(b"mvhd", &[0u8; 100]), trak].concat());
        [ftyp, mdat, moov].concat()
    }

    #[test]
    fn mp4_cases() {
        let v = sample_mp4(None);
        assert_eq!(validate_payload("mp4", &v), PayloadValidation::Valid);
        assert_eq!(validate_payload("cr3", &v), PayloadValidation::Valid);
        assert!(is_trunc(&validate_payload("mp4", &v[..v.len() - 20])));
        // moov cut off entirely: an unfinalized recording.
        let no_moov = &v[..24 + 4008];
        assert!(is_corrupt(&validate_payload("mov", no_moov)));
        // Chunk offset pointing into the moov (outside mdat).
        let bad = sample_mp4(Some(4100));
        assert!(is_corrupt(&validate_payload("mp4", &bad)));
        let far = sample_mp4(Some(1 << 30));
        assert!(is_trunc(&validate_payload("mp4", &far)));
        // Garbage box type mid-file.
        let mut g = v.clone();
        g[28..32].copy_from_slice(&[0, 1, 2, 3]);
        assert!(is_corrupt(&validate_payload("mp4", &g)));
    }

    fn sample_heic(extent_len: u32) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"heic\0\0\0\0mif1heic");
        let mut hdlr = vec![0u8; 8];
        hdlr.extend_from_slice(b"pict");
        hdlr.extend_from_slice(&[0u8; 13]);
        // iloc v0: offset/length 4 bytes, base 0; one item, one extent.
        let iloc_len = 8 + 6 + 2 + 2 + 2 + 2 + 8;
        let meta_len = 8 + 4 + (8 + hdlr.len()) + (8 + 6) + iloc_len;
        let mdat_payload = ftyp.len() + meta_len + 8;
        let mut iloc = vec![0, 0, 0, 0, 0x44, 0x00];
        iloc.extend_from_slice(&1u16.to_be_bytes());
        iloc.extend_from_slice(&1u16.to_be_bytes());
        iloc.extend_from_slice(&0u16.to_be_bytes());
        iloc.extend_from_slice(&1u16.to_be_bytes());
        iloc.extend_from_slice(&(mdat_payload as u32).to_be_bytes());
        iloc.extend_from_slice(&extent_len.to_be_bytes());
        let meta = bx(
            b"meta",
            &[
                vec![0u8; 4],
                bx(b"hdlr", &hdlr),
                bx(b"pitm", &[0, 0, 0, 0, 0, 1]),
                bx(b"iloc", &iloc),
            ]
            .concat(),
        );
        assert_eq!(meta.len(), meta_len);
        [ftyp, meta, bx(b"mdat", &[9u8; 3000])].concat()
    }

    #[test]
    fn heic_cases() {
        let v = sample_heic(3000);
        assert_eq!(validate_payload("heic", &v), PayloadValidation::Valid);
        assert_eq!(validate_payload("avif", &v), PayloadValidation::Valid);
        assert!(is_trunc(&validate_payload("heic", &sample_heic(9000))));
        assert!(is_trunc(&validate_payload("heic", &v[..v.len() - 10])));
        let mut no_pict = v.clone();
        let p = no_pict.windows(4).position(|w| w == b"pict").unwrap();
        no_pict[p..p + 4].copy_from_slice(b"vide");
        assert!(is_corrupt(&validate_payload("heif", &no_pict)));
    }

    // --------------------------------------------------------------- PDF

    fn sample_pdf() -> Vec<u8> {
        let mut v = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offs = Vec::new();
        for (i, body) in [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
            "<< /Length 5 >>\nstream\nhello\nendstream",
        ]
        .iter()
        .enumerate()
        {
            offs.push(v.len());
            v.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = v.len();
        v.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for o in offs {
            v.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        v.extend_from_slice(
            format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
        );
        v
    }

    #[test]
    fn pdf_cases() {
        let v = sample_pdf();
        assert_eq!(validate_payload("pdf", &v), PayloadValidation::Valid);
        assert!(is_trunc(&validate_payload("pdf", &v[..v.len() - 8])));
        // An object overwritten mid-file.
        let mut ow = v.clone();
        let p = memchr::memmem::find(&ow, b"2 0 obj").unwrap();
        ow[p..p + 7].copy_from_slice(b"xxxxxxx");
        assert!(is_corrupt(&validate_payload("pdf", &ow)));
        // startxref pointing at garbage.
        let mut bad = v.clone();
        let p = memchr::memmem::rfind(&bad, b"startxref\n").unwrap() + 10;
        bad[p] = b'9';
        assert!(is_corrupt(&validate_payload("pdf", &bad)));
        assert!(is_corrupt(&validate_payload("pdf", &[b'z'; 100])));
    }

    // --------------------------------------------------------------- ZIP

    fn sample_zip(names: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut v = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in names {
            let off = v.len() as u32;
            let crc = crc32(data);
            let comp = if *deflate {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            common.extend_from_slice(&method.to_le_bytes());
            common.extend_from_slice(&[0, 0, 0, 0]);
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
        v.extend_from_slice(&(names.len() as u16).to_le_bytes());
        v.extend_from_slice(&(names.len() as u16).to_le_bytes());
        v.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        v.extend_from_slice(&cd_off.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    #[test]
    fn zip_cases() {
        let text = b"hello world, hello zip ".repeat(200);
        let docx = sample_zip(&[
            ("[Content_Types].xml", b"<Types/>".as_slice(), false),
            ("word/document.xml", text.as_slice(), true),
        ]);
        assert_eq!(validate_payload("docx", &docx), PayloadValidation::Valid);
        assert_eq!(validate_payload("zip", &docx), PayloadValidation::Valid);
        assert!(is_corrupt(&validate_payload("xlsx", &docx)));
        assert!(is_trunc(&validate_payload(
            "docx",
            &docx[..docx.len() - 30]
        )));
        // Deflated member overwritten mid-file.
        let mut ow = docx.clone();
        let p = memchr::memmem::find(&ow, b"word/document.xml").unwrap() + 30;
        ow[p..p + 8].fill(0xAA);
        assert!(is_corrupt(&validate_payload("docx", &ow)));
        // Stored member byte flip.
        let mut flip = docx.clone();
        flip[30 + 19 + 2] ^= 1;
        assert!(is_corrupt(&validate_payload("docx", &flip)));
        let procreate = sample_zip(&[("Document.archive", b"bplist00".as_slice(), false)]);
        assert_eq!(
            validate_payload("procreate", &procreate),
            PayloadValidation::Valid
        );
        let epub = sample_zip(&[
            ("mimetype", b"application/epub+zip".as_slice(), false),
            ("OEBPS/content.opf", b"<package/>".as_slice(), true),
        ]);
        assert_eq!(validate_payload("epub", &epub), PayloadValidation::Valid);
        assert!(is_corrupt(&validate_payload("zip", &[0x50; 100])));
    }

    // ------------------------------------------------------------ SQLite

    fn sample_sqlite(root: u8) -> Vec<u8> {
        let ps = 4096usize;
        let mut d = vec![0u8; ps * 2];
        d[..16].copy_from_slice(b"SQLite format 3\0");
        d[16..18].copy_from_slice(&(ps as u16).to_be_bytes());
        d[18] = 1;
        d[19] = 1;
        d[21] = 64;
        d[22] = 32;
        d[23] = 32;
        d[24..28].copy_from_slice(&3u32.to_be_bytes());
        d[28..32].copy_from_slice(&2u32.to_be_bytes());
        d[44..48].copy_from_slice(&4u32.to_be_bytes());
        d[56..60].copy_from_slice(&1u32.to_be_bytes());
        d[92..96].copy_from_slice(&3u32.to_be_bytes());
        // sqlite_schema row: ('table','t','t',root,'CREATE TABLE t(x)').
        let sql = b"CREATE TABLE t(x)";
        let mut rec = vec![6, 23, 15, 15, 1, (13 + 2 * sql.len()) as u8];
        rec.extend_from_slice(b"tablett");
        rec.push(root);
        rec.extend_from_slice(sql);
        let mut cell = vec![rec.len() as u8, 1];
        cell.extend_from_slice(&rec);
        let at = ps - cell.len();
        d[at..ps].copy_from_slice(&cell);
        d[100] = 0x0D;
        d[103..105].copy_from_slice(&1u16.to_be_bytes());
        d[105..107].copy_from_slice(&(at as u16).to_be_bytes());
        d[108..110].copy_from_slice(&(at as u16).to_be_bytes());
        d[ps] = 0x0D; // page 2: empty table leaf
        d
    }

    #[test]
    fn sqlite_cases() {
        let d = sample_sqlite(2);
        assert_eq!(validate_payload("sqlite", &d), PayloadValidation::Valid);
        assert!(is_trunc(&validate_payload("db", &d[..5000])));
        assert!(is_corrupt(&validate_payload("sqlite", &sample_sqlite(9))));
        let mut wiped = d.clone();
        wiped[4096] = 0x00;
        assert!(is_corrupt(&validate_payload("sqlite", &wiped)));
        let mut ps = d.clone();
        ps[16..18].copy_from_slice(&1000u16.to_be_bytes());
        assert!(is_corrupt(&validate_payload("sqlite", &ps)));
    }

    #[test]
    fn unsupported_and_garbage_never_panic() {
        assert_eq!(
            validate_payload("xyz", b"abc"),
            PayloadValidation::Unsupported
        );
        assert!(!is_supported("txt"));
        assert!(is_supported(".DOCX"));
        let mut x = 0x9E37_79B9u32;
        for ext in ["jpg", "png", "mp4", "heic", "pdf", "zip", "docx", "sqlite"] {
            for len in [0usize, 1, 7, 8, 21, 22, 99, 100, 512, 5000] {
                let mut g: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        x as u8
                    })
                    .collect();
                let magic: &[u8] = match ext {
                    "jpg" => b"\xFF\xD8\xFF\xE0",
                    "png" => b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR",
                    "mp4" | "heic" => b"\0\0\0\x18ftypisom",
                    "pdf" => b"%PDF-1.4",
                    "sqlite" => b"SQLite format 3\0",
                    _ => b"PK\x03\x04",
                };
                let m = magic.len().min(g.len());
                g[..m].copy_from_slice(&magic[..m]);
                let r = validate_payload(ext, &g);
                assert!(r.is_valid() || r.reason().is_some(), "{ext} {len}");
            }
        }
    }

    // ---------------------------------------- Deep full-decode test suite --

    fn encode_image(format: ImageFormat, w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([
                ((x * 7 + y * 3) % 256) as u8,
                ((y * 11 + 40) % 256) as u8,
                ((x * 5 + 120) % 256) as u8,
            ])
        });
        let dyn_img = image::DynamicImage::ImageRgb8(img);
        let mut buf = Cursor::new(Vec::new());
        dyn_img.write_to(&mut buf, format).unwrap();
        buf.into_inner()
    }

    /// Minimal valid 2×2 GIF89a with a properly LZW-encoded 4-pixel frame.
    fn sample_gif() -> Vec<u8> {
        let mut g = Vec::new();
        g.extend_from_slice(b"GIF89a");
        g.extend_from_slice(&2u16.to_le_bytes()); // width = 2
        g.extend_from_slice(&2u16.to_le_bytes()); // height = 2
        g.push(0x80); // GCT flag=1, 2 entries (6 bytes)
        g.push(0); // bg color
        g.push(0); // aspect
        g.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // 2-entry GCT
        g.push(0x2C); // Image Descriptor
        g.extend_from_slice(&[0, 0, 0, 0]); // left, top
        g.extend_from_slice(&2u16.to_le_bytes());
        g.extend_from_slice(&2u16.to_le_bytes());
        g.push(0x00); // no LCT
        g.push(2); // LZW min_code_size = 2 (clear=4, eoi=5, 3-bit codes)
        // Codes (LSB-first):
        // clear(4) [3b], px0(0) [3b], px1(1) [3b -> adds 6], px2(0) [3b -> adds 7, bumps code_size to 4b],
        // px3(1) [4b -> adds 8], eoi(5) [4b]. Total = 20 bits.
        let bits: u32 = 4 | (1 << 6) | (1 << 12) | (5 << 16);
        let lzw = [
            (bits & 0xFF) as u8,
            ((bits >> 8) & 0xFF) as u8,
            ((bits >> 16) & 0xFF) as u8,
        ];
        g.push(lzw.len() as u8);
        g.extend_from_slice(&lzw);
        g.push(0x00); // end of sub-blocks
        g.push(0x3B); // trailer
        g
    }

    /// Strips a specific marker segment (e.g. `0xC4` DHT or `0xDB` DQT) from a JPEG.
    fn strip_jpeg_marker(jpg: &[u8], target: u8) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        let mut pos = 2usize;
        while pos + 1 < jpg.len() {
            if jpg[pos] != 0xFF {
                out.extend_from_slice(&jpg[pos..]);
                break;
            }
            let m = jpg[pos + 1];
            if m == 0xD9 {
                out.extend_from_slice(&[0xFF, 0xD9]);
                break;
            }
            if m == 0xDA {
                out.extend_from_slice(&jpg[pos..]);
                break;
            }
            let len = usize::from(be16_at(jpg, pos + 2).unwrap());
            let end = pos + 2 + len;
            if m != target {
                out.extend_from_slice(&jpg[pos..end]);
            }
            pos = end;
        }
        out
    }

    /// Builds an intact H.264 MP4 with valid length-prefixed NALs inside `mdat`.
    fn sample_h264_mp4(corrupt_last_nal: bool) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"isom\0\0\x02\0isommp41");
        // Two valid 4-byte length-prefixed H.264 samples (IDR slice type 5, non-IDR slice type 1).
        let mut s1 = Vec::new();
        s1.extend_from_slice(&12u32.to_be_bytes());
        s1.push(0x65); // H.264 IDR NAL (type 5, forbidden=0)
        s1.extend_from_slice(&[0x11; 11]);

        let mut s2 = Vec::new();
        if corrupt_last_nal {
            s2.extend_from_slice(&[0xFF; 16]); // invalid length & forbidden bit set
        } else {
            s2.extend_from_slice(&12u32.to_be_bytes());
            s2.push(0x41); // H.264 non-IDR slice NAL (type 1, forbidden=0)
            s2.extend_from_slice(&[0x22; 11]);
        }

        let mut mdat_payload = Vec::new();
        mdat_payload.extend_from_slice(&s1);
        mdat_payload.extend_from_slice(&s2);
        let mdat = bx(b"mdat", &mdat_payload);

        let sample1_off = (ftyp.len() + 8) as u32;
        // Build avc1 visual sample entry (78-byte header + avcC box).
        let mut avc1 = vec![0u8; 78];
        avc1[24..26].copy_from_slice(&1920u16.to_be_bytes());
        avc1[26..28].copy_from_slice(&1080u16.to_be_bytes());
        // avcC: byte 4 low 2 bits = lengthSizeMinusOne (3 => 4-byte NAL length).
        let avcc = bx(b"avcC", &[1, 0x64, 0, 0x28, 0xFF, 0xE0, 0x00]);
        avc1.extend_from_slice(&avcc);
        let mut stsd = vec![0u8; 4]; // version/flags
        stsd.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
        stsd.extend_from_slice(&bx(b"avc1", &avc1));

        let mut stts = vec![0u8; 4];
        stts.extend_from_slice(&1u32.to_be_bytes());
        stts.extend_from_slice(&2u32.to_be_bytes());
        stts.extend_from_slice(&1000u32.to_be_bytes());

        let mut stsz = vec![0u8; 4];
        stsz.extend_from_slice(&0u32.to_be_bytes()); // variable sizes
        stsz.extend_from_slice(&2u32.to_be_bytes()); // 2 samples
        stsz.extend_from_slice(&(s1.len() as u32).to_be_bytes());
        stsz.extend_from_slice(&(s2.len() as u32).to_be_bytes());

        let mut stsc = vec![0u8; 4];
        stsc.extend_from_slice(&1u32.to_be_bytes());
        stsc.extend_from_slice(&1u32.to_be_bytes()); // first_chunk
        stsc.extend_from_slice(&2u32.to_be_bytes()); // samples_per_chunk
        stsc.extend_from_slice(&1u32.to_be_bytes()); // desc index

        let mut stco = vec![0u8; 4];
        stco.extend_from_slice(&1u32.to_be_bytes());
        stco.extend_from_slice(&sample1_off.to_be_bytes());

        let stbl = bx(
            b"stbl",
            &[
                bx(b"stsd", &stsd),
                bx(b"stts", &stts),
                bx(b"stsz", &stsz),
                bx(b"stsc", &stsc),
                bx(b"stco", &stco),
            ]
            .concat(),
        );
        let minf = bx(b"minf", &stbl);
        let mut hdlr = vec![0u8; 8];
        hdlr.extend_from_slice(b"vide");
        hdlr.extend_from_slice(&[0u8; 13]);
        let mdia = bx(
            b"mdia",
            &[bx(b"mdhd", &[0u8; 24]), bx(b"hdlr", &hdlr), minf].concat(),
        );
        let trak = bx(b"trak", &[bx(b"tkhd", &[0u8; 84]), mdia].concat());
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&30_000u32.to_be_bytes());
        let moov = bx(b"moov", &[bx(b"mvhd", &mvhd), trak].concat());
        [ftyp, mdat, moov].concat()
    }

    #[test]
    fn deep_detects_trim_zeroed_and_uniform_fills() {
        for (fill, ext) in [(0x00u8, "jpg"), (0xFFu8, "png"), (0xAAu8, "mp4")] {
            let buf = vec![fill; 4096];
            let rep = validate_payload_deep(&buf, 0, buf.len() as u64, ext);
            assert_eq!(
                rep.verdict,
                ValidationVerdict::TrimZeroed,
                "fill=0x{fill:02X}"
            );
            assert_eq!(rep.decoded_frames, 0);
        }
    }

    #[test]
    fn deep_jpeg_intact_repairable_truncated_corrupt() {
        let jpg = encode_image(ImageFormat::Jpeg, 64, 48);

        // Intact real JPEG decodes cleanly via image JPEG decoder.
        let intact = validate_payload_deep(&jpg, 0, jpg.len() as u64, "jpg");
        assert_eq!(intact.verdict, ValidationVerdict::Intact, "{intact:?}");
        assert_eq!(intact.dimensions, Some((64, 48)));
        assert_eq!(intact.decoded_frames, 1);

        // Missing EOI (strip trailing FF D9) -> Repairable.
        let no_eoi = &jpg[..jpg.len() - 2];
        let rep_eoi = validate_payload_deep(&no_eoi.to_vec(), 0, no_eoi.len() as u64, "jpg");
        assert_eq!(
            rep_eoi.verdict,
            ValidationVerdict::Repairable,
            "{rep_eoi:?}"
        );
        assert_eq!(rep_eoi.dimensions, Some((64, 48)));

        // Missing DHT (Huffman tables stripped, scan intact) -> Repairable.
        let no_dht = strip_jpeg_marker(&jpg, 0xC4);
        let rep_dht = validate_payload_deep(&no_dht, 0, no_dht.len() as u64, "jpeg");
        assert_eq!(
            rep_dht.verdict,
            ValidationVerdict::Repairable,
            "{rep_dht:?}"
        );

        // Missing DQT (quantization tables stripped, scan intact) -> Repairable.
        let no_dqt = strip_jpeg_marker(&jpg, 0xDB);
        let rep_dqt = validate_payload_deep(&no_dqt, 0, no_dqt.len() as u64, "jpg");
        assert_eq!(
            rep_dqt.verdict,
            ValidationVerdict::Repairable,
            "{rep_dqt:?}"
        );

        // Truncated before SOS -> Truncated.
        let short = &jpg[..16];
        let rep_trunc = validate_payload_deep(&short.to_vec(), 0, short.len() as u64, "jpg");
        assert_eq!(
            rep_trunc.verdict,
            ValidationVerdict::Truncated,
            "{rep_trunc:?}"
        );

        // Synthetic JPEG with fake zeroed DHT and garbage entropy -> Corrupt in deep decode!
        let fake = sample_jpeg();
        let rep_fake = validate_payload_deep(&fake, 0, fake.len() as u64, "jpg");
        assert_eq!(rep_fake.verdict, ValidationVerdict::Corrupt, "{rep_fake:?}");
    }

    #[test]
    fn deep_png_intact_truncated_corrupt() {
        let png_bytes = encode_image(ImageFormat::Png, 40, 30);
        let ok = validate_payload_deep(&png_bytes, 0, png_bytes.len() as u64, "png");
        assert_eq!(ok.verdict, ValidationVerdict::Intact, "{ok:?}");
        assert_eq!(ok.dimensions, Some((40, 30)));
        assert_eq!(ok.decoded_frames, 1);

        // Missing IEND -> Truncated.
        let cut = &png_bytes[..png_bytes.len() - 12];
        let tr = validate_payload_deep(&cut.to_vec(), 0, cut.len() as u64, "png");
        assert_eq!(tr.verdict, ValidationVerdict::Truncated, "{tr:?}");

        // Corrupt CRC byte -> Corrupt.
        let mut bad_crc = png_bytes.clone();
        bad_crc[40] ^= 0xFF;
        let cr = validate_payload_deep(&bad_crc, 0, bad_crc.len() as u64, "png");
        assert_eq!(cr.verdict, ValidationVerdict::Corrupt, "{cr:?}");
    }

    #[test]
    fn deep_webp_bmp_tiff_gif_verification() {
        for (ext, fmt) in [
            ("webp", ImageFormat::WebP),
            ("bmp", ImageFormat::Bmp),
            ("tiff", ImageFormat::Tiff),
        ] {
            let bytes = encode_image(fmt, 32, 24);
            let ok = validate_payload_deep(&bytes, 0, bytes.len() as u64, ext);
            assert_eq!(ok.verdict, ValidationVerdict::Intact, "{ext}: {ok:?}");
            assert_eq!(ok.dimensions, Some((32, 24)));
            assert_eq!(ok.decoded_frames, 1);

            let trunc = &bytes[..bytes.len() / 2];
            let tr = validate_payload_deep(&trunc.to_vec(), 0, trunc.len() as u64, ext);
            assert_eq!(tr.verdict, ValidationVerdict::Truncated, "{ext}: {tr:?}");

            let mut corrupt_bytes = bytes.clone();
            corrupt_bytes[..4].copy_from_slice(b"XXXX");
            let cr = validate_payload_deep(&corrupt_bytes, 0, corrupt_bytes.len() as u64, ext);
            assert_eq!(cr.verdict, ValidationVerdict::Corrupt, "{ext}: {cr:?}");
        }

        // GIF intact, truncated, and corrupt LZW.
        let gif = sample_gif();
        let ok = validate_payload_deep(&gif, 0, gif.len() as u64, "gif");
        assert_eq!(ok.verdict, ValidationVerdict::Intact, "{ok:?}");
        assert_eq!(ok.dimensions, Some((2, 2)));
        assert_eq!(ok.decoded_frames, 1);

        let tr = validate_payload_deep(
            &gif[..gif.len() - 1].to_vec(),
            0,
            (gif.len() - 1) as u64,
            "gif",
        );
        assert_eq!(tr.verdict, ValidationVerdict::Truncated, "{tr:?}");

        let mut bad_lzw = gif.clone();
        // Flip the LZW data bytes to produce an out-of-range code.
        let lzw_at = bad_lzw.len() - 5;
        bad_lzw[lzw_at] = 0xFF;
        bad_lzw[lzw_at + 1] = 0xFF;
        let cr = validate_payload_deep(&bad_lzw, 0, bad_lzw.len() as u64, "gif");
        assert_eq!(cr.verdict, ValidationVerdict::Corrupt, "{cr:?}");
    }

    #[test]
    fn deep_mp4_and_heic_intact_repairable_corrupt() {
        // Intact H.264 MP4 with valid length-prefixed NALs.
        let intact_mp4 = sample_h264_mp4(false);
        let ok = validate_payload_deep(&intact_mp4, 0, intact_mp4.len() as u64, "mp4");
        assert_eq!(ok.verdict, ValidationVerdict::Intact, "{ok:?}");
        assert_eq!(ok.dimensions, Some((1920, 1080)));
        assert_eq!(ok.decoded_frames, 2);

        // Corrupt last H.264 sample inside mdat -> Corrupt!
        let bad_nal = sample_h264_mp4(true);
        let cr = validate_payload_deep(&bad_nal, 0, bad_nal.len() as u64, "mp4");
        assert_eq!(cr.verdict, ValidationVerdict::Corrupt, "{cr:?}");

        // Unfinalized MP4 (ftyp + mdat with valid H.264 NALs, no moov) -> Repairable!
        let ftyp = bx(b"ftyp", b"isom\0\0\x02\0isommp41");
        let mut nal = Vec::new();
        nal.extend_from_slice(&20u32.to_be_bytes());
        nal.push(0x65); // IDR NAL
        nal.extend_from_slice(&[0x33; 19]);
        let unfinalized = [ftyp, bx(b"mdat", &nal)].concat();
        let rep = validate_payload_deep(&unfinalized, 0, unfinalized.len() as u64, "mov");
        assert_eq!(rep.verdict, ValidationVerdict::Repairable, "{rep:?}");
        assert!(rep.detail.contains("moov"), "{rep:?}");

        // Intact HEIC with iprp/ispe dimensions.
        let mut heic = sample_heic(3000);
        // Add non-uniform bytes inside mdat so it isn't flagged as uniformly wiped.
        let mdat_pos = memchr::memmem::find(&heic, b"mdat").unwrap() + 4;
        for (i, b) in heic[mdat_pos..].iter_mut().enumerate() {
            *b = ((i * 13) % 251) as u8;
        }
        let ok_heic = validate_payload_deep(&heic, 0, heic.len() as u64, "heic");
        assert_eq!(ok_heic.verdict, ValidationVerdict::Intact, "{ok_heic:?}");
        assert_eq!(ok_heic.decoded_frames, 1);

        // HEIC missing meta (ftyp + mdat) -> Repairable!
        let no_meta = [
            bx(b"ftyp", b"heic\0\0\0\0mif1heic"),
            bx(b"mdat", &[1, 2, 3, 4, 5, 6, 7, 8]),
        ]
        .concat();
        let rep_heic = validate_payload_deep(&no_meta, 0, no_meta.len() as u64, "heic");
        assert_eq!(
            rep_heic.verdict,
            ValidationVerdict::Repairable,
            "{rep_heic:?}"
        );
    }

    #[test]
    fn deep_zip_pdf_sqlite_and_offset_slice() {
        // Intact DOCX embedded at a non-zero offset inside a disk buffer.
        let docx = sample_zip(&[
            (
                "[Content_Types].xml",
                b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"
                    .as_slice(),
                true,
            ),
            ("word/document.xml", b"<w:document/>".as_slice(), true),
        ]);
        let mut disk = vec![0xCCu8; 4096];
        let off = 512u64;
        disk[off as usize..off as usize + docx.len()].copy_from_slice(&docx);
        let ok_docx = validate_payload_deep(&disk, off, docx.len() as u64, "docx");
        assert_eq!(ok_docx.verdict, ValidationVerdict::Intact, "{ok_docx:?}");
        assert_eq!(ok_docx.decoded_frames, 2);

        // DOCX with invalid non-XML [Content_Types].xml -> Corrupt.
        let bad_docx = sample_zip(&[
            ("[Content_Types].xml", b"not xml at all".as_slice(), false),
            ("word/document.xml", b"<w:document/>".as_slice(), false),
        ]);
        let cr_docx = validate_payload_deep(&bad_docx, 0, bad_docx.len() as u64, "docx");
        assert_eq!(cr_docx.verdict, ValidationVerdict::Corrupt, "{cr_docx:?}");

        // Intact PDF with /Root and /Pages.
        let pdf_bytes = sample_pdf();
        let ok_pdf = validate_payload_deep(&pdf_bytes, 0, pdf_bytes.len() as u64, "pdf");
        assert_eq!(ok_pdf.verdict, ValidationVerdict::Intact, "{ok_pdf:?}");

        // Intact SQLite.
        let db = sample_sqlite(2);
        let ok_db = validate_payload_deep(&db, 0, db.len() as u64, "sqlite");
        assert_eq!(ok_db.verdict, ValidationVerdict::Intact, "{ok_db:?}");
        assert_eq!(ok_db.decoded_frames, 2);

        // Unsupported extension returns Unverified (not panic/corrupt).
        let unv = validate_payload_deep(&b"some arbitrary text".to_vec(), 0, 19, "xyz");
        assert_eq!(unv.verdict, ValidationVerdict::Unverified);
    }

    #[test]
    fn deep_pdf_accepts_pdf15_compressed_objstm_without_plaintext_pages() {
        // Modern PDF 1.5+ where `/Pages` is stored inside a FlateDecode `/ObjStm` compressed
        // object stream and the trailer uses a cross-reference stream (`/XRef`).
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        pdf.extend_from_slice(
            b"1 0 obj\n<< /Type /ObjStm /N 2 /First 10 /Filter /FlateDecode /Length 12 >>\nstream\ncompressed!!\nendstream\nendobj\n",
        );
        let xref_off = pdf.len();
        pdf.extend_from_slice(
            b"2 0 obj\n<< /Type /XRef /Size 3 /Root 1 0 R /W [1 2 1] /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n",
        );
        pdf.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());

        assert!(memchr::memmem::find(&pdf, b"/Pages").is_none());
        let rep = validate_payload_deep(&pdf, 0, pdf.len() as u64, "pdf");
        assert_eq!(rep.verdict, ValidationVerdict::Intact, "{rep:?}");
        assert!(rep.detail.contains("/ObjStm"), "{rep:?}");
        assert_eq!(rep.decoded_frames, 1);
    }
}
