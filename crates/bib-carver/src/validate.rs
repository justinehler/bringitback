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

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::crc::{crc32, crc32_update};
use crate::util::{be16_at, be32_at, be64_at, le16_at, le32_at, le64_at};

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

/// Validators, selected by file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Jpeg,
    Png,
    Bmff(BmffFlavour),
    Pdf,
    Zip(Package),
    Sqlite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BmffFlavour {
    /// MP4/MOV/M4A/3GP/CR3: `moov` (or fragments) and `mdat`.
    Movie,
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
        "mp4" | "m4v" | "m4a" | "m4b" | "mov" | "qt" | "3gp" | "3g2" | "cr3" => {
            Kind::Bmff(BmffFlavour::Movie)
        }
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
const MAX_INFLATE: u64 = 1 << 30;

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

/// Inflates the concatenation of `inputs`, calling `sink(offset, bytes)` for
/// the output and stopping once more than `cap` bytes were produced. Returns
/// `(stream_ended, bytes_out)`; `Err` on a corrupt stream.
fn inflate_all<'a>(
    format: DataFormat,
    inputs: impl Iterator<Item = &'a [u8]>,
    cap: u64,
    mut sink: impl FnMut(u64, &[u8]),
) -> Result<(bool, u64), ()> {
    let mut state = InflateState::new_boxed(format);
    let mut out = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut step =
        |input: &[u8], flush: MZFlush, total: &mut u64| -> Result<(usize, usize, bool), ()> {
            let r = inflate(&mut state, input, &mut out, flush);
            sink(*total, &out[..r.bytes_written]);
            *total += r.bytes_written as u64;
            match r.status {
                Ok(MZStatus::StreamEnd) => Ok((r.bytes_consumed, r.bytes_written, true)),
                Ok(_) | Err(MZError::Buf) => Ok((r.bytes_consumed, r.bytes_written, false)),
                Err(_) => Err(()),
            }
        };
    for mut input in inputs {
        while !input.is_empty() {
            let (used, wrote, end) = step(input, MZFlush::None, &mut total)?;
            input = &input[used..];
            if end {
                return Ok((true, total));
            }
            if total > cap {
                return Ok((false, total));
            }
            if used == 0 && wrote == 0 {
                break;
            }
        }
    }
    // Drain pending output.
    loop {
        let (_, wrote, end) = step(&[], MZFlush::Finish, &mut total)?;
        if end {
            return Ok((true, total));
        }
        if wrote == 0 || total > cap {
            return Ok((false, total));
        }
    }
}

// ---------------------------------------------------------------- ISOBMFF --

struct Bx {
    typ: [u8; 4],
    payload: usize,
    end: usize,
}

/// Boxes tiling `d[start..end]`. `top` reports truncation instead of
/// corruption for a box that runs past the end.
fn boxes_in(d: &[u8], start: usize, end: usize, top: bool) -> R<Vec<Bx>> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if out.len() >= 100_000 {
            return corrupt("too many boxes");
        }
        if pos + 8 > end {
            return if top {
                truncated("data ends inside a box header")
            } else {
                corrupt(format!("stray bytes at offset {pos}"))
            };
        }
        let size32 = be32_at(d, pos).unwrap_or(0);
        let typ: [u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or([0; 4]);
        if !typ.iter().all(|b| (0x20..0x7F).contains(b) || *b == 0xA9) {
            return corrupt(format!("invalid box type at offset {pos}"));
        }
        let (size, hdr) = match size32 {
            0 => ((end - pos) as u64, 8usize),
            1 => match be64_at(d, pos + 8) {
                Some(l) if pos + 16 <= end => (l, 16usize),
                _ => {
                    return if top {
                        truncated("data ends inside a box header")
                    } else {
                        corrupt(format!("malformed box at offset {pos}"))
                    };
                }
            },
            n => (u64::from(n), 8usize),
        };
        if size < hdr as u64 {
            return corrupt(format!(
                "{} box at offset {pos} has invalid size {size}",
                fourcc(&typ)
            ));
        }
        let box_end = (pos as u64).saturating_add(size);
        if box_end > end as u64 {
            return if top {
                truncated(format!(
                    "{} box at offset {pos} runs past the end of the data",
                    fourcc(&typ)
                ))
            } else {
                corrupt(format!(
                    "{} box at offset {pos} overruns its parent",
                    fourcc(&typ)
                ))
            };
        }
        let box_end = box_end as usize;
        out.push(Bx {
            typ,
            payload: pos + hdr,
            end: box_end,
        });
        pos = box_end;
    }
    Ok(out)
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
    if first != b"ftyp" && !(flavour == BmffFlavour::Movie && mov_start) {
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
const MAX_ZIP_INFLATE: u64 = 512 << 20;

struct Member {
    name: Vec<u8>,
    method: u16,
    flags: u16,
    crc: u32,
    csize: u64,
    usize_: u64,
    lho: u64,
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
    // EOCD: the last `PK\5\6` whose comment ends exactly at the data end.
    let lo = d.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    let mut any = false;
    let mut p = d.len() - 22;
    loop {
        if &d[p..p + 4] == b"PK\x05\x06" {
            any = true;
            let comment = usize::from(le16_at(d, p + 20).unwrap_or(0));
            if p + 22 + comment == d.len() {
                eocd = Some(p);
                break;
            }
        }
        if p == lo {
            break;
        }
        p -= 1;
    }
    let Some(eocd) = eocd else {
        return if any {
            truncated("end of central directory comment runs past the data")
        } else {
            truncated("no end of central directory record (missing tail)")
        };
    };
    let disk = le16_at(d, eocd + 4).unwrap_or(0);
    let cd_disk = le16_at(d, eocd + 6).unwrap_or(0);
    if disk != 0 || cd_disk != 0 {
        return corrupt("multi-volume archives are not supported");
    }
    let mut entries = u64::from(le16_at(d, eocd + 10).unwrap_or(0));
    let mut cd_size = u64::from(le32_at(d, eocd + 12).unwrap_or(0));
    let mut cd_off = u64::from(le32_at(d, eocd + 16).unwrap_or(0));
    let mut cd_limit = eocd as u64;
    if (entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF)
        && eocd >= 20
        && &d[eocd - 20..eocd - 16] == b"PK\x06\x07"
    {
        let z = le64_at(d, eocd - 12).unwrap_or(u64::MAX);
        let z = usize::try_from(z).unwrap_or(usize::MAX);
        if d.get(z..z + 4) != Some(b"PK\x06\x06") {
            return corrupt("ZIP64 end of central directory record is missing");
        }
        entries = le64_at(d, z + 32).unwrap_or(0);
        cd_size = le64_at(d, z + 40).unwrap_or(0);
        cd_off = le64_at(d, z + 48).unwrap_or(0);
        cd_limit = z as u64;
    }
    if cd_off.saturating_add(cd_size) > cd_limit {
        return corrupt("central directory lies outside the archive");
    }
    let mut members = Vec::new();
    let mut pos = cd_off as usize;
    let cd_end = (cd_off + cd_size) as usize;
    for _ in 0..entries {
        let h = need(d, pos, 46, "the central directory")?;
        if &h[..4] != b"PK\x01\x02" {
            return corrupt(format!("bad central directory entry at offset {pos}"));
        }
        let flags = le16_at(h, 8).unwrap_or(0);
        let method = le16_at(h, 10).unwrap_or(0);
        let crc = le32_at(h, 16).unwrap_or(0);
        let mut csize = u64::from(le32_at(h, 20).unwrap_or(0));
        let mut usize_ = u64::from(le32_at(h, 24).unwrap_or(0));
        let n = usize::from(le16_at(h, 28).unwrap_or(0));
        let x = usize::from(le16_at(h, 30).unwrap_or(0));
        let c = usize::from(le16_at(h, 32).unwrap_or(0));
        let mut lho = u64::from(le32_at(h, 42).unwrap_or(0));
        let name = need(d, pos + 46, n, "a central directory name")?.to_vec();
        let extra = need(d, pos + 46 + n, x, "a central directory extra field")?;
        apply_zip64(extra, &mut usize_, &mut csize, &mut lho);
        pos += 46 + n + x + c;
        if pos > cd_end {
            return corrupt("central directory entries overrun its size");
        }
        members.push(Member {
            name,
            method,
            flags,
            crc,
            csize,
            usize_,
            lho,
        });
    }
    if pos != cd_end {
        return corrupt("central directory size does not match its entries");
    }
    let mut budget = MAX_ZIP_INFLATE;
    for m in &members {
        let shown = String::from_utf8_lossy(&m.name).into_owned();
        let lho = usize::try_from(m.lho).unwrap_or(usize::MAX);
        if m.lho >= cd_off {
            return corrupt(format!(
                "local header of {shown} lies past the central directory"
            ));
        }
        let lh = need(d, lho, 30, "a local header")?;
        if &lh[..4] != b"PK\x03\x04" {
            return corrupt(format!("local header of {shown} is missing (overwritten)"));
        }
        let ln = usize::from(le16_at(lh, 26).unwrap_or(0));
        let lx = usize::from(le16_at(lh, 28).unwrap_or(0));
        if need(d, lho + 30, ln, "a local file name")? != m.name.as_slice() {
            return corrupt(format!("local header name differs for {shown}"));
        }
        let start = (lho + 30 + ln + lx) as u64;
        let end = start.saturating_add(m.csize);
        if end > cd_off {
            return corrupt(format!("data of {shown} overruns the central directory"));
        }
        let data = &d[start as usize..end as usize];
        if m.flags & 1 != 0 {
            continue; // encrypted
        }
        match m.method {
            0 => {
                if m.csize != m.usize_ || crc32(data) != m.crc {
                    return corrupt(format!("CRC mismatch in {shown}"));
                }
            }
            8 if m.usize_ <= budget => {
                budget -= m.usize_;
                let mut crc = !0u32;
                let res = inflate_all(
                    DataFormat::Raw,
                    std::iter::once(data),
                    m.usize_,
                    |_, chunk| crc = crc32_update(crc, chunk),
                );
                match res {
                    Ok((true, n)) if n == m.usize_ && !crc == m.crc => {}
                    _ => return corrupt(format!("{shown} does not decompress to its CRC")),
                }
            }
            _ => {}
        }
    }
    check_package(&members, package)
}

fn apply_zip64(extra: &[u8], usize_: &mut u64, csize: &mut u64, lho: &mut u64) {
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = le16_at(extra, i).unwrap_or(0);
        let len = usize::from(le16_at(extra, i + 2).unwrap_or(0));
        let Some(body) = extra.get(i + 4..i + 4 + len) else {
            return;
        };
        if id == 1 {
            let mut p = 0;
            for v in [usize_, csize, lho] {
                if *v == 0xFFFF_FFFF {
                    if let Some(x) = le64_at(body, p) {
                        *v = x;
                    }
                    p += 8;
                }
            }
            return;
        }
        i += 4 + len;
    }
}

fn check_package(members: &[Member], package: Package) -> R {
    let has = |n: &str| members.iter().any(|m| m.name == n.as_bytes());
    let prefix = |n: &str| members.iter().any(|m| m.name.starts_with(n.as_bytes()));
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
            if members.first().is_none_or(|m| m.name != b"mimetype") {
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
fn varint(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for n in 0..9 {
        let x = *b.get(i)?;
        i += 1;
        if n == 8 {
            return Some(((v << 8) | u64::from(x), i));
        }
        v = (v << 7) | u64::from(x & 0x7F);
        if x & 0x80 == 0 {
            return Some((v, i));
        }
    }
    None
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
    let ps = match be16_at(d, 16).unwrap_or(0) {
        1 => 65_536usize,
        n if n >= 512 && n.is_power_of_two() => usize::from(n),
        _ => return corrupt("invalid page size"),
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
    let size = |t: u64| -> Option<usize> {
        Some(match t {
            0 | 8 | 9 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 6,
            6 | 7 => 8,
            t if t >= 12 => usize::try_from((t - 12) / 2).ok()?,
            _ => return None,
        })
    };
    let mut at = hlen;
    let mut name = String::new();
    let mut root = 0u64;
    for (k, &t) in types.iter().enumerate().take(4) {
        let n = size(t)?;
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
}
