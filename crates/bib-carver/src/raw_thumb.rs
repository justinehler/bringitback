//! Camera RAW embedded-preview extraction.
//!
//! Nearly every camera RAW file carries one or more ready-made JPEG renders
//! of the photo (a small thumbnail and a large, often full-size preview).
//! [`extract_raw_preview`] finds the largest valid one without decoding any
//! sensor data, which gives instant, cross-platform thumbnails for RAW files
//! that no operating system image library can open by itself.
//!
//! Supported containers:
//!
//! * TIFF-based RAWs — CR2, NEF, ARW, DNG, ORF, PEF, RW2 and plain TIFF — by
//!   walking IFD0, its chain, SubIFDs and the EXIF IFD for
//!   `JPEGInterchangeFormat`/`JPEGInterchangeFormatLength` pairs, single-strip
//!   JPEG-compressed images and Panasonic `JpgFromRaw`;
//! * Canon CR3 (ISOBMFF `crx `) — the `PRVW` and `THMB` boxes and JPEG tracks
//!   described by the `moov` sample tables;
//! * Fujifilm RAF — the JPEG offset and length at bytes 84 and 88.
//!
//! Every candidate is validated as a baseline or progressive JPEG (lossless
//! JPEG sensor data is rejected) and trimmed to its `FF D9` end marker.

use std::collections::HashSet;

use memchr::memmem;

use crate::bmff;
use crate::reader::ReadAt;
use crate::util::{be16_at, be32_at, read_array, read_exact_vec, read_upto_vec};

/// An embedded JPEG preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPreview {
    /// The complete JPEG stream, from `FF D8` to `FF D9`.
    pub jpeg_bytes: Vec<u8>,
    /// Pixel width from the JPEG frame header.
    pub width: Option<u32>,
    /// Pixel height from the JPEG frame header.
    pub height: Option<u32>,
    /// The RAW flavour: `"CR2"`, `"NEF"`, `"ARW"`, `"DNG"`, `"ORF"`,
    /// `"PEF"`, `"RW2"`, `"CR3"`, `"RAF"` or `"TIFF"`.
    pub source_format: &'static str,
    /// Absolute offset of the JPEG inside the source.
    pub offset: u64,
}

impl RawPreview {
    /// Pixel count, or 0 when unknown.
    pub fn area(&self) -> u64 {
        u64::from(self.width.unwrap_or(0)) * u64::from(self.height.unwrap_or(0))
    }
}

/// Extracts the largest valid embedded JPEG from a camera RAW file at the
/// start of `reader`. Previews longer than `max_bytes` are ignored.
///
/// Returns `None` if the container is not a supported RAW format or holds no
/// valid JPEG preview.
pub fn extract_raw_preview(reader: &dyn ReadAt, max_bytes: usize) -> Option<RawPreview> {
    list_raw_previews(reader, max_bytes)
        .into_iter()
        .max_by_key(|p| (p.area(), p.jpeg_bytes.len()))
}

/// Every valid embedded JPEG preview in the RAW file, in discovery order.
pub fn list_raw_previews(reader: &dyn ReadAt, max_bytes: usize) -> Vec<RawPreview> {
    let Some(head) = read_array::<16>(reader, 0) else {
        return Vec::new();
    };
    let (format, cands) = if &head == b"FUJIFILMCCD-RAW " {
        ("RAF", raf_candidates(reader))
    } else if &head[4..8] == b"ftyp" {
        match cr3_candidates(reader, &head) {
            Some(c) => ("CR3", c),
            None => return Vec::new(),
        }
    } else if let Some((fmt, c)) = tiff_candidates(reader, 0) {
        (fmt, c)
    } else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (off, len) in cands {
        if !seen.insert(off) {
            continue;
        }
        if let Some(p) = validate_jpeg(reader, off, len, max_bytes, format) {
            out.push(p);
        }
    }
    out
}

/// Candidate `(offset, max_length)` pairs.
type Cands = Vec<(u64, u64)>;

// ------------------------------------------------------------------ RAF --

fn raf_candidates(reader: &dyn ReadAt) -> Cands {
    let Some(h) = read_exact_vec(reader, 0, 100) else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if let (Some(off), Some(len)) = (be32_at(&h, 84), be32_at(&h, 88))
        && off > 0
        && len > 0
    {
        v.push((u64::from(off), u64::from(len)));
    }
    v
}

// ------------------------------------------------------------------ CR3 --

const PRVW_UUID: [u8; 16] = [
    0xea, 0xf4, 0x2b, 0x5e, 0x1c, 0x98, 0x4b, 0x88, 0xb9, 0xfb, 0xb7, 0xdc, 0x40, 0x6e, 0x4d, 0x16,
];
const MAX_META_BOX: u64 = 64 << 20;

fn cr3_candidates(reader: &dyn ReadAt, head: &[u8; 16]) -> Option<Cands> {
    if &head[8..12] != b"crx " {
        return None;
    }
    let len = reader.len();
    let mut cands = Vec::new();
    let mut pos = 0u64;
    let mut n = 0;
    while pos.checked_add(8).is_some_and(|e| e <= len) && n < 64 {
        n += 1;
        let Some(h8) = read_array::<8>(reader, pos) else {
            break;
        };
        let size32 = u64::from(u32::from_be_bytes([h8[0], h8[1], h8[2], h8[3]]));
        let typ = [h8[4], h8[5], h8[6], h8[7]];
        let (hdr, size) = match size32 {
            0 => (8, len - pos),
            1 => {
                let Some(ext) = read_array::<8>(reader, pos + 8) else {
                    break;
                };
                (16, u64::from_be_bytes(ext))
            }
            s => (8, s),
        };
        if size < hdr || !bmff::plausible_fourcc(&typ) {
            break;
        }
        let payload_off = pos + hdr;
        let payload_len = size - hdr;
        match &typ {
            b"moov" if payload_len <= MAX_META_BOX => {
                let moov = read_upto_vec(reader, payload_off, payload_len as usize);
                scan_preview_boxes(&moov, payload_off, &mut cands);
                if let Some(movie) = bmff::parse_movie(&moov) {
                    for t in &movie.tracks {
                        if let (Some(c), Some(sz)) = (t.chunks.first(), t.sample_sizes.first()) {
                            cands.push((c.offset, u64::from(sz)));
                        }
                    }
                }
            }
            b"uuid" => {
                if payload_len >= 16
                    && let Some(uuid) = read_exact_vec(reader, payload_off, 16)
                    && uuid == PRVW_UUID
                {
                    let body_len = payload_len.min(MAX_META_BOX) as usize;
                    let body = read_upto_vec(reader, payload_off, body_len);
                    scan_preview_boxes(&body, payload_off, &mut cands);
                }
            }
            _ => {}
        }
        let Some(next) = pos.checked_add(size) else {
            break;
        };
        pos = next;
    }
    Some(cands)
}

/// Finds `PRVW` and `THMB` boxes anywhere in `data` (they live inside Canon
/// `uuid` boxes with vendor headers) and records the JPEG they hold.
fn scan_preview_boxes(data: &[u8], base: u64, out: &mut Cands) {
    for tag in [b"PRVW", b"THMB"] {
        let mut from = 0;
        while let Some(i) = memmem::find(&data[from..], tag) {
            let at = from + i;
            from = at + 4;
            let Some(start) = at.checked_sub(4) else {
                continue;
            };
            let Some(size) = be32_at(data, start).map(|s| s as usize) else {
                continue;
            };
            if size < 24 || start.checked_add(size).is_none_or(|e| e > data.len()) {
                continue;
            }
            let payload = &data[start + 8..start + size];
            // The JPEG follows a short vendor header (dimensions and length).
            let Some(j) = memmem::find(&payload[..payload.len().min(64)], &[0xFF, 0xD8, 0xFF])
            else {
                continue;
            };
            let jpeg_len = if j >= 4 {
                be32_at(payload, j - 4)
                    .map(u64::from)
                    .filter(|l| *l > 0 && *l as usize <= payload.len() - j)
            } else {
                None
            }
            .unwrap_or((payload.len() - j) as u64);
            out.push((base + (start + 8 + j) as u64, jpeg_len));
        }
    }
}

// ----------------------------------------------------------------- TIFF --

#[derive(Clone, Copy)]
struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    raw: [u8; 4],
}

struct Tiff<'a> {
    reader: &'a dyn ReadAt,
    base: u64,
    le: bool,
}

impl Tiff<'_> {
    fn u16(&self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }

    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }

    /// Entries of the IFD at `off` (relative to the TIFF header) and the
    /// offset of the next IFD.
    fn ifd(&self, off: u32) -> Option<(Vec<Entry>, u32)> {
        let abs = self.base + u64::from(off);
        let n = usize::from(self.u16(&read_array::<2>(self.reader, abs)?));
        if n == 0 || n > 1000 {
            return None;
        }
        let body = read_exact_vec(self.reader, abs + 2, n * 12 + 4)?;
        let entries = (0..n)
            .map(|i| {
                let e = &body[i * 12..i * 12 + 12];
                Entry {
                    tag: self.u16(&e[0..2]),
                    typ: self.u16(&e[2..4]),
                    count: self.u32(&e[4..8]),
                    raw: [e[8], e[9], e[10], e[11]],
                }
            })
            .collect();
        Some((entries, self.u32(&body[n * 12..])))
    }

    /// Integer values of a SHORT/LONG/IFD entry (at most 4096).
    fn values(&self, e: &Entry) -> Vec<u64> {
        let width = match e.typ {
            3 => 2usize,
            4 | 13 => 4,
            _ => return Vec::new(),
        };
        let count = (e.count as usize).min(4096);
        let total = count * width;
        let data = if total <= 4 {
            e.raw[..total].to_vec()
        } else {
            match read_exact_vec(self.reader, self.base + u64::from(self.u32(&e.raw)), total) {
                Some(d) => d,
                None => return Vec::new(),
            }
        };
        data.chunks_exact(width)
            .map(|c| {
                if width == 2 {
                    u64::from(self.u16(c))
                } else {
                    u64::from(self.u32(c))
                }
            })
            .collect()
    }

    fn first(&self, e: &Entry) -> Option<u64> {
        self.values(e).first().copied()
    }

    fn ascii(&self, e: &Entry) -> Vec<u8> {
        let count = (e.count as usize).min(256);
        if count <= 4 {
            e.raw[..count].to_vec()
        } else {
            read_upto_vec(self.reader, self.base + u64::from(self.u32(&e.raw)), count)
        }
    }
}

/// Walks a TIFF structure at `base` and returns its RAW flavour and JPEG
/// candidates.
fn tiff_candidates(reader: &dyn ReadAt, base: u64) -> Option<(&'static str, Cands)> {
    let h = read_exact_vec(reader, base, 16)?;
    let le = match &h[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let tiff = Tiff { reader, base, le };
    let magic = tiff.u16(&h[2..4]);
    // 42 = TIFF, 0x4F52/0x5352 = Olympus ORF, 0x55 = Panasonic RW2.
    if !matches!(magic, 42 | 0x4F52 | 0x5352 | 0x55) {
        return None;
    }
    let ifd0 = tiff.u32(&h[4..8]);
    let mut format: &'static str = match magic {
        0x4F52 | 0x5352 => "ORF",
        0x55 => "RW2",
        _ if &h[8..10] == b"CR" => "CR2",
        _ => "TIFF",
    };
    let mut is_dng = false;
    let mut cands = Vec::new();
    let mut queue = vec![ifd0];
    let mut seen = HashSet::new();
    while let Some(off) = queue.pop() {
        if off < 8 || !seen.insert(off) || seen.len() > 64 {
            continue;
        }
        let Some((entries, next)) = tiff.ifd(off) else {
            continue;
        };
        if next != 0 {
            queue.push(next);
        }
        let get = |tag: u16| entries.iter().find(|e| e.tag == tag);
        if let (Some(o), Some(l)) = (get(0x0201), get(0x0202))
            && let (Some(o), Some(l)) = (tiff.first(o), tiff.first(l))
        {
            cands.push((base + o, l));
        }
        let compression = get(0x0103).and_then(|e| tiff.first(e));
        if matches!(compression, Some(6 | 7))
            && let (Some(so), Some(sc)) = (get(0x0111), get(0x0117))
        {
            let offs = tiff.values(so);
            let counts = tiff.values(sc);
            if let (Some(&o), false) = (offs.first(), counts.is_empty()) {
                // Accept a single strip, or strips laid out back to back.
                let contiguous = offs
                    .windows(2)
                    .zip(&counts)
                    .all(|(w, c)| w[0].saturating_add(*c) == w[1]);
                if offs.len() == 1 || contiguous {
                    let total = counts.iter().fold(0u64, |a, c| a.saturating_add(*c));
                    cands.push((base + o, total));
                }
            }
        }
        // Panasonic JpgFromRaw: the JPEG is the tag's UNDEFINED value.
        if let Some(e) = get(0x002E)
            && e.typ == 7
            && e.count > 4
        {
            cands.push((base + u64::from(tiff.u32(&e.raw)), u64::from(e.count)));
        }
        if get(0xC612).is_some() {
            is_dng = true;
        }
        if let Some(make) = get(0x010F).map(|e| tiff.ascii(e)) {
            let make = String::from_utf8_lossy(&make).to_ascii_uppercase();
            if format == "TIFF" {
                format = if make.starts_with("NIKON") {
                    "NEF"
                } else if make.starts_with("SONY") {
                    "ARW"
                } else if make.starts_with("PENTAX") || make.starts_with("RICOH") {
                    "PEF"
                } else if make.starts_with("OLYMPUS") || make.starts_with("OM DIGITAL") {
                    "ORF"
                } else if make.starts_with("PANASONIC")
                    || make.starts_with("LEICA") && magic == 0x55
                {
                    "RW2"
                } else {
                    format
                };
            }
        }
        for tag in [0x014A, 0x8769] {
            if let Some(e) = get(tag) {
                for v in tiff.values(e).into_iter().take(16) {
                    if let Ok(v) = u32::try_from(v) {
                        queue.push(v);
                    }
                }
            }
        }
    }
    if is_dng {
        format = "DNG";
    }
    Some((format, cands))
}

// ----------------------------------------------------------------- JPEG --

/// Validates the JPEG at `off` (at most `max_len` and `max_bytes` long) and
/// returns it trimmed to its end marker.
fn validate_jpeg(
    reader: &dyn ReadAt,
    off: u64,
    max_len: u64,
    max_bytes: usize,
    format: &'static str,
) -> Option<RawPreview> {
    if max_len < 4 || max_len > max_bytes as u64 {
        return None;
    }
    let mut data = read_exact_vec(reader, off, max_len as usize)
        .or_else(|| Some(read_upto_vec(reader, off, max_len as usize)))?;
    let (w, h) = if let Some((end, w, h)) = jpeg_extent(&data) {
        data.truncate(end);
        (w, h)
    } else if let Some((w, h)) = jpeg_truncated_best_effort(&data) {
        // Best-effort preview of a truncated embedded JPEG: append EOI so decoders render
        // every intact scanline instead of failing outright.
        data.extend_from_slice(&[0xFF, 0xD9]);
        (w, h)
    } else {
        return None;
    };
    Some(RawPreview {
        jpeg_bytes: data,
        width: Some(u32::from(w)),
        height: Some(u32::from(h)),
        source_format: format,
        offset: off,
    })
}

/// Checks whether a truncated JPEG has valid SOF + SOS headers plus entropy data so
/// appending `FF D9` yields a decodable partial preview.
fn jpeg_truncated_best_effort(d: &[u8]) -> Option<(u16, u16)> {
    if d.get(..3)? != [0xFF, 0xD8, 0xFF] {
        return None;
    }
    let mut p = 2usize;
    let mut dims = None;
    loop {
        if *d.get(p)? != 0xFF {
            return None;
        }
        while *d.get(p)? == 0xFF {
            p += 1;
        }
        let m = *d.get(p)?;
        p += 1;
        match m {
            0xD9 => return dims,
            0x01 | 0xD0..=0xD7 => continue,
            _ => {}
        }
        let len = usize::from(be16_at(d, p)?);
        if len < 2 {
            return None;
        }
        let seg = d.get(p + 2..p + len)?;
        match m {
            0xC0 | 0xC1 | 0xC2 | 0xC9 | 0xCA => {
                let h = be16_at(seg, 1)?;
                let w = be16_at(seg, 3)?;
                if w == 0 || h == 0 {
                    return None;
                }
                dims = Some((w, h));
            }
            0xC3 | 0xC5..=0xC7 | 0xCB | 0xCD..=0xCF => return None,
            _ => {}
        }
        p += len;
        if m == 0xDA {
            let (w, h) = dims?;
            // Require at least 64 bytes of entropy payload after SOS.
            return (d.len().saturating_sub(p) >= 64).then_some((w, h));
        }
    }
}

/// Walks JPEG segments and entropy-coded data. Returns the length up to and
/// including `FF D9`, and the frame size, for baseline/extended/progressive
/// JPEGs only.
pub(crate) fn jpeg_extent(d: &[u8]) -> Option<(usize, u16, u16)> {
    if d.get(..3)? != [0xFF, 0xD8, 0xFF] {
        return None;
    }
    let mut p = 2usize;
    let mut dims = None;
    loop {
        // Marker (skipping fill bytes).
        if *d.get(p)? != 0xFF {
            return None;
        }
        while *d.get(p)? == 0xFF {
            p += 1;
        }
        let m = *d.get(p)?;
        p += 1;
        match m {
            0xD9 => {
                let (w, h) = dims?;
                return Some((p, w, h));
            }
            0x01 | 0xD0..=0xD7 => continue,
            _ => {}
        }
        let len = usize::from(be16_at(d, p)?);
        if len < 2 {
            return None;
        }
        let seg = d.get(p + 2..p + len)?;
        match m {
            0xC0 | 0xC1 | 0xC2 | 0xC9 | 0xCA => {
                let h = be16_at(seg, 1)?;
                let w = be16_at(seg, 3)?;
                if w == 0 || h == 0 {
                    return None;
                }
                dims = Some((w, h));
            }
            // Lossless and hierarchical frames are sensor data, not previews.
            0xC3 | 0xC5..=0xC7 | 0xCB | 0xCD..=0xCF => return None,
            _ => {}
        }
        p += len;
        if m == 0xDA {
            dims?;
            // Entropy-coded data: runs until a marker other than a stuffed
            // zero or a restart marker.
            loop {
                let i = memchr::memchr(0xFF, d.get(p..)?)?;
                p += i;
                let next = *d.get(p + 1)?;
                if next == 0x00 || (0xD0..=0xD7).contains(&next) || next == 0xFF {
                    p += if next == 0xFF { 1 } else { 2 };
                    continue;
                }
                break;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bmff::build::{bx, cat, full};

    /// A small, structurally valid baseline JPEG of the given size, with
    /// `fill` bytes of entropy-coded data (no `FF` bytes in it).
    pub(crate) fn tiny_jpeg(w: u16, h: u16, fill: usize, seed: u8) -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8];
        j.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        j.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        j.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        j.extend((0..64).map(|i| (i as u8 % 50) + 1));
        j.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        j.extend_from_slice(&h.to_be_bytes());
        j.extend_from_slice(&w.to_be_bytes());
        j.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        j.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01]);
        j.extend_from_slice(&[0; 15]);
        j.push(0x00);
        j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        let mut x = u32::from(seed).wrapping_mul(2_654_435_761) | 1;
        for i in 0..fill {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let b = (x as u8) % 0xFE;
            j.push(b);
            // Exercise byte stuffing and restart markers.
            if i % 97 == 0 {
                j.extend_from_slice(&[0xFF, 0x00]);
            }
            if i % 1000 == 999 {
                j.extend_from_slice(&[0xFF, 0xD0 + ((i / 1000) % 8) as u8]);
            }
        }
        j.extend_from_slice(&[0xFF, 0xD9]);
        j
    }

    /// Little-endian TIFF builder: IFDs of (tag, type, count, value-or-data).
    struct TiffBuilder {
        out: Vec<u8>,
    }

    enum Val {
        Short(u16),
        Long(u32),
        Ascii(&'static str),
        /// Offset fixed up later (absolute within the TIFF).
        Longs(Vec<u32>),
    }

    impl TiffBuilder {
        fn new(magic: u16) -> Self {
            let mut out = b"II".to_vec();
            out.extend_from_slice(&magic.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            TiffBuilder { out }
        }

        /// Appends an IFD and returns its offset.
        fn ifd(&mut self, entries: Vec<(u16, Val)>, next: u32) -> u32 {
            while !self.out.len().is_multiple_of(2) {
                self.out.push(0);
            }
            // Out-of-line data first.
            let mut fixed = Vec::new();
            for (tag, v) in entries {
                let (typ, count, raw) = match v {
                    Val::Short(s) => {
                        let mut r = s.to_le_bytes().to_vec();
                        r.extend_from_slice(&[0, 0]);
                        (3u16, 1u32, r)
                    }
                    Val::Long(l) => (4, 1, l.to_le_bytes().to_vec()),
                    Val::Ascii(s) => {
                        let off = self.out.len() as u32;
                        self.out.extend_from_slice(s.as_bytes());
                        self.out.push(0);
                        (2, s.len() as u32 + 1, off.to_le_bytes().to_vec())
                    }
                    Val::Longs(ls) => {
                        if ls.len() == 1 {
                            (4, 1, ls[0].to_le_bytes().to_vec())
                        } else {
                            let off = self.out.len() as u32;
                            for l in &ls {
                                self.out.extend_from_slice(&l.to_le_bytes());
                            }
                            (4, ls.len() as u32, off.to_le_bytes().to_vec())
                        }
                    }
                };
                fixed.push((tag, typ, count, raw));
            }
            while !self.out.len().is_multiple_of(2) {
                self.out.push(0);
            }
            let at = self.out.len() as u32;
            self.out
                .extend_from_slice(&(fixed.len() as u16).to_le_bytes());
            for (tag, typ, count, raw) in fixed {
                self.out.extend_from_slice(&tag.to_le_bytes());
                self.out.extend_from_slice(&typ.to_le_bytes());
                self.out.extend_from_slice(&count.to_le_bytes());
                self.out.extend_from_slice(&raw);
            }
            self.out.extend_from_slice(&next.to_le_bytes());
            at
        }

        fn blob(&mut self, data: &[u8]) -> u32 {
            let at = self.out.len() as u32;
            self.out.extend_from_slice(data);
            at
        }

        fn set_ifd0(&mut self, off: u32) {
            self.out[4..8].copy_from_slice(&off.to_le_bytes());
        }
    }

    /// A lossless-JPEG (SOF3) "sensor" stream, which must never be returned.
    fn lossless_jpeg(len: usize) -> Vec<u8> {
        let mut j = vec![
            0xFF, 0xD8, 0xFF, 0xC3, 0x00, 0x0B, 0x0C, 0x10, 0x00, 0x20, 0x00, 0x01,
        ];
        j.extend_from_slice(&[0x01, 0x11, 0x00]);
        j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00]);
        j.resize(len - 2, 0x55);
        j.extend_from_slice(&[0xFF, 0xD9]);
        j
    }

    #[test]
    fn dng_largest_preview_from_subifds() {
        let thumb = tiny_jpeg(256, 171, 3000, 1);
        let big = tiny_jpeg(1024, 683, 20_000, 2);
        let sensor = lossless_jpeg(40_000);
        let mut t = TiffBuilder::new(42);
        let thumb_at = t.blob(&thumb);
        let big_at = t.blob(&big);
        let sensor_at = t.blob(&sensor);
        let sub_raw = t.ifd(
            vec![
                (0x0103, Val::Short(7)),
                (0x0111, Val::Longs(vec![sensor_at])),
                (0x0117, Val::Longs(vec![sensor.len() as u32])),
            ],
            0,
        );
        // Declared length deliberately includes trailing padding.
        let sub_prev = t.ifd(
            vec![
                (0x0103, Val::Short(6)),
                (0x0201, Val::Long(big_at)),
                (0x0202, Val::Long(big.len() as u32 + 10)),
            ],
            0,
        );
        let ifd0 = t.ifd(
            vec![
                (0x010F, Val::Ascii("Canon")),
                (0x0111, Val::Longs(vec![thumb_at])),
                (0x0103, Val::Short(6)),
                (0x0117, Val::Longs(vec![thumb.len() as u32])),
                (0x014A, Val::Longs(vec![sub_raw, sub_prev])),
                (0xC612, Val::Long(0x0001_0401)),
            ],
            0,
        );
        t.set_ifd0(ifd0);
        t.out.extend_from_slice(&[0u8; 16]);
        let p = extract_raw_preview(&t.out, 32 << 20).unwrap();
        assert_eq!(p.source_format, "DNG");
        assert_eq!(p.jpeg_bytes, big);
        assert_eq!((p.width, p.height), (Some(1024), Some(683)));
        assert_eq!(p.offset, u64::from(big_at));
        let all = list_raw_previews(&t.out, 32 << 20);
        assert_eq!(all.len(), 2, "lossless sensor data is not a preview");
        // A size cap below the large preview selects the thumbnail.
        let p = extract_raw_preview(&t.out, 10_000).unwrap();
        assert_eq!(p.jpeg_bytes, thumb);
    }

    #[test]
    fn nef_preview_via_jpeg_interchange_format() {
        let thumb = tiny_jpeg(160, 120, 1500, 3);
        let full_size = tiny_jpeg(6048, 4024, 30_000, 4);
        let mut t = TiffBuilder::new(42);
        let full_at = t.blob(&full_size);
        let thumb_at = t.blob(&thumb);
        let sub = t.ifd(
            vec![
                (0x0201, Val::Long(full_at)),
                (0x0202, Val::Long(full_size.len() as u32)),
            ],
            0,
        );
        let ifd1 = t.ifd(
            vec![
                (0x0201, Val::Long(thumb_at)),
                (0x0202, Val::Long(thumb.len() as u32)),
            ],
            0,
        );
        let ifd0 = t.ifd(
            vec![
                (0x010F, Val::Ascii("NIKON CORPORATION")),
                (0x014A, Val::Longs(vec![sub])),
            ],
            ifd1,
        );
        t.set_ifd0(ifd0);
        let p = extract_raw_preview(&t.out, 64 << 20).unwrap();
        assert_eq!(p.source_format, "NEF");
        assert_eq!(p.jpeg_bytes, full_size);
        assert_eq!(p.width, Some(6048));
    }

    #[test]
    fn cr3_prvw_box() {
        let thmb_jpeg = tiny_jpeg(160, 120, 800, 5);
        let prvw_jpeg = tiny_jpeg(1620, 1080, 12_000, 6);
        let ftyp = bx(b"ftyp", b"crx \x00\x00\x00\x01crx isom");
        let mut thmb = vec![0, 0, 0, 0];
        thmb.extend_from_slice(&160u16.to_be_bytes());
        thmb.extend_from_slice(&120u16.to_be_bytes());
        thmb.extend_from_slice(&(thmb_jpeg.len() as u32).to_be_bytes());
        thmb.extend_from_slice(&thmb_jpeg);
        let mut canon_uuid = vec![
            0x85, 0xc0, 0xb6, 0x87, 0x82, 0x0f, 0x11, 0xe0, 0x81, 0x11, 0xf4, 0xce, 0x46, 0x2b,
            0x6a, 0x48,
        ];
        canon_uuid.extend_from_slice(&bx(b"CNCV", b"CanonCR3_001/00.09.00/00.00.00"));
        canon_uuid.extend_from_slice(&bx(b"THMB", &thmb));
        let moov = bx(
            b"moov",
            &cat(&[bx(b"uuid", &canon_uuid), full(b"mvhd", 0, &[0; 96])]),
        );
        let mut prvw = vec![0, 0, 0, 0, 0, 1];
        prvw.extend_from_slice(&1620u16.to_be_bytes());
        prvw.extend_from_slice(&1080u16.to_be_bytes());
        prvw.extend_from_slice(&[0, 1]);
        prvw.extend_from_slice(&(prvw_jpeg.len() as u32).to_be_bytes());
        prvw.extend_from_slice(&prvw_jpeg);
        let mut prvw_uuid = PRVW_UUID.to_vec();
        prvw_uuid.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        prvw_uuid.extend_from_slice(&bx(b"PRVW", &prvw));
        let file = cat(&[
            ftyp,
            moov,
            bx(b"uuid", &prvw_uuid),
            bx(b"mdat", &[0x42; 5000]),
        ]);
        let p = extract_raw_preview(&file, 32 << 20).unwrap();
        assert_eq!(p.source_format, "CR3");
        assert_eq!(p.jpeg_bytes, prvw_jpeg);
        assert_eq!((p.width, p.height), (Some(1620), Some(1080)));
        assert_eq!(&file[p.offset as usize..][..4], &[0xFF, 0xD8, 0xFF, 0xE0]);
        assert_eq!(list_raw_previews(&file, 32 << 20).len(), 2);
    }

    #[test]
    fn cr3_trailing_short_box_preserves_earlier_prvw() {
        let prvw_jpeg = tiny_jpeg(1620, 1080, 12_000, 6);
        let ftyp = bx(b"ftyp", b"crx \x00\x00\x00\x01crx isom");
        let mut prvw = vec![0, 0, 0, 0, 0, 1];
        prvw.extend_from_slice(&1620u16.to_be_bytes());
        prvw.extend_from_slice(&1080u16.to_be_bytes());
        prvw.extend_from_slice(&[0, 1]);
        prvw.extend_from_slice(&(prvw_jpeg.len() as u32).to_be_bytes());
        prvw.extend_from_slice(&prvw_jpeg);
        let mut prvw_uuid = PRVW_UUID.to_vec();
        prvw_uuid.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        prvw_uuid.extend_from_slice(&bx(b"PRVW", &prvw));

        // 10-byte trailing `free` box (8-byte header + 2-byte payload).
        let trailing_free = bx(b"free", &[0u8; 2]);
        assert_eq!(trailing_free.len(), 10);
        let file = cat(&[ftyp.clone(), bx(b"uuid", &prvw_uuid), trailing_free]);
        let p = extract_raw_preview(&file, 32 << 20)
            .expect("earlier PRVW must survive a trailing 10-byte free box");
        assert_eq!(p.source_format, "CR3");
        assert_eq!(p.jpeg_bytes, prvw_jpeg);
        assert_eq!(list_raw_previews(&file, 32 << 20).len(), 1);

        // Also survives a trailing truncated uuid box (< 16 bytes payload).
        let short_uuid = bx(b"uuid", &[0x11; 4]);
        let file_short_uuid = cat(&[ftyp, bx(b"uuid", &prvw_uuid), short_uuid]);
        let p = extract_raw_preview(&file_short_uuid, 32 << 20)
            .expect("earlier PRVW must survive a trailing short uuid box");
        assert_eq!(p.jpeg_bytes, prvw_jpeg);
    }

    #[test]
    fn raf_header_offsets() {
        let jpeg = tiny_jpeg(6000, 4000, 25_000, 7);
        let mut raf = b"FUJIFILMCCD-RAW 0201FF383501".to_vec();
        raf.resize(148, 0);
        let off = 0x94u32 + 100;
        raf.resize(off as usize, 0);
        raf.extend_from_slice(&jpeg);
        raf.extend_from_slice(&[0u8; 300]);
        raf[84..88].copy_from_slice(&off.to_be_bytes());
        raf[88..92].copy_from_slice(&(jpeg.len() as u32).to_be_bytes());
        let p = extract_raw_preview(&raf, 32 << 20).unwrap();
        assert_eq!(p.source_format, "RAF");
        assert_eq!(p.jpeg_bytes, jpeg);
        assert_eq!(p.offset, u64::from(off));
    }

    #[test]
    fn garbage_is_rejected_without_panics() {
        assert!(extract_raw_preview(&Vec::<u8>::new(), 1 << 20).is_none());
        assert!(extract_raw_preview(&vec![0u8; 4096], 1 << 20).is_none());
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for magic in [
            &b"II*\x00\x08\x00\x00\x00"[..],
            b"MM\x00*\x00\x00\x00\x08",
            b"\x00\x00\x00\x18ftypcrx ",
            b"FUJIFILMCCD-RAW ",
        ] {
            for len in [16usize, 100, 1000, 10_000] {
                let mut d = magic.to_vec();
                while d.len() < len {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    d.push(state as u8);
                }
                let _ = list_raw_previews(&d, 1 << 20);
            }
        }
        assert!(jpeg_extent(&tiny_jpeg(8, 8, 100, 9)[..50]).is_none());
    }
}
