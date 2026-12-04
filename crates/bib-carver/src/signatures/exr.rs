//! OpenEXR images.
//!
//! After the magic and version flags comes a list of typed header attributes
//! terminated by an empty name. The data window, compression and (for tiled
//! images) tile description give the number of chunks; the chunk offset
//! table follows the header, and the file ends at the end of the furthest
//! chunk (offset + chunk header + data size). Multi-part and deep images are
//! reported unvalidated.

use super::{Detection, Detector, Format, Lead, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Exr;

const FORMAT: Format = Format::new(FileCategory::Photo, "exr", "image/x-exr");
const MAGIC: [u8; 4] = [0x76, 0x2F, 0x31, 0x01];
const MAX_ATTRS: usize = 1024;
const MAX_ATTR_SIZE: u32 = 16 << 20;
const MAX_CHUNKS: u64 = 1 << 24;

const FLAG_TILED: u32 = 0x200;
const FLAG_LONG_NAMES: u32 = 0x400;
const FLAG_DEEP: u32 = 0x800;
const FLAG_MULTIPART: u32 = 0x1000;

/// The header attributes the size computation needs.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ExrHeader {
    /// `(xmin, ymin, xmax, ymax)`.
    pub data_window: Option<(i32, i32, i32, i32)>,
    pub compression: Option<u8>,
    /// `(x size, y size, mode)`.
    pub tiles: Option<(u32, u32, u8)>,
    pub has_channels: bool,
    /// Offset just past the terminating empty attribute name.
    pub end: u64,
}

impl ExrHeader {
    pub(crate) fn size(&self) -> Option<(u64, u64)> {
        let (x0, y0, x1, y1) = self.data_window?;
        let w = i64::from(x1) - i64::from(x0) + 1;
        let h = i64::from(y1) - i64::from(y0) + 1;
        (w > 0 && h > 0 && w <= 1 << 24 && h <= 1 << 24).then_some((w as u64, h as u64))
    }
}

/// Scan lines per chunk for each compression method.
pub(crate) fn lines_per_chunk(compression: u8) -> Option<u64> {
    Some(match compression {
        0..=2 => 1,
        3 | 5 => 16,
        4 | 6..=8 => 32,
        9 => 256,
        _ => return None,
    })
}

/// Reads a NUL-terminated name of at most `max` bytes at `pos`.
fn cstring(src: &mut Src<'_>, pos: u64, max: usize) -> Option<(Vec<u8>, u64)> {
    let v = src.view(pos, max + 1);
    let n = v.iter().position(|&b| b == 0)?;
    let name = v[..n].to_vec();
    if !name.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    Some((name, pos + n as u64 + 1))
}

/// Parses one header (attribute list) starting at `pos`.
pub(crate) fn parse_header(src: &mut Src<'_>, mut pos: u64, long: bool) -> Option<ExrHeader> {
    let max_name = if long { 255 } else { 31 };
    let mut h = ExrHeader::default();
    for _ in 0..MAX_ATTRS {
        let (name, next) = cstring(src, pos, max_name)?;
        if name.is_empty() {
            h.end = next;
            return Some(h);
        }
        let (typ, next) = cstring(src, next, max_name)?;
        if typ.is_empty() {
            return None;
        }
        let size = src.le32(next)?;
        if size > MAX_ATTR_SIZE {
            return None;
        }
        let value = next + 4;
        match (name.as_slice(), typ.as_slice()) {
            (b"dataWindow", b"box2i") if size == 16 => {
                let v = src.bytes(value, 16)?;
                let i = |k: usize| le32(&v[k..k + 4]) as i32;
                h.data_window = Some((i(0), i(4), i(8), i(12)));
            }
            (b"compression", b"compression") if size == 1 => {
                let c = src.u8(value)?;
                lines_per_chunk(c)?;
                h.compression = Some(c);
            }
            (b"tiles", b"tiledesc") if size == 9 => {
                let v = src.bytes(value, 9)?;
                h.tiles = Some((le32(&v[0..4]), le32(&v[4..8]), v[8]));
            }
            (b"channels", b"chlist") => h.has_channels = size > 18,
            _ => {}
        }
        pos = value + u64::from(size);
    }
    None
}

/// `ceil(a / b)` for `b > 0`.
fn div_up(a: u64, b: u64) -> u64 {
    a.div_ceil(b)
}

/// Size of resolution level `l` of a dimension under the rounding mode.
fn level_size(full: u64, l: u32, round_up: bool) -> u64 {
    let d = 1u64 << l.min(63);
    let s = if round_up { full.div_ceil(d) } else { full / d };
    s.max(1)
}

fn num_levels(full: u64, round_up: bool) -> u32 {
    // floor(log2(full)) + 1, or ceil(log2(full)) + 1 when rounding up.
    let floor = 63 - full.max(1).leading_zeros();
    let ceil = if full.is_power_of_two() {
        floor
    } else {
        floor + 1
    };
    if round_up { ceil + 1 } else { floor + 1 }
}

/// Number of chunks of a single-part image.
pub(crate) fn chunk_count(h: &ExrHeader, tiled: bool) -> Option<u64> {
    let (w, ht) = h.size()?;
    if !tiled {
        return Some(div_up(ht, lines_per_chunk(h.compression?)?));
    }
    let (tx, ty, mode) = h.tiles?;
    let (tx, ty) = (u64::from(tx), u64::from(ty));
    if tx == 0 || ty == 0 || tx > 1 << 24 || ty > 1 << 24 {
        return None;
    }
    let round_up = mode & 0x10 != 0;
    let tiles = |lw: u64, lh: u64| div_up(lw, tx) * div_up(lh, ty);
    let mut total = 0u64;
    match mode & 0x0F {
        0 => total = tiles(w, ht),
        1 => {
            let n = num_levels(w.max(ht), round_up);
            for l in 0..n {
                total += tiles(level_size(w, l, round_up), level_size(ht, l, round_up));
            }
        }
        2 => {
            for lx in 0..num_levels(w, round_up) {
                for ly in 0..num_levels(ht, round_up) {
                    total += tiles(level_size(w, lx, round_up), level_size(ht, ly, round_up));
                    if total > MAX_CHUNKS {
                        return None;
                    }
                }
            }
        }
        _ => return None,
    }
    Some(total)
}

impl Detector for Exr {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Exr
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x76])
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(&MAGIC)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 || head[..4] != MAGIC {
            return None;
        }
        let version = le32(&head[4..8]);
        let flags = version & !0xFF;
        if version & 0xFF != 2
            || flags & !(FLAG_TILED | FLAG_LONG_NAMES | FLAG_DEEP | FLAG_MULTIPART) != 0
        {
            return None;
        }
        let long = flags & FLAG_LONG_NAMES != 0;
        let hdr = parse_header(src, 8, long)?;
        if flags & (FLAG_DEEP | FLAG_MULTIPART) != 0 {
            // Multi-part files list several headers and per-part tables;
            // only the first header is validated.
            return FORMAT.partial(src.limit());
        }
        if !hdr.has_channels || hdr.data_window.is_none() || hdr.compression.is_none() {
            return None;
        }
        let tiled = flags & FLAG_TILED != 0;
        let chunks = chunk_count(&hdr, tiled)?;
        if chunks == 0 || chunks > MAX_CHUNKS {
            return None;
        }
        let limit = src.limit();
        let table = hdr.end;
        let data_start = table.checked_add(chunks * 8)?;
        if data_start > limit {
            return FORMAT.partial(limit);
        }
        let (_, y0, _, y1) = hdr.data_window?;
        let chunk_hdr = if tiled { 16u64 } else { 4 };
        let mut end = data_start;
        for i in 0..chunks {
            if i % 65_536 == 0 && src.cancelled() {
                return None;
            }
            let off = src.le64(table + i * 8)?;
            if off < data_start {
                return None;
            }
            if off.saturating_add(chunk_hdr + 4) > limit {
                return FORMAT.partial(limit);
            }
            if !tiled {
                let y = src.le32(off)? as i32;
                if y < y0 || y > y1 {
                    return None;
                }
            }
            let size = u64::from(src.le32(off + chunk_hdr)?);
            if size > 1 << 31 {
                return None;
            }
            end = end.max(off + chunk_hdr + 4 + size);
        }
        if end > limit {
            return FORMAT.partial(limit);
        }
        FORMAT.validated(end, Confidence::High)
    }
}
