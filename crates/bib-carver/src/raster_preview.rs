//! Cross-platform raster previews.
//!
//! Desktop webviews render JPEG, PNG, GIF and (mostly) WebP, but not TIFF,
//! Photoshop documents or high dynamic range images, and only macOS decodes
//! HEIC/AVIF natively. [`transcode_preview_to_png`] turns those formats into
//! a downscaled PNG (or, for HEIC/AVIF, the embedded JPEG thumbnail) with
//! pure-Rust decoders, so recovered files can be previewed on Windows and
//! Linux too:
//!
//! * TIFF, BMP, WebP, Radiance HDR and OpenEXR through the `image` crate
//!   (HDR and EXR are linear light and are encoded to sRGB for display);
//! * PSD / PSB from the merged composite image (raw, PackBits RLE or ZIP
//!   compressed; 1, 8, 16 and 32-bit; bitmap, grayscale, indexed, RGB, CMYK,
//!   Lab, duotone and multichannel), decoded with on-the-fly subsampling so
//!   memory stays proportional to the preview, not the document;
//! * HEIC / HEIF / AVIF: an embedded JPEG thumbnail item, or the JPEG
//!   thumbnail inside the EXIF item, located through the `meta` box's
//!   `iinf`, `iloc` and `iref` tables.
//!
//! Images larger than [`MAX_PREVIEW_PIXELS`] are refused and decoder
//! allocations are capped, so hostile or corrupted inputs fail cleanly.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use image::codecs::png::PngEncoder;
use image::{DynamicImage, ExtendedColorType, ImageEncoder, ImageFormat, ImageReader, Limits};

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

use crate::bmff;
use crate::signatures::psd;
use crate::util::{be16_at, be32_at, be64_at, le16_at, le32_at};

/// Largest source image decoded (width × height).
pub const MAX_PREVIEW_PIXELS: u64 = 64_000_000;
/// Largest allocation a decoder may make.
const MAX_DECODE_ALLOC: u64 = 512 << 20;
/// Bounds for the requested preview size.
const MAX_PREVIEW_DIM: u32 = 8192;
/// Largest single PSD row buffered while decoding a composite (rows are decoded one at
/// a time, so this bounds the decoder's memory).
const MAX_PSD_ROW_BYTES: u64 = 256 << 20;

/// How a preview was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewSource {
    /// The full image was decoded and re-encoded.
    Decoded,
    /// The merged composite of a layered document was decoded.
    Composite,
    /// An embedded thumbnail was extracted unchanged.
    EmbeddedThumbnail,
}

/// A preview image ready for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPreview {
    /// `"image/png"` or `"image/jpeg"`.
    pub mime: &'static str,
    /// Encoded image bytes.
    pub bytes: Vec<u8>,
    /// Preview width in pixels.
    pub width: u32,
    /// Preview height in pixels.
    pub height: u32,
    /// Width of the source image, when known.
    pub source_width: Option<u32>,
    /// Height of the source image, when known.
    pub source_height: Option<u32>,
    /// How the preview was produced.
    pub source: PreviewSource,
}

/// Produces a display-ready preview of `bytes`, a file of type `ext`
/// (case-insensitive, without the dot), no larger than `max_dim` pixels on
/// either side.
///
/// Returns `None` for formats webviews already render (JPEG, PNG, GIF),
/// unsupported formats, images above [`MAX_PREVIEW_PIXELS`], and damaged
/// data.
pub fn transcode_preview_to_png(ext: &str, bytes: &[u8], max_dim: u32) -> Option<DecodedPreview> {
    let max_dim = max_dim.clamp(1, MAX_PREVIEW_DIM);
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    match ext.as_str() {
        "tif" | "tiff" => decode_with(ImageFormat::Tiff, bytes, max_dim),
        "bmp" | "dib" => decode_with(ImageFormat::Bmp, bytes, max_dim),
        "webp" => decode_with(ImageFormat::WebP, bytes, max_dim),
        "hdr" | "rgbe" | "pic" => decode_with(ImageFormat::Hdr, bytes, max_dim),
        "exr" => decode_with(ImageFormat::OpenExr, bytes, max_dim),
        "psd" | "psb" => psd_composite(bytes, max_dim),
        "heic" | "heif" | "hif" | "avif" => heif_thumbnail(bytes),
        _ => None,
    }
}

fn limits() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(1 << 20);
    l.max_image_height = Some(1 << 20);
    l.max_alloc = Some(MAX_DECODE_ALLOC);
    l
}

fn decode_with(format: ImageFormat, bytes: &[u8], max_dim: u32) -> Option<DecodedPreview> {
    let mut probe = ImageReader::with_format(Cursor::new(bytes), format);
    probe.limits(limits());
    let (w, h) = probe.into_dimensions().ok()?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PREVIEW_PIXELS {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits());
    let img = reader.decode().ok()?;
    let img = if img.width() > max_dim || img.height() > max_dim {
        img.thumbnail(max_dim, max_dim)
    } else {
        img
    };
    let rgba = match img {
        DynamicImage::ImageRgb32F(_) | DynamicImage::ImageRgba32F(_) => linear_to_srgb8(&img),
        other => other.to_rgba8(),
    };
    encode_png(rgba, Some(w), Some(h), PreviewSource::Decoded)
}

/// Encodes linear-light float pixels as 8-bit sRGB (exposure 0, clipped).
fn linear_to_srgb8(img: &DynamicImage) -> image::RgbaImage {
    let f = img.to_rgba32f();
    let mut out = image::RgbaImage::new(f.width(), f.height());
    for (o, p) in out.pixels_mut().zip(f.pixels()) {
        let [r, g, b, a] = p.0;
        o.0 = [
            srgb_encode(r),
            srgb_encode(g),
            srgb_encode(b),
            (a.clamp(0.0, 1.0) * 255.0).round() as u8,
        ];
    }
    out
}

fn srgb_encode(v: f32) -> u8 {
    let v = if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let s = if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    };
    (s * 255.0).round() as u8
}

fn encode_png(
    rgba: image::RgbaImage,
    source_width: Option<u32>,
    source_height: Option<u32>,
    source: PreviewSource,
) -> Option<DecodedPreview> {
    let (width, height) = rgba.dimensions();
    let mut bytes = Vec::new();
    PngEncoder::new(&mut bytes)
        .write_image(rgba.as_raw(), width, height, ExtendedColorType::Rgba8)
        .ok()?;
    Some(DecodedPreview {
        mime: "image/png",
        bytes,
        width,
        height,
        source_width,
        source_height,
        source,
    })
}

// ------------------------------------------------------------------ PSD --

/// Channels of the merged image that a color mode needs.
fn needed_channels(mode: u16, channels: u16) -> u16 {
    let want = match mode {
        3 | 9 => 3,
        4 => 4,
        _ => 1,
    };
    want.min(channels)
}

/// Reads one sample of `depth` bits at column `x` of a decoded row.
fn sample(row: &[u8], x: usize, depth: u16) -> u8 {
    match depth {
        1 => {
            let bit = row.get(x / 8).map_or(0, |b| (b >> (7 - x % 8)) & 1);
            if bit == 1 { 0 } else { 255 }
        }
        8 => row.get(x).copied().unwrap_or(0),
        16 => row.get(x * 2).copied().unwrap_or(0),
        _ => {
            let v = row
                .get(x * 4..x * 4 + 4)
                .map_or(0.0, |b| f32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            srgb_encode(v)
        }
    }
}

/// Decodes one PackBits row into `out` (exactly `out.len()` bytes).
fn unpackbits(src: &[u8], out: &mut [u8]) -> Option<()> {
    let (mut i, mut o) = (0usize, 0usize);
    while o < out.len() {
        let n = *src.get(i)? as i8;
        i += 1;
        if n >= 0 {
            let len = n as usize + 1;
            let s = src.get(i..i + len)?;
            let take = len.min(out.len() - o);
            out[o..o + take].copy_from_slice(&s[..take]);
            o += take;
            i += len;
        } else if n != -128 {
            let len = (1 - i32::from(n)) as usize;
            let v = *src.get(i)?;
            i += 1;
            let take = len.min(out.len() - o);
            out[o..o + take].fill(v);
            o += take;
        }
    }
    Some(())
}

fn psd_composite(bytes: &[u8], max_dim: u32) -> Option<DecodedPreview> {
    let hdr = psd::parse_header(bytes.get(..26)?)?;
    let (w, h) = (hdr.width as usize, hdr.height as usize);
    if (w as u64) * (h as u64) > MAX_PREVIEW_PIXELS {
        return None;
    }
    let mut pos = 26usize;
    let cm_len = be32_at(bytes, pos)? as usize;
    let palette = bytes.get(pos + 4..pos + 4 + cm_len)?;
    pos += 4 + cm_len;
    let ir_len = be32_at(bytes, pos)? as usize;
    pos = pos.checked_add(4 + ir_len)?;
    let lm_len = if hdr.large {
        let v = usize::try_from(be64_at(bytes, pos)?).ok()?;
        pos += 8;
        v
    } else {
        let v = be32_at(bytes, pos)? as usize;
        pos += 4;
        v
    };
    pos = pos.checked_add(lm_len)?;
    let compression = be16_at(bytes, pos)?;
    pos += 2;

    // Keep every `step`-th row and column: at most twice the preview size.
    let step = (w.max(h) / (max_dim as usize * 2)).max(1);
    let (ow, oh) = (w.div_ceil(step), h.div_ceil(step));
    let need = usize::from(needed_channels(hdr.mode, hdr.channels));
    let row_bytes = usize::try_from(hdr.row_bytes()).ok()?;
    if row_bytes as u64 > MAX_PSD_ROW_BYTES {
        return None;
    }
    let rows = usize::from(hdr.channels) * h;
    let mut planes = vec![vec![0u8; ow * oh]; need];
    let mut row = vec![0u8; row_bytes];

    let store = |c: usize, y: usize, row: &[u8], planes: &mut [Vec<u8>]| {
        if c >= need || !y.is_multiple_of(step) {
            return;
        }
        let plane = &mut planes[c];
        let base = (y / step) * ow;
        for (ox, x) in (0..w).step_by(step).enumerate() {
            plane[base + ox] = sample(row, x, hdr.depth);
        }
    };

    match compression {
        0 => {
            for r in 0..need * h {
                let at = pos.checked_add(r.checked_mul(row_bytes)?)?;
                let src = bytes.get(at..at + row_bytes)?;
                store(r / h, r % h, src, &mut planes);
            }
        }
        1 => {
            let entry = if hdr.large { 4 } else { 2 };
            let mut data = pos.checked_add(rows.checked_mul(entry)?)?;
            for r in 0..need * h {
                let n = if hdr.large {
                    be32_at(bytes, pos + r * 4)? as usize
                } else {
                    usize::from(be16_at(bytes, pos + r * 2)?)
                };
                let (c, y) = (r / h, r % h);
                if c < need && y.is_multiple_of(step) {
                    unpackbits(bytes.get(data..data.checked_add(n)?)?, &mut row)?;
                    store(c, y, &row, &mut planes);
                }
                data = data.checked_add(n)?;
            }
        }
        2 | 3 => {
            // Inflate one row at a time: the stream can hold far more than any preview
            // needs (a 32-bit CMYK document is up to 1 GiB), so it is never buffered
            // whole. Only the first `need` channels are read; the rest is left alone.
            let mut z = InflateState::new_boxed(DataFormat::Zlib);
            let mut input = bytes.get(pos..)?;
            for r in 0..need * h {
                let mut filled = 0usize;
                while filled < row_bytes {
                    let res = inflate(&mut z, input, row.get_mut(filled..)?, MZFlush::None);
                    input = input.get(res.bytes_consumed..)?;
                    filled += res.bytes_written;
                    match res.status {
                        Ok(MZStatus::StreamEnd) if filled < row_bytes => return None,
                        Ok(_) if res.bytes_consumed == 0 && res.bytes_written == 0 => {
                            return None;
                        }
                        Ok(_) => {}
                        Err(_) => return None,
                    }
                }
                if compression == 3 {
                    undo_prediction(&mut row, hdr.depth);
                }
                store(r / h, r % h, &row, &mut planes);
            }
        }
        _ => return None,
    }

    let mut rgba = image::RgbaImage::new(ow as u32, oh as u32);
    for (i, px) in rgba.pixels_mut().enumerate() {
        let ch = |c: usize| planes.get(c).map_or(0, |p| p[i]);
        px.0 = match (hdr.mode, need) {
            (3, 3) => [ch(0), ch(1), ch(2), 255],
            (4, 4) => {
                // PSD stores CMYK inverted (255 = no ink).
                let k = u16::from(ch(3));
                let m = |v: u8| ((u16::from(v) * k) / 255) as u8;
                [m(ch(0)), m(ch(1)), m(ch(2)), 255]
            }
            (9, 3) => {
                let [r, g, b] = lab_to_srgb(ch(0), ch(1), ch(2));
                [r, g, b, 255]
            }
            (2, _) => {
                let idx = usize::from(ch(0));
                let p = |k: usize| palette.get(k * 256 + idx).copied().unwrap_or(0);
                [p(0), p(1), p(2), 255]
            }
            _ => [ch(0), ch(0), ch(0), 255],
        };
    }
    let img = DynamicImage::ImageRgba8(rgba);
    let img = if img.width() > max_dim || img.height() > max_dim {
        img.thumbnail(max_dim, max_dim)
    } else {
        img
    };
    encode_png(
        img.to_rgba8(),
        Some(hdr.width),
        Some(hdr.height),
        PreviewSource::Composite,
    )
}

/// Reverses Photoshop's ZIP-with-prediction horizontal delta for one row.
fn undo_prediction(row: &mut [u8], depth: u16) {
    match depth {
        8 => {
            for i in 1..row.len() {
                row[i] = row[i].wrapping_add(row[i - 1]);
            }
        }
        16 => {
            let mut prev = 0u16;
            for c in row.as_chunks_mut::<2>().0 {
                let v = u16::from_be_bytes([c[0], c[1]]).wrapping_add(prev);
                c.copy_from_slice(&v.to_be_bytes());
                prev = v;
            }
        }
        _ => {}
    }
}

/// CIE L*a*b* (PSD 8-bit encoding) to sRGB.
fn lab_to_srgb(l: u8, a: u8, b: u8) -> [u8; 3] {
    let l = f32::from(l) * 100.0 / 255.0;
    let a = f32::from(a) - 128.0;
    let b = f32::from(b) - 128.0;
    let fy = (l + 16.0) / 116.0;
    let fx = fy + a / 500.0;
    let fz = fy - b / 200.0;
    let inv = |t: f32| {
        if t > 6.0 / 29.0 {
            t * t * t
        } else {
            3.0 * (6.0f32 / 29.0).powi(2) * (t - 4.0 / 29.0)
        }
    };
    // D50 white (Photoshop Lab).
    let (x, y, z) = (0.9642 * inv(fx), inv(fy), 0.8249 * inv(fz));
    // XYZ (D50) to linear sRGB (Bradford-adapted).
    let r = 3.1339 * x - 1.6169 * y - 0.4906 * z;
    let g = -0.9788 * x + 1.9161 * y + 0.0335 * z;
    let bl = 0.0719 * x - 0.2290 * y + 1.4052 * z;
    [srgb_encode(r), srgb_encode(g), srgb_encode(bl)]
}

// ------------------------------------------------------------ HEIC/AVIF --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Item {
    id: u32,
    typ: [u8; 4],
}

#[derive(Debug, Clone)]
struct Location {
    id: u32,
    /// Construction method: 0 = file offset, 1 = `idat` offset.
    method: u8,
    /// `(offset, length)` extents.
    extents: Vec<(u64, u64)>,
}

fn read_uint(b: &[u8], at: &mut usize, size: usize) -> Option<u64> {
    let v = match size {
        0 => 0,
        4 => u64::from(be32_at(b, *at)?),
        8 => be64_at(b, *at)?,
        2 => u64::from(be16_at(b, *at)?),
        _ => return None,
    };
    *at += size;
    Some(v)
}

fn parse_iinf(p: &[u8]) -> Vec<Item> {
    let version = p.first().copied().unwrap_or(0);
    let start = if version == 0 { 6 } else { 8 };
    let Some(body) = p.get(start..) else {
        return Vec::new();
    };
    bmff::boxes(body)
        .filter(|b| &b.typ == b"infe")
        .filter_map(|b| {
            let v = *b.payload.first()?;
            match v {
                2 => Some(Item {
                    id: u32::from(be16_at(b.payload, 4)?),
                    typ: b.payload.get(8..12)?.try_into().ok()?,
                }),
                3 => Some(Item {
                    id: be32_at(b.payload, 4)?,
                    typ: b.payload.get(10..14)?.try_into().ok()?,
                }),
                _ => None,
            }
        })
        .take(4096)
        .collect()
}

fn parse_iloc(p: &[u8]) -> Vec<Location> {
    let mut out = Vec::new();
    let Some(&version) = p.first() else {
        return out;
    };
    let (Some(&a), Some(&b)) = (p.get(4), p.get(5)) else {
        return out;
    };
    let (off_size, len_size) = (usize::from(a >> 4), usize::from(a & 15));
    let base_size = usize::from(b >> 4);
    let index_size = if version >= 1 { usize::from(b & 15) } else { 0 };
    let mut at = 6usize;
    let count = if version < 2 {
        read_uint(p, &mut at, 2)
    } else {
        read_uint(p, &mut at, 4)
    };
    let Some(count) = count else {
        return out;
    };
    for _ in 0..count.min(4096) {
        let id = if version < 2 {
            read_uint(p, &mut at, 2)
        } else {
            read_uint(p, &mut at, 4)
        };
        let Some(id) = id else {
            break;
        };
        let mut method = 0u8;
        if version >= 1 {
            let Some(m) = be16_at(p, at) else {
                break;
            };
            method = (m & 15) as u8;
            at += 2;
        }
        at += 2; // data_reference_index
        let Some(base) = read_uint(p, &mut at, base_size) else {
            break;
        };
        let Some(n) = read_uint(p, &mut at, 2) else {
            break;
        };
        let mut extents = Vec::new();
        for _ in 0..n.min(256) {
            if index_size > 0 && read_uint(p, &mut at, index_size).is_none() {
                break;
            }
            let (Some(off), Some(len)) = (
                read_uint(p, &mut at, off_size),
                read_uint(p, &mut at, len_size),
            ) else {
                break;
            };
            extents.push((base.saturating_add(off), len));
        }
        out.push(Location {
            id: id as u32,
            method,
            extents,
        });
    }
    out
}

/// `(reference type, from, to)` triples of an `iref` payload.
fn parse_iref(p: &[u8]) -> Vec<([u8; 4], u32, u32)> {
    let wide = p.first().is_some_and(|&v| v == 1);
    let Some(body) = p.get(4..) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for b in bmff::boxes(body).take(4096) {
        let id = |at: usize| -> Option<u32> {
            if wide {
                be32_at(b.payload, at)
            } else {
                be16_at(b.payload, at).map(u32::from)
            }
        };
        let w = if wide { 4 } else { 2 };
        let (Some(from), Some(n)) = (id(0), be16_at(b.payload, w)) else {
            continue;
        };
        for k in 0..usize::from(n) {
            if let Some(to) = id(w + 2 + k * w) {
                out.push((b.typ, from, to));
            }
        }
    }
    out
}

/// Cumulative byte cap across all HEIF candidate item loads for one file.
const MAX_HEIF_ITEM_BYTES: usize = 64 << 20;

/// The bytes of an item, bounded by the remaining cumulative `budget`.
fn item_bytes(
    file: &[u8],
    idat: Option<&[u8]>,
    loc: &Location,
    budget: &mut usize,
) -> Option<Vec<u8>> {
    let mut total = 0usize;
    for &(off, len) in &loc.extents {
        let src = if loc.method == 1 { idat? } else { file };
        let off = usize::try_from(off).ok()?;
        let len = if len == 0 {
            src.len().checked_sub(off)?
        } else {
            usize::try_from(len).ok()?
        };
        let end = off.checked_add(len)?;
        if end > src.len() {
            return None;
        }
        total = total.checked_add(len)?;
        if total > *budget {
            return None;
        }
    }
    *budget -= total;
    let mut v = Vec::with_capacity(total);
    for &(off, len) in &loc.extents {
        let src = if loc.method == 1 { idat? } else { file };
        let off = off as usize;
        let len = if len == 0 {
            src.len() - off
        } else {
            len as usize
        };
        v.extend_from_slice(&src[off..off + len]);
    }
    Some(v)
}

/// Width and height from a JPEG's first SOF marker, if it is a JPEG.
fn jpeg_dims(j: &[u8]) -> Option<(u32, u32)> {
    if j.get(..3)? != [0xFF, 0xD8, 0xFF] {
        return None;
    }
    let mut pos = 2usize;
    for _ in 0..512 {
        if *j.get(pos)? != 0xFF {
            return None;
        }
        let m = *j.get(pos + 1)?;
        let len = usize::from(be16_at(j, pos + 2)?);
        if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            let h = u32::from(be16_at(j, pos + 5)?);
            let w = u32::from(be16_at(j, pos + 7)?);
            return (w > 0 && h > 0).then_some((w, h));
        }
        if m == 0xDA {
            return None;
        }
        pos += 2 + len;
    }
    None
}

/// The JPEG thumbnail in IFD1 of an EXIF (TIFF) block.
fn exif_thumbnail(tiff: &[u8]) -> Option<Vec<u8>> {
    let le = match tiff.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let u16_at = |at: usize| {
        if le {
            le16_at(tiff, at)
        } else {
            be16_at(tiff, at)
        }
    };
    let u32_at = |at: usize| {
        if le {
            le32_at(tiff, at)
        } else {
            be32_at(tiff, at)
        }
    };
    let ifd0 = u32_at(4)? as usize;
    let n0 = usize::from(u16_at(ifd0)?);
    let ifd1 = u32_at(ifd0 + 2 + n0 * 12)? as usize;
    if ifd1 == 0 {
        return None;
    }
    let n1 = usize::from(u16_at(ifd1)?);
    let (mut off, mut len) = (None, None);
    for i in 0..n1.min(256) {
        let e = ifd1 + 2 + i * 12;
        match u16_at(e)? {
            0x0201 => off = u32_at(e + 8),
            0x0202 => len = u32_at(e + 8),
            _ => {}
        }
    }
    let (off, len) = (off? as usize, len? as usize);
    let j = tiff.get(off..off.checked_add(len)?)?;
    jpeg_dims(j).map(|_| j.to_vec())
}

fn heif_thumbnail(bytes: &[u8]) -> Option<DecodedPreview> {
    let meta = bmff::boxes(bytes)
        .find(|b| &b.typ == b"meta")?
        .payload
        .get(4..)?;
    let items = bmff::child(meta, b"iinf")
        .map(parse_iinf)
        .unwrap_or_default();
    let locs = bmff::child(meta, b"iloc")
        .map(parse_iloc)
        .unwrap_or_default();
    let refs = bmff::child(meta, b"iref")
        .map(parse_iref)
        .unwrap_or_default();
    let idat = bmff::child(meta, b"idat");
    let primary = bmff::child(meta, b"pitm").and_then(|p| match p.first() {
        Some(0) => be16_at(p, 4).map(u32::from),
        _ => be32_at(p, 4),
    });
    let (sw, sh) = bmff::child(meta, b"iprp")
        .and_then(|p| bmff::child(p, b"ipco"))
        .and_then(|c| bmff::child(c, b"ispe"))
        .and_then(|s| Some((be32_at(s, 4)?, be32_at(s, 8)?)))
        .map_or((None, None), |(w, h)| (Some(w), Some(h)));
    type SeenLocKey<'a> = (bool, u8, &'a [(u64, u64)]);
    let mut loc_map: HashMap<u32, &Location> = HashMap::with_capacity(locs.len());
    for l in &locs {
        loc_map.entry(l.id).or_insert(l);
    }
    let mut budget = MAX_HEIF_ITEM_BYTES;
    let mut seen_locs: HashSet<SeenLocKey<'_>> = HashSet::new();
    let mut load = |id: u32, is_exif: bool, budget: &mut usize| -> Option<Vec<u8>> {
        let loc = *loc_map.get(&id)?;
        if !seen_locs.insert((is_exif, loc.method, &loc.extents)) {
            return None;
        }
        item_bytes(bytes, idat, loc, budget)
    };

    // JPEG-coded items, thumbnails of the primary item first.
    let mut jpegs: Vec<u32> = items
        .iter()
        .filter(|i| &i.typ == b"jpeg")
        .map(|i| i.id)
        .collect();
    jpegs.sort_by_key(|id| {
        !refs
            .iter()
            .any(|(t, from, to)| t == b"thmb" && from == id && Some(*to) == primary)
    });
    let mut best: Option<(Vec<u8>, (u32, u32))> = None;
    for id in jpegs {
        if budget == 0 {
            break;
        }
        if let Some(j) = load(id, false, &mut budget)
            && let Some(d) = jpeg_dims(&j)
            && best.as_ref().is_none_or(|(_, b)| {
                u64::from(d.0) * u64::from(d.1) > u64::from(b.0) * u64::from(b.1)
            })
        {
            best = Some((j, d));
        }
    }
    // Otherwise the EXIF thumbnail.
    if best.is_none() {
        for item in items.iter().filter(|i| &i.typ == b"Exif") {
            if budget == 0 {
                break;
            }
            let Some(exif) = load(item.id, true, &mut budget) else {
                continue;
            };
            let Some(tiff) = be32_at(&exif, 0)
                .and_then(|s| 4usize.checked_add(s as usize))
                .and_then(|o| exif.get(o..))
            else {
                continue;
            };
            if let Some(j) = exif_thumbnail(tiff)
                && let Some(d) = jpeg_dims(&j)
            {
                best = Some((j, d));
                break;
            }
        }
    }
    let (bytes, (width, height)) = best?;
    Some(DecodedPreview {
        mime: "image/jpeg",
        bytes,
        width,
        height,
        source_width: sw,
        source_height: sh,
        source: PreviewSource::EmbeddedThumbnail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bmff::build::{bx, full};

    fn decode_png(p: &DecodedPreview) -> image::RgbaImage {
        assert_eq!(p.mime, "image/png");
        image::load_from_memory_with_format(&p.bytes, ImageFormat::Png)
            .unwrap()
            .to_rgba8()
    }

    fn gradient(w: u32, h: u32) -> image::RgbImage {
        image::RgbImage::from_fn(w, h, |x, y| image::Rgb([(x * 4) as u8, (y * 4) as u8, 128]))
    }

    fn encode(img: &DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut v = Cursor::new(Vec::new());
        img.write_to(&mut v, format).unwrap();
        v.into_inner()
    }

    #[test]
    fn tiff_and_bmp_become_png() {
        let img = DynamicImage::ImageRgb8(gradient(60, 40));
        for (ext, fmt) in [("TIF", ImageFormat::Tiff), ("bmp", ImageFormat::Bmp)] {
            let p = transcode_preview_to_png(ext, &encode(&img, fmt), 512).unwrap();
            assert_eq!((p.width, p.height), (60, 40));
            assert_eq!((p.source_width, p.source_height), (Some(60), Some(40)));
            assert_eq!(p.source, PreviewSource::Decoded);
            let back = decode_png(&p);
            assert_eq!(back.get_pixel(10, 5).0, [40, 20, 128, 255]);
        }
    }

    #[test]
    fn previews_are_downscaled() {
        let img = DynamicImage::ImageRgb8(gradient(60, 40));
        let p = transcode_preview_to_png("tiff", &encode(&img, ImageFormat::Tiff), 30).unwrap();
        assert_eq!((p.width, p.height), (30, 20));
        assert_eq!(decode_png(&p).dimensions(), (30, 20));
    }

    #[test]
    fn hdr_and_exr_are_tone_mapped_to_srgb() {
        let f = image::Rgb32FImage::from_fn(8, 4, |x, _| image::Rgb([x as f32 / 7.0, 0.18, 4.0]));
        let img = DynamicImage::ImageRgb32F(f);
        for (ext, fmt) in [("hdr", ImageFormat::Hdr), ("exr", ImageFormat::OpenExr)] {
            let p = transcode_preview_to_png(ext, &encode(&img, fmt), 64).unwrap();
            let px = decode_png(&p).get_pixel(0, 0).0;
            // 0.18 linear is about 118 in sRGB (RGBE's shared exponent
            // quantizes it next to the bright blue); 4.0 clips to white.
            let lo = if ext == "hdr" { 105 } else { 115 };
            assert!((lo..=121).contains(&px[1]), "{ext}: {px:?}");
            assert_eq!(px[2], 255, "{ext}");
        }
    }

    #[test]
    fn webp_lossless_round_trips() {
        let img = DynamicImage::ImageRgba8(DynamicImage::ImageRgb8(gradient(16, 16)).to_rgba8());
        let p = transcode_preview_to_png("webp", &encode(&img, ImageFormat::WebP), 64).unwrap();
        assert_eq!(decode_png(&p).get_pixel(3, 2).0, [12, 8, 128, 255]);
    }

    /// A PSD with the given mode, depth and compression whose merged image
    /// channels are `f(c, x, y)`.
    fn psd(
        mode: u16,
        depth: u16,
        channels: u16,
        compression: u16,
        large: bool,
        f: impl Fn(u16, u32, u32) -> u8,
    ) -> Vec<u8> {
        let (w, h) = (20u32, 10u32);
        let mut v = b"8BPS".to_vec();
        v.extend_from_slice(&(if large { 2u16 } else { 1 }).to_be_bytes());
        v.extend_from_slice(&[0; 6]);
        v.extend_from_slice(&channels.to_be_bytes());
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&depth.to_be_bytes());
        v.extend_from_slice(&mode.to_be_bytes());
        if mode == 2 {
            v.extend_from_slice(&768u32.to_be_bytes());
            for c in 0..3u32 {
                v.extend((0..256u32).map(|i| (i + c * 10) as u8));
            }
        } else {
            v.extend_from_slice(&0u32.to_be_bytes());
        }
        v.extend_from_slice(&0u32.to_be_bytes());
        if large {
            v.extend_from_slice(&0u64.to_be_bytes());
        } else {
            v.extend_from_slice(&0u32.to_be_bytes());
        }
        let mut rows = Vec::new();
        for c in 0..channels {
            for y in 0..h {
                let row: Vec<u8> = if depth == 16 {
                    (0..w).flat_map(|x| [f(c, x, y), 0x7F]).collect()
                } else {
                    (0..w).map(|x| f(c, x, y)).collect()
                };
                rows.push(row);
            }
        }
        v.extend_from_slice(&compression.to_be_bytes());
        match compression {
            0 => rows.iter().for_each(|r| v.extend_from_slice(r)),
            1 => {
                let packed: Vec<Vec<u8>> = rows
                    .iter()
                    .map(|r| {
                        let mut p = Vec::new();
                        for ch in r.chunks(128) {
                            p.push((ch.len() - 1) as u8);
                            p.extend_from_slice(ch);
                        }
                        p
                    })
                    .collect();
                for p in &packed {
                    if large {
                        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
                    } else {
                        v.extend_from_slice(&(p.len() as u16).to_be_bytes());
                    }
                }
                packed.iter().for_each(|p| v.extend_from_slice(p));
            }
            _ => {
                let mut raw = Vec::new();
                for r in &rows {
                    let mut r = r.clone();
                    if compression == 3 {
                        for i in (1..r.len()).rev() {
                            r[i] = r[i].wrapping_sub(r[i - 1]);
                        }
                    }
                    raw.extend(r);
                }
                v.extend(miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6));
            }
        }
        v
    }

    /// C-M3: ZIP-compressed composites are inflated one row at a time (never into one
    /// buffer the size of the whole document), across many inflate calls.
    #[test]
    fn psd_zip_composite_is_streamed_row_by_row() {
        let (w, h) = (1500u32, 1200u32);
        let mut v = psd(3, 8, 3, 0, false, |_, _, _| 0);
        // Patch the dimensions, drop the raw rows and append a ZIP stream instead.
        v[14..18].copy_from_slice(&h.to_be_bytes());
        v[18..22].copy_from_slice(&w.to_be_bytes());
        let header_end = 26 + 4 + 4 + 4;
        v.truncate(header_end);
        v.extend_from_slice(&2u16.to_be_bytes());
        let raw: Vec<u8> = (0..3 * w * h).map(|i| ((i % w) / 6) as u8).collect();
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 1);
        let mut full = v.clone();
        full.extend_from_slice(&z);
        let p = decode_png(&transcode_preview_to_png("psd", &full, 64).unwrap());
        assert!(p.width() <= 128 && p.height() <= 128);
        // A truncated stream fails cleanly.
        let mut cut = v;
        cut.extend_from_slice(&z[..z.len() / 2]);
        assert!(transcode_preview_to_png("psd", &cut, 64).is_none());
    }

    /// C-L6: extent lengths that would overflow the running total are refused, not a
    /// panic.
    #[test]
    fn item_bytes_rejects_overflowing_extents() {
        let file = [0u8; 32];
        let loc = Location {
            id: 1,
            method: 0,
            extents: vec![(0, 16), (0, u64::MAX)],
        };
        let mut budget = MAX_HEIF_ITEM_BYTES;
        assert!(item_bytes(&file, None, &loc, &mut budget).is_none());
        assert_eq!(budget, MAX_HEIF_ITEM_BYTES);
        let ok = Location {
            id: 1,
            method: 0,
            extents: vec![(0, 16), (16, 0)],
        };
        assert_eq!(
            item_bytes(&file, None, &ok, &mut budget).map(|v| v.len()),
            Some(32)
        );
        assert_eq!(budget, MAX_HEIF_ITEM_BYTES - 32);
    }

    #[test]
    fn psd_composites_in_every_compression() {
        let f = |c: u16, x: u32, y: u32| (x * 10 + y + u32::from(c) * 50) as u8;
        for (compression, large) in [(0, false), (1, false), (1, true), (2, false), (3, false)] {
            let data = psd(3, 8, 3, compression, large, f);
            let p = transcode_preview_to_png("psd", &data, 64)
                .unwrap_or_else(|| panic!("compression {compression}"));
            assert_eq!((p.width, p.height), (20, 10));
            assert_eq!(p.source, PreviewSource::Composite);
            let img = decode_png(&p);
            assert_eq!(img.get_pixel(3, 4).0, [34, 84, 134, 255], "{compression}");
        }
        // The carver's PSD detector accepts the same documents.
        let data = psd(3, 8, 3, 1, false, f);
        assert!(crate::signatures::psd::parse_header(&data).is_some());
    }

    #[test]
    fn psd_color_modes() {
        let gray = psd(1, 16, 1, 0, false, |_, x, _| (x * 12) as u8);
        let p = decode_png(&transcode_preview_to_png("psd", &gray, 64).unwrap());
        assert_eq!(p.get_pixel(2, 0).0, [24, 24, 24, 255]);

        let cmyk = psd(4, 8, 4, 1, false, |c, _, _| if c == 3 { 255 } else { 128 });
        let p = decode_png(&transcode_preview_to_png("psd", &cmyk, 64).unwrap());
        assert_eq!(p.get_pixel(0, 0).0, [128, 128, 128, 255]);

        let indexed = psd(2, 8, 1, 0, false, |_, x, _| x as u8);
        let p = decode_png(&transcode_preview_to_png("psd", &indexed, 64).unwrap());
        assert_eq!(p.get_pixel(5, 0).0, [5, 15, 25, 255]);

        let lab = psd(9, 8, 3, 0, false, |c, _, _| if c == 0 { 255 } else { 128 });
        let px = decode_png(&transcode_preview_to_png("psd", &lab, 64).unwrap())
            .get_pixel(0, 0)
            .0;
        assert!(px[..3].iter().all(|&v| v >= 250), "{px:?}");
    }

    #[test]
    fn large_psd_is_subsampled_while_decoding() {
        let data = psd(3, 8, 3, 1, false, |c, x, _| (x * 10) as u8 + c as u8);
        let p = transcode_preview_to_png("psd", &data, 5).unwrap();
        assert_eq!((p.width, p.height), (5, 3));
        assert_eq!((p.source_width, p.source_height), (Some(20), Some(10)));
    }

    fn tiny_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 8];
        j.extend_from_slice(&h.to_be_bytes());
        j.extend_from_slice(&w.to_be_bytes());
        j.extend_from_slice(&[1, 1, 0x11, 0]);
        j.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x12, 0x34, 0xFF, 0xD9]);
        j
    }

    fn heif(
        items: &[(u32, &[u8; 4], Vec<u8>)],
        thmb: Option<(u32, u32)>,
        in_idat: bool,
    ) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"heic\0\0\0\0mif1heic");
        let mut infe = Vec::new();
        for (id, typ, _) in items {
            let mut p = (*id as u16).to_be_bytes().to_vec();
            p.extend_from_slice(&[0, 0]);
            p.extend_from_slice(*typ);
            p.push(0);
            infe.extend(full(b"infe", 2 << 24, &p));
        }
        let mut iinf_body = (items.len() as u16).to_be_bytes().to_vec();
        iinf_body.extend(infe);
        let iinf = full(b"iinf", 0, &iinf_body);
        let pitm = full(b"pitm", 0, &1u16.to_be_bytes());
        let iref = thmb
            .map(|(from, to)| {
                let mut r = (from as u16).to_be_bytes().to_vec();
                r.extend_from_slice(&1u16.to_be_bytes());
                r.extend_from_slice(&(to as u16).to_be_bytes());
                full(b"iref", 0, &bx(b"thmb", &r))
            })
            .unwrap_or_default();
        let ispe = full(b"ispe", 0, &[0, 0, 0x0F, 0xC0, 0, 0, 0x0B, 0xD0]);
        let iprp = bx(b"iprp", &bx(b"ipco", &ispe));
        let idat_data: Vec<u8> = items.iter().flat_map(|(_, _, d)| d.clone()).collect();
        let idat = if in_idat {
            bx(b"idat", &idat_data)
        } else {
            Vec::new()
        };
        // iloc v1: offset/length 4 bytes, base 0, index 0.
        let iloc_len = 4 + 2 + 2 + items.len() * (2 + 2 + 2 + 2 + 8) + 8;
        let meta_fixed = 4
            + bx(b"hdlr", &[0; 21]).len()
            + pitm.len()
            + iinf.len()
            + iref.len()
            + iprp.len()
            + iloc_len
            + idat.len();
        let mdat_payload = ftyp.len() + meta_fixed + 8 + 8;
        let mut iloc = vec![0x44, 0x00];
        iloc.extend_from_slice(&(items.len() as u16).to_be_bytes());
        let mut off = 0usize;
        for (id, _, d) in items {
            iloc.extend_from_slice(&(*id as u16).to_be_bytes());
            iloc.extend_from_slice(&(if in_idat { 1u16 } else { 0 }).to_be_bytes());
            iloc.extend_from_slice(&0u16.to_be_bytes());
            iloc.extend_from_slice(&1u16.to_be_bytes());
            let base = if in_idat { 0 } else { mdat_payload };
            iloc.extend_from_slice(&((base + off) as u32).to_be_bytes());
            iloc.extend_from_slice(&(d.len() as u32).to_be_bytes());
            off += d.len();
        }
        let iloc = full(b"iloc", 1 << 24, &iloc);
        assert_eq!(iloc.len(), iloc_len);
        let mut meta = vec![0; 4];
        meta.extend(bx(b"hdlr", &[0; 21]));
        meta.extend(pitm);
        meta.extend(iinf);
        meta.extend(iref);
        meta.extend(iprp);
        meta.extend(iloc);
        meta.extend(idat);
        let mut v = ftyp;
        v.extend(bx(b"meta", &meta));
        assert_eq!(v.len() + 8, mdat_payload);
        let mdat = if in_idat { Vec::new() } else { idat_data };
        v.extend(bx(b"mdat", &mdat));
        v
    }

    #[test]
    fn heic_jpeg_thumbnail_item() {
        let thumb = tiny_jpeg(320, 240);
        for in_idat in [false, true] {
            let file = heif(
                &[(1, b"hvc1", vec![0xAA; 40]), (2, b"jpeg", thumb.clone())],
                Some((2, 1)),
                in_idat,
            );
            let p = transcode_preview_to_png("HEIC", &file, 512).unwrap();
            assert_eq!(p.mime, "image/jpeg");
            assert_eq!(p.bytes, thumb);
            assert_eq!((p.width, p.height), (320, 240));
            assert_eq!((p.source_width, p.source_height), (Some(4032), Some(3024)));
            assert_eq!(p.source, PreviewSource::EmbeddedThumbnail);
        }
    }

    #[test]
    fn heic_exif_thumbnail() {
        let thumb = tiny_jpeg(160, 120);
        // EXIF item: 4-byte offset to the TIFF header, then a TIFF whose
        // IFD1 points at the thumbnail.
        let mut tiff = b"MM\0*\0\0\0\x08".to_vec();
        tiff.extend_from_slice(&0u16.to_be_bytes()); // IFD0: no entries
        tiff.extend_from_slice(&14u32.to_be_bytes()); // next IFD at 14
        tiff.extend_from_slice(&2u16.to_be_bytes());
        let thumb_at = 14 + 2 + 24 + 4;
        for (tag, val) in [(0x0201u16, thumb_at as u32), (0x0202, thumb.len() as u32)] {
            tiff.extend_from_slice(&tag.to_be_bytes());
            tiff.extend_from_slice(&4u16.to_be_bytes());
            tiff.extend_from_slice(&1u32.to_be_bytes());
            tiff.extend_from_slice(&val.to_be_bytes());
        }
        tiff.extend_from_slice(&0u32.to_be_bytes());
        tiff.extend_from_slice(&thumb);
        let mut exif = 6u32.to_be_bytes().to_vec();
        exif.extend_from_slice(b"Exif\0\0");
        exif.extend(tiff);
        let file = heif(
            &[(1, b"av01", vec![0x55; 30]), (2, b"Exif", exif)],
            None,
            false,
        );
        let p = transcode_preview_to_png("avif", &file, 512).unwrap();
        assert_eq!(p.bytes, thumb);
        assert_eq!((p.width, p.height), (160, 120));
    }

    #[test]
    fn unsupported_and_damaged_inputs_return_none() {
        assert!(transcode_preview_to_png("jpg", &tiny_jpeg(1, 1), 64).is_none());
        assert!(transcode_preview_to_png("tiff", b"II*\0garbage", 64).is_none());
        assert!(transcode_preview_to_png("heic", b"\0\0\0\x08ftyp", 64).is_none());
        let f = |c: u16, x: u32, y: u32| (x + y + u32::from(c)) as u8;
        let data = psd(3, 8, 3, 1, false, f);
        for cut in (0..data.len()).step_by(7) {
            let _ = transcode_preview_to_png("psd", &data[..cut], 64);
        }
        let mut state = 0x1234_5678u64;
        for _ in 0..200 {
            let mut d = data.clone();
            for _ in 0..5 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let i = (state % d.len() as u64) as usize;
                d[i] = (state >> 24) as u8;
            }
            let _ = transcode_preview_to_png("psd", &d, 64);
            let _ = transcode_preview_to_png("heic", &d, 64);
        }
        // Over the pixel limit.
        let mut huge = psd(3, 8, 3, 0, true, f);
        huge[14..18].copy_from_slice(&200_000u32.to_be_bytes());
        huge[18..22].copy_from_slice(&200_000u32.to_be_bytes());
        assert!(transcode_preview_to_png("psb", &huge, 64).is_none());
    }

    type CustomHeifItem = (u32, [u8; 4], Vec<(usize, usize)>);

    /// Builds a HEIF with custom `iloc` extents per `jpeg` item pointing into `mdat`.
    fn heif_with_custom_extents(mdat_payload_bytes: &[u8], items: &[CustomHeifItem]) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"heic\0\0\0\0mif1heic");
        let pitm = full(b"pitm", 0, &1u16.to_be_bytes());
        let mut iinf_body = (items.len() as u16).to_be_bytes().to_vec();
        for (id, typ, _) in items {
            let mut infe = (*id as u16).to_be_bytes().to_vec();
            infe.extend_from_slice(&0u16.to_be_bytes());
            infe.extend_from_slice(typ);
            infe.push(0);
            iinf_body.extend(full(b"infe", 2 << 24, &infe));
        }
        let iinf = full(b"iinf", 0, &iinf_body);
        let ispe = full(b"ispe", 0, &[0, 0, 0x01, 0x00, 0, 0, 0x01, 0x00]);
        let iprp = bx(b"iprp", &bx(b"ipco", &ispe));
        let iloc_entries_len: usize = items
            .iter()
            .map(|(_, _, exts)| 2 + 2 + 2 + 2 + exts.len() * 8)
            .sum();
        let iloc_len = 8 + 4 + 2 + 2 + iloc_entries_len;
        let meta_fixed =
            4 + bx(b"hdlr", &[0; 21]).len() + pitm.len() + iinf.len() + iprp.len() + iloc_len;
        let mdat_off = ftyp.len() + 8 + meta_fixed + 8;
        let mut iloc = vec![0x44, 0x00];
        iloc.extend_from_slice(&(items.len() as u16).to_be_bytes());
        for (id, _, exts) in items {
            iloc.extend_from_slice(&(*id as u16).to_be_bytes());
            iloc.extend_from_slice(&0u16.to_be_bytes()); // method = file
            iloc.extend_from_slice(&0u16.to_be_bytes()); // data_reference_index
            iloc.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            for &(rel_off, len) in exts {
                iloc.extend_from_slice(&((mdat_off + rel_off) as u32).to_be_bytes());
                iloc.extend_from_slice(&(len as u32).to_be_bytes());
            }
        }
        let iloc = full(b"iloc", 1 << 24, &iloc);
        assert_eq!(iloc.len(), iloc_len);
        let mut meta = vec![0; 4];
        meta.extend(bx(b"hdlr", &[0; 21]));
        meta.extend(pitm);
        meta.extend(iinf);
        meta.extend(iprp);
        meta.extend(iloc);
        let mut v = ftyp;
        v.extend(bx(b"meta", &meta));
        assert_eq!(v.len() + 8, mdat_off);
        v.extend(bx(b"mdat", mdat_payload_bytes));
        v
    }

    #[test]
    fn heif_duplicate_and_overlapping_large_iloc_items_stay_bounded() {
        let thumb = tiny_jpeg(160, 120);
        let junk_len = 256 * 1024;
        let mut mdat = vec![0x5Au8; junk_len + 1024];
        let thumb_off = mdat.len();
        mdat.extend_from_slice(&thumb);

        // 1000 jpeg items pointing to the exact same 256 KiB extent (256 MiB if not
        // deduplicated), followed by a real thumbnail: deduplication skips repeats so
        // the real thumbnail still loads well within the 64 MiB budget.
        let mut dup_items: Vec<CustomHeifItem> = vec![(1, *b"hvc1", vec![(0, 16)])];
        for id in 2..=1001 {
            dup_items.push((id, *b"jpeg", vec![(0, junk_len)]));
        }
        dup_items.push((1002, *b"jpeg", vec![(thumb_off, thumb.len())]));
        let dup_file = heif_with_custom_extents(&mdat, &dup_items);
        let t = std::time::Instant::now();
        let p = transcode_preview_to_png("heic", &dup_file, 512).unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(p.bytes, thumb);
        assert_eq!((p.width, p.height), (160, 120));

        // 400 distinct overlapping 256 KiB items (~100 MiB total > 64 MiB budget),
        // followed by a valid thumbnail after the budget is exhausted: must stop
        // within the cumulative 64 MiB budget instead of copying unbounded bytes.
        let mut overlap_items: Vec<CustomHeifItem> = vec![(1, *b"hvc1", vec![(0, 16)])];
        for i in 0..400u32 {
            overlap_items.push((2 + i, *b"jpeg", vec![(i as usize, junk_len)]));
        }
        overlap_items.push((500, *b"jpeg", vec![(thumb_off, thumb.len())]));
        let overlap_file = heif_with_custom_extents(&mdat, &overlap_items);
        let t = std::time::Instant::now();
        assert!(transcode_preview_to_png("heic", &overlap_file, 512).is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }
}
