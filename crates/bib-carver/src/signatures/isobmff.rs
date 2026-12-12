//! ISO base media file format (MP4, MOV, M4V, M4A, 3GP, HEIC/HEIF, AVIF,
//! CR3) and QuickTime files that begin with `wide`/`mdat`/`moov`.
//!
//! The walker steps over top-level boxes (32-bit sizes and 64-bit
//! `largesize`) until the next header is not a plausible top-level box, a
//! second `ftyp`/`moov` begins (the next file), or the data runs out.

use super::{Detection, Detector, Format, Lead, be32};
use crate::bmff;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Isobmff;

const TOP_LEVEL: &[&[u8; 4]] = &[
    b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"meta", b"pdin", b"moof",
    b"mfra", b"styp", b"sidx", b"ssix", b"prft", b"emsg", b"pnot", b"udta", b"junk", b"PICT",
    b"jumb", b"idat",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Brand {
    Heic,
    Heif,
    Avif,
    Cr3,
    M4a,
    M4v,
    Mov,
    ThreeGp,
    Mp4,
    Unknown,
}

impl Brand {
    fn of(b: &[u8]) -> Brand {
        match b {
            b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" => Brand::Heic,
            b"mif1" | b"msf1" | b"mif2" | b"mif3" | b"avci" | b"avcs" => Brand::Heif,
            b"avif" | b"avis" | b"avio" => Brand::Avif,
            b"crx " => Brand::Cr3,
            b"M4A " | b"M4B " | b"M4P " => Brand::M4a,
            b"M4V " | b"M4VH" | b"M4VP" => Brand::M4v,
            b"qt  " => Brand::Mov,
            b"3gp4" | b"3gp5" | b"3gp6" | b"3gp7" | b"3gs7" | b"3gg6" | b"3g2a" | b"3g2b"
            | b"3g2c" => Brand::ThreeGp,
            b"isom" | b"iso2" | b"iso3" | b"iso4" | b"iso5" | b"iso6" | b"iso7" | b"iso8"
            | b"iso9" | b"mp41" | b"mp42" | b"mp71" | b"avc1" | b"dash" | b"MSNV" | b"NDAS"
            | b"F4V " | b"F4P " | b"mmp4" | b"XAVC" | b"cmfc" => Brand::Mp4,
            _ => Brand::Unknown,
        }
    }

    fn is_generic(self) -> bool {
        matches!(self, Brand::Heif | Brand::Mp4 | Brand::Unknown)
    }

    fn is_image(self) -> bool {
        matches!(self, Brand::Heic | Brand::Heif | Brand::Avif)
    }

    fn format(self) -> Format {
        match self {
            Brand::Heic => Format::new(FileCategory::Photo, "heic", "image/heic"),
            Brand::Heif => Format::new(FileCategory::Photo, "heif", "image/heif"),
            Brand::Avif => Format::new(FileCategory::Photo, "avif", "image/avif"),
            Brand::Cr3 => Format::new(FileCategory::Photo, "cr3", "image/x-canon-cr3"),
            Brand::M4a => Format::new(FileCategory::Audio, "m4a", "audio/mp4"),
            Brand::M4v => Format::new(FileCategory::Video, "m4v", "video/x-m4v"),
            Brand::Mov => Format::new(FileCategory::Video, "mov", "video/quicktime"),
            Brand::ThreeGp => Format::new(FileCategory::Video, "3gp", "video/3gpp"),
            Brand::Mp4 | Brand::Unknown => Format::new(FileCategory::Video, "mp4", "video/mp4"),
        }
    }
}

/// Chooses the most specific brand from the major and compatible brands.
fn pick_brand(major: &[u8], compatible: &[[u8; 4]]) -> Brand {
    let m = Brand::of(major);
    if !m.is_generic() {
        return m;
    }
    let compat: Vec<Brand> = compatible.iter().map(|c| Brand::of(c)).collect();
    for preferred in [
        Brand::Avif,
        Brand::Heic,
        Brand::Cr3,
        Brand::M4a,
        Brand::M4v,
        Brand::Mov,
        Brand::ThreeGp,
    ] {
        if compat.contains(&preferred) {
            return preferred;
        }
    }
    if m == Brand::Unknown {
        if compat.contains(&Brand::Heif) {
            return Brand::Heif;
        }
        if compat.contains(&Brand::Mp4) {
            return Brand::Mp4;
        }
    }
    m
}

fn is_brand_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b' ' || b == b'_' || b == b'-' || b == b'.'
}

impl Detector for Isobmff {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Isobmff
    }

    fn lead(&self) -> Lead<'_> {
        // First letter of ftyp/free/wide/mdat/moov/skip/pnot.
        Lead::At {
            offset: 4,
            bytes: b"fwmsp",
        }
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[
            FileCategory::Photo,
            FileCategory::Video,
            FileCategory::Audio,
        ]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 16
            && matches!(
                &head[4..8],
                b"ftyp" | b"wide" | b"mdat" | b"moov" | b"free" | b"skip" | b"pnot"
            )
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 {
            return None;
        }
        let size = be32(&head[..4]);
        match &head[4..8] {
            b"ftyp" => {
                if !(16..=4096).contains(&size) || !size.is_multiple_of(4) {
                    return None;
                }
                let major = &head[8..12];
                if !major.iter().all(|&b| is_brand_char(b)) {
                    return None;
                }
                let body = src.bytes(16, size as usize - 16)?;
                let compatible: Vec<[u8; 4]> = body.as_chunks::<4>().0.to_vec();
                if !compatible
                    .iter()
                    .flatten()
                    .all(|&b| is_brand_char(b) || b == 0)
                {
                    return None;
                }
                let brand = pick_brand(major, &compatible);
                walk(src, brand, true)
            }
            b"wide" | b"mdat" | b"moov" | b"free" | b"skip" | b"pnot" => {
                if size != 1 && size < 8 {
                    return None;
                }
                walk(src, Brand::Mov, false)
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct Walk {
    end: u64,
    boxes: u32,
    moov: Option<(u64, u64)>,
    seen_moov: bool,
    seen_mdat: bool,
    seen_meta: bool,
    seen_moof: bool,
    truncated: bool,
    open_ended: bool,
    /// The last `mdat` larger than [`MDAT_TRUST_LIMIT`]: `(payload, end)`.
    big_mdat: Option<(u64, u64)>,
    /// Another top-level box was parsed after `big_mdat`.
    box_after_big_mdat: bool,
}

/// An `mdat` at least this large is only trusted (and the scanner allowed to
/// skip past it) when the structure confirms its size: a valid top-level box
/// follows it, or the movie's sample table reaches its end. A crafted header
/// can otherwise declare a 64-bit size that hides hundreds of gigabytes of
/// the disk from the scan.
const MDAT_TRUST_LIMIT: u64 = 64 << 20;
/// How far short of an unconfirmed big `mdat`'s end the sample data may stop.
const MDAT_END_SLACK: u64 = 1 << 20;

fn walk_boxes(src: &mut Src<'_>, has_ftyp: bool) -> Option<Walk> {
    let limit = src.limit();
    let mut w = Walk::default();
    let mut pos = 0u64;
    while pos < limit {
        if src.cancelled() {
            return None;
        }
        let mut hdr = [0u8; 16];
        let n = src.read(pos, &mut hdr);
        if n < 8 {
            break;
        }
        let typ: &[u8; 4] = hdr[4..8].try_into().ok()?;
        if !TOP_LEVEL.contains(&typ) {
            break;
        }
        if pos > 0 && (typ == b"ftyp" || (typ == b"moov" && w.seen_moov)) {
            break;
        }
        if !has_ftyp && typ == b"wide" && w.seen_moov {
            break;
        }
        let size32 = be32(&hdr[..4]);
        let (size, header) = match size32 {
            0 => {
                // Box extends to the end of the file: the length is unknown.
                w.open_ended = true;
                mark(&mut w, typ, pos, limit, 8);
                pos = limit;
                break;
            }
            1 => {
                if n < 16 {
                    w.truncated = true;
                    break;
                }
                let large = u64::from_be_bytes(hdr[8..16].try_into().ok()?);
                if large < 16 {
                    break;
                }
                (large, 16)
            }
            s if s < 8 => break,
            s => (u64::from(s), 8),
        };
        let Some(end) = pos.checked_add(size) else {
            break;
        };
        if end > limit {
            w.truncated = true;
            mark(&mut w, typ, pos, limit, header);
            break;
        }
        if w.big_mdat.is_some() {
            w.box_after_big_mdat = true;
        }
        mark(&mut w, typ, pos, end, header);
        if typ == b"mdat" && end - pos > MDAT_TRUST_LIMIT {
            w.big_mdat = Some((pos + header, end));
            w.box_after_big_mdat = false;
        }
        w.boxes += 1;
        pos = end;
    }
    w.end = pos;
    Some(w)
}

fn mark(w: &mut Walk, typ: &[u8; 4], pos: u64, end: u64, header: u64) {
    match typ {
        b"moov" => {
            w.seen_moov = true;
            w.moov = Some((pos + header, end));
        }
        b"mdat" => w.seen_mdat = true,
        b"meta" => w.seen_meta = true,
        b"moof" => w.seen_moof = true,
        _ => {}
    }
}

fn walk(src: &mut Src<'_>, brand: Brand, has_ftyp: bool) -> Option<Detection> {
    let w = walk_boxes(src, has_ftyp)?;
    // Still images need `meta`; image sequences (`msf1`, `hevc`, `avis`)
    // may carry only a `moov` track.
    let complete = if brand.is_image() {
        w.seen_meta || w.seen_moov
    } else {
        w.seen_moov || w.seen_moof
    };
    if !has_ftyp && !w.seen_moov {
        return None;
    }
    if has_ftyp && w.boxes == 0 && !w.truncated && !w.open_ended {
        return None;
    }

    let mut brand = brand;
    if matches!(brand, Brand::Mp4 | Brand::Unknown)
        && let Some((start, end)) = w.moov
        && end - start <= 16 << 20
    {
        let (video, sound) = handler_types(src, start, end);
        if !video && sound {
            brand = Brand::M4a;
        }
    }
    let format = brand.format();

    if w.truncated || w.open_ended {
        return format.partial(src.limit());
    }
    if !complete {
        return if w.seen_mdat || w.seen_meta {
            format.partial(w.end)
        } else {
            None
        };
    }
    if let Some((payload, end)) = w.big_mdat
        && !w.box_after_big_mdat
        && !sample_data_reaches(src, w.moov, payload, end)
    {
        // Plausible, but its size is unconfirmed: report it without letting
        // the scanner skip what may be unrelated data.
        return format.partial(w.end);
    }
    let conf = if brand == Brand::Unknown {
        Confidence::Medium
    } else {
        Confidence::High
    };
    format.validated(w.end, conf)
}

/// Whether the movie's sample table (in the `moov` payload `[start, end)`)
/// references data that ends within [`MDAT_END_SLACK`] of the end of the
/// `mdat` whose payload spans `[payload, mdat_end)`.
fn sample_data_reaches(
    src: &mut Src<'_>,
    moov: Option<(u64, u64)>,
    payload: u64,
    mdat_end: u64,
) -> bool {
    let Some((start, end)) = moov else {
        return false;
    };
    if end - start > 16 << 20 {
        return false;
    }
    let Some(body) = src.bytes(start, (end - start) as usize) else {
        return false;
    };
    let Some(movie) = bmff::parse_movie(&body) else {
        return false;
    };
    let media_end = movie.media_end();
    media_end > payload && media_end <= mdat_end && mdat_end - media_end <= MDAT_END_SLACK
}

/// Lists `(type, payload_start, end)` of the child boxes in `[start, end)`.
fn children(src: &mut Src<'_>, start: u64, end: u64) -> Vec<([u8; 4], u64, u64)> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos + 8 <= end && out.len() < 256 {
        let Some(h) = src.array::<8>(pos) else {
            break;
        };
        let size = u64::from(be32(&h[..4]));
        let (size, header) = if size == 1 {
            match src.be64(pos + 8) {
                Some(l) if l >= 16 => (l, 16),
                _ => break,
            }
        } else if size < 8 {
            break;
        } else {
            (size, 8)
        };
        let Some(box_end) = pos.checked_add(size).filter(|e| *e <= end) else {
            break;
        };
        out.push(([h[4], h[5], h[6], h[7]], pos + header, box_end));
        pos = box_end;
    }
    out
}

/// Whether `moov` contains video and/or sound tracks (via `hdlr`).
fn handler_types(src: &mut Src<'_>, start: u64, end: u64) -> (bool, bool) {
    let (mut video, mut sound) = (false, false);
    for (t, s, e) in children(src, start, end) {
        if &t != b"trak" {
            continue;
        }
        for (t, s, e) in children(src, s, e) {
            if &t != b"mdia" {
                continue;
            }
            for (t, s, _) in children(src, s, e) {
                if &t != b"hdlr" {
                    continue;
                }
                match src.array::<4>(s + 8).as_ref() {
                    Some(b"vide") => video = true,
                    Some(b"soun") => sound = true,
                    _ => {}
                }
            }
        }
    }
    (video, sound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }

    fn ftyp(major: &[u8; 4], compat: &[&[u8; 4]]) -> Vec<u8> {
        let mut p = major.to_vec();
        p.extend_from_slice(&0u32.to_be_bytes());
        for c in compat {
            p.extend_from_slice(*c);
        }
        bx(b"ftyp", &p)
    }

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Isobmff.detect(&head, src))
    }

    fn tail(v: &[u8]) -> Vec<u8> {
        let mut d = v.to_vec();
        d.extend_from_slice(&[0xEE; 5000]);
        d
    }

    #[test]
    fn heif_family_brands_and_sizes() {
        for (major, compat, ext) in [
            (b"heic", &[b"mif1", b"heic"][..], "heic"),
            (b"heix", &[b"mif1", b"heix"], "heic"),
            (b"mif1", &[b"mif1", b"heic"], "heic"),
            (b"mif1", &[b"mif1", b"miaf"], "heif"),
            (b"avif", &[b"avif", b"mif1"], "avif"),
            (b"avis", &[b"avis", b"msf1"], "avif"),
            (b"msf1", &[b"msf1", b"hevc"], "heic"),
        ] {
            let mut v = ftyp(major, compat);
            v.extend(bx(b"meta", &[0u8; 120]));
            v.extend(bx(b"mdat", &[1u8; 3000]));
            let d = detect(&tail(&v)).unwrap();
            assert_eq!(d.extension, ext, "{}", String::from_utf8_lossy(major));
            assert_eq!(d.size, v.len() as u64);
            assert_eq!(d.category, FileCategory::Photo);
            assert!(d.size_validated);
        }
    }

    #[test]
    fn image_sequence_with_only_moov() {
        let mut v = ftyp(b"msf1", &[b"msf1", b"hevc"]);
        v.extend(bx(b"moov", &[0u8; 200]));
        v.extend(bx(b"mdat", &[1u8; 3000]));
        let d = detect(&tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("heic", v.len() as u64));
        assert!(d.size_validated);
    }

    #[test]
    fn canon_cr3_box_tree() {
        let mut v = ftyp(b"crx ", &[b"crx ", b"isom"]);
        v.extend(bx(b"moov", &[0u8; 400]));
        let mut uuid = vec![0xAAu8; 16];
        uuid.extend_from_slice(&[0u8; 300]);
        v.extend(bx(b"uuid", &uuid));
        v.extend(bx(b"mdat", &[2u8; 9000]));
        let d = detect(&tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("cr3", v.len() as u64));
        assert_eq!(d.category, FileCategory::Photo);
        assert_eq!(d.confidence, Confidence::High);
        // Truncated inside mdat.
        let cut = detect(&v[..v.len() - 100]).unwrap();
        assert!(!cut.size_validated);
    }

    /// A huge, mostly zero device with data at a few offsets.
    struct Sparse {
        len: u64,
        parts: Vec<(u64, Vec<u8>)>,
    }

    impl crate::reader::ReadAt for Sparse {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
            let buf = &mut buf[..n];
            buf.fill(0);
            let end = offset + n as u64;
            for (o, p) in &self.parts {
                let (s, e) = ((*o).max(offset), (o + p.len() as u64).min(end));
                if s < e {
                    buf[(s - offset) as usize..(e - offset) as usize]
                        .copy_from_slice(&p[(s - o) as usize..(e - o) as usize]);
                }
            }
            Ok(n)
        }

        fn len(&self) -> u64 {
            self.len
        }
    }

    fn detect_sparse(dev: &Sparse) -> Option<Detection> {
        use std::sync::atomic::{AtomicBool, AtomicU64};
        let stop = AtomicBool::new(false);
        let budget = AtomicU64::new(u64::MAX);
        let env = crate::source::SrcEnv {
            reader: dev,
            dev_len: dev.len,
            stop: &stop,
            block_size: 4096,
            search_budget: &budget,
            io_gate: None,
        };
        let mut win = crate::source::Window::new();
        let head = dev.parts[0].1[..64].to_vec();
        let mut src = Src::new(&env, 0, u64::MAX, &[], 0, &mut win);
        Isobmff.detect(&head, &mut src)
    }

    fn large_mdat_header(size: u64) -> Vec<u8> {
        let mut v = 1u32.to_be_bytes().to_vec();
        v.extend_from_slice(b"mdat");
        v.extend_from_slice(&size.to_be_bytes());
        v
    }

    /// A `moov` whose one track's samples (`count` × `size` bytes, one chunk
    /// at `chunk_at`) end at `chunk_at + count * size`.
    fn moov_with_samples(chunk_at: u32, size: u32, count: u32) -> Vec<u8> {
        use crate::bmff::{bx as b, full};
        let stsz = [size.to_be_bytes(), count.to_be_bytes()].concat();
        let stsc = [1u32, 1, count, 1].map(u32::to_be_bytes).concat();
        let stco = [1u32, chunk_at].map(u32::to_be_bytes).concat();
        let stbl = [
            full(b"stsz", 0, &stsz),
            full(b"stsc", 0, &stsc),
            full(b"stco", 0, &stco),
        ]
        .concat();
        let mdia = b(b"mdia", &b(b"minf", &b(b"stbl", &stbl)));
        let mut moov = full(b"mvhd", 0, &[0u8; 96]);
        moov.extend(b(b"trak", &mdia));
        b(b"moov", &moov)
    }

    #[test]
    fn huge_mdat_needs_structural_confirmation() {
        const GIB: u64 = 1 << 30;
        let mut head = ftyp(b"mp42", &[b"mp42", b"isom"]);
        head.extend(bx(b"moov", &[0u8; 200]));
        let mdat_at = head.len() as u64;
        head.extend(large_mdat_header(100 * GIB));
        // Nothing confirms a 100 GiB mdat: reported, but not size-validated
        // (so the scanner does not skip 100 GiB of the disk).
        let dev = Sparse {
            len: 200 * GIB,
            parts: vec![(0, head.clone())],
        };
        let d = detect_sparse(&dev).unwrap();
        assert!(!d.size_validated);
        assert_eq!(d.size, mdat_at + 100 * GIB);

        // A valid box right after it confirms the chain.
        let dev = Sparse {
            len: 200 * GIB,
            parts: vec![
                (0, head.clone()),
                (mdat_at + 100 * GIB, bx(b"free", &[0u8; 8])),
            ],
        };
        let d = detect_sparse(&dev).unwrap();
        assert!(d.size_validated);
        assert_eq!(d.size, mdat_at + 100 * GIB + 16);

        // So does a sample table that reaches its end (fast-start layout).
        let mut fast = ftyp(b"mp42", &[b"mp42", b"isom"]);
        let moov_len = moov_with_samples(0, 1, 1).len() as u64;
        let payload = fast.len() as u64 + moov_len + 16;
        let samples = (200 << 20) / 1000;
        fast.extend(moov_with_samples(payload as u32, 1000, samples));
        fast.extend(large_mdat_header(16 + u64::from(samples) * 1000));
        let dev = Sparse {
            len: GIB,
            parts: vec![(0, fast.clone())],
        };
        let d = detect_sparse(&dev).unwrap();
        assert!(d.size_validated);
        assert_eq!(d.size, payload + u64::from(samples) * 1000);
        // ...but not one that stops far short of it.
        let mut short = ftyp(b"mp42", &[b"mp42", b"isom"]);
        short.extend(moov_with_samples(payload as u32, 1000, samples / 2));
        short.extend(large_mdat_header(16 + u64::from(samples) * 1000));
        let dev = Sparse {
            len: GIB,
            parts: vec![(0, short)],
        };
        assert!(!detect_sparse(&dev).unwrap().size_validated);
    }
}
