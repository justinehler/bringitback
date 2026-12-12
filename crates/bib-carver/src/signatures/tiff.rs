//! TIFF and TIFF-based camera RAW (CR2, DNG, NEF, ARW, PEF, ORF, RW2, SRW,
//! 3FR, ERF, MEF).
//!
//! Olympus ORF (`IIRO`, `IIRS`, `MMOR`) and Panasonic RW2 (`IIU\0`) use
//! their own header magic but the same IFD structure. RW2 stores its embedded
//! preview as the `JpgFromRaw` tag (0x002E) and its sensor size in tags 2/3.
//! Canon CR2 is recognised by its `CR\2` header extension (which also points
//! at the RAW IFD), DNG by its `DNGVersion` tag, and the other vendors by the
//! `Make` tag or, failing that, by the signature at the start of the EXIF
//! `MakerNote`.
//!
//! The file size is the furthest extent referenced by any IFD: the IFD tables
//! themselves, out-of-line tag values, strip and tile data, embedded JPEG
//! previews, and every reachable IFD (chained, SubIFDs, EXIF, GPS, Interop,
//! the CR2 RAW IFD and Sony's `SR2Private` IFD with its encrypted
//! `SR2SubIFD` block). Panasonic RW2 raw data, which is stored without a
//! byte count, is estimated from the sensor size and reported unvalidated.

use super::{Detection, Detector, Format, Lead};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Tiff;

const TIF: Format = Format::new(FileCategory::Photo, "tif", "image/tiff");
const CR2: Format = Format::new(FileCategory::Photo, "cr2", "image/x-canon-cr2");
const DNG: Format = Format::new(FileCategory::Photo, "dng", "image/x-adobe-dng");
const NEF: Format = Format::new(FileCategory::Photo, "nef", "image/x-nikon-nef");
const ARW: Format = Format::new(FileCategory::Photo, "arw", "image/x-sony-arw");
const PEF: Format = Format::new(FileCategory::Photo, "pef", "image/x-pentax-pef");
const ORF: Format = Format::new(FileCategory::Photo, "orf", "image/x-olympus-orf");
const RW2: Format = Format::new(FileCategory::Photo, "rw2", "image/x-panasonic-rw2");
const SRW: Format = Format::new(FileCategory::Photo, "srw", "image/x-samsung-srw");
const FFF3: Format = Format::new(FileCategory::Photo, "3fr", "image/x-hasselblad-3fr");
const ERF: Format = Format::new(FileCategory::Photo, "erf", "image/x-epson-erf");
const MEF: Format = Format::new(FileCategory::Photo, "mef", "image/x-mamiya-mef");

/// Length of the `Make` prefix kept for vendor identification.
const MAKE_LEN: usize = 16;

const MAX_IFDS: usize = 128;
const MAX_ARRAY: u64 = 1 << 20;

#[derive(Clone, Copy)]
struct Endian {
    little: bool,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.little {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }
}

#[derive(Default)]
struct State {
    extent: u64,
    rw2: bool,
    has_dims: bool,
    has_image_data: bool,
    dng: bool,
    make: [u8; MAKE_LEN],
    /// Vendor implied by the MakerNote signature (used when `Make` is absent).
    maker_hint: Option<&'static [u8]>,
    /// Strip/RAW data whose offset is known but whose length is not.
    unsized_data: Option<u64>,
    /// RW2 sensor width and height (tags 2 and 3).
    sensor: (u64, u64),
}

impl State {
    fn make_is(&self, prefix: &[u8]) -> bool {
        if self.make != [0; MAKE_LEN] {
            self.make.starts_with(prefix)
        } else {
            self.maker_hint.is_some_and(|h| h.starts_with(prefix))
        }
    }
}

/// Vendor implied by the first bytes of an EXIF `MakerNote`.
fn maker_note_vendor(b: &[u8]) -> Option<&'static [u8]> {
    if b.starts_with(b"Nikon\0") {
        Some(b"NIKON")
    } else if b.starts_with(b"SONY DSC ") || b.starts_with(b"SONY CAM ") {
        Some(b"SONY")
    } else if b.starts_with(b"PENTAX ") || b.starts_with(b"AOC\0") {
        Some(b"PENTAX")
    } else if b.starts_with(b"SAMSUNG") {
        Some(b"SAMSUNG")
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct Entry {
    typ: u16,
    count: u32,
    raw: [u8; 4],
}

impl Detector for Tiff {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Tiff
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"IM")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 16
            && matches!(
                &head[..4],
                b"II\x2A\x00" | b"MM\x00\x2A" | b"IIRO" | b"IIRS" | b"MMOR" | b"IIU\x00"
            )
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 {
            return None;
        }
        let (e, flavour) = match &head[..4] {
            b"II\x2A\x00" => (Endian { little: true }, None),
            b"MM\x00\x2A" => (Endian { little: false }, None),
            b"IIRO" | b"IIRS" => (Endian { little: true }, Some(ORF)),
            b"MMOR" => (Endian { little: false }, Some(ORF)),
            b"IIU\x00" => (Endian { little: true }, Some(RW2)),
            _ => return None,
        };
        let ifd0 = u64::from(e.u32(&head[4..8]));
        if ifd0 < 8 || ifd0 >= src.limit() {
            return None;
        }
        let cr2 = e.little && &head[8..10] == b"CR" && head[10] == 2;

        let mut st = State {
            extent: 8,
            rw2: flavour == Some(RW2),
            ..State::default()
        };
        let mut queue = vec![ifd0];
        if cr2 {
            // CR2 header extension: offset of the RAW IFD (normally IFD3).
            let raw_ifd = u64::from(e.u32(&head[12..16]));
            if raw_ifd >= 8 && raw_ifd != ifd0 {
                queue.insert(0, raw_ifd);
            }
        }
        let mut visited: Vec<u64> = Vec::new();
        while let Some(off) = queue.pop() {
            if src.cancelled() {
                return None;
            }
            if visited.contains(&off) || visited.len() >= MAX_IFDS {
                continue;
            }
            let first = visited.is_empty();
            visited.push(off);
            if parse_ifd(src, e, off, &mut st, &mut queue).is_none() && first {
                return None;
            }
        }
        if !st.has_dims && !st.has_image_data {
            return None;
        }
        let format = if let Some(f) = flavour {
            f
        } else if st.dng {
            DNG
        } else if cr2 {
            CR2
        } else if st.make_is(b"NIKON") {
            NEF
        } else if st.make_is(b"SONY") {
            ARW
        } else if st.make_is(b"PENTAX") || st.make_is(b"RICOH") {
            PEF
        } else if st.make_is(b"SAMSUNG") {
            SRW
        } else if st.make_is(b"Hasselblad") {
            FFF3
        } else if st.make_is(b"SEIKO EPSON") {
            ERF
        } else if st.make_is(b"Mamiya") {
            MEF
        } else {
            TIF
        };
        // RAW data stored without a byte count (Panasonic RW2): estimate its
        // length from the sensor size and report the hit unvalidated.
        if let Some(raw_off) = st.unsized_data {
            let estimate = if st.rw2 { rw2_raw_len(st.sensor) } else { None };
            let end = estimate.map_or(src.limit(), |n| raw_off.saturating_add(n));
            return format.partial(end.max(st.extent).min(src.limit()));
        }
        if st.extent > src.limit() {
            return format.partial(src.limit());
        }
        if st.has_image_data {
            format.validated(st.extent, Confidence::High)
        } else {
            format.partial(st.extent)
        }
    }
}

/// Panasonic packs 14 pixels into every 16-byte packet of its RAW stream;
/// rounded up to the 16 KiB blocks the camera writes.
fn rw2_raw_len((w, h): (u64, u64)) -> Option<u64> {
    if !(16..=20_000).contains(&w) || !(16..=20_000).contains(&h) {
        return None;
    }
    let packets = (w * h).div_ceil(14);
    Some((packets * 16).next_multiple_of(0x4000))
}

fn type_size(typ: u16) -> Option<u64> {
    match typ {
        1 | 2 | 6 | 7 => Some(1),
        3 | 8 => Some(2),
        4 | 9 | 11 | 13 => Some(4),
        5 | 10 | 12 | 16..=18 => Some(8),
        _ => None,
    }
}

fn parse_ifd(
    src: &mut Src<'_>,
    e: Endian,
    off: u64,
    st: &mut State,
    queue: &mut Vec<u64>,
) -> Option<()> {
    let count = u64::from(e.u16(&src.array::<2>(off)?));
    if count == 0 || count > 1024 {
        return None;
    }
    let table_len = 2 + 12 * count + 4;
    let table = src.bytes(off, table_len as usize)?;
    let mut bad = 0u64;
    let mut strips: [Option<Entry>; 4] = [None; 4];
    let mut jpeg: [Option<u64>; 2] = [None; 2];
    let mut sr2: [Option<u64>; 2] = [None; 2];
    let mut rw2_raw: Option<u64> = None;
    let mut extent = off + table_len;
    for i in 0..count as usize {
        let ent = &table[2 + 12 * i..14 + 12 * i];
        let tag = e.u16(&ent[0..2]);
        let typ = e.u16(&ent[2..4]);
        let cnt = e.u32(&ent[4..8]);
        let raw = [ent[8], ent[9], ent[10], ent[11]];
        let Some(tsz) = type_size(typ) else {
            bad += 1;
            continue;
        };
        let data_len = tsz * u64::from(cnt);
        if data_len > 4 {
            extent = extent.max(u64::from(e.u32(&raw)) + data_len);
        }
        let entry = Entry {
            typ,
            count: cnt,
            raw,
        };
        match tag {
            256 | 257 => st.has_dims = true,
            // RW2 SensorWidth / SensorHeight.
            2 | 3 if st.rw2 => {
                st.has_dims = true;
                let v = match typ {
                    3 => u64::from(e.u16(&raw)),
                    4 => u64::from(e.u32(&raw)),
                    _ => 0,
                };
                if tag == 2 {
                    st.sensor.0 = v;
                } else {
                    st.sensor.1 = v;
                }
            }
            // RW2 JpgFromRaw: an embedded JPEG stored as UNDEFINED bytes.
            46 if st.rw2 && data_len > 4 => st.has_image_data = true,
            // RW2 RawDataOffset: the RAW stream has no byte count.
            280 if st.rw2 && cnt == 1 && matches!(typ, 3 | 4) => {
                let o = u64::from(e.u32(&raw));
                if o >= 8 {
                    rw2_raw = Some(o);
                }
            }
            271 if st.make == [0; MAKE_LEN] => {
                let n = (cnt as usize).min(MAKE_LEN);
                if data_len <= 4 {
                    st.make[..n.min(4)].copy_from_slice(&raw[..n.min(4)]);
                } else if let Some(b) = src.bytes(u64::from(e.u32(&raw)), n) {
                    st.make[..n].copy_from_slice(&b);
                }
            }
            // EXIF MakerNote: vendor signature at its start.
            37500 if data_len > 4 && st.maker_hint.is_none() => {
                if let Some(b) = src.array::<10>(u64::from(e.u32(&raw))) {
                    st.maker_hint = maker_note_vendor(&b);
                }
            }
            // Sony SR2Private: an IFD holding the encrypted SR2SubIFD.
            50740 if st.make_is(b"SONY") && cnt == 1 && matches!(typ, 4 | 13) => {
                let o = u64::from(e.u32(&raw));
                if o >= 8 {
                    queue.push(o);
                }
            }
            // SR2SubIFDOffset / SR2SubIFDLength.
            0x7200 if typ == 4 && cnt == 1 => sr2[0] = Some(u64::from(e.u32(&raw))),
            0x7201 if typ == 4 && cnt == 1 => sr2[1] = Some(u64::from(e.u32(&raw))),
            273 => strips[0] = Some(entry),
            279 => strips[1] = Some(entry),
            324 => strips[2] = Some(entry),
            325 => strips[3] = Some(entry),
            513 => jpeg[0] = Some(u64::from(e.u32(&raw))),
            514 => jpeg[1] = Some(u64::from(e.u32(&raw))),
            330 => {
                if let Some(v) = read_values(src, e, entry) {
                    queue.extend(v.into_iter().filter(|&o| o >= 8).take(MAX_IFDS));
                }
            }
            34665 | 34853 | 40965 => {
                let o = u64::from(e.u32(&raw));
                if o >= 8 {
                    queue.push(o);
                }
            }
            50706 => st.dng = true,
            _ => {}
        }
    }
    if bad * 4 > count {
        return None;
    }
    let next = u64::from(e.u32(&table[2 + 12 * count as usize..]));
    if next >= 8 {
        queue.push(next);
    }
    let mut sized_strip = false;
    for (offs, cnts) in [(strips[0], strips[1]), (strips[2], strips[3])] {
        if let (Some(o), Some(c)) = (offs, cnts)
            && let (Some(ov), Some(cv)) = (read_values(src, e, o), read_values(src, e, c))
        {
            for (a, b) in ov.iter().zip(cv.iter()) {
                if *b > 0 {
                    extent = extent.max(a.saturating_add(*b));
                    st.has_image_data = true;
                    sized_strip = true;
                }
            }
        }
    }
    if st.rw2 && !sized_strip {
        // RW2 writes StripOffsets/RawDataOffset with a zero (or missing)
        // StripByteCounts.
        let strip0 = strips[0]
            .and_then(|o| read_values(src, e, o))
            .and_then(|v| v.first().copied())
            .filter(|&o| o >= 8);
        if let Some(o) = rw2_raw.or(strip0) {
            st.unsized_data = Some(st.unsized_data.map_or(o, |u| u.max(o)));
            st.has_image_data = true;
        }
    }
    if let [Some(o), Some(l)] = sr2
        && o >= 8
        && l > 0
    {
        extent = extent.max(o.saturating_add(l));
    }
    if let [Some(o), Some(l)] = jpeg
        && o > 0
        && l > 0
    {
        extent = extent.max(o + l);
        st.has_image_data = true;
    }
    st.extent = st.extent.max(extent);
    Some(())
}

/// Reads an array of SHORT/LONG/IFD values, inline or out of line.
fn read_values(src: &mut Src<'_>, e: Endian, entry: Entry) -> Option<Vec<u64>> {
    let tsz = match entry.typ {
        3 => 2,
        4 | 13 => 4,
        _ => return None,
    };
    let count = u64::from(entry.count);
    if count == 0 || count > MAX_ARRAY {
        return None;
    }
    let len = (count * tsz) as usize;
    let bytes = if len <= 4 {
        entry.raw[..len].to_vec()
    } else {
        src.bytes(u64::from(e.u32(&entry.raw)), len)?
    };
    Some(
        bytes
            .chunks_exact(tsz as usize)
            .map(|c| {
                if tsz == 2 {
                    u64::from(e.u16(c))
                } else {
                    u64::from(e.u32(c))
                }
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    enum V {
        In(u32),
        Data(Vec<u8>),
        Blob(usize),
    }

    /// Little-endian TIFF: `header` (whose bytes 4..8 must point at its own
    /// end), one IFD, its out-of-line values, then `blobs`. Returns the file
    /// and the offsets of the blobs.
    fn build(
        header: &[u8],
        entries: &[(u16, u16, u32, V)],
        blobs: &[Vec<u8>],
    ) -> (Vec<u8>, Vec<u32>) {
        let ifd = header.len() as u32;
        let data_start = ifd + 2 + 12 * entries.len() as u32 + 4;
        let ool: u32 = entries
            .iter()
            .map(|e| match &e.3 {
                V::Data(d) if d.len() > 4 => d.len() as u32,
                _ => 0,
            })
            .sum();
        let mut blob_offs = Vec::new();
        let mut at = data_start + ool;
        for b in blobs {
            blob_offs.push(at);
            at += b.len() as u32;
        }
        let mut v = header.to_vec();
        v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut data = Vec::new();
        for (tag, typ, cnt, val) in entries {
            v.extend_from_slice(&tag.to_le_bytes());
            v.extend_from_slice(&typ.to_le_bytes());
            v.extend_from_slice(&cnt.to_le_bytes());
            let raw = match val {
                V::In(x) => x.to_le_bytes(),
                V::Blob(i) => blob_offs[*i].to_le_bytes(),
                V::Data(d) if d.len() <= 4 => {
                    let mut r = [0u8; 4];
                    r[..d.len()].copy_from_slice(d);
                    r
                }
                V::Data(d) => {
                    let o = data_start + data.len() as u32;
                    data.extend_from_slice(d);
                    o.to_le_bytes()
                }
            };
            v.extend_from_slice(&raw);
        }
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend(data);
        for b in blobs {
            v.extend_from_slice(b);
        }
        (v, blob_offs)
    }

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Tiff.detect(&head, src))
    }

    fn with_tail(v: &[u8]) -> Vec<u8> {
        let mut d = v.to_vec();
        d.extend_from_slice(&[0x5A; 70_000]);
        d
    }

    const LE: &[u8] = b"II*\0\x08\0\0\0";

    #[test]
    fn dng_by_version_tag() {
        let (v, _) = build(
            LE,
            &[
                (256, 3, 1, V::In(64)),
                (257, 3, 1, V::In(32)),
                (273, 4, 1, V::Blob(0)),
                (279, 4, 1, V::In(5000)),
                (50706, 1, 4, V::Data(vec![1, 4, 0, 0])),
            ],
            &[vec![7u8; 5000]],
        );
        let d = detect(&with_tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("dng", v.len() as u64));
        assert!(d.size_validated);
    }

    #[test]
    fn sony_by_maker_note_and_tiles() {
        let tiles = vec![vec![1u8; 3000], vec![2u8; 2000]];
        let entries = |offs: &[u32]| {
            let mut to = Vec::new();
            for o in offs {
                to.extend_from_slice(&o.to_le_bytes());
            }
            vec![
                (256, 3, 1, V::In(64)),
                (257, 3, 1, V::In(32)),
                (322, 3, 1, V::In(32)),
                (323, 3, 1, V::In(32)),
                (324, 4, 2, V::Data(to)),
                (
                    325,
                    4,
                    2,
                    V::Data([3000u32.to_le_bytes(), 2000u32.to_le_bytes()].concat()),
                ),
                (37500, 7, 16, V::Data(b"SONY DSC \0\0\0\0\0\0\0".to_vec())),
            ]
        };
        let (_, offs) = build(LE, &entries(&[0, 0]), &tiles);
        let (v, _) = build(LE, &entries(&offs), &tiles);
        let d = detect(&with_tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("arw", v.len() as u64));
        assert_eq!(d.confidence, Confidence::High);
    }

    #[test]
    fn sony_sr2_private_block_extends_the_file() {
        let make = b"SONY\0\0\0\0".to_vec();
        let sr2_ifd = |enc: u32| {
            let mut b = 2u16.to_le_bytes().to_vec();
            for (tag, val) in [(0x7200u16, enc), (0x7201, 4000)] {
                b.extend_from_slice(&tag.to_le_bytes());
                b.extend_from_slice(&4u16.to_le_bytes());
                b.extend_from_slice(&1u32.to_le_bytes());
                b.extend_from_slice(&val.to_le_bytes());
            }
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        };
        let entries = || {
            vec![
                (256, 3, 1, V::In(64)),
                (257, 3, 1, V::In(32)),
                (271, 2, 8, V::Data(make.clone())),
                (273, 4, 1, V::Blob(0)),
                (279, 4, 1, V::In(1000)),
                (50740, 4, 1, V::Blob(1)),
            ]
        };
        let blobs = |enc| vec![vec![3u8; 1000], sr2_ifd(enc), vec![9u8; 4000]];
        let (_, offs) = build(LE, &entries(), &blobs(0));
        let (v, _) = build(LE, &entries(), &blobs(offs[2]));
        let d = detect(&with_tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("arw", v.len() as u64));
    }

    #[test]
    fn cr2_raw_ifd_reached_through_the_header() {
        let mut hdr = b"II*\0\x10\0\0\0CR\x02\0".to_vec();
        hdr.extend_from_slice(&0u32.to_le_bytes());
        let raw_ifd = |strip: u32| {
            let mut b = 2u16.to_le_bytes().to_vec();
            for (tag, val) in [(273u16, strip), (279, 6000)] {
                b.extend_from_slice(&tag.to_le_bytes());
                b.extend_from_slice(&4u16.to_le_bytes());
                b.extend_from_slice(&1u32.to_le_bytes());
                b.extend_from_slice(&val.to_le_bytes());
            }
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        };
        let entries = [
            (256u16, 3u16, 1u32, V::In(64)),
            (257, 3, 1, V::In(32)),
            (271, 2, 6, V::Data(b"Canon\0".to_vec())),
        ];
        let blobs = |strip| vec![raw_ifd(strip), vec![4u8; 6000]];
        let (_, offs) = build(&hdr, &entries, &blobs(0));
        let mut hdr2 = hdr.clone();
        hdr2[12..16].copy_from_slice(&offs[0].to_le_bytes());
        let (v, _) = build(&hdr2, &entries, &blobs(offs[1]));
        let d = detect(&with_tail(&v)).unwrap();
        assert_eq!((d.extension, d.size), ("cr2", v.len() as u64));
        assert!(d.size_validated);
    }

    #[test]
    fn rw2_unsized_raw_is_estimated_and_unvalidated() {
        let raw_len = rw2_raw_len((32, 28)).unwrap();
        assert_eq!(raw_len, 0x4000);
        let (v, offs) = build(
            b"IIU\0\x08\0\0\0",
            &[
                (2, 3, 1, V::In(32)),
                (3, 3, 1, V::In(28)),
                (273, 4, 1, V::Blob(0)),
                (279, 4, 1, V::In(0)),
                (280, 4, 1, V::Blob(0)),
            ],
            &[vec![6u8; raw_len as usize]],
        );
        let d = detect(&with_tail(&v)).unwrap();
        assert_eq!(d.extension, "rw2");
        assert_eq!(d.size, u64::from(offs[0]) + raw_len);
        assert!(!d.size_validated);
    }

    #[test]
    fn other_vendors_and_truncation() {
        for (make, ext) in [
            (&b"SAMSUNG\0"[..], "srw"),
            (b"Hasselblad\0", "3fr"),
            (b"SEIKO EPSON CORP.\0", "erf"),
            (b"Mamiya\0", "mef"),
            (b"PENTAX Corporation\0", "pef"),
            (b"Apple\0", "tif"),
        ] {
            let (v, _) = build(
                LE,
                &[
                    (256, 3, 1, V::In(64)),
                    (257, 3, 1, V::In(32)),
                    (271, 2, make.len() as u32, V::Data(make.to_vec())),
                    (273, 4, 1, V::Blob(0)),
                    (279, 4, 1, V::In(900)),
                ],
                &[vec![1u8; 900]],
            );
            let d = detect(&with_tail(&v)).unwrap();
            assert_eq!((d.extension, d.size), (ext, v.len() as u64));
            let cut = detect(&v[..v.len() - 100]).unwrap();
            assert!(!cut.size_validated);
        }
    }
}
