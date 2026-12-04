//! TIFF and TIFF-based camera RAW (CR2, DNG, NEF, ARW, PEF, ORF, RW2).
//!
//! Olympus ORF (`IIRO`, `IIRS`, `MMOR`) and Panasonic RW2 (`IIU\0`) use
//! their own header magic but the same IFD structure. RW2 stores its embedded
//! preview as the `JpgFromRaw` tag (0x002E) and its sensor size in tags 2/3.
//!
//! The file size is the furthest extent referenced by any IFD: the IFD tables
//! themselves, out-of-line tag values, strip and tile data, embedded JPEG
//! previews, and every reachable IFD (chained, SubIFDs, EXIF, GPS, Interop).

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
    make: [u8; 8],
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
        } else if st.make.starts_with(b"NIKON") {
            NEF
        } else if st.make.starts_with(b"SONY") {
            ARW
        } else if st.make.starts_with(b"PENTAX") || st.make.starts_with(b"RICOH") {
            PEF
        } else {
            TIF
        };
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
            2 | 3 if st.rw2 => st.has_dims = true,
            // RW2 JpgFromRaw: an embedded JPEG stored as UNDEFINED bytes.
            46 if st.rw2 && data_len > 4 => st.has_image_data = true,
            271 if st.make == [0; 8] => {
                let n = (cnt as usize).min(8);
                if data_len <= 4 {
                    st.make[..n.min(4)].copy_from_slice(&raw[..n.min(4)]);
                } else if let Some(b) = src.bytes(u64::from(e.u32(&raw)), n) {
                    st.make[..n].copy_from_slice(&b);
                }
            }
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
    for (offs, cnts) in [(strips[0], strips[1]), (strips[2], strips[3])] {
        if let (Some(o), Some(c)) = (offs, cnts)
            && let (Some(ov), Some(cv)) = (read_values(src, e, o), read_values(src, e, c))
        {
            for (a, b) in ov.iter().zip(cv.iter()) {
                if *b > 0 {
                    extent = extent.max(a.saturating_add(*b));
                    st.has_image_data = true;
                }
            }
        }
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
