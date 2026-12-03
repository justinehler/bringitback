//! Deterministic synthetic NTFS image builder for the driver tests.
//!
//! Geometry: 512-byte sectors, 4 KiB clusters, 1 KiB MFT records (`-10` encoding),
//! 4 KiB index blocks. The MFT is deliberately fragmented in two runs.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use fs_ntfs::fixup::protect;
use fs_ntfs::runs::{encode_runs, DataRun};

pub const CS: usize = 4096;
pub const RS: usize = 1024;
pub const SPC: u64 = 8;
/// A FILETIME in 2023.
pub const T0: u64 = 133_200_000_000_000_000;
pub const ROOT: u64 = 5;

pub fn fref(record: u64, seq: u16) -> u64 {
    record | (u64::from(seq) << 48)
}

fn align8(v: usize) -> usize {
    (v + 7) & !7
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `$FILE_NAME` value.
pub fn file_name_value(parent: u64, name: &str, ns: u8, t: u64, size: u64, attrs: u32) -> Vec<u8> {
    let mut v = vec![0u8; 0x42];
    v[0..8].copy_from_slice(&parent.to_le_bytes());
    for i in 0..4 {
        v[8 + 8 * i..16 + 8 * i].copy_from_slice(&(t + i as u64).to_le_bytes());
    }
    v[0x28..0x30].copy_from_slice(&size.to_le_bytes());
    v[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    v[0x38..0x3C].copy_from_slice(&attrs.to_le_bytes());
    v[0x40] = name.encode_utf16().count() as u8;
    v[0x41] = ns;
    v.extend(utf16(name));
    v
}

/// `$STANDARD_INFORMATION` value with created = t, modified = t+10s, accessed = t+20s.
pub fn si_value(t: u64) -> Vec<u8> {
    let mut v = vec![0u8; 0x48];
    v[0..8].copy_from_slice(&t.to_le_bytes());
    v[8..16].copy_from_slice(&(t + 100_000_000).to_le_bytes());
    v[16..24].copy_from_slice(&(t + 150_000_000).to_le_bytes());
    v[24..32].copy_from_slice(&(t + 200_000_000).to_le_bytes());
    v[0x20..0x24].copy_from_slice(&0x20u32.to_le_bytes());
    v
}

pub enum Body {
    Resident(Vec<u8>),
    NonResident {
        runs: Vec<DataRun>,
        start_vcn: u64,
        last_vcn: u64,
        alloc: u64,
        real: u64,
        init: u64,
        cu: u16,
    },
}

pub struct Attr {
    pub ty: u32,
    pub name: String,
    pub flags: u16,
    pub body: Body,
}

/// Builds one MFT record.
pub struct Rec {
    pub number: u64,
    pub seq: u16,
    pub flags: u16,
    pub base_ref: u64,
    pub attrs: Vec<Attr>,
}

impl Rec {
    pub fn new(number: u64, seq: u16, in_use: bool, dir: bool) -> Self {
        Self {
            number,
            seq,
            flags: u16::from(in_use) | (u16::from(dir) << 1),
            base_ref: 0,
            attrs: Vec::new(),
        }
    }

    pub fn attr(mut self, ty: u32, name: &str, flags: u16, body: Body) -> Self {
        self.attrs.push(Attr {
            ty,
            name: name.into(),
            flags,
            body,
        });
        self
    }

    pub fn si(self, t: u64) -> Self {
        self.attr(0x10, "", 0, Body::Resident(si_value(t)))
    }

    pub fn name(self, parent: u64, name: &str, ns: u8, t: u64) -> Self {
        self.attr(
            0x30,
            "",
            0,
            Body::Resident(file_name_value(parent, name, ns, t, 0, 0)),
        )
    }

    pub fn resident_data(self, stream: &str, data: &[u8]) -> Self {
        self.attr(0x80, stream, 0, Body::Resident(data.to_vec()))
    }

    pub fn data_runs(self, stream: &str, runs: Vec<DataRun>, real: u64, flags: u16) -> Self {
        let clusters: u64 = runs.iter().map(|r| r.clusters).sum();
        let start = runs.first().map_or(0, |r| r.vcn);
        self.attr(
            0x80,
            stream,
            flags,
            Body::NonResident {
                runs,
                start_vcn: start,
                last_vcn: (start + clusters).saturating_sub(1),
                alloc: clusters * CS as u64,
                real,
                init: real,
                cu: if flags & 1 != 0 { 4 } else { 0 },
            },
        )
    }

    pub fn build(&self) -> Vec<u8> {
        let mut r = vec![0u8; RS];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[8..16].copy_from_slice(&(1000 + self.number).to_le_bytes());
        r[0x10..0x12].copy_from_slice(&self.seq.to_le_bytes());
        r[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&self.flags.to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&(RS as u32).to_le_bytes());
        r[0x20..0x28].copy_from_slice(&self.base_ref.to_le_bytes());
        r[0x28..0x2A].copy_from_slice(&(self.attrs.len() as u16).to_le_bytes());
        r[0x2C..0x30].copy_from_slice(&(self.number as u32).to_le_bytes());
        let mut off = 0x38;
        for (id, a) in self.attrs.iter().enumerate() {
            let bytes = encode_attr(a, id as u16);
            assert!(
                off + bytes.len() + 8 <= RS,
                "record {} overflows",
                self.number
            );
            r[off..off + bytes.len()].copy_from_slice(&bytes);
            off += bytes.len();
        }
        r[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        off += 8;
        r[0x18..0x1C].copy_from_slice(&(off as u32).to_le_bytes());
        protect(&mut r, 0x0101 + self.number as u16).unwrap();
        r
    }
}

fn encode_attr(a: &Attr, id: u16) -> Vec<u8> {
    let name = utf16(&a.name);
    let (hdr, nonres) = match &a.body {
        Body::Resident(_) => (0x18, 0u8),
        Body::NonResident { cu, .. } => (if *cu != 0 { 0x48 } else { 0x40 }, 1u8),
    };
    let name_off = hdr;
    let content_off = align8(hdr + name.len());
    let mut v;
    match &a.body {
        Body::Resident(value) => {
            v = vec![0u8; align8(content_off + value.len())];
            v[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
            v[0x14..0x16].copy_from_slice(&(content_off as u16).to_le_bytes());
            v[content_off..content_off + value.len()].copy_from_slice(value);
        }
        Body::NonResident {
            runs,
            start_vcn,
            last_vcn,
            alloc,
            real,
            init,
            cu,
        } => {
            let mp = encode_runs(runs);
            v = vec![0u8; align8(content_off + mp.len())];
            v[0x10..0x18].copy_from_slice(&start_vcn.to_le_bytes());
            v[0x18..0x20].copy_from_slice(&last_vcn.to_le_bytes());
            v[0x20..0x22].copy_from_slice(&(content_off as u16).to_le_bytes());
            v[0x22..0x24].copy_from_slice(&cu.to_le_bytes());
            v[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
            v[0x30..0x38].copy_from_slice(&real.to_le_bytes());
            v[0x38..0x40].copy_from_slice(&init.to_le_bytes());
            v[content_off..content_off + mp.len()].copy_from_slice(&mp);
        }
    }
    v[0..4].copy_from_slice(&a.ty.to_le_bytes());
    let len = v.len() as u32;
    v[4..8].copy_from_slice(&len.to_le_bytes());
    v[8] = nonres;
    v[9] = a.name.encode_utf16().count() as u8;
    v[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    v[0x0C..0x0E].copy_from_slice(&a.flags.to_le_bytes());
    v[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
    v[name_off..name_off + name.len()].copy_from_slice(&name);
    v
}

/// `$ATTRIBUTE_LIST` value.
pub fn attr_list(entries: &[(u32, &str, u64, u64, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(ty, name, start_vcn, rec_ref, id) in entries {
        let n = utf16(name);
        let len = align8(0x1A + n.len());
        let mut e = vec![0u8; len];
        e[0..4].copy_from_slice(&ty.to_le_bytes());
        e[4..6].copy_from_slice(&(len as u16).to_le_bytes());
        e[6] = name.encode_utf16().count() as u8;
        e[7] = 0x1A;
        e[8..16].copy_from_slice(&start_vcn.to_le_bytes());
        e[0x10..0x18].copy_from_slice(&rec_ref.to_le_bytes());
        e[0x18..0x1A].copy_from_slice(&id.to_le_bytes());
        e[0x1A..0x1A + n.len()].copy_from_slice(&n);
        out.extend(e);
    }
    out
}

/// `$INDEX_ROOT` value of a small `$I30` index.
pub fn index_root(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (file_ref, key) in entries {
        let len = align8(0x10 + key.len());
        let mut e = vec![0u8; len];
        e[0..8].copy_from_slice(&file_ref.to_le_bytes());
        e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        e[0x10..0x10 + key.len()].copy_from_slice(key);
        body.extend(e);
    }
    let mut last = vec![0u8; 0x10];
    last[8..10].copy_from_slice(&0x10u16.to_le_bytes());
    last[12..16].copy_from_slice(&2u32.to_le_bytes());
    body.extend(last);
    let mut v = vec![0u8; 0x20];
    v[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    v[4..8].copy_from_slice(&1u32.to_le_bytes());
    v[8..12].copy_from_slice(&(CS as u32).to_le_bytes());
    v[12] = 1;
    v[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
    let total = (0x10 + body.len()) as u32;
    v[0x14..0x18].copy_from_slice(&total.to_le_bytes());
    v[0x18..0x1C].copy_from_slice(&total.to_le_bytes());
    v.truncate(0x20);
    v.extend(body);
    v
}

pub fn run(vcn: u64, clusters: u64, lcn: Option<u64>) -> DataRun {
    DataRun { vcn, clusters, lcn }
}

/// A whole volume being assembled.
pub struct Volume {
    pub total_clusters: u64,
    pub img: Vec<u8>,
    pub allocated: Vec<bool>,
    pub records: BTreeMap<u64, Vec<u8>>,
    /// MFT fragments: (first record, LCN, record count).
    pub mft_frags: Vec<(u64, u64, u64)>,
    pub mftmirr_lcn: u64,
    pub serial: u64,
}

impl Volume {
    pub fn new(total_clusters: u64, mft_frags: Vec<(u64, u64, u64)>) -> Self {
        let mut v = Self {
            total_clusters,
            img: vec![0u8; total_clusters as usize * CS],
            allocated: vec![false; total_clusters as usize],
            records: BTreeMap::new(),
            mft_frags,
            mftmirr_lcn: 2,
            serial: 0x1234_5678_9ABC_DEF0,
        };
        v.mark(0, 3, true); // $Boot (2 clusters) and $MFTMirr
        let frags = v.mft_frags.clone();
        for (_, lcn, count) in frags {
            v.mark(lcn, count * RS as u64 / CS as u64, true);
        }
        v
    }

    pub fn mark(&mut self, lcn: u64, n: u64, allocated: bool) {
        for c in lcn..lcn + n {
            self.allocated[c as usize] = allocated;
        }
    }

    pub fn write(&mut self, lcn: u64, data: &[u8]) {
        let o = lcn as usize * CS;
        self.img[o..o + data.len()].copy_from_slice(data);
    }

    pub fn put(&mut self, r: Rec) {
        self.records.insert(r.number, r.build());
    }

    pub fn mft_records(&self) -> u64 {
        self.mft_frags.iter().map(|f| f.2).sum()
    }

    pub fn mft_runs(&self) -> Vec<DataRun> {
        let per = (CS / RS) as u64;
        self.mft_frags
            .iter()
            .map(|&(first, lcn, count)| run(first / per, count / per, Some(lcn)))
            .collect()
    }

    pub fn record_offset(&self, number: u64) -> usize {
        for &(first, lcn, count) in &self.mft_frags {
            if number >= first && number < first + count {
                return lcn as usize * CS + (number - first) as usize * RS;
            }
        }
        panic!("record {number} outside the MFT");
    }

    pub fn boot_sector(&self) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        b[0x0D] = SPC as u8;
        b[0x15] = 0xF8;
        let total_sectors = self.total_clusters * SPC - 1;
        b[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&self.mft_frags[0].1.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&self.mftmirr_lcn.to_le_bytes());
        b[0x40] = 0xF6; // -10: 1024-byte records
        b[0x44] = 1; // one cluster per index block
        b[0x48..0x50].copy_from_slice(&self.serial.to_le_bytes());
        b[0x1FE] = 0x55;
        b[0x1FF] = 0xAA;
        b
    }

    /// Writes the boot sectors, MFT, mirror and `$Bitmap` content (at `bitmap_lcn`).
    pub fn finish(mut self, bitmap_lcn: u64) -> Vec<u8> {
        let boot = self.boot_sector();
        self.img[0..512].copy_from_slice(&boot);
        let end = self.img.len();
        self.img[end - 512..].copy_from_slice(&boot);
        let records = std::mem::take(&mut self.records);
        for (n, bytes) in &records {
            let o = self.record_offset(*n);
            self.img[o..o + RS].copy_from_slice(bytes);
        }
        for n in 0..4u64 {
            if let Some(bytes) = records.get(&n) {
                let o = self.mftmirr_lcn as usize * CS + n as usize * RS;
                self.img[o..o + RS].copy_from_slice(bytes);
            }
        }
        let mut bm = vec![0u8; (self.total_clusters as usize).div_ceil(8)];
        for (i, &a) in self.allocated.iter().enumerate() {
            if a {
                bm[i / 8] |= 1 << (i % 8);
            }
        }
        self.write(bitmap_lcn, &bm);
        self.img
    }
}

/// Deterministic file content.
pub fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u32)
                .wrapping_mul(31)
                .wrapping_add(u32::from(seed) * 7) as u8
                ^ seed
        })
        .collect()
}

/// LZNT1 data for a run of chunks each filled with one byte (`b'a' + k` for chunk k).
pub fn lznt1_repeated(chunks: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for k in 0..chunks {
        // Literal at position 0, then one back-reference (offset 1, length 4095).
        let token: u16 = 4095 - 3;
        let payload = [0b10u8, b'a' + k as u8, token as u8, (token >> 8) as u8];
        let header: u16 = 0xB000 | (payload.len() as u16 - 1);
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&payload);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Records and clusters of the standard test volume (1024 clusters = 4 MiB).
pub mod layout {
    pub const TOTAL_CLUSTERS: u64 = 1024;
    pub const MFT_A_LCN: u64 = 4; // records 0..16
    pub const MFT_B_LCN: u64 = 200; // records 16..64
    pub const BITMAP_LCN: u64 = 8;
    pub const USN_LCN: u64 = 9;
    pub const BIG_LCNS: [(u64, u64); 3] = [(300, 2), (310, 1), (305, 2)];
    pub const SPARSE_LCNS: [u64; 2] = [320, 321];
    pub const REPORT_LCN: u64 = 330;
    pub const LISTED_LCN: u64 = 340;
    pub const COMPRESSED_LCN: u64 = 350;
    pub const RAW_CU_LCN: u64 = 500;
    pub const INTACT_LCN: u64 = 400;
    pub const PARTIAL_LCN: u64 = 410;
    pub const OVERWRITTEN_LCN: u64 = 420;

    pub const DOCUMENTS: u64 = 20;
    pub const NOTES: u64 = 21;
    pub const BIG: u64 = 22;
    pub const SPARSE: u64 = 23;
    pub const OLD_DIR: u64 = 24;
    pub const DEL_INTACT: u64 = 25;
    pub const DEL_PARTIAL: u64 = 26;
    pub const NESTED_DIR: u64 = 27;
    pub const TINY: u64 = 28;
    pub const REPORT: u64 = 29;
    pub const LISTED: u64 = 30;
    pub const LISTED_EXT: u64 = 31;
    pub const LOST: u64 = 32;
    pub const OVERWRITTEN: u64 = 33;
    pub const COMPRESSED: u64 = 34;
    pub const LINK: u64 = 35;
    pub const LONGNAME: u64 = 36;
    pub const REUSED_DIR: u64 = 40;
    pub const USNJRNL: u64 = 17;
}

pub const NOTES_TEXT: &[u8] = b"hello from a resident $DATA attribute";
pub const TINY_TEXT: &[u8] = b"deleted but still resident";
pub const BIG_SIZE: usize = 5 * CS - 100;
pub const SPARSE_SIZE: usize = 5 * CS;
pub const REPORT_SIZE: usize = 3000;
pub const LISTED_SIZE: usize = 2 * CS - 1;
pub const INTACT_SIZE: usize = 2 * CS;
pub const PARTIAL_SIZE: usize = 4 * CS;
pub const OVERWRITTEN_SIZE: usize = 2 * CS;
pub const COMPRESSED_SIZE: usize = 32 * CS - 7;
pub const ZONE_ID: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Expected content of the big fragmented file.
pub fn big_content() -> Vec<u8> {
    pattern(1, BIG_SIZE)
}

/// Expected content of the sparse file.
pub fn sparse_content() -> Vec<u8> {
    let mut v = vec![0u8; SPARSE_SIZE];
    v[..CS].copy_from_slice(&pattern(2, CS));
    v[4 * CS..].copy_from_slice(&pattern(3, CS));
    v
}

/// Expected content of the compressed file.
pub fn compressed_content() -> Vec<u8> {
    let mut v = Vec::new();
    for k in 0..16u8 {
        v.extend(std::iter::repeat_n(b'a' + k, 4096));
    }
    v.extend(pattern(9, 16 * CS));
    v.truncate(COMPRESSED_SIZE);
    v
}

/// The system records 0–15 plus root and `$Extend`.
fn system_records(v: &mut Volume, with_journal: bool) {
    use layout::*;
    let root_ref = fref(ROOT, ROOT as u16);
    let names = [
        (0, "$MFT"),
        (1, "$MFTMirr"),
        (2, "$LogFile"),
        (3, "$Volume"),
        (4, "$AttrDef"),
        (6, "$Bitmap"),
        (7, "$Boot"),
        (8, "$BadClus"),
        (9, "$Secure"),
        (10, "$UpCase"),
    ];
    for (n, name) in names {
        let mut r = Rec::new(n, n.max(1) as u16, true, false)
            .si(T0)
            .name(root_ref, name, 3, T0);
        match n {
            0 => {
                let runs = v.mft_runs();
                let real = v.mft_records() * RS as u64;
                r = r.data_runs("", runs, real, 0);
            }
            1 => r = r.data_runs("", vec![run(0, 1, Some(v.mftmirr_lcn))], CS as u64, 0),
            3 => {
                r = r.attr(0x60, "", 0, Body::Resident(utf16("BIBTEST"))).attr(
                    0x70,
                    "",
                    0,
                    Body::Resident({
                        let mut x = vec![0u8; 12];
                        x[8] = 3;
                        x[9] = 1;
                        x
                    }),
                )
            }
            6 => {
                let bytes = TOTAL_CLUSTERS / 8;
                r = r.data_runs("", vec![run(0, 1, Some(BITMAP_LCN))], bytes, 0);
            }
            7 => r = r.data_runs("", vec![run(0, 2, Some(0))], 2 * CS as u64, 0),
            _ => {}
        }
        v.put(r);
    }
    v.mark(BITMAP_LCN, 1, true);
    v.put(
        Rec::new(ROOT, ROOT as u16, true, true)
            .si(T0)
            .name(root_ref, ".", 3, T0),
    );
    let mut extend = Rec::new(11, 11, true, true)
        .si(T0)
        .name(root_ref, "$Extend", 3, T0);
    if with_journal {
        let key = file_name_value(fref(11, 11), "$UsnJrnl", 3, T0, 0, 0);
        extend = extend.attr(
            0x90,
            "$I30",
            0,
            Body::Resident(index_root(&[(fref(USNJRNL, 1), key)])),
        );
    } else {
        extend = extend.attr(0x90, "$I30", 0, Body::Resident(index_root(&[])));
    }
    v.put(extend);
}

/// The USN journal content: a sparse head followed by one cluster of records.
fn journal(v: &mut Volume) {
    use fs_ntfs::usn::{encode_v2, reason};
    use layout::*;
    let base = 2 * CS as i64;
    let recs = [
        encode_v2(
            fref(NOTES, 1),
            fref(DOCUMENTS, 1),
            base,
            T0 + 1,
            reason::FILE_CREATE,
            "notes.txt",
        ),
        encode_v2(
            fref(DEL_PARTIAL, 1),
            fref(OLD_DIR, 1),
            base + 0x60,
            T0 + 2,
            reason::RENAME_OLD_NAME,
            "draft.bin",
        ),
        encode_v2(
            fref(DEL_PARTIAL, 1),
            fref(OLD_DIR, 1),
            base + 0xC0,
            T0 + 3,
            reason::RENAME_NEW_NAME,
            "deleted-partial.bin",
        ),
        encode_v2(
            fref(DEL_INTACT, 1),
            fref(OLD_DIR, 1),
            base + 0x128,
            T0 + 4,
            reason::FILE_DELETE | reason::CLOSE,
            "deleted-intact.txt",
        ),
    ];
    let mut data = Vec::new();
    for r in recs {
        data.extend(r);
    }
    v.write(USN_LCN, &data);
    v.mark(USN_LCN, 1, true);
    v.put(
        Rec::new(USNJRNL, 1, true, false)
            .si(T0)
            .name(fref(11, 11), "$UsnJrnl", 3, T0)
            .resident_data("$Max", &[0u8; 32])
            .data_runs(
                "$J",
                vec![run(0, 2, None), run(2, 1, Some(USN_LCN))],
                3 * CS as u64,
                0x8000,
            ),
    );
}

/// The standard volume, not yet written out (tests may add records 41..63).
pub fn standard_builder() -> Volume {
    use layout::*;
    let mut v = Volume::new(
        TOTAL_CLUSTERS,
        vec![(0, MFT_A_LCN, 16), (16, MFT_B_LCN, 48)],
    );
    system_records(&mut v, true);
    journal(&mut v);
    user_records(&mut v);
    v
}

/// Builds the standard volume. Returns the image bytes.
pub fn standard_volume() -> Vec<u8> {
    standard_builder().finish(layout::BITMAP_LCN)
}

fn user_records(v: &mut Volume) {
    use layout::*;
    let root = fref(ROOT, ROOT as u16);
    // Live directory with a resident file.
    v.put(
        Rec::new(DOCUMENTS, 1, true, true)
            .si(T0)
            .name(root, "Documents", 1, T0),
    );
    v.put(
        Rec::new(NOTES, 1, true, false)
            .si(T0 + 1)
            .name(fref(DOCUMENTS, 1), "notes.txt", 3, T0)
            .resident_data("", NOTES_TEXT),
    );
    // Fragmented file: three runs, the last one with a negative LCN delta.
    let big = big_content();
    let mut vcn = 0;
    let mut runs = Vec::new();
    for (lcn, n) in BIG_LCNS {
        let start = vcn as usize * CS;
        let stop = (start + n as usize * CS).min(big.len());
        v.write(lcn, &big[start..stop]);
        v.mark(lcn, n, true);
        runs.push(run(vcn, n, Some(lcn)));
        vcn += n;
    }
    v.put(
        Rec::new(BIG, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "big.bin", 3, T0)
            .data_runs("", runs, BIG_SIZE as u64, 0),
    );
    // Sparse file: data, 3-cluster hole, data.
    let sparse = sparse_content();
    v.write(SPARSE_LCNS[0], &sparse[..CS]);
    v.write(SPARSE_LCNS[1], &sparse[4 * CS..]);
    v.mark(SPARSE_LCNS[0], 2, true);
    v.put(
        Rec::new(SPARSE, 1, true, false)
            .si(T0)
            .name(root, "sparse.dat", 3, T0)
            .data_runs(
                "",
                vec![
                    run(0, 1, Some(SPARSE_LCNS[0])),
                    run(1, 3, None),
                    run(4, 1, Some(SPARSE_LCNS[1])),
                ],
                SPARSE_SIZE as u64,
                0x8000,
            ),
    );
    // Deleted directory tree: /Old (seq bumped to 2 on deletion).
    v.put(
        Rec::new(OLD_DIR, 2, false, true)
            .si(T0)
            .name(root, "Old", 1, T0),
    );
    v.write(INTACT_LCN, &pattern(4, INTACT_SIZE));
    v.put(
        Rec::new(DEL_INTACT, 2, false, false)
            .si(T0)
            .name(fref(OLD_DIR, 1), "deleted-intact.txt", 3, T0)
            .data_runs("", vec![run(0, 2, Some(INTACT_LCN))], INTACT_SIZE as u64, 0),
    );
    // Half of this file's clusters were reused by live data.
    v.write(PARTIAL_LCN, &pattern(5, PARTIAL_SIZE));
    v.mark(PARTIAL_LCN, 2, true);
    v.put(
        Rec::new(DEL_PARTIAL, 2, false, false)
            .si(T0)
            .name(fref(OLD_DIR, 1), "deleted-partial.bin", 3, T0)
            .data_runs(
                "",
                vec![run(0, 4, Some(PARTIAL_LCN))],
                PARTIAL_SIZE as u64,
                0,
            ),
    );
    v.put(
        Rec::new(NESTED_DIR, 2, false, true)
            .si(T0)
            .name(fref(OLD_DIR, 1), "Nested", 1, T0),
    );
    v.put(
        Rec::new(TINY, 2, false, false)
            .si(T0)
            .name(fref(NESTED_DIR, 1), "tiny.txt", 3, T0)
            .resident_data("", TINY_TEXT),
    );
    // Live file with an alternate data stream.
    v.write(REPORT_LCN, &pattern(6, REPORT_SIZE));
    v.mark(REPORT_LCN, 1, true);
    v.put(
        Rec::new(REPORT, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "report.docx", 3, T0)
            .data_runs("", vec![run(0, 1, Some(REPORT_LCN))], REPORT_SIZE as u64, 0)
            .resident_data("Zone.Identifier", ZONE_ID),
    );
    // File whose $DATA lives in an extension record named by $ATTRIBUTE_LIST.
    v.write(LISTED_LCN, &pattern(7, LISTED_SIZE));
    v.mark(LISTED_LCN, 2, true);
    let list = attr_list(&[
        (0x10, "", 0, fref(LISTED, 1), 0),
        (0x20, "", 0, fref(LISTED, 1), 1),
        (0x30, "", 0, fref(LISTED, 1), 2),
        (0x80, "", 0, fref(LISTED_EXT, 1), 0),
    ]);
    v.put(
        Rec::new(LISTED, 1, true, false)
            .si(T0)
            .attr(0x20, "", 0, Body::Resident(list))
            .name(fref(DOCUMENTS, 1), "listed.bin", 3, T0),
    );
    let mut ext = Rec::new(LISTED_EXT, 1, true, false).data_runs(
        "",
        vec![run(0, 2, Some(LISTED_LCN))],
        LISTED_SIZE as u64,
        0,
    );
    ext.base_ref = fref(LISTED, 1);
    v.put(ext);
    // A live directory occupying a record that a deleted file's parent used to own.
    v.put(
        Rec::new(REUSED_DIR, 3, true, true)
            .si(T0)
            .name(root, "Reused", 1, T0),
    );
    v.put(
        Rec::new(LOST, 2, false, false)
            .si(T0)
            .name(fref(REUSED_DIR, 1), "lost.txt", 3, T0)
            .resident_data("", b"parent is gone"),
    );
    // Deleted file whose clusters are all in use again.
    v.write(OVERWRITTEN_LCN, &pattern(8, OVERWRITTEN_SIZE));
    v.mark(OVERWRITTEN_LCN, 2, true);
    v.put(
        Rec::new(OVERWRITTEN, 2, false, false)
            .si(T0)
            .name(root, "overwritten.bin", 3, T0)
            .data_runs(
                "",
                vec![run(0, 2, Some(OVERWRITTEN_LCN))],
                OVERWRITTEN_SIZE as u64,
                0,
            ),
    );
    // LZNT1-compressed file: one compressed CU (1 cluster + 15 sparse), one raw CU.
    let comp = lznt1_repeated(16);
    v.write(COMPRESSED_LCN, &comp);
    v.mark(COMPRESSED_LCN, 1, true);
    let content = compressed_content();
    let mut raw_cu = content[16 * CS..].to_vec();
    raw_cu.resize(16 * CS, 0);
    v.write(RAW_CU_LCN, &raw_cu);
    v.mark(RAW_CU_LCN, 16, true);
    v.put(
        Rec::new(COMPRESSED, 1, true, false)
            .si(T0)
            .name(root, "packed.txt", 3, T0)
            .data_runs(
                "",
                vec![
                    run(0, 1, Some(COMPRESSED_LCN)),
                    run(1, 15, None),
                    run(16, 16, Some(RAW_CU_LCN)),
                ],
                COMPRESSED_SIZE as u64,
                0x0001,
            ),
    );
    // Symbolic link.
    let target = "C:\\Users\\Public";
    let t = utf16(target);
    let mut rp = vec![0u8; 0x14];
    rp[0..4].copy_from_slice(&0xA000_000Cu32.to_le_bytes());
    rp[0x08..0x0A].copy_from_slice(&0u16.to_le_bytes());
    rp[0x0A..0x0C].copy_from_slice(&(t.len() as u16).to_le_bytes());
    rp[0x0C..0x0E].copy_from_slice(&(t.len() as u16).to_le_bytes());
    rp[0x0E..0x10].copy_from_slice(&(t.len() as u16).to_le_bytes());
    rp.extend(&t);
    rp.extend(&t);
    let dlen = (rp.len() - 8) as u16;
    rp[4..6].copy_from_slice(&dlen.to_le_bytes());
    v.put(
        Rec::new(LINK, 1, true, false)
            .si(T0)
            .name(root, "public-link", 1, T0)
            .attr(0xC0, "", 0, Body::Resident(rp)),
    );
    // DOS name first, Win32 name second: the Win32 name must win.
    v.put(
        Rec::new(LONGNAME, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "LONGFI~1.TXT", 2, T0)
            .name(fref(DOCUMENTS, 1), "Long File Name.txt", 1, T0)
            .resident_data("", b"long"),
    );
}

/// The standard volume after a quick format: a new, small MFT (16 records) at the same
/// place, a fresh root and bitmap; the old records 16+ survive in the second fragment.
pub fn quick_formatted_volume() -> Vec<u8> {
    use layout::*;
    let old = standard_volume();
    let mut v = Volume::new(TOTAL_CLUSTERS, vec![(0, MFT_A_LCN, 16)]);
    v.serial = 0x0BAD_F00D_0000_0001;
    system_records(&mut v, false);
    v.img = old;
    // Wipe the old first fragment like a format would before writing the new one.
    let a = MFT_A_LCN as usize * CS;
    v.img[a..a + 16 * RS].fill(0);
    v.finish(BITMAP_LCN)
}
