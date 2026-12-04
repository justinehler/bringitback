//! Synthetic UDF and ISO 9660 image builders.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use fs_udf::desc::{crc_itu, tag_checksum};

pub const SS: usize = 2048;
pub const PART_START: u32 = 288;
pub const PART_LEN: u32 = 512;
pub const TOTAL: usize = 816;

/// Finalises a descriptor tag over `d[..len]`.
pub fn tag(d: &mut [u8], id: u16, version: u16, loc: u32, len: usize) {
    d[0..2].copy_from_slice(&id.to_le_bytes());
    d[2..4].copy_from_slice(&version.to_le_bytes());
    d[6..8].copy_from_slice(&1u16.to_le_bytes());
    let crc_len = (len - 16) as u16;
    let crc = crc_itu(&d[16..len]);
    d[8..10].copy_from_slice(&crc.to_le_bytes());
    d[10..12].copy_from_slice(&crc_len.to_le_bytes());
    d[12..16].copy_from_slice(&loc.to_le_bytes());
    d[4] = tag_checksum(d);
}

/// 2024-01-02T03:04:05.12Z as an ECMA-167 timestamp.
pub fn ts() -> [u8; 12] {
    let mut t = [0u8; 12];
    t[0..2].copy_from_slice(&0x1000u16.to_le_bytes());
    t[2..4].copy_from_slice(&2024u16.to_le_bytes());
    t[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 12]);
    t
}

pub const T_MS: i64 = 1_704_164_645_120;

pub fn short_ad(len: u32, kind: u8, pos: u32) -> Vec<u8> {
    let mut v = (len | (u32::from(kind) << 30)).to_le_bytes().to_vec();
    v.extend_from_slice(&pos.to_le_bytes());
    v
}

pub fn long_ad(len: u32, kind: u8, lbn: u32, part: u16) -> Vec<u8> {
    let mut v = (len | (u32::from(kind) << 30)).to_le_bytes().to_vec();
    v.extend_from_slice(&lbn.to_le_bytes());
    v.extend_from_slice(&part.to_le_bytes());
    v.extend_from_slice(&[0u8; 6]);
    v
}

pub fn cs0_8(s: &str) -> Vec<u8> {
    let mut v = vec![8u8];
    v.extend(s.chars().map(|c| c as u8));
    v
}

pub fn cs0_16(s: &str) -> Vec<u8> {
    let mut v = vec![16u8];
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_be_bytes());
    }
    v
}

pub fn dstring(s: &str, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let c = cs0_8(s);
    v[..c.len()].copy_from_slice(&c);
    v[n - 1] = c.len() as u8;
    v
}

/// A File Identifier Descriptor (recorded in block `loc`).
pub fn fid(name: Option<Vec<u8>>, chars: u8, icb_lbn: u32, icb_len: u32, loc: u32) -> Vec<u8> {
    fid_p(name, chars, icb_lbn, 0, icb_len, loc)
}

/// A File Identifier Descriptor whose ICB is in partition reference `part`.
pub fn fid_p(
    name: Option<Vec<u8>>,
    chars: u8,
    icb_lbn: u32,
    part: u16,
    icb_len: u32,
    loc: u32,
) -> Vec<u8> {
    let name = name.unwrap_or_default();
    let total = (38 + name.len()).div_ceil(4) * 4;
    let mut d = vec![0u8; total];
    d[16..18].copy_from_slice(&1u16.to_le_bytes());
    d[18] = chars;
    d[19] = name.len() as u8;
    d[20..36].copy_from_slice(&long_ad(icb_len, 0, icb_lbn, part));
    d[38..38 + name.len()].copy_from_slice(&name);
    tag(&mut d, 257, 3, loc, total);
    d
}

#[derive(Clone, Debug)]
pub struct Fe {
    pub extended: bool,
    pub file_type: u8,
    /// ICB flags (allocation descriptor type).
    pub ad: u16,
    pub info_len: u64,
    pub ads: Vec<u8>,
    pub links: u16,
}

pub fn file_fe(data_or_ads: Vec<u8>, ad: u16, info_len: u64) -> Fe {
    Fe {
        extended: false,
        file_type: 5,
        ad,
        info_len,
        ads: data_or_ads,
        links: 1,
    }
}

pub struct Udf {
    pub img: Vec<u8>,
    /// Allocated partition blocks.
    pub used: Vec<bool>,
}

impl Udf {
    pub fn new(nsr: &str) -> Self {
        let mut u = Self {
            img: vec![0u8; TOTAL * SS],
            used: vec![false; PART_LEN as usize],
        };
        for (i, id) in ["BEA01", nsr, "TEA01"].iter().enumerate() {
            let o = (16 + i) * SS;
            u.img[o + 1..o + 6].copy_from_slice(id.as_bytes());
            u.img[o + 6] = 1;
        }
        u
    }

    pub fn sector_mut(&mut self, s: usize) -> &mut [u8] {
        &mut self.img[s * SS..(s + 1) * SS]
    }

    pub fn block_mut(&mut self, lbn: u32) -> &mut [u8] {
        self.sector_mut((PART_START + lbn) as usize)
    }

    pub fn write_block(&mut self, lbn: u32, data: &[u8], allocated: bool) {
        let b = self.block_mut(lbn);
        b.fill(0);
        b[..data.len()].copy_from_slice(data);
        self.used[lbn as usize] = allocated;
    }

    pub fn fe(&mut self, lbn: u32, f: &Fe, allocated: bool) {
        self.fe_at(lbn, lbn, f, allocated);
    }

    /// A File Entry in physical block `lbn` whose tag records location `tag_loc`.
    pub fn fe_at(&mut self, lbn: u32, tag_loc: u32, f: &Fe, allocated: bool) {
        let mut d = vec![0u8; SS];
        // ICB tag.
        d[20..22].copy_from_slice(&4u16.to_le_bytes());
        d[24..26].copy_from_slice(&1u16.to_le_bytes());
        d[27] = f.file_type;
        d[34..36].copy_from_slice(&f.ad.to_le_bytes());
        d[36..40].copy_from_slice(&1000u32.to_le_bytes());
        d[40..44].copy_from_slice(&1000u32.to_le_bytes());
        d[44..48].copy_from_slice(&0x14A5u32.to_le_bytes());
        d[48..50].copy_from_slice(&f.links.to_le_bytes());
        d[56..64].copy_from_slice(&f.info_len.to_le_bytes());
        let (id, base) = if f.extended {
            d[64..72].copy_from_slice(&f.info_len.to_le_bytes());
            for o in [80, 92, 104, 116] {
                d[o..o + 12].copy_from_slice(&ts());
            }
            d[200..208].copy_from_slice(&u64::from(lbn + 100).to_le_bytes());
            d[212..216].copy_from_slice(&(f.ads.len() as u32).to_le_bytes());
            (266u16, 216usize)
        } else {
            for o in [72, 84, 96] {
                d[o..o + 12].copy_from_slice(&ts());
            }
            d[160..168].copy_from_slice(&u64::from(lbn + 100).to_le_bytes());
            d[172..176].copy_from_slice(&(f.ads.len() as u32).to_le_bytes());
            (261u16, 176usize)
        };
        d[base..base + f.ads.len()].copy_from_slice(&f.ads);
        let len = base + f.ads.len();
        tag(&mut d, id, 3, tag_loc, len);
        self.write_block(lbn, &d, allocated);
    }

    pub fn finish(self, revision: u16) -> Vec<u8> {
        let mut map = vec![1u8, 6];
        map.extend_from_slice(&1u16.to_le_bytes());
        map.extend_from_slice(&0u16.to_le_bytes());
        self.finish_with(revision, &[map], (1, 0))
    }

    /// Finishes with explicit partition maps and File Set Descriptor location.
    pub fn finish_with(mut self, revision: u16, maps: &[Vec<u8>], fsd: (u32, u16)) -> Vec<u8> {
        // Space bitmap at partition block 0 (set = free).
        self.used[0] = true;
        let mut sbd = vec![0u8; SS];
        sbd[16..20].copy_from_slice(&PART_LEN.to_le_bytes());
        sbd[20..24].copy_from_slice(&(PART_LEN / 8).to_le_bytes());
        for (i, &u) in self.used.iter().enumerate() {
            if !u {
                sbd[24 + i / 8] |= 1 << (i % 8);
            }
        }
        tag(&mut sbd, 264, 3, 0, 24 + PART_LEN as usize / 8);
        self.block_mut(0).copy_from_slice(&sbd);
        // Volume descriptor sequences.
        for base in [32usize, 48] {
            let mut pvd = vec![0u8; SS];
            pvd[24..56].copy_from_slice(&dstring("BIBUDF", 32));
            pvd[72..200].copy_from_slice(&dstring("4272696e67497442", 128));
            pvd[376..388].copy_from_slice(&ts());
            tag(&mut pvd, 1, 3, base as u32, 512);
            self.sector_mut(base).copy_from_slice(&pvd);

            let mut pd = vec![0u8; SS];
            pd[16..20].copy_from_slice(&1u32.to_le_bytes());
            pd[20..22].copy_from_slice(&1u16.to_le_bytes());
            pd[22..24].copy_from_slice(&0u16.to_le_bytes());
            pd[25..31].copy_from_slice(b"+NSR03");
            // Partition header: unallocated space bitmap at block 0.
            pd[64..68].copy_from_slice(&(SS as u32).to_le_bytes());
            pd[68..72].copy_from_slice(&0u32.to_le_bytes());
            pd[184..188].copy_from_slice(&4u32.to_le_bytes());
            pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
            pd[192..196].copy_from_slice(&PART_LEN.to_le_bytes());
            tag(&mut pd, 5, 3, base as u32 + 1, 512);
            self.sector_mut(base + 1).copy_from_slice(&pd);

            let mut lvd = vec![0u8; SS];
            lvd[16..20].copy_from_slice(&2u32.to_le_bytes());
            lvd[84..212].copy_from_slice(&dstring("BIB Logical", 128));
            lvd[212..216].copy_from_slice(&(SS as u32).to_le_bytes());
            lvd[217..236].copy_from_slice(b"*OSTA UDF Compliant");
            lvd[240..242].copy_from_slice(&revision.to_le_bytes());
            lvd[248..264].copy_from_slice(&long_ad(SS as u32, 0, fsd.0, fsd.1));
            let table: Vec<u8> = maps.concat();
            lvd[264..268].copy_from_slice(&(table.len() as u32).to_le_bytes());
            lvd[268..272].copy_from_slice(&(maps.len() as u32).to_le_bytes());
            lvd[440..440 + table.len()].copy_from_slice(&table);
            tag(&mut lvd, 6, 3, base as u32 + 2, 440 + table.len());
            self.sector_mut(base + 2).copy_from_slice(&lvd);

            let mut td = vec![0u8; SS];
            tag(&mut td, 8, 3, base as u32 + 3, 512);
            self.sector_mut(base + 3).copy_from_slice(&td);
        }
        for loc in [256usize, TOTAL - 1] {
            let mut a = vec![0u8; SS];
            a[16..20].copy_from_slice(&(16 * SS as u32).to_le_bytes());
            a[20..24].copy_from_slice(&32u32.to_le_bytes());
            a[24..28].copy_from_slice(&(16 * SS as u32).to_le_bytes());
            a[28..32].copy_from_slice(&48u32.to_le_bytes());
            tag(&mut a, 2, 3, loc as u32, 512);
            self.sector_mut(loc).copy_from_slice(&a);
        }
        self.img
    }
}

pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

pub struct UdfFixture {
    pub image: Vec<u8>,
    pub notes: Vec<u8>,
    pub big: Vec<u8>,
}

/// Partition block numbers used by the standard UDF fixture.
pub mod lbn {
    pub const FSD: u32 = 1;
    pub const ROOT: u32 = 2;
    pub const ROOT_DIR: u32 = 3;
    pub const HELLO: u32 = 4;
    pub const DOCS: u32 = 5;
    pub const NOTES: u32 = 6;
    pub const NOTES_A: u32 = 7;
    pub const NOTES_B: u32 = 8;
    pub const BIG: u32 = 9;
    pub const BIG_A: u32 = 10;
    pub const BIG_AED: u32 = 11;
    pub const BIG_B: u32 = 12;
    pub const BIG_C: u32 = 13;
    pub const LINK: u32 = 14;
    pub const UNI: u32 = 15;
    pub const DELETED: u32 = 20;
    pub const DELETED_DATA: u32 = 40;
    pub const OLDDIR: u32 = 22;
    pub const OLDDIR_DATA: u32 = 23;
    pub const INNER: u32 = 24;
    pub const PARTIAL: u32 = 25;
    pub const PARTIAL_DATA: u32 = 26;
    pub const REUSE: u32 = 28;
    pub const ORPHAN: u32 = 30;
    pub const ORPHAN_DIR: u32 = 31;
    pub const KID: u32 = 32;
}

/// The standard UDF fixture (see the driver tests).
pub fn udf_standard(revision: u16) -> UdfFixture {
    use lbn::*;
    let nsr = if revision >= 0x0200 { "NSR03" } else { "NSR02" };
    let mut u = Udf::new(nsr);
    // File Set Descriptor.
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[112..240].copy_from_slice(&dstring("BIB Logical", 128));
    fsd[304..336].copy_from_slice(&dstring("BIB FileSet", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, ROOT, 0));
    tag(&mut fsd, 256, 3, FSD, 512);
    u.write_block(FSD, &fsd, true);

    let hello = b"Hello, UDF!\n".to_vec();
    u.fe(HELLO, &file_fe(hello.clone(), 3, hello.len() as u64), true);

    // notes.txt: recorded, unrecorded hole, recorded tail (short_ads, EFE).
    let notes_a = pattern(SS, 1);
    let notes_b = pattern(1000, 2);
    u.write_block(NOTES_A, &notes_a, true);
    u.write_block(NOTES_B, &notes_b, true);
    let mut ads = short_ad(SS as u32, 0, NOTES_A);
    ads.extend(short_ad(SS as u32, 2, 0));
    ads.extend(short_ad(1000, 0, NOTES_B));
    let mut fe = file_fe(ads, 0, (2 * SS + 1000) as u64);
    fe.extended = true;
    u.fe(NOTES, &fe, true);
    let mut notes = notes_a.clone();
    notes.extend(vec![0u8; SS]);
    notes.extend(&notes_b);

    // big.bin: long_ad + continuation into an Allocation Extent Descriptor.
    let big_a = pattern(SS, 3);
    let big_b = pattern(SS, 4);
    let big_c = pattern(500, 5);
    u.write_block(BIG_A, &big_a, true);
    u.write_block(BIG_B, &big_b, true);
    u.write_block(BIG_C, &big_c, true);
    let mut aed = vec![0u8; SS];
    let mut aed_ads = long_ad(SS as u32, 0, BIG_B, 0);
    aed_ads.extend(long_ad(500, 0, BIG_C, 0));
    aed[20..24].copy_from_slice(&(aed_ads.len() as u32).to_le_bytes());
    aed[24..24 + aed_ads.len()].copy_from_slice(&aed_ads);
    tag(&mut aed, 258, 3, BIG_AED, 24 + aed_ads.len());
    u.write_block(BIG_AED, &aed, true);
    let mut ads = long_ad(SS as u32, 0, BIG_A, 0);
    ads.extend(long_ad(SS as u32, 3, BIG_AED, 0));
    u.fe(BIG, &file_fe(ads, 1, (2 * SS + 500) as u64), true);
    let mut big = big_a.clone();
    big.extend(&big_b);
    big.extend(&big_c);

    // Symlink → notes.txt (path component type 5).
    let mut pc = vec![5u8, 10, 0, 0];
    pc.extend(cs0_8("notes.txt"));
    let mut link = file_fe(pc.clone(), 3, pc.len() as u64);
    link.file_type = 12;
    u.fe(LINK, &link, true);

    // Unicode name with 16-bit CS0.
    u.fe(UNI, &file_fe(b"unicode".to_vec(), 3, 7), true);

    // Deleted file: FID marked deleted, File Entry and data freed but intact.
    let deleted = pattern(3000, 6);
    u.write_block(DELETED_DATA, &deleted[..SS], false);
    u.write_block(DELETED_DATA + 1, &deleted[SS..], false);
    u.fe(
        DELETED,
        &file_fe(short_ad(3000, 0, DELETED_DATA), 0, 3000),
        false,
    );

    // Deleted directory with a deleted child.
    u.fe(INNER, &file_fe(b"inner".to_vec(), 3, 5), false);
    let mut od = fid(None, 0x0A, ROOT, SS as u32, OLDDIR_DATA);
    od.extend(fid(
        Some(cs0_8("inner.txt")),
        0x04,
        INNER,
        SS as u32,
        OLDDIR_DATA,
    ));
    u.write_block(OLDDIR_DATA, &od, false);
    let mut odfe = file_fe(
        short_ad(od.len() as u32, 0, OLDDIR_DATA),
        0,
        od.len() as u64,
    );
    odfe.file_type = 4;
    u.fe(OLDDIR, &odfe, false);

    // Deleted file whose second block now belongs to reuse.bin.
    let partial = pattern(2 * SS, 7);
    u.write_block(PARTIAL_DATA, &partial[..SS], false);
    u.fe(
        PARTIAL,
        &file_fe(short_ad(2 * SS as u32, 0, PARTIAL_DATA), 0, 2 * SS as u64),
        false,
    );
    let reuse = pattern(SS, 8);
    u.write_block(PARTIAL_DATA + 1, &reuse, true);
    u.fe(
        REUSE,
        &file_fe(short_ad(SS as u32, 0, PARTIAL_DATA + 1), 0, SS as u64),
        true,
    );

    // Orphans for the deep sweep: an unreferenced file and an unreferenced directory
    // (whose parent FID points at docs) holding an unreferenced child.
    u.fe(ORPHAN, &file_fe(b"orphaned entry".to_vec(), 3, 14), false);
    u.fe(KID, &file_fe(b"kid".to_vec(), 3, 3), false);
    let mut odir = fid(None, 0x0A, DOCS, SS as u32, ORPHAN_DIR);
    odir.extend(fid(Some(cs0_8("kid.txt")), 0, KID, SS as u32, ORPHAN_DIR));
    let mut ofe = file_fe(odir, 3, 0);
    ofe.info_len = ofe.ads.len() as u64;
    ofe.file_type = 4;
    u.fe(ORPHAN_DIR, &ofe, false);

    // docs: FIDs embedded in its File Entry.
    let mut docs = fid(None, 0x0A, ROOT, SS as u32, DOCS);
    docs.extend(fid(Some(cs0_8("notes.txt")), 0, NOTES, SS as u32, DOCS));
    docs.extend(fid(Some(cs0_8("big.bin")), 0, BIG, SS as u32, DOCS));
    docs.extend(fid(Some(cs0_8("link")), 0, LINK, SS as u32, DOCS));
    docs.extend(fid(
        Some(cs0_8("deleted.txt")),
        0x04,
        DELETED,
        SS as u32,
        DOCS,
    ));
    let mut dfe = file_fe(docs.clone(), 3, docs.len() as u64);
    dfe.file_type = 4;
    dfe.extended = true;
    u.fe(DOCS, &dfe, true);

    // Root directory: FIDs in a separate block.
    let mut root = fid(None, 0x0A, ROOT, SS as u32, ROOT_DIR);
    root.extend(fid(Some(cs0_8("hello.txt")), 0, HELLO, SS as u32, ROOT_DIR));
    root.extend(fid(Some(cs0_8("docs")), 0x02, DOCS, SS as u32, ROOT_DIR));
    root.extend(fid(Some(cs0_16("日本語.txt")), 0, UNI, SS as u32, ROOT_DIR));
    root.extend(fid(
        Some(cs0_8("olddir")),
        0x06,
        OLDDIR,
        SS as u32,
        ROOT_DIR,
    ));
    root.extend(fid(
        Some(cs0_8("partial.bin")),
        0x04,
        PARTIAL,
        SS as u32,
        ROOT_DIR,
    ));
    root.extend(fid(Some(cs0_8("reuse.bin")), 0, REUSE, SS as u32, ROOT_DIR));
    u.write_block(ROOT_DIR, &root, true);
    let mut rfe = file_fe(
        short_ad(root.len() as u32, 0, ROOT_DIR),
        0,
        root.len() as u64,
    );
    rfe.file_type = 4;
    rfe.extended = true;
    u.fe(ROOT, &rfe, true);

    UdfFixture {
        image: u.finish(revision),
        notes,
        big,
    }
}

/// A UDF 2.50 volume whose File Set Descriptor and directories live in a metadata
/// partition (map 1) backed by a metadata file in the physical partition (map 0).
pub fn udf_metadata() -> Vec<u8> {
    const META_FE: u32 = 100;
    const META_BASE: u32 = 200;
    const DATA: u32 = 300;
    let mut u = Udf::new("NSR03");
    // Metadata file: 16 blocks at physical 200.
    let mut mf = file_fe(short_ad(16 * SS as u32, 0, META_BASE), 0, 16 * SS as u64);
    mf.file_type = 250;
    u.fe(META_FE, &mf, true);
    // FSD at metadata block 0.
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("Meta FileSet", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 1, 1));
    tag(&mut fsd, 256, 3, 0, 512);
    u.write_block(META_BASE, &fsd, true);
    // meta.txt at metadata block 2, data in the physical partition.
    let data = pattern(3000, 12);
    u.write_block(DATA, &data[..SS], true);
    u.write_block(DATA + 1, &data[SS..], true);
    u.fe_at(
        META_BASE + 2,
        2,
        &file_fe(long_ad(3000, 0, DATA, 0), 1, 3000),
        true,
    );
    // Root at metadata block 1 with embedded FIDs.
    let mut root = fid_p(None, 0x0A, 1, 1, SS as u32, 1);
    root.extend(fid_p(Some(cs0_8("meta.txt")), 0, 2, 1, SS as u32, 1));
    let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
    rfe.file_type = 4;
    rfe.extended = true;
    u.fe_at(META_BASE + 1, 1, &rfe, true);
    for k in 3..16 {
        u.used[(META_BASE + k) as usize] = true;
    }
    let mut phys = vec![1u8, 6];
    phys.extend_from_slice(&1u16.to_le_bytes());
    phys.extend_from_slice(&0u16.to_le_bytes());
    let mut meta = vec![0u8; 64];
    meta[0] = 2;
    meta[1] = 64;
    meta[5..28].copy_from_slice(b"*UDF Metadata Partition");
    meta[36..38].copy_from_slice(&1u16.to_le_bytes());
    meta[38..40].copy_from_slice(&0u16.to_le_bytes());
    meta[40..44].copy_from_slice(&META_FE.to_le_bytes());
    meta[44..48].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    u.finish_with(0x0250, &[phys, meta], (0, 1))
}

// ---------------------------------------------------------------- ISO 9660

pub const ISO_DATE: [u8; 7] = [124, 1, 2, 3, 4, 5, 0];
pub const ISO_MS: i64 = 1_704_164_645_000;

/// A directory record.
pub fn rec(extent: u32, size: u32, flags: u8, ident: &[u8], su: &[u8]) -> Vec<u8> {
    let pad = usize::from(ident.len() & 1 == 0);
    let mut len = 33 + ident.len() + pad + su.len();
    len += len % 2;
    let mut r = vec![0u8; len];
    r[0] = len as u8;
    r[2..6].copy_from_slice(&extent.to_le_bytes());
    r[6..10].copy_from_slice(&extent.to_be_bytes());
    r[10..14].copy_from_slice(&size.to_le_bytes());
    r[14..18].copy_from_slice(&size.to_be_bytes());
    r[18..25].copy_from_slice(&ISO_DATE);
    r[25] = flags;
    r[28..30].copy_from_slice(&1u16.to_le_bytes());
    r[32] = ident.len() as u8;
    r[33..33 + ident.len()].copy_from_slice(ident);
    let s = 33 + ident.len() + pad;
    r[s..s + su.len()].copy_from_slice(su);
    r
}

pub fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

pub fn susp(sig: &[u8; 2], data: &[u8]) -> Vec<u8> {
    let mut v = sig.to_vec();
    v.push((4 + data.len()) as u8);
    v.push(1);
    v.extend_from_slice(data);
    v
}

pub fn both32(v: u32) -> Vec<u8> {
    let mut b = v.to_le_bytes().to_vec();
    b.extend_from_slice(&v.to_be_bytes());
    b
}

pub fn px(mode: u32) -> Vec<u8> {
    let mut d = both32(mode);
    d.extend(both32(1));
    d.extend(both32(1000));
    d.extend(both32(100));
    susp(b"PX", &d)
}

pub fn nm(name: &str) -> Vec<u8> {
    let mut d = vec![0u8];
    d.extend_from_slice(name.as_bytes());
    susp(b"NM", &d)
}

pub struct Iso {
    pub img: Vec<u8>,
}

impl Iso {
    pub fn new(sectors: usize) -> Self {
        Self {
            img: vec![0u8; sectors * SS],
        }
    }

    pub fn put(&mut self, sector: u32, data: &[u8]) {
        let o = sector as usize * SS;
        self.img[o..o + data.len()].copy_from_slice(data);
    }

    pub fn vd(&mut self, sector: u32, ty: u8, joliet: bool, root: &[u8], vol: &str) {
        let mut d = vec![0u8; SS];
        d[0] = ty;
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
        if joliet {
            d[8..18].copy_from_slice(&ucs2("LINUX"));
            let v = ucs2(vol);
            d[40..40 + v.len()].copy_from_slice(&v);
            d[88..91].copy_from_slice(b"%/E");
        } else {
            d[8..13].copy_from_slice(b"LINUX");
            d[40..40 + vol.len()].copy_from_slice(vol.as_bytes());
        }
        let total = (self.img.len() / SS) as u32;
        d[80..88].copy_from_slice(&both32(total));
        d[128..130].copy_from_slice(&2048u16.to_le_bytes());
        d[130..132].copy_from_slice(&2048u16.to_be_bytes());
        d[156..156 + root.len()].copy_from_slice(root);
        d[813..830].copy_from_slice(b"2024010203040512\x00");
        self.put(sector, &d);
    }

    pub fn terminator(&mut self, sector: u32) {
        let mut d = vec![0u8; SS];
        d[0] = 255;
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
        self.put(sector, &d);
    }

    pub fn dir(&mut self, sector: u32, recs: &[Vec<u8>]) {
        let mut d = Vec::new();
        for r in recs {
            d.extend_from_slice(r);
        }
        assert!(d.len() <= SS);
        self.put(sector, &d);
    }
}

pub struct IsoFixture {
    pub image: Vec<u8>,
}

/// ISO 9660 + Joliet: primary names are 8.3, Joliet names Unicode.
pub fn iso_joliet() -> IsoFixture {
    let mut iso = Iso::new(40);
    let hello = b"Hello, ISO!\n";
    let notes = pattern(5000, 9);
    iso.put(30, hello);
    iso.put(31, &notes);
    // Primary tree: root 20, DOCS 22.
    let proot = rec(20, SS as u32, 2, &[0], &[]);
    iso.dir(
        20,
        &[
            proot.clone(),
            rec(20, SS as u32, 2, &[1], &[]),
            rec(30, hello.len() as u32, 0, b"HELLO.TXT;1", &[]),
            rec(22, SS as u32, 2, b"DOCS", &[]),
        ],
    );
    iso.dir(
        22,
        &[
            rec(22, SS as u32, 2, &[0], &[]),
            rec(20, SS as u32, 2, &[1], &[]),
            rec(31, notes.len() as u32, 0, b"NOTES.TXT;1", &[]),
        ],
    );
    // Joliet tree: root 21, docs 23.
    let jroot = rec(21, SS as u32, 2, &[0], &[]);
    iso.dir(
        21,
        &[
            jroot.clone(),
            rec(21, SS as u32, 2, &[1], &[]),
            rec(30, hello.len() as u32, 0, &ucs2("hello.txt;1"), &[]),
            rec(23, SS as u32, 2, &ucs2("docs"), &[]),
        ],
    );
    iso.dir(
        23,
        &[
            rec(23, SS as u32, 2, &[0], &[]),
            rec(21, SS as u32, 2, &[1], &[]),
            rec(31, notes.len() as u32, 0, &ucs2("ñotes – ü.txt;1"), &[]),
        ],
    );
    iso.vd(16, 1, false, &proot, "BIBISO");
    iso.vd(17, 2, true, &jroot, "Bib Jöliet");
    iso.terminator(18);
    IsoFixture { image: iso.img }
}

/// ISO 9660 + Rock Ridge with a multi-extent file and a symlink.
pub fn iso_rock_ridge() -> IsoFixture {
    let mut iso = Iso::new(48);
    let part1 = pattern(SS, 10);
    let part2 = pattern(700, 11);
    iso.put(30, &part1);
    iso.put(32, &part2);
    let readme = b"rock ridge readme";
    iso.put(34, readme);
    let mut sp = susp(b"SP", &[0xBE, 0xEF, 0]);
    sp.extend(susp(
        b"ER",
        &[
            10, 0, 0, 1, b'R', b'R', b'I', b'P', b'_', b'1', b'9', b'9', b'1', b'A',
        ],
    ));
    sp.extend(px(0o040_755));
    let root_dot = rec(20, SS as u32, 2, &[0], &sp);
    let mut tf = vec![0x06u8];
    tf.extend_from_slice(&ISO_DATE);
    tf.extend_from_slice(&ISO_DATE);
    let mut readme_su = nm("Read Me (long name).txt");
    readme_su.extend(px(0o100_644));
    readme_su.extend(susp(b"TF", &tf));
    let mut big1 = nm("big.bin");
    big1.extend(px(0o100_600));
    let mut sl = px(0o120_777);
    sl.extend(nm("link"));
    // Symlink "../docs/x": components ".." (flag 4), "docs", "x".
    sl.extend(susp(
        b"SL",
        &[0, 4, 0, 0, 4, b'd', b'o', b'c', b's', 0, 1, b'x'],
    ));
    iso.dir(
        20,
        &[
            root_dot.clone(),
            rec(20, SS as u32, 2, &[1], &[]),
            rec(34, readme.len() as u32, 0, b"README.TXT;1", &readme_su),
            rec(30, SS as u32, 0x80, b"BIG.BIN;1", &big1),
            rec(32, part2.len() as u32, 0, b"BIG.BIN;1", &[]),
            rec(0, 0, 0, b"LINK.;1", &sl),
        ],
    );
    let root = rec(20, SS as u32, 2, &[0], &[]);
    iso.vd(16, 1, false, &root, "BIBRR");
    iso.terminator(17);
    IsoFixture { image: iso.img }
}
