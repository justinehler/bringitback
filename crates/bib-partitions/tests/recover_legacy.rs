//! Lost-partition scanner: classic HFS (pure and HFS+ wrapper), bcachefs, ReiserFS and
//! JFS on synthetic disks laid out like their real formatters (`hformat`,
//! `mkfs.hfsplus -w`, `bcachefs format`, `mkreiserfs`, `jfs_mkfs`) leave them.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use bib_io::MemoryBlockDevice;
use bib_partitions::gpt::{self, crc32, Guid};
use bib_partitions::{
    scan_lost_partitions, PartitionScanOptions, PartitionTypeHint, RecoveredFsKind,
    RecoveredPartition,
};

const MIB: usize = 1 << 20;
const SS: usize = 512;
const DISK: usize = 32 * MIB;

fn put(d: &mut [u8], off: usize, b: &[u8]) {
    d[off..off + b.len()].copy_from_slice(b);
}
fn put16(d: &mut [u8], off: usize, v: u16) {
    put(d, off, &v.to_le_bytes());
}
fn put32(d: &mut [u8], off: usize, v: u32) {
    put(d, off, &v.to_le_bytes());
}
fn put64(d: &mut [u8], off: usize, v: u64) {
    put(d, off, &v.to_le_bytes());
}
fn put16be(d: &mut [u8], off: usize, v: u16) {
    put(d, off, &v.to_be_bytes());
}
fn put32be(d: &mut [u8], off: usize, v: u32) {
    put(d, off, &v.to_be_bytes());
}

// ------------------------------------------------------------------ classic HFS

const HFS_BS: usize = 2048;
const HFS_ALLOC_START: usize = 5;
const HFS_WRAP_EMBED_START: usize = 20;
const HFS_WRAP_EMBED_BLOCKS: usize = 1000;

/// An MDB for a volume of `len` bytes; the last allocation block ends 512 bytes before
/// the alternate MDB's sector pair, like `hformat` on a size that is not a whole number
/// of blocks.
fn hfs_mdb(len: usize, name: &str, wrapper: bool) -> [u8; 512] {
    let mut m = [0u8; 512];
    let total = (len - HFS_ALLOC_START * 512 - 1024) / HFS_BS;
    put(&mut m, 0, b"BD");
    put32be(&mut m, 2, 0xC0FF_EE00);
    put32be(&mut m, 6, 0xC0FF_EE10);
    put16be(&mut m, 14, 3);
    put16be(&mut m, 18, total as u16);
    put32be(&mut m, 20, HFS_BS as u32);
    put32be(&mut m, 24, 4 * HFS_BS as u32);
    put16be(&mut m, 28, HFS_ALLOC_START as u16);
    put32be(&mut m, 30, 16);
    put16be(&mut m, 34, (total - 20) as u16);
    m[36] = name.len() as u8;
    put(&mut m, 37, name.as_bytes());
    // Extents overflow file: blocks 0..4; catalog: blocks 4..12.
    put32be(&mut m, 130, 4 * HFS_BS as u32);
    put16be(&mut m, 134, 0);
    put16be(&mut m, 136, 4);
    put32be(&mut m, 146, 8 * HFS_BS as u32);
    put16be(&mut m, 150, 4);
    put16be(&mut m, 152, 8);
    if wrapper {
        put(&mut m, 124, b"H+");
        put16be(&mut m, 126, HFS_WRAP_EMBED_START as u16);
        put16be(&mut m, 128, HFS_WRAP_EMBED_BLOCKS as u16);
    }
    m
}

fn hfs_block(p: usize, blk: usize) -> usize {
    p + HFS_ALLOC_START * 512 + blk * HFS_BS
}

fn hfs(d: &mut [u8], p: usize, len: usize) {
    let m = hfs_mdb(len, "classic", false);
    put(d, p + 1024, &m);
    put(d, p + len - 1024, &m);
    // Catalog B-tree header node (512-byte nodes).
    let n = hfs_block(p, 4);
    d[n + 8] = 1;
    put16be(d, n + 10, 3);
    put16be(d, n + 32, 512);
}

fn hfs_wrapper(d: &mut [u8], p: usize, len: usize) {
    let m = hfs_mdb(len, "wrapped", true);
    put(d, p + 1024, &m);
    put(d, p + len - 1024, &m);
    // Embedded HFS+ volume.
    let e = hfs_block(p, HFS_WRAP_EMBED_START);
    let elen = HFS_WRAP_EMBED_BLOCKS * HFS_BS;
    let mut vh = [0u8; 512];
    put(&mut vh, 0, b"H+\0\x04");
    put32be(&mut vh, 16, 0xBEEF_0001);
    put32be(&mut vh, 40, 4096);
    put32be(&mut vh, 44, (elen / 4096) as u32);
    put(&mut vh, 104, &[0x66; 8]);
    put32be(&mut vh, 288, 3);
    put(d, e + 1024, &vh);
    put(d, e + elen - 1024, &vh);
    let node = e + 3 * 4096;
    d[node + 8] = 1;
    put16be(d, node + 10, 3);
    put16be(d, node + 32, 4096);
}

// ------------------------------------------------------------------ bcachefs

const BCHFS_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9, 0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
];

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Superblock copy at `sector` of a one-device bcachefs of `len` bytes
/// (`crc32c_nonzero` checksum, superblock copies at sectors 8, 2056 and 14336).
fn bch_sb(len: usize, sector: u64) -> Vec<u8> {
    let field = 16 + 120;
    let size = 752 + field;
    let mut sb = vec![0u8; size];
    put16(&mut sb, 16, 1027);
    put16(&mut sb, 18, 1027);
    put(&mut sb, 24, &BCHFS_MAGIC);
    put(&mut sb, 40, &[0xB1; 16]);
    put(&mut sb, 56, &[0xB2; 16]);
    put(&mut sb, 72, b"bchvol");
    put64(&mut sb, 104, sector);
    put64(&mut sb, 112, 1);
    put16(&mut sb, 120, 8);
    sb[122] = 0;
    sb[123] = 1;
    put32(&mut sb, 124, (field / 8) as u32);
    put64(&mut sb, 144, 1 << 2); // BCH_SB_CSUM_TYPE = crc32c_nonzero
    put(&mut sb, 240, &BCHFS_MAGIC);
    sb[257] = 11;
    sb[258] = 3;
    for (i, s) in [8u64, 2056, 14_336].iter().enumerate() {
        put64(&mut sb, 264 + 8 * i, *s);
    }
    // members_v2: one 120-byte member, 128 KiB buckets.
    let f = 752;
    put32(&mut sb, f, (field / 8) as u32);
    put32(&mut sb, f + 4, 11);
    put16(&mut sb, f + 8, 120);
    put(&mut sb, f + 16, &[0xB3; 16]);
    put64(&mut sb, f + 16 + 16, (len / (128 * 1024)) as u64);
    put16(&mut sb, f + 16 + 26, 256);
    let c = crc32c(&sb[16..]);
    put64(&mut sb, 0, u64::from(c));
    sb
}

fn bcachefs(d: &mut [u8], p: usize, len: usize) {
    put(d, p + 7 * 512, &bch_sb(len, 8)[240..752]);
    for s in [8u64, 2056, 14_336] {
        put(d, p + s as usize * 512, &bch_sb(len, s));
    }
}

// ------------------------------------------------------------------ ReiserFS

const REISER_BS: usize = 4096;

/// A ReiserFS 3.6 superblock (3.5 when `old`) for `len` bytes.
fn reiser_sb(len: usize, old: bool) -> [u8; 512] {
    let mut b = [0u8; 512];
    put32(&mut b, 0, (len / REISER_BS) as u32);
    put32(&mut b, 4, 900);
    put32(&mut b, 8, 100); // root block
    put32(&mut b, 12, 18); // journal start
    put32(&mut b, 20, 512); // journal size
    put32(&mut b, 24, 1024);
    put32(&mut b, 28, 0x1234_5678); // journal magic
    put16(&mut b, 44, REISER_BS as u16);
    put16(&mut b, 50, 1);
    if old {
        put(&mut b, 52, b"ReIsErFs");
    } else {
        put(&mut b, 52, b"ReIsEr2Fs");
        put16(&mut b, 72, 2);
        put(&mut b, 84, &[0xE1; 16]);
        put(&mut b, 100, b"reiservol");
    }
    put32(&mut b, 64, 3);
    put16(&mut b, 68, 2); // tree height
    put16(&mut b, 70, 1);
    b
}

fn reiserfs(d: &mut [u8], p: usize, len: usize, old: bool) {
    let sb_off = if old { 8192 } else { 65_536 };
    let sb = reiser_sb(len, old);
    put(d, p + sb_off, &sb);
    let blk = |n: usize| p + n * REISER_BS;
    // Root (internal node at level 2), journal header, first bitmap block.
    put16(d, blk(100), 2);
    put16(d, blk(100) + 2, 3);
    put16(d, blk(100) + 4, 1000);
    put(d, blk(18 + 512) + 12, &sb[12..44]);
    let bitmap = sb_off / REISER_BS + 1;
    for i in 0..=bitmap {
        d[blk(bitmap) + i / 8] |= 1 << (i % 8);
    }
}

// ------------------------------------------------------------------ JFS

fn pxd(len: u32, addr: u64) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&(((addr >> 32) as u32) << 24 | len).to_le_bytes());
    b[4..].copy_from_slice(&(addr as u32).to_le_bytes());
    b
}

/// `jfs_mkfs` layout: superblocks at 32 and 60 KiB, the aggregate inode table at 44 KiB
/// (secondary at block 25), and an inline log plus fsck area after `s_size`.
fn jfs(d: &mut [u8], p: usize, len: usize) {
    let blocks = (len / 4096) as u64;
    let mut sb = [0u8; 512];
    put(&mut sb, 0, b"JFS1");
    put32(&mut sb, 4, 1);
    put64(&mut sb, 8, (blocks - 20) * 8);
    put32(&mut sb, 16, 4096);
    put16(&mut sb, 20, 12);
    put16(&mut sb, 22, 3);
    put32(&mut sb, 24, 512);
    put16(&mut sb, 28, 9);
    put32(&mut sb, 32, 8192);
    put32(&mut sb, 36, 0x1020_0900);
    put(&mut sb, 48, &pxd(4, 25));
    put(&mut sb, 72, &pxd(16, blocks - 16));
    put(&mut sb, 80, &pxd(4, blocks - 20));
    put(&mut sb, 136, &[0x4A; 16]);
    put(&mut sb, 152, b"jfsvol");
    put(d, p + 0x8000, &sb);
    put(d, p + 0xF000, &sb);
    for table in [p + 0xB000, p + 25 * 4096] {
        for i in 1..4u32 {
            let o = table + i as usize * 512;
            put32(d, o, 0x6B1D_7ECE);
            put32(d, o + 4, 1);
            put32(d, o + 8, i);
        }
    }
}

// ------------------------------------------------------------------ disk

struct Expect {
    kind: RecoveredFsKind,
    start: usize,
    len: usize,
    label: Option<&'static str>,
}

fn layout() -> Vec<Expect> {
    use RecoveredFsKind as K;
    let e = |kind, start_mib: usize, len_mib: usize, label| Expect {
        kind,
        start: start_mib * MIB,
        len: len_mib * MIB,
        label,
    };
    vec![
        e(K::Hfs, 1, 4, Some("classic")),
        e(K::HfsPlus, 5, 4, Some("wrapped")),
        e(K::Bcachefs, 9, 8, Some("bchvol")),
        e(K::ReiserFs, 17, 4, Some("reiservol")),
        e(K::Jfs, 21, 4, Some("jfsvol")),
        e(K::ReiserFs, 25, 4, None),
    ]
}

fn build_disk() -> Vec<u8> {
    let mut d = vec![0u8; DISK];
    for (i, x) in layout().iter().enumerate() {
        let (p, l) = (x.start, x.len);
        match i {
            0 => hfs(&mut d, p, l),
            1 => hfs_wrapper(&mut d, p, l),
            2 => bcachefs(&mut d, p, l),
            3 => reiserfs(&mut d, p, l, false),
            4 => jfs(&mut d, p, l),
            _ => reiserfs(&mut d, p, l, true),
        }
    }
    d
}

/// Writes a GPT listing `parts` and then wipes it (and the protective MBR).
fn write_and_wipe_gpt(disk: &mut [u8], parts: &[(usize, usize)]) {
    let sectors = (disk.len() / SS) as u64;
    let mut entries = vec![0u8; 128 * 128];
    for (i, (s, l)) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&gpt::LINUX_FILESYSTEM_GUID.0);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&((s / SS) as u64).to_le_bytes());
        e[40..48].copy_from_slice(&(((s + l) / SS - 1) as u64).to_le_bytes());
    }
    let mut h = vec![0u8; SS];
    h[0..8].copy_from_slice(gpt::GPT_SIGNATURE);
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&1u64.to_le_bytes());
    h[32..40].copy_from_slice(&(sectors - 1).to_le_bytes());
    h[56..72].copy_from_slice(&Guid([0xAB; 16]).0);
    h[72..80].copy_from_slice(&2u64.to_le_bytes());
    h[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
    let crc = crc32(&h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    disk[SS..2 * SS].copy_from_slice(&h);
    disk[2 * SS..2 * SS + entries.len()].copy_from_slice(&entries);
    // ... and the table is lost.
    disk[..MIB].fill(0);
    let n = disk.len();
    disk[n - MIB..].fill(0);
}

fn scan(d: Vec<u8>, opts: &PartitionScanOptions) -> Vec<RecoveredPartition> {
    let dev = MemoryBlockDevice::new(d);
    let r = scan_lost_partitions(&dev, opts, |p| assert!(p.bytes_done <= p.bytes_total)).unwrap();
    assert!(!r.cancelled);
    r.partitions
}

fn find(found: &[RecoveredPartition], x: &Expect) -> RecoveredPartition {
    found
        .iter()
        .find(|p| p.offset_bytes == x.start as u64 && p.kind == x.kind)
        .unwrap_or_else(|| {
            panic!(
                "{:?} at {} MiB not found in {found:#?}",
                x.kind,
                x.start / MIB
            )
        })
        .clone()
}

fn assert_found(found: &[RecoveredPartition], expect: &[Expect]) {
    for x in expect {
        let hit = find(found, x);
        assert_eq!(hit.len_bytes, x.len as u64, "{:?} length: {hit:?}", x.kind);
        assert!(hit.len_exact, "{hit:?}");
        assert_eq!(hit.label.as_deref(), x.label, "{:?} label", x.kind);
        assert!(hit.nested_in.is_none(), "{hit:?}");
        assert!(hit.confidence >= 75, "{hit:?}");
    }
}

fn assert_exactly(found: &[RecoveredPartition], expect: &[Expect]) {
    assert_found(found, expect);
    let top: Vec<_> = found.iter().filter(|p| p.nested_in.is_none()).collect();
    assert_eq!(
        top.len(),
        expect.len(),
        "unexpected extra partitions: {top:#?}"
    );
}

fn wiped_disk() -> Vec<u8> {
    let mut d = build_disk();
    let parts: Vec<_> = layout().iter().map(|x| (x.start, x.len)).collect();
    write_and_wipe_gpt(&mut d, &parts);
    d
}

#[test]
fn smart_scan_finds_hfs_bcachefs_reiserfs_and_jfs() {
    let found = scan(wiped_disk(), &PartitionScanOptions::default());
    assert_exactly(&found, &layout());
    let l = layout();
    let hfs = find(&found, &l[0]);
    assert_eq!(hfs.block_size, Some(HFS_BS as u32));
    assert_eq!(hfs.type_hint, PartitionTypeHint::HfsPlus);
    assert!(hfs.evidence.iter().any(|e| e == "catalog header node"));
    assert!(
        hfs.evidence
            .iter()
            .any(|e| e == "both master directory blocks"),
        "the alternate MDB sits after a 512-byte slack: {hfs:?}"
    );
    let wrap = find(&found, &l[1]);
    assert!(wrap.evidence.iter().any(|e| e == "HFS wrapper"), "{wrap:?}");
    assert_eq!(wrap.uuid.as_deref(), Some("6666666666666666"));
    assert_eq!(wrap.block_size, Some(4096));
    let bch = find(&found, &l[2]);
    assert_eq!(
        bch.uuid.as_deref(),
        Some("b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2")
    );
    assert_eq!(bch.type_hint, PartitionTypeHint::LinuxFilesystem);
    assert!(bch.evidence.iter().any(|e| e == "superblock checksum"));
    assert!(bch.confidence >= 90);
    let reiser = find(&found, &l[3]);
    assert_eq!(
        reiser.uuid.as_deref(),
        Some("e1e1e1e1-e1e1-e1e1-e1e1-e1e1e1e1e1e1")
    );
    for ev in ["root node", "journal header", "bitmap"] {
        assert!(reiser.evidence.iter().any(|e| e == ev), "{reiser:?}");
    }
    let jfs = find(&found, &l[4]);
    assert_eq!(jfs.block_size, Some(4096));
    assert_eq!(
        jfs.uuid.as_deref(),
        Some("4a4a4a4a-4a4a-4a4a-4a4a-4a4a4a4a4a4a")
    );
    assert!(jfs.confidence >= 90, "{jfs:?}");
    let old = find(&found, &l[5]);
    assert_eq!(old.evidence[0], "superblock (3.5 location)");
    assert!(old.uuid.is_none());
}

#[test]
fn deep_scan_merges_backup_structures_and_the_embedded_hfsplus_volume() {
    let found = scan(wiped_disk(), &PartitionScanOptions::deep(512));
    // The embedded HFS+ volume header of the wrapper is absorbed, not a partition.
    assert_exactly(&found, &layout());
    let l = layout();
    let hfs = find(&found, &l[0]);
    assert!(
        hfs.evidence
            .iter()
            .any(|e| e == "alternate master directory block"),
        "{hfs:?}"
    );
    let bch = find(&found, &l[2]);
    assert!(
        bch.evidence.iter().any(|e| e == "backup superblock"),
        "{bch:?}"
    );
    let jfs = find(&found, &l[4]);
    assert!(
        jfs.evidence.iter().any(|e| e == "secondary superblock"),
        "{jfs:?}"
    );
}

#[test]
fn backup_structures_locate_filesystems_whose_primaries_are_destroyed() {
    let mut d = wiped_disk();
    let l = layout();
    let p = |i: usize| l[i].start;
    d[p(0) + 1024..p(0) + 1536].fill(0); // HFS primary MDB -> alternate MDB
    d[p(1) + 1024..p(1) + 1536].fill(0); // wrapper primary MDB -> alternate MDB
    d[p(2)..p(2) + 8192].fill(0); // bcachefs layout + primary sb -> layout copies
    d[p(3)..p(3) + 65_536].fill(0); // ReiserFS boot area (no superblock copy exists)
    d[p(4)..p(4) + 0xC000].fill(0); // JFS primary sb + primary AIT -> secondary + AIT2

    let deep = scan(d.clone(), &PartitionScanOptions::deep(512));
    assert_exactly(&deep, &l);
    let hfs = find(&deep, &l[0]);
    assert_eq!(hfs.evidence[0], "alternate master directory block");
    let jfs = find(&deep, &l[4]);
    assert_eq!(jfs.evidence[0], "secondary superblock");
    assert!(jfs.evidence.iter().any(|e| e == "aggregate inode table"));
    let bch = find(&deep, &l[2]);
    assert!(
        bch.evidence.iter().all(|e| e != "primary superblock"),
        "{bch:?}"
    );

    // A smart scan reaches the backups that sit in its probe windows: bcachefs's
    // second superblock (1 MiB + 4 KiB) and the JFS secondary superblock (60 KiB).
    let smart = scan(d, &PartitionScanOptions::default());
    let reachable: Vec<Expect> = layout().into_iter().skip(2).take(3).collect();
    assert_found(&smart, &reachable);
}

#[test]
fn magics_in_noise_and_unconfirmed_structures_are_rejected() {
    let mut d = vec![0u8; 8 * MIB];
    let mut x = 0x0DDB_A11C_AFE5_EED5u64;
    for b in &mut d[..6 * MIB] {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    // Every magic at every place it is looked for, surrounded by garbage.
    for m in 0..6 {
        let o = m * MIB;
        put(&mut d, o + 1024, b"BD");
        put(&mut d, o + 4096 + 24, &BCHFS_MAGIC);
        put(&mut d, o + 4096 + 240, &BCHFS_MAGIC);
        put(&mut d, o + 0x8000, b"JFS1");
        put(&mut d, o + 0xF000, b"JFS1");
        put(&mut d, o + 65_536 + 52, b"ReIsEr2Fs");
        put(&mut d, o + 8192 + 52, b"ReIsErFs");
        put(&mut d, o + 512 * 1024, b"BD");
        put(&mut d, o + 512 * 1024 + 24, &BCHFS_MAGIC);
    }
    // Structurally valid but unconfirmed: a bcachefs superblock whose checksum is wrong
    // and has no other copy; a ReiserFS superblock with no root node, journal header or
    // bitmap where it says.
    let mut sb = bch_sb(MIB, 8);
    sb[200] ^= 1;
    put(&mut d, 6 * MIB + 4096, &sb);
    put(&mut d, 6 * MIB + 65_536, &reiser_sb(MIB, false));
    let found = scan(d.clone(), &PartitionScanOptions::deep(512));
    assert!(found.is_empty(), "{found:#?}");
    let found = scan(d, &PartitionScanOptions::default());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn new_kinds_have_names_type_hints_and_stable_serde_names() {
    use RecoveredFsKind as K;
    for (k, name, json) in [
        (K::Hfs, "HFS", "\"hfs\""),
        (K::Bcachefs, "bcachefs", "\"bcachefs\""),
        (K::ReiserFs, "ReiserFS", "\"reiser_fs\""),
        (K::Jfs, "JFS", "\"jfs\""),
    ] {
        assert_eq!(k.name(), name);
        assert_eq!(serde_json::to_string(&k).unwrap(), json);
        assert_eq!(serde_json::from_str::<K>(json).unwrap(), k);
    }
    assert_eq!(K::Hfs.type_hint(), PartitionTypeHint::HfsPlus);
    assert_eq!(K::Jfs.type_hint(), PartitionTypeHint::LinuxFilesystem);
    let found = scan(wiped_disk(), &PartitionScanOptions::default());
    let info = found[0].to_partition_info(1);
    assert_eq!(info.type_code, "HFS");
}
