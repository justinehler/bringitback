//! A synthetic ext4 `bigalloc` volume built byte by byte (no e2fsprogs needed): 4 KiB
//! blocks in 16 KiB clusters, so one allocation-bitmap bit covers four blocks, over two
//! block groups of 256 clusters each.
//!
//! It holds live files in both groups and a subdirectory, two deleted files whose names
//! survive in directory slack (one with its cluster freed, one with its cluster reused),
//! an orphaned extent-tree leaf in a free cluster of the second group (only the orphan
//! sweep can find it), and a stale leaf in the unused tail of an allocated cluster
//! (which the sweep must leave alone).
//!
//! Regression tests for the orphan sweep reading ext4's per-cluster block bitmap as if
//! it had one bit per block: blocks past the cluster count were never inspected, and
//! blocks were judged by the bit of an unrelated cluster.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;

use bib_fs::conformance::{self, SweepCheck};
use bib_fs::{
    AllocationBitmap, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry, MountedFs,
    RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use fs_ext::{ExtDriver, ExtFs};

const BS: usize = 4096;
/// Blocks per cluster (`s_log_cluster_size` 4 over `s_log_block_size` 2).
const RATIO: u64 = 4;
const CLUSTER: u64 = BS as u64 * RATIO;
/// `s_clusters_per_group`.
const CPG: u64 = 256;
/// `s_blocks_per_group`.
const BPG: u64 = CPG * RATIO;
const GROUPS: u64 = 2;
const BLOCKS: u64 = BPG * GROUPS;
const IPG: u32 = 64;
const ISZ: usize = 256;
const MTIME: u32 = 1_700_000_000;
const DTIME: u32 = 1_700_000_500;

// Data placement (block numbers; cluster = block / 4).
const ROOT_BLK: u64 = 8; // cluster 2
const SMALL_BLK: u64 = 12; // cluster 3, whose blocks 13..15 small.txt does not use
const STALE_LEAF_BLK: u64 = 13; // in the tail of allocated cluster 3
const BIG_RUNS: [(u64, u64, u64); 2] = [(0, 16, 4), (4, 28, 2)]; // clusters 4 and 7
const DOCS_BLK: u64 = 32; // cluster 8
const NOTE_BLK: u64 = 36; // cluster 9
const GONE_BLK: u64 = 40; // cluster 10, freed by the deletion
const REUSED_BLK: u64 = 44; // cluster 11, allocated again after the deletion
const FAR_BLK: u64 = 1100; // group 1, cluster 275
const LEAF_BLK: u64 = 1600; // group 1, cluster 400 (free)
const LEAF_DATA: u64 = 1700; // cluster 425 (free)
const LEAF_LEN: u64 = 3;
const STALE_DATA: u64 = 1800; // cluster 450 (free)

// Inodes.
const ROOT: u32 = 2;
const SMALL: u32 = 12;
const GONE: u32 = 13;
const BIG: u32 = 14;
const DOCS: u32 = 15;
const NOTE: u32 = 16;
const REUSED: u32 = 17;
const FAR: u32 = 66; // in group 1's inode table

const SMALL_TEXT: &[u8] = b"bigalloc small file\n";
const BIG_SIZE: usize = 5 * BS + 100;
const NOTE_SIZE: usize = 3000;
const GONE_SIZE: usize = 10_000;
const REUSED_SIZE: usize = 5000;
const FAR_SIZE: usize = 9000;

/// Clusters in use: group metadata (blocks 0..8 of each group), the live files and
/// directories, and the reused cluster.
const ALLOCATED: [u64; 12] = [0, 1, 2, 3, 4, 7, 8, 9, 11, 256, 257, 275];

/// Deterministic pseudo-random content.
fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

fn put16(img: &mut [u8], off: usize, v: u16) {
    img[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(img: &mut [u8], off: usize, v: u32) {
    img[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn at(block: u64) -> usize {
    block as usize * BS
}

/// `(block bitmap, inode bitmap, inode table)` of group `g`, after its superblock
/// (copy) and group descriptor table.
fn group_meta(g: u64) -> (u64, u64, u64) {
    let base = g * BPG;
    (base + 2, base + 3, base + 4)
}

fn superblock(group: u16) -> Vec<u8> {
    let mut sb = vec![0u8; 1024];
    let free_clusters = GROUPS * CPG - ALLOCATED.len() as u64;
    put32(&mut sb, 0x00, IPG * GROUPS as u32); // s_inodes_count
    put32(&mut sb, 0x04, BLOCKS as u32); // s_blocks_count_lo
    put32(&mut sb, 0x0C, (free_clusters * RATIO) as u32); // s_free_blocks_count_lo
    put32(&mut sb, 0x10, IPG * GROUPS as u32 - 16); // s_free_inodes_count
    put32(&mut sb, 0x14, 0); // s_first_data_block
    put32(&mut sb, 0x18, 2); // s_log_block_size: 4 KiB
    put32(&mut sb, 0x1C, 4); // s_log_cluster_size: 16 KiB
    put32(&mut sb, 0x20, BPG as u32); // s_blocks_per_group
    put32(&mut sb, 0x24, CPG as u32); // s_clusters_per_group
    put32(&mut sb, 0x28, IPG); // s_inodes_per_group
    put32(&mut sb, 0x2C, MTIME); // s_mtime
    put32(&mut sb, 0x30, MTIME); // s_wtime
    put16(&mut sb, 0x38, 0xEF53); // s_magic
    put16(&mut sb, 0x3A, 1); // s_state: clean
    put32(&mut sb, 0x4C, 1); // s_rev_level: dynamic
    put32(&mut sb, 0x54, 11); // s_first_ino
    put16(&mut sb, 0x58, ISZ as u16); // s_inode_size
    put16(&mut sb, 0x5A, group); // s_block_group_nr
    put32(&mut sb, 0x60, 0x0002 | 0x0040); // incompat: filetype, extent
    put32(&mut sb, 0x64, 0x0001 | 0x0002 | 0x0200); // ro_compat: sparse_super, large_file, bigalloc
    sb[0x68..0x78].copy_from_slice(&[0x5B; 16]); // s_uuid
    sb[0x78..0x86].copy_from_slice(b"synth-bigalloc"); // s_volume_name
    put32(&mut sb, 0x108, MTIME); // s_mkfs_time
    sb
}

/// Group descriptor table (32-byte descriptors).
fn gdt() -> Vec<u8> {
    let mut b = vec![0u8; BS];
    for g in 0..GROUPS {
        let (bb, ib, it) = group_meta(g);
        let d = g as usize * 32;
        put32(&mut b, d, bb as u32);
        put32(&mut b, d + 4, ib as u32);
        put32(&mut b, d + 8, it as u32);
        let used = ALLOCATED.iter().filter(|&&c| c / CPG == g).count() as u64;
        put16(&mut b, d + 0xC, (CPG - used) as u16); // free clusters
        put16(
            &mut b,
            d + 0xE,
            if g == 0 {
                (IPG - 15) as u16
            } else {
                (IPG - 1) as u16
            },
        );
        put16(&mut b, d + 0x10, if g == 0 { 2 } else { 0 }); // directories
    }
    b
}

/// Sets bit `bit` of the LSB-first bitmap in block `blk`.
fn set_bit(img: &mut [u8], blk: u64, bit: u64) {
    img[at(blk) + (bit / 8) as usize] |= 1 << (bit % 8);
}

/// An inode with an in-inode extent tree (depth 0) mapping `runs` of
/// `(logical, physical, len)` blocks.
fn put_inode(
    img: &mut [u8],
    ino: u32,
    mode: u16,
    size: usize,
    links: u16,
    dtime: u32,
    runs: &[(u64, u64, u64)],
) {
    let g = u64::from((ino - 1) / IPG);
    let idx = ((ino - 1) % IPG) as usize;
    let off = at(group_meta(g).2) + idx * ISZ;
    let i = &mut img[off..off + ISZ];
    put16(i, 0x00, mode);
    put32(i, 0x04, size as u32);
    for t in [0x08, 0x0C, 0x10] {
        put32(i, t, MTIME); // atime, ctime, mtime
    }
    put32(i, 0x14, dtime);
    put16(i, 0x1A, links);
    // i_blocks in 512-byte sectors: whole clusters are charged with bigalloc.
    let clusters: u64 = runs.iter().map(|r| r.2.div_ceil(RATIO)).sum();
    put32(i, 0x1C, (clusters * CLUSTER / 512) as u32);
    put32(i, 0x20, 0x0008_0000); // EXT4_EXTENTS_FL
    write_extents(&mut i[0x28..0x28 + 60], 4, runs);
    put16(i, 0x80, 32); // i_extra_isize
}

/// An extent header (depth 0) with room for `max` entries, then `runs`.
fn write_extents(node: &mut [u8], max: u16, runs: &[(u64, u64, u64)]) {
    put16(node, 0, 0xF30A);
    put16(node, 2, runs.len() as u16);
    put16(node, 4, max);
    put16(node, 6, 0);
    for (k, &(logical, physical, len)) in runs.iter().enumerate() {
        let e = 12 + k * 12;
        put32(node, e, logical as u32);
        put16(node, e + 4, len as u16);
        put16(node, e + 6, 0);
        put32(node, e + 8, physical as u32);
    }
}

/// A directory entry; returns the offset after it.
fn dirent(block: &mut [u8], off: usize, ino: u32, rec_len: usize, ft: u8, name: &str) -> usize {
    put32(block, off, ino);
    put16(block, off + 4, rec_len as u16);
    block[off + 6] = name.len() as u8;
    block[off + 7] = ft;
    block[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    off + rec_len
}

const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
const S_IFREG: u16 = 0x8000 | 0o644;
const S_IFDIR: u16 = 0x4000 | 0o755;

fn write_data(img: &mut [u8], runs: &[(u64, u64, u64)], data: &[u8]) {
    for &(logical, physical, len) in runs {
        let from = (logical as usize * BS).min(data.len());
        let to = ((logical + len) as usize * BS).min(data.len());
        img[at(physical)..at(physical) + (to - from)].copy_from_slice(&data[from..to]);
    }
}

/// The synthetic bigalloc image.
fn build() -> Vec<u8> {
    let mut img = vec![0u8; BLOCKS as usize * BS];
    // Superblock, its backup in group 1 (sparse_super) and both descriptor tables.
    img[1024..2048].copy_from_slice(&superblock(0));
    img[at(BPG)..at(BPG) + 1024].copy_from_slice(&superblock(1));
    let table = gdt();
    img[at(1)..at(2)].copy_from_slice(&table);
    img[at(BPG + 1)..at(BPG + 2)].copy_from_slice(&table);

    // Bitmaps: bits past the group are padded with ones, as mke2fs does.
    for g in 0..GROUPS {
        let (bb, ib, _) = group_meta(g);
        img[at(bb) + (CPG / 8) as usize..at(bb + 1)].fill(0xFF);
        img[at(ib) + (IPG / 8) as usize..at(ib + 1)].fill(0xFF);
    }
    for c in ALLOCATED {
        set_bit(&mut img, group_meta(c / CPG).0, c % CPG);
    }
    let used_inodes = (1..=SMALL).chain([BIG, DOCS, NOTE, FAR]);
    for ino in used_inodes {
        let g = u64::from((ino - 1) / IPG);
        set_bit(&mut img, group_meta(g).1, u64::from((ino - 1) % IPG));
    }

    // Root: ".", "..", small.txt (with deleted gone.bin in its slack), big.bin (with
    // deleted reused.bin in its slack), docs/, far.bin.
    put_inode(&mut img, ROOT, S_IFDIR, BS, 3, 0, &[(0, ROOT_BLK, 1)]);
    {
        let b = &mut img[at(ROOT_BLK)..at(ROOT_BLK + 1)];
        let o = dirent(b, 0, ROOT, 12, FT_DIR, ".");
        let o = dirent(b, o, ROOT, 12, FT_DIR, "..");
        let o = dirent(b, o, SMALL, 20 + 16, FT_REG, "small.txt");
        dirent(b, o - 16, GONE, 16, FT_REG, "gone.bin");
        let o = dirent(b, o, BIG, 16 + 20, FT_REG, "big.bin");
        dirent(b, o - 20, REUSED, 20, FT_REG, "reused.bin");
        let o = dirent(b, o, DOCS, 12, FT_DIR, "docs");
        dirent(b, o, FAR, BS - o, FT_REG, "far.bin");
    }
    put_inode(&mut img, DOCS, S_IFDIR, BS, 2, 0, &[(0, DOCS_BLK, 1)]);
    {
        let b = &mut img[at(DOCS_BLK)..at(DOCS_BLK + 1)];
        let o = dirent(b, 0, DOCS, 12, FT_DIR, ".");
        let o = dirent(b, o, ROOT, 12, FT_DIR, "..");
        dirent(b, o, NOTE, BS - o, FT_REG, "note.txt");
    }

    let files = [
        (SMALL, SMALL_TEXT.to_vec(), vec![(0, SMALL_BLK, 1)], 0),
        (BIG, content(1, BIG_SIZE), BIG_RUNS.to_vec(), 0),
        (NOTE, content(2, NOTE_SIZE), vec![(0, NOTE_BLK, 1)], 0),
        (FAR, content(3, FAR_SIZE), vec![(0, FAR_BLK, 3)], 0),
        (GONE, content(4, GONE_SIZE), vec![(0, GONE_BLK, 3)], DTIME),
        (
            REUSED,
            content(5, REUSED_SIZE),
            vec![(0, REUSED_BLK, 2)],
            DTIME,
        ),
    ];
    for (ino, data, runs, dtime) in &files {
        let links = if *dtime == 0 { 1 } else { 0 };
        put_inode(&mut img, *ino, S_IFREG, data.len(), links, *dtime, runs);
        write_data(&mut img, runs, data);
    }
    // The reused cluster now holds someone else's data.
    img[at(REUSED_BLK)..at(REUSED_BLK + 2)].fill(0xA5);

    // An orphaned extent-tree leaf (its inode is gone) and the data it maps, both in
    // free clusters of group 1.
    let leaf_max = ((BS - 12) / 12) as u16;
    write_extents(
        &mut img[at(LEAF_BLK)..at(LEAF_BLK + 1)],
        leaf_max,
        &[(0, LEAF_DATA, LEAF_LEN)],
    );
    write_data(
        &mut img,
        &[(0, LEAF_DATA, LEAF_LEN)],
        &content(6, LEAF_LEN as usize * BS),
    );
    // A stale leaf left in the unused tail of small.txt's (allocated) cluster.
    write_extents(
        &mut img[at(STALE_LEAF_BLK)..at(STALE_LEAF_BLK + 1)],
        leaf_max,
        &[(0, STALE_DATA, 2)],
    );
    write_data(&mut img, &[(0, STALE_DATA, 2)], &content(7, 2 * BS));
    img
}

fn device() -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(build()))
}

fn mount() -> Box<dyn MountedFs> {
    ExtDriver.open(device()).unwrap()
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap();
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    entries
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, e.size, "{}", e.path);
    out
}

fn find<'a>(entries: &'a [FsEntry], path: &str, deleted: bool) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.path == path && e.deleted == deleted)
        .unwrap_or_else(|| panic!("no entry at {path} (deleted: {deleted})"))
}

#[test]
fn cluster_bitmap_geometry() {
    let fs = ExtFs::open(device()).unwrap();
    let sb = fs.superblock();
    assert!(sb.is_bigalloc());
    assert_eq!(sb.cluster_ratio(), RATIO as u32);
    assert_eq!(sb.cluster_size(), CLUSTER);
    assert_eq!(sb.bitmap_bits_per_group(), CPG as u32);
    assert_eq!(fs.groups().len(), GROUPS as usize);

    let bm = fs.allocation_bitmap().unwrap();
    // One bit per cluster, sized by s_clusters_per_group: group 1 starts at bit 256.
    assert_eq!(bm.block_count(), GROUPS * CPG);
    assert_eq!(bm.base_offset(), 0);
    assert_eq!(AllocationBitmap::block_size(&bm), CLUSTER as u32);
    for c in 0..GROUPS * CPG {
        assert_eq!(bm.is_allocated(c), ALLOCATED.contains(&c), "cluster {c}");
    }
    assert_eq!(bm.count_allocated(0, GROUPS * CPG), ALLOCATED.len() as u64);
    assert!(
        bm.is_allocated(GROUPS * CPG),
        "past the bitmap counts as allocated"
    );

    // Block numbers convert to cluster bits.
    assert_eq!(fs.bitmap_units(0, 0), Some((0, 0)));
    assert_eq!(fs.bitmap_units(16, 14), Some((4, 4)));
    assert_eq!(fs.bitmap_units(LEAF_BLK, 1), Some((400, 1)));
    assert_eq!(fs.bitmap_units(1023, 2), Some((255, 2)));
    for (blk, used) in [
        (ROOT_BLK, true),
        (STALE_LEAF_BLK, true), // unused tail of an allocated cluster
        (SMALL_BLK + 3, true),
        (20, false), // cluster 5
        (GONE_BLK + 2, false),
        (REUSED_BLK + 1, true),
        (FAR_BLK, true),
        (LEAF_BLK, false), // a block number past the cluster count
        (LEAF_DATA + 2, false),
        (BLOCKS + 8, true), // past the volume
    ] {
        assert_eq!(fs.block_allocated(&bm, blk), used, "block {blk}");
    }

    // The engine's byte-range view agrees.
    let mounted = mount();
    assert_eq!(mounted.info().kind, FilesystemKind::Ext4);
    assert_eq!(mounted.info().block_size, BS as u32);
    let abm = mounted.allocation_bitmap().unwrap().unwrap();
    assert_eq!(abm.block_size(), CLUSTER as u32);
    let bytes = |blk: u64| blk * BS as u64;
    let cases = [
        (bytes(0), 1024, RecoveryHealth::Overwritten),
        (bytes(GONE_BLK), GONE_SIZE as u64, RecoveryHealth::Intact),
        (
            bytes(REUSED_BLK),
            REUSED_SIZE as u64,
            RecoveryHealth::Overwritten,
        ),
        (
            bytes(STALE_LEAF_BLK),
            BS as u64,
            RecoveryHealth::Overwritten,
        ),
        (bytes(LEAF_BLK), BS as u64, RecoveryHealth::Intact),
        (
            bytes(1020),
            2 * CLUSTER,
            RecoveryHealth::Partial { intact_ratio: 0.5 },
        ),
    ];
    for (off, len, want) in cases {
        assert_eq!(abm.is_range_allocated(off, len), want, "{off}+{len}");
    }
}

#[test]
fn live_and_deleted_files() {
    let fs = mount();
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    for (path, want) in [
        ("/small.txt", SMALL_TEXT.to_vec()),
        ("/big.bin", content(1, BIG_SIZE)),
        ("/docs/note.txt", content(2, NOTE_SIZE)),
        ("/far.bin", content(3, FAR_SIZE)),
    ] {
        let e = find(&entries, path, false);
        assert_eq!(e.source, EntrySource::Live, "{path}");
        assert_eq!(e.kind, EntryKind::File, "{path}");
        assert_eq!(e.size, want.len() as u64, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(e.modified, Some(i64::from(MTIME) * 1000), "{path}");
        assert!(read_all(fs.as_ref(), e) == want, "content of {path}");
    }
    assert_eq!(find(&entries, "/docs", false).kind, EntryKind::Directory);

    // A deleted file whose cluster was freed is intact and readable.
    let gone = find(&entries, "/gone.bin", true);
    assert_eq!(gone.size, GONE_SIZE as u64);
    assert_eq!(gone.health, RecoveryHealth::Intact);
    assert!(read_all(fs.as_ref(), gone) == content(4, GONE_SIZE));
    // One whose cluster is allocated again is overwritten.
    let reused = find(&entries, "/reused.bin", true);
    assert_eq!(reused.size, REUSED_SIZE as u64);
    assert_eq!(reused.health, RecoveryHealth::Overwritten);

    // A fast scan does not sweep free space.
    assert!(!entries.iter().any(|e| e.name.starts_with("extent-node-")));
}

#[test]
fn orphan_sweep_reads_cluster_bits() {
    let fs = mount();
    let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
    // The leaf sits at a block number (1600) past the bitmap's 512 cluster bits: read
    // as a block index it was "outside the bitmap" and never inspected.
    let node = find(&entries, &format!("/$Orphans/extent-node-{LEAF_BLK}"), true);
    assert_eq!(node.source, EntrySource::DeletedOrphan);
    assert_eq!(node.size, LEAF_LEN * BS as u64);
    assert_eq!(node.health, RecoveryHealth::Intact);
    assert!(read_all(fs.as_ref(), node) == content(6, LEAF_LEN as usize * BS));
    // Block 13 is in allocated cluster 3; read as a block index it hit cluster 13's
    // (free) bit and the stale leaf was reported.
    let stale = format!("/$Orphans/extent-node-{STALE_LEAF_BLK}");
    assert!(
        !entries.iter().any(|e| e.path == stale),
        "a leaf inside an allocated cluster was swept"
    );
    // The metadata-based results are unchanged by the sweep.
    assert_eq!(
        find(&entries, "/gone.bin", true).health,
        RecoveryHealth::Intact
    );
    assert!(entries.iter().any(|e| e.path == "/far.bin" && !e.deleted));
}

/// The engine's fused sweep (which reads every chunk the engine hands it) finds exactly
/// what the driver's own cluster-aware sweep finds, however it is chunked.
#[test]
fn fused_sweep_is_chunk_invariant() {
    let dev = device();
    let fs = ExtDriver.open(Arc::clone(&dev)).unwrap();
    let check = SweepCheck {
        include_live: true,
        rounds: 2,
        ..SweepCheck::default()
    };
    conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
}
