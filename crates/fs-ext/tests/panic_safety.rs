//! Panic safety on damaged images: the e2fsprogs fixtures mutated where the driver
//! looks (superblock, group descriptors, bitmaps, inode tables, directory blocks and
//! the JBD2 journal), truncated and fuzzed, plus random probe input. Every read path
//! runs over each damaged image (see `bib_fs::conformance`); nothing may panic or break
//! the scan event contract.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[macro_use]
mod common;

use std::sync::Arc;

use bib_fs::conformance::{self, TestDriverExt, TestMountedExt};
use bib_fs::{EntryKind, FilesystemDriver, ScanMode, ScanOptions};
use bib_io::checksum::{crc32c_update, CRC32_INIT};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::image;
use fs_ext::ExtDriver;

/// Offset of the primary superblock and of its `s_checksum`.
const SB: usize = 1024;
const SB_CSUM: usize = 0x3FC;
/// `s_feature_ro_compat` and its `metadata_csum` flag.
const RO_COMPAT: usize = 0x64;
const METADATA_CSUM: u32 = 0x400;

/// Re-seals the primary superblock's `metadata_csum` checksum after a mutation, so the
/// damage reaches the parsers behind it instead of only lowering the probe's
/// confidence. (The superblock checksum is the only one the driver verifies: group
/// descriptor, inode, directory and journal checksums are ignored on purpose, damaged
/// structures are parsed for what they still hold.)
fn reseal(img: &mut [u8]) {
    let Some(sb) = img.get_mut(SB..SB + 1024) else {
        return;
    };
    let ro = u32::from_le_bytes(sb[RO_COMPAT..RO_COMPAT + 4].try_into().unwrap());
    if ro & METADATA_CSUM != 0 {
        let c = crc32c_update(CRC32_INIT, &sb[..SB_CSUM]);
        sb[SB_CSUM..].copy_from_slice(&c.to_le_bytes());
    }
}

/// Where the driver reads metadata in `data`: `(byte offset, length)` pairs.
fn hot_regions(data: &[u8]) -> Vec<(usize, usize)> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data.to_vec()));
    let fs = fs_ext::ExtFs::open(Arc::clone(&dev)).unwrap();
    let bs = fs.block_size() as usize;
    let block = |b: u64, n: usize| (b as usize * bs, n * bs);
    let fdb = u64::from(fs.superblock().first_data_block);
    let mut regions = vec![(SB, 1024), block(fdb + 1, 1)];
    for gd in fs.groups() {
        regions.push(block(gd.block_bitmap, 1));
        regions.push(block(gd.inode_bitmap, 1));
        // The first inodes of each table (root, journal, the first files).
        regions.push(block(gd.inode_table, 8));
    }
    // Every directory's blocks.
    let mounted = ExtDriver.open(dev).unwrap();
    let live = mounted.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
    for e in live
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::Directory)
    {
        let Some(ino) = e.fs_meta["inode"].as_u64() else {
            continue;
        };
        let Ok(inode) = fs.view().read_inode(ino as u32) else {
            continue;
        };
        for r in fs.view().map_inode(&inode).runs.iter().take(4) {
            regions.push(block(r.physical, r.len.min(4) as usize));
        }
    }
    // The journal superblock and its first transactions.
    if let Ok(map) = fs.journal_map() {
        regions.extend(map.iter().take(32).map(|&off| (off as usize, bs)));
    }
    regions
}

#[test]
fn hot_regions_survive_mutation() {
    need_fixtures!();
    for (name, rounds, seed) in [("ext4", 24, 0xE47), ("ext3", 12, 0xE37), ("ext2", 8, 0xE27)] {
        let data = image(name);
        let regions = hot_regions(&data);
        let problems = conformance::fuzz_regions_with(
            &ExtDriver, &data, &regions, rounds, seed, true, &reseal,
        );
        assert!(problems.is_empty(), "{name}: {problems:#?}");
    }
}

#[test]
fn truncated_and_fuzzed_images_never_panic() {
    need_fixtures!();
    for (name, seed) in [("ext4", 0x7E47), ("ext4-4k", 0x7E44)] {
        let problems = ExtDriver.truncate_and_fuzz(&image(name), seed, true);
        assert!(problems.is_empty(), "{name}: {problems:#?}");
    }
}

#[test]
fn pristine_images_pass_every_read_path() {
    need_fixtures!();
    for name in ["ext4", "ext4-4k"] {
        let problems = ExtDriver.exercise_image(image(name), true);
        assert!(problems.is_empty(), "{name}: {problems:#?}");
    }
}

#[test]
fn garbage_is_never_recognized() {
    let hits = conformance::probe_garbage(&ExtDriver);
    assert!(hits.iter().all(|&h| !h));
}
