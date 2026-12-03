//! Malformed-input tests: mutated, truncated and random images must never panic.

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use apfs_testgen::{fixtures, Fixture, Prng};
use fs_apfs::btree::BTreeNode;
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::gpt::{self, ScanOptions};
use fs_apfs::{ApfsContainer, BlockDevice, Error, MemoryBlockDevice, OpenOptions, Walk};

/// How far parsing of one image got.
#[derive(Default, Debug, Clone, Copy)]
struct Reach {
    opened: bool,
    volumes: usize,
    files_read: usize,
    errors: usize,
}

/// Exercises every read path; errors are fine, panics are not.
fn exercise(image: Vec<u8>, verify: bool, fixture: &Fixture) -> Reach {
    let mut reach = Reach::default();
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = gpt::read_gpt(dev.as_ref());
    let opts = OpenOptions {
        verify_checksums: verify,
        scan: ScanOptions {
            chunk_size: 1 << 20,
            ..Default::default()
        },
        ..Default::default()
    };
    let Ok(c) = ApfsContainer::open_with(dev, opts) else {
        reach.errors += 1;
        return reach;
    };
    reach.opened = true;
    let _ = c.spaceman().map(|s| (s.free_ranges(), s.is_allocated(100)));
    if let Ok(o) = c.omap() {
        let _ = o.entries_tolerant();
    }
    for cp in c.checkpoints().to_vec() {
        let Ok(cc) = c.at_checkpoint(cp.xid) else {
            reach.errors += 1;
            continue;
        };
        for v in cc.volumes().into_iter().flatten() {
            reach.volumes += 1;
            match v.for_each_record_tolerant(|_| Ok(Walk::Continue)) {
                Ok(e) => reach.errors += e.len(),
                Err(_) => reach.errors += 1,
            }
            let _ = v.snapshots();
            let _ = v.omap().map(|o| o.entries_tolerant());
            let _ = v.fs_tree().map(|t| t.for_each_node(|_| Ok(Walk::Continue)));
            for p in fixture.files.keys().chain(fixture.dirs.iter()).take(25) {
                if let Ok(Some(i)) = v.resolve_path(p) {
                    match v.read_file(i.id, 8 << 20) {
                        Ok(_) => reach.files_read += 1,
                        Err(_) => reach.errors += 1,
                    }
                    let _ = v.xattrs(i.id);
                    let _ = v.read_link(i.id);
                    let _ = v.path_of(i.id);
                    let _ = v.read_dir(i.id);
                }
            }
        }
    }
    reach
}

fn metadata_blocks(f: &Fixture) -> Vec<u64> {
    let mut blocks: Vec<u64> = (0..25).collect(); // block 0 + descriptor and data rings
    for c in &f.commits {
        blocks.extend(&c.metadata_blocks);
    }
    blocks.sort();
    blocks.dedup();
    blocks
}

fn iterations() -> usize {
    std::env::var("APFS_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(250)
}

#[test]
fn mutated_metadata_never_panics() {
    let f = fixtures::multi_checkpoint();
    let blocks = metadata_blocks(&f);
    let bs = f.block_size as usize;
    let mut rng = Prng::new(0xA9F5_2026);
    let (mut opened, mut deep, mut damaged) = (0usize, 0usize, 0usize);
    let n = iterations();
    for iter in 0..n {
        let seed = rng.next_u64();
        let mut r = Prng::new(seed);
        let mut img = f.image.clone();
        let nblocks = 1 + (r.next_u64() % 4) as usize;
        let fix_checksums = !r.next_u64().is_multiple_of(4);
        for _ in 0..nblocks {
            let b = blocks[(r.next_u64() % blocks.len() as u64) as usize];
            let off = f.container_offset as usize + b as usize * bs;
            let block = &mut img[off..off + bs];
            let nmut = 1 + (r.next_u64() % 12) as usize;
            for _ in 0..nmut {
                // Structures sit at the start (headers, tables of contents, keys) and the
                // end (values, btree_info_t) of a block; the middle is often free space.
                let pos = match r.next_u64() % 10 {
                    0..=4 => (r.next_u64() % 256) as usize,
                    5..=7 => bs - 1 - (r.next_u64() % 256) as usize,
                    _ => (r.next_u64() % bs as u64) as usize,
                };
                match r.next_u64() % 4 {
                    0 => block[pos] ^= 1 << (r.next_u64() % 8),
                    1 => block[pos] = 0xFF,
                    2 => block[pos] = 0,
                    _ => {
                        // Overwrite a u16/u32/u64 field with an extreme value.
                        let v = [0u64, u64::MAX, 0x7FFF_FFFF, 0xFFFF, 4096, 1 << 40]
                            [(r.next_u64() % 6) as usize];
                        let w = (pos & !7).min(bs - 8);
                        block[w..w + 8].copy_from_slice(&v.to_le_bytes());
                    }
                }
            }
            if fix_checksums {
                set_block_checksum(block);
            }
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            exercise(img, fix_checksums || iter % 2 == 0, &f)
        }));
        let reach = result.unwrap_or_else(|_| panic!("panic at iteration {iter}, seed {seed:#x}"));
        opened += usize::from(reach.opened);
        deep += usize::from(reach.files_read > 0);
        damaged += usize::from(reach.errors > 0);
    }
    eprintln!(
        "mutation fuzz: {n} images, {opened} opened, {deep} had files read back, {damaged} hit corruption"
    );
    assert!(
        damaged * 5 > n,
        "only {damaged}/{n} mutations were noticed by the reader"
    );
    // The mutations must not merely be rejected up front: most images still open and
    // many are walked all the way down to file data.
    assert!(opened * 2 > n, "only {opened}/{n} mutated images opened");
    assert!(
        deep * 4 > n,
        "only {deep}/{n} mutated images reached file data"
    );
}

#[test]
fn checksum_disabled_random_block_garbage_never_panics() {
    let f = fixtures::standard_raw_container();
    let blocks = metadata_blocks(&f);
    let bs = f.block_size as usize;
    let mut rng = Prng::new(77);
    for iter in 0..iterations() / 2 {
        let seed = rng.next_u64();
        let mut r = Prng::new(seed);
        let mut img = f.image.clone();
        let b = blocks[(r.next_u64() % blocks.len() as u64) as usize] as usize;
        let start = (r.next_u64() % bs as u64) as usize;
        let garbage = r.bytes(bs - start);
        img[b * bs + start..(b + 1) * bs].copy_from_slice(&garbage);
        let result = catch_unwind(AssertUnwindSafe(|| exercise(img, false, &f)));
        assert!(result.is_ok(), "panic at iteration {iter}, seed {seed:#x}");
        let _ = result;
    }
}

#[test]
fn truncated_and_random_images_never_panic() {
    let f = fixtures::standard();
    for len in [
        0usize,
        1,
        511,
        512,
        4096,
        20_480,
        24_576,
        65_536,
        200_000,
        1 << 20,
        f.image.len() / 2,
    ] {
        let img = f.image[..len.min(f.image.len())].to_vec();
        let _ = exercise(img, true, &f);
    }
    let mut r = Prng::new(5);
    for len in [0usize, 4096, 65_536, 1 << 20] {
        let mut img = r.bytes(len);
        if len >= 4096 {
            img[32..36].copy_from_slice(b"NXSB");
            set_block_checksum(&mut img[..4096]);
        }
        let _ = exercise(img, true, &f);
    }
}

#[test]
fn duplicate_child_pointer_is_detected() {
    let f = fixtures::standard_raw_container();
    let commit = f.commits.last().unwrap();
    let tree = commit.fs_trees.values().next().unwrap();
    let (_, paddr, _) = *tree.nodes.iter().find(|n| n.2 == 1).expect("level-1 node");
    let bs = f.block_size as usize;
    let mut img = f.image.clone();
    let block = &mut img[paddr as usize * bs..(paddr as usize + 1) * bs];
    let node = BTreeNode::parse(block.to_vec(), paddr, None).unwrap();
    assert!(node.len() >= 2);
    let c0 = node.child_oid(0).unwrap().to_le_bytes();
    let c1 = node.child_oid(1).unwrap().to_le_bytes();
    let pos = block.windows(8).rposition(|w| w == c1).unwrap();
    block[pos..pos + 8].copy_from_slice(&c0);
    set_block_checksum(block);
    let c = ApfsContainer::open(MemoryBlockDevice::new(img)).unwrap();
    let v = c.volume(0).unwrap();
    let err = v.for_each_record(|_| Ok(Walk::Continue)).unwrap_err();
    assert!(err.is_corruption(), "{err}");
    let errors = v.for_each_record_tolerant(|_| Ok(Walk::Continue)).unwrap();
    assert!(errors.iter().any(|(_, e)| matches!(e, Error::Corrupt(_))));
}

#[test]
fn self_referencing_index_node_terminates() {
    let f = fixtures::standard_raw_container();
    let commit = f.commits.last().unwrap();
    let tree = commit.fs_trees.values().next().unwrap();
    let (oid, paddr, _) = *tree.nodes.iter().find(|n| n.2 == 1).expect("level-1 node");
    let bs = f.block_size as usize;
    let mut img = f.image.clone();
    let block = &mut img[paddr as usize * bs..(paddr as usize + 1) * bs];
    let node = BTreeNode::parse(block.to_vec(), paddr, None).unwrap();
    let c0 = node.child_oid(0).unwrap().to_le_bytes();
    let pos = block.windows(8).position(|w| w == c0).unwrap();
    // Point the first child at the node itself: the descent must stop (level mismatch /
    // cycle) instead of recursing forever.
    block[pos..pos + 8].copy_from_slice(&oid.to_le_bytes());
    set_block_checksum(block);
    let c = ApfsContainer::open(MemoryBlockDevice::new(img)).unwrap();
    let v = c.volume(0).unwrap();
    assert!(v.for_each_record(|_| Ok(Walk::Continue)).is_err());
    let _ = v.for_each_record_tolerant(|_| Ok(Walk::Continue)).unwrap();
}

/// Mutated images driven through the whole `bib-fs` deep scan (carving, recovered
/// volumes, orphan placement, snapshots, decryption) and content reads.
#[test]
fn mutated_images_never_panic_in_deep_driver_scans() {
    use bib_fs::{
        FilesystemDriver, ScanEvent, ScanMode, ScanOptions as BibScan, UnlockCredentials,
    };
    let fixtures = [
        fixtures::orphaned_leaves(),
        fixtures::snapshots(),
        fixtures::stale_records(),
        fixtures::encrypted(),
    ];
    let n = (iterations() / 10).max(5);
    let mut rng = Prng::new(0xDEE9_5CA9);
    for f in &fixtures {
        let blocks = metadata_blocks(f);
        let bs = f.block_size as usize;
        for iter in 0..n {
            let seed = rng.next_u64();
            let mut r = Prng::new(seed);
            let mut img = f.image.clone();
            for _ in 0..1 + r.next_u64() % 3 {
                let b = blocks[(r.next_u64() % blocks.len() as u64) as usize] as usize;
                let off = f.container_offset as usize + b * bs;
                for _ in 0..1 + r.next_u64() % 8 {
                    let pos = (r.next_u64() % bs as u64) as usize;
                    img[off + pos] = r.next_u64() as u8;
                }
                if !r.next_u64().is_multiple_of(3) {
                    set_block_checksum(&mut img[off..off + bs]);
                }
            }
            let result = catch_unwind(AssertUnwindSafe(|| {
                let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
                let Ok(mut fs) = fs_apfs::ApfsDriver::new().open(dev) else {
                    return;
                };
                let _ = fs.unlock(&UnlockCredentials {
                    password: f.password.clone(),
                    recovery_key: None,
                });
                let _ = fs.history_points();
                let mut entries = Vec::new();
                let _ = fs.scan(&BibScan::new(ScanMode::DeepMetadata), &mut |ev| {
                    if let ScanEvent::EntriesBatch(b) = ev {
                        entries.extend(b);
                    }
                });
                let mut buf = vec![0u8; 4096];
                for e in entries.iter().take(200) {
                    let _ = fs.read_entry_at(e, 0, &mut buf);
                    let _ = fs.read_entry_at(e, e.size.saturating_sub(1), &mut buf);
                }
            }));
            assert!(result.is_ok(), "panic at iteration {iter}, seed {seed:#x}");
        }
    }
}
