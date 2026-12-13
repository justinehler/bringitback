//! FileVault carving: trial decryption spread over worker threads must find every
//! encrypted leaf, in ascending block order, and unreadable blocks inside an 8 MiB read
//! must be isolated without losing their readable neighbours.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use fs_apfs::carve::{carve, CarveOptions};
use fs_apfs::crypto::XtsKey;
use fs_apfs::types::{ino, obj_type};
use fs_apfs::{BlockDevice, MemoryBlockDevice};

/// An image of `blocks` blocks with an encrypted FS-tree leaf at every block in `at`.
fn encrypted_image(blocks: usize, at: &[u64], key: &XtsKey) -> Vec<u8> {
    let mut img = vec![0u8; blocks * BS];
    // Noise everywhere, so every block is trial-decrypted.
    let mut x = 0x1234_5678_9abc_def0u64;
    for b in img.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    for (i, &paddr) in at.iter().enumerate() {
        let mut leaf = encode_var_leaf(
            1000 + i as u64,
            7,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[inode_rec(
                100 + i as u64,
                ino::ROOT_DIR_INO_NUM,
                &format!("f{i}"),
                false,
                Some(1),
            )],
        );
        key.encrypt(&mut leaf, paddr * (BS as u64 / 512)).unwrap();
        img[paddr as usize * BS..(paddr as usize + 1) * BS].copy_from_slice(&leaf);
    }
    img
}

#[test]
fn parallel_trial_decryption_finds_every_leaf_in_order() {
    let key = Arc::new(XtsKey::new(&[7u8; 32]).unwrap());
    // Spread over two 8 MiB chunks and across every worker slice.
    let at: Vec<u64> = vec![3, 200, 511, 512, 1024, 1900, 2047, 2048, 2600, 3999];
    let dev = MemoryBlockDevice::new(encrypted_image(4000, &at, &key));
    let stop = || false;
    let res = carve(
        &dev,
        BS as u32,
        &CarveOptions {
            first_block: 0,
            block_count: 4000,
            keys: vec![Arc::clone(&key)],
            live_nodes: HashSet::new(),
            should_stop: &stop,
        },
        &mut |_, _| {},
    )
    .unwrap();
    let found: Vec<u64> = res.leaves.iter().map(|l| l.paddr).collect();
    assert_eq!(found, at, "every leaf, in ascending block order");
    assert!(res.leaves.iter().all(|l| l.key_index == Some(0)));
}

/// A device whose reads fail when they touch a bad block; counts reads.
struct Flaky {
    inner: MemoryBlockDevice,
    bad: BTreeSet<u64>,
    reads: AtomicUsize,
}

impl BlockDevice for Flaky {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let first = offset / BS as u64;
        let last = (offset + buf.len() as u64).div_ceil(BS as u64);
        if self.bad.range(first..last).next().is_some() {
            return Err(std::io::Error::other("bad sector"));
        }
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

#[test]
fn bad_blocks_are_isolated_by_bisection() {
    let key = XtsKey::new(&[9u8; 32]).unwrap();
    let at: Vec<u64> = vec![10, 700, 1500];
    let dev = Flaky {
        inner: MemoryBlockDevice::new(encrypted_image(2048, &at, &key)),
        bad: [11u64, 1499].into_iter().collect(),
        reads: AtomicUsize::new(0),
    };
    let stop = || false;
    let res = carve(
        &dev,
        BS as u32,
        &CarveOptions {
            first_block: 0,
            block_count: 2048,
            keys: vec![Arc::new(key)],
            live_nodes: HashSet::new(),
            should_stop: &stop,
        },
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(res.unreadable_blocks, 2);
    let found: Vec<u64> = res.leaves.iter().map(|l| l.paddr).collect();
    assert_eq!(found, at, "neighbours of bad blocks are still read");
    // Two bad blocks cost a few dozen reads, not one per block of the chunk.
    let reads = dev.reads.load(Ordering::Relaxed);
    assert!(reads < 64, "{reads} reads");
}
