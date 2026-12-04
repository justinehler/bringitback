//! Regression tests for APFS Copy-on-Write (CoW) subtree pruning across
//! checkpoints and snapshots.
//!
//! Verifies that pruning unchanged OMAP and catalog B-tree subtrees:
//! 1. Never misses a deleted file even when catalog internal/root virtual nodes
//!    keep identical physical addresses across checkpoints;
//! 2. Reconstructs full paths and readable extents when a deleted file's parent
//!    directory resides in an unchanged (pruned) live leaf;
//! 3. Recovers 100% of snapshot-only deleted files with exact byte contents;
//! 4. Dramatically reduces block read amplification compared to full tree walks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use apfs_testgen::{BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_fs::{
    BibFsError, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FsEntry, ScanEvent, ScanMode,
    ScanOptions, SweepObserver, SweepReport,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::types::{BTREE_INFO_SIZE, BTREE_NODE_HEADER_SIZE};
use fs_apfs::ApfsDriver;

#[derive(Debug)]
struct CountingDevice<D> {
    inner: D,
    reads: AtomicUsize,
}

impl<D: BlockDevice> CountingDevice<D> {
    fn new(inner: D) -> Self {
        Self {
            inner,
            reads: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.reads.store(0, Ordering::Relaxed);
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

impl<D: BlockDevice> BlockDevice for CountingDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

struct NoopSweep;
impl BlockSweep for NoopSweep {
    fn run(&mut self, _observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: 0,
            complete: true,
        })
    }
}

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn payload_for(idx: usize) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let tag = format!("FILE-{idx:05}-PAYLOAD:");
    buf[..tag.len()].copy_from_slice(tag.as_bytes());
    for (j, byte) in buf.iter_mut().enumerate().skip(tag.len()) {
        *byte = ((idx.wrapping_mul(31) ^ j.wrapping_mul(17)) & 0xFF) as u8;
    }
    buf
}

#[test]
fn cow_checkpoint_pruning_recovers_all_deleted_files_behind_shared_internal_nodes() {
    let bs = 4096usize;
    let num_files = 600usize;
    let num_cow_checkpoints = 15usize;
    let desc_blocks = ((num_cow_checkpoints + 4) * 2) as u32;
    let data_blocks = desc_blocks;

    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: bs as u32,
        block_count: 16384,
        desc_blocks,
        data_blocks,
        omap_max_leaf_entries: 16,
        keep_omap_history: false,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "WD12TB", false);
    vol.max_leaf_records = 16;
    vol.max_index_records = 16;

    let dirs = 20usize;
    for d in 0..dirs {
        vol.mkdir(&format!("/dir_{d:02}"));
    }

    let mut expected_by_path: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..num_files {
        let d = i % dirs;
        let rel = format!("/dir_{d:02}/file_{i:05}.bin");
        let data = payload_for(i);
        vol.add_file(&mut cb, &rel, &data, Layout::Contiguous);
        expected_by_path.insert(format!("/WD12TB{rel}"), data);
    }

    let vol_oid = vol.vol_oid;
    let xid1 = cb.commit(&mut [&mut vol]);
    let c1 = cb.commits()[0].clone();
    let fs_tree = c1.fs_trees[&vol_oid].clone();
    let vol_omap = c1.volume_omaps[&vol_oid].clone();
    let mut cur_vol_omap_phys = c1.volume_omap_phys[&vol_oid];
    let mut cur_vol_sb_paddr = c1.volume_superblocks[&vol_oid];
    let mut cur_nx_omap_phys = c1.container_omap_phys;
    let mut cur_nx_omap_root = c1.container_omap.root_oid;
    let mut cur_omap_leaves: Vec<u64> = vol_omap.leaves.iter().map(|l| l.1).collect();
    let mut cur_omap_root_paddr = vol_omap.root_oid;

    assert_eq!(
        le_u16(&cb.bytes()[(cur_omap_root_paddr as usize) * bs..], 34),
        1,
        "expected multi-level OMAP"
    );

    let read_blk = |bytes: &[u8], paddr: u64| -> Vec<u8> {
        let o = (paddr as usize) * bs;
        bytes[o..o + bs].to_vec()
    };

    // Choose `num_cow_checkpoints` distinct catalog leaves and drop their last INODE record
    // in each successive CoW checkpoint while leaving all internal virtual nodes untouched.
    let mut leaf_edits: Vec<(u64, u64, u32)> = Vec::new();
    for &(oid, paddr, _) in &fs_tree.leaves {
        let blk = read_blk(cb.bytes(), paddr);
        let nkeys = le_u32(&blk, 36) as usize;
        if nkeys < 4 {
            continue;
        }
        let toc_off = le_u16(&blk, 40) as usize;
        let toc_len = le_u16(&blk, 42) as usize;
        let key_area = BTREE_NODE_HEADER_SIZE + toc_off + toc_len;
        for back in 1..=4.min(nkeys - 1) {
            let idx = nkeys - back;
            let t = BTREE_NODE_HEADER_SIZE + toc_off + idx * 8;
            let koff = le_u16(&blk, t) as usize;
            let klen = le_u16(&blk, t + 2) as usize;
            if klen >= 8 {
                let hdr = le_u64(&blk, key_area + koff);
                let jtype = ((hdr >> 60) & 0xF) as u8;
                let obj_id = hdr & 0x0FFF_FFFF_FFFF_FFFF;
                if jtype == 3 && obj_id >= 100 {
                    leaf_edits.push((oid, paddr, idx as u32));
                    break;
                }
            }
        }
    }
    assert!(leaf_edits.len() >= num_cow_checkpoints);

    let mut cur_xid = xid1;
    let mut desc_next = (c1.desc_slot + 1) % desc_blocks;
    let mut last_nx = read_blk(cb.bytes(), 0);
    let last_map_paddr = 1 + u64::from(c1.desc_slot.wrapping_sub(1));
    let last_map = read_blk(cb.bytes(), last_map_paddr);

    for &(target_oid, old_leaf_paddr, new_nkeys) in leaf_edits.iter().take(num_cow_checkpoints) {
        cur_xid += 1;

        let new_leaf_paddr = cb.alloc_blocks(1);
        let mut leaf_blk = read_blk(cb.bytes(), old_leaf_paddr);
        put_u64(&mut leaf_blk, 16, cur_xid);
        put_u32(&mut leaf_blk, 36, new_nkeys);
        set_block_checksum(&mut leaf_blk);
        cb.write_at_block(new_leaf_paddr, &leaf_blk);

        // Update only the single OMAP leaf that maps `target_oid`.
        let mut updated_omap_leaf_idx = None;
        let mut new_omap_leaf_paddr = 0u64;
        for (li, &omap_leaf_p) in cur_omap_leaves.iter().enumerate() {
            let mut ob = read_blk(cb.bytes(), omap_leaf_p);
            let nkeys = le_u32(&ob, 36) as usize;
            let toc_off = le_u16(&ob, 40) as usize;
            let toc_len = le_u16(&ob, 42) as usize;
            let key_area = BTREE_NODE_HEADER_SIZE + toc_off + toc_len;
            let val_end = bs;
            let mut found = false;
            for i in 0..nkeys {
                let t = BTREE_NODE_HEADER_SIZE + toc_off + i * 4;
                let koff = le_u16(&ob, t) as usize;
                let voff = le_u16(&ob, t + 2) as usize;
                if le_u64(&ob, key_area + koff) == target_oid {
                    put_u64(&mut ob, key_area + koff + 8, cur_xid);
                    put_u64(&mut ob, val_end - voff + 8, new_leaf_paddr);
                    found = true;
                    break;
                }
            }
            if found {
                new_omap_leaf_paddr = cb.alloc_blocks(1);
                put_u64(&mut ob, 8, new_omap_leaf_paddr);
                put_u64(&mut ob, 16, cur_xid);
                set_block_checksum(&mut ob);
                cb.write_at_block(new_omap_leaf_paddr, &ob);
                updated_omap_leaf_idx = Some((li, omap_leaf_p));
                break;
            }
        }
        let (li, old_omap_leaf_p) = updated_omap_leaf_idx.expect("oid in omap leaf");
        cur_omap_leaves[li] = new_omap_leaf_paddr;

        // Patch only the OMAP root pointer to the mutated OMAP leaf.
        let new_omap_root_paddr = cb.alloc_blocks(1);
        let mut oroot = read_blk(cb.bytes(), cur_omap_root_paddr);
        let rnkeys = le_u32(&oroot, 36) as usize;
        let rtoc_off = le_u16(&oroot, 40) as usize;
        let rtoc_len = le_u16(&oroot, 42) as usize;
        let rkey_area = BTREE_NODE_HEADER_SIZE + rtoc_off + rtoc_len;
        let rval_end = bs - BTREE_INFO_SIZE;
        for i in 0..rnkeys {
            let t = BTREE_NODE_HEADER_SIZE + rtoc_off + i * 4;
            let voff = le_u16(&oroot, t + 2) as usize;
            if le_u64(&oroot, rval_end - voff) == old_omap_leaf_p {
                put_u64(&mut oroot, rval_end - voff, new_omap_leaf_paddr);
                let koff = le_u16(&oroot, t) as usize;
                if le_u64(&oroot, rkey_area + koff) == target_oid {
                    put_u64(&mut oroot, rkey_area + koff + 8, cur_xid);
                }
                break;
            }
        }
        put_u64(&mut oroot, 8, new_omap_root_paddr);
        put_u64(&mut oroot, 16, cur_xid);
        set_block_checksum(&mut oroot);
        cb.write_at_block(new_omap_root_paddr, &oroot);
        cur_omap_root_paddr = new_omap_root_paddr;

        // Copy volume omap_phys_t and volume superblock.
        let new_vol_omap_phys = cb.alloc_blocks(1);
        let mut vop = read_blk(cb.bytes(), cur_vol_omap_phys);
        put_u64(&mut vop, 8, new_vol_omap_phys);
        put_u64(&mut vop, 16, cur_xid);
        put_u64(&mut vop, 48, new_omap_root_paddr);
        set_block_checksum(&mut vop);
        cb.write_at_block(new_vol_omap_phys, &vop);
        cur_vol_omap_phys = new_vol_omap_phys;

        let new_vol_sb = cb.alloc_blocks(1);
        let mut vsb = read_blk(cb.bytes(), cur_vol_sb_paddr);
        put_u64(&mut vsb, 16, cur_xid);
        put_u64(&mut vsb, 128, new_vol_omap_phys);
        set_block_checksum(&mut vsb);
        cb.write_at_block(new_vol_sb, &vsb);
        cur_vol_sb_paddr = new_vol_sb;

        // Copy container OMAP root + omap_phys_t.
        let new_nx_omap_root = cb.alloc_blocks(1);
        let mut nxor = read_blk(cb.bytes(), cur_nx_omap_root);
        let nnkeys = le_u32(&nxor, 36) as usize;
        let ntoc_off = le_u16(&nxor, 40) as usize;
        let ntoc_len = le_u16(&nxor, 42) as usize;
        let nkey_area = BTREE_NODE_HEADER_SIZE + ntoc_off + ntoc_len;
        let nval_end = bs - BTREE_INFO_SIZE;
        for i in 0..nnkeys {
            let t = BTREE_NODE_HEADER_SIZE + ntoc_off + i * 4;
            let koff = le_u16(&nxor, t) as usize;
            let voff = le_u16(&nxor, t + 2) as usize;
            if le_u64(&nxor, nkey_area + koff) == vol_oid {
                put_u64(&mut nxor, nkey_area + koff + 8, cur_xid);
                put_u64(&mut nxor, nval_end - voff + 8, new_vol_sb);
                break;
            }
        }
        put_u64(&mut nxor, 8, new_nx_omap_root);
        put_u64(&mut nxor, 16, cur_xid);
        set_block_checksum(&mut nxor);
        cb.write_at_block(new_nx_omap_root, &nxor);
        cur_nx_omap_root = new_nx_omap_root;

        let new_nx_omap_phys = cb.alloc_blocks(1);
        let mut nxop = read_blk(cb.bytes(), cur_nx_omap_phys);
        put_u64(&mut nxop, 8, new_nx_omap_phys);
        put_u64(&mut nxop, 16, cur_xid);
        put_u64(&mut nxop, 48, new_nx_omap_root);
        set_block_checksum(&mut nxop);
        cb.write_at_block(new_nx_omap_phys, &nxop);
        cur_nx_omap_phys = new_nx_omap_phys;

        // Write checkpoint map + NX superblock into descriptor ring and mirror block 0.
        let map_slot = desc_next;
        let nx_slot = (desc_next + 1) % desc_blocks;
        desc_next = (desc_next + 2) % desc_blocks;

        let mut map_blk = last_map.clone();
        put_u64(&mut map_blk, 8, 1 + u64::from(map_slot));
        put_u64(&mut map_blk, 16, cur_xid);
        set_block_checksum(&mut map_blk);
        cb.write_at_block(1 + u64::from(map_slot), &map_blk);

        put_u64(&mut last_nx, 16, cur_xid);
        put_u64(&mut last_nx, 64, cur_xid + 1);
        put_u32(&mut last_nx, 128, map_slot);
        put_u32(&mut last_nx, 132, 2);
        put_u64(&mut last_nx, 160, cur_nx_omap_phys);
        set_block_checksum(&mut last_nx);
        cb.write_at_block(1 + u64::from(nx_slot), &last_nx);
        cb.write_at_block(0, &last_nx);
    }

    let dev = Arc::new(CountingDevice::new(MemoryBlockDevice::new(
        cb.bytes().to_vec(),
    )));
    let drv = ApfsDriver::new();
    let fs = drv.open(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();

    // Verify history_points caches its result on repeated calls.
    let pts1 = fs.history_points().unwrap();
    assert_eq!(pts1.len(), num_cow_checkpoints + 1);
    dev.reset();
    let pts2 = fs.history_points().unwrap();
    assert_eq!(pts1.len(), pts2.len());
    assert_eq!(
        dev.reads(),
        0,
        "second history_points() call should be cached"
    );

    dev.reset();
    let mut live_files: Vec<FsEntry> = Vec::new();
    let mut deleted_files: Vec<FsEntry> = Vec::new();
    let mut phases: Vec<String> = Vec::new();
    let mut sweep = NoopSweep;
    fs.scan_with_sweep(
        &ScanOptions {
            mode: ScanMode::DeepMetadata,
            include_live: true,
            ..Default::default()
        },
        &mut |ev| match ev {
            ScanEvent::PhaseChanged { phase } => phases.push(phase),
            ScanEvent::EntriesBatch(batch) => {
                for e in batch {
                    if e.kind == EntryKind::File {
                        if e.source == EntrySource::Live {
                            live_files.push(e);
                        } else if e.source == EntrySource::DeletedCheckpoint {
                            deleted_files.push(e);
                        }
                    }
                }
            }
            _ => {}
        },
        &mut sweep,
    )
    .unwrap();

    let total_reads = dev.reads();

    // 1. Every live + deleted file accounts for all 500 original files (zero missed!).
    assert_eq!(
        deleted_files.len(),
        num_cow_checkpoints,
        "expected exactly {num_cow_checkpoints} deleted checkpoint files"
    );
    assert_eq!(
        live_files.len() + deleted_files.len(),
        num_files,
        "live + deleted must equal original {num_files} files"
    );

    // 2. Every deleted file has its exact full parent path (resolved through pruned live leaves!)
    //    AND its byte content reads back 100% identically!
    let mut seen_paths: HashSet<String> = HashSet::new();
    for entry in &deleted_files {
        assert!(
            seen_paths.insert(entry.path.clone()),
            "duplicate deleted path emitted: {}",
            entry.path
        );
        let want = expected_by_path
            .get(&entry.path)
            .unwrap_or_else(|| panic!("unexpected recovered path: {}", entry.path));
        let mut got = vec![0u8; want.len()];
        let n = fs.read_entry_at(entry, 0, &mut got).unwrap();
        assert_eq!(n, want.len());
        assert_eq!(&got, want, "content mismatch for {}", entry.path);
    }

    // 3. Numbered checkpoint progress phases were emitted.
    assert!(
        phases
            .iter()
            .any(|p| p.contains("checkpoint 1 of ") && p.contains("WD12TB")),
        "expected numbered checkpoint phases, got: {phases:?}"
    );

    // 4. CoW subtree pruning kept total block reads dramatically below an unpruned scan
    //    (unpruned would exceed 2,000 reads; pruned stays well under 300 reads).
    assert!(
        total_reads < 350,
        "expected CoW pruning to keep reads < 350, got {total_reads}"
    );
}

#[test]
fn cow_snapshot_pruning_recovers_deleted_files_and_exact_content() {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: 4096,
        block_count: 8192,
        desc_blocks: 16,
        data_blocks: 16,
        omap_max_leaf_entries: 8,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "SnapVol", false);
    vol.max_leaf_records = 24;
    vol.max_index_records = 24;

    for d in 0..10usize {
        vol.mkdir(&format!("/folder_{d:02}"));
    }
    let mut expected_deleted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..150usize {
        let d = i % 10;
        let rel = format!("/folder_{d:02}/item_{i:04}.dat");
        vol.add_file(&mut cb, &rel, &payload_for(i), Layout::Contiguous);
    }
    cb.commit(&mut [&mut vol]);
    vol.snapshot(&mut cb, "com.apple.TimeMachine.snap1");
    cb.commit(&mut [&mut vol]);

    // Delete 6 files from different folders after snap1, then take snap2.
    for i in [5usize, 27, 48, 73, 112, 141] {
        let d = i % 10;
        let rel = format!("/folder_{d:02}/item_{i:04}.dat");
        expected_deleted.insert(format!("/SnapVol{rel}"), payload_for(i));
        vol.remove(&mut cb, &rel);
    }
    vol.snapshot(&mut cb, "com.apple.TimeMachine.snap2");
    cb.commit(&mut [&mut vol]);

    // Delete 4 more files after snap2.
    for i in [11usize, 64, 99, 130] {
        let d = i % 10;
        let rel = format!("/folder_{d:02}/item_{i:04}.dat");
        expected_deleted.insert(format!("/SnapVol{rel}"), payload_for(i));
        vol.remove(&mut cb, &rel);
    }
    cb.commit(&mut [&mut vol]);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(cb.bytes().to_vec()));
    let fs = ApfsDriver::new().open(dev).unwrap();

    let mut recovered: BTreeMap<String, FsEntry> = BTreeMap::new();
    let mut sweep = NoopSweep;
    fs.scan_with_sweep(
        &ScanOptions {
            mode: ScanMode::DeepMetadata,
            include_live: true,
            ..Default::default()
        },
        &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                for e in batch {
                    if e.kind == EntryKind::File && e.deleted {
                        recovered.entry(e.path.clone()).or_insert(e);
                    }
                }
            }
        },
        &mut sweep,
    )
    .unwrap();

    for (path, want) in &expected_deleted {
        let entry = recovered
            .get(path)
            .unwrap_or_else(|| panic!("missing deleted snapshot/checkpoint file {path}"));
        let mut got = vec![0u8; want.len()];
        let n = fs.read_entry_at(entry, 0, &mut got).unwrap();
        assert_eq!(n, want.len());
        assert_eq!(&got, want, "content mismatch for {path}");
    }
}
