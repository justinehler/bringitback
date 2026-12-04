//! Reproducible performance benchmark harness for full-stack BringItBack profiling.
//! Run with:
//!   cargo test --release -p bib-engine --test perf_bench -- --ignored --nocapture --test-threads=1
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use apfs_testgen::{BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_carver::{CarveConfig, Carver};
use bib_engine::{
    export_entries, DriverRegistry, ExportOptions, RecoveryContext, ScanConfig,
    ScanMode as EngineScanMode, ScanSession, Scanner, Source,
};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockSweep, EntryKind, EntrySource, ExtentRun, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth,
    ScanEvent, ScanMode as FsScanMode, ScanOptions, SweepObserver, SweepReport, UnlockCredentials,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::types::BTREE_NODE_HEADER_SIZE;
use fs_apfs::ApfsDriver;

/// Counting wrapper around any BlockDevice to measure read amplification precisely.
#[derive(Debug)]
struct CountingDevice<D> {
    inner: D,
    reads: AtomicUsize,
    bytes: AtomicU64,
    small_reads: AtomicUsize,
}

impl<D: BlockDevice> CountingDevice<D> {
    fn new(inner: D) -> Self {
        Self {
            inner,
            reads: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            small_reads: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.reads.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
        self.small_reads.store(0, Ordering::Relaxed);
    }

    fn stats(&self) -> (usize, u64, usize) {
        (
            self.reads.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
            self.small_reads.load(Ordering::Relaxed),
        )
    }
}

impl<D: BlockDevice> BlockDevice for CountingDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if buf.len() <= 65536 {
            self.small_reads.fetch_add(1, Ordering::Relaxed);
        }
        let n = self.inner.read_at(offset, buf)?;
        self.bytes.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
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

/// Synthetic mock driver for end-to-end Scanner -> SQLite ScanSession -> Export benchmarks.
struct SyntheticDriver {
    entries: Arc<Vec<FsEntry>>,
}

struct SyntheticFs {
    dev: Arc<dyn BlockDevice>,
    entries: Arc<Vec<FsEntry>>,
}

impl FilesystemDriver for SyntheticDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Apfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        &[FilesystemKind::Apfs]
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        Some(ProbeResult {
            kind: FilesystemKind::Apfs,
            confidence: ProbeConfidence::Definite,
            label: Some("SynthBench".into()),
            uuid: None,
            block_size: 4096,
            total_bytes: dev.len(),
            encrypted: false,
            encryption_info: None,
            details: serde_json::json!({}),
        })
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        Ok(Box::new(SyntheticFs {
            dev,
            entries: Arc::clone(&self.entries),
        }))
    }
}

impl MountedFs for SyntheticFs {
    fn info(&self) -> ProbeResult {
        ProbeResult {
            kind: FilesystemKind::Apfs,
            confidence: ProbeConfidence::Definite,
            label: Some("SynthBench".into()),
            uuid: None,
            block_size: 4096,
            total_bytes: self.dev.len(),
            encrypted: false,
            encryption_info: None,
            details: serde_json::json!({}),
        }
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(None)
    }

    fn scan(&self, _opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        for chunk in self.entries.chunks(1000) {
            emit(ScanEvent::EntriesBatch(chunk.to_vec()));
        }
        Ok(())
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        Ok(bib_fs::read_from_extents(
            self.dev.as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.dev.read_at(phys_offset, buf)?)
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

/// Builds a realistic macOS-style APFS container with `num_files` files and `num_cow_checkpoints`
/// true Copy-on-Write checkpoints:
/// - Checkpoint 1 has all `num_files` files.
/// - Each subsequent checkpoint 2..=1+num_cow_checkpoints modifies ONLY ONE catalog leaf node
///   (dropping its last inode record, simulating a deleted file), rewrites ONLY the one OMAP leaf
///   mapping that catalog leaf + the OMAP root + volume SB + container OMAP + NX superblock.
/// - Every catalog internal/root node KEEPS THE EXACT SAME `(oid, paddr)` across all checkpoints!
/// - Every untouched catalog leaf and OMAP leaf KEEPS THE EXACT SAME `paddr` across all checkpoints!
fn build_true_cow_apfs_image(num_files: usize, num_cow_checkpoints: usize) -> (Vec<u8>, usize) {
    let bs = 4096usize;
    let desc_blocks = ((num_cow_checkpoints + 4) * 2) as u32;
    let data_blocks = desc_blocks;
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: bs as u32,
        block_count: 32768,
        desc_blocks,
        data_blocks,
        omap_max_leaf_entries: 16,
        keep_omap_history: false,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "WD12TB", false);
    vol.max_leaf_records = 32;
    vol.max_index_records = 32;

    let dirs = 25usize;
    for d in 0..dirs {
        vol.mkdir(&format!("/dir_{d:02}"));
    }
    let payload = vec![0xABu8; 4096];
    for i in 0..num_files {
        let d = i % dirs;
        vol.add_file(
            &mut cb,
            &format!("/dir_{d:02}/file_{i:05}.bin"),
            &payload,
            Layout::Contiguous,
        );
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

    let omap_root_lvl = le_u16(&cb.bytes()[(cur_omap_root_paddr as usize) * bs..], 34);
    assert_eq!(
        omap_root_lvl, 1,
        "expected 2-level OMAP for realistic CoW test"
    );

    let read_blk = |bytes: &[u8], paddr: u64| -> Vec<u8> {
        let o = (paddr as usize) * bs;
        bytes[o..o + bs].to_vec()
    };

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
    assert!(
        leaf_edits.len() >= num_cow_checkpoints,
        "only found {} editable catalog leaves, need {num_cow_checkpoints}",
        leaf_edits.len()
    );

    let mut cur_xid = xid1;
    let mut desc_next = (c1.desc_slot + 1) % desc_blocks;
    let mut last_nx = read_blk(cb.bytes(), 0);
    let last_map_paddr = 1 + u64::from(c1.desc_slot.wrapping_sub(1));
    let last_map = read_blk(cb.bytes(), last_map_paddr);
    let mut deleted_expected = 0usize;

    for &(target_oid, old_leaf_paddr, new_nkeys) in leaf_edits.iter().take(num_cow_checkpoints) {
        cur_xid += 1;

        // 1. Copy target catalog leaf, truncate to new_nkeys (dropping the last inode!), bump xid.
        let new_leaf_paddr = cb.alloc_blocks(1);
        let mut leaf_blk = read_blk(cb.bytes(), old_leaf_paddr);
        put_u64(&mut leaf_blk, 16, cur_xid);
        put_u32(&mut leaf_blk, 36, new_nkeys);
        set_block_checksum(&mut leaf_blk);
        cb.write_at_block(new_leaf_paddr, &leaf_blk);
        deleted_expected += 1;

        // 2. Copy ONLY the one OMAP leaf that maps `target_oid`.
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
                let k_oid = le_u64(&ob, key_area + koff);
                if k_oid == target_oid {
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

        // 3. Copy OMAP root (1 block!), patching child pointer.
        let new_omap_root_paddr = cb.alloc_blocks(1);
        let mut oroot = read_blk(cb.bytes(), cur_omap_root_paddr);
        let rnkeys = le_u32(&oroot, 36) as usize;
        let rtoc_off = le_u16(&oroot, 40) as usize;
        let rval_end = bs - fs_apfs::types::BTREE_INFO_SIZE;
        let mut patched_root = false;
        for i in 0..rnkeys {
            let t = BTREE_NODE_HEADER_SIZE + rtoc_off + i * 4;
            let voff = le_u16(&oroot, t + 2) as usize;
            let child_p = le_u64(&oroot, rval_end - voff);
            if child_p == old_omap_leaf_p {
                put_u64(&mut oroot, rval_end - voff, new_omap_leaf_paddr);
                let rtoc_len = le_u16(&oroot, 42) as usize;
                let rkey_area = BTREE_NODE_HEADER_SIZE + rtoc_off + rtoc_len;
                let koff = le_u16(&oroot, t) as usize;
                if le_u64(&oroot, rkey_area + koff) == target_oid {
                    put_u64(&mut oroot, rkey_area + koff + 8, cur_xid);
                }
                patched_root = true;
                break;
            }
        }
        assert!(patched_root, "failed to patch omap root");
        put_u64(&mut oroot, 8, new_omap_root_paddr);
        put_u64(&mut oroot, 16, cur_xid);
        set_block_checksum(&mut oroot);
        cb.write_at_block(new_omap_root_paddr, &oroot);
        cur_omap_root_paddr = new_omap_root_paddr;

        // 4. Copy volume omap_phys_t
        let new_vol_omap_phys = cb.alloc_blocks(1);
        let mut vop = read_blk(cb.bytes(), cur_vol_omap_phys);
        put_u64(&mut vop, 8, new_vol_omap_phys);
        put_u64(&mut vop, 16, cur_xid);
        put_u64(&mut vop, 48, new_omap_root_paddr);
        set_block_checksum(&mut vop);
        cb.write_at_block(new_vol_omap_phys, &vop);
        cur_vol_omap_phys = new_vol_omap_phys;

        // 5. Copy volume superblock
        let new_vol_sb = cb.alloc_blocks(1);
        let mut vsb = read_blk(cb.bytes(), cur_vol_sb_paddr);
        put_u64(&mut vsb, 16, cur_xid);
        put_u64(&mut vsb, 128, new_vol_omap_phys);
        set_block_checksum(&mut vsb);
        cb.write_at_block(new_vol_sb, &vsb);
        cur_vol_sb_paddr = new_vol_sb;

        // 6. Copy container OMAP root + omap_phys_t mapping vol_oid -> new_vol_sb
        let new_nx_omap_root = cb.alloc_blocks(1);
        let mut nxor = read_blk(cb.bytes(), cur_nx_omap_root);
        let nnkeys = le_u32(&nxor, 36) as usize;
        let ntoc_off = le_u16(&nxor, 40) as usize;
        let ntoc_len = le_u16(&nxor, 42) as usize;
        let nkey_area = BTREE_NODE_HEADER_SIZE + ntoc_off + ntoc_len;
        let nval_end = bs - fs_apfs::types::BTREE_INFO_SIZE;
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

        // 7. Write checkpoint map & NX superblock into descriptor ring + block 0
        let map_slot = desc_next;
        let map_paddr = 1 + u64::from(map_slot);
        desc_next = (desc_next + 1) % desc_blocks;
        let sb_slot = desc_next;
        let sb_paddr = 1 + u64::from(sb_slot);
        desc_next = (desc_next + 1) % desc_blocks;

        let mut cmap = last_map.clone();
        put_u64(&mut cmap, 8, map_paddr);
        put_u64(&mut cmap, 16, cur_xid);
        set_block_checksum(&mut cmap);
        cb.write_at_block(map_paddr, &cmap);

        put_u64(&mut last_nx, 16, cur_xid);
        put_u64(&mut last_nx, 96, cur_xid + 1);
        put_u32(&mut last_nx, 128, desc_next);
        put_u32(&mut last_nx, 136, map_slot);
        put_u64(&mut last_nx, 160, new_nx_omap_phys);
        set_block_checksum(&mut last_nx);
        cb.write_at_block(sb_paddr, &last_nx);
        cb.write_at_block(0, &last_nx);
    }

    (cb.bytes().to_vec(), deleted_expected)
}

#[test]
#[ignore = "performance benchmark"]
fn bench_apfs_cow_checkpoints() {
    let (img, deleted_expected) = build_true_cow_apfs_image(2000, 30);
    let dev = Arc::new(CountingDevice::new(MemoryBlockDevice::new(img)));
    let driver = ApfsDriver::new();

    let t0 = Instant::now();
    let fs = driver.open(dev.clone()).unwrap();
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (open_reads, open_bytes, _) = dev.stats();

    dev.reset();
    let t_hp = Instant::now();
    let hps = fs.history_points().unwrap();
    let hp_ms = t_hp.elapsed().as_secs_f64() * 1000.0;
    let (hp_reads, hp_bytes, _) = dev.stats();

    dev.reset();
    let t_scan = Instant::now();
    let mut live_count = 0usize;
    let mut del_paths: Vec<String> = Vec::new();
    let mut orphan_del = 0usize;
    let mut progress_events = 0usize;
    let opts = ScanOptions::new(FsScanMode::DeepMetadata);
    let mut noop = NoopSweep;
    fs.scan_with_sweep(
        &opts,
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(batch) => {
                for e in batch {
                    if e.deleted {
                        if e.path.contains("$Orphans") {
                            orphan_del += 1;
                        }
                        del_paths.push(e.path);
                    } else {
                        live_count += 1;
                    }
                }
            }
            ScanEvent::Progress { .. } => progress_events += 1,
            _ => {}
        },
        &mut noop,
    )
    .unwrap();
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;
    let (scan_reads, scan_bytes, scan_small) = dev.stats();

    // Simulated HDD/IPC cost at 0.3 ms per random small read (very conservative for WD Red + helper IPC)
    let est_hdd_sec = (scan_small as f64) * 0.0003;
    println!(
        "\n=== BENCH 1A: APFS True-CoW (2000 files, 30 CoW checkpoints, metadata+history) ==="
    );
    println!("  open:          {open_ms:8.2} ms | reads={open_reads} bytes={open_bytes}");
    println!(
        "  history_pts:   {hp_ms:8.2} ms | count={} reads={hp_reads} bytes={hp_bytes}",
        hps.len()
    );
    println!(
        "  deep metadata: {scan_ms:8.2} ms | reads={scan_reads} (small={scan_small}) bytes={:.2} MiB | est@0.3ms/read={est_hdd_sec:.2}s",
        scan_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  entries:       live={live_count} deleted={} (expected>={deleted_expected}, orphans={orphan_del}) progress_events={progress_events}",
        del_paths.len()
    );
    assert!(del_paths.len() >= deleted_expected);
    assert_eq!(orphan_del, 0, "no deleted files should fall into $Orphans");
}

#[test]
#[ignore = "performance benchmark"]
fn bench_apfs_snapshots_and_checkpoints() {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: 4096,
        block_count: 65536,
        desc_blocks: 40,
        data_blocks: 40,
        omap_max_leaf_entries: 16,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "SnapVol", false);
    vol.max_leaf_records = 32;
    vol.keep_omap_history = true;
    for d in 0..10 {
        vol.mkdir(&format!("/d{d}"));
    }
    let payload = vec![0xCDu8; 4096];
    for i in 0..600 {
        vol.add_file(
            &mut cb,
            &format!("/d{}/f{i:04}.dat", i % 10),
            &payload,
            Layout::Contiguous,
        );
    }
    for step in 0..8 {
        cb.commit(&mut [&mut vol]);
        if step % 2 == 0 {
            vol.snapshot(&mut cb, &format!("snap_{step}"));
        }
        vol.remove(&mut cb, &format!("/d{}/f{:04}.dat", step % 10, step));
    }
    cb.commit(&mut [&mut vol]);

    let dev = Arc::new(CountingDevice::new(MemoryBlockDevice::new(
        cb.bytes().to_vec(),
    )));
    let fs = ApfsDriver::new().open(dev.clone()).unwrap();
    dev.reset();
    let t0 = Instant::now();
    let mut live = 0usize;
    let mut del_cp = 0usize;
    let mut del_snap = 0usize;
    let mut noop = NoopSweep;
    fs.scan_with_sweep(
        &ScanOptions::new(FsScanMode::DeepMetadata),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                for e in batch {
                    match e.source {
                        EntrySource::Live => live += 1,
                        EntrySource::DeletedCheckpoint => del_cp += 1,
                        EntrySource::DeletedSnapshot => del_snap += 1,
                        _ => {}
                    }
                }
            }
        },
        &mut noop,
    )
    .unwrap();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (reads, bytes, small) = dev.stats();
    println!("\n=== BENCH 1B: APFS testgen (600 files, 9 checkpoints + 4 snapshots) ===");
    println!(
        "  deep metadata: {ms:8.2} ms | reads={reads} (small={small}) bytes={:.2} MiB",
        bytes as f64 / (1024.0 * 1024.0)
    );
    println!("  entries:       live={live} del_cp={del_cp} del_snap={del_snap}");
    assert!(del_cp + del_snap >= 8);
}

#[cfg(unix)]
#[test]
#[ignore = "performance benchmark"]
fn bench_helper_ipc() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    use bib_engine::helper::{serve, HelperClient, HelperPolicy};

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("disk.img");
    {
        let mut f = std::fs::File::create(&img_path).unwrap();
        let block = vec![0x5Au8; 1 << 20];
        for _ in 0..64 {
            f.write_all(&block).unwrap();
        }
    }

    let (mut s_sock, c_sock) = UnixStream::pair().unwrap();
    let mut s_read = s_sock.try_clone().unwrap();
    let srv = std::thread::spawn(move || {
        let _ = serve(
            &mut s_read,
            &mut s_sock,
            &HelperPolicy {
                allow_regular_files: true,
            },
        );
    });

    let c_read = c_sock.try_clone().unwrap();
    let client = Arc::new(HelperClient::new(c_read, c_sock).unwrap());
    let dev = client.open_device(img_path.to_str().unwrap()).unwrap();

    // 1. 4,000 repeated random 4 KiB metadata reads (working set = 256 blocks = 1 MiB)
    let mut buf4k = vec![0u8; 4096];
    let t0 = Instant::now();
    for i in 0..4000u64 {
        let blk = (i * 73) % 256;
        dev.read_exact_at(blk * 4096, &mut buf4k).unwrap();
    }
    let meta_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. 4,000 unique 4 KiB metadata reads
    let t1 = Instant::now();
    for i in 0..4000u64 {
        dev.read_exact_at(i * 4096, &mut buf4k).unwrap();
    }
    let uniq_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // 3. 16 x 4 MiB sequential reads (64 MiB)
    let mut buf4m = vec![0u8; 4 << 20];
    let t2 = Instant::now();
    for i in 0..16u64 {
        dev.read_exact_at(i * (4 << 20), &mut buf4m).unwrap();
    }
    let seq_s = t2.elapsed().as_secs_f64();

    drop(dev);
    drop(client);
    let _ = srv.join();

    println!("\n=== BENCH 2: Helper IPC (UnixStream) ===");
    println!(
        "  4k repeated (4000 ops, 256 blks): {meta_ms:8.2} ms ({:.0} ops/s)",
        4000.0 / (meta_ms / 1000.0)
    );
    println!(
        "  4k unique   (4000 ops):           {uniq_ms:8.2} ms ({:.0} ops/s)",
        4000.0 / (uniq_ms / 1000.0)
    );
    println!(
        "  64 MiB sequential (16x4MiB):      {:.2} ms ({:.1} MiB/s)",
        seq_s * 1000.0,
        64.0 / seq_s
    );
}

#[test]
#[ignore = "performance benchmark"]
fn bench_carver_throughput() {
    let size = 64 << 20; // 64 MiB

    let mut rand_buf = vec![0u8; size];
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    for chunk in rand_buf.as_chunks_mut::<8>().0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }

    let zero_buf = vec![0u8; size];

    let mut mixed_buf = vec![0u8; size];
    mixed_buf[size / 2..].copy_from_slice(&rand_buf[..size / 2]);
    let mut sqlite_page = vec![0u8; 4096];
    sqlite_page[..16].copy_from_slice(b"SQLite format 3\0");
    sqlite_page[16..18].copy_from_slice(&4096u16.to_be_bytes());
    sqlite_page[18] = 1;
    sqlite_page[19] = 1;
    sqlite_page[21] = 64;
    sqlite_page[22] = 32;
    sqlite_page[23] = 32;
    sqlite_page[24..28].copy_from_slice(&7u32.to_be_bytes());
    sqlite_page[28..32].copy_from_slice(&1u32.to_be_bytes());
    sqlite_page[56..60].copy_from_slice(&1u32.to_be_bytes());
    sqlite_page[92..96].copy_from_slice(&7u32.to_be_bytes());
    sqlite_page[100] = 0x0D;
    for k in 0..16 {
        let off = k * (4 << 20) + 4096;
        mixed_buf[off..off + 4096].copy_from_slice(&sqlite_page);
    }

    let carver = Carver::new();
    let cfg = CarveConfig::default();

    let run_one = |label: &str, data: Vec<u8>, c: &CarveConfig| {
        let dev = Arc::new(CountingDevice::new(MemoryBlockDevice::new(data)));
        let t0 = Instant::now();
        let mut hits = 0usize;
        let summary = carver
            .carve_stream(dev.as_ref() as &dyn BlockDevice, c, |_| hits += 1, |_| {})
            .unwrap();
        let secs = t0.elapsed().as_secs_f64();
        let (reads, bytes, small) = dev.stats();
        println!(
            "  {label:<22}: {:7.2} ms | {:7.1} MiB/s | reads={reads} (small={small}) read_bytes={:.1} MiB | hits={hits}",
            secs * 1000.0,
            (summary.bytes_scanned as f64 / (1024.0 * 1024.0)) / secs,
            bytes as f64 / (1024.0 * 1024.0)
        );
    };

    // (d) ASCII-heavy random (simulating text/logs/source/XML/JSON where Tar/Text/Pgp fire heavily!)
    let mut ascii_buf = vec![0u8; 32 << 20];
    let mut y = 0x1234_5678_9ABC_DEF0_u64;
    for chunk in ascii_buf.as_chunks_mut::<4096>().0 {
        y ^= y << 13;
        y ^= y >> 7;
        y ^= y << 17;
        // Fill first 16 bytes with printable ASCII / non-text mix so naive probe() fires
        chunk[0] = b'A' + (y % 26) as u8;
        chunk[1] = b'a' + ((y >> 8) % 26) as u8;
        chunk[2..8].copy_from_slice(&(y).to_le_bytes()[..6]);
        chunk[8..16].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    }

    // (e) Unaligned 8 MiB random
    let unaligned_rand = rand_buf[..8 << 20].to_vec();
    let cfg_unaligned = CarveConfig {
        scan_unaligned: true,
        ..CarveConfig::default()
    };

    let cfg_all_cat = CarveConfig {
        enabled_categories: bib_carver::CategorySet::all(),
        ..CarveConfig::default()
    };

    println!("\n=== BENCH 3: bib-carver Throughput ===");
    run_one("64M random", rand_buf.clone(), &cfg);
    run_one("64M zeros", zero_buf.clone(), &cfg);
    run_one("64M mixed", mixed_buf, &cfg);
    run_one("32M ascii-lead+Text", ascii_buf, &cfg_all_cat);
    run_one("8M unaligned random", unaligned_rand, &cfg_unaligned);

    // (f) Fused APFS BlockSweepCollector + Carver on 64M zeros and 64M random
    for (label, data) in [
        ("64M fused APFS zeros", zero_buf),
        ("64M fused APFS rand", rand_buf),
    ] {
        let mut collector = fs_apfs::carve::BlockSweepCollector::new(
            4096,
            (data.len() / 4096) as u64,
            0,
            Vec::new(),
            std::collections::HashSet::new(),
        );
        let dev = Arc::new(CountingDevice::new(MemoryBlockDevice::new(data)));
        let t0 = Instant::now();
        let mut hits = 0usize;
        let summary = carver
            .carve_stream_observed(
                dev.as_ref() as &dyn BlockDevice,
                &cfg,
                |_| hits += 1,
                |_| {},
                |off, chunk| {
                    collector.observe(off, chunk);
                },
            )
            .unwrap();
        let secs = t0.elapsed().as_secs_f64();
        println!(
            "  {label:<22}: {:7.2} ms | {:7.1} MiB/s | hits={hits}",
            secs * 1000.0,
            (summary.bytes_scanned as f64 / (1024.0 * 1024.0)) / secs,
        );
    }

    // (g) Simulated I/O latency (4ms per 8 MiB read = ~2 GB/s device) with 64 MiB unaligned=false + ASCII-lead CPU load
    #[derive(Debug)]
    struct SlowDev(MemoryBlockDevice);
    impl BlockDevice for SlowDev {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_millis(4));
            self.0.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn block_size(&self) -> u32 {
            4096
        }
    }
    let slow_data = vec![0xFFu8; 64 << 20];
    let slow_dev = SlowDev(MemoryBlockDevice::new(slow_data));
    let cfg_slow = CarveConfig {
        scan_unaligned: true,
        end_offset: Some(16 << 20),
        ..CarveConfig::default()
    };
    let t_slow = Instant::now();
    let sum_slow = carver
        .carve_stream(&slow_dev as &dyn BlockDevice, &cfg_slow, |_| {}, |_| {})
        .unwrap();
    let slow_ms = t_slow.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  16M slow-IO+unaligned : {:7.2} ms | {:7.1} MiB/s (2x8MiB @ 4ms IO, sync)",
        slow_ms,
        (sum_slow.bytes_scanned as f64 / (1024.0 * 1024.0)) / (slow_ms / 1000.0)
    );

    // (h) HDD-realistic I/O overlap: 32 MiB (4 x 8 MiB @ 30 ms read) + unaligned scan (~40ms/8MiB)
    #[derive(Debug)]
    struct HddDev(MemoryBlockDevice);
    impl BlockDevice for HddDev {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_millis(30));
            self.0.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn block_size(&self) -> u32 {
            4096
        }
    }
    let mut hdd_data = vec![0u8; 32 << 20];
    let mut z = 0xCAFE_BABE_1234_5678_u64;
    for chunk in hdd_data.as_chunks_mut::<8>().0 {
        z ^= z << 13;
        z ^= z >> 7;
        z ^= z << 17;
        chunk.copy_from_slice(&z.to_le_bytes());
    }
    let hdd_dev = HddDev(MemoryBlockDevice::new(hdd_data));
    let cfg_hdd = CarveConfig {
        scan_unaligned: true,
        ..CarveConfig::default()
    };
    let t_hs = Instant::now();
    let sum_hs = carver
        .carve_stream(&hdd_dev as &dyn BlockDevice, &cfg_hdd, |_| {}, |_| {})
        .unwrap();
    let hs_ms = t_hs.elapsed().as_secs_f64() * 1000.0;
    let t_hp = Instant::now();
    let sum_hp = carver
        .carve_stream_pipelined(&hdd_dev as &dyn BlockDevice, &cfg_hdd, |_| {}, |_| {})
        .unwrap();
    let hp_ms = t_hp.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  32M HDD sync          : {:7.2} ms | {:7.1} MiB/s (4x8MiB @ 30ms IO)",
        hs_ms,
        (sum_hs.bytes_scanned as f64 / (1024.0 * 1024.0)) / (hs_ms / 1000.0)
    );
    println!(
        "  32M HDD pipelined     : {:7.2} ms | {:7.1} MiB/s (double-buffered read-ahead)",
        hp_ms,
        (sum_hp.bytes_scanned as f64 / (1024.0 * 1024.0)) / (hp_ms / 1000.0)
    );
}

#[test]
#[ignore = "performance benchmark"]
fn bench_sqlite_session_and_export() {
    let tmp = tempfile::tempdir().unwrap();
    let img_dir = tmp.path().join("src");
    std::fs::create_dir_all(&img_dir).unwrap();
    let img_path = img_dir.join("bench.img");
    std::fs::write(&img_path, vec![0x5Eu8; 32 << 20]).unwrap();
    let db_path = tmp.path().join("bench.bibscan");

    // 1. SQLite insert + entries_after pull-mode streaming for 50,000 entries
    let n = 50_000usize;
    let mut entries = Vec::with_capacity(n);
    for d in 0..100u64 {
        entries.push(FsEntry {
            id: d + 1,
            parent_id: None,
            path: format!("/WD12TB/dir_{d:03}"),
            name: format!("dir_{d:03}"),
            kind: EntryKind::Directory,
            size: 0,
            created: Some(1_700_000_000_000),
            modified: Some(1_700_000_000_000),
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            extents: Vec::new(),
            fs_meta: serde_json::json!({"inode": d + 10, "xid": 3576}),
        });
    }
    for i in 0..(n - 100) as u64 {
        let d = i % 100;
        entries.push(FsEntry {
            id: 1000 + i,
            parent_id: Some(d + 1),
            path: format!("/WD12TB/dir_{d:03}/photo_{i:06}.jpg"),
            name: format!("photo_{i:06}.jpg"),
            kind: EntryKind::File,
            size: 4096 * ((i % 16) + 1),
            created: Some(1_700_000_000_000),
            modified: Some(1_700_000_000_000 + i as i64 * 1000),
            accessed: None,
            deleted: i % 10 == 0,
            source: if i % 10 == 0 {
                EntrySource::DeletedCheckpoint
            } else {
                EntrySource::Live
            },
            health: RecoveryHealth::Intact,
            extents: vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some((i % 4096) * 4096),
                len: 4096 * ((i % 16) + 1),
            }],
            fs_meta: serde_json::json!({"inode": i + 1000, "xid": 3576}),
        });
    }

    let reg = DriverRegistry::new().with(Arc::new(SyntheticDriver {
        entries: Arc::new(entries),
    }));
    let source = Source::open(&img_path).unwrap();
    let mut session = ScanSession::create(&db_path).unwrap();
    let cfg = ScanConfig {
        mode: EngineScanMode::FastOnly,
        ..ScanConfig::default()
    };

    let t0 = Instant::now();
    Scanner::new(reg)
        .run(&source, &cfg, &mut session, &mut |_| {})
        .unwrap();
    let ins_s = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut after = 0i64;
    let mut total_pulled = 0usize;
    loop {
        let page = session.entries_after(after, 4000).unwrap();
        if page.is_empty() {
            break;
        }
        after = page.last().unwrap().0.id;
        total_pulled += page.len();
    }
    let pull_s = t1.elapsed().as_secs_f64();

    let t1b = Instant::now();
    let mut after_s = 0i64;
    let mut total_summary = 0usize;
    loop {
        let page = session.entries_after_summary(after_s, 8000).unwrap();
        if page.is_empty() {
            break;
        }
        after_s = page.last().unwrap().0.id;
        total_summary += page.len();
    }
    let summary_s = t1b.elapsed().as_secs_f64();

    println!("\n=== BENCH 4: SQLite ScanSession ({n} entries) ===");
    println!(
        "  insert (50x1000): {:7.2} ms ({:.0} rows/s)",
        ins_s * 1000.0,
        n as f64 / ins_s
    );
    println!(
        "  entries_after:    {:7.2} ms ({:.0} rows/s, total={total_pulled})",
        pull_s * 1000.0,
        total_pulled as f64 / pull_s
    );
    println!(
        "  entries_summary:  {:7.2} ms ({:.0} rows/s, total={total_summary})",
        summary_s * 1000.0,
        total_summary as f64 / summary_s
    );
    assert_eq!(total_pulled, n);
    assert_eq!(total_summary, n);

    // 2. Recovery Export: 1,000 small files across 50 nested dirs + 1x16MiB 64-extent file
    let export_db = tmp.path().join("export.bibscan");
    let mut exp_entries = Vec::new();
    for d in 0..50u64 {
        exp_entries.push(FsEntry {
            id: d + 1,
            parent_id: None,
            path: format!("/Vol/a/b/c/dir_{d:02}"),
            name: format!("dir_{d:02}"),
            kind: EntryKind::Directory,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            extents: Vec::new(),
            fs_meta: serde_json::json!({}),
        });
    }
    for i in 0..1000u64 {
        let d = i % 50;
        exp_entries.push(FsEntry {
            id: 1000 + i,
            parent_id: Some(d + 1),
            path: format!("/Vol/a/b/c/dir_{d:02}/small_{i:04}.bin"),
            name: format!("small_{i:04}.bin"),
            kind: EntryKind::File,
            size: 4096,
            created: None,
            modified: None,
            accessed: None,
            deleted: true,
            source: EntrySource::DeletedCheckpoint,
            health: RecoveryHealth::Intact,
            extents: vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(i * 4096),
                len: 4096,
            }],
            fs_meta: serde_json::json!({}),
        });
    }
    let big_extents: Vec<ExtentRun> = (0..64u64)
        .map(|k| ExtentRun {
            logical_offset: k * (256 << 10),
            phys_offset: Some((8 << 20) + k * (256 << 10)),
            len: 256 << 10,
        })
        .collect();
    exp_entries.push(FsEntry {
        id: 99999,
        parent_id: Some(1),
        path: "/Vol/a/b/c/dir_00/big_16m.bin".into(),
        name: "big_16m.bin".into(),
        kind: EntryKind::File,
        size: 16 << 20,
        created: None,
        modified: None,
        accessed: None,
        deleted: true,
        source: EntrySource::DeletedCheckpoint,
        health: RecoveryHealth::Intact,
        extents: big_extents,
        fs_meta: serde_json::json!({}),
    });

    let exp_entries_arc = Arc::new(exp_entries);
    let exp_reg = DriverRegistry::new().with(Arc::new(SyntheticDriver {
        entries: Arc::clone(&exp_entries_arc),
    }));
    let exp_reg2 = DriverRegistry::new().with(Arc::new(SyntheticDriver {
        entries: exp_entries_arc,
    }));
    let mut exp_session = ScanSession::create(&export_db).unwrap();
    Scanner::new(exp_reg)
        .run(&source, &cfg, &mut exp_session, &mut |_| {})
        .unwrap();

    let all_rows = exp_session.entries_after(0, 2000).unwrap();
    let file_ids: Vec<i64> = all_rows
        .iter()
        .filter(|(e, _)| e.kind == EntryKind::File)
        .map(|(e, _)| e.id)
        .collect();

    let dest_dir = tmp.path().join("recovered");
    let ctx = RecoveryContext::with_source(&exp_reg2, exp_session, source, None).unwrap();
    let opts = ExportOptions {
        write_manifest: true,
        preserve_paths: true,
        ..ExportOptions::default()
    };

    let mut progress_calls = 0usize;
    let t2 = Instant::now();
    let report = export_entries(&ctx, &file_ids, &dest_dir, &opts, &mut |_| {
        progress_calls += 1;
    })
    .unwrap();
    let exp_ms = t2.elapsed().as_secs_f64() * 1000.0;

    println!(
        "\n=== BENCH 5: Recovery Export (1000 small + 1x16MiB 64-extent + SHA256 manifest) ==="
    );
    println!(
        "  export:        {exp_ms:8.2} ms | files={} bytes={:.2} MiB ({:.1} MiB/s) | progress_calls={progress_calls}",
        report.files_recovered,
        report.bytes_written as f64 / (1024.0 * 1024.0),
        (report.bytes_written as f64 / (1024.0 * 1024.0)) / (exp_ms / 1000.0)
    );
    assert_eq!(report.files_recovered, 1001);
}
