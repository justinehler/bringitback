//! Deep-recovery tests: the incremental orphan pool and the engine's fused sweep,
//! mirror fallback, parity rebuilds, backup roots and multi-device diagnostics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bib_fs::{
    BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FsEntry,
    MountedFs, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver, SweepReport,
};
use bib_io::MemoryBlockDevice;
use common::{
    compress, extent_item, inode_item, standard, Comp, Ext, Image, Ino, Layout, Subvol, Tree,
    META_PHYS, MIB, NODESIZE,
};
use fs_btrfs::checksum::CsumType;
use fs_btrfs::structs::{key_type as kt, Key};
use fs_btrfs::BtrfsDriver;

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;

fn device(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

/// The engine's sweep, simulated: reads the device in fixed chunks and records, for
/// every batch of entries the driver emits, how far the sweep had got.
struct TestSweep {
    dev: Arc<dyn BlockDevice>,
    chunk: usize,
    pos: Arc<Mutex<u64>>,
    limit: u64,
}

impl BlockSweep for TestSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        let end = self.dev.len().min(self.limit);
        let mut buf = vec![0u8; self.chunk];
        let mut off = 0u64;
        while off < end {
            let n = (end - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            *self.pos.lock().unwrap() = off + n as u64;
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: off,
            complete: off >= self.dev.len(),
        })
    }
}

struct Fused {
    /// Every emitted entry with the sweep position at the time.
    emitted: Vec<(u64, FsEntry)>,
    result: Result<(), BibFsError>,
}

fn fused_scan(fs: &dyn MountedFs, dev: Arc<dyn BlockDevice>, chunk: usize, limit: u64) -> Fused {
    let pos = Arc::new(Mutex::new(0u64));
    let mut sweep = TestSweep {
        dev,
        chunk,
        pos: Arc::clone(&pos),
        limit,
    };
    let mut emitted = Vec::new();
    let result = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                let at = *pos.lock().unwrap();
                emitted.extend(b.into_iter().map(|e| (at, e)));
            }
        },
        &mut sweep,
    );
    Fused { emitted, result }
}

/// The final state of every id (last emission wins), as the engine stores it.
fn final_state(emitted: &[(u64, FsEntry)]) -> HashMap<String, FsEntry> {
    let mut by_id: HashMap<u64, FsEntry> = HashMap::new();
    for (_, e) in emitted {
        by_id.insert(e.id, e.clone());
    }
    by_id.into_values().map(|e| (e.path.clone(), e)).collect()
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 5000];
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn ino(mode: u32, size: u64, gen: u64) -> Ino {
    Ino {
        mode,
        size,
        gen,
        transid: gen,
        parent: 0,
        name: Vec::new(),
        index: 0,
        exts: Vec::new(),
    }
}

fn inode_ref(index: u64, name: &str) -> Vec<u8> {
    let mut r = index.to_le_bytes().to_vec();
    r.extend_from_slice(&(name.len() as u16).to_le_bytes());
    r.extend_from_slice(name.as_bytes());
    r
}

/// Where a block with logical address `logical` sits in the image (first DUP copy).
fn meta_phys(logical: u64) -> usize {
    Image::phys_of(logical)[0] as usize
}

/// An image whose deleted folder `/rescued` is described by two orphaned leaves far
/// apart on disk: the files' leaf sits in the metadata chunk, the folder's own leaf was
/// moved to the end of the device (past the superblock mirror).
struct Scenario {
    image: Vec<u8>,
    multi: Vec<u8>,
    inline: Vec<u8>,
}

fn scenario() -> Scenario {
    let mut im = Image::new(CsumType::Crc32c);
    let mut t = Tree::new(2);
    let docs = t.mkdir(256, "docs", 2);
    im.add_file(&mut t, docs, "keep.txt", b"live\n", Layout::Inline, 2);
    im.commit(&[Subvol::top(&t)]);

    // Orphaned leaves (generation 3), never referenced by any tree.
    let multi = common::noise(42, 3 * 4096 + 100);
    let mut file_items = Vec::new();
    let mut f = ino(S_IFREG | 0o644, multi.len() as u64, 3);
    f.parent = 1000;
    file_items.push((Key::new(1001, kt::INODE_ITEM, 0), inode_item(&f)));
    file_items.push((
        Key::new(1001, kt::INODE_REF, 1000),
        inode_ref(2, "multi.bin"),
    ));
    // Three regular extents in separate disk extents (out of order on disk).
    let pieces: Vec<&[u8]> = multi.chunks(5000).collect();
    let mut off = 0u64;
    for p in pieces {
        let (disk, disk_len) = im.alloc_data(p);
        let (k, v) = extent_item(&Ext::Reg {
            off,
            disk,
            disk_len,
            offset: 0,
            num: p.len() as u64,
            ram: disk_len,
            comp: 0,
            gen: 3,
        });
        file_items.push((Key::new(1001, kt::EXTENT_DATA, k), v));
        off += p.len() as u64;
    }
    let inline = common::text(9, 1800);
    let zipped = compress(Comp::Zlib, &inline);
    let mut g = ino(S_IFREG | 0o644, inline.len() as u64, 3);
    g.parent = 1000;
    file_items.push((Key::new(1002, kt::INODE_ITEM, 0), inode_item(&g)));
    file_items.push((
        Key::new(1002, kt::INODE_REF, 1000),
        inode_ref(3, "inline.txt"),
    ));
    let (k, v) = extent_item(&Ext::Inline {
        data: zipped,
        ram: inline.len() as u64,
        comp: 1,
    });
    file_items.push((Key::new(1002, kt::EXTENT_DATA, k), v));
    im.write_stale_leaf(5, 3, file_items);
    let dir_leaf = im.write_stale_leaf(
        5,
        3,
        vec![
            (
                Key::new(1000, kt::INODE_ITEM, 0),
                inode_item(&ino(S_IFDIR | 0o755, 0, 3)),
            ),
            (Key::new(1000, kt::INODE_REF, 256), inode_ref(9, "rescued")),
        ],
    );
    im.add_file(&mut t, docs, "later.txt", b"later\n", Layout::Inline, 4);
    im.commit(&[Subvol::top(&t)]);
    let mut image = im.finish();
    // Move the folder's leaf to the end of the device.
    let ns = NODESIZE as usize;
    let src = meta_phys(dir_leaf);
    let block = image[src..src + ns].to_vec();
    for p in Image::phys_of(dir_leaf) {
        image[p as usize..p as usize + ns].fill(0);
    }
    let dst = 66 * MIB as usize;
    image[dst..dst + ns].copy_from_slice(&block);
    Scenario {
        image,
        multi,
        inline,
    }
}

#[test]
fn fused_sweep_streams_orphans_mid_sweep_and_upgrades_placeholders() {
    let sc = scenario();
    let dev = device(sc.image.clone());
    let fs = BtrfsDriver.open(Arc::clone(&dev)).unwrap();
    let r = fused_scan(fs.as_ref(), Arc::clone(&dev), 1 << 20, u64::MAX);
    r.result.unwrap();
    // Mid-sweep: the files were streamed long before the sweep reached the folder's
    // leaf at 66 MiB, under a synthetic placeholder for their unknown folder.
    let early: Vec<&(u64, FsEntry)> = r
        .emitted
        .iter()
        .filter(|(at, e)| e.source == EntrySource::DeletedOrphan && *at <= 65 * MIB)
        .collect();
    let early_paths: Vec<&str> = early.iter().map(|(_, e)| e.path.as_str()).collect();
    assert!(
        early_paths.contains(&"/$Orphans/top-level/#1000/multi.bin"),
        "{early_paths:#?}"
    );
    let placeholder = early
        .iter()
        .find(|(_, e)| e.path == "/$Orphans/top-level/#1000")
        .map(|(_, e)| e.clone())
        .expect("placeholder folder");
    assert_eq!(placeholder.kind, EntryKind::Directory);
    assert_eq!(placeholder.fs_meta["synthetic"], true);
    // Parents always precede their children in the stream.
    let mut seen = std::collections::HashSet::new();
    for (_, e) in &r.emitted {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} before its parent", e.path);
        }
        seen.insert(e.id);
    }
    // After the sweep: the placeholder was upgraded in place (same id) to the real
    // folder, and its children moved with it.
    let m = final_state(&r.emitted);
    let rescued = &m["/rescued"];
    assert_eq!(rescued.id, placeholder.id);
    assert_eq!(rescued.kind, EntryKind::Directory);
    assert_eq!(rescued.fs_meta["synthetic"], false);
    assert!(rescued.deleted);
    assert!(!m.contains_key("/$Orphans/top-level/#1000"));
    let multi = &m["/rescued/multi.bin"];
    assert_eq!(multi.parent_id, Some(rescued.id));
    assert_eq!(multi.source, EntrySource::DeletedOrphan);
    assert_eq!(multi.health, RecoveryHealth::Intact);
    assert_eq!(multi.extents.len(), 3, "{:?}", multi.extents);
    assert_eq!(read_all(fs.as_ref(), multi), sc.multi);
    let inline = &m["/rescued/inline.txt"];
    assert_eq!(read_all(fs.as_ref(), inline), sc.inline);
    // Live files are untouched.
    assert!(!m["/docs/keep.txt"].deleted);
    assert!(!m["/docs/later.txt"].deleted);
}

#[test]
fn self_read_sweep_matches_the_fused_sweep() {
    let sc = scenario();
    let dev = device(sc.image.clone());
    let fs = BtrfsDriver.open(Arc::clone(&dev)).unwrap();
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FullWithCarve), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b.into_iter().map(|e| (0u64, e)));
        }
    })
    .unwrap();
    let own = final_state(&entries);
    let fused = final_state(&fused_scan(fs.as_ref(), dev, 777_777, u64::MAX).emitted);
    let mut a: Vec<&String> = own.keys().collect();
    let mut b: Vec<&String> = fused.keys().collect();
    a.sort();
    b.sort();
    assert_eq!(a, b);
    assert!(own.contains_key("/rescued/multi.bin"));
}

#[test]
fn stopped_fused_sweep_reports_what_it_found_then_cancels() {
    let sc = scenario();
    let dev = device(sc.image.clone());
    let fs = BtrfsDriver.open(Arc::clone(&dev)).unwrap();
    // The sweep stops at 40 MiB: the folder's leaf is never seen.
    let r = fused_scan(fs.as_ref(), dev, 1 << 20, 40 * MIB);
    assert!(matches!(r.result, Err(BibFsError::Cancelled)));
    let m = final_state(&r.emitted);
    assert!(m.contains_key("/$Orphans/top-level/#1000/multi.bin"));
    assert!(!m.contains_key("/rescued"));
}

#[test]
fn fused_sweep_on_the_standard_fixture_finds_every_tier() {
    let f = standard(CsumType::Crc32c);
    let dev = device(f.image.clone());
    let fs = BtrfsDriver.open(Arc::clone(&dev)).unwrap();
    let r = fused_scan(fs.as_ref(), dev, 3 << 20, u64::MAX);
    r.result.unwrap();
    let m = final_state(&r.emitted);
    for path in f.deleted.keys() {
        assert!(m.contains_key(path.as_str()), "{path} missing");
        assert!(m[path.as_str()].deleted, "{path}");
    }
    for (path, content) in &f.deleted {
        if m[path.as_str()].source == EntrySource::DeletedOrphan {
            assert_eq!(&read_all(fs.as_ref(), &m[path.as_str()]), content, "{path}");
        }
    }
}

#[test]
fn dup_mirror_rescues_a_corrupt_primary_tree_block() {
    let f = standard(CsumType::Crc32c);
    let mut img = f.image.clone();
    // Corrupt only the first copy of every live leaf of the top-level tree: every
    // block must come from the second DUP copy (no fallback to older generations).
    let ns = NODESIZE as usize;
    let mut damaged = 0;
    for i in 0..(8 * MIB as usize) / ns {
        let at = META_PHYS[0] as usize + i * ns;
        let h = fs_btrfs::structs::Header::parse(&img[at..at + ns]).unwrap();
        if h.fsid == *b"BringItBackBtrfs" && h.generation == f.current_gen && h.owner == 5 {
            img[at + 200..at + 260].fill(0x5A);
            damaged += 1;
        }
    }
    assert!(damaged > 0);
    let fs = BtrfsDriver.open(device(img)).unwrap();
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .unwrap();
    assert!(
        !warnings.iter().any(|w| w.contains("damaged")),
        "{warnings:?}"
    );
    let m: HashMap<&str, &FsEntry> = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
}

#[test]
fn backup_root_mounts_when_the_current_root_tree_is_destroyed() {
    let f = standard(CsumType::Crc32c);
    let mut img = f.image.clone();
    // Find the current root-tree root (owner 1, newest generation) and destroy both
    // copies.
    let ns = NODESIZE as usize;
    let mut destroyed = 0;
    for base in META_PHYS {
        for i in 0..(8 * MIB as usize) / ns {
            let at = base as usize + i * ns;
            let Some(h) = fs_btrfs::structs::Header::parse(&img[at..at + ns]) else {
                continue;
            };
            if h.fsid == *b"BringItBackBtrfs" && h.owner == 1 && h.generation == f.current_gen {
                img[at..at + ns].fill(0);
                destroyed += 1;
            }
        }
    }
    assert!(destroyed >= 2);
    let fs = BtrfsDriver.open(device(img)).unwrap();
    let info = fs.info();
    let warnings = info.details["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("mounted backup generation")),
        "{warnings:?}"
    );
    assert!(info.details["generation"].as_u64().unwrap() < f.current_gen);
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b)
        }
    })
    .unwrap();
    let m: HashMap<&str, &FsEntry> = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    // Files of the backup generation read back intact.
    assert_eq!(
        read_all(fs.as_ref(), m["/docs/readme.txt"]),
        f.live["/docs/readme.txt"]
    );
    assert_eq!(
        read_all(fs.as_ref(), m["/docs/zlib.txt"]),
        f.live["/docs/zlib.txt"]
    );
    // Older generations and orphans are still recovered.
    assert!(m["/projects/alpha/notes/ancient.txt"].deleted);
}

#[test]
fn single_device_reports_its_profiles() {
    let f = standard(CsumType::Crc32c);
    let fs = BtrfsDriver.open(device(f.image.clone())).unwrap();
    let d = &fs.info().details["devices"];
    assert_eq!(d["profiles"]["metadata"], "DUP");
    assert_eq!(d["profiles"]["data"], "SINGLE");
    assert_eq!(d["missing"].as_array().unwrap().len(), 0);
    assert_eq!(d["degraded_chunks"], 0);
}

/// A sweep that requests cancellation (as the engine does on pause) once it reaches
/// `at`, then reports an incomplete sweep.
struct StoppingSweep {
    dev: Arc<dyn BlockDevice>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    at: u64,
}

impl BlockSweep for StoppingSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        while off < self.dev.len() {
            if off >= self.at {
                self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
                break;
            }
            let n = (self.dev.len() - off).min(buf.len() as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: off,
            complete: false,
        })
    }
}

#[test]
fn paused_sweep_still_sends_buffered_and_deferred_orphans() {
    let sc = scenario();
    let dev = device(sc.image.clone());
    let fs = BtrfsDriver.open(Arc::clone(&dev)).unwrap();
    let opts = ScanOptions::new(ScanMode::FullWithCarve);
    let mut sweep = StoppingSweep {
        dev,
        stop: Arc::clone(&opts.stop_flag),
        at: 40 * MIB,
    };
    let mut events = Vec::new();
    let r = fs.scan_with_sweep(&opts, &mut |ev| events.push(ev), &mut sweep);
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
    let problems = bib_fs::conformance::check_stream_events(&events);
    assert!(problems.is_empty(), "{problems:#?}");
    let emitted: Vec<(u64, FsEntry)> = events
        .into_iter()
        .filter_map(|ev| match ev {
            ScanEvent::EntriesBatch(b) => Some(b),
            _ => None,
        })
        .flatten()
        .map(|e| (0, e))
        .collect();
    let m = final_state(&emitted);
    // Found before the pause (its extents were still incomplete, so it was held
    // back): sent before the cancellation is reported.
    assert!(
        m.contains_key("/$Orphans/top-level/#1000/multi.bin"),
        "{:?}",
        m.keys().collect::<Vec<_>>()
    );
}

/// A device that records the offset of every read.
struct CountingDevice {
    inner: MemoryBlockDevice,
    reads: Mutex<Vec<(u64, usize)>>,
}

impl BlockDevice for CountingDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.lock().unwrap().push((offset, buf.len()));
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

#[test]
fn dup_metadata_reads_only_the_first_copy_when_it_is_good() {
    let f = standard(CsumType::Crc32c);
    let dev = Arc::new(CountingDevice {
        inner: MemoryBlockDevice::new(f.image.clone()),
        reads: Mutex::new(Vec::new()),
    });
    let fs = BtrfsDriver
        .open(Arc::clone(&dev) as Arc<dyn BlockDevice>)
        .unwrap();
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap();
    assert!(!entries.is_empty());
    let reads = dev.reads.lock().unwrap().clone();
    let (m0, m1) = (META_PHYS[0], META_PHYS[1]);
    let in_copy = |base: u64| {
        reads
            .iter()
            .filter(|&&(o, _)| o >= base && o < base + 8 * MIB)
            .count()
    };
    assert!(in_copy(m0) > 0);
    assert_eq!(in_copy(m1), 0, "the second DUP copy was read");
    // Tree blocks are read a level at a time with contiguous blocks coalesced: never
    // more reads than blocks.
    let bytes: usize = reads
        .iter()
        .filter(|&&(o, _)| o >= m0 && o < m0 + 8 * MIB)
        .map(|&(_, n)| n)
        .sum();
    assert!(
        in_copy(m0) <= bytes / NODESIZE as usize,
        "{} reads for {} blocks",
        in_copy(m0),
        bytes / NODESIZE as usize
    );
}

#[test]
fn sweep_chunking_does_not_change_results() {
    let f = standard(CsumType::Crc32c);
    let dev = MemoryBlockDevice::new(f.image.clone());
    let fs = BtrfsDriver.open(device(f.image.clone())).unwrap();
    let check = bib_fs::conformance::SweepCheck {
        reference_mode: ScanMode::FullWithCarve,
        rounds: 1,
        ..Default::default()
    };
    bib_fs::conformance::assert_sweep_chunk_invariance(fs.as_ref(), &dev, &check);
}
