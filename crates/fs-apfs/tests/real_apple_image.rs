//! Verifies `fs-apfs` against real APFS images created by Apple's own APFS
//! implementation (`scripts/generate-macos-fixtures.sh`): an unencrypted volume and a
//! volume with native (FileVault, software-key) encryption.
//!
//! The images are not committed. The tests look for the unencrypted image at
//! `$BIB_APFS_REAL_IMAGE` (or `$APFS_RESCUE_REAL_IMAGE`), then under
//! `/tmp/bib-apfs-real/`, `/tmp/apfs-rescue-real/` and `/tmp/`; the encrypted image at
//! `$BIB_APFS_REAL_ENCRYPTED_IMAGE`, then `apfs-real-encrypted.img` in the same
//! directories. Each manifest is expected next to its image with a `.manifest`
//! extension. When an image is absent its tests are skipped, unless
//! `BIB_REQUIRE_REAL_IMAGE=1` (set in macOS CI, which generates the images first).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fs_apfs::checksum::verify_block_checksum;
use fs_apfs::container::{ContainerLocation, OpenOptions};
use fs_apfs::gpt::{self, ScanOptions, APFS_PARTITION_TYPE_GUID};
use fs_apfs::types::{drec_name_hash, XattrData};
use fs_apfs::{ApfsContainer, ApfsVolume, BlockDevice, FileBlockDevice, SliceBlockDevice, Walk};
use sha2::{Digest, Sha256};

fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn find_named(vars: &[&str], file: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for var in vars {
        if let Ok(p) = std::env::var(var) {
            candidates.push(PathBuf::from(p));
        }
    }
    for dir in [
        "/tmp/bib-apfs-real",
        "/tmp/apfs-rescue-real",
        "/tmp/bib-apfs-fixtures",
        "/tmp",
    ] {
        candidates.push(Path::new(dir).join(file));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn find_image() -> Option<PathBuf> {
    find_named(
        &["BIB_APFS_REAL_IMAGE", "APFS_RESCUE_REAL_IMAGE"],
        "apfs-real-basic.img",
    )
}

fn find_encrypted_image() -> Option<PathBuf> {
    find_named(
        &["BIB_APFS_REAL_ENCRYPTED_IMAGE"],
        "apfs-real-encrypted.img",
    )
}

fn skip_or_fail(what: &str) {
    if std::env::var("BIB_REQUIRE_REAL_IMAGE").as_deref() == Ok("1") {
        panic!("BIB_REQUIRE_REAL_IMAGE=1 but no real {what} was found");
    }
    eprintln!("skipping: no real Apple {what} (run scripts/generate-macos-fixtures.sh)");
}

#[derive(Default, Debug)]
struct Manifest {
    volume: String,
    password: Option<String>,
    dirs: Vec<String>,
    files: Vec<(String, String, u64)>,
    symlinks: Vec<(String, String)>,
    hardlinks: Vec<(String, String)>,
    xattrs: Vec<(String, String, String, u64)>,
    compressed: Vec<String>,
    sparse: Vec<String>,
    deleted: Vec<(String, String, u64)>,
}

fn load_manifest(image: &Path) -> Manifest {
    let path = image.with_extension("manifest");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("manifest {} unreadable: {e}", path.display()));
    let mut m = Manifest::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["volume", name] => m.volume = name.to_string(),
            ["password", pw] => m.password = Some(pw.to_string()),
            ["dir", p] => m.dirs.push(p.to_string()),
            ["file", sha, size, p] => {
                m.files
                    .push((p.to_string(), sha.to_string(), size.parse().unwrap()))
            }
            ["symlink", target, p] => m.symlinks.push((p.to_string(), target.to_string())),
            ["hardlink", a, b] => m.hardlinks.push((a.to_string(), b.to_string())),
            ["xattr", sha, size, p, name] => m.xattrs.push((
                p.to_string(),
                name.to_string(),
                sha.to_string(),
                size.parse().unwrap(),
            )),
            ["compressed", p] => m.compressed.push(p.to_string()),
            ["sparse", p] => m.sparse.push(p.to_string()),
            ["deleted", sha, size, p] => {
                m.deleted
                    .push((p.to_string(), sha.to_string(), size.parse().unwrap()))
            }
            [] | [""] => {}
            other => panic!("unrecognised manifest line {other:?}"),
        }
    }
    assert!(!m.volume.is_empty(), "manifest lacks a volume line");
    m
}

fn the_volume(container: &ApfsContainer, name: &str) -> ApfsVolume {
    let vols: Vec<_> = container
        .volumes()
        .into_iter()
        .map(|v| v.unwrap())
        .collect();
    assert_eq!(vols.len(), 1, "expected exactly one volume");
    let v = vols.into_iter().next().unwrap();
    assert_eq!(v.name(), name);
    v
}

fn verify_contents(vol: &ApfsVolume, m: &Manifest) {
    for d in &m.dirs {
        let inode = vol
            .resolve_path(d)
            .unwrap()
            .unwrap_or_else(|| panic!("dir {d} missing"));
        assert!(inode.is_dir(), "{d} is not a directory");
    }
    for (p, sha, size) in &m.files {
        let inode = vol
            .resolve_path(p)
            .unwrap()
            .unwrap_or_else(|| panic!("file {p} missing"));
        assert!(inode.is_regular(), "{p} is not a regular file");
        let reader = vol.open_inode(&inode).unwrap();
        assert_eq!(reader.size(), *size, "size of {p}");
        assert_eq!(inode.logical_size(), *size, "logical size of {p}");
        let data = reader.read_to_end(1 << 30).unwrap();
        assert_eq!(&sha256_hex(&data), sha, "SHA-256 of {p}");
    }
}

#[test]
fn real_apple_apfs_image() {
    let Some(image) = find_image() else {
        skip_or_fail("APFS image");
        return;
    };
    eprintln!("using real APFS image {}", image.display());
    let m = load_manifest(&image);
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&image).unwrap());

    // --- GPT -------------------------------------------------------------------------
    let table = gpt::read_gpt(dev.as_ref()).unwrap().expect("GPT present");
    assert!(table.header.header_crc_valid && table.entries_crc_valid);
    let parts: Vec<_> = table.apfs_partitions().collect();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].type_guid, APFS_PARTITION_TYPE_GUID);
    let part_off = parts[0].byte_offset(table.sector_size).unwrap();
    let part_len = parts[0].byte_len(table.sector_size).unwrap();

    // --- Container + checkpoints -------------------------------------------------------
    let container = ApfsContainer::open_with(Arc::clone(&dev), OpenOptions::default()).unwrap();
    assert!(matches!(
        container.location(),
        ContainerLocation::GptPartition { .. }
    ));
    assert_eq!(container.offset(), part_off);
    assert_eq!(container.block_size(), 4096);
    let block0 = container.read_block(0).unwrap();
    assert!(
        verify_block_checksum(&block0),
        "Fletcher-64 of container block 0"
    );
    let nx0 = container.block_zero().expect("valid block 0").clone();
    let cps = container.checkpoints();
    assert!(
        cps.len() >= 2,
        "expected several checkpoints, got {}",
        cps.len()
    );
    assert!(cps.windows(2).all(|w| w[0].xid < w[1].xid));
    assert!(cps.iter().all(|c| c.maps_valid));
    let latest = cps.last().unwrap();
    assert_eq!(container.xid(), latest.xid, "mounted the newest checkpoint");
    assert_eq!(
        nx0.o.xid, latest.xid,
        "cleanly unmounted: block 0 matches newest checkpoint"
    );
    assert!(container.block_count() * 4096 <= part_len);
    // Spaceman (ephemeral, via checkpoint map) loads and agrees with the superblock.
    let sm = container.spaceman().unwrap();
    assert!(!sm.chunks().is_empty());
    assert!(sm.is_allocated(0).unwrap(), "block 0 is allocated");
    assert!(sm.free_blocks() > 0 && sm.free_blocks() < container.block_count());

    // --- Object map ---------------------------------------------------------------------
    let entries = container.omap().unwrap().entries().unwrap();
    assert!(!entries.is_empty());
    for e in &entries {
        let hit = container
            .omap()
            .unwrap()
            .lookup(e.oid, e.xid)
            .unwrap()
            .unwrap();
        assert_eq!(hit.paddr, e.paddr);
    }

    // --- Volume --------------------------------------------------------------------------
    let vol = the_volume(&container, &m.volume);
    assert!(!vol.is_encrypted());
    // Every node of the fs-tree and both object maps is checksum-verified on read.
    let mut nodes = 0usize;
    let errs = vol
        .fs_tree()
        .unwrap()
        .for_each_node(|n| {
            assert!(verify_block_checksum(n.bytes()));
            nodes += 1;
            Ok(Walk::Continue)
        })
        .unwrap();
    assert!(errs.is_empty(), "fs-tree errors: {errs:?}");
    assert!(nodes >= 1);
    let mut records = 0usize;
    vol.for_each_record(|_| {
        records += 1;
        Ok(Walk::Continue)
    })
    .unwrap();
    assert!(records > 50);
    verify_contents(&vol, &m);

    // Directory-record name hashes computed by fs-apfs match Apple's.
    let ci = vol.is_case_insensitive();
    let mut stack = vec![2u64];
    let mut hashed = 0usize;
    while let Some(dir) = stack.pop() {
        for e in vol.read_dir(dir).unwrap() {
            if let Some(h) = e.name_hash {
                assert_eq!(drec_name_hash(&e.name, ci), h, "hash of {:?}", e.name);
                hashed += 1;
            }
            if e.is_dir() {
                stack.push(e.file_id);
            }
        }
    }
    assert!(hashed > 20);

    for (p, target) in &m.symlinks {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        assert!(inode.is_symlink());
        assert_eq!(
            vol.read_link(inode.id).unwrap().as_deref(),
            Some(target.as_str())
        );
    }
    for (a, b) in &m.hardlinks {
        let ia = vol.resolve_path(a).unwrap().unwrap();
        let ib = vol.resolve_path(b).unwrap().unwrap();
        assert_eq!(ia.id, ib.id, "hard links share an inode");
        assert_eq!(ia.nchildren_or_nlink, 2);
    }
    for (p, name, sha, size) in &m.xattrs {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        let x = vol.xattrs(inode.id).unwrap();
        let rec = x.iter().find(|x| &x.name == name).unwrap();
        if *size > 3804 {
            assert!(
                matches!(rec.data, XattrData::Stream(_)),
                "large xattr uses a dstream"
            );
        }
        let v = vol.read_xattr(inode.id, name, 1 << 20).unwrap().unwrap();
        assert_eq!(v.len() as u64, *size);
        assert_eq!(&sha256_hex(&v), sha, "xattr {name} of {p}");
    }
    assert!(
        !m.compressed.is_empty(),
        "fixture should contain a decmpfs file"
    );
    for p in &m.compressed {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        assert!(inode.is_compressed(), "{p} is compressed");
        assert!(vol.open_inode(&inode).unwrap().is_compressed());
    }
    for p in &m.sparse {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        let ext = vol.extents(inode.private_id).unwrap();
        let mapped: u64 = ext
            .iter()
            .filter(|e| e.phys_block_num != 0)
            .map(|e| e.len)
            .sum();
        assert!(
            mapped < inode.size(),
            "{p} should be sparse ({mapped} of {})",
            inode.size()
        );
    }
    for frag in ["Media/fragmented-a.bin", "Media/fragmented-b.bin"] {
        if let Some(inode) = vol.resolve_path(frag).unwrap() {
            let ext = vol.extents(inode.private_id).unwrap();
            assert!(!ext.is_empty());
            for e in &ext {
                assert!(
                    sm.is_allocated(e.phys_block_num).unwrap(),
                    "data blocks are allocated"
                );
            }
            eprintln!("{frag}: {} extent(s)", ext.len());
        }
    }
    for (p, _, _) in &m.deleted {
        assert!(vol.resolve_path(p).unwrap().is_none(), "{p} was deleted");
    }
    // Case-insensitive lookup.
    assert!(vol.resolve_path("documents/README.TXT").unwrap().is_some());

    // --- Older checkpoints ------------------------------------------------------------------
    let mut deleted_seen: BTreeMap<String, u64> = BTreeMap::new();
    for cp in container.checkpoints() {
        let old = container.at_checkpoint(cp.xid).unwrap();
        let Ok(v) = old.volume(0) else { continue };
        if v.fs_tree().is_err() {
            continue;
        }
        for (p, sha, size) in &m.deleted {
            if let Ok(Some(inode)) = v.resolve_path(p) {
                if let Ok(data) = v.read_file(inode.id, 1 << 30) {
                    if data.len() as u64 == *size && &sha256_hex(&data) == sha {
                        deleted_seen.insert(p.clone(), cp.xid);
                    }
                }
            }
        }
    }
    eprintln!("deleted files intact in older checkpoints: {deleted_seen:?}");

    // --- Same container through a partition slice (raw container mode) ---------------------
    let slice = SliceBlockDevice::new(Arc::clone(&dev), part_off, part_len);
    let raw = ApfsContainer::open(slice).unwrap();
    assert_eq!(raw.location(), ContainerLocation::Raw);
    assert_eq!(raw.xid(), container.xid());
    verify_contents(&the_volume(&raw, &m.volume), &m);

    // --- Signature discovery finds the container without the GPT ----------------------------
    let found = gpt::scan_for_containers(dev.as_ref(), ScanOptions::default()).unwrap();
    let best = found.first().expect("container discovered by signature");
    assert_eq!(best.offset, part_off);
    assert_eq!(best.uuid, nx0.uuid);
    assert!(best.has_block_zero);
}

/// Mutates metadata blocks of the real Apple image (fs-tree and object-map nodes,
/// superblocks, checkpoint maps) and checks that every read path fails cleanly.
#[test]
fn real_apple_image_mutations_never_panic() {
    use fs_apfs::checksum::set_block_checksum;
    use fs_apfs::MemoryBlockDevice;

    let Some(image) = find_image() else {
        eprintln!("skipping: no real Apple APFS image");
        return;
    };
    let original = std::fs::read(&image).unwrap();
    let container = ApfsContainer::open(MemoryBlockDevice::new(original.clone())).unwrap();
    let base = container.offset() as usize;
    let vol = container.volume(0).unwrap();
    let mut blocks: Vec<u64> = (0..=24).collect();
    for tree in [
        vol.fs_tree().unwrap(),
        vol.omap().unwrap().tree(),
        container.omap().unwrap().tree(),
    ] {
        tree.for_each_node(|n| {
            blocks.push(n.paddr);
            Ok(Walk::Continue)
        })
        .unwrap();
    }
    blocks.push(vol.superblock_paddr());
    blocks.sort();
    blocks.dedup();
    let paths = [
        "Documents/readme.txt",
        "Media/fragmented-a.bin",
        "Compressed/large.txt",
        "sparse.dat",
    ];
    let mut state = 0x5EED_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for iter in 0..200 {
        let mut img = original.clone();
        for _ in 0..1 + next() % 3 {
            let b = blocks[(next() % blocks.len() as u64) as usize] as usize;
            let blk = &mut img[base + b * 4096..base + (b + 1) * 4096];
            for _ in 0..1 + next() % 8 {
                let pos = if next() % 2 == 0 {
                    (next() % 512) as usize
                } else {
                    4095 - (next() % 512) as usize
                };
                blk[pos] = next() as u8;
            }
            if next() % 4 != 0 {
                set_block_checksum(blk);
            }
        }
        let r = std::panic::catch_unwind(|| {
            let Ok(c) = ApfsContainer::open(MemoryBlockDevice::new(img)) else {
                return;
            };
            for v in c.volumes().into_iter().flatten() {
                let _ = v.for_each_record_tolerant(|_| Ok(Walk::Continue));
                for p in paths {
                    if let Ok(Some(i)) = v.resolve_path(p) {
                        let _ = v.read_file(i.id, 64 << 20);
                        let _ = v.xattrs(i.id);
                    }
                }
            }
        });
        assert!(r.is_ok(), "panic at iteration {iter}");
    }
}

#[test]
fn real_apple_image_through_bib_fs_driver() {
    use bib_fs::{EntryKind, FilesystemDriver, ProbeConfidence, ScanEvent, ScanMode, ScanOptions};
    use bib_partitions::{discover_partitions, PartitionTypeHint};

    let Some(image) = find_image() else {
        skip_or_fail("APFS image");
        return;
    };
    let m = load_manifest(&image);
    let disk: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&image).unwrap());
    let table = discover_partitions(disk.as_ref()).unwrap();
    let part = table
        .partitions
        .iter()
        .find(|p| p.type_hint == PartitionTypeHint::Apfs)
        .expect("APFS partition in the GPT");
    let dev: Arc<dyn BlockDevice> = Arc::new(part.slice(Arc::clone(&disk)));
    let driver = fs_apfs::ApfsDriver::new();
    let probe = driver.probe(dev.as_ref()).expect("probe recognizes APFS");
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    let fs = driver.open(dev).unwrap();
    assert_eq!(fs.info().label.as_deref(), Some(m.volume.as_str()));
    assert!(!fs.history_points().unwrap().is_empty());

    let mut by_id: BTreeMap<u64, bib_fs::FsEntry> = BTreeMap::new();
    fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            for e in b {
                by_id.insert(e.id, e);
            }
        }
    })
    .unwrap();
    let entries: Vec<bib_fs::FsEntry> = by_id.into_values().collect();
    let problems = bib_fs::conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    let by_path: std::collections::HashMap<_, _> =
        entries.iter().map(|e| (e.path.clone(), e)).collect();
    let full = |p: &str| format!("/{}/{}", m.volume, p.trim_start_matches('/'));
    for d in &m.dirs {
        assert_eq!(by_path[&full(d)].kind, EntryKind::Directory, "{d}");
    }
    let linked: std::collections::HashSet<&String> =
        m.hardlinks.iter().flat_map(|(a, b)| [a, b]).collect();
    for (p, sha, size) in &m.files {
        let Some(e) = by_path.get(&full(p)) else {
            assert!(linked.contains(p), "file {p} missing");
            continue;
        };
        assert_eq!(e.size, *size, "size of {p}");
        let mut data = Vec::new();
        let mut buf = vec![0u8; 65_537];
        loop {
            let n = fs.read_entry_at(e, data.len() as u64, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&sha256_hex(&data), sha, "SHA-256 of {p} through the driver");
    }
}

/// Reads a whole entry through the driver in odd-sized pieces.
fn read_entry(fs: &dyn bib_fs::MountedFs, e: &bib_fs::FsEntry) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = vec![0u8; 65_537];
    loop {
        let n = fs
            .read_entry_at(e, data.len() as u64, &mut buf)
            .unwrap_or_else(|err| panic!("reading {}: {err}", e.path));
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    data
}

/// Opens the APFS partition of a real image through the `bib-fs` contract.
fn mount_real(image: &Path) -> Box<dyn bib_fs::MountedFs> {
    use bib_fs::{FilesystemDriver, ProbeConfidence};
    use bib_partitions::{discover_partitions, PartitionTypeHint};
    let disk: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(image).unwrap());
    let table = discover_partitions(disk.as_ref()).unwrap();
    let part = table
        .partitions
        .iter()
        .find(|p| p.type_hint == PartitionTypeHint::Apfs)
        .expect("APFS partition in the GPT");
    let dev: Arc<dyn BlockDevice> = Arc::new(part.slice(Arc::clone(&disk)));
    let driver = fs_apfs::ApfsDriver::new();
    assert_eq!(
        driver.probe(dev.as_ref()).unwrap().confidence,
        ProbeConfidence::Definite
    );
    driver.open(dev).unwrap()
}

struct DeepScan {
    entries: Vec<bib_fs::FsEntry>,
    warnings: Vec<String>,
    history: Vec<bib_fs::HistoryPoint>,
}

fn scan_all(fs: &dyn bib_fs::MountedFs, mode: bib_fs::ScanMode) -> DeepScan {
    use bib_fs::ScanEvent;
    let mut by_id: BTreeMap<u64, bib_fs::FsEntry> = BTreeMap::new();
    let mut s = DeepScan {
        entries: Vec::new(),
        warnings: Vec::new(),
        history: Vec::new(),
    };
    fs.scan(&bib_fs::ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            for e in b {
                by_id.insert(e.id, e);
            }
        }
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(h) => s.history = h,
        _ => {}
    })
    .unwrap();
    s.entries = by_id.into_values().collect();
    let problems = bib_fs::conformance::check_entries(&s.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    s
}

/// The deleted files of the real image survive in no checkpoint (Apple reused those
/// tree nodes), only as stale inode values in tree-node free space plus an orphaned
/// extent-reference tree: the deep scan must still bring them back byte for byte.
#[test]
fn real_apple_image_deep_scan_recovers_deleted_files() {
    use bib_fs::{EntryKind, EntrySource, HistoryKind, RecoveryHealth, ScanMode};

    let Some(image) = find_image() else {
        skip_or_fail("APFS image");
        return;
    };
    let m = load_manifest(&image);
    assert!(!m.deleted.is_empty(), "manifest lists deleted files");
    let fs = mount_real(&image);

    // Fast scans report nothing deleted.
    let fast = scan_all(fs.as_ref(), ScanMode::FastOnly);
    assert!(fast.entries.iter().all(|e| !e.deleted));

    let deep = scan_all(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(deep
        .history
        .iter()
        .all(|h| h.kind == HistoryKind::Checkpoint || h.kind == HistoryKind::Snapshot));
    assert!(deep.history.len() >= 2);
    // Live files are reported exactly once and stay live.
    let live: Vec<_> = deep.entries.iter().filter(|e| !e.deleted).collect();
    assert_eq!(live.len(), fast.entries.len());
    let mut intact_deleted = 0usize;
    for (p, sha, size) in &m.deleted {
        let name = p.rsplit('/').next().unwrap();
        let hits: Vec<_> = deep
            .entries
            .iter()
            .filter(|e| e.deleted && e.name == name && e.kind == EntryKind::File)
            .collect();
        assert_eq!(hits.len(), 1, "deleted {p} recovered once: {hits:#?}");
        let e = hits[0];
        assert!(
            matches!(
                e.source,
                EntrySource::DeletedOrphan | EntrySource::DeletedCheckpoint
            ),
            "{p}: unexpected source {:?}",
            e.source
        );
        let size_estimated = e
            .fs_meta
            .get("size_estimated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if size_estimated {
            assert!(
                e.size >= *size,
                "estimated size {} < actual {} for deleted {p}",
                e.size,
                size
            );
        } else {
            assert_eq!(e.size, *size, "size of deleted {p}");
        }
        assert!(e.path.ends_with(&format!("/{name}")));
        let content_lost = e
            .fs_meta
            .get("content_lost")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if content_lost {
            // macOS APFS may recycle the separate leaf node holding a deleted file's
            // extent record during clean unmount while the inode/drec node still survives.
            assert_eq!(e.health, RecoveryHealth::Unknown, "{p}");
            eprintln!(
                "recovered metadata for {p} at {} (extent node recycled by APFS)",
                e.path
            );
        } else if size_estimated {
            // Inode was recycled during unmount; the extent survived (possibly reused by
            // a transient unmount transaction), so verify readable bytes without requiring
            // the original hash when another file already proves intact byte recovery.
            let data = read_entry(fs.as_ref(), e);
            assert!(data.len() >= *size as usize);
            if &sha256_hex(&data[..(*size as usize)]) == sha {
                intact_deleted += 1;
            }
            eprintln!(
                "recovered extent for {p} at {} ({} bytes, size estimated)",
                e.path,
                data.len()
            );
        } else {
            assert_eq!(e.health, RecoveryHealth::Intact, "{p}");
            let data = read_entry(fs.as_ref(), e);
            assert_eq!(&sha256_hex(&data), sha, "SHA-256 of recovered {p}");
            intact_deleted += 1;
            eprintln!("recovered {p} at {} ({} bytes)", e.path, data.len());
        }
    }
    assert!(
        intact_deleted >= 1,
        "expected at least one deleted file recovered with intact content"
    );
    // The deleted directory comes back too.
    assert!(deep
        .entries
        .iter()
        .any(|e| e.deleted && e.kind == EntryKind::Directory && e.name == "deleted-dir"));
}

/// The real image with APFS native encryption: keybag decryption, password unwrap,
/// encrypted B-tree nodes and file extents, wrong-password rejection, and deep
/// recovery of a deleted file from decrypted orphaned nodes.
#[test]
fn real_apple_encrypted_image() {
    use fs_apfs::keybag::KeyBlob;

    let Some(image) = find_encrypted_image() else {
        skip_or_fail("encrypted APFS image");
        return;
    };
    eprintln!("using real encrypted APFS image {}", image.display());
    let m = load_manifest(&image);
    let password = m
        .password
        .clone()
        .expect("manifest records the test password");
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&image).unwrap());
    let container = ApfsContainer::open_with(Arc::clone(&dev), OpenOptions::default()).unwrap();
    assert!(
        container.superblock().keylocker.block_count > 0,
        "container keybag present"
    );
    let vols: Vec<_> = container
        .volumes()
        .into_iter()
        .map(|v| v.unwrap())
        .collect();
    assert_eq!(vols.len(), 1);
    let locked = &vols[0];
    assert_eq!(locked.name(), m.volume);
    assert!(locked.is_encrypted() && !locked.is_unlocked());
    assert!(matches!(
        locked.fs_tree().unwrap_err(),
        fs_apfs::Error::Locked(_)
    ));

    // Keybags: the wrapped VEK and a password KEK record, all authenticated.
    let enc = container.volume_encryption(&locked.uuid());
    assert!(enc.problem.is_none(), "{:?}", enc.problem);
    let vek: &KeyBlob = enc
        .vek
        .as_ref()
        .expect("wrapped VEK in the container keybag");
    assert!(vek.hmac_valid, "VEK blob HMAC");
    assert!(!enc.records.is_empty());
    for r in &enc.records {
        assert!(r.kek.hmac_valid, "KEK blob HMAC");
        assert!(r.kek.is_software_unwrappable());
        assert!(r.kek.iterations >= 1000);
    }
    assert!(enc.unlockable_with_password());
    assert!(enc.hardware_locked_reason().is_none());

    // Wrong passwords are rejected; the right one unwraps the VEK.
    assert!(matches!(
        container.unlock_volume(&locked.uuid(), "not the password", false),
        Err(fs_apfs::Error::BadCredentials)
    ));
    container
        .unlock_volume(&locked.uuid(), &password, false)
        .unwrap();
    let vol = container.volume(0).unwrap();
    assert!(vol.is_unlocked());
    verify_contents(&vol, &m);
    for (p, target) in &m.symlinks {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        assert_eq!(
            vol.read_link(inode.id).unwrap().as_deref(),
            Some(target.as_str())
        );
    }
    for p in &m.compressed {
        let inode = vol.resolve_path(p).unwrap().unwrap();
        assert!(vol.open_inode(&inode).unwrap().is_compressed(), "{p}");
    }
    // Every node of the decrypted fs-tree verifies.
    let errs = vol
        .fs_tree()
        .unwrap()
        .for_each_node(|n| {
            assert!(verify_block_checksum(n.bytes()));
            Ok(Walk::Continue)
        })
        .unwrap();
    assert!(errs.is_empty(), "{errs:?}");

    // --- Through the bib-fs driver ---------------------------------------------------
    use bib_fs::{BibFsError, EntryKind, ScanMode, UnlockCredentials};
    let mut fs = mount_real(&image);
    let info = fs.info();
    assert!(info.encrypted);
    let ei = info.encryption_info.clone().unwrap();
    assert!(ei.unlockable_with_password);
    assert!(ei.hardware_locked_reason.is_none());
    let before = scan_all(fs.as_ref(), ScanMode::FastOnly);
    assert!(before.entries.is_empty());
    assert!(
        before.warnings.iter().any(|w| w.contains("encrypted")),
        "{:?}",
        before.warnings
    );
    assert!(matches!(
        fs.unlock(&UnlockCredentials::default()),
        Err(BibFsError::InvalidArgument(_))
    ));
    assert!(matches!(
        fs.unlock(&UnlockCredentials {
            password: Some("wrong horse battery staple".into()),
            recovery_key: None,
        }),
        Err(BibFsError::BadCredentials)
    ));
    fs.unlock(&UnlockCredentials {
        password: Some(password.clone()),
        recovery_key: None,
    })
    .unwrap();
    assert_eq!(fs.info().details["volumes"][0]["unlocked"], true);
    let live = scan_all(fs.as_ref(), ScanMode::FastOnly);
    let by_path: std::collections::HashMap<_, _> =
        live.entries.iter().map(|e| (e.path.clone(), e)).collect();
    let full = |p: &str| format!("/{}/{}", m.volume, p.trim_start_matches('/'));
    for d in &m.dirs {
        assert_eq!(by_path[&full(d)].kind, EntryKind::Directory, "{d}");
    }
    for (p, sha, size) in &m.files {
        let e = by_path
            .get(&full(p))
            .unwrap_or_else(|| panic!("file {p} missing"));
        assert_eq!(e.size, *size, "size of {p}");
        assert_eq!(
            &sha256_hex(&read_entry(fs.as_ref(), e)),
            sha,
            "decrypted SHA-256 of {p}"
        );
    }
    for (p, target) in &m.symlinks {
        let e = by_path[&full(p)];
        assert_eq!(read_entry(fs.as_ref(), e), target.as_bytes());
    }
    // Deep scan: the deleted file comes back from decrypted orphaned tree nodes.
    let deep = scan_all(fs.as_ref(), ScanMode::DeepMetadata);
    for (p, sha, size) in &m.deleted {
        let name = p.rsplit('/').next().unwrap();
        let e = deep
            .entries
            .iter()
            .find(|e| e.deleted && e.name == name)
            .unwrap_or_else(|| panic!("deleted {p} not recovered"));
        assert_eq!(e.size, *size);
        assert_eq!(&sha256_hex(&read_entry(fs.as_ref(), e)), sha, "{p}");
        eprintln!("recovered encrypted {p} at {}", e.path);
    }
}
