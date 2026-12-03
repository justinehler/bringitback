//! Verifies `fs-apfs` against a real APFS image created by Apple's own APFS
//! implementation (`scripts/generate-macos-fixtures.sh`).
//!
//! The image is not committed. The test looks for it at `$APFS_RESCUE_REAL_IMAGE`, then at
//! `/tmp/apfs-rescue-real/apfs-real-basic.img` and `/tmp/apfs-real-basic.img`; the manifest
//! is expected next to the image with a `.manifest` extension. When no image is present
//! the test is skipped, unless `APFS_RESCUE_REQUIRE_REAL_IMAGE=1` (set in macOS CI, which
//! generates the image first), in which case it fails.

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

fn find_image() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for var in ["BIB_APFS_REAL_IMAGE", "APFS_RESCUE_REAL_IMAGE"] {
        if let Ok(p) = std::env::var(var) {
            candidates.push(PathBuf::from(p));
        }
    }
    candidates.push(PathBuf::from("/tmp/bib-apfs-real/apfs-real-basic.img"));
    candidates.push(PathBuf::from("/tmp/apfs-rescue-real/apfs-real-basic.img"));
    candidates.push(PathBuf::from("/tmp/apfs-real-basic.img"));
    candidates.into_iter().find(|p| p.is_file())
}

#[derive(Default, Debug)]
struct Manifest {
    volume: String,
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
        if std::env::var("BIB_REQUIRE_REAL_IMAGE").as_deref() == Ok("1") {
            panic!("BIB_REQUIRE_REAL_IMAGE=1 but no real APFS image was found");
        }
        eprintln!("skipping: no real Apple APFS image (run scripts/generate-macos-fixtures.sh)");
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
    let entries = container.omap().entries().unwrap();
    assert!(!entries.is_empty());
    for e in &entries {
        let hit = container.omap().lookup(e.oid, e.xid).unwrap().unwrap();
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
        container.omap().tree(),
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
        if std::env::var("BIB_REQUIRE_REAL_IMAGE").as_deref() == Ok("1") {
            panic!("BIB_REQUIRE_REAL_IMAGE=1 but no real APFS image was found");
        }
        eprintln!("skipping: no real Apple APFS image (run scripts/generate-macos-fixtures.sh)");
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

    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap();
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
