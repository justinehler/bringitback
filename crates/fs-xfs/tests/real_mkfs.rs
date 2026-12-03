//! Probes and reads images made by the real `mkfs.xfs -p <dir>` (xfsprogs 6.x).
//!
//! Skipped (with a note on stderr) when `mkfs.xfs` is not installed or cannot populate
//! from a directory. Set `BIB_MKFS_XFS=/path/to/mkfs.xfs` to use a specific binary and
//! `BIB_XFS_DB=/path/to/xfs_db` to also test deletions and bmap btrees made by
//! xfsprogs' own `unlink` / `bmapinflate` commands.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use bib_fs::{
    conformance, BlockDevice, EntryKind, FilesystemDriver, FsEntry, MountedFs, ProbeConfidence,
    ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{FileBlockDevice, MemoryBlockDevice};
use fs_xfs::{ag, XfsDriver, XfsFs};

fn find_tool(env: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(env) {
        return Some(PathBuf::from(p));
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(["/usr/sbin", "/sbin", "/usr/local/sbin"].map(PathBuf::from));
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Creates the source tree; returns path → content (symlinks: target).
fn populate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let text: Vec<u8> = (0..20_000)
        .flat_map(|i| format!("line {i} of some text\n").into_bytes())
        .collect();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("hello.txt".into(), b"hello world\n".to_vec()),
        ("docs/text.txt".into(), text),
        ("docs/nested/small.txt".into(), b"small file\n".to_vec()),
        ("docs/nested/deeper/random.bin".into(), noise(1, 300_000)),
        ("empty.txt".into(), Vec::new()),
    ];
    for i in 0..40 {
        entries.push((
            format!("blockdir/file-{i:02}.txt"),
            format!("block {i}\n").into_bytes(),
        ));
    }
    for i in 0..400 {
        entries.push((
            format!("leafdir/a-fairly-long-file-name-number-{i:04}.txt"),
            format!("leaf {i}\n").into_bytes(),
        ));
    }
    for (rel, data) in entries {
        let p = root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        files.insert(format!("/{rel}"), data);
    }
    // A sparse file: a hole, 4 KiB of data, a hole, 100 bytes at the end.
    let mut sparse = vec![0u8; 3 << 20];
    sparse[1 << 20..(1 << 20) + 4096].copy_from_slice(&noise(2, 4096));
    let tail = noise(3, 100);
    sparse[(3 << 20) - 100..].copy_from_slice(&tail);
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::File::create(root.join("sparse.dat")).unwrap();
        f.set_len(3 << 20).unwrap();
        f.seek(SeekFrom::Start(1 << 20)).unwrap();
        f.write_all(&sparse[1 << 20..(1 << 20) + 4096]).unwrap();
        f.seek(SeekFrom::Start((3 << 20) - 100)).unwrap();
        f.write_all(&tail).unwrap();
    }
    files.insert("/sparse.dat".into(), sparse);
    std::fs::create_dir_all(root.join("empty-dir")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("docs/text.txt", root.join("link")).unwrap();
        files.insert("/link".into(), b"docs/text.txt".to_vec());
        let long: String = (0..300)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        std::os::unix::fs::symlink(&long, root.join("longlink")).unwrap();
        files.insert("/longlink".into(), long.into_bytes());
    }
    files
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
    let mut buf = vec![0u8; e.size as usize + 10];
    let n = fs.read_entry_at(e, 0, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn check_live(
    fs: &dyn MountedFs,
    entries: &[FsEntry],
    files: &BTreeMap<String, Vec<u8>>,
    what: &str,
) {
    for (path, content) in files {
        let e = entries
            .iter()
            .find(|e| &e.path == path && !e.deleted)
            .unwrap_or_else(|| panic!("{path} missing from {what}"));
        assert_ne!(e.kind, EntryKind::Directory);
        assert_eq!(&read_all(fs, e), content, "{path} in {what}");
    }
    for d in ["/empty-dir", "/docs/nested/deeper", "/leafdir", "/blockdir"] {
        assert!(
            entries
                .iter()
                .any(|e| e.path == d && e.kind == EntryKind::Directory),
            "{d} in {what}"
        );
    }
}

/// The free-space and inode btrees agree with the AG headers.
fn check_ag_btrees(img: &Path) {
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(img).unwrap());
    let fs = XfsFs::open(dev).unwrap();
    let sb = fs.sb().clone();
    for agno in 0..sb.agcount {
        let agf = ag::read_agf(fs.dev(), &sb, agno).unwrap();
        assert_ne!(agf.crc_ok, Some(false));
        let free = ag::free_extents(fs.dev(), &sb, agno).unwrap();
        let total: u64 = free.iter().map(|f| u64::from(f.1)).sum();
        assert_eq!(total, u64::from(agf.freeblks), "AG {agno} free blocks");
        let agi = ag::read_agi(fs.dev(), &sb, agno).unwrap();
        assert_ne!(agi.crc_ok, Some(false));
        let (chunks, damaged) = ag::inode_chunks(fs.dev(), &sb, agno);
        assert_eq!(damaged, 0);
        let count: u32 = chunks.iter().map(|c| 64 - c.holes.count_ones()).sum();
        let freec: u32 = chunks
            .iter()
            .map(|c| (c.free & !c.holes).count_ones())
            .sum();
        assert_eq!(count, agi.count, "AG {agno} inode count");
        assert_eq!(freec, agi.freecount, "AG {agno} free inodes");
    }
}

fn check_image(img: &Path, files: &BTreeMap<String, Vec<u8>>, v5: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(img).unwrap());
    let p = XfsDriver.probe(dev.as_ref()).expect("probe");
    let want = if v5 {
        ProbeConfidence::Definite
    } else {
        ProbeConfidence::High
    };
    assert_eq!(p.confidence, want, "{}", img.display());
    assert_eq!(p.label.as_deref(), Some("bibtest"));
    let fs = XfsDriver.open(dev).unwrap();
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let entries = scan(fs.as_ref(), mode);
        check_live(fs.as_ref(), &entries, files, &img.display().to_string());
        // A freshly made filesystem has nothing deleted.
        assert!(!entries.iter().any(|e| e.deleted), "{mode:?}");
    }
    check_ag_btrees(img);

    // Primary superblock wiped: the AG 1 copy is used.
    let mut data = std::fs::read(img).unwrap();
    data[..512].fill(0);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data));
    let p = XfsDriver.probe(dev.as_ref()).expect("secondary probe");
    assert_eq!(p.details["superblock"], "secondary AG 1");
    let fs = XfsDriver.open(dev).unwrap();
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    check_live(fs.as_ref(), &entries, files, "secondary superblock");
}

fn run(tool: &Path, args: &[&str]) -> bool {
    match Command::new(tool).args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            eprintln!(
                "{} {args:?} failed: {}",
                tool.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!("{} failed to run: {e}", tool.display());
            false
        }
    }
}

/// Deletions and a bmap btree made by xfsprogs itself (`xfs_db -x`).
fn check_xfs_db_edits(xfs_db: &Path, img: &Path, files: &BTreeMap<String, Vec<u8>>) {
    let s = img.to_str().unwrap();
    let ok = run(
        xfs_db,
        &[
            "-x",
            "-c",
            "path /leafdir",
            "-c",
            "unlink a-fairly-long-file-name-number-0123.txt",
            "-c",
            "unlink a-fairly-long-file-name-number-0124.txt",
            "-c",
            "path /blockdir",
            "-c",
            "unlink file-07.txt",
            "-c",
            "path /docs/nested/deeper/random.bin",
            "-c",
            "bmapinflate -n 60",
            s,
        ],
    );
    if !ok {
        eprintln!("xfs_db edits unsupported here; skipping");
        return;
    }
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(img).unwrap());
    let fs = XfsDriver.open(dev.clone()).unwrap();
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    for (path, live) in [
        ("/leafdir/a-fairly-long-file-name-number-0123.txt", false),
        ("/leafdir/a-fairly-long-file-name-number-0124.txt", false),
        ("/blockdir/file-07.txt", false),
        ("/docs/nested/deeper/random.bin", true),
    ] {
        let e = entries
            .iter()
            .find(|e| e.path == path && e.deleted != live)
            .unwrap_or_else(|| panic!("{path} after xfs_db edits"));
        assert_eq!(&read_all(fs.as_ref(), e), &files[path], "{path}");
        if !live {
            assert_eq!(e.fs_meta["recovered_from"], "agi_unlinked_list");
        }
    }
    // The inflated file is a real BMA3 btree with 60 mappings.
    let xfs = XfsFs::open(dev).unwrap();
    let rb = entries
        .iter()
        .find(|e| e.path == "/docs/nested/deeper/random.bin")
        .unwrap();
    let di = xfs.read_inode(rb.id).unwrap();
    assert_eq!(di.format, fs_xfs::inode::fmt::BTREE);
    let map = xfs.file_map(&di);
    assert_eq!(map.extents.len(), 60);
    assert_eq!(map.damaged, 0);
    assert_eq!(map.bad_crc, 0);
}

#[test]
fn real_mkfs_xfs_images() {
    let Some(mkfs) = find_tool("BIB_MKFS_XFS", "mkfs.xfs") else {
        eprintln!("mkfs.xfs not found; skipping the real-image test");
        return;
    };
    let xfs_db = find_tool("BIB_XFS_DB", "xfs_db");
    let work =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fs-xfs-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let root = work.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let files = populate(&root);
    let root_s = root.to_str().unwrap().to_string();
    let variants: &[(&[&str], bool)] = &[
        (&[], true),
        (&["-b", "size=1024"], true),
        (&["-n", "size=16384"], true),
        (&["-i", "size=1024", "-d", "agcount=3"], true),
        (&["-m", "crc=0"], false),
        (&["-m", "crc=0", "-n", "ftype=0", "-b", "size=2048"], false),
    ];
    let mut checked = 0;
    for (i, (extra, v5)) in variants.iter().enumerate() {
        let img = work.join(format!("img-{i}.img"));
        std::fs::File::create(&img)
            .unwrap()
            .set_len(320 << 20)
            .unwrap();
        let mut args = vec!["-q", "-f", "-L", "bibtest", "-p", root_s.as_str()];
        args.extend_from_slice(extra);
        args.push(img.to_str().unwrap());
        if run(&mkfs, &args) {
            check_image(&img, &files, *v5);
            if i == 0 {
                if let Some(db) = &xfs_db {
                    check_xfs_db_edits(db, &img, &files);
                }
            }
            checked += 1;
        }
        let _ = std::fs::remove_file(&img);
    }
    let _ = std::fs::remove_dir_all(&work);
    eprintln!("checked {checked} real mkfs.xfs images");
    assert!(checked > 0 || std::env::var_os("BIB_MKFS_XFS").is_none());
}
