//! Probes and reads images made by the real `mkfs.btrfs --rootdir` (btrfs-progs).
//!
//! Skipped (with a note on stderr) when `mkfs.btrfs` is not installed. Set
//! `BIB_MKFS_BTRFS=/path/to/mkfs.btrfs` to use a specific binary.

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
    conformance, BlockDevice, EntryKind, FilesystemDriver, ProbeConfidence, ScanEvent, ScanMode,
    ScanOptions,
};
use bib_io::FileBlockDevice;
use fs_btrfs::BtrfsDriver;

fn find_mkfs() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BIB_MKFS_BTRFS") {
        return Some(PathBuf::from(p));
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(["/usr/sbin", "/sbin", "/usr/local/sbin"].map(PathBuf::from));
    dirs.into_iter()
        .map(|d| d.join("mkfs.btrfs"))
        .find(|p| p.is_file())
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn populate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let text: Vec<u8> = (0..20_000)
        .flat_map(|i| format!("line {i} of compressible text\n").into_bytes())
        .collect();
    let entries: Vec<(&str, Vec<u8>)> = vec![
        ("hello.txt", b"hello world\n".to_vec()),
        ("docs/text.txt", text),
        ("docs/nested/small.txt", b"small inline file\n".to_vec()),
        ("docs/nested/deeper/random.bin", noise(300_000)),
        ("empty.txt", Vec::new()),
    ];
    for (rel, data) in entries {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        files.insert(format!("/{rel}"), data);
    }
    std::fs::create_dir_all(root.join("empty-dir")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("docs/text.txt", root.join("link")).unwrap();
        files.insert("/link".into(), b"docs/text.txt".to_vec());
    }
    files
}

fn check_image(img: &Path, files: &BTreeMap<String, Vec<u8>>) {
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(img).unwrap());
    let p = BtrfsDriver.probe(dev.as_ref()).expect("probe");
    assert_eq!(p.confidence, ProbeConfidence::Definite);
    let fs = BtrfsDriver.open(dev).unwrap();
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(mode), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        })
        .unwrap();
        let problems = conformance::check_entries(&entries);
        assert!(problems.is_empty(), "{problems:#?}");
        for (path, content) in files {
            let e = entries
                .iter()
                .find(|e| &e.path == path && !e.deleted)
                .unwrap_or_else(|| panic!("{path} missing from {}", img.display()));
            assert_ne!(e.kind, EntryKind::Directory);
            let mut buf = vec![0u8; e.size as usize + 10];
            let n = fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&buf[..n], &content[..], "{path} in {}", img.display());
        }
        assert!(entries
            .iter()
            .any(|e| e.path == "/empty-dir" && e.kind == EntryKind::Directory));
    }
}

#[test]
fn real_mkfs_btrfs_images() {
    let Some(mkfs) = find_mkfs() else {
        eprintln!("mkfs.btrfs not found; skipping the real-image test");
        return;
    };
    let work = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fs-btrfs-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let root = work.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let files = populate(&root);
    let variants: &[&[&str]] = &[
        &[],
        &["--compress", "zlib"],
        &["--compress", "lzo"],
        &["--compress", "zstd"],
        &["--csum", "xxhash"],
        &["--csum", "sha256", "--compress", "zstd"],
    ];
    let mut checked = 0;
    for (i, extra) in variants.iter().enumerate() {
        let img = work.join(format!("img-{i}.img"));
        std::fs::File::create(&img)
            .unwrap()
            .set_len(128 << 20)
            .unwrap();
        let out = Command::new(&mkfs)
            .args(["-q", "-f", "--rootdir"])
            .arg(&root)
            .args(*extra)
            .arg(&img)
            .output();
        match out {
            Ok(o) if o.status.success() => {
                check_image(&img, &files);
                checked += 1;
            }
            Ok(o) => eprintln!(
                "mkfs.btrfs {extra:?} unsupported here: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("mkfs.btrfs failed to run: {e}"),
        }
        let _ = std::fs::remove_file(&img);
    }
    let _ = std::fs::remove_dir_all(&work);
    eprintln!("checked {checked} real mkfs.btrfs images");
    assert!(checked > 0 || std::env::var_os("BIB_MKFS_BTRFS").is_none());
}
