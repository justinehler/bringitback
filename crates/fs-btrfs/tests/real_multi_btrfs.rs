//! Real multi-device Btrfs RAID (RAID0, RAID1, RAID5, RAID6) integration test.
//!
//! On `ubuntu-latest` in `.github/workflows/real-fs-tests.yml`, the runner creates
//! loopback-backed multi-device Btrfs pools via `mkfs.btrfs`, mounts them through
//! the Linux kernel, writes live files and nested directories spanning multiple
//! stripes, unmounts cleanly, and runs:
//!
//! ```text
//! BIB_REAL_BTRFS_MANIFEST=<manifest> BIB_REQUIRE_REAL_OS_TESTS=1 \
//!   cargo test -p fs-btrfs --test real_multi_btrfs -- --ignored --nocapture
//! ```
//!
//! Manifest format (tab-separated UTF-8 lines):
//! - `pool\t<label>\t<max_missing_disks>\t<disk0>,<disk1>,...`
//! - `dir\t<label>\t</path>`
//! - `file\t<label>\t</path>\t<host_src_file_path>`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_fs::{
    conformance, BlockDevice, EntryKind, FilesystemDriver, FsEntry, MountedFs, ProbeConfidence,
    ScanEvent, ScanMode, ScanOptions,
};
use bib_io::FileBlockDevice;
use fs_btrfs::BtrfsDriver;

#[derive(Debug)]
struct BtrfsPoolSpec {
    label: String,
    max_missing: usize,
    disks: Vec<PathBuf>,
    dirs: Vec<String>,
    files: Vec<(String, PathBuf)>,
}

fn load_manifest(path: &Path) -> Vec<BtrfsPoolSpec> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read Btrfs manifest {}: {e}", path.display()));
    let mut pools: BTreeMap<String, BtrfsPoolSpec> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols.as_slice() {
            ["pool", label, max_missing, disks_csv] => {
                let disks: Vec<PathBuf> = disks_csv
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                assert!(
                    disks.len() >= 2,
                    "pool {label} must have >= 2 disks on line {}",
                    idx + 1
                );
                let max_m: usize = max_missing
                    .parse()
                    .unwrap_or_else(|e| panic!("invalid max_missing on line {}: {e}", idx + 1));
                order.push((*label).to_string());
                pools.insert(
                    (*label).to_string(),
                    BtrfsPoolSpec {
                        label: (*label).to_string(),
                        max_missing: max_m,
                        disks,
                        dirs: Vec::new(),
                        files: Vec::new(),
                    },
                );
            }
            ["dir", label, path] => {
                let p = pools
                    .get_mut(*label)
                    .unwrap_or_else(|| panic!("unknown pool {label:?} on line {}", idx + 1));
                p.dirs.push((*path).to_string());
            }
            ["file", label, path, src] => {
                let p = pools
                    .get_mut(*label)
                    .unwrap_or_else(|| panic!("unknown pool {label:?} on line {}", idx + 1));
                p.files.push(((*path).to_string(), PathBuf::from(*src)));
            }
            other => panic!("unrecognized Btrfs manifest line {}: {other:?}", idx + 1),
        }
    }
    order.into_iter().filter_map(|k| pools.remove(&k)).collect()
}

fn read_all(fs: &dyn MountedFs, entry: &FsEntry) -> Vec<u8> {
    let expected_len = usize::try_from(entry.size).expect("file size fits in usize");
    let mut out = vec![0u8; expected_len];
    let mut offset = 0usize;
    while offset < expected_len {
        let n = fs
            .read_entry_at(entry, offset as u64, &mut out[offset..])
            .unwrap_or_else(|e| panic!("read_entry_at failed for {} at {offset}: {e}", entry.path));
        assert!(n > 0, "unexpected EOF reading {} at {offset}", entry.path);
        offset += n;
    }
    out
}

fn verify_pool_open(
    devs: Vec<Arc<dyn BlockDevice>>,
    spec: &BtrfsPoolSpec,
    expected_files: &[(String, Vec<u8>)],
    case_label: &str,
) {
    let fs = BtrfsDriver
        .open_multi(devs)
        .unwrap_or_else(|e| panic!("[{case_label}] BtrfsDriver::open_multi failed: {e}"));
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap_or_else(|e| panic!("[{case_label}] Btrfs scan failed: {e}"));

    let problems = conformance::check_entries(&entries);
    assert!(
        problems.is_empty(),
        "[{case_label}] conformance violations: {problems:#?}"
    );

    for dir in &spec.dirs {
        assert!(
            entries
                .iter()
                .any(|e| e.path == *dir && !e.deleted && e.kind == EntryKind::Directory),
            "[{case_label}] expected directory {dir} missing"
        );
    }

    for (path, expected) in expected_files {
        let entry = entries
            .iter()
            .find(|e| e.path == *path && !e.deleted)
            .unwrap_or_else(|| panic!("[{case_label}] expected live file {path} missing"));
        assert_eq!(entry.kind, EntryKind::File, "[{case_label}] {path} kind");
        assert_eq!(
            entry.size,
            expected.len() as u64,
            "[{case_label}] {path} size mismatch"
        );
        let actual = read_all(fs.as_ref(), entry);
        assert_eq!(
            &actual, expected,
            "[{case_label}] byte-for-byte mismatch for {path}"
        );
    }
    eprintln!(
        "  OK [{case_label}]: {} files verified 100% byte-for-byte",
        expected_files.len()
    );
}

#[test]
#[ignore = "requires real multi-device Btrfs RAID pool images via BIB_REAL_BTRFS_MANIFEST"]
fn real_multi_device_btrfs_raid() {
    let Some(manifest_path) = std::env::var_os("BIB_REAL_BTRFS_MANIFEST").map(PathBuf::from) else {
        if std::env::var("BIB_REQUIRE_REAL_OS_TESTS").as_deref() == Ok("1") {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_BTRFS_MANIFEST is not set");
        }
        eprintln!("skipping real_multi_device_btrfs_raid: BIB_REAL_BTRFS_MANIFEST not set");
        return;
    };

    let specs = load_manifest(&manifest_path);
    assert!(!specs.is_empty(), "Btrfs manifest contains no pools");

    for spec in &specs {
        let expected_files: Vec<(String, Vec<u8>)> = spec
            .files
            .iter()
            .map(|(p, src)| {
                let data = std::fs::read(src)
                    .unwrap_or_else(|e| panic!("failed to read {}: {e}", src.display()));
                (p.clone(), data)
            })
            .collect();

        let all_devs: Vec<Arc<dyn BlockDevice>> = spec
            .disks
            .iter()
            .map(|p| {
                let d: Arc<dyn BlockDevice> = Arc::new(
                    FileBlockDevice::open(p)
                        .unwrap_or_else(|e| panic!("open({}) failed: {e}", p.display())),
                );
                let probe = BtrfsDriver
                    .probe(d.as_ref())
                    .unwrap_or_else(|| panic!("BtrfsDriver::probe failed on {}", p.display()));
                assert_eq!(probe.confidence, ProbeConfidence::Definite);
                d
            })
            .collect();

        // 1. Healthy: all member disks supplied.
        verify_pool_open(
            all_devs.clone(),
            spec,
            &expected_files,
            &format!("{} healthy ({} disks)", spec.label, all_devs.len()),
        );

        // 2. Degraded with 1 disk removed (every single-disk removal combination).
        if spec.max_missing >= 1 {
            for drop_i in 0..all_devs.len() {
                let subset: Vec<Arc<dyn BlockDevice>> = all_devs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != drop_i)
                    .map(|(_, d)| d.clone())
                    .collect();
                verify_pool_open(
                    subset,
                    spec,
                    &expected_files,
                    &format!("{} degraded (-disk{drop_i})", spec.label),
                );
            }
        }

        // 3. Degraded with 2 disks removed (every pair, e.g. all 6 RAID6 pairs on 4 disks).
        if spec.max_missing >= 2 {
            for i in 0..all_devs.len() {
                for j in (i + 1)..all_devs.len() {
                    let subset: Vec<Arc<dyn BlockDevice>> = all_devs
                        .iter()
                        .enumerate()
                        .filter(|(idx, _)| *idx != i && *idx != j)
                        .map(|(_, d)| d.clone())
                        .collect();
                    verify_pool_open(
                        subset,
                        spec,
                        &expected_files,
                        &format!("{} degraded (-disk{i},-disk{j})", spec.label),
                    );
                }
            }
        }
    }
}
