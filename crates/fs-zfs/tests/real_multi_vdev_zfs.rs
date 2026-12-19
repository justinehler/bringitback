//! Real multi-vdev OpenZFS (2-disk Mirror & 3-disk RAID-Z1) integration test.
//!
//! On `ubuntu-latest` in `.github/workflows/real-fs-tests.yml`, the runner creates
//! real OpenZFS pools via `zpool create` (2-disk mirror and 3-disk raidz1), writes
//! files and nested directories, exports the pools (`zpool export`), and runs:
//!
//! ```text
//! BIB_REAL_ZFS_MANIFEST=<manifest> BIB_REQUIRE_REAL_OS_TESTS=1 \
//!   cargo test -p fs-zfs --test real_multi_vdev_zfs -- --ignored --nocapture
//! ```
//!
//! Manifest format (tab-separated UTF-8 lines):
//! - `pool\t<label>\t<max_missing_disks>\t<vdev0>,<vdev1>,...`
//! - `dir\t<label>\t</poolname/Dir>`
//! - `file\t<label>\t</poolname/Dir/file>\t<host_src_file_path>`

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
use bib_io::bytes::{le32, le64};
use bib_io::{FileBlockDevice, SliceBlockDevice};
use fs_zfs::ZfsDriver;

#[derive(Debug)]
struct ZfsPoolSpec {
    label: String,
    max_missing: usize,
    disks: Vec<PathBuf>,
    dirs: Vec<String>,
    files: Vec<(String, PathBuf)>,
}

fn load_manifest(path: &Path) -> Vec<ZfsPoolSpec> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read ZFS manifest {}: {e}", path.display()));
    let mut pools: BTreeMap<String, ZfsPoolSpec> = BTreeMap::new();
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
                    "pool {label} must have >= 2 members on line {}",
                    idx + 1
                );
                let max_m: usize = max_missing
                    .parse()
                    .unwrap_or_else(|e| panic!("invalid max_missing on line {}: {e}", idx + 1));
                order.push((*label).to_string());
                pools.insert(
                    (*label).to_string(),
                    ZfsPoolSpec {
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
            other => panic!("unrecognized ZFS manifest line {}: {other:?}", idx + 1),
        }
    }
    order.into_iter().filter_map(|k| pools.remove(&k)).collect()
}

fn read_exact_opt(dev: &dyn BlockDevice, offset: u64, len: usize) -> Option<Vec<u8>> {
    if offset.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    dev.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

/// Resolves a ZFS vdev member: returns the raw file/device if ZFS labels sit at offset 0,
/// or slices out the ZFS GPT partition when `zpool create` partitioned a whole disk.
fn open_zfs_member(path: &Path) -> Arc<dyn BlockDevice> {
    let raw: Arc<dyn BlockDevice> = Arc::new(
        FileBlockDevice::open(path)
            .unwrap_or_else(|e| panic!("open({}) failed: {e}", path.display())),
    );
    if ZfsDriver.probe(raw.as_ref()).is_some() {
        return raw;
    }
    for ss in [512u64, 4096] {
        let Some(hdr) = read_exact_opt(raw.as_ref(), ss, 512) else {
            continue;
        };
        if &hdr[..8] != b"EFI PART" {
            continue;
        }
        let entries_lba = le64(&hdr, 72);
        let count = u64::from(le32(&hdr, 80)).min(1024);
        let esize = u64::from(le32(&hdr, 84));
        if !(128..=4096).contains(&esize) {
            continue;
        }
        let Some(table_off) = entries_lba.checked_mul(ss) else {
            continue;
        };
        let Some(table_len) = count
            .checked_mul(esize)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Some(table) = read_exact_opt(raw.as_ref(), table_off, table_len) else {
            continue;
        };
        let sectors = raw.len() / ss;
        for entry in table.chunks_exact(esize as usize) {
            if entry[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first = le64(entry, 32);
            let last = le64(entry, 40);
            if first > 0 && first <= last && last < sectors {
                let part: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(
                    raw.clone(),
                    first * ss,
                    (last - first + 1) * ss,
                ));
                if ZfsDriver.probe(part.as_ref()).is_some() {
                    return part;
                }
            }
        }
    }
    panic!("ZfsDriver::probe failed on {}", path.display());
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
    spec: &ZfsPoolSpec,
    expected_files: &[(String, Vec<u8>)],
    case_label: &str,
) {
    let fs = ZfsDriver
        .open_multi(devs)
        .unwrap_or_else(|e| panic!("[{case_label}] ZfsDriver::open_multi failed: {e}"));
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap_or_else(|e| panic!("[{case_label}] ZFS scan failed: {e}"));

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
            .unwrap_or_else(|| {
                let paths: Vec<&str> = entries
                    .iter()
                    .filter(|e| !e.deleted)
                    .map(|e| e.path.as_str())
                    .collect();
                panic!("[{case_label}] expected live file {path} missing; live: {paths:#?}");
            });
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
#[ignore = "requires real multi-vdev OpenZFS pool images via BIB_REAL_ZFS_MANIFEST"]
fn real_multi_vdev_openzfs() {
    let Some(manifest_path) = std::env::var_os("BIB_REAL_ZFS_MANIFEST").map(PathBuf::from) else {
        if std::env::var("BIB_REQUIRE_REAL_OS_TESTS").as_deref() == Ok("1") {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_ZFS_MANIFEST is not set");
        }
        eprintln!("skipping real_multi_vdev_openzfs: BIB_REAL_ZFS_MANIFEST not set");
        return;
    };

    let specs = load_manifest(&manifest_path);
    assert!(!specs.is_empty(), "ZFS manifest contains no pools");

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
                let d = open_zfs_member(p);
                let probe = ZfsDriver
                    .probe(d.as_ref())
                    .unwrap_or_else(|| panic!("ZfsDriver::probe failed on {}", p.display()));
                assert!(
                    probe.confidence >= ProbeConfidence::High,
                    "unexpectedly low ZFS probe confidence on {}: {:?}",
                    p.display(),
                    probe.confidence
                );
                d
            })
            .collect();

        // 1. Healthy: all member vdevs supplied.
        verify_pool_open(
            all_devs.clone(),
            spec,
            &expected_files,
            &format!("{} healthy ({} members)", spec.label, all_devs.len()),
        );

        // 2. Degraded: omit each member one at a time (mirror failover / RAID-Z1 parity).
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
                    &format!("{} degraded (-member{drop_i})", spec.label),
                );
            }
        }
    }
}
