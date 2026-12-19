//! Real Windows-formatted ReFS VHDX integration test for `fs-refs`.
//!
//! Creates no fixtures on its own: the Windows runner in
//! `.github/workflows/real-fs-tests.yml` formats a real ReFS VHDX via Windows
//! PowerShell, populates nested directories and live/deleted files, dismounts
//! the VHDX cleanly, and invokes:
//!
//! ```text
//! BIB_REAL_REFS_VHDX=<path> BIB_REAL_REFS_MANIFEST=<manifest> \
//!   cargo test -p fs-refs --test real_windows_refs -- --ignored --nocapture
//! ```
//!
//! Manifest format (tab-separated UTF-8 lines):
//! - `label\t<volume_label>`
//! - `dir\t</Nested/Dir>`
//! - `live\t</Nested/Dir/file.ext>\t<host_source_file_path>`
//! - `deleted\t</Nested/Dir/deleted.ext>\t<host_source_file_path>`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_fs::{
    conformance, BlockDevice, EntryKind, FilesystemDriver, FilesystemKind, FsEntry, MountedFs,
    ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::bytes::{le32, le64};
use bib_io::{open_image_auto, SliceBlockDevice};
use fs_refs::RefsDriver;

#[derive(Default, Debug)]
struct RefsManifest {
    label: Option<String>,
    dirs: Vec<String>,
    live_files: Vec<(String, PathBuf)>,
    deleted_files: Vec<(String, PathBuf)>,
}

fn load_manifest(path: &Path) -> RefsManifest {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read ReFS manifest {}: {e}", path.display()));
    let mut m = RefsManifest::default();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols.as_slice() {
            ["label", val] => m.label = Some((*val).to_string()),
            ["dir", rel] => m.dirs.push(normalize_path(rel)),
            ["live", rel, src] => m
                .live_files
                .push((normalize_path(rel), PathBuf::from(*src))),
            ["deleted", rel, src] => m
                .deleted_files
                .push((normalize_path(rel), PathBuf::from(*src))),
            other => panic!(
                "unrecognized manifest line {} in {}: {other:?}",
                idx + 1,
                path.display()
            ),
        }
    }
    m
}

fn normalize_path(p: &str) -> String {
    let replaced = p.replace('\\', "/");
    if replaced.starts_with('/') {
        replaced
    } else {
        format!("/{replaced}")
    }
}

fn read_exact_opt(dev: &dyn BlockDevice, offset: u64, len: usize) -> Option<Vec<u8>> {
    if offset.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    dev.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

/// Lists `(offset_bytes, len_bytes)` for all GPT or MBR partitions on `dev`.
fn list_partitions(dev: &dyn BlockDevice) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    // Try GPT at 512-byte and 4096-byte sector sizes first.
    for ss in [512u64, 4096] {
        let Some(hdr) = read_exact_opt(dev, ss, 512) else {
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
        let Some(table) = read_exact_opt(dev, table_off, table_len) else {
            continue;
        };
        let sectors = dev.len() / ss;
        for entry in table.chunks_exact(esize as usize) {
            if entry[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first = le64(entry, 32);
            let last = le64(entry, 40);
            if first > 0 && first <= last && last < sectors {
                let off = first * ss;
                let len = (last - first + 1) * ss;
                out.push((off, len));
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Fallback to MBR partition table.
    if let Some(mbr) = read_exact_opt(dev, 0, 512) {
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for i in 0..4 {
                let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
                let ptype = e[4];
                if ptype == 0 || ptype == 0xEE {
                    continue;
                }
                let start_lba = u64::from(le32(e, 8));
                let sectors = u64::from(le32(e, 12));
                if start_lba > 0 && sectors > 0 {
                    let off = start_lba * 512;
                    let len = sectors * 512;
                    if off + len <= dev.len() {
                        out.push((off, len));
                    }
                }
            }
        }
    }
    out
}

/// Locates the ReFS volume either directly at offset 0 or inside a GPT/MBR partition.
fn find_refs_volume(disk: Arc<dyn BlockDevice>) -> Arc<dyn BlockDevice> {
    if RefsDriver.probe(disk.as_ref()).is_some() {
        return disk;
    }
    let parts = list_partitions(disk.as_ref());
    let mut diagnostics = Vec::new();
    for (idx, (off, len)) in parts.iter().copied().enumerate() {
        let part: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(disk.clone(), off, len));
        if RefsDriver.probe(part.as_ref()).is_some() {
            eprintln!("found ReFS partition #{idx} at offset {off:#x} ({len} bytes)");
            return part;
        }
        let head = read_exact_opt(part.as_ref(), 0, 32).unwrap_or_default();
        diagnostics.push(format!(
            "part[{idx}] off={off:#x} len={len} head={:02x?}",
            &head[..head.len().min(24)]
        ));
    }
    panic!(
        "no ReFS volume found inside disk ({} bytes); partitions: {diagnostics:#?}",
        disk.len()
    );
}

fn scan_entries(fs: &dyn MountedFs, mode: ScanMode) -> (Vec<FsEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .unwrap_or_else(|e| panic!("ReFS scan ({mode:?}) failed: {e}"));
    let problems = conformance::check_entries(&entries);
    assert!(
        problems.is_empty(),
        "ReFS conformance violations ({mode:?}): {problems:#?}"
    );
    (entries, warnings)
}

fn read_all_entry(fs: &dyn MountedFs, entry: &FsEntry) -> Vec<u8> {
    let expected_len = usize::try_from(entry.size).expect("entry fits in usize");
    let mut out = vec![0u8; expected_len];
    let mut offset = 0usize;
    while offset < expected_len {
        let n = fs
            .read_entry_at(entry, offset as u64, &mut out[offset..])
            .unwrap_or_else(|e| {
                panic!(
                    "read_entry_at failed for {} at offset {offset}: {e}",
                    entry.path
                )
            });
        assert!(
            n > 0,
            "unexpected EOF reading {} at {offset}/{expected_len} bytes",
            entry.path
        );
        offset += n;
    }
    out
}

fn find_entry<'a>(entries: &'a [FsEntry], path: &str, deleted: bool) -> Option<&'a FsEntry> {
    entries
        .iter()
        .find(|e| e.deleted == deleted && e.path.eq_ignore_ascii_case(path))
}

#[test]
#[ignore = "requires a real Windows-formatted ReFS VHDX via BIB_REAL_REFS_VHDX"]
fn real_windows_refs_vhdx() {
    let Some(vhdx_path) = std::env::var_os("BIB_REAL_REFS_VHDX").map(PathBuf::from) else {
        if std::env::var("BIB_REQUIRE_REAL_OS_TESTS").as_deref() == Ok("1") {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_REFS_VHDX is not set");
        }
        eprintln!("skipping real_windows_refs_vhdx: BIB_REAL_REFS_VHDX not set");
        return;
    };
    assert!(
        vhdx_path.is_file(),
        "BIB_REAL_REFS_VHDX does not exist: {}",
        vhdx_path.display()
    );

    let manifest_path = std::env::var_os("BIB_REAL_REFS_MANIFEST")
        .map(PathBuf::from)
        .unwrap_or_else(|| vhdx_path.with_extension("manifest"));
    let manifest = if manifest_path.is_file() {
        Some(load_manifest(&manifest_path))
    } else {
        None
    };

    eprintln!("opening real Windows ReFS VHDX: {}", vhdx_path.display());
    let disk = open_image_auto(&vhdx_path)
        .unwrap_or_else(|e| panic!("open_image_auto({}) failed: {e}", vhdx_path.display()));
    let vol = find_refs_volume(disk);

    let probe = RefsDriver
        .probe(vol.as_ref())
        .expect("RefsDriver::probe must recognize real Windows ReFS volume");
    eprintln!(
        "probed ReFS volume: confidence={:?} label={:?} block_size={} total_bytes={} details={}",
        probe.confidence, probe.label, probe.block_size, probe.total_bytes, probe.details
    );
    assert_eq!(probe.kind, FilesystemKind::ReFS);
    assert!(
        probe.confidence >= ProbeConfidence::High,
        "unexpectedly low ReFS probe confidence: {:?}",
        probe.confidence
    );

    let fs = RefsDriver
        .open(vol.clone())
        .expect("RefsDriver::open must open real Windows ReFS volume");

    let (fast_entries, fast_warnings) = scan_entries(fs.as_ref(), ScanMode::FastOnly);
    let (deep_entries, deep_warnings) = scan_entries(fs.as_ref(), ScanMode::DeepMetadata);
    eprintln!(
        "ReFS scan counts: fast={} (warnings={}), deep={} (warnings={})",
        fast_entries.len(),
        fast_warnings.len(),
        deep_entries.len(),
        deep_warnings.len()
    );
    if !fast_warnings.is_empty() {
        eprintln!("ReFS fast scan warnings: {fast_warnings:#?}");
    }
    if !deep_warnings.is_empty() {
        eprintln!("ReFS deep scan warnings: {deep_warnings:#?}");
    }

    if let Some(m) = manifest {
        if let Some(expected_label) = &m.label {
            if let Some(actual_label) = &probe.label {
                assert_eq!(actual_label, expected_label, "ReFS volume label mismatch");
            }
        }

        for dir in &m.dirs {
            let entry = find_entry(&fast_entries, dir, false).unwrap_or_else(|| {
                let live: Vec<&str> = fast_entries
                    .iter()
                    .filter(|e| !e.deleted)
                    .map(|e| e.path.as_str())
                    .collect();
                panic!(
                    "expected live directory {dir} not found; live entries: {live:#?}; fast_warnings: {fast_warnings:#?}; deep_warnings: {deep_warnings:#?}"
                );
            });
            assert_eq!(
                entry.kind,
                EntryKind::Directory,
                "expected {dir} to be a directory"
            );
        }

        for (path, src) in &m.live_files {
            let expected = std::fs::read(src)
                .unwrap_or_else(|e| panic!("failed to read host file {}: {e}", src.display()));
            for (label, entries, warnings) in [
                ("fast", &fast_entries, &fast_warnings),
                ("deep", &deep_entries, &deep_warnings),
            ] {
                let entry = find_entry(entries, path, false).unwrap_or_else(|| {
                    if let Ok(rfs) = fs_refs::volume::RefsFs::open(vol.clone()) {
                        if let Some(cur) = rfs.current() {
                            let (objs, _) = rfs.objects(cur);
                            if let Some(root_ref) = objs.get(&0x600) {
                                let t = rfs.walk_with(root_ref, &rfs.containers);
                                for (idx, r) in t.rows.iter().enumerate() {
                                    eprintln!(
                                        "  ROOT ROW[{idx}] flags=0x{:04x} key_len={} val_len={} key={:02x?}",
                                        r.flags,
                                        r.key.len(),
                                        r.value.len(),
                                        &r.key[..r.key.len().min(32)]
                                    );
                                }
                                for (idx, r) in t.slack.iter().enumerate() {
                                    eprintln!(
                                        "  ROOT SLACK[{idx}] flags=0x{:04x} key_len={} val_len={} key={:02x?}",
                                        r.flags,
                                        r.key.len(),
                                        r.value.len(),
                                        &r.key[..r.key.len().min(32)]
                                    );
                                }
                            }
                        }
                    }
                    let live: Vec<&str> = entries
                        .iter()
                        .filter(|e| !e.deleted)
                        .map(|e| e.path.as_str())
                        .collect();
                    panic!(
                        "live file {path} missing in {label} scan; live entries: {live:#?}; warnings: {warnings:#?}"
                    );
                });
                assert_eq!(entry.kind, EntryKind::File, "{path} must be a regular file");
                let actual = read_all_entry(fs.as_ref(), entry);
                if entry.size != expected.len() as u64 || actual != expected {
                    eprintln!(
                        "  MISMATCH {path}: size={} expected={} extents={:?} meta={}",
                        entry.size,
                        expected.len(),
                        entry.extents,
                        entry.fs_meta
                    );
                    if let Ok(rfs) = fs_refs::volume::RefsFs::open(vol.clone()) {
                        if let Some(cur) = rfs.current() {
                            let (objs, _) = rfs.objects(cur);
                            let fname = path.rsplit('/').next().unwrap_or(path);
                            for (oid, obj_ref) in &objs {
                                if *oid < 0x600 {
                                    continue;
                                }
                                let t = rfs.walk_with(obj_ref, &rfs.containers);
                                for (idx, r) in t.rows.iter().enumerate() {
                                    if let Some(fs_refs::volume::Entry::File { name, .. }) =
                                        rfs.parse_entry_with(r, &rfs.containers)
                                    {
                                        if name.eq_ignore_ascii_case(fname) {
                                            eprintln!(
                                                "  MATCHED ROW oid=0x{oid:x} idx={idx} flags=0x{:04x} val_len={} val={:02x?}",
                                                r.flags,
                                                r.value.len(),
                                                &r.value[..r.value.len().min(1024)]
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                assert_eq!(
                    entry.size,
                    expected.len() as u64,
                    "size mismatch for {path} ({label})"
                );
                assert_eq!(
                    actual.len(),
                    expected.len(),
                    "read length mismatch for {path} ({label})"
                );
                if actual != expected {
                    let first_diff = actual
                        .iter()
                        .zip(&expected)
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                    panic!(
                        "byte-for-byte mismatch for {path} ({label}) at offset {first_diff}: got={:02x?} expected={:02x?}",
                        &actual[first_diff..actual.len().min(first_diff + 32)],
                        &expected[first_diff..expected.len().min(first_diff + 32)]
                    );
                }
            }
            eprintln!(
                "  OK [ReFS live]: {path} ({} bytes verified)",
                expected.len()
            );
        }

        for (path, src) in &m.deleted_files {
            let expected = std::fs::read(src)
                .unwrap_or_else(|e| panic!("failed to read host file {}: {e}", src.display()));
            let recovered = find_entry(&deep_entries, path, true)
                .or_else(|| find_entry(&fast_entries, path, true));
            match recovered {
                Some(entry) => {
                    eprintln!(
                        "  OK [ReFS deleted]: recovered {path} (source={:?}, health={:?}, size={})",
                        entry.source, entry.health, entry.size
                    );
                    if entry.health == RecoveryHealth::Intact && entry.size == expected.len() as u64
                    {
                        let actual = read_all_entry(fs.as_ref(), entry);
                        assert_eq!(actual, expected, "deleted file {path} byte mismatch");
                    }
                }
                None => {
                    eprintln!(
                        "  NOTE [ReFS deleted]: {path} not present in node slack or older checkpoint on this Windows build"
                    );
                }
            }
        }
    } else {
        assert!(
            fast_entries
                .iter()
                .any(|e| !e.deleted && e.kind == EntryKind::File),
            "expected at least one live file on real Windows ReFS VHDX"
        );
    }
}
