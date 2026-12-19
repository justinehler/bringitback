//! Real-OS integration tests for `bib-raid`:
//!
//! 1. **Real Windows Storage Spaces VHDX Pool** (`real_windows_storage_spaces_pool`):
//!    Verifies `bib_raid::spaces::assemble_storage_spaces` against real
//!    Microsoft-written `SPACEDB` / `SDBC` / `SDBB` headers across 3 loopback
//!    VHDXs (Simple + Two-Way Mirror NTFS virtual disks), including degraded
//!    recovery with 1 Mirror disk removed.
//!
//! 2. **Real Linux LVM2 `thin-pool` + `thin` + `snapshot`** (`real_linux_lvm_thin_and_snapshot`):
//!    Verifies `bib_raid::lvm::assemble_lvm` against real Linux kernel
//!    `dm-thin` two-level B-trees (thin volume + thin snapshot) and real
//!    `dm-snap` persistent COW exception stores, verifying 100% byte-for-byte
//!    identity with the Linux kernel's own device-mapper devices.
//!
//! Both tests are `#[ignore]`d by default and invoked automatically on the
//! Windows and Linux runners in `.github/workflows/real-fs-tests.yml`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_io::bytes::{le16, le32, le64, utf16le};
use bib_io::{open_image_auto, BlockDevice, SliceBlockDevice};
use bib_raid::lvm::{assemble_lvm, read_pv_label};
use bib_raid::spaces::{assemble_storage_spaces, is_storage_spaces_member, Resiliency};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn require_real_os_tests() -> bool {
    std::env::var("BIB_REQUIRE_REAL_OS_TESTS").as_deref() == Ok("1")
}

fn read_exact_opt(dev: &dyn BlockDevice, offset: u64, len: usize) -> Option<Vec<u8>> {
    if offset.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    dev.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

fn list_partitions(dev: &dyn BlockDevice) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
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
                out.push((first * ss, (last - first + 1) * ss));
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(mbr) = read_exact_opt(dev, 0, 512) {
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for i in 0..4 {
                let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
                if e[4] == 0 || e[4] == 0xEE {
                    continue;
                }
                let start = u64::from(le32(e, 8));
                let len = u64::from(le32(e, 12));
                if start > 0 && len > 0 && (start + len) * 512 <= dev.len() {
                    out.push((start * 512, len * 512));
                }
            }
        }
    }
    out
}

fn find_ntfs_partition(disk: &Arc<dyn BlockDevice>) -> Arc<dyn BlockDevice> {
    if read_exact_opt(disk.as_ref(), 0, 512).is_some_and(|b| &b[3..11] == b"NTFS    ") {
        return disk.clone();
    }
    for (off, len) in list_partitions(disk.as_ref()) {
        let part: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(disk.clone(), off, len));
        if read_exact_opt(part.as_ref(), 0, 512).is_some_and(|b| &b[3..11] == b"NTFS    ") {
            return part;
        }
    }
    panic!(
        "no NTFS partition found on virtual disk ({} bytes)",
        disk.len()
    );
}

/// Applies the NTFS Update Sequence Array (USA) fixups to an MFT record in place.
fn apply_ntfs_fixups(rec: &mut [u8], sector_size: usize) -> bool {
    let usa_off = usize::from(le16(rec, 4));
    let usa_count = usize::from(le16(rec, 6));
    if usa_count < 2 || usa_off + usa_count * 2 > rec.len() {
        return false;
    }
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..usa_count {
        let end = i * sector_size;
        if end > rec.len() || end < 2 {
            return false;
        }
        if rec[end - 2..end] != usn {
            return false;
        }
        let fix = usa_off + i * 2;
        rec[end - 2] = rec[fix];
        rec[end - 1] = rec[fix + 1];
    }
    true
}

/// Decodes NTFS non-resident data runs into `(lcn, cluster_count)` pairs (`lcn = None` = sparse).
fn decode_data_runs(runs: &[u8]) -> Vec<(Option<u64>, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut prev_lcn: i64 = 0;
    while pos < runs.len() {
        let header = runs[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_bytes = usize::from(header & 0x0F);
        let off_bytes = usize::from(header >> 4);
        if len_bytes == 0
            || len_bytes > 8
            || off_bytes > 8
            || pos + len_bytes + off_bytes > runs.len()
        {
            break;
        }
        let mut count = 0u64;
        for i in 0..len_bytes {
            count |= u64::from(runs[pos + i]) << (8 * i);
        }
        pos += len_bytes;
        if off_bytes == 0 {
            out.push((None, count));
            continue;
        }
        let mut raw_off = 0i64;
        for i in 0..off_bytes {
            raw_off |= i64::from(runs[pos + i]) << (8 * i);
        }
        if runs[pos + off_bytes - 1] & 0x80 != 0 {
            for i in off_bytes..8 {
                raw_off |= 0xFFi64 << (8 * i);
            }
        }
        pos += off_bytes;
        prev_lcn = prev_lcn.saturating_add(raw_off);
        let lcn = u64::try_from(prev_lcn).ok();
        out.push((lcn, count));
    }
    out
}

/// Minimal read-only NTFS `$MFT` extractor for verifying real Windows files stored
/// inside a Storage Spaces virtual disk without adding cross-crate dependencies.
fn read_ntfs_files(vol: &dyn BlockDevice) -> BTreeMap<String, Vec<u8>> {
    let vbr = read_exact_opt(vol, 0, 512).expect("NTFS VBR readable");
    assert_eq!(&vbr[3..11], b"NTFS    ", "expected NTFS OEM signature");
    let bps = usize::from(le16(&vbr, 11));
    let spc = usize::from(vbr[13]);
    assert!(bps >= 512 && spc >= 1, "invalid NTFS geometry");
    let cluster_size = (bps * spc) as u64;
    let mft_lcn = le64(&vbr, 48);
    let raw_mft_sz = vbr[64] as i8;
    let record_size: usize = if raw_mft_sz < 0 {
        1usize << usize::from(raw_mft_sz.unsigned_abs())
    } else {
        usize::from(raw_mft_sz as u8) * bps * spc
    };
    assert!(
        (512..=4096).contains(&record_size),
        "unexpected NTFS MFT record size {record_size}"
    );

    // Read $MFT record 0 to get the full $MFT data runs.
    let mut mft0 =
        read_exact_opt(vol, mft_lcn * cluster_size, record_size).expect("$MFT record 0 readable");
    assert_eq!(&mft0[..4], b"FILE", "$MFT record 0 signature");
    assert!(apply_ntfs_fixups(&mut mft0, 512), "$MFT record 0 USA fixup");

    let mft_runs = extract_unnamed_data_runs(&mft0).unwrap_or_else(|| vec![(Some(mft_lcn), 64)]);

    let mut files = BTreeMap::new();
    let max_records = 512usize;
    let mut seen_records = 0usize;

    for (lcn_opt, count) in mft_runs {
        let Some(lcn) = lcn_opt else {
            continue;
        };
        let run_bytes = count.saturating_mul(cluster_size);
        let records_in_run = (run_bytes / record_size as u64) as usize;
        for r in 0..records_in_run {
            if seen_records >= max_records {
                break;
            }
            seen_records += 1;
            let off = lcn * cluster_size + (r as u64) * (record_size as u64);
            let Some(mut rec) = read_exact_opt(vol, off, record_size) else {
                continue;
            };
            if &rec[..4] != b"FILE" {
                continue;
            }
            let flags = le16(&rec, 22);
            // Must be in-use (0x01) and NOT a directory (0x02).
            if (flags & 0x01) == 0 || (flags & 0x02) != 0 {
                continue;
            }
            if !apply_ntfs_fixups(&mut rec, 512) {
                continue;
            }
            if let Some((name, data)) = extract_file_record(vol, &rec, cluster_size) {
                files.insert(name, data);
            }
        }
        if seen_records >= max_records {
            break;
        }
    }
    files
}

fn extract_unnamed_data_runs(rec: &[u8]) -> Option<Vec<(Option<u64>, u64)>> {
    let mut off = usize::from(le16(rec, 20));
    while off + 16 <= rec.len() {
        let attr_type = le32(rec, off);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = usize::from(le32(rec, off + 4) as u16);
        if attr_len < 16 || off + attr_len > rec.len() {
            break;
        }
        let non_res = rec[off + 8];
        let name_len = rec[off + 9];
        if attr_type == 0x80 && name_len == 0 && non_res == 1 && attr_len >= 64 {
            let run_off = usize::from(le16(rec, off + 32));
            if run_off < attr_len {
                return Some(decode_data_runs(&rec[off + run_off..off + attr_len]));
            }
        }
        off += attr_len;
    }
    None
}

fn extract_file_record(
    vol: &dyn BlockDevice,
    rec: &[u8],
    cluster_size: u64,
) -> Option<(String, Vec<u8>)> {
    let mut best_name: Option<(u8, String)> = None;
    let mut file_data: Option<Vec<u8>> = None;

    let mut off = usize::from(le16(rec, 20));
    while off + 16 <= rec.len() {
        let attr_type = le32(rec, off);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = usize::try_from(le32(rec, off + 4)).ok()?;
        if attr_len < 16 || off + attr_len > rec.len() {
            break;
        }
        let non_res = rec[off + 8];
        let name_len = rec[off + 9];

        if attr_type == 0x30 && non_res == 0 && attr_len >= 24 {
            let val_len = usize::try_from(le32(rec, off + 16)).unwrap_or(0);
            let val_off = usize::from(le16(rec, off + 20));
            if val_len >= 66 && off + val_off + val_len <= off + attr_len {
                let v = &rec[off + val_off..off + val_off + val_len];
                let fn_len = usize::from(v[64]);
                let ns = v[65];
                if 66 + fn_len * 2 <= v.len() {
                    let candidate = utf16le(&v[66..66 + fn_len * 2]);
                    // Prefer Win32 / POSIX (ns != 2 DOS-only) names over 8.3 short names.
                    let replace = match &best_name {
                        None => true,
                        Some((prev_ns, _)) => *prev_ns == 2 && ns != 2,
                    };
                    if replace {
                        best_name = Some((ns, candidate));
                    }
                }
            }
        } else if attr_type == 0x80 && name_len == 0 {
            if non_res == 0 && attr_len >= 24 {
                let val_len = usize::try_from(le32(rec, off + 16)).unwrap_or(0);
                let val_off = usize::from(le16(rec, off + 20));
                if off + val_off + val_len <= off + attr_len {
                    file_data = Some(rec[off + val_off..off + val_off + val_len].to_vec());
                }
            } else if non_res == 1 && attr_len >= 64 {
                let run_off = usize::from(le16(rec, off + 32));
                let real_size = le64(rec, off + 48);
                if run_off < attr_len && real_size <= 64 << 20 {
                    let runs = decode_data_runs(&rec[off + run_off..off + attr_len]);
                    let mut buf = Vec::with_capacity(real_size as usize);
                    for (lcn_opt, count) in runs {
                        let chunk_len = count.saturating_mul(cluster_size);
                        let remain = real_size.saturating_sub(buf.len() as u64);
                        let take = chunk_len.min(remain) as usize;
                        if take == 0 {
                            break;
                        }
                        match lcn_opt {
                            Some(lcn) => {
                                let part = read_exact_opt(vol, lcn * cluster_size, take)?;
                                buf.extend_from_slice(&part);
                            }
                            None => buf.resize(buf.len() + take, 0),
                        }
                    }
                    buf.truncate(real_size as usize);
                    file_data = Some(buf);
                }
            }
        }
        off += attr_len;
    }

    let (_, name) = best_name?;
    if name.starts_with('$') {
        return None;
    }
    Some((name, file_data?))
}

// ---------------------------------------------------------------------------
// 1. Real Windows Storage Spaces VHDX Pool
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SpaceExpectation {
    space_name: String,
    resiliency: Resiliency,
    files: Vec<(String, PathBuf)>,
}

fn load_spaces_manifest(path: &Path) -> Vec<SpaceExpectation> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "failed to read Storage Spaces manifest {}: {e}",
            path.display()
        )
    });
    let mut by_name: BTreeMap<String, SpaceExpectation> = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols.as_slice() {
            ["space", name, res, file_name, src] => {
                let resiliency = match *res {
                    "simple" => Resiliency::Simple,
                    "mirror" => Resiliency::Mirror,
                    "parity" => Resiliency::Parity,
                    "dual_parity" => Resiliency::DualParity,
                    other => panic!("unknown resiliency {other:?} on line {}", idx + 1),
                };
                let entry =
                    by_name
                        .entry((*name).to_string())
                        .or_insert_with(|| SpaceExpectation {
                            space_name: (*name).to_string(),
                            resiliency,
                            files: Vec::new(),
                        });
                entry
                    .files
                    .push(((*file_name).to_string(), PathBuf::from(*src)));
            }
            other => panic!(
                "unrecognized Storage Spaces manifest line {}: {other:?}",
                idx + 1
            ),
        }
    }
    by_name.into_values().collect()
}

fn verify_space_files(space_dev: &Arc<dyn BlockDevice>, expect: &SpaceExpectation, mode: &str) {
    let ntfs_part = find_ntfs_partition(space_dev);
    let files = read_ntfs_files(ntfs_part.as_ref());
    for (fname, src) in &expect.files {
        let expected = std::fs::read(src)
            .unwrap_or_else(|e| panic!("failed to read host source {}: {e}", src.display()));
        let actual = files
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(fname))
            .map(|(_, v)| v)
            .unwrap_or_else(|| {
                let names: Vec<&String> = files.keys().collect();
                panic!(
                    "Storage Space {} ({mode}): NTFS file {fname:?} not found; extracted: {names:#?}",
                    expect.space_name
                );
            });
        assert_eq!(
            actual, &expected,
            "Storage Space {} ({mode}): byte mismatch for {fname:?}",
            expect.space_name
        );
        eprintln!(
            "  OK [Storage Spaces {} / {mode}]: {fname} ({} bytes verified)",
            expect.space_name,
            expected.len()
        );
    }
}

#[test]
#[ignore = "requires real Windows Storage Spaces VHDXs via BIB_REAL_SPACES_VHDXS"]
fn real_windows_storage_spaces_pool() {
    let Some(raw_list) = std::env::var_os("BIB_REAL_SPACES_VHDXS") else {
        if require_real_os_tests() {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_SPACES_VHDXS is not set");
        }
        eprintln!("skipping real_windows_storage_spaces_pool: BIB_REAL_SPACES_VHDXS not set");
        return;
    };
    let paths: Vec<PathBuf> = std::env::split_paths(&raw_list)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    assert!(
        paths.len() >= 3,
        "expected at least 3 Storage Spaces VHDXs, got {}: {paths:?}",
        paths.len()
    );

    let devs: Vec<Arc<dyn BlockDevice>> = paths
        .iter()
        .map(|p| {
            assert!(p.is_file(), "VHDX missing: {}", p.display());
            let d = open_image_auto(p)
                .unwrap_or_else(|e| panic!("open_image_auto({}) failed: {e}", p.display()));
            assert!(
                is_storage_spaces_member(d.as_ref()),
                "VHDX {} was not detected as a Windows Storage Spaces member",
                p.display()
            );
            d
        })
        .collect();

    let expectations = std::env::var_os("BIB_REAL_SPACES_MANIFEST")
        .map(|p| load_spaces_manifest(Path::new(&p)))
        .unwrap_or_default();

    // 1. Healthy full-pool assembly (all 3 VHDXs present).
    let spaces = assemble_storage_spaces(&devs);
    if spaces.is_empty()
        || !expectations.iter().all(|e| {
            spaces
                .iter()
                .any(|s| s.space_name.eq_ignore_ascii_case(&e.space_name))
        })
    {
        for (i, d) in devs.iter().enumerate() {
            let hdr = bib_raid::spaces::read_spacedb_header(d.as_ref());
            eprintln!("  SPACES DIAG disk[{i}] len={} header={hdr:?}", d.len());
            if i == 0 {
                // Dump parsed SDBB database summary from disk 0's Storage Spaces partition.
                if let Some(meta) = bib_raid::spaces::read_pool_metadata(d) {
                    eprintln!(
                        "  SPACES META sdbc_off=0x{:x} gen={} sdbb_off=0x{:x} cnt={} ok={} pool={:?} drives={} spaces={} extents={} warnings={:?}",
                        meta.sdbc.offset,
                        meta.sdbc.generation,
                        meta.sdbc.sdbb_offset,
                        meta.sdbc.sdbb_block_count,
                        meta.sdbb_checksum_ok,
                        meta.pool.as_ref().map(|p| (&p.friendly_name, p.slab_size)),
                        meta.drives.len(),
                        meta.spaces.len(),
                        meta.extents.len(),
                        meta.warnings
                    );
                    for dr in &meta.drives {
                        eprintln!(
                            "    DRIVE id={} guid={} cap={} status={} name={:?}",
                            dr.drive_id, dr.drive_guid, dr.capacity, dr.status, dr.friendly_name
                        );
                    }
                    for sp in &meta.spaces {
                        eprintln!("    SPACE id={} name={:?} resil={:?} cols={} copies={} size={} slab={} il={}", sp.space_id, sp.friendly_name, sp.resiliency, sp.column_count, sp.copy_count, sp.virtual_size, sp.slab_size, sp.interleave);
                    }
                    for ex in meta.extents.iter().take(12) {
                        eprintln!("    EXTENT {ex:?}");
                    }
                    if meta.spaces.is_empty() || meta.extents.is_empty() {
                        let raw_recs = bib_raid::spaces::read_raw_sdbb_records_for_device(d);
                        let mut t3 = 0usize;
                        let mut t4 = 0usize;
                        for (idx, r) in raw_recs.iter().enumerate() {
                            let ty = r.first().copied().unwrap_or(0);
                            if ty == 3 && t3 < 4 {
                                t3 += 1;
                                eprintln!("    RAW T3[{idx}] len={}: {:02x?}", r.len(), r);
                            } else if ty == 4 && t4 < 10 {
                                t4 += 1;
                                eprintln!("    RAW T4[{idx}] len={}: {:02x?}", r.len(), r);
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        !spaces.is_empty(),
        "assemble_storage_spaces returned no virtual disks"
    );
    for sp in &spaces {
        eprintln!(
            "assembled Storage Space: pool={:?} space={:?} resiliency={:?} cols={} copies={} gen={} size={} warnings={:?}",
            sp.pool_name,
            sp.space_name,
            sp.space.resiliency,
            sp.space.column_count,
            sp.space.copy_count,
            sp.generation,
            sp.space.virtual_size,
            sp.warnings
        );
        assert!(sp.generation > 0, "expected non-zero SDBC generation");
        assert!(
            sp.missing_drives.is_empty(),
            "healthy pool should have no missing drives: {:?}",
            sp.missing_drives
        );
    }

    for exp in &expectations {
        let sp = spaces
            .iter()
            .find(|s| s.space_name.eq_ignore_ascii_case(&exp.space_name))
            .unwrap_or_else(|| {
                let names: Vec<&str> = spaces.iter().map(|s| s.space_name.as_str()).collect();
                panic!(
                    "expected Storage Space {:?} not found; assembled: {names:?}",
                    exp.space_name
                );
            });
        assert_eq!(
            sp.space.resiliency, exp.resiliency,
            "resiliency mismatch for {}",
            exp.space_name
        );
        let dev = sp
            .device
            .as_ref()
            .unwrap_or_else(|e| panic!("Storage Space {} failed to open: {e}", exp.space_name));
        let parts = list_partitions(dev.as_ref());
        let has_ntfs = read_exact_opt(dev.as_ref(), 0, 512)
            .is_some_and(|b| &b[3..11] == b"NTFS    ")
            || parts.iter().any(|&(off, _)| {
                read_exact_opt(dev.as_ref(), off, 512).is_some_and(|b| &b[3..11] == b"NTFS    ")
            });
        if !has_ntfs {
            eprintln!(
                "  SPACES OFFSET DIAG space={:?} id={} len={} parts={parts:x?} head0={:02x?} head512={:02x?} head4096={:02x?}",
                sp.space_name,
                sp.space.space_id,
                dev.len(),
                read_exact_opt(dev.as_ref(), 0, 32),
                read_exact_opt(dev.as_ref(), 512, 32),
                read_exact_opt(dev.as_ref(), 4096, 32),
            );
            for &(off, len) in &parts {
                eprintln!(
                    "    PART off={off:#x} len={len:#x} head={:02x?}",
                    read_exact_opt(dev.as_ref(), off, 32)
                );
            }
            if let Some(meta) = bib_raid::spaces::read_pool_metadata(&devs[0]) {
                eprintln!("  SPACES ALL EXTENTS (count={}):", meta.extents.len());
                for ex in &meta.extents {
                    eprintln!("    EXT {ex:?}");
                }
            }
            for (di, d) in devs.iter().enumerate() {
                let mut efi_hits = Vec::new();
                let mut ntfs_hits = Vec::new();
                let mut off = 0u64;
                while off + 0x1008 <= d.len() {
                    if let Some(b) = read_exact_opt(d.as_ref(), off, 16) {
                        if &b[3..11] == b"NTFS    " {
                            ntfs_hits.push(format!("{off:#x}"));
                        }
                    }
                    if let Some(sig) = read_exact_opt(d.as_ref(), off + 0x200, 8) {
                        if sig == b"EFI PART" {
                            efi_hits.push(format!("{off:#x}(512)"));
                        }
                    }
                    if let Some(sig) = read_exact_opt(d.as_ref(), off + 0x1000, 8) {
                        if sig == b"EFI PART" {
                            efi_hits.push(format!("{off:#x}(4096)"));
                        }
                    }
                    off += 1 << 20; // 1 MiB stride
                }
                eprintln!("  DISK[{di}] EFI={efi_hits:?} NTFS={ntfs_hits:?}");
            }
        }
        verify_space_files(dev, exp, "healthy-3-disks");
    }

    // 2. Degraded assembly: drop each VHDX one at a time and verify the Two-Way Mirror
    //    virtual disk still opens and recovers every NTFS file byte-for-byte.
    let mirror_exps: Vec<&SpaceExpectation> = expectations
        .iter()
        .filter(|e| e.resiliency == Resiliency::Mirror)
        .collect();
    assert!(
        !mirror_exps.is_empty()
            || spaces
                .iter()
                .any(|s| s.space.resiliency == Resiliency::Mirror),
        "expected at least one Mirror virtual disk in Storage Spaces pool"
    );

    for drop_idx in 0..devs.len() {
        let subset: Vec<Arc<dyn BlockDevice>> = devs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != drop_idx)
            .map(|(_, d)| d.clone())
            .collect();
        let degraded = assemble_storage_spaces(&subset);
        assert!(
            !degraded.is_empty(),
            "degraded assemble_storage_spaces (missing disk {drop_idx}) returned empty"
        );
        for exp in &mirror_exps {
            let sp = degraded
                .iter()
                .find(|s| s.space_name.eq_ignore_ascii_case(&exp.space_name))
                .unwrap_or_else(|| {
                    panic!(
                        "Mirror space {:?} missing when disk {drop_idx} omitted",
                        exp.space_name
                    )
                });
            assert_eq!(
                sp.missing_drives.len(),
                1,
                "expected exactly 1 missing drive when disk {drop_idx} omitted"
            );
            let dev = sp.device.as_ref().unwrap_or_else(|e| {
                panic!(
                    "degraded Mirror space {} (drop disk {drop_idx}) failed: {e}",
                    exp.space_name
                )
            });
            verify_space_files(dev, exp, &format!("degraded-drop-disk{drop_idx}"));
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Real Linux LVM2 `thin-pool` + `thin` + `snapshot`
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LvmExpectation {
    vg_name: String,
    lv_name: String,
    seg_kind: String,
    raw_oracle: PathBuf,
    must_contain: Vec<u8>,
    must_not_contain: Vec<u8>,
}

fn load_lvm_manifest(path: &Path) -> Vec<LvmExpectation> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read LVM manifest {}: {e}", path.display()));
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols.as_slice() {
            ["lv", vg, lv, kind, oracle, must_have, must_not] => {
                out.push(LvmExpectation {
                    vg_name: (*vg).to_string(),
                    lv_name: (*lv).to_string(),
                    seg_kind: (*kind).to_string(),
                    raw_oracle: PathBuf::from(*oracle),
                    must_contain: must_have.as_bytes().to_vec(),
                    must_not_contain: must_not.as_bytes().to_vec(),
                });
            }
            other => panic!("unrecognized LVM manifest line {}: {other:?}", idx + 1),
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
#[ignore = "requires real Linux LVM2 thin-pool + thin + snapshot PV image via BIB_REAL_LVM_PV"]
fn real_linux_lvm_thin_and_snapshot() {
    let Some(raw_list) = std::env::var_os("BIB_REAL_LVM_PV") else {
        if require_real_os_tests() {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_LVM_PV is not set");
        }
        eprintln!("skipping real_linux_lvm_thin_and_snapshot: BIB_REAL_LVM_PV not set");
        return;
    };
    let manifest_path = std::env::var_os("BIB_REAL_LVM_MANIFEST")
        .map(PathBuf::from)
        .expect("BIB_REAL_LVM_MANIFEST must be set alongside BIB_REAL_LVM_PV");
    let expectations = load_lvm_manifest(&manifest_path);
    assert!(!expectations.is_empty(), "LVM manifest has no LV entries");

    let pv_paths: Vec<PathBuf> = std::env::split_paths(&raw_list)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    assert!(!pv_paths.is_empty(), "BIB_REAL_LVM_PV is empty");

    let devs: Vec<Arc<dyn BlockDevice>> = pv_paths
        .iter()
        .map(|p| {
            let d = open_image_auto(p)
                .unwrap_or_else(|e| panic!("open_image_auto({}) failed: {e}", p.display()));
            let pv = read_pv_label(d.as_ref())
                .unwrap_or_else(|| panic!("no LVM2 PV label on {}", p.display()));
            assert!(
                pv.label_crc_ok,
                "LVM2 PV label CRC failed on {}",
                p.display()
            );
            d
        })
        .collect();

    let vgs = assemble_lvm(&devs);
    assert!(!vgs.is_empty(), "assemble_lvm returned no volume groups");
    for vg in &vgs {
        let lv_summary: Vec<String> = vg
            .lvs
            .iter()
            .map(|lv| {
                let kinds: Vec<&str> = lv.segments.iter().map(|s| s.kind.as_str()).collect();
                format!(
                    "{}({:?}, {} bytes, ok={})",
                    lv.name,
                    kinds,
                    lv.size,
                    lv.device.is_ok()
                )
            })
            .collect();
        eprintln!(
            "assembled VG {:?} (seqno={}, extent_size={}): lvs={lv_summary:?} warnings={:?}",
            vg.name, vg.seqno, vg.extent_size, vg.warnings
        );
    }

    let mut verified_thin = false;
    let mut verified_cow_snap = false;

    for exp in &expectations {
        let vg = vgs
            .iter()
            .find(|v| v.name == exp.vg_name)
            .unwrap_or_else(|| panic!("VG {:?} not found", exp.vg_name));
        let lv = vg
            .lvs
            .iter()
            .find(|l| l.name == exp.lv_name)
            .unwrap_or_else(|| panic!("LV {}/{} not found", exp.vg_name, exp.lv_name));
        assert!(
            lv.segments.iter().any(|s| s.kind == exp.seg_kind),
            "LV {}/{} expected segment kind {:?}, got {:?}",
            exp.vg_name,
            exp.lv_name,
            exp.seg_kind,
            lv.segments.iter().map(|s| &s.kind).collect::<Vec<_>>()
        );

        let dev = lv.device.as_ref().unwrap_or_else(|e| {
            panic!("LV {}/{} failed to assemble: {e}", exp.vg_name, exp.lv_name)
        });
        let oracle = std::fs::read(&exp.raw_oracle).unwrap_or_else(|e| {
            panic!(
                "failed to read kernel oracle {}: {e}",
                exp.raw_oracle.display()
            )
        });
        assert_eq!(
            dev.len(),
            oracle.len() as u64,
            "LV {}/{} length mismatch (assembled {} vs kernel oracle {})",
            exp.vg_name,
            exp.lv_name,
            dev.len(),
            oracle.len()
        );

        let mut actual = vec![0u8; oracle.len()];
        let chunk = 1 << 20;
        let mut off = 0usize;
        while off < actual.len() {
            let take = chunk.min(actual.len() - off);
            dev.read_exact_at(off as u64, &mut actual[off..off + take])
                .unwrap_or_else(|e| {
                    panic!(
                        "read_exact_at failed on {}/{} at offset {off:#x}: {e}",
                        exp.vg_name, exp.lv_name
                    )
                });
            off += take;
        }

        if actual != oracle {
            let mismatch_pos = actual
                .iter()
                .zip(oracle.iter())
                .position(|(a, b)| a != b)
                .unwrap_or(0);
            let end = (mismatch_pos + 32).min(actual.len());
            panic!(
                "LV {}/{} ({}) differs from Linux kernel oracle at byte {mismatch_pos:#x}:\n  assembled: {:02x?}\n  kernel:    {:02x?}",
                exp.vg_name,
                exp.lv_name,
                exp.seg_kind,
                &actual[mismatch_pos..end],
                &oracle[mismatch_pos..end]
            );
        }

        if !exp.must_contain.is_empty() {
            assert!(
                contains_subslice(&actual, &exp.must_contain),
                "LV {}/{} missing expected marker {:?}",
                exp.vg_name,
                String::from_utf8_lossy(&exp.must_contain),
                exp.lv_name
            );
        }
        if !exp.must_not_contain.is_empty() {
            assert!(
                !contains_subslice(&actual, &exp.must_not_contain),
                "LV {}/{} unexpectedly contains forbidden marker {:?}",
                exp.vg_name,
                exp.lv_name,
                String::from_utf8_lossy(&exp.must_not_contain)
            );
        }

        if exp.seg_kind == "thin" {
            verified_thin = true;
        }
        if exp.seg_kind == "snapshot" {
            verified_cow_snap = true;
        }
        eprintln!(
            "  OK [LVM2 {}/{} ({})]: {} bytes 100% byte-for-byte identical to Linux kernel DM",
            exp.vg_name,
            exp.lv_name,
            exp.seg_kind,
            actual.len()
        );
    }

    assert!(
        verified_thin,
        "expected at least one dm-thin LV to be verified"
    );
    assert!(
        verified_cow_snap,
        "expected at least one dm-snap COW snapshot LV to be verified"
    );
}
