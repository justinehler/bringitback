//! End-to-end tests for Optical Disc & Legacy Media Rescue in `fs-udf`:
//! - UDF 2.01 & UDF 1.50 Virtual Allocation Table (VAT) with chained history & backward recovery
//! - UDF Sparable partition with Sparing Table packet remapping
//! - Multi-session ISO 9660 (both `.bin`/`.cue` `OpticalBlockDevice` and plain `.iso`)
//! - Multi-session UDF
//! - UDF / ISO 9660 bridge disc (alternate tree + anchor-loss fallback)
//! - Red Book Audio CD-DA (`AudioCdDriver`)
//! - Mixed-mode CD (ISO 9660 data + CD-DA audio tracks under `/Audio Tracks/`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;

use bib_fs::conformance::{self, TestMountedExt};
use bib_fs::{
    BibFsError, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry,
    HistoryKind, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::images::optical::{parse_cue, CD_SYNC_PATTERN};
use bib_io::images::OpticalBlockDevice;
use bib_io::MemoryBlockDevice;
use common::{
    both32, cs0_8, dstring, fid_p, file_fe, long_ad, pattern, rec, short_ad, tag, ts, Iso, Udf,
    PART_LEN, PART_START, SS,
};
use fs_udf::{AudioCdDriver, UdfDriver};

fn scan_conforming(fs: &dyn MountedFs, opts: &ScanOptions) -> (Vec<FsEntry>, Vec<ScanEvent>) {
    let out = fs.scan_latest(opts);
    out.result.expect("scan succeeded");
    let stream_problems = conformance::check_stream_events(&out.events);
    assert!(stream_problems.is_empty(), "{stream_problems:#?}");
    let entry_problems = conformance::check_entries(&out.entries);
    assert!(entry_problems.is_empty(), "{entry_problems:#?}");
    (out.entries, out.events)
}

fn find_by_path<'a>(entries: &'a [FsEntry], path: &str) -> &'a FsEntry {
    entries.iter().find(|e| e.path == path).unwrap_or_else(|| {
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        panic!("{path} not found in {paths:#?}")
    })
}

fn read_all_conforming(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    fs.read_all(e).expect("read_all")
}

/// Builds a 2352-byte Mode 1 CD-ROM raw sector wrapping 2048 bytes of user data.
fn wrap_mode1_2352(user_2048: &[u8]) -> [u8; 2352] {
    let mut raw = [0u8; 2352];
    raw[0..12].copy_from_slice(&CD_SYNC_PATTERN);
    raw[15] = 1; // Mode 1
    let n = user_2048.len().min(2048);
    raw[16..16 + n].copy_from_slice(&user_2048[..n]);
    raw
}

/// Wraps a sequence of 2048-byte logical sectors as raw 2352-byte Mode 1 frames.
fn to_mode1_bin(logical: &[u8]) -> Vec<u8> {
    assert_eq!(logical.len() % SS, 0);
    let mut out = Vec::with_capacity((logical.len() / SS) * 2352);
    for sec in logical.as_chunks::<SS>().0 {
        out.extend_from_slice(&wrap_mode1_2352(sec));
    }
    out
}

/// Builds a 64-byte Type 2 `*UDF Virtual Partition` map referencing physical partition `part_num`.
fn virtual_part_map(part_num: u16) -> Vec<u8> {
    let mut m = vec![0u8; 64];
    m[0] = 2;
    m[1] = 64;
    m[5..27].copy_from_slice(b"*UDF Virtual Partition");
    m[36..38].copy_from_slice(&1u16.to_le_bytes());
    m[38..40].copy_from_slice(&part_num.to_le_bytes());
    m
}

/// Builds a 64-byte Type 2 `*UDF Sparable Partition` map.
fn sparable_part_map(
    part_num: u16,
    packet_len: u16,
    table_size: u32,
    table_locs: &[u32],
) -> Vec<u8> {
    let mut m = vec![0u8; 64];
    m[0] = 2;
    m[1] = 64;
    m[5..28].copy_from_slice(b"*UDF Sparable Partition");
    m[36..38].copy_from_slice(&1u16.to_le_bytes());
    m[38..40].copy_from_slice(&part_num.to_le_bytes());
    m[40..42].copy_from_slice(&packet_len.to_le_bytes());
    m[42] = table_locs.len() as u8;
    m[44..48].copy_from_slice(&table_size.to_le_bytes());
    for (i, &loc) in table_locs.iter().take(4).enumerate() {
        m[48 + i * 4..52 + i * 4].copy_from_slice(&loc.to_le_bytes());
    }
    m
}

/// Builds a Sparing Table sector (Tag id 0, `*UDF Sparing Table`).
fn sparing_table_sector(loc: u32, seq: u32, entries: &[(u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; SS];
    b[17..35].copy_from_slice(b"*UDF Sparing Table");
    b[48..50].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    b[52..56].copy_from_slice(&seq.to_le_bytes());
    for (i, &(orig, mapped)) in entries.iter().enumerate() {
        let off = 56 + i * 8;
        b[off..off + 4].copy_from_slice(&orig.to_le_bytes());
        b[off + 4..off + 8].copy_from_slice(&mapped.to_le_bytes());
    }
    tag(&mut b, 0, 3, loc, 56 + entries.len() * 8);
    b
}

/// Encodes a UDF 2.00+ VAT file payload (header + u32 entries).
fn vat_201_payload(lv_id: &str, prev_vat_icb: u32, entries: &[u32]) -> Vec<u8> {
    let header_len: u16 = 152;
    let mut d = vec![0u8; header_len as usize + entries.len() * 4];
    d[0..2].copy_from_slice(&header_len.to_le_bytes());
    d[2..4].copy_from_slice(&0u16.to_le_bytes()); // impl_use_len
    d[4..132].copy_from_slice(&dstring(lv_id, 128));
    d[132..136].copy_from_slice(&prev_vat_icb.to_le_bytes());
    d[144..146].copy_from_slice(&0x0201u16.to_le_bytes());
    d[146..148].copy_from_slice(&0x0201u16.to_le_bytes());
    d[148..150].copy_from_slice(&0x0201u16.to_le_bytes());
    for (i, &phys) in entries.iter().enumerate() {
        let off = header_len as usize + i * 4;
        d[off..off + 4].copy_from_slice(&phys.to_le_bytes());
    }
    d
}

/// Encodes a UDF 1.50 VAT file payload (u32 entries + 36-byte `*UDF Virtual Alloc Tbl` trailer).
fn vat_150_payload(prev_vat_icb: u32, entries: &[u32]) -> Vec<u8> {
    let mut d = Vec::with_capacity(entries.len() * 4 + 36);
    for &phys in entries {
        d.extend_from_slice(&phys.to_le_bytes());
    }
    let mut regid = [0u8; 32];
    regid[1..23].copy_from_slice(b"*UDF Virtual Alloc Tbl");
    d.extend_from_slice(&regid);
    d.extend_from_slice(&prev_vat_icb.to_le_bytes());
    d
}

/// Builds a synthetic 3-revision VAT UDF image (either UDF 1.50 or UDF 2.01).
///
/// Virtual blocks (partition map 1):
/// - vbn 0: FSD
/// - vbn 1: Root directory FE
/// - vbn 2: `v1_only.txt` (only present in rev 1)
/// - vbn 3: `shared.txt` (updated in rev 1 -> rev 2 -> rev 3)
/// - vbn 4: `v2_file.txt` (added in rev 2, kept in rev 3)
/// - vbn 5: `v3_file.txt` (added in rev 3)
///
/// Returns `(image, rev1_vat_sector, rev2_vat_sector, rev3_vat_sector)`.
fn build_vat_image(udf_201: bool, unfinalized: bool) -> (Vec<u8>, u32, u32, u32) {
    let rev = if udf_201 { 0x0201u16 } else { 0x0150u16 };
    let nsr = if udf_201 { "NSR03" } else { "NSR02" };
    let mut u = Udf::new(nsr);

    // Helper: write a file's data in physical block `data_phys` and its FE at physical `fe_phys`,
    // recording tag location as virtual `vbn` (or physical on UDF 1.50 to exercise alt_loc).
    let write_virt_file = |u: &mut Udf, fe_phys: u32, vbn: u32, data_phys: u32, content: &[u8]| {
        u.write_block(data_phys, content, true);
        let ads = long_ad(content.len() as u32, 0, data_phys, 0);
        let fe = file_fe(ads, 1, content.len() as u64);
        let tag_loc = if udf_201 { vbn } else { fe_phys };
        u.fe_at(fe_phys, tag_loc, &fe, true);
    };

    // Helper: write a root directory FE at `root_phys` (virtual block 1) with embedded FIDs.
    let write_root = |u: &mut Udf, root_phys: u32, entries: &[(&str, u32)]| {
        let tag_loc = if udf_201 { 1 } else { root_phys };
        let mut dir = fid_p(None, 0x0A, 1, 1, SS as u32, tag_loc);
        for &(name, vbn) in entries {
            dir.extend(fid_p(Some(cs0_8(name)), 0, vbn, 1, SS as u32, tag_loc));
        }
        let mut rfe = file_fe(dir.clone(), 3, dir.len() as u64);
        rfe.file_type = 4;
        rfe.extended = udf_201;
        u.fe_at(root_phys, tag_loc, &rfe, true);
    };

    // FSD at physical block 10 (virtual block 0), pointing root at (lbn=1, part=1).
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("VAT FileSet", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 1, 1));
    tag(&mut fsd, 256, 3, if udf_201 { 0 } else { 10 }, 512);
    u.write_block(10, &fsd, true);

    // --- Revision 1: v1_only.txt + shared.txt ("shared v1") ---
    write_virt_file(&mut u, 20, 2, 21, b"only in revision 1");
    write_virt_file(&mut u, 22, 3, 23, b"shared v1");
    write_root(&mut u, 24, &[("v1_only.txt", 2), ("shared.txt", 3)]);
    let vat1_entries = vec![10, 24, 20, 22];
    let vat1_lbn = 100u32;
    let vat1_data = if udf_201 {
        vat_201_payload("VAT Disc R1", 0xFFFF_FFFF, &vat1_entries)
    } else {
        vat_150_payload(0xFFFF_FFFF, &vat1_entries)
    };
    let mut vat1_fe = file_fe(vat1_data.clone(), 3, vat1_data.len() as u64);
    vat1_fe.file_type = if udf_201 { 248 } else { 0 };
    u.fe(vat1_lbn, &vat1_fe, true);

    // --- Revision 2: removes v1_only.txt, updates shared.txt -> "shared v2", adds v2_file.txt ---
    write_virt_file(&mut u, 30, 3, 31, b"shared v2");
    write_virt_file(&mut u, 32, 4, 33, b"added in revision 2");
    write_root(&mut u, 34, &[("shared.txt", 3), ("v2_file.txt", 4)]);
    let vat2_entries = vec![10, 34, 0xFFFF_FFFF, 30, 32];
    let vat2_lbn = 150u32;
    let vat2_data = if udf_201 {
        vat_201_payload("VAT Disc R2", vat1_lbn, &vat2_entries)
    } else {
        vat_150_payload(vat1_lbn, &vat2_entries)
    };
    // Store Rev 2 VAT payload out-of-line in a physical block to also test extent-backed VATs!
    u.write_block(149, &vat2_data, true);
    let mut vat2_fe = file_fe(
        short_ad(vat2_data.len() as u32, 0, 149),
        0,
        vat2_data.len() as u64,
    );
    vat2_fe.file_type = if udf_201 { 248 } else { 5 };
    u.fe(vat2_lbn, &vat2_fe, true);

    // --- Revision 3: updates shared.txt -> "shared v3", keeps v2_file.txt, adds v3_file.txt ---
    write_virt_file(&mut u, 40, 3, 41, b"shared v3");
    write_virt_file(&mut u, 42, 5, 43, b"added in revision 3");
    write_root(
        &mut u,
        44,
        &[("shared.txt", 3), ("v2_file.txt", 4), ("v3_file.txt", 5)],
    );
    let vat3_entries = vec![10, 44, 0xFFFF_FFFF, 40, 32, 42];
    let vat3_lbn = 200u32;
    let vat3_data = if udf_201 {
        vat_201_payload("VAT Disc R3", vat2_lbn, &vat3_entries)
    } else {
        vat_150_payload(vat2_lbn, &vat3_entries)
    };
    let mut vat3_fe = file_fe(vat3_data.clone(), 3, vat3_data.len() as u64);
    vat3_fe.file_type = if udf_201 { 248 } else { 0 };
    u.fe(vat3_lbn, &vat3_fe, true);

    let mut phys = vec![1u8, 6];
    phys.extend_from_slice(&1u16.to_le_bytes());
    phys.extend_from_slice(&0u16.to_le_bytes());
    let virt = virtual_part_map(0);
    let mut img = u.finish_with(rev, &[phys, virt], (0, 1));

    if unfinalized {
        // Clear trailing anchor so only primary AVDP at sector 256 remains (unfinalized disc).
        let total = img.len() / SS;
        img[(total - 1) * SS..total * SS].fill(0);
    }

    (
        img,
        PART_START + vat1_lbn,
        PART_START + vat2_lbn,
        PART_START + vat3_lbn,
    )
}

#[test]
fn udf_201_vat_history_and_backward_recovery() {
    let (img, vat1_sec, vat2_sec, vat3_sec) = build_vat_image(true, true);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img.clone(), 2048));
    let probe = UdfDriver.probe(dev.as_ref()).expect("probe UDF 2.01 VAT");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    assert_eq!(probe.label.as_deref(), Some("VAT Disc R3"));
    assert_eq!(probe.details["partition_maps"][1], "virtual");
    assert_eq!(probe.details["vat_revisions"], 3);

    let fs = UdfDriver.open(dev).expect("open");
    let history = fs.history_points().expect("history_points");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].kind, HistoryKind::Checkpoint);
    assert_eq!(history[0].id, format!("vat:{vat1_sec}"));
    assert_eq!(history[1].id, format!("vat:{vat2_sec}"));
    assert!(history[0].sequence > 0 && history[1].sequence > history[0].sequence);
    assert!(history[0].timestamp.is_some());

    // Live scan returns Revision 3 and emits ScanEvent::HistoryPoints.
    let (live_entries, live_events) =
        scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(live_events
        .iter()
        .any(|ev| matches!(ev, ScanEvent::HistoryPoints(pts) if pts.len() == 2)));
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live_entries, "/shared.txt")),
        b"shared v3"
    );
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live_entries, "/v2_file.txt")),
        b"added in revision 2"
    );
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live_entries, "/v3_file.txt")),
        b"added in revision 3"
    );
    assert!(!live_entries.iter().any(|e| e.path == "/v1_only.txt"));

    // Scanning Revision 1 via history_id recovers the file removed in Revision 2!
    let mut rev1_opts = ScanOptions::new(ScanMode::FastOnly);
    rev1_opts.history_id = Some(format!("vat:{vat1_sec}"));
    let (rev1_entries, _) = scan_conforming(fs.as_ref(), &rev1_opts);
    let v1_only = find_by_path(&rev1_entries, "/v1_only.txt");
    assert_eq!(v1_only.source, EntrySource::DeletedCheckpoint);
    assert_eq!(
        read_all_conforming(fs.as_ref(), v1_only),
        b"only in revision 1"
    );
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&rev1_entries, "/shared.txt")),
        b"shared v1"
    );

    // Invalid history_id returns NotFound.
    let mut bad_opts = ScanOptions::new(ScanMode::FastOnly);
    bad_opts.history_id = Some("vat:999999".into());
    assert!(matches!(
        fs.scan(&bad_opts, &mut |_| {}),
        Err(BibFsError::NotFound(_))
    ));

    // Zeroing Rev 3's VAT sector triggers backward unfinalized recovery to Rev 2!
    let mut damaged = img;
    let s3 = vat3_sec as usize;
    damaged[s3 * SS..(s3 + 1) * SS].fill(0);
    let fs2 = UdfDriver
        .open(Arc::new(MemoryBlockDevice::with_block_size(damaged, 2048)))
        .expect("open recovered rev 2");
    assert_eq!(fs2.info().label.as_deref(), Some("VAT Disc R2"));
    assert_eq!(fs2.info().details["vat_revisions"], 2);
    let (rec_entries, _) = scan_conforming(fs2.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs2.as_ref(), find_by_path(&rec_entries, "/shared.txt")),
        b"shared v2"
    );
    assert_eq!(
        read_all_conforming(fs2.as_ref(), find_by_path(&rec_entries, "/v2_file.txt")),
        b"added in revision 2"
    );
    assert!(!rec_entries.iter().any(|e| e.path == "/v3_file.txt"));
    let h2 = fs2.history_points().expect("history_points");
    assert_eq!(h2.len(), 1);
    assert_eq!(h2[0].id, format!("vat:{vat1_sec}"));
}

#[test]
fn udf_150_vat_history_and_backward_recovery() {
    let (img, vat1_sec, vat2_sec, vat3_sec) = build_vat_image(false, true);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img.clone(), 2048));
    let probe = UdfDriver.probe(dev.as_ref()).expect("probe UDF 1.50 VAT");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    assert_eq!(probe.details["udf_revision"], "1.50");
    assert_eq!(probe.details["vat_revisions"], 3);

    let fs = UdfDriver.open(dev).expect("open");
    let (live, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live, "/shared.txt")),
        b"shared v3"
    );

    let history = fs.history_points().expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].id, format!("vat:{vat1_sec}"));
    assert_eq!(history[1].id, format!("vat:{vat2_sec}"));

    let mut rev1_opts = ScanOptions::new(ScanMode::FastOnly);
    rev1_opts.history_id = Some(format!("vat:{vat1_sec}"));
    let (rev1, _) = scan_conforming(fs.as_ref(), &rev1_opts);
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&rev1, "/v1_only.txt")),
        b"only in revision 1"
    );

    // Corrupt Rev 3 VAT sector -> falls back to Rev 2.
    let mut damaged = img;
    let s3 = vat3_sec as usize;
    damaged[s3 * SS..(s3 + 1) * SS].fill(0xAA);
    let fs2 = UdfDriver
        .open(Arc::new(MemoryBlockDevice::with_block_size(damaged, 2048)))
        .expect("open rev 2");
    let (rec, _) = scan_conforming(fs2.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs2.as_ref(), find_by_path(&rec, "/shared.txt")),
        b"shared v2"
    );
    assert!(!rec.iter().any(|e| e.path == "/v3_file.txt"));
}

#[test]
fn udf_sparable_partition_remaps_defective_packet() {
    let mut u = Udf::new("NSR03");
    // FSD at block 1, Root at block 2.
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("Sparable Set", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 2, 0));
    tag(&mut fsd, 256, 3, 1, 512);
    u.write_block(1, &fsd, true);

    // File spans 3 blocks starting at lbn 31:
    // - block 31 is in packet 0 (unspared)
    // - blocks 32 and 33 are in packet 32 (spared -> remapped to disc sectors 750, 751!)
    let blk31 = pattern(SS, 11);
    let blk32 = pattern(SS, 22);
    let blk33 = pattern(1234, 33);
    u.write_block(31, &blk31, true);
    // Deliberately write garbage at the defective original blocks 32 and 33!
    u.write_block(32, &[0xDE; SS], true);
    u.write_block(33, &[0xAD; SS], true);

    let file_len = (2 * SS + 1234) as u64;
    let fe = file_fe(short_ad(file_len as u32, 0, 31), 0, file_len);
    u.fe(10, &fe, true);

    let mut root = fid_p(None, 0x0A, 2, 0, SS as u32, 2);
    root.extend(fid_p(Some(cs0_8("spared.bin")), 0, 10, 0, SS as u32, 2));
    let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
    rfe.file_type = 4;
    u.fe(2, &rfe, true);

    // Sparing tables: copy 1 at sector 200 (corrupted), copy 2 at sector 201 (valid).
    // Spare area lives at disc sectors 750..782 (packet_len = 32), outside the partition data.
    let spare_map = sparable_part_map(0, 32, SS as u32, &[200, 201]);
    let mut img = u.finish_with(0x0201, &[spare_map], (1, 0));
    // Ensure image is large enough for spare sectors 750..782.
    if img.len() < 816 * SS {
        img.resize(816 * SS, 0);
    }

    // Write valid sparing table at sector 201 (sector 200 stays zeroed/damaged).
    let st = sparing_table_sector(
        201,
        5,
        &[
            (0xFFFF_FFFF, 782), // available sentinel -> skipped
            (0xFFFF_FFF0, 783), // defective sentinel -> skipped
            (32, 750),          // packet base LBN 32 -> disc sector 750
        ],
    );
    img[201 * SS..202 * SS].copy_from_slice(&st);
    // Write real payload into spare disc sectors 750 and 751.
    img[750 * SS..751 * SS].copy_from_slice(&blk32);
    img[751 * SS..751 * SS + blk33.len()].copy_from_slice(&blk33);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img, 2048));
    let probe = UdfDriver.probe(dev.as_ref()).expect("probe sparable");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    assert_eq!(probe.details["partition_maps"][0], "sparable");
    assert_eq!(probe.details["sparing_entries"], 1);

    let fs = UdfDriver.open(dev).expect("open");
    let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    let f = find_by_path(&entries, "/spared.bin");
    let mut expected = Vec::new();
    expected.extend_from_slice(&blk31);
    expected.extend_from_slice(&blk32);
    expected.extend_from_slice(&blk33);
    assert_eq!(read_all_conforming(fs.as_ref(), f), expected);
}

/// Builds a 2-session ISO 9660 image with Session 1 at LBA 0 and Session 2 at `s2_start`.
/// - Session 1: `/OLD.TXT` ("only in session 1"), `/SHARED.TXT` ("shared across sessions" at LBA 40)
/// - Session 2: `/SHARED.TXT` (points back to disc-absolute LBA 40!), `/NEW.TXT` ("added in session 2")
fn build_multisession_iso(s2_start: u32) -> Vec<u8> {
    let total_sectors = (s2_start + 64) as usize;
    let mut iso = Iso::new(total_sectors);

    // Session 1 data.
    let old_data = b"only in session 1";
    let shared_data = b"shared across sessions";
    iso.put(39, old_data);
    iso.put(40, shared_data);

    let s1_root = rec(20, SS as u32, 2, &[0], &[]);
    iso.dir(
        20,
        &[
            s1_root.clone(),
            rec(20, SS as u32, 2, &[1], &[]),
            rec(39, old_data.len() as u32, 0, b"OLD.TXT;1", &[]),
            rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1", &[]),
        ],
    );
    // Session 1 PVD at LBA 16 with volume_space = 64.
    iso.vd(16, 1, false, &s1_root, "SESSION1");
    // Patch volume_space of Session 1 PVD to 64 sectors (Session 1's span).
    iso.img[16 * SS + 80..16 * SS + 88].copy_from_slice(&both32(64));
    iso.terminator(17);

    // Session 2 data + directory + PVD at `s2_start + 16`.
    let new_data = b"added in session 2";
    let new_lba = s2_start + 30;
    let s2_root_lba = s2_start + 20;
    iso.put(new_lba, new_data);

    let s2_root = rec(s2_root_lba, SS as u32, 2, &[0], &[]);
    iso.dir(
        s2_root_lba,
        &[
            s2_root.clone(),
            rec(s2_root_lba, SS as u32, 2, &[1], &[]),
            // Disc-absolute LBA 40 in Session 1!
            rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1", &[]),
            rec(new_lba, new_data.len() as u32, 0, b"NEW.TXT;1", &[]),
        ],
    );
    iso.vd(s2_start + 16, 1, false, &s2_root, "SESSION2");
    iso.terminator(s2_start + 17);

    iso.img
}

fn verify_multisession_iso(dev: Arc<dyn BlockDevice>) {
    let probe = UdfDriver
        .probe(dev.as_ref())
        .expect("probe multisession iso");
    assert_eq!(probe.kind, FilesystemKind::Iso9660);
    assert_eq!(probe.label.as_deref(), Some("SESSION2"));
    assert_eq!(probe.details["session_count"], 2);

    let fs = UdfDriver.open(dev).expect("open multisession iso");
    let history = fs.history_points().expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, HistoryKind::Session);
    assert_eq!(history[0].id, "iso-session:0");
    assert_eq!(history[0].label, "Session 1");
    assert!(history[0].sequence > 0);

    // Live scan reads Session 2: SHARED.TXT (from Session 1 LBA 40!) + NEW.TXT, without OLD.TXT.
    let (live, events) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(events
        .iter()
        .any(|ev| matches!(ev, ScanEvent::HistoryPoints(pts) if pts.len() == 1)));
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live, "/SHARED.TXT")),
        b"shared across sessions"
    );
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live, "/NEW.TXT")),
        b"added in session 2"
    );
    assert!(!live.iter().any(|e| e.path == "/OLD.TXT"));

    // Scanning Session 1 via history_id recovers OLD.TXT!
    let mut s1_opts = ScanOptions::new(ScanMode::FastOnly);
    s1_opts.history_id = Some("iso-session:0".into());
    let (s1, _) = scan_conforming(fs.as_ref(), &s1_opts);
    let old = find_by_path(&s1, "/OLD.TXT");
    assert_eq!(old.source, EntrySource::DeletedCheckpoint);
    assert_eq!(read_all_conforming(fs.as_ref(), old), b"only in session 1");
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&s1, "/SHARED.TXT")),
        b"shared across sessions"
    );
}

#[test]
fn multisession_iso_plain_iso_image() {
    // Session 2 immediately follows Session 1 at LBA 64 (no CUE sheet).
    let img = build_multisession_iso(64);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img, 2048));
    verify_multisession_iso(dev);
}

#[test]
fn multisession_iso_bin_cue_optical_device() {
    // 2-session `.bin`/`.cue` with raw Mode 1/2352 sectors and a 150-sector PREGAP between sessions.
    let s1_sectors = 64usize;
    let pregap = 150u32;
    let s2_start = s1_sectors as u32 + pregap;
    let full = build_multisession_iso(s2_start);

    // Session 1 occupies logical sectors 0..64; Session 2 occupies s2_start..s2_start+64.
    let mut bin = to_mode1_bin(&full[0..s1_sectors * SS]);
    bin.extend_from_slice(&to_mode1_bin(
        &full[s2_start as usize * SS..(s2_start as usize + 64) * SS],
    ));

    let cue_text = format!(
        "FILE \"multisession.bin\" BINARY\n\
         REM SESSION 1\n\
         TRACK 01 MODE1/2352\n\
         INDEX 01 00:00:00\n\
         REM SESSION 2\n\
         TRACK 02 MODE1/2352\n\
         PREGAP 00:02:00\n\
         INDEX 01 00:00:{s1_sectors:02}\n"
    );
    let parsed = parse_cue(&cue_text).expect("parse cue");
    let layout = parsed.build_layout(&[bin.len() as u64]).expect("layout");
    assert_eq!(
        layout.data_session_start_lbas(),
        vec![0, u64::from(s2_start)]
    );

    let dev: Arc<dyn BlockDevice> = Arc::new(
        OpticalBlockDevice::from_devices(layout, vec![Arc::new(MemoryBlockDevice::new(bin))])
            .expect("optical device"),
    );
    verify_multisession_iso(dev);
}

#[test]
fn udf_iso9660_bridge_disc_and_anchor_loss_fallback() {
    // Start with a valid UDF 2.01 image (uses sectors 16..18 for BEA01/NSR03/TEA01, 32..64 for VDS,
    // 256 & 815 for AVDPs, 288..800 for partition).
    // Place an ISO 9660 PVD at sector 16 (before VRS shifted to sectors 18..20 — valid UDF bridge!).
    let mut u = Udf::new("NSR03");
    // Rewrite sectors 16..21 as ISO PVD (16), ISO Terminator (17), BEA01 (18), NSR03 (19), TEA01 (20).
    let iso_only = b"only visible in ISO 9660 bridge";
    let iso_common = b"common file content";
    let udf_only = b"only visible in UDF tree";

    // Put ISO file data and ISO root dir in sectors 100..110 (well outside VDS 32..64 and AVDP 256).
    u.sector_mut(105)[..iso_only.len()].copy_from_slice(iso_only);
    u.sector_mut(106)[..iso_common.len()].copy_from_slice(iso_common);
    let iso_root = rec(100, SS as u32, 2, &[0], &[]);
    let mut iso_dir = Vec::new();
    iso_dir.extend_from_slice(&iso_root);
    iso_dir.extend_from_slice(&rec(100, SS as u32, 2, &[1], &[]));
    iso_dir.extend_from_slice(&rec(105, iso_only.len() as u32, 0, b"ISO_ONLY.TXT;1", &[]));
    iso_dir.extend_from_slice(&rec(106, iso_common.len() as u32, 0, b"COMMON.TXT;1", &[]));
    u.sector_mut(100)[..iso_dir.len()].copy_from_slice(&iso_dir);

    // UDF FSD + root + files.
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("Bridge UDF", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 2, 0));
    tag(&mut fsd, 256, 3, 1, 512);
    u.write_block(1, &fsd, true);

    u.fe(
        4,
        &file_fe(udf_only.to_vec(), 3, udf_only.len() as u64),
        true,
    );
    u.fe(
        5,
        &file_fe(iso_common.to_vec(), 3, iso_common.len() as u64),
        true,
    );
    let mut root = fid_p(None, 0x0A, 2, 0, SS as u32, 2);
    root.extend(fid_p(Some(cs0_8("udf_only.txt")), 0, 4, 0, SS as u32, 2));
    root.extend(fid_p(Some(cs0_8("common.txt")), 0, 5, 0, SS as u32, 2));
    let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
    rfe.file_type = 4;
    u.fe(2, &rfe, true);

    let mut img = u.finish(0x0201);

    // Write ISO 9660 PVD at sector 16, terminator at 17, and UDF VRS at 18..20.
    let mut pvd = vec![0u8; SS];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[40..50].copy_from_slice(b"BRIDGE_ISO");
    pvd[80..88].copy_from_slice(&both32((img.len() / SS) as u32));
    pvd[128..130].copy_from_slice(&2048u16.to_le_bytes());
    pvd[130..132].copy_from_slice(&2048u16.to_be_bytes());
    pvd[156..156 + iso_root.len()].copy_from_slice(&iso_root);
    img[16 * SS..17 * SS].copy_from_slice(&pvd);

    let mut term = vec![0u8; SS];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;
    img[17 * SS..18 * SS].copy_from_slice(&term);

    for (i, id) in ["BEA01", "NSR03", "TEA01"].iter().enumerate() {
        let s = 18 + i;
        img[s * SS..(s + 1) * SS].fill(0);
        img[s * SS + 1..s * SS + 6].copy_from_slice(id.as_bytes());
        img[s * SS + 6] = 1;
    }

    // 1. Intact bridge disc: UDF is default, ISO 9660 bridge is an AlternateTree history point.
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img.clone(), 2048));
    let probe = UdfDriver.probe(dev.as_ref()).expect("probe bridge");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    assert_eq!(probe.details["iso9660_bridge"], true);

    let fs = UdfDriver.open(dev).expect("open bridge");
    let history = fs.history_points().expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, HistoryKind::AlternateTree);
    assert_eq!(history[0].id, "iso-bridge:0");
    assert_eq!(history[0].label, "ISO 9660 (bridge)");

    let (udf_entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&udf_entries, "/udf_only.txt")),
        udf_only
    );
    assert!(!udf_entries.iter().any(|e| e.path == "/ISO_ONLY.TXT"));

    // Scan ISO 9660 bridge alternate tree!
    let mut bridge_opts = ScanOptions::new(ScanMode::FastOnly);
    bridge_opts.history_id = Some("iso-bridge:0".into());
    let (iso_entries, _) = scan_conforming(fs.as_ref(), &bridge_opts);
    let iso_file = find_by_path(&iso_entries, "/ISO_ONLY.TXT");
    assert!(!iso_file.deleted);
    assert_eq!(iso_file.source, EntrySource::Live);
    assert_eq!(read_all_conforming(fs.as_ref(), iso_file), iso_only);
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&iso_entries, "/COMMON.TXT")),
        iso_common
    );

    // 2. Corrupt UDF anchors (sector 256 and last sector) -> graceful fallback to ISO 9660!
    let mut damaged = img;
    let last_sec = damaged.len() / SS - 1;
    damaged[256 * SS..257 * SS].fill(0);
    damaged[last_sec * SS..(last_sec + 1) * SS].fill(0);

    let dev2: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(damaged, 2048));
    let probe2 = UdfDriver.probe(dev2.as_ref()).expect("fallback probe");
    assert_eq!(probe2.kind, FilesystemKind::Iso9660);
    assert_eq!(probe2.label.as_deref(), Some("BRIDGE_ISO"));

    let fs2 = UdfDriver.open(dev2).expect("fallback open");
    let (fb_entries, _) = scan_conforming(fs2.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs2.as_ref(), find_by_path(&fb_entries, "/ISO_ONLY.TXT")),
        iso_only
    );
}

#[test]
fn multisession_udf_discovers_and_scans_earlier_session() {
    // Build two independent UDF sessions placed at LBA 0 and LBA 900 via an OpticalBlockDevice.
    let build_one_udf_session = |base_lba: u32, filename: &str, content: &[u8]| -> Vec<u8> {
        let mut u = Udf::new("NSR03");
        let mut fsd = vec![0u8; SS];
        fsd[16..28].copy_from_slice(&ts());
        fsd[304..336].copy_from_slice(&dstring("Session Set", 32));
        fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 2, 0));
        tag(&mut fsd, 256, 3, 1, 512);
        u.write_block(1, &fsd, true);

        u.fe(4, &file_fe(content.to_vec(), 3, content.len() as u64), true);
        let mut root = fid_p(None, 0x0A, 2, 0, SS as u32, 2);
        root.extend(fid_p(Some(cs0_8(filename)), 0, 4, 0, SS as u32, 2));
        let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
        rfe.file_type = 4;
        u.fe(2, &rfe, true);

        let mut img = u.finish(0x0201);
        if base_lba > 0 {
            // Relocate AVDP at sector 256, PD partition start, and VDS locations by `base_lba`.
            let vds_main = base_lba + 32;
            let vds_res = base_lba + 48;
            for (rel_base, abs_base) in [(32usize, vds_main), (48usize, vds_res)] {
                // Re-tag PVD
                tag(
                    &mut img[rel_base * SS..(rel_base + 1) * SS],
                    1,
                    3,
                    abs_base,
                    512,
                );
                // Update PD partition start & re-tag
                let pd = &mut img[(rel_base + 1) * SS..(rel_base + 2) * SS];
                pd[188..192].copy_from_slice(&(PART_START + base_lba).to_le_bytes());
                tag(pd, 5, 3, abs_base + 1, 512);
                // Re-tag LVD
                let lvd = &mut img[(rel_base + 2) * SS..(rel_base + 3) * SS];
                let table_len =
                    u32::from_le_bytes([lvd[264], lvd[265], lvd[266], lvd[267]]) as usize;
                tag(lvd, 6, 3, abs_base + 2, 440 + table_len);
                // Re-tag TD
                tag(
                    &mut img[(rel_base + 3) * SS..(rel_base + 4) * SS],
                    8,
                    3,
                    abs_base + 3,
                    512,
                );
            }
            for (rel_loc, abs_loc) in [
                (256usize, base_lba + 256),
                (img.len() / SS - 1, base_lba + (img.len() / SS - 1) as u32),
            ] {
                let a = &mut img[rel_loc * SS..(rel_loc + 1) * SS];
                a[20..24].copy_from_slice(&vds_main.to_le_bytes());
                a[28..32].copy_from_slice(&vds_res.to_le_bytes());
                tag(a, 2, 3, abs_loc, 512);
            }
        }
        let _ = PART_LEN;
        img
    };

    let s1 = build_one_udf_session(0, "session1.txt", b"from UDF session 1");
    let s1_sectors = (s1.len() / SS) as u32;
    let s2 = build_one_udf_session(s1_sectors, "session2.txt", b"from UDF session 2");

    let mut combined = s1;
    combined.extend_from_slice(&s2);

    // Build a 2-session CUE sheet with 2048-byte Mode 1 tracks.
    let s1_mm = s1_sectors / (75 * 60);
    let s1_ss = (s1_sectors / 75) % 60;
    let s1_ff = s1_sectors % 75;
    let cue = format!(
        "FILE \"udf_multi.iso\" BINARY\n\
         REM SESSION 1\n\
         TRACK 01 MODE1/2048\n\
         INDEX 01 00:00:00\n\
         REM SESSION 2\n\
         TRACK 02 MODE1/2048\n\
         INDEX 01 {s1_mm:02}:{s1_ss:02}:{s1_ff:02}\n"
    );
    let parsed = parse_cue(&cue).expect("parse cue");
    let layout = parsed
        .build_layout(&[combined.len() as u64])
        .expect("layout");
    let dev: Arc<dyn BlockDevice> = Arc::new(
        OpticalBlockDevice::from_devices(
            layout,
            vec![Arc::new(MemoryBlockDevice::with_block_size(combined, 2048))],
        )
        .expect("optical"),
    );

    let probe = UdfDriver.probe(dev.as_ref()).expect("probe");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    assert_eq!(probe.details["session_count"], 2);

    let fs = UdfDriver.open(dev).expect("open");
    let (live, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&live, "/session2.txt")),
        b"from UDF session 2"
    );

    let history = fs.history_points().expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, HistoryKind::Session);
    assert_eq!(history[0].id, "udf-session:0");
    assert_eq!(history[0].label, "UDF Session 1");

    let mut h_opts = ScanOptions::new(ScanMode::FastOnly);
    h_opts.history_id = Some("udf-session:0".into());
    let (s1_entries, _) = scan_conforming(fs.as_ref(), &h_opts);
    assert_eq!(
        read_all_conforming(fs.as_ref(), find_by_path(&s1_entries, "/session1.txt")),
        b"from UDF session 1"
    );
}

#[test]
fn audio_cd_da_driver_recovers_valid_wav_tracks() {
    // 2 audio tracks: Track 1 (10 sectors, titled) + Track 2 (8 sectors, untitled).
    let t1_pcm = pattern(10 * 2352, 0x31);
    let t2_pcm = pattern(8 * 2352, 0x77);
    let mut bin = Vec::new();
    bin.extend_from_slice(&t1_pcm);
    bin.extend_from_slice(&t2_pcm);

    let cue_text = "\
        TITLE \"My Album\"\n\
        PERFORMER \"Test Artist\"\n\
        FILE \"album.bin\" BINARY\n\
          TRACK 01 AUDIO\n\
            TITLE \"First Song\"\n\
            PERFORMER \"Test Artist\"\n\
            INDEX 01 00:00:00\n\
          TRACK 02 AUDIO\n\
            INDEX 01 00:00:10\n";
    let parsed = parse_cue(cue_text).expect("parse cue");
    let layout = parsed.build_layout(&[bin.len() as u64]).expect("layout");
    let dev: Arc<dyn BlockDevice> = Arc::new(
        OpticalBlockDevice::from_devices(layout, vec![Arc::new(MemoryBlockDevice::new(bin))])
            .expect("optical"),
    );

    // Pure Audio CD is NOT claimed by UdfDriver, and IS claimed by AudioCdDriver.
    assert!(UdfDriver.probe(dev.as_ref()).is_none());
    assert!(conformance::probe_garbage(&AudioCdDriver)
        .iter()
        .all(|m| !m));

    let probe = AudioCdDriver.probe(dev.as_ref()).expect("probe audio cd");
    assert_eq!(probe.kind, FilesystemKind::AudioCd);
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    assert_eq!(probe.block_size, 2352);
    assert_eq!(probe.label.as_deref(), Some("My Album"));
    assert_eq!(probe.details["track_count"], 2);
    assert_eq!(probe.details["total_duration_ms"], (18 * 1000) / 75);

    let fs = AudioCdDriver.open(dev).expect("open audio cd");
    let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert_eq!(entries.len(), 2);

    let tr1 = find_by_path(&entries, "/01 - First Song.wav");
    assert_eq!(tr1.kind, EntryKind::File);
    assert_eq!(tr1.size, 44 + t1_pcm.len() as u64);
    assert_eq!(tr1.fs_meta["cdda_track"], true);
    assert_eq!(tr1.fs_meta["track_number"], 1);
    assert_eq!(tr1.fs_meta["title"], "First Song");

    let wav1 = read_all_conforming(fs.as_ref(), tr1);
    assert_eq!(&wav1[0..4], b"RIFF");
    assert_eq!(
        u32::from_le_bytes([wav1[4], wav1[5], wav1[6], wav1[7]]),
        36 + t1_pcm.len() as u32
    );
    assert_eq!(&wav1[8..16], b"WAVEfmt ");
    assert_eq!(u16::from_le_bytes([wav1[20], wav1[21]]), 1); // PCM
    assert_eq!(u16::from_le_bytes([wav1[22], wav1[23]]), 2); // Stereo
    assert_eq!(
        u32::from_le_bytes([wav1[24], wav1[25], wav1[26], wav1[27]]),
        44_100
    );
    assert_eq!(u16::from_le_bytes([wav1[34], wav1[35]]), 16); // 16-bit
    assert_eq!(&wav1[36..40], b"data");
    assert_eq!(
        u32::from_le_bytes([wav1[40], wav1[41], wav1[42], wav1[43]]),
        t1_pcm.len() as u32
    );
    assert_eq!(&wav1[44..], t1_pcm.as_slice());

    // Also test unaligned read straddling the 44-byte header and 2352-byte sector boundary!
    let mut slice_buf = vec![0u8; 3000];
    let n = fs
        .read_entry_at(tr1, 30, &mut slice_buf)
        .expect("partial read");
    assert_eq!(n, 3000);
    assert_eq!(slice_buf.as_slice(), &wav1[30..3030]);

    let tr2 = find_by_path(&entries, "/Track 02.wav");
    let wav2 = read_all_conforming(fs.as_ref(), tr2);
    assert_eq!(&wav2[0..4], b"RIFF");
    assert_eq!(&wav2[44..], t2_pcm.as_slice());
}

#[test]
fn mixed_mode_cd_recovers_iso_data_and_audio_tracks() {
    // Track 1: 40 sectors of ISO 9660 (Mode 1/2352) with `/README.TXT`.
    let mut iso = Iso::new(40);
    let readme = b"Hello from mixed-mode data track!\n";
    iso.put(30, readme);
    let root = rec(20, SS as u32, 2, &[0], &[]);
    iso.dir(
        20,
        &[
            root.clone(),
            rec(20, SS as u32, 2, &[1], &[]),
            rec(30, readme.len() as u32, 0, b"README.TXT;1", &[]),
        ],
    );
    iso.vd(16, 1, false, &root, "MIXEDCD");
    iso.terminator(17);

    let data_bin = to_mode1_bin(&iso.img);
    let audio_pcm = pattern(6 * 2352, 0x55);
    let mut bin = data_bin;
    bin.extend_from_slice(&audio_pcm);

    let cue_text = "\
        TITLE \"Game + Soundtrack\"\n\
        FILE \"mixed.bin\" BINARY\n\
          TRACK 01 MODE1/2352\n\
            INDEX 01 00:00:00\n\
          TRACK 02 AUDIO\n\
            TITLE \"Bonus Track\"\n\
            INDEX 01 00:00:40\n";
    let parsed = parse_cue(cue_text).expect("parse cue");
    let layout = parsed.build_layout(&[bin.len() as u64]).expect("layout");
    let dev: Arc<dyn BlockDevice> = Arc::new(
        OpticalBlockDevice::from_devices(layout, vec![Arc::new(MemoryBlockDevice::new(bin))])
            .expect("optical"),
    );

    // Mixed-mode disc is claimed by UdfDriver, NOT AudioCdDriver.
    assert!(AudioCdDriver.probe(dev.as_ref()).is_none());
    let probe = UdfDriver.probe(dev.as_ref()).expect("probe mixed");
    assert_eq!(probe.kind, FilesystemKind::Iso9660);
    assert_eq!(probe.details["audio_tracks"], 1);

    let fs = UdfDriver.open(dev).expect("open mixed");
    let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));

    let data_file = find_by_path(&entries, "/README.TXT");
    assert_eq!(read_all_conforming(fs.as_ref(), data_file), readme);

    let audio_dir = find_by_path(&entries, "/Audio Tracks");
    assert_eq!(audio_dir.kind, EntryKind::Directory);

    let audio_file = find_by_path(&entries, "/Audio Tracks/02 - Bonus Track.wav");
    assert_eq!(audio_file.parent_id, Some(audio_dir.id));
    let wav = read_all_conforming(fs.as_ref(), audio_file);
    assert_eq!(&wav[0..4], b"RIFF");
    assert_eq!(&wav[8..12], b"WAVE");
    assert_eq!(&wav[44..], audio_pcm.as_slice());
}

#[test]
fn udf_vat_deep_metadata_does_not_duplicate_live_files() {
    // Regression test for High #4: FeSweep must track claimed physical sectors so live
    // files on UDF 1.50 & 2.01 VAT discs are NOT re-emitted as duplicate DeletedOrphan entries.
    for udf_201 in [false, true] {
        let (img, _, _, _) = build_vat_image(udf_201, true);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img, 2048));
        let fs = UdfDriver.open(dev).expect("open VAT disc");

        let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));

        let live_paths = ["/shared.txt", "/v2_file.txt", "/v3_file.txt"];
        let mut live_phys_extents: Vec<Option<u64>> = Vec::new();
        for p in live_paths {
            let e = find_by_path(&entries, p);
            assert_eq!(e.source, EntrySource::Live, "udf_201={udf_201} path={p}");
            assert!(!e.deleted, "udf_201={udf_201} path={p}");
            live_phys_extents.extend(e.extents.iter().map(|r| r.phys_offset));
        }

        // Physical ICB blocks of live Rev 3 entries: shared.txt=40, v2_file.txt=32, v3_file.txt=42, root=44.
        let live_phys_icbs = [32u64, 40, 42, 44];
        let orphans: Vec<&FsEntry> = entries
            .iter()
            .filter(|e| e.source == EntrySource::DeletedOrphan)
            .collect();
        for o in &orphans {
            let icb = o.fs_meta.get("icb_block").and_then(|v| v.as_u64());
            let part = o.fs_meta.get("partition_ref").and_then(|v| v.as_u64());
            if part == Some(0) {
                assert!(
                    !icb.is_some_and(|b| live_phys_icbs.contains(&b)),
                    "udf_201={udf_201}: live physical ICB {icb:?} duplicated as DeletedOrphan: {o:#?}"
                );
            }
            for ext in &o.extents {
                assert!(
                    !live_phys_extents.contains(&ext.phys_offset),
                    "udf_201={udf_201}: live file extent {:?} duplicated as DeletedOrphan: {o:#?}",
                    ext.phys_offset
                );
            }
        }
    }
}

#[test]
fn enhanced_cd_extra_discovers_udf_session_2_and_vrs() {
    // Regression test for High #9 and multi-session VRS:
    // Session 1 = Audio Track 01 (CD-DA, LBA 0..50), Session 2 = single UDF Data Track 02
    // starting at LBA 200 (after 150-sector PREGAP).
    let audio_sectors = 50usize;
    let pregap = 150u32;
    let s2_start = audio_sectors as u32 + pregap; // LBA 200

    let mut u = Udf::new("NSR03");
    let payload = b"Hello from CD-Extra UDF Session 2!\n";
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("CDExtra Set", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 2, 0));
    tag(&mut fsd, 256, 3, 1, 512);
    u.write_block(1, &fsd, true);

    u.fe(4, &file_fe(payload.to_vec(), 3, payload.len() as u64), true);
    let mut root = fid_p(None, 0x0A, 2, 0, SS as u32, 2);
    root.extend(fid_p(Some(cs0_8("cd_extra.txt")), 0, 4, 0, SS as u32, 2));
    let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
    rfe.file_type = 4;
    u.fe(2, &rfe, true);

    let mut s2_img = u.finish(0x0201);
    let vds_main = s2_start + 32;
    let vds_res = s2_start + 48;
    for (rel_base, abs_base) in [(32usize, vds_main), (48usize, vds_res)] {
        tag(
            &mut s2_img[rel_base * SS..(rel_base + 1) * SS],
            1,
            3,
            abs_base,
            512,
        );
        let pd = &mut s2_img[(rel_base + 1) * SS..(rel_base + 2) * SS];
        pd[188..192].copy_from_slice(&(PART_START + s2_start).to_le_bytes());
        tag(pd, 5, 3, abs_base + 1, 512);
        let lvd = &mut s2_img[(rel_base + 2) * SS..(rel_base + 3) * SS];
        let table_len = u32::from_le_bytes([lvd[264], lvd[265], lvd[266], lvd[267]]) as usize;
        tag(lvd, 6, 3, abs_base + 2, 440 + table_len);
        tag(
            &mut s2_img[(rel_base + 3) * SS..(rel_base + 4) * SS],
            8,
            3,
            abs_base + 3,
            512,
        );
    }
    for (rel_loc, abs_loc) in [
        (256usize, s2_start + 256),
        (
            s2_img.len() / SS - 1,
            s2_start + (s2_img.len() / SS - 1) as u32,
        ),
    ] {
        let a = &mut s2_img[rel_loc * SS..(rel_loc + 1) * SS];
        a[20..24].copy_from_slice(&vds_main.to_le_bytes());
        a[28..32].copy_from_slice(&vds_res.to_le_bytes());
        tag(a, 2, 3, abs_loc, 512);
    }

    let audio_pcm = pattern(audio_sectors * 2352, 0x42);
    let cue = "\
        TITLE \"Enhanced CD\"\n\
        FILE \"audio.bin\" BINARY\n\
          REM SESSION 1\n\
          TRACK 01 AUDIO\n\
            TITLE \"Intro\"\n\
            INDEX 01 00:00:00\n\
        FILE \"data.iso\" BINARY\n\
          REM SESSION 2\n\
          TRACK 02 MODE1/2048\n\
            PREGAP 00:02:00\n\
            INDEX 01 00:00:00\n";
    let parsed = parse_cue(cue).expect("parse cue");
    let layout = parsed
        .build_layout(&[audio_pcm.len() as u64, s2_img.len() as u64])
        .expect("layout");
    assert_eq!(layout.data_session_start_lbas(), vec![u64::from(s2_start)]);

    let dev: Arc<dyn BlockDevice> = Arc::new(
        OpticalBlockDevice::from_devices(
            layout,
            vec![
                Arc::new(MemoryBlockDevice::new(audio_pcm.clone())),
                Arc::new(MemoryBlockDevice::with_block_size(s2_img, 2048)),
            ],
        )
        .expect("optical device"),
    );

    let probe = UdfDriver
        .probe(dev.as_ref())
        .expect("probe CD-Extra UDF Session 2");
    assert_eq!(probe.kind, FilesystemKind::Udf);
    // VRS was located at session_start_lba + 16, yielding Definite confidence.
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    assert_eq!(probe.details["audio_tracks"], 1);
    assert!(probe.details["recognition_sequence"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "NSR03")));

    let fs = UdfDriver.open(dev).expect("open CD-Extra");
    let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    let f = find_by_path(&entries, "/cd_extra.txt");
    assert_eq!(read_all_conforming(fs.as_ref(), f), payload);

    let audio = find_by_path(&entries, "/Audio Tracks/01 - Intro.wav");
    let wav = read_all_conforming(fs.as_ref(), audio);
    assert_eq!(&wav[44..], audio_pcm.as_slice());
}

#[test]
fn udf_sparing_table_intact_copy_beats_corrupt_equal_seq_and_spared_sbd() {
    // Regression test for Medium #12:
    // - Sparing Table copy 0 (sector 200) has valid CRC and seq = 1.
    // - Sparing Table copy 1 (sector 201) has equal seq = 1 but corrupted body (crc_ok = false).
    // Copy 0 MUST win. Also verify Space Bitmap Descriptor inside a spared packet is read via
    // sector_of() from its remapped spare sector.
    let mut u = Udf::new("NSR03");
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[304..336].copy_from_slice(&dstring("Sparable CRC", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, 2, 0));
    tag(&mut fsd, 256, 3, 1, 512);
    u.write_block(1, &fsd, true);

    let payload = pattern(SS, 0x99);
    u.write_block(32, &[0xBA; SS], true); // defective original block 32
    let fe = file_fe(
        short_ad(payload.len() as u32, 0, 32),
        0,
        payload.len() as u64,
    );
    u.fe(10, &fe, true);

    let mut root = fid_p(None, 0x0A, 2, 0, SS as u32, 2);
    root.extend(fid_p(Some(cs0_8("good.bin")), 0, 10, 0, SS as u32, 2));
    let mut rfe = file_fe(root.clone(), 3, root.len() as u64);
    rfe.file_type = 4;
    u.fe(2, &rfe, true);

    let spare_map = sparable_part_map(0, 32, SS as u32, &[200, 201]);
    let mut img = u.finish_with(0x0201, &[spare_map], (1, 0));
    if img.len() < 860 * SS {
        img.resize(860 * SS, 0);
    }

    // Move packet 0 (blocks 0..32, including SBD at block 0, FSD at 1, Root at 2, FE at 10)
    // to spare disc sectors 782..814 and wipe the original packet 0 sectors!
    let p0_orig = (PART_START as usize) * SS..(PART_START as usize + 32) * SS;
    let p0_copy = img[p0_orig.clone()].to_vec();
    img[782 * SS..(782 + 32) * SS].copy_from_slice(&p0_copy);
    img[p0_orig].fill(0xEE);

    // Copy 0 at sector 200: seq = 1, valid CRC, maps packet 0 -> 782 and packet 32 -> 750.
    let st_good = sparing_table_sector(200, 1, &[(0, 782), (32, 750)]);
    img[200 * SS..201 * SS].copy_from_slice(&st_good);

    // Copy 1 at sector 201: equal seq = 1, maps packet 32 -> bogus sector 820, then corrupt body
    // byte after tag() so tag checksum & location still pass while body CRC fails!
    let mut st_corrupt = sparing_table_sector(201, 1, &[(0, 782), (32, 820)]);
    st_corrupt[60] ^= 0x01; // flips a body byte -> crc_ok == false, tag header unchanged!
    img[201 * SS..202 * SS].copy_from_slice(&st_corrupt);

    // Real file payload in spare sector 750.
    img[750 * SS..751 * SS].copy_from_slice(&payload);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img, 2048));
    let fs = UdfDriver.open(dev).expect("open sparable");
    assert!(
        fs.allocation_bitmap().expect("allocation_bitmap").is_some(),
        "SBD inside spared packet 0 must be read via sector_of()"
    );
    let (entries, _) = scan_conforming(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    let f = find_by_path(&entries, "/good.bin");
    assert_eq!(read_all_conforming(fs.as_ref(), f), payload);
}

#[test]
fn udf_history_scan_reports_extent_damage_and_wav_header_boundary() {
    // Verify scan_udf_history reports Partial/Unknown health when allocation descriptors are
    // damaged in a historical VAT revision.
    let (mut img, vat1_sec, _, _) = build_vat_image(true, true);

    // Replace v1_only.txt's FE at physical block 20 with a file pointing to an out-of-range
    // allocation descriptor so `extents()` reports `damaged > 0`.
    let bad_ads = long_ad(SS as u32, 0, 9999, 0);
    let mut bad_fe = vec![0u8; SS];
    bad_fe[20..22].copy_from_slice(&4u16.to_le_bytes());
    bad_fe[24..26].copy_from_slice(&1u16.to_le_bytes());
    bad_fe[27] = 5; // FILE
    bad_fe[34..36].copy_from_slice(&1u16.to_le_bytes()); // long AD
    bad_fe[56..64].copy_from_slice(&(SS as u64).to_le_bytes());
    bad_fe[172..176].copy_from_slice(&(bad_ads.len() as u32).to_le_bytes());
    bad_fe[176..176 + bad_ads.len()].copy_from_slice(&bad_ads);
    tag(&mut bad_fe, 261, 3, 2, 176 + bad_ads.len());
    let fe_off = (PART_START as usize + 20) * SS;
    img[fe_off..fe_off + SS].copy_from_slice(&bad_fe);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::with_block_size(img, 2048));
    let fs = UdfDriver.open(dev).expect("open");
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.history_id = Some(format!("vat:{vat1_sec}"));
    let (entries, _) = scan_conforming(fs.as_ref(), &opts);
    let damaged_entry = find_by_path(&entries, "/v1_only.txt");
    assert_eq!(
        damaged_entry.health,
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );

    // Verify wav_header u32 boundary clamping keeps riff_size == data_size + 36.
    for pcm in [u64::from(u32::MAX - 35), u64::from(u32::MAX), u64::MAX] {
        let h = fs_udf::cdda::wav_header(pcm);
        let riff_size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        let data_size = u32::from_le_bytes([h[40], h[41], h[42], h[43]]);
        assert_eq!(data_size, u32::MAX - 36);
        assert_eq!(riff_size, data_size + 36);
    }
}
