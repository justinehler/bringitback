//! Streaming orphaned-metadata recovery through the driver: mid-sweep emission,
//! upgrades of placeholders as later chunks arrive, the multi-volume fallback pool, and
//! chunking invariance of the fused sweep.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex as StdMutex};

use bib_fs::{EntryKind, FilesystemDriver, FsEntry, ScanEvent, ScanMode, ScanOptions, ORPHAN_DIR};
use common::*;
use fs_apfs::driver::{entry_id, ORPHAN_FALLBACK_SLOT};
use fs_apfs::types::{ino, obj_type};
use fs_apfs::{ApfsDriver, BlockDevice, MemoryBlockDevice};
use serde_json::json;

#[test]
fn fused_sweep_emits_orphans_and_recovered_superblock_mid_sweep() {
    let mut mc = MiniContainer::new(256, &["LiveVol"]);

    // Place 8 orphaned FSTREE leaves in blocks 40..48 (chunk 0) so the early flush
    // threshold (>= 8 leaves) triggers immediately after chunk 0.
    let dir_ino = 50u64;
    let file_ino = 51u64;
    let data_block = 48u64;
    let payload = b"recovered mid-sweep payload!";
    mc.write_block(data_block, payload);
    let leaf0 = encode_var_leaf(
        9000,
        5,
        obj_type::FSTREE,
        false,
        obj_type::OBJ_VIRTUAL,
        &[
            inode_rec(dir_ino, ino::ROOT_DIR_INO_NUM, "Docs", true, None),
            inode_rec(
                file_ino,
                dir_ino,
                "report.txt",
                false,
                Some(payload.len() as u64),
            ),
            file_extent_rec(file_ino, 0, data_block, BS as u64),
        ],
    );
    mc.write_block(40, &leaf0);
    for i in 1..8u64 {
        let filler_ino = 60 + i;
        let leaf = encode_var_leaf(
            9000 + i,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[inode_rec(
                filler_ino,
                dir_ino,
                &format!("extra_{i}.txt"),
                false,
                Some(0),
            )],
        );
        mc.write_block(40 + i, &leaf);
    }

    // Place a lost volume's superblock + OMAP + FSTREE in blocks 100..104 (chunk 1).
    let lost_data_block = 105u64;
    let lost_payload = b"lost volume secret";
    mc.write_block(lost_data_block, lost_payload);
    let lost_root_oid = 777u64;
    let lost_root_paddr = 100u64;
    let lost_root = encode_var_leaf(
        lost_root_oid,
        4,
        obj_type::FSTREE,
        true,
        obj_type::OBJ_VIRTUAL,
        &[
            inode_rec(
                ino::ROOT_DIR_INO_NUM,
                ino::ROOT_DIR_PARENT,
                "root",
                true,
                None,
            ),
            inode_rec(
                80,
                ino::ROOT_DIR_INO_NUM,
                "secret.txt",
                false,
                Some(lost_payload.len() as u64),
            ),
            file_extent_rec(80, 0, lost_data_block, BS as u64),
        ],
    );
    mc.write_block(lost_root_paddr, &lost_root);
    let lost_omap_leaf_paddr = 101u64;
    mc.write_block(
        lost_omap_leaf_paddr,
        &encode_omap_leaf(
            lost_omap_leaf_paddr,
            4,
            &[(lost_root_oid, 4, lost_root_paddr)],
        ),
    );
    let lost_omap_paddr = 102u64;
    mc.write_block(
        lost_omap_paddr,
        &encode_omap_phys(lost_omap_paddr, 4, lost_omap_leaf_paddr),
    );
    let lost_sb_paddr = 103u64;
    mc.write_block(
        lost_sb_paddr,
        &encode_vol_sb(
            555,
            4,
            0,
            lost_omap_paddr,
            lost_root_oid,
            [0x99u8; 16],
            "LostVol",
        ),
    );

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
    let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

    let seen = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
    let seen_after = Arc::clone(&seen);
    let snapshots = Arc::new(StdMutex::new(Vec::<(usize, Vec<String>)>::new()));
    let snapshots_after = Arc::clone(&snapshots);

    let mut sweep = StepSweep {
        dev: Arc::clone(&dev),
        chunks: vec![
            (0, 64 * BS),               // chunk 0: live + 8 orphaned leaves
            (64 * BS as u64, 64 * BS),  // chunk 1: lost volume APSB
            (128 * BS as u64, 64 * BS), // chunk 2: empty tail
            (192 * BS as u64, 64 * BS), // chunk 3: empty tail
        ],
        after_chunk: Box::new(move |chunk_idx| {
            let paths: Vec<String> = seen_after
                .lock()
                .unwrap()
                .iter()
                .map(|e| e.path.clone())
                .collect();
            snapshots_after.lock().unwrap().push((chunk_idx, paths));
        }),
    };

    let seen_emit = Arc::clone(&seen);
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                seen_emit.lock().unwrap().extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();

    let snaps = snapshots.lock().unwrap();
    // After chunk 0 (mid-sweep, before chunks 1..3), orphaned Docs/report.txt is ALREADY emitted!
    let chunk0_paths = &snaps[0].1;
    assert!(
        chunk0_paths.iter().any(|p| p == "/LiveVol/Docs"),
        "orphaned folder should fire after chunk 0, got {chunk0_paths:?}"
    );
    assert!(
        chunk0_paths.iter().any(|p| p == "/LiveVol/Docs/report.txt"),
        "orphaned file should fire after chunk 0, got {chunk0_paths:?}"
    );
    assert!(
        !chunk0_paths.iter().any(|p| p.starts_with("/LostVol")),
        "LostVol is in chunk 1, not chunk 0"
    );

    // After chunk 1 (mid-sweep, before chunks 2..3), LostVol superblock is ALREADY opened & emitted!
    let chunk1_paths = &snaps[1].1;
    assert!(
        chunk1_paths.iter().any(|p| p == "/LostVol/secret.txt"),
        "recovered superblock tree should fire immediately after chunk 1, got {chunk1_paths:?}"
    );

    // Empty tail chunks 2..3 and final flush must NOT re-emit unchanged entries.
    let all = seen.lock().unwrap();
    let report_hits: Vec<_> = all
        .iter()
        .filter(|e| e.path == "/LiveVol/Docs/report.txt")
        .collect();
    assert_eq!(
        report_hits.len(),
        1,
        "unchanged orphan must not be re-emitted"
    );
    let mut buf = vec![0u8; payload.len()];
    let n = fs.read_entry_at(report_hits[0], 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], payload);
}

#[test]
fn synthetic_folder_upgrades_to_real_directory_across_chunks() {
    let mut mc = MiniContainer::new(256, &["LiveVol"]);
    let lost_dir_ino = 100u64;
    let child_ino = 200u64;

    // Chunk 0: 8 orphaned leaves; child references directory 100, which hasn't arrived yet.
    let leaf0 = encode_var_leaf(
        9100,
        5,
        obj_type::FSTREE,
        false,
        obj_type::OBJ_VIRTUAL,
        &[inode_rec(
            child_ino,
            lost_dir_ino,
            "photo.jpg",
            false,
            Some(0),
        )],
    );
    mc.write_block(40, &leaf0);
    for i in 1..8u64 {
        mc.write_block(
            40 + i,
            &encode_var_leaf(
                9100 + i,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[inode_rec(
                    300 + i,
                    ino::ROOT_DIR_INO_NUM,
                    &format!("f{i}.txt"),
                    false,
                    Some(0),
                )],
            ),
        );
    }

    // Chunk 1: directory 100's real inode arrives (named "Vacation" under volume root).
    let dir_leaf = encode_var_leaf(
        9200,
        5,
        obj_type::FSTREE,
        false,
        obj_type::OBJ_VIRTUAL,
        &[inode_rec(
            lost_dir_ino,
            ino::ROOT_DIR_INO_NUM,
            "Vacation",
            true,
            None,
        )],
    );
    mc.write_block(100, &dir_leaf);

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
    let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

    let emitted = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
    let emitted_after = Arc::clone(&emitted);
    let chunk0_entries = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
    let chunk0_cap = Arc::clone(&chunk0_entries);

    let mut sweep = StepSweep {
        dev: Arc::clone(&dev),
        chunks: vec![(0, 64 * BS), (64 * BS as u64, 192 * BS)],
        after_chunk: Box::new(move |idx| {
            if idx == 0 {
                *chunk0_cap.lock().unwrap() = emitted_after.lock().unwrap().clone();
            }
        }),
    };

    let emitted_cb = Arc::clone(&emitted);
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                emitted_cb.lock().unwrap().extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();

    // After chunk 0: synthetic folder #100 and child under /$Orphans/LiveVol/#100/photo.jpg.
    let c0 = chunk0_entries.lock().unwrap();
    let syn_dir = c0
        .iter()
        .find(|e| e.id == entry_id(0, lost_dir_ino))
        .expect("synthetic folder emitted after chunk 0");
    assert_eq!(syn_dir.name, "#100");
    assert_eq!(syn_dir.fs_meta["synthetic"], true);
    let c0_child = c0
        .iter()
        .find(|e| e.id == entry_id(0, child_ino))
        .expect("child emitted after chunk 0");
    assert_eq!(
        c0_child.path,
        format!("{ORPHAN_DIR}/LiveVol/#100/photo.jpg")
    );

    // After sweep finishes: directory 100 upgraded to /LiveVol/Vacation and child cascaded!
    let all = emitted.lock().unwrap();
    let dir_versions: Vec<_> = all
        .iter()
        .filter(|e| e.id == entry_id(0, lost_dir_ino))
        .collect();
    assert_eq!(
        dir_versions.len(),
        2,
        "expected synthetic then upgraded real dir"
    );
    let upgraded_dir = dir_versions[1];
    assert_eq!(upgraded_dir.name, "Vacation");
    assert_eq!(upgraded_dir.path, "/LiveVol/Vacation");
    assert_eq!(
        upgraded_dir.parent_id,
        Some(entry_id(0, ino::ROOT_DIR_INO_NUM))
    );
    assert_ne!(upgraded_dir.fs_meta.get("synthetic"), Some(&json!(true)));

    let child_versions: Vec<_> = all
        .iter()
        .filter(|e| e.id == entry_id(0, child_ino))
        .collect();
    assert_eq!(
        child_versions.len(),
        2,
        "expected initial then upgraded child path"
    );
    assert_eq!(child_versions[1].path, "/LiveVol/Vacation/photo.jpg");
    assert_eq!(child_versions[1].parent_id, Some(entry_id(0, lost_dir_ino)));
}

#[test]
fn orphan_file_upgrades_when_extents_arrive_in_later_chunk() {
    let mut mc = MiniContainer::new(256, &["LiveVol"]);
    let file_ext_ino = 300u64;
    let file_ref_ino = 301u64;
    let payload_a = b"file extent arrived later!";
    let payload_b = b"blockreftree extent arrived later!";
    let blk_a = 150u64;
    let blk_b = 151u64;
    mc.write_block(blk_a, payload_a);
    mc.write_block(blk_b, payload_b);

    // Chunk 0: 8 leaves; files 300 and 301 have inodes only (no extents yet).
    mc.write_block(
        40,
        &encode_var_leaf(
            9300,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[
                inode_rec(
                    file_ext_ino,
                    ino::ROOT_DIR_INO_NUM,
                    "doc.bin",
                    false,
                    Some(payload_a.len() as u64),
                ),
                inode_rec(
                    file_ref_ino,
                    ino::ROOT_DIR_INO_NUM,
                    "ref.bin",
                    false,
                    Some(payload_b.len() as u64),
                ),
            ],
        ),
    );
    for i in 1..8u64 {
        mc.write_block(
            40 + i,
            &encode_var_leaf(
                9300 + i,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[inode_rec(
                    400 + i,
                    ino::ROOT_DIR_INO_NUM,
                    &format!("p{i}.txt"),
                    false,
                    Some(0),
                )],
            ),
        );
    }

    // Chunk 1: FileExtent leaf for 300 + BLOCKREFTREE leaf for 301.
    mc.write_block(
        100,
        &encode_var_leaf(
            9400,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[file_extent_rec(file_ext_ino, 0, blk_a, BS as u64)],
        ),
    );
    mc.write_block(
        101,
        &encode_var_leaf(
            101,
            5,
            obj_type::BLOCKREFTREE,
            false,
            obj_type::OBJ_PHYSICAL,
            &[phys_ext_rec(blk_b, 1, file_ref_ino)],
        ),
    );

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
    let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

    let emitted = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
    let emitted_after = Arc::clone(&emitted);
    let chunk0 = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
    let chunk0_cap = Arc::clone(&chunk0);

    let mut sweep = StepSweep {
        dev: Arc::clone(&dev),
        chunks: vec![(0, 64 * BS), (64 * BS as u64, 192 * BS)],
        after_chunk: Box::new(move |idx| {
            if idx == 0 {
                *chunk0_cap.lock().unwrap() = emitted_after.lock().unwrap().clone();
            }
        }),
    };

    let emitted_cb = Arc::clone(&emitted);
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                emitted_cb.lock().unwrap().extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();

    // After chunk 0: both files emitted with empty extents and content_lost = true.
    for ino_id in [file_ext_ino, file_ref_ino] {
        let e = chunk0
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.id == entry_id(0, ino_id))
            .expect("extentless orphan emitted in chunk 0")
            .clone();
        assert!(e.extents.is_empty());
        assert_eq!(e.fs_meta["content_lost"], true);
    }

    // After chunk 1 + finish: both files re-emitted with real extents and readable content!
    let all = emitted.lock().unwrap();
    let a_vers: Vec<_> = all
        .iter()
        .filter(|e| e.id == entry_id(0, file_ext_ino))
        .collect();
    assert_eq!(a_vers.len(), 2);
    assert_eq!(a_vers[1].extents.len(), 1);
    assert_eq!(a_vers[1].fs_meta["extents_from"], "file_extent");
    assert!(a_vers[1].fs_meta.get("content_lost").is_none());
    let mut buf_a = vec![0u8; payload_a.len()];
    assert_eq!(
        fs.read_entry_at(a_vers[1], 0, &mut buf_a).unwrap(),
        payload_a.len()
    );
    assert_eq!(&buf_a, payload_a);

    let b_vers: Vec<_> = all
        .iter()
        .filter(|e| e.id == entry_id(0, file_ref_ino))
        .collect();
    assert_eq!(b_vers.len(), 2);
    assert_eq!(b_vers[1].extents.len(), 1);
    assert_eq!(b_vers[1].fs_meta["extents_from"], "extentref");
    assert!(b_vers[1].fs_meta.get("content_lost").is_none());
    let mut buf_b = vec![0u8; payload_b.len()];
    assert_eq!(
        fs.read_entry_at(b_vers[1], 0, &mut buf_b).unwrap(),
        payload_b.len()
    );
    assert_eq!(&buf_b, payload_b);
}

#[test]
fn multi_volume_unattributed_orphans_go_to_fallback_pool_instead_of_dropping() {
    // Two unencrypted live volumes => candidates.len() == 2.
    let mut mc = MiniContainer::new(128, &["VolA", "VolB"]);
    let dir_ino = 500u64;
    let file_ino = 501u64;
    let data_blk = 90u64;
    let payload = b"saved by multi-volume fallback!";
    mc.write_block(data_blk, payload);

    // Orphaned leaf with unknown OID 999_999 (not in VolA or VolB OMAP).
    mc.write_block(
        60,
        &encode_var_leaf(
            999_999,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[
                inode_rec(dir_ino, ino::ROOT_DIR_INO_NUM, "RecoveredDir", true, None),
                inode_rec(
                    file_ino,
                    dir_ino,
                    "important.txt",
                    false,
                    Some(payload.len() as u64),
                ),
                file_extent_rec(file_ino, 0, data_blk, BS as u64),
            ],
        ),
    );

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
    let fs = ApfsDriver::new().open(dev).unwrap();

    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(
        &ScanOptions::new(ScanMode::DeepMetadata),
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => entries.extend(b),
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        },
    )
    .unwrap();

    let dir = entries
        .iter()
        .find(|e| e.id == entry_id(ORPHAN_FALLBACK_SLOT, dir_ino))
        .expect("unattributed folder must be recovered in fallback pool");
    assert_eq!(dir.path, format!("{ORPHAN_DIR}/Orphaned/RecoveredDir"));
    assert_eq!(dir.kind, EntryKind::Directory);

    let file = entries
        .iter()
        .find(|e| e.id == entry_id(ORPHAN_FALLBACK_SLOT, file_ino))
        .expect("unattributed file must be recovered in fallback pool");
    assert_eq!(
        file.path,
        format!("{ORPHAN_DIR}/Orphaned/RecoveredDir/important.txt")
    );
    assert_eq!(
        file.parent_id,
        Some(entry_id(ORPHAN_FALLBACK_SLOT, dir_ino))
    );
    let mut buf = vec![0u8; payload.len()];
    assert_eq!(fs.read_entry_at(file, 0, &mut buf).unwrap(), payload.len());
    assert_eq!(&buf, payload);

    assert!(
        warnings.iter().any(|w| w.contains("placed under")),
        "expected warning noting fallback pool placement, got {warnings:?}"
    );
}

/// A container with live volumes plus orphaned leaves (a folder and a file with data)
/// in both the single-volume and the multi-volume fallback layout.
fn orphan_image(vols: &[&str]) -> Vec<u8> {
    let mut mc = MiniContainer::new(160, vols);
    let payload = b"chunking must not change what is recovered";
    mc.write_block(90, payload);
    mc.write_block(
        60,
        &encode_var_leaf(
            999_999,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[
                inode_rec(500, ino::ROOT_DIR_INO_NUM, "Recovered", true, None),
                inode_rec(501, 500, "kept.txt", false, Some(payload.len() as u64)),
                file_extent_rec(501, 0, 90, BS as u64),
            ],
        ),
    );
    // A second orphan leaf, in another chunk, naming a parent that is never found.
    mc.write_block(
        120,
        &encode_var_leaf(
            999_998,
            6,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[inode_rec(610, 600, "lonely.txt", false, Some(0))],
        ),
    );
    mc.buf
}

#[test]
fn fused_sweep_results_do_not_depend_on_chunking() {
    for vols in [&["Solo"][..], &["VolA", "VolB"][..]] {
        let image = orphan_image(vols);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
        let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();
        bib_fs::conformance::assert_sweep_chunk_invariance(
            fs.as_ref(),
            dev.as_ref(),
            &bib_fs::conformance::SweepCheck::default(),
        );
    }
}

#[test]
fn recovered_reads_are_repeatable() {
    // Reading the same recovered file twice returns identical bytes, and reading past
    // the end returns 0.
    let image = orphan_image(&["Solo"]);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let fs = ApfsDriver::new().open(dev).unwrap();
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap();
    let file = entries.iter().find(|e| e.name == "kept.txt").unwrap();
    let mut a = vec![0u8; 64];
    let mut b = vec![0u8; 64];
    let n = fs.read_entry_at(file, 0, &mut a).unwrap();
    assert_eq!(fs.read_entry_at(file, 0, &mut b).unwrap(), n);
    assert_eq!(a, b);
    assert_eq!(fs.read_entry_at(file, file.size, &mut a).unwrap(), 0);
}
