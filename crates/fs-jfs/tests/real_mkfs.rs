//! A real, empty 16 MiB volume made by `jfs_mkfs -L REALJFS` (jfsutils 1.1.15),
//! zlib-compressed: checks the on-disk constants the synthetic fixtures assume.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use bib_fs::{
    conformance, BlockDevice, FilesystemDriver, FilesystemKind, ProbeConfidence, RecoveryHealth,
    ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use fs_jfs::JfsDriver;

fn image() -> Vec<u8> {
    let z = include_bytes!("data/jfs_mkfs-16m.img.zlib");
    miniz_oxide::inflate::decompress_to_vec_zlib(z).expect("inflate")
}

#[test]
fn real_mkfs_volume_opens_and_scans() {
    let img = image();
    assert_eq!(img.len(), 16 << 20);
    let p = JfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.kind, FilesystemKind::Jfs);
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.label.as_deref(), Some("REALJFS"));
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.details["directory_index"], true);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let fs = JfsDriver.open(dev).unwrap();
    // A clean volume opens without falling back to the secondary inode table.
    assert_eq!(fs.info().confidence, ProbeConfidence::High);
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    // The superblock area is in use; the end of the data area is free.
    assert_eq!(
        bm.is_range_allocated(0x8000, 4096),
        RecoveryHealth::Overwritten
    );
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => entries.extend(b),
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        })
        .unwrap();
        assert!(conformance::check_entries(&entries).is_empty());
        // mkfs leaves an empty root directory.
        assert!(entries.is_empty(), "{entries:#?}");
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}
