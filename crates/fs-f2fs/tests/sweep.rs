//! The fused node sweep ([`bib_fs::MountedFs::scan_with_sweep`]) must find exactly
//! what the driver's own deep scan finds, however the engine chunks the device.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;

use bib_fs::conformance::{
    assert_sweep_chunk_invariance, ChunkedSweep, SweepCheck, TestDriverExt, TestMountedExt,
};
use bib_fs::{BlockDevice, FilesystemDriver, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::standard;
use fs_f2fs::F2fsDriver;

#[test]
fn sweep_is_chunk_invariant() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(standard().image));
    let fs = F2fsDriver.open(Arc::clone(&dev)).unwrap();
    for include_live in [true, false] {
        assert_sweep_chunk_invariance(
            fs.as_ref(),
            dev.as_ref(),
            &SweepCheck {
                include_live,
                ..SweepCheck::default()
            },
        );
    }
}

#[test]
fn fused_sweep_recovers_swept_inode_and_falls_back_when_fast() {
    let image = standard().image;
    let dev = MemoryBlockDevice::new(image.clone());
    let fs = F2fsDriver.open_image(image).unwrap();

    let mut sweep = ChunkedSweep::new(&dev, vec![4096 * 5 + 3]);
    let out = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
    out.result.unwrap();
    assert!(sweep.ran());
    let swept = out
        .entries
        .iter()
        .find(|e| e.path == "/docs/swept.txt")
        .expect("swept inode");
    assert_eq!(swept.fs_meta["found_by"], "node sweep");
    assert_eq!(
        fs.read_all(swept).unwrap(),
        b"swept from a node segment".to_vec()
    );

    // Fast scans do not sweep: the engine carves on its own.
    let mut sweep = ChunkedSweep::new(&dev, vec![1 << 20]);
    let out = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FastOnly), &mut sweep);
    out.result.unwrap();
    assert!(!sweep.ran());
}
