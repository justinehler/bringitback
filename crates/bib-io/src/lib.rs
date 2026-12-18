//! # bib-io
//!
//! The I/O foundation shared by every BringItBack crate:
//!
//! - [`BlockDevice`]: a random-access, strictly read-only byte source, with
//!   [`FileBlockDevice`] (disk images and raw device nodes), [`MemoryBlockDevice`],
//!   [`SliceBlockDevice`] (one partition of a disk) and [`TolerantBlockDevice`]
//!   (zero-fills and records unreadable sectors instead of failing).
//! - [`DeviceDescriptor`]: serializable, cross-platform metadata about a physical disk,
//!   partition or image file, as shown to the user before a scan.
//! - [`DiskImager`]: copies any [`BlockDevice`] to a raw image file with a multi-pass,
//!   `ddrescue`-style rescue (copy with skip-ahead, trim, split, retry), progress,
//!   cancellation and a resumable [`ImagingMap`] (GNU `ddrescue` mapfile or JSON).
//! - [`images`]: read-only virtual, backup and forensic image formats (split raw, VHD,
//!   VHDX, QCOW2, VMDK, UDIF `.dmg`, EnCase `.E01`, Apple `.sparsebundle` and
//!   `.sparseimage`, VirtualBox `.vdi`, AFF4) and [`open_image_auto`].
//! - [`smart`]: cross-platform SMART health ([`read_smart_health`]), so a failing drive
//!   can be imaged before it is scanned.
//! - Shared parsing primitives for every format crate: [`bytes`] (bounds-checked
//!   endian readers, hex, UTF-16, UUID/GUID text, FNV ids, civil dates), [`checksum`]
//!   (CRC-32C, CRC-32, CRC-64, xxHash, Adler-32) and [`codec`] (bounded LZFSE, LZVN,
//!   LZ4, bzip2, Snappy, ADC and zstd decoders).
//!
//! Errors are plain [`std::io::Error`]s, so drivers convert them with `?`.
//! Nothing in this crate ever writes to a source device.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod bytes;
pub mod checksum;
pub mod codec;
pub mod descriptor;
pub mod device;
pub mod imager;
pub mod images;
pub mod smart;
pub mod stitch;

pub use descriptor::{BusType, DeviceDescriptor, DevicePartition};
pub use device::{
    BlockDevice, CachedBlockDevice, FileBlockDevice, MemoryBlockDevice, SliceBlockDevice,
    TolerantBlockDevice, DEFAULT_CACHE_BYTES,
};
pub use imager::{
    BadRange, BlockStatus, DiskImager, ImageSink, ImagingMap, ImagingOptions, ImagingPhase,
    ImagingProgress, ImagingReport, ImagingStats, LatencyCliffAlert, LatencyTracker, MapBlock,
    Mapfile, MapfileFileHealth,
};
pub use images::{
    detect_image_format, open_device_auto, open_image, open_image_auto, ImageFormat,
    OpticalBlockDevice, OpticalLayout, OpticalSession, OpticalTrack, SectorGeometry, TrackMode,
};
pub use smart::{detect_smr_model, read_smart_health, SmartHealth, SmartStatus};
pub use stitch::{
    detect_interrupted_move, scan_for_interrupted_moves, MoveDirection, StitchLayout,
    StitchedBlockDevice,
};

/// Result type of every [`BlockDevice`] operation.
pub type Result<T, E = std::io::Error> = std::result::Result<T, E>;

/// Builds an [`std::io::ErrorKind::InvalidInput`] error.
pub fn invalid_input(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.into())
}
