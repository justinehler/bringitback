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
//! - [`DiskImager`]: copies any [`BlockDevice`] to a raw image file with bad-sector
//!   skipping, progress, cancellation and a JSON bad-sector map.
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

pub mod descriptor;
pub mod device;
pub mod imager;

pub use descriptor::{BusType, DeviceDescriptor, DevicePartition};
pub use device::{
    BlockDevice, FileBlockDevice, MemoryBlockDevice, SliceBlockDevice, TolerantBlockDevice,
};
pub use imager::{BadRange, DiskImager, ImagingOptions, ImagingProgress, ImagingReport};

/// Result type of every [`BlockDevice`] operation.
pub type Result<T, E = std::io::Error> = std::result::Result<T, E>;

/// Builds an [`std::io::ErrorKind::InvalidInput`] error.
pub fn invalid_input(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.into())
}
