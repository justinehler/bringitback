//! # fs-hfsplus
//!
//! Read-only, panic-free HFS+ / HFSX and classic HFS ("Mac OS Standard") parsing
//! written for data recovery, and BringItBack's HFS-family
//! [`bib_fs::FilesystemDriver`] ([`HfsPlusDriver`]).
//!
//! Every on-disk value is untrusted: all parsing is bounds-checked, B-tree traversal is
//! limited in depth and node count with cycle detection, and damaged nodes are skipped
//! with a warning.
//!
//! Layering:
//! - [`volume`]: the volume header (`H+` / `HX`), its alternate copy at the end of the
//!   volume, and HFS wrappers embedding an HFS+ volume.
//! - [`btree`]: the generic big-endian B-tree reader (header, index, leaf and map
//!   nodes).
//! - [`catalog`]: catalog keys, folder / file / thread records, names and dates.
//! - [`classic`]: classic HFS — master directory block, 512-byte B-trees with 8-bit
//!   keys, MacRoman names, fork mapping, the volume bitmap and its recovery scan.
//! - [`fs`]: [`HfsVolume`] — fork mapping through the extents overflow file,
//!   attributes, and the MSB-first allocation bitmap.
//! - [`compress`]: `com.apple.decmpfs` transparent compression (zlib, LZVN, LZFSE;
//!   inline or in the resource fork).
//! - [`journal`]: journal info block, journal header and block-list mining over the
//!   whole circular buffer.
//! - [`recover`]: deleted-record carving from node slack, freed nodes, journal copies
//!   and free space, plus the free-block node hunter shared by the fused
//!   ([`bib_fs::MountedFs::scan_with_sweep`]) and stand-alone deep scans.
//! - [`driver`]: the [`bib_fs`] driver ([`HfsPlusDriver`]) and its recovery scan.
//!
//! The crate never writes to the underlying device.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(missing_debug_implementations)]

pub mod btree;
pub(crate) mod bytes;
pub mod catalog;
pub mod classic;
pub mod compress;
pub mod driver;
pub mod fs;
pub mod journal;
pub mod recover;
mod scan;
pub mod volume;

pub use driver::HfsPlusDriver;
pub use fs::HfsVolume;
pub use volume::{HeaderSource, VolumeHeader};
