//! # fs-zfs
//!
//! Read-only, panic-free ZFS parsing for data recovery, and BringItBack's ZFS
//! [`bib_fs::FilesystemDriver`] ([`ZfsDriver`]).
//!
//! Every on-disk structure is untrusted: parsing is bounds-checked, tree walks are
//! bounded, and every block is verified against the checksum in its block pointer
//! (Fletcher-2, Fletcher-4, SHA-256 or SHA-512/256) before it is decompressed or used,
//! falling back to ditto copies when a copy is damaged. The crate never writes to the
//! device.
//!
//! Layering:
//! - [`bytes`], [`checksum`], [`compress`]: endian-aware readers, block checksums and
//!   the LZJB / LZ4 / gzip / ZLE / zstd codecs.
//! - [`nvlist`], [`label`]: XDR nvlists, the four vdev labels and the uberblock ring.
//! - [`blkptr`], [`dnode`], [`pool`]: block pointers, DVA translation, gang blocks,
//!   dnodes and object sets, and the verified block reader.
//! - [`zap`], [`sa`], [`dsl`], [`zpl`]: MicroZAP / FatZAP, system attributes and legacy
//!   znodes, the MOS / DSL (datasets, snapshots, encryption) and the ZPL namespace.
//! - [`spacemap`]: allocation state from metaslab and log space maps.
//! - [`driver`]: the [`bib_fs`] driver ([`ZfsDriver`]) with `txg` uberblock
//!   time-travel, snapshot diffs and orphan / dnode sweeps.
//!
//! Single-vdev pools (one disk, or one side of a mirror) are supported; blocks on other
//! top-level vdevs and RAID-Z layouts are reported as unsupported.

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

pub mod blkptr;
pub mod bytes;
pub mod checksum;
pub mod compress;
pub mod dnode;
pub mod driver;
pub mod dsl;
pub mod label;
pub mod nvlist;
pub mod pool;
pub mod sa;
pub mod spacemap;
pub mod zap;
pub mod zpl;

pub use driver::{entry_id, synthetic_id, ZfsDriver, SNAP_PREFIX, TXG_PREFIX};
pub use pool::Pool;
