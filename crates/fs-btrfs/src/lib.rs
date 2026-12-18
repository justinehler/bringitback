//! # fs-btrfs
//!
//! Read-only, panic-free Btrfs parsing for data recovery, and BringItBack's Btrfs
//! [`bib_fs::FilesystemDriver`] ([`BtrfsDriver`]).
//!
//! Every on-disk structure is untrusted: parsing is bounds-checked, B-tree walks are
//! iterative, depth- and cycle-limited, and tree blocks are verified (CRC32C, XXH64 or
//! SHA-256 checksum, filesystem UUID, logical address, level and generation) before
//! use. The crate never writes to the device.
//!
//! Layering:
//! - [`checksum`], [`structs`]: checksums and on-disk formats.
//! - [`chunk`]: logical → physical mapping for every profile (SINGLE, DUP, RAID0,
//!   RAID1/1C3/1C4, RAID10, RAID5/6) across member devices, bootstrapped from the
//!   superblock `sys_chunk_array`; [`chunk::MultiDevice`] reads with mirror fallback and
//!   single-stripe parity rebuilds and names missing member devices.
//! - [`btree`]: generic tolerant B-tree reader.
//! - [`volume`]: superblock selection with backup-superblock fallback, chunk tree and
//!   root tree (subvolumes, snapshots, backup roots).
//! - [`fstree`], [`compress`]: filesystem-tree records and zlib / LZO / zstd extents.
//! - [`alloc`], [`sweep`]: extent-tree allocation index and the incremental
//!   orphaned-leaf harvester (fed by the driver's own reads or the engine's combined
//!   carving sweep).
//! - [`driver`]: the [`bib_fs`] driver ([`BtrfsDriver`]).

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

pub mod alloc;
pub mod btree;
pub mod checksum;
pub mod chunk;
pub mod compress;
pub mod driver;
pub mod fstree;
pub(crate) mod raid6;
pub mod structs;
pub mod sweep;
pub mod volume;

pub use bib_io::bytes::format_uuid;
pub use driver::{entry_id, synthetic_id, BtrfsDriver, GENERATION_PREFIX, SNAPSHOT_PREFIX};
pub use volume::{BtrfsFs, OpenOptions};
