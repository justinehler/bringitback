//! # fs-bcachefs
//!
//! Read-only, panic-free bcachefs parsing for data recovery, and BringItBack's
//! bcachefs [`bib_fs::FilesystemDriver`] ([`BcachefsDriver`]).
//!
//! Layering:
//! - [`csum`]: the `BCH_CSUM_*` checksum types (CRC-32C / CRC-64 / xxHash64 from
//!   [`bib_io::checksum`]); byte readers come from [`bib_io::bytes`].
//! - [`crypt`]: encrypted volumes (scrypt-wrapped key, ChaCha20/Poly1305 nodes,
//!   journal entries and extents).
//! - [`sb`]: the superblock (primary at 4 KiB, layout backups), its fields
//!   (`journal`, `members_v1` / `members_v2`, `crypt`, `clean`, `replicas`, `ext`,
//!   `downgrade`, ...) and encryption metadata.
//! - [`bkey`]: positions, unpacked keys and node-local packed key formats.
//! - [`node`]: btree nodes and their bsets (checksummed).
//! - [`values`]: inodes (v1 / v2 / v3, varint fields), dirents, extent entries
//!   (pointers, CRC / compression descriptors), subvolumes and snapshots.
//! - [`compress`]: LZ4, gzip and zstd extents (LZ4 / zstd via [`bib_io::codec`]).
//! - [`journal`]: journal entries (roots for unclean volumes, replay, history).
//! - [`fs`]: roots, the btree walk, bset / journal merging and snapshot visibility.
//! - [`scan`], [`driver`]: the recovery scan (live tree, overridden keys, journal
//!   history, fused orphaned-node sweep) and the driver.
//!
//! Path resolution, entry emission and incremental orphan placement come from
//! [`bib_fs::tree`].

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

pub mod bkey;
pub mod compress;
pub mod crypt;
pub mod csum;
pub mod driver;
pub mod fs;
pub mod journal;
pub mod node;
pub mod sb;
pub mod scan;
pub mod values;

pub use driver::BcachefsDriver;
pub use fs::BcachefsFs;
pub use sb::Superblock;
