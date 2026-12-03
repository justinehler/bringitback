//! # fs-ext
//!
//! Read-only, panic-free ext2 / ext3 / ext4 parsing written for data recovery, and
//! BringItBack's ext [`bib_fs::FilesystemDriver`] ([`ExtDriver`]).
//!
//! Every on-disk value is untrusted: all parsing is bounds-checked, extent-tree and
//! indirect-block traversal is bounded in depth and work, and directory, journal and
//! inode-table scans tolerate damaged structures (they are skipped with a warning).
//!
//! Layering:
//! - [`superblock`]: primary and backup superblocks, feature flags, ext2/3/4 detection.
//! - [`group`]: 32- and 64-byte block group descriptors.
//! - [`inode`]: inodes, timestamps, inline data.
//! - [`mapping`]: ext4 extent trees and ext2/3 direct / indirect block maps.
//! - [`dir`]: linear and HTree directory blocks, including deleted entries left in
//!   `rec_len` slack.
//! - [`journal`]: JBD2 journal mining (descriptor, data, commit and revoke blocks).
//! - [`fs`]: [`ExtFs`], an opened filesystem (optionally viewed through a journal
//!   overlay), and the allocation bitmap.
//! - [`driver`]: the [`bib_fs`] driver ([`ExtDriver`]) and its recovery scan.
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

pub(crate) mod bytes;
pub mod crc32c;
pub mod dir;
pub mod driver;
pub mod fs;
pub mod group;
pub mod inode;
pub mod journal;
pub mod mapping;
mod scan;
pub mod superblock;

pub use driver::ExtDriver;
pub use fs::{ExtFs, View};
pub use superblock::{Superblock, SuperblockSource};
