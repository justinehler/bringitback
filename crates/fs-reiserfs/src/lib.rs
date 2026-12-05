//! # fs-reiserfs
//!
//! Read-only, panic-free ReiserFS v3 (the 3.5 and 3.6 on-disk formats) parsing for
//! data recovery, and BringItBack's ReiserFS [`bib_fs::FilesystemDriver`]
//! ([`ReiserDriver`]).
//!
//! Layering:
//! - [`bytes`]: bounds-checked readers.
//! - [`sb`]: the superblock (64 KiB, or 8 KiB on old 3.5 volumes).
//! - [`node`]: `block_head`, internal nodes, formatted leaves, v1 / v2 keys and the
//!   four item types (stat data, directory, direct, indirect).
//! - [`fs`]: the S+tree walk (cycle and level checked), per-object item grouping and
//!   the allocation bitmap.
//! - [`scan`], [`driver`]: the recovery scan (live tree, hidden and unreachable
//!   entries, fused sweep for orphaned leaves) and the driver.
//! - [`tree`], [`stream`]: generic path resolution, entry emission and incremental
//!   orphan placement.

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

pub mod bytes;
pub mod driver;
pub mod fs;
pub mod node;
pub mod sb;
pub mod scan;
pub mod stream;
pub mod tree;

pub use driver::ReiserDriver;
pub use fs::ReiserFs;
pub use sb::Superblock;
