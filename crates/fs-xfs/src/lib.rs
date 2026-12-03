//! # fs-xfs
//!
//! Read-only, panic-free XFS parsing for data recovery, and BringItBack's XFS
//! [`bib_fs::FilesystemDriver`] ([`XfsDriver`]).
//!
//! Both on-disk generations are supported: v4 (version 2 inodes, `XD2B`/`XD2D`
//! directory blocks, `BMAP`/`ABTB`/`IABT` btrees) and v5 (CRC-protected metadata,
//! version 3 inodes, `XDB3`/`XDD3`, `BMA3`/`AB3B`/`IAB3`/`FIB3`, big timestamps and
//! 64-bit extent counters).
//!
//! Every on-disk value is untrusted: parsing is bounds-checked, btree walks are
//! iterative, depth-, node- and cycle-limited, and checksums are verified (and
//! reported) but never required, so damaged metadata still yields what it can.
//!
//! Layering:
//! - [`bytes`]: big-endian readers and CRC-32C.
//! - [`sb`]: superblock parsing, geometry (inode / block number → byte offset) and
//!   primary → secondary allocation-group superblock fallback.
//! - [`ag`]: AGF / AGI headers and the short-form AG btrees (free-space `bnobt` /
//!   `cntbt`, inode `inobt` / `finobt`).
//! - [`inode`], [`bmap`]: inodes, timestamps, data forks and extent maps (packed
//!   `xfs_bmbt_rec` records and `BMAP`/`BMA3` btrees).
//! - [`dir`]: shortform, block and leaf/node directories, including deleted names
//!   left in directory free space.
//! - [`fs`]: [`XfsFs`], the opened filesystem.
//! - [`scan`], [`driver`]: recovery scan and the [`bib_fs`] driver ([`XfsDriver`]).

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

pub mod ag;
pub mod bmap;
pub mod bytes;
pub mod dir;
pub mod driver;
pub mod fs;
pub mod inode;
pub mod sb;
pub mod scan;

pub use driver::XfsDriver;
pub use fs::XfsFs;
pub use sb::{Superblock, SuperblockSource};
