//! # fs-jfs
//!
//! Read-only, panic-free IBM JFS (JFS2 as shipped in Linux, OS/2 and eComStation)
//! parsing for data recovery, and BringItBack's JFS [`bib_fs::FilesystemDriver`]
//! ([`JfsDriver`]).
//!
//! Layering:
//! - [`bytes`]: bounds-checked readers.
//! - [`sb`]: the aggregate superblock (primary `0x8000`, secondary `0xF000`, device
//!   tail) and extent descriptors.
//! - [`inode`]: `dinode`s and the `xtroot` / `xtpage` extent B+-tree.
//! - [`dir`]: `dtroot` / `dtpage` directory B+-trees with UTF-16LE names, including
//!   deleted names on page free lists.
//! - [`fs`]: aggregate inode table, inode allocation map (IAGs) and block allocation
//!   map (`dmap`s).
//! - [`scan`], [`driver`]: the recovery scan (live tree, inode tables, fused
//!   free-space sweep) and the driver.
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
pub mod dir;
pub mod driver;
pub mod fs;
pub mod inode;
pub mod sb;
pub mod scan;
pub mod stream;
pub mod tree;

pub use driver::JfsDriver;
pub use fs::JfsFs;
pub use sb::Superblock;
