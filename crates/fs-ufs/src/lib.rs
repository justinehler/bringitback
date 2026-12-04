//! # fs-ufs
//!
//! Read-only, panic-free UFS1 / UFS2 (the BSD Fast File System of FreeBSD, NetBSD,
//! OpenBSD, DragonFly and Solaris-derived systems) parsing for data recovery, and
//! BringItBack's UFS [`bib_fs::FilesystemDriver`] ([`UfsDriver`]).
//!
//! Both byte orders are detected from the superblock magic, so big-endian volumes
//! (SPARC, POWER, older MIPS installs) read the same as little-endian ones.
//!
//! Layering:
//! - [`bytes`], [`endian`]: bounds-checked readers.
//! - [`sb`]: superblock search (offsets 65536, 8192, 0 and 262144) and geometry
//!   (cylinder-group placement, inode and fragment addressing).
//! - [`cg`]: cylinder-group headers, inode-used maps and free-fragment maps.
//! - [`inode`]: UFS1 (128-byte) and UFS2 (256-byte) inodes, fast symlinks and the
//!   direct / single / double / triple indirect block map.
//! - [`dir`]: `struct direct` directory blocks, including deleted entries left in
//!   record slack.
//! - [`fs`], [`scan`], [`driver`]: the opened volume, recovery scan and driver.
//! - [`tree`]: generic path resolution and entry emission.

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
pub mod cg;
pub mod dir;
pub mod driver;
pub mod endian;
pub mod fs;
pub mod inode;
pub mod sb;
pub mod scan;
pub mod tree;

pub use driver::UfsDriver;
pub use fs::UfsFs;
pub use sb::Superblock;
