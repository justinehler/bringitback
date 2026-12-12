//! # fs-f2fs
//!
//! Read-only, panic-free F2FS (Flash-Friendly File System, Linux / Android) parsing
//! for data recovery, and BringItBack's F2FS [`bib_fs::FilesystemDriver`]
//! ([`F2fsDriver`]).
//!
//! Every on-disk value is untrusted: reads are bounds-checked, node walks are depth-,
//! count- and cycle-limited, and checksums are verified (and reported) but only
//! required where they choose between redundant copies (superblocks, checkpoint
//! packs).
//!
//! Layering:
//! - [`sb`]: the two superblock copies (byte 1024 of blocks 0 and 1) and the F2FS
//!   CRC-32.
//! - [`cp`]: the two checkpoint packs (newest valid one is current, the other is a
//!   history point), NAT / SIT version bitmaps, NAT and SIT journals in the
//!   checkpoint's summary blocks, and the orphan inode list.
//! - [`node`]: inode, direct and indirect node blocks and the block map (inline data,
//!   direct, single-, double- and triple-level node pointers).
//! - [`dir`]: dentry blocks and inline dentries (and the dentry name hash), including
//!   deleted entries left in free slots.
//! - [`fs`]: [`F2fsFs`] and per-checkpoint views (NAT lookups with journal overrides,
//!   SIT validity maps).
//! - [`scan`], [`driver`]: the recovery scan (path resolution and emission through
//!   [`bib_fs::tree`]) and the [`bib_fs`] driver.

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

pub mod cp;
pub mod dir;
pub mod driver;
pub mod fs;
pub mod node;
pub mod sb;
pub mod scan;

pub use driver::F2fsDriver;
pub use fs::F2fsFs;
pub use sb::Superblock;
