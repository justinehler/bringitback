//! # fs-refs
//!
//! Read-only, panic-free ReFS (Microsoft Resilient File System) parsing for data
//! recovery, and BringItBack's ReFS [`bib_fs::FilesystemDriver`] ([`RefsDriver`]).
//!
//! Microsoft has not published the ReFS on-disk format. This crate follows the
//! structure documented by public reverse-engineering work (notably Joachim Metz's
//! libfsrefs format notes and the ReFS forensics literature): a boot sector with the
//! `ReFS` / `FSRS` signatures and the cluster geometry, a superblock (`SUPB`) at block
//! 30 with backups at the end of the volume, two checkpoints (`CHKP`) holding the
//! roots of the metadata B+ trees ("ministore", `MSB+` nodes), an object table mapping
//! object ids to directory tables, directory tables whose rows name files and
//! sub-directories, file rows with embedded attribute tables and data runs, and
//! allocator tables with cluster bitmaps. Exact field placement is documented on each
//! module; every structure is validated (signatures, self block references and
//! CRC-32C / CRC-64 block-reference checksums) and parsed tolerantly, so an image that
//! differs from these layouts is rejected or skipped rather than misread silently.
//!
//! Both generations are handled: ReFS 1.x (Windows 8 / Server 2012: 48-byte metadata
//! headers, single block references, 16 KiB metadata units) and 3.x (Windows 10 /
//! Server 2016+: 80-byte `SUPB`/`CHKP`/`MSB+` headers, four-cluster block references,
//! cluster-addressed metadata).
//!
//! Layering:
//! - [`bytes`], [`crc`]: readers, CRC-32C and CRC-64/ECMA-182.
//! - [`vbr`]: the boot sector and geometry.
//! - [`meta`]: metadata block headers and block references.
//! - [`node`]: `MSB+` B+ tree nodes, rows, slack (deleted) rows and tree walks.
//! - [`volume`]: superblocks, checkpoints, the object table, directory and file rows,
//!   and the allocator bitmap.
//! - [`scan`], [`driver`]: recovery scan and driver.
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
pub mod crc;
pub mod driver;
pub mod meta;
pub mod node;
pub mod scan;
pub mod tree;
pub mod vbr;
pub mod volume;

pub use driver::RefsDriver;
pub use volume::RefsFs;
