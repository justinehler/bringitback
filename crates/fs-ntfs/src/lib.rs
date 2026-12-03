//! # fs-ntfs
//!
//! Read-only, panic-free NTFS parsing written for data recovery, and BringItBack's NTFS
//! [`bib_fs::FilesystemDriver`] ([`NtfsDriver`]).
//!
//! Every on-disk structure is untrusted: all parsing is bounds-checked, every loop,
//! allocation and parent chain is limited, and Update Sequence Array fixups are verified
//! before `FILE` records and `INDX` blocks are trusted.
//!
//! Layering:
//! - [`boot`]: the boot sector and its backup copy at the end of the volume.
//! - [`fixup`]: Update Sequence Array (multi-sector transfer protection) fixups.
//! - [`record`], [`attr`], [`runs`]: MFT `FILE` records, attributes and data runs.
//! - [`index`]: `$I30` directory index (`INDX`) blocks.
//! - [`mft`]: locating and reading the Master File Table (`$MFT`, `$MFTMirr`, linear
//!   fallback).
//! - [`catalog`]: merging base and extension records into files with streams.
//! - [`usn`]: the `$Extend\$UsnJrnl:$J` change journal.
//! - [`lznt1`]: NTFS native (LZNT1) decompression.
//! - [`driver`]: the [`bib_fs`] driver ([`NtfsDriver`]), including deleted-record
//!   recovery and the orphaned-record sweep of quick-formatted volumes.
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
#![warn(missing_docs, missing_debug_implementations)]

pub mod attr;
pub mod boot;
pub mod catalog;
pub mod driver;
pub mod fixup;
pub mod index;
pub mod lznt1;
pub mod mft;
pub mod record;
pub mod runs;
pub(crate) mod scan;
pub mod usn;
pub(crate) mod util;

pub use boot::BootSector;
pub use driver::NtfsDriver;
