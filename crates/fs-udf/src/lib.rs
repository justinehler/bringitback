//! # fs-udf
//!
//! Read-only, panic-free UDF (Universal Disk Format, revisions 1.02–2.60) and
//! ISO 9660 (with Joliet and Rock Ridge) parsing for data recovery, and BringItBack's
//! optical-media [`bib_fs::FilesystemDriver`] ([`UdfDriver`]), which handles both
//! [`bib_fs::FilesystemKind::Udf`] and [`bib_fs::FilesystemKind::Iso9660`].
//!
//! UDF is preferred when a volume carries both (a "UDF bridge" disc); plain ISO 9660
//! volumes use Rock Ridge names and attributes when present, else the Joliet tree,
//! else the primary tree.
//!
//! Layering:
//! - [`desc`]: descriptor tags (checksum and CRC-ITU), OSTA Compressed Unicode,
//!   timestamps and allocation descriptors.
//! - [`udf`]: Volume Recognition Sequence, Anchor Volume Descriptor Pointers, the
//!   Volume Descriptor Sequence, partition maps (physical, sparable, metadata), File
//!   Set Descriptor, (Extended) File Entries, File Identifier Descriptors and Space
//!   Bitmap Descriptors.
//! - [`iso`]: ISO 9660 volume descriptors, directory records, Joliet and Rock Ridge
//!   (SUSP `SP`/`CE`/`NM`/`PX`/`SL`/`TF`/`CL`/`RE`), multi-extent files.
//! - [`scan`], [`driver`]: recovery scans (entry assembly through [`bib_fs::tree`])
//!   and the driver.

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

pub mod cdda;
pub mod desc;
pub mod driver;
pub mod iso;
pub mod scan;
pub mod udf;

pub use cdda::AudioCdDriver;
pub use driver::UdfDriver;
