//! # fs-fat
//!
//! Read-only, corruption-tolerant FAT12 / FAT16 / FAT32 and exFAT parsing written for data
//! recovery, and BringItBack's [`bib_fs::FilesystemDriver`] for them ([`FatDriver`]).
//!
//! Every on-disk value is untrusted: parsing is bounds-checked, cluster chains are
//! protected against cycles and out-of-range links, and every loop, allocation and
//! directory recursion is bounded. The crate never writes to the device.
//!
//! What the driver recovers:
//!
//! * **Live trees** of FAT12/16/32 (VFAT long names, 8.3 names with NT case flags,
//!   creation / modification / access times) and exFAT (UTF-16 names, UTC offsets,
//!   10 ms increments, `NoFatChain` contiguous files).
//! * **Deleted entries** still described by directory metadata
//!   ([`bib_fs::EntrySource::DeletedFast`]): FAT `0xE5` entries with their deleted VFAT
//!   long names re-attached by checksum, exFAT entry sets whose `InUse` bits were
//!   cleared, and whole deleted directory trees. Content extents are rebuilt from intact
//!   cluster chains when present and from contiguous allocation otherwise, then scored
//!   against the allocation map (the FAT itself, or the exFAT allocation bitmap).
//! * **Orphaned directories** in free space ([`bib_fs::ScanMode::DeepMetadata`] and
//!   above, [`bib_fs::EntrySource::DeletedOrphan`]): directory clusters of quick-formatted
//!   volumes or of deleted parents, placed under [`bib_fs::ORPHAN_DIR`]. Lost boot sectors
//!   of earlier formats (and, without one, the cluster geometry inferred from `.`
//!   self-references) are used to map their cluster numbers back to the device.
//! * **Damaged boot regions**: the FAT32 backup boot sector and the exFAT backup boot
//!   region are used when the primary is zeroed or damaged, and the second FAT copy when
//!   the first is damaged.
//!
//! Layering:
//! - [`geometry`]: the cluster geometry shared by every flavour.
//! - [`bpb`], [`exfat_boot`]: boot sector parsing (FAT BPB/EBPB, exFAT boot region).
//! - [`table`]: FAT tables (all widths) and chain walking.
//! - [`fat_dir`], [`exfat_dir`]: directory entry parsing, deleted-name stitching.
//! - [`volume`]: an opened volume (boot sector, FAT, allocation map, metadata).
//! - [`driver`]: the [`bib_fs`] driver ([`FatDriver`]) with scanning and the deep sweep.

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

pub mod bpb;
pub mod driver;
pub mod exfat_boot;
pub mod exfat_dir;
pub mod fat_dir;
pub mod geometry;
pub(crate) mod le;
mod scan;
mod sweep;
pub mod table;
pub mod volume;

pub use driver::FatDriver;
pub use geometry::{Geometry, RootLocation};
pub use volume::{Flavor, Volume};
