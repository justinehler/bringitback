//! # fs-apfs
//!
//! Read-only, panic-free parsing of Apple File System (APFS) containers, written for
//! data recovery, and BringItBack's APFS [`bib_fs::FilesystemDriver`] ([`ApfsDriver`]). Every structure read from disk is treated as untrusted: all parsing is
//! bounds-checked, B-tree traversal is protected against cycles and runaway depth, and
//! object checksums (Fletcher-64) are verified before structures are trusted.
//!
//! The crate never writes to the underlying device.
//!
//! Layering:
//! - [`io`]: block devices (re-exported from `bib-io`).
//! - [`checksum`], [`gpt`], [`types`]: on-disk formats from the Apple File System Reference
//!   (GPT parsing itself lives in `bib-partitions`).
//! - [`btree`], [`omap`]: generic B-tree reader and object map resolver.
//! - [`container`], [`volume`]: high-level container, checkpoint, snapshot, volume and
//!   file APIs.
//! - [`spaceman`], [`decmpfs`]: allocation bitmaps (with free queues) and
//!   transparent compression (zlib; LZVN and LZFSE via `bib_io::codec`).
//! - [`crypto`], [`keybag`]: AES-XTS / RFC 3394 / PBKDF2 and the container and volume
//!   keybags of APFS native encryption.
//! - [`carve`], [`recover`]: orphaned-metadata carving and deleted-file reconstruction.
//! - [`driver`]: the [`bib_fs`] driver implementation ([`ApfsDriver`]).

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

pub mod btree;
pub mod carve;
pub mod checksum;
pub mod container;
pub mod crypto;
pub mod decmpfs;
pub mod driver;
pub mod error;
pub mod gpt;
pub mod keybag;
pub mod lru;
pub use bib_io::device as io;
pub mod omap;
pub mod recover;
pub mod spaceman;
pub mod types;
pub(crate) mod util;
pub mod volume;

pub use btree::{BTree, BTreeNode, NodeErrors, NodeSource, Walk};
pub use container::{ApfsContainer, CheckpointInfo, ContainerLocation, OpenOptions};
pub use driver::ApfsDriver;
pub use error::{Error, Result};
pub use io::{
    BlockDevice, FileBlockDevice, MemoryBlockDevice, SliceBlockDevice, TolerantBlockDevice,
};
pub use omap::{Omap, OmapMapping};
pub use volume::{ApfsVolume, DirEntry, FileReader, Inode};
