//! # bib-carver
//!
//! A single-pass, memory-safe raw file signature carving engine.
//!
//! The carver walks a byte source (a disk image, a raw block device or an
//! in-memory buffer) block by block, dispatches each candidate position on its
//! first byte to a small set of format detectors, and validates every hit
//! structurally (segment, chunk, box, page or frame walking) so that the
//! reported size is the real end of the file rather than a guess. Hits are
//! delivered through a streaming callback as soon as they are validated, which
//! lets a UI show recoverable files while the scan is still running.
//!
//! It is designed for two roles inside BringItBack:
//!
//! * early, DMDE-style discovery of raw files while a drive is being scanned;
//! * fallback recovery when filesystem metadata (B-trees, inodes, MFT records,
//!   extents) has been destroyed and only file content survives.
//!
//! Hits that overlap extents already recovered from filesystem metadata can be
//! flagged or filtered with an [`ExtentIndex`].
//!
//! The *Pro Pack* modules build on the same [`ReadAt`] sources:
//! [`raw_thumb`] (embedded RAW previews), [`archive_peek`] (ZIP, TAR and
//! gzip listings, and bounded ZIP member extraction), [`sqlite_carve`] (deleted SQLite rows, including `-wal`
//! frames), [`search`] (raw text/hex search), [`custom_rules`] (user
//! signatures plugged into [`CarveConfig::custom_rules`]),
//! [`camera_video`] (reassembly of fragmented, interleaved camera videos),
//! [`mpeg_video`] (reassembly of optical disc and camcorder MPEG-1/2 clips),
//! [`repair`] (best-effort repair of truncated JPEGs and unfinalized MP4/MOV
//! recordings on export) and [`raster_preview`] (pure-Rust PNG previews of
//! TIFF, BMP, WebP, HDR, EXR and PSD files, and embedded HEIC/AVIF
//! thumbnails, for webviews that cannot render them). [`validate`] checks
//! that a recovered JPEG, PNG, MP4/MOV/CR3/HEIC, PDF, ZIP package or SQLite
//! database is structurally decodable, not just correctly headed.
//!
//! Any [`bib_io::BlockDevice`] is a carving source: `dyn BlockDevice` implements
//! [`ReadAt`] (so `&dyn BlockDevice` and `Arc<dyn BlockDevice>` can be passed
//! directly) and [`DeviceSource`] wraps a concrete device.
//!
//! ```
//! use bib_carver::{CarveConfig, Carver};
//!
//! let mut disk = vec![0u8; 64 * 1024];
//! // A minimal SQLite header: one 4 KiB page.
//! let mut page = vec![0u8; 4096];
//! page[..16].copy_from_slice(b"SQLite format 3\0");
//! page[16..18].copy_from_slice(&4096u16.to_be_bytes());
//! page[18] = 1;
//! page[19] = 1;
//! page[21] = 64;
//! page[22] = 32;
//! page[23] = 32;
//! page[24..28].copy_from_slice(&7u32.to_be_bytes());
//! page[28..32].copy_from_slice(&1u32.to_be_bytes());
//! page[56..60].copy_from_slice(&1u32.to_be_bytes());
//! page[92..96].copy_from_slice(&7u32.to_be_bytes());
//! page[100] = 0x0D;
//! disk[8192..12288].copy_from_slice(&page);
//!
//! let carver = Carver::new();
//! let config = CarveConfig::default();
//! let mut found = Vec::new();
//! carver
//!     .carve_stream(disk.as_slice(), &config, |hit| found.push(hit), |_| {})
//!     .unwrap();
//! assert_eq!(found.len(), 1);
//! assert_eq!(found[0].offset, 8192);
//! assert_eq!(found[0].size, 4096);
//! assert_eq!(found[0].extension, "sqlite");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod archive_peek;
pub mod auto_name;
pub mod bmff;
pub mod camera_video;
mod config;
mod crc;
pub mod custom_rules;
mod dedup;
mod engine;
pub mod mkv_preview;
pub mod mpeg_video;
pub mod phash;
pub mod raster_preview;
pub mod raw_thumb;
mod reader;
pub mod repair;
pub mod search;
mod signatures;
mod source;
pub mod sqlite_carve;
mod types;
mod util;
pub mod validate;

pub use config::{CarveConfig, OverlapPolicy};
pub use dedup::{ExtentIndex, ExtentRange};
pub use engine::{Carver, carve, carve_stream};
pub use reader::{DeviceSource, ReadAt, read_full_at};
pub use types::{
    CarveProgress, CarveSummary, CarvedFile, CategorySet, Confidence, FileCategory, SignatureKind,
};
pub use validate::{PayloadValidation, validate_payload};
