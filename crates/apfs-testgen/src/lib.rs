//! # apfs-testgen
//!
//! Deterministic generator of synthetic APFS container images for testing BringItBack.
//!
//! Images use 4 KiB blocks and contain valid Fletcher-64 checksums, an optional GPT, a
//! container superblock with a checkpoint descriptor ring and data ring (checkpoint maps,
//! space manager, reaper), container and volume object maps, volume superblocks and
//! multi-level file-system B-trees. Every write uses a bump allocator that never reuses
//! blocks, so data from older transactions remains physically present on disk, exactly
//! the situation a recovery tool must handle.
//!
//! [`fixtures`] provides ready-made scenarios (nested folders and fragmented files,
//! multiple checkpoints, orphaned leaves, quick-formatted disks, corrupted object maps
//! and bad sectors).

#![forbid(unsafe_code)]
#![allow(clippy::new_without_default)]

pub mod builder;
mod encode;
pub mod faulty;
pub mod fixtures;
pub mod fs;
pub mod gpt;

pub use builder::{BuilderOptions, CommitInfo, ContainerBuilder, TreeLayout};
pub use encode::{random_bytes, Prng};
pub use faulty::FaultyBlockDevice;
pub use fixtures::Fixture;
pub use fs::{ExtentModel, Layout, VolumeBuilder};
