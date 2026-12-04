//! Windows Storage Spaces.
//!
//! Each pool member holds a GPT partition of type
//! [`STORAGE_SPACES_PARTITION_TYPE`] whose first sector starts with the `SPACEDB `
//! signature; the pool database itself (disk, space and slab records) is undocumented
//! and is **not** decoded here. What this module provides is the part that is well
//! understood and needed once a slab map is known (from the pool database, a recovery
//! tool's export, or manual reconstruction):
//!
//! * A space is divided into **slab groups**. Each group holds `columns` columns, each
//!   column being one slab (256 MiB by default) per copy, possibly on different disks.
//! * Data is striped across the columns with the space's **interleave** (256 KiB by
//!   default).
//! * **Simple** spaces stripe; **mirror** spaces keep 2 or 3 copies of every column
//!   (the first readable copy is used); **parity** spaces rotate one parity column per
//!   stripe (RAID 5; the rotation is configurable because Microsoft has not documented
//!   it).
//!
//! [`open_storage_space`] turns such a layout into a readable device.

use std::sync::Arc;

use bib_io::{BlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Extent, LinearDevice, ParityLayout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::util::read_vec;

/// GPT partition type of a Storage Spaces pool member
/// (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`).
pub const STORAGE_SPACES_PARTITION_TYPE: &str = "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D";
/// Signature at the start of a pool member's metadata partition.
pub const SPACEDB_SIGNATURE: &[u8; 8] = b"SPACEDB ";
/// Default slab size.
pub const DEFAULT_SLAB_SIZE: u64 = 256 << 20;
/// Default interleave.
pub const DEFAULT_INTERLEAVE: u64 = 256 << 10;

/// `true` if `dev` (a Storage Spaces partition) starts with the pool database signature.
pub fn is_storage_spaces_member(dev: &dyn BlockDevice) -> bool {
    read_vec(dev, 0, 8).is_ok_and(|b| b == SPACEDB_SIGNATURE)
}

/// Resiliency of a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resiliency {
    /// Striping only.
    Simple,
    /// Two- or three-way mirror (copies per column).
    Mirror,
    /// Single parity.
    Parity,
}

/// Where one slab lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabLocation {
    /// Pool disk index (into the device list given to [`open_storage_space`]).
    pub disk: usize,
    /// Byte offset of the slab on that disk.
    pub offset: u64,
}

/// One slab group: `columns[c][copy]` (`None` = slab lost).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabGroup {
    /// Slab of every copy of every column.
    pub columns: Vec<Vec<Option<SlabLocation>>>,
}

/// Layout of one storage space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpaceLayout {
    /// Resiliency.
    pub resiliency: Resiliency,
    /// Interleave (stripe unit) in bytes.
    pub interleave: u64,
    /// Slab size in bytes.
    pub slab_size: u64,
    /// Parity rotation for parity spaces.
    pub parity: ParityLayout,
    /// Slab groups in logical order.
    pub groups: Vec<SlabGroup>,
}

/// Builds a readable device for a storage space.
pub fn open_storage_space(
    layout: &StorageSpaceLayout,
    disks: &[Option<Arc<dyn BlockDevice>>],
) -> Result<LinearDevice> {
    let slab = layout.slab_size;
    if slab == 0 || layout.interleave == 0 || (slab / layout.interleave) * layout.interleave != slab
    {
        return Err(RaidError::InvalidGeometry(
            "slab size must be a non-zero multiple of the interleave".into(),
        ));
    }
    let open_slab = |loc: &Option<SlabLocation>| -> Option<Arc<dyn BlockDevice>> {
        let l = (*loc)?;
        let d = disks.get(l.disk)?.as_ref()?;
        Some(Arc::new(SliceBlockDevice::new(d.clone(), l.offset, slab)))
    };
    let mut extents = Vec::with_capacity(layout.groups.len());
    let mut logical = 0u64;
    for (gi, g) in layout.groups.iter().enumerate() {
        let n = g.columns.len();
        if n == 0 {
            return Err(RaidError::InvalidGeometry(format!(
                "slab group {gi} has no columns"
            )));
        }
        // Each column: the first copy, or a RAID 1 of all copies.
        let mut cols: Vec<Option<RaidMember>> = Vec::with_capacity(n);
        for copies in &g.columns {
            let devs: Vec<Option<RaidMember>> = copies
                .iter()
                .map(|c| open_slab(c).map(|d| RaidMember::new(d, 0)))
                .collect();
            let col: Option<Arc<dyn BlockDevice>> = match (layout.resiliency, devs.len()) {
                (Resiliency::Mirror, k) if k > 1 => {
                    let geom =
                        RaidGeometry::new(RaidLevel::Raid1, k as u32, 0).with_member_size(slab);
                    RaidArrayDevice::new(geom, devs)
                        .ok()
                        .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                }
                _ => devs.into_iter().flatten().next().map(|m| m.dev),
            };
            cols.push(col.map(|d| RaidMember::new(d, 0)));
        }
        let level = match layout.resiliency {
            Resiliency::Parity => RaidLevel::Raid5,
            _ if n == 1 => RaidLevel::Raid1,
            _ => RaidLevel::Raid0,
        };
        let chunk = if level == RaidLevel::Raid1 {
            0
        } else {
            layout.interleave
        };
        let geom = RaidGeometry::new(level, n as u32, chunk)
            .with_parity(layout.parity)
            .with_member_size(slab);
        let dev: Option<Arc<dyn BlockDevice>> = match RaidArrayDevice::new(geom, cols) {
            Ok(d) => Some(Arc::new(d)),
            Err(RaidError::TooManyMissing { .. }) => None,
            Err(e) => return Err(e),
        };
        let len = geom.array_size(slab);
        extents.push(Extent {
            logical,
            len,
            dev,
            physical: 0,
        });
        logical += len;
    }
    LinearDevice::new(extents)
}
