//! # bib-raid
//!
//! Read-only assembly of multi-device storage for BringItBack:
//!
//! - [`md`]: Linux software RAID (`mdadm` superblocks 0.90, 1.0, 1.1, 1.2) with RAID 0,
//!   1, 4, 5, 6, 10 and linear arrays, automatic assembly and degraded operation.
//! - [`lvm`]: Linux LVM2 (PV labels, metadata areas, VG text metadata, linear and
//!   striped LVs spanning several PVs).
//! - [`apple`]: AppleRAID stripe/mirror/concat sets and Core Storage PV headers and
//!   logical volume maps (including two-disk Fusion Drives).
//! - [`ldm`]: Windows dynamic disks (simple, spanned, striped, mirrored, RAID-5 volumes).
//! - [`spaces`]: Windows Storage Spaces slab layouts (simple, mirror, parity).
//! - [`engine`]: the shared striping/parity engine ([`RaidArrayDevice`]) and extent
//!   mapper ([`LinearDevice`]), usable directly with manually entered parameters when the
//!   on-disk metadata is lost.
//!
//! Every assembled array and volume is an `Arc<dyn BlockDevice>`, so filesystem drivers
//! and the carver run on top of it unchanged. Nothing here writes to a member device;
//! sizes read from disk are bounded before allocation.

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

pub mod apple;
pub mod engine;
pub mod error;
mod gf;
pub mod ldm;
pub mod lvm;
pub mod md;
pub mod spaces;
mod util;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

pub use engine::{
    ConcatPart, Extent, LinearDevice, ParityLayout, Raid10Layout, RaidArrayDevice, RaidGeometry,
    RaidLevel, RaidMember,
};
pub use error::{RaidError, Result};
pub use lvm::LvmVolumeDevice;

/// Which multi-device format a single device belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MemberKind {
    /// Linux md RAID member.
    Md,
    /// LVM2 physical volume.
    LvmPv,
    /// AppleRAID member.
    AppleRaid,
    /// Core Storage physical volume.
    CoreStorage,
    /// Windows dynamic disk.
    Ldm,
    /// Storage Spaces pool member partition.
    StorageSpaces,
}

/// Identifies the multi-device metadata on `dev`, if any.
pub fn probe_member(dev: &dyn BlockDevice) -> Option<MemberKind> {
    if md::read_md_superblock(dev).is_some() {
        Some(MemberKind::Md)
    } else if lvm::read_pv_label(dev).is_some() {
        Some(MemberKind::LvmPv)
    } else if apple::read_corestorage_pv(dev).is_some() {
        Some(MemberKind::CoreStorage)
    } else if apple::read_apple_raid_member(dev).is_some() {
        Some(MemberKind::AppleRaid)
    } else if ldm::read_privhead(dev).is_some() {
        Some(MemberKind::Ldm)
    } else if spaces::is_storage_spaces_member(dev) {
        Some(MemberKind::StorageSpaces)
    } else {
        None
    }
}

/// One volume produced by [`assemble_all`].
#[derive(Debug, Clone)]
pub struct AssembledVolume {
    /// Format that produced it.
    pub kind: MemberKind,
    /// Display name (`md/host:md0`, `vg0/root`, `Volume1`, ...).
    pub name: String,
    /// UUID of the array / LV / set, if any.
    pub uuid: String,
    /// The readable volume, or why it is unavailable.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
    /// Non-fatal problems (degraded, stale members, missing PVs, ...).
    pub warnings: Vec<String>,
}

/// Assembles every md array, LVM logical volume, AppleRAID set and LDM volume that can
/// be found on `devs`. Core Storage and Storage Spaces need an explicit map (see
/// [`apple::open_corestorage_lv`] and [`spaces::open_storage_space`]).
///
/// Raw md members are not probed for the other formats: an md 0.90 / 1.0 superblock
/// sits at the end of the device, so a RAID 1 member (or the first member of a RAID 0
/// / 5) also shows the LVM label of the PV *inside* the array, which would otherwise
/// produce bogus volume groups reading raw member bytes. LVM is instead probed on the
/// assembled md arrays too (LVM-on-md).
pub fn assemble_all(devs: &[Arc<dyn BlockDevice>]) -> Vec<AssembledVolume> {
    let mut out = Vec::new();
    let plain: Vec<Arc<dyn BlockDevice>> = devs
        .iter()
        .filter(|d| md::read_md_superblock(&***d).is_none())
        .cloned()
        .collect();
    let mut lvm_devs = plain.clone();
    for a in md::assemble_md(devs) {
        if let Ok(d) = &a.device {
            lvm_devs.push(d.clone());
        }
        out.push(AssembledVolume {
            kind: MemberKind::Md,
            name: format!("md/{}", a.name),
            uuid: a.uuid,
            device: a.device,
            warnings: a.warnings,
        });
    }
    let devs = &plain;
    for vg in lvm::assemble_lvm(&lvm_devs) {
        for lv in vg.lvs {
            out.push(AssembledVolume {
                kind: MemberKind::LvmPv,
                name: format!("{}/{}", vg.name, lv.name),
                uuid: lv.uuid,
                device: lv.device.map(|d| d as Arc<dyn BlockDevice>),
                warnings: vg.warnings.clone(),
            });
        }
    }
    for s in apple::assemble_apple_raid(devs) {
        out.push(AssembledVolume {
            kind: MemberKind::AppleRaid,
            name: s.info.set_name.clone(),
            uuid: s.info.set_uuid.clone(),
            device: s.device,
            warnings: s
                .missing
                .iter()
                .map(|m| format!("member {m} missing"))
                .chain(s.warnings.iter().cloned())
                .collect(),
        });
    }
    for g in ldm::assemble_ldm(devs) {
        for v in g.volumes {
            out.push(AssembledVolume {
                kind: MemberKind::Ldm,
                name: v.name,
                uuid: g.guid.clone(),
                device: v.device,
                warnings: g.warnings.clone(),
            });
        }
    }
    out
}
