//! Apple software RAID (AppleRAID) and Core Storage (Fusion Drive, legacy FileVault 2).
//!
//! **AppleRAID** members carry a 4 KiB header in the last 4 KiB-aligned block of the
//! member: the `AppleRAIDHeader` signature, set and member UUID strings, the member data
//! size (big-endian) and an XML property list with the set layout (`AppleRAID-LevelName`
//! = `Stripe`, `Mirror` or `Concat`, `AppleRAID-ChunkSize`, `AppleRAID-ChunkCount`,
//! `AppleRAID-Members`). Array data starts at offset 0 of every member.
//!
//! **Core Storage** physical volumes start with a 512-byte volume header (`CS` at byte 88,
//! block type 0x0010, CRC-32C checksum) naming the PV and logical volume group UUIDs,
//! block size and metadata block locations. The logical-to-physical block map of a
//! logical volume lives in Core Storage's (always encrypted) metadata transactions; this
//! crate parses the volume headers and serves a logical volume from an explicit
//! [`CoreStorageMap`] (for example one recovered by an external tool or by scanning),
//! including Fusion Drive maps that interleave blocks of an SSD and an HDD PV. Decoding
//! the encrypted metadata records themselves is not implemented.

use std::collections::BTreeMap;
use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::engine::{Extent, LinearDevice, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember};
use crate::error::{RaidError, Result};
use crate::util::{array, be64, crc32c_raw, le16, le32, le64, read_vec, text, uuid_text};

/// AppleRAID header signature.
pub const APPLE_RAID_SIGNATURE: &[u8; 15] = b"AppleRAIDHeader";
/// AppleRAID header size.
pub const APPLE_RAID_HEADER_SIZE: u64 = 4096;

/// AppleRAID set layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppleRaidLevel {
    /// RAID 0.
    Stripe,
    /// RAID 1.
    Mirror,
    /// Concatenation.
    Concat,
}

/// One AppleRAID member header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleRaidMember {
    /// Set UUID.
    pub set_uuid: String,
    /// This member's UUID.
    pub member_uuid: String,
    /// Set name.
    pub set_name: String,
    /// Layout.
    pub level: AppleRaidLevel,
    /// Chunk size in bytes.
    pub chunk_size: u64,
    /// Chunks of array data on this member.
    pub chunk_count: u64,
    /// Member UUIDs in set order.
    pub members: Vec<String>,
    /// Sequence number (higher = newer).
    pub sequence: u64,
    /// Offset of the header on the member.
    pub header_offset: u64,
}

impl AppleRaidMember {
    /// Bytes of array data on this member.
    pub fn data_size(&self) -> u64 {
        self.chunk_size.saturating_mul(self.chunk_count)
    }
}

/// Offset of the AppleRAID header on a member of `len` bytes.
pub fn apple_raid_header_offset(len: u64) -> Option<u64> {
    (len / APPLE_RAID_HEADER_SIZE * APPLE_RAID_HEADER_SIZE).checked_sub(APPLE_RAID_HEADER_SIZE)
}

/// Reads the AppleRAID header of `dev`.
pub fn read_apple_raid_member(dev: &dyn BlockDevice) -> Option<AppleRaidMember> {
    let off = apple_raid_header_offset(dev.len())?;
    let h = read_vec(dev, off, APPLE_RAID_HEADER_SIZE as usize).ok()?;
    if h.get(..15)? != APPLE_RAID_SIGNATURE {
        return None;
    }
    let set_uuid = text(h.get(16..80)?);
    let member_uuid = text(h.get(80..144)?);
    let size = be64(&h, 144)?;
    let xml = h.get(152..)?;
    let end = xml.iter().position(|&c| c == 0).unwrap_or(xml.len());
    let v = plist::Value::from_reader_xml(std::io::Cursor::new(xml.get(..end)?)).ok()?;
    let d = v.as_dictionary()?;
    let s = |k: &str| {
        d.get(k)
            .and_then(plist::Value::as_string)
            .map(str::to_string)
    };
    let n = |k: &str| {
        d.get(k).and_then(|x| {
            x.as_unsigned_integer()
                .or_else(|| x.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
        })
    };
    let level = match s("AppleRAID-LevelName")?.as_str() {
        "Stripe" => AppleRaidLevel::Stripe,
        "Mirror" => AppleRaidLevel::Mirror,
        "Concat" => AppleRaidLevel::Concat,
        _ => return None,
    };
    let chunk_size = n("AppleRAID-ChunkSize").unwrap_or(32 * 1024);
    let chunk_count = n("AppleRAID-ChunkCount").unwrap_or(size / chunk_size.max(1));
    let members = d
        .get("AppleRAID-Members")
        .and_then(plist::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_string().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(AppleRaidMember {
        set_uuid: s("AppleRAID-SetUUID").unwrap_or(set_uuid),
        member_uuid: s("AppleRAID-MemberUUID").unwrap_or(member_uuid),
        set_name: s("AppleRAID-SetName").unwrap_or_default(),
        level,
        chunk_size,
        chunk_count,
        members,
        sequence: n("AppleRAID-SequenceNumber").unwrap_or(0),
        header_offset: off,
    })
}

type MemberDev = (AppleRaidMember, Arc<dyn BlockDevice>);

/// An assembled AppleRAID set.
#[derive(Debug, Clone)]
pub struct AppleRaidSet {
    /// Freshest member header.
    pub info: AppleRaidMember,
    /// Member UUIDs that were not found.
    pub missing: Vec<String>,
    /// Non-fatal problems (stale members, ...).
    pub warnings: Vec<String>,
    /// The readable set, or why it could not be assembled.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
}

/// Groups `devs` into AppleRAID sets and assembles each one.
pub fn assemble_apple_raid(devs: &[Arc<dyn BlockDevice>]) -> Vec<AppleRaidSet> {
    let mut groups: BTreeMap<String, Vec<MemberDev>> = BTreeMap::new();
    for d in devs {
        if let Some(m) = read_apple_raid_member(&**d) {
            groups
                .entry(m.set_uuid.clone())
                .or_default()
                .push((m, d.clone()));
        }
    }
    let mut out = Vec::new();
    for (_, group) in groups {
        let Some(info) = group
            .iter()
            .max_by_key(|(m, _)| m.sequence)
            .map(|(m, _)| m.clone())
        else {
            continue;
        };
        let order = if info.members.is_empty() {
            group.iter().map(|(m, _)| m.member_uuid.clone()).collect()
        } else {
            info.members.clone()
        };
        // Several headers may claim one member UUID (a re-added disk, an old clone):
        // take the freshest.
        let mut slots: Vec<Option<(AppleRaidMember, Arc<dyn BlockDevice>)>> = order
            .iter()
            .map(|u| {
                group
                    .iter()
                    .filter(|(m, _)| &m.member_uuid == u)
                    .max_by_key(|(m, _)| m.sequence)
                    .cloned()
            })
            .collect();
        let missing: Vec<String> = order
            .iter()
            .zip(&slots)
            .filter(|(_, s)| s.is_none())
            .map(|(u, _)| u.clone())
            .collect();
        let mut warnings = Vec::new();
        for (m, _) in slots.iter().flatten() {
            if m.sequence < info.sequence {
                warnings.push(if info.level == AppleRaidLevel::Mirror {
                    format!(
                        "member {} is stale (sequence {} < {}): read only when no current \
                         mirror copy can serve the data",
                        m.member_uuid, m.sequence, info.sequence
                    )
                } else {
                    format!(
                        "member {} is stale (sequence {} < {}): its data may be out of date",
                        m.member_uuid, m.sequence, info.sequence
                    )
                });
            }
        }
        if info.level == AppleRaidLevel::Mirror {
            // Every mirror member holds a full copy and the engine reads them in slot
            // order: freshest first, missing slots last.
            slots.sort_by_key(|s| std::cmp::Reverse(s.as_ref().map(|(m, _)| m.sequence)));
        }
        let device = build_apple_set(&info, slots).map_err(|e| e.to_string());
        out.push(AppleRaidSet {
            info,
            missing,
            warnings,
            device,
        });
    }
    out
}

fn build_apple_set(
    info: &AppleRaidMember,
    slots: Vec<Option<(AppleRaidMember, Arc<dyn BlockDevice>)>>,
) -> Result<Arc<dyn BlockDevice>> {
    Ok(match info.level {
        AppleRaidLevel::Concat => Arc::new(LinearDevice::concat(
            slots
                .into_iter()
                .map(|s| s.map(|(m, d)| (d, 0, m.data_size())))
                .collect(),
        )?),
        AppleRaidLevel::Stripe | AppleRaidLevel::Mirror => {
            let level = if info.level == AppleRaidLevel::Stripe {
                RaidLevel::Raid0
            } else {
                RaidLevel::Raid1
            };
            let geom = RaidGeometry::new(level, slots.len() as u32, info.chunk_size)
                .with_member_size(info.data_size());
            let members = slots
                .into_iter()
                .map(|s| {
                    s.map(|(m, d)| RaidMember {
                        dev: d,
                        data_offset: 0,
                        data_size: Some(m.data_size()),
                    })
                })
                .collect();
            Arc::new(RaidArrayDevice::new(geom, members)?)
        }
    })
}

/// Builds an AppleRAID header (test fixtures only).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) fn build_apple_raid_header(m: &AppleRaidMember) -> Vec<u8> {
    let mut h = vec![0u8; APPLE_RAID_HEADER_SIZE as usize];
    h[..15].copy_from_slice(APPLE_RAID_SIGNATURE);
    h[16..16 + m.set_uuid.len()].copy_from_slice(m.set_uuid.as_bytes());
    h[80..80 + m.member_uuid.len()].copy_from_slice(m.member_uuid.as_bytes());
    h[144..152].copy_from_slice(&m.data_size().to_be_bytes());
    let mut d = plist::Dictionary::new();
    d.insert("AppleRAID-SetUUID".into(), m.set_uuid.clone().into());
    d.insert("AppleRAID-MemberUUID".into(), m.member_uuid.clone().into());
    d.insert("AppleRAID-SetName".into(), m.set_name.clone().into());
    let lvl = match m.level {
        AppleRaidLevel::Stripe => "Stripe",
        AppleRaidLevel::Mirror => "Mirror",
        AppleRaidLevel::Concat => "Concat",
    };
    d.insert("AppleRAID-LevelName".into(), lvl.into());
    d.insert(
        "AppleRAID-ChunkSize".into(),
        plist::Value::Integer(m.chunk_size.into()),
    );
    d.insert(
        "AppleRAID-ChunkCount".into(),
        plist::Value::Integer(m.chunk_count.into()),
    );
    d.insert(
        "AppleRAID-SequenceNumber".into(),
        plist::Value::Integer(m.sequence.into()),
    );
    d.insert(
        "AppleRAID-Members".into(),
        plist::Value::Array(m.members.iter().map(|u| u.clone().into()).collect()),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(d)
        .to_writer_xml(&mut xml)
        .unwrap_or_default();
    h[152..152 + xml.len()].copy_from_slice(&xml);
    h
}

// ---------------------------------------------------------------- Core Storage

/// A Core Storage physical volume header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStoragePv {
    /// Physical volume UUID.
    pub pv_uuid: String,
    /// Logical volume group UUID.
    pub lvg_uuid: String,
    /// Physical volume size in bytes.
    pub pv_size: u64,
    /// Block size in bytes.
    pub block_size: u32,
    /// Metadata size in bytes.
    pub metadata_size: u32,
    /// Block numbers of the four metadata copies.
    pub metadata_blocks: [u64; 4],
    /// Metadata encryption method (2 = AES-XTS).
    pub encryption_method: u32,
    /// Whether the header CRC-32C matched.
    pub checksum_ok: bool,
}

/// Reads the Core Storage volume header at the start of `dev`.
pub fn read_corestorage_pv(dev: &dyn BlockDevice) -> Option<CoreStoragePv> {
    let h = read_vec(dev, 0, 512).ok()?;
    if h.get(88..90)? != b"CS" || le16(&h, 10)? != 0x0010 || le16(&h, 8)? != 1 {
        return None;
    }
    let init = le32(&h, 4)?;
    let checksum_ok = le32(&h, 0)? == crc32c_raw(init, h.get(8..)?);
    let block_size = le32(&h, 96)?;
    if !block_size.is_power_of_two() || !(512..=65_536).contains(&block_size) {
        return None;
    }
    Some(CoreStoragePv {
        pv_uuid: uuid_text(&array::<16>(&h, 304)?),
        lvg_uuid: uuid_text(&array::<16>(&h, 320)?),
        pv_size: le64(&h, 64)?,
        block_size,
        metadata_size: le32(&h, 100)?,
        metadata_blocks: [
            le64(&h, 104)?,
            le64(&h, 112)?,
            le64(&h, 120)?,
            le64(&h, 128)?,
        ],
        encryption_method: le32(&h, 172)?,
        checksum_ok,
    })
}

/// One run of a Core Storage logical volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStorageExtent {
    /// First logical block.
    pub logical_block: u64,
    /// Number of blocks.
    pub block_count: u64,
    /// Index of the PV (in the order given to [`open_corestorage_lv`]; on a Fusion Drive
    /// 0 is usually the SSD and 1 the HDD).
    pub pv_index: u16,
    /// First physical block on that PV.
    pub physical_block: u64,
}

/// Logical-to-physical map of one Core Storage logical volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStorageMap {
    /// Block size in bytes.
    pub block_size: u64,
    /// Logical volume size in bytes.
    pub lv_size: u64,
    /// Runs (any order).
    pub extents: Vec<CoreStorageExtent>,
}

/// Serves a Core Storage logical volume from its block map and PVs (`None` = missing
/// PV: its blocks fail to read). Unmapped blocks read as zeros.
pub fn open_corestorage_lv(
    map: &CoreStorageMap,
    pvs: &[Option<Arc<dyn BlockDevice>>],
) -> Result<LinearDevice> {
    let bs = map.block_size;
    if bs == 0 || !bs.is_power_of_two() {
        return Err(RaidError::InvalidGeometry("Core Storage block size".into()));
    }
    let mut ext = Vec::with_capacity(map.extents.len() + 1);
    for e in &map.extents {
        let idx = usize::from(e.pv_index);
        if idx >= pvs.len() {
            return Err(RaidError::InvalidGeometry(format!(
                "PV index {idx} out of range"
            )));
        }
        let logical = e.logical_block.checked_mul(bs).ok_or_else(overflow)?;
        let len = e.block_count.checked_mul(bs).ok_or_else(overflow)?;
        if logical.saturating_add(len) > map.lv_size {
            return Err(RaidError::InvalidGeometry(
                "extent beyond the LV size".into(),
            ));
        }
        ext.push(Extent {
            logical,
            len,
            dev: pvs.get(idx).cloned().flatten(),
            physical: e.physical_block.checked_mul(bs).ok_or_else(overflow)?,
        });
    }
    // Trailing unmapped blocks read as zeros.
    Ok(LinearDevice::new(ext)?.with_len(map.lv_size))
}

fn overflow() -> RaidError {
    RaidError::InvalidGeometry("Core Storage extent overflows".into())
}
