//! Linux software RAID (`mdadm`) superblocks and array assembly.
//!
//! Superblock formats:
//!
//! | version | location on each member                         |
//! |---------|--------------------------------------------------|
//! | 0.90    | last 64 KiB-aligned 64 KiB block, 4 KiB          |
//! | 1.0     | 8–12 KiB before the end (4 KiB aligned)          |
//! | 1.1     | offset 0                                         |
//! | 1.2     | offset 4 KiB                                     |
//!
//! [`assemble_md`] groups members by array UUID, orders them by role, prefers the copy
//! with the highest event count, and builds a [`RaidArrayDevice`] (or a [`LinearDevice`]
//! for md linear). Arrays whose metadata is gone can still be opened by passing a
//! [`RaidGeometry`] and member list to [`RaidArrayDevice::new`] directly.

use std::collections::BTreeMap;
use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::engine::{
    LinearDevice, ParityLayout, Raid10Layout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::util::{array, be32, le16, le32, le64, read_vec, text, uuid_text};

/// md superblock magic.
pub const MD_MAGIC: u32 = 0xA92B_4EFC;

/// md 1.x `feature_map` bits (`include/uapi/linux/raid/md_p.h`).
pub mod feature {
    /// `recovery_offset` is valid: the member is being rebuilt and only data before
    /// it is in sync.
    pub const RECOVERY_OFFSET: u32 = 0x2;
    /// A reshape (level / layout / chunk / disk-count change) is in progress.
    pub const RESHAPE_ACTIVE: u32 = 0x4;
    /// The member is a replacement for another member with the same role.
    pub const REPLACEMENT: u32 = 0x10;
}

/// Superblock format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MdVersion {
    /// 0.90 (end of device, native endian).
    V0_90,
    /// 1.0 (end of device).
    V1_0,
    /// 1.1 (start of device).
    V1_1,
    /// 1.2 (4 KiB from the start).
    V1_2,
}

/// One member's superblock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdSuperblock {
    /// Format version.
    pub version: MdVersion,
    /// Byte offset of the superblock on the member.
    pub sb_offset: u64,
    /// Array UUID.
    pub array_uuid: String,
    /// Array name (1.x only).
    pub name: String,
    /// md level (-1 linear, 0, 1, 4, 5, 6, 10).
    pub level: i32,
    /// md layout word.
    pub layout: u32,
    /// Chunk size in bytes.
    pub chunk_size: u64,
    /// Number of member slots.
    pub raid_disks: u32,
    /// This member's role (slot), `None` for spares and faulty members.
    pub role: Option<u32>,
    /// Byte offset of array data on this member.
    pub data_offset: u64,
    /// Bytes of array data on this member.
    pub data_size: u64,
    /// Event counter (higher = more recent).
    pub events: u64,
    /// Creation time (seconds since the epoch).
    pub ctime: u64,
    /// Whether the superblock checksum matched.
    pub checksum_ok: bool,
    /// Member device UUID (1.x only).
    pub device_uuid: Option<String>,
    /// 1.x `feature_map` (0 for 0.90).
    #[serde(default)]
    pub feature_map: u32,
    /// Bytes of this member's data area (from `data_offset`) that are in sync while
    /// it is being rebuilt (`MD_FEATURE_RECOVERY_OFFSET`); `None` when fully in sync.
    #[serde(default)]
    pub recovery_offset: Option<u64>,
    /// Array sector reached by an active reshape (`MD_FEATURE_RESHAPE_ACTIVE`).
    #[serde(default)]
    pub reshape_position: Option<u64>,
    /// This member's own `data_size` in bytes (1.x; differs between members of an
    /// md RAID 0 built from unequal devices).
    #[serde(default)]
    pub member_data_size: u64,
}

impl MdSuperblock {
    /// The member replaces another one with the same role (`MD_FEATURE_REPLACEMENT`).
    pub fn is_replacement(&self) -> bool {
        self.feature_map & feature::REPLACEMENT != 0
    }

    /// A reshape is in progress (`MD_FEATURE_RESHAPE_ACTIVE`).
    pub fn reshape_active(&self) -> bool {
        self.feature_map & feature::RESHAPE_ACTIVE != 0
    }

    /// The engine level for this superblock.
    pub fn raid_level(&self) -> Result<RaidLevel> {
        Ok(match self.level {
            -1 => RaidLevel::Linear,
            0 => RaidLevel::Raid0,
            1 => RaidLevel::Raid1,
            4 => RaidLevel::Raid4,
            5 => RaidLevel::Raid5,
            6 => RaidLevel::Raid6,
            10 => RaidLevel::Raid10,
            l => return Err(RaidError::Unsupported(format!("md level {l}"))),
        })
    }

    /// The engine geometry described by this superblock.
    pub fn geometry(&self) -> Result<RaidGeometry> {
        let level = self.raid_level()?;
        let mut g = RaidGeometry::new(level, self.raid_disks, self.chunk_size);
        match level {
            RaidLevel::Raid4 => g.parity = ParityLayout::ParityLast,
            RaidLevel::Raid5 | RaidLevel::Raid6 => {
                // RAID 6 layouts 16+ are the "*_6" variants used during conversions.
                g.parity = ParityLayout::from_md(self.layout & 0xF).ok_or_else(|| {
                    RaidError::Unsupported(format!("md parity layout {}", self.layout))
                })?;
                if self.layout >= 16 {
                    return Err(RaidError::Unsupported(format!(
                        "md RAID 6 layout {} (conversion in progress)",
                        self.layout
                    )));
                }
            }
            RaidLevel::Raid10 => {
                if self.layout & 0x2_0000 != 0 {
                    return Err(RaidError::Unsupported("md RAID 10 far sets".into()));
                }
                g.raid10 = Raid10Layout::from_md(self.layout);
            }
            _ => {}
        }
        if self.data_size > 0 {
            g.member_size = Some(self.data_size);
        }
        Ok(g)
    }
}

fn fold(sum: u64) -> u32 {
    ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32
}

fn parse_v1(b: &[u8], sb_offset: u64, version: MdVersion) -> Option<MdSuperblock> {
    if le32(b, 0)? != MD_MAGIC || le32(b, 4)? != 1 {
        return None;
    }
    let max_dev = le32(b, 220)? as usize;
    if max_dev > 1920 {
        return None;
    }
    let csum_len = 256 + max_dev * 2;
    let mut sum = 0u64;
    let body = b.get(..csum_len)?;
    for (i, w) in body.as_chunks::<4>().0.iter().enumerate() {
        if i != 216 / 4 {
            sum += u64::from(u32::from_le_bytes(*w));
        }
    }
    if csum_len % 4 == 2 {
        sum += u64::from(le16(b, csum_len - 2)?);
    }
    let checksum_ok = fold(sum) == le32(b, 216)?;
    let dev_number = le32(b, 160)? as usize;
    let role = le16(b, 256 + dev_number * 2)
        .filter(|&r| r < 0xFF00)
        .map(u32::from);
    let sectors = |o: usize| le64(b, o).map(|v| v.saturating_mul(512));
    let size = sectors(80)?;
    let data_size = sectors(136)?;
    let feature_map = le32(b, 8)?;
    let recovery_offset = (feature_map & feature::RECOVERY_OFFSET != 0)
        .then(|| sectors(152))
        .flatten();
    let reshape_position = (feature_map & feature::RESHAPE_ACTIVE != 0)
        .then(|| sectors(104))
        .flatten();
    Some(MdSuperblock {
        version,
        sb_offset,
        array_uuid: uuid_text(&array::<16>(b, 16)?),
        name: text(b.get(32..64)?),
        level: le32(b, 72)? as i32,
        layout: le32(b, 76)?,
        chunk_size: u64::from(le32(b, 88)?) * 512,
        raid_disks: le32(b, 92)?,
        role,
        data_offset: sectors(128)?,
        data_size: if size > 0 { size } else { data_size },
        events: le64(b, 200)?,
        ctime: le64(b, 64)? & 0xFF_FFFF_FFFF,
        checksum_ok,
        device_uuid: Some(uuid_text(&array::<16>(b, 168)?)),
        feature_map,
        recovery_offset,
        reshape_position,
        member_data_size: data_size,
    })
}

fn parse_v090(b: &[u8], sb_offset: u64) -> Option<MdSuperblock> {
    let big = if le32(b, 0)? == MD_MAGIC {
        false
    } else if be32(b, 0)? == MD_MAGIC {
        true
    } else {
        return None;
    };
    let w = |i: usize| -> Option<u32> {
        if big {
            be32(b, i * 4)
        } else {
            le32(b, i * 4)
        }
    };
    if w(1)? != 0 || w(2)? != 90 {
        return None;
    }
    let mut sum = 0u64;
    for i in 0..1024 {
        if i != 38 {
            sum += u64::from(w(i)?);
        }
    }
    let checksum_ok = fold(sum) == w(38)?;
    let mut uuid = [0u8; 16];
    for (k, word) in [5usize, 13, 14, 15].iter().enumerate() {
        let v = w(*word)?;
        if let Some(d) = uuid.get_mut(k * 4..k * 4 + 4) {
            d.copy_from_slice(&v.to_be_bytes());
        }
    }
    let raid_disks = w(10)?;
    // this_disk descriptor: number, major, minor, raid_disk, state.
    let raid_disk = w(992 + 3)?;
    let state = w(992 + 4)?;
    let active = state & (1 << 1) != 0 && state & 1 == 0;
    let role = (active && raid_disk < raid_disks).then_some(raid_disk);
    let events = if big {
        (u64::from(w(39)?) << 32) | u64::from(w(40)?)
    } else {
        (u64::from(w(40)?) << 32) | u64::from(w(39)?)
    };
    let level = w(7)? as i32;
    let chunk_size = u64::from(w(65)?);
    // `size` (KiB per member) is meaningless for linear arrays: like the kernel's
    // `linear_conf`, each member contributes everything before its superblock, rounded
    // down to the chunk size. Using the whole device would expose the superblock.
    let data_size = if level == -1 {
        sb_offset
            .checked_div(chunk_size)
            .map_or(sb_offset, |c| c * chunk_size)
    } else {
        u64::from(w(8)?) * 1024
    };
    Some(MdSuperblock {
        version: MdVersion::V0_90,
        sb_offset,
        array_uuid: uuid_text(&uuid),
        name: String::new(),
        level,
        layout: w(64)?,
        chunk_size,
        raid_disks,
        role,
        data_offset: 0,
        data_size,
        events,
        ctime: u64::from(w(6)?),
        checksum_ok,
        device_uuid: None,
        feature_map: 0,
        recovery_offset: None,
        reshape_position: None,
        member_data_size: data_size,
    })
}

/// Location of a 0.90 superblock on a device of `len` bytes.
pub fn v090_offset(len: u64) -> Option<u64> {
    (len & !0xFFFF).checked_sub(65_536)
}

/// Location of a 1.0 superblock on a device of `len` bytes.
pub fn v10_offset(len: u64) -> Option<u64> {
    let sectors = (len / 512).checked_sub(16)?;
    Some((sectors & !7) * 512)
}

/// Reads the md superblock of `dev` (1.2, 1.1, 1.0, then 0.90).
pub fn read_md_superblock(dev: &dyn BlockDevice) -> Option<MdSuperblock> {
    let len = dev.len();
    let mut tries = vec![(4096u64, MdVersion::V1_2), (0, MdVersion::V1_1)];
    if let Some(o) = v10_offset(len) {
        tries.push((o, MdVersion::V1_0));
    }
    for (off, ver) in tries {
        let Ok(b) = read_vec(dev, off, 4096) else {
            continue;
        };
        if let Some(sb) = parse_v1(&b, off, ver) {
            return Some(sb);
        }
    }
    let off = v090_offset(len)?;
    let b = read_vec(dev, off, 4096).ok()?;
    parse_v090(&b, off)
}

/// An assembled md array.
#[derive(Debug, Clone)]
pub struct MdArray {
    /// Array UUID.
    pub uuid: String,
    /// Array name.
    pub name: String,
    /// Geometry from the freshest superblock.
    pub geometry: RaidGeometry,
    /// Superblock of each role slot (`None` = missing).
    pub members: Vec<Option<MdSuperblock>>,
    /// Missing role slots.
    pub missing: Vec<u32>,
    /// Non-fatal problems (stale members, checksum mismatches, ...).
    pub warnings: Vec<String>,
    /// The readable array, or why it could not be assembled.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
}

/// A member's superblock and device.
type SbDev = (MdSuperblock, Arc<dyn BlockDevice>);

/// Groups `devs` into md arrays and assembles each one.
pub fn assemble_md(devs: &[Arc<dyn BlockDevice>]) -> Vec<MdArray> {
    let mut groups: BTreeMap<String, Vec<SbDev>> = BTreeMap::new();
    for d in devs {
        if let Some(sb) = read_md_superblock(&**d) {
            groups
                .entry(sb.array_uuid.clone())
                .or_default()
                .push((sb, d.clone()));
        }
    }
    groups.into_values().map(assemble_group).collect()
}

fn assemble_group(group: Vec<(MdSuperblock, Arc<dyn BlockDevice>)>) -> MdArray {
    let mut warnings = Vec::new();
    let max_events = group.iter().map(|(s, _)| s.events).max().unwrap_or(0);
    let Some(fresh) = group
        .iter()
        .find(|(s, _)| s.events == max_events)
        .map(|(s, _)| s.clone())
    else {
        return MdArray {
            uuid: String::new(),
            name: String::new(),
            geometry: RaidGeometry::new(RaidLevel::Raid1, 1, 0),
            members: Vec::new(),
            missing: Vec::new(),
            warnings,
            device: Err("empty group".into()),
        };
    };
    for (s, _) in &group {
        if !s.checksum_ok {
            warnings.push(format!("superblock checksum mismatch on role {:?}", s.role));
        }
    }
    let n = fresh.raid_disks.min(256) as usize;
    let mut slots: Vec<Option<(MdSuperblock, Arc<dyn BlockDevice>)>> = vec![None; n];
    let mut stale = Vec::new();
    for (s, d) in group {
        let Some(role) = s.role.map(|r| r as usize).filter(|&r| r < n) else {
            continue;
        };
        if s.events.saturating_add(1) < max_events {
            stale.push((role, s, d));
            continue;
        }
        // A replacement shares its role with the member it replaces: md keeps
        // reading the original until the replacement is complete, so prefer it.
        let better = match slots.get(role).and_then(Option::as_ref) {
            None => true,
            Some((cur, _)) => match (cur.is_replacement(), s.is_replacement()) {
                (true, false) => true,
                (false, true) => false,
                _ => s.events > cur.events,
            },
        };
        let replacing = slots
            .get(role)
            .and_then(Option::as_ref)
            .is_some_and(|(cur, _)| cur.is_replacement() != s.is_replacement());
        if replacing {
            warnings.push(format!(
                "role {role} has an original member and a replacement; using the original"
            ));
        }
        if better {
            if let Some(slot) = slots.get_mut(role) {
                *slot = Some((s, d));
            }
        }
    }
    let mut geometry = match fresh.geometry() {
        Ok(g) => g,
        Err(e) => {
            return MdArray {
                uuid: fresh.array_uuid,
                name: fresh.name,
                geometry: RaidGeometry::new(RaidLevel::Raid1, 1, 0),
                members: Vec::new(),
                missing: Vec::new(),
                warnings,
                device: Err(e.to_string()),
            }
        }
    };
    // Stale members are used only when the array cannot start without them (like
    // `mdadm --assemble --force`).
    let tolerated = match geometry.level {
        RaidLevel::Raid1 | RaidLevel::Raid10 => n.saturating_sub(1),
        RaidLevel::Raid4 | RaidLevel::Raid5 => 1,
        RaidLevel::Raid6 => 2,
        _ => 0,
    };
    // Freshest stale member first, so a forced start uses the most recent copy.
    stale.sort_by_key(|(_, s, _)| std::cmp::Reverse(s.events));
    for (role, s, d) in stale {
        let missing = slots.iter().filter(|x| x.is_none()).count();
        let free = slots.get(role).is_some_and(Option::is_none);
        if free && missing > tolerated {
            warnings.push(format!(
                "using stale member for role {role} (events {} < {max_events})",
                s.events
            ));
            if let Some(slot) = slots.get_mut(role) {
                *slot = Some((s, d));
            }
        } else {
            warnings.push(format!("ignoring stale member for role {role}"));
        }
    }
    let missing: Vec<u32> = slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_none())
        .map(|(i, _)| i as u32)
        .collect();
    // md RAID 0 over unequal devices stripes a first zone over every member up to the
    // smallest one, then further zones over the larger ones. Only the first zone is
    // served: never read past the smallest member's data area.
    if geometry.level == RaidLevel::Raid0 {
        let sizes: Vec<u64> = slots
            .iter()
            .flatten()
            .map(|(sb, _)| sb.data_size)
            .filter(|&v| v > 0)
            .collect();
        if let (Some(&min), Some(&max)) = (sizes.iter().min(), sizes.iter().max()) {
            if min != max {
                warnings.push(format!(
                    "md RAID 0 members have unequal sizes ({min}..{max} bytes): only the \
                     first zone ({min} bytes per member) is assembled"
                ));
            }
            geometry.member_size = Some(min);
        }
    }
    // Members being rebuilt are in sync only before their recovery offset; past it
    // they hold stale data and are treated as missing there, so reads reconstruct from
    // parity or a mirror instead.
    let redundant = !matches!(geometry.level, RaidLevel::Raid0 | RaidLevel::Linear);
    for (role, slot) in slots.iter_mut().enumerate() {
        let Some((sb, d)) = slot.as_mut() else {
            continue;
        };
        let Some(ro) = sb.recovery_offset else {
            continue;
        };
        if !redundant {
            continue;
        }
        warnings.push(format!(
            "role {role} is being rebuilt: data past {ro} bytes is reconstructed from the \
             other members"
        ));
        let end = sb.data_offset.saturating_add(ro).min(d.len());
        *d = Arc::new(InSyncPrefix {
            inner: d.clone(),
            end,
        });
    }
    let reshape = slots
        .iter()
        .flatten()
        .map(|(sb, _)| sb)
        .chain(std::iter::once(&fresh))
        .find_map(|sb| sb.reshape_active().then_some(sb.reshape_position));
    if let Some(pos) = reshape {
        let msg = format!(
            "md reshape in progress (position {}): the array mixes old and new layouts, \
             which is not supported; finish the reshape with mdadm first",
            pos.map_or_else(|| "unknown".to_string(), |p| format!("{p} bytes"))
        );
        warnings.push(msg.clone());
        let members_sb = slots
            .iter()
            .map(|s| s.as_ref().map(|(sb, _)| sb.clone()))
            .collect();
        return MdArray {
            uuid: fresh.array_uuid,
            name: fresh.name,
            geometry,
            members: members_sb,
            missing,
            warnings,
            device: Err(msg),
        };
    }
    if !missing.is_empty() {
        warnings.push(format!("array is degraded: roles {missing:?} missing"));
    }
    let members_sb: Vec<Option<MdSuperblock>> = slots
        .iter()
        .map(|s| s.as_ref().map(|(sb, _)| sb.clone()))
        .collect();
    let device: std::result::Result<Arc<dyn BlockDevice>, String> =
        if geometry.level == RaidLevel::Linear {
            let parts = slots
                .iter()
                .map(|s| {
                    s.as_ref().map(|(sb, d)| {
                        let avail = d.len().saturating_sub(sb.data_offset);
                        let len = if sb.data_size > 0 {
                            sb.data_size.min(avail)
                        } else {
                            avail
                        };
                        (d.clone(), sb.data_offset, len)
                    })
                })
                .collect();
            LinearDevice::concat(parts)
                .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                .map_err(|e| e.to_string())
        } else {
            if geometry.level == RaidLevel::Raid1 {
                geometry.chunk_size = 0;
            }
            let members = slots
                .into_iter()
                .map(|s| {
                    s.map(|(sb, d)| RaidMember {
                        dev: d,
                        data_offset: sb.data_offset,
                        data_size: (sb.data_size > 0).then_some(sb.data_size),
                    })
                })
                .collect();
            RaidArrayDevice::new(geometry, members)
                .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                .map_err(|e| e.to_string())
        };
    MdArray {
        uuid: fresh.array_uuid,
        name: fresh.name,
        geometry,
        members: members_sb,
        missing,
        warnings,
        device,
    }
}

/// A member being rebuilt: reads at or past `end` (device bytes) fail as if the
/// member were missing there, so the engine reconstructs them.
struct InSyncPrefix {
    inner: Arc<dyn BlockDevice>,
    end: u64,
}

impl std::fmt::Debug for InSyncPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InSyncPrefix")
            .field("end", &self.end)
            .finish()
    }
}

impl BlockDevice for InSyncPrefix {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset.saturating_add(buf.len() as u64) > self.end && offset < self.inner.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("md member not yet rebuilt past byte {}", self.end),
            ));
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// Recomputes the checksum of a 1.x superblock (test fixtures only).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) fn resign_v1(b: &mut [u8]) {
    let max_dev = u32::from_le_bytes([b[220], b[221], b[222], b[223]]) as usize;
    let len = 256 + max_dev * 2;
    let mut sum = 0u64;
    for (i, w) in b[..len].as_chunks::<4>().0.iter().enumerate() {
        if i != 216 / 4 {
            sum += u64::from(u32::from_le_bytes(*w));
        }
    }
    if len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes([b[len - 2], b[len - 1]]));
    }
    b[216..220].copy_from_slice(&fold(sum).to_le_bytes());
}

/// Writes a 1.x superblock (test fixtures only).
#[cfg(test)]
#[allow(clippy::too_many_arguments, clippy::indexing_slicing)]
pub(crate) fn build_v1(
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk: u64,
    raid_disks: u32,
    role: u16,
    data_offset: u64,
    data_size: u64,
    sb_offset: u64,
    events: u64,
) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(&MD_MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[16..32].copy_from_slice(&uuid);
    b[32..40].copy_from_slice(b"host:md0");
    b[72..76].copy_from_slice(&(level as u32).to_le_bytes());
    b[76..80].copy_from_slice(&layout.to_le_bytes());
    b[80..88].copy_from_slice(&(data_size / 512).to_le_bytes());
    b[88..92].copy_from_slice(&((chunk / 512) as u32).to_le_bytes());
    b[92..96].copy_from_slice(&raid_disks.to_le_bytes());
    b[128..136].copy_from_slice(&(data_offset / 512).to_le_bytes());
    b[136..144].copy_from_slice(&(data_size / 512).to_le_bytes());
    b[144..152].copy_from_slice(&(sb_offset / 512).to_le_bytes());
    b[160..164].copy_from_slice(&u32::from(role).to_le_bytes());
    b[168..184].copy_from_slice(&[role as u8 + 0x10; 16]);
    b[200..208].copy_from_slice(&events.to_le_bytes());
    let max_dev = raid_disks.max(1);
    b[220..224].copy_from_slice(&max_dev.to_le_bytes());
    for i in 0..max_dev as usize {
        b[256 + i * 2..258 + i * 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    let len = 256 + max_dev as usize * 2;
    let mut sum = 0u64;
    for w in b[..len].as_chunks::<4>().0 {
        sum += u64::from(u32::from_le_bytes(*w));
    }
    if len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes([b[len - 2], b[len - 1]]));
    }
    b[216..220].copy_from_slice(&fold(sum).to_le_bytes());
    b
}

/// Writes a 0.90 superblock (test fixtures only).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) fn build_v090(
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk: u32,
    raid_disks: u32,
    role: u32,
    size_kb: u32,
) -> Vec<u8> {
    let mut w = vec![0u32; 1024];
    w[0] = MD_MAGIC;
    w[2] = 90;
    w[5] = u32::from_be_bytes(uuid[0..4].try_into().unwrap_or_default());
    w[13] = u32::from_be_bytes(uuid[4..8].try_into().unwrap_or_default());
    w[14] = u32::from_be_bytes(uuid[8..12].try_into().unwrap_or_default());
    w[15] = u32::from_be_bytes(uuid[12..16].try_into().unwrap_or_default());
    w[7] = level as u32;
    w[8] = size_kb;
    w[9] = raid_disks;
    w[10] = raid_disks;
    w[39] = 7;
    w[64] = layout;
    w[65] = chunk;
    w[992] = role;
    w[992 + 3] = role;
    w[992 + 4] = (1 << 1) | (1 << 2);
    let sum: u64 = w.iter().map(|&x| u64::from(x)).sum();
    w[38] = fold(sum);
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}
