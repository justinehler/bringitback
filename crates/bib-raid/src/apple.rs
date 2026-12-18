//! Apple software RAID (AppleRAID) and Core Storage (Fusion Drive, HFS+ FileVault 2).
//!
//! **AppleRAID** members carry a 4 KiB header in the last 4 KiB-aligned block of the
//! member: the `AppleRAIDHeader` signature, set and member UUID strings, the member data
//! size (big-endian) and an XML property list with the set layout (`AppleRAID-LevelName`
//! = `Stripe`, `Mirror` or `Concat`, `AppleRAID-ChunkSize`, `AppleRAID-ChunkCount`,
//! `AppleRAID-Members`). Array data starts at offset 0 of every member.
//!
//! **Core Storage** physical volumes carry a 512-byte volume header (`CS` at `0x58`,
//! block type `0x0010`, weak CRC-32C checksum without final inversion) at offset `0`
//! with a backup copy in the last 512 bytes of the partition. [`assemble_corestorage`]
//! groups PVs by `volume_group_uuid`, parses the Volume Group Descriptor (`0x0011`) XML
//! plist, decrypts the AES-XTS-128 metadata blocks (`0x0019`, `0x001a`, `0x0305`,
//! `0x0405`, `0x0505`), builds the multi-PV segment map (supporting single-PV disks and
//! two-disk Fusion Drives), exposes unencrypted logical volumes immediately, and unlocks
//! FileVault 2 encrypted volumes via PBKDF2-HMAC-SHA256 + RFC 3394 AES Key Wrap using
//! either a user passphrase or a Personal Recovery Key.
//!
//! [`open_corestorage_lv`] remains available for opening manually supplied block maps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bib_crypto::primitives::{aes_key_unwrap, pbkdf2_sha256, Xts, MAX_PBKDF2_ITERATIONS};
use bib_crypto::zeroize::{Zeroize, Zeroizing};
use bib_io::{BlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};

use crate::engine::{Extent, LinearDevice, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember};
use crate::error::{RaidError, Result};
use crate::util::{array, be64, crc32c_raw, le16, le32, le64, read_vec, text, uuid_text};

/// AppleRAID header signature.
pub const APPLE_RAID_SIGNATURE: &[u8; 15] = b"AppleRAIDHeader";
/// AppleRAID header size.
pub const APPLE_RAID_HEADER_SIZE: u64 = 4096;

/// On-disk mixed-endian GPT partition type GUID bytes for Apple Core Storage
/// (`53746F72-6167-11AA-AA11-00306543ECAC`).
pub const GPT_CORE_STORAGE_TYPE: [u8; 16] = [
    0x72, 0x6F, 0x74, 0x53, 0x67, 0x61, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Core Storage Physical Volume header block type.
const CS_BLOCK_PV_HEADER: u16 = 0x0010;
/// Core Storage Volume Group Descriptor / Disk Label block type.
const CS_BLOCK_DISK_LABEL: u16 = 0x0011;
/// Core Storage Logical Volume Family encryption context block type.
const CS_BLOCK_LVF_CRYPTO: u16 = 0x0019;
/// Core Storage Logical Volume Descriptor block type.
const CS_BLOCK_LV_DESC: u16 = 0x001A;
/// Core Storage Logical Volume Segment / Extent Mapping block type.
const CS_BLOCK_LV_EXTENTS: u16 = 0x0305;
/// Core Storage Physical Volume Data & Metadata Areas block type.
const CS_BLOCK_PV_AREAS: u16 = 0x0405;
/// Core Storage Extent / Allocation Base Table block type.
const CS_BLOCK_EXTENT_BASE: u16 = 0x0505;

/// Default Core Storage metadata block size (8 KiB).
const CS_DEFAULT_META_BLOCK_SIZE: usize = 8192;
/// Maximum metadata region scanned per PV (4 MiB).
const CS_MAX_METADATA_SCAN: usize = 4 << 20;
/// Maximum size of a single metadata block.
const CS_MAX_META_BLOCK_SIZE: usize = 65_536;
/// Maximum extent entries accepted from a `0x0305` block.
const CS_MAX_EXTENTS: usize = 65_536;
/// Maximum PV area / base entries accepted from `0x0405` / `0x0505`.
const CS_MAX_AREAS: usize = 4096;
/// Maximum PBKDF2 iterations spent across all keyslots in one unlock attempt.
const CS_PBKDF2_BUDGET: u64 = 2 * MAX_PBKDF2_ITERATIONS as u64;
/// FileVault 2 XTS sector size in bytes.
const FV2_SECTOR_SIZE: usize = 512;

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

/// Weak CRC-32C used by Apple Core Storage (Castagnoli polynomial, initial value `seed`
/// = `0xFFFF_FFFF`, NO final inversion).
pub fn core_storage_crc32c(seed: u32, data: &[u8]) -> u32 {
    crc32c_raw(seed, data)
}

/// A Core Storage physical volume header (512 bytes, `struct cs_fvault2_sb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStoragePv {
    /// Physical volume UUID (RFC 4122 big-endian).
    pub pv_uuid: String,
    /// Logical volume group UUID (RFC 4122 big-endian).
    pub lvg_uuid: String,
    /// Physical volume size in bytes.
    pub pv_size: u64,
    /// Allocation block size in bytes (typically 4096).
    pub block_size: u32,
    /// Metadata region size in bytes.
    pub metadata_size: u32,
    /// Block numbers of the four metadata copies.
    pub metadata_blocks: [u64; 4],
    /// Metadata encryption method (`2` = AES-XTS-128).
    pub encryption_method: u32,
    /// Whether the header weak CRC-32C matched.
    pub checksum_ok: bool,
    /// Logical sector size in bytes (offset `0x30`, typically 512 or 4096).
    pub bytes_per_sector: u32,
    /// Metadata encryption key size in bytes (offset `0xA8`, typically 16).
    pub encryption_key_size: u32,
    /// Metadata AES-XTS Key 1 (offset `0xB0`, 16 bytes).
    pub encryption_key_data: [u8; 16],
    /// `true` if parsed from the backup header in the last 512 bytes of the partition.
    pub from_backup: bool,
}

fn parse_corestorage_pv_bytes(h: &[u8], from_backup: bool) -> Option<CoreStoragePv> {
    if h.len() < 512 {
        return None;
    }
    if h.get(0x58..0x5A)? != b"CS" || le16(h, 0x0A)? != CS_BLOCK_PV_HEADER || le16(h, 0x08)? != 1 {
        return None;
    }
    let init = le32(h, 0x04)?;
    let checksum_ok = le32(h, 0x00)? == core_storage_crc32c(init, h.get(0x08..0x200)?);
    let block_size = le32(h, 0x60)?;
    if !block_size.is_power_of_two() || !(512..=65_536).contains(&block_size) {
        return None;
    }
    let bytes_per_sector = le32(h, 0x30)?.max(512);
    let pv_uuid_raw = array::<16>(h, 0x130)?;
    let lvg_uuid_raw = array::<16>(h, 0x140)?;
    Some(CoreStoragePv {
        pv_uuid: uuid_text(&pv_uuid_raw),
        lvg_uuid: uuid_text(&lvg_uuid_raw),
        pv_size: le64(h, 0x40)?,
        block_size,
        metadata_size: le32(h, 0x64)?,
        metadata_blocks: [
            le64(h, 0x68)?,
            le64(h, 0x70)?,
            le64(h, 0x78)?,
            le64(h, 0x80)?,
        ],
        encryption_method: le32(h, 0xAC)?,
        checksum_ok,
        bytes_per_sector,
        encryption_key_size: le32(h, 0xA8)?,
        encryption_key_data: array::<16>(h, 0xB0)?,
        from_backup,
    })
}

/// Reads the Core Storage physical volume header of `dev`, checking the primary header
/// at offset `0` first and falling back to the backup header in the last 512 bytes of
/// the partition when the primary header is missing or fails its CRC-32C check.
pub fn read_corestorage_pv(dev: &dyn BlockDevice) -> Option<CoreStoragePv> {
    let primary = read_vec(dev, 0, 512)
        .ok()
        .and_then(|h| parse_corestorage_pv_bytes(&h, false));
    if let Some(ref pv) = primary {
        if pv.checksum_ok {
            return primary;
        }
    }
    let backup = dev
        .len()
        .checked_sub(512)
        .filter(|&off| off >= 512)
        .and_then(|off| read_vec(dev, off, 512).ok())
        .and_then(|h| parse_corestorage_pv_bytes(&h, true));
    if let Some(ref pv) = backup {
        if pv.checksum_ok {
            return backup;
        }
    }
    primary.or(backup)
}

/// One run of a Core Storage logical volume (manual map API).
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

/// Logical-to-physical map of one Core Storage logical volume (manual map API).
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

// ---------------------------------------------------------------- SHA-256 & Base64 helpers

/// Pure-Rust FIPS 180-4 SHA-256 over concatenated byte slices. Used to derive the
/// FileVault 2 AES-XTS-128 tweak key (`SHA-256(VEK || lv.familyUUID)[0..16]`).
fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let total_bytes: usize = parts.iter().map(|p| p.len()).sum();
    let bit_len = (total_bytes as u64).wrapping_mul(8);
    let mut msg = Zeroizing::new(Vec::with_capacity(total_bytes + 72));
    for p in parts {
        msg.extend_from_slice(p);
    }
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut w = Zeroizing::new([0u32; 64]);

    for chunk in msg.as_chunks::<64>().0 {
        for (slot, word) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(dst) = w.get_mut(i) {
                *dst = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&ki, &wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let deltas = [a, b, c, d, e, f, g, hh];
        for (dst, delta) in h.iter_mut().zip(deltas) {
            *dst = dst.wrapping_add(delta);
        }
    }

    let mut out = [0u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *dst = word.to_be_bytes();
    }
    h.zeroize();
    out
}

/// Decodes standard Base64 ignoring ASCII whitespace.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            if let Some(slot) = quad.get_mut(qlen) {
                *slot = 0;
            }
            qlen += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = val(b)?;
            if let Some(slot) = quad.get_mut(qlen) {
                *slot = v;
            }
            qlen += 1;
        }
        if qlen == 4 {
            let [a, b0, c, d] = quad;
            out.push((a << 2) | (b0 >> 4));
            if pad < 2 {
                out.push((b0 << 4) | (c >> 2));
            }
            if pad < 1 {
                out.push((c << 6) | d);
            }
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return None;
    }
    Some(out)
}

/// Parses an RFC 4122 UUID string (`8-4-4-4-12`) into its 16 big-endian bytes.
fn parse_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|&c| c != '-')
        .collect();
    let raw = bib_io::bytes::from_hex(&hex)?;
    raw.try_into().ok()
}

// ---------------------------------------------------------------- Metadata blocks

/// Parsed 64-byte Core Storage metadata block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CsMetaBlockHeader {
    block_type: u16,
    transaction_id: u64,
    block_number: u64,
    object_id: u64,
    block_size: usize,
}

fn parse_meta_block_header(buf: &[u8]) -> Option<CsMetaBlockHeader> {
    if buf.len() < 64 {
        return None;
    }
    let stored_crc = le32(buf, 0x00)?;
    let seed = le32(buf, 0x04)?;
    let version = le16(buf, 0x08)?;
    let block_type = le16(buf, 0x0A)?;
    let transaction_id = le64(buf, 0x10)?;
    let block_number = le64(buf, 0x20)?;
    let object_id = le64(buf, 0x28)?;
    let block_size = le32(buf, 0x30)? as usize;
    if version != 1 || block_size < 64 || block_size > buf.len() {
        return None;
    }
    let computed = core_storage_crc32c(seed, buf.get(0x08..block_size)?);
    if computed != stored_crc {
        return None;
    }
    Some(CsMetaBlockHeader {
        block_type,
        transaction_id,
        block_number,
        object_id,
        block_size,
    })
}

/// Attempts to parse `raw` as plaintext first, then decrypts with AES-XTS-128 trying
/// `(key_data, lvg_uuid)` (per `cryptsetup/fvault2.c`) and `(key_data, pv_uuid)` (per
/// `libfvde` spec), verifying weak CRC-32C on every candidate.
fn decode_metadata_block(
    raw: &[u8],
    key_data: &[u8; 16],
    lvg_uuid: &[u8; 16],
    pv_uuid: &[u8; 16],
) -> Option<(CsMetaBlockHeader, Vec<u8>)> {
    if let Some(hdr) = parse_meta_block_header(raw) {
        return Some((hdr, raw.get(..hdr.block_size)?.to_vec()));
    }
    if raw.len() < 64 || !raw.len().is_multiple_of(16) {
        return None;
    }
    for tweak_key in [lvg_uuid, pv_uuid] {
        let mut xts_key = Zeroizing::new([0u8; 32]);
        let (k1, k2) = xts_key.split_at_mut(16);
        k1.copy_from_slice(key_data);
        k2.copy_from_slice(tweak_key);
        let Ok(xts) = Xts::new(&*xts_key) else {
            continue;
        };
        let mut plain = raw.to_vec();
        xts.process(&mut plain, [0u8; 16], true);
        if let Some(hdr) = parse_meta_block_header(&plain) {
            plain.truncate(hdr.block_size);
            return Some((hdr, plain));
        }
    }
    None
}

// ---------------------------------------------------------------- XML Plist & Keystructs

/// One unwrapped FileVault 2 keyslot entry from `WrappedVolumeKeys` / `CryptoUsers`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedVolumeKey {
    /// User or Personal Recovery Key UUID, if present in metadata.
    pub user_uuid: String,
    /// `true` if this entry represents a Personal Recovery Key.
    pub is_recovery_key: bool,
    /// PBKDF2-HMAC-SHA256 iteration count.
    pub iterations: u32,
    /// PBKDF2 salt (typically 16 bytes).
    pub salt: Vec<u8>,
    /// RFC 3394 AES-128 wrapped KEK (24 bytes).
    pub wrapped_kek: Vec<u8>,
    /// RFC 3394 AES-128 wrapped VEK (24 bytes).
    pub wrapped_vek: Vec<u8>,
}

impl std::fmt::Debug for WrappedVolumeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrappedVolumeKey")
            .field("user_uuid", &self.user_uuid)
            .field("is_recovery_key", &self.is_recovery_key)
            .field("iterations", &self.iterations)
            .field("salt_len", &self.salt.len())
            .field("wrapped_kek_len", &self.wrapped_kek.len())
            .field("wrapped_vek_len", &self.wrapped_vek.len())
            .finish()
    }
}

/// Credentials used to unlock a FileVault 2 (Core Storage) logical volume.
/// `Debug` redacts secrets and key material is wiped on drop.
#[derive(Clone)]
pub enum CoreStorageCredential {
    /// User login passphrase (UTF-8).
    Passphrase(Zeroizing<String>),
    /// Personal Recovery Key (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
    RecoveryKey(Zeroizing<String>),
}

impl std::fmt::Debug for CoreStorageCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("CoreStorageCredential::Passphrase(<redacted>)"),
            Self::RecoveryKey(_) => f.write_str("CoreStorageCredential::RecoveryKey(<redacted>)"),
        }
    }
}

impl CoreStorageCredential {
    /// Creates a passphrase credential.
    pub fn passphrase(p: impl Into<String>) -> Self {
        Self::Passphrase(Zeroizing::new(p.into()))
    }

    /// Creates a Personal Recovery Key credential (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
    pub fn recovery_key(k: impl Into<String>) -> Self {
        Self::RecoveryKey(Zeroizing::new(k.into()))
    }

    fn candidate_passwords(&self) -> Vec<Zeroizing<String>> {
        match self {
            Self::Passphrase(p) => vec![p.clone()],
            Self::RecoveryKey(k) => {
                let trimmed = k.trim();
                let mut out = Vec::new();
                // Canonical macOS PRK format: uppercase XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
                let alnum: String = trimmed
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
                if alnum.len() == 24 {
                    let formatted = alnum
                        .as_bytes()
                        .chunks(4)
                        .map(|c| std::str::from_utf8(c).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("-");
                    out.push(Zeroizing::new(formatted));
                }
                let upper = Zeroizing::new(trimmed.to_ascii_uppercase());
                if !out.iter().any(|x| x.as_str() == upper.as_str()) {
                    out.push(upper);
                }
                if !out.iter().any(|x| x.as_str() == trimmed) {
                    out.push(Zeroizing::new(trimmed.to_string()));
                }
                out
            }
        }
    }
}

fn plist_bytes(v: &plist::Value) -> Option<Vec<u8>> {
    match v {
        plist::Value::Data(d) => Some(d.clone()),
        plist::Value::String(s) => decode_base64(s),
        _ => None,
    }
}

fn plist_u64(v: &plist::Value) -> Option<u64> {
    v.as_unsigned_integer()
        .or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
}

fn plist_str<'a>(d: &'a plist::Dictionary, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| d.get(k).and_then(plist::Value::as_string))
}

fn parse_passphrase_wrapped_kek_struct(
    blob: &[u8],
    fallback_iterations: Option<u32>,
) -> Option<(Vec<u8>, Vec<u8>, u32)> {
    // Layout (LE):
    //   0x00: salt_type (u32, 3 = PBKDF2-HMAC-SHA256)
    //   0x04: salt_size (u32, typically 16)
    //   0x08: salt[salt_size]
    //   +0x00: wrapped_kek_type (u32, 2 = AES-128-KW)
    //   +0x04: wrapped_kek_size (u32, typically 24)
    //   +0x08: wrapped_kek[wrapped_kek_size]
    //   iterations: u32 LE at offset 280 (0x118) in the standard 284-byte struct, or
    //   immediately after wrapped_kek in compact form, or via XML sibling key.
    let salt_type = le32(blob, 0x00)?;
    if salt_type != 3 {
        return None;
    }
    let salt_size = le32(blob, 0x04)? as usize;
    if !(1..=64).contains(&salt_size) {
        return None;
    }
    let salt_end = 0x08usize.checked_add(salt_size)?;
    let salt = blob.get(0x08..salt_end)?.to_vec();
    let kek_type = le32(blob, salt_end)?;
    if kek_type != 2 {
        return None;
    }
    let kek_size = le32(blob, salt_end.checked_add(4)?)? as usize;
    if kek_size < 24 || !kek_size.is_multiple_of(8) || kek_size > 256 {
        return None;
    }
    let kek_start = salt_end.checked_add(8)?;
    let kek_end = kek_start.checked_add(kek_size)?;
    let wrapped_kek = blob.get(kek_start..kek_end)?.to_vec();

    let iterations = fallback_iterations
        .filter(|&i| i > 0)
        .or_else(|| {
            if blob.len() >= 284 {
                le32(blob, 280).filter(|&i| i > 0)
            } else {
                None
            }
        })
        .or_else(|| le32(blob, kek_end).filter(|&i| i > 0))
        .or_else(|| {
            blob.len()
                .checked_sub(4)
                .and_then(|o| le32(blob, o))
                .filter(|&i| i > 0)
        })?;
    Some((salt, wrapped_kek, iterations))
}

fn parse_kek_wrapped_vek_struct(blob: &[u8]) -> Option<Vec<u8>> {
    // Layout (LE):
    //   0x00: value_type (u32, 2 = AES-128-KW)
    //   0x04: value_size (u32, 24)
    //   0x08: wrapped_vek[value_size]
    let val_type = le32(blob, 0x00)?;
    if val_type != 2 {
        return None;
    }
    let val_size = le32(blob, 0x04)? as usize;
    if val_size < 24 || !val_size.is_multiple_of(8) || val_size > 256 {
        return None;
    }
    Some(blob.get(0x08..0x08usize.checked_add(val_size)?)?.to_vec())
}

fn extract_wrapped_keys_from_dict(dict: &plist::Dictionary, out: &mut Vec<WrappedVolumeKey>) {
    // Recurse into `com.apple.corestorage.lvf.encryption.context` if wrapped in an outer dict.
    if let Some(ctx) = dict
        .get("com.apple.corestorage.lvf.encryption.context")
        .and_then(plist::Value::as_dictionary)
    {
        extract_wrapped_keys_from_dict(ctx, out);
    }

    // Collect top-level KEKWrappedVolumeKeyStruct if shared across CryptoUsers.
    let shared_vek = dict
        .get("WrappedVolumeKeys")
        .and_then(plist::Value::as_array)
        .and_then(|arr| {
            arr.iter().find_map(|item| {
                let d = item.as_dictionary()?;
                let raw = d
                    .get("KEKWrappedVolumeKeyStruct")
                    .or_else(|| d.get("KEKWrappedVolumeKey"))
                    .and_then(plist_bytes)?;
                parse_kek_wrapped_vek_struct(&raw)
            })
        })
        .or_else(|| {
            dict.get("KEKWrappedVolumeKeyStruct")
                .or_else(|| dict.get("KEKWrappedVolumeKey"))
                .and_then(plist_bytes)
                .and_then(|raw| parse_kek_wrapped_vek_struct(&raw))
        });

    for array_key in ["WrappedVolumeKeys", "CryptoUsers"] {
        let Some(arr) = dict.get(array_key).and_then(plist::Value::as_array) else {
            continue;
        };
        for item in arr {
            let Some(d) = item.as_dictionary() else {
                continue;
            };
            let fallback_iter = d
                .get("Iterations")
                .or_else(|| d.get("PBKDF2Iterations"))
                .and_then(plist_u64)
                .and_then(|n| u32::try_from(n).ok());

            let kek_parsed = d
                .get("PassphraseWrappedKEKStruct")
                .and_then(plist_bytes)
                .and_then(|raw| parse_passphrase_wrapped_kek_struct(&raw, fallback_iter));

            let Some((salt, wrapped_kek, iterations)) = kek_parsed else {
                continue;
            };
            let wrapped_vek = d
                .get("KEKWrappedVolumeKeyStruct")
                .or_else(|| d.get("KEKWrappedVolumeKey"))
                .and_then(plist_bytes)
                .and_then(|raw| parse_kek_wrapped_vek_struct(&raw))
                .or_else(|| shared_vek.clone());
            let Some(wrapped_vek) = wrapped_vek else {
                continue;
            };
            let user_uuid = plist_str(d, &["UserIdent", "UUID", "UserUUID"])
                .unwrap_or_default()
                .to_string();
            let user_type = plist_str(d, &["UserType"]).unwrap_or_default();
            let is_recovery_key = user_type.eq_ignore_ascii_case("recovery")
                || user_type.eq_ignore_ascii_case("prk")
                || d.get("IsRecoveryKey")
                    .and_then(plist::Value::as_boolean)
                    .unwrap_or(false)
                || user_uuid.eq_ignore_ascii_case("EBC6C064-0000-11AA-AA11-00306543ECAC");
            out.push(WrappedVolumeKey {
                user_uuid,
                is_recovery_key,
                iterations,
                salt,
                wrapped_kek,
                wrapped_vek,
            });
        }
    }
}

/// Extracts an embedded XML plist slice from `buf` (searching for `<?xml`, `<plist`, or
/// `<dict>`).
fn extract_xml_plist(buf: &[u8]) -> Option<plist::Dictionary> {
    let find_tag =
        |needle: &[u8]| -> Option<usize> { buf.windows(needle.len()).position(|w| w == needle) };
    let start = find_tag(b"<?xml")
        .or_else(|| find_tag(b"<plist"))
        .or_else(|| find_tag(b"<dict>"))?;
    let tail = buf.get(start..)?;
    let end = tail
        .windows(8)
        .position(|w| w == b"</plist>")
        .map(|p| p + 8)
        .or_else(|| tail.iter().position(|&b| b == 0))
        .unwrap_or(tail.len());
    let xml = tail.get(..end)?;
    let val = plist::Value::from_reader_xml(std::io::Cursor::new(xml)).ok()?;
    val.into_dictionary()
}

/// Decrypts an external `EncryptedRoot.plist.wipekey` blob (found on macOS Recovery HD
/// partitions for boot FileVault 2 volumes whose `0x0019` block was wiped with
/// `"LVFwiped"`) using `pv`'s metadata key and extracts its [`WrappedVolumeKey`] slots.
pub fn decrypt_wipekey_plist(raw: &[u8], pv: &CoreStoragePv) -> Result<Vec<WrappedVolumeKey>> {
    if raw.len() < 16 || raw.len() > CS_MAX_METADATA_SCAN {
        return Err(RaidError::Corrupt("wipekey plist size out of range".into()));
    }
    let pv_uuid = parse_uuid_bytes(&pv.pv_uuid).unwrap_or([0u8; 16]);
    let lvg_uuid = parse_uuid_bytes(&pv.lvg_uuid).unwrap_or([0u8; 16]);
    let zero_key = [0u8; 16];
    let aligned_len = raw.len() & !15;
    for tweak_key in [&zero_key, &pv_uuid, &lvg_uuid] {
        let mut xts_key = Zeroizing::new([0u8; 32]);
        let (k1, k2) = xts_key.split_at_mut(16);
        k1.copy_from_slice(&pv.encryption_key_data);
        k2.copy_from_slice(tweak_key);
        let Ok(xts) = Xts::new(&*xts_key) else {
            continue;
        };
        let mut plain = raw.get(..aligned_len).unwrap_or_default().to_vec();
        xts.process(&mut plain, [0u8; 16], true);
        if let Some(dict) = extract_xml_plist(&plain) {
            let mut keys = Vec::new();
            extract_wrapped_keys_from_dict(&dict, &mut keys);
            if !keys.is_empty() {
                return Ok(keys);
            }
        }
    }
    Err(RaidError::Corrupt(
        "could not decrypt wipekey XML plist with PV key".into(),
    ))
}

// ---------------------------------------------------------------- FileVault 2 Device

/// Read-only FileVault 2 (Core Storage) AES-XTS-128 logical volume decryptor.
///
/// Decrypts 512-byte sectors using `Key 1 = VEK`,
/// `Key 2 = SHA-256(VEK || lv.familyUUID)[0..16]`, and **logical 512-byte sector numbers**
/// as 128-bit little-endian tweaks (applied after multi-PV Fusion Drive translation).
pub struct FileVault2Device {
    inner: Arc<dyn BlockDevice>,
    xts: Xts,
    len: u64,
}

impl std::fmt::Debug for FileVault2Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileVault2Device")
            .field("len", &self.len)
            .field("sector_size", &FV2_SECTOR_SIZE)
            .field("cipher", &"aes-xts-128(<redacted>)")
            .finish()
    }
}

impl FileVault2Device {
    fn from_vek(
        inner: Arc<dyn BlockDevice>,
        vek: &[u8; 16],
        lv_family_uuid: &[u8; 16],
    ) -> Result<Self> {
        let tweak_hash = Zeroizing::new(sha256_parts(&[vek, lv_family_uuid]));
        let mut xts_key = Zeroizing::new([0u8; 32]);
        let (k1, k2) = xts_key.split_at_mut(16);
        k1.copy_from_slice(vek);
        if let Some(t) = tweak_hash.get(..16) {
            k2.copy_from_slice(t);
        }
        let xts = Xts::new(&*xts_key)
            .map_err(|e| RaidError::Corrupt(format!("FileVault 2 XTS init: {e}")))?;
        let len = inner.len();
        Ok(Self { inner, xts, len })
    }
}

impl BlockDevice for FileVault2Device {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let max_batch_sectors = 256usize; // 128 KiB per decrypt batch
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let first_sector = pos / FV2_SECTOR_SIZE as u64;
            let off_in_first = (pos % FV2_SECTOR_SIZE as u64) as usize;
            let rem = want - done;
            let sectors_needed = (off_in_first + rem).div_ceil(FV2_SECTOR_SIZE);
            let batch_sectors = sectors_needed.min(max_batch_sectors);
            let batch_bytes = batch_sectors * FV2_SECTOR_SIZE;
            let sector_off = first_sector * FV2_SECTOR_SIZE as u64;

            let mut tmp = Zeroizing::new(vec![0u8; batch_bytes]);
            let avail = self.inner.len().saturating_sub(sector_off) as usize;
            let to_read = batch_bytes.min(avail);
            if let Some(slice) = tmp.get_mut(..to_read) {
                self.inner.read_exact_at(sector_off, slice)?;
            }
            self.xts
                .decrypt_units(&mut tmp, first_sector, FV2_SECTOR_SIZE)
                .map_err(|e| std::io::Error::other(format!("FileVault 2 XTS decrypt: {e}")))?;

            let copy_len = (batch_bytes - off_in_first).min(rem);
            if let (Some(src), Some(dst)) = (
                tmp.get(off_in_first..off_in_first + copy_len),
                buf.get_mut(done..done + copy_len),
            ) {
                dst.copy_from_slice(src);
            }
            done += copy_len;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        FV2_SECTOR_SIZE as u32
    }
}

/// Unlocks a FileVault 2 Core Storage logical volume using `credential` (user passphrase
/// or Personal Recovery Key) and the parsed [`WrappedVolumeKey`] entries from block
/// `0x0019` (or an external `EncryptedRoot.plist.wipekey`).
///
/// All intermediate derived keys, KEK, and VEK material are zeroized on drop.
pub fn unlock_corestorage_lv(
    lv_dev: Arc<dyn BlockDevice>,
    lv_family_uuid: &str,
    keys: &[WrappedVolumeKey],
    credential: &CoreStorageCredential,
) -> Result<FileVault2Device> {
    if keys.is_empty() {
        return Err(RaidError::Corrupt(
            "no FileVault 2 WrappedVolumeKeys available (encryption context may be wiped; \
             supply external EncryptedRoot.plist.wipekey)"
                .into(),
        ));
    }
    let family_uuid_raw = parse_uuid_bytes(lv_family_uuid).ok_or_else(|| {
        RaidError::Corrupt(format!(
            "invalid Core Storage LV family UUID \"{lv_family_uuid}\""
        ))
    })?;
    let candidates = credential.candidate_passwords();
    let mut budget_left = CS_PBKDF2_BUDGET;

    // Sort cheap slots first so fast recovery/test keys are tried before expensive slots.
    let mut order: Vec<&WrappedVolumeKey> = keys.iter().collect();
    order.sort_by_key(|k| k.iterations);

    for slot in order {
        if slot.iterations == 0 || slot.iterations > MAX_PBKDF2_ITERATIONS {
            continue;
        }
        for pw in &candidates {
            let cost = u64::from(slot.iterations);
            let Some(rem) = budget_left.checked_sub(cost) else {
                return Err(RaidError::Unsupported(
                    "Core Storage PBKDF2 key-derivation budget exhausted".into(),
                ));
            };
            budget_left = rem;

            let mut derived = Zeroizing::new([0u8; 16]);
            if pbkdf2_sha256(
                pw.as_bytes(),
                &slot.salt,
                u64::from(slot.iterations),
                &mut *derived,
            )
            .is_err()
            {
                continue;
            }
            let Ok(Some(kek)) = aes_key_unwrap(&*derived, &slot.wrapped_kek) else {
                continue;
            };
            let Ok(Some(vek_vec)) = aes_key_unwrap(&kek, &slot.wrapped_vek) else {
                continue;
            };
            let mut vek = Zeroizing::new([0u8; 16]);
            let Some(v16) = vek_vec.get(..16) else {
                continue;
            };
            if vek_vec.len() != 16 {
                continue;
            }
            vek.copy_from_slice(v16);
            return FileVault2Device::from_vek(lv_dev, &vek, &family_uuid_raw);
        }
    }

    Err(RaidError::Corrupt(
        "invalid FileVault 2 passphrase or recovery key".into(),
    ))
}

// ---------------------------------------------------------------- Auto-assembly (Fusion Drive & FV2)

/// One logical-to-physical segment of an assembled Core Storage logical volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsSegment {
    /// First logical block.
    pub logical_block: u64,
    /// Number of blocks.
    pub block_count: u64,
    /// 0-based physical volume index (`0` = SSD, `1` = HDD on Fusion Drives).
    pub pv_index: u16,
    /// First physical block on that PV (including any `0x0405`/`0x0505` base offset).
    pub physical_block: u64,
}

/// One assembled Apple Core Storage logical volume (single-PV, Fusion Drive, or FileVault 2).
#[derive(Debug, Clone)]
pub struct AssembledCoreStorage {
    /// Logical Volume Group UUID.
    pub lvg_uuid: String,
    /// Logical Volume Group friendly name.
    pub lvg_name: String,
    /// Logical Volume UUID.
    pub lv_uuid: String,
    /// Logical Volume friendly name.
    pub lv_name: String,
    /// Logical Volume Family UUID (required for FileVault 2 XTS tweak derivation).
    pub lv_family_uuid: String,
    /// Logical volume size in bytes.
    pub lv_size: u64,
    /// Allocation block size in bytes.
    pub block_size: u32,
    /// `true` if the logical volume is encrypted with FileVault 2.
    pub encrypted: bool,
    /// Decoded logical-to-physical segments spanning all PVs in the LVG.
    pub segments: Vec<CsSegment>,
    /// Physical volume UUIDs expected by the LVG that were not found.
    pub missing_pvs: Vec<String>,
    /// Non-fatal warnings (backup header used, missing PV, wiped LVF encryption context, ...).
    pub warnings: Vec<String>,
    /// Immediately readable block device for unencrypted volumes, or a descriptive message
    /// when encrypted (call [`Self::unlock`]) or incomplete.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
    raw_lv_device: Option<Arc<dyn BlockDevice>>,
    wrapped_keys: Vec<WrappedVolumeKey>,
}

impl AssembledCoreStorage {
    /// Returns the FileVault 2 key slots discovered for this volume.
    pub fn wrapped_keys(&self) -> &[WrappedVolumeKey] {
        &self.wrapped_keys
    }

    /// Unlocks an encrypted FileVault 2 logical volume with a user passphrase or
    /// Personal Recovery Key. For an unencrypted volume, returns the underlying readable
    /// device directly.
    pub fn unlock(&self, credential: &CoreStorageCredential) -> Result<Arc<dyn BlockDevice>> {
        if !self.encrypted {
            return self
                .device
                .clone()
                .map_err(|e| RaidError::Corrupt(format!("Core Storage LV unavailable: {e}")));
        }
        let raw = self.raw_lv_device.clone().ok_or_else(|| {
            RaidError::Corrupt("underlying Core Storage logical volume could not be mapped".into())
        })?;
        let dev = unlock_corestorage_lv(raw, &self.lv_family_uuid, &self.wrapped_keys, credential)?;
        Ok(Arc::new(dev))
    }

    /// Unlocks an encrypted FileVault 2 logical volume using key slots decrypted from an
    /// external `EncryptedRoot.plist.wipekey` (see [`decrypt_wipekey_plist`]).
    pub fn unlock_with_keys(
        &self,
        keys: &[WrappedVolumeKey],
        credential: &CoreStorageCredential,
    ) -> Result<Arc<dyn BlockDevice>> {
        let raw = self.raw_lv_device.clone().ok_or_else(|| {
            RaidError::Corrupt("underlying Core Storage logical volume could not be mapped".into())
        })?;
        let dev = unlock_corestorage_lv(raw, &self.lv_family_uuid, keys, credential)?;
        Ok(Arc::new(dev))
    }
}

#[derive(Debug, Clone)]
struct ParsedLvInfo {
    lv_index: u32,
    lv_uuid: String,
    lv_name: String,
    lv_family_uuid: String,
    lv_size: u64,
    encrypted: bool,
}

#[derive(Debug, Clone)]
struct RawExtentEntry {
    logical_block: u64,
    block_count: u64,
    pv_index: u16,
    area_index: u16,
    lv_index: u32,
    physical_block: u64,
}

/// Locates the first GPT partition with the Apple Core Storage type GUID.
fn find_gpt_corestorage_partition(dev: &dyn BlockDevice) -> Option<(u64, u64)> {
    for ss in [512u64, 4096] {
        let Ok(h) = read_vec(dev, ss, 512) else {
            continue;
        };
        if h.get(..8) != Some(b"EFI PART".as_slice()) {
            continue;
        }
        let Some(entries_lba) = le64(&h, 72) else {
            continue;
        };
        let Some(count) = le32(&h, 80).map(|c| u64::from(c).min(1024)) else {
            continue;
        };
        let Some(esize) = le32(&h, 84).map(u64::from) else {
            continue;
        };
        if !(128..=4096).contains(&esize) {
            continue;
        }
        let Some(table_off) = entries_lba.checked_mul(ss) else {
            continue;
        };
        let Some(table_len) = count
            .checked_mul(esize)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Ok(table) = read_vec(dev, table_off, table_len) else {
            continue;
        };
        let Ok(esize_usize) = usize::try_from(esize) else {
            continue;
        };
        let sectors = dev.len() / ss;
        for entry in table.chunks_exact(esize_usize) {
            if entry.get(..16) != Some(GPT_CORE_STORAGE_TYPE.as_slice()) {
                continue;
            }
            let (Some(first), Some(last)) = (le64(entry, 32), le64(entry, 40)) else {
                continue;
            };
            if first <= last && last < sectors {
                let off = first.checked_mul(ss)?;
                let len = last.checked_sub(first)?.checked_add(1)?.checked_mul(ss)?;
                return Some((off, len));
            }
        }
    }
    None
}

fn resolve_corestorage_pv(
    dev: &Arc<dyn BlockDevice>,
) -> Option<(CoreStoragePv, Arc<dyn BlockDevice>)> {
    if let Some(pv) = read_corestorage_pv(&**dev) {
        return Some((pv, dev.clone()));
    }
    let (off, len) = find_gpt_corestorage_partition(&**dev)?;
    let slice: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(dev.clone(), off, len));
    let pv = read_corestorage_pv(&*slice)?;
    Some((pv, slice))
}

fn parse_disk_label_plist(blk: &[u8]) -> Option<plist::Dictionary> {
    // Per spec §2.5: 0xA4 = xml_plist_offset (4B LE), 0xA8 = xml_plist_size (4B LE).
    if let (Some(off), Some(size)) = (le32(blk, 0xA4), le32(blk, 0xA8)) {
        let off = off as usize;
        let size = size as usize;
        if off >= 0x40 && size > 0 {
            if let Some(xml) = blk.get(off..off.saturating_add(size)) {
                if let Ok(val) = plist::Value::from_reader_xml(std::io::Cursor::new(xml)) {
                    if let Some(d) = val.into_dictionary() {
                        return Some(d);
                    }
                }
            }
        }
    }
    extract_xml_plist(blk.get(0x40..).unwrap_or_default())
}

fn parse_pv_uuid_order(dict: &plist::Dictionary) -> Vec<String> {
    let val = dict
        .get("com.apple.corestorage.lvg.physicalVolumes")
        .or_else(|| dict.get("PhysicalVolumes"));
    let Some(val) = val else {
        return Vec::new();
    };
    if let Some(arr) = val.as_array() {
        let mut out = Vec::new();
        for item in arr {
            if let Some(s) = item.as_string() {
                out.push(s.to_ascii_lowercase());
            } else if let Some(d) = item.as_dictionary() {
                if let Some(u) = plist_str(
                    d,
                    &[
                        "com.apple.corestorage.pv.uuid",
                        "PhysicalVolumeUUID",
                        "UUID",
                    ],
                ) {
                    out.push(u.to_ascii_lowercase());
                }
            }
        }
        return out;
    }
    if let Some(d) = val.as_dictionary() {
        let mut indexed: Vec<(u64, String)> = Vec::new();
        for (idx_fallback, (k, v)) in d.iter().enumerate() {
            let idx = v
                .as_dictionary()
                .and_then(|sub| sub.get("PVIndex").or_else(|| sub.get("Index")))
                .and_then(plist_u64)
                .unwrap_or(idx_fallback as u64);
            indexed.push((idx, k.to_ascii_lowercase()));
        }
        indexed.sort_by_key(|(i, _)| *i);
        return indexed.into_iter().map(|(_, u)| u).collect();
    }
    Vec::new()
}

fn parse_lvs_from_disk_label(dict: &plist::Dictionary) -> Vec<ParsedLvInfo> {
    let mut out = Vec::new();
    let val = dict
        .get("com.apple.corestorage.lvg.logicalVolumes")
        .or_else(|| dict.get("LogicalVolumes"));
    let Some(val) = val else {
        return out;
    };
    if let Some(arr) = val.as_array() {
        for (i, item) in arr.iter().enumerate() {
            if let Some(d) = item.as_dictionary() {
                out.push(lv_info_from_dict(d, i as u32));
            } else if let Some(uuid) = item.as_string() {
                out.push(ParsedLvInfo {
                    lv_index: i as u32,
                    lv_uuid: uuid.to_ascii_lowercase(),
                    lv_name: String::new(),
                    lv_family_uuid: String::new(),
                    lv_size: 0,
                    encrypted: false,
                });
            }
        }
    } else if let Some(d) = val.as_dictionary() {
        for (i, (k, item)) in d.iter().enumerate() {
            if let Some(sub) = item.as_dictionary() {
                let mut info = lv_info_from_dict(sub, i as u32);
                if info.lv_uuid.is_empty() {
                    info.lv_uuid = k.to_ascii_lowercase();
                }
                out.push(info);
            }
        }
    }
    out
}

fn lv_info_from_dict(d: &plist::Dictionary, default_idx: u32) -> ParsedLvInfo {
    let lv_uuid = plist_str(
        d,
        &["com.apple.corestorage.lv.uuid", "LogicalVolumeUUID", "UUID"],
    )
    .unwrap_or_default()
    .to_ascii_lowercase();
    let lv_name = plist_str(d, &["com.apple.corestorage.lv.name", "Name"])
        .unwrap_or_default()
        .to_string();
    let lv_family_uuid = plist_str(
        d,
        &[
            "com.apple.corestorage.lv.familyUUID",
            "LogicalVolumeFamilyUUID",
            "FamilyUUID",
        ],
    )
    .unwrap_or_default()
    .to_ascii_lowercase();
    let lv_size = d
        .get("com.apple.corestorage.lv.size")
        .or_else(|| d.get("Size"))
        .and_then(plist_u64)
        .unwrap_or(0);
    let encrypted = d
        .get("com.apple.corestorage.lv.encrypted")
        .or_else(|| d.get("Encrypted"))
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);
    let lv_index = d
        .get("com.apple.corestorage.lv.index")
        .or_else(|| d.get("LVIndex"))
        .and_then(plist_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(default_idx);
    ParsedLvInfo {
        lv_index,
        lv_uuid,
        lv_name,
        lv_family_uuid,
        lv_size,
        encrypted,
    }
}

fn parse_0305_extents(payload: &[u8]) -> Vec<RawExtentEntry> {
    let Some(count) = le32(payload, 0x00) else {
        return Vec::new();
    };
    let count = (count as usize).min(CS_MAX_EXTENTS);
    let mut out = Vec::with_capacity(count.min(256));
    let mut off = 0x08usize;
    for _ in 0..count {
        let Some(entry) = payload.get(off..off.saturating_add(32)) else {
            break;
        };
        let (
            Some(logical_block),
            Some(block_count),
            Some(pv_index),
            Some(area_index),
            Some(lv_index),
            Some(physical_block),
        ) = (
            le64(entry, 0x00),
            le64(entry, 0x08),
            le16(entry, 0x10),
            le16(entry, 0x12),
            le32(entry, 0x14),
            le64(entry, 0x18),
        )
        else {
            break;
        };
        if block_count > 0 {
            out.push(RawExtentEntry {
                logical_block,
                block_count,
                pv_index,
                area_index,
                lv_index,
                physical_block,
            });
        }
        off += 32;
    }
    out
}

fn parse_0405_pv_areas(payload: &[u8]) -> BTreeMap<(u16, u16), u64> {
    let mut out = BTreeMap::new();
    let Some(count) = le32(payload, 0x00) else {
        return out;
    };
    let count = (count as usize).min(CS_MAX_AREAS);
    let mut off = 0x08usize;
    for _ in 0..count {
        let Some(entry) = payload.get(off..off.saturating_add(24)) else {
            break;
        };
        let (Some(pv_index), Some(area_type), Some(area_index), Some(start_block)) = (
            le16(entry, 0x00),
            le16(entry, 0x02),
            le32(entry, 0x04),
            le64(entry, 0x08),
        ) else {
            break;
        };
        if area_type == 0 {
            if let Ok(ai) = u16::try_from(area_index) {
                out.insert((pv_index, ai), start_block);
            }
        }
        off += 24;
    }
    out
}

fn parse_0505_base_table(payload: &[u8]) -> BTreeMap<(u16, u16), u64> {
    let mut out = BTreeMap::new();
    let Some(count) = le32(payload, 0x00) else {
        return out;
    };
    let count = (count as usize).min(CS_MAX_AREAS);
    let mut off = 0x08usize;
    for _ in 0..count {
        let Some(entry) = payload.get(off..off.saturating_add(16)) else {
            break;
        };
        let (Some(pv_index), Some(area_index), Some(base_block)) =
            (le16(entry, 0x00), le16(entry, 0x02), le64(entry, 0x08))
        else {
            break;
        };
        out.insert((pv_index, area_index), base_block);
        off += 16;
    }
    out
}

type DecodedMetaBlock = (CsMetaBlockHeader, Vec<u8>);
type MetaBlockMap = BTreeMap<(u16, u64), DecodedMetaBlock>;
type PvGroupMap = BTreeMap<String, Vec<(CoreStoragePv, Arc<dyn BlockDevice>)>>;

/// Scans all metadata regions on a Core Storage PV and returns the freshest decoded
/// `(block_type, object_id) -> (header, full_plaintext_block)` map.
fn scan_pv_metadata_blocks(
    dev: &dyn BlockDevice,
    pv: &CoreStoragePv,
) -> (Option<DecodedMetaBlock>, MetaBlockMap) {
    let lvg_uuid = parse_uuid_bytes(&pv.lvg_uuid).unwrap_or([0u8; 16]);
    let pv_uuid = parse_uuid_bytes(&pv.pv_uuid).unwrap_or([0u8; 16]);
    let bs = u64::from(pv.block_size);
    let meta_size = (pv.metadata_size as usize).clamp(pv.block_size as usize, CS_MAX_METADATA_SCAN);

    let mut best_label: Option<(CsMetaBlockHeader, Vec<u8>, u64)> = None;
    let mut seen_offsets = BTreeSet::new();

    for &blk_no in &pv.metadata_blocks {
        if blk_no == 0 {
            continue;
        }
        let Some(byte_off) = blk_no.checked_mul(bs) else {
            continue;
        };
        if !seen_offsets.insert(byte_off) || byte_off >= dev.len() {
            continue;
        }
        let probe_len = CS_DEFAULT_META_BLOCK_SIZE
            .min(meta_size)
            .min((dev.len() - byte_off) as usize);
        let Ok(raw) = read_vec(dev, byte_off, probe_len) else {
            continue;
        };
        if let Some((hdr, plain)) =
            decode_metadata_block(&raw, &pv.encryption_key_data, &lvg_uuid, &pv_uuid)
        {
            if hdr.block_type == CS_BLOCK_DISK_LABEL
                && best_label
                    .as_ref()
                    .is_none_or(|(b, _, _)| hdr.transaction_id > b.transaction_id)
            {
                best_label = Some((hdr, plain, byte_off));
            }
        }
    }

    let mut blocks: BTreeMap<(u16, u64), (CsMetaBlockHeader, Vec<u8>)> = BTreeMap::new();
    let Some((label_hdr, label_plain, label_off)) = best_label else {
        return (None, blocks);
    };

    // Determine metadata scan ranges: primary region starting at label_off, plus any
    // explicit encrypted metadata offset referenced in the 0x0011 plist.
    let step = label_hdr
        .block_size
        .clamp(pv.block_size as usize, CS_MAX_META_BLOCK_SIZE);
    let mut scan_regions: Vec<(u64, usize)> = vec![(label_off, meta_size)];
    if let Some(dict) = parse_disk_label_plist(&label_plain) {
        let enc_blk = dict
            .get("com.apple.corestorage.lvg.encryptedMetadataBlock")
            .or_else(|| dict.get("EncryptedMetadataBlock"))
            .and_then(plist_u64);
        let enc_sz = dict
            .get("com.apple.corestorage.lvg.encryptedMetadataSize")
            .or_else(|| dict.get("EncryptedMetadataSize"))
            .and_then(plist_u64)
            .map_or(meta_size, |s| (s as usize).min(CS_MAX_METADATA_SCAN));
        if let Some(b) = enc_blk {
            if let Some(off) = b.checked_mul(bs) {
                if off != label_off && off < dev.len() {
                    scan_regions.push((off, enc_sz));
                }
            }
        }
    }

    for (region_start, region_len) in scan_regions {
        let avail = dev.len().saturating_sub(region_start) as usize;
        let len = region_len.min(avail).min(CS_MAX_METADATA_SCAN);
        let Ok(buf) = read_vec(dev, region_start, len) else {
            continue;
        };
        let mut pos = 0usize;
        while pos + step <= buf.len() {
            let Some(chunk) = buf.get(pos..pos + step) else {
                break;
            };
            if let Some((hdr, plain)) =
                decode_metadata_block(chunk, &pv.encryption_key_data, &lvg_uuid, &pv_uuid)
            {
                let key = (hdr.block_type, hdr.object_id);
                let replace = blocks
                    .get(&key)
                    .is_none_or(|(prev, _)| hdr.transaction_id > prev.transaction_id);
                if replace {
                    blocks.insert(key, (hdr, plain));
                }
            }
            pos += step;
        }
    }

    (Some((label_hdr, label_plain)), blocks)
}

/// Groups Core Storage physical volumes in `devs` by `volume_group_uuid`, decodes the
/// encrypted metadata blocks (`0x0011`, `0x0019`, `0x001a`, `0x0305`, `0x0405`, `0x0505`),
/// stitches multi-PV Fusion Drive segment maps, exposes unencrypted logical volumes as
/// readable devices, and reports FileVault 2 encrypted volumes with [`AssembledCoreStorage::unlock`].
pub fn assemble_corestorage(devs: &[Arc<dyn BlockDevice>]) -> Vec<AssembledCoreStorage> {
    let mut groups: PvGroupMap = BTreeMap::new();
    for dev in devs {
        if let Some((pv, part)) = resolve_corestorage_pv(dev) {
            groups
                .entry(pv.lvg_uuid.to_ascii_lowercase())
                .or_default()
                .push((pv, part));
        }
    }

    let mut out = Vec::new();
    for (lvg_uuid, pvs) in groups {
        let mut group_warnings = Vec::new();
        for (pv, _) in &pvs {
            if pv.from_backup {
                group_warnings.push(format!(
                    "PV {} primary header invalid; recovered from backup header",
                    pv.pv_uuid
                ));
            }
            if !pv.checksum_ok {
                group_warnings.push(format!("PV {} header CRC-32C mismatch", pv.pv_uuid));
            }
        }

        // Scan metadata across all present PVs and keep the highest transaction_id blocks.
        let mut best_label: Option<(CsMetaBlockHeader, Vec<u8>)> = None;
        let mut merged_blocks: BTreeMap<(u16, u64), (CsMetaBlockHeader, Vec<u8>)> = BTreeMap::new();
        let mut block_size = pvs.first().map_or(4096, |(p, _)| p.block_size);

        for (pv, dev) in &pvs {
            block_size = pv.block_size;
            let (label, blocks) = scan_pv_metadata_blocks(&**dev, pv);
            if let Some((lh, lp)) = label {
                if best_label
                    .as_ref()
                    .is_none_or(|(prev, _)| lh.transaction_id > prev.transaction_id)
                {
                    best_label = Some((lh, lp));
                }
            }
            for (k, (hdr, plain)) in blocks {
                let replace = merged_blocks
                    .get(&k)
                    .is_none_or(|(prev, _)| hdr.transaction_id > prev.transaction_id);
                if replace {
                    merged_blocks.insert(k, (hdr, plain));
                }
            }
        }

        let Some((_, label_plain)) = best_label else {
            continue;
        };
        let label_dict = parse_disk_label_plist(&label_plain).unwrap_or_default();

        let lvg_name = plist_str(&label_dict, &["com.apple.corestorage.lvg.name", "Name"])
            .unwrap_or_default()
            .to_string();
        let effective_lvg_uuid =
            plist_str(&label_dict, &["com.apple.corestorage.lvg.uuid", "UUID"])
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| lvg_uuid.clone());

        // Map PV UUIDs to 0-based `pv_index`.
        let mut pv_order = parse_pv_uuid_order(&label_dict);
        if pv_order.is_empty() {
            pv_order = pvs
                .iter()
                .map(|(p, _)| p.pv_uuid.to_ascii_lowercase())
                .collect();
        }
        let mut pv_by_uuid: BTreeMap<String, Arc<dyn BlockDevice>> = BTreeMap::new();
        for (pv, dev) in &pvs {
            pv_by_uuid.insert(pv.pv_uuid.to_ascii_lowercase(), dev.clone());
        }
        let mut pv_slots: Vec<Option<Arc<dyn BlockDevice>>> = Vec::with_capacity(pv_order.len());
        let mut missing_pvs = Vec::new();
        for u in &pv_order {
            if let Some(d) = pv_by_uuid.get(u) {
                pv_slots.push(Some(d.clone()));
            } else {
                pv_slots.push(None);
                missing_pvs.push(u.clone());
                group_warnings.push(format!("physical volume {u} is missing from LVG"));
            }
        }

        // Collect wrapped encryption keys from Disk Label (if inline) and 0x0019 blocks.
        let mut wrapped_keys = Vec::new();
        extract_wrapped_keys_from_dict(&label_dict, &mut wrapped_keys);
        if let Some(lvfs) = label_dict
            .get("com.apple.corestorage.lvg.logicalVolumeFamilies")
            .or_else(|| label_dict.get("LogicalVolumeFamilies"))
        {
            if let Some(arr) = lvfs.as_array() {
                for item in arr {
                    if let Some(d) = item.as_dictionary() {
                        extract_wrapped_keys_from_dict(d, &mut wrapped_keys);
                    }
                }
            } else if let Some(d) = lvfs.as_dictionary() {
                for (_, item) in d {
                    if let Some(sub) = item.as_dictionary() {
                        extract_wrapped_keys_from_dict(sub, &mut wrapped_keys);
                    }
                }
            }
        }

        let mut lvf_wiped = false;
        for ((btype, _), (_, plain)) in &merged_blocks {
            if *btype == CS_BLOCK_LVF_CRYPTO {
                let payload = plain.get(0x40..).unwrap_or_default();
                if payload.windows(8).any(|w| w == b"LVFwiped") {
                    lvf_wiped = true;
                    group_warnings.push(
                        "FileVault 2 encryption context (0x0019) is wiped (\"LVFwiped\"): \
                         supply external EncryptedRoot.plist.wipekey to unlock"
                            .into(),
                    );
                } else if let Some(d) = extract_xml_plist(payload) {
                    extract_wrapped_keys_from_dict(&d, &mut wrapped_keys);
                }
            }
        }

        // Collect PV data area base offsets (0x0405 and 0x0505).
        let mut pv_base_offsets: BTreeMap<(u16, u16), u64> = BTreeMap::new();
        for ((btype, _), (_, plain)) in &merged_blocks {
            let payload = plain.get(0x40..).unwrap_or_default();
            if *btype == CS_BLOCK_PV_AREAS {
                for (k, v) in parse_0405_pv_areas(payload) {
                    pv_base_offsets.entry(k).or_insert(v);
                }
            }
        }
        // 0x0505 takes precedence over 0x0405 if both define the same (pv_index, area_index).
        for ((btype, _), (_, plain)) in &merged_blocks {
            let payload = plain.get(0x40..).unwrap_or_default();
            if *btype == CS_BLOCK_EXTENT_BASE {
                for (k, v) in parse_0505_base_table(payload) {
                    pv_base_offsets.insert(k, v);
                }
            }
        }

        // Collect all 0x0305 extent entries.
        let mut raw_extents = Vec::new();
        for ((btype, _), (_, plain)) in &merged_blocks {
            if *btype == CS_BLOCK_LV_EXTENTS {
                let payload = plain.get(0x40..).unwrap_or_default();
                raw_extents.extend(parse_0305_extents(payload));
            }
        }

        // Collect LV descriptors from Disk Label + 0x001a blocks.
        let mut lvs = parse_lvs_from_disk_label(&label_dict);
        for ((btype, obj_id), (_, plain)) in &merged_blocks {
            if *btype != CS_BLOCK_LV_DESC {
                continue;
            }
            let payload = plain.get(0x40..).unwrap_or_default();
            let Some(d) = extract_xml_plist(payload) else {
                continue;
            };
            let info = lv_info_from_dict(&d, (*obj_id).min(u64::from(u32::MAX)) as u32);
            if let Some(existing) = lvs
                .iter_mut()
                .find(|lv| !info.lv_uuid.is_empty() && lv.lv_uuid == info.lv_uuid)
            {
                if !info.lv_name.is_empty() {
                    existing.lv_name = info.lv_name;
                }
                if !info.lv_family_uuid.is_empty() {
                    existing.lv_family_uuid = info.lv_family_uuid;
                }
                if info.lv_size > 0 {
                    existing.lv_size = info.lv_size;
                }
                existing.encrypted |= info.encrypted;
            } else {
                lvs.push(info);
            }
        }
        if lvs.is_empty() && !raw_extents.is_empty() {
            lvs.push(ParsedLvInfo {
                lv_index: 0,
                lv_uuid: effective_lvg_uuid.clone(),
                lv_name: lvg_name.clone(),
                lv_family_uuid: String::new(),
                lv_size: 0,
                encrypted: !wrapped_keys.is_empty() || lvf_wiped,
            });
        }

        let multi_lv = lvs.len() > 1;
        for lv in lvs {
            let mut segments = Vec::new();
            let mut max_end_blocks = 0u64;
            for e in &raw_extents {
                if multi_lv && e.lv_index != lv.lv_index {
                    continue;
                }
                let base = pv_base_offsets
                    .get(&(e.pv_index, e.area_index))
                    .copied()
                    .or_else(|| pv_base_offsets.get(&(e.pv_index, 0)).copied())
                    .unwrap_or(0);
                let Some(phys) = base.checked_add(e.physical_block) else {
                    continue;
                };
                max_end_blocks = max_end_blocks.max(e.logical_block.saturating_add(e.block_count));
                segments.push(CsSegment {
                    logical_block: e.logical_block,
                    block_count: e.block_count,
                    pv_index: e.pv_index,
                    physical_block: phys,
                });
            }
            segments.sort_by_key(|s| s.logical_block);

            let bs = u64::from(block_size);
            let inferred_size = max_end_blocks.saturating_mul(bs);
            let lv_size = if lv.lv_size > 0 {
                lv.lv_size
            } else {
                inferred_size
            };
            let encrypted = lv.encrypted || !wrapped_keys.is_empty() || lvf_wiped;

            let map = CoreStorageMap {
                block_size: bs,
                lv_size,
                extents: segments
                    .iter()
                    .map(|s| CoreStorageExtent {
                        logical_block: s.logical_block,
                        block_count: s.block_count,
                        pv_index: s.pv_index,
                        physical_block: s.physical_block,
                    })
                    .collect(),
            };
            let raw_dev = open_corestorage_lv(&map, &pv_slots)
                .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                .map_err(|e| e.to_string());

            let (device, raw_lv_device) = if encrypted {
                match raw_dev {
                    Ok(d) => (
                        Err(
                            "encrypted FileVault 2 volume: call unlock() with passphrase or \
                             recovery key"
                                .into(),
                        ),
                        Some(d),
                    ),
                    Err(e) => (Err(e), None),
                }
            } else {
                (raw_dev, None)
            };

            out.push(AssembledCoreStorage {
                lvg_uuid: effective_lvg_uuid.clone(),
                lvg_name: lvg_name.clone(),
                lv_uuid: lv.lv_uuid,
                lv_name: lv.lv_name,
                lv_family_uuid: lv.lv_family_uuid,
                lv_size,
                block_size,
                encrypted,
                segments,
                missing_pvs: missing_pvs.clone(),
                warnings: group_warnings.clone(),
                device,
                raw_lv_device,
                wrapped_keys: wrapped_keys.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bib_crypto::primitives::aes_key_wrap;
    use bib_io::MemoryBlockDevice;

    const KIB: usize = 1024;
    const MIB: usize = 1024 * 1024;

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        let mut v = vec![0u8; len];
        for b in &mut v {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        v
    }

    fn read_ragged(dev: &dyn BlockDevice) -> Vec<u8> {
        let mut v = vec![0u8; dev.len() as usize];
        let mut pos = 0usize;
        let mut step = 17usize;
        while pos < v.len() {
            let n = step.min(v.len() - pos);
            dev.read_exact_at(pos as u64, &mut v[pos..pos + n]).unwrap();
            pos += n;
            step = (step * 13 + 5) % 13_337 + 1;
        }
        v
    }

    fn build_pv_header(
        pv_uuid: [u8; 16],
        lvg_uuid: [u8; 16],
        key_data: [u8; 16],
        pv_size: u64,
        block_size: u32,
        metadata_size: u32,
        metadata_blocks: [u64; 4],
    ) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0x04..0x08].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        h[0x08..0x0A].copy_from_slice(&1u16.to_le_bytes());
        h[0x0A..0x0C].copy_from_slice(&CS_BLOCK_PV_HEADER.to_le_bytes());
        h[0x30..0x34].copy_from_slice(&512u32.to_le_bytes());
        h[0x40..0x48].copy_from_slice(&pv_size.to_le_bytes());
        h[0x58..0x5A].copy_from_slice(b"CS");
        h[0x5A..0x5E].copy_from_slice(&1u32.to_le_bytes());
        h[0x60..0x64].copy_from_slice(&block_size.to_le_bytes());
        h[0x64..0x68].copy_from_slice(&metadata_size.to_le_bytes());
        for (i, &mb) in metadata_blocks.iter().enumerate() {
            h[0x68 + i * 8..0x70 + i * 8].copy_from_slice(&mb.to_le_bytes());
        }
        h[0xA8..0xAC].copy_from_slice(&16u32.to_le_bytes());
        h[0xAC..0xB0].copy_from_slice(&2u32.to_le_bytes());
        h[0xB0..0xC0].copy_from_slice(&key_data);
        h[0x130..0x140].copy_from_slice(&pv_uuid);
        h[0x140..0x150].copy_from_slice(&lvg_uuid);
        let crc = core_storage_crc32c(0xFFFF_FFFF, &h[0x08..]);
        h[0x00..0x04].copy_from_slice(&crc.to_le_bytes());
        h
    }

    fn build_meta_block(
        block_type: u16,
        tx_id: u64,
        block_number: u64,
        object_id: u64,
        payload: &[u8],
        encrypt_with: Option<(&[u8; 16], &[u8; 16])>,
    ) -> Vec<u8> {
        let mut blk = vec![0u8; CS_DEFAULT_META_BLOCK_SIZE];
        blk[0x04..0x08].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        blk[0x08..0x0A].copy_from_slice(&1u16.to_le_bytes());
        blk[0x0A..0x0C].copy_from_slice(&block_type.to_le_bytes());
        blk[0x10..0x18].copy_from_slice(&tx_id.to_le_bytes());
        blk[0x20..0x28].copy_from_slice(&block_number.to_le_bytes());
        blk[0x28..0x30].copy_from_slice(&object_id.to_le_bytes());
        blk[0x30..0x34].copy_from_slice(&(CS_DEFAULT_META_BLOCK_SIZE as u32).to_le_bytes());
        blk[0x40..0x40 + payload.len()].copy_from_slice(payload);
        let crc = core_storage_crc32c(0xFFFF_FFFF, &blk[0x08..]);
        blk[0x00..0x04].copy_from_slice(&crc.to_le_bytes());
        if let Some((k1, k2)) = encrypt_with {
            let mut key = [0u8; 32];
            key[..16].copy_from_slice(k1);
            key[16..].copy_from_slice(k2);
            let xts = Xts::new(&key).unwrap();
            xts.process(&mut blk, [0u8; 16], false);
        }
        blk
    }

    fn build_disk_label_block(tx_id: u64, xml: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; 0x80 + xml.len()];
        let xml_off = 0xC0u32; // block offset = 0x40 + 0x80
        payload[0x00..0x04].copy_from_slice(&(64 * KIB as u32).to_le_bytes());
        payload[0x04..0x08].copy_from_slice(&3u32.to_le_bytes());
        payload[0x60..0x64].copy_from_slice(&0x40u32.to_le_bytes()); // block offset 0xA0
        payload[0x64..0x68].copy_from_slice(&xml_off.to_le_bytes()); // block offset 0xA4
        payload[0x68..0x6C].copy_from_slice(&(xml.len() as u32).to_le_bytes()); // block offset 0xA8
        payload[0x80..0x80 + xml.len()].copy_from_slice(xml);
        build_meta_block(CS_BLOCK_DISK_LABEL, tx_id, 0, 1, &payload, None)
    }

    fn encode_0305(entries: &[(u64, u64, u16, u16, u32, u64)]) -> Vec<u8> {
        let mut p = Vec::with_capacity(8 + entries.len() * 32);
        p.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        for &(lb, cnt, pv, area, lvi, pb) in entries {
            p.extend_from_slice(&lb.to_le_bytes());
            p.extend_from_slice(&cnt.to_le_bytes());
            p.extend_from_slice(&pv.to_le_bytes());
            p.extend_from_slice(&area.to_le_bytes());
            p.extend_from_slice(&lvi.to_le_bytes());
            p.extend_from_slice(&pb.to_le_bytes());
        }
        p
    }

    fn encode_0405(areas: &[(u16, u16, u32, u64, u64)]) -> Vec<u8> {
        let mut p = Vec::with_capacity(8 + areas.len() * 24);
        p.extend_from_slice(&(areas.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        for &(pv, atype, aidx, start, count) in areas {
            p.extend_from_slice(&pv.to_le_bytes());
            p.extend_from_slice(&atype.to_le_bytes());
            p.extend_from_slice(&aidx.to_le_bytes());
            p.extend_from_slice(&start.to_le_bytes());
            p.extend_from_slice(&count.to_le_bytes());
        }
        p
    }

    fn encode_0505(bases: &[(u16, u16, u64)]) -> Vec<u8> {
        let mut p = Vec::with_capacity(8 + bases.len() * 16);
        p.extend_from_slice(&(bases.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        for &(pv, aidx, base) in bases {
            p.extend_from_slice(&pv.to_le_bytes());
            p.extend_from_slice(&aidx.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes());
            p.extend_from_slice(&base.to_le_bytes());
        }
        p
    }

    fn build_passphrase_wrapped_kek(
        password: &[u8],
        salt: &[u8; 16],
        iterations: u32,
        kek: &[u8; 16],
    ) -> Vec<u8> {
        let mut derived = [0u8; 16];
        pbkdf2_sha256(password, salt, u64::from(iterations), &mut derived).unwrap();
        let wrapped = aes_key_wrap(&derived, kek).unwrap();
        let mut blob = vec![0u8; 284];
        blob[0x00..0x04].copy_from_slice(&3u32.to_le_bytes());
        blob[0x04..0x08].copy_from_slice(&16u32.to_le_bytes());
        blob[0x08..0x18].copy_from_slice(salt);
        blob[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        blob[0x1C..0x20].copy_from_slice(&(wrapped.len() as u32).to_le_bytes());
        blob[0x20..0x20 + wrapped.len()].copy_from_slice(&wrapped);
        blob[280..284].copy_from_slice(&iterations.to_le_bytes());
        blob
    }

    fn build_kek_wrapped_vek(kek: &[u8; 16], vek: &[u8; 16]) -> Vec<u8> {
        let wrapped = aes_key_wrap(kek, vek).unwrap();
        let mut blob = vec![0u8; 256];
        blob[0x00..0x04].copy_from_slice(&2u32.to_le_bytes());
        blob[0x04..0x08].copy_from_slice(&(wrapped.len() as u32).to_le_bytes());
        blob[0x08..0x08 + wrapped.len()].copy_from_slice(&wrapped);
        blob
    }

    fn plist_to_xml(d: plist::Dictionary) -> Vec<u8> {
        let mut out = Vec::new();
        plist::Value::Dictionary(d).to_writer_xml(&mut out).unwrap();
        out
    }

    #[test]
    fn sha256_and_base64_vectors() {
        // FIPS 180-4 SHA-256 test vectors.
        assert_eq!(
            bib_io::bytes::to_hex(&sha256_parts(&[b""])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            bib_io::bytes::to_hex(&sha256_parts(&[b"a", b"bc"])),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(decode_base64("SGVsbG8=").unwrap(), b"Hello");
        assert_eq!(decode_base64("YWJj\nZA==").unwrap(), b"abcd");
    }

    #[test]
    fn corestorage_backup_pv_header_fallback() {
        let pv_uuid = [0x11; 16];
        let lvg_uuid = [0x22; 16];
        let key_data = [0x33; 16];
        let mut img = vec![0u8; 256 * KIB];
        let hdr = build_pv_header(
            pv_uuid,
            lvg_uuid,
            key_data,
            img.len() as u64,
            4096,
            64 * KIB as u32,
            [2, 0, 0, 0],
        );
        // Primary header at 0 is wiped; backup header sits in the last 512 bytes.
        let tail = img.len() - 512;
        img[tail..].copy_from_slice(&hdr);

        let dev = MemoryBlockDevice::new(img);
        let pv = read_corestorage_pv(&dev).unwrap();
        assert!(pv.from_backup);
        assert!(pv.checksum_ok);
        assert_eq!(pv.pv_uuid, uuid_text(&pv_uuid));
        assert_eq!(pv.lvg_uuid, uuid_text(&lvg_uuid));
        assert_eq!(pv.encryption_key_size, 16);
        assert_eq!(pv.encryption_key_data, key_data);
    }

    #[test]
    fn corestorage_unencrypted_single_pv_roundtrip() {
        let pv_uuid = [0xA1; 16];
        let lvg_uuid = [0xB1; 16];
        let lv_uuid = [0xC1; 16];
        let key_data = [0xD1; 16];
        let bs = 4096usize;
        let meta_start_blk = 2u64; // byte offset 8 KiB
        let meta_size = 64 * KIB as u32;
        let data_base_blk = 32u64; // byte offset 128 KiB
        let lv_blocks = 48u64;
        let payload = pattern(lv_blocks as usize * bs, 901);

        let mut img = vec![0u8; MIB];
        let hdr = build_pv_header(
            pv_uuid,
            lvg_uuid,
            key_data,
            img.len() as u64,
            bs as u32,
            meta_size,
            [meta_start_blk, 0, 0, 0],
        );
        img[..512].copy_from_slice(&hdr);
        let tail = img.len() - 512;
        img[tail..].copy_from_slice(&hdr);

        // Write Disk Label (0x0011) plist.
        let mut lvg_d = plist::Dictionary::new();
        lvg_d.insert(
            "com.apple.corestorage.lvg.name".into(),
            "Macintosh HD".into(),
        );
        lvg_d.insert(
            "com.apple.corestorage.lvg.uuid".into(),
            uuid_text(&lvg_uuid).into(),
        );
        lvg_d.insert(
            "PhysicalVolumes".into(),
            plist::Value::Array(vec![uuid_text(&pv_uuid).into()]),
        );
        let label_blk = build_disk_label_block(5, &plist_to_xml(lvg_d));

        // Encrypted 0x001a LV descriptor (also verify pv_uuid tweak-key compatibility here!).
        let mut lv_d = plist::Dictionary::new();
        lv_d.insert(
            "com.apple.corestorage.lv.uuid".into(),
            uuid_text(&lv_uuid).into(),
        );
        lv_d.insert("com.apple.corestorage.lv.name".into(), "MacOSData".into());
        lv_d.insert(
            "com.apple.corestorage.lv.size".into(),
            plist::Value::Integer((lv_blocks * bs as u64).into()),
        );
        lv_d.insert(
            "com.apple.corestorage.lv.encrypted".into(),
            plist::Value::Boolean(false),
        );
        let blk_1a = build_meta_block(
            CS_BLOCK_LV_DESC,
            5,
            1,
            10,
            &plist_to_xml(lv_d),
            Some((&key_data, &pv_uuid)),
        );
        let blk_0405 = build_meta_block(
            CS_BLOCK_PV_AREAS,
            5,
            2,
            11,
            &encode_0405(&[(0, 0, 0, data_base_blk, 200)]),
            Some((&key_data, &lvg_uuid)),
        );
        let blk_0305 = build_meta_block(
            CS_BLOCK_LV_EXTENTS,
            5,
            3,
            12,
            &encode_0305(&[(0, 20, 0, 0, 0, 0), (20, 28, 0, 0, 0, 40)]),
            Some((&key_data, &lvg_uuid)),
        );

        let m = meta_start_blk as usize * bs;
        img[m..m + CS_DEFAULT_META_BLOCK_SIZE].copy_from_slice(&label_blk);
        img[m + CS_DEFAULT_META_BLOCK_SIZE..m + 2 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_1a);
        img[m + 2 * CS_DEFAULT_META_BLOCK_SIZE..m + 3 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_0405);
        img[m + 3 * CS_DEFAULT_META_BLOCK_SIZE..m + 4 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_0305);

        // Place payload into physical blocks (relative to data_base_blk).
        let p0 = data_base_blk as usize * bs;
        img[p0..p0 + 20 * bs].copy_from_slice(&payload[..20 * bs]);
        let p1 = (data_base_blk as usize + 40) * bs;
        img[p1..p1 + 28 * bs].copy_from_slice(&payload[20 * bs..]);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let assembled = assemble_corestorage(&[dev]);
        assert_eq!(assembled.len(), 1);
        let lv = &assembled[0];
        assert!(!lv.encrypted);
        assert_eq!(lv.lvg_name, "Macintosh HD");
        assert_eq!(lv.lv_name, "MacOSData");
        assert_eq!(lv.segments.len(), 2);
        let readable = lv.device.as_ref().unwrap();
        assert_eq!(read_ragged(&**readable), payload);
    }

    #[test]
    fn corestorage_unencrypted_fusion_drive_two_pvs() {
        let ssd_uuid = [0x01; 16];
        let hdd_uuid = [0x02; 16];
        let lvg_uuid = [0x77; 16];
        let lv_uuid = [0x88; 16];
        let key_data = [0x99; 16];
        let bs = 4096usize;
        let meta_blk = 2u64;
        let meta_size = 64 * KIB as u32;
        let lv_blocks = 128u64; // 512 KiB
        let payload = pattern(lv_blocks as usize * bs, 902);

        let mut ssd = vec![0u8; MIB];
        let mut hdd = vec![0u8; 2 * MIB];
        let ssd_hdr = build_pv_header(
            ssd_uuid,
            lvg_uuid,
            key_data,
            ssd.len() as u64,
            bs as u32,
            meta_size,
            [meta_blk, 0, 0, 0],
        );
        ssd[..512].copy_from_slice(&ssd_hdr);
        let hdd_hdr = build_pv_header(
            hdd_uuid,
            lvg_uuid,
            key_data,
            hdd.len() as u64,
            bs as u32,
            meta_size,
            [meta_blk, 0, 0, 0],
        );
        hdd[..512].copy_from_slice(&hdd_hdr);

        let mut lvg_d = plist::Dictionary::new();
        lvg_d.insert(
            "com.apple.corestorage.lvg.name".into(),
            "Fusion Drive".into(),
        );
        lvg_d.insert(
            "com.apple.corestorage.lvg.uuid".into(),
            uuid_text(&lvg_uuid).into(),
        );
        lvg_d.insert(
            "PhysicalVolumes".into(),
            plist::Value::Array(vec![
                uuid_text(&ssd_uuid).into(),
                uuid_text(&hdd_uuid).into(),
            ]),
        );
        let label_blk = build_disk_label_block(9, &plist_to_xml(lvg_d));

        let mut lv_d = plist::Dictionary::new();
        lv_d.insert(
            "com.apple.corestorage.lv.uuid".into(),
            uuid_text(&lv_uuid).into(),
        );
        lv_d.insert("com.apple.corestorage.lv.name".into(), "FusionLV".into());
        lv_d.insert(
            "com.apple.corestorage.lv.size".into(),
            plist::Value::Integer((lv_blocks * bs as u64).into()),
        );
        let blk_1a = build_meta_block(
            CS_BLOCK_LV_DESC,
            9,
            1,
            10,
            &plist_to_xml(lv_d),
            Some((&key_data, &lvg_uuid)),
        );
        // Base offsets via 0x0505: PV 0 (SSD) base = 32, PV 1 (HDD) base = 64.
        let blk_0505 = build_meta_block(
            CS_BLOCK_EXTENT_BASE,
            9,
            2,
            11,
            &encode_0505(&[(0, 0, 32), (1, 0, 64)]),
            Some((&key_data, &lvg_uuid)),
        );
        // Interleaved extents across SSD (pv 0) and HDD (pv 1).
        let extents = [
            (0u64, 32u64, 0u16, 0u16, 0u32, 0u64), // SSD: phys 32..64
            (32, 48, 1, 0, 0, 10),                 // HDD: phys 74..122
            (80, 16, 0, 0, 0, 50),                 // SSD: phys 82..98
            (96, 32, 1, 0, 0, 100),                // HDD: phys 164..196
        ];
        let blk_0305 = build_meta_block(
            CS_BLOCK_LV_EXTENTS,
            9,
            3,
            12,
            &encode_0305(&extents),
            Some((&key_data, &lvg_uuid)),
        );

        let m = meta_blk as usize * bs;
        for disk in [&mut ssd, &mut hdd] {
            disk[m..m + CS_DEFAULT_META_BLOCK_SIZE].copy_from_slice(&label_blk);
            disk[m + CS_DEFAULT_META_BLOCK_SIZE..m + 2 * CS_DEFAULT_META_BLOCK_SIZE]
                .copy_from_slice(&blk_1a);
            disk[m + 2 * CS_DEFAULT_META_BLOCK_SIZE..m + 3 * CS_DEFAULT_META_BLOCK_SIZE]
                .copy_from_slice(&blk_0505);
            disk[m + 3 * CS_DEFAULT_META_BLOCK_SIZE..m + 4 * CS_DEFAULT_META_BLOCK_SIZE]
                .copy_from_slice(&blk_0305);
        }

        // Write extent data to SSD and HDD.
        for &(lb, cnt, pv_idx, _, _, rel_pb) in &extents {
            let base = if pv_idx == 0 { 32u64 } else { 64u64 };
            let src = &payload[lb as usize * bs..(lb + cnt) as usize * bs];
            let dst_disk = if pv_idx == 0 { &mut ssd } else { &mut hdd };
            let o = (base + rel_pb) as usize * bs;
            dst_disk[o..o + src.len()].copy_from_slice(src);
        }

        // Supply HDD before SSD to confirm PV-UUID ordering works regardless of input order!
        let assembled = assemble_corestorage(&[
            Arc::new(MemoryBlockDevice::new(hdd)),
            Arc::new(MemoryBlockDevice::new(ssd)),
        ]);
        assert_eq!(assembled.len(), 1);
        let lv = &assembled[0];
        assert!(!lv.encrypted);
        assert!(lv.missing_pvs.is_empty());
        assert_eq!(lv.lvg_name, "Fusion Drive");
        assert_eq!(lv.segments.len(), 4);
        assert_eq!(read_ragged(&**lv.device.as_ref().unwrap()), payload);
    }

    #[test]
    fn corestorage_filevault2_passphrase_and_recovery_key_roundtrip() {
        let ssd_uuid = [0x31; 16];
        let hdd_uuid = [0x32; 16];
        let lvg_uuid = [0x44; 16];
        let lv_uuid = [0x55; 16];
        let family_uuid = [0x66; 16];
        let key_data = [0xAA; 16];
        let bs = 4096usize;
        let meta_blk = 2u64;
        let meta_size = 64 * KIB as u32;
        let lv_blocks = 64u64; // 256 KiB

        let plaintext = pattern(lv_blocks as usize * bs, 903);
        let vek: [u8; 16] = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
            0xFE, 0x0F,
        ];
        let kek_user: [u8; 16] = [0x5A; 16];
        let kek_prk: [u8; 16] = [0xA5; 16];
        let salt_user: [u8; 16] = [0x12; 16];
        let salt_prk: [u8; 16] = [0x34; 16];
        let passphrase = "correct-horse-battery-staple";
        let prk = "ABCD-1234-EFGH-5678-IJKL-9012";

        // Encrypt logical volume with AES-XTS-128 using logical 512-byte sector tweaks:
        // Key 1 = VEK, Key 2 = SHA-256(VEK || family_uuid)[0..16].
        let tweak_hash = sha256_parts(&[&vek, &family_uuid]);
        let mut lv_xts_key = [0u8; 32];
        lv_xts_key[..16].copy_from_slice(&vek);
        lv_xts_key[16..].copy_from_slice(&tweak_hash[..16]);
        let lv_xts = Xts::new(&lv_xts_key).unwrap();
        let mut ciphertext = plaintext.clone();
        lv_xts.encrypt_units(&mut ciphertext, 0, 512).unwrap();

        let mut ssd = vec![0u8; MIB];
        let mut hdd = vec![0u8; MIB];
        let ssd_hdr = build_pv_header(
            ssd_uuid,
            lvg_uuid,
            key_data,
            ssd.len() as u64,
            bs as u32,
            meta_size,
            [meta_blk, 0, 0, 0],
        );
        ssd[..512].copy_from_slice(&ssd_hdr);
        let hdd_hdr = build_pv_header(
            hdd_uuid,
            lvg_uuid,
            key_data,
            hdd.len() as u64,
            bs as u32,
            meta_size,
            [meta_blk, 0, 0, 0],
        );
        hdd[..512].copy_from_slice(&hdd_hdr);

        let mut lvg_d = plist::Dictionary::new();
        lvg_d.insert(
            "com.apple.corestorage.lvg.name".into(),
            "Encrypted Fusion".into(),
        );
        lvg_d.insert(
            "com.apple.corestorage.lvg.uuid".into(),
            uuid_text(&lvg_uuid).into(),
        );
        lvg_d.insert(
            "PhysicalVolumes".into(),
            plist::Value::Array(vec![
                uuid_text(&ssd_uuid).into(),
                uuid_text(&hdd_uuid).into(),
            ]),
        );
        let label_blk = build_disk_label_block(15, &plist_to_xml(lvg_d));

        // Block 0x0019: LVF encryption context with BOTH passphrase and recovery key slots.
        let mut slot_user = plist::Dictionary::new();
        slot_user.insert(
            "UserIdent".into(),
            "11111111-1111-1111-1111-111111111111".into(),
        );
        slot_user.insert(
            "PassphraseWrappedKEKStruct".into(),
            plist::Value::Data(build_passphrase_wrapped_kek(
                passphrase.as_bytes(),
                &salt_user,
                1000,
                &kek_user,
            )),
        );
        slot_user.insert(
            "KEKWrappedVolumeKeyStruct".into(),
            plist::Value::Data(build_kek_wrapped_vek(&kek_user, &vek)),
        );

        let mut slot_prk = plist::Dictionary::new();
        slot_prk.insert(
            "UserIdent".into(),
            "EBC6C064-0000-11AA-AA11-00306543ECAC".into(),
        );
        slot_prk.insert("UserType".into(), "Recovery".into());
        slot_prk.insert(
            "PassphraseWrappedKEKStruct".into(),
            plist::Value::Data(build_passphrase_wrapped_kek(
                prk.as_bytes(),
                &salt_prk,
                1500,
                &kek_prk,
            )),
        );
        slot_prk.insert(
            "KEKWrappedVolumeKeyStruct".into(),
            plist::Value::Data(build_kek_wrapped_vek(&kek_prk, &vek)),
        );

        let mut ctx_inner = plist::Dictionary::new();
        ctx_inner.insert(
            "WrappedVolumeKeys".into(),
            plist::Value::Array(vec![
                plist::Value::Dictionary(slot_user),
                plist::Value::Dictionary(slot_prk),
            ]),
        );
        let mut ctx_outer = plist::Dictionary::new();
        ctx_outer.insert(
            "com.apple.corestorage.lvf.encryption.context".into(),
            plist::Value::Dictionary(ctx_inner),
        );
        let ctx_xml = plist_to_xml(ctx_outer);
        let blk_19 = build_meta_block(
            CS_BLOCK_LVF_CRYPTO,
            15,
            1,
            20,
            &ctx_xml,
            Some((&key_data, &lvg_uuid)),
        );

        // Block 0x001a: LV Descriptor naming familyUUID.
        let mut lv_d = plist::Dictionary::new();
        lv_d.insert(
            "com.apple.corestorage.lv.uuid".into(),
            uuid_text(&lv_uuid).into(),
        );
        lv_d.insert(
            "com.apple.corestorage.lv.name".into(),
            "FileVault2-Fusion".into(),
        );
        lv_d.insert(
            "com.apple.corestorage.lv.familyUUID".into(),
            uuid_text(&family_uuid).into(),
        );
        lv_d.insert(
            "com.apple.corestorage.lv.size".into(),
            plist::Value::Integer((lv_blocks * bs as u64).into()),
        );
        lv_d.insert(
            "com.apple.corestorage.lv.encrypted".into(),
            plist::Value::Boolean(true),
        );
        let blk_1a = build_meta_block(
            CS_BLOCK_LV_DESC,
            15,
            2,
            21,
            &plist_to_xml(lv_d),
            Some((&key_data, &lvg_uuid)),
        );
        let blk_0505 = build_meta_block(
            CS_BLOCK_EXTENT_BASE,
            15,
            3,
            22,
            &encode_0505(&[(0, 0, 32), (1, 0, 32)]),
            Some((&key_data, &lvg_uuid)),
        );
        // Split encrypted payload across PV 0 (SSD) and PV 1 (HDD).
        let extents = [(0u64, 24u64, 0u16, 0u16, 0u32, 0u64), (24, 40, 1, 0, 0, 16)];
        let blk_0305 = build_meta_block(
            CS_BLOCK_LV_EXTENTS,
            15,
            4,
            23,
            &encode_0305(&extents),
            Some((&key_data, &lvg_uuid)),
        );

        let m = meta_blk as usize * bs;
        ssd[m..m + CS_DEFAULT_META_BLOCK_SIZE].copy_from_slice(&label_blk);
        ssd[m + CS_DEFAULT_META_BLOCK_SIZE..m + 2 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_19);
        ssd[m + 2 * CS_DEFAULT_META_BLOCK_SIZE..m + 3 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_1a);
        ssd[m + 3 * CS_DEFAULT_META_BLOCK_SIZE..m + 4 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_0505);
        ssd[m + 4 * CS_DEFAULT_META_BLOCK_SIZE..m + 5 * CS_DEFAULT_META_BLOCK_SIZE]
            .copy_from_slice(&blk_0305);

        // Place encrypted chunks on SSD and HDD.
        ssd[32 * bs..(32 + 24) * bs].copy_from_slice(&ciphertext[..24 * bs]);
        hdd[(32 + 16) * bs..(32 + 16 + 40) * bs].copy_from_slice(&ciphertext[24 * bs..]);

        let ssd_dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(ssd));
        let hdd_dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(hdd));
        let pv = read_corestorage_pv(&*ssd_dev).unwrap();

        let assembled = assemble_corestorage(&[ssd_dev, hdd_dev]);
        assert_eq!(assembled.len(), 1);
        let lv = &assembled[0];
        assert!(lv.encrypted);
        assert!(lv.device.is_err());
        assert_eq!(lv.wrapped_keys().len(), 2);
        assert!(lv.wrapped_keys()[1].is_recovery_key);

        // Wrong passphrase must fail cleanly.
        assert!(lv
            .unlock(&CoreStorageCredential::passphrase("wrong-password"))
            .is_err());

        // Correct user passphrase unlocks and matches plaintext byte-for-byte across both PVs!
        let unlocked_pw = lv
            .unlock(&CoreStorageCredential::passphrase(passphrase))
            .unwrap();
        assert_eq!(read_ragged(&*unlocked_pw), plaintext);

        // Personal Recovery Key (both canonical and lowercase without hyphens) unlocks too!
        let unlocked_prk = lv
            .unlock(&CoreStorageCredential::recovery_key(
                "abcd1234efgh5678ijkl9012",
            ))
            .unwrap();
        assert_eq!(read_ragged(&*unlocked_prk), plaintext);

        // External EncryptedRoot.plist.wipekey decryption round-trip.
        let mut wipekey_enc = ctx_xml.clone();
        while !wipekey_enc.len().is_multiple_of(16) {
            wipekey_enc.push(0);
        }
        let mut wk_key = [0u8; 32];
        wk_key[..16].copy_from_slice(&key_data);
        Xts::new(&wk_key)
            .unwrap()
            .process(&mut wipekey_enc, [0u8; 16], false);
        let wk_slots = decrypt_wipekey_plist(&wipekey_enc, &pv).unwrap();
        assert_eq!(wk_slots.len(), 2);
        let unlocked_wk = lv
            .unlock_with_keys(&wk_slots, &CoreStorageCredential::passphrase(passphrase))
            .unwrap();
        assert_eq!(read_ragged(&*unlocked_wk), plaintext);
    }
}
