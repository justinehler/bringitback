//! GUID Partition Table parsing.
//!
//! [`read_gpt`] parses the primary GPT header (falling back to the backup header at the
//! end of the device) for both 512-byte and 4096-byte logical sectors. Header and
//! partition-array CRC32s are verified; a primary table with a bad array CRC is only
//! used when nothing better exists.

use std::fmt;

use bib_io::BlockDevice;

use crate::error::{PartitionError, Result};
use crate::util::{array, slice, u32_le, u64_le};
use crate::PartitionTypeHint;

/// GPT header signature `"EFI PART"`.
pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

/// A GUID in its on-disk (mixed-endian) byte order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Builds a GUID from its canonical textual fields, converting to on-disk order.
    pub const fn from_fields(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }

    /// Returns `true` for the all-zero GUID (unused partition entry).
    pub fn is_nil(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let d2 = u16::from_le_bytes([b[4], b[5]]);
        let d3 = u16::from_le_bytes([b[6], b[7]]);
        write!(
            f,
            "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// APFS container: `7C3457EF-0000-11AA-AA11-00306543ECAC`.
pub const APFS_PARTITION_TYPE_GUID: Guid = Guid::from_fields(
    0x7C34_57EF,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);

/// HFS+ / HFSX: `48465300-0000-11AA-AA11-00306543ECAC`.
pub const HFS_PLUS_PARTITION_TYPE_GUID: Guid = Guid::from_fields(
    0x4846_5300,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);

/// Apple Boot (Recovery HD): `426F6F74-0000-11AA-AA11-00306543ECAC`.
pub const APPLE_BOOT_PARTITION_TYPE_GUID: Guid = Guid::from_fields(
    0x426F_6F74,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);

/// Apple Core Storage (legacy FileVault 2 / Fusion): `53746F72-6167-11AA-AA11-00306543ECAC`.
pub const APPLE_CORE_STORAGE_PARTITION_TYPE_GUID: Guid = Guid::from_fields(
    0x5374_6F72,
    0x6167,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);

/// Microsoft Basic Data (NTFS, exFAT, FAT): `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`.
pub const MICROSOFT_BASIC_DATA_GUID: Guid = Guid::from_fields(
    0xEBD0_A0A2,
    0xB9E5,
    0x4433,
    [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
);

/// Microsoft Reserved: `E3C9E316-0B5C-4DB8-817D-F92DF00215AE`.
pub const MICROSOFT_RESERVED_GUID: Guid = Guid::from_fields(
    0xE3C9_E316,
    0x0B5C,
    0x4DB8,
    [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE],
);

/// Windows Recovery Environment: `DE94BBA4-06D1-4D40-A16A-BFD50179D6AC`.
pub const WINDOWS_RECOVERY_GUID: Guid = Guid::from_fields(
    0xDE94_BBA4,
    0x06D1,
    0x4D40,
    [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC],
);

/// Windows LDM (dynamic disk) metadata: `5808C8AA-7E8F-42E0-85D2-E1E90434CFB3`.
pub const MICROSOFT_LDM_METADATA_GUID: Guid = Guid::from_fields(
    0x5808_C8AA,
    0x7E8F,
    0x42E0,
    [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3],
);

/// Windows LDM (dynamic disk) data: `AF9B60A0-1431-4F62-BC68-3311714A69AD`.
pub const MICROSOFT_LDM_DATA_GUID: Guid = Guid::from_fields(
    0xAF9B_60A0,
    0x1431,
    0x4F62,
    [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD],
);

/// Linux filesystem data: `0FC63DAF-8483-4772-8E79-3D69D8477DE4`.
pub const LINUX_FILESYSTEM_GUID: Guid = Guid::from_fields(
    0x0FC6_3DAF,
    0x8483,
    0x4772,
    [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4],
);

/// Linux root (x86-64), discoverable partitions spec: `4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709`.
pub const LINUX_ROOT_X86_64_GUID: Guid = Guid::from_fields(
    0x4F68_BCE3,
    0xE8CD,
    0x4DB1,
    [0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09],
);

/// Linux root (AArch64), discoverable partitions spec: `B921B045-1DF0-41C3-AF44-4C6F280D3FAE`.
pub const LINUX_ROOT_AARCH64_GUID: Guid = Guid::from_fields(
    0xB921_B045,
    0x1DF0,
    0x41C3,
    [0xAF, 0x44, 0x4C, 0x6F, 0x28, 0x0D, 0x3F, 0xAE],
);

/// Linux `/home`, discoverable partitions spec: `933AC7E1-2EB4-4F13-B844-0E14E2AEF915`.
pub const LINUX_HOME_GUID: Guid = Guid::from_fields(
    0x933A_C7E1,
    0x2EB4,
    0x4F13,
    [0xB8, 0x44, 0x0E, 0x14, 0xE2, 0xAE, 0xF9, 0x15],
);

/// Linux swap: `0657FD6D-A4AB-43C4-84E5-0933C84B4F4F`.
pub const LINUX_SWAP_GUID: Guid = Guid::from_fields(
    0x0657_FD6D,
    0xA4AB,
    0x43C4,
    [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F],
);

/// Linux LVM physical volume: `E6D6D379-F507-44C2-A23C-238F2A3DF928`.
pub const LINUX_LVM_GUID: Guid = Guid::from_fields(
    0xE6D6_D379,
    0xF507,
    0x44C2,
    [0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28],
);

/// Linux software RAID (md): `A19D880F-05FC-4D3B-A006-743F0F84911E`.
pub const LINUX_RAID_GUID: Guid = Guid::from_fields(
    0xA19D_880F,
    0x05FC,
    0x4D3B,
    [0xA0, 0x06, 0x74, 0x3F, 0x0F, 0x84, 0x91, 0x1E],
);

/// EFI System Partition (FAT): `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`.
pub const EFI_SYSTEM_GUID: Guid = Guid::from_fields(
    0xC12A_7328,
    0xF81F,
    0x11D2,
    [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
);

/// BIOS boot partition (GRUB): `21686148-6449-6E6F-744E-656564454649`.
pub const BIOS_BOOT_GUID: Guid = Guid::from_fields(
    0x2168_6148,
    0x6449,
    0x6E6F,
    [0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49],
);

/// Maps a GPT partition type GUID to a [`PartitionTypeHint`].
pub fn type_hint_for_guid(g: &Guid) -> PartitionTypeHint {
    use PartitionTypeHint as H;
    match *g {
        APFS_PARTITION_TYPE_GUID => H::Apfs,
        HFS_PLUS_PARTITION_TYPE_GUID => H::HfsPlus,
        APPLE_BOOT_PARTITION_TYPE_GUID => H::AppleBoot,
        APPLE_CORE_STORAGE_PARTITION_TYPE_GUID => H::AppleCoreStorage,
        MICROSOFT_BASIC_DATA_GUID => H::MicrosoftBasicData,
        MICROSOFT_RESERVED_GUID => H::MicrosoftReserved,
        WINDOWS_RECOVERY_GUID => H::WindowsRecovery,
        MICROSOFT_LDM_METADATA_GUID | MICROSOFT_LDM_DATA_GUID => H::MicrosoftLdm,
        LINUX_FILESYSTEM_GUID
        | LINUX_ROOT_X86_64_GUID
        | LINUX_ROOT_AARCH64_GUID
        | LINUX_HOME_GUID => H::LinuxFilesystem,
        LINUX_SWAP_GUID => H::LinuxSwap,
        LINUX_LVM_GUID => H::LinuxLvm,
        LINUX_RAID_GUID => H::LinuxRaid,
        EFI_SYSTEM_GUID => H::EfiSystem,
        BIOS_BOOT_GUID => H::BiosBoot,
        _ => H::Unknown,
    }
}

/// Parsed GPT header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptHeader {
    /// Header revision (normally `0x0001_0000`).
    pub revision: u32,
    /// Header size in bytes.
    pub header_size: u32,
    /// Stored CRC32 of the header.
    pub header_crc32: u32,
    /// Whether the stored header CRC32 matches.
    pub header_crc_valid: bool,
    /// LBA of this header.
    pub my_lba: u64,
    /// LBA of the other (primary/backup) header.
    pub alternate_lba: u64,
    /// First LBA usable by partitions.
    pub first_usable_lba: u64,
    /// Last LBA usable by partitions.
    pub last_usable_lba: u64,
    /// Disk GUID.
    pub disk_guid: Guid,
    /// LBA of the partition entry array.
    pub partition_entry_lba: u64,
    /// Number of partition entries.
    pub num_partition_entries: u32,
    /// Size of each partition entry.
    pub partition_entry_size: u32,
    /// Stored CRC32 of the partition entry array.
    pub partition_entries_crc32: u32,
}

impl GptHeader {
    /// Parses a GPT header from the start of `sector`.
    pub fn parse(sector: &[u8]) -> Result<Self> {
        const C: &str = "GPT header";
        if slice(sector, 0, 8, C)? != GPT_SIGNATURE {
            return Err(PartitionError::Corrupt("missing GPT signature".into()));
        }
        let header_size = u32_le(sector, 12, C)?;
        if !(92..=4096).contains(&header_size) {
            return Err(PartitionError::Corrupt(format!(
                "implausible GPT header size {header_size}"
            )));
        }
        let header_crc32 = u32_le(sector, 16, C)?;
        let mut copy = slice(sector, 0, header_size as usize, C)?.to_vec();
        if let Some(f) = copy.get_mut(16..20) {
            f.fill(0);
        }
        let header_crc_valid = crc32(&copy) == header_crc32;
        Ok(Self {
            revision: u32_le(sector, 8, C)?,
            header_size,
            header_crc32,
            header_crc_valid,
            my_lba: u64_le(sector, 24, C)?,
            alternate_lba: u64_le(sector, 32, C)?,
            first_usable_lba: u64_le(sector, 40, C)?,
            last_usable_lba: u64_le(sector, 48, C)?,
            disk_guid: Guid(array(sector, 56, C)?),
            partition_entry_lba: u64_le(sector, 72, C)?,
            num_partition_entries: u32_le(sector, 80, C)?,
            partition_entry_size: u32_le(sector, 84, C)?,
            partition_entries_crc32: u32_le(sector, 88, C)?,
        })
    }
}

/// One GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartition {
    /// 0-based index of the entry in the partition array.
    pub index: u32,
    /// Partition type GUID.
    pub type_guid: Guid,
    /// Unique partition GUID.
    pub unique_guid: Guid,
    /// First LBA (inclusive).
    pub first_lba: u64,
    /// Last LBA (inclusive).
    pub last_lba: u64,
    /// Attribute flags.
    pub attributes: u64,
    /// Partition name (UTF-16LE on disk).
    pub name: String,
}

/// GPT attribute bit 2: legacy BIOS bootable.
pub const GPT_ATTR_LEGACY_BIOS_BOOTABLE: u64 = 1 << 2;

impl GptPartition {
    /// Parses a partition entry. Returns `Ok(None)` for unused entries.
    pub fn parse(index: u32, entry: &[u8]) -> Result<Option<Self>> {
        const C: &str = "GPT partition entry";
        let type_guid = Guid(array(entry, 0, C)?);
        if type_guid.is_nil() {
            return Ok(None);
        }
        let name_bytes = slice(entry, 56, 72, C)?;
        let units: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .take_while(|&u| u != 0)
            .collect();
        Ok(Some(Self {
            index,
            type_guid,
            unique_guid: Guid(array(entry, 16, C)?),
            first_lba: u64_le(entry, 32, C)?,
            last_lba: u64_le(entry, 40, C)?,
            attributes: u64_le(entry, 48, C)?,
            name: String::from_utf16_lossy(&units),
        }))
    }

    /// Returns `true` if this is an APFS container partition.
    pub fn is_apfs(&self) -> bool {
        self.type_guid == APFS_PARTITION_TYPE_GUID
    }

    /// Byte offset of the partition for the given sector size.
    pub fn byte_offset(&self, sector_size: u32) -> Option<u64> {
        self.first_lba.checked_mul(u64::from(sector_size))
    }

    /// Byte length of the partition for the given sector size.
    pub fn byte_len(&self, sector_size: u32) -> Option<u64> {
        self.last_lba
            .checked_sub(self.first_lba)?
            .checked_add(1)?
            .checked_mul(u64::from(sector_size))
    }
}

/// A parsed GUID partition table.
#[derive(Debug, Clone)]
pub struct Gpt {
    /// Logical sector size the table was found with (512 or 4096).
    pub sector_size: u32,
    /// The header that was used.
    pub header: GptHeader,
    /// `true` if the primary header was unusable and the backup header was used.
    pub from_backup: bool,
    /// Whether the partition entry array CRC32 matched.
    pub entries_crc_valid: bool,
    /// Used partition entries.
    pub partitions: Vec<GptPartition>,
}

impl Gpt {
    /// APFS partitions, in table order.
    pub fn apfs_partitions(&self) -> impl Iterator<Item = &GptPartition> {
        self.partitions.iter().filter(|p| p.is_apfs())
    }
}

/// Maximum partition entry array we are willing to read (bytes).
const MAX_ENTRY_ARRAY: u64 = 1 << 20;

fn read_table_at(dev: &dyn BlockDevice, sector_size: u32, lba: u64) -> Result<Option<Gpt>> {
    let ss = u64::from(sector_size);
    let Some(off) = lba.checked_mul(ss) else {
        return Ok(None);
    };
    if off.saturating_add(ss) > dev.len() {
        return Ok(None);
    }
    let mut sector = vec![0u8; sector_size as usize];
    dev.read_exact_at(off, &mut sector)?;
    let Ok(header) = GptHeader::parse(&sector) else {
        return Ok(None);
    };
    if !header.header_crc_valid || header.my_lba != lba {
        return Ok(None);
    }
    let esize = u64::from(header.partition_entry_size);
    if !(128..=4096).contains(&esize) || esize % 8 != 0 {
        return Ok(None);
    }
    let total = esize.saturating_mul(u64::from(header.num_partition_entries));
    if total == 0 || total > MAX_ENTRY_ARRAY {
        return Ok(None);
    }
    let Some(eoff) = header.partition_entry_lba.checked_mul(ss) else {
        return Ok(None);
    };
    if eoff.saturating_add(total) > dev.len() {
        return Ok(None);
    }
    let mut entries = vec![0u8; total as usize];
    dev.read_exact_at(eoff, &mut entries)?;
    let entries_crc_valid = crc32(&entries) == header.partition_entries_crc32;
    let mut partitions = Vec::new();
    for (i, e) in entries.chunks_exact(esize as usize).enumerate() {
        if let Ok(Some(p)) = GptPartition::parse(i as u32, e) {
            partitions.push(p);
        }
    }
    Ok(Some(Gpt {
        sector_size,
        header,
        from_backup: false,
        entries_crc_valid,
        partitions,
    }))
}

/// The CRC-valid primary header at LBA 1, even when its entry array is unreadable.
fn primary_header(dev: &dyn BlockDevice, sector_size: u32) -> Option<GptHeader> {
    let ss = u64::from(sector_size);
    if ss.saturating_mul(2) > dev.len() {
        return None;
    }
    let mut sector = vec![0u8; sector_size as usize];
    dev.read_exact_at(ss, &mut sector).ok()?;
    let h = GptHeader::parse(&sector).ok()?;
    (h.header_crc_valid && h.my_lba == 1).then_some(h)
}

/// LBAs (for `sector_size`-byte sectors) where the backup GPT header may sit: the
/// primary header's `alternate_lba` when it names a sector inside the device (a disk
/// cloned onto a larger one keeps its backup where the original disk ended), then the
/// last LBA of the device.
pub fn backup_header_lbas(dev: &dyn BlockDevice, sector_size: u32) -> Vec<u64> {
    let last = (dev.len() / u64::from(sector_size)).saturating_sub(1);
    let mut out = Vec::with_capacity(2);
    if let Some(h) = primary_header(dev, sector_size) {
        if (2..=last).contains(&h.alternate_lba) {
            out.push(h.alternate_lba);
        }
    }
    if last >= 2 && !out.contains(&last) {
        out.push(last);
    }
    out
}

/// Reads the GPT header located at `lba` (primary: 1, backup: last LBA) with the given
/// logical sector size, without falling back to the other copy. Used by the lost-partition
/// scanner to look at the backup table even when the primary one is intact.
pub fn read_gpt_at(dev: &dyn BlockDevice, sector_size: u32, lba: u64) -> Result<Option<Gpt>> {
    let mut gpt = read_table_at(dev, sector_size, lba)?;
    if let Some(g) = gpt.as_mut() {
        g.from_backup = lba != 1;
    }
    Ok(gpt)
}

/// Reads the GPT from `dev`, trying 512- and 4096-byte sectors and falling back to the
/// backup header (at the primary's `alternate_lba`, then at the end of the device).
/// Returns `Ok(None)` if no valid GPT exists.
///
/// An unreadable primary table does not prevent the backup from being used; an I/O
/// error is only returned when no table could be found at all.
pub fn read_gpt(dev: &dyn BlockDevice) -> Result<Option<Gpt>> {
    let mut sizes = vec![512u32, 4096];
    if dev.block_size() == 4096 {
        sizes.reverse();
    }
    let mut last_err = None;
    let mut attempt = |ss: u32, lba: u64| match read_table_at(dev, ss, lba) {
        Ok(t) => t,
        Err(e) => {
            last_err = Some(e);
            None
        }
    };
    let mut weak_primary = None;
    for &ss in &sizes {
        if let Some(gpt) = attempt(ss, 1) {
            if gpt.entries_crc_valid {
                return Ok(Some(gpt));
            }
            weak_primary.get_or_insert(gpt);
        }
    }
    for &ss in &sizes {
        for lba in backup_header_lbas(dev, ss) {
            if let Some(mut gpt) = attempt(ss, lba) {
                if gpt.entries_crc_valid {
                    gpt.from_backup = true;
                    return Ok(Some(gpt));
                }
            }
        }
    }
    // Last resort: a primary header whose entry array CRC is wrong but parses.
    if let Some(gpt) = weak_primary {
        return Ok(Some(gpt));
    }
    match last_err {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

/// Standard CRC-32 (IEEE 802.3, reflected), as used by GPT.
pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = make_crc_table(0xEDB8_8320);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE.get(idx).copied().unwrap_or(0);
    }
    !crc
}

#[allow(clippy::indexing_slicing)] // const fn; loop index is bounded by the array length
const fn make_crc_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    #[test]
    fn guid_bytes_and_display() {
        assert_eq!(
            APFS_PARTITION_TYPE_GUID.0,
            [
                0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43,
                0xEC, 0xAC
            ]
        );
        assert_eq!(
            APFS_PARTITION_TYPE_GUID.to_string(),
            "7C3457EF-0000-11AA-AA11-00306543ECAC"
        );
        assert_eq!(
            MICROSOFT_BASIC_DATA_GUID.to_string(),
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
        );
        assert_eq!(
            LINUX_FILESYSTEM_GUID.to_string(),
            "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
        );
        assert_eq!(
            EFI_SYSTEM_GUID.to_string(),
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
        assert_eq!(
            LINUX_LVM_GUID.to_string(),
            "E6D6D379-F507-44C2-A23C-238F2A3DF928"
        );
        assert_eq!(
            LINUX_RAID_GUID.to_string(),
            "A19D880F-05FC-4D3B-A006-743F0F84911E"
        );
        assert_eq!(
            HFS_PLUS_PARTITION_TYPE_GUID.to_string(),
            "48465300-0000-11AA-AA11-00306543ECAC"
        );
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn garbage_is_not_a_gpt() {
        let dev = MemoryBlockDevice::new(vec![0x5Au8; 65536]);
        assert!(read_gpt(&dev).unwrap().is_none());
        let mut d = vec![0u8; 8192];
        d[512..520].copy_from_slice(GPT_SIGNATURE);
        d[524..528].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let dev = MemoryBlockDevice::new(d);
        assert!(read_gpt(&dev).unwrap().is_none());
    }
}
