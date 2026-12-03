//! Master Boot Record and Extended Boot Record (logical partition chain) parsing.
//!
//! The MBR in sector 0 holds four primary entries. An extended partition (types `0x05`,
//! `0x0F`, `0x85`) holds a linked list of EBRs, each describing one logical partition and
//! pointing at the next EBR relative to the start of the extended partition.
//!
//! Sector 0 is only accepted as an MBR when it carries the `55 AA` signature, every
//! entry has a valid status byte, used entries do not overlap and it is not the boot
//! sector of a whole-device FAT/exFAT/NTFS volume ("superfloppy"). A GPT protective MBR
//! (type `0xEE`) is reported as such so that callers do not mistake it for real
//! partitions.

use std::collections::HashSet;

use bib_io::BlockDevice;

use crate::error::Result;
use crate::util::{array, slice, u32_le};
use crate::PartitionTypeHint;

/// Boot signature at byte 510.
pub const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
/// Partition type of a GPT protective MBR entry.
pub const MBR_TYPE_GPT_PROTECTIVE: u8 = 0xEE;
/// Maximum number of logical partitions followed in an EBR chain.
pub const MAX_LOGICAL_PARTITIONS: usize = 128;

/// One 16-byte MBR/EBR partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbrEntry {
    /// Status byte (`0x80` = active/bootable).
    pub status: u8,
    /// Partition type byte.
    pub partition_type: u8,
    /// First sector (relative to the table's base, see [`MbrPartition`]).
    pub start_lba: u32,
    /// Number of sectors.
    pub sector_count: u32,
}

impl MbrEntry {
    /// Parses a 16-byte entry.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "MBR partition entry";
        let head: [u8; 8] = array(b, 0, C)?;
        Ok(Self {
            status: head[0],
            partition_type: head[4],
            start_lba: u32_le(b, 8, C)?,
            sector_count: u32_le(b, 12, C)?,
        })
    }

    /// `true` when the entry describes nothing.
    pub fn is_empty(&self) -> bool {
        self.partition_type == 0 || self.sector_count == 0
    }

    /// `true` for an extended-partition container entry.
    pub fn is_extended(&self) -> bool {
        is_extended_type(self.partition_type)
    }
}

/// `true` for the CHS (`0x05`), LBA (`0x0F`) and Linux (`0x85`) extended types.
pub fn is_extended_type(t: u8) -> bool {
    matches!(t, 0x05 | 0x0F | 0x85)
}

/// Maps an MBR partition type byte to a [`PartitionTypeHint`].
pub fn type_hint_for_mbr_type(t: u8) -> PartitionTypeHint {
    use PartitionTypeHint as H;
    match t {
        0x01 | 0x11 => H::Fat12,
        0x04 | 0x06 | 0x0E | 0x14 | 0x16 | 0x1E => H::Fat16,
        0x0B | 0x0C | 0x1B | 0x1C => H::Fat32,
        0x07 | 0x17 => H::NtfsOrExfat,
        0x27 => H::WindowsRecovery,
        0x42 => H::MicrosoftLdm,
        0x05 | 0x0F | 0x85 => H::Extended,
        0x82 => H::LinuxSwap,
        0x83 => H::LinuxFilesystem,
        0x8E => H::LinuxLvm,
        0xFD => H::LinuxRaid,
        0xAB => H::AppleBoot,
        0xAF => H::HfsPlus,
        0xEE => H::ProtectiveMbr,
        0xEF => H::EfiSystem,
        _ => H::Unknown,
    }
}

/// A primary or logical partition resolved to absolute sectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbrPartition {
    /// 1-based number: 1–4 for primary entries, 5 and up for logical partitions.
    pub number: u32,
    /// Partition type byte.
    pub partition_type: u8,
    /// Active (bootable) flag.
    pub bootable: bool,
    /// Absolute first sector on the device.
    pub start_lba: u64,
    /// Number of sectors.
    pub sector_count: u64,
    /// `true` for logical partitions found through the EBR chain.
    pub logical: bool,
}

/// A parsed MBR (including logical partitions from the EBR chain).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mbr {
    /// Sector size used to convert LBAs to bytes.
    pub sector_size: u32,
    /// The raw primary entries.
    pub entries: [MbrEntry; 4],
    /// Disk signature at offset 440.
    pub disk_signature: u32,
    /// Usable partitions: primary (excluding extended containers and protective entries)
    /// followed by logical partitions.
    pub partitions: Vec<MbrPartition>,
    /// Problems found while following the EBR chain.
    pub warnings: Vec<String>,
}

impl Mbr {
    /// `true` when the MBR is a GPT protective MBR (an `0xEE` entry is present).
    pub fn is_protective(&self) -> bool {
        self.entries
            .iter()
            .any(|e| e.partition_type == MBR_TYPE_GPT_PROTECTIVE)
    }

    /// `true` when the table holds a protective entry *and* other real entries.
    pub fn is_hybrid(&self) -> bool {
        self.is_protective()
            && self
                .entries
                .iter()
                .any(|e| !e.is_empty() && e.partition_type != MBR_TYPE_GPT_PROTECTIVE)
    }
}

/// Why sector 0 was not accepted as an MBR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotMbr {
    /// No `55 AA` signature.
    NoSignature,
    /// Sector 0 is the boot sector of a whole-device FAT/exFAT/NTFS volume.
    VolumeBootRecord,
    /// The four entries are inconsistent (bad status bytes, overlap, all empty).
    InvalidEntries,
}

/// Returns `true` when `sector` looks like a FAT/exFAT/NTFS volume boot record.
pub fn looks_like_volume_boot_record(sector: &[u8]) -> bool {
    let jump = matches!(sector.first(), Some(0xEB) | Some(0xE9));
    let oem = sector.get(3..11).unwrap_or_default();
    if oem == b"NTFS    " || oem == b"EXFAT   " {
        return true;
    }
    let fat16 = sector.get(0x36..0x39) == Some(b"FAT".as_slice());
    let fat32 = sector.get(0x52..0x57) == Some(b"FAT32".as_slice());
    jump && (fat16 || fat32)
}

/// Parses the four primary entries of a 512-byte boot sector.
pub fn parse_mbr_sector(sector: &[u8]) -> std::result::Result<([MbrEntry; 4], u32), NotMbr> {
    if sector.get(510..512) != Some(MBR_SIGNATURE.as_slice()) {
        return Err(NotMbr::NoSignature);
    }
    if looks_like_volume_boot_record(sector) {
        return Err(NotMbr::VolumeBootRecord);
    }
    let mut entries = [MbrEntry {
        status: 0,
        partition_type: 0,
        start_lba: 0,
        sector_count: 0,
    }; 4];
    for (i, e) in entries.iter_mut().enumerate() {
        let raw = slice(sector, 446 + i * 16, 16, "MBR").map_err(|_| NotMbr::InvalidEntries)?;
        *e = MbrEntry::parse(raw).map_err(|_| NotMbr::InvalidEntries)?;
        if e.status != 0 && e.status != 0x80 {
            return Err(NotMbr::InvalidEntries);
        }
    }
    let used: Vec<&MbrEntry> = entries.iter().filter(|e| !e.is_empty()).collect();
    if used.is_empty() {
        return Err(NotMbr::InvalidEntries);
    }
    for (i, a) in used.iter().enumerate() {
        // A protective entry legitimately starts at LBA 1; everything else must not
        // claim sector 0.
        if a.start_lba == 0 {
            return Err(NotMbr::InvalidEntries);
        }
        let a_end = u64::from(a.start_lba) + u64::from(a.sector_count);
        for b in used.iter().skip(i + 1) {
            let b_end = u64::from(b.start_lba) + u64::from(b.sector_count);
            if u64::from(a.start_lba) < b_end && u64::from(b.start_lba) < a_end {
                return Err(NotMbr::InvalidEntries);
            }
        }
    }
    let disk_signature = u32_le(sector, 440, "MBR").unwrap_or(0);
    Ok((entries, disk_signature))
}

/// Reads and parses the MBR of `dev` (including the EBR chain).
///
/// Returns `Ok(Err(reason))` when sector 0 is readable but is not an MBR.
pub fn read_mbr(
    dev: &dyn BlockDevice,
    sector_size: u32,
) -> Result<std::result::Result<Mbr, NotMbr>> {
    let mut sector = vec![0u8; 512];
    dev.read_exact_at(0, &mut sector)?;
    let (entries, disk_signature) = match parse_mbr_sector(&sector) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let mut mbr = Mbr {
        sector_size,
        entries,
        disk_signature,
        partitions: Vec::new(),
        warnings: Vec::new(),
    };
    let dev_sectors = dev.len() / u64::from(sector_size.max(1));
    for (i, e) in entries.iter().enumerate() {
        if e.is_empty() || e.partition_type == MBR_TYPE_GPT_PROTECTIVE {
            continue;
        }
        let end = u64::from(e.start_lba) + u64::from(e.sector_count);
        if end > dev_sectors {
            mbr.warnings.push(format!(
                "primary partition {} ends at sector {end}, beyond the device end ({dev_sectors})",
                i + 1
            ));
        }
        if e.is_extended() {
            follow_ebr_chain(dev, e, &mut mbr);
        } else {
            mbr.partitions.push(MbrPartition {
                number: i as u32 + 1,
                partition_type: e.partition_type,
                bootable: e.status == 0x80,
                start_lba: u64::from(e.start_lba),
                sector_count: u64::from(e.sector_count),
                logical: false,
            });
        }
    }
    Ok(Ok(mbr))
}

/// Follows the EBR linked list of extended partition `ext`, with cycle and length limits.
fn follow_ebr_chain(dev: &dyn BlockDevice, ext: &MbrEntry, mbr: &mut Mbr) {
    let ss = u64::from(mbr.sector_size.max(1));
    let ext_start = u64::from(ext.start_lba);
    let ext_end = ext_start + u64::from(ext.sector_count);
    let mut visited = HashSet::new();
    let mut ebr_lba = ext_start;
    let mut number = 5 + mbr.partitions.iter().filter(|p| p.logical).count() as u32;
    let mut sector = vec![0u8; 512];
    loop {
        if !visited.insert(ebr_lba) {
            mbr.warnings
                .push(format!("EBR chain loops back to sector {ebr_lba}; stopped"));
            return;
        }
        if visited.len() > MAX_LOGICAL_PARTITIONS {
            mbr.warnings.push(format!(
                "EBR chain longer than {MAX_LOGICAL_PARTITIONS} entries; stopped"
            ));
            return;
        }
        let Some(off) = ebr_lba.checked_mul(ss) else {
            return;
        };
        if let Err(e) = dev.read_exact_at(off, &mut sector) {
            mbr.warnings
                .push(format!("cannot read EBR at sector {ebr_lba}: {e}"));
            return;
        }
        if sector.get(510..512) != Some(MBR_SIGNATURE.as_slice()) {
            mbr.warnings
                .push(format!("EBR at sector {ebr_lba} has no boot signature"));
            return;
        }
        let parse = |i: usize| {
            slice(&sector, 446 + i * 16, 16, "EBR")
                .and_then(MbrEntry::parse)
                .ok()
        };
        let (Some(this), Some(next)) = (parse(0), parse(1)) else {
            return;
        };
        if !this.is_empty() {
            let start = ebr_lba + u64::from(this.start_lba);
            let count = u64::from(this.sector_count);
            if start < ext_start || start + count > ext_end {
                mbr.warnings.push(format!(
                    "logical partition {number} (sectors {start}+{count}) lies outside its extended partition"
                ));
            }
            mbr.partitions.push(MbrPartition {
                number,
                partition_type: this.partition_type,
                bootable: this.status == 0x80,
                start_lba: start,
                sector_count: count,
                logical: true,
            });
            number += 1;
        }
        if next.is_empty() || !next.is_extended() {
            return;
        }
        ebr_lba = ext_start + u64::from(next.start_lba);
        if ebr_lba >= ext_end {
            mbr.warnings.push(format!(
                "next EBR at sector {ebr_lba} lies outside the extended partition; stopped"
            ));
            return;
        }
    }
}
