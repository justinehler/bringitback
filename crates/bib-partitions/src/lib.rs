//! # bib-partitions
//!
//! Read-only, panic-free partition table discovery for BringItBack.
//!
//! - [`gpt`]: GUID Partition Table (primary + backup header, CRC-checked entries,
//!   well-known type GUIDs).
//! - [`mbr`]: Master Boot Record with the Extended Boot Record chain (logical
//!   partitions), protective/hybrid MBR detection and cycle limits.
//! - [`apm`]: Apple Partition Map (`ER` driver descriptor + `PM` entries).
//! - [`recover`]: signature-driven lost-partition scanner ([`scan_lost_partitions`]) for
//!   wiped, overwritten or quick-formatted partition tables.
//!
//! [`discover_partitions`] tries them in that order and returns one normalized
//! [`PartitionTable`]. A device with no table at all (a "superfloppy" or a bare
//! filesystem image) yields [`PartitionScheme::None`] and an empty list: probe the whole
//! device in that case.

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

pub mod apm;
pub mod error;
pub mod gpt;
pub mod mbr;
pub mod recover;
mod util;

use bib_io::{BlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};

pub use error::{PartitionError, Result};
pub use gpt::{read_gpt, Gpt, GptHeader, GptPartition, Guid};
pub use recover::{
    scan_lost_partitions, LostPartitionScan, PartitionScanOptions, PartitionScanProgress,
    RecoveredFsKind, RecoveredPartition, ScanMode,
};

/// The partitioning scheme of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PartitionScheme {
    /// GUID Partition Table.
    Gpt,
    /// Master Boot Record (with optional EBR logical partitions).
    Mbr,
    /// Apple Partition Map.
    Apm,
    /// Optical disc table of contents (CD/DVD/Blu-ray multi-session or audio tracks).
    OpticalToc,
    /// No partition table: the device is a bare volume (or the table is gone).
    #[default]
    None,
}

/// Where a partition record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionSource {
    /// The primary partition table.
    #[default]
    Primary,
    /// The backup (secondary) table, e.g. the GPT backup header at the end of the disk.
    Backup,
    /// Inferred by scanning raw sectors for filesystem signatures (lost partition).
    RawScan,
}

/// Normalized meaning of a partition type code across schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PartitionTypeHint {
    /// APFS container.
    Apfs,
    /// HFS+ / HFSX.
    HfsPlus,
    /// Apple Boot / Recovery HD.
    AppleBoot,
    /// Apple Core Storage (legacy FileVault 2 / Fusion Drive).
    AppleCoreStorage,
    /// Apple driver partitions (APM).
    AppleDriver,
    /// The Apple Partition Map itself.
    PartitionMap,
    /// Microsoft Basic Data (NTFS, exFAT or FAT; probe to know which).
    MicrosoftBasicData,
    /// Microsoft Reserved Partition.
    MicrosoftReserved,
    /// Windows Recovery Environment.
    WindowsRecovery,
    /// Windows Logical Disk Manager (dynamic disk).
    MicrosoftLdm,
    /// MBR type `0x07`: NTFS or exFAT (or HPFS).
    NtfsOrExfat,
    /// FAT12.
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32.
    Fat32,
    /// Linux filesystem (ext2/3/4, Btrfs, XFS, ...).
    LinuxFilesystem,
    /// Linux swap.
    LinuxSwap,
    /// Linux LVM physical volume.
    LinuxLvm,
    /// Linux software RAID member.
    LinuxRaid,
    /// EFI System Partition.
    EfiSystem,
    /// BIOS boot partition.
    BiosBoot,
    /// MBR extended partition container.
    Extended,
    /// GPT protective MBR entry.
    ProtectiveMbr,
    /// Optical disc data track (ISO 9660 / UDF).
    OpticalData,
    /// Optical disc CD-DA audio track.
    OpticalAudio,
    /// Optical disc video track (e.g. Mode 2 Form 2 VCD/SVCD).
    OpticalVideo,
    /// Unrecognized type code.
    #[default]
    Unknown,
}

/// One partition in scheme-independent form.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PartitionInfo {
    /// Scheme of the table that described this partition.
    pub scheme: PartitionScheme,
    /// 1-based partition number as operating systems show it (GPT entry index + 1,
    /// MBR 1–4 primary / 5+ logical, APM map entry number).
    pub index: u32,
    /// Byte offset of the partition on the device.
    pub offset_bytes: u64,
    /// Length in bytes.
    pub len_bytes: u64,
    /// Normalized type.
    pub type_hint: PartitionTypeHint,
    /// Raw type code: a GPT type GUID, an MBR type byte (`0x07`) or an APM type string.
    pub type_code: String,
    /// Partition name (GPT/APM), if any.
    pub name: Option<String>,
    /// Unique partition GUID (GPT only).
    pub guid: Option<String>,
    /// Active flag (MBR), legacy-BIOS-bootable attribute (GPT) or bootable status (APM).
    pub bootable: bool,
    /// Which copy of the table (or a raw scan) produced this record.
    pub source: PartitionSource,
}

impl PartitionInfo {
    /// Exclusive end offset in bytes.
    pub fn end_bytes(&self) -> u64 {
        self.offset_bytes.saturating_add(self.len_bytes)
    }

    /// A read-only window over this partition of `dev`.
    pub fn slice<D: BlockDevice>(&self, dev: D) -> SliceBlockDevice<D> {
        SliceBlockDevice::new(dev, self.offset_bytes, self.len_bytes)
    }
}

/// Result of [`discover_partitions`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PartitionTable {
    /// Scheme found ([`PartitionScheme::None`] when there is no table).
    pub scheme: PartitionScheme,
    /// Logical sector size used to interpret the table.
    pub sector_size: u32,
    /// Disk GUID (GPT) or disk signature (MBR, as 8 hex digits), if any.
    pub disk_id: Option<String>,
    /// Partitions in table order.
    pub partitions: Vec<PartitionInfo>,
    /// Non-fatal problems (backup GPT used, hybrid MBR, broken EBR chain, ...).
    pub warnings: Vec<String>,
}

fn logical_sector_size(dev: &dyn BlockDevice) -> u32 {
    match dev.block_size() {
        4096 => 4096,
        2048 => 2048,
        _ => 512,
    }
}

fn mbr_sector_size(dev: &dyn BlockDevice) -> u32 {
    match dev.block_size() {
        4096 => 4096,
        _ => 512,
    }
}

/// Finds and parses the partition table of `dev`: GPT first (primary, then backup),
/// then the Apple Partition Map, then MBR/EBR.
///
/// A protective MBR whose GPT is unreadable yields [`PartitionScheme::Gpt`] with no
/// partitions and a warning, so callers know to fall back to raw scanning.
pub fn discover_partitions(dev: &dyn BlockDevice) -> Result<PartitionTable> {
    let mut warnings = Vec::new();
    match gpt::read_gpt(dev) {
        Ok(Some(g)) => {
            // Only the backup GPT survives while sector 0 holds a real (non-protective)
            // MBR: the disk was repartitioned as MBR and the old GPT's backup copy at the
            // end of the disk was never wiped. The MBR is the live table.
            if g.from_backup {
                if let Ok(Ok(m)) = mbr::read_mbr(dev, mbr_sector_size(dev)) {
                    if !m.is_protective() && !m.partitions.is_empty() {
                        warnings.push(format!(
                            "sector 0 holds a valid MBR but only the backup GPT at the end of \
                             the disk is valid (no primary GPT): the backup GPT ({} \
                             partition(s)) is likely stale and was ignored; the MBR was used",
                            g.partitions.len()
                        ));
                        let m = prefer_4k_sectors(dev, m, &mut warnings);
                        return Ok(from_mbr(m, warnings));
                    }
                }
            }
            return Ok(from_gpt(dev, &g, warnings));
        }
        Ok(None) => {}
        Err(e) => warnings.push(format!("GPT unreadable: {e}")),
    }
    match apm::read_apm(dev) {
        Ok(Some(a)) => return Ok(from_apm(&a, warnings)),
        Ok(None) => {}
        Err(e) => warnings.push(format!("Apple Partition Map unreadable: {e}")),
    }
    let ss = mbr_sector_size(dev);
    match mbr::read_mbr(dev, ss) {
        Ok(Ok(m)) if m.is_protective() && !m.is_hybrid() => {
            warnings.push(
                "protective MBR found but neither the primary nor the backup GPT is valid".into(),
            );
            Ok(PartitionTable {
                scheme: PartitionScheme::Gpt,
                sector_size: ss,
                disk_id: None,
                partitions: Vec::new(),
                warnings,
            })
        }
        Ok(Ok(m)) => {
            if m.is_hybrid() {
                warnings
                    .push("hybrid MBR without a valid GPT; using the MBR's real entries".into());
            }
            let m = prefer_4k_sectors(dev, m, &mut warnings);
            Ok(from_mbr(m, warnings))
        }
        Ok(Err(mbr::NotMbr::VolumeBootRecord)) => {
            warnings.push("no partition table: a volume starts at sector 0".into());
            Ok(empty(dev, warnings))
        }
        Ok(Err(_)) => Ok(empty(dev, warnings)),
        Err(e) => {
            if warnings.is_empty() {
                return Err(e);
            }
            warnings.push(format!("sector 0 unreadable: {e}"));
            Ok(empty(dev, warnings))
        }
    }
}

/// Number of `m`'s partitions whose first bytes carry a recognizable volume signature.
fn recognizable_starts(dev: &dyn BlockDevice, m: &mbr::Mbr) -> usize {
    let ss = u64::from(m.sector_size);
    m.partitions
        .iter()
        .filter(|p| {
            p.start_lba
                .checked_mul(ss)
                .is_some_and(|off| recover::has_volume_signature(dev, off))
        })
        .count()
}

/// A 4Kn disk imaged to a file (or exposed through a 512-byte-sector bridge) keeps an
/// MBR whose LBAs count 4096-byte sectors, but the image reports 512-byte blocks. When
/// the 512-byte reading does not land on recognizable volumes and the 4096-byte one
/// lands on more of them (and fits the device), the 4096-byte reading is used.
fn prefer_4k_sectors(dev: &dyn BlockDevice, m: mbr::Mbr, warnings: &mut Vec<String>) -> mbr::Mbr {
    if m.sector_size != 512 || m.partitions.is_empty() || m.is_protective() {
        return m;
    }
    let at512 = recognizable_starts(dev, &m);
    if at512 == m.partitions.len() {
        return m;
    }
    let Ok(Ok(m4k)) = mbr::read_mbr(dev, 4096) else {
        return m;
    };
    let fits = m4k.partitions.iter().all(|p| {
        p.start_lba
            .checked_add(p.sector_count)
            .and_then(|e| e.checked_mul(4096))
            .is_some_and(|e| e <= dev.len())
    });
    let at4k = recognizable_starts(dev, &m4k);
    if fits && at4k > at512 {
        warnings.push(format!(
            "MBR partition offsets only reach recognizable volumes with 4096-byte sectors \
             ({at4k} vs {at512} of {} partitions with 512-byte sectors): using 4096-byte \
             sectors",
            m.partitions.len()
        ));
        m4k
    } else {
        m
    }
}

fn empty(dev: &dyn BlockDevice, warnings: Vec<String>) -> PartitionTable {
    if dev.optical_layout().is_some() {
        return PartitionTable {
            scheme: PartitionScheme::OpticalToc,
            sector_size: 2048,
            disk_id: None,
            partitions: Vec::new(),
            warnings,
        };
    }
    PartitionTable {
        scheme: PartitionScheme::None,
        sector_size: logical_sector_size(dev),
        disk_id: None,
        partitions: Vec::new(),
        warnings,
    }
}

fn from_gpt(dev: &dyn BlockDevice, g: &Gpt, mut warnings: Vec<String>) -> PartitionTable {
    if g.from_backup {
        warnings.push("primary GPT is damaged; using the backup GPT".into());
    }
    if !g.entries_crc_valid {
        warnings.push("GPT partition entry array CRC mismatch".into());
    }
    if let Ok(Ok(m)) = mbr::read_mbr(dev, g.sector_size) {
        if m.is_hybrid() {
            warnings.push("hybrid MBR present alongside the GPT; the GPT was used".into());
        }
    }
    let source = if g.from_backup {
        PartitionSource::Backup
    } else {
        PartitionSource::Primary
    };
    let partitions = g
        .partitions
        .iter()
        .filter_map(|p| {
            let offset_bytes = p.byte_offset(g.sector_size)?;
            let len_bytes = p.byte_len(g.sector_size)?;
            Some(PartitionInfo {
                scheme: PartitionScheme::Gpt,
                index: p.index.saturating_add(1),
                offset_bytes,
                len_bytes,
                type_hint: gpt::type_hint_for_guid(&p.type_guid),
                type_code: p.type_guid.to_string(),
                name: (!p.name.is_empty()).then(|| p.name.clone()),
                guid: Some(p.unique_guid.to_string()),
                bootable: p.attributes & gpt::GPT_ATTR_LEGACY_BIOS_BOOTABLE != 0,
                source,
            })
        })
        .collect();
    PartitionTable {
        scheme: PartitionScheme::Gpt,
        sector_size: g.sector_size,
        disk_id: Some(g.header.disk_guid.to_string()),
        partitions,
        warnings,
    }
}

fn from_mbr(m: mbr::Mbr, mut warnings: Vec<String>) -> PartitionTable {
    warnings.extend(m.warnings);
    let ss = u64::from(m.sector_size);
    let partitions = m
        .partitions
        .iter()
        .map(|p| PartitionInfo {
            scheme: PartitionScheme::Mbr,
            index: p.number,
            offset_bytes: p.start_lba.saturating_mul(ss),
            len_bytes: p.sector_count.saturating_mul(ss),
            type_hint: mbr::type_hint_for_mbr_type(p.partition_type),
            type_code: format!("0x{:02X}", p.partition_type),
            name: None,
            guid: None,
            bootable: p.bootable,
            source: PartitionSource::Primary,
        })
        .collect();
    PartitionTable {
        scheme: PartitionScheme::Mbr,
        sector_size: m.sector_size,
        disk_id: (m.disk_signature != 0).then(|| format!("{:08X}", m.disk_signature)),
        partitions,
        warnings,
    }
}

fn from_apm(a: &apm::Apm, mut warnings: Vec<String>) -> PartitionTable {
    if !a.has_driver_descriptor {
        warnings.push("Apple Partition Map without a driver descriptor block".into());
    }
    let bs = u64::from(a.block_size);
    let partitions = a
        .entries
        .iter()
        .filter(|e| !e.is_bookkeeping() && e.block_count > 0)
        .map(|e| PartitionInfo {
            scheme: PartitionScheme::Apm,
            index: e.number,
            offset_bytes: u64::from(e.start_block) * bs,
            len_bytes: u64::from(e.block_count) * bs,
            type_hint: apm::type_hint_for_apm_type(&e.partition_type),
            type_code: e.partition_type.clone(),
            name: (!e.name.is_empty()).then(|| e.name.clone()),
            guid: None,
            bootable: e.status & apm::APM_STATUS_BOOTABLE != 0,
            source: PartitionSource::Primary,
        })
        .collect();
    PartitionTable {
        scheme: PartitionScheme::Apm,
        sector_size: a.block_size,
        disk_id: None,
        partitions,
        warnings,
    }
}
