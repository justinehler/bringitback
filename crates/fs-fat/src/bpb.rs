//! FAT12 / FAT16 / FAT32 boot sector (BPB / EBPB) parsing and type classification, per
//! the Microsoft FAT specification.

use bib_fs::FilesystemKind;

use crate::fat_dir::decode_oem;
use crate::geometry::{Geometry, RootLocation};
use crate::le::{u16_at, u32_at, u8_at};

/// Clusters below this count make a FAT12 volume.
pub const FAT12_MAX_CLUSTERS: u32 = 4085;
/// Clusters below this count (and at least [`FAT12_MAX_CLUSTERS`]) make FAT16.
pub const FAT16_MAX_CLUSTERS: u32 = 65525;
/// Sector of the FAT32 backup boot sector when the BPB does not say otherwise.
pub const DEFAULT_BACKUP_SECTOR: u16 = 6;

/// A parsed FAT boot sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatBoot {
    /// Volume layout.
    pub geometry: Geometry,
    /// OEM name (bytes 3..11).
    pub oem_name: String,
    /// Media descriptor byte.
    pub media: u8,
    /// Number of reserved sectors.
    pub reserved_sectors: u16,
    /// Sectors per FAT copy.
    pub sectors_per_fat: u32,
    /// Hidden sectors (partition offset recorded by the formatter).
    pub hidden_sectors: u32,
    /// Volume label from the EBPB, if any (`"NO NAME"` is reported as `None`).
    pub label: Option<String>,
    /// Volume serial number from the EBPB.
    pub serial: Option<u32>,
    /// File-system type string of the EBPB (`"FAT32   "`, ...), informational only.
    pub fs_type: String,
    /// FAT32 FSInfo sector.
    pub fsinfo_sector: Option<u16>,
    /// FAT32 backup boot sector.
    pub backup_boot_sector: Option<u16>,
    /// FAT32 extended flags (mirroring / active FAT).
    pub ext_flags: u16,
    /// `true` when the 0x55AA signature is present.
    pub has_signature: bool,
}

impl FatBoot {
    /// Index of the FAT copy marked active (FAT32 with mirroring disabled), if any.
    pub fn active_fat(&self) -> Option<u8> {
        (self.geometry.kind == FilesystemKind::Fat32 && self.ext_flags & 0x80 != 0)
            .then_some((self.ext_flags & 0x0F) as u8)
    }
}

/// Parses a FAT boot sector located at device byte `base`. Returns `None` unless every
/// field needed to locate the FATs, root directory and data area is consistent.
pub fn parse_fat_boot(sector: &[u8], base: u64) -> Option<FatBoot> {
    if sector.len() < 512 {
        return None;
    }
    let has_signature = u8_at(sector, 510) == 0x55 && u8_at(sector, 511) == 0xAA;
    let jump = u8_at(sector, 0);
    let jump_ok = jump == 0xEB || jump == 0xE9 || jump == 0xE8;
    if !has_signature && !jump_ok {
        return None;
    }
    let bps = u32::from(u16_at(sector, 11));
    if !matches!(bps, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let spc = u32::from(u8_at(sector, 13));
    if spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let cluster_size = bps.checked_mul(spc)?;
    if cluster_size > 256 * 1024 {
        return None;
    }
    let reserved = u16_at(sector, 14);
    let num_fats = u8_at(sector, 16);
    let root_entries = u32::from(u16_at(sector, 17));
    let tot16 = u32::from(u16_at(sector, 19));
    let media = u8_at(sector, 21);
    let fat16_size = u32::from(u16_at(sector, 22));
    let hidden = u32_at(sector, 28);
    let tot32 = u32_at(sector, 32);
    let fat32_size = u32_at(sector, 36);
    if reserved == 0 || !(1..=4).contains(&num_fats) {
        return None;
    }
    if media != 0xF0 && media < 0xF8 {
        return None;
    }
    let total_sectors = if tot16 != 0 { tot16 } else { tot32 };
    let fat_sectors = if fat16_size != 0 {
        fat16_size
    } else {
        fat32_size
    };
    if total_sectors == 0 || fat_sectors == 0 {
        return None;
    }
    let root_dir_sectors = (root_entries * 32).div_ceil(bps);
    let meta = u64::from(reserved)
        + u64::from(num_fats) * u64::from(fat_sectors)
        + u64::from(root_dir_sectors);
    let data_sectors = u64::from(total_sectors).checked_sub(meta)?;
    let clusters = u32::try_from(data_sectors / u64::from(spc)).ok()?;
    if clusters == 0 {
        return None;
    }
    let kind = if clusters < FAT12_MAX_CLUSTERS {
        FilesystemKind::Fat12
    } else if clusters < FAT16_MAX_CLUSTERS {
        FilesystemKind::Fat16
    } else {
        FilesystemKind::Fat32
    };
    let is32 = kind == FilesystemKind::Fat32;
    // FAT32 volumes have no fixed root directory and use the 32-bit FAT size; FAT12/16
    // volumes need a fixed root directory.
    if is32 && (root_entries != 0 || fat16_size != 0) {
        return None;
    }
    if !is32 && root_entries == 0 {
        return None;
    }
    let bps64 = u64::from(bps);
    let fat_offset = base.checked_add(u64::from(reserved) * bps64)?;
    let fat_size = u64::from(fat_sectors) * bps64;
    let root_offset = fat_offset.checked_add(u64::from(num_fats) * fat_size)?;
    let data_offset = root_offset.checked_add(u64::from(root_dir_sectors) * bps64)?;
    // Clusters the FAT can actually describe.
    let entry_bits: u64 = match kind {
        FilesystemKind::Fat12 => 12,
        FilesystemKind::Fat16 => 16,
        _ => 32,
    };
    let fat_capacity = (fat_size * 8 / entry_bits).saturating_sub(2);
    let clusters = clusters.min(u32::try_from(fat_capacity).unwrap_or(u32::MAX));
    if clusters == 0 {
        return None;
    }
    let root = if is32 {
        let rc = u32_at(sector, 44) & 0x0FFF_FFFF;
        if rc < 2 || rc > clusters.saturating_add(1) {
            return None;
        }
        RootLocation::Cluster(rc)
    } else {
        RootLocation::Fixed {
            offset: root_offset,
            entries: root_entries,
        }
    };
    let ebpb_at = if is32 { 64 } else { 36 };
    let ext_sig = u8_at(sector, ebpb_at + 2);
    let (serial, label, fs_type) = if ext_sig == 0x29 || ext_sig == 0x28 {
        let serial = Some(u32_at(sector, ebpb_at + 3));
        let label = if ext_sig == 0x29 {
            sector
                .get(ebpb_at + 7..ebpb_at + 18)
                .map(|b| decode_oem(b).trim_end().to_string())
                .filter(|l| !l.is_empty() && l != "NO NAME")
        } else {
            None
        };
        let fs_type = if ext_sig == 0x29 {
            sector
                .get(ebpb_at + 18..ebpb_at + 26)
                .map(|b| decode_oem(b).trim_end().to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        (serial, label, fs_type)
    } else {
        (None, None, String::new())
    };
    let geometry = Geometry {
        kind,
        base,
        bytes_per_sector: bps,
        cluster_size,
        fat_offset,
        fat_size,
        num_fats,
        data_offset,
        cluster_count: clusters,
        declared_cluster_count: clusters,
        root,
        total_bytes: u64::from(total_sectors) * bps64,
    };
    Some(FatBoot {
        geometry,
        oem_name: sector
            .get(3..11)
            .map(|b| decode_oem(b).trim_end().to_string())
            .unwrap_or_default(),
        media,
        reserved_sectors: reserved,
        sectors_per_fat: fat_sectors,
        hidden_sectors: hidden,
        label,
        serial,
        fs_type,
        fsinfo_sector: is32
            .then(|| u16_at(sector, 48))
            .filter(|&s| s != 0 && s < reserved),
        backup_boot_sector: is32
            .then(|| u16_at(sector, 50))
            .filter(|&s| s != 0 && s != 0xFFFF && s < reserved),
        ext_flags: if is32 { u16_at(sector, 40) } else { 0 },
        has_signature,
    })
}

/// FAT32 FSInfo free-cluster hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsInfo {
    /// Last known free cluster count (`0xFFFFFFFF` = unknown).
    pub free_count: u32,
    /// Hint for the next free cluster.
    pub next_free: u32,
}

/// Parses an FSInfo sector, checking its three signatures.
pub fn parse_fsinfo(sector: &[u8]) -> Option<FsInfo> {
    (u32_at(sector, 0) == 0x4161_5252
        && u32_at(sector, 484) == 0x6141_7272
        && u32_at(sector, 508) == 0xAA55_0000)
        .then(|| FsInfo {
            free_count: u32_at(sector, 488),
            next_free: u32_at(sector, 492),
        })
}

/// Formats a 32-bit volume serial as `XXXX-XXXX`.
pub fn format_serial(serial: u32) -> String {
    format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF)
}
