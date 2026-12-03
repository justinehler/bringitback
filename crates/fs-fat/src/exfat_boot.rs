//! exFAT boot region parsing: the Main Boot Region (sectors 0–11) with its Boot Checksum
//! sector, and the Backup Boot Region (sectors 12–23).

use bib_fs::FilesystemKind;
use bib_io::BlockDevice;

use crate::geometry::{Geometry, RootLocation};
use crate::le::{read_exact, u16_at, u32_at, u64_at, u8_at};

/// The exFAT file-system name at bytes 3..11 of the boot sector.
pub const EXFAT_NAME: &[u8; 8] = b"EXFAT   ";
/// Sector index of the backup boot region.
pub const BACKUP_REGION_SECTOR: u64 = 12;
/// Sectors in one boot region (boot, 8 extended, OEM, reserved, checksum).
pub const BOOT_REGION_SECTORS: u64 = 12;

/// A parsed exFAT boot sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExFatBoot {
    /// Volume layout.
    pub geometry: Geometry,
    /// Partition offset recorded by the formatter (sectors).
    pub partition_offset: u64,
    /// Volume serial number.
    pub serial: u32,
    /// File-system revision (major in the high byte).
    pub revision: u16,
    /// Volume flags (bit 0 active FAT, bit 1 volume dirty, bit 2 media failure).
    pub volume_flags: u16,
    /// Percent of the cluster heap in use (`0xFF` = unknown).
    pub percent_in_use: u8,
    /// `Some(valid)` once the Boot Checksum sector has been checked.
    pub checksum_valid: Option<bool>,
    /// `true` if this copy came from the Backup Boot Region.
    pub from_backup: bool,
}

impl ExFatBoot {
    /// Index of the active FAT and allocation bitmap (0 or 1).
    pub fn active_fat(&self) -> u8 {
        if self.geometry.num_fats > 1 && self.volume_flags & 1 != 0 {
            1
        } else {
            0
        }
    }
}

/// Parses an exFAT boot sector at device byte `base` (the volume start).
pub fn parse_exfat_boot_sector(sector: &[u8], base: u64) -> Option<ExFatBoot> {
    if sector.len() < 512 || sector.get(3..11) != Some(&EXFAT_NAME[..]) {
        return None;
    }
    if u8_at(sector, 510) != 0x55 || u8_at(sector, 511) != 0xAA {
        return None;
    }
    if sector.get(11..64).is_none_or(|z| z.iter().any(|&b| b != 0)) {
        return None;
    }
    let bps_shift = u32::from(u8_at(sector, 108));
    let spc_shift = u32::from(u8_at(sector, 109));
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        return None;
    }
    let num_fats = u8_at(sector, 110);
    if !(1..=2).contains(&num_fats) {
        return None;
    }
    let bps = 1u32 << bps_shift;
    let cluster_size = 1u32 << (bps_shift + spc_shift);
    let volume_length = u64_at(sector, 72);
    let fat_offset = u32_at(sector, 80);
    let fat_length = u32_at(sector, 84);
    let heap_offset = u32_at(sector, 88);
    let cluster_count = u32_at(sector, 92);
    let root_cluster = u32_at(sector, 96);
    if fat_offset < 24 || fat_length == 0 || cluster_count == 0 || cluster_count > 0xFFFF_FFF5 {
        return None;
    }
    let fats_end = u64::from(fat_offset) + u64::from(fat_length) * u64::from(num_fats);
    if u64::from(heap_offset) < fats_end {
        return None;
    }
    // The FAT must describe every cluster.
    if u64::from(fat_length) * u64::from(bps) / 4 < u64::from(cluster_count) + 2 {
        return None;
    }
    if root_cluster < 2 || root_cluster > cluster_count.saturating_add(1) {
        return None;
    }
    let bps64 = u64::from(bps);
    let geometry = Geometry {
        kind: FilesystemKind::ExFat,
        base,
        bytes_per_sector: bps,
        cluster_size,
        fat_offset: base.checked_add(u64::from(fat_offset) * bps64)?,
        fat_size: u64::from(fat_length) * bps64,
        num_fats,
        data_offset: base.checked_add(u64::from(heap_offset) * bps64)?,
        cluster_count,
        declared_cluster_count: cluster_count,
        root: RootLocation::Cluster(root_cluster),
        total_bytes: volume_length.saturating_mul(bps64),
    };
    Some(ExFatBoot {
        geometry,
        partition_offset: u64_at(sector, 64),
        serial: u32_at(sector, 100),
        revision: u16_at(sector, 104),
        volume_flags: u16_at(sector, 106),
        percent_in_use: u8_at(sector, 112),
        checksum_valid: None,
        from_backup: false,
    })
}

/// The exFAT Boot Checksum over the first 11 sectors of a boot region, skipping
/// `VolumeFlags` (bytes 106–107) and `PercentInUse` (byte 112) of the boot sector.
pub fn boot_checksum(region: &[u8], bytes_per_sector: usize) -> u32 {
    let len = (bytes_per_sector * 11).min(region.len());
    let mut sum = 0u32;
    for (i, &b) in region.iter().take(len).enumerate() {
        if i == 106 || i == 107 || i == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

/// Checks a whole boot region (12 sectors) against its checksum sector.
pub fn verify_boot_region(region: &[u8], bytes_per_sector: usize) -> bool {
    let sum = boot_checksum(region, bytes_per_sector);
    let Some(cs) = region.get(bytes_per_sector * 11..bytes_per_sector * 12) else {
        return false;
    };
    cs.as_chunks::<4>()
        .0
        .iter()
        .all(|c| u32::from_le_bytes(*c) == sum)
}

/// Reads the boot region at `region_start` (relative to `base`) and parses it.
fn read_region(dev: &dyn BlockDevice, base: u64, region_start: u64) -> Option<ExFatBoot> {
    let first = read_exact(dev, region_start, 512)?;
    let mut boot = parse_exfat_boot_sector(&first, base)?;
    let bps = boot.geometry.bytes_per_sector as usize;
    let region = read_exact(dev, region_start, bps * BOOT_REGION_SECTORS as usize);
    boot.checksum_valid = Some(region.is_some_and(|r| verify_boot_region(&r, bps)));
    Some(boot)
}

/// Finds the exFAT boot sector of a volume starting at device byte `base`: the main
/// region when it parses, otherwise the backup region (tried for every sector size).
/// A main region with a bad checksum loses to a backup region with a good one.
pub fn read_exfat_boot(dev: &dyn BlockDevice, base: u64) -> Option<ExFatBoot> {
    let main = read_region(dev, base, base);
    if main
        .as_ref()
        .is_some_and(|b| b.checksum_valid == Some(true))
    {
        return main;
    }
    let shifts: Vec<u32> = match &main {
        Some(b) => vec![b.geometry.bytes_per_sector.trailing_zeros()],
        None => (9..=12).collect(),
    };
    for shift in shifts {
        let start = base.checked_add(BACKUP_REGION_SECTOR << shift)?;
        if let Some(mut b) = read_region(dev, base, start) {
            if b.geometry.bytes_per_sector.trailing_zeros() != shift {
                continue;
            }
            if main.is_none() || b.checksum_valid == Some(true) {
                b.from_backup = true;
                return Some(b);
            }
        }
    }
    main
}
