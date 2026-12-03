//! The NTFS boot sector (`$Boot`) and its backup at the end of the volume.

use bib_io::BlockDevice;

use crate::util::{corrupt, i64_at, slice, u16_at, u64_at, u8_at, Result};

/// OEM identifier of an NTFS boot sector.
pub const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";
/// Largest cluster size NTFS supports (2 MiB).
pub const MAX_CLUSTER_SIZE: u32 = 2 * 1024 * 1024;
/// How far back from the end of the device the backup boot sector is searched for.
const BACKUP_SEARCH_BYTES: u64 = 64 * 1024;

/// A validated NTFS boot sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSector {
    /// Device byte offset the sector was read from (`0`, or the backup's offset).
    pub offset: u64,
    /// `true` when the primary sector was unusable and the backup copy was used.
    pub from_backup: bool,
    /// Bytes per logical sector.
    pub bytes_per_sector: u32,
    /// Sectors per cluster (after decoding the power-of-two form used for large clusters).
    pub sectors_per_cluster: u32,
    /// Cluster size in bytes.
    pub cluster_size: u32,
    /// Sectors in the volume (excluding the backup boot sector).
    pub total_sectors: u64,
    /// First cluster of `$MFT`.
    pub mft_lcn: u64,
    /// First cluster of `$MFTMirr`.
    pub mftmirr_lcn: u64,
    /// Size of one MFT `FILE` record in bytes.
    pub mft_record_size: u32,
    /// Size of one directory index (`INDX`) block in bytes.
    pub index_record_size: u32,
    /// Volume serial number.
    pub serial: u64,
    /// `true` when the `0x55AA` end-of-sector marker is present.
    pub signature_ok: bool,
}

/// Decodes the "clusters per record" byte: positive values count clusters, negative
/// values are `log2` of the size in bytes (e.g. `-10` → 1024 bytes).
pub fn decode_record_size(raw: u8, cluster_size: u32) -> Option<u32> {
    let v = raw as i8;
    let size = if v > 0 {
        u32::try_from(v).ok()?.checked_mul(cluster_size)?
    } else {
        let shift = u32::from(v.unsigned_abs());
        if !(8..=20).contains(&shift) {
            return None;
        }
        1u32 << shift
    };
    (size.is_power_of_two() && (256..=1024 * 1024).contains(&size)).then_some(size)
}

impl BootSector {
    /// Parses and validates a boot sector found at device offset `offset`.
    pub fn parse(buf: &[u8], offset: u64) -> Result<Self> {
        if slice(buf, 3, 8) != Some(&NTFS_OEM_ID[..]) {
            return Err(corrupt("missing NTFS OEM id"));
        }
        let bps = u32::from(u16_at(buf, 0x0B).ok_or_else(|| corrupt("short boot sector"))?);
        if !bps.is_power_of_two() || !(256..=4096).contains(&bps) {
            return Err(corrupt(format!("invalid bytes per sector {bps}")));
        }
        let spc_raw = u8_at(buf, 0x0D).unwrap_or(0);
        let spc = match spc_raw {
            0 => return Err(corrupt("zero sectors per cluster")),
            1..=0x80 if spc_raw.is_power_of_two() => u32::from(spc_raw),
            0x81.. => {
                let shift = 256 - u32::from(spc_raw);
                if shift > 12 {
                    return Err(corrupt(format!("invalid sectors per cluster {spc_raw:#x}")));
                }
                1u32 << shift
            }
            _ => return Err(corrupt(format!("invalid sectors per cluster {spc_raw}"))),
        };
        let cluster_size = bps
            .checked_mul(spc)
            .filter(|&c| c <= MAX_CLUSTER_SIZE)
            .ok_or_else(|| corrupt("cluster size too large"))?;
        let total_sectors = u64_at(buf, 0x28).unwrap_or(0);
        if total_sectors == 0 || total_sectors > (1u64 << 48) {
            return Err(corrupt(format!("invalid total sectors {total_sectors}")));
        }
        let total_clusters = total_sectors / u64::from(spc);
        let mft_lcn = i64_at(buf, 0x30).unwrap_or(-1);
        let mftmirr_lcn = i64_at(buf, 0x38).unwrap_or(-1);
        let in_volume = |lcn: i64| lcn > 0 && (lcn as u64) < total_clusters.max(1);
        if !in_volume(mft_lcn) || !in_volume(mftmirr_lcn) {
            return Err(corrupt(format!(
                "MFT location {mft_lcn} / {mftmirr_lcn} outside the volume"
            )));
        }
        let mft_record_size = decode_record_size(u8_at(buf, 0x40).unwrap_or(0), cluster_size)
            .ok_or_else(|| corrupt("invalid MFT record size"))?;
        let index_record_size = decode_record_size(u8_at(buf, 0x44).unwrap_or(0), cluster_size)
            .ok_or_else(|| corrupt("invalid index record size"))?;
        Ok(Self {
            offset,
            from_backup: offset != 0,
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            cluster_size,
            total_sectors,
            mft_lcn: mft_lcn as u64,
            mftmirr_lcn: mftmirr_lcn as u64,
            mft_record_size,
            index_record_size,
            serial: u64_at(buf, 0x48).unwrap_or(0),
            signature_ok: u16_at(buf, 0x1FE) == Some(0xAA55),
        })
    }

    /// Finds a usable boot sector: the primary at offset 0, else the backup copy in the
    /// last sector of the volume (searched in the final 64 KiB of `dev`, preferring a
    /// copy whose `total_sectors` matches its own position).
    pub fn locate(dev: &dyn BlockDevice) -> Result<Self> {
        let mut head = [0u8; 512];
        let primary = match dev.read_exact_at(0, &mut head) {
            Ok(()) => Self::parse(&head, 0),
            Err(e) => Err(e.into()),
        };
        let primary_err = match primary {
            Ok(b) => return Ok(b),
            Err(e) => e,
        };
        Self::locate_backup(dev).ok_or(primary_err)
    }

    /// Searches the end of `dev` for the backup boot sector.
    pub fn locate_backup(dev: &dyn BlockDevice) -> Option<Self> {
        let len = dev.len();
        if len < 1024 {
            return None;
        }
        let start = len.saturating_sub(BACKUP_SEARCH_BYTES) / 512 * 512;
        let mut tail = vec![0u8; usize::try_from(len - start).ok()?];
        dev.read_exact_at(start, &mut tail).ok()?;
        let mut fallback = None;
        // Newest-first: the very last sector is the canonical backup location.
        let mut pos = (len - 512) / 512 * 512;
        while pos >= start && pos >= 512 {
            let rel = usize::try_from(pos - start).ok()?;
            if let Some(sector) = tail.get(rel..rel + 512) {
                if let Ok(b) = Self::parse(sector, pos) {
                    let fs_end = b
                        .total_sectors
                        .saturating_mul(u64::from(b.bytes_per_sector));
                    if fs_end == pos {
                        return Some(b);
                    }
                    if fs_end <= len && fallback.is_none() {
                        fallback = Some(b);
                    }
                }
            }
            pos -= 512;
        }
        fallback
    }

    /// Volume size in bytes as recorded in the boot sector.
    pub fn volume_bytes(&self) -> u64 {
        self.total_sectors
            .saturating_mul(u64::from(self.bytes_per_sector))
    }

    /// Number of clusters in the volume.
    pub fn total_clusters(&self) -> u64 {
        self.total_sectors / u64::from(self.sectors_per_cluster.max(1))
    }

    /// Byte offset of cluster `lcn`, if it does not overflow.
    pub fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        lcn.checked_mul(u64::from(self.cluster_size))
    }

    /// The serial number formatted like Windows' `vol` command (`XXXX-XXXX`).
    pub fn serial_string(&self) -> String {
        let low = self.serial as u32;
        format!("{:04X}-{:04X}", low >> 16, low & 0xFFFF)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn record_size_encoding() {
        assert_eq!(decode_record_size(0xF6, 4096), Some(1024)); // -10
        assert_eq!(decode_record_size(0xF4, 4096), Some(4096)); // -12
        assert_eq!(decode_record_size(1, 4096), Some(4096));
        assert_eq!(decode_record_size(2, 512), Some(1024));
        assert_eq!(decode_record_size(0, 4096), None);
        assert_eq!(decode_record_size(0x81, 4096), None); // -127
        assert_eq!(decode_record_size(3, 512), None); // not a power of two
    }

    #[test]
    fn rejects_garbage() {
        assert!(BootSector::parse(&[0u8; 512], 0).is_err());
        let mut b = [0u8; 512];
        b[3..11].copy_from_slice(NTFS_OEM_ID);
        assert!(BootSector::parse(&b, 0).is_err());
        assert!(BootSector::parse(&b[..20], 0).is_err());
    }
}
