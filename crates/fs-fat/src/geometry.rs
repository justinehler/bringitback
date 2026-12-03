//! Cluster geometry shared by FAT12/16/32 and exFAT.

use bib_fs::FilesystemKind;

/// Where the root directory lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootLocation {
    /// FAT12/16: a fixed region of `entries` 32-byte slots at device byte `offset`.
    Fixed {
        /// Device byte offset of the region.
        offset: u64,
        /// Number of 32-byte slots.
        entries: u32,
    },
    /// FAT32 / exFAT: a cluster chain starting at this cluster.
    Cluster(u32),
}

/// The layout of one FAT-family volume, in device byte offsets.
///
/// Clusters are numbered from 2; cluster `c` starts at
/// `data_offset + (c - 2) * cluster_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    /// Filesystem flavour.
    pub kind: FilesystemKind,
    /// Device byte offset of the volume's boot sector.
    pub base: u64,
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Bytes per cluster.
    pub cluster_size: u32,
    /// Device byte offset of the first FAT copy.
    pub fat_offset: u64,
    /// Bytes of one FAT copy.
    pub fat_size: u64,
    /// Number of FAT copies.
    pub num_fats: u8,
    /// Device byte offset of cluster 2.
    pub data_offset: u64,
    /// Number of usable data clusters (clamped to what the device holds).
    pub cluster_count: u32,
    /// Number of data clusters declared by the boot sector.
    pub declared_cluster_count: u32,
    /// Root directory location.
    pub root: RootLocation,
    /// Size of the volume in bytes, as declared by the boot sector.
    pub total_bytes: u64,
}

impl Geometry {
    /// Highest valid cluster number.
    pub fn max_cluster(&self) -> u32 {
        self.cluster_count.saturating_add(1)
    }

    /// `true` if `c` is a data cluster of this volume.
    pub fn is_valid_cluster(&self, c: u32) -> bool {
        c >= 2 && c <= self.max_cluster()
    }

    /// Device byte offset of cluster `c`.
    pub fn cluster_offset(&self, c: u32) -> Option<u64> {
        if !self.is_valid_cluster(c) {
            return None;
        }
        u64::from(c - 2)
            .checked_mul(u64::from(self.cluster_size))?
            .checked_add(self.data_offset)
    }

    /// The cluster containing device byte `offset`, if it lies in the data area.
    pub fn cluster_at(&self, offset: u64) -> Option<u32> {
        let rel = offset.checked_sub(self.data_offset)?;
        let c = rel / u64::from(self.cluster_size.max(1));
        let c = u32::try_from(c).ok()?.checked_add(2)?;
        self.is_valid_cluster(c).then_some(c)
    }

    /// `true` for exFAT.
    pub fn is_exfat(&self) -> bool {
        self.kind == FilesystemKind::ExFat
    }

    /// Whether 8.3 directory entries use the high cluster word (FAT32).
    pub fn uses_high_cluster(&self) -> bool {
        self.kind == FilesystemKind::Fat32
    }

    /// Clamps `cluster_count` to the clusters that fit on a device of `dev_len` bytes.
    pub(crate) fn clamp_to_device(&mut self, dev_len: u64) {
        let cs = u64::from(self.cluster_size.max(1));
        let fit = dev_len.saturating_sub(self.data_offset).div_ceil(cs);
        let fit = u32::try_from(fit).unwrap_or(u32::MAX);
        self.cluster_count = self.declared_cluster_count.min(fit);
    }
}
