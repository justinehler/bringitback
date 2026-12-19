//! The ReFS boot sector (volume header) and volume geometry.
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 3 | 8 | `"ReFS\0\0\0\0"` |
//! | 16 | 4 | `"FSRS"` |
//! | 20 | 2 | bytes covered by the header checksum |
//! | 22 | 2 | header checksum |
//! | 24 | 8 | sectors in the volume |
//! | 32 | 4 | bytes per sector |
//! | 36 | 4 | sectors per cluster |
//! | 40 | 1 | major version |
//! | 41 | 1 | minor version |
//! | 56 | 8 | volume serial number |
//!
//! A backup copy lives in the last sector of the volume.

use bib_fs::BlockDevice;
use bib_io::bytes::{le16, le32, le64, slice, u8_at};

use crate::meta::read_vec;

/// The file system signature at offset 3.
pub const SIGNATURE: &[u8; 8] = b"ReFS\0\0\0\0";

/// A parsed boot sector.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Vbr {
    pub sectors: u64,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub major: u8,
    pub minor: u8,
    pub serial: u64,
    pub checksum: u16,
    /// Container size in bytes (VBR offset `0x40`, default 64 MiB on ReFS 3.x).
    pub container_bytes: u64,
    /// Read from the backup copy at the end of the volume.
    pub from_backup: bool,
}

impl Vbr {
    /// Parses a 512-byte boot sector.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if slice(b, 3, 8) != SIGNATURE || slice(b, 16, 4) != b"FSRS" {
            return None;
        }
        let raw_cb = le64(b, 64);
        let container_bytes = if raw_cb.is_power_of_two() && (1 << 20..=1 << 34).contains(&raw_cb) {
            raw_cb
        } else {
            64 << 20
        };
        let v = Self {
            sectors: le64(b, 24),
            bytes_per_sector: le32(b, 32),
            sectors_per_cluster: le32(b, 36),
            major: u8_at(b, 40),
            minor: u8_at(b, 41),
            serial: le64(b, 56),
            checksum: le16(b, 22),
            container_bytes,
            from_backup: false,
        };
        let bps_ok = matches!(v.bytes_per_sector, 512 | 1024 | 2048 | 4096);
        let cs = u64::from(v.bytes_per_sector) * u64::from(v.sectors_per_cluster);
        let cs_ok = cs.is_power_of_two() && (4096..=65536).contains(&cs);
        (bps_ok && cs_ok && v.sectors > 0 && matches!(v.major, 1 | 3)).then_some(v)
    }

    /// Reads the boot sector, falling back to the backup in the last sector.
    pub fn find(dev: &dyn BlockDevice) -> Option<Self> {
        if let Some(v) = read_vec(dev, 0, 512, 512).and_then(|b| Self::parse(&b)) {
            return Some(v);
        }
        for ss in [512u64, 4096] {
            let at = dev.len().checked_sub(ss)?;
            if let Some(mut v) = read_vec(dev, at, 512, 512).and_then(|b| Self::parse(&b)) {
                v.from_backup = true;
                return Some(v);
            }
        }
        None
    }

    /// Cluster size in bytes.
    pub fn cluster_size(&self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }

    /// Volume size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.sectors
            .saturating_mul(u64::from(self.bytes_per_sector))
    }

    /// The metadata geometry implied by the version and cluster size.
    pub fn geometry(&self) -> Geometry {
        let cluster = self.cluster_size();
        if self.major >= 3 {
            let mblock = cluster.max(16384);
            Geometry {
                v3: true,
                cluster,
                mblock,
                unit: cluster,
                header_len: 80,
                ref_blocks: 4,
            }
        } else {
            Geometry {
                v3: false,
                cluster,
                mblock: 16384,
                unit: 16384,
                header_len: 48,
                ref_blocks: 1,
            }
        }
    }
}

/// How metadata is addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// ReFS 3.x layout.
    pub v3: bool,
    /// Cluster size (data runs are in clusters).
    pub cluster: u64,
    /// Metadata block size.
    pub mblock: u64,
    /// Bytes per metadata block number.
    pub unit: u64,
    /// Bytes of the metadata block header.
    pub header_len: usize,
    /// Block numbers per block reference.
    pub ref_blocks: usize,
}

impl Geometry {
    /// Bytes of a block reference (block numbers + checksum info + up to 8 checksum
    /// bytes).
    pub fn ref_len(&self) -> usize {
        self.ref_blocks * 8 + 16
    }

    /// Number of addressing units (clusters in 3.x) per metadata block.
    pub fn clusters_per_block(&self) -> usize {
        usize::try_from((self.mblock / self.unit.max(1)).max(1)).unwrap_or(1)
    }
}
