//! The F2FS superblock (`struct f2fs_super_block`), stored at byte 1024 of block 0 and
//! again at byte 1024 of block 1.

use bib_fs::BlockDevice;
use bib_io::bytes::{format_uuid, le16, le32, le64, slice, utf16le};
use bib_io::checksum::crc32_ieee_update;

/// The F2FS magic, also the seed of every F2FS CRC.
pub const F2FS_MAGIC: u32 = 0xF2F5_2010;

/// Byte offset of the superblock within its block.
pub const SB_OFFSET: u64 = 1024;
/// The only block size this driver supports (4 KiB, as on every common build).
pub const BLOCK_SIZE: u64 = 4096;
/// Bytes of the superblock structure.
pub const SB_SIZE: usize = 3072;

/// The F2FS checksum of `data` (`f2fs_crc32`): the raw reflected CRC-32 register
/// (polynomial `0xEDB88320`) seeded with [`F2FS_MAGIC`], without a final inversion.
pub fn checksum(data: &[u8]) -> u32 {
    crc32_ieee_update(F2FS_MAGIC, data)
}

/// Superblock feature bits.
pub mod feature {
    /// fscrypt encryption available.
    pub const ENCRYPT: u32 = 0x0001;
    /// Zoned block device.
    pub const BLKZONED: u32 = 0x0002;
    /// Extra inode attributes.
    pub const EXTRA_ATTR: u32 = 0x0008;
    /// Inode checksums.
    pub const INODE_CHKSUM: u32 = 0x0020;
    /// Flexible inline xattr size.
    pub const FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
    /// Inode creation time.
    pub const INODE_CRTIME: u32 = 0x0100;
    /// Superblock checksum.
    pub const SB_CHKSUM: u32 = 0x0800;
    /// Case-insensitive names.
    pub const CASEFOLD: u32 = 0x1000;
    /// Transparent compression.
    pub const COMPRESSION: u32 = 0x2000;
}

/// A parsed superblock.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Superblock {
    pub major_ver: u16,
    pub minor_ver: u16,
    pub log_sectorsize: u32,
    pub log_sectors_per_block: u32,
    pub log_blocksize: u32,
    pub log_blocks_per_seg: u32,
    pub segs_per_sec: u32,
    pub secs_per_zone: u32,
    pub checksum_offset: u32,
    pub block_count: u64,
    pub section_count: u32,
    pub segment_count: u32,
    pub segment_count_ckpt: u32,
    pub segment_count_sit: u32,
    pub segment_count_nat: u32,
    pub segment_count_ssa: u32,
    pub segment_count_main: u32,
    pub segment0_blkaddr: u32,
    pub cp_blkaddr: u32,
    pub sit_blkaddr: u32,
    pub nat_blkaddr: u32,
    pub ssa_blkaddr: u32,
    pub main_blkaddr: u32,
    pub root_ino: u32,
    pub node_ino: u32,
    pub meta_ino: u32,
    pub uuid: [u8; 16],
    pub volume_name: String,
    pub cp_payload: u32,
    pub version: String,
    pub init_version: String,
    pub feature: u32,
    /// `Some(valid)` when the superblock carries a checksum (`SB_CHKSUM` feature).
    pub crc_ok: Option<bool>,
}

impl Superblock {
    /// Parses and validates `b` (the 3072 bytes at [`SB_OFFSET`]).
    pub fn parse(b: &[u8]) -> Result<Self, String> {
        if b.len() < SB_SIZE {
            return Err("short superblock".into());
        }
        if le32(b, 0) != F2FS_MAGIC {
            return Err("bad magic".into());
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(b, 108, 16));
        let cstr = |off: usize, len: usize| {
            let s = slice(b, off, len);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            String::from_utf8_lossy(s.get(..end).unwrap_or_default()).into_owned()
        };
        let feature = le32(b, 2180);
        let checksum_offset = le32(b, 32);
        let crc_ok = (feature & feature::SB_CHKSUM != 0).then(|| {
            let off = checksum_offset as usize;
            off.checked_add(4).is_some_and(|e| e <= SB_SIZE)
                && checksum(slice(b, 0, off)) == le32(b, off)
        });
        let sb = Self {
            major_ver: le16(b, 4),
            minor_ver: le16(b, 6),
            log_sectorsize: le32(b, 8),
            log_sectors_per_block: le32(b, 12),
            log_blocksize: le32(b, 16),
            log_blocks_per_seg: le32(b, 20),
            segs_per_sec: le32(b, 24),
            secs_per_zone: le32(b, 28),
            checksum_offset,
            block_count: le64(b, 36),
            section_count: le32(b, 44),
            segment_count: le32(b, 48),
            segment_count_ckpt: le32(b, 52),
            segment_count_sit: le32(b, 56),
            segment_count_nat: le32(b, 60),
            segment_count_ssa: le32(b, 64),
            segment_count_main: le32(b, 68),
            segment0_blkaddr: le32(b, 72),
            cp_blkaddr: le32(b, 76),
            sit_blkaddr: le32(b, 80),
            nat_blkaddr: le32(b, 84),
            ssa_blkaddr: le32(b, 88),
            main_blkaddr: le32(b, 92),
            root_ino: le32(b, 96),
            node_ino: le32(b, 100),
            meta_ino: le32(b, 104),
            uuid,
            volume_name: utf16le(slice(b, 124, 1024)),
            cp_payload: le32(b, 1664),
            version: cstr(1668, 256),
            init_version: cstr(1924, 256),
            feature,
            crc_ok,
        };
        sb.validate()?;
        Ok(sb)
    }

    fn validate(&self) -> Result<(), String> {
        if self.log_blocksize != BLOCK_SIZE.trailing_zeros() {
            return Err(format!(
                "unsupported block size 2^{} (only 4 KiB blocks)",
                self.log_blocksize
            ));
        }
        if !(1..=12).contains(&self.log_blocks_per_seg) {
            return Err(format!(
                "bad log_blocks_per_seg {}",
                self.log_blocks_per_seg
            ));
        }
        if self.block_count == 0 || self.root_ino == 0 {
            return Err("zero block count or root inode".into());
        }
        let bps = self.blocks_per_seg();
        let order = [
            self.segment0_blkaddr,
            self.cp_blkaddr,
            self.sit_blkaddr,
            self.nat_blkaddr,
            self.ssa_blkaddr,
            self.main_blkaddr,
        ];
        if order.windows(2).any(|w| w.first() > w.get(1)) {
            return Err("metadata areas out of order".into());
        }
        if u64::from(self.main_blkaddr) > self.block_count {
            return Err("main area beyond the end".into());
        }
        let areas = [
            (self.cp_blkaddr, self.segment_count_ckpt),
            (self.sit_blkaddr, self.segment_count_sit),
            (self.nat_blkaddr, self.segment_count_nat),
            (self.ssa_blkaddr, self.segment_count_ssa),
        ];
        for (addr, segs) in areas {
            if u64::from(addr) + u64::from(segs) * bps > self.block_count {
                return Err("metadata area beyond the end".into());
            }
        }
        if self.segment_count_ckpt < 2 || self.segment_count_nat < 2 || self.segment_count_sit < 2 {
            return Err("checkpoint / NAT / SIT areas too small".into());
        }
        Ok(())
    }

    /// Blocks per segment.
    pub fn blocks_per_seg(&self) -> u64 {
        1u64 << self.log_blocks_per_seg.min(12)
    }

    /// Filesystem size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.block_count.saturating_mul(BLOCK_SIZE)
    }

    /// UUID formatted for display.
    pub fn uuid_string(&self) -> String {
        format_uuid(&self.uuid)
    }

    /// Volume label, if set.
    pub fn label(&self) -> Option<String> {
        let l = self.volume_name.trim().to_string();
        (!l.is_empty()).then_some(l)
    }

    /// Whether a feature bit is set.
    pub fn has(&self, f: u32) -> bool {
        self.feature & f != 0
    }

    /// Byte offset of main-area segment `segno`.
    pub fn segment_block(&self, segno: u32) -> u64 {
        u64::from(self.main_blkaddr) + u64::from(segno) * self.blocks_per_seg()
    }

    /// Number of main-area segments that fit on the volume.
    pub fn main_segments(&self) -> u32 {
        let fit = self
            .block_count
            .saturating_sub(u64::from(self.main_blkaddr))
            / self.blocks_per_seg();
        u32::try_from(fit.min(u64::from(self.segment_count_main))).unwrap_or(u32::MAX)
    }

    /// `true` when `blk` is a plausible main-area block address.
    pub fn is_main_block(&self, blk: u32) -> bool {
        blk >= self.main_blkaddr && u64::from(blk) < self.block_count
    }
}

/// Where the superblock in use came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSource {
    /// Block 0.
    Primary,
    /// Block 1 (the primary was damaged).
    Backup,
}

/// A superblock and where it was found.
#[derive(Debug, Clone)]
pub struct FoundSuperblock {
    /// The superblock.
    pub sb: Superblock,
    /// Which copy.
    pub source: SuperblockSource,
    /// Why the primary copy was not used.
    pub primary_problem: Option<String>,
}

/// Reads both superblock copies and returns the first usable one (a copy with a
/// verified checksum wins over one without).
pub fn find_superblock(dev: &dyn BlockDevice) -> Option<FoundSuperblock> {
    let read = |off: u64| -> Result<Superblock, String> {
        let mut b = vec![0u8; SB_SIZE];
        dev.read_exact_at(off, &mut b)
            .map_err(|e| format!("unreadable: {e}"))?;
        Superblock::parse(&b)
    };
    let primary = read(SB_OFFSET);
    let backup = read(BLOCK_SIZE + SB_OFFSET);
    match (primary, backup) {
        (Ok(p), Ok(b)) if p.crc_ok == Some(false) && b.crc_ok == Some(true) => {
            Some(FoundSuperblock {
                sb: b,
                source: SuperblockSource::Backup,
                primary_problem: Some("checksum mismatch".into()),
            })
        }
        (Ok(p), _) => Some(FoundSuperblock {
            sb: p,
            source: SuperblockSource::Primary,
            primary_problem: None,
        }),
        (Err(e), Ok(b)) => Some(FoundSuperblock {
            sb: b,
            source: SuperblockSource::Backup,
            primary_problem: Some(e),
        }),
        (Err(_), Err(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_raw_reflected_crc32_seeded_with_the_magic() {
        // Standard CRC-32 is the same register with a `!0` seed and a final inversion.
        assert_eq!(!crc32_ieee_update(!0, b"123456789"), 0xCBF4_3926);
        // Bitwise reference of `f2fs_cal_crc32`.
        let reference = |data: &[u8]| {
            let mut crc = F2FS_MAGIC;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            crc
        };
        for data in [&b""[..], b"abc", b"123456789", &[0xA5; 3068]] {
            assert_eq!(checksum(data), reference(data));
        }
        assert_ne!(checksum(b"abc"), checksum(b"abd"));
    }
}
