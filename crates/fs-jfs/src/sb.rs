//! The JFS aggregate superblock (`struct jfs_superblock`) and extent descriptors.
//!
//! The primary superblock lives at byte `0x8000`, the secondary at `0xF000`; a copy at
//! the last 4 KiB of the device is accepted as a last resort (some tools keep one there).

use crate::bytes::{format_uuid, le16, le32, le64, slice};

/// The JFS magic.
pub const MAGIC: &[u8; 4] = b"JFS1";
/// Primary superblock offset.
pub const SUPER1_OFF: u64 = 0x8000;
/// Secondary superblock offset.
pub const SUPER2_OFF: u64 = 0xF000;
/// Primary aggregate inode table offset (`AIMAP_OFF` + two map pages).
pub const AITBL_OFF: u64 = 0xB000;
/// Size of an on-disk inode.
pub const DISIZE: u64 = 512;
/// Inodes per inode extent.
pub const INOSPEREXT: u64 = 32;
/// Inodes per inode allocation group.
pub const INOSPERIAG: u64 = 4096;
/// The metadata page size.
pub const PSIZE: usize = 4096;

/// `s_flag`: directories keep the persistent index (`ldtentry` holds 11 name units).
pub const JFS_DIR_INDEX: u32 = 0x0020_0000;
/// `s_flag`: created by Linux.
pub const JFS_LINUX: u32 = 0x1000_0000;
/// `s_flag`: created by OS/2.
pub const JFS_OS2: u32 = 0x4000_0000;
/// `s_flag`: Unicode names.
pub const JFS_UNICODE: u32 = 0x0000_0001;

/// A physical extent descriptor (`pxd_t`): 24-bit length and 40-bit address, both in
/// aggregate blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pxd {
    /// Length in blocks.
    pub len: u32,
    /// Address in blocks.
    pub addr: u64,
}

impl Pxd {
    /// Decodes the 8 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        let la = le32(b, off);
        let a2 = le32(b, off + 4);
        Self {
            len: la & 0x00FF_FFFF,
            addr: (u64::from(la >> 24) << 32) | u64::from(a2),
        }
    }

    /// `true` when it describes nothing.
    pub fn is_empty(&self) -> bool {
        self.len == 0 || self.addr == 0
    }
}

/// Where a superblock was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbLocation {
    /// `0x8000`.
    Primary,
    /// `0xF000`.
    Secondary,
    /// The last 4 KiB of the device.
    Tail,
}

impl SbLocation {
    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            SbLocation::Primary => "primary",
            SbLocation::Secondary => "secondary",
            SbLocation::Tail => "tail",
        }
    }
}

/// A parsed, validated superblock.
#[derive(Debug, Clone)]
pub struct Superblock {
    /// Format version (1 or 2).
    pub version: u32,
    /// Aggregate size in hardware blocks.
    pub size_pb: u64,
    /// Aggregate block size.
    pub bsize: u32,
    /// log2 of `bsize`.
    pub l2bsize: u16,
    /// log2(bsize / pbsize).
    pub l2bfactor: u16,
    /// Hardware block size.
    pub pbsize: u32,
    /// Allocation group size in blocks.
    pub agsize: u32,
    /// `s_flag`.
    pub flag: u32,
    /// `s_state`.
    pub state: u32,
    /// Secondary aggregate inode table.
    pub ait2: Pxd,
    /// Secondary aggregate inode map.
    pub aim2: Pxd,
    /// Inline log.
    pub logpxd: Pxd,
    /// fsck work area.
    pub fsckpxd: Pxd,
    /// Last update time (seconds).
    pub time: u32,
    /// Volume UUID.
    pub uuid: [u8; 16],
    /// Label (`s_label`, or the v1 `s_fpack`).
    pub label: String,
    /// Where it was found.
    pub location: SbLocation,
    /// Byte offset it was read from.
    pub offset: u64,
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default())
        .trim()
        .to_string()
}

impl Superblock {
    /// Parses and validates a superblock image.
    pub fn parse(b: &[u8], location: SbLocation, offset: u64) -> Option<Self> {
        if b.len() < 184 || slice(b, 0, 4) != MAGIC {
            return None;
        }
        let version = le32(b, 4);
        let size_pb = le64(b, 8);
        let bsize = le32(b, 16);
        let l2bsize = le16(b, 20);
        let l2bfactor = le16(b, 22);
        let pbsize = le32(b, 24);
        let l2pbsize = le16(b, 28);
        let agsize = le32(b, 32);
        if !(1..=2).contains(&version)
            || !bsize.is_power_of_two()
            || !(512..=4096).contains(&bsize)
            || u32::from(l2bsize) != bsize.trailing_zeros()
            || !pbsize.is_power_of_two()
            || !(512..=bsize).contains(&pbsize)
            || u32::from(l2pbsize) != pbsize.trailing_zeros()
            || u32::from(l2bfactor) != bsize.trailing_zeros() - pbsize.trailing_zeros()
            || size_pb == 0
            || agsize == 0
        {
            return None;
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(b, 136, 16).get(..16)?);
        let mut label = text(slice(b, 152, 16));
        if label.is_empty() {
            label = text(slice(b, 101, 11));
        }
        Some(Self {
            version,
            size_pb,
            bsize,
            l2bsize,
            l2bfactor,
            pbsize,
            agsize,
            flag: le32(b, 36),
            state: le32(b, 40),
            ait2: Pxd::parse(b, 48),
            aim2: Pxd::parse(b, 56),
            logpxd: Pxd::parse(b, 72),
            fsckpxd: Pxd::parse(b, 80),
            time: le32(b, 88),
            uuid,
            label,
            location,
            offset,
        })
    }

    /// Aggregate size in blocks.
    pub fn total_blocks(&self) -> u64 {
        self.size_pb >> self.l2bfactor
    }

    /// Aggregate size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.size_pb.saturating_mul(u64::from(self.pbsize))
    }

    /// Byte offset of block `blk`, if representable.
    pub fn block_offset(&self, blk: u64) -> Option<u64> {
        blk.checked_mul(u64::from(self.bsize))
    }

    /// Display UUID.
    pub fn uuid_string(&self) -> String {
        format_uuid(&self.uuid)
    }

    /// Whether `ldtentry` carries a directory-index field (11 name units in the head
    /// slot instead of 13).
    pub fn dir_index(&self) -> bool {
        self.flag & JFS_DIR_INDEX != 0
    }

    /// `s_state` as text.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            0 => "clean",
            1 => "mounted",
            2 => "dirty",
            4 => "logredo",
            8 => "extendfs",
            _ => "unknown",
        }
    }

    /// Operating system that created the volume.
    pub fn creator(&self) -> &'static str {
        if self.flag & JFS_LINUX != 0 {
            "Linux"
        } else if self.flag & JFS_OS2 != 0 {
            "OS/2"
        } else {
            "unknown"
        }
    }
}

/// Finds a superblock on `dev`: primary, secondary, then the device tail.
pub fn find_superblock(dev: &dyn bib_fs::BlockDevice) -> Option<Superblock> {
    let mut spots = vec![
        (SUPER1_OFF, SbLocation::Primary),
        (SUPER2_OFF, SbLocation::Secondary),
    ];
    if let Some(t) = dev.len().checked_sub(4096) {
        if t > SUPER2_OFF {
            spots.push((t & !4095, SbLocation::Tail));
        }
    }
    for (off, loc) in spots {
        let Some(b) = crate::bytes::read_vec(dev, off, 512, 512) else {
            continue;
        };
        if let Some(sb) = Superblock::parse(&b, loc, off) {
            // The aggregate must start at the device start: the tail copy's
            // aggregate must end at (or around) the device end.
            if loc == SbLocation::Tail && sb.total_bytes() < off {
                continue;
            }
            return Some(sb);
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn pxd_and_validation() {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&(0x0300_0010u32).to_le_bytes());
        b[4..].copy_from_slice(&(0x1234u32).to_le_bytes());
        let p = Pxd::parse(&b, 0);
        assert_eq!(p.len, 0x10);
        assert_eq!(p.addr, (3u64 << 32) | 0x1234);
        let mut sb = vec![0u8; 512];
        sb[..4].copy_from_slice(MAGIC);
        sb[4..8].copy_from_slice(&1u32.to_le_bytes());
        sb[8..16].copy_from_slice(&8192u64.to_le_bytes());
        sb[16..20].copy_from_slice(&4096u32.to_le_bytes());
        sb[20..22].copy_from_slice(&12u16.to_le_bytes());
        sb[22..24].copy_from_slice(&3u16.to_le_bytes());
        sb[24..28].copy_from_slice(&512u32.to_le_bytes());
        sb[28..30].copy_from_slice(&9u16.to_le_bytes());
        sb[32..36].copy_from_slice(&8192u32.to_le_bytes());
        let s = Superblock::parse(&sb, SbLocation::Primary, SUPER1_OFF).unwrap();
        assert_eq!(s.total_blocks(), 1024);
        assert_eq!(s.total_bytes(), 8192 * 512);
        sb[22] = 2;
        assert!(Superblock::parse(&sb, SbLocation::Primary, SUPER1_OFF).is_none());
    }
}
