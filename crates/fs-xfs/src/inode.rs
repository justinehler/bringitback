//! On-disk inodes (`xfs_dinode`, magic `IN`): version 1/2 (v4 filesystems) and
//! version 3 (v5, CRC-protected) cores, timestamps and fork geometry.

use bib_fs::time::from_unix_secs_nanos;
use bib_io::bytes::{be16, be32, be64, u8_at};

use crate::sb::{verify_cksum, Superblock};

/// `IN`.
pub const XFS_DINODE_MAGIC: u16 = 0x494E;
/// Offset of `di_crc` in a v3 inode.
pub const DINODE_CRC_OFF: usize = 0x64;
/// Core size of v1/v2 inodes.
pub const V2_CORE: usize = 100;
/// Core size of v3 inodes.
pub const V3_CORE: usize = 176;

/// `di_format` values.
pub mod fmt {
    /// Device node: no data fork.
    pub const DEV: u8 = 0;
    /// Data stored inline in the inode.
    pub const LOCAL: u8 = 1;
    /// Extent list in the inode.
    pub const EXTENTS: u8 = 2;
    /// Root of a `BMAP` btree in the inode.
    pub const BTREE: u8 = 3;

    /// A short name for `fs_meta`.
    pub fn name(f: u8) -> &'static str {
        match f {
            DEV => "dev",
            LOCAL => "local",
            EXTENTS => "extents",
            BTREE => "btree",
            4 => "uuid",
            5 => "meta_btree",
            _ => "unknown",
        }
    }
}

/// `di_mode` file-type bits.
pub mod mode {
    /// Type mask.
    pub const S_IFMT: u16 = 0xF000;
    /// Directory.
    pub const S_IFDIR: u16 = 0x4000;
    /// Regular file.
    pub const S_IFREG: u16 = 0x8000;
    /// Symbolic link.
    pub const S_IFLNK: u16 = 0xA000;
}

/// `di_flags` bits.
pub mod diflags {
    /// File data lives on the realtime device (`XFS_DIFLAG_REALTIME`).
    pub const REALTIME: u16 = 0x0001;
}

/// `di_flags2` bits.
pub mod flags2 {
    /// Timestamps are 64-bit nanosecond counters.
    pub const BIGTIME: u64 = 1 << 3;
    /// Extent counters are 64-bit.
    pub const NREXT64: u64 = 1 << 4;
    /// Internal metadata-directory inode.
    pub const METADATA: u64 = 1 << 5;
}

/// Seconds between the big-time epoch (1901-12-13T20:45:52Z) and the Unix epoch.
pub const BIGTIME_EPOCH_OFFSET: i64 = 1 << 31;

/// A timestamp, kept in native form and converted to ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timestamp {
    /// Unix seconds.
    pub secs: i64,
    /// Nanoseconds.
    pub nanos: u32,
}

impl Timestamp {
    fn parse(b: &[u8], off: usize, bigtime: bool) -> Self {
        if bigtime {
            let ns = be64(b, off);
            Self {
                secs: (ns / 1_000_000_000) as i64 - BIGTIME_EPOCH_OFFSET,
                nanos: (ns % 1_000_000_000) as u32,
            }
        } else {
            Self {
                secs: i64::from(be32(b, off) as i32),
                nanos: be32(b, off + 4).min(999_999_999),
            }
        }
    }

    /// Milliseconds since the Unix epoch.
    pub fn ms(&self) -> Option<i64> {
        from_unix_secs_nanos(self.secs, self.nanos)
    }

    /// `true` for an all-zero (unset) time.
    pub fn is_zero(&self) -> bool {
        (self.secs == 0 || self.secs == -BIGTIME_EPOCH_OFFSET) && self.nanos == 0
    }
}

/// A parsed inode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dinode {
    /// Inode number it was read as.
    pub ino: u64,
    /// Mode (type and permissions); `0` once freed.
    pub mode: u16,
    /// Inode version (1, 2 or 3).
    pub version: u8,
    /// Data fork format ([`fmt`]).
    pub format: u8,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Link count.
    pub nlink: u32,
    /// Access time.
    pub atime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Change time.
    pub ctime: Timestamp,
    /// Creation time (v3 only).
    pub crtime: Option<Timestamp>,
    /// Size in bytes.
    pub size: u64,
    /// Blocks used (data + metadata).
    pub nblocks: u64,
    /// Data fork extent count.
    pub nextents: u64,
    /// Attribute fork extent count.
    pub anextents: u32,
    /// Attribute fork offset (8-byte units); `0` for none.
    pub forkoff: u8,
    /// Attribute fork format.
    pub aformat: u8,
    /// `di_flags`.
    pub flags: u16,
    /// `di_flags2` (v3).
    pub flags2: u64,
    /// Generation.
    pub gen: u32,
    /// Next inode on the AGI unlinked list.
    pub next_unlinked: u32,
    /// `Some(valid)` for v3 inodes.
    pub crc_ok: Option<bool>,
    /// v3: inode number recorded in the inode (`di_ino`).
    pub self_ino: Option<u64>,
    /// The data fork bytes.
    pub data_fork: Vec<u8>,
    /// The whole literal area (data + attribute forks), used to recover freed
    /// inodes whose fork offset was reset.
    pub literal: Vec<u8>,
}

impl Dinode {
    /// Parses inode `ino` from `buf` (one inode, `sb.inodesize` bytes). `None` unless
    /// the magic and version are valid.
    pub fn parse(buf: &[u8], ino: u64, sb: &Superblock) -> Option<Self> {
        if be16(buf, 0) != XFS_DINODE_MAGIC {
            return None;
        }
        let version = u8_at(buf, 4);
        if !(1..=3).contains(&version) || (version == 3) != sb.is_v5() {
            return None;
        }
        let isize = usize::from(sb.inodesize).min(buf.len());
        let core = if version == 3 { V3_CORE } else { V2_CORE };
        if isize <= core {
            return None;
        }
        let flags2 = if version == 3 { be64(buf, 0x78) } else { 0 };
        let bigtime = flags2 & flags2::BIGTIME != 0;
        let nrext64 = flags2 & flags2::NREXT64 != 0;
        let forkoff = u8_at(buf, 0x52);
        let literal = buf.get(core..isize)?.to_vec();
        let dsize = if forkoff == 0 {
            literal.len()
        } else {
            (usize::from(forkoff) * 8).min(literal.len())
        };
        let nlink = if version == 1 {
            u32::from(be16(buf, 0x06))
        } else {
            be32(buf, 0x10)
        };
        Some(Dinode {
            ino,
            mode: be16(buf, 0x02),
            version,
            format: u8_at(buf, 0x05),
            uid: be32(buf, 0x08),
            gid: be32(buf, 0x0C),
            nlink,
            atime: Timestamp::parse(buf, 0x20, bigtime),
            mtime: Timestamp::parse(buf, 0x28, bigtime),
            ctime: Timestamp::parse(buf, 0x30, bigtime),
            crtime: (version == 3).then(|| Timestamp::parse(buf, 0x90, bigtime)),
            size: be64(buf, 0x38),
            nblocks: be64(buf, 0x40),
            nextents: if nrext64 {
                be64(buf, 0x18)
            } else {
                u64::from(be32(buf, 0x4C))
            },
            anextents: if nrext64 {
                be32(buf, 0x4C)
            } else {
                u32::from(be16(buf, 0x50))
            },
            forkoff,
            aformat: u8_at(buf, 0x53),
            flags: be16(buf, 0x5A),
            flags2,
            gen: be32(buf, 0x5C),
            next_unlinked: be32(buf, 0x60),
            crc_ok: (version == 3)
                .then(|| verify_cksum(buf.get(..isize).unwrap_or_default(), DINODE_CRC_OFF)),
            self_ino: (version == 3).then(|| be64(buf, 0x98)),
            data_fork: literal.get(..dsize)?.to_vec(),
            literal,
        })
    }

    /// File type bits of the mode.
    pub fn ftype_bits(&self) -> u16 {
        self.mode & mode::S_IFMT
    }

    /// `true` once the inode has been freed (`di_mode == 0`).
    pub fn is_free(&self) -> bool {
        self.mode == 0
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.ftype_bits() == mode::S_IFDIR
    }

    /// Regular file?
    pub fn is_reg(&self) -> bool {
        self.ftype_bits() == mode::S_IFREG
    }

    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.ftype_bits() == mode::S_IFLNK
    }

    /// Whether the v3 self-describing fields contradict the inode's location.
    pub fn misplaced(&self) -> bool {
        matches!(self.self_ino, Some(i) if i != self.ino)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        b[4..].copy_from_slice(&250_000_000u32.to_be_bytes());
        assert_eq!(Timestamp::parse(&b, 0, false).ms(), Some(1_700_000_000_250));
        let ns = ((1_700_000_000i64 + BIGTIME_EPOCH_OFFSET) as u64) * 1_000_000_000 + 5_000_000;
        let t = Timestamp::parse(&ns.to_be_bytes(), 0, true);
        assert_eq!(t.ms(), Some(1_700_000_000_005));
    }
}
