//! Block group descriptors (32-byte ext2/3 layout and 64-byte `INCOMPAT_64BIT` layout).

use bib_io::bytes::{le16, le32};

/// `bg_flags`: the inode table and bitmap are not initialized.
pub const BG_INODE_UNINIT: u16 = 0x0001;
/// `bg_flags`: the block bitmap is not initialized.
pub const BG_BLOCK_UNINIT: u16 = 0x0002;
/// `bg_flags`: the inode table is zeroed.
pub const BG_INODE_ZEROED: u16 = 0x0004;

/// One block group descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GroupDesc {
    /// Block of the block allocation bitmap.
    pub block_bitmap: u64,
    /// Block of the inode allocation bitmap.
    pub inode_bitmap: u64,
    /// First block of the inode table.
    pub inode_table: u64,
    /// Free blocks in the group.
    pub free_blocks: u32,
    /// Free inodes in the group.
    pub free_inodes: u32,
    /// Directories in the group.
    pub used_dirs: u32,
    /// `bg_flags`.
    pub flags: u16,
    /// Never-used inodes at the end of the inode table.
    pub itable_unused: u32,
    /// `bg_checksum`.
    pub checksum: u16,
    /// The descriptor passed [`GroupDesc::check`].
    pub valid: bool,
}

impl GroupDesc {
    /// Parses one descriptor of `desc_size` bytes (32 or ≥ 64).
    pub fn parse(b: &[u8], desc_size: u32) -> GroupDesc {
        let wide = desc_size >= 64;
        let hi32 = |lo: u32, off: usize| -> u64 {
            u64::from(lo)
                | if wide {
                    u64::from(le32(b, off)) << 32
                } else {
                    0
                }
        };
        let hi16 = |lo: u16, off: usize| -> u32 {
            u32::from(lo)
                | if wide {
                    u32::from(le16(b, off)) << 16
                } else {
                    0
                }
        };
        GroupDesc {
            block_bitmap: hi32(le32(b, 0x0), 0x20),
            inode_bitmap: hi32(le32(b, 0x4), 0x24),
            inode_table: hi32(le32(b, 0x8), 0x28),
            free_blocks: hi16(le16(b, 0xC), 0x2C),
            free_inodes: hi16(le16(b, 0xE), 0x2E),
            used_dirs: hi16(le16(b, 0x10), 0x30),
            flags: le16(b, 0x12),
            itable_unused: hi16(le16(b, 0x1C), 0x32),
            checksum: le16(b, 0x1E),
            valid: false,
        }
    }

    /// Checks the descriptor against the filesystem geometry and records the result in
    /// `valid`.
    pub fn check(&mut self, blocks_count: u64, itable_blocks: u64) -> bool {
        let in_fs = |b: u64| b > 0 && b < blocks_count;
        self.valid = in_fs(self.inode_table)
            && self
                .inode_table
                .checked_add(itable_blocks)
                .is_some_and(|end| end <= blocks_count)
            && (self.flags & BG_BLOCK_UNINIT != 0 || in_fs(self.block_bitmap));
        self.valid
    }

    /// Number of inode slots in this group that may ever have been used (the rest are
    /// `bg_itable_unused`, meaningful only with group checksums).
    pub fn used_inodes(&self, inodes_per_group: u32, group_csum: bool) -> u32 {
        if !group_csum {
            return inodes_per_group;
        }
        if self.flags & BG_INODE_UNINIT != 0 {
            return 0;
        }
        inodes_per_group.saturating_sub(self.itable_unused)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_layouts() {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&10u32.to_le_bytes());
        b[8..12].copy_from_slice(&20u32.to_le_bytes());
        b[0x1C..0x1E].copy_from_slice(&5u16.to_le_bytes());
        b[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes());
        let narrow = GroupDesc::parse(&b, 32);
        assert_eq!(narrow.inode_table, 20);
        let mut wide = GroupDesc::parse(&b, 64);
        assert_eq!(wide.inode_table, (1 << 32) | 20);
        assert_eq!(wide.block_bitmap, 10);
        assert!(!wide.check(1000, 10));
        let mut n = narrow;
        assert!(n.check(1000, 10));
        assert_eq!(n.used_inodes(100, true), 95);
        assert_eq!(n.used_inodes(100, false), 100);
    }
}
