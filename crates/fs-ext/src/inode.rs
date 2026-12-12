//! Inodes: fields, timestamps (with ext4 nanosecond / epoch extensions), file types and
//! inline data.

use bib_fs::EntryKind;

use bib_io::bytes::{array, le16, le32, slice, u8_at};

/// The root directory.
pub const ROOT_INO: u32 = 2;
/// The default journal inode.
pub const JOURNAL_INO: u32 = 8;

/// `i_flags` bits.
pub mod flags {
    /// File content is encrypted (fscrypt).
    pub const ENCRYPT: u32 = 0x0000_0800;
    /// HTree-indexed directory.
    pub const INDEX: u32 = 0x0000_1000;
    /// `i_blocks` is in filesystem blocks.
    pub const HUGE_FILE: u32 = 0x0004_0000;
    /// The inode uses an extent tree.
    pub const EXTENTS: u32 = 0x0008_0000;
    /// The inode stores a large extended attribute value.
    pub const EA_INODE: u32 = 0x0020_0000;
    /// Data is stored inline in the inode.
    pub const INLINE_DATA: u32 = 0x1000_0000;
}

/// `i_mode` file-type values (`S_IFMT` bits).
pub mod mode {
    /// `S_IFMT`.
    pub const FMT: u16 = 0xF000;
    /// FIFO.
    pub const FIFO: u16 = 0x1000;
    /// Character device.
    pub const CHR: u16 = 0x2000;
    /// Directory.
    pub const DIR: u16 = 0x4000;
    /// Block device.
    pub const BLK: u16 = 0x6000;
    /// Regular file.
    pub const REG: u16 = 0x8000;
    /// Symbolic link.
    pub const LNK: u16 = 0xA000;
    /// Socket.
    pub const SOCK: u16 = 0xC000;
}

/// A timestamp: seconds (with the ext4 epoch extension applied) and nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timestamp {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// Nanoseconds.
    pub nanos: u32,
}

impl Timestamp {
    /// Milliseconds since the Unix epoch, `None` when unset (zero).
    pub fn ms(&self) -> Option<i64> {
        if self.secs == 0 && self.nanos == 0 {
            None
        } else {
            bib_fs::time::from_unix_secs_nanos(self.secs, self.nanos)
        }
    }
}

/// A parsed inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inode {
    /// Inode number.
    pub ino: u32,
    /// `i_mode`.
    pub mode: u16,
    /// Owner (`i_uid` | `i_uid_high << 16`).
    pub uid: u32,
    /// Group (`i_gid` | `i_gid_high << 16`).
    pub gid: u32,
    /// `i_size` | `i_size_high << 32`.
    pub size: u64,
    /// Last access.
    pub atime: Timestamp,
    /// Inode change.
    pub ctime: Timestamp,
    /// Content modification.
    pub mtime: Timestamp,
    /// Creation (`i_crtime`, large inodes only).
    pub crtime: Option<Timestamp>,
    /// Deletion time (`i_dtime`), 0 when live.
    pub dtime: u32,
    /// `i_links_count`.
    pub links: u16,
    /// `i_blocks` (raw, 48-bit).
    pub blocks: u64,
    /// `i_flags`.
    pub flags: u32,
    /// `i_generation`.
    pub generation: u32,
    /// `i_file_acl` (extended attribute block).
    pub file_acl: u64,
    /// `i_block`: block map, extent tree root, inline data or fast symlink target.
    pub i_block: [u8; 60],
    /// `i_extra_isize`.
    pub extra_isize: u16,
    /// The in-inode extended attribute area (after `i_extra_isize`).
    pub xattr_area: Vec<u8>,
}

impl Default for Inode {
    fn default() -> Self {
        Inode::parse(0, &[])
    }
}

/// Size of the classic (ext2) inode.
const GOOD_OLD_INODE_SIZE: usize = 128;

impl Inode {
    /// Parses an inode record of `inode_size` bytes.
    pub fn parse(ino: u32, b: &[u8]) -> Inode {
        let extra_isize = if b.len() > GOOD_OLD_INODE_SIZE {
            le16(b, 0x80)
        } else {
            0
        };
        let extra_end = GOOD_OLD_INODE_SIZE + usize::from(extra_isize);
        let has_extra = |field_off: usize| b.len() >= extra_end && field_off + 4 <= extra_end;
        let ts = |base_off: usize, extra_off: usize| -> Timestamp {
            let base = i64::from(le32(b, base_off) as i32);
            if has_extra(extra_off) {
                let extra = le32(b, extra_off);
                let raw_epoch = i64::from(extra & 3);
                // Older Linux kernels set epoch=3 on pre-1970 negative timestamps.
                let epoch = if raw_epoch == 3 && base < 0 {
                    0
                } else {
                    raw_epoch
                };
                Timestamp {
                    secs: base + (epoch << 32),
                    nanos: (extra >> 2).min(999_999_999),
                }
            } else {
                Timestamp {
                    secs: base,
                    nanos: 0,
                }
            }
        };
        let crtime = if has_extra(0x94) {
            Some(ts(0x90, 0x94))
        } else if has_extra(0x90) {
            Some(Timestamp {
                secs: i64::from(le32(b, 0x90) as i32),
                nanos: 0,
            })
        } else {
            None
        };
        let xattr_area = if extra_isize > 0 && extra_end < b.len() {
            b.get(extra_end..).unwrap_or_default().to_vec()
        } else {
            Vec::new()
        };
        Inode {
            ino,
            mode: le16(b, 0x0),
            uid: u32::from(le16(b, 0x2)) | (u32::from(le16(b, 0x78)) << 16),
            gid: u32::from(le16(b, 0x18)) | (u32::from(le16(b, 0x7A)) << 16),
            size: u64::from(le32(b, 0x4)) | (u64::from(le32(b, 0x6C)) << 32),
            atime: ts(0x8, 0x8C),
            ctime: ts(0xC, 0x84),
            mtime: ts(0x10, 0x88),
            crtime,
            dtime: le32(b, 0x14),
            links: le16(b, 0x1A),
            blocks: u64::from(le32(b, 0x1C)) | (u64::from(le16(b, 0x74)) << 32),
            flags: le32(b, 0x20),
            generation: le32(b, 0x64),
            file_acl: u64::from(le32(b, 0x68)) | (u64::from(le16(b, 0x76)) << 32),
            i_block: array(b, 0x28).unwrap_or([0; 60]),
            extra_isize,
            xattr_area,
        }
    }

    /// File-type bits of `i_mode`.
    pub fn file_type(&self) -> u16 {
        self.mode & mode::FMT
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.file_type() == mode::DIR
    }

    /// Regular file?
    pub fn is_regular(&self) -> bool {
        self.file_type() == mode::REG
    }

    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.file_type() == mode::LNK
    }

    /// The contract's entry kind.
    pub fn kind(&self) -> EntryKind {
        match self.file_type() {
            mode::DIR => EntryKind::Directory,
            mode::REG => EntryKind::File,
            mode::LNK => EntryKind::Symlink,
            _ => EntryKind::Other,
        }
    }

    /// `true` when `i_flags` has every bit of `f`.
    pub fn has_flag(&self, f: u32) -> bool {
        self.flags & f == f
    }

    /// Uses an extent tree.
    pub fn uses_extents(&self) -> bool {
        self.has_flag(flags::EXTENTS)
    }

    /// Stores its data inline.
    pub fn is_inline(&self) -> bool {
        self.has_flag(flags::INLINE_DATA)
    }

    /// The mode is set to a known file type (the slot is or was in use).
    pub fn is_used(&self) -> bool {
        matches!(
            self.file_type(),
            mode::FIFO | mode::CHR | mode::DIR | mode::BLK | mode::REG | mode::LNK | mode::SOCK
        )
    }

    /// The inode has been released (`i_dtime` set or no links left).
    pub fn is_deleted(&self) -> bool {
        self.dtime != 0 || self.links == 0
    }

    /// A symlink whose target is stored in `i_block`.
    pub fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && !self.uses_extents() && !self.is_inline() && self.size < 60
    }

    /// `true` if `i_block` holds something that could map data: a non-empty extent
    /// header, a non-zero block pointer, inline data or a fast symlink target.
    pub fn has_data_pointers(&self) -> bool {
        if self.is_inline() || self.is_fast_symlink() {
            return self.size > 0;
        }
        if self.uses_extents() {
            return le16(&self.i_block, 0) == crate::mapping::EXTENT_MAGIC
                && le16(&self.i_block, 2) > 0;
        }
        self.i_block.iter().any(|&b| b != 0)
    }

    /// Inline content: `i_block` followed by the `system.data` extended attribute,
    /// truncated to `size`.
    pub fn inline_data(&self) -> Vec<u8> {
        let mut out = self.i_block.to_vec();
        if let Some(extra) = self.inline_xattr() {
            out.extend_from_slice(&extra);
        }
        out.truncate(usize::try_from(self.size).unwrap_or(usize::MAX));
        out
    }

    /// The `system.data` in-inode extended attribute value (inline data continuation).
    pub fn inline_xattr(&self) -> Option<Vec<u8>> {
        find_xattr(&self.xattr_area, 7, b"data")
    }

    /// Fast symlink target bytes.
    pub fn fast_symlink_target(&self) -> Vec<u8> {
        slice(
            &self.i_block,
            0,
            usize::try_from(self.size).unwrap_or(0).min(60),
        )
        .to_vec()
    }
}

/// Finds an in-inode extended attribute (`index`, `name`) in `area` (starting with the
/// `0xEA020000` magic). Returns its value when stored inline.
pub fn find_xattr(area: &[u8], index: u8, name: &[u8]) -> Option<Vec<u8>> {
    if le32(area, 0) != 0xEA02_0000 {
        return None;
    }
    let entries = area.get(4..)?;
    let mut off = 0usize;
    for _ in 0..256 {
        if off + 16 > entries.len() || le32(entries, off) == 0 {
            break;
        }
        let name_len = usize::from(u8_at(entries, off));
        let name_index = u8_at(entries, off + 1);
        let value_offs = usize::from(le16(entries, off + 2));
        let value_inum = le32(entries, off + 4);
        let value_size = le32(entries, off + 8) as usize;
        let ename = slice(entries, off + 16, name_len);
        if name_index == index && ename == name && value_inum == 0 {
            let v = entries.get(value_offs..value_offs.checked_add(value_size)?)?;
            return Some(v.to_vec());
        }
        off += (16 + name_len).div_ceil(4) * 4;
    }
    None
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_large_inode_times() {
        let mut b = vec![0u8; 256];
        b[0..2].copy_from_slice(&(mode::REG | 0o644).to_le_bytes());
        b[4..8].copy_from_slice(&1234u32.to_le_bytes());
        b[0x6C..0x70].copy_from_slice(&1u32.to_le_bytes());
        b[0x10..0x14].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        b[0x80..0x82].copy_from_slice(&32u16.to_le_bytes());
        // mtime extra: 500 ms, epoch bits 1.
        b[0x88..0x8C].copy_from_slice(&((500_000_000u32 << 2) | 1).to_le_bytes());
        b[0x90..0x94].copy_from_slice(&1_600_000_000u32.to_le_bytes());
        let i = Inode::parse(12, &b);
        assert!(i.is_regular());
        assert_eq!(i.size, (1 << 32) | 1234);
        assert_eq!(i.mtime.secs, 1_700_000_000 + (1 << 32));
        assert_eq!(i.mtime.nanos, 500_000_000);
        assert_eq!(i.crtime.and_then(|t| t.ms()), Some(1_600_000_000_000));
        let small = Inode::parse(12, &b[..128]);
        assert_eq!(small.crtime, None);
        assert_eq!(small.mtime.nanos, 0);
    }

    #[test]
    fn inline_xattr_lookup() {
        let mut area = vec![0u8; 64];
        area[0..4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
        // entry at 4: name_len 4, index 7, value_offs 32, size 5
        area[4] = 4;
        area[5] = 7;
        area[6..8].copy_from_slice(&32u16.to_le_bytes());
        area[12..16].copy_from_slice(&5u32.to_le_bytes());
        area[20..24].copy_from_slice(b"data");
        area[36..41].copy_from_slice(b"hello");
        assert_eq!(find_xattr(&area, 7, b"data"), Some(b"hello".to_vec()));
        assert_eq!(find_xattr(&area, 7, b"other"), None);
        assert_eq!(find_xattr(&[0u8; 3], 7, b"data"), None);
    }
}
