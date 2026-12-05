//! The ReiserFS superblock (`struct reiserfs_super_block`).
//!
//! Volumes made by reiserfsprogs keep it at 64 KiB; very old 3.5 volumes at 8 KiB. The
//! magic (`ReIsErFs` for the 3.5 format, `ReIsEr2Fs` / `ReIsEr3Fs` for 3.6) sits at
//! byte 52 of the superblock.

use crate::bytes::{format_uuid, le16, le32, slice};

/// Standard superblock offset.
pub const SB_OFFSET: u64 = 65_536;
/// Superblock offset of old 3.5 volumes.
pub const SB_OFFSET_OLD: u64 = 8192;

/// Magic strings.
pub const MAGIC_35: &[u8] = b"ReIsErFs";
/// 3.6 format.
pub const MAGIC_36: &[u8] = b"ReIsEr2Fs";
/// 3.6 format with a relocated / non-standard journal.
pub const MAGIC_JR: &[u8] = b"ReIsEr3Fs";

/// A parsed, validated superblock.
#[derive(Debug, Clone)]
pub struct Superblock {
    /// Blocks in the volume.
    pub block_count: u32,
    /// Free blocks.
    pub free_blocks: u32,
    /// Root of the S+tree.
    pub root_block: u32,
    /// First journal block.
    pub journal_start: u32,
    /// Journal device (0 = this one).
    pub journal_dev: u32,
    /// Journal size in blocks (without the header block).
    pub journal_size: u32,
    /// Block size.
    pub blocksize: u32,
    /// Unmount state (1 = clean, 2 = errors).
    pub umount_state: u16,
    /// The magic as found.
    pub magic: String,
    /// Hash function code (1 tea, 2 rupasov / yura, 3 r5).
    pub hash: u32,
    /// Tree height.
    pub tree_height: u16,
    /// Bitmap blocks.
    pub bmap_nr: u32,
    /// Format version field (0 = 3.5, 2 = 3.6).
    pub version: u16,
    /// UUID (3.6 only).
    pub uuid: Option<[u8; 16]>,
    /// Label (3.6 only).
    pub label: String,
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
    /// Parses and validates a superblock image read at `offset`.
    pub fn parse(b: &[u8], offset: u64) -> Option<Self> {
        if b.len() < 204 {
            return None;
        }
        let m = slice(b, 52, 10);
        let magic: &[u8] = if m.starts_with(MAGIC_36) {
            MAGIC_36
        } else if m.starts_with(MAGIC_JR) {
            MAGIC_JR
        } else if m.starts_with(MAGIC_35) {
            MAGIC_35
        } else {
            return None;
        };
        let block_count = le32(b, 0);
        let free_blocks = le32(b, 4);
        let root_block = le32(b, 8);
        let blocksize = u32::from(le16(b, 44));
        let tree_height = le16(b, 68);
        if !blocksize.is_power_of_two()
            || !(512..=32_768).contains(&blocksize)
            || block_count == 0
            || free_blocks > block_count
            || root_block == 0
            || root_block >= block_count
            || !(1..=8).contains(&tree_height)
            || u64::from(blocksize) * u64::from(block_count) <= offset
        {
            return None;
        }
        let version = le16(b, 72);
        let new = magic != MAGIC_35 || version >= 2;
        let uuid_raw = slice(b, 84, 16);
        let uuid = (new && uuid_raw.iter().any(|&x| x != 0)).then(|| {
            let mut u = [0u8; 16];
            u.copy_from_slice(uuid_raw.get(..16).unwrap_or(&[0u8; 16]));
            u
        });
        let per = u64::from(blocksize) * 8;
        let needed = u64::from(block_count).div_ceil(per);
        let bmap_nr = match u32::from(le16(b, 70)) {
            0 => u32::try_from(needed).unwrap_or(u32::MAX),
            n => n,
        };
        Some(Self {
            block_count,
            free_blocks,
            root_block,
            journal_start: le32(b, 12),
            journal_dev: le32(b, 16),
            journal_size: le32(b, 20),
            blocksize,
            umount_state: le16(b, 50),
            magic: String::from_utf8_lossy(magic).into_owned(),
            hash: le32(b, 64),
            tree_height,
            bmap_nr,
            version,
            uuid,
            label: if new {
                text(slice(b, 100, 16))
            } else {
                String::new()
            },
            offset,
        })
    }

    /// `true` for the 3.6 format.
    pub fn is_36(&self) -> bool {
        self.magic != "ReIsErFs" || self.version >= 2
    }

    /// Format name.
    pub fn format_name(&self) -> &'static str {
        if self.is_36() {
            "3.6"
        } else {
            "3.5"
        }
    }

    /// Hash function name.
    pub fn hash_name(&self) -> &'static str {
        match self.hash {
            1 => "tea",
            2 => "rupasov",
            3 => "r5",
            _ => "unknown",
        }
    }

    /// Byte size of the volume.
    pub fn total_bytes(&self) -> u64 {
        u64::from(self.block_count) * u64::from(self.blocksize)
    }

    /// Byte offset of block `b`.
    pub fn block_offset(&self, b: u64) -> Option<u64> {
        b.checked_mul(u64::from(self.blocksize))
    }

    /// Block holding bitmap block `i`.
    pub fn bitmap_block(&self, i: u32) -> u64 {
        if i == 0 {
            self.offset / u64::from(self.blocksize) + 1
        } else {
            u64::from(i) * u64::from(self.blocksize) * 8
        }
    }

    /// Journal blocks (`[start, end)`) on this device, if any.
    pub fn journal_range(&self) -> Option<(u64, u64)> {
        if self.journal_dev != 0 || self.journal_start == 0 || self.journal_size == 0 {
            return None;
        }
        let start = u64::from(self.journal_start);
        let end = start
            .saturating_add(u64::from(self.journal_size))
            .saturating_add(1)
            .min(u64::from(self.block_count));
        (start < end).then_some((start, end))
    }

    /// Display UUID.
    pub fn uuid_string(&self) -> Option<String> {
        self.uuid.map(|u| format_uuid(&u))
    }
}

/// Finds the superblock at 64 KiB, then at 8 KiB.
pub fn find_superblock(dev: &dyn bib_fs::BlockDevice) -> Option<Superblock> {
    for off in [SB_OFFSET, SB_OFFSET_OLD] {
        let Some(b) = crate::bytes::read_vec(dev, off, 512, 512) else {
            continue;
        };
        if let Some(sb) = Superblock::parse(&b, off) {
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
    fn parse_and_reject() {
        let mut b = vec![0u8; 512];
        b[0..4].copy_from_slice(&1000u32.to_le_bytes());
        b[8..12].copy_from_slice(&50u32.to_le_bytes());
        b[44..46].copy_from_slice(&4096u16.to_le_bytes());
        b[52..61].copy_from_slice(MAGIC_36);
        b[64..68].copy_from_slice(&3u32.to_le_bytes());
        b[68..70].copy_from_slice(&2u16.to_le_bytes());
        b[72..74].copy_from_slice(&2u16.to_le_bytes());
        let sb = Superblock::parse(&b, SB_OFFSET).unwrap();
        assert!(sb.is_36());
        assert_eq!(sb.hash_name(), "r5");
        assert_eq!(sb.bitmap_block(0), 17);
        assert_eq!(sb.bitmap_block(1), 32_768);
        assert_eq!(sb.bmap_nr, 1);
        b[8..12].copy_from_slice(&2000u32.to_le_bytes());
        assert!(Superblock::parse(&b, SB_OFFSET).is_none());
    }
}
