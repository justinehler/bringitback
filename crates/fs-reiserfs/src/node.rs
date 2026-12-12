//! S+tree nodes: `block_head`, internal nodes (keys + `disk_child`) and formatted
//! leaves (`item_head` table + item bodies), with v1 (3.5) and v2 (3.6) keys and the
//! four item types.

use bib_io::bytes::{le16, le32, le64, slice};

/// Size of `struct block_head`.
pub const BLKH_SIZE: usize = 24;
/// Size of `struct item_head`.
pub const IH_SIZE: usize = 24;
/// Size of a key.
pub const KEY_SIZE: usize = 16;
/// Size of `struct disk_child`.
pub const DC_SIZE: usize = 8;
/// Size of `struct reiserfs_de_head`.
pub const DEH_SIZE: usize = 16;
/// Stat data v1 size.
pub const SD_V1_SIZE: usize = 32;
/// Stat data v2 size.
pub const SD_V2_SIZE: usize = 44;
/// Deepest node level accepted.
pub const MAX_LEVEL: u16 = 8;

/// Item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ItemType {
    /// Stat data.
    StatData,
    /// Block pointers.
    Indirect,
    /// Tail / small-file bytes.
    Direct,
    /// Directory entries.
    Dirent,
    /// Anything else.
    Unknown,
}

/// A decoded key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    /// Parent directory's object id (at creation).
    pub dir_id: u32,
    /// Object id.
    pub objectid: u32,
    /// Offset (1-based byte offset for body items; hash for directory items).
    pub offset: u64,
    /// Item type.
    pub ty: ItemType,
}

/// Decodes a key; `v2` selects the 3.6 layout.
pub fn parse_key(b: &[u8], off: usize, v2: bool) -> Key {
    let dir_id = le32(b, off);
    let objectid = le32(b, off + 4);
    if v2 {
        let v = le64(b, off + 8);
        let ty = match v >> 60 {
            0 => ItemType::StatData,
            1 => ItemType::Indirect,
            2 => ItemType::Direct,
            3 => ItemType::Dirent,
            _ => ItemType::Unknown,
        };
        Key {
            dir_id,
            objectid,
            offset: v & ((1 << 60) - 1),
            ty,
        }
    } else {
        let ty = match le32(b, off + 12) {
            0 => ItemType::StatData,
            0xFFFF_FFFE => ItemType::Indirect,
            0xFFFF_FFFF => ItemType::Direct,
            500 => ItemType::Dirent,
            _ => ItemType::Unknown,
        };
        Key {
            dir_id,
            objectid,
            offset: u64::from(le32(b, off + 8)),
            ty,
        }
    }
}

/// Guesses the format of a key found in an internal node (no version field there).
pub fn key_is_v2(b: &[u8], off: usize) -> bool {
    matches!(le64(b, off + 8) >> 60, 1..=3)
}

/// `struct block_head`.
#[derive(Debug, Clone, Copy)]
pub struct BlockHead {
    /// Level (1 = leaf).
    pub level: u16,
    /// Items (leaf) or keys (internal).
    pub nr_item: u16,
    /// Free bytes.
    pub free_space: u16,
}

impl BlockHead {
    /// Decodes the head of a node.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            level: le16(b, 0),
            nr_item: le16(b, 2),
            free_space: le16(b, 4),
        }
    }
}

/// One item of a leaf.
#[derive(Debug, Clone)]
pub struct Item {
    /// Its key.
    pub key: Key,
    /// Entry count (directory items).
    pub count: u16,
    /// Body offset within the block.
    pub location: usize,
    /// Body length.
    pub len: usize,
    /// Key format (0 = 3.5, 1 = 3.6).
    pub version: u16,
}

/// Parses a leaf's item heads. With `strict`, every check that real leaves satisfy
/// must hold (used to recognise orphaned leaves in free space); otherwise items whose
/// bodies fall outside the block are dropped and the rest kept.
pub fn parse_leaf(b: &[u8], strict: bool) -> Option<Vec<Item>> {
    let h = BlockHead::parse(b);
    if h.level != 1 {
        return None;
    }
    let bs = b.len();
    let nr = usize::from(h.nr_item);
    let table_end = BLKH_SIZE.checked_add(nr.checked_mul(IH_SIZE)?)?;
    if table_end > bs || (strict && nr == 0) {
        return None;
    }
    let mut items = Vec::with_capacity(nr);
    let mut used = 0usize;
    let mut prev_loc = bs;
    for i in 0..nr {
        let o = BLKH_SIZE + i * IH_SIZE;
        let version = le16(b, o + 22);
        let count = le16(b, o + 16);
        let len = usize::from(le16(b, o + 18));
        let location = usize::from(le16(b, o + 20));
        let ok_bounds = location >= table_end && location.saturating_add(len) <= bs && len > 0;
        if strict && (version > 1 || !ok_bounds || location.saturating_add(len) > prev_loc) {
            return None;
        }
        if !ok_bounds || version > 1 {
            continue;
        }
        prev_loc = location;
        used += len;
        let key = parse_key(b, o, version == 1);
        if strict {
            if key.ty == ItemType::Unknown || key.objectid == 0 {
                return None;
            }
            let ok = match key.ty {
                ItemType::StatData => len == SD_V1_SIZE || len == SD_V2_SIZE,
                ItemType::Indirect => len % 4 == 0,
                ItemType::Dirent => count > 0 && usize::from(count) * DEH_SIZE <= len,
                _ => true,
            };
            if !ok {
                return None;
            }
        }
        items.push(Item {
            key,
            count,
            location,
            len,
            version,
        });
    }
    if strict && table_end + used + usize::from(h.free_space) != bs {
        return None;
    }
    Some(items)
}

/// Children of an internal node at `level` (> 1): `(child block, child size)`.
pub fn parse_internal(b: &[u8], strict: bool) -> Option<Vec<(u32, u16)>> {
    let h = BlockHead::parse(b);
    if h.level < 2 || h.level > MAX_LEVEL {
        return None;
    }
    let nr = usize::from(h.nr_item);
    let dc_off = BLKH_SIZE.checked_add(nr.checked_mul(KEY_SIZE)?)?;
    let end = dc_off.checked_add((nr + 1).checked_mul(DC_SIZE)?)?;
    if end > b.len() {
        return None;
    }
    if strict && end + usize::from(h.free_space) != b.len() {
        return None;
    }
    Some(
        (0..=nr)
            .map(|j| {
                let o = dc_off + j * DC_SIZE;
                (le32(b, o), le16(b, o + 4))
            })
            .collect(),
    )
}

/// Item body bytes.
pub fn body<'a>(b: &'a [u8], it: &Item) -> &'a [u8] {
    slice(b, it.location, it.len)
}

/// Decoded stat data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stat {
    /// Mode.
    pub mode: u16,
    /// Link count.
    pub nlink: u32,
    /// Size in bytes.
    pub size: u64,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Access time (s).
    pub atime: u32,
    /// Modification time (s).
    pub mtime: u32,
    /// Change time (s).
    pub ctime: u32,
    /// Blocks.
    pub blocks: u32,
    /// Inode generation (v2 only, `sd_generation`; shares its field with `sd_rdev` on
    /// device files; `0` when absent).
    pub generation: u32,
    /// `true` for the v2 layout.
    pub v2: bool,
}

impl Stat {
    /// Decodes a stat-data body (v1 = 32 bytes, v2 = 44 bytes).
    pub fn parse(b: &[u8]) -> Option<Self> {
        match b.len() {
            SD_V2_SIZE => Some(Self {
                mode: le16(b, 0),
                nlink: le32(b, 4),
                size: le64(b, 8),
                uid: le32(b, 16),
                gid: le32(b, 20),
                atime: le32(b, 24),
                mtime: le32(b, 28),
                ctime: le32(b, 32),
                blocks: le32(b, 36),
                generation: le32(b, 40),
                v2: true,
            }),
            SD_V1_SIZE => Some(Self {
                mode: le16(b, 0),
                nlink: u32::from(le16(b, 2)),
                uid: u32::from(le16(b, 4)),
                gid: u32::from(le16(b, 6)),
                size: u64::from(le32(b, 8)),
                atime: le32(b, 12),
                mtime: le32(b, 16),
                ctime: le32(b, 20),
                blocks: le32(b, 24),
                generation: 0,
                v2: false,
            }),
            _ => None,
        }
    }

    /// File type bits.
    pub fn fmt(&self) -> u16 {
        self.mode & 0o170_000
    }

    /// Directory.
    pub fn is_dir(&self) -> bool {
        self.fmt() == 0o040_000
    }

    /// Regular file.
    pub fn is_reg(&self) -> bool {
        self.fmt() == 0o100_000
    }

    /// Symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.fmt() == 0o120_000
    }

    /// Character or block device (`sd_generation` holds the device number instead).
    pub fn is_device(&self) -> bool {
        matches!(self.fmt(), 0o020_000 | 0o060_000)
    }

    /// The inode generation, when the stat data records one (3.6 layout, not a device
    /// file, non-zero). ReiserFS bumps it when an object id is reused.
    pub fn inode_generation(&self) -> Option<u32> {
        (self.v2 && !self.is_device() && self.generation != 0).then_some(self.generation)
    }

    /// The mode names a real file type.
    pub fn has_valid_type(&self) -> bool {
        matches!(
            self.fmt(),
            0o010_000 | 0o020_000 | 0o040_000 | 0o060_000 | 0o100_000 | 0o120_000 | 0o140_000
        )
    }
}

/// `DEH_Visible` bit of `deh_state`.
pub const DEH_VISIBLE: u16 = 1 << 2;

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirent {
    /// Hash / generation (`deh_offset`).
    pub hash: u32,
    /// Referenced object's `dir_id`.
    pub dir_id: u32,
    /// Referenced object id.
    pub objectid: u32,
    /// Raw name (trailing NULs removed).
    pub name: Vec<u8>,
    /// Visible (not being deleted).
    pub visible: bool,
}

impl Dirent {
    /// `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.name == b"." || self.name == b".."
    }
}

/// Decodes a directory item body with `count` entries.
pub fn parse_dirents(b: &[u8], count: u16) -> Vec<Dirent> {
    let n = usize::from(count).min(b.len() / DEH_SIZE);
    let mut out = Vec::with_capacity(n);
    let mut prev = b.len();
    for i in 0..n {
        let o = i * DEH_SIZE;
        let loc = usize::from(le16(b, o + 12));
        let state = le16(b, o + 14);
        if loc < n * DEH_SIZE || loc >= prev {
            continue;
        }
        let raw = slice(b, loc, prev - loc);
        prev = loc;
        let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
        let name = raw.get(..end).unwrap_or_default().to_vec();
        if name.is_empty() {
            continue;
        }
        out.push(Dirent {
            hash: le32(b, o),
            dir_id: le32(b, o + 4),
            objectid: le32(b, o + 8),
            name,
            visible: state & DEH_VISIBLE != 0,
        });
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_dirents() {
        let mut k = [0u8; 16];
        k[0..4].copy_from_slice(&2u32.to_le_bytes());
        k[4..8].copy_from_slice(&7u32.to_le_bytes());
        k[8..16].copy_from_slice(&((1u64 << 60) | 4097).to_le_bytes());
        let key = parse_key(&k, 0, true);
        assert_eq!(key.ty, ItemType::Indirect);
        assert_eq!(key.offset, 4097);
        assert!(key_is_v2(&k, 0));
        k[8..12].copy_from_slice(&1u32.to_le_bytes());
        k[12..16].copy_from_slice(&500u32.to_le_bytes());
        assert_eq!(parse_key(&k, 0, false).ty, ItemType::Dirent);

        // Two entries: names stored back to front.
        let mut d = vec![0u8; 32 + 8 + 8];
        for (i, (oid, loc)) in [(5u32, 40u16), (6, 32)].iter().enumerate() {
            let o = i * 16;
            d[o + 8..o + 12].copy_from_slice(&oid.to_le_bytes());
            d[o + 12..o + 14].copy_from_slice(&loc.to_le_bytes());
            d[o + 14..o + 16].copy_from_slice(&DEH_VISIBLE.to_le_bytes());
        }
        d[40..43].copy_from_slice(b"one");
        d[32..35].copy_from_slice(b"two");
        let e = parse_dirents(&d, 2);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].name, b"one");
        assert_eq!(e[1].name, b"two");
        assert!(e[0].visible);
    }
}
