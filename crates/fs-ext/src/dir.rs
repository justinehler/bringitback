//! Directory blocks: `ext2_dir_entry` / `ext4_dir_entry_2` chains, deleted entries
//! left in `rec_len` slack, HTree node detection and the `metadata_csum` tail.
//!
//! When ext2/3/4 unlinks a name that is not the first in its block, it adds the entry's
//! `rec_len` to the previous entry's and leaves the bytes in place. Walking the slack
//! after each entry's real size therefore recovers deleted names and inode numbers.

use bib_io::bytes::{le16, le32, slice, u8_at};

/// `file_type` value of the `metadata_csum` directory tail.
pub const CSUM_TAIL_FT: u8 = 0xDE;
/// Size of the `metadata_csum` directory tail.
pub const CSUM_TAIL_LEN: usize = 12;

/// Directory-entry `file_type` values.
pub mod ft {
    /// Unknown.
    pub const UNKNOWN: u8 = 0;
    /// Regular file.
    pub const REG: u8 = 1;
    /// Directory.
    pub const DIR: u8 = 2;
    /// Symbolic link.
    pub const SYMLINK: u8 = 7;
}

/// Parsing parameters taken from the superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirOptions {
    /// Entries carry `file_type` (`INCOMPAT_FILETYPE`); otherwise `name_len` is 16-bit.
    pub filetype: bool,
    /// Highest valid inode number.
    pub max_inode: u32,
    /// Lowest inode number accepted for a deleted (slack) entry.
    pub first_ino: u32,
    /// Filesystem block size (for the 64 KiB `rec_len` encoding).
    pub block_size: u32,
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Inode number (0 for an unused entry).
    pub inode: u32,
    /// Raw name bytes.
    pub name: Vec<u8>,
    /// `file_type` (0 when unknown).
    pub file_type: u8,
    /// Byte offset of the entry in the block.
    pub offset: usize,
}

impl DirEntry {
    /// `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.name == b"." || self.name == b".."
    }
}

/// The parse of one directory block (or inline directory region).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDir {
    /// Live entries (including `.` and `..`).
    pub live: Vec<DirEntry>,
    /// Deleted entries recovered from slack space.
    pub deleted: Vec<DirEntry>,
    /// The `rec_len` chain covered the block exactly.
    pub well_formed: bool,
}

/// Decodes an on-disk `rec_len` (64 KiB blocks store 65536 as 0 or 65535).
pub fn rec_len_from_disk(v: u16, block_size: u32) -> usize {
    if block_size < 65536 {
        usize::from(v)
    } else if v == 0 || v == u16::MAX {
        65536
    } else {
        usize::from(v & 0xFFFC) | (usize::from(v & 3) << 16)
    }
}

/// Minimal on-disk size of an entry with `name_len` name bytes.
pub fn entry_size(name_len: usize) -> usize {
    (8 + name_len).div_ceil(4) * 4
}

fn name_len_at(b: &[u8], off: usize, o: &DirOptions) -> usize {
    if o.filetype {
        usize::from(u8_at(b, off + 6))
    } else {
        usize::from(le16(b, off + 6))
    }
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.iter().any(|&c| c == 0 || c == b'/')
}

/// `true` if the block starts like an HTree interior node (a fake empty entry spanning
/// the whole block).
pub fn is_htree_node(block: &[u8], o: &DirOptions) -> bool {
    le32(block, 0) == 0
        && rec_len_from_disk(le16(block, 4), o.block_size) == block.len()
        && name_len_at(block, 0, o) == 0
}

/// `true` if the block is an HTree root: `.` and `..` followed by a `dx_root_info`
/// (zero reserved word, `info_length` 8, at most 3 indirect levels). Its `..` entry's
/// slack holds the index, not deleted names.
pub fn is_htree_root(block: &[u8], o: &DirOptions) -> bool {
    dot_entries(block, o).is_some()
        && rec_len_from_disk(le16(block, 16), o.block_size) == block.len().saturating_sub(12)
        && le32(block, 24) == 0
        && u8_at(block, 29) == 8
        && u8_at(block, 30) <= 3
}

/// `true` if the block starts with `.` and `..` entries (the first block of a
/// directory). Returns `(self inode, parent inode)`.
pub fn dot_entries(block: &[u8], o: &DirOptions) -> Option<(u32, u32)> {
    let me = le32(block, 0);
    let rl = rec_len_from_disk(le16(block, 4), o.block_size);
    if me == 0 || me > o.max_inode || rl != 12 || name_len_at(block, 0, o) != 1 {
        return None;
    }
    if u8_at(block, 8) != b'.' {
        return None;
    }
    let parent = le32(block, 12);
    if parent == 0
        || parent > o.max_inode
        || name_len_at(block, 12, o) != 2
        || slice(block, 20, 2) != b".."
    {
        return None;
    }
    let rl2 = rec_len_from_disk(le16(block, 16), o.block_size);
    if rl2 < 12 || 12 + rl2 > block.len() {
        return None;
    }
    Some((me, parent))
}

/// Parses a directory block. With `scan_slack`, deleted entries in the slack after each
/// entry are recovered. `end` excludes a checksum tail when present.
pub fn parse_block(block: &[u8], o: &DirOptions, scan_slack: bool) -> ParsedDir {
    let mut out = ParsedDir::default();
    let mut end = block.len();
    // metadata_csum tail: inode 0, rec_len 12, name_len 0, file_type 0xDE.
    if end >= CSUM_TAIL_LEN {
        let t = end - CSUM_TAIL_LEN;
        if le32(block, t) == 0
            && le16(block, t + 4) == CSUM_TAIL_LEN as u16
            && u8_at(block, t + 6) == 0
            && u8_at(block, t + 7) == CSUM_TAIL_FT
        {
            end = t;
        }
    }
    let mut off = 0usize;
    let mut guard = 0usize;
    while off + 8 <= end && guard < 65536 {
        guard += 1;
        let inode = le32(block, off);
        let rec_len = rec_len_from_disk(le16(block, off + 4), o.block_size);
        let name_len = name_len_at(block, off, o);
        if rec_len < 8
            || !rec_len.is_multiple_of(4)
            || off + rec_len > end
            || 8 + name_len > rec_len
        {
            // Corrupt chain: salvage what follows as slack.
            if scan_slack {
                scan_slack_region(block, off, end, end, o, &mut out.deleted);
            }
            return out;
        }
        let name = slice(block, off + 8, name_len);
        let file_type = if o.filetype {
            u8_at(block, off + 7)
        } else {
            ft::UNKNOWN
        };
        if inode != 0 && inode <= o.max_inode && valid_name(name) {
            out.live.push(DirEntry {
                inode,
                name: name.to_vec(),
                file_type,
                offset: off,
            });
        }
        if scan_slack {
            let used = if inode == 0 && name_len == 0 {
                8
            } else {
                entry_size(name_len)
            };
            if used < rec_len {
                scan_slack_region(block, off + used, off + rec_len, end, o, &mut out.deleted);
            }
        }
        off += rec_len;
    }
    out.well_formed = off == end;
    out
}

/// Recovers deleted entries in `block[start..stop)`. Candidate entries must have a
/// plausible inode, a valid name and a `rec_len` that ends inside the block.
fn scan_slack_region(
    block: &[u8],
    start: usize,
    stop: usize,
    end: usize,
    o: &DirOptions,
    out: &mut Vec<DirEntry>,
) {
    let mut p = start.div_ceil(4) * 4;
    while p + 8 < stop {
        if let Some((e, size)) = slack_candidate(block, p, stop, end, o) {
            out.push(e);
            p += size;
        } else {
            p += 4;
        }
    }
}

fn slack_candidate(
    block: &[u8],
    p: usize,
    stop: usize,
    end: usize,
    o: &DirOptions,
) -> Option<(DirEntry, usize)> {
    let inode = le32(block, p);
    if inode < o.first_ino.max(1) || inode > o.max_inode {
        return None;
    }
    let name_len = name_len_at(block, p, o);
    if name_len == 0 || p + 8 + name_len > stop {
        return None;
    }
    let rec_len = rec_len_from_disk(le16(block, p + 4), o.block_size);
    if rec_len < entry_size(name_len) || !rec_len.is_multiple_of(4) || p + rec_len > end {
        return None;
    }
    let file_type = if o.filetype {
        let t = u8_at(block, p + 7);
        if t == 0 || t > 7 {
            return None;
        }
        t
    } else {
        ft::UNKNOWN
    };
    let name = slice(block, p + 8, name_len);
    if !valid_name(name) || name == b"." || name == b".." {
        return None;
    }
    Some((
        DirEntry {
            inode,
            name: name.to_vec(),
            file_type,
            offset: p,
        },
        entry_size(name_len),
    ))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const O: DirOptions = DirOptions {
        filetype: true,
        max_inode: 1000,
        first_ino: 11,
        block_size: 1024,
    };

    fn put(b: &mut [u8], off: usize, ino: u32, rec_len: u16, name: &[u8], ft: u8) {
        b[off..off + 4].copy_from_slice(&ino.to_le_bytes());
        b[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
        b[off + 6] = name.len() as u8;
        b[off + 7] = ft;
        b[off + 8..off + 8 + name.len()].copy_from_slice(name);
    }

    #[test]
    fn live_and_slack_entries() {
        let mut b = vec![0u8; 1024];
        put(&mut b, 0, 20, 12, b".", 2);
        put(&mut b, 12, 2, 12, b"..", 2);
        // "keep.txt" whose rec_len swallowed the deleted "gone.txt" after it.
        put(&mut b, 24, 30, 1024 - 24 - 12, b"keep.txt", 1);
        put(&mut b, 40, 31, 1024 - 40 - 12, b"gone.txt", 1);
        // csum tail
        put(&mut b, 1012, 0, 12, b"", CSUM_TAIL_FT);
        let p = parse_block(&b, &O, true);
        assert!(p.well_formed);
        let names: Vec<&[u8]> = p.live.iter().map(|e| e.name.as_slice()).collect();
        assert_eq!(names, vec![&b"."[..], b"..", b"keep.txt"]);
        assert_eq!(p.deleted.len(), 1);
        assert_eq!(p.deleted[0].inode, 31);
        assert_eq!(p.deleted[0].name, b"gone.txt");
        assert_eq!(dot_entries(&b, &O), Some((20, 2)));
        assert!(!is_htree_node(&b, &O));
        assert!(parse_block(&b, &O, false).deleted.is_empty());
    }

    #[test]
    fn rejects_garbage_and_handles_corruption() {
        let mut b = vec![0xFFu8; 1024];
        let p = parse_block(&b, &O, true);
        assert!(!p.well_formed && p.live.is_empty() && p.deleted.is_empty());
        b.fill(0);
        put(&mut b, 0, 0, 1024, b"", 0);
        assert!(is_htree_node(&b, &O));
        // Corrupt rec_len in the middle of a chain.
        let mut c = vec![0u8; 1024];
        put(&mut c, 0, 20, 16, b"a", 1);
        put(&mut c, 16, 21, 3, b"b", 1);
        put(&mut c, 40, 22, 984, b"lost", 1);
        let p = parse_block(&c, &O, true);
        assert!(!p.well_formed);
        assert_eq!(p.live.len(), 1);
        assert_eq!(p.deleted.len(), 1);
        assert_eq!(p.deleted[0].name, b"lost");
        assert_eq!(rec_len_from_disk(0, 65536), 65536);
        assert_eq!(rec_len_from_disk(12, 4096), 12);
    }
}
