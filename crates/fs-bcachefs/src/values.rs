//! Key values: inodes (v1 / v2 / v3 with varint fields), directory entries, extent
//! entries (pointers and checksum / compression descriptors), subvolumes and
//! snapshots.

use crate::bkey::ty;
use bib_io::bytes::{le16, le32, le64, u8_at};

/// The root directory's inode number.
pub const ROOT_INO: u64 = 4096;
/// The root subvolume.
pub const ROOT_SUBVOL: u32 = 1;
/// `DT_SUBVOL`: a dirent naming a subvolume.
pub const DT_SUBVOL: u8 = 16;
/// `BCH_INODE_unlinked`.
pub const INODE_UNLINKED: u64 = 1 << 7;

/// Decodes a new-style varint; returns `(value, bytes)`.
pub fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = (first.trailing_ones() + 1) as usize;
    if n < 9 {
        let raw = b.get(..n)?;
        let mut v = [0u8; 8];
        v.get_mut(..n)?.copy_from_slice(raw);
        Some((u64::from_le_bytes(v) >> n, n))
    } else {
        let raw = b.get(1..9)?;
        Some((u64::from_le_bytes(raw.try_into().ok()?), 9))
    }
}

/// Decodes an old-style (pre-`INODE_NEW_VARINT`) field; returns `(hi, lo, bytes)`.
pub fn old_field(b: &[u8]) -> Option<(u64, u64, usize)> {
    const BYTES: [usize; 8] = [1, 2, 3, 4, 6, 8, 10, 13];
    let first = *b.first()?;
    if first == 0 {
        return None;
    }
    let shift = 8 - (7 - first.leading_zeros()) as usize; // 1..=8
    let n = *BYTES.get(shift - 1)?;
    let raw = b.get(..n)?;
    let mut be = [0u8; 16];
    be.get_mut(16 - n..)?.copy_from_slice(raw);
    let lead = be.get_mut(16 - n)?;
    *lead ^= ((1u16 << 8) >> shift) as u8;
    let hi = u64::from_be_bytes(be.get(..8)?.try_into().ok()?);
    let lo = u64::from_be_bytes(be.get(8..)?.try_into().ok()?);
    Some((hi, lo, n))
}

/// An unpacked inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inode {
    /// Inode number.
    pub inum: u64,
    /// Key type it came from.
    pub key_type: u8,
    /// Mode.
    pub mode: u16,
    /// Flags (`BCH_INODE_*`).
    pub flags: u64,
    /// Size.
    pub size: u64,
    /// Sectors used.
    pub sectors: u64,
    /// Journal sequence of the last update (v2 / v3).
    pub journal_seq: u64,
    /// Access time (time units).
    pub atime: u64,
    /// Change time.
    pub ctime: u64,
    /// Modification time.
    pub mtime: u64,
    /// Creation time.
    pub otime: u64,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Stored link count (biased: +1 files, +2 directories).
    pub nlink: u32,
    /// Generation.
    pub generation: u32,
    /// Parent directory (backpointer).
    pub dir: u64,
    /// Dirent offset in the parent (backpointer).
    pub dir_offset: u64,
    /// Subvolume (directories that are subvolume roots).
    pub subvol: u32,
}

impl Inode {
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
    /// The mode names a real file type.
    pub fn has_valid_type(&self) -> bool {
        matches!(
            self.fmt(),
            0o010_000 | 0o020_000 | 0o040_000 | 0o060_000 | 0o100_000 | 0o120_000 | 0o140_000
        )
    }
    /// Link count as applications see it.
    pub fn links(&self) -> u32 {
        if self.flags & INODE_UNLINKED != 0 {
            0
        } else {
            self.nlink.saturating_add(if self.is_dir() { 2 } else { 1 })
        }
    }
}

/// Field indices (v1 / v2 order) of the fields kept.
mod f2 {
    pub const ATIME: usize = 0;
    pub const CTIME: usize = 1;
    pub const MTIME: usize = 2;
    pub const OTIME: usize = 3;
    pub const SIZE: usize = 4;
    pub const SECTORS: usize = 5;
    pub const UID: usize = 6;
    pub const GID: usize = 7;
    pub const NLINK: usize = 8;
    pub const GENERATION: usize = 9;
    pub const DIR: usize = 21;
    pub const DIR_OFFSET: usize = 22;
    pub const SUBVOL: usize = 23;
}

/// Bit widths of the v2 field list (96-bit fields take two varints).
const V2_BITS: [u8; 25] = [
    96, 96, 96, 96, 64, 64, 32, 32, 32, 32, 32, 8, 8, 32, 8, 8, 16, 16, 16, 16, 16, 64, 64, 32, 32,
];
/// Bit widths of the v3 field list.
const V3_BITS: [u8; 25] = [
    96, 96, 96, 96, 32, 32, 32, 32, 32, 8, 8, 32, 8, 8, 16, 16, 16, 16, 16, 64, 64, 32, 32, 8, 32,
];

fn bits(v: u64, lo: u32, hi: u32) -> u64 {
    (v >> lo) & ((1u64 << (hi - lo)) - 1)
}

/// Decodes `nr` new-varint fields of the given widths.
fn decode_new(b: &[u8], widths: &[u8], nr: usize) -> Option<Vec<u64>> {
    let mut out = Vec::with_capacity(widths.len());
    let mut o = 0usize;
    for (i, &w) in widths.iter().enumerate() {
        if i >= nr {
            out.push(0);
            continue;
        }
        let (v, n) = varint(b.get(o..)?)?;
        o += n;
        if w > 64 {
            let (hi, n2) = varint(b.get(o..)?)?;
            o += n2;
            if hi != 0 {
                return None;
            }
        }
        out.push(v);
    }
    Some(out)
}

fn decode_old(b: &[u8], widths: &[u8], nr: usize) -> Option<Vec<u64>> {
    let mut out = Vec::with_capacity(widths.len());
    let mut o = 0usize;
    for (i, _) in widths.iter().enumerate() {
        if i >= nr {
            out.push(0);
            continue;
        }
        let (hi, lo, n) = old_field(b.get(o..)?)?;
        o += n;
        if hi != 0 {
            return None;
        }
        out.push(lo);
    }
    Some(out)
}

/// Unpacks an inode value of key type `t` for inode `inum`.
pub fn parse_inode(t: u8, inum: u64, v: &[u8]) -> Option<Inode> {
    let mut ino = Inode {
        inum,
        key_type: t,
        ..Inode::default()
    };
    let fields = match t {
        ty::INODE => {
            let fl = le32(v, 8);
            ino.flags = u64::from(fl);
            ino.mode = le16(v, 12);
            let nr = bits(u64::from(fl), 24, 31) as usize;
            let body = v.get(14..)?;
            if fl & (1 << 31) != 0 {
                decode_new(body, &V2_BITS, nr)?
            } else {
                decode_old(body, &V2_BITS, nr)?
            }
        }
        ty::INODE_V2 => {
            ino.journal_seq = le64(v, 0);
            ino.flags = le64(v, 16);
            ino.mode = le16(v, 24);
            let nr = bits(ino.flags, 24, 31) as usize;
            decode_new(v.get(26..)?, &V2_BITS, nr)?
        }
        ty::INODE_V3 => {
            ino.journal_seq = le64(v, 0);
            ino.flags = le64(v, 16);
            ino.sectors = le64(v, 24);
            ino.size = le64(v, 32);
            ino.mode = bits(ino.flags, 36, 52) as u16;
            let nr = bits(ino.flags, 24, 31) as usize;
            let start = bits(ino.flags, 31, 36) as usize * 8;
            let f = decode_new(v.get(start..)?, &V3_BITS, nr)?;
            let g = |i: usize| f.get(i).copied().unwrap_or(0);
            ino.atime = g(0);
            ino.ctime = g(1);
            ino.mtime = g(2);
            ino.otime = g(3);
            ino.uid = g(4) as u32;
            ino.gid = g(5) as u32;
            ino.nlink = g(6) as u32;
            ino.generation = g(7) as u32;
            ino.dir = g(19);
            ino.dir_offset = g(20);
            ino.subvol = g(21) as u32;
            ino.flags &= 0x00FF_FFFF;
            return Some(ino);
        }
        _ => return None,
    };
    let g = |i: usize| fields.get(i).copied().unwrap_or(0);
    ino.atime = g(f2::ATIME);
    ino.ctime = g(f2::CTIME);
    ino.mtime = g(f2::MTIME);
    ino.otime = g(f2::OTIME);
    ino.size = g(f2::SIZE);
    ino.sectors = g(f2::SECTORS);
    ino.uid = g(f2::UID) as u32;
    ino.gid = g(f2::GID) as u32;
    ino.nlink = g(f2::NLINK) as u32;
    ino.generation = g(f2::GENERATION) as u32;
    ino.dir = g(f2::DIR);
    ino.dir_offset = g(f2::DIR_OFFSET);
    ino.subvol = g(f2::SUBVOL) as u32;
    ino.flags &= 0x00FF_FFFF;
    Some(ino)
}

/// A directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirent {
    /// Target inode (or child subvolume when `d_type == DT_SUBVOL`).
    pub target: u64,
    /// `d_type`.
    pub d_type: u8,
    /// Name bytes.
    pub name: Vec<u8>,
}

/// Decodes a dirent value.
pub fn parse_dirent(v: &[u8]) -> Option<Dirent> {
    let tb = u8_at(v, 8);
    let d_type = tb & 0x1F;
    let name = if tb & 0x80 != 0 {
        // Casefolded layout: pad, name length, folded-name length, names.
        let n = usize::from(le16(v, 10));
        v.get(13..13usize.checked_add(n)?)?.to_vec()
    } else {
        let raw = v.get(9..)?;
        let end = raw.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
        raw.get(..end)?.to_vec()
    };
    if name.is_empty() || name.len() > 512 {
        return None;
    }
    let target = if d_type == DT_SUBVOL {
        u64::from(le32(v, 0))
    } else {
        le64(v, 0)
    };
    Some(Dirent {
        target,
        d_type,
        name,
    })
}

/// One extent entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// A data pointer.
    Ptr {
        /// Device index.
        dev: u8,
        /// Sector on the device.
        offset: u64,
        /// A cached copy.
        cached: bool,
        /// Allocated but not yet written (reads as zeros).
        unwritten: bool,
    },
    /// Checksum / compression of the following pointers.
    Crc {
        /// Compressed size (sectors).
        csize: u32,
        /// Uncompressed size (sectors).
        usize: u32,
        /// Offset of the live data in the uncompressed extent (sectors).
        offset: u32,
        /// Checksum type.
        csum_type: u8,
        /// Compression type.
        compression: u8,
        /// Encryption nonce offset (sectors; `crc64` / `crc128` only).
        nonce: u32,
        /// Stored checksum (`lo`, `hi`).
        csum: (u64, u64),
    },
    /// Stripe pointer, rebalance options and other entries without data.
    Other,
}

/// Compression types.
pub mod compression {
    /// None.
    pub const NONE: u8 = 0;
    /// Old LZ4.
    pub const LZ4_OLD: u8 = 1;
    /// gzip (raw deflate).
    pub const GZIP: u8 = 2;
    /// LZ4.
    pub const LZ4: u8 = 3;
    /// zstd.
    pub const ZSTD: u8 = 4;
    /// Stored uncompressed after a failed compression attempt.
    pub const INCOMPRESSIBLE: u8 = 5;

    /// Display name.
    pub fn name(c: u8) -> &'static str {
        match c {
            NONE => "none",
            LZ4_OLD => "lz4_old",
            GZIP => "gzip",
            LZ4 => "lz4",
            ZSTD => "zstd",
            INCOMPRESSIBLE => "incompressible",
            _ => "unknown",
        }
    }
}

/// Decodes the extent entries of `v` (an extent or btree pointer value body).
pub fn extent_entries(v: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o + 8 <= v.len() && out.len() < 64 {
        let w = le64(v, o);
        if w == 0 {
            break;
        }
        let t = w.trailing_zeros();
        let (e, n) = match t {
            0 => (
                Entry::Ptr {
                    cached: w & 2 != 0,
                    unwritten: w & 8 != 0,
                    offset: bits(w, 4, 48),
                    dev: bits(w, 48, 56) as u8,
                },
                8,
            ),
            1 => (
                Entry::Crc {
                    csize: bits(w, 2, 9) as u32 + 1,
                    usize: bits(w, 9, 16) as u32 + 1,
                    offset: bits(w, 16, 23) as u32,
                    csum_type: bits(w, 24, 28) as u8,
                    compression: bits(w, 28, 32) as u8,
                    nonce: 0,
                    csum: (bits(w, 32, 64), 0),
                },
                8,
            ),
            2 => (
                Entry::Crc {
                    csize: bits(w, 3, 12) as u32 + 1,
                    usize: bits(w, 12, 21) as u32 + 1,
                    offset: bits(w, 21, 30) as u32,
                    csum_type: bits(w, 40, 44) as u8,
                    compression: bits(w, 44, 48) as u8,
                    nonce: bits(w, 30, 40) as u32,
                    csum: (le64(v, o + 8), bits(w, 48, 64)),
                },
                16,
            ),
            3 => (
                Entry::Crc {
                    csize: bits(w, 4, 17) as u32 + 1,
                    usize: bits(w, 17, 30) as u32 + 1,
                    offset: bits(w, 30, 43) as u32,
                    csum_type: bits(w, 56, 60) as u8,
                    compression: bits(w, 60, 64) as u8,
                    nonce: bits(w, 43, 56) as u32,
                    csum: (le64(v, o + 8), le64(v, o + 16)),
                },
                24,
            ),
            4..=6 => (Entry::Other, 8),
            _ => break,
        };
        if o + n > v.len() {
            break;
        }
        out.push(e);
        o += n;
    }
    out
}

/// Pointers of a btree node pointer value (`btree_ptr` or `btree_ptr_v2`).
pub fn btree_ptrs(t: u8, v: &[u8]) -> Vec<(u8, u64)> {
    let body = match t {
        ty::BTREE_PTR_V2 => v.get(40..).unwrap_or_default(),
        ty::BTREE_PTR => v,
        _ => &[],
    };
    extent_entries(body)
        .into_iter()
        .filter_map(|e| match e {
            Entry::Ptr { dev, offset, .. } => Some((dev, offset)),
            _ => None,
        })
        .collect()
}

/// `(snapshot, root inode)` of a subvolume value.
pub fn parse_subvolume(v: &[u8]) -> (u32, u64) {
    (le32(v, 4), le64(v, 8))
}

/// Parent of a snapshot value.
pub fn snapshot_parent(v: &[u8]) -> u32 {
    le32(v, 4)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn enc(v: u64) -> Vec<u8> {
        let bits = 64 - (v | 1).leading_zeros();
        let n = bits.div_ceil(7) as usize;
        if n < 9 {
            let x = (v << n) | ((1u64 << (n - 1)) - 1);
            x.to_le_bytes()[..n].to_vec()
        } else {
            let mut o = vec![0xFF];
            o.extend_from_slice(&v.to_le_bytes());
            o
        }
    }

    #[test]
    fn varints() {
        for v in [0u64, 1, 127, 128, 300, 1 << 40, u64::MAX] {
            let e = enc(v);
            assert_eq!(varint(&e), Some((v, e.len())), "{v}");
        }
        // Old format: one byte 0x80 | value for values < 128.
        assert_eq!(old_field(&[0x85]), Some((0, 5, 1)));
        assert_eq!(old_field(&[0x41, 0x02]), Some((0, 0x102, 2)));
    }

    #[test]
    fn entries_and_dirents() {
        let ptr: u64 = 1 | (1234 << 4);
        let crc32: u64 =
            2 | ((3u64 - 1) << 2) | ((8u64 - 1) << 9) | (2 << 16) | (5 << 24) | (3 << 28);
        let mut v = crc32.to_le_bytes().to_vec();
        v.extend_from_slice(&ptr.to_le_bytes());
        let e = extent_entries(&v);
        assert_eq!(
            e[0],
            Entry::Crc {
                csize: 3,
                usize: 8,
                offset: 2,
                csum_type: 5,
                compression: 3,
                nonce: 0,
                csum: (0, 0),
            }
        );
        // crc64 / crc128 carry a nonce and a wider checksum.
        let crc64: u64 =
            4 | ((16u64 - 1) << 3) | ((16u64 - 1) << 12) | (7 << 30) | (3 << 40) | (0xBEEF << 48);
        let mut v2 = crc64.to_le_bytes().to_vec();
        v2.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let crc128: u64 = 8 | ((32u64 - 1) << 4) | ((32u64 - 1) << 17) | (99 << 43) | (4 << 56);
        v2.extend_from_slice(&crc128.to_le_bytes());
        v2.extend_from_slice(&1u64.to_le_bytes());
        v2.extend_from_slice(&2u64.to_le_bytes());
        let e2 = extent_entries(&v2);
        assert!(matches!(
            e2[0],
            Entry::Crc {
                csize: 16,
                nonce: 7,
                csum_type: 3,
                csum: (0x1122_3344_5566_7788, 0xBEEF),
                ..
            }
        ));
        assert!(matches!(
            e2[1],
            Entry::Crc {
                usize: 32,
                nonce: 99,
                csum_type: 4,
                csum: (1, 2),
                ..
            }
        ));
        assert!(matches!(
            e[1],
            Entry::Ptr {
                offset: 1234,
                dev: 0,
                ..
            }
        ));
        let mut d = 4200u64.to_le_bytes().to_vec();
        d.push(8);
        d.extend_from_slice(b"name.txt\0\0\0\0\0\0\0");
        let de = parse_dirent(&d).unwrap();
        assert_eq!(de.target, 4200);
        assert_eq!(de.name, b"name.txt");
    }
}
