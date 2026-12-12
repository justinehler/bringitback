//! Directories: shortform (in the inode), block (`XD2B`/`XDB3`) and leaf / node data
//! blocks (`XD2D`/`XDD3`), including names of deleted entries.
//!
//! When XFS removes a name from a data block it turns the entry into free space by
//! writing a `0xFFFF` free tag and the free length over the first four bytes of the
//! 8-byte inode number, and a tag at the end of the (possibly merged) free region. The
//! low 32 bits of the inode number, the name length and the name survive, as do
//! entries merged into an earlier free region. [`parse_data_block`] recovers them.

use bib_io::bytes::{be16, be32, be64, u8_at};

use crate::sb::{verify_cksum, Superblock};

/// `XD2B`: v4 single-block directory.
pub const XD2B: u32 = 0x5844_3242;
/// `XD2D`: v4 leaf/node directory data block.
pub const XD2D: u32 = 0x5844_3244;
/// `XDB3`: v5 single-block directory.
pub const XDB3: u32 = 0x5844_4233;
/// `XDD3`: v5 leaf/node directory data block.
pub const XDD3: u32 = 0x5844_4433;
/// Offset of the v5 data-block checksum.
pub const DIR3_CRC_OFF: usize = 4;
/// Start of the leaf address space (32 GiB) in directory files.
pub const LEAF_OFFSET: u64 = 32 << 30;
/// Free-entry tag.
pub const FREE_TAG: u16 = 0xFFFF;

/// Directory entry file types (`XFS_DIR3_FT_*`).
pub mod ft {
    /// Unknown.
    pub const UNKNOWN: u8 = 0;
    /// Regular file.
    pub const REG: u8 = 1;
    /// Directory.
    pub const DIR: u8 = 2;
    /// Symlink.
    pub const SYMLINK: u8 = 7;
    /// Largest valid value.
    pub const MAX: u8 = 7;
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEnt {
    /// Raw name.
    pub name: Vec<u8>,
    /// Inode number. For deleted entries whose high half was overwritten
    /// ([`DirEnt::ino_low_only`]), only the low 32 bits.
    pub ino: u64,
    /// File type byte, when the filesystem stores one.
    pub ftype: Option<u8>,
    /// Found in free space (deleted name).
    pub deleted: bool,
    /// The high 32 bits of the inode number were overwritten.
    pub ino_low_only: bool,
}

impl DirEnt {
    /// `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.name == b"." || self.name == b".."
    }
}

/// Parsed contents of a directory block or shortform directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirBlock {
    /// Live entries (excluding `.` / `..`).
    pub live: Vec<DirEnt>,
    /// Deleted names recovered from free space.
    pub deleted: Vec<DirEnt>,
    /// Inode number of `.` if present.
    pub dot: Option<u64>,
    /// Parent from `..` (or the shortform header).
    pub parent: Option<u64>,
    /// v5: owner inode recorded in the block header.
    pub owner: Option<u64>,
    /// v5: whether the checksum was valid.
    pub crc_ok: Option<bool>,
    /// The entry walk stopped early at damaged data.
    pub damaged: bool,
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.iter().any(|&b| b == 0 || b == b'/')
}

/// Size of a data entry with a name of `namelen` bytes.
pub fn data_entsize(namelen: usize, ftype: bool) -> usize {
    (8 + 1 + namelen + usize::from(ftype) + 2).div_ceil(8) * 8
}

/// Parses a shortform directory from an inode data fork. With `salvage`, entries past
/// the recorded count (left behind when names were removed) are recovered as deleted
/// until the bytes stop looking like entries.
pub fn parse_shortform(fork: &[u8], size: u64, sb: &Superblock, salvage: bool) -> DirBlock {
    let mut out = DirBlock::default();
    let count = usize::from(u8_at(fork, 0));
    let i8 = u8_at(fork, 1) != 0;
    let isz = if i8 { 8 } else { 4 };
    let rd = |off: usize| {
        if i8 {
            be64(fork, off)
        } else {
            u64::from(be32(fork, off))
        }
    };
    if fork.len() < 2 + isz {
        out.damaged = true;
        return out;
    }
    out.parent = Some(rd(2));
    let ftype = sb.has_ftype();
    let live_end = usize::try_from(size).unwrap_or(usize::MAX).min(fork.len());
    let mut pos = 2 + isz;
    let mut n = 0usize;
    loop {
        let deleted = n >= count;
        if deleted && !salvage {
            break;
        }
        let namelen = usize::from(u8_at(fork, pos));
        let name_off = pos + 3;
        let ft_off = name_off + namelen;
        let ino_off = ft_off + usize::from(ftype);
        let end = ino_off + isz;
        let limit = if deleted { fork.len() } else { live_end };
        if namelen == 0 || end > limit {
            if !deleted {
                out.damaged = true;
            }
            break;
        }
        let name = fork.get(name_off..ft_off).unwrap_or_default().to_vec();
        let ino = rd(ino_off);
        let ftv = ftype.then(|| u8_at(fork, ft_off));
        let plausible =
            valid_name(&name) && sb.inode_offset(ino).is_some() && ftv.is_none_or(|f| f <= ft::MAX);
        if !plausible {
            if !deleted {
                out.damaged = true;
            }
            break;
        }
        let e = DirEnt {
            name,
            ino,
            ftype: ftv,
            deleted,
            ino_low_only: false,
        };
        if deleted {
            out.deleted.push(e);
        } else {
            out.live.push(e);
        }
        pos = end;
        n += 1;
        if n > 1024 {
            break;
        }
    }
    out
}

/// Header length of a directory data block with magic `magic`, if it is one.
pub fn data_hdr_len(magic: u32) -> Option<usize> {
    match magic {
        XD2B | XD2D => Some(16),
        XDB3 | XDD3 => Some(64),
        _ => None,
    }
}

/// Parses one directory data block (`blk` is one directory block). `None` unless the
/// magic is a data-block magic.
pub fn parse_data_block(blk: &[u8], sb: &Superblock) -> Option<DirBlock> {
    let magic = be32(blk, 0);
    let hdr = data_hdr_len(magic)?;
    let v5 = magic == XDB3 || magic == XDD3;
    let ftype = sb.has_ftype();
    let len = blk.len();
    let mut out = DirBlock {
        owner: v5.then(|| be64(blk, 40)),
        crc_ok: v5.then(|| verify_cksum(blk, DIR3_CRC_OFF)),
        ..DirBlock::default()
    };
    let mut end = len;
    if magic == XD2B || magic == XDB3 {
        // Block directory: leaf entries and the tail sit at the end.
        let count = be32(blk, len.saturating_sub(8)) as usize;
        let leaf_start = len
            .saturating_sub(8)
            .saturating_sub(count.saturating_mul(8));
        end = if leaf_start >= hdr {
            leaf_start
        } else {
            out.damaged = true;
            len.saturating_sub(8)
        };
    }
    let mut pos = hdr;
    let mut guard = 0usize;
    while pos + 8 <= end && guard < 65536 {
        guard += 1;
        if be16(blk, pos) == FREE_TAG {
            let flen = usize::from(be16(blk, pos + 2));
            if flen < 8 || flen % 8 != 0 || pos + flen > end {
                out.damaged = true;
                // Still look for names in the rest of the block.
                salvage_free(blk, pos, end, sb, &mut out.deleted);
                break;
            }
            salvage_free(blk, pos, pos + flen, sb, &mut out.deleted);
            pos += flen;
            continue;
        }
        let ino = be64(blk, pos);
        let namelen = usize::from(u8_at(blk, pos + 8));
        let size = data_entsize(namelen, ftype);
        if namelen == 0 || pos + size > end {
            out.damaged = true;
            break;
        }
        let name = blk.get(pos + 9..pos + 9 + namelen).unwrap_or_default();
        let e = DirEnt {
            name: name.to_vec(),
            ino,
            ftype: ftype.then(|| u8_at(blk, pos + 9 + namelen)),
            deleted: false,
            ino_low_only: false,
        };
        if e.name == b"." {
            out.dot = Some(ino);
        } else if e.name == b".." {
            out.parent = Some(ino);
        } else if valid_name(&e.name) && sb.inode_offset(ino).is_some() {
            out.live.push(e);
        } else {
            out.damaged = true;
        }
        pos += size;
    }
    Some(out)
}

/// Recovers deleted entries from the free region `[start, end)` of a data block.
fn salvage_free(blk: &[u8], start: usize, end: usize, sb: &Superblock, out: &mut Vec<DirEnt>) {
    let ftype = sb.has_ftype();
    let mut pos = start;
    while pos + 16 <= end {
        let freed_hdr = be16(blk, pos) == FREE_TAG;
        let (ino, low_only) = if freed_hdr {
            (u64::from(be32(blk, pos + 4)), true)
        } else {
            (be64(blk, pos), false)
        };
        let namelen = usize::from(u8_at(blk, pos + 8));
        let size = data_entsize(namelen, ftype);
        let ok = namelen > 0 && pos + size <= end && {
            let name = blk.get(pos + 9..pos + 9 + namelen).unwrap_or_default();
            let ftv = u8_at(blk, pos + 9 + namelen);
            // The tag survives unless it is the last two bytes of the free region; in a
            // merged region it holds the region start instead of the entry offset.
            let tag = usize::from(be16(blk, pos + size - 2));
            let tag_ok = pos + size == end || tag == pos || tag == start;
            valid_name(name)
                && name != b"."
                && name != b".."
                && ino != 0
                && sb.inode_offset(ino).is_some()
                && (!ftype || (1..=ft::MAX).contains(&ftv))
                && tag_ok
        };
        if ok {
            out.push(DirEnt {
                name: blk
                    .get(pos + 9..pos + 9 + namelen)
                    .unwrap_or_default()
                    .to_vec(),
                ino,
                ftype: ftype.then(|| u8_at(blk, pos + 9 + namelen)),
                deleted: true,
                ino_low_only: low_only && sb.ino_bits() > 32,
            });
            pos += size;
        } else {
            pos += 8;
        }
    }
}

/// Whether `blk` starts with a directory data-block magic of this filesystem's
/// generation.
pub fn is_data_block(blk: &[u8], sb: &Superblock) -> bool {
    let m = be32(blk, 0);
    if sb.is_v5() {
        m == XDB3 || m == XDD3
    } else {
        m == XD2B || m == XD2D
    }
}
