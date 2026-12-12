//! Extent maps: packed 128-bit `xfs_bmbt_rec` records, in-inode extent lists and
//! `BMAP` / `BMA3` btrees (root in the inode, long-form blocks on disk), plus the
//! heuristics that rebuild extent lists from freed inodes.

use std::collections::HashSet;

use bib_fs::ExtentRun;
use bib_io::bytes::{be16, be32, be64};
use bib_io::BlockDevice;

use crate::sb::{verify_cksum, Superblock};

/// `BMAP` (v4 long-form btree block).
pub const BMAP_MAGIC: u32 = 0x424D_4150;
/// `BMA3` (v5 long-form btree block).
pub const BMA3_MAGIC: u32 = 0x424D_4133;
/// Header of a v4 long-form btree block.
pub const LBLOCK_LEN_V4: usize = 24;
/// Header of a v5 long-form btree block.
pub const LBLOCK_LEN_V5: usize = 72;
/// Offset of the v5 long-form block checksum.
pub const LBLOCK_CRC_OFF: usize = 64;
/// Most extents collected for one fork.
pub const MAX_EXTENTS: usize = 1 << 21;
/// Most btree blocks read for one fork.
pub const MAX_BMBT_NODES: usize = 1 << 16;
/// Deepest bmap btree followed.
pub const MAX_BMBT_LEVELS: u16 = 9;

/// One decoded extent record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bmbt {
    /// First file block.
    pub startoff: u64,
    /// First filesystem block (`agno << agblklog | agbno`).
    pub startblock: u64,
    /// Length in blocks.
    pub blockcount: u64,
    /// Preallocated but unwritten (reads as zeros).
    pub unwritten: bool,
}

impl Bmbt {
    /// Decodes a 16-byte big-endian `xfs_bmbt_rec`.
    pub fn decode(r: &[u8]) -> Self {
        let l0 = be64(r, 0);
        let l1 = be64(r, 8);
        Bmbt {
            unwritten: l0 >> 63 != 0,
            startoff: (l0 & ((1 << 63) - 1)) >> 9,
            startblock: ((l0 & 0x1FF) << 43) | (l1 >> 21),
            blockcount: l1 & 0x1F_FFFF,
        }
    }

    /// Encodes into a 16-byte record (used by test image builders).
    pub fn encode(&self) -> [u8; 16] {
        let l0 = (u64::from(self.unwritten) << 63)
            | ((self.startoff & ((1 << 54) - 1)) << 9)
            | ((self.startblock >> 43) & 0x1FF);
        let l1 = ((self.startblock & ((1 << 43) - 1)) << 21) | (self.blockcount & 0x1F_FFFF);
        let mut out = [0u8; 16];
        for (o, b) in out
            .iter_mut()
            .zip(l0.to_be_bytes().into_iter().chain(l1.to_be_bytes()))
        {
            *o = b;
        }
        out
    }

    /// Whether the record points inside the filesystem.
    pub fn is_valid(&self, sb: &Superblock) -> bool {
        if self.blockcount == 0 {
            return false;
        }
        let (agno, agbno) = sb.split_fsb(self.startblock);
        agno < u64::from(sb.agcount)
            && agbno
                .checked_add(self.blockcount)
                .is_some_and(|e| e <= u64::from(sb.ag_length(agno as u32)))
            && self.startoff.checked_add(self.blockcount).is_some()
    }
}

/// Decodes up to `n` extent records from an in-inode fork.
pub fn inline_extents(fork: &[u8], n: u64) -> Vec<Bmbt> {
    let max = (fork.len() / 16) as u64;
    (0..n.min(max))
        .filter_map(|i| {
            let i = i as usize;
            fork.get(i * 16..i * 16 + 16).map(Bmbt::decode)
        })
        .collect()
}

/// Result of reading a bmap btree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BtreeMap {
    /// Extents found, in key order.
    pub extents: Vec<Bmbt>,
    /// Blocks skipped (unreadable, bad magic, wrong level or owner, cycles).
    pub damaged: usize,
    /// v5 blocks whose checksum failed (still used).
    pub bad_crc: usize,
    /// Physical offsets of the btree blocks read.
    pub blocks: Vec<u64>,
}

/// Parses the in-inode btree root (`xfs_bmdr_block`): `(level, child pointers)`.
pub fn bmdr_root(fork: &[u8]) -> Option<(u16, Vec<u64>)> {
    let level = be16(fork, 0);
    let numrecs = usize::from(be16(fork, 2));
    if fork.len() < 4 + 16 {
        return None;
    }
    let maxrecs = (fork.len() - 4) / 16;
    if level == 0 || level > MAX_BMBT_LEVELS || numrecs == 0 || numrecs > maxrecs {
        return None;
    }
    let ptrs = 4 + maxrecs * 8;
    Some((
        level,
        (0..numrecs).map(|i| be64(fork, ptrs + i * 8)).collect(),
    ))
}

/// Reads a bmap btree whose in-inode root is `fork`. With `owner` (v5), blocks owned
/// by another inode are rejected.
pub fn read_btree(
    dev: &dyn BlockDevice,
    sb: &Superblock,
    fork: &[u8],
    owner: Option<u64>,
) -> Option<BtreeMap> {
    let (root_level, ptrs) = bmdr_root(fork)?;
    let bs = sb.blocksize as usize;
    let v5 = sb.is_v5();
    let hdr = if v5 { LBLOCK_LEN_V5 } else { LBLOCK_LEN_V4 };
    let mut out = BtreeMap::default();
    let mut stack: Vec<(u64, u16)> = ptrs
        .into_iter()
        .rev()
        .map(|p| (p, root_level - 1))
        .collect();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut buf = vec![0u8; bs];
    while let Some((fsb, want)) = stack.pop() {
        if seen.len() >= MAX_BMBT_NODES || !seen.insert(fsb) {
            out.damaged += 1;
            continue;
        }
        let Some(off) = sb.fsb_offset(fsb) else {
            out.damaged += 1;
            continue;
        };
        if dev.read_exact_at(off, &mut buf).is_err() {
            out.damaged += 1;
            continue;
        }
        let magic = be32(&buf, 0);
        let ok_magic = if v5 {
            magic == BMA3_MAGIC
        } else {
            magic == BMAP_MAGIC
        };
        if !ok_magic || be16(&buf, 4) != want {
            out.damaged += 1;
            continue;
        }
        if v5 {
            if let Some(o) = owner {
                if be64(&buf, 56) != o {
                    out.damaged += 1;
                    continue;
                }
            }
            if !verify_cksum(&buf, LBLOCK_CRC_OFF) {
                out.bad_crc += 1;
            }
        }
        out.blocks.push(off);
        let numrecs = usize::from(be16(&buf, 6));
        if want == 0 {
            let max = (bs - hdr) / 16;
            for i in 0..numrecs.min(max) {
                if out.extents.len() >= MAX_EXTENTS {
                    break;
                }
                if let Some(r) = buf.get(hdr + i * 16..hdr + i * 16 + 16) {
                    out.extents.push(Bmbt::decode(r));
                }
            }
        } else {
            let max = (bs - hdr) / 16;
            let pbase = hdr + max * 8;
            for i in (0..numrecs.min(max)).rev() {
                stack.push((be64(&buf, pbase + i * 8), want - 1));
            }
        }
    }
    Some(out)
}

/// Keeps valid, non-overlapping extents sorted by file offset.
pub fn clean_extents(sb: &Superblock, mut ext: Vec<Bmbt>) -> (Vec<Bmbt>, usize) {
    let before = ext.len();
    ext.retain(|e| e.is_valid(sb));
    ext.sort_by_key(|e| e.startoff);
    let mut out: Vec<Bmbt> = Vec::with_capacity(ext.len());
    for e in ext {
        if let Some(last) = out.last() {
            if e.startoff < last.startoff + last.blockcount {
                continue;
            }
        }
        out.push(e);
    }
    let dropped = before - out.len();
    (out, dropped)
}

/// Recovers the extent list a freed inode left in its literal area: XFS zeroes the
/// extent count and mode but leaves the records. Records are taken in order while
/// they are valid, point inside the filesystem and have increasing file offsets.
pub fn recover_inline_extents(sb: &Superblock, literal: &[u8]) -> Vec<Bmbt> {
    let mut out: Vec<Bmbt> = Vec::new();
    for rec in literal.as_chunks::<16>().0 {
        if rec.iter().all(|&b| b == 0) {
            break;
        }
        let e = Bmbt::decode(rec);
        if !e.is_valid(sb) {
            break;
        }
        if let Some(last) = out.last() {
            if e.startoff < last.startoff + last.blockcount {
                break;
            }
        }
        out.push(e);
    }
    out
}

/// Converts extents to [`ExtentRun`]s (byte offsets). Unwritten extents become sparse
/// runs. With `size`, runs starting at or past it are dropped and the last one is
/// clamped to it.
pub fn to_runs(sb: &Superblock, ext: &[Bmbt], size: Option<u64>) -> Vec<ExtentRun> {
    let bs = u64::from(sb.blocksize);
    let mut out = Vec::with_capacity(ext.len());
    for e in ext {
        let Some(logical) = e.startoff.checked_mul(bs) else {
            continue;
        };
        let mut len = e.blockcount * bs;
        if let Some(sz) = size {
            if logical >= sz {
                break;
            }
            len = len.min(sz - logical);
        }
        let phys = if e.unwritten {
            None
        } else {
            match sb.fsb_offset(e.startblock) {
                Some(p) => Some(p),
                None => continue,
            }
        };
        out.push(ExtentRun {
            logical_offset: logical,
            phys_offset: phys,
            len,
        });
    }
    out
}

/// The byte length covered by `ext` (end of the last extent).
pub fn mapped_end(sb: &Superblock, ext: &[Bmbt]) -> u64 {
    ext.iter()
        .map(|e| (e.startoff + e.blockcount).saturating_mul(u64::from(sb.blocksize)))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let e = Bmbt {
            startoff: 0x3_1234_5678,
            startblock: (1 << 45) | 0x0123_4567_89AB,
            blockcount: 0x1F_FFFF,
            unwritten: true,
        };
        assert_eq!(Bmbt::decode(&e.encode()), e);
        let e2 = Bmbt {
            startoff: 122,
            startblock: 13,
            blockcount: 1,
            unwritten: false,
        };
        assert_eq!(Bmbt::decode(&e2.encode()), e2);
    }
}
