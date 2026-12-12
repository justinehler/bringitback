//! Allocation-group headers (`XAGF`, `XAGI`) and the short-form AG btrees: the
//! free-space btrees (`bnobt` `ABTB`/`AB3B`, `cntbt` `ABTC`/`AB3C`) and the inode
//! btrees (`inobt` `IABT`/`IAB3`, `finobt` `FIBT`/`FIB3`).

use std::collections::HashSet;

use bib_io::bytes::{be16, be32, be64};
use bib_io::BlockDevice;

use crate::sb::{verify_cksum, Superblock, XFS_AGF_MAGIC, XFS_AGI_MAGIC};

/// Deepest short-form btree followed.
pub const MAX_BTREE_LEVELS: u16 = 9;
/// Most btree blocks read for one tree.
pub const MAX_BTREE_NODES: usize = 1 << 20;

/// v4 / v5 magics of the AG btrees.
pub mod magic {
    /// Free space by block number, v4.
    pub const ABTB: u32 = 0x4142_5442;
    /// Free space by block number, v5.
    pub const AB3B: u32 = 0x4142_3342;
    /// Free space by size, v4.
    pub const ABTC: u32 = 0x4142_5443;
    /// Free space by size, v5.
    pub const AB3C: u32 = 0x4142_3343;
    /// Inode btree, v4.
    pub const IABT: u32 = 0x4941_4254;
    /// Inode btree, v5.
    pub const IAB3: u32 = 0x4941_4233;
    /// Free inode btree, v4.
    pub const FIBT: u32 = 0x4649_4254;
    /// Free inode btree, v5.
    pub const FIB3: u32 = 0x4649_4233;
}

/// The AG free-space header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agf {
    /// AG number recorded in the header.
    pub seqno: u32,
    /// AG length in blocks.
    pub length: u32,
    /// `bnobt` root block.
    pub bno_root: u32,
    /// `cntbt` root block.
    pub cnt_root: u32,
    /// `bnobt` levels.
    pub bno_level: u32,
    /// `cntbt` levels.
    pub cnt_level: u32,
    /// Free blocks.
    pub freeblks: u32,
    /// `Some(valid)` on v5.
    pub crc_ok: Option<bool>,
}

/// The AG inode header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agi {
    /// AG number recorded in the header.
    pub seqno: u32,
    /// AG length in blocks.
    pub length: u32,
    /// Allocated inodes.
    pub count: u32,
    /// `inobt` root block.
    pub root: u32,
    /// `inobt` levels.
    pub level: u32,
    /// Free inodes.
    pub freecount: u32,
    /// Heads of the unlinked-inode hash buckets (AG inode numbers).
    pub unlinked: Vec<u32>,
    /// `finobt` root (v5 with finobt).
    pub free_root: u32,
    /// `finobt` levels.
    pub free_level: u32,
    /// `Some(valid)` on v5.
    pub crc_ok: Option<bool>,
}

fn read_hdr(dev: &dyn BlockDevice, sb: &Superblock, agno: u32, sector: u64) -> Option<Vec<u8>> {
    let len = usize::from(sb.sectsize);
    let mut buf = vec![0u8; len];
    let off = sector
        .checked_mul(len as u64)
        .and_then(|s| sb.ag_offset(agno).checked_add(s))?;
    dev.read_exact_at(off, &mut buf).ok()?;
    Some(buf)
}

/// Reads the AGF of `agno` (sector 1 of the AG).
pub fn read_agf(dev: &dyn BlockDevice, sb: &Superblock, agno: u32) -> Option<Agf> {
    let b = read_hdr(dev, sb, agno, 1)?;
    if be32(&b, 0) != XFS_AGF_MAGIC {
        return None;
    }
    Some(Agf {
        seqno: be32(&b, 0x08),
        length: be32(&b, 0x0C),
        bno_root: be32(&b, 0x10),
        cnt_root: be32(&b, 0x14),
        bno_level: be32(&b, 0x1C),
        cnt_level: be32(&b, 0x20),
        freeblks: be32(&b, 0x34),
        crc_ok: sb.is_v5().then(|| verify_cksum(&b, 0xD8)),
    })
}

/// Reads the AGI of `agno` (sector 2 of the AG).
pub fn read_agi(dev: &dyn BlockDevice, sb: &Superblock, agno: u32) -> Option<Agi> {
    let b = read_hdr(dev, sb, agno, 2)?;
    if be32(&b, 0) != XFS_AGI_MAGIC {
        return None;
    }
    let v5 = sb.is_v5();
    Some(Agi {
        seqno: be32(&b, 0x08),
        length: be32(&b, 0x0C),
        count: be32(&b, 0x10),
        root: be32(&b, 0x14),
        level: be32(&b, 0x18),
        freecount: be32(&b, 0x1C),
        unlinked: (0..64).map(|i| be32(&b, 0x28 + 4 * i)).collect(),
        free_root: if v5 && sb.has_finobt() {
            be32(&b, 0x148)
        } else {
            0
        },
        free_level: if v5 && sb.has_finobt() {
            be32(&b, 0x14C)
        } else {
            0
        },
        crc_ok: v5.then(|| verify_cksum(&b, 0x138)),
    })
}

/// Header size of a short-form btree block.
pub fn sblock_hdr_len(sb: &Superblock) -> usize {
    if sb.is_v5() {
        56
    } else {
        16
    }
}

/// Walks a short-form btree of AG `agno` rooted at `root` with `levels` levels and
/// calls `visit` with every leaf record (`rec_len` bytes). Keys are `key_len` bytes and
/// pointers 4-byte AG block numbers. Damaged blocks are skipped; returns the number of
/// blocks skipped.
#[allow(clippy::too_many_arguments)]
pub fn walk_sbtree(
    dev: &dyn BlockDevice,
    sb: &Superblock,
    agno: u32,
    root: u32,
    levels: u32,
    magics: &[u32],
    rec_len: usize,
    key_len: usize,
    visit: &mut dyn FnMut(&[u8]),
) -> usize {
    let bs = sb.blocksize as usize;
    let hdr = sblock_hdr_len(sb);
    let mut damaged = 0usize;
    if levels == 0 || levels > u32::from(MAX_BTREE_LEVELS) {
        return 1;
    }
    let mut stack: Vec<(u32, u16)> = vec![(root, (levels - 1) as u16)];
    let mut seen: HashSet<u32> = HashSet::new();
    let mut buf = vec![0u8; bs];
    while let Some((agbno, want_level)) = stack.pop() {
        if seen.len() >= MAX_BTREE_NODES || !seen.insert(agbno) {
            damaged += 1;
            continue;
        }
        let Some(off) = sb.agb_offset(agno, agbno) else {
            damaged += 1;
            continue;
        };
        if dev.read_exact_at(off, &mut buf).is_err() || !magics.contains(&be32(&buf, 0)) {
            damaged += 1;
            continue;
        }
        let level = be16(&buf, 4);
        let numrecs = usize::from(be16(&buf, 6));
        if level != want_level {
            damaged += 1;
            continue;
        }
        if level == 0 {
            let max = (bs - hdr) / rec_len.max(1);
            for i in 0..numrecs.min(max) {
                if let Some(r) = buf.get(hdr + i * rec_len..hdr + (i + 1) * rec_len) {
                    visit(r);
                }
            }
        } else {
            let max = (bs - hdr) / (key_len + 4);
            let ptrs = hdr + max * key_len;
            // Push in reverse so records are visited in key order.
            for i in (0..numrecs.min(max)).rev() {
                let p = be32(&buf, ptrs + 4 * i);
                stack.push((p, level - 1));
            }
        }
    }
    damaged
}

/// Free extents (`(agbno, blockcount)`) of AG `agno` from its `bnobt`, falling back
/// to the `cntbt`. `None` when neither is readable.
pub fn free_extents(dev: &dyn BlockDevice, sb: &Superblock, agno: u32) -> Option<Vec<(u32, u32)>> {
    let agf = read_agf(dev, sb, agno)?;
    let len = sb.ag_length(agno);
    let trees = [
        (agf.bno_root, agf.bno_level, [magic::ABTB, magic::AB3B]),
        (agf.cnt_root, agf.cnt_level, [magic::ABTC, magic::AB3C]),
    ];
    for (root, levels, magics) in trees {
        let mut out = Vec::new();
        let damaged = walk_sbtree(dev, sb, agno, root, levels, &magics, 8, 8, &mut |r| {
            let start = be32(r, 0);
            let count = be32(r, 4);
            if count > 0 && u64::from(start) + u64::from(count) <= u64::from(len) {
                out.push((start, count));
            }
        });
        if damaged == 0 || !out.is_empty() {
            out.sort_unstable();
            return Some(out);
        }
    }
    None
}

/// One inode chunk record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InodeChunk {
    /// First AG inode number of the 64-inode chunk.
    pub startino: u32,
    /// Bit `i` set when inode `startino + i` is free.
    pub free: u64,
    /// Bit `i` set when inode `startino + i` is a hole of a sparse chunk.
    pub holes: u64,
}

impl InodeChunk {
    /// Whether inode `i` (0–63) of the chunk is allocated.
    pub fn is_allocated(&self, i: u32) -> bool {
        i < 64 && (self.free | self.holes) & (1 << i) == 0
    }

    /// Whether inode `i` is backed by disk space (not a sparse hole).
    pub fn is_present(&self, i: u32) -> bool {
        i < 64 && self.holes & (1 << i) == 0
    }
}

/// Inode chunk records of AG `agno` from the `inobt`, merged with the `finobt`
/// (which only matters when the `inobt` is damaged). Second value: blocks skipped.
pub fn inode_chunks(dev: &dyn BlockDevice, sb: &Superblock, agno: u32) -> (Vec<InodeChunk>, usize) {
    let Some(agi) = read_agi(dev, sb, agno) else {
        return (Vec::new(), 1);
    };
    let sparse = sb.has_sparse_inodes();
    let mut out: Vec<InodeChunk> = Vec::new();
    let mut parse = |r: &[u8]| {
        let startino = be32(r, 0);
        let free = be64(r, 8);
        let holes = if sparse {
            let mask = be16(r, 4);
            (0..16)
                .filter(|b| mask & (1 << b) != 0)
                .fold(0u64, |m, b| m | (0xF << (b * 4)))
        } else {
            0
        };
        out.push(InodeChunk {
            startino,
            free,
            holes,
        });
    };
    let mut damaged = walk_sbtree(
        dev,
        sb,
        agno,
        agi.root,
        agi.level,
        &[magic::IABT, magic::IAB3],
        16,
        4,
        &mut parse,
    );
    if agi.free_level > 0 {
        let d = walk_sbtree(
            dev,
            sb,
            agno,
            agi.free_root,
            agi.free_level,
            &[magic::FIBT, magic::FIB3],
            16,
            4,
            &mut parse,
        );
        if damaged > 0 {
            damaged += d;
        }
    }
    out.sort_by_key(|c| c.startino);
    out.dedup_by_key(|c| c.startino);
    (out, damaged)
}
