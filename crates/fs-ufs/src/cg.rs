//! Cylinder-group headers (`struct cg`): the inode-used map (bit set = inode in use)
//! and the free-fragment map (`cg_blksfree`, bit set = fragment **free**), both
//! LSB-first.

use bib_io::bytes::slice;

use crate::endian::Endian;
use crate::sb::{Flavor, Superblock};

/// Cylinder-group magic.
pub const CG_MAGIC: u32 = 0x0009_0255;

/// A parsed cylinder group.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct CylGroup {
    pub cgx: u32,
    pub ndblk: u32,
    pub ndir: u32,
    pub nbfree: u32,
    pub nifree: u32,
    pub nffree: u32,
    /// Inodes initialised so far (UFS2 lazily initialises inode blocks).
    pub initediblk: u32,
    pub time: i64,
    /// Inode-used bitmap (`ipg` bits).
    pub iused: Vec<u8>,
    /// Free-fragment bitmap (`ndblk` bits).
    pub free: Vec<u8>,
}

impl CylGroup {
    /// Parses the cylinder group `c` header in `b`.
    pub fn parse(b: &[u8], e: Endian, sb: &Superblock, c: u32) -> Result<Self, String> {
        if e.u32(b, 4) != CG_MAGIC {
            return Err(format!("cylinder group {c}: bad magic"));
        }
        let cgx = e.u32(b, 12);
        if cgx != c {
            return Err(format!("cylinder group {c}: index {cgx}"));
        }
        let ndblk = e.u32(b, 20).min(sb.fpg);
        let iusedoff = e.u32(b, 92) as usize;
        let freeoff = e.u32(b, 96) as usize;
        let ibytes = (sb.ipg as usize).div_ceil(8);
        let fbytes = (ndblk as usize).div_ceil(8);
        let iused = slice(b, iusedoff, ibytes).to_vec();
        let free = slice(b, freeoff, fbytes).to_vec();
        if iused.len() < ibytes || free.len() < fbytes {
            return Err(format!("cylinder group {c}: maps outside the header"));
        }
        let ufs2 = sb.flavor == Flavor::Ufs2;
        Ok(Self {
            cgx,
            ndblk,
            ndir: e.u32(b, 24),
            nbfree: e.u32(b, 28),
            nifree: e.u32(b, 32),
            nffree: e.u32(b, 36),
            initediblk: if ufs2 { e.u32(b, 120) } else { sb.ipg },
            time: if ufs2 {
                e.i64(b, 136)
            } else {
                i64::from(e.i32(b, 8))
            },
            iused,
            free,
        })
    }

    /// Whether inode `i` (index within the group) is in use.
    pub fn inode_used(&self, i: u32) -> bool {
        self.iused
            .get((i / 8) as usize)
            .is_some_and(|b| b & (1 << (i % 8)) != 0)
    }

    /// Whether fragment `f` (index within the group) is free.
    pub fn frag_free(&self, f: u32) -> bool {
        self.free
            .get((f / 8) as usize)
            .is_some_and(|b| b & (1 << (f % 8)) != 0)
    }
}
