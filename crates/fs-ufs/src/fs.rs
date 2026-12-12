//! [`UfsFs`]: an opened UFS volume.

use std::sync::Arc;

use bib_fs::tree::push_run;
use bib_fs::{read_from_extents, BibFsError, BlockBitmap, BlockDevice, ExtentRun};

use crate::cg::CylGroup;
use crate::inode::{map_blocks, BlockMap, Dinode, PtrSource};
use crate::sb::{find_superblock, Flavor, Superblock};

/// The root directory's inode number.
pub const ROOT_INO: u64 = 2;
/// Largest directory read.
pub const MAX_DIR_BYTES: u64 = 64 << 20;
/// Largest slow-symlink target read.
pub const MAX_SYMLINK: u64 = 4096;

/// Reads exactly `len` bytes at `off` of `dev`, or `None` (short device, I/O error or
/// a length above `max`).
pub(crate) fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize, max: usize) -> Option<Vec<u8>> {
    if len > max || off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// An opened UFS filesystem.
#[derive(Debug)]
pub struct UfsFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
}

impl UfsFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let sb = find_superblock(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no UFS superblock".into()))?;
        Ok(Self { dev, sb })
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// The superblock.
    pub fn sb(&self) -> &Superblock {
        &self.sb
    }

    /// Reads `len` bytes at fragment `frag`.
    pub fn read_frags(&self, frag: u64, len: usize) -> Option<Vec<u8>> {
        read_vec(
            self.dev(),
            frag.checked_mul(u64::from(self.sb.fsize))?,
            len,
            1 << 20,
        )
    }

    /// Reads cylinder group `c`.
    pub fn read_cg(&self, c: u32) -> Result<CylGroup, String> {
        let len = (self.sb.cgsize.max(self.sb.fsize) as usize).min(1 << 20);
        let b = self
            .read_frags(self.sb.cgtod(c), len)
            .ok_or_else(|| format!("cylinder group {c} unreadable"))?;
        CylGroup::parse(&b, self.sb.endian, &self.sb, c)
    }

    /// Reads inode `ino`.
    pub fn read_inode(&self, ino: u64) -> Option<Dinode> {
        let off = self.sb.inode_offset(ino)?;
        let b = read_vec(
            self.dev(),
            off,
            self.sb.inode_size() as usize,
            self.sb.inode_size() as usize,
        )?;
        Some(Dinode::parse(&b, &self.sb, ino))
    }

    /// Whether inode `ino` is marked in use in its cylinder group.
    pub fn inode_used(&self, ino: u64, cg: &CylGroup) -> bool {
        cg.inode_used((ino % u64::from(self.sb.ipg)) as u32)
    }

    /// Maps the blocks of `d`.
    pub fn map(&self, d: &Dinode) -> BlockMap {
        map_blocks(self, &self.sb, d)
    }

    /// Extents of `d` from its block map (the final block clipped to whole fragments).
    pub fn extents(&self, d: &Dinode, map: &BlockMap) -> Vec<ExtentRun> {
        let bsize = u64::from(self.sb.bsize);
        let fsize = u64::from(self.sb.fsize);
        let end = d.size.div_ceil(fsize).saturating_mul(fsize);
        let mut out = Vec::new();
        for &(lbn, frag, n) in &map.runs {
            let start = lbn.saturating_mul(bsize);
            let len = n.saturating_mul(bsize).min(end.saturating_sub(start));
            push_run(&mut out, start, Some(frag.saturating_mul(fsize)), len);
        }
        out
    }

    /// Reads up to `max` bytes of `d`'s content.
    pub fn read_content(&self, d: &Dinode, max: u64) -> Vec<u8> {
        let map = self.map(d);
        let ext = self.extents(d, &map);
        let len = d.size.min(max);
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        let n = read_from_extents(self.dev(), &ext, d.size, 0, &mut buf).unwrap_or(0);
        buf.truncate(n);
        buf
    }

    /// Allocation map from every cylinder group's free-fragment map (one bit per
    /// fragment; groups whose header is unreadable count as in use). Returns the
    /// groups that failed.
    pub fn build_bitmap(&self) -> Result<(BlockBitmap, Vec<u32>), BibFsError> {
        let sb = &self.sb;
        let mut bm = BlockBitmap::new_bounded(0, sb.fsize, sb.size, true, self.dev.len())?;
        let mut failed = Vec::new();
        for c in 0..sb.ncg {
            match self.read_cg(c) {
                Ok(cg) => {
                    let inv: Vec<u8> = cg.free.iter().map(|b| !b).collect();
                    bm.copy_lsb_bytes(sb.cgbase(c), u64::from(cg.ndblk), &inv);
                }
                Err(_) => failed.push(c),
            }
        }
        Ok((bm, failed))
    }

    /// `"UFS1"` / `"UFS2"`.
    pub fn flavor(&self) -> Flavor {
        self.sb.flavor
    }
}

impl PtrSource for UfsFs {
    fn pointers(&self, addr: u64) -> Option<Vec<u64>> {
        let b = self.read_frags(addr, self.sb.bsize as usize)?;
        let e = self.sb.endian;
        Some(match self.sb.flavor {
            Flavor::Ufs1 => (0..b.len() / 4)
                .map(|k| u64::from(e.u32(&b, 4 * k)))
                .collect(),
            Flavor::Ufs2 => (0..b.len() / 8).map(|k| e.u64(&b, 8 * k)).collect(),
        })
    }
}
