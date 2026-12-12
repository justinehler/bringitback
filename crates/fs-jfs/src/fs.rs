//! [`JfsFs`]: an opened JFS aggregate (fileset 16).
//!
//! * Aggregate inodes live in the aggregate inode table at `0x12000` (secondary copy at
//!   `s_ait2`). Aggregate inode 16 maps the fileset's inode allocation map (control
//!   page, then one 4 KiB inode allocation group (IAG) per 4096 inodes); each IAG lists
//!   up to 128 inode extents of 32 inodes. Aggregate inode 2 maps the block allocation
//!   map (`dmap` pages of 8192 blocks).
//! * Fileset inode `n` is inode `n % 32` of extent `(n % 4096) / 32` of IAG `n / 4096`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bib_fs::{read_from_extents, BibFsError, BlockBitmap, BlockDevice, ExtentRun};

use bib_fs::tree::push_run;
use bib_io::bytes::{le32, le64};

use crate::dir::{read_dtree, DirListing};
use crate::inode::{map_xtree, Dinode, PageSource, XtMap, BMAP_I, FILESYSTEM_I, XAD_NOTRECORDED};
use crate::sb::{
    find_superblock, Pxd, Superblock, AITBL_OFF, DISIZE, INOSPEREXT, INOSPERIAG, PSIZE,
};

/// Largest directory / symlink read.
pub const MAX_SYMLINK: u64 = 4096;
/// Most IAGs considered.
pub const MAX_IAGS: u32 = 1 << 20;
/// Blocks per `dmap`.
pub const BPERDMAP: u64 = 8192;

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

/// An inode allocation group page.
#[derive(Debug, Clone)]
pub struct Iag {
    /// `iagnum`.
    pub num: u32,
    /// Persistent inode allocation map (one word per extent, MSB first).
    pub pmap: Vec<u32>,
    /// Inode extents.
    pub inoext: Vec<Pxd>,
}

impl Iag {
    /// Parses a 4 KiB IAG page.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            num: le32(b, 8),
            pmap: (0..128).map(|k| le32(b, 2560 + 4 * k)).collect(),
            inoext: (0..128).map(|k| Pxd::parse(b, 3072 + 8 * k)).collect(),
        }
    }

    /// Whether inode slot `i` (0..4096) is allocated.
    pub fn allocated(&self, i: u32) -> bool {
        let w = self.pmap.get((i / 32) as usize).copied().unwrap_or(0);
        w & (0x8000_0000 >> (i % 32)) != 0
    }
}

/// An opened JFS filesystem.
#[derive(Debug)]
pub struct JfsFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    imap: Vec<ExtentRun>,
    imap_size: u64,
    bmap: Vec<ExtentRun>,
    bmap_size: u64,
    niags: u32,
    ait_secondary: bool,
    problems: Vec<String>,
    iags: Mutex<HashMap<u32, Option<Arc<Iag>>>>,
}

struct DevPages<'a> {
    dev: &'a dyn BlockDevice,
    bsize: u32,
}

impl PageSource for DevPages<'_> {
    fn page(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        read_vec(
            self.dev,
            addr.checked_mul(u64::from(self.bsize))?,
            len,
            PSIZE,
        )
    }
}

/// Byte runs of an xtree's leaves (`bsize` blocks), clipped to `size`.
pub fn xt_extents(map: &XtMap, bsize: u32, size: u64) -> Vec<ExtentRun> {
    let bs = u64::from(bsize);
    let mut v: Vec<(u64, Option<u64>, u64)> = map
        .xads
        .iter()
        .filter(|x| x.len > 0)
        .filter_map(|x| {
            let lo = x.off.checked_mul(bs)?;
            let len = u64::from(x.len).checked_mul(bs)?;
            let phys = if x.flag & XAD_NOTRECORDED != 0 {
                None
            } else {
                Some(x.addr.checked_mul(bs)?)
            };
            Some((lo, phys, len))
        })
        .collect();
    v.sort_by_key(|r| r.0);
    let mut out = Vec::new();
    for (lo, phys, len) in v {
        if lo >= size {
            continue;
        }
        push_run(&mut out, lo, phys, len.min(size - lo));
    }
    out
}

impl JfsFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let sb = find_superblock(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no JFS superblock".into()))?;
        let mut fs = Self {
            dev,
            sb,
            imap: Vec::new(),
            imap_size: 0,
            bmap: Vec::new(),
            bmap_size: 0,
            niags: 0,
            ait_secondary: false,
            problems: Vec::new(),
            iags: Mutex::new(HashMap::new()),
        };
        let fsi = match fs.aggregate_inode(FILESYSTEM_I, false) {
            Some(d) => Some(d),
            None => {
                fs.problems
                    .push("primary aggregate inode table unusable; using the secondary".into());
                fs.ait_secondary = true;
                fs.aggregate_inode(FILESYSTEM_I, true)
            }
        };
        let Some(fsi) = fsi else {
            return Err(BibFsError::Corrupt(
                "fileset inode map (aggregate inode 16) unreadable in both inode tables".into(),
            ));
        };
        let m = map_xtree(&fsi.root, &fs.pages());
        if m.damaged > 0 {
            fs.problems
                .push(format!("inode map tree: {} damaged page(s)", m.damaged));
        }
        fs.imap_size = fsi.size;
        fs.imap = xt_extents(&m, fs.sb.bsize, fsi.size);
        let ctl = fs.read_imap(0);
        let next = ctl.as_deref().map_or(0, |c| le32(c, 4));
        let by_size = u32::try_from((fsi.size / PSIZE as u64).saturating_sub(1)).unwrap_or(0);
        fs.niags = if next == 0 || next > by_size {
            by_size
        } else {
            next
        }
        .min(MAX_IAGS);
        if ctl.is_none() {
            fs.problems.push("inode map control page unreadable".into());
        }
        if let Some(b) = fs
            .aggregate_inode(BMAP_I, fs.ait_secondary)
            .or_else(|| fs.aggregate_inode(BMAP_I, !fs.ait_secondary))
        {
            let m = map_xtree(&b.root, &fs.pages());
            fs.bmap_size = b.size;
            fs.bmap = xt_extents(&m, fs.sb.bsize, b.size);
        } else {
            fs.problems
                .push("block allocation map (aggregate inode 2) unreadable".into());
        }
        Ok(fs)
    }

    fn pages(&self) -> DevPages<'_> {
        DevPages {
            dev: self.dev.as_ref(),
            bsize: self.sb.bsize,
        }
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// The superblock.
    pub fn sb(&self) -> &Superblock {
        &self.sb
    }

    /// Problems found while opening.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// Number of IAGs.
    pub fn niags(&self) -> u32 {
        self.niags
    }

    /// Byte offset of aggregate inode `n` in the primary or secondary table.
    fn aggregate_inode_offset(&self, n: u32, secondary: bool) -> Option<u64> {
        let base = if secondary {
            if self.sb.ait2.is_empty() {
                return None;
            }
            self.sb.block_offset(self.sb.ait2.addr)?
        } else {
            AITBL_OFF
        };
        base.checked_add(u64::from(n) * DISIZE)
    }

    /// Reads aggregate inode `n`, checking its number and fileset.
    pub fn aggregate_inode(&self, n: u32, secondary: bool) -> Option<Dinode> {
        let off = self.aggregate_inode_offset(n, secondary)?;
        let b = read_vec(self.dev(), off, DISIZE as usize, DISIZE as usize)?;
        let d = Dinode::parse(&b);
        // Aggregate inodes belong to fileset 1 (AGGREGATE_I).
        (d.number == n && d.fileset == 1 && d.size > 0).then_some(d)
    }

    /// Reads 4 KiB page `p` of the inode map file.
    pub fn read_imap(&self, p: u64) -> Option<Vec<u8>> {
        let off = p.checked_mul(PSIZE as u64)?;
        if off >= self.imap_size {
            return None;
        }
        let mut b = vec![0u8; PSIZE];
        let n = read_from_extents(self.dev(), &self.imap, self.imap_size, off, &mut b).ok()?;
        (n == PSIZE && self.covered(&self.imap, off)).then_some(b)
    }

    fn covered(&self, ext: &[ExtentRun], off: u64) -> bool {
        ext.iter()
            .any(|e| e.phys_offset.is_some() && e.logical_offset <= off && off < e.logical_end())
    }

    /// IAG `n` (cached).
    pub fn iag(&self, n: u32) -> Option<Arc<Iag>> {
        if n >= self.niags {
            return None;
        }
        if let Ok(c) = self.iags.lock() {
            if let Some(v) = c.get(&n) {
                return v.clone();
            }
        }
        let v = self
            .read_imap(u64::from(n) + 1)
            .map(|b| Iag::parse(&b))
            .filter(|i| i.num == n)
            .map(Arc::new);
        if let Ok(mut c) = self.iags.lock() {
            if c.len() < 1 << 16 {
                c.insert(n, v.clone());
            }
        }
        v
    }

    /// Byte offset of fileset inode `ino`.
    pub fn inode_offset(&self, ino: u32) -> Option<u64> {
        let ino = u64::from(ino);
        let iag = self.iag(u32::try_from(ino / INOSPERIAG).ok()?)?;
        let ext = iag.inoext.get(((ino % INOSPERIAG) / INOSPEREXT) as usize)?;
        if ext.is_empty() {
            return None;
        }
        self.sb
            .block_offset(ext.addr)?
            .checked_add((ino % INOSPEREXT) * DISIZE)
    }

    /// Whether `ino` is marked allocated.
    pub fn inode_allocated(&self, ino: u32) -> Option<bool> {
        let iag = self.iag(ino / INOSPERIAG as u32)?;
        Some(iag.allocated(ino % INOSPERIAG as u32))
    }

    /// Reads fileset inode `ino` (`None` when its extent is unknown or it is not a
    /// fileset inode with that number).
    pub fn read_inode(&self, ino: u32) -> Option<Dinode> {
        let off = self.inode_offset(ino)?;
        let b = read_vec(self.dev(), off, DISIZE as usize, DISIZE as usize)?;
        let d = Dinode::parse(&b);
        (d.number == ino && d.fileset == FILESYSTEM_I).then_some(d)
    }

    /// Data runs of `d`.
    pub fn extents(&self, d: &Dinode) -> (Vec<ExtentRun>, XtMap) {
        let m = map_xtree(&d.root, &self.pages());
        (xt_extents(&m, self.sb.bsize, d.size), m)
    }

    /// Lists directory `d`.
    pub fn list_dir(&self, d: &Dinode) -> DirListing {
        read_dtree(&d.root, self.sb.dir_index(), self.sb.bsize, &self.pages())
    }

    /// Reads up to `max` bytes of `d`.
    pub fn read_content(&self, d: &Dinode, max: u64) -> Vec<u8> {
        let (ext, _) = self.extents(d);
        let len = d.size.min(max);
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        let n = read_from_extents(self.dev(), &ext, d.size, 0, &mut buf).unwrap_or(0);
        buf.truncate(n);
        buf
    }

    /// The block allocation map from the `dmap` pages' persistent maps. Pages that
    /// are missing or inconsistent count as allocated; returns their count.
    pub fn build_bitmap(&self) -> Result<(BlockBitmap, usize), BibFsError> {
        let total = self.sb.total_blocks();
        let mut bm = BlockBitmap::new_bounded(0, self.sb.bsize, total, true, self.dev.len())?;
        if self.bmap.is_empty() {
            return Err(BibFsError::Corrupt(
                "block allocation map unreadable".into(),
            ));
        }
        let l2nbperpage = (PSIZE as u32 / self.sb.bsize).trailing_zeros();
        let ndmaps = total.div_ceil(BPERDMAP);
        let mut failed = 0usize;
        for k in 0..ndmaps {
            let b = k * BPERDMAP;
            let page = ((b >> 13) + (b >> 23) + (b >> 33) + 4) << l2nbperpage;
            let Some(off) = page.checked_mul(u64::from(self.sb.bsize)) else {
                failed += 1;
                continue;
            };
            let mut buf = vec![0u8; PSIZE];
            let ok = off < self.bmap_size
                && self.covered(&self.bmap, off)
                && read_from_extents(self.dev(), &self.bmap, self.bmap_size, off, &mut buf)
                    .is_ok_and(|n| n == PSIZE);
            if !ok || le64(&buf, 8) != b {
                failed += 1;
                continue;
            }
            let mut lsb = Vec::with_capacity(1024);
            for w in 0..256 {
                lsb.extend_from_slice(&le32(&buf, 3072 + 4 * w).reverse_bits().to_le_bytes());
            }
            bm.copy_lsb_bytes(b, BPERDMAP.min(total - b), &lsb);
        }
        Ok((bm, failed))
    }
}
