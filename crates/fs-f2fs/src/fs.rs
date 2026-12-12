//! [`F2fsFs`]: an opened F2FS volume, and [`View`]: the filesystem as of one
//! checkpoint (NAT lookups through its version bitmap and NAT journal, SIT entries
//! through its SIT bitmap and SIT journal).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, BlockDevice};
use bib_io::bytes::u8_at;

use crate::cp::{
    read_checkpoints, test_bit_msb, Checkpoint, NatEntry, SitEntry, NAT_ENTRY_PER_BLOCK,
    NAT_ENTRY_SIZE, SIT_ENTRY_PER_BLOCK, SIT_ENTRY_SIZE,
};
use crate::node::{Footer, Inode, NodeSource};
use crate::sb::{
    feature, find_superblock, FoundSuperblock, Superblock, SuperblockSource, BLOCK_SIZE,
};

/// Most NAT blocks enumerated (≈ 30 million node ids).
pub const MAX_NAT_BLOCKS: u64 = 1 << 16;
/// Largest symlink target read.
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

/// An opened F2FS filesystem.
#[derive(Debug)]
pub struct F2fsFs {
    dev: Arc<dyn BlockDevice>,
    found: FoundSuperblock,
    cur: Checkpoint,
    older: Vec<Checkpoint>,
    cp_problems: Vec<String>,
}

impl F2fsFs {
    /// Opens `dev`: a superblock copy and at least one valid checkpoint pack.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let found = find_superblock(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no F2FS superblock".into()))?;
        let (mut cps, cp_problems) = read_checkpoints(dev.as_ref(), &found.sb);
        if cps.is_empty() {
            return Err(BibFsError::Corrupt(format!(
                "no valid checkpoint pack ({})",
                cp_problems.join("; ")
            )));
        }
        let cur = cps.remove(0);
        Ok(Self {
            dev,
            found,
            cur,
            older: cps,
            cp_problems,
        })
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// The superblock in use.
    pub fn sb(&self) -> &Superblock {
        &self.found.sb
    }

    /// Which superblock copy is in use.
    pub fn sb_source(&self) -> SuperblockSource {
        self.found.source
    }

    /// Why the primary superblock was not used.
    pub fn primary_problem(&self) -> Option<&str> {
        self.found.primary_problem.as_deref()
    }

    /// The superblock lookup result.
    pub fn found(&self) -> &FoundSuperblock {
        &self.found
    }

    /// The current (newest valid) checkpoint.
    pub fn current(&self) -> &Checkpoint {
        &self.cur
    }

    /// Older valid checkpoints, newest first.
    pub fn older(&self) -> &[Checkpoint] {
        &self.older
    }

    /// Why checkpoint packs were rejected.
    pub fn cp_problems(&self) -> &[String] {
        &self.cp_problems
    }

    /// Reads block `blk`.
    pub fn read_block(&self, blk: u64) -> Option<Vec<u8>> {
        read_vec(
            self.dev(),
            blk.checked_mul(BLOCK_SIZE)?,
            BLOCK_SIZE as usize,
            BLOCK_SIZE as usize,
        )
    }

    /// The filesystem as of `cp`.
    pub fn view<'a>(&'a self, cp: &'a Checkpoint) -> View<'a> {
        View {
            fs: self,
            cp,
            nat_cache: RefCell::new(HashMap::new()),
            sit_cache: RefCell::new(HashMap::new()),
        }
    }

    /// Main-area allocation from the current checkpoint's SIT (one bit per 4 KiB
    /// block; everything before the main area counts as in use). Bounded by the device
    /// size, whatever the superblock claims.
    pub fn build_bitmap(&self) -> Result<BlockBitmap, BibFsError> {
        let sb = self.sb();
        let dev_len = self.dev.len();
        let mut bm = BlockBitmap::new_bounded(0, BLOCK_SIZE as u32, sb.block_count, true, dev_len)?;
        let view = self.view(self.current());
        let bps = sb.blocks_per_seg();
        // Segments past the end of the device are outside the bitmap anyway.
        let on_device = (dev_len / BLOCK_SIZE).saturating_sub(u64::from(sb.main_blkaddr));
        let segs = sb
            .main_segments()
            .min(u32::try_from(on_device.div_ceil(bps)).unwrap_or(u32::MAX));
        for segno in 0..segs {
            let start = sb.segment_block(segno);
            match view.sit(segno) {
                Some(se) => {
                    for i in 0..bps {
                        bm.set_range(start + i, 1, se.is_valid(i));
                    }
                }
                None => bm.set_range(start, bps, true),
            }
        }
        Ok(bm)
    }
}

/// The filesystem as of one checkpoint. Caches NAT and SIT blocks; not shared across threads.
pub struct View<'a> {
    fs: &'a F2fsFs,
    /// The checkpoint.
    pub cp: &'a Checkpoint,
    nat_cache: RefCell<HashMap<u64, Option<Rc<Vec<u8>>>>>,
    sit_cache: RefCell<HashMap<u64, Option<Rc<Vec<u8>>>>>,
}

impl std::fmt::Debug for View<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "View(cp {})", self.cp.version)
    }
}

impl<'a> View<'a> {
    /// The filesystem.
    pub fn fs(&self) -> &'a F2fsFs {
        self.fs
    }

    fn nat_blocks_per_copy(&self) -> u64 {
        let sb = self.fs.sb();
        (u64::from(sb.segment_count_nat) / 2) * sb.blocks_per_seg()
    }

    fn nat_block(&self, block_off: u64) -> Option<Rc<Vec<u8>>> {
        if block_off >= self.nat_blocks_per_copy() {
            return None;
        }
        if let Some(c) = self.nat_cache.borrow().get(&block_off) {
            return c.clone();
        }
        let sb = self.fs.sb();
        let bps = sb.blocks_per_seg();
        let seg_off = block_off / bps;
        let mut addr = u64::from(sb.nat_blkaddr) + seg_off * bps * 2 + (block_off % bps);
        if test_bit_msb(&self.cp.nat_bitmap, block_off) {
            addr += bps;
        }
        let b = self.fs.read_block(addr).map(Rc::new);
        let mut cache = self.nat_cache.borrow_mut();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(block_off, b.clone());
        b
    }

    /// The NAT entry of `nid` (journal first).
    pub fn nat(&self, nid: u32) -> Option<NatEntry> {
        if let Some(e) = self.cp.nat_journal.get(&nid) {
            return Some(*e);
        }
        let per = u64::from(NAT_ENTRY_PER_BLOCK);
        let b = self.nat_block(u64::from(nid) / per)?;
        Some(NatEntry::parse(
            &b,
            (u64::from(nid) % per) as usize * NAT_ENTRY_SIZE,
        ))
    }

    /// Block address of node `nid` (`None` when free or outside the main area).
    pub fn node_addr(&self, nid: u32) -> Option<u32> {
        let e = self.nat(nid)?;
        self.fs
            .sb()
            .is_main_block(e.block_addr)
            .then_some(e.block_addr)
    }

    /// The node block of `nid`, checked against its footer.
    pub fn node_block(&self, nid: u32) -> Option<(u32, Vec<u8>)> {
        let addr = self.node_addr(nid)?;
        let b = self.fs.read_block(u64::from(addr))?;
        (Footer::parse(&b).nid == nid).then_some((addr, b))
    }

    /// Inode `ino` and its block address.
    pub fn inode(&self, ino: u32) -> Option<(u32, Inode)> {
        let (addr, b) = self.node_block(ino)?;
        let flex = self.fs.sb().has(feature::FLEXIBLE_INLINE_XATTR);
        Inode::parse(&b, flex).map(|i| (addr, i))
    }

    fn sit_block(&self, off: u64) -> Option<Rc<Vec<u8>>> {
        let sb = self.fs.sb();
        let sit_blocks = (u64::from(sb.segment_count_sit) / 2) * sb.blocks_per_seg();
        if off >= sit_blocks {
            return None;
        }
        if let Some(c) = self.sit_cache.borrow().get(&off) {
            return c.clone();
        }
        let mut addr = u64::from(sb.sit_blkaddr) + off;
        if test_bit_msb(&self.cp.sit_bitmap, off) {
            addr += sit_blocks;
        }
        let b = self.fs.read_block(addr).map(Rc::new);
        let mut cache = self.sit_cache.borrow_mut();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(off, b.clone());
        b
    }

    /// The SIT entry of main segment `segno` (journal first).
    pub fn sit(&self, segno: u32) -> Option<SitEntry> {
        if let Some(e) = self.cp.sit_journal.get(&segno) {
            return Some(e.clone());
        }
        let per = u64::from(SIT_ENTRY_PER_BLOCK);
        let b = self.sit_block(u64::from(segno) / per)?;
        Some(SitEntry::parse(
            &b,
            (u64::from(segno) % per) as usize * SIT_ENTRY_SIZE,
        ))
    }

    /// Every node id whose NAT entry points at an inode (`nid == ino`), with its
    /// block address. Bounded by [`MAX_NAT_BLOCKS`].
    pub fn nat_inodes(&self, cancelled: &dyn Fn() -> bool) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        let per = u64::from(NAT_ENTRY_PER_BLOCK);
        let blocks = self.nat_blocks_per_copy().min(MAX_NAT_BLOCKS);
        for bo in 0..blocks {
            if bo & 0xFF == 0 && cancelled() {
                break;
            }
            let Some(b) = self.nat_block(bo) else {
                continue;
            };
            if b.iter().all(|&x| x == 0) {
                continue;
            }
            for k in 0..per {
                let Ok(nid) = u32::try_from(bo * per + k) else {
                    break;
                };
                if self.cp.nat_journal.contains_key(&nid) {
                    continue;
                }
                let e = NatEntry::parse(&b, k as usize * NAT_ENTRY_SIZE);
                if e.ino == nid && nid != 0 && self.fs.sb().is_main_block(e.block_addr) {
                    out.push((nid, e.block_addr));
                }
            }
        }
        for (&nid, e) in &self.cp.nat_journal {
            if e.ino == nid && nid != 0 && self.fs.sb().is_main_block(e.block_addr) {
                out.push((nid, e.block_addr));
            }
        }
        out.sort_unstable();
        out
    }

    /// Segment type from the SSA footer of main segment `segno` (`Some(true)` for node
    /// segments).
    pub fn ssa_is_node(&self, segno: u32) -> Option<bool> {
        let sb = self.fs.sb();
        if segno >= sb.segment_count_main {
            return None;
        }
        let b = self
            .fs
            .read_block(u64::from(sb.ssa_blkaddr) + u64::from(segno))?;
        Some(u8_at(&b, 4091) & 1 == 1)
    }
}

impl NodeSource for View<'_> {
    fn node(&self, nid: u32, ino: u32) -> Option<Vec<u8>> {
        let (_, b) = self.node_block(nid)?;
        (Footer::parse(&b).ino == ino).then_some(b)
    }
}

/// Tries several views in order (e.g. the checkpoint an inode came from, then the
/// current one, then older ones).
#[derive(Debug)]
pub struct Chain<'v, 'a>(pub Vec<&'v View<'a>>);

impl NodeSource for Chain<'_, '_> {
    fn node(&self, nid: u32, ino: u32) -> Option<Vec<u8>> {
        self.0.iter().find_map(|v| v.node(nid, ino))
    }
}
