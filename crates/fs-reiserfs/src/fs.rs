//! [`ReiserFs`]: an opened ReiserFS volume, the S+tree walk and the allocation bitmap.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, BlockDevice, ExtentRun};

use crate::bytes::read_vec;
use crate::node::{
    body, parse_dirents, parse_internal, parse_leaf, BlockHead, Dirent, Item, ItemType, Stat,
    MAX_LEVEL,
};
use crate::sb::{find_superblock, Superblock};
use crate::tree::push_run;

/// Most items collected from one tree walk.
pub const MAX_ITEMS: usize = 1 << 24;

/// Everything the tree holds about one object (`(dir_id, objectid)`).
#[derive(Debug, Clone, Default)]
pub struct Object {
    /// Stat data.
    pub stat: Option<Stat>,
    /// Directory entries (all directory items).
    pub dirents: Vec<Dirent>,
    /// Content runs from direct and indirect items (byte-granular for tails).
    pub runs: Vec<ExtentRun>,
    /// Body items seen (by key offset), to merge versions without duplicates.
    pub body_offsets: HashSet<u64>,
    /// Blocks holding its items.
    pub blocks: Vec<u64>,
}

impl Object {
    /// Logical end of the content runs.
    pub fn body_end(&self) -> u64 {
        self.runs
            .iter()
            .map(ExtentRun::logical_end)
            .max()
            .unwrap_or(0)
    }

    /// Sorted, merged runs.
    pub fn extents(&self) -> Vec<ExtentRun> {
        let mut r = self.runs.clone();
        r.sort_by_key(|e| e.logical_offset);
        let mut out = Vec::with_capacity(r.len());
        for e in r {
            push_run(&mut out, e.logical_offset, e.phys_offset, e.len);
        }
        out
    }
}

/// Objects keyed by `(dir_id, objectid)`.
pub type Objects = HashMap<(u32, u32), Object>;

/// Adds the items of a leaf read from block `blk` to `objs`. Returns the objects
/// touched.
pub fn ingest_leaf(
    b: &[u8],
    blk: u64,
    items: &[Item],
    bs: u32,
    objs: &mut Objects,
    budget: &mut usize,
) -> Vec<(u32, u32)> {
    let mut touched = Vec::new();
    for it in items {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let k = it.key;
        if k.objectid == 0 {
            continue;
        }
        let o = objs.entry((k.dir_id, k.objectid)).or_default();
        if o.blocks.last() != Some(&blk) && o.blocks.len() < 4096 {
            o.blocks.push(blk);
        }
        let data = body(b, it);
        match k.ty {
            ItemType::StatData => {
                if o.stat.is_none() {
                    o.stat = Stat::parse(data);
                }
            }
            ItemType::Dirent => {
                if o.dirents.len() < 1 << 20 {
                    for d in parse_dirents(data, it.count) {
                        if !o
                            .dirents
                            .iter()
                            .any(|x| x.name == d.name && x.objectid == d.objectid)
                        {
                            o.dirents.push(d);
                        }
                    }
                }
            }
            ItemType::Direct => {
                if k.offset >= 1 && o.body_offsets.insert(k.offset) {
                    let phys = blk
                        .checked_mul(u64::from(bs))
                        .and_then(|p| p.checked_add(it.location as u64));
                    if let Some(p) = phys {
                        o.runs.push(ExtentRun {
                            logical_offset: k.offset - 1,
                            phys_offset: Some(p),
                            len: it.len as u64,
                        });
                    }
                }
            }
            ItemType::Indirect => {
                if k.offset >= 1 && o.body_offsets.insert(k.offset) {
                    let bsz = u64::from(bs);
                    let mut lo = k.offset - 1;
                    let mut runs: Vec<ExtentRun> = Vec::new();
                    for c in data.as_chunks::<4>().0 {
                        let ptr = u32::from_le_bytes(*c);
                        let phys = (ptr != 0).then(|| u64::from(ptr).saturating_mul(bsz));
                        push_run(&mut runs, lo, phys, bsz);
                        lo = lo.saturating_add(bsz);
                    }
                    o.runs.extend(runs);
                }
            }
            ItemType::Unknown => {}
        }
        if touched.last() != Some(&(k.dir_id, k.objectid)) {
            touched.push((k.dir_id, k.objectid));
        }
    }
    touched
}

/// The result of walking the live tree.
#[derive(Debug, Default)]
pub struct TreeWalk {
    /// Objects found.
    pub objects: Objects,
    /// Blocks of every node visited.
    pub nodes: HashSet<u64>,
    /// Problems (unreadable / invalid nodes).
    pub problems: Vec<String>,
}

/// An opened ReiserFS filesystem.
#[derive(Debug)]
pub struct ReiserFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
}

impl ReiserFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let sb = find_superblock(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no ReiserFS superblock".into()))?;
        let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::new(dev));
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

    /// Reads block `b`.
    pub fn read_block(&self, b: u64) -> Option<Vec<u8>> {
        if b >= u64::from(self.sb.block_count) {
            return None;
        }
        let bs = self.sb.blocksize as usize;
        read_vec(self.dev(), self.sb.block_offset(b)?, bs, bs)
    }

    /// Whether the root block holds a valid node.
    pub fn root_ok(&self) -> bool {
        self.read_block(u64::from(self.sb.root_block))
            .is_some_and(|b| {
                let h = BlockHead::parse(&b);
                (1..=MAX_LEVEL).contains(&h.level)
                    && (parse_leaf(&b, false).is_some() || parse_internal(&b, false).is_some())
            })
    }

    /// Walks the tree from the root, collecting every leaf item.
    pub fn walk(&self, cancelled: &dyn Fn() -> bool) -> Result<TreeWalk, BibFsError> {
        let mut out = TreeWalk::default();
        let bs = self.sb.blocksize;
        let mut budget = MAX_ITEMS;
        let mut stack: Vec<(u64, Option<u16>)> = vec![(u64::from(self.sb.root_block), None)];
        let limit = u64::from(self.sb.block_count);
        while let Some((blk, want)) = stack.pop() {
            if out.nodes.len() & 0x3FF == 0 && cancelled() {
                return Err(BibFsError::Cancelled);
            }
            if blk == 0 || blk >= limit || !out.nodes.insert(blk) {
                out.problems.push(format!(
                    "tree pointer to block {blk} is invalid or repeated"
                ));
                continue;
            }
            let Some(b) = self.read_block(blk) else {
                out.problems.push(format!("tree block {blk} unreadable"));
                continue;
            };
            let h = BlockHead::parse(&b);
            if want.is_some_and(|w| w != h.level) {
                out.problems.push(format!(
                    "tree block {blk}: level {} where {} was expected",
                    h.level,
                    want.unwrap_or(0)
                ));
                continue;
            }
            if h.level == 1 {
                match parse_leaf(&b, false) {
                    Some(items) => {
                        ingest_leaf(&b, blk, &items, bs, &mut out.objects, &mut budget);
                    }
                    None => out.problems.push(format!("leaf {blk} is damaged")),
                }
                continue;
            }
            match parse_internal(&b, false) {
                Some(children) => {
                    for (c, _) in children.into_iter().rev() {
                        stack.push((u64::from(c), Some(h.level - 1)));
                    }
                }
                None => out.problems.push(format!(
                    "internal node {blk} is damaged (level {})",
                    h.level
                )),
            }
            if out.nodes.len() > 1 << 26 {
                out.problems
                    .push("tree walk stopped at the node limit".into());
                break;
            }
        }
        Ok(out)
    }

    /// The allocation bitmap (LSB first, one bit per block). Unreadable bitmap blocks
    /// count as allocated; returns how many there were.
    pub fn build_bitmap(&self) -> Result<(BlockBitmap, usize), BibFsError> {
        let sb = &self.sb;
        let total = u64::from(sb.block_count);
        let per = u64::from(sb.blocksize) * 8;
        let mut bm = BlockBitmap::new(0, sb.blocksize, total, true)?;
        let n = u32::try_from(total.div_ceil(per)).unwrap_or(u32::MAX);
        let mut failed = 0usize;
        for i in 0..n {
            let blk = sb.bitmap_block(i);
            match self.read_block(blk) {
                Some(b) => {
                    let start = u64::from(i) * per;
                    bm.copy_lsb_bytes(start, per.min(total - start), &b);
                }
                None => failed += 1,
            }
        }
        Ok((bm, failed))
    }
}
