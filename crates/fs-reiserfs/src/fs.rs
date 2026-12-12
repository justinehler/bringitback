//! [`ReiserFs`]: an opened ReiserFS volume, the S+tree walk and the allocation bitmap.
//!
//! The walk goes level by level: each level's nodes are read in block order, runs of
//! adjacent blocks in one bounded read (falling back to block-by-block reads when a
//! run cannot be read whole), so a large tree is read close to sequentially instead
//! of in the scattered order of a depth-first walk. The bitmap blocks are read the
//! same way.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::tree::push_run;
use bib_fs::{BibFsError, BlockBitmap, BlockDevice, ExtentRun};

use crate::node::{
    body, parse_dirents, parse_internal, parse_leaf, BlockHead, Dirent, Item, ItemType, Stat,
    MAX_LEVEL,
};
use crate::sb::{find_superblock, Superblock};

/// Most items collected from one tree walk.
pub const MAX_ITEMS: usize = 1 << 24;
/// Most bytes read at once when coalescing adjacent blocks.
pub const SLAB_BYTES: u64 = 1 << 20;
/// Most tree nodes visited by one walk.
pub const MAX_NODES: usize = 1 << 26;
/// Most blocks of one object recorded in [`Object::blocks`].
const MAX_OBJECT_BLOCKS: usize = 4096;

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

/// Everything the tree holds about one object (`(dir_id, objectid)`).
#[derive(Debug, Clone, Default)]
pub struct Object {
    /// Stat data.
    pub stat: Option<Stat>,
    /// Directory entries (all directory items).
    pub dirents: Vec<Dirent>,
    /// Content runs of each direct and indirect item (byte-granular for tails), by
    /// item key offset; the first version of an item wins.
    pub body: BTreeMap<u64, Vec<ExtentRun>>,
    /// Blocks holding its items.
    pub blocks: Vec<u64>,
}

impl Object {
    /// Logical end of the content runs.
    pub fn body_end(&self) -> u64 {
        self.body
            .values()
            .flatten()
            .map(ExtentRun::logical_end)
            .max()
            .unwrap_or(0)
    }

    /// Sorted, merged runs.
    pub fn extents(&self) -> Vec<ExtentRun> {
        let mut r: Vec<&ExtentRun> = self.body.values().flatten().collect();
        r.sort_by_key(|e| e.logical_offset);
        let mut out = Vec::with_capacity(r.len());
        for e in r {
            push_run(&mut out, e.logical_offset, e.phys_offset, e.len);
        }
        out
    }

    /// No stat data, content or directory entries.
    pub fn is_empty(&self) -> bool {
        self.stat.is_none() && self.body.is_empty() && self.dirents.is_empty()
    }

    fn add_dirent(&mut self, d: Dirent) {
        if self.dirents.len() < 1 << 20
            && !self
                .dirents
                .iter()
                .any(|x| x.name == d.name && x.objectid == d.objectid)
        {
            self.dirents.push(d);
        }
    }

    fn add_block(&mut self, blk: u64) {
        if self.blocks.last() != Some(&blk) && self.blocks.len() < MAX_OBJECT_BLOCKS {
            self.blocks.push(blk);
        }
    }

    /// Adds what `other` (items of the same object found elsewhere) has and `self`
    /// lacks: stat data, directory entries, body items and blocks.
    pub fn merge(&mut self, other: Object) {
        if self.stat.is_none() {
            self.stat = other.stat;
        }
        for d in other.dirents {
            self.add_dirent(d);
        }
        for (off, runs) in other.body {
            self.body.entry(off).or_insert(runs);
        }
        for b in other.blocks {
            self.add_block(b);
        }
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
        o.add_block(blk);
        let data = body(b, it);
        match k.ty {
            ItemType::StatData => {
                if o.stat.is_none() {
                    o.stat = Stat::parse(data);
                }
            }
            ItemType::Dirent => {
                for d in parse_dirents(data, it.count) {
                    o.add_dirent(d);
                }
            }
            ItemType::Direct => {
                let phys = blk
                    .checked_mul(u64::from(bs))
                    .and_then(|p| p.checked_add(it.location as u64));
                if let (Some(lo), Some(p)) = (k.offset.checked_sub(1), phys) {
                    o.body.entry(k.offset).or_insert_with(|| {
                        vec![ExtentRun {
                            logical_offset: lo,
                            phys_offset: Some(p),
                            len: it.len as u64,
                        }]
                    });
                }
            }
            ItemType::Indirect => {
                if let Some(mut lo) = k.offset.checked_sub(1) {
                    o.body.entry(k.offset).or_insert_with(|| {
                        let bsz = u64::from(bs);
                        let mut runs: Vec<ExtentRun> = Vec::new();
                        for c in data.as_chunks::<4>().0 {
                            let ptr = u32::from_le_bytes(*c);
                            let phys = (ptr != 0).then(|| u64::from(ptr).saturating_mul(bsz));
                            push_run(&mut runs, lo, phys, bsz);
                            lo = lo.saturating_add(bsz);
                        }
                        runs
                    });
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

    /// Reads `blocks` (sorted, without duplicates) and calls `f` with each block's
    /// bytes (`None`: unreadable), in order. Runs of adjacent blocks are read in slabs
    /// of at most [`SLAB_BYTES`]; a slab that cannot be read whole is read block by
    /// block.
    pub fn for_each_block(
        &self,
        blocks: &[u64],
        mut f: impl FnMut(u64, Option<&[u8]>) -> Result<(), BibFsError>,
    ) -> Result<(), BibFsError> {
        let bs = self.sb.blocksize as usize;
        if bs == 0 {
            return Ok(());
        }
        let per = (SLAB_BYTES as usize / bs).max(1);
        let count = u64::from(self.sb.block_count);
        let mut i = 0usize;
        while let Some(&first) = blocks.get(i) {
            let mut n = 1usize;
            while n < per && blocks.get(i + n).copied() == first.checked_add(n as u64) {
                n += 1;
            }
            let slab = if n > 1 && first.saturating_add(n as u64) <= count {
                self.sb
                    .block_offset(first)
                    .and_then(|off| read_vec(self.dev(), off, n * bs, n * bs))
            } else {
                None
            };
            match slab {
                Some(data) => {
                    for (blk, b) in (first..).zip(data.chunks_exact(bs)) {
                        f(blk, Some(b))?;
                    }
                }
                None => {
                    for blk in (first..).take(n) {
                        f(blk, self.read_block(blk).as_deref())?;
                    }
                }
            }
            i += n;
        }
        Ok(())
    }

    /// Walks the tree from the root, level by level, collecting every leaf item.
    pub fn walk(&self, cancelled: &dyn Fn() -> bool) -> Result<TreeWalk, BibFsError> {
        let mut out = TreeWalk::default();
        let bs = self.sb.blocksize;
        let mut budget = MAX_ITEMS;
        let limit = u64::from(self.sb.block_count);
        let mut visited = 0usize;
        // The next level's nodes: (block, expected level).
        let mut level: Vec<(u64, Option<u16>)> = vec![(u64::from(self.sb.root_block), None)];
        while !level.is_empty() {
            let mut todo: BTreeMap<u64, Option<u16>> = BTreeMap::new();
            let mut full = false;
            for (blk, want) in level {
                if blk == 0 || blk >= limit || out.nodes.contains(&blk) || todo.contains_key(&blk) {
                    out.problems.push(format!(
                        "tree pointer to block {blk} is invalid or repeated"
                    ));
                    continue;
                }
                if out.nodes.len() + todo.len() >= MAX_NODES {
                    full = true;
                    break;
                }
                todo.insert(blk, want);
            }
            let blocks: Vec<u64> = todo.keys().copied().collect();
            out.nodes.extend(&blocks);
            let mut next: Vec<(u64, Option<u16>)> = Vec::new();
            self.for_each_block(&blocks, |blk, b| {
                if visited & 0x3FF == 0 && cancelled() {
                    return Err(BibFsError::Cancelled);
                }
                visited += 1;
                let Some(b) = b else {
                    out.problems.push(format!("tree block {blk} unreadable"));
                    return Ok(());
                };
                let h = BlockHead::parse(b);
                let want = todo.get(&blk).copied().flatten();
                if want.is_some_and(|w| w != h.level) {
                    out.problems.push(format!(
                        "tree block {blk}: level {} where {} was expected",
                        h.level,
                        want.unwrap_or(0)
                    ));
                    return Ok(());
                }
                if h.level == 1 {
                    match parse_leaf(b, false) {
                        Some(items) => {
                            ingest_leaf(b, blk, &items, bs, &mut out.objects, &mut budget);
                        }
                        None => out.problems.push(format!("leaf {blk} is damaged")),
                    }
                    return Ok(());
                }
                match parse_internal(b, false) {
                    Some(children) => {
                        next.extend(
                            children
                                .into_iter()
                                .map(|(c, _)| (u64::from(c), Some(h.level - 1))),
                        );
                    }
                    None => out.problems.push(format!(
                        "internal node {blk} is damaged (level {})",
                        h.level
                    )),
                }
                Ok(())
            })?;
            if full {
                out.problems
                    .push("tree walk stopped at the node limit".into());
                break;
            }
            level = next;
        }
        // Leaves were read in block order: put directory entries back in key (hash)
        // order, as a walk in key order finds them.
        for o in out.objects.values_mut() {
            o.dirents.sort_by_key(|d| d.hash);
        }
        Ok(out)
    }

    /// The allocation bitmap (LSB first, one bit per block). Unreadable bitmap blocks
    /// count as allocated; returns how many there were.
    pub fn build_bitmap(&self) -> Result<(BlockBitmap, usize), BibFsError> {
        let sb = &self.sb;
        let total = u64::from(sb.block_count);
        let per = u64::from(sb.blocksize) * 8;
        let mut bm = BlockBitmap::new_bounded(0, sb.blocksize, total, true, self.dev.len())?;
        let n = u32::try_from(total.div_ceil(per)).unwrap_or(u32::MAX);
        // Bitmap block -> the bitmap indices it holds.
        let mut at: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for i in 0..n {
            at.entry(sb.bitmap_block(i)).or_default().push(i);
        }
        let blocks: Vec<u64> = at.keys().copied().collect();
        let mut failed = 0usize;
        self.for_each_block(&blocks, |blk, b| {
            for &i in at.get(&blk).map(Vec::as_slice).unwrap_or_default() {
                match b {
                    Some(b) => {
                        let start = u64::from(i) * per;
                        bm.copy_lsb_bytes(start, per.min(total - start), b);
                    }
                    None => failed += 1,
                }
            }
            Ok(())
        })?;
        Ok((bm, failed))
    }
}
