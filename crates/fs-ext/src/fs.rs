//! [`ExtFs`]: an opened ext2/3/4 filesystem, and [`View`]: block and inode reads,
//! optionally through a journal overlay (the state as of an older transaction).

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use bib_fs::{BibFsError, BlockBitmap, FilesystemKind};
use bib_io::bytes::{le16, le32, slice};
use bib_io::BlockDevice;

use crate::dir::DirOptions;
use crate::group::{GroupDesc, BG_BLOCK_UNINIT};
use crate::inode::Inode;
use crate::journal::{self, Journal, JournalCopy};
use crate::mapping::{self, BlockRead, Mapping};
use crate::superblock::{self, group_has_super, incompat, Superblock, SuperblockSource};

/// Largest group descriptor table read (bytes).
const MAX_GDT_BYTES: u64 = 256 << 20;
/// Most bytes one coalesced metadata read covers.
const MAX_SLAB_BYTES: u64 = 4 << 20;

/// Called with each block of a coalesced read (or why it could not be read); return
/// [`ControlFlow::Break`] to stop.
pub(crate) type BlockVisitor<'v> =
    dyn FnMut(u64, Result<&[u8], BibFsError>) -> ControlFlow<()> + 'v;

/// [`BlockVisitor`] of tagged runs: called with the run's tag and the block's index in
/// the run.
pub(crate) type RunBlockVisitor<'v, T> =
    dyn FnMut(&T, u64, Result<&[u8], BibFsError>) -> ControlFlow<()> + 'v;

/// An opened ext2/3/4 filesystem.
pub struct ExtFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    source: SuperblockSource,
    groups: Vec<GroupDesc>,
    warnings: Vec<String>,
    /// The allocation bitmap, read on first use and shared by every scan.
    bitmap: OnceLock<Arc<BlockBitmap>>,
}

impl std::fmt::Debug for ExtFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtFs")
            .field("kind", &self.sb.kind())
            .field("block_size", &self.sb.block_size())
            .field("groups", &self.groups.len())
            .field("source", &self.source)
            .finish()
    }
}

impl ExtFs {
    /// Opens the filesystem on `dev`, falling back to a backup superblock when the
    /// primary one is damaged.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<ExtFs, BibFsError> {
        let (sb, source) = superblock::locate(dev.as_ref()).ok_or_else(|| {
            BibFsError::Corrupt("no valid ext2/3/4 superblock (primary or backup)".into())
        })?;
        ExtFs::open_with(dev, sb, source)
    }

    /// Opens the filesystem described by an already located superblock.
    pub fn open_with(
        dev: Arc<dyn BlockDevice>,
        sb: Superblock,
        source: SuperblockSource,
    ) -> Result<ExtFs, BibFsError> {
        sb.validate().map_err(BibFsError::Corrupt)?;
        let mut fs = ExtFs {
            dev,
            sb,
            source,
            groups: Vec::new(),
            warnings: Vec::new(),
            bitmap: OnceLock::new(),
        };
        if let SuperblockSource::Backup { group, .. } = source {
            fs.warnings.push(format!(
                "the primary superblock is damaged; using the backup in block group {group}"
            ));
        }
        fs.groups = fs.read_groups()?;
        Ok(fs)
    }

    fn read_groups(&mut self) -> Result<Vec<GroupDesc>, BibFsError> {
        let bs = u64::from(self.sb.block_size());
        let dsz = u64::from(self.sb.desc_size());
        let count = self.sb.group_count();
        let total = count.saturating_mul(dsz);
        if total > MAX_GDT_BYTES {
            return Err(BibFsError::LimitExceeded(format!("{count} block groups")));
        }
        let per_block = bs / dsz;
        let desc_blocks = count.div_ceil(per_block);
        let bpg = u64::from(self.sb.blocks_per_group);
        let fdb = u64::from(self.sb.first_data_block);
        // The GDT follows the superblock copy in use.
        let sb_block = self.source.offset() / bs;
        let gdt_start = if self.source == SuperblockSource::Primary {
            fdb + 1
        } else {
            sb_block + 1
        };
        let meta_bg = self.sb.has_incompat(incompat::META_BG);
        let first_meta = u64::from(self.sb.first_meta_bg);
        let itable_blocks = self.itable_blocks();
        let mut raw = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
        let mut damaged = 0usize;
        for d in 0..desc_blocks {
            let blk = if meta_bg && d >= first_meta {
                let g = d * per_block;
                let first = g * bpg + fdb;
                first + u64::from(group_has_super(&self.sb, g))
            } else {
                gdt_start + d
            };
            match self.read_block(blk) {
                Ok(b) => raw.extend_from_slice(&b),
                Err(_) => {
                    damaged += 1;
                    raw.resize(raw.len() + bs as usize, 0);
                }
            }
        }
        if damaged > 0 {
            self.warnings
                .push(format!("{damaged} group descriptor blocks are unreadable"));
        }
        let mut groups = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut invalid = 0usize;
        for g in 0..count {
            let off = (g * dsz) as usize;
            let mut gd = GroupDesc::parse(slice(&raw, off, dsz as usize), self.sb.desc_size());
            if !gd.check(self.sb.blocks_count, itable_blocks) {
                invalid += 1;
            }
            groups.push(gd);
        }
        if invalid > 0 {
            self.warnings.push(format!(
                "{invalid} of {count} block group descriptors are damaged and skipped"
            ));
        }
        if invalid as u64 == count {
            return Err(BibFsError::Corrupt(
                "every block group descriptor is damaged".into(),
            ));
        }
        Ok(groups)
    }

    /// The device.
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// The superblock in use.
    pub fn superblock(&self) -> &Superblock {
        &self.sb
    }

    /// Where the superblock in use was found.
    pub fn superblock_source(&self) -> SuperblockSource {
        self.source
    }

    /// Block group descriptors.
    pub fn groups(&self) -> &[GroupDesc] {
        &self.groups
    }

    /// Problems found while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// ext2, ext3 or ext4.
    pub fn kind(&self) -> FilesystemKind {
        self.sb.kind()
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> u64 {
        u64::from(self.sb.block_size())
    }

    /// The allocation-bitmap units covering the `count` blocks from block `start`, as
    /// `(first unit, units)`: blocks without bigalloc, clusters with it (one bitmap bit
    /// per `2^(s_log_cluster_size - s_log_block_size)` blocks). `None` for a block before
    /// `s_first_data_block`. Converts block numbers for [`ExtFs::allocation_bitmap`].
    pub fn bitmap_units(&self, start: u64, count: u64) -> Option<(u64, u64)> {
        let rel = start.checked_sub(u64::from(self.sb.first_data_block))?;
        // A ratio of 0 (inconsistent geometry) never reaches a bitmap: reading one fails.
        let ratio = u64::from(self.sb.cluster_ratio()).max(1);
        let first = rel / ratio;
        if count == 0 {
            return Some((first, 0));
        }
        let end = rel.saturating_add(count).div_ceil(ratio);
        Some((first, end - first))
    }

    /// Whether block `blk` is in use according to `bitmap` (read from
    /// [`ExtFs::allocation_bitmap`]): with bigalloc, whether its whole cluster is
    /// allocated. Blocks before `s_first_data_block` or outside the bitmap count as
    /// allocated.
    pub fn block_allocated(&self, bitmap: &BlockBitmap, blk: u64) -> bool {
        self.bitmap_units(blk, 1)
            .is_none_or(|(unit, _)| bitmap.is_allocated(unit))
    }

    /// Blocks per inode table.
    pub fn itable_blocks(&self) -> u64 {
        (u64::from(self.sb.inodes_per_group) * u64::from(self.sb.inode_size()))
            .div_ceil(u64::from(self.sb.block_size().max(1)))
    }

    /// Directory parsing options.
    pub fn dir_options(&self) -> DirOptions {
        DirOptions {
            filetype: self.sb.has_incompat(incompat::FILETYPE),
            max_inode: self.sb.inodes_count,
            first_ino: self.sb.first_inode(),
            block_size: self.sb.block_size(),
        }
    }

    /// Reads block `blk` from the device.
    pub fn read_block(&self, blk: u64) -> Result<Vec<u8>, BibFsError> {
        self.read_blocks(blk, 1)
    }

    /// Reads `count` consecutive blocks starting at `blk`.
    pub fn read_blocks(&self, blk: u64, count: u64) -> Result<Vec<u8>, BibFsError> {
        if blk.saturating_add(count) > self.sb.blocks_count {
            return Err(BibFsError::Corrupt(format!(
                "block {blk} (+{count}) is outside the volume"
            )));
        }
        let bs = self.block_size();
        let off = blk
            .checked_mul(bs)
            .ok_or_else(|| BibFsError::Corrupt("block offset overflows".into()))?;
        let len = usize::try_from(count.saturating_mul(bs))
            .map_err(|_| BibFsError::LimitExceeded("read too large".into()))?;
        let mut b = vec![0u8; len];
        self.dev.read_exact_at(off, &mut b)?;
        Ok(b)
    }

    /// Blocks per coalesced read.
    fn slab_blocks(&self) -> u64 {
        (MAX_SLAB_BYTES / self.block_size().max(1)).max(1)
    }

    /// Hands blocks `start..start + len` to `on` in order, reading them in slabs of at
    /// most 4 MiB. A slab that cannot be read is retried block by block, so one bad
    /// sector costs only its own block.
    pub(crate) fn for_each_block(
        &self,
        start: u64,
        len: u64,
        on: &mut BlockVisitor<'_>,
    ) -> ControlFlow<()> {
        let bs = usize::try_from(self.block_size()).unwrap_or(1).max(1);
        let end = start.saturating_add(len);
        let mut blk = start;
        while blk < end {
            let n = (end - blk).min(self.slab_blocks());
            match self.read_blocks(blk, n) {
                Ok(data) => {
                    for (b, block) in (blk..).zip(data.chunks_exact(bs)) {
                        on(b, Ok(block))?;
                    }
                }
                Err(e) if n == 1 => on(blk, Err(e))?,
                Err(_) => {
                    for b in blk..blk + n {
                        match self.read_block(b) {
                            Ok(block) => on(b, Ok(&block))?,
                            Err(e) => on(b, Err(e))?,
                        }
                    }
                }
            }
            blk += n;
        }
        ControlFlow::Continue(())
    }

    /// Reads block runs `(start, len, tag)` in physical order, coalescing runs that
    /// follow each other on disk into shared slab reads (see
    /// [`for_each_block`](Self::for_each_block)), and hands every block to
    /// `on(tag, index of the block in its run, block)`.
    pub(crate) fn for_each_run_block<T>(
        &self,
        mut runs: Vec<(u64, u64, T)>,
        on: &mut RunBlockVisitor<'_, T>,
    ) -> ControlFlow<()> {
        runs.retain(|r| r.1 > 0);
        runs.sort_by_key(|r| r.0);
        let mut i = 0;
        while let Some(&(first, len, _)) = runs.get(i) {
            let mut end = first.saturating_add(len);
            let mut j = i + 1;
            while let Some(r) = runs.get(j).filter(|r| r.0 == end) {
                end = r.0.saturating_add(r.1);
                j += 1;
            }
            let span = runs.get(i..j).unwrap_or_default();
            let mut cur = 0;
            self.for_each_block(first, end - first, &mut |b, block| {
                while span.get(cur).is_some_and(|r| b >= r.0.saturating_add(r.1)) {
                    cur += 1;
                }
                match span.get(cur) {
                    Some((start, _, tag)) => on(tag, b - start, block),
                    None => ControlFlow::Continue(()),
                }
            })?;
            i = j;
        }
        ControlFlow::Continue(())
    }

    /// `(group, block holding the inode, byte offset in that block)` of inode `ino`.
    pub fn inode_location(&self, ino: u32) -> Option<(usize, u64, usize)> {
        if ino == 0 || ino > self.sb.inodes_count {
            return None;
        }
        let ipg = self.sb.inodes_per_group;
        let g = ((ino - 1) / ipg) as usize;
        let index = u64::from((ino - 1) % ipg);
        let gd = self.groups.get(g)?;
        if !gd.valid {
            return None;
        }
        let byte = index * u64::from(self.sb.inode_size());
        let bs = self.block_size();
        Some((g, gd.inode_table + byte / bs, (byte % bs) as usize))
    }

    /// Reads a journal block copy.
    pub fn read_copy(&self, copy: &JournalCopy) -> Result<Vec<u8>, BibFsError> {
        journal::read_copy(self.dev.as_ref(), copy, self.block_size())
    }

    /// The current view (no journal overlay).
    pub fn view(&self) -> View<'_> {
        View {
            fs: self,
            overlay: None,
        }
    }

    /// Device byte offsets of the journal's blocks, from the journal inode (or the
    /// superblock's `s_jnl_blocks` backup when the inode is damaged).
    pub fn journal_map(&self) -> Result<Vec<u64>, BibFsError> {
        if self.sb.journal_inum == 0 {
            return Err(BibFsError::NotFound(if self.sb.journal_dev != 0 {
                "the journal is on an external device".into()
            } else {
                "the filesystem has no journal".into()
            }));
        }
        let view = self.view();
        let from_inode = view
            .read_inode(self.sb.journal_inum)
            .ok()
            .map(|i| (view.map_inode(&i), i.size));
        let (m, size) = match from_inode {
            Some((m, size)) if m.mapped_blocks() > 0 => (m, size),
            _ => {
                // s_jnl_blocks: i_block[15], i_size_high, i_size.
                let jb = &self.sb.jnl_blocks;
                let mut i = Inode {
                    size: (u64::from(le32(jb, 60)) << 32) | u64::from(le32(jb, 64)),
                    ..Inode::default()
                };
                i.i_block.copy_from_slice(slice(jb, 0, 60));
                i.mode = crate::inode::mode::REG;
                if le16(jb, 0) == mapping::EXTENT_MAGIC {
                    i.flags = crate::inode::flags::EXTENTS;
                }
                let size = i.size;
                (view.map_inode(&i), size)
            }
        };
        let bs = self.block_size();
        let nblocks = size.div_ceil(bs).min(journal::MAX_JOURNAL_BLOCKS);
        let mut out = Vec::new();
        for r in &m.runs {
            if r.uninit {
                continue;
            }
            for k in 0..r.len {
                let l = r.logical + k;
                if l >= nblocks {
                    break;
                }
                if l as usize != out.len() {
                    // A hole in the journal: stop at the first gap.
                    return Ok(out);
                }
                out.push((r.physical + k) * bs);
            }
        }
        Ok(out)
    }

    /// Mines the journal.
    pub fn mine_journal(&self, cancelled: &dyn Fn() -> bool) -> Result<Journal, BibFsError> {
        let map = self.journal_map()?;
        let j = journal::mine(self.dev.as_ref(), &map, cancelled)?;
        if let Some(jsb) = &j.superblock {
            if u64::from(jsb.block_size) != self.block_size() {
                return Err(BibFsError::Unsupported(format!(
                    "journal block size {} differs from the filesystem's {}",
                    jsb.block_size,
                    self.block_size()
                )));
            }
        }
        Ok(j)
    }

    /// The block allocation bitmap assembled from every group's `bg_block_bitmap`,
    /// read once and cached. Groups flagged `BLOCK_UNINIT` are free; unreadable bitmaps
    /// and blocks past the end of the device are allocated.
    ///
    /// With bigalloc each bit covers one cluster, so the bitmap's unit is the
    /// cluster size.
    pub fn allocation_bitmap(&self) -> Result<Arc<BlockBitmap>, BibFsError> {
        if let Some(b) = self.bitmap.get() {
            return Ok(Arc::clone(b));
        }
        let b = Arc::new(self.read_allocation_bitmap()?);
        Ok(Arc::clone(self.bitmap.get_or_init(|| b)))
    }

    fn read_allocation_bitmap(&self) -> Result<BlockBitmap, BibFsError> {
        let ratio = u64::from(self.sb.cluster_ratio());
        if ratio == 0 {
            return Err(BibFsError::Corrupt(
                "inconsistent bigalloc cluster size".into(),
            ));
        }
        let block = self.block_size();
        let unit = block.saturating_mul(ratio);
        let unit_u32 = u32::try_from(unit)
            .map_err(|_| BibFsError::LimitExceeded(format!("cluster size {unit}")))?;
        let fdb = u64::from(self.sb.first_data_block);
        let total = self.sb.blocks_count.saturating_sub(fdb).div_ceil(ratio);
        let mut bm = BlockBitmap::new_bounded(fdb * block, unit_u32, total, true, self.dev.len())?;
        let bpg = u64::from(self.sb.bitmap_bits_per_group());
        // Bitmap blocks to read: (block, 1, first unit of the group).
        let mut runs = Vec::new();
        for (g, gd) in self.groups.iter().enumerate() {
            let first = (g as u64).saturating_mul(bpg);
            if first >= bm.block_count() {
                break;
            }
            if !gd.valid {
                continue;
            }
            if gd.flags & BG_BLOCK_UNINIT != 0 {
                bm.set_range(first, bpg, false);
            } else if gd.block_bitmap != 0 && gd.block_bitmap < self.sb.blocks_count {
                runs.push((gd.block_bitmap, 1, first));
            }
        }
        // With flex_bg the bitmaps are contiguous: they are read in a few large slabs.
        let _ = self.for_each_run_block(runs, &mut |&first, _, block| {
            if let Ok(b) = block {
                bm.copy_lsb_bytes(first, bpg, b);
            }
            ControlFlow::Continue(())
        });
        Ok(bm)
    }

    /// Superblocks at the standard backup locations that describe a *different*
    /// filesystem (another UUID or geometry): traces of an earlier format.
    pub fn foreign_superblocks(&self) -> Vec<(Superblock, SuperblockSource)> {
        superblock::find_backups(self.dev.as_ref(), 16, superblock::BACKUP_GROUPS.len())
            .into_iter()
            .filter(|(sb, _)| {
                sb.uuid != self.sb.uuid
                    || sb.block_size() != self.sb.block_size()
                    || sb.blocks_per_group != self.sb.blocks_per_group
            })
            .collect()
    }
}

/// Block and inode reads, optionally through a journal overlay.
#[derive(Clone, Copy)]
pub struct View<'a> {
    /// The filesystem.
    pub fs: &'a ExtFs,
    /// Filesystem block → journal copy replacing it.
    pub overlay: Option<&'a HashMap<u64, JournalCopy>>,
}

impl std::fmt::Debug for View<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("View")
            .field("overlay_blocks", &self.overlay.map(|o| o.len()))
            .finish()
    }
}

impl<'a> View<'a> {
    /// A view of `fs` through `overlay`.
    pub fn with_overlay(fs: &'a ExtFs, overlay: &'a HashMap<u64, JournalCopy>) -> View<'a> {
        View {
            fs,
            overlay: Some(overlay),
        }
    }

    /// Reads block `blk`, from the overlay when it has a copy.
    pub fn read_block(&self, blk: u64) -> Result<Vec<u8>, BibFsError> {
        if let Some(c) = self.overlay.and_then(|o| o.get(&blk)) {
            return self.fs.read_copy(c);
        }
        self.fs.read_block(blk)
    }

    /// [`ExtFs::for_each_block`] through the overlay: blocks with a journal copy are
    /// read from the copy.
    pub(crate) fn for_each_block(
        &self,
        start: u64,
        len: u64,
        on: &mut BlockVisitor<'_>,
    ) -> ControlFlow<()> {
        let Some(overlay) = self.overlay else {
            return self.fs.for_each_block(start, len, on);
        };
        let end = start.saturating_add(len);
        let mut blk = start;
        while blk < end {
            if let Some(c) = overlay.get(&blk) {
                match self.fs.read_copy(c) {
                    Ok(b) => on(blk, Ok(&b))?,
                    Err(e) => on(blk, Err(e))?,
                }
                blk += 1;
                continue;
            }
            // Up to the next overlaid block (at most one slab at a time).
            let limit = end.min(blk.saturating_add(self.fs.slab_blocks()));
            let next = (blk + 1..limit)
                .find(|b| overlay.contains_key(b))
                .unwrap_or(limit);
            self.fs.for_each_block(blk, next - blk, on)?;
            blk = next;
        }
        ControlFlow::Continue(())
    }

    /// Reads inode `ino`.
    pub fn read_inode(&self, ino: u32) -> Result<Inode, BibFsError> {
        let (_, blk, off) = self.fs.inode_location(ino).ok_or_else(|| {
            BibFsError::NotFound(format!("inode {ino} (out of range or in a damaged group)"))
        })?;
        let isz = self.fs.sb.inode_size() as usize;
        if let Some(c) = self.overlay.and_then(|o| o.get(&blk)) {
            let b = self.fs.read_copy(c)?;
            return Ok(Inode::parse(ino, slice(&b, off, isz)));
        }
        let mut b = vec![0u8; isz];
        let byte = blk
            .checked_mul(self.fs.block_size())
            .and_then(|x| x.checked_add(off as u64))
            .ok_or_else(|| BibFsError::Corrupt("inode offset overflows".into()))?;
        self.fs.dev.read_exact_at(byte, &mut b)?;
        Ok(Inode::parse(ino, &b))
    }

    /// Reads a batch of inodes in physical block order, coalescing nearby inode-table
    /// blocks into slabs of at most 4 MiB. Inodes that are out of range, in a damaged
    /// group, or whose block cannot be read are omitted from the returned map.
    pub(crate) fn read_inodes(&self, inos: &[u32]) -> HashMap<u32, Inode> {
        let mut out = HashMap::with_capacity(inos.len());
        if inos.is_empty() {
            return out;
        }
        let isz = self.fs.sb.inode_size() as usize;
        let bs = self.fs.block_size();
        if isz == 0 || bs == 0 {
            return out;
        }
        // Separate overlaid blocks from normal device blocks: `(blk, off, ino)`.
        let mut overlaid: Vec<(u64, usize, u32)> = Vec::new();
        let mut disk: Vec<(u64, usize, u32)> = Vec::with_capacity(inos.len());
        for &ino in inos {
            let Some((_, blk, off)) = self.fs.inode_location(ino) else {
                continue;
            };
            if self.overlay.is_some_and(|o| o.contains_key(&blk)) {
                overlaid.push((blk, off, ino));
            } else {
                disk.push((blk, off, ino));
            }
        }
        if !overlaid.is_empty() {
            overlaid.sort_unstable();
            overlaid.dedup();
            let mut i = 0;
            while let Some(&(blk, _, _)) = overlaid.get(i) {
                let mut j = i + 1;
                while overlaid.get(j).is_some_and(|x| x.0 == blk) {
                    j += 1;
                }
                if let Some(copy) = self.overlay.and_then(|o| o.get(&blk)) {
                    if let Ok(b) = self.fs.read_copy(copy) {
                        for &(_, off, ino) in overlaid.get(i..j).unwrap_or_default() {
                            out.insert(ino, Inode::parse(ino, slice(&b, off, isz)));
                        }
                    }
                }
                i = j;
            }
        }
        if disk.is_empty() {
            return out;
        }
        disk.sort_unstable();
        disk.dedup();
        let slab_max = self.fs.slab_blocks();
        // Coalesce small gaps (up to 64 KiB) between requested inode blocks so a single
        // sequential read covers sparse hits within a group's inode table.
        let max_gap = (65_536u64 / bs).max(1);
        let mut i = 0;
        while let Some(&(start, _, _)) = disk.get(i) {
            let mut end = start.saturating_add(1);
            let mut j = i + 1;
            while let Some(&(blk, _, _)) = disk.get(j) {
                let next_end = blk.saturating_add(1);
                if blk <= end.saturating_add(max_gap) && next_end.saturating_sub(start) <= slab_max
                {
                    end = end.max(next_end);
                    j += 1;
                } else {
                    break;
                }
            }
            let span = disk.get(i..j).unwrap_or_default();
            let count = end.saturating_sub(start);
            match self.fs.read_blocks(start, count) {
                Ok(data) => {
                    for &(blk, off, ino) in span {
                        let rel = usize::try_from(blk.saturating_sub(start).saturating_mul(bs))
                            .ok()
                            .and_then(|b| b.checked_add(off));
                        if let Some(rel) = rel {
                            out.insert(ino, Inode::parse(ino, slice(&data, rel, isz)));
                        }
                    }
                }
                Err(_) => {
                    // Retry only the requested blocks individually, falling back to
                    // per-inode reads when a trailing block is truncated.
                    let mut k = 0;
                    while let Some(&(blk, _, _)) = span.get(k) {
                        let mut m = k + 1;
                        while span.get(m).is_some_and(|x| x.0 == blk) {
                            m += 1;
                        }
                        let group = span.get(k..m).unwrap_or_default();
                        match self.fs.read_block(blk) {
                            Ok(b) => {
                                for &(_, off, ino) in group {
                                    out.insert(ino, Inode::parse(ino, slice(&b, off, isz)));
                                }
                            }
                            Err(_) => {
                                for &(_, _, ino) in group {
                                    if let Ok(inode) = self.read_inode(ino) {
                                        out.insert(ino, inode);
                                    }
                                }
                            }
                        }
                        k = m;
                    }
                }
            }
            i = j;
        }
        out
    }

    /// Maps an inode's data blocks (extent tree or block map), limited to its size.
    pub fn map_inode(&self, inode: &Inode) -> Mapping {
        if inode.is_inline() || inode.is_fast_symlink() {
            return Mapping::default();
        }
        if inode.uses_extents() {
            let mut m = mapping::map_extents(self, &inode.i_block);
            // Runs entirely past EOF are preallocation; keep them only for directories.
            let nblocks = inode.size.div_ceil(self.fs.block_size());
            if !inode.is_dir() {
                m.runs.retain(|r| r.logical < nblocks.max(1));
            }
            m
        } else {
            // Sparse files may be far larger than the volume; the walk only follows
            // non-zero pointers.
            let nblocks = inode.size.div_ceil(self.fs.block_size());
            mapping::map_indirect(self, &inode.i_block, nblocks)
        }
    }
}

impl BlockRead for View<'_> {
    fn block_size(&self) -> u64 {
        self.fs.block_size()
    }
    fn blocks_count(&self) -> u64 {
        self.fs.sb.blocks_count
    }
    fn read_block(&self, blk: u64) -> Result<Vec<u8>, BibFsError> {
        View::read_block(self, blk)
    }
}
