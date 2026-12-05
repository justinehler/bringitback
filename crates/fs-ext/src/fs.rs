//! [`ExtFs`]: an opened ext2/3/4 filesystem, and [`View`]: block and inode reads,
//! optionally through a journal overlay (the state as of an older transaction).

use std::collections::HashMap;
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, FilesystemKind};
use bib_io::BlockDevice;

use crate::dir::DirOptions;
use crate::group::{GroupDesc, BG_BLOCK_UNINIT};
use crate::inode::Inode;
use crate::journal::{self, Journal, JournalCopy};
use crate::mapping::{self, BlockRead, Mapping};
use crate::superblock::{self, group_has_super, incompat, Superblock, SuperblockSource};

/// Largest group descriptor table read (bytes).
const MAX_GDT_BYTES: u64 = 256 << 20;

/// An opened ext2/3/4 filesystem.
pub struct ExtFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    source: SuperblockSource,
    groups: Vec<GroupDesc>,
    warnings: Vec<String>,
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
        let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::new(dev));
        let mut fs = ExtFs {
            dev,
            sb,
            source,
            groups: Vec::new(),
            warnings: Vec::new(),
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
            let mut gd = GroupDesc::parse(
                crate::bytes::slice(&raw, off, dsz as usize),
                self.sb.desc_size(),
            );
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
                    size: (u64::from(crate::bytes::le32(jb, 60)) << 32)
                        | u64::from(crate::bytes::le32(jb, 64)),
                    ..Inode::default()
                };
                i.i_block.copy_from_slice(crate::bytes::slice(jb, 0, 60));
                i.mode = crate::inode::mode::REG;
                if crate::bytes::le16(jb, 0) == mapping::EXTENT_MAGIC {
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

    /// The block allocation bitmap assembled from every group's `bg_block_bitmap`.
    /// Groups flagged `BLOCK_UNINIT` are free; unreadable bitmaps are allocated.
    ///
    /// With bigalloc each bit covers one cluster, so the bitmap's unit is the
    /// cluster size.
    pub fn allocation_bitmap(&self) -> Result<BlockBitmap, BibFsError> {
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
        let total = (self.sb.blocks_count - fdb).div_ceil(ratio);
        let bpg = u64::from(self.sb.bitmap_bits_per_group());
        let bytes_len = usize::try_from(total.div_ceil(8))
            .map_err(|_| BibFsError::LimitExceeded("bitmap too large".into()))?;
        if total > bib_fs::bitmap::MAX_BITMAP_BLOCKS {
            return Err(BibFsError::LimitExceeded(format!(
                "allocation bitmap of {total} blocks"
            )));
        }
        let mut bytes = vec![0xFFu8; bytes_len];
        let per_group = (bpg / 8) as usize;
        for (g, gd) in self.groups.iter().enumerate() {
            let start = g * per_group;
            let Some(dst) = bytes.get_mut(start..(start + per_group).min(bytes_len)) else {
                continue;
            };
            if gd.flags & BG_BLOCK_UNINIT != 0 {
                dst.fill(0);
                continue;
            }
            if !gd.valid || gd.block_bitmap == 0 || gd.block_bitmap >= self.sb.blocks_count {
                continue;
            }
            if let Ok(b) = self.read_block(gd.block_bitmap) {
                let n = dst.len().min(b.len());
                if let (Some(d), Some(s)) = (dst.get_mut(..n), b.get(..n)) {
                    d.copy_from_slice(s);
                }
            }
        }
        BlockBitmap::from_lsb_bytes(fdb * block, unit_u32, total, &bytes)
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

    /// Reads inode `ino`.
    pub fn read_inode(&self, ino: u32) -> Result<Inode, BibFsError> {
        let (_, blk, off) = self.fs.inode_location(ino).ok_or_else(|| {
            BibFsError::NotFound(format!("inode {ino} (out of range or in a damaged group)"))
        })?;
        let isz = self.fs.sb.inode_size() as usize;
        if let Some(c) = self.overlay.and_then(|o| o.get(&blk)) {
            let b = self.fs.read_copy(c)?;
            return Ok(Inode::parse(ino, crate::bytes::slice(&b, off, isz)));
        }
        let mut b = vec![0u8; isz];
        let byte = blk
            .checked_mul(self.fs.block_size())
            .and_then(|x| x.checked_add(off as u64))
            .ok_or_else(|| BibFsError::Corrupt("inode offset overflows".into()))?;
        self.fs.dev.read_exact_at(byte, &mut b)?;
        Ok(Inode::parse(ino, &b))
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
