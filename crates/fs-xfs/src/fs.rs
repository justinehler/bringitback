//! [`XfsFs`]: an opened XFS filesystem (superblock, inodes, extent maps,
//! directories, symlinks and the free-space map).

use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, BlockDevice, ExtentRun};
use bib_io::bytes::{be32, be64};

use crate::ag;
use crate::bmap::{self, Bmbt};
use crate::dir::{self, DirBlock};
use crate::inode::{fmt, Dinode};
use crate::sb::{find_superblock, FoundSuperblock, Superblock, SuperblockSource};

/// `XSLM`: v5 remote symlink block header magic.
pub const XSLM_MAGIC: u32 = 0x5853_4C4D;
/// Header length of a v5 remote symlink block.
pub const XSLM_HDR: usize = 56;
/// Longest symlink target (`MAXPATHLEN`).
pub const MAX_SYMLINK: usize = 1024;
/// Most directory blocks read from one directory.
pub const MAX_DIR_BLOCKS: u64 = 1 << 20;

/// The data-fork extent map of an inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMap {
    /// Valid extents sorted by file offset.
    pub extents: Vec<Bmbt>,
    /// Records or btree blocks that had to be skipped.
    pub damaged: usize,
    /// v5 btree blocks with a bad checksum.
    pub bad_crc: usize,
    /// The map was rebuilt from a freed inode.
    pub recovered: bool,
    /// Source: `"extents"`, `"btree"`, `"local"`, `"recovered_extents"`, ...
    pub source: &'static str,
}

/// An opened XFS filesystem.
#[derive(Debug, Clone)]
pub struct XfsFs {
    dev: Arc<dyn BlockDevice>,
    found: FoundSuperblock,
}

impl XfsFs {
    /// Opens the filesystem, falling back to a secondary AG superblock when the
    /// primary is damaged.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let found = find_superblock(dev.as_ref(), true)
            .ok_or_else(|| BibFsError::Corrupt("no valid XFS superblock found".into()))?;
        Ok(Self { dev, found })
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// The superblock in use.
    pub fn sb(&self) -> &Superblock {
        &self.found.sb
    }

    /// Where the superblock came from.
    pub fn sb_source(&self) -> SuperblockSource {
        self.found.source
    }

    /// Problem with the primary superblock, if any.
    pub fn primary_problem(&self) -> Option<&str> {
        self.found.primary_problem.as_deref()
    }

    /// Reads the raw bytes of inode `ino`.
    pub fn read_inode_raw(&self, ino: u64) -> Result<Vec<u8>, BibFsError> {
        let off = self.sb().inode_offset(ino).ok_or_else(|| {
            BibFsError::NotFound(format!("inode {ino} is outside the filesystem"))
        })?;
        let mut buf = vec![0u8; usize::from(self.sb().inodesize)];
        self.dev.read_exact_at(off, &mut buf)?;
        Ok(buf)
    }

    /// Reads and parses inode `ino`.
    pub fn read_inode(&self, ino: u64) -> Result<Dinode, BibFsError> {
        let raw = self.read_inode_raw(ino)?;
        Dinode::parse(&raw, ino, self.sb())
            .ok_or_else(|| BibFsError::Corrupt(format!("inode {ino}: bad magic or version")))
    }

    /// The data-fork extent map of a live inode.
    pub fn file_map(&self, di: &Dinode) -> FileMap {
        let sb = self.sb();
        let owner = sb.is_v5().then_some(di.ino);
        match di.format {
            fmt::EXTENTS => {
                let raw = bmap::inline_extents(&di.data_fork, di.nextents);
                let short = di.nextents.saturating_sub(raw.len() as u64) as usize;
                let (extents, dropped) = bmap::clean_extents(sb, raw);
                FileMap {
                    extents,
                    damaged: dropped + short,
                    source: "extents",
                    ..FileMap::default()
                }
            }
            fmt::BTREE => match bmap::read_btree(self.dev(), sb, &di.data_fork, owner) {
                Some(t) => {
                    let (extents, dropped) = bmap::clean_extents(sb, t.extents);
                    FileMap {
                        extents,
                        damaged: t.damaged + dropped,
                        bad_crc: t.bad_crc,
                        source: "btree",
                        ..FileMap::default()
                    }
                }
                None => FileMap {
                    damaged: 1,
                    source: "btree",
                    ..FileMap::default()
                },
            },
            fmt::LOCAL => FileMap {
                source: "local",
                ..FileMap::default()
            },
            _ => FileMap {
                source: "none",
                ..FileMap::default()
            },
        }
    }

    /// Rebuilds the extent map of a freed inode from what is left in its literal
    /// area: a bmap btree root (verified through its blocks) or an extent list.
    pub fn recover_map(&self, di: &Dinode) -> FileMap {
        let sb = self.sb();
        let owner = sb.is_v5().then_some(di.ino);
        if di.format == fmt::BTREE || bmap::bmdr_root(&di.literal).is_some() {
            let fork = if di.format == fmt::BTREE {
                &di.data_fork
            } else {
                &di.literal
            };
            if let Some(t) = bmap::read_btree(self.dev(), sb, fork, owner) {
                if !t.extents.is_empty() && t.blocks.len() > t.damaged {
                    let (extents, dropped) = bmap::clean_extents(sb, t.extents);
                    if !extents.is_empty() {
                        return FileMap {
                            extents,
                            damaged: t.damaged + dropped,
                            bad_crc: t.bad_crc,
                            recovered: true,
                            source: "recovered_btree",
                        };
                    }
                }
            }
        }
        let extents = bmap::recover_inline_extents(sb, &di.literal);
        FileMap {
            extents,
            recovered: true,
            source: "recovered_extents",
            ..FileMap::default()
        }
    }

    /// Reads the directory data blocks of a directory mapped by `extents`. Returns
    /// `(physical offset of the block, parsed block)` for every data block found.
    pub fn read_dir_blocks(&self, extents: &[Bmbt]) -> Vec<(u64, DirBlock)> {
        let sb = self.sb();
        let bs = u64::from(sb.blocksize);
        let dbs = u64::from(sb.dir_blksize());
        let per = (dbs / bs).max(1);
        let leaf_fsb = dir::LEAF_OFFSET / bs;
        let runs = bmap::to_runs(sb, extents, Some(dir::LEAF_OFFSET));
        // Directory blocks (in file blocks) that any written extent touches.
        let mut starts = std::collections::BTreeSet::new();
        for e in extents.iter().filter(|e| !e.unwritten) {
            let mut fb = e.startoff / per * per;
            while fb < e.startoff + e.blockcount && fb < leaf_fsb {
                if starts.len() as u64 >= MAX_DIR_BLOCKS {
                    break;
                }
                starts.insert(fb);
                fb += per;
            }
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; dbs as usize];
        for fb in starts {
            let logical = fb * bs;
            if bib_fs::read_from_extents(self.dev(), &runs, dir::LEAF_OFFSET, logical, &mut buf)
                .is_err()
            {
                continue;
            }
            if let Some(d) = dir::parse_data_block(&buf, sb) {
                let phys = runs
                    .iter()
                    .find(|r| r.logical_offset <= logical && logical < r.logical_end())
                    .and_then(|r| r.phys_offset.map(|p| p + (logical - r.logical_offset)))
                    .unwrap_or(0);
                out.push((phys, d));
            }
        }
        out
    }

    /// Lists a live directory: one parsed block per directory block (a single entry
    /// for shortform directories).
    pub fn read_dir(&self, di: &Dinode) -> (Vec<(Option<u64>, DirBlock)>, FileMap) {
        if di.format == fmt::LOCAL {
            let d = dir::parse_shortform(&di.data_fork, di.size, self.sb(), true);
            return (
                vec![(None, d)],
                FileMap {
                    source: "local",
                    ..FileMap::default()
                },
            );
        }
        let map = self.file_map(di);
        let blocks = self
            .read_dir_blocks(&map.extents)
            .into_iter()
            .map(|(p, d)| (Some(p), d))
            .collect();
        (blocks, map)
    }

    /// The target of a symlink (local or remote).
    pub fn symlink_target(&self, di: &Dinode, map: &FileMap) -> Option<Vec<u8>> {
        let len = usize::try_from(di.size).ok()?.min(MAX_SYMLINK);
        if di.format == fmt::LOCAL {
            return di
                .data_fork
                .get(..len.min(di.data_fork.len()))
                .map(<[u8]>::to_vec);
        }
        self.remote_symlink(&map.extents, len)
    }

    /// Reads a remote symlink target of `len` bytes from its blocks.
    pub fn remote_symlink(&self, extents: &[Bmbt], len: usize) -> Option<Vec<u8>> {
        let sb = self.sb();
        let bs = sb.blocksize as usize;
        let mut out = Vec::with_capacity(len);
        let mut buf = vec![0u8; bs];
        'outer: for e in extents {
            for i in 0..e.blockcount {
                if out.len() >= len {
                    break 'outer;
                }
                let off = sb.fsb_offset(e.startblock + i)?;
                self.dev.read_exact_at(off, &mut buf).ok()?;
                let data = if sb.is_v5() {
                    if be32(&buf, 0) != XSLM_MAGIC {
                        return None;
                    }
                    let n = be32(&buf, 8) as usize;
                    buf.get(XSLM_HDR..XSLM_HDR + n.min(bs - XSLM_HDR))?
                } else {
                    buf.as_slice()
                };
                let take = data.len().min(len - out.len());
                out.extend_from_slice(data.get(..take)?);
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// The allocation bitmap from every AG's free-space btree. Blocks of AGs whose
    /// free-space btrees are unreadable stay allocated; their numbers are returned.
    /// The bitmap never extends past the device, whatever the superblock claims.
    pub fn build_bitmap(&self) -> Result<(BlockBitmap, Vec<u32>), BibFsError> {
        let sb = self.sb();
        let mut bm = BlockBitmap::new_bounded(0, sb.blocksize, sb.dblocks, true, self.dev.len())?;
        let mut failed = Vec::new();
        for agno in 0..sb.agcount {
            match ag::free_extents(self.dev(), sb, agno) {
                Some(free) => {
                    let base = u64::from(agno) * u64::from(sb.agblocks);
                    for (start, count) in free {
                        bm.set_range(base + u64::from(start), u64::from(count), false);
                    }
                }
                None => failed.push(agno),
            }
        }
        Ok((bm, failed))
    }

    /// Runs of a mapped file in byte units.
    pub fn runs(&self, extents: &[Bmbt], size: Option<u64>) -> Vec<ExtentRun> {
        bmap::to_runs(self.sb(), extents, size)
    }

    /// v5 owner of a directory block at `phys` (header offset 40), if it is one.
    pub fn dir_block_owner(&self, blk: &[u8]) -> Option<u64> {
        (self.sb().is_v5() && dir::is_data_block(blk, self.sb())).then(|| be64(blk, 40))
    }
}
