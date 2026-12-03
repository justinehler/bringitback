//! Reconstruction of deleted files from carved metadata (see [`crate::carve`]).
//!
//! Carved records of one volume are merged into an [`OrphanPool`]: the newest version of
//! every inode, directory record, file extent and extended attribute, preferring
//! records from a node's table of contents over values recovered from free space.
//! Extent-reference records locate the data of streams whose file-extent records are
//! gone. The driver then places each recovered inode under its parent directory (live,
//! historical or itself recovered), or under [`bib_fs::ORPHAN_DIR`] when the chain is
//! lost.

use std::collections::{BTreeMap, HashMap};

use crate::carve::{CarvedExtentRef, CarvedLeaf};
use crate::types::{FsRecord, InodeVal, XattrData};
use crate::volume::FileExtent;

/// One recovered inode version.
#[derive(Debug, Clone)]
pub struct PoolInode {
    /// The inode value.
    pub val: InodeVal,
    /// Transaction of the node it came from.
    pub xid: u64,
    /// Block of the node it came from.
    pub paddr: u64,
    /// `true` if recovered from a node's free space rather than its table of contents.
    pub stale: bool,
    /// `false` if the parent id is known to be damaged.
    pub parent_reliable: bool,
}

impl PoolInode {
    /// Ordering key: valid records beat stale ones, then newer transactions, then
    /// versions that still describe their data stream, then later change times.
    fn rank(&self) -> (bool, u64, bool, u64) {
        (
            !self.stale,
            self.xid,
            self.val.dstream().is_some(),
            self.val.change_time,
        )
    }
}

/// A recovered directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolDrec {
    /// Parent directory.
    pub parent: u64,
    /// Name.
    pub name: String,
    /// Transaction of the node it came from.
    pub xid: u64,
}

/// Carved metadata of one volume.
#[derive(Debug, Default, Clone)]
pub struct OrphanPool {
    /// Inodes by number (stale values are keyed by their data-stream id).
    pub inodes: HashMap<u64, PoolInode>,
    /// Directory records by target inode.
    pub drecs: HashMap<u64, PoolDrec>,
    /// File extents by stream id and logical offset, with the xid they came from.
    pub extents: HashMap<u64, BTreeMap<u64, (FileExtent, u64)>>,
    /// Extended attributes by `(inode, name)`, with the xid they came from.
    pub xattrs: HashMap<(u64, String), (XattrData, u64)>,
    /// Extent-reference records by owning stream: `start -> (blocks, xid)`.
    pub extent_refs: HashMap<u64, BTreeMap<u64, (u64, u64)>>,
}

impl OrphanPool {
    /// Adds the records of a carved leaf. `hashed` selects the directory-record key
    /// layout (`None` infers it per record).
    pub fn add_leaf(&mut self, leaf: &CarvedLeaf, hashed: Option<bool>) {
        for (k, v) in &leaf.records {
            let Ok(rec) = FsRecord::parse(k, v, hashed) else {
                continue;
            };
            match rec {
                FsRecord::Inode(key, val) => self.add_inode(
                    key.hdr.obj_id,
                    PoolInode {
                        val,
                        xid: leaf.xid,
                        paddr: leaf.paddr,
                        stale: false,
                        parent_reliable: true,
                    },
                ),
                FsRecord::DirRec(key, val) => {
                    let d = PoolDrec {
                        parent: key.parent_id(),
                        name: key.name().to_owned(),
                        xid: leaf.xid,
                    };
                    match self.drecs.get(&val.file_id) {
                        Some(old) if old.xid >= d.xid => {}
                        _ => {
                            self.drecs.insert(val.file_id, d);
                        }
                    }
                }
                FsRecord::FileExtent(key, val) => {
                    let e = FileExtent {
                        logical_addr: key.logical_addr,
                        len: val.len,
                        phys_block_num: val.phys_block_num,
                        crypto_id: val.crypto_id,
                        flags: val.flags,
                    };
                    let slot = self.extents.entry(key.hdr.obj_id).or_default();
                    match slot.get(&key.logical_addr) {
                        Some((_, x)) if *x >= leaf.xid => {}
                        _ => {
                            slot.insert(key.logical_addr, (e, leaf.xid));
                        }
                    }
                }
                FsRecord::Xattr(key, val) => {
                    let id = (key.hdr.obj_id, key.name);
                    match self.xattrs.get(&id) {
                        Some((_, x)) if *x >= leaf.xid => {}
                        _ => {
                            self.xattrs.insert(id, (val.data, leaf.xid));
                        }
                    }
                }
                _ => {}
            }
        }
        for s in &leaf.stale_inodes {
            self.add_inode(
                s.val.private_id,
                PoolInode {
                    val: s.val.clone(),
                    xid: leaf.xid,
                    paddr: leaf.paddr,
                    stale: true,
                    parent_reliable: s.parent_reliable,
                },
            );
        }
    }

    fn add_inode(&mut self, id: u64, p: PoolInode) {
        match self.inodes.get(&id) {
            Some(old) if old.rank() >= p.rank() => {}
            _ => {
                self.inodes.insert(id, p);
            }
        }
    }

    /// Adds extent-reference records.
    pub fn add_extent_refs<'a>(&mut self, refs: impl IntoIterator<Item = &'a CarvedExtentRef>) {
        for r in refs {
            let slot = self.extent_refs.entry(r.owner).or_default();
            match slot.get(&r.start) {
                Some((_, x)) if *x >= r.xid => {}
                _ => {
                    slot.insert(r.start, (r.blocks, r.xid));
                }
            }
        }
    }

    /// The newest known file extents of stream `id`, sorted and non-overlapping.
    pub fn stream_extents(&self, id: u64) -> Vec<FileExtent> {
        let mut out: Vec<FileExtent> = Vec::new();
        if let Some(m) = self.extents.get(&id) {
            for (e, _) in m.values() {
                let prev_end = out
                    .last()
                    .map(|p| p.logical_addr.saturating_add(p.len))
                    .unwrap_or(0);
                if e.logical_addr >= prev_end && e.len > 0 {
                    out.push(*e);
                }
            }
        }
        out
    }

    /// Extents of stream `id` rebuilt from extent-reference records: physical runs in
    /// address order, laid end to end. Exact for contiguous files; for fragmented
    /// files written out of order the logical order is a best guess. The crypto id
    /// assumes the tweak equals the first physical block, as for files written once on
    /// one-key (FileVault) volumes.
    pub fn extents_from_refs(&self, id: u64, block_size: u32) -> Vec<FileExtent> {
        let bs = u64::from(block_size);
        let mut logical = 0u64;
        let mut out = Vec::new();
        if let Some(m) = self.extent_refs.get(&id) {
            for (&start, &(blocks, _)) in m {
                let len = blocks.saturating_mul(bs);
                out.push(FileExtent {
                    logical_addr: logical,
                    len,
                    phys_block_num: start,
                    crypto_id: start,
                    flags: crate::types::FEXT_CRYPTO_ID_IS_TWEAK,
                });
                logical = logical.saturating_add(len);
            }
        }
        out
    }
}
