//! Tier 2 recovery: sweep the device for orphaned copy-on-write leaf nodes.
//!
//! Btrfs never overwrites a tree block in place. Every commit writes modified leaves to
//! new locations and frees the old ones, so older versions of `INODE_ITEM`,
//! `INODE_REF`, `DIR_INDEX` and `EXTENT_DATA` records linger in free metadata space long
//! after the four superblock backup roots have rolled over. This module scans physical
//! bytes at sector granularity for blocks that carry this filesystem's UUID, pass their
//! checksum and are leaves of a filesystem tree, and merges their records per owning
//! tree (newest leaf generation wins per key).
//!
//! [`LeafHarvester`] is incremental: it is fed raw bytes in increasing offset order
//! (from its own reads, or from the engine's combined carving sweep), stitches blocks
//! that straddle two chunks, and remembers which inodes each new leaf touched so the
//! driver can stream recovered folders and files while the sweep is still running.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bib_fs::{BibFsError, BlockDevice};

use crate::btree::{Node, NodeCheck};
use crate::chunk::PhysRange;
use crate::fstree::TreeData;
use crate::structs::{key_type, objectid, parse_dir_items};

/// Bytes read per I/O.
pub const SWEEP_CHUNK: usize = 4 << 20;

/// What the sweep found.
#[derive(Debug, Clone, Default)]
pub struct SweepResult {
    /// Merged records per owning tree id.
    pub trees: BTreeMap<u64, TreeData>,
    /// Valid orphaned leaves found.
    pub leaves: u64,
    /// Bytes examined.
    pub bytes_scanned: u64,
    /// Unreadable regions skipped.
    pub read_errors: u64,
}

/// Merges, sorts and clips `ranges` to `[0, dev_len)`.
pub fn normalize_ranges(mut ranges: Vec<PhysRange>, dev_len: u64) -> Vec<PhysRange> {
    ranges.retain(|r| r.len > 0 && r.phys < dev_len);
    ranges.sort_by_key(|r| r.phys);
    let mut out: Vec<PhysRange> = Vec::new();
    for r in ranges {
        let end = r.phys.saturating_add(r.len).min(dev_len);
        match out.last_mut() {
            Some(last) if r.phys <= last.phys + last.len => {
                last.len = last.len.max(end - last.phys);
            }
            _ => out.push(PhysRange {
                phys: r.phys,
                len: end - r.phys,
            }),
        }
    }
    out
}

/// The gaps of `[0, dev_len)` not covered by `used` (normalized).
pub fn complement(used: &[PhysRange], dev_len: u64) -> Vec<PhysRange> {
    let mut out = Vec::new();
    let mut pos = 0u64;
    for r in used {
        if r.phys > pos {
            out.push(PhysRange {
                phys: pos,
                len: r.phys - pos,
            });
        }
        pos = pos.max(r.phys.saturating_add(r.len));
    }
    if pos < dev_len {
        out.push(PhysRange {
            phys: pos,
            len: dev_len - pos,
        });
    }
    out
}

fn read_best_effort(dev: &dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<usize, ()> {
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match dev.read_at(off + done as u64, rest) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(_) => return Err(()),
        }
    }
    Ok(done)
}

/// Is this item type worth keeping from an orphaned leaf?
fn wanted(ty: u8) -> bool {
    matches!(
        ty,
        key_type::INODE_ITEM
            | key_type::INODE_REF
            | key_type::INODE_EXTREF
            | key_type::DIR_INDEX
            | key_type::DIR_ITEM
            | key_type::EXTENT_DATA
    )
}

/// Blocks that are *not* orphans: reachable from a current tree.
#[derive(Debug, Clone, Default)]
pub struct LiveBlocks {
    /// `(bytenr, generation)` of every block of the live filesystem trees. An older
    /// block at a reused logical address is still an orphan.
    pub nodes: HashSet<(u64, u64)>,
    /// Logical addresses of blocks reachable from other current trees (snapshots,
    /// subvolumes being deleted), whatever their generation.
    pub addrs: HashSet<u64>,
}

impl LiveBlocks {
    fn contains(&self, bytenr: u64, generation: u64) -> bool {
        self.nodes.contains(&(bytenr, generation)) || self.addrs.contains(&bytenr)
    }
}

/// Upper bound on the inodes remembered as "touched since the last flush" per tree.
const MAX_DIRTY_PER_TREE: usize = 1 << 22;

/// Incremental orphaned-leaf collector (see the module docs).
#[derive(Debug)]
pub struct LeafHarvester {
    check: NodeCheck,
    step: u64,
    live: LiveBlocks,
    seen: HashSet<(u64, u64)>,
    /// Tail of the previous chunk that may begin a block straddling into the next one.
    carry: Vec<u8>,
    carry_off: u64,
    /// Merged records per owning tree id.
    pub trees: BTreeMap<u64, TreeData>,
    dirty: BTreeMap<u64, BTreeSet<u64>>,
    /// Valid orphaned leaves ingested.
    pub leaves: u64,
    /// Leaves ingested since the last [`take_dirty`](Self::take_dirty).
    pub pending_leaves: u64,
    /// Bytes examined.
    pub bytes_scanned: u64,
    /// Unreadable regions skipped.
    pub read_errors: u64,
}

impl LeafHarvester {
    /// A harvester for blocks matching `check`, probing every `sectorsize` bytes.
    pub fn new(check: NodeCheck, sectorsize: u32, live: LiveBlocks) -> Self {
        Self {
            check,
            step: u64::from(sectorsize.max(512)),
            live,
            seen: HashSet::new(),
            carry: Vec::new(),
            carry_off: 0,
            trees: BTreeMap::new(),
            dirty: BTreeMap::new(),
            leaves: 0,
            pending_leaves: 0,
            bytes_scanned: 0,
            read_errors: 0,
        }
    }

    /// Clears any buffered tail bytes (used when switching to another member device).
    pub fn reset_carry(&mut self) {
        self.carry.clear();
        self.carry_off = 0;
    }

    /// Examines `data`, the device bytes starting at `offset`. Chunks should arrive in
    /// increasing offset order; a block straddling two contiguous chunks is stitched
    /// together. Returns the number of new orphaned leaves.
    pub fn feed(&mut self, offset: u64, data: &[u8]) -> u64 {
        let before = self.leaves;
        self.bytes_scanned = self.bytes_scanned.saturating_add(data.len() as u64);
        let ns = self.check.nodesize as usize;
        let carry = std::mem::take(&mut self.carry);
        let contiguous =
            !carry.is_empty() && self.carry_off.checked_add(carry.len() as u64) == Some(offset);
        if contiguous && data.len() < ns {
            // A tiny chunk: treat the carry and the chunk as one buffer.
            let base = self.carry_off;
            let mut joined = carry;
            joined.extend_from_slice(data);
            self.feed_inner(base, &joined);
        } else {
            if contiguous {
                let starts = carry.len();
                let base = self.carry_off;
                let mut joined = carry;
                joined.extend_from_slice(data.get(..ns.min(data.len())).unwrap_or_default());
                self.scan(base, &joined, starts);
            }
            self.feed_inner(offset, data);
        }
        self.leaves - before
    }

    fn feed_inner(&mut self, offset: u64, data: &[u8]) {
        let ns = self.check.nodesize as usize;
        self.scan(offset, data, data.len());
        // Keep the tail whose aligned block starts did not fit.
        let first_unfit = data.len().saturating_sub(ns.saturating_sub(1));
        let p = self.align_up(offset, first_unfit);
        if let Some(tail) = data.get(p..) {
            if !tail.is_empty() && tail.len() < ns {
                self.carry = tail.to_vec();
                self.carry_off = offset + p as u64;
            }
        }
    }

    /// The first index `>= at` of `buf` (starting at device offset `base`) that is
    /// aligned to the probe step.
    fn align_up(&self, base: u64, at: usize) -> usize {
        let abs = base.saturating_add(at as u64);
        let rem = abs % self.step;
        if rem == 0 {
            at
        } else {
            at.saturating_add((self.step - rem) as usize)
        }
    }

    /// Probes every aligned block start `< max_start` that fits in `buf`.
    fn scan(&mut self, base: u64, buf: &[u8], max_start: usize) {
        let ns = self.check.nodesize as usize;
        let mut p = self.align_up(base, 0);
        let fsid = self.check.fsid;
        while p < max_start {
            let Some(block) = buf.get(p..p.saturating_add(ns)) else {
                break;
            };
            if block.get(0x20..0x30) == Some(&fsid[..]) && block.get(0x64) == Some(&0) {
                self.consider(block);
            }
            p = p.saturating_add(self.step as usize);
        }
    }

    fn consider(&mut self, block: &[u8]) {
        let Ok(h) = self.check.validate(block) else {
            return;
        };
        if h.level != 0
            || !objectid::is_fs_tree(h.owner)
            || self.live.contains(h.bytenr, h.generation)
        {
            return;
        }
        // DUP copies of the same block are identical: merge once.
        if !self.seen.insert((h.bytenr, h.generation)) {
            return;
        }
        self.leaves += 1;
        self.pending_leaves += 1;
        let node = Node::new(h, block.to_vec());
        let tree = self.trees.entry(h.owner).or_default();
        let dirty = self.dirty.entry(h.owner).or_default();
        for (key, data) in node.items() {
            if !wanted(key.ty) {
                continue;
            }
            tree.add(h.generation, &key, data);
            if dirty.len() >= MAX_DIRTY_PER_TREE {
                continue;
            }
            match key.ty {
                key_type::DIR_INDEX | key_type::DIR_ITEM => {
                    for d in parse_dir_items(data) {
                        if d.location.ty == key_type::INODE_ITEM {
                            dirty.insert(d.location.objectid);
                        }
                    }
                }
                _ => {
                    dirty.insert(key.objectid);
                }
            }
        }
    }

    /// Inodes (per tree) touched by leaves ingested since the previous call.
    pub fn take_dirty(&mut self) -> BTreeMap<u64, BTreeSet<u64>> {
        self.pending_leaves = 0;
        std::mem::take(&mut self.dirty)
    }

    /// Reads `[off, off + len)` from `dev` in [`SWEEP_CHUNK`] pieces and feeds them,
    /// calling `after_chunk(harvester)` after each piece. Stops with
    /// [`BibFsError::Cancelled`] when `stop` returns `true`.
    pub fn read_range(
        &mut self,
        dev: &dyn BlockDevice,
        range: PhysRange,
        stop: &dyn Fn() -> bool,
        after_chunk: &mut dyn FnMut(&mut Self) -> Result<(), BibFsError>,
    ) -> Result<(), BibFsError> {
        let mut buf = vec![0u8; SWEEP_CHUNK];
        let mut pos = range.phys;
        let end = range.phys.saturating_add(range.len);
        while pos < end {
            if stop() {
                return Err(BibFsError::Cancelled);
            }
            let span = (SWEEP_CHUNK as u64).min(end - pos);
            let Some(window) = buf.get_mut(..span as usize) else {
                break;
            };
            match read_best_effort(dev, pos, window) {
                Ok(n) => {
                    let got = window.get(..n).unwrap_or_default();
                    self.feed(pos, got);
                    if (n as u64) < span {
                        self.bytes_scanned = self.bytes_scanned.saturating_add(span - n as u64);
                    }
                }
                Err(()) => {
                    self.read_errors += 1;
                    self.carry.clear();
                    self.bytes_scanned = self.bytes_scanned.saturating_add(span);
                }
            }
            pos += span;
            after_chunk(self)?;
        }
        Ok(())
    }
}

/// Sweeps `ranges` (normalized physical ranges) for orphaned filesystem-tree leaves in
/// one go (no incremental emission).
///
/// Blocks listed in `live` are skipped. `progress(done, total)` is called once per I/O
/// chunk; the sweep stops with [`BibFsError::Cancelled`] when `stop` returns `true`.
pub fn sweep(
    dev: &dyn BlockDevice,
    check: NodeCheck,
    sectorsize: u32,
    ranges: &[PhysRange],
    live: &HashSet<u64>,
    stop: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<SweepResult, BibFsError> {
    let total: u64 = ranges.iter().map(|r| r.len).sum();
    let mut h = LeafHarvester::new(
        check,
        sectorsize,
        LiveBlocks {
            nodes: HashSet::new(),
            addrs: live.clone(),
        },
    );
    for r in ranges {
        h.read_range(dev, *r, stop, &mut |h| {
            progress(h.bytes_scanned, total);
            Ok(())
        })?;
    }
    Ok(SweepResult {
        trees: h.trees,
        leaves: h.leaves,
        bytes_scanned: h.bytes_scanned,
        read_errors: h.read_errors,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn range_helpers() {
        let r = |phys, len| PhysRange { phys, len };
        let n = normalize_ranges(vec![r(100, 50), r(0, 10), r(120, 100), r(5000, 10)], 1000);
        assert_eq!(n, vec![r(0, 10), r(100, 120)]);
        assert_eq!(complement(&n, 1000), vec![r(10, 90), r(220, 780)]);
        assert_eq!(complement(&[], 5), vec![r(0, 5)]);
    }

    #[test]
    fn harvester_stitches_blocks_straddling_chunks() {
        use crate::checksum::tests::set_block_checksum;
        use crate::checksum::CsumType;
        use crate::structs::{Key, HEADER_SIZE};
        let ns = 4096usize;
        let fsid = *b"0123456789abcdef";
        let check = NodeCheck {
            fsid,
            csum: CsumType::Crc32c,
            nodesize: ns as u32,
            verify_csum: true,
        };
        // One leaf with an INODE_ITEM for inode 300, at device offset 12 KiB.
        let mut b = vec![0u8; ns];
        b[0x20..0x30].copy_from_slice(&fsid);
        b[0x30..0x38].copy_from_slice(&(1u64 << 30).to_le_bytes());
        b[0x50..0x58].copy_from_slice(&9u64.to_le_bytes());
        b[0x58..0x60].copy_from_slice(&5u64.to_le_bytes());
        b[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
        let at = HEADER_SIZE;
        b[at..at + 17].copy_from_slice(&Key::new(300, key_type::INODE_ITEM, 0).encode());
        let data_off = (ns - HEADER_SIZE - 160) as u32;
        b[at + 17..at + 21].copy_from_slice(&data_off.to_le_bytes());
        b[at + 21..at + 25].copy_from_slice(&160u32.to_le_bytes());
        assert!(set_block_checksum(CsumType::Crc32c, &mut b));
        let mut dev = vec![0u8; 32768];
        dev[12288..12288 + ns].copy_from_slice(&b);
        for chunk in [1000usize, 4096, 5000, 12289, 32768] {
            let mut h = LeafHarvester::new(check, 4096, LiveBlocks::default());
            let mut off = 0usize;
            while off < dev.len() {
                let n = chunk.min(dev.len() - off);
                h.feed(off as u64, &dev[off..off + n]);
                off += n;
            }
            assert_eq!(h.leaves, 1, "chunk {chunk}");
            assert!(h.trees[&5].inode(300).is_some());
            let dirty = h.take_dirty();
            assert!(dirty[&5].contains(&300));
            assert_eq!(h.pending_leaves, 0);
        }
        // A live block is not an orphan.
        let live = LiveBlocks {
            nodes: [(1u64 << 30, 9u64)].into_iter().collect(),
            addrs: HashSet::new(),
        };
        let mut h = LeafHarvester::new(check, 4096, live);
        h.feed(0, &dev);
        assert_eq!(h.leaves, 0);
        // An older copy at the same (reused) address still is.
        let live = LiveBlocks {
            nodes: [(1u64 << 30, 10u64)].into_iter().collect(),
            addrs: HashSet::new(),
        };
        let mut h = LeafHarvester::new(check, 4096, live);
        h.feed(0, &dev);
        assert_eq!(h.leaves, 1);
    }
}
