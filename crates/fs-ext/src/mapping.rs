//! Logical → physical block mapping: ext4 extent trees and ext2/3 direct / indirect
//! block maps. Both walkers are bounded in depth and work and never fail outright:
//! damage is reported in [`Mapping::damage`] with whatever could be mapped.

use std::collections::HashSet;

use bib_fs::{BibFsError, ExtentRun};

use bib_io::bytes::{le16, le32};

/// `eh_magic`.
pub const EXTENT_MAGIC: u16 = 0xF30A;
/// Deepest extent tree the kernel creates.
pub const MAX_EXTENT_DEPTH: u16 = 5;
/// `ee_len` values above this mark uninitialized (preallocated, reads-as-zero) extents.
pub const EXT_INIT_MAX_LEN: u16 = 32768;
/// Most extent-tree nodes read for one inode.
const MAX_NODES: usize = 1 << 20;
/// Most indirect blocks read for one inode (each distinct block is read once).
const MAX_INDIRECT_READS: usize = 1 << 22;
/// Most mapped runs kept for one inode.
#[cfg(not(test))]
const MAX_RUNS: usize = 1 << 22;
#[cfg(test)]
const MAX_RUNS: usize = 1 << 10;

/// Something that reads filesystem blocks.
pub trait BlockRead {
    /// Block size in bytes.
    fn block_size(&self) -> u64;
    /// Number of blocks in the filesystem.
    fn blocks_count(&self) -> u64;
    /// Reads block `blk`.
    fn read_block(&self, blk: u64) -> Result<Vec<u8>, BibFsError>;
}

/// A run of contiguous blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRun {
    /// First logical block.
    pub logical: u64,
    /// First physical block.
    pub physical: u64,
    /// Number of blocks.
    pub len: u64,
    /// Uninitialized (allocated but reads as zeros).
    pub uninit: bool,
}

/// The result of mapping one inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mapping {
    /// Data runs, sorted by logical block, non-overlapping.
    pub runs: Vec<BlockRun>,
    /// Metadata blocks read to build the map (extent index / leaf blocks, indirect
    /// blocks).
    pub meta_blocks: Vec<u64>,
    /// The first problem met, if any.
    pub damage: Option<String>,
    /// Runs were dropped at a safety cap: the map is incomplete.
    pub truncated: bool,
}

impl Mapping {
    fn note(&mut self, msg: impl Into<String>) {
        if self.damage.is_none() {
            self.damage = Some(msg.into());
        }
    }

    fn push(&mut self, logical: u64, physical: u64, len: u64, uninit: bool) {
        if len == 0 {
            return;
        }
        if self.runs.len() >= MAX_RUNS {
            // Dropping runs silently would let a truncated map score as intact.
            self.truncated = true;
            self.note("extent map truncated");
            return;
        }
        if let Some(last) = self.runs.last_mut() {
            if !uninit
                && !last.uninit
                && last.logical.checked_add(last.len) == Some(logical)
                && last.physical.checked_add(last.len) == Some(physical)
            {
                last.len += len;
                return;
            }
        }
        self.runs.push(BlockRun {
            logical,
            physical,
            len,
            uninit,
        });
    }

    /// Sorts the runs and drops overlapping ones.
    fn normalize(&mut self) {
        self.runs.sort_by_key(|r| r.logical);
        let mut out: Vec<BlockRun> = Vec::with_capacity(self.runs.len());
        for r in self.runs.drain(..) {
            if let Some(last) = out.last() {
                if r.logical < last.logical.saturating_add(last.len) {
                    continue;
                }
            }
            out.push(r);
        }
        self.runs = out;
    }

    /// Number of mapped (initialized) blocks.
    pub fn mapped_blocks(&self) -> u64 {
        self.runs.iter().filter(|r| !r.uninit).map(|r| r.len).sum()
    }

    /// Byte extents for a file of `size` bytes with `block_size` blocks: sorted, clamped
    /// to `size`; uninitialized runs become sparse.
    pub fn extent_runs(&self, block_size: u64, size: u64) -> Vec<ExtentRun> {
        let mut out = Vec::with_capacity(self.runs.len());
        for r in &self.runs {
            let Some(logical_offset) = r.logical.checked_mul(block_size) else {
                continue;
            };
            if logical_offset >= size {
                break;
            }
            let len = r.len.saturating_mul(block_size).min(size - logical_offset);
            let phys_offset = if r.uninit {
                None
            } else {
                r.physical.checked_mul(block_size)
            };
            out.push(ExtentRun {
                logical_offset,
                phys_offset,
                len,
            });
        }
        out
    }
}

/// A parsed extent-tree node header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentHeader {
    /// Number of valid entries.
    pub entries: u16,
    /// Capacity.
    pub max: u16,
    /// 0 for leaves.
    pub depth: u16,
}

/// Parses an extent node header, checking the magic and that the entries fit in `node`.
pub fn parse_header(node: &[u8]) -> Option<ExtentHeader> {
    if le16(node, 0) != EXTENT_MAGIC {
        return None;
    }
    let h = ExtentHeader {
        entries: le16(node, 2),
        max: le16(node, 4),
        depth: le16(node, 6),
    };
    let cap = (node.len().saturating_sub(12) / 12) as u16;
    if h.entries > h.max || h.max > cap || h.depth > MAX_EXTENT_DEPTH {
        return None;
    }
    Some(h)
}

/// One leaf extent: `(logical block, physical block, length, uninitialized)`.
pub fn leaf_entry(node: &[u8], i: usize) -> (u64, u64, u64, bool) {
    let off = 12 + i * 12;
    let logical = u64::from(le32(node, off));
    let raw_len = le16(node, off + 4);
    let physical = (u64::from(le16(node, off + 6)) << 32) | u64::from(le32(node, off + 8));
    let (len, uninit) = if raw_len > EXT_INIT_MAX_LEN {
        (raw_len - EXT_INIT_MAX_LEN, true)
    } else {
        (raw_len, false)
    };
    (logical, physical, u64::from(len), uninit)
}

/// One index entry: `(first logical block, child node block)`.
pub fn index_entry(node: &[u8], i: usize) -> (u64, u64) {
    let off = 12 + i * 12;
    (
        u64::from(le32(node, off)),
        (u64::from(le16(node, off + 8)) << 32) | u64::from(le32(node, off + 4)),
    )
}

/// Maps an extent tree whose root is `root` (the 60-byte `i_block`).
pub fn map_extents(dev: &dyn BlockRead, root: &[u8]) -> Mapping {
    let mut m = Mapping::default();
    let Some(h) = parse_header(root) else {
        if le16(root, 0) != EXTENT_MAGIC {
            m.note("extent tree root has a bad magic");
        } else {
            m.note("extent tree root header is inconsistent");
        }
        return m;
    };
    let blocks = dev.blocks_count();
    let mut visited: HashSet<u64> = HashSet::new();
    // (node bytes, expected depth)
    let mut stack: Vec<(Vec<u8>, u16)> = vec![(root.to_vec(), h.depth)];
    while let Some((node, depth)) = stack.pop() {
        let Some(h) = parse_header(&node) else {
            m.note("extent node with a bad header");
            continue;
        };
        if h.depth != depth {
            m.note("extent node depth mismatch");
            continue;
        }
        if h.depth == 0 {
            for i in 0..usize::from(h.entries) {
                let (logical, physical, len, uninit) = leaf_entry(&node, i);
                if len == 0 {
                    continue;
                }
                if physical == 0 || physical.saturating_add(len) > blocks {
                    m.note(format!(
                        "extent at block {physical} lies outside the volume"
                    ));
                    continue;
                }
                m.push(logical, physical, len, uninit);
            }
            continue;
        }
        // Push children in reverse so they are visited in logical order.
        for i in (0..usize::from(h.entries)).rev() {
            let (_, child) = index_entry(&node, i);
            if child == 0 || child >= blocks {
                m.note(format!("extent index points outside the volume ({child})"));
                continue;
            }
            if visited.len() >= MAX_NODES {
                m.note("extent tree too large");
                break;
            }
            if !visited.insert(child) {
                m.note("extent tree cycle");
                continue;
            }
            match dev.read_block(child) {
                Ok(b) => {
                    m.meta_blocks.push(child);
                    stack.push((b, h.depth - 1));
                }
                Err(e) => m.note(format!("extent node {child} unreadable: {e}")),
            }
        }
    }
    m.normalize();
    m
}

/// Maps a classic block map (`i_block`: 12 direct, then single, double and triple
/// indirect pointers) covering `nblocks` logical blocks.
pub fn map_indirect(dev: &dyn BlockRead, i_block: &[u8], nblocks: u64) -> Mapping {
    let mut m = Mapping::default();
    let per = dev.block_size() / 4;
    let mut seen: HashSet<u64> = HashSet::new();
    for i in 0..12u64 {
        if i >= nblocks {
            break;
        }
        let p = u64::from(le32(i_block, (i * 4) as usize));
        add_pointer(dev, &mut m, i, p);
    }
    let mut base = 12u64;
    let mut span = per;
    for level in 1..=3u32 {
        if base >= nblocks {
            break;
        }
        let p = u64::from(le32(i_block, (44 + level * 4) as usize));
        walk_indirect(dev, &mut m, p, level, base, nblocks, &mut seen);
        base = base.saturating_add(span);
        span = span.saturating_mul(per);
    }
    m.normalize();
    m
}

fn add_pointer(dev: &dyn BlockRead, m: &mut Mapping, logical: u64, p: u64) {
    if p == 0 {
        return;
    }
    if p >= dev.blocks_count() {
        m.note(format!("block pointer {p} lies outside the volume"));
        return;
    }
    m.push(logical, p, 1, false);
}

fn walk_indirect(
    dev: &dyn BlockRead,
    m: &mut Mapping,
    ptr: u64,
    level: u32,
    base: u64,
    nblocks: u64,
    seen: &mut HashSet<u64>,
) {
    if ptr == 0 || base >= nblocks {
        return;
    }
    if ptr >= dev.blocks_count() {
        m.note(format!("indirect block {ptr} lies outside the volume"));
        return;
    }
    if seen.len() >= MAX_INDIRECT_READS || m.runs.len() >= MAX_RUNS {
        m.truncated = true;
        m.note("block map too large");
        return;
    }
    if !seen.insert(ptr) {
        // A legitimate block map never reuses an indirect block.
        m.note(format!("indirect block {ptr} is referenced twice"));
        return;
    }
    let block = match dev.read_block(ptr) {
        Ok(b) => b,
        Err(e) => {
            m.note(format!("indirect block {ptr} unreadable: {e}"));
            return;
        }
    };
    m.meta_blocks.push(ptr);
    let per = dev.block_size() / 4;
    let span = per.saturating_pow(level - 1);
    for k in 0..per {
        let lb = base.saturating_add(k.saturating_mul(span));
        if lb >= nblocks {
            break;
        }
        let child = u64::from(le32(&block, (k * 4) as usize));
        if level == 1 {
            add_pointer(dev, m, lb, child);
        } else {
            walk_indirect(dev, m, child, level - 1, lb, nblocks, seen);
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mem {
        bs: u64,
        blocks: HashMap<u64, Vec<u8>>,
    }

    impl BlockRead for Mem {
        fn block_size(&self) -> u64 {
            self.bs
        }
        fn blocks_count(&self) -> u64 {
            1000
        }
        fn read_block(&self, blk: u64) -> Result<Vec<u8>, BibFsError> {
            Ok(self
                .blocks
                .get(&blk)
                .cloned()
                .unwrap_or_else(|| vec![0; self.bs as usize]))
        }
    }

    #[test]
    fn run_cap_is_recorded_as_damage() {
        let mut m = Mapping::default();
        // Non-contiguous runs so none merge.
        for i in 0..(MAX_RUNS as u64 + 5) {
            m.push(i * 2, i * 3, 1, false);
        }
        assert_eq!(m.runs.len(), MAX_RUNS);
        assert_eq!(m.damage.as_deref(), Some("extent map truncated"));
        assert!(m.truncated);
        let mut ok = Mapping::default();
        ok.push(0, 10, 1, false);
        assert_eq!(ok.damage, None);
    }

    fn header(b: &mut [u8], entries: u16, max: u16, depth: u16) {
        b[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        b[2..4].copy_from_slice(&entries.to_le_bytes());
        b[4..6].copy_from_slice(&max.to_le_bytes());
        b[6..8].copy_from_slice(&depth.to_le_bytes());
    }

    fn leaf(b: &mut [u8], i: usize, logical: u32, len: u16, phys: u32) {
        let o = 12 + i * 12;
        b[o..o + 4].copy_from_slice(&logical.to_le_bytes());
        b[o + 4..o + 6].copy_from_slice(&len.to_le_bytes());
        b[o + 8..o + 12].copy_from_slice(&phys.to_le_bytes());
    }

    #[test]
    fn extent_tree_with_index_and_cycle() {
        let mut root = vec![0u8; 60];
        header(&mut root, 2, 4, 1);
        // index → block 10, and a second index pointing at block 10 again (cycle).
        root[12 + 4..12 + 8].copy_from_slice(&10u32.to_le_bytes());
        root[24..28].copy_from_slice(&100u32.to_le_bytes());
        root[24 + 4..24 + 8].copy_from_slice(&10u32.to_le_bytes());
        let mut node = vec![0u8; 1024];
        header(&mut node, 3, 84, 0);
        leaf(&mut node, 0, 0, 2, 50);
        leaf(&mut node, 1, 2, 3, 52); // contiguous with the first → merged
        leaf(&mut node, 2, 10, EXT_INIT_MAX_LEN + 4, 60);
        let dev = Mem {
            bs: 1024,
            blocks: HashMap::from([(10, node)]),
        };
        let m = map_extents(&dev, &root);
        assert_eq!(m.runs.len(), 2);
        assert_eq!(
            m.runs[0],
            BlockRun {
                logical: 0,
                physical: 50,
                len: 5,
                uninit: false
            }
        );
        assert!(m.runs[1].uninit);
        assert_eq!(m.meta_blocks, vec![10]);
        assert!(m.damage.is_some());
        let ext = m.extent_runs(1024, 5 * 1024 + 10);
        assert_eq!(ext.len(), 1);
        let ext = m.extent_runs(1024, 20 * 1024);
        assert_eq!(ext[1].phys_offset, None);
        assert_eq!(ext[1].len, 4 * 1024);
    }

    #[test]
    fn bad_roots_and_pointers() {
        let dev = Mem {
            bs: 1024,
            blocks: HashMap::new(),
        };
        assert!(map_extents(&dev, &[0u8; 60]).damage.is_some());
        let mut root = vec![0u8; 60];
        header(&mut root, 1, 4, 0);
        leaf(&mut root, 0, 0, 5, 999);
        let m = map_extents(&dev, &root);
        assert!(m.runs.is_empty() && m.damage.is_some());
    }

    #[test]
    fn indirect_levels() {
        // 1 KiB blocks: 256 pointers per block.
        let mut i_block = vec![0u8; 60];
        for i in 0..12u32 {
            i_block[(i * 4) as usize..(i * 4 + 4) as usize]
                .copy_from_slice(&(100 + i).to_le_bytes());
        }
        i_block[48..52].copy_from_slice(&20u32.to_le_bytes()); // single
        i_block[52..56].copy_from_slice(&21u32.to_le_bytes()); // double
        let mut single = vec![0u8; 1024];
        single[0..4].copy_from_slice(&112u32.to_le_bytes());
        let mut double = vec![0u8; 1024];
        double[4..8].copy_from_slice(&22u32.to_le_bytes()); // second sub-block
        let mut sub = vec![0u8; 1024];
        sub[8..12].copy_from_slice(&500u32.to_le_bytes());
        let dev = Mem {
            bs: 1024,
            blocks: HashMap::from([(20, single), (21, double), (22, sub)]),
        };
        let m = map_indirect(&dev, &i_block, 12 + 256 + 256 * 256);
        assert_eq!(
            m.runs[0],
            BlockRun {
                logical: 0,
                physical: 100,
                len: 13,
                uninit: false
            }
        );
        // double: logical 12 + 256 + 1*256 + 2
        assert_eq!(m.runs[1].logical, 12 + 256 + 256 + 2);
        assert_eq!(m.runs[1].physical, 500);
        assert_eq!(m.meta_blocks, vec![20, 21, 22]);
        // nblocks limits the walk.
        let m = map_indirect(&dev, &i_block, 3);
        assert_eq!(m.mapped_blocks(), 3);
    }
}
