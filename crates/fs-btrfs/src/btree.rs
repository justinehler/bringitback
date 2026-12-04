//! Generic, corruption-tolerant Btrfs B-tree reader.
//!
//! Every tree block is validated before use: checksum, filesystem UUID, its own logical
//! address, level and (when known) the generation recorded by the parent pointer. A
//! block failing any check is *stale* (overwritten by copy-on-write) or damaged; walks
//! skip it and count it instead of failing. Traversal is iterative, depth-limited and
//! cycle-safe.

use std::collections::HashSet;

use bib_fs::{BibFsError, BlockDevice};

use crate::checksum::{verify_block, CsumType, Verify};
use crate::chunk::ChunkMap;
use crate::structs::{Header, Key, HEADER_SIZE, ITEM_SIZE, KEY_PTR_SIZE, MAX_LEVEL};
use crate::util::{corrupt, u32_at, u64_at};

/// Maximum number of nodes one walk visits.
pub const MAX_WALK_NODES: u64 = 1 << 24;
/// Errors kept per walk (the rest are only counted).
const MAX_KEPT_ERRORS: usize = 16;

/// What a tree block must look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeCheck {
    /// UUID carried by tree block headers.
    pub fsid: [u8; 16],
    /// Checksum algorithm.
    pub csum: CsumType,
    /// Tree block size.
    pub nodesize: u32,
    /// Verify checksums (unsupported algorithms are never verified).
    pub verify_csum: bool,
}

impl NodeCheck {
    /// Validates a raw block; returns its header.
    pub fn validate(&self, block: &[u8]) -> Result<Header, String> {
        if block.len() != self.nodesize as usize {
            return Err("short tree block".into());
        }
        let h = Header::parse(block).ok_or("tree block header truncated")?;
        if h.fsid != self.fsid {
            return Err("tree block belongs to another filesystem".into());
        }
        if self.verify_csum && verify_block(self.csum, block) == Verify::Bad {
            return Err(format!("tree block {} checksum mismatch", h.bytenr));
        }
        if h.level >= MAX_LEVEL {
            return Err(format!(
                "tree block {} level {} too high",
                h.bytenr, h.level
            ));
        }
        let room = (self.nodesize as usize).saturating_sub(HEADER_SIZE);
        let each = if h.level == 0 {
            ITEM_SIZE
        } else {
            KEY_PTR_SIZE
        };
        if (h.nritems as usize).saturating_mul(each) > room {
            return Err(format!("tree block {} has too many items", h.bytenr));
        }
        Ok(h)
    }
}

/// A key pointer of an interior node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPtr {
    /// First key of the child.
    pub key: Key,
    /// Logical address of the child.
    pub blockptr: u64,
    /// Generation of the child.
    pub generation: u64,
}

/// A validated tree block.
#[derive(Debug, Clone)]
pub struct Node {
    /// Its header.
    pub header: Header,
    /// The raw block.
    pub data: Vec<u8>,
}

impl Node {
    /// Wraps a validated block.
    pub fn new(header: Header, data: Vec<u8>) -> Self {
        Self { header, data }
    }

    /// The items of a leaf with their data. Items whose data falls outside the block
    /// are skipped.
    pub fn items(&self) -> Vec<(Key, &[u8])> {
        let mut out = Vec::new();
        if self.header.level != 0 {
            return out;
        }
        for i in 0..self.header.nritems as usize {
            let at = HEADER_SIZE + i * ITEM_SIZE;
            let (Some(key), Some(off), Some(size)) = (
                Key::parse(&self.data, at),
                u32_at(&self.data, at + 17),
                u32_at(&self.data, at + 21),
            ) else {
                break;
            };
            let start = HEADER_SIZE.saturating_add(off as usize);
            let Some(data) = self.data.get(start..start.saturating_add(size as usize)) else {
                continue;
            };
            out.push((key, data));
        }
        out
    }

    /// The key pointers of an interior node.
    pub fn key_ptrs(&self) -> Vec<KeyPtr> {
        let mut out = Vec::new();
        if self.header.level == 0 {
            return out;
        }
        for i in 0..self.header.nritems as usize {
            let at = HEADER_SIZE + i * KEY_PTR_SIZE;
            let (Some(key), Some(blockptr), Some(generation)) = (
                Key::parse(&self.data, at),
                u64_at(&self.data, at + 17),
                u64_at(&self.data, at + 25),
            ) else {
                break;
            };
            out.push(KeyPtr {
                key,
                blockptr,
                generation,
            });
        }
        out
    }
}

/// Where a tree starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootPtr {
    /// Logical address of the root block.
    pub bytenr: u64,
    /// Its level.
    pub level: u8,
    /// Its generation, when known (checked against the block).
    pub generation: Option<u64>,
}

/// Statistics of one walk.
#[derive(Debug, Clone, Default)]
pub struct WalkStats {
    /// Nodes read.
    pub nodes: u64,
    /// Nodes skipped as damaged or stale.
    pub damaged: u64,
    /// The first few problems.
    pub errors: Vec<String>,
    /// The walk was stopped by the caller.
    pub cancelled: bool,
}

impl WalkStats {
    fn fail(&mut self, msg: String) {
        self.damaged += 1;
        if self.errors.len() < MAX_KEPT_ERRORS {
            self.errors.push(msg);
        }
    }
}

/// Reads tree blocks through the chunk map.
#[derive(Clone, Copy)]
pub struct TreeReader<'a> {
    /// The device.
    pub dev: &'a dyn BlockDevice,
    /// Logical → physical map.
    pub map: &'a ChunkMap,
    /// Block validation rules.
    pub check: NodeCheck,
}

impl std::fmt::Debug for TreeReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeReader")
            .field("chunks", &self.map.len())
            .field("check", &self.check)
            .finish()
    }
}

impl<'a> TreeReader<'a> {
    /// A reader.
    pub fn new(dev: &'a dyn BlockDevice, map: &'a ChunkMap, check: NodeCheck) -> Self {
        Self { dev, map, check }
    }

    fn read_copy(&self, logical: u64, nodesize: u64) -> Vec<Result<Vec<u8>, String>> {
        let mut out = Vec::new();
        for copy in self.map.map_all(logical) {
            let mut buf = vec![0u8; nodesize as usize];
            if copy.len >= nodesize {
                out.push(
                    self.dev
                        .read_exact_at(copy.phys, &mut buf)
                        .map(|_| buf)
                        .map_err(|e| format!("read of tree block {logical}: {e}")),
                );
            }
        }
        if out.is_empty() {
            // The block straddles a stripe boundary (or is unmapped): stitch it together.
            match self.map.map_range(logical, nodesize) {
                Some(ranges) => {
                    let mut buf = Vec::with_capacity(nodesize as usize);
                    for r in ranges {
                        let mut part = vec![0u8; r.len as usize];
                        if let Err(e) = self.dev.read_exact_at(r.phys, &mut part) {
                            out.push(Err(format!("read of tree block {logical}: {e}")));
                            return out;
                        }
                        buf.extend_from_slice(&part);
                    }
                    out.push(Ok(buf));
                }
                None => out.push(Err(format!(
                    "tree block {logical} is not mapped by any chunk"
                ))),
            }
        }
        out
    }

    /// Reads and validates the block at `logical`, trying every mirror.
    pub fn read_node(
        &self,
        logical: u64,
        level: Option<u8>,
        generation: Option<u64>,
    ) -> Result<Node, BibFsError> {
        let nodesize = u64::from(self.check.nodesize);
        let mut last = format!("tree block {logical} unreadable");
        for attempt in self.read_copy(logical, nodesize) {
            let data = match attempt {
                Ok(d) => d,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let header = match self.check.validate(&data) {
                Ok(h) => h,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            if header.bytenr != logical {
                last = format!(
                    "tree block at {logical} claims address {} (stale)",
                    header.bytenr
                );
                continue;
            }
            if level.is_some_and(|l| l != header.level) {
                last = format!(
                    "tree block {logical} has level {}, expected {level:?}",
                    header.level
                );
                continue;
            }
            if generation.is_some_and(|g| g != header.generation) {
                last = format!(
                    "tree block {logical} has generation {}, expected {generation:?} (stale)",
                    header.generation
                );
                continue;
            }
            return Ok(Node::new(header, data));
        }
        Err(corrupt(last))
    }

    /// Visits every leaf item of the tree rooted at `root` in key order. Damaged or
    /// stale subtrees are skipped and counted; only an unreadable root is an error.
    /// `stop` is polled once per node.
    pub fn walk(
        &self,
        root: RootPtr,
        stop: &dyn Fn() -> bool,
        visit: &mut dyn FnMut(&Header, &Key, &[u8]),
    ) -> Result<WalkStats, BibFsError> {
        self.walk_filtered(root, stop, None, None, visit)
    }

    /// Like [`walk`](Self::walk), with optional Copy-on-Write subtree pruning (`skip_nodes`
    /// keyed by `(bytenr, generation)`) and a node callback `on_node(bytenr, generation)`.
    pub(crate) fn walk_filtered(
        &self,
        root: RootPtr,
        stop: &dyn Fn() -> bool,
        skip_nodes: Option<&HashSet<(u64, u64)>>,
        mut on_node: Option<&mut dyn FnMut(u64, u64)>,
        visit: &mut dyn FnMut(&Header, &Key, &[u8]),
    ) -> Result<WalkStats, BibFsError> {
        let mut stats = WalkStats::default();
        if let (Some(skip), Some(gen)) = (skip_nodes, root.generation) {
            if skip.contains(&(root.bytenr, gen)) {
                return Ok(stats);
            }
        }
        let root_node = self.read_node(root.bytenr, Some(root.level), root.generation)?;
        if let Some(skip) = skip_nodes {
            if skip.contains(&(root_node.header.bytenr, root_node.header.generation)) {
                return Ok(stats);
            }
        }
        let mut visited: HashSet<u64> = HashSet::new();
        visited.insert(root.bytenr);
        let mut stack: Vec<Result<Node, (u64, u8, u64)>> = vec![Ok(root_node)];
        while let Some(next) = stack.pop() {
            if stop() {
                stats.cancelled = true;
                break;
            }
            let node = match next {
                Ok(n) => n,
                Err((ptr, level, gen)) => match self.read_node(ptr, Some(level), Some(gen)) {
                    Ok(n) => n,
                    Err(e) => {
                        stats.fail(e.to_string());
                        continue;
                    }
                },
            };
            stats.nodes += 1;
            if stats.nodes > MAX_WALK_NODES {
                stats.fail("node limit reached".into());
                break;
            }
            if let Some(cb) = on_node.as_deref_mut() {
                cb(node.header.bytenr, node.header.generation);
            }
            if node.header.level == 0 {
                for (key, data) in node.items() {
                    visit(&node.header, &key, data);
                }
                continue;
            }
            let child_level = node.header.level - 1;
            for kp in node.key_ptrs().into_iter().rev() {
                if let Some(skip) = skip_nodes {
                    if skip.contains(&(kp.blockptr, kp.generation)) {
                        continue;
                    }
                }
                if !visited.insert(kp.blockptr) {
                    stats.fail(format!("tree block {} referenced twice", kp.blockptr));
                    continue;
                }
                stack.push(Err((kp.blockptr, child_level, kp.generation)));
            }
        }
        Ok(stats)
    }

    /// Adds the logical address of every block of the tree at `root` to `seen`, reading
    /// only interior nodes. Subtrees already in `seen` (shared with a tree recorded
    /// earlier, e.g. a snapshot) are not descended again.
    pub fn record_blocks(&self, root: RootPtr, seen: &mut HashSet<u64>, stop: &dyn Fn() -> bool) {
        if !seen.insert(root.bytenr) {
            return;
        }
        let mut stack = vec![(root.bytenr, root.level, root.generation)];
        let mut budget = MAX_WALK_NODES;
        while let Some((ptr, level, gen)) = stack.pop() {
            if level == 0 || stop() || budget == 0 {
                continue;
            }
            budget -= 1;
            let Ok(node) = self.read_node(ptr, Some(level), gen) else {
                continue;
            };
            for kp in node.key_ptrs() {
                if seen.insert(kp.blockptr) {
                    stack.push((kp.blockptr, level - 1, Some(kp.generation)));
                }
            }
        }
    }
}
