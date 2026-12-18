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
use crate::chunk::{ChunkMap, MultiDevice};
use crate::structs::corrupt;
use crate::structs::{Header, Key, HEADER_SIZE, ITEM_SIZE, KEY_PTR_SIZE, MAX_LEVEL};
use bib_io::bytes::{try_le32 as u32_at, try_le64 as u64_at};

/// Maximum number of nodes one walk visits.
pub const MAX_WALK_NODES: u64 = 1 << 24;
/// Nodes of one tree level read and visited together: sorted by physical address and
/// physically contiguous blocks coalesced into single reads.
const WALK_WINDOW: usize = 512;
/// Largest coalesced read of contiguous tree blocks.
const MAX_RUN_BYTES: u64 = 8 << 20;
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
    /// The walk stopped at [`MAX_WALK_NODES`]: the rest of the tree was not visited.
    pub capped: bool,
}

impl WalkStats {
    fn fail(&mut self, msg: String) {
        self.damaged += 1;
        if self.errors.len() < MAX_KEPT_ERRORS {
            self.errors.push(msg);
        }
    }
}

/// Reads tree blocks through the chunk map (single-device or across a [`MultiDevice`]
/// pool with mirror failover and RAID5 / RAID6 parity reconstruction).
#[derive(Clone, Copy)]
pub struct TreeReader<'a> {
    /// The primary device.
    pub dev: &'a dyn BlockDevice,
    /// Optional multi-device pool (when `Some`, reads across all attached members).
    devices: Option<&'a MultiDevice>,
    /// Logical → physical map.
    pub map: &'a ChunkMap,
    /// Block validation rules.
    pub check: NodeCheck,
}

impl std::fmt::Debug for TreeReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeReader")
            .field("chunks", &self.map.len())
            .field("multi_device", &self.devices.is_some())
            .field("check", &self.check)
            .finish()
    }
}

impl<'a> TreeReader<'a> {
    /// A single-device reader.
    pub fn new(dev: &'a dyn BlockDevice, map: &'a ChunkMap, check: NodeCheck) -> Self {
        Self {
            dev,
            devices: None,
            map,
            check,
        }
    }

    /// A multi-device reader that resolves mirrors and RAID5 / RAID6 parity across
    /// every member device attached in `devices`.
    pub fn new_multi(
        dev: &'a dyn BlockDevice,
        devices: &'a MultiDevice,
        map: &'a ChunkMap,
        check: NodeCheck,
    ) -> Self {
        Self {
            dev,
            devices: Some(devices),
            map,
            check,
        }
    }

    /// Validates a raw block slice for `logical` without taking ownership.
    fn accept_slice(
        &self,
        data: &[u8],
        logical: u64,
        level: Option<u8>,
        generation: Option<u64>,
    ) -> Result<Header, String> {
        let header = self.check.validate(data)?;
        if header.bytenr != logical {
            return Err(format!(
                "tree block at {logical} claims address {} (stale)",
                header.bytenr
            ));
        }
        if level.is_some_and(|l| l != header.level) {
            return Err(format!(
                "tree block {logical} has level {}, expected {level:?}",
                header.level
            ));
        }
        if generation.is_some_and(|g| g != header.generation) {
            return Err(format!(
                "tree block {logical} has generation {}, expected {generation:?} (stale)",
                header.generation
            ));
        }
        Ok(header)
    }

    /// Validates a block image read for `logical` (see [`read_node`](Self::read_node)).
    fn accept(
        &self,
        data: Vec<u8>,
        logical: u64,
        level: Option<u8>,
        generation: Option<u64>,
    ) -> Result<Node, String> {
        let header = self.accept_slice(&data, logical, level, generation)?;
        Ok(Node::new(header, data))
    }

    /// The `(devid, offset)` of the first readable copy of the block at `logical` (where
    /// a walk reads it), when the whole block lies in one stripe.
    fn first_copy(&self, logical: u64, nodesize: u64) -> Option<(u64, u64)> {
        if let Some(devices) = self.devices {
            self.map
                .map_all_devices(logical)
                .into_iter()
                .find(|c| c.len >= nodesize && devices.device(c.devid).is_some())
                .map(|c| (c.devid, c.phys))
        } else {
            self.map
                .map_all(logical)
                .into_iter()
                .find(|c| c.len >= nodesize)
                .map(|c| (0, c.phys))
        }
    }

    /// Reads and validates the block at `logical`, one mirror at a time: copy 0 first,
    /// the next copy (or RAID5/RAID6 parity reconstruction) only when a copy cannot be
    /// read or fails validation (a DUP or RAID1 block costs one read, not one per copy).
    /// Copies before `from` are skipped (already tried by the caller).
    fn read_node_from(
        &self,
        logical: u64,
        level: Option<u8>,
        generation: Option<u64>,
        from: usize,
    ) -> Result<Node, BibFsError> {
        let nodesize = u64::from(self.check.nodesize);
        let mut last = format!("tree block {logical} unreadable");
        let mut whole = false;

        if let Some(devices) = self.devices {
            let all_copies = self.map.map_all_devices(logical);
            let attached_copies: Vec<_> = all_copies
                .iter()
                .copied()
                .filter(|c| c.len >= nodesize && devices.device(c.devid).is_some())
                .collect();
            whole |= all_copies.iter().any(|c| c.len >= nodesize);
            for copy in attached_copies.into_iter().skip(from) {
                let Some(dev) = devices.device(copy.devid) else {
                    continue;
                };
                let mut buf = vec![0u8; nodesize as usize];
                if let Err(e) = dev.read_exact_at(copy.phys, &mut buf) {
                    last = format!("read of tree block {logical} on devid {}: {e}", copy.devid);
                    continue;
                }
                match self.accept(buf, logical, level, generation) {
                    Ok(n) => return Ok(n),
                    Err(e) => last = e,
                }
            }
            // Mirror copies exhausted (missing disk, I/O error, or corrupt copy):
            // attempt RAID5/RAID6 parity reconstruction with full block validation.
            if let Some(row) = self.map.parity_row(logical) {
                if row.parity.len >= nodesize {
                    let mut buf = vec![0u8; nodesize as usize];
                    let valid =
                        |cand: &[u8]| self.accept_slice(cand, logical, level, generation).is_ok();
                    if devices.rebuild_from_parity_verified(&row, &mut buf, Some(&valid))? {
                        match self.accept(buf, logical, level, generation) {
                            Ok(n) => return Ok(n),
                            Err(e) => last = e,
                        }
                    }
                }
            }
            if !whole && from == 0 {
                // Block straddles a stripe boundary (or is unmapped): stitch across pool.
                let mut buf = vec![0u8; nodesize as usize];
                let valid =
                    |cand: &[u8]| self.accept_slice(cand, logical, level, generation).is_ok();
                match devices.read_logical_verified(self.map, logical, &mut buf, &valid) {
                    Ok(()) => match self.accept(buf, logical, level, generation) {
                        Ok(n) => return Ok(n),
                        Err(e) => last = e,
                    },
                    Err(e) => last = format!("read of tree block {logical}: {e}"),
                }
            }
            return Err(corrupt(last));
        }

        let copies: Vec<_> = self
            .map
            .map_all(logical)
            .into_iter()
            .filter(|c| c.len >= nodesize)
            .collect();
        whole |= !copies.is_empty();
        for copy in copies.into_iter().skip(from) {
            let mut buf = vec![0u8; nodesize as usize];
            if let Err(e) = self.dev.read_exact_at(copy.phys, &mut buf) {
                last = format!("read of tree block {logical}: {e}");
                continue;
            }
            match self.accept(buf, logical, level, generation) {
                Ok(n) => return Ok(n),
                Err(e) => last = e,
            }
        }
        if !whole && from == 0 {
            // The block straddles a stripe boundary (or is unmapped): stitch it together.
            match self.map.map_range(logical, nodesize) {
                Some(ranges) => {
                    let mut buf = Vec::with_capacity(nodesize as usize);
                    for r in ranges {
                        let mut part = vec![0u8; r.len as usize];
                        if let Err(e) = self.dev.read_exact_at(r.phys, &mut part) {
                            return Err(corrupt(format!("read of tree block {logical}: {e}")));
                        }
                        buf.extend_from_slice(&part);
                    }
                    match self.accept(buf, logical, level, generation) {
                        Ok(n) => return Ok(n),
                        Err(e) => last = e,
                    }
                }
                None => last = format!("tree block {logical} is not mapped by any chunk"),
            }
        }
        Err(corrupt(last))
    }

    /// Reads and validates the block at `logical`, trying its mirrors lazily (see
    /// [`read_node_from`](Self::read_node_from)).
    pub fn read_node(
        &self,
        logical: u64,
        level: Option<u8>,
        generation: Option<u64>,
    ) -> Result<Node, BibFsError> {
        self.read_node_from(logical, level, generation, 0)
    }

    /// Descends `root` to the leaf whose key range can contain `target` (the rightmost
    /// branch with first key `<= target`). Bounded by [`MAX_LEVEL`] and cycle-safe.
    pub fn lookup_leaf_floor(
        &self,
        root: RootPtr,
        target: Key,
    ) -> Result<Option<Node>, BibFsError> {
        let mut cur_bytenr = root.bytenr;
        let mut cur_level = Some(root.level);
        let mut cur_gen = root.generation;
        let mut seen = HashSet::new();
        for _ in 0..=usize::from(MAX_LEVEL) {
            if !seen.insert(cur_bytenr) {
                return Ok(None);
            }
            let node = self.read_node(cur_bytenr, cur_level, cur_gen)?;
            if node.header.level == 0 {
                return Ok(Some(node));
            }
            let ptrs = node.key_ptrs();
            if ptrs.is_empty() {
                return Ok(None);
            }
            let idx = ptrs
                .partition_point(|kp| kp.key <= target)
                .saturating_sub(1);
            let Some(kp) = ptrs.get(idx) else {
                return Ok(None);
            };
            cur_bytenr = kp.blockptr;
            cur_level = Some(node.header.level - 1);
            cur_gen = Some(kp.generation);
        }
        Ok(None)
    }

    /// Reads a window of blocks `(logical, level, generation)`: first copies sorted by
    /// `(devid, offset)`, physically contiguous ones on the same device in one read; a
    /// block whose first copy fails validation falls back to [`read_node_from`] (other
    /// mirrors or RAID5/RAID6 parity). Results are in the order of `want`.
    fn read_window(&self, want: &[(u64, u8, u64)]) -> Vec<Result<Node, BibFsError>> {
        let nodesize = u64::from(self.check.nodesize);
        let mut out: Vec<Option<Result<Node, BibFsError>>> = want.iter().map(|_| None).collect();
        let mut placed: Vec<(u64, u64, usize)> = Vec::new();
        for (i, &(logical, _, _)) in want.iter().enumerate() {
            match self.first_copy(logical, nodesize) {
                Some((devid, p)) => placed.push((devid, p, i)),
                None => {
                    if let Some(slot) = out.get_mut(i) {
                        let &(l, lv, g) = want.get(i).unwrap_or(&(logical, 0, 0));
                        *slot = Some(self.read_node(l, Some(lv), Some(g)));
                    }
                }
            }
        }
        placed.sort_unstable();
        let mut k = 0usize;
        while let Some(&(devid, first, _)) = placed.get(k) {
            let mut j = k + 1;
            while let (Some(&(prev_dev, prev, _)), Some(&(next_dev, next, _))) =
                (placed.get(j - 1), placed.get(j))
            {
                if prev_dev != next_dev
                    || prev.checked_add(nodesize) != Some(next)
                    || next.saturating_sub(first).saturating_add(nodesize) > MAX_RUN_BYTES
                {
                    break;
                }
                j += 1;
            }
            let run = placed.get(k..j).unwrap_or_default();
            let len = (run.len() as u64).saturating_mul(nodesize);
            let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
            let run_dev: Option<&dyn BlockDevice> = match self.devices {
                Some(devs) => devs.device(devid).map(|d| d.as_ref()),
                None => Some(self.dev),
            };
            let read_ok =
                run.len() > 1 && run_dev.is_some_and(|d| d.read_exact_at(first, &mut buf).is_ok());
            for (n, &(_, _, i)) in run.iter().enumerate() {
                let Some(&(logical, level, gen)) = want.get(i) else {
                    continue;
                };
                let got = if read_ok {
                    let at = n * nodesize as usize;
                    let image = buf
                        .get(at..at + nodesize as usize)
                        .unwrap_or_default()
                        .to_vec();
                    match self.accept(image, logical, Some(level), Some(gen)) {
                        Ok(node) => Ok(node),
                        // Copy 0 is stale or damaged: try the other mirrors or parity.
                        Err(_) => self.read_node_from(logical, Some(level), Some(gen), 1),
                    }
                } else {
                    self.read_node(logical, Some(level), Some(gen))
                };
                if let Some(slot) = out.get_mut(i) {
                    *slot = Some(got);
                }
            }
            k = j;
        }
        out.into_iter()
            .map(|r| r.unwrap_or_else(|| Err(corrupt("tree block not read"))))
            .collect()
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
        // Breadth-first, one level at a time, each level in key order. A level is read
        // in windows whose blocks are fetched in physical order with contiguous
        // blocks coalesced, then processed in key order (so leaf items are still
        // visited in key order).
        let mut level_nodes: Vec<Result<Node, BibFsError>> = vec![Ok(root_node)];
        let mut pending: Vec<(u64, u8, u64)> = Vec::new();
        loop {
            let mut next: Vec<(u64, u8, u64)> = Vec::new();
            let mut todo = std::mem::take(&mut level_nodes).into_iter();
            let mut queue = pending.chunks(WALK_WINDOW);
            loop {
                let batch: Vec<Result<Node, BibFsError>> = match todo.next() {
                    Some(n) => vec![n],
                    None => match queue.next() {
                        Some(w) => self.read_window(w),
                        None => break,
                    },
                };
                for node in batch {
                    if stop() {
                        stats.cancelled = true;
                        return Ok(stats);
                    }
                    let node = match node {
                        Ok(n) => n,
                        Err(e) => {
                            stats.fail(e.to_string());
                            continue;
                        }
                    };
                    stats.nodes += 1;
                    if stats.nodes > MAX_WALK_NODES {
                        stats.capped = true;
                        stats.fail(format!(
                            "node limit of {MAX_WALK_NODES} reached; the rest of the tree is \
                             not listed"
                        ));
                        return Ok(stats);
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
                    for kp in node.key_ptrs() {
                        if let Some(skip) = skip_nodes {
                            if skip.contains(&(kp.blockptr, kp.generation)) {
                                continue;
                            }
                        }
                        if !visited.insert(kp.blockptr) {
                            stats.fail(format!("tree block {} referenced twice", kp.blockptr));
                            continue;
                        }
                        next.push((kp.blockptr, child_level, kp.generation));
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            pending = next;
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
