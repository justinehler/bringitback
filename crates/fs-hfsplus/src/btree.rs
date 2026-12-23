//! Generic big-endian HFS+ B-tree reader (TN1150, "B-Trees"), shared by the catalog,
//! extents overflow and attributes files.
//!
//! Every node is bounds-checked: record offsets must be increasing and inside the node,
//! traversal is limited in depth and node count, and cycles (a node reached twice) are
//! detected and skipped.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{read_from_extents, BibFsError, ExtentRun};
use bib_io::BlockDevice;

use crate::bytes::{be16, be32};

/// Visitor of [`BTree::for_each_node`]: node number and bytes; `Ok(false)` stops.
pub type NodeVisitor<'a> = dyn FnMut(u32, &[u8]) -> Result<bool, BibFsError> + 'a;

type NodeVisit<'a> = &'a mut dyn FnMut(u32, Result<&[u8], BibFsError>) -> Result<bool, BibFsError>;

/// Node descriptor size.
pub const NODE_DESC_SIZE: usize = 14;
/// Leaf node kind.
pub const KIND_LEAF: i8 = -1;
/// Index node kind.
pub const KIND_INDEX: i8 = 0;
/// Header node kind.
pub const KIND_HEADER: i8 = 1;
/// Map node kind.
pub const KIND_MAP: i8 = 2;
/// Deepest tree we follow.
pub const MAX_DEPTH: usize = 16;
/// Header attribute: keys use a 16-bit length.
pub const ATTR_BIG_KEYS: u32 = 2;
/// Header attribute: index keys are variable length.
pub const ATTR_VARIABLE_INDEX_KEYS: u32 = 4;
/// Largest node size we accept.
pub const MAX_NODE_SIZE: u32 = 32_768;

/// The 14-byte node descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeDesc {
    /// Next node of the same kind and height.
    pub flink: u32,
    /// Previous node.
    pub blink: u32,
    /// Node kind ([`KIND_LEAF`], ...).
    pub kind: i8,
    /// Height (1 for leaves).
    pub height: u8,
    /// Number of records.
    pub num_records: u16,
}

impl NodeDesc {
    /// Parses the descriptor at the start of `b`.
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            flink: be32(b, 0)?,
            blink: be32(b, 4)?,
            kind: i8::from_be_bytes([*b.get(8)?]),
            height: *b.get(9)?,
            num_records: be16(b, 10)?,
        })
    }
}

/// A parsed node: descriptor plus validated record boundaries.
#[derive(Debug, Clone)]
pub struct Node<'a> {
    /// The raw node.
    pub bytes: &'a [u8],
    /// Descriptor.
    pub desc: NodeDesc,
    /// Record start offsets, plus the free-space offset as the last element.
    pub offsets: Vec<usize>,
}

impl<'a> Node<'a> {
    /// Parses and validates a node of `bytes.len()` bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        let size = bytes.len();
        let desc = NodeDesc::parse(bytes).ok_or("node too small")?;
        if !(KIND_LEAF..=KIND_MAP).contains(&desc.kind) {
            return Err(format!("bad node kind {}", desc.kind));
        }
        let n = usize::from(desc.num_records);
        let table = 2 * (n + 1);
        if NODE_DESC_SIZE + table > size {
            return Err(format!("{n} records do not fit in a {size}-byte node"));
        }
        let table_start = size - table;
        let mut offsets = Vec::with_capacity(n + 1);
        for i in 0..=n {
            let o = usize::from(be16(bytes, size - 2 * (i + 1)).ok_or("offset table")?);
            offsets.push(o);
        }
        let mut prev = NODE_DESC_SIZE;
        for (i, &o) in offsets.iter().enumerate() {
            if (i == 0 && o != NODE_DESC_SIZE) || o < prev || o > table_start {
                return Err(format!("record offset {o} out of order"));
            }
            prev = o;
        }
        Ok(Self {
            bytes,
            desc,
            offsets,
        })
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// `true` with no records.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Raw bytes of record `i`.
    pub fn record(&self, i: usize) -> Option<&'a [u8]> {
        let a = *self.offsets.get(i)?;
        let b = *self.offsets.get(i + 1)?;
        self.bytes.get(a..b)
    }

    /// The unused bytes between the last record and the offset table (where deleted
    /// records may survive).
    pub fn slack(&self) -> (usize, &'a [u8]) {
        let free = self.offsets.last().copied().unwrap_or(NODE_DESC_SIZE);
        let end = self.bytes.len().saturating_sub(2 * self.offsets.len());
        (free, self.bytes.get(free..end).unwrap_or_default())
    }
}

/// Splits a classic HFS keyed record into `(key, data)`. `key` includes its 8-bit
/// length field; data starts at the next even offset (index keys are padded to the
/// maximum key length and carry that length, so the same rule holds for index nodes).
pub fn split_record_classic(rec: &[u8]) -> Option<(&[u8], &[u8])> {
    let key_end = 1 + usize::from(*rec.first()?);
    let data_start = key_end + (key_end & 1);
    Some((rec.get(..key_end)?, rec.get(data_start..)?))
}

/// Splits a keyed record into `(key, data)`. `key` includes its 16-bit length field;
/// `fixed_key_len` forces the index-key size of trees without variable index keys.
pub fn split_record(rec: &[u8], fixed_key_len: Option<usize>) -> Option<(&[u8], &[u8])> {
    let kl = match fixed_key_len {
        Some(k) => k,
        None => usize::from(be16(rec, 0)?),
    };
    let key_end = 2 + kl;
    let data_start = key_end + (key_end & 1);
    Some((rec.get(..key_end)?, rec.get(data_start..)?))
}

/// `BTHeaderRec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeaderRec {
    /// Tree depth.
    pub depth: u16,
    /// Root node number (0 for an empty tree).
    pub root: u32,
    /// Leaf records.
    pub leaf_records: u32,
    /// First leaf node.
    pub first_leaf: u32,
    /// Last leaf node.
    pub last_leaf: u32,
    /// Node size in bytes.
    pub node_size: u16,
    /// Maximum key length.
    pub max_key_len: u16,
    /// Nodes in the tree file.
    pub total_nodes: u32,
    /// Free nodes.
    pub free_nodes: u32,
    /// Tree type (0 for HFS+ trees).
    pub btree_type: u8,
    /// Key compare type (catalog of HFSX: `0xCF` case folding, `0xBC` binary).
    pub key_compare_type: u8,
    /// Attribute bits.
    pub attributes: u32,
}

impl HeaderRec {
    /// Parses the header record (record 0 of node 0).
    pub fn parse(r: &[u8]) -> Option<Self> {
        Some(Self {
            depth: be16(r, 0)?,
            root: be32(r, 2)?,
            leaf_records: be32(r, 6)?,
            first_leaf: be32(r, 10)?,
            last_leaf: be32(r, 14)?,
            node_size: be16(r, 18)?,
            max_key_len: be16(r, 20)?,
            total_nodes: be32(r, 22)?,
            free_nodes: be32(r, 26)?,
            btree_type: *r.get(36)?,
            key_compare_type: *r.get(37)?,
            attributes: be32(r, 38)?,
        })
    }

    /// Basic sanity checks.
    pub fn validate(&self) -> Result<(), String> {
        let ns = u32::from(self.node_size);
        if !(512..=MAX_NODE_SIZE).contains(&ns) || !ns.is_power_of_two() {
            return Err(format!("bad node size {ns}"));
        }
        if self.total_nodes == 0 || self.free_nodes > self.total_nodes {
            return Err("bad node counts".into());
        }
        if self.root >= self.total_nodes || usize::from(self.depth) > MAX_DEPTH {
            return Err("bad root or depth".into());
        }
        Ok(())
    }
}

/// Replacement node contents keyed by node number (a journal transaction's view).
pub type Overlay = Arc<HashMap<u32, Arc<[u8]>>>;

/// A B-tree file: its content extents and its header.
#[derive(Clone)]
pub struct BTree {
    dev: Arc<dyn BlockDevice>,
    extents: Arc<Vec<ExtentRun>>,
    size: u64,
    /// The tree header.
    pub header: HeaderRec,
    overlay: Option<Overlay>,
    /// Classic HFS tree: 8-bit key lengths.
    classic: bool,
}

impl std::fmt::Debug for BTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BTree")
            .field("size", &self.size)
            .field("header", &self.header)
            .finish()
    }
}

fn corrupt(s: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(s.into())
}

impl BTree {
    /// Opens the tree stored in `extents` (`size` bytes), optionally viewed through an
    /// overlay of replacement nodes.
    pub fn open(
        dev: Arc<dyn BlockDevice>,
        extents: Arc<Vec<ExtentRun>>,
        size: u64,
        overlay: Option<Overlay>,
    ) -> Result<Self, BibFsError> {
        Self::open_inner(dev, extents, size, overlay, false)
    }

    /// Opens a classic HFS (Mac OS Standard) tree: 512-byte nodes whose keys carry an
    /// 8-bit length.
    pub fn open_classic(
        dev: Arc<dyn BlockDevice>,
        extents: Arc<Vec<ExtentRun>>,
        size: u64,
    ) -> Result<Self, BibFsError> {
        Self::open_inner(dev, extents, size, None, true)
    }

    fn open_inner(
        dev: Arc<dyn BlockDevice>,
        extents: Arc<Vec<ExtentRun>>,
        size: u64,
        overlay: Option<Overlay>,
        classic: bool,
    ) -> Result<Self, BibFsError> {
        let head = match overlay.as_ref().and_then(|o| o.get(&0)) {
            Some(n) => n.to_vec(),
            None => {
                let mut b = vec![0u8; 512];
                let n = read_from_extents(dev.as_ref(), &extents, size, 0, &mut b)?;
                b.truncate(n);
                b
            }
        };
        let rec = head
            .get(NODE_DESC_SIZE..)
            .ok_or_else(|| corrupt("B-tree header node truncated"))?;
        let desc = NodeDesc::parse(&head).ok_or_else(|| corrupt("B-tree header node"))?;
        if desc.kind != KIND_HEADER {
            return Err(corrupt(format!("node 0 has kind {}", desc.kind)));
        }
        let header = HeaderRec::parse(rec).ok_or_else(|| corrupt("B-tree header record"))?;
        header.validate().map_err(corrupt)?;
        // Nothing past the last mapped byte of the file can hold a node: a fork size
        // (and header node count) claiming far more than the extents map does not make
        // node sweeps walk billions of empty slots.
        let mapped_end = extents
            .iter()
            .filter(|e| e.phys_offset.is_some())
            .map(ExtentRun::logical_end)
            .max()
            .unwrap_or(0);
        let size = size.min(mapped_end);
        Ok(Self {
            dev,
            extents,
            size,
            header,
            overlay,
            classic,
        })
    }

    /// `true` for a classic HFS tree (8-bit key lengths).
    pub fn is_classic(&self) -> bool {
        self.classic
    }

    /// Splits a record of this tree into `(key, data)`; `index` selects the index-node
    /// key layout.
    pub fn split<'r>(&self, rec: &'r [u8], index: bool) -> Option<(&'r [u8], &'r [u8])> {
        if self.classic {
            split_record_classic(rec)
        } else if index {
            split_record(rec, self.fixed_index_key())
        } else {
            split_record(rec, None)
        }
    }

    /// Node size in bytes.
    pub fn node_size(&self) -> usize {
        usize::from(self.header.node_size)
    }

    /// The tree file's extents.
    pub fn extents(&self) -> &[ExtentRun] {
        &self.extents
    }

    /// Number of node slots in the file.
    pub fn node_slots(&self) -> u32 {
        let by_size = self.size / u64::from(self.header.node_size);
        u32::try_from(by_size)
            .unwrap_or(u32::MAX)
            .min(self.header.total_nodes)
    }

    /// First node at or after `n` (below [`node_slots`](Self::node_slots)) that the
    /// tree file maps to the device or the overlay replaces; `None` past the last one.
    /// Nodes in holes of the file read as zeros and hold nothing.
    pub fn next_mapped_node(&self, n: u32) -> Option<u32> {
        let slots = self.node_slots();
        let ns = self.node_size() as u64;
        if n >= slots || ns == 0 {
            return None;
        }
        let off = u64::from(n) * ns;
        let mapped = self
            .extents
            .iter()
            .filter(|e| e.phys_offset.is_some() && e.logical_end() > off && e.len > 0)
            .map(|e| e.logical_offset.max(off) / ns)
            .min()
            .and_then(|m| u32::try_from(m).ok());
        let replaced = self
            .overlay
            .as_ref()
            .and_then(|o| o.keys().copied().filter(|&k| k >= n).min());
        [mapped, replaced]
            .into_iter()
            .flatten()
            .min()
            .filter(|&m| m < slots)
    }

    /// The device holding the tree.
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// The same tree viewed through `overlay`.
    pub fn with_overlay(&self, overlay: Option<Overlay>) -> Result<Self, BibFsError> {
        Self::open_inner(
            Arc::clone(&self.dev),
            Arc::clone(&self.extents),
            self.size,
            overlay,
            self.classic,
        )
    }

    /// Reads node `n` (unparsed).
    pub fn read_node(&self, n: u32) -> Result<Arc<[u8]>, BibFsError> {
        if let Some(b) = self.overlay.as_ref().and_then(|o| o.get(&n)) {
            return Ok(Arc::clone(b));
        }
        if n >= self.node_slots() {
            return Err(corrupt(format!("node {n} beyond the tree file")));
        }
        let ns = self.node_size();
        let mut b = vec![0u8; ns];
        let got = read_from_extents(
            self.dev.as_ref(),
            &self.extents,
            self.size,
            u64::from(n) * ns as u64,
            &mut b,
        )?;
        if got != ns {
            return Err(corrupt(format!("node {n} truncated")));
        }
        Ok(b.into())
    }

    /// Device byte offset of node `n`, if it lies in one extent.
    pub fn node_phys(&self, n: u32) -> Option<u64> {
        let off = u64::from(n) * self.node_size() as u64;
        let e = self
            .extents
            .iter()
            .find(|e| off >= e.logical_offset && off < e.logical_end())?;
        e.phys_offset?.checked_add(off - e.logical_offset)
    }

    /// Node number stored at device byte `phys`, if `phys` starts a node of this file.
    pub fn node_at_phys(&self, phys: u64) -> Option<u32> {
        let ns = self.node_size() as u64;
        for e in self.extents.iter() {
            let p = e.phys_offset?;
            if phys >= p && phys < p.saturating_add(e.len) {
                let logical = e.logical_offset + (phys - p);
                if logical.is_multiple_of(ns) {
                    return u32::try_from(logical / ns).ok();
                }
                return None;
            }
        }
        None
    }

    /// Fixed index-key length for trees without variable index keys.
    pub fn fixed_index_key(&self) -> Option<usize> {
        (self.header.attributes & ATTR_VARIABLE_INDEX_KEYS == 0)
            .then_some(usize::from(self.header.max_key_len))
    }

    /// Leaf node numbers reachable from the root (index traversal) or along the leaf
    /// chain. Damaged nodes are reported in `warnings`.
    ///
    /// Each level of the index is read in coalesced chunks so leaves are read once in
    /// ascending node order; the leaf-chain walk only reads leaves the index did not
    /// reach.
    pub fn leaf_nodes(&self, warnings: &mut Vec<String>) -> Vec<u32> {
        self.for_each_leaf(warnings, &mut |_, _| Ok(true))
            .unwrap_or_default()
    }

    /// Visits every leaf node reachable from the root (index traversal) or along the
    /// leaf chain, reading each level in coalesced chunks so each leaf is read once.
    /// Returns the visited leaf node numbers and appends structural warnings to
    /// `warnings`. Stops early when `f` returns `Ok(false)` (or an error).
    pub fn for_each_leaf(
        &self,
        warnings: &mut Vec<String>,
        f: &mut NodeVisitor<'_>,
    ) -> Result<Vec<u32>, BibFsError> {
        let mut seen = HashSet::new();
        let mut leaves = Vec::new();
        let mut flinks = HashMap::new();
        let limit = self.node_slots() as usize;
        let mut stopped = false;

        if self.header.root != 0 || self.header.depth > 0 {
            let mut frontier = vec![self.header.root];
            let frontier_cap = limit.saturating_mul(2).max(1024);
            for depth in 0..=MAX_DEPTH {
                if frontier.is_empty() || stopped {
                    break;
                }
                let mut level = Vec::with_capacity(frontier.len());
                for n in frontier {
                    if seen.len() > limit {
                        break;
                    }
                    if !seen.insert(n) {
                        warnings.push(format!("B-tree node {n} reached twice"));
                        continue;
                    }
                    level.push(n);
                }
                if level.is_empty() {
                    break;
                }
                let mut next_frontier = Vec::new();
                self.for_each_selected_node_inner(&level, &mut |n, res| {
                    let bytes = match res {
                        Ok(b) => b,
                        Err(e) => {
                            warnings.push(format!("B-tree node {n}: {e}"));
                            return Ok(true);
                        }
                    };
                    let node = match Node::parse(bytes) {
                        Ok(x) => x,
                        Err(e) => {
                            warnings.push(format!("B-tree node {n}: {e}"));
                            return Ok(true);
                        }
                    };
                    match node.desc.kind {
                        KIND_LEAF => {
                            leaves.push(n);
                            flinks.insert(n, node.desc.flink);
                            if !f(n, bytes)? {
                                stopped = true;
                                return Ok(false);
                            }
                        }
                        KIND_INDEX => {
                            if depth < MAX_DEPTH {
                                for i in 0..node.len() {
                                    let Some((_, data)) =
                                        node.record(i).and_then(|r| self.split(r, true))
                                    else {
                                        warnings
                                            .push(format!("B-tree node {n}: bad index record {i}"));
                                        continue;
                                    };
                                    if let Some(child) = be32(data, 0) {
                                        if next_frontier.len() <= frontier_cap {
                                            next_frontier.push(child);
                                        }
                                    }
                                }
                            }
                        }
                        k => warnings.push(format!("B-tree node {n}: unexpected kind {k} in tree")),
                    }
                    Ok(true)
                })?;
                frontier = next_frontier;
            }
        }

        // Follow the leaf chain too: it reaches leaves behind a damaged index node.
        let mut n = self.header.first_leaf;
        let mut steps = 0usize;
        let mut chain_seen = HashSet::new();
        while !stopped && n != 0 && steps < limit && chain_seen.insert(n) {
            steps += 1;
            if let Some(&next) = flinks.get(&n) {
                n = next;
                continue;
            }
            let Ok(bytes) = self.read_node(n) else { break };
            let Ok(node) = Node::parse(&bytes) else { break };
            if node.desc.kind != KIND_LEAF {
                break;
            }
            if seen.insert(n) {
                leaves.push(n);
                if !f(n, &bytes)? {
                    break;
                }
            }
            n = node.desc.flink;
        }
        Ok(leaves)
    }

    /// Calls `f(n, bytes)` for every unique node in `nodes` (in ascending node order),
    /// coalescing nearby nodes into sequential reads of up to 1 MiB (nodes replaced by
    /// the overlay are taken from it). Nodes that cannot be read are skipped; a chunk
    /// that fails to read is retried node by node. Stops early when `f` returns `false`.
    pub fn for_each_selected_node(
        &self,
        nodes: &[u32],
        f: &mut NodeVisitor<'_>,
    ) -> Result<(), BibFsError> {
        self.for_each_selected_node_inner(nodes, &mut |n, res| match res {
            Ok(b) => f(n, b),
            Err(_) => Ok(true),
        })
    }

    fn for_each_selected_node_inner(
        &self,
        nodes: &[u32],
        f: NodeVisit<'_>,
    ) -> Result<(), BibFsError> {
        const CHUNK_BYTES: usize = 1 << 20;
        const MAX_GAP_BYTES: usize = 64 << 10;
        let ns = self.node_size();
        if ns == 0 || nodes.is_empty() {
            return Ok(());
        }
        let mut sorted: Vec<u32> = nodes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let slots = self.node_slots();
        let max_per = (CHUNK_BYTES / ns).max(1) as u32;
        let max_gap = (MAX_GAP_BYTES / ns).max(1) as u32;
        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while let Some(&first) = sorted.get(i) {
            if first >= slots {
                let res = match self.overlay.as_ref().and_then(|o| o.get(&first)) {
                    Some(b) => f(first, Ok(b))?,
                    None => f(
                        first,
                        Err(corrupt(format!("node {first} beyond the tree file"))),
                    )?,
                };
                if !res {
                    return Ok(());
                }
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while let Some(&next) = sorted.get(j) {
                if next >= slots {
                    break;
                }
                let prev = sorted.get(j - 1).copied().unwrap_or(first);
                let gap = next.saturating_sub(prev.saturating_add(1));
                let span_nodes = next.saturating_sub(first).saturating_add(1);
                if gap <= max_gap && span_nodes <= max_per {
                    j += 1;
                } else {
                    break;
                }
            }
            let group = sorted.get(i..j).unwrap_or_default();
            if let Some(ov) = self.overlay.as_ref() {
                if group.iter().all(|id| ov.contains_key(id)) {
                    for &id in group {
                        if let Some(b) = ov.get(&id) {
                            if !f(id, Ok(b))? {
                                return Ok(());
                            }
                        }
                    }
                    i = j;
                    continue;
                }
            }
            let last = group.last().copied().unwrap_or(first);
            let count = last.saturating_sub(first).saturating_add(1);
            let Some(len) = usize::try_from(count).ok().and_then(|c| c.checked_mul(ns)) else {
                i = j;
                continue;
            };
            if buf.len() < len {
                buf.resize(len, 0);
            }
            let chunk = buf.get_mut(..len).unwrap_or_default();
            let whole = read_from_extents(
                self.dev.as_ref(),
                &self.extents,
                self.size,
                u64::from(first) * ns as u64,
                chunk,
            )
            .is_ok_and(|got| got == len);
            for &id in group {
                if let Some(b) = self.overlay.as_ref().and_then(|o| o.get(&id)) {
                    if !f(id, Ok(b))? {
                        return Ok(());
                    }
                    continue;
                }
                if whole {
                    let off = id
                        .checked_sub(first)
                        .and_then(|d| usize::try_from(d).ok())
                        .and_then(|d| d.checked_mul(ns));
                    if let Some(b) = off.and_then(|o| chunk.get(o..o.checked_add(ns)?)) {
                        if !f(id, Ok(b))? {
                            return Ok(());
                        }
                        continue;
                    }
                }
                match self.read_node(id) {
                    Ok(b) => {
                        if !f(id, Ok(&b))? {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        if !f(id, Err(e))? {
                            return Ok(());
                        }
                    }
                }
            }
            i = j;
        }
        Ok(())
    }

    /// Calls `f(n, bytes)` for every node `n` in `range` (clipped to the tree file),
    /// reading the tree file sequentially in large chunks (nodes replaced by the
    /// overlay are taken from it). Nodes that cannot be read are skipped; a chunk that
    /// fails to read is retried node by node. Stops early when `f` returns `false`.
    pub fn for_each_node(
        &self,
        range: std::ops::Range<u32>,
        f: &mut NodeVisitor<'_>,
    ) -> Result<(), BibFsError> {
        const CHUNK_BYTES: usize = 1 << 20;
        let ns = self.node_size();
        if ns == 0 {
            return Ok(());
        }
        let end = range.end.min(self.node_slots());
        let per = (CHUNK_BYTES / ns).max(1) as u32;
        let mut buf = vec![0u8; per as usize * ns];
        let mut n = range.start;
        while n < end {
            // Holes in the tree file hold no nodes.
            match self.next_mapped_node(n) {
                Some(m) if m < end => n = m,
                _ => break,
            }
            let count = per.min(end - n);
            let len = count as usize * ns;
            let chunk = buf.get_mut(..len).unwrap_or_default();
            let whole = read_from_extents(
                self.dev.as_ref(),
                &self.extents,
                self.size,
                u64::from(n) * ns as u64,
                chunk,
            )
            .is_ok_and(|got| got == len);
            for i in 0..count {
                let id = n + i;
                let node: Arc<[u8]> = match self.overlay.as_ref().and_then(|o| o.get(&id)) {
                    Some(b) => Arc::clone(b),
                    None if whole => {
                        let off = i as usize * ns;
                        match chunk.get(off..off + ns) {
                            Some(b) => {
                                if !f(id, b)? {
                                    return Ok(());
                                }
                                continue;
                            }
                            None => continue,
                        }
                    }
                    None => match self.read_node(id) {
                        Ok(b) => b,
                        Err(_) => continue,
                    },
                };
                if !f(id, &node)? {
                    return Ok(());
                }
            }
            n += count;
        }
        Ok(())
    }

    /// Calls `f(key, data)` for every leaf record with `cmp(key) != Less`, in key order
    /// starting at the first such record, until `f` returns `false` or
    /// `cmp(key) == Greater`. `cmp` compares a record key with the search target.
    pub fn search(
        &self,
        cmp: &dyn Fn(&[u8]) -> Ordering,
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), BibFsError> {
        if self.header.root == 0 && self.header.depth == 0 {
            return Ok(());
        }
        let mut n = self.header.root;
        let mut depth = 0usize;
        let leaf = loop {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(corrupt("B-tree too deep"));
            }
            let bytes = self.read_node(n)?;
            let node = Node::parse(&bytes).map_err(corrupt)?;
            match node.desc.kind {
                KIND_LEAF => break n,
                KIND_INDEX => {
                    let count = node.len();
                    let child = if count >= 8 {
                        // Binary search for the last record whose key is `< target`
                        // (falling back to linear scan if any record is malformed).
                        let mut lo = 0usize;
                        let mut hi = count;
                        let mut ok = true;
                        while lo < hi {
                            let mid = lo + (hi - lo) / 2;
                            match node.record(mid).and_then(|r| self.split(r, true)) {
                                Some((k, _)) => {
                                    if cmp(k) == Ordering::Less {
                                        lo = mid + 1;
                                    } else {
                                        hi = mid;
                                    }
                                }
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            let idx = lo.saturating_sub(1);
                            node.record(idx)
                                .and_then(|r| self.split(r, true))
                                .and_then(|(_, d)| be32(d, 0))
                        } else {
                            let mut c = None;
                            for i in 0..count {
                                let Some((k, d)) = node.record(i).and_then(|r| self.split(r, true))
                                else {
                                    continue;
                                };
                                if c.is_some() && cmp(k) != Ordering::Less {
                                    break;
                                }
                                c = be32(d, 0).or(c);
                            }
                            c
                        }
                    } else {
                        let mut c = None;
                        for i in 0..count {
                            let Some((k, d)) = node.record(i).and_then(|r| self.split(r, true))
                            else {
                                continue;
                            };
                            if c.is_some() && cmp(k) != Ordering::Less {
                                break;
                            }
                            c = be32(d, 0).or(c);
                        }
                        c
                    };
                    n = child.ok_or_else(|| corrupt(format!("index node {n} is empty")))?;
                }
                k => return Err(corrupt(format!("node {n} of kind {k} inside the tree"))),
            }
        };
        let mut n = leaf;
        let mut seen = HashSet::new();
        while n != 0 && seen.insert(n) && seen.len() <= self.node_slots() as usize {
            let bytes = self.read_node(n)?;
            let node = Node::parse(&bytes).map_err(corrupt)?;
            if node.desc.kind != KIND_LEAF {
                break;
            }
            for i in 0..node.len() {
                let Some((k, d)) = node.record(i).and_then(|r| self.split(r, false)) else {
                    continue;
                };
                match cmp(k) {
                    Ordering::Less => continue,
                    Ordering::Greater => return Ok(()),
                    Ordering::Equal => {
                        if !f(k, d) {
                            return Ok(());
                        }
                    }
                }
            }
            n = node.desc.flink;
        }
        Ok(())
    }

    /// The node allocation map (MSB-first, bit set = node in use), from the header
    /// node's map record and any map nodes chained after it.
    pub fn node_map(&self) -> Result<Vec<u8>, BibFsError> {
        let mut out = Vec::new();
        let head = self.read_node(0)?;
        let node = Node::parse(&head).map_err(corrupt)?;
        if let Some(m) = node.record(2) {
            out.extend_from_slice(m);
        }
        let need = (self.node_slots() as usize).div_ceil(8);
        let mut n = node.desc.flink;
        let mut seen = HashSet::new();
        while n != 0 && out.len() < need && seen.insert(n) && seen.len() < 4096 {
            let bytes = self.read_node(n)?;
            let mnode = Node::parse(&bytes).map_err(corrupt)?;
            if mnode.desc.kind != KIND_MAP {
                break;
            }
            if let Some(m) = mnode.record(0) {
                out.extend_from_slice(m);
            }
            n = mnode.desc.flink;
        }
        Ok(out)
    }
}

/// `true` if bit `n` of an MSB-first bitmap is set (`true` past the end).
pub fn msb_bit(map: &[u8], n: u64) -> bool {
    usize::try_from(n / 8)
        .ok()
        .and_then(|i| map.get(i))
        .is_none_or(|b| b & (0x80 >> (n % 8)) != 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn node(kind: i8, records: &[&[u8]], size: usize) -> Vec<u8> {
        let mut b = vec![0u8; size];
        b[8] = kind as u8;
        b[9] = 1;
        b[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
        let mut off = NODE_DESC_SIZE;
        for (i, r) in records.iter().enumerate() {
            b[off..off + r.len()].copy_from_slice(r);
            b[size - 2 * (i + 1)..size - 2 * i].copy_from_slice(&(off as u16).to_be_bytes());
            off += r.len();
        }
        let n = records.len();
        b[size - 2 * (n + 1)..size - 2 * n].copy_from_slice(&(off as u16).to_be_bytes());
        b
    }

    #[test]
    fn node_parse_and_slack() {
        let b = node(KIND_LEAF, &[b"\x00\x02ab", b"\x00\x02cdEF"], 512);
        let n = Node::parse(&b).unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!(n.record(1).unwrap(), b"\x00\x02cdEF");
        let (k, d) = split_record(n.record(1).unwrap(), None).unwrap();
        assert_eq!((k, d), (&b"\x00\x02cd"[..], &b"EF"[..]));
        let (free, slack) = n.slack();
        assert_eq!(free, NODE_DESC_SIZE + 10);
        assert_eq!(slack.len(), 512 - free - 6);
        let mut bad = b.clone();
        bad[510] = 0xFF;
        assert!(Node::parse(&bad).is_err());
        let mut bad = b;
        bad[10] = 0xFF;
        assert!(Node::parse(&bad).is_err());
    }

    #[test]
    fn bits() {
        assert!(msb_bit(&[0x80], 0));
        assert!(!msb_bit(&[0x80], 1));
        assert!(msb_bit(&[0x01], 7));
        assert!(msb_bit(&[], 3));
    }
}
