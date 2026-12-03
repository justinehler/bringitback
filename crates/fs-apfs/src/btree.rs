//! Generic APFS B-tree reader.
//!
//! Supports fixed-size (`kvoff_t`) and variable-size (`kvloc_t`) tables of contents,
//! physical node addressing (child oid = block address) and virtual node addressing
//! (child oid resolved through an object map), exact lookups, greatest-key-not-above
//! lookups, prefix/range scans and full traversal.
//!
//! Traversal is defensive: every node is checksum-verified (unless disabled), each child
//! must sit exactly one level below its parent, tree height is capped, and nodes already
//! visited in the current traversal are never revisited, so corrupted trees containing
//! cycles terminate.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::Arc;

use crate::checksum::verify_block_checksum;
use crate::crypto::{XtsKey, XTS_UNIT};
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::omap::Omap;
use crate::types::{
    obj_type, BTreeInfo, BTreeNodePhys, KvLoc, KvOff, ObjPhys, BTOFF_INVALID, BTREE_INFO_SIZE,
    BTREE_NODE_HEADER_SIZE,
};
use crate::util::{block_offset, slice, u64_at};

/// Maximum supported tree height (APFS trees are far shallower in practice).
pub const MAX_TREE_DEPTH: u16 = 32;
/// Default cap on nodes visited by a single traversal.
pub const DEFAULT_MAX_NODES: usize = 1 << 24;

/// Errors collected by a tolerant traversal: `(node address, error)` pairs.
pub type NodeErrors = Vec<(u64, Error)>;

/// Whether a traversal should continue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Walk {
    /// Keep going.
    Continue,
    /// Stop the traversal.
    Stop,
}

/// How child node ids are turned into block addresses.
#[derive(Debug, Clone)]
pub enum NodeSource {
    /// Child oids are physical block addresses.
    Physical,
    /// Child oids are virtual and resolved through `omap` at transaction `xid`.
    Virtual {
        /// Object map used for resolution.
        omap: Arc<Omap>,
        /// Newest transaction to consider.
        xid: u64,
        /// Volume encryption key for nodes whose mapping has `OMAP_VAL_ENCRYPTED`
        /// (`None` while the volume is locked).
        crypto: Option<Arc<XtsKey>>,
    },
    /// Child oids are ephemeral and resolved through a checkpoint map `(oid, paddr)`.
    Ephemeral(Arc<Vec<(u64, u64)>>),
}

/// A parsed B-tree node holding its block bytes.
#[derive(Debug, Clone)]
pub struct BTreeNode {
    /// Node header.
    pub phys: BTreeNodePhys,
    /// Physical address the node was read from (if known).
    pub paddr: u64,
    data: Vec<u8>,
    toc_start: usize,
    key_start: usize,
    val_end: usize,
    fixed: Option<(usize, usize)>,
}

impl BTreeNode {
    /// Parses a node. `fixed_kv` gives the `(key_size, val_size)` of leaf entries for
    /// fixed-size trees (required for non-root nodes, which carry no `btree_info_t`).
    pub fn parse(data: Vec<u8>, paddr: u64, fixed_kv: Option<(u32, u32)>) -> Result<Self> {
        let phys = BTreeNodePhys::parse(&data)?;
        let ts = phys.table_space;
        let toc_start = BTREE_NODE_HEADER_SIZE + ts.off as usize;
        let key_start = toc_start + ts.len as usize;
        let val_end = if phys.is_root() {
            data.len().checked_sub(BTREE_INFO_SIZE)
        } else {
            Some(data.len())
        }
        .ok_or_else(|| Error::corrupt("B-tree node smaller than btree_info_t"))?;
        if key_start > val_end {
            return Err(Error::corrupt(format!(
                "B-tree node {paddr}: table of contents ({key_start}) overruns value area ({val_end})"
            )));
        }
        let fixed = if phys.is_fixed_kv() {
            let (k, v) = match fixed_kv {
                Some(kv) => kv,
                None if phys.is_root() => {
                    let info =
                        BTreeInfo::parse(slice(&data, val_end, BTREE_INFO_SIZE, "btree_info_t")?)?;
                    (info.key_size, info.val_size)
                }
                None => {
                    return Err(Error::corrupt(
                        "fixed-size B-tree node without known key/value sizes",
                    ))
                }
            };
            if k == 0 || k > 4096 || v > 4096 {
                return Err(Error::corrupt(format!(
                    "implausible fixed key/value size {k}/{v}"
                )));
            }
            Some((k as usize, v as usize))
        } else {
            None
        };
        let entry_size = if fixed.is_some() {
            KvOff::SIZE
        } else {
            KvLoc::SIZE
        };
        let needed = (phys.nkeys as usize).saturating_mul(entry_size);
        if needed > ts.len as usize {
            return Err(Error::corrupt(format!(
                "B-tree node {paddr}: {} keys do not fit a {}-byte table of contents",
                phys.nkeys, ts.len
            )));
        }
        Ok(Self {
            phys,
            paddr,
            data,
            toc_start,
            key_start,
            val_end,
            fixed,
        })
    }

    fn placeholder() -> Self {
        Self {
            phys: BTreeNodePhys {
                o: ObjPhys::default(),
                flags: 0,
                level: 0,
                nkeys: 0,
                table_space: Default::default(),
                free_space: Default::default(),
                key_free_list: Default::default(),
                val_free_list: Default::default(),
            },
            paddr: 0,
            data: Vec::new(),
            toc_start: 0,
            key_start: 0,
            val_end: 0,
            fixed: None,
        }
    }

    /// Reads the `btree_info_t` of a root node.
    pub fn info(&self) -> Result<BTreeInfo> {
        if !self.phys.is_root() {
            return Err(Error::corrupt("btree_info_t requested from non-root node"));
        }
        BTreeInfo::parse(slice(
            &self.data,
            self.val_end,
            BTREE_INFO_SIZE,
            "btree_info_t",
        )?)
    }

    /// Object header.
    pub fn header(&self) -> &ObjPhys {
        &self.phys.o
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.phys.nkeys as usize
    }

    /// `true` if the node has no entries.
    pub fn is_empty(&self) -> bool {
        self.phys.nkeys == 0
    }

    /// Leaf node?
    pub fn is_leaf(&self) -> bool {
        self.phys.is_leaf()
    }

    /// Node level (0 for leaves).
    pub fn level(&self) -> u16 {
        self.phys.level
    }

    /// Raw node bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    fn index_val_len(&self) -> usize {
        if self.phys.is_hashed() {
            8 + crate::types::BTREE_NODE_HASH_SIZE_MAX / 2
        } else {
            8
        }
    }

    /// Start of the key area and end of the value area (byte offsets in the node).
    pub fn areas(&self) -> (usize, usize) {
        (self.key_start, self.val_end)
    }

    /// Byte ranges of the key and value (`None` for ghost entries) of entry `i` within
    /// the node.
    pub fn entry_ranges(
        &self,
        i: usize,
    ) -> Result<(std::ops::Range<usize>, Option<std::ops::Range<usize>>)> {
        const C: &str = "btree node entry";
        if i >= self.len() {
            return Err(Error::InvalidArgument(format!("entry {i} out of range")));
        }
        let (k_off, k_len, v_off, v_len) = match self.fixed {
            Some((ks, vs)) => {
                let t = KvOff::parse(slice(
                    &self.data,
                    self.toc_start + i * KvOff::SIZE,
                    KvOff::SIZE,
                    C,
                )?)?;
                let vlen = if self.is_leaf() {
                    vs
                } else {
                    self.index_val_len()
                };
                (t.k as usize, ks, t.v, vlen)
            }
            None => {
                let t = KvLoc::parse(slice(
                    &self.data,
                    self.toc_start + i * KvLoc::SIZE,
                    KvLoc::SIZE,
                    C,
                )?)?;
                (
                    t.k.off as usize,
                    t.k.len as usize,
                    t.v.off,
                    t.v.len as usize,
                )
            }
        };
        let key_pos = self.key_start + k_off;
        if key_pos.saturating_add(k_len) > self.val_end {
            return Err(Error::corrupt(format!(
                "B-tree node {}: key {i} overruns key area",
                self.paddr
            )));
        }
        let kr = key_pos..key_pos + k_len;
        if v_off == BTOFF_INVALID {
            return Ok((kr, None));
        }
        let v_start = self.val_end.checked_sub(v_off as usize).ok_or_else(|| {
            Error::corrupt(format!(
                "B-tree node {}: value {i} offset underflows",
                self.paddr
            ))
        })?;
        if v_start < self.key_start {
            return Err(Error::corrupt(format!(
                "B-tree node {}: value {i} overlaps key area",
                self.paddr
            )));
        }
        if v_start + v_len > self.val_end {
            return Err(Error::corrupt(format!(
                "B-tree node {}: value {i} overruns value area",
                self.paddr
            )));
        }
        Ok((kr, Some(v_start..v_start + v_len)))
    }

    /// Key and value bytes of entry `i`. The value is `None` for ghost entries.
    pub fn entry(&self, i: usize) -> Result<(&[u8], Option<&[u8]>)> {
        const C: &str = "btree node entry";
        let (kr, vr) = self.entry_ranges(i)?;
        let key = slice(&self.data, kr.start, kr.len(), C)?;
        let val = match vr {
            Some(r) => Some(slice(&self.data, r.start, r.len(), C)?),
            None => None,
        };
        Ok((key, val))
    }

    /// Key bytes of entry `i`.
    pub fn key(&self, i: usize) -> Result<&[u8]> {
        Ok(self.entry(i)?.0)
    }

    /// Child object id stored in index-node entry `i`.
    pub fn child_oid(&self, i: usize) -> Result<u64> {
        match self.entry(i)?.1 {
            Some(v) => u64_at(v, 0, "btree index value"),
            None => Err(Error::corrupt("index node entry without child pointer")),
        }
    }
}

/// Reads one object block and verifies checksum and (optionally) the object type.
pub(crate) fn read_object_block(
    dev: &dyn BlockDevice,
    block_size: u32,
    paddr: u64,
    verify: bool,
    context: &'static str,
) -> Result<Vec<u8>> {
    let off = block_offset(paddr, block_size)?;
    if paddr == 0 || off.saturating_add(u64::from(block_size)) > dev.len() {
        return Err(Error::corrupt(format!(
            "{context}: block address {paddr} outside container"
        )));
    }
    let mut buf = vec![0u8; block_size as usize];
    dev.read_exact_at(off, &mut buf)?;
    if verify && !verify_block_checksum(&buf) {
        return Err(Error::BadChecksum { context, paddr });
    }
    Ok(buf)
}

/// Read-only view of one APFS B-tree.
#[derive(Debug, Clone)]
pub struct BTree {
    dev: Arc<dyn BlockDevice>,
    block_size: u32,
    source: NodeSource,
    root_oid: u64,
    root: Arc<BTreeNode>,
    info: BTreeInfo,
    verify_checksums: bool,
    max_nodes: usize,
    expected_subtype: Option<u32>,
}

impl BTree {
    /// Opens the tree rooted at `root_oid`.
    pub fn open(
        dev: Arc<dyn BlockDevice>,
        block_size: u32,
        source: NodeSource,
        root_oid: u64,
        verify_checksums: bool,
    ) -> Result<Self> {
        let mut t = Self {
            dev,
            block_size,
            source,
            root_oid,
            root: Arc::new(BTreeNode::placeholder()),
            info: BTreeInfo::default(),
            verify_checksums,
            max_nodes: DEFAULT_MAX_NODES,
            expected_subtype: None,
        };
        let root = t.read_node(root_oid, None)?;
        if !root.phys.is_root() {
            return Err(Error::corrupt(format!(
                "B-tree root {root_oid} lacks the BTNODE_ROOT flag"
            )));
        }
        if root.level() > MAX_TREE_DEPTH {
            return Err(Error::LimitExceeded(format!(
                "B-tree height {} exceeds {MAX_TREE_DEPTH}",
                root.level()
            )));
        }
        t.info = root.info()?;
        if root.phys.is_fixed_kv() && (t.info.key_size == 0 || t.info.val_size == 0) {
            return Err(Error::corrupt("fixed-size B-tree with zero key/value size"));
        }
        t.expected_subtype = Some(root.phys.o.subtype);
        t.root = Arc::new(root);
        Ok(t)
    }

    /// Limits the number of nodes a single traversal may visit.
    pub fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes.max(1);
        self
    }

    /// The tree's `btree_info_t`.
    pub fn info(&self) -> &BTreeInfo {
        &self.info
    }

    /// The root node.
    pub fn root(&self) -> &BTreeNode {
        &self.root
    }

    /// Object id of the root.
    pub fn root_oid(&self) -> u64 {
        self.root_oid
    }

    /// Node addressing mode.
    pub fn source(&self) -> &NodeSource {
        &self.source
    }

    /// Physical address of node `oid` and whether it is stored encrypted.
    fn resolve(&self, oid: u64) -> Result<(u64, bool)> {
        match &self.source {
            NodeSource::Physical => Ok((oid, false)),
            NodeSource::Ephemeral(map) => map
                .iter()
                .find(|(o, _)| *o == oid)
                .map(|&(_, p)| (p, false))
                .ok_or_else(|| Error::NotFound(format!("ephemeral B-tree node {oid}"))),
            NodeSource::Virtual { omap, xid, .. } => match omap.lookup(oid, *xid)? {
                Some(m) if !m.is_deleted() => Ok((m.paddr, m.is_encrypted())),
                _ => Err(Error::NotFound(format!(
                    "virtual B-tree node {oid} not in object map at xid {xid}"
                ))),
            },
        }
    }

    /// Reads and parses the node with object id `oid`.
    pub fn read_node(&self, oid: u64, expected_level: Option<u16>) -> Result<BTreeNode> {
        let (paddr, encrypted) = self.resolve(oid)?;
        let data = if encrypted {
            let key = match &self.source {
                NodeSource::Virtual {
                    crypto: Some(k), ..
                } => k,
                _ => {
                    return Err(Error::Locked(format!(
                        "B-tree node {oid} is encrypted and the volume is locked"
                    )))
                }
            };
            let mut data = read_object_block(
                self.dev.as_ref(),
                self.block_size,
                paddr,
                false,
                "B-tree node",
            )?;
            let units = u64::from(self.block_size) / XTS_UNIT as u64;
            key.decrypt(&mut data, paddr.saturating_mul(units))?;
            if self.verify_checksums && !verify_block_checksum(&data) {
                return Err(Error::BadChecksum {
                    context: "B-tree node (decrypted)",
                    paddr,
                });
            }
            data
        } else {
            read_object_block(
                self.dev.as_ref(),
                self.block_size,
                paddr,
                self.verify_checksums,
                "B-tree node",
            )?
        };
        let fixed = if self.info.key_size != 0 {
            Some((self.info.key_size, self.info.val_size))
        } else {
            None
        };
        let node = BTreeNode::parse(data, paddr, fixed)?;
        let o = node.phys.o;
        if !o.is_btree_node() {
            return Err(Error::UnexpectedType {
                context: "B-tree node",
                expected: obj_type::BTREE_NODE,
                found: o.type_and_flags,
            });
        }
        if self.verify_checksums && o.oid != oid {
            return Err(Error::corrupt(format!(
                "B-tree node at {paddr} has oid {} (expected {oid})",
                o.oid
            )));
        }
        if let Some(st) = self.expected_subtype {
            if o.subtype != st {
                return Err(Error::corrupt(format!(
                    "B-tree node {oid} has subtype {:#x}, tree subtype is {st:#x}",
                    o.subtype
                )));
            }
        }
        if let Some(level) = expected_level {
            if node.level() != level {
                return Err(Error::corrupt(format!(
                    "B-tree node {oid} has level {} (expected {level})",
                    node.level()
                )));
            }
        }
        if node.is_leaf() != (node.level() == 0) {
            return Err(Error::corrupt(format!(
                "B-tree node {oid}: leaf flag inconsistent with level {}",
                node.level()
            )));
        }
        Ok(node)
    }

    /// Visits entries in key order. `cmp(key)` must return how `key` relates to the
    /// requested range: `Less` (before it), `Equal` (inside it) or `Greater` (after it).
    /// Only `Equal` entries are passed to `visit`.
    pub fn scan<C, V>(&self, cmp: C, mut visit: V) -> Result<()>
    where
        C: Fn(&[u8]) -> Ordering,
        V: FnMut(&[u8], &[u8]) -> Result<Walk>,
    {
        let mut state = WalkState::new(self.max_nodes);
        self.scan_node(&self.root, &cmp, &mut visit, &mut state, None)?;
        Ok(())
    }

    /// Like [`scan`](Self::scan), but unreadable or corrupt subtrees are skipped and
    /// reported instead of aborting the traversal.
    pub fn scan_tolerant<C, V>(&self, cmp: C, mut visit: V) -> Result<NodeErrors>
    where
        C: Fn(&[u8]) -> Ordering,
        V: FnMut(&[u8], &[u8]) -> Result<Walk>,
    {
        let mut state = WalkState::new(self.max_nodes);
        let mut errors = Vec::new();
        self.scan_node(&self.root, &cmp, &mut visit, &mut state, Some(&mut errors))?;
        Ok(errors)
    }

    /// Visits every leaf entry in key order.
    pub fn for_each<V>(&self, visit: V) -> Result<()>
    where
        V: FnMut(&[u8], &[u8]) -> Result<Walk>,
    {
        self.scan(|_| Ordering::Equal, visit)
    }

    /// Visits every leaf entry including ghosts (entries without a value, as used by
    /// space-manager free queues), skipping damaged subtrees.
    pub fn for_each_with_ghosts<V>(&self, mut visit: V) -> Result<NodeErrors>
    where
        V: FnMut(&[u8], Option<&[u8]>) -> Result<Walk>,
    {
        let mut errors = Vec::new();
        self.for_each_node(|node| {
            if node.is_leaf() {
                for i in 0..node.len() {
                    match node.entry(i) {
                        Ok((k, v)) => {
                            if visit(k, v)? == Walk::Stop {
                                return Ok(Walk::Stop);
                            }
                        }
                        Err(e) => errors.push((node.paddr, e)),
                    }
                }
            }
            Ok(Walk::Continue)
        })
        .map(|mut e| {
            e.extend(errors);
            e
        })
    }

    /// Visits every leaf entry, skipping (and reporting) damaged subtrees.
    pub fn for_each_tolerant<V>(&self, visit: V) -> Result<NodeErrors>
    where
        V: FnMut(&[u8], &[u8]) -> Result<Walk>,
    {
        self.scan_tolerant(|_| Ordering::Equal, visit)
    }

    /// Returns the first entry for which `cmp` returns `Equal`.
    pub fn lookup<C>(&self, cmp: C) -> Result<Option<(Vec<u8>, Vec<u8>)>>
    where
        C: Fn(&[u8]) -> Ordering,
    {
        let mut found = None;
        self.scan(cmp, |k, v| {
            found = Some((k.to_vec(), v.to_vec()));
            Ok(Walk::Stop)
        })?;
        Ok(found)
    }

    /// Returns the entry with the greatest key that is not greater than the target,
    /// where `cmp(key)` orders `key` relative to the target.
    pub fn lookup_le<C>(&self, cmp: C) -> Result<Option<(Vec<u8>, Vec<u8>)>>
    where
        C: Fn(&[u8]) -> Ordering,
    {
        let mut node = Arc::clone(&self.root);
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(node.paddr) || seen.len() > usize::from(MAX_TREE_DEPTH) + 1 {
                return Err(Error::LimitExceeded("B-tree descent loops".into()));
            }
            let mut best = None;
            for i in 0..node.len() {
                match cmp(node.key(i)?) {
                    Ordering::Greater => break,
                    _ => best = Some(i),
                }
            }
            let Some(i) = best else { return Ok(None) };
            if node.is_leaf() {
                let (k, v) = node.entry(i)?;
                return Ok(v.map(|v| (k.to_vec(), v.to_vec())));
            }
            let child = node.child_oid(i)?;
            let next = self.read_node(child, Some(node.level().saturating_sub(1)))?;
            node = Arc::new(next);
        }
    }

    /// Visits every node of the tree (pre-order), e.g. to enumerate the blocks it uses.
    pub fn for_each_node<V>(&self, mut visit: V) -> Result<NodeErrors>
    where
        V: FnMut(&BTreeNode) -> Result<Walk>,
    {
        let mut state = WalkState::new(self.max_nodes);
        let mut errors = Vec::new();
        self.visit_nodes(&self.root, &mut visit, &mut state, &mut errors)?;
        Ok(errors)
    }

    fn visit_nodes<V>(
        &self,
        node: &BTreeNode,
        visit: &mut V,
        state: &mut WalkState,
        errors: &mut NodeErrors,
    ) -> Result<Walk>
    where
        V: FnMut(&BTreeNode) -> Result<Walk>,
    {
        state.enter(node.paddr)?;
        if visit(node)? == Walk::Stop {
            return Ok(Walk::Stop);
        }
        if node.is_leaf() {
            return Ok(Walk::Continue);
        }
        for i in 0..node.len() {
            let child = match node
                .child_oid(i)
                .and_then(|c| self.read_node(c, Some(node.level().saturating_sub(1))))
            {
                Ok(c) => c,
                Err(e) => {
                    errors.push((node.paddr, e));
                    continue;
                }
            };
            if state.seen.contains(&child.paddr) {
                errors.push((child.paddr, Error::corrupt("B-tree node referenced twice")));
                continue;
            }
            if self.visit_nodes(&child, visit, state, errors)? == Walk::Stop {
                return Ok(Walk::Stop);
            }
        }
        Ok(Walk::Continue)
    }

    fn scan_node<C, V>(
        &self,
        node: &BTreeNode,
        cmp: &C,
        visit: &mut V,
        state: &mut WalkState,
        mut errors: Option<&mut NodeErrors>,
    ) -> Result<Walk>
    where
        C: Fn(&[u8]) -> Ordering,
        V: FnMut(&[u8], &[u8]) -> Result<Walk>,
    {
        state.enter(node.paddr)?;
        if node.is_leaf() {
            for i in 0..node.len() {
                let (k, v) = match node.entry(i) {
                    Ok(e) => e,
                    Err(e) => match errors.as_deref_mut() {
                        Some(errs) => {
                            errs.push((node.paddr, e));
                            continue;
                        }
                        None => return Err(e),
                    },
                };
                match cmp(k) {
                    Ordering::Less => continue,
                    Ordering::Greater => return Ok(Walk::Stop),
                    Ordering::Equal => {
                        let Some(v) = v else { continue };
                        if visit(k, v)? == Walk::Stop {
                            return Ok(Walk::Stop);
                        }
                    }
                }
            }
            return Ok(Walk::Continue);
        }
        // Index node: start at the last child whose first key is before the range.
        let mut start = 0usize;
        for i in 0..node.len() {
            match node.key(i).map(cmp) {
                Ok(Ordering::Less) => start = i,
                Ok(_) => break,
                Err(e) => match errors.as_deref_mut() {
                    Some(errs) => errs.push((node.paddr, e)),
                    None => return Err(e),
                },
            }
        }
        for i in start..node.len() {
            if i > start {
                if let Ok(Ordering::Greater) = node.key(i).map(cmp) {
                    return Ok(Walk::Stop);
                }
            }
            let child = node
                .child_oid(i)
                .and_then(|c| self.read_node(c, Some(node.level().saturating_sub(1))));
            let child = match child {
                Ok(c) => c,
                Err(e) => match errors.as_deref_mut() {
                    Some(errs) => {
                        errs.push((node.paddr, e));
                        continue;
                    }
                    None => return Err(e),
                },
            };
            if state.seen.contains(&child.paddr) {
                let e = Error::corrupt(format!("B-tree cycle through node {}", child.paddr));
                match errors.as_deref_mut() {
                    Some(errs) => {
                        errs.push((child.paddr, e));
                        continue;
                    }
                    None => return Err(e),
                }
            }
            if self.scan_node(&child, cmp, visit, state, errors.as_deref_mut())? == Walk::Stop {
                return Ok(Walk::Stop);
            }
        }
        Ok(Walk::Continue)
    }
}

struct WalkState {
    seen: HashSet<u64>,
    max_nodes: usize,
}

impl WalkState {
    fn new(max_nodes: usize) -> Self {
        Self {
            seen: HashSet::new(),
            max_nodes,
        }
    }

    fn enter(&mut self, paddr: u64) -> Result<()> {
        if !self.seen.insert(paddr) {
            return Err(Error::corrupt(format!("B-tree cycle through node {paddr}")));
        }
        if self.seen.len() > self.max_nodes {
            return Err(Error::LimitExceeded(format!(
                "B-tree traversal visited more than {} nodes",
                self.max_nodes
            )));
        }
        Ok(())
    }
}
