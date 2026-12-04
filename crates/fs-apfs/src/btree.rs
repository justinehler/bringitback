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

/// Reads multiple physical blocks using sorted, gap-coalesced multi-block reads
/// (up to 1 MiB per read, bridging gaps up to 16 blocks). Returns one `Result<Vec<u8>>`
/// per input `paddr`, in the exact order of `paddrs`.
///
/// Checksums are NOT verified here (callers may need to decrypt first). If a coalesced
/// read fails (for example due to a bad sector), each block in that run is retried
/// individually so one unreadable sector never affects its neighbors.
pub(crate) fn read_blocks_coalesced(
    dev: &dyn BlockDevice,
    block_size: u32,
    paddrs: &[u64],
    context: &'static str,
) -> Vec<Result<Vec<u8>>> {
    const MAX_RUN_BLOCKS: u64 = 256; // 1 MiB at 4 KiB blocks
    const MAX_GAP_BLOCKS: u64 = 16;

    let n = paddrs.len();
    if n == 0 {
        return Vec::new();
    }
    let bs = block_size as usize;
    let bs64 = u64::from(block_size);
    let dev_len = dev.len();

    let mut out: Vec<Option<Result<Vec<u8>>>> = (0..n).map(|_| None).collect();
    let mut valid: Vec<(u64, usize)> = Vec::with_capacity(n);

    for (idx, &paddr) in paddrs.iter().enumerate() {
        match block_offset(paddr, block_size) {
            Ok(off) if paddr != 0 && off.saturating_add(bs64) <= dev_len => {
                valid.push((paddr, idx));
            }
            Ok(_) => {
                if let Some(slot) = out.get_mut(idx) {
                    *slot = Some(Err(Error::corrupt(format!(
                        "{context}: block address {paddr} outside container"
                    ))));
                }
            }
            Err(e) => {
                if let Some(slot) = out.get_mut(idx) {
                    *slot = Some(Err(e));
                }
            }
        }
    }

    valid.sort_unstable_by_key(|&(p, _)| p);

    let mut run_buf: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while let Some(&(run_start, _)) = valid.get(i) {
        let mut run_end = run_start.saturating_add(1);
        let mut j = i + 1;
        while let Some(&(next_p, _)) = valid.get(j) {
            if next_p >= run_end.saturating_add(MAX_GAP_BLOCKS) {
                break;
            }
            let cand_end = next_p.saturating_add(1).max(run_end);
            if cand_end.saturating_sub(run_start) > MAX_RUN_BLOCKS {
                break;
            }
            run_end = cand_end;
            j += 1;
        }
        let span = (run_end - run_start) as usize;
        let byte_len = span.saturating_mul(bs);
        if run_buf.len() < byte_len {
            run_buf.resize(byte_len, 0);
        }
        let read_res = run_start.checked_mul(bs64).and_then(|off| {
            run_buf
                .get_mut(..byte_len)
                .map(|dst| dev.read_exact_at(off, dst))
        });

        let group = valid.get(i..j).unwrap_or_default();
        if matches!(read_res, Some(Ok(()))) {
            for &(paddr, orig_idx) in group {
                let rel = (paddr - run_start) as usize * bs;
                if let (Some(slot), Some(blk)) = (out.get_mut(orig_idx), run_buf.get(rel..rel + bs))
                {
                    *slot = Some(Ok(blk.to_vec()));
                }
            }
        } else {
            // Fall back to single-block reads for this run.
            for &(paddr, orig_idx) in group {
                let res = read_object_block(dev, block_size, paddr, false, context);
                if let Some(slot) = out.get_mut(orig_idx) {
                    *slot = Some(res);
                }
            }
        }
        i = j;
    }

    out.into_iter()
        .map(|o| o.unwrap_or_else(|| Err(Error::corrupt(format!("{context}: missing block")))))
        .collect()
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
        let t = Self {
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
        t.finish_open(root)
    }

    /// Opens the tree rooted at `root_oid` whose physical address and encryption flag
    /// were already resolved from an in-memory object-map index.
    pub(crate) fn open_resolved(
        dev: Arc<dyn BlockDevice>,
        block_size: u32,
        source: NodeSource,
        root_oid: u64,
        root_paddr: u64,
        root_encrypted: bool,
        verify_checksums: bool,
    ) -> Result<Self> {
        let t = Self {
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
        let raw = read_object_block(
            t.dev.as_ref(),
            t.block_size,
            root_paddr,
            false,
            "B-tree node",
        )?;
        let root = t.parse_raw_node(root_oid, root_paddr, root_encrypted, raw, None)?;
        t.finish_open(root)
    }

    fn finish_open(mut self, root: BTreeNode) -> Result<Self> {
        if !root.phys.is_root() {
            return Err(Error::corrupt(format!(
                "B-tree root {} lacks the BTNODE_ROOT flag",
                self.root_oid
            )));
        }
        if root.level() > MAX_TREE_DEPTH {
            return Err(Error::LimitExceeded(format!(
                "B-tree height {} exceeds {MAX_TREE_DEPTH}",
                root.level()
            )));
        }
        self.info = root.info()?;
        if root.phys.is_fixed_kv() && (self.info.key_size == 0 || self.info.val_size == 0) {
            return Err(Error::corrupt("fixed-size B-tree with zero key/value size"));
        }
        self.expected_subtype = Some(root.phys.o.subtype);
        self.root = Arc::new(root);
        Ok(self)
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
        let raw = read_object_block(
            self.dev.as_ref(),
            self.block_size,
            paddr,
            false,
            "B-tree node",
        )?;
        self.parse_raw_node(oid, paddr, encrypted, raw, expected_level)
    }

    /// Decrypts (if needed), verifies, and parses a raw B-tree node block already read from disk.
    fn parse_raw_node(
        &self,
        oid: u64,
        paddr: u64,
        encrypted: bool,
        mut data: Vec<u8>,
        expected_level: Option<u16>,
    ) -> Result<BTreeNode> {
        if encrypted {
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
            let units = u64::from(self.block_size) / XTS_UNIT as u64;
            key.decrypt(&mut data, paddr.saturating_mul(units))?;
            if self.verify_checksums && !verify_block_checksum(&data) {
                return Err(Error::BadChecksum {
                    context: "B-tree node (decrypted)",
                    paddr,
                });
            }
        } else if self.verify_checksums && !verify_block_checksum(&data) {
            return Err(Error::BadChecksum {
                context: "B-tree node",
                paddr,
            });
        }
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

    /// Walks a physical B-tree (`NodeSource::Physical`) level-by-level with sorted,
    /// gap-coalesced multi-block reads.
    ///
    /// `should_skip_paddr` is consulted before reading any child physical node (and before
    /// visiting the root); returning `true` prunes that entire physical subtree without
    /// touching disk. `visit_node` receives each visited node (both internal and leaf).
    pub(crate) fn walk_physical_fast<S, V>(
        &self,
        mut should_skip_paddr: S,
        mut visit_node: V,
    ) -> Result<NodeErrors>
    where
        S: FnMut(u64) -> bool,
        V: FnMut(&BTreeNode) -> Result<Walk>,
    {
        const BATCH_NODES: usize = 512;

        let mut errors = Vec::new();
        let mut seen = HashSet::new();

        if should_skip_paddr(self.root.paddr) {
            return Ok(errors);
        }
        seen.insert(self.root.paddr);
        if visit_node(&self.root)? == Walk::Stop || self.root.is_leaf() {
            return Ok(errors);
        }

        let mut cur_level = self.root.level();
        let mut frontier: Vec<u64> = Vec::with_capacity(self.root.len());
        for i in 0..self.root.len() {
            match self.root.child_oid(i) {
                Ok(p) => {
                    if !should_skip_paddr(p) {
                        frontier.push(p);
                    }
                }
                Err(e) => errors.push((self.root.paddr, e)),
            }
        }

        while !frontier.is_empty() && cur_level > 0 {
            let next_level = cur_level.saturating_sub(1);
            // Sort by physical address for sequential elevator reads.
            frontier.sort_unstable();
            let mut next_frontier: Vec<u64> = Vec::new();

            for chunk in frontier.chunks(BATCH_NODES) {
                let mut to_read: Vec<u64> = Vec::with_capacity(chunk.len());
                for &p in chunk {
                    if !seen.insert(p) {
                        errors.push((p, Error::corrupt("B-tree node referenced twice")));
                        continue;
                    }
                    if seen.len() > self.max_nodes {
                        return Err(Error::LimitExceeded(format!(
                            "B-tree traversal visited more than {} nodes",
                            self.max_nodes
                        )));
                    }
                    to_read.push(p);
                }
                let blocks = read_blocks_coalesced(
                    self.dev.as_ref(),
                    self.block_size,
                    &to_read,
                    "B-tree node",
                );
                for (&paddr, raw_res) in to_read.iter().zip(blocks) {
                    let node = match raw_res.and_then(|raw| {
                        self.parse_raw_node(paddr, paddr, false, raw, Some(next_level))
                    }) {
                        Ok(n) => n,
                        Err(e) => {
                            errors.push((paddr, e));
                            continue;
                        }
                    };
                    if visit_node(&node)? == Walk::Stop {
                        return Ok(errors);
                    }
                    if !node.is_leaf() {
                        for i in 0..node.len() {
                            match node.child_oid(i) {
                                Ok(child_p) => {
                                    if !should_skip_paddr(child_p) {
                                        next_frontier.push(child_p);
                                    }
                                }
                                Err(e) => errors.push((node.paddr, e)),
                            }
                        }
                    }
                }
            }
            frontier = next_frontier;
            cur_level = next_level;
        }
        Ok(errors)
    }

    /// Walks a virtual B-tree level-by-level using an in-memory object-map resolver
    /// (`resolve_oid`) and elevator-sorted, gap-coalesced multi-block reads.
    ///
    /// - `skip_oid(oid)`: returns `true` if virtual subtree `oid` is known identical to an
    ///   already-walked tree and can be skipped without disk I/O.
    /// - `skip_leaf_paddr(paddr)`: returns `true` if a leaf at `paddr` was already processed.
    /// - `on_parent_child(parent_oid, child_oid)`: called for every discovered internal edge
    ///   (used during live walks to build the ancestor map for CoW checkpoint pruning).
    /// - `on_node_error(oid)`: called whenever `oid` (or one of its TOC entries) fails to
    ///   resolve or parse so damaged subtrees are never marked clean.
    /// - `on_leaf(node)`: called for every cleanly parsed leaf node.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn walk_virtual_fast<R, SO, SL, STOP, PC, NE, VL>(
        &self,
        resolve_oid: R,
        skip_oid: SO,
        skip_leaf_paddr: SL,
        should_stop: STOP,
        mut on_parent_child: PC,
        mut on_node_error: NE,
        mut on_leaf: VL,
    ) -> Result<(NodeErrors, bool)>
    where
        R: Fn(u64) -> Option<(u64, bool)>,
        SO: Fn(u64) -> bool,
        SL: Fn(u64) -> bool,
        STOP: Fn() -> bool,
        PC: FnMut(u64, u64),
        NE: FnMut(u64),
        VL: FnMut(&BTreeNode) -> Result<Walk>,
    {
        const INTERNAL_BATCH: usize = 512;
        const LEAF_BATCH: usize = 1024;

        let mut errors = Vec::new();
        let mut seen = HashSet::new();

        if should_stop() {
            return Ok((errors, true));
        }
        if skip_oid(self.root_oid) {
            return Ok((errors, false));
        }
        seen.insert(self.root.paddr);

        if self.root.is_leaf() {
            if !skip_leaf_paddr(self.root.paddr) && on_leaf(&self.root)? == Walk::Stop {
                return Ok((errors, should_stop()));
            }
            return Ok((errors, false));
        }

        let mut cur_level = self.root.level();
        // Entries in frontier: (child_oid, paddr, encrypted)
        let mut frontier: Vec<(u64, u64, bool)> = Vec::with_capacity(self.root.len());
        for i in 0..self.root.len() {
            let child_oid = match self.root.child_oid(i) {
                Ok(c) => c,
                Err(e) => {
                    errors.push((self.root.paddr, e));
                    on_node_error(self.root_oid);
                    continue;
                }
            };
            on_parent_child(self.root_oid, child_oid);
            if skip_oid(child_oid) {
                continue;
            }
            match resolve_oid(child_oid) {
                Some((paddr, encrypted)) => {
                    if cur_level == 1 && skip_leaf_paddr(paddr) {
                        continue;
                    }
                    frontier.push((child_oid, paddr, encrypted));
                }
                None => {
                    errors.push((
                        self.root.paddr,
                        Error::NotFound(format!(
                            "virtual B-tree node {child_oid} not in object map"
                        )),
                    ));
                    on_node_error(child_oid);
                }
            }
        }

        while !frontier.is_empty() && cur_level > 0 {
            if should_stop() {
                return Ok((errors, true));
            }
            let next_level = cur_level.saturating_sub(1);
            let is_leaf_level = next_level == 0;
            // Sort the entire level by physical block address so an HDD sweeps monotonically
            // instead of thrashing random seeks.
            frontier.sort_unstable_by_key(|&(_, paddr, _)| paddr);

            let batch_size = if is_leaf_level {
                LEAF_BATCH
            } else {
                INTERNAL_BATCH
            };
            let mut next_frontier: Vec<(u64, u64, bool)> = Vec::new();

            for chunk in frontier.chunks(batch_size) {
                if should_stop() {
                    return Ok((errors, true));
                }
                let mut meta: Vec<(u64, u64, bool)> = Vec::with_capacity(chunk.len());
                let mut paddrs: Vec<u64> = Vec::with_capacity(chunk.len());
                for &(oid, paddr, enc) in chunk {
                    if !seen.insert(paddr) {
                        errors.push((
                            paddr,
                            Error::corrupt(format!("B-tree cycle through node {paddr}")),
                        ));
                        on_node_error(oid);
                        continue;
                    }
                    if seen.len() > self.max_nodes {
                        return Err(Error::LimitExceeded(format!(
                            "B-tree traversal visited more than {} nodes",
                            self.max_nodes
                        )));
                    }
                    meta.push((oid, paddr, enc));
                    paddrs.push(paddr);
                }

                let blocks = read_blocks_coalesced(
                    self.dev.as_ref(),
                    self.block_size,
                    &paddrs,
                    "B-tree node",
                );
                for (&(oid, paddr, enc), raw_res) in meta.iter().zip(blocks) {
                    if should_stop() {
                        return Ok((errors, true));
                    }
                    let node = match raw_res
                        .and_then(|raw| self.parse_raw_node(oid, paddr, enc, raw, Some(next_level)))
                    {
                        Ok(n) => n,
                        Err(e) => {
                            errors.push((paddr, e));
                            on_node_error(oid);
                            continue;
                        }
                    };
                    if is_leaf_level {
                        if on_leaf(&node)? == Walk::Stop {
                            return Ok((errors, should_stop()));
                        }
                    } else {
                        for i in 0..node.len() {
                            let child_oid = match node.child_oid(i) {
                                Ok(c) => c,
                                Err(e) => {
                                    errors.push((node.paddr, e));
                                    on_node_error(oid);
                                    continue;
                                }
                            };
                            on_parent_child(oid, child_oid);
                            if skip_oid(child_oid) {
                                continue;
                            }
                            match resolve_oid(child_oid) {
                                Some((child_paddr, child_enc)) => {
                                    if next_level == 1 && skip_leaf_paddr(child_paddr) {
                                        continue;
                                    }
                                    next_frontier.push((child_oid, child_paddr, child_enc));
                                }
                                None => {
                                    errors.push((
                                        node.paddr,
                                        Error::NotFound(format!(
                                            "virtual B-tree node {child_oid} not in object map"
                                        )),
                                    ));
                                    on_node_error(child_oid);
                                }
                            }
                        }
                    }
                }
            }
            frontier = next_frontier;
            cur_level = next_level;
        }
        Ok((errors, false))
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
            let n = node.len();
            let best = if n >= 8 {
                // Binary search for the first key strictly greater than the target; fall back
                // to a linear scan if any TOC entry is corrupt.
                let mut lo = 0usize;
                let mut hi = n;
                let mut ok = true;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    match node.key(mid) {
                        Ok(k) => {
                            if cmp(k) == Ordering::Greater {
                                hi = mid;
                            } else {
                                lo = mid + 1;
                            }
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    lo.checked_sub(1)
                } else {
                    let mut b = None;
                    for i in 0..n {
                        match cmp(node.key(i)?) {
                            Ordering::Greater => break,
                            _ => b = Some(i),
                        }
                    }
                    b
                }
            } else {
                let mut b = None;
                for i in 0..n {
                    match cmp(node.key(i)?) {
                        Ordering::Greater => break,
                        _ => b = Some(i),
                    }
                }
                b
            };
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
            let n = node.len();
            let start = if n >= 16 && node.key(0).is_ok_and(|k| cmp(k) == Ordering::Less) {
                let mut lo = 0usize;
                let mut hi = n;
                let mut ok = true;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    match node.key(mid) {
                        Ok(k) => {
                            if cmp(k) == Ordering::Less {
                                lo = mid + 1;
                            } else {
                                hi = mid;
                            }
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    lo
                } else {
                    0
                }
            } else {
                0
            };
            for i in start..n {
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
        let n = node.len();
        let start = if n >= 16 && node.key(0).is_ok_and(|k| cmp(k) == Ordering::Less) {
            let mut lo = 0usize;
            let mut hi = n;
            let mut ok = true;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                match node.key(mid) {
                    Ok(k) => {
                        if cmp(k) == Ordering::Less {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                lo.saturating_sub(1)
            } else {
                let mut s = 0usize;
                for i in 0..n {
                    match node.key(i).map(cmp) {
                        Ok(Ordering::Less) => s = i,
                        Ok(_) => break,
                        Err(e) => match errors.as_deref_mut() {
                            Some(errs) => errs.push((node.paddr, e)),
                            None => return Err(e),
                        },
                    }
                }
                s
            }
        } else {
            let mut s = 0usize;
            for i in 0..n {
                match node.key(i).map(cmp) {
                    Ok(Ordering::Less) => s = i,
                    Ok(_) => break,
                    Err(e) => match errors.as_deref_mut() {
                        Some(errs) => errs.push((node.paddr, e)),
                        None => return Err(e),
                    },
                }
            }
            s
        };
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
