//! Object map (omap) resolution: virtual object id + transaction id -> physical address.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::btree::{read_object_block, BTree, NodeErrors, NodeSource, Walk};
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::types::{obj_type, OmapKey, OmapPhys, OmapVal, OMAP_VAL_DELETED, OMAP_VAL_ENCRYPTED};

/// One `(oid, xid) -> paddr` object map entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapMapping {
    /// Virtual object id.
    pub oid: u64,
    /// Transaction id at which this version was written.
    pub xid: u64,
    /// Value flags (`OMAP_VAL_*`).
    pub flags: u32,
    /// Object size in bytes.
    pub size: u32,
    /// Physical address.
    pub paddr: u64,
}

impl OmapMapping {
    fn from_kv(k: &[u8], v: &[u8]) -> Result<Self> {
        let key = OmapKey::parse(k)?;
        let val = OmapVal::parse(v)?;
        Ok(Self {
            oid: key.oid,
            xid: key.xid,
            flags: val.flags,
            size: val.size,
            paddr: val.paddr,
        })
    }

    /// `true` if this mapping records a deletion.
    pub fn is_deleted(&self) -> bool {
        self.flags & OMAP_VAL_DELETED != 0
    }

    /// `true` if the mapped object is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.flags & OMAP_VAL_ENCRYPTED != 0
    }
}

fn cmp_omap_key(key: &[u8], oid: u64, xid: u64) -> Ordering {
    match OmapKey::parse(key) {
        Ok(k) => (k.oid, k.xid).cmp(&(oid, xid)),
        // Unparseable keys sort first so they are skipped rather than misrouting the search.
        Err(_) => Ordering::Less,
    }
}

/// A container or volume object map.
#[derive(Debug, Clone)]
pub struct Omap {
    phys: OmapPhys,
    paddr: u64,
    tree: BTree,
}

impl Omap {
    /// Opens the object map whose `omap_phys_t` lives at physical address `paddr`.
    pub fn open(
        dev: Arc<dyn BlockDevice>,
        block_size: u32,
        paddr: u64,
        verify: bool,
    ) -> Result<Self> {
        let block = read_object_block(dev.as_ref(), block_size, paddr, verify, "omap_phys_t")?;
        let phys = OmapPhys::parse(&block)?;
        if phys.o.object_type() != obj_type::OMAP {
            return Err(Error::UnexpectedType {
                context: "omap_phys_t",
                expected: obj_type::OMAP,
                found: phys.o.type_and_flags,
            });
        }
        let tree = BTree::open(dev, block_size, NodeSource::Physical, phys.tree_oid, verify)?;
        if tree.root().phys.is_fixed_kv()
            && (tree.info().key_size as usize != OmapKey::SIZE
                || tree.info().val_size as usize != OmapVal::SIZE)
        {
            return Err(Error::corrupt(format!(
                "object map tree has key/value sizes {}/{}",
                tree.info().key_size,
                tree.info().val_size
            )));
        }
        Ok(Self { phys, paddr, tree })
    }

    /// The `omap_phys_t` header.
    pub fn phys(&self) -> &OmapPhys {
        &self.phys
    }

    /// Physical address of the `omap_phys_t`.
    pub fn paddr(&self) -> u64 {
        self.paddr
    }

    /// The mapping B-tree.
    pub fn tree(&self) -> &BTree {
        &self.tree
    }

    /// Finds the newest mapping of `oid` whose xid is `<= max_xid`.
    pub fn lookup(&self, oid: u64, max_xid: u64) -> Result<Option<OmapMapping>> {
        let hit = self.tree.lookup_le(|k| cmp_omap_key(k, oid, max_xid))?;
        match hit {
            Some((k, v)) => {
                let m = OmapMapping::from_kv(&k, &v)?;
                Ok((m.oid == oid && m.xid <= max_xid).then_some(m))
            }
            None => Ok(None),
        }
    }

    /// Lists every recorded version of `oid`, oldest first.
    pub fn versions(&self, oid: u64) -> Result<Vec<OmapMapping>> {
        let mut out = Vec::new();
        self.tree.scan(
            |k| match OmapKey::parse(k) {
                Ok(key) => key.oid.cmp(&oid),
                Err(_) => Ordering::Less,
            },
            |k, v| {
                out.push(OmapMapping::from_kv(k, v)?);
                Ok(Walk::Continue)
            },
        )?;
        Ok(out)
    }

    /// Lists every `(oid, xid) -> paddr` entry in the map, including historical versions.
    pub fn entries(&self) -> Result<Vec<OmapMapping>> {
        let mut out = Vec::new();
        self.tree.for_each(|k, v| {
            out.push(OmapMapping::from_kv(k, v)?);
            Ok(Walk::Continue)
        })?;
        Ok(out)
    }

    /// Like [`entries`](Self::entries) but skips damaged subtrees, returning what could be
    /// read together with the errors encountered.
    pub fn entries_tolerant(&self) -> Result<(Vec<OmapMapping>, NodeErrors)> {
        let mut out = Vec::new();
        let errors = self.tree.walk_physical_fast(
            |_| false,
            |node| {
                if node.is_leaf() {
                    for i in 0..node.len() {
                        if let Ok((k, Some(v))) = node.entry(i) {
                            if let Ok(m) = OmapMapping::from_kv(k, v) {
                                out.push(m);
                            }
                        }
                    }
                }
                Ok(Walk::Continue)
            },
        )?;
        Ok((out, errors))
    }

    /// Loads this object map into an in-memory [`OmapIndex`] using coalesced physical
    /// reads, enabling O(1) virtual-node lookups and physical-node-pruned checkpoint diffs.
    pub(crate) fn build_index(&self, live_xid: u64) -> Result<(OmapIndex, NodeErrors)> {
        OmapIndex::build(self, live_xid)
    }
}

/// In-memory index of a volume's live object map, retaining the physical B-tree node
/// topology so older checkpoints can diff their object maps without re-reading unchanged
/// subtrees.
#[derive(Debug, Clone)]
pub(crate) struct OmapIndex {
    live_xid: u64,
    tree_root_paddr: u64,
    /// Newest mapping with `xid <= live_xid` per `oid`, along with the OMAP leaf `paddr`
    /// that holds that entry.
    active: HashMap<u64, (OmapMapping, u64)>,
    /// Extra history for OIDs that have more than one version in the live OMAP (e.g. when
    /// snapshots are present): sorted ascending by `xid`, storing `(mapping, leaf_paddr)`.
    versions: HashMap<u64, Vec<(OmapMapping, u64)>>,
    /// All OIDs mentioned anywhere in this OMAP (including xids > live_xid).
    all_oids: HashSet<u64>,
    /// `(xid, oid)` pairs of `active`, sorted ascending by `xid`, for O(log N + K) queries
    /// of OIDs modified after a given historical `xid`.
    active_by_xid: Vec<(u64, u64)>,
    /// Internal OMAP node `paddr` -> child `paddr`s (for clean subtrees).
    internal_children: HashMap<u64, Vec<u64>>,
    /// Leaf OMAP node `paddr` -> distinct OIDs present in that leaf.
    leaf_oids: HashMap<u64, Vec<u64>>,
    /// Every physical node `paddr` (root, internal, or leaf) in the live OMAP whose node
    /// and entire descendant subtree read with zero errors.
    clean_nodes: HashSet<u64>,
}

/// Result of diffing a historical checkpoint's OMAP against the live [`OmapIndex`].
#[derive(Debug)]
pub(crate) struct OmapDiff {
    old_xid: u64,
    preserved_live_leaves: HashSet<u64>,
    overlay_best: HashMap<u64, OmapMapping>,
    /// Virtual OIDs whose resolved `(paddr, encrypted)` differs between `live` and `old`.
    pub changed_oids: HashSet<u64>,
    /// All OIDs seen in unshared leaves of `old_omap` (for volume attribution in orphan pools).
    pub new_oids_seen: Vec<u64>,
}

impl OmapDiff {
    /// Resolves `oid` in the historical checkpoint's OMAP at `old_xid` in O(1) RAM.
    pub fn resolve(&self, live: &OmapIndex, oid: u64) -> Option<(u64, bool)> {
        let preserved = if let Some(vers) = live.versions.get(&oid) {
            vers.iter()
                .rev()
                .find(|(m, leaf_p)| {
                    m.xid <= self.old_xid && self.preserved_live_leaves.contains(leaf_p)
                })
                .map(|(m, _)| *m)
        } else {
            live.active
                .get(&oid)
                .filter(|(m, leaf_p)| {
                    m.xid <= self.old_xid && self.preserved_live_leaves.contains(leaf_p)
                })
                .map(|(m, _)| *m)
        };
        let overlay = self.overlay_best.get(&oid).copied();
        let winner = match (preserved, overlay) {
            (Some(a), Some(b)) => Some(if b.xid >= a.xid { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        winner
            .filter(|m| !m.is_deleted())
            .map(|m| (m.paddr, m.is_encrypted()))
    }
}

impl OmapIndex {
    fn build(omap: &Omap, live_xid: u64) -> Result<(Self, NodeErrors)> {
        let mut active: HashMap<u64, (OmapMapping, u64)> = HashMap::new();
        let mut versions: HashMap<u64, Vec<(OmapMapping, u64)>> = HashMap::new();
        let mut all_oids: HashSet<u64> = HashSet::new();
        let mut internal_children: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut leaf_oids: HashMap<u64, Vec<u64>> = HashMap::new();
        // Every node that lists a child (a damaged tree may list one child from several
        // parents, or a node from itself or its descendants).
        let mut parents_of: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut visited_nodes: HashSet<u64> = HashSet::new();
        let mut bad_nodes: Vec<u64> = Vec::new();

        let errors = omap.tree.walk_physical_fast(
            |_| false,
            |node| {
                visited_nodes.insert(node.paddr);
                if node.is_leaf() {
                    let mut oids_in_leaf: Vec<u64> = Vec::with_capacity(node.len());
                    for i in 0..node.len() {
                        match node.entry(i) {
                            Ok((k, Some(v))) => {
                                if let Ok(m) = OmapMapping::from_kv(k, v) {
                                    all_oids.insert(m.oid);
                                    if oids_in_leaf.last() != Some(&m.oid) {
                                        oids_in_leaf.push(m.oid);
                                    }
                                    if m.xid <= live_xid {
                                        if let Some(list) = versions.get_mut(&m.oid) {
                                            list.push((m, node.paddr));
                                        } else if let Some(&prev) = active.get(&m.oid) {
                                            versions.insert(m.oid, vec![prev, (m, node.paddr)]);
                                        }
                                        match active.get_mut(&m.oid) {
                                            Some(slot) => {
                                                if m.xid >= slot.0.xid {
                                                    *slot = (m, node.paddr);
                                                }
                                            }
                                            None => {
                                                active.insert(m.oid, (m, node.paddr));
                                            }
                                        }
                                    }
                                } else {
                                    bad_nodes.push(node.paddr);
                                }
                            }
                            Ok((_, None)) => {}
                            Err(_) => bad_nodes.push(node.paddr),
                        }
                    }
                    oids_in_leaf.sort_unstable();
                    oids_in_leaf.dedup();
                    leaf_oids.insert(node.paddr, oids_in_leaf);
                } else {
                    let mut children = Vec::with_capacity(node.len());
                    for i in 0..node.len() {
                        match node.child_oid(i) {
                            Ok(child_p) => {
                                children.push(child_p);
                                parents_of.entry(child_p).or_default().push(node.paddr);
                            }
                            Err(_) => bad_nodes.push(node.paddr),
                        }
                    }
                    internal_children.insert(node.paddr, children);
                }
                Ok(Walk::Continue)
            },
        )?;

        for &(paddr, _) in &errors {
            bad_nodes.push(paddr);
        }
        // A damaged node and every ancestor of it (through every parent that lists it) is
        // never clean. A node listed twice (shared subtree, self- or back-reference) is
        // reported as damaged by the walk, so its listers and their ancestors are tainted
        // as well, and no clean node can reach a cycle or a shared subtree.
        let mut tainted: HashSet<u64> = HashSet::new();
        let mut work: Vec<u64> = bad_nodes;
        while let Some(cur) = work.pop() {
            if !tainted.insert(cur) {
                continue;
            }
            visited_nodes.remove(&cur);
            if let Some(parents) = parents_of.get(&cur) {
                work.extend(parents.iter().copied().filter(|p| !tainted.contains(p)));
            }
        }
        drop(parents_of);

        for list in versions.values_mut() {
            list.sort_unstable_by_key(|(m, _)| m.xid);
        }

        let mut active_by_xid: Vec<(u64, u64)> =
            active.iter().map(|(&oid, (m, _))| (m.xid, oid)).collect();
        active_by_xid.sort_unstable_by_key(|&(xid, _)| xid);

        Ok((
            Self {
                live_xid,
                tree_root_paddr: omap.tree.root().paddr,
                active,
                versions,
                all_oids,
                active_by_xid,
                internal_children,
                leaf_oids,
                clean_nodes: visited_nodes,
            },
            errors,
        ))
    }

    /// Resolves virtual `oid` at `max_xid` (`<= self.live_xid`) in O(1) RAM.
    pub fn resolve_at(&self, oid: u64, max_xid: u64) -> Option<(u64, bool)> {
        let mapping = if max_xid >= self.live_xid {
            self.active.get(&oid).map(|(m, _)| *m)
        } else if let Some(vers) = self.versions.get(&oid) {
            let idx = vers.partition_point(|(m, _)| m.xid <= max_xid);
            idx.checked_sub(1)
                .and_then(|i| vers.get(i))
                .map(|(m, _)| *m)
        } else {
            self.active
                .get(&oid)
                .filter(|(m, _)| m.xid <= max_xid)
                .map(|(m, _)| *m)
        };
        mapping
            .filter(|m| !m.is_deleted())
            .map(|m| (m.paddr, m.is_encrypted()))
    }

    /// Resolves virtual `oid` at `self.live_xid`.
    pub fn resolve_live(&self, oid: u64) -> Option<(u64, bool)> {
        self.resolve_at(oid, self.live_xid)
    }

    /// Physical block addresses of every live fs-tree node in this OMAP.
    pub fn live_node_paddrs(&self) -> HashSet<u64> {
        self.active.values().map(|(m, _)| m.paddr).collect()
    }

    /// All virtual OIDs mentioned anywhere in this OMAP.
    pub fn all_oids(&self) -> &HashSet<u64> {
        &self.all_oids
    }

    /// Marks every live OMAP leaf `paddr` under physical node `paddr` as preserved.
    ///
    /// `visited` is shared across calls of one diff: each live node is expanded at most
    /// once, so cycles terminate and shared subtrees (DAGs) cost linear time.
    fn mark_leaves_under(&self, paddr: u64, out: &mut HashSet<u64>, visited: &mut HashSet<u64>) {
        let mut stack = vec![paddr];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if self.leaf_oids.contains_key(&cur) {
                out.insert(cur);
            } else if let Some(children) = self.internal_children.get(&cur) {
                stack.extend(children.iter().copied().filter(|c| !visited.contains(c)));
            }
        }
    }

    /// Returns every virtual OID whose resolved mapping differs between `snap_xid` and
    /// `self.live_xid` within this same OMAP (zero disk I/O).
    pub fn changed_oids_for_snapshot(&self, snap_xid: u64) -> HashSet<u64> {
        let start = self.active_by_xid.partition_point(|&(x, _)| x <= snap_xid);
        let mut changed = HashSet::new();
        for &(_, oid) in self.active_by_xid.get(start..).unwrap_or_default() {
            if self.resolve_at(oid, snap_xid) != self.resolve_live(oid) {
                changed.insert(oid);
            }
        }
        changed
    }

    /// Diffs a historical checkpoint's `old_omap` at `old_xid` against this live index,
    /// reading only the physical OMAP nodes that differ from `self`.
    pub fn diff_against(&self, old_omap: &Omap, old_xid: u64) -> Result<OmapDiff> {
        let mut preserved_live_leaves: HashSet<u64> = HashSet::new();
        let mut overlay_best: HashMap<u64, OmapMapping> = HashMap::new();
        let mut new_oids_seen: Vec<u64> = Vec::new();
        let mut marked: HashSet<u64> = HashSet::new();

        if old_omap.tree.root().paddr == self.tree_root_paddr
            && self.clean_nodes.contains(&self.tree_root_paddr)
        {
            // Identical OMAP B-tree root: zero OMAP reads required.
            preserved_live_leaves.extend(self.leaf_oids.keys().copied());
        } else {
            let _ = old_omap.tree.walk_physical_fast(
                |paddr| {
                    if self.clean_nodes.contains(&paddr) {
                        self.mark_leaves_under(paddr, &mut preserved_live_leaves, &mut marked);
                        true
                    } else {
                        false
                    }
                },
                |node| {
                    if node.is_leaf() {
                        for i in 0..node.len() {
                            if let Ok((k, Some(v))) = node.entry(i) {
                                if let Ok(m) = OmapMapping::from_kv(k, v) {
                                    new_oids_seen.push(m.oid);
                                    if m.xid <= old_xid {
                                        match overlay_best.get_mut(&m.oid) {
                                            Some(slot) => {
                                                if m.xid >= slot.xid {
                                                    *slot = m;
                                                }
                                            }
                                            None => {
                                                overlay_best.insert(m.oid, m);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(Walk::Continue)
                },
            )?;
        }

        let mut diff = OmapDiff {
            old_xid,
            preserved_live_leaves,
            overlay_best,
            changed_oids: HashSet::new(),
            new_oids_seen,
        };

        // Collect all candidate OIDs whose mapping could possibly differ between live and old.
        let mut candidates: HashSet<u64> = diff.overlay_best.keys().copied().collect();
        for (leaf_p, oids) in &self.leaf_oids {
            if !diff.preserved_live_leaves.contains(leaf_p) {
                candidates.extend(oids.iter().copied());
            }
        }
        let start = self.active_by_xid.partition_point(|&(x, _)| x <= old_xid);
        for &(_, oid) in self.active_by_xid.get(start..).unwrap_or_default() {
            candidates.insert(oid);
        }

        for oid in candidates {
            if diff.resolve(self, oid) != self.resolve_live(oid) {
                diff.changed_oids.insert(oid);
            }
        }

        Ok(diff)
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::checksum::set_block_checksum;
    use crate::io::MemoryBlockDevice;
    use crate::types::{
        BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTOFF_INVALID, BTREE_INFO_SIZE,
        BTREE_NODE_HEADER_SIZE,
    };
    use std::sync::mpsc;
    use std::time::Duration;

    const BS: usize = 4096;

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A physical object-map B-tree node. Leaves map `(oid, xid)` to `paddr`; index
    /// nodes list child node addresses (keys are synthetic).
    fn node(paddr: u64, is_root: bool, level: u16, targets: &[u64]) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        let otype = if is_root {
            obj_type::BTREE
        } else {
            obj_type::BTREE_NODE
        } | obj_type::OBJ_PHYSICAL;
        put_u64(&mut b, 8, paddr);
        put_u64(&mut b, 16, 1);
        put_u32(&mut b, 24, otype);
        put_u32(&mut b, 28, obj_type::OMAP);
        let flags = BTNODE_FIXED_KV_SIZE
            | if level == 0 { BTNODE_LEAF } else { 0 }
            | if is_root { BTNODE_ROOT } else { 0 };
        let toc_len = targets.len().max(1) * 4;
        let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
        let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
        for (i, &target) in targets.iter().enumerate() {
            put_u64(&mut b, key_area + i * 16, 100 + i as u64);
            put_u64(&mut b, key_area + i * 16 + 8, 1);
            let voff = (i + 1) * 16;
            if level == 0 {
                put_u32(&mut b, val_end - voff, 0);
                put_u32(&mut b, val_end - voff + 4, BS as u32);
                put_u64(&mut b, val_end - voff + 8, target);
            } else {
                put_u64(&mut b, val_end - voff, target);
            }
            let t = BTREE_NODE_HEADER_SIZE + i * 4;
            put_u16(&mut b, t, (i * 16) as u16);
            put_u16(&mut b, t + 2, voff as u16);
        }
        let used = targets.len() * 16;
        put_u16(&mut b, 32, flags);
        put_u16(&mut b, 34, level);
        put_u32(&mut b, 36, targets.len() as u32);
        put_u16(&mut b, 42, toc_len as u16);
        put_u16(&mut b, 44, used as u16);
        put_u16(&mut b, 46, (val_end - used - (key_area + used)) as u16);
        put_u16(&mut b, 48, BTOFF_INVALID);
        put_u16(&mut b, 52, BTOFF_INVALID);
        if is_root {
            put_u32(&mut b, val_end, 1);
            put_u32(&mut b, val_end + 4, BS as u32);
            put_u32(&mut b, val_end + 8, 16);
            put_u32(&mut b, val_end + 12, 16);
            put_u64(&mut b, val_end + 24, targets.len() as u64);
            put_u64(&mut b, val_end + 32, 1);
        }
        set_block_checksum(&mut b);
        b
    }

    fn omap_phys(paddr: u64, tree: u64) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        put_u64(&mut b, 8, paddr);
        put_u64(&mut b, 16, 1);
        put_u32(&mut b, 24, obj_type::OMAP | obj_type::OBJ_PHYSICAL);
        put_u32(&mut b, 40, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u64(&mut b, 48, tree);
        set_block_checksum(&mut b);
        b
    }

    struct Image(Vec<u8>);

    impl Image {
        fn new(blocks: usize) -> Self {
            Self(vec![0u8; blocks * BS])
        }
        fn put(&mut self, paddr: u64, data: &[u8]) {
            let off = paddr as usize * BS;
            self.0[off..off + BS].copy_from_slice(data);
        }
        fn device(self) -> Arc<dyn BlockDevice> {
            Arc::new(MemoryBlockDevice::with_block_size(self.0, BS as u32))
        }
    }

    /// Runs `f` on its own thread, failing (instead of hanging) if it takes over `limit`.
    fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit)
            .expect("object-map diff did not finish (hang or runaway work)")
    }

    const LIMIT: Duration = Duration::from_secs(20);

    /// A live object map whose level-1 node `U` lists itself as a child, diffed against
    /// an older checkpoint whose object map shares the live root: the diff used to treat
    /// the root as clean and expand `U` forever (unbounded stack growth, then OOM).
    #[test]
    fn cyclic_node_shared_across_checkpoints_terminates() {
        const LEAF: u64 = 10;
        const U: u64 = 11;
        const ROOT: u64 = 12;
        const LIVE: u64 = 13;
        const OLD_ROOT: u64 = 20;
        const OLD: u64 = 21;
        let mut img = Image::new(32);
        img.put(LEAF, &node(LEAF, false, 0, &[500]));
        img.put(U, &node(U, false, 1, &[LEAF, U]));
        img.put(ROOT, &node(ROOT, true, 2, &[U]));
        img.put(LIVE, &omap_phys(LIVE, ROOT));
        img.put(OLD_ROOT, &node(OLD_ROOT, true, 3, &[ROOT]));
        img.put(OLD, &omap_phys(OLD, OLD_ROOT));
        let dev = img.device();

        let (clean, changed) = within(LIMIT, move || {
            let live = Omap::open(Arc::clone(&dev), BS as u32, LIVE, true).unwrap();
            let (index, errors) = live.build_index(10).unwrap();
            assert!(!errors.is_empty(), "the self-reference must be reported");
            let old = Omap::open(dev, BS as u32, OLD, true).unwrap();
            let diff = index.diff_against(&old, 5).unwrap();
            (index.clean_nodes.clone(), diff.changed_oids)
        });
        assert!(
            !clean.contains(&U),
            "a self-referencing node is never clean"
        );
        assert!(!clean.contains(&ROOT), "nor is any ancestor of it");
        assert!(clean.contains(&LEAF));
        // The leaf is re-read through the old tree, so its mapping is unchanged.
        assert!(!changed.contains(&100), "{changed:?}");
    }

    /// A node that lists one of its own ancestors (a back-pointer two levels up).
    #[test]
    fn back_pointer_to_ancestor_taints_the_whole_chain() {
        const LEAF: u64 = 10;
        const V: u64 = 11;
        const W: u64 = 12;
        const ROOT: u64 = 13;
        const LIVE: u64 = 14;
        const OLD_ROOT: u64 = 20;
        const OLD: u64 = 21;
        let mut img = Image::new(32);
        img.put(LEAF, &node(LEAF, false, 0, &[500]));
        img.put(V, &node(V, false, 1, &[LEAF, W]));
        img.put(W, &node(W, false, 2, &[V]));
        img.put(ROOT, &node(ROOT, true, 3, &[W]));
        img.put(LIVE, &omap_phys(LIVE, ROOT));
        img.put(OLD_ROOT, &node(OLD_ROOT, true, 4, &[ROOT]));
        img.put(OLD, &omap_phys(OLD, OLD_ROOT));
        let dev = img.device();

        let clean = within(LIMIT, move || {
            let live = Omap::open(Arc::clone(&dev), BS as u32, LIVE, true).unwrap();
            let (index, _) = live.build_index(10).unwrap();
            let old = Omap::open(dev, BS as u32, OLD, true).unwrap();
            index.diff_against(&old, 5).unwrap();
            index.clean_nodes
        });
        for p in [V, W, ROOT] {
            assert!(!clean.contains(&p), "node {p} must not be clean");
        }
    }

    /// Every level of the live object map is two nodes that both list both nodes of the
    /// level below (2^depth root-to-leaf paths over 2*depth nodes). Building the index
    /// and diffing an older checkpoint that shares a subtree must stay linear.
    #[test]
    fn diamond_shared_subtrees_diff_in_linear_time() {
        const DEPTH: u64 = 28;
        let mut img = Image::new(128);
        let a = |level: u64| 10 + 2 * level;
        let b = |level: u64| 11 + 2 * level;
        img.put(a(0), &node(a(0), false, 0, &[500]));
        img.put(b(0), &node(b(0), false, 0, &[501]));
        for level in 1..=DEPTH {
            let kids = [a(level - 1), b(level - 1)];
            img.put(a(level), &node(a(level), false, level as u16, &kids));
            img.put(b(level), &node(b(level), false, level as u16, &kids));
        }
        let root = a(DEPTH + 1);
        let live = root + 1;
        let old_root = root + 2;
        let old = root + 3;
        img.put(
            root,
            &node(root, true, DEPTH as u16 + 1, &[a(DEPTH), b(DEPTH)]),
        );
        img.put(live, &omap_phys(live, root));
        // The old checkpoint shares only `A_top`, which has a single parent: keeping just
        // the last parent of each shared node used to leave it clean, and expanding it
        // walked all 2^DEPTH paths.
        img.put(
            old_root,
            &node(old_root, true, DEPTH as u16 + 1, &[a(DEPTH)]),
        );
        img.put(old, &omap_phys(old, old_root));
        let dev = img.device();

        let clean = within(LIMIT, move || {
            let live = Omap::open(Arc::clone(&dev), BS as u32, live, true).unwrap();
            let (index, _) = live.build_index(10).unwrap();
            let old = Omap::open(dev, BS as u32, old, true).unwrap();
            index.diff_against(&old, 5).unwrap();
            index.clean_nodes
        });
        // Every shared node (and so every ancestor) is reported and tainted.
        assert!(!clean.contains(&root));
        assert!(!clean.contains(&a(DEPTH)) && !clean.contains(&b(DEPTH)));
        for level in 0..DEPTH {
            assert!(!clean.contains(&a(level)) && !clean.contains(&b(level)));
        }
    }

    /// `mark_leaves_under` on a clean-looking DAG and cycle expands each node once.
    #[test]
    fn mark_leaves_under_visits_each_node_once() {
        const DEPTH: u64 = 64;
        let mut internal_children: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut leaf_oids: HashMap<u64, Vec<u64>> = HashMap::new();
        leaf_oids.insert(0, vec![1]);
        leaf_oids.insert(1, vec![2]);
        for level in 1..=DEPTH {
            let kids = vec![2 * (level - 1), 2 * (level - 1) + 1];
            internal_children.insert(2 * level, kids.clone());
            // The second node of each level also points back at the top.
            let mut kids = kids;
            kids.push(2 * DEPTH);
            internal_children.insert(2 * level + 1, kids);
        }
        let index = OmapIndex {
            live_xid: 1,
            tree_root_paddr: 2 * DEPTH,
            active: HashMap::new(),
            versions: HashMap::new(),
            all_oids: HashSet::new(),
            active_by_xid: Vec::new(),
            internal_children,
            leaf_oids,
            clean_nodes: HashSet::new(),
        };
        let out = within(LIMIT, move || {
            let mut out = HashSet::new();
            let mut visited = HashSet::new();
            index.mark_leaves_under(2 * DEPTH, &mut out, &mut visited);
            index.mark_leaves_under(2 * DEPTH + 1, &mut out, &mut visited);
            assert!(visited.len() <= 2 * DEPTH as usize + 2);
            out
        });
        assert_eq!(out, HashSet::from([0, 1]));
    }
}
