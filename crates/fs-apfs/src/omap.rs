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
        let mut parent_of: HashMap<u64, u64> = HashMap::new();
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
                                parent_of.insert(child_p, node.paddr);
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
        for p in bad_nodes {
            let mut cur = p;
            while visited_nodes.remove(&cur) {
                match parent_of.get(&cur) {
                    Some(&parent) => cur = parent,
                    None => break,
                }
            }
            // If `p` itself was never inserted (e.g. unreadable child), still taint its parent.
            if let Some(&parent) = parent_of.get(&p) {
                let mut cur = parent;
                while visited_nodes.remove(&cur) {
                    match parent_of.get(&cur) {
                        Some(&up) => cur = up,
                        None => break,
                    }
                }
            }
        }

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
    fn mark_leaves_under(&self, paddr: u64, out: &mut HashSet<u64>) {
        if self.leaf_oids.contains_key(&paddr) {
            out.insert(paddr);
            return;
        }
        let mut stack = vec![paddr];
        while let Some(cur) = stack.pop() {
            if self.leaf_oids.contains_key(&cur) {
                out.insert(cur);
            } else if let Some(children) = self.internal_children.get(&cur) {
                stack.extend_from_slice(children);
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

        if old_omap.tree.root().paddr == self.tree_root_paddr
            && self.clean_nodes.contains(&self.tree_root_paddr)
        {
            // Identical OMAP B-tree root: zero OMAP reads required.
            preserved_live_leaves.extend(self.leaf_oids.keys().copied());
        } else {
            let _ = old_omap.tree.walk_physical_fast(
                |paddr| {
                    if self.clean_nodes.contains(&paddr) {
                        self.mark_leaves_under(paddr, &mut preserved_live_leaves);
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
