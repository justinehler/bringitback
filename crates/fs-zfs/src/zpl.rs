//! The ZFS POSIX Layer: master node, directory ZAPs, file attributes and the unlinked
//! (delete) queue of one filesystem object set.

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::BibFsError;

use crate::blkptr::BlkPtr;
use crate::bytes::corrupt;
use crate::dnode::{ot, Dnode, ObjsetPhys};
use crate::pool::Pool;
use crate::sa::{parse_bonus, SaTable, Znode};
use crate::zap;

/// ZPL master node object.
pub const MASTER_NODE_OBJ: u64 = 1;
/// Bits of a directory entry value holding the object number.
pub const DIRENT_OBJ_MASK: u64 = (1 << 48) - 1;
const MAX_NODES: usize = 20_000_000;
const MAX_WARNINGS: usize = 64;

/// One ZPL object.
#[derive(Debug, Clone)]
pub struct Node {
    /// Object number.
    pub obj: u64,
    /// Its dnode.
    pub dnode: Dnode,
    /// Its attributes.
    pub z: Znode,
}

/// A directory entry pointing at an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Directory object.
    pub parent: u64,
    /// Raw name.
    pub name: Vec<u8>,
}

/// The decoded namespace of one ZPL object set.
#[derive(Debug, Clone, Default)]
pub struct ZplTree {
    /// Root directory object.
    pub root: u64,
    /// Every object found (by directory walk, delete queue or dnode sweep).
    pub nodes: HashMap<u64, Node>,
    /// The first directory entry found for each object.
    pub links: HashMap<u64, Link>,
    /// Objects in the unlinked set (deleted but not yet freed).
    pub unlinked: Vec<u64>,
    /// Objects found only by sweeping the dnode array.
    pub unreachable: Vec<u64>,
    /// System objects (master node, SA tables, delete queue).
    pub system: HashSet<u64>,
    /// SA registry and layouts.
    pub sa: SaTable,
    /// Damaged structures that were skipped.
    pub warnings: Vec<String>,
    /// Count of damaged structures.
    pub damaged: usize,
    /// `meta_dnode` indirect and L0 block pointers visited cleanly during a live sweep,
    /// enabling CoW pruning of unchanged dnode subtrees in older txgs.
    pub(crate) meta_bps: HashSet<BlkPtr>,
}

impl ZplTree {
    fn warn(&mut self, msg: String) {
        self.damaged += 1;
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(msg);
        }
    }

    /// The node of `obj`.
    pub fn node(&self, obj: u64) -> Option<&Node> {
        self.nodes.get(&obj)
    }
}

/// `true` for dnode types that hold ZPL files or directories.
pub fn is_zpl_object(dn: &Dnode) -> bool {
    matches!(dn.typ, ot::PLAIN_FILE_CONTENTS | ot::DIRECTORY_CONTENTS)
        && matches!(dn.bonustype, ot::SA | ot::ZNODE)
}

/// Loads the namespace of a ZPL object set. With `sweep`, every dnode of the object
/// set is also examined to find ZPL objects no directory references.
pub fn load(
    pool: &Pool,
    os: &ObjsetPhys,
    sweep: bool,
    stop: &dyn Fn() -> bool,
) -> Result<ZplTree, BibFsError> {
    load_pruned(pool, os, sweep, None, false, stop)
}

/// Like [`load`], optionally pruning `meta_dnode` dnode-sweep subtrees whose `BlkPtr`
/// appears in `skip_meta_bps` (for historical txg diffs) or recording clean `meta_dnode`
/// `BlkPtr`s into `ZplTree::meta_bps` when `record_meta_bps` is `true`.
pub(crate) fn load_pruned(
    pool: &Pool,
    os: &ObjsetPhys,
    sweep: bool,
    skip_meta_bps: Option<&HashSet<BlkPtr>>,
    record_meta_bps: bool,
    stop: &dyn Fn() -> bool,
) -> Result<ZplTree, BibFsError> {
    let meta = &os.meta_dnode;
    let master = pool
        .dnode(meta, MASTER_NODE_OBJ)?
        .ok_or_else(|| corrupt("ZPL master node missing"))?;
    let mz = zap::read(pool, &master)?;
    let root = mz
        .get("ROOT")
        .ok_or_else(|| corrupt("ZPL master node has no ROOT"))?;
    let mut t = ZplTree {
        root,
        ..ZplTree::default()
    };
    t.system.insert(MASTER_NODE_OBJ);
    // Every object the master node names (SA tables, unlinked set, `.zfs/shares`, ...)
    // is internal.
    for e in &mz.entries {
        if let Some(v) = e.value().filter(|&v| v != root) {
            t.system.insert(v);
        }
    }
    t.sa = match mz.get("SA_ATTRS") {
        Some(sa) => {
            t.system.insert(sa);
            match SaTable::load(pool, meta, sa) {
                Ok(s) => s,
                Err(e) => {
                    t.warn(format!("SA registry unreadable: {e}"));
                    SaTable::defaults()
                }
            }
        }
        None => SaTable::defaults(),
    };
    if let Some(sa) = mz.get("SA_ATTRS") {
        if let Ok(Some(dn)) = pool.dnode(meta, sa) {
            if let Ok(z) = zap::read(pool, &dn) {
                for e in &z.entries {
                    if let Some(v) = e.value() {
                        t.system.insert(v);
                    }
                }
            }
        }
    }
    // Directory walk from the root.
    let mut queue = VecDeque::new();
    match load_node(pool, meta, root, &t.sa) {
        Ok(n) => {
            t.nodes.insert(root, n);
            queue.push_back(root);
        }
        Err(e) => return Err(corrupt(format!("root directory unreadable: {e}"))),
    }
    'walk: while let Some(dir) = queue.pop_front() {
        if stop() {
            return Err(BibFsError::Cancelled);
        }
        let Some(dn) = t.nodes.get(&dir).map(|n| n.dnode.clone()) else {
            continue;
        };
        let entries = match zap::read(pool, &dn) {
            Ok(z) => {
                if z.damaged > 0 {
                    t.warn(format!("directory {dir}: {} damaged ZAP blocks", z.damaged));
                }
                if z.capped {
                    t.warn(format!(
                        "directory {dir}: listing stopped after {} entries",
                        z.entries.len()
                    ));
                }
                z.entries
            }
            Err(e) => {
                t.warn(format!("directory {dir} unreadable: {e}"));
                continue;
            }
        };
        for e in entries {
            let Some(v) = e.value() else { continue };
            let obj = v & DIRENT_OBJ_MASK;
            if obj == 0 || t.links.contains_key(&obj) || obj == root {
                continue;
            }
            if t.nodes.len() >= MAX_NODES {
                t.warn(format!(
                    "stopped listing after {MAX_NODES} objects; the rest of the tree is not listed"
                ));
                break 'walk;
            }
            t.links.insert(
                obj,
                Link {
                    parent: dir,
                    name: e.name.clone(),
                },
            );
            if t.nodes.contains_key(&obj) {
                continue;
            }
            match load_node(pool, meta, obj, &t.sa) {
                Ok(n) => {
                    let is_dir = n.z.is_dir();
                    t.nodes.insert(obj, n);
                    if is_dir {
                        queue.push_back(obj);
                    }
                }
                Err(err) => t.warn(format!(
                    "{} (object {obj}) unreadable: {err}",
                    String::from_utf8_lossy(&e.name)
                )),
            }
        }
    }
    // Extended-attribute directories (and the attribute files in them) hang off
    // `ZPL_XATTR`, not off any directory: they are internal, never orphans.
    let mut xattr_dirs: Vec<u64> = t
        .nodes
        .values()
        .map(|n| n.z.xattr)
        .filter(|&x| x != 0)
        .collect();
    xattr_dirs.sort_unstable();
    xattr_dirs.dedup();
    for xd in xattr_dirs {
        t.system.insert(xd);
        if let Ok(Some(dn)) = pool.dnode(meta, xd) {
            if let Ok(z) = zap::read(pool, &dn) {
                for e in z.entries {
                    if let Some(v) = e.value() {
                        t.system.insert(v & DIRENT_OBJ_MASK);
                    }
                }
            }
        }
    }
    // Unlinked set: deleted while open, not yet freed.
    if let Some(dq) = mz.get("DELETE_QUEUE") {
        t.system.insert(dq);
        match pool.dnode(meta, dq).and_then(|d| match d {
            Some(d) => zap::read(pool, &d),
            None => Ok(zap::Zap::default()),
        }) {
            Ok(z) => {
                for e in z.entries {
                    let Some(obj) = e.value() else { continue };
                    if t.nodes.contains_key(&obj) {
                        continue;
                    }
                    if let Ok(n) = load_node(pool, meta, obj, &t.sa) {
                        t.nodes.insert(obj, n);
                        t.unlinked.push(obj);
                    }
                }
            }
            Err(e) => t.warn(format!("unlinked set unreadable: {e}")),
        }
    }
    if sweep {
        let sa = t.sa.clone();
        let mut found: Vec<Node> = Vec::new();
        let mut dmg: Vec<String> = Vec::new();
        let mut recorded_bps: HashSet<BlkPtr> = HashSet::new();
        let mut bp_cb = |bp: &BlkPtr| {
            recorded_bps.insert(*bp);
        };
        let on_bp: Option<&mut dyn FnMut(&BlkPtr)> = if record_meta_bps {
            Some(&mut bp_cb)
        } else {
            None
        };
        let finished = pool.for_each_dnode_pruned(
            meta,
            stop,
            skip_meta_bps,
            on_bp,
            &mut |obj, dn| {
                if obj <= MASTER_NODE_OBJ || !is_zpl_object(&dn) {
                    return;
                }
                if let Some(z) = parse_bonus(&dn, &sa).filter(|z| !z.is_xattr()) {
                    found.push(Node { obj, dnode: dn, z });
                }
            },
            &mut |blk, _, e| dmg.push(format!("dnode block {blk}: {e}")),
        )?;
        if !finished {
            return Err(BibFsError::Cancelled);
        }
        let sweep_clean = dmg.is_empty();
        for d in dmg {
            t.warn(d);
        }
        if record_meta_bps && sweep_clean {
            t.meta_bps = recorded_bps;
        }
        for n in found {
            if t.nodes.contains_key(&n.obj) || t.system.contains(&n.obj) {
                continue;
            }
            if t.nodes.len() >= MAX_NODES {
                t.warn(format!(
                    "dnode sweep: stopped after {MAX_NODES} objects; further unreferenced \
                     objects are not listed"
                ));
                break;
            }
            t.unreachable.push(n.obj);
            t.nodes.insert(n.obj, n);
        }
        t.unreachable.sort_unstable();
    }
    Ok(t)
}

/// Loads object `obj` with its attributes.
pub fn load_node(pool: &Pool, meta: &Dnode, obj: u64, sa: &SaTable) -> Result<Node, BibFsError> {
    let dn = pool
        .dnode(meta, obj)?
        .ok_or_else(|| corrupt("free dnode"))?;
    let z = parse_bonus(&dn, sa).ok_or_else(|| corrupt("no ZPL attributes"))?;
    Ok(Node { obj, dnode: dn, z })
}
