//! [`BcachefsFs`]: an opened bcachefs device, btree roots, the btree walk and the
//! merged view of the keys.
//!
//! * Roots come from the superblock's `clean` section after a clean unmount, otherwise
//!   from the newest journal entry, whose dirty range (`last_seq ..= seq`) is replayed
//!   over the btrees.
//! * Within a node, later bsets override earlier keys at the same position; overridden
//!   keys (e.g. an inode before its whiteout) are kept as *shadowed* keys for recovery.
//! * Snapshots: of the keys at one `(inode, offset)` the one in the main subvolume's
//!   snapshot or its closest ancestor wins.
//! * Encrypted volumes open locked (the journal and btree nodes are ciphertext) unless
//!   the superblock keeps the master key in the clear; [`BcachefsFs::unlock`] derives
//!   the key from the passphrase and re-reads the journal and roots.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, BlockDevice, ExtentRun};

use bib_io::bytes::u8_at;

use crate::bkey::{parse_unpacked, ty, Bkey, Bpos, BKEY_U64S};
use crate::crypt::{self, Key};
use crate::journal::{read_journal, Jset};
use crate::node::{id, parse_node, Node, ReadCtx};
use crate::sb::{find_superblock, JsetEntry, Superblock, JSET_BTREE_KEYS, JSET_BTREE_ROOT};
use crate::values::{
    btree_ptrs, compression, extent_entries, parse_subvolume, snapshot_parent, Entry, ROOT_SUBVOL,
};

/// Deepest btree followed.
pub const MAX_LEVEL: u8 = 8;
/// Most btree nodes read per tree.
pub const MAX_NODES: usize = 1 << 22;
/// Largest node read.
pub const MAX_NODE_BYTES: usize = 4 << 20;
/// Largest coalesced read of physically contiguous btree nodes.
pub const MAX_RUN_BYTES: u64 = 8 << 20;

/// Reads exactly `len` bytes at `off` of `dev`, or `None` (short device, I/O error or
/// a length above `max`).
pub fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize, max: usize) -> Option<Vec<u8>> {
    if len > max || off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// A key with its value and provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRec {
    /// The key.
    pub k: Bkey,
    /// The value.
    pub v: Vec<u8>,
    /// Recency (bset journal sequence or jset sequence).
    pub seq: u64,
    /// Where it was read (node byte offset or jset byte offset).
    pub from: u64,
}

impl KeyRec {
    /// Inode number of an inode key (new layout: `offset`; old: `inode`).
    pub fn inum(&self) -> u64 {
        if self.k.p.inode == 0 {
            self.k.p.offset
        } else {
            self.k.p.inode
        }
    }
}

/// A merged btree: every key by position (deletions kept until snapshots are
/// resolved).
pub type View = BTreeMap<Bpos, KeyRec>;

/// The btrees this driver reads, merged.
#[derive(Debug, Default)]
pub struct Model {
    /// Inodes.
    pub inodes: View,
    /// Directory entries.
    pub dirents: View,
    /// Extents.
    pub extents: View,
    /// Subvolumes.
    pub subvols: View,
    /// Snapshots.
    pub snapshots: View,
    /// Keys overridden by newer keys at the same position, by btree.
    pub shadowed: Vec<(u32, KeyRec)>,
    /// Byte offsets of every live btree node (all btrees).
    pub live_nodes: HashSet<u64>,
    /// Problems found while reading.
    pub problems: Vec<String>,
    /// Nodes read per btree.
    pub node_counts: BTreeMap<u32, usize>,
}

/// The visibility rule for snapshots.
#[derive(Debug, Clone, Default)]
pub struct Visibility {
    rank: HashMap<u32, usize>,
}

impl Visibility {
    /// Rank of `snapshot` (lower wins); `None` when not visible.
    pub fn rank(&self, snapshot: u32) -> Option<usize> {
        if self.rank.is_empty() {
            Some(usize::try_from(snapshot).unwrap_or(usize::MAX))
        } else {
            self.rank.get(&snapshot).copied()
        }
    }
}

/// A subvolume: id, snapshot and root directory inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subvol {
    /// Subvolume id.
    pub id: u32,
    /// Its snapshot id (the head of its snapshot chain).
    pub snapshot: u32,
    /// Root directory inode.
    pub root: u64,
}

impl Model {
    /// Every subvolume key (subvolume keys are not snapshotted).
    pub fn subvolumes(&self) -> Vec<Subvol> {
        let mut out: BTreeMap<u32, Subvol> = BTreeMap::new();
        for r in self.subvols.values() {
            if r.k.ty != ty::SUBVOLUME {
                continue;
            }
            let Ok(id) = u32::try_from(r.k.p.offset) else {
                continue;
            };
            let (snapshot, root) = parse_subvolume(&r.v);
            out.insert(id, Subvol { id, snapshot, root });
        }
        out.into_values().collect()
    }

    /// The main subvolume's snapshot chain (empty when unknown: then the smallest
    /// snapshot id wins).
    pub fn visibility(&self) -> Visibility {
        let main = self
            .subvolumes()
            .into_iter()
            .find(|s| s.id == ROOT_SUBVOL)
            .map(|s| s.snapshot);
        match main {
            Some(s) => self.visibility_for(s),
            None => Visibility::default(),
        }
    }

    /// The snapshot chain of `snapshot` (a subvolume's snapshot): it and its
    /// ancestors, nearest first.
    pub fn visibility_for(&self, snapshot: u32) -> Visibility {
        let mut v = Visibility::default();
        let mut s = snapshot;
        let parents: HashMap<u32, u32> = self
            .snapshots
            .values()
            .filter(|r| r.k.ty == ty::SNAPSHOT)
            .filter_map(|r| Some((u32::try_from(r.k.p.offset).ok()?, snapshot_parent(&r.v))))
            .collect();
        for i in 0..64 {
            if s == 0 || v.rank.insert(s, i).is_some() {
                break;
            }
            match parents.get(&s) {
                Some(&p) => s = p,
                None => break,
            }
        }
        v
    }

    /// Collapses a view over snapshots: one visible, non-deleted key per
    /// `(inode, offset)`.
    pub fn collapse<'a>(view: &'a View, vis: &Visibility) -> BTreeMap<(u64, u64), &'a KeyRec> {
        let mut best: BTreeMap<(u64, u64), (usize, &KeyRec)> = BTreeMap::new();
        for (p, r) in view {
            let Some(rank) = vis.rank(p.snapshot) else {
                continue;
            };
            let slot = best.entry((p.inode, p.offset)).or_insert((rank, r));
            if rank < slot.0 {
                *slot = (rank, r);
            }
        }
        best.into_iter()
            .filter(|(_, (_, r))| !ty::is_deletion(r.k.ty))
            .map(|(k, (_, r))| (k, r))
            .collect()
    }

    fn view_mut(&mut self, btree: u32) -> Option<&mut View> {
        match btree {
            id::INODES => Some(&mut self.inodes),
            id::DIRENTS => Some(&mut self.dirents),
            id::EXTENTS => Some(&mut self.extents),
            id::SUBVOLUMES => Some(&mut self.subvols),
            id::SNAPSHOTS => Some(&mut self.snapshots),
            _ => None,
        }
    }

    /// Inserts `rec` into `btree`'s view: newer keys replace older ones, which are
    /// kept as shadowed.
    pub fn insert(&mut self, btree: u32, rec: KeyRec) {
        let Some(view) = self.view_mut(btree) else {
            return;
        };
        let pos = rec.k.p;
        let old = match view.get(&pos) {
            Some(o) if o.seq > rec.seq => {
                let r = rec;
                if !ty::is_deletion(r.k.ty) && self.shadowed.len() < 1 << 22 {
                    self.shadowed.push((btree, r));
                }
                return;
            }
            _ => view.insert(pos, rec),
        };
        if let Some(o) = old {
            if !ty::is_deletion(o.k.ty) && self.shadowed.len() < 1 << 22 {
                self.shadowed.push((btree, o));
            }
        }
    }
}

/// Btrees whose leaves are read.
pub const LEAF_TREES: [u32; 5] = [
    id::EXTENTS,
    id::INODES,
    id::DIRENTS,
    id::SUBVOLUMES,
    id::SNAPSHOTS,
];

/// A btree root: level and pointers `(dev, sector)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// Root node level.
    pub level: u8,
    /// Pointers.
    pub ptrs: Vec<(u8, u64)>,
}

/// Parses the `bkey_i`s of a journal / clean entry.
pub fn entry_keys(e: &JsetEntry) -> Vec<(Bkey, Vec<u8>)> {
    let d = &e.data;
    let mut out = Vec::new();
    let mut o = 0usize;
    while o + BKEY_U64S * 8 <= d.len() && out.len() < 1 << 16 {
        let u64s = usize::from(u8_at(d, o));
        if u64s < BKEY_U64S || u8_at(d, o + 1) & 0x7F != 1 {
            break;
        }
        let Some(end) = o.checked_add(u64s * 8).filter(|&x| x <= d.len()) else {
            break;
        };
        let k = parse_unpacked(d, o);
        out.push((
            k,
            d.get(o + BKEY_U64S * 8..end).unwrap_or_default().to_vec(),
        ));
        o = end;
    }
    out
}

/// An opened bcachefs device.
#[derive(Debug)]
pub struct BcachefsFs {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    block: u64,
    node_bytes: u64,
    bucket_bytes: u64,
    roots: BTreeMap<u32, Root>,
    jsets: Vec<Jset>,
    replay_from: Option<u64>,
    problems: Vec<String>,
    key: Option<Arc<Key>>,
    /// Unlocked with a passphrase: every node, jset and extent must be sealed.
    require_mac: bool,
}

impl BcachefsFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let sb = find_superblock(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no bcachefs superblock".into()))?;
        // Encryption switched off keeps the master key in the clear; older metadata
        // may then still be sealed while newer writes use plain checksums.
        let key = sb
            .crypt
            .as_ref()
            .and_then(crypt::plaintext_key)
            .map(Arc::new);
        Self::assemble(dev, sb, key, false)
    }

    /// Unlocks an encrypted volume with its passphrase (a no-op when not locked).
    pub fn unlock(&mut self, passphrase: &str) -> Result<(), BibFsError> {
        if !self.locked() {
            return Ok(());
        }
        let c = self
            .sb
            .crypt
            .ok_or_else(|| BibFsError::Corrupt("no crypt field".into()))?;
        let key = crypt::unlock(&c, &self.sb.uuid, passphrase)?;
        // A passphrase-protected key means encryption is on: everything is sealed,
        // and a cleartext checksum (not authenticated) must never be trusted.
        *self = Self::assemble(
            Arc::clone(&self.dev),
            self.sb.clone(),
            Some(Arc::new(key)),
            true,
        )?;
        Ok(())
    }

    fn assemble(
        dev: Arc<dyn BlockDevice>,
        sb: Superblock,
        key: Option<Arc<Key>>,
        require_mac: bool,
    ) -> Result<Self, BibFsError> {
        let block = sb.block_bytes();
        let node_bytes = sb.btree_node_sectors().saturating_mul(512);
        let bucket_bytes = sb.bucket_sectors().saturating_mul(512);
        let mut problems = Vec::new();
        if sb.csum_ok == Some(false) {
            problems.push("superblock checksum mismatch; using it anyway".into());
        }
        if sb.offset != crate::sb::SB_SECTOR * 512 {
            problems.push(format!(
                "primary superblock unusable; using the copy at byte {}",
                sb.offset
            ));
        }
        if node_bytes == 0 || node_bytes > MAX_NODE_BYTES as u64 || node_bytes < block {
            return Err(BibFsError::Corrupt(format!(
                "implausible btree node size {node_bytes}"
            )));
        }
        if sb.nr_devices > 1 {
            problems.push(format!(
                "multi-device filesystem ({} devices): only data on device {} is readable",
                sb.nr_devices, sb.dev_idx
            ));
        }
        let journal = read_journal(
            dev.as_ref(),
            &sb,
            bucket_bytes,
            block,
            key.as_deref(),
            require_mac,
        );
        if journal.bad > 0 {
            problems.push(format!(
                "{} journal entr(ies) failed their checksum",
                journal.bad
            ));
        }
        if journal.locked > 0 {
            problems.push(format!(
                "{} encrypted journal entr(ies) need the passphrase",
                journal.locked
            ));
        }
        if journal.unauthenticated > 0 {
            problems.push(format!(
                "{} journal entr(ies) rejected: not sealed on an encrypted volume",
                journal.unauthenticated
            ));
        }
        let blacklisted = journal.jsets.iter().filter(|j| j.blacklisted).count();
        if blacklisted > 0 {
            problems.push(format!(
                "{blacklisted} blacklisted journal entr(ies) ignored for replay"
            ));
        }
        let jsets = journal.jsets;
        let mut fs = Self {
            dev,
            sb,
            block,
            node_bytes,
            bucket_bytes,
            roots: BTreeMap::new(),
            jsets,
            replay_from: None,
            problems,
            key,
            require_mac,
        };
        fs.find_roots();
        Ok(fs)
    }

    fn find_roots(&mut self) {
        let clean = self.sb.clean.as_ref().filter(|_| self.sb.clean_flag());
        let newest = self.jsets.iter().rev().find(|j| !j.blacklisted);
        let (entries, replay_from): (Vec<JsetEntry>, Option<u64>) = match (clean, newest) {
            (Some((_, e)), _) => (e.clone(), None),
            (None, Some(j)) => {
                let from = j.last_seq.min(j.seq);
                // Roots: the newest root entry for each btree in the dirty range.
                let mut all: Vec<JsetEntry> = Vec::new();
                for js in self
                    .jsets
                    .iter()
                    .filter(|x| x.seq >= from && !x.blacklisted)
                {
                    all.extend(
                        js.entries
                            .iter()
                            .filter(|e| e.ty == JSET_BTREE_ROOT)
                            .cloned(),
                    );
                }
                (all, Some(from))
            }
            (None, None) => match &self.sb.clean {
                Some((_, e)) => {
                    self.problems.push(
                        "unclean shutdown and no journal entries; using the clean section".into(),
                    );
                    (e.clone(), None)
                }
                None => {
                    self.problems
                        .push("no btree roots (no clean section, no journal)".into());
                    (Vec::new(), None)
                }
            },
        };
        self.replay_from = replay_from;
        for e in entries.iter().filter(|e| e.ty == JSET_BTREE_ROOT) {
            if let Some((k, v)) = entry_keys(e).into_iter().next() {
                let ptrs = btree_ptrs(k.ty, &v);
                if !ptrs.is_empty() {
                    self.roots.insert(
                        u32::from(e.btree_id),
                        Root {
                            level: e.level,
                            ptrs,
                        },
                    );
                }
            }
        }
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// The superblock.
    pub fn sb(&self) -> &Superblock {
        &self.sb
    }

    /// Block size in bytes.
    pub fn block(&self) -> u64 {
        self.block
    }

    /// Btree node size in bytes.
    pub fn node_bytes(&self) -> u64 {
        self.node_bytes
    }

    /// Bucket size in bytes.
    pub fn bucket_bytes(&self) -> u64 {
        self.bucket_bytes
    }

    /// Btree roots.
    pub fn roots(&self) -> &BTreeMap<u32, Root> {
        &self.roots
    }

    /// Valid journal entries.
    pub fn jsets(&self) -> &[Jset] {
        &self.jsets
    }

    /// Sequence number replay starts at (`None`: clean, no replay).
    pub fn replay_from(&self) -> Option<u64> {
        self.replay_from
    }

    /// Problems found while opening.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// Whether the volume is encrypted.
    pub fn encrypted(&self) -> bool {
        self.sb.crypt.is_some()
    }

    /// Whether the volume is encrypted and its key is not loaded.
    pub fn locked(&self) -> bool {
        self.encrypted() && self.key.is_none()
    }

    /// The master key of an unlocked encrypted volume.
    pub fn key(&self) -> Option<&Key> {
        self.key.as_deref()
    }

    /// Whether every node, jset and data extent must be ChaCha20/Poly1305 sealed (an
    /// encrypted volume unlocked with its passphrase).
    pub fn require_mac(&self) -> bool {
        self.require_mac
    }

    fn read_ctx(&self) -> ReadCtx<'_> {
        ReadCtx {
            magic: self.sb.bset_magic(),
            block: self.block as usize,
            key: self.key.as_deref(),
            require_mac: self.require_mac,
            blacklist: &self.sb.journal_seq_blacklist,
        }
    }

    /// Parses a node image read from byte `off`.
    pub fn parse_node_image(&self, b: Vec<u8>, off: u64) -> Option<Node> {
        parse_node(b, off, &self.read_ctx())
    }

    /// Reads and parses the node at byte `off`.
    pub fn read_node(&self, off: u64) -> Option<Node> {
        let b = read_vec(self.dev(), off, self.node_bytes as usize, MAX_NODE_BYTES)?;
        self.parse_node_image(b, off)
    }

    /// Reads the nodes at the sorted, distinct byte offsets `offs`, coalescing
    /// physically contiguous nodes into single reads of up to [`MAX_RUN_BYTES`]
    /// (falling back to one read per node when a run cannot be read).
    pub fn read_nodes(&self, offs: &[u64]) -> Vec<(u64, Option<Node>)> {
        let nb = self.node_bytes;
        let mut out = Vec::with_capacity(offs.len());
        let mut i = 0usize;
        while let Some(&first) = offs.get(i) {
            let mut j = i + 1;
            while let (Some(&prev), Some(&next)) = (offs.get(j - 1), offs.get(j)) {
                let run = next.saturating_sub(first).saturating_add(nb);
                if prev.checked_add(nb) != Some(next) || run > MAX_RUN_BYTES {
                    break;
                }
                j += 1;
            }
            let count = (j - i) as u64;
            let run = if count > 1 {
                usize::try_from(count * nb)
                    .ok()
                    .and_then(|len| read_vec(self.dev(), first, len, MAX_RUN_BYTES as usize))
            } else {
                None
            };
            match run {
                Some(buf) => {
                    for (k, chunk) in buf.chunks(nb as usize).enumerate() {
                        let off = first + k as u64 * nb;
                        out.push((off, self.parse_node_image(chunk.to_vec(), off)));
                    }
                }
                None => {
                    for &off in offs.get(i..j).unwrap_or_default() {
                        out.push((off, self.read_node(off)));
                    }
                }
            }
            i = j;
        }
        out
    }

    fn pick_ptr(&self, ptrs: &[(u8, u64)]) -> Option<u64> {
        ptrs.iter()
            .find(|(d, _)| *d == self.sb.dev_idx)
            .and_then(|(_, s)| s.checked_mul(512))
    }

    /// Merged keys of a node: later bsets override earlier ones. Overridden keys are
    /// returned separately.
    pub fn merge_node(node: &Node) -> (BTreeMap<Bpos, KeyRec>, Vec<KeyRec>) {
        let mut map: BTreeMap<Bpos, KeyRec> = BTreeMap::new();
        let mut shadow = Vec::new();
        for (i, b) in node.bsets.iter().enumerate() {
            for kv in node.bset_keys(i) {
                let rec = KeyRec {
                    k: kv.k,
                    v: kv.v.to_vec(),
                    seq: b.journal_seq,
                    from: node.offset,
                };
                if let Some(old) = map.insert(kv.k.p, rec) {
                    if !ty::is_deletion(old.k.ty) {
                        shadow.push(old);
                    }
                }
            }
        }
        (map, shadow)
    }

    /// Reads every btree (leaves of [`LEAF_TREES`], interior nodes of the others) and
    /// replays the journal.
    pub fn load(&self, cancelled: &dyn Fn() -> bool) -> Result<Model, BibFsError> {
        let mut m = Model::default();
        for (&btree, root) in &self.roots {
            let leaves = LEAF_TREES.contains(&btree);
            self.walk(btree, root, leaves, &mut m, cancelled)?;
        }
        for t in LEAF_TREES {
            if !self.roots.contains_key(&t) {
                m.problems
                    .push(format!("no root for the {} btree", id::name(t)));
            }
        }
        if let Some(from) = self.replay_from {
            let mut n = 0usize;
            for js in self
                .jsets
                .iter()
                .filter(|j| j.seq >= from && !j.blacklisted)
            {
                for e in js
                    .entries
                    .iter()
                    .filter(|e| e.ty == JSET_BTREE_KEYS && e.level == 0)
                {
                    for (k, v) in entry_keys(e) {
                        n += 1;
                        m.insert(
                            u32::from(e.btree_id),
                            KeyRec {
                                k,
                                v,
                                seq: js.seq,
                                from: js.offset,
                            },
                        );
                    }
                }
            }
            if n > 0 {
                m.problems
                    .push(format!("replayed {n} key(s) from the journal"));
            }
        }
        Ok(m)
    }

    /// Walks one btree breadth-first, a level at a time: the nodes of each level are
    /// read in physical order with contiguous nodes coalesced into one read, so a
    /// tree laid out sequentially is read with a few large sequential I/Os instead of
    /// one seek per node.
    fn walk(
        &self,
        btree: u32,
        root: &Root,
        leaves: bool,
        m: &mut Model,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), BibFsError> {
        let mut frontier: Vec<(Vec<(u8, u64)>, u8)> = vec![(root.ptrs.clone(), root.level)];
        let mut count = 0usize;
        let mut bad = 0usize;
        let mut capped = false;
        while !frontier.is_empty() {
            if cancelled() {
                return Err(BibFsError::Cancelled);
            }
            let mut todo: Vec<(u64, u8)> = Vec::new();
            for (ptrs, level) in frontier.drain(..) {
                let Some(off) = self.pick_ptr(&ptrs) else {
                    bad += 1;
                    continue;
                };
                if count >= MAX_NODES {
                    capped = true;
                    continue;
                }
                if level > MAX_LEVEL || !m.live_nodes.insert(off) {
                    bad += 1;
                    continue;
                }
                if level == 0 && !leaves {
                    continue;
                }
                count += 1;
                todo.push((off, level));
            }
            todo.sort_unstable();
            let levels: HashMap<u64, u8> = todo.iter().copied().collect();
            let offs: Vec<u64> = todo.iter().map(|&(o, _)| o).collect();
            let mut next = Vec::new();
            for (n, (off, node)) in self.read_nodes(&offs).into_iter().enumerate() {
                if n & 0x3F == 0x3F && cancelled() {
                    return Err(BibFsError::Cancelled);
                }
                let level = levels.get(&off).copied().unwrap_or(0);
                let Some(node) = node else {
                    m.problems.push(format!(
                        "{} btree: node at byte {off} unreadable or not a btree node",
                        id::name(btree)
                    ));
                    continue;
                };
                if node.btree_id != btree || node.level != level {
                    m.problems.push(format!(
                        "{} btree: node at byte {off} is {} level {} (expected level {level})",
                        id::name(btree),
                        id::name(node.btree_id),
                        node.level
                    ));
                    continue;
                }
                if node.first_csum_bad() {
                    m.problems.push(format!(
                        "{} btree: node at byte {off} failed its checksum; read anyway",
                        id::name(btree)
                    ));
                }
                let (keys, shadow) = Self::merge_node(&node);
                if level > 0 {
                    for r in keys.values() {
                        if matches!(r.k.ty, ty::BTREE_PTR | ty::BTREE_PTR_V2) {
                            next.push((btree_ptrs(r.k.ty, &r.v), level - 1));
                        }
                    }
                    continue;
                }
                for r in shadow {
                    if m.shadowed.len() < 1 << 22 {
                        m.shadowed.push((btree, r));
                    }
                }
                for (_, r) in keys {
                    m.insert(btree, r);
                }
            }
            frontier = next;
        }
        *m.node_counts.entry(btree).or_default() += count;
        if capped {
            m.problems.push(format!(
                "{} btree: stopped after {MAX_NODES} nodes; the rest of the tree is not listed",
                id::name(btree)
            ));
        }
        if bad > 0 {
            m.problems.push(format!(
                "{} btree: {bad} pointer(s) skipped (other device, repeated or too deep)",
                id::name(btree)
            ));
        }
        Ok(())
    }

    /// The allocation map derived from live metadata: superblock area, journal
    /// buckets, every live btree node and every live extent.
    pub fn build_bitmap(&self, m: &Model) -> Result<BlockBitmap, BibFsError> {
        let total_bytes = match self.sb.device_bytes() {
            0 => self.dev.len(),
            n => n.min(self.dev.len().max(n)),
        };
        let blocks = total_bytes / self.block;
        let mut bm = BlockBitmap::new(0, self.block as u32, blocks, false)?;
        let mut mark = |off: u64, len: u64| {
            let first = off / self.block;
            let last = off.saturating_add(len).div_ceil(self.block);
            bm.set_range(first, last.saturating_sub(first), true);
        };
        let first_bucket = self.sb.member().map_or(1, |x| u64::from(x.first_bucket));
        mark(
            0,
            first_bucket
                .saturating_mul(self.bucket_bytes)
                .max(8 * 512 + 4096),
        );
        let sb_len = (1u64 << self.sb.sb_max_size_bits.min(20)) * 512;
        for &s in &self.sb.sb_offsets {
            mark(s.saturating_mul(512), sb_len);
        }
        for &b in &self.sb.journal_buckets {
            mark(b.saturating_mul(self.bucket_bytes), self.bucket_bytes);
        }
        for &n in &m.live_nodes {
            mark(n, self.node_bytes);
        }
        let vis = m.visibility();
        for r in Model::collapse(&m.extents, &vis).values() {
            if r.k.ty != ty::EXTENT {
                continue;
            }
            for (off, len) in self.extent_phys(r) {
                mark(off, len);
            }
        }
        Ok(bm)
    }

    /// Device byte ranges an extent key occupies on this device.
    pub fn extent_phys(&self, r: &KeyRec) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut crc: Option<(u32, u32, u32, u8)> = None;
        for e in extent_entries(&r.v) {
            match e {
                Entry::Crc {
                    csize,
                    usize: u,
                    offset,
                    compression: c,
                    ..
                } => crc = Some((csize, u, offset, c)),
                Entry::Ptr {
                    dev,
                    offset,
                    cached,
                    ..
                } => {
                    if dev != self.sb.dev_idx || cached {
                        continue;
                    }
                    let (start, len) = match crc {
                        Some((cs, _, _, c))
                            if c != compression::NONE && c != compression::INCOMPRESSIBLE =>
                        {
                            (offset, u64::from(cs))
                        }
                        Some((_, _, off, _)) => {
                            (offset.saturating_add(u64::from(off)), u64::from(r.k.size))
                        }
                        None => (offset, u64::from(r.k.size)),
                    };
                    out.push((start.saturating_mul(512), len.saturating_mul(512)));
                }
                Entry::Other => {}
            }
        }
        out
    }

    /// Superblock fields of note for the UI.
    pub fn summary(&self) -> serde_json::Value {
        let sb = &self.sb;
        serde_json::json!({
            "version": sb.version_string(),
            "version_min": format!("{}.{}", sb.version_min >> 10, sb.version_min & 0x3FF),
            "superblock_offset": sb.offset,
            "superblock_seq": sb.seq,
            "superblock_checksum": match sb.csum_ok { Some(true) => "ok", Some(false) => "bad", None => "unverified" },
            "internal_uuid": bib_io::bytes::format_uuid(&sb.uuid),
            "block_size": self.block,
            "btree_node_size": self.node_bytes,
            "bucket_size": self.bucket_bytes,
            "buckets": sb.member().map_or(0, |x| x.nbuckets),
            "device_index": sb.dev_idx,
            "devices": sb.nr_devices,
            "clean": sb.clean_flag() && sb.clean.is_some(),
            "fields": sb.field_names(),
            "journal_buckets": sb.journal_buckets.len(),
            "journal_entries": self.jsets.len(),
            "newest_journal_seq": self.jsets.last().map(|j| j.seq),
            "btree_roots": self.roots.keys().map(|&b| id::name(b)).collect::<Vec<_>>(),
            "metadata_checksum": sb.meta_csum_type(),
            "encrypted": sb.crypt.is_some(),
            "locked": self.locked(),
            "time_precision_ns": sb.time_precision,
        })
    }
}

/// Content of a file assembled from extent keys.
#[derive(Debug, Clone, Default)]
pub struct Content {
    /// Plain runs.
    pub runs: Vec<ExtentRun>,
    /// Inline data `(logical offset, bytes)`.
    pub inline: Vec<(u64, Vec<u8>)>,
    /// Compressed extents.
    pub compressed: Vec<Compressed>,
    /// Notes (unsupported pieces).
    pub notes: Vec<String>,
    /// File ranges whose content exists but cannot be read or trusted: reading them
    /// is an error, never silent zeros.
    pub unreadable: Vec<Unreadable>,
}

/// A file range that cannot be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// Logical byte offset in the file.
    pub logical: u64,
    /// Bytes.
    pub len: u64,
    /// Why.
    pub reason: String,
}

/// A compressed extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compressed {
    /// Logical byte offset in the file.
    pub logical: u64,
    /// Live bytes.
    pub len: u64,
    /// Device byte offset of the compressed data.
    pub phys: u64,
    /// Compressed bytes.
    pub csize: u64,
    /// Uncompressed bytes.
    pub usize: u64,
    /// Bytes of the uncompressed data before the live part.
    pub skip: u64,
    /// Codec.
    pub codec: u8,
    /// Encryption of the stored bytes (ChaCha20/Poly1305 extents).
    pub crypt: Option<ExtentCrypt>,
}

/// Nonce and MAC of an encrypted extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentCrypt {
    /// `extent_nonce` of the whole stored extent.
    pub nonce: crypt::Nonce,
    /// Checksum type (`chacha20_poly1305_*`).
    pub csum_type: u8,
    /// Stored MAC (`lo`, `hi`).
    pub csum: (u64, u64),
}

impl BcachefsFs {
    /// Assembles file content from extent keys (sorted by position, non-overlapping).
    pub fn content<'a>(&self, keys: impl IntoIterator<Item = &'a KeyRec>) -> Content {
        let mut c = Content::default();
        for r in keys {
            let start = r.k.start().saturating_mul(512);
            let len = u64::from(r.k.size).saturating_mul(512);
            match r.k.ty {
                ty::INLINE_DATA => c.inline.push((start, r.v.clone())),
                ty::EXTENT => {
                    let bad = |reason: String, c: &mut Content| {
                        c.notes.push(format!("extent at byte {start}: {reason}"));
                        c.unreadable.push(Unreadable {
                            logical: start,
                            len,
                            reason,
                        });
                    };
                    let mut crc: Option<(u32, u32, u32, u8)> = None;
                    let mut enc: Option<ExtentCrypt> = None;
                    let mut done = false;
                    let mut other_dev = false;
                    for e in extent_entries(&r.v) {
                        match e {
                            Entry::Crc {
                                csize,
                                usize: u,
                                offset,
                                compression: cm,
                                csum_type,
                                nonce,
                                csum,
                            } => {
                                crc = Some((csize, u, offset, cm));
                                enc = crypt::is_encryption(csum_type).then(|| {
                                    let compressed = cm != compression::NONE
                                        && cm != compression::INCOMPRESSIBLE;
                                    ExtentCrypt {
                                        nonce: crypt::extent_nonce(
                                            r.k.version,
                                            if compressed { cm } else { 0 },
                                            u,
                                            nonce,
                                        ),
                                        csum_type,
                                        csum,
                                    }
                                });
                            }
                            Entry::Ptr {
                                dev,
                                offset,
                                cached,
                                unwritten,
                            } => {
                                if done || cached {
                                    continue;
                                }
                                if dev != self.sb.dev_idx {
                                    other_dev = true;
                                    continue;
                                }
                                done = true;
                                if unwritten {
                                    continue;
                                }
                                if self.require_mac && enc.is_none() {
                                    // Data on a passphrase-protected volume is always
                                    // sealed; a cleartext extent key is forged or
                                    // damaged and its bytes are not authenticated.
                                    bad(
                                        "not sealed (no Poly1305 MAC) on an encrypted volume"
                                            .into(),
                                        &mut c,
                                    );
                                    continue;
                                }
                                match crc {
                                    // Encrypted extents are read whole (their MAC covers
                                    // all of the stored bytes), like compressed ones.
                                    Some((cs, us, off, cm))
                                        if enc.is_some()
                                            || (cm != compression::NONE
                                                && cm != compression::INCOMPRESSIBLE) =>
                                    {
                                        c.compressed.push(Compressed {
                                            logical: start,
                                            len,
                                            phys: offset.saturating_mul(512),
                                            csize: u64::from(cs) * 512,
                                            usize: u64::from(us) * 512,
                                            skip: u64::from(off) * 512,
                                            codec: cm,
                                            crypt: enc,
                                        });
                                    }
                                    Some((_, _, off, _)) => c.runs.push(ExtentRun {
                                        logical_offset: start,
                                        phys_offset: offset
                                            .saturating_add(u64::from(off))
                                            .checked_mul(512),
                                        len,
                                    }),
                                    None => c.runs.push(ExtentRun {
                                        logical_offset: start,
                                        phys_offset: offset.checked_mul(512),
                                        len,
                                    }),
                                }
                            }
                            Entry::Other => {}
                        }
                    }
                    if !done && other_dev {
                        bad("stored on another device".into(), &mut c);
                    }
                }
                ty::REFLINK_P => {
                    let reason = "reflinked (the reflink btree is not followed)".to_string();
                    c.notes.push(format!("extent at byte {start} is {reason}"));
                    c.unreadable.push(Unreadable {
                        logical: start,
                        len,
                        reason,
                    });
                }
                _ => {}
            }
        }
        c
    }
}

/// Disjoint, merged byte intervals `[start, end)`.
#[derive(Debug, Clone, Default)]
struct Intervals(BTreeMap<u64, u64>);

impl Intervals {
    /// The parts of `[s, e)` not covered yet.
    fn uncovered(&self, s: u64, e: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut cur = s;
        // The interval starting at or before `s` may cover its beginning.
        if let Some((_, &end)) = self.0.range(..=s).next_back() {
            cur = cur.max(end);
        }
        for (&a, &b) in self.0.range(s..e) {
            if a > cur {
                out.push((cur, a.min(e)));
            }
            cur = cur.max(b);
            if cur >= e {
                break;
            }
        }
        if cur < e {
            out.push((cur, e));
        }
        out
    }

    /// Covers `[s, e)`.
    fn insert(&mut self, mut s: u64, mut e: u64) {
        if let Some((&a, &b)) = self.0.range(..=s).next_back() {
            if b >= s {
                s = a;
                e = e.max(b);
            }
        }
        let inside: Vec<(u64, u64)> = self.0.range(s..=e).map(|(&a, &b)| (a, b)).collect();
        for (a, b) in inside {
            self.0.remove(&a);
            e = e.max(b);
        }
        self.0.insert(s, e);
    }
}

/// Keeps the parts of `c` inside `windows` (sorted, disjoint byte ranges).
fn clip_content(c: Content, windows: &[(u64, u64)], out: &mut Content) {
    let overlaps = |lo: u64, hi: u64| {
        windows
            .iter()
            .filter_map(move |&(a, b)| {
                let (s, e) = (a.max(lo), b.min(hi));
                (s < e).then_some((s, e))
            })
            .collect::<Vec<_>>()
    };
    for r in c.runs {
        for (s, e) in overlaps(r.logical_offset, r.logical_end()) {
            let cut = s - r.logical_offset;
            out.runs.push(ExtentRun {
                logical_offset: s,
                phys_offset: r.phys_offset.and_then(|p| p.checked_add(cut)),
                len: e - s,
            });
        }
    }
    for (off, data) in c.inline {
        let end = off.saturating_add(data.len() as u64);
        for (s, e) in overlaps(off, end) {
            let (Ok(a), Ok(b)) = (usize::try_from(s - off), usize::try_from(e - off)) else {
                continue;
            };
            if let Some(part) = data.get(a..b) {
                out.inline.push((s, part.to_vec()));
            }
        }
    }
    for x in c.compressed {
        for (s, e) in overlaps(x.logical, x.logical.saturating_add(x.len)) {
            out.compressed.push(Compressed {
                logical: s,
                len: e - s,
                skip: x.skip.saturating_add(s - x.logical),
                ..x
            });
        }
    }
    for u in c.unreadable {
        for (s, e) in overlaps(u.logical, u.logical.saturating_add(u.len)) {
            out.unreadable.push(Unreadable {
                logical: s,
                len: e - s,
                reason: u.reason.clone(),
            });
        }
    }
    out.notes.extend(c.notes);
}

impl BcachefsFs {
    /// Assembles file content from extent keys that may overlap (keys of several
    /// snapshots, or stale keys of older bsets and journal entries). Keys earlier in
    /// `keys` win: callers order them by snapshot depth (nearest snapshot first), then
    /// newest journal sequence first. Deletion keys (whiteouts) hide what they cover.
    /// Overlaps are clipped, so the newer key wins only where it overlaps.
    pub fn content_painted<'a>(&self, keys: impl IntoIterator<Item = &'a KeyRec>) -> Content {
        let mut taken = Intervals::default();
        let mut out = Content::default();
        for r in keys {
            let s = r.k.start().saturating_mul(512);
            let e = r.k.p.offset.saturating_mul(512);
            if s >= e {
                continue;
            }
            let windows = taken.uncovered(s, e);
            taken.insert(s, e);
            if windows.is_empty() || ty::is_deletion(r.k.ty) {
                continue;
            }
            clip_content(self.content(std::iter::once(r)), &windows, &mut out);
        }
        out.runs.sort_by_key(|r| r.logical_offset);
        out.inline.sort_by_key(|x| x.0);
        out.compressed.sort_by_key(|x| x.logical);
        out.unreadable.sort_by_key(|x| x.logical);
        out
    }
}

impl Model {
    /// The extent keys of every inode visible under `vis` (deletions included), each
    /// inode's keys ordered for [`BcachefsFs::content_painted`]: nearest snapshot
    /// first, then newest journal sequence first.
    pub fn visible_extents<'a>(view: &'a View, vis: &Visibility) -> HashMap<u64, Vec<&'a KeyRec>> {
        let mut by: HashMap<u64, Vec<(usize, &KeyRec)>> = HashMap::new();
        for (p, r) in view {
            let Some(rank) = vis.rank(p.snapshot) else {
                continue;
            };
            by.entry(p.inode).or_default().push((rank, r));
        }
        by.into_iter()
            .map(|(inum, mut keys)| {
                keys.sort_by_key(|&(rank, r)| (rank, std::cmp::Reverse(r.seq), r.k.p.offset));
                (inum, keys.into_iter().map(|(_, r)| r).collect())
            })
            .collect()
    }
}
