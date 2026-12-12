//! Driver-independent entry assembly, shared by every driver that parses flat records.
//!
//! Format parsers produce flat [`Node`]s (id, parent id, name, metadata, extents or
//! inline bytes); this module turns them into contract-conforming [`FsEntry`]s:
//! duplicate ids keep their best version, paths are resolved through cycle- and
//! depth-checked parent chains, entries whose chain is lost go under [`ORPHAN_DIR`],
//! colliding live paths are disambiguated (`name~id`), parents are emitted before
//! children, extents are sanitized, deleted content is scored against the allocation
//! bitmap, and live directories needed to place deleted entries are kept when
//! `include_live` is off.
//!
//! * [`emit_nodes`]: one shot, for a phase whose nodes are all known.
//! * [`TreeStream`]: incremental. Nodes are added while a phase (or a block sweep)
//!   runs and each [`flush`](TreeStream::flush) places and sends only what changed
//!   since the last one (`O(Δ log Δ)`, not a rebuild of everything).
//! * [`OrphanStream`]: incremental placement of recovered entries under the
//!   directories of earlier phases, with synthetic `#<id>` folders for directories not
//!   found yet that are upgraded in place when they turn up.
//!
//! Content that lives in metadata rather than in whole blocks (tails, inline data) is
//! carried as [`Node::inline`] / [`Node::segments`] and served by [`read_entry`].
//!
//! Re-sending: an entry is sent again only when its placement improved (an orphan whose
//! parent turned up; the engine upgrades orphans in place) or its content changed (size,
//! extents, inline data, generation: an early placeholder whose metadata arrived later).
//! An entry already placed in the tree is never sent again under [`ORPHAN_DIR`].

mod orphan;

pub use orphan::{OrphanStream, MAX_HINTS, MAX_STREAM_NODES};

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

pub use bib_io::bytes::{fnv64, sanitize_name};
use bib_io::bytes::{from_hex, to_hex};
use bib_io::BlockDevice;
use serde_json::{json, Map, Value};

use crate::bitmap::{score_extents, AllocationBitmap};
use crate::error::BibFsError;
use crate::extents::read_from_extents;
pub use crate::stream::Emitter;
use crate::stream::{content_fingerprint, is_orphan_path, PlaceSig, SentTracker};
use crate::types::{
    EntryKind, EntrySource, ExtentRun, FsEntry, RecoveryHealth, ScanOptions, ORPHAN_DIR,
};

/// Deepest parent chain followed when resolving paths.
pub const MAX_DEPTH: usize = 512;
/// Largest inline payload (resident data, symlink target) kept in `fs_meta`.
pub const MAX_INLINE: usize = 1 << 20;
/// Most nodes a [`TreeStream`] tracks; further new ids are counted and reported with a
/// [`crate::ScanEvent::Warning`] instead of being tracked.
pub const MAX_TREE_NODES: usize = 1 << 22;

/// One entry found by a format parser, before path resolution.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    /// Unique id (a later duplicate replaces the earlier version only when better).
    pub id: u64,
    /// Containing directory: `None` for children of the root, otherwise another node's
    /// id. A parent that is missing, not a directory or part of a cycle sends the
    /// entry to [`ORPHAN_DIR`].
    pub parent: Option<u64>,
    /// Place under [`ORPHAN_DIR`] regardless of `parent`.
    pub orphan: bool,
    /// Display name (sanitized again on emission).
    pub name: String,
    /// Entry type.
    pub kind: EntryKind,
    /// Logical size.
    pub size: u64,
    /// Creation time (ms).
    pub created: Option<i64>,
    /// Modification time (ms).
    pub modified: Option<i64>,
    /// Access time (ms).
    pub accessed: Option<i64>,
    /// No longer part of the live tree.
    pub deleted: bool,
    /// How it was found.
    pub source: EntrySource,
    /// Explicit health (otherwise: live → intact, deleted → scored).
    pub health: Option<RecoveryHealth>,
    /// Content runs.
    pub extents: Vec<ExtentRun>,
    /// Content stored in metadata (inline data, symlink targets).
    pub inline: Option<Vec<u8>>,
    /// Pieces of content stored in metadata at a logical offset (tails, inline
    /// extents), overlaid on `extents` when reading.
    pub segments: Vec<(u64, Vec<u8>)>,
    /// Generation / transaction id of the metadata this version came from (`0` when
    /// unknown). Part of the content fingerprint, so a newer version is re-sent.
    pub generation: u64,
    /// Driver-specific metadata.
    pub meta: Map<String, Value>,
}

impl Node {
    /// Fingerprint of everything except the placement (`parent`, `orphan`, `name`):
    /// two versions with equal fingerprints produce the same entry content.
    pub fn fingerprint(&self) -> u64 {
        let mut h = std::hash::DefaultHasher::new();
        content_fingerprint(self.size, &self.extents, self.generation).hash(&mut h);
        self.kind.hash(&mut h);
        self.deleted.hash(&mut h);
        self.source.hash(&mut h);
        (self.created, self.modified, self.accessed).hash(&mut h);
        self.health.map(|x| format!("{x:?}")).hash(&mut h);
        self.inline.hash(&mut h);
        self.segments.hash(&mut h);
        h.finish()
    }

    /// Whether the node carries content (or is a directory).
    pub fn has_content(&self) -> bool {
        self.kind == EntryKind::Directory
            || self.inline.is_some()
            || !self.extents.is_empty()
            || !self.segments.is_empty()
    }
}

/// Ranks two versions of the same entry: content, then a known place, then a real
/// (non-placeholder) name, then size.
pub fn quality(n: &Node) -> (bool, bool, bool, u64) {
    (
        n.has_content(),
        !n.orphan,
        !n.name.starts_with('#'),
        n.size.saturating_add(n.extents.len() as u64),
    )
}

/// Joins a directory path and a name.
pub fn join(parent: &str, name: &str) -> String {
    if parent == "/" || parent.is_empty() {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent.trim_end_matches('/'))
    }
}

/// Sorts, de-overlaps and clips extents to `size` (nothing at or past the size).
pub fn sanitize_extents(mut ext: Vec<ExtentRun>, size: u64) -> Vec<ExtentRun> {
    ext.retain(|e| e.len > 0 && e.logical_offset < size);
    ext.sort_by_key(|e| e.logical_offset);
    let mut out: Vec<ExtentRun> = Vec::with_capacity(ext.len());
    let mut end = 0u64;
    for mut e in ext {
        if e.logical_offset < end {
            let cut = end - e.logical_offset;
            if cut >= e.len {
                continue;
            }
            e.logical_offset = end;
            e.len -= cut;
            e.phys_offset = e.phys_offset.and_then(|p| p.checked_add(cut));
        }
        end = e.logical_end();
        out.push(e);
    }
    out
}

/// Appends a run, merging it with the previous one when contiguous.
pub fn push_run(out: &mut Vec<ExtentRun>, logical: u64, phys: Option<u64>, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = out.last_mut() {
        if last.logical_end() == logical {
            let contiguous = match (last.phys_offset, phys) {
                (Some(a), Some(b)) => a.checked_add(last.len) == Some(b),
                (None, None) => true,
                _ => false,
            };
            if contiguous {
                last.len = last.len.saturating_add(len);
                return;
            }
        }
    }
    out.push(ExtentRun {
        logical_offset: logical,
        phys_offset: phys,
        len,
    });
}

/// A directory resolved by [`emit_nodes`] / [`TreeStream`]: later phases place
/// recovered entries under it (emitting it on demand when `include_live` was off).
#[derive(Debug, Clone)]
pub struct PlacedDir {
    /// The directory's entry.
    pub entry: FsEntry,
    /// Whether it has been emitted.
    pub emitted: bool,
}

/// Every directory known to a scan, by id.
pub type DirIndex = HashMap<u64, PlacedDir>;

/// Resolves paths and emits `nodes` (see the module docs). Returns every resolved
/// directory, emitted or not, and the ids of every emitted entry.
pub fn emit_nodes(
    nodes: Vec<Node>,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(DirIndex, HashSet<u64>), BibFsError> {
    let mut t = TreeStream::new();
    t.add(nodes);
    t.flush(bitmap, opts, em, true)?;
    Ok((t.dir_index(bitmap), t.emitted_ids()))
}

/// Where a node was placed.
#[derive(Debug, Clone)]
struct Res {
    /// Display name (`name~id` after a live path collision).
    name: String,
    path: String,
    parent: Option<u64>,
    depth: usize,
}

/// Incremental [`emit_nodes`] (see the module docs).
///
/// Before the last flush (`last == false`), an entry whose chain is lost is held back
/// unless it is a [`EntrySource::DeletedOrphan`] (the engine upgrades only orphans in
/// place), and so are its children; the last flush sends everything.
#[derive(Debug)]
pub struct TreeStream {
    nodes: HashMap<u64, Node>,
    /// Insertion order, for deterministic emission and collision resolution.
    seq: HashMap<u64, u64>,
    next_seq: u64,
    /// Parent id → ids naming it as their parent (may hold stale links).
    children: HashMap<u64, BTreeSet<u64>>,
    res: HashMap<u64, Res>,
    /// Live path → the id that owns it.
    live_paths: HashMap<String, u64>,
    dirty: VecDeque<u64>,
    dirty_set: HashSet<u64>,
    /// Resolved since the last flush: emission candidates.
    touched: HashSet<u64>,
    /// With `include_live` off: deleted entries and the directories that place them.
    wanted: HashSet<u64>,
    held: HashSet<u64>,
    sent: SentTracker,
    /// Reused cycle-check set.
    scratch: HashSet<u64>,
    max_nodes: usize,
    dropped: u64,
    warned_dropped: u64,
    emitted: u64,
}

impl Default for TreeStream {
    fn default() -> Self {
        Self::new()
    }
}

impl TreeStream {
    /// An empty stream tracking at most [`MAX_TREE_NODES`] nodes.
    pub fn new() -> Self {
        Self::with_max_nodes(MAX_TREE_NODES)
    }

    /// An empty stream tracking at most `max_nodes` nodes.
    pub fn with_max_nodes(max_nodes: usize) -> Self {
        Self {
            nodes: HashMap::new(),
            seq: HashMap::new(),
            next_seq: 0,
            children: HashMap::new(),
            res: HashMap::new(),
            live_paths: HashMap::new(),
            dirty: VecDeque::new(),
            dirty_set: HashSet::new(),
            touched: HashSet::new(),
            wanted: HashSet::new(),
            held: HashSet::new(),
            sent: SentTracker::new(),
            scratch: HashSet::new(),
            max_nodes: max_nodes.max(1),
            dropped: 0,
            warned_dropped: 0,
            emitted: 0,
        }
    }

    /// Nodes held so far.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// `true` before any node was added.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// `true` if a node with `id` was added.
    pub fn contains(&self, id: u64) -> bool {
        self.nodes.contains_key(&id)
    }

    /// The current version of node `id`.
    pub fn get(&self, id: u64) -> Option<&Node> {
        self.nodes.get(&id)
    }

    /// Nodes waiting to be placed by the next flush.
    pub fn pending(&self) -> usize {
        self.dirty_set.len()
    }

    /// Entries emitted so far (re-emissions included).
    pub fn emitted(&self) -> u64 {
        self.emitted
    }

    /// New ids refused because the stream was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Ids of every entry emitted so far.
    pub fn emitted_ids(&self) -> HashSet<u64> {
        self.sent.ids().collect()
    }

    /// Adds nodes. A node whose id is already known replaces the earlier version only
    /// when it is better (see [`quality`]); use [`replace`](Self::replace) to supersede
    /// unconditionally.
    pub fn add(&mut self, nodes: impl IntoIterator<Item = Node>) {
        for mut n in nodes {
            n.name = sanitize_name(&n.name, n.id);
            match self.nodes.get(&n.id) {
                Some(old) if quality(old) >= quality(&n) => {}
                Some(_) => self.store(n),
                None if self.nodes.len() >= self.max_nodes => {
                    self.dropped = self.dropped.saturating_add(1);
                }
                None => self.store(n),
            }
        }
    }

    /// Adds or supersedes a node (the caller merged more metadata into it). An
    /// unchanged node is not placed or emitted again.
    pub fn replace(&mut self, mut n: Node) {
        n.name = sanitize_name(&n.name, n.id);
        match self.nodes.get(&n.id) {
            Some(old) if *old == n => {}
            None if self.nodes.len() >= self.max_nodes => {
                self.dropped = self.dropped.saturating_add(1);
            }
            _ => self.store(n),
        }
    }

    fn mark_dirty(&mut self, id: u64) {
        if self.dirty_set.insert(id) {
            self.dirty.push_back(id);
        }
    }

    fn mark_children_dirty(&mut self, id: u64) {
        let kids: Vec<u64> = self
            .children
            .get(&id)
            .map(|k| k.iter().copied().collect())
            .unwrap_or_default();
        for k in kids {
            if self.nodes.contains_key(&k) {
                self.mark_dirty(k);
            }
        }
    }

    fn store(&mut self, n: Node) {
        let id = n.id;
        if let Some(old) = self.nodes.get(&id) {
            if let Some(p) = old.parent {
                if let Some(set) = self.children.get_mut(&p) {
                    set.remove(&id);
                }
            }
        } else {
            self.seq.insert(id, self.next_seq);
            self.next_seq += 1;
        }
        if let Some(p) = n.parent {
            self.children.entry(p).or_default().insert(id);
        }
        self.nodes.insert(id, n);
        self.mark_dirty(id);
        // Children waiting for this directory (or placed under its old version) follow.
        self.mark_children_dirty(id);
    }

    /// Resolves `start` and every dirty or unresolved ancestor above it.
    fn resolve(&mut self, start: u64) {
        let mut chain: Vec<u64> = Vec::new();
        self.scratch.clear();
        // Whether a node of the chain was placed before: only then can it be a
        // resolved ancestor of the directory the chain attaches to (a cycle).
        let mut replaced = false;
        let mut cur = start;
        let orphan = || (ORPHAN_DIR.to_string(), None, 0usize);
        // (base path, base parent id, base depth) for the top of `chain`.
        let base: (String, Option<u64>, usize) = loop {
            chain.push(cur);
            self.scratch.insert(cur);
            replaced |= self.res.contains_key(&cur);
            let Some(n) = self.nodes.get(&cur) else {
                break orphan();
            };
            if n.orphan {
                break orphan();
            }
            let Some(pid) = n.parent else {
                break ("/".to_string(), None, 0);
            };
            let Some(p) = self.nodes.get(&pid) else {
                break orphan();
            };
            if p.kind != EntryKind::Directory
                || self.scratch.contains(&pid)
                || chain.len() >= MAX_DEPTH
            {
                break orphan();
            }
            if !self.dirty_set.contains(&pid) {
                if let Some(r) = self.res.get(&pid) {
                    if r.depth + chain.len() >= MAX_DEPTH || (replaced && self.resolved_under(pid))
                    {
                        break orphan();
                    }
                    break (r.path.clone(), Some(pid), r.depth + 1);
                }
            }
            cur = pid;
        };
        let (mut parent_path, mut parent_id, mut depth) = base;
        while let Some(i) = chain.pop() {
            self.dirty_set.remove(&i);
            let Some(n) = self.nodes.get(&i) else {
                continue;
            };
            let deleted = n.deleted;
            let mut name = n.name.clone();
            let mut path = join(&parent_path, &name);
            if !deleted && self.live_paths.get(&path).is_some_and(|&o| o != i) {
                name = format!("{}~{i}", n.name);
                path = join(&parent_path, &name);
            }
            let old = self.res.get(&i);
            let changed = old.is_none_or(|o| o.path != path || o.parent != parent_id);
            if changed {
                if let Some(o) = old {
                    if self.live_paths.get(&o.path) == Some(&i) {
                        let p = o.path.clone();
                        self.live_paths.remove(&p);
                    }
                }
                self.mark_children_dirty(i);
            }
            if !deleted {
                self.live_paths.entry(path.clone()).or_insert(i);
            }
            self.touched.insert(i);
            self.res.insert(
                i,
                Res {
                    name,
                    path: path.clone(),
                    parent: parent_id,
                    depth,
                },
            );
            parent_path = path;
            parent_id = Some(i);
            depth += 1;
        }
    }

    /// Whether `id` or one of its resolved ancestors is in `scratch` (the chain being
    /// resolved): attaching the chain there would close a cycle.
    fn resolved_under(&self, id: u64) -> bool {
        let mut cur = Some(id);
        let mut steps = 0usize;
        while let Some(c) = cur {
            if self.scratch.contains(&c) || steps > MAX_DEPTH {
                return true;
            }
            steps += 1;
            cur = self.res.get(&c).and_then(|r| r.parent);
        }
        false
    }

    fn key(&self, id: u64) -> (usize, u64, u64) {
        (
            self.res.get(&id).map_or(0, |r| r.depth),
            self.seq.get(&id).copied().unwrap_or(u64::MAX),
            id,
        )
    }

    /// Places everything added since the last flush and sends what is new, better
    /// placed or changed, parents first (see the type docs for `last`).
    pub fn flush(
        &mut self,
        bitmap: Option<&dyn AllocationBitmap>,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        last: bool,
    ) -> Result<(), BibFsError> {
        if self.dropped > self.warned_dropped {
            em.warn(format!(
                "{} entries were not placed: the limit of {} tracked entries was reached",
                self.dropped - self.warned_dropped,
                self.max_nodes
            ));
            self.warned_dropped = self.dropped;
        }
        while let Some(id) = self.dirty.pop_front() {
            if self.dirty_set.contains(&id) {
                self.resolve(id);
            }
        }
        let touched: Vec<u64> = self.touched.drain().collect();
        let mut cand: BTreeSet<(usize, u64, u64)> = BTreeSet::new();
        for &id in &touched {
            cand.insert(self.key(id));
        }
        if !opts.include_live {
            // Deleted entries are wanted, and so is every directory above them.
            for &id in &touched {
                if !self.nodes.get(&id).is_some_and(|n| n.deleted) {
                    continue;
                }
                self.wanted.insert(id);
                let mut p = self.res.get(&id).and_then(|r| r.parent);
                let mut guard = 0;
                while let Some(pid) = p {
                    guard += 1;
                    if guard > MAX_DEPTH || !self.wanted.insert(pid) {
                        break;
                    }
                    cand.insert(self.key(pid));
                    p = self.res.get(&pid).and_then(|r| r.parent);
                }
            }
        }
        if last {
            let held: Vec<u64> = self.held.iter().copied().collect();
            for id in held {
                cand.insert(self.key(id));
            }
        }
        while let Some((_, _, id)) = cand.pop_first() {
            let (Some(n), Some(r)) = (self.nodes.get(&id), self.res.get(&id)) else {
                continue;
            };
            if !opts.include_live && !self.wanted.contains(&id) {
                continue;
            }
            let in_tree = !is_orphan_path(&r.path);
            if !last {
                let parent_held = r.parent.is_some_and(|p| self.held.contains(&p));
                if parent_held || (!in_tree && n.source != EntrySource::DeletedOrphan) {
                    self.held.insert(id);
                    continue;
                }
            }
            if self.held.remove(&id) {
                // Children held back because of this entry are placeable now.
                if let Some(kids) = self.children.get(&id) {
                    for &k in kids {
                        if self.held.contains(&k) {
                            cand.insert(self.key(k));
                        }
                    }
                }
            }
            let sig = PlaceSig::new(&r.path, r.parent, n.fingerprint());
            if self.sent.is_current(id, &sig) {
                continue;
            }
            self.sent.record_sig(id, sig);
            let mut node = n.clone();
            node.name = r.name.clone();
            let e = to_entry(node, &r.path, r.parent, bitmap);
            self.emitted += 1;
            em.push(e, opts)?;
        }
        em.flush();
        Ok(())
    }

    /// Every resolved directory (emitted or not), for later phases (see
    /// [`OrphanStream::new`]).
    pub fn dir_index(&self, bitmap: Option<&dyn AllocationBitmap>) -> DirIndex {
        let mut out = DirIndex::new();
        for (id, n) in &self.nodes {
            if n.kind != EntryKind::Directory {
                continue;
            }
            let Some(r) = self.res.get(id) else {
                continue;
            };
            let mut node = n.clone();
            node.name = r.name.clone();
            out.insert(
                *id,
                PlacedDir {
                    entry: to_entry(node, &r.path, r.parent, bitmap),
                    emitted: self.sent.contains(*id),
                },
            );
        }
        out
    }
}

/// Builds the entry of `n` at `path` under `parent` (inline data and segments are
/// stored hex-encoded in `fs_meta` for [`read_entry`]).
pub fn to_entry(
    n: Node,
    path: &str,
    parent: Option<u64>,
    bitmap: Option<&dyn AllocationBitmap>,
) -> FsEntry {
    let extents = match n.kind {
        EntryKind::File | EntryKind::Other if n.inline.is_none() => {
            sanitize_extents(n.extents, n.size)
        }
        _ => Vec::new(),
    };
    let health = n.health.unwrap_or_else(|| {
        if !n.deleted || n.inline.is_some() {
            RecoveryHealth::Intact
        } else {
            match bitmap {
                Some(b) if !extents.is_empty() => score_extents(b, &extents),
                _ => RecoveryHealth::Unknown,
            }
        }
    });
    let mut meta = n.meta;
    if let Some(inline) = &n.inline {
        let cut = inline
            .get(..MAX_INLINE.min(inline.len()))
            .unwrap_or_default();
        meta.insert("inline_hex".into(), json!(to_hex(cut)));
    }
    if n.inline.is_none() && !n.segments.is_empty() && n.kind != EntryKind::Directory {
        let mut total = 0usize;
        let mut segs = Vec::new();
        for (off, data) in &n.segments {
            if *off >= n.size || total >= MAX_INLINE {
                continue;
            }
            let room = MAX_INLINE - total;
            let keep = usize::try_from(n.size - off)
                .unwrap_or(usize::MAX)
                .min(data.len())
                .min(room);
            let cut = data.get(..keep).unwrap_or_default();
            total += cut.len();
            segs.push(json!({ "offset": off, "hex": to_hex(cut) }));
        }
        meta.insert("inline_segments".into(), Value::Array(segs));
    }
    if n.generation != 0 && !meta.contains_key("generation") {
        meta.insert("generation".into(), json!(n.generation));
    }
    FsEntry {
        id: n.id,
        parent_id: parent,
        name: n.name,
        path: path.to_string(),
        kind: n.kind,
        size: n.size,
        created: n.created,
        modified: n.modified,
        accessed: n.accessed,
        deleted: n.deleted,
        source: n.source,
        health,
        extents,
        fs_meta: Value::Object(meta),
    }
}

/// Reads entry content: inline bytes from `fs_meta.inline_hex` when present, nothing
/// for directories, otherwise the entry's extents with `fs_meta.inline_segments`
/// overlaid.
pub fn read_entry(
    dev: &dyn BlockDevice,
    entry: &FsEntry,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, BibFsError> {
    if let Some(hex) = entry.fs_meta.get("inline_hex").and_then(Value::as_str) {
        let data = from_hex(hex).unwrap_or_default();
        let len = data
            .len()
            .min(usize::try_from(entry.size).unwrap_or(usize::MAX));
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        let src = data.get(start.min(len)..len).unwrap_or_default();
        let n = src.len().min(buf.len());
        if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
        return Ok(n);
    }
    if entry.kind == EntryKind::Directory {
        return Ok(0);
    }
    let n = read_from_extents(dev, &entry.extents, entry.size, offset, buf)?;
    if let Some(segs) = entry
        .fs_meta
        .get("inline_segments")
        .and_then(Value::as_array)
    {
        overlay_segments(segs, offset, buf.get_mut(..n).unwrap_or_default());
    }
    Ok(n)
}

/// Copies the parts of `fs_meta.inline_segments` that fall in `[offset, offset +
/// buf.len())` into `buf`.
fn overlay_segments(segs: &[Value], offset: u64, buf: &mut [u8]) {
    let end = offset.saturating_add(buf.len() as u64);
    for s in segs {
        let Some(soff) = s.get("offset").and_then(Value::as_u64) else {
            continue;
        };
        let Some(data) = s.get("hex").and_then(Value::as_str).and_then(from_hex) else {
            continue;
        };
        let send = soff.saturating_add(data.len() as u64);
        let lo = soff.max(offset);
        let hi = send.min(end);
        if lo >= hi {
            continue;
        }
        let (Ok(src_lo), Ok(dst_lo), Ok(n)) = (
            usize::try_from(lo - soff),
            usize::try_from(lo - offset),
            usize::try_from(hi - lo),
        ) else {
            continue;
        };
        if let (Some(d), Some(src)) = (
            buf.get_mut(dst_lo..dst_lo.saturating_add(n)),
            data.get(src_lo..src_lo.saturating_add(n)),
        ) {
            d.copy_from_slice(src);
        }
    }
}

/// Reads raw device bytes (`0` at or past the end).
pub fn read_raw(
    dev: &dyn BlockDevice,
    phys_offset: u64,
    buf: &mut [u8],
) -> Result<usize, BibFsError> {
    if phys_offset >= dev.len() {
        return Ok(0);
    }
    Ok(dev.read_at(phys_offset, buf)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::types::ScanEvent;

    fn node(id: u64, parent: Option<u64>, name: &str, kind: EntryKind, deleted: bool) -> Node {
        Node {
            id,
            parent,
            name: name.into(),
            kind,
            deleted,
            ..Node::default()
        }
    }

    fn run(nodes: Vec<Node>, include_live: bool) -> Vec<FsEntry> {
        let mut out = Vec::new();
        let mut cb = |ev: ScanEvent| {
            if let ScanEvent::EntriesBatch(b) = ev {
                out.extend(b);
            }
        };
        let mut em = Emitter::new(&mut cb);
        let opts = ScanOptions {
            include_live,
            ..ScanOptions::default()
        };
        emit_nodes(nodes, None, &opts, &mut em).unwrap();
        drop(em);
        out
    }

    fn flush(t: &mut TreeStream, last: bool) -> (Vec<FsEntry>, Vec<String>) {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let mut cb = |ev: ScanEvent| match ev {
            ScanEvent::EntriesBatch(b) => out.extend(b),
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        };
        let mut em = Emitter::new(&mut cb);
        t.flush(None, &ScanOptions::default(), &mut em, last)
            .unwrap();
        drop(em);
        (out, warnings)
    }

    #[test]
    fn resolves_paths_orphans_cycles_and_collisions() {
        let nodes = vec![
            node(1, None, "d", EntryKind::Directory, false),
            node(2, Some(1), "f", EntryKind::File, false),
            node(3, Some(99), "lost", EntryKind::File, true),
            node(4, Some(5), "a", EntryKind::Directory, true),
            node(5, Some(4), "b", EntryKind::Directory, true),
            node(6, Some(1), "f", EntryKind::File, false),
            node(7, Some(2), "under-file", EntryKind::File, true),
            node(2, None, "dup", EntryKind::File, false),
            node(8, Some(1), "", EntryKind::File, true),
        ];
        let e = run(nodes, true);
        let problems = crate::conformance::check_entries(&e);
        assert!(problems.is_empty(), "{problems:#?}");
        let path = |id: u64| e.iter().find(|x| x.id == id).unwrap().path.clone();
        assert_eq!(path(2), "/d/f");
        assert_eq!(path(3), "/$Orphans/lost");
        assert!(path(4).starts_with("/$Orphans"));
        assert_eq!(path(6), "/d/f~6");
        assert_eq!(path(7), "/$Orphans/under-file");
        assert_eq!(path(8), "/d/#8");
        assert_eq!(e.len(), 8);

        let only_deleted = run(
            vec![
                node(1, None, "d", EntryKind::Directory, false),
                node(2, Some(1), "x", EntryKind::File, false),
                node(3, Some(1), "y", EntryKind::File, true),
            ],
            false,
        );
        let ids: Vec<u64> = only_deleted.iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![1, 3]);
    }

    #[test]
    fn emit_nodes_returns_dir_index() {
        let mut out = Vec::new();
        let mut cb = |ev: ScanEvent| {
            if let ScanEvent::EntriesBatch(b) = ev {
                out.extend(b);
            }
        };
        let mut em = Emitter::new(&mut cb);
        let opts = ScanOptions {
            include_live: false,
            ..ScanOptions::default()
        };
        let (dirs, emitted) = emit_nodes(
            vec![
                node(1, None, "a", EntryKind::Directory, false),
                node(2, None, "b", EntryKind::Directory, false),
                node(3, Some(1), "gone", EntryKind::File, true),
            ],
            None,
            &opts,
            &mut em,
        )
        .unwrap();
        drop(em);
        assert!(dirs[&1].emitted);
        assert!(!dirs[&2].emitted);
        assert_eq!(dirs[&2].entry.path, "/b");
        assert_eq!(emitted, HashSet::from([1, 3]));
    }

    #[test]
    fn incremental_flushes_send_only_changes() {
        let mut t = TreeStream::new();
        // A deleted orphan whose directory is not known yet.
        let mut f = node(10, Some(5), "a.txt", EntryKind::File, true);
        f.source = EntrySource::DeletedOrphan;
        t.add([f.clone()]);
        // A deleted non-orphan with a lost chain is held back until the end.
        let mut g = node(11, Some(6), "b.txt", EntryKind::File, true);
        g.source = EntrySource::DeletedFast;
        t.add([g]);
        let (first, _) = flush(&mut t, false);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].path, "/$Orphans/a.txt");
        // Nothing new: nothing sent.
        assert!(flush(&mut t, false).0.is_empty());
        // The directory turns up: the orphan moves into the tree.
        t.add([node(5, None, "docs", EntryKind::Directory, true)]);
        let (second, _) = flush(&mut t, false);
        let paths: Vec<&str> = second.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/docs", "/docs/a.txt"]);
        // Content arrives for the placeholder: re-sent in place.
        let mut fuller = f.clone();
        fuller.size = 4096;
        fuller.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(8192),
            len: 4096,
        }];
        t.add([fuller]);
        let (third, _) = flush(&mut t, false);
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].size, 4096);
        assert_eq!(third[0].path, "/docs/a.txt");
        // A worse duplicate changes nothing.
        t.add([f]);
        assert!(flush(&mut t, false).0.is_empty());
        // The last flush releases what was held.
        let (last, _) = flush(&mut t, true);
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].id, 11);
        assert_eq!(last[0].path, "/$Orphans/b.txt");
    }

    #[test]
    fn held_children_follow_their_parent_and_cap_warns() {
        let mut t = TreeStream::with_max_nodes(3);
        let mut d = node(1, Some(77), "lostdir", EntryKind::Directory, true);
        d.source = EntrySource::DeletedFast;
        let mut c = node(2, Some(1), "child", EntryKind::File, true);
        c.source = EntrySource::DeletedOrphan;
        t.add([d, c]);
        assert!(flush(&mut t, false).0.is_empty());
        // The parent's parent turns up: both are placed, parent first.
        t.add([node(77, None, "root", EntryKind::Directory, true)]);
        let (out, _) = flush(&mut t, false);
        let paths: Vec<&str> = out.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/root", "/root/lostdir", "/root/lostdir/child"]);
        // Full: a new id is refused and reported, never silently.
        t.add([node(9, None, "x", EntryKind::File, false)]);
        assert_eq!(t.dropped(), 1);
        let (_, warnings) = flush(&mut t, true);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(flush(&mut t, true).1.is_empty());
    }

    #[test]
    fn extent_helpers() {
        let mut v = Vec::new();
        push_run(&mut v, 0, Some(100), 10);
        push_run(&mut v, 10, Some(110), 10);
        push_run(&mut v, 20, None, 5);
        push_run(&mut v, 25, None, 5);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].len, 20);
        let s = sanitize_extents(
            vec![
                ExtentRun {
                    logical_offset: 5,
                    phys_offset: Some(5),
                    len: 10,
                },
                ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(0),
                    len: 10,
                },
                ExtentRun {
                    logical_offset: 50,
                    phys_offset: Some(0),
                    len: 10,
                },
            ],
            20,
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].logical_offset, 10);
        assert_eq!(s[1].phys_offset, Some(10));
        assert_eq!(sanitize_name("a/b", 1), "a%2Fb");
        assert_eq!(sanitize_name("..", 1), "%2E%2E");
    }

    #[test]
    fn inline_and_segments_read_back() {
        let dev = bib_io::MemoryBlockDevice::new(vec![0xAAu8; 8192]);
        let mut n = node(1, None, "f", EntryKind::File, false);
        n.size = 10;
        n.inline = Some(b"0123456789xyz".to_vec());
        let e = to_entry(n, "/f", None, None);
        let mut b = [0u8; 16];
        assert_eq!(read_entry(&dev, &e, 2, &mut b).unwrap(), 8);
        assert_eq!(&b[..8], b"23456789");
        let mut s = node(2, None, "s", EntryKind::File, false);
        s.size = 6000;
        s.extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(0),
            len: 4096,
        }];
        s.segments = vec![(4096, vec![0x55; 2000])];
        let e = to_entry(s, "/s", None, None);
        let mut b = vec![0u8; 6000];
        assert_eq!(read_entry(&dev, &e, 0, &mut b).unwrap(), 6000);
        assert!(b[..4096].iter().all(|&x| x == 0xAA));
        assert!(b[4096..6000].iter().all(|&x| x == 0x55));
        let mut r = [0u8; 4];
        assert_eq!(read_raw(&dev, 8190, &mut r).unwrap(), 2);
        assert_eq!(read_raw(&dev, 9000, &mut r).unwrap(), 0);
    }
}
