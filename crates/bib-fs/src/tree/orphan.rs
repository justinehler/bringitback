//! Incremental placement of recovered (orphaned) entries for deep scans.
//!
//! Block sweeps find deleted metadata in device order, so a file is often found before
//! the directory that names it. [`OrphanStream`] places what is known at each
//! [`flush`](OrphanStream::flush) and streams it straight away: an entry whose
//! directory has not been found yet goes into a synthetic folder (named by the
//! stream's `label`, e.g. `#<number>`) under [`ORPHAN_DIR`]; when the real directory
//! (or a better name) turns up later, that directory and everything under it are
//! emitted again with the same ids and their improved paths. The engine upgrades
//! `deleted_orphan` rows in place, so folders fill in while the sweep runs instead of
//! at 100 %.
//!
//! Limits are explicit: offers, synthetic folders and hints refused because a cap was
//! reached are counted and reported with a [`crate::ScanEvent::Warning`] at the next
//! flush, and entries a flush could not finish stay queued for the next one.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use serde_json::{json, Map};

use super::{join, quality, sanitize_name, to_entry, DirIndex, Emitter, Node, MAX_DEPTH};
use crate::bitmap::AllocationBitmap;
use crate::error::BibFsError;
use crate::types::{EntryKind, EntrySource, RecoveryHealth, ScanOptions, ORPHAN_DIR};

/// Most entries (including synthetic folders) an [`OrphanStream`] tracks.
pub const MAX_STREAM_NODES: usize = 1 << 21;
/// Most name hints (and folder names) kept.
pub const MAX_HINTS: usize = 1 << 22;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Placement {
    path: String,
    parent: Option<u64>,
}

#[derive(Debug, Clone)]
struct Hint {
    parent: Option<u64>,
    name: String,
    prio: u8,
}

/// What was refused because a cap was reached, and how much of it was reported.
#[derive(Debug, Default, Clone, Copy)]
struct Dropped {
    offers: u64,
    synthetic: u64,
    hints: u64,
    reported: (u64, u64, u64),
}

/// Incremental orphan placement (see the module docs).
#[derive(Debug)]
pub struct OrphanStream {
    fixed: DirIndex,
    fixed_ids: HashSet<u64>,
    nodes: HashMap<u64, Node>,
    synthetic: HashSet<u64>,
    folder_names: HashMap<u64, String>,
    hints: HashMap<u64, Hint>,
    applied: HashMap<u64, u8>,
    placed: HashMap<u64, Placement>,
    children: HashMap<u64, BTreeSet<u64>>,
    dirty: VecDeque<u64>,
    dirty_set: HashSet<u64>,
    changed: HashSet<u64>,
    /// Reused cycle-check set.
    scratch: HashSet<u64>,
    emitted: u64,
    max_nodes: usize,
    dropped: Dropped,
    label: fn(u64) -> String,
}

impl OrphanStream {
    /// A stream placing entries under the directories of earlier phases (`fixed`),
    /// never re-emitting an id in `fixed_ids`. `label` names the synthetic folder of
    /// an unknown directory id (e.g. `#1234`).
    pub fn new(fixed: DirIndex, fixed_ids: HashSet<u64>, label: fn(u64) -> String) -> Self {
        Self::with_max_nodes(fixed, fixed_ids, label, MAX_STREAM_NODES)
    }

    /// [`new`](Self::new) tracking at most `max_nodes` entries.
    pub fn with_max_nodes(
        fixed: DirIndex,
        fixed_ids: HashSet<u64>,
        label: fn(u64) -> String,
        max_nodes: usize,
    ) -> Self {
        Self {
            fixed,
            fixed_ids,
            nodes: HashMap::new(),
            synthetic: HashSet::new(),
            folder_names: HashMap::new(),
            hints: HashMap::new(),
            applied: HashMap::new(),
            placed: HashMap::new(),
            children: HashMap::new(),
            dirty: VecDeque::new(),
            dirty_set: HashSet::new(),
            changed: HashSet::new(),
            scratch: HashSet::new(),
            emitted: 0,
            max_nodes: max_nodes.max(1),
            dropped: Dropped::default(),
            label,
        }
    }

    /// Whether `id` was emitted by an earlier phase.
    pub fn is_fixed(&self, id: u64) -> bool {
        self.fixed_ids.contains(&id) || self.fixed.contains_key(&id)
    }

    /// Whether `id` is a directory of an earlier phase.
    pub fn is_fixed_dir(&self, id: u64) -> bool {
        self.fixed.contains_key(&id)
    }

    /// Whether a real (non-synthetic) entry `id` has been offered.
    pub fn contains(&self, id: u64) -> bool {
        self.nodes.contains_key(&id) && !self.synthetic.contains(&id)
    }

    /// Real entries offered so far.
    pub fn len(&self) -> usize {
        self.nodes.len().saturating_sub(self.synthetic.len())
    }

    /// `true` when nothing has been offered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entries waiting for the next flush.
    pub fn pending(&self) -> usize {
        self.dirty_set.len()
    }

    /// Entries emitted so far (re-emissions included).
    pub fn emitted(&self) -> u64 {
        self.emitted
    }

    /// Offers, synthetic folders and hints refused so far because a cap was reached.
    pub fn dropped(&self) -> u64 {
        self.dropped
            .offers
            .saturating_add(self.dropped.synthetic)
            .saturating_add(self.dropped.hints)
    }

    fn mark_dirty(&mut self, id: u64) {
        if self.dirty_set.insert(id) {
            self.dirty.push_back(id);
        }
    }

    /// Names the synthetic folder used for `id` when it is needed as a parent and
    /// never found (e.g. an orphaned directory page).
    pub fn name_folder(&mut self, id: u64, name: String) {
        if self.folder_names.contains_key(&id) {
            return;
        }
        if self.folder_names.len() < MAX_HINTS {
            self.folder_names.insert(id, name);
        } else {
            self.dropped.hints = self.dropped.hints.saturating_add(1);
        }
    }

    fn link(&mut self, id: u64, n: &Node) {
        if !n.orphan {
            if let Some(p) = n.parent {
                self.children.entry(p).or_default().insert(id);
            }
        }
    }

    fn unlink(&mut self, id: u64) {
        if let Some(p) = self.nodes.get(&id).and_then(|o| o.parent) {
            if let Some(set) = self.children.get_mut(&p) {
                set.remove(&id);
            }
        }
    }

    /// Applies the hint for `id`: an entry with no known place (or a lower-priority
    /// hint applied) takes the hint's name and directory; one that knows its
    /// directory from its own metadata but has a placeholder name takes the name only.
    fn apply_hint(&mut self, id: u64, n: &mut Node) {
        if let Some(h) = self.hints.get(&id) {
            let cur = self.applied.get(&id).copied();
            if n.orphan || cur.is_some_and(|c| c < h.prio) {
                n.name = h.name.clone();
                n.parent = h.parent;
                n.orphan = false;
                self.applied.insert(id, h.prio);
            } else if n.name.starts_with('#') {
                n.name = h.name.clone();
                self.applied.insert(id, h.prio);
            }
        }
    }

    fn full(&mut self, id: u64) -> bool {
        if !self.nodes.contains_key(&id) && self.nodes.len() >= self.max_nodes {
            self.dropped.offers = self.dropped.offers.saturating_add(1);
            return true;
        }
        false
    }

    /// Offers a recovered entry; it replaces an earlier version only when better.
    pub fn offer(&mut self, n: Node) {
        let id = n.id;
        if self.is_fixed(id) || self.full(id) {
            return;
        }
        let is_synth = self.synthetic.contains(&id);
        if let Some(old) = self.nodes.get(&id) {
            if !is_synth && quality(old) >= quality(&n) {
                return;
            }
        }
        self.applied.remove(&id);
        self.commit(n);
    }

    /// Offers a recovered entry that supersedes any earlier version (the caller
    /// merged more metadata into it); unchanged entries are not emitted again.
    pub fn offer_replace(&mut self, mut n: Node) {
        let id = n.id;
        if self.is_fixed(id) || self.full(id) {
            return;
        }
        let prev = self.applied.remove(&id);
        self.apply_hint(id, &mut n);
        if !self.synthetic.contains(&id) && self.nodes.get(&id) == Some(&n) {
            if let Some(p) = prev {
                self.applied.entry(id).or_insert(p);
            }
            return;
        }
        self.applied.remove(&id);
        self.commit(n);
    }

    fn commit(&mut self, mut n: Node) {
        let id = n.id;
        self.apply_hint(id, &mut n);
        self.unlink(id);
        self.synthetic.remove(&id);
        self.link(id, &n);
        self.mark_dirty(id);
        self.changed.insert(id);
        self.nodes.insert(id, n);
    }

    /// Records that `id` is called `name` in directory `parent` (`None`: the root).
    /// A hint replaces an earlier one of lower `prio` and renames / moves an entry
    /// that has a placeholder name, no place, or a lower-priority hint applied.
    pub fn hint(&mut self, id: u64, parent: Option<u64>, name: String, prio: u8) {
        if self.is_fixed(id) || parent == Some(id) {
            return;
        }
        match self.hints.get(&id) {
            Some(h) if h.prio >= prio => return,
            None if self.hints.len() >= MAX_HINTS => {
                self.dropped.hints = self.dropped.hints.saturating_add(1);
                return;
            }
            _ => {}
        }
        self.hints.insert(id, Hint { parent, name, prio });
        if let Some(mut n) = self.nodes.remove(&id) {
            let before = (n.name.clone(), n.parent, n.orphan);
            self.apply_hint(id, &mut n);
            if before != (n.name.clone(), n.parent, n.orphan) {
                if let Some(p) = before.1 {
                    if let Some(set) = self.children.get_mut(&p) {
                        set.remove(&id);
                    }
                }
                self.link(id, &n);
                self.mark_dirty(id);
                self.changed.insert(id);
            }
            self.nodes.insert(id, n);
        }
    }

    /// Adds a synthetic folder for the unknown directory `id`; `false` (counted and
    /// reported) when the stream is full.
    fn add_synthetic(&mut self, id: u64) -> bool {
        if self.nodes.len() >= self.max_nodes {
            self.dropped.synthetic = self.dropped.synthetic.saturating_add(1);
            return false;
        }
        let name = self
            .folder_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| (self.label)(id));
        let mut meta = Map::new();
        meta.insert("synthetic".into(), json!(true));
        let mut n = Node {
            id,
            parent: None,
            orphan: true,
            name,
            kind: EntryKind::Directory,
            deleted: true,
            source: EntrySource::DeletedOrphan,
            health: Some(RecoveryHealth::Unknown),
            meta,
            ..Node::default()
        };
        self.apply_hint(id, &mut n);
        self.link(id, &n);
        self.synthetic.insert(id);
        self.nodes.insert(id, n);
        self.mark_dirty(id);
        self.changed.insert(id);
        true
    }

    fn report_dropped(&mut self, em: &mut Emitter<'_>) {
        let d = &mut self.dropped;
        let (o, s, h) = d.reported;
        if d.offers > o || d.synthetic > s || d.hints > h {
            em.warn(format!(
                "orphan placement limits reached: {} recovered entries, {} parent folders and \
                 {} name hints were not tracked (limits: {} entries, {} hints)",
                d.offers - o,
                d.synthetic - s,
                d.hints - h,
                self.max_nodes,
                MAX_HINTS
            ));
            d.reported = (d.offers, d.synthetic, d.hints);
        }
    }

    /// Places and emits every entry offered (or moved) since the last flush. Returns
    /// how many entries were emitted.
    pub fn flush(
        &mut self,
        bitmap: Option<&dyn AllocationBitmap>,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<usize, BibFsError> {
        let mut count = 0usize;
        let limit = self.nodes.len().saturating_mul(4).saturating_add(4096);
        let mut guard = 0usize;
        let mut stack = std::mem::take(&mut self.scratch);
        let mut result = Ok(());
        while let Some(&id) = self.dirty.front() {
            if !self.dirty_set.contains(&id) {
                self.dirty.pop_front();
                continue;
            }
            guard += 1;
            if guard > limit {
                em.warn(format!(
                    "orphan placement stopped after {limit} steps; {} entries are left for \
                     the next pass",
                    self.dirty_set.len()
                ));
                break;
            }
            self.dirty.pop_front();
            stack.clear();
            result = self
                .place(id, 0, &mut stack, bitmap, opts, em, &mut count)
                .map(|_| ());
            // A cycle leaves the start entry dirty; never loop on it.
            self.dirty_set.remove(&id);
            if result.is_err() {
                break;
            }
        }
        stack.clear();
        self.scratch = stack;
        result?;
        self.report_dropped(em);
        em.flush();
        Ok(count)
    }

    fn emit_fixed(
        &mut self,
        id: u64,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        while let Some(c) = cur {
            if chain.len() > MAX_DEPTH {
                break;
            }
            match self.fixed.get(&c) {
                Some(d) if !d.emitted => {
                    chain.push(c);
                    cur = d.entry.parent_id;
                }
                _ => break,
            }
        }
        for c in chain.into_iter().rev() {
            if let Some(d) = self.fixed.get_mut(&c) {
                d.emitted = true;
                let e = d.entry.clone();
                self.emitted += 1;
                em.push(e, opts)?;
            }
        }
        Ok(())
    }

    /// Whether `target` is `start` or one of its placed ancestors.
    fn ancestors_contain(&self, start: u64, target: u64) -> bool {
        let mut cur = Some(start);
        let mut steps = 0usize;
        while let Some(c) = cur {
            if c == target {
                return true;
            }
            steps += 1;
            if steps > MAX_DEPTH {
                return true;
            }
            cur = self.placed.get(&c).and_then(|p| p.parent);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn place(
        &mut self,
        id: u64,
        depth: usize,
        stack: &mut HashSet<u64>,
        bitmap: Option<&dyn AllocationBitmap>,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        count: &mut usize,
    ) -> Result<Option<(String, bool)>, BibFsError> {
        if let Some(d) = self.fixed.get(&id) {
            let path = d.entry.path.clone();
            if !d.emitted {
                self.emit_fixed(id, opts, em)?;
            }
            return Ok(Some((path, true)));
        }
        let Some(node) = self.nodes.get(&id) else {
            return Ok(None);
        };
        let is_dir = node.kind == EntryKind::Directory;
        if !self.dirty_set.contains(&id) {
            return Ok(self.placed.get(&id).map(|p| (p.path.clone(), is_dir)));
        }
        if depth > MAX_DEPTH || !stack.insert(id) {
            return Ok(None);
        }
        let (orphan, parent) = (node.orphan, node.parent);
        let (base, pid) = if orphan {
            (ORPHAN_DIR.to_string(), None)
        } else {
            match parent {
                None => ("/".to_string(), None),
                Some(p) => {
                    if !self.is_fixed(p) && !self.nodes.contains_key(&p) {
                        self.add_synthetic(p);
                    }
                    match self.place(p, depth + 1, stack, bitmap, opts, em, count)? {
                        Some((pp, true)) if !self.ancestors_contain(p, id) => (pp, Some(p)),
                        _ => (ORPHAN_DIR.to_string(), None),
                    }
                }
            }
        };
        stack.remove(&id);
        self.dirty_set.remove(&id);
        let Some(node) = self.nodes.get(&id) else {
            return Ok(None);
        };
        let mut node = node.clone();
        node.name = sanitize_name(&node.name, id);
        let path = join(&base, &node.name);
        let changed = self
            .placed
            .get(&id)
            .is_none_or(|p| p.path != path || p.parent != pid);
        let content = self.changed.remove(&id);
        self.placed.insert(
            id,
            Placement {
                path: path.clone(),
                parent: pid,
            },
        );
        if changed || content {
            let e = to_entry(node, &path, pid, bitmap);
            self.emitted += 1;
            *count += 1;
            em.push(e, opts)?;
        }
        if is_dir && changed {
            let kids: Vec<u64> = self
                .children
                .get(&id)
                .map(|k| k.iter().copied().collect())
                .unwrap_or_default();
            for k in kids {
                if self.placed.contains_key(&k) {
                    self.mark_dirty(k);
                }
            }
        }
        Ok(Some((path, is_dir)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::tree::PlacedDir;
    use crate::types::{FsEntry, ScanEvent};

    fn label(id: u64) -> String {
        format!("#{id}")
    }

    fn node(id: u64, parent: Option<u64>, name: &str, kind: EntryKind) -> Node {
        Node {
            id,
            parent,
            name: name.into(),
            kind,
            deleted: true,
            source: EntrySource::DeletedOrphan,
            ..Node::default()
        }
    }

    fn flush(s: &mut OrphanStream) -> (Vec<FsEntry>, Vec<String>) {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let mut cb = |ev: ScanEvent| match ev {
            ScanEvent::EntriesBatch(b) => out.extend(b),
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        };
        let mut em = Emitter::new(&mut cb);
        s.flush(None, &ScanOptions::default(), &mut em).unwrap();
        drop(em);
        (out, warnings)
    }

    #[test]
    fn synthetic_parent_is_upgraded_and_children_follow() {
        let mut s = OrphanStream::new(DirIndex::new(), HashSet::new(), label);
        s.offer(node(10, Some(5), "a.txt", EntryKind::File));
        let (first, _) = flush(&mut s);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].path, "/$Orphans/#5");
        assert_eq!(first[1].path, "/$Orphans/#5/a.txt");
        assert_eq!(first[0].fs_meta["synthetic"], true);

        // The real directory turns up, named by its own parent (another orphan).
        s.offer(node(5, Some(3), "docs", EntryKind::Directory));
        s.hint(3, None, "home".into(), 1);
        let (second, _) = flush(&mut s);
        let paths: Vec<&str> = second.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"/home"), "{paths:?}");
        assert!(paths.contains(&"/home/docs"), "{paths:?}");
        assert!(paths.contains(&"/home/docs/a.txt"), "{paths:?}");
        let docs = second.iter().find(|e| e.id == 5).unwrap();
        assert!(docs.fs_meta.get("synthetic").is_none());
        assert!(flush(&mut s).0.is_empty());
        assert_eq!(s.pending(), 0);
    }

    #[test]
    fn cycles_and_fixed_parents() {
        let mut fixed = DirIndex::new();
        fixed.insert(
            1,
            PlacedDir {
                entry: FsEntry {
                    id: 1,
                    name: "live".into(),
                    path: "/live".into(),
                    kind: EntryKind::Directory,
                    ..FsEntry::default()
                },
                emitted: false,
            },
        );
        let mut s = OrphanStream::new(fixed, HashSet::new(), label);
        s.offer(node(2, Some(3), "x", EntryKind::Directory));
        s.offer(node(3, Some(2), "y", EntryKind::Directory));
        s.offer(node(4, Some(1), "f", EntryKind::File));
        s.offer(node(1, None, "dup", EntryKind::File));
        let (out, _) = flush(&mut s);
        let problems = crate::conformance::check_entries(&out);
        assert!(problems.is_empty(), "{problems:#?} {out:#?}");
        assert!(out.iter().any(|e| e.path == "/live/f"));
        assert!(out.iter().any(|e| e.path == "/live" && e.id == 1));
        assert!(out.iter().all(|e| e.name != "dup"));
    }

    #[test]
    fn caps_are_reported_not_silent() {
        let mut s = OrphanStream::with_max_nodes(DirIndex::new(), HashSet::new(), label, 2);
        s.offer(node(1, None, "a", EntryKind::File));
        s.offer(node(2, Some(9), "b", EntryKind::File));
        s.offer(node(3, None, "c", EntryKind::File));
        let (out, warnings) = flush(&mut s);
        // The synthetic parent of 2 did not fit either: 2 goes straight to the orphans.
        assert!(out.iter().any(|e| e.id == 2 && e.path == "/$Orphans/b"));
        assert!(out.iter().all(|e| e.id != 3));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(s.dropped(), 2);
        // Reported once.
        assert!(flush(&mut s).1.is_empty());
    }

    #[test]
    fn many_entries_flush_linearly() {
        let mut s = OrphanStream::new(DirIndex::new(), HashSet::new(), label);
        for i in 0..20_000u64 {
            s.offer(node(100_000 + i, Some(i % 100), "f", EntryKind::File));
        }
        let (out, _) = flush(&mut s);
        assert_eq!(out.len(), 20_100);
        for d in 0..100u64 {
            s.offer(node(d, None, &format!("d{d}"), EntryKind::Directory));
        }
        let (out, _) = flush(&mut s);
        assert_eq!(out.len(), 20_100);
        assert!(out.iter().all(|e| !e.path.starts_with("/$Orphans")));
    }
}
