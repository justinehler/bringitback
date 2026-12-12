//! Incremental placement and emission of recovered entries.
//!
//! Every recovered entry (a candidate inode, or a deleted name whose inode is lost)
//! has a wanted parent: the directory of its best name (a live directory first, then
//! a recovered one) or the parent recorded in its own metadata. [`Placer::flush`]
//! re-places only what changed since the previous flush (new or changed candidates,
//! new names, and the entries under a directory whose placement changed) and sends an
//! entry only when its place or content differs from what was sent, so the repeated
//! flushes of a long free-space sweep cost `O(Δ)` rather than a rebuild of everything.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use bib_fs::stream::{content_fingerprint, is_orphan_path, PlaceSig, SentTracker};
use bib_fs::tree::{join, Emitter, MAX_DEPTH};
use bib_fs::{
    score_extents, BibFsError, BlockBitmap, EntryKind, EntrySource, FsEntry, RecoveryHealth,
    ScanOptions, ORPHAN_DIR,
};
use bib_io::bytes::fnv64;
use serde_json::json;

use super::{
    build_entry, is_realtime, kind_of_ftype, live_entry, ms, Args, Cand, NameRef, Recovery, Walk,
};
use crate::fs::XfsFs;

/// Id tag of name-only entries (a deleted name whose inode is gone).
const TAG_NAME: u64 = 1 << 63;

/// Where a recovered entry goes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Placement {
    name: String,
    path: String,
    parent_id: Option<u64>,
    /// Live directory it hangs off (emitted on demand when live entries are not).
    live_parent: Option<u64>,
    /// Recovered directories above it.
    depth: usize,
}

impl Placement {
    fn orphan(name: String) -> Self {
        Self {
            path: join(ORPHAN_DIR, &name),
            name,
            parent_id: None,
            live_parent: None,
            depth: 0,
        }
    }
}

/// Placement state kept across flushes.
#[derive(Debug)]
pub(super) struct Placer {
    rootino: u64,
    /// Names (indexes into [`Recovery::names`]) seen so far, by inode and by parent.
    names_seen: usize,
    by_ino: HashMap<u64, Vec<usize>>,
    by_parent: HashMap<u64, Vec<usize>>,
    /// Entries of [`Recovery::changed`] seen so far.
    changed_seen: usize,
    /// Chosen name of each candidate.
    best: HashMap<u64, usize>,
    /// Name-only entries: id → name, and the id given to each (parent, name).
    lost: HashMap<u64, usize>,
    lost_ids: HashMap<(Option<u64>, String), u64>,
    /// Wanted parent of each entry, and the entries wanting each parent.
    wanted: HashMap<u64, Option<u64>>,
    kids: HashMap<u64, HashSet<u64>>,
    placed: HashMap<u64, Placement>,
    /// Entries to re-place at the next flush.
    dirty: BTreeSet<u64>,
    sent: SentTracker,
    /// Live directories emitted as ancestors of recovered entries.
    live_dirs: HashSet<u64>,
}

/// How good a name is for placing its inode: in a live directory, in a recovered
/// directory, anywhere else.
fn rank(n: &NameRef, walk: &Walk, rec: &Recovery<'_>) -> u8 {
    match n.parent {
        Some(p) if walk.live.contains(&p) && walk.dirs.contains_key(&p) => 0,
        Some(p) if is_cand_dir(rec, p) => 1,
        _ => 2,
    }
}

fn is_cand_dir(rec: &Recovery<'_>, ino: u64) -> bool {
    rec.cands
        .get(&ino)
        .is_some_and(|c| c.kind == EntryKind::Directory)
}

/// Content of a candidate's entry (re-sent when it changes).
fn fingerprint(fs: &XfsFs, c: &Cand) -> u64 {
    let runs = fs.runs(&c.map.extents, Some(c.size));
    let mut h = std::hash::DefaultHasher::new();
    content_fingerprint(c.size, &runs, u64::from(c.di.gen)).hash(&mut h);
    c.kind.hash(&mut h);
    c.symlink.hash(&mut h);
    h.finish()
}

impl Placer {
    pub(super) fn new(rootino: u64) -> Self {
        Self {
            rootino,
            names_seen: 0,
            by_ino: HashMap::new(),
            by_parent: HashMap::new(),
            changed_seen: 0,
            best: HashMap::new(),
            lost: HashMap::new(),
            lost_ids: HashMap::new(),
            wanted: HashMap::new(),
            kids: HashMap::new(),
            placed: HashMap::new(),
            dirty: BTreeSet::new(),
            sent: SentTracker::new(),
            live_dirs: HashSet::new(),
        }
    }

    fn relink(&mut self, id: u64, parent: Option<u64>) {
        let old = self.wanted.insert(id, parent);
        if old == Some(parent) {
            return;
        }
        if let Some(Some(p)) = old {
            if let Some(set) = self.kids.get_mut(&p) {
                set.remove(&id);
            }
        }
        if let Some(p) = parent {
            self.kids.entry(p).or_default().insert(id);
        }
    }

    fn mark_kids(&mut self, id: u64) {
        if let Some(kids) = self.kids.get(&id) {
            self.dirty.extend(kids.iter().copied().filter(|&k| k != id));
        }
    }

    /// Takes in the names and candidates added since the last flush.
    fn ingest(&mut self, walk: &Walk, rec: &Recovery<'_>) {
        let mut rebest = BTreeSet::new();
        let first = self.names_seen;
        for (i, n) in rec.names.iter().enumerate().skip(first) {
            self.by_ino.entry(n.ino).or_default().push(i);
            if let Some(p) = n.parent {
                self.by_parent.entry(p).or_default().push(i);
            }
            if rec.cands.contains_key(&n.ino) {
                rebest.insert(n.ino);
            } else if n.deleted
                && rec.unreadable.contains(&n.ino)
                && !walk.live.contains(&n.ino)
                && !self.lost_ids.contains_key(&(n.parent, n.name.clone()))
            {
                // A deleted name whose inode is unreadable: a name-only entry.
                let mut id = TAG_NAME
                    | (fnv64(&[
                        &n.parent.unwrap_or(0).to_le_bytes(),
                        n.name.as_bytes(),
                        &n.ino.to_le_bytes(),
                    ]) >> 1);
                while self.lost.contains_key(&id) || rec.cands.contains_key(&id) {
                    id = TAG_NAME | (id.wrapping_add(1) & !TAG_NAME);
                }
                self.lost_ids.insert((n.parent, n.name.clone()), id);
                self.lost.insert(id, i);
                self.relink(id, n.parent);
                self.dirty.insert(id);
            }
        }
        self.names_seen = rec.names.len();
        for &ino in rec.changed.iter().skip(self.changed_seen) {
            rebest.insert(ino);
            self.dirty.insert(ino);
            if is_cand_dir(rec, ino) {
                // Names in this directory may now be the best ones of their inodes, and
                // entries waiting for it can be placed under it.
                for &i in self.by_parent.get(&ino).into_iter().flatten() {
                    if let Some(n) = rec.names.get(i) {
                        if rec.cands.contains_key(&n.ino) {
                            rebest.insert(n.ino);
                        }
                    }
                }
                self.mark_kids(ino);
            }
        }
        self.changed_seen = rec.changed.len();
        for ino in rebest {
            let Some(c) = rec.cands.get(&ino) else {
                continue;
            };
            // Lowest rank, first found on ties.
            let best = self
                .by_ino
                .get(&ino)
                .into_iter()
                .flatten()
                .filter_map(|&i| rec.names.get(i).map(|n| (i, n)))
                .filter(|(_, n)| n.parent != Some(ino))
                .min_by_key(|&(i, n)| (rank(n, walk, rec), i))
                .map(|(i, _)| i);
            let parent = best
                .and_then(|i| rec.names.get(i))
                .and_then(|n| n.parent)
                .or(c.parent_hint);
            let old = match best {
                Some(i) => self.best.insert(ino, i),
                None => self.best.remove(&ino),
            };
            if old != best {
                self.dirty.insert(ino);
            }
            self.relink(ino, parent);
        }
    }

    /// Name and wanted parent of entry `id`.
    fn target(&self, id: u64, rec: &Recovery<'_>) -> Option<(String, Option<u64>)> {
        if let Some(c) = rec.cands.get(&id) {
            let named = self.best.get(&id).and_then(|&i| rec.names.get(i));
            let name = match named {
                Some(n) => n.name.clone(),
                None if c.kind == EntryKind::Directory => format!("dir-{id}"),
                None => format!("inode-{id}"),
            };
            return Some((name, named.and_then(|n| n.parent).or(c.parent_hint)));
        }
        let n = self.lost.get(&id).and_then(|&i| rec.names.get(i))?;
        Some((n.name.clone(), n.parent))
    }

    /// Whether `target` is `start` or one of its placed recovered ancestors.
    fn ancestors_contain(&self, start: u64, target: u64) -> bool {
        let mut cur = Some(start);
        let mut steps = 0usize;
        while let Some(c) = cur {
            if c == target || steps > MAX_DEPTH {
                return true;
            }
            steps += 1;
            cur = self.placed.get(&c).and_then(|p| p.parent_id);
        }
        false
    }

    /// Places `id` (and first its parent, when that is waiting too), recording it in
    /// `touched`. Entries under a moved directory are queued.
    fn resolve(
        &mut self,
        id: u64,
        walk: &Walk,
        rec: &Recovery<'_>,
        depth: usize,
        touched: &mut BTreeSet<u64>,
    ) {
        self.dirty.remove(&id);
        touched.insert(id);
        let Some((name, parent)) = self.target(id, rec) else {
            return;
        };
        let placed = match parent {
            Some(p) if p == self.rootino && walk.root_ok => Placement {
                path: join("/", &name),
                name,
                parent_id: None,
                live_parent: None,
                depth: 0,
            },
            Some(p) if walk.dirs.contains_key(&p) => {
                let dir = walk.dirs.get(&p).map(|d| d.path.as_str()).unwrap_or("/");
                Placement {
                    path: join(dir, &name),
                    name,
                    parent_id: Some(p),
                    live_parent: Some(p),
                    depth: 0,
                }
            }
            Some(p) if p != id && is_cand_dir(rec, p) => {
                if depth < MAX_DEPTH && self.dirty.contains(&p) {
                    self.resolve(p, walk, rec, depth + 1, touched);
                }
                match self.placed.get(&p) {
                    Some(pp) if pp.depth < MAX_DEPTH && !self.ancestors_contain(p, id) => {
                        Placement {
                            path: join(&pp.path, &name),
                            name,
                            parent_id: Some(p),
                            live_parent: None,
                            depth: pp.depth + 1,
                        }
                    }
                    _ => Placement::orphan(name),
                }
            }
            _ => Placement::orphan(name),
        };
        if self.placed.get(&id) != Some(&placed) {
            self.placed.insert(id, placed);
            self.mark_kids(id);
        }
    }

    /// Places what changed since the last flush and sends the entries that are new,
    /// better placed or changed, parents first.
    pub(super) fn flush(
        &mut self,
        fs: &XfsFs,
        walk: &Walk,
        rec: &Recovery<'_>,
        bitmap: Option<&BlockBitmap>,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        self.ingest(walk, rec);
        let mut touched = BTreeSet::new();
        while let Some(id) = self.dirty.pop_first() {
            self.resolve(id, walk, rec, 0, &mut touched);
        }
        let mut live_parents = BTreeSet::new();
        let mut out: Vec<(FsEntry, PlaceSig)> = Vec::new();
        for id in touched {
            let Some(p) = self.placed.get(&id) else {
                continue;
            };
            let cand = rec.cands.get(&id);
            let content = cand.map_or(0, |c| fingerprint(fs, c));
            let sig = PlaceSig::new(&p.path, p.parent_id, content);
            live_parents.extend(p.live_parent);
            if self.sent.is_current(id, &sig) {
                continue;
            }
            let e = match cand {
                Some(c) => Some(self.cand_entry(fs, rec, bitmap, id, c, p)),
                None => self.lost_entry(fs, rec, id, p),
            };
            out.extend(e.map(|e| (e, sig)));
        }
        // Parents before children.
        out.sort_unstable_by(|(a, _), (b, _)| {
            a.path
                .matches('/')
                .count()
                .cmp(&b.path.matches('/').count())
                .then_with(|| a.path.cmp(&b.path))
        });
        if !opts.include_live {
            for d in live_parents {
                if let Err(e) = ensure_live_dirs(fs, walk, d, &mut self.live_dirs, em, opts) {
                    self.dirty.extend(out.iter().map(|(e, _)| e.id));
                    return Err(e);
                }
            }
        }
        let mut out = out.into_iter();
        while let Some((e, sig)) = out.next() {
            self.sent.record_sig(e.id, sig);
            if let Err(err) = em.push(e, opts) {
                // Whatever was not sent goes out with the next flush.
                self.dirty.extend(out.map(|(e, _)| e.id));
                return Err(err);
            }
        }
        Ok(())
    }

    fn cand_entry(
        &self,
        fs: &XfsFs,
        rec: &Recovery<'_>,
        bitmap: Option<&BlockBitmap>,
        id: u64,
        c: &Cand,
        p: &Placement,
    ) -> FsEntry {
        let name_origin = self
            .best
            .get(&id)
            .and_then(|&i| rec.names.get(i))
            .map_or("none", |n| n.origin);
        let mut extra = vec![
            ("recovered_from", json!(c.origin)),
            ("name_origin", json!(name_origin)),
        ];
        if !c.allocated {
            extra.push(("deleted_at_ms", json!(ms(&c.di.ctime))));
            extra.push(("size_is_block_rounded", json!(c.kind == EntryKind::File)));
        }
        let source = if c.allocated || c.origin == "free_space_sweep" || is_orphan_path(&p.path) {
            EntrySource::DeletedOrphan
        } else {
            EntrySource::DeletedFast
        };
        let mut e = build_entry(
            fs,
            Some(&c.di),
            Args {
                id,
                parent_id: p.parent_id,
                name: p.name.clone(),
                path: p.path.clone(),
                kind: c.kind,
                deleted: true,
                source,
                size: c.size,
                map: Some(c.map.clone()),
                symlink: c.symlink.clone(),
                extra,
            },
        );
        e.health = if is_realtime(&e) {
            RecoveryHealth::Unknown
        } else if c.allocated {
            RecoveryHealth::Intact
        } else {
            match bitmap {
                Some(b) if !e.extents.is_empty() => score_extents(b, &e.extents),
                _ => RecoveryHealth::Unknown,
            }
        };
        e
    }

    fn lost_entry(
        &self,
        fs: &XfsFs,
        rec: &Recovery<'_>,
        id: u64,
        p: &Placement,
    ) -> Option<FsEntry> {
        let n = self.lost.get(&id).and_then(|&i| rec.names.get(i))?;
        let source = if is_orphan_path(&p.path) {
            EntrySource::DeletedOrphan
        } else {
            EntrySource::DeletedFast
        };
        Some(build_entry(
            fs,
            None,
            Args {
                id,
                parent_id: p.parent_id,
                name: p.name.clone(),
                path: p.path.clone(),
                kind: n.ftype.map(kind_of_ftype).unwrap_or(EntryKind::File),
                deleted: true,
                source,
                size: 0,
                map: None,
                symlink: None,
                extra: vec![
                    ("inode", json!(n.ino)),
                    ("name_origin", json!(n.origin)),
                    ("inode_lost", json!(true)),
                    ("file_type", json!(n.ftype)),
                ],
            },
        ))
    }
}

/// Emits a live directory and its live ancestors (used when live entries are not
/// emitted but deleted entries need their parents).
fn ensure_live_dirs(
    fs: &XfsFs,
    walk: &Walk,
    dir: u64,
    emitted: &mut HashSet<u64>,
    em: &mut Emitter<'_>,
    opts: &ScanOptions,
) -> Result<(), BibFsError> {
    let rootino = fs.sb().rootino;
    let mut chain = Vec::new();
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d == rootino || emitted.contains(&d) || chain.len() > 65536 {
            break;
        }
        chain.push(d);
        cur = walk.dirs.get(&d).and_then(|i| i.parent);
    }
    for &d in chain.iter().rev() {
        let Some(info) = walk.dirs.get(&d) else {
            continue;
        };
        let Ok(di) = fs.read_inode(d) else {
            continue;
        };
        let parent = info.parent.filter(|&p| p != rootino);
        let (e, _) = live_entry(fs, &di, parent, &info.name, &info.path);
        emitted.insert(d);
        em.push(e, opts)?;
    }
    Ok(())
}
