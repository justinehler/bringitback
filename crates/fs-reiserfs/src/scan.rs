//! The recovery scan.
//!
//! * Live tree: every leaf of the S+tree is read once and its items grouped by object
//!   (`(dir_id, objectid)`); the namespace is rebuilt breadth-first from the root
//!   directory `(1, 2)` through directory items (`.` and `..` skipped).
//! * Deleted ([`ScanMode::FastOnly`] and up): directory entries whose `DEH_Visible`
//!   bit is clear, and objects with stat data that no directory reaches (placed under
//!   the directory they were created in, `k_dir_id`).
//! * [`ScanMode::DeepMetadata`]: free blocks (and the journal area, which holds older
//!   copies of tree blocks) are swept for formatted leaves that pass every structural
//!   check (`blk_level == 1`, item heads in bounds and packed, free space consistent).
//!   Their items rebuild deleted objects; their directory items name them. Recovered
//!   folders and files are streamed while the sweep runs (see
//!   [`bib_fs::tree::OrphanStream`]).
//!
//! # Reused object ids
//!
//! ReiserFS reuses object ids, so leaves found by the sweep can hold items of different
//! objects under one key. Sweep items are grouped by `(dir_id, objectid, generation)`:
//! the 3.6 stat-data generation when there is one, otherwise the stat-data record
//! itself; items without stat data in their leaf join the version whose stat data was
//! found last. Each version is a separate entry: the newest keeps the object's id and
//! older ones get ids derived from the key and the generation. A stale leaf of an
//! object that is still in the tree is recovered only when its stat data names
//! another generation.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::tree::{emit_nodes, fnv64, Emitter, Node, OrphanStream, MAX_DEPTH};
use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind,
    EntrySource, RecoveryHealth, ScanMode, ScanOptions, SweepObserver,
};
use bib_io::bytes::display_bytes;
use serde_json::{json, Map};

use crate::fs::{ingest_leaf, read_vec, Object, Objects, ReiserFs};
use crate::node::{parse_leaf, Stat};

/// Id tag of deleted names.
pub const TAG_DIRENT: u64 = 1 << 63;
/// Id tag of objects outside the live namespace.
pub const TAG_OBJ: u64 = 1 << 62;
const PAYLOAD: u64 = (1 << 62) - 1;
/// The root directory's object id.
pub const ROOT_OID: u32 = 2;
/// The root directory's `dir_id`.
pub const ROOT_DIR_ID: u32 = 1;
/// Most entries collected by the live phase.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Largest symlink target read.
pub const MAX_SYMLINK: u64 = 4096;
/// Sweep bytes between incremental flushes.
pub const FLUSH_BYTES: u64 = 4 << 20;
/// Most leaf items gathered by the sweep.
const SWEEP_ITEMS: usize = 1 << 23;
/// Most versions of one object key the sweep tells apart.
pub const MAX_VERSIONS: usize = 16;
const CHUNK: u64 = 1 << 20;

fn kind_of(o: &Object) -> EntryKind {
    match &o.stat {
        Some(s) if s.is_dir() => EntryKind::Directory,
        Some(s) if s.is_reg() => EntryKind::File,
        Some(s) if s.is_symlink() => EntryKind::Symlink,
        Some(_) => EntryKind::Other,
        None if !o.dirents.is_empty() => EntryKind::Directory,
        None => EntryKind::File,
    }
}

fn ms(s: u32) -> Option<i64> {
    (s != 0)
        .then(|| bib_fs::time::from_unix_secs(i64::from(s)))
        .flatten()
}

/// Builds the entry of object `(dir_id, oid)`.
#[allow(clippy::too_many_arguments)]
fn object_node(
    fs: &ReiserFs,
    key: (u32, u32),
    o: &Object,
    id: u64,
    parent: Option<u64>,
    name: &str,
    deleted: bool,
    source: EntrySource,
) -> Node {
    let kind = kind_of(o);
    let mut meta = Map::new();
    meta.insert("dir_id".into(), json!(key.0));
    meta.insert("objectid".into(), json!(key.1));
    let size = match &o.stat {
        Some(s) => {
            meta.insert("mode".into(), json!(s.mode));
            meta.insert("nlink".into(), json!(s.nlink));
            meta.insert("uid".into(), json!(s.uid));
            meta.insert("gid".into(), json!(s.gid));
            meta.insert("ctime_ms".into(), json!(ms(s.ctime)));
            meta.insert("stat_data".into(), json!(if s.v2 { "v2" } else { "v1" }));
            s.size
        }
        None => {
            meta.insert("stat_data".into(), json!("missing"));
            o.body_end()
        }
    };
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink => {
            let ext = o.extents();
            let len = size.min(MAX_SYMLINK);
            let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
            let n = read_from_extents(fs.dev(), &ext, size, 0, &mut buf).unwrap_or(0);
            buf.truncate(n);
            meta.insert("symlink_target".into(), json!(display_bytes(&buf)));
            inline = Some(buf);
        }
        _ => extents = o.extents(),
    }
    let (created, modified, accessed) = o
        .stat
        .map_or((None, None, None), |s| (None, ms(s.mtime), ms(s.atime)));
    Node {
        id,
        parent,
        orphan: false,
        name: name.to_string(),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            size
        },
        created,
        modified,
        accessed,
        deleted,
        source,
        health: None,
        extents,
        inline,
        generation: o
            .stat
            .and_then(|s| s.inode_generation())
            .map_or(0, u64::from),
        meta,
        ..Node::default()
    }
}

/// Which version of an object a group of sweep items belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Gen {
    /// Items found before any stat data of their key.
    Unknown,
    /// A 3.6 stat-data generation.
    Number(u32),
    /// A distinct stat-data record (no generation recorded).
    Record(u64),
}

impl Gen {
    fn of(s: &Stat) -> Self {
        match s.inode_generation() {
            Some(g) => Self::Number(g),
            None => Self::Record(fnv64(&[
                &s.mode.to_le_bytes(),
                &s.uid.to_le_bytes(),
                &s.gid.to_le_bytes(),
                &s.size.to_le_bytes(),
                &s.mtime.to_le_bytes(),
                &s.ctime.to_le_bytes(),
            ])),
        }
    }

    /// Kind and value, for derived ids.
    fn parts(self) -> (u8, u64) {
        match self {
            Self::Unknown => (0, 0),
            Self::Number(n) => (1, u64::from(n)),
            Self::Record(h) => (2, h),
        }
    }

    /// Name suffix of an older version.
    fn suffix(self) -> String {
        match self {
            Self::Unknown => "~unknown".into(),
            Self::Number(n) => format!("~gen{n}"),
            Self::Record(h) => format!("~{:08x}", h as u32),
        }
    }
}

/// Orders versions of one key: generation, then change and modification time.
fn rank(g: Gen, o: Option<&Object>) -> (u32, u32, u32, Gen) {
    let n = match g {
        Gen::Number(n) => n,
        _ => 0,
    };
    let (c, m) = o
        .and_then(|o| o.stat)
        .map_or((0, 0), |s| (s.ctime, s.mtime));
    (n, c, m, g)
}

/// The versions of one object key found by the sweep.
#[derive(Debug, Default)]
struct Versions {
    /// In the order found.
    gens: Vec<Gen>,
    /// Whose stat data was found last: items without stat data join it.
    last: Option<Gen>,
    /// The newest, which keeps the object's id.
    newest: Option<Gen>,
}

/// Live namespace facts later phases need.
struct Live {
    objects: HashSet<u32>,
    dirs: HashSet<u32>,
}

impl Live {
    fn parent_id(&self, oid: u32) -> Option<u64> {
        if oid == ROOT_OID {
            None
        } else if self.dirs.contains(&oid) {
            Some(u64::from(oid))
        } else {
            Some(TAG_OBJ | u64::from(oid))
        }
    }
}

/// Finds the object a directory entry references.
fn lookup<'a>(
    objs: &'a Objects,
    by_oid: &HashMap<u32, (u32, u32)>,
    dir_id: u32,
    oid: u32,
) -> Option<((u32, u32), &'a Object)> {
    if let Some(o) = objs.get(&(dir_id, oid)) {
        return Some(((dir_id, oid), o));
    }
    let k = *by_oid.get(&oid)?;
    objs.get(&k).map(|o| (k, o))
}

/// Runs the scan; `sweep` is the engine's combined block sweep, if offered.
pub fn scan(
    fs: &ReiserFs,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let score = bitmap.map(|b| b as &dyn AllocationBitmap);
    em.phase("tree walk");
    let walk = fs.walk(&|| opts.is_cancelled())?;
    for p in walk.problems.iter().take(64) {
        em.warn(p.clone());
    }
    if walk.problems.len() > 64 {
        em.warn(format!("{} more tree problems", walk.problems.len() - 64));
    }
    let objs = &walk.objects;
    let mut by_oid: HashMap<u32, (u32, u32)> = HashMap::new();
    for (k, o) in objs {
        if o.stat.is_some() {
            by_oid.entry(k.1).or_insert(*k);
        }
    }

    // ---- Live namespace.
    em.phase("live tree");
    let mut nodes: Vec<Node> = Vec::new();
    let mut live = Live {
        objects: HashSet::from([ROOT_OID]),
        dirs: HashSet::from([ROOT_OID]),
    };
    let mut reached: HashSet<(u32, u32)> = HashSet::new();
    let mut invisible: Vec<(u64, Option<u64>, crate::node::Dirent)> = Vec::new();
    match lookup(objs, &by_oid, ROOT_DIR_ID, ROOT_OID) {
        Some((rk, root)) if kind_of(root) == EntryKind::Directory => {
            reached.insert(rk);
            let mut queue = VecDeque::from([(rk, 0usize)]);
            let mut steps = 0usize;
            while let Some((dk, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let Some(dir) = objs.get(&dk) else {
                    continue;
                };
                let parent_id = (dk.1 != ROOT_OID).then_some(u64::from(dk.1));
                for de in &dir.dirents {
                    if de.is_dot() || nodes.len() >= MAX_ENTRIES {
                        continue;
                    }
                    if !de.visible {
                        invisible.push((u64::from(dk.1), parent_id, de.clone()));
                        continue;
                    }
                    let Some((ck, child)) = lookup(objs, &by_oid, de.dir_id, de.objectid) else {
                        em.warn(format!(
                            "{:?} (object {}) has no stat data in the tree",
                            display_bytes(&de.name),
                            de.objectid
                        ));
                        continue;
                    };
                    if !live.objects.insert(ck.1) {
                        continue;
                    }
                    reached.insert(ck);
                    let kind = kind_of(child);
                    if kind == EntryKind::Directory && depth < MAX_DEPTH {
                        live.dirs.insert(ck.1);
                        queue.push_back((ck, depth + 1));
                    }
                    nodes.push(object_node(
                        fs,
                        ck,
                        child,
                        u64::from(ck.1),
                        parent_id,
                        &display_bytes(&de.name),
                        false,
                        EntrySource::Live,
                    ));
                }
            }
        }
        _ => em.warn("root directory (1, 2) is missing from the tree"),
    }

    // ---- Deleted names and unreachable objects in the live tree.
    em.phase("deleted entries");
    let mut claimed: HashSet<u32> = HashSet::new();
    for (dir_oid, parent_id, de) in invisible {
        let found = lookup(objs, &by_oid, de.dir_id, de.objectid)
            .filter(|(k, _)| !live.objects.contains(&k.1) && !claimed.contains(&k.1));
        match found {
            Some((k, o)) => {
                claimed.insert(k.1);
                reached.insert(k);
                let mut n = object_node(
                    fs,
                    k,
                    o,
                    TAG_OBJ | u64::from(k.1),
                    parent_id,
                    &display_bytes(&de.name),
                    true,
                    EntrySource::DeletedFast,
                );
                n.meta
                    .insert("found_by".into(), json!("hidden directory entry"));
                nodes.push(n);
            }
            None => {
                let id = TAG_DIRENT
                    | (fnv64(&[&dir_oid.to_le_bytes(), &de.hash.to_le_bytes(), &de.name])
                        & PAYLOAD);
                let mut meta = Map::new();
                meta.insert("objectid".into(), json!(de.objectid));
                meta.insert("dir_id".into(), json!(de.dir_id));
                meta.insert("object_recovered".into(), json!(false));
                nodes.push(Node {
                    id,
                    parent: parent_id,
                    name: display_bytes(&de.name),
                    kind: EntryKind::File,
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }
    let mut unreachable: Vec<(&(u32, u32), &Object)> = objs
        .iter()
        .filter(|(k, o)| {
            o.stat.is_some_and(|s| s.has_valid_type())
                && k.1 > ROOT_OID
                && !reached.contains(k)
                && !live.objects.contains(&k.1)
                && !claimed.contains(&k.1)
        })
        .collect();
    unreachable.sort_by_key(|(k, _)| **k);
    for (k, o) in unreachable {
        if nodes.len() >= MAX_ENTRIES || !claimed.insert(k.1) {
            continue;
        }
        let parent = live
            .parent_id(k.0)
            .filter(|p| live.dirs.contains(&(*p as u32)) && *p < TAG_OBJ);
        let mut n = object_node(
            fs,
            *k,
            o,
            TAG_OBJ | u64::from(k.1),
            parent,
            &format!("#{}", k.1),
            true,
            EntrySource::DeletedFast,
        );
        n.orphan = parent.is_none() && k.0 != ROOT_OID;
        n.meta
            .insert("found_by".into(), json!("in the tree, unreachable"));
        nodes.push(n);
    }
    em.phase("emit");
    let (dirs, emitted) = emit_nodes(nodes, score, opts, em)?;
    if opts.mode == ScanMode::FastOnly {
        return Ok(());
    }

    // ---- Orphaned leaves in free space and the journal.
    em.phase("orphan sweep");
    let mut stream = OrphanStream::new(dirs, emitted, |id| format!("#{}", id & PAYLOAD));
    let journal = fs.sb().journal_range();
    let mut tree_gens: HashMap<u32, Gen> = HashMap::new();
    for (k, o) in objs {
        if let Some(s) = &o.stat {
            tree_gens.entry(k.1).or_insert_with(|| Gen::of(s));
        }
    }
    let mut obs = ReiserSweep {
        fs,
        live: &live,
        bitmap,
        score,
        journal,
        tree_nodes: &walk.nodes,
        tree_gens: &tree_gens,
        stream: &mut stream,
        opts,
        em,
        objs: HashMap::new(),
        versions: HashMap::new(),
        dropped_versions: 0,
        budget: SWEEP_ITEMS,
        since_flush: 0,
        bytes: 0,
        total: 0,
        stopped: false,
    };
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => own_sweep(fs, &mut obs)?,
    };
    let stopped = obs.stopped;
    let dropped_versions = obs.dropped_versions;
    drop(obs);
    stream.flush(score, opts, em)?;
    if dropped_versions > 0 {
        em.warn(format!(
            "{dropped_versions} further versions of reused object ids were not recovered \
             (limit: {MAX_VERSIONS} per object)"
        ));
    }
    if !complete || stopped {
        return Err(BibFsError::Cancelled);
    }
    em.progress("orphan sweep", 1, 1);
    Ok(())
}

/// Sweep observer: strict formatted leaves in free blocks and the journal.
struct ReiserSweep<'a, 'e> {
    fs: &'a ReiserFs,
    live: &'a Live,
    bitmap: Option<&'a BlockBitmap>,
    score: Option<&'a dyn AllocationBitmap>,
    journal: Option<(u64, u64)>,
    tree_nodes: &'a HashSet<u64>,
    /// Generation of each object id in the tree.
    tree_gens: &'a HashMap<u32, Gen>,
    stream: &'a mut OrphanStream,
    opts: &'a ScanOptions,
    em: &'a mut Emitter<'e>,
    objs: HashMap<(u32, u32, Gen), Object>,
    versions: HashMap<(u32, u32), Versions>,
    dropped_versions: u64,
    budget: usize,
    since_flush: u64,
    bytes: u64,
    total: u64,
    stopped: bool,
}

impl ReiserSweep<'_, '_> {
    fn candidate(&self, blk: u64) -> bool {
        if self.tree_nodes.contains(&blk) {
            return false;
        }
        let in_journal = self.journal.is_some_and(|(s, e)| blk >= s && blk < e);
        in_journal || self.bitmap.is_none_or(|bm| !bm.is_allocated(blk))
    }

    fn in_journal(&self, blk: u64) -> bool {
        self.journal.is_some_and(|(s, e)| blk >= s && blk < e)
    }

    fn block(&mut self, blk: u64, b: &[u8]) {
        let Some(items) = parse_leaf(b, true) else {
            return;
        };
        if self.budget == 0 {
            return;
        }
        let bs = self.fs.sb().blocksize;
        let mut leaf = Objects::new();
        let touched = ingest_leaf(b, blk, &items, bs, &mut leaf, &mut self.budget);
        for k in touched {
            let Some(part) = leaf.remove(&k) else {
                continue;
            };
            // Directory items name their children (also old versions of live
            // directories).
            let dir_parent = self.live.parent_id(k.1);
            for de in &part.dirents {
                if de.is_dot() || self.live.objects.contains(&de.objectid) || de.objectid == k.1 {
                    continue;
                }
                self.stream.hint(
                    TAG_OBJ | u64::from(de.objectid),
                    dir_parent,
                    display_bytes(&de.name),
                    2,
                );
            }
            if k.1 > ROOT_OID && !part.is_empty() {
                self.add_version(k, part);
            }
        }
    }

    /// Adds the items of key `k` found in one leaf to the version they belong to and
    /// offers what changed (see the module docs).
    fn add_version(&mut self, k: (u32, u32), part: Object) {
        let own_id = TAG_OBJ | u64::from(k.1);
        let in_tree = self.live.objects.contains(&k.1) || self.stream.is_fixed(own_id);
        let v = self.versions.entry(k).or_default();
        let g = match &part.stat {
            Some(s) => Gen::of(s),
            None => v.last.unwrap_or(Gen::Unknown),
        };
        if in_tree {
            // Only stat data of another generation is a different object.
            let other = matches!(
                (g, self.tree_gens.get(&k.1)),
                (Gen::Number(a), Some(Gen::Number(b))) if a != *b
            );
            if !other {
                return;
            }
        }
        let mut part = part;
        if part.stat.is_some() {
            if v.gens == [Gen::Unknown] {
                // Items found before the first stat data of the key belong to it.
                if let Some(early) = self.objs.remove(&(k.0, k.1, Gen::Unknown)) {
                    part.merge(early);
                }
                v.gens.clear();
                v.newest = None;
            }
            if !v.gens.contains(&g) && v.gens.len() >= MAX_VERSIONS {
                self.dropped_versions = self.dropped_versions.saturating_add(1);
                return;
            }
            v.last = Some(g);
        }
        if !v.gens.contains(&g) {
            v.gens.push(g);
        }
        self.objs.entry((k.0, k.1, g)).or_default().merge(part);
        let objs = &self.objs;
        let newest = v
            .gens
            .iter()
            .copied()
            .max_by_key(|x| rank(*x, objs.get(&(k.0, k.1, *x))))
            .unwrap_or(g);
        let prev = v.newest.replace(newest);
        self.offer(k, g, newest, in_tree);
        if let Some(p) = prev.filter(|p| *p != g && *p != newest) {
            // Superseded: moves to its own id.
            self.offer(k, p, newest, in_tree);
        }
    }

    /// Offers version `g` of key `k`.
    fn offer(&mut self, k: (u32, u32), g: Gen, newest: Gen, in_tree: bool) {
        let Some(o) = self.objs.get(&(k.0, k.1, g)) else {
            return;
        };
        let (id, name) = if g == newest && !in_tree {
            (TAG_OBJ | u64::from(k.1), format!("#{}", k.1))
        } else {
            let (tag, v) = g.parts();
            let h = fnv64(&[
                &k.0.to_le_bytes(),
                &k.1.to_le_bytes(),
                &[tag],
                &v.to_le_bytes(),
            ]);
            (TAG_OBJ | (h & PAYLOAD), format!("#{}{}", k.1, g.suffix()))
        };
        // Fallback place: the directory the object was created in.
        self.stream
            .hint(id, self.live.parent_id(k.0), name.clone(), 0);
        let mut n = object_node(
            self.fs,
            k,
            o,
            id,
            None,
            &name,
            true,
            EntrySource::DeletedOrphan,
        );
        n.orphan = true;
        let found_by = if o.blocks.iter().all(|&b| self.in_journal(b)) {
            "journal copy of a tree leaf"
        } else {
            "orphaned leaf in free space"
        };
        n.meta.insert("found_by".into(), json!(found_by));
        n.meta.insert("leaf_blocks".into(), json!(o.blocks));
        self.stream.offer_replace(n);
    }

    fn maybe_flush(&mut self) {
        if self.stopped {
            return;
        }
        if (self.since_flush >= FLUSH_BYTES && self.stream.pending() > 0)
            || self.stream.pending() >= 512
        {
            self.since_flush = 0;
            if self.stream.flush(self.score, self.opts, self.em).is_err() {
                self.stopped = true;
            }
        }
    }
}

impl SweepObserver for ReiserSweep<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped || self.opts.is_cancelled() {
            self.stopped = true;
            return;
        }
        let bs = u64::from(self.fs.sb().blocksize);
        let end = offset.saturating_add(data.len() as u64);
        let count = u64::from(self.fs.sb().block_count);
        let mut blk = offset.div_ceil(bs);
        while let Some(pos) = blk.checked_mul(bs) {
            if pos >= end || blk >= count {
                break;
            }
            if self.candidate(blk) {
                let rel = (pos - offset) as usize;
                match data.get(rel..rel + bs as usize) {
                    Some(b) => self.block(blk, b),
                    None => {
                        if let Some(b) = read_vec(self.fs.dev(), pos, bs as usize, bs as usize) {
                            self.block(blk, &b);
                        }
                    }
                }
            }
            blk += 1;
        }
        let n = data.len() as u64;
        self.since_flush = self.since_flush.saturating_add(n);
        let before = self.bytes >> 26;
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes >> 26 != before {
            self.em
                .progress("orphan sweep", self.bytes, self.total.max(self.bytes));
        }
        self.maybe_flush();
    }
}

/// The driver's own sweep over candidate blocks. Returns whether it completed.
fn own_sweep(fs: &ReiserFs, obs: &mut ReiserSweep<'_, '_>) -> Result<bool, BibFsError> {
    let bs = u64::from(fs.sb().blocksize);
    let total = u64::from(fs.sb().block_count).min(fs.dev().len() / bs);
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut start: Option<u64> = None;
    for b in 0..=total {
        let c = b < total && obs.candidate(b);
        match (c, start) {
            (true, None) => start = Some(b),
            (false, Some(s)) => {
                runs.push((s, b - s));
                start = None;
            }
            _ => {}
        }
    }
    obs.total = runs.iter().map(|r| r.1.saturating_mul(bs)).sum();
    let per = (CHUNK / bs).max(1);
    for (s, n) in runs {
        let mut b = s;
        while b < s + n {
            if obs.opts.is_cancelled() || obs.stopped {
                return Ok(false);
            }
            let k = per.min(s + n - b);
            let Some(off) = b.checked_mul(bs) else {
                break;
            };
            let mut buf = vec![0u8; (k * bs) as usize];
            match fs.dev().read_at(off, &mut buf) {
                Ok(got) => {
                    buf.truncate(got);
                    obs.on_chunk(off, &buf);
                }
                Err(e) => obs.em.warn(format!(
                    "orphan sweep: blocks {b}..{} unreadable: {e}",
                    b + k
                )),
            }
            b += k;
        }
    }
    Ok(true)
}
