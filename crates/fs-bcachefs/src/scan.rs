//! The recovery scan.
//!
//! * Live tree: breadth-first from the root subvolume's root directory (inode 4096)
//!   through the dirents btree; subvolume dirents lead to that subvolume's root.
//! * Deleted ([`ScanMode::FastOnly`] and up): keys overridden in live btree nodes or by
//!   the journal replay — an inode, its dirent and its extents written in an earlier
//!   bset than the whiteouts that deleted them.
//! * [`ScanMode::DeepMetadata`]: every journal entry still in the journal buckets
//!   (older transactions included), then a sweep of the device (or the engine's
//!   combined carving sweep) for btree nodes no root reaches — older copy-on-write
//!   versions of inode, dirent and extent leaves. Recovered inodes are named by
//!   recovered dirents (or placed by their directory backpointer) and streamed while
//!   the sweep runs (see [`bib_fs::tree::OrphanStream`]).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind,
    EntrySource, RecoveryHealth, ScanMode, ScanOptions, SweepObserver,
};
use serde_json::{json, Map};

use crate::bkey::ty;
use crate::fs::{BcachefsFs, Content, KeyRec, Model, Visibility};
use crate::node::{has_magic, id};
use crate::sb::JSET_BTREE_KEYS;
use crate::values::{parse_dirent, parse_inode, Dirent, Inode, DT_SUBVOL, ROOT_INO};
use bib_fs::tree::{emit_nodes, fnv64, Emitter, Node, OrphanStream, MAX_DEPTH};
use bib_io::bytes::{display_bytes, le64};

/// Id tag of inodes outside the live tree (`TAG_INODE | inum`). bcachefs inode
/// numbers use up to 63 bits (the top ones carry the CPU shard), so the only bit free
/// for tagging is bit 63.
pub const TAG_INODE: u64 = 1 << 63;
/// Id tag of deleted names whose inode was not recovered (`TAG_DIRENT | hash`; same
/// namespace as [`TAG_INODE`], separated by the 63-bit hash).
pub const TAG_DIRENT: u64 = 1 << 63;
const PAYLOAD: u64 = (1 << 63) - 1;
/// Most entries collected by the live phase.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Largest symlink target read.
pub const MAX_SYMLINK: u64 = 4096;
/// Sweep bytes between incremental flushes.
pub const FLUSH_BYTES: u64 = 4 << 20;
const CHUNK: u64 = 1 << 20;

fn kind_of(i: &Inode) -> EntryKind {
    if i.is_dir() {
        EntryKind::Directory
    } else if i.is_reg() {
        EntryKind::File
    } else if i.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn inode_version(t: u8) -> &'static str {
    match t {
        ty::INODE => "inode",
        ty::INODE_V2 => "inode_v2",
        _ => "inode_v3",
    }
}

/// Orders recovered extent keys of one inode for [`BcachefsFs::content_painted`]:
/// newest journal sequence first, so a newer key wins where keys overlap.
fn newest_first(keys: impl IntoIterator<Item = KeyRec>) -> Vec<KeyRec> {
    let mut keys: Vec<KeyRec> = keys.into_iter().collect();
    keys.sort_by_key(|r| (std::cmp::Reverse(r.seq), r.k.p.offset));
    keys
}

/// Older generations of reused inode numbers: `(number, generation)` → (newest key
/// seq, inode).
type OlderInodes = HashMap<(u64, u32), (u64, Inode)>;

/// Entry id of an older generation `gen` of inode number `inum` (the number now
/// belongs to a live inode of another generation).
fn older_id(inum: u64, gen: u32) -> u64 {
    TAG_INODE | (fnv64(&[b"generation", &inum.to_le_bytes(), &gen.to_le_bytes()]) & PAYLOAD)
}

/// The extents of an older generation of a reused inode number: of the extent keys no
/// longer live for that number, those written no later than the generation's newest
/// inode key (the reusing inode's extents come after it), newest first.
fn older_generation_extents<'k>(
    keys: impl IntoIterator<Item = &'k KeyRec>,
    seq: u64,
) -> Vec<KeyRec> {
    newest_first(keys.into_iter().filter(|r| r.seq <= seq).cloned())
}

/// Marks `n` as an older generation of a reused inode number.
fn mark_older(n: &mut Node, live: &Live, inum: u64) {
    n.meta.insert("inode".into(), json!(inum));
    n.meta.insert(
        "inode_reused_by_generation".into(),
        json!(live
            .gens
            .get(&inum)
            .map(|g| g.iter().copied().collect::<Vec<_>>())),
    );
}

/// Builds the entry of inode `ino` with content `c`.
#[allow(clippy::too_many_arguments)]
fn inode_node(
    fs: &BcachefsFs,
    ino: &Inode,
    c: Content,
    id: u64,
    parent: Option<u64>,
    name: &str,
    deleted: bool,
    source: EntrySource,
) -> Node {
    let sb = fs.sb();
    let kind = kind_of(ino);
    let mut meta = Map::new();
    meta.insert("inode".into(), json!(ino.inum));
    meta.insert("inode_version".into(), json!(inode_version(ino.key_type)));
    meta.insert("mode".into(), json!(ino.mode));
    meta.insert("nlink".into(), json!(ino.links()));
    meta.insert("uid".into(), json!(ino.uid));
    meta.insert("gid".into(), json!(ino.gid));
    meta.insert("generation".into(), json!(ino.generation));
    meta.insert("bi_flags".into(), json!(ino.flags));
    meta.insert("sectors".into(), json!(ino.sectors));
    meta.insert("ctime_ms".into(), json!(sb.time_ms(ino.ctime)));
    if ino.dir != 0 {
        meta.insert("dir_backpointer".into(), json!(ino.dir));
    }
    if ino.subvol != 0 {
        meta.insert("subvolume".into(), json!(ino.subvol));
    }
    let mut node = Node {
        id,
        parent,
        orphan: false,
        name: name.to_string(),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            ino.size
        },
        created: sb.time_ms(ino.otime),
        modified: sb.time_ms(ino.mtime),
        accessed: sb.time_ms(ino.atime),
        deleted,
        source,
        health: None,
        extents: Vec::new(),
        inline: None,
        segments: Vec::new(),
        generation: u64::from(ino.generation),
        meta,
    };
    if kind == EntryKind::Directory {
        return node;
    }
    if !c.notes.is_empty() {
        node.meta.insert("notes".into(), json!(c.notes));
    }
    if !c.unreadable.is_empty() {
        let list: Vec<_> = c
            .unreadable
            .iter()
            .map(|u| json!({ "logical": u.logical, "len": u.len, "reason": u.reason }))
            .collect();
        node.meta.insert("unreadable".into(), json!(list));
    }
    if !c.compressed.is_empty() {
        let list: Vec<_> = c
            .compressed
            .iter()
            .map(|x| {
                let mut v = json!({
                    "logical": x.logical, "len": x.len, "phys": x.phys, "csize": x.csize,
                    "usize": x.usize, "skip": x.skip, "codec": x.codec,
                    "codec_name": crate::values::compression::name(x.codec),
                });
                if let (Some(c), Some(o)) = (x.crypt, v.as_object_mut()) {
                    o.insert("nonce".into(), json!(c.nonce));
                    o.insert("csum_type".into(), json!(c.csum_type));
                    o.insert("csum_lo".into(), json!(c.csum.0));
                    o.insert("csum_hi".into(), json!(c.csum.1));
                }
                v
            })
            .collect();
        node.meta.insert("compressed".into(), json!(list));
    }
    if kind == EntryKind::Symlink {
        // Targets are stored as file data (normally inline).
        let mut buf = vec![0u8; usize::try_from(ino.size.min(MAX_SYMLINK)).unwrap_or(0)];
        let n = read_from_extents(fs.dev(), &c.runs, ino.size, 0, &mut buf).unwrap_or(0);
        buf.truncate(n);
        for (off, data) in &c.inline {
            if let Ok(o) = usize::try_from(*off) {
                for (k, &b) in data.iter().enumerate() {
                    if let Some(slot) = buf.get_mut(o + k) {
                        *slot = b;
                    }
                }
            }
        }
        node.meta
            .insert("symlink_target".into(), json!(display_bytes(&buf)));
        node.inline = Some(buf);
        return node;
    }
    node.extents = c.runs;
    node.segments = c.inline;
    if !node.meta.contains_key("compressed")
        && !node.meta.contains_key("unreadable")
        && node.extents.is_empty()
        && node.segments.is_empty()
        && ino.size > 0
    {
        node.meta.insert("content_lost".into(), json!(true));
    }
    node
}

/// The live keys of one snapshot chain (a subvolume), collapsed for lookups.
struct SubvolView<'m> {
    /// Subvolume id (0: the root subvolume's view).
    subvol: u32,
    inodes: HashMap<u64, Inode>,
    dirents: BTreeMap<u64, Vec<(u64, Dirent)>>,
    extents: HashMap<u64, Vec<&'m KeyRec>>,
}

impl<'m> SubvolView<'m> {
    fn new(m: &'m Model, vis: Visibility, subvol: u32) -> Self {
        let mut inodes: HashMap<u64, Inode> = HashMap::new();
        for r in Model::collapse(&m.inodes, &vis).values() {
            if let Some(i) = parse_inode(r.k.ty, r.inum(), &r.v) {
                inodes.insert(i.inum, i);
            }
        }
        let mut dirents: BTreeMap<u64, Vec<(u64, Dirent)>> = BTreeMap::new();
        for ((dir, hash), r) in Model::collapse(&m.dirents, &vis) {
            if r.k.ty == ty::DIRENT {
                if let Some(d) = parse_dirent(&r.v) {
                    dirents.entry(dir).or_default().push((hash, d));
                }
            }
        }
        Self {
            subvol,
            inodes,
            dirents,
            extents: Model::visible_extents(&m.extents, &vis),
        }
    }
}

/// Live namespace facts later phases need.
struct Live {
    inodes: HashSet<u64>,
    /// Generations of the live inodes (per number; snapshots may differ).
    gens: HashMap<u64, HashSet<u32>>,
    dirs: HashSet<u64>,
    root: u64,
}

impl Live {
    /// Whether an inode key of number `inum` and generation `gen` is an older file
    /// whose number a live inode of another generation now reuses.
    fn is_older_generation(&self, inum: u64, gen: u32) -> bool {
        self.gens.get(&inum).is_some_and(|g| !g.contains(&gen))
    }

    fn parent_id(&self, dir: u64) -> Option<u64> {
        if dir == self.root {
            None
        } else if self.dirs.contains(&dir) {
            Some(dir)
        } else {
            Some(TAG_INODE | (dir & PAYLOAD))
        }
    }
}

/// Runs the scan over the merged `model`.
pub fn scan(
    fs: &BcachefsFs,
    m: &Model,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let score = bitmap.map(|b| b as &dyn AllocationBitmap);
    for p in fs.problems().iter().chain(m.problems.iter()).take(64) {
        em.warn(p.clone());
    }
    let root_vis = m.visibility();
    let subvols: HashMap<u32, crate::fs::Subvol> =
        m.subvolumes().into_iter().map(|x| (x.id, x)).collect();
    let root = subvols
        .get(&crate::values::ROOT_SUBVOL)
        .map(|x| x.root)
        .filter(|&r| r != 0)
        .unwrap_or(ROOT_INO);

    // ---- Live tree: the root subvolume, then every subvolume its dirents name, each
    // through its own snapshot chain.
    em.phase("live tree");
    let mut views: Vec<SubvolView<'_>> = vec![SubvolView::new(m, root_vis.clone(), 0)];
    let mut view_of_snapshot: HashMap<u32, usize> = HashMap::new();
    let mut nodes: Vec<Node> = Vec::new();
    let mut live = Live {
        inodes: HashSet::from([root]),
        gens: HashMap::new(),
        dirs: HashSet::from([root]),
        root,
    };
    if let Some(i) = views.first().and_then(|v| v.inodes.get(&root)) {
        live.gens.entry(root).or_default().insert(i.generation);
    }
    // Entry id of every (view, inode) placed; ids used.
    let mut ids: HashMap<(usize, u64), u64> = HashMap::from([((0, root), root)]);
    let mut used: HashSet<u64> = HashSet::from([root]);
    if views
        .first()
        .and_then(|v| v.inodes.get(&root))
        .is_none_or(|i| !i.is_dir())
    {
        em.warn(format!("root directory (inode {root}) is missing"));
    }
    let mut capped = false;
    // (directory inode, its entry id (None: the root), depth, view)
    let mut queue: VecDeque<(u64, Option<u64>, usize, usize)> =
        VecDeque::from([(root, None, 0usize, 0usize)]);
    let mut steps = 0usize;
    while let Some((dir, dir_id, depth, vi)) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        let list: Vec<(u64, Dirent)> = views
            .get(vi)
            .and_then(|v| v.dirents.get(&dir))
            .cloned()
            .unwrap_or_default();
        for (_, d) in list {
            if nodes.len() >= MAX_ENTRIES {
                capped = true;
                break;
            }
            // A subvolume dirent leads to that subvolume's root, read through its own
            // snapshot chain (a view shared by subvolumes on the same chain).
            let (target, tvi) = if d.d_type == DT_SUBVOL {
                let sv = u32::try_from(d.target).ok().and_then(|x| subvols.get(&x));
                match sv {
                    Some(sv) if sv.root != 0 => {
                        // Unknown snapshots (no snapshots btree) are all visible
                        // through the root view.
                        let tvi = if root_vis.rank(sv.snapshot).is_some() {
                            0
                        } else if let Some(&x) = view_of_snapshot.get(&sv.snapshot) {
                            x
                        } else {
                            views.push(SubvolView::new(m, m.visibility_for(sv.snapshot), sv.id));
                            let x = views.len() - 1;
                            view_of_snapshot.insert(sv.snapshot, x);
                            x
                        };
                        (sv.root, tvi)
                    }
                    _ => {
                        em.warn(format!(
                            "subvolume {} ({:?}) not found",
                            d.target,
                            display_bytes(&d.name)
                        ));
                        continue;
                    }
                }
            } else {
                (d.target, vi)
            };
            if target == 0 || target > PAYLOAD || ids.contains_key(&(tvi, target)) {
                continue;
            }
            let Some(view) = views.get(tvi) else {
                continue;
            };
            let Some(ino) = view.inodes.get(&target) else {
                em.warn(format!(
                    "inode {target} ({:?}) is missing from the inodes btree",
                    display_bytes(&d.name)
                ));
                continue;
            };
            // Snapshots share inode numbers with their origin: a number already used
            // by another view gets an id derived from the subvolume.
            let id = if used.contains(&target) {
                let sv = view.subvol;
                TAG_INODE
                    | (fnv64(&[b"subvol", &sv.to_le_bytes(), &target.to_le_bytes()]) & PAYLOAD)
            } else {
                target
            };
            if !used.insert(id) {
                continue;
            }
            ids.insert((tvi, target), id);
            live.inodes.insert(target);
            live.gens.entry(target).or_default().insert(ino.generation);
            if ino.is_dir() && depth < MAX_DEPTH {
                if id == target {
                    live.dirs.insert(target);
                }
                queue.push_back((target, Some(id), depth + 1, tvi));
            }
            let c = fs.content_painted(view.extents.get(&target).into_iter().flatten().copied());
            let mut n = inode_node(
                fs,
                ino,
                c,
                id,
                dir_id,
                &display_bytes(&d.name),
                false,
                EntrySource::Live,
            );
            if d.d_type == DT_SUBVOL {
                n.meta.insert("subvolume_root".into(), json!(d.target));
            }
            if view.subvol != 0 {
                n.meta.insert("subvolume".into(), json!(view.subvol));
            }
            if id != target {
                n.meta.insert("inode".into(), json!(target));
            }
            nodes.push(n);
        }
    }
    if capped {
        em.warn(format!(
            "live tree: stopped after {MAX_ENTRIES} entries; the rest is not listed"
        ));
    }
    drop(views);

    // ---- Keys overridden in live nodes and by the journal.
    em.phase("deleted entries");
    let mut sh_inodes: HashMap<u64, (u64, Inode)> = HashMap::new();
    let mut sh_names: HashMap<u64, (u64, Dirent)> = HashMap::new();
    let mut sh_names_unmatched: Vec<(u64, u64, Dirent)> = Vec::new();
    let mut sh_extents: HashMap<u64, BTreeMap<u64, KeyRec>> = HashMap::new();
    // Older generations of reused inode numbers, with the names and extents that no
    // longer belong to the live inode of that number.
    let mut sh_older: OlderInodes = HashMap::new();
    let mut sh_live_names: HashMap<u64, (u64, Dirent)> = HashMap::new();
    let mut sh_live_extents: HashMap<u64, Vec<&KeyRec>> = HashMap::new();
    for (btree, r) in &m.shadowed {
        match *btree {
            id::INODES if ty::is_inode(r.k.ty) => {
                let inum = r.inum();
                if live.inodes.contains(&inum) {
                    if let Some(i) = parse_inode(r.k.ty, inum, &r.v)
                        .filter(|i| live.is_older_generation(inum, i.generation))
                    {
                        let slot = sh_older
                            .entry((inum, i.generation))
                            .or_insert((r.seq, i.clone()));
                        if r.seq > slot.0 {
                            *slot = (r.seq, i);
                        }
                    }
                    continue;
                }
                if let Some(i) = parse_inode(r.k.ty, inum, &r.v) {
                    let slot = sh_inodes.entry(inum).or_insert((r.seq, i.clone()));
                    if r.seq > slot.0 {
                        *slot = (r.seq, i);
                    }
                }
            }
            id::DIRENTS if r.k.ty == ty::DIRENT => {
                match parse_dirent(&r.v) {
                    Some(d) if d.d_type == DT_SUBVOL => {}
                    Some(d) if live.inodes.contains(&d.target) => {
                        // A name a live inode number had before: an older generation's.
                        sh_live_names.entry(d.target).or_insert((r.k.p.inode, d));
                    }
                    Some(d) => sh_names_unmatched.push((r.k.p.inode, r.k.p.offset, d)),
                    None => {}
                }
            }
            id::EXTENTS
                if matches!(r.k.ty, ty::EXTENT | ty::INLINE_DATA)
                    && live.inodes.contains(&r.k.p.inode) =>
            {
                sh_live_extents.entry(r.k.p.inode).or_default().push(r);
            }
            id::EXTENTS
                if matches!(r.k.ty, ty::EXTENT | ty::INLINE_DATA)
                    && !live.inodes.contains(&r.k.p.inode) =>
            {
                let slot = sh_extents.entry(r.k.p.inode).or_default();
                match slot.get(&r.k.p.offset) {
                    Some(o) if o.seq >= r.seq => {}
                    _ => {
                        slot.insert(r.k.p.offset, r.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let mut unmatched = Vec::new();
    for (dir, hash, d) in sh_names_unmatched {
        if sh_inodes.contains_key(&d.target) && !sh_names.contains_key(&d.target) {
            sh_names.insert(d.target, (dir, d));
        } else {
            unmatched.push((dir, hash, d));
        }
    }
    let rec_dirs: HashSet<u64> = sh_inodes
        .iter()
        .filter(|(_, (_, i))| i.is_dir())
        .map(|(&n, _)| n)
        .collect();
    let fast_parent = |dir: u64| -> Option<Option<u64>> {
        if dir == root {
            Some(None)
        } else if live.dirs.contains(&dir) {
            Some(Some(dir))
        } else if rec_dirs.contains(&dir) {
            Some(Some(TAG_INODE | (dir & PAYLOAD)))
        } else {
            None
        }
    };
    let mut fast: Vec<(&u64, &(u64, Inode))> = sh_inodes.iter().collect();
    fast.sort_by_key(|(n, _)| **n);
    for (&inum, (_, ino)) in fast {
        if !ino.has_valid_type() || inum > PAYLOAD || nodes.len() >= MAX_ENTRIES {
            continue;
        }
        let ext = newest_first(
            sh_extents
                .get(&inum)
                .map(|x| x.values().cloned().collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        let c = fs.content_painted(ext.iter());
        let (name, dir) = match sh_names.get(&inum) {
            Some((dir, d)) => (display_bytes(&d.name), *dir),
            None => (format!("#{inum}"), ino.dir),
        };
        let placed = fast_parent(dir);
        let mut n = inode_node(
            fs,
            ino,
            c,
            TAG_INODE | (inum & PAYLOAD),
            placed.flatten(),
            &name,
            true,
            EntrySource::DeletedFast,
        );
        n.orphan = placed.is_none();
        n.meta
            .insert("found_by".into(), json!("overridden key in a live node"));
        nodes.push(n);
    }
    let mut older: Vec<(u64, u32)> = sh_older.keys().copied().collect();
    older.sort_unstable();
    for (inum, gen) in older {
        let Some((seq, ino)) = sh_older.get(&(inum, gen)) else {
            continue;
        };
        if !ino.has_valid_type() || nodes.len() >= MAX_ENTRIES {
            continue;
        }
        let ext = older_generation_extents(
            sh_live_extents.get(&inum).into_iter().flatten().copied(),
            *seq,
        );
        let c = fs.content_painted(ext.iter());
        let (name, dir) = match sh_live_names.get(&inum) {
            Some((dir, d)) => (display_bytes(&d.name), *dir),
            None => (format!("#{inum}~{gen}"), ino.dir),
        };
        let placed = fast_parent(dir);
        let mut n = inode_node(
            fs,
            ino,
            c,
            older_id(inum, gen),
            placed.flatten(),
            &name,
            true,
            EntrySource::DeletedFast,
        );
        n.orphan = placed.is_none();
        mark_older(&mut n, &live, inum);
        n.meta
            .insert("found_by".into(), json!("overridden key in a live node"));
        nodes.push(n);
    }
    for (dir, hash, d) in unmatched {
        if nodes.len() >= MAX_ENTRIES {
            break;
        }
        let Some(placed) = fast_parent(dir) else {
            continue;
        };
        let mut meta = Map::new();
        meta.insert("inode".into(), json!(d.target));
        meta.insert("inode_recovered".into(), json!(false));
        meta.insert("directory_inode".into(), json!(dir));
        nodes.push(Node {
            id: TAG_DIRENT | (fnv64(&[&dir.to_le_bytes(), &hash.to_le_bytes(), &d.name]) & PAYLOAD),
            parent: placed,
            name: display_bytes(&d.name),
            kind: if d.d_type == 4 {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            deleted: true,
            source: EntrySource::DeletedFast,
            health: Some(RecoveryHealth::Unknown),
            meta,
            ..Node::default()
        });
    }
    em.phase("emit");
    let (dirs, emitted) = emit_nodes(nodes, score, opts, em)?;
    if opts.mode == ScanMode::FastOnly {
        return Ok(());
    }

    // ---- Journal history.
    let mut stream = OrphanStream::new(dirs, emitted, |id| format!("#{}", id & PAYLOAD));
    let mut rec = Recovered::default();
    em.phase("journal");
    for js in fs.jsets() {
        opts.check_cancelled()?;
        let mut touched = HashSet::new();
        for e in js
            .entries
            .iter()
            .filter(|e| e.ty == JSET_BTREE_KEYS && e.level == 0)
        {
            for (k, v) in crate::fs::entry_keys(e) {
                let r = KeyRec {
                    k,
                    v,
                    seq: js.seq,
                    from: js.offset,
                };
                if let Some(t) = rec.ingest(u32::from(e.btree_id), r, &live, &mut stream) {
                    touched.insert(t);
                }
            }
        }
        rec.offer(
            fs,
            &live,
            &touched,
            EntrySource::DeletedJournal,
            &mut stream,
        );
    }
    stream.flush(score, opts, em)?;

    // ---- Orphaned btree nodes.
    em.phase("orphan sweep");
    let mut obs = BcSweep {
        fs,
        m,
        live: &live,
        rec,
        score,
        stream: &mut stream,
        opts,
        em,
        seen: HashSet::new(),
        since_flush: 0,
        bytes: 0,
        total: fs.dev().len(),
        stopped: false,
    };
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => own_sweep(fs, &mut obs)?,
    };
    let stopped = obs.stopped;
    drop(obs);
    stream.flush(score, opts, em)?;
    if !complete || stopped {
        return Err(BibFsError::Cancelled);
    }
    em.progress("orphan sweep", 1, 1);
    Ok(())
}

/// Inodes and extents recovered from the journal and orphaned nodes.
#[derive(Debug, Default)]
struct Recovered {
    inodes: HashMap<u64, (u64, Inode)>,
    extents: HashMap<u64, BTreeMap<u64, KeyRec>>,
    /// Older generations of reused (live) inode numbers.
    older: OlderInodes,
    /// Extent keys of live inode numbers, by (offset, seq): what an older generation's
    /// content is taken from.
    live_extents: HashMap<u64, BTreeMap<(u64, u64), KeyRec>>,
}

impl Recovered {
    /// Adds one key; returns the inode whose entry changed.
    fn ingest(
        &mut self,
        btree: u32,
        r: KeyRec,
        live: &Live,
        stream: &mut OrphanStream,
    ) -> Option<u64> {
        match btree {
            id::INODES if ty::is_inode(r.k.ty) => {
                let inum = r.inum();
                if live.inodes.contains(&inum) {
                    let i = parse_inode(r.k.ty, inum, &r.v)?;
                    if !i.has_valid_type()
                        || !live.is_older_generation(inum, i.generation)
                        || self.older.len() >= 1 << 16
                    {
                        return None;
                    }
                    return match self.older.get(&(inum, i.generation)) {
                        Some((s, _)) if *s >= r.seq => None,
                        _ => {
                            self.older.insert((inum, i.generation), (r.seq, i));
                            Some(inum)
                        }
                    };
                }
                if inum > PAYLOAD || self.inodes.len() >= 1 << 22 {
                    return None;
                }
                let i = parse_inode(r.k.ty, inum, &r.v)?;
                if !i.has_valid_type() {
                    return None;
                }
                match self.inodes.get(&inum) {
                    Some((s, _)) if *s >= r.seq => None,
                    _ => {
                        self.inodes.insert(inum, (r.seq, i));
                        Some(inum)
                    }
                }
            }
            id::DIRENTS if r.k.ty == ty::DIRENT => {
                let d = parse_dirent(&r.v)?;
                if d.d_type == DT_SUBVOL || live.inodes.contains(&d.target) || d.target > PAYLOAD {
                    return None;
                }
                stream.hint(
                    TAG_INODE | d.target,
                    live.parent_id(r.k.p.inode),
                    display_bytes(&d.name),
                    2,
                );
                None
            }
            id::EXTENTS if matches!(r.k.ty, ty::EXTENT | ty::INLINE_DATA) => {
                let inum = r.k.p.inode;
                if live.inodes.contains(&inum) {
                    if self.live_extents.len() >= 1 << 14 && !self.live_extents.contains_key(&inum)
                    {
                        return None;
                    }
                    let slot = self.live_extents.entry(inum).or_default();
                    if slot.len() >= 1 << 12 {
                        return None;
                    }
                    slot.insert((r.k.p.offset, r.seq), r);
                    return self.older.keys().any(|&(n, _)| n == inum).then_some(inum);
                }
                if inum > PAYLOAD {
                    return None;
                }
                let slot = self.extents.entry(inum).or_default();
                match slot.get(&r.k.p.offset) {
                    Some(o) if o.seq >= r.seq => None,
                    _ if slot.len() >= 1 << 16 => None,
                    _ => {
                        slot.insert(r.k.p.offset, r);
                        Some(inum)
                    }
                }
            }
            _ => None,
        }
    }

    /// Offers the entries of `touched` inodes.
    fn offer(
        &self,
        fs: &BcachefsFs,
        live: &Live,
        touched: &HashSet<u64>,
        source: EntrySource,
        stream: &mut OrphanStream,
    ) {
        let mut list: Vec<u64> = touched.iter().copied().collect();
        list.sort_unstable();
        let found_by = if source == EntrySource::DeletedJournal {
            "journal entry"
        } else {
            "orphaned btree node"
        };
        for &inum in &list {
            let mut gens: Vec<u32> = self
                .older
                .keys()
                .filter(|(n, _)| *n == inum)
                .map(|&(_, g)| g)
                .collect();
            gens.sort_unstable();
            for gen in gens {
                let Some((seq, ino)) = self.older.get(&(inum, gen)) else {
                    continue;
                };
                let ext = older_generation_extents(
                    self.live_extents
                        .get(&inum)
                        .into_iter()
                        .flat_map(|x| x.values()),
                    *seq,
                );
                let c = fs.content_painted(ext.iter());
                let id = older_id(inum, gen);
                if ino.dir != 0 && ino.dir != inum {
                    stream.hint(id, live.parent_id(ino.dir), format!("#{inum}~{gen}"), 0);
                }
                let mut n = inode_node(
                    fs,
                    ino,
                    c,
                    id,
                    None,
                    &format!("#{inum}~{gen}"),
                    true,
                    source,
                );
                n.orphan = true;
                mark_older(&mut n, live, inum);
                n.meta.insert("found_by".into(), json!(found_by));
                stream.offer_replace(n);
            }
        }
        for inum in list {
            let Some((_, ino)) = self.inodes.get(&inum) else {
                continue;
            };
            let id = TAG_INODE | inum;
            let ext = newest_first(
                self.extents
                    .get(&inum)
                    .map(|x| x.values().cloned().collect::<Vec<_>>())
                    .unwrap_or_default(),
            );
            let c = fs.content_painted(ext.iter());
            if ino.dir != 0 && ino.dir != inum {
                stream.hint(id, live.parent_id(ino.dir), format!("#{inum}"), 0);
            }
            let mut n = inode_node(fs, ino, c, id, None, &format!("#{inum}"), true, source);
            n.orphan = true;
            n.meta.insert("found_by".into(), json!(found_by));
            stream.offer_replace(n);
        }
    }
}

/// Sweep observer: btree nodes no root reaches.
struct BcSweep<'a, 'e> {
    fs: &'a BcachefsFs,
    m: &'a Model,
    live: &'a Live,
    rec: Recovered,
    score: Option<&'a dyn AllocationBitmap>,
    stream: &'a mut OrphanStream,
    opts: &'a ScanOptions,
    em: &'a mut Emitter<'e>,
    seen: HashSet<u64>,
    since_flush: u64,
    bytes: u64,
    total: u64,
    stopped: bool,
}

impl BcSweep<'_, '_> {
    /// Parses the node at `off`: from `image` (the node's bytes, when the chunk holds
    /// all of them) or from the device.
    fn candidate(&mut self, off: u64, image: Option<&[u8]>) {
        if self.m.live_nodes.contains(&off) || self.seen.len() >= 1 << 22 || !self.seen.insert(off)
        {
            return;
        }
        let node = match image {
            Some(b) => self.fs.parse_node_image(b.to_vec(), off),
            None => self.fs.read_node(off),
        };
        let Some(node) = node else {
            return;
        };
        if node.level != 0 || !matches!(node.btree_id, id::INODES | id::DIRENTS | id::EXTENTS) {
            return;
        }
        let (keys, shadow) = BcachefsFs::merge_node(&node);
        let mut touched = HashSet::new();
        for r in shadow.into_iter().chain(keys.into_values()) {
            if ty::is_deletion(r.k.ty) {
                continue;
            }
            if let Some(t) = self.rec.ingest(node.btree_id, r, self.live, self.stream) {
                touched.insert(t);
            }
        }
        self.rec.offer(
            self.fs,
            self.live,
            &touched,
            EntrySource::DeletedOrphan,
            self.stream,
        );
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

impl SweepObserver for BcSweep<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped || self.opts.is_cancelled() {
            self.stopped = true;
            return;
        }
        let block = self.fs.block();
        let magic = self.fs.sb().bset_magic();
        let end = offset.saturating_add(data.len() as u64);
        let mut pos = offset.div_ceil(block).saturating_mul(block);
        while pos < end {
            let rel = (pos - offset) as usize;
            let hit = match data.get(rel..rel + 24) {
                Some(h) => has_magic(h, magic),
                None => crate::fs::read_vec(self.fs.dev(), pos, 24, 24)
                    .is_some_and(|h| le64(&h, 16) == magic),
            };
            if hit {
                let nb = usize::try_from(self.fs.node_bytes()).unwrap_or(usize::MAX);
                let image = data.get(rel..rel.saturating_add(nb));
                self.candidate(pos, image);
            }
            pos = pos.saturating_add(block);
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

/// The driver's own sweep over the whole device. Returns whether it completed.
fn own_sweep(fs: &BcachefsFs, obs: &mut BcSweep<'_, '_>) -> Result<bool, BibFsError> {
    let len = fs.dev().len();
    let mut off = 0u64;
    let mut buf = Vec::new();
    while off < len {
        if obs.opts.is_cancelled() || obs.stopped {
            return Ok(false);
        }
        let n = CHUNK.min(len - off);
        buf.resize(n as usize, 0);
        match fs.dev().read_at(off, &mut buf) {
            Ok(0) => {
                obs.em.warn(format!(
                    "orphan sweep: the device ended at byte {off}, before its reported \
                     length {len}"
                ));
                break;
            }
            Ok(got) => {
                // A short read advances by what was read; the rest is read next.
                let got = got.min(buf.len());
                obs.on_chunk(off, buf.get(..got).unwrap_or_default());
                off += got as u64;
            }
            Err(e) => {
                obs.em.warn(format!(
                    "orphan sweep: bytes {off}..{} unreadable: {e}",
                    off + n
                ));
                off += n;
            }
        }
    }
    Ok(true)
}
