//! The recovery scan.
//!
//! * Live tree: breadth-first from the root directory table (object `0x600`) of the
//!   newest checkpoint.
//! * Deleted names ([`ScanMode::FastOnly`] and up): rows left in the data area of
//!   directory-table leaf nodes without an index entry (or flagged deleted). Copies of
//!   rows that are still live (an update re-appends the row) are skipped. A deleted
//!   directory is listed through the object table when its table still exists there
//!   or in the older checkpoint.
//! * [`ScanMode::DeepMetadata`]: the older checkpoint's tree (entries gone since then)
//!   and a sweep of free clusters for orphaned `MSB+` directory nodes; their rows are
//!   placed under the directory their table id names when it is live. The sweep runs
//!   inside the engine's fused block sweep when offered
//!   ([`MountedFs::scan_with_sweep`](bib_fs::MountedFs::scan_with_sweep)) and its rows
//!   are flushed incrementally; every phase streams out as it completes (live tree
//!   first).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::stream::FlushPolicy;
use bib_fs::tree::{emit_nodes, fnv64, push_run, Emitter, Node as Item, TreeStream, MAX_DEPTH};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind, EntrySource, ScanMode,
    ScanOptions, SweepObserver,
};
use serde_json::{json, Map};

use crate::meta::{read_vec, BlockRef, ContainerMap, Header};
use crate::node::{Node, Row};
use crate::volume::{Checkpoint, Data, Entry, RefsFs, Times, ROOT_DIR_OID};

/// Id tag of directories (by object id).
pub const TAG_DIR: u64 = 1 << 60;
/// Id tag of files (by file id).
pub const TAG_FILE: u64 = 2 << 60;
/// Id tag of deleted rows from node slack.
pub const TAG_ROW: u64 = 3 << 60;
/// Id tag of entries known only from an older checkpoint.
pub const TAG_CP: u64 = 4 << 60;
/// Id tag of rows from orphaned nodes.
pub const TAG_ORPHAN: u64 = 5 << 60;
const PAYLOAD: u64 = (1 << 60) - 1;
/// Most entries collected.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Most bytes swept for orphaned nodes in [`ScanMode::DeepMetadata`] (unlimited in
/// [`ScanMode::FullWithCarve`]).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;
/// History point id prefix.
pub const CP_PREFIX: &str = "chkp:";

fn ft(v: u64) -> Option<i64> {
    (v != 0)
        .then(|| bib_fs::time::from_windows_filetime(v))
        .flatten()
}

/// The identity of an entry across checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Ident {
    Dir(u64),
    File(u64),
}

fn ident(e: &Entry) -> Ident {
    match e {
        Entry::Dir { oid, .. } => Ident::Dir(*oid),
        Entry::File { file_id, .. } => Ident::File(*file_id),
    }
}

fn live_id(i: Ident) -> u64 {
    match i {
        Ident::Dir(o) => TAG_DIR | (o & PAYLOAD),
        Ident::File(f) => TAG_FILE | (f & PAYLOAD),
    }
}

fn cp_id(cp: &Checkpoint, i: Ident) -> u64 {
    let (k, v) = match i {
        Ident::Dir(o) => (b"d", o),
        Ident::File(f) => (b"f", f),
    };
    TAG_CP | (fnv64(&[&cp.sequence.to_le_bytes(), k, &v.to_le_bytes()]) & PAYLOAD)
}

fn row_id(tag: u64, r: &Row) -> u64 {
    tag | (fnv64(&[
        &r.block.to_le_bytes(),
        &(r.offset as u64).to_le_bytes(),
        &r.key,
    ]) & PAYLOAD)
}

/// Builds the entry of a parsed row.
fn entry_item(
    fs: &RefsFs,
    e: &Entry,
    id: u64,
    parent: Option<u64>,
    deleted: bool,
    source: EntrySource,
) -> Item {
    let cluster = fs.geo.cluster;
    let mut meta = Map::new();
    let set_times = |meta: &mut Map<String, serde_json::Value>, t: &Times, attrs: u32| {
        meta.insert("attributes".into(), json!(attrs));
        meta.insert("changed_ms".into(), json!(ft(t.changed)));
    };
    match e {
        Entry::Dir {
            name,
            oid,
            times,
            attrs,
        } => {
            meta.insert("object_id".into(), json!(oid));
            set_times(&mut meta, times, *attrs);
            Item {
                id,
                parent,
                name: name.clone(),
                kind: EntryKind::Directory,
                created: ft(times.created),
                modified: ft(times.modified),
                accessed: ft(times.accessed),
                deleted,
                source,
                meta,
                ..Item::default()
            }
        }
        Entry::File {
            name,
            file_id,
            size,
            alloc,
            times,
            attrs,
            data,
        } => {
            meta.insert("file_id".into(), json!(file_id));
            meta.insert("allocated_size".into(), json!(alloc));
            set_times(&mut meta, times, *attrs);
            let mut extents = Vec::new();
            let mut inline = None;
            match data {
                Data::Resident(d) => {
                    inline = Some(d.clone());
                    meta.insert("storage".into(), json!("resident"));
                }
                Data::Runs(runs) => {
                    for r in runs {
                        let phys = r.lcn.and_then(|l| l.checked_mul(cluster));
                        push_run(
                            &mut extents,
                            r.vcn.saturating_mul(cluster),
                            phys,
                            r.count.saturating_mul(cluster),
                        );
                    }
                    meta.insert("runs".into(), json!(runs.len()));
                }
                Data::None => {
                    meta.insert("data_attribute_missing".into(), json!(true));
                }
            }
            Item {
                id,
                parent,
                name: name.clone(),
                kind: EntryKind::File,
                size: *size,
                created: ft(times.created),
                modified: ft(times.modified),
                accessed: ft(times.accessed),
                deleted,
                source,
                extents,
                inline,
                meta,
                ..Item::default()
            }
        }
    }
}

/// One entry found in a checkpoint's tree.
#[derive(Debug, Clone)]
struct Found {
    entry: Entry,
    /// Object id of the containing directory.
    dir: u64,
}

/// Result of walking one checkpoint's tree.
#[derive(Debug, Default)]
struct Walk {
    found: Vec<Found>,
    /// Slack rows with the object id of their directory.
    slack: Vec<(u64, Row)>,
    dirs: HashSet<u64>,
    blocks: HashSet<u64>,
    damaged: u32,
    bad_checksums: u32,
    root_ok: bool,
}

fn walk_tree(
    fs: &RefsFs,
    objects: &HashMap<u64, BlockRef>,
    cmap: &ContainerMap,
    opts: &ScanOptions,
) -> Result<Walk, BibFsError> {
    let mut w = Walk::default();
    let mut queue = VecDeque::from([(ROOT_DIR_OID, 0usize)]);
    w.dirs.insert(ROOT_DIR_OID);
    w.root_ok = objects.contains_key(&ROOT_DIR_OID);
    let mut steps = 0usize;
    while let Some((oid, depth)) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        let Some(root) = objects.get(&oid) else {
            continue;
        };
        let t = fs.walk_with(root, cmap);
        w.damaged += t.damaged;
        w.bad_checksums += t.bad_checksums;
        w.blocks.extend(t.blocks.iter().copied());
        for row in &t.rows {
            let Some(e) = fs.parse_entry_with(row, cmap) else {
                continue;
            };
            if let Entry::Dir { oid: child, .. } = &e {
                if depth < MAX_DEPTH && w.dirs.insert(*child) {
                    queue.push_back((*child, depth + 1));
                } else {
                    continue;
                }
            }
            if w.found.len() < MAX_ENTRIES {
                w.found.push(Found { entry: e, dir: oid });
            }
        }
        w.slack.extend(t.slack.into_iter().map(|r| (oid, r)));
    }
    Ok(w)
}

fn parent_of(dir: u64) -> Option<u64> {
    (dir != ROOT_DIR_OID).then_some(TAG_DIR | (dir & PAYLOAD))
}

/// Scans the newest checkpoint.
pub fn scan_current(
    fs: &RefsFs,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let bm = bitmap.map(|b| b as &dyn AllocationBitmap);
    let deep = opts.mode != ScanMode::FastOnly;
    let Some(cur) = fs.current() else {
        return Err(BibFsError::Corrupt("no checkpoint".into()));
    };
    em.phase("live tree");
    let (objects, ot) = fs.objects(cur);
    if ot.damaged > 0 || ot.bad_checksums > 0 {
        em.warn(format!(
            "object table: {} unreadable node(s), {} checksum mismatch(es)",
            ot.damaged, ot.bad_checksums
        ));
    }
    let w = walk_tree(fs, &objects, &fs.containers, opts)?;
    if !w.root_ok {
        em.warn("root directory table missing from the object table");
    }
    if w.damaged > 0 || w.bad_checksums > 0 {
        em.warn(format!(
            "directory tables: {} unreadable node(s), {} checksum mismatch(es)",
            w.damaged, w.bad_checksums
        ));
    }
    let mut items: Vec<Item> = Vec::new();
    let mut live: HashSet<Ident> = HashSet::new();
    let mut used_live_ids: HashSet<u64> = HashSet::new();
    for f in &w.found {
        let i = ident(&f.entry);
        live.insert(i);
        let mut id = live_id(i);
        if !used_live_ids.insert(id) {
            // Disambiguate files in different directories that share an identical
            // file_id (e.g. identical name & creation timestamp) so TreeStream never
            // drops one in favor of the other.
            id = TAG_FILE
                | (fnv64(&[
                    &f.dir.to_le_bytes(),
                    &id.to_le_bytes(),
                    f.entry.name().as_bytes(),
                ]) & PAYLOAD);
            used_live_ids.insert(id);
        }
        items.push(entry_item(
            fs,
            &f.entry,
            id,
            parent_of(f.dir),
            false,
            EntrySource::Live,
        ));
    }

    // The live tree goes out before the recovery phases.
    let mut ts = TreeStream::default();
    ts.add(std::mem::take(&mut items));
    ts.flush(bm, opts, em, false)?;

    // Older checkpoints' object tables (deleted directories may still be listed).
    let olds: Vec<(&Checkpoint, ContainerMap, HashMap<u64, BlockRef>)> = fs
        .checkpoints
        .iter()
        .skip(1)
        .map(|c| {
            let cm = fs.containers_for(c);
            let (objs, _) = crate::volume::objects_mapped(fs.dev(), &fs.geo, c, Some(&cm));
            (c, cm, objs)
        })
        .collect();

    em.phase("deleted entries");
    let mut recovered: HashSet<Ident> = HashSet::new();
    let mut pending: VecDeque<(Option<u64>, Row, usize)> = w
        .slack
        .iter()
        .map(|(dir, r)| (parent_of(*dir), r.clone(), 0usize))
        .collect();
    let mut listed: HashSet<u64> = HashSet::new();
    while let Some((parent, row, depth)) = pending.pop_front() {
        if ts.len() + items.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted rows skipped");
            break;
        }
        let Some(e) = fs.parse_entry(&row) else {
            continue;
        };
        let i = ident(&e);
        if live.contains(&i) || !recovered.insert(i) {
            continue;
        }
        let id = row_id(TAG_ROW, &row);
        let mut item = entry_item(fs, &e, id, parent, true, EntrySource::DeletedFast);
        item.meta.insert("node_block".into(), json!(row.block));
        if let Entry::Dir { oid, .. } = &e {
            let table = objects.get(oid).map(|t| (t, &fs.containers)).or_else(|| {
                olds.iter()
                    .find_map(|(_, cm, o)| o.get(oid).map(|t| (t, cm)))
            });
            if let Some((t, cm)) = table.filter(|_| depth < MAX_DEPTH && listed.insert(*oid)) {
                let rows = fs.walk_with(t, cm);
                for r in rows.rows.into_iter().chain(rows.slack) {
                    pending.push_back((Some(id), r, depth + 1));
                }
            }
        }
        items.push(item);
    }

    ts.add(std::mem::take(&mut items));
    ts.flush(bm, opts, em, false)?;

    if !deep {
        em.phase("emit");
        return ts.flush(bm, opts, em, true);
    }
    let mut known_blocks = w.blocks.clone();
    for (cp, cm, objs) in &olds {
        em.phase(&format!("checkpoint {}", cp.sequence));
        let ow = walk_tree(fs, objs, cm, opts)?;
        known_blocks.extend(ow.blocks.iter().copied());
        let old_live: HashSet<Ident> = ow.found.iter().map(|f| ident(&f.entry)).collect();
        for f in &ow.found {
            let i = ident(&f.entry);
            if live.contains(&i) || !recovered.insert(i) {
                continue;
            }
            let parent = map_parent(cp, f.dir, &live, &old_live);
            let mut item = entry_item(
                fs,
                &f.entry,
                cp_id(cp, i),
                parent,
                true,
                EntrySource::DeletedCheckpoint,
            );
            item.meta.insert("checkpoint".into(), json!(cp.sequence));
            items.push(item);
        }
        ts.add(std::mem::take(&mut items));
        ts.flush(bm, opts, em, false)?;
    }

    // Orphaned directory-table nodes in free clusters, streamed as they turn up.
    em.phase("orphaned nodes");
    let mut hunt = RefsHunt {
        fs,
        bitmap,
        known: &known_blocks,
        live: &live,
        recovered: &mut recovered,
        ts: &mut ts,
        em,
        opts,
        policy: FlushPolicy::new(),
        nodes: 0,
    };
    let outcome = match sweep {
        Some(s) => match s.run(&mut hunt) {
            Ok(r) if r.complete => Ok(()),
            Ok(_) => Err(BibFsError::Cancelled),
            Err(e) => Err(e),
        },
        None => {
            let limit = if opts.mode == ScanMode::FullWithCarve {
                u64::MAX
            } else {
                DEEP_SWEEP_LIMIT
            };
            hunt.read_device(limit)
        }
    };
    let found = hunt.nodes;
    if found > 0 {
        em.warn(format!(
            "{found} orphaned directory-table nodes found in free clusters"
        ));
    }
    // A stopped sweep still places what it found.
    em.phase("emit");
    let never = ScanOptions {
        stop_flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ..opts.clone()
    };
    ts.flush(bm, &never, em, true)?;
    outcome
}

/// The sweep of free clusters for orphaned `MSB+` directory-table nodes, fed by the
/// engine's fused sweep or by [`RefsHunt::read_device`]. Their rows are placed under
/// the directory their table id names when it is live, else under `/$Orphans`, and
/// flushed incrementally (see [`FlushPolicy`]).
struct RefsHunt<'h, 'e> {
    fs: &'h RefsFs,
    bitmap: Option<&'h BlockBitmap>,
    known: &'h HashSet<u64>,
    live: &'h HashSet<Ident>,
    recovered: &'h mut HashSet<Ident>,
    ts: &'h mut TreeStream,
    em: &'h mut Emitter<'e>,
    opts: &'h ScanOptions,
    /// When to flush rows found since the last flush.
    policy: FlushPolicy,
    nodes: usize,
}

impl RefsHunt<'_, '_> {
    /// Inspects the metadata block at device byte `pos` (`b` holds it whole).
    fn inspect_block(&mut self, pos: u64, b: &[u8]) {
        let g = self.fs.geo;
        let block = pos / g.unit;
        if self.known.contains(&block)
            || self
                .bitmap
                .is_some_and(|bm| bm.is_allocated(pos / g.cluster))
        {
            return;
        }
        let h = Header::parse(b, &g);
        let block_ok = h.block == block || (g.v3 && self.fs.translate_vlcn(h.block) == Some(block));
        if !block_ok || (g.v3 && &h.signature != b"MSB+") {
            return;
        }
        let Some(node) = Node::parse(b, g.header_len) else {
            return;
        };
        if node.level != 0 {
            return;
        }
        self.nodes += 1;
        let table = h.table_lo;
        let mut items = Vec::new();
        for mut row in node.rows.into_iter().chain(node.slack) {
            row.block = block;
            let Some(e) = self.fs.parse_entry(&row) else {
                continue;
            };
            let i = ident(&e);
            if self.live.contains(&i) || !self.recovered.insert(i) {
                continue;
            }
            let dir_live = table == ROOT_DIR_OID || self.live.contains(&Ident::Dir(table));
            let mut item = entry_item(
                self.fs,
                &e,
                row_id(TAG_ORPHAN, &row),
                if dir_live { parent_of(table) } else { None },
                true,
                EntrySource::DeletedOrphan,
            );
            item.orphan = !dir_live;
            item.meta.insert("node_block".into(), json!(row.block));
            item.meta.insert("table_object_id".into(), json!(table));
            items.push(item);
        }
        if self.ts.len() + items.len() <= MAX_ENTRIES {
            self.policy.add(items.len());
            self.ts.add(items);
        }
    }

    fn inspect(&mut self, offset: u64, data: &[u8]) {
        let g = self.fs.geo;
        let step = g.mblock.max(1);
        let total = self.fs.dev().len().min(self.fs.vbr.total_bytes());
        let end = offset.saturating_add(data.len() as u64).min(total);
        let mut pos = offset.div_ceil(step) * step;
        while pos < end {
            if pos & (g.unit - 1) == 0 {
                let rel = usize::try_from(pos - offset).unwrap_or(usize::MAX);
                match data.get(rel..rel + step as usize) {
                    Some(b) => self.inspect_block(pos, b),
                    None if pos + step <= total => {
                        // A block straddling the chunk end: read it whole.
                        if let Some(b) = read_vec(self.fs.dev(), pos, step as usize, step as usize)
                        {
                            self.inspect_block(pos, &b);
                        }
                    }
                    None => {}
                }
            }
            pos += step;
        }
    }

    /// The driver's own sweep of the device (up to `limit` bytes).
    fn read_device(&mut self, limit: u64) -> Result<(), BibFsError> {
        let g = self.fs.geo;
        let total = self.fs.dev().len().min(self.fs.vbr.total_bytes());
        let window = (64 * g.mblock).max(1 << 20);
        let mut at = 0u64;
        while at < total {
            self.opts.check_cancelled()?;
            if at >= limit {
                self.em.warn(format!(
                    "orphaned-node sweep stopped after {} MiB",
                    limit >> 20
                ));
                break;
            }
            let len = window.min(total - at);
            if let Some(data) = read_vec(self.fs.dev(), at, len as usize, window as usize) {
                self.on_chunk(at, &data);
            }
            at += len;
            self.em.progress("orphaned nodes", at, total.min(limit));
        }
        Ok(())
    }
}

impl SweepObserver for RefsHunt<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.policy.due(self.ts.len()) {
            let bm = self.bitmap.map(|b| b as &dyn AllocationBitmap);
            let _ = self.ts.flush(bm, self.opts, self.em, false);
            self.policy.flushed();
        }
    }
}

fn map_parent(
    cp: &Checkpoint,
    dir: u64,
    live: &HashSet<Ident>,
    old_live: &HashSet<Ident>,
) -> Option<u64> {
    let d = Ident::Dir(dir);
    if dir == ROOT_DIR_OID {
        None
    } else if live.contains(&d) || !old_live.contains(&d) {
        Some(live_id(d))
    } else {
        Some(cp_id(cp, d))
    }
}

/// Scans an older checkpoint: entries still live keep their live ids, the rest are
/// reported deleted ([`EntrySource::DeletedCheckpoint`]).
pub fn scan_checkpoint(
    fs: &RefsFs,
    cp: &Checkpoint,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    em.phase("live tree");
    let live: HashSet<Ident> = match fs.current() {
        Some(c) => walk_tree(fs, &fs.objects(c).0, &fs.containers, opts)?
            .found
            .iter()
            .map(|f| ident(&f.entry))
            .collect(),
        None => HashSet::new(),
    };
    em.phase(&format!("checkpoint {}", cp.sequence));
    let cp_cmap = fs.containers_for(cp);
    let (cp_objs, _) = crate::volume::objects_mapped(fs.dev(), &fs.geo, cp, Some(&cp_cmap));
    let ow = walk_tree(fs, &cp_objs, &cp_cmap, opts)?;
    let old_live: HashSet<Ident> = ow.found.iter().map(|f| ident(&f.entry)).collect();
    let mut items = Vec::new();
    for f in &ow.found {
        let i = ident(&f.entry);
        let still = live.contains(&i);
        let (id, source) = if still {
            (live_id(i), EntrySource::Live)
        } else {
            (cp_id(cp, i), EntrySource::DeletedCheckpoint)
        };
        let mut item = entry_item(
            fs,
            &f.entry,
            id,
            map_parent(cp, f.dir, &live, &old_live),
            !still,
            source,
        );
        item.meta.insert("checkpoint".into(), json!(cp.sequence));
        items.push(item);
    }
    let bm = bitmap.map(|b| b as &dyn AllocationBitmap);
    emit_nodes(items, bm, opts, em).map(|_| ())
}
