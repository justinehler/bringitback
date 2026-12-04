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
//!   placed under the directory their table id names when it is live.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, EntryKind, EntrySource, ScanMode, ScanOptions,
};
use serde_json::{json, Map};

use crate::bytes::read_vec;
use crate::meta::{BlockRef, Header};
use crate::node::{Node, Row};
use crate::tree::{emit_nodes, fnv64, push_run, Emitter, Node as Item, MAX_DEPTH};
use crate::volume::{parse_entry, Checkpoint, Data, Entry, RefsFs, Times, ROOT_DIR_OID};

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
        let t = fs.walk(root);
        w.damaged += t.damaged;
        w.bad_checksums += t.bad_checksums;
        w.blocks.extend(t.blocks.iter().copied());
        for row in &t.rows {
            let Some(e) = parse_entry(row) else { continue };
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
) -> Result<(), BibFsError> {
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
    let w = walk_tree(fs, &objects, opts)?;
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
    for f in &w.found {
        let i = ident(&f.entry);
        live.insert(i);
        items.push(entry_item(
            fs,
            &f.entry,
            live_id(i),
            parent_of(f.dir),
            false,
            EntrySource::Live,
        ));
    }

    // Older checkpoints' object tables (deleted directories may still be listed).
    let olds: Vec<(&Checkpoint, HashMap<u64, BlockRef>)> = fs
        .checkpoints
        .iter()
        .skip(1)
        .map(|c| (c, fs.objects(c).0))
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
        if items.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted rows skipped");
            break;
        }
        let Some(e) = parse_entry(&row) else { continue };
        let i = ident(&e);
        if live.contains(&i) || !recovered.insert(i) {
            continue;
        }
        let id = row_id(TAG_ROW, &row);
        let mut item = entry_item(fs, &e, id, parent, true, EntrySource::DeletedFast);
        item.meta.insert("node_block".into(), json!(row.block));
        if let Entry::Dir { oid, .. } = &e {
            let table = objects
                .get(oid)
                .or_else(|| olds.iter().find_map(|(_, o)| o.get(oid)));
            if let Some(t) = table.filter(|_| depth < MAX_DEPTH && listed.insert(*oid)) {
                let rows = fs.walk(t);
                for r in rows.rows.into_iter().chain(rows.slack) {
                    pending.push_back((Some(id), r, depth + 1));
                }
            }
        }
        items.push(item);
    }

    if deep {
        let mut known_blocks = w.blocks.clone();
        for (cp, objs) in &olds {
            em.phase(&format!("checkpoint {}", cp.sequence));
            let ow = walk_tree(fs, objs, opts)?;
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
        }

        em.phase("orphaned nodes");
        let limit = if opts.mode == ScanMode::FullWithCarve {
            u64::MAX
        } else {
            DEEP_SWEEP_LIMIT
        };
        for (table, row) in sweep(fs, bitmap, &known_blocks, limit, opts, em)? {
            let Some(e) = parse_entry(&row) else { continue };
            let i = ident(&e);
            if live.contains(&i) || !recovered.insert(i) {
                continue;
            }
            let dir_live = table == ROOT_DIR_OID || live.contains(&Ident::Dir(table));
            let mut item = entry_item(
                fs,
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
    }

    em.phase("emit");
    let bm = bitmap.map(|b| b as &dyn AllocationBitmap);
    emit_nodes(items, bm, opts, em)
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

/// Sweeps free clusters for `MSB+` nodes not in `known`; returns their rows (live
/// and slack) with the table (directory object) id from the node header.
fn sweep(
    fs: &RefsFs,
    bitmap: Option<&BlockBitmap>,
    known: &HashSet<u64>,
    limit: u64,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<Vec<(u64, Row)>, BibFsError> {
    let g = fs.geo;
    let total = fs.dev().len().min(fs.vbr.total_bytes());
    let step = g.mblock;
    let mut out = Vec::new();
    let mut done = 0u64;
    let window = (64 * step).max(1 << 20);
    let mut at = 0u64;
    while at < total {
        opts.check_cancelled()?;
        if done >= limit {
            em.warn(format!(
                "orphaned-node sweep stopped after {} MiB",
                limit >> 20
            ));
            break;
        }
        let len = window.min(total - at);
        let Some(data) = read_vec(fs.dev(), at, len as usize, window as usize) else {
            at += len;
            continue;
        };
        done += len;
        em.progress("orphaned nodes", done, total.min(limit));
        let mut o = 0u64;
        while o + step <= len {
            let pos = at + o;
            o += step;
            if pos & (g.unit - 1) != 0 {
                continue;
            }
            let block = pos / g.unit;
            if known.contains(&block) {
                continue;
            }
            if let Some(bm) = bitmap {
                if bm.is_allocated(pos / g.cluster) {
                    continue;
                }
            }
            let Some(b) = data.get((o - step) as usize..o as usize) else {
                continue;
            };
            let h = Header::parse(b, &g);
            if h.block != block || (g.v3 && &h.signature != b"MSB+") {
                continue;
            }
            let Some(node) = Node::parse(b, g.header_len) else {
                continue;
            };
            if node.level != 0 {
                continue;
            }
            for mut r in node.rows.into_iter().chain(node.slack) {
                r.block = block;
                out.push((h.table_lo, r));
            }
        }
        at += len;
    }
    Ok(out)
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
        Some(c) => walk_tree(fs, &fs.objects(c).0, opts)?
            .found
            .iter()
            .map(|f| ident(&f.entry))
            .collect(),
        None => HashSet::new(),
    };
    em.phase(&format!("checkpoint {}", cp.sequence));
    let ow = walk_tree(fs, &fs.objects(cp).0, opts)?;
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
    emit_nodes(items, bm, opts, em)
}
