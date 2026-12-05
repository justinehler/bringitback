//! Driver-independent entry assembly.
//!
//! Format parsers produce flat [`Node`]s (id, parent id, name, metadata, extents or
//! inline bytes); [`emit_nodes`] turns them into contract-conforming [`FsEntry`]s:
//! duplicate ids are dropped, paths are resolved through cycle- and depth-checked
//! parent chains, entries whose chain is lost go under [`ORPHAN_DIR`], colliding live
//! paths are disambiguated, parents are emitted before children, extents are
//! sanitized, deleted content is scored against the allocation bitmap and live
//! directories needed to place deleted entries are kept when `include_live` is off.
//!
//! Content that lives in metadata rather than in whole blocks (tails, inline data) is
//! carried as [`Node::segments`] and overlaid on the extents by [`read_entry`].

use std::collections::{HashMap, HashSet};

use bib_fs::{
    read_from_extents, score_extents, AllocationBitmap, BibFsError, BlockDevice, EntryKind,
    EntrySource, ExtentRun, FsEntry, RecoveryHealth, ScanEvent, ScanOptions, DEFAULT_BATCH_SIZE,
    ORPHAN_DIR,
};
use serde_json::{json, Map, Value};

use crate::bytes::{from_hex, to_hex};

/// Deepest parent chain followed when resolving paths.
pub const MAX_DEPTH: usize = 512;
/// Largest inline payload (resident data, symlink target) kept in `fs_meta`.
pub const MAX_INLINE: usize = 1 << 20;

/// One entry found by a format parser, before path resolution.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    /// Unique id (duplicates after the first are dropped).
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
    /// Driver-specific metadata.
    pub meta: Map<String, Value>,
}

/// Batches entries into [`ScanEvent`]s.
pub struct Emitter<'a> {
    emit: &'a mut dyn FnMut(ScanEvent),
    buf: Vec<FsEntry>,
    found: u64,
}

impl std::fmt::Debug for Emitter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emitter")
            .field("buffered", &self.buf.len())
            .field("found", &self.found)
            .finish()
    }
}

impl<'a> Emitter<'a> {
    /// Wraps `emit`.
    pub fn new(emit: &'a mut dyn FnMut(ScanEvent)) -> Self {
        Self {
            emit,
            buf: Vec::new(),
            found: 0,
        }
    }

    /// Starts a phase.
    pub fn phase(&mut self, phase: &str) {
        self.flush();
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    /// Emits a warning.
    pub fn warn(&mut self, msg: impl Into<String>) {
        (self.emit)(ScanEvent::Warning(msg.into()));
    }

    /// Emits any event.
    pub fn event(&mut self, ev: ScanEvent) {
        (self.emit)(ev);
    }

    /// Emits progress.
    pub fn progress(&mut self, phase: &str, done: u64, total: u64) {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: done,
            bytes_total: total,
            entries_found: self.found + self.buf.len() as u64,
        });
    }

    /// Queues an entry, flushing full batches and checking for cancellation.
    pub fn push(&mut self, e: FsEntry, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.buf.push(e);
        if self.buf.len() >= DEFAULT_BATCH_SIZE {
            self.flush();
            opts.check_cancelled()?;
        }
        Ok(())
    }

    /// Emits the pending batch.
    pub fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.found += self.buf.len() as u64;
            let batch = std::mem::take(&mut self.buf);
            (self.emit)(ScanEvent::EntriesBatch(batch));
        }
    }
}

/// FNV-1a over several byte strings (with separators), for synthetic ids.
pub fn fnv64(parts: &[&[u8]]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for p in parts {
        for &b in *p {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xFF;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Makes a name safe for paths: no `/` or NUL, never empty, `.` or `..`.
pub fn sanitize_name(name: &str, id: u64) -> String {
    let s: String = name
        .chars()
        .map(|c| match c {
            '/' => "%2F".to_string(),
            '\0' => "%00".to_string(),
            c => c.to_string(),
        })
        .collect();
    match s.as_str() {
        "" => format!("#{id}"),
        "." => "%2E".into(),
        ".." => "%2E%2E".into(),
        _ => s,
    }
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

struct Resolved {
    path: String,
    parent: Option<u64>,
    depth: usize,
}

/// A directory resolved by [`emit_nodes`]: later phases place recovered entries under
/// it (emitting it on demand when `include_live` was off).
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
    let mut seen = HashSet::new();
    let mut nodes: Vec<Node> = nodes.into_iter().filter(|n| seen.insert(n.id)).collect();
    for n in &mut nodes {
        n.name = sanitize_name(&n.name, n.id);
    }
    let index: HashMap<u64, usize> = nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
    let mut res: Vec<Option<Resolved>> = (0..nodes.len()).map(|_| None).collect();
    let mut live_paths: HashSet<String> = HashSet::new();
    for start in 0..nodes.len() {
        if res.get(start).is_some_and(Option::is_some) {
            continue;
        }
        // Walk up until a resolved node, the root, a broken link or a cycle.
        let mut chain: Vec<usize> = Vec::new();
        let mut on_chain: HashSet<usize> = HashSet::new();
        let mut cur = start;
        // (base path, base parent id, base depth) for the top of `chain`.
        let base: (String, Option<u64>, usize) = loop {
            chain.push(cur);
            on_chain.insert(cur);
            let Some(n) = nodes.get(cur) else {
                break (ORPHAN_DIR.to_string(), None, 0);
            };
            if n.orphan {
                break (ORPHAN_DIR.to_string(), None, 0);
            }
            let Some(pid) = n.parent else {
                break ("/".to_string(), None, 0);
            };
            let Some(&pi) = index.get(&pid) else {
                break (ORPHAN_DIR.to_string(), None, 0);
            };
            let parent_is_dir = nodes
                .get(pi)
                .is_some_and(|p| p.kind == EntryKind::Directory);
            if !parent_is_dir || on_chain.contains(&pi) || chain.len() >= MAX_DEPTH {
                break (ORPHAN_DIR.to_string(), None, 0);
            }
            if let Some(Some(r)) = res.get(pi) {
                break (r.path.clone(), Some(pid), r.depth + 1);
            }
            cur = pi;
        };
        let (mut parent_path, mut parent_id, mut depth) = base;
        while let Some(i) = chain.pop() {
            let Some(n) = nodes.get_mut(i) else {
                continue;
            };
            let mut path = join(&parent_path, &n.name);
            if !n.deleted && !live_paths.insert(path.clone()) {
                n.name = format!("{}~{}", n.name, n.id);
                path = join(&parent_path, &n.name);
                live_paths.insert(path.clone());
            }
            if let Some(slot) = res.get_mut(i) {
                *slot = Some(Resolved {
                    path: path.clone(),
                    parent: parent_id,
                    depth,
                });
            }
            parent_path = path;
            parent_id = Some(n.id);
            depth += 1;
        }
    }

    // Which entries to emit.
    let mut wanted = vec![opts.include_live; nodes.len()];
    if !opts.include_live {
        for (i, n) in nodes.iter().enumerate() {
            if !n.deleted {
                continue;
            }
            if let Some(w) = wanted.get_mut(i) {
                *w = true;
            }
            let mut p = res.get(i).and_then(|r| r.as_ref()).and_then(|r| r.parent);
            let mut guard = 0;
            while let Some(pid) = p {
                guard += 1;
                let Some(&pi) = index.get(&pid) else { break };
                if guard > MAX_DEPTH || wanted.get(pi).copied().unwrap_or(true) {
                    break;
                }
                if let Some(w) = wanted.get_mut(pi) {
                    *w = true;
                }
                p = res.get(pi).and_then(|r| r.as_ref()).and_then(|r| r.parent);
            }
        }
    }

    let mut order: Vec<usize> = (0..nodes.len())
        .filter(|&i| wanted.get(i).copied().unwrap_or(false))
        .collect();
    order.sort_by_key(|&i| res.get(i).and_then(|r| r.as_ref()).map_or(0, |r| r.depth));
    let mut dirs: DirIndex = HashMap::new();
    let mut emitted: HashSet<u64> = HashSet::new();
    let wanted_flags = wanted;
    let mut slots: Vec<Option<Node>> = nodes.into_iter().map(Some).collect();
    for i in order {
        let (Some(Some(n)), Some(Some(r))) = (slots.get_mut(i).map(Option::take), res.get(i))
        else {
            continue;
        };
        let e = to_entry(n, &r.path, r.parent, bitmap);
        if e.kind == EntryKind::Directory {
            dirs.insert(
                e.id,
                PlacedDir {
                    entry: e.clone(),
                    emitted: true,
                },
            );
        }
        emitted.insert(e.id);
        em.push(e, opts)?;
    }
    // Directories that were not emitted (include_live off) can still place entries.
    for (i, slot) in slots.iter_mut().enumerate() {
        if wanted_flags.get(i).copied().unwrap_or(false) {
            continue;
        }
        let (Some(n), Some(Some(r))) = (slot.take(), res.get(i)) else {
            continue;
        };
        if n.kind == EntryKind::Directory {
            let e = to_entry(n, &r.path, r.parent, bitmap);
            dirs.insert(
                e.id,
                PlacedDir {
                    entry: e,
                    emitted: false,
                },
            );
        }
    }
    em.flush();
    Ok((dirs, emitted))
}

/// Builds the entry of `n` at `path` under `parent`.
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

/// Reads entry content: inline bytes from `fs_meta.inline_hex` when present,
/// nothing for directories, otherwise the entry's extents.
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
        let problems = bib_fs::conformance::check_entries(&e);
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
}
