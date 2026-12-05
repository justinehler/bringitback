//! The recovery scan.
//!
//! * Live tree: breadth-first from the root inode through inline dentries and dentry
//!   blocks, resolving every node id through the current checkpoint's NAT.
//! * Deleted names ([`ScanMode::FastOnly`] and up): dentries left in free slots. Their
//!   inode is looked up in the current NAT (still allocated: unlinked while open), then
//!   in older checkpoints' NATs (the node block of a file deleted since that checkpoint
//!   is still intact) and, in deep modes, among inode blocks swept from free node
//!   segments; a match is confirmed by the inode's own name (`i_name`) or parent
//!   (`i_pino`). Deleted directories are listed recursively.
//! * [`ScanMode::DeepMetadata`]: the checkpoint orphan list, NAT-allocated inodes not
//!   reachable from the root, the older checkpoint's tree (entries gone since then) and
//!   a sweep of invalid blocks in node segments for stale inode blocks (placed through
//!   `i_pino` / `i_name`).
//!
//!
//! Entries stream out phase by phase (live tree first) through a
//! [`TreeStream`](crate::tree::TreeStream). The node-segment sweep is not fused with
//! the engine's block sweep: it reads only node segments (a small part of the device)
//! and its stale inodes must be known before deleted names are resolved, since the
//! engine cannot upgrade a name-only deleted entry later.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::{
    AllocationBitmap, BibFsError, EntryKind, EntrySource, ExtentRun, RecoveryHealth, ScanMode,
    ScanOptions,
};
use serde_json::{json, Map};

use crate::bytes::display_bytes;
use crate::cp::Checkpoint;
use crate::dir::{self, ftype, Dentry, Layout};
use crate::fs::{Chain, F2fsFs, View, MAX_SYMLINK};
use crate::node::{map_blocks, Footer, Inode, NodeSource, F2FS_COMPR_FL, F2FS_ENCRYPT_FL};
use crate::sb::{feature, BLOCK_SIZE};
use crate::tree::{emit_nodes, fnv64, push_run, Emitter, Node, TreeStream, MAX_DEPTH};

/// Id tag of deleted dentries.
pub const TAG_DENTRY: u64 = 4 << 61;
/// Id tag of entries found only in an older checkpoint.
pub const TAG_CP: u64 = 5 << 61;
/// Id tag of inode blocks swept from free node segments.
pub const TAG_SWEEP: u64 = 6 << 61;
const PAYLOAD: u64 = (1 << 61) - 1;
/// Most entries collected by one walk.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Largest directory read (blocks).
pub const MAX_DIR_BLOCKS: usize = 1 << 16;
/// Most bytes of node segments swept in [`ScanMode::DeepMetadata`] (unlimited in
/// [`ScanMode::FullWithCarve`]).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;

/// History point id prefix of checkpoints.
pub const CP_PREFIX: &str = "cp:";

/// Id of an entry known only from checkpoint `cp`.
pub fn cp_id(cp: &Checkpoint, ino: u32) -> u64 {
    TAG_CP | ((cp.version & 0xFFFF) << 32) | u64::from(ino)
}

/// An inode reached through a directory.
#[derive(Debug, Clone)]
struct Found {
    ino: u32,
    parent: u32,
    name: Vec<u8>,
    inode: Option<(u32, Inode)>,
}

/// A deleted dentry.
#[derive(Debug, Clone)]
struct DelDentry {
    /// Inode of the containing directory.
    parent_ino: u32,
    /// Node id of the containing directory (`None` = root).
    parent_id: Option<u64>,
    dentry: Dentry,
    /// Dentry block (or inline inode block) address.
    blk: u32,
    depth: usize,
}

#[derive(Debug, Default)]
struct Walk {
    found: Vec<Found>,
    by_ino: HashMap<u32, usize>,
    deleted: Vec<DelDentry>,
    problems: Vec<String>,
}

impl Walk {
    fn generation(&self, ino: u32) -> Option<u32> {
        let f = self.found.get(*self.by_ino.get(&ino)?)?;
        f.inode.as_ref().map(|(_, i)| i.generation)
    }

    fn is_dir(&self, ino: u32) -> bool {
        self.by_ino
            .get(&ino)
            .and_then(|&i| self.found.get(i))
            .and_then(|f| f.inode.as_ref())
            .is_some_and(|(_, i)| i.is_dir())
    }
}

/// Lists a directory: `(dentry, block address)` pairs.
fn list_dir(
    fs: &F2fsFs,
    src: &dyn NodeSource,
    ino: u32,
    addr: u32,
    inode: &Inode,
    deleted: bool,
) -> (Vec<(Dentry, u32)>, u32) {
    if inode.has_inline_dentry() {
        let l = Layout::inline(inode.inline_area.len());
        let v = dir::parse(&inode.inline_area, &l, deleted);
        return (v.into_iter().map(|d| (d, addr)).collect(), 0);
    }
    let map = map_blocks(src, ino, inode);
    let mut out = Vec::new();
    for (_, blk) in map.iter().take(MAX_DIR_BLOCKS) {
        if !fs.sb().is_main_block(blk) {
            continue;
        }
        let Some(b) = fs.read_block(u64::from(blk)) else {
            continue;
        };
        out.extend(
            dir::parse(&b, &Layout::BLOCK, deleted)
                .into_iter()
                .map(|d| (d, blk)),
        );
    }
    (out, map.damaged)
}

/// Walks the tree of `view` from the root.
fn walk(view: &View<'_>, deleted: bool, opts: &ScanOptions) -> Result<Walk, BibFsError> {
    let fs = view.fs();
    let root = fs.sb().root_ino;
    let mut w = Walk::default();
    let Some((raddr, rinode)) = view.inode(root) else {
        w.problems.push(format!(
            "root inode {root} unreadable in checkpoint {}",
            view.cp.version
        ));
        return Ok(w);
    };
    if !rinode.is_dir() {
        w.problems.push("root inode is not a directory".into());
        return Ok(w);
    }
    let mut queue = VecDeque::from([(root, raddr, rinode, 0usize)]);
    let mut visited = HashSet::from([root]);
    let mut steps = 0usize;
    while let Some((dino, daddr, dinode, depth)) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        let (entries, damaged) = list_dir(fs, view, dino, daddr, &dinode, deleted);
        if damaged > 0 {
            w.problems.push(format!(
                "directory {dino}: {damaged} unreadable node block(s)"
            ));
        }
        for (d, blk) in entries {
            if !d.live {
                w.deleted.push(DelDentry {
                    parent_ino: dino,
                    parent_id: (dino != root).then_some(u64::from(dino)),
                    dentry: d,
                    blk,
                    depth: 0,
                });
                continue;
            }
            if d.ino == root || w.by_ino.contains_key(&d.ino) || w.found.len() >= MAX_ENTRIES {
                continue;
            }
            let inode = view.inode(d.ino);
            if inode.is_none() {
                w.problems.push(format!(
                    "inode {} of {:?} unreadable",
                    d.ino,
                    display_bytes(&d.name)
                ));
            }
            if let Some((a, i)) = &inode {
                if i.is_dir() && depth < MAX_DEPTH && visited.insert(d.ino) {
                    queue.push_back((d.ino, *a, i.clone(), depth + 1));
                }
            }
            w.by_ino.insert(d.ino, w.found.len());
            w.found.push(Found {
                ino: d.ino,
                parent: dino,
                name: d.name,
                inode,
            });
        }
    }
    Ok(w)
}

fn kind_of(inode: &Inode) -> EntryKind {
    if inode.is_dir() {
        EntryKind::Directory
    } else if inode.is_reg() {
        EntryKind::File
    } else if inode.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn kind_of_ftype(f: u8) -> EntryKind {
    match f {
        ftype::DIR => EntryKind::Directory,
        ftype::SYMLINK => EntryKind::Symlink,
        ftype::REG | ftype::UNKNOWN => EntryKind::File,
        _ => EntryKind::Other,
    }
}

/// Builds the entry of an inode.
#[allow(clippy::too_many_arguments)]
fn inode_node(
    fs: &F2fsFs,
    src: &dyn NodeSource,
    ino: u32,
    addr: u32,
    inode: &Inode,
    id: u64,
    parent: Option<u64>,
    name: &[u8],
    deleted: bool,
    source: EntrySource,
) -> Node {
    let kind = kind_of(inode);
    let mut meta = Map::new();
    meta.insert("inode".into(), json!(ino));
    meta.insert("node_block".into(), json!(addr));
    meta.insert("mode".into(), json!(inode.mode));
    meta.insert("uid".into(), json!(inode.uid));
    meta.insert("gid".into(), json!(inode.gid));
    meta.insert("links".into(), json!(inode.links));
    meta.insert("generation".into(), json!(inode.generation));
    meta.insert("flags".into(), json!(inode.flags));
    meta.insert("inline_flags".into(), json!(inode.inline));
    meta.insert("parent_inode".into(), json!(inode.pino));
    meta.insert("node_cp_version".into(), json!(inode.footer.cp_ver));
    meta.insert("ctime_ms".into(), json!(inode.ctime.ms()));
    let encrypted = inode.flags & F2FS_ENCRYPT_FL != 0;
    let compressed = inode.flags & F2FS_COMPR_FL != 0;
    if encrypted {
        meta.insert("encrypted".into(), json!(true));
    }
    if compressed {
        meta.insert("compressed".into(), json!(true));
    }
    // fscrypt ciphertext and F2FS cluster-compressed data are not decoded: emitting
    // their blocks as plain extents would hand out ciphertext / compressed clusters
    // labelled intact. Such entries carry no content and an `Unknown` health.
    let opaque = kind != EntryKind::Directory && (encrypted || compressed);
    if !inode.name.is_empty() && inode.name != name {
        meta.insert("inode_name".into(), json!(display_bytes(&inode.name)));
    }
    let mut extents: Vec<ExtentRun> = Vec::new();
    let mut inline = None;
    let size_cap = |len: usize| len.min(usize::try_from(inode.size).unwrap_or(usize::MAX));
    match kind {
        EntryKind::Directory => {}
        _ if opaque => {
            let what = if encrypted { "encrypted" } else { "compressed" };
            meta.insert("storage".into(), json!(what));
            meta.insert("content_unavailable".into(), json!(true));
        }
        _ if inode.has_inline_data() => {
            let n = size_cap(inode.inline_area.len());
            inline = Some(inode.inline_area.get(..n).unwrap_or_default().to_vec());
            meta.insert("storage".into(), json!("inline"));
        }
        _ => {
            let map = map_blocks(src, ino, inode);
            if map.damaged > 0 {
                meta.insert("map_damaged".into(), json!(map.damaged));
            }
            if kind == EntryKind::Symlink {
                let first = map.iter().next().map(|(_, b)| b);
                let data = first
                    .filter(|&b| fs.sb().is_main_block(b))
                    .and_then(|b| fs.read_block(u64::from(b)))
                    .unwrap_or_default();
                let n = size_cap(data.len()).min(MAX_SYMLINK as usize);
                inline = Some(data.get(..n).unwrap_or_default().to_vec());
            } else {
                if map.truncated {
                    meta.insert("map_truncated".into(), json!(true));
                }
                for &(idx, blk, n) in &map.runs {
                    let ok = fs.sb().is_main_block(blk)
                        && u64::from(blk) + u64::from(n) <= fs.sb().block_count;
                    let phys = ok.then(|| u64::from(blk) * BLOCK_SIZE);
                    push_run(
                        &mut extents,
                        idx * BLOCK_SIZE,
                        phys,
                        u64::from(n) * BLOCK_SIZE,
                    );
                }
            }
        }
    }
    if let Some(t) = inline.as_ref().filter(|_| kind == EntryKind::Symlink) {
        meta.insert("symlink_target".into(), json!(display_bytes(t)));
    }
    Node {
        id,
        parent,
        orphan: false,
        name: display_bytes(name),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            inode.size
        },
        created: inode.crtime.and_then(|t| t.ms()),
        modified: inode.mtime.ms(),
        accessed: inode.atime.ms(),
        deleted,
        source,
        health: opaque.then_some(RecoveryHealth::Unknown),
        extents,
        inline,
        meta,
    }
}

/// Stale inode blocks swept from free node segments: inode → candidates, newest
/// first.
type Sweep = HashMap<u32, Vec<(u32, Inode)>>;

fn sweep(
    fs: &F2fsFs,
    cur: &View<'_>,
    limit: u64,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<Sweep, BibFsError> {
    let sb = fs.sb();
    let bps = sb.blocks_per_seg();
    let flex = sb.has(feature::FLEXIBLE_INLINE_XATTR);
    let segs = sb.main_segments();
    let mut out: Sweep = HashMap::new();
    let mut done = 0u64;
    let total = (u64::from(segs) * bps * BLOCK_SIZE).min(limit);
    for segno in 0..segs {
        opts.check_cancelled()?;
        if done >= limit {
            em.warn(format!(
                "node-segment sweep stopped after {} MiB",
                limit >> 20
            ));
            break;
        }
        let sit = cur.sit(segno);
        let node_seg = sit.as_ref().is_some_and(|s| (3..=5).contains(&s.seg_type))
            || cur.ssa_is_node(segno) == Some(true)
            || cur.cp.cur_node_segno.contains(&segno);
        if !node_seg {
            continue;
        }
        if sit
            .as_ref()
            .is_some_and(|s| u64::from(s.valid_blocks) >= bps)
        {
            continue;
        }
        let start = sb.segment_block(segno);
        let Some(data) = crate::bytes::read_vec(
            fs.dev(),
            start * BLOCK_SIZE,
            (bps * BLOCK_SIZE) as usize,
            (bps * BLOCK_SIZE) as usize,
        ) else {
            continue;
        };
        done += bps * BLOCK_SIZE;
        em.progress("node sweep", done, total);
        for (i, b) in data.chunks(BLOCK_SIZE as usize).enumerate() {
            if sit.as_ref().is_some_and(|s| s.is_valid(i as u64)) {
                continue;
            }
            let f = Footer::parse(b);
            if !f.is_inode() || f.cp_ver > cur.cp.version {
                continue;
            }
            let Some(inode) = Inode::parse(b, flex) else {
                continue;
            };
            let Ok(addr) = u32::try_from(start + i as u64) else {
                continue;
            };
            out.entry(f.ino).or_default().push((addr, inode));
        }
    }
    for v in out.values_mut() {
        v.sort_by_key(|(_, i)| std::cmp::Reverse(i.footer.cp_ver));
    }
    Ok(out)
}

/// Where to place an inode found outside the tree: under its `i_pino` when that is a
/// live directory.
fn place(walk: &Walk, root: u32, pino: u32) -> (Option<u64>, bool) {
    if pino == root {
        (None, false)
    } else if walk.is_dir(pino) {
        (Some(u64::from(pino)), false)
    } else {
        (None, true)
    }
}

fn orphan_name(inode: &Inode, ino: u32) -> Vec<u8> {
    if inode.name.is_empty() {
        format!("inode_{ino}").into_bytes()
    } else {
        inode.name.clone()
    }
}

/// Scans the current state.
pub fn scan_current(
    fs: &F2fsFs,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let deep = opts.mode != ScanMode::FastOnly;
    let root = fs.sb().root_ino;
    let cur = fs.view(fs.current());
    let olds: Vec<View<'_>> = fs.older().iter().map(|c| fs.view(c)).collect();

    em.phase("live tree");
    let w = walk(&cur, true, opts)?;
    for p in w.problems.iter().take(64) {
        em.warn(p.clone());
    }
    let mut nodes: Vec<Node> = Vec::with_capacity(w.found.len());
    for f in &w.found {
        let parent = (f.parent != root).then_some(u64::from(f.parent));
        match &f.inode {
            Some((addr, inode)) => nodes.push(inode_node(
                fs,
                &cur,
                f.ino,
                *addr,
                inode,
                u64::from(f.ino),
                parent,
                &f.name,
                false,
                EntrySource::Live,
            )),
            None => {
                let mut meta = Map::new();
                meta.insert("inode".into(), json!(f.ino));
                meta.insert("inode_unreadable".into(), json!(true));
                nodes.push(Node {
                    id: u64::from(f.ino),
                    parent,
                    name: display_bytes(&f.name),
                    kind: EntryKind::File,
                    source: EntrySource::Live,
                    health: Some(bib_fs::RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }
    // The live tree goes out before the slower recovery phases.
    let mut ts = TreeStream::default();
    ts.add(std::mem::take(&mut nodes));
    ts.flush(bitmap, opts, em, false)?;
    let live: HashMap<u32, u32> = w
        .found
        .iter()
        .filter_map(|f| f.inode.as_ref().map(|(_, i)| (f.ino, i.generation)))
        .collect();

    let swept = if deep {
        em.phase("node sweep");
        let limit = if opts.mode == ScanMode::FullWithCarve {
            u64::MAX
        } else {
            DEEP_SWEEP_LIMIT
        };
        sweep(fs, &cur, limit, opts, em)?
    } else {
        Sweep::new()
    };

    // Deleted dentries (and the contents of deleted directories).
    em.phase("deleted entries");
    let mut recovered: HashSet<(u32, u32)> = HashSet::new();
    let mut used_sweep: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<DelDentry> = w.deleted.iter().cloned().collect();
    let mut listed_dirs: HashSet<(u32, u32)> = HashSet::new();
    let mut steps = 0usize;
    while let Some(dd) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        if ts.len() + nodes.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let d = &dd.dentry;
        let id = TAG_DENTRY
            | (fnv64(&[
                &dd.parent_ino.to_le_bytes(),
                &dd.blk.to_le_bytes(),
                &(d.slot as u64).to_le_bytes(),
                &d.name,
            ]) & PAYLOAD);
        let matches = |i: &Inode| i.name == d.name || i.pino == dd.parent_ino;
        let mut hit: Option<(u32, Inode, usize, &'static str)> = None;
        if !live.contains_key(&d.ino) {
            if let Some((a, i)) = cur.inode(d.ino).filter(|(_, i)| matches(i)) {
                hit = Some((a, i, 0, "current checkpoint"));
            }
        }
        if hit.is_none() {
            for (k, v) in olds.iter().enumerate() {
                if let Some((a, i)) = v
                    .inode(d.ino)
                    .filter(|(_, i)| matches(i) && live.get(&d.ino) != Some(&i.generation))
                {
                    hit = Some((a, i, k + 1, "older checkpoint"));
                    break;
                }
            }
        }
        if hit.is_none() {
            if let Some((a, i)) = swept
                .get(&d.ino)
                .and_then(|c| c.iter().find(|(_, i)| matches(i)))
            {
                hit = Some((*a, i.clone(), 0, "node sweep"));
                used_sweep.insert(d.ino);
            }
        }
        let mut views: Vec<&View<'_>> = Vec::with_capacity(olds.len() + 1);
        match hit {
            Some((addr, inode, from, how)) => {
                if from > 0 {
                    if let Some(v) = olds.get(from - 1) {
                        views.push(v);
                    }
                }
                views.push(&cur);
                views.extend(olds.iter());
                let chain = Chain(views);
                let mut n = inode_node(
                    fs,
                    &chain,
                    d.ino,
                    addr,
                    &inode,
                    id,
                    dd.parent_id,
                    &d.name,
                    true,
                    EntrySource::DeletedFast,
                );
                n.meta.insert("inode_found_in".into(), json!(how));
                n.meta.insert("dentry_block".into(), json!(dd.blk));
                n.meta.insert("dentry_slot".into(), json!(d.slot));
                n.meta.insert("hash_ok".into(), json!(d.hash_ok));
                recovered.insert((d.ino, inode.generation));
                if inode.is_dir()
                    && dd.depth < MAX_DEPTH
                    && listed_dirs.insert((d.ino, inode.generation))
                {
                    let (children, _) = list_dir(fs, &chain, d.ino, addr, &inode, true);
                    for (c, blk) in children {
                        queue.push_back(DelDentry {
                            parent_ino: d.ino,
                            parent_id: Some(id),
                            dentry: c,
                            blk,
                            depth: dd.depth + 1,
                        });
                    }
                }
                nodes.push(n);
            }
            None => {
                let mut meta = Map::new();
                meta.insert("inode".into(), json!(d.ino));
                meta.insert("inode_recovered".into(), json!(false));
                if live.contains_key(&d.ino) {
                    meta.insert("inode_now_live".into(), json!(true));
                }
                meta.insert("dentry_block".into(), json!(dd.blk));
                meta.insert("dentry_slot".into(), json!(d.slot));
                meta.insert("hash_ok".into(), json!(d.hash_ok));
                nodes.push(Node {
                    id,
                    parent: dd.parent_id,
                    name: display_bytes(&d.name),
                    kind: kind_of_ftype(d.ftype),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(bib_fs::RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }

    ts.add(std::mem::take(&mut nodes));
    ts.flush(bitmap, opts, em, false)?;

    if deep {
        em.phase("orphans");
        let sb = fs.sb();
        let special = [sb.node_ino, sb.meta_ino, root];
        let mut extra: Vec<(u32, u32, Inode, &'static str)> = Vec::new();
        for &ino in &fs.current().orphans {
            if let Some((a, i)) = cur.inode(ino) {
                extra.push((ino, a, i, "orphan list"));
            }
        }
        let cancelled = || opts.is_cancelled();
        for (nid, _) in cur.nat_inodes(&cancelled) {
            if live.contains_key(&nid) || special.contains(&nid) {
                continue;
            }
            if let Some((a, i)) = cur.inode(nid) {
                extra.push((nid, a, i, "allocated, unreachable"));
            }
        }
        opts.check_cancelled()?;
        let mut done_ino = HashSet::new();
        for (ino, addr, inode, how) in extra {
            if live.contains_key(&ino)
                || recovered.contains(&(ino, inode.generation))
                || !done_ino.insert(ino)
            {
                continue;
            }
            let (parent, orphan) = place(&w, root, inode.pino);
            let mut n = inode_node(
                fs,
                &cur,
                ino,
                addr,
                &inode,
                u64::from(ino),
                parent,
                &orphan_name(&inode, ino),
                true,
                EntrySource::DeletedOrphan,
            );
            n.orphan = orphan;
            n.meta.insert("found_by".into(), json!(how));
            recovered.insert((ino, inode.generation));
            nodes.push(n);
        }

        // Older checkpoints: entries gone since.
        for v in &olds {
            ts.add(std::mem::take(&mut nodes));
            ts.flush(bitmap, opts, em, false)?;
            em.phase(&format!("checkpoint {}", v.cp.version));
            let ow = walk(v, false, opts)?;
            for f in &ow.found {
                let Some((addr, inode)) = &f.inode else {
                    continue;
                };
                if live.get(&f.ino) == Some(&inode.generation)
                    || recovered.contains(&(f.ino, inode.generation))
                {
                    continue;
                }
                let parent = map_parent(&ow, &live, v.cp, root, f.parent);
                let mut chain_views: Vec<&View<'_>> = vec![v, &cur];
                chain_views.extend(olds.iter());
                let mut n = inode_node(
                    fs,
                    &Chain(chain_views),
                    f.ino,
                    *addr,
                    inode,
                    cp_id(v.cp, f.ino),
                    parent,
                    &f.name,
                    true,
                    EntrySource::DeletedCheckpoint,
                );
                n.meta.insert("checkpoint".into(), json!(v.cp.version));
                recovered.insert((f.ino, inode.generation));
                nodes.push(n);
            }
        }

        // Stale inode blocks from the sweep.
        let mut chain_views: Vec<&View<'_>> = vec![&cur];
        chain_views.extend(olds.iter());
        let chain = Chain(chain_views);
        let mut inos: Vec<&u32> = swept.keys().collect();
        inos.sort_unstable();
        for ino in inos {
            if live.contains_key(ino) || used_sweep.contains(ino) {
                continue;
            }
            let Some((addr, inode)) = swept.get(ino).and_then(|c| c.first()) else {
                continue;
            };
            if recovered.contains(&(*ino, inode.generation)) {
                continue;
            }
            let (parent, orphan) = place(&w, root, inode.pino);
            let mut n = inode_node(
                fs,
                &chain,
                *ino,
                *addr,
                inode,
                TAG_SWEEP | u64::from(*addr),
                parent,
                &orphan_name(inode, *ino),
                true,
                EntrySource::DeletedOrphan,
            );
            n.orphan = orphan;
            n.meta.insert("found_by".into(), json!("node sweep"));
            nodes.push(n);
        }
    }

    em.phase("emit");
    ts.add(nodes);
    ts.flush(bitmap, opts, em, true)
}

fn map_parent(
    ow: &Walk,
    live: &HashMap<u32, u32>,
    cp: &Checkpoint,
    root: u32,
    parent: u32,
) -> Option<u64> {
    if parent == root {
        None
    } else if ow.generation(parent).is_some() && live.get(&parent) == ow.generation(parent).as_ref()
    {
        Some(u64::from(parent))
    } else {
        Some(cp_id(cp, parent))
    }
}

/// Scans the tree as of an older checkpoint: entries still live keep their live ids,
/// the rest are reported deleted ([`EntrySource::DeletedCheckpoint`]).
pub fn scan_checkpoint(
    fs: &F2fsFs,
    cp: &Checkpoint,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let root = fs.sb().root_ino;
    let cur = fs.view(fs.current());
    em.phase("live tree");
    let w = walk(&cur, false, opts)?;
    let live: HashMap<u32, u32> = w
        .found
        .iter()
        .filter_map(|f| f.inode.as_ref().map(|(_, i)| (f.ino, i.generation)))
        .collect();
    em.phase(&format!("checkpoint {}", cp.version));
    let v = fs.view(cp);
    let ow = walk(&v, false, opts)?;
    for p in ow.problems.iter().take(64) {
        em.warn(p.clone());
    }
    let chain = Chain(vec![&v, &cur]);
    let mut nodes = Vec::new();
    for f in &ow.found {
        let Some((addr, inode)) = &f.inode else {
            continue;
        };
        let still = live.get(&f.ino) == Some(&inode.generation);
        let parent = map_parent(&ow, &live, cp, root, f.parent);
        let (id, source) = if still {
            (u64::from(f.ino), EntrySource::Live)
        } else {
            (cp_id(cp, f.ino), EntrySource::DeletedCheckpoint)
        };
        let mut n = inode_node(
            fs, &chain, f.ino, *addr, inode, id, parent, &f.name, !still, source,
        );
        n.meta.insert("checkpoint".into(), json!(cp.version));
        nodes.push(n);
    }
    emit_nodes(nodes, bitmap, opts, em)
}
