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
//! Entries stream out phase by phase (live tree first) through a [`TreeStream`],
//! paced by a [`FlushPolicy`]. The node sweep runs last, after everything metadata
//! alone can find was sent: with [`MountedFs::scan_with_sweep`] it shares the engine's
//! block sweep ([`NodeSweep`] picks inode blocks out of chunks of any size and
//! alignment), otherwise the driver reads the node segments itself and feeds the same
//! observer. Deleted names whose inode only the sweep can supply are held until it
//! ends (the engine upgrades only orphan rows in place, so a name sent without content
//! would stay that way); the newest stale copy of each inode is known only once the
//! sweep is complete, so swept entries are placed and streamed after it.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata
//! [`MountedFs::scan_with_sweep`]: bib_fs::MountedFs::scan_with_sweep

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use bib_fs::stream::FlushPolicy;
use bib_fs::tree::{emit_nodes, fnv64, push_run, Emitter, Node, TreeStream, MAX_DEPTH};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockSweep, EntryKind, EntrySource, ExtentRun, RecoveryHealth,
    ScanMode, ScanOptions, SweepObserver,
};
use bib_io::bytes::display_bytes;
use serde_json::{json, Map};

use crate::cp::{Checkpoint, SitEntry};
use crate::dir::{self, ftype, Dentry, Layout};
use crate::fs::{read_vec, Chain, F2fsFs, View, MAX_SYMLINK};
use crate::node::{map_blocks, Footer, Inode, NodeSource, F2FS_COMPR_FL, F2FS_ENCRYPT_FL};
use crate::sb::{feature, BLOCK_SIZE};

/// Id tag of deleted dentries.
pub const TAG_DENTRY: u64 = 4 << 61;
/// Id tag of entries found only in an older checkpoint.
pub const TAG_CP: u64 = 5 << 61;
/// Id tag of stale inodes swept from free node segments (one id per inode number, so a
/// newer copy found later upgrades the same entry).
pub const TAG_SWEEP: u64 = 6 << 61;
const PAYLOAD: u64 = (1 << 61) - 1;
/// Most entries collected by one walk.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Largest directory read (blocks).
pub const MAX_DIR_BLOCKS: usize = 1 << 16;
/// Most deleted names queued by one scan (`<= MAX_ENTRIES`): a directory full of dead
/// dentries, however hostile, cannot grow the deleted-name queues without bound.
pub const MAX_DELETED: usize = 1 << 20;
/// Most bytes of node segments the driver's own sweep reads in
/// [`ScanMode::DeepMetadata`] (unlimited in [`ScanMode::FullWithCarve`] and when the
/// engine's sweep is shared).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;
/// Most stale inode blocks the node sweep remembers.
pub const MAX_SWEPT: usize = 1 << 22;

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

impl DelDentry {
    fn id(&self) -> u64 {
        let d = &self.dentry;
        TAG_DENTRY
            | (fnv64(&[
                &self.parent_ino.to_le_bytes(),
                &self.blk.to_le_bytes(),
                &(d.slot as u64).to_le_bytes(),
                &d.name,
            ]) & PAYLOAD)
    }

    /// Whether `inode` is plausibly the one this name pointed at.
    fn matches(&self, inode: &Inode) -> bool {
        inode.name == self.dentry.name || inode.pino == self.parent_ino
    }
}

#[derive(Debug, Default)]
struct Walk {
    found: Vec<Found>,
    by_ino: HashMap<u32, usize>,
    deleted: Vec<DelDentry>,
    problems: Vec<String>,
    /// Dentry blocks already parsed (each at most once per scan).
    parsed: HashSet<u32>,
    /// Room left for deleted names.
    budget: DeletedBudget,
}

/// Room left for deleted names in one scan ([`MAX_DELETED`]), reported once when
/// exhausted.
#[derive(Debug)]
struct DeletedBudget {
    left: usize,
    exhausted: bool,
}

impl Default for DeletedBudget {
    fn default() -> Self {
        Self::new(MAX_DELETED)
    }
}

impl DeletedBudget {
    fn new(cap: usize) -> Self {
        Self {
            left: cap,
            exhausted: false,
        }
    }

    /// Takes room for one more deleted name. `Err(Some(warning))` the first time the
    /// budget runs out, `Err(None)` afterwards.
    fn take(&mut self) -> Result<(), Option<String>> {
        if let Some(l) = self.left.checked_sub(1) {
            self.left = l;
            return Ok(());
        }
        if std::mem::replace(&mut self.exhausted, true) {
            return Err(None);
        }
        Err(Some(format!(
            "more than {MAX_DELETED} deleted names; the rest are skipped"
        )))
    }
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

/// Lists a directory: `(dentry, block address)` pairs. Dentry blocks already in
/// `parsed` (repeated block pointers, or blocks another directory of this scan owns)
/// are skipped, so each is parsed at most once per scan.
fn list_dir(
    fs: &F2fsFs,
    src: &dyn NodeSource,
    ino: u32,
    addr: u32,
    inode: &Inode,
    deleted: bool,
    parsed: &mut HashSet<u32>,
) -> (Vec<(Dentry, u32)>, u32) {
    if inode.has_inline_dentry() {
        let l = Layout::inline(inode.inline_area.len());
        let v = dir::parse(&inode.inline_area, &l, deleted);
        return (v.into_iter().map(|d| (d, addr)).collect(), 0);
    }
    let map = map_blocks(src, ino, inode);
    let mut out = Vec::new();
    for (_, blk) in map.iter().take(MAX_DIR_BLOCKS) {
        if !fs.sb().is_main_block(blk) || !parsed.insert(blk) {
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
        let (entries, damaged) = list_dir(fs, view, dino, daddr, &dinode, deleted, &mut w.parsed);
        if damaged > 0 {
            w.problems.push(format!(
                "directory {dino}: {damaged} unreadable node block(s)"
            ));
        }
        for (d, blk) in entries {
            if !d.live {
                if let Err(warning) = w.budget.take() {
                    if let Some(m) = warning {
                        // First, so the capped list of reported problems keeps it.
                        w.problems.insert(0, m);
                    }
                    continue;
                }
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
        generation: u64::from(inode.generation),
        meta,
        ..Node::default()
    }
}

/// A stale inode block found by the node sweep (the inode itself is re-read when it
/// is used, so the sweep keeps only what candidate selection needs).
#[derive(Debug, Clone, Copy)]
struct Swept {
    addr: u32,
    cp_ver: u64,
    pino: u32,
    /// [`fnv64`] of `i_name`.
    name_hash: u64,
}

/// Stale inode blocks by inode number, newest checkpoint version first (then by
/// address).
type SweptInodes = HashMap<u32, Vec<Swept>>;

/// Sweep observer: stale inode blocks in the free blocks of node segments. Accepts
/// chunks of any size and alignment in increasing offset order (a block split across
/// two chunks is buffered; one cut by a skipped range is dropped), so the engine's
/// shared sweep and the driver's own segment reads find the same inodes.
struct NodeSweep<'o> {
    opts: &'o ScanOptions,
    main: u64,
    bps: u64,
    max_cp: u64,
    flex: bool,
    /// Node segments that are not fully valid, with their SIT entry when readable.
    segs: BTreeMap<u32, Option<SitEntry>>,
    /// A wanted block split across chunks: its device offset and its bytes so far.
    partial: Option<(u64, Vec<u8>)>,
    found: SweptInodes,
    count: usize,
    dropped: u64,
    stopped: bool,
}

impl<'o> NodeSweep<'o> {
    /// Picks the node segments worth sweeping (by SIT type, SSA footer or as a current
    /// node log) that lie wholly on the device.
    fn new(fs: &F2fsFs, cur: &View<'_>, opts: &'o ScanOptions) -> Result<Self, BibFsError> {
        let sb = fs.sb();
        let bps = sb.blocks_per_seg();
        let on_device = (fs.dev().len() / BLOCK_SIZE).saturating_sub(u64::from(sb.main_blkaddr));
        let fit = u32::try_from(on_device / bps).unwrap_or(u32::MAX);
        let mut segs = BTreeMap::new();
        for segno in 0..sb.main_segments().min(fit) {
            if segno & 0xFF == 0 {
                opts.check_cancelled()?;
            }
            let sit = cur.sit(segno);
            let node_seg = sit.as_ref().is_some_and(|s| (3..=5).contains(&s.seg_type))
                || cur.ssa_is_node(segno) == Some(true)
                || cur.cp.cur_node_segno.contains(&segno);
            let full = sit
                .as_ref()
                .is_some_and(|s| u64::from(s.valid_blocks) >= bps);
            if node_seg && !full {
                segs.insert(segno, sit);
            }
        }
        Ok(Self {
            opts,
            main: u64::from(sb.main_blkaddr),
            bps,
            max_cp: cur.cp.version,
            flex: sb.has(feature::FLEXIBLE_INLINE_XATTR),
            segs,
            partial: None,
            found: SweptInodes::new(),
            count: 0,
            dropped: 0,
            stopped: false,
        })
    }

    /// Whether block `blk` is a free block of a swept node segment.
    fn wanted(&self, blk: u64) -> bool {
        let Some(rel) = blk.checked_sub(self.main) else {
            return false;
        };
        let Ok(segno) = u32::try_from(rel / self.bps) else {
            return false;
        };
        self.segs
            .get(&segno)
            .is_some_and(|sit| !sit.as_ref().is_some_and(|s| s.is_valid(rel % self.bps)))
    }

    fn block(&mut self, blk: u64, b: &[u8]) {
        let f = Footer::parse(b);
        if !f.is_inode() || f.cp_ver > self.max_cp {
            return;
        }
        let (Some(inode), Ok(addr)) = (Inode::parse(b, self.flex), u32::try_from(blk)) else {
            return;
        };
        if self.count >= MAX_SWEPT {
            self.dropped += 1;
            return;
        }
        self.count += 1;
        self.found.entry(f.ino).or_default().push(Swept {
            addr,
            cp_ver: f.cp_ver,
            pino: inode.pino,
            name_hash: fnv64(&[&inode.name]),
        });
    }

    /// The candidates (newest first) and how many were dropped at [`MAX_SWEPT`].
    fn finish(mut self) -> (SweptInodes, u64) {
        for v in self.found.values_mut() {
            v.sort_by_key(|s| (std::cmp::Reverse(s.cp_ver), s.addr));
        }
        (self.found, self.dropped)
    }
}

impl SweepObserver for NodeSweep<'_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped || self.opts.is_cancelled() {
            self.stopped = true;
            return;
        }
        let mut pos = offset;
        let mut rest = data;
        if let Some((start, mut buf)) = self.partial.take() {
            if start.saturating_add(buf.len() as u64) == offset {
                let take = (BLOCK_SIZE as usize - buf.len()).min(rest.len());
                let (head, tail) = rest.split_at(take);
                buf.extend_from_slice(head);
                rest = tail;
                pos += take as u64;
                if buf.len() < BLOCK_SIZE as usize {
                    self.partial = Some((start, buf));
                    return;
                }
                self.block(start / BLOCK_SIZE, &buf);
            }
        }
        // A block whose start was not seen (a skipped range) is dropped.
        let skip = ((BLOCK_SIZE - pos % BLOCK_SIZE) % BLOCK_SIZE) as usize;
        let Some(rest) = rest.get(skip..) else {
            return;
        };
        pos += skip as u64;
        let (blocks, tail) = rest.as_chunks::<{ BLOCK_SIZE as usize }>();
        for b in blocks {
            let blk = pos / BLOCK_SIZE;
            if self.wanted(blk) {
                self.block(blk, b);
            }
            pos += BLOCK_SIZE;
        }
        if !tail.is_empty() && self.wanted(pos / BLOCK_SIZE) {
            self.partial = Some((pos, tail.to_vec()));
        }
    }
}

/// The driver's own node sweep: reads the selected segments (up to `limit` bytes) and
/// feeds them to `obs`.
fn own_sweep(
    fs: &F2fsFs,
    obs: &mut NodeSweep<'_>,
    limit: u64,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let seg_bytes = obs.bps * BLOCK_SIZE;
    let total = (obs.segs.len() as u64).saturating_mul(seg_bytes).min(limit);
    let segs: Vec<u32> = obs.segs.keys().copied().collect();
    let mut done = 0u64;
    for segno in segs {
        opts.check_cancelled()?;
        if done >= limit {
            em.warn(format!(
                "node-segment sweep stopped after {} MiB",
                limit >> 20
            ));
            break;
        }
        let Some(start) = fs.sb().segment_block(segno).checked_mul(BLOCK_SIZE) else {
            continue;
        };
        let len = seg_bytes as usize;
        let Some(data) = read_vec(fs.dev(), start, len, len) else {
            continue;
        };
        done += seg_bytes;
        em.progress("node sweep", done, total);
        obs.on_chunk(start, &data);
    }
    Ok(())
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

/// What the recovery phases of [`scan_current`] read.
struct Ctx<'a> {
    fs: &'a F2fsFs,
    opts: &'a ScanOptions,
    deep: bool,
    root: u32,
    cur: View<'a>,
    olds: Vec<View<'a>>,
    walk: Walk,
    /// Live inode → generation.
    live: HashMap<u32, u32>,
}

impl Ctx<'_> {
    /// The root, node and meta inodes: never recovered as entries.
    fn is_special(&self, ino: u32) -> bool {
        let sb = self.fs.sb();
        [self.root, sb.node_ino, sb.meta_ino].contains(&ino)
    }

    /// Node lookups through `first` (when given), then the current checkpoint, then
    /// the older ones.
    fn chain<'v>(&'v self, first: Option<&'v View<'_>>) -> Chain<'v, 'v> {
        let mut views: Vec<&View<'_>> = Vec::with_capacity(self.olds.len() + 2);
        views.extend(first);
        views.push(&self.cur);
        views.extend(self.olds.iter());
        Chain(views)
    }

    /// Re-reads swept inode block `addr` of inode `ino`.
    fn load_swept(&self, ino: u32, addr: u32) -> Option<Inode> {
        let b = self.fs.read_block(u64::from(addr))?;
        let flex = self.fs.sb().has(feature::FLEXIBLE_INLINE_XATTR);
        Inode::parse(&b, flex).filter(|i| i.footer.ino == ino)
    }
}

/// What the recovery phases of [`scan_current`] produce.
struct Out<'a> {
    bitmap: Option<&'a dyn AllocationBitmap>,
    opts: &'a ScanOptions,
    ts: TreeStream,
    policy: FlushPolicy,
    /// `(inode, generation)` already emitted as a recovered entry.
    recovered: HashSet<(u32, u32)>,
    /// Inodes whose swept block a deleted name used.
    used_sweep: HashSet<u32>,
    listed_dirs: HashSet<(u32, u32)>,
    /// Deleted names whose inode only the node sweep may supply.
    held: VecDeque<DelDentry>,
    /// Dentry blocks already parsed by this scan (the live walk's included).
    parsed: HashSet<u32>,
    /// Room left for the children of deleted directories.
    deleted_budget: DeletedBudget,
}

impl Out<'_> {
    fn add(&mut self, n: Node, em: &mut Emitter<'_>) -> Result<(), BibFsError> {
        self.ts.add([n]);
        self.policy.add(1);
        if self.policy.due(self.ts.len()) {
            self.flush(em, false)?;
        }
        Ok(())
    }

    fn flush(&mut self, em: &mut Emitter<'_>, last: bool) -> Result<(), BibFsError> {
        self.ts.flush(self.bitmap, self.opts, em, last)?;
        self.policy.flushed();
        Ok(())
    }
}

/// Resolves deleted dentries (listing deleted directories into `queue`). Before the
/// node sweep (`swept == None`) in deep modes, names whose inode is found nowhere else
/// are held for it.
fn resolve_deleted(
    cx: &Ctx<'_>,
    out: &mut Out<'_>,
    mut queue: VecDeque<DelDentry>,
    swept: Option<&SweptInodes>,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let mut steps = 0usize;
    while let Some(dd) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            cx.opts.check_cancelled()?;
        }
        if out.ts.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let d = &dd.dentry;
        let id = dd.id();
        let mut hit: Option<(u32, Inode, Option<&View<'_>>, &'static str)> = None;
        if !cx.live.contains_key(&d.ino) {
            if let Some((a, i)) = cx.cur.inode(d.ino).filter(|(_, i)| dd.matches(i)) {
                hit = Some((a, i, None, "current checkpoint"));
            }
        }
        if hit.is_none() {
            hit = cx.olds.iter().find_map(|v| {
                v.inode(d.ino)
                    .filter(|(_, i)| dd.matches(i) && cx.live.get(&d.ino) != Some(&i.generation))
                    .map(|(a, i)| (a, i, Some(v), "older checkpoint"))
            });
        }
        if hit.is_none() {
            if let Some(cands) = swept.and_then(|s| s.get(&d.ino)) {
                let name_hash = fnv64(&[&d.name]);
                hit = cands
                    .iter()
                    .filter(|s| s.name_hash == name_hash || s.pino == dd.parent_ino)
                    .find_map(|s| {
                        cx.load_swept(d.ino, s.addr)
                            .filter(|i| dd.matches(i))
                            .map(|i| (s.addr, i, None, "node sweep"))
                    });
                if hit.is_some() {
                    out.used_sweep.insert(d.ino);
                }
            }
        }
        let n = match hit {
            Some((addr, inode, from, how)) => {
                let chain = cx.chain(from);
                let mut n = inode_node(
                    cx.fs,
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
                out.recovered.insert((d.ino, inode.generation));
                if inode.is_dir()
                    && dd.depth < MAX_DEPTH
                    && out.listed_dirs.insert((d.ino, inode.generation))
                {
                    let (children, _) =
                        list_dir(cx.fs, &chain, d.ino, addr, &inode, true, &mut out.parsed);
                    for (c, blk) in children {
                        match out.deleted_budget.take() {
                            Ok(()) => {}
                            Err(Some(w)) => {
                                em.warn(w);
                                break;
                            }
                            Err(None) => break,
                        }
                        queue.push_back(DelDentry {
                            parent_ino: d.ino,
                            parent_id: Some(id),
                            dentry: c,
                            blk,
                            depth: dd.depth + 1,
                        });
                    }
                }
                n
            }
            None if cx.deep && swept.is_none() => {
                out.held.push_back(dd);
                continue;
            }
            None => {
                let mut meta = Map::new();
                meta.insert("inode".into(), json!(d.ino));
                meta.insert("inode_recovered".into(), json!(false));
                if cx.live.contains_key(&d.ino) {
                    meta.insert("inode_now_live".into(), json!(true));
                }
                meta.insert("dentry_block".into(), json!(dd.blk));
                meta.insert("dentry_slot".into(), json!(d.slot));
                meta.insert("hash_ok".into(), json!(d.hash_ok));
                Node {
                    id,
                    parent: dd.parent_id,
                    name: display_bytes(&d.name),
                    kind: kind_of_ftype(d.ftype),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                }
            }
        };
        out.add(n, em)?;
    }
    Ok(())
}

/// The checkpoint orphan list and NAT-allocated inodes the tree does not reach.
fn orphans(cx: &Ctx<'_>, out: &mut Out<'_>, em: &mut Emitter<'_>) -> Result<(), BibFsError> {
    let mut extra: Vec<(u32, u32, Inode, &'static str)> = Vec::new();
    for &ino in &cx.fs.current().orphans {
        if let Some((a, i)) = cx.cur.inode(ino) {
            extra.push((ino, a, i, "orphan list"));
        }
    }
    let cancelled = || cx.opts.is_cancelled();
    for (nid, _) in cx.cur.nat_inodes(&cancelled) {
        if cx.live.contains_key(&nid) || cx.is_special(nid) {
            continue;
        }
        if let Some((a, i)) = cx.cur.inode(nid) {
            extra.push((nid, a, i, "allocated, unreachable"));
        }
    }
    cx.opts.check_cancelled()?;
    let mut done_ino = HashSet::new();
    for (ino, addr, inode, how) in extra {
        if cx.live.contains_key(&ino)
            || out.recovered.contains(&(ino, inode.generation))
            || !done_ino.insert(ino)
        {
            continue;
        }
        let (parent, orphan) = place(&cx.walk, cx.root, inode.pino);
        let mut n = inode_node(
            cx.fs,
            &cx.cur,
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
        out.recovered.insert((ino, inode.generation));
        out.add(n, em)?;
    }
    Ok(())
}

/// Entries of older checkpoints that are gone since.
fn older_checkpoints(
    cx: &Ctx<'_>,
    out: &mut Out<'_>,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    for v in &cx.olds {
        out.flush(em, false)?;
        em.phase(&format!("checkpoint {}", v.cp.version));
        let ow = walk(v, false, cx.opts)?;
        let chain = cx.chain(Some(v));
        for f in &ow.found {
            let Some((addr, inode)) = &f.inode else {
                continue;
            };
            if cx.live.get(&f.ino) == Some(&inode.generation)
                || out.recovered.contains(&(f.ino, inode.generation))
            {
                continue;
            }
            let parent = map_parent(&ow, &cx.live, v.cp, cx.root, f.parent);
            let mut n = inode_node(
                cx.fs,
                &chain,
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
            out.recovered.insert((f.ino, inode.generation));
            out.add(n, em)?;
        }
    }
    Ok(())
}

/// The newest stale copy of every swept inode no deleted name claimed.
fn stale_inodes(
    cx: &Ctx<'_>,
    out: &mut Out<'_>,
    swept: &SweptInodes,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let chain = cx.chain(None);
    let mut inos: Vec<u32> = swept.keys().copied().collect();
    inos.sort_unstable();
    for (k, ino) in inos.into_iter().enumerate() {
        if k & 0xFF == 0 {
            cx.opts.check_cancelled()?;
        }
        if cx.live.contains_key(&ino) || cx.is_special(ino) || out.used_sweep.contains(&ino) {
            continue;
        }
        let Some((addr, inode)) = swept
            .get(&ino)
            .and_then(|c| c.first())
            .and_then(|s| cx.load_swept(ino, s.addr).map(|i| (s.addr, i)))
        else {
            continue;
        };
        if out.recovered.contains(&(ino, inode.generation)) {
            continue;
        }
        let (parent, orphan) = place(&cx.walk, cx.root, inode.pino);
        let mut n = inode_node(
            cx.fs,
            &chain,
            ino,
            addr,
            &inode,
            TAG_SWEEP | u64::from(ino),
            parent,
            &orphan_name(&inode, ino),
            true,
            EntrySource::DeletedOrphan,
        );
        n.orphan = orphan;
        n.meta.insert("found_by".into(), json!("node sweep"));
        out.add(n, em)?;
    }
    Ok(())
}

/// Scans the current state. In deep modes the node sweep shares `sweep` (the engine's
/// block sweep) when given; an incomplete shared sweep ends in
/// [`BibFsError::Cancelled`] after what it found was sent.
pub fn scan_current(
    fs: &F2fsFs,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let deep = opts.mode != ScanMode::FastOnly;
    let root = fs.sb().root_ino;
    let cur = fs.view(fs.current());

    em.phase("live tree");
    let mut w = walk(&cur, true, opts)?;
    for p in w.problems.iter().take(64) {
        em.warn(p.clone());
    }
    let mut out = Out {
        bitmap,
        opts,
        ts: TreeStream::new(),
        policy: FlushPolicy::new(),
        recovered: HashSet::new(),
        used_sweep: HashSet::new(),
        listed_dirs: HashSet::new(),
        held: VecDeque::new(),
        parsed: std::mem::take(&mut w.parsed),
        // The live walk's deleted names already used part of the budget.
        deleted_budget: std::mem::take(&mut w.budget),
    };
    for f in &w.found {
        let parent = (f.parent != root).then_some(u64::from(f.parent));
        let n = match &f.inode {
            Some((addr, inode)) => inode_node(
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
            ),
            None => {
                let mut meta = Map::new();
                meta.insert("inode".into(), json!(f.ino));
                meta.insert("inode_unreadable".into(), json!(true));
                Node {
                    id: u64::from(f.ino),
                    parent,
                    name: display_bytes(&f.name),
                    kind: EntryKind::File,
                    source: EntrySource::Live,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                }
            }
        };
        out.add(n, em)?;
    }
    // The live tree goes out before the slower recovery phases.
    out.flush(em, false)?;
    let live: HashMap<u32, u32> = w
        .found
        .iter()
        .filter_map(|f| f.inode.as_ref().map(|(_, i)| (f.ino, i.generation)))
        .collect();
    let deleted: VecDeque<DelDentry> = w.deleted.iter().cloned().collect();
    let cx = Ctx {
        fs,
        opts,
        deep,
        root,
        cur,
        olds: fs.older().iter().map(|c| fs.view(c)).collect(),
        walk: w,
        live,
    };

    // Deleted dentries (and the contents of deleted directories).
    em.phase("deleted entries");
    resolve_deleted(&cx, &mut out, deleted, None, em)?;
    out.flush(em, false)?;
    if !deep {
        return out.flush(em, true);
    }

    em.phase("orphans");
    orphans(&cx, &mut out, em)?;
    older_checkpoints(&cx, &mut out, em)?;
    out.flush(em, false)?;

    em.phase("node sweep");
    let mut obs = NodeSweep::new(fs, &cx.cur, opts)?;
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => {
            let limit = if opts.mode == ScanMode::FullWithCarve {
                u64::MAX
            } else {
                DEEP_SWEEP_LIMIT
            };
            own_sweep(fs, &mut obs, limit, opts, em)?;
            true
        }
    };
    let complete = complete && !obs.stopped;
    let (swept, dropped) = obs.finish();
    if dropped > 0 {
        em.warn(format!(
            "node sweep: {dropped} stale inode block(s) past the limit of {MAX_SWEPT} were skipped"
        ));
    }

    em.phase("swept inodes");
    let held = std::mem::take(&mut out.held);
    resolve_deleted(&cx, &mut out, held, Some(&swept), em)?;
    stale_inodes(&cx, &mut out, &swept, em)?;
    out.flush(em, true)?;
    if complete {
        Ok(())
    } else {
        Err(BibFsError::Cancelled)
    }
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
    emit_nodes(nodes, bitmap, opts, em).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_budget_warns_once_and_stays_shut() {
        let mut b = DeletedBudget::new(3);
        for _ in 0..3 {
            assert_eq!(b.take(), Ok(()));
        }
        let first = b.take();
        assert!(matches!(&first, Err(Some(w)) if w.contains("deleted names")));
        for _ in 0..1000 {
            assert_eq!(b.take(), Err(None));
        }
        // A budget handed on keeps its state: no second warning.
        let mut moved = std::mem::take(&mut b);
        assert_eq!(moved.take(), Err(None));
        // The default is the scan-wide cap, below the entry limit.
        assert_eq!(DeletedBudget::default().left, MAX_DELETED);
        const _: () = assert!(MAX_DELETED <= MAX_ENTRIES);
    }
}
