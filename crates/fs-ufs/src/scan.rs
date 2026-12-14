//! The recovery scan.
//!
//! * Live tree: breadth-first from inode 2.
//! * Deleted names ([`ScanMode::FastOnly`] and up): records left in directory slack and
//!   zero-inode chunk heads. The named inode is used when it is not live and still
//!   describes a file of the recorded type (FreeBSD clears freed inodes, so on most
//!   volumes only the name survives; other implementations and crashes leave the block
//!   pointers intact). Deleted directories are listed recursively.
//! * [`ScanMode::DeepMetadata`]: every initialised inode of every cylinder group:
//!   in-use inodes no directory reaches (unlinked while open, lost by a crash) and
//!   freed inodes that still describe a file. Orphaned directories are listed to name
//!   their children and find their parent through `..`.
//!
//! The live tree and the deleted names stream out through a [`TreeStream`]; what the
//! inode tables add streams out while they are read, through an [`OrphanStream`].
//! Given the engine's combined block sweep ([`bib_fs::MountedFs::scan_with_sweep`]),
//! the inode tables are parsed from the chunks it reads (anything it skipped is read
//! directly); the plain scan feeds the same observer from its own reads of the tables.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::stream::FlushPolicy;
use bib_fs::tree::{fnv64, Emitter, Node, OrphanStream, TreeStream, MAX_DEPTH};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockSweep, EntryKind, EntrySource, ExtentRun, RecoveryHealth,
    ScanMode, ScanOptions, SweepObserver,
};
use bib_io::bytes::display_bytes;
use serde_json::{json, Map};

use crate::cg::CylGroup;
use crate::dir::{dtype, parse_chunk, Direct, DIRBLKSIZ};
use crate::fs::{read_vec, UfsFs, MAX_DIR_BYTES, MAX_SYMLINK, ROOT_INO};
use crate::inode::Dinode;

/// Id tag of deleted directory records.
pub const TAG_DIRENT: u64 = 1 << 63;
/// Id tag of inodes found by the inode-table sweep.
pub const TAG_INODE: u64 = 1 << 62;
const PAYLOAD: u64 = (1 << 62) - 1;
/// Most entries collected.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Most deleted directory records queued by one scan (`<= MAX_ENTRIES`): directories
/// full of deleted records, however hostile, cannot grow the queue without bound.
pub const MAX_DELETED: usize = 1 << 20;
/// Most bytes of inode table read at once.
const TABLE_WINDOW: u64 = 1 << 20;
/// Name-hint priorities: an orphaned directory's `..` pointing at another swept inode
/// (applied when the sweep ends, if that inode was found), an orphaned directory
/// naming a swept inode, and `..` pointing at a directory of the metadata phases
/// (final, so an entry placed in the tree is never moved out of it).
const PRIO_LINK: u8 = 1;
const PRIO_NAMED: u8 = 2;
const PRIO_PARENT: u8 = 3;

fn kind_of(d: &Dinode) -> EntryKind {
    if d.is_dir() {
        EntryKind::Directory
    } else if d.is_reg() {
        EntryKind::File
    } else if d.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn kind_of_dtype(t: u8) -> EntryKind {
    match t {
        dtype::DIR => EntryKind::Directory,
        dtype::LNK => EntryKind::Symlink,
        dtype::REG | dtype::UNKNOWN => EntryKind::File,
        _ => EntryKind::Other,
    }
}

fn dtype_matches(t: u8, d: &Dinode) -> bool {
    t == dtype::UNKNOWN || u16::from(t) == d.fmt() >> 12
}

/// Lists directory `d`: every record (live, deleted, `.` and `..`). Fragments an
/// earlier directory read of this scan already covered (`parsed`) are left out, so
/// repeated or shared block pointers are parsed at most once per scan.
fn list_dir(fs: &UfsFs, d: &Dinode, deleted: bool, parsed: &mut HashSet<u64>) -> Vec<Direct> {
    parse_dir(fs, &read_dir_content(fs, d, MAX_DIR_BYTES, parsed), deleted)
}

fn parse_dir(fs: &UfsFs, data: &[u8], deleted: bool) -> Vec<Direct> {
    let e = fs.sb().endian;
    data.chunks(DIRBLKSIZ)
        .enumerate()
        .flat_map(|(i, c)| parse_chunk(c, e, (i * DIRBLKSIZ) as u64, deleted))
        .collect()
}

/// Reads up to `max` bytes of directory `d` without the fragments already in `parsed`
/// (adding the rest). A directory without such repeats reads exactly as
/// [`UfsFs::read_content`]; otherwise the gaps are closed so each fragment's records
/// appear once.
fn read_dir_content(fs: &UfsFs, d: &Dinode, max: u64, parsed: &mut HashSet<u64>) -> Vec<u8> {
    let unit = u64::from(fs.sb().fsize).max(DIRBLKSIZ as u64);
    let len = d.size.min(max);
    let ext = fs.extents(d, &fs.map(d));
    let mut fresh: Vec<ExtentRun> = Vec::new();
    let mut repeated = false;
    for e in &ext {
        if e.logical_offset >= len {
            break;
        }
        let Some(phys) = e.phys_offset else {
            continue;
        };
        let n = e.len.min(len - e.logical_offset);
        let mut off = 0u64;
        while off < n {
            let at = phys.saturating_add(off);
            let take = (unit - at % unit).min(n - off);
            if parsed.insert(at / unit) {
                match fresh.last_mut() {
                    Some(r)
                        if r.logical_end() == e.logical_offset + off
                            && r.phys_offset.map(|p| p + r.len) == Some(at) =>
                    {
                        r.len += take;
                    }
                    _ => fresh.push(ExtentRun {
                        logical_offset: e.logical_offset + off,
                        phys_offset: Some(at),
                        len: take,
                    }),
                }
            } else {
                repeated = true;
            }
            off += take;
        }
    }
    let size = if repeated {
        let mut logical = 0u64;
        for r in &mut fresh {
            r.logical_offset = logical;
            logical += r.len;
        }
        logical
    } else {
        len
    };
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
    let n = bib_fs::read_from_extents(fs.dev(), &fresh, size, 0, &mut buf).unwrap_or(0);
    buf.truncate(n);
    buf
}

/// Queues deleted record `p` unless the scan's [`MAX_DELETED`] budget is spent
/// (warning once when it runs out).
fn queue_deleted(
    pending: &mut VecDeque<Pending>,
    queued: &mut usize,
    p: Pending,
    em: &mut Emitter<'_>,
) {
    if *queued < MAX_DELETED {
        *queued += 1;
        pending.push_back(p);
    } else if *queued == MAX_DELETED {
        *queued += 1;
        em.warn(format!(
            "more than {MAX_DELETED} deleted names; the rest are skipped"
        ));
    }
}

/// Most bytes read from an orphaned directory found by the inode sweep.
const MAX_ORPHAN_DIR_BYTES: u64 = 1 << 20;

fn list_dir_max(fs: &UfsFs, d: &Dinode, deleted: bool, max: u64) -> Vec<Direct> {
    parse_dir(fs, &fs.read_content(d, max), deleted)
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// Builds the entry of an inode.
#[allow(clippy::too_many_arguments)]
fn inode_node(
    fs: &UfsFs,
    d: &Dinode,
    id: u64,
    parent: Option<u64>,
    name: &[u8],
    deleted: bool,
    source: EntrySource,
    used: Option<bool>,
) -> Node {
    let kind = kind_of(d);
    let mut meta = Map::new();
    meta.insert("inode".into(), json!(d.ino));
    meta.insert("mode".into(), json!(d.mode));
    meta.insert("nlink".into(), json!(d.nlink));
    meta.insert("uid".into(), json!(d.uid));
    meta.insert("gid".into(), json!(d.gid));
    meta.insert("generation".into(), json!(d.gen));
    meta.insert("flags".into(), json!(d.flags));
    meta.insert("blocks_512".into(), json!(d.blocks));
    meta.insert("ctime_ms".into(), json!(d.ctime.ms()));
    if let Some(u) = used {
        meta.insert("inode_in_use".into(), json!(u));
    }
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink if d.is_fast_symlink(fs.sb()) => {
            inline = Some(d.fast_symlink_target());
            meta.insert("fast_symlink".into(), json!(true));
        }
        EntryKind::Symlink => {
            inline = Some(fs.read_content(d, MAX_SYMLINK));
        }
        _ => {
            let map = fs.map(d);
            if map.damaged > 0 {
                meta.insert("map_damaged".into(), json!(map.damaged));
            }
            if map.truncated {
                meta.insert("map_truncated".into(), json!(true));
            }
            extents = fs.extents(d, &map);
        }
    }
    if let Some(t) = inline.as_ref().filter(|_| kind == EntryKind::Symlink) {
        meta.insert("symlink_target".into(), json!(display_bytes(t)));
    }
    Node {
        id,
        parent,
        name: display_bytes(name),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            d.size
        },
        created: d.birthtime.and_then(|t| t.ms()),
        modified: d.mtime.ms(),
        accessed: d.atime.ms(),
        deleted,
        source,
        extents,
        inline,
        meta,
        ..Node::default()
    }
}

/// Cylinder groups read on demand.
struct Cgs<'a> {
    fs: &'a UfsFs,
    cache: HashMap<u32, Option<CylGroup>>,
}

impl Cgs<'_> {
    fn get(&mut self, c: u32) -> Option<&CylGroup> {
        let fs = self.fs;
        self.cache
            .entry(c)
            .or_insert_with(|| fs.read_cg(c).ok())
            .as_ref()
    }

    /// Takes group `c` out of the cache (reading it if needed).
    fn take(&mut self, c: u32) -> Option<CylGroup> {
        let fs = self.fs;
        self.cache.remove(&c).unwrap_or_else(|| fs.read_cg(c).ok())
    }

    fn used(&mut self, ino: u64) -> Option<bool> {
        let ipg = u64::from(self.fs.sb().ipg);
        let c = u32::try_from(ino / ipg).ok()?;
        let fs = self.fs;
        self.get(c).map(|g| fs.inode_used(ino, g))
    }
}

/// A deleted record waiting to be resolved.
struct Pending {
    rec: Direct,
    parent_ino: u64,
    parent_id: Option<u64>,
    depth: usize,
}

/// Inodes placed by the metadata phases, for the inode-table sweep.
#[derive(Default)]
struct Known {
    /// Inodes the live tree reaches.
    live: HashSet<u64>,
    /// Live directories (the root included).
    live_dirs: HashSet<u64>,
    /// Inodes recovered through deleted records: id and whether a directory.
    claimed: HashMap<u64, (u64, bool)>,
}

impl Known {
    fn taken(&self, ino: u64) -> bool {
        self.live.contains(&ino) || self.claimed.contains_key(&ino)
    }

    /// The id of inode `ino` as a parent (`Some(None)`: the root) when it is a
    /// directory the metadata phases placed.
    fn placed_dir(&self, ino: u64) -> Option<Option<u64>> {
        if self.live_dirs.contains(&ino) {
            return Some((ino != ROOT_INO).then_some(ino));
        }
        match self.claimed.get(&ino) {
            Some(&(id, true)) => Some(Some(id)),
            _ => None,
        }
    }
}

/// Runs the scan; `sweep` is the engine's combined block sweep, if offered.
pub fn scan(
    fs: &UfsFs,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let mut cgs = Cgs {
        fs,
        cache: HashMap::new(),
    };
    let mut nodes: Vec<Node> = Vec::new();

    // Live tree.
    em.phase("live tree");
    let mut known = Known {
        live: HashSet::from([ROOT_INO]),
        live_dirs: HashSet::from([ROOT_INO]),
        claimed: HashMap::new(),
    };
    let mut pending: VecDeque<Pending> = VecDeque::new();
    // Deleted records queued so far, and directory fragments already parsed (both per
    // scan).
    let mut queued = 0usize;
    let mut parsed: HashSet<u64> = HashSet::new();
    match fs.read_inode(ROOT_INO).filter(Dinode::is_dir) {
        None => em.warn("root inode 2 is not a readable directory"),
        Some(root) => {
            let mut queue = VecDeque::from([(root, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let parent_id = (dir.ino != ROOT_INO).then_some(dir.ino);
                for rec in list_dir(fs, &dir, true, &mut parsed) {
                    if is_dot(&rec.name) {
                        continue;
                    }
                    if !rec.live {
                        let p = Pending {
                            rec,
                            parent_ino: dir.ino,
                            parent_id,
                            depth: 0,
                        };
                        queue_deleted(&mut pending, &mut queued, p, em);
                        continue;
                    }
                    let ino = u64::from(rec.ino);
                    if nodes.len() >= MAX_ENTRIES || !known.live.insert(ino) {
                        continue;
                    }
                    let Some(d) = fs.read_inode(ino) else {
                        em.warn(format!("inode {ino} is outside the volume"));
                        continue;
                    };
                    if d.is_dir() && depth < MAX_DEPTH {
                        known.live_dirs.insert(ino);
                        queue.push_back((d.clone(), depth + 1));
                    }
                    nodes.push(inode_node(
                        fs,
                        &d,
                        ino,
                        parent_id,
                        &rec.name,
                        false,
                        EntrySource::Live,
                        None,
                    ));
                }
            }
        }
    }

    // The live tree goes out before the recovery phases.
    let mut ts = TreeStream::new();
    ts.add(std::mem::take(&mut nodes));
    ts.flush(bitmap, opts, em, false)?;

    // Deleted records (recursively into deleted directories).
    em.phase("deleted entries");
    let mut steps = 0usize;
    while let Some(p) = pending.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        if ts.len() + nodes.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let rec = &p.rec;
        let id = TAG_DIRENT
            | (fnv64(&[
                &p.parent_ino.to_le_bytes(),
                &rec.offset.to_le_bytes(),
                &rec.name,
            ]) & PAYLOAD);
        let ino = u64::from(rec.ino);
        let inode = if ino == 0 || known.taken(ino) {
            None
        } else {
            fs.read_inode(ino)
                .filter(|d| d.has_valid_type() && dtype_matches(rec.dtype, d))
        };
        match inode {
            Some(d) => {
                known.claimed.insert(ino, (id, d.is_dir()));
                let used = cgs.used(ino);
                let mut n = inode_node(
                    fs,
                    &d,
                    id,
                    p.parent_id,
                    &rec.name,
                    true,
                    EntrySource::DeletedFast,
                    used,
                );
                n.meta.insert("dirent_offset".into(), json!(rec.offset));
                if d.is_dir() && p.depth < MAX_DEPTH {
                    for c in list_dir(fs, &d, true, &mut parsed) {
                        if !is_dot(&c.name) {
                            let child = Pending {
                                rec: c,
                                parent_ino: ino,
                                parent_id: Some(id),
                                depth: p.depth + 1,
                            };
                            queue_deleted(&mut pending, &mut queued, child, em);
                        }
                    }
                }
                nodes.push(n);
            }
            None => {
                let mut meta = Map::new();
                meta.insert("inode".into(), json!(ino));
                meta.insert("inode_recovered".into(), json!(false));
                if known.live.contains(&ino) {
                    meta.insert("inode_now_live".into(), json!(true));
                }
                meta.insert("dirent_offset".into(), json!(rec.offset));
                nodes.push(Node {
                    id,
                    parent: p.parent_id,
                    name: display_bytes(&rec.name),
                    kind: kind_of_dtype(rec.dtype),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }
    ts.add(nodes);
    ts.flush(bitmap, opts, em, true)?;
    if opts.mode == ScanMode::FastOnly {
        return Ok(());
    }

    em.phase("inode tables");
    let (runs, groups) = inode_runs(fs, &mut cgs, opts, em)?;
    drop(cgs);
    let total = runs.iter().map(|r| r.count).sum();
    let mut obs = InodeSweep {
        fs,
        known: &known,
        isz: u64::from(fs.sb().inode_size()),
        runs,
        groups,
        run: 0,
        next: 0,
        carry: Vec::new(),
        bitmap,
        opts,
        em,
        stream: OrphanStream::new(ts.dir_index(bitmap), ts.emitted_ids(), orphan_name),
        policy: FlushPolicy::new(),
        links: Vec::new(),
        found: 0,
        seen: 0,
        total,
        unreadable: 0,
        err: None,
    };
    drop(ts);
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => true,
    };
    if complete {
        obs.catch_up(u64::MAX);
    }
    obs.finish(complete)
}

/// Name of an inode found by the inode-table sweep before a directory names it.
fn orphan_name(id: u64) -> String {
    format!("inode_{}", id & PAYLOAD)
}

/// Consecutive initialised inodes of one cylinder group's inode table.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// Device byte of the first inode.
    off: u64,
    /// First inode number.
    ino: u64,
    /// Inodes.
    count: u64,
    /// Index of the first inode within its group.
    idx: u32,
    /// The group (index into the groups returned with the runs).
    group: usize,
}

/// The initialised inode-table runs of every readable cylinder group, sorted by device
/// offset, without overlaps and within the device; and the groups (free maps dropped).
fn inode_runs(
    fs: &UfsFs,
    cgs: &mut Cgs<'_>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(Vec<Run>, Vec<CylGroup>), BibFsError> {
    let sb = fs.sb();
    let isz = u64::from(sb.inode_size());
    let per_block = sb.inopb.max(1);
    let mut runs: Vec<Run> = Vec::new();
    let mut groups = Vec::new();
    for c in 0..sb.ncg {
        opts.check_cancelled()?;
        let Some(mut cg) = cgs.take(c) else {
            em.warn(format!(
                "cylinder group {c} unreadable; its inodes are skipped"
            ));
            continue;
        };
        cg.free = Vec::new();
        let limit = cg.initediblk.min(sb.ipg);
        let group = groups.len();
        groups.push(cg);
        let mut i = 0u32;
        while i < limit {
            let ino = u64::from(c) * u64::from(sb.ipg) + u64::from(i);
            let Some(off) = sb.inode_offset(ino) else {
                break;
            };
            let n = per_block.min(limit - i);
            match runs.last_mut() {
                Some(r) if r.group == group && r.off + r.count * isz == off => {
                    r.count += u64::from(n);
                }
                _ => runs.push(Run {
                    off,
                    ino,
                    count: u64::from(n),
                    idx: i,
                    group,
                }),
            }
            i += n;
        }
    }
    runs.sort_by_key(|r| r.off);
    let dev_len = fs.dev().len();
    let mut end = 0u64;
    runs.retain_mut(|r| {
        if r.off < end {
            let skip = (end - r.off).div_ceil(isz);
            if skip >= r.count {
                return false;
            }
            r.off += skip * isz;
            r.ino += skip;
            r.idx = r
                .idx
                .saturating_add(u32::try_from(skip).unwrap_or(u32::MAX));
            r.count -= skip;
        }
        r.count = r.count.min(dev_len.saturating_sub(r.off) / isz);
        end = r.off + r.count * isz;
        r.count > 0
    });
    Ok((runs, groups))
}

/// Sweep observer: the inodes of the inode tables, from sweep chunks of any size and
/// alignment (an inode split between two chunks is carried over; table ranges the
/// chunks skipped are read directly).
struct InodeSweep<'a, 'e> {
    fs: &'a UfsFs,
    known: &'a Known,
    isz: u64,
    runs: Vec<Run>,
    groups: Vec<CylGroup>,
    /// The next inode to look at: run index and inode within the run.
    run: usize,
    next: u64,
    /// The first bytes of that inode, when a chunk ended inside it.
    carry: Vec<u8>,
    bitmap: Option<&'a dyn AllocationBitmap>,
    opts: &'a ScanOptions,
    em: &'a mut Emitter<'e>,
    stream: OrphanStream,
    policy: FlushPolicy,
    /// `(directory, parent)`: `..` entries pointing at other swept inodes.
    links: Vec<(u64, u64)>,
    found: usize,
    /// Inodes looked at (or skipped) so far, of `total`.
    seen: u64,
    total: u64,
    unreadable: u64,
    err: Option<BibFsError>,
}

impl InodeSweep<'_, '_> {
    fn stopped(&mut self) -> bool {
        if self.err.is_none() && self.opts.is_cancelled() {
            self.err = Some(BibFsError::Cancelled);
        }
        self.err.is_some()
    }

    /// Device byte of the next inode to look at.
    fn pos(&self) -> Option<u64> {
        let r = self.runs.get(self.run)?;
        Some(r.off + self.next * self.isz)
    }

    /// Moves past `n` inodes of the current run (at most to its end).
    fn advance(&mut self, n: u64) {
        let Some(r) = self.runs.get(self.run) else {
            return;
        };
        let n = n.min(r.count - self.next);
        self.next += n;
        if self.next >= r.count {
            self.run += 1;
            self.next = 0;
        }
        let before = self.seen >> 16;
        self.seen += n;
        if self.seen >> 16 != before {
            self.em.progress(
                "inode tables",
                self.seen * self.isz,
                self.total.max(self.seen) * self.isz,
            );
        }
    }

    /// Looks at the inode table bytes of the chunk at `off` (nothing before `off` is
    /// left to look at, except an inode the chunk completes).
    fn consume(&mut self, off: u64, data: &[u8]) {
        let isz = usize::try_from(self.isz).unwrap_or(usize::MAX);
        let mut off = off;
        let mut data = data;
        if !self.carry.is_empty() {
            match self.pos() {
                Some(p) if p + self.carry.len() as u64 == off => {
                    let take = (isz - self.carry.len()).min(data.len());
                    let Some((head, rest)) = data.split_at_checked(take) else {
                        return;
                    };
                    self.carry.extend_from_slice(head);
                    data = rest;
                    off += take as u64;
                    if self.carry.len() < isz {
                        return;
                    }
                    let raw = std::mem::take(&mut self.carry);
                    self.inode(&raw);
                    self.advance(1);
                }
                _ => self.carry.clear(),
            }
        }
        let end = off + data.len() as u64;
        while let Some(p) = self.pos() {
            if p < off || p >= end {
                break;
            }
            let rel = usize::try_from(p - off).unwrap_or(usize::MAX);
            match data.get(rel..rel.saturating_add(isz)) {
                Some(raw) => {
                    self.inode(raw);
                    self.advance(1);
                }
                None => {
                    self.carry
                        .extend_from_slice(data.get(rel..).unwrap_or_default());
                    break;
                }
            }
        }
    }

    /// Reads directly the inode table bytes before `upto` not looked at yet (ranges a
    /// sweep skipped, or the whole tables for the plain scan).
    fn catch_up(&mut self, upto: u64) {
        while let Some(p) = self.pos() {
            if p >= upto || self.stopped() {
                break;
            }
            if !self.carry.is_empty() {
                if p + self.carry.len() as u64 == upto {
                    break;
                }
                self.carry.clear();
            }
            let Some(r) = self.runs.get(self.run) else {
                break;
            };
            let stop = (r.off + r.count * self.isz).min(upto);
            let len = (stop - p).min(TABLE_WINDOW);
            let n = usize::try_from(len).unwrap_or(0);
            match read_vec(self.fs.dev(), p, n, n) {
                Some(buf) => self.consume(p, &buf),
                None => {
                    let k = len.div_ceil(self.isz);
                    self.unreadable += k;
                    self.advance(k);
                }
            }
            self.maybe_flush();
        }
    }

    fn maybe_flush(&mut self) {
        if self.err.is_none() && self.policy.due(self.found) {
            if let Err(e) = self.stream.flush(self.bitmap, self.opts, self.em) {
                self.err = Some(e);
            }
            self.policy.flushed();
        }
    }

    /// Checks the inode at the current position.
    fn inode(&mut self, raw: &[u8]) {
        let Some(&r) = self.runs.get(self.run) else {
            return;
        };
        let ino = r.ino + self.next;
        if ino <= ROOT_INO || self.known.taken(ino) || raw.iter().all(|&x| x == 0) {
            return;
        }
        let sb = self.fs.sb();
        let d = Dinode::parse(raw, sb, ino);
        let idx = r
            .idx
            .saturating_add(u32::try_from(self.next).unwrap_or(u32::MAX));
        let used = self.groups.get(r.group).is_some_and(|g| g.inode_used(idx));
        let plausible = d.has_valid_type()
            && (used || d.has_pointers() || d.is_fast_symlink(sb))
            && d.size <= sb.total_bytes().saturating_mul(1 << 10);
        if plausible && self.found < MAX_ENTRIES {
            self.found += 1;
            self.offer(&d, used);
        }
    }

    fn offer(&mut self, d: &Dinode, used: bool) {
        let id = TAG_INODE | (d.ino & PAYLOAD);
        let name = orphan_name(id);
        if d.is_dir() {
            for rec in list_dir_max(self.fs, d, false, MAX_ORPHAN_DIR_BYTES) {
                let child = u64::from(rec.ino);
                if rec.name == b".." {
                    match self.known.placed_dir(child) {
                        Some(parent) => self.stream.hint(id, parent, name.clone(), PRIO_PARENT),
                        None if !self.known.taken(child) => {
                            self.links.push((id, TAG_INODE | (child & PAYLOAD)));
                        }
                        None => {}
                    }
                } else if rec.name != b"." && child > ROOT_INO && !self.known.taken(child) {
                    self.stream.hint(
                        TAG_INODE | (child & PAYLOAD),
                        Some(id),
                        display_bytes(&rec.name),
                        PRIO_NAMED,
                    );
                }
            }
        }
        let mut n = inode_node(
            self.fs,
            d,
            id,
            None,
            name.as_bytes(),
            true,
            EntrySource::DeletedOrphan,
            Some(used),
        );
        n.orphan = true;
        n.meta.insert(
            "found_by".into(),
            json!(if used {
                "allocated, unreachable"
            } else {
                "freed inode"
            }),
        );
        self.stream.offer(n);
        self.policy.add(1);
    }

    /// Emits what the sweep found, and returns [`BibFsError::Cancelled`] when it
    /// stopped early.
    fn finish(mut self, complete: bool) -> Result<(), BibFsError> {
        let complete = complete && !self.stopped();
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        for (id, parent) in std::mem::take(&mut self.links) {
            if self.stream.contains(parent) {
                self.stream
                    .hint(id, Some(parent), orphan_name(id), PRIO_LINK);
            }
        }
        if self.unreadable > 0 {
            self.em.warn(format!(
                "{} inodes in unreadable inode-table blocks were skipped",
                self.unreadable
            ));
        }
        if self.found >= MAX_ENTRIES {
            self.em.warn(format!(
                "inode-table sweep stopped collecting after {MAX_ENTRIES} entries"
            ));
        }
        self.stream.flush(self.bitmap, self.opts, self.em)?;
        if complete {
            Ok(())
        } else {
            Err(BibFsError::Cancelled)
        }
    }
}

impl SweepObserver for InodeSweep<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped() {
            return;
        }
        self.catch_up(offset);
        self.consume(offset, data);
        self.maybe_flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bib_fs::ScanEvent;

    #[test]
    fn deleted_record_queue_is_capped_and_warns_once() {
        let mut warnings = Vec::new();
        let mut cb = |ev: ScanEvent| {
            if let ScanEvent::Warning(w) = ev {
                warnings.push(w);
            }
        };
        let mut em = Emitter::new(&mut cb);
        let mut pending = VecDeque::new();
        // Two slots left in the scan's budget.
        let mut queued = MAX_DELETED - 2;
        for i in 0..1000u64 {
            let p = Pending {
                rec: Direct {
                    ino: 100,
                    dtype: dtype::REG,
                    name: format!("x{i}").into_bytes(),
                    offset: i * 16,
                    live: false,
                },
                parent_ino: ROOT_INO,
                parent_id: None,
                depth: 0,
            };
            queue_deleted(&mut pending, &mut queued, p, &mut em);
        }
        drop(em);
        assert_eq!(pending.len(), 2);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings
            .first()
            .is_some_and(|w| w.contains("deleted names")));
        const _: () = assert!(MAX_DELETED <= MAX_ENTRIES);
    }
}
