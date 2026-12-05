//! The recovery scan: live tree walk, deleted names in directory free space, freed
//! inodes (inode btrees and, in deep modes, a sweep of free space for inode chunks
//! and directory blocks), deleted-directory reconstruction and orphan placement.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use bib_fs::{
    score_extents, BibFsError, BlockBitmap, BlockSweep, EntryKind, EntrySource, FsEntry,
    RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver, DEFAULT_BATCH_SIZE,
    ORPHAN_DIR,
};
use serde_json::{json, Map, Value};

use crate::ag;
use crate::bmap;
use crate::bytes::{be16, display_name, to_hex};
use crate::dir::{self, ft, DirBlock};
use crate::fs::{FileMap, XfsFs, MAX_SYMLINK};
use crate::inode::{diflags, flags2, fmt, Dinode, XFS_DINODE_MAGIC};

/// Id tag of name-only entries (a deleted name whose inode is gone).
const TAG_NAME: u64 = 1 << 63;
/// Deepest chain of deleted parent directories followed.
const MAX_DEPTH: usize = 512;
/// Most candidate inodes examined.
const MAX_CANDIDATES: usize = 1 << 22;
/// Most bytes of free space swept for inodes and directory blocks in
/// [`ScanMode::DeepMetadata`] (unlimited in [`ScanMode::FullWithCarve`]).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;
/// Read size of the free-space sweep.
const SWEEP_WINDOW: u64 = 1 << 20;

/// Batches entries into [`ScanEvent`]s.
pub(crate) struct Emitter<'a> {
    emit: &'a mut dyn FnMut(ScanEvent),
    buf: Vec<FsEntry>,
    found: u64,
}

impl<'a> Emitter<'a> {
    pub(crate) fn new(emit: &'a mut dyn FnMut(ScanEvent)) -> Self {
        Self {
            emit,
            buf: Vec::new(),
            found: 0,
        }
    }

    fn phase(&mut self, phase: &str) {
        self.flush();
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    fn warn(&mut self, msg: impl Into<String>) {
        (self.emit)(ScanEvent::Warning(msg.into()));
    }

    fn progress(&mut self, phase: &str, done: u64, total: u64) {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: done,
            bytes_total: total,
            entries_found: self.found + self.buf.len() as u64,
        });
    }

    fn push(&mut self, e: FsEntry, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.buf.push(e);
        if self.buf.len() >= DEFAULT_BATCH_SIZE {
            self.flush();
            opts.check_cancelled()?;
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.found += self.buf.len() as u64;
            let batch = std::mem::take(&mut self.buf);
            (self.emit)(ScanEvent::EntriesBatch(batch));
        }
    }
}

/// `parent/name`, with the root written `/`.
pub(crate) fn join(parent: &str, name: &str) -> String {
    if parent == "/" || parent.is_empty() {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent.trim_end_matches('/'))
    }
}

fn fnv64(parts: &[&[u8]]) -> u64 {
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

/// A name found for an inode.
#[derive(Debug, Clone)]
struct NameRef {
    /// Directory holding the name (`None` when unknown).
    parent: Option<u64>,
    name: String,
    ino: u64,
    ftype: Option<u8>,
    /// Found in free space (deleted) rather than as a live entry of a deleted dir.
    deleted: bool,
    origin: &'static str,
}

/// A live directory.
#[derive(Debug, Clone)]
struct LiveDir {
    path: String,
    parent: Option<u64>,
    name: String,
}

/// Result of the live walk.
#[derive(Debug, Default)]
struct Walk {
    live: HashSet<u64>,
    dirs: HashMap<u64, LiveDir>,
    names: Vec<NameRef>,
    root_ok: bool,
    problems: usize,
}

fn kind_of(di: &Dinode) -> EntryKind {
    if di.is_dir() {
        EntryKind::Directory
    } else if di.is_reg() {
        EntryKind::File
    } else if di.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn kind_of_ftype(f: u8) -> EntryKind {
    match f {
        ft::REG => EntryKind::File,
        ft::DIR => EntryKind::Directory,
        ft::SYMLINK => EntryKind::Symlink,
        ft::UNKNOWN => EntryKind::File,
        _ => EntryKind::Other,
    }
}

fn ms(t: &crate::inode::Timestamp) -> Option<i64> {
    if t.is_zero() {
        None
    } else {
        t.ms()
    }
}

/// Builds the common `fs_meta` of an inode.
fn inode_meta(fs: &XfsFs, di: &Dinode, map: Option<&FileMap>) -> Map<String, Value> {
    let (agno, _, _) = fs.sb().split_ino(di.ino);
    let mut m = Map::new();
    m.insert("inode".into(), json!(di.ino));
    m.insert("ag".into(), json!(agno));
    m.insert("inode_version".into(), json!(di.version));
    m.insert("format".into(), json!(fmt::name(di.format)));
    m.insert("mode".into(), json!(di.mode));
    m.insert("uid".into(), json!(di.uid));
    m.insert("gid".into(), json!(di.gid));
    m.insert("nlink".into(), json!(di.nlink));
    m.insert("generation".into(), json!(di.gen));
    m.insert("flags".into(), json!(di.flags));
    m.insert("flags2".into(), json!(di.flags2));
    m.insert("nextents".into(), json!(di.nextents));
    m.insert("nblocks".into(), json!(di.nblocks));
    m.insert("ctime_ms".into(), json!(ms(&di.ctime)));
    m.insert(
        "mtime_native".into(),
        json!([di.mtime.secs, di.mtime.nanos]),
    );
    if let Some(ok) = di.crc_ok {
        m.insert("inode_crc_ok".into(), json!(ok));
    }
    if let Some(map) = map {
        m.insert("map_source".into(), json!(map.source));
        if map.damaged > 0 {
            m.insert("map_damaged".into(), json!(map.damaged));
        }
        if map.bad_crc > 0 {
            m.insert("map_bad_crc".into(), json!(map.bad_crc));
        }
        let unwritten = map.extents.iter().filter(|e| e.unwritten).count();
        if unwritten > 0 {
            m.insert("unwritten_extents".into(), json!(unwritten));
        }
    }
    m
}

/// Fields of an entry not derived from its inode.
struct Args {
    id: u64,
    parent_id: Option<u64>,
    name: String,
    path: String,
    kind: EntryKind,
    deleted: bool,
    source: EntrySource,
    size: u64,
    map: Option<FileMap>,
    symlink: Option<Vec<u8>>,
    extra: Vec<(&'static str, Value)>,
}

fn build_entry(fs: &XfsFs, di: Option<&Dinode>, a: Args) -> FsEntry {
    let mut meta = match di {
        Some(d) => inode_meta(fs, d, a.map.as_ref()),
        None => Map::new(),
    };
    for (k, v) in a.extra {
        meta.insert(k.into(), v);
    }
    let mut size = a.size;
    let mut extents = Vec::new();
    // Realtime file data lives on the separate realtime device, which is not part of
    // this image: its block numbers are realtime-device extents, not data-device
    // blocks, so mapping them here would read unrelated data as "intact".
    let realtime = matches!(a.kind, EntryKind::File | EntryKind::Other)
        && di.is_some_and(|d| d.flags & diflags::REALTIME != 0);
    if realtime {
        meta.insert("realtime".into(), json!(true));
        meta.insert("content_unavailable".into(), json!(true));
    }
    match a.kind {
        EntryKind::Directory => size = 0,
        _ if realtime => {}
        EntryKind::Symlink => {
            if let Some(t) = &a.symlink {
                size = t.len() as u64;
                meta.insert("symlink_target".into(), json!(display_name(t)));
                meta.insert("symlink_target_hex".into(), json!(to_hex(t)));
            }
        }
        _ => {
            if let Some(map) = &a.map {
                extents = fs.runs(&map.extents, Some(size));
            }
        }
    }
    FsEntry {
        id: a.id,
        parent_id: a.parent_id,
        name: a.name,
        path: a.path,
        kind: a.kind,
        size,
        created: di.and_then(|d| d.crtime.as_ref().and_then(ms)),
        modified: di.and_then(|d| ms(&d.mtime)),
        accessed: di.and_then(|d| ms(&d.atime)),
        deleted: a.deleted,
        source: a.source,
        health: if a.deleted || realtime {
            RecoveryHealth::Unknown
        } else {
            RecoveryHealth::Intact
        },
        extents,
        fs_meta: Value::Object(meta),
    }
}

/// `true` for entries whose content is on the (absent) realtime device.
fn is_realtime(e: &FsEntry) -> bool {
    e.fs_meta.get("realtime").and_then(Value::as_bool) == Some(true)
}

/// Builds the entry of a live inode.
fn live_entry(
    fs: &XfsFs,
    di: &Dinode,
    parent: Option<u64>,
    name: &str,
    path: &str,
) -> (FsEntry, FileMap) {
    let map = fs.file_map(di);
    let kind = kind_of(di);
    let symlink = (kind == EntryKind::Symlink)
        .then(|| fs.symlink_target(di, &map))
        .flatten();
    let e = build_entry(
        fs,
        Some(di),
        Args {
            id: di.ino,
            parent_id: parent,
            name: name.to_string(),
            path: path.to_string(),
            kind,
            deleted: false,
            source: EntrySource::Live,
            size: di.size,
            map: Some(map.clone()),
            symlink,
            extra: Vec::new(),
        },
    );
    (e, map)
}

fn push_names(out: &mut Vec<NameRef>, parent: Option<u64>, d: &DirBlock, origin: &'static str) {
    // Every name of a deleted, unreachable or stale directory block is a deleted name.
    for list in [&d.deleted, &d.live] {
        for e in list.iter().filter(|e| !e.is_dot()) {
            out.push(NameRef {
                parent,
                name: display_name(&e.name),
                ino: e.ino,
                ftype: e.ftype,
                deleted: true,
                origin,
            });
        }
    }
}

/// Walks the live tree breadth first from the root directory.
fn walk_live(fs: &XfsFs, opts: &ScanOptions, em: &mut Emitter<'_>) -> Result<Walk, BibFsError> {
    let sb = fs.sb();
    let mut w = Walk::default();
    let rootino = sb.rootino;
    let root = match fs.read_inode(rootino) {
        Ok(d) if d.is_dir() => d,
        _ => return Ok(w),
    };
    w.root_ok = true;
    w.live.insert(rootino);
    w.dirs.insert(
        rootino,
        LiveDir {
            path: "/".into(),
            parent: None,
            name: String::new(),
        },
    );
    let mut queue: VecDeque<(u64, Dinode)> = VecDeque::from([(rootino, root)]);
    let mut processed = 0u64;
    while let Some((dino, ddi)) = queue.pop_front() {
        processed += 1;
        if processed.is_multiple_of(64) {
            opts.check_cancelled()?;
        }
        let dpath = w
            .dirs
            .get(&dino)
            .map(|d| d.path.clone())
            .unwrap_or_else(|| "/".into());
        let (blocks, map) = fs.read_dir(&ddi);
        if map.damaged > 0 {
            w.problems += 1;
        }
        let mut seen: HashSet<String> = HashSet::new();
        for (_, blk) in blocks {
            if blk.damaged {
                w.problems += 1;
            }
            for e in &blk.deleted {
                w.names.push(NameRef {
                    parent: Some(dino),
                    name: display_name(&e.name),
                    ino: e.ino,
                    ftype: e.ftype,
                    deleted: true,
                    origin: if ddi.format == fmt::LOCAL {
                        "shortform_slack"
                    } else {
                        "directory_free_space"
                    },
                });
            }
            for e in &blk.live {
                if w.live.contains(&e.ino) {
                    continue;
                }
                let child = match fs.read_inode(e.ino) {
                    Ok(c) if !c.is_free() && !c.misplaced() => c,
                    _ => {
                        // A dangling name: its inode is gone, treat it as deleted.
                        w.problems += 1;
                        w.names.push(NameRef {
                            parent: Some(dino),
                            name: display_name(&e.name),
                            ino: e.ino,
                            ftype: e.ftype,
                            deleted: true,
                            origin: "dangling_entry",
                        });
                        continue;
                    }
                };
                let mut name = display_name(&e.name);
                if !seen.insert(name.clone()) {
                    name = format!("{name} (#{})", e.ino);
                    seen.insert(name.clone());
                }
                let path = join(&dpath, &name);
                w.live.insert(e.ino);
                let parent = (dino != rootino).then_some(dino);
                if opts.include_live {
                    let (entry, _) = live_entry(fs, &child, parent, &name, &path);
                    em.push(entry, opts)?;
                }
                if child.is_dir() {
                    w.dirs.insert(
                        e.ino,
                        LiveDir {
                            path,
                            parent: Some(dino),
                            name,
                        },
                    );
                    queue.push_back((e.ino, child));
                }
            }
        }
    }
    Ok(w)
}

/// A deleted (or unreachable) inode being recovered.
#[derive(Debug, Clone)]
struct Cand {
    di: Dinode,
    map: FileMap,
    kind: EntryKind,
    size: u64,
    /// Still allocated (mode != 0) but unreachable from the root.
    allocated: bool,
    origin: &'static str,
    symlink: Option<Vec<u8>>,
    /// Parent from `..` or a shortform header.
    parent_hint: Option<u64>,
}

struct Recovery<'a> {
    fs: &'a XfsFs,
    walk: &'a Walk,
    deep: bool,
    cands: BTreeMap<u64, Cand>,
    names: Vec<NameRef>,
    /// Inodes that have a name, with the first known file type.
    name_index: HashMap<u64, Option<u8>>,
    /// Inodes already examined (accepted or rejected).
    examined: HashSet<u64>,
    /// Inodes whose structures could not be read (name-only entries).
    unreadable: HashSet<u64>,
    /// Directory blocks found by the sweep: (owner dir, block).
    swept_dirs: Vec<(Option<u64>, DirBlock)>,
    swept_bytes: u64,
    swept_inodes: usize,
    sweep_truncated: bool,
}

/// Looks like a shortform directory remnant (header + at least one entry or a
/// plausible parent).
fn sf_remnant(fs: &XfsFs, di: &Dinode) -> Option<DirBlock> {
    let d = dir::parse_shortform(&di.literal, di.size, fs.sb(), true);
    let parent_ok = d.parent.is_some_and(|p| fs.sb().inode_offset(p).is_some());
    (parent_ok && !d.damaged && (!d.live.is_empty() || !d.deleted.is_empty())).then_some(d)
}

impl<'a> Recovery<'a> {
    fn new(fs: &'a XfsFs, walk: &'a Walk, deep: bool) -> Self {
        let mut r = Self {
            fs,
            walk,
            deep,
            cands: BTreeMap::new(),
            names: Vec::new(),
            name_index: HashMap::new(),
            examined: HashSet::new(),
            unreadable: HashSet::new(),
            swept_dirs: Vec::new(),
            swept_bytes: 0,
            swept_inodes: 0,
            sweep_truncated: false,
        };
        for n in &walk.names {
            r.add_name(n.clone());
        }
        r
    }

    fn add_name(&mut self, n: NameRef) {
        let ft = n.ftype.filter(|&f| f != ft::UNKNOWN);
        let slot = self.name_index.entry(n.ino).or_insert(ft);
        if slot.is_none() {
            *slot = ft;
        }
        self.names.push(n);
    }

    fn add_names(&mut self, parent: Option<u64>, d: &DirBlock, origin: &'static str) {
        let mut v = Vec::new();
        push_names(&mut v, parent, d, origin);
        for n in v {
            self.add_name(n);
        }
    }

    fn named_ftype(&self, ino: u64) -> Option<u8> {
        self.name_index.get(&ino).copied().flatten()
    }

    fn is_named(&self, ino: u64) -> bool {
        self.name_index.contains_key(&ino)
    }

    /// Examines inode `ino` (raw bytes `raw` when already read).
    fn examine(&mut self, ino: u64, raw: Option<&[u8]>, origin: &'static str, named: bool) {
        if self.walk.live.contains(&ino)
            || self.fs.sb().is_internal_ino(ino)
            || self.cands.len() >= MAX_CANDIDATES
            || !self.examined.insert(ino)
        {
            return;
        }
        let owned;
        let raw = match raw {
            Some(r) => r,
            None => match self.fs.read_inode_raw(ino) {
                Ok(r) => {
                    owned = r;
                    &owned
                }
                Err(_) => {
                    self.unreadable.insert(ino);
                    return;
                }
            },
        };
        let Some(di) = Dinode::parse(raw, ino, self.fs.sb()) else {
            self.unreadable.insert(ino);
            return;
        };
        if di.misplaced() || di.flags2 & flags2::METADATA != 0 {
            self.unreadable.insert(ino);
            return;
        }
        if let Some(c) = self.make_cand(di, origin, named) {
            self.cands.insert(ino, c);
        }
    }

    fn make_cand(&mut self, di: Dinode, origin: &'static str, named: bool) -> Option<Cand> {
        let fs = self.fs;
        let sb = fs.sb();
        if !di.is_free() {
            // Allocated but not reachable from the root.
            if !named && !self.deep {
                return None;
            }
            let map = fs.file_map(&di);
            let kind = kind_of(&di);
            let symlink = (kind == EntryKind::Symlink)
                .then(|| fs.symlink_target(&di, &map))
                .flatten();
            let parent_hint = if kind == EntryKind::Directory {
                let (blocks, _) = fs.read_dir(&di);
                for (_, b) in &blocks {
                    self.add_names(Some(di.ino), b, "unreachable_directory");
                }
                blocks.iter().find_map(|(_, b)| b.parent)
            } else {
                None
            };
            let swept = origin == "free_space_sweep";
            return Some(Cand {
                size: di.size,
                kind,
                map,
                allocated: !swept,
                origin: if swept || origin == "agi_unlinked_list" {
                    origin
                } else {
                    "unreachable_inode"
                },
                symlink,
                parent_hint,
                di,
            });
        }
        // A freed inode: the mode, size and extent count are gone.
        let ftype = self.named_ftype(di.ino);
        let map = fs.recover_map(&di);
        let mut kind = ftype.map(kind_of_ftype);
        let mut parent_hint = None;
        let mut symlink = None;
        let mut dir_blocks: Vec<(u64, DirBlock)> = Vec::new();
        let first_is_dir = map.extents.first().is_some_and(|e| {
            let mut b = vec![0u8; sb.blocksize as usize];
            sb.fsb_offset(e.startblock)
                .is_some_and(|o| fs.dev().read_exact_at(o, &mut b).is_ok())
                && dir::is_data_block(&b, sb)
        });
        if first_is_dir && (kind.is_none() || kind == Some(EntryKind::Directory)) {
            dir_blocks = fs
                .read_dir_blocks(&map.extents)
                .into_iter()
                .filter(|(_, b)| b.owner.is_none_or(|o| o == di.ino))
                .collect();
            if !dir_blocks.is_empty() {
                kind = Some(EntryKind::Directory);
            }
        }
        if kind.is_none() || kind == Some(EntryKind::Directory) {
            if let Some(sf) = sf_remnant(fs, &di) {
                kind = Some(EntryKind::Directory);
                parent_hint = sf.parent;
                self.add_names(Some(di.ino), &sf, "deleted_directory_shortform");
            }
        }
        for (_, b) in &dir_blocks {
            if parent_hint.is_none() {
                parent_hint = b.parent;
            }
            self.add_names(Some(di.ino), b, "deleted_directory_block");
        }
        if kind == Some(EntryKind::Symlink) {
            let t: Vec<u8> = di
                .literal
                .iter()
                .take(MAX_SYMLINK)
                .take_while(|&&b| b != 0)
                .copied()
                .collect();
            if !t.is_empty() && di.format != fmt::BTREE && map.extents.is_empty() {
                symlink = Some(t);
            } else if let Some(t) = fs.remote_symlink(&map.extents, MAX_SYMLINK) {
                let end = t.iter().position(|&b| b == 0).unwrap_or(t.len());
                symlink = t.get(..end).map(<[u8]>::to_vec);
            }
        }
        let kind = kind.unwrap_or(EntryKind::File);
        let has_data = !map.extents.is_empty() || symlink.is_some();
        if !(has_data || named || kind == EntryKind::Directory) {
            return None;
        }
        let size = match kind {
            EntryKind::File | EntryKind::Other => bmap::mapped_end(sb, &map.extents),
            _ => 0,
        };
        Some(Cand {
            di,
            map,
            kind,
            size,
            allocated: false,
            origin,
            symlink,
            parent_hint,
        })
    }

    /// Freed (and, in deep modes, unreachable) inodes from the inode btrees.
    fn scan_inobt(&mut self, opts: &ScanOptions, em: &mut Emitter<'_>) -> Result<(), BibFsError> {
        let fs = self.fs;
        let sb = fs.sb().clone();
        let isize = usize::from(sb.inodesize);
        for agno in 0..sb.agcount {
            opts.check_cancelled()?;
            em.progress("deleted inodes", u64::from(agno), u64::from(sb.agcount));
            let (chunks, damaged) = ag::inode_chunks(fs.dev(), &sb, agno);
            if damaged > 0 {
                em.warn(format!(
                    "AG {agno}: {damaged} inode btree block(s) unreadable or damaged"
                ));
            }
            for (i, c) in chunks.iter().enumerate() {
                if i % 256 == 0 {
                    opts.check_cancelled()?;
                }
                let wanted: Vec<u32> = (0..64u32)
                    .filter(|&k| {
                        c.is_present(k)
                            && (!c.is_allocated(k) || self.deep)
                            && !self
                                .walk
                                .live
                                .contains(&sb.make_ino(agno, c.startino.saturating_add(k)))
                    })
                    .collect();
                if wanted.is_empty() {
                    continue;
                }
                let first = sb.make_ino(agno, c.startino);
                let Some(off) = sb.inode_offset(first) else {
                    continue;
                };
                let mut buf = vec![0u8; 64 * isize];
                let n = fs.dev().read_at(off, &mut buf).unwrap_or(0);
                for k in wanted {
                    let ino = sb.make_ino(agno, c.startino.saturating_add(k));
                    let start = k as usize * isize;
                    if start + isize > n {
                        continue;
                    }
                    let Some(raw) = buf.get(start..start + isize) else {
                        continue;
                    };
                    let origin = if c.is_allocated(k) {
                        "unreachable_inode"
                    } else {
                        "inode_btree_free"
                    };
                    let named = self.is_named(ino);
                    self.examine(ino, Some(raw), origin, named);
                }
            }
        }
        Ok(())
    }

    /// Inodes on the AGI unlinked lists: unlinked while still open (or a crash before
    /// inactivation), so still allocated with their content intact.
    fn scan_unlinked(&mut self, opts: &ScanOptions) -> Result<(), BibFsError> {
        let fs = self.fs;
        let sb = fs.sb().clone();
        for agno in 0..sb.agcount {
            opts.check_cancelled()?;
            let Some(agi) = ag::read_agi(fs.dev(), &sb, agno) else {
                continue;
            };
            let mut seen = HashSet::new();
            for &head in &agi.unlinked {
                let mut agino = head;
                while agino != u32::MAX && seen.len() < 1 << 20 && seen.insert(agino) {
                    let ino = sb.make_ino(agno, agino);
                    let Ok(di) = fs.read_inode(ino) else {
                        break;
                    };
                    self.examine(ino, None, "agi_unlinked_list", true);
                    agino = di.next_unlinked;
                }
            }
        }
        Ok(())
    }

    /// Inodes referenced by deleted names, repeated until no new names appear (deleted
    /// directories contribute names of their children).
    fn resolve_names(&mut self, opts: &ScanOptions) -> Result<(), BibFsError> {
        let mut done = 0usize;
        let mut rounds = 0usize;
        while done < self.names.len() && rounds < 4096 {
            rounds += 1;
            let end = self.names.len();
            let batch: Vec<u64> = self
                .names
                .get(done..end)
                .unwrap_or_default()
                .iter()
                .map(|n| n.ino)
                .collect();
            done = end;
            for (i, ino) in batch.into_iter().enumerate() {
                if i % 1024 == 0 {
                    opts.check_cancelled()?;
                }
                if !self.examined.contains(&ino) {
                    self.examine(ino, None, "directory_name", true);
                } else if let Some(c) = self.cands.get(&ino) {
                    // A name arrived after the inode was examined without one: make
                    // sure the kind reflects the name's file type.
                    if !c.allocated && c.map.extents.is_empty() && c.symlink.is_none() {
                        if let Some(f) = self.named_ftype(ino) {
                            let k = kind_of_ftype(f);
                            if let Some(c) = self.cands.get_mut(&ino) {
                                if c.kind == EntryKind::File && k != EntryKind::File {
                                    c.kind = k;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Free space of every AG as device byte ranges `(start, end)`, in order (a whole
    /// AG when its free-space btrees are unreadable).
    fn free_ranges(&self) -> Vec<(u64, u64)> {
        let sb = self.fs.sb();
        let bs = u64::from(sb.blocksize);
        let mut out = Vec::new();
        for agno in 0..sb.agcount {
            let free = ag::free_extents(self.fs.dev(), sb, agno)
                .unwrap_or_else(|| vec![(0, sb.ag_length(agno))]);
            for (start, count) in free {
                if let Some(off) = sb.agb_offset(agno, start) {
                    out.push((off, off.saturating_add(u64::from(count) * bs)));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Inspects one free filesystem block at device byte `off`: a directory data block,
    /// or inode slots of a freed inode chunk (kept in `inodes`).
    fn sweep_block(&mut self, off: u64, blk: &[u8], inodes: &mut Vec<(u64, Vec<u8>)>) {
        const MAX_SWEPT_INODES: usize = 250_000;
        const MAX_SWEPT_DIRS: usize = 50_000;
        let fs = self.fs;
        let sb = fs.sb();
        let bs = u64::from(sb.blocksize);
        let dbs = sb.dir_blksize() as usize;
        if dir::is_data_block(blk, sb) {
            if self.swept_dirs.len() >= MAX_SWEPT_DIRS {
                return;
            }
            let mut dbuf;
            let full = if dbs as u64 <= bs {
                Some(blk)
            } else {
                dbuf = vec![0u8; dbs];
                fs.dev()
                    .read_exact_at(off, &mut dbuf)
                    .is_ok()
                    .then_some(dbuf.as_slice())
            };
            if let Some(d) = full.and_then(|f| dir::parse_data_block(f, sb)) {
                let owner = d.owner.or(d.dot);
                self.swept_dirs.push((owner, d));
            }
            return;
        }
        if self.swept_inodes >= MAX_SWEPT_INODES {
            return;
        }
        let isize = usize::from(sb.inodesize);
        let dblock = off / bs.max(1);
        let agblocks = u64::from(sb.agblocks).max(1);
        let (agno, agbno) = (dblock / agblocks, dblock % agblocks);
        let Ok(agno) = u32::try_from(agno) else {
            return;
        };
        for slot in 0..usize::from(sb.inopblock) {
            let s = slot * isize;
            let Some(raw) = blk.get(s..s + isize) else {
                continue;
            };
            if be16(raw, 0) != XFS_DINODE_MAGIC {
                continue;
            }
            let agino = (agbno << sb.inopblog) | slot as u64;
            let ino = sb.make_ino(agno, agino as u32);
            inodes.push((ino, raw.to_vec()));
            self.swept_inodes += 1;
            if self.swept_inodes >= MAX_SWEPT_INODES {
                break;
            }
        }
    }

    /// Takes in swept directory blocks (from index `from`) and inodes.
    fn ingest(&mut self, from: usize, inodes: Vec<(u64, Vec<u8>)>) {
        let dirs: Vec<(Option<u64>, DirBlock)> =
            self.swept_dirs.get(from..).unwrap_or_default().to_vec();
        for (owner, d) in &dirs {
            self.add_names(*owner, d, "swept_directory_block");
        }
        for (ino, raw) in inodes {
            let named = self.is_named(ino);
            self.examine(ino, Some(&raw), "free_space_sweep", named);
        }
    }
}

/// First mid-sweep flush after this many directory blocks / inode slots.
const FIRST_FLUSH_UNITS: usize = 8;
/// Later flushes after this many (or a quarter of the candidates, whichever is
/// larger).
const SUBSEQUENT_FLUSH_UNITS: usize = 2_048;
/// Time after which pending finds are flushed before the first flush.
const FIRST_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Time after which pending finds are flushed later on.
const SUBSEQUENT_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

/// What has been sent: placement signature per id, live directories sent as
/// ancestors.
#[derive(Debug, Default)]
struct Sent {
    /// Placement signature and "placed in the tree" (not under `/$Orphans`) per id.
    sigs: HashMap<u64, (u64, bool)>,
    live_dirs: HashSet<u64>,
}

impl Sent {
    /// `true` when sending `id` at `path` under `parent` would not improve on what was
    /// sent (same place, or a move back under `/$Orphans`).
    fn holds(&self, id: u64, path: &str, parent: Option<u64>) -> bool {
        match self.sigs.get(&id) {
            None => false,
            Some(&(sig, in_tree)) => {
                sig == place_sig(path, parent) || (in_tree && path.starts_with(ORPHAN_DIR))
            }
        }
    }

    fn record(&mut self, id: u64, path: &str, parent: Option<u64>) {
        self.sigs
            .insert(id, (place_sig(path, parent), !path.starts_with(ORPHAN_DIR)));
    }
}

fn place_sig(path: &str, parent: Option<u64>) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    path.hash(&mut h);
    parent.hash(&mut h);
    h.finish()
}

/// The free-space sweep, fed by the engine's fused sweep or by
/// [`XfsHunt::read_free_space`], streaming recovered entries in incremental flushes.
struct XfsHunt<'h, 'a, 'e> {
    fs: &'a XfsFs,
    walk: &'a Walk,
    bitmap: Option<&'h BlockBitmap>,
    rec: &'h mut Recovery<'a>,
    sent: &'h mut Sent,
    em: &'h mut Emitter<'e>,
    opts: &'h ScanOptions,
    ranges: Vec<(u64, u64)>,
    cursor: usize,
    inodes: Vec<(u64, Vec<u8>)>,
    dirs_done: usize,
    carry: Option<(u64, Vec<u8>)>,
    units: usize,
    flushes: u32,
    last_flush: Instant,
}

impl XfsHunt<'_, '_, '_> {
    /// `true` if the block at device byte `off` lies in free space (blocks arrive in
    /// increasing order, so a cursor walks the ranges).
    fn is_free(&mut self, off: u64) -> bool {
        while let Some(&(_, e)) = self.ranges.get(self.cursor) {
            if e > off {
                break;
            }
            self.cursor += 1;
        }
        if self.ranges.get(self.cursor).is_none_or(|&(s, _)| s > off) {
            // Out-of-order chunk (a resumed sweep): search.
            let i = self.ranges.partition_point(|&(s, _)| s <= off);
            return i > 0 && self.ranges.get(i - 1).is_some_and(|&(_, e)| off < e);
        }
        true
    }

    fn inspect(&mut self, offset: u64, data: &[u8]) {
        let bs = u64::from(self.fs.sb().blocksize);
        if bs == 0 || data.is_empty() {
            return;
        }
        let before = self.rec.swept_dirs.len() + self.inodes.len();
        if let Some((b, mut buf)) = self.carry.take() {
            if b.saturating_mul(bs).saturating_add(buf.len() as u64) == offset {
                let need = (bs as usize).saturating_sub(buf.len()).min(data.len());
                buf.extend_from_slice(data.get(..need).unwrap_or_default());
                if buf.len() as u64 == bs {
                    if self.is_free(b * bs) {
                        self.rec.sweep_block(b * bs, &buf, &mut self.inodes);
                    }
                } else {
                    self.carry = Some((b, buf));
                }
            }
        }
        let end = offset.saturating_add(data.len() as u64);
        let mut b = offset.div_ceil(bs);
        while b.saturating_mul(bs) < end {
            let start = b * bs;
            let rel = usize::try_from(start - offset).unwrap_or(usize::MAX);
            match data.get(rel..rel + bs as usize) {
                Some(blk) => {
                    if self.is_free(start) {
                        self.rec.sweep_block(start, blk, &mut self.inodes);
                    }
                }
                None => {
                    self.carry = Some((b, data.get(rel..).unwrap_or_default().to_vec()));
                    break;
                }
            }
            b += 1;
        }
        self.units += (self.rec.swept_dirs.len() + self.inodes.len()).saturating_sub(before);
    }

    /// The driver's own sweep: reads the free space (up to `limit` bytes).
    fn read_free_space(&mut self, limit: Option<u64>) -> Result<(), BibFsError> {
        let total: u64 = self.ranges.iter().map(|r| r.1 - r.0).sum();
        let ranges = self.ranges.clone();
        let mut buf = vec![0u8; SWEEP_WINDOW as usize];
        let mut done = 0u64;
        for (start, end) in ranges {
            let mut pos = start;
            while pos < end {
                self.opts.check_cancelled()?;
                if limit.is_some_and(|l| done >= l) {
                    self.rec.sweep_truncated = true;
                    return Ok(());
                }
                let n = usize::try_from((end - pos).min(SWEEP_WINDOW)).unwrap_or(0);
                let Some(win) = buf.get_mut(..n) else { break };
                let got = self.fs.dev().read_at(pos, win).unwrap_or(0);
                if let Some(rest) = win.get_mut(got..) {
                    rest.fill(0);
                }
                self.on_chunk(pos, win);
                pos += n as u64;
                done += n as u64;
                self.rec.swept_bytes = done;
                if done % (64 << 20) < n as u64 {
                    self.em.progress("free-space sweep", done, total);
                }
            }
        }
        Ok(())
    }

    fn due(&self) -> bool {
        if self.units == 0 {
            return false;
        }
        let (n, t) = if self.flushes == 0 {
            (FIRST_FLUSH_UNITS, FIRST_FLUSH_INTERVAL)
        } else {
            (
                SUBSEQUENT_FLUSH_UNITS.max(self.rec.cands.len() / 4),
                SUBSEQUENT_FLUSH_INTERVAL,
            )
        };
        self.units >= n || self.last_flush.elapsed() >= t
    }

    /// Takes in what was found and sends what is new or re-placed.
    fn flush(&mut self, last: bool) {
        let never = ScanOptions {
            stop_flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ..self.opts.clone()
        };
        let inodes = std::mem::take(&mut self.inodes);
        let from = self.dirs_done;
        self.rec.ingest(from, inodes);
        self.dirs_done = self.rec.swept_dirs.len();
        let _ = self.rec.resolve_names(&never);
        let opts = if last { &never } else { self.opts };
        let _ = emit_recovered(
            self.fs,
            self.walk,
            self.rec,
            self.bitmap,
            self.sent,
            opts,
            self.em,
        );
        self.em.flush();
        self.units = 0;
        self.flushes += 1;
        self.last_flush = Instant::now();
    }
}

impl SweepObserver for XfsHunt<'_, '_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.due() {
            self.flush(false);
        }
    }
}

/// Where a recovered entry goes.
#[derive(Debug, Clone)]
struct Placement {
    name: String,
    path: String,
    parent_id: Option<u64>,
    /// Live directory it hangs off (to emit live ancestors when live entries are not
    /// emitted).
    live_parent: Option<u64>,
}

struct Placer<'a> {
    walk: &'a Walk,
    rootino: u64,
    cands: &'a BTreeMap<u64, Cand>,
    /// Chosen name for each candidate.
    best: HashMap<u64, NameRef>,
    memo: HashMap<u64, Placement>,
}

impl Placer<'_> {
    fn rank(&self, n: &NameRef) -> u8 {
        match n.parent {
            Some(p) if self.walk.live.contains(&p) && self.walk.dirs.contains_key(&p) => 0,
            Some(p)
                if self
                    .cands
                    .get(&p)
                    .is_some_and(|c| c.kind == EntryKind::Directory) =>
            {
                1
            }
            _ => 2,
        }
    }

    fn place(&mut self, ino: u64, visiting: &mut HashSet<u64>, depth: usize) -> Option<Placement> {
        if let Some(p) = self.memo.get(&ino) {
            return Some(p.clone());
        }
        if depth > MAX_DEPTH || !visiting.insert(ino) {
            return None;
        }
        let c = self.cands.get(&ino)?;
        let named = self.best.get(&ino).cloned();
        let name = match &named {
            Some(n) => n.name.clone(),
            None if c.kind == EntryKind::Directory => format!("dir-{ino}"),
            None => format!("inode-{ino}"),
        };
        let parent = named.as_ref().and_then(|n| n.parent).or(c.parent_hint);
        let orphan = |name: &str| Placement {
            name: name.to_string(),
            path: join(ORPHAN_DIR, name),
            parent_id: None,
            live_parent: None,
        };
        let placed = match parent {
            Some(p) if p == self.rootino && self.walk.root_ok => Placement {
                name: name.clone(),
                path: join("/", &name),
                parent_id: None,
                live_parent: None,
            },
            Some(p) if self.walk.dirs.contains_key(&p) => {
                let pp = self
                    .walk
                    .dirs
                    .get(&p)
                    .map(|d| d.path.clone())
                    .unwrap_or_default();
                Placement {
                    name: name.clone(),
                    path: join(&pp, &name),
                    parent_id: Some(p),
                    live_parent: Some(p),
                }
            }
            Some(p)
                if p != ino
                    && self
                        .cands
                        .get(&p)
                        .is_some_and(|c| c.kind == EntryKind::Directory) =>
            {
                match self.place(p, visiting, depth + 1) {
                    Some(pp) => Placement {
                        name: name.clone(),
                        path: join(&pp.path, &name),
                        parent_id: Some(p),
                        live_parent: None,
                    },
                    None => orphan(&name),
                }
            }
            _ => orphan(&name),
        };
        visiting.remove(&ino);
        self.memo.insert(ino, placed.clone());
        Some(placed)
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
        em.push(e, opts)?;
        emitted.insert(d);
    }
    Ok(())
}

/// Runs a full scan. A deep scan sweeps free space inside `sweep` when offered.
pub(crate) fn scan(
    fs: &XfsFs,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    emit: &mut dyn FnMut(ScanEvent),
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    if let Some(h) = &opts.history_id {
        return Err(BibFsError::NotFound(format!(
            "XFS keeps no history points (requested {h})"
        )));
    }
    let mut em = Emitter::new(emit);
    if let Some(p) = fs.primary_problem() {
        em.warn(format!("{p}; using {:?}", fs.sb_source()));
    }
    em.phase("live tree");
    let walk = walk_live(fs, opts, &mut em)?;
    em.flush();
    if !walk.root_ok {
        em.warn("the root directory is unreadable; every recovered entry is an orphan");
    }
    if walk.problems > 0 {
        em.warn(format!(
            "{} damaged directory block(s) or dangling entries in the live tree",
            walk.problems
        ));
    }
    let deep = opts.mode != ScanMode::FastOnly;
    let mut rec = Recovery::new(fs, &walk, deep);
    em.phase("deleted inodes");
    rec.scan_unlinked(opts)?;
    rec.scan_inobt(opts, &mut em)?;
    rec.resolve_names(opts)?;
    let mut sent = Sent::default();
    // What the inode btrees and directories give goes out before any sweep.
    em.phase("orphans");
    emit_recovered(fs, &walk, &rec, bitmap, &mut sent, opts, &mut em)?;
    em.flush();
    if !deep {
        return Ok(());
    }
    em.phase("free-space sweep");
    let ranges = rec.free_ranges();
    let mut hunt = XfsHunt {
        fs,
        walk: &walk,
        bitmap,
        rec: &mut rec,
        sent: &mut sent,
        em: &mut em,
        opts,
        ranges,
        cursor: 0,
        inodes: Vec::new(),
        dirs_done: 0,
        carry: None,
        units: 0,
        flushes: 0,
        last_flush: Instant::now(),
    };
    let outcome = match sweep {
        Some(s) => match s.run(&mut hunt) {
            Ok(r) if r.complete => Ok(()),
            Ok(_) => Err(BibFsError::Cancelled),
            Err(e) => Err(e),
        },
        None => {
            let limit = (opts.mode == ScanMode::DeepMetadata).then_some(DEEP_SWEEP_LIMIT);
            hunt.read_free_space(limit)
        }
    };
    // A stopped sweep still places what it found.
    hunt.flush(true);
    drop(hunt);
    if rec.sweep_truncated {
        em.warn(format!(
            "free-space sweep stopped after {} bytes; run a full scan to sweep all free space",
            rec.swept_bytes
        ));
    }
    em.flush();
    outcome
}

/// Sends the recovered entries that are new or re-placed since the last call, parents
/// first.
fn emit_recovered(
    fs: &XfsFs,
    walk: &Walk,
    rec: &Recovery<'_>,
    bitmap: Option<&BlockBitmap>,
    sent: &mut Sent,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let sb = fs.sb();
    // Choose one name per candidate inode: live parent first, then deleted parent.
    let mut placer = Placer {
        walk,
        rootino: sb.rootino,
        cands: &rec.cands,
        best: HashMap::new(),
        memo: HashMap::new(),
    };
    for n in &rec.names {
        if n.parent == Some(n.ino) || !rec.cands.contains_key(&n.ino) {
            continue;
        }
        let better = match placer.best.get(&n.ino) {
            None => true,
            Some(cur) => placer.rank(n) < placer.rank(cur),
        };
        if better {
            placer.best.insert(n.ino, n.clone());
        }
    }
    let mut out: Vec<FsEntry> = Vec::new();
    let mut live_parents: HashSet<u64> = HashSet::new();
    let inos: Vec<u64> = rec.cands.keys().copied().collect();
    for (i, ino) in inos.into_iter().enumerate() {
        if i % 1024 == 0 {
            opts.check_cancelled()?;
        }
        let Some(c) = rec.cands.get(&ino) else {
            continue;
        };
        let Some(p) = placer.place(ino, &mut HashSet::new(), 0) else {
            continue;
        };
        if let Some(lp) = p.live_parent {
            live_parents.insert(lp);
        }
        if sent.holds(ino, &p.path, p.parent_id) {
            continue;
        }
        let name_ref = placer.best.get(&ino);
        let mut extra = vec![("recovered_from", json!(c.origin))];
        if let Some(n) = name_ref {
            extra.push(("name_origin", json!(n.origin)));
        } else {
            extra.push(("name_origin", json!("none")));
        }
        if !c.allocated {
            extra.push(("deleted_at_ms", json!(ms(&c.di.ctime))));
            extra.push(("size_is_block_rounded", json!(c.kind == EntryKind::File)));
        }
        let source = if c.allocated
            || c.origin == "free_space_sweep"
            || p.path.starts_with(&format!("{ORPHAN_DIR}/"))
        {
            EntrySource::DeletedOrphan
        } else {
            EntrySource::DeletedFast
        };
        let mut e = build_entry(
            fs,
            Some(&c.di),
            Args {
                id: ino,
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
        out.push(e);
    }
    // Deleted names whose inode is gone or unreadable: name-only entries.
    let mut used: HashSet<u64> = rec.cands.keys().copied().collect();
    let mut seen_names: HashSet<(Option<u64>, String)> = HashSet::new();
    for n in &rec.names {
        if !n.deleted
            || walk.live.contains(&n.ino)
            || rec.cands.contains_key(&n.ino)
            || !rec.unreadable.contains(&n.ino)
            || !seen_names.insert((n.parent, n.name.clone()))
        {
            continue;
        }
        let (path, parent_id, live_parent) = match n.parent {
            Some(p) if p == sb.rootino && walk.root_ok => (join("/", &n.name), None, None),
            Some(p) if walk.dirs.contains_key(&p) => {
                let pp = walk
                    .dirs
                    .get(&p)
                    .map(|d| d.path.clone())
                    .unwrap_or_default();
                (join(&pp, &n.name), Some(p), Some(p))
            }
            Some(p) => match placer.place(p, &mut HashSet::new(), 0) {
                Some(pp)
                    if rec
                        .cands
                        .get(&p)
                        .is_some_and(|c| c.kind == EntryKind::Directory) =>
                {
                    (join(&pp.path, &n.name), Some(p), None)
                }
                _ => (join(ORPHAN_DIR, &n.name), None, None),
            },
            None => (join(ORPHAN_DIR, &n.name), None, None),
        };
        if let Some(lp) = live_parent {
            live_parents.insert(lp);
        }
        let mut id = TAG_NAME
            | (fnv64(&[
                &n.parent.unwrap_or(0).to_le_bytes(),
                n.name.as_bytes(),
                &n.ino.to_le_bytes(),
            ]) >> 1);
        while !used.insert(id) {
            id = TAG_NAME | ((id.wrapping_add(1)) & !TAG_NAME);
        }
        let kind = n.ftype.map(kind_of_ftype).unwrap_or(EntryKind::File);
        let source = if path.starts_with(&format!("{ORPHAN_DIR}/")) {
            EntrySource::DeletedOrphan
        } else {
            EntrySource::DeletedFast
        };
        out.push(build_entry(
            fs,
            None,
            Args {
                id,
                parent_id,
                name: n.name.clone(),
                path,
                kind,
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
        ));
    }
    out.retain(|e| !sent.holds(e.id, &e.path, e.parent_id));
    if !opts.include_live {
        for d in live_parents {
            ensure_live_dirs(fs, walk, d, &mut sent.live_dirs, em, opts)?;
        }
    }
    // Parents before children.
    out.sort_unstable_by(|a, b| {
        a.path
            .matches('/')
            .count()
            .cmp(&b.path.matches('/').count())
            .then_with(|| a.path.cmp(&b.path))
    });
    for e in out {
        sent.record(e.id, &e.path, e.parent_id);
        em.push(e, opts)?;
    }
    Ok(())
}
