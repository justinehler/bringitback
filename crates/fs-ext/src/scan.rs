//! The recovery scan: live tree walk, deleted-entry recovery (directory slack, inode
//! table sweep, deleted directories), JBD2 journal mining and the orphaned-metadata
//! sweep, plus journal-transaction and earlier-format history scans.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use bib_fs::{
    score_extents, BibFsError, BlockBitmap, BlockSweep, EntryKind, EntrySource, FsEntry,
    RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver, DEFAULT_BATCH_SIZE,
    ORPHAN_DIR,
};
use serde_json::{json, Value};

use crate::bytes::to_hex;
use crate::dir::{self, ft, DirEntry, ParsedDir};
use crate::fs::{ExtFs, View};
use crate::inode::{flags, mode, Inode, ROOT_INO};
use crate::journal::{Journal, JournalCopy};
use crate::mapping::{self, Mapping};

/// Most blocks read from one directory.
const MAX_DIR_BLOCKS: u64 = 1 << 20;
/// Deepest chain of deleted parent directories followed.
const MAX_DELETED_DEPTH: usize = 256;
/// Blocks read per chunk in sweeps.
const SWEEP_CHUNK: u64 = 256;
/// Directory blocks / extent leaves the orphan sweep keeps.
const MAX_SWEEP_HITS: usize = 1 << 20;

/// Entry-id tags (top two bits).
const TAG_JOURNAL: u64 = 1 << 62;
const TAG_NODE: u64 = 2 << 62;
const TAG_FOREIGN: u64 = 3 << 62;

/// Id of an inode of the mounted filesystem.
pub(crate) fn inode_id(ino: u32) -> u64 {
    u64::from(ino)
}

/// Id of an older journal version of inode `ino` whose number has since been reused.
pub(crate) fn journal_id(tid: u32, ino: u32) -> u64 {
    TAG_JOURNAL | (u64::from(tid & 0x3FFF_FFFF) << 32) | u64::from(ino)
}

/// Id of an orphaned extent-tree leaf found in free space.
pub(crate) fn node_id(block: u64) -> u64 {
    TAG_NODE | (block & ((1 << 48) - 1))
}

/// Id of inode `ino` of an earlier filesystem found through foreign superblock `index`.
pub(crate) fn foreign_id(index: usize, ino: u32) -> u64 {
    TAG_FOREIGN | ((index as u64 & 0xFF) << 40) | u64::from(ino)
}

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

    pub(crate) fn event(&mut self, ev: ScanEvent) {
        (self.emit)(ev);
    }

    pub(crate) fn phase(&mut self, phase: &str) {
        self.flush();
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    pub(crate) fn warn(&mut self, msg: impl Into<String>) {
        (self.emit)(ScanEvent::Warning(msg.into()));
    }

    pub(crate) fn progress(&mut self, phase: &str, done: u64, total: u64) {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: done,
            bytes_total: total,
            entries_found: self.found + self.buf.len() as u64,
        });
    }

    pub(crate) fn push(&mut self, e: FsEntry, opts: &ScanOptions) -> Result<(), BibFsError> {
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

/// Display form of a raw name: valid UTF-8 as-is, other bytes as `%XX`.
pub(crate) fn display_name(raw: &[u8]) -> String {
    let mut s = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        s.push_str(chunk.valid());
        for b in chunk.invalid() {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// `parent/name`, with the root written `/`.
pub(crate) fn join(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent.trim_end_matches('/'))
    }
}

/// How a name was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameOrigin {
    /// A `..` entry only tells the parent; the name is unknown.
    DotDot,
    /// Recovered from directory slack.
    Slack,
    /// Read from a directory block found in free space.
    Sweep,
    /// Read from a deleted directory's blocks.
    DeletedDir,
    /// Recovered from slack in a journal copy of a directory block.
    JournalSlack,
    /// A live entry in a journal copy of a directory block (the name before deletion).
    JournalLive,
}

/// A (possibly deleted) name for an inode.
#[derive(Debug, Clone)]
pub(crate) struct NameRef {
    pub ino: u32,
    /// Parent directory inode (0 = unknown).
    pub parent: u32,
    pub name: String,
    pub file_type: u8,
    pub origin: NameOrigin,
}

/// A directory reachable in the tree being walked.
#[derive(Debug, Clone)]
pub(crate) struct DirInfo {
    pub path: String,
    pub parent: Option<u32>,
    pub name: String,
}

/// What a tree walk learned.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    /// Every reachable inode → its generation.
    pub live: HashMap<u32, u32>,
    pub dirs: HashMap<u32, DirInfo>,
    /// Directory block → owning directory inode.
    pub dir_blocks: HashMap<u64, u32>,
    /// Deleted names found in slack (and dangling live names).
    pub slack: Vec<NameRef>,
    pub problems: usize,
    pub root_ok: bool,
}

/// One reachable entry, handed to the walk callback.
pub(crate) struct WalkItem<'x> {
    pub ino: u32,
    pub inode: &'x Inode,
    pub parent: Option<u32>,
    pub name: &'x str,
    pub path: &'x str,
}

/// Reads the blocks of directory `inode`. With `strict` (deleted directories, whose
/// blocks may have been reused) the first block must start with `.` naming `ino`, and
/// every other block must be a well-formed directory block.
pub(crate) fn read_dir(
    view: View<'_>,
    inode: &Inode,
    strict: bool,
) -> (Vec<(Option<u64>, ParsedDir)>, Option<String>) {
    let o = view.fs.dir_options();
    let mut out = Vec::new();
    if inode.is_inline() {
        let mut region = crate::bytes::slice(&inode.i_block, 4, 56).to_vec();
        if let Some(extra) = inode.inline_xattr() {
            region.extend_from_slice(&extra);
        }
        let mut p = dir::parse_block(&region, &o, true);
        // The parent is the first word of i_block.
        let parent = crate::bytes::le32(&inode.i_block, 0);
        if parent != 0 && parent <= o.max_inode {
            p.live.push(DirEntry {
                inode: parent,
                name: b"..".to_vec(),
                file_type: ft::DIR,
                offset: 0,
            });
        }
        out.push((None, p));
        return (out, None);
    }
    let m = view.map_inode(inode);
    let mut damage = m.damage.clone();
    let mut read = 0u64;
    for r in &m.runs {
        if r.uninit {
            continue;
        }
        for k in 0..r.len {
            if read >= MAX_DIR_BLOCKS {
                damage.get_or_insert_with(|| "directory too large".into());
                return (out, damage);
            }
            read += 1;
            let phys = r.physical + k;
            let logical = r.logical + k;
            let block = match view.read_block(phys) {
                Ok(b) => b,
                Err(e) => {
                    damage.get_or_insert_with(|| format!("directory block {phys}: {e}"));
                    continue;
                }
            };
            if dir::is_htree_node(&block, &o) {
                continue;
            }
            if strict {
                let ok = if logical == 0 {
                    dir::dot_entries(&block, &o).is_some_and(|(me, _)| me == inode.ino)
                } else {
                    dir::parse_block(&block, &o, false).well_formed
                };
                if !ok {
                    if logical == 0 {
                        return (out, Some("first block is no longer a directory".into()));
                    }
                    continue;
                }
            }
            let slack = !dir::is_htree_root(&block, &o);
            let parsed = dir::parse_block(&block, &o, slack);
            if !parsed.well_formed {
                damage.get_or_insert_with(|| format!("directory block {phys} is damaged"));
            }
            out.push((Some(phys), parsed));
        }
    }
    (out, damage)
}

/// Walks the directory tree from the root, breadth first.
pub(crate) fn walk_tree(
    view: View<'_>,
    opts: &ScanOptions,
    on: &mut dyn FnMut(&WalkItem<'_>) -> Result<(), BibFsError>,
) -> Result<Walk, BibFsError> {
    let mut w = Walk::default();
    let root = match view.read_inode(ROOT_INO) {
        Ok(i) if i.is_dir() => i,
        _ => return Ok(w),
    };
    w.root_ok = true;
    w.live.insert(ROOT_INO, root.generation);
    w.dirs.insert(
        ROOT_INO,
        DirInfo {
            path: "/".into(),
            parent: None,
            name: String::new(),
        },
    );
    on(&WalkItem {
        ino: ROOT_INO,
        inode: &root,
        parent: None,
        name: "",
        path: "/",
    })?;
    let mut queue: VecDeque<(u32, Inode)> = VecDeque::from([(ROOT_INO, root)]);
    let mut processed = 0u64;
    while let Some((dino, dinode)) = queue.pop_front() {
        processed += 1;
        if processed.is_multiple_of(64) {
            opts.check_cancelled()?;
        }
        let dpath = w
            .dirs
            .get(&dino)
            .map(|d| d.path.clone())
            .unwrap_or_else(|| "/".into());
        let (blocks, damage) = read_dir(view, &dinode, false);
        if damage.is_some() {
            w.problems += 1;
        }
        let mut seen: HashSet<String> = HashSet::new();
        for (phys, parsed) in blocks {
            if let Some(p) = phys {
                w.dir_blocks.insert(p, dino);
            }
            for e in &parsed.deleted {
                w.slack.push(NameRef {
                    ino: e.inode,
                    parent: dino,
                    name: display_name(&e.name),
                    file_type: e.file_type,
                    origin: NameOrigin::Slack,
                });
            }
            for e in &parsed.live {
                if e.is_dot() || w.live.contains_key(&e.inode) {
                    continue;
                }
                let child = match view.read_inode(e.inode) {
                    Ok(i) => i,
                    Err(_) => {
                        w.problems += 1;
                        continue;
                    }
                };
                if !child.is_used() {
                    // A dangling name: treat it like a deleted one.
                    w.problems += 1;
                    w.slack.push(NameRef {
                        ino: e.inode,
                        parent: dino,
                        name: display_name(&e.name),
                        file_type: e.file_type,
                        origin: NameOrigin::Slack,
                    });
                    continue;
                }
                let mut name = display_name(&e.name);
                if !seen.insert(name.clone()) {
                    name = format!("{name} (#{})", e.inode);
                    seen.insert(name.clone());
                }
                let path = join(&dpath, &name);
                w.live.insert(e.inode, child.generation);
                on(&WalkItem {
                    ino: e.inode,
                    inode: &child,
                    parent: Some(dino),
                    name: &name,
                    path: &path,
                })?;
                if child.is_dir() {
                    w.dirs.insert(
                        e.inode,
                        DirInfo {
                            path,
                            parent: Some(dino),
                            name,
                        },
                    );
                    queue.push_back((e.inode, child));
                }
            }
        }
    }
    Ok(w)
}

/// Fields of an entry not derived from its inode.
pub(crate) struct EntryArgs {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub name: String,
    pub path: String,
    pub source: EntrySource,
    pub tid: Option<u32>,
    /// Entry kind when the inode is unusable (from the directory entry).
    pub fallback_kind: EntryKind,
    pub extra: Vec<(&'static str, Value)>,
}

/// Builds an entry from an inode. Returns the entry and, for non-directories, the
/// block mapping used for its extents.
pub(crate) fn build_entry(view: View<'_>, inode: &Inode, a: EntryArgs) -> (FsEntry, Mapping) {
    let bs = view.fs.block_size();
    let kind = if inode.is_used() {
        inode.kind()
    } else {
        a.fallback_kind
    };
    let mut meta = serde_json::Map::new();
    meta.insert("inode".into(), json!(inode.ino));
    meta.insert("generation".into(), json!(inode.generation));
    meta.insert("mode".into(), json!(inode.mode));
    meta.insert("uid".into(), json!(inode.uid));
    meta.insert("gid".into(), json!(inode.gid));
    meta.insert("flags".into(), json!(inode.flags));
    meta.insert("links".into(), json!(inode.links));
    meta.insert("dtime".into(), json!(inode.dtime));
    meta.insert("ctime_ms".into(), json!(inode.ctime.ms()));
    meta.insert(
        "mtime_native".into(),
        json!([inode.mtime.secs, inode.mtime.nanos]),
    );
    if let Some(tid) = a.tid {
        meta.insert("journal_tid".into(), json!(tid));
    }
    let mut mapping = Mapping::default();
    let mut extents = Vec::new();
    let size = if kind == EntryKind::Directory {
        meta.insert("htree".into(), json!(inode.has_flag(flags::INDEX)));
        meta.insert(
            "storage".into(),
            json!(if inode.is_inline() {
                "inline"
            } else {
                "blocks"
            }),
        );
        0
    } else if inode.is_inline() {
        meta.insert("storage".into(), json!("inline"));
        meta.insert(
            "inline_data_hex".into(),
            json!(to_hex(&inode.inline_data())),
        );
        inode.size
    } else if inode.is_fast_symlink() {
        meta.insert("storage".into(), json!("fast_symlink"));
        meta.insert(
            "inline_data_hex".into(),
            json!(to_hex(&inode.fast_symlink_target())),
        );
        inode.size
    } else {
        mapping = view.map_inode(inode);
        extents = mapping.extent_runs(bs, inode.size);
        meta.insert(
            "storage".into(),
            json!(if inode.uses_extents() {
                "extents"
            } else {
                "blockmap"
            }),
        );
        if let Some(d) = &mapping.damage {
            meta.insert("mapping_damage".into(), json!(d));
        }
        if mapping.truncated {
            meta.insert("mapping_truncated".into(), json!(true));
        }
        inode.size
    };
    if inode.has_flag(flags::ENCRYPT) {
        meta.insert("encrypted".into(), json!(true));
    }
    for (k, v) in a.extra {
        meta.insert(k.into(), v);
    }
    let deleted = a.source != EntrySource::Live;
    (
        FsEntry {
            id: a.id,
            parent_id: a.parent_id,
            name: a.name,
            path: a.path,
            kind,
            size,
            created: inode.crtime.and_then(|t| t.ms()),
            modified: inode.mtime.ms(),
            accessed: inode.atime.ms(),
            deleted,
            source: a.source,
            health: if deleted || mapping.truncated {
                RecoveryHealth::Unknown
            } else {
                RecoveryHealth::Intact
            },
            extents,
            fs_meta: Value::Object(meta),
        },
        mapping,
    )
}

/// Scores a deleted entry's extents.
/// A truncated block map never scores intact: its missing runs were not checked.
fn score(bitmap: Option<&BlockBitmap>, e: &FsEntry) -> RecoveryHealth {
    let h = match bitmap {
        Some(b) if !e.extents.is_empty() => score_extents(b, &e.extents),
        _ => RecoveryHealth::Unknown,
    };
    let truncated = e.fs_meta.get("mapping_truncated").and_then(Value::as_bool) == Some(true);
    if truncated && h == RecoveryHealth::Intact {
        RecoveryHealth::Unknown
    } else {
        h
    }
}

/// A recovered deleted inode.
#[derive(Debug, Clone)]
struct Cand {
    id: u64,
    ino: u32,
    inode: Inode,
    source: EntrySource,
    tid: Option<u32>,
    /// The inode no longer describes any content (only the name survives).
    content_lost: bool,
    kind: EntryKind,
}

/// A placed candidate: `(name, path, parent id, live parent directory)`.
type Placement = (String, String, Option<u64>, Option<u32>);

/// Where a candidate hangs.
enum ParentLink {
    Live(u32),
    Cand(u64),
    None,
}

/// Deleted-entry recovery over the current filesystem state.
struct Recovery<'a> {
    fs: &'a ExtFs,
    view: View<'a>,
    walk: &'a Walk,
    names: HashMap<u32, Vec<NameRef>>,
    table: HashMap<u32, Inode>,
    /// Pre-deletion inode copies from the journal: ino → (tid, inode), oldest first.
    hist: HashMap<u32, Vec<(u32, Inode)>>,
    cands: BTreeMap<u64, Cand>,
    resolved: HashSet<u32>,
    pending: VecDeque<u32>,
    cand_dir_blocks: HashMap<u64, u32>,
    known_meta: HashSet<u64>,
    /// Journal directory-block copies whose owner is not known yet.
    unowned: Vec<(u64, ParsedDir)>,
}

impl<'a> Recovery<'a> {
    fn new(fs: &'a ExtFs, walk: &'a Walk) -> Self {
        Self {
            fs,
            view: fs.view(),
            walk,
            names: HashMap::new(),
            table: HashMap::new(),
            hist: HashMap::new(),
            cands: BTreeMap::new(),
            resolved: HashSet::new(),
            pending: VecDeque::new(),
            cand_dir_blocks: HashMap::new(),
            known_meta: HashSet::new(),
            unowned: Vec::new(),
        }
    }

    fn add_name(&mut self, n: NameRef) {
        if n.ino == 0 || n.ino > self.fs.superblock().inodes_count {
            return;
        }
        let list = self.names.entry(n.ino).or_default();
        if let Some(x) = list
            .iter_mut()
            .find(|x| x.parent == n.parent && x.name == n.name)
        {
            // Keep the strongest evidence for the same name.
            if n.origin > x.origin {
                x.origin = n.origin;
            }
            return;
        }
        if list.len() < 16 {
            self.pending.push_back(n.ino);
            list.push(n);
        }
    }

    fn add_dir_names(&mut self, owner: u32, parsed: &ParsedDir, live_origin: NameOrigin) {
        for (list, origin) in [
            (&parsed.live, live_origin),
            (
                &parsed.deleted,
                if live_origin == NameOrigin::JournalLive {
                    NameOrigin::JournalSlack
                } else {
                    NameOrigin::Slack
                },
            ),
        ] {
            for e in list {
                if e.name == b".." {
                    if owner != 0 && origin == live_origin {
                        self.add_name(NameRef {
                            ino: owner,
                            parent: e.inode,
                            name: String::new(),
                            file_type: ft::DIR,
                            origin: NameOrigin::DotDot,
                        });
                    }
                    continue;
                }
                if e.is_dot() {
                    continue;
                }
                // Live names of live inodes are already known.
                if self.walk.live.contains_key(&e.inode) && !self.hist.contains_key(&e.inode) {
                    continue;
                }
                self.add_name(NameRef {
                    ino: e.inode,
                    parent: owner,
                    name: display_name(&e.name),
                    file_type: e.file_type,
                    origin,
                });
            }
        }
    }

    /// Sweeps the inode tables for released inodes not reachable from the root.
    fn sweep_inode_tables(
        &mut self,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let sb = self.fs.superblock();
        let isz = u64::from(sb.inode_size());
        let bs = self.fs.block_size();
        let ipg = sb.inodes_per_group;
        let csum = sb.has_group_csum();
        let first = sb.first_inode();
        let special = sb.special_inodes();
        let total: u64 = self
            .fs
            .groups()
            .iter()
            .filter(|g| g.valid)
            .map(|g| u64::from(g.used_inodes(ipg, csum)) * isz)
            .sum();
        let mut done = 0u64;
        let mut unreadable = 0usize;
        for (g, gd) in self.fs.groups().iter().enumerate() {
            opts.check_cancelled()?;
            if !gd.valid {
                continue;
            }
            let used = u64::from(gd.used_inodes(ipg, csum));
            let blocks = (used * isz).div_ceil(bs);
            let per_block = bs / isz;
            let mut b = 0u64;
            while b < blocks {
                let n = (blocks - b).min(SWEEP_CHUNK);
                let data = match self.fs.read_blocks(gd.inode_table + b, n) {
                    Ok(d) => d,
                    Err(_) => {
                        unreadable += 1;
                        b += n;
                        continue;
                    }
                };
                for k in 0..(n * per_block) {
                    let index = b * per_block + k;
                    if index >= used {
                        break;
                    }
                    let ino = (g as u64 * u64::from(ipg) + index + 1) as u32;
                    if ino < first || self.walk.live.contains_key(&ino) {
                        continue;
                    }
                    let raw = crate::bytes::slice(&data, (k * isz) as usize, isz as usize);
                    // Cheap pre-check on i_mode / i_dtime / i_links_count.
                    let m = crate::bytes::le16(raw, 0);
                    if m & mode::FMT == 0 {
                        continue;
                    }
                    let inode = Inode::parse(ino, raw);
                    if inode.is_used() && inode.is_deleted() {
                        self.table.insert(ino, inode);
                    } else if inode.is_used()
                        && !inode.has_flag(flags::EA_INODE)
                        && !special.contains(&ino)
                    {
                        // Allocated but unreachable (its directory is damaged or gone):
                        // a lost file.
                        self.table.insert(ino, inode);
                    }
                }
                b += n;
                done += n * bs;
            }
            if g % 64 == 0 {
                em.progress("inode tables", done.min(total), total);
            }
        }
        if unreadable > 0 {
            em.warn(format!("{unreadable} inode table chunks are unreadable"));
        }
        em.progress("inode tables", total, total);
        Ok(())
    }

    /// Group whose inode table holds `blk`: `(group, first inode index in the block)`.
    fn itable_slot(&self, tables: &[(u64, usize)], blk: u64) -> Option<(usize, u64)> {
        let i = tables.partition_point(|&(start, _)| start <= blk);
        let &(start, g) = tables.get(i.checked_sub(1)?)?;
        let rel = blk - start;
        if rel >= self.fs.itable_blocks() {
            return None;
        }
        let per_block = self.fs.block_size() / u64::from(self.fs.superblock().inode_size());
        Some((g, rel * per_block))
    }

    /// Mines journal copies: pre-deletion inodes and directory blocks.
    fn mine_journal(&mut self, journal: &Journal, em: &mut Emitter<'_>) {
        let sb = self.fs.superblock();
        let ipg = u64::from(sb.inodes_per_group);
        let isz = sb.inode_size() as usize;
        let per_block = self.fs.block_size() as usize / isz.max(1);
        let mut tables: Vec<(u64, usize)> = self
            .fs
            .groups()
            .iter()
            .enumerate()
            .filter(|(_, g)| g.valid)
            .map(|(i, g)| (g.inode_table, i))
            .collect();
        tables.sort_unstable();
        let o = self.fs.dir_options();
        let mut unreadable = 0usize;
        let mut dir_copies: Vec<(JournalCopy, Vec<u8>)> = Vec::new();
        for c in &journal.copies {
            let data = match self.fs.read_copy(c) {
                Ok(d) => d,
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            if let Some((g, first_index)) = self.itable_slot(&tables, c.fs_block) {
                for k in 0..per_block {
                    let index = first_index + k as u64;
                    if index >= ipg {
                        break;
                    }
                    let Ok(ino) = u32::try_from(g as u64 * ipg + index + 1) else {
                        continue;
                    };
                    if ino < sb.first_inode() || ino > sb.inodes_count {
                        continue;
                    }
                    let inode = Inode::parse(ino, crate::bytes::slice(&data, k * isz, isz));
                    if inode.is_used()
                        && !inode.is_deleted()
                        && (inode.has_data_pointers() || inode.is_dir())
                    {
                        let list = self.hist.entry(ino).or_default();
                        if list.len() < 64 {
                            list.push((c.tid, inode));
                        }
                    }
                }
                continue;
            }
            if self.walk.dir_blocks.contains_key(&c.fs_block)
                || dir::dot_entries(&data, &o).is_some()
                || dir::parse_block(&data, &o, false).well_formed
            {
                dir_copies.push((*c, data));
            }
        }
        for (c, data) in dir_copies {
            let slack = !dir::is_htree_root(&data, &o);
            let parsed = dir::parse_block(&data, &o, slack);
            let owner = self
                .walk
                .dir_blocks
                .get(&c.fs_block)
                .copied()
                .or_else(|| dir::dot_entries(&data, &o).map(|(me, _)| me));
            match owner {
                Some(owner) => self.add_dir_names(owner, &parsed, NameOrigin::JournalLive),
                None if parsed.well_formed && !parsed.live.is_empty() => {
                    self.unowned.push((c.fs_block, parsed));
                }
                None => {}
            }
        }
        if unreadable > 0 {
            em.warn(format!("{unreadable} journal block copies are unreadable"));
        }
    }

    /// The content-bearing version of a deleted inode, if any.
    fn has_content(&self, inode: &Inode) -> bool {
        if inode.is_inline() || inode.is_fast_symlink() {
            return inode.size > 0;
        }
        if !inode.has_data_pointers() {
            return false;
        }
        inode.is_dir() || inode.size > 0
    }

    /// Decides what to recover for inode `ino` and, for directories, reads their names.
    fn resolve(&mut self, ino: u32) {
        if !self.resolved.insert(ino) {
            return;
        }
        if let Some(&gen) = self.walk.live.get(&ino) {
            // The number is in use today; an older journal version of a different file
            // may still be recoverable.
            let newest = self.hist.get(&ino).and_then(|v| {
                v.iter()
                    .rev()
                    .find(|(_, h)| h.generation != gen || !same_birth(h, ino, self))
                    .cloned()
            });
            if let Some((tid, h)) = newest {
                if self.has_content(&h) {
                    let kind = h.kind();
                    self.insert_cand(Cand {
                        id: journal_id(tid, ino),
                        ino,
                        inode: h,
                        source: EntrySource::DeletedJournal,
                        tid: Some(tid),
                        content_lost: false,
                        kind,
                    });
                }
            }
            return;
        }
        let table = self
            .table
            .get(&ino)
            .cloned()
            .or_else(|| self.view.read_inode(ino).ok());
        let hist = self
            .hist
            .get(&ino)
            .and_then(|v| v.iter().rev().find(|(_, h)| self.has_content(h)).cloned());
        let named = self.names.get(&ino).is_some_and(|v| !v.is_empty());
        let cand = match (table, hist) {
            (Some(t), _) if t.is_used() && self.has_content(&t) => Cand {
                id: inode_id(ino),
                ino,
                kind: t.kind(),
                source: if t.is_deleted() {
                    EntrySource::DeletedFast
                } else {
                    // Still allocated, but no directory reaches it.
                    EntrySource::DeletedOrphan
                },
                inode: t,
                tid: None,
                content_lost: false,
            },
            (_, Some((tid, h))) => Cand {
                id: inode_id(ino),
                ino,
                kind: h.kind(),
                inode: h,
                source: EntrySource::DeletedJournal,
                tid: Some(tid),
                content_lost: false,
            },
            (Some(t), None) if t.is_used() && named => Cand {
                id: inode_id(ino),
                ino,
                kind: t.kind(),
                inode: t,
                source: EntrySource::DeletedFast,
                tid: None,
                content_lost: true,
            },
            _ => return,
        };
        self.insert_cand(cand);
    }

    fn insert_cand(&mut self, c: Cand) {
        let id = c.id;
        let is_dir = c.kind == EntryKind::Directory && !c.content_lost;
        let inode = c.inode.clone();
        let ino = c.ino;
        self.cands.insert(id, c);
        if is_dir {
            let (blocks, _) = read_dir(self.view, &inode, true);
            for (phys, parsed) in blocks {
                if let Some(p) = phys {
                    if self.walk.dir_blocks.contains_key(&p) {
                        continue;
                    }
                    self.cand_dir_blocks.insert(p, ino);
                }
                self.add_dir_names(ino, &parsed, NameOrigin::DeletedDir);
            }
        }
    }

    fn drain(&mut self, opts: &ScanOptions) -> Result<(), BibFsError> {
        let mut n = 0u64;
        while let Some(ino) = self.pending.pop_front() {
            n += 1;
            if n.is_multiple_of(1024) {
                opts.check_cancelled()?;
            }
            self.resolve(ino);
        }
        Ok(())
    }

    /// Journal directory copies whose owner became known while resolving.
    fn place_unowned(&mut self) {
        let unowned = std::mem::take(&mut self.unowned);
        for (blk, parsed) in unowned {
            let owner = self.cand_dir_blocks.get(&blk).copied().unwrap_or(0);
            self.add_dir_names(owner, &parsed, NameOrigin::JournalLive);
        }
    }

    /// Inspects block `b` (free-space sweep): an orphaned directory block (with `.` /
    /// `..`) or, with an allocation bitmap, an orphaned extent-tree leaf.
    fn sweep_block(
        &self,
        b: u64,
        block: &[u8],
        bitmap: Option<&BlockBitmap>,
        hits: &mut SweepHits,
    ) {
        let fs = self.fs;
        let total = fs.superblock().blocks_count;
        let fdb = u64::from(fs.superblock().first_data_block);
        if b < fdb
            || b >= total
            || bitmap.is_some_and(|bm| bm.is_allocated(b - fdb))
            || self.walk.dir_blocks.contains_key(&b)
            || self.cand_dir_blocks.contains_key(&b)
            || self.known_meta.contains(&b)
        {
            return;
        }
        let o = fs.dir_options();
        if let Some((me, _)) = dir::dot_entries(block, &o) {
            if !self.walk.dirs.contains_key(&me) && hits.dirs_total < MAX_SWEEP_HITS {
                let slack = !dir::is_htree_root(block, &o);
                hits.dirs.push((b, me, dir::parse_block(block, &o, slack)));
                hits.dirs_total += 1;
            }
            return;
        }
        if bitmap.is_none() || hits.leaves_total >= MAX_SWEEP_HITS {
            return;
        }
        let bs = fs.block_size();
        let leaf_max = ((bs - 12) / 12) as u16;
        if let Some(h) = mapping::parse_header(block) {
            if h.depth == 0 && h.entries > 0 && h.max == leaf_max {
                let mut m = Mapping::default();
                let mut prev_end = 0u64;
                for i in 0..usize::from(h.entries) {
                    let (l, p, len, uninit) = mapping::leaf_entry(block, i);
                    if len == 0 || p == 0 || p.saturating_add(len) > total || l < prev_end {
                        return;
                    }
                    prev_end = l + len;
                    m.runs.push(mapping::BlockRun {
                        logical: l,
                        physical: p,
                        len,
                        uninit,
                    });
                }
                hits.leaves.push((b, m));
                hits.leaves_total += 1;
            }
        }
    }

    /// Takes in orphaned directory blocks found by the sweep: their names, their
    /// owner (kept as a container when its inode is gone) and what they lead to.
    fn ingest_dirs(&mut self, dirs: Vec<(u64, u32, ParsedDir)>) {
        for (b, me, parsed) in dirs {
            self.cand_dir_blocks.entry(b).or_insert(me);
            self.add_dir_names(me, &parsed, NameOrigin::Sweep);
            if !self.walk.live.contains_key(&me) {
                self.resolve(me);
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    self.cands.entry(inode_id(me))
                {
                    // The directory's inode is gone: keep it as a container.
                    let inode = Inode {
                        ino: me,
                        mode: mode::DIR | 0o755,
                        ..Inode::default()
                    };
                    slot.insert(Cand {
                        id: inode_id(me),
                        ino: me,
                        inode,
                        source: EntrySource::DeletedOrphan,
                        tid: None,
                        content_lost: true,
                        kind: EntryKind::Directory,
                    });
                }
            }
        }
    }

    /// Picks the best name for a candidate.
    fn best_name(&self, c: &Cand) -> Option<&NameRef> {
        let list = self.names.get(&c.ino)?;
        list.iter()
            .filter(|n| n.origin != NameOrigin::DotDot)
            .max_by_key(|n| {
                let parent_known = self.walk.dirs.contains_key(&n.parent)
                    || self.cands.contains_key(&inode_id(n.parent));
                let type_matches = match n.file_type {
                    ft::UNKNOWN => true,
                    ft::REG => c.kind == EntryKind::File,
                    ft::DIR => c.kind == EntryKind::Directory,
                    ft::SYMLINK => c.kind == EntryKind::Symlink,
                    _ => c.kind == EntryKind::Other,
                };
                (type_matches, parent_known, n.origin)
            })
    }

    fn dotdot(&self, ino: u32) -> Option<u32> {
        self.names
            .get(&ino)?
            .iter()
            .find(|n| n.origin == NameOrigin::DotDot)
            .map(|n| n.parent)
    }

    fn parent_link(&self, c: &Cand) -> (String, ParentLink) {
        let fallback = match c.tid {
            Some(tid) if c.id != inode_id(c.ino) => format!("#{}@tx{tid}", c.ino),
            _ => format!("#{}", c.ino),
        };
        let (name, parent) = match self.best_name(c) {
            Some(n) => (n.name.clone(), n.parent),
            None => (fallback, self.dotdot(c.ino).unwrap_or(0)),
        };
        let link = if parent == 0 || parent == c.ino {
            ParentLink::None
        } else if self.walk.dirs.contains_key(&parent) {
            ParentLink::Live(parent)
        } else if self
            .cands
            .get(&inode_id(parent))
            .is_some_and(|p| p.kind == EntryKind::Directory)
        {
            ParentLink::Cand(inode_id(parent))
        } else {
            ParentLink::None
        };
        (name, link)
    }

    /// Computes `(path, parent_id, parent live dir)` for every candidate.
    fn place_all(&self) -> HashMap<u64, Placement> {
        let mut memo: HashMap<u64, Placement> = HashMap::new();
        for &id in self.cands.keys() {
            let mut visiting = HashSet::new();
            self.place(id, &mut memo, &mut visiting, 0);
        }
        memo
    }

    fn place(
        &self,
        id: u64,
        memo: &mut HashMap<u64, Placement>,
        visiting: &mut HashSet<u64>,
        depth: usize,
    ) -> Option<String> {
        if let Some((_, path, _, _)) = memo.get(&id) {
            return Some(path.clone());
        }
        if depth > MAX_DELETED_DEPTH || !visiting.insert(id) {
            return None;
        }
        let c = self.cands.get(&id)?;
        let (name, link) = self.parent_link(c);
        let orphan = |name: &str| join(ORPHAN_DIR, name);
        let placed = match link {
            ParentLink::Live(p) => {
                let pp = self
                    .walk
                    .dirs
                    .get(&p)
                    .map(|d| d.path.as_str())
                    .unwrap_or("/");
                (join(pp, &name), Some(inode_id(p)), Some(p))
            }
            ParentLink::Cand(pid) => match self.place(pid, memo, visiting, depth + 1) {
                Some(pp) => (join(&pp, &name), Some(pid), None),
                None => (orphan(&name), None, None),
            },
            ParentLink::None => (orphan(&name), None, None),
        };
        visiting.remove(&id);
        memo.insert(id, (name, placed.0.clone(), placed.1, placed.2));
        Some(placed.0)
    }
}

/// Whether journal version `h` is the same file as the live inode `ino`: same
/// creation time when both have one.
fn same_birth(h: &Inode, ino: u32, r: &Recovery<'_>) -> bool {
    match r.view.read_inode(ino) {
        Ok(live) => match (live.crtime, h.crtime) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        },
        Err(_) => true,
    }
}

/// Emits a live directory and its live ancestors (used when live entries are not
/// emitted but deleted entries need their parents).
fn ensure_live_dirs(
    fs: &ExtFs,
    walk: &Walk,
    dir: u32,
    emitted: &mut HashSet<u32>,
    em: &mut Emitter<'_>,
    opts: &ScanOptions,
) -> Result<(), BibFsError> {
    let mut chain = Vec::new();
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if emitted.contains(&d) || chain.len() > 65536 {
            break;
        }
        chain.push(d);
        cur = walk.dirs.get(&d).and_then(|i| i.parent);
    }
    let view = fs.view();
    for &d in chain.iter().rev() {
        let Some(info) = walk.dirs.get(&d) else {
            continue;
        };
        let inode = view.read_inode(d).unwrap_or_default();
        let (e, _) = build_entry(
            view,
            &inode,
            EntryArgs {
                id: inode_id(d),
                parent_id: info.parent.map(inode_id),
                name: info.name.clone(),
                path: info.path.clone(),
                source: EntrySource::Live,
                tid: None,
                fallback_kind: EntryKind::Directory,
                extra: Vec::new(),
            },
        );
        emitted.insert(d);
        em.push(e, opts)?;
    }
    Ok(())
}

/// Scans the current state.
pub(crate) fn scan_current(
    fs: &ExtFs,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    journal: Option<&Journal>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let view = fs.view();
    let deep = opts.mode != ScanMode::FastOnly;

    em.phase("live tree");
    let include_live = opts.include_live;
    let walk = {
        let mut on = |item: &WalkItem<'_>| -> Result<(), BibFsError> {
            if !include_live {
                return Ok(());
            }
            let (e, _) = build_entry(
                view,
                item.inode,
                EntryArgs {
                    id: inode_id(item.ino),
                    parent_id: item.parent.map(inode_id),
                    name: item.name.to_string(),
                    path: item.path.to_string(),
                    source: EntrySource::Live,
                    tid: None,
                    fallback_kind: EntryKind::File,
                    extra: Vec::new(),
                },
            );
            em.push(e, opts)
        };
        walk_tree(view, opts, &mut on)?
    };
    if !walk.root_ok {
        em.warn("the root directory is unreadable; every recovered entry is an orphan");
    }
    if walk.problems > 0 {
        em.warn(format!(
            "{} damaged directory blocks, extents or entries were skipped in the live tree",
            walk.problems
        ));
    }
    em.progress("live tree", walk.live.len() as u64, 0);

    let bitmap = match fs.allocation_bitmap() {
        Ok(b) => Some(b),
        Err(e) => {
            em.warn(format!("allocation bitmap unavailable: {e}"));
            None
        }
    };

    em.phase("deleted entries");
    let mut r = Recovery::new(fs, &walk);
    for n in &walk.slack {
        r.add_name(n.clone());
    }
    r.sweep_inode_tables(opts, em)?;
    let swept: Vec<u32> = r.table.keys().copied().collect();
    r.pending.extend(swept);
    if let Some(j) = journal {
        em.phase("journal copies");
        r.mine_journal(j, em);
        let hist: Vec<u32> = r.hist.keys().copied().collect();
        r.pending.extend(hist);
    }
    r.drain(opts)?;
    r.place_unowned();
    r.drain(opts)?;

    let ctx = EmitCtx {
        fs,
        walk: &walk,
        bitmap: bitmap.as_ref(),
        include_live,
    };
    let mut out = CandOut::default();
    if !deep {
        em.phase("recovered entries");
        emit_cands(&ctx, &r, &mut out, true, em, opts)?;
        em.flush();
        em.progress("recovered entries", 1, 1);
        return Ok(());
    }
    // What the metadata gives goes out before the sweep (placed entries, and orphans
    // the engine can still upgrade).
    em.phase("recovered entries");
    emit_cands(&ctx, &r, &mut out, false, em, opts)?;
    em.flush();

    em.phase("orphan sweep");
    let metas: Vec<u64> = r
        .cands
        .values()
        .flat_map(|c| r.view.map_inode(&c.inode).meta_blocks)
        .collect();
    r.known_meta.extend(metas);
    let mut hunt = ExtHunt {
        ctx: &ctx,
        r: &mut r,
        out: &mut out,
        em,
        opts,
        hits: SweepHits::default(),
        carry: None,
        last_flush: Instant::now(),
        flushes: 0,
        units: 0,
    };
    let outcome = match sweep {
        Some(s) => match s.run(&mut hunt) {
            Ok(rep) if rep.complete => Ok(()),
            Ok(_) => Err(BibFsError::Cancelled),
            Err(e) => Err(e),
        },
        None => hunt.read_free_space(),
    };
    // A stopped sweep still places what it found.
    hunt.flush(true);
    let flushes = hunt.flushes;
    let (dirs, leaves) = (hunt.hits.dirs_total, hunt.hits.leaves_total);
    drop(hunt);
    if dirs + leaves > 0 {
        em.warn(format!(
            "orphan sweep: {dirs} directory blocks and {leaves} extent leaves found in free space ({flushes} incremental flushes)"
        ));
    }
    em.flush();
    em.progress("recovered entries", 1, 1);
    outcome
}

/// What the sweep found and has not taken in yet.
#[derive(Default)]
struct SweepHits {
    dirs: Vec<(u64, u32, ParsedDir)>,
    leaves: Vec<(u64, Mapping)>,
    dirs_total: usize,
    leaves_total: usize,
}

/// Read-only inputs of candidate emission.
struct EmitCtx<'a> {
    fs: &'a ExtFs,
    walk: &'a Walk,
    bitmap: Option<&'a BlockBitmap>,
    include_live: bool,
}

/// What has been sent: placement signature per candidate id, live directories sent as
/// ancestors.
#[derive(Default)]
struct CandOut {
    /// Placement signature and "placed in the tree" (not under `/$Orphans`) per id.
    sent: HashMap<u64, (u64, bool)>,
    live_emitted: HashSet<u32>,
}

fn place_sig(path: &str, parent: Option<u64>) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    path.hash(&mut h);
    parent.hash(&mut h);
    h.finish()
}

/// Sends the candidates that are new or re-placed since the last call, parents
/// first. Before the end (`last == false`) a candidate whose parent is unknown is held
/// back unless it is an orphan (the engine upgrades orphans in place, not other
/// tiers), and so are its children.
fn emit_cands(
    ctx: &EmitCtx<'_>,
    r: &Recovery<'_>,
    out: &mut CandOut,
    last: bool,
    em: &mut Emitter<'_>,
    opts: &ScanOptions,
) -> Result<(), BibFsError> {
    let placed = r.place_all();
    let mut order: Vec<(usize, u64)> = placed
        .iter()
        .map(|(&id, p)| (p.1.matches('/').count(), id))
        .collect();
    order.sort_unstable();
    let mut ready: HashSet<u64> = HashSet::new();
    for (_, id) in order {
        let (Some(c), Some((name, path, parent_id, live_parent))) =
            (r.cands.get(&id), placed.get(&id))
        else {
            continue;
        };
        if !last {
            let ok = match (parent_id, live_parent) {
                (_, Some(_)) => true,
                (None, None) => c.source == EntrySource::DeletedOrphan,
                (Some(p), None) => ready.contains(p) || out.sent.contains_key(p),
            };
            if !ok {
                continue;
            }
        }
        ready.insert(id);
        let sig = place_sig(path, *parent_id);
        let in_tree = !path.starts_with(ORPHAN_DIR);
        // Only improvements are re-sent: never a move back under /$Orphans.
        if out
            .sent
            .get(&id)
            .is_some_and(|&(old, old_in_tree)| old == sig || (old_in_tree && !in_tree))
        {
            continue;
        }
        if !ctx.include_live {
            if let Some(d) = live_parent {
                ensure_live_dirs(ctx.fs, ctx.walk, *d, &mut out.live_emitted, em, opts)?;
            }
        }
        let mut extra = vec![("content_lost", json!(c.content_lost))];
        if let Some(n) = r.best_name(c) {
            extra.push(("name_source", json!(format!("{:?}", n.origin))));
        }
        let (mut e, _) = build_entry(
            r.view,
            &c.inode,
            EntryArgs {
                id,
                parent_id: *parent_id,
                name: name.clone(),
                path: path.clone(),
                source: c.source,
                tid: c.tid,
                fallback_kind: c.kind,
                extra,
            },
        );
        e.kind = c.kind;
        if c.content_lost && e.kind != EntryKind::Directory {
            e.extents.clear();
            e.size = 0;
        }
        e.health = if c.content_lost {
            RecoveryHealth::Unknown
        } else {
            score(ctx.bitmap, &e)
        };
        out.sent.insert(id, (sig, in_tree));
        em.push(e, opts)?;
    }
    Ok(())
}

/// An orphaned extent-tree leaf as an entry of its own.
fn leaf_entry(fs: &ExtFs, bitmap: Option<&BlockBitmap>, b: u64, m: &Mapping) -> FsEntry {
    let bs = fs.block_size();
    let size = m
        .runs
        .last()
        .map(|r| (r.logical + r.len).saturating_mul(bs))
        .unwrap_or(0);
    let name = format!("extent-node-{b}");
    let extents = m.extent_runs(bs, size);
    let mut e = FsEntry {
        id: node_id(b),
        parent_id: None,
        path: join(ORPHAN_DIR, &name),
        name,
        kind: EntryKind::File,
        size,
        deleted: true,
        source: EntrySource::DeletedOrphan,
        extents,
        fs_meta: json!({"extent_leaf_block": b, "storage": "extents"}),
        ..FsEntry::default()
    };
    e.health = score(bitmap, &e);
    e
}

/// First mid-sweep flush after this many directory blocks / extent leaves.
const FIRST_FLUSH_UNITS: usize = 8;
/// Later flushes after this many.
const SUBSEQUENT_FLUSH_UNITS: usize = 2_048;
/// Time after which pending finds are flushed before the first flush.
const FIRST_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Time after which pending finds are flushed later on.
const SUBSEQUENT_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

/// The orphan sweep of free blocks, fed by the engine's fused sweep or by
/// [`ExtHunt::read_free_space`], streaming what it recovers in incremental flushes.
struct ExtHunt<'h, 'a, 'e> {
    ctx: &'h EmitCtx<'a>,
    r: &'h mut Recovery<'a>,
    out: &'h mut CandOut,
    em: &'h mut Emitter<'e>,
    opts: &'h ScanOptions,
    hits: SweepHits,
    /// A block straddling the previous chunk's end: `(block, bytes so far)`.
    carry: Option<(u64, Vec<u8>)>,
    last_flush: Instant,
    flushes: u32,
    units: usize,
}

impl ExtHunt<'_, '_, '_> {
    fn inspect(&mut self, offset: u64, data: &[u8]) {
        let bs = self.ctx.fs.block_size();
        if bs == 0 || data.is_empty() {
            return;
        }
        let before = self.hits.dirs.len() + self.hits.leaves.len();
        let bitmap = self.ctx.bitmap;
        if let Some((b, mut buf)) = self.carry.take() {
            if b.saturating_mul(bs).saturating_add(buf.len() as u64) == offset {
                let need = (bs as usize).saturating_sub(buf.len()).min(data.len());
                buf.extend_from_slice(data.get(..need).unwrap_or_default());
                if buf.len() as u64 == bs {
                    self.r.sweep_block(b, &buf, bitmap, &mut self.hits);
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
                Some(block) => self.r.sweep_block(b, block, bitmap, &mut self.hits),
                None => {
                    self.carry = Some((b, data.get(rel..).unwrap_or_default().to_vec()));
                    break;
                }
            }
            b += 1;
        }
        self.units += self.hits.dirs.len() + self.hits.leaves.len() - before;
    }

    /// The driver's own sweep: reads the free blocks in chunks.
    fn read_free_space(&mut self) -> Result<(), BibFsError> {
        let fs = self.ctx.fs;
        let bs = fs.block_size();
        let total = fs.superblock().blocks_count;
        let fdb = u64::from(fs.superblock().first_data_block);
        let mut blk = fdb;
        let mut chunks = 0u64;
        while blk < total {
            let n = (total - blk).min(SWEEP_CHUNK);
            chunks += 1;
            if chunks.is_multiple_of(64) {
                self.opts.check_cancelled()?;
                self.em.progress("orphan sweep", blk * bs, total * bs);
            }
            if let Some(bm) = self.ctx.bitmap {
                if bm.count_allocated(blk - fdb, n) == n {
                    blk += n;
                    continue;
                }
            }
            if let Ok(data) = fs.read_blocks(blk, n) {
                self.on_chunk(blk * bs, &data);
            }
            blk += n;
        }
        self.em.progress("orphan sweep", total * bs, total * bs);
        Ok(())
    }

    fn due(&self) -> bool {
        if self.units == 0 {
            return false;
        }
        let (n, t) = if self.flushes == 0 {
            (FIRST_FLUSH_UNITS, FIRST_FLUSH_INTERVAL)
        } else {
            (SUBSEQUENT_FLUSH_UNITS, SUBSEQUENT_FLUSH_INTERVAL)
        };
        self.units >= n || self.last_flush.elapsed() >= t
    }

    /// Takes in what was found and sends what is new or re-placed.
    fn flush(&mut self, last: bool) {
        let dirs = std::mem::take(&mut self.hits.dirs);
        self.r.ingest_dirs(dirs);
        let never = ScanOptions {
            stop_flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ..self.opts.clone()
        };
        // Resolution and the last flush finish even when the scan was stopped.
        let _ = self.r.drain(&never);
        let opts = if last { &never } else { self.opts };
        let _ = emit_cands(self.ctx, self.r, self.out, last, self.em, opts);
        for (b, m) in std::mem::take(&mut self.hits.leaves) {
            let e = leaf_entry(self.ctx.fs, self.ctx.bitmap, b, &m);
            let _ = self.em.push(e, opts);
        }
        self.em.flush();
        self.units = 0;
        self.flushes += 1;
        self.last_flush = Instant::now();
    }
}

impl SweepObserver for ExtHunt<'_, '_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.due() {
            self.flush(false);
        }
    }
}

/// Scans the state as of journal transaction `tid`: the live tree read through the
/// newest journal copy (≤ `tid`) of every block.
pub(crate) fn scan_journal_state(
    fs: &ExtFs,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    journal: &Journal,
    tid: u32,
) -> Result<(), BibFsError> {
    em.phase("live tree");
    let current = walk_tree(fs.view(), opts, &mut |_| Ok(()))?;
    let overlay = journal.overlay_at(tid);
    let hview = View::with_overlay(fs, &overlay);
    let bitmap = fs.allocation_bitmap().ok();
    em.phase(&format!("journal transaction {tid}"));
    let id_of = |ino: u32, gen: u32| -> (u64, bool) {
        match current.live.get(&ino) {
            Some(&g) if g == gen => (inode_id(ino), true),
            Some(_) => (journal_id(tid, ino), false),
            None => (inode_id(ino), false),
        }
    };
    let mut gens: HashMap<u32, u32> = HashMap::new();
    let mut all: Vec<FsEntry> = Vec::new();
    let mut on = |item: &WalkItem<'_>| -> Result<(), BibFsError> {
        gens.insert(item.ino, item.inode.generation);
        let (id, live) = id_of(item.ino, item.inode.generation);
        let parent_id = item
            .parent
            .map(|p| id_of(p, gens.get(&p).copied().unwrap_or(0)).0);
        let (mut e, _) = build_entry(
            hview,
            item.inode,
            EntryArgs {
                id,
                parent_id,
                name: item.name.to_string(),
                path: item.path.to_string(),
                source: if live {
                    EntrySource::Live
                } else {
                    EntrySource::DeletedJournal
                },
                tid: Some(tid),
                fallback_kind: EntryKind::File,
                extra: Vec::new(),
            },
        );
        if !live {
            e.health = score(bitmap.as_ref(), &e);
        }
        all.push(e);
        if all.len().is_multiple_of(4096) {
            opts.check_cancelled()?;
        }
        Ok(())
    };
    walk_tree(hview, opts, &mut on)?;
    emit_filtered(all, opts, em)
}

/// Scans an earlier filesystem found through a foreign backup superblock. Everything is
/// reported deleted under `/$Orphans/<label>`.
pub(crate) fn scan_foreign(
    current: &ExtFs,
    earlier: &ExtFs,
    index: usize,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    em.phase("earlier filesystem");
    let bitmap = current.allocation_bitmap().ok();
    let top = format!(
        "earlier-{}-{}",
        earlier.kind().as_str(),
        earlier
            .superblock()
            .uuid_string()
            .get(..8)
            .unwrap_or_default()
    );
    let top_path = join(ORPHAN_DIR, &top);
    let view = earlier.view();
    let mut all: Vec<FsEntry> = Vec::new();
    let mut on = |item: &WalkItem<'_>| -> Result<(), BibFsError> {
        let (name, path) = if item.ino == ROOT_INO {
            (top.clone(), top_path.clone())
        } else {
            (item.name.to_string(), format!("{top_path}{}", item.path))
        };
        let (mut e, _) = build_entry(
            view,
            item.inode,
            EntryArgs {
                id: foreign_id(index, item.ino),
                parent_id: item.parent.map(|p| foreign_id(index, p)),
                name,
                path,
                source: EntrySource::DeletedOrphan,
                tid: None,
                fallback_kind: EntryKind::File,
                extra: vec![(
                    "earlier_superblock_offset",
                    json!(earlier.superblock_source().offset()),
                )],
            },
        );
        e.health = score(bitmap.as_ref(), &e);
        all.push(e);
        if all.len().is_multiple_of(4096) {
            opts.check_cancelled()?;
        }
        Ok(())
    };
    let w = walk_tree(view, opts, &mut on)?;
    if !w.root_ok {
        em.warn("the earlier filesystem's root directory is unreadable");
    }
    emit_filtered(all, opts, em)
}

/// Emits `all` (parents before children); without `include_live` only deleted entries
/// and their ancestors.
fn emit_filtered(
    all: Vec<FsEntry>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let keep: HashSet<u64> = if opts.include_live {
        all.iter().map(|e| e.id).collect()
    } else {
        let parents: HashMap<u64, Option<u64>> = all.iter().map(|e| (e.id, e.parent_id)).collect();
        let mut keep = HashSet::new();
        for e in all.iter().filter(|e| e.deleted) {
            let mut cur = Some(e.id);
            let mut guard = 0;
            while let Some(id) = cur {
                if !keep.insert(id) || guard > 65536 {
                    break;
                }
                guard += 1;
                cur = parents.get(&id).copied().flatten();
            }
        }
        keep
    };
    for e in all {
        if keep.contains(&e.id) {
            em.push(e, opts)?;
        }
    }
    em.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_names() {
        assert_eq!(inode_id(12), 12);
        assert_ne!(journal_id(5, 12), inode_id(12));
        assert_ne!(journal_id(5, 12), journal_id(6, 12));
        assert_ne!(node_id(12), foreign_id(0, 12));
        assert_eq!(display_name(b"caf\xc3\xa9"), "café");
        assert_eq!(display_name(b"a\xffb"), "a%FFb");
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a", "b"), "/a/b");
    }
}
