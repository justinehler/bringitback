//! The recovery scan.
//!
//! * Live tree: breadth-first from fileset inode 2 through `dtroot` / `dtpage` trees.
//! * Deleted names ([`ScanMode::FastOnly`] and up): heads on directory free lists. JFS
//!   overwrites the low 16 bits of a freed entry's inode number, so these are names
//!   only (health `Unknown`).
//! * [`ScanMode::DeepMetadata`]: every inode of every inode extent the IAGs list:
//!   freed inodes that still describe a file (`di_nlink == 0` with an intact xtree)
//!   and allocated inodes no directory reaches. Then a sweep of the free blocks (or the
//!   engine's combined carving sweep) for inode extents and directory pages the IAGs no
//!   longer list: inodes are recognised by their inode-extent self reference, leaf
//!   `dtpage`s by their self address. Orphaned directories name their children and
//!   find their parent through `idotdot`; everything found is streamed while the sweep
//!   runs (see [`bib_fs::tree::OrphanStream`]).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashSet, VecDeque};

use bib_fs::tree::{emit_nodes, fnv64, Emitter, Node, OrphanStream, MAX_DEPTH};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind, EntrySource, RecoveryHealth,
    ScanMode, ScanOptions, SweepObserver,
};
use bib_io::bytes::{display_bytes, le32, slice};
use serde_json::{json, Map};

use crate::dir::{orphan_leaf, DirListing};
use crate::fs::{read_vec, JfsFs, MAX_SYMLINK};
use crate::inode::{Dinode, ROOT_I};
use crate::sb::{DISIZE, INOSPEREXT, INOSPERIAG};

/// Id tag of deleted names.
pub const TAG_DIRENT: u64 = 1 << 63;
/// Id tag of inodes found outside the live tree.
pub const TAG_INODE: u64 = 1 << 62;
/// Id tag of the synthetic folder of an orphaned directory page.
pub const TAG_PAGE: u64 = (1 << 63) | (1 << 62);
const PAYLOAD: u64 = (1 << 62) - 1;
/// Most entries collected by the live phase.
pub const MAX_ENTRIES: usize = 1 << 22;
/// First fileset inode that can be a user file.
pub const FIRST_USER_INO: u32 = 4;
/// Sweep bytes between incremental flushes.
pub const FLUSH_BYTES: u64 = 4 << 20;
/// Chunk size of the driver's own free-space sweep.
const CHUNK: u64 = 1 << 20;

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

/// Builds the entry of inode `ino`.
#[allow(clippy::too_many_arguments)]
fn inode_node(
    fs: &JfsFs,
    d: &Dinode,
    id: u64,
    parent: Option<u64>,
    name: &str,
    deleted: bool,
    source: EntrySource,
    allocated: Option<bool>,
) -> Node {
    let kind = kind_of(d);
    let mut meta = Map::new();
    meta.insert("inode".into(), json!(d.number));
    meta.insert("mode".into(), json!(d.mode & 0xFFFF));
    meta.insert("jfs_mode_flags".into(), json!(d.mode >> 16));
    meta.insert("nlink".into(), json!(d.nlink));
    meta.insert("uid".into(), json!(d.uid));
    meta.insert("gid".into(), json!(d.gid));
    meta.insert("generation".into(), json!(d.gen));
    meta.insert("nblocks".into(), json!(d.nblocks));
    meta.insert("ctime_ms".into(), json!(d.ctime.ms()));
    if let Some(a) = allocated {
        meta.insert("inode_allocated".into(), json!(a));
    }
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink if d.is_fast_symlink() => {
            inline = Some(d.fast_symlink_target());
            meta.insert("fast_symlink".into(), json!(true));
        }
        EntryKind::Symlink => inline = Some(fs.read_content(d, MAX_SYMLINK)),
        _ => {
            let (ext, map) = fs.extents(d);
            if map.damaged > 0 {
                meta.insert("xtree_damaged".into(), json!(map.damaged));
            }
            if map.truncated {
                meta.insert("xtree_truncated".into(), json!(true));
            }
            extents = ext;
        }
    }
    if let Some(t) = inline.as_ref().filter(|_| kind == EntryKind::Symlink) {
        meta.insert("symlink_target".into(), json!(display_bytes(t)));
    }
    Node {
        id,
        parent,
        orphan: false,
        name: name.to_string(),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            d.size
        },
        created: d.otime.ms(),
        modified: d.mtime.ms(),
        accessed: d.atime.ms(),
        deleted,
        source,
        health: None,
        extents,
        inline,
        generation: u64::from(d.gen),
        meta,
        ..Node::default()
    }
}

/// Live-tree facts later phases need.
struct Live {
    inodes: HashSet<u32>,
    dirs: HashSet<u32>,
}

impl Live {
    /// The id of directory inode `ino` as a parent (`None`: the root).
    fn parent_id(&self, ino: u32) -> Option<u64> {
        if ino == ROOT_I {
            None
        } else if self.dirs.contains(&ino) {
            Some(u64::from(ino))
        } else {
            Some(TAG_INODE | u64::from(ino))
        }
    }
}

fn warn_listing(em: &mut Emitter<'_>, ino: u32, l: &DirListing) {
    if l.damaged > 0 {
        em.warn(format!(
            "directory inode {ino}: {} damaged directory page(s)",
            l.damaged
        ));
    }
    if l.truncated {
        em.warn(format!("directory inode {ino}: listing stopped at a limit"));
    }
}

/// Runs the scan; `sweep` is the engine's combined block sweep, if offered.
pub fn scan(
    fs: &JfsFs,
    bitmap: Option<&BlockBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    let score = bitmap.map(|b| b as &dyn AllocationBitmap);
    for p in fs.problems() {
        em.warn(p.clone());
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut lost_names: Vec<(u32, Option<u64>, String)> = Vec::new();

    // ---- Live tree.
    em.phase("live tree");
    let mut live = Live {
        inodes: HashSet::from([ROOT_I]),
        dirs: HashSet::from([ROOT_I]),
    };
    match fs.read_inode(ROOT_I).filter(Dinode::is_dir) {
        None => em.warn("root directory (inode 2) is not a readable directory"),
        Some(root) => {
            let mut queue = VecDeque::from([(root, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let parent_id = (dir.number != ROOT_I).then_some(u64::from(dir.number));
                let listing = fs.list_dir(&dir);
                warn_listing(em, dir.number, &listing);
                for de in &listing.live {
                    if nodes.len() >= MAX_ENTRIES {
                        break;
                    }
                    if de.ino < FIRST_USER_INO || !live.inodes.insert(de.ino) {
                        continue;
                    }
                    let Some(d) = fs.read_inode(de.ino) else {
                        em.warn(format!(
                            "inode {} ({:?}) is unreadable; looking for it in the deep scan",
                            de.ino, de.name
                        ));
                        live.inodes.remove(&de.ino);
                        lost_names.push((de.ino, parent_id, de.name.clone()));
                        continue;
                    };
                    if d.is_dir() && depth < MAX_DEPTH {
                        live.dirs.insert(de.ino);
                        queue.push_back((d.clone(), depth + 1));
                    }
                    let mut n = inode_node(
                        fs,
                        &d,
                        u64::from(de.ino),
                        parent_id,
                        &de.name,
                        false,
                        EntrySource::Live,
                        None,
                    );
                    if de.truncated {
                        n.meta.insert("name_truncated".into(), json!(true));
                    }
                    nodes.push(n);
                }
                for de in &listing.deleted {
                    if nodes.len() >= MAX_ENTRIES {
                        break;
                    }
                    let id = TAG_DIRENT
                        | (fnv64(&[
                            &dir.number.to_le_bytes(),
                            &de.page.unwrap_or(0).to_le_bytes(),
                            &de.slot.to_le_bytes(),
                            de.name.as_bytes(),
                        ]) & PAYLOAD);
                    let mut meta = Map::new();
                    meta.insert("inode_lost".into(), json!(true));
                    meta.insert("inode_high_bits".into(), json!(de.ino));
                    meta.insert("directory_inode".into(), json!(dir.number));
                    meta.insert("slot".into(), json!(de.slot));
                    if let Some(p) = de.page {
                        meta.insert("dtpage_block".into(), json!(p));
                    }
                    if de.truncated {
                        meta.insert("name_truncated".into(), json!(true));
                    }
                    nodes.push(Node {
                        id,
                        parent: parent_id,
                        name: de.name.clone(),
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
    }
    em.phase("emit live tree");
    let (dirs, emitted) = emit_nodes(nodes, score, opts, em)?;
    if opts.mode == ScanMode::FastOnly {
        return Ok(());
    }

    // ---- Inode tables.
    let mut stream = OrphanStream::new(dirs, emitted, |id| format!("#{}", id & PAYLOAD));
    for (ino, parent, name) in lost_names {
        stream.hint(TAG_INODE | u64::from(ino), parent, name, 3);
    }
    em.phase("inode tables");
    let niags = fs.niags();
    for iag_no in 0..niags {
        opts.check_cancelled()?;
        em.progress("inode tables", u64::from(iag_no), u64::from(niags));
        let Some(iag) = fs.iag(iag_no) else {
            em.warn(format!("inode allocation group {iag_no} unreadable"));
            continue;
        };
        for (e, pxd) in iag.inoext.iter().enumerate() {
            if pxd.is_empty() {
                continue;
            }
            let Some(off) = fs.sb().block_offset(pxd.addr) else {
                continue;
            };
            let Some(b) = read_vec(
                fs.dev(),
                off,
                (INOSPEREXT * DISIZE) as usize,
                (INOSPEREXT * DISIZE) as usize,
            ) else {
                em.warn(format!(
                    "inode extent at block {} (IAG {iag_no}) unreadable",
                    pxd.addr
                ));
                continue;
            };
            for i in 0..INOSPEREXT as u32 {
                let rel = e as u32 * INOSPEREXT as u32 + i;
                let Some(ino) = (iag_no)
                    .checked_mul(INOSPERIAG as u32)
                    .and_then(|x| x.checked_add(rel))
                else {
                    continue;
                };
                if ino < FIRST_USER_INO || live.inodes.contains(&ino) {
                    continue;
                }
                let raw = slice(&b, i as usize * DISIZE as usize, DISIZE as usize);
                if le32(raw, 8) != ino {
                    continue;
                }
                let d = Dinode::parse(raw);
                if d.fileset != crate::inode::FILESYSTEM_I || !d.has_valid_type() {
                    continue;
                }
                let allocated = iag.allocated(rel);
                if !allocated && d.nlink > 0 && d.size == 0 && !d.is_dir() {
                    continue;
                }
                offer_inode(
                    fs,
                    &live,
                    &mut stream,
                    &d,
                    if allocated {
                        "allocated, unreachable"
                    } else {
                        "freed inode"
                    },
                    Some(allocated),
                );
            }
            if stream.pending() >= 512 {
                stream.flush(score, opts, em)?;
            }
        }
    }
    stream.flush(score, opts, em)?;

    // ---- Free-space sweep.
    em.phase("orphan sweep");
    let mut obs = JfsSweep {
        fs,
        live: &live,
        bitmap,
        score,
        stream: &mut stream,
        opts,
        em,
        since_flush: 0,
        bytes: 0,
        total: 0,
        stopped: false,
        seen_pages: HashSet::new(),
    };
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => own_sweep(fs, bitmap, &mut obs)?,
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

/// Offers inode `d` (found outside the live tree) to the stream, with names for its
/// children when it is a directory.
fn offer_inode(
    fs: &JfsFs,
    live: &Live,
    stream: &mut OrphanStream,
    d: &Dinode,
    found_by: &str,
    allocated: Option<bool>,
) {
    let id = TAG_INODE | u64::from(d.number);
    if stream.contains(id) {
        return;
    }
    let mut parent = None;
    let mut orphan = true;
    if d.is_dir() {
        let l = fs.list_dir(d);
        if l.idotdot >= ROOT_I && l.idotdot != d.number {
            parent = live.parent_id(l.idotdot);
            orphan = false;
        }
        for de in &l.live {
            if de.ino >= FIRST_USER_INO && !live.inodes.contains(&de.ino) && de.ino != d.number {
                stream.hint(TAG_INODE | u64::from(de.ino), Some(id), de.name.clone(), 2);
            }
        }
    }
    let mut n = inode_node(
        fs,
        d,
        id,
        parent,
        &format!("#{}", d.number),
        true,
        EntrySource::DeletedOrphan,
        allocated,
    );
    n.orphan = orphan;
    n.meta.insert("found_by".into(), json!(found_by));
    stream.offer(n);
}

/// Sweep observer: inode extents and leaf directory pages in free blocks.
struct JfsSweep<'a, 'e> {
    fs: &'a JfsFs,
    live: &'a Live,
    bitmap: Option<&'a BlockBitmap>,
    score: Option<&'a dyn AllocationBitmap>,
    stream: &'a mut OrphanStream,
    opts: &'a ScanOptions,
    em: &'a mut Emitter<'e>,
    since_flush: u64,
    bytes: u64,
    total: u64,
    stopped: bool,
    seen_pages: HashSet<u64>,
}

impl JfsSweep<'_, '_> {
    fn block(&mut self, blk: u64, pos: u64, b: &[u8]) {
        let fs = self.fs;
        let bsize = fs.sb().bsize;
        // A leaf directory page whose self address is this block.
        if let Some(l) = orphan_leaf(b, blk, fs.sb().dir_index()) {
            if self.seen_pages.insert(blk) && self.seen_pages.len() < 1 << 20 {
                let folder = TAG_PAGE | (blk & PAYLOAD);
                self.stream.name_folder(folder, format!("#dtpage_{blk}"));
                for de in &l.live {
                    if de.ino >= FIRST_USER_INO && !self.live.inodes.contains(&de.ino) {
                        self.stream.hint(
                            TAG_INODE | u64::from(de.ino),
                            Some(folder),
                            de.name.clone(),
                            1,
                        );
                    }
                }
            }
            return;
        }
        // Inodes recognised by their inode-extent self reference.
        for k in 0..b.len() / DISIZE as usize {
            let raw = slice(b, k * DISIZE as usize, DISIZE as usize);
            let ino = le32(raw, 8);
            if ino < FIRST_USER_INO || self.live.inodes.contains(&ino) {
                continue;
            }
            let p = pos + (k as u64) * DISIZE;
            let d = Dinode::parse(raw);
            if !d.self_consistent(ino, p, bsize) {
                continue;
            }
            offer_inode(fs, self.live, self.stream, &d, "free-space sweep", None);
        }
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

impl SweepObserver for JfsSweep<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped || self.opts.is_cancelled() {
            self.stopped = true;
            return;
        }
        let bs = u64::from(self.fs.sb().bsize);
        let end = offset.saturating_add(data.len() as u64);
        let total_blocks = self.fs.sb().total_blocks();
        let mut blk = offset.div_ceil(bs);
        while let Some(pos) = blk.checked_mul(bs) {
            if pos >= end || blk >= total_blocks {
                break;
            }
            let free = self.bitmap.is_none_or(|bm| !bm.is_allocated(blk));
            if free {
                let rel = (pos - offset) as usize;
                match data.get(rel..rel + bs as usize) {
                    Some(b) => self.block(blk, pos, b),
                    None => {
                        if let Some(b) = read_vec(self.fs.dev(), pos, bs as usize, bs as usize) {
                            self.block(blk, pos, &b);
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

/// The driver's own sweep over the free blocks. Returns whether it completed.
fn own_sweep(
    fs: &JfsFs,
    bitmap: Option<&BlockBitmap>,
    obs: &mut JfsSweep<'_, '_>,
) -> Result<bool, BibFsError> {
    let bs = u64::from(fs.sb().bsize);
    let total = fs.sb().total_blocks().min(fs.dev().len() / bs);
    // Runs of free blocks.
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut start: Option<u64> = None;
    for b in 0..=total {
        let free = b < total && bitmap.is_none_or(|bm| !bm.is_allocated(b));
        match (free, start) {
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
            let len = (k * bs) as usize;
            let mut buf = vec![0u8; len];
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
