//! Recovery scans of UDF and ISO 9660 volumes.
//!
//! UDF:
//! * Live tree: breadth-first from the File Set Descriptor's root ICB.
//! * Deleted names ([`ScanMode::FastOnly`] and up): FIDs with the *deleted*
//!   characteristic. Their ICB usually still points at the old (Extended) File Entry,
//!   which is used when it validates (tag, checksum, recorded location) and is not
//!   live; deleted directories are listed recursively.
//! * [`ScanMode::DeepMetadata`]: a sweep of every partition for File Entries no
//!   directory references, recognised by their tag and recorded location. Orphaned
//!   directories name their children and find their parent through the parent FID.
//!   What the sweep finds streams out while it runs (through an [`OrphanStream`]).
//!   Given the engine's combined block sweep ([`bib_fs::MountedFs::scan_with_sweep`])
//!   the device is read once for this and for carving; the plain scan feeds the same
//!   observer from its own reads of the partitions.
//!
//! ISO 9660 is write-once: the scan lists the tree (Rock Ridge, Joliet or primary).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::stream::FlushPolicy;
use bib_fs::tree::{
    emit_nodes, fnv64, push_run, Emitter, Node, OrphanStream, TreeStream, MAX_DEPTH,
};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, ExtentRun,
    RecoveryHealth, ScanMode, ScanOptions, SweepObserver,
};
use bib_io::bytes::display_bytes;
use serde_json::{json, Map};

use crate::desc::{read_vec, tag, LbAddr, Tag};
use crate::iso::{self, flags, IsoVolume};
use crate::udf::{decode_symlink, file_type, parse_fids, Fid, FileEntry, UdfVolume};

/// Id tag of deleted FIDs.
pub const TAG_FID: u64 = 1 << 63;
/// Id tag of File Entries found by the partition sweep.
pub const TAG_SWEEP: u64 = 1 << 62;
const PAYLOAD: u64 = (1 << 62) - 1;
/// Largest directory read.
pub const MAX_DIR_BYTES: u64 = 64 << 20;
/// Largest symlink read.
pub const MAX_SYMLINK: u64 = 64 << 10;
/// Most entries collected.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Most deleted FIDs queued by one scan (`<= MAX_ENTRIES`): directories full of
/// deleted FIDs, however hostile, cannot grow the pending queue without bound.
pub const MAX_DELETED: usize = 1 << 20;
/// Most bytes swept in [`ScanMode::DeepMetadata`] (unlimited in
/// [`ScanMode::FullWithCarve`]).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;
/// Most bytes read from an orphaned directory to name its children.
const MAX_ORPHAN_DIR_BYTES: u64 = 1 << 20;
/// Blocks per read of the driver's own sweep.
const SWEEP_WINDOW: u64 = 256;
/// Name-hint priorities: a swept directory's parent FID pointing at another swept
/// entry (applied when the sweep ends, if that entry was found), a swept directory
/// naming a swept entry, and a parent FID pointing at a directory of the metadata
/// phases (final, so an entry placed in the tree is never moved out of it).
const PRIO_LINK: u8 = 1;
const PRIO_NAMED: u8 = 2;
const PRIO_PARENT: u8 = 3;

fn fe_kind(fe: &FileEntry) -> EntryKind {
    match fe.file_type {
        file_type::DIRECTORY | file_type::STREAM_DIR => EntryKind::Directory,
        file_type::FILE | 0 => EntryKind::File,
        file_type::SYMLINK => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

#[allow(clippy::too_many_arguments)]
fn fe_node(
    vol: &UdfVolume<'_>,
    fe: &FileEntry,
    id: u64,
    parent: Option<u64>,
    name: &str,
    deleted: bool,
    source: EntrySource,
) -> Node {
    let kind = fe_kind(fe);
    let mut meta = Map::new();
    meta.insert("icb_block".into(), json!(fe.addr.lbn));
    meta.insert("partition_ref".into(), json!(fe.addr.part));
    meta.insert("extended_file_entry".into(), json!(fe.extended));
    meta.insert("file_type".into(), json!(fe.file_type));
    meta.insert("unique_id".into(), json!(fe.unique_id));
    meta.insert("permissions".into(), json!(fe.permissions));
    meta.insert("uid".into(), json!(fe.uid));
    meta.insert("gid".into(), json!(fe.gid));
    meta.insert("link_count".into(), json!(fe.link_count));
    meta.insert("ad_type".into(), json!(fe.ad_flavour()));
    meta.insert("attr_time_ms".into(), json!(fe.attr_time));
    if !fe.crc_ok {
        meta.insert("descriptor_crc_ok".into(), json!(false));
    }
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink => {
            let raw = vol.read_content(fe, MAX_SYMLINK);
            let target = decode_symlink(&raw);
            meta.insert("symlink_target".into(), json!(display_bytes(&target)));
            inline = Some(target);
        }
        _ if fe.is_embedded() => {
            let n = usize::try_from(fe.info_len)
                .unwrap_or(0)
                .min(fe.ad_bytes.len());
            inline = Some(fe.ad_bytes.get(..n).unwrap_or_default().to_vec());
            meta.insert("storage".into(), json!("embedded"));
        }
        _ => {
            let (ext, damaged) = vol.extents(fe);
            if damaged > 0 {
                meta.insert("ad_damaged".into(), json!(damaged));
            }
            extents = ext;
        }
    }
    let size = match kind {
        EntryKind::Directory => 0,
        EntryKind::Symlink => inline.as_ref().map_or(0, |v| v.len() as u64),
        _ => fe.info_len,
    };
    Node {
        id,
        parent,
        name: name.to_string(),
        kind,
        size,
        created: fe.ctime,
        modified: fe.mtime,
        accessed: fe.atime,
        deleted,
        source,
        extents,
        inline,
        meta,
        ..Node::default()
    }
}

struct PendingFid {
    fid: Fid,
    dir: LbAddr,
    parent_id: Option<u64>,
    depth: usize,
}

/// Reads the content of directory `fe` (at most `max` bytes) for FID parsing. Blocks
/// an earlier directory read of this scan already covered (`parsed`) are left out, so
/// repeated or shared allocation descriptors are parsed at most once per scan; a
/// directory without such repeats reads exactly as [`UdfVolume::read_content`].
fn read_dir_content(
    vol: &UdfVolume<'_>,
    fe: &FileEntry,
    max: u64,
    parsed: &mut HashSet<u64>,
) -> Vec<u8> {
    if fe.is_embedded() {
        return vol.read_content(fe, max);
    }
    let bs = vol.block_size().max(1);
    let len = fe.info_len.min(max);
    let (ext, _) = vol.extents(fe);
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
            let take = (bs - at % bs).min(n - off);
            if parsed.insert(at / bs) {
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
        // Close the gaps the repeats leave, so the stream holds each block once.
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
    let n = bib_fs::read_from_extents(vol.dev(), &fresh, size, 0, &mut buf).unwrap_or(0);
    buf.truncate(n);
    buf
}

/// Queues deleted FID `p` unless the scan's [`MAX_DELETED`] budget is spent (warning
/// once when it runs out).
fn queue_deleted(
    pending: &mut VecDeque<PendingFid>,
    queued: &mut usize,
    p: PendingFid,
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

fn fid_kind(f: &Fid) -> EntryKind {
    if f.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

/// File Entries placed by the metadata phases, for the sweep.
#[derive(Default)]
struct Known {
    /// Every File Entry the live tree reaches.
    live: HashSet<LbAddr>,
    /// Live directories and their ids (`None`: the root).
    live_dirs: HashMap<LbAddr, Option<u64>>,
    /// File Entries recovered through deleted FIDs: id and whether a directory.
    claimed: HashMap<LbAddr, (u64, bool)>,
    /// Physical disc sectors already claimed by a live or deleted-FID File Entry.
    claimed_sectors: HashSet<u64>,
}

impl Known {
    fn record_live(&mut self, vol: &UdfVolume<'_>, a: LbAddr) -> bool {
        if !self.live.insert(a) {
            return false;
        }
        if let Some(sec) = vol.sector_of(a) {
            self.claimed_sectors.insert(sec);
        }
        true
    }

    fn record_claimed(&mut self, vol: &UdfVolume<'_>, a: LbAddr, id: u64, is_dir: bool) {
        self.claimed.insert(a, (id, is_dir));
        if let Some(sec) = vol.sector_of(a) {
            self.claimed_sectors.insert(sec);
        }
    }

    fn taken(&self, a: &LbAddr) -> bool {
        self.live.contains(a) || self.claimed.contains_key(a)
    }

    /// The id of `a` as a parent (`Some(None)`: the root) when it is a directory the
    /// metadata phases placed.
    fn placed_dir(&self, a: &LbAddr) -> Option<Option<u64>> {
        if let Some(&id) = self.live_dirs.get(a) {
            return Some(id);
        }
        match self.claimed.get(a) {
            Some(&(id, true)) => Some(Some(id)),
            _ => None,
        }
    }
}

/// Scans a UDF volume; `sweep` is the engine's combined block sweep, if offered.
pub fn scan_udf(
    vol: &UdfVolume<'_>,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<(), BibFsError> {
    for w in &vol.warnings {
        em.warn(w.clone());
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut known = Known::default();
    let mut pending: VecDeque<PendingFid> = VecDeque::new();
    // Deleted FIDs queued so far, and directory blocks already parsed (both per scan).
    let mut queued = 0usize;
    let mut parsed: HashSet<u64> = HashSet::new();

    em.phase("live tree");
    match vol
        .file_set()
        .and_then(|(r, _, _)| Some((r, vol.read_fe(r)?)))
    {
        None => em.warn("root directory unreadable (File Set Descriptor or root ICB damaged)"),
        Some((root, rfe)) => {
            known.record_live(vol, root);
            known.live_dirs.insert(root, None);
            let mut queue = VecDeque::from([(rfe, None::<u64>, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, dir_id, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let content = read_dir_content(vol, &dir, MAX_DIR_BYTES, &mut parsed);
                for fid in parse_fids(&content) {
                    if fid.is_parent() {
                        continue;
                    }
                    if fid.is_deleted() {
                        let p = PendingFid {
                            fid,
                            dir: dir.addr,
                            parent_id: dir_id,
                            depth: 0,
                        };
                        queue_deleted(&mut pending, &mut queued, p, em);
                        continue;
                    }
                    let a = fid.icb.loc;
                    if nodes.len() >= MAX_ENTRIES || !known.record_live(vol, a) {
                        continue;
                    }
                    match vol.read_fe(a) {
                        Some(fe) => {
                            let n = fe_node(
                                vol,
                                &fe,
                                a.key(),
                                dir_id,
                                &fid.name,
                                false,
                                EntrySource::Live,
                            );
                            if fe.is_dir() && depth < MAX_DEPTH {
                                known.live_dirs.insert(a, Some(a.key()));
                                queue.push_back((fe, Some(a.key()), depth + 1));
                            }
                            nodes.push(n);
                        }
                        None => {
                            em.warn(format!(
                                "file entry of {:?} (block {}) unreadable",
                                fid.name, a.lbn
                            ));
                            let mut meta = Map::new();
                            meta.insert("icb_block".into(), json!(a.lbn));
                            meta.insert("file_entry_unreadable".into(), json!(true));
                            nodes.push(Node {
                                id: a.key(),
                                parent: dir_id,
                                name: fid.name.clone(),
                                kind: fid_kind(&fid),
                                source: EntrySource::Live,
                                health: Some(RecoveryHealth::Unknown),
                                meta,
                                ..Node::default()
                            });
                        }
                    }
                }
            }
        }
    }
    // The live tree goes out before the recovery phases.
    let mut tree = TreeStream::new();
    tree.add(std::mem::take(&mut nodes));
    tree.flush(bitmap, opts, em, false)?;

    em.phase("deleted entries");
    let mut steps = 0usize;
    while let Some(p) = pending.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        if tree.len() + nodes.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let f = &p.fid;
        let id = TAG_FID
            | (fnv64(&[
                &p.dir.key().to_le_bytes(),
                &f.offset.to_le_bytes(),
                f.name.as_bytes(),
            ]) & PAYLOAD);
        let a = f.icb.loc;
        let fe = if f.icb.len == 0 && a.lbn == 0 || known.taken(&a) {
            None
        } else {
            vol.read_fe(a)
        };
        match fe {
            Some(fe) => {
                known.record_claimed(vol, a, id, fe.is_dir());
                let mut n = fe_node(
                    vol,
                    &fe,
                    id,
                    p.parent_id,
                    &f.name,
                    true,
                    EntrySource::DeletedFast,
                );
                n.meta.insert("fid_offset".into(), json!(f.offset));
                if fe.is_dir() && p.depth < MAX_DEPTH {
                    let content = read_dir_content(vol, &fe, MAX_DIR_BYTES, &mut parsed);
                    for c in parse_fids(&content) {
                        if !c.is_parent() {
                            let child = PendingFid {
                                fid: c,
                                dir: a,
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
                meta.insert("icb_block".into(), json!(a.lbn));
                meta.insert("file_entry_recovered".into(), json!(false));
                if known.live.contains(&a) {
                    meta.insert("icb_now_live".into(), json!(true));
                }
                meta.insert("fid_offset".into(), json!(f.offset));
                nodes.push(Node {
                    id,
                    parent: p.parent_id,
                    name: f.name.clone(),
                    kind: fid_kind(f),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }
    tree.add(nodes);
    tree.flush(bitmap, opts, em, true)?;
    if opts.mode == ScanMode::FastOnly {
        return Ok(());
    }

    em.phase("file entry sweep");
    let stream = OrphanStream::new(tree.dir_index(bitmap), tree.emitted_ids(), sweep_name);
    drop(tree);
    let mut obs = FeSweep {
        vol: *vol,
        known: &known,
        parts: vol.readable_parts().iter().map(|&(p, _)| p).collect(),
        bitmap,
        opts,
        em,
        stream,
        policy: FlushPolicy::new(),
        blocks: Blocks::new(vol.block_size()),
        links: Vec::new(),
        found: 0,
        bytes: 0,
        total: vol.dev().len(),
        err: None,
    };
    let complete = match sweep {
        Some(s) => s.run(&mut obs)?.complete,
        None => own_sweep(&mut obs),
    };
    obs.finish(complete)
}

/// Name of a File Entry found by the sweep before a directory names it (and of the
/// folder standing in for a directory not found).
fn sweep_name(id: u64) -> String {
    let key = id & PAYLOAD;
    format!("fe_{}_{}", key >> 32, key & 0xFFFF_FFFF)
}

/// Hands out the `size`-byte, `size`-aligned blocks of a sweep fed in chunks of any
/// size and alignment: whole blocks as slices of the chunk, a block split between two
/// chunks from a carried-over copy (dropped when the next chunk does not continue it).
#[derive(Debug, Default)]
struct Blocks {
    size: u64,
    carry: Vec<u8>,
    carry_off: u64,
}

impl Blocks {
    fn new(size: u64) -> Self {
        Self {
            size,
            ..Self::default()
        }
    }

    fn feed(&mut self, mut off: u64, data: &[u8], mut f: impl FnMut(u64, &[u8])) {
        let Ok(size) = usize::try_from(self.size) else {
            return;
        };
        if size == 0 {
            return;
        }
        let mut data = data;
        if !self.carry.is_empty() {
            if self.carry_off.checked_add(self.carry.len() as u64) != Some(off) {
                self.carry.clear();
            } else {
                let take = (size - self.carry.len()).min(data.len());
                let Some((head, rest)) = data.split_at_checked(take) else {
                    return;
                };
                self.carry.extend_from_slice(head);
                data = rest;
                off += take as u64;
                if self.carry.len() < size {
                    return;
                }
                f(self.carry_off, &self.carry);
                self.carry.clear();
            }
        }
        let skip = usize::try_from((self.size - off % self.size) % self.size).unwrap_or(size);
        let Some((_, data)) = data.split_at_checked(skip) else {
            return;
        };
        off += skip as u64;
        let mut blocks = data.chunks_exact(size);
        for b in &mut blocks {
            f(off, b);
            off += self.size;
        }
        self.carry.extend_from_slice(blocks.remainder());
        self.carry_off = off;
    }
}

/// Sweep observer: (Extended) File Entries that no directory references.
struct FeSweep<'a, 'e> {
    vol: UdfVolume<'a>,
    known: &'a Known,
    /// Partition references whose blocks can hold File Entries.
    parts: Vec<u16>,
    bitmap: Option<&'a dyn AllocationBitmap>,
    opts: &'a ScanOptions,
    em: &'a mut Emitter<'e>,
    stream: OrphanStream,
    policy: FlushPolicy,
    blocks: Blocks,
    /// `(directory, parent)`: parent FIDs pointing at other swept File Entries.
    links: Vec<(u64, u64)>,
    found: usize,
    bytes: u64,
    total: u64,
    err: Option<BibFsError>,
}

impl FeSweep<'_, '_> {
    fn stopped(&mut self) -> bool {
        if self.err.is_none() && self.opts.is_cancelled() {
            self.err = Some(BibFsError::Cancelled);
        }
        self.err.is_some()
    }

    /// Checks the block at device byte `off`.
    fn block(&mut self, off: u64, b: &[u8]) {
        let Some(t) = Tag::parse(b) else { return };
        if !t.checksum_ok || !(t.id == tag::FE || t.id == tag::EFE) {
            return;
        }
        let sector = off / self.vol.block_size();
        if self.known.claimed_sectors.contains(&sector) {
            return;
        }
        for i in 0..self.parts.len() {
            let Some(&part) = self.parts.get(i) else {
                break;
            };
            let a = LbAddr {
                lbn: t.location,
                part,
            };
            if self.vol.sector_of(a) != Some(sector) || self.known.taken(&a) {
                continue;
            }
            let Some(fe) = FileEntry::parse(b, a) else {
                continue;
            };
            if matches!(fe.file_type, 248..=252) || self.found >= MAX_ENTRIES {
                continue;
            }
            self.found += 1;
            self.offer(&fe);
            break;
        }
    }

    fn offer(&mut self, fe: &FileEntry) {
        let id = TAG_SWEEP | fe.addr.key();
        let name = sweep_name(id);
        if fe.is_dir() {
            let content = self.vol.read_content(fe, MAX_ORPHAN_DIR_BYTES);
            for fid in parse_fids(&content) {
                let c = fid.icb.loc;
                if fid.is_parent() {
                    match self.known.placed_dir(&c) {
                        Some(parent) => self.stream.hint(id, parent, name.clone(), PRIO_PARENT),
                        None if !self.known.taken(&c) => {
                            self.links.push((id, TAG_SWEEP | c.key()));
                        }
                        None => {}
                    }
                } else if !self.known.taken(&c) {
                    self.stream
                        .hint(TAG_SWEEP | c.key(), Some(id), fid.name, PRIO_NAMED);
                }
            }
        }
        let mut n = fe_node(
            &self.vol,
            fe,
            id,
            None,
            &name,
            true,
            EntrySource::DeletedOrphan,
        );
        n.orphan = true;
        n.meta.insert("found_by".into(), json!("file entry sweep"));
        self.stream.offer(n);
        self.policy.add(1);
    }

    /// Emits what the sweep found, and returns [`BibFsError::Cancelled`] when it
    /// stopped early.
    fn finish(mut self, complete: bool) -> Result<(), BibFsError> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        for (id, parent) in std::mem::take(&mut self.links) {
            if self.stream.contains(parent) {
                self.stream
                    .hint(id, Some(parent), sweep_name(id), PRIO_LINK);
            }
        }
        if self.found >= MAX_ENTRIES {
            self.em.warn(format!(
                "file entry sweep stopped collecting after {MAX_ENTRIES} entries"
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

impl SweepObserver for FeSweep<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.stopped() {
            return;
        }
        let mut blocks = std::mem::take(&mut self.blocks);
        blocks.feed(offset, data, |off, b| self.block(off, b));
        self.blocks = blocks;
        let before = self.bytes >> 26;
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        if self.bytes >> 26 != before {
            self.em
                .progress("file entry sweep", self.bytes, self.total.max(self.bytes));
        }
        if self.policy.due(self.found) {
            if let Err(e) = self.stream.flush(self.bitmap, self.opts, self.em) {
                self.err = Some(e);
            }
            self.policy.flushed();
        }
    }
}

/// The driver's own sweep: every partition's sectors in device order, through the
/// same observer as the engine's sweep. Returns whether it completed.
fn own_sweep(obs: &mut FeSweep<'_, '_>) -> bool {
    let vol = obs.vol;
    let bs = vol.block_size();
    let dev_sectors = vol.dev().len() / bs.max(1);
    let mut ranges: Vec<(u64, u64)> = obs
        .parts
        .iter()
        .filter_map(|&p| {
            let (start, len) = vol.part_sectors(p)?;
            let end = start.saturating_add(len).min(dev_sectors);
            (start < end).then_some((start, end))
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    let limit = if obs.opts.mode == ScanMode::FullWithCarve {
        u64::MAX
    } else {
        DEEP_SWEEP_LIMIT
    };
    obs.total = merged
        .iter()
        .map(|&(s, e)| (e - s).saturating_mul(bs))
        .sum::<u64>()
        .min(limit);
    let mut done = 0u64;
    for (start, end) in merged {
        let mut s = start;
        while s < end {
            if obs.stopped() {
                return false;
            }
            if done >= limit {
                obs.em.warn(format!(
                    "file entry sweep stopped after {} MiB",
                    limit >> 20
                ));
                return true;
            }
            let n = SWEEP_WINDOW.min(end - s);
            let len = usize::try_from(n * bs).unwrap_or(0);
            if let Some(data) = read_vec(vol.dev(), s * bs, len, len) {
                obs.on_chunk(s * bs, &data);
            }
            done += n * bs;
            s += n;
        }
    }
    true
}

/// Scans a historical UDF tree (an older VAT revision or earlier optical session)
/// without running the partition-wide orphan sweep.
pub fn scan_udf_history(
    vol: &UdfVolume<'_>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    deleted: bool,
    source: EntrySource,
) -> Result<(), BibFsError> {
    for w in &vol.warnings {
        em.warn(w.clone());
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut seen: HashSet<LbAddr> = HashSet::new();
    let mut parsed: HashSet<u64> = HashSet::new();

    em.phase("history tree");
    match vol
        .file_set()
        .and_then(|(r, _, _)| Some((r, vol.read_fe(r)?)))
    {
        None => em.warn("root directory unreadable (File Set Descriptor or root ICB damaged)"),
        Some((root, rfe)) => {
            seen.insert(root);
            let mut queue = VecDeque::from([(rfe, None::<u64>, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, dir_id, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let content = read_dir_content(vol, &dir, MAX_DIR_BYTES, &mut parsed);
                for fid in parse_fids(&content) {
                    if fid.is_parent() || fid.is_deleted() {
                        continue;
                    }
                    let a = fid.icb.loc;
                    if nodes.len() >= MAX_ENTRIES || !seen.insert(a) {
                        continue;
                    }
                    match vol.read_fe(a) {
                        Some(fe) => {
                            let mut n =
                                fe_node(vol, &fe, a.key(), dir_id, &fid.name, deleted, source);
                            n.health = Some(if n.meta.get("ad_damaged").is_some() {
                                if n.extents.is_empty() && n.size > 0 {
                                    RecoveryHealth::Unknown
                                } else {
                                    RecoveryHealth::Partial { intact_ratio: 0.5 }
                                }
                            } else {
                                RecoveryHealth::Intact
                            });
                            if fe.is_dir() && depth < MAX_DEPTH {
                                queue.push_back((fe, Some(a.key()), depth + 1));
                            }
                            nodes.push(n);
                        }
                        None => {
                            em.warn(format!(
                                "file entry of {:?} (block {}) unreadable",
                                fid.name, a.lbn
                            ));
                            let mut meta = Map::new();
                            meta.insert("icb_block".into(), json!(a.lbn));
                            meta.insert("file_entry_unreadable".into(), json!(true));
                            nodes.push(Node {
                                id: a.key(),
                                parent: dir_id,
                                name: fid.name.clone(),
                                kind: fid_kind(&fid),
                                deleted,
                                source,
                                health: Some(RecoveryHealth::Unknown),
                                meta,
                                ..Node::default()
                            });
                        }
                    }
                }
            }
        }
    }
    em.phase("emit");
    emit_nodes(nodes, None, opts, em).map(|_| ())
}

/// Scans an ISO 9660 volume (live tree).
pub fn scan_iso(
    dev: &dyn BlockDevice,
    vol: &IsoVolume,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    scan_iso_mode(dev, vol, opts, em, false, EntrySource::Live)
}

/// Scans an ISO 9660 volume with explicit `deleted` and `source` classification
/// (used for earlier multi-session burns and UDF/ISO bridge trees).
pub fn scan_iso_mode(
    dev: &dyn BlockDevice,
    vol: &IsoVolume,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    deleted: bool,
    source: EntrySource,
) -> Result<(), BibFsError> {
    let (vd, rr_skip) = match (&vol.joliet, vol.rock_ridge) {
        (_, Some(skip)) => (&vol.pvd, Some(skip)),
        (Some(j), None) => (j, None),
        (None, None) => (&vol.pvd, None),
    };
    let bs = u64::from(vd.block_size);
    let mut nodes: Vec<Node> = Vec::new();
    em.phase("directory tree");
    let mut visited: HashSet<u32> = HashSet::from([vd.root.extent]);
    let mut queue = VecDeque::from([(vd.root.extent, vd.root.size, None::<u64>, 0usize)]);
    let mut steps = 0usize;
    while let Some((extent, size, parent, depth)) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        let recs = iso::read_dir(dev, bs, extent, size, MAX_DIR_BYTES);
        let mut group: Vec<iso::DirRecord> = Vec::new();
        for r in recs {
            if r.is_dot() {
                continue;
            }
            let more = r.flags & flags::MULTI_EXTENT != 0;
            group.push(r);
            if more && group.len() < 4096 {
                continue;
            }
            let parts = std::mem::take(&mut group);
            let Some(first) = parts.first() else { continue };
            let rr = rr_skip.map(|skip| iso::rock_ridge(dev, bs, &first.system_use, skip));
            if rr.as_ref().is_some_and(|r| r.relocated) {
                continue;
            }
            let name = rr
                .as_ref()
                .and_then(|r| r.name.as_ref())
                .map(|n| display_bytes(n))
                .unwrap_or_else(|| iso::record_name(&first.ident, vd.joliet));
            let mode = rr.as_ref().and_then(|r| r.mode);
            let symlink = rr.as_ref().and_then(|r| r.symlink.clone());
            let child_link = rr.as_ref().and_then(|r| r.child_link);
            let is_dir = first.is_dir() || child_link.is_some();
            let kind = if symlink.is_some() || mode.is_some_and(|m| m & 0o170_000 == 0o120_000) {
                EntryKind::Symlink
            } else if is_dir {
                EntryKind::Directory
            } else if mode.is_some_and(|m| {
                let t = m & 0o170_000;
                t != 0 && t != 0o100_000
            }) {
                EntryKind::Other
            } else {
                EntryKind::File
            };
            let id = first.offset;
            let mut meta = Map::new();
            meta.insert("extent".into(), json!(first.extent));
            meta.insert("flags".into(), json!(first.flags));
            if first.flags & flags::HIDDEN != 0 {
                meta.insert("hidden".into(), json!(true));
            }
            if parts.len() > 1 {
                meta.insert("extents".into(), json!(parts.len()));
            }
            if first.unit_size != 0 {
                meta.insert("interleaved".into(), json!(true));
            }
            if let Some(r) = &rr {
                meta.insert("mode".into(), json!(r.mode));
                meta.insert("uid".into(), json!(r.uid));
                meta.insert("gid".into(), json!(r.gid));
            }
            let mut extents = Vec::new();
            let mut size = 0u64;
            let mut inline = None;
            match kind {
                EntryKind::Directory => {
                    let (ext, sz) = match child_link {
                        Some(cl) => {
                            let dot = iso::read_dir(dev, bs, cl, vd.block_size.into(), bs)
                                .into_iter()
                                .next();
                            (cl, dot.map_or(0, |d| d.size))
                        }
                        None => (first.extent, first.size),
                    };
                    if depth < MAX_DEPTH && visited.insert(ext) {
                        queue.push_back((ext, sz, Some(id), depth + 1));
                    }
                }
                EntryKind::Symlink => {
                    let t = symlink.unwrap_or_default();
                    meta.insert("symlink_target".into(), json!(display_bytes(&t)));
                    size = t.len() as u64;
                    inline = Some(t);
                }
                _ => {
                    for p in &parts {
                        let start = u64::from(p.extent) + u64::from(p.ext_attr_len);
                        push_run(&mut extents, size, Some(start * bs), u64::from(p.size));
                        size += u64::from(p.size);
                    }
                }
            }
            nodes.push(Node {
                id,
                parent,
                name,
                kind,
                size,
                created: rr.as_ref().and_then(|r| r.created),
                modified: rr.as_ref().and_then(|r| r.modified).or(first.recorded),
                accessed: rr.as_ref().and_then(|r| r.accessed),
                deleted,
                source,
                health: Some(RecoveryHealth::Intact),
                extents,
                inline,
                meta,
                ..Node::default()
            });
            if nodes.len() >= MAX_ENTRIES {
                em.warn("entry limit reached");
                break;
            }
        }
    }
    em.phase("emit");
    emit_nodes(nodes, None, opts, em).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desc::LongAd;
    use bib_fs::ScanEvent;

    #[test]
    fn deleted_fid_queue_is_capped_and_warns_once() {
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
            let p = PendingFid {
                fid: Fid {
                    chars: 0x04,
                    name: format!("x{i}"),
                    icb: LongAd::default(),
                    offset: i * 40,
                    version: 1,
                },
                dir: LbAddr::default(),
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
