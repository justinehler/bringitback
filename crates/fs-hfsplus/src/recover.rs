//! Deleted-record recovery: catalog (and extents / attributes) records found outside
//! the live B-trees — in leaf-node slack, in freed tree nodes, in journal copies of
//! nodes and in free allocation blocks.

use std::collections::{BTreeMap, HashMap, HashSet};

use bib_fs::{BibFsError, BlockBitmap, EntrySource};
use bib_io::BlockDevice;

use crate::btree::{split_record, Node, KIND_LEAF, NODE_DESC_SIZE};
use crate::bytes::be32;
use crate::catalog::{parse_record_at, CatalogKey, CatalogRecord, Plausibility, ThreadRec};
use crate::fs::Geometry;
use crate::fs::{attr_inline_value, parse_attr_key, OverflowRecord, DECMPFS_ATTR};
use crate::volume::{Extent, SIG_HFS, SIG_HFSPLUS, SIG_HFSX};

/// A folder or file record found outside the live tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its key.
    pub key: CatalogKey,
    /// The record ([`CatalogRecord::Folder`] or [`CatalogRecord::File`]).
    pub rec: CatalogRecord,
    /// How it was found.
    pub source: EntrySource,
    /// Where it was found (for `fs_meta`).
    pub origin: String,
    /// Recency among copies from the same source (journal transaction sequence).
    pub order: u64,
}

impl Found {
    /// The record's CNID.
    pub fn cnid(&self) -> u32 {
        self.rec.cnid().unwrap_or(0)
    }

    /// Creation date, the identity of an item together with its CNID.
    pub fn create_date(&self) -> u32 {
        match &self.rec {
            CatalogRecord::Folder(f) => f.dates.create,
            CatalogRecord::File(f) => f.dates.create,
            CatalogRecord::Thread(_) => 0,
        }
    }

    pub(crate) fn rank(&self) -> (u32, u8, u64) {
        let newest = match &self.rec {
            CatalogRecord::Folder(f) => f.dates.newest(),
            CatalogRecord::File(f) => f.dates.newest(),
            CatalogRecord::Thread(_) => 0,
        };
        let src = match self.source {
            EntrySource::DeletedJournal => 3,
            EntrySource::DeletedOrphan => 2,
            EntrySource::DeletedFast => 1,
            _ => 0,
        };
        (newest, src, self.order)
    }
}

/// Most distinct locations kept per recovered item.
const MAX_LOCATIONS: usize = 8;

/// Everything recovered.
#[derive(Debug, Default, Clone)]
pub struct Recovered {
    /// Copies of each item, keyed by `(cnid, create_date)`: the best copy per distinct
    /// location (parent and name), so the last location before deletion can be chosen
    /// (macOS may move a directory into the hidden private folder before deleting it).
    pub items: HashMap<(u32, u32), Vec<Found>>,
    /// Thread records by CNID.
    pub threads: HashMap<u32, ThreadRec>,
    /// Extents overflow records by `(file_id, fork_type)` and start block.
    pub overflow: HashMap<(u32, u8), BTreeMap<u32, Vec<Extent>>>,
    /// `com.apple.decmpfs` values by file id.
    pub decmpfs: HashMap<u32, Vec<u8>>,
    /// CNIDs whose records (copies, thread, overflow extents or decmpfs value) changed
    /// since the last [`take_affected`](Self::take_affected).
    pub dirty: HashSet<u32>,
    /// Child CNIDs by parent CNID (from item keys and thread records), so a change to a
    /// folder reaches everything placed under it.
    pub children: HashMap<u32, HashSet<u32>>,
}

/// Records found in one buffer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// Catalog folder / file records.
    pub catalog: usize,
    /// Extents overflow records.
    pub overflow: usize,
    /// decmpfs attributes.
    pub decmpfs: usize,
}

impl Recovered {
    /// Adds a folder / file record, keeping the best copy per location of each item.
    pub fn add(&mut self, f: Found) {
        let cnid = f.cnid();
        self.dirty.insert(cnid);
        self.children
            .entry(f.key.parent_id)
            .or_default()
            .insert(cnid);
        let v = self.items.entry((cnid, f.create_date())).or_default();
        if let Some(old) = v.iter_mut().find(|o| o.key == f.key) {
            if f.rank() > old.rank() {
                *old = f;
            }
        } else if v.len() < MAX_LOCATIONS {
            v.push(f);
        } else if let Some(worst) = v.iter_mut().min_by_key(|o| o.rank()) {
            if f.rank() > worst.rank() {
                *worst = f;
            }
        }
    }

    /// Takes the CNIDs changed since the last call, with every CNID below them (their
    /// placement may depend on a changed folder): what an incremental flush must
    /// re-place. Bounded by `limit` CNIDs (`None`: too many, re-place everything).
    pub fn take_affected(&mut self, limit: usize) -> Option<HashSet<u32>> {
        let mut out: HashSet<u32> = std::mem::take(&mut self.dirty);
        let mut work: Vec<u32> = out.iter().copied().collect();
        while let Some(c) = work.pop() {
            for &child in self.children.get(&c).into_iter().flatten() {
                if out.insert(child) {
                    if out.len() > limit {
                        return None;
                    }
                    work.push(child);
                }
            }
        }
        Some(out)
    }

    /// The copy of an item to report: the best-ranked one whose parent is not
    /// `avoid`ed (e.g. the private folder), else the best-ranked one.
    pub fn best<'a>(copies: &'a [Found], avoid: &dyn Fn(u32) -> bool) -> Option<&'a Found> {
        copies
            .iter()
            .filter(|f| !avoid(f.key.parent_id))
            .max_by_key(|f| f.rank())
            .or_else(|| copies.iter().max_by_key(|f| f.rank()))
    }

    /// Adds every plausible catalog record of a parsed catalog leaf node.
    fn add_catalog_node(
        &mut self,
        node: &Node<'_>,
        p: &Plausibility,
        source: EntrySource,
        origin: &str,
        order: u64,
    ) -> usize {
        let mut n = 0;
        for i in 0..node.len() {
            let Some(rec) = node.record(i) else { continue };
            let Some((key, rec, _)) = parse_record_at(rec, 0) else {
                continue;
            };
            n += self.add_record(key, rec, p, source, origin, order);
        }
        n
    }

    fn add_record(
        &mut self,
        key: CatalogKey,
        rec: CatalogRecord,
        p: &Plausibility,
        source: EntrySource,
        origin: &str,
        order: u64,
    ) -> usize {
        if !p.record_ok(&key, &rec) {
            return 0;
        }
        match rec {
            CatalogRecord::Thread(t) => {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    self.threads.entry(key.parent_id)
                {
                    self.dirty.insert(key.parent_id);
                    self.children
                        .entry(t.parent_id)
                        .or_default()
                        .insert(key.parent_id);
                    e.insert(t);
                }
                0
            }
            rec => {
                self.add(Found {
                    key,
                    rec,
                    source,
                    origin: origin.to_string(),
                    order,
                });
                1
            }
        }
    }

    /// Carves catalog records from unused bytes (node slack) at every 2-byte offset.
    pub fn carve_slack(
        &mut self,
        slack: &[u8],
        p: &Plausibility,
        source: EntrySource,
        origin: &str,
        order: u64,
    ) -> usize {
        let mut n = 0;
        let mut off = 0usize;
        while off + 8 < slack.len() {
            match parse_record_at(slack, off) {
                Some((key, rec, len)) if len <= slack.len() - off && p.record_ok(&key, &rec) => {
                    n += self.add_record(key, rec, p, source, origin, order);
                    off += len.max(2);
                }
                _ => off += 2,
            }
        }
        n
    }

    /// Classifies `bytes` (one B-tree node) as a catalog, extents or attributes leaf
    /// and adds its records; also carves catalog records from the node's slack.
    pub fn add_node(
        &mut self,
        bytes: &[u8],
        p: &Plausibility,
        source: EntrySource,
        origin: &str,
        order: u64,
    ) -> Tally {
        let mut t = Tally::default();
        let Ok(node) = Node::parse(bytes) else {
            return t;
        };
        if node.desc.kind != KIND_LEAF || node.desc.height != 1 || node.is_empty() {
            return t;
        }
        let (_, slack) = node.slack();
        match classify(&node) {
            LeafKind::Catalog => {
                t.catalog = self.add_catalog_node(&node, p, source, origin, order);
                t.catalog += self.carve_slack(slack, p, source, origin, order);
            }
            LeafKind::Extents => {
                for i in 0..node.len() {
                    let Some((k, d)) = node.record(i).and_then(|r| split_record(r, None)) else {
                        continue;
                    };
                    if let Some(r) = OverflowRecord::parse(k, d) {
                        if r.extents.iter().all(|e| {
                            u64::from(e.start_block) + u64::from(e.block_count)
                                <= u64::from(p.total_blocks)
                        }) {
                            self.dirty.insert(r.file_id);
                            self.overflow
                                .entry((r.file_id, r.fork_type))
                                .or_default()
                                .entry(r.start_block)
                                .or_insert(r.extents);
                            t.overflow += 1;
                        }
                    }
                }
            }
            LeafKind::Attributes => {
                let want: Vec<u16> = DECMPFS_ATTR.encode_utf16().collect();
                for i in 0..node.len() {
                    let Some((k, d)) = node.record(i).and_then(|r| split_record(r, None)) else {
                        continue;
                    };
                    let Some((fid, _, name)) = parse_attr_key(k) else {
                        continue;
                    };
                    if name == want {
                        if let Some(v) = attr_inline_value(d) {
                            if v.len() >= 16 && v.starts_with(b"fpmc") {
                                self.dirty.insert(fid);
                                self.decmpfs.entry(fid).or_insert_with(|| v.to_vec());
                                t.decmpfs += 1;
                            }
                        }
                    }
                }
            }
            LeafKind::Unknown => {}
        }
        t
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafKind {
    Catalog,
    Extents,
    Attributes,
    Unknown,
}

fn classify(node: &Node<'_>) -> LeafKind {
    let n = node.len();
    let (mut cat, mut ext, mut attr) = (0usize, 0usize, 0usize);
    for i in 0..n {
        let Some(r) = node.record(i) else { continue };
        if parse_record_at(r, 0).is_some() {
            cat += 1;
        }
        if let Some((k, d)) = split_record(r, None) {
            if OverflowRecord::parse(k, d).is_some() && r.len() == 76 {
                ext += 1;
            }
            if parse_attr_key(k).is_some() && matches!(be32(d, 0), Some(0x10 | 0x20 | 0x30)) {
                attr += 1;
            }
        }
    }
    // Most records must parse as the same kind.
    let need = n.div_ceil(2).max(1);
    if cat >= need && cat >= ext && cat >= attr {
        LeafKind::Catalog
    } else if ext >= need && ext >= attr {
        LeafKind::Extents
    } else if attr >= need {
        LeafKind::Attributes
    } else {
        LeafKind::Unknown
    }
}

/// Node sizes tried when a leaf node is found without knowing its tree.
pub fn candidate_node_sizes(preferred: &[usize]) -> Vec<usize> {
    let mut v: Vec<usize> = preferred.to_vec();
    for s in [4096, 8192, 16_384, 32_768, 2048, 1024, 512] {
        if !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// Quick test that `b` (at least 14 bytes) starts like a leaf node descriptor.
pub fn looks_like_leaf(b: &[u8]) -> bool {
    match (
        b.get(8),
        b.get(9),
        b.get(10),
        b.get(11),
        b.get(12),
        b.get(13),
    ) {
        (Some(0xFF), Some(1), Some(&hi), Some(&lo), Some(0), Some(0)) => {
            let n = u16::from_be_bytes([hi, lo]);
            (1..=2048).contains(&n)
        }
        _ => false,
    }
}

/// Sweeps the device range `[start, start + len)` for orphaned leaf nodes at every
/// 512-byte boundary, adding what they hold to `rec`. `on_progress(bytes_done)` is
/// called per chunk; returning `false` cancels.
#[allow(clippy::too_many_arguments)]
pub fn sweep_range(
    dev: &dyn BlockDevice,
    start: u64,
    len: u64,
    sizes: &[usize],
    p: &Plausibility,
    rec: &mut Recovered,
    tally: &mut Tally,
    on_progress: &mut dyn FnMut(u64) -> bool,
) -> Result<(), BibFsError> {
    const CHUNK: u64 = 1 << 20;
    let max_ns = sizes.iter().copied().max().unwrap_or(4096);
    let mut buf = vec![0u8; CHUNK as usize + max_ns];
    let mut off = 0u64;
    let end_dev = dev.len();
    while off < len {
        let pos = start.saturating_add(off);
        if pos >= end_dev {
            break;
        }
        let n = (len - off).min(CHUNK);
        // Read a little past the chunk so nodes starting near its end are whole.
        let want = (n + max_ns as u64)
            .min(end_dev - pos)
            .min(len - off + max_ns as u64);
        let wantu = usize::try_from(want).unwrap_or(0);
        let Some(b) = buf.get_mut(..wantu) else { break };
        let got = dev.read_at(pos, b).unwrap_or(0);
        let b = b.get(..got).unwrap_or_default();
        let mut i = 0usize;
        while (i as u64) < n && i + NODE_DESC_SIZE <= b.len() {
            let here = b.get(i..).unwrap_or_default();
            if looks_like_leaf(here) {
                let mut hit = None;
                for &ns in sizes {
                    let Some(node) = here.get(..ns) else { continue };
                    if Node::parse(node).is_ok() {
                        let origin = format!("free space @{}", pos + i as u64);
                        let t = rec.add_node(node, p, EntrySource::DeletedOrphan, &origin, 0);
                        if t != Tally::default() {
                            tally.catalog += t.catalog;
                            tally.overflow += t.overflow;
                            tally.decmpfs += t.decmpfs;
                            hit = Some(ns);
                            break;
                        }
                    }
                }
                if let Some(ns) = hit {
                    i += ns;
                    continue;
                }
            }
            i += 512;
        }
        off += n;
        if !on_progress(off) {
            return Err(BibFsError::Cancelled);
        }
    }
    Ok(())
}

/// Signatures of volume headers worth noticing in free space (`'H+'`, `'HX'`, `'BD'`).
pub(crate) fn header_signature(b: &[u8]) -> Option<u16> {
    let sig = crate::bytes::be16(b, 0)?;
    matches!(sig, SIG_HFSPLUS | SIG_HFSX | SIG_HFS).then_some(sig)
}

/// Finds B-tree leaf nodes (and volume headers) at every 512-byte boundary of the
/// *free* allocation blocks of chunks fed in device order — by the engine's fused
/// sweep or by the driver's own read loop. A candidate straddling the end of a chunk
/// is completed from the next one.
pub(crate) struct NodeHunter<'a> {
    geo: Geometry,
    bitmap: Option<&'a BlockBitmap>,
    window: usize,
    pending: Vec<(u64, Vec<u8>)>,
}

impl std::fmt::Debug for NodeHunter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHunter")
            .field("geo", &self.geo)
            .field("window", &self.window)
            .finish()
    }
}

impl<'a> NodeHunter<'a> {
    /// `window` is the largest node size tried; without `bitmap` every block counts as
    /// free.
    pub(crate) fn new(geo: Geometry, bitmap: Option<&'a BlockBitmap>, window: usize) -> Self {
        Self {
            geo,
            bitmap,
            window: window.max(NODE_DESC_SIZE),
            pending: Vec::new(),
        }
    }

    fn is_free(&self, block: u64) -> bool {
        block < u64::from(self.geo.total_blocks)
            && self.bitmap.is_none_or(|b| !b.is_allocated(block))
    }

    /// Inspects one chunk. `found(offset, bytes)` gets up to `window` bytes at each
    /// candidate and returns the size of the node it consumed (positions inside it are
    /// skipped).
    pub(crate) fn feed(
        &mut self,
        offset: u64,
        data: &[u8],
        found: &mut dyn FnMut(u64, &[u8]) -> Option<usize>,
    ) {
        for (pos, mut buf) in std::mem::take(&mut self.pending) {
            if pos.saturating_add(buf.len() as u64) == offset {
                let need = self.window.saturating_sub(buf.len());
                buf.extend_from_slice(data.get(..need.min(data.len())).unwrap_or_default());
                if buf.len() < self.window && need > data.len() {
                    self.pending.push((pos, buf));
                    continue;
                }
            }
            found(pos, &buf);
        }
        let bs = u64::from(self.geo.block_size).max(512);
        let base = self.geo.base;
        let end = offset.saturating_add(data.len() as u64);
        if end <= base {
            return;
        }
        let mut pos = offset.max(base);
        let rem = (pos - base) % 512;
        if rem != 0 {
            pos += 512 - rem;
        }
        while pos.saturating_add(NODE_DESC_SIZE as u64) <= end {
            let block = (pos - base) / bs;
            if block >= u64::from(self.geo.total_blocks) {
                break;
            }
            if !self.is_free(block) {
                pos = base.saturating_add((block + 1).saturating_mul(bs));
                continue;
            }
            let rel = usize::try_from(pos - offset).unwrap_or(usize::MAX);
            let here = data.get(rel..).unwrap_or_default();
            let mut step = 512u64;
            if looks_like_leaf(here) || header_signature(here).is_some() {
                if here.len() >= self.window {
                    if let Some(n) = found(pos, here.get(..self.window).unwrap_or_default()) {
                        step = (n as u64).max(512).next_multiple_of(512);
                    }
                } else {
                    self.pending.push((pos, here.to_vec()));
                }
            }
            pos = pos.saturating_add(step);
        }
    }

    /// Hands over candidates still waiting for more bytes (end of the sweep).
    pub(crate) fn finish(&mut self, found: &mut dyn FnMut(u64, &[u8]) -> Option<usize>) {
        for (pos, buf) in std::mem::take(&mut self.pending) {
            found(pos, &buf);
        }
    }
}

/// Free runs of allocation blocks `(start, count)` in `bitmap` (all blocks without
/// one).
pub(crate) fn free_runs(geo: &Geometry, bitmap: Option<&BlockBitmap>) -> Vec<(u64, u64)> {
    let total = u64::from(geo.total_blocks);
    let Some(bm) = bitmap else {
        return vec![(0, total)];
    };
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut b = 0u64;
    while b < total {
        let n = (total - b).min(64);
        if bm.count_allocated(b, n) == n {
            b += n;
            continue;
        }
        for x in b..b + n {
            if !bm.is_allocated(x) {
                match runs.last_mut() {
                    Some((s, l)) if *s + *l == x => *l += 1,
                    _ => runs.push((x, 1)),
                }
            }
        }
        b += n;
    }
    runs
}

/// Reads the free runs of a volume in 1 MiB chunks and feeds them to `on_chunk`
/// (the driver's own sweep when the engine offers none). `on_progress(done, total)`
/// returning `false` cancels.
pub(crate) fn read_free_space(
    dev: &dyn BlockDevice,
    geo: &Geometry,
    bitmap: Option<&BlockBitmap>,
    on_chunk: &mut dyn FnMut(u64, &[u8]),
    on_progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<(), BibFsError> {
    const CHUNK: u64 = 1 << 20;
    let bs = u64::from(geo.block_size);
    let runs = free_runs(geo, bitmap);
    let total: u64 = runs.iter().map(|r| r.1 * bs).sum();
    let mut done = 0u64;
    let mut buf = vec![0u8; CHUNK as usize];
    let dev_len = dev.len();
    for (start, count) in runs {
        let mut pos = geo.block_phys(start);
        let end = pos.saturating_add(count * bs).min(dev_len);
        while pos < end {
            let n = usize::try_from((end - pos).min(CHUNK)).unwrap_or(0);
            let Some(b) = buf.get_mut(..n) else { break };
            let got = dev.read_at(pos, b).unwrap_or(0);
            if let Some(rest) = b.get_mut(got..) {
                rest.fill(0);
            }
            on_chunk(pos, b);
            pos += n as u64;
            done += n as u64;
            if !on_progress(done, total) {
                return Err(BibFsError::Cancelled);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::catalog::{Dates, FileRec};

    fn found(parent: u32, name: &str, modified: u32) -> Found {
        Found {
            key: CatalogKey {
                parent_id: parent,
                name: name.encode_utf16().collect(),
            },
            rec: CatalogRecord::File(FileRec {
                file_id: 40,
                dates: Dates {
                    create: 3_000_000_000,
                    content_mod: modified,
                    ..Dates::default()
                },
                ..FileRec::default()
            }),
            source: EntrySource::DeletedJournal,
            origin: String::new(),
            order: 0,
        }
    }

    #[test]
    fn keeps_locations_and_prefers_visible_parent() {
        let mut r = Recovered::default();
        r.add(found(2, "report.txt", 3_000_000_100));
        // macOS moved it into the private folder (CNID 18) just before deleting it.
        r.add(found(18, "temp40", 3_000_000_200));
        r.add(found(2, "report.txt", 3_000_000_050)); // older copy, same location
        let copies = r.items.get(&(40, 3_000_000_000)).unwrap();
        assert_eq!(copies.len(), 2);
        let best = Recovered::best(copies, &|p| p == 18).unwrap();
        assert_eq!(best.key.parent_id, 2);
        assert_eq!(best.rank().0, 3_000_000_100);
        let best = Recovered::best(copies, &|_| false).unwrap();
        assert_eq!(best.key.parent_id, 18);
    }
}
