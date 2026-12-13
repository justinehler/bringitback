//! The directory-tree walker shared by live, deleted and orphan scanning.

use std::collections::{HashMap, HashSet};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, EntryKind, EntrySource, ExtentRun, FsEntry,
    RecoveryHealth, ScanOptions, ORPHAN_DIR,
};
use serde_json::{json, Value};

use crate::exfat_dir::{self, ExEntrySet};
use crate::fat_dir::{self, FatDirEntry};
use crate::geometry::Geometry;
use crate::table::ChainEnd;
use crate::volume::{contiguous_clusters, DirData, Volume, MAX_DIR_BYTES};

/// Deepest directory nesting followed.
pub(crate) const MAX_DEPTH: u32 = 128;
/// Most entries one scan collects.
pub(crate) const MAX_ENTRIES: usize = 20_000_000;
/// Most clusters a recovered (unchained) directory is probed for.
const MAX_RECOVERED_DIR_CLUSTERS: usize = 1024;
/// Tag of synthetic entry ids (directory-entry ids are device offsets, far below this).
pub(crate) const TAG_SYNTH: u64 = 1 << 63;
/// Id of the synthetic [`ORPHAN_DIR`] entry.
pub(crate) const ID_ORPHANS: u64 = TAG_SYNTH;

/// Id of a synthetic orphan folder found at device `offset`.
pub(crate) fn orphan_folder_id(offset: u64) -> u64 {
    TAG_SYNTH | (1 << 62) | (offset & ((1 << 62) - 1))
}

/// Where a directory's content is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirLoc {
    /// The root directory.
    Root,
    /// FAT: live directory chain.
    FatChain { first: u32 },
    /// FAT: deleted or orphaned directory (intact chain or probed contiguous clusters).
    FatRecovered { first: u32 },
    /// A raw region whose cluster geometry is unknown.
    Raw { offset: u64, len: u32 },
    /// exFAT: live directory stream.
    ExStream {
        first: u32,
        len: u64,
        contiguous: bool,
    },
    /// exFAT: deleted directory stream.
    ExRecovered {
        first: u32,
        len: u64,
        contiguous: bool,
    },
    /// exFAT: orphaned directory of unknown length.
    ExOrphan { first: u32 },
}

/// A directory waiting to be read.
#[derive(Debug, Clone)]
pub(crate) struct DirTask {
    pub entry_index: Option<usize>,
    pub id: Option<u64>,
    pub path: String,
    pub loc: DirLoc,
    pub deleted: bool,
    pub source: EntrySource,
    pub depth: u32,
    pub geo: usize,
    /// Cluster numbers inside can be mapped to the device.
    pub resolvable: bool,
}

/// A deleted file whose extents are rebuilt once the live tree is known.
#[derive(Debug, Clone)]
struct Deferred {
    index: usize,
    first: u32,
    size: u64,
    valid: u64,
    geo: Option<usize>,
    no_fat_chain: bool,
}

/// Walks directories and collects entries.
pub(crate) struct Walker<'a> {
    pub vol: &'a Volume,
    pub opts: &'a ScanOptions,
    pub geos: Vec<Geometry>,
    pub geo_labels: Vec<String>,
    pub entries: Vec<FsEntry>,
    ids: HashSet<u64>,
    live_paths: HashSet<String>,
    /// Next ` (n)` suffix to try for each clashing live path, so a directory holding
    /// many copies of one name is renamed in linear, not quadratic, time.
    next_suffix: HashMap<String, u32>,
    /// Device offsets of every directory cluster (or raw region) already read.
    pub seen: HashSet<u64>,
    live_owned: Option<BlockBitmap>,
    deferred: Vec<Deferred>,
    deleted_dirs: Vec<DirTask>,
    pub warnings: Vec<String>,
    short_chains: usize,
    limit_warned: bool,
    orphans_created: bool,
    /// Orphan folders by the device offset of their first directory cluster.
    orphan_roots: HashMap<u64, usize>,
    /// Indices of deleted entries by parent id.
    kids: HashMap<u64, Vec<usize>>,
    /// Indices of already-pushed entries changed since (adopted orphan subtrees), in
    /// parent-before-child order.
    pub dirty: Vec<usize>,
    /// Keep walking after the stop flag is set (placing what a stopped sweep found).
    pub ignore_stop: bool,
}

/// Replaces path separators and NULs; empty and dot names get `fallback`.
pub(crate) fn sanitize(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Merges clusters into extents covering `len` bytes.
pub(crate) fn extents_for(geo: &Geometry, clusters: &[u32], len: u64) -> Vec<ExtentRun> {
    let cs = u64::from(geo.cluster_size);
    let mut out: Vec<ExtentRun> = Vec::new();
    let mut logical = 0u64;
    for &c in clusters {
        if logical >= len {
            break;
        }
        let Some(phys) = geo.cluster_offset(c) else {
            break;
        };
        let take = cs.min(len - logical);
        match out.last_mut() {
            Some(last) if last.phys_offset.and_then(|p| p.checked_add(last.len)) == Some(phys) => {
                last.len += take;
            }
            _ => out.push(ExtentRun {
                logical_offset: logical,
                phys_offset: Some(phys),
                len: take,
            }),
        }
        logical += take;
    }
    out
}

/// Byte-weighted intact fraction of `extents` over `size` bytes (uncovered bytes count
/// as lost).
fn score(bitmap: &dyn AllocationBitmap, extents: &[ExtentRun], size: u64) -> RecoveryHealth {
    let mut known = 0f64;
    let mut intact = 0f64;
    for e in extents {
        let Some(p) = e.phys_offset else { continue };
        if let Some(r) = bitmap.is_range_allocated(p, e.len).ratio() {
            known += e.len as f64;
            intact += e.len as f64 * f64::from(r);
        }
    }
    if known == 0.0 || size == 0 {
        return RecoveryHealth::Unknown;
    }
    RecoveryHealth::from_ratio(intact / (size as f64).max(known))
}

fn set_meta(e: &mut FsEntry, key: &str, v: Value) {
    if let Some(m) = e.fs_meta.as_object_mut() {
        m.insert(key.to_string(), v);
    }
}

impl<'a> Walker<'a> {
    pub fn new(vol: &'a Volume, opts: &'a ScanOptions) -> Self {
        let geo = vol.geometry().clone();
        let live_owned = BlockBitmap::new_bounded(
            geo.data_offset,
            geo.cluster_size,
            u64::from(geo.cluster_count),
            false,
            vol.device().len(),
        )
        .ok();
        Self {
            vol,
            opts,
            geos: vec![geo],
            geo_labels: vec!["active".into()],
            entries: Vec::new(),
            ids: HashSet::new(),
            live_paths: HashSet::new(),
            next_suffix: HashMap::new(),
            seen: HashSet::new(),
            live_owned,
            deferred: Vec::new(),
            deleted_dirs: Vec::new(),
            warnings: Vec::new(),
            short_chains: 0,
            limit_warned: false,
            orphans_created: false,
            orphan_roots: HashMap::new(),
            kids: HashMap::new(),
            dirty: Vec::new(),
            ignore_stop: false,
        }
    }

    fn geo(&self, i: usize) -> Geometry {
        self.geos
            .get(i)
            .cloned()
            .unwrap_or_else(|| self.vol.geometry().clone())
    }

    fn is_live_owned(&self, c: u32) -> bool {
        self.live_owned
            .as_ref()
            .is_some_and(|b| c >= 2 && b.is_allocated(u64::from(c - 2)))
    }

    fn mark_live(&mut self, clusters: &[u32]) {
        if let Some(b) = self.live_owned.as_mut() {
            for &c in clusters {
                if c >= 2 {
                    b.set_range(u64::from(c - 2), 1, true);
                }
            }
        }
    }

    fn is_free(&self, geo: usize, c: u32) -> bool {
        if geo != 0 {
            return true;
        }
        self.vol
            .allocation()
            .is_none_or(|b| c >= 2 && !b.is_allocated(u64::from(c - 2)))
    }

    /// Adds an entry unless its id was already emitted. Returns its index.
    fn push(&mut self, mut e: FsEntry) -> Option<usize> {
        if self.entries.len() >= MAX_ENTRIES {
            if !self.limit_warned {
                self.limit_warned = true;
                self.warnings.push(format!(
                    "entry limit of {MAX_ENTRIES} reached; scan truncated"
                ));
            }
            return None;
        }
        if !self.ids.insert(e.id) {
            return None;
        }
        if !e.deleted {
            if self.live_paths.contains(&e.path) {
                let base = e.name.clone();
                let parent = e.path.strip_suffix(&base).unwrap_or_default().to_string();
                let next = self.next_suffix.entry(e.path.clone()).or_insert(2);
                loop {
                    let n = *next;
                    *next = next.saturating_add(1);
                    let name = format!("{base} ({n})");
                    let path = format!("{parent}{name}");
                    if !self.live_paths.contains(&path) {
                        e.name = name;
                        e.path = path;
                        break;
                    }
                }
            }
            self.live_paths.insert(e.path.clone());
        }
        if e.deleted {
            if let Some(p) = e.parent_id {
                self.kids.entry(p).or_default().push(self.entries.len());
            }
        }
        self.entries.push(e);
        Some(self.entries.len() - 1)
    }

    /// When a deleted subdirectory entry points at a directory already listed as an
    /// orphan folder (found earlier by the sweep, before its parent), moves that folder
    /// and its subtree under the entry — keeping the folder's id so an emitted orphan
    /// is upgraded in place — and returns `true`.
    fn adopt_orphan(&mut self, geo: &Geometry, first: u32, entry: &FsEntry) -> bool {
        let Some(off) = geo.cluster_offset(first) else {
            return false;
        };
        let Some(&oi) = self.orphan_roots.get(&off) else {
            return false;
        };
        let Some(o) = self.entries.get_mut(oi) else {
            return false;
        };
        if entry.parent_id == Some(o.id) {
            return false;
        }
        self.orphan_roots.remove(&off);
        let oid = o.id;
        let found_as = std::mem::replace(&mut o.fs_meta, entry.fs_meta.clone());
        o.name = entry.name.clone();
        o.path = entry.path.clone();
        o.parent_id = entry.parent_id;
        o.created = entry.created;
        o.modified = entry.modified;
        o.accessed = entry.accessed;
        o.source = entry.source;
        o.deleted = true;
        set_meta(o, "adopted_orphan_folder", found_as);
        self.dirty.push(oi);
        // Re-path the subtree (breadth first, so parents precede children).
        let mut queue = std::collections::VecDeque::from([(oid, entry.path.clone())]);
        let mut steps = 0usize;
        while let Some((pid, ppath)) = queue.pop_front() {
            steps += 1;
            if steps > MAX_ENTRIES {
                break;
            }
            let Some(kids) = self.kids.get(&pid) else {
                continue;
            };
            for &ci in kids {
                let Some(c) = self.entries.get_mut(ci) else {
                    continue;
                };
                c.path = format!("{ppath}/{}", c.name);
                self.dirty.push(ci);
                if c.kind == EntryKind::Directory && c.id != pid {
                    queue.push_back((c.id, c.path.clone()));
                }
            }
        }
        true
    }

    /// Walks the live tree; deleted directories found on the way are queued.
    pub fn walk_live(&mut self) -> Result<(), BibFsError> {
        let root = DirTask {
            entry_index: None,
            id: None,
            path: String::new(),
            loc: DirLoc::Root,
            deleted: false,
            source: EntrySource::Live,
            depth: 0,
            geo: 0,
            resolvable: true,
        };
        self.run(vec![root])
    }

    /// Walks the queued deleted directories.
    pub fn walk_deleted(&mut self) -> Result<(), BibFsError> {
        let mut queued = std::mem::take(&mut self.deleted_dirs);
        queued.reverse();
        self.run(queued)
    }

    /// Processes directory tasks depth-first.
    pub fn run(&mut self, mut stack: Vec<DirTask>) -> Result<(), BibFsError> {
        while let Some(task) = stack.pop() {
            if !self.ignore_stop {
                self.opts.check_cancelled()?;
            }
            let exfat = match task.loc {
                DirLoc::Root => self.vol.geometry().is_exfat(),
                DirLoc::FatChain { .. } | DirLoc::FatRecovered { .. } | DirLoc::Raw { .. } => false,
                DirLoc::ExStream { .. } | DirLoc::ExRecovered { .. } | DirLoc::ExOrphan { .. } => {
                    true
                }
            };
            let children = if exfat {
                self.process_exfat(&task)
            } else {
                self.process_fat(&task)
            };
            for c in children.into_iter().rev() {
                stack.push(c);
            }
        }
        Ok(())
    }

    fn cluster_seen(&self, geo: &Geometry, c: u32) -> bool {
        geo.cluster_offset(c)
            .is_some_and(|o| self.seen.contains(&o))
    }

    fn mark_seen(&mut self, geo: &Geometry, data: &DirData) -> bool {
        let mut fresh = true;
        if data.clusters.is_empty() {
            for &(_, p, _) in &data.runs {
                fresh &= self.seen.insert(p);
            }
        } else {
            for &c in &data.clusters {
                if let Some(o) = geo.cluster_offset(c) {
                    fresh &= self.seen.insert(o);
                }
            }
        }
        fresh
    }

    fn dir_health(&mut self, task: &DirTask, data: Option<&DirData>) {
        let Some(idx) = task.entry_index else { return };
        if !task.deleted {
            return;
        }
        let fat_clusters = data
            .filter(|d| !self.vol.geometry().is_exfat() && task.geo == 0 && !d.clusters.is_empty())
            .map(|d| d.clusters.clone());
        let health = match (data, self.vol.allocation()) {
            (None, _) => RecoveryHealth::Overwritten,
            // FAT: the content was validated as this directory, so only clusters a live
            // entry owns count as reused (an orphaned chain still holds it).
            (Some(_), _) if fat_clusters.is_some() => {
                let cl = fat_clusters.unwrap_or_default();
                let intact = cl.iter().filter(|&&c| !self.is_live_owned(c)).count();
                RecoveryHealth::from_ratio(intact as f64 / cl.len().max(1) as f64)
            }
            (Some(d), Some(bm)) => {
                let ext: Vec<ExtentRun> = d
                    .runs
                    .iter()
                    .map(|&(l, p, n)| ExtentRun {
                        logical_offset: l as u64,
                        phys_offset: Some(p),
                        len: n as u64,
                    })
                    .collect();
                let total = ext.iter().map(|e| e.len).sum();
                score(bm, &ext, total)
            }
            (Some(_), None) => RecoveryHealth::Unknown,
        };
        if let Some(e) = self.entries.get_mut(idx) {
            e.health = health;
        }
    }

    // ----------------------------------------------------------------------------- FAT

    /// Reads a deleted / orphaned FAT directory: an intact chain if one exists (active
    /// geometry), else the first cluster plus contiguous clusters that still look like
    /// directory content.
    fn recover_fat_dir(&self, gi: usize, first: u32) -> Option<DirData> {
        let geo = self.geo(gi);
        let opts = self.vol.fat_parse_options(&geo, true);
        let cs = geo.cluster_size as usize;
        if gi == 0 {
            if let Some(fat) = self.vol.fat() {
                if fat.is_allocated(first) && !self.is_live_owned(first) {
                    let ch = fat.chain(
                        first,
                        (MAX_DIR_BYTES / u64::from(geo.cluster_size)) as usize,
                    );
                    if ch.end == ChainEnd::End
                        && ch.clusters.iter().all(|&c| !self.is_live_owned(c))
                    {
                        let d = self
                            .vol
                            .read_clusters(&geo, &ch.clusters, MAX_DIR_BYTES)
                            .ok()?;
                        if self.looks_like_fat_dir(&d.bytes, &geo, first) {
                            return Some(d);
                        }
                    }
                }
            }
        }
        let mut acc = self.vol.read_clusters(&geo, &[first], cs as u64).ok()?;
        if !self.looks_like_fat_dir(&acc.bytes, &geo, first) {
            return None;
        }
        let max_bytes = usize::try_from(MAX_DIR_BYTES).unwrap_or(usize::MAX);
        let (_, _, mut ended) = fat_dir::directory_likeness(&acc.bytes, &opts);
        while !ended
            && acc.clusters.len() < MAX_RECOVERED_DIR_CLUSTERS
            && acc.bytes.len() < max_bytes
        {
            let Some(next) = acc.clusters.last().and_then(|c| c.checked_add(1)) else {
                break;
            };
            let Some(off) = geo.cluster_offset(next) else {
                break;
            };
            if !self.is_free(gi, next) || self.seen.contains(&off) {
                break;
            }
            let Ok(d) = self.vol.read_clusters(&geo, &[next], cs as u64) else {
                break;
            };
            if fat_dir::dot_pair(&d.bytes, geo.uses_high_cluster()).is_some() {
                break;
            }
            let (valid, invalid, end) = fat_dir::directory_likeness(&d.bytes, &opts);
            if valid == 0 || invalid > 0 {
                break;
            }
            let base = acc.bytes.len();
            acc.bytes.extend_from_slice(&d.bytes);
            for (rel, phys, len) in d.runs {
                acc.runs.push((base + rel, phys, len));
            }
            acc.clusters.push(next);
            ended = end;
        }
        Some(acc)
    }

    fn looks_like_fat_dir(&self, bytes: &[u8], geo: &Geometry, first: u32) -> bool {
        if let Some(dp) = fat_dir::dot_pair(bytes, geo.uses_high_cluster()) {
            return dp.self_cluster == first;
        }
        let opts = self.vol.fat_parse_options(geo, true);
        let (valid, invalid, end) = fat_dir::directory_likeness(bytes, &opts);
        // An empty directory cluster (end marker first) also qualifies.
        (valid > 0 && invalid <= valid / 4) || (valid == 0 && invalid == 0 && end)
    }

    /// FAT32 deletion may clear the high cluster word; finds the directory's real first
    /// cluster from its `.` entry.
    fn fix_high_word(&self, geo: &Geometry, e: &FatDirEntry) -> Option<u32> {
        if !geo.uses_high_cluster() || e.cluster_high != 0 || geo.max_cluster() <= 0xFFFF {
            return None;
        }
        let read_dot = |c: u32| {
            let off = geo.cluster_offset(c)?;
            let (b, _) = crate::le::read_lenient(self.vol.device().as_ref(), off, 64).ok()?;
            fat_dir::dot_pair(&b, true)
        };
        if read_dot(e.first_cluster).is_some_and(|d| d.self_cluster == e.first_cluster) {
            return None;
        }
        let low = e.first_cluster & 0xFFFF;
        // Cap probes so a huge FAT32 volume with many deleted directories can't
        // trigger thousands of uncancellable random seeks per directory.
        const MAX_HIGH_WORD_PROBES: u32 = 512;
        let max_hi = (geo.max_cluster() >> 16).min(MAX_HIGH_WORD_PROBES);
        for hi in 1..=max_hi {
            if self.opts.is_cancelled() {
                return None;
            }
            let c = (hi << 16) | low;
            if read_dot(c).is_some_and(|d| d.self_cluster == c) {
                return Some(c);
            }
        }
        None
    }

    fn process_fat(&mut self, task: &DirTask) -> Vec<DirTask> {
        let geo = self.geo(task.geo);
        let data = match task.loc {
            DirLoc::Root => match self.vol.read_root() {
                Ok(d) => {
                    let clusters = d.clusters.clone();
                    self.mark_live(&clusters);
                    Some(d)
                }
                Err(e) => {
                    self.warnings.push(format!("root directory: {e}"));
                    None
                }
            },
            DirLoc::FatChain { first } => {
                let clusters = match self.vol.chain_clusters(first, MAX_DIR_BYTES) {
                    Some((c, end)) => {
                        if !matches!(end, ChainEnd::End | ChainEnd::Limit) {
                            self.warnings.push(format!(
                                "{}: directory cluster chain is damaged ({end:?})",
                                task.path
                            ));
                        }
                        c
                    }
                    None => vec![first],
                };
                self.mark_live(&clusters);
                match self.vol.read_clusters(&geo, &clusters, MAX_DIR_BYTES) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        self.warnings.push(format!("{}: {e}", task.path));
                        None
                    }
                }
            }
            // A deleted directory whose first cluster now holds a directory already
            // walked was overwritten.
            DirLoc::FatRecovered { first } if self.cluster_seen(&geo, first) => None,
            DirLoc::FatRecovered { first } => self.recover_fat_dir(task.geo, first),
            DirLoc::Raw { offset, len } => self.vol.read_region(offset, len as usize).ok(),
            _ => None,
        };
        self.dir_health(task, data.as_ref());
        let Some(data) = data else {
            return Vec::new();
        };
        if !self.mark_seen(&geo, &data) && task.loc != DirLoc::Root {
            self.warnings.push(format!(
                "{}: directory clusters already visited (cross-linked or looping directory)",
                if task.path.is_empty() {
                    "/"
                } else {
                    &task.path
                }
            ));
            return Vec::new();
        }
        let mut opts = self.vol.fat_parse_options(&geo, task.deleted);
        if !task.resolvable {
            // Cluster numbers of an unknown geometry cannot be range-checked.
            opts.max_cluster = 0x0FFF_FFF5;
            opts.use_high_cluster = true;
        }
        let parsed = fat_dir::parse_dir(&data.bytes, &opts);
        let mut children = Vec::new();
        for e in &parsed.entries {
            if e.is_dot() {
                continue;
            }
            let Some(id) = data.phys(e.slot_offset) else {
                continue;
            };
            let deleted = task.deleted || e.deleted;
            let source = if task.deleted {
                task.source
            } else if e.deleted {
                EntrySource::DeletedFast
            } else {
                EntrySource::Live
            };
            let name = sanitize(e.name(), &format!("_{id:x}"));
            let path = format!("{}/{}", task.path, name);
            let is_dir = e.is_dir();
            let mut first = e.first_cluster;
            let mut hi_fixed = false;
            if deleted && is_dir && task.resolvable {
                if let Some(c) = self.fix_high_word(&geo, e) {
                    first = c;
                    hi_fixed = true;
                }
            }
            let fs_meta = json!({
                "fs": geo.kind.as_str(),
                "dir_entry_offset": id,
                "lfn_offset": e.lfn_offset.and_then(|o| data.phys(o)),
                "short_name": e.short_name,
                "long_name": e.long_name,
                "attributes": e.attributes,
                "nt_flags": e.nt_flags,
                "first_cluster": first,
                "cluster_high_recovered": hi_fixed,
                "first_char_lost": e.first_char_lost,
                "dos_create": [e.create_date, e.create_time, e.create_10ms],
                "dos_modify": [e.modify_date, e.modify_time],
                "dos_access": e.access_date,
                "timestamps": "local time (no zone recorded)",
                "geometry": self.geo_labels.get(task.geo).cloned().unwrap_or_default(),
            });
            let entry = FsEntry {
                id,
                parent_id: task.id,
                name,
                path: path.clone(),
                kind: if is_dir {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: if is_dir { 0 } else { u64::from(e.size) },
                created: e.created(),
                modified: e.modified(),
                accessed: e.accessed(),
                deleted,
                source,
                health: if deleted {
                    RecoveryHealth::Unknown
                } else {
                    RecoveryHealth::Intact
                },
                extents: Vec::new(),
                fs_meta,
            };
            if is_dir && deleted && task.resolvable && self.adopt_orphan(&geo, first, &entry) {
                continue;
            }
            let Some(index) = self.push(entry) else {
                continue;
            };
            let path = self
                .entries
                .get(index)
                .map(|x| x.path.clone())
                .unwrap_or(path);
            if is_dir {
                if !task.resolvable || !geo.is_valid_cluster(first) {
                    continue;
                }
                if task.depth + 1 > MAX_DEPTH {
                    self.warnings
                        .push(format!("{path}: maximum directory depth reached"));
                    continue;
                }
                let child = DirTask {
                    entry_index: Some(index),
                    id: Some(id),
                    path,
                    loc: if deleted {
                        DirLoc::FatRecovered { first }
                    } else {
                        DirLoc::FatChain { first }
                    },
                    deleted,
                    source,
                    depth: task.depth + 1,
                    geo: task.geo,
                    resolvable: true,
                };
                if deleted && !task.deleted {
                    self.deleted_dirs.push(child);
                } else {
                    children.push(child);
                }
            } else if !deleted {
                self.live_file_extents(index, &geo, first, u64::from(e.size), None);
            } else {
                self.deferred.push(Deferred {
                    index,
                    first,
                    size: u64::from(e.size),
                    valid: u64::from(e.size),
                    geo: task.resolvable.then_some(task.geo),
                    no_fat_chain: false,
                });
            }
        }
        children
    }

    /// Extents of a live file: its FAT chain, or contiguous clusters for exFAT
    /// `NoFatChain` files (`contiguous = Some(true)`).
    fn live_file_extents(
        &mut self,
        index: usize,
        geo: &Geometry,
        first: u32,
        size: u64,
        exfat_contiguous: Option<(bool, u64)>,
    ) {
        if size == 0 || first < 2 {
            return;
        }
        let cs = u64::from(geo.cluster_size);
        let needed = usize::try_from(size.div_ceil(cs)).unwrap_or(usize::MAX);
        let (clusters, how) = match exfat_contiguous {
            Some((true, _)) => (contiguous_clusters(geo, first, needed), "contiguous"),
            _ => match self.vol.fat() {
                Some(fat) => (fat.chain(first, needed).clusters, "fat_chain"),
                None => (contiguous_clusters(geo, first, needed), "contiguous_no_fat"),
            },
        };
        if clusters.len() < needed {
            self.short_chains += 1;
        }
        self.mark_live(&clusters);
        let valid = exfat_contiguous.map_or(size, |(_, v)| v.min(size));
        let extents = extents_for(geo, &clusters, valid);
        if let Some(e) = self.entries.get_mut(index) {
            e.extents = extents;
            set_meta(e, "allocation", json!(how));
            if clusters.len() < needed {
                set_meta(e, "chain_short", json!(true));
            }
        }
    }

    // --------------------------------------------------------------------------- exFAT

    fn recover_ex_dir(&self, first: u32, len: u64, contiguous: bool) -> Option<DirData> {
        let geo = self.geo(0);
        let cs = u64::from(geo.cluster_size);
        let len = len.clamp(cs, MAX_DIR_BYTES);
        let n = usize::try_from(len.div_ceil(cs)).ok()?;
        let clusters = if contiguous {
            contiguous_clusters(&geo, first, n)
        } else {
            match self.vol.fat().map(|f| f.chain(first, n)) {
                Some(ch) if ch.clusters.len() == n => ch.clusters,
                _ => contiguous_clusters(&geo, first, n),
            }
        };
        let d = self.vol.read_clusters(&geo, &clusters, len).ok()?;
        self.looks_like_ex_dir(&d.bytes).then_some(d)
    }

    fn ex_opts(&self, strict: bool) -> exfat_dir::ParseOptions {
        exfat_dir::ParseOptions {
            max_cluster: self.vol.geometry().max_cluster(),
            include_deleted: true,
            strict,
        }
    }

    fn looks_like_ex_dir(&self, bytes: &[u8]) -> bool {
        let p = exfat_dir::parse_dir(bytes, &self.ex_opts(true), self.vol.upcase());
        !p.sets.is_empty() || p.end_offset == Some(0)
    }

    fn recover_ex_orphan(&self, first: u32) -> Option<DirData> {
        let geo = self.geo(0);
        let cs = u64::from(geo.cluster_size);
        let d = self.vol.read_clusters(&geo, &[first], cs).ok()?;
        let p = exfat_dir::parse_dir(&d.bytes, &self.ex_opts(true), self.vol.upcase());
        if p.sets.is_empty() {
            return None;
        }
        let mut acc = d;
        let max_bytes = usize::try_from(MAX_DIR_BYTES).unwrap_or(usize::MAX);
        let mut ended = p.end_offset.is_some();
        while !ended
            && acc.clusters.len() < MAX_RECOVERED_DIR_CLUSTERS
            && acc.bytes.len() < max_bytes
        {
            let Some(next) = acc.clusters.last().and_then(|c| c.checked_add(1)) else {
                break;
            };
            let Some(off) = geo.cluster_offset(next) else {
                break;
            };
            if !self.is_free(0, next) || self.seen.contains(&off) {
                break;
            }
            let Ok(nd) = self.vol.read_clusters(&geo, &[next], cs) else {
                break;
            };
            let p = exfat_dir::parse_dir(&nd.bytes, &self.ex_opts(true), self.vol.upcase());
            if p.sets.is_empty() || p.invalid_slots > p.sets.len() {
                break;
            }
            let base = acc.bytes.len();
            acc.bytes.extend_from_slice(&nd.bytes);
            for (rel, phys, len) in nd.runs {
                acc.runs.push((base + rel, phys, len));
            }
            acc.clusters.push(next);
            ended = p.end_offset.is_some();
        }
        Some(acc)
    }

    fn process_exfat(&mut self, task: &DirTask) -> Vec<DirTask> {
        let geo = self.geo(0);
        let data = match task.loc {
            DirLoc::Root => match self.vol.read_root() {
                Ok(d) => {
                    let c = d.clusters.clone();
                    self.mark_live(&c);
                    Some(d)
                }
                Err(e) => {
                    self.warnings.push(format!("root directory: {e}"));
                    None
                }
            },
            DirLoc::ExStream {
                first,
                len,
                contiguous,
            } => {
                let d = self.vol.read_stream(first, len.max(1), contiguous);
                if let Some(d) = &d {
                    let c = d.clusters.clone();
                    self.mark_live(&c);
                }
                d
            }
            DirLoc::ExRecovered {
                first,
                len,
                contiguous,
            } if !self.cluster_seen(&geo, first) => self.recover_ex_dir(first, len, contiguous),
            DirLoc::ExOrphan { first } if !self.cluster_seen(&geo, first) => {
                self.recover_ex_orphan(first)
            }
            _ => None,
        };
        self.dir_health(task, data.as_ref());
        let Some(data) = data else {
            return Vec::new();
        };
        if !self.mark_seen(&geo, &data) && task.loc != DirLoc::Root {
            self.warnings.push(format!(
                "{}: directory clusters already visited (cross-linked or looping directory)",
                task.path
            ));
            return Vec::new();
        }
        let parsed =
            exfat_dir::parse_dir(&data.bytes, &self.ex_opts(task.deleted), self.vol.upcase());
        let mut children = Vec::new();
        for set in &parsed.sets {
            let Some(id) = data.phys(set.offset) else {
                continue;
            };
            let deleted = task.deleted || set.deleted;
            let source = if task.deleted {
                task.source
            } else if set.deleted {
                EntrySource::DeletedFast
            } else {
                EntrySource::Live
            };
            if let Some(child) = self.exfat_entry(task, &geo, set, id, deleted, source) {
                if deleted && !task.deleted {
                    self.deleted_dirs.push(child);
                } else {
                    children.push(child);
                }
            }
        }
        children
    }

    fn exfat_entry(
        &mut self,
        task: &DirTask,
        geo: &Geometry,
        set: &ExEntrySet,
        id: u64,
        deleted: bool,
        source: EntrySource,
    ) -> Option<DirTask> {
        let name = sanitize(&set.name, &format!("_{id:x}"));
        let path = format!("{}/{}", task.path, name);
        let is_dir = set.is_dir();
        let fs_meta = json!({
            "fs": "exfat",
            "dir_entry_offset": id,
            "attributes": set.attributes,
            "first_cluster": set.first_cluster,
            "no_fat_chain": set.no_fat_chain(),
            "data_length": set.data_length,
            "valid_data_length": set.valid_data_length,
            "set_checksum_valid": set.checksum_ok,
            "name_hash_valid": set.name_hash_ok,
            "create_timestamp": set.create_ts,
            "modify_timestamp": set.modify_ts,
            "access_timestamp": set.access_ts,
            "create_utc_offset_min": exfat_dir::utc_offset_minutes(set.create_utc),
            "modify_utc_offset_min": exfat_dir::utc_offset_minutes(set.modify_utc),
            "access_utc_offset_min": exfat_dir::utc_offset_minutes(set.access_utc),
            "geometry": "active",
        });
        let entry = FsEntry {
            id,
            parent_id: task.id,
            name,
            path: path.clone(),
            kind: if is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: if is_dir { 0 } else { set.data_length },
            created: set.created(),
            modified: set.modified(),
            accessed: set.accessed(),
            deleted,
            source,
            health: if deleted {
                RecoveryHealth::Unknown
            } else {
                RecoveryHealth::Intact
            },
            extents: Vec::new(),
            fs_meta,
        };
        if is_dir && deleted && self.adopt_orphan(geo, set.first_cluster, &entry) {
            return None;
        }
        let index = self.push(entry)?;
        let path = self
            .entries
            .get(index)
            .map(|x| x.path.clone())
            .unwrap_or(path);
        if is_dir {
            if !geo.is_valid_cluster(set.first_cluster) {
                return None;
            }
            if task.depth + 1 > MAX_DEPTH {
                self.warnings
                    .push(format!("{path}: maximum directory depth reached"));
                return None;
            }
            let (first, len, contiguous) = (set.first_cluster, set.data_length, set.no_fat_chain());
            return Some(DirTask {
                entry_index: Some(index),
                id: Some(id),
                path,
                loc: if deleted {
                    DirLoc::ExRecovered {
                        first,
                        len,
                        contiguous,
                    }
                } else {
                    DirLoc::ExStream {
                        first,
                        len,
                        contiguous,
                    }
                },
                deleted,
                source,
                depth: task.depth + 1,
                geo: 0,
                resolvable: true,
            });
        }
        if deleted {
            self.deferred.push(Deferred {
                index,
                first: set.first_cluster,
                size: set.data_length,
                valid: set.valid_data_length,
                geo: Some(0),
                no_fat_chain: set.no_fat_chain(),
            });
        } else {
            self.live_file_extents(
                index,
                geo,
                set.first_cluster,
                set.data_length,
                Some((set.no_fat_chain(), set.valid_data_length)),
            );
        }
        None
    }

    // ------------------------------------------------------------------------ orphans

    /// Adds the synthetic [`ORPHAN_DIR`] entry once.
    pub fn ensure_orphans_dir(&mut self) {
        if self.orphans_created {
            return;
        }
        self.orphans_created = true;
        let name = ORPHAN_DIR.trim_start_matches('/').to_string();
        self.push(FsEntry {
            id: ID_ORPHANS,
            parent_id: None,
            name,
            path: ORPHAN_DIR.to_string(),
            kind: EntryKind::Directory,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            deleted: true,
            source: EntrySource::DeletedOrphan,
            health: RecoveryHealth::Unknown,
            extents: Vec::new(),
            fs_meta: json!({ "synthetic": true }),
        });
    }

    /// Adds a synthetic folder for an orphaned directory and walks it.
    pub fn walk_orphan(
        &mut self,
        name: &str,
        offset: u64,
        loc: DirLoc,
        geo: usize,
        resolvable: bool,
        meta: Value,
    ) -> Result<(), BibFsError> {
        self.ensure_orphans_dir();
        let id = orphan_folder_id(offset);
        let path = format!("{ORPHAN_DIR}/{name}");
        // A placeholder name: the folder's own directory entry may still turn up.
        let mut meta = meta;
        if let Some(m) = meta.as_object_mut() {
            m.insert("synthetic".into(), json!(true));
        }
        let Some(index) = self.push(FsEntry {
            id,
            parent_id: Some(ID_ORPHANS),
            name: name.to_string(),
            path: path.clone(),
            kind: EntryKind::Directory,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            deleted: true,
            source: EntrySource::DeletedOrphan,
            health: RecoveryHealth::Unknown,
            extents: Vec::new(),
            fs_meta: meta,
        }) else {
            return Ok(());
        };
        self.orphan_roots.insert(offset, index);
        self.run(vec![DirTask {
            entry_index: Some(index),
            id: Some(id),
            path,
            loc,
            deleted: true,
            source: EntrySource::DeletedOrphan,
            depth: 1,
            geo,
            resolvable,
        }])
    }

    // ----------------------------------------------------------------------- finalize

    /// Rebuilds extents and health of deleted files.
    pub fn finalize(&mut self) {
        if self.short_chains > 0 {
            self.warnings.push(format!(
                "{} live files have cluster chains shorter than their size",
                self.short_chains
            ));
            self.short_chains = 0;
        }
        let deferred = std::mem::take(&mut self.deferred);
        let exfat = self.vol.geometry().is_exfat();
        for d in deferred {
            let (extents, how, health) = match d.geo {
                None => (Vec::new(), "unknown_geometry", RecoveryHealth::Unknown),
                Some(_) if d.size == 0 => (Vec::new(), "empty", RecoveryHealth::Intact),
                Some(gi) => {
                    let geo = self.geo(gi);
                    let cs = u64::from(geo.cluster_size);
                    let needed = usize::try_from(d.size.div_ceil(cs)).unwrap_or(usize::MAX);
                    let fat = if gi == 0 { self.vol.fat() } else { None };
                    let chain = fat
                        .filter(|_| !d.no_fat_chain)
                        .map(|f| f.chain(d.first, needed))
                        .filter(|ch| {
                            ch.clusters.len() == needed
                                && (ch.end == ChainEnd::End || (exfat && ch.end == ChainEnd::Limit))
                        });
                    let lost_chain = !exfat
                        && chain
                            .as_ref()
                            .is_some_and(|ch| ch.clusters.iter().all(|&c| !self.is_live_owned(c)));
                    let (clusters, how) = match chain {
                        Some(ch) if exfat => (ch.clusters, "fat_chain"),
                        Some(ch) if lost_chain => (ch.clusters, "fat_chain"),
                        _ if d.first >= 2 => {
                            (contiguous_clusters(&geo, d.first, needed), "contiguous")
                        }
                        _ => (Vec::new(), "none"),
                    };
                    let extents = extents_for(&geo, &clusters, d.valid.min(d.size));
                    let health = if how == "fat_chain" && !exfat {
                        // The clusters still carry this file's (orphaned) chain and no
                        // live file uses them.
                        RecoveryHealth::Intact
                    } else if clusters.is_empty() {
                        RecoveryHealth::Overwritten
                    } else {
                        match self.vol.allocation() {
                            Some(bm) => score(bm, &extents, d.valid.min(d.size).max(1)),
                            None => RecoveryHealth::Unknown,
                        }
                    };
                    (extents, how, health)
                }
            };
            if let Some(e) = self.entries.get_mut(d.index) {
                e.extents = extents;
                e.health = health;
                set_meta(e, "allocation", json!(how));
            }
        }
    }
}
