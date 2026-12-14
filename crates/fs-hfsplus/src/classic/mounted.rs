//! [`bib_fs::MountedFs`] for classic HFS volumes.
//!
//! Entry ids follow the HFS+ driver: a CNID; `1 << 63 | create << 32 | cnid` for a
//! deleted item whose CNID now belongs to a different item; `1 << 62 | cnid` for a
//! folder rebuilt from a thread record whose CNID is live elsewhere; `1 << 62` for
//! `/$Orphans`. The root folder (CNID 2) is `/`.
//!
//! * [`ScanMode::FastOnly`]: the live catalog plus deleted folder / file records
//!   surviving in the slack of live catalog leaf nodes
//!   ([`DeletedFast`](EntrySource::DeletedFast)).
//! * Deep modes: also freed catalog / extents-overflow nodes and a sweep of free
//!   allocation blocks for orphaned 512-byte catalog leaf nodes (e.g. the catalog of a
//!   reinitialised disk) ([`DeletedOrphan`](EntrySource::DeletedOrphan)), with lost
//!   `BD` / `H+` / `HX` volume headers reported. The sweep shares the engine's block
//!   sweep when offered ([`MountedFs::scan_with_sweep`]) and streams what it recovers
//!   in incremental flushes while it runs.
//!
//! Classic HFS dates are local time; they are reported as if UTC (as the Finder would
//! show them) and flagged `dates_local` in `fs_meta`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use bib_fs::{
    read_from_extents, score_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep,
    EntryKind, EntrySource, FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence,
    ProbeResult, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver,
    UnlockCredentials, ORPHAN_DIR,
};
use bib_io::BlockDevice;
use serde_json::{json, Map, Value};

use super::{
    parse_record_at, ClassicFile, ClassicFolder, ClassicKey, ClassicLocated, ClassicOverflow,
    ClassicPlausibility, ClassicRecord, ClassicThread, ClassicVolume, Mdb, OverflowMap,
    ATTR_SOFTWARE_LOCK, ATTR_UNMOUNTED, NODE_SIZE,
};
use crate::btree::{BTree, Node, KIND_LEAF};
use crate::bytes::{join, LiveNames};
use crate::catalog::{CNID_ROOT, CNID_ROOT_PARENT};
use crate::fs::{FORK_DATA, FORK_RSRC};
use crate::recover::{header_signature, looks_like_leaf, read_free_space, NodeHunter};
use crate::scan::{
    fork_content, four_cc, gen_id, orphan_entry, place_sig, runs_json, thread_id, ts, Emitter,
    ORPHAN_ID,
};
use crate::volume::{HeaderSource, VolumeHeader, SIG_HFS};
use bib_fs::stream::FlushPolicy;

/// The filesystem kind reported for classic HFS volumes.
pub const CLASSIC_KIND: FilesystemKind = FilesystemKind::Hfs;

/// Longest parent chain followed.
const MAX_CHAIN: usize = 4096;
/// Deepest live folder placed under its real parent; deeper ones hang from
/// `/$Orphans` (the same depth limit recovered folders get).
const MAX_DEPTH: usize = 256;
/// Longest folder path built before re-rooting under `/$Orphans`.
const MAX_PATH_BYTES: usize = 4096;
/// Most lost volume headers reported.
const MAX_LOST_HEADERS: usize = 64;

fn details(loc: &ClassicLocated) -> Value {
    let m = &loc.mdb;
    let t = |s: u32| (s != 0).then(|| bib_fs::time::from_hfs_secs(s)).flatten();
    let mut d = json!({
        "signature": "BD",
        "format": "HFS (Mac OS Standard)",
        "classic_hfs": true,
        "clean_unmount": m.attributes & ATTR_UNMOUNTED != 0,
        "software_lock": m.attributes & ATTR_SOFTWARE_LOCK != 0,
        "file_count": m.file_count,
        "folder_count": m.dir_count,
        "free_blocks": m.free_blocks,
        "total_blocks": m.total_blocks,
        "next_catalog_id": m.next_cnid,
        "write_count": m.write_count,
        "allocation_start_sector": m.alloc_start,
        "bitmap_start_sector": m.vbm_start,
        // Classic HFS dates are local time.
        "create_date_local": t(m.create_date),
        "modify_date_local": t(m.modify_date),
        "backup_date_local": t(m.backup_date),
        "master_directory_block": match loc.source {
            HeaderSource::Primary => json!("primary"),
            HeaderSource::Alternate { offset } => json!({"alternate": offset}),
        },
    });
    if let (Some(obj), Some(e)) = (d.as_object_mut(), &loc.primary_error) {
        obj.insert("primary_mdb_error".into(), json!(e));
    }
    d
}

/// Probe result for a located classic volume.
pub(crate) fn probe_result(loc: &ClassicLocated, confidence: ProbeConfidence) -> ProbeResult {
    let m = &loc.mdb;
    ProbeResult {
        kind: CLASSIC_KIND,
        confidence,
        label: (!m.name.is_empty()).then(|| m.name.clone()),
        uuid: m.volume_id().map(|id| format!("{id:016X}")),
        block_size: m.block_size,
        total_bytes: m.volume_bytes(),
        encrypted: false,
        encryption_info: None,
        details: details(loc),
    }
}

/// Probes `dev` for a classic HFS volume.
pub(crate) fn probe(dev: &dyn BlockDevice) -> Option<ProbeResult> {
    let loc = super::locate(dev)?;
    // A readable catalog header confirms the volume.
    let catalog_ok = ClassicVolume::open_located_dev(dev, &loc);
    let confidence = match (loc.source, catalog_ok) {
        (HeaderSource::Primary, true) => ProbeConfidence::High,
        (HeaderSource::Primary, false) | (HeaderSource::Alternate { .. }, true) => {
            ProbeConfidence::Medium
        }
        (HeaderSource::Alternate { .. }, false) => ProbeConfidence::Low,
    };
    Some(probe_result(&loc, confidence))
}

impl ClassicVolume {
    /// Cheap check that the catalog header node of `loc` is readable (probing).
    fn open_located_dev(dev: &dyn BlockDevice, loc: &ClassicLocated) -> bool {
        let geo = loc.mdb.geometry();
        let Some(first) = loc.mdb.ct_extents.first() else {
            return false;
        };
        let mut head = [0u8; NODE_SIZE];
        if dev
            .read_exact_at(geo.block_phys(u64::from(first.start_block)), &mut head)
            .is_err()
        {
            return false;
        }
        crate::btree::NodeDesc::parse(&head).is_some_and(|d| d.kind == crate::btree::KIND_HEADER)
            && head
                .get(crate::btree::NODE_DESC_SIZE..)
                .and_then(crate::btree::HeaderRec::parse)
                .is_some_and(|h| h.validate().is_ok() && usize::from(h.node_size) == NODE_SIZE)
    }
}

/// An opened classic HFS volume.
pub(crate) struct ClassicMounted {
    vol: ClassicVolume,
    info: ProbeResult,
}

impl ClassicMounted {
    pub(crate) fn new(vol: ClassicVolume) -> Self {
        let confidence = match vol.located().source {
            HeaderSource::Primary => ProbeConfidence::High,
            HeaderSource::Alternate { .. } => ProbeConfidence::Medium,
        };
        let mut info = probe_result(vol.located(), confidence);
        if let Some(obj) = info.details.as_object_mut() {
            let cat = vol.catalog().header;
            obj.insert("catalog_leaf_records".into(), json!(cat.leaf_records));
            obj.insert("catalog_nodes".into(), json!(cat.total_nodes));
            obj.insert("open_warnings".into(), json!(vol.warnings()));
        }
        Self { vol, info }
    }
}

// ------------------------------------------------------------------ live catalog

#[derive(Debug, Clone)]
struct LiveFolder {
    parent: u32,
    name: String,
    rec: ClassicFolder,
    synthesized: bool,
}

#[derive(Debug, Clone)]
struct LiveFile {
    parent: u32,
    name: String,
    rec: ClassicFile,
}

/// Everything one pass over the live catalog leaves learned.
#[derive(Debug, Default)]
struct LiveIndex {
    folders: HashMap<u32, LiveFolder>,
    files: Vec<LiveFile>,
    threads: HashMap<u32, ClassicThread>,
    /// CNID → (creation date, is a folder).
    ids: HashMap<u32, (u32, bool)>,
    leaves: HashSet<u32>,
    warnings: Vec<String>,
}

impl LiveIndex {
    fn load(
        vol: &ClassicVolume,
        rec: &mut Recovered,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<Self, BibFsError> {
        let tree = vol.catalog();
        let plaus = vol.plausibility();
        let mut ix = LiveIndex::default();
        let leaves = tree.leaf_nodes(&mut ix.warnings);
        let total = leaves.len() as u64;
        for (i, &n) in leaves.iter().enumerate() {
            if i % 64 == 0 {
                opts.check_cancelled()?;
                em.progress("catalog", i as u64, total);
            }
            ix.leaves.insert(n);
            let bytes = match tree.read_node(n) {
                Ok(b) => b,
                Err(e) => {
                    ix.warnings.push(format!("catalog node {n}: {e}"));
                    continue;
                }
            };
            let node = match Node::parse(&bytes) {
                Ok(x) if x.desc.kind == KIND_LEAF => x,
                Ok(_) => continue,
                Err(e) => {
                    ix.warnings.push(format!("catalog node {n}: {e}"));
                    continue;
                }
            };
            for r in 0..node.len() {
                let Some((key, record, _)) =
                    node.record(r).and_then(|b| parse_record_at(b, 0, false))
                else {
                    ix.warnings
                        .push(format!("catalog node {n}: unreadable record {r}"));
                    continue;
                };
                ix.add(key, record);
            }
            let (_, slack) = node.slack();
            rec.carve_slack(
                slack,
                &plaus,
                EntrySource::DeletedFast,
                &format!("catalog node {n} slack"),
            );
        }
        em.progress("catalog", total, total);
        ix.synthesize_from_threads();
        Ok(ix)
    }

    fn add(&mut self, key: ClassicKey, record: ClassicRecord) {
        match record {
            ClassicRecord::Folder(f) => {
                let cnid = f.folder_id;
                if cnid < CNID_ROOT || (key.parent_id == CNID_ROOT_PARENT) != (cnid == CNID_ROOT) {
                    return;
                }
                self.ids.insert(cnid, (f.create, true));
                self.folders.insert(
                    cnid,
                    LiveFolder {
                        parent: key.parent_id,
                        name: key.display_name(),
                        rec: f,
                        synthesized: false,
                    },
                );
            }
            ClassicRecord::File(f) => {
                if f.file_id < CNID_ROOT {
                    return;
                }
                self.ids.insert(f.file_id, (f.create, false));
                self.files.push(LiveFile {
                    parent: key.parent_id,
                    name: key.display_name(),
                    rec: f,
                });
            }
            ClassicRecord::Thread(t) => {
                if t.folder {
                    self.threads.insert(key.parent_id, t);
                }
            }
        }
    }

    /// Folders referenced as parents but missing (damaged node) are rebuilt from their
    /// thread records.
    fn synthesize_from_threads(&mut self) {
        let mut work: Vec<u32> = self
            .files
            .iter()
            .map(|f| f.parent)
            .chain(self.folders.values().map(|f| f.parent))
            .collect();
        let mut steps = 0usize;
        while let Some(p) = work.pop() {
            steps += 1;
            if steps > 1 << 20 {
                break;
            }
            if p < CNID_ROOT || self.folders.contains_key(&p) {
                continue;
            }
            let Some(t) = self.threads.get(&p) else {
                continue;
            };
            let parent = t.parent_id;
            self.folders.insert(
                p,
                LiveFolder {
                    parent,
                    name: super::decode_mac_roman(&t.name),
                    rec: ClassicFolder {
                        folder_id: p,
                        ..ClassicFolder::default()
                    },
                    synthesized: true,
                },
            );
            self.warnings.push(format!(
                "folder record of CNID {p} missing; rebuilt from its thread record"
            ));
            work.push(parent);
        }
    }

    fn is_folder(&self, c: u32) -> bool {
        c == CNID_ROOT || self.folders.contains_key(&c)
    }
}

/// Paths of live folders.
#[derive(Debug, Default)]
struct LivePaths {
    /// CNID → (path, id of the entry it hangs from, depth below `/`).
    memo: HashMap<u32, (String, u64, usize)>,
    /// CNID → the name it is emitted under (`name~id` on a collision).
    names: HashMap<u32, String>,
    live: LiveNames,
    orphan_used: bool,
}

impl LivePaths {
    /// `(path, parent id)` of live folder `cnid` (`None` if unknown or the root).
    ///
    /// A folder deeper than [`MAX_DEPTH`] or whose path would exceed
    /// [`MAX_PATH_BYTES`] is re-rooted under `/$Orphans` (as recovered folders are),
    /// so a crafted chain of nested folders cannot grow path strings, and the memory
    /// they hold, quadratically.
    fn place(&mut self, ix: &LiveIndex, cnid: u32) -> Option<(String, u64)> {
        if cnid == CNID_ROOT || !ix.folders.contains_key(&cnid) {
            return None;
        }
        if let Some(p) = self.memo.get(&cnid) {
            return Some((p.0.clone(), p.1));
        }
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = cnid;
        let (mut base, mut base_id, mut base_depth) = loop {
            if cur == CNID_ROOT {
                break ("/".to_string(), u64::from(CNID_ROOT), 0);
            }
            if let Some(p) = self.memo.get(&cur) {
                break (p.0.clone(), u64::from(cur), p.2);
            }
            let Some(f) = ix.folders.get(&cur) else {
                self.orphan_used = true;
                break (ORPHAN_DIR.to_string(), ORPHAN_ID, 1);
            };
            if !seen.insert(cur) || chain.len() > MAX_CHAIN {
                self.orphan_used = true;
                break (ORPHAN_DIR.to_string(), ORPHAN_ID, 1);
            }
            chain.push(cur);
            cur = f.parent;
        };
        for c in chain.into_iter().rev() {
            let Some(f) = ix.folders.get(&c) else { break };
            if base_depth >= MAX_DEPTH || base.len() + 1 + f.name.len() > MAX_PATH_BYTES {
                self.orphan_used = true;
                base = ORPHAN_DIR.to_string();
                base_id = ORPHAN_ID;
                base_depth = 1;
            }
            let (name, path) = self.live.claim(&base, &f.name, u64::from(c));
            self.names.insert(c, name);
            self.memo.insert(c, (path.clone(), base_id, base_depth + 1));
            base = path;
            base_id = u64::from(c);
            base_depth += 1;
        }
        self.memo.get(&cnid).map(|p| (p.0.clone(), p.1))
    }

    /// Path of live folder `cnid` (the root is `/`).
    fn folder(&mut self, ix: &LiveIndex, cnid: u32) -> Option<String> {
        if cnid == CNID_ROOT {
            return Some("/".into());
        }
        self.place(ix, cnid).map(|p| p.0)
    }

    /// The name placed folder `cnid` is emitted under.
    fn name<'a>(&'a self, ix: &'a LiveIndex, cnid: u32) -> Option<&'a str> {
        self.names
            .get(&cnid)
            .or_else(|| ix.folders.get(&cnid).map(|f| &f.name))
            .map(String::as_str)
    }

    /// `(path, id)` of a child's parent folder.
    fn parent(&mut self, ix: &LiveIndex, parent: u32) -> (String, u64) {
        match self.folder(ix, parent) {
            Some(p) => (p, u64::from(parent)),
            None => {
                self.orphan_used = true;
                (ORPHAN_DIR.into(), ORPHAN_ID)
            }
        }
    }
}

// ------------------------------------------------------------------ entries

struct Ctx<'a> {
    vol: &'a ClassicVolume,
    ix: &'a LiveIndex,
    bitmap: Option<&'a BlockBitmap>,
}

struct Args {
    id: u64,
    parent_id: Option<u64>,
    parent_cnid: u32,
    name: String,
    path: String,
    deleted: bool,
    source: EntrySource,
    extra: Vec<(&'static str, Value)>,
}

fn folder_entry(a: Args, f: &ClassicFolder) -> FsEntry {
    let mut m = Map::new();
    m.insert("cnid".into(), json!(f.folder_id));
    m.insert("parent_cnid".into(), json!(a.parent_cnid));
    m.insert("valence".into(), json!(f.valence));
    m.insert("flags".into(), json!(f.flags));
    m.insert("finder_flags".into(), json!(f.finder_flags));
    m.insert("create_hfs".into(), json!(f.create));
    m.insert("dates_local".into(), json!(true));
    for (k, v) in a.extra {
        m.insert(k.into(), v);
    }
    FsEntry {
        id: a.id,
        parent_id: a.parent_id,
        name: a.name,
        path: a.path,
        kind: EntryKind::Directory,
        size: 0,
        created: ts(f.create),
        modified: ts(f.modify),
        accessed: None,
        deleted: a.deleted,
        source: a.source,
        health: RecoveryHealth::Intact,
        extents: Vec::new(),
        fs_meta: Value::Object(m),
    }
}

fn file_entry(
    ctx: &Ctx<'_>,
    a: Args,
    f: &ClassicFile,
    use_live: bool,
    rec: Option<&Recovered>,
) -> FsEntry {
    let vol = ctx.vol;
    let extra = |fork: u8| rec.and_then(|r| r.overflow.get(&(f.file_id, fork)));
    let (runs, incomplete) =
        vol.fork_runs(f.file_id, FORK_DATA, &f.data, use_live, extra(FORK_DATA));
    let mut m = Map::new();
    m.insert("cnid".into(), json!(f.file_id));
    m.insert("parent_cnid".into(), json!(a.parent_cnid));
    m.insert("file_type".into(), four_cc(f.file_type));
    m.insert("creator".into(), four_cc(f.creator));
    m.insert("finder_flags".into(), json!(f.finder_flags));
    m.insert("flags".into(), json!(f.flags));
    m.insert("locked".into(), json!(f.flags & 1 != 0));
    m.insert("create_hfs".into(), json!(f.create));
    m.insert("dates_local".into(), json!(true));
    if f.rsrc.logical > 0 {
        let (rruns, rinc) =
            vol.fork_runs(f.file_id, FORK_RSRC, &f.rsrc, use_live, extra(FORK_RSRC));
        m.insert("rsrc_size".into(), json!(f.rsrc.logical));
        m.insert("rsrc_extents".into(), runs_json(&rruns));
        if rinc {
            m.insert("rsrc_extents_incomplete".into(), json!(true));
        }
    }
    if incomplete {
        m.insert("extents_incomplete".into(), json!(true));
    }
    let size = u64::from(f.data.logical);
    let health = if !a.deleted || size == 0 {
        RecoveryHealth::Intact
    } else {
        ctx.bitmap
            .map(|bm| score_extents(bm, &runs))
            .unwrap_or_default()
    };
    for (k, v) in a.extra {
        m.insert(k.into(), v);
    }
    FsEntry {
        id: a.id,
        parent_id: a.parent_id,
        name: a.name,
        path: a.path,
        kind: EntryKind::File,
        size,
        created: ts(f.create),
        modified: ts(f.modify),
        accessed: None,
        deleted: a.deleted,
        source: a.source,
        health,
        extents: runs,
        fs_meta: Value::Object(m),
    }
}

fn root_entry(ix: &LiveIndex, label: Option<&str>) -> FsEntry {
    let rec = ix
        .folders
        .get(&CNID_ROOT)
        .map(|f| f.rec.clone())
        .unwrap_or_default();
    let mut extra = Vec::new();
    if let Some(l) = label {
        extra.push(("volume_name", json!(l)));
    }
    folder_entry(
        Args {
            id: u64::from(CNID_ROOT),
            parent_id: None,
            parent_cnid: CNID_ROOT_PARENT,
            name: String::new(),
            path: "/".into(),
            deleted: false,
            source: EntrySource::Live,
            extra,
        },
        &ClassicFolder {
            folder_id: CNID_ROOT,
            ..rec
        },
    )
}

fn emit_live(
    ctx: &Ctx<'_>,
    paths: &mut LivePaths,
    label: Option<&str>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let ix = ctx.ix;
    em.push(root_entry(ix, label), opts)?;
    // Real folder records before ones rebuilt from thread records, then by CNID: when
    // two folders collide on one path, the plain name goes to the same one every scan.
    let mut order: Vec<(bool, u32)> = ix
        .folders
        .iter()
        .map(|(c, f)| (f.synthesized, *c))
        .collect();
    order.sort_unstable();
    let mut placed: Vec<(usize, String, u32, u64)> = Vec::new();
    for (_, c) in order {
        if c == CNID_ROOT {
            continue;
        }
        if let Some((p, pid)) = paths.place(ix, c) {
            placed.push((p.matches('/').count(), p, c, pid));
        }
    }
    let file_orphans = ix.files.iter().any(|f| !ix.is_folder(f.parent));
    if paths.orphan_used || file_orphans {
        em.push(orphan_entry(), opts)?;
    }
    placed.sort();
    for (_, path, c, parent_id) in placed {
        let Some(f) = ix.folders.get(&c) else {
            continue;
        };
        let mut extra = Vec::new();
        if f.synthesized {
            extra.push(("from_thread", json!(true)));
        }
        em.push(
            folder_entry(
                Args {
                    id: u64::from(c),
                    parent_id: Some(parent_id),
                    parent_cnid: f.parent,
                    name: paths.name(ix, c).unwrap_or(&f.name).to_string(),
                    path,
                    deleted: false,
                    source: EntrySource::Live,
                    extra,
                },
                &f.rec,
            ),
            opts,
        )?;
    }
    let total = ix.files.len() as u64;
    for (i, f) in ix.files.iter().enumerate() {
        if i % 1024 == 0 {
            em.progress("files", i as u64, total);
        }
        let (pp, pid) = paths.parent(ix, f.parent);
        let id = u64::from(f.rec.file_id);
        let (name, path) = paths.live.claim(&pp, &f.name, id);
        let e = file_entry(
            ctx,
            Args {
                id,
                parent_id: Some(pid),
                parent_cnid: f.parent,
                name,
                path,
                deleted: false,
                source: EntrySource::Live,
                extra: Vec::new(),
            },
            &f.rec,
            true,
            None,
        );
        em.push(e, opts)?;
    }
    em.flush();
    Ok(())
}

// ------------------------------------------------------------------ recovery

/// A folder or file record found outside the live tree.
#[derive(Debug, Clone)]
struct Found {
    key: ClassicKey,
    rec: ClassicRecord,
    source: EntrySource,
    origin: String,
}

impl Found {
    fn rank(&self) -> (u32, u8) {
        let src = match self.source {
            EntrySource::DeletedOrphan => 2,
            EntrySource::DeletedFast => 1,
            _ => 0,
        };
        (self.rec.newest(), src)
    }
}

/// Everything recovered so far.
#[derive(Debug, Default)]
struct Recovered {
    /// Best copy of each item by `(cnid, create date)`.
    items: HashMap<(u32, u32), Found>,
    threads: HashMap<u32, ClassicThread>,
    overflow: OverflowMap,
}

impl Recovered {
    fn add_record(
        &mut self,
        key: ClassicKey,
        rec: ClassicRecord,
        p: &ClassicPlausibility,
        source: EntrySource,
        origin: &str,
    ) -> usize {
        if !p.record_ok(&key, &rec) {
            return 0;
        }
        match rec {
            ClassicRecord::Thread(t) => {
                self.threads.entry(key.parent_id).or_insert(t);
                0
            }
            rec => {
                let k = (rec.cnid().unwrap_or(0), rec.create_date());
                let f = Found {
                    key,
                    rec,
                    source,
                    origin: origin.to_string(),
                };
                match self.items.get(&k) {
                    Some(old) if old.rank() >= f.rank() => 0,
                    _ => {
                        self.items.insert(k, f);
                        1
                    }
                }
            }
        }
    }

    /// Carves catalog records from unused bytes at every 2-byte offset.
    fn carve_slack(
        &mut self,
        slack: &[u8],
        p: &ClassicPlausibility,
        source: EntrySource,
        origin: &str,
    ) -> usize {
        let mut n = 0;
        let mut off = 0usize;
        while off + 8 < slack.len() {
            match parse_record_at(slack, off, true) {
                Some((key, rec, len)) if len <= slack.len() - off && p.record_ok(&key, &rec) => {
                    n += self.add_record(key, rec, p, source, origin);
                    off += len.max(2);
                }
                _ => off += 2,
            }
        }
        n
    }

    /// Adds the records of one classic leaf node (catalog or extents overflow) and
    /// carves its slack. Returns the records added (0: not a classic leaf).
    fn add_node(
        &mut self,
        bytes: &[u8],
        p: &ClassicPlausibility,
        source: EntrySource,
        origin: &str,
    ) -> usize {
        let Ok(node) = Node::parse(bytes) else {
            return 0;
        };
        if node.desc.kind != KIND_LEAF || node.desc.height != 1 || node.is_empty() {
            return 0;
        }
        let n = node.len();
        let (mut cat, mut ext) = (0usize, 0usize);
        for i in 0..n {
            let Some(r) = node.record(i) else { continue };
            if parse_record_at(r, 0, true).is_some_and(|(_, _, len)| len <= r.len() + 1) {
                cat += 1;
            } else if r.len() == 20 && ClassicOverflow::parse(r).is_some() {
                ext += 1;
            }
        }
        let need = n.div_ceil(2).max(1);
        let mut added = 0;
        if cat >= need {
            for i in 0..n {
                let Some((key, rec, _)) = node.record(i).and_then(|r| parse_record_at(r, 0, true))
                else {
                    continue;
                };
                // Threads count too: they name folders whose records are gone.
                if matches!(rec, ClassicRecord::Thread(_)) && p.record_ok(&key, &rec) {
                    added += 1;
                }
                added += self.add_record(key, rec, p, source, origin);
            }
            let (_, slack) = node.slack();
            added += self.carve_slack(slack, p, source, origin);
        } else if ext >= need {
            for i in 0..n {
                let Some(r) = node.record(i).and_then(ClassicOverflow::parse) else {
                    continue;
                };
                if r.extents.iter().all(|e| {
                    u64::from(e.start_block) + u64::from(e.block_count) <= u64::from(p.total_blocks)
                }) {
                    self.overflow
                        .entry((r.file_id, r.fork_type))
                        .or_default()
                        .entry(r.start_block)
                        .or_insert(r.extents);
                    added += 1;
                }
            }
        }
        added
    }
}

/// A recovered folder (or one rebuilt from a thread record).
#[derive(Debug, Clone)]
struct DelFolder {
    id: u64,
    parent: u32,
    name: String,
    rec: ClassicFolder,
    source: EntrySource,
    origin: String,
    from_thread: bool,
    old_gen: bool,
}

/// Places recovered folders under live or recovered parents.
struct DelPlacer<'a> {
    ix: &'a LiveIndex,
    dfolders: &'a HashMap<u32, DelFolder>,
    memo: HashMap<u32, (String, u64)>,
    visiting: HashSet<u32>,
    live_needed: Vec<u32>,
    orphan: bool,
}

impl DelPlacer<'_> {
    fn place(&mut self, paths: &mut LivePaths, c: u32, depth: usize) -> (String, u64) {
        if let Some(x) = self.memo.get(&c) {
            return x.clone();
        }
        let Some(df) = self.dfolders.get(&c) else {
            self.orphan = true;
            return (ORPHAN_DIR.into(), ORPHAN_ID);
        };
        let (parent, name, old_gen) = (df.parent, df.name.clone(), df.old_gen);
        self.visiting.insert(c);
        let (pp, pid) = self.parent(paths, parent, old_gen, depth + 1);
        self.visiting.remove(&c);
        let out = (join(&pp, &name), pid);
        self.memo.insert(c, out.clone());
        out
    }

    fn parent(
        &mut self,
        paths: &mut LivePaths,
        p: u32,
        old_gen: bool,
        depth: usize,
    ) -> (String, u64) {
        if p == CNID_ROOT {
            return ("/".into(), u64::from(CNID_ROOT));
        }
        if depth > MAX_DEPTH {
            self.orphan = true;
            return (ORPHAN_DIR.into(), ORPHAN_ID);
        }
        let live = self.ix.folders.contains_key(&p);
        let dead = self.dfolders.contains_key(&p);
        let use_dead = dead && (old_gen || !live);
        if use_dead {
            if self.visiting.contains(&p) {
                self.orphan = true;
                return (ORPHAN_DIR.into(), ORPHAN_ID);
            }
            let (path, _) = self.place(paths, p, depth);
            let id = self.dfolders.get(&p).map_or(ORPHAN_ID, |d| d.id);
            return (path, id);
        }
        if live {
            if let Some(path) = paths.folder(self.ix, p) {
                self.live_needed.push(p);
                return (path, u64::from(p));
            }
        }
        self.orphan = true;
        (ORPHAN_DIR.into(), ORPHAN_ID)
    }
}

/// Emits (or re-emits, when their placement improved) the recovered items, with the
/// live ancestors and `/$Orphans` they need.
fn emit_recovered(
    ctx: &Ctx<'_>,
    rec: &Recovered,
    paths: &mut LivePaths,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let ix = ctx.ix;
    let next_cnid = ctx.vol.mdb().next_cnid;
    struct Del<'a> {
        id: u64,
        found: &'a Found,
        old_gen: bool,
    }
    let mut dels: Vec<Del<'_>> = Vec::new();
    for f in rec.items.values() {
        let Some(cnid) = f.rec.cnid() else { continue };
        if cnid == CNID_ROOT {
            continue;
        }
        let create = f.rec.create_date();
        let folder = matches!(f.rec, ClassicRecord::Folder(_));
        let distinct = match ix.ids.get(&cnid) {
            Some(&c) if c == (create, folder) => continue, // a stale copy of a live item
            Some(_) => true,
            None => false,
        };
        dels.push(Del {
            id: if distinct {
                gen_id(cnid, create)
            } else {
                u64::from(cnid)
            },
            found: f,
            old_gen: distinct || cnid >= next_cnid,
        });
    }
    if dels.is_empty() {
        return Ok(());
    }
    dels.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| b.found.rank().cmp(&a.found.rank()))
            .then_with(|| a.found.key.name.cmp(&b.found.key.name))
            .then_with(|| a.found.key.parent_id.cmp(&b.found.key.parent_id))
    });
    dels.dedup_by_key(|d| d.id);
    em.begin_pass();
    let mut dfolders: HashMap<u32, DelFolder> = HashMap::new();
    for d in &dels {
        if let ClassicRecord::Folder(fr) = &d.found.rec {
            let df = DelFolder {
                id: d.id,
                parent: d.found.key.parent_id,
                name: d.found.key.display_name(),
                rec: fr.clone(),
                source: d.found.source,
                origin: d.found.origin.clone(),
                from_thread: false,
                old_gen: d.old_gen,
            };
            match dfolders.get(&fr.folder_id) {
                Some(old) if !old.old_gen || d.old_gen => {}
                _ => {
                    dfolders.insert(fr.folder_id, df);
                }
            }
        }
    }
    // Parents known only through thread records.
    let mut work: Vec<u32> = dels.iter().map(|d| d.found.key.parent_id).collect();
    let mut steps = 0usize;
    while let Some(p) = work.pop() {
        steps += 1;
        if steps > 1 << 20 {
            break;
        }
        if p < CNID_ROOT || ix.is_folder(p) || dfolders.contains_key(&p) {
            continue;
        }
        let Some(t) = rec.threads.get(&p).or_else(|| ix.threads.get(&p)) else {
            continue;
        };
        dfolders.insert(
            p,
            DelFolder {
                id: if ix.ids.contains_key(&p) {
                    thread_id(p)
                } else {
                    u64::from(p)
                },
                parent: t.parent_id,
                name: super::decode_mac_roman(&t.name),
                rec: ClassicFolder {
                    folder_id: p,
                    ..ClassicFolder::default()
                },
                source: EntrySource::DeletedOrphan,
                origin: "thread record".into(),
                from_thread: true,
                old_gen: false,
            },
        );
        work.push(t.parent_id);
    }
    let mut placer = DelPlacer {
        ix,
        dfolders: &dfolders,
        memo: HashMap::new(),
        visiting: HashSet::new(),
        live_needed: Vec::new(),
        orphan: false,
    };
    let mut folder_out: Vec<(usize, String, u32, u64)> = Vec::new();
    for &c in dfolders.keys() {
        let (path, pid) = placer.place(paths, c, 0);
        folder_out.push((path.matches('/').count(), path, c, pid));
    }
    let mut file_out: Vec<(String, u64, &Del<'_>)> = Vec::new();
    for d in &dels {
        if let ClassicRecord::File(_) = d.found.rec {
            let (pp, pid) = placer.parent(paths, d.found.key.parent_id, d.old_gen, 0);
            file_out.push((join(&pp, &d.found.key.display_name()), pid, d));
        }
    }
    if !em.emitted(u64::from(CNID_ROOT)) {
        em.push(root_entry(ix, ctx.vol.volume_name().as_deref()), opts)?;
    }
    let orphan_needed = placer.orphan || paths.orphan_used;
    let live_needed = std::mem::take(&mut placer.live_needed);
    // Live ancestors (when live entries were not emitted).
    let mut chain: Vec<(usize, String, u32, u64)> = Vec::new();
    let mut in_chain: HashSet<u32> = HashSet::new();
    for c in live_needed {
        let mut cur = c;
        let mut steps = 0;
        while cur != CNID_ROOT && steps < MAX_CHAIN {
            steps += 1;
            let Some(f) = ix.folders.get(&cur) else { break };
            if em.emitted(u64::from(cur)) || !in_chain.insert(cur) {
                break;
            }
            let Some((p, pid)) = paths.place(ix, cur) else {
                break;
            };
            chain.push((p.matches('/').count(), p, cur, pid));
            cur = f.parent;
        }
    }
    if (orphan_needed || paths.orphan_used) && !em.emitted(ORPHAN_ID) {
        em.push(orphan_entry(), opts)?;
    }
    chain.sort();
    for (_, path, c, parent_id) in chain {
        let Some(f) = ix.folders.get(&c) else {
            continue;
        };
        em.push(
            folder_entry(
                Args {
                    id: u64::from(c),
                    parent_id: Some(parent_id),
                    parent_cnid: f.parent,
                    name: paths.name(ix, c).unwrap_or(&f.name).to_string(),
                    path,
                    deleted: false,
                    source: EntrySource::Live,
                    extra: Vec::new(),
                },
                &f.rec,
            ),
            opts,
        )?;
    }
    folder_out.sort();
    for (_, path, c, pid) in folder_out {
        let Some(df) = dfolders.get(&c) else { continue };
        if em.is_current(df.id, &place_sig(&path, Some(pid), df.from_thread, 0)) {
            continue;
        }
        let mut extra = vec![("origin", json!(df.origin))];
        if df.from_thread {
            extra.push(("from_thread", json!(true)));
            extra.push(("synthetic", json!(true)));
        }
        if df.old_gen {
            extra.push(("earlier_generation", json!(true)));
        }
        em.push(
            folder_entry(
                Args {
                    id: df.id,
                    parent_id: Some(pid),
                    parent_cnid: df.parent,
                    name: df.name.clone(),
                    path,
                    deleted: true,
                    source: df.source,
                    extra,
                },
                &df.rec,
            ),
            opts,
        )?;
    }
    for (path, pid, d) in file_out {
        let ClassicRecord::File(fr) = &d.found.rec else {
            continue;
        };
        // Content fingerprint: fork sizes and extents, the record's recency, and every
        // recovered overflow extent, so a fuller copy re-sends an early placeholder.
        let overflow: Vec<u64> = [FORK_DATA, FORK_RSRC]
            .iter()
            .flat_map(|&k| rec.overflow.get(&(fr.file_id, k)).into_iter().flatten())
            .flat_map(|(start, ext)| {
                std::iter::once(u64::from(*start)).chain(
                    ext.iter()
                        .map(|e| u64::from(e.start_block) << 32 | u64::from(e.block_count)),
                )
            })
            .collect();
        let content = fork_content(
            [
                (u64::from(fr.data.logical), &fr.data.extents[..]),
                (u64::from(fr.rsrc.logical), &fr.rsrc.extents[..]),
            ],
            u64::from(d.found.rec.newest()),
            bib_io::bytes::fnv64_words(&overflow),
        );
        if em.is_current(d.id, &place_sig(&path, Some(pid), false, content)) {
            continue;
        }
        let mut extra = vec![("origin", json!(d.found.origin))];
        if d.old_gen {
            extra.push(("earlier_generation", json!(true)));
        }
        let e = file_entry(
            ctx,
            Args {
                id: d.id,
                parent_id: Some(pid),
                parent_cnid: d.found.key.parent_id,
                name: d.found.key.display_name(),
                path,
                deleted: true,
                source: d.found.source,
                extra,
            },
            fr,
            d.id == u64::from(fr.file_id),
            Some(rec),
        );
        em.push_extra(e, content, opts)?;
    }
    em.flush();
    Ok(())
}

// ------------------------------------------------------------------ free-space sweep

/// Inspects free allocation blocks for orphaned classic catalog / extents leaf nodes
/// and lost volume headers, flushing what it recovers incrementally.
struct Hunt<'a, 'e> {
    ctx: &'a Ctx<'a>,
    hunter: NodeHunter<'a>,
    plaus: ClassicPlausibility,
    rec: &'a mut Recovered,
    paths: &'a mut LivePaths,
    em: &'a mut Emitter<'e>,
    opts: &'a ScanOptions,
    policy: FlushPolicy,
    pending_nodes: usize,
    nodes_found: usize,
    lost: Vec<String>,
    lost_seen: HashSet<u64>,
    reported: usize,
    /// First mid-sweep flush failure (other than cancellation), reported at the end.
    error: Option<BibFsError>,
}

impl Hunt<'_, '_> {
    fn inspect(&mut self, offset: u64, data: &[u8]) {
        let Self {
            hunter,
            plaus,
            rec,
            pending_nodes,
            nodes_found,
            lost,
            lost_seen,
            ..
        } = self;
        let mut found = |pos: u64, bytes: &[u8]| -> Option<usize> {
            if looks_like_leaf(bytes) {
                let node = bytes.get(..NODE_SIZE)?;
                let origin = format!("free space @{pos}");
                if rec.add_node(node, plaus, EntrySource::DeletedOrphan, &origin) > 0 {
                    *pending_nodes += 1;
                    *nodes_found += 1;
                    return Some(NODE_SIZE);
                }
                return None;
            }
            if lost.len() < MAX_LOST_HEADERS && lost_seen.insert(pos) {
                if let Some(msg) = lost_header(pos, bytes) {
                    lost.push(msg);
                }
            }
            None
        };
        hunter.feed(offset, data, &mut found);
    }

    fn finish(&mut self) {
        let Self {
            hunter,
            plaus,
            rec,
            pending_nodes,
            nodes_found,
            ..
        } = self;
        hunter.finish(&mut |pos, bytes| {
            let node = bytes.get(..NODE_SIZE)?;
            if looks_like_leaf(node)
                && rec.add_node(
                    node,
                    plaus,
                    EntrySource::DeletedOrphan,
                    &format!("free space @{pos}"),
                ) > 0
            {
                *pending_nodes += 1;
                *nodes_found += 1;
            }
            None
        });
    }

    /// Sends what is due (everything with `force`).
    fn flush(&mut self, force: bool, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.policy.add(std::mem::take(&mut self.pending_nodes));
        let new_lost = self.lost.len() > self.reported;
        if !force && !new_lost && !self.policy.due(self.nodes_found) {
            return Ok(());
        }
        for w in self.lost.iter().skip(self.reported) {
            self.em.warn(w.clone());
        }
        self.reported = self.lost.len();
        let mut result = Ok(());
        if self.policy.pending() > 0 {
            result = emit_recovered(self.ctx, self.rec, self.paths, opts, self.em);
        }
        self.policy.flushed();
        result
    }
}

impl SweepObserver for Hunt<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.error.is_none() {
            let opts = self.opts;
            match self.flush(false, opts) {
                Ok(()) | Err(BibFsError::Cancelled) => {}
                Err(e) => self.error = Some(e),
            }
        }
    }
}

/// Describes a lost volume header found in free space at `pos`.
pub(crate) fn lost_header(pos: u64, bytes: &[u8]) -> Option<String> {
    let start = pos.checked_sub(1024)?;
    match header_signature(bytes)? {
        SIG_HFS => {
            let m = Mdb::parse(bytes)?;
            if m.is_wrapper() {
                (m.block_size != 0 && m.block_size % 512 == 0).then(|| {
                    format!(
                        "lost HFS wrapper master directory block at byte {pos} (volume start {start}, name {:?})",
                        m.name
                    )
                })
            } else {
                m.validate(0).ok().map(|()| {
                    format!(
                        "lost HFS master directory block at byte {pos} (volume start {start}, name {:?}, {} blocks of {} bytes)",
                        m.name, m.total_blocks, m.block_size
                    )
                })
            }
        }
        _ => {
            let h = VolumeHeader::parse(bytes)?;
            h.validate(0).ok().map(|()| {
                format!(
                    "lost HFS+ volume header at byte {pos} (volume start {start}, {} blocks of {} bytes)",
                    h.total_blocks, h.block_size
                )
            })
        }
    }
}

// ------------------------------------------------------------------ scan

impl ClassicMounted {
    /// Leaf-looking nodes of `tree` that the live tree does not reach.
    fn sweep_tree(
        &self,
        tree: &BTree,
        live: Option<&HashSet<u32>>,
        what: &str,
        rec: &mut Recovered,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let own;
        let live = match live {
            Some(l) => l,
            None => {
                let mut w = Vec::new();
                own = tree
                    .leaf_nodes(&mut w)
                    .into_iter()
                    .collect::<HashSet<u32>>();
                &own
            }
        };
        let p = self.vol.plausibility();
        let slots = tree.node_slots();
        let mut next = 1u32;
        // Holes in the tree file hold no nodes.
        while let Some(n) = tree.next_mapped_node(next) {
            next = n.saturating_add(1);
            if n % 256 == 0 {
                opts.check_cancelled()?;
                em.progress("free b-tree nodes", u64::from(n), u64::from(slots));
            }
            if live.contains(&n) {
                continue;
            }
            let Ok(bytes) = tree.read_node(n) else {
                continue;
            };
            if looks_like_leaf(&bytes) {
                rec.add_node(
                    &bytes,
                    &p,
                    EntrySource::DeletedOrphan,
                    &format!("{what} free node {n}"),
                );
            }
        }
        Ok(())
    }

    fn scan_inner(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if let Some(h) = &opts.history_id {
            return Err(BibFsError::NotFound(format!(
                "history point {h:?} (classic HFS keeps no history)"
            )));
        }
        let vol = &self.vol;
        let mut em = Emitter::new(emit);
        em.phase("catalog");
        for w in vol.warnings() {
            em.warn(w.clone());
        }
        let mut rec = Recovered::default();
        let ix = LiveIndex::load(vol, &mut rec, opts, &mut em)?;
        for w in &ix.warnings {
            em.warn(w.clone());
        }
        let bitmap = match vol.allocation_bitmap() {
            Ok(b) => Some(b),
            Err(e) => {
                em.warn(format!("volume bitmap unusable: {e}"));
                None
            }
        };
        let ctx = Ctx {
            vol,
            ix: &ix,
            bitmap: bitmap.as_deref(),
        };
        let label = vol.volume_name();
        let mut paths = LivePaths::default();
        if opts.include_live {
            em.phase("live tree");
            emit_live(&ctx, &mut paths, label.as_deref(), opts, &mut em)?;
        }
        let deep = opts.mode != ScanMode::FastOnly;
        if deep {
            em.phase("free b-tree nodes");
            self.sweep_tree(
                vol.catalog(),
                Some(&ix.leaves),
                "catalog",
                &mut rec,
                opts,
                &mut em,
            )?;
            if let Some(t) = vol.extents_tree() {
                self.sweep_tree(t, None, "extents", &mut rec, opts, &mut em)?;
            }
        }
        em.phase("deleted entries");
        emit_recovered(&ctx, &rec, &mut paths, opts, &mut em)?;
        if !deep {
            em.flush();
            return Ok(());
        }
        // Orphaned catalog nodes in free allocation blocks, streamed as they turn up.
        em.phase("free space");
        em.set_incremental();
        let mut hunt = Hunt {
            ctx: &ctx,
            hunter: NodeHunter::new(vol.geometry(), bitmap.as_deref(), NODE_SIZE),
            plaus: vol.plausibility(),
            rec: &mut rec,
            paths: &mut paths,
            em: &mut em,
            opts,
            policy: FlushPolicy::default(),
            pending_nodes: 0,
            nodes_found: 0,
            lost: Vec::new(),
            lost_seen: HashSet::new(),
            reported: 0,
            error: None,
        };
        let outcome: Result<(), BibFsError> = match sweep {
            Some(s) => match s.run(&mut hunt) {
                Ok(r) if r.complete => Ok(()),
                Ok(_) => Err(BibFsError::Cancelled),
                Err(e) => Err(e),
            },
            None => {
                let geo = vol.geometry();
                let mut on_chunk = |off: u64, data: &[u8]| hunt.on_chunk(off, data);
                let mut progress = |_: u64, _: u64| !opts.is_cancelled();
                read_free_space(
                    vol.device().as_ref(),
                    &geo,
                    bitmap.as_deref(),
                    &mut on_chunk,
                    &mut progress,
                )
            }
        };
        hunt.finish();
        // A stopped sweep still places what it found, ignoring the stop flag.
        let final_opts = ScanOptions {
            stop_flag: Arc::new(AtomicBool::new(false)),
            ..opts.clone()
        };
        let finished = hunt.flush(true, &final_opts);
        let outcome = match (hunt.error.take(), finished) {
            (Some(e), _) | (None, Err(e)) => Err(e),
            (None, Ok(())) => outcome,
        };
        let found = hunt.nodes_found;
        let flushes = hunt.policy.flushes();
        drop(hunt);
        if found > 0 {
            em.warn(format!(
                "{found} orphaned catalog / extents nodes recovered from free space ({flushes} incremental flushes)"
            ));
        }
        em.flush();
        outcome
    }
}

impl MountedFs for ClassicMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.scan_inner(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        if opts.mode == ScanMode::FastOnly || opts.history_id.is_some() {
            return self.scan(opts, emit);
        }
        self.scan_inner(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        let bm = self.vol.allocation_bitmap()?;
        Ok(Some(Box::new((*bm).clone())))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if entry.kind == EntryKind::Directory {
            return Err(BibFsError::InvalidArgument(
                "directories have no content".into(),
            ));
        }
        Ok(read_from_extents(
            self.vol.device().as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.vol.device().read_at(phys_offset, buf)?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lost_header_needs_valid_mdb() {
        let mut b = [0u8; 512];
        b[0..2].copy_from_slice(&SIG_HFS.to_be_bytes());
        assert!(lost_header(4096, &b).is_none());
        assert!(lost_header(512, &b).is_none());
    }

    /// A chain of `n` nested live folders (CNIDs 16.., the first under the root).
    fn chain(n: u32, name: &str) -> LiveIndex {
        let mut ix = LiveIndex::default();
        for i in 0..n {
            let c = 16 + i;
            ix.folders.insert(
                c,
                LiveFolder {
                    parent: if i == 0 { CNID_ROOT } else { c - 1 },
                    name: name.to_string(),
                    rec: ClassicFolder {
                        folder_id: c,
                        ..ClassicFolder::default()
                    },
                    synthesized: false,
                },
            );
        }
        ix
    }

    #[test]
    fn deep_live_chain_paths_stay_bounded() {
        // Short names: the depth limit re-roots under /$Orphans.
        let ix = chain(300, "d");
        let mut paths = LivePaths::default();
        for i in 0..300u32 {
            let (p, pid) = paths.place(&ix, 16 + i).unwrap();
            let depth = p.matches('/').count();
            assert!(depth <= MAX_DEPTH + 1, "{depth}");
            if i < MAX_DEPTH as u32 {
                assert!(!p.starts_with(ORPHAN_DIR), "{i}: {p}");
                assert_eq!(depth, i as usize + 1);
            }
            if i == MAX_DEPTH as u32 {
                assert_eq!(p, format!("{ORPHAN_DIR}/d"));
                assert_eq!(pid, ORPHAN_ID);
            }
        }
        assert!(paths.orphan_used);

        // Long names, placed deepest first (a chain longer than MAX_CHAIN): every path
        // stays under MAX_PATH_BYTES, so the memo grows linearly, not quadratically.
        let n = 6000u32;
        let name = "x".repeat(31);
        let ix = chain(n, &name);
        let mut paths = LivePaths::default();
        let started = std::time::Instant::now();
        let mut total = 0usize;
        for c in (16..16 + n).rev().chain(16..16 + n) {
            let (p, _) = paths.place(&ix, c).unwrap();
            assert!(p.len() <= MAX_PATH_BYTES, "{} bytes", p.len());
        }
        for (p, _, d) in paths.memo.values() {
            assert!(p.len() <= MAX_PATH_BYTES && *d <= MAX_DEPTH);
            total += p.len();
        }
        assert!(total <= n as usize * MAX_PATH_BYTES);
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
