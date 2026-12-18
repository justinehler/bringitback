//! BringItBack driver: [`ZfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace
//!
//! Every ZFS filesystem dataset is placed at `/<dataset name>`: the pool's root
//! dataset is `/<pool>` and `tank/home` is `/tank/home`. When the parent filesystem
//! already holds an empty directory at that place (the usual mountpoint directory),
//! the child dataset's contents appear inside it. Volumes (zvols) are not listed.
//! Natively encrypted datasets appear as empty, locked directories until
//! [`MountedFs::unlock`] loads their keys (passphrase, hex or raw wrapping key; see
//! [`crate::crypt`]); their files are then listed and decrypted like any other.
//!
//! # Entry ids
//!
//! `id = (dsl_dir_object << 47) | object`. The DSL directory is the dataset's stable
//! identity across transaction groups and snapshots, so a file has the same id in the
//! live tree, in every older txg and in every snapshot. An object number reused by a
//! different file (another generation) gets a synthetic id with the top bit set.
//!
//! # Deleted-file recovery
//!
//! * **Fast** ([`ScanMode::FastOnly`]): objects in each filesystem's unlinked set
//!   (deleted while open, not yet freed) — [`EntrySource::DeletedFast`].
//! * **Tier 1** ([`ScanMode::DeepMetadata`]): every older uberblock in the label rings
//!   is a complete, checksummed earlier state of the pool ([`HistoryKind::Generation`],
//!   `txg:<N>`); each one's filesystems are diffed against the live tree
//!   ([`EntrySource::DeletedCheckpoint`]), then every snapshot
//!   ([`HistoryKind::Snapshot`], `snap:<dataset>@<name>`,
//!   [`EntrySource::DeletedSnapshot`]) — with original names, paths, timestamps and
//!   block pointers. Destroyed datasets are recovered whole.
//! * **Tier 2** ([`ScanMode::DeepMetadata`]): every dnode of the live and older object
//!   sets is swept for files no directory references ([`EntrySource::DeletedOrphan`]);
//!   with [`ScanMode::FullWithCarve`] (or the engine's combined sweep, offered through
//!   [`MountedFs::scan_with_sweep`]) free space is additionally swept for stale
//!   (LZ4-compressed or raw) dnode blocks whose file data still passes its checksum,
//!   and for orphaned uberblocks (old labels left mid-disk) whose older transaction
//!   groups are then diffed like the label rings' ones. Swept directories name their
//!   children through their (checksummed) ZAP, a swept directory that is still live
//!   places its deleted children back in their folder, and finds are streamed while the
//!   sweep runs instead of after it.
//!
//! The health of a deleted file is measured, not guessed: a sample of its blocks is
//! read and verified against the checksums in its block pointers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use bib_fs::stream::Emitter;
use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep,
    EncryptionInfo, EntryKind, EntrySource, ExtentRun, FilesystemDriver, FilesystemKind, FsEntry,
    HistoryKind, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent,
    ScanMode, ScanOptions, SweepObserver, UnlockCredentials, ORPHAN_DIR,
};
use serde_json::{json, Value};

use crate::blkptr::{BlkPtr, VDEV_LABEL_START};
use crate::bytes::{corrupt, fnv64, from_hex, sanitize_name, to_hex, Endian};
use crate::compress;
use crate::dnode::{ost, Dnode, DNODE_SIZE};
use crate::dsl::{self, Dataset, Mos, Snapshot};
use crate::label::Uberblock;
use crate::label::LABEL_SIZE;
use crate::pool::{scan_labels, vdev_ashift, Pool};
use crate::sa::{parse_bonus, SaTable, Znode};
use crate::sweep::{ByteScanner, Find};
use crate::vdev::VdevKind;
use crate::zpl::{self, is_zpl_object, Node, ZplTree};

/// Prefix of transaction-group history ids.
pub const TXG_PREFIX: &str = "txg:";
/// Prefix of snapshot history ids.
pub const SNAP_PREFIX: &str = "snap:";
/// Bits of an entry id holding the object number.
pub const OBJ_BITS: u32 = 47;
const MAX_PATH_DEPTH: usize = 4096;
const HEALTH_SAMPLES: usize = 8;
const SWEEP_CHUNK: usize = 1 << 20;
/// Swept bytes after which pending finds are flushed (streamed) to the engine.
pub const FLUSH_BYTES: u64 = 8 << 20;
/// Pending finds that trigger a flush.
const FLUSH_ENTRIES: usize = 256;
/// Most orphaned uberblocks whose transaction groups are diffed in one scan.
const MAX_SWEPT_UBERBLOCKS: usize = 32;
/// Mask of the object number in a ZPL directory ZAP value.
const ZPL_OBJ_MASK: u64 = (1 << 48) - 1;

/// Entry id of `obj` in the filesystem whose DSL directory is `dir`.
pub fn entry_id(dir: u64, obj: u64) -> u64 {
    if dir < (1 << 16) && obj < (1 << OBJ_BITS) {
        (dir << OBJ_BITS) | obj
    } else {
        synthetic_id(dir, obj, 0)
    }
}

/// Id for an object that cannot use [`entry_id`] (reused object number, sweep finds).
pub fn synthetic_id(dir: u64, obj: u64, gen: u64) -> u64 {
    (1 << 63) | (fnv64(&[dir, obj, gen]) >> 1)
}

/// The ZFS filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZfsDriver;

impl ZfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }

    fn open_pool(&self, pool: Pool) -> Result<Box<dyn MountedFs>, BibFsError> {
        let name = pool.name().unwrap_or_else(|| "pool".into());
        let mos = dsl::load(
            &pool,
            &pool.active.rootbp,
            &sanitize_name(name.as_bytes(), "pool"),
        )?;
        let mut m = ZfsMounted {
            pool,
            name,
            mos,
            info: ProbeResult::default(),
            alloc: OnceLock::new(),
        };
        m.info = m.build_info();
        Ok(Box::new(m))
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Zfs];

fn features(config: &crate::nvlist::NvList) -> Vec<String> {
    config
        .list("features_for_read")
        .map(|f| f.names())
        .unwrap_or_default()
}

impl FilesystemDriver for ZfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Zfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        if dev.len() < 4 * LABEL_SIZE {
            return None;
        }
        let scan = scan_labels(dev, true);
        let config = scan.config.as_ref();
        let newest = scan.uberblocks.first();
        if config.is_none() && newest.is_none() {
            return None;
        }
        // A pool header without uberblocks is weak evidence (e.g. a destroyed pool).
        let confidence = match (config, newest) {
            (Some(c), Some(_)) if c.index == 0 => ProbeConfidence::Definite,
            (Some(_), Some(_)) => ProbeConfidence::High,
            (None, Some(_)) => ProbeConfidence::Medium,
            _ => ProbeConfidence::Low,
        };
        let cfg = config.map(|c| &c.config);
        let feats = cfg.map(features).unwrap_or_default();
        let encrypted = feats.iter().any(|f| f == "com.datto:encryption");
        let ashift = cfg.and_then(vdev_ashift).unwrap_or(9);
        let layout = cfg.map(crate::vdev::VdevLayout::from_config);
        Some(ProbeResult {
            kind: FilesystemKind::Zfs,
            confidence,
            label: cfg.and_then(|c| c.str("name")).map(str::to_string),
            uuid: cfg
                .and_then(|c| c.u64("pool_guid"))
                .map(|g| format!("{g:016x}")),
            block_size: 1 << ashift,
            total_bytes: dev.len() & !(LABEL_SIZE - 1),
            encrypted,
            encryption_info: encrypted.then(|| encryption_info(None)),
            details: json!({
                "txg": newest.map(|u| u.txg),
                "label": config.map(|c| c.index),
                "primary_label_damaged": config.is_none_or(|c| c.index != 0),
                "version": cfg.and_then(|c| c.u64("version")),
                "pool_state": cfg.and_then(|c| c.u64("state")),
                "features_for_read": feats,
                "vdev": layout.as_ref().map(crate::vdev::VdevLayout::describe),
            }),
        })
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        self.open_pool(Pool::open(dev)?)
    }

    fn open_multi(
        &self,
        devs: Vec<Arc<dyn BlockDevice>>,
    ) -> Result<Box<dyn MountedFs>, BibFsError> {
        self.open_pool(Pool::open_multi(devs)?)
    }
}

fn encryption_info(crypto: Option<&dsl::CryptoInfo>) -> EncryptionInfo {
    EncryptionInfo {
        scheme: match crypto {
            Some(c) if c.suite.is_some() => format!("ZFS native encryption ({})", c.suite_name()),
            _ => "ZFS native encryption".into(),
        },
        unlockable_with_password: crypto.is_none_or(|c| {
            c.keyformat.is_none_or(|k| {
                k == crate::crypt::keyformat::PASSPHRASE || k == crate::crypt::keyformat::HEX
            })
        }),
        // The 32-byte wrapping key itself, as 64 hex digits.
        unlockable_with_recovery_key: true,
        hardware_locked_reason: None,
    }
}

/// An opened pool.
struct ZfsMounted {
    pool: Pool,
    name: String,
    mos: Mos,
    info: ProbeResult,
    alloc: OnceLock<Option<Arc<BlockBitmap>>>,
}

/// Which state of the pool a scan reports.
enum Target {
    Live,
    Txg(crate::label::Uberblock),
    Snapshot(u64, Snapshot, String),
}

/// Where a dataset's root directory sits in the namespace.
#[derive(Debug, Clone, Default)]
struct Mount {
    path: String,
    id: Option<u64>,
    /// Entries needed to display the root directory, ancestors first.
    chain: Vec<FsEntry>,
    /// Dataset name, used for `/$Orphans/<label>`.
    label: String,
}

/// One live filesystem.
struct DsView {
    ds: Dataset,
    tree: Option<ZplTree>,
    mount: Mount,
}

#[derive(Default)]
struct LiveView {
    sets: BTreeMap<u64, DsView>,
    order: Vec<u64>,
}

/// Entries produced by a phase, and every id emitted so far with its path.
#[derive(Default)]
struct Sink {
    out: Vec<FsEntry>,
    emitted: HashMap<u64, String>,
    /// Signatures of every file seen in a tree (for sweep de-duplication).
    seen: HashSet<(u64, u64, u64, u64)>,
    /// Files the dnode sweep emitted: signature → (id, placed by name). A later find
    /// of the same file (another copy of its dnode block naming it, or an orphaned
    /// uberblock's directory listing) re-emits it under this id, so the engine
    /// upgrades the nameless find in place instead of listing the file twice.
    swept: HashMap<(u64, u64, u64, u64), (u64, bool)>,
}

impl Sink {
    fn push(&mut self, e: FsEntry) {
        if let std::collections::hash_map::Entry::Vacant(v) = self.emitted.entry(e.id) {
            v.insert(e.path.clone());
            self.out.push(e);
        }
    }
}

fn signature(z: &Znode) -> (u64, u64, u64, u64) {
    (z.gen, z.crtime.sec, z.crtime.nsec, z.size)
}

/// Which copy of an object an entry describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ver {
    Live,
    Old,
}

#[derive(Debug, Clone)]
struct Resolved {
    id: Option<u64>,
    path: String,
}

/// Emission context for one filesystem.
struct Ctx<'a> {
    m: &'a ZfsMounted,
    dir: u64,
    dataset: &'a str,
    primary: &'a ZplTree,
    live: Option<&'a ZplTree>,
    mount: &'a Mount,
    source: EntrySource,
    origin: String,
    /// Objects of the live tree that are themselves deleted (unlinked / unreachable).
    live_deleted: HashSet<u64>,
}

/// Content description of one file.
#[derive(Default)]
struct Content {
    runs: Vec<ExtentRun>,
    needs_decode: bool,
    encrypted: bool,
    compressions: Vec<&'static str>,
    /// The first level-0 block pointer.
    first: Option<BlkPtr>,
    damaged: bool,
}

impl Ctx<'_> {
    fn version(&self, obj: u64) -> Option<Ver> {
        if self.live_deleted.contains(&obj) {
            return Some(Ver::Old);
        }
        let p = self.primary.node(obj);
        let l = self.live.and_then(|t| t.node(obj));
        match (p, l) {
            (Some(p), Some(l)) if p.z.gen == l.z.gen => Some(Ver::Live),
            (None, Some(_)) => Some(Ver::Live),
            (Some(_), _) => Some(Ver::Old),
            (None, None) => None,
        }
    }

    fn tree_of(&self, ver: Ver) -> &ZplTree {
        match ver {
            Ver::Live => self.live.unwrap_or(self.primary),
            Ver::Old => self.primary,
        }
    }

    fn id(&self, obj: u64, ver: Ver) -> u64 {
        if ver == Ver::Old {
            if let (Some(p), Some(l)) =
                (self.primary.node(obj), self.live.and_then(|t| t.node(obj)))
            {
                if p.z.gen != l.z.gen {
                    return synthetic_id(self.dir, obj, p.z.gen);
                }
            }
        }
        entry_id(self.dir, obj)
    }

    fn orphan_root(&self) -> String {
        format!("{ORPHAN_DIR}/{}", self.mount.label)
    }

    fn is_root(&self, obj: u64) -> bool {
        obj == self.primary.root || self.live.is_some_and(|l| l.root == obj)
    }

    /// Ensures entries for `obj` and its ancestors are in `sink`; returns where `obj`
    /// is.
    fn resolve(&self, obj: u64, as_dir: bool, sink: &mut Sink) -> Resolved {
        struct Link {
            obj: u64,
            ver: Option<Ver>,
            id: u64,
            name: String,
        }
        let mut chain: Vec<Link> = Vec::new();
        let mut cur = obj;
        let base: Option<Resolved> = loop {
            if self.is_root(cur) {
                if self
                    .mount
                    .chain
                    .last()
                    .is_some_and(|e| !sink.emitted.contains_key(&e.id))
                {
                    for e in &self.mount.chain {
                        sink.push(e.clone());
                    }
                }
                break Some(Resolved {
                    id: self.mount.id,
                    path: self.mount.path.clone(),
                });
            }
            let ver = self.version(cur);
            let mut id = match ver {
                Some(v) => self.id(cur, v),
                None => entry_id(self.dir, cur),
            };
            if chain.is_empty() && !as_dir {
                // The dnode sweep may already have listed this file without its name.
                let node = ver
                    .and_then(|v| self.tree_of(v).node(cur))
                    .or_else(|| self.primary.node(cur))
                    .filter(|n| !n.z.is_dir());
                if let Some(n) = node {
                    if let Some(s) = sink.swept.get_mut(&signature(&n.z)) {
                        id = s.0;
                        s.1 = true;
                    }
                }
            }
            if let Some(path) = sink.emitted.get(&id) {
                break Some(Resolved {
                    id: Some(id),
                    path: path.clone(),
                });
            }
            if chain.len() >= MAX_PATH_DEPTH || chain.iter().any(|l| l.obj == cur) {
                break None;
            }
            let fallback = format!("#{cur}");
            // Name and parent: the directory entry of that version, then any version,
            // then the object's own parent attribute (name lost).
            let link = ver
                .and_then(|v| self.tree_of(v).links.get(&cur))
                .or_else(|| self.primary.links.get(&cur))
                .map(|l| (l.parent, sanitize_name(&l.name, &fallback)));
            let parent_attr = ver
                .and_then(|v| self.tree_of(v).node(cur))
                .map(|n| n.z.parent)
                .filter(|&p| p != 0 && p != cur);
            let next = match link {
                Some(l) => Some(l),
                None => parent_attr
                    .filter(|p| {
                        self.is_root(*p)
                            || self.primary.node(*p).is_some_and(|n| n.z.is_dir())
                            || self
                                .live
                                .and_then(|t| t.node(*p))
                                .is_some_and(|n| n.z.is_dir())
                    })
                    .map(|p| (p, fallback.clone())),
            };
            match next {
                Some((parent, name)) => {
                    chain.push(Link {
                        obj: cur,
                        ver,
                        id,
                        name,
                    });
                    cur = parent;
                }
                None => {
                    chain.push(Link {
                        obj: cur,
                        ver,
                        id,
                        name: fallback,
                    });
                    break None;
                }
            }
        };
        let mut parent = base;
        let mut last = Resolved {
            id: None,
            path: String::new(),
        };
        let len = chain.len();
        for (i, link) in chain.into_iter().rev().enumerate() {
            let is_target = i + 1 == len;
            let (path, parent_id) = match &parent {
                Some(p) => (format!("{}/{}", p.path, link.name), p.id),
                None => (format!("{}/{}", self.orphan_root(), link.name), None),
            };
            let entry = self.make_entry(
                link.obj,
                link.ver.unwrap_or(Ver::Old),
                link.id,
                parent_id,
                link.name,
                path.clone(),
                !is_target || as_dir || link.ver.is_none(),
            );
            sink.push(entry);
            last = Resolved {
                id: Some(link.id),
                path: sink.emitted.get(&link.id).cloned().unwrap_or(path),
            };
            parent = Some(last.clone());
        }
        if len == 0 {
            if let Some(p) = parent {
                return p;
            }
        }
        last
    }

    #[allow(clippy::too_many_arguments)]
    fn make_entry(
        &self,
        obj: u64,
        ver: Ver,
        id: u64,
        parent_id: Option<u64>,
        name: String,
        path: String,
        as_dir: bool,
    ) -> FsEntry {
        let deleted = ver == Ver::Old && self.source != EntrySource::Live;
        let node = self
            .tree_of(ver)
            .node(obj)
            .or_else(|| self.primary.node(obj));
        let source = if deleted {
            self.source
        } else {
            EntrySource::Live
        };
        let origin = if deleted {
            self.origin.as_str()
        } else {
            "live"
        };
        match node {
            Some(n) => self.m.node_entry(
                n,
                NodeCtx {
                    id,
                    parent_id,
                    name,
                    path,
                    dir: self.dir,
                    dataset: self.dataset,
                    deleted,
                    source,
                    origin,
                },
            ),
            None => FsEntry {
                id,
                parent_id,
                name,
                path,
                kind: if as_dir {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                deleted,
                source,
                health: RecoveryHealth::Unknown,
                fs_meta: json!({
                    "dataset": self.dataset,
                    "dsl_dir": self.dir,
                    "object": obj,
                    "found_in": origin,
                    "synthetic": true,
                }),
                ..FsEntry::default()
            },
        }
    }
}

/// Everything [`ZfsMounted::node_entry`] needs besides the node.
struct NodeCtx<'a> {
    id: u64,
    parent_id: Option<u64>,
    name: String,
    path: String,
    dir: u64,
    dataset: &'a str,
    deleted: bool,
    source: EntrySource,
    origin: &'a str,
}

/// Emits the entries of a phase, parents before children, in batches.
/// A flush emits everything it takes (entries are never dropped half-way); a pending
/// cancellation is reported before taking anything and after emitting.
fn flush_sink(em: &mut Emitter<'_>, sink: &mut Sink, opts: &ScanOptions) -> Result<(), BibFsError> {
    opts.check_cancelled()?;
    let mut list = std::mem::take(&mut sink.out);
    list.sort_by_cached_key(|e| {
        (
            e.path.bytes().filter(|&b| b == b'/').count(),
            e.path.clone(),
            e.id,
        )
    });
    em.extend(list, &finish_opts(opts))?;
    em.flush();
    opts.check_cancelled()
}

/// Meta-dnode block pointers already swept, per DSL directory: an older state's
/// identical (copy-on-write unchanged) subtree holds the same dnodes, so later loads
/// prune it.
type SweptMeta = HashMap<u64, HashSet<BlkPtr>>;

/// A ZPL dnode found by the raw sweep.
struct Cand {
    slot: usize,
    dn: Dnode,
    z: Znode,
}

/// Where a swept object was placed.
#[derive(Debug, Clone)]
struct Placed {
    id: Option<u64>,
    path: String,
}

/// The incremental raw sweep: classifies [`Find`]s as the bytes arrive, keeps the
/// entries to emit and flushes them periodically.
struct OrphanSweep<'a> {
    m: &'a ZfsMounted,
    view: &'a LiveView,
    scanner: ByteScanner,
    /// SA tables of the live datasets (with their DSL directory) plus the defaults.
    tables: Vec<(Option<u64>, SaTable)>,
    max_txg: u64,
    finds: Vec<Find>,
    pending: Vec<FsEntry>,
    found: usize,
    encrypted: u64,
    known_txgs: HashSet<u64>,
    queued_ubs: Vec<Uberblock>,
    foreign_ubs: u64,
    scanned_ubs: usize,
    last_flush_bytes: u64,
    /// Ids emitted by the dnode sweep: an orphaned uberblock's transaction group may
    /// re-emit them with names, paths and a better source (the engine upgrades them).
    swept_ids: HashSet<u64>,
    /// Meta-dnode subtrees swept in orphaned uberblocks' states.
    swept: SweptMeta,
}

impl<'a> OrphanSweep<'a> {
    fn new(m: &'a ZfsMounted, view: &'a LiveView, scanner: ByteScanner) -> Self {
        // Plaintext swept dnodes cannot belong to a natively encrypted dataset: only the
        // SA tables of plaintext datasets are candidates for attributing them.
        let mut tables: Vec<(Option<u64>, SaTable)> = view
            .sets
            .values()
            .filter(|v| v.ds.crypto.is_none())
            .filter_map(|v| v.tree.as_ref().map(|t| (Some(v.ds.dir_obj), t.sa.clone())))
            .collect();
        tables.push((None, SaTable::defaults()));
        Self {
            m,
            view,
            scanner,
            tables,
            max_txg: m.pool.active.txg,
            finds: Vec::new(),
            pending: Vec::new(),
            found: 0,
            encrypted: 0,
            known_txgs: m.pool.uberblocks.iter().map(|u| u.txg).collect(),
            queued_ubs: Vec::new(),
            foreign_ubs: 0,
            scanned_ubs: 0,
            last_flush_bytes: 0,
            swept_ids: HashSet::new(),
            swept: SweptMeta::new(),
        }
    }

    fn feed(&mut self, offset: u64, data: &[u8]) {
        self.scanner.feed(offset, data, &mut self.finds);
    }

    fn should_flush(&self) -> bool {
        let pending = self.finds.len() + self.pending.len() + self.queued_ubs.len();
        pending > 0
            && (pending >= FLUSH_ENTRIES
                || self.scanner.bytes.saturating_sub(self.last_flush_bytes) >= FLUSH_BYTES)
    }

    /// Classifies pending finds, diffs newly found uberblocks and emits everything.
    fn flush(
        &mut self,
        em: &mut Emitter<'_>,
        opts: &ScanOptions,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        self.last_flush_bytes = self.scanner.bytes;
        for f in std::mem::take(&mut self.finds) {
            match f {
                Find::Dnodes { at, raw, block } => self.dnodes(at, &raw, block, sink),
                Find::Uberblock(ub) => self.uberblock(ub),
            }
        }
        for e in &self.pending {
            self.swept_ids.insert(e.id);
        }
        sink.out.append(&mut self.pending);
        for e in &sink.out {
            if e.fs_meta.get("dnode_offset").is_some() {
                self.swept_ids.insert(e.id);
            }
        }
        flush_sink(em, sink, opts)?;
        let mut lent: Vec<(u64, String)> = Vec::new();
        if !self.queued_ubs.is_empty() {
            for id in &self.swept_ids {
                if let Some(p) = sink.emitted.remove(id) {
                    lent.push((*id, p));
                }
            }
        }
        for ub in std::mem::take(&mut self.queued_ubs) {
            opts.check_cancelled()?;
            em.warn(format!(
                "found an orphaned uberblock (txg {}) at {:#x}; recovering its state",
                ub.txg, ub.offset
            ));
            self.m
                .scan_txg(&ub, self.view, opts, false, true, &mut self.swept, em, sink)?;
            flush_sink(em, sink, opts)?;
        }
        for (id, p) in lent {
            sink.emitted.entry(id).or_insert(p);
        }
        Ok(())
    }

    fn finish(
        &mut self,
        em: &mut Emitter<'_>,
        opts: &ScanOptions,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        self.scanner.finish(&mut self.finds);
        self.flush(em, opts, sink)?;
        if self.found > 0 {
            em.warn(format!("dnode sweep recovered {} files", self.found));
        }
        if self.encrypted > 0 {
            em.warn(format!(
                "dnode sweep: {} stale dnodes of natively encrypted datasets found; their \
                 contents need the dataset key and are not listed",
                self.encrypted
            ));
        }
        if self.foreign_ubs > 0 {
            em.warn(format!(
                "dnode sweep: {} uberblocks of another pool (or an unreadable state) skipped",
                self.foreign_ubs
            ));
        }
        Ok(())
    }

    fn uberblock(&mut self, ub: Uberblock) {
        if !self.known_txgs.insert(ub.txg) {
            return;
        }
        if ub.guid_sum != self.m.pool.active.guid_sum
            || ub.txg >= self.m.pool.active.txg
            || self.scanned_ubs >= MAX_SWEPT_UBERBLOCKS
        {
            self.foreign_ubs += 1;
            return;
        }
        match self.m.pool.read_objset(&ub.rootbp) {
            Ok(os) if os.os_type == ost::META => {
                self.scanned_ubs += 1;
                self.queued_ubs.push(ub);
            }
            _ => self.foreign_ubs += 1,
        }
    }

    /// The ZPL dnodes of a candidate, and how many ZPL dnodes had an encrypted
    /// (unreadable) bonus buffer.
    fn candidates(&self, raw: &[u8]) -> (Vec<(Cand, Option<u64>)>, u64) {
        let mut out = Vec::new();
        let mut encrypted = 0u64;
        let n = raw.len() / DNODE_SIZE;
        let mut slot = 0usize;
        while slot < n {
            let Some(bytes) = raw.get(slot * DNODE_SIZE..) else {
                break;
            };
            let mut step = 1usize;
            for e in [Endian::Little, Endian::Big] {
                let Some(dn) = Dnode::parse(bytes, e) else {
                    continue;
                };
                step = dn.slots().max(1);
                if !is_zpl_object(&dn) {
                    break;
                }
                let parsed = self
                    .tables
                    .iter()
                    .find_map(|(d, t)| parse_bonus(&dn, t).map(|z| (z, *d)));
                match parsed {
                    Some((z, ds)) => {
                        if plausible(&z, self.max_txg) && !z.is_xattr() {
                            out.push((Cand { slot, dn, z }, ds));
                        }
                    }
                    // A natively encrypted dataset's system attributes are ciphertext.
                    None if dn.blkptr.iter().any(|b| !b.is_hole() && b.uses_crypt()) => {
                        encrypted += 1;
                    }
                    None => {}
                }
                break;
            }
            slot += step;
        }
        (out, encrypted)
    }

    /// Classifies the dnodes of one candidate and queues their entries.
    fn dnodes(&mut self, at: u64, raw: &[u8], block: bool, sink: &mut Sink) {
        let (cands, encrypted) = self.candidates(raw);
        self.encrypted += encrypted;
        if cands.is_empty() {
            return;
        }
        let per = (raw.len() / DNODE_SIZE) as u64;
        let by_slot: HashMap<usize, usize> = cands
            .iter()
            .enumerate()
            .map(|(i, (c, _))| (c.slot, i))
            .collect();
        // Names from the (checksummed) ZAPs of the block's own directories: an entry
        // naming object X is ours when the dnode in slot X % per has the directory as
        // its parent, which also pins the block's first object number.
        let mut names: HashMap<usize, (String, usize)> = HashMap::new();
        let mut base: Option<u64> = None;
        if block && per >= 2 {
            for (c, _) in cands.iter().filter(|(c, _)| c.z.is_dir()) {
                if c.dn
                    .blkptr
                    .first()
                    .is_none_or(|b| b.is_hole() || b.uses_crypt())
                {
                    continue;
                }
                let Ok(zap) = crate::zap::read(&self.m.pool, &c.dn) else {
                    continue;
                };
                for e in zap.entries.iter().take(1 << 16) {
                    let Some(v) = e.value() else { continue };
                    let x = v & ZPL_OBJ_MASK;
                    let sx = (x % per) as usize;
                    let row = x / per;
                    if base.is_some_and(|b| b != row) {
                        continue;
                    }
                    let Some(&i) = by_slot.get(&sx) else { continue };
                    let Some((f, _)) = cands.get(i) else { continue };
                    if f.z.parent == row * per + c.slot as u64 && sx != c.slot {
                        base = Some(row);
                        names.insert(sx, (sanitize_name(&e.name, &format!("#{x}")), c.slot));
                    }
                }
            }
        }
        let obj_of = |slot: usize| base.map(|b| b * per + slot as u64);
        // Which live dataset this block belongs to: the one whose live tree still holds
        // the most of its objects (same object number and generation).
        let mut ds_dir: Option<u64> = None;
        if base.is_some() {
            let mut best = (0usize, None, false);
            for v in self.view.sets.values() {
                // Plaintext swept dnodes cannot belong to a natively encrypted dataset.
                if v.ds.crypto.is_some() {
                    continue;
                }
                let Some(t) = &v.tree else { continue };
                let score = cands
                    .iter()
                    .filter(|(c, _)| {
                        obj_of(c.slot)
                            .and_then(|o| t.node(o))
                            .is_some_and(|n| n.z.gen == c.z.gen)
                    })
                    .count();
                if score > best.0 {
                    best = (score, Some(v.ds.dir_obj), false);
                } else if score == best.0 && score > 0 {
                    best.2 = true;
                }
            }
            if !best.2 {
                ds_dir = best.1;
            }
        }
        if ds_dir.is_none()
            && self
                .view
                .sets
                .values()
                .filter(|v| v.ds.crypto.is_none() && v.tree.is_some())
                .count()
                == 1
        {
            ds_dir = cands.iter().find_map(|(_, d)| *d);
        }
        let pool_label = sanitize_name(self.m.name.as_bytes(), "pool");
        let sweep_root = format!("{ORPHAN_DIR}/{pool_label}/dnode sweep");
        let mut placed: HashMap<usize, Option<Placed>> = HashMap::new();
        let mut order: Vec<usize> = cands.iter().map(|(c, _)| c.slot).collect();
        order.sort_unstable();
        for slot in order {
            let Some(&i) = by_slot.get(&slot) else {
                continue;
            };
            let Some((c, _)) = cands.get(i) else { continue };
            if c.z.is_dir() {
                continue; // Emitted on demand, as the parent of something recovered.
            }
            let sig = signature(&c.z);
            let named = names.contains_key(&slot);
            let prior = sink.swept.get(&sig).copied();
            if !sink.seen.insert(sig) {
                // Seen before: only a nameless sweep find is worth revisiting, by a
                // copy of its dnode block that names it.
                if !(named && prior.is_some_and(|(_, was_named)| !was_named)) {
                    continue;
                }
            }
            if c.dn.blkptr.iter().any(|b| !b.is_hole() && b.uses_crypt()) {
                self.encrypted += 1;
                continue;
            }
            if !self.m.first_block_verifies(&c.dn, &c.z) {
                continue;
            }
            let (id, parent, name) = match names.get(&slot).cloned() {
                Some((name, ps)) => {
                    let Some(p) = self.place_dir(
                        ps,
                        &cands,
                        &by_slot,
                        &names,
                        base,
                        per,
                        ds_dir,
                        at,
                        &sweep_root,
                        &mut placed,
                        sink,
                        0,
                    ) else {
                        continue;
                    };
                    let Some(id) = self.object_id(ds_dir, obj_of(slot), &c.z, at, slot) else {
                        continue; // Still live.
                    };
                    (id, p, name)
                }
                None => (
                    synthetic_id(u64::MAX, at, slot as u64),
                    Placed {
                        id: None,
                        path: sweep_root.clone(),
                    },
                    format!("dnode-{at:x}-{slot}"),
                ),
            };
            // Keep the id of an earlier nameless find of the same file.
            let id = prior.map_or(id, |(pid, _)| pid);
            let entry = self.entry(c, obj_of(slot), ds_dir, id, parent, name, at);
            sink.swept.insert(sig, (id, named));
            if prior.is_some() {
                sink.emitted.insert(id, entry.path.clone());
            } else {
                self.found += 1;
            }
            self.pending.push(entry);
        }
    }

    /// The id of a recovered object: its regular id in the dataset (synthetic when the
    /// live tree reuses the number for another generation); `None` when it is live.
    fn object_id(
        &self,
        ds: Option<u64>,
        obj: Option<u64>,
        z: &Znode,
        at: u64,
        slot: usize,
    ) -> Option<u64> {
        let (Some(dir), Some(obj)) = (ds, obj) else {
            return Some(synthetic_id(u64::MAX, at, slot as u64));
        };
        let live = self
            .view
            .sets
            .get(&dir)
            .and_then(|v| v.tree.as_ref())
            .and_then(|t| t.node(obj));
        match live {
            Some(n) if n.z.gen == z.gen => None,
            Some(_) => Some(synthetic_id(dir, obj, z.gen)),
            None => Some(entry_id(dir, obj)),
        }
    }

    /// Places swept directory `slot` (emitting it, or resolving it to the live
    /// directory it still is) and returns where its children go.
    #[allow(clippy::too_many_arguments)]
    fn place_dir(
        &self,
        slot: usize,
        cands: &[(Cand, Option<u64>)],
        by_slot: &HashMap<usize, usize>,
        names: &HashMap<usize, (String, usize)>,
        base: Option<u64>,
        per: u64,
        ds: Option<u64>,
        at: u64,
        sweep_root: &str,
        placed: &mut HashMap<usize, Option<Placed>>,
        sink: &mut Sink,
        depth: usize,
    ) -> Option<Placed> {
        if let Some(p) = placed.get(&slot) {
            return p.clone();
        }
        if depth > 64 {
            return None;
        }
        placed.insert(slot, None); // Cycle guard.
        let c = &cands.get(*by_slot.get(&slot)?)?.0;
        let obj = base.map(|b| b * per + slot as u64);
        // Still the same live directory: its children go back in their folder.
        let live = ds.zip(obj).and_then(|(dir, o)| {
            let v = self.view.sets.get(&dir)?;
            let t = v.tree.as_ref()?;
            let n = t.node(o)?;
            (n.z.gen == c.z.gen && n.z.is_dir()).then_some((v, t, o))
        });
        let result = if let Some((v, t, o)) = live {
            let ctx = self.m.live_ctx(v, t, EntrySource::Live, "live");
            let r = ctx.resolve(o, true, sink);
            Some(Placed {
                id: r.id,
                path: r.path,
            })
        } else {
            let (parent, name) = match names.get(&slot) {
                Some((name, ps)) => (
                    self.place_dir(
                        *ps,
                        cands,
                        by_slot,
                        names,
                        base,
                        per,
                        ds,
                        at,
                        sweep_root,
                        placed,
                        sink,
                        depth + 1,
                    )?,
                    name.clone(),
                ),
                None => (
                    Placed {
                        id: None,
                        path: sweep_root.to_string(),
                    },
                    obj.map(|o| format!("#{o}"))
                        .unwrap_or_else(|| format!("dir-{at:x}-{slot}")),
                ),
            };
            let id = self.object_id(ds, obj, &c.z, at, slot)?;
            if let Some(path) = sink.emitted.get(&id) {
                Some(Placed {
                    id: Some(id),
                    path: path.clone(),
                })
            } else {
                let mut e = self.entry(c, obj, ds, id, parent, name, at);
                e.kind = EntryKind::Directory;
                e.size = 0;
                let p = Placed {
                    id: Some(id),
                    path: e.path.clone(),
                };
                // Directories go straight to the sink, ahead of the files queued after.
                sink.push(e);
                Some(p)
            }
        };
        placed.insert(slot, result.clone());
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(
        &self,
        c: &Cand,
        obj: Option<u64>,
        ds: Option<u64>,
        id: u64,
        parent: Placed,
        name: String,
        at: u64,
    ) -> FsEntry {
        let dataset = ds
            .and_then(|d| self.view.sets.get(&d))
            .map(|v| v.ds.name.clone())
            .unwrap_or_default();
        let node = Node {
            obj: obj.unwrap_or(0),
            dnode: c.dn.clone(),
            z: c.z.clone(),
        };
        let mut e = self.m.node_entry(
            &node,
            NodeCtx {
                id,
                parent_id: parent.id,
                path: format!("{}/{name}", parent.path),
                name,
                dir: ds.unwrap_or(0),
                dataset: &dataset,
                deleted: true,
                source: EntrySource::DeletedOrphan,
                origin: "dnode sweep",
            },
        );
        if let Some(o) = e.fs_meta.as_object_mut() {
            o.insert("dnode_offset".into(), json!(at));
            o.insert("dnode_slot".into(), json!(c.slot));
            o.insert("parent_object".into(), json!(c.z.parent));
            if obj.is_none() {
                o.insert("object".into(), Value::Null);
            }
            o.insert("xid".into(), json!(c.z.gen));
        }
        e
    }
}

/// Feeds the engine's combined sweep into [`OrphanSweep`] and streams its flushes.
struct FusedObserver<'s, 'a, 'e> {
    st: &'s mut OrphanSweep<'a>,
    em: &'s mut Emitter<'e>,
    sink: &'s mut Sink,
    opts: &'s ScanOptions,
    /// The first flush error other than a cancellation, returned after the sweep.
    error: Option<BibFsError>,
}

impl SweepObserver for FusedObserver<'_, '_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.st.feed(offset, data);
        if self.error.is_none() && !self.opts.is_cancelled() && self.st.should_flush() {
            match self.st.flush(self.em, self.opts, self.sink) {
                Ok(()) | Err(BibFsError::Cancelled) => {}
                Err(e) => self.error = Some(e),
            }
        }
    }
}

/// `opts` without its stop flag: what a paused or cancelled scan uses to emit what it
/// already found before returning [`BibFsError::Cancelled`].
fn finish_opts(opts: &ScanOptions) -> ScanOptions {
    ScanOptions {
        stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ..opts.clone()
    }
}

fn last_component(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

impl ZfsMounted {
    fn build_info(&self) -> ProbeResult {
        let p = &self.pool;
        let cfg = p.config.as_ref().map(|c| &c.config);
        let crypto = self.mos.datasets.iter().find_map(|d| d.crypto.as_ref());
        let datasets: Vec<Value> = self
            .mos
            .datasets
            .iter()
            .map(|d| {
                json!({
                    "name": d.name,
                    "dsl_dir": d.dir_obj,
                    "creation_txg": d.head.creation_txg,
                    "referenced_bytes": d.head.referenced_bytes,
                    "encrypted": d.crypto.is_some(),
                    "encryption": d.crypto.as_ref().map(|c| c.suite_name()),
                    "snapshots": d.snapshots.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
                    "clone_origin": d.origin,
                })
            })
            .collect();
        let labels: Vec<Value> = p
            .labels
            .iter()
            .map(|l| {
                json!({
                    "index": l.index,
                    "offset": l.offset,
                    "config_valid": l.config_ok,
                    "uberblocks": l.uberblocks,
                    "error": l.error,
                })
            })
            .collect();
        let vdev = p.vdev_tree();
        let total_bytes = if p.devices().len() > 1 {
            let usable = p.topology.total_usable_bytes(LABEL_SIZE);
            if usable > 0 {
                usable
            } else {
                p.dev().len() & !(LABEL_SIZE - 1)
            }
        } else {
            p.dev().len() & !(LABEL_SIZE - 1)
        };
        ProbeResult {
            kind: FilesystemKind::Zfs,
            confidence: if p.config.as_ref().is_some_and(|c| c.index == 0) {
                ProbeConfidence::Definite
            } else {
                ProbeConfidence::High
            },
            label: Some(self.name.clone()),
            uuid: p.guid().map(|g| format!("{g:016x}")),
            block_size: 1 << p.ashift(),
            total_bytes,
            encrypted: crypto.is_some(),
            encryption_info: crypto.map(|c| encryption_info(Some(c))),
            details: json!({
                "pool_guid": p.guid(),
                "txg": p.active.txg,
                "uberblock_timestamp": p.active.timestamp,
                "spa_version": p.active.version,
                "uberblock_endianness": p.active.endian.name(),
                "history_txgs": p.uberblocks.iter().map(|u| u.txg).collect::<Vec<_>>(),
                "config_label": p.config.as_ref().map(|c| c.index),
                "labels": labels,
                "hostname": cfg.and_then(|c| c.str("hostname")),
                "pool_state": cfg.and_then(|c| c.u64("state")),
                "features_for_read": cfg.map(features).unwrap_or_default(),
                "vdev_type": vdev.and_then(|v| v.str("type")),
                "vdev": p.layout.describe(),
                "topology": p.topology.describe(),
                "member_devices": p.devices().len(),
                "degraded": p.topology.is_degraded(),
                "degraded_members": p.topology.missing_member_count(),
                "ashift": p.ashift(),
                "encrypted_datasets": self
                    .mos
                    .datasets
                    .iter()
                    .filter(|d| d.crypto.is_some())
                    .map(|d| d.name.clone())
                    .collect::<Vec<_>>(),
                "unencrypted_datasets": self
                    .mos
                    .datasets
                    .iter()
                    .filter(|d| d.crypto.is_none())
                    .map(|d| d.name.clone())
                    .collect::<Vec<_>>(),
                "datasets": datasets,
                "encryption_unlock_supported": true,
                "unlocked_datasets": self
                    .mos
                    .datasets
                    .iter()
                    .filter(|d| d.crypto.is_some() && self.is_unlocked(d.dir_obj))
                    .map(|d| d.name.clone())
                    .collect::<Vec<_>>(),
                "warnings": p.warnings.iter().chain(self.mos.warnings.iter()).collect::<Vec<_>>(),
            }),
        }
    }

    /// Whether the master key of DSL directory `dir` is loaded.
    fn is_unlocked(&self, dir: u64) -> bool {
        self.pool.unlocked_dirs().contains(&dir)
    }

    /// Loads the master key of every encrypted dataset `creds` unwraps.
    fn unlock_datasets(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError> {
        let encrypted: Vec<&Dataset> = self
            .mos
            .datasets
            .iter()
            .filter(|d| d.crypto.is_some())
            .collect();
        if encrypted.is_empty() {
            return Ok(());
        }
        let before = self.pool.unlocked_dirs();
        if encrypted.iter().all(|d| before.contains(&d.dir_obj)) {
            return Ok(());
        }
        type KdfCacheKey = (Option<u64>, Option<u64>, Option<u64>);
        let mut wkey_cache: HashMap<KdfCacheKey, Vec<_>> = HashMap::new();
        let mut loaded = 0usize;
        let mut tried = 0usize;
        let mut last_err: Option<BibFsError> = None;
        for ds in &encrypted {
            if before.contains(&ds.dir_obj) {
                continue;
            }
            let Some(obj) = ds.crypto.as_ref().and_then(|c| c.key.as_ref()) else {
                continue;
            };
            // The KDF parameters live at the encryption root.
            let params = if obj.root_ddobj != 0 && obj.root_ddobj != ds.dir_obj {
                self.mos
                    .dataset(obj.root_ddobj)
                    .and_then(|r| r.crypto.as_ref())
                    .and_then(|c| c.key.as_ref())
                    .filter(|r| r.keyformat.is_some())
                    .unwrap_or(obj)
            } else {
                obj
            };
            let ck = (params.keyformat, params.pbkdf2_salt, params.pbkdf2_iters);
            if let std::collections::hash_map::Entry::Vacant(v) = wkey_cache.entry(ck) {
                match crate::crypt::wrapping_keys(creds, params) {
                    Ok(k) => {
                        v.insert(k);
                    }
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                }
            }
            for w in wkey_cache.get(&ck).into_iter().flatten() {
                tried += 1;
                match crate::crypt::unwrap_master_key(obj, w, ds.dir_obj) {
                    Ok(Some(k)) => {
                        self.pool.add_key(k);
                        loaded += 1;
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => last_err = Some(e),
                }
            }
        }
        self.info = self.build_info();
        if loaded > 0 {
            Ok(())
        } else if tried > 0 {
            Err(BibFsError::BadCredentials)
        } else {
            Err(last_err.unwrap_or(BibFsError::BadCredentials))
        }
    }

    fn alloc(&self) -> Option<Arc<BlockBitmap>> {
        self.alloc
            .get_or_init(|| {
                let vt = self.pool.vdev_tree()?;
                crate::spacemap::build(&self.pool, &self.mos, vt)
                    .ok()
                    .map(Arc::new)
            })
            .clone()
    }

    /// Loads a filesystem object set, or explains why it cannot be listed.
    fn load_tree(
        &self,
        bp: &BlkPtr,
        ds: &Dataset,
        sweep: bool,
        opts: &ScanOptions,
    ) -> Result<Result<ZplTree, String>, BibFsError> {
        self.load_tree_pruned(bp, ds, sweep, None, false, opts)
    }

    fn load_tree_pruned(
        &self,
        bp: &BlkPtr,
        ds: &Dataset,
        sweep: bool,
        skip_meta_bps: Option<&HashSet<BlkPtr>>,
        record_meta_bps: bool,
        opts: &ScanOptions,
    ) -> Result<Result<ZplTree, String>, BibFsError> {
        if ds.crypto.is_some() && !self.is_unlocked(ds.dir_obj) {
            return Ok(Err(format!(
                "dataset {} uses ZFS native encryption; its files cannot be listed without unlocking",
                ds.name
            )));
        }
        let (os, mac_warning) =
            match self
                .pool
                .read_objset_verified(bp, ds.dir_obj, ds.crypto.is_some())
            {
                Ok(v) => v,
                Err(e) => {
                    return Ok(Err(format!(
                        "dataset {}: object set unreadable ({e})",
                        ds.name
                    )))
                }
            };
        if os.os_type != ost::ZFS {
            return Ok(Err(format!(
                "dataset {} is not a filesystem (type {}); skipped",
                ds.name, os.os_type
            )));
        }
        let stop = || opts.is_cancelled();
        match zpl::load_pruned(
            &self.pool,
            &os,
            sweep,
            skip_meta_bps,
            record_meta_bps,
            &stop,
        ) {
            Ok(mut t) => {
                // Tree warnings are reported under the dataset's name.
                t.warnings.extend(mac_warning);
                Ok(Ok(t))
            }
            Err(BibFsError::Cancelled) => Err(BibFsError::Cancelled),
            Err(e) => Ok(Err(format!("dataset {}: {e}", ds.name))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn placeholder_root(
        &self,
        ds: &Dataset,
        id: u64,
        parent_id: Option<u64>,
        name: String,
        path: String,
        deleted: bool,
        source: EntrySource,
        origin: &str,
    ) -> FsEntry {
        FsEntry {
            id,
            parent_id,
            name,
            path,
            kind: EntryKind::Directory,
            created: dsl_time(ds.head.creation_time),
            deleted,
            source: if deleted { source } else { EntrySource::Live },
            health: if deleted {
                RecoveryHealth::Unknown
            } else {
                RecoveryHealth::Intact
            },
            fs_meta: json!({
                "dataset": ds.name,
                "dsl_dir": ds.dir_obj,
                "dataset_root": true,
                "encrypted": ds.crypto.is_some(),
                "locked": ds.crypto.is_some() && !self.is_unlocked(ds.dir_obj),
                "found_in": if deleted { origin } else { "live" },
            }),
            ..FsEntry::default()
        }
    }

    /// Places dataset `ds` (with namespace `tree`) relative to the live view.
    #[allow(clippy::too_many_arguments)]
    fn mount_for(
        &self,
        ds: &Dataset,
        tree: Option<&ZplTree>,
        live_tree: Option<&ZplTree>,
        view: &LiveView,
        deleted: bool,
        source: EntrySource,
        origin: &str,
    ) -> Mount {
        let root_obj = tree.map(|t| t.root).unwrap_or(0);
        let id = entry_id(ds.dir_obj, root_obj);
        let base = sanitize_name(last_component(&ds.name).as_bytes(), "dataset");
        let label = ds.name.clone();
        let mut chain = Vec::new();
        let (path, parent_id, name) = match ds.parent_dir.and_then(|p| view.sets.get(&p)) {
            None if ds.parent_dir.is_none() => (format!("/{base}"), None, base.clone()),
            None => (format!("{ORPHAN_DIR}/{label}"), None, base.clone()),
            Some(pv) => {
                // Reuse the parent's (empty) mountpoint directory when there is one.
                if let Some(pt) = &pv.tree {
                    let cand = pt
                        .links
                        .iter()
                        .filter(|(_, l)| l.parent == pt.root && l.name == base.as_bytes())
                        .map(|(o, _)| *o)
                        .min();
                    if let Some(o) = cand {
                        let empty_dir = pt.node(o).is_some_and(|n| n.z.is_dir())
                            && !pt.links.values().any(|l| l.parent == o);
                        if empty_dir {
                            let pctx = Ctx {
                                m: self,
                                dir: pv.ds.dir_obj,
                                dataset: &pv.ds.name,
                                primary: pt,
                                live: Some(pt),
                                mount: &pv.mount,
                                source: EntrySource::Live,
                                origin: "live".into(),
                                live_deleted: HashSet::new(),
                            };
                            let mut sink = Sink::default();
                            let res = pctx.resolve(o, true, &mut sink);
                            return Mount {
                                path: res.path,
                                id: res.id,
                                chain: sink.out,
                                label,
                            };
                        }
                        let n = format!("{base} [dataset]");
                        chain = pv.mount.chain.clone();
                        (format!("{}/{n}", pv.mount.path), pv.mount.id, n)
                    } else {
                        chain = pv.mount.chain.clone();
                        (
                            format!("{}/{base}", pv.mount.path),
                            pv.mount.id,
                            base.clone(),
                        )
                    }
                } else {
                    chain = pv.mount.chain.clone();
                    (
                        format!("{}/{base}", pv.mount.path),
                        pv.mount.id,
                        base.clone(),
                    )
                }
            }
        };
        let root_entry = match tree.and_then(|t| t.node(t.root)) {
            Some(n) => {
                let live_same = live_tree
                    .and_then(|l| l.node(n.obj))
                    .is_some_and(|l| l.z.gen == n.z.gen);
                let del = deleted && !live_same;
                let mut e = self.node_entry(
                    n,
                    NodeCtx {
                        id,
                        parent_id,
                        name,
                        path: path.clone(),
                        dir: ds.dir_obj,
                        dataset: &ds.name,
                        deleted: del,
                        source,
                        origin,
                    },
                );
                e.kind = EntryKind::Directory;
                e.size = 0;
                if let Some(o) = e.fs_meta.as_object_mut() {
                    o.insert("dataset_root".into(), json!(true));
                    o.insert("encrypted".into(), json!(ds.crypto.is_some()));
                    o.insert(
                        "locked".into(),
                        json!(ds.crypto.is_some() && !self.is_unlocked(ds.dir_obj)),
                    );
                }
                e
            }
            None => self.placeholder_root(
                ds,
                id,
                parent_id,
                name,
                path.clone(),
                deleted,
                source,
                origin,
            ),
        };
        chain.push(root_entry);
        Mount {
            path,
            id: Some(id),
            chain,
            label,
        }
    }

    fn live_view(
        &self,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        sweep: bool,
    ) -> Result<LiveView, BibFsError> {
        let mut view = LiveView::default();
        for ds in &self.mos.datasets {
            opts.check_cancelled()?;
            let tree = match self.load_tree_pruned(&ds.head.bp, ds, sweep, None, sweep, opts)? {
                Ok(t) => {
                    for w in &t.warnings {
                        em.warn(format!("{}: {w}", ds.name));
                    }
                    Some(t)
                }
                Err(msg) => {
                    em.warn(msg);
                    None
                }
            };
            let mount = self.mount_for(
                ds,
                tree.as_ref(),
                tree.as_ref(),
                &view,
                false,
                EntrySource::Live,
                "live",
            );
            view.order.push(ds.dir_obj);
            view.sets.insert(
                ds.dir_obj,
                DsView {
                    ds: ds.clone(),
                    tree,
                    mount,
                },
            );
        }
        Ok(view)
    }

    fn live_ctx<'a>(
        &'a self,
        v: &'a DsView,
        t: &'a ZplTree,
        source: EntrySource,
        origin: &str,
    ) -> Ctx<'a> {
        Ctx {
            m: self,
            dir: v.ds.dir_obj,
            dataset: &v.ds.name,
            primary: t,
            live: Some(t),
            mount: &v.mount,
            source,
            origin: origin.into(),
            live_deleted: t
                .unlinked
                .iter()
                .chain(t.unreachable.iter())
                .copied()
                .collect(),
        }
    }

    fn emit_live(&self, view: &LiveView, sink: &mut Sink) {
        for dir in &view.order {
            let Some(v) = view.sets.get(dir) else {
                continue;
            };
            for e in &v.mount.chain {
                sink.push(e.clone());
            }
            let Some(t) = &v.tree else { continue };
            for n in t.nodes.values() {
                sink.seen.insert(signature(&n.z));
            }
            let ctx = self.live_ctx(v, t, EntrySource::Live, "live");
            let mut objs: Vec<u64> = t.links.keys().copied().collect();
            objs.sort_unstable();
            for obj in objs {
                ctx.resolve(obj, false, sink);
            }
        }
    }

    /// Unlinked-set objects (fast) and, with `orphans`, unreachable objects.
    fn emit_live_deleted(&self, view: &LiveView, orphans: bool, sink: &mut Sink) {
        for dir in &view.order {
            let Some(v) = view.sets.get(dir) else {
                continue;
            };
            let Some(t) = &v.tree else { continue };
            let ctx = self.live_ctx(v, t, EntrySource::DeletedFast, "unlinked set");
            for &obj in &t.unlinked {
                ctx.resolve(obj, false, sink);
            }
            if orphans {
                let ctx = self.live_ctx(v, t, EntrySource::DeletedOrphan, "unreferenced dnode");
                for &obj in &t.unreachable {
                    ctx.resolve(obj, false, sink);
                }
            }
        }
    }

    /// Emits the objects of `ctx.primary` that are gone from the live tree (and, with
    /// `include_live`, the others as they are today).
    fn emit_diff(&self, ctx: &Ctx<'_>, include_live: bool, sink: &mut Sink) {
        let mut objs: Vec<u64> = ctx.primary.nodes.keys().copied().collect();
        objs.sort_unstable();
        for n in ctx.primary.nodes.values() {
            sink.seen.insert(signature(&n.z));
        }
        for obj in objs {
            if ctx.is_root(obj) {
                continue;
            }
            match ctx.version(obj) {
                Some(Ver::Live) => {
                    if include_live && ctx.primary.links.contains_key(&obj) {
                        ctx.resolve(obj, false, sink);
                    }
                }
                Some(Ver::Old) => {
                    // Objects deleted-but-open in both states are reported by the live
                    // unlinked-set / orphan phases with their proper source.
                    let same_as_live_deleted = ctx.live_deleted.contains(&obj)
                        && !ctx.primary.links.contains_key(&obj)
                        && ctx
                            .live
                            .and_then(|l| l.node(obj))
                            .zip(ctx.primary.node(obj))
                            .is_some_and(|(l, p)| l.z.gen == p.z.gen);
                    if !same_as_live_deleted {
                        ctx.resolve(obj, false, sink);
                    }
                }
                None => {}
            }
        }
    }

    /// Diffs every filesystem of an older txg against the live view.
    #[allow(clippy::too_many_arguments)]
    fn scan_txg(
        &self,
        ub: &crate::label::Uberblock,
        view: &LiveView,
        opts: &ScanOptions,
        include_live: bool,
        sweep: bool,
        swept: &mut SweptMeta,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        let txg = ub.txg;
        let origin = format!("{TXG_PREFIX}{txg}");
        let old = match dsl::load(
            &self.pool,
            &ub.rootbp,
            &sanitize_name(self.name.as_bytes(), "pool"),
        ) {
            Ok(m) => m,
            Err(e) => {
                em.warn(format!("txg {txg}: MOS unreadable ({e})"));
                return Ok(());
            }
        };
        for w in &old.warnings {
            em.warn(format!("txg {txg}: {w}"));
        }
        for ds in &old.datasets {
            opts.check_cancelled()?;
            let live = view.sets.get(&ds.dir_obj);
            let unchanged = live.is_some_and(|l| l.ds.head.bp == ds.head.bp);
            if unchanged && !include_live {
                continue;
            }
            let live_tree = live.and_then(|l| l.tree.as_ref());
            let tree = match self.load_swept(
                &ds.head.bp,
                ds,
                sweep,
                include_live,
                live_tree,
                swept,
                opts,
            )? {
                Ok(t) => t,
                Err(msg) => {
                    if live.is_none() || ds.crypto.is_none() {
                        em.warn(format!("txg {txg}: {msg}"));
                    }
                    continue;
                }
            };
            let fallback;
            let mount = match live {
                Some(l) => &l.mount,
                None => {
                    fallback = self.mount_for(
                        ds,
                        Some(&tree),
                        None,
                        view,
                        true,
                        EntrySource::DeletedCheckpoint,
                        &origin,
                    );
                    &fallback
                }
            };
            let ctx = Ctx {
                m: self,
                dir: ds.dir_obj,
                dataset: &ds.name,
                primary: &tree,
                live: live_tree,
                mount,
                source: EntrySource::DeletedCheckpoint,
                origin: origin.clone(),
                live_deleted: live_tree
                    .map(|t| {
                        t.unlinked
                            .iter()
                            .chain(t.unreachable.iter())
                            .copied()
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            if live.is_none() {
                // A destroyed dataset: its root directory is itself recovered.
                for e in &mount.chain {
                    sink.push(e.clone());
                }
            }
            self.emit_diff(&ctx, include_live, sink);
        }
        Ok(())
    }

    /// Loads an older object set, sweeping its dnode array (with `sweep`) minus the
    /// subtrees already swept in the live tree or an earlier older state, and records
    /// the subtrees it swept. With `include_live` nothing is pruned (the scan reports
    /// that state as a whole).
    #[allow(clippy::too_many_arguments)]
    fn load_swept(
        &self,
        bp: &BlkPtr,
        ds: &Dataset,
        sweep: bool,
        include_live: bool,
        live_tree: Option<&ZplTree>,
        swept: &mut SweptMeta,
        opts: &ScanOptions,
    ) -> Result<Result<ZplTree, String>, BibFsError> {
        let live_bps = live_tree
            .filter(|lt| !lt.meta_bps.is_empty())
            .map(|lt| &lt.meta_bps);
        let skip = if include_live {
            None
        } else {
            swept.get(&ds.dir_obj).or(live_bps)
        };
        let tree = self.load_tree_pruned(bp, ds, sweep, skip, sweep, opts)?;
        if let (Ok(t), true) = (&tree, sweep) {
            let seen = swept
                .entry(ds.dir_obj)
                .or_insert_with(|| live_bps.cloned().unwrap_or_default());
            seen.extend(t.meta_bps.iter().copied());
        }
        Ok(tree)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_snapshot(
        &self,
        dir: u64,
        snap: &Snapshot,
        full: &str,
        view: &LiveView,
        opts: &ScanOptions,
        include_live: bool,
        swept: Option<&mut SweptMeta>,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        let Some(live) = view.sets.get(&dir) else {
            return Ok(());
        };
        if !include_live && live.ds.head.bp == snap.ds.bp {
            return Ok(());
        }
        // During a deep scan the snapshot's dnode array is swept too (objects only
        // its unlinked set or no directory references), pruned by what was swept.
        let loaded = match swept {
            Some(swept) => self.load_swept(
                &snap.ds.bp,
                &live.ds,
                true,
                include_live,
                live.tree.as_ref(),
                swept,
                opts,
            )?,
            None => self.load_tree(&snap.ds.bp, &live.ds, false, opts)?,
        };
        let tree = match loaded {
            Ok(t) => t,
            Err(msg) => {
                em.warn(format!("snapshot {full}: {msg}"));
                return Ok(());
            }
        };
        let live_tree = live.tree.as_ref();
        let ctx = Ctx {
            m: self,
            dir,
            dataset: &live.ds.name,
            primary: &tree,
            live: live_tree,
            mount: &live.mount,
            source: EntrySource::DeletedSnapshot,
            origin: format!("{SNAP_PREFIX}{full}"),
            live_deleted: live_tree
                .map(|t| {
                    t.unlinked
                        .iter()
                        .chain(t.unreachable.iter())
                        .copied()
                        .collect()
                })
                .unwrap_or_default(),
        };
        self.emit_diff(&ctx, include_live, sink);
        Ok(())
    }

    /// Tier 2 raw sweep: free space is searched for stale dnode blocks (raw or
    /// LZ4-compressed) describing files whose first data block still verifies, and the
    /// whole device for orphaned uberblocks. With `fused` the engine's carving sweep
    /// supplies the bytes; finds are streamed as they accumulate.
    fn sweep_dnodes(
        &self,
        view: &LiveView,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
        fused: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let dev = self.pool.dev();
        let end = dev.len().saturating_sub(2 * LABEL_SIZE) & !(LABEL_SIZE - 1);
        let start = VDEV_LABEL_START;
        let mut st = OrphanSweep::new(self, view, ByteScanner::new(start, end, self.alloc()));
        if let Some(sweep) = fused {
            let (report, error) = {
                let mut obs = FusedObserver {
                    st: &mut st,
                    em,
                    sink,
                    opts,
                    error: None,
                };
                let r = sweep.run(&mut obs);
                (r, obs.error)
            };
            if let Some(e) = error {
                return Err(e);
            }
            match report {
                Ok(r) if r.complete && !opts.is_cancelled() => return st.finish(em, opts, sink),
                // Paused or cancelled: still emit the swept dnodes and queued uberblocks.
                Ok(_) | Err(BibFsError::Cancelled) => {
                    st.finish(em, &finish_opts(opts), sink)?;
                    return Err(BibFsError::Cancelled);
                }
                Err(e) => em.warn(format!(
                    "combined sweep failed ({e}); sweeping free space directly"
                )),
            }
        }
        if end <= start {
            return st.finish(em, opts, sink);
        }
        // Labels L0 / L1 and the boot area hold no dnodes but may hold old uberblocks:
        // the driver already read the four label rings, so start at the allocatable area.
        let mut pos = start;
        let total = end - start;
        let mut buf = vec![0u8; SWEEP_CHUNK];
        while pos < end {
            if opts.is_cancelled() {
                st.finish(em, &finish_opts(opts), sink)?;
                return Err(BibFsError::Cancelled);
            }
            let n = usize::try_from((end - pos).min(SWEEP_CHUNK as u64)).unwrap_or(0);
            let Some(window) = buf.get_mut(..n) else {
                break;
            };
            if dev.read_exact_at(pos, window).is_err() {
                em.warn(format!("dnode sweep: unreadable region at {pos:#x}"));
            } else {
                st.feed(pos, window);
            }
            pos = pos.saturating_add(n as u64);
            if st.should_flush() {
                match st.flush(em, opts, sink) {
                    Ok(()) => {}
                    Err(BibFsError::Cancelled) => {
                        st.finish(em, &finish_opts(opts), sink)?;
                        return Err(BibFsError::Cancelled);
                    }
                    Err(e) => return Err(e),
                }
            }
            em.progress("dnode sweep", pos - start, total);
        }
        st.finish(em, opts, sink)
    }

    fn first_block_verifies(&self, dn: &Dnode, z: &Znode) -> bool {
        if z.size == 0 || z.symlink.is_some() {
            return false;
        }
        match self.pool.object_l0_bp(dn, 0) {
            Ok(Some(bp)) if bp.is_embedded() => self.pool.read_bp(&bp).is_ok(),
            Ok(Some(bp)) if !bp.is_hole() => self.pool.read_physical(&bp, 0).is_ok(),
            _ => false,
        }
    }

    /// Describes a file's blocks. The level-0 block pointers are walked lazily and
    /// not kept: the walk stops at the first block that needs decoding (compressed,
    /// encrypted, gang, RAID-Z ...), since such files are read through their dnode and
    /// have no device runs; its codecs are then those of that block.
    fn content(&self, dn: &Dnode) -> Content {
        let mut c = Content::default();
        let bs = dn.data_block_size();
        let mut damaged = false;
        let decode = std::cell::Cell::new(false);
        let r = self.pool.walk_l0(
            dn,
            &|| decode.get(),
            &mut |id, bp| {
                if c.first.is_none() {
                    c.first = Some(*bp);
                }
                let name = compress::name(bp.compress());
                if !compress::is_uncompressed(bp.compress()) && !c.compressions.contains(&name) {
                    c.compressions.push(name);
                }
                if bp.uses_crypt() {
                    c.encrypted = true;
                }
                let plain = !bp.is_embedded()
                    && compress::is_uncompressed(bp.compress())
                    && !bp.dva(0).gang
                    && !self.pool.is_multi_device()
                    && bp.dva(0).vdev == self.pool.layout.top_id
                    && !matches!(self.pool.layout.kind, VdevKind::RaidZ { .. })
                    && !bp.uses_crypt()
                    && bp.lsize() == bs.max(bp.lsize());
                let phys = bp.dva(0).phys();
                let (true, Some(phys)) = (plain, phys) else {
                    c.needs_decode = true;
                    decode.set(true);
                    return;
                };
                let lo = id.saturating_mul(bs);
                let len = bp.lsize();
                match c.runs.last_mut() {
                    Some(last)
                        if last.logical_end() == lo
                            && last.phys_offset.and_then(|p| p.checked_add(last.len))
                                == Some(phys) =>
                    {
                        last.len += len;
                    }
                    _ => c.runs.push(ExtentRun {
                        logical_offset: lo,
                        phys_offset: Some(phys),
                        len,
                    }),
                }
            },
            &mut |_, _, _| damaged = true,
        );
        c.damaged = damaged || r.is_err();
        // The dnode's own block pointers tell whether the dataset encrypts it, even when
        // no level-0 block could be reached.
        c.encrypted |= dn.blkptr.iter().any(|b| !b.is_hole() && b.uses_crypt());
        if c.damaged || c.encrypted {
            // Unreachable blocks must be read (and fail) through the dnode, never be
            // zero-filled gaps between device runs.
            c.needs_decode = true;
        }
        c
    }

    /// The health of a deleted file's content from the allocation bitmap, without
    /// reading data: blocks still referenced (unlinked set, snapshots) cannot have been
    /// reused; otherwise up to [`HEALTH_SAMPLES`] blocks, spread over the file, are
    /// looked up and scored by how much of them is still free. An allocated block born
    /// no later than the dataset's newest snapshot (DSL directory `dir`) counts as
    /// intact: that snapshot may be what still holds it.
    fn bitmap_health(
        &self,
        dn: &Dnode,
        c: &Content,
        size: u64,
        source: EntrySource,
        dir: u64,
    ) -> RecoveryHealth {
        if c.first.is_none() {
            return if size == 0 && !c.damaged {
                RecoveryHealth::Intact
            } else {
                RecoveryHealth::Unknown
            };
        }
        if matches!(
            source,
            EntrySource::DeletedFast | EntrySource::DeletedSnapshot
        ) {
            return if c.damaged {
                RecoveryHealth::Unknown
            } else {
                RecoveryHealth::Intact
            };
        }
        let Some(bitmap) = self.alloc() else {
            return RecoveryHealth::Unknown;
        };
        let snap_txg = self.mos.dataset(dir).map_or(0, |d| {
            d.snapshots
                .iter()
                .map(|s| s.ds.creation_txg)
                .chain([d.head.prev_snap_txg])
                .max()
                .unwrap_or(0)
        });
        let last = dn.maxblkid;
        let picks: Vec<u64> = if last < HEALTH_SAMPLES as u64 {
            (0..=last).collect()
        } else {
            (0..HEALTH_SAMPLES as u64)
                .map(|k| k * last / (HEALTH_SAMPLES as u64 - 1))
                .collect()
        };
        let (mut free, mut total) = (0f64, 0usize);
        for id in picks {
            let bp = match self.pool.object_l0_bp(dn, id) {
                Ok(Some(bp)) if !bp.is_hole() => bp,
                Ok(_) => continue,
                Err(_) => {
                    total += 1;
                    continue;
                }
            };
            total += 1;
            if bp.is_embedded() {
                free += 1.0;
                continue;
            }
            let d = bp.dva(0);
            let score = match (d.vdev == self.pool.layout.top_id, d.phys()) {
                (true, Some(phys)) => bitmap.is_range_allocated(phys, d.asize.max(1)),
                _ => RecoveryHealth::Unknown,
            };
            let score = match score {
                RecoveryHealth::Overwritten | RecoveryHealth::Partial { .. }
                    if bp.phys_birth() <= snap_txg =>
                {
                    RecoveryHealth::Intact
                }
                s => s,
            };
            free += match score {
                RecoveryHealth::Intact => 1.0,
                RecoveryHealth::Partial { intact_ratio } => f64::from(intact_ratio),
                RecoveryHealth::Overwritten => 0.0,
                // Not covered by this disk's space maps: no evidence either way.
                _ => {
                    total -= 1;
                    continue;
                }
            };
        }
        if total == 0 {
            return RecoveryHealth::Unknown;
        }
        RecoveryHealth::from_ratio(free / total as f64)
    }

    fn node_entry(&self, n: &Node, cx: NodeCtx<'_>) -> FsEntry {
        let z = &n.z;
        let kind = if z.is_dir() {
            EntryKind::Directory
        } else if z.is_file() {
            EntryKind::File
        } else if z.is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::Other
        };
        let size = if kind == EntryKind::Directory {
            0
        } else {
            z.size
        };
        let mut c = Content::default();
        if kind == EntryKind::File || (kind == EntryKind::Symlink && z.symlink.is_none()) {
            c = self.content(&n.dnode);
        }
        let health = if !cx.deleted {
            RecoveryHealth::Intact
        } else if kind == EntryKind::Directory {
            RecoveryHealth::Unknown
        } else if z.symlink.is_some() {
            RecoveryHealth::Intact
        } else {
            self.bitmap_health(&n.dnode, &c, size, cx.source, cx.dir)
        };
        let ts = |t: crate::sa::Ts| json!({"sec": t.sec, "nsec": t.nsec});
        let mut meta = json!({
            "dataset": cx.dataset,
            "dsl_dir": cx.dir,
            "object": n.obj,
            "generation": z.gen,
            "found_in": cx.origin,
            "mode": z.mode,
            "uid": z.uid,
            "gid": z.gid,
            "links": z.links,
            "parent_object": z.parent,
            "flags": z.flags,
            "attributes": if z.sa { "sa" } else { "znode" },
            "atime": ts(z.atime),
            "mtime": ts(z.mtime),
            "ctime": ts(z.ctime),
            "crtime": ts(z.crtime),
            "block_size": n.dnode.data_block_size(),
            "levels": n.dnode.nlevels,
            "compression": c.compressions,
            "encrypted": c.encrypted,
        });
        if let Some(o) = meta.as_object_mut() {
            if let Some(s) = &z.symlink {
                o.insert("symlink_target".into(), json!(to_hex(s)));
            }
            if c.needs_decode || (kind == EntryKind::Symlink && z.symlink.is_none()) {
                o.insert("dnode".into(), json!(to_hex(&n.dnode.encode())));
                o.insert("dnode_endian".into(), json!(n.dnode.endian.name()));
            }
            if c.damaged {
                o.insert("damaged_indirect_blocks".into(), json!(true));
            }
            if let Some(bp) = &c.first {
                o.insert("first_block".into(), bp.describe());
            }
        }
        let mut runs = if c.needs_decode { Vec::new() } else { c.runs };
        runs.retain(|r| r.logical_offset < size.max(1));
        FsEntry {
            id: cx.id,
            parent_id: cx.parent_id,
            name: cx.name,
            path: cx.path,
            kind,
            size,
            created: z.crtime.to_ms(),
            modified: z.mtime.to_ms(),
            accessed: z.atime.to_ms(),
            deleted: cx.deleted,
            source: cx.source,
            health,
            extents: runs,
            fs_meta: meta,
        }
    }

    fn parse_target(&self, h: &str) -> Result<Target, BibFsError> {
        let nf = || BibFsError::NotFound(format!("history point {h:?}"));
        if let Some(t) = h.strip_prefix(TXG_PREFIX) {
            let t: u64 = t.parse().map_err(|_| nf())?;
            if t == self.pool.active.txg {
                return Ok(Target::Live);
            }
            return self
                .pool
                .uberblocks
                .iter()
                .find(|u| u.txg == t)
                .cloned()
                .map(Target::Txg)
                .ok_or_else(nf);
        }
        if let Some(s) = h.strip_prefix(SNAP_PREFIX) {
            let mut hits = Vec::new();
            for d in &self.mos.datasets {
                for snap in &d.snapshots {
                    let full = format!("{}@{}", d.name, snap.name);
                    if full == s || (!s.contains('@') && snap.name == s) {
                        hits.push((d.dir_obj, snap.clone(), full));
                    }
                }
            }
            if hits.len() > 1 {
                return Err(BibFsError::InvalidArgument(format!(
                    "snapshot name {s:?} is ambiguous; use snap:<dataset>@<name>"
                )));
            }
            if let Some((dir, snap, full)) = hits.pop() {
                return Ok(Target::Snapshot(dir, snap, full));
            }
        }
        Err(nf())
    }

    fn read_dnode_content(
        &self,
        entry: &FsEntry,
        dn: &Dnode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        let size = entry.size;
        if offset >= size {
            return Ok(0);
        }
        let end = offset.saturating_add(buf.len() as u64).min(size);
        let total = usize::try_from(end - offset).unwrap_or(0);
        let Some(buf) = buf.get_mut(..total) else {
            return Ok(0);
        };
        buf.fill(0);
        let bs = dn.data_block_size();
        if bs == 0 {
            return Err(corrupt("file with zero block size"));
        }
        let mut pos = offset;
        while pos < end {
            let blkid = pos / bs;
            let in_blk = pos % bs;
            let take = (bs - in_blk).min(end - pos);
            // A block that fails its checksum (or MAC) on every copy is an error, never
            // zeros: the caller decides whether to skip or zero-fill the range.
            if let Some(b) = self.pool.read_object_block(dn, blkid)? {
                let s = usize::try_from(in_blk).unwrap_or(usize::MAX);
                let n = usize::try_from(take).unwrap_or(0);
                let d = usize::try_from(pos - offset).unwrap_or(usize::MAX);
                if let (Some(src), Some(dst)) = (
                    b.data.get(s..s.saturating_add(n)),
                    buf.get_mut(d..d.saturating_add(n)),
                ) {
                    dst.copy_from_slice(src);
                }
            }
            pos += take;
        }
        Ok(total)
    }
}

fn dsl_time(secs: u64) -> Option<i64> {
    (secs != 0)
        .then(|| bib_fs::time::from_unix_secs(i64::try_from(secs).ok()?))
        .flatten()
}

fn plausible(z: &Znode, max_txg: u64) -> bool {
    let fmt = z.mode & crate::sa::S_IFMT;
    let types_ok =
        fmt == crate::sa::S_IFREG || fmt == crate::sa::S_IFDIR || fmt == crate::sa::S_IFLNK;
    types_ok
        && z.gen > 0
        && z.gen <= max_txg
        && z.size < (1 << 50)
        && z.links < (1 << 20)
        && z.crtime.nsec < 1_000_000_000
        && z.mtime.nsec < 1_000_000_000
        && z.crtime.sec < (1 << 40)
}

impl MountedFs for ZfsMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError> {
        self.unlock_datasets(creds)
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let mut out = Vec::new();
        let active = self.pool.active.txg;
        for ub in &self.pool.uberblocks {
            out.push(HistoryPoint {
                id: format!("{TXG_PREFIX}{}", ub.txg),
                kind: HistoryKind::Generation,
                label: if ub.txg == active {
                    format!("Transaction group {} (current)", ub.txg)
                } else {
                    format!("Transaction group {} (uberblock rollback)", ub.txg)
                },
                sequence: ub.txg,
                timestamp: dsl_time(ub.timestamp),
                entry_count: None,
            });
        }
        for d in &self.mos.datasets {
            for s in &d.snapshots {
                out.push(HistoryPoint {
                    id: format!("{SNAP_PREFIX}{}@{}", d.name, s.name),
                    kind: HistoryKind::Snapshot,
                    label: format!("Snapshot {}@{}", d.name, s.name),
                    sequence: s.ds.creation_txg,
                    timestamp: dsl_time(s.ds.creation_time),
                    entry_count: None,
                });
            }
        }
        out.sort_by(|a, b| (a.sequence, &a.id).cmp(&(b.sequence, &b.id)));
        Ok(out)
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.scan_impl(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        self.scan_impl(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(self
            .alloc()
            .map(|a| Box::new(a) as Box<dyn AllocationBitmap>))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        self.read_entry(entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.pool.dev().read_at(phys_offset, buf)?)
    }
}

impl ZfsMounted {
    fn scan_impl(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        mut fused: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let target = match &opts.history_id {
            None => Target::Live,
            Some(h) => self.parse_target(h)?,
        };
        let mut em = Emitter::new(emit);
        for w in self.pool.warnings.iter().chain(self.mos.warnings.iter()) {
            em.warn(w.clone());
        }
        let deep = opts.mode != ScanMode::FastOnly;
        if opts.history_id.is_none() && deep {
            let points = self.history_points()?;
            em.event(ScanEvent::HistoryPoints(points));
        }
        em.phase("live tree");
        let view = self.live_view(opts, &mut em, deep && matches!(target, Target::Live))?;
        let mut sink = Sink::default();
        match target {
            Target::Live => {
                if opts.include_live {
                    self.emit_live(&view, &mut sink);
                } else {
                    for v in view.sets.values() {
                        if let Some(t) = &v.tree {
                            for n in t.nodes.values() {
                                sink.seen.insert(signature(&n.z));
                            }
                        }
                    }
                }
                if !deep {
                    self.emit_live_deleted(&view, false, &mut sink);
                }
                flush_sink(&mut em, &mut sink, opts)?;
                em.progress("live tree", em.found(), 0);
                if deep {
                    let active = self.pool.active.txg;
                    let mut swept = SweptMeta::new();
                    for ub in self.pool.uberblocks.iter().filter(|u| u.txg < active) {
                        opts.check_cancelled()?;
                        em.phase(&format!("txg {}", ub.txg));
                        self.scan_txg(
                            ub, &view, opts, false, true, &mut swept, &mut em, &mut sink,
                        )?;
                        flush_sink(&mut em, &mut sink, opts)?;
                    }
                    for dir in &view.order {
                        let Some(v) = view.sets.get(dir) else {
                            continue;
                        };
                        for s in v.ds.snapshots.iter().rev() {
                            opts.check_cancelled()?;
                            let full = format!("{}@{}", v.ds.name, s.name);
                            em.phase(&format!("snapshot {full}"));
                            self.scan_snapshot(
                                *dir,
                                s,
                                &full,
                                &view,
                                opts,
                                false,
                                Some(&mut swept),
                                &mut em,
                                &mut sink,
                            )?;
                            flush_sink(&mut em, &mut sink, opts)?;
                        }
                    }
                    em.phase("orphans");
                    self.emit_live_deleted(&view, true, &mut sink);
                    flush_sink(&mut em, &mut sink, opts)?;
                    let sweep = fused.take();
                    if sweep.is_some() || opts.mode == ScanMode::FullWithCarve {
                        em.phase("dnode sweep");
                        self.sweep_dnodes(&view, opts, &mut em, &mut sink, sweep)?;
                        flush_sink(&mut em, &mut sink, opts)?;
                    }
                }
            }
            Target::Txg(ub) => {
                em.phase(&format!("txg {}", ub.txg));
                self.scan_txg(
                    &ub,
                    &view,
                    opts,
                    opts.include_live,
                    deep,
                    &mut SweptMeta::new(),
                    &mut em,
                    &mut sink,
                )?;
                flush_sink(&mut em, &mut sink, opts)?;
            }
            Target::Snapshot(dir, snap, full) => {
                em.phase(&format!("snapshot {full}"));
                self.scan_snapshot(
                    dir,
                    &snap,
                    &full,
                    &view,
                    opts,
                    opts.include_live,
                    None,
                    &mut em,
                    &mut sink,
                )?;
                flush_sink(&mut em, &mut sink, opts)?;
            }
        }
        em.progress("done", em.found(), em.found());
        Ok(())
    }

    fn read_entry(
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
        let meta = &entry.fs_meta;
        if let Some(t) = meta.get("symlink_target").and_then(Value::as_str) {
            let data = from_hex(t).ok_or_else(|| corrupt("malformed symlink target in fs_meta"))?;
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let src = data.get(start..).unwrap_or_default();
            let n = src.len().min(buf.len());
            if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                d.copy_from_slice(s);
            }
            return Ok(n);
        }
        let dir = meta.get("dsl_dir").and_then(Value::as_u64).unwrap_or(0);
        if meta.get("encrypted").and_then(Value::as_bool) == Some(true) && !self.is_unlocked(dir) {
            return Err(BibFsError::Locked(format!(
                "{} is protected by ZFS native encryption",
                entry.path
            )));
        }
        if let Some(hex) = meta.get("dnode").and_then(Value::as_str) {
            let raw = from_hex(hex).ok_or_else(|| corrupt("malformed dnode in fs_meta"))?;
            let e = match meta.get("dnode_endian").and_then(Value::as_str) {
                Some("big") => Endian::Big,
                _ => Endian::Little,
            };
            let dn = Dnode::parse(&raw, e).ok_or_else(|| corrupt("malformed dnode in fs_meta"))?;
            // The entry's dataset key is loaded (checked above): a block that no key
            // authenticates has been damaged or tampered with.
            return self
                .read_dnode_content(entry, &dn, offset, buf)
                .map_err(|err| match err {
                    BibFsError::Locked(msg) => corrupt(format!("{}: {msg}", entry.path)),
                    other => other,
                });
        }
        Ok(read_from_extents(
            self.pool.dev().as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }
}
