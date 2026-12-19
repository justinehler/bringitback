//! BringItBack driver: [`BtrfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace
//!
//! The top-level filesystem tree (id 5) is the root of every path: its root directory
//! is not emitted and its children are `/name` with no parent. Every other subvolume
//! appears as a directory at the place it is linked (`ROOT_REF`), so `/home/user/a.txt`
//! may live in subvolume `home`. Read-only snapshots (other than the default
//! subvolume) are not part of the live namespace: they are [`HistoryKind::Snapshot`]
//! points instead. Subvolumes whose link cannot be resolved live under
//! [`ORPHAN_DIR`].
//!
//! # Entry ids
//!
//! `id = (slot << 40) | inode`, where `slot` is 1 for tree 5 and `tree_id - 254` for
//! subvolumes. An inode of an older generation whose number was reused by a different
//! live inode gets a synthetic id with the top bit set (a hash of tree, inode and
//! inode generation), so ids are unique and stable across scans.
//!
//! # Deleted-file recovery
//!
//! In [`ScanMode::DeepMetadata`] and above a live scan adds, in this order:
//!
//! 1. **Tier 1A** — the four superblock backup roots ([`HistoryKind::Generation`]):
//!    every filesystem tree of an older generation is diffed against the live tree
//!    ([`EntrySource::DeletedCheckpoint`]), with original names and paths;
//! 2. **Tier 1B** — read-only snapshots diffed against their source subvolume
//!    ([`EntrySource::DeletedSnapshot`]);
//! 3. **Tier 2** — a sweep of the metadata and system chunks (the whole device,
//!    including unallocated space, in [`ScanMode::FullWithCarve`]) for orphaned
//!    copy-on-write leaves
//!    ([`EntrySource::DeletedOrphan`]); records are merged per tree, nested deleted
//!    directories are rebuilt and detached subtrees are placed under [`ORPHAN_DIR`].
//!
//!    The orphan pool is **incremental**: recovered folders and files are streamed
//!    while the sweep runs (every [`FLUSH_LEAVES`] new leaves or [`FLUSH_BYTES`] of
//!    device), and re-emitted with the same id when later leaves improve them — a
//!    synthetic `#<inode>` placeholder folder gains its real name and place, a file its
//!    inode item or missing extents. With [`MountedFs::scan_with_sweep`] the sweep is
//!    the engine's single carving pass over the device: no second full read.
//!
//! Deleted entries are scored against the live extent tree (see [`crate::alloc`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use bib_fs::stream::Emitter;
use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockDevice, BlockSweep, EntryKind,
    EntrySource, ExtentRun, FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint,
    MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
    SweepObserver, UnlockCredentials, ORPHAN_DIR,
};
use serde_json::{json, Value};

use crate::alloc::{AllocIndex, DiskRun};
use crate::btree::RootPtr;
use crate::checksum::Verify;
use crate::chunk::PhysRange;
use crate::compress::decompress;
use crate::fstree::{normalize_extents, TreeData, ROOT_DIR_INO};
use crate::structs::{
    chunk_type, objectid, BackupRoot, Compression, ExtentBody, FileExtent, InodeItem, RootRef,
    S_IFDIR, S_IFREG,
};
use crate::sweep::{normalize_ranges, LeafHarvester, LiveBlocks, SWEEP_CHUNK};
use crate::volume::{choose_superblock, read_superblocks, BtrfsFs, OpenOptions, RootTree};
use bib_io::bytes::{
    fnv64_words as fnv64, format_uuid, from_hex, sanitize_component as sanitize_name, to_hex,
};

/// Prefix of generation history ids.
pub const GENERATION_PREFIX: &str = "generation:";
/// Prefix of snapshot history ids.
pub const SNAPSHOT_PREFIX: &str = "snapshot:";
/// Bits of an entry id holding the inode number.
pub const INO_BITS: u32 = 40;
const SLOT_LIMIT: u64 = 1 << 23;
const MAX_PATH_DEPTH: usize = 4096;
/// Largest disk extent read for decompression.
const MAX_DISK_EXTENT: u64 = 16 << 20;
/// New orphaned leaves that trigger an incremental flush of the orphan pool.
pub const FLUSH_LEAVES: u64 = 256;
/// Swept bytes after which pending orphaned leaves are flushed.
pub const FLUSH_BYTES: u64 = 64 << 20;

/// Builds the entry id of `ino` in filesystem tree `tree`.
pub fn entry_id(tree: u64, ino: u64) -> u64 {
    let slot = if tree == objectid::FS_TREE {
        Some(1)
    } else if tree >= objectid::FIRST_FREE {
        Some(tree - 254)
    } else {
        None
    };
    match slot {
        Some(s) if s < SLOT_LIMIT && ino < (1 << INO_BITS) => (s << INO_BITS) | ino,
        _ => synthetic_id(tree, ino, 0),
    }
}

/// Id for an inode that cannot use [`entry_id`] (reused inode number, huge ids).
pub fn synthetic_id(tree: u64, ino: u64, generation: u64) -> u64 {
    (1 << 63) | (fnv64(&[tree, ino, generation]) >> 1)
}

/// The Btrfs filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct BtrfsDriver;

impl BtrfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Btrfs];

impl FilesystemDriver for BtrfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Btrfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let cands = read_superblocks(dev);
        let chosen = choose_superblock(&cands).or_else(|| cands.first())?;
        let sb = chosen.sb.as_ref()?;
        let confidence = if chosen.is_good() && chosen.csum == Verify::Ok {
            if chosen.mirror == 0 {
                ProbeConfidence::Definite
            } else {
                ProbeConfidence::High
            }
        } else if chosen.is_good() {
            ProbeConfidence::High
        } else if chosen.valid {
            ProbeConfidence::Medium
        } else {
            ProbeConfidence::Low
        };
        Some(ProbeResult {
            kind: FilesystemKind::Btrfs,
            confidence,
            label: (!sb.label.is_empty()).then(|| sb.label.clone()),
            uuid: Some(format_uuid(&sb.fsid)),
            block_size: sb.sectorsize,
            total_bytes: sb.total_bytes,
            encrypted: false,
            encryption_info: None,
            details: json!({
                "generation": sb.generation,
                "superblock_mirror": chosen.mirror,
                "superblock_offset": chosen.offset,
                "checksum_type": sb.csum_type.name(),
                "checksum_valid": chosen.csum == Verify::Ok,
                "primary_superblock_damaged": chosen.mirror != 0,
                "nodesize": sb.nodesize,
                "num_devices": sb.num_devices,
                "devid": sb.dev_item.devid,
            }),
        })
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = BtrfsFs::open(dev, OpenOptions::default())?;
        let info = build_info(&fs);
        Ok(Box::new(BtrfsMounted {
            fs,
            info,
            alloc: Mutex::new(None),
            cache: Mutex::new(None),
        }))
    }

    fn open_multi(
        &self,
        devs: Vec<Arc<dyn BlockDevice>>,
    ) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = BtrfsFs::open_multi(devs, OpenOptions::default())?;
        let info = build_info(&fs);
        Ok(Box::new(BtrfsMounted {
            fs,
            info,
            alloc: Mutex::new(None),
            cache: Mutex::new(None),
        }))
    }
}

fn build_info(fs: &BtrfsFs) -> ProbeResult {
    let sb = fs.superblock();
    let roots = fs.roots();
    let subvols: Vec<Value> = roots
        .fs_trees()
        .into_iter()
        .filter_map(|id| {
            let r = roots.item(id)?;
            Some(json!({
                "id": id,
                "name": roots.name_of(id),
                "snapshot": r.is_snapshot(),
                "readonly": r.is_readonly(),
                "deleted": roots.is_deleted(id),
                "uuid": format_uuid(&r.uuid),
                "generation": r.generation,
            }))
        })
        .collect();
    ProbeResult {
        kind: FilesystemKind::Btrfs,
        confidence: if fs.superblock_csum() == Verify::Ok {
            ProbeConfidence::Definite
        } else {
            ProbeConfidence::High
        },
        label: (!sb.label.is_empty()).then(|| sb.label.clone()),
        uuid: Some(format_uuid(&sb.fsid)),
        block_size: sb.sectorsize,
        total_bytes: sb.total_bytes,
        encrypted: false,
        encryption_info: None,
        details: json!({
            "generation": fs.generation(),
            "superblock_generation": sb.generation,
            "superblock_mirror": fs.superblock_mirror(),
            "checksum_type": sb.csum_type.name(),
            "nodesize": sb.nodesize,
            "sectorsize": sb.sectorsize,
            "num_devices": sb.num_devices,
            "devid": sb.dev_item.devid,
            "chunks": fs.chunk_map().len(),
            "incompat_flags": sb.incompat_flags,
            "compat_ro_flags": sb.compat_ro_flags,
            "default_subvolume": roots.default_subvol,
            "backup_generations": fs.backup_roots().iter().map(|b| b.tree_root_gen).collect::<Vec<_>>(),
            "subvolumes": subvols,
            "devices": {
                "num_devices": fs.device_report().num_devices,
                "present": fs.device_report().present,
                "missing": fs.device_report().missing,
                "profiles": fs.device_report().profiles,
                "degraded_chunks": fs.device_report().degraded_chunks,
            },
            "warnings": fs.warnings(),
        }),
    }
}

/// An opened Btrfs filesystem.
struct BtrfsMounted {
    fs: BtrfsFs,
    info: ProbeResult,
    alloc: Mutex<Option<Result<Arc<AllocIndex>, String>>>,
    cache: Mutex<Option<CachedExtent>>,
}

/// The last decompressed extent: (disk_bytenr, disk_num_bytes, bytes).
type CachedExtent = (u64, u64, Arc<Vec<u8>>);

/// Which state of the filesystem a scan reports.
enum Target {
    Live,
    Generation(BackupRoot),
    Snapshot(u64),
}

/// Where a subvolume's root directory sits in the namespace.
#[derive(Debug, Clone, Default)]
struct Mount {
    /// Path of the root directory (`""` for the top-level tree).
    path: String,
    /// Entry id of the root directory (`None` for the top-level tree).
    id: Option<u64>,
    /// Entries needed to display the root directory, ancestors first.
    chain: Vec<FsEntry>,
    /// Name used for detached entries: `/$Orphans/<label>/...`.
    label: String,
}

/// The live filesystem trees of one scan.
#[derive(Default)]
struct LiveView {
    trees: BTreeMap<u64, TreeData>,
    mounts: HashMap<u64, Mount>,
    /// `(bytenr, generation)` of every block of every live tree (not orphans).
    all_nodes: HashSet<(u64, u64)>,
    /// Cleanly-walked `(bytenr, generation)` tree blocks per live subvolume, used to prune
    /// unchanged CoW subtrees when diffing backup generations and snapshots.
    live_nodes: HashMap<u64, HashSet<(u64, u64)>>,
}

/// Entries produced by a phase, and every id emitted so far with its path.
///
/// During the incremental orphan phase, ids in `redo` are recomputed: [`Ctx::resolve`]
/// does not short-circuit on them, and [`push`](Self::push) re-emits an entry only when
/// it changed (`sigs`), recording ids whose path moved in `moved`.
#[derive(Default)]
struct Sink {
    out: Vec<FsEntry>,
    emitted: HashMap<u64, String>,
    redo: HashSet<u64>,
    sigs: HashMap<u64, u64>,
    moved: Vec<u64>,
    track: bool,
}

impl Sink {
    fn push(&mut self, e: FsEntry) {
        if self.redo.remove(&e.id) {
            let sig = entry_sig(&e);
            if self.sigs.get(&e.id) == Some(&sig) {
                return;
            }
            self.sigs.insert(e.id, sig);
            if self.emitted.insert(e.id, e.path.clone()).as_deref() != Some(e.path.as_str()) {
                self.moved.push(e.id);
            }
            self.out.push(e);
            return;
        }
        if let std::collections::hash_map::Entry::Vacant(v) = self.emitted.entry(e.id) {
            v.insert(e.path.clone());
            if self.track {
                self.sigs.insert(e.id, entry_sig(&e));
            }
            self.out.push(e);
        }
    }

    /// The path of an emitted id that is not being recomputed.
    fn known(&self, id: u64) -> Option<&String> {
        if self.redo.contains(&id) {
            None
        } else {
            self.emitted.get(&id)
        }
    }
}

/// A digest of everything a re-emission could change.
fn entry_sig(e: &FsEntry) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    e.parent_id.hash(&mut h);
    e.name.hash(&mut h);
    e.path.hash(&mut h);
    e.kind.hash(&mut h);
    e.size.hash(&mut h);
    e.deleted.hash(&mut h);
    e.source.hash(&mut h);
    e.health.ratio().map(f32::to_bits).hash(&mut h);
    e.extents.hash(&mut h);
    e.created.hash(&mut h);
    e.modified.hash(&mut h);
    e.fs_meta.to_string().hash(&mut h);
    h.finish()
}

/// Which copy of an inode an entry describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ver {
    /// The live tree.
    Live,
    /// The tree being diffed (an older generation, a snapshot or orphaned leaves).
    Old,
}

/// What a directory resolved to.
#[derive(Debug, Clone)]
struct Resolved {
    id: Option<u64>,
    path: String,
}

/// Emission context for one filesystem tree.
struct Ctx<'a> {
    m: &'a BtrfsMounted,
    /// Tree id used for entry ids and labels.
    tree: u64,
    /// The tree being reported.
    primary: &'a TreeData,
    /// Its live counterpart, if any.
    live: Option<&'a TreeData>,
    mount: &'a Mount,
    /// Source of entries that are not live.
    source: EntrySource,
    /// Where `Old` entries were found (`fs_meta.found_in`).
    origin: String,
    alloc: Option<&'a AllocIndex>,
}

impl Ctx<'_> {
    fn version(&self, ino: u64) -> Option<Ver> {
        let p = self.primary.inode(ino);
        let l = self.live.and_then(|t| t.inode(ino));
        match (p, l) {
            (Some(p), Some(l)) if p.generation == l.generation => Some(Ver::Live),
            (None, Some(_)) => Some(Ver::Live),
            (Some(_), _) => Some(Ver::Old),
            (None, None) => (self.primary.extents.contains_key(&ino)
                || self.primary.name(ino).is_some())
            .then_some(Ver::Old),
        }
    }

    fn tree_of(&self, ver: Ver) -> &TreeData {
        match ver {
            Ver::Live => self.live.unwrap_or(self.primary),
            Ver::Old => self.primary,
        }
    }

    fn id(&self, ino: u64, ver: Ver) -> u64 {
        if ver == Ver::Old {
            if let (Some(p), Some(l)) = (
                self.primary.inode(ino),
                self.live.and_then(|t| t.inode(ino)),
            ) {
                if p.generation != l.generation {
                    return synthetic_id(self.tree, ino, p.generation);
                }
            }
        }
        entry_id(self.tree, ino)
    }

    fn orphan_root(&self) -> String {
        format!("{ORPHAN_DIR}/{}", self.mount.label)
    }

    /// Ensures entries for `ino` and all its ancestors are in `sink`; returns where
    /// `ino` is. `as_dir` marks inodes known only as someone's parent.
    fn resolve(&self, ino: u64, as_dir: bool, sink: &mut Sink) -> Resolved {
        struct Link {
            ino: u64,
            ver: Option<Ver>,
            id: u64,
            name: Option<String>,
        }
        let mut chain: Vec<Link> = Vec::new();
        let mut cur = ino;
        // Base of the chain: a resolved directory, or `None` when the top of the chain
        // is detached.
        let base: Option<Resolved> = loop {
            if cur == ROOT_DIR_INO {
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
            let id = match ver {
                Some(v) => self.id(cur, v),
                None => entry_id(self.tree, cur),
            };
            if let Some(path) = sink.known(id) {
                break Some(Resolved {
                    id: Some(id),
                    path: path.clone(),
                });
            }
            if chain.len() >= MAX_PATH_DEPTH || chain.iter().any(|l| l.ino == cur) {
                break None;
            }
            let name = ver.and_then(|v| {
                self.tree_of(v)
                    .name(cur)
                    .or_else(|| self.primary.name(cur))
                    .map(|n| (n.parent, sanitize_name(&n.name, &format!("#{cur}"))))
            });
            match name {
                Some((parent, n)) => {
                    chain.push(Link {
                        ino: cur,
                        ver,
                        id,
                        name: Some(n),
                    });
                    cur = parent;
                }
                None => {
                    chain.push(Link {
                        ino: cur,
                        ver,
                        id,
                        name: None,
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
            let name = link
                .name
                .clone()
                .unwrap_or_else(|| format!("#{}", link.ino));
            let (path, parent_id) = match &parent {
                Some(p) => (format!("{}/{name}", p.path), p.id),
                None => (format!("{}/{name}", self.orphan_root()), None),
            };
            let entry = self.make_entry(
                link.ino,
                link.ver.unwrap_or(Ver::Old),
                link.id,
                parent_id,
                name,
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
        ino: u64,
        ver: Ver,
        id: u64,
        parent_id: Option<u64>,
        name: String,
        path: String,
        as_dir: bool,
    ) -> FsEntry {
        let t = self.tree_of(ver);
        let raw = t.file_extents(ino);
        let stored = t.inodes.get(&ino);
        let synthetic = stored.is_none();
        let inode = stored.map(|v| v.val).unwrap_or_else(|| {
            let size = raw.iter().map(|e| e.end()).max().unwrap_or(0);
            InodeItem {
                mode: if as_dir && raw.is_empty() {
                    S_IFDIR | 0o755
                } else {
                    S_IFREG | 0o644
                },
                size,
                nlink: 1,
                ..InodeItem::default()
            }
        });
        let kind = if inode.is_dir() {
            EntryKind::Directory
        } else if inode.is_regular() {
            EntryKind::File
        } else if inode.is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::Other
        };
        let size = if kind == EntryKind::Directory {
            0
        } else {
            inode.size
        };
        let mut c = Content::default();
        if kind != EntryKind::Directory {
            c = self.content(normalize_extents(raw, Some(size)), size);
        }
        let deleted = ver == Ver::Old && self.source != EntrySource::Live;
        let health = if !deleted {
            if c.degraded {
                RecoveryHealth::Unknown
            } else {
                RecoveryHealth::Intact
            }
        } else if kind == EntryKind::Directory {
            RecoveryHealth::Unknown
        } else if c.disk_runs.is_empty() {
            if c.has_inline || size == 0 {
                RecoveryHealth::Intact
            } else {
                RecoveryHealth::Unknown
            }
        } else {
            self.alloc
                .map(|a| a.score(self.m.fs.chunk_map(), &c.disk_runs))
                .unwrap_or(RecoveryHealth::Unknown)
        };
        let ts = |t: crate::structs::Timespec| json!({"sec": t.sec, "nsec": t.nsec});
        let mut meta = json!({
            "tree_id": self.tree,
            "inode": ino,
            "inode_generation": inode.generation,
            "transid": inode.transid,
            "leaf_generation": t.inodes.get(&ino).map(|v| v.gen),
            "found_in": if deleted { self.origin.as_str() } else { "live" },
            "mode": inode.mode,
            "uid": inode.uid,
            "gid": inode.gid,
            "nlink": inode.nlink,
            "rdev": inode.rdev,
            "flags": inode.flags,
            "nbytes": inode.nbytes,
            "atime": ts(inode.atime),
            "ctime": ts(inode.ctime),
            "mtime": ts(inode.mtime),
            "otime": ts(inode.otime),
            "synthetic_inode": synthetic,
            "compression": c.compressions.iter().map(|&x| Compression::from_raw(x).name()).collect::<Vec<_>>(),
            "encrypted": c.encrypted,
        });
        if let Some(obj) = meta.as_object_mut() {
            if c.needs_decode || c.mirrored || c.degraded {
                obj.insert("decode".into(), Value::Array(c.decode));
            }
            if c.degraded {
                obj.insert("missing_devices".into(), Value::Bool(true));
            }
            if deleted {
                // Lets the engine upgrade a placeholder in place when a later, better
                // copy (real inode item, newer leaf) arrives during the sweep.
                obj.insert("synthetic".into(), Value::Bool(synthetic));
                obj.insert(
                    "xid".into(),
                    json!(t.inodes.get(&ino).map(|v| v.gen).unwrap_or(0)),
                );
            }
        }
        FsEntry {
            id,
            parent_id,
            name,
            path,
            kind,
            size,
            created: inode.otime.to_ms(),
            modified: inode.mtime.to_ms(),
            accessed: inode.atime.to_ms(),
            deleted,
            source: if deleted {
                self.source
            } else {
                EntrySource::Live
            },
            health,
            extents: if c.needs_decode { Vec::new() } else { c.runs },
            fs_meta: meta,
        }
    }

    fn content(&self, exts: Vec<FileExtent>, size: u64) -> Content {
        let map = self.m.fs.chunk_map();
        let mut c = Content::default();
        for e in &exts {
            if e.encryption != 0 {
                c.encrypted = true;
            }
            if e.compression != Compression::None {
                c.compressions.insert(e.compression.raw());
            }
            let fo = e.file_offset;
            match &e.body {
                ExtentBody::Inline(d) => {
                    c.needs_decode = true;
                    c.has_inline = true;
                    c.decode.push(json!([
                        "i",
                        fo,
                        e.ram_bytes,
                        e.compression.raw(),
                        to_hex(d)
                    ]));
                }
                ExtentBody::Regular {
                    disk_bytenr: 0,
                    num_bytes,
                    ..
                } => c.runs.push(ExtentRun {
                    logical_offset: fo,
                    phys_offset: None,
                    len: *num_bytes,
                }),
                ExtentBody::Regular {
                    disk_bytenr,
                    disk_num_bytes,
                    offset,
                    num_bytes,
                } => {
                    let compressed = e.compression != Compression::None;
                    c.disk_runs.push(DiskRun {
                        extent_start: *disk_bytenr,
                        extent_len: *disk_num_bytes,
                        generation: e.generation,
                        used_start: if compressed {
                            *disk_bytenr
                        } else {
                            disk_bytenr.saturating_add(*offset)
                        },
                        used_len: if compressed {
                            *disk_num_bytes
                        } else {
                            *num_bytes
                        },
                    });
                    c.decode.push(json!([
                        "r",
                        fo,
                        disk_bytenr,
                        disk_num_bytes,
                        offset,
                        num_bytes,
                        e.ram_bytes,
                        e.compression.raw()
                    ]));
                    let devices = self.m.fs.devices();
                    let copies = map.map_all_devices(*disk_bytenr);
                    if copies.len() > 1
                        || map.parity_row(*disk_bytenr).is_some()
                        || devices.len() > 1
                        || copies.iter().any(|d| d.devid != map.local_devid())
                        || self.m.fs.has_csum_tree()
                    {
                        c.mirrored = true;
                    }
                    let (read_start, read_len) = if compressed {
                        (Some(*disk_bytenr), *disk_num_bytes)
                    } else {
                        (disk_bytenr.checked_add(*offset), *num_bytes)
                    };
                    if !copies.is_empty()
                        && !read_start.is_some_and(|l| devices.can_read_range(map, l, read_len))
                    {
                        c.degraded = true;
                    }
                    if compressed {
                        c.needs_decode = true;
                    } else {
                        let phys = disk_bytenr
                            .checked_add(*offset)
                            .and_then(|l| map.map_range(l, *num_bytes));
                        match phys {
                            Some(list) if devices.len() <= 1 => {
                                let mut lo = fo;
                                for p in list {
                                    c.runs.push(ExtentRun {
                                        logical_offset: lo,
                                        phys_offset: Some(p.phys),
                                        len: p.len,
                                    });
                                    lo = lo.saturating_add(p.len);
                                }
                            }
                            _ if !c.degraded && devices.len() > 1 => {
                                c.needs_decode = true;
                            }
                            Some(list) => {
                                let mut lo = fo;
                                for p in list {
                                    c.runs.push(ExtentRun {
                                        logical_offset: lo,
                                        phys_offset: Some(p.phys),
                                        len: p.len,
                                    });
                                    lo = lo.saturating_add(p.len);
                                }
                            }
                            None => {
                                if c.degraded {
                                    c.runs.push(ExtentRun {
                                        logical_offset: fo,
                                        phys_offset: None,
                                        len: *num_bytes,
                                    });
                                } else {
                                    c.needs_decode = true;
                                }
                            }
                        }
                    }
                }
                ExtentBody::Prealloc { num_bytes, .. } => c.runs.push(ExtentRun {
                    logical_offset: fo,
                    phys_offset: None,
                    len: *num_bytes,
                }),
            }
        }
        c.runs.retain(|r| r.logical_offset < size.max(1));
        c
    }
}

/// Content description of one file.
#[derive(Default)]
struct Content {
    runs: Vec<ExtentRun>,
    decode: Vec<Value>,
    disk_runs: Vec<DiskRun>,
    needs_decode: bool,
    has_inline: bool,
    encrypted: bool,
    /// Some extent lives in a chunk with several copies (DUP / RAID1 / RAID10) or
    /// parity: reads go through the mirror-aware path.
    mirrored: bool,
    /// Some extent lives (partly) on a member device that is not attached.
    degraded: bool,
    compressions: BTreeSet<u8>,
}

/// Emits the entries collected in `sink` for a phase, parents before children, in
/// batches (checking for cancellation after each).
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

/// The incremental Tier 2 orphan pool: leaves are ingested as the sweep reads them and
/// the folders and files they describe are flushed periodically, re-emitting (same id)
/// any entry that later leaves improve.
struct OrphanStream<'a> {
    m: &'a BtrfsMounted,
    view: &'a LiveView,
    alloc: Option<&'a AllocIndex>,
    harvester: LeafHarvester,
    sink: Sink,
    /// Ids emitted by earlier phases (live tree, checkpoints, snapshots): never redone.
    fixed: HashSet<u64>,
    /// Orphan entries emitted so far: id → is a directory.
    placed: HashMap<u64, bool>,
    /// Children of each emitted entry id, as `(tree, inode)`.
    children: HashMap<u64, BTreeSet<(u64, u64)>>,
    /// Files whose extents are not all known yet: emitted at the final flush (or as
    /// soon as they are complete).
    deferred: BTreeMap<u64, BTreeSet<u64>>,
    /// Mounts of trees that are not live.
    fallback_mounts: HashMap<u64, Mount>,
    last_flush_bytes: u64,
    /// Flushes that emitted something (for diagnostics and tests).
    flushes: u64,
}

impl<'a> OrphanStream<'a> {
    fn new(
        m: &'a BtrfsMounted,
        view: &'a LiveView,
        alloc: Option<&'a AllocIndex>,
        harvester: LeafHarvester,
        mut sink: Sink,
    ) -> Self {
        let fixed = sink.emitted.keys().copied().collect();
        sink.track = true;
        Self {
            m,
            view,
            alloc,
            harvester,
            sink,
            fixed,
            placed: HashMap::new(),
            children: HashMap::new(),
            deferred: BTreeMap::new(),
            fallback_mounts: HashMap::new(),
            last_flush_bytes: 0,
            flushes: 0,
        }
    }

    fn into_sink(mut self) -> Sink {
        self.sink.track = false;
        self.sink.redo.clear();
        self.sink.moved.clear();
        self.sink
    }

    /// Enough new leaves (or enough swept bytes since the last flush) are pending.
    fn should_flush(&self) -> bool {
        let pending = self.harvester.pending_leaves;
        pending > 0
            && (pending >= FLUSH_LEAVES
                || self
                    .harvester
                    .bytes_scanned
                    .saturating_sub(self.last_flush_bytes)
                    >= FLUSH_BYTES)
    }

    fn mount(&mut self, tree: u64) -> Mount {
        if let Some(m) = self.view.mounts.get(&tree) {
            return m.clone();
        }
        let roots = self.m.fs.roots();
        self.fallback_mounts
            .entry(tree)
            .or_insert_with(|| Mount {
                path: format!("{ORPHAN_DIR}/{}", tree_label(roots, tree)),
                id: None,
                chain: Vec::new(),
                label: tree_label(roots, tree),
            })
            .clone()
    }

    /// Places every inode touched since the last flush (and the descendants of any
    /// folder that moved) and emits new or improved entries. With `final_flush`,
    /// incomplete files are emitted too.
    fn flush(
        &mut self,
        em: &mut Emitter<'_>,
        opts: &ScanOptions,
        final_flush: bool,
    ) -> Result<(), BibFsError> {
        self.last_flush_bytes = self.harvester.bytes_scanned;
        let mut dirty = self.harvester.take_dirty();
        for (t, inos) in std::mem::take(&mut self.deferred) {
            dirty.entry(t).or_default().extend(inos);
        }
        let roots = self.m.fs.roots();
        for (tree, inos) in dirty {
            opts.check_cancelled()?;
            if roots.is_history_snapshot(tree) {
                continue;
            }
            let mount = self.mount(tree);
            let Some(data) = self.harvester.trees.get(&tree) else {
                continue;
            };
            let live_data = self.view.trees.get(&tree);
            let ctx = self.m.ctx(
                tree,
                data,
                live_data,
                &mount,
                EntrySource::DeletedOrphan,
                "orphan",
                self.alloc,
            );
            let mut queue: VecDeque<u64> = inos.iter().copied().collect();
            let mut queued: HashSet<u64> = inos.into_iter().collect();
            let mut done: HashSet<u64> = HashSet::new();
            while let Some(ino) = queue.pop_front() {
                if ino == ROOT_DIR_INO || !done.insert(ino) {
                    continue;
                }
                let ver = ctx.version(ino);
                let id = match ver {
                    Some(v) => ctx.id(ino, v),
                    None => entry_id(tree, ino),
                };
                if self.fixed.contains(&id) {
                    continue;
                }
                let was = self.placed.get(&id).copied();
                let candidate = ver == Some(Ver::Old)
                    && (data.inode(ino).is_some() || data.extents.contains_key(&ino));
                if was.is_none() && !candidate {
                    continue;
                }
                if !final_flush && was.is_none() && incomplete_file(data, ino) {
                    self.deferred.entry(tree).or_default().insert(ino);
                    continue;
                }
                if was.is_some() {
                    self.sink.redo.insert(id);
                }
                let before = self.sink.out.len();
                ctx.resolve(ino, was.unwrap_or(false), &mut self.sink);
                self.sink.redo.remove(&id);
                for e in self.sink.out.get(before..).unwrap_or_default() {
                    if e.source == EntrySource::DeletedOrphan {
                        self.placed.insert(e.id, e.kind == EntryKind::Directory);
                    }
                    if let (Some(p), Some(child)) =
                        (e.parent_id, e.fs_meta.get("inode").and_then(Value::as_u64))
                    {
                        let t = e.fs_meta.get("tree_id").and_then(Value::as_u64);
                        if t == Some(tree) {
                            self.children.entry(p).or_default().insert((tree, child));
                        }
                    }
                }
                // A folder that moved (placeholder upgraded): re-place its children.
                for moved in std::mem::take(&mut self.sink.moved) {
                    if let Some(kids) = self.children.get(&moved) {
                        for &(t, child) in kids {
                            if t == tree && !done.contains(&child) && queued.insert(child) {
                                queue.push_back(child);
                            }
                        }
                    }
                }
            }
        }
        if !self.sink.out.is_empty() {
            self.flushes += 1;
        }
        flush_sink(em, &mut self.sink, opts)
    }
}

/// A regular file whose known extents do not reach its size yet (more leaves may
/// still describe the rest).
fn incomplete_file(data: &TreeData, ino: u64) -> bool {
    let Some(inode) = data.inode(ino) else {
        return false;
    };
    if !inode.is_regular() || inode.size == 0 {
        return false;
    }
    let Some(exts) = data.extents.get(&ino) else {
        return true;
    };
    let mut end = 0u64;
    for v in exts.values() {
        if matches!(v.val.body, ExtentBody::Inline(_)) {
            return false;
        }
        end = end.max(v.val.end());
    }
    end < inode.size
}

/// Feeds the engine's combined sweep into the orphan pool and streams flushes.
struct FusedObserver<'s, 'a, 'e> {
    stream: &'s mut OrphanStream<'a>,
    em: &'s mut Emitter<'e>,
    opts: &'s ScanOptions,
    /// The first failed incremental flush (reported once the sweep returns).
    error: Option<BibFsError>,
}

impl SweepObserver for FusedObserver<'_, '_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.stream.harvester.feed(offset, data);
        if self.error.is_none() && !self.opts.is_cancelled() && self.stream.should_flush() {
            if let Err(e) = self.stream.flush(self.em, self.opts, false) {
                self.error = Some(e);
            }
        }
    }
}

/// `opts` without its cancellation flag: used to send what an interrupted phase
/// already found (buffered and deferred entries) before reporting the cancellation,
/// so a paused scan loses nothing.
fn finish_opts(opts: &ScanOptions) -> ScanOptions {
    ScanOptions {
        stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ..opts.clone()
    }
}

fn tree_label(roots: &RootTree, tree: u64) -> String {
    if tree == objectid::FS_TREE {
        return "top-level".into();
    }
    match roots.refs.get(&tree) {
        Some((_, r)) => format!(
            "{} (subvol {tree})",
            sanitize_name(&r.name, &format!("subvol-{tree}"))
        ),
        None => format!("subvol-{tree}"),
    }
}

impl BtrfsMounted {
    fn alloc(&self, opts: &ScanOptions) -> Result<Result<Arc<AllocIndex>, String>, BibFsError> {
        if let Ok(guard) = self.alloc.lock() {
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }
        let stop = || opts.is_cancelled();
        match AllocIndex::build(&self.fs, &stop) {
            Ok(a) => {
                let res = Ok(Arc::new(a));
                if let Ok(mut guard) = self.alloc.lock() {
                    *guard = Some(res.clone());
                }
                Ok(res)
            }
            Err(BibFsError::Cancelled) => Err(BibFsError::Cancelled),
            Err(e) => {
                let res = Err(e.to_string());
                if let Ok(mut guard) = self.alloc.lock() {
                    *guard = Some(res.clone());
                }
                Ok(res)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ctx<'a>(
        &'a self,
        tree: u64,
        primary: &'a TreeData,
        live: Option<&'a TreeData>,
        mount: &'a Mount,
        source: EntrySource,
        origin: &str,
        alloc: Option<&'a AllocIndex>,
    ) -> Ctx<'a> {
        Ctx {
            m: self,
            tree,
            primary,
            live,
            mount,
            source,
            origin: origin.to_string(),
            alloc,
        }
    }

    /// Builds the mount of `tree` whose root directory data is `data`, linked by
    /// `link` (`(parent tree, ref)`) into the live namespace `view`.
    #[allow(clippy::too_many_arguments)]
    fn mount_for(
        &self,
        tree: u64,
        data: &TreeData,
        live_data: Option<&TreeData>,
        link: Option<&(u64, RootRef)>,
        view: &LiveView,
        source: EntrySource,
        origin: &str,
        label: String,
    ) -> Mount {
        if tree == objectid::FS_TREE {
            return Mount {
                label,
                ..Mount::default()
            };
        }
        let mut chain = Vec::new();
        let mut placed: Option<(String, Option<u64>, String)> = None;
        if let Some((ptree, rr)) = link {
            if let (Some(pdata), Some(pmount)) = (view.trees.get(ptree), view.mounts.get(ptree)) {
                if *ptree != tree {
                    let pctx = self.ctx(
                        *ptree,
                        pdata,
                        Some(pdata),
                        pmount,
                        EntrySource::Live,
                        "live",
                        None,
                    );
                    let mut sink = Sink::default();
                    let res = pctx.resolve(rr.dirid, true, &mut sink);
                    if !res.path.starts_with(ORPHAN_DIR) || pmount.path.starts_with(ORPHAN_DIR) {
                        let name = sanitize_name(&rr.name, &format!("subvol-{tree}"));
                        chain = sink.out;
                        placed = Some((format!("{}/{name}", res.path), res.id, name));
                    }
                }
            }
        }
        let (path, parent_id, name) =
            placed.unwrap_or_else(|| (format!("{ORPHAN_DIR}/{label}"), None, label.clone()));
        let id = entry_id(tree, ROOT_DIR_INO);
        let tmp = Mount {
            path: String::new(),
            id: None,
            chain: Vec::new(),
            label: label.clone(),
        };
        let ctx = self.ctx(tree, data, live_data, &tmp, source, origin, None);
        let ver = if live_data.is_some_and(|l| l.inode(ROOT_DIR_INO).is_some()) {
            Ver::Live
        } else {
            Ver::Old
        };
        let mut root = ctx.make_entry(ROOT_DIR_INO, ver, id, parent_id, name, path.clone(), true);
        root.kind = EntryKind::Directory;
        root.size = 0;
        chain.push(root);
        Mount {
            path,
            id: Some(id),
            chain,
            label,
        }
    }

    /// Loads every live filesystem tree and places subvolumes in the namespace.
    fn live_view(&self, opts: &ScanOptions, em: &mut Emitter<'_>) -> Result<LiveView, BibFsError> {
        let roots = self.fs.roots();
        let stop = || opts.is_cancelled();
        let mut view = LiveView::default();
        for tree in roots.fs_trees() {
            if roots.is_history_snapshot(tree) || roots.is_deleted(tree) {
                continue;
            }
            let Some(item) = roots.item(tree) else {
                continue;
            };
            let mut nodes = HashSet::new();
            let mut rec_node = |b: u64, g: u64| {
                nodes.insert((b, g));
            };
            match self
                .fs
                .load_fs_tree_pruned(item, &stop, None, Some(&mut rec_node), None)
            {
                Ok(data) => {
                    view.all_nodes.extend(nodes.iter().copied());
                    if data.capped {
                        em.warn(format!(
                            "tree {tree}: node limit reached; only part of it is listed"
                        ));
                    }
                    if data.damaged > 0 {
                        em.warn(format!(
                            "tree {tree}: {} damaged blocks or records skipped",
                            data.damaged
                        ));
                    } else {
                        view.live_nodes.insert(tree, nodes);
                    }
                    view.trees.insert(tree, data);
                }
                Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                Err(e) => em.warn(format!("tree {tree} unreadable: {e}")),
            }
        }
        opts.check_cancelled()?;
        // Place subvolumes, parents first.
        view.mounts.insert(
            objectid::FS_TREE,
            Mount {
                label: tree_label(roots, objectid::FS_TREE),
                ..Mount::default()
            },
        );
        let mut pending: Vec<u64> = view
            .trees
            .keys()
            .copied()
            .filter(|&t| t != objectid::FS_TREE)
            .collect();
        for _pass in 0..64 {
            let before = pending.len();
            let mut still = Vec::new();
            for t in pending {
                let link = roots.refs.get(&t);
                let ready = link.is_some_and(|(p, _)| view.mounts.contains_key(p));
                if !ready && link.is_some_and(|(p, _)| view.trees.contains_key(p)) {
                    still.push(t);
                    continue;
                }
                let Some(data) = view.trees.get(&t) else {
                    continue;
                };
                let m = self.mount_for(
                    t,
                    data,
                    Some(data),
                    link,
                    &view,
                    EntrySource::Live,
                    "live",
                    tree_label(roots, t),
                );
                view.mounts.insert(t, m);
            }
            pending = still;
            if pending.is_empty() || pending.len() == before {
                break;
            }
        }
        for t in pending {
            if let Some(data) = view.trees.get(&t) {
                let m = self.mount_for(
                    t,
                    data,
                    Some(data),
                    None,
                    &view,
                    EntrySource::Live,
                    "live",
                    tree_label(roots, t),
                );
                view.mounts.insert(t, m);
            }
        }
        Ok(view)
    }

    fn emit_live(&self, view: &LiveView, sink: &mut Sink) {
        for (&tree, data) in &view.trees {
            let Some(mount) = view.mounts.get(&tree) else {
                continue;
            };
            for e in &mount.chain {
                sink.push(e.clone());
            }
            let ctx = self.ctx(
                tree,
                data,
                Some(data),
                mount,
                EntrySource::Live,
                "live",
                None,
            );
            let mut inos: Vec<u64> = data.inodes.keys().copied().collect();
            inos.sort_unstable();
            for ino in inos {
                if ino != ROOT_DIR_INO {
                    ctx.resolve(ino, false, sink);
                }
            }
        }
    }

    /// Emits the inodes of `ctx.primary` that are gone from the live tree (and, with
    /// `include_live`, the others as they are today).
    fn emit_diff(&self, ctx: &Ctx<'_>, include_live: bool, sink: &mut Sink) -> usize {
        let before = sink.out.len();
        for ino in ctx.primary.known_inodes() {
            if ino == ROOT_DIR_INO {
                continue;
            }
            match ctx.version(ino) {
                Some(Ver::Live) => {
                    if include_live && ctx.primary.inode(ino).is_some() {
                        ctx.resolve(ino, false, sink);
                    }
                }
                Some(Ver::Old)
                    if ctx.primary.inode(ino).is_some()
                        || ctx.primary.extents.contains_key(&ino) =>
                {
                    ctx.resolve(ino, false, sink);
                }
                Some(Ver::Old) | None => {}
            }
        }
        sink.out.len() - before
    }

    /// Diffs every filesystem tree of an older generation against the live view.
    #[allow(clippy::too_many_arguments)]
    fn scan_generation(
        &self,
        b: &BackupRoot,
        view: &LiveView,
        opts: &ScanOptions,
        include_live: bool,
        alloc: Option<&AllocIndex>,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        let gen = b.tree_root_gen;
        let origin = format!("{GENERATION_PREFIX}{gen}");
        let stop = || opts.is_cancelled();
        let live_roots = self.fs.roots();
        let old_roots = match self.fs.load_root_tree(
            RootPtr {
                bytenr: b.tree_root,
                level: b.tree_root_level,
                generation: Some(gen),
            },
            &stop,
        ) {
            Ok(r) => Some(r),
            Err(e) => {
                em.warn(format!(
                    "generation {gen}: root tree unreadable ({e}); trying its top-level tree"
                ));
                None
            }
        };
        let mut trees: Vec<(u64, crate::structs::RootItem)> = Vec::new();
        match &old_roots {
            Some(r) => {
                for t in r.fs_trees() {
                    if r.is_history_snapshot(t) {
                        continue;
                    }
                    if let Some(item) = r.item(t) {
                        trees.push((t, *item));
                    }
                }
            }
            None => trees.push((
                objectid::FS_TREE,
                crate::structs::RootItem {
                    generation: b.fs_root_gen,
                    bytenr: b.fs_root,
                    level: b.fs_root_level,
                    root_dirid: ROOT_DIR_INO,
                    ..Default::default()
                },
            )),
        }
        for (tree, item) in trees {
            opts.check_cancelled()?;
            let live = view.trees.get(&tree);
            let unchanged = live
                .and_then(|l| l.root)
                .is_some_and(|r| r.bytenr == item.bytenr && r.generation == item.generation);
            if unchanged && !include_live {
                continue;
            }
            let skip = (!include_live)
                .then(|| view.live_nodes.get(&tree))
                .flatten();
            let old = match self.fs.load_fs_tree_pruned(&item, &stop, skip, None, None) {
                Ok(d) => d,
                Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                Err(e) => {
                    em.warn(format!("generation {gen}: tree {tree} unreadable: {e}"));
                    continue;
                }
            };
            if old.capped {
                em.warn(format!(
                    "generation {gen}: tree {tree}: node limit reached; listed partially"
                ));
            }
            if old.damaged > 0 {
                em.warn(format!(
                    "generation {gen}: tree {tree}: {} stale or damaged blocks skipped",
                    old.damaged
                ));
            }
            let fallback;
            let mount = match view.mounts.get(&tree) {
                Some(m) => m,
                None => {
                    let link = old_roots.as_ref().and_then(|r| r.refs.get(&tree));
                    let label = old_roots
                        .as_ref()
                        .map(|r| tree_label(r, tree))
                        .unwrap_or_else(|| tree_label(live_roots, tree));
                    fallback = self.mount_for(
                        tree,
                        &old,
                        live,
                        link,
                        view,
                        EntrySource::DeletedCheckpoint,
                        &origin,
                        label,
                    );
                    &fallback
                }
            };
            let ctx = self.ctx(
                tree,
                &old,
                live,
                mount,
                EntrySource::DeletedCheckpoint,
                &origin,
                alloc,
            );
            self.emit_diff(&ctx, include_live, sink);
        }
        Ok(())
    }

    /// Diffs snapshot `snap` against its live source subvolume.
    #[allow(clippy::too_many_arguments)]
    fn scan_snapshot(
        &self,
        snap: u64,
        view: &LiveView,
        opts: &ScanOptions,
        include_live: bool,
        alloc: Option<&AllocIndex>,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
    ) -> Result<(), BibFsError> {
        let roots = self.fs.roots();
        let Some(item) = roots.item(snap).copied() else {
            return Err(BibFsError::NotFound(format!("snapshot {snap}")));
        };
        let origin = format!("{SNAPSHOT_PREFIX}{snap}");
        let source = roots
            .by_uuid(&item.parent_uuid)
            .filter(|s| view.trees.contains_key(s) && *s != snap);
        let live = source.and_then(|s| view.trees.get(&s));
        if let (Some(l), false) = (live.and_then(|l| l.root), include_live) {
            if l.bytenr == item.bytenr {
                return Ok(());
            }
        }
        let stop = || opts.is_cancelled();
        let skip = (!include_live)
            .then(|| source.and_then(|s| view.live_nodes.get(&s)))
            .flatten();
        let data = match self.fs.load_fs_tree_pruned(&item, &stop, skip, None, None) {
            Ok(d) => d,
            Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
            Err(e) => {
                em.warn(format!("snapshot {snap} unreadable: {e}"));
                return Ok(());
            }
        };
        let fallback;
        let (tree, mount) = match source.and_then(|s| view.mounts.get(&s).map(|m| (s, m))) {
            Some(x) => x,
            None => {
                fallback = self.mount_for(
                    snap,
                    &data,
                    None,
                    roots.refs.get(&snap),
                    view,
                    EntrySource::DeletedSnapshot,
                    &origin,
                    tree_label(roots, snap),
                );
                (snap, &fallback)
            }
        };
        let ctx = self.ctx(
            tree,
            &data,
            live,
            mount,
            EntrySource::DeletedSnapshot,
            &origin,
            alloc,
        );
        self.emit_diff(&ctx, include_live, sink);
        Ok(())
    }

    /// Tier 2: sweeps for orphaned leaves and streams what they describe.
    ///
    /// With `fused`, the engine's carving sweep feeds the harvester (one pass over the
    /// device for both jobs); otherwise the driver reads the metadata chunks (the whole
    /// device in [`ScanMode::FullWithCarve`]) itself. Either way the orphan pool is
    /// flushed incrementally.
    #[allow(clippy::too_many_arguments)]
    fn scan_orphans(
        &self,
        view: &LiveView,
        opts: &ScanOptions,
        alloc: Option<&AllocIndex>,
        em: &mut Emitter<'_>,
        sink: &mut Sink,
        fused: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let fs = &self.fs;
        let roots = fs.roots();
        let dev = fs.dev();
        let stop = || opts.is_cancelled();
        // Blocks reachable from any current tree are not orphans.
        let mut live = LiveBlocks {
            nodes: view.all_nodes.clone(),
            addrs: HashSet::new(),
        };
        let reader = fs.reader();
        for t in roots.fs_trees() {
            if view.trees.contains_key(&t) {
                continue;
            }
            if let Some(item) = roots.item(t) {
                reader.record_blocks(
                    RootPtr {
                        bytenr: item.bytenr,
                        level: item.level,
                        generation: Some(item.generation),
                    },
                    &mut live.addrs,
                    &stop,
                );
            }
        }
        let harvester = LeafHarvester::new(fs.node_check(), fs.superblock().sectorsize, live);
        let mut stream = OrphanStream::new(self, view, alloc, harvester, std::mem::take(sink));
        let phase = "orphaned leaves";
        let res = (|| -> Result<(), BibFsError> {
            if let Some(sweep) = fused {
                let (report, error) = {
                    let mut obs = FusedObserver {
                        stream: &mut stream,
                        em,
                        opts,
                        error: None,
                    };
                    let r = sweep.run(&mut obs);
                    (r, obs.error)
                };
                match (report, error) {
                    (_, Some(e)) if !matches!(e, BibFsError::Cancelled) => return Err(e),
                    (Ok(r), _) if r.complete && !opts.is_cancelled() => {
                        return stream.flush(em, opts, true)
                    }
                    (Ok(_), _) => {
                        // Stopped (paused or cancelled): send everything found so far,
                        // deferred files included, then signal the cancellation.
                        stream.flush(em, &finish_opts(opts), true)?;
                        return Err(BibFsError::Cancelled);
                    }
                    (Err(BibFsError::Cancelled), _) => {
                        stream.flush(em, &finish_opts(opts), true)?;
                        return Err(BibFsError::Cancelled);
                    }
                    (Err(e), _) => {
                        em.warn(format!(
                            "combined sweep failed ({e}); sweeping metadata chunks directly"
                        ));
                    }
                }
            }
            let map = fs.chunk_map();
            // DeepMetadata reads only metadata and system chunks; FullWithCarve (and a
            // failed combined sweep) reads every attached member device, including
            // unallocated space left by deleted (balanced) chunks.
            let mut per_dev_ranges: Vec<(Arc<dyn BlockDevice>, Vec<PhysRange>)> = Vec::new();
            let mut total = 0u64;
            for (devid, member) in fs.devices().devices_iter() {
                let dev_len = member.len();
                let raw_ranges = if opts.mode == ScanMode::FullWithCarve {
                    vec![PhysRange {
                        phys: 0,
                        len: dev_len,
                    }]
                } else {
                    map.stripe_extents_for_dev(devid, chunk_type::METADATA | chunk_type::SYSTEM)
                };
                let norm = normalize_ranges(raw_ranges, dev_len);
                total = total.saturating_add(norm.iter().map(|r| r.len).sum::<u64>());
                per_dev_ranges.push((Arc::clone(member), norm));
            }
            if per_dev_ranges.is_empty() {
                let dev_len = dev.len();
                let raw_ranges = if opts.mode == ScanMode::FullWithCarve {
                    vec![PhysRange {
                        phys: 0,
                        len: dev_len,
                    }]
                } else {
                    map.stripe_extents(chunk_type::METADATA | chunk_type::SYSTEM)
                };
                let norm = normalize_ranges(raw_ranges, dev_len);
                total = norm.iter().map(|r| r.len).sum();
                per_dev_ranges.push((Arc::clone(dev), norm));
            }
            let mut done = 0u64;
            let mut last_report = 0u64;
            let mut buf = vec![0u8; SWEEP_CHUNK];
            for (member, ranges) in per_dev_ranges {
                stream.harvester.reset_carry();
                for r in ranges {
                    let mut pos = r.phys;
                    let end = r.phys.saturating_add(r.len);
                    while pos < end {
                        if opts.is_cancelled() {
                            stream.flush(em, &finish_opts(opts), true)?;
                            return Err(BibFsError::Cancelled);
                        }
                        let span = (SWEEP_CHUNK as u64).min(end - pos);
                        let Some(window) = buf.get_mut(..span as usize) else {
                            break;
                        };
                        match member.read_exact_at(pos, window) {
                            Ok(()) => {
                                stream.harvester.feed(pos, window);
                            }
                            Err(_) => {
                                stream.harvester.read_errors += 1;
                                stream.harvester.bytes_scanned += span;
                            }
                        }
                        pos += span;
                        done += span;
                        if stream.should_flush() {
                            match stream.flush(em, opts, false) {
                                Err(BibFsError::Cancelled) => {
                                    stream.flush(em, &finish_opts(opts), true)?;
                                    return Err(BibFsError::Cancelled);
                                }
                                r => r?,
                            }
                        }
                        if done - last_report >= 64 << 20 || done == total {
                            last_report = done;
                            em.progress(phase, done, total);
                        }
                    }
                }
            }
            stream.flush(em, opts, true)
        })();
        if stream.harvester.read_errors > 0 {
            em.warn(format!(
                "orphan sweep: {} unreadable regions skipped",
                stream.harvester.read_errors
            ));
        }
        *sink = stream.into_sink();
        res
    }

    fn parse_target(&self, h: &str) -> Result<Target, BibFsError> {
        let nf = || BibFsError::NotFound(format!("history point {h:?}"));
        if let Some(g) = h.strip_prefix(GENERATION_PREFIX) {
            let g: u64 = g.parse().map_err(|_| nf())?;
            if g == self.fs.generation() {
                return Ok(Target::Live);
            }
            return self
                .fs
                .backup_roots()
                .into_iter()
                .find(|b| b.tree_root_gen == g)
                .map(Target::Generation)
                .ok_or_else(nf);
        }
        if let Some(s) = h.strip_prefix(SNAPSHOT_PREFIX) {
            let s: u64 = s.parse().map_err(|_| nf())?;
            if self
                .fs
                .roots()
                .item(s)
                .is_some_and(|r| r.is_snapshot() && objectid::is_fs_tree(s))
            {
                return Ok(Target::Snapshot(s));
            }
        }
        Err(nf())
    }

    fn snapshot_ids(&self) -> Vec<u64> {
        let roots = self.fs.roots();
        let mut v: Vec<(u64, u64)> = roots
            .fs_trees()
            .into_iter()
            .filter_map(|t| {
                let r = roots.item(t)?;
                r.is_snapshot().then_some((r.otransid.max(r.generation), t))
            })
            .collect();
        v.sort_unstable();
        v.into_iter().map(|(_, t)| t).collect()
    }

    fn generation_timestamp(&self, roots: &RootTree) -> Option<i64> {
        roots
            .fs_trees()
            .into_iter()
            .filter_map(|t| roots.item(t)?.ctime.to_ms())
            .max()
    }

    /// Decoded content of one compressed extent, cached for sequential reads. A
    /// damaged stream is `Corrupt` and is never cached, so a later read retries the
    /// (possibly mirrored) copy instead of serving a stale prefix.
    fn extent_bytes(
        &self,
        disk_bytenr: u64,
        disk_len: u64,
        ram: u64,
        comp: u8,
        strict_csum: bool,
    ) -> Result<Arc<Vec<u8>>, BibFsError> {
        if let Ok(guard) = self.cache.lock() {
            if let Some((b, l, data)) = guard.as_ref() {
                if *b == disk_bytenr && *l == disk_len {
                    return Ok(Arc::clone(data));
                }
            }
        }
        if disk_len > MAX_DISK_EXTENT {
            return Err(BibFsError::LimitExceeded(format!(
                "compressed extent of {disk_len} bytes"
            )));
        }
        let comp_alg = Compression::from_raw(comp);
        let ram_usize = usize::try_from(ram).unwrap_or(usize::MAX);
        let sector = self.fs.superblock().sectorsize;
        let mut raw = vec![0u8; disk_len as usize];
        // Mirror fallback (DUP / RAID1 / RAID1C3 / RAID1C4 / RAID10), RAID5 / RAID6
        // parity rebuilds, and CSUM_TREE-verified failover.
        self.fs
            .read_logical_checked(disk_bytenr, &mut raw, strict_csum)?;
        let mut decoded = decompress(comp_alg, &raw, ram_usize, sector);
        if !decoded.complete {
            // Even without a CSUM_TREE entry, retry alternate mirrors / parity rebuilds
            // using decompression completeness as the integrity check.
            let valid = |cand: &[u8]| decompress(comp_alg, cand, ram_usize, sector).complete;
            if self
                .fs
                .devices()
                .read_logical_verified(self.fs.chunk_map(), disk_bytenr, &mut raw, &valid)
                .is_ok()
            {
                decoded = decompress(comp_alg, &raw, ram_usize, sector);
            }
        }
        if !decoded.complete {
            return Err(BibFsError::Corrupt(format!(
                "compressed extent at logical {disk_bytenr} ({disk_len} bytes) does not decode"
            )));
        }
        let data = Arc::new(decoded.data);
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((disk_bytenr, disk_len, Arc::clone(&data)));
        }
        Ok(data)
    }

    fn read_decoded(
        &self,
        entry: &FsEntry,
        decode: &[Value],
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
        let bad = || BibFsError::Corrupt("malformed extent description in fs_meta".into());
        let num = |v: &Value, i: usize| v.get(i).and_then(Value::as_u64);
        let sector = self.fs.superblock().sectorsize;
        for ext in decode
            .get(decode_window_start(decode, offset)..)
            .unwrap_or_default()
        {
            let kind = ext.get(0).and_then(Value::as_str).ok_or_else(bad)?;
            let fo = num(ext, 1).ok_or_else(bad)?;
            if fo >= end {
                // Sorted by file offset: nothing further overlaps the window.
                break;
            }
            match kind {
                "i" => {
                    let ram = num(ext, 2).ok_or_else(bad)?;
                    let comp = num(ext, 3).ok_or_else(bad)?;
                    let raw = ext
                        .get(4)
                        .and_then(Value::as_str)
                        .and_then(from_hex)
                        .ok_or_else(bad)?;
                    let data = if comp == 0 {
                        raw
                    } else {
                        let decoded = decompress(
                            Compression::from_raw(comp as u8),
                            &raw,
                            usize::try_from(ram).unwrap_or(0),
                            sector,
                        );
                        // Bytes past `ram_bytes` are an implicit hole; anything the
                        // window needs below it must come out of the decoder.
                        let need = covered_len(fo, fo.saturating_add(ram), 0, offset, end);
                        if !decoded.complete || (decoded.data.len() as u64) < need {
                            return Err(BibFsError::Corrupt(format!(
                                "compressed inline extent at file offset {fo} does not decode"
                            )));
                        }
                        decoded.data
                    };
                    copy_part(&data, 0, fo, offset, end, buf);
                }
                "r" => {
                    let db = num(ext, 2).ok_or_else(bad)?;
                    let dnb = num(ext, 3).ok_or_else(bad)?;
                    let off = num(ext, 4).ok_or_else(bad)?;
                    let nb = num(ext, 5).ok_or_else(bad)?;
                    let ram = num(ext, 6).ok_or_else(bad)?;
                    let comp = num(ext, 7).ok_or_else(bad)?;
                    let ext_end = fo.saturating_add(nb);
                    if ext_end <= offset || db == 0 {
                        continue;
                    }
                    if comp == 0 {
                        let s = fo.max(offset);
                        let e = ext_end.min(end);
                        if s >= e {
                            continue;
                        }
                        let logical = db
                            .checked_add(off)
                            .and_then(|x| x.checked_add(s - fo))
                            .ok_or_else(bad)?;
                        let dst = usize::try_from(s - offset).unwrap_or(usize::MAX);
                        let n = usize::try_from(e - s).unwrap_or(0);
                        if let Some(part) = buf.get_mut(dst..dst.saturating_add(n)) {
                            self.read_logical_lenient(logical, part, !entry.deleted)?;
                        }
                    } else {
                        let data = self.extent_bytes(db, dnb, ram, comp as u8, !entry.deleted)?;
                        // The decoded extent must cover every byte of the window it
                        // backs; a short stream is damage, not a run of zeros.
                        if (data.len() as u64) < covered_len(fo, ext_end, off, offset, end) {
                            return Err(BibFsError::Corrupt(format!(
                                "compressed extent at logical {db} decodes to {} bytes, \
                                 short of the file range it backs",
                                data.len()
                            )));
                        }
                        let visible = data
                            .get(usize::try_from(off).unwrap_or(usize::MAX)..)
                            .unwrap_or_default();
                        let visible = visible
                            .get(..usize::try_from(nb).unwrap_or(usize::MAX).min(visible.len()))
                            .unwrap_or_default();
                        copy_part(visible, 0, fo, offset, end, buf);
                    }
                }
                _ => return Err(bad()),
            }
        }
        Ok(total)
    }
}

impl BtrfsMounted {
    /// Reads uncompressed file bytes at `logical` with checksum-verified mirror fallback
    /// and RAID5 / RAID6 parity reconstruction. Parts that live only on member devices
    /// that are not attached read as zeros (the entry's health and `missing_devices` flag
    /// already say so); unreadable or corrupt copies are errors.
    fn read_logical_lenient(
        &self,
        logical: u64,
        part: &mut [u8],
        strict_csum: bool,
    ) -> Result<(), BibFsError> {
        match self.fs.read_logical_checked(logical, part, strict_csum) {
            Ok(()) => Ok(()),
            Err(BibFsError::NotFound(_)) => {
                // Retry sector by sector so present stripes still read.
                let sector = u64::from(self.fs.superblock().sectorsize.max(512));
                let mut at = 0usize;
                while at < part.len() {
                    let pos = logical.saturating_add(at as u64);
                    let n = usize::try_from(sector - pos % sector)
                        .unwrap_or(usize::MAX)
                        .min(part.len() - at);
                    if let Some(piece) = part.get_mut(at..at + n) {
                        match self
                            .fs
                            .read_logical_checked(logical + at as u64, piece, strict_csum)
                        {
                            Ok(()) => {}
                            Err(BibFsError::NotFound(_)) => piece.fill(0),
                            Err(e) => return Err(e),
                        }
                    }
                    at += n;
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Index of the first `fs_meta.decode` descriptor that can overlap a read starting at
/// `offset`. Descriptors are emitted sorted by file offset and non-overlapping
/// ([`normalize_extents`]), so only the last one starting at or before `offset` can
/// cover it; a binary search keeps each read O(log n) instead of rescanning every
/// descriptor (quadratic over a sequential read of a heavily fragmented file).
fn decode_window_start(decode: &[Value], offset: u64) -> usize {
    decode
        .partition_point(|e| {
            e.get(1)
                .and_then(Value::as_u64)
                .is_some_and(|fo| fo <= offset)
        })
        .saturating_sub(1)
}

/// Decoded bytes an extent at file offset `fo`, ending at `ext_end` and starting
/// `skip` bytes into its decoded data, must supply for the read window
/// `[offset, end)`: `0` when they do not overlap, `u64::MAX` on overflow.
fn covered_len(fo: u64, ext_end: u64, skip: u64, offset: u64, end: u64) -> u64 {
    let e = ext_end.min(end);
    if fo.max(offset) >= e {
        return 0;
    }
    skip.saturating_add(e - fo)
}

/// Copies the part of `data` (file bytes starting at `fo + skip`) that overlaps the
/// read window `[offset, end)` into `buf` (which starts at `offset`).
fn copy_part(data: &[u8], skip: u64, fo: u64, offset: u64, end: u64, buf: &mut [u8]) {
    let start = fo.saturating_add(skip);
    let data_end = start.saturating_add(data.len() as u64);
    let s = start.max(offset);
    let e = data_end.min(end);
    if s >= e {
        return;
    }
    let (Ok(src_s), Ok(dst_s), Ok(n)) = (
        usize::try_from(s - start),
        usize::try_from(s - offset),
        usize::try_from(e - s),
    ) else {
        return;
    };
    if let (Some(dst), Some(src)) = (
        buf.get_mut(dst_s..dst_s.saturating_add(n)),
        data.get(src_s..src_s.saturating_add(n)),
    ) {
        dst.copy_from_slice(src);
    }
}

impl MountedFs for BtrfsMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let fs = &self.fs;
        let mut out = Vec::new();
        let cur = fs.generation();
        out.push(HistoryPoint {
            id: format!("{GENERATION_PREFIX}{cur}"),
            kind: HistoryKind::Generation,
            label: format!("Generation {cur} (current)"),
            sequence: cur,
            timestamp: self.generation_timestamp(fs.roots()),
            entry_count: None,
        });
        for b in fs.backup_roots() {
            let ptr = RootPtr {
                bytenr: b.tree_root,
                level: b.tree_root_level,
                generation: Some(b.tree_root_gen),
            };
            let timestamp = fs
                .load_root_tree(ptr, &|| false)
                .ok()
                .and_then(|r| self.generation_timestamp(&r));
            out.push(HistoryPoint {
                id: format!("{GENERATION_PREFIX}{}", b.tree_root_gen),
                kind: HistoryKind::Generation,
                label: format!("Generation {} (superblock backup root)", b.tree_root_gen),
                sequence: b.tree_root_gen,
                timestamp,
                entry_count: None,
            });
        }
        let roots = fs.roots();
        for t in self.snapshot_ids() {
            let Some(r) = roots.item(t) else {
                continue;
            };
            let name = roots.name_of(t).unwrap_or_else(|| format!("subvol-{t}"));
            let src = roots
                .by_uuid(&r.parent_uuid)
                .map(|s| {
                    if s == objectid::FS_TREE {
                        "top level".to_string()
                    } else {
                        roots.name_of(s).unwrap_or_else(|| format!("subvol-{s}"))
                    }
                })
                .unwrap_or_else(|| "a deleted subvolume".into());
            out.push(HistoryPoint {
                id: format!("{SNAPSHOT_PREFIX}{t}"),
                kind: HistoryKind::Snapshot,
                label: format!(
                    "Snapshot {name} of {src}{}",
                    if r.is_readonly() { " (read-only)" } else { "" }
                ),
                sequence: r.otransid.max(1),
                timestamp: r.otime.to_ms(),
                entry_count: None,
            });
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
        match self.alloc(&ScanOptions::default())? {
            Ok(a) => Ok(Some(Box::new(a.bitmap_arc()))),
            Err(_) => Ok(None),
        }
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
        Ok(self.fs.dev().read_at(phys_offset, buf)?)
    }
}

impl BtrfsMounted {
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
        for w in self.fs.warnings() {
            em.warn(w.clone());
        }
        if opts.history_id.is_none() && opts.mode != ScanMode::FastOnly {
            let points = self.history_points()?;
            em.event(ScanEvent::HistoryPoints(points));
        }
        let deep = opts.mode != ScanMode::FastOnly;
        em.phase("live tree");
        let view = self.live_view(opts, &mut em)?;
        let mut sink = Sink::default();
        let needs_alloc = deep || !matches!(target, Target::Live);
        let alloc = if needs_alloc {
            match self.alloc(opts)? {
                Ok(a) => Some(a),
                Err(e) => {
                    em.warn(format!(
                        "extent tree unreadable, recovery health unknown: {e}"
                    ));
                    None
                }
            }
        } else {
            None
        };
        let alloc = alloc.as_deref();
        match target {
            Target::Live => {
                if opts.include_live {
                    self.emit_live(&view, &mut sink);
                }
                flush_sink(&mut em, &mut sink, opts)?;
                let found = em.found();
                em.progress("live tree", found, 0);
                if deep {
                    for b in self.fs.backup_roots() {
                        opts.check_cancelled()?;
                        em.phase(&format!("generation {}", b.tree_root_gen));
                        self.scan_generation(&b, &view, opts, false, alloc, &mut em, &mut sink)?;
                        flush_sink(&mut em, &mut sink, opts)?;
                    }
                    for s in self.snapshot_ids().into_iter().rev() {
                        if !self.fs.roots().is_history_snapshot(s) {
                            continue;
                        }
                        opts.check_cancelled()?;
                        em.phase(&format!("snapshot {s}"));
                        self.scan_snapshot(s, &view, opts, false, alloc, &mut em, &mut sink)?;
                        flush_sink(&mut em, &mut sink, opts)?;
                    }
                    em.phase("orphaned leaves");
                    let sweep = fused.take();
                    self.scan_orphans(&view, opts, alloc, &mut em, &mut sink, sweep)?;
                    flush_sink(&mut em, &mut sink, opts)?;
                }
            }
            Target::Generation(b) => {
                em.phase(&format!("generation {}", b.tree_root_gen));
                self.scan_generation(
                    &b,
                    &view,
                    opts,
                    opts.include_live,
                    alloc,
                    &mut em,
                    &mut sink,
                )?;
                flush_sink(&mut em, &mut sink, opts)?;
            }
            Target::Snapshot(s) => {
                em.phase(&format!("snapshot {s}"));
                self.scan_snapshot(s, &view, opts, opts.include_live, alloc, &mut em, &mut sink)?;
                flush_sink(&mut em, &mut sink, opts)?;
            }
        }
        let found = em.found();
        em.progress("done", found, found);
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
        if entry.fs_meta.get("encrypted").and_then(Value::as_bool) == Some(true) {
            return Err(BibFsError::Unsupported(format!(
                "{} uses Btrfs extent encryption",
                entry.path
            )));
        }
        if let Some(decode) = entry.fs_meta.get("decode").and_then(Value::as_array) {
            return self.read_decoded(entry, decode, offset, buf);
        }
        Ok(read_from_extents(
            self.fs.dev().as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn decode_window_is_binary_searched() {
        // 100k contiguous 4 KiB compressed extents, sorted by file offset.
        let decode: Vec<Value> = (0..100_000u64)
            .map(|i| json!(["r", i * 4096, 1 << 20, 4096, 0, 4096, 4096, 1]))
            .collect();
        assert_eq!(decode_window_start(&decode, 0), 0);
        assert_eq!(decode_window_start(&decode, 4095), 0);
        assert_eq!(decode_window_start(&decode, 4096), 1);
        assert_eq!(decode_window_start(&decode, 50_000 * 4096 + 7), 50_000);
        assert_eq!(decode_window_start(&decode, u64::MAX), 99_999);
        // A gap (hole) between descriptors: an offset inside it starts at the
        // previous descriptor, which simply does not overlap.
        let gappy = vec![
            json!(["r", 0, 1, 1, 0, 10, 10, 1]),
            json!(["r", 100, 1, 1, 0, 10, 10, 1]),
        ];
        assert_eq!(decode_window_start(&gappy, 50), 0);
        assert_eq!(decode_window_start(&gappy, 100), 1);
        assert_eq!(decode_window_start(&[], 5), 0);
        // Malformed descriptors never panic.
        assert_eq!(decode_window_start(&[json!("x"), json!([])], 5), 0);

        // A full sequential read touches O(n log n) descriptors, not O(n^2).
        let t = std::time::Instant::now();
        let mut visited = 0u64;
        for i in 0..100_000u64 {
            let offset = i * 4096;
            let end = offset + 4096;
            for e in &decode[decode_window_start(&decode, offset)..] {
                if e[1].as_u64().unwrap() >= end {
                    break;
                }
                visited += 1;
            }
        }
        assert_eq!(visited, 100_000);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn probe_exposes_num_devices_and_devid_for_pool_discovery() {
        use crate::checksum::{compute, CsumType};
        use crate::structs::{MAGIC, SUPER_INFO_OFFSET, SUPER_INFO_SIZE};

        let mut img = vec![0u8; 128 * 1024];
        let sb_off = SUPER_INFO_OFFSET as usize;
        let sb = &mut img[sb_off..sb_off + SUPER_INFO_SIZE];
        sb[0x20..0x30].copy_from_slice(&[0xAB; 16]); // fsid
        sb[0x30..0x38].copy_from_slice(&SUPER_INFO_OFFSET.to_le_bytes()); // bytenr
        sb[0x40..0x48].copy_from_slice(&MAGIC);
        sb[0x48..0x50].copy_from_slice(&7u64.to_le_bytes()); // generation
        sb[0x70..0x78].copy_from_slice(&(128 * 1024u64).to_le_bytes()); // total_bytes
        sb[0x88..0x90].copy_from_slice(&3u64.to_le_bytes()); // num_devices = 3
        sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes()); // sectorsize
        sb[0x94..0x98].copy_from_slice(&16384u32.to_le_bytes()); // nodesize
        sb[0x9c..0xa0].copy_from_slice(&4096u32.to_le_bytes()); // stripesize
        sb[0xc4..0xc6].copy_from_slice(&0u16.to_le_bytes()); // crc32c
        sb[0xc9..0xd1].copy_from_slice(&2u64.to_le_bytes()); // dev_item.devid = 2
        let csum = compute(CsumType::Crc32c, &sb[0x20..]).unwrap();
        sb[0..32].copy_from_slice(&csum);

        let dev = bib_io::MemoryBlockDevice::new(img);
        let probe = BtrfsDriver::new().probe(&dev).unwrap();
        assert_eq!(probe.details["num_devices"].as_u64(), Some(3));
        assert_eq!(probe.details["devid"].as_u64(), Some(2));
    }
}
