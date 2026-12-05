//! BringItBack driver: [`ApfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! One mounted APFS *container* is one [`MountedFs`]. Each volume of the container
//! appears as a top-level directory named after the volume (`/Macintosh HD - Data/...`).
//!
//! # Entry ids
//!
//! `id = (volume_slot << 56) | inode_number`, where `volume_slot` is the volume's index in
//! the container superblock's `nx_fs_oid` array plus one (volumes re-opened from carved
//! superblocks get slots from [`RECOVERED_SLOT_BASE`]). The volume root directory
//! (inode 2) is the volume's top-level entry and has no parent.
//!
//! # Recovery tiers
//!
//! * **Live** trees of every readable volume ([`EntrySource::Live`]).
//! * **Checkpoints** ([`HistoryKind::Checkpoint`]): in [`ScanMode::DeepMetadata`] and
//!   above, inodes of older checkpoints that are gone from the live tree
//!   ([`EntrySource::DeletedCheckpoint`]).
//! * **Snapshots** ([`HistoryKind::Snapshot`]): inodes a snapshot still holds
//!   ([`EntrySource::DeletedSnapshot`]).
//! * **Orphaned metadata** ([`crate::carve`]): file-system leaves, stale records in node
//!   free space, extent-reference records and volume superblocks found by scanning
//!   container blocks ([`EntrySource::DeletedOrphan`]). Whole volumes are re-opened from
//!   carved superblocks when the container object map or superblock was lost.
//!
//! Deleted entries are scored against the Space Manager bitmap
//! ([`RecoveryHealth::Unknown`] when it is damaged). Encrypted volumes are unlocked
//! with [`MountedFs::unlock`]; volumes whose keys are bound to Secure Enclave hardware
//! report why in [`EncryptionInfo::hardware_locked_reason`].
//!
//! Hard links are reported once, at the inode's primary name.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bib_fs::{
    read_from_extents, score_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep,
    EncryptionInfo, EntryKind, EntrySource, ExtentRun, FilesystemDriver, FilesystemKind, FsEntry,
    HistoryKind, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent,
    ScanMode, ScanOptions, SweepObserver, UnlockCredentials, DEFAULT_BATCH_SIZE, ORPHAN_DIR,
};
use serde_json::{json, Value};

use crate::btree::{read_object_block, BTree, BTreeNode, NodeSource, Walk};
use crate::carve::{
    carve_with_skip_streaming, extract_extent_refs_from_leaf, BlockSweepCollector, CarveOptions,
    CarveResult, CarvedExtentRef, CarvedLeaf, CarvedSuperblock,
};
use crate::checksum::verify_block_checksum;
use crate::container::{ApfsContainer, OpenOptions};
use crate::decmpfs::DecmpfsHeader;
use crate::error::Error;
use crate::io::BlockDevice;
use crate::omap::OmapIndex;
use crate::recover::{OrphanPool, PoolDelta, PoolInode};
use crate::types::{
    format_uuid, ino, j_type, obj_type, ApfsSuperblock, FileExtentKey, FileExtentVal, FsRecord,
    InodeVal, JKey, NxSuperblock, XattrData, DECMPFS_EA_NAME, NX_MAGIC, RESOURCE_FORK_EA_NAME,
    SYMLINK_EA_NAME,
};
use crate::volume::{
    reader_from_decmpfs, reader_from_extents, ApfsVolume, FileExtent, ResourceFork,
};

/// Bits of an entry id that hold the inode number.
const INODE_BITS: u32 = 56;
const INODE_MASK: u64 = (1 << INODE_BITS) - 1;
/// Maximum parent-chain length followed when building paths.
const MAX_PATH_DEPTH: usize = 4096;
/// Prefix of checkpoint history ids (`checkpoint:<xid>`).
const CHECKPOINT_PREFIX: &str = "checkpoint:";
/// Prefix of snapshot history ids (`snapshot:<volume index>:<xid>`).
const SNAPSHOT_PREFIX: &str = "snapshot:";
/// First volume index used for volumes re-opened from carved superblocks.
pub const RECOVERED_SLOT_BASE: usize = 128;
/// Fallback volume index for orphaned leaves that cannot be uniquely attributed to a
/// single volume in multi-volume containers.
pub const ORPHAN_FALLBACK_SLOT: usize = 254;
/// Carved superblocks tried per lost volume.
const MAX_SUPERBLOCK_TRIES: usize = 16;
/// Deepest chain of recovered directories followed when placing orphans.
const MAX_ORPHAN_DEPTH: usize = 256;
/// Early first incremental orphan flush once this many orphaned leaves arrive.
const FIRST_FLUSH_LEAVES: usize = 8;
/// Subsequent incremental orphan flushes once this many new leaves accumulate.
const SUBSEQUENT_FLUSH_LEAVES: usize = 2_048;
/// Also trigger an incremental flush once this many extent-reference records buffer up.
const FLUSH_EXTENT_REFS: usize = 16_384;
/// Early first incremental flush time window when at least one leaf or extent ref arrived.
const FIRST_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Subsequent incremental flush time window when new orphan metadata arrived.
const SUBSEQUENT_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

/// Builds an entry id from a volume slot (index + 1) and an inode number.
pub fn entry_id(volume_index: usize, inode: u64) -> u64 {
    ((volume_index as u64 + 1) << INODE_BITS) | (inode & INODE_MASK)
}

/// Splits an entry id into `(volume_index, inode)`.
pub fn split_entry_id(id: u64) -> Option<(usize, u64)> {
    let slot = id >> INODE_BITS;
    let index = usize::try_from(slot.checked_sub(1)?).ok()?;
    Some((index, id & INODE_MASK))
}

/// The APFS filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApfsDriver;

impl ApfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Apfs];

impl FilesystemDriver for ApfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Apfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let mut head = vec![0u8; 4096];
        dev.read_exact_at(0, &mut head).ok()?;
        if head.get(32..36) != Some(&NX_MAGIC.to_le_bytes()[..]) {
            return None;
        }
        let sb = NxSuperblock::parse(&head).ok()?;
        let bs = sb.block_size;
        let geometry_ok = sb.validate_geometry().is_ok();
        let checksum_ok = geometry_ok && {
            if bs as usize == head.len() {
                verify_block_checksum(&head)
            } else {
                let mut block = vec![0u8; bs as usize];
                dev.read_exact_at(0, &mut block).is_ok() && verify_block_checksum(&block)
            }
        };
        let confidence = match (checksum_ok, geometry_ok) {
            (true, _) => ProbeConfidence::Definite,
            (false, true) => ProbeConfidence::Medium,
            (false, false) => ProbeConfidence::Low,
        };
        Some(ProbeResult {
            kind: FilesystemKind::Apfs,
            confidence,
            label: None,
            uuid: Some(format_uuid(&sb.uuid)),
            block_size: bs,
            total_bytes: sb.block_count.saturating_mul(u64::from(bs)),
            encrypted: false,
            encryption_info: None,
            details: json!({
                "xid": sb.o.xid,
                "volume_count": sb.volume_oids().len(),
                "checksum_valid": checksum_ok,
                "has_keybag": sb.keylocker.block_count > 0,
            }),
        })
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let container = ApfsContainer::open_with(Arc::clone(&dev), OpenOptions::default())?;
        let volumes = describe_volumes(&container);
        let info = build_info(&container, &volumes);
        Ok(Box::new(ApfsMounted {
            dev,
            container,
            volumes,
            info,
            cached_bitmap: Mutex::new(None),
            cached_history: Mutex::new(None),
        }))
    }
}

/// Encryption state of one volume.
#[derive(Debug, Clone, Default)]
struct EncSummary {
    password: bool,
    recovery_key: bool,
    hardware_locked: Option<String>,
    hint: Option<String>,
}

/// What we know about one volume.
#[derive(Debug, Clone)]
struct VolumeDesc {
    index: usize,
    name: String,
    encrypted: bool,
    unlocked: bool,
    open_error: Option<String>,
    role: u16,
    uuid: [u8; 16],
    case_insensitive: bool,
    hashed: Option<bool>,
    encryption: Option<EncSummary>,
    /// Physical superblock of a volume re-opened from carved metadata.
    recovered_sb: Option<u64>,
}

fn describe_volume(container: &ApfsContainer, index: usize, v: &ApfsVolume) -> VolumeDesc {
    let encrypted = v.is_encrypted();
    let encryption = encrypted.then(|| {
        let e = container.volume_encryption(&v.uuid());
        EncSummary {
            password: e.unlockable_with_password(),
            recovery_key: e.unlockable_with_recovery_key(),
            hardware_locked: e.hardware_locked_reason(),
            hint: e.hint,
        }
    });
    VolumeDesc {
        index,
        name: v.name().to_string(),
        encrypted,
        unlocked: v.is_unlocked(),
        open_error: v.fs_tree().err().map(|e| e.to_string()),
        role: v.role(),
        uuid: v.uuid(),
        case_insensitive: v.is_case_insensitive(),
        hashed: Some(v.superblock().uses_hashed_drec_keys()),
        encryption,
        recovered_sb: None,
    }
}

fn describe_volumes(container: &ApfsContainer) -> Vec<VolumeDesc> {
    let mut out: Vec<VolumeDesc> = Vec::new();
    for (index, &oid) in container.superblock().fs_oid.iter().enumerate() {
        if oid == 0 {
            continue;
        }
        let desc = match container.volume(index) {
            Ok(v) => describe_volume(container, index, &v),
            Err(e) => VolumeDesc {
                index,
                name: String::new(),
                encrypted: false,
                unlocked: false,
                open_error: Some(e.to_string()),
                role: 0,
                uuid: [0; 16],
                case_insensitive: false,
                hashed: None,
                encryption: None,
                recovered_sb: None,
            },
        };
        out.push(desc);
    }
    unique_names(&mut out, &HashSet::new());
    out
}

/// Gives every volume a unique, path-safe top-level name not in `taken`.
fn unique_names(vols: &mut [VolumeDesc], taken: &HashSet<String>) {
    let mut used = taken.clone();
    for v in vols.iter_mut() {
        let base = sanitize_name(&v.name, &format!("Volume {}", v.index + 1));
        let mut name = base.clone();
        let mut n = 2;
        while !used.insert(name.clone()) {
            name = format!("{base} ({n})");
            n += 1;
        }
        v.name = name;
    }
}

fn sanitize_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '/' || c == '\0' { ':' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn build_info(container: &ApfsContainer, volumes: &[VolumeDesc]) -> ProbeResult {
    let sb = container.superblock();
    let encrypted: Vec<&VolumeDesc> = volumes.iter().filter(|v| v.encrypted).collect();
    let summaries: Vec<&EncSummary> = encrypted
        .iter()
        .filter_map(|v| v.encryption.as_ref())
        .collect();
    let all_hw_locked = !summaries.is_empty()
        && encrypted.iter().all(|v| !v.unlocked)
        && summaries.iter().all(|s| s.hardware_locked.is_some());
    let encryption_info = (!encrypted.is_empty()).then(|| EncryptionInfo {
        scheme: "APFS native encryption (FileVault)".into(),
        unlockable_with_password: summaries.iter().any(|s| s.password),
        unlockable_with_recovery_key: summaries.iter().any(|s| s.recovery_key),
        hardware_locked_reason: all_hw_locked.then(|| {
            let mut reasons: Vec<String> = summaries
                .iter()
                .filter_map(|s| s.hardware_locked.clone())
                .collect();
            reasons.dedup();
            reasons.join("; ")
        }),
    });
    ProbeResult {
        kind: FilesystemKind::Apfs,
        confidence: if container.is_degraded() {
            ProbeConfidence::High
        } else {
            ProbeConfidence::Definite
        },
        label: volumes.first().map(|v| v.name.clone()),
        uuid: Some(format_uuid(&sb.uuid)),
        block_size: container.block_size(),
        total_bytes: container
            .block_count()
            .saturating_mul(u64::from(container.block_size())),
        encrypted: !encrypted.is_empty(),
        encryption_info,
        details: json!({
            "container_offset": container.offset(),
            "location": format!("{:?}", container.location()),
            "xid": container.xid(),
            "checkpoints": container.checkpoints().len(),
            "degraded": container.omap().err().map(|e| e.to_string()),
            "volumes": volumes.iter().map(|v| json!({
                "index": v.index,
                "name": v.name,
                "role": v.role,
                "uuid": format_uuid(&v.uuid),
                "encrypted": v.encrypted,
                "unlocked": v.unlocked,
                "case_insensitive": v.case_insensitive,
                "error": v.open_error,
                "encryption": v.encryption.as_ref().map(|e| json!({
                    "password": e.password,
                    "recovery_key": e.recovery_key,
                    "hardware_locked": e.hardware_locked,
                    "hint": e.hint,
                })),
            })).collect::<Vec<_>>(),
        }),
    }
}

/// An opened APFS container.
struct ApfsMounted {
    dev: Arc<dyn BlockDevice>,
    container: ApfsContainer,
    volumes: Vec<VolumeDesc>,
    info: ProbeResult,
    /// Space Manager allocation bitmap, built lazily via coalesced reads and reused
    /// across `allocation_bitmap()` and `scan()` so multi-terabyte drives never build
    /// or allocate it twice.
    cached_bitmap: Mutex<Option<Arc<BlockBitmap>>>,
    /// Cached `history_points()` result (cleared on `unlock()`), so callers that query
    /// history before starting a scan don't re-read every checkpoint superblock twice.
    cached_history: Mutex<Option<Vec<HistoryPoint>>>,
}

/// Topology and object-map index captured while walking a volume's live catalog B-tree.
///
/// Enables O(1) RAM OMAP lookups and mathematically sound Copy-on-Write subtree pruning
/// across historical checkpoints and snapshots (even when virtual internal nodes keep the
/// same physical block address across checkpoints).
struct LiveTreeTopo {
    omap_index: Option<OmapIndex>,
    root_oid: u64,
    /// Child virtual OID -> parent virtual OID in the live catalog tree.
    parent_of: HashMap<u64, u64>,
    /// Virtual OIDs whose node and entire subtree read cleanly with zero errors.
    clean_oids: HashSet<u64>,
    /// Physical block addresses of cleanly-parsed live catalog leaf nodes.
    clean_leaf_paddrs: HashSet<u64>,
}

impl LiveTreeTopo {
    /// Expands `changed_oids` up through `parent_of` so every ancestor of a modified node
    /// is marked dirty and will be traversed (while untouched sibling subtrees are pruned).
    fn ancestor_closure(&self, changed_oids: &HashSet<u64>) -> HashSet<u64> {
        let mut dirty = HashSet::with_capacity(changed_oids.len() * 3);
        for &oid in changed_oids {
            let mut cur = oid;
            while dirty.insert(cur) {
                match self.parent_of.get(&cur) {
                    Some(&parent) => cur = parent,
                    None => break,
                }
            }
        }
        dirty
    }
}

/// Inodes and extents of one volume's file-system tree at one point in time.
#[derive(Default)]
struct TreeData {
    inodes: HashMap<u64, InodeVal>,
    extents: HashMap<u64, Vec<FileExtent>>,
    damaged: usize,
}

/// Where an emitted entry came from.
#[derive(Clone, Copy)]
struct Origin {
    source: EntrySource,
    xid: u64,
    snapshot: bool,
    recovered_sb: Option<u64>,
}

impl Origin {
    fn live(xid: u64) -> Self {
        Self {
            source: EntrySource::Live,
            xid,
            snapshot: false,
            recovered_sb: None,
        }
    }
}

/// Which state a scan covers.
enum Target {
    Checkpoint(u64),
    Snapshot(usize, u64),
}

/// Entries of one volume being assembled, with the paths already placed.
struct VolOut {
    out: Vec<FsEntry>,
    /// Inode -> (path, kind) of everything emitted for this volume (only needed when
    /// merging multiple sources such as checkpoints, snapshots or orphans).
    placed: HashMap<u64, (String, EntryKind)>,
    track_placed: bool,
}

impl VolOut {
    fn new() -> Self {
        Self::with_tracking(true)
    }

    fn with_tracking(track_placed: bool) -> Self {
        Self {
            out: Vec::new(),
            placed: HashMap::new(),
            track_placed,
        }
    }

    fn push(&mut self, e: FsEntry) {
        if self.track_placed {
            if let Some((_, inode)) = split_entry_id(e.id) {
                self.placed.insert(inode, (e.path.clone(), e.kind));
            }
        }
        self.out.push(e);
    }

    fn contains(&self, inode: u64) -> bool {
        self.placed.contains_key(&inode)
    }
}

impl ApfsMounted {
    fn bitmap(&self) -> Result<Arc<BlockBitmap>, BibFsError> {
        if let Ok(guard) = self.cached_bitmap.lock() {
            if let Some(bm) = guard.as_ref() {
                return Ok(Arc::clone(bm));
            }
        }
        let sm = self.container.spaceman()?;
        let mut bm = BlockBitmap::new(
            self.container.offset(),
            self.container.block_size(),
            self.container.block_count(),
            true,
        )?;
        sm.fill_bitmap(&mut bm)?;
        // Blocks freed by the last transactions wait in the free queues before the
        // bitmap is updated; their contents are still intact.
        if let Ok(queued) = sm.free_queue_ranges() {
            for (start, count) in queued {
                bm.set_range(start, count, false);
            }
        }
        let bm = Arc::new(bm);
        if let Ok(mut guard) = self.cached_bitmap.lock() {
            *guard = Some(Arc::clone(&bm));
        }
        Ok(bm)
    }

    fn container_at(&self, xid: u64) -> Result<ApfsContainer, BibFsError> {
        if xid == self.container.xid() {
            Ok(self.container.clone())
        } else {
            Ok(self.container.at_checkpoint(xid)?)
        }
    }

    fn desc(&self, index: usize) -> Option<&VolumeDesc> {
        self.volumes.iter().find(|v| v.index == index)
    }

    fn collect_tree(&self, vol: &ApfsVolume, opts: &ScanOptions) -> Result<TreeData, BibFsError> {
        // Fast path: load the volume's OMAP into RAM once and walk the catalog B-tree
        // with elevator-sorted coalesced multi-block reads.
        if let (Ok(tree), Ok(omap)) = (vol.fs_tree(), vol.omap()) {
            if matches!(tree.source(), NodeSource::Virtual { .. }) {
                if let Ok((omap_index, _)) = omap.build_index(vol.tree_xid()) {
                    let mut data = TreeData::default();
                    let (errors, cancelled) = tree.walk_virtual_fast(
                        |oid| omap_index.resolve_live(oid),
                        |_| false,
                        |_| false,
                        || opts.is_cancelled(),
                        |_, _| {},
                        |_| {},
                        |node| {
                            ingest_catalog_leaf(node, &mut data);
                            Ok(Walk::Continue)
                        },
                    )?;
                    if cancelled {
                        return Err(BibFsError::Cancelled);
                    }
                    data.damaged += errors.len();
                    for list in data.extents.values_mut() {
                        list.sort_by_key(|e| e.logical_addr);
                    }
                    return Ok(data);
                }
            }
        }
        let mut data = TreeData::default();
        let mut cancelled = false;
        let errors = vol.for_each_record_tolerant(|rec| {
            if opts.is_cancelled() {
                cancelled = true;
                return Ok(Walk::Stop);
            }
            match rec {
                FsRecord::Inode(k, v) => {
                    data.inodes.insert(k.hdr.obj_id, v);
                }
                FsRecord::FileExtent(k, v) => {
                    data.extents
                        .entry(k.hdr.obj_id)
                        .or_default()
                        .push(FileExtent {
                            logical_addr: k.logical_addr,
                            len: v.len,
                            phys_block_num: v.phys_block_num,
                            crypto_id: v.crypto_id,
                            flags: v.flags,
                        });
                }
                _ => {}
            }
            Ok(Walk::Continue)
        })?;
        if cancelled {
            return Err(BibFsError::Cancelled);
        }
        data.damaged = errors.len();
        for list in data.extents.values_mut() {
            list.sort_by_key(|e| e.logical_addr);
        }
        Ok(data)
    }

    /// Walks a live volume's catalog tree using an in-memory [`OmapIndex`] and
    /// elevator-sorted coalesced reads, capturing tree topology for CoW history pruning
    /// and emitting throttled progress updates along the way.
    fn collect_live_tree(
        &self,
        vol: &ApfsVolume,
        phase: &str,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
    ) -> Result<(TreeData, LiveTreeTopo), BibFsError> {
        let root_oid = vol.superblock().root_tree_oid;
        if let (Ok(tree), Ok(omap)) = (vol.fs_tree(), vol.omap()) {
            if matches!(tree.source(), NodeSource::Virtual { .. }) {
                if let Ok((omap_index, _)) = omap.build_index(vol.tree_xid()) {
                    let mut data = TreeData::default();
                    let mut parent_of: HashMap<u64, u64> = HashMap::new();
                    let mut all_oids: HashSet<u64> = HashSet::new();
                    all_oids.insert(root_oid);
                    let mut damaged_oids: Vec<u64> = Vec::new();
                    let mut damaged_leaf_oids: Vec<u64> = Vec::new();
                    let mut clean_leaf_paddrs: HashSet<u64> = HashSet::new();
                    let mut leaves_seen = 0usize;

                    let (errors, cancelled) = tree.walk_virtual_fast(
                        |oid| omap_index.resolve_live(oid),
                        |_| false,
                        |_| false,
                        || opts.is_cancelled(),
                        |parent, child| {
                            parent_of.insert(child, parent);
                            all_oids.insert(child);
                        },
                        |oid| damaged_oids.push(oid),
                        |node| {
                            let clean = ingest_catalog_leaf(node, &mut data);
                            if clean {
                                clean_leaf_paddrs.insert(node.paddr);
                            } else {
                                damaged_leaf_oids.push(node.phys.o.oid);
                            }
                            leaves_seen += 1;
                            if leaves_seen.is_multiple_of(256) {
                                (emitter.emit)(ScanEvent::Progress {
                                    phase: phase.to_string(),
                                    bytes_done: 0,
                                    bytes_total: 0,
                                    entries_found: emitter
                                        .found
                                        .saturating_add(data.inodes.len() as u64),
                                });
                            }
                            Ok(Walk::Continue)
                        },
                    )?;
                    if cancelled {
                        return Err(BibFsError::Cancelled);
                    }
                    data.damaged += errors.len();
                    for list in data.extents.values_mut() {
                        list.sort_by_key(|e| e.logical_addr);
                    }

                    // Exclude any damaged node and its ancestors from `clean_oids` so an
                    // older checkpoint with an intact copy of that subtree is never pruned.
                    damaged_oids.extend(damaged_leaf_oids);
                    let mut clean_oids = all_oids;
                    for bad in damaged_oids {
                        let mut cur = bad;
                        loop {
                            clean_oids.remove(&cur);
                            match parent_of.get(&cur) {
                                Some(&parent) => cur = parent,
                                None => break,
                            }
                        }
                    }

                    return Ok((
                        data,
                        LiveTreeTopo {
                            omap_index: Some(omap_index),
                            root_oid,
                            parent_of,
                            clean_oids,
                            clean_leaf_paddrs,
                        },
                    ));
                }
            }
        }
        let data = self.collect_tree(vol, opts)?;
        Ok((
            data,
            LiveTreeTopo {
                omap_index: None,
                root_oid,
                parent_of: HashMap::new(),
                clean_oids: HashSet::new(),
                clean_leaf_paddrs: HashSet::new(),
            },
        ))
    }

    fn extent_runs(&self, list: &[FileExtent]) -> Vec<ExtentRun> {
        let bs = u64::from(self.container.block_size());
        let base = self.container.offset();
        list.iter()
            .map(|e| ExtentRun {
                logical_offset: e.logical_addr,
                phys_offset: (e.phys_block_num != 0)
                    .then(|| e.phys_block_num.checked_mul(bs)?.checked_add(base))
                    .flatten(),
                len: e.len,
            })
            .collect()
    }

    /// Builds the entry for inode `id` of `tree`, computing its path in that tree (falling
    /// back to `fallback` and `live` trees for unchanged parent directories or cloned extents
    /// skipped by Copy-on-Write pruning).
    #[allow(clippy::too_many_arguments)]
    fn make_entry_with_fallback(
        &self,
        vol: &VolumeDesc,
        tree: &TreeData,
        hist_fallback: Option<&TreeData>,
        live_fallback: Option<&TreeData>,
        id: u64,
        inode: &InodeVal,
        origin: Origin,
        paths: &mut HashMap<u64, Option<String>>,
    ) -> FsEntry {
        let is_root = id == ino::ROOT_DIR_INO_NUM;
        let name = if is_root {
            vol.name.clone()
        } else {
            sanitize_name(&inode.name().unwrap_or_default(), &format!("#{id}"))
        };
        let parent_ino = effective_parent(inode.parent_id);
        let parent_path = if is_root {
            Some(String::new())
        } else {
            path_of_chain(
                tree,
                hist_fallback,
                live_fallback,
                parent_ino,
                &vol.name,
                paths,
            )
        };
        let (path, parent_id) = match parent_path {
            Some(p) if !is_root => (format!("{p}/{name}"), Some(entry_id(vol.index, parent_ino))),
            Some(_) => (format!("/{name}"), None),
            None => (format!("{ORPHAN_DIR}/{}/{name}", vol.name), None),
        };
        let extents = tree
            .extents
            .get(&inode.private_id)
            .or_else(|| hist_fallback.and_then(|h| h.extents.get(&inode.private_id)))
            .or_else(|| live_fallback.and_then(|l| l.extents.get(&inode.private_id)))
            .map(Vec::as_slice);
        self.build_entry(vol, id, inode, name, path, parent_id, origin, extents)
    }

    /// Builds the entry for inode `id` of `tree`, computing its path in that tree.
    fn make_entry(
        &self,
        vol: &VolumeDesc,
        tree: &TreeData,
        id: u64,
        inode: &InodeVal,
        origin: Origin,
        paths: &mut HashMap<u64, Option<String>>,
    ) -> FsEntry {
        self.make_entry_with_fallback(vol, tree, None, None, id, inode, origin, paths)
    }

    /// Assembles an [`FsEntry`] for an inode whose place in the tree is already known.
    #[allow(clippy::too_many_arguments)]
    fn build_entry(
        &self,
        vol: &VolumeDesc,
        id: u64,
        inode: &InodeVal,
        name: String,
        path: String,
        parent_id: Option<u64>,
        origin: Origin,
        extents: Option<&[FileExtent]>,
    ) -> FsEntry {
        let kind = entry_kind(inode);
        let compressed = inode.is_compressed();
        let file_extents: &[FileExtent] = match (kind, inode.dstream()) {
            (EntryKind::File, Some(_)) if !compressed => extents.unwrap_or_default(),
            _ => &[],
        };
        let ms = |ns: u64| bib_fs::time::from_unix_nanos(i128::from(ns));
        let mut meta = json!({
            "volume_index": vol.index,
            "inode": id,
            "xid": origin.xid,
            "compressed": compressed,
            "encrypted": vol.encrypted,
            "mode": inode.mode,
            "uid": inode.owner,
            "gid": inode.group,
            "bsd_flags": inode.bsd_flags,
            "nlink": inode.nchildren_or_nlink,
            "create_time_ns": inode.create_time,
            "mod_time_ns": inode.mod_time,
            "change_time_ns": inode.change_time,
            "access_time_ns": inode.access_time,
        });
        if let Some(obj) = meta.as_object_mut() {
            if origin.snapshot {
                obj.insert("snapshot_xid".into(), json!(origin.xid));
            }
            if let Some(sb) = origin.recovered_sb {
                obj.insert("volume_sb_paddr".into(), json!(sb));
            }
            if vol.encrypted && !file_extents.is_empty() {
                obj.insert(
                    "crypto".into(),
                    json!(file_extents
                        .iter()
                        .map(|e| [e.crypto_id, u64::from(e.flags)])
                        .collect::<Vec<_>>()),
                );
            }
        }
        FsEntry {
            id: entry_id(vol.index, id),
            parent_id,
            name,
            path,
            kind,
            size: if kind == EntryKind::Directory {
                0
            } else {
                inode.logical_size()
            },
            created: ms(inode.create_time),
            modified: ms(inode.mod_time),
            accessed: ms(inode.access_time),
            deleted: origin.source != EntrySource::Live,
            source: origin.source,
            health: if origin.source == EntrySource::Live {
                RecoveryHealth::Intact
            } else {
                RecoveryHealth::Unknown
            },
            extents: self.extent_runs(file_extents),
            fs_meta: meta,
        }
    }

    /// Scans the state at checkpoint `xid` (the live state when it is the mounted one).
    ///
    /// Live volume trees and checkpoint/snapshot history are walked and flushed FIRST so
    /// the folder hierarchy and intact/historical files appear in the UI within seconds,
    /// before any multi-terabyte orphaned-metadata block sweep begins.
    ///
    /// With `sweep` (a deep scan that also carves), the orphaned-metadata hunt rides on
    /// the engine's signature-carving sweep instead of reading the container itself:
    ///
    /// 1. live trees, history and the live tree nodes' free space (seconds);
    /// 2. one combined block sweep, raw carving and metadata classification sharing
    ///    every chunk read ([`Self::fused_sweep`]);
    /// 3. orphan pools, lost volumes and placement, also after an early stop.
    fn scan_checkpoint_state(
        &self,
        xid: u64,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let live_xid = self.container.xid();
        let at = self.container_at(xid)?;
        let deep = xid == live_xid && opts.mode != ScanMode::FastOnly;
        let bs = u64::from(self.container.block_size()).max(1);

        // Phase 1: Walk every readable volume's live tree first and flush immediately so
        // folders and live files show up right away (even during a Deep scan).
        struct VolState {
            vol_idx: usize,
            live_vol: ApfsVolume,
            live: TreeData,
            topo: LiveTreeTopo,
            vo: VolOut,
        }
        let mut live_states: Vec<VolState> = Vec::new();
        let mut live_data_blocks: Vec<(u64, u64)> = Vec::new();
        let mut cached_live_nodes: HashSet<u64> = HashSet::new();
        let mut cached_omap_owners: HashMap<u64, HashSet<usize>> = HashMap::new();
        let mut has_cached_omap_owners = true;

        for (vol_idx, vol) in self.volumes.iter().enumerate() {
            opts.check_cancelled()?;
            let phase = format!("live tree: {}", vol.name);
            emitter.phase(&phase);
            if let Some(err) = &vol.open_error {
                let why = if vol.encrypted && !vol.unlocked {
                    "it is encrypted and must be unlocked"
                } else {
                    "its file-system tree is unreadable"
                };
                emitter.warn(format!(
                    "volume {:?} skipped because {why}: {err}",
                    vol.name
                ));
                continue;
            }
            let live_vol = self.container.volume(vol.index)?;
            let (live, topo) = self.collect_live_tree(&live_vol, &phase, opts, emitter)?;
            if let Some(omap_idx) = &topo.omap_index {
                cached_live_nodes.extend(omap_idx.live_node_paddrs());
                for &oid in omap_idx.all_oids() {
                    cached_omap_owners.entry(oid).or_default().insert(vol.index);
                }
            } else {
                has_cached_omap_owners = false;
            }
            if live.damaged > 0 {
                emitter.warn(format!(
                    "volume {:?}: {} damaged tree nodes or records skipped",
                    vol.name, live.damaged
                ));
            }
            let mut vo = VolOut::with_tracking(deep || xid != live_xid);
            if xid == live_xid {
                let mut paths = HashMap::new();
                if opts.include_live {
                    for (&id, inode) in &live.inodes {
                        let e = self.make_entry(
                            vol,
                            &live,
                            id,
                            inode,
                            Origin::live(live_xid),
                            &mut paths,
                        );
                        vo.push(e);
                    }
                    emitter.flush_volume(std::mem::take(&mut vo.out))?;
                    emitter.progress(&phase, opts)?;
                }
                if deep {
                    // Collect physical block ranges owned by live regular file data so
                    // the orphaned-metadata sweep can jump straight over them.
                    for ext_list in live.extents.values() {
                        for ext in ext_list {
                            if ext.phys_block_num != 0 && ext.len > 0 {
                                let blocks = ext.len.div_ceil(bs);
                                live_data_blocks.push((
                                    ext.phys_block_num,
                                    ext.phys_block_num.saturating_add(blocks),
                                ));
                            }
                        }
                    }
                    live_states.push(VolState {
                        vol_idx,
                        live_vol,
                        live,
                        topo,
                        vo,
                    });
                }
            } else {
                live_states.push(VolState {
                    vol_idx,
                    live_vol,
                    live,
                    topo,
                    vo,
                });
            }
        }

        if xid == live_xid && !deep {
            return Ok(());
        }

        // Phase 2: Load the Space Manager bitmap once (coalesced & cached), then diff
        // historical checkpoints and snapshots and flush those deleted entries right away.
        emitter.phase("loading allocation bitmap");
        let bitmap = match self.bitmap() {
            Ok(b) => Some(b),
            Err(e) => {
                emitter.warn(format!(
                    "space manager unreadable ({e}); recovery health is unknown"
                ));
                None
            }
        };

        if xid != live_xid {
            for mut st in live_states {
                let Some(vol) = self.volumes.get(st.vol_idx) else {
                    continue;
                };
                let phase = format!("checkpoint {xid}: {}", vol.name);
                emitter.phase(&phase);
                let hist_vol = at.volume(vol.index)?;
                let old = self.collect_tree(&hist_vol, opts)?;
                let origin = Origin {
                    source: EntrySource::DeletedCheckpoint,
                    xid,
                    snapshot: false,
                    recovered_sb: None,
                };
                self.diff_into_with_fallback(
                    vol,
                    &old,
                    None,
                    &st.live,
                    origin,
                    opts,
                    bitmap.as_deref(),
                    &mut st.vo,
                );
                drop(st.live);
                emitter.flush_volume(st.vo.out)?;
                emitter.progress(&phase, opts)?;
            }
            return Ok(());
        }

        for st in &mut live_states {
            let Some(vol) = self.volumes.get(st.vol_idx) else {
                continue;
            };
            let ok_omap = self.scan_history(
                vol,
                &st.live_vol,
                &st.live,
                &st.topo,
                opts,
                bitmap.as_deref(),
                &mut st.vo,
                &mut cached_omap_owners,
                emitter,
            )?;
            if !ok_omap {
                has_cached_omap_owners = false;
            }
            if !st.vo.out.is_empty() {
                emitter.flush_volume(std::mem::take(&mut st.vo.out))?;
                emitter.progress(&format!("history: {}", vol.name), opts)?;
            }
            // Free live file-extent lists and OMAP/topology index before the container
            // sweep (Placer only needs `live.inodes` to resolve live parent folders).
            st.live.extents.clear();
            st.live.extents.shrink_to_fit();
            st.topo.omap_index = None;
            st.topo.parent_of.clear();
            st.topo.clean_oids.clear();
            st.topo.clean_leaf_paddrs.clear();
        }

        // Phase 3: Orphaned metadata sweep over non-live-file blocks (alone, or fused with
        // the engine's carving sweep), streaming stale inodes, orphaned folders, and
        // recovered lost volumes incrementally as the sweep progresses.
        let live_nodes = if has_cached_omap_owners {
            cached_live_nodes
        } else {
            self.live_tree_nodes()
        };
        let owners = if has_cached_omap_owners {
            cached_omap_owners
        } else {
            self.collect_omap_owners()
        };
        let live_for_orphans: Vec<LiveVolSeed> = live_states
            .into_iter()
            .map(|st| LiveVolSeed {
                vol_idx: st.vol_idx,
                live: st.live,
                fixed_placed: st.vo.placed,
            })
            .collect();
        let mut orphans = IncrementalOrphans::new(self, live_for_orphans, bitmap, owners);
        match sweep {
            Some(sweep) => self.fused_sweep(
                opts,
                &live_data_blocks,
                live_nodes,
                sweep,
                &mut orphans,
                emitter,
            ),
            None => self.carve_container_incremental(
                opts,
                &live_data_blocks,
                live_nodes,
                &mut orphans,
                emitter,
            ),
        }
    }

    /// Deleted entries from older checkpoints and from snapshots of one volume.
    ///
    /// Uses Copy-on-Write OMAP diffing and dirty-OID ancestor closure to walk only the
    /// catalog B-tree subtrees that actually changed relative to the live tree (and skips
    /// historical leaves already walked in newer checkpoints). Returns `true` if every
    /// checkpoint's OMAP OIDs were recorded into `omap_owners`.
    #[allow(clippy::too_many_arguments)]
    fn scan_history(
        &self,
        vol: &VolumeDesc,
        live_vol: &ApfsVolume,
        live: &TreeData,
        topo: &LiveTreeTopo,
        opts: &ScanOptions,
        bitmap: Option<&BlockBitmap>,
        vo: &mut VolOut,
        omap_owners: &mut HashMap<u64, HashSet<usize>>,
        emitter: &mut Emitter<'_>,
    ) -> Result<bool, BibFsError> {
        let live_xid = self.container.xid();
        let only_deleted = ScanOptions {
            include_live: false,
            ..opts.clone()
        };
        let bs = self.container.block_size();
        let dev = Arc::clone(self.container.device());
        let verify = self.container.verifies_checksums();
        let crypto = self
            .container
            .volume_key(&vol.uuid)
            .map(|k| Arc::new(k.xts().clone()));

        // Newest older checkpoint first, so the most recent deleted version wins.
        let mut xids: Vec<u64> = self
            .container
            .checkpoints()
            .iter()
            .map(|c| c.xid)
            .filter(|&x| x < live_xid)
            .collect();
        xids.sort_unstable_by(|a, b| b.cmp(a));
        let total_cps = xids.len();

        let mut seen_hist_leaves: HashSet<u64> = HashSet::new();
        let mut hist_fallback = TreeData::default();
        let mut all_omaps_indexed = topo.omap_index.is_some();

        for (cp_idx, old_xid) in xids.into_iter().enumerate() {
            opts.check_cancelled()?;
            let phase = format!(
                "checkpoint {} of {total_cps} (xid {old_xid}): {}",
                cp_idx + 1,
                vol.name
            );
            emitter.phase(&phase);

            let (old, new_clean_leaves) = if let Some(live_omap) = &topo.omap_index {
                let (old_sb, old_omap) = match self
                    .container
                    .at_checkpoint(old_xid)
                    .and_then(|c| c.volume_sb_and_omap(vol.index))
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        emitter.warn(format!("checkpoint {old_xid}: {e}"));
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                };
                let omap_diff = match live_omap.diff_against(&old_omap, old_xid) {
                    Ok(d) => d,
                    Err(e) => {
                        emitter.warn(format!("checkpoint {old_xid}: {e}"));
                        all_omaps_indexed = false;
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                };
                for oid in &omap_diff.new_oids_seen {
                    omap_owners.entry(*oid).or_default().insert(vol.index);
                }

                let is_virtual =
                    old_sb.root_tree_type & obj_type::OBJ_STORAGETYPE_MASK == obj_type::OBJ_VIRTUAL;
                if is_virtual {
                    let dirty_oids = topo.ancestor_closure(&omap_diff.changed_oids);
                    let identical_to_live = old_sb.root_tree_oid == topo.root_oid
                        && topo.clean_oids.contains(&old_sb.root_tree_oid)
                        && !dirty_oids.contains(&old_sb.root_tree_oid);
                    if identical_to_live {
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                    let Some((root_paddr, root_enc)) =
                        omap_diff.resolve(live_omap, old_sb.root_tree_oid)
                    else {
                        emitter.warn(format!(
                            "checkpoint {old_xid}: root tree {} missing from object map",
                            old_sb.root_tree_oid
                        ));
                        emitter.progress(&phase, opts)?;
                        continue;
                    };
                    let source = NodeSource::Virtual {
                        omap: Arc::clone(&old_omap),
                        xid: old_xid,
                        crypto: crypto.clone(),
                    };
                    let tree = match BTree::open_resolved(
                        Arc::clone(&dev),
                        bs,
                        source,
                        old_sb.root_tree_oid,
                        root_paddr,
                        root_enc,
                        verify,
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            emitter.warn(format!("checkpoint {old_xid}: {e}"));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    };
                    let mut data = TreeData::default();
                    let mut clean_leaves = Vec::new();
                    let (errors, cancelled) = match tree.walk_virtual_fast(
                        |oid| omap_diff.resolve(live_omap, oid),
                        |oid| topo.clean_oids.contains(&oid) && !dirty_oids.contains(&oid),
                        |paddr| {
                            topo.clean_leaf_paddrs.contains(&paddr)
                                || seen_hist_leaves.contains(&paddr)
                        },
                        || opts.is_cancelled(),
                        |_, _| {},
                        |_| {},
                        |node| {
                            if ingest_catalog_leaf(node, &mut data) {
                                clean_leaves.push(node.paddr);
                            }
                            Ok(Walk::Continue)
                        },
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            emitter.warn(format!("checkpoint {old_xid}: {e}"));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    };
                    if cancelled {
                        return Err(BibFsError::Cancelled);
                    }
                    data.damaged += errors.len();
                    for list in data.extents.values_mut() {
                        list.sort_by_key(|e| e.logical_addr);
                    }
                    (data, clean_leaves)
                } else {
                    all_omaps_indexed = false;
                    match self
                        .container
                        .at_checkpoint(old_xid)
                        .and_then(|c| c.volume(vol.index))
                    {
                        Ok(v) => match self.collect_tree(&v, opts) {
                            Ok(t) => (t, Vec::new()),
                            Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                            Err(e) => {
                                emitter.warn(format!("checkpoint {old_xid}: {e}"));
                                emitter.progress(&phase, opts)?;
                                continue;
                            }
                        },
                        Err(e) => {
                            emitter.warn(format!("checkpoint {old_xid}: {e}"));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    }
                }
            } else {
                match self
                    .container
                    .at_checkpoint(old_xid)
                    .and_then(|c| c.volume(vol.index))
                {
                    Ok(v) => match self.collect_tree(&v, opts) {
                        Ok(t) => (t, Vec::new()),
                        Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                        Err(e) => {
                            emitter.warn(format!("checkpoint {old_xid}: {e}"));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    },
                    Err(e) => {
                        emitter.warn(format!("checkpoint {old_xid}: {e}"));
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                }
            };

            let origin = Origin {
                source: EntrySource::DeletedCheckpoint,
                xid: old_xid,
                snapshot: false,
                recovered_sb: None,
            };
            self.diff_into_with_fallback(
                vol,
                &old,
                Some(&hist_fallback),
                live,
                origin,
                &only_deleted,
                bitmap,
                vo,
            );
            // Record directories and extents from newly-walked historical leaves so older
            // checkpoints that share these leaves can skip them without losing paths/extents.
            if !new_clean_leaves.is_empty() {
                for (&id, inode) in &old.inodes {
                    if inode.is_dir() {
                        hist_fallback.inodes.insert(id, inode.clone());
                    }
                }
                for (stream_id, exts) in old.extents {
                    hist_fallback.extents.insert(stream_id, exts);
                }
                seen_hist_leaves.extend(new_clean_leaves);
            }
            if !vo.out.is_empty() {
                emitter.flush_volume(std::mem::take(&mut vo.out))?;
            }
            emitter.progress(&phase, opts)?;
        }

        let snaps = match live_vol.snapshot_list() {
            Ok(s) => s,
            Err(e) => {
                emitter.warn(format!("volume {:?}: snapshots unreadable: {e}", vol.name));
                Vec::new()
            }
        };
        let total_snaps = snaps.len();
        for (snap_idx, s) in snaps.iter().rev().enumerate() {
            opts.check_cancelled()?;
            let phase = format!(
                "snapshot {} of {total_snaps} ({:?}): {}",
                snap_idx + 1,
                s.name,
                vol.name
            );
            emitter.phase(&phase);

            let (old, new_clean_leaves) = if let Some(live_omap) = &topo.omap_index {
                let sb_res = read_object_block(
                    dev.as_ref(),
                    bs,
                    s.sblock_oid,
                    verify,
                    "snapshot apfs_superblock_t",
                )
                .and_then(|b| ApfsSuperblock::parse(&b));
                let snap_sb = match sb_res {
                    Ok(sb) => sb,
                    Err(e) => {
                        emitter.warn(format!("snapshot {:?}: {e}", s.name));
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                };
                let is_virtual = snap_sb.root_tree_type & obj_type::OBJ_STORAGETYPE_MASK
                    == obj_type::OBJ_VIRTUAL;
                if is_virtual {
                    let changed_oids = live_omap.changed_oids_for_snapshot(s.xid);
                    let dirty_oids = topo.ancestor_closure(&changed_oids);
                    let identical_to_live = snap_sb.root_tree_oid == topo.root_oid
                        && topo.clean_oids.contains(&snap_sb.root_tree_oid)
                        && !dirty_oids.contains(&snap_sb.root_tree_oid);
                    if identical_to_live {
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                    let Some((root_paddr, root_enc)) =
                        live_omap.resolve_at(snap_sb.root_tree_oid, s.xid)
                    else {
                        emitter.warn(format!(
                            "snapshot {:?}: root tree {} missing from object map",
                            s.name, snap_sb.root_tree_oid
                        ));
                        emitter.progress(&phase, opts)?;
                        continue;
                    };
                    let Ok(live_omap_arc) = live_vol.omap().cloned() else {
                        emitter.progress(&phase, opts)?;
                        continue;
                    };
                    let source = NodeSource::Virtual {
                        omap: live_omap_arc,
                        xid: s.xid,
                        crypto: crypto.clone(),
                    };
                    let tree = match BTree::open_resolved(
                        Arc::clone(&dev),
                        bs,
                        source,
                        snap_sb.root_tree_oid,
                        root_paddr,
                        root_enc,
                        verify,
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            emitter.warn(format!("snapshot {:?}: {e}", s.name));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    };
                    let mut data = TreeData::default();
                    let mut clean_leaves = Vec::new();
                    let (errors, cancelled) = match tree.walk_virtual_fast(
                        |oid| live_omap.resolve_at(oid, s.xid),
                        |oid| topo.clean_oids.contains(&oid) && !dirty_oids.contains(&oid),
                        |paddr| {
                            topo.clean_leaf_paddrs.contains(&paddr)
                                || seen_hist_leaves.contains(&paddr)
                        },
                        || opts.is_cancelled(),
                        |_, _| {},
                        |_| {},
                        |node| {
                            if ingest_catalog_leaf(node, &mut data) {
                                clean_leaves.push(node.paddr);
                            }
                            Ok(Walk::Continue)
                        },
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            emitter.warn(format!("snapshot {:?}: {e}", s.name));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    };
                    if cancelled {
                        return Err(BibFsError::Cancelled);
                    }
                    data.damaged += errors.len();
                    for list in data.extents.values_mut() {
                        list.sort_by_key(|e| e.logical_addr);
                    }
                    (data, clean_leaves)
                } else {
                    match live_vol.open_snapshot(s.xid) {
                        Ok(v) => match self.collect_tree(&v, opts) {
                            Ok(t) => (t, Vec::new()),
                            Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                            Err(e) => {
                                emitter.warn(format!("snapshot {:?}: {e}", s.name));
                                emitter.progress(&phase, opts)?;
                                continue;
                            }
                        },
                        Err(e) => {
                            emitter.warn(format!("snapshot {:?}: {e}", s.name));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    }
                }
            } else {
                match live_vol.open_snapshot(s.xid) {
                    Ok(v) => match self.collect_tree(&v, opts) {
                        Ok(t) => (t, Vec::new()),
                        Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                        Err(e) => {
                            emitter.warn(format!("snapshot {:?}: {e}", s.name));
                            emitter.progress(&phase, opts)?;
                            continue;
                        }
                    },
                    Err(e) => {
                        emitter.warn(format!("snapshot {:?}: {e}", s.name));
                        emitter.progress(&phase, opts)?;
                        continue;
                    }
                }
            };

            let origin = Origin {
                source: EntrySource::DeletedSnapshot,
                xid: s.xid,
                snapshot: true,
                recovered_sb: None,
            };
            self.diff_into_with_fallback(
                vol,
                &old,
                Some(&hist_fallback),
                live,
                origin,
                &only_deleted,
                bitmap,
                vo,
            );
            if !new_clean_leaves.is_empty() {
                for (&id, inode) in &old.inodes {
                    if inode.is_dir() {
                        hist_fallback.inodes.insert(id, inode.clone());
                    }
                }
                for (stream_id, exts) in old.extents {
                    hist_fallback.extents.insert(stream_id, exts);
                }
                seen_hist_leaves.extend(new_clean_leaves);
            }
            if !vo.out.is_empty() {
                emitter.flush_volume(std::mem::take(&mut vo.out))?;
            }
            emitter.progress(&phase, opts)?;
        }
        Ok(all_omaps_indexed)
    }

    /// Scans one snapshot of one volume (`history_id = snapshot:...`).
    fn scan_snapshot(
        &self,
        index: usize,
        snap_xid: u64,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let vol = self
            .desc(index)
            .ok_or_else(|| BibFsError::NotFound(format!("volume {index}")))?;
        let live_vol = self.container.volume(index)?;
        let snap = live_vol.open_snapshot(snap_xid)?;
        let phase = format!("snapshot {snap_xid}: {}", vol.name);
        emitter.phase(&phase);
        let live = self.collect_tree(&live_vol, opts)?;
        let old = self.collect_tree(&snap, opts)?;
        let bitmap = self.bitmap().ok();
        let mut vo = VolOut::new();
        let origin = Origin {
            source: EntrySource::DeletedSnapshot,
            xid: snap_xid,
            snapshot: true,
            recovered_sb: None,
        };
        self.diff_into_with_fallback(
            vol,
            &old,
            None,
            &live,
            origin,
            opts,
            bitmap.as_deref(),
            &mut vo,
        );
        emitter.flush_volume(vo.out)?;
        emitter.progress(&phase, opts)
    }

    /// Emits the inodes of `old` (a historical tree, possibly CoW-pruned) compared with
    /// `live`: inodes missing from `live` as deleted (`origin`), the others (when
    /// `include_live`) as live. Ancestor directories of deleted entries are always emitted.
    #[allow(clippy::too_many_arguments)]
    fn diff_into_with_fallback(
        &self,
        vol: &VolumeDesc,
        old: &TreeData,
        hist_fallback: Option<&TreeData>,
        live: &TreeData,
        origin: Origin,
        opts: &ScanOptions,
        bitmap: Option<&BlockBitmap>,
        vo: &mut VolOut,
    ) {
        let live_origin = Origin::live(self.container.xid());
        let mut paths = HashMap::new();
        let mut live_paths = HashMap::new();
        let mut needed_ancestors: HashSet<u64> = HashSet::new();
        for (&id, inode) in &old.inodes {
            let gone = !live.inodes.contains_key(&id);
            if vo.contains(id) || (!gone && !opts.include_live) {
                continue;
            }
            let e = if gone {
                let mut e = self.make_entry_with_fallback(
                    vol,
                    old,
                    hist_fallback,
                    Some(live),
                    id,
                    inode,
                    origin,
                    &mut paths,
                );
                // Blocks a snapshot references cannot be reused while it exists.
                e.health = if origin.snapshot {
                    RecoveryHealth::Intact
                } else {
                    bitmap
                        .map(|b| score_extents(b, &e.extents))
                        .unwrap_or(RecoveryHealth::Unknown)
                };
                let mut cur = inode.parent_id;
                for _ in 0..MAX_PATH_DEPTH {
                    if cur == ino::ROOT_DIR_PARENT || !needed_ancestors.insert(cur) {
                        break;
                    }
                    let next = old
                        .inodes
                        .get(&cur)
                        .or_else(|| hist_fallback.and_then(|h| h.inodes.get(&cur)))
                        .or_else(|| live.inodes.get(&cur));
                    match next {
                        Some(p) => cur = p.parent_id,
                        None => break,
                    }
                }
                e
            } else if let Some(l) = live.inodes.get(&id) {
                // Exists today: report it as it is today.
                self.make_entry(vol, live, id, l, live_origin, &mut live_paths)
            } else {
                continue;
            };
            vo.push(e);
        }
        for id in needed_ancestors {
            if vo.contains(id) {
                continue;
            }
            let e = if let Some(l) = live.inodes.get(&id) {
                self.make_entry(vol, live, id, l, live_origin, &mut live_paths)
            } else if let Some(o) = old.inodes.get(&id) {
                self.make_entry_with_fallback(
                    vol,
                    old,
                    hist_fallback,
                    Some(live),
                    id,
                    o,
                    origin,
                    &mut paths,
                )
            } else if let Some(h) = hist_fallback.and_then(|hf| hf.inodes.get(&id)) {
                self.make_entry_with_fallback(
                    vol,
                    old,
                    hist_fallback,
                    Some(live),
                    id,
                    h,
                    origin,
                    &mut paths,
                )
            } else {
                continue;
            };
            vo.push(e);
        }
    }

    /// Scans container blocks for orphaned metadata (standalone `DeepMetadata` scan),
    /// emitting stale inodes immediately after inspecting live tree nodes and then
    /// streaming orphaned leaves, extent references, and recovered superblocks
    /// incrementally into `orphans` instead of buffering raw blocks for the entire disk.
    fn carve_container_incremental(
        &self,
        opts: &ScanOptions,
        live_data_blocks: &[(u64, u64)],
        live_nodes: HashSet<u64>,
        orphans: &mut IncrementalOrphans<'_>,
        emitter: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let mut live_unreadable = 0u64;
        if !live_nodes.is_empty() {
            let live_phase = "orphaned metadata: inspecting live tree nodes";
            emitter.phase(live_phase);
            let mut collector = BlockSweepCollector::new(
                self.container.block_size(),
                self.container.block_count(),
                self.container.offset(),
                self.sweep_keys(),
                live_nodes.clone(),
            );
            let stop = || opts.is_cancelled();
            let complete = collector.inspect_live_nodes(
                self.container.device().as_ref(),
                &stop,
                &mut |_, _| {},
            );
            if !complete {
                return Err(BibFsError::Cancelled);
            }
            live_unreadable = collector.result().unreadable_blocks;
            if collector.pending_leaves() > 0 {
                let live_refs = self.peek_single_leaf_extentrefs();
                let (leaves, mut refs, sbs) = collector.take_pending();
                refs.extend(live_refs);
                orphans.ingest_and_flush(leaves, refs, sbs, opts, emitter, false, false)?;
            }
            emitter.progress(live_phase, opts)?;
        }

        let phase = "orphaned metadata: scanning container blocks";
        emitter.phase(phase);
        let keys = self.sweep_keys();
        // Live tree nodes were already inspected above, so skip both live file data and
        // live tree nodes during the container sweep.
        let mut skip_ranges = Vec::with_capacity(live_data_blocks.len() + live_nodes.len());
        skip_ranges.extend_from_slice(live_data_blocks);
        for &b in &live_nodes {
            skip_ranges.push((b, b.saturating_add(1)));
        }
        let skip_blocks = build_skip_blocks(&skip_ranges, &HashSet::new());
        let bs = u64::from(self.container.block_size());
        let stop = || opts.is_cancelled();
        let mut flush_err: Option<BibFsError> = None;
        let res = carve_with_skip_streaming(
            self.container.device().as_ref(),
            self.container.block_size(),
            &CarveOptions {
                first_block: 0,
                block_count: self.container.block_count(),
                keys,
                live_nodes,
                should_stop: &stop,
            },
            &skip_blocks,
            &mut |res, done, total, report| {
                if flush_err.is_none() && !opts.is_cancelled() {
                    if orphans.should_flush_result(res) {
                        let leaves = std::mem::take(&mut res.leaves);
                        let refs = std::mem::take(&mut res.extent_refs);
                        let sbs = std::mem::take(&mut res.superblocks);
                        if let Err(e) =
                            orphans.ingest_and_flush(leaves, refs, sbs, opts, emitter, true, false)
                        {
                            if !matches!(e, BibFsError::Cancelled) {
                                flush_err = Some(e);
                            }
                        }
                    } else if res.superblocks.len() >= 64 {
                        res.superblocks.clear();
                    }
                }
                if report {
                    (emitter.emit)(ScanEvent::Progress {
                        phase: phase.to_string(),
                        bytes_done: done.saturating_mul(bs),
                        bytes_total: total.saturating_mul(bs),
                        entries_found: emitter.found,
                    });
                }
            },
        )?;
        if let Some(e) = flush_err {
            return Err(e);
        }
        let unreadable = res.unreadable_blocks.saturating_add(live_unreadable);
        if unreadable > 0 {
            emitter.warn(format!(
                "{unreadable} unreadable blocks skipped while carving"
            ));
        }
        // Always perform a final flush (ignoring stop_flag when cancelled) so everything
        // discovered before stop/completion is emitted.
        let finish_opts;
        let final_opts = if res.cancelled {
            finish_opts = ScanOptions {
                stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ..opts.clone()
            };
            &finish_opts
        } else {
            opts
        };
        orphans.ingest_and_flush(
            res.leaves,
            res.extent_refs,
            res.superblocks,
            final_opts,
            emitter,
            false,
            true,
        )?;
        if res.cancelled {
            return Err(BibFsError::Cancelled);
        }
        Ok(())
    }

    /// Unlocked volume keys, in [`Self::key_owner`] order.
    fn sweep_keys(&self) -> Vec<Arc<crate::crypto::XtsKey>> {
        self.volumes
            .iter()
            .filter_map(|v| self.container.volume_key(&v.uuid))
            .map(|k| Arc::new(k.xts().clone()))
            .collect()
    }

    /// Current fs-tree nodes: the newest object-map version of every node of every
    /// readable volume.
    fn live_tree_nodes(&self) -> HashSet<u64> {
        let mut live_nodes = HashSet::new();
        for v in self.volumes.iter().filter(|v| v.open_error.is_none()) {
            let Ok(vol) = self.container.volume(v.index) else {
                continue;
            };
            let Ok((entries, _)) = vol.omap().and_then(|o| o.entries_tolerant()) else {
                continue;
            };
            let mut newest: HashMap<u64, (u64, u64)> = HashMap::new();
            for m in entries.into_iter().filter(|m| m.xid <= vol.tree_xid()) {
                let slot = newest.entry(m.oid).or_insert((m.xid, m.paddr));
                if m.xid >= slot.0 {
                    *slot = (m.xid, m.paddr);
                }
            }
            live_nodes.extend(newest.into_values().map(|(_, p)| p));
        }
        live_nodes
    }

    /// Collects virtual OID -> owning volume indices across all live and checkpoint OMAPs
    /// when the fast live-tree OMAP cache was unavailable.
    fn collect_omap_owners(&self) -> HashMap<u64, HashSet<usize>> {
        let mut map: HashMap<u64, HashSet<usize>> = HashMap::new();
        let mut note = |index: usize, v: &ApfsVolume| {
            if let Ok(omap) = v.omap() {
                if let Ok((entries, _)) = omap.entries_tolerant() {
                    for m in entries {
                        map.entry(m.oid).or_default().insert(index);
                    }
                }
            }
        };
        for vol in &self.volumes {
            if let Ok(v) = self.container.volume(vol.index) {
                note(vol.index, &v);
            }
            for cp in self.container.checkpoints() {
                if cp.xid == self.container.xid() {
                    continue;
                }
                if let Ok(v) = self
                    .container
                    .at_checkpoint(cp.xid)
                    .and_then(|c| c.volume(vol.index))
                {
                    note(vol.index, &v);
                }
            }
        }
        map
    }

    /// Fast 1-block-per-volume check of each readable volume's live `extentref_tree_oid`.
    /// When the tree is a single leaf (small volumes), its extent references are returned
    /// immediately so stale inodes emitted before the sweep already have intact extents.
    /// On large multi-level extent-reference trees, `!node.is_leaf()` returns at once
    /// without walking the tree; their leaves are picked up during the sweep instead.
    fn peek_single_leaf_extentrefs(&self) -> Vec<CarvedExtentRef> {
        let dev = self.container.device().as_ref();
        let bs = self.container.block_size();
        let verify = self.container.verifies_checksums();
        let mut out = Vec::new();
        for vol in self.volumes.iter().filter(|v| v.open_error.is_none()) {
            let Ok(v) = self.container.volume(vol.index) else {
                continue;
            };
            let ext_oid = v.superblock().extentref_tree_oid;
            if ext_oid == 0 {
                continue;
            }
            let Ok(blk) = read_object_block(dev, bs, ext_oid, verify, "extentref root") else {
                continue;
            };
            let Ok(node) = BTreeNode::parse(blk, ext_oid, None) else {
                continue;
            };
            if node.is_leaf() {
                out.extend(extract_extent_refs_from_leaf(&node));
            }
        }
        out
    }

    /// Stages 1b and 2 of a fused deep scan: inspects the live tree nodes right away,
    /// flushes any stale inodes immediately, then lets the engine's single carving sweep
    /// feed every chunk it reads through a [`FusedObserver`] that streams orphaned
    /// folders, files, and recovered superblocks incrementally during the sweep.
    fn fused_sweep(
        &self,
        opts: &ScanOptions,
        live_data_blocks: &[(u64, u64)],
        live_nodes: HashSet<u64>,
        sweep: &mut dyn BlockSweep,
        orphans: &mut IncrementalOrphans<'_>,
        emitter: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let phase = "orphaned metadata: inspecting live tree nodes";
        emitter.phase(phase);
        let mut collector = BlockSweepCollector::new(
            self.container.block_size(),
            self.container.block_count(),
            self.container.offset(),
            self.sweep_keys(),
            live_nodes,
        );
        collector.ignore_blocks(live_data_blocks.to_vec());
        let stop = || opts.is_cancelled();
        let complete =
            collector.inspect_live_nodes(self.container.device().as_ref(), &stop, &mut |_, _| {});
        if !complete {
            return Err(BibFsError::Cancelled);
        }
        if collector.pending_leaves() > 0 {
            let live_refs = self.peek_single_leaf_extentrefs();
            let (leaves, mut refs, sbs) = collector.take_pending();
            refs.extend(live_refs);
            orphans.ingest_and_flush(leaves, refs, sbs, opts, emitter, false, false)?;
        }
        emitter.progress(phase, opts)?;

        let report = {
            let mut observer = FusedObserver {
                collector: &mut collector,
                orphans,
                emitter,
                opts,
            };
            sweep.run(&mut observer)
        };
        let deferred = match report {
            Ok(r) if r.complete => None,
            Ok(_) => Some(BibFsError::Cancelled),
            Err(e) => Some(e),
        };
        let res = collector.finish(deferred.is_some());
        if res.unreadable_blocks > 0 {
            emitter.warn(format!(
                "{} unreadable live tree nodes skipped",
                res.unreadable_blocks
            ));
        }
        // A stopped fused sweep still places what it found (the bytes already read are
        // not read again when the scan resumes), so finishing ignores the stop flag.
        let finish_opts;
        let final_opts = if deferred.is_some() {
            finish_opts = ScanOptions {
                stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ..opts.clone()
            };
            &finish_opts
        } else {
            opts
        };
        orphans.ingest_and_flush(
            res.leaves,
            res.extent_refs,
            res.superblocks,
            final_opts,
            emitter,
            false,
            true,
        )?;
        match deferred {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Volume uuid -> key index used by the carver.
    fn key_owner(&self) -> Vec<usize> {
        self.volumes
            .iter()
            .filter(|v| self.container.volume_key(&v.uuid).is_some())
            .map(|v| v.index)
            .collect()
    }

    /// [`MountedFs::scan`] and [`MountedFs::scan_with_sweep`]: only a deep scan of the
    /// current state uses `sweep` (for orphaned metadata); otherwise it stays unused and
    /// the engine carves on its own.
    fn scan_target(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let target = match &opts.history_id {
            None => Target::Checkpoint(self.container.xid()),
            Some(h) => self.parse_history_id(h)?,
        };
        let mut emitter = Emitter { emit, found: 0 };
        opts.check_cancelled()?;
        if self.container.is_degraded() {
            emitter.warn(
                "the container object map is unreadable in every checkpoint; volumes can only \
                 be recovered by a deep scan (orphaned superblocks and tree nodes)"
                    .into(),
            );
        }
        if opts.history_id.is_none() && opts.mode != ScanMode::FastOnly {
            let points = self.history_points()?;
            (emitter.emit)(ScanEvent::HistoryPoints(points));
        }
        match target {
            Target::Checkpoint(xid) => self.scan_checkpoint_state(xid, opts, &mut emitter, sweep),
            Target::Snapshot(index, xid) => self.scan_snapshot(index, xid, opts, &mut emitter),
        }
    }

    fn checkpoint_point(&self, xid: u64) -> HistoryPoint {
        let mut timestamp = None;
        let mut count = None;
        if let Ok(c) = self.container_at(xid) {
            for sb in c.volume_superblocks() {
                let t = bib_fs::time::from_unix_nanos(i128::from(sb.last_mod_time));
                timestamp = timestamp.max(t);
                count = Some(count.unwrap_or(0u64).saturating_add(object_count(&sb)));
            }
        }
        let current = xid == self.container.xid();
        HistoryPoint {
            id: format!("{CHECKPOINT_PREFIX}{xid}"),
            kind: HistoryKind::Checkpoint,
            label: if current {
                format!("Checkpoint {xid} (current)")
            } else {
                format!("Checkpoint {xid}")
            },
            sequence: xid,
            timestamp,
            entry_count: count,
        }
    }

    fn snapshot_points(&self) -> Vec<HistoryPoint> {
        let mut out = Vec::new();
        let dev = self.container.device().as_ref();
        let bs = self.container.block_size();
        let verify = self.container.verifies_checksums();
        for vol in self.volumes.iter().filter(|v| v.open_error.is_none()) {
            let Ok(v) = self.container.volume(vol.index) else {
                continue;
            };
            for s in v.snapshot_list().unwrap_or_default() {
                let count =
                    read_object_block(dev, bs, s.sblock_oid, verify, "snapshot apfs_superblock_t")
                        .ok()
                        .and_then(|b| ApfsSuperblock::parse(&b).ok())
                        .map(|sb| object_count(&sb));
                out.push(HistoryPoint {
                    id: format!("{SNAPSHOT_PREFIX}{}:{}", vol.index, s.xid),
                    kind: HistoryKind::Snapshot,
                    label: format!("Snapshot {:?} of {}", s.name, vol.name),
                    sequence: s.xid,
                    timestamp: bib_fs::time::from_unix_nanos(i128::from(s.create_time)),
                    entry_count: count,
                });
            }
        }
        out
    }

    fn parse_history_id(&self, h: &str) -> Result<Target, BibFsError> {
        let bad = || BibFsError::NotFound(format!("history point {h:?}"));
        if let Some(x) = h.strip_prefix(CHECKPOINT_PREFIX) {
            let xid = x.parse::<u64>().map_err(|_| bad())?;
            if self.container.checkpoints().iter().any(|c| c.xid == xid) {
                return Ok(Target::Checkpoint(xid));
            }
            return Err(bad());
        }
        if let Some(rest) = h.strip_prefix(SNAPSHOT_PREFIX) {
            let (i, x) = rest.split_once(':').ok_or_else(bad)?;
            let index = i.parse::<usize>().map_err(|_| bad())?;
            let xid = x.parse::<u64>().map_err(|_| bad())?;
            let v = self.container.volume(index).map_err(|_| bad())?;
            if v.snapshot_list()
                .unwrap_or_default()
                .iter()
                .any(|s| s.xid == xid)
            {
                return Ok(Target::Snapshot(index, xid));
            }
        }
        Err(bad())
    }

    /// Opens the volume (view) an entry was found in.
    fn locate_volume(&self, entry: &FsEntry) -> Result<(ApfsVolume, u64), BibFsError> {
        let (index, inode) = split_entry_id(entry.id)
            .ok_or_else(|| BibFsError::InvalidArgument(format!("entry id {}", entry.id)))?;
        let meta = |k: &str| entry.fs_meta.get(k).and_then(Value::as_u64);
        if let Some(paddr) = meta("volume_sb_paddr") {
            return Ok((
                ApfsVolume::open_at(self.container.clone(), paddr, None)?,
                inode,
            ));
        }
        if let Some(snap) = meta("snapshot_xid") {
            let v = self.container.volume(index)?.open_snapshot(snap)?;
            return Ok((v, inode));
        }
        let xid = meta("xid").unwrap_or_else(|| self.container.xid());
        let vol = self.container_at(xid)?.volume(index)?;
        Ok((vol, inode))
    }

    /// The unlocked key of the volume an entry belongs to.
    fn entry_key(
        &self,
        entry: &FsEntry,
    ) -> Result<Option<Arc<crate::keybag::VolumeKey>>, BibFsError> {
        let encrypted = entry.fs_meta.get("encrypted").and_then(Value::as_bool) == Some(true);
        if !encrypted {
            return Ok(None);
        }
        let index = split_entry_id(entry.id).map(|(i, _)| i);
        let uuid = index.and_then(|i| self.desc(i)).map(|d| d.uuid);
        match uuid.and_then(|u| self.container.volume_key(&u)) {
            Some(k) => Ok(Some(k)),
            None => Err(BibFsError::Locked(format!(
                "{} is on an encrypted volume that has not been unlocked",
                entry.path
            ))),
        }
    }

    /// File extents of an entry, rebuilt from its [`ExtentRun`]s and crypto ids.
    fn entry_file_extents(&self, entry: &FsEntry) -> Vec<FileExtent> {
        let bs = u64::from(self.container.block_size());
        let base = self.container.offset();
        let crypto = entry.fs_meta.get("crypto").and_then(Value::as_array);
        entry
            .extents
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let c = crypto.and_then(|c| c.get(i)).and_then(Value::as_array);
                let get = |k: usize| c.and_then(|c| c.get(k)).and_then(Value::as_u64);
                let block = x
                    .phys_offset
                    .map(|p| p.saturating_sub(base) / bs.max(1))
                    .unwrap_or(0);
                FileExtent {
                    logical_addr: x.logical_offset,
                    len: x.len,
                    phys_block_num: block,
                    crypto_id: get(0).unwrap_or(block),
                    flags: get(1).unwrap_or(0) as u8,
                }
            })
            .collect()
    }
}

/// Coalesces half-open `[start, end)` block ranges and subtracts any block in `keep`,
/// returning sorted, disjoint ranges safe to skip during orphaned-metadata carving.
fn build_skip_blocks(ranges: &[(u64, u64)], keep: &HashSet<u64>) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<(u64, u64)> = ranges.iter().copied().filter(|&(s, e)| s < e).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    if keep.is_empty() {
        return merged;
    }
    let mut keep_sorted: Vec<u64> = keep.iter().copied().collect();
    keep_sorted.sort_unstable();
    let mut out = Vec::with_capacity(merged.len());
    let mut ki = 0usize;
    for (mut s, e) in merged {
        while let Some(&k) = keep_sorted.get(ki) {
            if k < s {
                ki += 1;
            } else {
                break;
            }
        }
        while let Some(&k) = keep_sorted.get(ki) {
            if k >= e {
                break;
            }
            if k > s {
                out.push((s, k));
            }
            s = k.saturating_add(1);
            ki += 1;
        }
        if s < e {
            out.push((s, e));
        }
    }
    out
}

fn object_count(sb: &crate::types::ApfsSuperblock) -> u64 {
    sb.num_files
        .saturating_add(sb.num_directories)
        .saturating_add(sb.num_symlinks)
        .saturating_add(sb.num_other_fsobjects)
}

fn entry_kind(inode: &InodeVal) -> EntryKind {
    if inode.is_dir() {
        EntryKind::Directory
    } else if inode.is_regular() {
        EntryKind::File
    } else if inode.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

/// Special directories (private-dir, ...) hang off the root's parent: they are shown
/// inside the volume directory.
fn effective_parent(parent: u64) -> u64 {
    if parent == ino::ROOT_DIR_PARENT {
        ino::ROOT_DIR_INO_NUM
    } else {
        parent
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn extents_json(list: &[FileExtent]) -> Value {
    json!(list
        .iter()
        .map(|e| [
            e.logical_addr,
            e.phys_block_num,
            e.len,
            e.crypto_id,
            u64::from(e.flags)
        ])
        .collect::<Vec<_>>())
}

fn extents_from_json(v: &Value) -> Vec<FileExtent> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let f = |i: usize| e.get(i).and_then(Value::as_u64);
                    Some(FileExtent {
                        logical_addr: f(0)?,
                        phys_block_num: f(1)?,
                        len: f(2)?,
                        crypto_id: f(3)?,
                        flags: f(4)? as u8,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Quality fingerprint of an already-emitted orphan entry so incremental flushes only
/// re-emit an entry when it is genuinely new or strictly improved.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EmittedOrphan {
    /// `true` for a real carved inode, `false` for a synthetic `#<dir>` placeholder.
    real_inode: bool,
    /// `true` for a valid table-of-contents record, `false` for stale free-space or synthetic.
    non_stale: bool,
    /// Transaction id of the inode record (`0` for synthetic folders).
    xid: u64,
    /// `true` when content is known (not marked `content_lost`).
    has_content: bool,
    /// Number of extent runs on the emitted entry.
    extent_count: usize,
    /// Total logical bytes covered by extents on the emitted entry.
    extent_bytes: u64,
    /// `true` when `name` is resolved rather than a `#<ino>` fallback.
    has_real_name: bool,
    /// `true` when `parent_id` is resolved.
    has_parent: bool,
    /// `true` when `path` is rooted in the volume tree rather than under `ORPHAN_DIR`.
    in_volume_tree: bool,
    /// Current emitted path.
    path: String,
    /// Current emitted parent id.
    parent_id: Option<u64>,
}

impl EmittedOrphan {
    fn synthetic(entry: &FsEntry) -> Self {
        Self {
            real_inode: false,
            non_stale: false,
            xid: 0,
            has_content: false,
            extent_count: 0,
            extent_bytes: 0,
            has_real_name: false,
            has_parent: false,
            in_volume_tree: false,
            path: entry.path.clone(),
            parent_id: entry.parent_id,
        }
    }

    fn from_entry(entry: &FsEntry, p: &PoolInode) -> Self {
        let has_content = entry.fs_meta.get("content_lost").and_then(Value::as_bool) != Some(true);
        let extent_bytes: u64 = entry.extents.iter().map(|e| e.len).sum();
        Self {
            real_inode: true,
            non_stale: !p.stale,
            xid: p.xid,
            has_content,
            extent_count: entry.extents.len(),
            extent_bytes,
            has_real_name: !entry.name.starts_with('#'),
            has_parent: entry.parent_id.is_some(),
            in_volume_tree: !entry.path.starts_with(ORPHAN_DIR),
            path: entry.path.clone(),
            parent_id: entry.parent_id,
        }
    }

    /// Returns `true` when `self` is strictly better than an earlier emission `old`.
    fn improves_over(&self, old: &Self) -> bool {
        if old.real_inode && !self.real_inode {
            return false;
        }
        if !old.real_inode && self.real_inode {
            return true;
        }
        if old.non_stale && !self.non_stale {
            return false;
        }
        if !old.non_stale && self.non_stale {
            return true;
        }
        if self.xid > old.xid {
            return true;
        }
        if !old.has_content && self.has_content {
            return true;
        }
        if self.extent_bytes > old.extent_bytes
            || (self.extent_bytes == old.extent_bytes && self.extent_count > old.extent_count)
        {
            return true;
        }
        if !old.has_real_name && self.has_real_name {
            return true;
        }
        if !old.has_parent && self.has_parent {
            return true;
        }
        if !old.in_volume_tree && self.in_volume_tree {
            return true;
        }
        if self.in_volume_tree >= old.in_volume_tree
            && self.has_parent >= old.has_parent
            && self.has_real_name >= old.has_real_name
            && (self.path != old.path || self.parent_id != old.parent_id)
        {
            return true;
        }
        false
    }
}

/// Incremental orphan placement state for one volume slot.
#[derive(Default)]
struct VolPlacementState {
    /// Immutable entries from live trees, checkpoints, snapshots, or recovered superblock trees.
    fixed_placed: HashMap<u64, (String, EntryKind)>,
    /// Latest placed orphan entries (real and synthetic) for parent path resolution.
    orphan_placed: HashMap<u64, (String, EntryKind)>,
    /// Parent inode -> child orphan inodes placed under it (cascades folder path upgrades).
    children_of: HashMap<u64, HashSet<u64>>,
    /// Missing parent inode -> orphan inodes waiting for that directory to appear.
    waiting_for_parent: HashMap<u64, HashSet<u64>>,
    /// Non-identity `(stream_id -> [inodes])` links (cloned files and resource-fork streams).
    stream_to_inos: HashMap<u64, Vec<u64>>,
    /// Inodes whose metadata or extents changed since the previous flush.
    dirty_inodes: HashSet<u64>,
    /// Live or recovered-superblock tree inodes for parent directory path resolution.
    live_tree: Option<TreeData>,
}

/// Coordinates streaming orphaned metadata reconstruction across a container sweep
/// (both fused carving sweeps and standalone `DeepMetadata` sweeps).
///
/// Maintains warm per-volume [`OrphanPool`]s, immediately opens and emits newly
/// discovered lost-volume superblocks, tracks emitted orphan quality versions so entries
/// are only re-emitted when new or strictly improved, and routes unattributable
/// multi-volume leaves to [`ORPHAN_FALLBACK_SLOT`] instead of dropping them.
struct IncrementalOrphans<'a> {
    mounted: &'a ApfsMounted,
    bitmap: Option<Arc<BlockBitmap>>,
    owners: HashMap<u64, HashSet<usize>>,
    key_owner: Vec<usize>,
    candidates: Vec<usize>,
    unencrypted_live_volumes: Vec<usize>,
    vol_descs: HashMap<usize, VolumeDesc>,
    vol_order: Vec<usize>,
    vol_states: HashMap<usize, VolPlacementState>,
    pools: HashMap<usize, OrphanPool>,
    /// Shared extent-reference index across all volumes (avoids N× duplication in RAM).
    shared_refs: OrphanPool,
    emitted: HashMap<(usize, u64), EmittedOrphan>,
    readable_uuids: HashSet<[u8; 16]>,
    opened_sb_uuids: HashSet<[u8; 16]>,
    tried_sb_paddrs: HashSet<u64>,
    sb_attempts_by_uuid: HashMap<[u8; 16], usize>,
    failed_sb_counts: BTreeMap<[u8; 16], usize>,
    retry_sbs: Vec<CarvedSuperblock>,
    next_recovered_slot: usize,
    recovered_count: usize,
    fallback_leaf_count: usize,
    sweep_flushes: usize,
    last_flush: Instant,
}

/// Live volume state handed over to [`IncrementalOrphans`] after Phases 1 and 2 finish.
struct LiveVolSeed {
    vol_idx: usize,
    live: TreeData,
    fixed_placed: HashMap<u64, (String, EntryKind)>,
}

impl<'a> IncrementalOrphans<'a> {
    fn new(
        mounted: &'a ApfsMounted,
        live_vols: Vec<LiveVolSeed>,
        bitmap: Option<Arc<BlockBitmap>>,
        owners: HashMap<u64, HashSet<usize>>,
    ) -> Self {
        let key_owner = mounted.key_owner();
        let candidates: Vec<usize> = mounted.volumes.iter().map(|v| v.index).collect();
        let unencrypted_live_volumes: Vec<usize> = mounted
            .volumes
            .iter()
            .filter(|v| v.open_error.is_none() && !v.encrypted)
            .map(|v| v.index)
            .collect();
        let readable_uuids: HashSet<[u8; 16]> = mounted
            .volumes
            .iter()
            .filter(|v| v.open_error.is_none() || (v.encrypted && !v.unlocked))
            .map(|v| v.uuid)
            .collect();

        let mut vol_descs: HashMap<usize, VolumeDesc> = HashMap::new();
        let mut vol_order: Vec<usize> = Vec::new();
        let mut vol_states: HashMap<usize, VolPlacementState> = HashMap::new();

        for seed in live_vols {
            if let Some(desc) = mounted.volumes.get(seed.vol_idx) {
                vol_descs.insert(desc.index, desc.clone());
                vol_order.push(desc.index);
                vol_states.insert(
                    desc.index,
                    VolPlacementState {
                        fixed_placed: seed.fixed_placed,
                        live_tree: Some(seed.live),
                        ..VolPlacementState::default()
                    },
                );
            }
        }
        for desc in &mounted.volumes {
            if let std::collections::hash_map::Entry::Vacant(e) = vol_descs.entry(desc.index) {
                e.insert(desc.clone());
                vol_order.push(desc.index);
                vol_states.insert(desc.index, VolPlacementState::default());
            }
        }

        // Dedicated fallback volume for unattributable multi-volume orphaned leaves.
        let used_names: HashSet<String> = vol_descs.values().map(|d| d.name.clone()).collect();
        let mut fb = [VolumeDesc {
            index: ORPHAN_FALLBACK_SLOT,
            name: "Orphaned".to_string(),
            encrypted: false,
            unlocked: false,
            open_error: None,
            role: 0,
            uuid: [0; 16],
            case_insensitive: false,
            hashed: None,
            encryption: None,
            recovered_sb: None,
        }];
        unique_names(&mut fb, &used_names);
        let [fallback_desc] = fb;
        vol_descs.insert(ORPHAN_FALLBACK_SLOT, fallback_desc);
        vol_states.insert(ORPHAN_FALLBACK_SLOT, VolPlacementState::default());

        Self {
            mounted,
            bitmap,
            owners,
            key_owner,
            candidates,
            unencrypted_live_volumes,
            vol_descs,
            vol_order,
            vol_states,
            pools: HashMap::new(),
            shared_refs: OrphanPool::default(),
            emitted: HashMap::new(),
            readable_uuids,
            opened_sb_uuids: HashSet::new(),
            tried_sb_paddrs: HashSet::new(),
            sb_attempts_by_uuid: HashMap::new(),
            failed_sb_counts: BTreeMap::new(),
            retry_sbs: Vec::new(),
            next_recovered_slot: RECOVERED_SLOT_BASE,
            recovered_count: 0,
            fallback_leaf_count: 0,
            sweep_flushes: 0,
            last_flush: Instant::now(),
        }
    }

    fn has_actionable_superblock(&self, sbs: &[CarvedSuperblock]) -> bool {
        sbs.iter().any(|s| {
            !self.readable_uuids.contains(&s.sb.vol_uuid)
                && !self.opened_sb_uuids.contains(&s.sb.vol_uuid)
                && !self.tried_sb_paddrs.contains(&s.paddr)
        })
    }

    fn should_flush_counts(&self, leaves: usize, refs: usize, sbs: &[CarvedSuperblock]) -> bool {
        if self.has_actionable_superblock(sbs) {
            return true;
        }
        if leaves == 0 && refs == 0 {
            return false;
        }
        let leaf_threshold = if self.sweep_flushes == 0 {
            FIRST_FLUSH_LEAVES
        } else {
            SUBSEQUENT_FLUSH_LEAVES
        };
        let time_threshold = if self.sweep_flushes == 0 {
            FIRST_FLUSH_INTERVAL
        } else {
            SUBSEQUENT_FLUSH_INTERVAL
        };
        leaves >= leaf_threshold
            || refs >= FLUSH_EXTENT_REFS
            || self.last_flush.elapsed() >= time_threshold
    }

    fn should_flush(&self, collector: &BlockSweepCollector) -> bool {
        self.should_flush_counts(
            collector.pending_leaves(),
            collector.pending_extent_refs(),
            &collector.result().superblocks,
        )
    }

    fn should_flush_result(&self, res: &CarveResult) -> bool {
        self.should_flush_counts(res.leaves.len(), res.extent_refs.len(), &res.superblocks)
    }

    fn attribute_leaf(&mut self, leaf: &CarvedLeaf) -> usize {
        if let Some(k) = leaf.key_index {
            if let Some(&idx) = self.key_owner.get(k) {
                return idx;
            }
            self.fallback_leaf_count += 1;
            return ORPHAN_FALLBACK_SLOT;
        }
        match self.owners.get(&leaf.oid) {
            Some(set) if set.len() == 1 => {
                if let Some(&idx) = set.iter().next() {
                    return idx;
                }
            }
            Some(_) => {
                self.fallback_leaf_count += 1;
                return ORPHAN_FALLBACK_SLOT;
            }
            None => {
                if self.candidates.len() == 1 {
                    if let Some(&idx) = self.candidates.first() {
                        return idx;
                    }
                } else if self.unencrypted_live_volumes.len() == 1 && self.recovered_count == 0 {
                    if let Some(&idx) = self.unencrypted_live_volumes.first() {
                        return idx;
                    }
                }
            }
        }
        self.fallback_leaf_count += 1;
        ORPHAN_FALLBACK_SLOT
    }

    /// Attempts to open and immediately emit any unseen lost-volume superblocks.
    fn process_superblocks(
        &mut self,
        superblocks: Vec<CarvedSuperblock>,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
        is_final: bool,
    ) -> Result<bool, BibFsError> {
        let mut by_uuid: BTreeMap<[u8; 16], Vec<(u64, u64, CarvedSuperblock)>> = BTreeMap::new();
        for s in self.retry_sbs.drain(..).chain(superblocks) {
            let uuid = s.sb.vol_uuid;
            if self.readable_uuids.contains(&uuid)
                || self.opened_sb_uuids.contains(&uuid)
                || self.tried_sb_paddrs.contains(&s.paddr)
            {
                continue;
            }
            by_uuid
                .entry(uuid)
                .or_default()
                .push((s.sb.o.xid, s.paddr, s));
        }

        let mut opened_any = false;
        for (uuid, mut sbs) in by_uuid {
            let existing_idx = self
                .mounted
                .volumes
                .iter()
                .find(|d| d.uuid == uuid)
                .map(|d| d.index);
            if existing_idx.is_none() && self.next_recovered_slot >= ORPHAN_FALLBACK_SLOT {
                break;
            }
            sbs.sort_unstable_by_key(|a| std::cmp::Reverse((a.0, a.1)));
            let attempts_so_far = self.sb_attempts_by_uuid.get(&uuid).copied().unwrap_or(0);
            let remaining = MAX_SUPERBLOCK_TRIES.saturating_sub(attempts_so_far);
            if remaining == 0 {
                *self.failed_sb_counts.entry(uuid).or_insert(0) += sbs.len();
                for (_, paddr, _) in sbs {
                    self.tried_sb_paddrs.insert(paddr);
                }
                continue;
            }
            let total_in_batch = sbs.len();
            let mut opened = None;
            let mut tried_here = 0usize;
            for (_, paddr, raw_sb) in sbs.into_iter().take(remaining) {
                if !self.tried_sb_paddrs.insert(paddr) {
                    continue;
                }
                tried_here += 1;
                if let Ok(v) = ApfsVolume::open_at(self.mounted.container.clone(), paddr, None) {
                    if v.fs_tree().is_ok() {
                        opened = Some((paddr, v, raw_sb));
                        break;
                    }
                }
            }
            *self.sb_attempts_by_uuid.entry(uuid).or_insert(0) += tried_here;
            let Some((paddr, v, raw_sb)) = opened else {
                *self.failed_sb_counts.entry(uuid).or_insert(0) += total_in_batch;
                continue;
            };

            let index = match existing_idx {
                Some(i) => i,
                None => {
                    let i = self.next_recovered_slot;
                    self.next_recovered_slot += 1;
                    i
                }
            };
            let mut d = describe_volume(&self.mounted.container, index, &v);
            d.recovered_sb = Some(paddr);
            d.open_error = None;
            let used: HashSet<String> = self
                .vol_descs
                .values()
                .filter(|o| o.index != index)
                .map(|o| o.name.clone())
                .collect();
            let mut one = [d];
            unique_names(&mut one, &used);
            let [d] = one;

            let tree = match self.mounted.collect_tree(&v, opts) {
                Ok(t) => t,
                Err(BibFsError::Cancelled) if !is_final => {
                    // Defer opening this volume to the final non-cancelled flush.
                    self.tried_sb_paddrs.remove(&paddr);
                    self.retry_sbs.push(raw_sb);
                    return Err(BibFsError::Cancelled);
                }
                Err(e) => return Err(e),
            };

            self.opened_sb_uuids.insert(uuid);
            self.failed_sb_counts.remove(&uuid);
            self.recovered_count += 1;
            opened_any = true;

            if !self.candidates.contains(&index) {
                self.candidates.push(index);
            }
            if let Ok(omap) = v.omap() {
                if let Ok((entries, _)) = omap.entries_tolerant() {
                    for m in entries {
                        self.owners.entry(m.oid).or_default().insert(index);
                    }
                }
            }

            let phase = format!("recovered volume: {}", d.name);
            if is_final {
                emitter.phase(&phase);
            }
            emitter.warn(format!(
                "volume {:?} re-opened from an orphaned superblock (block {}); its files are \
                 reported as recovered orphans",
                d.name,
                d.recovered_sb.unwrap_or(0)
            ));

            let origin = Origin {
                source: EntrySource::DeletedOrphan,
                xid: v.superblock().o.xid,
                snapshot: false,
                recovered_sb: d.recovered_sb,
            };
            let mut out = Vec::with_capacity(tree.inodes.len());
            let mut fixed_placed = HashMap::with_capacity(tree.inodes.len());
            let mut paths = HashMap::new();
            for (&id, inode) in &tree.inodes {
                let mut e = self
                    .mounted
                    .make_entry(&d, &tree, id, inode, origin, &mut paths);
                e.health = self
                    .bitmap
                    .as_deref()
                    .map(|b| score_extents(b, &e.extents))
                    .unwrap_or(RecoveryHealth::Unknown);
                fixed_placed.insert(id, (e.path.clone(), e.kind));
                out.push(e);
            }
            emitter.flush_volume(out)?;
            if is_final {
                emitter.progress(&phase, opts)?;
            }

            let mut keep_tree = tree;
            keep_tree.extents.clear();
            keep_tree.extents.shrink_to_fit();

            self.vol_descs.insert(index, d);
            if !self.vol_order.contains(&index) {
                self.vol_order.push(index);
            }
            let st = self.vol_states.entry(index).or_default();
            st.fixed_placed.extend(fixed_placed);
            st.live_tree = Some(keep_tree);
        }
        Ok(opened_any)
    }

    /// Ingests newly discovered leaves, extent references, and superblocks, and flushes
    /// every newly discovered or strictly improved orphan entry.
    #[allow(clippy::too_many_arguments)]
    fn ingest_and_flush(
        &mut self,
        leaves: Vec<CarvedLeaf>,
        extent_refs: Vec<CarvedExtentRef>,
        superblocks: Vec<CarvedSuperblock>,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
        count_as_sweep_flush: bool,
        is_final: bool,
    ) -> Result<(), BibFsError> {
        let had_leaves_or_refs = !leaves.is_empty() || !extent_refs.is_empty();

        // 1. Open any unseen lost-volume superblocks FIRST so their OMAP OIDs can
        // attribute leaves from the same chunk accurately.
        let opened_sb = self.process_superblocks(superblocks, opts, emitter, is_final)?;

        // 2. Stream carved leaves directly into warm per-volume OrphanPools (releasing
        // raw leaf bytes immediately) and track dirty inodes/streams.
        let mut vol_streams: HashMap<usize, Vec<u64>> = HashMap::new();
        for leaf in &leaves {
            let vol_idx = self.attribute_leaf(leaf);
            let hashed = self.vol_descs.get(&vol_idx).and_then(|d| d.hashed);
            let mut delta = PoolDelta::default();
            self.pools
                .entry(vol_idx)
                .or_default()
                .add_leaf_tracked(leaf, hashed, Some(&mut delta));
            if let Some(st) = self.vol_states.get_mut(&vol_idx) {
                st.dirty_inodes.extend(delta.inodes);
                for (stream_id, ino) in delta.stream_links {
                    let list = st.stream_to_inos.entry(stream_id).or_default();
                    if !list.contains(&ino) {
                        list.push(ino);
                    }
                }
            }
            if !delta.streams.is_empty() {
                vol_streams
                    .entry(vol_idx)
                    .or_default()
                    .extend(delta.streams);
            }
        }
        drop(leaves);

        for (vol_idx, streams) in vol_streams {
            if let (Some(pool), Some(st)) =
                (self.pools.get(&vol_idx), self.vol_states.get_mut(&vol_idx))
            {
                for stream_id in streams {
                    if pool.inodes.contains_key(&stream_id) {
                        st.dirty_inodes.insert(stream_id);
                    }
                    if let Some(inos) = st.stream_to_inos.get(&stream_id) {
                        st.dirty_inodes.extend(inos.iter().copied());
                    }
                }
            }
        }

        // 3. Ingest extent-reference records once into the shared index and wake any
        // matching streams across all active pools.
        if !extent_refs.is_empty() {
            let mut touched_streams = HashSet::new();
            self.shared_refs
                .add_extent_refs_tracked(&extent_refs, Some(&mut touched_streams));
            if !touched_streams.is_empty() {
                for (&vol_idx, pool) in &self.pools {
                    if let Some(st) = self.vol_states.get_mut(&vol_idx) {
                        for &stream_id in &touched_streams {
                            if pool.inodes.contains_key(&stream_id) {
                                st.dirty_inodes.insert(stream_id);
                            }
                            if let Some(inos) = st.stream_to_inos.get(&stream_id) {
                                st.dirty_inodes.extend(inos.iter().copied());
                            }
                        }
                    }
                }
            }
        }

        // 4. Emit new or improved orphan entries for every volume with dirty inodes.
        let mut order = self.vol_order.clone();
        if self.pools.contains_key(&ORPHAN_FALLBACK_SLOT) && !order.contains(&ORPHAN_FALLBACK_SLOT)
        {
            order.push(ORPHAN_FALLBACK_SLOT);
        }
        for vol_idx in order {
            self.flush_volume_dirty(vol_idx, opts, emitter, is_final)?;
        }

        if count_as_sweep_flush && (had_leaves_or_refs || opened_sb) {
            self.sweep_flushes += 1;
            self.last_flush = Instant::now();
        } else if had_leaves_or_refs || opened_sb {
            self.last_flush = Instant::now();
        }

        // 5. On the final flush, report consolidated warnings for unreadable lost-volume
        // superblocks and multi-volume fallback leaves.
        if is_final {
            for (&uuid, &count) in &self.failed_sb_counts {
                if !self.opened_sb_uuids.contains(&uuid) {
                    emitter.warn(format!(
                        "found {count} superblock(s) of lost volume {} but none has a readable tree",
                        format_uuid(&uuid)
                    ));
                }
            }
            if self.fallback_leaf_count > 0 {
                let fb_name = self
                    .vol_descs
                    .get(&ORPHAN_FALLBACK_SLOT)
                    .map(|d| d.name.as_str())
                    .unwrap_or("Orphaned");
                emitter.warn(format!(
                    "{} orphaned tree nodes could not be attributed to a single volume and were \
                     placed under {ORPHAN_DIR}/{fb_name}",
                    self.fallback_leaf_count
                ));
            }
        }

        Ok(())
    }

    fn flush_volume_dirty(
        &mut self,
        vol_idx: usize,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
        is_final: bool,
    ) -> Result<(), BibFsError> {
        let Some(pool) = self.pools.get(&vol_idx) else {
            return Ok(());
        };
        let Some(vol) = self.vol_descs.get(&vol_idx) else {
            return Ok(());
        };
        let Some(state) = self.vol_states.get_mut(&vol_idx) else {
            return Ok(());
        };
        if state.dirty_inodes.is_empty() {
            return Ok(());
        }
        let mut initial_dirty: Vec<u64> = state
            .dirty_inodes
            .drain()
            .filter(|id| {
                *id >= ino::MIN_USER_INO_NUM
                    && !state.fixed_placed.contains_key(id)
                    && !state
                        .live_tree
                        .as_ref()
                        .is_some_and(|l| l.inodes.contains_key(id))
                    && pool.inodes.contains_key(id)
            })
            .collect();
        if initial_dirty.is_empty() {
            return Ok(());
        }
        initial_dirty.sort_unstable();
        let dirty_set: HashSet<u64> = initial_dirty.iter().copied().collect();

        let mut placer = Placer {
            m: self.mounted,
            vol,
            pool,
            shared_refs: &self.shared_refs,
            bitmap: self.bitmap.as_deref(),
            state,
            emitted: &mut self.emitted,
            dirty_this_flush: dirty_set,
            in_progress: HashSet::new(),
            resolved_this_flush: HashSet::new(),
            upgraded_dirs: Vec::new(),
            out: Vec::new(),
            live_paths: HashMap::new(),
        };
        for id in initial_dirty {
            placer.place(id, 0);
        }
        // Cascade path updates to children of any directory whose path or synthetic status
        // changed in this flush.
        while let Some(dir) = placer.upgraded_dirs.pop() {
            let mut next_children: Vec<u64> = Vec::new();
            if let Some(ch) = placer.state.children_of.get(&dir) {
                next_children.extend(ch.iter().copied());
            }
            if let Some(waiting) = placer.state.waiting_for_parent.remove(&dir) {
                next_children.extend(waiting);
            }
            next_children.sort_unstable();
            next_children.dedup();
            for child in next_children {
                if !placer.resolved_this_flush.contains(&child)
                    && placer.pool.inodes.contains_key(&child)
                {
                    placer.dirty_this_flush.insert(child);
                    placer.place(child, 0);
                }
            }
        }

        let batch = placer.out;
        if !batch.is_empty() {
            let phase = format!("orphaned metadata: {}", vol.name);
            if is_final {
                emitter.phase(&phase);
            }
            emitter.flush_volume(batch)?;
            if is_final {
                emitter.progress(&phase, opts)?;
            }
        }
        Ok(())
    }
}

/// [`SweepObserver`] adapter used during [`ApfsMounted::fused_sweep`] so orphaned
/// metadata is drained from [`BlockSweepCollector`] and streamed via `emitter` on the
/// driver thread while the carving sweep runs.
struct FusedObserver<'a, 'b, 'c> {
    collector: &'a mut BlockSweepCollector,
    orphans: &'a mut IncrementalOrphans<'b>,
    emitter: &'a mut Emitter<'c>,
    opts: &'a ScanOptions,
}

impl SweepObserver for FusedObserver<'_, '_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.collector.observe(offset, data);
        if self.opts.is_cancelled() {
            return;
        }
        if self.orphans.should_flush(self.collector) {
            let (leaves, refs, sbs) = self.collector.take_pending();
            let _ = self.orphans.ingest_and_flush(
                leaves,
                refs,
                sbs,
                self.opts,
                self.emitter,
                true,
                false,
            );
        } else if self.collector.pending_superblocks() >= 64 {
            self.collector.clear_superblocks();
        }
    }
}

/// Places carved inodes incrementally under their parents, upgrading synthetic folders,
/// stale records, missing extents, and resolved paths as new metadata arrives.
struct Placer<'a> {
    m: &'a ApfsMounted,
    vol: &'a VolumeDesc,
    pool: &'a OrphanPool,
    shared_refs: &'a OrphanPool,
    bitmap: Option<&'a BlockBitmap>,
    state: &'a mut VolPlacementState,
    emitted: &'a mut HashMap<(usize, u64), EmittedOrphan>,
    dirty_this_flush: HashSet<u64>,
    in_progress: HashSet<u64>,
    resolved_this_flush: HashSet<u64>,
    upgraded_dirs: Vec<u64>,
    out: Vec<FsEntry>,
    live_paths: HashMap<u64, Option<String>>,
}

impl Placer<'_> {
    fn orphan_root(&self) -> String {
        format!("{ORPHAN_DIR}/{}", self.vol.name)
    }

    /// Ensures directory `dir` is emitted and returns its path, or `None` if it cannot
    /// be placed (unknown, not a directory, or a cycle).
    fn dir_path(&mut self, dir: u64, depth: usize) -> Option<String> {
        if dir == ino::ROOT_DIR_PARENT {
            return self.dir_path(ino::ROOT_DIR_INO_NUM, depth);
        }
        if let Some((p, k)) = self.state.fixed_placed.get(&dir) {
            return (*k == EntryKind::Directory).then(|| p.clone());
        }
        if depth > MAX_ORPHAN_DEPTH {
            return None;
        }
        if let Some(inode) = self
            .state
            .live_tree
            .as_ref()
            .and_then(|l| l.inodes.get(&dir))
            .cloned()
        {
            if !inode.is_dir() {
                return None;
            }
            // A live directory that was not emitted (deleted-only scan): emit it
            // and its live ancestors.
            if dir != ino::ROOT_DIR_INO_NUM {
                self.dir_path(effective_parent(inode.parent_id), depth + 1)?;
            }
            if let Some(live) = self.state.live_tree.as_ref() {
                let e = self.m.make_entry(
                    self.vol,
                    live,
                    dir,
                    &inode,
                    Origin::live(self.m.container.xid()),
                    &mut self.live_paths,
                );
                let p = e.path.clone();
                self.state.fixed_placed.insert(dir, (p.clone(), e.kind));
                self.out.push(e);
                return Some(p);
            }
        }
        if self.pool.inodes.get(&dir).is_some_and(|p| p.val.is_dir()) {
            let needs_place = !self.resolved_this_flush.contains(&dir)
                && (self.dirty_this_flush.contains(&dir)
                    || !self.state.orphan_placed.contains_key(&dir)
                    || self
                        .emitted
                        .get(&(self.vol.index, dir))
                        .is_some_and(|e| !e.real_inode));
            if needs_place {
                self.place(dir, depth + 1);
            }
            return self
                .state
                .orphan_placed
                .get(&dir)
                .filter(|(_, k)| *k == EntryKind::Directory)
                .map(|(p, _)| p.clone());
        }
        if let Some((p, k)) = self.state.orphan_placed.get(&dir) {
            return (*k == EntryKind::Directory).then(|| p.clone());
        }
        None
    }

    /// A stand-in for a lost directory that recovered entries name as their parent.
    fn synthetic_dir(&mut self, dir: u64) -> String {
        let name = format!("#{dir}");
        let path = format!("{}/{name}", self.orphan_root());
        if !self.state.orphan_placed.contains_key(&dir)
            && !self.emitted.contains_key(&(self.vol.index, dir))
        {
            let entry = FsEntry {
                id: entry_id(self.vol.index, dir),
                parent_id: None,
                name,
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
                fs_meta: json!({
                    "volume_index": self.vol.index,
                    "inode": dir,
                    "orphan": true,
                    "synthetic": true,
                    "encrypted": self.vol.encrypted,
                }),
            };
            self.state
                .orphan_placed
                .insert(dir, (path.clone(), EntryKind::Directory));
            self.emitted
                .insert((self.vol.index, dir), EmittedOrphan::synthetic(&entry));
            self.out.push(entry);
        }
        path
    }

    fn place(&mut self, id: u64, depth: usize) {
        if self.state.fixed_placed.contains_key(&id)
            || self.resolved_this_flush.contains(&id)
            || !self.in_progress.insert(id)
        {
            return;
        }
        let Some(p) = self.pool.inodes.get(&id) else {
            self.in_progress.remove(&id);
            return;
        };
        // Parent: the inode's own field when trustworthy, else a directory record.
        let parent = if p.parent_reliable {
            Some(p.val.parent_id)
        } else {
            self.pool.drecs.get(&id).map(|d| d.parent)
        };
        let mut parent_path = None;
        let mut parent_id = None;
        let mut parent_ino_placed = None;
        if let Some(par) = parent {
            if let Some(path) = self.dir_path(par, depth + 1) {
                let eff = effective_parent(par);
                parent_path = Some(path);
                parent_id = Some(entry_id(self.vol.index, eff));
                parent_ino_placed = Some(eff);
            } else if !p.stale
                && par >= ino::MIN_USER_INO_NUM
                && !self.state.fixed_placed.contains_key(&par)
                && !self.pool.inodes.contains_key(&par)
                && !self
                    .state
                    .live_tree
                    .as_ref()
                    .is_some_and(|l| l.inodes.contains_key(&par))
            {
                // A valid record naming a parent that is gone: group its children.
                parent_path = Some(self.synthetic_dir(par));
                parent_id = Some(entry_id(self.vol.index, par));
                parent_ino_placed = Some(par);
            }
        }
        self.in_progress.remove(&id);
        if self.state.fixed_placed.contains_key(&id) || self.resolved_this_flush.contains(&id) {
            return; // placed while resolving a cycle through its own subtree
        }
        let name = p
            .val
            .name()
            .or_else(|| self.pool.drecs.get(&id).map(|d| d.name.clone()))
            .unwrap_or_default();
        let name = sanitize_name(&name, &format!("#{id}"));
        let path = format!(
            "{}/{name}",
            parent_path.clone().unwrap_or_else(|| self.orphan_root())
        );
        let e = self.orphan_entry(id, p, name, path, parent_id);
        let new_sig = EmittedOrphan::from_entry(&e, p);

        if let Some(par_ino) = parent_ino_placed {
            self.state
                .children_of
                .entry(par_ino)
                .or_default()
                .insert(id);
        } else if let Some(par) = parent {
            if par >= ino::MIN_USER_INO_NUM {
                self.state
                    .waiting_for_parent
                    .entry(par)
                    .or_default()
                    .insert(id);
            }
        }

        let key = (self.vol.index, id);
        let should_emit = match self.emitted.get(&key) {
            None => true,
            Some(old) => new_sig.improves_over(old),
        };
        self.resolved_this_flush.insert(id);
        if should_emit {
            let old_path = self.state.orphan_placed.get(&id).map(|(p, _)| p.clone());
            self.state
                .orphan_placed
                .insert(id, (e.path.clone(), e.kind));
            if e.kind == EntryKind::Directory && old_path.as_deref() != Some(e.path.as_str()) {
                self.upgraded_dirs.push(id);
            }
            self.emitted.insert(key, new_sig);
            self.out.push(e);
        }
    }

    fn orphan_entry(
        &self,
        id: u64,
        p: &PoolInode,
        name: String,
        path: String,
        parent_id: Option<u64>,
    ) -> FsEntry {
        let m = self.m;
        let bs = m.container.block_size();
        let origin = Origin {
            source: EntrySource::DeletedOrphan,
            xid: p.xid,
            snapshot: false,
            recovered_sb: self.vol.recovered_sb,
        };
        let inode = &p.val;
        let kind = entry_kind(inode);
        let mut extra = serde_json::Map::new();
        extra.insert("orphan".into(), json!(true));
        extra.insert("carved_from_block".into(), json!(p.paddr));
        extra.insert("stale_record".into(), json!(p.stale));
        extra.insert("parent_recovered".into(), json!(parent_id.is_some()));
        // Data stream.
        let mut extents = self.pool.stream_extents(inode.private_id);
        let mut from_refs = false;
        if extents.is_empty() && kind == EntryKind::File && !inode.is_compressed() {
            extents = self.pool.extents_from_refs(inode.private_id, bs);
            if extents.is_empty() {
                extents = self.shared_refs.extents_from_refs(inode.private_id, bs);
            }
            from_refs = !extents.is_empty();
        }
        let mut entry = m.build_entry(
            self.vol,
            id,
            inode,
            name,
            path,
            parent_id,
            origin,
            Some(&extents),
        );
        if kind == EntryKind::File && !inode.is_compressed() && entry.extents.is_empty() {
            entry.extents = m.extent_runs(&extents);
        }
        let mut content_known = kind != EntryKind::File;
        let mut health_extents = Vec::new();
        if kind == EntryKind::File {
            if inode.is_compressed() {
                if let Some((XattrData::Embedded(hdr), _)) =
                    self.pool.xattrs.get(&(id, DECMPFS_EA_NAME.to_string()))
                {
                    {
                        extra.insert("decmpfs".into(), json!(hex(hdr)));
                        if let Ok(h) = DecmpfsHeader::parse(hdr) {
                            entry.size = h.uncompressed_size;
                            if h.compression().uses_resource_fork() {
                                match self
                                    .pool
                                    .xattrs
                                    .get(&(id, RESOURCE_FORK_EA_NAME.to_string()))
                                {
                                    Some((XattrData::Embedded(b), _)) => {
                                        extra.insert("rsrc_embedded".into(), json!(hex(b)));
                                        content_known = true;
                                    }
                                    Some((XattrData::Stream(s), _)) => {
                                        let mut ext = self.pool.stream_extents(s.xattr_obj_id);
                                        if ext.is_empty() {
                                            ext = self.pool.extents_from_refs(s.xattr_obj_id, bs);
                                        }
                                        if ext.is_empty() {
                                            ext = self
                                                .shared_refs
                                                .extents_from_refs(s.xattr_obj_id, bs);
                                        }
                                        if !ext.is_empty() {
                                            health_extents = m.extent_runs(&ext);
                                            extra.insert(
                                                "rsrc".into(),
                                                json!({"size": s.dstream.size, "extents": extents_json(&ext)}),
                                            );
                                            content_known = true;
                                        }
                                    }
                                    None => {}
                                }
                            } else {
                                content_known = true;
                            }
                        }
                    }
                }
            } else {
                if inode.dstream().is_none() {
                    // An older inode version without its data-stream field: size it
                    // from the extents found for its stream.
                    let total: u64 = extents.iter().map(|e| e.len).sum();
                    entry.size = total;
                    extra.insert("size_estimated".into(), json!(true));
                }
                let size = entry.size;
                entry.extents.retain(|x| x.logical_offset < size.max(1));
                content_known = size == 0 || !entry.extents.is_empty();
                health_extents = entry.extents.clone();
                if !entry.extents.is_empty() {
                    extra.insert(
                        "extents_from".into(),
                        json!(if from_refs {
                            "extentref"
                        } else {
                            "file_extent"
                        }),
                    );
                }
            }
        } else if kind == EntryKind::Symlink {
            if let Some((XattrData::Embedded(t), _)) =
                self.pool.xattrs.get(&(id, SYMLINK_EA_NAME.to_string()))
            {
                extra.insert("symlink_target".into(), json!(crate::util::c_string(t)));
            } else {
                content_known = false;
            }
        }
        if !content_known {
            extra.insert("content_lost".into(), json!(true));
        }
        entry.health = if kind != EntryKind::File || !content_known {
            RecoveryHealth::Unknown
        } else if entry.size == 0 || (inode.is_compressed() && !extra.contains_key("rsrc")) {
            RecoveryHealth::Intact
        } else {
            self.bitmap
                .map(|b| score_extents(b, &health_extents))
                .unwrap_or(RecoveryHealth::Unknown)
        };
        if self.vol.encrypted && !extents.is_empty() {
            extra.insert(
                "crypto".into(),
                json!(extents
                    .iter()
                    .map(|e| [e.crypto_id, u64::from(e.flags)])
                    .collect::<Vec<_>>()),
            );
        }
        if let Some(obj) = entry.fs_meta.as_object_mut() {
            obj.extend(extra);
        }
        entry
    }
}

impl SweepObserver for BlockSweepCollector {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.observe(offset, data);
    }
}

/// Batches entries and tracks counts for [`ScanEvent`]s.
struct Emitter<'a> {
    emit: &'a mut dyn FnMut(ScanEvent),
    found: u64,
}

impl Emitter<'_> {
    fn phase(&mut self, phase: &str) {
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    fn warn(&mut self, msg: String) {
        (self.emit)(ScanEvent::Warning(msg));
    }

    /// Emits one volume's entries, parents before children.
    fn flush_volume(&mut self, mut list: Vec<FsEntry>) -> Result<(), BibFsError> {
        list.sort_by_cached_key(|e| (e.path.bytes().filter(|&b| b == b'/').count(), e.id));
        self.entries(list)
    }

    fn entries(&mut self, list: Vec<FsEntry>) -> Result<(), BibFsError> {
        let mut it = list.into_iter();
        loop {
            let batch: Vec<FsEntry> = it.by_ref().take(DEFAULT_BATCH_SIZE).collect();
            if batch.is_empty() {
                break;
            }
            self.found += batch.len() as u64;
            (self.emit)(ScanEvent::EntriesBatch(batch));
        }
        Ok(())
    }

    fn progress(&mut self, phase: &str, opts: &ScanOptions) -> Result<(), BibFsError> {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: self.found,
            bytes_total: 0,
            entries_found: self.found,
        });
        opts.check_cancelled()
    }
}

/// Parses only `INODE` and `FILE_EXTENT` records from a catalog B-tree leaf node,
/// avoiding wasted allocations for `DirRec` / `Xattr` / sibling records that `TreeData`
/// discards. Returns `true` when every entry in the leaf parsed without error.
fn ingest_catalog_leaf(node: &BTreeNode, data: &mut TreeData) -> bool {
    let mut clean = true;
    for i in 0..node.len() {
        let (k, v) = match node.entry(i) {
            Ok((k, Some(v))) => (k, v),
            Ok((_, None)) => continue,
            Err(_) => {
                data.damaged += 1;
                clean = false;
                continue;
            }
        };
        let hdr = match JKey::parse(k) {
            Ok(h) => h,
            Err(_) => {
                data.damaged += 1;
                clean = false;
                continue;
            }
        };
        match hdr.kind {
            j_type::INODE => match InodeVal::parse(v) {
                Ok(val) => {
                    data.inodes.insert(hdr.obj_id, val);
                }
                Err(_) => {
                    data.damaged += 1;
                    clean = false;
                }
            },
            j_type::FILE_EXTENT => match (FileExtentKey::parse(k), FileExtentVal::parse(v)) {
                (Ok(ek), Ok(ev)) => {
                    data.extents
                        .entry(ek.hdr.obj_id)
                        .or_default()
                        .push(FileExtent {
                            logical_addr: ek.logical_addr,
                            len: ev.len,
                            phys_block_num: ev.phys_block_num,
                            crypto_id: ev.crypto_id,
                            flags: ev.flags,
                        });
                }
                _ => {
                    data.damaged += 1;
                    clean = false;
                }
            },
            _ => {}
        }
    }
    clean
}

/// Path of directory `dir` (without trailing slash) in `tree`, falling back to
/// `hist_fallback` and `live_fallback` for unchanged parent directories skipped by CoW
/// pruning. Memoized in `memo`.
fn path_of_chain(
    tree: &TreeData,
    hist_fallback: Option<&TreeData>,
    live_fallback: Option<&TreeData>,
    dir: u64,
    vol_name: &str,
    memo: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
    let lookup = |id: u64| -> Option<&InodeVal> {
        tree.inodes
            .get(&id)
            .or_else(|| hist_fallback.and_then(|h| h.inodes.get(&id)))
            .or_else(|| live_fallback.and_then(|l| l.inodes.get(&id)))
    };
    let mut chain = Vec::new();
    let mut cur = dir;
    let base = loop {
        if let Some(known) = memo.get(&cur) {
            break known.clone();
        }
        if cur == ino::ROOT_DIR_INO_NUM || cur == ino::ROOT_DIR_PARENT {
            break Some(format!("/{vol_name}"));
        }
        if chain.len() >= MAX_PATH_DEPTH || chain.contains(&cur) {
            break None;
        }
        let Some(inode) = lookup(cur) else {
            break None;
        };
        chain.push(cur);
        cur = inode.parent_id;
    };
    // Resolve the chain from the top down.
    let mut path = base;
    for &id in chain.iter().rev() {
        path = path.and_then(|p| {
            let name = lookup(id)?.name().unwrap_or_default();
            Some(format!("{p}/{}", sanitize_name(&name, &format!("#{id}"))))
        });
        memo.insert(id, path.clone());
    }
    if chain.is_empty() {
        memo.insert(dir, path.clone());
    }
    path
}

impl MountedFs for ApfsMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError> {
        let locked: Vec<VolumeDesc> = self
            .volumes
            .iter()
            .filter(|v| v.encrypted && !v.unlocked)
            .cloned()
            .collect();
        if locked.is_empty() {
            return Ok(());
        }
        if creds.password.is_none() && creds.recovery_key.is_none() {
            return Err(BibFsError::InvalidArgument(
                "a password or recovery key is required".into(),
            ));
        }
        let mut unlocked = 0usize;
        let mut last_err: Option<Error> = None;
        for v in &locked {
            let attempts = [
                (creds.password.as_deref(), false),
                (creds.recovery_key.as_deref(), true),
            ];
            for (secret, is_prk) in attempts {
                let Some(secret) = secret else { continue };
                match self.container.unlock_volume(&v.uuid, secret, is_prk) {
                    Ok(()) => {
                        unlocked += 1;
                        break;
                    }
                    Err(e) => {
                        // Bad credentials are more informative than "hardware locked"
                        // for another volume.
                        if !matches!(last_err, Some(Error::BadCredentials)) {
                            last_err = Some(e);
                        }
                    }
                }
            }
        }
        if unlocked > 0 {
            self.volumes = describe_volumes(&self.container);
            self.info = build_info(&self.container, &self.volumes);
            if let Ok(mut guard) = self.cached_history.lock() {
                *guard = None;
            }
            return Ok(());
        }
        Err(last_err
            .map(BibFsError::from)
            .unwrap_or(BibFsError::BadCredentials))
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        if let Ok(guard) = self.cached_history.lock() {
            if let Some(points) = guard.as_ref() {
                return Ok(points.clone());
            }
        }
        let mut points: Vec<HistoryPoint> = self
            .container
            .checkpoints()
            .iter()
            .map(|c| self.checkpoint_point(c.xid))
            .collect();
        points.extend(self.snapshot_points());
        points.sort_by_key(|p| (p.sequence, p.kind == HistoryKind::Snapshot));
        if let Ok(mut guard) = self.cached_history.lock() {
            *guard = Some(points.clone());
        }
        Ok(points)
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.scan_target(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        self.scan_target(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(Some(Box::new(self.bitmap()?)))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        let meta_bool = |k: &str| entry.fs_meta.get(k).and_then(Value::as_bool) == Some(true);
        let meta_str = |k: &str| entry.fs_meta.get(k).and_then(Value::as_str);
        match entry.kind {
            EntryKind::Directory => {
                return Err(BibFsError::InvalidArgument(
                    "directories have no content".into(),
                ))
            }
            EntryKind::Symlink => {
                let target = match meta_str("symlink_target") {
                    Some(t) => t.as_bytes().to_vec(),
                    None => {
                        if meta_bool("orphan") {
                            return Err(BibFsError::NotFound(format!(
                                "the target of recovered link {} is lost",
                                entry.path
                            )));
                        }
                        let (vol, inode) = self.locate_volume(entry)?;
                        vol.read_link(inode)?.unwrap_or_default().into_bytes()
                    }
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let src = target.get(start..).unwrap_or_default();
                let n = src.len().min(buf.len());
                if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                    d.copy_from_slice(s);
                }
                return Ok(n);
            }
            EntryKind::File | EntryKind::Other => {}
        }
        if meta_bool("content_lost") {
            return Err(BibFsError::NotFound(format!(
                "the content of recovered file {} could not be located",
                entry.path
            )));
        }
        let key = self.entry_key(entry)?;
        let dev = Arc::clone(self.container.device());
        let bs = self.container.block_size();
        if meta_bool("compressed") {
            if let Some(hdr) = meta_str("decmpfs").and_then(unhex) {
                let rsrc = if let Some(b) = meta_str("rsrc_embedded").and_then(unhex) {
                    Some(ResourceFork::Embedded(b))
                } else {
                    entry.fs_meta.get("rsrc").map(|r| {
                        ResourceFork::Extents(
                            extents_from_json(r.get("extents").unwrap_or(&Value::Null)),
                            r.get("size").and_then(Value::as_u64).unwrap_or(0),
                        )
                    })
                };
                let reader = reader_from_decmpfs(dev, bs, key, &hdr, rsrc)?;
                return Ok(reader.read_at(offset, buf)?);
            }
            let (vol, inode) = self.locate_volume(entry)?;
            return Ok(vol.open_file(inode)?.read_at(offset, buf)?);
        }
        if key.is_some() {
            let reader =
                reader_from_extents(dev, bs, self.entry_file_extents(entry), entry.size, key);
            return Ok(reader.read_at(offset, buf)?);
        }
        Ok(read_from_extents(
            self.dev.as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.dev.read_at(phys_offset, buf)?)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;
    use crate::checksum::set_block_checksum;
    use crate::io::MemoryBlockDevice;
    use crate::types::{
        ino_ext, APFS_FS_UNENCRYPTED, APFS_MAGIC, BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT,
        BTOFF_INVALID, BTREE_INFO_SIZE, BTREE_NODE_HEADER_SIZE, CHECKPOINT_MAP_LAST, S_IFDIR,
        S_IFREG,
    };

    const BS: usize = 4096;

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn align8(n: usize) -> usize {
        (n + 7) & !7
    }
    fn put_obj(b: &mut [u8], oid: u64, xid: u64, otype: u32, subtype: u32) {
        put_u64(b, 8, oid);
        put_u64(b, 16, xid);
        put_u32(b, 24, otype);
        put_u32(b, 28, subtype);
    }

    fn encode_omap_leaf(paddr: u64, xid: u64, entries: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        put_obj(
            &mut b,
            paddr,
            xid,
            obj_type::BTREE | obj_type::OBJ_PHYSICAL,
            obj_type::OMAP,
        );
        let flags = BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE;
        let toc_len = entries.len().max(1) * 4;
        let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
        let val_end = BS - BTREE_INFO_SIZE;
        let mut koff = 0usize;
        let mut voff = 0usize;
        for (i, &(oid, mxid, target_paddr)) in entries.iter().enumerate() {
            let mut k = [0u8; 16];
            put_u64(&mut k, 0, oid);
            put_u64(&mut k, 8, mxid);
            let mut v = [0u8; 16];
            put_u32(&mut v, 0, 0);
            put_u32(&mut v, 4, BS as u32);
            put_u64(&mut v, 8, target_paddr);
            b[key_area + koff..key_area + koff + 16].copy_from_slice(&k);
            voff += 16;
            b[val_end - voff..val_end - voff + 16].copy_from_slice(&v);
            let t = BTREE_NODE_HEADER_SIZE + i * 4;
            put_u16(&mut b, t, koff as u16);
            put_u16(&mut b, t + 2, voff as u16);
            koff += 16;
        }
        put_u16(&mut b, 32, flags);
        put_u16(&mut b, 34, 0);
        put_u32(&mut b, 36, entries.len() as u32);
        put_u16(&mut b, 40, 0);
        put_u16(&mut b, 42, toc_len as u16);
        put_u16(&mut b, 44, koff as u16);
        put_u16(&mut b, 46, (val_end - voff - (key_area + koff)) as u16);
        put_u16(&mut b, 48, BTOFF_INVALID);
        put_u16(&mut b, 52, BTOFF_INVALID);
        put_u32(&mut b, val_end, 1); // physical tree flags
        put_u32(&mut b, val_end + 4, BS as u32);
        put_u32(&mut b, val_end + 8, 16);
        put_u32(&mut b, val_end + 12, 16);
        put_u64(&mut b, val_end + 24, entries.len() as u64);
        put_u64(&mut b, val_end + 32, 1);
        set_block_checksum(&mut b);
        b
    }

    fn encode_omap_phys(paddr: u64, xid: u64, tree_paddr: u64) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        put_obj(
            &mut b,
            paddr,
            xid,
            obj_type::OMAP | obj_type::OBJ_PHYSICAL,
            0,
        );
        put_u32(&mut b, 40, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u64(&mut b, 48, tree_paddr);
        set_block_checksum(&mut b);
        b
    }

    fn encode_var_leaf(
        oid: u64,
        xid: u64,
        subtype: u32,
        is_root: bool,
        storage: u32,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        let otype = if is_root {
            obj_type::BTREE
        } else {
            obj_type::BTREE_NODE
        } | storage;
        put_obj(&mut b, oid, xid, otype, subtype);
        let flags = BTNODE_LEAF | if is_root { BTNODE_ROOT } else { 0 };
        let toc_len = entries.len().div_ceil(8).max(1) * 64;
        let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
        let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
        let mut koff = 0usize;
        let mut voff = 0usize;
        for (i, (k, v)) in entries.iter().enumerate() {
            b[key_area + koff..key_area + koff + k.len()].copy_from_slice(k);
            let new_voff = voff + align8(v.len());
            b[val_end - new_voff..val_end - new_voff + v.len()].copy_from_slice(v);
            let t = BTREE_NODE_HEADER_SIZE + i * 8;
            put_u16(&mut b, t, koff as u16);
            put_u16(&mut b, t + 2, k.len() as u16);
            put_u16(&mut b, t + 4, new_voff as u16);
            put_u16(&mut b, t + 6, v.len() as u16);
            koff += align8(k.len());
            voff = new_voff;
        }
        put_u16(&mut b, 32, flags);
        put_u16(&mut b, 34, 0);
        put_u32(&mut b, 36, entries.len() as u32);
        put_u16(&mut b, 40, 0);
        put_u16(&mut b, 42, toc_len as u16);
        put_u16(&mut b, 44, koff as u16);
        put_u16(&mut b, 46, (val_end - voff - (key_area + koff)) as u16);
        put_u16(&mut b, 48, BTOFF_INVALID);
        put_u16(&mut b, 52, BTOFF_INVALID);
        if is_root {
            put_u32(&mut b, val_end + 4, BS as u32);
            put_u64(&mut b, val_end + 24, entries.len() as u64);
            put_u64(&mut b, val_end + 32, 1);
        }
        set_block_checksum(&mut b);
        b
    }

    fn inode_rec(
        ino_num: u64,
        parent_id: u64,
        name: &str,
        is_dir: bool,
        file_size: Option<u64>,
    ) -> (Vec<u8>, Vec<u8>) {
        let key = JKey {
            obj_id: ino_num,
            kind: j_type::INODE,
        }
        .to_raw()
        .to_le_bytes()
        .to_vec();

        let mut xfields: Vec<(u8, Vec<u8>)> = Vec::new();
        if !name.is_empty() {
            let mut nb = name.as_bytes().to_vec();
            nb.push(0);
            xfields.push((ino_ext::NAME, nb));
        }
        if let Some(sz) = file_size {
            let mut ds = vec![0u8; 40];
            put_u64(&mut ds, 0, sz);
            put_u64(&mut ds, 8, sz.div_ceil(BS as u64) * BS as u64);
            xfields.push((ino_ext::DSTREAM, ds));
        }
        let mut xf_data = Vec::new();
        for (_, d) in &xfields {
            xf_data.extend_from_slice(d);
            while !xf_data.len().is_multiple_of(8) {
                xf_data.push(0);
            }
        }
        let mut val = vec![0u8; InodeVal::XFIELDS_OFFSET + 4 + xfields.len() * 4 + xf_data.len()];
        put_u64(&mut val, 0, parent_id);
        put_u64(&mut val, 8, ino_num); // private_id
        let ts: u64 = 1_700_000_000_000_000_000;
        put_u64(&mut val, 16, ts);
        put_u64(&mut val, 24, ts);
        put_u64(&mut val, 32, ts);
        put_u64(&mut val, 40, ts);
        put_u16(
            &mut val,
            80,
            if is_dir {
                S_IFDIR | 0o755
            } else {
                S_IFREG | 0o644
            },
        );
        let xf_off = InodeVal::XFIELDS_OFFSET;
        put_u16(&mut val, xf_off, xfields.len() as u16);
        put_u16(&mut val, xf_off + 2, xf_data.len() as u16);
        for (i, (t, d)) in xfields.iter().enumerate() {
            let h = xf_off + 4 + i * 4;
            val[h] = *t;
            val[h + 1] = 0;
            put_u16(&mut val, h + 2, d.len() as u16);
        }
        let data_start = xf_off + 4 + xfields.len() * 4;
        val[data_start..data_start + xf_data.len()].copy_from_slice(&xf_data);
        (key, val)
    }

    fn file_extent_rec(
        stream_id: u64,
        logical: u64,
        phys_block: u64,
        len: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut key = vec![0u8; 16];
        put_u64(
            &mut key,
            0,
            JKey {
                obj_id: stream_id,
                kind: j_type::FILE_EXTENT,
            }
            .to_raw(),
        );
        put_u64(&mut key, 8, logical);
        let mut val = vec![0u8; 24];
        put_u64(&mut val, 0, len);
        put_u64(&mut val, 8, phys_block);
        put_u64(&mut val, 16, 0);
        (key, val)
    }

    fn phys_ext_rec(start_block: u64, block_count: u64, owner: u64) -> (Vec<u8>, Vec<u8>) {
        let key = JKey {
            obj_id: start_block,
            kind: j_type::EXTENT,
        }
        .to_raw()
        .to_le_bytes()
        .to_vec();
        let mut val = vec![0u8; 20];
        put_u64(&mut val, 0, block_count);
        put_u64(&mut val, 8, owner);
        put_u32(&mut val, 16, 1);
        (key, val)
    }

    fn encode_vol_sb(
        vol_oid: u64,
        xid: u64,
        fs_index: u32,
        omap_paddr: u64,
        root_tree_oid: u64,
        uuid: [u8; 16],
        name: &str,
    ) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        put_obj(
            &mut b,
            vol_oid,
            xid,
            obj_type::FS | obj_type::OBJ_VIRTUAL,
            0,
        );
        put_u32(&mut b, 32, APFS_MAGIC);
        put_u32(&mut b, 36, fs_index);
        put_u32(&mut b, 116, obj_type::BTREE | obj_type::OBJ_VIRTUAL);
        put_u32(&mut b, 120, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u32(&mut b, 124, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u64(&mut b, 128, omap_paddr);
        put_u64(&mut b, 136, root_tree_oid);
        put_u64(&mut b, 176, 1000);
        b[240..256].copy_from_slice(&uuid);
        put_u64(&mut b, 264, APFS_FS_UNENCRYPTED);
        let nb = name.as_bytes();
        b[704..704 + nb.len()].copy_from_slice(nb);
        set_block_checksum(&mut b);
        b
    }

    /// Minimal valid APFS container image with `vol_names.len()` live volumes.
    struct MiniContainer {
        buf: Vec<u8>,
        next_block: u64,
    }

    impl MiniContainer {
        fn new(total_blocks: usize, vol_names: &[&str]) -> Self {
            let mut buf = vec![0u8; total_blocks * BS];
            let xid = 10u64;
            let mut next_block = 10u64;

            // Checkpoint descriptor area: block 1 = checkpoint map, block 2 = NXSB copy.
            let mut cpm = vec![0u8; BS];
            put_obj(
                &mut cpm,
                1,
                xid,
                obj_type::CHECKPOINT_MAP | obj_type::OBJ_PHYSICAL,
                0,
            );
            put_u32(&mut cpm, 32, CHECKPOINT_MAP_LAST);
            put_u32(&mut cpm, 36, 0);
            set_block_checksum(&mut cpm);
            buf[BS..2 * BS].copy_from_slice(&cpm);

            let mut nx_omap_entries = Vec::new();
            let mut fs_oids = Vec::new();
            for (i, &name) in vol_names.iter().enumerate() {
                let vol_oid = 100 + i as u64;
                let root_oid = 200 + i as u64;
                let root_paddr = next_block;
                next_block += 1;
                let root_leaf = encode_var_leaf(
                    root_oid,
                    xid,
                    obj_type::FSTREE,
                    true,
                    obj_type::OBJ_VIRTUAL,
                    &[inode_rec(
                        ino::ROOT_DIR_INO_NUM,
                        ino::ROOT_DIR_PARENT,
                        "root",
                        true,
                        None,
                    )],
                );
                buf[root_paddr as usize * BS..(root_paddr as usize + 1) * BS]
                    .copy_from_slice(&root_leaf);

                let vol_omap_leaf_paddr = next_block;
                next_block += 1;
                let vol_omap_leaf =
                    encode_omap_leaf(vol_omap_leaf_paddr, xid, &[(root_oid, xid, root_paddr)]);
                buf[vol_omap_leaf_paddr as usize * BS..(vol_omap_leaf_paddr as usize + 1) * BS]
                    .copy_from_slice(&vol_omap_leaf);

                let vol_omap_paddr = next_block;
                next_block += 1;
                let vol_omap = encode_omap_phys(vol_omap_paddr, xid, vol_omap_leaf_paddr);
                buf[vol_omap_paddr as usize * BS..(vol_omap_paddr as usize + 1) * BS]
                    .copy_from_slice(&vol_omap);

                let vol_sb_paddr = next_block;
                next_block += 1;
                let mut uuid = [0x10u8; 16];
                uuid[0] = (i + 1) as u8;
                let vsb =
                    encode_vol_sb(vol_oid, xid, i as u32, vol_omap_paddr, root_oid, uuid, name);
                buf[vol_sb_paddr as usize * BS..(vol_sb_paddr as usize + 1) * BS]
                    .copy_from_slice(&vsb);

                nx_omap_entries.push((vol_oid, xid, vol_sb_paddr));
                fs_oids.push(vol_oid);
            }

            let nx_omap_leaf_paddr = next_block;
            next_block += 1;
            let nx_omap_leaf = encode_omap_leaf(nx_omap_leaf_paddr, xid, &nx_omap_entries);
            buf[nx_omap_leaf_paddr as usize * BS..(nx_omap_leaf_paddr as usize + 1) * BS]
                .copy_from_slice(&nx_omap_leaf);

            let nx_omap_paddr = next_block;
            next_block += 1;
            let nx_omap = encode_omap_phys(nx_omap_paddr, xid, nx_omap_leaf_paddr);
            buf[nx_omap_paddr as usize * BS..(nx_omap_paddr as usize + 1) * BS]
                .copy_from_slice(&nx_omap);

            let mut nx = vec![0u8; BS];
            put_obj(
                &mut nx,
                1,
                xid,
                obj_type::NX_SUPERBLOCK | obj_type::OBJ_EPHEMERAL,
                0,
            );
            put_u32(&mut nx, 32, NX_MAGIC);
            put_u32(&mut nx, 36, BS as u32);
            put_u64(&mut nx, 40, total_blocks as u64);
            nx[72..88].copy_from_slice(b"MiniAPFSCont0001");
            put_u64(&mut nx, 88, 1000);
            put_u64(&mut nx, 96, xid + 1);
            put_u32(&mut nx, 104, 4); // xp_desc_blocks
            put_u32(&mut nx, 108, 4); // xp_data_blocks
            put_u64(&mut nx, 112, 1); // xp_desc_base
            put_u64(&mut nx, 120, 5); // xp_data_base
            put_u32(&mut nx, 128, 2); // xp_desc_next
            put_u32(&mut nx, 136, 0); // xp_desc_index
            put_u32(&mut nx, 140, 2); // xp_desc_len
            put_u64(&mut nx, 160, nx_omap_paddr);
            for (i, oid) in fs_oids.iter().enumerate() {
                put_u64(&mut nx, 184 + i * 8, *oid);
            }
            set_block_checksum(&mut nx);
            buf[0..BS].copy_from_slice(&nx);
            buf[2 * BS..3 * BS].copy_from_slice(&nx);

            Self { buf, next_block }
        }

        fn write_block(&mut self, paddr: u64, data: &[u8]) {
            let off = paddr as usize * BS;
            self.buf[off..off + data.len()].copy_from_slice(data);
            if paddr >= self.next_block {
                self.next_block = paddr + 1;
            }
        }
    }

    /// Feeds chunks `(offset, len)` one by one and notifies a callback after each chunk so
    /// tests can observe mid-sweep emissions before later chunks are read.
    struct StepSweep {
        dev: Arc<dyn BlockDevice>,
        chunks: Vec<(u64, usize)>,
        after_chunk: Box<dyn FnMut(usize)>,
    }

    impl BlockSweep for StepSweep {
        fn run(
            &mut self,
            observer: &mut dyn SweepObserver,
        ) -> Result<bib_fs::SweepReport, BibFsError> {
            let mut total = 0u64;
            for (idx, &(off, len)) in self.chunks.iter().enumerate() {
                let mut buf = vec![0u8; len];
                self.dev.read_exact_at(off, &mut buf)?;
                observer.on_chunk(off, &buf);
                total += len as u64;
                (self.after_chunk)(idx);
            }
            Ok(bib_fs::SweepReport {
                start_offset: 0,
                bytes_scanned: total,
                complete: true,
            })
        }
    }

    #[test]
    fn fused_sweep_emits_orphans_and_recovered_superblock_mid_sweep() {
        let mut mc = MiniContainer::new(256, &["LiveVol"]);

        // Place 8 orphaned FSTREE leaves in blocks 40..48 (chunk 0) so the early flush
        // threshold (>= 8 leaves) triggers immediately after chunk 0.
        let dir_ino = 50u64;
        let file_ino = 51u64;
        let data_block = 48u64;
        let payload = b"recovered mid-sweep payload!";
        mc.write_block(data_block, payload);
        let leaf0 = encode_var_leaf(
            9000,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[
                inode_rec(dir_ino, ino::ROOT_DIR_INO_NUM, "Docs", true, None),
                inode_rec(
                    file_ino,
                    dir_ino,
                    "report.txt",
                    false,
                    Some(payload.len() as u64),
                ),
                file_extent_rec(file_ino, 0, data_block, BS as u64),
            ],
        );
        mc.write_block(40, &leaf0);
        for i in 1..8u64 {
            let filler_ino = 60 + i;
            let leaf = encode_var_leaf(
                9000 + i,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[inode_rec(
                    filler_ino,
                    dir_ino,
                    &format!("extra_{i}.txt"),
                    false,
                    Some(0),
                )],
            );
            mc.write_block(40 + i, &leaf);
        }

        // Place a lost volume's superblock + OMAP + FSTREE in blocks 100..104 (chunk 1).
        let lost_data_block = 105u64;
        let lost_payload = b"lost volume secret";
        mc.write_block(lost_data_block, lost_payload);
        let lost_root_oid = 777u64;
        let lost_root_paddr = 100u64;
        let lost_root = encode_var_leaf(
            lost_root_oid,
            4,
            obj_type::FSTREE,
            true,
            obj_type::OBJ_VIRTUAL,
            &[
                inode_rec(
                    ino::ROOT_DIR_INO_NUM,
                    ino::ROOT_DIR_PARENT,
                    "root",
                    true,
                    None,
                ),
                inode_rec(
                    80,
                    ino::ROOT_DIR_INO_NUM,
                    "secret.txt",
                    false,
                    Some(lost_payload.len() as u64),
                ),
                file_extent_rec(80, 0, lost_data_block, BS as u64),
            ],
        );
        mc.write_block(lost_root_paddr, &lost_root);
        let lost_omap_leaf_paddr = 101u64;
        mc.write_block(
            lost_omap_leaf_paddr,
            &encode_omap_leaf(
                lost_omap_leaf_paddr,
                4,
                &[(lost_root_oid, 4, lost_root_paddr)],
            ),
        );
        let lost_omap_paddr = 102u64;
        mc.write_block(
            lost_omap_paddr,
            &encode_omap_phys(lost_omap_paddr, 4, lost_omap_leaf_paddr),
        );
        let lost_sb_paddr = 103u64;
        mc.write_block(
            lost_sb_paddr,
            &encode_vol_sb(
                555,
                4,
                0,
                lost_omap_paddr,
                lost_root_oid,
                [0x99u8; 16],
                "LostVol",
            ),
        );

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
        let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

        let seen = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
        let seen_after = Arc::clone(&seen);
        let snapshots = Arc::new(StdMutex::new(Vec::<(usize, Vec<String>)>::new()));
        let snapshots_after = Arc::clone(&snapshots);

        let mut sweep = StepSweep {
            dev: Arc::clone(&dev),
            chunks: vec![
                (0, 64 * BS),               // chunk 0: live + 8 orphaned leaves
                (64 * BS as u64, 64 * BS),  // chunk 1: lost volume APSB
                (128 * BS as u64, 64 * BS), // chunk 2: empty tail
                (192 * BS as u64, 64 * BS), // chunk 3: empty tail
            ],
            after_chunk: Box::new(move |chunk_idx| {
                let paths: Vec<String> = seen_after
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|e| e.path.clone())
                    .collect();
                snapshots_after.lock().unwrap().push((chunk_idx, paths));
            }),
        };

        let seen_emit = Arc::clone(&seen);
        fs.scan_with_sweep(
            &ScanOptions::new(ScanMode::FullWithCarve),
            &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    seen_emit.lock().unwrap().extend(b);
                }
            },
            &mut sweep,
        )
        .unwrap();

        let snaps = snapshots.lock().unwrap();
        // After chunk 0 (mid-sweep, before chunks 1..3), orphaned Docs/report.txt is ALREADY emitted!
        let chunk0_paths = &snaps[0].1;
        assert!(
            chunk0_paths.iter().any(|p| p == "/LiveVol/Docs"),
            "orphaned folder should fire after chunk 0, got {chunk0_paths:?}"
        );
        assert!(
            chunk0_paths.iter().any(|p| p == "/LiveVol/Docs/report.txt"),
            "orphaned file should fire after chunk 0, got {chunk0_paths:?}"
        );
        assert!(
            !chunk0_paths.iter().any(|p| p.starts_with("/LostVol")),
            "LostVol is in chunk 1, not chunk 0"
        );

        // After chunk 1 (mid-sweep, before chunks 2..3), LostVol superblock is ALREADY opened & emitted!
        let chunk1_paths = &snaps[1].1;
        assert!(
            chunk1_paths.iter().any(|p| p == "/LostVol/secret.txt"),
            "recovered superblock tree should fire immediately after chunk 1, got {chunk1_paths:?}"
        );

        // Empty tail chunks 2..3 and final flush must NOT re-emit unchanged entries.
        let all = seen.lock().unwrap();
        let report_hits: Vec<_> = all
            .iter()
            .filter(|e| e.path == "/LiveVol/Docs/report.txt")
            .collect();
        assert_eq!(
            report_hits.len(),
            1,
            "unchanged orphan must not be re-emitted"
        );
        let mut buf = vec![0u8; payload.len()];
        let n = fs.read_entry_at(report_hits[0], 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], payload);
    }

    #[test]
    fn synthetic_folder_upgrades_to_real_directory_across_chunks() {
        let mut mc = MiniContainer::new(256, &["LiveVol"]);
        let lost_dir_ino = 100u64;
        let child_ino = 200u64;

        // Chunk 0: 8 orphaned leaves; child references directory 100, which hasn't arrived yet.
        let leaf0 = encode_var_leaf(
            9100,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[inode_rec(
                child_ino,
                lost_dir_ino,
                "photo.jpg",
                false,
                Some(0),
            )],
        );
        mc.write_block(40, &leaf0);
        for i in 1..8u64 {
            mc.write_block(
                40 + i,
                &encode_var_leaf(
                    9100 + i,
                    5,
                    obj_type::FSTREE,
                    false,
                    obj_type::OBJ_VIRTUAL,
                    &[inode_rec(
                        300 + i,
                        ino::ROOT_DIR_INO_NUM,
                        &format!("f{i}.txt"),
                        false,
                        Some(0),
                    )],
                ),
            );
        }

        // Chunk 1: directory 100's real inode arrives (named "Vacation" under volume root).
        let dir_leaf = encode_var_leaf(
            9200,
            5,
            obj_type::FSTREE,
            false,
            obj_type::OBJ_VIRTUAL,
            &[inode_rec(
                lost_dir_ino,
                ino::ROOT_DIR_INO_NUM,
                "Vacation",
                true,
                None,
            )],
        );
        mc.write_block(100, &dir_leaf);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
        let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

        let emitted = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
        let emitted_after = Arc::clone(&emitted);
        let chunk0_entries = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
        let chunk0_cap = Arc::clone(&chunk0_entries);

        let mut sweep = StepSweep {
            dev: Arc::clone(&dev),
            chunks: vec![(0, 64 * BS), (64 * BS as u64, 192 * BS)],
            after_chunk: Box::new(move |idx| {
                if idx == 0 {
                    *chunk0_cap.lock().unwrap() = emitted_after.lock().unwrap().clone();
                }
            }),
        };

        let emitted_cb = Arc::clone(&emitted);
        fs.scan_with_sweep(
            &ScanOptions::new(ScanMode::FullWithCarve),
            &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    emitted_cb.lock().unwrap().extend(b);
                }
            },
            &mut sweep,
        )
        .unwrap();

        // After chunk 0: synthetic folder #100 and child under /$Orphans/LiveVol/#100/photo.jpg.
        let c0 = chunk0_entries.lock().unwrap();
        let syn_dir = c0
            .iter()
            .find(|e| e.id == entry_id(0, lost_dir_ino))
            .expect("synthetic folder emitted after chunk 0");
        assert_eq!(syn_dir.name, "#100");
        assert_eq!(syn_dir.fs_meta["synthetic"], true);
        let c0_child = c0
            .iter()
            .find(|e| e.id == entry_id(0, child_ino))
            .expect("child emitted after chunk 0");
        assert_eq!(
            c0_child.path,
            format!("{ORPHAN_DIR}/LiveVol/#100/photo.jpg")
        );

        // After sweep finishes: directory 100 upgraded to /LiveVol/Vacation and child cascaded!
        let all = emitted.lock().unwrap();
        let dir_versions: Vec<_> = all
            .iter()
            .filter(|e| e.id == entry_id(0, lost_dir_ino))
            .collect();
        assert_eq!(
            dir_versions.len(),
            2,
            "expected synthetic then upgraded real dir"
        );
        let upgraded_dir = dir_versions[1];
        assert_eq!(upgraded_dir.name, "Vacation");
        assert_eq!(upgraded_dir.path, "/LiveVol/Vacation");
        assert_eq!(
            upgraded_dir.parent_id,
            Some(entry_id(0, ino::ROOT_DIR_INO_NUM))
        );
        assert_ne!(upgraded_dir.fs_meta.get("synthetic"), Some(&json!(true)));

        let child_versions: Vec<_> = all
            .iter()
            .filter(|e| e.id == entry_id(0, child_ino))
            .collect();
        assert_eq!(
            child_versions.len(),
            2,
            "expected initial then upgraded child path"
        );
        assert_eq!(child_versions[1].path, "/LiveVol/Vacation/photo.jpg");
        assert_eq!(child_versions[1].parent_id, Some(entry_id(0, lost_dir_ino)));
    }

    #[test]
    fn orphan_file_upgrades_when_extents_arrive_in_later_chunk() {
        let mut mc = MiniContainer::new(256, &["LiveVol"]);
        let file_ext_ino = 300u64;
        let file_ref_ino = 301u64;
        let payload_a = b"file extent arrived later!";
        let payload_b = b"blockreftree extent arrived later!";
        let blk_a = 150u64;
        let blk_b = 151u64;
        mc.write_block(blk_a, payload_a);
        mc.write_block(blk_b, payload_b);

        // Chunk 0: 8 leaves; files 300 and 301 have inodes only (no extents yet).
        mc.write_block(
            40,
            &encode_var_leaf(
                9300,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[
                    inode_rec(
                        file_ext_ino,
                        ino::ROOT_DIR_INO_NUM,
                        "doc.bin",
                        false,
                        Some(payload_a.len() as u64),
                    ),
                    inode_rec(
                        file_ref_ino,
                        ino::ROOT_DIR_INO_NUM,
                        "ref.bin",
                        false,
                        Some(payload_b.len() as u64),
                    ),
                ],
            ),
        );
        for i in 1..8u64 {
            mc.write_block(
                40 + i,
                &encode_var_leaf(
                    9300 + i,
                    5,
                    obj_type::FSTREE,
                    false,
                    obj_type::OBJ_VIRTUAL,
                    &[inode_rec(
                        400 + i,
                        ino::ROOT_DIR_INO_NUM,
                        &format!("p{i}.txt"),
                        false,
                        Some(0),
                    )],
                ),
            );
        }

        // Chunk 1: FileExtent leaf for 300 + BLOCKREFTREE leaf for 301.
        mc.write_block(
            100,
            &encode_var_leaf(
                9400,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[file_extent_rec(file_ext_ino, 0, blk_a, BS as u64)],
            ),
        );
        mc.write_block(
            101,
            &encode_var_leaf(
                101,
                5,
                obj_type::BLOCKREFTREE,
                false,
                obj_type::OBJ_PHYSICAL,
                &[phys_ext_rec(blk_b, 1, file_ref_ino)],
            ),
        );

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
        let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

        let emitted = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
        let emitted_after = Arc::clone(&emitted);
        let chunk0 = Arc::new(StdMutex::new(Vec::<FsEntry>::new()));
        let chunk0_cap = Arc::clone(&chunk0);

        let mut sweep = StepSweep {
            dev: Arc::clone(&dev),
            chunks: vec![(0, 64 * BS), (64 * BS as u64, 192 * BS)],
            after_chunk: Box::new(move |idx| {
                if idx == 0 {
                    *chunk0_cap.lock().unwrap() = emitted_after.lock().unwrap().clone();
                }
            }),
        };

        let emitted_cb = Arc::clone(&emitted);
        fs.scan_with_sweep(
            &ScanOptions::new(ScanMode::FullWithCarve),
            &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    emitted_cb.lock().unwrap().extend(b);
                }
            },
            &mut sweep,
        )
        .unwrap();

        // After chunk 0: both files emitted with empty extents and content_lost = true.
        for ino_id in [file_ext_ino, file_ref_ino] {
            let e = chunk0
                .lock()
                .unwrap()
                .iter()
                .find(|e| e.id == entry_id(0, ino_id))
                .expect("extentless orphan emitted in chunk 0")
                .clone();
            assert!(e.extents.is_empty());
            assert_eq!(e.fs_meta["content_lost"], true);
        }

        // After chunk 1 + finish: both files re-emitted with real extents and readable content!
        let all = emitted.lock().unwrap();
        let a_vers: Vec<_> = all
            .iter()
            .filter(|e| e.id == entry_id(0, file_ext_ino))
            .collect();
        assert_eq!(a_vers.len(), 2);
        assert_eq!(a_vers[1].extents.len(), 1);
        assert_eq!(a_vers[1].fs_meta["extents_from"], "file_extent");
        assert!(a_vers[1].fs_meta.get("content_lost").is_none());
        let mut buf_a = vec![0u8; payload_a.len()];
        assert_eq!(
            fs.read_entry_at(a_vers[1], 0, &mut buf_a).unwrap(),
            payload_a.len()
        );
        assert_eq!(&buf_a, payload_a);

        let b_vers: Vec<_> = all
            .iter()
            .filter(|e| e.id == entry_id(0, file_ref_ino))
            .collect();
        assert_eq!(b_vers.len(), 2);
        assert_eq!(b_vers[1].extents.len(), 1);
        assert_eq!(b_vers[1].fs_meta["extents_from"], "extentref");
        assert!(b_vers[1].fs_meta.get("content_lost").is_none());
        let mut buf_b = vec![0u8; payload_b.len()];
        assert_eq!(
            fs.read_entry_at(b_vers[1], 0, &mut buf_b).unwrap(),
            payload_b.len()
        );
        assert_eq!(&buf_b, payload_b);
    }

    #[test]
    fn multi_volume_unattributed_orphans_go_to_fallback_pool_instead_of_dropping() {
        // Two unencrypted live volumes => candidates.len() == 2.
        let mut mc = MiniContainer::new(128, &["VolA", "VolB"]);
        let dir_ino = 500u64;
        let file_ino = 501u64;
        let data_blk = 90u64;
        let payload = b"saved by multi-volume fallback!";
        mc.write_block(data_blk, payload);

        // Orphaned leaf with unknown OID 999_999 (not in VolA or VolB OMAP).
        mc.write_block(
            60,
            &encode_var_leaf(
                999_999,
                5,
                obj_type::FSTREE,
                false,
                obj_type::OBJ_VIRTUAL,
                &[
                    inode_rec(dir_ino, ino::ROOT_DIR_INO_NUM, "RecoveredDir", true, None),
                    inode_rec(
                        file_ino,
                        dir_ino,
                        "important.txt",
                        false,
                        Some(payload.len() as u64),
                    ),
                    file_extent_rec(file_ino, 0, data_blk, BS as u64),
                ],
            ),
        );

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(mc.buf));
        let fs = ApfsDriver::new().open(dev).unwrap();

        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        fs.scan(
            &ScanOptions::new(ScanMode::DeepMetadata),
            &mut |ev| match ev {
                ScanEvent::EntriesBatch(b) => entries.extend(b),
                ScanEvent::Warning(w) => warnings.push(w),
                _ => {}
            },
        )
        .unwrap();

        let dir = entries
            .iter()
            .find(|e| e.id == entry_id(ORPHAN_FALLBACK_SLOT, dir_ino))
            .expect("unattributed folder must be recovered in fallback pool");
        assert_eq!(dir.path, format!("{ORPHAN_DIR}/Orphaned/RecoveredDir"));
        assert_eq!(dir.kind, EntryKind::Directory);

        let file = entries
            .iter()
            .find(|e| e.id == entry_id(ORPHAN_FALLBACK_SLOT, file_ino))
            .expect("unattributed file must be recovered in fallback pool");
        assert_eq!(
            file.path,
            format!("{ORPHAN_DIR}/Orphaned/RecoveredDir/important.txt")
        );
        assert_eq!(
            file.parent_id,
            Some(entry_id(ORPHAN_FALLBACK_SLOT, dir_ino))
        );
        let mut buf = vec![0u8; payload.len()];
        assert_eq!(fs.read_entry_at(file, 0, &mut buf).unwrap(), payload.len());
        assert_eq!(&buf, payload);

        assert!(
            warnings.iter().any(|w| w.contains("placed under")),
            "expected warning noting fallback pool placement, got {warnings:?}"
        );
    }
}
