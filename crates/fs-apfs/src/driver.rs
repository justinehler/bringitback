//! BringItBack driver: [`ApfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! One mounted APFS *container* is one [`MountedFs`]. Each volume of the container
//! appears as a top-level directory named after the volume (`/Macintosh HD - Data/...`).
//!
//! # Entry ids
//!
//! `id = (volume_slot << 56) | inode_number`, where `volume_slot` is the volume's index in
//! the container superblock's `nx_fs_oid` array plus one. The volume root directory
//! (inode 2) is the volume's top-level entry and has no parent.
//!
//! # What this first version does
//!
//! * live file-system trees of every readable volume ([`EntrySource::Live`]);
//! * checkpoint history ([`HistoryKind::Checkpoint`]) and, in
//!   [`ScanMode::DeepMetadata`] and above, inodes that exist in older checkpoints but not
//!   in the live tree ([`EntrySource::DeletedCheckpoint`]);
//! * the Space Manager allocation bitmap, used to score deleted entries;
//! * content reads through extents, transparent decompression and symlink targets.
//!
//! Hard links are reported once, at the inode's primary name.
//!
//! Snapshot mounting, orphaned B-tree node carving and keybag decryption are the next
//! steps of the APFS lane.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{
    read_from_extents, score_extents, AllocationBitmap, BibFsError, BlockBitmap, EncryptionInfo,
    EntryKind, EntrySource, ExtentRun, FilesystemDriver, FilesystemKind, FsEntry, HistoryKind,
    HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent, ScanMode,
    ScanOptions, UnlockCredentials, DEFAULT_BATCH_SIZE, ORPHAN_DIR,
};
use serde_json::json;

use crate::btree::Walk;
use crate::checksum::verify_block_checksum;
use crate::container::{ApfsContainer, OpenOptions};
use crate::io::BlockDevice;
use crate::types::{format_uuid, ino, FsRecord, InodeVal, NxSuperblock, NX_MAGIC};
use crate::volume::{ApfsVolume, FileExtent};

/// Bits of an entry id that hold the inode number.
const INODE_BITS: u32 = 56;
const INODE_MASK: u64 = (1 << INODE_BITS) - 1;
/// Maximum parent-chain length followed when building paths.
const MAX_PATH_DEPTH: usize = 4096;
/// Prefix of checkpoint history ids.
const CHECKPOINT_PREFIX: &str = "checkpoint:";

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
        }))
    }
}

/// What we know about one volume of the mounted checkpoint.
#[derive(Debug, Clone)]
struct VolumeDesc {
    index: usize,
    name: String,
    encrypted: bool,
    open_error: Option<String>,
    role: u16,
    uuid: String,
    case_insensitive: bool,
}

fn describe_volumes(container: &ApfsContainer) -> Vec<VolumeDesc> {
    let mut out: Vec<VolumeDesc> = Vec::new();
    for (index, &oid) in container.superblock().fs_oid.iter().enumerate() {
        if oid == 0 {
            continue;
        }
        let desc = match container.volume(index) {
            Ok(v) => VolumeDesc {
                index,
                name: v.name().to_string(),
                encrypted: v.is_encrypted(),
                open_error: v.fs_tree().err().map(|e| e.to_string()),
                role: v.role(),
                uuid: format_uuid(&v.uuid()),
                case_insensitive: v.is_case_insensitive(),
            },
            Err(e) => VolumeDesc {
                index,
                name: String::new(),
                encrypted: false,
                open_error: Some(e.to_string()),
                role: 0,
                uuid: String::new(),
                case_insensitive: false,
            },
        };
        out.push(desc);
    }
    // Unique, path-safe top-level names.
    let mut used = HashSet::new();
    for v in &mut out {
        let base = sanitize_name(&v.name, &format!("Volume {}", v.index + 1));
        let mut name = base.clone();
        let mut n = 2;
        while !used.insert(name.clone()) {
            name = format!("{base} ({n})");
            n += 1;
        }
        v.name = name;
    }
    out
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
    let encrypted = volumes.iter().any(|v| v.encrypted);
    ProbeResult {
        kind: FilesystemKind::Apfs,
        confidence: ProbeConfidence::Definite,
        label: volumes.first().map(|v| v.name.clone()),
        uuid: Some(format_uuid(&sb.uuid)),
        block_size: container.block_size(),
        total_bytes: container
            .block_count()
            .saturating_mul(u64::from(container.block_size())),
        encrypted,
        encryption_info: encrypted.then(|| EncryptionInfo {
            scheme: "APFS native encryption (FileVault)".into(),
            unlockable_with_password: true,
            unlockable_with_recovery_key: true,
            hardware_locked_reason: None,
        }),
        details: json!({
            "container_offset": container.offset(),
            "location": format!("{:?}", container.location()),
            "xid": container.xid(),
            "checkpoints": container.checkpoints().len(),
            "volumes": volumes.iter().map(|v| json!({
                "index": v.index,
                "name": v.name,
                "role": v.role,
                "uuid": v.uuid,
                "encrypted": v.encrypted,
                "case_insensitive": v.case_insensitive,
                "error": v.open_error,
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
}

/// Inodes and extents of one volume's file-system tree at one checkpoint.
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
}

impl ApfsMounted {
    fn bitmap(&self) -> Result<BlockBitmap, BibFsError> {
        let sm = self.container.spaceman()?;
        let mut bm = BlockBitmap::new(
            self.container.offset(),
            self.container.block_size(),
            self.container.block_count(),
            true,
        )?;
        for (start, count) in sm.free_ranges()? {
            bm.set_range(start, count, false);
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

    fn collect_tree(&self, vol: &ApfsVolume, opts: &ScanOptions) -> Result<TreeData, BibFsError> {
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

    fn extent_runs(&self, container: &ApfsContainer, list: &[FileExtent]) -> Vec<ExtentRun> {
        let bs = u64::from(container.block_size());
        let base = container.offset();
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

    /// Builds the entry for inode `id` of `tree`, computing its path in that tree.
    #[allow(clippy::too_many_arguments)]
    fn make_entry(
        &self,
        container: &ApfsContainer,
        vol: &VolumeDesc,
        tree: &TreeData,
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
        // Special directories (private-dir, ...) hang off the root's parent: show them
        // inside the volume directory.
        let parent_ino = if inode.parent_id == ino::ROOT_DIR_PARENT {
            ino::ROOT_DIR_INO_NUM
        } else {
            inode.parent_id
        };
        let parent_path = if is_root {
            Some(String::new())
        } else {
            path_of(tree, parent_ino, &vol.name, paths)
        };
        let (path, parent_id) = match parent_path {
            Some(p) if !is_root => (format!("{p}/{name}"), Some(entry_id(vol.index, parent_ino))),
            Some(_) => (format!("/{name}"), None),
            None => (format!("{ORPHAN_DIR}/{}/{name}", vol.name), None),
        };
        let kind = if inode.is_dir() {
            EntryKind::Directory
        } else if inode.is_regular() {
            EntryKind::File
        } else if inode.is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::Other
        };
        let compressed = inode.is_compressed();
        let extents = match (kind, inode.dstream()) {
            (EntryKind::File, Some(_)) if !compressed => tree
                .extents
                .get(&inode.private_id)
                .map(|l| self.extent_runs(container, l))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let ms = |ns: u64| bib_fs::time::from_unix_nanos(i128::from(ns));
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
            extents,
            fs_meta: json!({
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
            }),
        }
    }

    /// Scans the state at checkpoint `xid` (the live state when it is the mounted one).
    fn scan_state(
        &self,
        xid: u64,
        opts: &ScanOptions,
        emitter: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let live_xid = self.container.xid();
        let at = self.container_at(xid)?;
        let scan_history = xid == live_xid && opts.mode != ScanMode::FastOnly;
        // Only deleted entries are scored, so live-only scans skip the bitmap.
        let bitmap = if xid != live_xid || scan_history {
            self.bitmap().ok()
        } else {
            None
        };
        for vol in &self.volumes {
            opts.check_cancelled()?;
            let phase = format!("live tree: {}", vol.name);
            emitter.phase(&phase);
            if let Some(err) = &vol.open_error {
                let why = if vol.encrypted {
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
            let live = self.collect_tree(&live_vol, opts)?;
            if live.damaged > 0 {
                emitter.warn(format!(
                    "volume {:?}: {} damaged tree nodes or records skipped",
                    vol.name, live.damaged
                ));
            }
            let mut out: Vec<FsEntry> = Vec::new();
            let mut emitted: HashSet<u64> = HashSet::new();
            if xid == live_xid {
                let mut paths = HashMap::new();
                if opts.include_live {
                    for (&id, inode) in &live.inodes {
                        let e = self.make_entry(
                            &at,
                            vol,
                            &live,
                            id,
                            inode,
                            Origin {
                                source: EntrySource::Live,
                                xid: live_xid,
                            },
                            &mut paths,
                        );
                        emitted.insert(id);
                        out.push(e);
                    }
                }
            } else {
                let hist_vol = at.volume(vol.index)?;
                let old = self.collect_tree(&hist_vol, opts)?;
                self.diff_into(
                    &at,
                    vol,
                    &old,
                    &live,
                    xid,
                    opts,
                    bitmap.as_ref(),
                    &mut out,
                    &mut emitted,
                );
            }
            if scan_history {
                // Newest older checkpoint first, so the most recent deleted version wins.
                let mut xids: Vec<u64> = self
                    .container
                    .checkpoints()
                    .iter()
                    .map(|c| c.xid)
                    .filter(|&x| x < live_xid)
                    .collect();
                xids.sort_unstable_by(|a, b| b.cmp(a));
                for old_xid in xids {
                    opts.check_cancelled()?;
                    emitter.phase(&format!("checkpoint {old_xid}: {}", vol.name));
                    let old = match self
                        .container
                        .at_checkpoint(old_xid)
                        .and_then(|c| Ok((c.volume(vol.index)?, c)))
                    {
                        Ok((v, c)) => match self.collect_tree(&v, opts) {
                            Ok(t) => (t, c),
                            Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                            Err(e) => {
                                emitter.warn(format!("checkpoint {old_xid}: {e}"));
                                continue;
                            }
                        },
                        Err(e) => {
                            emitter.warn(format!("checkpoint {old_xid}: {e}"));
                            continue;
                        }
                    };
                    let only_deleted = ScanOptions {
                        include_live: false,
                        ..opts.clone()
                    };
                    self.diff_into(
                        &old.1,
                        vol,
                        &old.0,
                        &live,
                        old_xid,
                        &only_deleted,
                        bitmap.as_ref(),
                        &mut out,
                        &mut emitted,
                    );
                }
            }
            // Parents before children.
            out.sort_by_key(|e| (e.path.matches('/').count(), e.id));
            emitter.entries(out)?;
            emitter.progress(&phase, opts)?;
        }
        Ok(())
    }

    /// Emits the inodes of `old` (a tree at checkpoint `xid`) compared with `live`:
    /// inodes missing from `live` as deleted, the others (when `include_live`) as live.
    /// Ancestor directories of deleted entries are always emitted.
    #[allow(clippy::too_many_arguments)]
    fn diff_into(
        &self,
        at: &ApfsContainer,
        vol: &VolumeDesc,
        old: &TreeData,
        live: &TreeData,
        xid: u64,
        opts: &ScanOptions,
        bitmap: Option<&BlockBitmap>,
        out: &mut Vec<FsEntry>,
        emitted: &mut HashSet<u64>,
    ) {
        let mut paths = HashMap::new();
        let mut live_paths = HashMap::new();
        let mut needed_ancestors: HashSet<u64> = HashSet::new();
        for (&id, inode) in &old.inodes {
            let gone = !live.inodes.contains_key(&id);
            if emitted.contains(&id) || (!gone && !opts.include_live) {
                continue;
            }
            let origin = Origin {
                source: if gone {
                    EntrySource::DeletedCheckpoint
                } else {
                    EntrySource::Live
                },
                xid,
            };
            let mut e = self.make_entry(at, vol, old, id, inode, origin, &mut paths);
            if gone {
                e.health = bitmap
                    .map(|b| score_extents(b, &e.extents))
                    .unwrap_or(RecoveryHealth::Unknown);
                let mut cur = inode.parent_id;
                for _ in 0..MAX_PATH_DEPTH {
                    if cur == ino::ROOT_DIR_PARENT || !needed_ancestors.insert(cur) {
                        break;
                    }
                    match old.inodes.get(&cur) {
                        Some(p) => cur = p.parent_id,
                        None => break,
                    }
                }
            } else if let Some(l) = live.inodes.get(&id) {
                // Exists today: report it as it is today.
                e = self.make_entry(
                    &self.container,
                    vol,
                    live,
                    id,
                    l,
                    Origin {
                        source: EntrySource::Live,
                        xid: self.container.xid(),
                    },
                    &mut live_paths,
                );
            }
            emitted.insert(id);
            out.push(e);
        }
        for id in needed_ancestors {
            if emitted.contains(&id) {
                continue;
            }
            let e = if let Some(l) = live.inodes.get(&id) {
                self.make_entry(
                    &self.container,
                    vol,
                    live,
                    id,
                    l,
                    Origin {
                        source: EntrySource::Live,
                        xid: self.container.xid(),
                    },
                    &mut live_paths,
                )
            } else if let Some(o) = old.inodes.get(&id) {
                self.make_entry(
                    at,
                    vol,
                    old,
                    id,
                    o,
                    Origin {
                        source: EntrySource::DeletedCheckpoint,
                        xid,
                    },
                    &mut paths,
                )
            } else {
                continue;
            };
            emitted.insert(id);
            out.push(e);
        }
    }

    fn checkpoint_point(&self, xid: u64) -> HistoryPoint {
        let mut timestamp = None;
        let mut count = None;
        if let Ok(c) = self.container_at(xid) {
            for v in c.volumes().into_iter().flatten() {
                let sb = v.superblock();
                let t = bib_fs::time::from_unix_nanos(i128::from(sb.last_mod_time));
                timestamp = timestamp.max(t);
                let n = sb
                    .num_files
                    .saturating_add(sb.num_directories)
                    .saturating_add(sb.num_symlinks)
                    .saturating_add(sb.num_other_fsobjects);
                count = Some(count.unwrap_or(0u64).saturating_add(n));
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

    fn locate_volume(&self, entry: &FsEntry) -> Result<(ApfsVolume, u64), BibFsError> {
        let (index, inode) = split_entry_id(entry.id)
            .ok_or_else(|| BibFsError::InvalidArgument(format!("entry id {}", entry.id)))?;
        let xid = entry
            .fs_meta
            .get("xid")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| self.container.xid());
        let vol = self.container_at(xid)?.volume(index)?;
        Ok((vol, inode))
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

    fn entries(&mut self, mut list: Vec<FsEntry>) -> Result<(), BibFsError> {
        while !list.is_empty() {
            let rest = list.split_off(list.len().min(DEFAULT_BATCH_SIZE));
            self.found += list.len() as u64;
            (self.emit)(ScanEvent::EntriesBatch(list));
            list = rest;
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

/// Path of directory `dir` (without trailing slash) in `tree`, or `None` if its parent
/// chain is broken. Memoized in `memo`.
fn path_of(
    tree: &TreeData,
    dir: u64,
    vol_name: &str,
    memo: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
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
        let Some(inode) = tree.inodes.get(&cur) else {
            break None;
        };
        chain.push(cur);
        cur = inode.parent_id;
    };
    // Resolve the chain from the top down.
    let mut path = base;
    for &id in chain.iter().rev() {
        path = path.and_then(|p| {
            let name = tree.inodes.get(&id)?.name().unwrap_or_default();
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
        if !self.volumes.iter().any(|v| v.encrypted) {
            return Ok(());
        }
        if creds.password.is_none() && creds.recovery_key.is_none() {
            return Err(BibFsError::InvalidArgument(
                "a password or recovery key is required".into(),
            ));
        }
        Err(BibFsError::Unsupported(
            "APFS keybag unlocking is not implemented yet".into(),
        ))
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(self
            .container
            .checkpoints()
            .iter()
            .map(|c| self.checkpoint_point(c.xid))
            .collect())
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        let xid = match &opts.history_id {
            None => self.container.xid(),
            Some(h) => h
                .strip_prefix(CHECKPOINT_PREFIX)
                .and_then(|x| x.parse::<u64>().ok())
                .filter(|x| self.container.checkpoints().iter().any(|c| c.xid == *x))
                .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?,
        };
        let mut emitter = Emitter { emit, found: 0 };
        if opts.history_id.is_none() && opts.mode != ScanMode::FastOnly {
            let points = self.history_points()?;
            (emitter.emit)(ScanEvent::HistoryPoints(points));
        }
        self.scan_state(xid, opts, &mut emitter)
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
        let meta = |k: &str| entry.fs_meta.get(k).and_then(|v| v.as_bool()) == Some(true);
        match entry.kind {
            EntryKind::Directory => {
                return Err(BibFsError::InvalidArgument(
                    "directories have no content".into(),
                ))
            }
            EntryKind::Symlink => {
                let (vol, inode) = self.locate_volume(entry)?;
                let target = vol.read_link(inode)?.unwrap_or_default().into_bytes();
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
        if meta("encrypted") {
            return Err(BibFsError::Locked(format!(
                "{} is on an encrypted volume",
                entry.path
            )));
        }
        if meta("compressed") {
            let (vol, inode) = self.locate_volume(entry)?;
            return Ok(vol.open_file(inode)?.read_at(offset, buf)?);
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
