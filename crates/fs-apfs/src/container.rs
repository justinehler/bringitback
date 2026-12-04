//! High-level, read-only access to an APFS container.
//!
//! [`ApfsContainer::open`] accepts a whole-disk image (GPT), a bare container/partition
//! image, or a damaged disk whose partition table and container block 0 are gone (the
//! container is then located by scanning for checkpoint superblocks). It then scans the
//! checkpoint descriptor area, validates every checkpoint it finds, and mounts the newest
//! usable one. Older checkpoints remain available through
//! [`ApfsContainer::checkpoints`] and [`ApfsContainer::at_checkpoint`].

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use crate::btree::read_object_block;
use crate::checksum::verify_block_checksum;
use crate::error::{Error, Result};
use crate::gpt::{self, ScanOptions};
use crate::io::{BlockDevice, SliceBlockDevice};
use crate::keybag::{VolumeEncryption, VolumeKey};
use crate::omap::{Omap, OmapMapping};
use crate::spaceman::Spaceman;
use crate::types::{
    obj_type, CheckpointMapPhys, CheckpointMapping, NxSuperblock, ObjPhys, NX_MAGIC,
};
use crate::util::block_offset;
use crate::volume::ApfsVolume;

/// How the container was located on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerLocation {
    /// The device itself starts with the container.
    Raw,
    /// An explicit offset supplied by the caller.
    Explicit,
    /// A GPT partition with the APFS type GUID.
    GptPartition {
        /// Partition entry index.
        index: u32,
        /// Logical sector size of the GPT.
        sector_size: u32,
        /// `true` if the backup GPT header was used.
        from_backup: bool,
    },
    /// Found by scanning for `NXSB` signatures (missing or overwritten GPT / block 0).
    Discovered,
}

/// Options for [`ApfsContainer::open_with`].
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Verify Fletcher-64 checksums of every metadata object (default `true`).
    pub verify_checksums: bool,
    /// Mount this checkpoint instead of the newest usable one.
    pub checkpoint_xid: Option<u64>,
    /// Byte offset of the container on the device (skips detection).
    pub container_offset: Option<u64>,
    /// Allow a full-device signature scan when no GPT or block 0 is found (default `true`).
    pub allow_signature_scan: bool,
    /// Parameters for the signature scan.
    pub scan: ScanOptions,
    /// When no checkpoint's container object map can be read, still open the newest
    /// checkpoint (without an object map) so that volume superblocks and file-system
    /// trees can be recovered by carving (default `true`). Ignored when
    /// `checkpoint_xid` asks for one specific checkpoint.
    pub allow_degraded: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            verify_checksums: true,
            checkpoint_xid: None,
            container_offset: None,
            allow_signature_scan: true,
            scan: ScanOptions::default(),
            allow_degraded: true,
        }
    }
}

/// One valid checkpoint found in the checkpoint descriptor area.
#[derive(Debug, Clone)]
pub struct CheckpointInfo {
    /// Transaction id of the checkpoint.
    pub xid: u64,
    /// Descriptor-area slot of the checkpoint's superblock (`None` for block 0).
    pub desc_slot: Option<u32>,
    /// The checkpoint's container superblock.
    pub superblock: NxSuperblock,
    /// Ephemeral object mappings from the checkpoint-map blocks.
    pub mappings: Vec<CheckpointMapping>,
    /// `true` if every checkpoint-map block was present, valid and matched the xid.
    pub maps_valid: bool,
}

/// Unlocked volume keys, shared by every clone of a container (and so by every
/// checkpoint and snapshot view of it), keyed by volume UUID.
type KeyRing = Arc<RwLock<HashMap<[u8; 16], Arc<VolumeKey>>>>;

/// A read-only APFS container mounted at one checkpoint. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ApfsContainer {
    dev: Arc<dyn BlockDevice>,
    offset: u64,
    location: ContainerLocation,
    block_size: u32,
    block_zero: Option<NxSuperblock>,
    checkpoints: Arc<Vec<CheckpointInfo>>,
    current: usize,
    /// `Err(reason)` when the object map is unreadable (degraded mount).
    omap: std::result::Result<Arc<Omap>, String>,
    verify: bool,
    keys: KeyRing,
}

fn parse_nx_block(block: &[u8]) -> Option<NxSuperblock> {
    if !verify_block_checksum(block) {
        return None;
    }
    let sb = NxSuperblock::parse(block).ok()?;
    if sb.o.object_type() != obj_type::NX_SUPERBLOCK || sb.validate_geometry().is_err() {
        return None;
    }
    Some(sb)
}

/// Reads a container superblock at byte `offset` if it is checksum-valid.
fn read_nx_at(dev: &dyn BlockDevice, offset: u64) -> Option<NxSuperblock> {
    let mut head = vec![0u8; 4096];
    dev.read_exact_at(offset, &mut head).ok()?;
    let bs = NxSuperblock::parse(&head).ok()?.block_size;
    let block = if bs as usize == head.len() {
        head
    } else {
        if !(4096..=65536).contains(&bs) {
            return None;
        }
        let mut b = vec![0u8; bs as usize];
        dev.read_exact_at(offset, &mut b).ok()?;
        b
    };
    parse_nx_block(&block)
}

impl ApfsContainer {
    /// Opens the container on `dev` with default options.
    pub fn open<D: BlockDevice + 'static>(dev: D) -> Result<Self> {
        Self::open_with(Arc::new(dev), OpenOptions::default())
    }

    /// Opens the container on `dev` with explicit options.
    pub fn open_with(dev: Arc<dyn BlockDevice>, opts: OpenOptions) -> Result<Self> {
        let (offset, len, location) = locate(dev.as_ref(), &opts)?;
        let cdev: Arc<dyn BlockDevice> = if offset == 0 && len == dev.len() {
            dev
        } else {
            Arc::new(SliceBlockDevice::new(dev, offset, len))
        };
        Self::open_container(cdev, offset, location, &opts)
    }

    fn open_container(
        dev: Arc<dyn BlockDevice>,
        offset: u64,
        location: ContainerLocation,
        opts: &OpenOptions,
    ) -> Result<Self> {
        let block_zero = read_nx_at(dev.as_ref(), 0);
        // Geometry reference: block 0, or the newest superblock in this container's
        // descriptor area found by signature.
        let reference = match &block_zero {
            Some(sb) => sb.clone(),
            None => {
                let scan_end = dev.len().min(512 << 20);
                let hits = gpt::scan_for_superblocks(
                    dev.as_ref(),
                    ScanOptions {
                        start: 0,
                        end: Some(scan_end),
                        step: 4096,
                        chunk_size: 4 << 20,
                    },
                )?;
                let groups = gpt::group_superblock_hits(&hits, dev.len());
                let best = groups
                    .iter()
                    .find(|g| g.offset == 0)
                    .ok_or_else(|| Error::NotFound("no valid APFS container superblock".into()))?;
                hits.iter()
                    .filter(|h| h.superblock.uuid == best.uuid)
                    .max_by_key(|h| h.superblock.o.xid)
                    .map(|h| h.superblock.clone())
                    .ok_or_else(|| Error::NotFound("no valid APFS container superblock".into()))?
            }
        };
        reference.validate_geometry()?;
        let block_size = reference.block_size;
        let mut checkpoints = scan_checkpoints(dev.as_ref(), &reference, opts.verify_checksums)?;
        if checkpoints.is_empty() {
            if let Some(sb) = &block_zero {
                checkpoints.push(CheckpointInfo {
                    xid: sb.o.xid,
                    desc_slot: None,
                    superblock: sb.clone(),
                    mappings: Vec::new(),
                    maps_valid: false,
                });
            }
        }
        if checkpoints.is_empty() {
            return Err(Error::NotFound("no valid checkpoint found".into()));
        }
        let checkpoints = Arc::new(checkpoints);

        let order: Vec<usize> = match opts.checkpoint_xid {
            Some(xid) => {
                let i = checkpoints
                    .iter()
                    .position(|c| c.xid == xid)
                    .ok_or_else(|| Error::NotFound(format!("checkpoint xid {xid}")))?;
                vec![i]
            }
            None => (0..checkpoints.len()).rev().collect(),
        };
        let mut last_err = None;
        let degraded_index = order.first().copied();
        for i in order {
            let Some(cp) = checkpoints.get(i) else {
                continue;
            };
            match Omap::open(
                Arc::clone(&dev),
                block_size,
                cp.superblock.omap_oid,
                opts.verify_checksums,
            ) {
                Ok(omap) => {
                    return Ok(Self {
                        dev,
                        offset,
                        location,
                        block_size,
                        block_zero,
                        checkpoints,
                        current: i,
                        omap: Ok(Arc::new(omap)),
                        verify: opts.verify_checksums,
                        keys: KeyRing::default(),
                    })
                }
                Err(e) => last_err = Some(e),
            }
        }
        let err = last_err.unwrap_or_else(|| Error::NotFound("no usable checkpoint".into()));
        match degraded_index {
            Some(current) if opts.allow_degraded && opts.checkpoint_xid.is_none() => Ok(Self {
                dev,
                offset,
                location,
                block_size,
                block_zero,
                checkpoints,
                current,
                omap: Err(format!(
                    "container object map unreadable in every checkpoint: {err}"
                )),
                verify: opts.verify_checksums,
                keys: KeyRing::default(),
            }),
            _ => Err(err),
        }
    }

    /// Returns the same container mounted at checkpoint `xid`.
    pub fn at_checkpoint(&self, xid: u64) -> Result<Self> {
        let i = self
            .checkpoints
            .iter()
            .position(|c| c.xid == xid)
            .ok_or_else(|| Error::NotFound(format!("checkpoint xid {xid}")))?;
        let cp = self
            .checkpoints
            .get(i)
            .ok_or_else(|| Error::NotFound(format!("checkpoint xid {xid}")))?;
        let omap = Omap::open(
            Arc::clone(&self.dev),
            self.block_size,
            cp.superblock.omap_oid,
            self.verify,
        )?;
        Ok(Self {
            current: i,
            omap: Ok(Arc::new(omap)),
            ..self.clone()
        })
    }

    /// Container-relative device (block 0 of the container is at offset 0).
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// Byte offset of the container on the device it was opened from.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// How the container was located.
    pub fn location(&self) -> ContainerLocation {
        self.location
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// `true` if object checksums are verified.
    pub fn verifies_checksums(&self) -> bool {
        self.verify
    }

    /// The (checksum-valid) superblock in block 0, if any.
    pub fn block_zero(&self) -> Option<&NxSuperblock> {
        self.block_zero.as_ref()
    }

    /// All valid checkpoints, oldest first.
    pub fn checkpoints(&self) -> &[CheckpointInfo] {
        &self.checkpoints
    }

    /// The mounted checkpoint.
    #[allow(clippy::indexing_slicing)] // `current` always indexes `checkpoints` (set together)
    pub fn checkpoint(&self) -> &CheckpointInfo {
        &self.checkpoints[self.current]
    }

    /// The mounted checkpoint's container superblock.
    pub fn superblock(&self) -> &NxSuperblock {
        &self.checkpoint().superblock
    }

    /// Transaction id of the mounted checkpoint.
    pub fn xid(&self) -> u64 {
        self.checkpoint().xid
    }

    /// Container size in blocks.
    pub fn block_count(&self) -> u64 {
        self.superblock().block_count
    }

    /// Container UUID.
    pub fn uuid(&self) -> [u8; 16] {
        self.superblock().uuid
    }

    /// The container object map of the mounted checkpoint (an error when the container
    /// was opened degraded because no object map could be read).
    pub fn omap(&self) -> Result<&Arc<Omap>> {
        self.omap.as_ref().map_err(|e| Error::Corrupt(e.clone()))
    }

    /// `true` if the container was opened without a readable object map: volumes can
    /// then only be recovered from carved volume superblocks.
    pub fn is_degraded(&self) -> bool {
        self.omap.is_err()
    }

    /// Key records of the volume with UUID `volume_uuid` (from the container keybag).
    pub fn volume_encryption(&self, volume_uuid: &[u8; 16]) -> VolumeEncryption {
        let sb = self.superblock();
        VolumeEncryption::load(
            self.dev.as_ref(),
            self.block_size,
            sb.keylocker,
            &sb.uuid,
            volume_uuid,
        )
    }

    /// Unlocks the volume with UUID `volume_uuid` with a password (or, when
    /// `recovery_key` is set, a personal recovery key). The key is remembered by this
    /// container and every clone of it, so volumes opened afterwards are readable.
    pub fn unlock_volume(
        &self,
        volume_uuid: &[u8; 16],
        secret: &str,
        recovery_key: bool,
    ) -> Result<()> {
        let enc = self.volume_encryption(volume_uuid);
        let key = enc.unlock(secret.as_bytes(), recovery_key)?;
        self.add_volume_key(volume_uuid, key);
        Ok(())
    }

    /// Registers an already unwrapped volume key.
    pub fn add_volume_key(&self, volume_uuid: &[u8; 16], key: VolumeKey) {
        if let Ok(mut ring) = self.keys.write() {
            ring.insert(*volume_uuid, Arc::new(key));
        }
    }

    /// The unlocked key of volume `volume_uuid`, if any.
    pub fn volume_key(&self, volume_uuid: &[u8; 16]) -> Option<Arc<VolumeKey>> {
        self.keys.read().ok()?.get(volume_uuid).cloned()
    }

    /// Reads one raw block (no checksum verification).
    pub fn read_block(&self, paddr: u64) -> Result<Vec<u8>> {
        let off = block_offset(paddr, self.block_size)?;
        let mut buf = vec![0u8; self.block_size as usize];
        self.dev.read_exact_at(off, &mut buf)?;
        Ok(buf)
    }

    /// Reads one object block, verifying its checksum (if enabled).
    pub fn read_object(&self, paddr: u64) -> Result<(ObjPhys, Vec<u8>)> {
        let b = read_object_block(
            self.dev.as_ref(),
            self.block_size,
            paddr,
            self.verify,
            "object",
        )?;
        Ok((ObjPhys::parse(&b)?, b))
    }

    /// Resolves a virtual object id through the container object map.
    pub fn resolve_virtual(&self, oid: u64) -> Result<Option<OmapMapping>> {
        self.omap()?.lookup(oid, self.xid())
    }

    /// Finds an ephemeral object in the mounted checkpoint's map.
    pub fn ephemeral_mapping(&self, oid: u64) -> Option<CheckpointMapping> {
        self.checkpoint()
            .mappings
            .iter()
            .find(|m| m.cpm_oid == oid)
            .copied()
    }

    /// Reads an ephemeral object (which may span several blocks) and verifies it.
    pub fn read_ephemeral(&self, oid: u64) -> Result<Vec<u8>> {
        let m = self
            .ephemeral_mapping(oid)
            .ok_or_else(|| Error::NotFound(format!("ephemeral object {oid}")))?;
        let size = m.cpm_size.max(self.block_size);
        if size > 64 * self.block_size {
            return Err(Error::LimitExceeded(format!(
                "ephemeral object of {size} bytes"
            )));
        }
        let off = block_offset(m.cpm_paddr, self.block_size)?;
        let mut buf = vec![0u8; size as usize];
        self.dev.read_exact_at(off, &mut buf)?;
        if self.verify && !verify_block_checksum(&buf) {
            return Err(Error::BadChecksum {
                context: "ephemeral object",
                paddr: m.cpm_paddr,
            });
        }
        let o = ObjPhys::parse(&buf)?;
        if o.oid != oid {
            return Err(Error::corrupt(format!(
                "ephemeral object at {} has oid {} (expected {oid})",
                m.cpm_paddr, o.oid
            )));
        }
        Ok(buf)
    }

    /// The space manager of the mounted checkpoint.
    pub fn spaceman(&self) -> Result<Spaceman> {
        Spaceman::load(self)
    }

    /// Virtual object ids of the volumes in the mounted checkpoint.
    pub fn volume_oids(&self) -> Vec<u64> {
        self.superblock().volume_oids()
    }

    /// Opens every volume. Volumes that fail to open are reported as errors.
    pub fn volumes(&self) -> Vec<Result<ApfsVolume>> {
        self.volume_oids()
            .into_iter()
            .map(|oid| ApfsVolume::open(self.clone(), oid))
            .collect()
    }

    /// Opens the volume at index `i` of `nx_fs_oid`.
    pub fn volume(&self, i: usize) -> Result<ApfsVolume> {
        let oid = self
            .superblock()
            .fs_oid
            .get(i)
            .copied()
            .filter(|&o| o != 0)
            .ok_or_else(|| Error::NotFound(format!("volume index {i}")))?;
        ApfsVolume::open(self.clone(), oid)
    }

    /// Reads only the volume superblocks of the mounted checkpoint (skipping volume
    /// object maps and file-system trees). Used for fast checkpoint metadata summaries.
    pub(crate) fn volume_superblocks(&self) -> Vec<crate::types::ApfsSuperblock> {
        let mut out = Vec::new();
        for oid in self.volume_oids() {
            let Ok(Some(m)) = self.resolve_virtual(oid) else {
                continue;
            };
            if m.is_deleted() {
                continue;
            }
            let Ok(block) = read_object_block(
                self.dev.as_ref(),
                self.block_size,
                m.paddr,
                self.verify,
                "apfs_superblock_t",
            ) else {
                continue;
            };
            if let Ok(sb) = crate::types::ApfsSuperblock::parse(&block) {
                if sb.o.object_type() == obj_type::FS {
                    out.push(sb);
                }
            }
        }
        out
    }

    /// Reads the volume superblock and opens only the volume's object map (skipping
    /// opening `fs_tree` through uncached OMAP lookups). Used during pruned history walks.
    pub(crate) fn volume_sb_and_omap(
        &self,
        i: usize,
    ) -> Result<(crate::types::ApfsSuperblock, Arc<Omap>)> {
        let oid = self
            .superblock()
            .fs_oid
            .get(i)
            .copied()
            .filter(|&o| o != 0)
            .ok_or_else(|| Error::NotFound(format!("volume index {i}")))?;
        let mapping = self
            .resolve_virtual(oid)?
            .filter(|m| !m.is_deleted())
            .ok_or_else(|| {
                Error::NotFound(format!("volume superblock {oid} at xid {}", self.xid()))
            })?;
        let block = read_object_block(
            self.dev.as_ref(),
            self.block_size,
            mapping.paddr,
            self.verify,
            "apfs_superblock_t",
        )?;
        let sb = crate::types::ApfsSuperblock::parse(&block)?;
        if sb.o.object_type() != obj_type::FS {
            return Err(Error::UnexpectedType {
                context: "apfs_superblock_t",
                expected: obj_type::FS,
                found: sb.o.type_and_flags,
            });
        }
        let omap = Omap::open(
            Arc::clone(&self.dev),
            self.block_size,
            sb.omap_oid,
            self.verify,
        )?;
        Ok((sb, Arc::new(omap)))
    }

    /// Opens the first volume whose name matches `name`.
    pub fn volume_by_name(&self, name: &str) -> Result<ApfsVolume> {
        for v in self.volumes().into_iter().flatten() {
            if v.name() == name {
                return Ok(v);
            }
        }
        Err(Error::NotFound(format!("volume named {name:?}")))
    }
}

/// Locates the container: explicit offset, raw container, GPT partition, or signature scan.
fn locate(dev: &dyn BlockDevice, opts: &OpenOptions) -> Result<(u64, u64, ContainerLocation)> {
    let total = dev.len();
    if let Some(off) = opts.container_offset {
        if off >= total {
            return Err(Error::InvalidArgument(format!(
                "container offset {off} beyond device length {total}"
            )));
        }
        return Ok((off, total - off, ContainerLocation::Explicit));
    }
    if has_nx_magic(dev, 0) {
        return Ok((0, total, ContainerLocation::Raw));
    }
    if let Some(table) = gpt::read_gpt(dev)? {
        let mut candidates: Vec<_> = table.apfs_partitions().collect();
        // Prefer partitions whose block 0 is intact.
        candidates.sort_by_key(|p| {
            let off = p.byte_offset(table.sector_size).unwrap_or(u64::MAX);
            !has_nx_magic(dev, off)
        });
        if let Some(p) = candidates.first() {
            let off = p
                .byte_offset(table.sector_size)
                .ok_or_else(|| Error::corrupt("GPT partition offset overflows"))?;
            let len = p
                .byte_len(table.sector_size)
                .ok_or_else(|| Error::corrupt("GPT partition length overflows"))?;
            if off < total {
                return Ok((
                    off,
                    len.min(total - off),
                    ContainerLocation::GptPartition {
                        index: p.index,
                        sector_size: table.sector_size,
                        from_backup: table.from_backup,
                    },
                ));
            }
        }
    }
    if opts.allow_signature_scan {
        let found = gpt::scan_for_containers(dev, opts.scan)?;
        if let Some(c) = found.first() {
            let len = c
                .block_count
                .saturating_mul(u64::from(c.block_size))
                .min(total - c.offset);
            return Ok((c.offset, len, ContainerLocation::Discovered));
        }
    }
    Err(Error::NotFound(
        "no APFS container found (no GPT APFS partition, no NXSB at offset 0, no signatures)"
            .into(),
    ))
}

fn has_nx_magic(dev: &dyn BlockDevice, offset: u64) -> bool {
    let mut b = [0u8; 36];
    dev.read_exact_at(offset, &mut b).is_ok()
        && b.get(32..36) == Some(&NX_MAGIC.to_le_bytes()[..])
        && read_nx_at(dev, offset).is_some()
}

/// Scans the checkpoint descriptor area described by `reference` for valid checkpoints.
fn scan_checkpoints(
    dev: &dyn BlockDevice,
    reference: &NxSuperblock,
    verify: bool,
) -> Result<Vec<CheckpointInfo>> {
    if reference.desc_is_noncontiguous() {
        // Non-contiguous descriptor areas (stored in a B-tree) are not supported yet;
        // the caller falls back to block 0.
        return Ok(Vec::new());
    }
    let bs = reference.block_size;
    let blocks = reference.desc_blocks();
    let Ok(base) = u64::try_from(reference.xp_desc_base) else {
        return Ok(Vec::new());
    };
    if blocks == 0 || blocks > 1 << 20 {
        return Ok(Vec::new());
    }
    // Read the contiguous descriptor area in large sequential chunks (falling back to
    // per-block reads on error so one bad sector never drops valid checkpoints).
    const CHUNK_BLOCKS: u64 = 256; // 1 MiB at 4 KiB blocks
    let bs_usize = bs as usize;
    let total_blocks = u64::from(blocks);
    let mut slots: Vec<Option<(ObjPhys, Vec<u8>)>> = Vec::with_capacity(blocks as usize);
    let mut chunk_buf: Vec<u8> = Vec::new();
    let mut start = 0u64;
    while start < total_blocks {
        let count = (total_blocks - start).min(CHUNK_BLOCKS);
        let byte_len = (count as usize).saturating_mul(bs_usize);
        if chunk_buf.len() < byte_len {
            chunk_buf.resize(byte_len, 0);
        }
        let chunk_ok = base
            .checked_add(start)
            .and_then(|b| block_offset(b, bs).ok())
            .and_then(|off| {
                chunk_buf
                    .get_mut(..byte_len)
                    .map(|dst| dev.read_exact_at(off, dst))
            })
            .is_some_and(|r| r.is_ok());

        if chunk_ok {
            for k in 0..(count as usize) {
                let rel = k * bs_usize;
                let slot = chunk_buf.get(rel..rel + bs_usize).and_then(|blk| {
                    if verify && !verify_block_checksum(blk) {
                        return None;
                    }
                    let o = ObjPhys::parse(blk).ok()?;
                    Some((o, blk.to_vec()))
                });
                slots.push(slot);
            }
        } else {
            for k in 0..count {
                let slot = base
                    .checked_add(start + k)
                    .and_then(|b| block_offset(b, bs).ok())
                    .and_then(|off| {
                        let mut buf = vec![0u8; bs_usize];
                        dev.read_exact_at(off, &mut buf).ok()?;
                        if verify && !verify_block_checksum(&buf) {
                            return None;
                        }
                        let o = ObjPhys::parse(&buf).ok()?;
                        Some((o, buf))
                    });
                slots.push(slot);
            }
        }
        start += count;
    }
    let mut by_xid: BTreeMap<u64, CheckpointInfo> = BTreeMap::new();
    for (i, slot) in slots.iter().enumerate() {
        let Some((o, buf)) = slot else { continue };
        if o.object_type() != obj_type::NX_SUPERBLOCK {
            continue;
        }
        let Ok(sb) = NxSuperblock::parse(buf) else {
            continue;
        };
        if sb.uuid != reference.uuid || sb.validate_geometry().is_err() || sb.block_size != bs {
            continue;
        }
        if by_xid.contains_key(&sb.o.xid) {
            continue;
        }
        let (mappings, maps_valid) = collect_mappings(&slots, &sb);
        by_xid.insert(
            sb.o.xid,
            CheckpointInfo {
                xid: sb.o.xid,
                desc_slot: Some(i as u32),
                superblock: sb,
                mappings,
                maps_valid,
            },
        );
    }
    Ok(by_xid.into_values().collect())
}

fn collect_mappings(
    slots: &[Option<(ObjPhys, Vec<u8>)>],
    sb: &NxSuperblock,
) -> (Vec<CheckpointMapping>, bool) {
    let n = slots.len();
    let len = sb.xp_desc_len as usize;
    if n == 0 || len == 0 || len > n {
        return (Vec::new(), false);
    }
    let mut mappings = Vec::new();
    let mut valid = true;
    let mut saw_last = false;
    for k in 0..len - 1 {
        let idx = (sb.xp_desc_index as usize + k) % n;
        let Some(Some((o, buf))) = slots.get(idx) else {
            valid = false;
            continue;
        };
        if o.object_type() != obj_type::CHECKPOINT_MAP || o.xid != sb.o.xid {
            valid = false;
            continue;
        }
        match CheckpointMapPhys::parse(buf) {
            Ok(m) => {
                saw_last |= m.is_last();
                mappings.extend(m.mappings);
            }
            Err(_) => valid = false,
        }
    }
    (mappings, valid && saw_last)
}
