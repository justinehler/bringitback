//! Opening a Btrfs filesystem: superblock selection (with backup-superblock
//! fallback), chunk mapping and the root tree.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{BibFsError, BlockDevice};

use crate::btree::{NodeCheck, RootPtr, TreeReader, WalkStats};
use crate::checksum::{verify_block, Verify};
use crate::chunk::{profile_name, ChunkMap, MultiDevice};
use crate::fstree::TreeData;
use crate::structs::corrupt;
use crate::structs::{
    chunk_type, key_type, objectid, parse_dir_items, BackupRoot, Chunk, RootItem, RootRef,
    Superblock, SUPER_INFO_SIZE, SUPER_MIRRORS,
};

/// One superblock copy as found on the device.
#[derive(Debug, Clone)]
pub struct SuperCandidate {
    /// Mirror index (0 = primary at 64 KiB).
    pub mirror: usize,
    /// Byte offset.
    pub offset: u64,
    /// The parsed superblock, if the magic and fields are readable.
    pub sb: Option<Superblock>,
    /// Checksum outcome.
    pub csum: Verify,
    /// Geometry valid.
    pub valid: bool,
}

impl SuperCandidate {
    /// Fully trustworthy: parsed, sane geometry, checksum not bad.
    pub fn is_good(&self) -> bool {
        self.sb.is_some() && self.valid && self.csum != Verify::Bad
    }
}

/// Reads every superblock copy that fits on `dev`.
pub fn read_superblocks(dev: &dyn BlockDevice) -> Vec<SuperCandidate> {
    let mut out = Vec::new();
    for (mirror, &offset) in SUPER_MIRRORS.iter().enumerate() {
        if offset.saturating_add(SUPER_INFO_SIZE as u64) > dev.len() {
            break;
        }
        let mut buf = vec![0u8; SUPER_INFO_SIZE];
        if dev.read_exact_at(offset, &mut buf).is_err() {
            continue;
        }
        let Ok(sb) = Superblock::parse(&buf) else {
            continue;
        };
        let csum = verify_block(sb.csum_type, &buf);
        let valid = sb.validate().is_ok();
        out.push(SuperCandidate {
            mirror,
            offset,
            sb: Some(sb),
            csum,
            valid,
        });
    }
    out
}

/// Picks the superblock to mount: the primary when trustworthy, else the newest
/// trustworthy mirror, else the first copy with sane geometry.
pub fn choose_superblock(cands: &[SuperCandidate]) -> Option<&SuperCandidate> {
    if let Some(p) = cands.iter().find(|c| c.mirror == 0 && c.is_good()) {
        return Some(p);
    }
    cands
        .iter()
        .filter(|c| c.is_good())
        .max_by_key(|c| c.sb.as_ref().map(|s| s.generation))
        .or_else(|| cands.iter().find(|c| c.valid))
}

/// Options for [`BtrfsFs::open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOptions {
    /// Reject tree blocks with bad checksums.
    pub verify_checksums: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            verify_checksums: true,
        }
    }
}

/// The contents of a root tree.
#[derive(Debug, Clone, Default)]
pub struct RootTree {
    /// Latest root item per tree id, with its key offset.
    pub items: BTreeMap<u64, (u64, RootItem)>,
    /// Where each subvolume is linked: child → (parent tree, ref).
    pub refs: HashMap<u64, (u64, RootRef)>,
    /// Subvolumes deleted but not yet cleaned up.
    pub orphans: HashSet<u64>,
    /// The default subvolume (`btrfs subvolume set-default`).
    pub default_subvol: Option<u64>,
    /// Walk statistics.
    pub stats: WalkStats,
}

impl RootTree {
    /// The root item of `tree`.
    pub fn item(&self, tree: u64) -> Option<&RootItem> {
        self.items.get(&tree).map(|(_, r)| r)
    }

    /// Ids of every filesystem tree (top level, subvolumes, snapshots).
    pub fn fs_trees(&self) -> Vec<u64> {
        self.items
            .keys()
            .copied()
            .filter(|&id| objectid::is_fs_tree(id))
            .collect()
    }

    /// A read-only snapshot that is not the default subvolume: exposed as history, not
    /// as part of the live namespace.
    pub fn is_history_snapshot(&self, tree: u64) -> bool {
        tree != objectid::FS_TREE
            && Some(tree) != self.default_subvol
            && self
                .item(tree)
                .is_some_and(|r| r.is_snapshot() && r.is_readonly())
    }

    /// `true` for subvolumes deleted (zero refs or an orphan item).
    pub fn is_deleted(&self, tree: u64) -> bool {
        tree != objectid::FS_TREE
            && (self.orphans.contains(&tree) || self.item(tree).is_some_and(|r| r.refs == 0))
    }

    /// The tree whose UUID is `uuid`.
    pub fn by_uuid(&self, uuid: &[u8; 16]) -> Option<u64> {
        if *uuid == [0; 16] {
            return None;
        }
        self.items
            .iter()
            .find(|(_, (_, r))| r.uuid == *uuid)
            .map(|(&id, _)| id)
    }

    /// Name a subvolume is linked under.
    pub fn name_of(&self, tree: u64) -> Option<String> {
        self.refs
            .get(&tree)
            .map(|(_, r)| String::from_utf8_lossy(&r.name).into_owned())
    }
}

/// Member-device state of a (possibly multi-device) filesystem.
#[derive(Debug, Clone, Default)]
pub struct DeviceReport {
    /// `num_devices` from the superblock.
    pub num_devices: u64,
    /// Member devices attached (by devid).
    pub present: Vec<u64>,
    /// Member devices referenced by chunk stripes but not attached.
    pub missing: Vec<u64>,
    /// Profile per block-group type (`"data"`, `"metadata"`, `"system"`).
    pub profiles: BTreeMap<String, String>,
    /// Chunks only partly readable without the missing members.
    pub degraded_chunks: u64,
    /// Bytes of chunks only partly readable.
    pub degraded_bytes: u64,
}

impl DeviceReport {
    fn build(sb: &Superblock, map: &ChunkMap, devices: &MultiDevice) -> Self {
        let present = devices.devids();
        let mut present_eff = present.clone();
        if present_eff.contains(&0) {
            present_eff.insert(map.local_devid());
        }
        let mut profiles = BTreeMap::new();
        let mut degraded_chunks = 0u64;
        let mut degraded_bytes = 0u64;
        for c in map.chunks() {
            for (bit, name) in [
                (chunk_type::DATA, "data"),
                (chunk_type::METADATA, "metadata"),
                (chunk_type::SYSTEM, "system"),
            ] {
                if c.ty & bit != 0 {
                    let p = profile_name(c.ty).to_string();
                    let e = profiles.entry(name.to_string()).or_insert_with(String::new);
                    if e.is_empty() {
                        *e = p;
                    } else if !e.split('+').any(|x| x == p) {
                        e.push('+');
                        e.push_str(&p);
                    }
                }
            }
            if ChunkMap::chunk_coverage(c, &present_eff) < 1.0 {
                degraded_chunks += 1;
                degraded_bytes = degraded_bytes.saturating_add(c.length);
            }
        }
        let missing = map
            .devices_referenced()
            .into_iter()
            .filter(|d| !present_eff.contains(d))
            .collect();
        Self {
            num_devices: sb.num_devices,
            present: present_eff.into_iter().filter(|&d| d != 0).collect(),
            missing,
            profiles,
            degraded_chunks,
            degraded_bytes,
        }
    }

    /// A human-readable warning when member devices are missing.
    pub fn warning(&self) -> Option<String> {
        if self.missing.is_empty() && self.num_devices <= 1 {
            return None;
        }
        if self.missing.is_empty() {
            return None;
        }
        let list = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
        let profiles = self
            .profiles
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        Some(if self.degraded_chunks == 0 {
            format!(
                "multi-device filesystem ({} devices; {profiles}): member device(s) {} are \
                 missing, but every chunk keeps a readable copy or parity on device(s) {}",
                self.num_devices,
                list(&self.missing),
                list(&self.present)
            )
        } else {
            format!(
                "multi-device filesystem ({} devices; {profiles}): member device(s) {} are \
                 missing; {} chunk(s) ({} MiB) are striped across them and read only partly \
                 (missing stripes read as zeros). Attach the other member disks to recover \
                 them fully",
                self.num_devices,
                list(&self.missing),
                self.degraded_chunks,
                self.degraded_bytes >> 20
            )
        })
    }
}

/// An opened Btrfs filesystem (one device).
pub struct BtrfsFs {
    dev: Arc<dyn BlockDevice>,
    devices: MultiDevice,
    devices_report: DeviceReport,
    /// Backup roots of every trustworthy superblock copy, newest first.
    all_backups: Vec<BackupRoot>,
    sb: Superblock,
    sb_mirror: usize,
    sb_csum: Verify,
    map: ChunkMap,
    check: NodeCheck,
    roots: RootTree,
    root_ptr: RootPtr,
    warnings: Vec<String>,
}

impl std::fmt::Debug for BtrfsFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtrfsFs")
            .field("generation", &self.sb.generation)
            .field("chunks", &self.map.len())
            .field("trees", &self.roots.items.len())
            .finish()
    }
}

impl BtrfsFs {
    /// Opens the filesystem on `dev`.
    ///
    /// Superblock copies are tried in order of trust (primary, then the newest good
    /// mirror, then any copy with sane geometry); a copy whose chunk tree and every
    /// backup root are unreadable falls through to the next one.
    pub fn open(dev: Arc<dyn BlockDevice>, opts: OpenOptions) -> Result<Self, BibFsError> {
        let cands = read_superblocks(dev.as_ref());
        let chosen =
            choose_superblock(&cands).ok_or_else(|| corrupt("no usable Btrfs superblock found"))?;
        let mut order: Vec<&SuperCandidate> = vec![chosen];
        let mut rest: Vec<&SuperCandidate> = cands
            .iter()
            .filter(|c| c.mirror != chosen.mirror && (c.is_good() || c.valid))
            .collect();
        rest.sort_by_key(|c| {
            (
                std::cmp::Reverse(c.is_good()),
                std::cmp::Reverse(c.sb.as_ref().map(|s| s.generation)),
            )
        });
        order.extend(rest);
        let mut first_err = None;
        let mut tried_note: Vec<String> = Vec::new();
        for cand in order {
            match Self::open_candidate(Arc::clone(&dev), &cands, cand, opts) {
                Ok(mut fs) => {
                    if cand.mirror != chosen.mirror {
                        fs.warnings.insert(
                            0,
                            format!(
                                "superblock {} could not be mounted ({}); mounted backup \
                                 superblock {} at {:#x}",
                                chosen.mirror,
                                tried_note.first().cloned().unwrap_or_default(),
                                cand.mirror,
                                cand.offset
                            ),
                        );
                    }
                    return Ok(fs);
                }
                Err(e) => {
                    tried_note.push(e.to_string());
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| corrupt("no usable Btrfs superblock found")))
    }

    fn open_candidate(
        dev: Arc<dyn BlockDevice>,
        cands: &[SuperCandidate],
        chosen: &SuperCandidate,
        opts: OpenOptions,
    ) -> Result<Self, BibFsError> {
        let sb = chosen
            .sb
            .clone()
            .ok_or_else(|| corrupt("no usable Btrfs superblock found"))?;
        let mut warnings = Vec::new();
        if chosen.mirror != 0 {
            warnings.push(format!(
                "primary superblock is damaged; mounted backup superblock {} at {:#x}",
                chosen.mirror, chosen.offset
            ));
        }
        if chosen.csum == Verify::Bad {
            warnings.push("superblock checksum mismatch".into());
        }
        let check = NodeCheck {
            fsid: sb.header_fsid(),
            csum: sb.csum_type,
            nodesize: sb.nodesize,
            verify_csum: opts.verify_checksums,
        };
        let devid = sb.dev_item.devid;
        let mut bootstrap = ChunkMap::from_sys_chunk_array(devid, &sb.sys_chunk_array);
        if bootstrap.is_empty() {
            // A damaged sys_chunk_array: borrow one from another copy of this filesystem.
            if let Some(other) = cands
                .iter()
                .filter_map(|c| c.sb.as_ref())
                .filter(|o| o.fsid == sb.fsid)
                .map(|o| ChunkMap::from_sys_chunk_array(devid, &o.sys_chunk_array))
                .find(|m| !m.is_empty())
            {
                warnings.push(
                    "superblock sys_chunk_array is empty; bootstrapped from a superblock mirror"
                        .into(),
                );
                bootstrap = other;
            }
        }
        if bootstrap.is_empty() {
            return Err(corrupt("superblock sys_chunk_array holds no chunks"));
        }
        let mut map = bootstrap.clone();
        let chunk_roots =
            std::iter::once((sb.chunk_root, sb.chunk_root_level, sb.chunk_root_generation)).chain(
                sorted_backups(&sb)
                    .into_iter()
                    .map(|b| (b.chunk_root, b.chunk_root_level, b.chunk_root_gen)),
            );
        let mut chunk_ok = false;
        for (bytenr, level, gen) in chunk_roots {
            let reader = TreeReader::new(dev.as_ref(), &bootstrap, check);
            let mut found: Vec<Chunk> = Vec::new();
            let res = reader.walk(
                RootPtr {
                    bytenr,
                    level,
                    generation: Some(gen),
                },
                &|| false,
                &mut |_, key, data| {
                    if key.ty == key_type::CHUNK_ITEM {
                        if let Some((c, _)) = Chunk::parse(data, 0, key.offset) {
                            found.push(c);
                        }
                    }
                },
            );
            match res {
                Ok(stats) => {
                    if stats.damaged > 0 {
                        warnings.push(format!(
                            "chunk tree: {} damaged blocks skipped",
                            stats.damaged
                        ));
                    }
                    if stats.capped {
                        warnings.push("chunk tree: node limit reached; listed partially".into());
                    }
                    for c in found {
                        map.insert(c);
                    }
                    chunk_ok = true;
                    break;
                }
                Err(e) => warnings.push(format!("chunk tree root {bytenr}: {e}")),
            }
        }
        if !chunk_ok {
            warnings.push("chunk tree unreadable; only system chunks are mapped".into());
        }
        let mut all_backups: Vec<BackupRoot> = cands
            .iter()
            .filter(|c| c.is_good())
            .filter_map(|c| c.sb.as_ref())
            .filter(|o| o.fsid == sb.fsid)
            .flat_map(|o| o.backup_roots.iter().copied())
            .chain(sb.backup_roots.iter().copied())
            .filter(|b| !b.is_empty())
            .collect();
        all_backups.sort_by_key(|b| std::cmp::Reverse(b.tree_root_gen));
        all_backups.dedup_by_key(|b| b.tree_root_gen);
        let devices = MultiDevice::single(devid, Arc::clone(&dev));
        let devices_report = DeviceReport::build(&sb, &map, &devices);
        if let Some(w) = devices_report.warning() {
            warnings.push(w);
        }
        let mut fs = Self {
            dev,
            devices,
            devices_report,
            all_backups,
            sb,
            sb_mirror: chosen.mirror,
            sb_csum: chosen.csum,
            map,
            check,
            roots: RootTree::default(),
            root_ptr: RootPtr {
                bytenr: 0,
                level: 0,
                generation: None,
            },
            warnings,
        };
        let mut candidates = vec![RootPtr {
            bytenr: fs.sb.root,
            level: fs.sb.root_level,
            generation: Some(fs.sb.generation),
        }];
        candidates.extend(fs.all_backups.iter().map(|b| RootPtr {
            bytenr: b.tree_root,
            level: b.tree_root_level,
            generation: Some(b.tree_root_gen),
        }));
        let mut last_err = None;
        for (i, ptr) in candidates.into_iter().enumerate() {
            match fs.load_root_tree(ptr, &|| false) {
                Ok(rt) => {
                    if i > 0 {
                        fs.warnings.push(format!(
                            "current root tree unreadable; mounted backup generation {:?}",
                            ptr.generation
                        ));
                    }
                    fs.roots = rt;
                    fs.root_ptr = ptr;
                    last_err = None;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }
        Ok(fs)
    }

    /// The device.
    pub fn dev(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// The mounted superblock.
    pub fn superblock(&self) -> &Superblock {
        &self.sb
    }

    /// Which superblock copy was mounted (0 = primary).
    pub fn superblock_mirror(&self) -> usize {
        self.sb_mirror
    }

    /// Checksum state of the mounted superblock.
    pub fn superblock_csum(&self) -> Verify {
        self.sb_csum
    }

    /// The chunk map.
    pub fn chunk_map(&self) -> &ChunkMap {
        &self.map
    }

    /// Tree block validation rules.
    pub fn node_check(&self) -> NodeCheck {
        self.check
    }

    /// The live root tree.
    pub fn roots(&self) -> &RootTree {
        &self.roots
    }

    /// The root pointer of the live root tree.
    pub fn root_ptr(&self) -> RootPtr {
        self.root_ptr
    }

    /// The generation actually mounted.
    pub fn generation(&self) -> u64 {
        self.root_ptr.generation.unwrap_or(self.sb.generation)
    }

    /// Problems found while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// A tree reader.
    pub fn reader(&self) -> TreeReader<'_> {
        TreeReader::new(self.dev.as_ref(), &self.map, self.check)
    }

    /// Backup roots older than the mounted generation, newest first, one per
    /// generation (from every trustworthy superblock copy).
    pub fn backup_roots(&self) -> Vec<BackupRoot> {
        let cur = self.generation();
        self.all_backups
            .iter()
            .filter(|b| b.tree_root_gen < cur)
            .copied()
            .collect()
    }

    /// Member devices: which are attached, which are missing, and the chunk profiles.
    pub fn device_report(&self) -> &DeviceReport {
        &self.devices_report
    }

    /// Attaches another member device of a multi-device filesystem (multi-disk
    /// assembly). Its superblock must carry this filesystem's UUID; returns its devid.
    pub fn attach_member(&mut self, dev: Arc<dyn BlockDevice>) -> Result<u64, BibFsError> {
        let cands = read_superblocks(dev.as_ref());
        let sb = choose_superblock(&cands)
            .and_then(|c| c.sb.as_ref())
            .ok_or_else(|| corrupt("no Btrfs superblock on the member device"))?;
        if sb.fsid != self.sb.fsid {
            return Err(BibFsError::InvalidArgument(
                "device belongs to another Btrfs filesystem".into(),
            ));
        }
        let devid = sb.dev_item.devid;
        self.devices.attach(devid, dev);
        self.devices_report = DeviceReport::build(&self.sb, &self.map, &self.devices);
        Ok(devid)
    }

    /// Reads `buf.len()` bytes at logical address `logical` from the attached member
    /// devices, with mirror fallback and RAID5 / RAID6 parity reconstruction.
    pub fn read_logical(&self, logical: u64, buf: &mut [u8]) -> Result<(), BibFsError> {
        self.devices.read_logical(&self.map, logical, buf)
    }

    /// Reads a root tree.
    pub fn load_root_tree(
        &self,
        ptr: RootPtr,
        stop: &dyn Fn() -> bool,
    ) -> Result<RootTree, BibFsError> {
        let mut rt = RootTree::default();
        let mut refs: HashMap<u64, (u64, RootRef)> = HashMap::new();
        let mut backrefs: HashMap<u64, (u64, RootRef)> = HashMap::new();
        let stats = self
            .reader()
            .walk(ptr, stop, &mut |_, key, data| match key.ty {
                key_type::ROOT_ITEM => {
                    if let Some(item) = RootItem::parse(data) {
                        match rt.items.get(&key.objectid) {
                            Some((off, _)) if *off > key.offset => {}
                            _ => {
                                rt.items.insert(key.objectid, (key.offset, item));
                            }
                        }
                    }
                }
                key_type::ROOT_REF => {
                    if let Some(r) = RootRef::parse(data) {
                        refs.entry(key.offset).or_insert((key.objectid, r));
                    }
                }
                key_type::ROOT_BACKREF => {
                    if let Some(r) = RootRef::parse(data) {
                        backrefs.entry(key.objectid).or_insert((key.offset, r));
                    }
                }
                key_type::ORPHAN_ITEM if key.objectid == objectid::ORPHAN => {
                    rt.orphans.insert(key.offset);
                }
                key_type::DIR_ITEM if key.objectid == objectid::ROOT_TREE_DIR => {
                    for d in parse_dir_items(data) {
                        if d.name == b"default" && d.location.ty == key_type::ROOT_ITEM {
                            rt.default_subvol = Some(d.location.objectid);
                        }
                    }
                }
                _ => {}
            })?;
        rt.refs = backrefs;
        for (child, v) in refs {
            rt.refs.entry(child).or_insert(v);
        }
        rt.stats = stats;
        if !rt.items.contains_key(&objectid::FS_TREE) {
            return Err(corrupt("root tree has no top-level filesystem tree"));
        }
        Ok(rt)
    }

    /// Reads every record of a filesystem tree.
    pub fn load_fs_tree(
        &self,
        root: &RootItem,
        stop: &dyn Fn() -> bool,
        on_leaf: Option<&mut dyn FnMut(u64)>,
    ) -> Result<TreeData, BibFsError> {
        self.load_fs_tree_pruned(root, stop, None, None, on_leaf)
    }

    /// Reads records of a filesystem tree, skipping any Copy-on-Write subtree whose
    /// `(bytenr, generation)` appears in `skip_nodes`.
    pub(crate) fn load_fs_tree_pruned(
        &self,
        root: &RootItem,
        stop: &dyn Fn() -> bool,
        skip_nodes: Option<&HashSet<(u64, u64)>>,
        on_node: Option<&mut dyn FnMut(u64, u64)>,
        mut on_leaf: Option<&mut dyn FnMut(u64)>,
    ) -> Result<TreeData, BibFsError> {
        let mut data = TreeData {
            root: Some(*root),
            ..TreeData::default()
        };
        let ptr = RootPtr {
            bytenr: root.bytenr,
            level: root.level,
            generation: Some(root.generation),
        };
        let mut last_leaf = 0u64;
        let stats =
            self.reader()
                .walk_filtered(ptr, stop, skip_nodes, on_node, &mut |h, key, item| {
                    if let Some(cb) = on_leaf.as_mut() {
                        if h.bytenr != last_leaf {
                            last_leaf = h.bytenr;
                            cb(h.bytenr);
                        }
                    }
                    data.add(h.generation, key, item);
                })?;
        if stats.cancelled {
            return Err(BibFsError::Cancelled);
        }
        data.damaged += stats.damaged;
        data.errors = stats.errors;
        data.capped |= stats.capped;
        Ok(data)
    }
}

/// Non-empty backup roots of `sb`, newest generation first, deduplicated.
pub fn sorted_backups(sb: &Superblock) -> Vec<BackupRoot> {
    let mut v: Vec<BackupRoot> = sb
        .backup_roots
        .iter()
        .filter(|b| !b.is_empty())
        .copied()
        .collect();
    v.sort_by_key(|b| std::cmp::Reverse(b.tree_root_gen));
    v.dedup_by_key(|b| b.tree_root_gen);
    v
}
