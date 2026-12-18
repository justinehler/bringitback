//! Opening single- and multi-vdev ZFS pools: label selection across all four labels
//! (`L0` → `L1` → `L2` → `L3`) on every member device, uberblock verification and
//! rollback, and the verified block reader (multi-vdev DVA routing, mirror failover,
//! RAID-Z1/Z2/Z3 reconstruction + bitrot healing, ditto-copy fallback, gang blocks,
//! checksums, decompression, caching) with the DMU object layer on top (dnode lookup,
//! indirect block trees).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use bib_fs::{BibFsError, BlockDevice};

use crate::blkptr::{BlkPtr, BLKPTR_SIZE, GANG_HEADER_SIZE};
use crate::bytes::{corrupt, Endian};
use crate::checksum::{self, verify_embedded, Verify};
use crate::compress;
use crate::crypt::{self, MasterKey};
use crate::dnode::{ost, Dnode, ObjsetPhys, DNODE_SIZE};
use crate::label::{label_offsets, read_label_config, read_uberblocks, LabelConfig, Uberblock};
use crate::nvlist::NvList;
use crate::vdev::{PoolTopology, VdevLayout};

/// Largest logical block accepted (16 MiB `recordsize` + slack).
pub const MAX_BLOCK: u64 = 32 << 20;
/// Largest number of level-0 blocks walked for one object.
pub const MAX_WALK_BLOCKS: u64 = 1 << 24;
const CACHE_BYTES: usize = 64 << 20;
const MAX_GANG_DEPTH: u32 = 4;

/// A verified, decompressed block.
#[derive(Debug, Clone)]
pub struct Block {
    /// Logical contents (`lsize` bytes).
    pub data: Arc<Vec<u8>>,
    /// Byte order of the contents.
    pub endian: Endian,
}

/// Status of one vdev label, for the UI's details pane.
#[derive(Debug, Clone)]
pub struct LabelStatus {
    /// Label index.
    pub index: usize,
    /// Byte offset (`None` when the device is too small).
    pub offset: Option<u64>,
    /// The configuration verified and decoded.
    pub config_ok: bool,
    /// Valid uberblocks found in its ring.
    pub uberblocks: usize,
    /// Why the configuration is unusable.
    pub error: Option<String>,
}

#[derive(Default)]
/// Decoded blocks keyed by their whole block pointer: a pointer that differs in any
/// field (DVAs, sizes, checksum, salt / IV / MAC) is a different block, so a damaged
/// or forged pointer can never be served another block's verified contents.
struct Cache {
    map: HashMap<BlkPtr, Block>,
    order: VecDeque<BlkPtr>,
    bytes: usize,
}

/// An opened ZFS pool (single-disk or multi-vdev / multi-disk).
pub struct Pool {
    dev: Arc<dyn BlockDevice>,
    devices: Vec<Arc<dyn BlockDevice>>,
    /// Status of the four labels on the primary device.
    pub labels: Vec<LabelStatus>,
    /// The configuration that was used.
    pub config: Option<LabelConfig>,
    /// Every verified uberblock (distinct txgs), newest first.
    pub uberblocks: Vec<Uberblock>,
    /// The live uberblock.
    pub active: Uberblock,
    /// Non-fatal problems found while opening.
    pub warnings: Vec<String>,
    /// Where the primary disk sits in the pool (top-level vdev, mirror / raidz member).
    pub layout: VdevLayout,
    /// Multi-vdev / multi-disk pool topology used for DVA routing, mirror failover, and
    /// RAID-Z reconstruction.
    pub topology: PoolTopology,
    cache: Mutex<Cache>,
    /// Unlocked dataset master keys (native encryption).
    keys: RwLock<Vec<Arc<MasterKey>>>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("name", &self.name())
            .field("txg", &self.active.txg)
            .field("devices", &self.devices.len())
            .field("degraded", &self.topology.is_degraded())
            .finish()
    }
}

/// Raw evidence gathered by [`scan_labels`].
#[derive(Debug, Clone, Default)]
pub struct LabelScan {
    /// Status of each label.
    pub labels: Vec<LabelStatus>,
    /// The best valid label configuration (highest config txg, breaking ties by `L0`…`L3`).
    pub config: Option<LabelConfig>,
    /// Every valid uberblock (distinct txgs), newest first.
    pub uberblocks: Vec<Uberblock>,
    /// All valid uberblocks (including distinct `rootbp` candidates at the same txg).
    pub all_uberblocks: Vec<Uberblock>,
}

/// Reads every label. With `quick`, stops at the first label that yields both a
/// configuration and uberblocks (used by `probe`).
pub fn scan_labels(dev: &dyn BlockDevice, quick: bool) -> LabelScan {
    let mut out = LabelScan::default();
    let mut ubs: Vec<Uberblock> = Vec::new();
    for (i, off) in label_offsets(dev.len()).into_iter().enumerate() {
        let mut st = LabelStatus {
            index: i,
            offset: off,
            config_ok: false,
            uberblocks: 0,
            error: None,
        };
        let Some(off) = off else {
            st.error = Some("device too small".into());
            out.labels.push(st);
            continue;
        };
        let mut ashift = None;
        match read_label_config(dev, i, off) {
            Ok(c) => {
                st.config_ok = true;
                ashift = vdev_ashift(&c.config);
                let replace = match &out.config {
                    None => true,
                    Some(prev) => {
                        c.config.u64("txg").unwrap_or(0) > prev.config.u64("txg").unwrap_or(0)
                    }
                };
                if replace {
                    out.config = Some(c);
                }
            }
            Err(e) => st.error = Some(e),
        }
        let found = read_uberblocks(dev, i, off, ashift);
        st.uberblocks = found.len();
        for ub in found {
            if !ubs.iter().any(|u| u.txg == ub.txg && u.rootbp == ub.rootbp) {
                ubs.push(ub);
            }
        }
        out.labels.push(st);
        if quick && out.config.is_some() && !ubs.is_empty() {
            break;
        }
    }
    // Newest first; among copies of one txg keep the lowest label.
    ubs.sort_by(|a, b| b.txg.cmp(&a.txg).then(a.label.cmp(&b.label)));
    out.all_uberblocks = ubs.clone();
    ubs.dedup_by(|b, a| a.txg == b.txg);
    out.uberblocks = ubs;
    out
}

/// `ashift` of the top-level vdev in a label configuration.
pub fn vdev_ashift(config: &NvList) -> Option<u64> {
    config
        .list("vdev_tree")
        .and_then(|v| v.u64("ashift"))
        .filter(|a| (9..=16).contains(a))
}

impl Pool {
    /// Opens the pool on a single device `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        Self::open_single(dev)
    }

    /// Opens a single- or multi-vdev pool spanning `devs`.
    ///
    /// Inspects all four vdev labels (`L0`…`L3`) on every provided device, groups members
    /// by `pool_guid`, maps each leaf disk into its exact vdev slot by leaf `guid`
    /// (leaving missing/degraded slots as `None`), and selects the highest valid active
    /// uberblock across all member labels with graceful rollback if newer metadata is
    /// damaged.
    pub fn open_multi(devs: Vec<Arc<dyn BlockDevice>>) -> Result<Self, BibFsError> {
        if devs.is_empty() {
            return Err(BibFsError::InvalidArgument("no devices provided".into()));
        }
        if devs.len() == 1 {
            let Some(dev) = devs.into_iter().next() else {
                return Err(BibFsError::InvalidArgument("no devices provided".into()));
            };
            return Self::open_single(dev);
        }

        struct ScannedDev {
            idx: usize,
            dev: Arc<dyn BlockDevice>,
            scan: LabelScan,
        }

        let scanned: Vec<ScannedDev> = devs
            .into_iter()
            .enumerate()
            .map(|(idx, dev)| {
                let scan = scan_labels(dev.as_ref(), false);
                ScannedDev { idx, dev, scan }
            })
            .collect();

        let mut warnings = Vec::new();
        // Group devices that yielded a valid config by pool_guid to choose the primary pool.
        let mut guid_stats: HashMap<Option<u64>, (usize, u64, usize)> = HashMap::new();
        for s in &scanned {
            let Some(cfg) = &s.scan.config else {
                continue;
            };
            let pguid = cfg.config.u64("pool_guid");
            let max_txg = s.scan.uberblocks.first().map(|u| u.txg).unwrap_or(0);
            let entry = guid_stats.entry(pguid).or_insert((0, 0, s.idx));
            entry.0 += 1;
            entry.1 = entry.1.max(max_txg);
            entry.2 = entry.2.min(s.idx);
        }

        // If no device had a valid label config, fall back to the first device that has
        // valid uberblocks so raw uberblock recovery still works.
        if guid_stats.is_empty() {
            let best = scanned
                .into_iter()
                .max_by_key(|s| s.scan.uberblocks.first().map(|u| u.txg).unwrap_or(0));
            return match best {
                Some(s) if !s.scan.uberblocks.is_empty() => Self::open_single(s.dev),
                _ => Err(corrupt("no valid uberblock in any vdev label")),
            };
        }

        // Choose the primary pool_guid: most members, then highest uberblock txg, then earliest index.
        let primary_guid = guid_stats
            .into_iter()
            .max_by(|(_, a), (_, b)| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(b.2.cmp(&a.2)))
            .map(|(g, _)| g)
            .unwrap_or(None);

        let mut members: Vec<ScannedDev> = Vec::new();
        for s in scanned {
            let Some(cfg) = &s.scan.config else {
                warnings.push(format!(
                    "device #{}: no valid vdev label configuration; skipping",
                    s.idx
                ));
                continue;
            };
            let pguid = cfg.config.u64("pool_guid");
            if pguid != primary_guid {
                warnings.push(format!(
                    "device #{}: belongs to a different pool (guid {:?}, expected {:?}); ignored",
                    s.idx,
                    pguid.map(|g| format!("{g:016x}")),
                    primary_guid.map(|g| format!("{g:016x}")),
                ));
                continue;
            }
            members.push(s);
        }

        if members.is_empty() {
            return Err(corrupt("no matching pool devices found"));
        }

        // Assemble multi-vdev topology and collect all candidate uberblocks across all member disks.
        let mut topology = PoolTopology::default();
        let mut attached_devs: Vec<Arc<dyn BlockDevice>> = Vec::new();
        let mut all_ubs: Vec<Uberblock> = Vec::new();
        let mut primary_pick: Option<(u64, u64, usize, usize)> = None;

        for (pos, m) in members.iter().enumerate() {
            let Some(cfg) = &m.scan.config else {
                continue;
            };
            let layout = VdevLayout::from_config(&cfg.config);
            for l in &m.scan.labels {
                if let Some(e) = &l.error {
                    warnings.push(format!(
                        "device #{} (vdev {}): vdev label L{}: {e}",
                        m.idx, layout.top_id, l.index
                    ));
                }
            }
            if cfg.index != 0 {
                warnings.push(format!(
                    "device #{} (vdev {}): primary vdev label is damaged; using configuration \
                     from label L{}",
                    m.idx, layout.top_id, cfg.index
                ));
            }
            match topology.add_member_from_config(&cfg.config, Arc::clone(&m.dev)) {
                Ok(true) => attached_devs.push(Arc::clone(&m.dev)),
                Ok(false) => warnings.push(format!(
                    "device #{} (vdev {}): duplicate member disk ignored",
                    m.idx, layout.top_id
                )),
                Err(e) => warnings.push(format!(
                    "device #{}: could not match to vdev slot ({e}); skipping",
                    m.idx
                )),
            }
            for ub in &m.scan.all_uberblocks {
                if !all_ubs
                    .iter()
                    .any(|u| u.txg == ub.txg && u.rootbp == ub.rootbp)
                {
                    all_ubs.push(ub.clone());
                }
            }
            let rank = (
                layout.top_id,
                layout.member_index.unwrap_or(u64::MAX),
                m.idx,
            );
            let is_better = match primary_pick {
                None => true,
                Some((t, mi, di, _)) => rank < (t, mi, di),
            };
            if is_better {
                primary_pick = Some((rank.0, rank.1, rank.2, pos));
            }
        }

        if all_ubs.is_empty() {
            return Err(corrupt("no valid uberblock in any vdev label"));
        }
        all_ubs.sort_by(|a, b| b.txg.cmp(&a.txg).then(a.label.cmp(&b.label)));

        let primary_pos = primary_pick.map(|(_, _, _, p)| p).unwrap_or(0);
        let primary = members
            .get(primary_pos)
            .ok_or_else(|| corrupt("no primary pool member"))?;
        let layout = primary
            .scan
            .config
            .as_ref()
            .map(|c| VdevLayout::from_config(&c.config))
            .unwrap_or_default();
        if attached_devs.is_empty() {
            attached_devs.push(Arc::clone(&primary.dev));
        }
        warnings.extend(topology.warnings());

        Self::finalize_open(
            Arc::clone(&primary.dev),
            attached_devs,
            primary.scan.labels.clone(),
            primary.scan.config.clone(),
            all_ubs,
            warnings,
            layout,
            topology,
        )
    }

    fn open_single(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let scan = scan_labels(dev.as_ref(), false);
        let mut warnings = Vec::new();
        for l in &scan.labels {
            if let Some(e) = &l.error {
                warnings.push(format!("vdev label L{}: {e}", l.index));
            }
        }
        if let Some(c) = &scan.config {
            if c.index != 0 {
                warnings.push(format!(
                    "primary vdev label is damaged; using the configuration from label L{}",
                    c.index
                ));
            }
        }
        if scan.all_uberblocks.is_empty() {
            return Err(corrupt("no valid uberblock in any vdev label"));
        }
        let layout = scan
            .config
            .as_ref()
            .map(|c| VdevLayout::from_config(&c.config))
            .unwrap_or_default();
        warnings.extend(layout.warnings());

        let topology = match &scan.config {
            Some(c) => {
                let mut t = PoolTopology::default();
                if t.add_member_from_config(&c.config, Arc::clone(&dev))
                    .is_err()
                {
                    PoolTopology::single_disk(Arc::clone(&dev))
                } else {
                    t
                }
            }
            None => PoolTopology::single_disk(Arc::clone(&dev)),
        };

        Self::finalize_open(
            Arc::clone(&dev),
            vec![dev],
            scan.labels,
            scan.config,
            scan.all_uberblocks,
            warnings,
            layout,
            topology,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_open(
        dev: Arc<dyn BlockDevice>,
        devices: Vec<Arc<dyn BlockDevice>>,
        labels: Vec<LabelStatus>,
        config: Option<LabelConfig>,
        candidates: Vec<Uberblock>,
        warnings: Vec<String>,
        layout: VdevLayout,
        topology: PoolTopology,
    ) -> Result<Self, BibFsError> {
        let newest = candidates.first().map(|u| u.txg).unwrap_or(0);
        let initial_active = candidates
            .first()
            .cloned()
            .ok_or_else(|| corrupt("no uberblock"))?;
        let mut pool = Self {
            dev,
            devices,
            labels,
            config,
            uberblocks: Vec::new(),
            active: initial_active,
            warnings,
            layout,
            topology,
            cache: Mutex::new(Cache::default()),
            keys: RwLock::new(Vec::new()),
        };
        // Keep only uberblocks whose MOS root verifies; the newest is live. Older
        // uberblocks routinely point at blocks ZFS has since freed and reused.
        let mut good: Vec<Uberblock> = Vec::new();
        let mut seen_good_txgs: HashSet<u64> = HashSet::new();
        let mut stale: Vec<(u64, String)> = Vec::new();
        for ub in candidates {
            if seen_good_txgs.contains(&ub.txg) {
                continue;
            }
            match pool.read_objset(&ub.rootbp) {
                Ok(os) if os.os_type == ost::META => {
                    seen_good_txgs.insert(ub.txg);
                    good.push(ub);
                }
                Ok(_) => stale.push((ub.txg, "root block is not a MOS".into())),
                Err(e) => stale.push((ub.txg, e.to_string())),
            }
        }
        let first = good
            .first()
            .cloned()
            .ok_or_else(|| corrupt("no uberblock with a readable MOS"))?;
        if newest > first.txg {
            let why = stale
                .first()
                .map(|(_, e)| e.as_str())
                .unwrap_or("unreadable");
            pool.warnings.push(format!(
                "newest uberblock (txg {newest}) is damaged ({why}); rolled back to txg {}",
                first.txg
            ));
        }
        let older: Vec<u64> = stale
            .iter()
            .map(|(t, _)| *t)
            .filter(|&t| t < first.txg && !seen_good_txgs.contains(&t))
            .collect();
        if let (Some(lo), Some(hi)) = (older.iter().min(), older.iter().max()) {
            pool.warnings.push(format!(
                "{} older uberblocks (txgs {lo}–{hi}) point at metadata that has since been \
                 overwritten; they are not offered as history points",
                older.len()
            ));
        }
        pool.active = first;
        pool.uberblocks = good;
        Ok(pool)
    }

    /// The primary underlying device.
    pub fn dev(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// All attached member devices belonging to this pool.
    pub fn devices(&self) -> &[Arc<dyn BlockDevice>] {
        &self.devices
    }

    /// `true` when the pool has more than one attached device or spans multiple top-level
    /// vdevs.
    pub fn is_multi_device(&self) -> bool {
        self.devices.len() > 1 || self.topology.expected_top_vdevs > 1
    }

    /// Pool name from the label configuration.
    pub fn name(&self) -> Option<String> {
        self.config
            .as_ref()
            .and_then(|c| c.config.str("name"))
            .map(str::to_string)
    }

    /// Pool GUID from the label configuration.
    pub fn guid(&self) -> Option<u64> {
        self.config.as_ref().and_then(|c| c.config.u64("pool_guid"))
    }

    /// `ashift` of the vdev (defaults to 9).
    pub fn ashift(&self) -> u64 {
        self.config
            .as_ref()
            .and_then(|c| vdev_ashift(&c.config))
            .unwrap_or(9)
    }

    /// The `vdev_tree` of the label configuration.
    pub fn vdev_tree(&self) -> Option<&NvList> {
        self.config
            .as_ref()
            .and_then(|c| c.config.list("vdev_tree"))
    }

    /// Adds an unlocked dataset master key: blocks it authenticates become readable.
    pub fn add_key(&self, key: MasterKey) {
        if let Ok(mut k) = self.keys.write() {
            if !k.iter().any(|x| x.dir_obj == key.dir_obj) {
                k.push(Arc::new(key));
            }
        }
    }

    /// DSL directories whose master keys are loaded.
    pub fn unlocked_dirs(&self) -> Vec<u64> {
        self.keys
            .read()
            .map(|k| k.iter().map(|x| x.dir_obj).collect())
            .unwrap_or_default()
    }

    /// Decrypts the physical bytes of an encrypted block with the first loaded key
    /// whose MAC verifies.
    fn decrypt(&self, bp: &BlkPtr, raw: &[u8]) -> Result<Vec<u8>, BibFsError> {
        let keys: Vec<Arc<MasterKey>> = self.keys.read().map(|k| k.clone()).unwrap_or_default();
        if keys.is_empty() {
            return Err(BibFsError::Locked(
                "block is protected by ZFS native encryption".into(),
            ));
        }
        for (i, k) in keys.iter().enumerate() {
            if let Some(plain) = k.decrypt_block(bp, raw)? {
                if i > 0 {
                    // Most reads come from one dataset at a time: try this key first.
                    if let Ok(mut all) = self.keys.write() {
                        if let Some(pos) = all.iter().position(|x| Arc::ptr_eq(x, k)) {
                            let hit = all.remove(pos);
                            all.insert(0, hit);
                        }
                    }
                }
                return Ok(plain);
            }
        }
        Err(BibFsError::Locked(
            "block is protected by ZFS native encryption and no unlocked dataset key \
             authenticates it"
                .into(),
        ))
    }

    /// Checks the MAC of an authenticated (unencrypted object type) level-0 block of an
    /// encrypted dataset. Such blocks are only reached through dnodes that a loaded key
    /// decrypted, so one of the loaded keys must authenticate them.
    fn authenticate(&self, bp: &BlkPtr, raw: &[u8]) -> Result<(), BibFsError> {
        let keys: Vec<Arc<MasterKey>> = self.keys.read().map(|k| k.clone()).unwrap_or_default();
        if keys.is_empty() || keys.iter().any(|k| k.block_mac_ok(bp, raw)) {
            return Ok(());
        }
        Err(corrupt(format!(
            "authenticated block at {:#x} (txg {}) does not match its MAC",
            bp.dva(0).offset,
            bp.phys_birth()
        )))
    }

    /// Reads an object set and, when it belongs to an encrypted dataset whose key (DSL
    /// directory `dir`) is loaded, verifies its MACs. A portable MAC mismatch is an
    /// error; a local MAC mismatch (it covers only the user accounting objects, and
    /// OpenZFS has written wrong ones) is returned as a warning.
    ///
    /// `encrypted` says whether the MOS names the dataset as encrypted (its DSL
    /// directory has a crypto key object). Every object set of such a dataset is
    /// authenticated, so a block pointer with the crypt bit clear is a downgrade to an
    /// unauthenticated (attacker-writable) object set and is refused as `Corrupt`,
    /// before the block is even read.
    pub fn read_objset_verified(
        &self,
        bp: &BlkPtr,
        dir: u64,
        encrypted: bool,
    ) -> Result<(ObjsetPhys, Option<String>), BibFsError> {
        if encrypted && !bp.uses_crypt() {
            return Err(corrupt(format!(
                "object set at {:#x} (txg {}) of an encrypted dataset is not authenticated \
                 (crypt bit clear)",
                bp.dva(0).offset,
                bp.phys_birth()
            )));
        }
        let b = self.read_bp(bp)?;
        let os =
            ObjsetPhys::parse(&b.data, b.endian).ok_or_else(|| corrupt("malformed object set"))?;
        if !bp.uses_crypt() {
            return Ok((os, None));
        }
        let key = self
            .keys
            .read()
            .ok()
            .and_then(|k| k.iter().find(|k| k.dir_obj == dir).cloned());
        let Some(key) = key else {
            if encrypted {
                // Never hand out an encrypted dataset's object set unverified.
                return Err(BibFsError::Unsupported(format!(
                    "object set at {:#x}: the dataset's encryption key is not loaded",
                    bp.dva(0).offset
                )));
            }
            return Ok((os, None));
        };
        match key.objset_macs_ok(&b.data, b.endian) {
            (false, _) => Err(corrupt(format!(
                "object set at {:#x} (txg {}) does not match its portable MAC",
                bp.dva(0).offset,
                bp.phys_birth()
            ))),
            (true, false) => Ok((
                os,
                Some(format!(
                    "object set at {:#x} (txg {}): user accounting MAC mismatch (ignored)",
                    bp.dva(0).offset,
                    bp.phys_birth()
                )),
            )),
            (true, true) => Ok((os, None)),
        }
    }

    fn cache_get(&self, key: BlkPtr) -> Option<Block> {
        self.cache.lock().ok()?.map.get(&key).cloned()
    }

    fn cache_put(&self, key: BlkPtr, b: &Block) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        if c.map.contains_key(&key) {
            return;
        }
        c.bytes += b.data.len();
        c.map.insert(key, b.clone());
        c.order.push_back(key);
        while c.bytes > CACHE_BYTES {
            let Some(old) = c.order.pop_front() else {
                break;
            };
            if let Some(v) = c.map.remove(&old) {
                c.bytes = c.bytes.saturating_sub(v.data.len());
            }
        }
    }

    /// Reads, verifies and decompresses the block `bp` points to.
    pub fn read_bp(&self, bp: &BlkPtr) -> Result<Block, BibFsError> {
        let lsize = bp.lsize();
        if lsize > MAX_BLOCK {
            return Err(BibFsError::LimitExceeded(format!("block of {lsize} bytes")));
        }
        let lsize_us = usize::try_from(lsize).map_err(|_| corrupt("block size"))?;
        if bp.is_embedded() {
            if bp.embedded_type() != 0 {
                return Err(BibFsError::Unsupported(format!(
                    "embedded block type {}",
                    bp.embedded_type()
                )));
            }
            let data = compress::decompress(bp.compress(), &bp.embedded_payload(), lsize_us)
                .map_err(corrupt)?;
            return Ok(Block {
                data: Arc::new(data),
                endian: bp.byteorder(),
            });
        }
        if bp.is_hole() {
            return Ok(Block {
                data: Arc::new(vec![0; lsize_us]),
                endian: bp.byteorder(),
            });
        }
        let d0 = bp.dva(0);
        let key = *bp;
        if let Some(b) = self.cache_get(key) {
            return Ok(b);
        }
        let mut raw = self.read_physical(bp, 0)?;
        if crypt::bp_is_encrypted(bp) {
            raw = self.decrypt(bp, &raw)?;
        } else if crypt::bp_is_authenticated(bp) && bp.typ() != crate::dnode::ot::OBJSET {
            self.authenticate(bp, &raw)?;
        }
        let data = compress::decompress(bp.compress(), &raw, lsize_us).map_err(corrupt)?;
        if bp.uses_crypt() && bp.level() > 0 && !crypt::indirect_mac_ok(bp, &data) {
            return Err(corrupt(format!(
                "indirect block at {:#x} (txg {}) does not match its MAC",
                d0.offset,
                bp.phys_birth()
            )));
        }
        let b = Block {
            data: Arc::new(data),
            endian: bp.byteorder(),
        };
        self.cache_put(key, &b);
        Ok(b)
    }

    /// Reads the physical (still compressed) bytes of `bp`, trying every DVA until one
    /// passes its checksum (with automatic mirror failover and RAID-Z reconstruction).
    pub fn read_physical(&self, bp: &BlkPtr, depth: u32) -> Result<Vec<u8>, BibFsError> {
        let psize = bp.psize();
        if psize > MAX_BLOCK {
            return Err(BibFsError::LimitExceeded(format!("block of {psize} bytes")));
        }
        let verify_bp = |raw: &[u8]| -> Verify {
            // Blocks of encrypted datasets keep a MAC in checksum words 2 and 3 (object
            // sets carry theirs inside the block).
            if bp.uses_crypt() && bp.typ() != crate::dnode::ot::OBJSET {
                crypt::verify_crypt_checksum(bp, raw)
            } else {
                checksum::verify(bp.checksum(), raw, bp.byteorder(), &bp.cksum(), false)
            }
        };
        let mut last_err = corrupt("block pointer has no DVA");
        for i in 0..crypt::dva_count(bp) {
            let dva = bp.dva(i);
            if dva.is_empty() {
                continue;
            }
            let res = if dva.gang {
                self.read_gang(bp, i, depth)
                    .and_then(|raw| match verify_bp(&raw) {
                        Verify::Ok | Verify::Unchecked => Ok(raw),
                        Verify::Mismatch => Err(corrupt(format!(
                            "{} checksum mismatch at DVA {i} (offset {:#x}, txg {})",
                            checksum::name(bp.checksum()),
                            dva.offset,
                            bp.phys_birth()
                        ))),
                    })
            } else {
                self.topology
                    .read_verified(&dva, psize, &verify_bp)
                    .map_err(|e| match e {
                        BibFsError::Corrupt(msg) if msg.contains("checksum mismatch") => {
                            corrupt(format!(
                                "{} checksum mismatch at DVA {i} (offset {:#x}, txg {})",
                                checksum::name(bp.checksum()),
                                dva.offset,
                                bp.phys_birth()
                            ))
                        }
                        other => other,
                    })
            };
            match res {
                Ok(raw) => return Ok(raw),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn read_gang(&self, bp: &BlkPtr, i: usize, depth: u32) -> Result<Vec<u8>, BibFsError> {
        if depth >= MAX_GANG_DEPTH {
            return Err(BibFsError::LimitExceeded(
                "gang blocks nested too deeply".into(),
            ));
        }
        let dva = bp.dva(i);
        let id = bp.dva(0);
        let verifier = [id.vdev, id.offset, bp.phys_birth(), 0];
        let hdr = self
            .topology
            .read_verified(&dva, GANG_HEADER_SIZE as u64, &|raw| {
                if verify_embedded(raw, &verifier).is_some() {
                    Verify::Ok
                } else {
                    Verify::Mismatch
                }
            })?;
        let e = verify_embedded(&hdr, &verifier).ok_or_else(|| {
            corrupt(format!(
                "gang header at {:#x} fails its checksum",
                dva.offset
            ))
        })?;
        let psize = usize::try_from(bp.psize()).map_err(|_| corrupt("block size"))?;
        let mut out = Vec::with_capacity(psize);
        for k in 0..3 {
            let child = BlkPtr::parse(
                hdr.get(k * BLKPTR_SIZE..(k + 1) * BLKPTR_SIZE)
                    .unwrap_or_default(),
                e,
            );
            if child.is_hole() || out.len() >= psize {
                continue;
            }
            let part = self.read_physical(&child, depth + 1)?;
            let part = compress::decompress(
                child.compress(),
                &part,
                usize::try_from(child.lsize()).unwrap_or(0),
            )
            .map_err(corrupt)?;
            out.extend_from_slice(&part);
        }
        if out.len() < psize {
            return Err(corrupt("gang block is shorter than its physical size"));
        }
        out.truncate(psize);
        Ok(out)
    }

    /// Reads and parses an object set.
    pub fn read_objset(&self, bp: &BlkPtr) -> Result<ObjsetPhys, BibFsError> {
        let b = self.read_bp(bp)?;
        ObjsetPhys::parse(&b.data, b.endian).ok_or_else(|| corrupt("malformed object set"))
    }

    /// Reads level-0 block `blkid` of `dn` (`None` for holes and blocks past the end).
    pub fn read_object_block(&self, dn: &Dnode, blkid: u64) -> Result<Option<Block>, BibFsError> {
        match self.object_l0_bp(dn, blkid)? {
            Some(bp) if !bp.is_hole() => Ok(Some(self.read_bp(&bp)?)),
            _ => Ok(None),
        }
    }

    /// The level-0 block pointer of block `blkid` of `dn`.
    pub fn object_l0_bp(&self, dn: &Dnode, blkid: u64) -> Result<Option<BlkPtr>, BibFsError> {
        if blkid > dn.maxblkid {
            return Ok(None);
        }
        let nlevels = u32::from(dn.nlevels);
        let epbs = epbs(dn)?;
        let top_shift = epbs.saturating_mul(nlevels - 1);
        let top = if top_shift >= 64 {
            0
        } else {
            blkid >> top_shift
        };
        let Some(mut bp) = usize::try_from(top)
            .ok()
            .and_then(|t| dn.blkptr.get(t))
            .copied()
        else {
            return Ok(None);
        };
        for level in (0..nlevels - 1).rev() {
            if bp.is_hole() {
                return Ok(None);
            }
            let b = self.read_bp(&bp)?;
            let shift = epbs * level;
            let idx = if shift >= 64 {
                0
            } else {
                (blkid >> shift) & ((1u64 << epbs) - 1)
            };
            let off = usize::try_from(idx).map_err(|_| corrupt("index"))? * BLKPTR_SIZE;
            let Some(raw) = b.data.get(off..off + BLKPTR_SIZE) else {
                return Ok(None);
            };
            bp = BlkPtr::parse(raw, b.endian);
        }
        Ok(Some(bp))
    }

    /// Reads `len` bytes of object `dn` at byte `offset` (holes read as zeros).
    pub fn read_object(&self, dn: &Dnode, offset: u64, len: usize) -> Result<Vec<u8>, BibFsError> {
        let bs = dn.data_block_size();
        if bs == 0 {
            return Err(corrupt("object with zero block size"));
        }
        let mut out = vec![0u8; len];
        let end = offset.saturating_add(len as u64);
        let mut pos = offset;
        while pos < end {
            let blkid = pos / bs;
            let in_blk = pos % bs;
            let take = (bs - in_blk).min(end - pos);
            if let Some(b) = self.read_object_block(dn, blkid)? {
                let s = usize::try_from(in_blk).unwrap_or(usize::MAX);
                let n = usize::try_from(take).unwrap_or(0);
                let d = usize::try_from(pos - offset).unwrap_or(usize::MAX);
                if let (Some(src), Some(dst)) = (
                    b.data.get(s..s.saturating_add(n)),
                    out.get_mut(d..d.saturating_add(n)),
                ) {
                    dst.copy_from_slice(src);
                }
            }
            pos += take;
        }
        Ok(out)
    }

    /// Visits every level-0 block pointer of `dn` in block order (holes included only
    /// as missing ids). Unreadable indirect blocks are reported through `damaged` and
    /// skipped. Returns `false` when `stop` asked to stop.
    pub fn walk_l0(
        &self,
        dn: &Dnode,
        stop: &dyn Fn() -> bool,
        visit: &mut dyn FnMut(u64, &BlkPtr),
        damaged: &mut dyn FnMut(u64, u64, String),
    ) -> Result<bool, BibFsError> {
        self.walk_l0_filtered(dn, stop, None, None, visit, damaged)
    }

    /// Like [`walk_l0`](Self::walk_l0), with optional CoW Merkle-tree pruning: any
    /// indirect or L0 block pointer present in `skip_bps` is skipped without reading or
    /// descending; `on_bp` records every visited non-hole block pointer.
    pub(crate) fn walk_l0_filtered(
        &self,
        dn: &Dnode,
        stop: &dyn Fn() -> bool,
        skip_bps: Option<&HashSet<BlkPtr>>,
        mut on_bp: Option<&mut dyn FnMut(&BlkPtr)>,
        visit: &mut dyn FnMut(u64, &BlkPtr),
        damaged: &mut dyn FnMut(u64, u64, String),
    ) -> Result<bool, BibFsError> {
        let epbs = epbs(dn)?;
        let nlevels = u32::from(dn.nlevels);
        let span_shift = epbs.saturating_mul(nlevels - 1);
        let mut budget = MAX_WALK_BLOCKS;
        for (i, bp) in dn.blkptr.iter().enumerate() {
            let base = if span_shift >= 64 {
                0
            } else {
                (i as u64) << span_shift
            };
            if base > dn.maxblkid && i > 0 {
                break;
            }
            if !walk_rec(
                &|b: &BlkPtr| self.read_bp(b),
                dn,
                bp,
                nlevels - 1,
                base,
                epbs,
                stop,
                skip_bps,
                &mut on_bp,
                visit,
                damaged,
                &mut budget,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Dnodes per block of a meta dnode.
    fn dnodes_per_block(meta: &Dnode) -> Result<u64, BibFsError> {
        let per = meta.data_block_size() / DNODE_SIZE as u64;
        if per == 0 {
            return Err(corrupt("meta dnode block size is smaller than a dnode"));
        }
        Ok(per)
    }

    /// Looks up object `obj` in the object set whose meta dnode is `meta`.
    pub fn dnode(&self, meta: &Dnode, obj: u64) -> Result<Option<Dnode>, BibFsError> {
        let per = Self::dnodes_per_block(meta)?;
        let Some(b) = self.read_object_block(meta, obj / per)? else {
            return Ok(None);
        };
        let off = usize::try_from((obj % per) * DNODE_SIZE as u64).map_err(|_| corrupt("dnode"))?;
        Ok(b.data.get(off..).and_then(|s| Dnode::parse(s, b.endian)))
    }

    /// Visits every allocated dnode of an object set (`(object number, dnode)`), block
    /// by block. Returns `false` when `stop` asked to stop.
    pub fn for_each_dnode(
        &self,
        meta: &Dnode,
        stop: &dyn Fn() -> bool,
        visit: &mut dyn FnMut(u64, Dnode),
        damaged: &mut dyn FnMut(u64, u64, String),
    ) -> Result<bool, BibFsError> {
        self.for_each_dnode_pruned(meta, stop, None, None, visit, damaged)
    }

    /// Like [`for_each_dnode`](Self::for_each_dnode), pruning unchanged `meta_dnode`
    /// subtrees whose `BlkPtr` appears in `skip_bps` and optionally recording visited
    /// `BlkPtr`s into `on_bp`.
    pub(crate) fn for_each_dnode_pruned(
        &self,
        meta: &Dnode,
        stop: &dyn Fn() -> bool,
        skip_bps: Option<&HashSet<BlkPtr>>,
        on_bp: Option<&mut dyn FnMut(&BlkPtr)>,
        visit: &mut dyn FnMut(u64, Dnode),
        damaged: &mut dyn FnMut(u64, u64, String),
    ) -> Result<bool, BibFsError> {
        let per = Self::dnodes_per_block(meta)?;
        let mut blocks: Vec<(u64, BlkPtr)> = Vec::new();
        let finished = self.walk_l0_filtered(
            meta,
            stop,
            skip_bps,
            on_bp,
            &mut |id, bp| blocks.push((id, *bp)),
            damaged,
        )?;
        for (blkid, bp) in blocks {
            if stop() {
                return Ok(false);
            }
            let b = match self.read_bp(&bp) {
                Ok(b) => b,
                Err(e) => {
                    damaged(blkid, 1, e.to_string());
                    continue;
                }
            };
            let mut slot = 0usize;
            let n = usize::try_from(per).unwrap_or(0);
            while slot < n {
                let off = slot * DNODE_SIZE;
                let Some(raw) = b.data.get(off..) else {
                    break;
                };
                match Dnode::parse(raw, b.endian) {
                    Some(d) => {
                        let slots = d.slots();
                        if let Some(id) = blkid
                            .checked_mul(per)
                            .and_then(|v| v.checked_add(slot as u64))
                        {
                            visit(id, d);
                        }
                        slot += slots;
                    }
                    None => slot += 1,
                }
            }
        }
        Ok(finished)
    }
}

/// Reads a block pointer's contents.
type ReadBp<'a> = dyn Fn(&BlkPtr) -> Result<Block, BibFsError> + 'a;

/// Recursive body of [`Pool::walk_l0_filtered`]. `budget` is charged for every
/// non-hole block pointer visited at *any* level (not only level-0 data pointers), so
/// a crafted tree of indirect blocks whose leaves are all holes, or which reference
/// the same indirect block over and over, still terminates after a bounded number of
/// reads.
#[allow(clippy::too_many_arguments)]
fn walk_rec(
    read: &ReadBp<'_>,
    dn: &Dnode,
    bp: &BlkPtr,
    level: u32,
    base: u64,
    epbs: u32,
    stop: &dyn Fn() -> bool,
    skip_bps: Option<&HashSet<BlkPtr>>,
    on_bp: &mut Option<&mut dyn FnMut(&BlkPtr)>,
    visit: &mut dyn FnMut(u64, &BlkPtr),
    damaged: &mut dyn FnMut(u64, u64, String),
    budget: &mut u64,
) -> Result<bool, BibFsError> {
    if bp.is_hole() || base > dn.maxblkid {
        return Ok(true);
    }
    if skip_bps.is_some_and(|s| s.contains(bp)) {
        return Ok(true);
    }
    if *budget == 0 {
        return Err(BibFsError::LimitExceeded(
            "object has too many blocks".into(),
        ));
    }
    *budget -= 1;
    if let Some(cb) = on_bp.as_deref_mut() {
        cb(bp);
    }
    if level == 0 {
        visit(base, bp);
        return Ok(true);
    }
    if stop() {
        return Ok(false);
    }
    let shift = epbs * (level - 1);
    let span = if shift >= 64 { u64::MAX } else { 1u64 << shift };
    let b = match read(bp) {
        Ok(b) => b,
        Err(e) => {
            let total = if epbs + shift >= 64 {
                u64::MAX
            } else {
                1u64 << (epbs + shift)
            };
            damaged(base, total, e.to_string());
            return Ok(true);
        }
    };
    for (k, raw) in b.data.as_chunks::<BLKPTR_SIZE>().0.iter().enumerate() {
        let child_base = base.saturating_add((k as u64).saturating_mul(span));
        if child_base > dn.maxblkid {
            break;
        }
        let child = BlkPtr::parse(raw, b.endian);
        if !walk_rec(
            read,
            dn,
            &child,
            level - 1,
            child_base,
            epbs,
            stop,
            skip_bps,
            on_bp,
            visit,
            damaged,
            budget,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// log2 of block pointers per indirect block.
fn epbs(dn: &Dnode) -> Result<u32, BibFsError> {
    if dn.nlevels > 1 && dn.indblkshift < 10 {
        return Err(corrupt(format!("indirect block shift {}", dn.indblkshift)));
    }
    Ok(u32::from(dn.indblkshift.max(7)) - 7)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::blkptr::{BpSpec, Dva};
    use std::cell::Cell;

    /// A 128 KiB indirect-block pointer; `level` is encoded in its DVA offset so the
    /// fake reader below knows what to return.
    fn indirect_bp(level: u64) -> BlkPtr {
        BpSpec {
            dvas: [
                Dva {
                    asize: 1 << 17,
                    offset: (level + 1) << 20,
                    ..Dva::default()
                },
                Dva::default(),
                Dva::default(),
            ],
            lsize: 1 << 17,
            psize: 1 << 17,
            birth: 5,
            ..BpSpec::default()
        }
        .build()
    }

    fn dnode(nlevels: u8, maxblkid: u64) -> Dnode {
        Dnode {
            typ: 19,
            indblkshift: 17,
            nlevels,
            nblkptr: 1,
            bonustype: 0,
            checksum: 0,
            compress: 0,
            flags: 0,
            datablkszsec: 1,
            bonuslen: 0,
            extra_slots: 0,
            maxblkid,
            used: 0,
            blkptr: vec![indirect_bp(u64::from(nlevels) - 1)],
            bonus: Vec::new(),
            spill: None,
            endian: Endian::Little,
        }
    }

    /// Every indirect block holds 1024 pointers to the *same* lower-level indirect
    /// block, and every level-1 block is all holes: no level-0 pointer is ever
    /// charged, so without a per-visit budget the walk would read ~1024^4 blocks.
    #[test]
    fn hole_fanout_tree_is_bounded_by_budget() {
        let levels = 5u8;
        let dn = dnode(levels, u64::MAX);
        let reads = Cell::new(0u64);
        let read = |b: &BlkPtr| -> Result<Block, BibFsError> {
            reads.set(reads.get() + 1);
            let level = (b.dva(0).offset >> 20) - 1;
            let data: Vec<u8> = if level <= 1 {
                vec![0u8; 1 << 17]
            } else {
                let child = indirect_bp(level - 1).encode(Endian::Little);
                (0..1024).flat_map(|_| child).collect()
            };
            Ok(Block {
                data: Arc::new(data),
                endian: Endian::Little,
            })
        };
        let mut budget = 10_000u64;
        let mut visited = 0u64;
        let r = walk_rec(
            &read,
            &dn,
            &dn.blkptr[0],
            u32::from(levels) - 1,
            0,
            epbs(&dn).unwrap(),
            &|| false,
            None,
            &mut None,
            &mut |_, _| visited += 1,
            &mut |_, _, _| {},
            &mut budget,
        );
        assert!(matches!(r, Err(BibFsError::LimitExceeded(_))), "{r:?}");
        assert!(reads.get() <= 10_000, "{} reads", reads.get());
        assert_eq!(visited, 0);
        assert_eq!(budget, 0);
    }

    #[test]
    fn budget_counts_indirect_and_data_pointers() {
        // One indirect block with three data pointers: 1 + 3 charges.
        let bp = indirect_bp(0);
        let mut block = vec![0u8; 1 << 17];
        for k in 0..3 {
            block[k * BLKPTR_SIZE..(k + 1) * BLKPTR_SIZE]
                .copy_from_slice(&bp.encode(Endian::Little));
        }
        let dn = dnode(2, 10);
        let read = |_: &BlkPtr| -> Result<Block, BibFsError> {
            Ok(Block {
                data: Arc::new(block.clone()),
                endian: Endian::Little,
            })
        };
        let mut budget = 100u64;
        let mut ids = Vec::new();
        let ok = walk_rec(
            &read,
            &dn,
            &dn.blkptr[0],
            1,
            0,
            epbs(&dn).unwrap(),
            &|| false,
            None,
            &mut None,
            &mut |id, _| ids.push(id),
            &mut |_, _, _| {},
            &mut budget,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(ids, vec![0, 1, 2]);
        assert_eq!(budget, 96);
    }
}
