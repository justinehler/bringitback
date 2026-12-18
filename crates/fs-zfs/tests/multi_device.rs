//! End-to-end integration tests for multi-device / multi-vdev ZFS pools:
//!
//! - 2-vdev striped pool (blocks spread across vdev 0 and vdev 1)
//! - 2-way mirrored vdev (healthy, 1 disk missing, silent bitrot failover, cross-disk
//!   label fallback and uberblock TXG selection/rollback)
//! - 3-disk RAID-Z1 (healthy, 1 disk missing, 1 disk silently bitrotted, 1 MiB swap)
//! - 4-disk RAID-Z2 (healthy, 1 missing, all 2-missing pairs via GF(2^8) P+Q,
//!   1 missing + 1 bitrotted)
//! - 5-disk RAID-Z3 (healthy, all 3-missing triples via GF(2^8) P+Q+R, 2 missing + 1 bitrotted)
//! - Heterogeneous multi-vdev pool (`vdev 0` mirror + `vdev 1` RAID-Z1) via
//!   `ZfsDriver::open_multi` and `DriverRegistry::open_multi_best`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bib_fs::{
    BibFsError, BlockDevice, DriverRegistry, FilesystemDriver, FsEntry, MountedFs, ScanEvent,
    ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;

use fs_zfs::blkptr::{BlkPtr, BpSpec, Dva, VDEV_LABEL_START};
use fs_zfs::bytes::{put, Endian};
use fs_zfs::checksum::{self, kind as ck};
use fs_zfs::compress::kind as cz;
use fs_zfs::dnode::{ost, ot, Dnode, ObjsetPhys, DNODE_SIZE};
use fs_zfs::label::{self, Uberblock, LABEL_SIZE, UB_RING_OFFSET};
use fs_zfs::nvlist::{NvList, NvValue};
use fs_zfs::pool::Pool;
use fs_zfs::sa::{self, Ts, Znode};
use fs_zfs::vdev::{raidz_generate_parity, raidz_map, RaidzCol};
use fs_zfs::zap;
use fs_zfs::ZfsDriver;

const DISK_LEN: u64 = 10 << 20; // 10 MiB per member disk
const POOL_GUID: u64 = 0xCAFE_BABE_1234_5678;
const BASE_TIME: u64 = 1_710_000_000;
const ROOT_OBJ: u64 = 34;

/// Top-level vdev layout specification for the synthetic multi-disk pool builder.
#[derive(Debug, Clone)]
enum TopSpec {
    Disk {
        guid: u64,
        ashift: u64,
    },
    Mirror {
        top_guid: u64,
        leaf_guids: Vec<u64>,
        ashift: u64,
    },
    RaidZ {
        top_guid: u64,
        leaf_guids: Vec<u64>,
        nparity: u64,
        ashift: u64,
    },
}

impl TopSpec {
    fn ashift(&self) -> u64 {
        match *self {
            TopSpec::Disk { ashift, .. }
            | TopSpec::Mirror { ashift, .. }
            | TopSpec::RaidZ { ashift, .. } => ashift,
        }
    }

    fn leaf_count(&self) -> usize {
        match self {
            TopSpec::Disk { .. } => 1,
            TopSpec::Mirror { leaf_guids, .. } | TopSpec::RaidZ { leaf_guids, .. } => {
                leaf_guids.len()
            }
        }
    }

    fn leaf_guids(&self) -> Vec<u64> {
        match self {
            TopSpec::Disk { guid, .. } => vec![*guid],
            TopSpec::Mirror { leaf_guids, .. } | TopSpec::RaidZ { leaf_guids, .. } => {
                leaf_guids.clone()
            }
        }
    }

    fn top_guid(&self) -> u64 {
        match *self {
            TopSpec::Disk { guid, .. } => guid,
            TopSpec::Mirror { top_guid, .. } | TopSpec::RaidZ { top_guid, .. } => top_guid,
        }
    }

    fn vdev_tree(&self, top_id: u64) -> NvList {
        match self {
            TopSpec::Disk { guid, ashift } => NvList::default()
                .with("type", NvValue::Str("disk".into()))
                .with("id", NvValue::U64(top_id))
                .with("guid", NvValue::U64(*guid))
                .with("path", NvValue::Str(format!("/dev/vdev{top_id}d0")))
                .with("ashift", NvValue::U64(*ashift))
                .with(
                    "asize",
                    NvValue::U64(DISK_LEN - VDEV_LABEL_START - 2 * LABEL_SIZE),
                ),
            TopSpec::Mirror {
                top_guid,
                leaf_guids,
                ashift,
            } => {
                let kids: Vec<NvList> = leaf_guids
                    .iter()
                    .enumerate()
                    .map(|(i, &g)| {
                        NvList::default()
                            .with("type", NvValue::Str("disk".into()))
                            .with("id", NvValue::U64(i as u64))
                            .with("guid", NvValue::U64(g))
                            .with("path", NvValue::Str(format!("/dev/vdev{top_id}m{i}")))
                    })
                    .collect();
                NvList::default()
                    .with("type", NvValue::Str("mirror".into()))
                    .with("id", NvValue::U64(top_id))
                    .with("guid", NvValue::U64(*top_guid))
                    .with("ashift", NvValue::U64(*ashift))
                    .with(
                        "asize",
                        NvValue::U64(DISK_LEN - VDEV_LABEL_START - 2 * LABEL_SIZE),
                    )
                    .with("children", NvValue::ListArray(kids))
            }
            TopSpec::RaidZ {
                top_guid,
                leaf_guids,
                nparity,
                ashift,
            } => {
                let kids: Vec<NvList> = leaf_guids
                    .iter()
                    .enumerate()
                    .map(|(i, &g)| {
                        NvList::default()
                            .with("type", NvValue::Str("disk".into()))
                            .with("id", NvValue::U64(i as u64))
                            .with("guid", NvValue::U64(g))
                            .with("path", NvValue::Str(format!("/dev/vdev{top_id}rz{i}")))
                    })
                    .collect();
                NvList::default()
                    .with("type", NvValue::Str("raidz".into()))
                    .with("id", NvValue::U64(top_id))
                    .with("guid", NvValue::U64(*top_guid))
                    .with("ashift", NvValue::U64(*ashift))
                    .with("nparity", NvValue::U64(*nparity))
                    .with(
                        "asize",
                        NvValue::U64(DISK_LEN - VDEV_LABEL_START - 2 * LABEL_SIZE),
                    )
                    .with("children", NvValue::ListArray(kids))
            }
        }
    }
}

struct TopDisks {
    spec: TopSpec,
    images: Vec<Vec<u8>>,
    next_off: u64,
}

impl TopDisks {
    fn new(spec: TopSpec) -> Self {
        let images = vec![vec![0u8; DISK_LEN as usize]; spec.leaf_count()];
        Self {
            spec,
            images,
            next_off: 0,
        }
    }

    /// Allocates and writes `phys` on this top-level vdev (applying mirror replication
    /// or OpenZFS RAID-Z striping + parity generation), returning `(offset, asize)`.
    fn write_block(&mut self, phys: &[u8]) -> (u64, u64) {
        let ashift = self.spec.ashift();
        let unit = 1u64 << ashift;
        let off = self.next_off;
        match &self.spec {
            TopSpec::Disk { .. } => {
                let asize = (phys.len() as u64).div_ceil(unit) * unit;
                let at = (VDEV_LABEL_START + off) as usize;
                self.images[0][at..at + phys.len()].copy_from_slice(phys);
                self.next_off += asize;
                (off, asize)
            }
            TopSpec::Mirror { .. } => {
                let asize = (phys.len() as u64).div_ceil(unit) * unit;
                let at = (VDEV_LABEL_START + off) as usize;
                for img in &mut self.images {
                    img[at..at + phys.len()].copy_from_slice(phys);
                }
                self.next_off += asize;
                (off, asize)
            }
            TopSpec::RaidZ { nparity, .. } => {
                let dcols = self.images.len() as u64;
                let np = *nparity as usize;
                let padded_len = (phys.len() as u64).div_ceil(unit) * unit;
                let mut padded = phys.to_vec();
                padded.resize(padded_len as usize, 0);

                let cols = raidz_map(off, phys.len() as u64, dcols, *nparity, ashift);
                let active: Vec<RaidzCol> = cols.into_iter().filter(|c| c.size > 0).collect();

                let mut data_slices: Vec<&[u8]> = Vec::new();
                let mut pos = 0usize;
                for c in &active[np..] {
                    let sz = c.size as usize;
                    data_slices.push(&padded[pos..pos + sz]);
                    pos += sz;
                }
                let parity_bufs = raidz_generate_parity(&data_slices, np);
                for (p_idx, pbuf) in parity_bufs.iter().enumerate() {
                    let c = active[p_idx];
                    let at = (VDEV_LABEL_START + c.offset) as usize;
                    self.images[c.child as usize][at..at + pbuf.len()].copy_from_slice(pbuf);
                }
                for (d_idx, dbuf) in data_slices.iter().enumerate() {
                    let c = active[np + d_idx];
                    let at = (VDEV_LABEL_START + c.offset) as usize;
                    self.images[c.child as usize][at..at + dbuf.len()].copy_from_slice(dbuf);
                }
                // Advance next_off by allocated stripe sectors rounded up to a multiple of
                // `nparity + 1` (matches OpenZFS `vdev_raidz_asize`).
                let s = (phys.len() as u64).div_ceil(unit);
                let data_cols = dcols - *nparity;
                let q = s / data_cols;
                let r = s - q * data_cols;
                let tot = s + *nparity * (q + u64::from(r > 0));
                let alloc_sectors = tot.div_ceil(*nparity + 1) * (*nparity + 1);
                let asize = alloc_sectors << ashift;
                self.next_off += asize;
                (off, asize)
            }
        }
    }
}

/// One file to commit into a synthetic multi-device pool.
struct TestFile<'a> {
    name: &'a str,
    data: Vec<u8>,
    bs: usize,
    forced_vdev: Option<usize>,
    cksum: u8,
}

impl<'a> TestFile<'a> {
    fn new(name: &'a str, data: Vec<u8>, bs: usize, forced_vdev: Option<usize>, cksum: u8) -> Self {
        Self {
            name,
            data,
            bs,
            forced_vdev,
            cksum,
        }
    }
}

/// Minimal synthetic multi-vdev ZFS pool builder.
struct MultiPoolBuilder {
    vdevs: Vec<TopDisks>,
    txg: u64,
    rr_vdev: usize,
    ubs: Vec<Uberblock>,
    /// Recorded file block pointers by path (for targeted corruption tests).
    file_bps: HashMap<String, Vec<BlkPtr>>,
    /// Recorded metadata block pointers (for targeted metadata corruption tests).
    meta_bps: Vec<BlkPtr>,
}

impl MultiPoolBuilder {
    fn new(specs: Vec<TopSpec>) -> Self {
        let vdevs = specs.into_iter().map(TopDisks::new).collect();
        Self {
            vdevs,
            txg: 10,
            rr_vdev: 0,
            ubs: Vec::new(),
            file_bps: HashMap::new(),
            meta_bps: Vec::new(),
        }
    }

    fn next_vdev(&mut self) -> usize {
        let id = self.rr_vdev % self.vdevs.len();
        self.rr_vdev += 1;
        id
    }

    fn write_bp_on(&mut self, vdev_id: usize, logical: &[u8], typ: u8, cksum: u8) -> BlkPtr {
        let mut phys = logical.to_vec();
        let pad = phys.len().div_ceil(512).max(1) * 512;
        phys.resize(pad, 0);
        let (off, asize) = self.vdevs[vdev_id].write_block(&phys);
        let bp = BpSpec {
            dvas: [
                Dva {
                    vdev: vdev_id as u64,
                    grid: 0,
                    asize,
                    offset: off,
                    gang: false,
                },
                Dva::default(),
                Dva::default(),
            ],
            lsize: phys.len() as u64,
            psize: phys.len() as u64,
            compress: cz::OFF,
            checksum: cksum,
            typ,
            level: 0,
            endian: Endian::Little,
            birth: self.txg,
            fill: 1,
            cksum: checksum::compute(cksum, &phys, Endian::Little).unwrap(),
        }
        .build();
        if typ != ot::PLAIN_FILE_CONTENTS {
            self.meta_bps.push(bp);
        }
        bp
    }

    fn dnode_single_bp(bp: BlkPtr, typ: u8, bs: usize, bonus: Vec<u8>, bonustype: u8) -> Dnode {
        Dnode {
            typ,
            indblkshift: 14,
            nlevels: 1,
            nblkptr: 1,
            bonustype,
            checksum: ck::FLETCHER_4,
            compress: cz::OFF,
            flags: 1,
            datablkszsec: (bs / 512) as u16,
            bonuslen: bonus.len() as u16,
            extra_slots: 0,
            maxblkid: 0,
            used: bs as u64,
            blkptr: vec![bp],
            bonus,
            spill: None,
            endian: Endian::Little,
        }
    }

    fn write_mzap(&mut self, vdev_id: usize, typ: u8, entries: &[(&str, u64)]) -> Dnode {
        let raw = zap::encode::micro(entries, 512, Endian::Little);
        let bp = self.write_bp_on(vdev_id, &raw, typ, ck::FLETCHER_4);
        Self::dnode_single_bp(bp, typ, raw.len(), Vec::new(), 0)
    }

    fn write_objset(
        &mut self,
        vdev_id: usize,
        os_type: u64,
        dnodes: &BTreeMap<u64, Dnode>,
    ) -> BlkPtr {
        let bs = 16384usize;
        let per = (bs / DNODE_SIZE) as u64;
        let max_obj = dnodes.keys().copied().max().unwrap_or(0);
        let num_blocks = (max_obj / per) + 1;
        let mut l0 = Vec::new();
        for b in 0..num_blocks {
            let mut blk = vec![0u8; bs];
            for s in 0..per {
                let obj = b * per + s;
                if let Some(dn) = dnodes.get(&obj) {
                    let raw = dn.encode();
                    let at = (s as usize) * DNODE_SIZE;
                    blk[at..at + raw.len()].copy_from_slice(&raw);
                }
            }
            l0.push(self.write_bp_on(vdev_id, &blk, ot::DNODE, ck::FLETCHER_4));
        }
        assert!(
            l0.len() <= 3,
            "keep synthetic meta dnode <= 3 direct blocks"
        );
        let maxblkid = (l0.len().saturating_sub(1)) as u64;
        let mut blkptr = l0;
        let nblkptr = blkptr.len() as u8;
        blkptr.resize(3, BlkPtr::hole());
        let meta_dnode = Dnode {
            typ: ot::DNODE,
            indblkshift: 14,
            nlevels: 1,
            nblkptr,
            bonustype: 0,
            checksum: ck::FLETCHER_4,
            compress: cz::OFF,
            flags: 1,
            datablkszsec: (bs / 512) as u16,
            bonuslen: 0,
            extra_slots: 0,
            maxblkid,
            used: (num_blocks * bs as u64),
            blkptr,
            bonus: Vec::new(),
            spill: None,
            endian: Endian::Little,
        };
        let os = ObjsetPhys {
            meta_dnode,
            os_type,
            flags: 0,
            has_mac: false,
        };
        let os_buf = os.encode();
        self.write_bp_on(vdev_id, &os_buf, ot::OBJSET, ck::FLETCHER_4)
    }

    fn znode_bonus(mode: u64, size: u64, parent: u64, gen: u64) -> Vec<u8> {
        let z = Znode {
            mode,
            size,
            parent,
            links: 1,
            uid: 0,
            gid: 0,
            gen,
            flags: 0,
            atime: Ts {
                sec: BASE_TIME,
                nsec: 0,
            },
            mtime: Ts {
                sec: BASE_TIME,
                nsec: 0,
            },
            ctime: Ts {
                sec: BASE_TIME,
                nsec: 0,
            },
            crtime: Ts {
                sec: BASE_TIME,
                nsec: 0,
            },
            symlink: None,
            sa: false,
            ..Znode::default()
        };
        sa::encode::znode_bonus(&z, Endian::Little)
    }

    /// Commits a transaction group holding `files`.
    fn commit_files(&mut self, txg: u64, files: &[TestFile<'_>]) -> Uberblock {
        self.txg = txg;
        let mut zpl_dnodes: BTreeMap<u64, Dnode> = BTreeMap::new();
        let mut dir_entries: Vec<(&str, u64)> = Vec::new();

        for (obj, file) in (ROOT_OBJ + 1..).zip(files.iter()) {
            let TestFile {
                name,
                data,
                bs,
                forced_vdev,
                cksum,
            } = file;
            let mut l0: Vec<BlkPtr> = Vec::new();
            for chunk in data.chunks(*bs) {
                let mut blk = chunk.to_vec();
                blk.resize(*bs, 0);
                let vid = forced_vdev.unwrap_or_else(|| self.next_vdev());
                l0.push(self.write_bp_on(vid, &blk, ot::PLAIN_FILE_CONTENTS, *cksum));
            }
            if l0.is_empty() {
                l0.push(BlkPtr::hole());
            }
            self.file_bps.insert(format!("/tank/{name}"), l0.clone());
            // Legacy ZNODE bonus is 264 bytes, leaving room for nblkptr = 1 in a 512-byte dnode.
            let (nlevels, blkptr) = if l0.len() <= 1 {
                (1u8, l0.clone())
            } else {
                let mut ind = vec![0u8; 16384];
                for (i, bp) in l0.iter().enumerate() {
                    put(&mut ind, i * 128, &bp.encode(Endian::Little));
                }
                let vid = forced_vdev.unwrap_or_else(|| self.next_vdev());
                let mut ibp = self.write_bp_on(vid, &ind, ot::PLAIN_FILE_CONTENTS, ck::FLETCHER_4);
                ibp.words[6] |= 1u64 << 56; // level = 1
                (2u8, vec![ibp])
            };
            let bonus = Self::znode_bonus(sa::S_IFREG | 0o644, data.len() as u64, ROOT_OBJ, txg);
            let dn = Dnode {
                typ: ot::PLAIN_FILE_CONTENTS,
                indblkshift: 14,
                nlevels,
                nblkptr: 1,
                bonustype: ot::ZNODE,
                checksum: *cksum,
                compress: cz::OFF,
                flags: 1,
                datablkszsec: (*bs / 512) as u16,
                bonuslen: bonus.len() as u16,
                extra_slots: 0,
                maxblkid: l0.len().saturating_sub(1) as u64,
                used: (l0.len() * *bs) as u64,
                blkptr,
                bonus,
                spill: None,
                endian: Endian::Little,
            };
            zpl_dnodes.insert(obj, dn);
            dir_entries.push((name, (8u64 << 60) | obj)); // DT_REG
        }

        // Root directory ZAP + ZPL master node.
        let root_vid = 0;
        let mut root_dn = self.write_mzap(root_vid, ot::DIRECTORY_CONTENTS, &dir_entries);
        root_dn.bonustype = ot::ZNODE;
        root_dn.bonus = Self::znode_bonus(sa::S_IFDIR | 0o755, 2, ROOT_OBJ, txg);
        root_dn.bonuslen = root_dn.bonus.len() as u16;
        zpl_dnodes.insert(ROOT_OBJ, root_dn);

        let master = self.write_mzap(
            root_vid,
            ot::MASTER_NODE,
            &[("ROOT", ROOT_OBJ), ("VERSION", 5)],
        );
        zpl_dnodes.insert(1, master);

        let zpl_os_bp = self.write_objset(root_vid, ost::ZFS, &zpl_dnodes);

        // MOS: object directory (1), root DSL dir (6), root children ZAP (7), head dataset (8), snaps ZAP (9).
        let mut mos_dnodes: BTreeMap<u64, Dnode> = BTreeMap::new();
        mos_dnodes.insert(
            1,
            self.write_mzap(root_vid, ot::OBJECT_DIRECTORY, &[("root_dataset", 6)]),
        );
        // dsl_dir_phys_t (256 bytes): head_dataset_obj at 8, child_dir_zapobj at 32.
        let mut dd = vec![0u8; 256];
        put(&mut dd, 0, &Endian::Little.put_u64(BASE_TIME));
        put(&mut dd, 8, &Endian::Little.put_u64(8)); // head_dataset_obj
        put(&mut dd, 32, &Endian::Little.put_u64(7)); // child_dir_zapobj
        mos_dnodes.insert(
            6,
            Dnode {
                typ: ot::DSL_DIR,
                indblkshift: 14,
                nlevels: 1,
                nblkptr: 1,
                bonustype: ot::DSL_DIR,
                checksum: ck::FLETCHER_4,
                compress: cz::OFF,
                flags: 1,
                datablkszsec: 1,
                bonuslen: dd.len() as u16,
                extra_slots: 0,
                maxblkid: 0,
                used: 0,
                blkptr: vec![BlkPtr::hole()],
                bonus: dd,
                spill: None,
                endian: Endian::Little,
            },
        );
        mos_dnodes.insert(7, self.write_mzap(root_vid, ot::DSL_DIR_CHILD_MAP, &[]));
        // dsl_dataset_phys_t (320 bytes): dir_obj at 0, creation_time at 32, creation_txg at 40,
        // snapnames_zapobj at 56, bp at 128..256.
        let mut ds = vec![0u8; 320];
        put(&mut ds, 0, &Endian::Little.put_u64(6));
        put(&mut ds, 32, &Endian::Little.put_u64(BASE_TIME));
        put(&mut ds, 40, &Endian::Little.put_u64(txg));
        put(&mut ds, 56, &Endian::Little.put_u64(9));
        put(&mut ds, 128, &zpl_os_bp.encode(Endian::Little));
        mos_dnodes.insert(
            8,
            Dnode {
                typ: ot::DSL_DATASET,
                indblkshift: 14,
                nlevels: 1,
                nblkptr: 1,
                bonustype: ot::DSL_DATASET,
                checksum: ck::FLETCHER_4,
                compress: cz::OFF,
                flags: 1,
                datablkszsec: 1,
                bonuslen: ds.len() as u16,
                extra_slots: 0,
                maxblkid: 0,
                used: 0,
                blkptr: vec![BlkPtr::hole()],
                bonus: ds,
                spill: None,
                endian: Endian::Little,
            },
        );
        mos_dnodes.insert(9, self.write_mzap(root_vid, ot::DSL_DS_SNAP_MAP, &[]));

        let mos_bp = self.write_objset(root_vid, ost::META, &mos_dnodes);
        let ub = Uberblock {
            label: 0,
            slot: 0,
            offset: 0,
            endian: Endian::Little,
            version: 5000,
            txg,
            guid_sum: POOL_GUID,
            timestamp: BASE_TIME + txg * 60,
            rootbp: mos_bp,
            checkpoint_txg: 0,
        };
        self.ubs.push(ub.clone());
        ub
    }

    /// Writes all 4 vdev labels (`L0..L3`) and uberblock rings onto every member disk.
    fn write_labels(&mut self, cfg_txg: u64) {
        let vdev_children = self.vdevs.len() as u64;
        for (top_id, td) in self.vdevs.iter_mut().enumerate() {
            let vt = td.spec.vdev_tree(top_id as u64);
            let top_guid = td.spec.top_guid();
            let leaf_guids = td.spec.leaf_guids();
            let slot_size = label::uberblock_slot_size(td.spec.ashift());
            let offsets = label::label_offsets(DISK_LEN);

            for (leaf_idx, img) in td.images.iter_mut().enumerate() {
                let cfg = NvList::default()
                    .with("version", NvValue::U64(5000))
                    .with("name", NvValue::Str("tank".into()))
                    .with("state", NvValue::U64(0))
                    .with("txg", NvValue::U64(cfg_txg))
                    .with("pool_guid", NvValue::U64(POOL_GUID))
                    .with("top_guid", NvValue::U64(top_guid))
                    .with("guid", NvValue::U64(leaf_guids[leaf_idx]))
                    .with("vdev_children", NvValue::U64(vdev_children))
                    .with("vdev_tree", NvValue::List(vt.clone()));

                for off in offsets.into_iter().flatten() {
                    let region = label::encode_label_config(&cfg, off, Endian::Little);
                    let at = (off + label::NVLIST_OFFSET) as usize;
                    img[at..at + region.len()].copy_from_slice(&region);

                    for ub in &self.ubs {
                        let slot =
                            (ub.txg % (label::UB_RING_SIZE as u64 / slot_size as u64)) as usize;
                        let abs = off + UB_RING_OFFSET + (slot * slot_size) as u64;
                        let enc = label::encode_uberblock(ub, slot_size, abs);
                        img[abs as usize..abs as usize + slot_size].copy_from_slice(&enc);
                    }
                }
            }
        }
    }

    fn all_disk_images(&self) -> Vec<Vec<u8>> {
        self.vdevs
            .iter()
            .flat_map(|td| td.images.iter().cloned())
            .collect()
    }
}

fn to_devs(images: Vec<Vec<u8>>) -> Vec<Arc<dyn BlockDevice>> {
    images
        .into_iter()
        .map(|b| Arc::new(MemoryBlockDevice::new(b)) as Arc<dyn BlockDevice>)
        .collect()
}

fn scan_live(fs: &dyn MountedFs) -> (HashMap<String, FsEntry>, Vec<String>) {
    let mut entries = HashMap::new();
    let mut warnings = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| match ev {
        ScanEvent::EntriesBatch(batch) => {
            for e in batch {
                entries.insert(e.path.clone(), e);
            }
        }
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    (entries, warnings)
}

fn read_all(fs: &dyn MountedFs, entry: &FsEntry) -> Result<Vec<u8>, BibFsError> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 3333];
    loop {
        let n = fs.read_entry_at(entry, out.len() as u64, &mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn two_vdev_striped_pool_end_to_end() {
    let mut b = MultiPoolBuilder::new(vec![
        TopSpec::Disk {
            guid: 0x1001,
            ashift: 9,
        },
        TopSpec::Disk {
            guid: 0x2001,
            ashift: 9,
        },
    ]);
    let on_vdev0 = pattern(1, 3000);
    let on_vdev1 = pattern(2, 5500);
    let across_both = pattern(3, 12000); // 3 blocks alternating across vdev 0 and vdev 1
    b.commit_files(
        10,
        &[
            TestFile::new(
                "on_vdev0.bin",
                on_vdev0.clone(),
                4096,
                Some(0),
                ck::FLETCHER_4,
            ),
            TestFile::new("on_vdev1.bin", on_vdev1.clone(), 4096, Some(1), ck::SHA256),
            TestFile::new(
                "striped.bin",
                across_both.clone(),
                4096,
                None,
                ck::FLETCHER_4,
            ),
        ],
    );
    b.write_labels(10);

    // Confirm striped.bin really spans both top-level vdevs.
    let s_bps = &b.file_bps["/tank/striped.bin"];
    assert!(s_bps.iter().any(|bp| bp.dva(0).vdev == 0));
    assert!(s_bps.iter().any(|bp| bp.dva(0).vdev == 1));

    // Pass disks in REVERSE order [disk1, disk0] through ZfsDriver::open_multi and DriverRegistry!
    let imgs = b.all_disk_images();
    let reg = DriverRegistry::new().with(Arc::new(ZfsDriver));
    let (_matched, fs) = reg
        .open_multi_best(to_devs(vec![imgs[1].clone(), imgs[0].clone()]))
        .expect("open_multi_best striped pool");

    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some("tank"));
    assert_eq!(info.details["member_devices"], 2);
    assert_eq!(info.details["degraded"], false);
    assert_eq!(info.details["degraded_members"], 0);
    assert_eq!(info.details["topology"]["attached_top_level_vdevs"], 2);
    assert_eq!(info.details["topology"]["expected_top_level_vdevs"], 2);

    let (entries, warnings) = scan_live(fs.as_ref());
    assert!(warnings.is_empty(), "healthy stripe warnings: {warnings:?}");
    assert_eq!(
        read_all(fs.as_ref(), &entries["/tank/on_vdev0.bin"]).unwrap(),
        on_vdev0
    );
    assert_eq!(
        read_all(fs.as_ref(), &entries["/tank/on_vdev1.bin"]).unwrap(),
        on_vdev1
    );
    assert_eq!(
        read_all(fs.as_ref(), &entries["/tank/striped.bin"]).unwrap(),
        across_both
    );

    // Degraded: open with ONLY vdev 0 (vdev 1 missing).
    let fs_deg = ZfsDriver
        .open_multi(to_devs(vec![imgs[0].clone()]))
        .expect("open degraded stripe");
    assert_eq!(fs_deg.info().details["degraded"], true);
    assert_eq!(fs_deg.info().details["degraded_members"], 1);
    let (deg_entries, deg_warnings) = scan_live(fs_deg.as_ref());
    assert!(
        deg_warnings.iter().any(|w| w.contains("2 top-level vdevs")),
        "{deg_warnings:?}"
    );
    // File on vdev 0 still reads cleanly; files touching missing vdev 1 report Unsupported.
    assert_eq!(
        read_all(fs_deg.as_ref(), &deg_entries["/tank/on_vdev0.bin"]).unwrap(),
        on_vdev0
    );
    assert!(matches!(
        read_all(fs_deg.as_ref(), &deg_entries["/tank/on_vdev1.bin"]),
        Err(BibFsError::Unsupported(_))
    ));
    assert!(matches!(
        read_all(fs_deg.as_ref(), &deg_entries["/tank/striped.bin"]),
        Err(BibFsError::Unsupported(_))
    ));
}

#[test]
fn two_way_mirror_healthy_missing_bitrot_and_label_txg_fallback() {
    let mut b = MultiPoolBuilder::new(vec![TopSpec::Mirror {
        top_guid: 0x3000,
        leaf_guids: vec![0x3001, 0x3002],
        ashift: 9,
    }]);
    let alpha = pattern(11, 4096);
    let beta = pattern(12, 9000);
    b.commit_files(
        10,
        &[
            TestFile::new("alpha.bin", alpha.clone(), 4096, Some(0), ck::FLETCHER_4),
            TestFile::new("beta.bin", beta.clone(), 4096, Some(0), ck::SHA256),
        ],
    );
    b.write_labels(10);
    let healthy_imgs = b.all_disk_images();
    assert_eq!(healthy_imgs.len(), 2);

    // (a) Healthy 2-way mirror.
    let fs = ZfsDriver
        .open_multi(to_devs(healthy_imgs.clone()))
        .expect("healthy mirror");
    assert_eq!(fs.info().details["degraded"], false);
    assert_eq!(fs.info().details["degraded_members"], 0);
    let (entries, warnings) = scan_live(fs.as_ref());
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        read_all(fs.as_ref(), &entries["/tank/alpha.bin"]).unwrap(),
        alpha
    );
    assert_eq!(
        read_all(fs.as_ref(), &entries["/tank/beta.bin"]).unwrap(),
        beta
    );

    // (b) 1 disk missing (test both leg 0 alone and leg 1 alone).
    for surviving in [0usize, 1] {
        let fs_one = ZfsDriver
            .open_multi(to_devs(vec![healthy_imgs[surviving].clone()]))
            .expect("degraded mirror");
        assert_eq!(fs_one.info().details["degraded"], true);
        assert_eq!(fs_one.info().details["degraded_members"], 1);
        let (e, _) = scan_live(fs_one.as_ref());
        assert_eq!(
            read_all(fs_one.as_ref(), &e["/tank/alpha.bin"]).unwrap(),
            alpha
        );
        assert_eq!(
            read_all(fs_one.as_ref(), &e["/tank/beta.bin"]).unwrap(),
            beta
        );
    }

    // (c) Silent bitrot on leg 0 (both a metadata block AND file data blocks corrupted!).
    let mut rotted = healthy_imgs.clone();
    for bp in &b.file_bps["/tank/alpha.bin"] {
        let at = (VDEV_LABEL_START + bp.dva(0).offset) as usize;
        rotted[0][at] ^= 0xFF;
        rotted[0][at + 100] ^= 0xAA;
    }
    for bp in &b.file_bps["/tank/beta.bin"] {
        let at = (VDEV_LABEL_START + bp.dva(0).offset) as usize;
        rotted[0][at + 50] ^= 0x77;
    }
    // Also silently corrupt a metadata block on leg 0!
    let meta_bp = b.meta_bps[0];
    let mat = (VDEV_LABEL_START + meta_bp.dva(0).offset) as usize;
    rotted[0][mat + 16] ^= 0xFF;

    let fs_rot = ZfsDriver
        .open_multi(to_devs(rotted))
        .expect("bitrotted mirror heals from leg 1");
    let (e_rot, _) = scan_live(fs_rot.as_ref());
    assert_eq!(
        read_all(fs_rot.as_ref(), &e_rot["/tank/alpha.bin"]).unwrap(),
        alpha
    );
    assert_eq!(
        read_all(fs_rot.as_ref(), &e_rot["/tank/beta.bin"]).unwrap(),
        beta
    );

    // (d) Newer uberblock TXG 11 present ONLY on leg 1 + L0/L1 wiped on leg 0!
    let gamma = pattern(13, 2048);
    let ub11 = b.commit_files(
        11,
        &[
            TestFile::new("alpha.bin", alpha.clone(), 4096, Some(0), ck::FLETCHER_4),
            TestFile::new("gamma.bin", gamma.clone(), 2048, Some(0), ck::FLETCHER_4),
        ],
    );
    b.write_labels(11);
    let mut mixed = b.all_disk_images();
    // Wipe L0 and L1 on leg 0 (forcing L2 fallback on leg 0) and erase TXG 11 uberblock from leg 0!
    mixed[0][0..(2 * LABEL_SIZE) as usize].fill(0);
    for off in label::label_offsets(DISK_LEN).into_iter().flatten() {
        let slot = (11 % (label::UB_RING_SIZE as u64 / 1024)) as usize;
        let abs = (off + UB_RING_OFFSET + (slot * 1024) as u64) as usize;
        mixed[0][abs..abs + 1024].fill(0);
    }
    let fs_new = ZfsDriver
        .open_multi(to_devs(mixed.clone()))
        .expect("selects TXG 11 from leg 1");
    assert_eq!(fs_new.info().details["txg"], 11);
    let (e_new, _) = scan_live(fs_new.as_ref());
    assert_eq!(
        read_all(fs_new.as_ref(), &e_new["/tank/gamma.bin"]).unwrap(),
        gamma
    );

    // (e) Corrupt TXG 11's MOS on BOTH legs -> gracefully rolls back to TXG 10!
    let mos11_at = (VDEV_LABEL_START + ub11.rootbp.dva(0).offset) as usize;
    mixed[0][mos11_at..mos11_at + 64].fill(0xDE);
    mixed[1][mos11_at..mos11_at + 64].fill(0xDE);
    let fs_rb = ZfsDriver
        .open_multi(to_devs(mixed))
        .expect("rolls back to TXG 10");
    assert_eq!(fs_rb.info().details["txg"], 10);
    let (e_rb, w_rb) = scan_live(fs_rb.as_ref());
    assert!(
        w_rb.iter().any(|w| w.contains("rolled back to txg 10")),
        "{w_rb:?}"
    );
    assert_eq!(
        read_all(fs_rb.as_ref(), &e_rb["/tank/beta.bin"]).unwrap(),
        beta
    );
}

#[test]
fn three_disk_raidz1_healthy_missing_bitrot_and_1mib_swap() {
    let mut b = MultiPoolBuilder::new(vec![TopSpec::RaidZ {
        top_guid: 0x4000,
        leaf_guids: vec![0x4001, 0x4002, 0x4003],
        nparity: 1,
        ashift: 9,
    }]);
    let small = pattern(21, 512);
    let partial = pattern(22, 1536);
    let wide = pattern(23, 8192);
    // First commit places blocks below 1 MiB.
    b.commit_files(
        10,
        &[
            TestFile::new("small.bin", small.clone(), 512, Some(0), ck::FLETCHER_4),
            TestFile::new(
                "partial.bin",
                partial.clone(),
                1536,
                Some(0),
                ck::FLETCHER_2,
            ),
            TestFile::new("wide.bin", wide.clone(), 4096, Some(0), ck::SHA256),
        ],
    );
    // Advance allocation cursor past the 1 MiB boundary to exercise the RAID-Z1 parity swap!
    b.vdevs[0].next_off = (1 << 20) + 1536;
    let swapped = pattern(24, 6144);
    b.commit_files(
        11,
        &[
            TestFile::new("small.bin", small.clone(), 512, Some(0), ck::FLETCHER_4),
            TestFile::new(
                "partial.bin",
                partial.clone(),
                1536,
                Some(0),
                ck::FLETCHER_2,
            ),
            TestFile::new("wide.bin", wide.clone(), 4096, Some(0), ck::SHA256),
            TestFile::new(
                "swapped.bin",
                swapped.clone(),
                2048,
                Some(0),
                ck::FLETCHER_4,
            ),
        ],
    );
    b.write_labels(11);
    let imgs = b.all_disk_images();
    assert_eq!(imgs.len(), 3);

    // (a) Healthy 3-disk RAID-Z1 (passed shuffled).
    let fs = ZfsDriver
        .open_multi(to_devs(vec![
            imgs[2].clone(),
            imgs[0].clone(),
            imgs[1].clone(),
        ]))
        .expect("healthy raidz1");
    assert_eq!(fs.info().details["degraded"], false);
    let (e, w) = scan_live(fs.as_ref());
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(read_all(fs.as_ref(), &e["/tank/small.bin"]).unwrap(), small);
    assert_eq!(
        read_all(fs.as_ref(), &e["/tank/partial.bin"]).unwrap(),
        partial
    );
    assert_eq!(read_all(fs.as_ref(), &e["/tank/wide.bin"]).unwrap(), wide);
    assert_eq!(
        read_all(fs.as_ref(), &e["/tank/swapped.bin"]).unwrap(),
        swapped
    );

    // (b) 1 disk missing — test dropping EACH of disk 0, disk 1, disk 2!
    for drop_idx in 0..3 {
        let surviving: Vec<Vec<u8>> = imgs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != drop_idx)
            .map(|(_, d)| d.clone())
            .collect();
        let fs_deg = ZfsDriver
            .open_multi(to_devs(surviving))
            .expect("degraded raidz1");
        assert_eq!(fs_deg.info().details["degraded"], true);
        assert_eq!(fs_deg.info().details["degraded_members"], 1);
        let (ed, wd) = scan_live(fs_deg.as_ref());
        assert!(wd.iter().any(|m| m.contains("raidz1")), "{wd:?}");
        assert_eq!(
            read_all(fs_deg.as_ref(), &ed["/tank/small.bin"]).unwrap(),
            small
        );
        assert_eq!(
            read_all(fs_deg.as_ref(), &ed["/tank/partial.bin"]).unwrap(),
            partial
        );
        assert_eq!(
            read_all(fs_deg.as_ref(), &ed["/tank/wide.bin"]).unwrap(),
            wide
        );
        assert_eq!(
            read_all(fs_deg.as_ref(), &ed["/tank/swapped.bin"]).unwrap(),
            swapped
        );
    }

    // (c) 1 disk silently bitrotted (all 3 disks present, corrupt entire data area of disk `bad`)!
    for bad in 0..3 {
        let mut rotted = imgs.clone();
        // Flip bytes across the allocatable data region of disk `bad` while leaving its labels intact.
        let data_end = (DISK_LEN - 2 * LABEL_SIZE) as usize;
        for byte in rotted[bad][VDEV_LABEL_START as usize..data_end]
            .iter_mut()
            .step_by(64)
        {
            *byte ^= 0xA5;
        }
        let fs_rot = ZfsDriver
            .open_multi(to_devs(rotted))
            .expect("bitrotted raidz1 heals");
        let (er, _) = scan_live(fs_rot.as_ref());
        assert_eq!(
            read_all(fs_rot.as_ref(), &er["/tank/small.bin"]).unwrap(),
            small
        );
        assert_eq!(
            read_all(fs_rot.as_ref(), &er["/tank/partial.bin"]).unwrap(),
            partial
        );
        assert_eq!(
            read_all(fs_rot.as_ref(), &er["/tank/wide.bin"]).unwrap(),
            wide
        );
        assert_eq!(
            read_all(fs_rot.as_ref(), &er["/tank/swapped.bin"]).unwrap(),
            swapped
        );
    }

    // (d) 2 disks missing exceeds parity 1 — returns error cleanly without panicking.
    assert!(Pool::open_multi(to_devs(vec![imgs[0].clone()])).is_err());
}

#[test]
fn four_disk_raidz2_healthy_one_missing_two_missing_and_bitrot() {
    let mut b = MultiPoolBuilder::new(vec![TopSpec::RaidZ {
        top_guid: 0x5000,
        leaf_guids: vec![0x5001, 0x5002, 0x5003, 0x5004],
        nparity: 2,
        ashift: 9,
    }]);
    let f1 = pattern(31, 512);
    let f2 = pattern(32, 1536); // uneven bigcol/shortcol on 4-disk raidz2
    let f3 = pattern(33, 6144);
    b.commit_files(
        10,
        &[
            TestFile::new("f1.bin", f1.clone(), 512, Some(0), ck::FLETCHER_4),
            TestFile::new("f2.bin", f2.clone(), 1536, Some(0), ck::FLETCHER_4),
            TestFile::new("f3.bin", f3.clone(), 2048, Some(0), ck::SHA256),
        ],
    );
    b.write_labels(10);
    let imgs = b.all_disk_images();
    assert_eq!(imgs.len(), 4);

    // (a) Healthy 4-disk RAID-Z2.
    let fs = ZfsDriver
        .open_multi(to_devs(imgs.clone()))
        .expect("healthy raidz2");
    assert_eq!(fs.info().details["degraded"], false);
    let (e, _) = scan_live(fs.as_ref());
    assert_eq!(read_all(fs.as_ref(), &e["/tank/f1.bin"]).unwrap(), f1);
    assert_eq!(read_all(fs.as_ref(), &e["/tank/f2.bin"]).unwrap(), f2);
    assert_eq!(read_all(fs.as_ref(), &e["/tank/f3.bin"]).unwrap(), f3);

    // (b) 1 disk missing (each disk 0..4).
    for m0 in 0..4 {
        let surv: Vec<Vec<u8>> = imgs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != m0)
            .map(|(_, d)| d.clone())
            .collect();
        let fs1 = ZfsDriver
            .open_multi(to_devs(surv))
            .expect("raidz2 1 missing");
        assert_eq!(fs1.info().details["degraded_members"], 1);
        let (e1, _) = scan_live(fs1.as_ref());
        assert_eq!(read_all(fs1.as_ref(), &e1["/tank/f1.bin"]).unwrap(), f1);
        assert_eq!(read_all(fs1.as_ref(), &e1["/tank/f2.bin"]).unwrap(), f2);
        assert_eq!(read_all(fs1.as_ref(), &e1["/tank/f3.bin"]).unwrap(), f3);
    }

    // (c) ALL 6 pairs of 2 missing disks reconstructed via OpenZFS GF(2^8) P+Q!
    for m0 in 0..4 {
        for m1 in (m0 + 1)..4 {
            let surv: Vec<Vec<u8>> = imgs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != m0 && *i != m1)
                .map(|(_, d)| d.clone())
                .collect();
            let fs2 = ZfsDriver
                .open_multi(to_devs(surv))
                .unwrap_or_else(|e| panic!("raidz2 missing [{m0},{m1}]: {e}"));
            assert_eq!(fs2.info().details["degraded"], true);
            assert_eq!(fs2.info().details["degraded_members"], 2);
            let (e2, w2) = scan_live(fs2.as_ref());
            assert!(w2.iter().any(|w| w.contains("raidz2")), "{w2:?}");
            assert_eq!(read_all(fs2.as_ref(), &e2["/tank/f1.bin"]).unwrap(), f1);
            assert_eq!(read_all(fs2.as_ref(), &e2["/tank/f2.bin"]).unwrap(), f2);
            assert_eq!(read_all(fs2.as_ref(), &e2["/tank/f3.bin"]).unwrap(), f3);
        }
    }

    // (d) 1 disk missing (disk 0) + 1 surviving disk silently bitrotted (disk 1)!
    let mut deg_rot = vec![imgs[1].clone(), imgs[2].clone(), imgs[3].clone()];
    let data_end = (DISK_LEN - 2 * LABEL_SIZE) as usize;
    for byte in deg_rot[0][VDEV_LABEL_START as usize..data_end]
        .iter_mut()
        .step_by(64)
    {
        *byte ^= 0x5C;
    }
    let fs_dr = ZfsDriver
        .open_multi(to_devs(deg_rot))
        .expect("raidz2 1 missing + 1 bitrot");
    let (edr, _) = scan_live(fs_dr.as_ref());
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f1.bin"]).unwrap(), f1);
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f2.bin"]).unwrap(), f2);
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f3.bin"]).unwrap(), f3);
}

#[test]
fn five_disk_raidz3_reconstructs_all_three_disk_failures_via_pqr() {
    let mut b = MultiPoolBuilder::new(vec![TopSpec::RaidZ {
        top_guid: 0x6000,
        leaf_guids: vec![0x6001, 0x6002, 0x6003, 0x6004, 0x6005],
        nparity: 3,
        ashift: 9,
    }]);
    let f1 = pattern(41, 512);
    let f2 = pattern(42, 1536); // uneven columns on 5-disk raidz3 (data_cols = 2, q=1, r=1)
    let f3 = pattern(43, 8192);
    b.commit_files(
        10,
        &[
            TestFile::new("f1.bin", f1.clone(), 512, Some(0), ck::FLETCHER_4),
            TestFile::new("f2.bin", f2.clone(), 1536, Some(0), ck::FLETCHER_4),
            TestFile::new("f3.bin", f3.clone(), 4096, Some(0), ck::SHA256),
        ],
    );
    b.write_labels(10);
    let imgs = b.all_disk_images();
    assert_eq!(imgs.len(), 5);

    // (a) Healthy 5-disk RAID-Z3.
    let fs = ZfsDriver
        .open_multi(to_devs(imgs.clone()))
        .expect("healthy raidz3");
    assert_eq!(fs.info().details["degraded"], false);
    let (e, _) = scan_live(fs.as_ref());
    assert_eq!(read_all(fs.as_ref(), &e["/tank/f3.bin"]).unwrap(), f3);

    // (b) ALL C(5, 3) = 10 combinations of 3 missing disks reconstructed via P+Q+R!
    for m0 in 0..5 {
        for m1 in (m0 + 1)..5 {
            for m2 in (m1 + 1)..5 {
                let surv: Vec<Vec<u8>> = imgs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != m0 && *i != m1 && *i != m2)
                    .map(|(_, d)| d.clone())
                    .collect();
                assert_eq!(surv.len(), 2);
                let fs3 = ZfsDriver
                    .open_multi(to_devs(surv))
                    .unwrap_or_else(|err| panic!("raidz3 missing [{m0},{m1},{m2}]: {err}"));
                assert_eq!(fs3.info().details["degraded"], true);
                assert_eq!(fs3.info().details["degraded_members"], 3);
                let (e3, w3) = scan_live(fs3.as_ref());
                assert!(w3.iter().any(|w| w.contains("raidz3")), "{w3:?}");
                assert_eq!(read_all(fs3.as_ref(), &e3["/tank/f1.bin"]).unwrap(), f1);
                assert_eq!(read_all(fs3.as_ref(), &e3["/tank/f2.bin"]).unwrap(), f2);
                assert_eq!(read_all(fs3.as_ref(), &e3["/tank/f3.bin"]).unwrap(), f3);
            }
        }
    }

    // (c) 2 disks missing (0 and 1) + 1 surviving disk silently bitrotted (disk 2)!
    let mut deg_rot = vec![imgs[2].clone(), imgs[3].clone(), imgs[4].clone()];
    let data_end = (DISK_LEN - 2 * LABEL_SIZE) as usize;
    for byte in deg_rot[0][VDEV_LABEL_START as usize..data_end]
        .iter_mut()
        .step_by(64)
    {
        *byte ^= 0x33;
    }
    let fs_dr = ZfsDriver
        .open_multi(to_devs(deg_rot))
        .expect("raidz3 2 missing + 1 bitrot");
    let (edr, _) = scan_live(fs_dr.as_ref());
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f1.bin"]).unwrap(), f1);
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f2.bin"]).unwrap(), f2);
    assert_eq!(read_all(fs_dr.as_ref(), &edr["/tank/f3.bin"]).unwrap(), f3);
}

#[test]
fn heterogeneous_stripe_of_mirror_and_raidz1_end_to_end() {
    // vdev 0: 2-way mirror; vdev 1: 3-disk RAID-Z1 (ashift 12 / 4 KiB sectors).
    let mut b = MultiPoolBuilder::new(vec![
        TopSpec::Mirror {
            top_guid: 0x7000,
            leaf_guids: vec![0x7001, 0x7002],
            ashift: 9,
        },
        TopSpec::RaidZ {
            top_guid: 0x8000,
            leaf_guids: vec![0x8001, 0x8002, 0x8003],
            nparity: 1,
            ashift: 12,
        },
    ]);
    let mirror_file = pattern(51, 5000);
    let raidz_file = pattern(52, 14000);
    let spanning = pattern(53, 16384);
    b.commit_files(
        10,
        &[
            TestFile::new(
                "mirror_only.bin",
                mirror_file.clone(),
                4096,
                Some(0),
                ck::FLETCHER_4,
            ),
            TestFile::new(
                "raidz_only.bin",
                raidz_file.clone(),
                4096,
                Some(1),
                ck::SHA256,
            ),
            TestFile::new("spanning.bin", spanning.clone(), 4096, None, ck::FLETCHER_4),
        ],
    );
    b.write_labels(10);
    let mut imgs = b.all_disk_images();
    assert_eq!(imgs.len(), 5);

    // Simultaneously: silently bitrot mirror leg 0 AND remove RAID-Z1 member #2,
    // and shuffle the remaining 4 disks!
    let data_end = (DISK_LEN - 2 * LABEL_SIZE) as usize;
    for byte in imgs[0][VDEV_LABEL_START as usize..data_end]
        .iter_mut()
        .step_by(64)
    {
        *byte ^= 0x7E;
    }
    let shuffled_degraded = vec![
        imgs[3].clone(), // raidz1 #1
        imgs[0].clone(), // mirror #0 (bitrotted!)
        imgs[2].clone(), // raidz1 #0
        imgs[1].clone(), // mirror #1 (healthy)
    ];

    let fs = ZfsDriver
        .open_multi(to_devs(shuffled_degraded))
        .expect("heterogeneous multi-vdev pool");
    let info = fs.info();
    assert_eq!(info.details["member_devices"], 4);
    assert_eq!(info.details["degraded"], true);
    assert_eq!(info.details["degraded_members"], 1);
    assert_eq!(info.details["topology"]["attached_top_level_vdevs"], 2);
    assert_eq!(info.details["topology"]["expected_top_level_vdevs"], 2);

    let (e, w) = scan_live(fs.as_ref());
    assert!(w.iter().any(|m| m.contains("raidz1")), "{w:?}");
    assert_eq!(
        read_all(fs.as_ref(), &e["/tank/mirror_only.bin"]).unwrap(),
        mirror_file
    );
    assert_eq!(
        read_all(fs.as_ref(), &e["/tank/raidz_only.bin"]).unwrap(),
        raidz_file
    );
    assert_eq!(
        read_all(fs.as_ref(), &e["/tank/spanning.bin"]).unwrap(),
        spanning
    );
}
