//! The Meta Object Set and the Dataset and Snapshot Layer: object directory →
//! `root_dataset` DSL directory → child directories → head datasets and their
//! snapshots, with ZFS native encryption detection (and the key objects needed to
//! unlock it).

use bib_fs::BibFsError;

use crate::blkptr::BlkPtr;
use crate::bytes::{corrupt, Endian};
use crate::dnode::{Dnode, ObjsetPhys};
use crate::pool::Pool;
use crate::zap::{self, Zap};

/// MOS object directory.
pub const OBJECT_DIRECTORY: u64 = 1;
/// DSL directory ZAP field holding the crypto key object.
pub const CRYPTO_KEY_OBJ: &str = "com.datto:crypto_key_obj";
const MAX_DATASETS: usize = 100_000;
const MAX_DEPTH: usize = 64;
/// DSL directories queued in one MOS walk (datasets plus dataset-less directories).
const MAX_DIRS: usize = 2 * MAX_DATASETS;
/// Child-directory ZAP entries examined in one MOS walk.
const MAX_CHILD_ENTRIES: usize = 1_000_000;
/// Snapshots collected for the whole pool.
const MAX_SNAPSHOTS: usize = 250_000;
/// Longest dataset name (`ZFS_MAX_DATASET_NAME_LEN`); longer ones are damage.
const MAX_NAME_LEN: usize = 256;

/// `dsl_dataset_phys_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DslDataset {
    /// Its MOS object number.
    pub obj: u64,
    /// Owning DSL directory.
    pub dir_obj: u64,
    /// Previous snapshot.
    pub prev_snap_obj: u64,
    /// Txg of the previous snapshot.
    pub prev_snap_txg: u64,
    /// Next snapshot (snapshots only).
    pub next_snap_obj: u64,
    /// Snapshot-name ZAP (head datasets only).
    pub snapnames_zapobj: u64,
    /// Creation time (Unix seconds).
    pub creation_time: u64,
    /// Creation txg.
    pub creation_txg: u64,
    /// Referenced bytes.
    pub referenced_bytes: u64,
    /// GUID.
    pub guid: u64,
    /// Flags.
    pub flags: u64,
    /// Root block pointer of its object set.
    pub bp: BlkPtr,
}

impl DslDataset {
    /// Parses the bonus of a `DMU_OT_DSL_DATASET` object.
    pub fn parse(obj: u64, b: &[u8], e: Endian) -> Option<Self> {
        if b.len() < 256 {
            return None;
        }
        Some(Self {
            obj,
            dir_obj: e.u64(b, 0),
            prev_snap_obj: e.u64(b, 8),
            prev_snap_txg: e.u64(b, 16),
            next_snap_obj: e.u64(b, 24),
            snapnames_zapobj: e.u64(b, 32),
            creation_time: e.u64(b, 48),
            creation_txg: e.u64(b, 56),
            referenced_bytes: e.u64(b, 72),
            guid: e.u64(b, 112),
            flags: e.u64(b, 120),
            bp: BlkPtr::parse(b.get(128..256)?, e),
        })
    }
}

/// `dsl_dir_phys_t` (the fields used here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DslDir {
    /// Creation time.
    pub creation_time: u64,
    /// Head dataset.
    pub head_dataset_obj: u64,
    /// Parent directory.
    pub parent_obj: u64,
    /// Origin snapshot of a clone.
    pub origin_obj: u64,
    /// Child-directory ZAP.
    pub child_dir_zapobj: u64,
    /// Properties ZAP.
    pub props_zapobj: u64,
}

impl DslDir {
    /// Parses the bonus of a `DMU_OT_DSL_DIR` object.
    pub fn parse(b: &[u8], e: Endian) -> Option<Self> {
        if b.len() < 88 {
            return None;
        }
        Some(Self {
            creation_time: e.u64(b, 0),
            head_dataset_obj: e.u64(b, 8),
            parent_obj: e.u64(b, 16),
            origin_obj: e.u64(b, 24),
            child_dir_zapobj: e.u64(b, 32),
            props_zapobj: e.u64(b, 80),
        })
    }
}

/// Native encryption of a dataset.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CryptoInfo {
    /// DSL crypto key object (0 when only inferred from block pointers).
    pub key_obj: u64,
    /// `DSL_CRYPTO_SUITE`.
    pub suite: Option<u64>,
    /// `keyformat` (1 raw, 2 hex, 3 passphrase).
    pub keyformat: Option<u64>,
    /// The decoded key object (wrapped keys and KDF parameters), when readable.
    pub key: Option<crate::crypt::KeyObject>,
    /// Why the key object could not be decoded.
    pub key_error: Option<String>,
}

impl CryptoInfo {
    /// Display name of the cipher suite.
    pub fn suite_name(&self) -> &'static str {
        match self.suite {
            Some(3) => "aes-128-ccm",
            Some(4) => "aes-192-ccm",
            Some(5) => "aes-256-ccm",
            Some(6) => "aes-128-gcm",
            Some(7) => "aes-192-gcm",
            Some(8) => "aes-256-gcm",
            _ => "unknown",
        }
    }
}

/// A snapshot of a dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Snapshot name (after `@`).
    pub name: String,
    /// Its dataset.
    pub ds: DslDataset,
}

/// A filesystem / volume (a DSL directory with a head dataset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    /// DSL directory object (stable identity across txgs and snapshots).
    pub dir_obj: u64,
    /// Parent DSL directory (`None` for the pool's root dataset).
    pub parent_dir: Option<u64>,
    /// Full name (`pool/a/b`).
    pub name: String,
    /// The head dataset.
    pub head: DslDataset,
    /// Its snapshots, oldest first.
    pub snapshots: Vec<Snapshot>,
    /// Native encryption, if any.
    pub crypto: Option<CryptoInfo>,
    /// Clone origin snapshot dataset object.
    pub origin: u64,
}

/// The decoded MOS of one txg.
#[derive(Debug, Clone)]
pub struct Mos {
    /// MOS object set.
    pub objset: ObjsetPhys,
    /// Object directory.
    pub objdir: Zap,
    /// Every filesystem / volume, parents first.
    pub datasets: Vec<Dataset>,
    /// Problems found.
    pub warnings: Vec<String>,
}

impl Mos {
    /// The MOS meta dnode.
    pub fn meta(&self) -> &Dnode {
        &self.objset.meta_dnode
    }

    /// The dataset with DSL directory `dir`.
    pub fn dataset(&self, dir: u64) -> Option<&Dataset> {
        self.datasets.iter().find(|d| d.dir_obj == dir)
    }
}

fn dnode(pool: &Pool, meta: &Dnode, obj: u64, what: &str) -> Result<Dnode, BibFsError> {
    pool.dnode(meta, obj)?
        .ok_or_else(|| corrupt(format!("{what} (MOS object {obj}) is missing")))
}

/// Loads the MOS rooted at `rootbp` and every dataset reachable from `root_dataset`.
pub fn load(pool: &Pool, rootbp: &BlkPtr, pool_name: &str) -> Result<Mos, BibFsError> {
    let objset = pool.read_objset(rootbp)?;
    let meta = objset.meta_dnode.clone();
    let od = dnode(pool, &meta, OBJECT_DIRECTORY, "object directory")?;
    let objdir = zap::read(pool, &od)?;
    let mut mos = Mos {
        objset,
        objdir,
        datasets: Vec::new(),
        warnings: Vec::new(),
    };
    let root = mos
        .objdir
        .get("root_dataset")
        .ok_or_else(|| corrupt("object directory has no root_dataset"))?;
    // Every bound is checked before a directory is queued, and each directory is
    // queued at most once: shared child or snapshot ZAPs (OpenZFS never shares them)
    // cannot multiply the work, and the queue only ever holds distinct directories
    // with bounded names.
    let mut stack: Vec<(u64, Option<u64>, String, usize)> =
        vec![(root, None, pool_name.to_string(), 0)];
    let mut queued = std::collections::HashSet::from([root]);
    let mut walk = Walk::default();
    while let Some((dir_obj, parent, name, depth)) = stack.pop() {
        if mos.datasets.len() >= MAX_DATASETS {
            walk.warn(format!(
                "more than {MAX_DATASETS} datasets; the rest are not listed"
            ));
            break;
        }
        match load_dir(pool, &meta, dir_obj, parent, &name, &mut walk) {
            Ok((ds, children)) => {
                if let Some(ds) = ds {
                    mos.datasets.push(ds);
                }
                if !children.is_empty() && depth >= MAX_DEPTH {
                    walk.warn(format!(
                        "datasets nested deeper than {MAX_DEPTH} levels are not listed"
                    ));
                    continue;
                }
                for (cname, cobj) in children.into_iter().rev() {
                    if name.len() + 1 + cname.len() > MAX_NAME_LEN {
                        walk.warn(format!(
                            "dataset names longer than {MAX_NAME_LEN} bytes are not listed"
                        ));
                        continue;
                    }
                    if queued.len() >= MAX_DIRS {
                        walk.warn(format!(
                            "more than {MAX_DIRS} DSL directories; the rest are not listed"
                        ));
                        break;
                    }
                    if queued.insert(cobj) {
                        stack.push((cobj, Some(dir_obj), format!("{name}/{cname}"), depth + 1));
                    }
                }
            }
            Err(e) => mos.warnings.push(format!("dataset {name}: {e}")),
        }
    }
    mos.warnings.extend(walk.warnings);
    Ok(mos)
}

/// Pool-wide state of one MOS walk: ZAP objects already listed and running totals.
#[derive(Default)]
struct Walk {
    zaps: std::collections::HashSet<u64>,
    child_entries: usize,
    snapshots: usize,
    warnings: Vec<String>,
}

impl Walk {
    /// Records `w` once.
    fn warn(&mut self, w: String) {
        if !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }

    /// `true` the first time ZAP object `obj` is listed; a repeat is reported.
    fn first_listing(&mut self, obj: u64, what: &str) -> bool {
        if self.zaps.insert(obj) {
            return true;
        }
        self.warn(format!(
            "{what} ZAP objects shared between DSL objects are listed once"
        ));
        false
    }
}

type Children = Vec<(String, u64)>;

fn load_dir(
    pool: &Pool,
    meta: &Dnode,
    dir_obj: u64,
    parent: Option<u64>,
    name: &str,
    walk: &mut Walk,
) -> Result<(Option<Dataset>, Children), BibFsError> {
    let ddn = dnode(pool, meta, dir_obj, "DSL directory")?;
    let dd =
        DslDir::parse(&ddn.bonus, ddn.endian).ok_or_else(|| corrupt("malformed DSL directory"))?;
    let mut children = Vec::new();
    if dd.child_dir_zapobj != 0 && walk.first_listing(dd.child_dir_zapobj, "child directory") {
        if let Some(c) = pool.dnode(meta, dd.child_dir_zapobj)? {
            for e in zap::read(pool, &c)?.entries {
                if walk.child_entries >= MAX_CHILD_ENTRIES {
                    walk.warn(format!(
                        "more than {MAX_CHILD_ENTRIES} child dataset entries; the rest are \
                         not listed"
                    ));
                    break;
                }
                walk.child_entries += 1;
                let n = e.name_str();
                // `$MOS`, `$FREE`, `$ORIGIN` are internal.
                if n.starts_with('$') {
                    continue;
                }
                if let Some(v) = e.value() {
                    children.push((n, v));
                }
            }
        }
    }
    children.sort();
    if dd.head_dataset_obj == 0 {
        return Ok((None, children));
    }
    let hdn = dnode(pool, meta, dd.head_dataset_obj, "head dataset")?;
    let head = DslDataset::parse(dd.head_dataset_obj, &hdn.bonus, hdn.endian)
        .ok_or_else(|| corrupt("malformed head dataset"))?;
    // Encryption: the zapified DSL directory names its crypto key object.
    let mut crypto = None;
    if ddn.blkptr.first().is_some_and(|b| !b.is_hole()) {
        if let Ok(z) = zap::read(pool, &ddn) {
            if let Some(key) = z.get(CRYPTO_KEY_OBJ) {
                let mut info = CryptoInfo {
                    key_obj: key,
                    ..CryptoInfo::default()
                };
                if let Ok(Some(k)) = pool.dnode(meta, key) {
                    if let Ok(kz) = zap::read(pool, &k) {
                        info.suite = kz.get("DSL_CRYPTO_SUITE");
                        info.keyformat = kz.get("keyformat");
                        match crate::crypt::KeyObject::from_zap(&kz) {
                            Ok(o) => info.key = Some(o),
                            Err(e) => info.key_error = Some(e),
                        }
                    }
                }
                crypto = Some(info);
            }
        }
    }
    if crypto.is_none() && head.bp.uses_crypt() {
        crypto = Some(CryptoInfo::default());
    }
    let mut snapshots = Vec::new();
    if head.snapnames_zapobj != 0 && walk.first_listing(head.snapnames_zapobj, "snapshot name") {
        if let Some(s) = pool.dnode(meta, head.snapnames_zapobj)? {
            for e in zap::read(pool, &s)?.entries {
                if walk.snapshots >= MAX_SNAPSHOTS {
                    walk.warn(format!(
                        "more than {MAX_SNAPSHOTS} snapshots in the pool; the rest are not \
                         listed"
                    ));
                    break;
                }
                let Some(obj) = e.value() else { continue };
                let Ok(Some(sdn)) = pool.dnode(meta, obj) else {
                    continue;
                };
                if let Some(ds) = DslDataset::parse(obj, &sdn.bonus, sdn.endian) {
                    walk.snapshots += 1;
                    snapshots.push(Snapshot {
                        name: e.name_str(),
                        ds,
                    });
                }
            }
        }
    }
    snapshots.sort_by(|a, b| (a.ds.creation_txg, &a.name).cmp(&(b.ds.creation_txg, &b.name)));
    Ok((
        Some(Dataset {
            dir_obj,
            parent_dir: parent,
            name: name.to_string(),
            head,
            snapshots,
            crypto,
            origin: dd.origin_obj,
        }),
        children,
    ))
}
