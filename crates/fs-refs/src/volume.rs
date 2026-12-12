//! Superblocks, checkpoints, the object table, directory / file rows and the cluster
//! allocator.
//!
//! **Superblock** (`SUPB`, block 30; backups in the last metadata blocks of the volume),
//! after the metadata header: volume GUID (16 bytes), then at +32 the offset and count
//! of the checkpoint block numbers (`u64` each) and at +40 the offset and size of the
//! superblock's self reference.
//!
//! **Checkpoint** (`CHKP`): at +4 the format version (major, minor `u16`), at +8 the
//! self-reference offset and size, at +16 the checkpoint sequence number, at +32 the
//! number of root references followed by their offsets (`u32` each, from the block
//! start). Root 0 is the object table, root 1 the cluster allocator.
//!
//! **Object table** rows: key = object id (high, low `u64`), value = block reference
//! of the object's table root. Object `0x600` is the root directory, `0x500` the volume
//! information table (label row `0x0510`).
//!
//! **Directory table** rows: key = `0x0030: u16`, entry type (`1` file, `2`
//! directory) `: u16`, UTF-16LE name. Directory values: object id (`u64`), reserved
//! (`u64`), created / modified / changed / accessed (FILETIME) and attributes. File
//! values: created / modified / changed / accessed, attributes (`u32` + pad), file id,
//! logical size and allocated size (`u64` each), then an embedded attribute table whose
//! `$DATA` (`0x80`) row holds size, allocated size, run count and flags (`1` =
//! resident), followed by resident bytes or `(vcn, lcn, count)` runs of `u64`s
//! (`lcn = u64::MAX` = sparse).
//!
//! **Allocator** rows: key = first cluster and cluster count (`u64` each), value =
//! flags (`u32`), bitmap length (`u32`) and an LSB-first bitmap (set = in use).

use std::collections::HashMap;
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, BlockDevice};
use bib_io::bytes::{format_uuid, le16, le32, le64, slice, utf16le};

use crate::meta::{read_checked, BlockRef};
use crate::node::{walk, Node, Row, TreeRows};
use crate::vbr::{Geometry, Vbr};

/// Block number of the primary superblock.
pub const SUPERBLOCK_BLOCK: u64 = 30;
/// Object id of the root directory.
pub const ROOT_DIR_OID: u64 = 0x600;
/// Object id of the volume information table.
pub const VOLUME_INFO_OID: u64 = 0x500;
/// Key type of file-name rows.
pub const KEY_FILE_NAME: u16 = 0x0030;
/// Key type of the volume label row.
pub const KEY_LABEL: u16 = 0x0510;
/// Entry type of files.
pub const ENTRY_FILE: u16 = 1;
/// Entry type of directories.
pub const ENTRY_DIR: u16 = 2;
/// `$DATA` attribute type.
pub const ATTR_DATA: u32 = 0x80;
/// Most nodes read per tree.
pub const MAX_NODES: usize = 1 << 20;
/// Most runs per file.
pub const MAX_RUNS: usize = 1 << 20;

/// A parsed superblock.
#[derive(Debug, Clone)]
pub struct Superblock {
    /// Block it was read from.
    pub block: u64,
    /// Volume GUID.
    pub guid: [u8; 16],
    /// Checkpoint block numbers.
    pub checkpoints: Vec<u64>,
    /// Self-reference checksum verified (`None` when absent).
    pub crc_ok: Option<bool>,
}

/// A parsed checkpoint.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    /// Block it was read from.
    pub block: u64,
    /// Sequence number (higher is newer).
    pub sequence: u64,
    /// Format version.
    pub version: (u16, u16),
    /// Root references (0 = object table, 1 = allocator).
    pub roots: Vec<BlockRef>,
    /// Self-reference checksum verified.
    pub crc_ok: Option<bool>,
}

fn self_check(b: &[u8], off: usize, g: &Geometry) -> Option<bool> {
    if off == 0 || off >= b.len() {
        return None;
    }
    let r = BlockRef::parse(b, off, g);
    r.verify(b, Some((r.checksum_at, r.checksum.len())))
}

/// Parses the superblock at `block`.
pub fn read_superblock(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Superblock> {
    let (_, b) = read_checked(dev, g, block, b"SUPB")?;
    let h = g.header_len;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(slice(&b, h, 16).get(..16)?);
    let cp_off = le32(&b, h + 32) as usize;
    let cp_n = (le32(&b, h + 36) as usize).min(8);
    let checkpoints: Vec<u64> = (0..cp_n)
        .map(|i| le64(&b, cp_off + 8 * i))
        .filter(|&x| x != 0)
        .collect();
    if checkpoints.is_empty() {
        return None;
    }
    Some(Superblock {
        block,
        guid,
        checkpoints,
        crc_ok: self_check(&b, le32(&b, h + 40) as usize, g),
    })
}

/// Parses the checkpoint at `block`.
pub fn read_checkpoint(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Checkpoint> {
    let (h, b) = read_checked(dev, g, block, b"CHKP")?;
    let o = g.header_len;
    let n = (le32(&b, o + 32) as usize).min(32);
    let roots: Vec<BlockRef> = (0..n)
        .map(|i| BlockRef::parse(&b, le32(&b, o + 36 + 4 * i) as usize, g))
        .collect();
    if roots.first().is_none_or(|r| r.block() == 0) {
        return None;
    }
    let seq = le64(&b, o + 16);
    Some(Checkpoint {
        block,
        sequence: if seq == 0 { h.sequence } else { seq },
        version: (le16(&b, o + 4), le16(&b, o + 6)),
        roots,
        crc_ok: self_check(&b, le32(&b, o + 8) as usize, g),
    })
}

/// A data run in clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First cluster within the file.
    pub vcn: u64,
    /// First cluster on the volume (`None` = sparse).
    pub lcn: Option<u64>,
    /// Clusters.
    pub count: u64,
}

/// A file's `$DATA`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Data {
    /// No data attribute found.
    #[default]
    None,
    /// Stored in the row.
    Resident(Vec<u8>),
    /// Stored in clusters.
    Runs(Vec<Run>),
}

/// Timestamps (FILETIME).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Times {
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub accessed: u64,
}

fn times(v: &[u8], off: usize) -> Times {
    Times {
        created: le64(v, off),
        modified: le64(v, off + 8),
        changed: le64(v, off + 16),
        accessed: le64(v, off + 24),
    }
}

/// A directory-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A sub-directory.
    Dir {
        /// Name.
        name: String,
        /// Its table's object id.
        oid: u64,
        /// Timestamps.
        times: Times,
        /// Attributes.
        attrs: u32,
    },
    /// A file.
    File {
        /// Name.
        name: String,
        /// File id.
        file_id: u64,
        /// Logical size.
        size: u64,
        /// Allocated size.
        alloc: u64,
        /// Timestamps.
        times: Times,
        /// Attributes.
        attrs: u32,
        /// Content.
        data: Data,
    },
}

impl Entry {
    /// The entry's name.
    pub fn name(&self) -> &str {
        match self {
            Entry::Dir { name, .. } | Entry::File { name, .. } => name,
        }
    }
}

fn parse_data(v: &[u8]) -> Data {
    let size = le64(v, 0);
    let n = le32(v, 16) as usize;
    if le32(v, 20) & 1 != 0 {
        let len = usize::try_from(size)
            .unwrap_or(0)
            .min(v.len().saturating_sub(24));
        return Data::Resident(slice(v, 24, len).to_vec());
    }
    let n = n.min(v.len().saturating_sub(24) / 24).min(MAX_RUNS);
    Data::Runs(
        (0..n)
            .map(|i| {
                let o = 24 + 24 * i;
                let lcn = le64(v, o + 8);
                Run {
                    vcn: le64(v, o),
                    lcn: (lcn != u64::MAX).then_some(lcn),
                    count: le64(v, o + 16),
                }
            })
            .collect(),
    )
}

/// Parses a directory-table row (`None` for other row types or damage).
pub fn parse_entry(row: &Row) -> Option<Entry> {
    let k = &row.key;
    if le16(k, 0) != KEY_FILE_NAME || k.len() < 6 {
        return None;
    }
    let name = utf16le(slice(k, 4, k.len() - 4));
    if name.is_empty() {
        return None;
    }
    let v = &row.value;
    match le16(k, 2) {
        ENTRY_DIR if v.len() >= 52 => Some(Entry::Dir {
            name,
            oid: le64(v, 0),
            times: times(v, 16),
            attrs: le32(v, 48),
        }),
        ENTRY_FILE if v.len() >= 64 => {
            let mut data = Data::None;
            if let Some(attrs) = Node::parse(v, 64) {
                for r in attrs.rows.iter().chain(attrs.slack.iter()) {
                    if le32(&r.key, 0) == ATTR_DATA && le16(&r.key, 4) == 0 {
                        data = parse_data(&r.value);
                        break;
                    }
                }
            }
            Some(Entry::File {
                name,
                file_id: le64(v, 40),
                size: le64(v, 48),
                alloc: le64(v, 56),
                times: times(v, 0),
                attrs: le32(v, 32),
                data,
            })
        }
        _ => None,
    }
}

/// Where the superblock in use came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSource {
    /// Block 30.
    Primary,
    /// A backup near the end of the volume.
    Backup(u64),
}

/// The device-independent description of a ReFS volume.
#[derive(Debug, Clone)]
pub struct RefsMeta {
    /// Boot sector.
    pub vbr: Vbr,
    /// Metadata geometry.
    pub geo: Geometry,
    /// Superblock in use.
    pub sb: Superblock,
    /// Which superblock copy.
    pub sb_source: SuperblockSource,
    /// Valid checkpoints, newest first.
    pub checkpoints: Vec<Checkpoint>,
    /// Problems found while opening.
    pub warnings: Vec<String>,
}

/// Superblock candidates: block 30, then the last eight metadata blocks.
pub fn superblock_candidates(dev_len: u64, g: &Geometry) -> Vec<u64> {
    let units = dev_len / g.unit;
    let per = (g.mblock / g.unit).max(1);
    let mut v = vec![SUPERBLOCK_BLOCK];
    for k in 1..=8 {
        if let Some(b) = units.checked_sub(per * k) {
            if b > SUPERBLOCK_BLOCK {
                v.push(b);
            }
        }
    }
    v
}

impl RefsMeta {
    /// Locates the boot sector, superblock and checkpoints on `dev`.
    pub fn open(dev: &dyn BlockDevice) -> Result<Self, BibFsError> {
        let vbr =
            Vbr::find(dev).ok_or_else(|| BibFsError::NotFound("no ReFS boot sector".into()))?;
        let geo = vbr.geometry();
        let mut warnings = Vec::new();
        if vbr.from_backup {
            warnings.push("primary boot sector damaged; using the backup".to_string());
        }
        let dev_len = dev.len().min(vbr.total_bytes().max(dev.len()));
        let mut chosen: Option<(Superblock, SuperblockSource, Vec<Checkpoint>)> = None;
        for (i, blk) in superblock_candidates(dev_len, &geo).into_iter().enumerate() {
            let Some(sb) = read_superblock(dev, &geo, blk) else {
                if i == 0 {
                    warnings.push("primary superblock unreadable".into());
                }
                continue;
            };
            let mut cps: Vec<Checkpoint> = sb
                .checkpoints
                .iter()
                .filter_map(|&c| read_checkpoint(dev, &geo, c))
                .collect();
            if cps.is_empty() {
                warnings.push(format!("superblock at block {blk}: no valid checkpoint"));
                continue;
            }
            cps.sort_by_key(|c| std::cmp::Reverse(c.sequence));
            let missing = sb.checkpoints.len() - cps.len();
            if missing > 0 {
                warnings.push(format!("{missing} checkpoint(s) unreadable"));
            }
            let src = if i == 0 {
                SuperblockSource::Primary
            } else {
                SuperblockSource::Backup(blk)
            };
            chosen = Some((sb, src, cps));
            break;
        }
        let (sb, sb_source, checkpoints) =
            chosen.ok_or_else(|| BibFsError::Corrupt("no usable ReFS superblock".into()))?;
        Ok(Self {
            vbr,
            geo,
            sb,
            sb_source,
            checkpoints,
            warnings,
        })
    }

    /// The current (newest) checkpoint.
    pub fn current(&self) -> Option<&Checkpoint> {
        self.checkpoints.first()
    }

    /// Volume GUID formatted for display.
    pub fn guid(&self) -> String {
        format_uuid(&self.sb.guid)
    }

    /// The volume label of the current checkpoint.
    pub fn label(&self, dev: &dyn BlockDevice) -> Option<String> {
        let cp = self.current()?;
        let objs = objects(dev, &self.geo, cp).0;
        let t = walk(dev, &self.geo, objs.get(&VOLUME_INFO_OID)?, MAX_NODES);
        t.rows
            .iter()
            .find(|r| le16(&r.key, 0) == KEY_LABEL)
            .map(|r| utf16le(&r.value))
            .filter(|s| !s.is_empty())
    }
}

/// The object table of `cp`: object id → table root, and the walk statistics.
pub fn objects(
    dev: &dyn BlockDevice,
    g: &Geometry,
    cp: &Checkpoint,
) -> (HashMap<u64, BlockRef>, TreeRows) {
    let Some(root) = cp.roots.first() else {
        return (HashMap::new(), TreeRows::default());
    };
    let t = walk(dev, g, root, MAX_NODES);
    let map = t
        .rows
        .iter()
        .filter(|r| r.key.len() >= 16)
        .map(|r| (le64(&r.key, 8), BlockRef::parse(&r.value, 0, g)))
        .collect();
    (map, t)
}

/// An opened ReFS volume.
#[derive(Debug)]
pub struct RefsFs {
    dev: Arc<dyn BlockDevice>,
    meta: RefsMeta,
}

impl std::ops::Deref for RefsFs {
    type Target = RefsMeta;

    fn deref(&self) -> &RefsMeta {
        &self.meta
    }
}

impl RefsFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let meta = RefsMeta::open(dev.as_ref())?;
        Ok(Self { dev, meta })
    }

    /// The description.
    pub fn meta(&self) -> &RefsMeta {
        &self.meta
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// Walks a tree.
    pub fn walk(&self, root: &BlockRef) -> TreeRows {
        walk(self.dev(), &self.geo, root, MAX_NODES)
    }

    /// The object table of `cp`.
    pub fn objects(&self, cp: &Checkpoint) -> (HashMap<u64, BlockRef>, TreeRows) {
        objects(self.dev(), &self.geo, cp)
    }

    /// Cluster allocation from the current checkpoint's allocator table (clusters no
    /// allocator row covers count as in use).
    pub fn bitmap(&self) -> Result<Option<BlockBitmap>, BibFsError> {
        let Some(root) = self.current().and_then(|c| c.roots.get(1)) else {
            return Ok(None);
        };
        let t = self.walk(root);
        if t.rows.is_empty() {
            return Ok(None);
        }
        let clusters = self.vbr.total_bytes() / self.geo.cluster;
        let mut bm =
            BlockBitmap::new_bounded(0, self.geo.cluster as u32, clusters, true, self.dev.len())?;
        for r in &t.rows {
            let start = le64(&r.key, 0);
            let count = le64(&r.key, 8);
            let len = le32(&r.value, 4) as usize;
            bm.copy_lsb_bytes(start, count, slice(&r.value, 8, len));
        }
        Ok(Some(bm))
    }
}
