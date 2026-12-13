//! [`HfsVolume`]: an opened HFS+ / HFSX volume — header, special files, fork mapping
//! (with the extents overflow file), attributes and the allocation bitmap.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bib_fs::{read_from_extents, BibFsError, BlockBitmap, ExtentRun};
use bib_io::BlockDevice;

use crate::btree::{BTree, Overlay};
use crate::bytes::{be16, be32};
use crate::catalog::{
    self, CatalogKey, CatalogRecord, CNID_ALLOCATION, CNID_ATTRIBUTES, CNID_CATALOG, CNID_EXTENTS,
};
use crate::volume::{
    self, parse_extent_record, Extent, ForkData, HeaderSource, Located, VolumeHeader,
};

/// Fork type of a data fork in extent keys.
pub const FORK_DATA: u8 = 0x00;
/// Fork type of a resource fork in extent keys.
pub const FORK_RSRC: u8 = 0xFF;
/// Most overflow extent records followed for one fork.
const MAX_OVERFLOW_RECORDS: usize = 1 << 20;
/// Largest attribute value read.
pub const MAX_ATTR_SIZE: u64 = 16 << 20;
/// Name of the transparent-compression attribute.
pub const DECMPFS_ATTR: &str = "com.apple.decmpfs";

/// Inline attribute record type.
const ATTR_INLINE: u32 = 0x10;
/// Fork-data attribute record type.
const ATTR_FORK: u32 = 0x20;
/// Extents continuation attribute record type.
const ATTR_EXTENTS: u32 = 0x30;

/// Where allocation blocks live on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Device byte offset of allocation block 0.
    pub base: u64,
    /// Allocation block size.
    pub block_size: u32,
    /// Allocation blocks in the volume.
    pub total_blocks: u32,
}

impl Geometry {
    /// Device byte offset of allocation block `b`.
    pub fn block_phys(&self, b: u64) -> u64 {
        self.base
            .saturating_add(b.saturating_mul(u64::from(self.block_size)))
    }

    /// Extent runs of `extents` laid end to end from file block `first_block`, appended
    /// to `out`. Returns the next file block.
    pub fn push_runs(&self, extents: &[Extent], first_block: u64, out: &mut Vec<ExtentRun>) -> u64 {
        let bs = u64::from(self.block_size);
        let total = u64::from(self.total_blocks);
        let mut fb = first_block;
        for e in extents {
            let count = u64::from(e.block_count);
            // Extents past the end of the volume are not trusted.
            let phys = (u64::from(e.start_block) + count <= total)
                .then(|| self.block_phys(u64::from(e.start_block)));
            out.push(ExtentRun {
                logical_offset: fb * bs,
                phys_offset: phys,
                len: count * bs,
            });
            fb += count;
        }
        fb
    }

    /// The content runs of a fork: its inline extents, then overflow records from
    /// `tree` and from `extra` (keyed by start block), trimmed to the logical size.
    pub fn fork_runs(
        &self,
        tree: Option<&BTree>,
        cnid: u32,
        fork_type: u8,
        fork: &ForkData,
        extra: &BTreeMap<u32, Vec<Extent>>,
    ) -> (Vec<ExtentRun>, Vec<String>) {
        let mut warnings = Vec::new();
        let mut out = Vec::new();
        let mut fb = self.push_runs(&fork.extents, 0, &mut out);
        if fork.needs_overflow() && cnid != CNID_EXTENTS {
            let mut records: BTreeMap<u32, Vec<Extent>> = BTreeMap::new();
            if let Some(t) = tree {
                let mut n = 0usize;
                let r = t.search(
                    &|k| match (be32(k, 4), k.get(2)) {
                        (Some(f), Some(&ft)) => (f, ft).cmp(&(cnid, fork_type)),
                        _ => Ordering::Less,
                    },
                    &mut |k, d| {
                        n += 1;
                        if let Some(r) = OverflowRecord::parse(k, d) {
                            records.insert(r.start_block, r.extents);
                        }
                        n < MAX_OVERFLOW_RECORDS
                    },
                );
                if let Err(e) = r {
                    warnings.push(format!("CNID {cnid}: extents overflow lookup failed: {e}"));
                }
            }
            for (k, v) in extra {
                records.entry(*k).or_insert_with(|| v.clone());
            }
            let want = u64::from(fork.total_blocks);
            while fb < want {
                let Some(ext) = u32::try_from(fb).ok().and_then(|b| records.get(&b)) else {
                    warnings.push(format!(
                        "CNID {cnid}: overflow extents for file block {fb} not found"
                    ));
                    break;
                };
                if ext.is_empty() {
                    break;
                }
                fb = self.push_runs(ext, fb, &mut out);
            }
        }
        (trim_runs(out, fork.logical_size), warnings)
    }
}

/// An opened HFS+ / HFSX volume.
pub struct HfsVolume {
    dev: Arc<dyn BlockDevice>,
    located: Located,
    geo: Geometry,
    extents_tree: Option<BTree>,
    catalog: BTree,
    attributes: Option<BTree>,
    warnings: Vec<String>,
    bitmap: Mutex<Option<Arc<BlockBitmap>>>,
}

impl std::fmt::Debug for HfsVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HfsVolume")
            .field("header", &self.located.header)
            .field("source", &self.located.source)
            .field("base", &self.located.base)
            .finish()
    }
}

/// A parsed extents-overflow leaf record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverflowRecord {
    /// File CNID.
    pub file_id: u32,
    /// [`FORK_DATA`] or [`FORK_RSRC`].
    pub fork_type: u8,
    /// First file allocation block the record maps.
    pub start_block: u32,
    /// Up to eight extents.
    pub extents: Vec<Extent>,
}

impl OverflowRecord {
    /// Parses a leaf record's key and data.
    pub fn parse(key: &[u8], data: &[u8]) -> Option<Self> {
        if be16(key, 0)? != 10 || data.len() < 64 {
            return None;
        }
        let fork_type = *key.get(2)?;
        if fork_type != FORK_DATA && fork_type != FORK_RSRC {
            return None;
        }
        Some(Self {
            file_id: be32(key, 4)?,
            fork_type,
            start_block: be32(key, 8)?,
            extents: parse_extent_record(data, 0)?,
        })
    }
}

/// Parses an attributes key: `(file_id, start_block, name)`.
pub fn parse_attr_key(k: &[u8]) -> Option<(u32, u32, Vec<u16>)> {
    let kl = usize::from(be16(k, 0)?);
    let file_id = be32(k, 4)?;
    let start = be32(k, 8)?;
    let n = usize::from(be16(k, 12)?);
    if n > 127 || 12 + 2 * n > kl {
        return None;
    }
    let mut name = Vec::with_capacity(n);
    for i in 0..n {
        name.push(be16(k, 14 + 2 * i)?);
    }
    Some((file_id, start, name))
}

fn cmp_attr_key(k: &[u8], file_id: u32, name: &[u16]) -> Ordering {
    match parse_attr_key(k) {
        Some((f, _, n)) => f.cmp(&file_id).then_with(|| n.as_slice().cmp(name)),
        None => Ordering::Less,
    }
}

/// Inline value of an inline attribute record (`None` for other record types).
pub fn attr_inline_value(data: &[u8]) -> Option<&[u8]> {
    if be32(data, 0)? != ATTR_INLINE {
        return None;
    }
    let size = usize::try_from(be32(data, 12)?).ok()?;
    data.get(16..16 + size)
}

impl HfsVolume {
    /// Opens the volume on `dev`, using the primary header or, failing that, the
    /// alternate one.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let located = volume::locate(dev.as_ref())
            .ok_or_else(|| BibFsError::Corrupt("no valid HFS+ volume header".into()))?;
        Self::open_located(dev, located)
    }

    /// Opens the volume described by `located`.
    pub fn open_located(dev: Arc<dyn BlockDevice>, located: Located) -> Result<Self, BibFsError> {
        let mut warnings = Vec::new();
        if let (Some(e), HeaderSource::Alternate { offset }) =
            (&located.primary_error, located.source)
        {
            warnings.push(format!(
                "primary volume header unusable ({e}); using the alternate header at byte \
                 {offset}"
            ));
        }
        let h = &located.header;
        let geo = Geometry {
            base: located.base,
            block_size: h.block_size,
            total_blocks: h.total_blocks,
        };
        let none = BTreeMap::new();
        let open_tree = |runs: Vec<ExtentRun>, size: u64| {
            BTree::open(Arc::clone(&dev), Arc::new(runs), size, None)
        };
        // The extents file never overflows into itself.
        let mut extents_tree = None;
        if h.extents_file.logical_size > 0 {
            let (runs, _) = geo.fork_runs(None, CNID_EXTENTS, FORK_DATA, &h.extents_file, &none);
            match open_tree(runs, h.extents_file.logical_size) {
                Ok(t) => extents_tree = Some(t),
                Err(e) => warnings.push(format!("extents overflow file unusable: {e}")),
            }
        }
        let (runs, w) = geo.fork_runs(
            extents_tree.as_ref(),
            CNID_CATALOG,
            FORK_DATA,
            &h.catalog_file,
            &none,
        );
        warnings.extend(w);
        let catalog = open_tree(runs, h.catalog_file.logical_size)
            .map_err(|e| BibFsError::Corrupt(format!("catalog file: {e}")))?;
        let mut attributes = None;
        if h.attributes_file.logical_size > 0 {
            let (runs, w) = geo.fork_runs(
                extents_tree.as_ref(),
                CNID_ATTRIBUTES,
                FORK_DATA,
                &h.attributes_file,
                &none,
            );
            warnings.extend(w);
            match open_tree(runs, h.attributes_file.logical_size) {
                Ok(t) => attributes = Some(t),
                Err(e) => warnings.push(format!("attributes file unusable: {e}")),
            }
        }
        Ok(Self {
            dev,
            located,
            geo,
            extents_tree,
            catalog,
            attributes,
            warnings,
            bitmap: Mutex::new(None),
        })
    }

    /// The device.
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// The volume header in use.
    pub fn header(&self) -> &VolumeHeader {
        &self.located.header
    }

    /// Where the header came from, wrapper and base offset.
    pub fn located(&self) -> &Located {
        &self.located
    }

    /// Device byte offset of allocation block 0.
    pub fn base(&self) -> u64 {
        self.located.base
    }

    /// Allocation block size.
    pub fn block_size(&self) -> u32 {
        self.located.header.block_size
    }

    /// Problems found while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The catalog B-tree.
    pub fn catalog(&self) -> &BTree {
        &self.catalog
    }

    /// The catalog viewed through a journal overlay.
    pub fn catalog_with(&self, overlay: Option<Overlay>) -> Result<BTree, BibFsError> {
        self.catalog.with_overlay(overlay)
    }

    /// The extents overflow B-tree, if usable.
    pub fn extents_tree(&self) -> Option<&BTree> {
        self.extents_tree.as_ref()
    }

    /// The attributes B-tree, if present.
    pub fn attributes_tree(&self) -> Option<&BTree> {
        self.attributes.as_ref()
    }

    /// Records used to judge carved catalog records.
    pub fn plausibility(&self) -> catalog::Plausibility {
        catalog::Plausibility {
            total_blocks: self.located.header.total_blocks,
            block_size: self.block_size(),
        }
    }

    /// Block geometry.
    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// Device byte offset of allocation block `b`.
    pub fn block_phys(&self, b: u64) -> u64 {
        self.geo.block_phys(b)
    }

    /// The content runs of a fork (inline plus overflow extents), trimmed to its size.
    /// Missing overflow extents are reported in the warnings (that tail reads as zeros).
    pub fn fork_runs(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &ForkData,
    ) -> (Vec<ExtentRun>, Vec<String>) {
        self.fork_runs_with(cnid, fork_type, fork, &BTreeMap::new())
    }

    /// Like [`fork_runs`](Self::fork_runs), with extra overflow records (e.g. recovered
    /// from the journal) keyed by start block, used where the overflow file has none.
    pub fn fork_runs_with(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &ForkData,
        extra: &BTreeMap<u32, Vec<Extent>>,
    ) -> (Vec<ExtentRun>, Vec<String>) {
        self.geo
            .fork_runs(self.extents_tree.as_ref(), cnid, fork_type, fork, extra)
    }

    /// Reads up to `len` bytes of a fork (bounded by [`MAX_ATTR_SIZE`]).
    pub fn read_runs(
        &self,
        runs: &[ExtentRun],
        size: u64,
        len: u64,
    ) -> Result<Vec<u8>, BibFsError> {
        let n = usize::try_from(len.min(size).min(MAX_ATTR_SIZE))
            .map_err(|_| BibFsError::LimitExceeded("fork too large".into()))?;
        let mut b = vec![0u8; n];
        let got = read_from_extents(self.dev.as_ref(), runs, size, 0, &mut b)?;
        b.truncate(got);
        Ok(b)
    }

    /// The value of attribute `name` of `file_id`, if present.
    pub fn attribute(&self, file_id: u32, name: &str) -> Result<Option<Vec<u8>>, BibFsError> {
        let Some(t) = &self.attributes else {
            return Ok(None);
        };
        let units = catalog::encode_name(name);
        let mut inline = None;
        let mut fork: Option<ForkData> = None;
        let mut more: BTreeMap<u32, Vec<Extent>> = BTreeMap::new();
        t.search(&|k| cmp_attr_key(k, file_id, &units), &mut |k, d| {
            match be32(d, 0) {
                Some(ATTR_INLINE) => {
                    inline = attr_inline_value(d).map(<[u8]>::to_vec);
                    return false;
                }
                Some(ATTR_FORK) => fork = ForkData::parse(d, 8),
                Some(ATTR_EXTENTS) => {
                    if let (Some((_, start, _)), Some(e)) =
                        (parse_attr_key(k), parse_extent_record(d, 8))
                    {
                        more.insert(start, e);
                    }
                }
                _ => {}
            }
            more.len() < 4096
        })?;
        if inline.is_some() {
            return Ok(inline);
        }
        let Some(f) = fork else {
            return Ok(None);
        };
        let mut runs = Vec::new();
        let mut fb = self.geo.push_runs(&f.extents, 0, &mut runs);
        while fb < u64::from(f.total_blocks) {
            let Some(e) = u32::try_from(fb).ok().and_then(|b| more.get(&b)) else {
                break;
            };
            if e.is_empty() {
                break;
            }
            fb = self.geo.push_runs(e, fb, &mut runs);
        }
        let runs = trim_runs(runs, f.logical_size);
        Ok(Some(self.read_runs(
            &runs,
            f.logical_size,
            f.logical_size,
        )?))
    }

    /// The volume name: the name of the root folder (first catalog leaf record).
    pub fn volume_name(&self) -> Option<String> {
        let bytes = self
            .catalog
            .read_node(self.catalog.header.first_leaf)
            .ok()?;
        let node = crate::btree::Node::parse(&bytes).ok()?;
        for i in 0..node.len().min(4) {
            let (k, d) = crate::btree::split_record(node.record(i)?, None)?;
            let (key, _) = CatalogKey::parse(k)?;
            if key.parent_id == catalog::CNID_ROOT_PARENT {
                if let Some(CatalogRecord::Folder(_)) = CatalogRecord::parse(d) {
                    return Some(key.display_name());
                }
            }
        }
        None
    }

    /// The allocation bitmap (cached): one bit per allocation block, MSB first.
    pub fn allocation_bitmap(&self) -> Result<Arc<BlockBitmap>, BibFsError> {
        let mut guard = self
            .bitmap
            .lock()
            .map_err(|_| BibFsError::Other("bitmap cache poisoned".into()))?;
        if let Some(b) = guard.as_ref() {
            return Ok(Arc::clone(b));
        }
        let h = &self.located.header;
        let total = u64::from(h.total_blocks);
        let (runs, _) = self.fork_runs(CNID_ALLOCATION, FORK_DATA, &h.allocation_file);
        let size = h.allocation_file.logical_size;
        // Bounded by the device, so a crafted block count cannot force a huge bitmap.
        let mut bm =
            BlockBitmap::new_bounded(self.base(), h.block_size, total, false, self.dev.len())?;
        let total = bm.block_count();
        let need = total.div_ceil(8).min(size);
        let mut chunk = vec![0u8; 1 << 20];
        let mut off = 0u64;
        let mut run_start: Option<u64> = None;
        while off < need {
            let n = usize::try_from((need - off).min(chunk.len() as u64)).unwrap_or(0);
            let Some(buf) = chunk.get_mut(..n) else { break };
            let got = read_from_extents(self.dev.as_ref(), &runs, size, off, buf)?;
            for (i, &byte) in buf.iter().take(got).enumerate() {
                let first = (off + i as u64) * 8;
                for bit in 0..8u64 {
                    let set = byte & (0x80 >> bit) != 0;
                    match (set, run_start) {
                        (true, None) => run_start = Some(first + bit),
                        (false, Some(s)) => {
                            bm.set_range(s, first + bit - s, true);
                            run_start = None;
                        }
                        _ => {}
                    }
                }
            }
            if got == 0 {
                break;
            }
            off += got as u64;
        }
        if let Some(s) = run_start {
            bm.set_range(s, off * 8 - s, true);
        }
        // Blocks the allocation file does not cover are treated as allocated.
        if off * 8 < total {
            bm.set_range(off * 8, total - off * 8, true);
        }
        let bm = Arc::new(bm);
        *guard = Some(Arc::clone(&bm));
        Ok(bm)
    }
}

/// Drops runs at or beyond `size` and shortens the last one to end at `size`.
pub fn trim_runs(runs: Vec<ExtentRun>, size: u64) -> Vec<ExtentRun> {
    runs.into_iter()
        .filter(|r| r.logical_offset < size)
        .map(|mut r| {
            r.len = r.len.min(size - r.logical_offset);
            r
        })
        .filter(|r| r.len > 0)
        .collect()
}
