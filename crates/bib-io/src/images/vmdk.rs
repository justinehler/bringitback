//! VMware VMDK images (`.vmdk`).
//!
//! Supported layouts:
//!
//! * **hosted sparse extents** (`KDMV` magic): `monolithicSparse`, `twoGbMaxExtentSparse`
//!   extents and `streamOptimized` (deflate-compressed grains, grain directory at the end
//!   of the file located through the footer). A little-endian 512-byte header gives the
//!   capacity, grain size and grain directory (GD); each GD entry locates a grain table
//!   (GT) whose entries give each grain's sector offset (0 = unallocated, 1 = zeroed);
//! * **descriptor files** (`# Disk DescriptorFile`) listing `FLAT`, `VMFS`, `SPARSE` and
//!   `ZERO` extents (`monolithicFlat`, `twoGbMaxExtentFlat`, ESXi `vmfs`, ...), opened
//!   relative to the descriptor and joined into one device.
//!
//! Differencing (snapshot) disks naming a parent through `parentCID` and
//! `parentFileNameHint` are supported when opened by path (or via
//! [`VmdkBlockDevice::with_parent`] / [`VmdkBlockDevice::from_descriptor_with_parent`]).
//! Raw device mappings and ESXi `SESPARSE`/`VMFSSPARSE` extents are rejected as unsupported.

use std::collections::HashMap;
use std::path::{Component, Path};
use std::sync::Arc;

use super::raw_split::ConcatBlockDevice;
use super::util::{
    add, copy_padded, corrupt, le_u16, le_u32, le_u64, mul, read_head, read_mapped,
    read_parent_padded, read_vec, unsupported, ChainGuard, Lru, MAX_TABLE_BYTES, MAX_UNIT_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result, SliceBlockDevice};

/// `KDMV` as stored on disk.
pub(crate) const SPARSE_MAGIC: [u8; 4] = *b"KDMV";
const GD_AT_END: u64 = u64::MAX;
const SECTOR: u64 = 512;
const FLAG_COMPRESSED: u32 = 1 << 16;
const NO_PARENT: &str = "ffffffff";

/// One hosted sparse extent (`KDMV`).
pub(crate) struct SparseExtent {
    inner: Arc<dyn BlockDevice>,
    parent: Option<(Arc<dyn BlockDevice>, u64)>,
    capacity: u64,
    grain_bytes: u64,
    gtes_per_gt: u64,
    gd: Vec<u32>,
    compressed: bool,
    gt_cache: Lru<Vec<u32>>,
    grain_cache: Lru<Vec<u8>>,
    descriptor: Option<String>,
}

struct SparseHeader {
    flags: u32,
    capacity: u64,
    grain: u64,
    desc_offset: u64,
    desc_size: u64,
    gtes: u32,
    rgd: u64,
    gd: u64,
    compress_algorithm: u16,
}

fn parse_sparse_header(h: &[u8]) -> Result<SparseHeader> {
    if !h.starts_with(&SPARSE_MAGIC) {
        return Err(corrupt("VMDK sparse magic `KDMV` not found"));
    }
    let version = le_u32(h, 4)?;
    if !(1..=3).contains(&version) {
        return Err(unsupported(format!("VMDK sparse extent version {version}")));
    }
    Ok(SparseHeader {
        flags: le_u32(h, 8)?,
        capacity: le_u64(h, 12)?,
        grain: le_u64(h, 20)?,
        desc_offset: le_u64(h, 28)?,
        desc_size: le_u64(h, 36)?,
        gtes: le_u32(h, 44)?,
        rgd: le_u64(h, 48)?,
        gd: le_u64(h, 56)?,
        compress_algorithm: le_u16(h, 77)?,
    })
}

impl SparseExtent {
    pub(crate) fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::new_with_parent(inner, None, false)
    }

    pub(crate) fn new_with_parent(
        inner: Arc<dyn BlockDevice>,
        parent: Option<(Arc<dyn BlockDevice>, u64)>,
        allow_differencing: bool,
    ) -> Result<Self> {
        let head: [u8; 512] = read_head(inner.as_ref(), 0)?;
        let mut h = parse_sparse_header(&head)?;
        if h.gd == GD_AT_END {
            // streamOptimized: the real header is the footer, 1024 bytes before EOF.
            let len = inner.len();
            if len < 1536 {
                return Err(corrupt("streamOptimized VMDK too short for its footer"));
            }
            let foot: [u8; 512] = read_head(inner.as_ref(), len - 1024)?;
            h = parse_sparse_header(&foot)
                .map_err(|e| corrupt(format!("streamOptimized VMDK footer: {e}")))?;
            if h.gd == GD_AT_END {
                return Err(corrupt(
                    "streamOptimized VMDK footer lacks a grain directory",
                ));
            }
        }
        if h.gd == 0 {
            h.gd = h.rgd;
        }
        if h.grain == 0 || mul(h.grain, SECTOR)? > MAX_UNIT_BYTES {
            return Err(corrupt(format!("invalid VMDK grain size {}", h.grain)));
        }
        if h.gtes == 0 || u64::from(h.gtes) * 4 > MAX_TABLE_BYTES {
            return Err(corrupt(format!("invalid VMDK grain table size {}", h.gtes)));
        }
        let compressed = h.flags & FLAG_COMPRESSED != 0;
        if compressed && h.compress_algorithm != 1 {
            return Err(unsupported(format!(
                "VMDK compression algorithm {}",
                h.compress_algorithm
            )));
        }
        let size = mul(h.capacity, SECTOR)?;
        let grain_bytes = h.grain * SECTOR;
        let gtes = u64::from(h.gtes);
        let gd_entries = h.capacity.div_ceil(mul(gtes, h.grain)?);
        let raw = read_vec(
            inner.as_ref(),
            mul(h.gd, SECTOR)?,
            mul(gd_entries, 4)?,
            MAX_TABLE_BYTES,
            "VMDK grain directory",
        )?;
        let gd = super::util::le_u32_table(&raw);
        let descriptor = if h.desc_offset > 0 && h.desc_size > 0 && h.desc_size <= 2048 {
            read_vec(
                inner.as_ref(),
                mul(h.desc_offset, SECTOR)?,
                h.desc_size * SECTOR,
                MAX_TABLE_BYTES,
                "VMDK embedded descriptor",
            )
            .ok()
            .map(|b| {
                let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                String::from_utf8_lossy(b.get(..end).unwrap_or_default()).into_owned()
            })
        } else {
            None
        };
        if !allow_differencing && parent.is_none() {
            if let Some(d) = &descriptor {
                reject_differencing(&parse_descriptor_keys(d))?;
            }
        }
        Ok(Self {
            inner,
            parent,
            capacity: size,
            grain_bytes,
            gtes_per_gt: gtes,
            gd,
            compressed,
            gt_cache: Lru::new(32),
            grain_cache: Lru::new(16),
            descriptor,
        })
    }

    fn read_unallocated(&self, grain: u64, within: u64, dst: &mut [u8]) -> Result<()> {
        if let Some((parent, base)) = &self.parent {
            let off = add(add(*base, mul(grain, self.grain_bytes)?)?, within)?;
            read_parent_padded(parent.as_ref(), off, dst)
        } else {
            dst.fill(0);
            Ok(())
        }
    }

    fn read_grain(&self, grain: u64, within: u64, dst: &mut [u8]) -> Result<()> {
        let gd_entry = usize::try_from(grain / self.gtes_per_gt)
            .ok()
            .and_then(|i| self.gd.get(i))
            .copied()
            .unwrap_or(0);
        if gd_entry == 0 {
            return self.read_unallocated(grain, within, dst);
        }
        let gt = self.gt_cache.get_or_load(u64::from(gd_entry), || {
            let raw = read_vec(
                self.inner.as_ref(),
                mul(u64::from(gd_entry), SECTOR)?,
                self.gtes_per_gt * 4,
                MAX_TABLE_BYTES,
                "VMDK grain table",
            )?;
            Ok(super::util::le_u32_table(&raw))
        })?;
        let gte = u64::from(
            gt.get((grain % self.gtes_per_gt) as usize)
                .copied()
                .unwrap_or(0),
        );
        if gte == 0 {
            // 0: unallocated (delegate to parent if differencing, else zeros).
            return self.read_unallocated(grain, within, dst);
        }
        if gte == 1 {
            // 1: explicitly zeroed grain (always zeros, even in differencing disks).
            dst.fill(0);
            return Ok(());
        }
        let at = mul(gte, SECTOR)?;
        if !self.compressed {
            return self.inner.read_exact_at(add(at, within)?, dst);
        }
        let data = self.grain_cache.get_or_load(gte, || {
            let marker: [u8; 12] = read_head(self.inner.as_ref(), at)?;
            let size = u64::from(le_u32(&marker, 8)?);
            if size == 0 {
                return Err(corrupt("VMDK grain table points at a metadata marker"));
            }
            let src = read_vec(
                self.inner.as_ref(),
                add(at, 12)?,
                size,
                2 * self.grain_bytes + 4096,
                "VMDK compressed grain",
            )?;
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&src, self.grain_bytes as usize)
                .map_err(|e| corrupt(format!("VMDK compressed grain: {e}")))
        })?;
        copy_padded(&data, within, dst);
        Ok(())
    }
}

impl BlockDevice for SparseExtent {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(self.capacity, self.grain_bytes, offset, buf, |g, w, d| {
            self.read_grain(g, w, d)
        })
    }
    fn len(&self) -> u64 {
        self.capacity
    }
}

/// A device of `len` zero bytes (`ZERO` extents).
struct ZeroDevice(u64);

impl BlockDevice for ZeroDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let n = usize::try_from((buf.len() as u64).min(self.0.saturating_sub(offset))).unwrap_or(0);
        if let Some(d) = buf.get_mut(..n) {
            d.fill(0);
        }
        Ok(n)
    }
    fn len(&self) -> u64 {
        self.0
    }
}

/// One extent line of a descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtentLine {
    access: String,
    sectors: u64,
    kind: String,
    file: Option<String>,
    offset: u64,
}

fn parse_descriptor_keys(text: &str) -> HashMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_string(),
            )
        })
        .collect()
}

fn reject_differencing(keys: &HashMap<String, String>) -> Result<()> {
    match keys.get("parentcid") {
        Some(p) if !p.eq_ignore_ascii_case(NO_PARENT) => Err(unsupported(
            "differencing (snapshot) VMDK: open by path or pass its parent device with \
             `with_parent` / `from_descriptor_with_parent`",
        )),
        _ => Ok(()),
    }
}

/// Returns `Some(parentFileNameHint)` when `parentCID` is present and not `ffffffff`.
fn parent_hint_from_keys(keys: &HashMap<String, String>) -> Result<Option<String>> {
    match keys.get("parentcid") {
        Some(p) if !p.eq_ignore_ascii_case(NO_PARENT) => {
            let hint = keys
                .get("parentfilenamehint")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    corrupt("differencing VMDK specifies parentCID without parentFileNameHint")
                })?;
            Ok(Some(hint.to_string()))
        }
        _ => Ok(None),
    }
}

pub(crate) fn parse_extent_lines(text: &str) -> Result<Vec<ExtentLine>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        let Some(access) = words.next() else { continue };
        let access = access.to_ascii_uppercase();
        if !matches!(access.as_str(), "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        let sectors = words
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| corrupt(format!("VMDK extent line `{line}` has no size")))?;
        let kind = words
            .next()
            .ok_or_else(|| corrupt(format!("VMDK extent line `{line}` has no type")))?
            .to_ascii_uppercase();
        let (file, rest) = match line.find('"') {
            Some(q) => {
                let after = line.get(q + 1..).unwrap_or_default();
                let close = after.find('"').ok_or_else(|| {
                    corrupt(format!("VMDK extent line `{line}`: unterminated name"))
                })?;
                (
                    Some(after.get(..close).unwrap_or_default().to_string()),
                    after.get(close + 1..).unwrap_or_default(),
                )
            }
            None => (None, ""),
        };
        let offset = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        out.push(ExtentLine {
            access,
            sectors,
            kind,
            file,
            offset,
        });
    }
    Ok(out)
}

/// What a [`VmdkBlockDevice`] was built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmdkLayout {
    /// A single hosted sparse file (`monolithicSparse` or `streamOptimized`).
    Sparse {
        /// `true` for compressed (`streamOptimized`) grains.
        compressed: bool,
    },
    /// A text descriptor naming one or more extents.
    Descriptor {
        /// The descriptor's `createType`, if present.
        create_type: Option<String>,
        /// Number of extents.
        extents: usize,
    },
}

/// A read-only view of the virtual disk inside a VMDK image (standalone or differencing
/// chain).
pub struct VmdkBlockDevice {
    inner: Arc<dyn BlockDevice>,
    layout: VmdkLayout,
    descriptor: Option<String>,
    parent_hint: Option<String>,
    has_parent: bool,
}

impl std::fmt::Debug for VmdkBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmdkBlockDevice")
            .field("size", &self.inner.len())
            .field("layout", &self.layout)
            .field("has_parent", &self.has_parent)
            .finish()
    }
}

/// Largest descriptor file read as text.
const MAX_DESCRIPTOR: u64 = 1 << 20;

/// `true` if `head` starts like a VMDK text descriptor.
pub(crate) fn is_descriptor(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    let t = text.trim_start();
    t.starts_with("# Disk DescriptorFile") || t.contains("createType=")
}

impl VmdkBlockDevice {
    /// Opens a `.vmdk` file read-only: either a sparse extent or a descriptor whose
    /// extents and any differencing parent chain (`parentCID` / `parentFileNameHint`) are
    /// resolved relative to the image's directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut guard = ChainGuard::new();
        Self::open_chain(path.as_ref(), &mut guard)
    }

    pub(crate) fn open_chain(path: &Path, guard: &mut ChainGuard) -> Result<Self> {
        let canon = guard.enter(path)?;
        let file: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&canon)?);
        let head: [u8; 512] = read_head(file.as_ref(), 0)?;
        if head.starts_with(&SPARSE_MAGIC) {
            let mut extent = SparseExtent::new_with_parent(file, None, true)?;
            let parent_hint = extent
                .descriptor
                .as_deref()
                .map(|d| parent_hint_from_keys(&parse_descriptor_keys(d)))
                .transpose()?
                .flatten();
            let has_parent = if let Some(hint) = &parent_hint {
                let parent_path = ChainGuard::resolve_parent(&canon, hint, "VMDK")?;
                let (parent_dev, _) = super::open_image_chain(&parent_path, guard)?;
                extent.parent = Some((parent_dev, 0));
                true
            } else {
                false
            };
            let layout = VmdkLayout::Sparse {
                compressed: extent.compressed,
            };
            let descriptor = extent.descriptor.take();
            return Ok(Self {
                inner: Arc::new(extent),
                layout,
                descriptor,
                parent_hint,
                has_parent,
            });
        }
        if !is_descriptor(&head) {
            return Err(corrupt("not a VMDK sparse extent or descriptor file"));
        }
        let text = read_vec(
            file.as_ref(),
            0,
            file.len(),
            MAX_DESCRIPTOR,
            "VMDK descriptor",
        )?;
        let text = String::from_utf8_lossy(&text);
        let keys = parse_descriptor_keys(&text);
        let parent_hint = parent_hint_from_keys(&keys)?;
        let parent = if let Some(hint) = &parent_hint {
            let parent_path = ChainGuard::resolve_parent(&canon, hint, "VMDK")?;
            let (parent_dev, _) = super::open_image_chain(&parent_path, guard)?;
            Some(parent_dev)
        } else {
            None
        };
        let dir = canon.parent().unwrap_or_else(|| Path::new(""));
        Self::build_from_descriptor(&text, &keys, parent, parent_hint, |name| {
            let rel = Path::new(name);
            if name.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
                return Err(unsupported(format!(
                    "VMDK extent `{name}` is not a plain relative path"
                )));
            }
            let full = dir.join(rel);
            // Opening a FIFO blocks until a writer appears and a device node is not an
            // extent file: only regular files (after following symlinks) are opened.
            let meta = std::fs::metadata(&full)
                .map_err(|e| std::io::Error::new(e.kind(), format!("VMDK extent `{name}`: {e}")))?;
            if !meta.is_file() {
                return Err(unsupported(format!(
                    "VMDK extent `{name}` is not a regular file"
                )));
            }
            let dev = FileBlockDevice::open(&full)
                .map_err(|e| std::io::Error::new(e.kind(), format!("VMDK extent `{name}`: {e}")))?;
            Ok(Arc::new(dev) as Arc<dyn BlockDevice>)
        })
    }

    /// Parses a standalone sparse extent (`KDMV`) held by `inner`. Differencing disks
    /// need their parent; use [`VmdkBlockDevice::open`] or
    /// [`VmdkBlockDevice::with_parent`].
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let mut extent = SparseExtent::new(inner)?;
        let layout = VmdkLayout::Sparse {
            compressed: extent.compressed,
        };
        let descriptor = extent.descriptor.take();
        Ok(Self {
            inner: Arc::new(extent),
            layout,
            descriptor,
            parent_hint: None,
            has_parent: false,
        })
    }

    /// Parses a differencing sparse extent (`KDMV`) held by `inner`, falling back to
    /// `parent` for unallocated grains.
    pub fn with_parent(inner: Arc<dyn BlockDevice>, parent: Arc<dyn BlockDevice>) -> Result<Self> {
        let mut extent = SparseExtent::new_with_parent(inner, Some((parent, 0)), true)?;
        let parent_hint = extent
            .descriptor
            .as_deref()
            .and_then(|d| parse_descriptor_keys(d).remove("parentfilenamehint"));
        let layout = VmdkLayout::Sparse {
            compressed: extent.compressed,
        };
        let descriptor = extent.descriptor.take();
        Ok(Self {
            inner: Arc::new(extent),
            layout,
            descriptor,
            parent_hint,
            has_parent: true,
        })
    }

    /// Builds a standalone disk from descriptor `text`, calling `open_extent` with each
    /// extent's file name.
    pub fn from_descriptor(
        text: &str,
        open_extent: impl FnMut(&str) -> Result<Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let keys = parse_descriptor_keys(text);
        reject_differencing(&keys)?;
        Self::build_from_descriptor(text, &keys, None, None, open_extent)
    }

    /// Builds a differencing disk from descriptor `text`, falling back to `parent` for
    /// unallocated grains in sparse extents.
    pub fn from_descriptor_with_parent(
        text: &str,
        parent: Arc<dyn BlockDevice>,
        open_extent: impl FnMut(&str) -> Result<Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let keys = parse_descriptor_keys(text);
        let parent_hint = keys.get("parentfilenamehint").cloned();
        Self::build_from_descriptor(text, &keys, Some(parent), parent_hint, open_extent)
    }

    fn build_from_descriptor(
        text: &str,
        keys: &HashMap<String, String>,
        parent: Option<Arc<dyn BlockDevice>>,
        parent_hint: Option<String>,
        mut open_extent: impl FnMut(&str) -> Result<Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let lines = parse_extent_lines(text)?;
        if lines.is_empty() {
            return Err(corrupt("VMDK descriptor lists no extents"));
        }
        let has_parent = parent.is_some();
        let mut parts: Vec<(u64, Arc<dyn BlockDevice>)> = Vec::with_capacity(lines.len());
        let mut virt_off = 0u64;
        for ext in &lines {
            let len = mul(ext.sectors, SECTOR)?;
            let dev: Arc<dyn BlockDevice> = if ext.access == "NOACCESS" || ext.kind == "ZERO" {
                Arc::new(ZeroDevice(len))
            } else {
                let name = ext
                    .file
                    .as_deref()
                    .ok_or_else(|| corrupt(format!("VMDK {} extent without a file", ext.kind)))?;
                match ext.kind.as_str() {
                    "FLAT" | "VMFS" => {
                        let file = open_extent(name)?;
                        Arc::new(SliceBlockDevice::new(file, mul(ext.offset, SECTOR)?, len))
                    }
                    "SPARSE" => {
                        let ext_parent = parent.as_ref().map(|p| (Arc::clone(p), virt_off));
                        Arc::new(SparseExtent::new_with_parent(
                            open_extent(name)?,
                            ext_parent,
                            has_parent,
                        )?)
                    }
                    other => {
                        return Err(unsupported(format!("VMDK extent type {other}")));
                    }
                }
            };
            parts.push((len, dev));
            virt_off = add(virt_off, len)?;
        }
        Ok(Self {
            inner: Arc::new(ConcatBlockDevice::with_lengths(parts)?),
            layout: VmdkLayout::Descriptor {
                create_type: keys.get("createtype").cloned(),
                extents: lines.len(),
            },
            descriptor: Some(text.to_string()),
            parent_hint,
            has_parent,
        })
    }

    /// How the disk is stored.
    pub fn layout(&self) -> &VmdkLayout {
        &self.layout
    }

    /// The descriptor text: the descriptor file itself, or the descriptor embedded in a
    /// sparse extent (if any).
    pub fn descriptor(&self) -> Option<&str> {
        self.descriptor.as_deref()
    }

    /// The `parentFileNameHint` parsed from this VMDK's descriptor, if any.
    pub fn parent_hint(&self) -> Option<&str> {
        self.parent_hint.as_deref()
    }

    /// `true` if this image delegates unallocated grains to a parent device.
    pub fn has_parent(&self) -> bool {
        self.has_parent
    }
}

impl BlockDevice for VmdkBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, scratch_dir};
    use crate::MemoryBlockDevice;

    #[test]
    fn monolithic_sparse_round_trip() {
        let mut data = pattern(64 * 1024 * 5 + 512 * 3);
        data[64 * 1024..128 * 1024].fill(0); // unallocated grain
        let img = testgen::vmdk_sparse(&data, 128, false);
        let dev = VmdkBlockDevice::new(mem(img)).unwrap();
        assert!(dev.descriptor().unwrap().contains("monolithicSparse"));
        assert_eq!(dev.layout(), &VmdkLayout::Sparse { compressed: false });
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn small_grain_tables_span_many_gts() {
        // 8-sector grains with only 4 entries per GT force many grain tables.
        let data = pattern(512 * 79);
        let img = testgen::vmdk_sparse_with(&data, 8, 4, false);
        assert_reads_match(&VmdkBlockDevice::new(mem(img)).unwrap(), &data);
    }

    #[test]
    fn stream_optimized_round_trip() {
        let mut data = pattern(64 * 1024 * 4 + 1024);
        data[..64 * 1024].fill(0);
        let img = testgen::vmdk_sparse(&data, 128, true);
        let dev = VmdkBlockDevice::new(mem(img.clone())).unwrap();
        assert_eq!(dev.layout(), &VmdkLayout::Sparse { compressed: true });
        assert_reads_match(&dev, &data);
        // Corrupting a compressed grain yields an error, never a panic.
        let mut bad = img.clone();
        for b in bad[2048..4096].iter_mut() {
            *b ^= 0x5A;
        }
        if let Ok(dev) = VmdkBlockDevice::new(mem(bad)) {
            let _ = dev.read_at(0, &mut vec![0u8; data.len()]);
        }
        for cut in [0usize, 100, 512, 1536, img.len() / 2, img.len() - 1] {
            if let Ok(dev) = VmdkBlockDevice::new(mem(img[..cut].to_vec())) {
                let _ = dev.read_at(0, &mut vec![0u8; 70_000]);
            }
        }
    }

    #[test]
    fn descriptor_with_flat_sparse_and_zero_extents() {
        let data = pattern(512 * 300);
        let mut expect = data.clone();
        expect[512 * 100..512 * 150].fill(0);
        let flat = {
            let mut f = vec![0xEEu8; 512 * 4]; // 4 sectors of padding before the extent
            f.extend_from_slice(&data[..512 * 100]);
            f
        };
        let sparse = testgen::vmdk_sparse(&data[512 * 150..], 16, false);
        let text = "# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\n\
                    createType=\"custom\"\n\n# Extent description\n\
                    RW 100 FLAT \"disk flat.vmdk\" 4\nRW 50 ZERO\nRDONLY 150 SPARSE \"disk-s001.vmdk\"\n";
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        files.insert("disk flat.vmdk".into(), flat.clone());
        files.insert("disk-s001.vmdk".into(), sparse.clone());
        let dev = VmdkBlockDevice::from_descriptor(text, |name| {
            Ok(Arc::new(MemoryBlockDevice::new(files[name].clone())) as Arc<dyn BlockDevice>)
        })
        .unwrap();
        assert_eq!(
            dev.layout(),
            &VmdkLayout::Descriptor {
                create_type: Some("custom".into()),
                extents: 3
            }
        );
        assert_reads_match(&dev, &expect);

        // The same from files on disk through `open`.
        let dir = scratch_dir("vmdk-desc");
        std::fs::write(dir.join("disk.vmdk"), text).unwrap();
        std::fs::write(dir.join("disk flat.vmdk"), &flat).unwrap();
        std::fs::write(dir.join("disk-s001.vmdk"), &sparse).unwrap();
        let dev = VmdkBlockDevice::open(dir.join("disk.vmdk")).unwrap();
        assert_reads_match(&dev, &expect);
        // Escaping extent paths are refused.
        std::fs::write(
            dir.join("evil.vmdk"),
            "# Disk DescriptorFile\nRW 1 FLAT \"../etc/passwd\" 0\n",
        )
        .unwrap();
        assert!(VmdkBlockDevice::open(dir.join("evil.vmdk")).is_err());
        // Extents that are not regular files (a directory, a FIFO) are refused before
        // being opened, so a FIFO cannot hang the open.
        std::fs::create_dir(dir.join("subdir")).unwrap();
        std::fs::write(
            dir.join("dir.vmdk"),
            "# Disk DescriptorFile\nRW 8 FLAT \"subdir\" 0\n",
        )
        .unwrap();
        let err = VmdkBlockDevice::open(dir.join("dir.vmdk")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
        #[cfg(unix)]
        {
            let made = std::process::Command::new("mkfifo")
                .arg(dir.join("pipe"))
                .status()
                .is_ok_and(|s| s.success());
            if made {
                std::fs::write(
                    dir.join("fifo.vmdk"),
                    "# Disk DescriptorFile\nRW 8 FLAT \"pipe\" 0\n",
                )
                .unwrap();
                let err = VmdkBlockDevice::open(dir.join("fifo.vmdk")).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn differencing_and_unknown_extents_are_unsupported() {
        let snap = "# Disk DescriptorFile\nparentCID=1a2b3c4d\nRW 8 SPARSE \"x.vmdk\"\n";
        let err =
            VmdkBlockDevice::from_descriptor(snap, |_| Err(corrupt("unreachable"))).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        let rdm = "# Disk DescriptorFile\nRW 8 VMFSRDM \"x-rdm.vmdk\"\n";
        let err = VmdkBlockDevice::from_descriptor(rdm, |_| {
            Ok(Arc::new(MemoryBlockDevice::new(vec![0u8; 4096])) as Arc<dyn BlockDevice>)
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(
            VmdkBlockDevice::from_descriptor("# Disk DescriptorFile\n", |_| Err(corrupt("x")))
                .is_err()
        );
    }

    #[test]
    fn differencing_chain_sparse_stream_and_descriptor() {
        use crate::images::open_image_auto;
        use testgen::VmdkGrain;

        let dir = scratch_dir("vmdk-diff");
        let gb = 16 * 512; // 8 KiB grains
        let base_data = pattern(gb * 5);

        // Gen 0: base monolithicSparse VMDK.
        let base_img = testgen::vmdk_sparse_with(&base_data, 16, 4, false);
        std::fs::write(dir.join("base.vmdk"), &base_img).unwrap();

        // Gen 1: differencing monolithicSparse VMDK overriding grain 1 and zeroing grain 3.
        let g1_override = vec![0xD1u8; gb];
        let gen1_img = testgen::vmdk_diff_sparse(
            base_data.len(),
            16,
            4,
            false,
            "base.vmdk",
            &[
                VmdkGrain::Unallocated,
                VmdkGrain::Data(&g1_override),
                VmdkGrain::Unallocated,
                VmdkGrain::Zero,
                VmdkGrain::Unallocated,
            ],
        );
        std::fs::write(dir.join("snap1.vmdk"), &gen1_img).unwrap();

        // Gen 2: differencing streamOptimized (compressed!) VMDK overriding grain 2.
        let g2_override = pattern(gb);
        let gen2_img = testgen::vmdk_diff_sparse(
            base_data.len(),
            16,
            4,
            true,
            "snap1.vmdk",
            &[
                VmdkGrain::Unallocated,
                VmdkGrain::Unallocated,
                VmdkGrain::Data(&g2_override),
                VmdkGrain::Unallocated,
                VmdkGrain::Unallocated,
            ],
        );
        let snap2_path = dir.join("snap2.vmdk");
        std::fs::write(&snap2_path, &gen2_img).unwrap();

        let mut expect = base_data.clone();
        expect[gb..2 * gb].copy_from_slice(&g1_override);
        expect[2 * gb..3 * gb].copy_from_slice(&g2_override);
        expect[3 * gb..4 * gb].fill(0);

        let dev = VmdkBlockDevice::open(&snap2_path).unwrap();
        assert!(dev.has_parent());
        assert_eq!(dev.parent_hint(), Some("snap1.vmdk"));
        assert_reads_match(&dev, &expect);
        let auto = open_image_auto(&snap2_path).unwrap();
        assert_reads_match(auto.as_ref(), &expect);

        // Gen 3: standalone text descriptor pointing to snap2.vmdk as parent and overriding grain 4.
        let g3_override = vec![0xE3u8; gb];
        let ext_img = testgen::vmdk_diff_sparse(
            base_data.len(),
            16,
            4,
            false,
            "snap2.vmdk",
            &[
                VmdkGrain::Unallocated,
                VmdkGrain::Unallocated,
                VmdkGrain::Unallocated,
                VmdkGrain::Unallocated,
                VmdkGrain::Data(&g3_override),
            ],
        );
        std::fs::write(dir.join("snap3-s001.vmdk"), &ext_img).unwrap();
        let sectors = base_data.len() / 512;
        let snap3_desc = format!(
            "# Disk DescriptorFile\nversion=1\nCID=99887766\nparentCID=aabbccdd\n\
             parentFileNameHint=\"snap2.vmdk\"\ncreateType=\"twoGbMaxExtentSparse\"\n\n\
             # Extent description\nRW {sectors} SPARSE \"snap3-s001.vmdk\"\n"
        );
        let snap3_path = dir.join("snap3.vmdk");
        std::fs::write(&snap3_path, &snap3_desc).unwrap();
        expect[4 * gb..5 * gb].copy_from_slice(&g3_override);
        let dev3 = VmdkBlockDevice::open(&snap3_path).unwrap();
        assert!(dev3.has_parent());
        assert_reads_match(&dev3, &expect);

        // Security: missing parent, traversal, cycle, and depth > 32 all fail closed.
        let miss = testgen::vmdk_diff_sparse(gb, 16, 4, false, "nope.vmdk", &[]);
        std::fs::write(dir.join("miss.vmdk"), &miss).unwrap();
        assert_eq!(
            VmdkBlockDevice::open(dir.join("miss.vmdk"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        let trav = testgen::vmdk_diff_sparse(gb, 16, 4, false, "../etc/passwd", &[]);
        std::fs::write(dir.join("trav.vmdk"), &trav).unwrap();
        assert_eq!(
            VmdkBlockDevice::open(dir.join("trav.vmdk"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Unsupported
        );

        let cyc_a = testgen::vmdk_diff_sparse(gb, 16, 4, false, "cyc_b.vmdk", &[]);
        let cyc_b = testgen::vmdk_diff_sparse(gb, 16, 4, false, "cyc_a.vmdk", &[]);
        std::fs::write(dir.join("cyc_a.vmdk"), &cyc_a).unwrap();
        std::fs::write(dir.join("cyc_b.vmdk"), &cyc_b).unwrap();
        assert_eq!(
            VmdkBlockDevice::open(dir.join("cyc_a.vmdk"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::write(
            dir.join("c0.vmdk"),
            testgen::vmdk_sparse_with(&vec![0u8; gb], 16, 4, false),
        )
        .unwrap();
        for i in 1..=33 {
            let p = format!("c{}.vmdk", i - 1);
            let child = testgen::vmdk_diff_sparse(gb, 16, 4, false, &p, &[]);
            std::fs::write(dir.join(format!("c{i}.vmdk")), &child).unwrap();
        }
        assert_eq!(
            VmdkBlockDevice::open(dir.join("c33.vmdk"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
