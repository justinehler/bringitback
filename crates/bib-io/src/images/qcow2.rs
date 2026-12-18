//! QEMU / Proxmox QCOW2 images (`.qcow2`), versions 2 and 3.
//!
//! The big-endian header (`QFI\xFB`) gives the cluster size and the L1 table. Each L1
//! entry points to an L2 table (one cluster of 64-bit entries); each L2 entry maps one
//! guest cluster:
//!
//! * standard cluster: bits 9..55 hold the host offset; offset 0 means unallocated
//!   (reads as zeros), and on v3 bit 0 marks an all-zero cluster;
//! * compressed cluster (bit 62): the low `62 - (cluster_bits - 8)` bits hold the host
//!   byte offset and the rest the number of additional 512-byte sectors spanned by the
//!   compressed data, which is raw deflate (compression type 0) or zstd (type 1).
//!
//! Backing file (overlay) chains are supported when opened by path (via
//! [`Qcow2BlockDevice::open`] or [`super::open_image_auto`]) or when a backing device is
//! supplied via [`Qcow2BlockDevice::with_backing`]. Encrypted images, external data files
//! and extended L2 entries (subclusters) are rejected as unsupported.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use super::util::{
    add, be_u32, be_u64, corrupt, mul, read_head, read_mapped, read_parent_padded, read_vec,
    unsupported, ChainGuard, Lru, MAX_TABLE_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result};

/// Magic `QFI\xFB`.
pub(crate) const MAGIC: [u8; 4] = *b"QFI\xFB";
const L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;
const MAX_BACKING_NAME: u64 = 4096;

/// Compression algorithm of compressed clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qcow2Compression {
    /// Raw deflate (RFC 1951), the default.
    Deflate,
    /// Zstandard (QEMU 5.1+, compression type 1).
    Zstd,
}

/// A read-only view of the virtual disk inside a QCOW2 image (standalone or overlay
/// backing chain).
pub struct Qcow2BlockDevice {
    inner: Arc<dyn BlockDevice>,
    backing: Option<Arc<dyn BlockDevice>>,
    backing_file: Option<String>,
    version: u32,
    size: u64,
    cluster_bits: u32,
    l1: Vec<u64>,
    compression: Qcow2Compression,
    l2_cache: Lru<Vec<u64>>,
    cluster_cache: Lru<Vec<u8>>,
}

impl std::fmt::Debug for Qcow2BlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qcow2BlockDevice")
            .field("version", &self.version)
            .field("size", &self.size)
            .field("cluster_size", &self.cluster_size())
            .field("compression", &self.compression)
            .field("has_backing", &self.backing.is_some())
            .finish()
    }
}

struct ParsedQcow2 {
    version: u32,
    size: u64,
    cluster_bits: u32,
    l1: Vec<u64>,
    compression: Qcow2Compression,
    backing_file: Option<String>,
}

fn parse_qcow2(inner: &dyn BlockDevice) -> Result<ParsedQcow2> {
    let h: [u8; 112] = read_head(inner, 0)?;
    if h[..4] != MAGIC {
        return Err(corrupt("QCOW2 magic `QFI\\xFB` not found"));
    }
    let version = be_u32(&h, 4)?;
    if version != 2 && version != 3 {
        return Err(unsupported(format!("QCOW version {version}")));
    }
    let backing_offset = be_u64(&h, 8)?;
    let backing_size = u64::from(be_u32(&h, 16)?);
    let backing_file = if backing_offset != 0 {
        if backing_size == 0 || backing_size > MAX_BACKING_NAME {
            return Err(corrupt(format!(
                "invalid QCOW2 backing_file_size {backing_size}"
            )));
        }
        let raw = read_vec(
            inner,
            backing_offset,
            backing_size,
            MAX_BACKING_NAME,
            "QCOW2 backing file name",
        )?;
        let name = String::from_utf8(raw)
            .map_err(|_| corrupt("QCOW2 backing file name is not valid UTF-8"))?;
        Some(name)
    } else {
        None
    };
    let cluster_bits = be_u32(&h, 20)?;
    if !(9..=21).contains(&cluster_bits) {
        return Err(corrupt(format!(
            "invalid QCOW2 cluster_bits {cluster_bits}"
        )));
    }
    let size = be_u64(&h, 24)?;
    if be_u32(&h, 32)? != 0 {
        return Err(unsupported("encrypted QCOW2 images are not supported"));
    }
    let l1_size = u64::from(be_u32(&h, 36)?);
    let l1_offset = be_u64(&h, 40)?;
    let mut compression = Qcow2Compression::Deflate;
    if version == 3 {
        let incompatible = be_u64(&h, 72)?;
        let header_len = be_u32(&h, 100)?;
        // bit 0 dirty and bit 1 corrupt only concern writers / refcounts.
        if incompatible & (1 << 2) != 0 {
            return Err(unsupported("QCOW2 images with an external data file"));
        }
        if incompatible & (1 << 4) != 0 {
            return Err(unsupported("QCOW2 extended L2 entries (subclusters)"));
        }
        if incompatible & !0b1_1011 != 0 {
            return Err(unsupported(format!(
                "unknown QCOW2 incompatible features {incompatible:#x}"
            )));
        }
        if incompatible & (1 << 3) != 0 && header_len > 104 {
            compression = match h[104] {
                0 => Qcow2Compression::Deflate,
                1 => Qcow2Compression::Zstd,
                t => return Err(unsupported(format!("QCOW2 compression type {t}"))),
            };
        }
    }
    let raw = read_vec(
        inner,
        l1_offset,
        mul(l1_size, 8)?,
        MAX_TABLE_BYTES,
        "QCOW2 L1 table",
    )?;
    let l1 = super::util::be_u64_table(&raw);
    Ok(ParsedQcow2 {
        version,
        size,
        cluster_bits,
        l1,
        compression,
        backing_file,
    })
}

impl Qcow2BlockDevice {
    /// Opens a `.qcow2` file read-only, resolving any backing-file chain relative to the
    /// image's directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut guard = ChainGuard::new();
        Self::open_chain(path.as_ref(), &mut guard)
    }

    pub(crate) fn open_chain(path: &Path, guard: &mut ChainGuard) -> Result<Self> {
        let canon = guard.enter(path)?;
        let inner: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&canon)?);
        let parsed = parse_qcow2(inner.as_ref())?;
        let backing = if let Some(hint) = &parsed.backing_file {
            let backing_path = ChainGuard::resolve_parent(&canon, hint, "QCOW2")?;
            let (dev, _) = super::open_image_chain(&backing_path, guard)?;
            Some(dev)
        } else {
            None
        };
        Ok(Self::finish(inner, parsed, backing))
    }

    /// Parses a standalone QCOW2 image held by `inner`. Overlays with a backing file
    /// need their backing device; use [`Qcow2BlockDevice::open`] or
    /// [`Qcow2BlockDevice::with_backing`].
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        // Check header backing_file_offset before full parse so truncated/synthetic
        // headers with a nonzero backing offset still report Unsupported cleanly.
        let h: [u8; 16] = read_head(inner.as_ref(), 0)?;
        if h[..4] == MAGIC && matches!(be_u32(&h, 4)?, 2 | 3) && be_u64(&h, 8)? != 0 {
            return Err(unsupported(
                "QCOW2 overlay with a backing file: open by path or pass its backing device with \
                 `with_backing`",
            ));
        }
        let parsed = parse_qcow2(inner.as_ref())?;
        Ok(Self::finish(inner, parsed, None))
    }

    /// Parses a QCOW2 overlay held by `inner`, falling back to `backing` for unallocated
    /// clusters (except v3 clusters explicitly marked zero with `QCOW_OFLAG_ZERO`).
    pub fn with_backing(
        inner: Arc<dyn BlockDevice>,
        backing: Arc<dyn BlockDevice>,
    ) -> Result<Self> {
        let parsed = parse_qcow2(inner.as_ref())?;
        Ok(Self::finish(inner, parsed, Some(backing)))
    }

    fn finish(
        inner: Arc<dyn BlockDevice>,
        parsed: ParsedQcow2,
        backing: Option<Arc<dyn BlockDevice>>,
    ) -> Self {
        Self {
            inner,
            backing,
            backing_file: parsed.backing_file,
            version: parsed.version,
            size: parsed.size,
            cluster_bits: parsed.cluster_bits,
            l1: parsed.l1,
            compression: parsed.compression,
            l2_cache: Lru::new(32),
            cluster_cache: Lru::new(32),
        }
    }

    /// Cluster size in bytes.
    pub fn cluster_size(&self) -> u64 {
        1 << self.cluster_bits
    }

    /// Format version (2 or 3).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Algorithm used by compressed clusters.
    pub fn compression(&self) -> Qcow2Compression {
        self.compression
    }

    /// The backing file name stored in the QCOW2 header, if any.
    pub fn backing_file(&self) -> Option<&str> {
        self.backing_file.as_deref()
    }

    /// `true` if this overlay delegates unallocated clusters to a backing device.
    pub fn has_backing(&self) -> bool {
        self.backing.is_some()
    }

    fn l2_entry(&self, cluster: u64) -> Result<u64> {
        let per_l2 = self.cluster_size() / 8;
        let l1e = usize::try_from(cluster / per_l2)
            .ok()
            .and_then(|i| self.l1.get(i))
            .copied()
            .unwrap_or(0);
        let l2_off = l1e & L1_OFFSET_MASK;
        if l2_off == 0 {
            return Ok(0);
        }
        let table = self.l2_cache.get_or_load(l2_off, || {
            let raw = read_vec(
                self.inner.as_ref(),
                l2_off,
                self.cluster_size(),
                self.cluster_size(),
                "QCOW2 L2 table",
            )?;
            Ok(super::util::be_u64_table(&raw))
        })?;
        Ok(table.get((cluster % per_l2) as usize).copied().unwrap_or(0))
    }

    fn decompress(&self, entry: u64) -> Result<Arc<Vec<u8>>> {
        let x = 62 - (self.cluster_bits - 8);
        let host = entry & ((1u64 << x) - 1);
        let sectors = ((entry & (L2_COMPRESSED - 1)) >> x) + 1;
        let csize = (sectors * 512).saturating_sub(host & 511);
        // The final compressed cluster may end before its last sector does.
        let csize = csize.min(self.inner.len().saturating_sub(host));
        let cluster = self.cluster_size();
        self.cluster_cache.get_or_load(host, || {
            let src = read_vec(
                self.inner.as_ref(),
                host,
                csize,
                2 * cluster + 1024,
                "QCOW2 compressed cluster",
            )?;
            let limit = cluster as usize;
            let out = match self.compression {
                Qcow2Compression::Deflate => {
                    miniz_oxide::inflate::decompress_to_vec_with_limit(&src, limit)
                        .map_err(|e| corrupt(format!("QCOW2 deflate cluster: {e}")))?
                }
                Qcow2Compression::Zstd => {
                    let mut out = Vec::with_capacity(limit);
                    let mut slice: &[u8] = &src;
                    let dec = ruzstd::decoding::StreamingDecoder::new(&mut slice)
                        .map_err(|e| corrupt(format!("QCOW2 zstd cluster: {e}")))?;
                    dec.take(limit as u64 + 1)
                        .read_to_end(&mut out)
                        .map_err(|e| corrupt(format!("QCOW2 zstd cluster: {e}")))?;
                    out
                }
            };
            if out.len() != limit {
                return Err(corrupt(format!(
                    "QCOW2 compressed cluster expanded to {} bytes, expected {limit}",
                    out.len()
                )));
            }
            Ok(out)
        })
    }
}

impl BlockDevice for Qcow2BlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.size,
            self.cluster_size(),
            offset,
            buf,
            |cluster, within, dst| {
                let entry = self.l2_entry(cluster)?;
                if entry & L2_COMPRESSED != 0 {
                    let data = self.decompress(entry)?;
                    super::util::copy_padded(&data, within, dst);
                    return Ok(());
                }
                if self.version >= 3 && entry & L2_ZERO != 0 {
                    // Explicit zero cluster overrides any backing image.
                    dst.fill(0);
                    return Ok(());
                }
                let host = entry & L2_OFFSET_MASK;
                if host == 0 {
                    if let Some(backing) = self.backing.as_deref() {
                        let virt_off = add(mul(cluster, self.cluster_size())?, within)?;
                        return read_parent_padded(backing, virt_off, dst);
                    }
                    dst.fill(0);
                    return Ok(());
                }
                self.inner.read_exact_at(add(host, within)?, dst)
            },
        )
    }

    fn len(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, QcowMode};

    #[test]
    fn raw_clusters_v2_and_v3() {
        let mut data = pattern(65536 * 5 + 1000);
        data[65536..2 * 65536].fill(0); // unallocated cluster
        for version in [2, 3] {
            let img = testgen::qcow2(&data, 16, version, QcowMode::Raw);
            let dev = Qcow2BlockDevice::new(mem(img)).unwrap();
            assert_eq!(dev.version(), version);
            assert_eq!(dev.cluster_size(), 65536);
            assert_reads_match(&dev, &data);
        }
    }

    #[test]
    fn small_clusters_span_multiple_l2_tables() {
        // 512-byte clusters: one L2 table covers 64 clusters (32 KiB).
        let data = pattern(100_000);
        let img = testgen::qcow2(&data, 9, 3, QcowMode::Raw);
        let dev = Qcow2BlockDevice::new(mem(img)).unwrap();
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn compressed_clusters() {
        let mut data = pattern(65536 * 4 + 300);
        data[3 * 65536..3 * 65536 + 4000].fill(7);
        for (mode, comp) in [
            (QcowMode::Deflate, Qcow2Compression::Deflate),
            (QcowMode::Zstd, Qcow2Compression::Zstd),
        ] {
            let img = testgen::qcow2(&data, 16, 3, mode);
            let dev = Qcow2BlockDevice::new(mem(img)).unwrap();
            assert_eq!(dev.compression(), comp);
            assert_reads_match(&dev, &data);
        }
        let img = testgen::qcow2(&data, 12, 2, QcowMode::Deflate);
        assert_reads_match(&Qcow2BlockDevice::new(mem(img)).unwrap(), &data);
    }

    #[test]
    fn zero_flag_and_hostile_input() {
        let data = pattern(65536 * 2);
        let mut img = testgen::qcow2(&data, 16, 3, QcowMode::Raw);
        // Set the v3 zero flag on the first L2 entry: cluster 0 now reads as zeros.
        let l2 = testgen::qcow2_first_l2_offset(&img);
        img[l2 + 7] |= 1;
        let dev = Qcow2BlockDevice::new(mem(img.clone())).unwrap();
        let mut expect = data.clone();
        expect[..65536].fill(0);
        assert_reads_match(&dev, &expect);

        // Backing file / encryption are clean "unsupported" errors.
        let mut backing = img.clone();
        backing[15] = 0x80;
        assert_eq!(
            Qcow2BlockDevice::new(mem(backing)).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        let mut enc = img.clone();
        enc[35] = 1;
        assert!(Qcow2BlockDevice::new(mem(enc)).is_err());
        // L2 pointing past the end of the file: open succeeds, the read errors.
        let mut wild = img.clone();
        let l1 = testgen::qcow2_l1_offset(&img);
        wild[l1..l1 + 8].copy_from_slice(&(0x00FF_0000_0000_0000u64).to_be_bytes());
        let dev = Qcow2BlockDevice::new(mem(wild)).unwrap();
        assert!(dev.read_at(0, &mut [0u8; 16]).is_err());
        for cut in [0usize, 4, 50, 104, 200, 70_000, img.len() - 1] {
            if let Ok(dev) = Qcow2BlockDevice::new(mem(img[..cut].to_vec())) {
                let _ = dev.read_at(0, &mut vec![0u8; 140_000]);
            }
        }
    }

    #[test]
    fn backing_chain_raw_and_qcow2_with_zero_flag_and_security() {
        use crate::images::open_image_auto;
        use testgen::{scratch_dir, QcowCluster};

        let dir = scratch_dir("qcow2-chain");
        let cs = 1usize << 12; // 4 KiB clusters
        let base_data = pattern(cs * 6 + 300);

        // Gen 0: raw base image.
        std::fs::write(dir.join("base.raw"), &base_data).unwrap();

        // Gen 1: QCOW2 overlay backed by raw base:
        // - cluster 0: Unallocated (falls back to raw base)
        // - cluster 1: Data override
        // - cluster 2: Explicit Zero (overrides raw base with zeros!)
        // - cluster 3..6: Unallocated
        let g1_c1 = vec![0xA1u8; cs];
        let gen1 = testgen::qcow2_overlay(
            base_data.len(),
            12,
            QcowMode::Raw,
            "base.raw",
            &[
                QcowCluster::Unallocated,
                QcowCluster::Data(&g1_c1),
                QcowCluster::Zero,
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
            ],
        );
        std::fs::write(dir.join("mid.qcow2"), &gen1).unwrap();

        // Gen 2: compressed QCOW2 overlay backed by mid.qcow2:
        // - cluster 3: compressed Data override
        // - cluster 4: Explicit Zero
        // - all others: Unallocated (fall through mid to base, preserving mid's Zero on cluster 2!)
        let g2_c3 = pattern(cs);
        let gen2 = testgen::qcow2_overlay(
            base_data.len(),
            12,
            QcowMode::Deflate,
            "mid.qcow2",
            &[
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
                QcowCluster::Data(&g2_c3),
                QcowCluster::Zero,
                QcowCluster::Unallocated,
                QcowCluster::Unallocated,
            ],
        );
        let leaf_path = dir.join("leaf.qcow2");
        std::fs::write(&leaf_path, &gen2).unwrap();

        let mut expect = base_data.clone();
        expect[cs..2 * cs].copy_from_slice(&g1_c1);
        expect[2 * cs..3 * cs].fill(0);
        expect[3 * cs..4 * cs].copy_from_slice(&g2_c3);
        expect[4 * cs..5 * cs].fill(0);

        let leaf = Qcow2BlockDevice::open(&leaf_path).unwrap();
        assert!(leaf.has_backing());
        assert_eq!(leaf.backing_file(), Some("mid.qcow2"));
        assert_reads_match(&leaf, &expect);

        let auto = open_image_auto(&leaf_path).unwrap();
        assert_reads_match(auto.as_ref(), &expect);

        // Security checks: missing backing, traversal, cycle, max depth > 32.
        let miss = testgen::qcow2_overlay(cs, 12, QcowMode::Raw, "ghost.qcow2", &[]);
        std::fs::write(dir.join("miss.qcow2"), &miss).unwrap();
        assert_eq!(
            Qcow2BlockDevice::open(dir.join("miss.qcow2"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        for bad in ["../secret.raw", "/etc/passwd", r"..\escape.qcow2"] {
            let trav = testgen::qcow2_overlay(cs, 12, QcowMode::Raw, bad, &[]);
            std::fs::write(dir.join("trav.qcow2"), &trav).unwrap();
            assert_eq!(
                Qcow2BlockDevice::open(dir.join("trav.qcow2"))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::Unsupported,
                "backing {bad} must be refused"
            );
        }

        let cyc1 = testgen::qcow2_overlay(cs, 12, QcowMode::Raw, "cyc2.qcow2", &[]);
        let cyc2 = testgen::qcow2_overlay(cs, 12, QcowMode::Raw, "cyc1.qcow2", &[]);
        std::fs::write(dir.join("cyc1.qcow2"), &cyc1).unwrap();
        std::fs::write(dir.join("cyc2.qcow2"), &cyc2).unwrap();
        assert_eq!(
            Qcow2BlockDevice::open(dir.join("cyc1.qcow2"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::write(dir.join("q0.raw"), vec![0u8; cs]).unwrap();
        for i in 1..=33 {
            let prev = if i == 1 {
                "q0.raw".to_string()
            } else {
                format!("q{}.qcow2", i - 1)
            };
            let ov = testgen::qcow2_overlay(cs, 12, QcowMode::Raw, &prev, &[]);
            std::fs::write(dir.join(format!("q{i}.qcow2")), &ov).unwrap();
        }
        assert_eq!(
            Qcow2BlockDevice::open(dir.join("q33.qcow2"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
