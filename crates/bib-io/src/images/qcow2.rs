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
//! Encrypted images, backing files (overlays), external data files and extended L2
//! entries (subclusters) are rejected as unsupported.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use super::util::{
    be_u32, be_u64, corrupt, mul, read_head, read_mapped, read_vec, unsupported, Lru,
    MAX_TABLE_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result};

/// Magic `QFI\xFB`.
pub(crate) const MAGIC: [u8; 4] = *b"QFI\xFB";
const L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;

/// Compression algorithm of compressed clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qcow2Compression {
    /// Raw deflate (RFC 1951), the default.
    Deflate,
    /// Zstandard (QEMU 5.1+, compression type 1).
    Zstd,
}

/// A read-only view of the virtual disk inside a QCOW2 image.
pub struct Qcow2BlockDevice {
    inner: Arc<dyn BlockDevice>,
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
            .finish()
    }
}

impl Qcow2BlockDevice {
    /// Opens a `.qcow2` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses a QCOW2 image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let h: [u8; 112] = read_head(inner.as_ref(), 0)?;
        if h[..4] != MAGIC {
            return Err(corrupt("QCOW2 magic `QFI\\xFB` not found"));
        }
        let version = be_u32(&h, 4)?;
        if version != 2 && version != 3 {
            return Err(unsupported(format!("QCOW version {version}")));
        }
        if be_u64(&h, 8)? != 0 {
            return Err(unsupported(
                "QCOW2 overlay with a backing file: open the base image instead (overlays \
                 need their backing chain to be read)",
            ));
        }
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
            inner.as_ref(),
            l1_offset,
            mul(l1_size, 8)?,
            MAX_TABLE_BYTES,
            "QCOW2 L1 table",
        )?;
        let l1 = super::util::be_u64_table(&raw);
        Ok(Self {
            inner,
            version,
            size,
            cluster_bits,
            l1,
            compression,
            l2_cache: Lru::new(32),
            cluster_cache: Lru::new(32),
        })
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
                let host = entry & L2_OFFSET_MASK;
                if host == 0 || (self.version >= 3 && entry & L2_ZERO != 0) {
                    dst.fill(0);
                    return Ok(());
                }
                self.inner
                    .read_exact_at(super::util::add(host, within)?, dst)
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
}
