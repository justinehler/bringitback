//! Metadata blocks, block references, checksums, and ReFS 3.x container translation.
//!
//! ReFS 3.x header (80 bytes): signature (`SUPB`, `CHKP`, `MSB+`) at 0, volume
//! signature at 12, virtual allocator clock at 16, tree update clock at 24, the four
//! block numbers the block occupies at 32–63 (the first identifies it) and the table
//! identifier (high, low) at 64 and 72.
//!
//! ReFS 1.x header (48 bytes): block number at 0, sequence number at 8 and the table
//! identifier (high, low) at 16 and 24.
//!
//! A block reference is the referenced block numbers (four in 3.x, one in 1.x) followed
//! by `flags: u16`, `checksum type: u8` (1 = CRC-32C, 2 = CRC-64, 4 = SHA-256),
//! `checksum offset: u8` (from the start of this checksum information),
//! `checksum length: u16` and the checksum itself. ReFS 3.x uses CRC-32C on 4 KiB
//! clusters and CRC-64 (NVMe/Rocksoft polynomial `0xAD93D23594C93659` reflected
//! `0x9A6C9329AC4BC9B5`, or ECMA-182 / XZ). Superblock and checkpoint self-references
//! cover a single cluster (4 KiB or 64 KiB) with the checksum / self-descriptor zeroed.

use std::collections::HashMap;

use bib_fs::BlockDevice;

use bib_io::bytes::{le16, le32, le64, slice, u8_at};
use bib_io::checksum::{crc32c, crc32c_update, crc64_ecma182, crc64_xz, crc64_xz_update};

use crate::vbr::Geometry;

/// Reflected CRC-64/NVME (Rocksoft) polynomial (`0xAD93D23594C93659` bit-reversed).
pub const CRC64_NVME_POLY: u64 = 0x9A6C_9329_AC4B_C9B5;

#[allow(clippy::indexing_slicing)]
const fn build_crc64_nvme_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ CRC64_NVME_POLY
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC64_NVME_TABLE: [u64; 256] = build_crc64_nvme_table();

/// Raw reflected CRC-64/NVME (Rocksoft) register update (`init = 0, xorout = 0`
/// when called with `crc = 0`).
pub fn crc64_nvme_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        let idx = ((crc ^ u64::from(b)) & 0xFF) as usize;
        crc = CRC64_NVME_TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// CRC-64/NVME (Rocksoft, reflected `0x9A6C9329AC4BC9B5`, `init = xorout = !0`;
/// check value of `"123456789"` is `0xAE8B14860A799888`), used by ReFS 3.x.
pub fn crc64_nvme(data: &[u8]) -> u64 {
    !crc64_nvme_update(!0, data)
}

/// Header of a metadata block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Signature (zero for 1.x).
    pub signature: [u8; 4],
    /// Volume signature (XOR of GUID words in 3.x, zero in 1.x).
    pub vol_sig: u32,
    /// Block number the block claims to be at (`blocks[0]`).
    pub block: u64,
    /// All four block slots in 3.x (`[block, 0, 0, 0]` in 1.x).
    pub blocks: [u64; 4],
    /// Sequence (1.x) or virtual allocator clock (3.x).
    pub sequence: u64,
    /// Table identifier, high half.
    pub table_hi: u64,
    /// Table identifier, low half (the object id for directory tables).
    pub table_lo: u64,
}

impl Header {
    /// Parses the header of `b` under geometry `g`.
    pub fn parse(b: &[u8], g: &Geometry) -> Self {
        if g.v3 {
            let mut signature = [0u8; 4];
            signature.copy_from_slice(slice(b, 0, 4).get(..4).unwrap_or(&[0; 4]));
            let blocks = [le64(b, 32), le64(b, 40), le64(b, 48), le64(b, 56)];
            Self {
                signature,
                vol_sig: le32(b, 12),
                block: blocks[0],
                blocks,
                sequence: le64(b, 16),
                table_hi: le64(b, 64),
                table_lo: le64(b, 72),
            }
        } else {
            let block = le64(b, 0);
            Self {
                signature: [0; 4],
                vol_sig: 0,
                block,
                blocks: [block, 0, 0, 0],
                sequence: le64(b, 8),
                table_hi: le64(b, 16),
                table_lo: le64(b, 24),
            }
        }
    }
}

/// A block reference.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlockRef {
    /// Block numbers (first = the block).
    pub blocks: Vec<u64>,
    /// Checksum type (`1` = CRC-32C, `2` = CRC-64, `4` = SHA-256).
    pub cksum_type: u8,
    /// Checksum bytes.
    pub checksum: Vec<u8>,
    /// Absolute offset of the checksum bytes within the buffer parsed from.
    pub checksum_at: usize,
}

impl BlockRef {
    /// Parses the reference at `off` of `b`.
    pub fn parse(b: &[u8], off: usize, g: &Geometry) -> Self {
        let blocks: Vec<u64> = (0..g.ref_blocks).map(|i| le64(b, off + 8 * i)).collect();
        let info = off + 8 * g.ref_blocks;
        let ty = u8_at(b, info + 2);
        let coff_raw = usize::from(u8_at(b, info + 3));
        let coff = if coff_raw >= 6 { coff_raw } else { 8 };
        let clen_raw = usize::from(le16(b, info + 4)).min(32);
        let clen = if clen_raw > 0 {
            clen_raw
        } else {
            match ty {
                1 => 4,
                2 => 8,
                4 => 32,
                _ => 0,
            }
        };
        Self {
            blocks,
            cksum_type: ty,
            checksum: slice(b, info + coff, clen).to_vec(),
            checksum_at: info + coff,
        }
    }

    /// The referenced block.
    pub fn block(&self) -> u64 {
        self.blocks.first().copied().unwrap_or(0)
    }

    /// Whether `data` matches the checksum (`None` when there is none or it is of an
    /// unknown/unsupported type). `zero` blanks a byte range first (self references).
    pub fn verify(&self, data: &[u8], zero: Option<(usize, usize)>) -> Option<bool> {
        let check = |d: &[u8]| -> Option<bool> {
            match self.cksum_type {
                1 => {
                    let ok = self.checksum == crc32c(d).to_le_bytes()
                        || self.checksum == crc32c_update(0, d).to_le_bytes();
                    Some(ok)
                }
                2 => {
                    let ok = self.checksum == crc64_xz(d).to_le_bytes()
                        || self.checksum == crc64_xz_update(0, d).to_le_bytes()
                        || self.checksum == crc64_nvme(d).to_le_bytes()
                        || self.checksum == crc64_nvme_update(0, d).to_le_bytes()
                        || self.checksum == crc64_ecma182(d).to_le_bytes();
                    Some(ok)
                }
                _ => None,
            }
        };
        match zero {
            Some((at, len)) => {
                let mut copy = data.to_vec();
                if let Some(s) = copy.get_mut(at..at.saturating_add(len)) {
                    s.fill(0);
                }
                check(&copy)
            }
            None => check(data),
        }
    }
}

/// Computes the checksum bytes for `data` (test-image builders use this).
pub fn checksum_bytes(ty: u8, data: &[u8]) -> Vec<u8> {
    match ty {
        1 => crc32c(data).to_le_bytes().to_vec(),
        2 => crc64_xz(data).to_le_bytes().to_vec(),
        _ => Vec::new(),
    }
}

/// Computes CRC-64/NVME checksum bytes for `data` (ReFS 3.10–3.14 test builders).
pub fn checksum_bytes_nvme(data: &[u8]) -> Vec<u8> {
    crc64_nvme(data).to_le_bytes().to_vec()
}

/// Virtual-to-physical container translation map built from the ReFS 3.x Container
/// Table (checkpoint roots `#7` / `#8`).
///
/// ReFS 3.x splits a Virtual LCN (`vlcn`) into a container ID and an in-container
/// cluster offset using `shift = log2(cpc) + 1` (15 for 4 KiB clusters / 16384 CPC;
/// 11 for 64 KiB clusters / 1024 CPC) and `mask = cpc - 1`. When empty (ReFS 1.x or
/// synthetic volumes without a Container Table), translation is the identity function.
#[derive(Debug, Clone, Default)]
pub struct ContainerMap {
    /// `container_id -> (phys_start_lcn, clusters_per_container)`.
    entries: HashMap<u64, (u64, u64)>,
    /// Bit shift to extract container ID (`log2(cpc) + 1`).
    shift: u32,
    /// Bit mask for in-container offset (`cpc - 1`).
    mask: u64,
    /// Clusters per container.
    cpc: u64,
}

impl ContainerMap {
    /// Creates an empty map configured with default geometry from `cluster` and
    /// `container_bytes`.
    pub fn with_geometry(cluster: u64, container_bytes: u64) -> Self {
        let raw_cpc = container_bytes / cluster.max(1);
        let cpc = if raw_cpc.is_power_of_two() && (256..=1_048_576).contains(&raw_cpc) {
            raw_cpc
        } else {
            ((64 << 20) / cluster.max(1)).max(1)
        };
        let shift = 64 - cpc.leading_zeros();
        let mask = cpc.saturating_sub(1);
        Self {
            entries: HashMap::new(),
            shift,
            mask,
            cpc,
        }
    }

    /// Returns `true` when no container entries have been loaded (identity addressing).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of loaded container mappings.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Clusters per container currently active for this map.
    pub fn cpc(&self) -> u64 {
        self.cpc
    }

    /// Inserts a container mapping (`container_id -> phys_start_lcn`).
    pub fn insert(&mut self, container_id: u64, phys_start: u64, row_cpc: u64) {
        if self.entries.is_empty()
            && row_cpc.is_power_of_two()
            && (256..=1_048_576).contains(&row_cpc)
        {
            self.cpc = row_cpc;
            self.shift = 64 - row_cpc.leading_zeros();
            self.mask = row_cpc - 1;
        }
        self.entries.insert(container_id, (phys_start, row_cpc));
    }

    /// Translates a Virtual LCN (`vlcn`) to a Physical LCN (`plcn`).
    pub fn translate(&self, vlcn: u64) -> Option<u64> {
        if self.entries.is_empty() {
            return Some(vlcn);
        }
        if vlcn == 0 {
            return None;
        }
        let cid = vlcn >> self.shift;
        let off = vlcn & self.mask;
        if let Some(&(phys_start, _)) = self.entries.get(&cid) {
            return phys_start.checked_add(off);
        }
        if cid == 0 && !self.entries.contains_key(&0) {
            return Some(vlcn);
        }
        None
    }
}

/// Reads exactly `len` bytes at `off` of `dev`, or `None` (short device, I/O error or
/// a length above `max`).
pub(crate) fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize, max: usize) -> Option<Vec<u8>> {
    if len > max || off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// Reads metadata block `block`.
pub fn read_block(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Vec<u8>> {
    let len = usize::try_from(g.mblock).ok()?;
    read_vec(dev, block.checked_mul(g.unit)?, len, 1 << 17)
}

/// Reads at least one cluster (`g.cluster`) and up to `g.mblock` bytes at `block`
/// (used for `SUPB` and `CHKP`, which occupy a single cluster in ReFS 3.x and may
/// sit near the end of the volume where a full `g.mblock` read would cross EOF).
pub(crate) fn read_root_block(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Vec<u8>> {
    let off = block.checked_mul(g.unit)?;
    let full = usize::try_from(g.mblock).ok()?;
    if off.checked_add(full as u64).is_some_and(|e| e <= dev.len()) {
        return read_vec(dev, off, full, 1 << 17);
    }
    let single = usize::try_from(g.cluster).ok()?;
    read_vec(dev, off, single, 1 << 17)
}

/// Reads the metadata block described by `r`, translating each virtual LCN through
/// `cmap` when provided and assembling non-contiguous clusters if needed. Returns the
/// first physical block number (`plcn0`) and the full `g.mblock` bytes.
pub fn read_ref_block(
    dev: &dyn BlockDevice,
    g: &Geometry,
    r: &BlockRef,
    cmap: Option<&ContainerMap>,
) -> Option<(u64, Vec<u8>)> {
    let translate = |lcn: u64| -> Option<u64> {
        match cmap {
            Some(m) if !m.is_empty() => m.translate(lcn),
            _ => Some(lcn),
        }
    };
    let cpb = g.clusters_per_block();
    let v0 = r.block();
    if v0 == 0 {
        return None;
    }
    let p0 = translate(v0)?;
    if !g.v3 || cpb <= 1 {
        let data = read_block(dev, g, p0)?;
        return Some((p0, data));
    }
    // Check whether all clusters of the 16 KiB block are explicitly listed and
    // whether their translated physical LCNs are contiguous.
    let mut plcns = Vec::with_capacity(cpb);
    plcns.push(p0);
    let mut contiguous = true;
    for i in 1..cpb {
        let vi = r.blocks.get(i).copied().unwrap_or(0);
        let pi = if vi == 0 {
            p0.checked_add(i as u64)?
        } else {
            translate(vi)?
        };
        if pi != p0.checked_add(i as u64)? {
            contiguous = false;
        }
        plcns.push(pi);
    }
    if contiguous {
        let data = read_block(dev, g, p0)?;
        return Some((p0, data));
    }
    let clen = usize::try_from(g.unit).ok()?;
    let mut out = Vec::with_capacity(clen.checked_mul(cpb)?);
    for pi in plcns {
        let chunk = read_vec(dev, pi.checked_mul(g.unit)?, clen, 1 << 17)?;
        out.extend_from_slice(&chunk);
    }
    Some((p0, out))
}

/// Reads metadata block `block` and checks that it identifies itself as `block`
/// (and, in 3.x, carries `sig`).
pub fn read_checked(
    dev: &dyn BlockDevice,
    g: &Geometry,
    block: u64,
    sig: &[u8; 4],
) -> Option<(Header, Vec<u8>)> {
    let b = read_block(dev, g, block)?;
    let h = checked_header(&b, g, block, sig)?;
    Some((h, b))
}

/// The header of `b` if it identifies itself as metadata block `block` (and, in 3.x,
/// carries `sig`).
pub fn checked_header(b: &[u8], g: &Geometry, block: u64, sig: &[u8; 4]) -> Option<Header> {
    checked_header_any(b, g, block, block, sig)
}

/// The header of `b` if it identifies itself as either virtual block `vlcn` or
/// physical block `plcn` (and, in 3.x, carries `sig`).
pub fn checked_header_any(
    b: &[u8],
    g: &Geometry,
    vlcn: u64,
    plcn: u64,
    sig: &[u8; 4],
) -> Option<Header> {
    let h = Header::parse(b, g);
    let sig_ok = !g.v3 || &h.signature == sig;
    let blk_ok = h.block == vlcn || h.block == plcn;
    (sig_ok && blk_ok).then_some(h)
}

/// Most bytes read at once when coalescing adjacent metadata blocks.
pub const SLAB_BYTES: u64 = 1 << 20;

/// Reads metadata blocks `blocks` (sorted by block number, without duplicates) and
/// calls `f` with each block's bytes (`None`: unreadable), in order. Blocks that are
/// physically adjacent are read together in slabs of at most [`SLAB_BYTES`]; a slab
/// that cannot be read whole is read block by block.
pub fn read_blocks(
    dev: &dyn BlockDevice,
    g: &Geometry,
    blocks: &[u64],
    mut f: impl FnMut(u64, Option<&[u8]>),
) {
    let Ok(len) = usize::try_from(g.mblock) else {
        return;
    };
    if len == 0 {
        return;
    }
    let per = usize::try_from(SLAB_BYTES / g.mblock).unwrap_or(1).max(1);
    let off = |b: u64| b.checked_mul(g.unit);
    let mut i = 0usize;
    while let Some(&first) = blocks.get(i) {
        let start = off(first);
        let mut n = 1usize;
        while n < per {
            let next = blocks.get(i + n).copied().and_then(off);
            let want = start.and_then(|s| s.checked_add(g.mblock.checked_mul(n as u64)?));
            if next.is_none() || next != want {
                break;
            }
            n += 1;
        }
        let slab = match start {
            Some(s) if n > 1 => read_vec(dev, s, n * len, n * len),
            _ => None,
        };
        let run = blocks.get(i..i + n).unwrap_or_default();
        match slab {
            Some(data) => {
                for (&b, d) in run.iter().zip(data.chunks_exact(len)) {
                    f(b, Some(d));
                }
            }
            None => {
                for &b in run {
                    f(b, read_block(dev, g, b).as_deref());
                }
            }
        }
        i += n;
    }
}

/// `u32` helper for structure offsets.
pub fn off32(b: &[u8], off: usize) -> usize {
    le32(b, off) as usize
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Values of the CRC-32C and reflected CRC-64 (polynomial `0xC96C5795D7870F42`,
    /// init and xorout all ones) this crate used before switching to `bib_io`.
    #[test]
    fn checksums_match_the_former_implementation() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(
            checksum_bytes(1, b"123456789"),
            0xE306_9283u32.to_le_bytes()
        );
        assert_eq!(
            checksum_bytes(2, b"123456789"),
            0x995D_C9BB_DF19_39FAu64.to_le_bytes()
        );
        assert_eq!(crc64_nvme(b"123456789"), 0xAE8B_1486_0A79_9888);
        assert_eq!(checksum_bytes(1, &data), 0xDD2E_DFF7u32.to_le_bytes());
        assert_eq!(
            checksum_bytes(2, &data),
            0xF033_761A_EB8E_0B26u64.to_le_bytes()
        );
        assert!(checksum_bytes(3, &data).is_empty());
        let r = BlockRef {
            blocks: vec![1],
            cksum_type: 2,
            checksum: checksum_bytes(2, &data),
            checksum_at: 0,
        };
        assert_eq!(r.verify(&data, None), Some(true));
        assert_eq!(r.verify(&data[1..], None), Some(false));
        let r_nvme = BlockRef {
            blocks: vec![1],
            cksum_type: 2,
            checksum: checksum_bytes_nvme(&data),
            checksum_at: 0,
        };
        assert_eq!(r_nvme.verify(&data, None), Some(true));
        assert_eq!(r_nvme.verify(&data[1..], None), Some(false));
    }

    #[test]
    fn container_map_vlcn_translation() {
        // 4 KiB clusters, 64 MiB containers -> CPC = 16384, shift = 15, mask = 0x3FFF
        let mut cm = ContainerMap::with_geometry(4096, 64 << 20);
        cm.insert(0, 0x0, 16384);
        cm.insert(1, 0x4000, 16384);
        cm.insert(3, 0x10000, 16384);
        assert_eq!(cm.translate(0x1E), Some(0x1E));
        assert_eq!(cm.translate((1 << 15) | 0x42), Some(0x4042));
        assert_eq!(cm.translate((3 << 15) | 0x3FFF), Some(0x13FFF));
        assert_eq!(cm.translate((2 << 15) | 0x10), None);
        assert_eq!(cm.translate(0), None);
    }
}
