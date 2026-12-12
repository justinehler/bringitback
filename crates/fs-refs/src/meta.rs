//! Metadata blocks and block references.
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
//! by `flags: u16`, `checksum type: u8` (1 = CRC-32C, 2 = CRC-64), `checksum offset:
//! u8` (from the start of this checksum information), `checksum length: u16` and the
//! checksum itself (CRC-32C, or CRC-64 with the reflected ECMA-182 polynomial and
//! all-ones initial and final values, i.e. CRC-64/XZ). The checksum covers the whole
//! referenced block; references stored
//! inside the block they describe (superblock and checkpoint self references) are
//! computed with their checksum bytes zeroed.

use bib_fs::BlockDevice;

use bib_io::bytes::{le16, le32, le64, slice, u8_at};
use bib_io::checksum::{crc32c, crc64_xz};

use crate::vbr::Geometry;

/// Header of a metadata block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Signature (zero for 1.x).
    pub signature: [u8; 4],
    /// Block number the block claims to be at.
    pub block: u64,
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
            Self {
                signature,
                block: le64(b, 32),
                sequence: le64(b, 16),
                table_hi: le64(b, 64),
                table_lo: le64(b, 72),
            }
        } else {
            Self {
                signature: [0; 4],
                block: le64(b, 0),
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
    /// Checksum type.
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
        let coff = usize::from(u8_at(b, info + 3));
        let clen = usize::from(le16(b, info + 4)).min(8);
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
    /// unknown type). `zero` blanks a byte range first (self references).
    pub fn verify(&self, data: &[u8], zero: Option<(usize, usize)>) -> Option<bool> {
        let compute = |d: &[u8]| -> Option<Vec<u8>> {
            match self.cksum_type {
                1 => Some(crc32c(d).to_le_bytes().to_vec()),
                2 => Some(crc64_xz(d).to_le_bytes().to_vec()),
                _ => None,
            }
        };
        let sum = match zero {
            Some((at, len)) => {
                let mut copy = data.to_vec();
                if let Some(s) = copy.get_mut(at..at.saturating_add(len)) {
                    s.fill(0);
                }
                compute(&copy)?
            }
            None => compute(data)?,
        };
        Some(self.checksum.len() == sum.len() && self.checksum == sum)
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
    let h = Header::parse(b, g);
    let sig_ok = !g.v3 || &h.signature == sig;
    (sig_ok && h.block == block).then_some(h)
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
    }
}
