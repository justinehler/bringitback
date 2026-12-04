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
//! checksum itself. The checksum covers the whole referenced block; references stored
//! inside the block they describe (superblock and checkpoint self references) are
//! computed with their checksum bytes zeroed.

use bib_fs::BlockDevice;

use crate::bytes::{le16, le32, le64, read_vec, slice, u8_at};
use crate::crc::{crc32c, crc64};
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
                2 => Some(crc64(d).to_le_bytes().to_vec()),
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
        2 => crc64(data).to_le_bytes().to_vec(),
        _ => Vec::new(),
    }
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
    let h = Header::parse(&b, g);
    let sig_ok = !g.v3 || &h.signature == sig;
    (sig_ok && h.block == block).then_some((h, b))
}

/// `u32` helper for structure offsets.
pub fn off32(b: &[u8], off: usize) -> usize {
    le32(b, off) as usize
}
