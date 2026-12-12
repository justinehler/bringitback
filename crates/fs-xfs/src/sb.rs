//! The XFS superblock, filesystem geometry and superblock discovery.
//!
//! Every allocation group (AG) starts with a copy of the superblock. The primary copy
//! (AG 0, byte 0) is authoritative; when it is damaged or was overwritten by a quick
//! format, [`find_superblock`] locates a secondary copy at `agno * agblocks *
//! blocksize` — using the AG 0 free-space header (`XAGF`) length as a hint, the
//! layouts `mkfs.xfs` produces by default, and (when opening, not probing) a bounded
//! linear search.

use bib_io::bytes::{array, be16, be32, be64, format_uuid, le32, u8_at};
use bib_io::checksum::{crc32c, crc32c_append};
use bib_io::BlockDevice;

/// `XFSB`.
pub const XFS_SB_MAGIC: u32 = 0x5846_5342;
/// `XAGF`.
pub const XFS_AGF_MAGIC: u32 = 0x5841_4746;
/// `XAGI`.
pub const XFS_AGI_MAGIC: u32 = 0x5841_4749;
/// Offset of `sb_crc`.
pub const SB_CRC_OFF: usize = 0xE0;
/// v5 incompat: directory entries carry a file type.
pub const INCOMPAT_FTYPE: u32 = 1;
/// v5 incompat: sparse inode chunks.
pub const INCOMPAT_SPINODES: u32 = 2;
/// v5 incompat: metadata UUID differs from the user-visible UUID.
pub const INCOMPAT_META_UUID: u32 = 4;
/// v5 incompat: 64-bit timestamps.
pub const INCOMPAT_BIGTIME: u32 = 8;
/// v5 incompat: 64-bit extent counters.
pub const INCOMPAT_NREXT64: u32 = 32;
/// v5 incompat: metadata directory tree.
pub const INCOMPAT_METADIR: u32 = 256;
/// v4 `sb_features2`: directory entries carry a file type.
pub const FEATURES2_FTYPE: u32 = 0x200;
/// v5 ro-compat: free inode btree.
pub const RO_COMPAT_FINOBT: u32 = 1;
/// Longest linear search for a secondary superblock when opening (bytes).
pub const MAX_LINEAR_SB_SEARCH: u64 = 4 << 30;

/// A parsed, sanity-checked superblock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    /// Filesystem block size in bytes.
    pub blocksize: u32,
    /// Data blocks.
    pub dblocks: u64,
    /// Realtime blocks.
    pub rblocks: u64,
    /// User-visible UUID.
    pub uuid: [u8; 16],
    /// First block of an internal log (0 for external logs).
    pub logstart: u64,
    /// Root directory inode.
    pub rootino: u64,
    /// Realtime bitmap inode.
    pub rbmino: u64,
    /// Realtime summary inode.
    pub rsumino: u64,
    /// Blocks per allocation group.
    pub agblocks: u32,
    /// Number of allocation groups.
    pub agcount: u32,
    /// Internal log length in blocks.
    pub logblocks: u32,
    /// Version number and feature bits.
    pub versionnum: u16,
    /// Sector size in bytes.
    pub sectsize: u16,
    /// Inode size in bytes.
    pub inodesize: u16,
    /// Inodes per block.
    pub inopblock: u16,
    /// Volume label (raw, NUL padded).
    pub fname: [u8; 12],
    /// log2(blocksize).
    pub blocklog: u8,
    /// log2(sectsize).
    pub sectlog: u8,
    /// log2(inodesize).
    pub inodelog: u8,
    /// log2(inopblock).
    pub inopblog: u8,
    /// log2(agblocks) rounded up.
    pub agblklog: u8,
    /// Allocated inodes (may be stale in secondary copies).
    pub icount: u64,
    /// Free inodes.
    pub ifree: u64,
    /// Free data blocks.
    pub fdblocks: u64,
    /// User quota inode.
    pub uquotino: u64,
    /// Group quota inode.
    pub gquotino: u64,
    /// Inode chunk alignment in blocks.
    pub inoalignmt: u32,
    /// log2(directory block size / block size).
    pub dirblklog: u8,
    /// Additional feature bits.
    pub features2: u32,
    /// v5 compatible features.
    pub features_compat: u32,
    /// v5 read-only compatible features.
    pub features_ro_compat: u32,
    /// v5 incompatible features.
    pub features_incompat: u32,
    /// v5 log incompatible features.
    pub features_log_incompat: u32,
    /// v5 project quota inode.
    pub pquotino: u64,
    /// v5 metadata UUID (stamped in metadata blocks when `META_UUID` is set).
    pub meta_uuid: [u8; 16],
    /// v5 metadata directory inode (`METADIR`).
    pub metadirino: u64,
    /// `Some(valid)` for v5 superblocks, `None` for v4.
    pub crc_ok: Option<bool>,
}

fn arr16(b: &[u8], off: usize) -> [u8; 16] {
    array(b, off).unwrap_or([0; 16])
}

/// The XFS metadata checksum of `buf`: CRC-32C with the four bytes at `crc_off`
/// treated as zero (XFS stores the result little-endian at `crc_off`).
pub fn xfs_cksum(buf: &[u8], crc_off: usize) -> u32 {
    let end = crc_off.saturating_add(4);
    let head = crc32c(buf.get(..crc_off.min(buf.len())).unwrap_or_default());
    let zeroed = if end <= buf.len() {
        crc32c_append(head, &[0; 4])
    } else {
        head
    };
    crc32c_append(zeroed, buf.get(end..).unwrap_or_default())
}

/// Whether the XFS checksum stored at `crc_off` of `buf` is correct.
pub fn verify_cksum(buf: &[u8], crc_off: usize) -> bool {
    crc_off.saturating_add(4) <= buf.len() && xfs_cksum(buf, crc_off) == le32(buf, crc_off)
}

fn ceil_log2(v: u64) -> u32 {
    if v <= 1 {
        0
    } else {
        64 - (v - 1).leading_zeros()
    }
}

impl Superblock {
    /// Parses a superblock from the start of `buf` (at least 512 bytes; the whole
    /// sector for checksum verification). `None` unless the magic matches and the
    /// geometry is self-consistent.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 512 || be32(buf, 0) != XFS_SB_MAGIC {
            return None;
        }
        let fname = buf.get(0x6C..0x78)?.try_into().ok()?;
        let mut sb = Superblock {
            blocksize: be32(buf, 0x04),
            dblocks: be64(buf, 0x08),
            rblocks: be64(buf, 0x10),
            uuid: arr16(buf, 0x20),
            logstart: be64(buf, 0x30),
            rootino: be64(buf, 0x38),
            rbmino: be64(buf, 0x40),
            rsumino: be64(buf, 0x48),
            agblocks: be32(buf, 0x54),
            agcount: be32(buf, 0x58),
            logblocks: be32(buf, 0x60),
            versionnum: be16(buf, 0x64),
            sectsize: be16(buf, 0x66),
            inodesize: be16(buf, 0x68),
            inopblock: be16(buf, 0x6A),
            fname,
            blocklog: u8_at(buf, 0x78),
            sectlog: u8_at(buf, 0x79),
            inodelog: u8_at(buf, 0x7A),
            inopblog: u8_at(buf, 0x7B),
            agblklog: u8_at(buf, 0x7C),
            icount: be64(buf, 0x80),
            ifree: be64(buf, 0x88),
            fdblocks: be64(buf, 0x90),
            uquotino: be64(buf, 0xA0),
            gquotino: be64(buf, 0xA8),
            inoalignmt: be32(buf, 0xB4),
            dirblklog: u8_at(buf, 0xC0),
            features2: be32(buf, 0xC8),
            features_compat: 0,
            features_ro_compat: 0,
            features_incompat: 0,
            features_log_incompat: 0,
            pquotino: 0,
            meta_uuid: [0; 16],
            metadirino: 0,
            crc_ok: None,
        };
        if sb.version() == 5 {
            sb.features_compat = be32(buf, 0xD0);
            sb.features_ro_compat = be32(buf, 0xD4);
            sb.features_incompat = be32(buf, 0xD8);
            sb.features_log_incompat = be32(buf, 0xDC);
            sb.pquotino = be64(buf, 0xE8);
            sb.meta_uuid = arr16(buf, 0xF8);
            if sb.features_incompat & INCOMPAT_METADIR != 0 {
                sb.metadirino = be64(buf, 0x108);
            }
            let len = usize::from(sb.sectsize).min(buf.len());
            sb.crc_ok = Some(verify_cksum(buf.get(..len)?, SB_CRC_OFF));
        }
        sb.is_consistent().then_some(sb)
    }

    fn is_consistent(&self) -> bool {
        let pow2 = |v: u64, lo: u64, hi: u64, log: u8| {
            v.is_power_of_two() && (lo..=hi).contains(&v) && 1u64.checked_shl(log.into()) == Some(v)
        };
        let v = self.version();
        // Every product below is computed checked: absurd values never wrap.
        let ag_span = u64::from(self.agblocks).checked_mul(u64::from(self.agcount));
        let ag_span_but_last = self
            .agcount
            .checked_sub(1)
            .and_then(|n| u64::from(self.agblocks).checked_mul(u64::from(n)));
        let dir_block = u64::from(self.blocksize).checked_shl(u32::from(self.dirblklog));
        let fs_bytes = self.dblocks.checked_mul(u64::from(self.blocksize));
        (v == 4 || v == 5)
            && pow2(u64::from(self.blocksize), 512, 65536, self.blocklog)
            && pow2(u64::from(self.sectsize), 512, 32768, self.sectlog)
            && pow2(u64::from(self.inodesize), 256, 2048, self.inodelog)
            && u32::from(self.inodesize) <= self.blocksize
            && u32::from(self.inopblock) == self.blocksize / u32::from(self.inodesize)
            && 1u32.checked_shl(u32::from(self.inopblog)) == Some(u32::from(self.inopblock))
            && self.agblocks >= 5
            && self.agcount >= 1
            && u32::from(self.agblklog) == ceil_log2(u64::from(self.agblocks))
            && self.dblocks > 0
            && fs_bytes.is_some()
            && ag_span.is_some_and(|s| self.dblocks <= s)
            && ag_span_but_last.is_some_and(|s| self.dblocks > s)
            && self.dirblklog <= 8
            && dir_block.is_some_and(|d| d <= 65536)
            && (v != 5 || self.inodesize >= 512)
            && u32::from(self.agblklog) + u32::from(self.inopblog) < 56
    }

    /// On-disk format version (4 or 5).
    pub fn version(&self) -> u16 {
        self.versionnum & 0xF
    }

    /// `true` for v5 (CRC-enabled) filesystems.
    pub fn is_v5(&self) -> bool {
        self.version() == 5
    }

    /// Whether directory entries carry a file-type byte.
    pub fn has_ftype(&self) -> bool {
        if self.is_v5() {
            self.features_incompat & INCOMPAT_FTYPE != 0
        } else {
            self.versionnum & 0x8000 != 0 && self.features2 & FEATURES2_FTYPE != 0
        }
    }

    /// Whether inode btree records use the sparse-chunk layout.
    pub fn has_sparse_inodes(&self) -> bool {
        self.is_v5() && self.features_incompat & INCOMPAT_SPINODES != 0
    }

    /// Whether the filesystem has a free inode btree.
    pub fn has_finobt(&self) -> bool {
        self.is_v5() && self.features_ro_compat & RO_COMPAT_FINOBT != 0
    }

    /// The UUID stamped into v5 metadata blocks.
    pub fn metadata_uuid(&self) -> [u8; 16] {
        if self.features_incompat & INCOMPAT_META_UUID != 0 {
            self.meta_uuid
        } else {
            self.uuid
        }
    }

    /// Directory block size in bytes.
    pub fn dir_blksize(&self) -> u32 {
        self.blocksize
            .checked_shl(u32::from(self.dirblklog))
            .unwrap_or(self.blocksize)
    }

    /// Filesystem size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.dblocks.saturating_mul(u64::from(self.blocksize))
    }

    /// Volume label, if set.
    pub fn label(&self) -> Option<String> {
        let end = self.fname.iter().position(|&b| b == 0).unwrap_or(12);
        let raw = self.fname.get(..end).unwrap_or_default();
        (!raw.is_empty()).then(|| String::from_utf8_lossy(raw).into_owned())
    }

    /// The UUID formatted for display.
    pub fn uuid_string(&self) -> String {
        format_uuid(&self.uuid)
    }

    /// Byte offset of the start of allocation group `agno`.
    /// Saturates at `u64::MAX` (never wraps) for out-of-range values.
    pub fn ag_offset(&self, agno: u32) -> u64 {
        u64::from(agno)
            .checked_mul(u64::from(self.agblocks))
            .and_then(|b| b.checked_mul(u64::from(self.blocksize)))
            .unwrap_or(u64::MAX)
    }

    /// Length of allocation group `agno` in blocks (the last one may be short).
    pub fn ag_length(&self, agno: u32) -> u32 {
        let Some(start) = u64::from(agno).checked_mul(u64::from(self.agblocks)) else {
            return 0;
        };
        let len = self
            .dblocks
            .saturating_sub(start)
            .min(u64::from(self.agblocks));
        u32::try_from(len).unwrap_or(self.agblocks)
    }

    /// Byte offset of AG-relative block `agbno` of AG `agno`, if inside the filesystem.
    pub fn agb_offset(&self, agno: u32, agbno: u32) -> Option<u64> {
        if agno >= self.agcount || agbno >= self.ag_length(agno) {
            return None;
        }
        let ag = u64::from(agno)
            .checked_mul(u64::from(self.agblocks))?
            .checked_mul(u64::from(self.blocksize))?;
        ag.checked_add(u64::from(agbno).checked_mul(u64::from(self.blocksize))?)
    }

    /// Splits a filesystem block number (`agno << agblklog | agbno`).
    pub fn split_fsb(&self, fsb: u64) -> (u64, u64) {
        let shift = u32::from(self.agblklog);
        let mask = 1u64.checked_shl(shift).map_or(u64::MAX, |v| v - 1);
        (fsb.checked_shr(shift).unwrap_or(0), fsb & mask)
    }

    /// Byte offset of filesystem block `fsb`, if inside the filesystem.
    pub fn fsb_offset(&self, fsb: u64) -> Option<u64> {
        let (agno, agbno) = self.split_fsb(fsb);
        self.agb_offset(u32::try_from(agno).ok()?, u32::try_from(agbno).ok()?)
    }

    /// Linear block index (`agno * agblocks + agbno`) of `fsb`, if valid.
    pub fn fsb_linear(&self, fsb: u64) -> Option<u64> {
        let off = self.fsb_offset(fsb)?;
        off.checked_div(u64::from(self.blocksize))
    }

    /// Splits an inode number into (AG, AG block, index within the block).
    pub fn split_ino(&self, ino: u64) -> (u64, u64, u64) {
        let ib = u32::from(self.inopblog);
        let ab = u32::from(self.agblklog);
        let mask = |bits: u32| 1u64.checked_shl(bits).map_or(u64::MAX, |v| v - 1);
        let offset = ino & mask(ib);
        let agbno = ino.checked_shr(ib).unwrap_or(0) & mask(ab);
        let agno = ino.checked_shr(ib + ab).unwrap_or(0);
        (agno, agbno, offset)
    }

    /// Builds an inode number.
    pub fn make_ino(&self, agno: u32, agino: u32) -> u64 {
        u64::from(agno)
            .checked_shl(u32::from(self.agblklog) + u32::from(self.inopblog))
            .unwrap_or(0)
            | u64::from(agino)
    }

    /// Byte offset of inode `ino`, if it lies inside the filesystem.
    pub fn inode_offset(&self, ino: u64) -> Option<u64> {
        if ino == 0 {
            return None;
        }
        let (agno, agbno, idx) = self.split_ino(ino);
        let base = self.agb_offset(u32::try_from(agno).ok()?, u32::try_from(agbno).ok()?)?;
        base.checked_add(idx.checked_mul(u64::from(self.inodesize))?)
    }

    /// Bits needed for the largest inode number.
    pub fn ino_bits(&self) -> u32 {
        u32::from(self.agblklog) + u32::from(self.inopblog) + ceil_log2(u64::from(self.agcount))
    }

    /// Internal metadata inodes (realtime, quota, metadata directory).
    pub fn is_internal_ino(&self, ino: u64) -> bool {
        ino != 0
            && [
                self.rbmino,
                self.rsumino,
                self.uquotino,
                self.gquotino,
                self.pquotino,
                self.metadirino,
            ]
            .contains(&ino)
    }
}

/// How the superblock in use was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSource {
    /// The primary superblock at byte 0.
    Primary,
    /// A secondary copy at the start of AG `agno` (the primary is damaged).
    Secondary {
        /// Allocation group whose superblock copy is used.
        agno: u32,
        /// Its byte offset.
        offset: u64,
    },
}

/// A superblock and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundSuperblock {
    /// The superblock.
    pub sb: Superblock,
    /// Where it was found.
    pub source: SuperblockSource,
    /// Problem with the primary superblock, when a secondary is used or the primary
    /// failed its checksum.
    pub primary_problem: Option<String>,
}

fn read_sector(dev: &dyn BlockDevice, off: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = dev.read_at(off, &mut buf).ok()?;
    buf.truncate(n);
    (n >= 512).then_some(buf)
}

fn read_sb_at(dev: &dyn BlockDevice, off: u64) -> Option<Superblock> {
    let buf = read_sector(dev, off, 512)?;
    let sb = Superblock::parse(&buf)?;
    if sb.is_v5() && sb.sectsize > 512 {
        let full = read_sector(dev, off, usize::from(sb.sectsize))?;
        return Superblock::parse(&full);
    }
    Some(sb)
}

/// Checks a candidate secondary superblock at `off`: it must describe itself as the
/// start of an AG other than 0 and pass its checksum (v5).
fn accept_secondary(sb: &Superblock, off: u64) -> Option<u32> {
    let ag_bytes = u64::from(sb.agblocks) * u64::from(sb.blocksize);
    if off == 0 || ag_bytes == 0 || !off.is_multiple_of(ag_bytes) {
        return None;
    }
    let agno = u32::try_from(off / ag_bytes).ok()?;
    (agno >= 1 && agno < sb.agcount && sb.crc_ok != Some(false)).then_some(agno)
}

/// Candidate secondary superblock offsets that can be checked cheaply: from the AG 0
/// `XAGF` length, and from `mkfs.xfs`'s default AG geometry for the device size.
fn candidate_offsets(dev: &dyn BlockDevice) -> Vec<u64> {
    let mut out = Vec::new();
    let sizes = [4096u64, 512, 1024, 2048, 8192, 16384, 32768, 65536];
    for sect in [512u64, 1024, 2048, 4096] {
        let Some(buf) = read_sector(dev, sect, 512) else {
            continue;
        };
        if be32(&buf, 0) == XFS_AGF_MAGIC || be32(&buf, 0) == XFS_AGI_MAGIC {
            let len = u64::from(be32(&buf, 0x0C));
            if len >= 5 {
                for bs in sizes {
                    out.push(len * bs);
                }
            }
        }
    }
    let dev_len = dev.len();
    for bs in sizes {
        let dblocks = dev_len / bs;
        for shift in 0..=7u32 {
            let ag = dblocks >> shift;
            if ag >= 16 {
                out.push(ag * bs);
            }
        }
        // 1 TiB AGs (4 TiB+ filesystems) and the maximum AG size (32 TiB+).
        out.push(1 << 40);
        out.push(((1u64 << 31) - 1) * bs);
    }
    out.retain(|&o| o > 0 && o < dev_len);
    out.sort_unstable();
    out.dedup();
    out
}

/// Finds the superblock to use: the primary when valid, otherwise a secondary AG
/// superblock. With `thorough`, a bounded linear search (up to
/// [`MAX_LINEAR_SB_SEARCH`] bytes) runs as a last resort.
pub fn find_superblock(dev: &dyn BlockDevice, thorough: bool) -> Option<FoundSuperblock> {
    let primary = read_sb_at(dev, 0);
    let problem = match &primary {
        Some(sb) if sb.crc_ok != Some(false) => {
            return Some(FoundSuperblock {
                sb: sb.clone(),
                source: SuperblockSource::Primary,
                primary_problem: None,
            })
        }
        Some(_) => "primary superblock checksum mismatch".to_string(),
        None => match read_sector(dev, 0, 512) {
            Some(b) if be32(&b, 0) == XFS_SB_MAGIC => {
                "primary superblock geometry is inconsistent".to_string()
            }
            Some(_) => "primary superblock missing (overwritten or quick-formatted)".to_string(),
            None => return None,
        },
    };
    let secondary = |off: u64| -> Option<FoundSuperblock> {
        let sb = read_sb_at(dev, off)?;
        let agno = accept_secondary(&sb, off)?;
        Some(FoundSuperblock {
            sb,
            source: SuperblockSource::Secondary { agno, offset: off },
            primary_problem: Some(problem.clone()),
        })
    };
    // Prefer a secondary of the same geometry as a damaged-but-parseable primary.
    if let Some(p) = &primary {
        for agno in 1..p.agcount.min(64) {
            if let Some(f) = secondary(p.ag_offset(agno)) {
                return Some(f);
            }
        }
    }
    for off in candidate_offsets(dev) {
        if let Some(f) = secondary(off) {
            return Some(f);
        }
    }
    if thorough {
        if let Some(f) = linear_search(dev, &secondary) {
            return Some(f);
        }
    }
    primary.map(|sb| FoundSuperblock {
        sb,
        source: SuperblockSource::Primary,
        primary_problem: Some(problem),
    })
}

fn linear_search(
    dev: &dyn BlockDevice,
    secondary: &dyn Fn(u64) -> Option<FoundSuperblock>,
) -> Option<FoundSuperblock> {
    const WINDOW: usize = 1 << 20;
    let end = dev.len().min(MAX_LINEAR_SB_SEARCH);
    let mut buf = vec![0u8; WINDOW];
    let mut pos = 512u64;
    while pos < end {
        let n = dev.read_at(pos, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        let data = buf.get(..n).unwrap_or_default();
        let mut i = 0usize;
        while i + 4 <= data.len() {
            if be32(data, i) == XFS_SB_MAGIC {
                if let Some(f) = secondary(pos + i as u64) {
                    return Some(f);
                }
            }
            i += 512;
        }
        pos += n as u64;
    }
    None
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn checksum_treats_the_crc_field_as_zero() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let mut buf = vec![7u8; 64];
        let c = xfs_cksum(&buf, 8);
        let mut zeroed = buf.clone();
        zeroed[8..12].fill(0);
        assert_eq!(c, crc32c(&zeroed));
        buf[8..12].copy_from_slice(&c.to_le_bytes());
        assert!(verify_cksum(&buf, 8));
        buf[20] ^= 1;
        assert!(!verify_cksum(&buf, 8));
        assert!(!verify_cksum(&buf, 62));
    }

    #[test]
    fn logs() {
        assert_eq!(ceil_log2(1), 0);
        assert_eq!(ceil_log2(19200), 15);
        assert_eq!(ceil_log2(1024), 10);
        assert_eq!(ceil_log2(1025), 11);
    }
}
