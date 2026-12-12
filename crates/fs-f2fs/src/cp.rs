//! Checkpoint packs (`struct f2fs_checkpoint`).
//!
//! Two packs live at the start of the checkpoint area, one segment apart. A pack is a
//! header block, `cp_payload` blocks (large SIT bitmaps), orphan inode blocks,
//! summary blocks (which carry the NAT and SIT journals) and a footer block repeating
//! the header. A pack is valid when header and footer checksums verify and their
//! versions agree; the newest valid pack is the current state.

use std::collections::BTreeMap;

use bib_fs::BlockDevice;

use bib_io::bytes::{le16, le32, le64, slice, u8_at};

use crate::fs::read_vec;
use crate::sb::{checksum, Superblock, BLOCK_SIZE};

/// Checkpoint flags.
pub mod flag {
    /// Cleanly unmounted.
    pub const UMOUNT: u32 = 0x0001;
    /// Orphan inode blocks present.
    pub const ORPHAN_PRESENT: u32 = 0x0002;
    /// Compact data summaries.
    pub const COMPACT_SUM: u32 = 0x0004;
    /// Filesystem error.
    pub const ERROR: u32 = 0x0008;
    /// fsck requested.
    pub const FSCK: u32 = 0x0010;
    /// NAT bitmap stored after a leading `u32` (large NAT bitmaps).
    pub const LARGE_NAT_BITMAP: u32 = 0x0400;
}

/// Bytes of a summary block's journal (`SUM_JOURNAL_SIZE`).
pub const SUM_JOURNAL_SIZE: usize = 507;
/// Offset of the journal in a normal summary block (`512 * 7` entry bytes).
pub const SUM_JOURNAL_OFFSET: usize = 3584;
/// Bytes of a NAT entry.
pub const NAT_ENTRY_SIZE: usize = 9;
/// NAT entries per block (455).
pub const NAT_ENTRY_PER_BLOCK: u32 = (BLOCK_SIZE as usize / NAT_ENTRY_SIZE) as u32;
/// Bytes of a SIT entry.
pub const SIT_ENTRY_SIZE: usize = 74;
/// SIT entries per block (55).
pub const SIT_ENTRY_PER_BLOCK: u32 = (BLOCK_SIZE as usize / SIT_ENTRY_SIZE) as u32;
/// Most orphan inode numbers per orphan block.
pub const ORPHANS_PER_BLOCK: usize = 1020;

/// One NAT entry: node id → inode number and block address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NatEntry {
    /// Version byte.
    pub version: u8,
    /// Owning inode number.
    pub ino: u32,
    /// Block address of the node (`0` = freed).
    pub block_addr: u32,
}

impl NatEntry {
    /// Parses the 9 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        Self {
            version: u8_at(b, off),
            ino: le32(b, off + 1),
            block_addr: le32(b, off + 5),
        }
    }
}

/// One SIT entry: valid-block count and the 512-bit validity map of a segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SitEntry {
    /// Valid block count (low 10 bits of `vblocks`).
    pub valid_blocks: u16,
    /// Segment type (high 6 bits of `vblocks`).
    pub seg_type: u8,
    /// Validity bitmap, MSB-first within each byte.
    pub valid_map: [u8; 64],
    /// Modification time.
    pub mtime: u64,
}

impl SitEntry {
    /// Parses the 74 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        let v = le16(b, off);
        let mut valid_map = [0u8; 64];
        valid_map.copy_from_slice(slice(b, off + 2, 64).get(..64).unwrap_or(&[0u8; 64]));
        Self {
            valid_blocks: v & 0x3FF,
            seg_type: (v >> 10) as u8,
            valid_map,
            mtime: le64(b, off + 66),
        }
    }

    /// Whether block `i` of the segment is valid.
    pub fn is_valid(&self, i: u64) -> bool {
        let byte = self.valid_map.get((i / 8) as usize).copied().unwrap_or(0);
        byte & (0x80 >> (i % 8)) != 0
    }
}

/// `f2fs_test_bit`: MSB-first bit test.
pub fn test_bit_msb(bitmap: &[u8], nr: u64) -> bool {
    let byte = bitmap.get((nr / 8) as usize).copied().unwrap_or(0);
    byte & (0x80 >> (nr % 8)) != 0
}

/// A parsed, validated checkpoint pack.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Checkpoint {
    /// Pack number (1 or 2).
    pub pack: u8,
    /// First block of the pack.
    pub start_blk: u64,
    pub version: u64,
    pub user_block_count: u64,
    pub valid_block_count: u64,
    pub free_segment_count: u32,
    pub cur_node_segno: [u32; 3],
    pub cur_data_segno: [u32; 3],
    pub flags: u32,
    pub total_blocks: u32,
    pub start_sum: u32,
    pub valid_node_count: u32,
    pub valid_inode_count: u32,
    pub next_free_nid: u32,
    pub elapsed_time: u64,
    pub sit_bitmap: Vec<u8>,
    pub nat_bitmap: Vec<u8>,
    /// NAT journal entries (override NAT blocks).
    pub nat_journal: BTreeMap<u32, NatEntry>,
    /// SIT journal entries (override SIT blocks).
    pub sit_journal: BTreeMap<u32, SitEntry>,
    /// Inodes on the orphan list (unlinked while open).
    pub orphans: Vec<u32>,
    /// Non-fatal problems while reading the pack.
    pub warnings: Vec<String>,
}

fn block(dev: &dyn BlockDevice, blk: u64) -> Option<Vec<u8>> {
    read_vec(
        dev,
        blk.checked_mul(BLOCK_SIZE)?,
        BLOCK_SIZE as usize,
        BLOCK_SIZE as usize,
    )
}

fn crc_valid(b: &[u8]) -> bool {
    let off = le32(b, 164) as usize;
    (192..=BLOCK_SIZE as usize - 4).contains(&off) && checksum(slice(b, 0, off)) == le32(b, off)
}

/// Reads checkpoint pack `pack` (1 or 2); `Err` explains why it is unusable.
pub fn read_pack(dev: &dyn BlockDevice, sb: &Superblock, pack: u8) -> Result<Checkpoint, String> {
    let bps = sb.blocks_per_seg();
    let start = u64::from(sb.cp_blkaddr) + if pack == 2 { bps } else { 0 };
    let head = block(dev, start).ok_or("header unreadable")?;
    if !crc_valid(&head) {
        return Err("header checksum mismatch".into());
    }
    let version = le64(&head, 0);
    let total = le32(&head, 136);
    if total < 2 || u64::from(total) > bps {
        return Err(format!("bad pack size {total}"));
    }
    let foot = block(dev, start + u64::from(total) - 1).ok_or("footer unreadable")?;
    if !crc_valid(&foot) || le64(&foot, 0) != version {
        return Err("footer does not match header (torn checkpoint)".into());
    }
    let flags = le32(&head, 132);
    let mut cp = Checkpoint {
        pack,
        start_blk: start,
        version,
        user_block_count: le64(&head, 8),
        valid_block_count: le64(&head, 16),
        free_segment_count: le32(&head, 32),
        cur_node_segno: [le32(&head, 36), le32(&head, 40), le32(&head, 44)],
        cur_data_segno: [le32(&head, 84), le32(&head, 88), le32(&head, 92)],
        flags,
        total_blocks: total,
        start_sum: le32(&head, 140),
        valid_node_count: le32(&head, 144),
        valid_inode_count: le32(&head, 148),
        next_free_nid: le32(&head, 152),
        elapsed_time: le64(&head, 168),
        ..Checkpoint::default()
    };
    let sit_size = le32(&head, 156) as usize;
    let nat_size = le32(&head, 160) as usize;
    let max_bitmap = BLOCK_SIZE as usize * (1 + sb.cp_payload.min(1024) as usize);
    if sit_size > max_bitmap || nat_size > max_bitmap {
        return Err("version bitmaps too large".into());
    }
    if flags & flag::LARGE_NAT_BITMAP != 0 {
        cp.nat_bitmap = slice(&head, 196, nat_size).to_vec();
        cp.sit_bitmap = slice(&head, 196 + nat_size, sit_size).to_vec();
    } else if sb.cp_payload > 0 {
        cp.nat_bitmap = slice(&head, 192, nat_size).to_vec();
        let mut sit = Vec::new();
        for i in 0..u64::from(sb.cp_payload.min(1024)) {
            if sit.len() >= sit_size {
                break;
            }
            match block(dev, start + 1 + i) {
                Some(b) => sit.extend_from_slice(&b),
                None => break,
            }
        }
        sit.truncate(sit_size);
        cp.sit_bitmap = sit;
    } else {
        cp.sit_bitmap = slice(&head, 192, sit_size).to_vec();
        cp.nat_bitmap = slice(&head, 192 + sit_size, nat_size).to_vec();
    }

    // Orphan inode blocks sit between the header (+ payload) and the summaries.
    if flags & flag::ORPHAN_PRESENT != 0 {
        let first = 1 + u64::from(sb.cp_payload);
        let last = u64::from(cp.start_sum.min(total));
        for i in first..last {
            let Some(b) = block(dev, start + i) else {
                cp.warnings.push(format!("orphan block {i} unreadable"));
                continue;
            };
            let n = (le32(&b, 4088) as usize).min(ORPHANS_PER_BLOCK);
            cp.orphans
                .extend((0..n).map(|k| le32(&b, k * 4)).filter(|&ino| ino != 0));
        }
    }

    // NAT / SIT journals from the data summaries.
    let sum = start + u64::from(cp.start_sum);
    let (nat_j, sit_j) = if cp.start_sum == 0 || cp.start_sum >= total {
        cp.warnings.push("no summary blocks".into());
        (Vec::new(), Vec::new())
    } else if flags & flag::COMPACT_SUM != 0 {
        let b = block(dev, sum).unwrap_or_default();
        (
            slice(&b, 0, SUM_JOURNAL_SIZE).to_vec(),
            slice(&b, SUM_JOURNAL_SIZE, SUM_JOURNAL_SIZE).to_vec(),
        )
    } else {
        let hot = block(dev, sum).unwrap_or_default();
        let cold = block(dev, sum + 2).unwrap_or_default();
        (
            slice(&hot, SUM_JOURNAL_OFFSET, SUM_JOURNAL_SIZE).to_vec(),
            slice(&cold, SUM_JOURNAL_OFFSET, SUM_JOURNAL_SIZE).to_vec(),
        )
    };
    let n_nat = usize::from(le16(&nat_j, 0)).min((SUM_JOURNAL_SIZE - 2) / 13);
    for k in 0..n_nat {
        let off = 2 + k * 13;
        cp.nat_journal
            .insert(le32(&nat_j, off), NatEntry::parse(&nat_j, off + 4));
    }
    let n_sit = usize::from(le16(&sit_j, 0)).min((SUM_JOURNAL_SIZE - 2) / 78);
    for k in 0..n_sit {
        let off = 2 + k * 78;
        cp.sit_journal
            .insert(le32(&sit_j, off), SitEntry::parse(&sit_j, off + 4));
    }
    Ok(cp)
}

/// Both packs, newest valid first, with the reasons invalid packs were rejected.
pub fn read_checkpoints(dev: &dyn BlockDevice, sb: &Superblock) -> (Vec<Checkpoint>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for pack in [1u8, 2] {
        match read_pack(dev, sb, pack) {
            Ok(cp) => ok.push(cp),
            Err(e) => bad.push(format!("checkpoint pack {pack}: {e}")),
        }
    }
    ok.sort_by_key(|c| std::cmp::Reverse(c.version));
    (ok, bad)
}
