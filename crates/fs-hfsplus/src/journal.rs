//! HFS+ journal mining (TN1150, "Journal"; xnu `vfs_journal.h`).
//!
//! The journal is a circular buffer of transactions. Each transaction is one or more
//! *block lists*: a header (`block_list_header`) naming device blocks, followed by
//! the new contents of those blocks. After a transaction is checkpointed its bytes stay
//! in the buffer until the log wraps over them, so old copies of catalog B-tree nodes —
//! including records of files deleted since — survive there.
//!
//! [`Journal::open`] reads the journal info block and header, then sweeps the *whole*
//! buffer (not only the active `start..end` region) for structurally valid block list
//! headers (checksums verified when flagged) and groups them into transactions.

use std::collections::BTreeMap;

use bib_fs::BibFsError;
use bib_io::BlockDevice;

use crate::bytes::{be32, be64, le32, le64};
use crate::fs::HfsVolume;

/// `'JNLx'`.
pub const JOURNAL_MAGIC: u32 = 0x4A4E_4C78;
/// Endianness marker of the journal header.
pub const ENDIAN_MAGIC: u32 = 0x1234_5678;
/// Journal info block flag: the journal lives inside the file system.
pub const JIB_IN_FS: u32 = 1;
/// Journal info block flag: the journal is on another device.
pub const JIB_ON_OTHER_DEVICE: u32 = 2;
/// Journal info block flag: the journal needs initialization.
pub const JIB_NEED_INIT: u32 = 4;
/// Block list header flag: checksums are valid.
pub const BLHDR_CHECK_CHECKSUMS: u32 = 1;
/// Block list header flag: first block list of a transaction.
pub const BLHDR_FIRST_HEADER: u32 = 2;
/// Bytes of the journal header covered by its checksum.
const JHDR_CKSUM_SIZE: usize = 44;
/// Bytes of a block list header covered by its checksum.
const BLHDR_CKSUM_SIZE: usize = 32;
/// Largest journaled block accepted.
const MAX_JOURNAL_BLOCK: u32 = 8 << 20;
/// Bytes of the sequential scan window of [`Journal::mine`]: at least twice the
/// largest accepted `blhdr_size` (1 MiB), so a candidate header never forces a re-read.
const MINE_WINDOW: u64 = 2 << 20;

/// xnu's journal checksum.
pub fn calc_checksum(b: &[u8]) -> u32 {
    let mut c: i32 = 0;
    for &x in b {
        c = c.wrapping_shl(8) ^ c.wrapping_add(i32::from(x));
    }
    !c as u32
}

/// The journal info block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalInfoBlock {
    /// Flags (`JIB_*`).
    pub flags: u32,
    /// Byte offset of the journal from the start of the volume.
    pub offset: u64,
    /// Journal size in bytes.
    pub size: u64,
}

impl JournalInfoBlock {
    /// Parses the structure.
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            flags: be32(b, 0)?,
            offset: be64(b, 36)?,
            size: be64(b, 44)?,
        })
    }
}

/// The journal header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalHeader {
    /// The journal was written little-endian.
    pub little_endian: bool,
    /// Offset of the oldest live transaction.
    pub start: u64,
    /// Offset after the newest transaction.
    pub end: u64,
    /// Size of the journal in bytes.
    pub size: u64,
    /// Size of a block list header.
    pub blhdr_size: u32,
    /// Size of the journal header block (also the unit of block numbers).
    pub jhdr_size: u32,
    /// Sequence number of the next transaction.
    pub sequence_num: u32,
    /// Whether the header checksum verified.
    pub checksum_ok: bool,
}

impl JournalHeader {
    /// Parses and validates a journal header for a journal of `size` bytes.
    pub fn parse(b: &[u8], size: u64) -> Result<Self, String> {
        let little = match (be32(b, 0), be32(b, 4)) {
            (Some(JOURNAL_MAGIC), Some(ENDIAN_MAGIC)) => false,
            (Some(m), Some(e))
                if m.swap_bytes() == JOURNAL_MAGIC && e.swap_bytes() == ENDIAN_MAGIC =>
            {
                true
            }
            _ => return Err("bad journal header magic".into()),
        };
        let r32 = |o| if little { le32(b, o) } else { be32(b, o) };
        let r64 = |o| if little { le64(b, o) } else { be64(b, o) };
        let h = Self {
            little_endian: little,
            start: r64(8).ok_or("short header")?,
            end: r64(16).ok_or("short header")?,
            size: r64(24).ok_or("short header")?,
            blhdr_size: r32(32).ok_or("short header")?,
            jhdr_size: r32(40).ok_or("short header")?,
            sequence_num: r32(44).unwrap_or(0),
            checksum_ok: {
                let stored = r32(36).ok_or("short header")?;
                let mut c = b.get(..JHDR_CKSUM_SIZE).ok_or("short header")?.to_vec();
                if let Some(x) = c.get_mut(36..40) {
                    x.fill(0);
                }
                calc_checksum(&c) == stored
            },
        };
        let js = u64::from(h.jhdr_size);
        if !(512..=65_536).contains(&h.jhdr_size) || !h.jhdr_size.is_power_of_two() {
            return Err(format!("bad journal header size {}", h.jhdr_size));
        }
        if h.blhdr_size < h.jhdr_size
            || !h.blhdr_size.is_multiple_of(h.jhdr_size)
            || h.blhdr_size > 1 << 20
        {
            return Err(format!("bad block list header size {}", h.blhdr_size));
        }
        if h.size == 0 || h.size > size || !h.size.is_multiple_of(js) || h.size < 4 * js {
            return Err(format!("bad journal size {}", h.size));
        }
        if h.start < js || h.start >= h.size || h.end < js || h.end >= h.size {
            return Err("journal start/end outside the buffer".into());
        }
        Ok(h)
    }
}

/// One journaled block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalBlock {
    /// Block number recorded in the journal (units of `jhdr_size`).
    pub bnum: u64,
    /// `bnum * jhdr_size`: device byte offset the block belongs at.
    pub dev_offset: u64,
    /// Size in bytes.
    pub len: u32,
    /// Offset of the block's contents inside the journal buffer.
    pub jnl_offset: u64,
}

/// One transaction (one or more block lists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// Chronological sort key and history id: the transaction sequence number when
    /// the journal records one, else an ordinal.
    pub seq: u64,
    /// Journal offsets of its block list headers.
    pub headers: Vec<u64>,
    /// Journaled blocks, in journal order.
    pub blocks: Vec<JournalBlock>,
    /// Still in the active (not yet checkpointed) region.
    pub active: bool,
    /// All its checksummed headers verified.
    pub checksummed: bool,
}

/// A mined journal.
#[derive(Debug, Clone)]
pub struct Journal {
    /// The info block.
    pub info: JournalInfoBlock,
    /// The header.
    pub header: JournalHeader,
    /// Device byte offset of the journal.
    pub dev_offset: u64,
    /// Transactions, oldest first.
    pub transactions: Vec<Transaction>,
    /// Problems found.
    pub warnings: Vec<String>,
}

struct BlockList {
    pos: u64,
    raw_seq: u32,
    checksummed: bool,
    blocks: Vec<JournalBlock>,
    bytes_used: u64,
}

impl Journal {
    /// Opens and mines the journal of `vol`; `Ok(None)` if the volume is not
    /// journaled.
    pub fn open(vol: &HfsVolume, cancelled: &dyn Fn() -> bool) -> Result<Option<Self>, BibFsError> {
        let h = vol.header();
        if !h.is_journaled() {
            return Ok(None);
        }
        let dev = vol.device().as_ref();
        let mut jib_bytes = [0u8; 512];
        dev.read_exact_at(
            vol.block_phys(u64::from(h.journal_info_block)),
            &mut jib_bytes,
        )?;
        let info = JournalInfoBlock::parse(&jib_bytes)
            .ok_or_else(|| BibFsError::Corrupt("journal info block".into()))?;
        if info.flags & JIB_ON_OTHER_DEVICE != 0 {
            return Err(BibFsError::Unsupported(
                "the journal is on another device".into(),
            ));
        }
        if info.flags & JIB_IN_FS == 0 {
            return Err(BibFsError::Corrupt("journal info block flags".into()));
        }
        let vol_bytes = h.volume_bytes();
        if info.size == 0 || info.offset.saturating_add(info.size) > vol_bytes {
            return Err(BibFsError::Corrupt("journal outside the volume".into()));
        }
        let dev_offset = vol.base().saturating_add(info.offset);
        let mut hb = vec![0u8; 512];
        dev.read_exact_at(dev_offset, &mut hb)?;
        let header = JournalHeader::parse(&hb, info.size).map_err(BibFsError::Corrupt)?;
        let mut j = Self {
            info,
            header,
            dev_offset,
            transactions: Vec::new(),
            warnings: Vec::new(),
        };
        if !header.checksum_ok {
            j.warnings.push("journal header checksum mismatch".into());
        }
        j.mine(dev, cancelled)?;
        Ok(Some(j))
    }

    /// Reads `buf.len()` bytes at journal offset `pos`, wrapping around the end of the
    /// buffer.
    pub fn read_circular(
        &self,
        dev: &dyn BlockDevice,
        pos: u64,
        buf: &mut [u8],
    ) -> Result<(), BibFsError> {
        let js = u64::from(self.header.jhdr_size);
        let size = self.header.size;
        let mut pos = pos;
        let mut done = 0usize;
        let mut guard = 0;
        while done < buf.len() {
            guard += 1;
            if guard > 4 {
                return Err(BibFsError::Corrupt("journal read wraps repeatedly".into()));
            }
            if pos >= size {
                pos = js + (pos - size);
            }
            let room = usize::try_from(size - pos).unwrap_or(usize::MAX);
            let n = room.min(buf.len() - done);
            let Some(dst) = buf.get_mut(done..done + n) else {
                break;
            };
            dev.read_exact_at(self.dev_offset.saturating_add(pos), dst)?;
            done += n;
            pos += n as u64;
        }
        Ok(())
    }

    /// The contents of a journaled block.
    pub fn read_block(
        &self,
        dev: &dyn BlockDevice,
        b: &JournalBlock,
    ) -> Result<Vec<u8>, BibFsError> {
        let mut v = vec![0u8; b.len as usize];
        self.read_circular(dev, b.jnl_offset, &mut v)?;
        Ok(v)
    }

    fn r32(&self, b: &[u8], o: usize) -> Option<u32> {
        if self.header.little_endian {
            le32(b, o)
        } else {
            be32(b, o)
        }
    }

    fn r64(&self, b: &[u8], o: usize) -> Option<u64> {
        if self.header.little_endian {
            le64(b, o)
        } else {
            be64(b, o)
        }
    }

    fn r16(&self, b: &[u8], o: usize) -> Option<u16> {
        let s: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
        Some(if self.header.little_endian {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    }

    /// Parses the block list header at journal offset `pos`.
    ///
    /// `avail` holds the journal bytes from `pos` up to the end of the current scan
    /// window (at least the 32 checksummed header bytes, and the whole `blhdr_size`
    /// unless the header wraps past the end of the buffer); `head` holds the first
    /// bytes of the buffer after the journal header, for headers that wrap. Nothing is
    /// read from the device here: a run of candidate slots with bad checksums costs no
    /// I/O beyond the sequential window.
    fn parse_block_list(&self, pos: u64, avail: &[u8], head: &[u8]) -> Option<BlockList> {
        let h = &self.header;
        let blhdr = h.blhdr_size as usize;
        let max_expected = u16::try_from(blhdr / 16 - 1).unwrap_or(u16::MAX);
        let quick = avail.get(..BLHDR_CKSUM_SIZE)?;
        let max_blocks = self.r16(quick, 0)?;
        let num_blocks = self.r16(quick, 2)?;
        let bytes_used = u64::from(self.r32(quick, 4)?);
        let flags = self.r32(quick, 12)?;
        if max_blocks != max_expected
            || num_blocks == 0
            || num_blocks > max_blocks
            || flags & !(BLHDR_CHECK_CHECKSUMS | BLHDR_FIRST_HEADER) != 0
            || bytes_used < u64::from(h.blhdr_size)
            || bytes_used > h.size - u64::from(h.jhdr_size)
        {
            return None;
        }
        // The checksum covers only the first 32 bytes: verify it before touching the
        // (up to 1 MiB) block list.
        let checksummed = flags & BLHDR_CHECK_CHECKSUMS != 0;
        if checksummed {
            let stored = self.r32(quick, 8)?;
            let mut c = [0u8; BLHDR_CKSUM_SIZE];
            c.copy_from_slice(quick);
            c.get_mut(8..12)?.fill(0);
            if calc_checksum(&c) != stored {
                return None;
            }
        }
        // Only the used entries are needed, not the whole `blhdr_size`.
        let need = 16 + 16 * usize::from(num_blocks);
        let wrapped;
        let full: &[u8] = match avail.get(..need) {
            Some(f) => f,
            None => {
                // The header wraps past the end of the buffer.
                let tail = usize::try_from(h.size.checked_sub(pos)?).ok()?;
                if tail >= need || avail.len() < tail {
                    return None;
                }
                let mut v = Vec::with_capacity(need);
                v.extend_from_slice(avail.get(..tail)?);
                v.extend_from_slice(head.get(..need - tail)?);
                wrapped = v;
                &wrapped
            }
        };
        let raw_seq = self.r32(full, 16 + 12)?;
        let js = u64::from(h.jhdr_size);
        let mut data = pos + u64::from(h.blhdr_size);
        let mut sum = u64::from(h.blhdr_size);
        let mut blocks = Vec::new();
        for i in 1..usize::from(num_blocks) {
            let bnum = self.r64(full, 16 + 16 * i)?;
            let bsize = self.r32(full, 16 + 16 * i + 8)?;
            if bsize == 0 || bsize > MAX_JOURNAL_BLOCK || bsize % 512 != 0 {
                return None;
            }
            sum += u64::from(bsize);
            if sum > bytes_used {
                return None;
            }
            if data >= h.size {
                data = js + (data - h.size);
            }
            // bnum == -1 marks a block that was killed (superseded) in the transaction.
            if bnum != u64::MAX {
                blocks.push(JournalBlock {
                    bnum,
                    dev_offset: bnum.saturating_mul(js),
                    len: bsize,
                    jnl_offset: data,
                });
            }
            data += u64::from(bsize);
        }
        if sum != bytes_used {
            return None;
        }
        Some(BlockList {
            pos,
            raw_seq,
            checksummed,
            blocks,
            bytes_used,
        })
    }

    /// Sweeps the whole buffer for block list headers and groups them.
    ///
    /// The buffer is read sequentially through a [`MINE_WINDOW`]-byte window that is
    /// refilled only once a candidate's `blhdr_size` bytes no longer fit in it; as the
    /// window is at least twice the largest `blhdr_size`, every refill advances at
    /// least half a window, so the sweep reads at most about twice the buffer however
    /// many candidate headers it holds.
    fn mine(
        &mut self,
        dev: &dyn BlockDevice,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), BibFsError> {
        let h = self.header;
        let js = u64::from(h.jhdr_size);
        let blhdr = u64::from(h.blhdr_size);
        let mut lists = Vec::new();
        // The start of the data area, for block list headers that wrap around.
        let mut head = vec![0u8; usize::try_from(blhdr.min(h.size - js)).unwrap_or(0)];
        if self.read_circular(dev, js, &mut head).is_err() {
            head.clear();
        }
        let mut window: Vec<u8> = Vec::new();
        let mut window_start = 0u64;
        let mut pos = js;
        let mut steps = 0u64;
        while pos + 16 <= h.size {
            steps += 1;
            if steps.is_multiple_of(256) && cancelled() {
                return Err(BibFsError::Cancelled);
            }
            let want_end = (pos + blhdr).min(h.size);
            if pos < window_start || want_end > window_start + window.len() as u64 {
                if cancelled() {
                    return Err(BibFsError::Cancelled);
                }
                let n = (h.size - pos).min(MINE_WINDOW);
                window.clear();
                window.resize(usize::try_from(n).unwrap_or(0), 0);
                if dev
                    .read_exact_at(self.dev_offset.saturating_add(pos), &mut window)
                    .is_err()
                {
                    self.warnings
                        .push(format!("journal unreadable at offset {pos}"));
                    window.clear();
                    pos += n.max(js);
                    window_start = pos;
                    continue;
                }
                window_start = pos;
            }
            let rel = usize::try_from(pos - window_start).unwrap_or(usize::MAX);
            let avail = window.get(rel..).unwrap_or_default();
            match self.parse_block_list(pos, avail, &head) {
                Some(bl) => {
                    let next = pos + bl.bytes_used.div_ceil(js) * js;
                    lists.push(bl);
                    pos = if next < h.size { next } else { h.size };
                }
                None => pos += js,
            }
        }
        self.group(lists);
        Ok(())
    }

    fn in_active(&self, pos: u64) -> bool {
        let (s, e) = (self.header.start, self.header.end);
        if s <= e {
            pos >= s && pos < e
        } else {
            pos >= s || pos < e
        }
    }

    fn group(&mut self, lists: Vec<BlockList>) {
        let all_seq = !lists.is_empty() && lists.iter().all(|l| l.raw_seq != 0);
        // Circular distance from `end`: the oldest surviving data follows `end`.
        let h = self.header;
        let data_len = h.size - u64::from(h.jhdr_size);
        let age = |pos: u64| (pos + data_len - h.end) % data_len.max(1);
        let mut by_key: BTreeMap<u64, Transaction> = BTreeMap::new();
        let mut ordered: Vec<BlockList> = lists;
        ordered.sort_by_key(|l| age(l.pos));
        for (i, l) in ordered.into_iter().enumerate() {
            let key = if all_seq {
                u64::from(l.raw_seq)
            } else {
                i as u64 + 1
            };
            let active = self.in_active(l.pos);
            let t = by_key.entry(key).or_insert_with(|| Transaction {
                seq: key,
                headers: Vec::new(),
                blocks: Vec::new(),
                active,
                checksummed: true,
            });
            t.headers.push(l.pos);
            t.blocks.extend(l.blocks);
            t.active &= active;
            t.checksummed &= l.checksummed;
        }
        self.transactions = by_key.into_values().collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_xnu() {
        // calc_checksum over an empty buffer is ~0.
        assert_eq!(calc_checksum(&[]), 0xFFFF_FFFF);
        // (0 << 8) ^ (0 + 1) = 1 → ~1.
        assert_eq!(calc_checksum(&[1]), !1u32);
        // (1 << 8) ^ (1 + 2) = 259 → ~259.
        assert_eq!(calc_checksum(&[1, 2]), !259u32);
    }
}
