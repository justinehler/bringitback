//! Raw-byte scanner for the Tier 2 sweep: stale dnode blocks and orphaned uberblocks.
//!
//! [`ByteScanner`] is fed device bytes in increasing offset order — from the driver's
//! own reads or from the engine's combined carving sweep — and reports:
//!
//! * [`Find::Dnodes`]: an LZ4-compressed dnode block (ZFS compresses metadata by
//!   default) or a raw dnode, at every 512-byte position of the allocatable area that
//!   the space maps call free;
//! * [`Find::Uberblock`]: an uberblock whose embedded checksum verifies at the offset
//!   it was found at — e.g. the `L2` / `L3` labels a pool left in the middle of a disk
//!   before its partition grew, holding transaction groups the current rings forgot.
//!
//! Candidates that straddle two chunks are stitched from a small carried tail.

use std::sync::Arc;

use bib_fs::{AllocationBitmap, BlockBitmap, RecoveryHealth};

use crate::compress;
use crate::dnode::DNODE_SIZE;
use crate::label::{parse_uberblock, Uberblock, UBERBLOCK_MAGIC};

/// Largest stale dnode block considered (16 KiB, the default metadata block size).
pub const SWEEP_DNODE_BLOCK: usize = 16 << 10;
/// Bytes a candidate at one position may need past it.
pub const LOOKAHEAD: usize = SWEEP_DNODE_BLOCK + 8;
const SECTOR: u64 = 512;
const UB_SLOT_SIZES: [usize; 4] = [1024, 2048, 4096, 8192];

/// Something worth a closer look.
#[derive(Debug, Clone)]
pub enum Find {
    /// Dnodes at device offset `at`: a decompressed block (`block`) or one raw dnode.
    Dnodes {
        /// Device offset of the candidate.
        at: u64,
        /// One or more 512-byte dnode slots.
        raw: Vec<u8>,
        /// A whole decompressed dnode block (slot numbers are meaningful).
        block: bool,
    },
    /// A verified uberblock.
    Uberblock(Uberblock),
}

/// Incremental scanner (see the module docs).
#[derive(Debug)]
pub struct ByteScanner {
    /// Dnode candidates are only taken from `[start, end)` (the allocatable area).
    start: u64,
    end: u64,
    free: Option<Arc<BlockBitmap>>,
    carry: Vec<u8>,
    carry_off: u64,
    /// Bytes fed so far.
    pub bytes: u64,
}

fn is_zpl_candidate(raw: &[u8]) -> bool {
    matches!(raw.first(), Some(&19) | Some(&20))
        && matches!(raw.get(3), Some(1..=3))
        && matches!(raw.get(4), Some(&44) | Some(&17))
}

impl ByteScanner {
    /// A scanner taking dnodes from `[start, end)`, skipping sectors `free` calls
    /// allocated (overwritten by live data).
    pub fn new(start: u64, end: u64, free: Option<Arc<BlockBitmap>>) -> Self {
        Self {
            start,
            end,
            free,
            carry: Vec::new(),
            carry_off: 0,
            bytes: 0,
        }
    }

    /// Examines `data` (device bytes at `offset`), appending finds to `out`.
    pub fn feed(&mut self, offset: u64, data: &[u8], out: &mut Vec<Find>) {
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        let carry = std::mem::take(&mut self.carry);
        let contiguous =
            !carry.is_empty() && self.carry_off.checked_add(carry.len() as u64) == Some(offset);
        if contiguous && data.len() < LOOKAHEAD {
            let base = self.carry_off;
            let mut joined = carry;
            joined.extend_from_slice(data);
            self.feed_inner(base, &joined, out);
            return;
        }
        if contiguous {
            let starts = carry.len();
            let base = self.carry_off;
            let mut joined = carry;
            joined.extend_from_slice(data.get(..LOOKAHEAD.min(data.len())).unwrap_or_default());
            self.scan(base, &joined, starts, out);
        } else if !carry.is_empty() {
            // A gap: what was carried will never get its lookahead.
            let base = self.carry_off;
            self.scan(base, &carry, carry.len(), out);
        }
        self.feed_inner(offset, data, out);
    }

    fn feed_inner(&mut self, offset: u64, data: &[u8], out: &mut Vec<Find>) {
        let full = data.len().saturating_sub(LOOKAHEAD);
        let cut = align_up(offset, full);
        self.scan(offset, data, cut, out);
        if let Some(tail) = data.get(cut..) {
            if !tail.is_empty() {
                self.carry = tail.to_vec();
                self.carry_off = offset + cut as u64;
            }
        }
    }

    /// Scans what is still carried (end of the sweep).
    pub fn finish(&mut self, out: &mut Vec<Find>) {
        let carry = std::mem::take(&mut self.carry);
        let base = self.carry_off;
        self.scan(base, &carry, carry.len(), out);
    }

    fn scan(&self, base: u64, buf: &[u8], max_start: usize, out: &mut Vec<Find>) {
        let mut p = align_up(base, 0);
        while p < max_start {
            let abs = base + p as u64;
            let Some(here) = buf.get(p..) else {
                break;
            };
            self.probe(abs, here, out);
            p += SECTOR as usize;
        }
    }

    fn probe(&self, abs: u64, here: &[u8], out: &mut Vec<Find>) {
        if abs.is_multiple_of(1024) {
            let magic = here
                .get(..8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0);
            if magic == UBERBLOCK_MAGIC || magic == UBERBLOCK_MAGIC.swap_bytes() {
                for size in UB_SLOT_SIZES {
                    if let Some(ub) = here.get(..size).and_then(|s| parse_uberblock(s, abs)) {
                        out.push(Find::Uberblock(ub));
                        break;
                    }
                }
            }
        }
        if abs < self.start || abs >= self.end {
            return;
        }
        if self
            .free
            .as_ref()
            .is_some_and(|a| a.is_range_allocated(abs, SECTOR) == RecoveryHealth::Overwritten)
        {
            return;
        }
        let clen = here
            .get(..4)
            .and_then(|h| h.try_into().ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0) as usize;
        if (16..SWEEP_DNODE_BLOCK).contains(&clen) {
            if let Some(body) = here.get(4..4 + clen) {
                if let Ok(d) = compress::lz4_block_decompress(body, SWEEP_DNODE_BLOCK) {
                    if d.len() >= DNODE_SIZE && d.len().is_multiple_of(DNODE_SIZE) {
                        out.push(Find::Dnodes {
                            at: abs,
                            raw: d,
                            block: true,
                        });
                    }
                }
            }
        }
        if let Some(raw) = here.get(..DNODE_SIZE) {
            if is_zpl_candidate(raw) {
                out.push(Find::Dnodes {
                    at: abs,
                    raw: raw.to_vec(),
                    block: false,
                });
            }
        }
    }
}

/// The first index `>= at` whose device offset (`base + index`) is sector aligned.
fn align_up(base: u64, at: usize) -> usize {
    let abs = base.saturating_add(at as u64);
    let rem = abs % SECTOR;
    if rem == 0 {
        at
    } else {
        at + (SECTOR - rem) as usize
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::blkptr::BlkPtr;
    use crate::bytes::Endian;
    use crate::label::encode_uberblock;

    #[test]
    fn finds_survive_any_chunking() {
        let mut dev = vec![0u8; 200_000];
        // An uberblock written (checksummed) at 0x8400.
        let mut rootbp = BlkPtr::hole();
        rootbp.words[0] = 1;
        rootbp.words[1] = 8;
        let ub = Uberblock {
            label: 0,
            slot: 0,
            offset: 0x8400,
            endian: Endian::Little,
            version: 5000,
            txg: 42,
            guid_sum: 7,
            timestamp: 1,
            rootbp,
            checkpoint_txg: 0,
        };
        dev[0x8400..0x8400 + 1024].copy_from_slice(&encode_uberblock(&ub, 1024, 0x8400));
        // The same bytes at the wrong place do not verify.
        dev[0x10000..0x10000 + 1024].copy_from_slice(&encode_uberblock(&ub, 1024, 0x8400));
        // A raw ZPL-looking dnode at 70_144 (sector aligned) inside the dnode area.
        dev[70_144] = 19;
        dev[70_144 + 3] = 1;
        dev[70_144 + 4] = 44;
        for chunk in [999usize, 4096, 16_400, 65_536, 200_000] {
            let mut s = ByteScanner::new(65_536, 190_000, None);
            let mut out = Vec::new();
            let mut off = 0usize;
            while off < dev.len() {
                let n = chunk.min(dev.len() - off);
                s.feed(off as u64, &dev[off..off + n], &mut out);
                off += n;
            }
            s.finish(&mut out);
            let ubs: Vec<u64> = out
                .iter()
                .filter_map(|f| match f {
                    Find::Uberblock(u) => Some(u.offset),
                    _ => None,
                })
                .collect();
            assert_eq!(ubs, vec![0x8400], "chunk {chunk}");
            let dn: Vec<u64> = out
                .iter()
                .filter_map(|f| match f {
                    Find::Dnodes { at, .. } => Some(*at),
                    _ => None,
                })
                .collect();
            assert_eq!(dn, vec![70_144], "chunk {chunk}");
            assert_eq!(s.bytes, dev.len() as u64);
        }
    }
}
