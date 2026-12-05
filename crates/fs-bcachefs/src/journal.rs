//! The journal: `struct jset` entries in the journal buckets listed by the superblock.
//!
//! Each jset is written at a block boundary inside a journal bucket; its magic is
//! derived from the filesystem UUID and its checksum covers everything after the
//! checksum field. Entries hold btree keys (`btree_keys`) and btree roots
//! (`btree_root`).

use crate::bytes::{le32, le64, read_vec};
use crate::csum;
use crate::sb::{parse_jset_entries, JsetEntry, Superblock};

/// Size of the jset header.
pub const JSET_HEADER: usize = 56;
/// Most jsets kept.
pub const MAX_JSETS: usize = 1 << 16;

/// One journal entry set.
#[derive(Debug, Clone)]
pub struct Jset {
    /// Sequence number.
    pub seq: u64,
    /// Oldest sequence number still needed when it was written.
    pub last_seq: u64,
    /// Byte offset on the device.
    pub offset: u64,
    /// Entries.
    pub entries: Vec<JsetEntry>,
}

fn round_up(x: u64, to: u64) -> u64 {
    x.div_ceil(to.max(1)).saturating_mul(to.max(1))
}

/// Reads every valid jset in the journal buckets of `sb` (bucket size `bucket` bytes,
/// block size `block` bytes). Returns the jsets (sorted by sequence) and the number of
/// candidates rejected by their checksum.
pub fn read_journal(
    dev: &dyn bib_fs::BlockDevice,
    sb: &Superblock,
    bucket: u64,
    block: u64,
) -> (Vec<Jset>, usize) {
    let magic = sb.jset_magic();
    let mut out: Vec<Jset> = Vec::new();
    let mut bad = 0usize;
    if bucket == 0 || block == 0 {
        return (out, bad);
    }
    for &b in &sb.journal_buckets {
        let Some(start) = b.checked_mul(bucket) else {
            continue;
        };
        let end = start.saturating_add(bucket).min(dev.len());
        let mut pos = start;
        while pos.saturating_add(JSET_HEADER as u64) <= end && out.len() < MAX_JSETS {
            let Some(h) = read_vec(dev, pos, JSET_HEADER, JSET_HEADER) else {
                break;
            };
            if le64(&h, 16) != magic {
                pos += block;
                continue;
            }
            let u64s = u64::from(le32(&h, 40));
            let size = JSET_HEADER as u64 + u64s * 8;
            if pos + size > end {
                pos += block;
                continue;
            }
            let Some(j) = read_vec(dev, pos, size as usize, bucket as usize) else {
                pos += block;
                continue;
            };
            let flags = le32(&j, 36);
            let ok = csum::verify(
                (flags & 0xF) as u8,
                j.get(16..).unwrap_or_default(),
                le64(&j, 0),
                le64(&j, 8),
            );
            if ok == Some(false) || flags & (1 << 4) != 0 {
                bad += 1;
                pos += block;
                continue;
            }
            out.push(Jset {
                seq: le64(&j, 24),
                last_seq: le64(&j, 48),
                offset: pos,
                entries: parse_jset_entries(j.get(JSET_HEADER..).unwrap_or_default()),
            });
            pos += round_up(size, block);
        }
    }
    out.sort_by_key(|j| j.seq);
    out.dedup_by_key(|j| j.seq);
    (out, bad)
}
