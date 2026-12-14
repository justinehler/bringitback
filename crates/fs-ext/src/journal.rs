//! JBD2 journal mining (ext3 / ext4).
//!
//! The journal is a circular log of transactions: a descriptor block lists the
//! filesystem blocks whose new contents follow it, a commit block seals the
//! transaction, and revoke blocks cancel earlier copies. After a checkpoint the
//! transactions stay in the log until they are overwritten, so the journal keeps
//! *older copies of metadata blocks*: inode tables and directory blocks from before a
//! deletion.
//!
//! [`mine`] scans every journal block (not just the live part of the log), assigns each
//! position to the newest transaction that claims it and returns every surviving block
//! copy. All JBD2 fields are big-endian.

use std::collections::{BTreeMap, HashMap};

use bib_fs::BibFsError;
use bib_io::BlockDevice;

use bib_io::bytes::{array, be16, be32, be64, format_uuid};

/// `h_magic`.
pub const JBD2_MAGIC: u32 = 0xC03B_3998;
/// Descriptor block.
pub const BT_DESCRIPTOR: u32 = 1;
/// Commit block.
pub const BT_COMMIT: u32 = 2;
/// Superblock v1.
pub const BT_SUPERBLOCK_V1: u32 = 3;
/// Superblock v2.
pub const BT_SUPERBLOCK_V2: u32 = 4;
/// Revoke block.
pub const BT_REVOKE: u32 = 5;

/// Journal incompatible features.
pub mod features {
    /// Revoke records.
    pub const REVOKE: u32 = 0x1;
    /// 64-bit block numbers.
    pub const BIT64: u32 = 0x2;
    /// Asynchronous commits.
    pub const ASYNC_COMMIT: u32 = 0x4;
    /// Checksums v2.
    pub const CSUM_V2: u32 = 0x8;
    /// Checksums v3.
    pub const CSUM_V3: u32 = 0x10;
    /// Fast commits.
    pub const FAST_COMMIT: u32 = 0x20;
}

/// Tag flags.
const TAG_ESCAPE: u32 = 0x1;
const TAG_SAME_UUID: u32 = 0x2;
const TAG_LAST: u32 = 0x8;

/// Largest journal (in blocks) that will be mined.
pub const MAX_JOURNAL_BLOCKS: u64 = 1 << 24;
/// Fast-commit area size the kernel assumes when `s_num_fc_blks` is 0
/// (`JBD2_DEFAULT_FAST_COMMIT_BLOCKS`).
pub const DEFAULT_FAST_COMMIT_BLOCKS: u32 = 256;
/// Blocks read per chunk while scanning.
const CHUNK_BLOCKS: u64 = 256;

/// The journal superblock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSuperblock {
    /// `h_blocktype` (3 or 4).
    pub version: u32,
    /// Journal block size.
    pub block_size: u32,
    /// Total blocks in the journal.
    pub maxlen: u32,
    /// First log block.
    pub first: u32,
    /// First expected transaction id.
    pub sequence: u32,
    /// First block of the live log (0 when the journal is clean).
    pub start: u32,
    /// Compatible features.
    pub feature_compat: u32,
    /// Incompatible features.
    pub feature_incompat: u32,
    /// Journal UUID.
    pub uuid: [u8; 16],
    /// `s_num_fc_blks`: blocks reserved for fast commits at the end of the journal
    /// (0 means the kernel default when fast commits are enabled).
    pub num_fc_blks: u32,
}

impl JournalSuperblock {
    /// Parses and validates a journal superblock.
    pub fn parse(b: &[u8]) -> Option<JournalSuperblock> {
        if be32(b, 0) != JBD2_MAGIC {
            return None;
        }
        let version = be32(b, 4);
        if version != BT_SUPERBLOCK_V1 && version != BT_SUPERBLOCK_V2 {
            return None;
        }
        let v2 = version == BT_SUPERBLOCK_V2;
        let sb = JournalSuperblock {
            version,
            block_size: be32(b, 0xC),
            maxlen: be32(b, 0x10),
            first: be32(b, 0x14),
            sequence: be32(b, 0x18),
            start: be32(b, 0x1C),
            feature_compat: if v2 { be32(b, 0x24) } else { 0 },
            feature_incompat: if v2 { be32(b, 0x28) } else { 0 },
            uuid: array(b, 0x30).unwrap_or_default(),
            num_fc_blks: if v2 { be32(b, 0x54) } else { 0 },
        };
        if !(1024..=65536).contains(&sb.block_size)
            || !sb.block_size.is_power_of_two()
            || sb.first == 0
            || sb.first >= sb.maxlen
        {
            return None;
        }
        Some(sb)
    }

    /// `true` if every bit of `f` is an enabled incompatible feature.
    pub fn has(&self, f: u32) -> bool {
        self.feature_incompat & f == f
    }

    /// One past the last block of the regular (JBD2) log ring. With fast commits the
    /// last `s_num_fc_blks` blocks (256 when unset) hold fast-commit records, and the
    /// ring wraps before them. Clamped so the ring keeps at least one block.
    pub fn log_end(&self) -> u32 {
        let fc = if self.has(features::FAST_COMMIT) {
            if self.num_fc_blks == 0 {
                DEFAULT_FAST_COMMIT_BLOCKS
            } else {
                self.num_fc_blks
            }
        } else {
            0
        };
        self.maxlen
            .saturating_sub(fc)
            .max(self.first.saturating_add(1))
    }

    /// Bytes per descriptor tag.
    pub fn tag_size(&self) -> usize {
        if self.has(features::CSUM_V3) {
            16
        } else {
            let mut sz = 12;
            if self.has(features::CSUM_V2) {
                sz += 2;
            }
            if self.has(features::BIT64) {
                sz
            } else {
                sz - 4
            }
        }
    }

    /// Descriptor and revoke blocks end in a 4-byte checksum tail.
    pub fn has_csum_tail(&self) -> bool {
        self.has(features::CSUM_V2) || self.has(features::CSUM_V3)
    }

    /// Feature names for display.
    pub fn feature_names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (bit, name) in [
            (features::REVOKE, "revoke"),
            (features::BIT64, "64bit"),
            (features::ASYNC_COMMIT, "async_commit"),
            (features::CSUM_V2, "checksum_v2"),
            (features::CSUM_V3, "checksum_v3"),
            (features::FAST_COMMIT, "fast_commit"),
        ] {
            if self.feature_incompat & bit != 0 {
                v.push(name);
            }
        }
        v
    }
}

/// A historical copy of one filesystem block preserved in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalCopy {
    /// Transaction id.
    pub tid: u32,
    /// Filesystem block the copy belongs to.
    pub fs_block: u64,
    /// Position in the journal (journal block index).
    pub position: u32,
    /// Byte offset of the copy on the device.
    pub dev_offset: u64,
    /// The first four bytes were escaped (they equal the JBD2 magic).
    pub escaped: bool,
    /// The transaction has a commit block.
    pub committed: bool,
}

/// A transaction found in the journal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction id.
    pub tid: u32,
    /// Commit time (ms since the Unix epoch), when a commit block was found.
    pub commit_time: Option<i64>,
    /// A commit block was found.
    pub committed: bool,
    /// Block copies that survive in the log.
    pub blocks: usize,
    /// Revoke records found for this transaction (counted, not stored, so a hostile
    /// journal cannot make the miner hold an unbounded list).
    pub revoked: u64,
}

/// Everything mined from one journal.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    /// The journal superblock (`None` when unreadable).
    pub superblock: Option<JournalSuperblock>,
    /// Surviving block copies, oldest transaction first.
    pub copies: Vec<JournalCopy>,
    /// Transactions by id.
    pub transactions: BTreeMap<u32, Transaction>,
    /// Non-fatal problems.
    pub warnings: Vec<String>,
}

impl Journal {
    /// Formatted journal UUID.
    pub fn uuid(&self) -> Option<String> {
        self.superblock.as_ref().map(|s| format_uuid(&s.uuid))
    }

    /// For every filesystem block, the newest copy from a transaction `<= tid`.
    pub fn overlay_at(&self, tid: u32) -> HashMap<u64, JournalCopy> {
        let mut out: HashMap<u64, JournalCopy> = HashMap::new();
        for c in &self.copies {
            if c.tid > tid {
                continue;
            }
            match out.get(&c.fs_block) {
                Some(old) if old.tid > c.tid => {}
                _ => {
                    out.insert(c.fs_block, *c);
                }
            }
        }
        out
    }
}

/// How often (in loop iterations) the slower passes poll for cancellation.
const CANCEL_EVERY: usize = 4096;

/// Orders transaction ids with JBD2 wraparound: `a` is newer than `b` when it lies
/// ahead of `b` on the 32-bit sequence circle, measured from the superblock's
/// `s_sequence` so the order is total and deterministic.
fn tid_newer(a: u32, b: u32, sequence: u32) -> bool {
    tid_key(a, sequence) > tid_key(b, sequence)
}

/// Signed distance of `tid` from `sequence`.
fn tid_key(tid: u32, sequence: u32) -> i32 {
    i32::from_be_bytes(tid.wrapping_sub(sequence).to_be_bytes())
}

/// Mines the journal whose blocks are `map` (journal block index → device byte offset).
/// `cancelled` is polled between chunks.
///
/// Memory stays proportional to the journal length even for hostile images (e.g. a
/// journal inode mapping the same physical descriptor block at every position): pass
/// 1 keeps only `(tid, position)` per descriptor, and pass 2 re-reads each descriptor
/// and stops its tag walk at the next JBD2 header, so the walks cover disjoint ranges.
pub fn mine(
    dev: &dyn BlockDevice,
    map: &[u64],
    cancelled: &dyn Fn() -> bool,
) -> Result<Journal, BibFsError> {
    let mut j = Journal::default();
    let Some(&sb_off) = map.first() else {
        j.warnings.push("the journal has no blocks".into());
        return Ok(j);
    };
    let mut head = vec![0u8; 1024];
    dev.read_exact_at(sb_off, &mut head)?;
    let Some(jsb) = JournalSuperblock::parse(&head) else {
        j.warnings
            .push("the journal superblock is missing or damaged".into());
        return Ok(j);
    };
    let bs = u64::from(jsb.block_size);
    let total = u64::from(jsb.maxlen).min(map.len() as u64);
    if total > MAX_JOURNAL_BLOCKS {
        return Err(BibFsError::LimitExceeded(format!(
            "journal of {total} blocks"
        )));
    }
    // The regular log ring is [first, log_end): with fast commits the tail of the
    // journal belongs to the fast-commit area and the ring wraps before it.
    let log_end = u64::from(jsb.log_end()).min(map.len() as u64);
    let first = u64::from(jsb.first);
    let sequence = jsb.sequence;
    let tag_size = jsb.tag_size();
    let bit64 = jsb.has(features::BIT64);
    let tail = if jsb.has_csum_tail() { 4 } else { 0 };
    let next = |p: u64| -> u64 {
        if p + 1 >= log_end {
            first
        } else {
            p + 1
        }
    };

    // Pass 1: headers of every block; commit / revoke blocks are accounted for here,
    // descriptor blocks only remembered by position.
    // Position → transaction id of every block that starts with the JBD2 magic.
    let mut headers: HashMap<u64, u32> = HashMap::new();
    // (tid, descriptor position). Positions are < MAX_JOURNAL_BLOCKS, so u32 fits.
    let mut descriptors: Vec<(u32, u32)> = Vec::new();
    let mut pos = first;
    let mut buf = Vec::new();
    while pos < log_end {
        if cancelled() {
            return Err(BibFsError::Cancelled);
        }
        // Read a chunk of physically contiguous journal blocks.
        let start_off = map.get(pos as usize).copied().unwrap_or(0);
        let mut n = 1u64;
        while n < CHUNK_BLOCKS
            && pos + n < log_end
            && map.get((pos + n) as usize).copied() == start_off.checked_add(n * bs)
        {
            n += 1;
        }
        buf.resize((n * bs) as usize, 0);
        if let Err(e) = dev.read_exact_at(start_off, &mut buf) {
            j.warnings
                .push(format!("journal blocks {pos}..{} unreadable: {e}", pos + n));
            pos += n;
            continue;
        }
        for k in 0..n {
            let blk = bib_io::bytes::slice(&buf, (k * bs) as usize, bs as usize);
            if be32(blk, 0) != JBD2_MAGIC {
                continue;
            }
            let p = pos + k;
            let kind = be32(blk, 4);
            let tid = be32(blk, 8);
            headers.insert(p, tid);
            match kind {
                BT_DESCRIPTOR => {
                    if let Ok(p32) = u32::try_from(p) {
                        descriptors.push((tid, p32));
                    }
                }
                BT_COMMIT => {
                    let t = j.transactions.entry(tid).or_insert_with(|| Transaction {
                        tid,
                        ..Transaction::default()
                    });
                    t.committed = true;
                    let secs = be64(blk, 0x30);
                    let nsec = be32(blk, 0x38);
                    if secs != 0 {
                        t.commit_time = i64::try_from(secs)
                            .ok()
                            .and_then(|s| bib_fs::time::from_unix_secs_nanos(s, nsec));
                    }
                }
                BT_REVOKE => {
                    let t = j.transactions.entry(tid).or_insert_with(|| Transaction {
                        tid,
                        ..Transaction::default()
                    });
                    let count = (be32(blk, 12) as usize).min(blk.len().saturating_sub(tail));
                    let rsz = if bit64 { 8 } else { 4 };
                    let records = count.saturating_sub(16) / rsz;
                    t.revoked = t.revoked.saturating_add(records as u64);
                }
                _ => {}
            }
        }
        pos += n;
    }

    // Pass 2: who owns each position? The newest transaction that wrote there.
    let mut claims: HashMap<u64, u32> = HashMap::new();
    let mut claim = |p: u64, tid: u32| {
        let e = claims.entry(p).or_insert(tid);
        if tid_newer(tid, *e, sequence) {
            *e = tid;
        }
    };
    for (&p, &tid) in &headers {
        claim(p, tid);
    }
    // Each descriptor's walk stops at the next header, so the walks are disjoint and
    // cover at most `log_end` positions; the cap is a backstop.
    let planned_cap = usize::try_from(log_end.saturating_mul(2)).unwrap_or(usize::MAX);
    let mut planned: Vec<(u32, u64, u64, bool)> = Vec::new();
    let mut desc_buf = vec![0u8; bs as usize];
    let mut desc_off: Option<u64> = None;
    'desc: for (i, &(tid, dpos)) in descriptors.iter().enumerate() {
        if i % CANCEL_EVERY == 0 && cancelled() {
            return Err(BibFsError::Cancelled);
        }
        let dpos = u64::from(dpos);
        // Nothing to do when the descriptor is immediately followed by a header.
        if headers.contains_key(&next(dpos)) {
            continue;
        }
        let Some(&off) = map.get(dpos as usize) else {
            continue;
        };
        if desc_off != Some(off) {
            desc_off = None;
            if dev.read_exact_at(off, &mut desc_buf).is_err() {
                j.warnings
                    .push(format!("journal descriptor at {dpos} unreadable"));
                continue;
            }
            // The block may have changed under us (or never was a descriptor).
            if be32(&desc_buf, 0) != JBD2_MAGIC || be32(&desc_buf, 4) != BT_DESCRIPTOR {
                continue;
            }
            desc_off = Some(off);
        }
        let mut p = dpos;
        for (fs_block, escaped) in parse_tags(&desc_buf, tag_size, bit64, tail) {
            p = next(p);
            if headers.contains_key(&p) {
                break;
            }
            if planned.len() >= planned_cap {
                j.warnings.push(format!(
                    "journal descriptors claim more than {planned_cap} blocks; the rest are ignored"
                ));
                break 'desc;
            }
            claim(p, tid);
            planned.push((tid, p, fs_block, escaped));
        }
    }
    drop(descriptors);

    // Pass 3: copies whose position still belongs to their transaction.
    for (i, (tid, p, fs_block, escaped)) in planned.into_iter().enumerate() {
        if i % CANCEL_EVERY == 0 && cancelled() {
            return Err(BibFsError::Cancelled);
        }
        if claims.get(&p) != Some(&tid) {
            continue;
        }
        let Some(&dev_offset) = map.get(p as usize) else {
            continue;
        };
        let t = j.transactions.entry(tid).or_insert_with(|| Transaction {
            tid,
            ..Transaction::default()
        });
        t.blocks += 1;
        j.copies.push(JournalCopy {
            tid,
            fs_block,
            position: p as u32,
            dev_offset,
            escaped,
            committed: false,
        });
    }
    for c in &mut j.copies {
        c.committed = j.transactions.get(&c.tid).is_some_and(|t| t.committed);
    }
    j.copies.sort_by_key(|c| (c.tid, c.position));
    j.superblock = Some(jsb);
    Ok(j)
}

/// Parses descriptor tags: `(filesystem block, escaped)`.
fn parse_tags(blk: &[u8], tag_size: usize, bit64: bool, tail: usize) -> Vec<(u64, bool)> {
    let mut out = Vec::new();
    let end = blk.len().saturating_sub(tail);
    let mut o = 12usize;
    let v3 = tag_size == 16;
    while o + tag_size <= end && out.len() < blk.len() / 8 {
        let lo = u64::from(be32(blk, o));
        let (flags, hi) = if v3 {
            (be32(blk, o + 4), u64::from(be32(blk, o + 8)))
        } else {
            (
                u32::from(be16(blk, o + 6)),
                if bit64 {
                    u64::from(be32(blk, o + 8))
                } else {
                    0
                },
            )
        };
        let block = if bit64 { lo | (hi << 32) } else { lo };
        out.push((block, flags & TAG_ESCAPE != 0));
        o += tag_size;
        if flags & TAG_SAME_UUID == 0 {
            o += 16;
        }
        if flags & TAG_LAST != 0 {
            break;
        }
    }
    out
}

/// Reads a journal block copy, restoring an escaped magic.
pub fn read_copy(
    dev: &dyn BlockDevice,
    copy: &JournalCopy,
    block_size: u64,
) -> Result<Vec<u8>, BibFsError> {
    let mut b = vec![0u8; usize::try_from(block_size).unwrap_or(0)];
    dev.read_exact_at(copy.dev_offset, &mut b)?;
    if copy.escaped {
        if let Some(h) = b.get_mut(0..4) {
            h.copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        }
    }
    Ok(b)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    const BS: usize = 1024;

    fn hdr(b: &mut [u8], kind: u32, tid: u32) {
        b[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        b[4..8].copy_from_slice(&kind.to_be_bytes());
        b[8..12].copy_from_slice(&tid.to_be_bytes());
    }

    /// A 16-block journal with v3 tags: tx 5 logs fs blocks 100, 101 (escaped) at
    /// positions 1..=4, tx 6 logs 100 again at 5..=7.
    fn journal() -> Vec<u8> {
        let mut d = vec![0u8; 16 * BS];
        let sb = &mut d[..BS];
        hdr(sb, BT_SUPERBLOCK_V2, 0);
        sb[0xC..0x10].copy_from_slice(&(BS as u32).to_be_bytes());
        sb[0x10..0x14].copy_from_slice(&16u32.to_be_bytes());
        sb[0x14..0x18].copy_from_slice(&1u32.to_be_bytes());
        sb[0x28..0x2C].copy_from_slice(&(features::CSUM_V3 | features::BIT64).to_be_bytes());
        let desc = |d: &mut Vec<u8>, at: usize, tid: u32, tags: &[(u32, u32)]| {
            let b = &mut d[at * BS..(at + 1) * BS];
            hdr(b, BT_DESCRIPTOR, tid);
            let mut o = 12;
            for (i, &(blk, fl)) in tags.iter().enumerate() {
                let mut flags = fl | TAG_SAME_UUID;
                if i + 1 == tags.len() {
                    flags |= TAG_LAST;
                }
                b[o..o + 4].copy_from_slice(&blk.to_be_bytes());
                b[o + 4..o + 8].copy_from_slice(&flags.to_be_bytes());
                o += 16;
            }
        };
        desc(&mut d, 1, 5, &[(100, 0), (101, TAG_ESCAPE)]);
        d[2 * BS..3 * BS].fill(0xAA);
        d[3 * BS..4 * BS].fill(0xBB);
        hdr(&mut d[4 * BS..5 * BS], BT_COMMIT, 5);
        d[4 * BS + 0x30..4 * BS + 0x38].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        desc(&mut d, 5, 6, &[(100, 0)]);
        d[6 * BS..7 * BS].fill(0xCC);
        hdr(&mut d[7 * BS..8 * BS], BT_COMMIT, 6);
        // tx 7: descriptor without commit
        desc(&mut d, 8, 7, &[(102, 0)]);
        d
    }

    #[test]
    fn mines_transactions() {
        let data = journal();
        let dev = MemoryBlockDevice::new(data);
        let map: Vec<u64> = (0..16).map(|i| i * BS as u64).collect();
        let j = mine(&dev, &map, &|| false).unwrap();
        assert_eq!(j.copies.len(), 4);
        let t5 = &j.transactions[&5];
        assert!(t5.committed && t5.blocks == 2);
        assert_eq!(t5.commit_time, Some(1_700_000_000_000));
        assert!(!j.transactions[&7].committed);
        let esc = j.copies.iter().find(|c| c.fs_block == 101).unwrap();
        assert!(esc.escaped);
        let b = read_copy(&dev, esc, BS as u64).unwrap();
        assert_eq!(be32(&b, 0), JBD2_MAGIC);
        assert_eq!(b[4], 0xBB);
        let o = j.overlay_at(5);
        assert_eq!(o[&100].tid, 5);
        assert_eq!(j.overlay_at(6)[&100].tid, 6);
        assert!(j.overlay_at(4).is_empty());
    }

    #[test]
    fn overwritten_positions_are_dropped() {
        let mut data = journal();
        // tx 9 rewrote position 3 (tx 5's escaped copy) with its descriptor.
        hdr(&mut data[3 * BS..4 * BS], BT_DESCRIPTOR, 9);
        let dev = MemoryBlockDevice::new(data);
        let map: Vec<u64> = (0..16).map(|i| i * BS as u64).collect();
        let j = mine(&dev, &map, &|| false).unwrap();
        assert!(!j.copies.iter().any(|c| c.fs_block == 101));
        assert!(mine(&dev, &map, &|| true).is_err());
        let empty = MemoryBlockDevice::new(vec![0u8; 4096]);
        let j = mine(&empty, &[0], &|| false).unwrap();
        assert!(j.superblock.is_none() && !j.warnings.is_empty());
    }

    /// Writes a v2 journal superblock into `b`.
    fn superblock(b: &mut [u8], maxlen: u32, incompat: u32, num_fc: u32, sequence: u32) {
        hdr(b, BT_SUPERBLOCK_V2, 0);
        b[0xC..0x10].copy_from_slice(&(BS as u32).to_be_bytes());
        b[0x10..0x14].copy_from_slice(&maxlen.to_be_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_be_bytes());
        b[0x18..0x1C].copy_from_slice(&sequence.to_be_bytes());
        b[0x28..0x2C].copy_from_slice(&incompat.to_be_bytes());
        b[0x54..0x58].copy_from_slice(&num_fc.to_be_bytes());
    }

    /// A v3 descriptor block with `tags` (fs block numbers).
    fn descriptor(b: &mut [u8], tid: u32, tags: &[u32]) {
        hdr(b, BT_DESCRIPTOR, tid);
        let mut o = 12;
        for (i, &blk) in tags.iter().enumerate() {
            let mut flags = TAG_SAME_UUID;
            if i + 1 == tags.len() {
                flags |= TAG_LAST;
            }
            b[o..o + 4].copy_from_slice(&blk.to_be_bytes());
            b[o + 4..o + 8].copy_from_slice(&flags.to_be_bytes());
            o += 16;
        }
    }

    /// Regression (Audit R1 H2): a journal inode that maps the same physical
    /// descriptor and revoke blocks over and over must not multiply the descriptor's
    /// tags by the number of positions (formerly ~63 planned copies per position,
    /// and every revoke record stored).
    #[test]
    fn hostile_repeated_blocks_stay_bounded() {
        const N: u64 = 1 << 18;
        let feats = features::CSUM_V3 | features::BIT64 | features::REVOKE;
        let mut d = vec![0u8; 4 * BS];
        superblock(&mut d[..BS], N as u32, feats, 0, 1);
        // A descriptor with as many tags as fit.
        let tags: Vec<u32> = (1000..1000 + ((BS - 12 - 4) / 16) as u32).collect();
        descriptor(&mut d[BS..2 * BS], 1, &tags);
        // A revoke block full of records.
        let r = &mut d[2 * BS..3 * BS];
        hdr(r, BT_REVOKE, 1);
        r[12..16].copy_from_slice(&((BS - 4) as u32).to_be_bytes());
        let dev = MemoryBlockDevice::new(d);

        // Pattern descriptor, data, revoke, data, ...
        let map: Vec<u64> = (0..N)
            .map(|p| match p {
                0 => 0,
                p if p % 4 == 1 => BS as u64,
                p if p % 4 == 3 => 2 * BS as u64,
                _ => 3 * BS as u64,
            })
            .collect();
        let started = std::time::Instant::now();
        let j = mine(&dev, &map, &|| false).unwrap();
        // Each descriptor owns only the data block before the next header.
        let descs = (1..N).filter(|p| p % 4 == 1).count();
        assert_eq!(j.copies.len(), descs);
        assert!(j.copies.iter().all(|c| c.fs_block == 1000));
        let records = ((BS - 4 - 16) / 8) as u64;
        let revokes = (1..N).filter(|p| p % 4 == 3).count() as u64;
        assert_eq!(j.transactions[&1].revoked, revokes * records);
        assert!(started.elapsed() < std::time::Duration::from_secs(60));

        // Every position is the same descriptor: nothing is a data block.
        let map: Vec<u64> = (0..N).map(|p| if p == 0 { 0 } else { BS as u64 }).collect();
        let j = mine(&dev, &map, &|| false).unwrap();
        assert!(j.copies.is_empty());

        // Cancellation is honoured.
        let calls = std::cell::Cell::new(0u32);
        let cancel = || {
            calls.set(calls.get() + 1);
            calls.get() > 3
        };
        assert!(matches!(
            mine(&dev, &map, &cancel),
            Err(BibFsError::Cancelled)
        ));
    }

    /// Regression (Audit R1 M2): with FAST_COMMIT the log ring ends `s_num_fc_blks`
    /// before `s_maxlen`, so a transaction crossing that point continues at `s_first`.
    #[test]
    fn fast_commit_journal_wraps_before_fc_area() {
        const MAXLEN: usize = 32;
        const FC: u32 = 8;
        let feats = features::CSUM_V3 | features::BIT64 | features::FAST_COMMIT;
        let mut d = vec![0u8; MAXLEN * BS];
        superblock(&mut d[..BS], MAXLEN as u32, feats, FC, 10);
        // log_end = 24: descriptor at 22, data at 23, 1, 2; commit at 3.
        descriptor(&mut d[22 * BS..23 * BS], 10, &[200, 201, 202]);
        d[23 * BS..24 * BS].fill(0xA0);
        d[BS..2 * BS].fill(0xA1);
        d[2 * BS..3 * BS].fill(0xA2);
        hdr(&mut d[3 * BS..4 * BS], BT_COMMIT, 10);
        // The fast-commit area holds unrelated bytes.
        d[24 * BS..].fill(0xFC);
        let dev = MemoryBlockDevice::new(d.clone());
        let map: Vec<u64> = (0..MAXLEN as u64).map(|i| i * BS as u64).collect();
        let j = mine(&dev, &map, &|| false).unwrap();
        assert_eq!(j.superblock.as_ref().unwrap().log_end(), 24);
        let got: Vec<(u64, u32)> = j.copies.iter().map(|c| (c.fs_block, c.position)).collect();
        assert_eq!(got, vec![(201, 1), (202, 2), (200, 23)]);
        assert!(j.copies.iter().all(|c| c.committed));
        for c in &j.copies {
            let b = read_copy(&dev, c, BS as u64).unwrap();
            assert_eq!(b[0], 0xA0 + (c.fs_block - 200) as u8);
        }

        // s_num_fc_blks == 0 means the kernel default of 256 blocks.
        let mut sb = vec![0u8; BS];
        superblock(&mut sb, 256 + 16, features::FAST_COMMIT, 0, 0);
        assert_eq!(JournalSuperblock::parse(&sb).unwrap().log_end(), 16);
        // ... clamped so the ring keeps at least one block.
        superblock(&mut sb, 100, features::FAST_COMMIT, 0, 0);
        assert_eq!(JournalSuperblock::parse(&sb).unwrap().log_end(), 2);
        // Without FAST_COMMIT, s_num_fc_blks is ignored.
        superblock(&mut sb, 100, 0, 8, 0);
        assert_eq!(JournalSuperblock::parse(&sb).unwrap().log_end(), 100);
    }

    #[test]
    fn tid_order_wraps_around_sequence() {
        // Across the 2^32 wrap, tid 2 is newer than 0xFFFF_FFF0.
        assert!(tid_newer(2, 0xFFFF_FFF0, 0xFFFF_FF00));
        assert!(!tid_newer(0xFFFF_FFF0, 2, 0xFFFF_FF00));
        assert!(tid_newer(6, 5, 0));
        assert!(!tid_newer(5, 5, 0));
    }
}
