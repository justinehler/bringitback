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
    /// Blocks revoked by this transaction.
    pub revoked: Vec<u64>,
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

/// A descriptor block: transaction id, journal position and its tags
/// `(filesystem block, escaped)`.
type Descriptor = (u32, u64, Vec<(u64, bool)>);

/// Mines the journal whose blocks are `map` (journal block index → device byte offset).
/// `cancelled` is polled between chunks.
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
    let maxlen = u64::from(jsb.maxlen).min(map.len() as u64);
    if maxlen > MAX_JOURNAL_BLOCKS {
        return Err(BibFsError::LimitExceeded(format!(
            "journal of {maxlen} blocks"
        )));
    }
    let first = u64::from(jsb.first);
    let tag_size = jsb.tag_size();
    let bit64 = jsb.has(features::BIT64);
    let tail = if jsb.has_csum_tail() { 4 } else { 0 };
    let next = |p: u64| -> u64 {
        if p + 1 >= maxlen {
            first
        } else {
            p + 1
        }
    };

    // Pass 1: headers of every block, parsing descriptor / commit / revoke blocks.
    // Position → transaction id of every block that starts with the JBD2 magic.
    let mut headers: HashMap<u64, u32> = HashMap::new();
    // (tid, descriptor position, tags: (fs block, escaped))
    let mut descriptors: Vec<Descriptor> = Vec::new();
    let mut pos = first;
    let mut buf = Vec::new();
    while pos < maxlen {
        if cancelled() {
            return Err(BibFsError::Cancelled);
        }
        // Read a chunk of physically contiguous journal blocks.
        let start_off = map.get(pos as usize).copied().unwrap_or(0);
        let mut n = 1u64;
        while n < CHUNK_BLOCKS
            && pos + n < maxlen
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
                    let tags = parse_tags(blk, tag_size, bit64, tail);
                    descriptors.push((tid, p, tags));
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
                    let mut o = 16;
                    while o + rsz <= count {
                        let b = if bit64 {
                            be64(blk, o)
                        } else {
                            u64::from(be32(blk, o))
                        };
                        t.revoked.push(b);
                        o += rsz;
                    }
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
        if tid > *e {
            *e = tid;
        }
    };
    for (&p, &tid) in &headers {
        claim(p, tid);
    }
    let mut planned: Vec<(u32, u64, u64, bool)> = Vec::new();
    for (tid, dpos, tags) in &descriptors {
        let mut p = *dpos;
        for &(fs_block, escaped) in tags {
            p = next(p);
            claim(p, *tid);
            planned.push((*tid, p, fs_block, escaped));
        }
    }

    // Pass 3: copies whose position still belongs to their transaction.
    for (tid, p, fs_block, escaped) in planned {
        if claims.get(&p) != Some(&tid) {
            continue;
        }
        // A data block never starts with the magic (it would have been escaped).
        if headers.contains_key(&p) {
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
}
