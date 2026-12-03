//! GUID Partition Table access and raw APFS container discovery.
//!
//! GPT parsing lives in [`bib_partitions::gpt`] and is re-exported here unchanged.
//! [`scan_for_containers`] finds APFS containers by signature when the partition table is
//! missing or overwritten: it looks for checksum-valid `NXSB` container superblocks and
//! infers each container's start from the superblock's own checkpoint-descriptor
//! geometry.

use std::collections::BTreeMap;

pub use bib_partitions::gpt::*;

use crate::checksum::verify_block_checksum;
use crate::error::Result;
use crate::io::BlockDevice;
use crate::types::{NxSuperblock, NX_MAGIC};

#[allow(clippy::indexing_slicing)] // const fn; loop index is bounded by the array length
pub(crate) const fn make_crc_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// An `NXSB` container superblock found by a raw signature scan.
#[derive(Debug, Clone)]
pub struct SuperblockHit {
    /// Absolute byte offset of the superblock on the scanned device.
    pub offset: u64,
    /// The parsed superblock.
    pub superblock: NxSuperblock,
}

/// A container whose location was inferred from raw `NXSB` signatures.
#[derive(Debug, Clone)]
pub struct DiscoveredContainer {
    /// Absolute byte offset of the container's block 0 on the scanned device.
    pub offset: u64,
    /// Container block size.
    pub block_size: u32,
    /// Container size in blocks (from the newest superblock).
    pub block_count: u64,
    /// Container UUID.
    pub uuid: [u8; 16],
    /// Highest checkpoint transaction id seen.
    pub latest_xid: u64,
    /// Number of valid superblocks that agree on this location.
    pub superblock_count: usize,
    /// `true` if a valid superblock exists at block 0 of the container.
    pub has_block_zero: bool,
}

/// Parameters for [`scan_for_containers`].
#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// First byte offset to scan.
    pub start: u64,
    /// End byte offset (exclusive); `None` scans to the end of the device.
    pub end: Option<u64>,
    /// Scan granularity in bytes (512 finds containers on any sector boundary).
    pub step: u32,
    /// Bytes read per I/O.
    pub chunk_size: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            start: 0,
            end: None,
            step: 512,
            chunk_size: 4 << 20,
        }
    }
}

/// Scans `dev` for checksum-valid `NXSB` container superblocks.
pub fn scan_for_superblocks(
    dev: &dyn BlockDevice,
    opts: ScanOptions,
) -> Result<Vec<SuperblockHit>> {
    let step = u64::from(opts.step.max(512));
    let end = opts.end.unwrap_or(u64::MAX).min(dev.len());
    let chunk = (opts.chunk_size.max(65536) as u64 / step).max(1) * step;
    let mut hits = Vec::new();
    let mut pos = opts.start - opts.start % step;
    let mut buf = vec![0u8; chunk as usize];
    while pos < end {
        let want = chunk.min(end - pos) as usize;
        let Some(b) = buf.get_mut(..want) else { break };
        let got = match dev.read_at(pos, b) {
            Ok(n) => n,
            Err(_) => {
                // Unreadable region: skip it rather than abort the scan.
                pos = pos.saturating_add(chunk);
                continue;
            }
        };
        let mut off = 0usize;
        while off + 36 <= got {
            if buf.get(off + 32..off + 36) == Some(&NX_MAGIC.to_le_bytes()[..]) {
                if let Some(hit) = check_superblock_at(dev, pos + off as u64)? {
                    hits.push(hit);
                }
            }
            off += step as usize;
        }
        if got < want || got == 0 {
            break;
        }
        pos += want as u64;
    }
    Ok(hits)
}

fn check_superblock_at(dev: &dyn BlockDevice, offset: u64) -> Result<Option<SuperblockHit>> {
    let mut head = vec![0u8; 4096];
    let n = dev.read_at(offset, &mut head).unwrap_or(0);
    let Some(head) = head.get(..n) else {
        return Ok(None);
    };
    let Ok(sb) = NxSuperblock::parse(head) else {
        return Ok(None);
    };
    let bs = sb.block_size as usize;
    if !(4096..=65536).contains(&bs) || !bs.is_power_of_two() {
        return Ok(None);
    }
    let block = if bs == head.len() {
        head.to_vec()
    } else {
        let mut b = vec![0u8; bs];
        if dev.read_exact_at(offset, &mut b).is_err() {
            return Ok(None);
        }
        b
    };
    if !verify_block_checksum(&block) {
        return Ok(None);
    }
    Ok(Some(SuperblockHit {
        offset,
        superblock: sb,
    }))
}

/// Groups raw superblock hits into containers, inferring each container's block 0.
///
/// A superblock is either the block-0 copy (so the container starts at its offset) or
/// the last block of a checkpoint in the descriptor area, located at
/// `xp_desc_base + (xp_desc_index + xp_desc_len - 1) % xp_desc_blocks`.
pub fn group_superblock_hits(hits: &[SuperblockHit], device_len: u64) -> Vec<DiscoveredContainer> {
    let mut map: BTreeMap<(u64, [u8; 16]), DiscoveredContainer> = BTreeMap::new();
    for hit in hits {
        let sb = &hit.superblock;
        let bs = u64::from(sb.block_size);
        let mut starts = vec![(hit.offset, true)];
        if let Some(slot) = sb.checkpoint_superblock_slot() {
            if let Some(rel) = sb
                .xp_desc_base
                .try_into()
                .ok()
                .and_then(|b: u64| b.checked_add(slot))
                .and_then(|b| b.checked_mul(bs))
            {
                if let Some(start) = hit.offset.checked_sub(rel) {
                    if rel != 0 {
                        starts.push((start, false));
                    }
                }
            }
        }
        for (start, is_block0) in starts {
            if start >= device_len {
                continue;
            }
            let e = map
                .entry((start, sb.uuid))
                .or_insert_with(|| DiscoveredContainer {
                    offset: start,
                    block_size: sb.block_size,
                    block_count: sb.block_count,
                    uuid: sb.uuid,
                    latest_xid: 0,
                    superblock_count: 0,
                    has_block_zero: false,
                });
            e.superblock_count += 1;
            if is_block0 {
                e.has_block_zero = true;
            }
            if sb.o.xid >= e.latest_xid {
                e.latest_xid = sb.o.xid;
                e.block_count = sb.block_count;
                e.block_size = sb.block_size;
            }
        }
    }
    let mut out: Vec<DiscoveredContainer> = map
        .into_values()
        // A lone superblock that only claims to be a block-0 copy is weak evidence, but
        // keep it: a container with a single checkpoint has exactly that.
        .collect();
    out.sort_by(|a, b| {
        b.superblock_count
            .cmp(&a.superblock_count)
            .then(b.latest_xid.cmp(&a.latest_xid))
            .then(a.offset.cmp(&b.offset))
    });
    // Drop weaker hypotheses that conflict with a stronger one for the same UUID
    // (each descriptor superblock also yields a bogus "block 0 here" hypothesis).
    let mut kept: Vec<DiscoveredContainer> = Vec::new();
    for c in out {
        let dominated = kept.iter().any(|k| {
            k.uuid == c.uuid && k.superblock_count > c.superblock_count && c.superblock_count <= 1
        });
        if !dominated {
            kept.push(c);
        }
    }
    kept
}

/// Scans the whole device for APFS containers by signature (GPT not required).
pub fn scan_for_containers(
    dev: &dyn BlockDevice,
    opts: ScanOptions,
) -> Result<Vec<DiscoveredContainer>> {
    let hits = scan_for_superblocks(dev, opts)?;
    Ok(group_superblock_hits(&hits, dev.len()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_table_matches_reflected_polynomial() {
        const T: [u32; 256] = make_crc_table(0xEDB8_8320);
        assert_eq!(T.get(1).copied(), Some(0x7707_3096));
    }

    #[test]
    fn apfs_guid_bytes_and_display() {
        assert_eq!(
            APFS_PARTITION_TYPE_GUID.0,
            [
                0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43,
                0xEC, 0xAC
            ]
        );
        assert_eq!(
            APFS_PARTITION_TYPE_GUID.to_string(),
            "7C3457EF-0000-11AA-AA11-00306543ECAC"
        );
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn garbage_is_not_a_gpt() {
        let dev = crate::io::MemoryBlockDevice::new(vec![0x5Au8; 65536]);
        assert!(read_gpt(&dev).unwrap().is_none());
        let mut d = vec![0u8; 8192];
        d[512..520].copy_from_slice(GPT_SIGNATURE);
        d[524..528].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let dev = crate::io::MemoryBlockDevice::new(d);
        assert!(read_gpt(&dev).unwrap().is_none());
    }

    #[test]
    fn no_containers_in_garbage() {
        let dev = crate::io::MemoryBlockDevice::new(vec![0x5Au8; 65536]);
        assert!(scan_for_containers(&dev, ScanOptions::default())
            .unwrap()
            .is_empty());
    }
}
