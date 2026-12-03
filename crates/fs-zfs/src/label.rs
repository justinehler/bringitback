//! Vdev labels and the uberblock ring.
//!
//! Every vdev carries four 256 KiB labels: `L0` at 0, `L1` at 256 KiB, `L2` at
//! `end - 512 KiB` and `L3` at `end - 256 KiB` (end aligned down to 256 KiB). Each label
//! holds an XDR nvlist with the pool configuration at 16 KiB (112 KiB, embedded
//! SHA-256 trailer) and a ring of uberblocks at 128 KiB (128 KiB, one slot per
//! `max(1 KiB, 2^ashift)`, each with an embedded SHA-256 trailer). The uberblock with
//! the highest `txg` whose root block pointer verifies is the live state of the pool;
//! the others are older, consistent transaction groups.

use bib_fs::BlockDevice;

use crate::blkptr::{BlkPtr, BLKPTR_SIZE};
use crate::bytes::{put, Endian};
use crate::checksum::{label_verifier, seal_embedded, verify_embedded};
use crate::nvlist::{self, NvList};

/// Size of one label.
pub const LABEL_SIZE: u64 = 256 << 10;
/// Offset of the configuration nvlist within a label.
pub const NVLIST_OFFSET: u64 = 16 << 10;
/// Size of the configuration region (including its checksum trailer).
pub const NVLIST_SIZE: usize = 112 << 10;
/// Offset of the uberblock ring within a label.
pub const UB_RING_OFFSET: u64 = 128 << 10;
/// Size of the uberblock ring.
pub const UB_RING_SIZE: usize = 128 << 10;
/// `UBERBLOCK_MAGIC`.
pub const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;
/// Offset of `ub_rootbp` in an uberblock.
pub const UB_ROOTBP_OFFSET: usize = 40;

/// Byte offsets of the four labels for a device of `dev_len` bytes (`None` when the
/// device is too small to hold that label).
pub fn label_offsets(dev_len: u64) -> [Option<u64>; 4] {
    let aligned = dev_len & !(LABEL_SIZE - 1);
    let tail = |k: u64| {
        aligned
            .checked_sub(k * LABEL_SIZE)
            .filter(|_| aligned >= 4 * LABEL_SIZE)
    };
    [
        (aligned >= LABEL_SIZE).then_some(0),
        (aligned >= 2 * LABEL_SIZE).then_some(LABEL_SIZE),
        tail(2),
        tail(1),
    ]
}

/// The configuration found in one label.
#[derive(Debug, Clone)]
pub struct LabelConfig {
    /// Label index (0–3).
    pub index: usize,
    /// Byte offset of the label.
    pub offset: u64,
    /// Decoded configuration.
    pub config: NvList,
    /// Byte order of the checksum trailer.
    pub endian: Endian,
}

/// Reads and verifies the configuration nvlist of label `index` at `offset`.
pub fn read_label_config(
    dev: &dyn BlockDevice,
    index: usize,
    offset: u64,
) -> Result<LabelConfig, String> {
    let mut buf = vec![0u8; NVLIST_SIZE];
    let at = offset + NVLIST_OFFSET;
    dev.read_exact_at(at, &mut buf)
        .map_err(|e| format!("label {index}: {e}"))?;
    let endian = verify_embedded(&buf, &label_verifier(at))
        .ok_or_else(|| format!("label {index}: configuration checksum mismatch"))?;
    let config = nvlist::unpack(&buf).map_err(|e| format!("label {index}: {e}"))?;
    Ok(LabelConfig {
        index,
        offset,
        config,
        endian,
    })
}

/// Encodes the configuration region of a label located at `label_offset`.
pub fn encode_label_config(config: &NvList, label_offset: u64, e: Endian) -> Vec<u8> {
    let mut buf = nvlist::pack(config);
    buf.resize(NVLIST_SIZE, 0);
    seal_embedded(&mut buf, &label_verifier(label_offset + NVLIST_OFFSET), e);
    buf
}

/// A verified uberblock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uberblock {
    /// Label it was read from.
    pub label: usize,
    /// Slot within the ring.
    pub slot: usize,
    /// Absolute byte offset.
    pub offset: u64,
    /// Byte order.
    pub endian: Endian,
    /// SPA version.
    pub version: u64,
    /// Transaction group.
    pub txg: u64,
    /// Sum of all vdev guids.
    pub guid_sum: u64,
    /// When the txg was synced (Unix seconds).
    pub timestamp: u64,
    /// Root block pointer: the MOS object set.
    pub rootbp: BlkPtr,
    /// Checkpoint txg (0 if none).
    pub checkpoint_txg: u64,
}

/// Parses and verifies one uberblock slot located at absolute `offset`.
pub fn parse_uberblock(slot: &[u8], offset: u64) -> Option<Uberblock> {
    let magic = Endian::Little.u64(slot, 0);
    let endian = if magic == UBERBLOCK_MAGIC {
        Endian::Little
    } else if magic == UBERBLOCK_MAGIC.swap_bytes() {
        Endian::Big
    } else {
        return None;
    };
    let ck_endian = verify_embedded(slot, &label_verifier(offset))?;
    if ck_endian != endian {
        return None;
    }
    let e = endian;
    let txg = e.u64(slot, 16);
    let rootbp = BlkPtr::parse(
        slot.get(UB_ROOTBP_OFFSET..UB_ROOTBP_OFFSET + BLKPTR_SIZE)?,
        e,
    );
    if txg == 0 || rootbp.is_hole() || rootbp.is_embedded() {
        return None;
    }
    Some(Uberblock {
        label: 0,
        slot: 0,
        offset,
        endian,
        version: e.u64(slot, 8),
        txg,
        guid_sum: e.u64(slot, 24),
        timestamp: e.u64(slot, 32),
        rootbp,
        checkpoint_txg: e.u64(slot, 200),
    })
}

/// Encodes an uberblock into a slot of `slot_size` bytes at absolute `offset`.
pub fn encode_uberblock(ub: &Uberblock, slot_size: usize, offset: u64) -> Vec<u8> {
    let e = ub.endian;
    let mut b = vec![0u8; slot_size];
    put(&mut b, 0, &e.put_u64(UBERBLOCK_MAGIC));
    put(&mut b, 8, &e.put_u64(ub.version));
    put(&mut b, 16, &e.put_u64(ub.txg));
    put(&mut b, 24, &e.put_u64(ub.guid_sum));
    put(&mut b, 32, &e.put_u64(ub.timestamp));
    put(&mut b, UB_ROOTBP_OFFSET, &ub.rootbp.encode(e));
    put(&mut b, 200, &e.put_u64(ub.checkpoint_txg));
    seal_embedded(&mut b, &label_verifier(offset), e);
    b
}

/// Slot size for `ashift` (`max(1 KiB, 2^ashift)`, at most 8 KiB).
pub fn uberblock_slot_size(ashift: u64) -> usize {
    1usize << ashift.clamp(10, 13)
}

/// Reads every valid uberblock of the label at `label_offset`. When `ashift` is unknown
/// every slot size is tried.
pub fn read_uberblocks(
    dev: &dyn BlockDevice,
    index: usize,
    label_offset: u64,
    ashift: Option<u64>,
) -> Vec<Uberblock> {
    let mut ring = vec![0u8; UB_RING_SIZE];
    let base = label_offset + UB_RING_OFFSET;
    if dev.read_exact_at(base, &mut ring).is_err() {
        return Vec::new();
    }
    let shifts: Vec<u64> = match ashift {
        Some(a) => vec![a.clamp(10, 13)],
        None => vec![10, 11, 12, 13],
    };
    let mut out: Vec<Uberblock> = Vec::new();
    for shift in shifts {
        let size = uberblock_slot_size(shift);
        for (i, slot) in ring.chunks_exact(size).enumerate() {
            let off = base + (i * size) as u64;
            if out.iter().any(|u| u.offset == off) {
                continue;
            }
            if let Some(mut ub) = parse_uberblock(slot, off) {
                ub.label = index;
                ub.slot = i;
                out.push(ub);
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        let o = label_offsets(10 << 20);
        assert_eq!(
            o,
            [
                Some(0),
                Some(LABEL_SIZE),
                Some((10 << 20) - 2 * LABEL_SIZE),
                Some((10 << 20) - LABEL_SIZE)
            ]
        );
        // Unaligned sizes round down.
        let o = label_offsets((10 << 20) + 1000);
        assert_eq!(o[3], Some((10 << 20) - LABEL_SIZE));
        assert_eq!(label_offsets(100), [None, None, None, None]);
    }

    #[test]
    fn uberblock_roundtrip() {
        let mut rootbp = BlkPtr::hole();
        rootbp.words[0] = 1;
        rootbp.words[1] = 8;
        for e in [Endian::Little, Endian::Big] {
            let ub = Uberblock {
                label: 0,
                slot: 0,
                offset: 0x2_0400,
                endian: e,
                version: 5000,
                txg: 9,
                guid_sum: 77,
                timestamp: 1_700_000_000,
                rootbp,
                checkpoint_txg: 0,
            };
            let b = encode_uberblock(&ub, 1024, 0x2_0400);
            assert_eq!(parse_uberblock(&b, 0x2_0400).unwrap(), ub);
            assert!(parse_uberblock(&b, 0x2_0800).is_none());
        }
    }
}
