//! Space manager: which container blocks are allocated.
//!
//! The space manager is an ephemeral object located through the checkpoint map. Its
//! device record points (directly, or through CIB address blocks) at chunk-info blocks;
//! each chunk-info entry points at a bitmap block with one bit per container block.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::btree::{read_blocks_coalesced, BTree, NodeSource, Walk};
use crate::checksum::verify_block_checksum;
use crate::container::ApfsContainer;
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::types::{obj_type, ChunkInfo, ChunkInfoBlock, CibAddrBlock, SpacemanPhys, SD_MAIN};
use crate::util::u64_at;

/// Allocation information for the main device of a container.
#[derive(Debug, Clone)]
pub struct Spaceman {
    phys: SpacemanPhys,
    chunks: Vec<ChunkInfo>,
    container: ApfsContainer,
}

/// Upper bound on chunk-info blocks we will read.
const MAX_CIBS: usize = 1 << 20;
/// Extra chunk-info (and address) blocks tolerated beyond what the container's geometry
/// needs.
const CIB_SLACK: u64 = 16;
/// Chunk-info blocks read (and their raw buffers held) at once.
const CIB_BATCH: usize = 256;

/// `ceil(a / b)`, treating a zero divisor as one.
fn div_ceil_nz(a: u64, b: u64) -> u64 {
    a.div_ceil(b.max(1))
}

/// Parses the `spaceman_phys_t` in `raw` and reads its main-device chunk-info entries.
///
/// Every count is bounded by the container's geometry (`block_count` blocks): a crafted
/// space manager that repeats one address block or chunk-info block many times costs one
/// read per distinct block, and the chunk list never grows past the chunks the container
/// can actually have.
fn load_chunks(
    raw: &[u8],
    dev: &dyn BlockDevice,
    bs: u32,
    verify: bool,
    block_count: u64,
) -> Result<(SpacemanPhys, Vec<ChunkInfo>)> {
    let phys = SpacemanPhys::parse(raw)?;
    if phys.o.object_type() != obj_type::SPACEMAN {
        return Err(Error::UnexpectedType {
            context: "spaceman_phys_t",
            expected: obj_type::SPACEMAN,
            found: phys.o.type_and_flags,
        });
    }
    if phys.blocks_per_chunk == 0 {
        return Err(Error::corrupt("space manager with zero blocks per chunk"));
    }
    let dev_rec = phys
        .dev
        .get(SD_MAIN)
        .copied()
        .ok_or_else(|| Error::corrupt("space manager without main device"))?;

    // Geometry bounds: chunks the container can hold, the chunk-info blocks describing
    // them and the address blocks listing those.
    let max_chunks = div_ceil_nz(block_count, u64::from(phys.blocks_per_chunk));
    let max_cibs = div_ceil_nz(max_chunks, u64::from(phys.chunks_per_cib))
        .saturating_add(CIB_SLACK)
        .min(MAX_CIBS as u64);
    let max_cabs = div_ceil_nz(max_cibs, u64::from(phys.cibs_per_cab))
        .saturating_add(CIB_SLACK)
        .min(max_cibs);
    let max_cibs = usize::try_from(max_cibs).unwrap_or(MAX_CIBS);
    let max_cabs = usize::try_from(max_cabs).unwrap_or(MAX_CIBS);
    let max_chunks = usize::try_from(max_chunks).unwrap_or(usize::MAX);

    let (count, via_cab) = if dev_rec.cab_count > 0 {
        (dev_rec.cab_count as usize, true)
    } else {
        (dev_rec.cib_count as usize, false)
    };
    let limit = if via_cab { max_cabs } else { max_cibs };
    if count > limit {
        return Err(Error::LimitExceeded(format!(
            "{count} chunk-info {} for {block_count} blocks",
            if via_cab { "address blocks" } else { "blocks" }
        )));
    }
    let base = dev_rec.addr_offset as usize;
    let mut addrs = Vec::with_capacity(count);
    for i in 0..count {
        addrs.push(u64_at(
            raw,
            base.saturating_add(i * 8),
            "spaceman address array",
        )?);
    }
    addrs.sort_unstable();
    addrs.dedup();

    let cib_addrs: Vec<u64> = if via_cab {
        let mut set: BTreeSet<u64> = BTreeSet::new();
        let cab_blocks = read_blocks_coalesced(dev, bs, &addrs, "cib_addr_block_t");
        for (a, res) in addrs.into_iter().zip(cab_blocks) {
            let b = res?;
            if verify && !verify_block_checksum(&b) {
                return Err(Error::BadChecksum {
                    context: "cib_addr_block_t",
                    paddr: a,
                });
            }
            let cab = CibAddrBlock::parse(&b)?;
            if cab.o.object_type() != obj_type::SPACEMAN_CAB {
                return Err(Error::UnexpectedType {
                    context: "cib_addr_block_t",
                    expected: obj_type::SPACEMAN_CAB,
                    found: cab.o.type_and_flags,
                });
            }
            set.extend(cab.cib_addrs);
            if set.len() > max_cibs {
                return Err(Error::LimitExceeded(format!(
                    "more than {max_cibs} chunk-info blocks for {block_count} blocks"
                )));
            }
        }
        set.into_iter().collect()
    } else {
        addrs
    };

    let mut chunks: Vec<ChunkInfo> = Vec::new();
    'batches: for batch in cib_addrs.chunks(CIB_BATCH) {
        let cib_blocks = read_blocks_coalesced(dev, bs, batch, "chunk_info_block_t");
        for (&a, res) in batch.iter().zip(cib_blocks) {
            let b = res?;
            if verify && !verify_block_checksum(&b) {
                return Err(Error::BadChecksum {
                    context: "chunk_info_block_t",
                    paddr: a,
                });
            }
            let cib = ChunkInfoBlock::parse(&b)?;
            if cib.o.object_type() != obj_type::SPACEMAN_CIB {
                return Err(Error::UnexpectedType {
                    context: "chunk_info_block_t",
                    expected: obj_type::SPACEMAN_CIB,
                    found: cib.o.type_and_flags,
                });
            }
            let room = max_chunks.saturating_sub(chunks.len());
            chunks.extend(cib.chunks.into_iter().take(room));
            if chunks.len() >= max_chunks {
                break 'batches;
            }
        }
    }
    chunks.sort_by_key(|c| c.addr);
    Ok((phys, chunks))
}

impl Spaceman {
    /// Loads the space manager of `container`'s mounted checkpoint.
    pub fn load(container: &ApfsContainer) -> Result<Self> {
        let oid = container.superblock().spaceman_oid;
        let raw = container.read_ephemeral(oid)?;
        let (phys, chunks) = load_chunks(
            &raw,
            container.device().as_ref(),
            container.block_size(),
            container.verifies_checksums(),
            container.superblock().block_count,
        )?;
        Ok(Self {
            phys,
            chunks,
            container: container.clone(),
        })
    }

    /// The parsed `spaceman_phys_t`.
    pub fn phys(&self) -> &SpacemanPhys {
        &self.phys
    }

    /// Chunk-info entries of the main device, ordered by address.
    pub fn chunks(&self) -> &[ChunkInfo] {
        &self.chunks
    }

    /// Total free blocks according to the chunk-info entries.
    pub fn free_blocks(&self) -> u64 {
        self.chunks.iter().map(|c| u64::from(c.free_count)).sum()
    }

    /// Returns whether block `paddr` is marked allocated.
    pub fn is_allocated(&self, paddr: u64) -> Result<bool> {
        let idx = self.chunks.partition_point(|c| c.addr <= paddr);
        let chunk = idx
            .checked_sub(1)
            .and_then(|i| self.chunks.get(i))
            .filter(|c| paddr < c.addr.saturating_add(u64::from(c.block_count)))
            .ok_or_else(|| {
                Error::NotFound(format!("block {paddr} not covered by space manager"))
            })?;
        if chunk.bitmap_addr == 0 {
            // No bitmap: the chunk is entirely free.
            return Ok(false);
        }
        let bitmap = self.container.read_block(chunk.bitmap_addr)?;
        let bit = paddr - chunk.addr;
        let byte = bitmap
            .get((bit / 8) as usize)
            .copied()
            .ok_or_else(|| Error::corrupt("bitmap block shorter than chunk"))?;
        Ok(byte & (1 << (bit % 8)) != 0)
    }

    /// Block ranges `(start, count)` released by recent transactions but still waiting
    /// in the internal-pool and main free queues: the bitmap still marks them allocated,
    /// yet nothing has reused them.
    pub fn free_queue_ranges(&self) -> Result<Vec<(u64, u64)>> {
        let map: Vec<(u64, u64)> = self
            .container
            .checkpoint()
            .mappings
            .iter()
            .map(|m| (m.cpm_oid, m.cpm_paddr))
            .collect();
        let map = Arc::new(map);
        let mut out = Vec::new();
        for q in self.phys.fq.iter().take(crate::types::SFQ_COUNT - 1) {
            if q.tree_oid == 0 || q.count == 0 {
                continue;
            }
            let tree = BTree::open(
                Arc::clone(self.container.device()),
                self.container.block_size(),
                NodeSource::Ephemeral(Arc::clone(&map)),
                q.tree_oid,
                self.container.verifies_checksums(),
            )?;
            tree.for_each_with_ghosts(|k, v| {
                // spaceman_free_queue_key_t { xid, paddr }; the value is the length,
                // absent (a ghost) for single blocks.
                let paddr = u64_at(k, 8, "spaceman_free_queue_key_t")?;
                let len = match v {
                    Some(v) => u64_at(v, 0, "spaceman_free_queue_entry_t")?,
                    None => 1,
                };
                if out.len() < 1 << 22 {
                    out.push((paddr, len));
                }
                Ok(Walk::Continue)
            })?;
        }
        Ok(out)
    }

    /// Populates `bm` directly from the Space Manager chunk bitmaps using coalesced
    /// multi-block reads and word-aligned bitmap copies (avoiding per-block IPC round-trips
    /// and huge intermediate range lists on multi-terabyte containers).
    pub fn fill_bitmap(&self, bm: &mut bib_fs::BlockBitmap) -> Result<()> {
        const MAX_RUN_BLOCKS: u64 = 1024; // 4 MiB at 4 KiB blocks
        const MAX_GAP_BLOCKS: u64 = 16;

        let bs = usize::try_from(self.container.block_size()).unwrap_or(4096);
        let bs64 = u64::from(self.container.block_size());

        let mut to_read: Vec<(u64, u64, u64)> = Vec::new();
        for c in &self.chunks {
            if c.bitmap_addr == 0 {
                bm.set_range(c.addr, u64::from(c.block_count), false);
            } else {
                to_read.push((c.bitmap_addr, c.addr, u64::from(c.block_count)));
            }
        }
        to_read.sort_unstable_by_key(|&(bm_addr, _, _)| bm_addr);

        let dev = self.container.device();
        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while let Some(&(run_start, _, _)) = to_read.get(i) {
            let mut run_end = run_start.saturating_add(1);
            let mut j = i + 1;
            while let Some(&(next_addr, _, _)) = to_read.get(j) {
                if next_addr >= run_end.saturating_add(MAX_GAP_BLOCKS) {
                    break;
                }
                let candidate_end = next_addr.saturating_add(1).max(run_end);
                if candidate_end.saturating_sub(run_start) > MAX_RUN_BLOCKS {
                    break;
                }
                run_end = candidate_end;
                j += 1;
            }
            let span = (run_end - run_start) as usize;
            let byte_len = span.saturating_mul(bs);
            if buf.len() < byte_len {
                buf.resize(byte_len, 0);
            }
            let read_ok = run_start
                .checked_mul(bs64)
                .and_then(|off| {
                    buf.get_mut(..byte_len)
                        .map(|dst| dev.read_exact_at(off, dst))
                })
                .is_some_and(|r| r.is_ok());

            let slice_entries = to_read.get(i..j).unwrap_or_default();
            if read_ok {
                for &(bm_addr, chunk_addr, block_count) in slice_entries {
                    let rel = (bm_addr - run_start) as usize * bs;
                    if let Some(slice) = buf.get(rel..rel + bs) {
                        bm.copy_lsb_bytes(chunk_addr, block_count, slice);
                    }
                }
            } else {
                // Fall back to single-block reads so one bad bitmap block does not break
                // its neighbours.
                for &(bm_addr, chunk_addr, block_count) in slice_entries {
                    if let Ok(block) = self.container.read_block(bm_addr) {
                        bm.copy_lsb_bytes(chunk_addr, block_count, &block);
                    }
                }
            }
            i = j;
        }
        Ok(())
    }

    /// Returns every free block range `(start, count)` on the main device.
    pub fn free_ranges(&self) -> Result<Vec<(u64, u64)>> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut push = |start: u64, len: u64| {
            if let Some(last) = out.last_mut() {
                if last.0.saturating_add(last.1) == start {
                    last.1 = last.1.saturating_add(len);
                    return;
                }
            }
            out.push((start, len));
        };
        for c in &self.chunks {
            if c.bitmap_addr == 0 {
                push(c.addr, u64::from(c.block_count));
                continue;
            }
            let bitmap = self.container.read_block(c.bitmap_addr)?;
            // A bitmap block covers at most block_size * 8 blocks.
            let covered = u64::from(c.block_count).min(bitmap.len() as u64 * 8);
            for b in 0..covered {
                let byte = bitmap.get((b / 8) as usize).copied().unwrap_or(0xff);
                if byte & (1 << (b % 8)) == 0 {
                    push(c.addr.saturating_add(b), 1);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::checksum::set_block_checksum;
    use crate::io::MemoryBlockDevice;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    const BS: usize = 4096;
    const CIB: u64 = 5;
    const CAB: u64 = 6;
    /// Chunk entries in the test chunk-info block (as many as fit).
    const CHUNKS_IN_CIB: usize = (BS - 40) / ChunkInfo::SIZE;
    /// CIB addresses in the test address block (as many as fit).
    const ADDRS_IN_CAB: usize = (BS - 40) / 8;
    /// Where the address array lives in the (multi-block) test space manager.
    const ADDR_OFFSET: usize = 0x400;

    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A memory device that counts the bytes read from it.
    struct Counting {
        inner: MemoryBlockDevice,
        bytes: AtomicU64,
    }

    impl BlockDevice for Counting {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read_at(offset, buf)?;
            self.bytes.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
    }

    /// A 16-block device holding one valid chunk-info block (every slot used) and one
    /// CIB address block that lists that chunk-info block in every slot.
    fn device() -> Counting {
        let mut img = vec![0u8; 16 * BS];
        let cib = &mut img[CIB as usize * BS..(CIB as usize + 1) * BS];
        put_u64(cib, 8, CIB);
        put_u64(cib, 16, 1);
        put_u32(cib, 24, obj_type::SPACEMAN_CIB | obj_type::OBJ_PHYSICAL);
        put_u32(cib, 36, CHUNKS_IN_CIB as u32);
        for i in 0..CHUNKS_IN_CIB {
            let off = 40 + i * ChunkInfo::SIZE;
            put_u64(cib, off, 1);
            put_u64(cib, off + 8, i as u64 * 32_768);
            put_u32(cib, off + 16, 32_768);
            put_u32(cib, off + 20, 32_768);
        }
        set_block_checksum(cib);
        let cab = &mut img[CAB as usize * BS..(CAB as usize + 1) * BS];
        put_u64(cab, 8, CAB);
        put_u64(cab, 16, 1);
        put_u32(cab, 24, obj_type::SPACEMAN_CAB | obj_type::OBJ_PHYSICAL);
        put_u32(cab, 36, ADDRS_IN_CAB as u32);
        for i in 0..ADDRS_IN_CAB {
            put_u64(cab, 40 + i * 8, CIB);
        }
        set_block_checksum(cab);
        Counting {
            inner: MemoryBlockDevice::with_block_size(img, BS as u32),
            bytes: AtomicU64::new(0),
        }
    }

    /// A space manager whose main device lists `addr` `count` times, through CIB address
    /// blocks when `via_cab`.
    fn spaceman(
        chunks_per_cib: u32,
        cibs_per_cab: u32,
        via_cab: bool,
        addr: u64,
        count: usize,
    ) -> Vec<u8> {
        let mut sm = vec![0u8; ADDR_OFFSET + count * 8];
        put_u32(&mut sm, 24, obj_type::SPACEMAN | obj_type::OBJ_EPHEMERAL);
        put_u32(&mut sm, 32, BS as u32);
        put_u32(&mut sm, 36, 32_768);
        put_u32(&mut sm, 40, chunks_per_cib);
        put_u32(&mut sm, 44, cibs_per_cab);
        put_u64(&mut sm, 48, u64::MAX);
        let n = u32::try_from(count).unwrap();
        put_u32(&mut sm, 64, if via_cab { 0 } else { n });
        put_u32(&mut sm, 68, if via_cab { n } else { 0 });
        put_u32(&mut sm, 80, ADDR_OFFSET as u32);
        for i in 0..count {
            put_u64(&mut sm, ADDR_OFFSET + i * 8, addr);
        }
        sm
    }

    /// Thousands of repeats of one CIB address block, each listing one chunk-info block
    /// hundreds of times, cost one read of each block and yield its chunks once.
    #[test]
    fn repeated_cab_and_cib_addresses_are_read_once() {
        let dev = device();
        // 2^40 blocks of 32768-block chunks: 2^25 chunks, ~266k CIBs, ~540 CABs.
        let block_count = 1u64 << 40;
        let raw = spaceman(CHUNKS_IN_CIB as u32, ADDRS_IN_CAB as u32, true, CAB, 500);
        let start = Instant::now();
        let (_, chunks) = load_chunks(&raw, &dev, BS as u32, true, block_count).unwrap();
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert_eq!(chunks.len(), CHUNKS_IN_CIB);
        assert_eq!(dev.bytes.load(Ordering::Relaxed), 2 * BS as u64);

        // The same through a direct CIB list.
        let dev = device();
        let raw = spaceman(CHUNKS_IN_CIB as u32, ADDRS_IN_CAB as u32, false, CIB, 4000);
        let (_, chunks) = load_chunks(&raw, &dev, BS as u32, true, block_count).unwrap();
        assert_eq!(chunks.len(), CHUNKS_IN_CIB);
        assert_eq!(dev.bytes.load(Ordering::Relaxed), BS as u64);
    }

    /// Address lists far longer than the container's geometry allows are refused
    /// before anything is read, and chunks never exceed what the container can hold.
    #[test]
    fn counts_are_bounded_by_container_geometry() {
        // 64 blocks: one chunk, so at most 1 + slack CIBs and CABs.
        for via_cab in [true, false] {
            let dev = device();
            let addr = if via_cab { CAB } else { CIB };
            let raw = spaceman(
                CHUNKS_IN_CIB as u32,
                ADDRS_IN_CAB as u32,
                via_cab,
                addr,
                2070,
            );
            let err = load_chunks(&raw, &dev, BS as u32, true, 64).unwrap_err();
            assert!(matches!(err, Error::LimitExceeded(_)), "{err:?}");
            assert_eq!(dev.bytes.load(Ordering::Relaxed), 0);
        }
        // A legitimately sized list whose chunk-info block claims more chunks than the
        // container holds is cut at the container's chunk count.
        let dev = device();
        let raw = spaceman(CHUNKS_IN_CIB as u32, ADDRS_IN_CAB as u32, false, CIB, 1);
        let (_, chunks) = load_chunks(&raw, &dev, BS as u32, true, 3 * 32_768).unwrap();
        assert_eq!(chunks.len(), 3);
    }

    /// Zero chunks-per-CIB and CIBs-per-CAB never divide by zero.
    #[test]
    fn zero_geometry_fields_do_not_panic() {
        let dev = device();
        let raw = spaceman(0, 0, true, CAB, 3);
        let (_, chunks) = load_chunks(&raw, &dev, BS as u32, true, 1u64 << 30).unwrap();
        assert_eq!(chunks.len(), CHUNKS_IN_CIB);
        let raw = spaceman(0, 0, false, CIB, 3);
        let (_, chunks) = load_chunks(&raw, &dev, BS as u32, true, 0).unwrap();
        assert!(chunks.is_empty());
    }
}
