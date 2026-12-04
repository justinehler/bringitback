//! Space manager: which container blocks are allocated.
//!
//! The space manager is an ephemeral object located through the checkpoint map. Its
//! device record points (directly, or through CIB address blocks) at chunk-info blocks;
//! each chunk-info entry points at a bitmap block with one bit per container block.

use std::sync::Arc;

use crate::btree::{read_blocks_coalesced, BTree, NodeSource, Walk};
use crate::checksum::verify_block_checksum;
use crate::container::ApfsContainer;
use crate::error::{Error, Result};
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

impl Spaceman {
    /// Loads the space manager of `container`'s mounted checkpoint.
    pub fn load(container: &ApfsContainer) -> Result<Self> {
        let oid = container.superblock().spaceman_oid;
        let raw = container.read_ephemeral(oid)?;
        let phys = SpacemanPhys::parse(&raw)?;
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
        let dev = phys
            .dev
            .get(SD_MAIN)
            .copied()
            .ok_or_else(|| Error::corrupt("space manager without main device"))?;
        let (count, via_cab) = if dev.cab_count > 0 {
            (dev.cab_count as usize, true)
        } else {
            (dev.cib_count as usize, false)
        };
        if count > MAX_CIBS {
            return Err(Error::LimitExceeded(format!("{count} chunk-info blocks")));
        }
        let base = dev.addr_offset as usize;
        let mut addrs = Vec::with_capacity(count);
        for i in 0..count {
            addrs.push(u64_at(&raw, base + i * 8, "spaceman address array")?);
        }
        let dev_ref = container.device().as_ref();
        let bs = container.block_size();
        let verify = container.verifies_checksums();

        let mut cib_addrs = Vec::new();
        if via_cab {
            let cab_blocks = read_blocks_coalesced(dev_ref, bs, &addrs, "cib_addr_block_t");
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
                cib_addrs.extend(cab.cib_addrs);
                if cib_addrs.len() > MAX_CIBS {
                    return Err(Error::LimitExceeded("too many chunk-info blocks".into()));
                }
            }
        } else {
            cib_addrs = addrs;
        }
        let mut chunks = Vec::new();
        let cib_blocks = read_blocks_coalesced(dev_ref, bs, &cib_addrs, "chunk_info_block_t");
        for (a, res) in cib_addrs.into_iter().zip(cib_blocks) {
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
            chunks.extend(cib.chunks);
        }
        chunks.sort_by_key(|c| c.addr);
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
