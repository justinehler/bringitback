//! Tier-2 recovery: carving APFS metadata that no tree references any more.
//!
//! APFS never overwrites metadata in place: every transaction writes new B-tree nodes
//! and releases the old ones, which stay on disk until their blocks are reused. After a
//! file is deleted, its records survive in
//!
//! * **orphaned file-system tree leaves** (`OBJECT_TYPE_FSTREE` nodes from older
//!   transactions that no checkpoint references any more);
//! * **stale bytes inside live or orphaned leaves**: removing a record only drops its
//!   table-of-contents entry, so the key and value bytes linger in the node's free
//!   space. Freed regions start with a 4-byte free-list link, which overwrites the first
//!   bytes of what was there (for an inode value: the low half of its parent id), so
//!   such inodes are recovered with an unreliable parent;
//! * **orphaned extent-reference tree leaves** (`OBJECT_TYPE_BLOCKREFTREE`), whose
//!   records map physical extents to the data stream that owned them, which locates the
//!   content of inodes whose file-extent records are gone;
//! * **orphaned volume superblocks** (`APSB`), from which a whole volume can be
//!   re-opened when the container superblock, object map or partition table was lost or
//!   quick-formatted.
//!
//! [`carve`] scans container blocks with a cheap object-header pre-filter, verifies the
//! Fletcher-64 checksum of every candidate and collects what it finds. Nodes of
//! encrypted volumes are recognised by trial decryption with the unlocked volume keys.
//! [`BlockSweepCollector`] does the same for blocks read by someone else (the engine's
//! signature-carving sweep), so a full scan reads the free space only once.

use std::collections::HashSet;
use std::sync::Arc;

use crate::btree::BTreeNode;
use crate::checksum::verify_block_checksum;
use crate::crypto::{XtsKey, XTS_UNIT};
use crate::error::Result;
use crate::io::BlockDevice;
use crate::types::{
    j_type, obj_type, parse_xfields, ApfsSuperblock, InodeVal, JKey, PhysExtVal, APFS_MAGIC,
    S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};
use crate::util::{u16_at, u32_at, u64_at};

/// Earliest plausible APFS timestamp (2000-01-01, ns since 1970).
const MIN_TIME_NS: u64 = 946_684_800_000_000_000;
/// Latest plausible APFS timestamp (2100-01-01).
const MAX_TIME_NS: u64 = 4_102_444_800_000_000_000;
/// Blocks read per device request (8 MiB at 4 KiB blocks).
const CHUNK_BLOCKS: u64 = 2048;
/// Chunks between progress callbacks (16 MiB at 4 KiB blocks).
const PROGRESS_EVERY: u64 = 2;

/// What to scan.
pub struct CarveOptions<'a> {
    /// First container block to scan.
    pub first_block: u64,
    /// Number of blocks to scan.
    pub block_count: u64,
    /// Unlocked volume keys: blocks that do not parse are trial-decrypted with each.
    pub keys: Vec<Arc<XtsKey>>,
    /// Blocks of nodes in live trees: their valid records are already known, so only
    /// the stale bytes in their free space are kept (saves memory on large volumes).
    pub live_nodes: HashSet<u64>,
    /// Polled between chunks; returning `true` stops the scan.
    pub should_stop: &'a dyn Fn() -> bool,
}

impl std::fmt::Debug for CarveOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarveOptions")
            .field("first_block", &self.first_block)
            .field("block_count", &self.block_count)
            .field("keys", &self.keys.len())
            .field("live_nodes", &self.live_nodes.len())
            .finish()
    }
}

/// An inode value found in a node's free space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleInode {
    /// The decoded value. Its inode number is unknown (it was in the lost key); the
    /// data-stream id `private_id` equals the inode number for all but cloned files.
    pub val: InodeVal,
    /// `false` when the value started a free-list region, so its parent id is damaged.
    pub parent_reliable: bool,
    /// Byte offset of the value within its node.
    pub offset: usize,
}

/// A file-system tree leaf found by carving.
#[derive(Debug, Clone)]
pub struct CarvedLeaf {
    /// Physical block.
    pub paddr: u64,
    /// Virtual object id of the node.
    pub oid: u64,
    /// Transaction that wrote it.
    pub xid: u64,
    /// Valid records `(key, value)` from its table of contents.
    pub records: Vec<(Vec<u8>, Vec<u8>)>,
    /// Inode values recovered from its free space.
    pub stale_inodes: Vec<StaleInode>,
    /// Index into [`CarveOptions::keys`] of the key that decrypted it.
    pub key_index: Option<usize>,
}

/// A physical extent record from an extent-reference tree leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarvedExtentRef {
    /// First physical block.
    pub start: u64,
    /// Length in blocks.
    pub blocks: u64,
    /// Owning object (data stream id).
    pub owner: u64,
    /// Transaction of the leaf it came from.
    pub xid: u64,
}

/// A volume superblock found by carving.
#[derive(Debug, Clone)]
pub struct CarvedSuperblock {
    /// Physical block.
    pub paddr: u64,
    /// The superblock.
    pub sb: ApfsSuperblock,
}

/// Everything a carving pass found.
#[derive(Debug, Clone, Default)]
pub struct CarveResult {
    /// File-system tree leaves (with valid checksums).
    pub leaves: Vec<CarvedLeaf>,
    /// Extent-reference records.
    pub extent_refs: Vec<CarvedExtentRef>,
    /// Volume superblocks.
    pub superblocks: Vec<CarvedSuperblock>,
    /// Blocks examined.
    pub blocks_scanned: u64,
    /// Blocks that could not be read.
    pub unreadable_blocks: u64,
    /// `true` if [`CarveOptions::should_stop`] ended the scan early.
    pub cancelled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Candidate {
    FsNode,
    ExtentRefNode,
    VolumeSuperblock,
}

fn classify(b: &[u8]) -> Option<Candidate> {
    let cksum = u64_at(b, 0, "obj").ok()?;
    if cksum == 0 {
        return None;
    }
    let t = u32_at(b, 24, "obj").ok()?;
    let st = u32_at(b, 28, "obj").ok()?;
    match t & obj_type::OBJECT_TYPE_MASK {
        obj_type::BTREE | obj_type::BTREE_NODE => match st {
            obj_type::FSTREE => Some(Candidate::FsNode),
            obj_type::BLOCKREFTREE => Some(Candidate::ExtentRefNode),
            _ => None,
        },
        obj_type::FS if u32_at(b, 32, "obj").ok()? == APFS_MAGIC => {
            Some(Candidate::VolumeSuperblock)
        }
        _ => None,
    }
}

/// Scans container blocks for orphaned metadata. Unreadable blocks are counted and
/// skipped; the result is partial (with `cancelled` set) when `should_stop` fires.
pub fn carve(
    dev: &dyn BlockDevice,
    block_size: u32,
    opts: &CarveOptions<'_>,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<CarveResult> {
    carve_with_skip(dev, block_size, opts, &[], progress)
}

/// Scans container blocks for orphaned metadata while skipping half-open `[start, end)`
/// block ranges in `skip_blocks` (sorted and disjoint, e.g. live file data extents).
/// Unreadable blocks are counted and skipped; the result is partial (with `cancelled`
/// set) when `should_stop` fires.
pub fn carve_with_skip(
    dev: &dyn BlockDevice,
    block_size: u32,
    opts: &CarveOptions<'_>,
    skip_blocks: &[(u64, u64)],
    progress: &mut dyn FnMut(u64, u64),
) -> Result<CarveResult> {
    carve_with_skip_streaming(
        dev,
        block_size,
        opts,
        skip_blocks,
        &mut |_, done, total, report| {
            if report {
                progress(done, total);
            }
        },
    )
}

/// Like [`carve_with_skip`], but calls `on_chunk(&mut res, done, total, report_progress)`
/// after every chunk so callers can drain `leaves`, `extent_refs`, and `superblocks`
/// incrementally instead of buffering the entire disk's metadata in RAM.
pub fn carve_with_skip_streaming(
    dev: &dyn BlockDevice,
    block_size: u32,
    opts: &CarveOptions<'_>,
    skip_blocks: &[(u64, u64)],
    on_chunk: &mut dyn FnMut(&mut CarveResult, u64, u64, bool),
) -> Result<CarveResult> {
    let bs = block_size as usize;
    let bs64 = u64::from(block_size);
    let units_per_block = bs64 / XTS_UNIT as u64;
    let dev_blocks = dev.len() / bs64.max(1);
    let start_block = opts.first_block.min(dev_blocks);
    let end_block = start_block.saturating_add(opts.block_count).min(dev_blocks);
    let total_blocks = end_block.saturating_sub(start_block);
    let mut res = CarveResult::default();
    if total_blocks == 0 {
        on_chunk(&mut res, 0, 0, true);
        return Ok(res);
    }

    let process_chunk = |res: &mut CarveResult, first: u64, chunk: &[u8]| {
        let skipped = |paddr: u64| {
            let si = skip_blocks.partition_point(|&(_, e)| e <= paddr);
            skip_blocks.get(si).is_some_and(|&(s, _)| s <= paddr)
        };
        inspect_run(
            res,
            &opts.keys,
            &opts.live_nodes,
            units_per_block,
            first,
            chunk,
            bs,
            &skipped,
        );
    };

    let read_blocks =
        |first: u64, _n: u64, buf: &mut [u8]| -> u64 { read_bisect(dev, bs, first, buf) };

    // Double-buffered read-ahead on multi-chunk containers keeps sequential disk throughput
    // pinned near hardware line rate while the CPU classifies and checksums the previous chunk.
    let use_readahead = total_blocks > CHUNK_BLOCKS * 2;
    if !use_readahead {
        let mut buf = vec![0u8; bs * CHUNK_BLOCKS as usize];
        let mut cursor = start_block;
        let mut skip_idx = 0usize;
        let mut chunks_seen = 0u64;
        while cursor < end_block {
            if (opts.should_stop)() {
                res.cancelled = true;
                break;
            }
            let Some((first, n)) =
                next_unskipped_run(cursor, end_block, skip_blocks, &mut skip_idx, CHUNK_BLOCKS)
            else {
                break;
            };
            let byte_len = n as usize * bs;
            let chunk = buf.get_mut(..byte_len).unwrap_or_default();
            res.unreadable_blocks += read_blocks(first, n, chunk);
            process_chunk(&mut res, first, chunk);
            cursor = first + n;
            let done = cursor.saturating_sub(start_block);
            res.blocks_scanned = done;
            chunks_seen += 1;
            let report = chunks_seen.is_multiple_of(PROGRESS_EVERY) || cursor >= end_block;
            on_chunk(&mut res, done, total_blocks, report);
        }
        if res.blocks_scanned < total_blocks && !res.cancelled {
            res.blocks_scanned = total_blocks;
            on_chunk(&mut res, total_blocks, total_blocks, true);
        }
        return Ok(res);
    }

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::sync_channel;

    struct ReadChunk {
        first: u64,
        n: u64,
        unreadable: u64,
        buf: Vec<u8>,
    }

    let stop = AtomicBool::new(false);
    let stop_ref = &stop;
    let (data_tx, data_rx) = sync_channel::<ReadChunk>(1);
    let (recycle_tx, recycle_rx) = sync_channel::<Vec<u8>>(2);
    let _ = recycle_tx.send(vec![0u8; bs * CHUNK_BLOCKS as usize]);
    let _ = recycle_tx.send(vec![0u8; bs * CHUNK_BLOCKS as usize]);

    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut cursor = start_block;
            let mut skip_idx = 0usize;
            while cursor < end_block && !stop_ref.load(Ordering::Relaxed) {
                let Some((first, n)) =
                    next_unskipped_run(cursor, end_block, skip_blocks, &mut skip_idx, CHUNK_BLOCKS)
                else {
                    break;
                };
                let Ok(mut buf) = recycle_rx.recv() else {
                    break;
                };
                if stop_ref.load(Ordering::Relaxed) {
                    break;
                }
                let byte_len = n as usize * bs;
                let chunk = buf.get_mut(..byte_len).unwrap_or_default();
                let unreadable = read_blocks(first, n, chunk);
                cursor = first + n;
                if data_tx
                    .send(ReadChunk {
                        first,
                        n,
                        unreadable,
                        buf,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        let mut chunks_seen = 0u64;
        for item in data_rx {
            if (opts.should_stop)() {
                stop.store(true, Ordering::Relaxed);
                res.cancelled = true;
                break;
            }
            let byte_len = item.n as usize * bs;
            let chunk = item.buf.get(..byte_len).unwrap_or_default();
            res.unreadable_blocks += item.unreadable;
            process_chunk(&mut res, item.first, chunk);
            let done = (item.first + item.n).saturating_sub(start_block);
            res.blocks_scanned = done;
            chunks_seen += 1;
            let report = chunks_seen.is_multiple_of(PROGRESS_EVERY) || done >= total_blocks;
            on_chunk(&mut res, done, total_blocks, report);
            if (opts.should_stop)() {
                stop.store(true, Ordering::Relaxed);
                res.cancelled = true;
                break;
            }
            let _ = recycle_tx.send(item.buf);
        }
        stop.store(true, Ordering::Relaxed);
        drop(recycle_tx);
    });

    if res.blocks_scanned < total_blocks && !res.cancelled {
        res.blocks_scanned = total_blocks;
        on_chunk(&mut res, total_blocks, total_blocks, true);
    }
    Ok(res)
}

/// Reads consecutive blocks starting at block `first` into `buf` (a whole number of
/// blocks), zero-filling and counting the unreadable ones. A failed read is split in
/// half and retried, so a few bad sectors in an 8 MiB chunk cost about `2·log2(n)`
/// extra reads instead of one per block; when a whole half turns out to be bad, its
/// sibling is read block by block (a broadly damaged region costs about `n` reads,
/// not `2n`).
fn read_bisect(dev: &dyn BlockDevice, bs: usize, first: u64, buf: &mut [u8]) -> u64 {
    let blocks = (buf.len() / bs.max(1)) as u64;
    if blocks == 0 {
        return 0;
    }
    let ok = first
        .checked_mul(bs as u64)
        .is_some_and(|off| dev.read_exact_at(off, buf).is_ok());
    if ok {
        return 0;
    }
    if blocks == 1 {
        buf.fill(0);
        return 1;
    }
    let half = (blocks / 2) as usize * bs;
    let (left, right) = buf.split_at_mut(half);
    let left_blocks = (half / bs) as u64;
    let bad_left = read_bisect(dev, bs, first, left);
    let right_first = first + left_blocks;
    if bad_left == left_blocks {
        // Probably a broadly damaged region: don't bisect the sibling too.
        let mut bad = bad_left;
        for (i, b) in right.chunks_exact_mut(bs).enumerate() {
            let off = (right_first + i as u64).saturating_mul(bs as u64);
            if dev.read_exact_at(off, b).is_err() {
                b.fill(0);
                bad += 1;
            }
        }
        return bad;
    }
    bad_left + read_bisect(dev, bs, right_first, right)
}

/// Worker threads for trial-decrypting a chunk: `min(available_parallelism - 1, 4)`,
/// at least 1.
fn trial_workers() -> usize {
    static WORKERS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *WORKERS.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get().saturating_sub(1))
            .unwrap_or(1)
            .clamp(1, 4)
    })
}

/// Fewest blocks worth splitting across trial-decryption workers.
const PARALLEL_MIN_BLOCKS: usize = 64;

/// Inspects the consecutive blocks of `chunk` (block `first` onwards), skipping those
/// for which `skipped(paddr)` holds. Trial decryption (any `keys`) dominates the cost
/// of a FileVault sweep, so such chunks are split into contiguous slices inspected on
/// scoped worker threads; their finds are merged back in slice order, so the result
/// is identical (and identically ordered) to a sequential pass.
#[allow(clippy::too_many_arguments)]
fn inspect_run(
    res: &mut CarveResult,
    keys: &[Arc<XtsKey>],
    live_nodes: &HashSet<u64>,
    units_per_block: u64,
    first: u64,
    chunk: &[u8],
    bs: usize,
    skipped: &(dyn Fn(u64) -> bool + Sync),
) {
    let run = |res: &mut CarveResult, first: u64, blocks: &[u8]| {
        for (i, block) in blocks.chunks_exact(bs).enumerate() {
            let paddr = first + i as u64;
            if !skipped(paddr) {
                inspect_block(res, keys, live_nodes, units_per_block, paddr, block);
            }
        }
    };
    let blocks = chunk.len() / bs.max(1);
    let workers = trial_workers().min(blocks / PARALLEL_MIN_BLOCKS.max(1));
    if keys.is_empty() || workers <= 1 {
        run(res, first, chunk);
        return;
    }
    let per = blocks.div_ceil(workers) * bs;
    let parts: Vec<CarveResult> = std::thread::scope(|scope| {
        let handles: Vec<_> = chunk
            .chunks(per)
            .enumerate()
            .map(|(w, slice)| {
                let slice_first = first + (w * per / bs) as u64;
                scope.spawn(move || {
                    let mut part = CarveResult::default();
                    run(&mut part, slice_first, slice);
                    part
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for part in parts {
        res.leaves.extend(part.leaves);
        res.extent_refs.extend(part.extent_refs);
        res.superblocks.extend(part.superblocks);
    }
}

/// Word-wide zero check for skipping empty/TRIMmed blocks quickly without unsafe code.
#[inline]
fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| *c == [0u8; 8]) && rem.iter().all(|&b| b == 0)
}

/// Classifies one container block and keeps it when it is checksum-valid APFS metadata
/// (trial-decrypting it with each of `keys` when it does not parse in the clear).
fn inspect_block(
    res: &mut CarveResult,
    keys: &[Arc<XtsKey>],
    live_nodes: &HashSet<u64>,
    units_per_block: u64,
    paddr: u64,
    block: &[u8],
) {
    if let Some(kind) = classify(block) {
        if verify_block_checksum(block) {
            let live = live_nodes.contains(&paddr);
            take(res, kind, block.to_vec(), paddr, None, live);
            return;
        }
    }
    if keys.is_empty() || is_all_zero(block) {
        return;
    }
    // Encrypted volume nodes: decrypt the first unit on the stack to look at the header.
    let Some(head_src) = block.get(..XTS_UNIT) else {
        return;
    };
    let mut head = [0u8; XTS_UNIT];
    for (ki, key) in keys.iter().enumerate() {
        head.copy_from_slice(head_src);
        if key
            .decrypt(&mut head, paddr.saturating_mul(units_per_block))
            .is_err()
        {
            continue;
        }
        if classify(&head) != Some(Candidate::FsNode) {
            continue;
        }
        let mut plain = block.to_vec();
        if key
            .decrypt(&mut plain, paddr.saturating_mul(units_per_block))
            .is_ok()
            && verify_block_checksum(&plain)
        {
            let live = live_nodes.contains(&paddr);
            take(res, Candidate::FsNode, plain, paddr, Some(ki), live);
            break;
        }
    }
}

/// Largest gap (in blocks) read through rather than seeked over when inspecting live
/// tree nodes: reading 256 KiB costs less than a disk seek.
const LIVE_NODE_GAP: u64 = 64;

/// Collects orphaned metadata from container blocks that someone else reads: the APFS
/// half of the engine's single combined block sweep (signature carving and
/// orphaned-metadata carving share every byte read).
///
/// Blocks are fed through [`BlockSweepCollector::observe`] as device chunks of any
/// alignment; a block split across two consecutive chunks is reassembled. Live tree nodes
/// are inspected up front with [`BlockSweepCollector::inspect_live_nodes`] (they are few,
/// and must be seen even when the sweep resumes past them or stops early) and then
/// ignored by the sweep, as are the [`ignore_blocks`](Self::ignore_blocks) ranges (live
/// file data, which can hold APFS-looking blocks of disk images).
pub struct BlockSweepCollector {
    block_size: usize,
    units_per_block: u64,
    block_count: u64,
    /// Device byte offset of container block 0.
    base: u64,
    keys: Vec<Arc<XtsKey>>,
    live_nodes: HashSet<u64>,
    live_nodes_done: bool,
    ignore: Vec<(u64, u64)>,
    carry: Vec<u8>,
    carry_end: u64,
    res: CarveResult,
}

impl std::fmt::Debug for BlockSweepCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockSweepCollector")
            .field("block_size", &self.block_size)
            .field("block_count", &self.block_count)
            .field("base", &self.base)
            .field("keys", &self.keys.len())
            .field("live_nodes", &self.live_nodes.len())
            .field("ignore", &self.ignore.len())
            .field("blocks_scanned", &self.res.blocks_scanned)
            .finish()
    }
}

impl BlockSweepCollector {
    /// A collector for a container of `block_count` blocks of `block_size` bytes whose
    /// block 0 sits at device byte `base`. `keys` and `live_nodes` are as in
    /// [`CarveOptions`].
    pub fn new(
        block_size: u32,
        block_count: u64,
        base: u64,
        keys: Vec<Arc<XtsKey>>,
        live_nodes: HashSet<u64>,
    ) -> Self {
        let bs = (block_size as usize).max(XTS_UNIT);
        Self {
            block_size: bs,
            units_per_block: bs as u64 / XTS_UNIT as u64,
            block_count,
            base,
            keys,
            live_nodes,
            live_nodes_done: false,
            ignore: Vec::new(),
            carry: Vec::new(),
            carry_end: 0,
            res: CarveResult::default(),
        }
    }

    /// Container block ranges (half-open, any order) that observed chunks never inspect.
    pub fn ignore_blocks(&mut self, mut ranges: Vec<(u64, u64)>) {
        ranges.retain(|&(s, e)| s < e);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.ignore = merged;
    }

    /// Reads and inspects every live tree node (sorted, nearby nodes coalesced into one
    /// read) for stale inode records in its free space. Afterwards the sweep skips them.
    /// Returns `false` when `should_stop` ended the pass early.
    pub fn inspect_live_nodes(
        &mut self,
        dev: &dyn BlockDevice,
        should_stop: &dyn Fn() -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) -> bool {
        let bs = self.block_size;
        let bs64 = bs as u64;
        let dev_blocks = dev.len() / bs64;
        let mut nodes: Vec<u64> = self
            .live_nodes
            .iter()
            .copied()
            .filter(|&b| b < self.block_count && b < dev_blocks)
            .collect();
        nodes.sort_unstable();
        let total = nodes.len() as u64;
        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        let mut done = 0u64;
        let mut last_report = 0u64;
        while let Some(&first) = nodes.get(i) {
            if should_stop() {
                return false;
            }
            // Extend the run while the next node is close and the read stays bounded.
            let mut j = i + 1;
            let mut last = first;
            while let Some(&n) = nodes.get(j) {
                if n - last > LIVE_NODE_GAP || n - first >= CHUNK_BLOCKS {
                    break;
                }
                last = n;
                j += 1;
            }
            let count = last - first + 1;
            buf.resize(count as usize * bs, 0);
            let ok = first
                .checked_mul(bs64)
                .is_some_and(|off| dev.read_exact_at(off, &mut buf).is_ok());
            for &n in nodes.get(i..j).unwrap_or_default() {
                let rel = ((n - first) as usize) * bs;
                let Some(block) = buf.get_mut(rel..rel + bs) else {
                    continue;
                };
                if !ok && dev.read_exact_at(n.saturating_mul(bs64), block).is_err() {
                    self.res.unreadable_blocks += 1;
                    continue;
                }
                inspect_block(
                    &mut self.res,
                    &self.keys,
                    &self.live_nodes,
                    self.units_per_block,
                    n,
                    block,
                );
            }
            done += (j - i) as u64;
            i = j;
            if done - last_report >= 4096 || done == total {
                progress(done, total);
                last_report = done;
            }
        }
        self.live_nodes_done = true;
        true
    }

    /// Inspects a chunk of device bytes starting at device byte `offset`.
    pub fn observe(&mut self, offset: u64, data: &[u8]) {
        let bs = self.block_size;
        let bs64 = bs as u64;
        let mut offset = offset;
        let mut data = data;
        if !self.carry.is_empty() {
            if offset == self.carry_end {
                let take = (bs - self.carry.len()).min(data.len());
                self.carry
                    .extend_from_slice(data.get(..take).unwrap_or_default());
                data = data.get(take..).unwrap_or_default();
                offset += take as u64;
                self.carry_end = offset;
                if self.carry.len() < bs {
                    return;
                }
                let block = std::mem::take(&mut self.carry);
                if let Some(rel) = offset
                    .checked_sub(bs64)
                    .and_then(|start| start.checked_sub(self.base))
                {
                    self.observe_run(rel / bs64, &block);
                }
                self.carry = block;
            }
            self.carry.clear();
        }
        if offset < self.base {
            let skip = (self.base - offset).min(data.len() as u64);
            data = data.get(skip as usize..).unwrap_or_default();
            offset += skip;
        }
        if data.is_empty() {
            return;
        }
        let rel = offset - self.base;
        let lead = ((bs64 - rel % bs64) % bs64) as usize;
        let Some(aligned) = data.get(lead..) else {
            return;
        };
        let offset = offset + lead as u64;
        let full = aligned.len() / bs * bs;
        self.observe_run(
            (offset - self.base) / bs64,
            aligned.get(..full).unwrap_or_default(),
        );
        if let Some(rest) = aligned.get(full..).filter(|r| !r.is_empty()) {
            self.carry.extend_from_slice(rest);
            self.carry_end = offset + aligned.len() as u64;
        }
    }

    fn observe_run(&mut self, first: u64, chunk: &[u8]) {
        let bs = self.block_size;
        let in_range = usize::try_from(self.block_count.saturating_sub(first))
            .unwrap_or(usize::MAX)
            .min(chunk.len() / bs.max(1));
        let chunk = chunk.get(..in_range * bs).unwrap_or_default();
        self.res.blocks_scanned += in_range as u64;
        let ignore = &self.ignore;
        let live_nodes = &self.live_nodes;
        let live_done = self.live_nodes_done;
        let skipped = |paddr: u64| {
            let ig = ignore.partition_point(|&(_, e)| e <= paddr);
            ignore.get(ig).is_some_and(|&(s, _)| s <= paddr)
                || (live_done && live_nodes.contains(&paddr))
        };
        inspect_run(
            &mut self.res,
            &self.keys,
            live_nodes,
            self.units_per_block,
            first,
            chunk,
            bs,
            &skipped,
        );
    }

    /// What was found so far.
    pub fn result(&self) -> &CarveResult {
        &self.res
    }

    /// Number of buffered carved leaves waiting to be drained.
    pub fn pending_leaves(&self) -> usize {
        self.res.leaves.len()
    }

    /// Number of buffered extent-reference records waiting to be drained.
    pub fn pending_extent_refs(&self) -> usize {
        self.res.extent_refs.len()
    }

    /// Number of buffered volume superblocks waiting to be drained.
    pub fn pending_superblocks(&self) -> usize {
        self.res.superblocks.len()
    }

    /// Drains all buffered carved leaves, extent references, and superblocks found since
    /// the last drain, keeping cumulative block and error counters intact.
    pub fn take_pending(
        &mut self,
    ) -> (Vec<CarvedLeaf>, Vec<CarvedExtentRef>, Vec<CarvedSuperblock>) {
        (
            std::mem::take(&mut self.res.leaves),
            std::mem::take(&mut self.res.extent_refs),
            std::mem::take(&mut self.res.superblocks),
        )
    }

    /// Discards buffered superblocks (e.g. when every buffered superblock belongs to an
    /// already-opened or live readable volume).
    pub fn clear_superblocks(&mut self) {
        self.res.superblocks.clear();
    }

    /// Everything found; `cancelled` is set as given.
    pub fn finish(mut self, cancelled: bool) -> CarveResult {
        self.res.cancelled = cancelled;
        self.res
    }
}

/// Shortest coalesced skipped-block run worth splitting a sequential read for (4 MiB at
/// 4 KiB blocks). Shorter live-file runs inside a chunk are read sequentially and skipped
/// in RAM so fragmented small files never turn an 8 MiB HDD read into random seeks.
const MIN_IO_SKIP_BLOCKS: u64 = 1024;

/// Returns the next contiguous `[start, start + count)` run of blocks in `[cursor, end)`
/// avoiding large (`>= MIN_IO_SKIP_BLOCKS`) runs in `skip` (sorted, disjoint), capped to
/// `max_run`. Smaller runs in `skip` are read sequentially and ignored in RAM.
fn next_unskipped_run(
    mut cursor: u64,
    end: u64,
    skip: &[(u64, u64)],
    skip_idx: &mut usize,
    max_run: u64,
) -> Option<(u64, u64)> {
    while cursor < end {
        while let Some(&(_, se)) = skip.get(*skip_idx) {
            if se <= cursor {
                *skip_idx += 1;
            } else {
                break;
            }
        }
        if let Some(&(ss, se)) = skip.get(*skip_idx) {
            if ss <= cursor && se.saturating_sub(cursor) >= MIN_IO_SKIP_BLOCKS {
                cursor = se.min(end);
                continue;
            }
        }
        let mut run_end = cursor.saturating_add(max_run).min(end);
        let mut probe = *skip_idx;
        while let Some(&(ss, se)) = skip.get(probe) {
            if ss >= run_end {
                break;
            }
            if ss > cursor && se.saturating_sub(ss) >= MIN_IO_SKIP_BLOCKS {
                run_end = ss;
                break;
            }
            probe += 1;
        }
        return Some((cursor, run_end - cursor));
    }
    None
}

/// Extracts physical extent-reference records from a `BLOCKREFTREE` leaf node.
pub(crate) fn extract_extent_refs_from_leaf(node: &BTreeNode) -> Vec<CarvedExtentRef> {
    if !node.is_leaf() {
        return Vec::new();
    }
    let xid = node.header().xid;
    let mut out = Vec::new();
    for i in 0..node.len() {
        let Ok((k, Some(v))) = node.entry(i) else {
            continue;
        };
        let (Ok(h), Ok(val)) = (JKey::parse(k), PhysExtVal::parse(v)) else {
            continue;
        };
        if h.kind == j_type::EXTENT && val.len > 0 && val.owning_obj_id != 0 {
            out.push(CarvedExtentRef {
                start: h.obj_id,
                blocks: val.len,
                owner: val.owning_obj_id,
                xid,
            });
        }
    }
    out
}

fn take(
    res: &mut CarveResult,
    kind: Candidate,
    block: Vec<u8>,
    paddr: u64,
    key: Option<usize>,
    live: bool,
) {
    match kind {
        Candidate::VolumeSuperblock => {
            if let Ok(sb) = ApfsSuperblock::parse(&block) {
                res.superblocks.push(CarvedSuperblock { paddr, sb });
            }
        }
        Candidate::FsNode | Candidate::ExtentRefNode => {
            let Ok(node) = BTreeNode::parse(block, paddr, None) else {
                return;
            };
            if !node.is_leaf() {
                return;
            }
            if kind == Candidate::ExtentRefNode {
                res.extent_refs.extend(extract_extent_refs_from_leaf(&node));
                return;
            }
            let mut records = Vec::with_capacity(node.len());
            for i in 0..node.len() {
                if let Ok((k, Some(v))) = node.entry(i) {
                    records.push((k.to_vec(), v.to_vec()));
                }
            }
            let o = *node.header();
            let stale_inodes = stale_inodes(&node);
            if live {
                if stale_inodes.is_empty() {
                    return;
                }
                records.clear();
            }
            res.leaves.push(CarvedLeaf {
                paddr,
                oid: o.oid,
                xid: o.xid,
                records,
                stale_inodes,
                key_index: key,
            });
        }
    }
}

/// Offsets of free-list region heads (whose first four bytes were overwritten by the
/// free-list link) in the key and value areas of `node`.
fn free_list_heads(node: &BTreeNode) -> HashSet<usize> {
    let (key_start, val_end) = node.areas();
    let data = node.bytes();
    let mut heads = HashSet::new();
    for (first, from_end) in [
        (node.phys.key_free_list, false),
        (node.phys.val_free_list, true),
    ] {
        let mut off = first.off;
        for _ in 0..512 {
            if off == crate::types::BTOFF_INVALID {
                break;
            }
            let pos = if from_end {
                val_end.checked_sub(usize::from(off))
            } else {
                key_start.checked_add(usize::from(off))
            };
            let Some(pos) = pos.filter(|&p| p < data.len()) else {
                break;
            };
            if !heads.insert(pos) {
                break;
            }
            match u16_at(data, pos, "free list") {
                Ok(next) => off = next,
                Err(_) => break,
            }
        }
    }
    heads
}

/// Recovers inode values lingering in the free space of a file-system tree leaf.
fn stale_inodes(node: &BTreeNode) -> Vec<StaleInode> {
    let (key_start, val_end) = node.areas();
    let data = node.bytes();
    let mut used = vec![false; data.len()];
    for i in 0..node.len() {
        if let Ok((kr, vr)) = node.entry_ranges(i) {
            for r in std::iter::once(kr).chain(vr) {
                if let Some(u) = used.get_mut(r) {
                    u.fill(true);
                }
            }
        }
    }
    let heads = free_list_heads(node);
    let mut out = Vec::new();
    let end = val_end.min(data.len());
    let mut p = key_start;
    while p + InodeVal::XFIELDS_OFFSET + 4 <= end {
        if let Some(found) = stale_inode_at(data, p, end, &used) {
            let len = found.1;
            out.push(StaleInode {
                val: found.0,
                parent_reliable: !heads.contains(&p),
                offset: p,
            });
            p += len;
            continue;
        }
        p += 1;
    }
    out
}

fn plausible_time(t: u64) -> bool {
    (MIN_TIME_NS..MAX_TIME_NS).contains(&t)
}

/// Tries to decode an inode value at `p`; returns it and its length.
fn stale_inode_at(data: &[u8], p: usize, end: usize, used: &[bool]) -> Option<(InodeVal, usize)> {
    if used.get(p).copied().unwrap_or(true) {
        return None;
    }
    let mode = u16_at(data, p + 80, "inode").ok()?;
    if !matches!(mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
        return None;
    }
    let private_id = u64_at(data, p + 8, "inode").ok()?;
    if !(crate::types::ino::MIN_USER_INO_NUM..1 << 48).contains(&private_id) {
        return None;
    }
    for off in [16, 24, 32, 40] {
        if !plausible_time(u64_at(data, p + off, "inode").ok()?) {
            return None;
        }
    }
    let nx = usize::from(u16_at(data, p + 92, "xfields").ok()?);
    let used_data = usize::from(u16_at(data, p + 94, "xfields").ok()?);
    if nx == 0 || nx > 16 || used_data > 2048 {
        return None;
    }
    let len = InodeVal::XFIELDS_OFFSET + 4 + 4 * nx + used_data;
    if p + len > end || used.get(p..p + len)?.iter().any(|&u| u) {
        return None;
    }
    let raw = data.get(p..p + len)?;
    parse_xfields(raw.get(InodeVal::XFIELDS_OFFSET..)?).ok()?;
    let val = InodeVal::parse(raw).ok()?;
    let name = val.name()?;
    if name.is_empty() || name.len() > 255 || name.contains('/') || name.contains('\u{fffd}') {
        return None;
    }
    Some((val, len))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::io::MemoryBlockDevice;

    #[test]
    fn garbage_devices_never_panic() {
        let mut x = 0xDEAD_BEEF_u64;
        let mut data: Vec<u8> = (0..4096 * 40)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        // Plant headers that pass the pre-filter (checksums will fail, mostly).
        for b in 0..40 {
            let o = b * 4096;
            data[o + 24..o + 28].copy_from_slice(&(obj_type::BTREE_NODE).to_le_bytes());
            data[o + 28..o + 32].copy_from_slice(&obj_type::FSTREE.to_le_bytes());
            if b % 3 == 0 {
                crate::checksum::set_block_checksum(&mut data[o..o + 4096]);
            }
        }
        let dev = MemoryBlockDevice::new(data);
        let key = Arc::new(XtsKey::new(&[1u8; 32]).unwrap());
        let r = carve(
            &dev,
            4096,
            &CarveOptions {
                first_block: 0,
                block_count: 1 << 40,
                keys: vec![key],
                live_nodes: HashSet::new(),
                should_stop: &|| false,
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(r.blocks_scanned, 40);
        let stopped = carve(
            &dev,
            4096,
            &CarveOptions {
                first_block: 0,
                block_count: 40,
                keys: Vec::new(),
                live_nodes: HashSet::new(),
                should_stop: &|| true,
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert!(stopped.cancelled);
    }
}
