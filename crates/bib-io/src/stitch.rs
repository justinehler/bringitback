//! Interrupted partition move / resize auto-stitcher.
//!
//! When a partition tool (GParted, MiniTool, DiskGenius, ...) moves a partition and is
//! interrupted mid-copy by power loss or a crash, the partition's bytes are split across
//! two physical regions on disk:
//!
//! * **Move Left** (`shifted_start < orig_start`): the tool copies forward from logical
//!   offset `0` up to `pivot_offset`. Logical `[0, pivot_offset)` lives at
//!   `shifted_start + offset`, and `[pivot_offset, total_len)` still lives untouched at
//!   `orig_start + offset`.
//! * **Move Right** (`shifted_start > orig_start`): the tool copies backward from
//!   `total_len` down to `pivot_offset`. Logical `[pivot_offset, total_len)` lives at
//!   `shifted_start + offset`, and `[0, pivot_offset)` still lives untouched at
//!   `orig_start + offset`.
//!
//! Even when the old and new positions overlap (`|shifted_start - orig_start| < total_len`),
//! a duplicate window of width `delta = |shifted_start - orig_start|` immediately adjacent
//! to `pivot_offset` holds identical bytes at `shifted_start + x` and `orig_start + x`,
//! allowing [`detect_interrupted_move`] to pinpoint `pivot_offset` in `O(log N)` reads
//! across any filesystem, then verify structural continuity (NTFS, FAT32, exFAT,
//! ext2/3/4). [`StitchedBlockDevice`] presents the reassembled virtual partition as a
//! read-only [`BlockDevice`].

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::bytes::{le16, le32, le64, slice, sub};
use crate::{BlockDevice, Result};

/// Direction a partition was being moved when the operation was interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveDirection {
    /// Partition was moving toward lower LBAs (`shifted_start < orig_start`), copied
    /// forward from offset `0` up to `pivot_offset`.
    Left,
    /// Partition was moving toward higher LBAs (`shifted_start > orig_start`), copied
    /// backward from `total_len` down to `pivot_offset`.
    Right,
}

/// Geometry of an interrupted partition move reconstructed by [`detect_interrupted_move`]
/// or [`scan_for_interrupted_moves`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StitchLayout {
    /// Original partition start offset on the underlying device, in bytes.
    pub orig_start: u64,
    /// Destination partition start offset on the underlying device, in bytes.
    pub shifted_start: u64,
    /// Logical byte offset within `[0, total_len)` where the copy stopped.
    pub pivot_offset: u64,
    /// Total partition length in bytes.
    pub total_len: u64,
    /// Direction of the interrupted move.
    pub direction: MoveDirection,
    /// Detection confidence in `0.0..=1.0`.
    pub confidence: f32,
    /// Detected filesystem hint (e.g. `"ntfs"`, `"ext4"`, `"fat32"`, `"exfat"`,
    /// `"unknown"`).
    pub fs_hint: String,
}

/// A strictly read-only [`BlockDevice`] that virtually reassembles a partition split by
/// an interrupted move without modifying the underlying media.
#[derive(Debug, Clone)]
pub struct StitchedBlockDevice<D> {
    inner: D,
    layout: StitchLayout,
}

impl<D: BlockDevice> StitchedBlockDevice<D> {
    /// Wraps `inner` with the byte routing described by `layout`.
    pub fn new(inner: D, layout: StitchLayout) -> Self {
        Self { inner, layout }
    }

    /// The stitch layout in use.
    pub fn layout(&self) -> &StitchLayout {
        &self.layout
    }

    /// The underlying block device.
    pub fn inner(&self) -> &D {
        &self.inner
    }

    /// Maps logical `[0, pivot)` and `[pivot, total_len)` to their physical bases.
    fn bases(&self) -> (u64, u64) {
        match self.layout.direction {
            MoveDirection::Left => (self.layout.shifted_start, self.layout.orig_start),
            MoveDirection::Right => (self.layout.orig_start, self.layout.shifted_start),
        }
    }
}

impl<D: BlockDevice> BlockDevice for StitchedBlockDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let total = self.layout.total_len;
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from((buf.len() as u64).min(total - offset)).unwrap_or(buf.len());
        let pivot = self.layout.pivot_offset.min(total);
        let (pre_base, post_base) = self.bases();

        let end = offset + want as u64;
        if end <= pivot {
            let Some(dst) = buf.get_mut(..want) else {
                return Ok(0);
            };
            return self.inner.read_at(pre_base.saturating_add(offset), dst);
        }
        if offset >= pivot {
            let Some(dst) = buf.get_mut(..want) else {
                return Ok(0);
            };
            return self.inner.read_at(post_base.saturating_add(offset), dst);
        }

        // Request straddles `pivot`: split cleanly into two reads.
        let first_len = usize::try_from(pivot - offset).unwrap_or(0);
        let Some(first_buf) = buf.get_mut(..first_len) else {
            return Ok(0);
        };
        let n1 = read_full_at(&self.inner, pre_base.saturating_add(offset), first_buf)?;
        if n1 < first_len {
            return Ok(n1);
        }
        let Some(second_buf) = buf.get_mut(first_len..want) else {
            return Ok(n1);
        };
        let n2 = read_full_at(&self.inner, post_base.saturating_add(pivot), second_buf)?;
        Ok(n1 + n2)
    }

    fn len(&self) -> u64 {
        self.layout.total_len
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

fn read_full_at(dev: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        let n = dev.read_at(offset.saturating_add(done as u64), rest)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

// ------------------------------------------------------------------ filesystem headers

const ALIGN_4K: u64 = 4096;
const SECTOR: u64 = 512;
const MAX_GRID_PROBES: u64 = 4096;

#[derive(Debug, Clone)]
struct FsHeader {
    kind: &'static str,
    declared_len: u64,
    sector_size: u64,
    /// NTFS MFT byte offset within partition, if known.
    mft_offset: Option<u64>,
    /// NTFS MFTMirr byte offset within partition, if known.
    mftmirr_offset: Option<u64>,
    /// FAT32/exFAT backup boot offset within partition, if known.
    backup_boot_offset: Option<u64>,
    /// ext2/3/4 UUID and block-group size in bytes, if known.
    ext_info: Option<ExtInfo>,
}

#[derive(Debug, Clone)]
struct ExtInfo {
    uuid: [u8; 16],
    block_size: u64,
    group_bytes: u64,
    first_data_block: u64,
}

fn read_buf(dev: &dyn BlockDevice, offset: u64, len: usize) -> Option<Vec<u8>> {
    if offset.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut b = vec![0u8; len];
    dev.read_exact_at(offset, &mut b).ok()?;
    Some(b)
}

fn parse_ntfs_boot(sec: &[u8]) -> Option<FsHeader> {
    if sec.len() < 512 {
        return None;
    }
    if sub(sec, 3, 8)? != b"NTFS    " {
        return None;
    }
    if sub(sec, 510, 2)? != [0x55, 0xAA] {
        return None;
    }
    let bps = u64::from(le16(sec, 11));
    if !bps.is_power_of_two() || !(512..=4096).contains(&bps) {
        return None;
    }
    let spc = u64::from(*sec.get(13)?);
    if !spc.is_power_of_two() || spc == 0 || spc > 128 {
        return None;
    }
    let total_sectors = le64(sec, 40);
    if total_sectors < 8 {
        return None;
    }
    let cluster_size = bps.checked_mul(spc)?;
    let declared_len = total_sectors.checked_add(1)?.checked_mul(bps)?;
    let mft_lcn = le64(sec, 48);
    let mftmirr_lcn = le64(sec, 56);
    Some(FsHeader {
        kind: "ntfs",
        declared_len,
        sector_size: bps,
        mft_offset: mft_lcn.checked_mul(cluster_size),
        mftmirr_offset: mftmirr_lcn.checked_mul(cluster_size),
        backup_boot_offset: total_sectors.checked_mul(bps),
        ext_info: None,
    })
}

fn parse_fat32_boot(sec: &[u8]) -> Option<FsHeader> {
    if sec.len() < 512 || sub(sec, 510, 2)? != [0x55, 0xAA] {
        return None;
    }
    if sub(sec, 82, 8)? != b"FAT32   " {
        return None;
    }
    let bps = u64::from(le16(sec, 11));
    if !bps.is_power_of_two() || !(512..=4096).contains(&bps) {
        return None;
    }
    let spc = u64::from(*sec.get(13)?);
    if !spc.is_power_of_two() || spc == 0 {
        return None;
    }
    let total_sectors = u64::from(le32(sec, 32));
    if total_sectors < 64 {
        return None;
    }
    let backup = u64::from(le16(sec, 50));
    let backup_boot_offset = (backup > 0 && backup < 64).then_some(backup * bps);
    Some(FsHeader {
        kind: "fat32",
        declared_len: total_sectors.checked_mul(bps)?,
        sector_size: bps,
        mft_offset: None,
        mftmirr_offset: None,
        backup_boot_offset,
        ext_info: None,
    })
}

fn parse_exfat_boot(sec: &[u8]) -> Option<FsHeader> {
    if sec.len() < 512 || sub(sec, 510, 2)? != [0x55, 0xAA] {
        return None;
    }
    if sub(sec, 3, 8)? != b"EXFAT   " {
        return None;
    }
    let bps_shift = *sec.get(108)?;
    if !(9..=12).contains(&bps_shift) {
        return None;
    }
    let spc_shift = *sec.get(109)?;
    if spc_shift > 25 {
        return None;
    }
    let bps = 1u64 << bps_shift;
    let vol_sectors = le64(sec, 72);
    if vol_sectors < 64 {
        return None;
    }
    Some(FsHeader {
        kind: "exfat",
        declared_len: vol_sectors.checked_mul(bps)?,
        sector_size: bps,
        mft_offset: None,
        mftmirr_offset: None,
        backup_boot_offset: Some(12 * bps),
        ext_info: None,
    })
}

fn parse_ext_superblock(sb: &[u8]) -> Option<FsHeader> {
    if sb.len() < 1024 {
        return None;
    }
    if le16(sb, 0x38) != 0xEF53 {
        return None;
    }
    let log_bs = le32(sb, 0x18);
    if log_bs > 6 {
        return None;
    }
    let block_size = 1024u64 << log_bs;
    let blocks_lo = u64::from(le32(sb, 0x04));
    let feat_incompat = le32(sb, 0x60);
    let blocks_hi = if feat_incompat & 0x80 != 0 {
        u64::from(le32(sb, 0x150))
    } else {
        0
    };
    let blocks_count = blocks_lo | (blocks_hi << 32);
    let blocks_per_group = u64::from(le32(sb, 0x20));
    if blocks_count < 8 || blocks_per_group == 0 {
        return None;
    }
    let feat_compat = le32(sb, 0x5C);
    let kind = if feat_incompat & (0x40 | 0x80 | 0x200) != 0 {
        "ext4"
    } else if feat_compat & 0x04 != 0 {
        "ext3"
    } else {
        "ext2"
    };
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(sub(sb, 0x68, 16)?);
    let first_data_block = u64::from(le32(sb, 0x14));
    Some(FsHeader {
        kind,
        declared_len: blocks_count.checked_mul(block_size)?,
        sector_size: SECTOR,
        mft_offset: None,
        mftmirr_offset: None,
        backup_boot_offset: None,
        ext_info: Some(ExtInfo {
            uuid,
            block_size,
            group_bytes: blocks_per_group.checked_mul(block_size)?,
            first_data_block,
        }),
    })
}

fn probe_fs_header_at(dev: &dyn BlockDevice, start: u64) -> Option<FsHeader> {
    let head = read_buf(dev, start, 2048)?;
    let sec = slice(&head, 0, 512);
    if let Some(h) = parse_ntfs_boot(sec)
        .or_else(|| parse_exfat_boot(sec))
        .or_else(|| parse_fat32_boot(sec))
    {
        return Some(h);
    }
    parse_ext_superblock(slice(&head, 1024, 1024))
}

fn ext_backup_offsets(info: &ExtInfo, total_len: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let base = info.first_data_block.saturating_mul(info.block_size);
    for g in [1u64, 3, 5, 7, 9, 25, 27, 49, 81, 125] {
        let Some(off) = g
            .checked_mul(info.group_bytes)
            .and_then(|x| x.checked_add(base))
        else {
            break;
        };
        if off.saturating_add(1024) <= total_len {
            out.push(off);
        }
    }
    out
}

/// Checks whether a stitched device has coherent filesystem metadata across the split,
/// returning `(fs_hint, bonus_confidence)`.
fn verify_stitched_fs(dev: &dyn BlockDevice, layout: &StitchLayout) -> (String, f32) {
    let stitched = StitchedBlockDevice::new(dev, layout.clone());
    let Some(hdr) = probe_fs_header_at(&stitched, 0) else {
        return ("unknown".into(), 0.0);
    };
    let mut bonus = 0.15f32;

    match hdr.kind {
        "ntfs" => {
            // Check backup boot sector at end of partition (lives on the opposite side of
            // the pivot from the primary boot sector!).
            let bps = hdr.sector_size as usize;
            let primary = read_buf(&stitched, 0, bps);
            let backup_candidates = [
                hdr.backup_boot_offset,
                layout.total_len.checked_sub(hdr.sector_size),
            ];
            let mut backup_ok = false;
            if let Some(prim) = &primary {
                for cand in backup_candidates.into_iter().flatten() {
                    if let Some(bak) = read_buf(&stitched, cand, bps) {
                        if bak == *prim {
                            backup_ok = true;
                            break;
                        }
                    }
                }
            }
            if backup_ok {
                bonus += 0.18;
            }
            // Check $MFT FILE signature through the stitched view.
            if let Some(mft_off) = hdr.mft_offset {
                if let Some(rec) = read_buf(&stitched, mft_off, 1024) {
                    if rec.starts_with(b"FILE") {
                        bonus += 0.12;
                    }
                }
            }
            if let Some(mirr_off) = hdr.mftmirr_offset {
                if let Some(rec) = read_buf(&stitched, mirr_off, 1024) {
                    if rec.starts_with(b"FILE") {
                        bonus += 0.05;
                    }
                }
            }
        }
        "ext2" | "ext3" | "ext4" => {
            if let Some(info) = &hdr.ext_info {
                let mut matched_backups = 0u32;
                let mut post_pivot_backup = false;
                for off in ext_backup_offsets(info, layout.total_len) {
                    if let Some(sb) = read_buf(&stitched, off, 1024) {
                        if let Some(bh) = parse_ext_superblock(&sb) {
                            if bh.ext_info.as_ref().is_some_and(|b| b.uuid == info.uuid) {
                                matched_backups += 1;
                                if off >= layout.pivot_offset {
                                    post_pivot_backup = true;
                                }
                            }
                        }
                    }
                }
                if matched_backups > 0 {
                    bonus += 0.18;
                }
                if post_pivot_backup {
                    bonus += 0.12;
                }
            }
        }
        "fat32" | "exfat" => {
            let bps = hdr.sector_size as usize;
            if let (Some(prim), Some(bak_off)) =
                (read_buf(&stitched, 0, bps), hdr.backup_boot_offset)
            {
                if let Some(bak) = read_buf(&stitched, bak_off, bps) {
                    if bak == prim {
                        bonus += 0.18;
                    }
                }
            }
            if hdr.kind == "fat32" {
                if let Some(prim) = read_buf(&stitched, 0, 512) {
                    let rsvd = u64::from(le16(&prim, 14));
                    if let Some(fat) = read_buf(&stitched, rsvd * hdr.sector_size, 4) {
                        if fat.first() == prim.get(21) && fat.get(1) == Some(&0xFF) {
                            bonus += 0.08;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    (hdr.kind.to_string(), bonus)
}

// ------------------------------------------------------------------ pivot binary search

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockCmp {
    /// Both sides match and contain non-uniform (non-zero, non-0xFF) data.
    IdenticalData,
    /// Both sides match but are all-zero or all-0xFF (ambiguous free space).
    IdenticalUniform,
    /// Sides differ.
    Different,
    /// Could not read one of the sides.
    Error,
}

fn is_uniform(b: &[u8]) -> bool {
    let Some(&first) = b.first() else {
        return true;
    };
    (first == 0x00 || first == 0xFF) && b.iter().all(|&x| x == first)
}

fn compare_at(
    dev: &dyn BlockDevice,
    orig_start: u64,
    shifted_start: u64,
    x: u64,
    len: usize,
) -> BlockCmp {
    let Some(a) = read_buf(dev, shifted_start.saturating_add(x), len) else {
        return BlockCmp::Error;
    };
    let Some(b) = read_buf(dev, orig_start.saturating_add(x), len) else {
        return BlockCmp::Error;
    };
    if a != b {
        BlockCmp::Different
    } else if is_uniform(&a) {
        BlockCmp::IdenticalUniform
    } else {
        BlockCmp::IdenticalData
    }
}

fn align_down(v: u64, a: u64) -> u64 {
    v - v % a
}

/// Probes `dev` for a non-uniform matching block inside the duplicate zone of an
/// interrupted move between `candidate_orig_start` and `candidate_shifted_start`.
fn find_duplicate_zone_hit(
    dev: &dyn BlockDevice,
    orig_start: u64,
    shifted_start: u64,
    total_len: u64,
    dir: MoveDirection,
    delta: u64,
) -> Option<u64> {
    let unit = if total_len >= 2 * ALIGN_4K {
        ALIGN_4K
    } else {
        SECTOR
    };
    let max_x = align_down(total_len.saturating_sub(unit), unit);

    let mut probes: Vec<u64> = Vec::new();
    // Always check near the start (catches small Left pivots) and tail (catches near-end
    // Right pivots).
    for &p in &[0u64, unit, unit * 4, 65_536, 1 << 20] {
        if p <= max_x {
            probes.push(align_down(p, unit));
        }
    }
    for &back in &[0u64, unit, unit * 4, 65_536] {
        if let Some(p) = max_x.checked_sub(back) {
            probes.push(align_down(p, unit));
        }
    }

    // Coarse grid with step <= delta / 2 (so any duplicate window of width `delta` is hit),
    // capped at MAX_GRID_PROBES reads.
    let raw_step = (delta / 2).max(unit);
    let min_step_for_budget = (total_len / MAX_GRID_PROBES).max(unit);
    let step = align_down(raw_step.max(min_step_for_budget), unit).max(unit);

    let mut cur = 0u64;
    while cur <= max_x {
        probes.push(cur);
        match cur.checked_add(step) {
            Some(next) if next > cur => cur = next,
            _ => break,
        }
    }

    probes.sort_unstable();
    probes.dedup();

    // For Left moves, the duplicate zone is [P - delta, P), so the LARGEST hit is closest
    // to P (and within < delta of P). For Right moves, the duplicate zone is [P, P + delta),
    // so the SMALLEST hit is closest to P.
    let mut best: Option<u64> = None;
    for x in probes {
        let len = usize::try_from(unit.min(total_len - x)).unwrap_or(unit as usize);
        if compare_at(dev, orig_start, shifted_start, x, len) == BlockCmp::IdenticalData {
            best = Some(match (best, dir) {
                (None, _) => x,
                (Some(prev), MoveDirection::Left) => prev.max(x),
                (Some(prev), MoveDirection::Right) => prev.min(x),
            });
        }
    }
    best
}

/// Refines a coarse boundary `[lo, hi]` down to `SECTOR` (512-byte) granularity.
///
/// Scans linearly over the small refined window (at most 16 sectors) so identical zero
/// sectors inside the pivot block cannot mislead a binary search.
fn refine_sector(
    dev: &dyn BlockDevice,
    orig_start: u64,
    shifted_start: u64,
    total_len: u64,
    dir: MoveDirection,
    lo: u64,
    hi: u64,
) -> u64 {
    let lo_s = lo / SECTOR;
    let hi_s = hi.min(total_len) / SECTOR;
    match dir {
        MoveDirection::Left => {
            for s in lo_s..hi_s {
                let x = s * SECTOR;
                let len = usize::try_from(SECTOR.min(total_len - x)).unwrap_or(SECTOR as usize);
                if compare_at(dev, orig_start, shifted_start, x, len) == BlockCmp::Different {
                    return x;
                }
            }
            hi_s * SECTOR
        }
        MoveDirection::Right => {
            for s in (lo_s..hi_s).rev() {
                let x = s * SECTOR;
                let len = usize::try_from(SECTOR.min(total_len - x)).unwrap_or(SECTOR as usize);
                if compare_at(dev, orig_start, shifted_start, x, len) == BlockCmp::Different {
                    return (s + 1) * SECTOR;
                }
            }
            lo_s * SECTOR
        }
    }
}

/// Detects whether `[candidate_orig_start, candidate_orig_start + total_len)` was being
/// moved to `[candidate_shifted_start, candidate_shifted_start + total_len)` and
/// interrupted mid-copy.
///
/// Works for both overlapping (`|shifted - orig| < total_len`) and non-overlapping moves
/// in either direction ([`MoveDirection::Left`] or [`MoveDirection::Right`]), using an
/// `O(log N)` binary search over the duplicate copy window followed by filesystem
/// continuity checks (NTFS, FAT32, exFAT, ext2/3/4).
pub fn detect_interrupted_move(
    dev: &dyn BlockDevice,
    candidate_orig_start: u64,
    candidate_shifted_start: u64,
    total_len: u64,
) -> Option<StitchLayout> {
    if candidate_orig_start == candidate_shifted_start || total_len < 2 * SECTOR {
        return None;
    }
    let dev_len = dev.len();
    if candidate_orig_start.checked_add(total_len)? > dev_len
        || candidate_shifted_start.checked_add(total_len)? > dev_len
    {
        return None;
    }

    let (direction, delta) = if candidate_shifted_start < candidate_orig_start {
        (
            MoveDirection::Left,
            candidate_orig_start - candidate_shifted_start,
        )
    } else {
        (
            MoveDirection::Right,
            candidate_shifted_start - candidate_orig_start,
        )
    };

    let unit = if total_len >= 2 * ALIGN_4K {
        ALIGN_4K
    } else {
        SECTOR
    };
    let x_hit = find_duplicate_zone_hit(
        dev,
        candidate_orig_start,
        candidate_shifted_start,
        total_len,
        direction,
        delta,
    )?;

    let pivot = match direction {
        MoveDirection::Left => {
            // Duplicate zone is [P - delta, P). `x_hit` is inside it, so P lies in
            // (x_hit, min(x_hit + delta + unit, total_len)].
            let total_blocks = total_len / unit;
            let mut lo_blk = x_hit / unit;
            let max_hi = (x_hit.saturating_add(delta).saturating_add(unit)).min(total_len) / unit;
            let mut hi_blk = max_hi.min(total_blocks);

            // Confirm that there is actually a diverging block at or before `hi_blk`
            // (otherwise the entire region is identical and not an interrupted move).
            let has_divergence = (hi_blk < total_blocks
                && compare_at(
                    dev,
                    candidate_orig_start,
                    candidate_shifted_start,
                    hi_blk * unit,
                    unit as usize,
                ) == BlockCmp::Different)
                || (total_blocks > lo_blk + 1
                    && compare_at(
                        dev,
                        candidate_orig_start,
                        candidate_shifted_start,
                        (total_blocks - 1) * unit,
                        unit as usize,
                    ) == BlockCmp::Different);
            if !has_divergence {
                // Check a few points after hi_blk up to total_len in case hi_blk landed in
                // a zero stretch.
                let mut found_diff = false;
                for step in 0..8u64 {
                    let b = hi_blk.saturating_add(step);
                    if b >= total_blocks {
                        break;
                    }
                    if compare_at(
                        dev,
                        candidate_orig_start,
                        candidate_shifted_start,
                        b * unit,
                        unit as usize,
                    ) == BlockCmp::Different
                    {
                        hi_blk = b;
                        found_diff = true;
                        break;
                    }
                }
                if !found_diff {
                    return None;
                }
            }

            while lo_blk + 1 < hi_blk {
                let mid = lo_blk + (hi_blk - lo_blk) / 2;
                let cmp = compare_at(
                    dev,
                    candidate_orig_start,
                    candidate_shifted_start,
                    mid * unit,
                    unit as usize,
                );
                match cmp {
                    BlockCmp::Different => hi_blk = mid,
                    BlockCmp::IdenticalData => lo_blk = mid,
                    BlockCmp::IdenticalUniform => {
                        // Look ahead slightly to see if real data still matches past this
                        // zero run.
                        let mut resolved = None;
                        for probe in [1u64, 2, 4, 8] {
                            let p = mid.saturating_add(probe);
                            if p >= hi_blk {
                                break;
                            }
                            match compare_at(
                                dev,
                                candidate_orig_start,
                                candidate_shifted_start,
                                p * unit,
                                unit as usize,
                            ) {
                                BlockCmp::IdenticalData => {
                                    resolved = Some(true);
                                    break;
                                }
                                BlockCmp::Different => {
                                    resolved = Some(false);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        if resolved == Some(false) {
                            hi_blk = mid;
                        } else {
                            lo_blk = mid;
                        }
                    }
                    BlockCmp::Error => return None,
                }
            }
            refine_sector(
                dev,
                candidate_orig_start,
                candidate_shifted_start,
                total_len,
                MoveDirection::Left,
                lo_blk * unit,
                hi_blk.saturating_add(1).saturating_mul(unit).min(total_len),
            )
        }
        MoveDirection::Right => {
            // Duplicate zone is [P, min(P + delta, total_len)). `x_hit` is inside it, so
            // P lies in [x_hit.saturating_sub(delta), x_hit].
            let mut hi_blk = x_hit / unit;
            let min_lo = x_hit.saturating_sub(delta).saturating_sub(unit) / unit;
            let mut lo_blk = min_lo;

            // Confirm there is a diverging block at or before `lo_blk` (if block 0 also
            // matches, the move may already be complete or identical).
            let lo_cmp = compare_at(
                dev,
                candidate_orig_start,
                candidate_shifted_start,
                lo_blk * unit,
                unit as usize,
            );
            if lo_cmp != BlockCmp::Different {
                if lo_blk == 0 {
                    // Check if block 0 is uniform while something before hi_blk differs.
                    let mut found_diff = None;
                    for step in 0..8u64 {
                        let b = step;
                        if b >= hi_blk {
                            break;
                        }
                        if compare_at(
                            dev,
                            candidate_orig_start,
                            candidate_shifted_start,
                            b * unit,
                            unit as usize,
                        ) == BlockCmp::Different
                        {
                            found_diff = Some(b);
                            break;
                        }
                    }
                    lo_blk = found_diff?;
                } else {
                    let mut found_diff = None;
                    for step in 1..=8u64 {
                        let Some(b) = lo_blk.checked_sub(step) else {
                            break;
                        };
                        if compare_at(
                            dev,
                            candidate_orig_start,
                            candidate_shifted_start,
                            b * unit,
                            unit as usize,
                        ) == BlockCmp::Different
                        {
                            found_diff = Some(b);
                            break;
                        }
                    }
                    lo_blk = found_diff?;
                }
            }

            while lo_blk + 1 < hi_blk {
                let mid = lo_blk + (hi_blk - lo_blk) / 2;
                let cmp = compare_at(
                    dev,
                    candidate_orig_start,
                    candidate_shifted_start,
                    mid * unit,
                    unit as usize,
                );
                match cmp {
                    BlockCmp::Different => lo_blk = mid,
                    BlockCmp::IdenticalData => hi_blk = mid,
                    BlockCmp::IdenticalUniform => {
                        let mut resolved = None;
                        for probe in [1u64, 2, 4, 8] {
                            let Some(p) = mid.checked_sub(probe) else {
                                break;
                            };
                            if p <= lo_blk {
                                break;
                            }
                            match compare_at(
                                dev,
                                candidate_orig_start,
                                candidate_shifted_start,
                                p * unit,
                                unit as usize,
                            ) {
                                BlockCmp::IdenticalData => {
                                    resolved = Some(true);
                                    break;
                                }
                                BlockCmp::Different => {
                                    resolved = Some(false);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        if resolved == Some(false) {
                            lo_blk = mid;
                        } else {
                            hi_blk = mid;
                        }
                    }
                    BlockCmp::Error => return None,
                }
            }
            refine_sector(
                dev,
                candidate_orig_start,
                candidate_shifted_start,
                total_len,
                MoveDirection::Right,
                lo_blk * unit,
                hi_blk * unit,
            )
        }
    };

    if pivot == 0 || pivot >= total_len {
        return None;
    }

    // Verify sharp transition across `pivot` by sampling a few sectors on each side.
    let (match_side, diff_side) = match direction {
        MoveDirection::Left => (
            pivot.saturating_sub(SECTOR),
            pivot.min(total_len.saturating_sub(SECTOR)),
        ),
        MoveDirection::Right => (pivot, pivot.saturating_sub(SECTOR)),
    };
    let match_ok = matches!(
        compare_at(
            dev,
            candidate_orig_start,
            candidate_shifted_start,
            match_side,
            SECTOR as usize,
        ),
        BlockCmp::IdenticalData | BlockCmp::IdenticalUniform
    );
    let diff_ok = compare_at(
        dev,
        candidate_orig_start,
        candidate_shifted_start,
        diff_side,
        SECTOR as usize,
    ) == BlockCmp::Different;
    if !match_ok || !diff_ok {
        return None;
    }

    // Score base confidence from the verified duplicate zone width + transition.
    let expected_dup_width = match direction {
        MoveDirection::Left => pivot.min(delta),
        MoveDirection::Right => (total_len - pivot).min(delta),
    };
    let mut dup_samples = 0u32;
    let mut dup_hits = 0u32;
    let dup_start = match direction {
        MoveDirection::Left => pivot - expected_dup_width,
        MoveDirection::Right => pivot,
    };
    for i in 0..8u64 {
        let off = dup_start + (expected_dup_width * i) / 8;
        if off + SECTOR <= total_len {
            dup_samples += 1;
            if matches!(
                compare_at(
                    dev,
                    candidate_orig_start,
                    candidate_shifted_start,
                    off,
                    SECTOR as usize,
                ),
                BlockCmp::IdenticalData | BlockCmp::IdenticalUniform
            ) {
                dup_hits += 1;
            }
        }
    }
    if dup_samples == 0 || dup_hits * 4 < dup_samples * 3 {
        return None;
    }

    let base_conf = 0.55 + 0.10 * (dup_hits as f32 / dup_samples as f32);
    let mut layout = StitchLayout {
        orig_start: candidate_orig_start,
        shifted_start: candidate_shifted_start,
        pivot_offset: pivot,
        total_len,
        direction,
        confidence: base_conf,
        fs_hint: "unknown".into(),
    };

    let (fs_hint, fs_bonus) = verify_stitched_fs(dev, &layout);
    layout.fs_hint = fs_hint;
    layout.confidence = (base_conf + fs_bonus).min(0.99);
    Some(layout)
}

// ------------------------------------------------------------------ full-disk scanner

/// Extracts `(start_bytes, len_bytes)` candidates from an MBR or GPT partition table, if
/// present on `dev`.
fn partition_table_candidates(dev: &dyn BlockDevice) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(mbr) = read_buf(dev, 0, 512) else {
        return out;
    };
    if sub(&mbr, 510, 2) == Some(&[0x55, 0xAA]) {
        for i in 0..4 {
            let off = 446 + i * 16;
            let ptype = mbr.get(off + 4).copied().unwrap_or(0);
            if ptype == 0 || ptype == 0xEE {
                continue;
            }
            let start = u64::from(le32(&mbr, off + 8)) * SECTOR;
            let len = u64::from(le32(&mbr, off + 12)) * SECTOR;
            if len >= 2 * SECTOR && start.saturating_add(len) <= dev.len() {
                out.push((start, len));
            }
        }
    }
    // Check GPT header at LBA 1 (512 bytes).
    if let Some(gpt) = read_buf(dev, 512, 512) {
        if gpt.starts_with(b"EFI PART") {
            let entries_lba = le64(&gpt, 72);
            let num_entries = le32(&gpt, 80).min(128) as usize;
            let entry_size = le32(&gpt, 84) as usize;
            if (128..=512).contains(&entry_size) {
                let table_bytes = num_entries * entry_size;
                if let Some(table_off) = entries_lba.checked_mul(SECTOR) {
                    if let Some(tbl) = read_buf(dev, table_off, table_bytes) {
                        for i in 0..num_entries {
                            let e = slice(&tbl, i * entry_size, entry_size);
                            let type_guid = slice(e, 0, 16);
                            if type_guid.iter().all(|&b| b == 0) {
                                continue;
                            }
                            let first_lba = le64(e, 32);
                            let last_lba = le64(e, 40);
                            if last_lba > first_lba {
                                let Some(start) = first_lba.checked_mul(SECTOR) else {
                                    continue;
                                };
                                let Some(len) = last_lba
                                    .checked_sub(first_lba)
                                    .and_then(|d| d.checked_add(1))
                                    .and_then(|sectors| sectors.checked_mul(SECTOR))
                                else {
                                    continue;
                                };
                                if start.checked_add(len).is_some_and(|end| end <= dev.len()) {
                                    out.push((start, len));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Scans `dev` for filesystem headers, backup boot sectors, backup superblocks, and
/// partition table entries that indicate an interrupted partition move, returning all
/// detected [`StitchLayout`]s sorted by descending confidence.
pub fn scan_for_interrupted_moves(dev: &dyn BlockDevice) -> Vec<StitchLayout> {
    let dev_len = dev.len();
    if dev_len < 4 * SECTOR {
        return Vec::new();
    }

    // Choose an adaptive scan stride so small test disks are scanned finely and multi-TB
    // disks stay bounded to <= 65,536 probes.
    let stride: u64 = if dev_len <= 4 << 20 {
        ALIGN_4K
    } else if dev_len <= 64 << 20 {
        64 << 10
    } else {
        (1u64 << 20).max(align_down(dev_len / 65_536, 1 << 20))
    };

    let part_entries = partition_table_candidates(dev);

    // Collect candidate offsets to probe for filesystem headers.
    let mut scan_offsets: Vec<u64> = Vec::new();
    let mut pos = 0u64;
    while pos + 2048 <= dev_len {
        scan_offsets.push(pos);
        match pos.checked_add(stride) {
            Some(next) if next > pos => pos = next,
            _ => break,
        }
    }
    for &(start, _) in &part_entries {
        scan_offsets.push(start);
    }
    scan_offsets.sort_unstable();
    scan_offsets.dedup();

    let mut found_headers: Vec<(u64, FsHeader)> = Vec::new();
    let mut ntfs_backups: Vec<(u64, FsHeader)> = Vec::new();
    let mut ext_superblocks: Vec<(u64, FsHeader)> = Vec::new();

    for &off in &scan_offsets {
        if let Some(hdr) = probe_fs_header_at(dev, off) {
            if hdr.kind == "ext2" || hdr.kind == "ext3" || hdr.kind == "ext4" {
                ext_superblocks.push((off, hdr.clone()));
            }
            found_headers.push((off, hdr));
        }
        // Also inspect the last 512 bytes before `off` (in case a backup NTFS boot sector
        // sits at `orig_end - 512` where `orig_end` is aligned to `stride`).
        if off >= SECTOR {
            if let Some(sec) = read_buf(dev, off - SECTOR, 512) {
                if let Some(hdr) = parse_ntfs_boot(&sec) {
                    ntfs_backups.push((off - SECTOR, hdr));
                }
            }
        }
    }
    // Also check the very last sector of the device for an NTFS backup boot sector.
    if dev_len >= SECTOR {
        if let Some(sec) = read_buf(dev, dev_len - SECTOR, 512) {
            if let Some(hdr) = parse_ntfs_boot(&sec) {
                ntfs_backups.push((dev_len - SECTOR, hdr));
            }
        }
    }

    // Build candidate (orig_start, shifted_start, total_len) triples.
    let mut candidates: Vec<(u64, u64, u64)> = Vec::new();

    // 1. NTFS primary boot sector paired with an NTFS backup boot sector at a shifted end!
    for (start, hdr) in &found_headers {
        if hdr.kind != "ntfs" {
            continue;
        }
        for (bak_off, bak_hdr) in &ntfs_backups {
            if bak_hdr.declared_len != hdr.declared_len {
                continue;
            }
            let Some(implied_start) = bak_off
                .checked_add(bak_hdr.sector_size)
                .and_then(|end| end.checked_sub(bak_hdr.declared_len))
            else {
                continue;
            };
            if implied_start != *start {
                // Primary boot at `start` and backup boot implying `implied_start`:
                // when `start < implied_start`, the on-disk layout is valid for BOTH an
                // interrupted Left move (`implied_start -> start`) and an interrupted
                // Right move (`start -> implied_start`); both reconstruct the exact
                // original partition.
                candidates.push((implied_start, *start, hdr.declared_len));
                candidates.push((*start, implied_start, hdr.declared_len));
            }
        }
    }

    // 2. Duplicate headers of the same filesystem & size at two distinct offsets.
    for i in 0..found_headers.len() {
        let Some((off_a, hdr_a)) = found_headers.get(i) else {
            continue;
        };
        for (off_b, hdr_b) in found_headers.iter().skip(i + 1) {
            if hdr_a.kind == hdr_b.kind && hdr_a.declared_len == hdr_b.declared_len {
                candidates.push((*off_b, *off_a, hdr_a.declared_len));
                candidates.push((*off_a, *off_b, hdr_a.declared_len));
            }
        }
    }

    // 3. ext2/3/4 primary superblock at `off` matched against a backup superblock at a
    //    shifted group boundary (probe at `scan_offsets` + known group offsets!).
    for (sb_off, hdr) in &ext_superblocks {
        let Some(info) = &hdr.ext_info else {
            continue;
        };
        // Check other found ext superblocks with the same UUID (handles both primary
        // duplicates and backup superblocks sitting on aligned boundaries).
        for &(other_off, ref other_hdr) in &ext_superblocks {
            if other_off == *sb_off {
                continue;
            }
            if other_hdr
                .ext_info
                .as_ref()
                .is_some_and(|o| o.uuid == info.uuid)
            {
                candidates.push((other_off, *sb_off, hdr.declared_len));
                candidates.push((*sb_off, other_off, hdr.declared_len));
            }
        }
        // Also check raw block-group backup superblocks at `stride`-aligned offsets.
        for &probe_off in &scan_offsets {
            if probe_off == *sb_off {
                continue;
            }
            if let Some(raw_sb) = read_buf(dev, probe_off, 1024) {
                if let Some(bh) = parse_ext_superblock(&raw_sb) {
                    if bh.ext_info.as_ref().is_some_and(|b| b.uuid == info.uuid) {
                        for group_off in ext_backup_offsets(info, hdr.declared_len) {
                            if let Some(implied_start) = probe_off.checked_sub(group_off) {
                                if implied_start != *sb_off {
                                    candidates.push((implied_start, *sb_off, hdr.declared_len));
                                    candidates.push((*sb_off, implied_start, hdr.declared_len));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Partition table entries paired with any discovered FS header of matching length.
    for &(p_start, p_len) in &part_entries {
        for (h_start, hdr) in &found_headers {
            if *h_start != p_start && hdr.declared_len == p_len {
                candidates.push((p_start, *h_start, p_len));
                candidates.push((*h_start, p_start, p_len));
            }
        }
    }

    let mut seen: HashSet<(u64, u64, u64)> = HashSet::new();
    let mut results: Vec<StitchLayout> = Vec::new();
    for (orig, shifted, len) in candidates {
        if !seen.insert((orig, shifted, len)) {
            continue;
        }
        if let Some(layout) = detect_interrupted_move(dev, orig, shifted, len) {
            results.push(layout);
        }
    }

    results.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    results
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::MemoryBlockDevice;

    /// Generates high-entropy deterministic partition bytes (unique per 512 B sector).
    fn synth_partition(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = vec![0u8; len];
        for (i, b) in out.iter_mut().enumerate() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = ((x as u8) ^ ((i / 512) as u8)) | 1;
        }
        out
    }

    /// Stamps a valid NTFS boot sector, backup boot sector, and $MFT FILE record into `part`.
    fn stamp_ntfs(part: &mut [u8], mft_cluster: u64) {
        let bps = 512usize;
        let spc = 8usize; // 4 KiB clusters
        let total_sectors = (part.len() / bps) as u64 - 1;
        let mut boot = vec![0u8; 512];
        boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        boot[13] = spc as u8;
        boot[40..48].copy_from_slice(&total_sectors.to_le_bytes());
        boot[48..56].copy_from_slice(&mft_cluster.to_le_bytes());
        boot[56..64].copy_from_slice(&(mft_cluster + 1).to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        part[..512].copy_from_slice(&boot);
        let bak_off = part.len() - 512;
        part[bak_off..bak_off + 512].copy_from_slice(&boot);
        let mft_off = (mft_cluster as usize) * bps * spc;
        part[mft_off..mft_off + 4].copy_from_slice(b"FILE");
        let mirr_off = ((mft_cluster + 1) as usize) * bps * spc;
        part[mirr_off..mirr_off + 4].copy_from_slice(b"FILE");
    }

    /// Stamps a valid ext4 primary superblock and group-1 backup superblock into `part`.
    fn stamp_ext4(part: &mut [u8], group_blocks: u32) {
        let block_size = 4096usize;
        let blocks_count = (part.len() / block_size) as u32;
        let mut sb = vec![0u8; 1024];
        sb[0x04..0x08].copy_from_slice(&blocks_count.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // first_data_block = 0
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 1024 << 2 = 4096
        sb[0x20..0x24].copy_from_slice(&group_blocks.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x5C..0x60].copy_from_slice(&0x04u32.to_le_bytes()); // has_journal
        sb[0x60..0x64].copy_from_slice(&0x40u32.to_le_bytes()); // extents (ext4)
        sb[0x68..0x78].copy_from_slice(b"EXT4-STITCH-UUID");
        part[1024..2048].copy_from_slice(&sb);
        let g1_off = (group_blocks as usize) * block_size;
        part[g1_off..g1_off + 1024].copy_from_slice(&sb);
    }

    /// Stamps a valid FAT32 boot sector, backup boot sector (sector 6), and FAT header.
    fn stamp_fat32(part: &mut [u8]) {
        let bps = 512usize;
        let total_sectors = (part.len() / bps) as u32;
        let mut boot = vec![0u8; 512];
        boot[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        boot[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        boot[13] = 8;
        boot[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved sectors
        boot[21] = 0xF8; // media descriptor
        boot[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        boot[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup boot sector
        boot[82..90].copy_from_slice(b"FAT32   ");
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        part[..512].copy_from_slice(&boot);
        part[6 * 512..7 * 512].copy_from_slice(&boot);
        part[32 * 512..32 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);
    }

    /// Simulates a GParted-style interrupted move on a raw disk buffer.
    fn simulate_interrupted_move(
        disk_len: usize,
        orig_start: usize,
        shifted_start: usize,
        part: &[u8],
        pivot: usize,
    ) -> MemoryBlockDevice {
        // Fill background disk with distinct non-zero noise so stale bytes differ.
        let mut disk = synth_partition(disk_len, 0xCAFE_BABE);
        disk[orig_start..orig_start + part.len()].copy_from_slice(part);
        let chunk = 4096usize;
        if shifted_start < orig_start {
            // Left move: copy forward from 0 up to `pivot`.
            let mut off = 0usize;
            while off < pivot {
                let n = chunk.min(pivot - off);
                let tmp = disk[orig_start + off..orig_start + off + n].to_vec();
                disk[shifted_start + off..shifted_start + off + n].copy_from_slice(&tmp);
                off += n;
            }
        } else {
            // Right move: copy backward from `part.len()` down to `pivot`.
            let mut end = part.len();
            while end > pivot {
                let start = end.saturating_sub(chunk).max(pivot);
                let tmp = disk[orig_start + start..orig_start + end].to_vec();
                disk[shifted_start + start..shifted_start + end].copy_from_slice(&tmp);
                end = start;
            }
        }
        MemoryBlockDevice::new(disk)
    }

    fn assert_stitched_exact(dev: &dyn BlockDevice, layout: StitchLayout, expected: &[u8]) {
        let stitched = StitchedBlockDevice::new(dev, layout.clone());
        assert_eq!(stitched.len(), expected.len() as u64);

        // Full read.
        let mut full = vec![0u8; expected.len()];
        stitched.read_exact_at(0, &mut full).unwrap();
        assert_eq!(full, expected);

        // Straddling reads directly across `pivot_offset` at unaligned offsets.
        let p = layout.pivot_offset as usize;
        for (off, len) in [
            (p.saturating_sub(1), 2),
            (p.saturating_sub(777), 1554),
            (p.saturating_sub(4096), 8192),
            (0, expected.len().min(65_536)),
        ] {
            let mut buf = vec![0u8; len];
            let got = stitched.read_at(off as u64, &mut buf).unwrap();
            assert_eq!(buf[..got], expected[off..off + got]);
        }
    }

    #[test]
    fn overlapping_left_move_ntfs_detect_and_scan() {
        let part_len = 512 * 1024; // 512 KiB
        let mut part = synth_partition(part_len, 101);
        // Place $MFT past the pivot so both sides are exercised!
        stamp_ntfs(&mut part, 90);
        let orig = 192 * 1024;
        let shifted = 64 * 1024; // delta = 128 KiB < part_len (OVERLAPPING!)
        let pivot = 300 * 1024; // > delta, so orig[0..pivot-delta) is OVERWRITTEN!

        let disk = simulate_interrupted_move(1024 * 1024, orig, shifted, &part, pivot);
        let layout =
            detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64).unwrap();
        assert_eq!(layout.direction, MoveDirection::Left);
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_eq!(layout.fs_hint, "ntfs");
        assert!(layout.confidence >= 0.85, "conf={}", layout.confidence);
        assert_stitched_exact(&disk, layout.clone(), &part);

        // Auto-scanner finds it without any candidate offsets!
        let scanned = scan_for_interrupted_moves(&disk);
        assert!(
            scanned.iter().any(|l| l.orig_start == orig as u64
                && l.shifted_start == shifted as u64
                && l.pivot_offset == pivot as u64),
            "scanned={scanned:?}"
        );
    }

    #[test]
    fn non_overlapping_left_move_ext4_detect_and_scan() {
        let part_len = 256 * 1024; // 256 KiB (64 x 4 KiB blocks)
        let mut part = synth_partition(part_len, 202);
        // Group 1 backup superblock at block 48 (192 KiB), well past pivot (100 KiB).
        stamp_ext4(&mut part, 48);
        let orig = 512 * 1024;
        let shifted = 64 * 1024; // delta = 448 KiB > part_len (NON-OVERLAPPING!)
        let pivot = 100 * 1024;

        let disk = simulate_interrupted_move(1024 * 1024, orig, shifted, &part, pivot);
        let layout =
            detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64).unwrap();
        assert_eq!(layout.direction, MoveDirection::Left);
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_eq!(layout.fs_hint, "ext4");
        assert!(layout.confidence >= 0.85, "conf={}", layout.confidence);
        assert_stitched_exact(&disk, layout, &part);

        let scanned = scan_for_interrupted_moves(&disk);
        assert!(
            scanned.iter().any(|l| l.orig_start == orig as u64
                && l.shifted_start == shifted as u64
                && l.pivot_offset == pivot as u64
                && l.fs_hint == "ext4"),
            "scanned={scanned:?}"
        );
    }

    #[test]
    fn overlapping_right_move_ntfs_detect_and_scan() {
        let part_len = 512 * 1024;
        let mut part = synth_partition(part_len, 303);
        stamp_ntfs(&mut part, 16);
        let orig = 64 * 1024;
        let shifted = 192 * 1024; // delta = 128 KiB < part_len (OVERLAPPING Right!)
        let pivot = 160 * 1024; // tail [pivot..part_len) copied backward, overwriting orig[pivot+delta..]

        let disk = simulate_interrupted_move(1024 * 1024, orig, shifted, &part, pivot);
        let layout =
            detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64).unwrap();
        assert_eq!(layout.direction, MoveDirection::Right);
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_eq!(layout.fs_hint, "ntfs");
        assert!(layout.confidence >= 0.85, "conf={}", layout.confidence);
        assert_stitched_exact(&disk, layout, &part);

        let scanned = scan_for_interrupted_moves(&disk);
        assert!(
            scanned.iter().any(|l| l.orig_start == orig as u64
                && l.shifted_start == shifted as u64
                && l.pivot_offset == pivot as u64
                && l.direction == MoveDirection::Right),
            "scanned={scanned:?}"
        );
    }

    #[test]
    fn non_overlapping_right_move_fat32_and_unknown_fs() {
        let part_len = 256 * 1024;
        let mut part = synth_partition(part_len, 404);
        stamp_fat32(&mut part);
        let orig = 64 * 1024;
        let shifted = 512 * 1024; // NON-OVERLAPPING Right
        let pivot = 148 * 1024;

        let disk = simulate_interrupted_move(1024 * 1024, orig, shifted, &part, pivot);
        let layout =
            detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64).unwrap();
        assert_eq!(layout.direction, MoveDirection::Right);
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_eq!(layout.fs_hint, "fat32");
        assert_stitched_exact(&disk, layout, &part);

        // Unknown / encrypted filesystem still stitches purely via duplicate-zone math!
        let opaque = synth_partition(part_len, 505);
        let opaque_disk = simulate_interrupted_move(1024 * 1024, orig, shifted, &opaque, pivot);
        let layout =
            detect_interrupted_move(&opaque_disk, orig as u64, shifted as u64, part_len as u64)
                .unwrap();
        assert_eq!(layout.direction, MoveDirection::Right);
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_eq!(layout.fs_hint, "unknown");
        assert_stitched_exact(&opaque_disk, layout, &opaque);
    }

    #[test]
    fn clean_disk_and_completed_move_do_not_false_positive() {
        let random_disk = MemoryBlockDevice::new(synth_partition(512 * 1024, 999));
        assert!(detect_interrupted_move(&random_disk, 65_536, 131_072, 131_072).is_none());
        assert!(scan_for_interrupted_moves(&random_disk).is_empty());

        // All-zero disk never false-positives.
        let zeros = MemoryBlockDevice::new(vec![0u8; 512 * 1024]);
        assert!(detect_interrupted_move(&zeros, 65_536, 131_072, 131_072).is_none());

        // Completed non-overlapping copy (orig == shifted everywhere) is NOT an interrupted move.
        let part = synth_partition(128 * 1024, 777);
        let completed = simulate_interrupted_move(512 * 1024, 256 * 1024, 0, &part, part.len());
        assert!(detect_interrupted_move(&completed, 256 * 1024, 0, part.len() as u64).is_none());
    }

    #[test]
    fn left_move_all_sector_alignments_and_zero_sectors_after_pivot() {
        let part_len = 256 * 1024;
        let orig = 128 * 1024;
        let shifted = 64 * 1024; // MoveDirection::Left, delta = 64 KiB
        let part = synth_partition(part_len, 808);

        // 1. All 8 sector alignments inside a 4 KiB block (0..8 * 512).
        for k in 0..8usize {
            let pivot = 128 * 1024 + k * 512;
            let disk = simulate_interrupted_move(512 * 1024, orig, shifted, &part, pivot);
            let layout =
                detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64);
            assert!(
                layout.is_some(),
                "MoveDirection::Left failed for alignment k={k}"
            );
            let layout = layout.unwrap();
            assert_eq!(layout.direction, MoveDirection::Left);
            assert_eq!(layout.pivot_offset, pivot as u64, "wrong pivot for k={k}");
            assert_stitched_exact(&disk, layout, &part);
        }

        // 2. Adversarial zero sectors immediately after an unaligned pivot inside the same
        // 4 KiB block (would mislead binary search inside refine_sector even with widened hi).
        let pivot = 128 * 1024 + 512; // sector 1 of block 32
        let mut zero_part = synth_partition(part_len, 809);
        // Zero out the remaining 6 sectors of block 32 so orig and shifted match (as zeros)
        // at offsets [128 KiB + 1024 .. 132 KiB) even though pivot is at 128 KiB + 512!
        let mut raw_disk = vec![0u8; 512 * 1024];
        // Ensure zero_part[pivot..pivot+512] differs from shifted's old content (orig + delta).
        zero_part[128 * 1024 + 1024..132 * 1024].fill(0);
        // Also zero the corresponding shifted source area (orig - delta + 128 KiB + 1024)
        // so both sides read zeros across those 6 trailing sectors.
        zero_part[64 * 1024 + 1024..68 * 1024].fill(0);
        raw_disk[orig..orig + part_len].copy_from_slice(&zero_part);
        let copy_src = zero_part[..pivot].to_vec();
        raw_disk[shifted..shifted + pivot].copy_from_slice(&copy_src);
        let disk = MemoryBlockDevice::new(raw_disk);

        let layout = detect_interrupted_move(&disk, orig as u64, shifted as u64, part_len as u64);
        assert!(
            layout.is_some(),
            "MoveDirection::Left must handle zero sectors after unaligned pivot"
        );
        let layout = layout.unwrap();
        assert_eq!(layout.pivot_offset, pivot as u64);
        assert_stitched_exact(&disk, layout, &zero_part);
    }

    #[test]
    fn partition_table_candidates_handles_gpt_lba_overflows() {
        // 1. GPT entries_lba = u64::MAX must not panic on entries_lba * SECTOR.
        let mut raw = vec![0u8; 16 * 1024];
        raw[512..520].copy_from_slice(b"EFI PART");
        raw[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        raw[512 + 80..512 + 84].copy_from_slice(&1u32.to_le_bytes());
        raw[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        let dev = MemoryBlockDevice::new(raw);
        assert!(partition_table_candidates(&dev).is_empty());

        // 2. GPT entries with overflowing (last_lba - first_lba + 1) and first_lba * SECTOR.
        let mut raw2 = vec![0u8; 16 * 1024];
        raw2[512..520].copy_from_slice(b"EFI PART");
        raw2[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        raw2[512 + 80..512 + 84].copy_from_slice(&2u32.to_le_bytes());
        raw2[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        // Entry 0 at LBA 2 (offset 1024): first_lba = 0, last_lba = u64::MAX
        raw2[1024..1040].fill(0x11);
        raw2[1024 + 32..1024 + 40].copy_from_slice(&0u64.to_le_bytes());
        raw2[1024 + 40..1024 + 48].copy_from_slice(&u64::MAX.to_le_bytes());
        // Entry 1 at offset 1152: first_lba = 1 << 56, last_lba = (1 << 56) + 10
        raw2[1152..1168].fill(0x22);
        raw2[1152 + 32..1152 + 40].copy_from_slice(&(1u64 << 56).to_le_bytes());
        raw2[1152 + 40..1152 + 48].copy_from_slice(&((1u64 << 56) + 10).to_le_bytes());
        let dev2 = MemoryBlockDevice::new(raw2);
        assert!(partition_table_candidates(&dev2).is_empty());
    }
}
