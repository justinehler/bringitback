//! Automated RAID parameter discovery for arrays whose superblocks were wiped or overwritten.
//!
//! When on-disk RAID metadata (`mdadm`, hardware RAID tables, etc.) is missing or
//! corrupted, [`find_raid_parameters`] solves for the array geometry — RAID level,
//! parity/copy layout, stripe (chunk) size, member data offset, and disk ordering —
//! using a deterministic multi-stage pipeline:
//!
//! 1. **Data-offset discovery**: tests caller-supplied offsets plus any offsets where
//!    partition tables or filesystem headers (`MBR`, `GPT`, `NTFS`, `ext2/3/4`, `XFS`,
//!    `FAT`/`exFAT`, `Btrfs`, `APFS`, `HFS+`) appear on member disks.
//! 2. **Parity & mirror filtering**:
//!    - *RAID 5*: order-independent XOR check across all members over non-zero slices.
//!    - *RAID 6*: order-independent `XOR(all members) == Q` scan to detect RAID 6 and
//!      extract `Q` rotation directly, followed by exact `GF(2^8)` Reed–Solomon syndrome
//!      verification (`P` and `Q`).
//!    - *RAID 10*: mirror chunk identity check across copy placements.
//! 3. **Filesystem, partition & multi-stripe structure verification**: assembles each
//!    candidate [`RaidArrayDevice`] and probes logical offset 0, MBR/GPT partitions,
//!    GPT CRCs & backup header, NTFS `$MFT`, ext2/3/4 backup superblocks, XFS secondary
//!    AG superblocks, and backup FAT/exFAT boot sectors.
//! 4. **Cross-stripe byte-continuity scoring**: evaluates byte-distribution similarity
//!    and edge smoothness across chunk boundaries and midpoints to separate true stripe
//!    sizes and disk orders even when filesystem metadata is sparse.

use std::collections::BTreeSet;
use std::sync::Arc;

use bib_io::checksum::crc32_ieee;
use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::engine::{
    ParityLayout, Raid10Layout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::gf;
use crate::util::{be16, be32, le16, le32, le64};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;

/// Parity layouts tested for RAID 5 and RAID 6.
const PARITY_LAYOUTS: [ParityLayout; 6] = [
    ParityLayout::LeftSymmetric,
    ParityLayout::LeftAsymmetric,
    ParityLayout::RightSymmetric,
    ParityLayout::RightAsymmetric,
    ParityLayout::ParityLast,
    ParityLayout::ParityFirst,
];

/// RAID 10 copy layouts tested.
const RAID10_LAYOUTS: [Raid10Layout; 3] = [
    Raid10Layout {
        near: 2,
        far: 1,
        offset: false,
    },
    Raid10Layout {
        near: 1,
        far: 2,
        offset: false,
    },
    Raid10Layout {
        near: 1,
        far: 2,
        offset: true,
    },
];

/// Options controlling [`find_raid_parameters`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinderOptions {
    /// RAID levels to test (default: RAID 0, RAID 5, RAID 6, RAID 10).
    pub levels: Vec<RaidLevel>,
    /// Stripe (chunk) sizes in bytes to test (default: 4 KiB ..= 1 MiB).
    pub stripe_sizes: Vec<u64>,
    /// Candidate member data offsets in bytes (default: 0, 64 KiB, 128 KiB, 1 MiB;
    /// auto-probed magic offsets are always appended).
    pub data_offsets: Vec<u64>,
    /// Maximum number of stripes sampled during parity/mirror/continuity checks.
    pub max_sample_stripes: usize,
    /// Maximum number of ranked candidates returned.
    pub max_results: usize,
}

impl Default for FinderOptions {
    fn default() -> Self {
        Self {
            levels: vec![
                RaidLevel::Raid0,
                RaidLevel::Raid5,
                RaidLevel::Raid6,
                RaidLevel::Raid10,
            ],
            stripe_sizes: vec![
                4 * KIB,
                8 * KIB,
                16 * KIB,
                32 * KIB,
                64 * KIB,
                128 * KIB,
                256 * KIB,
                512 * KIB,
                MIB,
            ],
            data_offsets: vec![0, 64 * KIB, 128 * KIB, MIB],
            max_sample_stripes: 64,
            max_results: 10,
        }
    }
}

/// One ranked RAID parameter solution produced by [`find_raid_parameters`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RaidCandidate {
    /// Candidate array geometry (level, disk count, chunk size, parity/RAID 10 layout).
    pub geometry: RaidGeometry,
    /// Permutation mapping logical RAID slot `s` -> `members[disk_order[s]]`.
    pub disk_order: Vec<usize>,
    /// Byte offset on each member where array data starts.
    #[serde(default)]
    pub data_offset: u64,
    /// Combined confidence score in `0.0..=1.0`.
    pub confidence: f32,
    /// Fraction of non-zero sampled stripes passing parity verification (`Some` for RAID 5/6).
    pub parity_match_rate: Option<f32>,
    /// Partition-table and filesystem signatures detected on the assembled array.
    pub fs_signature_hits: Vec<String>,
    /// Cross-stripe logical byte-continuity score in `0.0..=1.0`.
    pub continuity_score: f32,
    /// Human-readable one-line summary of the candidate.
    pub summary: String,
}

impl RaidCandidate {
    /// Assembles a readable [`RaidArrayDevice`] from `members` using this candidate's
    /// geometry, `disk_order`, and `data_offset`.
    pub fn open(&self, members: &[Arc<dyn BlockDevice>]) -> Result<RaidArrayDevice> {
        let mut slots = Vec::with_capacity(self.disk_order.len());
        for &idx in &self.disk_order {
            let dev = members
                .get(idx)
                .ok_or_else(|| {
                    RaidError::InvalidGeometry(format!("disk index {idx} out of range"))
                })?
                .clone();
            slots.push(Some(RaidMember::new(dev, self.data_offset)));
        }
        RaidArrayDevice::new(self.geometry, slots)
    }
}

/// Searches for the most likely RAID geometry, data offset, and disk ordering of `members`.
///
/// Results are sorted deterministically by descending [`RaidCandidate::confidence`] and
/// truncated to `opts.max_results`.
pub fn find_raid_parameters(
    members: &[Arc<dyn BlockDevice>],
    opts: &FinderOptions,
) -> Vec<RaidCandidate> {
    let n = members.len();
    if n < 2 || opts.max_results == 0 || opts.levels.is_empty() || opts.stripe_sizes.is_empty() {
        return Vec::new();
    }
    let min_len = members.iter().map(|m| m.len()).min().unwrap_or(0);
    if min_len < 4096 {
        return Vec::new();
    }
    let sample_limit = opts.max_sample_stripes.clamp(4, 256);

    // 1. Collect candidate data offsets: configured + auto-probed FS/partition magic offsets.
    let offsets = collect_data_offsets(members, &opts.data_offsets, min_len);
    let mut stripe_sizes: Vec<u64> = opts
        .stripe_sizes
        .iter()
        .copied()
        .filter(|&s| (512..=(1 << 30)).contains(&s) && s & 511 == 0)
        .collect();
    stripe_sizes.sort_unstable();
    stripe_sizes.dedup();

    let mut candidates: Vec<RaidCandidate> = Vec::new();

    for &data_offset in &offsets {
        let avail = min_len.saturating_sub(data_offset);
        if avail < 4096 {
            continue;
        }
        let header_disks = find_header_disks(members, data_offset);

        // RAID 6 (requires >= 4 disks for meaningful P+Q; engine supports >= 3).
        if opts.levels.contains(&RaidLevel::Raid6) && n >= 4 {
            search_raid6(
                members,
                data_offset,
                avail,
                &stripe_sizes,
                sample_limit,
                &header_disks,
                &mut candidates,
            );
        }

        // RAID 5 (requires >= 3 disks).
        if opts.levels.contains(&RaidLevel::Raid5) && n >= 3 {
            search_raid5(
                members,
                data_offset,
                avail,
                &stripe_sizes,
                sample_limit,
                &header_disks,
                &mut candidates,
            );
        }

        // RAID 10 (requires >= 2 disks).
        if opts.levels.contains(&RaidLevel::Raid10) && n >= 2 {
            search_raid10(
                members,
                data_offset,
                avail,
                &stripe_sizes,
                sample_limit,
                &header_disks,
                &mut candidates,
            );
        }

        // RAID 0 (requires >= 2 disks).
        if opts.levels.contains(&RaidLevel::Raid0) && n >= 2 {
            search_raid0(
                members,
                data_offset,
                avail,
                &stripe_sizes,
                sample_limit,
                &header_disks,
                &mut candidates,
            );
        }
    }

    // Deduplicate identical geometries + disk_order + data_offset (keep highest confidence).
    candidates.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| {
                b.parity_match_rate
                    .unwrap_or(-1.0)
                    .total_cmp(&a.parity_match_rate.unwrap_or(-1.0))
            })
            .then_with(|| b.fs_signature_hits.len().cmp(&a.fs_signature_hits.len()))
            .then_with(|| b.continuity_score.total_cmp(&a.continuity_score))
            .then_with(|| a.data_offset.cmp(&b.data_offset))
            .then_with(|| a.geometry.chunk_size.cmp(&b.geometry.chunk_size))
            .then_with(|| a.disk_order.cmp(&b.disk_order))
    });

    let mut deduped = Vec::with_capacity(opts.max_results.min(candidates.len()));
    let mut seen: BTreeSet<(u8, u32, u32, u64, u64, Vec<usize>)> = BTreeSet::new();
    for c in candidates {
        let lvl = level_tag(c.geometry.level);
        let key = (
            lvl,
            c.geometry.parity.md_code(),
            c.geometry.raid10.md_code(),
            c.geometry.chunk_size,
            c.data_offset,
            c.disk_order.clone(),
        );
        if seen.insert(key) {
            deduped.push(c);
            if deduped.len() >= opts.max_results {
                break;
            }
        }
    }
    deduped
}

fn level_tag(l: RaidLevel) -> u8 {
    match l {
        RaidLevel::Linear => 0,
        RaidLevel::Raid0 => 1,
        RaidLevel::Raid1 => 2,
        RaidLevel::Raid4 => 3,
        RaidLevel::Raid5 => 4,
        RaidLevel::Raid6 => 5,
        RaidLevel::Raid10 => 6,
    }
}

fn read_at_exact(dev: &dyn BlockDevice, off: u64, len: usize) -> Option<Vec<u8>> {
    let end = off.checked_add(len as u64)?;
    if end > dev.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    dev.read_exact_at(off, &mut buf).ok()?;
    Some(buf)
}

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

// --------------------------------------------------------------- offset & header probing

/// Collects user-specified offsets plus auto-probed offsets where partition/FS magic begins.
fn collect_data_offsets(
    members: &[Arc<dyn BlockDevice>],
    configured: &[u64],
    min_len: u64,
) -> Vec<u64> {
    let mut set: BTreeSet<u64> = configured
        .iter()
        .copied()
        .filter(|&o| o < min_len && o & 511 == 0)
        .collect();

    // Auto-probe first 4 MiB of each member in 4 KiB steps for MBR/GPT/FS magic.
    let scan_limit = min_len.min(4 * MIB);
    let mut probe_buf = vec![0u8; 4096];
    for m in members {
        let mut off = 0u64;
        while off + 4096 <= scan_limit {
            if m.read_exact_at(off, &mut probe_buf).is_ok() {
                if has_start_signature_4k(&probe_buf) {
                    set.insert(off);
                }
                // Check for Btrfs superblock magic at +0x40 of a 4K page (logical off = page - 64 KiB).
                if off >= 64 * KIB && probe_buf.get(0x40..0x48) == Some(b"_BHRfS_M") {
                    set.insert(off - 64 * KIB);
                }
            }
            off += 4096;
        }
    }
    set.into_iter().collect()
}

/// Fast check on a 4096-byte buffer starting at a candidate logical offset 0.
fn has_start_signature_4k(buf: &[u8]) -> bool {
    // GPT header at +512
    if buf.get(512..520) == Some(b"EFI PART") {
        return true;
    }
    // NTFS / exFAT at +3
    if buf.get(3..11) == Some(b"NTFS    ") || buf.get(3..11) == Some(b"EXFAT   ") {
        return true;
    }
    // FAT32 at +82, FAT16/12 at +54 with boot signature 55 AA
    if buf.get(510..512) == Some(&[0x55, 0xAA]) {
        if buf.get(82..90) == Some(b"FAT32   ")
            || buf.get(54..62) == Some(b"FAT16   ")
            || buf.get(54..62) == Some(b"FAT12   ")
        {
            return true;
        }
        // Plausible MBR partition entry
        if has_plausible_mbr_partition(buf) {
            return true;
        }
    }
    // XFS at +0
    if buf.get(0..4) == Some(b"XFSB") {
        let bsz = be32(buf, 4).unwrap_or(0);
        if bsz.is_power_of_two() && (512..=65536).contains(&bsz) {
            return true;
        }
    }
    // ext2/3/4 at +1024+56
    if le16(buf, 1024 + 56) == Some(0xEF53) {
        let log_bs = le32(buf, 1024 + 24).unwrap_or(99);
        let blocks = le32(buf, 1024 + 4).unwrap_or(0);
        if log_bs <= 6 && blocks > 0 {
            return true;
        }
    }
    // APFS at +32
    if buf.get(32..36) == Some(b"NXSB") {
        let bsz = le32(buf, 36).unwrap_or(0);
        if bsz.is_power_of_two() && (4096..=65536).contains(&bsz) {
            return true;
        }
    }
    // HFS+ / HFSX at +1024
    if matches!(buf.get(1024..1026), Some(b"H+") | Some(b"HX")) {
        let ver = be16(buf, 1026).unwrap_or(0);
        if ver == 4 || ver == 5 {
            return true;
        }
    }
    false
}

fn has_plausible_mbr_partition(sector: &[u8]) -> bool {
    if sector.get(510..512) != Some(&[0x55, 0xAA]) {
        return false;
    }
    for i in 0..4usize {
        let base = 446 + i * 16;
        let Some(entry) = sector.get(base..base + 16) else {
            continue;
        };
        let status = entry.first().copied().unwrap_or(0);
        let ptype = entry.get(4).copied().unwrap_or(0);
        let lba_start = le32(entry, 8).unwrap_or(0);
        let lba_len = le32(entry, 12).unwrap_or(0);
        if (status == 0x00 || status == 0x80) && ptype != 0 && lba_start > 0 && lba_len > 0 {
            return true;
        }
    }
    false
}

/// Identifies which member indices carry a recognizable volume-start header at `data_offset`.
fn find_header_disks(members: &[Arc<dyn BlockDevice>], data_offset: u64) -> Vec<usize> {
    let mut hits = Vec::new();
    for (idx, m) in members.iter().enumerate() {
        let Some(buf) = read_at_exact(&**m, data_offset, 4096) else {
            continue;
        };
        let btrfs_hit = read_at_exact(&**m, data_offset + 0x10040, 8)
            .is_some_and(|b| b.as_slice() == b"_BHRfS_M");
        if has_start_signature_4k(&buf) || btrfs_hit {
            hits.push(idx);
        }
    }
    hits
}

// --------------------------------------------------------------- RAID 5 solver

/// Computes the order-independent RAID 5 XOR parity match rate across non-zero windows.
fn raid5_xor_match_rate(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    max_samples: usize,
) -> (f32, usize) {
    let win = 512usize;
    let total_wins = (avail / win as u64) as usize;
    if total_wins == 0 {
        return (0.0, 0);
    }
    // Sample densely near the start and evenly across the remainder of the device.
    let mut offsets: Vec<u64> = Vec::new();
    let head = total_wins.min(max_samples / 2);
    for i in 0..head {
        offsets.push((i as u64) * 4096);
    }
    let step = (avail / (max_samples.max(1) as u64)).max(4096) & !511;
    let mut cur = 0u64;
    while cur + (win as u64) <= avail && offsets.len() < max_samples * 2 {
        offsets.push(cur);
        cur = cur.saturating_add(step);
    }
    offsets.sort_unstable();
    offsets.dedup();
    offsets.retain(|&o| o + (win as u64) <= avail);

    let mut non_zero = 0usize;
    let mut matched = 0usize;
    let mut acc = vec![0u8; win];
    let mut buf = vec![0u8; win];

    for off in offsets {
        acc.fill(0);
        let mut any_nz = false;
        let mut ok = true;
        for m in members {
            if m.read_exact_at(data_offset + off, &mut buf).is_err() {
                ok = false;
                break;
            }
            if !any_nz && !is_all_zero(&buf) {
                any_nz = true;
            }
            gf::xor_into(&mut acc, &buf);
        }
        if !ok || !any_nz {
            continue;
        }
        non_zero += 1;
        if is_all_zero(&acc) {
            matched += 1;
        }
        if non_zero >= max_samples {
            break;
        }
    }
    if non_zero == 0 {
        (0.0, 0)
    } else {
        (matched as f32 / non_zero as f32, non_zero)
    }
}

#[allow(clippy::too_many_arguments)]
fn search_raid5(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_sizes: &[u64],
    sample_limit: usize,
    header_disks: &[usize],
    out: &mut Vec<RaidCandidate>,
) {
    let n = members.len();
    let (parity_rate, non_zero) = raid5_xor_match_rate(members, data_offset, avail, sample_limit);
    if non_zero == 0 || parity_rate < 0.80 {
        return;
    }

    for &stripe_size in stripe_sizes {
        if avail < stripe_size * 2 {
            continue;
        }
        for &layout in &PARITY_LAYOUTS {
            let first_data_slot = match layout {
                ParityLayout::LeftSymmetric
                | ParityLayout::LeftAsymmetric
                | ParityLayout::ParityLast => 0usize,
                ParityLayout::RightSymmetric
                | ParityLayout::RightAsymmetric
                | ParityLayout::ParityFirst => 1usize,
            };
            let orders = candidate_orders_for_parity(
                members,
                n,
                data_offset,
                stripe_size,
                first_data_slot,
                header_disks,
            );
            for order in orders {
                let geom =
                    RaidGeometry::new(RaidLevel::Raid5, n as u32, stripe_size).with_parity(layout);
                if let Some(cand) = evaluate_candidate(
                    members,
                    geom,
                    order,
                    data_offset,
                    Some(parity_rate),
                    None,
                    sample_limit,
                ) {
                    out.push(cand);
                }
            }
        }
    }
}

/// Produces candidate disk permutations for RAID 5 (exact for small `n`, header-filtered
/// or continuity-seeded for larger `n`).
fn candidate_orders_for_parity(
    members: &[Arc<dyn BlockDevice>],
    n: usize,
    data_offset: u64,
    stripe_size: u64,
    first_data_slot: usize,
    header_disks: &[usize],
) -> Vec<Vec<usize>> {
    if n <= 4 {
        let mut all = all_permutations(n);
        if !header_disks.is_empty() {
            all.retain(|p| {
                p.get(first_data_slot)
                    .is_some_and(|d| header_disks.contains(d))
            });
        }
        return all;
    }
    if n <= 6 && !header_disks.is_empty() {
        // Pinning `first_data_slot` reduces 5! -> 24 and 6! -> 120 per header disk.
        let mut out = Vec::new();
        for &hd in header_disks {
            let rest: Vec<usize> = (0..n).filter(|&i| i != hd).collect();
            for mut p in permutations_of(&rest) {
                p.insert(first_data_slot, hd);
                out.push(p);
            }
        }
        return out;
    }
    if n == 5 {
        return all_permutations(n);
    }
    // For n >= 6 without a pinned header disk (or n >= 7): greedy continuity ordering.
    greedy_orders(
        members,
        data_offset,
        stripe_size,
        header_disks,
        Some(first_data_slot),
    )
}

// --------------------------------------------------------------- RAID 6 solver

/// Computes `(p, q, q_syndrome_order)` matching `engine.rs` for one RAID 6 stripe.
fn raid6_row(layout: ParityLayout, n: usize, stripe: u64) -> (usize, usize, Vec<usize>) {
    let s = (stripe % n as u64) as usize;
    let (p, q) = match layout {
        ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => {
            let p = n - 1 - s;
            (p, (p + 1) % n)
        }
        ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => (s, (s + 1) % n),
        ParityLayout::ParityFirst => (0, 1),
        ParityLayout::ParityLast => (n - 2, n - 1),
    };
    let d0 = if q == n - 1 { 0 } else { q + 1 };
    let mut order = Vec::with_capacity(n.saturating_sub(2));
    for k in 0..n {
        let i = (d0 + k) % n;
        if i != p && i != q {
            order.push(i);
        }
    }
    (p, q, order)
}

/// Builds a sorted, deduplicated list of stripe/chunk indices covering both the start
/// of `[0, total)` and evenly spread positions across the entire range so sparse arrays
/// whose non-zero data begins well past `data_offset` are reliably sampled across all
/// rotating parity slots.
fn sample_indices(total: u64, max_samples: usize) -> Vec<u64> {
    if total == 0 || max_samples == 0 {
        return Vec::new();
    }
    let budget = max_samples.saturating_mul(4).max(max_samples);
    if total <= budget as u64 {
        return (0..total).collect();
    }
    let mut idxs = Vec::with_capacity(budget);
    let head = (max_samples / 2).max(1) as u64;
    for i in 0..head.min(total) {
        idxs.push(i);
    }
    let spread_count = (budget - idxs.len()).max(1) as u64;
    let start = head.min(total);
    let span = total - start;
    let bucket = (span / spread_count).max(1);
    for k in 0..spread_count {
        let base = start + k.saturating_mul(span) / spread_count;
        let s = (base + (k % bucket)).min(total - 1);
        idxs.push(s);
    }
    idxs.sort_unstable();
    idxs.dedup();
    idxs
}

/// Order-independent RAID 6 pre-scan: on a true RAID 6 stripe, `XOR(all N members) == Q`!
///
/// Returns `(p_match_rate, non_zero_stripes, observed_q_by_stripe)` where each entry in
/// `observed_q_by_stripe` is `(stripe_idx, unique_q_member_idx)`.
fn raid6_prescan(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_size: u64,
    max_stripes: usize,
) -> (f32, usize, Vec<(u64, usize)>) {
    let n = members.len();
    let total_stripes = avail / stripe_size;
    if total_stripes == 0 {
        return (0.0, 0, Vec::new());
    }
    let win = (stripe_size as usize).min(512);
    let mut non_zero = 0usize;
    let mut matched = 0usize;
    let mut observed_q = Vec::new();
    let mut bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; win]).collect();
    let mut xall = vec![0u8; win];

    for s in sample_indices(total_stripes, max_stripes) {
        let off = data_offset + s * stripe_size;
        let mut ok = true;
        let mut any_nz = false;
        xall.fill(0);
        for (m, b) in members.iter().zip(bufs.iter_mut()) {
            if m.read_exact_at(off, b).is_err() {
                ok = false;
                break;
            }
            if !any_nz && !is_all_zero(b) {
                any_nz = true;
            }
            gf::xor_into(&mut xall, b);
        }
        if !ok || !any_nz {
            continue;
        }
        non_zero += 1;
        // Ignore trivial `xall == 0` matches: on a RAID 5 array with sparse zero chunks,
        // `XOR(all N) == 0` equals any zero member chunk and would false-score as RAID 6.
        if !is_all_zero(&xall) {
            let mut q_hits = Vec::new();
            for (idx, b) in bufs.iter().enumerate() {
                if b == &xall {
                    q_hits.push(idx);
                }
            }
            if !q_hits.is_empty() {
                matched += 1;
                if q_hits.len() == 1 {
                    if let Some(&q_idx) = q_hits.first() {
                        observed_q.push((s, q_idx));
                    }
                }
            }
        }
        if non_zero >= max_stripes {
            break;
        }
    }
    if non_zero == 0 {
        (0.0, 0, Vec::new())
    } else {
        (matched as f32 / non_zero as f32, non_zero, observed_q)
    }
}

/// Verifies BOTH `P` (XOR) and `Q` (GF(2^8) Reed–Solomon) for a specific RAID 6 candidate.
fn raid6_verify_pq(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_size: u64,
    layout: ParityLayout,
    order: &[usize],
    max_stripes: usize,
) -> (f32, usize) {
    let n = order.len();
    let total_stripes = avail / stripe_size;
    if total_stripes == 0 {
        return (0.0, 0);
    }
    let win = (stripe_size as usize).min(512);
    let mut bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; win]).collect();
    let mut calc_p = vec![0u8; win];
    let mut calc_q = vec![0u8; win];
    let mut non_zero = 0usize;
    let mut matched = 0usize;

    for s in sample_indices(total_stripes, max_stripes) {
        let off = data_offset + s * stripe_size;
        let mut ok = true;
        let mut any_nz = false;
        for (slot, &disk_idx) in order.iter().enumerate() {
            let Some(m) = members.get(disk_idx) else {
                ok = false;
                break;
            };
            let Some(b) = bufs.get_mut(slot) else {
                ok = false;
                break;
            };
            if m.read_exact_at(off, b).is_err() {
                ok = false;
                break;
            }
            if !any_nz && !is_all_zero(b) {
                any_nz = true;
            }
        }
        if !ok || !any_nz {
            continue;
        }
        non_zero += 1;
        let (p_slot, q_slot, syn_order) = raid6_row(layout, n, s);
        calc_p.fill(0);
        calc_q.fill(0);
        for (coeff_idx, &slot) in syn_order.iter().enumerate() {
            if let Some(b) = bufs.get(slot) {
                gf::xor_into(&mut calc_p, b);
                gf::mul_xor_into(&mut calc_q, b, gf::exp(coeff_idx));
            }
        }
        let p_ok = bufs.get(p_slot).is_some_and(|b| b == &calc_p);
        let q_ok = bufs.get(q_slot).is_some_and(|b| b == &calc_q);
        if p_ok && q_ok {
            matched += 1;
        } else if non_zero >= 3 && matched == 0 {
            // Early exit on obvious mismatch.
            return (0.0, non_zero);
        }
        if non_zero >= max_stripes {
            break;
        }
    }
    if non_zero == 0 {
        (0.0, 0)
    } else {
        (matched as f32 / non_zero as f32, non_zero)
    }
}

/// Attempts to deduce `disk_order` directly from observed `(stripe, q_phys)` pairs for
/// rotating RAID 6 layouts; returns `Some(partial_slots)` where each slot is `Option<usize>`.
fn deduce_raid6_slots(
    n: usize,
    layout: ParityLayout,
    observed_q: &[(u64, usize)],
) -> Option<Vec<Option<usize>>> {
    let mut slots: Vec<Option<usize>> = vec![None; n];
    let mut used = vec![false; n];
    for &(stripe, q_phys) in observed_q {
        let (_, q_slot, _) = raid6_row(layout, n, stripe);
        if let Some(existing) = slots.get(q_slot).copied().flatten() {
            if existing != q_phys {
                return None; // inconsistent with this layout!
            }
        } else {
            if used.get(q_phys).copied().unwrap_or(true) {
                return None; // same physical disk claimed two different Q slots!
            }
            if let Some(s) = slots.get_mut(q_slot) {
                *s = Some(q_phys);
            }
            if let Some(u) = used.get_mut(q_phys) {
                *u = true;
            }
        }
    }
    Some(slots)
}

#[allow(clippy::too_many_arguments)]
fn search_raid6(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_sizes: &[u64],
    sample_limit: usize,
    header_disks: &[usize],
    out: &mut Vec<RaidCandidate>,
) {
    let n = members.len();
    for &stripe_size in stripe_sizes {
        if avail < stripe_size * 2 {
            continue;
        }
        let (pre_rate, pre_nz, observed_q) =
            raid6_prescan(members, data_offset, avail, stripe_size, sample_limit);
        if pre_nz == 0 || pre_rate < 0.80 {
            continue;
        }

        for &layout in &PARITY_LAYOUTS {
            let orders = if let Some(partial) = deduce_raid6_slots(n, layout, &observed_q) {
                expand_partial_order(&partial, n, members, data_offset, stripe_size, header_disks)
            } else {
                continue;
            };
            for order in orders {
                let (pq_rate, pq_nz) = raid6_verify_pq(
                    members,
                    data_offset,
                    avail,
                    stripe_size,
                    layout,
                    &order,
                    sample_limit,
                );
                if pq_nz == 0 || pq_rate < 0.80 {
                    continue;
                }
                let geom =
                    RaidGeometry::new(RaidLevel::Raid6, n as u32, stripe_size).with_parity(layout);
                if let Some(cand) = evaluate_candidate(
                    members,
                    geom,
                    order,
                    data_offset,
                    Some(pq_rate),
                    None,
                    sample_limit,
                ) {
                    out.push(cand);
                }
            }
        }
    }
}

/// Completes a partially constrained disk order (e.g., from RAID 6 Q-rotation deduction).
fn expand_partial_order(
    partial: &[Option<usize>],
    n: usize,
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    stripe_size: u64,
    header_disks: &[usize],
) -> Vec<Vec<usize>> {
    let missing_slots: Vec<usize> = partial
        .iter()
        .enumerate()
        .filter(|(_, v)| v.is_none())
        .map(|(i, _)| i)
        .collect();
    if missing_slots.is_empty() {
        return vec![partial.iter().flatten().copied().collect()];
    }
    let assigned: BTreeSet<usize> = partial.iter().flatten().copied().collect();
    let unused: Vec<usize> = (0..n).filter(|i| !assigned.contains(i)).collect();
    if unused.len() <= 6 {
        let mut results = Vec::new();
        for perm in permutations_of(&unused) {
            let mut order = vec![0usize; n];
            for (slot, val) in partial.iter().enumerate() {
                if let Some(v) = val {
                    if let Some(dst) = order.get_mut(slot) {
                        *dst = *v;
                    }
                }
            }
            for (&slot, &val) in missing_slots.iter().zip(perm.iter()) {
                if let Some(dst) = order.get_mut(slot) {
                    *dst = val;
                }
            }
            results.push(order);
        }
        return results;
    }
    // 7+ unconstrained disks (e.g., ParityFirst/ParityLast): greedy seeding.
    greedy_orders(members, data_offset, stripe_size, header_disks, None)
}

// --------------------------------------------------------------- RAID 10 solver

/// Checks mirror consistency for a specific RAID 10 candidate; returns `(match_rate, non_zero)`.
fn raid10_mirror_match_rate(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_size: u64,
    layout: Raid10Layout,
    order: &[usize],
    max_chunks: usize,
) -> (f32, usize) {
    let n = order.len() as u64;
    let dev_chunks = avail / stripe_size;
    let copies = u64::from(layout.near) * u64::from(layout.far);
    if dev_chunks == 0 || copies < 2 || copies > n {
        return (0.0, 0);
    }
    let array_chunks = dev_chunks / u64::from(layout.far) * n / u64::from(layout.near);
    if array_chunks == 0 {
        return (0.0, 0);
    }
    let stride = if layout.offset {
        1
    } else {
        (array_chunks * copies).div_ceil(n) / u64::from(layout.far)
    };
    let win = (stripe_size as usize).min(512);
    let mut buf_a = vec![0u8; win];
    let mut buf_b = vec![0u8; win];
    let mut non_zero = 0usize;
    let mut matched = 0usize;

    for chunk in sample_indices(array_chunks, max_chunks) {
        let c = chunk * u64::from(layout.near);
        let mut dev = c % n;
        let mut base = c / n;
        if layout.offset {
            base *= u64::from(layout.far);
        }
        let mut locs: Vec<(usize, u64)> = Vec::with_capacity(copies as usize);
        for _ in 0..layout.near {
            let (mut d, mut s) = (dev, base);
            locs.push((d as usize, s));
            for _ in 1..layout.far {
                d = (d + u64::from(layout.near)) % n;
                s += stride;
                locs.push((d as usize, s));
            }
            dev += 1;
            if dev >= n {
                dev = 0;
                base += 1;
            }
        }
        let Some(&(slot0, row0)) = locs.first() else {
            continue;
        };
        let Some(m0) = order.get(slot0).and_then(|&i| members.get(i)) else {
            continue;
        };
        if m0
            .read_exact_at(data_offset + row0 * stripe_size, &mut buf_a)
            .is_err()
        {
            continue;
        }
        let mut any_nz = !is_all_zero(&buf_a);
        let mut all_eq = true;
        let mut ok = true;
        for &(slot_k, row_k) in locs.iter().skip(1) {
            let Some(mk) = order.get(slot_k).and_then(|&i| members.get(i)) else {
                ok = false;
                break;
            };
            if mk
                .read_exact_at(data_offset + row_k * stripe_size, &mut buf_b)
                .is_err()
            {
                ok = false;
                break;
            }
            if !any_nz && !is_all_zero(&buf_b) {
                any_nz = true;
            }
            if buf_a != buf_b {
                all_eq = false;
            }
        }
        if !ok || !any_nz {
            continue;
        }
        non_zero += 1;
        if all_eq {
            matched += 1;
        } else if non_zero >= 3 && matched == 0 {
            return (0.0, non_zero);
        }
        if non_zero >= max_chunks {
            break;
        }
    }
    if non_zero == 0 {
        (0.0, 0)
    } else {
        (matched as f32 / non_zero as f32, non_zero)
    }
}

/// Finds identical mirror pairs `(a, b)` for standard even-disk RAID 10 (`near = 2, far = 1`).
fn find_identical_pairs(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    max_samples: usize,
) -> Option<Vec<(usize, usize)>> {
    let n = members.len();
    if n < 2 || (n & 1) != 0 {
        return None;
    }
    let win = 512usize;
    let step = (avail / max_samples.max(1) as u64).max(4096) & !511;
    let mut sample_offs = Vec::new();
    let mut cur = 0u64;
    while cur + win as u64 <= avail && sample_offs.len() < max_samples {
        sample_offs.push(cur);
        cur = cur.saturating_add(step);
    }
    if sample_offs.is_empty() {
        return None;
    }
    // Read sample slices once per disk.
    let mut samples: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
    for m in members {
        let mut disk_s = Vec::with_capacity(sample_offs.len());
        for &o in &sample_offs {
            let b = read_at_exact(&**m, data_offset + o, win)?;
            disk_s.push(b);
        }
        samples.push(disk_s);
    }

    let mut used = vec![false; n];
    let mut pairs = Vec::with_capacity(n / 2);
    for i in 0..n {
        if used.get(i).copied().unwrap_or(true) {
            continue;
        }
        let mut best_partner: Option<(usize, usize)> = None;
        for j in (i + 1)..n {
            if used.get(j).copied().unwrap_or(true) {
                continue;
            }
            let (Some(si), Some(sj)) = (samples.get(i), samples.get(j)) else {
                continue;
            };
            let mut nz = 0usize;
            let mut eq = 0usize;
            for (a, b) in si.iter().zip(sj.iter()) {
                if !is_all_zero(a) || !is_all_zero(b) {
                    nz += 1;
                    if a == b {
                        eq += 1;
                    }
                }
            }
            if nz > 0 && eq * 10 >= nz * 9 {
                best_partner = Some((j, eq));
                break;
            }
        }
        let (partner, _) = best_partner?;
        if let Some(u) = used.get_mut(i) {
            *u = true;
        }
        if let Some(u) = used.get_mut(partner) {
            *u = true;
        }
        pairs.push((i, partner));
    }
    Some(pairs)
}

#[allow(clippy::too_many_arguments)]
fn search_raid10(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_sizes: &[u64],
    sample_limit: usize,
    header_disks: &[usize],
    out: &mut Vec<RaidCandidate>,
) {
    let n = members.len();
    let identical_pairs = find_identical_pairs(members, data_offset, avail, sample_limit);

    for &layout in &RAID10_LAYOUTS {
        let copies = usize::try_from(u64::from(layout.near) * u64::from(layout.far)).unwrap_or(0);
        if copies > n {
            continue;
        }
        // Standard near-2 on even N: exploit identical mirror pairs to collapse N! -> (N/2)!
        if layout.near == 2 && layout.far == 1 && !layout.offset && (n & 1) == 0 {
            let Some(pairs) = &identical_pairs else {
                continue;
            };
            let pair_count = pairs.len();
            let pair_perms: Vec<Vec<usize>> = if pair_count <= 6 {
                all_permutations(pair_count)
            } else {
                vec![(0..pair_count).collect()]
            };
            for &stripe_size in stripe_sizes {
                if avail < stripe_size * 2 {
                    continue;
                }
                for pperm in &pair_perms {
                    let mut order = Vec::with_capacity(n);
                    for &pi in pperm {
                        if let Some(&(a, b)) = pairs.get(pi) {
                            order.push(a);
                            order.push(b);
                        }
                    }
                    let (mrate, mnz) = raid10_mirror_match_rate(
                        members,
                        data_offset,
                        avail,
                        stripe_size,
                        layout,
                        &order,
                        sample_limit,
                    );
                    if mnz == 0 || mrate < 0.85 {
                        continue;
                    }
                    let geom = RaidGeometry::new(RaidLevel::Raid10, n as u32, stripe_size)
                        .with_raid10(layout);
                    if let Some(cand) = evaluate_candidate(
                        members,
                        geom,
                        order,
                        data_offset,
                        None,
                        Some(mrate),
                        sample_limit,
                    ) {
                        out.push(cand);
                    }
                }
            }
            continue;
        }

        // Far / offset / odd-disk RAID 10: test permutations for n <= 5 (or header-filtered for 6).
        for &stripe_size in stripe_sizes {
            if avail < stripe_size * 2 {
                continue;
            }
            let orders = if n <= 5 {
                let mut all = all_permutations(n);
                if !header_disks.is_empty() {
                    all.retain(|p| p.first().is_some_and(|d| header_disks.contains(d)));
                }
                all
            } else {
                greedy_orders(members, data_offset, stripe_size, header_disks, Some(0))
            };
            for order in orders {
                let (mrate, mnz) = raid10_mirror_match_rate(
                    members,
                    data_offset,
                    avail,
                    stripe_size,
                    layout,
                    &order,
                    sample_limit,
                );
                if mnz == 0 || mrate < 0.85 {
                    continue;
                }
                let geom =
                    RaidGeometry::new(RaidLevel::Raid10, n as u32, stripe_size).with_raid10(layout);
                if let Some(cand) = evaluate_candidate(
                    members,
                    geom,
                    order,
                    data_offset,
                    None,
                    Some(mrate),
                    sample_limit,
                ) {
                    out.push(cand);
                }
            }
        }
    }
}

// --------------------------------------------------------------- RAID 0 solver

#[allow(clippy::too_many_arguments)]
fn search_raid0(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    avail: u64,
    stripe_sizes: &[u64],
    sample_limit: usize,
    header_disks: &[usize],
    out: &mut Vec<RaidCandidate>,
) {
    let n = members.len();
    for &stripe_size in stripe_sizes {
        if avail < stripe_size {
            continue;
        }
        let orders = if n <= 4 {
            let mut all = all_permutations(n);
            if !header_disks.is_empty() {
                all.retain(|p| p.first().is_some_and(|d| header_disks.contains(d)));
            }
            all
        } else if n <= 6 && !header_disks.is_empty() {
            let mut res = Vec::new();
            for &hd in header_disks {
                let rest: Vec<usize> = (0..n).filter(|&i| i != hd).collect();
                for mut p in permutations_of(&rest) {
                    p.insert(0, hd);
                    res.push(p);
                }
            }
            res
        } else if n == 5 {
            all_permutations(n)
        } else {
            greedy_orders(members, data_offset, stripe_size, header_disks, Some(0))
        };

        for order in orders {
            let geom = RaidGeometry::new(RaidLevel::Raid0, n as u32, stripe_size);
            if let Some(cand) =
                evaluate_candidate(members, geom, order, data_offset, None, None, sample_limit)
            {
                out.push(cand);
            }
        }
    }
}

// --------------------------------------------------------------- candidate evaluation

fn evaluate_candidate(
    members: &[Arc<dyn BlockDevice>],
    geom: RaidGeometry,
    disk_order: Vec<usize>,
    data_offset: u64,
    parity_match_rate: Option<f32>,
    mirror_match_rate: Option<f32>,
    sample_limit: usize,
) -> Option<RaidCandidate> {
    let mut slots = Vec::with_capacity(disk_order.len());
    for &idx in &disk_order {
        let dev = members.get(idx)?.clone();
        slots.push(Some(RaidMember::new(dev, data_offset)));
    }
    let array = RaidArrayDevice::new(geom, slots).ok()?;
    if array.len() < 4096 {
        return None;
    }

    let sig = probe_logical_signatures(&array);
    let continuity = compute_continuity_score(&array, geom.chunk_size, sample_limit);

    // Smooth monotonic normalization of signature score (never saturates early).
    let sig_norm = if sig.raw_score > 0.0 {
        sig.raw_score / (sig.raw_score + 0.45)
    } else {
        0.0
    };

    let confidence = match (geom.level, parity_match_rate, mirror_match_rate) {
        (RaidLevel::Raid6, Some(pr), _) => 0.42 * pr + 0.44 * sig_norm + 0.14 * continuity,
        (RaidLevel::Raid5, Some(pr), _) => 0.38 * pr + 0.47 * sig_norm + 0.15 * continuity,
        (RaidLevel::Raid10, _, Some(mr)) => 0.38 * mr + 0.47 * sig_norm + 0.15 * continuity,
        _ => 0.72 * sig_norm + 0.28 * continuity,
    }
    .clamp(0.0, 1.0);

    // Discard candidates with zero meaningful evidence.
    if confidence < 0.05 && sig.hits.is_empty() && parity_match_rate.is_none() {
        return None;
    }

    let summary = format_summary(
        &geom,
        &disk_order,
        data_offset,
        parity_match_rate,
        mirror_match_rate,
        &sig.hits,
        continuity,
        confidence,
    );

    Some(RaidCandidate {
        geometry: geom,
        disk_order,
        data_offset,
        confidence,
        parity_match_rate,
        fs_signature_hits: sig.hits,
        continuity_score: continuity,
        summary,
    })
}

#[allow(clippy::too_many_arguments)]
fn format_summary(
    geom: &RaidGeometry,
    disk_order: &[usize],
    data_offset: u64,
    parity_match_rate: Option<f32>,
    mirror_match_rate: Option<f32>,
    hits: &[String],
    continuity: f32,
    confidence: f32,
) -> String {
    let level_str = match geom.level {
        RaidLevel::Raid0 => "RAID 0".to_string(),
        RaidLevel::Raid5 => format!("RAID 5 ({:?})", geom.parity),
        RaidLevel::Raid6 => format!("RAID 6 ({:?})", geom.parity),
        RaidLevel::Raid10 => format!(
            "RAID 10 (n={}, f={}, offset={})",
            geom.raid10.near, geom.raid10.far, geom.raid10.offset
        ),
        other => format!("{other:?}"),
    };
    let mut parts = vec![
        level_str,
        format!("stripe={}KiB", geom.chunk_size / 1024),
        format!("offset={data_offset}"),
        format!("order={disk_order:?}"),
    ];
    if let Some(pr) = parity_match_rate {
        parts.push(format!("parity={:.0}%", pr * 100.0));
    }
    if let Some(mr) = mirror_match_rate {
        parts.push(format!("mirror={:.0}%", mr * 100.0));
    }
    if !hits.is_empty() {
        parts.push(format!("hits=[{}]", hits.join(", ")));
    }
    parts.push(format!("cont={continuity:.2}"));
    parts.push(format!("conf={confidence:.2}"));
    parts.join(" ")
}

// --------------------------------------------------------------- signature & FS prober

struct SignatureReport {
    hits: Vec<String>,
    raw_score: f32,
}

fn probe_logical_signatures(dev: &dyn BlockDevice) -> SignatureReport {
    let mut rep = SignatureReport {
        hits: Vec::new(),
        raw_score: 0.0,
    };
    let mut part_offsets: BTreeSet<u64> = BTreeSet::new();

    // 1. MBR at offset 0.
    if let Some(mbr) = read_at_exact(dev, 0, 512) {
        if mbr.get(510..512) == Some(&[0x55, 0xAA]) {
            let mut valid_parts = 0usize;
            for i in 0..4usize {
                let base = 446 + i * 16;
                let Some(e) = mbr.get(base..base + 16) else {
                    continue;
                };
                let status = e.first().copied().unwrap_or(0);
                let ptype = e.get(4).copied().unwrap_or(0);
                let start = u64::from(le32(e, 8).unwrap_or(0));
                let count = u64::from(le32(e, 12).unwrap_or(0));
                if (status == 0x00 || status == 0x80)
                    && ptype != 0
                    && start > 0
                    && count > 0
                    && start.saturating_mul(512) < dev.len()
                {
                    valid_parts += 1;
                    // Protective MBR entry (0xEE) points to GPT at LBA 1; real partitions get probed.
                    if ptype != 0xEE {
                        part_offsets.insert(start.saturating_mul(512));
                    }
                }
            }
            if valid_parts > 0 {
                rep.hits.push("MBR".to_string());
                rep.raw_score += 0.14;
            }
        }
    }

    // 2. GPT header at LBA 1 (offset 512).
    if let Some(gpt) = read_at_exact(dev, 512, 512) {
        if gpt.get(0..8) == Some(b"EFI PART") {
            let hdr_size = le32(&gpt, 12).unwrap_or(0) as usize;
            let stored_crc = le32(&gpt, 16).unwrap_or(0);
            let current_lba = le64(&gpt, 24).unwrap_or(0);
            let backup_lba = le64(&gpt, 32).unwrap_or(0);
            let entry_lba = le64(&gpt, 72).unwrap_or(0);
            let num_entries = le32(&gpt, 80).unwrap_or(0);
            let entry_size = le32(&gpt, 84).unwrap_or(0);
            let array_crc = le32(&gpt, 88).unwrap_or(0);

            let crc_ok = (92..=512).contains(&hdr_size) && {
                let mut tmp = gpt.get(..hdr_size).unwrap_or_default().to_vec();
                if let Some(z) = tmp.get_mut(16..20) {
                    z.fill(0);
                }
                crc32_ieee(&tmp) == stored_crc && current_lba == 1
            };

            if crc_ok {
                rep.hits.push("GPT (valid CRC)".to_string());
                rep.raw_score += 0.28;
            } else {
                rep.hits.push("GPT".to_string());
                rep.raw_score += 0.08;
            }

            // Multi-stripe check A: GPT partition entry array & CRC-32.
            if num_entries > 0
                && num_entries <= 1024
                && (128..=512).contains(&entry_size)
                && entry_lba > 0
            {
                let arr_bytes = (num_entries as usize).saturating_mul(entry_size as usize);
                if arr_bytes <= 512 * 1024 {
                    if let Some(arr) = read_at_exact(dev, entry_lba.saturating_mul(512), arr_bytes)
                    {
                        if crc32_ieee(&arr) == array_crc {
                            rep.hits.push("GPT partition array (valid CRC)".to_string());
                            rep.raw_score += 0.24;
                        }
                        for e in arr.chunks_exact(entry_size as usize).take(16) {
                            let guid = e.get(0..16).unwrap_or_default();
                            if is_all_zero(guid) {
                                continue;
                            }
                            let first_lba = le64(e, 32).unwrap_or(0);
                            let last_lba = le64(e, 40).unwrap_or(0);
                            if first_lba > 0
                                && last_lba >= first_lba
                                && first_lba.saturating_mul(512) < dev.len()
                            {
                                part_offsets.insert(first_lba.saturating_mul(512));
                            }
                        }
                    }
                }
            }

            // Multi-stripe check B: Backup GPT header at `backup_lba * 512`.
            if backup_lba > 1 && backup_lba.saturating_mul(512) + 512 <= dev.len() {
                if let Some(bgpt) = read_at_exact(dev, backup_lba.saturating_mul(512), 512) {
                    if bgpt.get(0..8) == Some(b"EFI PART") {
                        let bhdr_size = le32(&bgpt, 12).unwrap_or(0) as usize;
                        let bstored_crc = le32(&bgpt, 16).unwrap_or(0);
                        let bcurrent_lba = le64(&bgpt, 24).unwrap_or(0);
                        let bcrc_ok = (92..=512).contains(&bhdr_size) && {
                            let mut tmp = bgpt.get(..bhdr_size).unwrap_or_default().to_vec();
                            if let Some(z) = tmp.get_mut(16..20) {
                                z.fill(0);
                            }
                            crc32_ieee(&tmp) == bstored_crc && bcurrent_lba == backup_lba
                        };
                        if bcrc_ok {
                            rep.hits.push("GPT backup (valid CRC)".to_string());
                            rep.raw_score += 0.30;
                        }
                    }
                }
            }
        }
    }

    // 3. Probe filesystem signatures at logical offset 0 and every discovered partition offset.
    probe_fs_at(dev, 0, "", &mut rep);
    for (pidx, &poff) in part_offsets.iter().take(8).enumerate() {
        if poff == 0 {
            continue;
        }
        let prefix = format!("p{}:", pidx + 1);
        probe_fs_at(dev, poff, &prefix, &mut rep);
    }

    rep
}

fn probe_fs_at(dev: &dyn BlockDevice, base: u64, prefix: &str, rep: &mut SignatureReport) {
    let Some(head) = read_at_exact(dev, base, 2048.min(dev.len().saturating_sub(base) as usize))
    else {
        return;
    };
    if head.len() < 512 {
        return;
    }

    // NTFS
    if head.get(3..11) == Some(b"NTFS    ") {
        let bps = u64::from(le16(&head, 11).unwrap_or(0));
        let spc = u64::from(head.get(13).copied().unwrap_or(0));
        if matches!(bps, 512 | 1024 | 2048 | 4096) && spc.is_power_of_two() && spc <= 128 {
            rep.hits.push(format!("{prefix}NTFS"));
            rep.raw_score += 0.25;
            let cluster = bps * spc;
            let mft_clus = le64(&head, 48).unwrap_or(0);
            if mft_clus > 0 {
                if let Some(mft_off) = mft_clus
                    .checked_mul(cluster)
                    .and_then(|o| base.checked_add(o))
                {
                    if read_at_exact(dev, mft_off, 4).is_some_and(|b| b.as_slice() == b"FILE") {
                        rep.hits.push(format!("{prefix}NTFS $MFT"));
                        rep.raw_score += 0.28;
                    }
                }
            }
            let mirr_clus = le64(&head, 56).unwrap_or(0);
            if mirr_clus > 0 && mirr_clus != mft_clus {
                if let Some(mirr_off) = mirr_clus
                    .checked_mul(cluster)
                    .and_then(|o| base.checked_add(o))
                {
                    if read_at_exact(dev, mirr_off, 4).is_some_and(|b| b.as_slice() == b"FILE") {
                        rep.hits.push(format!("{prefix}NTFS $MFTMirr"));
                        rep.raw_score += 0.16;
                    }
                }
            }
        }
    }

    // exFAT
    if head.get(3..11) == Some(b"EXFAT   ") && head.get(510..512) == Some(&[0x55, 0xAA]) {
        rep.hits.push(format!("{prefix}exFAT"));
        rep.raw_score += 0.22;
        let sec_shift = head.get(108).copied().unwrap_or(9);
        if (9..=12).contains(&sec_shift) {
            let sec_sz = 1u64 << sec_shift;
            if let Some(bk_off) = base.checked_add(12 * sec_sz) {
                if read_at_exact(dev, bk_off + 3, 8).is_some_and(|b| b.as_slice() == b"EXFAT   ") {
                    rep.hits.push(format!("{prefix}exFAT backup"));
                    rep.raw_score += 0.20;
                }
            }
        }
    }

    // FAT32 / FAT16 / FAT12
    if head.get(510..512) == Some(&[0x55, 0xAA]) {
        if head.get(82..90) == Some(b"FAT32   ") {
            rep.hits.push(format!("{prefix}FAT32"));
            rep.raw_score += 0.22;
            let bk_sec = u64::from(le16(&head, 50).unwrap_or(0));
            let bps = u64::from(le16(&head, 11).unwrap_or(512));
            if bk_sec > 0 && bk_sec < 64 && matches!(bps, 512 | 1024 | 2048 | 4096) {
                if let Some(bk_off) = base.checked_add(bk_sec * bps) {
                    if read_at_exact(dev, bk_off + 82, 8)
                        .is_some_and(|b| b.as_slice() == b"FAT32   ")
                    {
                        rep.hits.push(format!("{prefix}FAT32 backup"));
                        rep.raw_score += 0.18;
                    }
                }
            }
        } else if head.get(54..62) == Some(b"FAT16   ") || head.get(54..62) == Some(b"FAT12   ") {
            rep.hits.push(format!("{prefix}FAT"));
            rep.raw_score += 0.18;
        }
    }

    // XFS
    if head.get(0..4) == Some(b"XFSB") {
        let bsz = u64::from(be32(&head, 4).unwrap_or(0));
        let agblocks = u64::from(be32(&head, 84).unwrap_or(0));
        let agcount = be32(&head, 88).unwrap_or(0);
        if bsz.is_power_of_two() && (512..=65536).contains(&bsz) && agblocks > 0 && agcount > 0 {
            rep.hits.push(format!("{prefix}XFS"));
            rep.raw_score += 0.25;
            if agcount >= 2 {
                if let Some(ag1_off) = agblocks.checked_mul(bsz).and_then(|o| base.checked_add(o)) {
                    if let Some(ag1) = read_at_exact(dev, ag1_off, 64) {
                        if ag1.get(0..4) == Some(b"XFSB") && ag1.get(32..48) == head.get(32..48) {
                            rep.hits.push(format!("{prefix}XFS AG1"));
                            rep.raw_score += 0.28;
                        }
                    }
                }
            }
        }
    }

    // ext2/3/4
    if head.len() >= 1024 + 120 && le16(&head, 1024 + 56) == Some(0xEF53) {
        let log_bs = le32(&head, 1024 + 24).unwrap_or(99);
        let blocks = le32(&head, 1024 + 4).unwrap_or(0);
        let bpg = u64::from(le32(&head, 1024 + 32).unwrap_or(0));
        if log_bs <= 6 && blocks > 0 && bpg > 0 {
            rep.hits.push(format!("{prefix}ext2/3/4"));
            rep.raw_score += 0.25;
            let bsz = 1024u64 << log_bs;
            let sb_in_grp = if bsz == 1024 { 1024u64 } else { 0u64 };
            // Check backup superblock in group 1 (or group 3 for sparse_super).
            for grp in [1u64, 3u64] {
                if let Some(bk_off) = grp
                    .checked_mul(bpg)
                    .and_then(|v| v.checked_mul(bsz))
                    .and_then(|v| v.checked_add(sb_in_grp))
                    .and_then(|v| base.checked_add(v))
                {
                    if let Some(bk) = read_at_exact(dev, bk_off, 128) {
                        if le16(&bk, 56) == Some(0xEF53)
                            && bk.get(104..120) == head.get(1024 + 104..1024 + 120)
                        {
                            rep.hits.push(format!("{prefix}ext2/3/4 backup SB"));
                            rep.raw_score += 0.28;
                            break;
                        }
                    }
                }
            }
        }
    }

    // APFS
    if head.get(32..36) == Some(b"NXSB") {
        let bsz = le32(&head, 36).unwrap_or(0);
        if bsz.is_power_of_two() && (4096..=65536).contains(&bsz) {
            rep.hits.push(format!("{prefix}APFS"));
            rep.raw_score += 0.24;
        }
    }

    // HFS+ / HFSX
    if head.len() >= 1072 && matches!(head.get(1024..1026), Some(b"H+") | Some(b"HX")) {
        let ver = be16(&head, 1026).unwrap_or(0);
        let bsz = be32(&head, 1064).unwrap_or(0);
        if (ver == 4 || ver == 5) && bsz.is_power_of_two() && (512..=65536).contains(&bsz) {
            rep.hits.push(format!("{prefix}HFS+"));
            rep.raw_score += 0.22;
        }
    }

    // Btrfs (superblock at +64 KiB, magic "_BHRfS_M" at +0x10040)
    if let Some(btrfs_off) = base.checked_add(0x10000) {
        if let Some(sb) = read_at_exact(dev, btrfs_off, 128) {
            if sb.get(0x40..0x48) == Some(b"_BHRfS_M") && le64(&sb, 0x30) == Some(0x10000) {
                rep.hits.push(format!("{prefix}Btrfs"));
                rep.raw_score += 0.26;
            }
        }
    }
}

// --------------------------------------------------------------- byte continuity scoring

/// Measures similarity across two adjacent windows `left` (before boundary) and `right`
/// (after boundary). Returns `None` if both windows are all-zero.
fn boundary_similarity(left: &[u8], right: &[u8]) -> Option<f32> {
    if is_all_zero(left) && is_all_zero(right) {
        return None;
    }
    if is_all_zero(left) || is_all_zero(right) {
        return Some(0.05);
    }

    // 1. 16-bin nibble histogram cosine similarity.
    let mut hl = [0.0f32; 16];
    let mut hr = [0.0f32; 16];
    for &b in left {
        if let Some(slot) = hl.get_mut(usize::from(b >> 4)) {
            *slot += 1.0;
        }
    }
    for &b in right {
        if let Some(slot) = hr.get_mut(usize::from(b >> 4)) {
            *slot += 1.0;
        }
    }
    let mut dot = 0.0f32;
    let mut nl = 0.0f32;
    let mut nr = 0.0f32;
    for (a, b) in hl.iter().zip(hr.iter()) {
        dot += a * b;
        nl += a * a;
        nr += b * b;
    }
    let hist_cos = if nl > 0.0 && nr > 0.0 {
        (dot / (nl.sqrt() * nr.sqrt())).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // 2. Edge smoothness: compare seam byte delta vs average adjacent byte delta inside windows.
    let avg_delta = |slice: &[u8]| -> f32 {
        if slice.len() < 2 {
            return 0.0;
        }
        let sum: u32 = slice
            .windows(2)
            .map(|w| {
                let a = w.first().copied().unwrap_or(0);
                let b = w.get(1).copied().unwrap_or(0);
                u32::from(a.abs_diff(b))
            })
            .sum();
        sum as f32 / (slice.len() - 1) as f32
    };
    let in_delta = 0.5 * (avg_delta(left) + avg_delta(right));
    let l_last = left.last().copied().unwrap_or(0);
    let r_first = right.first().copied().unwrap_or(0);
    let seam_delta = f32::from(l_last.abs_diff(r_first));
    let smooth = if seam_delta <= in_delta + 6.0 {
        1.0
    } else {
        (1.0 / (1.0 + (seam_delta - in_delta - 6.0) / 32.0)).clamp(0.0, 1.0)
    };

    Some((0.60 * hist_cos + 0.40 * smooth).clamp(0.0, 1.0))
}

/// Evaluates cross-stripe logical continuity on `dev` at both `chunk_size` boundaries
/// AND `chunk_size / 2` midpoints (so both too-small and too-large stripe sizes suffer
/// discontinuities at false splices).
fn compute_continuity_score(dev: &dyn BlockDevice, chunk_size: u64, max_samples: usize) -> f32 {
    let len = dev.len();
    if chunk_size < 512 || len < chunk_size * 2 {
        return 0.0;
    }
    let step = if chunk_size >= 8192 {
        chunk_size / 2
    } else {
        chunk_size
    };
    let win = (step as usize / 2).clamp(64, 256);
    let max_boundaries = ((len / step).saturating_sub(1) as usize).min(max_samples * 2);
    if max_boundaries == 0 {
        return 0.0;
    }

    let stride_steps = (max_boundaries / max_samples.max(1)).max(1);
    let mut sum = 0.0f32;
    let mut count = 0usize;
    let mut buf = vec![0u8; win * 2];

    let mut b_idx = 1usize;
    while b_idx <= max_boundaries && count < max_samples {
        let boundary = (b_idx as u64) * step;
        if boundary >= win as u64
            && boundary + (win as u64) <= len
            && dev.read_exact_at(boundary - win as u64, &mut buf).is_ok()
        {
            if let (Some(l), Some(r)) = (buf.get(..win), buf.get(win..win * 2)) {
                if let Some(sim) = boundary_similarity(l, r) {
                    sum += sim;
                    count += 1;
                }
            }
        }
        b_idx += stride_steps;
    }
    if count == 0 {
        0.0
    } else {
        (sum / count as f32).clamp(0.0, 1.0)
    }
}

// --------------------------------------------------------------- permutation & greedy helpers

fn all_permutations(n: usize) -> Vec<Vec<usize>> {
    let items: Vec<usize> = (0..n).collect();
    permutations_of(&items)
}

fn permutations_of(items: &[usize]) -> Vec<Vec<usize>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut res = Vec::new();
    let mut cur = items.to_vec();
    permute_rec(&mut cur, 0, &mut res);
    res
}

fn permute_rec(arr: &mut [usize], start: usize, out: &mut Vec<Vec<usize>>) {
    if start == arr.len() {
        out.push(arr.to_vec());
        return;
    }
    for i in start..arr.len() {
        arr.swap(start, i);
        permute_rec(arr, start + 1, out);
        arr.swap(start, i);
    }
}

/// Greedy continuity-based ordering for arrays with many disks (`n >= 7` or unconstrained 6+).
fn greedy_orders(
    members: &[Arc<dyn BlockDevice>],
    data_offset: u64,
    stripe_size: u64,
    header_disks: &[usize],
    pin_slot: Option<usize>,
) -> Vec<Vec<usize>> {
    let n = members.len();
    let win = (stripe_size as usize).min(256);
    let rows = 8usize;

    // Pre-read start & end slices of the first `rows` chunks of each disk.
    let mut heads: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
    let mut tails: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
    for m in members {
        let mut h = Vec::new();
        let mut t = Vec::new();
        for r in 0..rows {
            let base = data_offset + (r as u64) * stripe_size;
            if let (Some(hb), Some(tb)) = (
                read_at_exact(&**m, base, win),
                read_at_exact(&**m, base + stripe_size - win as u64, win),
            ) {
                h.push(hb);
                t.push(tb);
            }
        }
        heads.push(h);
        tails.push(t);
    }

    // Pairwise score: how well disk `a`'s chunk tails flow into disk `b`'s chunk heads.
    let pair_score = |a: usize, b: usize| -> f32 {
        let (Some(ta), Some(hb)) = (tails.get(a), heads.get(b)) else {
            return 0.0;
        };
        let mut sum = 0.0f32;
        let mut cnt = 0usize;
        for (l, r) in ta.iter().zip(hb.iter()) {
            if let Some(s) = boundary_similarity(l, r) {
                sum += s;
                cnt += 1;
            }
        }
        if cnt == 0 {
            0.0
        } else {
            sum / cnt as f32
        }
    };

    let starts: Vec<usize> = if !header_disks.is_empty() {
        header_disks.to_vec()
    } else {
        (0..n).collect()
    };

    let mut out = Vec::new();
    for start in starts {
        let mut chain = vec![start];
        let mut used = vec![false; n];
        if let Some(u) = used.get_mut(start) {
            *u = true;
        }
        while chain.len() < n {
            let last = chain.last().copied().unwrap_or(0);
            let mut best = None;
            let mut best_score = -1.0f32;
            for cand in 0..n {
                if used.get(cand).copied().unwrap_or(true) {
                    continue;
                }
                let s = pair_score(last, cand);
                if s > best_score {
                    best_score = s;
                    best = Some(cand);
                }
            }
            if let Some(next) = best {
                chain.push(next);
                if let Some(u) = used.get_mut(next) {
                    *u = true;
                }
            } else {
                break;
            }
        }
        if let Some(slot) = pin_slot {
            if slot > 0 && slot < chain.len() {
                chain.rotate_right(slot);
            }
        }
        out.push(chain);
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    const K: usize = 1024;

    fn read_all(d: &dyn BlockDevice) -> Vec<u8> {
        let mut v = vec![0u8; d.len() as usize];
        d.read_exact_at(0, &mut v).unwrap();
        v
    }

    /// Writes a protective MBR + valid GPT (primary + partition array + backup GPT at end
    /// of `disk`) with Partition 1 starting at `part1_lba`.
    fn write_mbr_and_gpt(disk: &mut [u8], part1_lba: u64) {
        let total_lbas = (disk.len() / 512) as u64;
        let last_usable = total_lbas - 34;
        // Protective MBR at LBA 0
        disk[446] = 0x00;
        disk[446 + 4] = 0xEE;
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // Partition entry array (128 entries x 128B = 16 KiB) at LBA 2..34 and backup at end-33..end-1
        let mut entries = vec![0u8; 128 * 128];
        // Partition 1: Linux/Windows basic data GUID
        entries[0..16].copy_from_slice(&[
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26,
            0x99, 0xC7,
        ]);
        entries[16..32].copy_from_slice(&[0x11; 16]);
        entries[32..40].copy_from_slice(&part1_lba.to_le_bytes());
        entries[40..48].copy_from_slice(&last_usable.to_le_bytes());
        let arr_crc = crc32_ieee(&entries);
        disk[2 * 512..2 * 512 + entries.len()].copy_from_slice(&entries);
        let backup_entries_off = ((total_lbas - 33) * 512) as usize;
        disk[backup_entries_off..backup_entries_off + entries.len()].copy_from_slice(&entries);

        // Helper to build a GPT header
        let build_hdr = |cur_lba: u64, alt_lba: u64, ent_lba: u64| -> Vec<u8> {
            let mut h = vec![0u8; 512];
            h[0..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&cur_lba.to_le_bytes());
            h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
            h[40..48].copy_from_slice(&34u64.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56..72].copy_from_slice(&[0x77; 16]);
            h[72..80].copy_from_slice(&ent_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&arr_crc.to_le_bytes());
            let crc = crc32_ieee(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            h
        };
        let primary = build_hdr(1, total_lbas - 1, 2);
        let backup = build_hdr(total_lbas - 1, 1, total_lbas - 33);
        disk[512..1024].copy_from_slice(&primary);
        let boff = ((total_lbas - 1) * 512) as usize;
        disk[boff..boff + 512].copy_from_slice(&backup);
    }

    /// Fills a smooth, structured payload (ASCII logs + ramp waves) between `margin` and
    /// `buf.len() - margin` so cross-chunk continuity reflects real files rather than noise.
    fn fill_structured_data(buf: &mut [u8], margin: usize) {
        let end = buf.len().saturating_sub(margin);
        let mut line = 0u32;
        let mut pos = margin;
        while pos < end {
            let text = format!(
                "2026-12-18T12:00:{:02}Z worker=raid-recovery block={:08} status=ok payload=bringitback\n",
                line % 60,
                line
            );
            let bytes = text.as_bytes();
            let n = bytes.len().min(end - pos);
            buf[pos..pos + n].copy_from_slice(&bytes[..n]);
            pos += n;
            line += 1;
        }
    }

    /// Writes a synthetic ext4 superblock + group-1 backup superblock at `part_off`.
    fn write_ext4(disk: &mut [u8], part_off: usize) {
        let bsz = 4096usize;
        let bpg = 32usize; // 128 KiB per block group so backup SB sits inside our test disk!
        let uuid = [0xE4; 16];
        let mut sb = vec![0u8; 1024];
        sb[4..8].copy_from_slice(&512u32.to_le_bytes()); // s_blocks_count_lo
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 -> 4096B
        sb[32..36].copy_from_slice(&(bpg as u32).to_le_bytes());
        sb[40..44].copy_from_slice(&64u32.to_le_bytes()); // s_inodes_per_group
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[104..120].copy_from_slice(&uuid);
        disk[part_off + 1024..part_off + 2048].copy_from_slice(&sb);
        let bk = part_off + bpg * bsz;
        if bk + 1024 <= disk.len() {
            disk[bk..bk + 1024].copy_from_slice(&sb);
        }
    }

    /// Writes a synthetic NTFS boot sector + `$MFT` (`FILE`) record at `part_off`.
    fn write_ntfs(disk: &mut [u8], part_off: usize) {
        let mut vbr = vec![0u8; 512];
        vbr[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        vbr[13] = 8; // 4096B clusters
        vbr[48..56].copy_from_slice(&20u64.to_le_bytes()); // $MFT at +80 KiB
        vbr[56..64].copy_from_slice(&40u64.to_le_bytes()); // $MFTMirr at +160 KiB
        vbr[510] = 0x55;
        vbr[511] = 0xAA;
        disk[part_off..part_off + 512].copy_from_slice(&vbr);
        let mft_off = part_off + 20 * 4096;
        if mft_off + 4 <= disk.len() {
            disk[mft_off..mft_off + 4].copy_from_slice(b"FILE");
        }
        let mirr_off = part_off + 40 * 4096;
        if mirr_off + 4 <= disk.len() {
            disk[mirr_off..mirr_off + 4].copy_from_slice(b"FILE");
        }
    }

    /// Writes a synthetic XFS superblock + AG1 secondary superblock at `part_off`.
    fn write_xfs(disk: &mut [u8], part_off: usize) {
        let bsz = 4096usize;
        let agblocks = 24usize; // 96 KiB per AG
        let uuid = [0x58; 16];
        let mut sb = vec![0u8; 512];
        sb[0..4].copy_from_slice(b"XFSB");
        sb[4..8].copy_from_slice(&(bsz as u32).to_be_bytes());
        sb[32..48].copy_from_slice(&uuid);
        sb[84..88].copy_from_slice(&(agblocks as u32).to_be_bytes());
        sb[88..92].copy_from_slice(&2u32.to_be_bytes()); // 2 AGs
        disk[part_off..part_off + 512].copy_from_slice(&sb);
        let ag1 = part_off + agblocks * bsz;
        if ag1 + 512 <= disk.len() {
            disk[ag1..ag1 + 512].copy_from_slice(&sb);
        }
    }

    /// Encodes `logical` into RAID 0/5/6/10 member images with a leading `data_offset` of garbage.
    fn encode_raid0(n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
        let mut m = vec![Vec::new(); n];
        for (c, data) in logical.chunks(chunk).enumerate() {
            m[c % n].extend_from_slice(data);
        }
        m
    }

    fn encode_raid5(layout: ParityLayout, n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
        let nd = n - 1;
        let stripes = logical.len() / (chunk * nd);
        let mut m = vec![vec![0u8; stripes * chunk]; n];
        for s in 0..stripes {
            let p = match layout {
                ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => n - 1 - (s % n),
                ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => s % n,
                ParityLayout::ParityFirst => 0,
                ParityLayout::ParityLast => n - 1,
            };
            let data: Vec<usize> = (0..nd)
                .map(|dd| match layout {
                    ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => (p + 1 + dd) % n,
                    ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                        if dd >= p {
                            dd + 1
                        } else {
                            dd
                        }
                    }
                    ParityLayout::ParityFirst => dd + 1,
                    ParityLayout::ParityLast => dd,
                })
                .collect();
            let row = s * chunk..(s + 1) * chunk;
            for (dd, &disk) in data.iter().enumerate() {
                let src = &logical[(s * nd + dd) * chunk..(s * nd + dd + 1) * chunk];
                m[disk][row.clone()].copy_from_slice(src);
            }
            for i in row {
                m[p][i] = data.iter().fold(0u8, |a, &d| a ^ m[d][i]);
            }
        }
        m
    }

    fn encode_raid6(layout: ParityLayout, n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
        let nd = n - 2;
        let stripes = logical.len() / (chunk * nd);
        let mut m = vec![vec![0u8; stripes * chunk]; n];
        for s in 0..stripes {
            let (p, q, syn_order) = raid6_row(layout, n, s as u64);
            let data: Vec<usize> = (0..nd)
                .map(|dd| match layout {
                    ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => (p + 2 + dd) % n,
                    ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                        if p == n - 1 {
                            dd + 1
                        } else if dd >= p {
                            dd + 2
                        } else {
                            dd
                        }
                    }
                    ParityLayout::ParityFirst => dd + 2,
                    ParityLayout::ParityLast => dd,
                })
                .collect();
            let row = s * chunk..(s + 1) * chunk;
            for (dd, &disk) in data.iter().enumerate() {
                let src = &logical[(s * nd + dd) * chunk..(s * nd + dd + 1) * chunk];
                m[disk][row.clone()].copy_from_slice(src);
            }
            for i in row.clone() {
                m[p][i] = data.iter().fold(0u8, |a, &d| a ^ m[d][i]);
            }
            for i in row {
                let mut qv = 0u8;
                for (slot, &d) in syn_order.iter().enumerate() {
                    qv ^= gf::mul(gf::exp(slot), m[d][i]);
                }
                m[q][i] = qv;
            }
        }
        m
    }

    fn encode_raid10_near2(n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
        let chunks = logical.len() / chunk;
        let dev_chunks = (chunks * 2).div_ceil(n);
        let mut m = vec![vec![0u8; dev_chunks * chunk]; n];
        for (c, data) in logical.chunks_exact(chunk).enumerate() {
            let c2 = c * 2;
            let mut dev = c2 % n;
            let mut row = c2 / n;
            for _ in 0..2 {
                m[dev][row * chunk..(row + 1) * chunk].copy_from_slice(data);
                dev += 1;
                if dev >= n {
                    dev = 0;
                    row += 1;
                }
            }
        }
        m
    }

    /// Shuffles `raw_members` according to `perm` (where `shuffled[i] = raw_members[perm[i]]`),
    /// prepends `data_offset` wiped/non-superblock padding bytes, and returns `(devs, expected_disk_order)`.
    fn shuffle_with_offset(
        raw_members: &[Vec<u8>],
        perm: &[usize],
        data_offset: usize,
    ) -> (Vec<Arc<dyn BlockDevice>>, Vec<usize>) {
        let devs: Vec<Arc<dyn BlockDevice>> = perm
            .iter()
            .enumerate()
            .map(|(i, &orig)| {
                let mut d = vec![(0xA0 + i) as u8; data_offset + raw_members[orig].len()];
                d[data_offset..].copy_from_slice(&raw_members[orig]);
                Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>
            })
            .collect();
        // expected_disk_order[slot] = position in `devs` holding `orig == slot`.
        let mut expected_order = vec![0usize; perm.len()];
        for (pos, &orig) in perm.iter().enumerate() {
            expected_order[orig] = pos;
        }
        (devs, expected_order)
    }

    #[test]
    fn finder_recovers_raid0_shuffled_ext4() {
        let chunk = 64 * K;
        let n = 3usize;
        let mut logical = vec![0u8; n * 8 * chunk]; // 1.5 MiB
        fill_structured_data(&mut logical, 32 * K);
        write_mbr_and_gpt(&mut logical, 256); // partition 1 at 128 KiB
        write_ext4(&mut logical, 128 * K);

        let raw = encode_raid0(n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[2, 0, 1], 0);

        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid0, "{best:#?}");
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(best.data_offset, 0);
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert!(best
            .fs_signature_hits
            .iter()
            .any(|h| h.contains("ext2/3/4")));
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_recovers_raid5_left_symmetric_ntfs_with_offset() {
        let chunk = 32 * K;
        let n = 4usize;
        let data_offset = 64 * K;
        let mut logical = vec![0u8; (n - 1) * 12 * chunk]; // 1152 KiB
        fill_structured_data(&mut logical, 32 * K);
        write_mbr_and_gpt(&mut logical, 128); // partition 1 at 64 KiB
        write_ntfs(&mut logical, 64 * K);

        let raw = encode_raid5(ParityLayout::LeftSymmetric, n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[3, 1, 0, 2], data_offset);

        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid5, "{best:#?}");
        assert_eq!(
            best.geometry.parity,
            ParityLayout::LeftSymmetric,
            "{best:#?}"
        );
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(best.data_offset, data_offset as u64);
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert!(best.parity_match_rate.unwrap() > 0.99);
        assert!(best.fs_signature_hits.iter().any(|h| h.contains("NTFS")));
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_recovers_raid5_right_symmetric_xfs() {
        let chunk = 16 * K;
        let n = 3usize;
        let mut logical = vec![0u8; (n - 1) * 18 * chunk]; // 576 KiB
        fill_structured_data(&mut logical, 24 * K);
        write_mbr_and_gpt(&mut logical, 128); // partition 1 at 64 KiB
        write_xfs(&mut logical, 64 * K);

        let raw = encode_raid5(ParityLayout::RightSymmetric, n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[1, 2, 0], 0);

        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid5, "{best:#?}");
        assert_eq!(
            best.geometry.parity,
            ParityLayout::RightSymmetric,
            "{best:#?}"
        );
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert!(best.fs_signature_hits.iter().any(|h| h.contains("XFS")));
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_recovers_raid6_left_symmetric_shuffled() {
        let chunk = 16 * K;
        let n = 5usize;
        let data_offset = 128 * K;
        let mut logical = vec![0u8; (n - 2) * 15 * chunk]; // 720 KiB
        fill_structured_data(&mut logical, 24 * K);
        write_mbr_and_gpt(&mut logical, 128); // partition 1 at 64 KiB
        write_ext4(&mut logical, 64 * K);

        let raw = encode_raid6(ParityLayout::LeftSymmetric, n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[4, 2, 0, 3, 1], data_offset);

        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid6, "{best:#?}");
        assert_eq!(
            best.geometry.parity,
            ParityLayout::LeftSymmetric,
            "{best:#?}"
        );
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(best.data_offset, data_offset as u64);
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert!(best.parity_match_rate.unwrap() > 0.99);
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_recovers_raid10_near2_shuffled() {
        let chunk = 32 * K;
        let n = 4usize;
        let mut logical = vec![0u8; 20 * chunk]; // 640 KiB
        fill_structured_data(&mut logical, 32 * K);
        write_mbr_and_gpt(&mut logical, 128); // partition 1 at 64 KiB
        write_ntfs(&mut logical, 64 * K);

        let raw = encode_raid10_near2(n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[2, 0, 3, 1], 0);

        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid10, "{best:#?}");
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(
            best.geometry.raid10,
            Raid10Layout {
                near: 2,
                far: 1,
                offset: false
            }
        );
        // Mirror pairs are symmetric; verify exact mirror-pair grouping and byte-exact recovery.
        let mut got_p0 = [best.disk_order[0], best.disk_order[1]];
        let mut exp_p0 = [expected_order[0], expected_order[1]];
        got_p0.sort_unstable();
        exp_p0.sort_unstable();
        assert_eq!(got_p0, exp_p0);
        let mut got_p1 = [best.disk_order[2], best.disk_order[3]];
        let mut exp_p1 = [expected_order[2], expected_order[3]];
        got_p1.sort_unstable();
        exp_p1.sort_unstable();
        assert_eq!(got_p1, exp_p1);
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_auto_probes_non_default_data_offset() {
        let chunk = 32 * K;
        let n = 3usize;
        let custom_offset = 256 * K; // NOT in FinderOptions::default().data_offsets!
        let mut logical = vec![0u8; (n - 1) * 12 * chunk];
        fill_structured_data(&mut logical, 32 * K);
        write_mbr_and_gpt(&mut logical, 128);
        write_ntfs(&mut logical, 64 * K);

        let raw = encode_raid5(ParityLayout::LeftSymmetric, n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[2, 1, 0], custom_offset);

        let opts = FinderOptions::default();
        assert!(!opts.data_offsets.contains(&(custom_offset as u64)));
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid5, "{best:#?}");
        assert_eq!(best.data_offset, custom_offset as u64, "{best:#?}");
        assert_eq!(best.geometry.chunk_size, chunk as u64, "{best:#?}");
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);
    }

    #[test]
    fn finder_recovers_7disk_raid6_and_handles_zero_disks() {
        // 7-disk RAID 6 Left-Symmetric: exercises the Q-rotation O(N) deduction without 7! search.
        let chunk = 16 * K;
        let n = 7usize;
        let mut logical = vec![0u8; (n - 2) * 14 * chunk];
        fill_structured_data(&mut logical, 24 * K);
        write_mbr_and_gpt(&mut logical, 128);
        write_xfs(&mut logical, 64 * K);

        let raw = encode_raid6(ParityLayout::LeftSymmetric, n, chunk, &logical);
        let (shuffled, expected_order) = shuffle_with_offset(&raw, &[5, 2, 6, 0, 4, 1, 3], 0);
        let opts = FinderOptions::default();
        let results = find_raid_parameters(&shuffled, &opts);
        assert!(!results.is_empty());
        let best = &results[0];
        assert_eq!(best.geometry.level, RaidLevel::Raid6, "{best:#?}");
        assert_eq!(best.geometry.parity, ParityLayout::LeftSymmetric);
        assert_eq!(best.geometry.chunk_size, chunk as u64);
        assert_eq!(best.disk_order, expected_order, "{best:#?}");
        assert!(best.parity_match_rate.unwrap() > 0.99);
        assert_eq!(read_all(&best.open(&shuffled).unwrap()), logical);

        // All-zero disks must not produce false 100% parity candidates.
        let zeros: Vec<Arc<dyn BlockDevice>> = (0..3)
            .map(|_| Arc::new(MemoryBlockDevice::new(vec![0u8; 256 * K])) as Arc<dyn BlockDevice>)
            .collect();
        let zero_res = find_raid_parameters(&zeros, &opts);
        assert!(
            zero_res.is_empty(),
            "expected no candidates on blank disks: {zero_res:#?}"
        );
    }

    #[test]
    fn raid6_prescan_rejects_sparse_raid5_and_samples_across_sparse_raid6_and_raid10() {
        let chunk = 4 * K;

        // 1. 4-disk RAID 5 where 1 data chunk per stripe is all zeros (sparse zero chunk):
        //    `XOR(all 4) == 0` matches the zero disk, which must NOT false-score as RAID 6!
        let mut r5_logical = vec![0u8; 3 * 16 * chunk];
        for stripe in 0..16 {
            let base = stripe * 3 * chunk;
            for (i, b) in r5_logical[base..base + chunk].iter_mut().enumerate() {
                *b = ((stripe * 17 + i) & 0xFF) as u8 | 1;
            }
            for (i, b) in r5_logical[base + chunk..base + 2 * chunk]
                .iter_mut()
                .enumerate()
            {
                *b = ((stripe * 31 + i + 5) & 0xFF) as u8 | 1;
            }
            // Third data chunk in each stripe stays all-zero!
        }
        let r5_raw = encode_raid5(ParityLayout::LeftSymmetric, 4, chunk, &r5_logical);
        let r5_devs: Vec<Arc<dyn BlockDevice>> = r5_raw
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();
        let avail5 = r5_devs[0].len();
        let (pre_rate, pre_nz, observed_q) = raid6_prescan(&r5_devs, 0, avail5, chunk as u64, 32);
        assert!(pre_nz > 0);
        assert_eq!(
            pre_rate, 0.0,
            "sparse RAID 5 must not false-score as RAID 6"
        );
        assert!(observed_q.is_empty());

        // 2. Sparse RAID 6 where the first 80 stripes (> max_stripes = 16) are all zeros and
        //    non-zero data lives only in the second half of the disk.
        let total_stripes = 160usize;
        let mut r6_logical = vec![0u8; 2 * total_stripes * chunk];
        for stripe in 90..total_stripes {
            let base = stripe * 2 * chunk;
            for (i, b) in r6_logical[base..base + 2 * chunk].iter_mut().enumerate() {
                *b = ((stripe * 29 + i * 7 + 3) & 0xFF) as u8 | 1;
            }
        }
        let r6_raw = encode_raid6(ParityLayout::LeftSymmetric, 4, chunk, &r6_logical);
        let r6_devs: Vec<Arc<dyn BlockDevice>> = r6_raw
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();
        let avail6 = r6_devs[0].len();
        let (r6_pre, r6_nz, r6_q) = raid6_prescan(&r6_devs, 0, avail6, chunk as u64, 16);
        assert!(
            r6_nz >= 8,
            "expected spread samples to find non-zero stripes"
        );
        assert!(
            r6_pre > 0.99,
            "expected 100% RAID6 prescan match, got {r6_pre}"
        );
        assert!(!r6_q.is_empty());
        let (pq_rate, pq_nz) = raid6_verify_pq(
            &r6_devs,
            0,
            avail6,
            chunk as u64,
            ParityLayout::LeftSymmetric,
            &[0, 1, 2, 3],
            16,
        );
        assert!(pq_nz >= 8);
        assert!(pq_rate > 0.99);

        // 3. Sparse RAID 10 where the first 80 array chunks (> max_chunks = 16) are all zeros.
        let mut r10_logical = vec![0u8; 160 * chunk];
        for c in 90..160 {
            let base = c * chunk;
            for (i, b) in r10_logical[base..base + chunk].iter_mut().enumerate() {
                *b = ((c * 13 + i * 3 + 1) & 0xFF) as u8 | 1;
            }
        }
        let r10_raw = encode_raid10_near2(4, chunk, &r10_logical);
        let r10_devs: Vec<Arc<dyn BlockDevice>> = r10_raw
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();
        let avail10 = r10_devs[0].len();
        let (m_rate, m_nz) = raid10_mirror_match_rate(
            &r10_devs,
            0,
            avail10,
            chunk as u64,
            Raid10Layout {
                near: 2,
                far: 1,
                offset: false,
            },
            &[0, 1, 2, 3],
            16,
        );
        assert!(
            m_nz >= 8,
            "expected spread samples to find non-zero RAID10 chunks"
        );
        assert!(m_rate > 0.99);
    }
}
