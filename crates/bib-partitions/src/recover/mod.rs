//! Lost-partition recovery: signature-driven raw scanning.
//!
//! When a partition table is wiped, overwritten (for example by a new, smaller table) or
//! was never written, the filesystems themselves usually survive. [`scan_lost_partitions`]
//! looks for their superblocks and boot sectors and turns every validated hit into a
//! [`RecoveredPartition`] with an exact start offset and byte length.
//!
//! Two modes are offered ([`ScanMode`]):
//!
//! * **Smart** reads only small probe windows (28 KiB) at every 1 MiB boundary, at the
//!   offsets named by any surviving primary/backup GPT or MBR entry, at the classic
//!   63-sector/2048-sector starts, and right after the end of every partition found so far
//!   (aligned to the sector, 4 KiB and 1 MiB). This finds nearly every partition created
//!   by a modern partitioning tool while reading about 2% of the disk.
//! * **Deep** reads the whole range sequentially and tests every `step_bytes` boundary
//!   (512 by default). It also finds backup structures (NTFS backup boot sector, FAT32 and
//!   exFAT backup boot regions, HFS+ alternate volume header, ext backup superblocks, Btrfs
//!   mirror superblocks, XFS secondary superblocks, ZFS labels L1–L3, the LUKS2 secondary
//!   header, F2FS's second superblock, the classic HFS alternate MDB, bcachefs layout
//!   superblock copies, the JFS secondary superblock), so a filesystem whose first
//!   sectors were destroyed is still located at its true start.
//!
//! Every hit is cross-checked before it is reported (for example the `$MFT` record of an
//! NTFS boot sector, the FAT media byte, a second superblock copy, the APFS checkpoint
//! superblock copy, or the XFS AGF sequence number) and the outcome is reflected in the
//! [`RecoveredPartition::confidence`]. Internal copies (backup superblocks inside a found
//! filesystem) are merged into the filesystem they belong to.
//!
//! The scanner only reads; reads that fail are counted and skipped.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bib_io::{BlockDevice, TolerantBlockDevice};
use serde::{Deserialize, Serialize};

use crate::{discover_partitions, gpt, mbr, PartitionScheme, PartitionTypeHint, Result};

mod probes;

use probes::{
    probe_apfs, probe_bcachefs, probe_bitlocker, probe_btrfs, probe_exfat, probe_ext, probe_f2fs,
    probe_fat, probe_hfs, probe_hfsplus, probe_jfs, probe_luks, probe_ntfs, probe_optical,
    probe_refs, probe_reiser, probe_ufs, probe_xfs, probe_zfs, BCACHE_MAGIC, BCHFS_MAGIC,
    BITLOCKER_GUID, BITLOCKER_TO_GO_GUID_OFF,
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;

/// Filesystem or container recognized by the lost-partition scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RecoveredFsKind {
    /// APFS container (`NXSB`).
    Apfs,
    /// HFS+ or HFSX.
    HfsPlus,
    /// NTFS.
    Ntfs,
    /// exFAT.
    ExFat,
    /// FAT12.
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32.
    Fat32,
    /// ext2.
    Ext2,
    /// ext3 (journaled ext2).
    Ext3,
    /// ext4.
    Ext4,
    /// Btrfs.
    Btrfs,
    /// XFS.
    Xfs,
    /// ZFS vdev (pool member).
    Zfs,
    /// ReFS.
    ReFs,
    /// F2FS.
    F2fs,
    /// ISO 9660.
    Iso9660,
    /// UDF.
    Udf,
    /// UFS1 (BSD FFS).
    Ufs1,
    /// UFS2.
    Ufs2,
    /// LUKS1 encrypted container.
    Luks1,
    /// LUKS2 encrypted container.
    Luks2,
    /// BitLocker encrypted volume.
    BitLocker,
    /// Classic HFS ("Mac OS Standard", `BD` master directory block without an embedded
    /// HFS+ volume; an HFS wrapper around HFS+ is reported as [`HfsPlus`](Self::HfsPlus)).
    Hfs,
    /// bcachefs member device.
    Bcachefs,
    /// ReiserFS (3.5 or 3.6 format).
    ReiserFs,
    /// IBM JFS.
    Jfs,
    /// A surviving partition-table entry whose contents carry no known signature.
    Unknown,
}

impl RecoveredFsKind {
    /// Normalized partition type for this filesystem.
    pub fn type_hint(self) -> PartitionTypeHint {
        match self {
            Self::Apfs => PartitionTypeHint::Apfs,
            Self::HfsPlus | Self::Hfs => PartitionTypeHint::HfsPlus,
            Self::Ntfs | Self::ExFat | Self::ReFs | Self::BitLocker => {
                PartitionTypeHint::MicrosoftBasicData
            }
            Self::Fat12 => PartitionTypeHint::Fat12,
            Self::Fat16 => PartitionTypeHint::Fat16,
            Self::Fat32 => PartitionTypeHint::Fat32,
            Self::Ext2
            | Self::Ext3
            | Self::Ext4
            | Self::Btrfs
            | Self::Xfs
            | Self::F2fs
            | Self::Zfs
            | Self::Ufs1
            | Self::Ufs2
            | Self::Luks1
            | Self::Luks2
            | Self::Bcachefs
            | Self::ReiserFs
            | Self::Jfs => PartitionTypeHint::LinuxFilesystem,
            Self::Iso9660 | Self::Udf | Self::Unknown => PartitionTypeHint::Unknown,
        }
    }

    /// Short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Apfs => "APFS",
            Self::HfsPlus => "HFS+",
            Self::Ntfs => "NTFS",
            Self::ExFat => "exFAT",
            Self::Fat12 => "FAT12",
            Self::Fat16 => "FAT16",
            Self::Fat32 => "FAT32",
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::Btrfs => "Btrfs",
            Self::Xfs => "XFS",
            Self::Zfs => "ZFS",
            Self::ReFs => "ReFS",
            Self::F2fs => "F2FS",
            Self::Iso9660 => "ISO 9660",
            Self::Udf => "UDF",
            Self::Ufs1 => "UFS1",
            Self::Ufs2 => "UFS2",
            Self::Luks1 => "LUKS1",
            Self::Luks2 => "LUKS2",
            Self::BitLocker => "BitLocker",
            Self::Hfs => "HFS",
            Self::Bcachefs => "bcachefs",
            Self::ReiserFs => "ReiserFS",
            Self::Jfs => "JFS",
            Self::Unknown => "unknown",
        }
    }

    /// Filesystems whose internal copies are merged (all FAT and ext variants compare
    /// equal here).
    fn family(self) -> u8 {
        match self {
            Self::Fat12 | Self::Fat16 | Self::Fat32 => 1,
            Self::Ext2 | Self::Ext3 | Self::Ext4 => 2,
            Self::Iso9660 | Self::Udf => 3,
            Self::Luks1 | Self::Luks2 => 4,
            Self::Ufs1 | Self::Ufs2 => 5,
            other => 10 + other as u8,
        }
    }
}

/// How thoroughly to scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Probe 1 MiB boundaries, table-derived offsets and follow-on offsets only.
    #[default]
    Smart,
    /// Read everything and test every `step_bytes` boundary.
    Deep,
}

/// Options of [`scan_lost_partitions`].
#[derive(Debug, Clone)]
pub struct PartitionScanOptions {
    /// Smart or deep scan.
    pub mode: ScanMode,
    /// Candidate granularity of a deep scan in bytes (rounded up to a multiple of 512;
    /// default 512). Smart scans use a 1 MiB grid plus follow-on candidates.
    pub step_bytes: u64,
    /// First byte of the scanned range.
    pub start_bytes: u64,
    /// End (exclusive) of the scanned range; `None` = end of the device.
    pub end_bytes: Option<u64>,
    /// Drop partitions that start where a partition of the live table starts.
    pub exclude_live_table: bool,
    /// Upper bound on reported partitions (the most confident are kept).
    pub max_results: usize,
    /// Cooperative cancellation: the scan stops soon after this becomes `true`.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for PartitionScanOptions {
    fn default() -> Self {
        Self {
            mode: ScanMode::Smart,
            step_bytes: 512,
            start_bytes: 0,
            end_bytes: None,
            exclude_live_table: false,
            max_results: 1024,
            stop_flag: None,
        }
    }
}

impl PartitionScanOptions {
    /// Deep-scan options with the given candidate step.
    pub fn deep(step_bytes: u64) -> Self {
        Self {
            mode: ScanMode::Deep,
            step_bytes,
            ..Self::default()
        }
    }

    fn stopped(&self) -> bool {
        self.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }
}

/// Progress of a running scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PartitionScanProgress {
    /// Bytes of the range processed so far.
    pub bytes_done: u64,
    /// Size of the scanned range.
    pub bytes_total: u64,
    /// Validated hits so far (before de-duplication).
    pub hits: usize,
}

/// One partition found by the raw scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredPartition {
    /// Byte offset of the partition on the device.
    pub offset_bytes: u64,
    /// Length in bytes (see [`len_exact`](Self::len_exact)).
    pub len_bytes: u64,
    /// `false` when the filesystem does not record its size (LUKS1, LUKS2 with a dynamic
    /// segment); the length then extends to the next partition or the end of the device.
    pub len_exact: bool,
    /// Filesystem or container found.
    pub kind: RecoveredFsKind,
    /// Normalized partition type.
    pub type_hint: PartitionTypeHint,
    /// Volume label, if the filesystem stores one where the scanner can read it.
    pub label: Option<String>,
    /// Filesystem UUID / serial number, if any.
    pub uuid: Option<String>,
    /// Filesystem block or cluster size in bytes, if known.
    pub block_size: Option<u32>,
    /// 0–100: how strongly the on-disk evidence supports this partition.
    pub confidence: u8,
    /// Which structures were found (for example `"primary boot sector"`, `"$MFT"`).
    pub evidence: Vec<String>,
    /// A partition of the live table starts at the same offset.
    pub in_live_table: bool,
    /// Start of an enclosing, more confident partition of another kind, if this hit lies
    /// inside one (for example a disk image stored as a file).
    pub nested_in: Option<u64>,
}

impl RecoveredPartition {
    /// Exclusive end offset in bytes.
    pub fn end_bytes(&self) -> u64 {
        self.offset_bytes.saturating_add(self.len_bytes)
    }

    fn new(kind: RecoveredFsKind, offset: u64, len: u64, confidence: u8, evidence: &str) -> Self {
        Self {
            offset_bytes: offset,
            len_bytes: len,
            len_exact: len > 0,
            kind,
            type_hint: kind.type_hint(),
            label: None,
            uuid: None,
            block_size: None,
            confidence: confidence.min(100),
            evidence: vec![evidence.to_string()],
            in_live_table: false,
            nested_in: None,
        }
    }

    fn with_label(mut self, label: Option<String>) -> Self {
        self.label = label.filter(|l| !l.is_empty());
        self
    }

    fn with_uuid(mut self, uuid: Option<String>) -> Self {
        self.uuid = uuid.filter(|u| !u.is_empty());
        self
    }

    fn with_block(mut self, bs: u64) -> Self {
        self.block_size = u32::try_from(bs).ok();
        self
    }
}

/// Outcome of [`scan_lost_partitions`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LostPartitionScan {
    /// Recovered partitions, sorted by offset.
    pub partitions: Vec<RecoveredPartition>,
    /// Scheme of the live partition table (if one was readable).
    pub live_scheme: Option<PartitionScheme>,
    /// Bytes of the range processed.
    pub bytes_scanned: u64,
    /// Bytes that could not be read (skipped).
    pub unreadable_bytes: u64,
    /// `true` if the scan stopped early because of the stop flag.
    pub cancelled: bool,
}

// ---------------------------------------------------------------------------------------
// Signature table
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Probe {
    Ntfs,
    ExFat,
    Fat,
    BitLocker,
    ReFs,
    Apfs,
    HfsPlus,
    Ext,
    Btrfs,
    Xfs,
    Zfs,
    F2fs,
    Optical,
    Ufs,
    Luks,
    Luks2Secondary,
    Hfs,
    Bcachefs,
    Reiser,
    Jfs,
}

/// A magic value at `rel` bytes from a candidate offset; the probe receives the candidate
/// offset plus `struct_rel` (the start of the structure the magic belongs to).
struct Sig {
    rel: usize,
    magic: &'static [u8],
    probe: Probe,
    struct_rel: u64,
}

const fn sig(rel: usize, magic: &'static [u8], probe: Probe, struct_rel: u64) -> Sig {
    Sig {
        rel,
        magic,
        probe,
        struct_rel,
    }
}

const SIGS: &[Sig] = &[
    sig(3, b"NTFS    ", Probe::Ntfs, 0),
    sig(3, b"EXFAT   ", Probe::ExFat, 0),
    sig(510, &[0x55, 0xAA], Probe::Fat, 0),
    sig(3, b"-FVE-FS-", Probe::BitLocker, 0),
    // BitLocker To Go: a FAT32-looking `MSWIN4.1` boot sector naming the BitLocker GUID.
    sig(
        BITLOCKER_TO_GO_GUID_OFF,
        &BITLOCKER_GUID,
        Probe::BitLocker,
        0,
    ),
    sig(3, b"ReFS\0\0\0\0", Probe::ReFs, 0),
    sig(32, b"NXSB", Probe::Apfs, 0),
    sig(1024, b"H+\0\x04", Probe::HfsPlus, 1024),
    sig(1024, b"HX\0\x05", Probe::HfsPlus, 1024),
    sig(0, b"H+\0\x04", Probe::HfsPlus, 0),
    sig(0, b"HX\0\x05", Probe::HfsPlus, 0),
    sig(1080, &[0x53, 0xEF], Probe::Ext, 1024),
    sig(56, &[0x53, 0xEF], Probe::Ext, 0),
    sig(65_600, b"_BHRfS_M", Probe::Btrfs, 65_536),
    sig(64, b"_BHRfS_M", Probe::Btrfs, 0),
    sig(0, b"XFSB", Probe::Xfs, 0),
    sig(131_072, &[0x0C, 0xB1, 0xBA, 0, 0, 0, 0, 0], Probe::Zfs, 0),
    sig(131_072, &[0, 0, 0, 0, 0, 0xBA, 0xB1, 0x0C], Probe::Zfs, 0),
    sig(1024, &[0x10, 0x20, 0xF5, 0xF2], Probe::F2fs, 1024),
    sig(5120, &[0x10, 0x20, 0xF5, 0xF2], Probe::F2fs, 5120),
    sig(32_769, b"CD001", Probe::Optical, 0),
    sig(32_769, b"BEA01", Probe::Optical, 0),
    sig(8192 + 1372, &[0x54, 0x19, 0x01, 0x00], Probe::Ufs, 0),
    sig(8192 + 1372, &[0x00, 0x01, 0x19, 0x54], Probe::Ufs, 0),
    sig(65_536 + 1372, &[0x19, 0x01, 0x54, 0x19], Probe::Ufs, 0),
    sig(65_536 + 1372, &[0x19, 0x54, 0x01, 0x19], Probe::Ufs, 0),
    sig(0, b"LUKS\xBA\xBE", Probe::Luks, 0),
    sig(0, b"SKUL\xBA\xBE", Probe::Luks2Secondary, 0),
    // Classic HFS master directory block (primary at +1024, alternate 1024 bytes before
    // the end of the volume).
    sig(1024, b"BD", Probe::Hfs, 1024),
    sig(0, b"BD", Probe::Hfs, 0),
    // bcachefs superblock magic (byte 24 of `bch_sb`; primary at sector 8, layout
    // copies elsewhere carry their own sector number).
    sig(4096 + 24, &BCACHE_MAGIC, Probe::Bcachefs, 4096),
    sig(4096 + 24, &BCHFS_MAGIC, Probe::Bcachefs, 4096),
    sig(24, &BCACHE_MAGIC, Probe::Bcachefs, 0),
    sig(24, &BCHFS_MAGIC, Probe::Bcachefs, 0),
    // ReiserFS superblock magic (byte 52; superblock at 64 KiB, old 3.5 at 8 KiB).
    sig(65_536 + 52, b"ReIsEr2Fs", Probe::Reiser, 65_536),
    sig(65_536 + 52, b"ReIsEr3Fs", Probe::Reiser, 65_536),
    sig(65_536 + 52, b"ReIsErFs", Probe::Reiser, 65_536),
    sig(8192 + 52, b"ReIsErFs", Probe::Reiser, 8192),
    // JFS aggregate superblock (primary at 32 KiB, secondary at 60 KiB).
    sig(0x8000, b"JFS1", Probe::Jfs, 0x8000),
    sig(0xF000, b"JFS1", Probe::Jfs, 0xF000),
    sig(0, b"JFS1", Probe::Jfs, 0),
];

/// Bytes after a candidate offset that the signature table looks at.
const WINDOW_SPAN: usize = 132 * 1024;

/// Regions of the probe window a smart scan reads (all signatures fall inside them).
const SMART_REGIONS: &[(usize, usize)] = &[
    (0, 12 * 1024),
    (32 * 1024, 4096),
    (60 * 1024, 8192),
    (128 * 1024, 4096),
];

/// `true` if one of the lost-partition scanner's filesystem / volume / container
/// signatures sits at device offset `offset` (used to judge which sector size makes an
/// MBR's partition offsets land on real volumes).
pub(crate) fn has_volume_signature(dev: &dyn BlockDevice, offset: u64) -> bool {
    let Some(left) = dev.len().checked_sub(offset).filter(|&l| l > 0) else {
        return false;
    };
    let n = usize::try_from(left.min(WINDOW_SPAN as u64)).unwrap_or(0);
    let Some(window) = read(dev, offset, n) else {
        return false;
    };
    SIGS.iter().any(|s| sig_matches(&window, 0, s))
}

fn sig_matches(window: &[u8], pos: usize, s: &Sig) -> bool {
    pos.checked_add(s.rel)
        .and_then(|a| a.checked_add(s.magic.len()).map(|b| (a, b)))
        .and_then(|(a, b)| window.get(a..b))
        .is_some_and(|w| w == s.magic)
}

// ---------------------------------------------------------------------------------------
// The scanner
// ---------------------------------------------------------------------------------------

/// Upper bound on raw hits kept before consolidation (bounds memory on pathological disks).
const MAX_HITS: usize = 200_000;
/// Upper bound on remembered (probe, offset) pairs.
const MAX_PROBED: usize = 1 << 20;

struct Scanner<'a> {
    dev: &'a dyn BlockDevice,
    probed: HashSet<(Probe, u64)>,
    hits: Vec<RecoveredPartition>,
}

impl Scanner<'_> {
    /// Tests every signature at candidate `pos` of `window` (which starts at device offset
    /// `base`).
    fn check(&mut self, window: &[u8], base: u64, pos: usize) {
        let Some(cand) = base.checked_add(pos as u64) else {
            return;
        };
        for s in SIGS {
            if !sig_matches(window, pos, s) {
                continue;
            }
            let Some(at) = cand.checked_add(s.struct_rel) else {
                continue;
            };
            if self.probed.len() >= MAX_PROBED {
                // Only nearby duplicates matter; forgetting old ones bounds memory.
                self.probed.clear();
            }
            if !self.probed.insert((s.probe, at)) || self.hits.len() >= MAX_HITS {
                continue;
            }
            for hit in run_probe(self.dev, s.probe, at) {
                if hit.end_bytes() <= self.dev.len().saturating_add(MIB) || !hit.len_exact {
                    self.hits.push(hit);
                }
            }
        }
    }
}

/// A probe that can return the `alt`-th of several equally plausible placements.
type RankedProbe = fn(&dyn BlockDevice, u64, usize) -> Option<RecoveredPartition>;

fn run_probe(dev: &dyn BlockDevice, probe: Probe, at: u64) -> Vec<RecoveredPartition> {
    let ranked: Option<RankedProbe> = match probe {
        Probe::Ntfs => Some(probe_ntfs),
        Probe::ExFat => Some(probe_exfat),
        Probe::Fat => Some(probe_fat),
        Probe::Apfs => Some(probe_apfs),
        Probe::HfsPlus => Some(probe_hfsplus),
        Probe::Zfs => Some(probe_zfs),
        Probe::F2fs => Some(probe_f2fs),
        Probe::Hfs => Some(probe_hfs),
        Probe::Reiser => Some(probe_reiser),
        Probe::Jfs => Some(probe_jfs),
        _ => None,
    };
    if let Some(f) = ranked {
        // Equally plausible start hypotheses are all reported; `consolidate` keeps the one
        // that fits best between the other partitions.
        let mut out: Vec<RecoveredPartition> = (0..4).map_while(|alt| f(dev, at, alt)).collect();
        if out.len() > 1 {
            for p in &mut out {
                p.confidence = p.confidence.saturating_sub(15);
                p.evidence.push("ambiguous start".into());
            }
        }
        return out;
    }
    let single = match probe {
        Probe::BitLocker => probe_bitlocker(dev, at),
        Probe::ReFs => probe_refs(dev, at),
        Probe::Ext => probe_ext(dev, at),
        Probe::Btrfs => probe_btrfs(dev, at),
        Probe::Xfs => probe_xfs(dev, at),
        Probe::Optical => probe_optical(dev, at),
        Probe::Ufs => probe_ufs(dev, at),
        Probe::Luks => probe_luks(dev, at, false),
        Probe::Luks2Secondary => probe_luks(dev, at, true),
        Probe::Bcachefs => probe_bcachefs(dev, at),
        _ => None,
    };
    single.into_iter().collect()
}

/// Scans `dev` for filesystems whose partition-table entries are missing.
///
/// `on_progress` is called periodically. The scan honours
/// [`PartitionScanOptions::stop_flag`]; a cancelled scan returns what it found so far with
/// [`LostPartitionScan::cancelled`] set.
pub fn scan_lost_partitions<F>(
    dev: &dyn BlockDevice,
    opts: &PartitionScanOptions,
    mut on_progress: F,
) -> Result<LostPartitionScan>
where
    F: FnMut(&PartitionScanProgress),
{
    let dev_len = dev.len();
    let start = opts.start_bytes.min(dev_len);
    let end = opts.end_bytes.unwrap_or(dev_len).clamp(start, dev_len);
    let live = discover_partitions(dev).ok();
    // Unreadable sectors are zero-filled one sector at a time instead of failing (and
    // skipping) a whole multi-MiB scan window; disconnects still propagate.
    let tolerant = TolerantBlockDevice::with_sector_size(dev, 512);
    let mut scanner = Scanner {
        dev: &tolerant,
        probed: HashSet::new(),
        hits: Vec::new(),
    };
    let mut report = LostPartitionScan {
        live_scheme: live.as_ref().map(|t| t.scheme),
        ..LostPartitionScan::default()
    };

    // Offsets named by any surviving table (primary or backup GPT, MBR entries even when
    // the 0x55AA signature is gone).
    let table_entries = table_candidates(dev, live.as_ref());
    let mut extra: BTreeSet<u64> = table_entries.keys().copied().collect();
    for o in [63 * 512, 2048 * 512, 64 * KIB, 128 * KIB, 4 * KIB, 0] {
        extra.insert(o);
    }

    match opts.mode {
        ScanMode::Deep => deep_scan(
            &mut scanner,
            opts,
            start,
            end,
            &extra,
            &mut report,
            &mut on_progress,
        )?,
        ScanMode::Smart => smart_scan(
            &mut scanner,
            opts,
            start,
            end,
            extra,
            &mut report,
            &mut on_progress,
        )?,
    }

    let mut hits = std::mem::take(&mut scanner.hits);
    // Table entries with no recognizable contents are still worth reporting.
    for (off, (len, hint, from)) in &table_entries {
        if *off < start || *off >= end || hits.iter().any(|h| h.offset_bytes == *off) {
            continue;
        }
        let mut p = RecoveredPartition::new(RecoveredFsKind::Unknown, *off, *len, 35, from);
        p.type_hint = *hint;
        hits.push(p);
    }
    report.unreadable_bytes = report
        .unreadable_bytes
        .saturating_add((tolerant.bad_sector_count() as u64).saturating_mul(512));
    let stopped = || opts.stopped();
    let (mut parts, consolidation_cancelled) = consolidate(hits, dev_len, &stopped);
    report.cancelled |= consolidation_cancelled;
    for p in &mut parts {
        if let Some((_, _, from)) = table_entries.get(&p.offset_bytes) {
            if !p.evidence.iter().any(|e| e == from) {
                p.evidence.push(from.clone());
                p.confidence = p.confidence.saturating_add(5).min(100);
            }
        }
        p.in_live_table = live.as_ref().is_some_and(|t| {
            t.partitions
                .iter()
                .any(|lp| lp.offset_bytes == p.offset_bytes && lp.len_bytes > 0)
        });
    }
    if opts.exclude_live_table {
        parts.retain(|p| !p.in_live_table);
    }
    if parts.len() > opts.max_results {
        let mut by_conf: Vec<usize> = (0..parts.len()).collect();
        by_conf
            .sort_by_key(|&i| std::cmp::Reverse(parts.get(i).map(|p| p.confidence).unwrap_or(0)));
        let keep: HashSet<usize> = by_conf.into_iter().take(opts.max_results).collect();
        parts = parts
            .into_iter()
            .enumerate()
            .filter(|(i, _)| keep.contains(i))
            .map(|(_, p)| p)
            .collect();
    }
    report.partitions = parts;
    Ok(report)
}

type TableEntries = BTreeMap<u64, (u64, PartitionTypeHint, String)>;

fn table_candidates(dev: &dyn BlockDevice, live: Option<&crate::PartitionTable>) -> TableEntries {
    let mut out = TableEntries::new();
    let mut add = |off: u64, len: u64, hint: PartitionTypeHint, from: &str| {
        if off > 0 && len > 0 && off < dev.len() {
            out.entry(off).or_insert((len, hint, from.to_string()));
        }
    };
    if let Some(t) = live {
        for p in &t.partitions {
            if p.type_hint != PartitionTypeHint::Extended {
                add(
                    p.offset_bytes,
                    p.len_bytes,
                    p.type_hint,
                    "live partition table",
                );
            }
        }
    }
    for ss in [512u32, 4096] {
        let backups = gpt::backup_header_lbas(dev, ss)
            .into_iter()
            .map(|lba| (lba, "backup GPT entry"));
        for (lba, from) in std::iter::once((1u64, "primary GPT entry")).chain(backups) {
            if let Ok(Some(g)) = gpt::read_gpt_at(dev, ss, lba) {
                for p in &g.partitions {
                    if let (Some(o), Some(l)) = (p.byte_offset(ss), p.byte_len(ss)) {
                        add(o, l, gpt::type_hint_for_guid(&p.type_guid), from);
                    }
                }
            }
        }
    }
    // Primary MBR entries, accepted even without the boot signature.
    if let Some(sector) = read(dev, 0, 512) {
        for i in 0..4usize {
            let Some(e) = sector
                .get(446 + i * 16..462 + i * 16)
                .and_then(|b| mbr::MbrEntry::parse(b).ok())
            else {
                continue;
            };
            if e.is_empty() || e.partition_type == 0xEE || e.is_extended() {
                continue;
            }
            let off = u64::from(e.start_lba) * 512;
            let len = u64::from(e.sector_count) * 512;
            if off.saturating_add(len) <= dev.len() {
                add(
                    off,
                    len,
                    mbr::type_hint_for_mbr_type(e.partition_type),
                    "MBR entry",
                );
            }
        }
    }
    out
}

fn progress<F: FnMut(&PartitionScanProgress)>(
    f: &mut F,
    done: u64,
    total: u64,
    scanner: &Scanner<'_>,
) {
    f(&PartitionScanProgress {
        bytes_done: done,
        bytes_total: total,
        hits: scanner.hits.len(),
    });
}

/// Reads as much of `[off, off + buf.len())` as exists, zero-filling the rest.
///
/// Returns `Ok(false)` on an ordinary read error (the window stays partly zero) and
/// `Err` when the device itself is gone ([`bib_io::device::is_fatal_device_error`]):
/// a disconnected disk must abort the scan, not be read as endless zeros.
fn fill(dev: &dyn BlockDevice, off: u64, buf: &mut [u8]) -> std::io::Result<bool> {
    buf.fill(0);
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match dev.read_at(off.saturating_add(done as u64), rest) {
            Ok(0) => break,
            Ok(n) => done = done.saturating_add(n),
            Err(e) if bib_io::device::is_fatal_device_error(&e) => return Err(e),
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

const DEEP_CHUNK: usize = 4 << 20;

fn deep_scan<F: FnMut(&PartitionScanProgress)>(
    scanner: &mut Scanner<'_>,
    opts: &PartitionScanOptions,
    start: u64,
    end: u64,
    extra: &BTreeSet<u64>,
    report: &mut LostPartitionScan,
    on_progress: &mut F,
) -> std::io::Result<()> {
    let step = opts.step_bytes.max(512).div_ceil(512).saturating_mul(512);
    let total = end - start;
    // Candidates are multiples of `step` (absolute), so align the first one up.
    let mut chunk_start = start.div_ceil(step).saturating_mul(step);
    let mut buf = vec![0u8; DEEP_CHUNK + WINDOW_SPAN];
    let chunk_len = (DEEP_CHUNK as u64 / step).max(1) * step;
    // Table-derived and conventional offsets that are not on the step grid.
    let mut off_grid: Vec<u64> = extra
        .iter()
        .copied()
        .filter(|&o| o >= start && o < end && o % step != 0)
        .collect();
    off_grid.sort_unstable();
    if !off_grid.is_empty() {
        let mut w = vec![0u8; WINDOW_SPAN];
        for o in off_grid {
            if fill(scanner.dev, o, &mut w)? {
                scanner.check(&w, o, 0);
            }
        }
    }
    while chunk_start < end {
        if opts.stopped() {
            report.cancelled = true;
            break;
        }
        let this_len = chunk_len.min(end - chunk_start);
        let want = usize::try_from(this_len)
            .unwrap_or(DEEP_CHUNK)
            .saturating_add(WINDOW_SPAN)
            .min(buf.len());
        let Some(window) = buf.get_mut(..want) else {
            break;
        };
        if fill(scanner.dev, chunk_start, window)? {
            let mut pos = 0u64;
            while pos < this_len {
                scanner.check(window, chunk_start, pos as usize);
                pos += step;
            }
        } else {
            // Retry sector-by-sector windows so one bad sector does not hide a chunk.
            report.unreadable_bytes = report.unreadable_bytes.saturating_add(this_len);
            let mut pos = 0u64;
            let mut w = vec![0u8; WINDOW_SPAN];
            while pos < this_len {
                if fill(scanner.dev, chunk_start + pos, &mut w)? {
                    scanner.check(&w, chunk_start + pos, 0);
                }
                pos += step.max(64 * KIB);
            }
        }
        chunk_start = chunk_start.saturating_add(this_len);
        report.bytes_scanned = chunk_start.min(end) - start;
        progress(on_progress, report.bytes_scanned, total, scanner);
    }
    Ok(())
}

fn smart_scan<F: FnMut(&PartitionScanProgress)>(
    scanner: &mut Scanner<'_>,
    opts: &PartitionScanOptions,
    start: u64,
    end: u64,
    mut extra: BTreeSet<u64>,
    report: &mut LostPartitionScan,
    on_progress: &mut F,
) -> std::io::Result<()> {
    let total = end - start;
    let mut window = vec![0u8; WINDOW_SPAN];
    let mut cursor = start;
    let mut seen_hits = 0usize;
    let mut since_progress = 0u32;
    loop {
        if opts.stopped() {
            report.cancelled = true;
            break;
        }
        let grid = cursor.div_ceil(MIB).saturating_mul(MIB);
        let extra_next = extra.range(cursor..).next().copied();
        let cand = match extra_next {
            Some(e) if e < grid => e,
            _ => grid,
        };
        if cand >= end {
            break;
        }
        window.fill(0);
        let mut ok = true;
        for &(r, l) in SMART_REGIONS {
            if let Some(w) = window.get_mut(r..r + l) {
                ok &= fill(scanner.dev, cand.saturating_add(r as u64), w)?;
            }
        }
        if !ok {
            report.unreadable_bytes = report.unreadable_bytes.saturating_add(512);
        }
        scanner.check(&window, cand, 0);
        // Follow-on candidates: partitions are usually packed back to back.
        for hit in scanner.hits.iter().skip(seen_hits) {
            let e = hit.end_bytes();
            if hit.len_exact && e > cand {
                for a in [512, 4 * KIB, MIB] {
                    extra.insert(e.div_ceil(a).saturating_mul(a));
                }
                // Hybrid ISO images and some tools leave a small gap.
                extra.insert(e.saturating_add(32 * KIB));
            }
        }
        seen_hits = scanner.hits.len();
        cursor = cand.saturating_add(1);
        report.bytes_scanned = cursor.min(end) - start;
        since_progress += 1;
        if since_progress >= 256 {
            since_progress = 0;
            progress(on_progress, report.bytes_scanned, total, scanner);
        }
    }
    report.bytes_scanned = if report.cancelled {
        report.bytes_scanned
    } else {
        total
    };
    progress(on_progress, report.bytes_scanned, total, scanner);
    Ok(())
}

/// Most distinct hits (after merging same-start duplicates) that consolidation
/// compares pairwise; the most confident are kept. Bounds the quadratic passes on
/// pathological disks (up to [`MAX_HITS`] raw hits).
const MAX_CONSOLIDATE: usize = 8192;

/// Merges duplicate hits, absorbs internal copies and fills unknown lengths.
///
/// Returns the partitions and whether `stopped` interrupted the work (the partial
/// result is still usable: unprocessed hits are kept as they are).
fn consolidate(
    mut hits: Vec<RecoveredPartition>,
    dev_len: u64,
    stopped: &dyn Fn() -> bool,
) -> (Vec<RecoveredPartition>, bool) {
    let cancelled = std::cell::Cell::new(false);
    let check = |i: usize| {
        if !cancelled.get() && i & 255 == 0 && stopped() {
            cancelled.set(true);
        }
        cancelled.get()
    };
    // 1. Same start, same family: merge evidence.
    hits.sort_by(|a, b| {
        (
            a.offset_bytes,
            a.kind.family(),
            std::cmp::Reverse(a.confidence),
        )
            .cmp(&(
                b.offset_bytes,
                b.kind.family(),
                std::cmp::Reverse(b.confidence),
            ))
    });
    let mut merged: Vec<RecoveredPartition> = Vec::new();
    for h in hits {
        if let Some(last) = merged.last_mut() {
            if last.offset_bytes == h.offset_bytes && last.kind.family() == h.kind.family() {
                for e in h.evidence {
                    if !last.evidence.contains(&e) {
                        last.evidence.push(e);
                        last.confidence = last.confidence.saturating_add(5).min(100);
                    }
                }
                if last.label.is_none() {
                    last.label = h.label;
                }
                if last.uuid.is_none() {
                    last.uuid = h.uuid;
                }
                if !last.len_exact && h.len_exact {
                    last.len_bytes = h.len_bytes;
                    last.len_exact = true;
                }
                continue;
            }
        }
        merged.push(h);
    }
    // 2. Absorb internal copies: a hit inside a more confident hit of the same family
    //    (and the same UUID when both have one) is part of that filesystem.
    merged.sort_by_key(|p| {
        (
            std::cmp::Reverse(p.confidence),
            std::cmp::Reverse(p.len_bytes),
        )
    });
    merged.truncate(MAX_CONSOLIDATE);
    let mut accepted: Vec<RecoveredPartition> = Vec::new();
    for (i, h) in merged.into_iter().enumerate() {
        let absorbed = !check(i)
            && accepted.iter().any(|a| {
                let inside = h.offset_bytes >= a.offset_bytes
                    && h.offset_bytes < a.end_bytes()
                    && (!h.len_exact || h.end_bytes() <= a.end_bytes() || !a.len_exact);
                inside && same_fs(a, &h)
            });
        if !absorbed {
            accepted.push(h);
        }
    }
    // 3. Alternative placements of one filesystem (ambiguous starts) overlap each other:
    //    keep the placement that collides with the fewest other partitions.
    let overlaps = |a: &RecoveredPartition, b: &RecoveredPartition| {
        a.offset_bytes < b.end_bytes() && b.offset_bytes < a.end_bytes()
    };
    let n = accepted.len();
    let mut drop = vec![false; n];
    // Conflict counts do not depend on what is dropped: compute each once (O(n^2))
    // instead of twice per overlapping pair (O(n^3)).
    let mut conflicts: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        if check(i) {
            break;
        }
        for j in i + 1..n {
            let (Some(a), Some(b)) = (accepted.get(i), accepted.get(j)) else {
                continue;
            };
            if drop.get(i) == Some(&true) || drop.get(j) == Some(&true) {
                continue;
            }
            if !(overlaps(a, b) && same_fs(a, b) && a.uuid.is_some()) {
                continue;
            }
            let mut count = |k: usize| -> usize {
                if let Some(Some(c)) = conflicts.get(k) {
                    return *c;
                }
                let Some(x) = accepted.get(k) else {
                    return 0;
                };
                let c = accepted
                    .iter()
                    .filter(|o| {
                        !same_fs(o, x) && overlaps(o, x) && o.offset_bytes != x.offset_bytes
                    })
                    .count();
                if let Some(slot) = conflicts.get_mut(k) {
                    *slot = Some(c);
                }
                c
            };
            let loser = if count(j) < count(i) { i } else { j };
            if let Some(d) = drop.get_mut(loser) {
                *d = true;
            }
        }
    }
    let mut accepted: Vec<RecoveredPartition> = accepted
        .into_iter()
        .zip(drop)
        .filter(|(_, d)| !d)
        .map(|(p, _)| p)
        .collect();
    // 4. Hits strictly inside a more confident partition of another kind are flagged
    //    (disk images stored as files, nested volumes).
    if !cancelled.get() {
        let snapshot = accepted.clone();
        for (i, h) in accepted.iter_mut().enumerate() {
            if check(i) {
                break;
            }
            let outer = snapshot.iter().find(|a| {
                a.len_exact
                    && a.confidence >= h.confidence
                    && !same_fs(a, h)
                    && h.offset_bytes > a.offset_bytes
                    && h.offset_bytes < a.end_bytes()
            });
            if let Some(o) = outer {
                h.nested_in = Some(o.offset_bytes);
                h.confidence = h.confidence.saturating_sub(20);
            }
        }
    }
    accepted.sort_by_key(|p| (p.offset_bytes, p.kind));
    // 5. Unknown lengths run to the next top-level partition or the end of the device.
    let starts: Vec<u64> = accepted
        .iter()
        .filter(|p| p.nested_in.is_none())
        .map(|p| p.offset_bytes)
        .collect();
    for p in &mut accepted {
        if !p.len_exact {
            let next = starts
                .get(starts.partition_point(|&s| s <= p.offset_bytes))
                .copied()
                .unwrap_or(dev_len);
            p.len_bytes = next.saturating_sub(p.offset_bytes).max(p.len_bytes);
            if p.offset_bytes.saturating_add(p.len_bytes) > dev_len {
                p.len_bytes = dev_len.saturating_sub(p.offset_bytes);
            }
        }
    }
    (accepted, cancelled.get())
}

fn same_fs(a: &RecoveredPartition, b: &RecoveredPartition) -> bool {
    a.kind.family() == b.kind.family()
        && match (&a.uuid, &b.uuid) {
            (Some(x), Some(y)) => x == y,
            _ => true,
        }
}

// ---------------------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------------------

fn read(dev: &dyn BlockDevice, off: u64, len: usize) -> Option<Vec<u8>> {
    if off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

fn arr<const N: usize>(b: &[u8], o: usize) -> Option<[u8; N]> {
    b.get(o..o.checked_add(N)?)?.try_into().ok()
}
fn le16(b: &[u8], o: usize) -> Option<u16> {
    arr(b, o).map(u16::from_le_bytes)
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    arr(b, o).map(u32::from_le_bytes)
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    arr(b, o).map(u64::from_le_bytes)
}
fn be16(b: &[u8], o: usize) -> Option<u16> {
    arr(b, o).map(u16::from_be_bytes)
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    arr(b, o).map(u32::from_be_bytes)
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    arr(b, o).map(u64::from_be_bytes)
}
fn byte(b: &[u8], o: usize) -> Option<u8> {
    b.get(o).copied()
}

/// NUL-terminated ASCII/Latin-1 text with surrounding spaces removed.
fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b.get(..end)
        .unwrap_or_default()
        .iter()
        .map(|&c| char::from(c))
        .collect::<String>()
        .trim()
        .to_string()
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units).trim().to_string()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 4122 text form of 16 big-endian bytes.
fn uuid_text(b: &[u8]) -> Option<String> {
    if b.len() != 16 || b.iter().all(|&x| x == 0) {
        return None;
    }
    let h = hex(b);
    Some(format!(
        "{}-{}-{}-{}-{}",
        h.get(0..8)?,
        h.get(8..12)?,
        h.get(12..16)?,
        h.get(16..20)?,
        h.get(20..32)?
    ))
}

/// Mixed-endian (Microsoft) GUID text.
fn guid_text(b: &[u8]) -> Option<String> {
    let a: [u8; 16] = b.try_into().ok()?;
    if a.iter().all(|&x| x == 0) {
        return None;
    }
    let g = gpt::Guid(a);
    Some(g.to_string())
}

fn is_pow2_in(v: u64, lo: u64, hi: u64) -> bool {
    v.is_power_of_two() && v >= lo && v <= hi
}
