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

use crate::{
    discover_partitions, gpt, mbr, PartitionInfo, PartitionScheme, PartitionSource,
    PartitionTypeHint, Result,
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

    /// Converts to the scheme-independent [`PartitionInfo`] (source
    /// [`PartitionSource::RawScan`]).
    pub fn to_partition_info(&self, index: u32) -> PartitionInfo {
        PartitionInfo {
            scheme: PartitionScheme::None,
            index,
            offset_bytes: self.offset_bytes,
            len_bytes: self.len_bytes,
            type_hint: self.type_hint,
            type_code: self.kind.name().to_string(),
            name: self.label.clone(),
            guid: self.uuid.clone(),
            bootable: false,
            source: PartitionSource::RawScan,
        }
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
        ),
        ScanMode::Smart => smart_scan(
            &mut scanner,
            opts,
            start,
            end,
            extra,
            &mut report,
            &mut on_progress,
        ),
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
        let last = (dev.len() / u64::from(ss)).saturating_sub(1);
        for (lba, from) in [(1u64, "primary GPT entry"), (last, "backup GPT entry")] {
            if lba < 2 && from.starts_with("backup") {
                continue;
            }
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
/// Returns `false` on an I/O error.
fn fill(dev: &dyn BlockDevice, off: u64, buf: &mut [u8]) -> bool {
    buf.fill(0);
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match dev.read_at(off.saturating_add(done as u64), rest) {
            Ok(0) => break,
            Ok(n) => done = done.saturating_add(n),
            Err(_) => return false,
        }
    }
    true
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
) {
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
            if fill(scanner.dev, o, &mut w) {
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
        if fill(scanner.dev, chunk_start, window) {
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
                if fill(scanner.dev, chunk_start + pos, &mut w) {
                    scanner.check(&w, chunk_start + pos, 0);
                }
                pos += step.max(64 * KIB);
            }
        }
        chunk_start = chunk_start.saturating_add(this_len);
        report.bytes_scanned = chunk_start.min(end) - start;
        progress(on_progress, report.bytes_scanned, total, scanner);
    }
}

fn smart_scan<F: FnMut(&PartitionScanProgress)>(
    scanner: &mut Scanner<'_>,
    opts: &PartitionScanOptions,
    start: u64,
    end: u64,
    mut extra: BTreeSet<u64>,
    report: &mut LostPartitionScan,
    on_progress: &mut F,
) {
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
                ok &= fill(scanner.dev, cand.saturating_add(r as u64), w);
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

// ---------------------------------------------------------------------------------------
// Probes. Each receives the device offset of the structure whose magic matched and
// returns a validated partition with its computed start.
// ---------------------------------------------------------------------------------------

/// Picks the `alt`-th of the best-scoring start hypotheses (several only when tied).
fn best<T>(cands: Vec<(u64, u32, T)>, alt: usize) -> Option<(u64, u32, T)> {
    let top = cands.iter().map(|c| c.1).max()?;
    cands.into_iter().filter(|c| c.1 == top).nth(alt)
}

fn probe_ntfs(dev: &dyn BlockDevice, at: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, at, 512)?;
    if b.get(3..11)? != b"NTFS    " || le16(&b, 510)? != 0xAA55 {
        return None;
    }
    let bps = u64::from(le16(&b, 11)?);
    if !is_pow2_in(bps, 256, 4096) {
        return None;
    }
    let spc = byte(&b, 13)?;
    let cluster = if spc <= 0x80 {
        if spc == 0 || !spc.is_power_of_two() {
            return None;
        }
        bps * u64::from(spc)
    } else {
        let shift = 256 - u32::from(spc);
        if shift > 31 {
            return None;
        }
        1u64 << shift
    };
    let total = le64(&b, 0x28)?;
    let mft = le64(&b, 0x30)?;
    let cpr = byte(&b, 0x40)? as i8;
    let rec_size = if cpr > 0 {
        u64::from(cpr as u8).checked_mul(cluster)?
    } else {
        let s = u32::from(cpr.unsigned_abs());
        if !(9..=16).contains(&s) {
            return None;
        }
        1u64 << s
    };
    if total == 0 || rec_size > 65_536 {
        return None;
    }
    let len = total.checked_add(1)?.checked_mul(bps)?;
    let mft_off = mft.checked_mul(cluster)?;
    let serial = le64(&b, 0x48)?;
    let mut cands = vec![(at, 0u32, "primary boot sector")];
    if let Some(s) = at.checked_sub(total.checked_mul(bps)?) {
        cands.push((s, 0, "backup boot sector"));
    }
    for c in &mut cands {
        if let Some(r) = c.0.checked_add(mft_off).and_then(|o| read(dev, o, 4)) {
            if r == b"FILE" {
                c.1 = 2;
            }
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Ntfs,
        start,
        len,
        if score > 0 { 90 } else { 45 },
        ev,
    )
    .with_uuid(Some(format!("{serial:016X}")))
    .with_block(cluster);
    if score > 0 {
        p.evidence.push("$MFT".into());
        p.label = ntfs_label(dev, start.checked_add(mft_off)?, rec_size, bps);
    }
    Some(p)
}

/// Reads the volume name from `$Volume` (MFT record 3).
fn ntfs_label(dev: &dyn BlockDevice, mft: u64, rec_size: u64, bps: u64) -> Option<String> {
    let mut r = read(dev, mft.checked_add(3 * rec_size)?, rec_size as usize)?;
    if r.get(0..4)? != b"FILE" {
        return None;
    }
    let usa_ofs = usize::from(le16(&r, 4)?);
    let usa_cnt = usize::from(le16(&r, 6)?);
    let sector = usize::try_from(bps.min(512)).ok()?;
    for i in 1..usa_cnt {
        let fix = arr::<2>(&r, usa_ofs + i * 2)?;
        let pos = (i * sector).checked_sub(2)?;
        r.get_mut(pos..pos + 2)?.copy_from_slice(&fix);
    }
    let mut o = usize::from(le16(&r, 0x14)?);
    for _ in 0..64 {
        let ty = le32(&r, o)?;
        if ty == 0xFFFF_FFFF {
            return None;
        }
        let len = usize::try_from(le32(&r, o + 4)?).ok()?;
        if len < 16 {
            return None;
        }
        if ty == 0x60 && byte(&r, o + 8)? == 0 {
            let vlen = usize::try_from(le32(&r, o + 16)?).ok()?;
            let voff = usize::from(le16(&r, o + 20)?);
            return Some(utf16le(r.get(o + voff..o + voff + vlen)?));
        }
        o = o.checked_add(len)?;
    }
    None
}

fn probe_exfat(dev: &dyn BlockDevice, at: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, at, 512)?;
    if b.get(3..11)? != b"EXFAT   " {
        return None;
    }
    let bps_shift = u32::from(byte(&b, 108)?);
    let spc_shift = u32::from(byte(&b, 109)?);
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        return None;
    }
    let bps = 1u64 << bps_shift;
    let cluster = bps << spc_shift;
    let vol_len = le64(&b, 72)?;
    let fat_off = u64::from(le32(&b, 80)?);
    let heap = u64::from(le32(&b, 88)?);
    let root = u64::from(le32(&b, 96)?);
    let serial = le32(&b, 100)?;
    let len = vol_len.checked_mul(bps)?;
    if vol_len == 0 {
        return None;
    }
    let mut cands = vec![(at, 0u32, "primary boot region")];
    if let Some(s) = at.checked_sub(12 * bps) {
        cands.push((s, 0, "backup boot region"));
    }
    for c in &mut cands {
        let fat = c.0.checked_add(fat_off * bps).and_then(|o| read(dev, o, 8));
        if fat.as_deref() == Some(&[0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF][..]) {
            c.1 += 2;
        }
        let other = if c.0 == at { c.0 + 12 * bps } else { c.0 };
        if read(dev, other + 3, 8).as_deref() == Some(&b"EXFAT   "[..]) {
            c.1 += 1;
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::ExFat,
        start,
        len,
        if score >= 2 { 90 } else { 45 },
        ev,
    )
    .with_uuid(Some(format!(
        "{:04X}-{:04X}",
        serial >> 16,
        serial & 0xFFFF
    )))
    .with_block(cluster);
    if score >= 2 {
        p.evidence.push("FAT media descriptor".into());
        // Volume label directory entry (type 0x83) in the first root-directory cluster.
        if root >= 2 {
            let dir = start
                .checked_add(heap.checked_mul(bps)?)?
                .checked_add((root - 2).checked_mul(cluster)?)?;
            if let Some(d) = read(dev, dir, cluster.min(64 * KIB) as usize) {
                for e in d.as_chunks::<32>().0 {
                    match e.first().copied() {
                        Some(0) | None => break,
                        Some(0x83) => {
                            let n = usize::from(byte(e, 1)?.min(11));
                            p.label = Some(utf16le(e.get(2..2 + n * 2)?)).filter(|s| !s.is_empty());
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Some(p)
}

fn probe_fat(dev: &dyn BlockDevice, at: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, at, 512)?;
    if !matches!(byte(&b, 0)?, 0xEB | 0xE9) || le16(&b, 510)? != 0xAA55 {
        return None;
    }
    let oem = b.get(3..11)?;
    if [&b"NTFS    "[..], b"EXFAT   ", b"-FVE-FS-", b"ReFS\0\0\0\0"].contains(&oem) {
        return None;
    }
    let bps = u64::from(le16(&b, 11)?);
    let spc = u64::from(byte(&b, 13)?);
    let reserved = u64::from(le16(&b, 14)?);
    let nfats = u64::from(byte(&b, 16)?);
    let root_entries = u64::from(le16(&b, 17)?);
    let media = byte(&b, 21)?;
    if !is_pow2_in(bps, 512, 4096)
        || !is_pow2_in(spc, 1, 128)
        || reserved == 0
        || !(1..=2).contains(&nfats)
        || !(media == 0xF0 || media >= 0xF8)
    {
        return None;
    }
    let total = match le16(&b, 19)? {
        0 => u64::from(le32(&b, 32)?),
        n => u64::from(n),
    };
    let fat16 = u64::from(le16(&b, 22)?);
    let is32 = fat16 == 0;
    let fat_sz = if is32 {
        u64::from(le32(&b, 36)?)
    } else {
        fat16
    };
    if total == 0 || fat_sz == 0 {
        return None;
    }
    let root_secs = (root_entries * 32).div_ceil(bps);
    let meta = reserved + nfats * fat_sz + root_secs;
    let clusters = total.checked_sub(meta)? / spc;
    let kind = if is32 {
        RecoveredFsKind::Fat32
    } else if clusters < 4085 {
        RecoveredFsKind::Fat12
    } else {
        RecoveredFsKind::Fat16
    };
    let (label_off, serial_off) = if is32 { (71, 67) } else { (43, 39) };
    let has_ext = byte(&b, if is32 { 66 } else { 38 })? == 0x29;
    let len = total.checked_mul(bps)?;
    let mut cands = vec![(at, 0u32, "boot sector")];
    if is32 {
        let bk = u64::from(le16(&b, 50)?);
        if (1..=32).contains(&bk) {
            if let Some(s) = at.checked_sub(bk * bps) {
                cands.push((s, 0, "backup boot sector"));
            }
        }
    }
    for c in &mut cands {
        if let Some(f) =
            c.0.checked_add(reserved * bps)
                .and_then(|o| read(dev, o, 4))
        {
            if f.first() == Some(&media) && f.get(1) == Some(&0xFF) {
                c.1 = 2;
            }
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    if score == 0 {
        // A lone 0x55AA sector with a plausible BPB is too weak without the FAT itself.
        return None;
    }
    let mut p = RecoveredPartition::new(kind, start, len, 85, ev).with_block(bps * spc);
    p.evidence.push("FAT media descriptor".into());
    if has_ext {
        let label = text(b.get(label_off..label_off + 11)?);
        p = p
            .with_label((label != "NO NAME").then_some(label))
            .with_uuid(le32(&b, serial_off).map(|s| format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF)));
    }
    Some(p)
}

fn probe_bitlocker(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    let b = read(dev, at, 512)?;
    if b.get(3..11)? != b"-FVE-FS-" {
        return None;
    }
    let bps = u64::from(le16(&b, 11)?);
    let mut size = 0u64;
    let mut label = None;
    let mut guid = None;
    let mut found = 0;
    for slot in 0..3 {
        let off = le64(&b, 176 + slot * 8)?;
        let Some(m) = at.checked_add(off).and_then(|o| read(dev, o, 64 * 1024)) else {
            continue;
        };
        if m.get(0..8)? != b"-FVE-FS-" {
            continue;
        }
        found += 1;
        if le16(&m, 10)? >= 2 && size == 0 {
            size = le64(&m, 16)?;
        }
        if guid.is_none() {
            guid = m.get(64 + 16..64 + 32).and_then(guid_text);
        }
        if label.is_none() {
            let msize = usize::try_from(le32(&m, 64)?).ok()?.min(m.len() - 64);
            let mut o = 64 + 48;
            while o + 8 <= 64 + msize {
                let esz = usize::from(le16(&m, o)?);
                if esz < 8 {
                    break;
                }
                if le16(&m, o + 2)? == 0x0007 && le16(&m, o + 4)? == 0x0002 {
                    label = Some(utf16le(m.get(o + 8..o + esz)?));
                    break;
                }
                o += esz;
            }
        }
    }
    if found == 0 {
        return None;
    }
    if size == 0 {
        let total = match le16(&b, 19)? {
            0 => le32(&b, 32)
                .map(u64::from)
                .filter(|&t| t != 0)
                .or(le64(&b, 0x28))?,
            n => u64::from(n),
        };
        size = total.checked_mul(bps)?;
    }
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::BitLocker,
        at,
        size,
        70 + 10 * found,
        "BitLocker boot sector",
    )
    .with_label(label)
    .with_uuid(guid);
    p.evidence.push(format!("{found} FVE metadata block(s)"));
    Some(p)
}

fn probe_refs(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    let b = read(dev, at, 512)?;
    if b.get(3..11)? != b"ReFS\0\0\0\0" || b.get(16..20)? != b"FSRS" {
        return None;
    }
    let sectors = le64(&b, 0x18)?;
    let bps = u64::from(le32(&b, 0x20)?);
    let spc = u64::from(le32(&b, 0x24)?);
    if !is_pow2_in(bps, 512, 4096) || sectors == 0 {
        return None;
    }
    let serial = le64(&b, 0x38)?;
    Some(
        RecoveredPartition::new(
            RecoveredFsKind::ReFs,
            at,
            sectors.checked_mul(bps)?,
            80,
            "ReFS boot sector",
        )
        .with_uuid(Some(format!("{serial:016X}")))
        .with_block(bps.saturating_mul(spc)),
    )
}

/// APFS Fletcher-64 over a block whose first 8 bytes hold the checksum.
fn apfs_checksum_ok(block: &[u8]) -> bool {
    const M: u64 = 0xFFFF_FFFF;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block.get(8..).unwrap_or_default().as_chunks::<4>().0 {
        let v = u64::from(u32::from_le_bytes(*w));
        s1 = (s1 + v) % M;
        s2 = (s2 + s1) % M;
    }
    let c1 = M - (s1 + s2) % M;
    let c2 = M - (s1 + c1) % M;
    le64(block, 0) == Some((c2 << 32) | c1)
}

fn probe_apfs(dev: &dyn BlockDevice, at: u64, alt: usize) -> Option<RecoveredPartition> {
    let head = read(dev, at, 64)?;
    let bs = u64::from(le32(&head, 36)?);
    if !is_pow2_in(bs, 4096, 65_536) {
        return None;
    }
    let b = read(dev, at, bs as usize)?;
    if !apfs_checksum_ok(&b) {
        return None;
    }
    let count = le64(&b, 40)?;
    let uuid = b.get(72..88)?.to_vec();
    let xid = le64(&b, 16)?;
    let desc_blocks = u64::from(le32(&b, 104)? & 0x7FFF_FFFF);
    let desc_base = le64(&b, 112)?;
    let desc_index = u64::from(le32(&b, 136)?);
    let desc_len = u64::from(le32(&b, 140)?);
    let same = |off: u64| -> bool {
        read(dev, off, bs as usize).is_some_and(|c| {
            c.get(32..36) == Some(b"NXSB")
                && c.get(72..88) == Some(&uuid[..])
                && le64(&c, 16) == Some(xid)
                && apfs_checksum_ok(&c)
        })
    };
    let mut cands = vec![(at, 0u32, "container superblock")];
    if desc_blocks > 0 && desc_blocks <= 65_536 && desc_len > 0 {
        let j = (desc_index + desc_len - 1) % desc_blocks;
        let rel = desc_base.checked_add(j)?.checked_mul(bs)?;
        if let Some(c) = cands.first_mut() {
            if at.checked_add(rel).is_some_and(same) {
                c.1 = 2;
            }
        }
        if let Some(s) = at.checked_sub(rel) {
            if rel > 0 {
                let block0 = read(dev, s, bs as usize).is_some_and(|c| {
                    c.get(32..36) == Some(b"NXSB") && c.get(72..88) == Some(&uuid[..])
                });
                cands.push((s, if block0 { 2 } else { 1 }, "checkpoint superblock"));
            }
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Apfs,
        start,
        count.checked_mul(bs)?,
        if score >= 2 { 95 } else { 70 },
        ev,
    )
    .with_uuid(uuid_text(&uuid))
    .with_block(bs);
    if score >= 2 {
        p.evidence.push("checkpoint superblock copy".into());
    }
    Some(p)
}

fn probe_hfsplus(dev: &dyn BlockDevice, vh: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, vh, 512)?;
    let sig = b.get(0..4)?;
    if sig != b"H+\0\x04" && sig != b"HX\0\x05" {
        return None;
    }
    let bs = u64::from(be32(&b, 40)?);
    let total = u64::from(be32(&b, 44)?);
    if !is_pow2_in(bs, 512, 1 << 20) || total == 0 {
        return None;
    }
    let len = total.checked_mul(bs)?;
    let created = be32(&b, 16)?;
    let matches = |off: Option<u64>| -> bool {
        off.and_then(|o| read(dev, o, 512))
            .is_some_and(|c| c.get(0..4) == Some(sig) && be32(&c, 16) == Some(created))
    };
    let mut cands = Vec::new();
    if let Some(s) = vh.checked_sub(1024) {
        let alt = s.checked_add(len).and_then(|e| e.checked_sub(1024));
        cands.push((s, if matches(alt) { 2 } else { 0 }, "volume header"));
    }
    if let Some(s) = vh.checked_add(1024).and_then(|e| e.checked_sub(len)) {
        cands.push((
            s,
            if matches(s.checked_add(1024)) { 2 } else { 0 },
            "alternate volume header",
        ));
    }
    // The catalog B-tree header node must sit where the volume header says.
    let cat_start = u64::from(be32(&b, 288)?);
    for c in &mut cands {
        let node =
            c.0.checked_add(cat_start.saturating_mul(bs))
                .and_then(|o| read(dev, o, 64));
        if node.is_some_and(|n| {
            byte(&n, 8) == Some(1)
                && be16(&n, 10) == Some(3)
                && be16(&n, 32).is_some_and(|ns| is_pow2_in(u64::from(ns), 512, 32_768))
        }) {
            c.1 += 1;
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    let id = b.get(80 + 24..80 + 32)?;
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::HfsPlus,
        start,
        len,
        if score > 0 { 90 } else { 55 },
        ev,
    )
    .with_uuid((id.iter().any(|&x| x != 0)).then(|| hex(id)))
    .with_block(bs);
    if score >= 2 {
        p.evidence.push("both volume headers".into());
    }
    if score % 2 == 1 {
        p.evidence.push("catalog header node".into());
    }
    Some(p)
}

fn probe_ext(dev: &dyn BlockDevice, sb_off: u64) -> Option<RecoveredPartition> {
    let sb = read(dev, sb_off, 1024)?;
    if le16(&sb, 56)? != 0xEF53 {
        return None;
    }
    let log_bs = le32(&sb, 24)?;
    let bpg = u64::from(le32(&sb, 32)?);
    let ipg = le32(&sb, 40)?;
    let rev = le32(&sb, 76)?;
    if log_bs > 6 || bpg == 0 || ipg == 0 || rev > 1 || le32(&sb, 0)? == 0 {
        return None;
    }
    let bs = 1024u64 << log_bs;
    if bpg > bs * 8 {
        return None;
    }
    let compat = le32(&sb, 92)?;
    let incompat = le32(&sb, 96)?;
    let mut blocks = u64::from(le32(&sb, 4)?);
    if incompat & 0x80 != 0 {
        blocks |= u64::from(le32(&sb, 0x150)?) << 32;
    }
    let group = u64::from(le16(&sb, 90)?);
    let fdb = u64::from(le32(&sb, 20)?);
    let start = if group == 0 {
        sb_off.checked_sub(1024)?
    } else {
        sb_off.checked_sub(fdb.checked_add(group.checked_mul(bpg)?)?.checked_mul(bs)?)?
    };
    let uuid = sb.get(104..120)?.to_vec();
    let check = |off: u64| -> bool {
        read(dev, off, 1024)
            .is_some_and(|c| le16(&c, 56) == Some(0xEF53) && c.get(104..120) == Some(&uuid[..]))
    };
    let other = if group == 0 {
        (blocks > bpg)
            .then(|| start.checked_add((fdb + bpg).checked_mul(bs)?))
            .flatten()
            .is_some_and(check)
    } else {
        check(start + 1024)
    };
    let kind = if incompat & (0x40 | 0x80 | 0x200) != 0 {
        RecoveredFsKind::Ext4
    } else if compat & 0x4 != 0 {
        RecoveredFsKind::Ext3
    } else {
        RecoveredFsKind::Ext2
    };
    let ev = if group == 0 {
        "primary superblock"
    } else {
        "backup superblock"
    };
    let mut p = RecoveredPartition::new(
        kind,
        start,
        blocks.checked_mul(bs)?,
        if other { 92 } else { 65 },
        ev,
    )
    .with_label(Some(text(sb.get(120..136)?)))
    .with_uuid(uuid_text(&uuid))
    .with_block(bs);
    if other {
        p.evidence.push("second superblock copy".into());
    }
    Some(p)
}

/// CRC-32C (Castagnoli), as used by Btrfs.
fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(!0, data)
}

fn probe_btrfs(dev: &dyn BlockDevice, sb_off: u64) -> Option<RecoveredPartition> {
    let sb = read(dev, sb_off, 4096)?;
    if sb.get(64..72)? != b"_BHRfS_M" {
        return None;
    }
    let bytenr = le64(&sb, 48)?;
    if ![64 * KIB, 64 * MIB, 256 << 30].contains(&bytenr) {
        return None;
    }
    let start = sb_off.checked_sub(bytenr)?;
    let csum_ok = le16(&sb, 0xC4) == Some(0) && le32(&sb, 0) == Some(crc32c(sb.get(32..)?));
    let total = le64(&sb, 112)?;
    let dev_total = le64(&sb, 0xC9 + 8)?;
    let sector = le32(&sb, 144)?;
    let len = if dev_total != 0 { dev_total } else { total };
    let ev = if bytenr == 64 * KIB {
        "primary superblock"
    } else {
        "mirror superblock"
    };
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Btrfs,
        start,
        len,
        if csum_ok { 92 } else { 60 },
        ev,
    )
    .with_label(Some(text(sb.get(0x12B..0x12B + 256)?)))
    .with_uuid(uuid_text(sb.get(32..48)?))
    .with_block(u64::from(sector));
    if csum_ok {
        p.evidence.push("superblock checksum".into());
    }
    Some(p)
}

fn probe_xfs(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    let sb = read(dev, at, 512)?;
    if sb.get(0..4)? != b"XFSB" {
        return None;
    }
    let bs = u64::from(be32(&sb, 4)?);
    let dblocks = be64(&sb, 8)?;
    let agblocks = u64::from(be32(&sb, 84)?);
    let agcount = u64::from(be32(&sb, 88)?);
    let sect = u64::from(be16(&sb, 102)?);
    if !is_pow2_in(bs, 512, 65_536) || !is_pow2_in(sect, 512, 32_768) || agblocks == 0 {
        return None;
    }
    let mut ag = 0u64;
    let mut verified = false;
    if let Some(agf) = read(dev, at.checked_add(sect)?, 16) {
        if agf.get(0..4)? == b"XAGF" {
            ag = u64::from(be32(&agf, 8)?);
            verified = ag < agcount.max(1);
        }
    }
    if !verified {
        ag = 0;
    }
    let start = at.checked_sub(ag.checked_mul(agblocks)?.checked_mul(bs)?)?;
    let ev = if ag == 0 {
        "primary superblock"
    } else {
        "secondary superblock"
    };
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Xfs,
        start,
        dblocks.checked_mul(bs)?,
        if verified { 90 } else { 60 },
        ev,
    )
    .with_label(Some(text(sb.get(108..120)?)))
    .with_uuid(uuid_text(sb.get(32..48)?))
    .with_block(bs);
    if verified {
        p.evidence.push("AGF header".into());
    }
    Some(p)
}

const ZFS_LABEL: u64 = 256 * KIB;
const ZFS_UB_MAGIC: u64 = 0x00BA_B10C;

#[derive(Default)]
struct ZfsLabel {
    name: Option<String>,
    pool_guid: Option<u64>,
    asize: Option<u64>,
}

/// Minimal XDR nvlist reader: extracts the pool name, pool GUID and `vdev_tree.asize`.
fn zfs_nvlist(b: &[u8], depth: u32, out: &mut ZfsLabel) -> Option<()> {
    // version, flags
    let mut o = 8usize;
    for _ in 0..512 {
        let enc = usize::try_from(be32(b, o)?).ok()?;
        let dec = be32(b, o + 4)?;
        if enc == 0 && dec == 0 {
            return Some(());
        }
        let name_len = usize::try_from(be32(b, o + 8)?).ok()?;
        let name = b.get(o + 12..o + 12 + name_len)?;
        let mut v = o + 12 + name_len.div_ceil(4) * 4;
        let ty = be32(b, v)?;
        v += 8; // type, nelem
        match (name, ty) {
            (b"name", 9) if depth == 0 => {
                let l = usize::try_from(be32(b, v)?).ok()?;
                out.name = Some(text(b.get(v + 4..v + 4 + l)?));
            }
            (b"pool_guid", 8) if depth == 0 => out.pool_guid = be64(b, v),
            (b"asize", 8) if depth == 1 => out.asize = be64(b, v),
            (b"vdev_tree", 19) if depth == 0 => {
                zfs_nvlist(b.get(v..)?, 1, out);
            }
            _ => {}
        }
        if enc < 12 {
            return None;
        }
        o = o.checked_add(enc)?;
    }
    Some(())
}

fn zfs_read_label(dev: &dyn BlockDevice, at: u64) -> Option<ZfsLabel> {
    let ub = read(dev, at.checked_add(128 * KIB)?, 8)?;
    if le64(&ub, 0) != Some(ZFS_UB_MAGIC) && be64(&ub, 0) != Some(ZFS_UB_MAGIC) {
        return None;
    }
    let nv = read(dev, at.checked_add(16 * KIB)?, 32 * 1024)?;
    if byte(&nv, 0)? != 1 {
        return None;
    }
    let mut l = ZfsLabel::default();
    zfs_nvlist(nv.get(4..)?, 0, &mut l)?;
    Some(l)
}

fn probe_zfs(dev: &dyn BlockDevice, at: u64, alt: usize) -> Option<RecoveredPartition> {
    let l = zfs_read_label(dev, at)?;
    let guid = l.pool_guid?;
    let asize = l.asize?;
    let psize = asize.checked_add(4 * MIB + 2 * ZFS_LABEL)?;
    let same = |off: Option<u64>| {
        off.and_then(|o| zfs_read_label(dev, o))
            .is_some_and(|x| x.pool_guid == Some(guid))
    };
    // Which of the four labels is this?
    let mut cands = Vec::new();
    for (idx, rel) in [
        (0u32, 0u64),
        (1, ZFS_LABEL),
        (2, psize - 2 * ZFS_LABEL),
        (3, psize - ZFS_LABEL),
    ] {
        let Some(s) = at.checked_sub(rel) else {
            continue;
        };
        let mut score = 0;
        for (j, r) in [0u64, ZFS_LABEL, psize - 2 * ZFS_LABEL, psize - ZFS_LABEL]
            .iter()
            .enumerate()
        {
            if j as u32 != idx && same(s.checked_add(*r)) {
                score += 1;
            }
        }
        cands.push((s, score, idx));
    }
    let (start, score, idx) = best(cands, alt)?;
    let ev = format!("vdev label L{idx}");
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Zfs,
        start,
        psize,
        if score > 0 { 85 } else { 55 },
        &ev,
    )
    .with_label(l.name)
    .with_uuid(Some(format!("{guid:016x}")));
    if score > 0 {
        p.evidence.push(format!("{score} more vdev label(s)"));
    }
    Some(p)
}

fn probe_f2fs(dev: &dyn BlockDevice, sb_off: u64, alt: usize) -> Option<RecoveredPartition> {
    let sb = read(dev, sb_off, 1024)?;
    if le32(&sb, 0)? != 0xF2F5_2010 {
        return None;
    }
    let log_bs = le32(&sb, 16)?;
    if !(9..=16).contains(&log_bs) {
        return None;
    }
    let bs = 1u64 << log_bs;
    let blocks = le64(&sb, 36)?;
    let magic_at = |o: Option<u64>| {
        o.and_then(|o| read(dev, o, 4))
            .is_some_and(|m| le32(&m, 0) == Some(0xF2F5_2010))
    };
    let mut cands = Vec::new();
    if let Some(s) = sb_off.checked_sub(1024) {
        cands.push((
            s,
            u32::from(magic_at(s.checked_add(bs + 1024))),
            "superblock",
        ));
    }
    if let Some(s) = sb_off.checked_sub(bs + 1024) {
        cands.push((
            s,
            u32::from(magic_at(s.checked_add(1024))),
            "second superblock",
        ));
    }
    // A valid checkpoint pack at `cp_blkaddr` pins down the true start.
    let cp_blk = u64::from(le32(&sb, 76)?);
    for c in &mut cands {
        let cp =
            c.0.checked_add(cp_blk.saturating_mul(bs))
                .and_then(|o| read(dev, o, bs.min(4096) as usize));
        if cp.is_some_and(|cp| f2fs_checkpoint_ok(&cp)) {
            c.1 += 2;
        }
    }
    let (start, score, ev) = best(cands, alt)?;
    let name = utf16le(sb.get(124..124 + 128)?);
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::F2fs,
        start,
        blocks.checked_mul(bs)?,
        if score > 0 { 90 } else { 60 },
        ev,
    )
    .with_label(Some(name))
    .with_uuid(uuid_text(sb.get(108..124)?))
    .with_block(bs);
    if score % 2 == 1 {
        p.evidence.push("both superblocks".into());
    }
    if score >= 2 {
        p.evidence.push("checkpoint".into());
    }
    Some(p)
}

/// Verifies an F2FS checkpoint block's CRC (`f2fs_crc32`: CRC-32 seeded with the F2FS
/// magic, without final inversion).
fn f2fs_checkpoint_ok(cp: &[u8]) -> bool {
    let Some(off) = le32(cp, 164).and_then(|o| usize::try_from(o).ok()) else {
        return false;
    };
    let (Some(data), Some(stored)) = (cp.get(..off), le32(cp, off)) else {
        return false;
    };
    if off < 192 {
        return false;
    }
    let mut crc = 0xF2F5_2010u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc == stored
}

fn probe_optical(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    // Volume recognition sequence / volume descriptors start at 32 KiB in 2048-byte units.
    let mut iso_len = 0u64;
    let mut iso_label = None;
    let mut udf = false;
    for i in 0..32u64 {
        let Some(d) = read(dev, at.checked_add(32 * KIB + i * 2048)?, 2048) else {
            break;
        };
        let id = d.get(1..6)?;
        match id {
            b"CD001" => match byte(&d, 0)? {
                1 => {
                    let lbs = u64::from(le16(&d, 128)?);
                    iso_len = u64::from(le32(&d, 80)?).checked_mul(lbs)?;
                    iso_label = Some(text(d.get(40..72)?));
                }
                255 => {}
                _ => {}
            },
            b"NSR02" | b"NSR03" => udf = true,
            b"BEA01" | b"TEA01" | b"BOOT2" | b"CDW02" => {}
            _ => break,
        }
    }
    if udf {
        for bs in [2048u64, 512, 4096] {
            if let Some((len, label)) = udf_extent(dev, at, bs) {
                return Some(
                    RecoveredPartition::new(
                        RecoveredFsKind::Udf,
                        at,
                        len.max(iso_len),
                        85,
                        "UDF anchor volume descriptor",
                    )
                    .with_label(label.or(iso_label))
                    .with_block(bs),
                );
            }
        }
    }
    if iso_len == 0 {
        return None;
    }
    Some(
        RecoveredPartition::new(
            RecoveredFsKind::Iso9660,
            at,
            iso_len,
            85,
            "primary volume descriptor",
        )
        .with_label(iso_label)
        .with_block(2048),
    )
}

/// Reads the UDF anchor and main volume descriptor sequence: returns the end of the
/// partition and the logical volume label.
fn udf_extent(dev: &dyn BlockDevice, at: u64, bs: u64) -> Option<(u64, Option<String>)> {
    let avdp = read(dev, at.checked_add(256 * bs)?, 512)?;
    if le16(&avdp, 0)? != 2 {
        return None;
    }
    let vds_len = u64::from(le32(&avdp, 16)?);
    let vds_loc = u64::from(le32(&avdp, 20)?);
    let mut end = 0u64;
    let mut label = None;
    for i in 0..(vds_len / bs).clamp(1, 64) {
        let Some(d) = read(dev, at.checked_add((vds_loc + i).checked_mul(bs)?)?, 512) else {
            break;
        };
        match le16(&d, 0)? {
            5 => {
                let s = u64::from(le32(&d, 188)?);
                let l = u64::from(le32(&d, 192)?);
                end = end.max((s + l).checked_mul(bs)?);
            }
            6 => {
                let f = d.get(84..84 + 128)?;
                let n = usize::from(*f.last()?).min(127);
                label = match f.first()? {
                    8 => Some(f.get(1..n)?.iter().map(|&c| char::from(c)).collect()),
                    16 => {
                        let u: Vec<u16> = f
                            .get(1..n)?
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_be_bytes(*c))
                            .collect();
                        Some(String::from_utf16_lossy(&u))
                    }
                    _ => None,
                };
            }
            8 => break,
            _ => {}
        }
    }
    // The last anchor usually sits in the final sector of the volume.
    (end > 0).then(|| (end.max(257 * bs), label))
}

fn probe_ufs(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    for (rel, kind) in [
        (65_536u64, RecoveredFsKind::Ufs2),
        (8192, RecoveredFsKind::Ufs1),
    ] {
        let Some(sb) = at.checked_add(rel).and_then(|o| read(dev, o, 1376 + 4)) else {
            continue;
        };
        let want = if kind == RecoveredFsKind::Ufs2 {
            0x1954_0119
        } else {
            0x0001_1954
        };
        let big = if le32(&sb, 1372)? == want {
            false
        } else if be32(&sb, 1372)? == want {
            true
        } else {
            continue;
        };
        let rd32 = |o: usize| if big { be32(&sb, o) } else { le32(&sb, o) };
        let rd64 = |o: usize| if big { be64(&sb, o) } else { le64(&sb, o) };
        let fsize = u64::from(rd32(52)?);
        if !is_pow2_in(fsize, 512, 65_536) {
            continue;
        }
        let frags = if kind == RecoveredFsKind::Ufs2 {
            rd64(1080)?
        } else {
            u64::from(rd32(36)?)
        };
        let id = format!("{:08x}{:08x}", rd32(144)?, rd32(148)?);
        let label = (kind == RecoveredFsKind::Ufs2)
            .then(|| sb.get(680..712).map(text))
            .flatten();
        return Some(
            RecoveredPartition::new(kind, at, frags.checked_mul(fsize)?, 80, "superblock")
                .with_label(label)
                .with_uuid(Some(id))
                .with_block(fsize),
        );
    }
    None
}

fn probe_luks(dev: &dyn BlockDevice, at: u64, secondary: bool) -> Option<RecoveredPartition> {
    let h = read(dev, at, 4096)?;
    let magic: &[u8] = if secondary {
        b"SKUL\xBA\xBE"
    } else {
        b"LUKS\xBA\xBE"
    };
    if h.get(0..6)? != magic {
        return None;
    }
    let version = be16(&h, 6)?;
    let uuid = text(h.get(168..208)?);
    match version {
        1 if !secondary => {
            let payload = u64::from(be32(&h, 104)?);
            let key_bytes = be32(&h, 108)?;
            if !matches!(key_bytes, 16 | 24 | 32 | 48 | 64) || payload == 0 {
                return None;
            }
            let mut p = RecoveredPartition::new(RecoveredFsKind::Luks1, at, 0, 80, "LUKS1 header")
                .with_uuid(Some(uuid));
            p.len_exact = false;
            Some(p)
        }
        2 => {
            let hdr_size = be64(&h, 8)?;
            let hdr_offset = be64(&h, 256)?;
            if !(16 * KIB..=4 * MIB).contains(&hdr_size) {
                return None;
            }
            let start = at.checked_sub(hdr_offset)?;
            let json = read(dev, at + 4096, (hdr_size - 4096) as usize)?;
            let end = json.iter().position(|&c| c == 0).unwrap_or(json.len());
            let mut len = 0u64;
            if let Ok(v) =
                serde_json::from_slice::<serde_json::Value>(json.get(..end).unwrap_or_default())
            {
                if let Some(segs) = v.get("segments").and_then(|s| s.as_object()) {
                    for seg in segs.values() {
                        let num = |k: &str| {
                            seg.get(k)
                                .and_then(|x| x.as_str())
                                .and_then(|x| x.parse::<u64>().ok())
                        };
                        if let (Some(o), Some(s)) = (num("offset"), num("size")) {
                            len = len.max(o.saturating_add(s));
                        }
                    }
                }
            } else {
                return None;
            }
            let ev = if secondary {
                "LUKS2 secondary header"
            } else {
                "LUKS2 primary header"
            };
            let mut p = RecoveredPartition::new(RecoveredFsKind::Luks2, start, len, 85, ev)
                .with_uuid(Some(uuid))
                .with_label(Some(text(h.get(24..72)?)));
            p.len_exact = len > 0;
            Some(p)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------
// Classic HFS
// ---------------------------------------------------------------------------------------

/// `'H+'`: an HFS wrapper embedding an HFS+ volume.
const HFS_EMBED_PLUS: u16 = 0x482B;
/// `'HX'`: an HFS wrapper embedding an HFSX volume.
const HFS_EMBED_X: u16 = 0x4858;
/// Most 512-byte steps tried when looking for the alternate MDB past the last
/// allocation block (the unused tail of a volume is shorter than one block).
const HFS_MAX_SLACK_STEPS: u64 = 128;

/// The parts of a classic HFS master directory block the scanner uses.
struct HfsMdb {
    create_date: u32,
    total_blocks: u64,
    block_size: u64,
    alloc_start: u64,
    embed_sig: u16,
    embed_start: u64,
    ct_start: u64,
    name: String,
    volume_id: Option<String>,
}

impl HfsMdb {
    /// Parses and validates an MDB: either a pure HFS volume (with a catalog and an
    /// extents overflow file) or a wrapper around an embedded HFS+ / HFSX volume.
    fn parse(b: &[u8]) -> Option<Self> {
        if b.get(0..2)? != b"BD" {
            return None;
        }
        let vbm_start = u64::from(be16(b, 14)?);
        let total_blocks = u64::from(be16(b, 18)?);
        let block_size = u64::from(be32(b, 20)?);
        let alloc_start = u64::from(be16(b, 28)?);
        let next_cnid = be32(b, 30)?;
        let free = u64::from(be16(b, 34)?);
        let name_len = usize::from(byte(b, 36)?);
        let embed_sig = be16(b, 124)?;
        let embed_start = u64::from(be16(b, 126)?);
        let embed_count = u64::from(be16(b, 128)?);
        if block_size == 0
            || !block_size.is_multiple_of(512)
            || block_size > 1 << 24
            || total_blocks < 4
            || free > total_blocks
            || vbm_start < 3
            || alloc_start <= vbm_start
            || vbm_start + total_blocks.div_ceil(4096) > alloc_start
            || !(1..=27).contains(&name_len)
            || next_cnid < 16
        {
            return None;
        }
        // Extent records: three (start, count) pairs after a 32-bit file size.
        let file_ok = |size_at: usize| -> Option<(bool, u64)> {
            let size = u64::from(be32(b, size_at)?);
            let mut blocks = 0u64;
            for i in 0..3 {
                let start = u64::from(be16(b, size_at + 4 + i * 4)?);
                let count = u64::from(be16(b, size_at + 6 + i * 4)?);
                if start + count > total_blocks {
                    return Some((false, 0));
                }
                blocks += count;
            }
            let first = u64::from(be16(b, size_at + 6)?);
            let ok = size > 0 && first > 0 && size <= blocks * block_size;
            Some((ok, u64::from(be16(b, size_at + 4)?)))
        };
        let (xt_ok, _) = file_ok(130)?;
        let (ct_ok, ct_start) = file_ok(146)?;
        match embed_sig {
            0 if xt_ok && ct_ok => {}
            HFS_EMBED_PLUS | HFS_EMBED_X
                if embed_count > 0 && embed_start + embed_count <= total_blocks => {}
            _ => return None,
        }
        let id = b.get(116..124)?;
        Some(Self {
            create_date: be32(b, 2)?,
            total_blocks,
            block_size,
            alloc_start,
            embed_sig,
            embed_start,
            ct_start,
            name: text(b.get(37..37 + name_len)?),
            volume_id: id.iter().any(|&x| x != 0).then(|| hex(id)),
        })
    }

    fn is_wrapper(&self) -> bool {
        self.embed_sig != 0
    }

    /// Smallest volume size: boot blocks, MDB, bitmap, the allocation blocks and the two
    /// trailing sectors holding the alternate MDB.
    fn min_len(&self) -> Option<u64> {
        self.alloc_start
            .checked_mul(512)?
            .checked_add(self.total_blocks.checked_mul(self.block_size)?)?
            .checked_add(1024)
    }

    /// Device offset of allocation block `blk` for a volume starting at `start`.
    fn block_at(&self, start: u64, blk: u64) -> Option<u64> {
        start
            .checked_add(self.alloc_start.checked_mul(512)?)?
            .checked_add(blk.checked_mul(self.block_size)?)
    }

    /// The structure the MDB points at is in place for a volume starting at `start`: the
    /// catalog B-tree header node of a pure volume, or the embedded HFS+ volume header of
    /// a wrapper (returned so its identifier and block size can be reported).
    fn inner_ok(&self, dev: &dyn BlockDevice, start: u64) -> Option<Option<Vec<u8>>> {
        if self.is_wrapper() {
            let vh = read(
                dev,
                self.block_at(start, self.embed_start)?.checked_add(1024)?,
                512,
            )?;
            let want: &[u8] = if self.embed_sig == HFS_EMBED_PLUS {
                b"H+\0\x04"
            } else {
                b"HX\0\x05"
            };
            let bs = u64::from(be32(&vh, 40)?);
            return (vh.get(0..4)? == want && is_pow2_in(bs, 512, 1 << 20)).then_some(Some(vh));
        }
        let n = read(dev, self.block_at(start, self.ct_start)?, 64)?;
        (byte(&n, 8)? == 1 && byte(&n, 9)? == 0 && be16(&n, 10)? == 3 && be16(&n, 32)? == 512)
            .then_some(None)
    }
}

fn probe_hfs(dev: &dyn BlockDevice, mdb_off: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, mdb_off, 512)?;
    let m = HfsMdb::parse(&b)?;
    let min_len = m.min_len()?;
    let steps = match m.block_size / 512 {
        n if n <= HFS_MAX_SLACK_STEPS => n,
        _ => 1,
    };
    let same = |off: Option<u64>| -> bool {
        off.and_then(|o| read(dev, o, 512)).is_some_and(|c| {
            c.get(0..2) == Some(b"BD")
                && be32(&c, 2) == Some(m.create_date)
                && c.get(14..16) == b.get(14..16)
                && c.get(18..24) == b.get(18..24)
                && c.get(28..30) == b.get(28..30)
        })
    };
    // (start, score, (length, evidence, embedded volume header)).
    type Cand<'a> = (u64, u32, (u64, &'a str, Option<Vec<u8>>));
    let mut cands: Vec<Cand<'_>> = Vec::new();
    // This is the primary MDB (1024 bytes into the volume).
    if let Some(s) = mdb_off.checked_sub(1024) {
        let mut score = 0;
        let mut len = min_len;
        for k in 0..steps {
            let l = min_len + k * 512;
            if same(s.checked_add(l - 1024)) {
                score = 2;
                len = l;
                break;
            }
        }
        let inner = m.inner_ok(dev, s);
        if inner.is_some() {
            score += 1;
        }
        cands.push((s, score, (len, "master directory block", inner.flatten())));
    }
    // This is the alternate MDB (1024 bytes before the end of the volume).
    let mut best_alt: Option<Cand<'_>> = None;
    for k in 0..steps {
        let l = min_len + k * 512;
        let Some(s) = mdb_off.checked_add(1024).and_then(|e| e.checked_sub(l)) else {
            break;
        };
        let mut score = 0;
        if same(s.checked_add(1024)) {
            score += 2;
        }
        let inner = m.inner_ok(dev, s);
        if inner.is_some() {
            score += 1;
        }
        if score > best_alt.as_ref().map_or(0, |c| c.1) {
            best_alt = Some((
                s,
                score,
                (l, "alternate master directory block", inner.flatten()),
            ));
        }
        if score == 3 {
            break;
        }
    }
    cands.extend(best_alt);
    let (start, score, (len, ev, vh)) = best(cands, alt)?;
    let mut p = if m.is_wrapper() {
        // The partition holds an HFS+ volume behind an HFS wrapper; HFS+ tools mount it.
        let vh = vh?;
        let id = vh.get(104..112)?;
        let mut p = RecoveredPartition::new(
            RecoveredFsKind::HfsPlus,
            start,
            len,
            // At least as confident as the embedded volume header alone, so the
            // wrapper (the real partition start) absorbs it.
            if score >= 3 { 97 } else { 95 },
            ev,
        )
        .with_uuid(id.iter().any(|&x| x != 0).then(|| hex(id)))
        .with_block(u64::from(be32(&vh, 40)?));
        p.evidence.push("HFS wrapper".into());
        p.evidence.push("embedded volume header".into());
        p
    } else {
        let confidence = match score {
            3 => 92,
            2 => 85,
            1 => 80,
            _ => 50,
        };
        let mut p = RecoveredPartition::new(RecoveredFsKind::Hfs, start, len, confidence, ev)
            .with_uuid(m.volume_id.clone())
            .with_block(m.block_size);
        if score % 2 == 1 {
            p.evidence.push("catalog header node".into());
        }
        p
    };
    if score >= 2 {
        p.evidence.push("both master directory blocks".into());
    }
    Some(p.with_label(Some(m.name)))
}

// ---------------------------------------------------------------------------------------
// bcachefs
// ---------------------------------------------------------------------------------------

/// Original bcache / bcachefs superblock magic (`c68573f6-4e1a-45ca-8265-f57f48ba6d81`).
const BCACHE_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca, 0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
];
/// bcachefs-specific magic (`c68573f6-66ce-90a9-d96a-60cf803df7ef`).
const BCHFS_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9, 0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
];
/// Offset of the variable-length fields in `struct bch_sb`.
const BCH_SB_FIELDS: usize = 752;
/// Largest superblock the scanner reads.
const BCH_SB_MAX: usize = 1 << 20;

/// Raw CRC-32C update (no pre / post inversion).
fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Raw CRC-64 (ECMA-182, MSB first) update, like the kernel's `crc64_be()`.
fn crc64_be_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc ^= u64::from(b) << 56;
        for _ in 0..8 {
            crc = if crc & (1 << 63) != 0 {
                (crc << 1) ^ 0x42F0_E1EB_A9EA_3693
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// `bch2_checksum` for the CRC types (`None`: no checksum, or MAC / xxHash types that
/// cannot be verified here).
fn bch_checksum(ty: u64, data: &[u8]) -> Option<(u64, u64)> {
    match ty {
        1 => Some((u64::from(!crc32c_update(u32::MAX, data)), 0)),
        2 => Some((!crc64_be_update(u64::MAX, data), 0)),
        5 => Some((u64::from(crc32c_update(0, data)), 0)),
        6 => Some((crc64_be_update(0, data), 0)),
        _ => None,
    }
}

/// Size in bytes of member device `idx` from the members field (v2 or v1).
fn bch_member_bytes(sb: &[u8], idx: usize) -> Option<u64> {
    let mut o = BCH_SB_FIELDS;
    for _ in 0..256 {
        let n = usize::try_from(le32(sb, o)?).ok()?.checked_mul(8)?;
        let ty = le32(sb, o + 4)?;
        if n < 8 {
            return None;
        }
        let f = sb.get(o..o.checked_add(n)?)?;
        let layout = match ty {
            1 => Some((8usize, 56usize)),
            11 => Some((16, usize::from(le16(f, 8)?))),
            _ => None,
        };
        if let Some((first, stride)) = layout.filter(|l| l.1 >= 40) {
            let m = first.checked_add(idx.checked_mul(stride)?)?;
            let nbuckets = le64(f, m + 16)?;
            let bucket = u64::from(le16(f, m + 26)?);
            return nbuckets.checked_mul(bucket)?.checked_mul(512);
        }
        o += n;
    }
    None
}

fn probe_bcachefs(dev: &dyn BlockDevice, at: u64) -> Option<RecoveredPartition> {
    let head = read(dev, at, BCH_SB_FIELDS)?;
    let magic = head.get(24..40)?;
    let is_magic = |m: &[u8]| m == BCACHE_MAGIC || m == BCHFS_MAGIC;
    if !is_magic(magic) {
        return None;
    }
    let version = le16(&head, 16)?;
    let version_min = le16(&head, 18)?;
    let sector = le64(&head, 104)?;
    let block = u64::from(le16(&head, 120)?);
    let dev_idx = byte(&head, 122)?;
    let nr_devices = byte(&head, 123)?;
    let u64s = usize::try_from(le32(&head, 124)?).ok()?;
    // The superblock layout copy (`bch_sb_layout` at byte 240).
    let layout_type = byte(&head, 256)?;
    let size_bits = u32::from(byte(&head, 257)?);
    let nr_sb = usize::from(byte(&head, 258)?);
    if version == 0
        || version_min > version
        || !is_pow2_in(block, 1, 128)
        || nr_devices == 0
        || dev_idx >= nr_devices
        || !is_magic(head.get(240..256)?)
        || layout_type != 0
        || !(1..=16).contains(&size_bits)
        || !(1..=61).contains(&nr_sb)
    {
        return None;
    }
    let size = BCH_SB_FIELDS.checked_add(u64s.checked_mul(8)?)?;
    if size > BCH_SB_MAX || size as u64 > 512u64 << size_bits {
        return None;
    }
    let offsets: Vec<u64> = (0..nr_sb)
        .map(|i| le64(&head, 264 + 8 * i))
        .collect::<Option<_>>()?;
    if !offsets.contains(&sector) {
        return None;
    }
    let start = at.checked_sub(sector.checked_mul(512)?)?;
    let sb = read(dev, at, size)?;
    let csum_ty = (le64(&sb, 144)? >> 2) & 0x3F;
    let csum_ok = bch_checksum(csum_ty, sb.get(16..)?)
        .map(|(lo, hi)| le64(&sb, 0) == Some(lo) && le64(&sb, 8) == Some(hi));
    let uuid = sb.get(40..56)?;
    let copies = offsets
        .iter()
        .filter(|&&o| o != sector)
        .take(8)
        .filter(|&&o| {
            o.checked_mul(512)
                .and_then(|r| start.checked_add(r))
                .and_then(|off| read(dev, off, 56))
                .is_some_and(|c| c.get(24..40) == Some(magic) && c.get(40..56) == Some(uuid))
        })
        .count();
    if csum_ok == Some(false) && copies == 0 {
        return None;
    }
    let len = bch_member_bytes(&sb, usize::from(dev_idx)).unwrap_or(0);
    let confidence = match (csum_ok, copies) {
        (Some(true), _) => 92,
        (None, 0) => 70,
        (None, _) => 85,
        (Some(false), _) => 55,
    };
    let ev = if sector == 8 {
        "primary superblock"
    } else {
        "backup superblock"
    };
    let mut p = RecoveredPartition::new(RecoveredFsKind::Bcachefs, start, len, confidence, ev)
        .with_label(Some(text(sb.get(72..104)?)))
        .with_uuid(uuid_text(sb.get(56..72)?))
        .with_block(block * 512);
    if csum_ok == Some(true) {
        p.evidence.push("superblock checksum".into());
    }
    if copies > 0 {
        p.evidence
            .push(format!("{copies} more superblock copy(ies)"));
    }
    Some(p)
}

// ---------------------------------------------------------------------------------------
// ReiserFS
// ---------------------------------------------------------------------------------------

fn probe_reiser(dev: &dyn BlockDevice, sb_off: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, sb_off, 512)?;
    let m = b.get(52..62)?;
    let old = if m.starts_with(b"ReIsEr2Fs") || m.starts_with(b"ReIsEr3Fs") {
        false
    } else if m.starts_with(b"ReIsErFs") {
        true
    } else {
        return None;
    };
    let block_count = u64::from(le32(&b, 0)?);
    let free = u64::from(le32(&b, 4)?);
    let root = u64::from(le32(&b, 8)?);
    let j_start = u64::from(le32(&b, 12)?);
    let j_dev = le32(&b, 16)?;
    let j_size = u64::from(le32(&b, 20)?);
    let bs = u64::from(le16(&b, 44)?);
    let umount_state = le16(&b, 50)?;
    let hash = le32(&b, 64)?;
    let height = le16(&b, 68)?;
    let bmap_nr = u64::from(le16(&b, 70)?);
    let version = le16(&b, 72)?;
    let bitmaps = block_count.div_ceil(bs.max(1) * 8);
    if !is_pow2_in(bs, 512, 32_768)
        || block_count == 0
        || free > block_count
        || root == 0
        || root >= block_count
        || !(1..=8).contains(&height)
        || !(1..=2).contains(&umount_state)
        || hash > 3
        || version > 2
        || (bmap_nr != 0 && bmap_nr != bitmaps)
        || (j_dev == 0 && (j_start == 0 || j_size == 0 || j_start + j_size + 1 > block_count))
    {
        return None;
    }
    let new = !old || version >= 2;
    let mut hyps = vec![(65_536u64, "superblock")];
    if old {
        hyps.push((8192, "superblock (3.5 location)"));
    }
    let mut cands = Vec::new();
    for (rel, ev) in hyps {
        if !rel.is_multiple_of(bs) || bs.checked_mul(block_count)? <= rel {
            continue;
        }
        let Some(s) = sb_off.checked_sub(rel) else {
            continue;
        };
        let at_block = |blk: u64, n: usize| {
            blk.checked_mul(bs)
                .and_then(|o| s.checked_add(o))
                .and_then(|o| read(dev, o, n))
        };
        let mut score = 0u32;
        let mut what = Vec::new();
        // Root node: its level is the tree height and it holds at least one item.
        if at_block(root, 24).is_some_and(|n| {
            le16(&n, 0) == Some(height)
                && le16(&n, 2).is_some_and(|c| c >= 1)
                && le16(&n, 4).is_some_and(|f| u64::from(f) + 24 <= bs)
        }) {
            score += 2;
            what.push("root node");
        }
        // Journal header (after the journal): its parameters repeat the superblock's.
        if j_dev == 0
            && at_block(j_start + j_size, 44).is_some_and(|h| {
                h.get(12..16) == b.get(12..16)
                    && h.get(20..24) == b.get(20..24)
                    && h.get(28..32) == b.get(28..32)
            })
        {
            score += 2;
            what.push("journal header");
        }
        if score == 0 {
            continue;
        }
        // First bitmap block: the blocks up to and including itself are in use.
        let bm_blk = rel / bs + 1;
        let used = usize::try_from(bm_blk + 1).ok()?;
        if at_block(bm_blk, used.div_ceil(8)).is_some_and(|m| {
            (0..used).all(|i| m.get(i / 8).is_some_and(|x| x & (1 << (i % 8)) != 0))
        }) {
            score += 1;
            what.push("bitmap");
        }
        cands.push((s, score, (ev, what)));
    }
    let (start, score, (ev, what)) = best(cands, alt)?;
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::ReiserFs,
        start,
        block_count.checked_mul(bs)?,
        if score >= 4 { 92 } else { 80 },
        ev,
    )
    .with_block(bs);
    p.evidence.extend(what.into_iter().map(String::from));
    if new {
        p = p
            .with_label(Some(text(b.get(100..116)?)))
            .with_uuid(uuid_text(b.get(84..100)?));
    }
    Some(p)
}

// ---------------------------------------------------------------------------------------
// JFS
// ---------------------------------------------------------------------------------------

const JFS_SUPER1: u64 = 0x8000;
const JFS_SUPER2: u64 = 0xF000;
/// Primary aggregate inode table.
const JFS_AITBL: u64 = 0xB000;
/// `s_flag`: the log is inside the aggregate.
const JFS_INLINELOG: u32 = 0x0000_0800;

/// Validated JFS superblock geometry: `(bsize, size in bytes, used length in bytes)`.
fn jfs_geometry(b: &[u8]) -> Option<(u64, u64, u64)> {
    if b.get(0..4)? != b"JFS1" {
        return None;
    }
    let version = le32(b, 4)?;
    let size_pb = le64(b, 8)?;
    let bsize = le32(b, 16)?;
    let l2bsize = u32::from(le16(b, 20)?);
    let l2bfactor = u32::from(le16(b, 22)?);
    let pbsize = le32(b, 24)?;
    let l2pbsize = u32::from(le16(b, 28)?);
    let agsize = le32(b, 32)?;
    let flag = le32(b, 36)?;
    let state = le32(b, 40)?;
    if !(1..=2).contains(&version)
        || !bsize.is_power_of_two()
        || !(512..=4096).contains(&bsize)
        || l2bsize != bsize.trailing_zeros()
        || !pbsize.is_power_of_two()
        || !(512..=bsize).contains(&pbsize)
        || l2pbsize != pbsize.trailing_zeros()
        || l2bfactor != l2bsize - l2pbsize
        || size_pb == 0
        || !agsize.is_power_of_two()
        || state > 0xF
    {
        return None;
    }
    let bs = u64::from(bsize);
    let size = size_pb.checked_mul(u64::from(pbsize))?;
    // The inline log and the fsck work area sit after `s_size`.
    let pxd_end = |o: usize| -> Option<u64> {
        let la = le32(b, o)?;
        let addr = (u64::from(la >> 24) << 32) | u64::from(le32(b, o + 4)?);
        addr.checked_add(u64::from(la & 0x00FF_FFFF))?
            .checked_mul(bs)
    };
    let limit = size.saturating_add(size / 4).saturating_add(64 * MIB);
    let mut len = size;
    let log = if flag & JFS_INLINELOG != 0 {
        pxd_end(72)
    } else {
        None
    };
    for end in [log, pxd_end(80)].into_iter().flatten() {
        if end <= limit {
            len = len.max(end);
        }
    }
    Some((bs, size, len))
}

/// Aggregate inodes 1 and 2 (fileset 1) are in place in the table at `off`.
fn jfs_ait_ok(dev: &dyn BlockDevice, off: Option<u64>) -> bool {
    off.and_then(|o| read(dev, o, 3 * 512)).is_some_and(|t| {
        (1..=2u32).all(|i| {
            let o = i as usize * 512;
            le32(&t, o + 4) == Some(1) && le32(&t, o + 8) == Some(i)
        })
    })
}

fn probe_jfs(dev: &dyn BlockDevice, sb_off: u64, alt: usize) -> Option<RecoveredPartition> {
    let b = read(dev, sb_off, 512)?;
    let (bs, size, len) = jfs_geometry(&b)?;
    let uuid = b.get(136..152)?;
    let same = |off: Option<u64>| {
        off.and_then(|o| read(dev, o, 512))
            .is_some_and(|c| c.get(0..32) == b.get(0..32) && c.get(136..152) == Some(uuid))
    };
    // Secondary aggregate inode table (`s_ait2`).
    let ait2 = {
        let la = le32(&b, 48)?;
        let addr = (u64::from(la >> 24) << 32) | u64::from(le32(&b, 52)?);
        (la & 0x00FF_FFFF != 0 && addr != 0)
            .then(|| addr.checked_mul(bs))
            .flatten()
            .filter(|&o| o < size)
    };
    let mut cands = Vec::new();
    for (rel, other, ev) in [
        (JFS_SUPER1, JFS_SUPER2, "primary superblock"),
        (JFS_SUPER2, JFS_SUPER1, "secondary superblock"),
    ] {
        let Some(s) = sb_off.checked_sub(rel) else {
            continue;
        };
        let mut score = 0u32;
        let mut what = Vec::new();
        if same(s.checked_add(other)) {
            score += 2;
            what.push(if other == JFS_SUPER1 {
                "primary superblock"
            } else {
                "secondary superblock"
            });
        }
        let ait = jfs_ait_ok(dev, s.checked_add(JFS_AITBL))
            || jfs_ait_ok(dev, ait2.and_then(|a| s.checked_add(a)));
        if ait {
            score += 1;
            what.push("aggregate inode table");
        }
        // Without corroboration only the usual (primary) placement is reported.
        if score > 0 || rel == JFS_SUPER1 {
            cands.push((s, score, (ev, what)));
        }
    }
    let (start, score, (ev, what)) = best(cands, alt)?;
    let mut label = text(b.get(152..168)?);
    if label.is_empty() {
        label = text(b.get(101..112)?);
    }
    let mut p = RecoveredPartition::new(
        RecoveredFsKind::Jfs,
        start,
        len,
        match score {
            3 => 92,
            2 => 85,
            1 => 75,
            _ => 50,
        },
        ev,
    )
    .with_label(Some(label))
    .with_uuid(uuid_text(uuid))
    .with_block(bs);
    p.evidence.extend(what.into_iter().map(String::from));
    Some(p)
}
