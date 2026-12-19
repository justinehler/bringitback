//! Non-invasive 60-second pre-scan triage and failing-drive guardrails.
//!
//! [`run_prescan_triage`] runs a bounded, strictly read-only set of fast probes before a
//! full scan begins so catastrophic traps are caught in seconds:
//!
//! - Zero-byte / completely unreadable flash controllers (`0 Bytes / No Media`).
//! - Failing SMART telemetry and Drive-Managed SMR (DM-SMR) background TRIM risk.
//! - TRIM-zeroed SSDs and CMD38-erased SD/flash cards (`0x00` / `0xFF`).
//! - High-entropy encrypted volumes and Western Digital USB-to-SATA hardware bridge
//!   encryption (`My Book`, `My Passport`).
//! - Read-latency cliffs and repeated read errors indicating thermal throttling or head
//!   degradation.
//! - Counterfeit / capacity-spoofed SD cards and USB sticks (wrap-around mirrors or sharp
//!   zero/0xFF tails past standard power-of-two NAND boundaries).
//! - Windows Media Creation Tool `ESD-USB` FAT32 partial overwrites over NTFS.
//! - Interrupted partition moves / resizes recoverable via virtual stitching.
//! - Cloud-only placeholder stubs (OneDrive / iCloud / Dropbox Files On-Demand) via
//!   [`cloud_stub_finding`].

use std::time::Instant;

use bib_crypto::wd_bridge::{probe_wd_bridge, WdBridgeInfo};
use bib_io::device::is_fatal_device_error;
use bib_io::{
    BlockDevice, LatencyCliffAlert, LatencyTracker, SmartHealth, SmartStatus, StitchLayout,
};
use bib_partitions::{discover_partitions, PartitionScheme};
use fs_ntfs::esd_recovery::{detect_esd_overwrite, EsdOverwriteInfo};
use serde::{Deserialize, Serialize};

const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = 1024 * GIB;
const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

/// Standard real-NAND power-of-two boundaries checked for capacity spoofing.
const NAND_BOUNDARIES: [u64; 7] = [
    4 * GIB,
    8 * GIB,
    16 * GIB,
    32 * GIB,
    64 * GIB,
    128 * GIB,
    256 * GIB,
];

/// Severity of an individual [`TriageFinding`] or the overall [`TriageReport`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TriageSeverity {
    /// Informational note; normal scanning can proceed.
    #[default]
    Info,
    /// Significant risk or specialized condition the user should act on first.
    Warning,
    /// Severe trap or imminent media failure; stop and follow the recommended action.
    Critical,
}

/// Primary recommended next step produced by [`run_prescan_triage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageAction {
    /// No blocking hazards detected; proceed with scanning.
    #[default]
    Proceed,
    /// Image the device once (read-only rescue map) before scanning.
    ImageFirst,
    /// Stop software attempts immediately and consult a professional data-recovery lab.
    StopConsultLab,
    /// Local media holds no recoverable content; check cloud or external backups.
    CheckCloudBackup,
    /// Unlock encryption (or WD bridge hardware encryption) before scanning or carving.
    UnlockEncryption,
    /// Use a specialized recovery mode (e.g. ESD-USB reconstructor or partition stitcher).
    UseSpecializedRecovery,
}

/// Machine-readable identifier for a pre-scan triage finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCode {
    /// SSD/NVMe sectors are overwhelmingly zeroed (TRIM / UNMAP / RZAT).
    TrimZeroed,
    /// Removable flash/SD media is overwhelmingly `0x00` or `0xFF` (CMD38 erase / wiped).
    SdEraseZeroed,
    /// Media capacity appears spoofed (wrap-around mirror or zero/0xFF cliff at NAND size).
    FakeCapacityCard,
    /// Volume exhibits high ciphertext-like entropy without a plaintext header.
    HighEntropyEncrypted,
    /// Western Digital USB-to-SATA hardware bridge encryption key sector detected.
    WdBridgeEncrypted,
    /// Drive-Managed or Host-Managed SMR HDD detected (background TRIM / GC risk).
    SmrDrive,
    /// Abrupt read latency cliff or repeated read errors detected during sampling.
    LatencyCliff,
    /// SMART health reports failing status, media errors, or heavy wear.
    SmartFailing,
    /// Partition appears split by an interrupted move / resize operation.
    InterruptedPartitionMove,
    /// Windows Media Creation Tool `ESD-USB` FAT32 overwrite over NTFS detected.
    EsdUsbOverwrite,
    /// Cloud-only placeholder stubs (Files On-Demand) detected.
    OneDriveCloudStubs,
    /// Device reports zero bytes or failed every read attempt (`0 Bytes / No Media`).
    ZeroByteDevice,
}

/// One diagnostic finding surfaced by pre-scan triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageFinding {
    /// Machine-readable finding code.
    pub code: TriageCode,
    /// Severity of this finding.
    pub severity: TriageSeverity,
    /// Short human-readable title.
    pub title: String,
    /// Detailed explanation of what was observed.
    pub detail: String,
    /// Concrete guidance on what the user should do next.
    pub recommendation: String,
}

/// Summary statistics collected during distributed block sampling.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TriageSampleStats {
    /// Number of block reads that succeeded.
    pub samples_taken: usize,
    /// Fraction of successfully sampled bytes equal to `0x00` (`0.0..=1.0`).
    pub zero_fraction: f32,
    /// Fraction of successfully sampled bytes equal to `0xFF` (`0.0..=1.0`).
    pub ff_fraction: f32,
    /// Mean Shannon entropy across successful samples, in bits per byte (`0.0..=8.0`).
    pub mean_entropy: f32,
    /// Number of sample reads that returned an I/O error.
    pub read_errors: usize,
    /// Median (p50) sample read latency in milliseconds.
    pub p50_ms: u64,
    /// 99th-percentile (p99) sample read latency in milliseconds.
    pub p99_ms: u64,
}

/// Configuration knobs for [`run_prescan_triage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageOptions {
    /// Maximum number of evenly spaced sample blocks to read across the device.
    pub max_samples: usize,
    /// Size of each sampled block in bytes (clamped to `512..=1 MiB`).
    pub sample_size: usize,
    /// Soft wall-clock time budget for triage, in milliseconds.
    pub time_budget_ms: u64,
    /// Whether to probe standard NAND boundaries for counterfeit / capacity-spoofed cards.
    pub check_fake_sd: bool,
    /// Whether to scan for interrupted partition moves (`bib_io::stitch`).
    pub check_interrupted_move: bool,
    /// Whether to check for Windows Media Creation Tool `ESD-USB` overwrites over NTFS.
    pub check_esd_overwrite: bool,
}

impl Default for TriageOptions {
    fn default() -> Self {
        Self {
            max_samples: 64,
            sample_size: 4096,
            time_budget_ms: 15_000,
            check_fake_sd: true,
            check_interrupted_move: true,
            check_esd_overwrite: true,
        }
    }
}

/// Full result of [`run_prescan_triage`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    /// All diagnostic findings in discovery order.
    pub findings: Vec<TriageFinding>,
    /// Highest severity among `findings` (`Info` when empty).
    pub severity: TriageSeverity,
    /// Primary recommended next step for the operator.
    pub recommended_action: TriageAction,
    /// Total wall-clock time spent in triage, in milliseconds.
    pub elapsed_ms: u64,
    /// Distributed sampling statistics.
    pub sample_stats: TriageSampleStats,
    /// Active latency cliff alert, if triggered during sampling.
    pub latency_cliff: Option<LatencyCliffAlert>,
    /// Detected interrupted partition moves, if any.
    pub interrupted_moves: Vec<StitchLayout>,
    /// Detected `ESD-USB` / FAT32 partial overwrite over NTFS, if any.
    #[serde(default, with = "esd_overwrite_serde")]
    pub esd_overwrite: Option<EsdOverwriteInfo>,
    /// Detected Western Digital USB-to-SATA hardware bridge encryption metadata, if any.
    pub wd_bridge: Option<WdBridgeInfo>,
}

/// Lossless serde adapter for `Option<EsdOverwriteInfo>` (since `fs-ntfs` types do not
/// derive `serde`).
mod esd_overwrite_serde {
    use fs_ntfs::boot::BootSector;
    use fs_ntfs::esd_recovery::EsdOverwriteInfo;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct BootSectorRepr {
        offset: u64,
        from_backup: bool,
        bytes_per_sector: u32,
        sectors_per_cluster: u32,
        cluster_size: u32,
        total_sectors: u64,
        mft_lcn: u64,
        mftmirr_lcn: u64,
        mft_record_size: u32,
        index_record_size: u32,
        serial: u64,
        signature_ok: bool,
    }

    impl From<&BootSector> for BootSectorRepr {
        fn from(b: &BootSector) -> Self {
            Self {
                offset: b.offset,
                from_backup: b.from_backup,
                bytes_per_sector: b.bytes_per_sector,
                sectors_per_cluster: b.sectors_per_cluster,
                cluster_size: b.cluster_size,
                total_sectors: b.total_sectors,
                mft_lcn: b.mft_lcn,
                mftmirr_lcn: b.mftmirr_lcn,
                mft_record_size: b.mft_record_size,
                index_record_size: b.index_record_size,
                serial: b.serial,
                signature_ok: b.signature_ok,
            }
        }
    }

    impl From<BootSectorRepr> for BootSector {
        fn from(b: BootSectorRepr) -> Self {
            Self {
                offset: b.offset,
                from_backup: b.from_backup,
                bytes_per_sector: b.bytes_per_sector,
                sectors_per_cluster: b.sectors_per_cluster,
                cluster_size: b.cluster_size,
                total_sectors: b.total_sectors,
                mft_lcn: b.mft_lcn,
                mftmirr_lcn: b.mftmirr_lcn,
                mft_record_size: b.mft_record_size,
                index_record_size: b.index_record_size,
                serial: b.serial,
                signature_ok: b.signature_ok,
            }
        }
    }

    #[derive(Serialize, Deserialize)]
    struct EsdOverwriteRepr {
        fat_label: String,
        fat_partition_offset: u64,
        fat_partition_size: u64,
        overwritten_end: u64,
        backup_ntfs_boot: Option<BootSectorRepr>,
        ntfs_volume_offset: u64,
        cluster_size: u32,
        mft_record_size: u32,
        index_record_size: u32,
        indicators: Vec<String>,
    }

    pub(super) fn serialize<S>(
        value: &Option<EsdOverwriteInfo>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let repr = value.as_ref().map(|info| EsdOverwriteRepr {
            fat_label: info.fat_label.clone(),
            fat_partition_offset: info.fat_partition_offset,
            fat_partition_size: info.fat_partition_size,
            overwritten_end: info.overwritten_end,
            backup_ntfs_boot: info.backup_ntfs_boot.as_ref().map(BootSectorRepr::from),
            ntfs_volume_offset: info.ntfs_volume_offset,
            cluster_size: info.cluster_size,
            mft_record_size: info.mft_record_size,
            index_record_size: info.index_record_size,
            indicators: info.indicators.clone(),
        });
        repr.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> std::result::Result<Option<EsdOverwriteInfo>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = Option::<EsdOverwriteRepr>::deserialize(deserializer)?;
        Ok(repr.map(|info| EsdOverwriteInfo {
            fat_label: info.fat_label,
            fat_partition_offset: info.fat_partition_offset,
            fat_partition_size: info.fat_partition_size,
            overwritten_end: info.overwritten_end,
            backup_ntfs_boot: info.backup_ntfs_boot.map(BootSector::from),
            ntfs_volume_offset: info.ntfs_volume_offset,
            cluster_size: info.cluster_size,
            mft_record_size: info.mft_record_size,
            index_record_size: info.index_record_size,
            indicators: info.indicators,
        }))
    }
}

/// Builds a standardized [`TriageFinding`] for cloud-only placeholder stubs (such as
/// OneDrive Files On-Demand, iCloud Drive, or Dropbox Smart Sync).
pub fn cloud_stub_finding(stub_count: u64, provider: &str) -> TriageFinding {
    let provider_label = if provider.trim().is_empty() {
        "Cloud storage"
    } else {
        provider.trim()
    };
    TriageFinding {
        code: TriageCode::OneDriveCloudStubs,
        severity: TriageSeverity::Warning,
        title: format!("{provider_label} cloud-only placeholder files detected ({stub_count})"),
        detail: format!(
            "{stub_count} scanned file(s) are {provider_label} cloud placeholder stubs \
             (Files On-Demand / reparse points) whose full contents were never stored locally \
             on this disk."
        ),
        recommendation: format!(
            "Check your {provider_label} web portal, cloud Recycle Bin, and version history \
             to restore these files—local disk scanning and carving cannot recover data that \
             was never downloaded to the drive."
        ),
    }
}

/// Priority rank for [`TriageAction`] so the highest-safety action wins when multiple
/// findings are reported.
fn action_priority(action: TriageAction) -> u8 {
    match action {
        TriageAction::Proceed => 0,
        TriageAction::CheckCloudBackup => 1,
        TriageAction::UseSpecializedRecovery => 2,
        TriageAction::UnlockEncryption => 3,
        TriageAction::ImageFirst => 4,
        TriageAction::StopConsultLab => 5,
    }
}

fn update_action(current: &mut TriageAction, candidate: TriageAction) {
    if action_priority(candidate) > action_priority(*current) {
        *current = candidate;
    }
}

/// Computes the Shannon entropy of `data` in bits per byte (`0.0..=8.0`).
fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy as f32
}

/// Evaluates SMART health telemetry and appends any `SmartFailing` / `SmrDrive` findings.
fn evaluate_smart(
    smart: &SmartHealth,
    findings: &mut Vec<TriageFinding>,
    recommended_action: &mut TriageAction,
) {
    let reallocated = smart.reallocated_sectors.unwrap_or(0);
    let pending = smart.pending_sectors.unwrap_or(0);
    let uncorrectable = smart.uncorrectable_sectors.unwrap_or(0);
    let nvme_errors = smart.nvme_media_errors.unwrap_or(0);
    let worn = smart.nvme_wear_pct.is_some_and(|w| w >= 90);
    let has_media_errors = reallocated > 0 || pending > 0 || uncorrectable > 0 || nvme_errors > 0;

    let severe_damage =
        pending >= 100 || uncorrectable >= 100 || reallocated >= 1000 || nvme_errors >= 100;

    if smart.status == SmartStatus::Failing
        || smart.status == SmartStatus::Warning
        || smart.recommend_image_first
        || has_media_errors
        || worn
    {
        let mut metrics = Vec::new();
        if reallocated > 0 {
            metrics.push(format!("{reallocated} reallocated sectors"));
        }
        if pending > 0 {
            metrics.push(format!("{pending} pending sectors"));
        }
        if uncorrectable > 0 {
            metrics.push(format!("{uncorrectable} uncorrectable sectors"));
        }
        if nvme_errors > 0 {
            metrics.push(format!("{nvme_errors} NVMe media errors"));
        }
        if let Some(wear) = smart.nvme_wear_pct.filter(|&w| w >= 90) {
            metrics.push(format!("{wear}% rated endurance used"));
        }

        let is_critical = smart.status == SmartStatus::Failing || severe_damage;
        let action = if smart.status == SmartStatus::Failing && severe_damage {
            TriageAction::StopConsultLab
        } else {
            TriageAction::ImageFirst
        };

        let detail = if metrics.is_empty() {
            if smart.summary.is_empty() {
                format!("SMART status is {:?}.", smart.status)
            } else {
                smart.summary.clone()
            }
        } else {
            format!(
                "SMART reports {:?} ({}). {}",
                smart.status,
                metrics.join(", "),
                smart.summary
            )
        };

        let recommendation = if action == TriageAction::StopConsultLab {
            "SMART indicates severe media failure. Power down the drive and consult a \
             professional data-recovery lab if the data is irreplaceable; further scans \
             can permanently destroy remaining platters/heads."
                .to_string()
        } else {
            "Create a single-pass read-only disk image with a rescue mapfile immediately, \
             then scan the image copy instead of stressing the failing physical drive."
                .to_string()
        };

        findings.push(TriageFinding {
            code: TriageCode::SmartFailing,
            severity: if is_critical {
                TriageSeverity::Critical
            } else {
                TriageSeverity::Warning
            },
            title: if is_critical {
                "SMART reports failing drive health".to_string()
            } else {
                "SMART reports drive wear or bad sectors".to_string()
            },
            detail,
            recommendation,
        });
        update_action(recommended_action, action);
    }

    if smart.is_smr {
        let reason = smart
            .smr_reason
            .as_deref()
            .unwrap_or("Drive identified as Shingled Magnetic Recording (SMR)");
        findings.push(TriageFinding {
            code: TriageCode::SmrDrive,
            severity: TriageSeverity::Warning,
            title: "Shingled Magnetic Recording (DM-SMR) drive detected".to_string(),
            detail: format!(
                "{reason}. Drive-managed SMR hard drives run internal TRIM and background \
                 band garbage collection similarly to SSDs, which can silently zero deleted \
                 data while the drive sits powered on."
            ),
            recommendation: "Image the drive immediately without leaving it powered idle, \
                 and avoid writing anything to it. Scan the image copy rather than keeping \
                 the SMR drive active."
                .to_string(),
        });
        update_action(recommended_action, TriageAction::ImageFirst);
    }
}

/// Checks whether the start of `dev` contains a recognizable plaintext partition table or
/// filesystem header (explicitly excluding encrypted container headers like LUKS/BitLocker).
fn has_plaintext_header(dev: &dyn BlockDevice) -> bool {
    if bib_crypto::luks::detect(dev).is_some() || bib_crypto::bitlocker::detect(dev) {
        return false;
    }

    // Check for a real partition table (GPT, MBR with entries, APM).
    if let Ok(table) = discover_partitions(dev) {
        if table.scheme != PartitionScheme::None && !table.partitions.is_empty() {
            return true;
        }
    }

    // Check common plaintext filesystem signatures at offset 0 and standard superblock offsets.
    let mut head = [0u8; 4096];
    let head_len = usize::try_from(dev.len().min(head.len() as u64)).unwrap_or(0);
    if head_len >= 512 {
        if let Some(buf) = head.get_mut(..head_len) {
            if dev.read_exact_at(0, buf).is_ok() {
                let sig55aa = buf.get(510..512) == Some(&[0x55, 0xAA]);
                // NTFS, exFAT, ReFS, FAT12/16/32
                if sig55aa
                    && (buf.get(3..11) == Some(b"NTFS    ")
                        || buf.get(3..11) == Some(b"EXFAT   ")
                        || buf.get(3..7) == Some(b"ReFS")
                        || buf.get(82..90) == Some(b"FAT32   ")
                        || buf.get(54..59) == Some(b"FAT12")
                        || buf.get(54..59) == Some(b"FAT16")
                        || buf.get(54..58) == Some(b"FAT "))
                {
                    return true;
                }
                // APFS container superblock ("NXSB" at byte 32)
                if buf.get(32..36) == Some(b"NXSB") {
                    return true;
                }
                // XFS superblock ("XFSB" at byte 0)
                if buf.get(0..4) == Some(b"XFSB") {
                    return true;
                }
                // ext2/3/4 superblock magic 0xEF53 at offset 1024 + 0x38
                if buf.get(1024 + 0x38..1024 + 0x3A) == Some(&[0x53, 0xEF]) {
                    return true;
                }
                // HFS+ / HFSX volume header at offset 1024
                if matches!(buf.get(1024..1026), Some(b"H+" | b"HX")) {
                    return true;
                }
                // F2FS superblock magic 0xF2F52010 at offset 1024
                if buf.get(1024..1028) == Some(&0xF2F5_2010u32.to_le_bytes()) {
                    return true;
                }
            }
        }
    }

    // Btrfs superblock magic "_BHRfS_M" at offset 0x10040
    if dev.len() >= 0x10048 {
        let mut magic = [0u8; 8];
        if dev.read_exact_at(0x10040, &mut magic).is_ok() && &magic == b"_BHRfS_M" {
            return true;
        }
    }

    // ISO 9660 ("CD001") / UDF ("BEA01") at 0x8001
    if dev.len() >= 0x8006 {
        let mut magic = [0u8; 5];
        if dev.read_exact_at(0x8001, &mut magic).is_ok()
            && (&magic == b"CD001" || &magic == b"BEA01")
        {
            return true;
        }
    }

    false
}

fn is_all_byte(buf: &[u8], val: u8) -> bool {
    !buf.is_empty() && buf.iter().all(|&b| b == val)
}

fn is_non_trivial_data(buf: &[u8]) -> bool {
    let Some(&first) = buf.first() else {
        return false;
    };
    buf.iter().any(|&b| b != first)
}

/// Probes standard real-NAND power-of-two boundaries (`4 GiB` .. `256 GiB`) for
/// counterfeit / capacity-spoofed SD cards and USB flash drives.
///
/// Detects both classic failure modes:
/// 1. **Wrap-around mirror:** non-trivial data at lower offset `x` repeats identically at
///    `boundary + x`.
/// 2. **Zero / `0xFF` cliff:** live non-trivial data immediately below `boundary` drops
///    abruptly into an all-`0x00` or all-`0xFF` tail at and above `boundary`.
fn detect_fake_capacity(dev: &dyn BlockDevice, started: Instant, budget_ms: u64) -> Option<String> {
    let dev_len = dev.len();
    let probe_len: usize = 4096;
    if dev_len <= 4 * GIB {
        return None;
    }

    let mut lo_buf = vec![0u8; probe_len];
    let mut hi_buf = vec![0u8; probe_len];

    for &boundary in &NAND_BOUNDARIES {
        if dev_len <= boundary.saturating_add(probe_len as u64) {
            break;
        }
        if u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) >= budget_ms {
            return None;
        }

        // --- Mode 1: Exact wrap-around mirror (block(x) == block(boundary + x)) ---
        let wrap_offsets: [u64; 8] = [
            0,
            4 * KIB,
            64 * KIB,
            MIB,
            boundary / 4,
            boundary / 2,
            boundary.saturating_sub(64 * KIB),
            boundary.saturating_sub(probe_len as u64),
        ];
        let mut wrap_non_trivial_matches = 0usize;
        let mut wrap_offset_zero_match = false;
        let mut wrap_mismatches = 0usize;

        for &x in &wrap_offsets {
            let hi_off = match boundary.checked_add(x) {
                Some(o) if o.saturating_add(probe_len as u64) <= dev_len => o,
                _ => continue,
            };
            if dev.read_exact_at(x, &mut lo_buf).is_err()
                || dev.read_exact_at(hi_off, &mut hi_buf).is_err()
            {
                continue;
            }
            if lo_buf == hi_buf {
                if is_non_trivial_data(&lo_buf) {
                    wrap_non_trivial_matches += 1;
                    if x == 0 {
                        wrap_offset_zero_match = true;
                    }
                }
            } else {
                wrap_mismatches += 1;
            }
        }

        if wrap_non_trivial_matches >= 2 || (wrap_offset_zero_match && wrap_mismatches == 0) {
            return Some(format!(
                "Counterfeit wrap-around mirror detected at {} GiB boundary on a {} GiB reported \
                 device ({wrap_non_trivial_matches} non-uniform lower block(s) mirrored verbatim \
                 past the {} GiB mark).",
                boundary / GIB,
                dev_len / GIB,
                boundary / GIB,
            ));
        }

        // --- Mode 2: Sharp live-data to all-zero / all-0xFF cliff at boundary ---
        let pre_offsets: [u64; 3] = [
            boundary.saturating_sub(probe_len as u64),
            boundary.saturating_sub(64 * KIB),
            boundary.saturating_sub(MIB),
        ];
        let mut pre_live = 0usize;
        for &off in &pre_offsets {
            if dev.read_exact_at(off, &mut lo_buf).is_ok() && is_non_trivial_data(&lo_buf) {
                pre_live += 1;
            }
        }
        if pre_live == 0 {
            continue;
        }

        let upper_span = dev_len.saturating_sub(boundary);
        let post_candidates: [u64; 6] = [
            boundary,
            boundary.saturating_add(probe_len as u64),
            boundary.saturating_add(64 * KIB),
            boundary.saturating_add(MIB),
            boundary.saturating_add(upper_span / 2) / 4096 * 4096,
            dev_len.saturating_sub(probe_len as u64) / 4096 * 4096,
        ];
        let mut post_checked = 0usize;
        let mut post_all_zero = 0usize;
        let mut post_all_ff = 0usize;
        for &off in &post_candidates {
            if off < boundary || off.saturating_add(probe_len as u64) > dev_len {
                continue;
            }
            if dev.read_exact_at(off, &mut hi_buf).is_err() {
                continue;
            }
            post_checked += 1;
            if is_all_byte(&hi_buf, 0x00) {
                post_all_zero += 1;
            } else if is_all_byte(&hi_buf, 0xFF) {
                post_all_ff += 1;
            }
        }

        if post_checked >= 3 && (post_all_zero == post_checked || post_all_ff == post_checked) {
            let fill = if post_all_ff == post_checked {
                "0xFF"
            } else {
                "0x00"
            };
            return Some(format!(
                "Sharp capacity cliff detected at {} GiB on a {} GiB reported device: live data \
                 exists immediately below {} GiB ({pre_live}/3 pre-boundary blocks), while all \
                 {post_checked} sampled upper-half blocks at and above {} GiB are uniformly {fill}.",
                boundary / GIB,
                dev_len / GIB,
                boundary / GIB,
                boundary / GIB,
            ));
        }
    }

    None
}

/// Computes evenly spaced, 512-byte-aligned sample offsets across `[0, dev_len)`.
fn build_sample_offsets(dev_len: u64, max_samples: usize, sample_size: usize) -> Vec<u64> {
    if dev_len == 0 || max_samples == 0 || sample_size == 0 {
        return Vec::new();
    }
    let sz = sample_size as u64;
    if dev_len <= sz || max_samples == 1 {
        return vec![0];
    }
    let last_offset = dev_len - sz;
    let denom = u128::from((max_samples - 1) as u64);
    let mut offsets = Vec::with_capacity(max_samples);
    for i in 0..max_samples {
        let raw = ((u128::from(last_offset) * u128::from(i as u64)) / denom) as u64;
        let aligned = if last_offset >= 512 {
            raw - (raw % 512)
        } else {
            raw
        };
        offsets.push(aligned.min(last_offset));
    }
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// Runs fast, non-invasive pre-scan triage against `dev` and returns a [`TriageReport`].
///
/// Strictly read-only: never writes to `dev`, and honors `opts.time_budget_ms` so triage
/// completes in seconds even on slow or failing media.
pub fn run_prescan_triage(
    dev: &dyn BlockDevice,
    smart: Option<&SmartHealth>,
    is_removable_flash: bool,
    opts: &TriageOptions,
) -> TriageReport {
    let started = Instant::now();
    let mut findings: Vec<TriageFinding> = Vec::new();
    let mut recommended_action = TriageAction::Proceed;
    let mut sample_stats = TriageSampleStats::default();
    let mut latency_cliff: Option<LatencyCliffAlert> = None;
    let mut interrupted_moves: Vec<StitchLayout> = Vec::new();
    let mut esd_overwrite: Option<EsdOverwriteInfo> = None;
    let mut wd_bridge: Option<WdBridgeInfo> = None;

    // 1. SMART & SMR checks (zero extra device I/O).
    if let Some(s) = smart {
        evaluate_smart(s, &mut findings, &mut recommended_action);
    }

    // 2. Zero-byte device check (`0 Bytes / No Media` controller failure).
    let dev_len = dev.len();
    if dev_len == 0 {
        findings.push(TriageFinding {
            code: TriageCode::ZeroByteDevice,
            severity: TriageSeverity::Critical,
            title: "Device reports 0 bytes (No Media)".to_string(),
            detail: "The device exposes a 0-byte capacity. On USB flash drives, SD cards, and \
                     SSDs this usually indicates a flash controller or NAND translation failure \
                     ('0 Bytes / No Media')."
                .to_string(),
            recommendation: "Stop software recovery attempts—no software can read blocks from a \
                             0-byte device. Consult a data-recovery lab capable of controller \
                             repair or chip-off NAND recovery."
                .to_string(),
        });
        update_action(&mut recommended_action, TriageAction::StopConsultLab);
        return finalize_report(
            findings,
            recommended_action,
            started,
            sample_stats,
            latency_cliff,
            interrupted_moves,
            esd_overwrite,
            wd_bridge,
        );
    }

    // 3. Distributed entropy / zero / 0xFF sampling + LatencyTracker.
    let effective_sample_size = opts
        .sample_size
        .clamp(512, MIB as usize)
        .min(usize::try_from(dev_len).unwrap_or(MIB as usize))
        .max(1);
    let max_samples = opts.max_samples.max(1);
    let offsets = build_sample_offsets(dev_len, max_samples, effective_sample_size);

    let mut tracker = LatencyTracker::new();
    let mut buf = vec![0u8; effective_sample_size];
    let mut total_sampled_bytes: u64 = 0;
    let mut zero_bytes: u64 = 0;
    let mut ff_bytes: u64 = 0;
    let mut entropy_sum: f64 = 0.0;

    for (idx, &offset) in offsets.iter().enumerate() {
        if idx > 0
            && u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                >= opts.time_budget_ms
        {
            break;
        }
        let take =
            usize::try_from((dev_len - offset).min(effective_sample_size as u64)).unwrap_or(0);
        let Some(slice) = buf.get_mut(..take) else {
            break;
        };
        let t0 = Instant::now();
        let res = dev.read_exact_at(offset, slice);
        let read_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(alert) = tracker.record(read_ms) {
            latency_cliff = Some(alert);
        }

        match res {
            Ok(()) => {
                sample_stats.samples_taken += 1;
                total_sampled_bytes = total_sampled_bytes.saturating_add(slice.len() as u64);
                for &b in slice.iter() {
                    if b == 0x00 {
                        zero_bytes += 1;
                    } else if b == 0xFF {
                        ff_bytes += 1;
                    }
                }
                entropy_sum += f64::from(shannon_entropy(slice));
            }
            Err(e) => {
                sample_stats.read_errors += 1;
                if is_fatal_device_error(&e) && sample_stats.read_errors >= 3 {
                    break;
                }
            }
        }
    }

    sample_stats.p50_ms = tracker.p50_ms();
    sample_stats.p99_ms = tracker.p99_ms();
    if total_sampled_bytes > 0 {
        sample_stats.zero_fraction = (zero_bytes as f64 / total_sampled_bytes as f64) as f32;
        sample_stats.ff_fraction = (ff_bytes as f64 / total_sampled_bytes as f64) as f32;
    }
    if sample_stats.samples_taken > 0 {
        sample_stats.mean_entropy = (entropy_sum / sample_stats.samples_taken as f64) as f32;
    }

    // Completely unreadable device (non-zero size, zero successful reads).
    if sample_stats.samples_taken == 0 && sample_stats.read_errors > 0 {
        findings.push(TriageFinding {
            code: TriageCode::ZeroByteDevice,
            severity: TriageSeverity::Critical,
            title: "Device is completely unreadable".to_string(),
            detail: format!(
                "All {} pre-scan sample reads failed with I/O errors across the device.",
                sample_stats.read_errors
            ),
            recommendation: "Stop scanning immediately—repeated reads can worsen physical \
                             damage. Check cables/enclosure once, then consult a professional \
                             data-recovery lab."
                .to_string(),
        });
        update_action(&mut recommended_action, TriageAction::StopConsultLab);
        return finalize_report(
            findings,
            recommended_action,
            started,
            sample_stats,
            latency_cliff,
            interrupted_moves,
            esd_overwrite,
            wd_bridge,
        );
    }

    // Latency cliff or repeated read errors.
    let severe_read_errors = sample_stats.read_errors >= 3;
    if latency_cliff.is_some() || severe_read_errors {
        let total_attempts = sample_stats.samples_taken + sample_stats.read_errors;
        let majority_failed =
            severe_read_errors && sample_stats.read_errors.saturating_mul(2) >= total_attempts;
        let action = if majority_failed {
            TriageAction::StopConsultLab
        } else {
            TriageAction::ImageFirst
        };

        let detail = if let Some(ref alert) = latency_cliff {
            format!(
                "Latency cliff triggered (baseline p50 {} ms -> recent p99 {} ms, {} consecutive \
                 slow reads; {} read error(s) in {} sample(s)).",
                alert.baseline_p50_ms,
                alert.recent_p99_ms,
                alert.consecutive_slow,
                sample_stats.read_errors,
                total_attempts,
            )
        } else {
            format!(
                "{} of {} distributed pre-scan reads failed with I/O errors (p50 {} ms, p99 {} ms).",
                sample_stats.read_errors,
                total_attempts,
                sample_stats.p50_ms,
                sample_stats.p99_ms,
            )
        };
        let recommendation = if action == TriageAction::StopConsultLab {
            "Over half of pre-scan reads failed. Power down the drive and consult a \
             data-recovery lab before further head or media degradation occurs."
                .to_string()
        } else if let Some(ref alert) = latency_cliff {
            alert.recommendation.clone()
        } else {
            "Image this drive immediately with cautious bad-sector skipping and a resumable \
             mapfile before attempting any filesystem scan."
                .to_string()
        };

        findings.push(TriageFinding {
            code: TriageCode::LatencyCliff,
            severity: TriageSeverity::Critical,
            title: if latency_cliff.is_some() {
                "Read latency cliff detected".to_string()
            } else {
                "Repeated read errors detected during triage".to_string()
            },
            detail,
            recommendation,
        });
        update_action(&mut recommended_action, action);
    }

    // TRIM / SD CMD38 erase zeroing checks.
    let zero_wiped = sample_stats.zero_fraction >= 0.98;
    let ff_wiped = sample_stats.ff_fraction >= 0.98;
    if is_removable_flash && (zero_wiped || ff_wiped) {
        let pct = (sample_stats.zero_fraction.max(sample_stats.ff_fraction) * 100.0).min(100.0);
        let pattern = if ff_wiped && !zero_wiped {
            "0xFF"
        } else {
            "0x00"
        };
        findings.push(TriageFinding {
            code: TriageCode::SdEraseZeroed,
            severity: TriageSeverity::Critical,
            title: "Flash / SD card appears hardware-erased".to_string(),
            detail: format!(
                "{pct:.1}% of sampled bytes across {} blocks are uniformly {pattern}. Cameras \
                 (in-camera low-level format) and SD/USB controllers issuing CMD38 ERASE clear \
                 the logical address space so reads return only {pattern}.",
                sample_stats.samples_taken
            ),
            recommendation: "A deep scan or file carving will not find erased files in zeroed/\
                             0xFF space. Check cloud backups or other copies first; if the data \
                             is critical, stop using the card and consult a lab about raw NAND \
                             chip-off recovery."
                .to_string(),
        });
        update_action(&mut recommended_action, TriageAction::CheckCloudBackup);
    } else if !is_removable_flash && zero_wiped {
        let pct = (sample_stats.zero_fraction * 100.0).min(100.0);
        findings.push(TriageFinding {
            code: TriageCode::TrimZeroed,
            severity: TriageSeverity::Critical,
            title: "Drive appears TRIM-zeroed".to_string(),
            detail: format!(
                "{pct:.1}% of sampled bytes across {} blocks are 0x00. On SSDs, NVMe drives, \
                 and DM-SMR hard drives, TRIM / UNMAP with RZAT (Read Zeroes After Trim) causes \
                 deleted sectors to return all zeros immediately.",
                sample_stats.samples_taken
            ),
            recommendation: "Deep scanning and raw carving cannot recover data from TRIM-zeroed \
                             sectors. Check cloud backups, snapshots on other drives, or Time \
                             Machine / File History copies instead."
                .to_string(),
        });
        update_action(&mut recommended_action, TriageAction::CheckCloudBackup);
    } else {
        // High-entropy / encryption & WD bridge detection (when no plaintext header exists).
        let plaintext_hdr = has_plaintext_header(dev);
        if !plaintext_hdr {
            // Probe WD hardware bridge first (handles both high-entropy XTS and lower-entropy
            // ECB drives with empty space).
            if let Some(wd) = probe_wd_bridge(dev) {
                let pw_note = if wd.user_password_required {
                    "A user password is set on the bridge."
                } else {
                    "No user password was set—BringItBack can unlock it automatically with the \
                     default factory key."
                };
                findings.push(TriageFinding {
                    code: TriageCode::WdBridgeEncrypted,
                    severity: TriageSeverity::Warning,
                    title: format!(
                        "Western Digital hardware bridge encryption detected ({})",
                        wd.chipset.name()
                    ),
                    detail: format!(
                        "Found a valid WD {} key sector at LBA {} (cipher {}, logical size {} \
                         bytes). {pw_note}",
                        wd.chipset.name(),
                        wd.key_sector_lba,
                        wd.cipher_mode.name(),
                        wd.encrypted_size
                    ),
                    recommendation: "Unlock the WD bridge encryption layer in BringItBack before \
                                     scanning; scanning or carving the raw shucked drive directly \
                                     will only see encrypted ciphertext."
                        .to_string(),
                });
                wd_bridge = Some(wd);
                update_action(&mut recommended_action, TriageAction::UnlockEncryption);
            } else if sample_stats.mean_entropy >= 7.90 {
                findings.push(TriageFinding {
                    code: TriageCode::HighEntropyEncrypted,
                    severity: TriageSeverity::Warning,
                    title: "High-entropy encrypted volume detected".to_string(),
                    detail: format!(
                        "Mean sample entropy is {:.2} bits/byte across {} samples with no \
                         plaintext partition table or filesystem header at the start of the \
                         device (typical of VeraCrypt, FileVault, BitLocker, LUKS, or hardware \
                         full-disk encryption).",
                        sample_stats.mean_entropy, sample_stats.samples_taken
                    ),
                    recommendation: "Do not waste hours running raw signature carving on \
                                     ciphertext. Unlock the encryption container with your \
                                     password or recovery key first, then scan the decrypted view."
                        .to_string(),
                });
                update_action(&mut recommended_action, TriageAction::UnlockEncryption);
            }
        }
    }

    let drive_unstable = latency_cliff.is_some() || severe_read_errors;
    let within_budget =
        || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) < opts.time_budget_ms;

    // 4. Counterfeit / capacity-spoofed SD / USB detector.
    if opts.check_fake_sd
        && !drive_unstable
        && (is_removable_flash || dev_len <= 2 * TIB)
        && within_budget()
    {
        if let Some(detail) = detect_fake_capacity(dev, started, opts.time_budget_ms) {
            findings.push(TriageFinding {
                code: TriageCode::FakeCapacityCard,
                severity: TriageSeverity::Critical,
                title: "Counterfeit / capacity-spoofed flash media detected".to_string(),
                detail,
                recommendation: "Stop writing to this card immediately. Image the real lower \
                                 capacity region first and recover intact files from within the \
                                 real NAND range; data written past the real capacity was either \
                                 discarded or overwrote earlier sectors."
                    .to_string(),
            });
            update_action(&mut recommended_action, TriageAction::ImageFirst);
        }
    }

    // 5. ESD-USB partial overwrite over NTFS check.
    if opts.check_esd_overwrite && !drive_unstable && dev_len >= 1024 && within_budget() {
        if let Some(info) = detect_esd_overwrite(dev) {
            findings.push(TriageFinding {
                code: TriageCode::EsdUsbOverwrite,
                severity: TriageSeverity::Warning,
                title: format!(
                    "Windows Media Creation Tool ({}) overwrite over NTFS detected",
                    if info.fat_label.is_empty() {
                        "FAT32"
                    } else {
                        info.fat_label.as_str()
                    }
                ),
                detail: format!(
                    "A FAT32 partition overwrote the first {} bytes, while surviving NTFS \
                     structures remain past the overwritten zone ({}).",
                    info.overwritten_end,
                    info.indicators.join("; ")
                ),
                recommendation: "Use BringItBack's specialized ESD-USB NTFS Reconstructor to \
                                 mask the overwritten FAT32 prefix and recover surviving MFT, \
                                 INDX, and journal records from the rest of the drive."
                    .to_string(),
            });
            esd_overwrite = Some(info);
            update_action(
                &mut recommended_action,
                TriageAction::UseSpecializedRecovery,
            );
        }
    }

    // 6. Interrupted partition move / resize check.
    if opts.check_interrupted_move
        && !drive_unstable
        && !zero_wiped
        && !(is_removable_flash && ff_wiped)
        && dev_len >= 2048
        && within_budget()
    {
        let moves = bib_io::scan_for_interrupted_moves(dev);
        if !moves.is_empty() {
            let summary = moves
                .first()
                .map(|m| {
                    format!(
                        "{} partition ({:?} move, pivot at {:#x}, confidence {:.0}%)",
                        m.fs_hint,
                        m.direction,
                        m.pivot_offset,
                        m.confidence * 100.0
                    )
                })
                .unwrap_or_default();
            findings.push(TriageFinding {
                code: TriageCode::InterruptedPartitionMove,
                severity: TriageSeverity::Warning,
                title: format!(
                    "Interrupted partition move detected ({} candidate(s))",
                    moves.len()
                ),
                detail: format!(
                    "Detected a partition split across two physical offsets by an interrupted \
                     move/resize operation: {summary}."
                ),
                recommendation: "Use BringItBack's read-only virtual partition stitcher to \
                                 reassemble the split partition before scanning instead of \
                                 scanning the raw shifted regions separately."
                    .to_string(),
            });
            interrupted_moves = moves;
            update_action(
                &mut recommended_action,
                TriageAction::UseSpecializedRecovery,
            );
        }
    }

    finalize_report(
        findings,
        recommended_action,
        started,
        sample_stats,
        latency_cliff,
        interrupted_moves,
        esd_overwrite,
        wd_bridge,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    findings: Vec<TriageFinding>,
    recommended_action: TriageAction,
    started: Instant,
    sample_stats: TriageSampleStats,
    latency_cliff: Option<LatencyCliffAlert>,
    interrupted_moves: Vec<StitchLayout>,
    esd_overwrite: Option<EsdOverwriteInfo>,
    wd_bridge: Option<WdBridgeInfo>,
) -> TriageReport {
    let severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(TriageSeverity::Info);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    TriageReport {
        findings,
        severity,
        recommended_action,
        elapsed_ms,
        sample_stats,
        latency_cliff,
        interrupted_moves,
        esd_overwrite,
        wd_bridge,
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    /// Deterministic high-entropy PRNG stream (xorshift64*).
    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.max(1);
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        out
    }

    /// Virtual block device simulating a 64 GiB counterfeit card in O(1) memory.
    struct FakeSdDevice {
        reported_len: u64,
        real_boundary: u64,
        wrap_around: bool,
        tail_fill: u8,
    }

    impl BlockDevice for FakeSdDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            if offset >= self.reported_len {
                return Ok(0);
            }
            let take = usize::try_from((self.reported_len - offset).min(buf.len() as u64))
                .unwrap_or(buf.len());
            for (i, dst) in buf[..take].iter_mut().enumerate() {
                let pos = offset + i as u64;
                let eff = if pos >= self.real_boundary {
                    if self.wrap_around {
                        pos % self.real_boundary
                    } else {
                        *dst = self.tail_fill;
                        continue;
                    }
                } else {
                    pos
                };
                // Deterministic non-uniform live data below `real_boundary` (SplitMix64 so
                // high address bits >= 4 GiB mix thoroughly into the low byte).
                let mut h = eff.wrapping_add(0x9E37_79B9_7F4A_7C15);
                h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                h ^= h >> 31;
                *dst = (h & 0xFF) as u8;
            }
            Ok(take)
        }

        fn len(&self) -> u64 {
            self.reported_len
        }
    }

    /// Builds a valid NTFS boot sector for tests.
    fn make_ntfs_boot(total_sectors: u64, bps: u16, spc: u8) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        sec[3..11].copy_from_slice(b"NTFS    ");
        sec[11..13].copy_from_slice(&bps.to_le_bytes());
        sec[13] = spc;
        sec[40..48].copy_from_slice(&total_sectors.to_le_bytes());
        sec[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT LCN
        sec[56..64].copy_from_slice(&8u64.to_le_bytes()); // MFTMirr LCN
        sec[64] = (-10i8) as u8; // 1024-byte MFT records
        sec[68] = (-12i8) as u8; // 4096-byte INDX records
        sec[510..512].copy_from_slice(&[0x55, 0xAA]);
        sec
    }

    /// Builds a valid FAT32 boot sector labeled `label` for ESD-USB tests.
    fn make_fat32_boot(total_sectors: u32, fat_sectors: u32, label: &[u8; 11]) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        sec[3..11].copy_from_slice(b"MSDOS5.0");
        sec[11..13].copy_from_slice(&512u16.to_le_bytes());
        sec[13] = 8; // 4 KiB clusters
        sec[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved sectors
        sec[16] = 2; // 2 FATs
        sec[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        sec[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
        sec[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        sec[0x47..0x52].copy_from_slice(label);
        sec[0x52..0x5A].copy_from_slice(b"FAT32   ");
        sec[510..512].copy_from_slice(&[0x55, 0xAA]);
        sec
    }

    /// Builds a valid JMicron JMS538S `"WDv1"` key sector (16-bit LE additive checksum).
    fn make_wd_key_sector(encrypted_size: u64, user_password: bool) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..4].copy_from_slice(b"WDv1");
        let flags: u16 = if user_password { 0x0001 } else { 0x0000 };
        sec[6..8].copy_from_slice(&flags.to_le_bytes());
        sec[8..16].copy_from_slice(&(encrypted_size / 512).to_le_bytes());
        sec[16..20].copy_from_slice(&1000u32.to_le_bytes());
        sec[20..24].copy_from_slice(&512u32.to_le_bytes());
        // Leave salt (0x18..0x20) zeroed for default "WDC." UTF-16LE and populate wrapped DEK.
        sec[0x20..0x50].fill(0xA5);
        let mut sum: u16 = 0;
        for (idx, &b) in sec.iter().enumerate() {
            if idx == 4 || idx == 5 {
                continue;
            }
            sum = sum.wrapping_add(u16::from(b));
        }
        sec[4..6].copy_from_slice(&sum.to_le_bytes());
        sec
    }

    #[test]
    fn detects_zero_byte_device() {
        let dev = MemoryBlockDevice::new(Vec::new());
        let report = run_prescan_triage(&dev, None, true, &TriageOptions::default());
        assert_eq!(report.severity, TriageSeverity::Critical);
        assert_eq!(report.recommended_action, TriageAction::StopConsultLab);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::ZeroByteDevice));
    }

    #[test]
    fn detects_trim_zeroed_ssd_and_sd_erase_ff() {
        let zero_dev = MemoryBlockDevice::new(vec![0u8; 512 * 1024]);
        let r_ssd = run_prescan_triage(&zero_dev, None, false, &TriageOptions::default());
        assert_eq!(r_ssd.severity, TriageSeverity::Critical);
        assert_eq!(r_ssd.recommended_action, TriageAction::CheckCloudBackup);
        assert!(r_ssd.sample_stats.zero_fraction >= 0.99);
        assert!(r_ssd
            .findings
            .iter()
            .any(|f| f.code == TriageCode::TrimZeroed));

        let ff_dev = MemoryBlockDevice::new(vec![0xFFu8; 512 * 1024]);
        let r_sd = run_prescan_triage(&ff_dev, None, true, &TriageOptions::default());
        assert_eq!(r_sd.severity, TriageSeverity::Critical);
        assert!(r_sd.sample_stats.ff_fraction >= 0.99);
        assert!(r_sd
            .findings
            .iter()
            .any(|f| f.code == TriageCode::SdEraseZeroed));
    }

    #[test]
    fn detects_high_entropy_encrypted_and_skips_plaintext_header() {
        let raw_cipher = pseudo_random_bytes(512 * 1024, 0xCAFE_BABE_1234_5678);
        let dev = MemoryBlockDevice::new(raw_cipher.clone());
        let report = run_prescan_triage(&dev, None, false, &TriageOptions::default());
        assert!(
            report.sample_stats.mean_entropy >= 7.90,
            "entropy was {}",
            report.sample_stats.mean_entropy
        );
        assert_eq!(report.recommended_action, TriageAction::UnlockEncryption);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::HighEntropyEncrypted));
        assert!(report.wd_bridge.is_none());

        // Adding a valid NTFS boot sector at offset 0 means the volume is NOT blind ciphertext.
        let mut with_ntfs = raw_cipher;
        let boot = make_ntfs_boot((with_ntfs.len() as u64 / 512) - 1, 512, 8);
        with_ntfs[..512].copy_from_slice(&boot);
        let plain_dev = MemoryBlockDevice::new(with_ntfs);
        let plain_report = run_prescan_triage(&plain_dev, None, false, &TriageOptions::default());
        assert!(!plain_report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::HighEntropyEncrypted));
        assert_eq!(plain_report.recommended_action, TriageAction::Proceed);
    }

    #[test]
    fn detects_wd_bridge_encrypted_device() {
        let mut disk = pseudo_random_bytes(256 * 1024, 0xDEAD_BEEF_4242);
        let key_lba = (disk.len() as u64 / 512) - 4;
        let key_sec = make_wd_key_sector(key_lba * 512, false);
        let off = (key_lba * 512) as usize;
        disk[off..off + 512].copy_from_slice(&key_sec);

        let dev = MemoryBlockDevice::new(disk);
        let report = run_prescan_triage(&dev, None, false, &TriageOptions::default());
        assert_eq!(report.recommended_action, TriageAction::UnlockEncryption);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::WdBridgeEncrypted));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::HighEntropyEncrypted));
        let wd = report.wd_bridge.unwrap();
        assert_eq!(wd.key_sector_lba, key_lba);
        assert!(!wd.user_password_required);
    }

    #[test]
    fn detects_fake_capacity_sd_wraparound_and_zero_tail() {
        let opts = TriageOptions {
            check_interrupted_move: false,
            check_esd_overwrite: false,
            ..TriageOptions::default()
        };

        // 1. Wrap-around counterfeit 64 GiB card backed by 8 GiB NAND.
        let wrap_dev = FakeSdDevice {
            reported_len: 64 * GIB,
            real_boundary: 8 * GIB,
            wrap_around: true,
            tail_fill: 0x00,
        };
        let r_wrap = run_prescan_triage(&wrap_dev, None, true, &opts);
        assert_eq!(r_wrap.severity, TriageSeverity::Critical);
        assert_eq!(r_wrap.recommended_action, TriageAction::ImageFirst);
        assert!(r_wrap
            .findings
            .iter()
            .any(|f| f.code == TriageCode::FakeCapacityCard));

        // 2. Zero-tail counterfeit 32 GiB card backed by 4 GiB NAND.
        let zero_tail_dev = FakeSdDevice {
            reported_len: 32 * GIB,
            real_boundary: 4 * GIB,
            wrap_around: false,
            tail_fill: 0x00,
        };
        let r_zero = run_prescan_triage(&zero_tail_dev, None, true, &opts);
        assert!(r_zero
            .findings
            .iter()
            .any(|f| f.code == TriageCode::FakeCapacityCard));

        // 3. 0xFF-tail counterfeit 64 GiB card backed by 16 GiB NAND.
        let ff_tail_dev = FakeSdDevice {
            reported_len: 64 * GIB,
            real_boundary: 16 * GIB,
            wrap_around: false,
            tail_fill: 0xFF,
        };
        let r_ff = run_prescan_triage(&ff_tail_dev, None, true, &opts);
        assert!(r_ff
            .findings
            .iter()
            .any(|f| f.code == TriageCode::FakeCapacityCard));

        // 4. Legitimate 16 GiB card with live data throughout must NOT trigger FakeCapacityCard.
        let legit_dev = FakeSdDevice {
            reported_len: 16 * GIB,
            real_boundary: 16 * GIB,
            wrap_around: false,
            tail_fill: 0x00,
        };
        let r_legit = run_prescan_triage(&legit_dev, None, true, &opts);
        assert!(!r_legit
            .findings
            .iter()
            .any(|f| f.code == TriageCode::FakeCapacityCard));
    }

    #[test]
    fn detects_esd_usb_overwrite_and_roundtrips_json() {
        let total_bytes: usize = 4 * 1024 * 1024;
        let total_sectors = (total_bytes / 512) as u64;
        let mut disk = vec![0x22u8; total_bytes];

        // Overwrite prefix with a 1 MiB FAT32 filesystem labeled "ESD-USB    ".
        let fat_boot = make_fat32_boot(2048, 32, b"ESD-USB    ");
        disk[0..512].copy_from_slice(&fat_boot);
        // Mark root cluster 2 allocated in FAT #1 (at sector 32 = byte 0x4000).
        let fat1 = 32 * 512;
        disk[fat1..fat1 + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
        disk[fat1 + 4..fat1 + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        disk[fat1 + 8..fat1 + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

        // Surviving NTFS backup boot sector at the very last sector of the disk.
        let ntfs_backup = make_ntfs_boot(total_sectors - 1, 512, 8);
        disk[total_bytes - 512..total_bytes].copy_from_slice(&ntfs_backup);

        let dev = MemoryBlockDevice::new(disk);
        let opts = TriageOptions {
            check_interrupted_move: false,
            check_fake_sd: false,
            ..TriageOptions::default()
        };
        let report = run_prescan_triage(&dev, None, false, &opts);
        assert_eq!(
            report.recommended_action,
            TriageAction::UseSpecializedRecovery
        );
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::EsdUsbOverwrite));
        let esd = report.esd_overwrite.as_ref().unwrap();
        assert_eq!(esd.fat_label, "ESD-USB");
        assert!(esd.backup_ntfs_boot.is_some());

        // Verify lossless JSON round-trip of TriageReport including EsdOverwriteInfo!
        let json = serde_json::to_string(&report).unwrap();
        let decoded: TriageReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.recommended_action, report.recommended_action);
        assert_eq!(
            decoded.esd_overwrite.as_ref().unwrap().fat_label,
            esd.fat_label
        );
        assert_eq!(
            decoded.esd_overwrite.as_ref().unwrap().overwritten_end,
            esd.overwritten_end
        );
        assert_eq!(
            decoded.esd_overwrite.as_ref().unwrap().backup_ntfs_boot,
            esd.backup_ntfs_boot
        );
    }

    #[test]
    fn detects_interrupted_partition_move() {
        // Construct a 1 MiB NTFS partition originally at 256 KiB, partially moved left to 64 KiB
        // up to pivot = 512 KiB.
        let part_len: usize = 1024 * 1024;
        let orig_start: usize = 256 * 1024;
        let shifted_start: usize = 64 * 1024;
        let pivot: usize = 512 * 1024;

        let mut part = pseudo_random_bytes(part_len, 0x1337_BEEF);
        let total_sectors = (part_len / 512) as u64 - 1;
        let boot = make_ntfs_boot(total_sectors, 512, 8);
        part[0..512].copy_from_slice(&boot);
        part[part_len - 512..part_len].copy_from_slice(&boot);
        // Place $MFT signature at LCN 4 (4 * 4096 = 16384).
        part[16384..16388].copy_from_slice(b"FILE");

        let mut disk = vec![0u8; orig_start + part_len + 65_536];
        // Original partition bytes first.
        disk[orig_start..orig_start + part_len].copy_from_slice(&part);
        // Interrupted left move overwrote [shifted_start, shifted_start + pivot).
        disk[shifted_start..shifted_start + pivot].copy_from_slice(&part[..pivot]);

        let dev = MemoryBlockDevice::new(disk);
        let opts = TriageOptions {
            check_fake_sd: false,
            check_esd_overwrite: false,
            ..TriageOptions::default()
        };
        let report = run_prescan_triage(&dev, None, false, &opts);
        assert_eq!(
            report.recommended_action,
            TriageAction::UseSpecializedRecovery
        );
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::InterruptedPartitionMove));
        assert!(!report.interrupted_moves.is_empty());
        assert_eq!(report.interrupted_moves[0].fs_hint, "ntfs");
    }

    #[test]
    fn detects_smart_failing_smr_read_errors_and_cloud_stubs() {
        struct ErrorDevice {
            inner: MemoryBlockDevice,
        }
        impl BlockDevice for ErrorDevice {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
                // Fail every 4th sample region.
                if (offset / 8192).is_multiple_of(4) {
                    return Err(std::io::Error::other("injected read error"));
                }
                self.inner.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.inner.len()
            }
        }

        let mut data = vec![0x33u8; 512 * 1024];
        let boot = make_ntfs_boot((data.len() as u64 / 512) - 1, 512, 8);
        data[..512].copy_from_slice(&boot);
        let dev = ErrorDevice {
            inner: MemoryBlockDevice::new(data),
        };

        let smart = SmartHealth {
            status: SmartStatus::Failing,
            recommend_image_first: true,
            reallocated_sectors: Some(42),
            pending_sectors: Some(5),
            is_smr: true,
            smr_reason: Some("Seagate Rosewood 2.5\" DM-SMR".into()),
            summary: "Failing: pending and reallocated sectors.".into(),
            ..SmartHealth::default()
        };

        let opts = TriageOptions {
            max_samples: 32,
            check_fake_sd: false,
            check_esd_overwrite: false,
            check_interrupted_move: false,
            ..TriageOptions::default()
        };
        let report = run_prescan_triage(&dev, Some(&smart), false, &opts);
        assert_eq!(report.severity, TriageSeverity::Critical);
        assert_eq!(report.recommended_action, TriageAction::ImageFirst);
        assert!(report.sample_stats.read_errors >= 3);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::SmartFailing));
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::SmrDrive));
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::LatencyCliff));

        let stub = cloud_stub_finding(128, "OneDrive");
        assert_eq!(stub.code, TriageCode::OneDriveCloudStubs);
        assert_eq!(stub.severity, TriageSeverity::Warning);
        assert!(stub.title.contains("OneDrive"));
        assert!(stub.detail.contains("128"));
    }

    #[test]
    fn triggers_real_latency_cliff_alert_from_tracker() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct CliffDevice {
            inner: MemoryBlockDevice,
            calls: AtomicUsize,
        }
        impl BlockDevice for CliffDevice {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
                let n = self.calls.fetch_add(1, Ordering::Relaxed);
                // First 10 reads are fast (<5 ms baseline), then 6 consecutive reads stall >115 ms.
                if n >= 10 {
                    std::thread::sleep(Duration::from_millis(120));
                }
                self.inner.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.inner.len()
            }
        }

        let mut data = vec![0x44u8; 256 * 1024];
        let boot = make_ntfs_boot((data.len() as u64 / 512) - 1, 512, 8);
        data[..512].copy_from_slice(&boot);
        let dev = CliffDevice {
            inner: MemoryBlockDevice::new(data),
            calls: AtomicUsize::new(0),
        };
        let opts = TriageOptions {
            max_samples: 16,
            time_budget_ms: 5_000,
            check_fake_sd: false,
            check_esd_overwrite: false,
            check_interrupted_move: false,
            ..TriageOptions::default()
        };
        let report = run_prescan_triage(&dev, None, false, &opts);
        assert!(report.latency_cliff.is_some());
        assert_eq!(report.severity, TriageSeverity::Critical);
        assert_eq!(report.recommended_action, TriageAction::ImageFirst);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == TriageCode::LatencyCliff));
        assert!(report.sample_stats.p99_ms >= 100);
    }
}
