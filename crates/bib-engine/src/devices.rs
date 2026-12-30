//! Drives, disk images and the volumes on them.
//!
//! - [`list_devices`] enumerates physical drives on macOS (`diskutil`), Linux (sysfs +
//!   `lsblk`) and Windows (PowerShell storage cmdlets). It never fails because a tool is
//!   missing or the process is sandboxed: it returns what it could find (possibly
//!   nothing), and image files can always be opened directly.
//! - [`Source::open`] opens a disk image (`.img`, `.dd`, `.raw`, uncompressed `.dmg`) or
//!   a raw device **strictly read-only**, wraps it so unreadable sectors are zero-filled
//!   and recorded, and discovers its partition table.
//! - [`Source::inspect`] / [`open_source`] probe every partition (and the whole device,
//!   for superfloppies and bare volume images) with every registered driver.

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod linux;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod macos;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) mod windows;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_crypto::disk_image::{
    probe_encrypted_dmg, probe_encrypted_qcow2, probe_encrypted_sparsebundle, EncryptedDmgDevice,
    EncryptedQcow2Device, EncryptedSparsebundleDevice,
};
use bib_crypto::error::CryptoError;
use bib_crypto::wd_bridge::unlock_wd_bridge;
use bib_fs::{BibFsError, DriverRegistry, HistoryPoint, MountedFs, ProbeMatch, ProbeResult};
use bib_io::stitch::{StitchLayout, StitchedBlockDevice};
use bib_io::{
    BlockDevice, BusType, DeviceDescriptor, FileBlockDevice, SliceBlockDevice, TolerantBlockDevice,
};
use bib_partitions::{discover_partitions, PartitionInfo, PartitionScheme, PartitionTable};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Lists the physical drives attached to this machine.
///
/// Missing tools, permission problems and sandboxes yield an empty (or partial) list
/// rather than an error; disk images can still be opened with [`Source::open`].
pub fn list_devices() -> Result<Vec<DeviceDescriptor>> {
    #[cfg(target_os = "linux")]
    {
        Ok(linux::list())
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::list())
    }
    #[cfg(windows)]
    {
        Ok(windows::list())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Ok(Vec::new())
    }
}

/// Where a [`Source`]'s bytes come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "path", rename_all = "snake_case")]
pub enum SourceOrigin {
    /// A disk image file.
    ImageFile(PathBuf),
    /// A raw block or character device (`/dev/sdb`, `/dev/rdisk2`,
    /// `\\.\PhysicalDrive1`).
    RawDevice(PathBuf),
    /// A device supplied by the caller (in-memory image, helper process, ...).
    Provided(String),
}

impl SourceOrigin {
    /// The path (or name) as given.
    pub fn display(&self) -> String {
        match self {
            SourceOrigin::ImageFile(p) | SourceOrigin::RawDevice(p) => {
                p.to_string_lossy().into_owned()
            }
            SourceOrigin::Provided(n) => n.clone(),
        }
    }
}

/// Which part of a source a scan works on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TargetSpec {
    /// 1-based partition number, or `None` for the whole device.
    pub partition: Option<u32>,
    /// Byte offset of the target on the source.
    pub offset_bytes: u64,
    /// Length of the target in bytes.
    pub len_bytes: u64,
}

/// A read-only view of one partition (or the whole device) of a [`Source`].
#[derive(Clone)]
pub struct Target {
    /// What the view covers.
    pub spec: TargetSpec,
    /// The bytes; offsets are relative to the start of the target.
    pub device: Arc<dyn BlockDevice>,
    /// Additional member devices when this target represents a multi-device filesystem
    /// pool (such as multi-vdev ZFS or multi-device Btrfs RAID). Empty for single-device
    /// targets.
    pub extra_devices: Vec<Arc<dyn BlockDevice>>,
}

impl Target {
    /// All member devices of this target: the primary [`device`](Self::device) followed
    /// by any [`extra_devices`](Self::extra_devices).
    pub fn all_devices(&self) -> Vec<Arc<dyn BlockDevice>> {
        let mut out = Vec::with_capacity(1 + self.extra_devices.len());
        out.push(Arc::clone(&self.device));
        out.extend(self.extra_devices.iter().cloned());
        out
    }

    /// `true` when this target spans multiple member devices (e.g. a multi-disk ZFS or
    /// Btrfs pool).
    pub fn is_multi_device(&self) -> bool {
        !self.extra_devices.is_empty()
    }
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("spec", &self.spec)
            .field("extra_devices", &self.extra_devices.len())
            .finish()
    }
}

/// One volume found on a source: a partition, or the whole device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// 1-based partition number, `None` for the whole device.
    pub partition: Option<u32>,
    /// Byte offset on the source.
    pub offset_bytes: u64,
    /// Length in bytes.
    pub len_bytes: u64,
    /// The partition table record, if this is a partition.
    pub partition_info: Option<PartitionInfo>,
    /// The most confident filesystem match (refreshed from the opened volume).
    pub filesystem: Option<ProbeResult>,
    /// Less confident matches from other drivers.
    pub other_matches: Vec<ProbeResult>,
    /// Checkpoints, snapshots and journal transactions that can be scanned.
    pub history_points: Vec<HistoryPoint>,
    /// Why the filesystem could not be opened, if it was recognized but failed to open.
    pub open_error: Option<String>,
}

/// Everything known about a source before scanning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Path as given.
    pub path: String,
    /// Image file, raw device or caller-provided device.
    pub origin: SourceOrigin,
    /// Drive (or image) metadata.
    pub descriptor: DeviceDescriptor,
    /// Readable size in bytes.
    pub size_bytes: u64,
    /// Partitioning scheme.
    pub scheme: PartitionScheme,
    /// Disk GUID / signature.
    pub disk_id: Option<String>,
    /// Partitions and whole-device volumes, with what was found on them.
    pub volumes: Vec<VolumeInfo>,
    /// Optical disc session/track table, when the source is an optical image with a TOC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optical_layout: Option<bib_io::OpticalLayout>,
    /// Non-fatal problems (damaged tables, compressed images, unreadable sectors).
    pub warnings: Vec<String>,
}

/// An opened, strictly read-only source (disk image or raw device).
#[derive(Clone)]
pub struct Source {
    origin: SourceOrigin,
    /// Physical origins behind a [`SourceOrigin::Provided`] device (RAID members, the
    /// container of a decrypted volume, ...), checked by
    /// [`check_destination`](crate::export::check_destination).
    backing: Vec<SourceOrigin>,
    raw: Arc<dyn BlockDevice>,
    tolerant: Arc<TolerantBlockDevice<Arc<dyn BlockDevice>>>,
    /// Additional tolerant member devices for multi-device pools opened via
    /// [`Source::open_multi_pool`].
    extra_devices: Vec<Arc<dyn BlockDevice>>,
    descriptor: DeviceDescriptor,
    table: PartitionTable,
    warnings: Vec<String>,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("origin", &self.origin)
            .field("len", &self.raw.len())
            .field("extra_devices", &self.extra_devices.len())
            .field("scheme", &self.table.scheme)
            .finish()
    }
}

/// `true` when `path` names a disk or partition device node — and nothing else.
///
/// Stricter than [`is_raw_device_path`]: this is what an elevated helper may open, so
/// character devices such as `/dev/mem` or `/dev/port` are excluded. Linux and other
/// Unix systems: block devices only. macOS: `/dev/diskN…` and `/dev/rdiskN…` nodes.
/// Windows: `\\.\PhysicalDriveN` and `\\.\X:` volumes.
pub fn is_disk_device_path(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        is_macos_disk_node_name(&canonical)
            && std::fs::symlink_metadata(&canonical)
                .map(|m| m.file_type().is_block_device() || m.file_type().is_char_device())
                .unwrap_or(false)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path)
            .map(|m| m.file_type().is_block_device())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        is_windows_disk_device_path(&path.to_string_lossy())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// `true` when `s` names a Windows raw disk, CD-ROM, or volume path
/// (`\\.\PhysicalDriveN`, `\\.\CdRomN`, or `\\.\X:`).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_windows_disk_device_path(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    let Some(rest) = upper.strip_prefix(r"\\.\") else {
        return false;
    };
    let drive = rest
        .strip_prefix("PHYSICALDRIVE")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    let cdrom = rest
        .strip_prefix("CDROM")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    let volume = rest.len() == 2
        && rest.ends_with(':')
        && rest.starts_with(|c: char| c.is_ascii_alphabetic());
    drive || cdrom || volume
}

/// `true` when `path` names an optical disc device node (`/dev/srN`, `/dev/cdrom`,
/// `/dev/dvd`, `\\.\CdRomN`).
pub fn is_optical_device_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("/dev/") {
        if rest
            .strip_prefix("sr")
            .or_else(|| rest.strip_prefix("scd"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
        if rest
            .strip_prefix("cdrom")
            .or_else(|| rest.strip_prefix("dvd"))
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    let upper = s.to_ascii_uppercase();
    if let Some(rest) = upper
        .strip_prefix(r"\\.\")
        .or_else(|| upper.strip_prefix(r"\\?\"))
    {
        if rest
            .strip_prefix("CDROM")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Reads S.M.A.R.T. health for `descriptor`, returning [`bib_io::SmartStatus::Unknown`]
/// without probing when the device is an optical drive.
pub fn read_device_smart_health(descriptor: &DeviceDescriptor) -> bib_io::SmartHealth {
    if descriptor.is_optical || is_optical_device_path(Path::new(&descriptor.path)) {
        return bib_io::SmartHealth {
            status: bib_io::SmartStatus::Unknown,
            recommend_image_first: false,
            summary: "SMART is not supported on optical drives".into(),
            ..bib_io::SmartHealth::default()
        };
    }
    bib_io::read_smart_health(&descriptor.path)
}

/// `true` when `path` is exactly a macOS disk or partition node name:
/// `/dev/diskN`, `/dev/rdiskN`, optionally with `sM` slice suffixes (`/dev/disk4s2`,
/// `/dev/rdisk4s2s1`). A pure name check: callers resolve the path once and open that
/// exact path.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn is_macos_disk_node_name(path: &Path) -> bool {
    let Some(name) = path.to_str().and_then(|p| p.strip_prefix("/dev/")) else {
        return false;
    };
    let Some(rest) = name
        .strip_prefix("rdisk")
        .or_else(|| name.strip_prefix("disk"))
    else {
        return false;
    };
    let mut parts = rest.split('s');
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    parts.next().is_some_and(digits) && parts.all(digits)
}

/// `true` when `path` names a block or character device rather than a regular file.
pub fn is_raw_device_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path)
            .map(|m| m.file_type().is_block_device() || m.file_type().is_char_device())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        (s.starts_with(r"\\.\") || s.starts_with(r"\\?\"))
            && !std::fs::metadata(path)
                .map(|m| m.is_file())
                .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// `true` when `path` names an OS raw disk/partition device node, even if that node no
/// longer exists right now (e.g. `/dev/rdisk7` after a reboot moved the drive to
/// `/dev/rdisk4`). Regular files (such as disk images) always return `false`.
pub fn looks_like_raw_device_path(path: &Path) -> bool {
    if std::fs::metadata(path)
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        return false;
    }
    if is_raw_device_path(path) {
        return true;
    }
    if is_macos_disk_node_name(path) {
        return true;
    }
    let s = path.to_string_lossy();
    if is_windows_disk_device_path(&s) {
        return true;
    }
    if let Some(rest) = s.strip_prefix(r"\\?\Volume{") {
        if let Some((guid, tail)) = rest.split_once('}') {
            if !guid.is_empty() && (tail.is_empty() || tail == r"\") {
                return true;
            }
        }
    }
    if let Some(name) = s.strip_prefix("/dev/") {
        if !name.is_empty() && !name.contains('/') {
            let prefixes = [
                "sd", "hd", "vd", "xvd", "nvme", "mmcblk", "sr", "scd", "cdrom", "dvd", "md",
                "dm-", "ada", "da", "nvd", "loop",
            ];
            if prefixes.iter().any(|p| name.starts_with(p)) {
                return true;
            }
        } else if name.starts_with("disk/by-") || name.starts_with("mapper/") {
            return true;
        }
    }
    false
}

/// Case-insensitive comparison of persistent disk/partition/volume identifiers, ignoring
/// surrounding braces (`{...}`) and hyphen formatting differences.
pub fn ids_equal(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        s.trim()
            .trim_matches(|c| c == '{' || c == '}')
            .chars()
            .filter(|c| *c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let na = norm(a);
    let nb = norm(b);
    !na.is_empty() && na == nb
}

/// Criteria extracted from a `.bibscan` session (or [`RecentSession`](crate::RecentSession))
/// to locate its backing physical drive even when the OS reassigned device node numbers
/// across a restart.
#[derive(Debug, Clone, Default)]
pub struct SessionDeviceQuery<'a> {
    /// Device path recorded in the session (e.g. `/dev/rdisk4`).
    pub recorded_path: &'a str,
    /// Total byte size of the scanned whole source device.
    pub source_size: u64,
    /// Partition (or whole device) scanned.
    pub target: TargetSpec,
    /// Volume label recorded in the session, if any.
    pub volume_label: Option<&'a str>,
    /// Filesystem or APFS container UUID recorded in the session, if any.
    pub volume_uuid: Option<&'a str>,
    /// Filesystem kind string (`apfs`, `ntfs`, ...), if any.
    pub fs_kind: Option<&'a str>,
    /// Persistent disk/partition identity recorded in the session, if any.
    pub identity: Option<&'a crate::session::SourceIdentity>,
}

/// Outcome of matching a saved session's raw-device criteria against the currently
/// attached physical drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMatch<'a> {
    /// Unambiguously matched this currently attached physical drive.
    Matched(&'a DeviceDescriptor),
    /// Multiple attached drives share the same size/layout and could not be distinguished
    /// from OS metadata alone.
    Ambiguous(Vec<&'a DeviceDescriptor>),
    /// No currently attached drive matches this session.
    NotFound,
}

fn partition_geom_rank(p: &bib_io::DevicePartition, target: TargetSpec) -> u8 {
    if target.len_bytes == 0 || p.size_bytes != target.len_bytes {
        return 0;
    }
    let idx_match = target.partition == Some(p.index);
    let off_match = p.offset_bytes == target.offset_bytes && target.offset_bytes > 0;
    let off_compatible = p.offset_bytes == target.offset_bytes || p.offset_bytes == 0;
    if idx_match && off_match {
        3
    } else if off_match || (idx_match && off_compatible) {
        2
    } else if off_compatible {
        1
    } else {
        0
    }
}

fn matching_partition<'a>(
    d: &'a DeviceDescriptor,
    query: &SessionDeviceQuery<'_>,
) -> Option<(&'a bib_io::DevicePartition, u8)> {
    let want_part_guid = query.identity.and_then(|i| i.partition_guid.as_deref());
    if let Some(want) = want_part_guid {
        if let Some(p) = d.partitions.iter().find(|p| {
            p.partition_uuid
                .as_deref()
                .is_some_and(|g| ids_equal(want, g))
        }) {
            return Some((p, 4));
        }
    }
    if query.target.partition.is_some() {
        return d
            .partitions
            .iter()
            .filter_map(|p| {
                let r = partition_geom_rank(p, query.target);
                (r > 0).then_some((p, r))
            })
            .max_by_key(|(_, r)| *r);
    }
    None
}

fn fs_kind_matches(os_fs: &str, want_fs: &str) -> bool {
    let o = os_fs.trim().to_ascii_lowercase();
    let w = want_fs.trim().to_ascii_lowercase();
    if o == w {
        return true;
    }
    match w.as_str() {
        "apfs" => o.contains("apfs"),
        "hfsplus" | "hfs+" => o.contains("hfs"),
        "fat" | "fat32" | "fat16" | "fat12" => o.contains("fat") || o.contains("msdos"),
        "exfat" => o.contains("exfat"),
        "ntfs" => o.contains("ntfs"),
        "ext4" | "ext3" | "ext2" => o.starts_with("ext"),
        _ => o.contains(&w),
    }
}

/// Locates the currently attached physical drive for a saved raw-device session, safely
/// handling OS device-node renumbering across restarts (e.g. macOS `/dev/rdiskN`).
///
/// A candidate MUST match `query.source_size` exactly and MUST NOT contradict any known
/// strong disk/partition/volume UUID. When the recorded device path now belongs to a
/// different drive (or no longer exists), this finds the drive at its current path.
pub fn match_physical_device<'a>(
    query: &SessionDeviceQuery<'_>,
    devices: &'a [DeviceDescriptor],
) -> DeviceMatch<'a> {
    if query.source_size == 0 {
        return DeviceMatch::NotFound;
    }
    let want_disk_id = query.identity.and_then(|i| i.disk_id.as_deref());
    let want_part_guid = query.identity.and_then(|i| i.partition_guid.as_deref());
    let want_dev_name = query
        .identity
        .and_then(|i| i.device_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let want_vol_label = query.volume_label.map(str::trim).filter(|s| !s.is_empty());
    let want_vol_uuid = query.volume_uuid.map(str::trim).filter(|s| !s.is_empty());
    let want_fs = query.fs_kind.map(str::trim).filter(|s| !s.is_empty());
    let want_path = normalize_dev(query.recorded_path);

    let mut candidates: Vec<&'a DeviceDescriptor> = devices
        .iter()
        .filter(|d| d.size_bytes == query.source_size)
        .filter(|d| {
            // Reject hard disk-GUID contradictions.
            if let (Some(want), Some(got)) = (want_disk_id, d.disk_uuid.as_deref()) {
                if !ids_equal(want, got) {
                    return false;
                }
            }
            // Reject hard partition-GUID contradictions when the OS reports partition UUIDs.
            if let Some(want) = want_part_guid {
                let any_part_uuid = d.partitions.iter().any(|p| p.partition_uuid.is_some());
                let matched = d.partitions.iter().any(|p| {
                    p.partition_uuid
                        .as_deref()
                        .is_some_and(|g| ids_equal(want, g))
                });
                if any_part_uuid && !matched {
                    return false;
                }
            }
            // Note: do NOT hard-disqualify on `volume_uuid` mismatch here, because OS
            // tools and filesystem drivers can format or scope volume UUIDs differently
            // (e.g. macOS synthetic UUIDs for FAT/HFS+ vs on-disk serials, or APFS
            // container UUID vs individual volume UUID). Matching `volume_uuid` is still
            // used below as a strong positive match to pick the right drive.
            true
        })
        .collect();

    if candidates.is_empty() {
        return DeviceMatch::NotFound;
    }

    // 1. Strong unique UUID match (disk GUID, partition GUID, or volume/container UUID).
    let strong: Vec<&'a DeviceDescriptor> = candidates
        .iter()
        .copied()
        .filter(|d| {
            let disk_hit = want_disk_id
                .zip(d.disk_uuid.as_deref())
                .is_some_and(|(w, g)| ids_equal(w, g));
            let part_hit = want_part_guid.is_some_and(|w| {
                d.partitions
                    .iter()
                    .any(|p| p.partition_uuid.as_deref().is_some_and(|g| ids_equal(w, g)))
            });
            let vol_hit = want_vol_uuid.is_some_and(|w| {
                d.partitions
                    .iter()
                    .any(|p| p.volume_uuid.as_deref().is_some_and(|g| ids_equal(w, g)))
            });
            disk_hit || part_hit || vol_hit
        })
        .collect();
    if let [only] = strong.as_slice() {
        return DeviceMatch::Matched(only);
    }
    if !strong.is_empty() {
        candidates = strong;
    }

    // 2. Partition geometry filtering when the session targeted a specific partition.
    if query.target.partition.is_some() {
        let with_geom: Vec<(&'a DeviceDescriptor, u8)> = candidates
            .iter()
            .copied()
            .filter_map(|d| matching_partition(d, query).map(|(_, r)| (d, r)))
            .collect();
        if !with_geom.is_empty() {
            let best = with_geom.iter().map(|(_, r)| *r).max().unwrap_or(0);
            candidates = with_geom
                .into_iter()
                .filter(|(_, r)| *r == best)
                .map(|(d, _)| d)
                .collect();
        } else {
            // None of the size-matching drives has a partition with the recorded length.
            // Keep only drives where the OS sees no partitions (e.g. damaged partition
            // table) or that sit at the recorded path; reject drives with a clearly
            // different healthy partition table at a different path.
            candidates.retain(|d| d.partitions.is_empty() || normalize_dev(&d.path) == want_path);
            if candidates.is_empty() {
                return DeviceMatch::NotFound;
            }
        }
    }

    if let [only] = candidates.as_slice() {
        return DeviceMatch::Matched(only);
    }

    // 3. Secondary metadata cues (volume label, filesystem type, device model name) to
    //    disambiguate identical-capacity drives.
    let score = |d: &&DeviceDescriptor| -> u32 {
        let mut s = 0u32;
        if let Some((p, _)) = matching_partition(d, query) {
            if let (Some(w), Some(g)) = (want_vol_label, p.label.as_deref()) {
                if g.trim().eq_ignore_ascii_case(w)
                    || g.trim()
                        .to_ascii_lowercase()
                        .starts_with(&format!("{} (+", w.to_ascii_lowercase()))
                {
                    s += 8;
                }
            }
            if let (Some(w), Some(g)) = (want_fs, p.fs_type.as_deref()) {
                if fs_kind_matches(g, w) {
                    s += 4;
                }
            }
        } else if let Some(w) = want_vol_label {
            if d.partitions.iter().any(|p| {
                p.label
                    .as_deref()
                    .is_some_and(|g| g.trim().eq_ignore_ascii_case(w))
            }) {
                s += 4;
            }
        }
        if let Some(w) = want_dev_name {
            if d.name.trim().eq_ignore_ascii_case(w) {
                s += 4;
            }
        }
        if normalize_dev(&d.path) == want_path {
            s += 2;
        }
        s
    };

    let best_score = candidates.iter().map(score).max().unwrap_or(0);
    if best_score > 0 {
        let top: Vec<&'a DeviceDescriptor> = candidates
            .into_iter()
            .filter(|d| score(d) == best_score)
            .collect();
        if let [only] = top.as_slice() {
            return DeviceMatch::Matched(only);
        }
        return DeviceMatch::Ambiguous(top);
    }

    DeviceMatch::Ambiguous(candidates)
}

/// `true` when `path` is a character device (macOS `/dev/rdiskN`) or a Windows raw
/// device, both of which only accept sector-aligned reads.
fn needs_aligned_reads(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path)
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        is_raw_device_path(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

fn is_eperm(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(1)
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// Read alignment in bytes for opening `path` directly or via the privileged helper.
///
/// Optical drives use 2048-byte alignment (so odd-sector-count discs don't fail on their
/// trailing sector); other raw character/Windows devices use 4096-byte alignment; regular
/// files and non-optical Linux block devices use 1 (unaligned reads permitted).
pub(crate) fn device_read_alignment(path: &Path) -> u32 {
    if is_optical_device_path(path) {
        return 2048;
    }
    #[cfg(target_os = "macos")]
    {
        if is_macos_disk_node_name(path) {
            let s = path.to_string_lossy();
            let id = s
                .strip_prefix("/dev/r")
                .or_else(|| s.strip_prefix("/dev/"))
                .unwrap_or(&s);
            if let Some(info) = macos::diskutil_info(id) {
                if macos::is_optical_info(&info) {
                    return 2048;
                }
            }
        }
        if needs_aligned_reads(path) {
            4096
        } else {
            1
        }
    }
    #[cfg(windows)]
    {
        if is_raw_device_path(path) {
            let desc = find_descriptor(path, 0);
            if desc.is_optical || desc.sector_size == 2048 {
                return 2048;
            }
            return 4096;
        }
        1
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if needs_aligned_reads(path) {
            4096
        } else {
            1
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        1
    }
}

/// Opens a file or device node strictly read-only. Raw devices that need aligned reads
/// get 2048-byte alignment for optical discs (so odd-sector-count discs don't fail on
/// the trailing sector) and 4 KiB alignment otherwise.
pub(crate) fn open_read_only_for(path: &Path, optical: bool) -> std::io::Result<FileBlockDevice> {
    let align = if optical {
        if needs_aligned_reads(path) || is_optical_device_path(path) {
            2048
        } else {
            1
        }
    } else {
        device_read_alignment(path)
    };
    FileBlockDevice::open_with_alignment(path, align)
}

/// Opens a file or device node strictly read-only. Raw devices that need aligned reads
/// get 2048-byte alignment for optical paths and 4 KiB alignment otherwise.
pub(crate) fn open_read_only(path: &Path) -> std::io::Result<FileBlockDevice> {
    open_read_only_for(path, false)
}

/// On macOS, `/dev/diskN` is buffered and slow; use `/dev/rdiskN` when it exists.
pub(crate) fn preferred_device_path(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix("/dev/disk") {
            let raw = PathBuf::from(format!("/dev/rdisk{rest}"));
            if raw.exists() {
                return raw;
            }
        }
    }
    path.to_path_buf()
}

fn normalize_dev(p: &str) -> String {
    p.replacen("/dev/rdisk", "/dev/disk", 1)
        .to_ascii_lowercase()
}

/// Finds the descriptor of a raw device path among the attached drives (whole disk or
/// one of its partitions).
/// Queries the byte length of a raw block/character device when `File::metadata().len()`
/// and `seek(End)` both return `0` (standard on macOS `/dev/rdiskN` and Windows
/// `\\.\PhysicalDriveN`).
pub(crate) fn raw_device_size(path: &Path) -> u64 {
    #[cfg(target_os = "macos")]
    {
        let s = path.to_string_lossy();
        let id = s
            .strip_prefix("/dev/r")
            .or_else(|| s.strip_prefix("/dev/"))
            .unwrap_or(&s);
        if let Some(info) = macos::diskutil_info(id) {
            if let Some(sz) = info
                .get("TotalSize")
                .or_else(|| info.get("Size"))
                .and_then(plist::Value::as_unsigned_integer)
            {
                if sz > 0 {
                    return sz;
                }
            }
        }
    }
    find_descriptor(path, 0).size_bytes
}

fn find_descriptor(path: &Path, len: u64) -> DeviceDescriptor {
    let want = normalize_dev(&path.to_string_lossy());
    let devices = list_devices().unwrap_or_default();
    for d in &devices {
        if normalize_dev(&d.path) == want {
            return d.clone();
        }
        if let Some(p) = d
            .partitions
            .iter()
            .find(|p| p.path.as_deref().map(normalize_dev).as_deref() == Some(want.as_str()))
        {
            return DeviceDescriptor {
                id: p.id.clone(),
                path: path.to_string_lossy().into_owned(),
                name: format!("{} — partition {}", d.name, p.index),
                size_bytes: if p.size_bytes > 0 { p.size_bytes } else { len },
                partitions: Vec::new(),
                ..d.clone()
            };
        }
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let optical = is_optical_device_path(path);
    DeviceDescriptor {
        id: path.to_string_lossy().into_owned(),
        path: path.to_string_lossy().into_owned(),
        name,
        size_bytes: len,
        sector_size: if optical { 2048 } else { 512 },
        is_removable: optical,
        is_optical: optical,
        bus_type: BusType::Unknown,
        ..DeviceDescriptor::default()
    }
}

/// Size of the UDIF trailer at the end of a `.dmg`.
const KOLY_LEN: u64 = 512;

/// Locates the raw data fork of an uncompressed UDIF disk image (`.dmg`).
///
/// Returns `None` when there is no `koly` trailer, `Some(Ok((offset, len)))` for a raw
/// (UDRW/UDTO-style) data fork, and `Some(Err(..))` for compressed or sparse images whose
/// data fork cannot be read sector by sector.
fn dmg_data_fork(dev: &dyn BlockDevice) -> Option<std::result::Result<(u64, u64), String>> {
    let len = dev.len();
    if len < KOLY_LEN * 2 {
        return None;
    }
    let mut t = [0u8; KOLY_LEN as usize];
    dev.read_exact_at(len - KOLY_LEN, &mut t).ok()?;
    if t.get(..4) != Some(b"koly") {
        return None;
    }
    let be = |at: usize| -> u64 {
        t.get(at..at + 8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0)
    };
    let (off, fork_len, sectors) = (be(0x18), be(0x20), be(0x1EC));
    let fits = off
        .checked_add(fork_len)
        .is_some_and(|end| end <= len - KOLY_LEN);
    if fits && sectors.checked_mul(512) == Some(fork_len) && fork_len > 0 {
        Some(Ok((off, fork_len)))
    } else {
        Some(Err(
            "compressed or sparse .dmg: convert it to a raw image first \
             (hdiutil convert in.dmg -format UDTO -o out) for full recovery"
                .into(),
        ))
    }
}

/// Updates `descriptor` with the opened image's size, logical sector size, and optical flag.
fn apply_image_descriptor(
    descriptor: &mut DeviceDescriptor,
    dev: &dyn BlockDevice,
    fmt: bib_io::ImageFormat,
    path: &Path,
) {
    descriptor.size_bytes = dev.len();
    descriptor.sector_size = dev.block_size();
    if dev.optical_layout().is_some()
        || matches!(
            fmt,
            bib_io::ImageFormat::CueBin
                | bib_io::ImageFormat::CloneCd
                | bib_io::ImageFormat::NeroNrg
                | bib_io::ImageFormat::RawOptical2352
        )
        || path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("iso"))
    {
        descriptor.is_optical = true;
    }
}

impl Source {
    /// Opens a disk image or raw device read-only and discovers its partition table.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_inner(path.as_ref(), None)
    }

    /// Wraps the underlying block device (e.g. for cooperative I/O pacing during
    /// background scans) without re-opening the device or re-reading its partition table.
    pub fn map_device(
        mut self,
        wrap: impl FnOnce(Arc<dyn BlockDevice>) -> Arc<dyn BlockDevice>,
    ) -> Self {
        let raw = wrap(self.raw);
        self.tolerant = Arc::new(TolerantBlockDevice::new(Arc::clone(&raw)));
        self.raw = raw;
        self
    }

    /// Opens a disk image or raw device read-only using an already-known
    /// [`DeviceDescriptor`], avoiding an extra OS drive-enumeration pass.
    pub fn open_with_descriptor(
        path: impl AsRef<Path>,
        descriptor: DeviceDescriptor,
    ) -> Result<Self> {
        Self::open_inner(path.as_ref(), Some(descriptor))
    }

    fn open_inner(given: &Path, known_descriptor: Option<DeviceDescriptor>) -> Result<Self> {
        let path = preferred_device_path(given);
        let raw_device = is_raw_device_path(&path);
        let mut warnings = Vec::new();
        let (origin, descriptor, raw): (SourceOrigin, DeviceDescriptor, Arc<dyn BlockDevice>) =
            if raw_device {
                let initial_optical = known_descriptor.as_ref().is_some_and(|d| d.is_optical)
                    || is_optical_device_path(&path);
                let map_open_err = |e: std::io::Error| {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        let reason = if is_eperm(&e) {
                            "operation not permitted"
                        } else {
                            "permission denied"
                        };
                        EngineError::Io(std::io::Error::new(
                            e.kind(),
                            format!(
                                "{reason} opening {}: raw devices need administrator rights",
                                path.display()
                            ),
                        ))
                    } else {
                        EngineError::Io(e)
                    }
                };
                let mut file = open_read_only_for(&path, initial_optical).map_err(map_open_err)?;
                let mut descriptor =
                    known_descriptor.unwrap_or_else(|| find_descriptor(&path, file.len()));
                if descriptor.is_optical
                    && !initial_optical
                    && needs_aligned_reads(&path)
                    && file.block_size() != 2048
                {
                    file = open_read_only_for(&path, true).map_err(map_open_err)?;
                }
                let file = if file.len() == 0 && descriptor.size_bytes > 0 {
                    file.with_len(descriptor.size_bytes)
                } else {
                    file
                };
                if descriptor.size_bytes == 0 {
                    descriptor.size_bytes = file.len();
                }
                (
                    SourceOrigin::RawDevice(path.clone()),
                    descriptor,
                    Arc::new(file),
                )
            } else if path.is_dir() {
                let mut descriptor = DeviceDescriptor::for_image_file(&path)?;
                let raw: Arc<dyn BlockDevice> = match bib_io::open_image(&path) {
                    Ok((dev, fmt)) => {
                        apply_image_descriptor(&mut descriptor, dev.as_ref(), fmt, &path);
                        dev
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                        return Err(EngineError::Unsupported(e.to_string()));
                    }
                    Err(e) => return Err(EngineError::Io(e)),
                };
                (SourceOrigin::ImageFile(path.clone()), descriptor, raw)
            } else {
                let file = open_read_only(&path)?;
                let mut descriptor = DeviceDescriptor::for_image_file(&path)?;
                let raw: Arc<dyn BlockDevice> = match bib_io::open_image(&path) {
                    Ok((dev, fmt)) => {
                        apply_image_descriptor(&mut descriptor, dev.as_ref(), fmt, &path);
                        dev
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                        return Err(EngineError::Unsupported(e.to_string()));
                    }
                    Err(e) => {
                        let file: Arc<dyn BlockDevice> = Arc::new(file);
                        match dmg_data_fork(file.as_ref()) {
                            Some(Ok((off, len))) => {
                                warnings.push("UDIF .dmg: reading its raw data fork".into());
                                Arc::new(SliceBlockDevice::new(file, off, len))
                            }
                            _ => {
                                warnings.push(format!(
                                    "container header unreadable ({e}); opening as raw image"
                                ));
                                file
                            }
                        }
                    }
                };
                (SourceOrigin::ImageFile(path.clone()), descriptor, raw)
            };
        if raw.is_empty() {
            return Err(EngineError::InvalidArgument(format!(
                "{} is empty or its size cannot be determined",
                path.display()
            )));
        }
        Self::build(origin, descriptor, raw, warnings, true)
    }

    /// Wraps a raw device opened through an elevated read-only helper while preserving
    /// its [`SourceOrigin::RawDevice`] path for session storage and reopening.
    pub fn from_helper_device(
        path: impl AsRef<Path>,
        device: Arc<dyn BlockDevice>,
        known_descriptor: Option<DeviceDescriptor>,
    ) -> Result<Self> {
        let path = preferred_device_path(path.as_ref());
        let mut descriptor =
            known_descriptor.unwrap_or_else(|| find_descriptor(&path, device.len()));
        if descriptor.size_bytes == 0 {
            descriptor.size_bytes = device.len();
        }
        if device.is_empty() {
            return Err(EngineError::InvalidArgument(format!(
                "{} is empty or its size cannot be determined",
                path.display()
            )));
        }
        // The helper client already caches its reads.
        Self::build(
            SourceOrigin::RawDevice(path),
            descriptor,
            device,
            Vec::new(),
            false,
        )
    }

    /// Wraps a caller-supplied device (in-memory image, helper-process device, ...).
    pub fn from_device(name: impl Into<String>, device: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::from_device_inner(name.into(), device, false)
    }

    fn from_device_inner(name: String, device: Arc<dyn BlockDevice>, cache: bool) -> Result<Self> {
        let descriptor = DeviceDescriptor {
            id: name.clone(),
            path: name.clone(),
            name: name.clone(),
            size_bytes: device.len(),
            sector_size: device.block_size(),
            is_optical: device.optical_layout().is_some(),
            bus_type: BusType::Image,
            ..DeviceDescriptor::default()
        };
        Self::build(
            SourceOrigin::Provided(name),
            descriptor,
            device,
            Vec::new(),
            cache,
        )
    }

    /// Like [`Source::from_device`], for a device assembled or decoded from other
    /// sources (a RAID array, a decrypted volume, a helper-process device): `backing`
    /// names the image files and raw devices its bytes come from, so that
    /// [`check_destination`](crate::export::check_destination) refuses to recover onto
    /// them. Nested [`SourceOrigin::Provided`] entries are ignored.
    pub fn from_device_with_backing(
        name: impl Into<String>,
        device: Arc<dyn BlockDevice>,
        backing: impl IntoIterator<Item = SourceOrigin>,
    ) -> Result<Self> {
        // Assembled and decoded devices (RAID, decryption) are costly to read twice.
        let mut source = Self::from_device_inner(name.into(), device, true)?;
        source.backing = backing
            .into_iter()
            .filter(|o| !matches!(o, SourceOrigin::Provided(_)))
            .collect();
        Ok(source)
    }

    /// The physical origins behind a [`SourceOrigin::Provided`] device (empty when not
    /// known; see [`Source::from_device_with_backing`]).
    pub fn backing(&self) -> &[SourceOrigin] {
        &self.backing
    }

    /// Additional member devices when this source represents a multi-device filesystem
    /// pool opened via [`Source::open_multi_pool`].
    pub fn extra_devices(&self) -> &[Arc<dyn BlockDevice>] {
        &self.extra_devices
    }

    /// Opens a multi-device filesystem pool (such as multi-vdev ZFS / RAID-Z or
    /// multi-device Btrfs RAID) as a first-class read-only [`Source`].
    ///
    /// Probes and opens the pool via [`DriverRegistry::open_multi_best`] to verify the
    /// member devices form a readable pool, then wraps every member with bad-sector
    /// tolerance and caching so [`Source::inspect`] and [`Scanner::run`](crate::Scanner::run)
    /// operate across all member devices via [`FilesystemDriver::open_multi`](bib_fs::FilesystemDriver::open_multi).
    ///
    /// When the physical member paths are known, prefer [`Source::open_multi_pool_with_origins`]
    /// so destination-safety checks refuse to write recovered files onto any member disk or image.
    pub fn open_multi_pool(
        devs: Vec<Arc<dyn BlockDevice>>,
        label: String,
        registry: &DriverRegistry,
    ) -> Result<Self> {
        Self::open_multi_pool_with_origins(devs, Vec::new(), label, registry)
    }

    /// Like [`Source::open_multi_pool`], while recording the physical [`SourceOrigin`]s
    /// backing the pool's member devices so [`check_destination`](crate::export::check_destination)
    /// and [`guard_output_file`](crate::export::guard_output_file) refuse to write recovered
    /// data onto any member disk or image file. Nested [`SourceOrigin::Provided`] entries are
    /// ignored.
    pub fn open_multi_pool_with_origins(
        devs: Vec<Arc<dyn BlockDevice>>,
        origins: impl IntoIterator<Item = SourceOrigin>,
        label: String,
        registry: &DriverRegistry,
    ) -> Result<Self> {
        if devs.is_empty() {
            return Err(EngineError::InvalidArgument(
                "multi-device pool requires at least one device".into(),
            ));
        }
        let mut cached_devs: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(devs.len());
        let mut tolerant_devs: Vec<Arc<TolerantBlockDevice<Arc<dyn BlockDevice>>>> =
            Vec::with_capacity(devs.len());
        for (idx, d) in devs.into_iter().enumerate() {
            if d.is_empty() {
                return Err(EngineError::InvalidArgument(format!(
                    "pool member {idx} is empty"
                )));
            }
            let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
                d,
                bib_io::DEFAULT_CACHE_BYTES,
            ));
            let gran = cached.block_size().max(512);
            let tol = Arc::new(TolerantBlockDevice::with_sector_size(
                Arc::clone(&cached),
                gran,
            ));
            cached_devs.push(cached);
            tolerant_devs.push(tol);
        }
        let pool_devs: Vec<Arc<dyn BlockDevice>> = tolerant_devs
            .iter()
            .map(|t| Arc::clone(t) as Arc<dyn BlockDevice>)
            .collect();
        let (_probe, mounted) = registry.open_multi_best(pool_devs.clone())?;
        let fs_info = mounted.info();
        let mut cached_it = cached_devs.into_iter();
        let mut tol_it = tolerant_devs.into_iter();
        let (Some(raw), Some(tolerant)) = (cached_it.next(), tol_it.next()) else {
            return Err(EngineError::InvalidArgument(
                "multi-device pool requires at least one device".into(),
            ));
        };
        let extra_devices: Vec<Arc<dyn BlockDevice>> = tol_it
            .map(|t| Arc::clone(&t) as Arc<dyn BlockDevice>)
            .collect();
        let display_name = if label.is_empty() {
            fs_info
                .label
                .clone()
                .unwrap_or_else(|| format!("{} pool ({} devices)", fs_info.kind, pool_devs.len()))
        } else {
            label
        };
        let descriptor = DeviceDescriptor {
            id: display_name.clone(),
            path: display_name.clone(),
            name: display_name.clone(),
            size_bytes: raw.len(),
            sector_size: raw.block_size(),
            is_optical: false,
            bus_type: BusType::Image,
            ..DeviceDescriptor::default()
        };
        let backing: Vec<SourceOrigin> = origins
            .into_iter()
            .filter(|o| !matches!(o, SourceOrigin::Provided(_)))
            .collect();
        Ok(Self {
            origin: SourceOrigin::Provided(display_name),
            backing,
            raw,
            tolerant,
            extra_devices,
            descriptor,
            table: PartitionTable {
                sector_size: 512,
                ..PartitionTable::default()
            },
            warnings: Vec::new(),
        })
    }

    /// Wraps `parent` with a [`StitchedBlockDevice`] reconstructing an interrupted
    /// partition move described by `layout`, returning a read-only [`Source`] ready for
    /// inspection, scanning, and recovery.
    pub fn open_stitched(
        parent: Arc<dyn BlockDevice>,
        layout: &StitchLayout,
        registry: &DriverRegistry,
    ) -> Result<Self> {
        if layout.total_len == 0 {
            return Err(EngineError::InvalidArgument(
                "stitch layout has zero length".into(),
            ));
        }
        let stitched: Arc<dyn BlockDevice> =
            Arc::new(StitchedBlockDevice::new(parent, layout.clone()));
        let label = format!("stitched-{} ({} bytes)", layout.fs_hint, layout.total_len);
        let mut source = Self::from_device_inner(label, stitched, true)?;
        if source.table.partitions.is_empty()
            && registry.best_match(source.device().as_ref()).is_none()
        {
            source.warnings.push(format!(
                "stitched partition ({}) was not recognized by any filesystem driver; \
                 carve mode can still recover files",
                layout.fs_hint
            ));
        }
        Ok(source)
    }

    /// Unlocks a Western Digital USB-to-SATA hardware-encrypted drive (`My Book`,
    /// `My Passport`) using [`bib_crypto::wd_bridge::unlock_wd_bridge`] and returns the
    /// decrypted view as a read-only [`Source`]. Pass `None` or `Some("")` to unlock
    /// drives with the factory default empty password.
    pub fn open_wd_bridge(
        dev: Arc<dyn BlockDevice>,
        password: Option<&str>,
        registry: &DriverRegistry,
    ) -> Result<Self> {
        let unlocked = unlock_wd_bridge(dev, password).map_err(map_crypto_error)?;
        let info = unlocked.info().clone();
        let label = format!("WD {} ({})", info.chipset.name(), info.cipher_mode.name());
        let decrypted: Arc<dyn BlockDevice> = Arc::new(unlocked);
        let mut source = Self::from_device_inner(label, decrypted, true)?;
        if source.table.partitions.is_empty()
            && registry.best_match(source.device().as_ref()).is_none()
        {
            source.warnings.push(format!(
                "unlocked WD {} volume has no recognized partition table or filesystem",
                info.chipset.name()
            ));
        }
        Ok(source)
    }

    /// Opens an encrypted virtual disk image container read-only with `password`,
    /// supporting:
    ///
    /// - encrypted Apple `.sparsebundle` directories (`encrcdsa` v2),
    /// - encrypted Apple DMG v2 (`encrcdsa`) files (including UDIF `.dmg` inside), and
    /// - encrypted QCOW2 images with embedded LUKS (`crypt_method == 2`).
    pub fn open_encrypted_image(
        path: &Path,
        password: &str,
        registry: &DriverRegistry,
    ) -> Result<Self> {
        let backing = [SourceOrigin::ImageFile(path.to_path_buf())];
        let pass = password.as_bytes();

        if probe_encrypted_sparsebundle(path).is_some() {
            let bundle = EncryptedSparsebundleDevice::open(path, pass).map_err(map_crypto_error)?;
            let label = format!("{} (decrypted sparsebundle)", path.display());
            let mut source = Self::from_device_with_backing(label, Arc::new(bundle), backing)?;
            note_unrecognized(&mut source, registry);
            return Ok(source);
        }

        let file_dev: Arc<dyn BlockDevice> = Arc::new(open_read_only(path)?);

        if probe_encrypted_dmg(file_dev.as_ref()).is_some() {
            let dmg = EncryptedDmgDevice::unlock(file_dev, pass).map_err(map_crypto_error)?;
            let dec: Arc<dyn BlockDevice> = Arc::new(dmg);
            let inner: Arc<dyn BlockDevice> =
                match bib_io::images::dmg::DmgBlockDevice::new(Arc::clone(&dec)) {
                    Ok(udif) => Arc::new(udif),
                    Err(_) => match dmg_data_fork(dec.as_ref()) {
                        Some(Ok((off, len))) => Arc::new(SliceBlockDevice::new(dec, off, len)),
                        _ => dec,
                    },
                };
            let label = format!("{} (decrypted DMG)", path.display());
            let mut source = Self::from_device_with_backing(label, inner, backing)?;
            note_unrecognized(&mut source, registry);
            return Ok(source);
        }

        if probe_encrypted_qcow2(file_dev.as_ref()).is_some() {
            let qcow2 = EncryptedQcow2Device::unlock(file_dev, pass).map_err(map_crypto_error)?;
            let label = format!("{} (decrypted QCOW2-LUKS)", path.display());
            let mut source = Self::from_device_with_backing(label, Arc::new(qcow2), backing)?;
            note_unrecognized(&mut source, registry);
            return Ok(source);
        }

        Err(EngineError::Unsupported(format!(
            "{} is not a supported encrypted disk image (encrypted DMG v2, .sparsebundle, \
             or QCOW2-LUKS)",
            path.display()
        )))
    }

    /// Builds the source over `raw`. With `cache`, reads go through the source's one
    /// [`bib_io::CachedBlockDevice`] (32 MiB): the only engine-level cache between the
    /// device and the filesystem drivers (the helper client caches on its own side, so
    /// its devices are not cached twice).
    fn build(
        origin: SourceOrigin,
        descriptor: DeviceDescriptor,
        raw: Arc<dyn BlockDevice>,
        mut warnings: Vec<String>,
        cache: bool,
    ) -> Result<Self> {
        let raw: Arc<dyn BlockDevice> = if cache {
            Arc::new(bib_io::CachedBlockDevice::with_capacity(
                raw,
                bib_io::DEFAULT_CACHE_BYTES,
            ))
        } else {
            raw
        };
        // Match the underlying device's alignment/block size (2048 for optical discs,
        // 4 KiB on raw macOS/Windows disks) so bad-sector retries don't amplify across
        // failing blocks or overshoot odd-sector-count discs.
        let retry_granularity = if descriptor.is_optical || raw.block_size() == 2048 {
            2048
        } else {
            raw.block_size().max(512)
        };
        let tolerant = Arc::new(TolerantBlockDevice::with_sector_size(
            Arc::clone(&raw),
            retry_granularity,
        ));
        let table = match discover_partitions(tolerant.as_ref()) {
            Ok(t) => t,
            Err(e) => {
                warnings.push(format!("partition table unreadable: {e}"));
                PartitionTable {
                    sector_size: 512,
                    ..PartitionTable::default()
                }
            }
        };
        warnings.extend(table.warnings.iter().cloned());
        Ok(Self {
            origin,
            backing: Vec::new(),
            raw,
            tolerant,
            extra_devices: Vec::new(),
            descriptor,
            table,
            warnings,
        })
    }

    /// Where the bytes come from.
    pub fn origin(&self) -> &SourceOrigin {
        &self.origin
    }

    /// Drive or image metadata.
    pub fn descriptor(&self) -> &DeviceDescriptor {
        &self.descriptor
    }

    /// Optical disc session/track table, if this source is an optical disc or image with a TOC.
    pub fn optical_layout(&self) -> Option<&bib_io::OpticalLayout> {
        self.raw.optical_layout()
    }

    /// The discovered partition table.
    pub fn partition_table(&self) -> &PartitionTable {
        &self.table
    }

    /// The whole source; unreadable sectors read as zeros (see
    /// [`unreadable_sectors`](Self::unreadable_sectors)).
    pub fn device(&self) -> Arc<dyn BlockDevice> {
        Arc::clone(&self.tolerant) as Arc<dyn BlockDevice>
    }

    /// The whole source without bad-sector tolerance (for imaging, which handles bad
    /// sectors itself).
    pub fn raw_device(&self) -> Arc<dyn BlockDevice> {
        Arc::clone(&self.raw)
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.raw.len()
    }

    /// `true` when the source has no bytes (never, for an opened source).
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Byte offsets of sectors that could not be read so far.
    pub fn unreadable_sectors(&self) -> Vec<u64> {
        self.tolerant.bad_sectors()
    }

    /// Non-fatal problems found while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// A view of partition `partition` (1-based, as listed in the partition table), or
    /// of the whole device for `None`.
    pub fn target(&self, partition: Option<u32>) -> Result<Target> {
        let dev = self.device();
        match partition {
            None => Ok(Target {
                spec: TargetSpec {
                    partition: None,
                    offset_bytes: 0,
                    len_bytes: dev.len(),
                },
                device: dev,
                extra_devices: self.extra_devices.clone(),
            }),
            Some(n) => {
                let p = self
                    .table
                    .partitions
                    .iter()
                    .find(|p| p.index == n)
                    .ok_or_else(|| EngineError::NotFound(format!("partition {n}")))?;
                let slice = SliceBlockDevice::new(dev, p.offset_bytes, p.len_bytes);
                Ok(Target {
                    spec: TargetSpec {
                        partition: Some(n),
                        offset_bytes: slice.offset(),
                        len_bytes: slice.len(),
                    },
                    device: Arc::new(slice),
                    extra_devices: Vec::new(),
                })
            }
        }
    }

    /// Picks what to scan when no partition is given: prefers the largest non-system data
    /// partition holding a recognized filesystem (so an empty 200 MiB FAT32 EFI System
    /// Partition at partition 1 never shadows the real APFS / HFS+ / NTFS / ext4 volume
    /// at partition 2), falling back to auxiliary partitions and then the whole device
    /// (superfloppy, bare volume image, multi-device pool, or raw carving).
    pub fn auto_target(&self, registry: &DriverRegistry) -> Result<(Target, Option<ProbeMatch>)> {
        if !self.extra_devices.is_empty() {
            let t = self.target(None)?;
            let m = probe_all_target(registry, &t).into_iter().next();
            return Ok((t, m));
        }
        let is_auxiliary = |hint: bib_partitions::PartitionTypeHint| {
            matches!(
                hint,
                bib_partitions::PartitionTypeHint::EfiSystem
                    | bib_partitions::PartitionTypeHint::MicrosoftReserved
                    | bib_partitions::PartitionTypeHint::WindowsRecovery
                    | bib_partitions::PartitionTypeHint::AppleBoot
                    | bib_partitions::PartitionTypeHint::AppleDriver
                    | bib_partitions::PartitionTypeHint::PartitionMap
                    | bib_partitions::PartitionTypeHint::BiosBoot
                    | bib_partitions::PartitionTypeHint::LinuxSwap
                    | bib_partitions::PartitionTypeHint::Extended
                    | bib_partitions::PartitionTypeHint::ProtectiveMbr
            )
        };
        let mut best_data: Option<(u64, Target, ProbeMatch)> = None;
        let mut first_aux: Option<(Target, ProbeMatch)> = None;
        for p in &self.table.partitions {
            let t = self.target(Some(p.index))?;
            let Some(m) = registry.best_match(t.device.as_ref()) else {
                continue;
            };
            if is_auxiliary(p.type_hint) {
                if first_aux.is_none() {
                    first_aux = Some((t, m));
                }
            } else if best_data
                .as_ref()
                .is_none_or(|(best_len, _, _)| p.len_bytes > *best_len)
            {
                best_data = Some((p.len_bytes, t, m));
            }
        }
        if let Some((_, t, m)) = best_data {
            return Ok((t, Some(m)));
        }
        if let Some((t, m)) = first_aux {
            return Ok((t, Some(m)));
        }
        let t = self.target(None)?;
        let m = registry.best_match(t.device.as_ref());
        Ok((t, m))
    }

    /// Probes every partition and the whole device and describes what was found.
    pub fn inspect(&self, registry: &DriverRegistry) -> SourceInfo {
        let mut volumes = Vec::new();
        let mut warnings = self.warnings.clone();
        for p in &self.table.partitions {
            match self.target(Some(p.index)) {
                Ok(t) => volumes.push(probe_volume(registry, &t, Some(p.clone()))),
                Err(e) => warnings.push(format!("partition {}: {e}", p.index)),
            }
        }
        if let Ok(t) = self.target(None) {
            let whole = probe_volume(registry, &t, None);
            if whole.filesystem.is_some() || volumes.is_empty() {
                volumes.push(whole);
            }
        }
        let bad = self.tolerant.bad_sector_count();
        if bad > 0 {
            warnings.push(format!("{bad} unreadable sector(s) were read as zeros"));
        }
        SourceInfo {
            path: self.origin.display(),
            origin: self.origin.clone(),
            descriptor: self.descriptor.clone(),
            size_bytes: self.len(),
            scheme: self.table.scheme,
            disk_id: self.table.disk_id.clone(),
            volumes,
            optical_layout: self.optical_layout().cloned(),
            warnings,
        }
    }
}

fn map_crypto_error(err: CryptoError) -> EngineError {
    match err {
        CryptoError::WrongCredentials => EngineError::Fs(BibFsError::BadCredentials),
        CryptoError::MissingCredentials(m) => EngineError::InvalidArgument(m),
        CryptoError::NotEncrypted => {
            EngineError::NotFound("no supported encryption header found on device".into())
        }
        CryptoError::Unsupported(m) => EngineError::Unsupported(m),
        CryptoError::Io(e) => EngineError::Io(e),
        other => EngineError::InvalidArgument(other.to_string()),
    }
}

fn note_unrecognized(source: &mut Source, registry: &DriverRegistry) {
    if source.table.partitions.is_empty() && registry.best_match(source.device().as_ref()).is_none()
    {
        source.warnings.push(
            "decrypted image has no recognized partition table or filesystem; carve mode can \
             still recover files"
                .into(),
        );
    }
}

/// Probes `t`, falling back across extra pool member devices when the primary member
/// does not hold a readable superblock.
fn probe_all_target(registry: &DriverRegistry, t: &Target) -> Vec<ProbeMatch> {
    let matches = registry.probe_all(t.device.as_ref());
    if !matches.is_empty() || !t.is_multi_device() {
        return matches;
    }
    for dev in &t.extra_devices {
        let m = registry.probe_all(dev.as_ref());
        if !m.is_empty() {
            return m;
        }
    }
    Vec::new()
}

/// Opens `fs` with the driver of `m`, treating a driver panic as an open error.
pub(crate) fn open_volume(
    m: &ProbeMatch,
    dev: Arc<dyn BlockDevice>,
) -> std::result::Result<Box<dyn MountedFs>, String> {
    match catch_unwind(AssertUnwindSafe(|| m.driver.open(dev))) {
        Ok(Ok(fs)) => Ok(fs),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "the {} driver crashed while opening",
            m.result.kind
        )),
    }
}

/// Opens a multi-device pool `devs` with the driver of `m` via
/// [`FilesystemDriver::open_multi`](bib_fs::FilesystemDriver::open_multi), treating a
/// driver panic as an open error.
pub(crate) fn open_volume_multi(
    m: &ProbeMatch,
    devs: Vec<Arc<dyn BlockDevice>>,
) -> std::result::Result<Box<dyn MountedFs>, String> {
    if devs.len() <= 1 {
        let Some(first) = devs.into_iter().next() else {
            return Err("no devices provided".into());
        };
        return open_volume(m, first);
    }
    match catch_unwind(AssertUnwindSafe(|| m.driver.open_multi(devs))) {
        Ok(Ok(fs)) => Ok(fs),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "the {} driver crashed while opening multi-device pool",
            m.result.kind
        )),
    }
}

fn probe_volume(
    registry: &DriverRegistry,
    t: &Target,
    partition_info: Option<PartitionInfo>,
) -> VolumeInfo {
    let mut matches = probe_all_target(registry, t).into_iter();
    let best = matches.next();
    let other_matches = matches.map(|m| m.result).collect();
    let mut info = VolumeInfo {
        partition: t.spec.partition,
        offset_bytes: t.spec.offset_bytes,
        len_bytes: t.spec.len_bytes,
        partition_info,
        filesystem: best.as_ref().map(|m| m.result.clone()),
        other_matches,
        history_points: Vec::new(),
        open_error: None,
    };
    if let Some(m) = best {
        let opened = if t.is_multi_device() {
            open_volume_multi(&m, t.all_devices())
        } else {
            open_volume(&m, Arc::clone(&t.device))
        };
        match opened {
            Ok(fs) => {
                info.filesystem = Some(fs.info());
                match catch_unwind(AssertUnwindSafe(|| fs.history_points())) {
                    Ok(Ok(h)) => info.history_points = h,
                    Ok(Err(e)) => info.open_error = Some(format!("history: {e}")),
                    Err(_) => info.open_error = Some("history: driver crashed".into()),
                }
            }
            Err(e) => info.open_error = Some(e),
        }
    }
    info
}

/// Opens `path` read-only and inspects it with every built-in driver.
pub fn open_source(path: impl AsRef<Path>) -> Result<SourceInfo> {
    open_source_with(path, &crate::default_registry())
}

/// Opens `path` read-only and inspects it with `registry`.
pub fn open_source_with(path: impl AsRef<Path>, registry: &DriverRegistry) -> Result<SourceInfo> {
    Ok(Source::open(path)?.inspect(registry))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    #[test]
    fn dmg_trailer_detection() {
        let mut img = vec![0xAAu8; 8192];
        let mut koly = vec![0u8; 512];
        koly[..4].copy_from_slice(b"koly");
        koly[0x18..0x20].copy_from_slice(&0u64.to_be_bytes());
        koly[0x20..0x28].copy_from_slice(&8192u64.to_be_bytes());
        koly[0x1EC..0x1F4].copy_from_slice(&16u64.to_be_bytes());
        img.extend_from_slice(&koly);
        let dev = MemoryBlockDevice::new(img.clone());
        assert_eq!(dmg_data_fork(&dev), Some(Ok((0, 8192))));
        // Compressed: data fork shorter than the sector count says.
        let n = img.len();
        img[n - 512 + 0x20..n - 512 + 0x28].copy_from_slice(&4096u64.to_be_bytes());
        assert!(matches!(
            dmg_data_fork(&MemoryBlockDevice::new(img)),
            Some(Err(_))
        ));
        assert_eq!(
            dmg_data_fork(&MemoryBlockDevice::new(vec![0u8; 4096])),
            None
        );
    }

    #[test]
    fn image_file_is_opened_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blank.img");
        std::fs::write(&p, vec![0u8; 1 << 20]).unwrap();
        let s = Source::open(&p).unwrap();
        assert_eq!(s.len(), 1 << 20);
        assert!(matches!(s.origin(), SourceOrigin::ImageFile(_)));
        assert_eq!(s.partition_table().scheme, PartitionScheme::None);
        let info = s.inspect(&crate::default_registry());
        assert_eq!(info.volumes.len(), 1);
        assert_eq!(info.volumes[0].partition, None);
        assert!(info.volumes[0].filesystem.is_none());
        assert!(s.target(Some(3)).is_err());
        assert!(Source::open(dir.path().join("missing.img")).is_err());
    }

    #[test]
    fn optical_and_windows_device_path_helpers() {
        assert!(is_optical_device_path(Path::new("/dev/sr0")));
        assert!(is_optical_device_path(Path::new("/dev/sr12")));
        assert!(is_optical_device_path(Path::new("/dev/cdrom")));
        assert!(is_optical_device_path(Path::new("/dev/dvd0")));
        assert!(is_optical_device_path(Path::new(r"\\.\CdRom0")));
        assert!(is_optical_device_path(Path::new(r"\\.\CDROM3")));
        assert!(!is_optical_device_path(Path::new("/dev/sda")));
        assert!(!is_optical_device_path(Path::new("/dev/sr")));
        assert!(!is_optical_device_path(Path::new(r"\\.\PhysicalDrive0")));
        assert!(!is_optical_device_path(Path::new(r"\\.\CdRom")));

        assert!(is_windows_disk_device_path(r"\\.\PhysicalDrive0"));
        assert!(is_windows_disk_device_path(r"\\.\CdRom0"));
        assert!(is_windows_disk_device_path(r"\\.\CDROM12"));
        assert!(is_windows_disk_device_path(r"\\.\D:"));
        assert!(!is_windows_disk_device_path(r"\\.\CDROM"));
        assert!(!is_windows_disk_device_path(r"\\.\COM1"));

        let optical_desc = DeviceDescriptor {
            path: "/dev/sr0".into(),
            is_optical: true,
            ..DeviceDescriptor::default()
        };
        let smart = read_device_smart_health(&optical_desc);
        assert_eq!(smart.status, bib_io::SmartStatus::Unknown);
        assert!(!smart.recommend_image_first);
        assert!(smart.summary.contains("optical"));
    }

    #[test]
    fn iso_extension_marks_source_optical() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("disc.ISO");
        std::fs::write(&p, vec![0u8; 64 * 2048]).unwrap();
        let s = Source::open(&p).unwrap();
        assert!(s.descriptor().is_optical);
    }

    #[test]
    fn device_read_alignment_and_macos_optical_info() {
        assert_eq!(device_read_alignment(Path::new("/dev/sr0")), 2048);
        assert_eq!(device_read_alignment(Path::new("/dev/cdrom")), 2048);
        assert_eq!(device_read_alignment(Path::new(r"\\.\CdRom0")), 2048);

        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("disk.img");
        std::fs::write(&f, vec![0u8; 4096]).unwrap();
        assert_eq!(device_read_alignment(&f), 1);

        let mut d = plist::Dictionary::new();
        assert!(!macos::is_optical_info(&d));
        d.insert("DeviceBlockSize".into(), plist::Value::Integer(512.into()));
        assert!(!macos::is_optical_info(&d));

        let mut d_opt = plist::Dictionary::new();
        d_opt.insert("OpticalMedia".into(), plist::Value::Boolean(true));
        assert!(macos::is_optical_info(&d_opt));

        let mut d_dev = plist::Dictionary::new();
        d_dev.insert(
            "OpticalDeviceType".into(),
            plist::Value::String("DVD-ROM".into()),
        );
        assert!(macos::is_optical_info(&d_dev));

        let mut d_bs = plist::Dictionary::new();
        d_bs.insert("DeviceBlockSize".into(), plist::Value::Integer(2048.into()));
        assert!(macos::is_optical_info(&d_bs));
    }

    /// Builds a minimal real 2-disk Btrfs RAID0 pool with a 128 KiB file (`striped.bin`)
    /// spanning both 64 KiB stripes (disk 0 and disk 1).
    pub(crate) fn synthetic_btrfs_raid0_2disk() -> (Vec<Arc<dyn BlockDevice>>, Vec<u8>) {
        use fs_btrfs::checksum::{self, CsumType};
        use fs_btrfs::structs::{
            chunk_type, key_type as kt, objectid, Key, SUPER_INFO_OFFSET, SUPER_INFO_SIZE,
        };

        const MIB: u64 = 1024 * 1024;
        const STRIPE_LEN: u64 = 64 * 1024;
        const NODESIZE: u32 = 16384;
        const SECTORSIZE: u32 = 4096;
        const SYS_LOGICAL: u64 = MIB;
        const SYS_LEN: u64 = MIB;
        const META_LOGICAL: u64 = 16 * MIB;
        const META_LEN: u64 = 2 * MIB;
        const DATA_LOGICAL: u64 = 64 * MIB;
        const DATA_LEN: u64 = 4 * MIB;
        const SYS_PHYS: u64 = MIB;
        const META_PHYS: u64 = 2 * MIB;
        const DATA_PHYS: u64 = 4 * MIB;
        const DISK_LEN: u64 = 8 * MIB;
        const GEN: u64 = 10;

        let fsid = *b"bib-btrfs-raid0!";
        let chunk_uuid = *b"bib-chunk-uuid01";
        let dev_uuids = [*b"bib-dev-uuid-001", *b"bib-dev-uuid-002"];
        let csum = CsumType::Crc32c;

        let put = |buf: &mut [u8], off: usize, bytes: &[u8]| {
            buf[off..off + bytes.len()].copy_from_slice(bytes);
        };
        let set_csum = |block: &mut [u8]| {
            let sum = checksum::compute(csum, &block[checksum::CSUM_SIZE..]).unwrap();
            block[..checksum::CSUM_SIZE].copy_from_slice(&sum);
        };
        let encode_chunk = |logical: u64, length: u64, ty: u64, stripes: &[(usize, u64)]| {
            let mut b = Vec::new();
            b.extend_from_slice(&length.to_le_bytes());
            b.extend_from_slice(&2u64.to_le_bytes());
            b.extend_from_slice(&STRIPE_LEN.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
            b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
            b.extend_from_slice(&SECTORSIZE.to_le_bytes());
            b.extend_from_slice(&(stripes.len() as u16).to_le_bytes());
            b.extend_from_slice(&1u16.to_le_bytes());
            for &(d, phys) in stripes {
                b.extend_from_slice(&((d + 1) as u64).to_le_bytes());
                b.extend_from_slice(&phys.to_le_bytes());
                b.extend_from_slice(&dev_uuids[d]);
            }
            (Key::new(256, kt::CHUNK_ITEM, logical), b)
        };
        let build_leaf = |bytenr: u64, owner: u64, items: &[(Key, Vec<u8>)]| {
            let ns = NODESIZE as usize;
            let mut b = vec![0u8; ns];
            put(&mut b, 0x20, &fsid);
            put(&mut b, 0x30, &bytenr.to_le_bytes());
            put(&mut b, 0x38, &(1u64 | (1u64 << 56)).to_le_bytes());
            put(&mut b, 0x40, &chunk_uuid);
            put(&mut b, 0x50, &GEN.to_le_bytes());
            put(&mut b, 0x58, &owner.to_le_bytes());
            put(&mut b, 0x60, &(items.len() as u32).to_le_bytes());
            b[0x64] = 0;
            let mut data_end = ns - 101;
            for (i, (k, d)) in items.iter().enumerate() {
                data_end -= d.len();
                let at = 101 + i * 25;
                put(&mut b, at, &k.encode());
                put(&mut b, at + 17, &(data_end as u32).to_le_bytes());
                put(&mut b, at + 21, &(d.len() as u32).to_le_bytes());
                put(&mut b, 101 + data_end, d);
            }
            set_csum(&mut b);
            b
        };
        let root_item = |bytenr: u64, dirid: u64| {
            let mut r = vec![0u8; 439];
            put(&mut r, 52, &(0o040_755u32).to_le_bytes());
            put(&mut r, 160, &GEN.to_le_bytes());
            put(&mut r, 168, &dirid.to_le_bytes());
            put(&mut r, 176, &bytenr.to_le_bytes());
            put(&mut r, 216, &1u32.to_le_bytes());
            r[238] = 0;
            put(&mut r, 239, &GEN.to_le_bytes());
            r
        };

        // 128 KiB payload spans two 64 KiB RAID0 stripes across disk 0 and disk 1.
        let payload: Vec<u8> = (0usize..(128 * 1024))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 8)) & 0xFF) as u8)
            .collect();

        let sys_stripes = [(0usize, SYS_PHYS), (1, SYS_PHYS)];
        let meta_stripes = [(0usize, META_PHYS), (1, META_PHYS)];
        let data_stripes = [(0usize, DATA_PHYS), (1, DATA_PHYS)];

        let mut sys_buf = vec![0u8; SYS_LEN as usize];
        let mut meta_buf = vec![0u8; META_LEN as usize];
        let mut data_buf = vec![0u8; DATA_LEN as usize];
        data_buf[..payload.len()].copy_from_slice(&payload);

        // Chunk tree (SYSTEM RAID1)
        let mut chunk_items = Vec::new();
        for (i, uuid) in dev_uuids.iter().enumerate() {
            let mut dev = vec![0u8; 98];
            put(&mut dev, 0, &((i + 1) as u64).to_le_bytes());
            put(&mut dev, 8, &DISK_LEN.to_le_bytes());
            put(&mut dev, 66, uuid);
            put(&mut dev, 82, &fsid);
            chunk_items.push((Key::new(1, kt::DEV_ITEM, (i + 1) as u64), dev));
        }
        chunk_items.push(encode_chunk(
            SYS_LOGICAL,
            SYS_LEN,
            chunk_type::SYSTEM | chunk_type::RAID1,
            &sys_stripes,
        ));
        chunk_items.push(encode_chunk(
            META_LOGICAL,
            META_LEN,
            chunk_type::METADATA | chunk_type::RAID1,
            &meta_stripes,
        ));
        chunk_items.push(encode_chunk(
            DATA_LOGICAL,
            DATA_LEN,
            chunk_type::DATA | chunk_type::RAID0,
            &data_stripes,
        ));
        chunk_items.sort_by_key(|(k, _)| *k);
        let chunk_leaf = build_leaf(SYS_LOGICAL, objectid::CHUNK_TREE, &chunk_items);
        sys_buf[..chunk_leaf.len()].copy_from_slice(&chunk_leaf);

        // FS tree (tree 5) in METADATA chunk
        let mut meta_next = META_LOGICAL;
        let mut alloc_leaf = |owner: u64, mut items: Vec<(Key, Vec<u8>)>| {
            items.sort_by_key(|(k, _)| *k);
            let at = meta_next;
            meta_next += STRIPE_LEN;
            let leaf = build_leaf(at, owner, &items);
            let off = (at - META_LOGICAL) as usize;
            meta_buf[off..off + leaf.len()].copy_from_slice(&leaf);
            at
        };

        let fname = "striped.bin";
        let mut fs_items = Vec::new();
        let mut dir_ino = vec![0u8; 160];
        put(&mut dir_ino, 0, &GEN.to_le_bytes());
        put(&mut dir_ino, 8, &GEN.to_le_bytes());
        put(&mut dir_ino, 40, &1u32.to_le_bytes());
        put(&mut dir_ino, 52, &(0o040_755u32).to_le_bytes());
        fs_items.push((Key::new(256, kt::INODE_ITEM, 0), dir_ino));

        let ino = 257u64;
        let plen = payload.len() as u64;
        let mut inode = vec![0u8; 160];
        put(&mut inode, 0, &GEN.to_le_bytes());
        put(&mut inode, 8, &GEN.to_le_bytes());
        put(&mut inode, 16, &plen.to_le_bytes());
        put(&mut inode, 24, &plen.to_le_bytes());
        put(&mut inode, 40, &1u32.to_le_bytes());
        put(&mut inode, 52, &(0o100_644u32).to_le_bytes());
        fs_items.push((Key::new(ino, kt::INODE_ITEM, 0), inode));

        let mut iref = Vec::new();
        iref.extend_from_slice(&2u64.to_le_bytes());
        iref.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        iref.extend_from_slice(fname.as_bytes());
        fs_items.push((Key::new(ino, kt::INODE_REF, 256), iref));

        let mut di = Key::new(ino, kt::INODE_ITEM, 0).encode().to_vec();
        di.extend_from_slice(&GEN.to_le_bytes());
        di.extend_from_slice(&0u16.to_le_bytes());
        di.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        di.push(1);
        di.extend_from_slice(fname.as_bytes());
        fs_items.push((
            Key::new(256, kt::DIR_ITEM, checksum::name_hash(fname.as_bytes())),
            di.clone(),
        ));
        fs_items.push((Key::new(256, kt::DIR_INDEX, 2), di));

        let mut ed = Vec::new();
        ed.extend_from_slice(&GEN.to_le_bytes());
        ed.extend_from_slice(&plen.to_le_bytes());
        ed.extend_from_slice(&[0, 0, 0, 0, 1]); // uncompressed regular extent
        ed.extend_from_slice(&DATA_LOGICAL.to_le_bytes());
        ed.extend_from_slice(&plen.to_le_bytes());
        ed.extend_from_slice(&0u64.to_le_bytes());
        ed.extend_from_slice(&plen.to_le_bytes());
        fs_items.push((Key::new(ino, kt::EXTENT_DATA, 0), ed));
        let fs_root = alloc_leaf(objectid::FS_TREE, fs_items);

        // CSUM tree
        let mut packed_csums = Vec::new();
        let dlen = checksum::digest_len(csum);
        for sec in payload.chunks(SECTORSIZE as usize) {
            let sum = checksum::compute(csum, sec).unwrap();
            packed_csums.extend_from_slice(&sum[..dlen]);
        }
        let csum_root = alloc_leaf(
            objectid::CSUM_TREE,
            vec![(
                Key::new(objectid::EXTENT_CSUM, kt::EXTENT_CSUM, DATA_LOGICAL),
                packed_csums,
            )],
        );
        let extent_root = alloc_leaf(objectid::EXTENT_TREE, Vec::new());
        let root_bytenr = alloc_leaf(
            objectid::ROOT_TREE,
            vec![
                (
                    Key::new(objectid::EXTENT_TREE, kt::ROOT_ITEM, 0),
                    root_item(extent_root, 0),
                ),
                (
                    Key::new(objectid::FS_TREE, kt::ROOT_ITEM, 0),
                    root_item(fs_root, 256),
                ),
                (
                    Key::new(objectid::CSUM_TREE, kt::ROOT_ITEM, 0),
                    root_item(csum_root, 0),
                ),
            ],
        );

        let mut disks = vec![vec![0u8; DISK_LEN as usize]; 2];
        // Mirror SYSTEM and METADATA onto both disks.
        for &(d, base) in &sys_stripes {
            disks[d][base as usize..base as usize + sys_buf.len()].copy_from_slice(&sys_buf);
        }
        for &(d, base) in &meta_stripes {
            disks[d][base as usize..base as usize + meta_buf.len()].copy_from_slice(&meta_buf);
        }
        // Stripe DATA across disk 0 (first 64 KiB) and disk 1 (second 64 KiB).
        let su = STRIPE_LEN as usize;
        for (unit, piece) in data_buf[..payload.len()].chunks(su).enumerate() {
            let (d, base) = data_stripes[unit % 2];
            let row = unit / 2;
            let off = base as usize + row * su;
            disks[d][off..off + piece.len()].copy_from_slice(piece);
        }

        // Write superblocks at 64 KiB on both disks.
        let (sk, sd) = encode_chunk(
            SYS_LOGICAL,
            SYS_LEN,
            chunk_type::SYSTEM | chunk_type::RAID1,
            &sys_stripes,
        );
        let mut sys_arr = Vec::new();
        sys_arr.extend_from_slice(&sk.encode());
        sys_arr.extend_from_slice(&sd);
        for (i, disk) in disks.iter_mut().enumerate() {
            let mut sb = vec![0u8; SUPER_INFO_SIZE];
            put(&mut sb, 0x20, &fsid);
            put(&mut sb, 0x30, &SUPER_INFO_OFFSET.to_le_bytes());
            put(&mut sb, 0x38, &1u64.to_le_bytes());
            put(&mut sb, 0x40, b"_BHRfS_M");
            put(&mut sb, 0x48, &GEN.to_le_bytes());
            put(&mut sb, 0x50, &root_bytenr.to_le_bytes());
            put(&mut sb, 0x58, &SYS_LOGICAL.to_le_bytes());
            put(&mut sb, 0x70, &(DISK_LEN * 2).to_le_bytes());
            put(&mut sb, 0x78, &(2 * MIB).to_le_bytes());
            put(&mut sb, 0x80, &6u64.to_le_bytes());
            put(&mut sb, 0x88, &2u64.to_le_bytes());
            put(&mut sb, 0x90, &SECTORSIZE.to_le_bytes());
            put(&mut sb, 0x94, &NODESIZE.to_le_bytes());
            put(&mut sb, 0x98, &NODESIZE.to_le_bytes());
            put(&mut sb, 0x9c, &SECTORSIZE.to_le_bytes());
            put(&mut sb, 0xa0, &(sys_arr.len() as u32).to_le_bytes());
            put(&mut sb, 0xa4, &GEN.to_le_bytes());
            put(&mut sb, 0xc4, &csum.raw().to_le_bytes());
            let devid = (i + 1) as u64;
            put(&mut sb, 0xc9, &devid.to_le_bytes());
            put(&mut sb, 0xc9 + 8, &DISK_LEN.to_le_bytes());
            put(&mut sb, 0xc9 + 66, &dev_uuids[i]);
            put(&mut sb, 0xc9 + 82, &fsid);
            put(&mut sb, 0x12b, b"engine-raid0");
            put(&mut sb, 0x32b, &sys_arr);
            set_csum(&mut sb);
            disk[SUPER_INFO_OFFSET as usize..SUPER_INFO_OFFSET as usize + SUPER_INFO_SIZE]
                .copy_from_slice(&sb);
        }

        let devs: Vec<Arc<dyn BlockDevice>> = disks
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();
        (devs, payload)
    }

    #[test]
    fn open_multi_pool_opens_and_inspects_two_disk_btrfs_raid0() {
        let reg = crate::default_registry();
        let (devs, _payload) = synthetic_btrfs_raid0_2disk();
        let source = Source::open_multi_pool(devs, "btrfs-raid0-pool".into(), &reg).unwrap();
        assert_eq!(source.extra_devices().len(), 1);
        let target = source.target(None).unwrap();
        assert!(target.is_multi_device());
        assert_eq!(target.all_devices().len(), 2);

        let info = source.inspect(&reg);
        assert_eq!(info.volumes.len(), 1);
        let fs = info.volumes[0].filesystem.as_ref().unwrap();
        assert_eq!(fs.kind, bib_fs::FilesystemKind::Btrfs);
        assert_eq!(fs.label.as_deref(), Some("engine-raid0"));
        assert!(info.volumes[0].open_error.is_none());

        // Empty device list is rejected.
        assert!(Source::open_multi_pool(Vec::new(), "empty".into(), &reg).is_err());

        // `open_multi_pool_with_origins` records every physical member origin (filtering out
        // `Provided`) so `guard_output_file` refuses overwriting any member image.
        let dir = tempfile::tempdir().unwrap();
        let img0 = dir.path().join("disk0.img");
        let img1 = dir.path().join("disk1.img");
        std::fs::write(&img0, vec![0u8; 4096]).unwrap();
        std::fs::write(&img1, vec![0u8; 4096]).unwrap();
        let (devs2, _) = synthetic_btrfs_raid0_2disk();
        let pool_with_origins = Source::open_multi_pool_with_origins(
            devs2,
            vec![
                SourceOrigin::ImageFile(img0.clone()),
                SourceOrigin::Provided("ignored".into()),
                SourceOrigin::ImageFile(img1.clone()),
            ],
            "btrfs-raid0-guarded".into(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            pool_with_origins.backing(),
            &[
                SourceOrigin::ImageFile(img0.clone()),
                SourceOrigin::ImageFile(img1.clone()),
            ]
        );
        assert!(matches!(
            crate::guard_output_file(&pool_with_origins, &img0, false),
            Err(EngineError::SameDevice(_))
        ));
        assert!(matches!(
            crate::guard_output_file(&pool_with_origins, &img1, true),
            Err(EngineError::SameDevice(_))
        ));
    }

    #[test]
    fn open_stitched_and_specialized_openers_validate_inputs() {
        let reg = crate::default_registry();

        // Interrupted Move-Left: logical [0, 4096) at shifted_start=0, [4096, 8192) at orig_start=8192.
        let mut raw = vec![0u8; 16384];
        raw[0..4096].fill(0xAA);
        raw[8192 + 4096..8192 + 8192].fill(0xBB);
        let layout = StitchLayout {
            orig_start: 8192,
            shifted_start: 0,
            pivot_offset: 4096,
            total_len: 8192,
            direction: bib_io::stitch::MoveDirection::Left,
            confidence: 0.95,
            fs_hint: "raw".into(),
        };
        let parent: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(raw));
        let stitched = Source::open_stitched(parent, &layout, &reg).unwrap();
        assert_eq!(stitched.len(), 8192);
        let mut buf = vec![0u8; 8192];
        stitched.device().read_exact_at(0, &mut buf).unwrap();
        assert!(buf[..4096].iter().all(|&b| b == 0xAA));
        assert!(buf[4096..].iter().all(|&b| b == 0xBB));

        // Unencrypted device fails cleanly for WD bridge opener.
        let plain: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(vec![0u8; 8192]));
        assert!(Source::open_wd_bridge(plain, None, &reg).is_err());

        // Plain file fails cleanly with Unsupported for encrypted image opener.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("plain.img");
        std::fs::write(&p, vec![0u8; 4096]).unwrap();
        assert!(matches!(
            Source::open_encrypted_image(&p, "pw", &reg),
            Err(EngineError::Unsupported(_))
        ));
    }

    #[test]
    fn looks_like_raw_device_path_distinguishes_devices_from_images() {
        for dev in [
            "/dev/rdisk4",
            "/dev/disk8",
            "/dev/rdisk8s2",
            "/dev/sdb",
            "/dev/nvme0n1",
            "/dev/mmcblk0",
            "/dev/sr0",
            "/dev/disk/by-id/usb-WD-1234",
            r"\\.\PhysicalDrive1",
            r"\\.\CdRom0",
            r"\\?\Volume{0b1c2d3e-0000-1111-2222-333344445555}",
        ] {
            assert!(
                looks_like_raw_device_path(Path::new(dev)),
                "{dev} should be recognized as a raw device path"
            );
        }
        for img in [
            "/Users/justin/backup.img",
            "/tmp/disk.dmg",
            "/dev/shm/test.img",
            r"C:\images\disk.raw",
            "bib-virtual:cont-1",
        ] {
            assert!(
                !looks_like_raw_device_path(Path::new(img)),
                "{img} should NOT be treated as a raw device path"
            );
        }
    }

    #[test]
    fn match_physical_device_relocates_renumbered_macos_drive_and_rejects_disk_image() {
        use bib_io::DevicePartition;

        let disk_image = DeviceDescriptor {
            id: "disk4".into(),
            path: "/dev/rdisk4".into(),
            name: "Disk Image".into(),
            size_bytes: 6_291_456,
            sector_size: 512,
            bus_type: BusType::Virtual,
            ..DeviceDescriptor::default()
        };
        let wd_12tb = DeviceDescriptor {
            id: "disk8".into(),
            path: "/dev/rdisk8".into(),
            name: "1KFBX-68EF5N".into(),
            size_bytes: 12_000_138_625_024,
            sector_size: 512,
            is_removable: true,
            bus_type: BusType::Usb,
            partitions: vec![
                DevicePartition {
                    id: "disk8s1".into(),
                    path: Some("/dev/rdisk8s1".into()),
                    index: 1,
                    offset_bytes: 20_480,
                    size_bytes: 209_715_200,
                    label: Some("EFI".into()),
                    fs_type: Some("msdos".into()),
                    is_system: true,
                    ..DevicePartition::default()
                },
                DevicePartition {
                    id: "disk8s2".into(),
                    path: Some("/dev/rdisk8s2".into()),
                    index: 2,
                    offset_bytes: 209_735_680,
                    size_bytes: 11_999_928_868_864,
                    label: Some("12TB WD Red".into()),
                    fs_type: Some("apfs".into()),
                    partition_uuid: Some("11111111-2222-3333-4444-555555555555".into()),
                    volume_uuid: Some("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into()),
                    ..DevicePartition::default()
                },
            ],
            ..DeviceDescriptor::default()
        };

        // Pre-fix legacy session: no SourceIdentity, recorded at /dev/rdisk4 before reboot.
        let legacy_query = SessionDeviceQuery {
            recorded_path: "/dev/rdisk4",
            source_size: 12_000_138_625_024,
            target: TargetSpec {
                partition: Some(2),
                offset_bytes: 209_735_680,
                len_bytes: 11_999_928_868_864,
            },
            volume_label: None,
            volume_uuid: None,
            fs_kind: Some("apfs"),
            identity: None,
        };

        // Relocates to /dev/rdisk8 instead of matching the 6 MiB Disk Image at /dev/rdisk4.
        let attached = vec![disk_image.clone(), wd_12tb.clone()];
        assert_eq!(
            match_physical_device(&legacy_query, &attached),
            DeviceMatch::Matched(&attached[1])
        );

        // When the 12 TB drive is unplugged, NEVER bind to the 6 MiB Disk Image at /dev/rdisk4.
        let only_image = vec![disk_image.clone()];
        assert_eq!(
            match_physical_device(&legacy_query, &only_image),
            DeviceMatch::NotFound
        );

        // Identical-capacity twin drives: disambiguated by volume/partition UUID or label,
        // otherwise reported Ambiguous rather than guessing.
        let mut twin = wd_12tb.clone();
        twin.id = "disk9".into();
        twin.path = "/dev/rdisk9".into();
        twin.partitions[1].id = "disk9s2".into();
        twin.partitions[1].label = Some("Backup 12TB".into());
        twin.partitions[1].partition_uuid = Some("99999999-8888-7777-6666-555555555555".into());
        twin.partitions[1].volume_uuid = Some("FFFFFFFF-EEEE-DDDD-CCCC-BBBBBBBBBBBB".into());

        let both = vec![disk_image, wd_12tb, twin];
        assert!(matches!(
            match_physical_device(&legacy_query, &both),
            DeviceMatch::Ambiguous(ref v) if v.len() == 2
        ));

        let by_uuid = SessionDeviceQuery {
            volume_uuid: Some("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"),
            ..legacy_query.clone()
        };
        assert_eq!(
            match_physical_device(&by_uuid, &both),
            DeviceMatch::Matched(&both[1])
        );

        let by_label = SessionDeviceQuery {
            volume_label: Some("Backup 12TB"),
            ..legacy_query.clone()
        };
        assert_eq!(
            match_physical_device(&by_label, &both),
            DeviceMatch::Matched(&both[2])
        );

        // Hard UUID contradiction rejects even a same-path, same-size drive.
        let wrong_id = crate::session::SourceIdentity {
            partition_guid: Some("00000000-0000-0000-0000-000000000001".into()),
            ..Default::default()
        };
        let mismatched = SessionDeviceQuery {
            recorded_path: "/dev/rdisk8",
            identity: Some(&wrong_id),
            ..legacy_query.clone()
        };
        assert_eq!(
            match_physical_device(&mismatched, &both),
            DeviceMatch::NotFound
        );

        // OS-formatted volume UUID differences (e.g. macOS synthetic HFS+/FAT UUID vs
        // driver serial) must not falsely reject the only size+partition-matching drive.
        let diff_vol_uuid_format = SessionDeviceQuery {
            volume_uuid: Some("0123456789ABCDEF"),
            ..legacy_query
        };
        assert_eq!(
            match_physical_device(&diff_vol_uuid_format, &attached),
            DeviceMatch::Matched(&attached[1])
        );
    }
}
