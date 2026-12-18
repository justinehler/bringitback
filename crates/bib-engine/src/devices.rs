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

use bib_fs::{DriverRegistry, HistoryPoint, MountedFs, ProbeMatch, ProbeResult};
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
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("spec", &self.spec).finish()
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
    descriptor: DeviceDescriptor,
    table: PartitionTable,
    warnings: Vec<String>,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("origin", &self.origin)
            .field("len", &self.raw.len())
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
                })
            }
        }
    }

    /// Picks what to scan when no partition is given: prefers the largest non-system data
    /// partition holding a recognized filesystem (so an empty 200 MiB FAT32 EFI System
    /// Partition at partition 1 never shadows the real APFS / HFS+ / NTFS / ext4 volume
    /// at partition 2), falling back to auxiliary partitions and then the whole device
    /// (superfloppy, bare volume image, or raw carving).
    pub fn auto_target(&self, registry: &DriverRegistry) -> Result<(Target, Option<ProbeMatch>)> {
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

fn probe_volume(
    registry: &DriverRegistry,
    t: &Target,
    partition_info: Option<PartitionInfo>,
) -> VolumeInfo {
    let mut matches = registry.probe_all(t.device.as_ref()).into_iter();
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
        match open_volume(&m, Arc::clone(&t.device)) {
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
mod tests {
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
}
