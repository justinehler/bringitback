//! Virtual sources: lost partitions attached by the user, decrypted LUKS / BitLocker /
//! VeraCrypt containers, and assembled software RAID arrays and logical volumes.
//!
//! Every virtual source is addressed by a pseudo path that [`super::open_source_inner`]
//! understands, so scans, previews, recovery and imaging work on it unchanged:
//!
//! - `bib-slice:<offset>:<length>:<parent path>` — a byte range of another source (an
//!   attached lost partition). Self-describing, so a saved scan reopens after a restart.
//! - `bib-virtual:<id>` — a device held in memory (a decrypted container or an
//!   assembled array). It exists while the app runs; unlocking or assembling again
//!   recreates the same id, so saved scans of it reopen.
//!
//! Multi-device Btrfs filesystems and ZFS pools are grouped from their member disks
//! (filesystem UUID / pool GUID) and opened across all member devices via
//! [`Source::open_multi_pool`]; the driver's missing-member and degraded-chunk
//! diagnostics travel with it as warnings.
//!
//! Nothing here writes to a member device. Destination checks walk down to the physical
//! drives and image files underneath ([`Backend::guard_destination`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bib_crypto::{ContainerCredentials, ContainerKind, EncryptedContainerInfo};
use bib_engine::{Source, SourceInfo};
use bib_io::{BlockDevice, DeviceDescriptor, SliceBlockDevice};
use bib_raid::{
    LinearDevice, ParityLayout, Raid10Layout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use serde::{Deserialize, Serialize};

use super::convert::{
    self, recovered_partition_id, split_partition_id, split_recovered_partition_id,
};
use super::{display_name, fnv64, lock, Backend, Inner};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

pub(super) const VIRTUAL_PREFIX: &str = "bib-virtual:";
pub(super) const SLICE_PREFIX: &str = "bib-slice:";
const RECOVERED_FILE: &str = "recovered-partitions.json";
const CRYPTO_TTL: Duration = Duration::from_secs(120);

/// `bib-slice:<offset>:<length>:<parent>`.
pub(super) fn slice_path(parent: &Path, offset: u64, length: u64) -> PathBuf {
    PathBuf::from(format!(
        "{SLICE_PREFIX}{offset}:{length}:{}",
        parent.to_string_lossy()
    ))
}

/// Splits a [`slice_path`] into offset, length and parent path.
pub(super) fn parse_slice_path(path: &str) -> Option<(u64, u64, &str)> {
    let rest = path.strip_prefix(SLICE_PREFIX)?;
    let (off, rest) = rest.split_once(':')?;
    let (len, parent) = rest.split_once(':')?;
    if parent.is_empty() {
        return None;
    }
    Some((off.parse().ok()?, len.parse().ok()?, parent))
}

pub(super) fn virtual_path(id: &str) -> PathBuf {
    PathBuf::from(format!("{VIRTUAL_PREFIX}{id}"))
}

/// `true` for paths of virtual sources (never opened from the filesystem).
pub(super) fn is_virtual_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with(VIRTUAL_PREFIX) || s.starts_with(SLICE_PREFIX)
}

/// What a virtual device is.
pub(super) enum VirtualOrigin {
    /// A RAID array / logical volume listed as its own device.
    Array(VirtualDeviceInfo),
    /// The plaintext of an encrypted partition (shown through that partition).
    Container {
        partition_id: String,
        kind: ContainerKind,
    },
    /// A standalone virtual source (unlocked WD Bridge drive or inspected nested disk image).
    Standalone {
        model: String,
        detail: String,
        crypto: HashMap<Option<u32>, EncryptedContainerInfo>,
    },
    /// An internal multi-device pool opened directly for a scan (`extra_device_ids`).
    Pool,
}

/// Cached Core Storage volume metadata so `unlock_corestorage` can unlock an encrypted
/// FileVault 2 logical volume (including multi-PV Fusion Drives) by candidate id or LV UUID.
pub(super) struct CachedCoreStorage {
    pub volume: bib_raid::AssembledCoreStorage,
    pub name: String,
    pub roots: Vec<PathBuf>,
    pub member_ids: Vec<Option<String>>,
}

pub(super) struct StandaloneVirtualSpec {
    pub id: String,
    pub name: String,
    pub model: String,
    pub detail: String,
    pub source: Source,
    pub roots: Vec<PathBuf>,
    pub temp_path: Option<PathBuf>,
}

/// A device held in memory and addressed as `bib-virtual:<id>`.
pub(super) struct VirtualDevice {
    pub id: String,
    pub name: String,
    pub device: Arc<dyn BlockDevice>,
    /// Additional member devices for multi-device ZFS / Btrfs pools opened via
    /// [`Source::open_multi_pool`].
    pub extra_devices: Vec<Arc<dyn BlockDevice>>,
    /// Physical drives and image files underneath (for destination checks).
    pub roots: Vec<PathBuf>,
    pub origin: VirtualOrigin,
    /// Partitions and filesystems found on it.
    pub info: SourceInfo,
    /// Optional scratch file or directory created for an inspected nested image.
    pub temp_path: Option<PathBuf>,
}

/// A lost partition the user attached to a device.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AttachedPartition {
    pub device_id: String,
    pub source_path: String,
    pub offset: u64,
    pub length: u64,
    pub label: Option<String>,
    pub fs_hint: Option<String>,
    /// Probed on attach (not persisted).
    #[serde(skip)]
    pub fs: Option<FilesystemKind>,
    #[serde(skip)]
    pub crypto: Option<EncryptedContainerInfo>,
}

impl AttachedPartition {
    pub fn id(&self) -> String {
        recovered_partition_id(&self.device_id, self.offset, self.length)
    }

    fn fs_kind(&self) -> FilesystemKind {
        self.fs
            .filter(|f| *f != FilesystemKind::Unknown)
            .or_else(|| self.fs_hint.as_deref().map(convert::fs_from_hint))
            .unwrap_or(FilesystemKind::Unknown)
    }

    fn name(&self) -> String {
        match self
            .label
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            Some(l) => l.to_string(),
            None => match self.fs_kind() {
                FilesystemKind::Unknown => "Recovered partition".to_string(),
                fs => format!("Recovered {} partition", convert::fs_name(fs)),
            },
        }
    }
}

/// Opened members (by wire id) and what was found on each.
type OpenedMembers = (Vec<(String, OpenedBlock)>, Vec<RaidMemberProbe>);

/// A device opened as a RAID member or an unlock target.
pub(super) struct OpenedBlock {
    pub device: Arc<dyn BlockDevice>,
    /// Additional member devices when this block belongs to a multi-device pool.
    pub extra_devices: Vec<Arc<dyn BlockDevice>>,
    pub roots: Vec<PathBuf>,
    pub label: String,
    /// Source path + partition (for deterministic ids).
    pub key: String,
}

pub(super) fn hash_id(prefix: &str, parts: &[&str]) -> String {
    let joined = parts.join("\u{1f}");
    format!("{prefix}-{:016x}", fnv64(&joined))
}

fn virtual_kind(k: bib_raid::MemberKind) -> VirtualKind {
    use bib_raid::MemberKind as M;
    match k {
        M::Md => VirtualKind::Md,
        M::LvmPv => VirtualKind::Lvm,
        M::AppleRaid => VirtualKind::AppleRaid,
        M::CoreStorage => VirtualKind::CoreStorage,
        M::Ldm => VirtualKind::Ldm,
        _ => VirtualKind::StorageSpaces,
    }
}

fn kind_label(k: VirtualKind) -> &'static str {
    match k {
        VirtualKind::Md => "Linux RAID",
        VirtualKind::Lvm => "LVM volume",
        VirtualKind::AppleRaid => "AppleRAID set",
        VirtualKind::CoreStorage => "Core Storage volume",
        VirtualKind::Ldm => "Dynamic disk volume",
        VirtualKind::StorageSpaces => "Storage Space",
        VirtualKind::ManualRaid => "RAID array",
        VirtualKind::BtrfsPool => "Btrfs pool",
        VirtualKind::ZfsPool => "ZFS pool",
    }
}

/// What a Btrfs or ZFS member disk says about its pool (from the mounted driver).
struct PoolMember {
    kind: VirtualKind,
    /// Btrfs filesystem UUID / ZFS pool GUID.
    uuid: String,
    name: String,
    /// e.g. `Btrfs device 2 of 3 · data raid1` or `ZFS raidz1 member 1 of 4`.
    detail: String,
    /// Member disks of the pool (when the metadata says).
    expected: Option<u64>,
    /// Pool parts this disk alone can't read (lower is better).
    degraded: u64,
    warnings: Vec<String>,
    size: u64,
}

fn json_strings(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Extracts Btrfs / ZFS pool membership directly from a superblock / label [`bib_fs::ProbeResult`]
/// without mounting a single member in isolation (so multi-vdev ZFS RAID-Z and multi-device Btrfs
/// RAID0/5/6 pools discover and group cleanly even when disk 0 alone cannot open).
fn pool_member_from_probe(result: &bib_fs::ProbeResult, dev_len: u64) -> Option<PoolMember> {
    use bib_fs::FilesystemKind as F;
    if !matches!(result.kind, F::Btrfs | F::Zfs) {
        return None;
    }
    let d = &result.details;
    let uuid = result.uuid.clone()?;
    let warnings = json_strings(d.get("warnings"));
    let size = if result.total_bytes > 0 {
        result.total_bytes
    } else {
        dev_len
    };
    match result.kind {
        F::Btrfs => {
            let devs = d.get("devices");
            let num = d
                .get("num_devices")
                .or_else(|| devs.and_then(|x| x.get("num_devices")))
                .and_then(serde_json::Value::as_u64);
            let devid = d
                .get("devid")
                .or_else(|| devs.and_then(|x| x.get("devid")))
                .and_then(serde_json::Value::as_u64);
            let data_profile = devs
                .and_then(|x| x.get("profiles"))
                .and_then(|x| x.get("data"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            let sb_damaged = u64::from(
                d.get("primary_superblock_damaged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            );
            let csum_bad = u64::from(
                !d.get("checksum_valid")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true),
            );
            let degraded = sb_damaged + csum_bad + warnings.len() as u64;
            let mut detail = match (devid, num) {
                (Some(i), Some(n)) => format!("Btrfs device {i} of {n}"),
                (Some(i), None) => format!("Btrfs device {i}"),
                (None, Some(n)) => format!("Btrfs member ({n} devices)"),
                (None, None) => "Btrfs member device".to_string(),
            };
            if let Some(p) = data_profile {
                detail.push_str(&format!(" · data {p}"));
            }
            Some(PoolMember {
                kind: VirtualKind::BtrfsPool,
                uuid,
                name: result.label.clone().unwrap_or_else(|| "Btrfs pool".into()),
                detail,
                expected: num,
                degraded,
                warnings,
                size,
            })
        }
        _ => {
            let vdev = d.get("vdev");
            let kind = vdev
                .and_then(|v| v.get("type"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("disk")
                .to_string();
            let members = vdev
                .and_then(|v| v.get("members"))
                .and_then(serde_json::Value::as_u64)
                .filter(|n| *n > 0);
            let top = vdev
                .and_then(|v| v.get("top_level_vdevs"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1);
            let top_id = vdev
                .and_then(|v| v.get("top_level_vdev"))
                .and_then(serde_json::Value::as_u64);
            let index = vdev
                .and_then(|v| v.get("member_index"))
                .and_then(serde_json::Value::as_u64);
            let detail = match (index, members) {
                (Some(i), Some(n)) => format!("ZFS {kind} member {} of {n}", i + 1),
                _ if top > 1 => match top_id {
                    Some(tid) => format!("ZFS {kind} vdev {} of {top}", tid + 1),
                    None => format!("ZFS {kind} ({top} vdevs)"),
                },
                _ => format!("ZFS {kind} disk"),
            };
            let expected = members
                .map(|n| n.saturating_mul(top.max(1)))
                .or_else(|| (top > 1).then_some(top));
            let label_damaged = u64::from(
                d.get("primary_label_damaged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            );
            let degraded = label_damaged + warnings.len() as u64;
            Some(PoolMember {
                kind: VirtualKind::ZfsPool,
                uuid,
                name: result.label.clone().unwrap_or_else(|| "ZFS pool".into()),
                detail,
                expected,
                degraded,
                warnings,
                size,
            })
        }
    }
}

/// Reads the pool membership of a Btrfs / ZFS member disk (`None` for anything else)
/// purely from its superblock / label probe, without mounting a single disk alone.
fn pool_member(inner: &Inner, dev: &Arc<dyn BlockDevice>) -> Option<PoolMember> {
    let probed = inner.registry.best_match(dev.as_ref())?;
    pool_member_from_probe(&probed.result, dev.len())
}

/// A [`PoolGroup`] with each member's own description.
struct PoolGroupInfo {
    group: PoolGroup,
    member_details: Vec<(usize, String)>,
}

impl std::ops::Deref for PoolGroupInfo {
    type Target = PoolGroup;
    fn deref(&self) -> &PoolGroup {
        &self.group
    }
}

/// A Btrfs filesystem or ZFS pool found across the probed disks.
struct PoolGroup {
    kind: VirtualKind,
    uuid: String,
    name: String,
    /// Indexes into the opened members, the most complete member first.
    members: Vec<usize>,
    expected: Option<u64>,
    /// How degraded the primary member's own view of the pool is.
    degraded: u64,
    warnings: Vec<String>,
    size: u64,
}

/// Groups Btrfs / ZFS members by filesystem UUID / pool GUID. The member whose own view
/// of the pool is least degraded comes first: the pool device reads through it.
fn group_pools(found: &[(usize, PoolMember)]) -> Vec<PoolGroup> {
    let mut groups: Vec<PoolGroup> = Vec::new();
    for (i, m) in found {
        let at = groups
            .iter_mut()
            .find(|g| g.kind == m.kind && g.uuid == m.uuid);
        match at {
            Some(group) => {
                if m.degraded < group.degraded {
                    group.degraded = m.degraded;
                    group.members.insert(0, *i);
                    group.warnings = m.warnings.clone();
                    group.size = m.size;
                } else {
                    group.members.push(*i);
                }
                group.expected = group.expected.max(m.expected);
            }
            None => {
                groups.push(PoolGroup {
                    kind: m.kind,
                    uuid: m.uuid.clone(),
                    name: m.name.clone(),
                    members: vec![*i],
                    expected: m.expected,
                    degraded: m.degraded,
                    warnings: m.warnings.clone(),
                    size: m.size,
                });
            }
        }
    }
    // A single-disk filesystem is scanned directly: only multi-disk pools are listed.
    groups.retain(|g| g.members.len() > 1 || g.expected.is_some_and(|n| n > 1));
    for g in &mut groups {
        let found = g.members.len() as u64;
        if let Some(n) = g.expected.filter(|n| *n > found) {
            g.warnings.insert(
                0,
                format!(
                    "{found} of {n} member disks found. Select the other member disks too; \
                     until then, files with data on the missing disks are marked damaged."
                ),
            );
        }
    }
    groups
}

fn pool_detail(g: &PoolGroup) -> String {
    let found = g.members.len();
    match g.expected {
        Some(n) => format!(
            "{} · {} · {found} of {n} member disk{}",
            kind_label(g.kind),
            bib_engine::format_bytes(g.size),
            if n == 1 { "" } else { "s" }
        ),
        None => format!(
            "{} · {} · {found} member disk{}",
            kind_label(g.kind),
            bib_engine::format_bytes(g.size),
            if found == 1 { "" } else { "s" }
        ),
    }
}

fn level_label(l: RaidLevel) -> &'static str {
    match l {
        RaidLevel::Linear => "Linear",
        RaidLevel::Raid0 => "RAID 0",
        RaidLevel::Raid1 => "RAID 1",
        RaidLevel::Raid4 => "RAID 4",
        RaidLevel::Raid5 => "RAID 5",
        RaidLevel::Raid6 => "RAID 6",
        RaidLevel::Raid10 => "RAID 10",
        _ => "RAID",
    }
}

fn parse_parity(s: &str) -> BridgeResult<ParityLayout> {
    Ok(
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['_', ' '], "-")
            .as_str()
        {
            "left-symmetric" | "ls" => ParityLayout::LeftSymmetric,
            "left-asymmetric" | "la" => ParityLayout::LeftAsymmetric,
            "right-symmetric" | "rs" => ParityLayout::RightSymmetric,
            "right-asymmetric" | "ra" => ParityLayout::RightAsymmetric,
            "parity-first" => ParityLayout::ParityFirst,
            "parity-last" => ParityLayout::ParityLast,
            other => {
                return Err(BridgeError::InvalidInput(format!(
                    "Unknown parity layout “{other}”. Use left-symmetric, left-asymmetric, \
                     right-symmetric, right-asymmetric, parity-first or parity-last."
                )))
            }
        },
    )
}

/// `n2`, `f2`, `o2` (md RAID 10 layout names).
fn parse_raid10(s: &str) -> BridgeResult<Raid10Layout> {
    let t = s.trim().to_ascii_lowercase();
    let bad = || {
        BridgeError::InvalidInput(format!(
            "Unknown RAID 10 layout “{s}”. Use n2 (near), f2 (far) or o2 (offset)."
        ))
    };
    let mut chars = t.chars();
    let kind = chars.next().map(String::from).unwrap_or_default();
    let copies: u32 = chars.as_str().parse().map_err(|_| bad())?;
    if !(1..=8).contains(&copies) {
        return Err(bad());
    }
    Ok(match kind.as_str() {
        "n" => Raid10Layout {
            near: copies,
            far: 1,
            offset: false,
        },
        "f" => Raid10Layout {
            near: 1,
            far: copies,
            offset: false,
        },
        "o" => Raid10Layout {
            near: 1,
            far: copies,
            offset: true,
        },
        _ => return Err(bad()),
    })
}

/// The wire form of a container scheme for messages.
fn container_name(k: ContainerKind) -> &'static str {
    convert::container_scheme(k)
}

impl Backend {
    /* ----------------------------- virtual paths ---------------------------- */

    /// Physical drives and image files a source path ultimately reads from.
    pub(super) fn source_roots(&self, path: &Path) -> Vec<PathBuf> {
        source_roots(&self.inner, path)
    }

    /// Refuses the folder `dest` when it is on any physical drive (or in the folder of
    /// any image) the source reads from, through the engine's same-device guard. Works
    /// from the recorded source path (no device is opened, so no elevation prompt), and
    /// also while the source is disconnected or its virtual device is locked.
    pub(super) fn guard_destination(&self, source_path: &Path, dest: &Path) -> BridgeResult<()> {
        for root in self.guard_roots(source_path)? {
            self.guard_root(&root, dest, false)?;
        }
        Ok(())
    }

    /// Like [`Self::guard_destination`] for one output FILE (a disk image, its rescue
    /// map, a report): its folder must pass the guard, and the file itself must not be a
    /// symbolic link, a device or a source image.
    pub(super) fn guard_output_file(
        &self,
        source_path: &Path,
        dest_file: &Path,
    ) -> BridgeResult<()> {
        for root in self.guard_roots(source_path)? {
            self.guard_root(&root, dest_file, true)?;
        }
        Ok(())
    }

    /// The physical drives and image files to protect for `source_path`. A virtual
    /// device that is not open (a locked container of a reopened scan) has no known
    /// roots: refuse instead of writing blind. An open one with no roots (an in-memory
    /// device) has nothing on disk to protect.
    fn guard_roots(&self, source_path: &Path) -> BridgeResult<Vec<PathBuf>> {
        let roots = self.source_roots(source_path);
        if roots.is_empty() && is_virtual_path(source_path) && !self.source_available(source_path) {
            return Err(BridgeError::NotFound(
                "BringItBack can't check that this destination is on a different drive while \
                 the scanned volume is locked or its array isn't assembled. Unlock the volume \
                 or assemble the array again first."
                    .into(),
            ));
        }
        Ok(roots)
    }

    fn guard_root(&self, root: &Path, dest: &Path, file: bool) -> BridgeResult<()> {
        // A raw device the OS won't even `stat` (Windows `\\.\PhysicalDriveN` without
        // administrator rights): check against the opened device instead, so the guard
        // never passes just because metadata was unavailable.
        if bib_engine::devices::is_raw_device_path(root) && std::fs::metadata(root).is_err() {
            let src = match self.open_source(root) {
                Ok(s) => s,
                // A drive that is gone can't be written to through this path.
                Err(BridgeError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(())
                }
                Err(BridgeError::NotFound(_)) => return Ok(()),
                Err(e) => return Err(e),
            };
            if file {
                bib_engine::guard_output_file(&src, dest, false)?;
            } else {
                bib_engine::check_destination(&src, dest, false)?;
            }
            return Ok(());
        }
        if file {
            bib_engine::guard_output_file_for_source_path(root, dest, false)?;
        } else {
            bib_engine::check_destination_for_source_path(root, dest, false)?;
        }
        Ok(())
    }

    /// `true` when a scanned source can be opened right now (drive connected, image
    /// present, virtual device unlocked or assembled).
    pub(super) fn source_available(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        if let Some(id) = s.strip_prefix(VIRTUAL_PREFIX) {
            return lock(&self.inner.virtuals).contains_key(id);
        }
        if let Some((_, _, parent)) = parse_slice_path(&s) {
            return self.source_available(Path::new(parent));
        }
        bib_engine::devices::is_raw_device_path(path) || path.exists()
    }

    fn virtual_by_id(&self, id: &str) -> Option<Arc<VirtualDevice>> {
        lock(&self.inner.virtuals).get(id).cloned()
    }

    /// The decrypted container registered for an encrypted partition.
    pub(super) fn container_for(&self, partition_id: &str) -> Option<Arc<VirtualDevice>> {
        let vid = lock(&self.inner.containers).get(partition_id).cloned()?;
        self.virtual_by_id(&vid)
    }

    /// Resolves what a scan / search / image of `device_id` (+ `partition_id`) reads.
    pub(super) fn resolve_target(
        &self,
        device_id: &str,
        partition_id: Option<&str>,
    ) -> BridgeResult<super::Resolved> {
        let Some(pid) = partition_id else {
            let (path, is_image) = self.device_path(device_id)?;
            return Ok(super::Resolved {
                source_path: path,
                part: None,
                target: bib_engine::TargetChoice::WholeDevice,
                is_image,
            });
        };
        if let Some(v) = self.container_for(pid) {
            if pid_device(pid) == Some(device_id) {
                return Ok(super::Resolved {
                    source_path: virtual_path(&v.id),
                    part: None,
                    target: bib_engine::TargetChoice::Auto,
                    is_image: false,
                });
            }
        }
        if let Some((dev, offset, length)) = split_recovered_partition_id(pid) {
            if dev != device_id {
                return Err(BridgeError::InvalidInput("Unknown partition.".into()));
            }
            let (parent, is_image) = self.device_path(dev)?;
            return Ok(super::Resolved {
                source_path: slice_path(&parent, offset, length),
                part: None,
                target: bib_engine::TargetChoice::WholeDevice,
                is_image,
            });
        }
        let (dev, n) = split_partition_id(pid)
            .filter(|(d, _)| *d == device_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown partition.".into()))?;
        let (path, is_image) = self.device_path(dev)?;
        Ok(super::Resolved {
            source_path: path,
            part: n,
            target: match n {
                Some(n) => bib_engine::TargetChoice::Partition(n),
                None => bib_engine::TargetChoice::WholeDevice,
            },
            is_image,
        })
    }

    /// Opens the bytes of a device, partition, attached lost partition, decrypted
    /// container or virtual array by its wire id.
    pub(super) fn open_block(&self, id: &str) -> BridgeResult<OpenedBlock> {
        if let Some(v) = self.container_for(id) {
            return Ok(OpenedBlock {
                device: Arc::clone(&v.device),
                extra_devices: v.extra_devices.clone(),
                roots: v.roots.clone(),
                label: v.name.clone(),
                key: format!("{VIRTUAL_PREFIX}{}", v.id),
            });
        }
        if let Some(v) = self.virtual_by_id(id) {
            return Ok(OpenedBlock {
                device: Arc::clone(&v.device),
                extra_devices: v.extra_devices.clone(),
                roots: v.roots.clone(),
                label: v.name.clone(),
                key: format!("{VIRTUAL_PREFIX}{}", v.id),
            });
        }
        let (device_id, partition) = match split_recovered_partition_id(id)
            .map(|(d, ..)| d)
            .or_else(|| split_partition_id(id).map(|(d, _)| d))
        {
            Some(d) => (d.to_string(), Some(id.to_string())),
            None => (id.to_string(), None),
        };
        let r = self.resolve_target(&device_id, partition.as_deref())?;
        let source = self.open_source(&r.source_path)?;
        let target = match r.target {
            bib_engine::TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0,
            bib_engine::TargetChoice::WholeDevice => source.target(None)?,
            bib_engine::TargetChoice::Partition(n) => source.target(Some(n))?,
        };
        let info = self.device_info_cached(&device_id);
        let label = match (&info, &partition) {
            (Some(d), Some(pid)) => d
                .partitions
                .iter()
                .find(|p| &p.id == pid)
                .map(|p| format!("{} on {}", p.name, d.name))
                .unwrap_or_else(|| d.name.clone()),
            (Some(d), None) => d.name.clone(),
            (None, _) => display_name(&r.source_path),
        };
        Ok(OpenedBlock {
            device: target.device,
            extra_devices: target.extra_devices,
            roots: self.source_roots(&r.source_path),
            label,
            key: format!(
                "{}#{}",
                r.source_path.to_string_lossy(),
                r.part.map_or_else(|| "whole".into(), |n| n.to_string())
            ),
        })
    }

    /* -------------------------- encrypted containers ------------------------- */

    /// Container probes of an opened source's volumes that carry no filesystem.
    pub(super) fn probe_containers(
        source: &Source,
        info: &SourceInfo,
    ) -> HashMap<Option<u32>, EncryptedContainerInfo> {
        let mut out = HashMap::new();
        for v in info.volumes.iter().filter(|v| v.filesystem.is_none()) {
            if let Ok(t) = source.target(v.partition) {
                if let Some(c) = bib_crypto::probe_encrypted_container(t.device.as_ref()) {
                    out.insert(v.partition, c);
                }
            }
        }
        out
    }

    /// Container probes of a physical drive's partitions the OS couldn't identify or
    /// flagged as encrypted (cached; opened directly, never through the elevated helper).
    pub(super) fn physical_containers(
        &self,
        d: &DeviceDescriptor,
    ) -> HashMap<u32, EncryptedContainerInfo> {
        let wanted: Vec<u32> = d
            .partitions
            .iter()
            .filter(|p| p.mount_point.is_none())
            .filter(|p| {
                p.is_encrypted
                    || p.fs_type.as_deref().is_none_or(|t| {
                        let t = t.to_ascii_lowercase();
                        t.is_empty() || t.contains("luks") || t.contains("bitlocker")
                    })
            })
            .map(|p| p.index)
            .collect();
        if wanted.is_empty() {
            return HashMap::new();
        }
        let key = format!("{}#{}", d.path, d.size_bytes);
        if let Some((at, hit)) = lock(&self.inner.crypto_cache).get(&key) {
            if at.elapsed() < CRYPTO_TTL {
                return hit.clone();
            }
        }
        let mut found = HashMap::new();
        if let Ok(src) = Source::open_with_descriptor(&d.path, d.clone()) {
            for n in wanted {
                let Ok(t) = src.target(Some(n)) else {
                    continue;
                };
                if self.inner.registry.best_match(t.device.as_ref()).is_some() {
                    continue;
                }
                if let Some(c) = bib_crypto::probe_encrypted_container(t.device.as_ref()) {
                    found.insert(n, c);
                }
            }
        }
        lock(&self.inner.crypto_cache).insert(key, (Instant::now(), found.clone()));
        found
    }

    /// Unlocks a LUKS1/2, BitLocker or VeraCrypt partition. The plaintext is kept in
    /// memory (as `bib-virtual:<id>`) for this run; the partition then shows its inner
    /// filesystem and scans, previews and recovers like any other.
    pub(super) fn unlock_container(
        &self,
        req: &UnlockRequest,
        block: OpenedBlock,
        info: EncryptedContainerInfo,
    ) -> BridgeResult<()> {
        let secret = zeroize::Zeroizing::new(req.secret.clone());
        let mut creds = ContainerCredentials::default();
        match (req.method, info.kind) {
            (UnlockMethod::RecoveryKey, ContainerKind::BitLocker) => {
                creds.recovery_password = Some(zeroize::Zeroizing::new(secret.to_string()));
            }
            (UnlockMethod::RecoveryKey, k) => {
                return Err(BridgeError::InvalidInput(format!(
                    "{} volumes are unlocked with their password.",
                    container_name(k)
                )))
            }
            (UnlockMethod::Password, _) => {
                creds.passphrase = Some(zeroize::Zeroizing::new(secret.to_string()));
            }
        }
        creds.pim = req.pim.filter(|p| *p > 0);
        let want_hidden = req.hidden == Some(true);
        let plain: Arc<dyn BlockDevice> = match info.kind {
            ContainerKind::Luks1
            | ContainerKind::Luks2
            | ContainerKind::BitLocker
            | ContainerKind::WdBridge
            | ContainerKind::EncryptedDmg
            | ContainerKind::EncryptedQcow2 => {
                if want_hidden {
                    return Err(BridgeError::InvalidInput(
                        "Only VeraCrypt volumes have hidden volumes.".into(),
                    ));
                }
                bib_crypto::unlock_container(Arc::clone(&block.device), &creds)
                    .map_err(crypto_error)?
            }
            _ => {
                let pass = creds
                    .passphrase
                    .as_ref()
                    .ok_or_else(|| BridgeError::InvalidInput("Enter the password.".into()))?;
                let dev = bib_crypto::veracrypt::unlock(
                    Arc::clone(&block.device),
                    pass.as_bytes(),
                    creds.pim,
                )
                .map_err(crypto_error)?;
                let hidden = matches!(
                    dev.header().location,
                    bib_crypto::veracrypt::HeaderLocation::Hidden
                        | bib_crypto::veracrypt::HeaderLocation::HiddenBackup
                );
                if want_hidden && !hidden {
                    return Err(BridgeError::InvalidInput(
                        "That password opens the outer volume, not a hidden volume.".into(),
                    ));
                }
                Arc::new(dev)
            }
        };
        let id = hash_id("vcrypt", &[&block.key]);
        let name = format!("{} ({} unlocked)", block.label, container_name(info.kind));
        let source = Source::from_device(
            virtual_path(&id).to_string_lossy().into_owned(),
            Arc::clone(&plain),
        )?;
        let inspected = source.inspect(&self.inner.registry);
        let v = Arc::new(VirtualDevice {
            id: id.clone(),
            name,
            device: plain,
            extra_devices: Vec::new(),
            roots: block.roots,
            origin: VirtualOrigin::Container {
                partition_id: req.partition_id.clone(),
                kind: info.kind,
            },
            info: inspected,
            temp_path: None,
        });
        lock(&self.inner.virtuals).insert(id.clone(), v);
        lock(&self.inner.containers).insert(req.partition_id.clone(), id);
        Ok(())
    }

    /// The inner filesystem of a decrypted container.
    fn container_fs(v: &VirtualDevice) -> FilesystemKind {
        v.info
            .volumes
            .iter()
            .find_map(|vol| vol.filesystem.as_ref().map(|f| convert::fs_kind(f.kind)))
            .unwrap_or(FilesystemKind::Unknown)
    }

    /* --------------------------- device decoration --------------------------- */

    /// Adds attached lost partitions and decrypted-container state to a device.
    pub(super) fn decorate_device(&self, d: &mut DeviceInfo) {
        let attached: Vec<AttachedPartition> = lock(&self.inner.attached)
            .iter()
            .filter(|a| a.device_id == d.id)
            .cloned()
            .collect();
        let any_attached = !attached.is_empty();
        for a in attached {
            let id = a.id();
            if d.partitions.iter().any(|p| p.id == id) {
                continue;
            }
            d.partitions.push(PartitionInfo {
                id,
                device_id: d.id.clone(),
                name: a.name(),
                node: format!(
                    "{} · recovered at {}",
                    d.name,
                    bib_engine::format_bytes(a.offset)
                ),
                fs: a.fs_kind(),
                size: a.length,
                used: None,
                offset: a.offset,
                mount_point: None,
                container_id: None,
                role: None,
                encryption: a
                    .crypto
                    .as_ref()
                    .map(|c| convert::container_encryption(c, false)),
                advisories: Vec::new(),
                recovered: true,
            });
        }
        for p in &mut d.partitions {
            if let Some(v) = self.container_for(&p.id) {
                let inner = Self::container_fs(&v);
                if inner != FilesystemKind::Unknown {
                    p.fs = inner;
                }
                match p.encryption.as_mut() {
                    Some(e) => e.locked = false,
                    None => {
                        if let VirtualOrigin::Container { kind, .. } = &v.origin {
                            let mut e = EncryptionInfo::basic(
                                match kind {
                                    ContainerKind::BitLocker => EncryptionKind::Bitlocker,
                                    ContainerKind::Luks1
                                    | ContainerKind::Luks2
                                    | ContainerKind::EncryptedQcow2 => EncryptionKind::Luks,
                                    ContainerKind::WdBridge => EncryptionKind::WdBridge,
                                    ContainerKind::EncryptedDmg => EncryptionKind::Filevault,
                                    _ => EncryptionKind::Veracrypt,
                                },
                                false,
                            );
                            e.scheme = Some(container_name(*kind).into());
                            p.encryption = Some(e);
                        }
                    }
                }
            }
        }
        if any_attached {
            d.partitions.sort_by_key(|p| p.offset);
        }
    }

    /// Wire description of a registered virtual array or standalone virtual source.
    pub(super) fn virtual_device_info(&self, v: &VirtualDevice) -> Option<DeviceInfo> {
        let unlocked = lock(&self.inner.unlocked).clone();
        let is_unlocked = |pid: &str| unlocked.contains_key(pid);
        match &v.origin {
            VirtualOrigin::Array(vinfo) => {
                let mut d = convert::image_device(&v.id, &v.info, &is_unlocked, &|_| None);
                d.name = v.name.clone();
                d.model = kind_label(vinfo.kind).to_string();
                d.node = vinfo.detail.clone();
                d.image_path = None;
                d.advisories = vec![Advisory {
                    code: AdvisoryCode::ImageReadOnly,
                    level: AdvisoryLevel::Info,
                    title: "Assembled read-only".into(),
                    body: "BringItBack reads this array from its member drives and never writes \
                           to them."
                        .into(),
                }];
                if matches!(vinfo.kind, VirtualKind::BtrfsPool | VirtualKind::ZfsPool)
                    && !vinfo.warnings.is_empty()
                {
                    d.advisories.push(Advisory {
                        code: AdvisoryCode::DegradedPool,
                        level: AdvisoryLevel::Caution,
                        title: "Some pool data can't be read".into(),
                        body: vinfo.warnings.join(" "),
                    });
                }
                for p in &mut d.partitions {
                    p.node = match split_partition_id(&p.id).and_then(|(_, n)| n) {
                        Some(n) => format!("{} · partition {n}", v.name),
                        None => format!("{} · whole volume", v.name),
                    };
                }
                d.virtual_info = Some(vinfo.clone());
                self.decorate_device(&mut d);
                Some(d)
            }
            VirtualOrigin::Standalone {
                model,
                detail,
                crypto,
            } => {
                let mut d = convert::image_device(&v.id, &v.info, &is_unlocked, &|n| {
                    crypto.get(&n).cloned()
                });
                d.name = v.name.clone();
                d.model = model.clone();
                d.node = detail.clone();
                d.image_path = None;
                d.advisories = vec![Advisory {
                    code: AdvisoryCode::ImageReadOnly,
                    level: AdvisoryLevel::Info,
                    title: "Opened read-only".into(),
                    body: "BringItBack only reads this virtual volume; it never writes to the \
                           underlying drive."
                        .into(),
                }];
                for p in &mut d.partitions {
                    p.node = match split_partition_id(&p.id).and_then(|(_, n)| n) {
                        Some(n) => format!("{} · partition {n}", v.name),
                        None => format!("{} · whole volume", v.name),
                    };
                }
                self.decorate_device(&mut d);
                Some(d)
            }
            VirtualOrigin::Container { .. } | VirtualOrigin::Pool => None,
        }
    }

    pub(super) fn virtual_devices(&self) -> Vec<DeviceInfo> {
        let list: Vec<Arc<VirtualDevice>> = lock(&self.inner.virtuals).values().cloned().collect();
        let mut out: Vec<DeviceInfo> = list
            .iter()
            .filter_map(|v| self.virtual_device_info(v))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /* --------------------------- lost partitions ---------------------------- */

    pub(super) fn load_attached(work_dir: &Path) -> Vec<AttachedPartition> {
        let path = attached_file(work_dir);
        std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<AttachedPartition>>(&b).ok())
            .unwrap_or_default()
    }

    fn save_attached(&self) {
        let list = lock(&self.inner.attached).clone();
        if let Ok(json) = serde_json::to_vec_pretty(&list) {
            let _ = super::write_atomic(&attached_file(&self.inner.work_dir), &json);
        }
    }

    /// Attaches a range found by the lost-partition scanner to a device's partition list.
    pub fn add_recovered_partition(
        &self,
        device_id: &str,
        offset: u64,
        length: u64,
        label: Option<String>,
        fs_hint: Option<String>,
    ) -> BridgeResult<DeviceInfo> {
        let (parent, _) = self.device_path(device_id)?;
        if is_virtual_path(&parent) && parent.to_string_lossy().starts_with(SLICE_PREFIX) {
            return Err(BridgeError::InvalidInput(
                "Partitions can't be attached inside a recovered partition.".into(),
            ));
        }
        if length < 4096 {
            return Err(BridgeError::InvalidInput(
                "A partition must be at least 4 KiB long.".into(),
            ));
        }
        let source = self.open_source(&parent)?;
        if offset.checked_add(length).is_none_or(|e| e > source.len()) {
            return Err(BridgeError::InvalidInput(
                "That range runs past the end of the drive.".into(),
            ));
        }
        let slice: Arc<dyn BlockDevice> =
            Arc::new(SliceBlockDevice::new(source.device(), offset, length));
        let fs = self
            .inner
            .registry
            .best_match(slice.as_ref())
            .map(|m| convert::fs_kind(m.result.kind));
        let crypto = if fs.is_none() {
            bib_crypto::probe_encrypted_container(slice.as_ref()).filter(|c| c.certain)
        } else {
            None
        };
        let label = label
            .map(|l| l.trim().chars().take(128).collect::<String>())
            .filter(|l| !l.is_empty());
        let fs_hint = fs_hint
            .map(|h| h.trim().chars().take(32).collect::<String>())
            .filter(|h| !h.is_empty());
        {
            let mut list = lock(&self.inner.attached);
            list.retain(|a| {
                !(a.device_id == device_id && a.offset == offset && a.length == length)
            });
            list.push(AttachedPartition {
                device_id: device_id.to_string(),
                source_path: parent.to_string_lossy().into_owned(),
                offset,
                length,
                label,
                fs_hint,
                fs,
                crypto,
            });
        }
        self.save_attached();
        self.device_info_cached(device_id)
            .ok_or_else(|| BridgeError::NotFound("That drive is no longer connected.".into()))
    }

    /// Re-probes attached partitions loaded from disk (filesystem and container).
    pub(super) fn refresh_attached_probe(&self, device_id: &str) {
        let pending: Vec<(u64, u64)> = lock(&self.inner.attached)
            .iter()
            .filter(|a| a.device_id == device_id && a.fs.is_none() && a.crypto.is_none())
            .map(|a| (a.offset, a.length))
            .collect();
        if pending.is_empty() {
            return;
        }
        let Ok((parent, _)) = self.device_path(device_id) else {
            return;
        };
        // Called while listing devices: never prompt for elevation here (a raw device the
        // app can't open yet is probed once it is attached or scanned).
        let opened = if is_virtual_path(&parent) {
            self.open_source(&parent)
        } else {
            Source::open(&parent).map_err(BridgeError::from)
        };
        let Ok(source) = opened else {
            return;
        };
        for (offset, length) in pending {
            if offset.saturating_add(length) > source.len() {
                continue;
            }
            let slice = SliceBlockDevice::new(source.device(), offset, length);
            let fs = self
                .inner
                .registry
                .best_match(&slice)
                .map(|m| convert::fs_kind(m.result.kind))
                .unwrap_or(FilesystemKind::Unknown);
            let crypto = (fs == FilesystemKind::Unknown)
                .then(|| bib_crypto::probe_encrypted_container(&slice).filter(|c| c.certain))
                .flatten();
            for a in lock(&self.inner.attached).iter_mut() {
                if a.device_id == device_id && a.offset == offset && a.length == length {
                    a.fs = Some(fs);
                    a.crypto = crypto.clone();
                }
            }
        }
    }

    /// Detaches an attached lost partition (`device:r<offset>-<length>`).
    pub fn remove_recovered_partition(&self, partition_id: &str) -> BridgeResult<()> {
        let (dev, offset, length) = split_recovered_partition_id(partition_id)
            .ok_or_else(|| BridgeError::InvalidInput("That isn't a recovered partition.".into()))?;
        lock(&self.inner.attached)
            .retain(|a| !(a.device_id == dev && a.offset == offset && a.length == length));
        self.save_attached();
        Ok(())
    }

    /* ------------------------------ RAID / LVM ------------------------------ */

    fn member_probe(&self, id: &str, b: &OpenedBlock) -> RaidMemberProbe {
        let kind = bib_raid::probe_member(b.device.as_ref());
        let detail = match kind {
            Some(bib_raid::MemberKind::Md) => bib_raid::md::read_md_superblock(b.device.as_ref())
                .map(|sb| {
                    let role = sb
                        .role
                        .map_or_else(|| "spare".to_string(), |r| format!("member {}", r + 1));
                    let level = sb.raid_level().map(level_label).unwrap_or("unknown level");
                    format!("{} · {level} · {role} of {}", sb.name, sb.raid_disks)
                }),
            Some(bib_raid::MemberKind::LvmPv) => bib_raid::lvm::read_pv_label(b.device.as_ref())
                .map(|pv| format!("LVM physical volume {}", pv.uuid)),
            Some(bib_raid::MemberKind::AppleRaid) => {
                bib_raid::apple::read_apple_raid_member(b.device.as_ref())
                    .map(|m| format!("AppleRAID set “{}”", m.set_name))
            }
            Some(bib_raid::MemberKind::CoreStorage) => {
                Some("Core Storage physical volume".to_string())
            }
            Some(bib_raid::MemberKind::Ldm) => Some("Windows dynamic disk".to_string()),
            Some(_) => Some("Storage Spaces pool member".to_string()),
            None => None,
        };
        RaidMemberProbe {
            id: id.to_string(),
            label: b.label.clone(),
            size: b.device.len(),
            kind: kind.map(virtual_kind),
            detail,
        }
    }

    fn md_uuid(dev: &dyn BlockDevice) -> Option<String> {
        bib_raid::md::read_md_superblock(dev).map(|sb| sb.array_uuid)
    }

    /// Inspects devices/partitions for RAID, LVM, AppleRAID, Core Storage, LDM and
    /// Storage Spaces metadata and previews what can be assembled from them.
    pub fn probe_raid_members(
        &self,
        device_ids: &[String],
    ) -> BridgeResult<Vec<RaidCandidateInfo>> {
        let (opened, probes) = self.open_members(device_ids)?;
        let devs: Vec<Arc<dyn BlockDevice>> =
            opened.iter().map(|(_, b)| Arc::clone(&b.device)).collect();
        self.cache_corestorage(&opened, &probes, &devs);
        let assembled = bib_raid::assemble_all(&devs);
        let registered: Vec<String> = lock(&self.inner.virtuals).keys().cloned().collect();
        let mut out = Vec::new();
        for a in &assembled {
            let kind = virtual_kind(a.kind);
            let members: Vec<RaidMemberProbe> = opened
                .iter()
                .zip(&probes)
                .filter(|((_, b), p)| {
                    p.kind == Some(kind)
                        && (kind != VirtualKind::Md
                            || Self::md_uuid(b.device.as_ref()).as_deref() == Some(&a.uuid))
                })
                .map(|(_, p)| p.clone())
                .collect();
            let id = candidate_id(kind, &a.uuid, &a.name);
            let (available, error, size, fs) = match &a.device {
                Ok(d) => (true, None, Some(d.len()), probe_fs(&self.inner, d.as_ref())),
                Err(e) => (false, Some(e.clone()), None, FilesystemKind::Unknown),
            };
            out.push(RaidCandidateInfo {
                device_id: registered.contains(&id).then(|| id.clone()),
                id,
                kind,
                name: a.name.clone(),
                uuid: a.uuid.clone(),
                size,
                fs,
                available,
                error,
                warnings: a.warnings.clone(),
                members,
            });
        }
        for g in self.pool_groups(&opened) {
            let id = candidate_id(g.kind, &g.uuid, &g.name);
            let members = g
                .members
                .iter()
                .filter_map(|&i| {
                    let (_, detail) = g.member_details.iter().find(|(j, _)| *j == i)?;
                    let mut p = probes.get(i)?.clone();
                    p.kind = Some(g.kind);
                    p.detail = Some(detail.clone());
                    Some(p)
                })
                .collect();
            out.push(RaidCandidateInfo {
                device_id: registered.contains(&id).then(|| id.clone()),
                id,
                kind: g.kind,
                name: g.name.clone(),
                uuid: g.uuid.clone(),
                size: Some(g.size),
                fs: if g.kind == VirtualKind::BtrfsPool {
                    FilesystemKind::Btrfs
                } else {
                    FilesystemKind::Zfs
                },
                available: true,
                error: None,
                warnings: g.warnings.clone(),
                members,
            });
        }
        // Only emit an unavailable fallback if members were detected on disk but
        // `assemble_all` couldn't parse any volume map from them.
        for kind in [VirtualKind::CoreStorage, VirtualKind::StorageSpaces] {
            if out.iter().any(|c| c.kind == kind) {
                continue;
            }
            let members: Vec<RaidMemberProbe> = probes
                .iter()
                .filter(|p| p.kind == Some(kind))
                .cloned()
                .collect();
            if members.is_empty() {
                continue;
            }
            out.push(RaidCandidateInfo {
                id: candidate_id(kind, "", kind_label(kind)),
                kind,
                name: kind_label(kind).to_string(),
                uuid: String::new(),
                size: None,
                fs: FilesystemKind::Unknown,
                available: false,
                error: Some(
                    "The volume metadata on these members was incomplete or damaged; select \
                     all member drives or enter the layout manually."
                        .into(),
                ),
                warnings: Vec::new(),
                members,
                device_id: None,
            });
        }
        Ok(out)
    }

    /// Caches discovered Core Storage logical volumes (including FileVault 2 encrypted ones)
    /// so `unlock_corestorage` can unlock them by candidate id or LV UUID.
    fn cache_corestorage(
        &self,
        opened: &[(String, OpenedBlock)],
        probes: &[RaidMemberProbe],
        devs: &[Arc<dyn BlockDevice>],
    ) {
        let cs_vols = bib_raid::assemble_corestorage(devs);
        if cs_vols.is_empty() {
            return;
        }
        let roots: Vec<PathBuf> = dedup_paths(
            opened
                .iter()
                .zip(probes)
                .filter(|(_, p)| p.kind == Some(VirtualKind::CoreStorage))
                .flat_map(|((_, b), _)| b.roots.clone()),
        );
        let member_ids: Vec<Option<String>> = opened
            .iter()
            .zip(probes)
            .filter(|(_, p)| p.kind == Some(VirtualKind::CoreStorage))
            .map(|((id, _), _)| Some(id.clone()))
            .collect();
        let mut cache = lock(&self.inner.corestorage);
        for cs in cs_vols {
            let name = corestorage_display_name(&cs);
            let cid = candidate_id(VirtualKind::CoreStorage, &cs.lv_uuid, &name);
            let uuid = cs.lv_uuid.clone();
            let entry = Arc::new(CachedCoreStorage {
                volume: cs,
                name,
                roots: roots.clone(),
                member_ids: member_ids.clone(),
            });
            cache.insert(cid, Arc::clone(&entry));
            if !uuid.is_empty() {
                cache.insert(uuid, entry);
            }
        }
    }

    /// Btrfs filesystems and ZFS pools among the opened members (pure read-only probes).
    fn pool_groups(&self, opened: &[(String, OpenedBlock)]) -> Vec<PoolGroupInfo> {
        let found: Vec<(usize, PoolMember)> = opened
            .iter()
            .enumerate()
            .filter_map(|(i, (_, b))| pool_member(&self.inner, &b.device).map(|m| (i, m)))
            .collect();
        let details: Vec<(usize, String)> =
            found.iter().map(|(i, m)| (*i, m.detail.clone())).collect();
        group_pools(&found)
            .into_iter()
            .map(|mut g| {
                if g.members.len() > 1 {
                    let pool_devs: Vec<Arc<dyn BlockDevice>> = g
                        .members
                        .iter()
                        .filter_map(|&i| opened.get(i).map(|(_, b)| Arc::clone(&b.device)))
                        .collect();
                    if let Ok((_, mounted)) = self.inner.registry.open_multi_best(pool_devs) {
                        let info = mounted.info();
                        let mut warnings = json_strings(info.details.get("warnings"));
                        let found_n = g.members.len() as u64;
                        if let Some(n) = g.expected.filter(|n| *n > found_n) {
                            warnings.insert(
                                0,
                                format!(
                                    "{found_n} of {n} member disks found. Select the other \
                                     member disks too; until then, files with data on the \
                                     missing disks are marked damaged."
                                ),
                            );
                        }
                        g.warnings = warnings;
                        if info.total_bytes > 0 {
                            g.size = info.total_bytes;
                        }
                    }
                }
                PoolGroupInfo {
                    member_details: details
                        .iter()
                        .filter(|(i, _)| g.members.contains(i))
                        .cloned()
                        .collect(),
                    group: g,
                }
            })
            .collect()
    }

    pub(super) fn open_members(&self, ids: &[String]) -> BridgeResult<OpenedMembers> {
        if ids.is_empty() {
            return Err(BridgeError::InvalidInput(
                "Choose the drives or partitions that belong to the array.".into(),
            ));
        }
        if ids.len() > 64 {
            return Err(BridgeError::InvalidInput(
                "An array can have at most 64 members here.".into(),
            ));
        }
        let mut opened = Vec::with_capacity(ids.len());
        let mut probes = Vec::with_capacity(ids.len());
        for id in ids {
            if opened.iter().any(|(x, _): &(String, OpenedBlock)| x == id) {
                continue;
            }
            let b = self.open_block(id)?;
            probes.push(self.member_probe(id, &b));
            opened.push((id.clone(), b));
        }
        Ok((opened, probes))
    }

    /// Assembles arrays / logical volumes (from metadata or manual parameters) and
    /// registers each as a virtual device.
    pub fn assemble_virtual_array(
        &self,
        req: AssembleArrayRequest,
    ) -> BridgeResult<Vec<DeviceInfo>> {
        if let Some(m) = req.manual.as_ref() {
            let id = self.assemble_manual(m, req.name.as_deref())?;
            return Ok(self
                .virtual_by_id(&id)
                .and_then(|v| self.virtual_device_info(&v))
                .into_iter()
                .collect());
        }
        let (opened, probes) = self.open_members(&req.device_ids)?;
        let devs: Vec<Arc<dyn BlockDevice>> =
            opened.iter().map(|(_, b)| Arc::clone(&b.device)).collect();
        self.cache_corestorage(&opened, &probes, &devs);
        let roots: Vec<PathBuf> = dedup_paths(opened.iter().flat_map(|(_, b)| b.roots.clone()));
        let mut registered = Vec::new();
        let mut errors = Vec::new();
        for a in bib_raid::assemble_all(&devs) {
            let kind = virtual_kind(a.kind);
            let cid = candidate_id(kind, &a.uuid, &a.name);
            if req
                .candidate_ids
                .as_ref()
                .is_some_and(|want| !want.contains(&cid))
            {
                continue;
            }
            let device = match a.device {
                Ok(d) => d,
                Err(e) => {
                    errors.push(format!("{}: {e}", a.name));
                    continue;
                }
            };
            let member_ids: Vec<Option<String>> = opened
                .iter()
                .zip(&probes)
                .filter(|((_, b), p)| {
                    p.kind == Some(kind)
                        && (kind != VirtualKind::Md
                            || Self::md_uuid(b.device.as_ref()).as_deref() == Some(&a.uuid))
                })
                .map(|((id, _), _)| Some(id.clone()))
                .collect();
            let detail = format!(
                "{} · {} of {} member{}",
                kind_label(kind),
                bib_engine::format_bytes(device.len()),
                member_ids.len(),
                if member_ids.len() == 1 { "" } else { "s" }
            );
            self.register_array(
                cid.clone(),
                a.name.clone(),
                device,
                roots.clone(),
                VirtualDeviceInfo {
                    kind,
                    detail,
                    member_ids,
                    warnings: a.warnings.clone(),
                },
            )?;
            registered.push(cid);
        }
        for g in self.pool_groups(&opened) {
            let cid = candidate_id(g.kind, &g.uuid, &g.name);
            if req
                .candidate_ids
                .as_ref()
                .is_some_and(|want| !want.contains(&cid))
            {
                continue;
            }
            let mut pool_devs: Vec<Arc<dyn BlockDevice>> = g
                .members
                .iter()
                .filter_map(|&i| opened.get(i).map(|(_, b)| Arc::clone(&b.device)))
                .collect();
            if pool_devs.is_empty() {
                continue;
            }
            let device = pool_devs.remove(0);
            let extra_devices = pool_devs;
            let pool_roots: Vec<PathBuf> = dedup_paths(
                g.members
                    .iter()
                    .filter_map(|&i| opened.get(i))
                    .flat_map(|(_, b)| b.roots.clone()),
            );
            let mut member_ids: Vec<Option<String>> = g
                .members
                .iter()
                .filter_map(|&i| opened.get(i).map(|(id, _)| Some(id.clone())))
                .collect();
            if let Some(n) = g.expected {
                while (member_ids.len() as u64) < n && member_ids.len() < 64 {
                    member_ids.push(None);
                }
            }
            self.register_array_with_extras(
                cid.clone(),
                g.name.clone(),
                device,
                extra_devices,
                pool_roots,
                VirtualDeviceInfo {
                    kind: g.kind,
                    detail: pool_detail(&g),
                    member_ids,
                    warnings: g.warnings.clone(),
                },
            )?;
            registered.push(cid);
        }
        if registered.is_empty() {
            return Err(BridgeError::NotFound(if errors.is_empty() {
                "No RAID, LVM, AppleRAID, Core Storage, Storage Spaces, dynamic-disk, Btrfs or \
                 ZFS pool metadata was found on those drives. Enter the array's layout manually \
                 instead."
                    .into()
            } else {
                format!("The array couldn't be assembled: {}", errors.join("; "))
            }));
        }
        Ok(registered
            .iter()
            .filter_map(|id| self.virtual_by_id(id))
            .filter_map(|v| self.virtual_device_info(&v))
            .collect())
    }

    fn assemble_manual(&self, m: &ManualRaidParams, name: Option<&str>) -> BridgeResult<String> {
        let n = m.member_order.len();
        if n == 0 || n > 64 {
            return Err(BridgeError::InvalidInput(
                "List between 1 and 64 member slots.".into(),
            ));
        }
        let data_offset = m.data_offset.unwrap_or(0);
        let mut opened: Vec<Option<OpenedBlock>> = Vec::with_capacity(n);
        for slot in &m.member_order {
            opened.push(match slot {
                Some(id) => Some(self.open_block(id)?),
                None => None,
            });
        }
        let roots = dedup_paths(opened.iter().flatten().flat_map(|b| b.roots.clone()));
        let level = match m.level {
            RaidLevelWire::Linear => RaidLevel::Linear,
            RaidLevelWire::Raid0 => RaidLevel::Raid0,
            RaidLevelWire::Raid1 => RaidLevel::Raid1,
            RaidLevelWire::Raid4 => RaidLevel::Raid4,
            RaidLevelWire::Raid5 => RaidLevel::Raid5,
            RaidLevelWire::Raid6 => RaidLevel::Raid6,
            RaidLevelWire::Raid10 => RaidLevel::Raid10,
        };
        let chunk = m.chunk_size.unwrap_or(512 * 1024);
        let device: Arc<dyn BlockDevice> = if level == RaidLevel::Linear {
            let parts = opened
                .iter()
                .map(|b| {
                    b.as_ref().map(|b| {
                        let len = b.device.len().saturating_sub(data_offset);
                        let len = m.member_size.map_or(len, |s| s.min(len));
                        (Arc::clone(&b.device), data_offset, len)
                    })
                })
                .collect();
            Arc::new(LinearDevice::concat(parts).map_err(raid_error)?)
        } else {
            let mut geom = RaidGeometry::new(level, n as u32, chunk);
            match (level, m.layout.as_deref()) {
                (RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6, Some(l)) => {
                    geom = geom.with_parity(parse_parity(l)?);
                }
                (RaidLevel::Raid10, Some(l)) => geom = geom.with_raid10(parse_raid10(l)?),
                _ => {}
            }
            if let Some(s) = m.member_size {
                geom = geom.with_member_size(s);
            }
            let members = opened
                .iter()
                .map(|b| {
                    b.as_ref()
                        .map(|b| RaidMember::new(Arc::clone(&b.device), data_offset))
                })
                .collect();
            Arc::new(RaidArrayDevice::new(geom, members).map_err(raid_error)?)
        };
        if device.is_empty() {
            return Err(BridgeError::InvalidInput(
                "Those parameters give an empty array.".into(),
            ));
        }
        let keys: Vec<String> = opened
            .iter()
            .map(|b| {
                b.as_ref()
                    .map_or_else(|| "-".to_string(), |b| b.key.clone())
            })
            .collect();
        let layout = m.layout.clone().unwrap_or_default();
        let mut parts: Vec<&str> = vec![level_label(level), &layout];
        let chunk_s = chunk.to_string();
        let off_s = data_offset.to_string();
        parts.push(&chunk_s);
        parts.push(&off_s);
        parts.extend(keys.iter().map(String::as_str));
        let id = hash_id("vdev", &parts);
        let present = opened.iter().flatten().count();
        let mut detail = level_label(level).to_string();
        if !matches!(level, RaidLevel::Linear | RaidLevel::Raid1) {
            detail.push_str(&format!(" · {} chunks", bib_engine::format_bytes(chunk)));
        }
        detail.push_str(&format!(" · {present} of {n} members"));
        let missing = n - present;
        let warnings = if missing > 0 {
            vec![format!(
                "{missing} member{} missing: data is rebuilt from parity or mirrors where \
                 possible",
                if missing == 1 { " is" } else { "s are" }
            )]
        } else {
            Vec::new()
        };
        let name = name
            .map(|s| s.trim().chars().take(80).collect::<String>())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{} array", level_label(level)));
        self.register_array(
            id.clone(),
            name,
            device,
            roots,
            VirtualDeviceInfo {
                kind: VirtualKind::ManualRaid,
                detail,
                member_ids: m.member_order.clone(),
                warnings,
            },
        )?;
        Ok(id)
    }

    fn register_array(
        &self,
        id: String,
        name: String,
        device: Arc<dyn BlockDevice>,
        roots: Vec<PathBuf>,
        info: VirtualDeviceInfo,
    ) -> BridgeResult<()> {
        self.register_array_with_extras(id, name, device, Vec::new(), roots, info)
    }

    fn register_array_with_extras(
        &self,
        id: String,
        name: String,
        device: Arc<dyn BlockDevice>,
        extra_devices: Vec<Arc<dyn BlockDevice>>,
        roots: Vec<PathBuf>,
        info: VirtualDeviceInfo,
    ) -> BridgeResult<()> {
        let vpath = virtual_path(&id).to_string_lossy().into_owned();
        let source = if extra_devices.is_empty() {
            Source::from_device(vpath, Arc::clone(&device))?
        } else {
            let mut all = Vec::with_capacity(1 + extra_devices.len());
            all.push(Arc::clone(&device));
            all.extend(extra_devices.iter().cloned());
            Source::open_multi_pool_with_origins(
                all,
                origins_from_roots(&roots),
                vpath,
                &self.inner.registry,
            )?
        };
        let inspected = source.inspect(&self.inner.registry);
        lock(&self.inner.virtuals).insert(
            id.clone(),
            Arc::new(VirtualDevice {
                id,
                name,
                device,
                extra_devices,
                roots,
                origin: VirtualOrigin::Array(info),
                info: inspected,
                temp_path: None,
            }),
        );
        Ok(())
    }

    /// Registers an internal multi-device pool (primary + extra devices) for `start_scan`
    /// with `extra_device_ids` and returns its `bib-virtual:<id>` source path.
    pub(super) fn register_scan_pool(
        &self,
        primary_device: Arc<dyn BlockDevice>,
        primary_roots: Vec<PathBuf>,
        primary_key: &str,
        extra_device_ids: &[String],
    ) -> BridgeResult<PathBuf> {
        let mut all_devs = Vec::with_capacity(1 + extra_device_ids.len());
        all_devs.push(Arc::clone(&primary_device));
        let mut extra_devs = Vec::with_capacity(extra_device_ids.len());
        let mut all_roots = primary_roots;
        let mut keys = vec![primary_key.to_string()];
        for id in extra_device_ids {
            let b = self.open_block(id)?;
            all_devs.push(Arc::clone(&b.device));
            extra_devs.push(b.device);
            all_roots.extend(b.roots);
            keys.push(b.key);
        }
        let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let id = hash_id("vpool", &key_refs);
        let vpath = virtual_path(&id);
        let deduped_roots = dedup_paths(all_roots.into_iter());
        let source = Source::open_multi_pool_with_origins(
            all_devs,
            origins_from_roots(&deduped_roots),
            vpath.to_string_lossy().into_owned(),
            &self.inner.registry,
        )?;
        let inspected = source.inspect(&self.inner.registry);
        lock(&self.inner.virtuals).insert(
            id.clone(),
            Arc::new(VirtualDevice {
                id,
                name: inspected.descriptor.name.clone(),
                device: primary_device,
                extra_devices: extra_devs,
                roots: deduped_roots,
                origin: VirtualOrigin::Pool,
                info: inspected,
                temp_path: None,
            }),
        );
        Ok(vpath)
    }

    /// Registers a standalone virtual device (unlocked WD Bridge drive or inspected nested
    /// disk image) and returns its [`DeviceInfo`].
    pub(super) fn register_standalone_virtual(
        &self,
        spec: StandaloneVirtualSpec,
    ) -> BridgeResult<DeviceInfo> {
        let inspected = spec.source.inspect(&self.inner.registry);
        let crypto = Self::probe_containers(&spec.source, &inspected);
        let device = spec.source.raw_device();
        let v = Arc::new(VirtualDevice {
            id: spec.id.clone(),
            name: spec.name,
            device,
            extra_devices: Vec::new(),
            roots: spec.roots,
            origin: VirtualOrigin::Standalone {
                model: spec.model,
                detail: spec.detail,
                crypto,
            },
            info: inspected,
            temp_path: spec.temp_path,
        });
        let previous = lock(&self.inner.virtuals).insert(spec.id, Arc::clone(&v));
        if let Some(old) = previous {
            if old.temp_path.as_ref() != v.temp_path.as_ref() {
                cleanup_temp_path(old.temp_path.as_deref());
            }
        }
        self.virtual_device_info(&v)
            .ok_or_else(|| BridgeError::NotFound("The virtual drive disappeared.".into()))
    }

    /// Unlocks an encrypted Apple Core Storage (FileVault 2) logical volume using a
    /// passphrase or Personal Recovery Key and registers the decrypted volume as a
    /// virtual device.
    ///
    /// `volume_id` may be a candidate id or LV UUID discovered by `probe_raid_members`,
    /// or a device/partition id containing a single-PV Core Storage volume.
    pub fn unlock_corestorage(
        &self,
        volume_id: &str,
        passphrase: Option<&str>,
        recovery_key: Option<&str>,
    ) -> BridgeResult<DeviceInfo> {
        let cred = match (
            recovery_key.map(str::trim).filter(|s| !s.is_empty()),
            passphrase.filter(|s| !s.is_empty()),
        ) {
            (Some(rk), _) => {
                if rk.len() > 4096 {
                    return Err(BridgeError::InvalidInput(
                        "That recovery key is too long.".into(),
                    ));
                }
                bib_raid::CoreStorageCredential::recovery_key(rk)
            }
            (None, Some(pw)) => {
                if pw.len() > 4096 {
                    return Err(BridgeError::InvalidInput(
                        "That passphrase is too long.".into(),
                    ));
                }
                bib_raid::CoreStorageCredential::passphrase(pw)
            }
            (None, None) => {
                return Err(BridgeError::InvalidInput(
                    "Enter a passphrase or Personal Recovery Key to unlock this Core Storage \
                     volume."
                        .into(),
                ));
            }
        };

        let cached = lock(&self.inner.corestorage).get(volume_id).cloned();
        let (volume, name, roots, member_ids) = if let Some(c) = cached {
            (
                c.volume.clone(),
                c.name.clone(),
                c.roots.clone(),
                c.member_ids.clone(),
            )
        } else {
            let block = self.open_block(volume_id)?;
            let vols = bib_raid::assemble_corestorage(&[Arc::clone(&block.device)]);
            let vol = vols.into_iter().next().ok_or_else(|| {
                BridgeError::NotFound(
                    "No Apple Core Storage logical volume was found on that drive.".into(),
                )
            })?;
            let name = corestorage_display_name(&vol);
            (vol, name, block.roots, vec![Some(volume_id.to_string())])
        };

        let unlocked_dev = volume.unlock(&cred).map_err(|e| {
            let msg = e.to_string();
            let low = msg.to_ascii_lowercase();
            if low.contains("passphrase")
                || low.contains("password")
                || low.contains("recovery key")
                || low.contains("credential")
                || low.contains("unwrap")
                || low.contains("decrypt")
                || low.contains("wrong")
                || low.contains("mismatch")
            {
                BridgeError::BadCredentials(
                    "That passphrase or Personal Recovery Key didn't unlock the Core Storage \
                     volume. Check it and try again."
                        .into(),
                )
            } else {
                raid_error(e)
            }
        })?;

        let cid = candidate_id(VirtualKind::CoreStorage, &volume.lv_uuid, &name);
        let detail = format!(
            "Core Storage (FileVault 2 unlocked) · {}",
            bib_engine::format_bytes(unlocked_dev.len())
        );
        self.register_array(
            cid.clone(),
            name,
            unlocked_dev,
            roots,
            VirtualDeviceInfo {
                kind: VirtualKind::CoreStorage,
                detail,
                member_ids,
                warnings: volume.warnings,
            },
        )?;
        let v = self
            .virtual_by_id(&cid)
            .ok_or_else(|| BridgeError::NotFound("The unlocked volume disappeared.".into()))?;
        self.virtual_device_info(&v)
            .ok_or_else(|| BridgeError::NotFound("The unlocked volume disappeared.".into()))
    }

    /// Unlocks a Western Digital USB-to-SATA hardware-encrypted drive (`My Book`,
    /// `My Passport`) via [`Source::open_wd_bridge`] and registers the decrypted device
    /// as a read-only virtual source.
    pub fn unlock_wd_bridge(
        &self,
        device_id: &str,
        password: Option<&str>,
    ) -> BridgeResult<DeviceInfo> {
        if let Some(pw) = password {
            if pw.len() > 4096 {
                return Err(BridgeError::InvalidInput(
                    "That password is too long.".into(),
                ));
            }
        }
        let block = self.open_block(device_id)?;
        let source =
            Source::open_wd_bridge(Arc::clone(&block.device), password, &self.inner.registry)?;
        let id = hash_id("vwd", &[&block.key]);
        let label = source.descriptor().name.clone();
        let detail = format!("{label} · {}", bib_engine::format_bytes(source.len()));
        let name = format!("{} (WD Bridge unlocked)", block.label);
        self.register_standalone_virtual(StandaloneVirtualSpec {
            id,
            name,
            model: "WD Bridge (unlocked)".into(),
            detail,
            source,
            roots: block.roots,
            temp_path: None,
        })
    }

    /// Registers a custom [`BlockDevice`] (such as a simulated slow drive) as a virtual
    /// device so integration tests can exercise full scan, preview, and recovery paths
    /// against realistic I/O timing.
    #[doc(hidden)]
    pub fn open_block_device(
        &self,
        name: &str,
        device: Arc<dyn BlockDevice>,
    ) -> BridgeResult<DeviceInfo> {
        let id = self.next_id("vdev");
        let info = VirtualDeviceInfo {
            kind: VirtualKind::ManualRaid,
            detail: "Simulated block device".into(),
            member_ids: Vec::new(),
            warnings: Vec::new(),
        };
        self.register_array(id.clone(), name.to_string(), device, Vec::new(), info)?;
        let v = self
            .virtual_by_id(&id)
            .ok_or_else(|| BridgeError::NotFound("The virtual drive disappeared.".into()))?;
        self.virtual_device_info(&v)
            .ok_or_else(|| BridgeError::NotFound("The virtual drive disappeared.".into()))
    }

    /// Removes a virtual array, or locks a decrypted container again (pass the
    /// encrypted partition's id). Scans and jobs reading it (or a recovered partition
    /// on it) are stopped, open scans of it become unavailable, and their cached
    /// previews are dropped from memory.
    pub fn remove_virtual_device(&self, device_id: &str) -> BridgeResult<()> {
        let container_vid = lock(&self.inner.containers).remove(device_id);
        if let Some(vid) = container_vid {
            lock(&self.inner.virtuals).remove(&vid);
            lock(&self.inner.unlocked).remove(device_id);
            self.stop_users_of(&virtual_path(&vid));
            return Ok(());
        }
        let removed = lock(&self.inner.virtuals).remove(device_id);
        match removed {
            Some(v) => {
                if let VirtualOrigin::Container { partition_id, .. } = &v.origin {
                    lock(&self.inner.containers).remove(partition_id);
                    lock(&self.inner.unlocked).remove(partition_id);
                }
                self.stop_users_of(&virtual_path(device_id));
                cleanup_temp_path(v.temp_path.as_deref());
                Ok(())
            }
            None => Err(BridgeError::NotFound(
                "That virtual drive is no longer open.".into(),
            )),
        }
    }

    /// Stops everything reading `root` (a virtual device that was removed or locked
    /// again), directly or through a recovered-partition slice of it:
    /// - running scans stop where they are and become `Paused`, so they can continue
    ///   once the volume is unlocked or the array assembled again;
    /// - background jobs (recovery, search, imaging, ...) are cancelled;
    /// - open connections (which hold the decrypted device) are dropped, and the cached
    ///   preview bytes, RAW thumbnails and transcoded previews of those scans purged.
    fn stop_users_of(&self, root: &Path) {
        let affected: Vec<Arc<super::ScanHandle>> = lock(&self.inner.sessions)
            .values()
            .filter(|h| reads_from(&h.source_path(), root))
            .cloned()
            .collect();
        for h in &affected {
            if lock(&h.live).state == ScanState::Running {
                h.pause_requested.store(true, Ordering::Relaxed);
                // Also cuts short the content check of a scan that is finishing.
                h.cancel_requested.store(true, Ordering::Relaxed);
                lock(&h.stop).store(true, Ordering::Relaxed);
            }
        }
        for j in lock(&self.inner.jobs).values() {
            if j.source.as_deref().is_some_and(|s| reads_from(s, root)) {
                j.stop.store(true, Ordering::Relaxed);
            }
        }
        self.inner.io_priority.wake_all();
        self.stop_mounts_where(|s| reads_from(s, root));
        // With the sessions lock released: a reset waits for in-flight reads.
        for h in &affected {
            Self::reset_views(h);
            self.purge_preview_caches(&h.id);
        }
    }

    /// Device and partition ids a loaded session's source path maps to.
    pub(super) fn ids_for_source_path(
        &self,
        source_path: &str,
    ) -> Option<(String, Option<String>)> {
        if let Some(vid) = source_path.strip_prefix(VIRTUAL_PREFIX) {
            let v = self.virtual_by_id(vid)?;
            return match &v.origin {
                VirtualOrigin::Array(_)
                | VirtualOrigin::Standalone { .. }
                | VirtualOrigin::Pool => Some((v.id.clone(), None)),
                VirtualOrigin::Container { partition_id, .. } => {
                    pid_device(partition_id).map(|d| (d.to_string(), Some(partition_id.clone())))
                }
            };
        }
        let (offset, length, parent) = parse_slice_path(source_path)?;
        let parent_path = PathBuf::from(parent);
        let device_id = if super::is_image_path(&parent_path) {
            self.register_image(&parent_path).ok()?.id
        } else {
            self.physical_cached()
                .iter()
                .find(|d| d.path == parent)
                .map(|d| d.id.clone())?
        };
        let known = lock(&self.inner.attached)
            .iter()
            .any(|a| a.device_id == device_id && a.offset == offset && a.length == length);
        if !known {
            let _ = self.add_recovered_partition(&device_id, offset, length, None, None);
        }
        Some((
            device_id.clone(),
            Some(recovered_partition_id(&device_id, offset, length)),
        ))
    }
}

/// `true` when `path` reads from `root`: it is `root`, or a recovered-partition slice
/// of it (slices of slices included).
pub(super) fn reads_from(path: &Path, root: &Path) -> bool {
    let root = root.to_string_lossy();
    let mut cur = path.to_string_lossy().into_owned();
    loop {
        if cur == root {
            return true;
        }
        match parse_slice_path(&cur) {
            Some((_, _, parent)) => cur = parent.to_string(),
            None => return false,
        }
    }
}

/// Device id of a partition id (`dev:p1`, `dev:whole`, `dev:r…`).
pub(super) fn pid_device(pid: &str) -> Option<&str> {
    split_recovered_partition_id(pid)
        .map(|(d, ..)| d)
        .or_else(|| split_partition_id(pid).map(|(d, _)| d))
}

fn candidate_id(kind: VirtualKind, uuid: &str, name: &str) -> String {
    let k = format!("{kind:?}");
    hash_id("vdev", &[&k, uuid, name])
}

fn origins_from_roots(roots: &[PathBuf]) -> Vec<bib_engine::SourceOrigin> {
    roots
        .iter()
        .map(|p| {
            if bib_engine::devices::is_raw_device_path(p) {
                bib_engine::SourceOrigin::RawDevice(p.clone())
            } else {
                bib_engine::SourceOrigin::ImageFile(p.clone())
            }
        })
        .collect()
}

pub(super) fn dedup_paths(paths: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn corestorage_display_name(cs: &bib_raid::AssembledCoreStorage) -> String {
    if cs.lv_name.is_empty() {
        if cs.lvg_name.is_empty() {
            "Core Storage volume".into()
        } else {
            cs.lvg_name.clone()
        }
    } else if cs.lvg_name.is_empty() {
        cs.lv_name.clone()
    } else {
        format!("{}/{}", cs.lvg_name, cs.lv_name)
    }
}

pub(super) fn cleanup_temp_path(path: Option<&Path>) {
    let Some(p) = path else {
        return;
    };
    if p.is_dir() {
        let _ = std::fs::remove_dir_all(p);
    } else {
        let _ = std::fs::remove_file(p);
    }
}

fn probe_fs(inner: &Inner, dev: &dyn BlockDevice) -> FilesystemKind {
    inner
        .registry
        .best_match(dev)
        .map(|m| convert::fs_kind(m.result.kind))
        .unwrap_or(FilesystemKind::Unknown)
}

pub(super) fn source_roots(inner: &Inner, path: &Path) -> Vec<PathBuf> {
    let s = path.to_string_lossy();
    if let Some(id) = s.strip_prefix(VIRTUAL_PREFIX) {
        return lock(&inner.virtuals)
            .get(id)
            .map(|v| v.roots.clone())
            .unwrap_or_default();
    }
    if let Some((_, _, parent)) = parse_slice_path(&s) {
        return source_roots(inner, Path::new(parent));
    }
    vec![path.to_path_buf()]
}

/// Opens a virtual source path, or `None` for an ordinary path.
pub(super) fn open_virtual(inner: &Inner, path: &Path) -> Option<BridgeResult<Source>> {
    let s = path.to_string_lossy().into_owned();
    if let Some(id) = s.strip_prefix(VIRTUAL_PREFIX) {
        let entry = lock(&inner.virtuals).get(id).map(|v| {
            (
                Arc::clone(&v.device),
                v.extra_devices.clone(),
                v.roots.clone(),
            )
        });
        return Some(match entry {
            Some((d, extras, roots)) if !extras.is_empty() => {
                let mut all = Vec::with_capacity(1 + extras.len());
                all.push(d);
                all.extend(extras);
                Source::open_multi_pool_with_origins(
                    all,
                    origins_from_roots(&roots),
                    s.clone(),
                    &inner.registry,
                )
                .map_err(BridgeError::from)
            }
            Some((d, _, _)) => Source::from_device(s.clone(), d).map_err(BridgeError::from),
            None => Err(BridgeError::NotFound(
                "This virtual drive isn't open: unlock the volume or assemble the array again."
                    .into(),
            )),
        });
    }
    let (offset, length, parent) = parse_slice_path(&s)?;
    Some((|| {
        let parent = super::open_source_inner(inner, Path::new(parent))?;
        let raw = parent.raw_device();
        if offset.checked_add(length).is_none_or(|e| e > raw.len()) {
            return Err(BridgeError::InvalidInput(
                "The recovered partition runs past the end of the drive.".into(),
            ));
        }
        let slice: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(raw, offset, length));
        Ok(Source::from_device(s.clone(), slice)?)
    })())
}

fn attached_file(work_dir: &Path) -> PathBuf {
    work_dir
        .parent()
        .map_or_else(|| work_dir.join(RECOVERED_FILE), |p| p.join(RECOVERED_FILE))
}

fn crypto_error(e: bib_crypto::CryptoError) -> BridgeError {
    match e {
        bib_crypto::CryptoError::WrongCredentials => BridgeError::BadCredentials(
            "That password or key didn't unlock the volume. Check it and try again.".into(),
        ),
        bib_crypto::CryptoError::MissingCredentials(what) => {
            BridgeError::InvalidInput(format!("Enter the {what}."))
        }
        bib_crypto::CryptoError::NotEncrypted => {
            BridgeError::InvalidInput("This volume isn't encrypted.".into())
        }
        other => BridgeError::Unsupported(format!("This volume can't be unlocked: {other}")),
    }
}

fn raid_error(e: bib_raid::RaidError) -> BridgeError {
    BridgeError::InvalidInput(format!("The array can't be assembled: {e}"))
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn raid10_layouts_parse_without_panicking_on_non_ascii() {
        assert!(parse_raid10("n2").is_ok_and(|l| l.near == 2 && l.far == 1 && !l.offset));
        assert!(parse_raid10(" F3 ").is_ok_and(|l| l.far == 3 && !l.offset));
        assert!(parse_raid10("o2").is_ok_and(|l| l.offset));
        for bad in ["", "é2", "ñ", "n", "n0", "n9", "x2", "2n", "🙂3"] {
            assert!(parse_raid10(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    fn member(kind: VirtualKind, uuid: &str, expected: u64, degraded: u64) -> PoolMember {
        PoolMember {
            kind,
            uuid: uuid.into(),
            name: "tank".into(),
            detail: String::new(),
            expected: Some(expected),
            degraded,
            warnings: (0..degraded).map(|i| format!("w{i}")).collect(),
            size: 1 << 30,
        }
    }

    #[test]
    fn pool_members_group_by_uuid_with_the_most_complete_first() {
        let found = vec![
            (0, member(VirtualKind::BtrfsPool, "fs-a", 3, 5)),
            (1, member(VirtualKind::ZfsPool, "pool-b", 1, 0)),
            (2, member(VirtualKind::BtrfsPool, "fs-a", 3, 1)),
            (3, member(VirtualKind::ZfsPool, "pool-c", 2, 1)),
        ];
        let groups = group_pools(&found);
        // The single-disk ZFS pool is scanned directly, not listed as a pool.
        assert_eq!(groups.len(), 2);
        let btrfs = groups.iter().find(|g| g.uuid == "fs-a").unwrap();
        assert_eq!(btrfs.members, vec![2, 0]);
        assert_eq!(btrfs.degraded, 1);
        assert!(btrfs.warnings[0].starts_with("2 of 3 member disks found"));
        assert!(btrfs.warnings.iter().any(|w| w == "w0"));
        assert!(pool_detail(btrfs).contains("2 of 3 member disks"));
        let zfs = groups.iter().find(|g| g.uuid == "pool-c").unwrap();
        assert_eq!(zfs.members, vec![3]);
        assert!(zfs.warnings[0].starts_with("1 of 2 member disks found"));
    }

    #[test]
    fn pool_member_from_probe_handles_zfs_raidz_and_btrfs_multi_without_single_disk_open() {
        let zfs_probe = bib_fs::ProbeResult {
            kind: bib_fs::FilesystemKind::Zfs,
            confidence: bib_fs::ProbeConfidence::Definite,
            label: Some("tank".into()),
            uuid: Some("0123456789abcdef".into()),
            block_size: 4096,
            total_bytes: 4 << 30,
            encrypted: false,
            encryption_info: None,
            details: serde_json::json!({
                "primary_label_damaged": false,
                "vdev": {
                    "type": "raidz1",
                    "top_level_vdev": 0,
                    "top_level_vdevs": 2,
                    "member_index": 1,
                    "members": 3,
                    "nparity": 1
                }
            }),
        };
        let zm = pool_member_from_probe(&zfs_probe, 4 << 30).unwrap();
        assert_eq!(zm.kind, VirtualKind::ZfsPool);
        assert_eq!(zm.uuid, "0123456789abcdef");
        assert_eq!(zm.name, "tank");
        assert_eq!(zm.expected, Some(6));
        assert_eq!(zm.detail, "ZFS raidz1 member 2 of 3");
        assert_eq!(zm.degraded, 0);

        let btrfs_probe = bib_fs::ProbeResult {
            kind: bib_fs::FilesystemKind::Btrfs,
            confidence: bib_fs::ProbeConfidence::Definite,
            label: Some("data".into()),
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            block_size: 4096,
            total_bytes: 8 << 30,
            encrypted: false,
            encryption_info: None,
            details: serde_json::json!({
                "num_devices": 4,
                "devid": 2,
                "checksum_valid": true,
                "primary_superblock_damaged": false
            }),
        };
        let bm = pool_member_from_probe(&btrfs_probe, 2 << 30).unwrap();
        assert_eq!(bm.kind, VirtualKind::BtrfsPool);
        assert_eq!(bm.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(bm.name, "data");
        assert_eq!(bm.expected, Some(4));
        assert_eq!(bm.detail, "Btrfs device 2 of 4");
        assert_eq!(bm.size, 8 << 30);
        assert_eq!(bm.degraded, 0);
    }
}
