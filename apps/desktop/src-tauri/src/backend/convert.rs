//! Engine types -> wire models (`models.rs`).

use bib_engine::{
    ContentStatus as EngineContentStatus, EntryCategory, EntryDetails, SessionEntry, SourceInfo,
    VolumeInfo,
};
use bib_fs::{
    EntryKind, EntrySource, FilesystemKind as EngineFs, HistoryKind, HistoryPoint as EngineHistory,
    ProbeResult, RecoveryHealth,
};
use bib_io::{
    BusType, DeviceDescriptor, DevicePartition, SmartHealth, SmartStatus as IoSmartStatus,
};
use serde_json::Value;

use crate::models::ContentStatus as WireContentStatus;
use crate::models::EntryKind as EntryKind2;
use crate::models::EntrySource as EntrySource2;
use crate::models::RecoveryHealth as RecoveryHealth2;
use crate::models::SmartStatus as WireSmartStatus;
use crate::models::*;

/* ---------------------------------- time ---------------------------------- */

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` for milliseconds since the Unix epoch.
pub fn iso_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    // Civil-from-days (Howard Hinnant), valid for the whole i64 day range we use.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/* ------------------------------- filesystems ------------------------------ */

pub fn fs_kind(k: EngineFs) -> FilesystemKind {
    match k {
        EngineFs::Apfs => FilesystemKind::Apfs,
        EngineFs::HfsPlus => FilesystemKind::Hfsplus,
        EngineFs::Ntfs => FilesystemKind::Ntfs,
        EngineFs::ExFat => FilesystemKind::Exfat,
        EngineFs::Fat12 | EngineFs::Fat16 | EngineFs::Fat32 => FilesystemKind::Fat32,
        EngineFs::Ext2 | EngineFs::Ext3 | EngineFs::Ext4 => FilesystemKind::Ext4,
        EngineFs::Btrfs => FilesystemKind::Btrfs,
        EngineFs::Xfs => FilesystemKind::Xfs,
        EngineFs::Zfs => FilesystemKind::Zfs,
        EngineFs::ReFS => FilesystemKind::Refs,
        EngineFs::F2fs => FilesystemKind::F2fs,
        EngineFs::Udf => FilesystemKind::Udf,
        EngineFs::Iso9660 => FilesystemKind::Iso9660,
        EngineFs::Ufs => FilesystemKind::Ufs,
        EngineFs::Hfs => FilesystemKind::Hfs,
        EngineFs::Bcachefs => FilesystemKind::Bcachefs,
        EngineFs::ReiserFs => FilesystemKind::Reiserfs,
        EngineFs::Jfs => FilesystemKind::Jfs,
        EngineFs::AudioCd => FilesystemKind::AudioCd,
        _ => FilesystemKind::Unknown,
    }
}

/// Display name of a wire filesystem kind (diagnostics, labels).
pub fn fs_name(k: FilesystemKind) -> &'static str {
    match k {
        FilesystemKind::Apfs => "APFS",
        FilesystemKind::Hfsplus => "HFS+",
        FilesystemKind::Ntfs => "NTFS",
        FilesystemKind::Exfat => "exFAT",
        FilesystemKind::Fat32 => "FAT",
        FilesystemKind::Ext4 => "ext4",
        FilesystemKind::Btrfs => "Btrfs",
        FilesystemKind::Xfs => "XFS",
        FilesystemKind::Zfs => "ZFS",
        FilesystemKind::Refs => "ReFS",
        FilesystemKind::F2fs => "F2FS",
        FilesystemKind::Udf => "UDF",
        FilesystemKind::Iso9660 => "ISO 9660",
        FilesystemKind::Ufs => "UFS",
        FilesystemKind::Hfs => "HFS",
        FilesystemKind::Bcachefs => "bcachefs",
        FilesystemKind::Reiserfs => "ReiserFS",
        FilesystemKind::Jfs => "JFS",
        FilesystemKind::AudioCd => "Audio CD",
        FilesystemKind::Unknown => "Unknown",
    }
}

/// Filesystem of a lost-partition scanner hit.
pub fn recovered_fs_kind(k: bib_partitions::recover::RecoveredFsKind) -> FilesystemKind {
    use bib_partitions::recover::RecoveredFsKind as R;
    match k {
        R::Apfs => FilesystemKind::Apfs,
        R::Hfs => FilesystemKind::Hfs,
        R::HfsPlus => FilesystemKind::Hfsplus,
        R::Ntfs => FilesystemKind::Ntfs,
        R::ExFat => FilesystemKind::Exfat,
        R::Fat12 | R::Fat16 | R::Fat32 => FilesystemKind::Fat32,
        R::Ext2 | R::Ext3 | R::Ext4 => FilesystemKind::Ext4,
        R::Btrfs => FilesystemKind::Btrfs,
        R::Xfs => FilesystemKind::Xfs,
        R::Zfs => FilesystemKind::Zfs,
        R::ReFs => FilesystemKind::Refs,
        R::F2fs => FilesystemKind::F2fs,
        R::Iso9660 => FilesystemKind::Iso9660,
        R::Udf => FilesystemKind::Udf,
        R::Ufs1 | R::Ufs2 => FilesystemKind::Ufs,
        R::Bcachefs => FilesystemKind::Bcachefs,
        R::ReiserFs => FilesystemKind::Reiserfs,
        R::Jfs => FilesystemKind::Jfs,
        _ => FilesystemKind::Unknown,
    }
}

/// Parses a filesystem name typed or picked by the user (`fs_hint`).
pub fn fs_from_hint(hint: &str) -> FilesystemKind {
    let h = hint.trim().to_ascii_lowercase();
    match h.as_str() {
        "refs" => FilesystemKind::Refs,
        "f2fs" => FilesystemKind::F2fs,
        "udf" => FilesystemKind::Udf,
        "iso9660" | "iso 9660" | "iso" => FilesystemKind::Iso9660,
        "ufs" | "ufs1" | "ufs2" | "ffs" => FilesystemKind::Ufs,
        "hfs classic" | "hfs standard" | "mac os standard" | "hfs-standard" => FilesystemKind::Hfs,
        "bcachefs" => FilesystemKind::Bcachefs,
        "reiserfs" | "reiser" | "reiserfs3" => FilesystemKind::Reiserfs,
        "jfs" | "jfs2" => FilesystemKind::Jfs,
        "audiocd" | "audio cd" | "cdda" | "cd-da" => FilesystemKind::AudioCd,
        _ => fs_from_os_name(&h),
    }
}

/// Filesystem named by an operating system (`lsblk` FSTYPE, `diskutil` content, ...).
pub fn fs_from_os_name(name: &str) -> FilesystemKind {
    let n = name.to_ascii_lowercase();
    if n.contains("bcachefs") {
        FilesystemKind::Bcachefs
    } else if n.contains("reiserfs") {
        FilesystemKind::Reiserfs
    } else if n == "jfs" || n == "jfs2" {
        FilesystemKind::Jfs
    } else if n.contains("apfs") {
        FilesystemKind::Apfs
    } else if n.contains("hfs") || n.contains("apple_journaled") {
        FilesystemKind::Hfsplus
    } else if n.contains("ntfs") || n.contains("basic data") || n == "microsoft basic data" {
        FilesystemKind::Ntfs
    } else if n.contains("exfat") {
        FilesystemKind::Exfat
    } else if n.contains("fat") || n == "msdos" || n == "dos_fat_32" {
        FilesystemKind::Fat32
    } else if n.starts_with("ext") {
        FilesystemKind::Ext4
    } else if n.contains("btrfs") {
        FilesystemKind::Btrfs
    } else if n.contains("xfs") {
        FilesystemKind::Xfs
    } else if n.contains("zfs") {
        FilesystemKind::Zfs
    } else if n.contains("refs") {
        FilesystemKind::Refs
    } else if n.contains("f2fs") {
        FilesystemKind::F2fs
    } else if n.contains("udf") {
        FilesystemKind::Udf
    } else if n.contains("iso9660") || n.contains("cd9660") {
        FilesystemKind::Iso9660
    } else if n.contains("audiocd") || n.contains("cdda") || n.contains("cd-da") {
        FilesystemKind::AudioCd
    } else if n == "ufs" || n.contains("ufs2") || n.contains("ffs") {
        FilesystemKind::Ufs
    } else {
        FilesystemKind::Unknown
    }
}

fn encryption_kind(fs: EngineFs, scheme: &str) -> EncryptionKind {
    let s = scheme.to_ascii_lowercase();
    if fs == EngineFs::Zfs || s.contains("zfs") {
        EncryptionKind::Zfs
    } else if fs == EngineFs::Bcachefs || s.contains("bcachefs") {
        EncryptionKind::Bcachefs
    } else if s.contains("luks") {
        EncryptionKind::Luks
    } else if s.contains("bitlocker") || fs == EngineFs::Ntfs {
        EncryptionKind::Bitlocker
    } else if matches!(
        fs,
        EngineFs::Ext2 | EngineFs::Ext3 | EngineFs::Ext4 | EngineFs::Btrfs | EngineFs::Xfs
    ) {
        EncryptionKind::Luks
    } else {
        EncryptionKind::Filevault
    }
}

/// Wire scheme name of a filesystem-level encryption kind.
pub fn encryption_scheme(kind: EncryptionKind) -> &'static str {
    match kind {
        EncryptionKind::Filevault => "FileVault",
        EncryptionKind::Bitlocker => "BitLocker",
        EncryptionKind::Luks => "LUKS",
        EncryptionKind::Veracrypt => "VeraCrypt",
        EncryptionKind::Zfs => "ZFS Native",
        EncryptionKind::Bcachefs => "bcachefs",
        EncryptionKind::CoreStorage => "Core Storage",
        EncryptionKind::WdBridge => "WD Bridge",
    }
}

/// Encryption badge for a natively encrypted ZFS pool or bcachefs volume (also used
/// when only the OS reported the volume as encrypted).
pub fn native_fs_encryption(kind: EncryptionKind, locked: bool) -> EncryptionInfo {
    match kind {
        EncryptionKind::Zfs => EncryptionInfo {
            hint: Some(
                "Enter the dataset passphrase, or its raw 32-byte key as 64 hex digits as the \
                 recovery key. Unencrypted datasets of the pool can be scanned without it."
                    .into(),
            ),
            scheme: Some(encryption_scheme(kind).into()),
            ..EncryptionInfo::basic(kind, locked)
        },
        EncryptionKind::Bcachefs => EncryptionInfo {
            accepts: vec![UnlockMethod::Password],
            hint: Some("Enter the passphrase the volume was formatted with.".into()),
            scheme: Some(encryption_scheme(kind).into()),
            ..EncryptionInfo::basic(kind, locked)
        },
        other => EncryptionInfo {
            scheme: Some(encryption_scheme(other).into()),
            ..EncryptionInfo::basic(other, locked)
        },
    }
}

/// The encryption a volume the OS flags as encrypted most likely uses, by filesystem.
fn os_encryption_kind(fs: FilesystemKind) -> EncryptionKind {
    match fs {
        FilesystemKind::Ntfs => EncryptionKind::Bitlocker,
        FilesystemKind::Ext4 | FilesystemKind::Btrfs | FilesystemKind::Xfs => EncryptionKind::Luks,
        FilesystemKind::Zfs => EncryptionKind::Zfs,
        FilesystemKind::Bcachefs => EncryptionKind::Bcachefs,
        _ => EncryptionKind::Filevault,
    }
}

pub fn encryption_info(p: &ProbeResult, unlocked: bool) -> Option<EncryptionInfo> {
    if !p.encrypted {
        return None;
    }
    let info = p.encryption_info.as_ref();
    let kind = encryption_kind(p.kind, info.map(|i| i.scheme.as_str()).unwrap_or(""));
    if matches!(kind, EncryptionKind::Zfs | EncryptionKind::Bcachefs) {
        let mut e = native_fs_encryption(kind, !unlocked);
        if let Some(i) = info {
            // The driver knows the key format (a raw-key ZFS dataset takes no passphrase).
            let mut accepts = Vec::new();
            if i.unlockable_with_password {
                accepts.push(UnlockMethod::Password);
            }
            if i.unlockable_with_recovery_key {
                accepts.push(UnlockMethod::RecoveryKey);
            }
            if !accepts.is_empty() {
                e.accepts = accepts;
            }
            if let Some(cipher) = i
                .scheme
                .split_once('(')
                .and_then(|(_, c)| c.strip_suffix(')'))
            {
                e.cipher = Some(cipher.trim().to_string());
            } else if kind == EncryptionKind::Bcachefs {
                e.cipher = Some("chacha20-poly1305".into());
            }
            if let Some(why) = i.hardware_locked_reason.clone() {
                e.hint = Some(why);
            }
        }
        return Some(e);
    }
    let mut accepts = Vec::new();
    if info.is_none_or(|i| i.unlockable_with_password) {
        accepts.push(UnlockMethod::Password);
    }
    if info.is_none_or(|i| i.unlockable_with_recovery_key) {
        accepts.push(UnlockMethod::RecoveryKey);
    }
    Some(EncryptionInfo {
        accepts,
        hint: info.and_then(|i| i.hardware_locked_reason.clone()),
        scheme: Some(encryption_scheme(kind).to_string()),
        ..EncryptionInfo::basic(kind, !unlocked)
    })
}

/// Wire name of an encrypted container format.
pub fn container_scheme(k: bib_crypto::ContainerKind) -> &'static str {
    match k {
        bib_crypto::ContainerKind::Luks1 => "LUKS1",
        bib_crypto::ContainerKind::Luks2 => "LUKS2",
        bib_crypto::ContainerKind::BitLocker => "BitLocker",
        bib_crypto::ContainerKind::WdBridge => "WD Bridge",
        bib_crypto::ContainerKind::EncryptedDmg => "Encrypted DMG",
        bib_crypto::ContainerKind::EncryptedQcow2 => "Encrypted QCOW2",
        _ => "VeraCrypt",
    }
}

/// Encryption badge for a container found by `bib_crypto::probe_encrypted_container`.
pub fn container_encryption(
    info: &bib_crypto::EncryptedContainerInfo,
    unlocked: bool,
) -> EncryptionInfo {
    use bib_crypto::ContainerKind as C;
    let (kind, accepts) = match info.kind {
        C::Luks1 | C::Luks2 | C::EncryptedQcow2 => {
            (EncryptionKind::Luks, vec![UnlockMethod::Password])
        }
        C::BitLocker => (
            EncryptionKind::Bitlocker,
            vec![UnlockMethod::Password, UnlockMethod::RecoveryKey],
        ),
        C::WdBridge => (EncryptionKind::WdBridge, vec![UnlockMethod::Password]),
        C::EncryptedDmg => (EncryptionKind::Filevault, vec![UnlockMethod::Password]),
        _ => (EncryptionKind::Veracrypt, vec![UnlockMethod::Password]),
    };
    let veracrypt = kind == EncryptionKind::Veracrypt;
    let hint = if veracrypt && !info.certain {
        Some(
            "No file system was found here and the data looks random: it may be a \
             VeraCrypt or TrueCrypt volume."
                .to_string(),
        )
    } else if info.unlocks_without_credentials && !unlocked {
        Some(
            "This BitLocker volume is suspended (clear key): unlock opens it without a password."
                .to_string(),
        )
    } else {
        info.label.clone().filter(|l| !l.trim().is_empty())
    };
    EncryptionInfo {
        kind,
        locked: !unlocked,
        accepts,
        hint,
        scheme: Some(container_scheme(info.kind).to_string()),
        cipher: info.cipher.clone(),
        supports_pim: veracrypt,
        supports_hidden: veracrypt,
        uncertain: !info.certain,
    }
}

/* --------------------------------- devices -------------------------------- */

pub fn bus_kind(b: BusType, removable: bool) -> BusKind {
    match b {
        BusType::Usb => BusKind::Usb,
        BusType::Thunderbolt => BusKind::Thunderbolt,
        BusType::Nvme => BusKind::Nvme,
        BusType::Sd | BusType::Mmc => BusKind::Sd,
        BusType::Image | BusType::Virtual => BusKind::Image,
        BusType::Sata | BusType::Ata | BusType::Scsi | BusType::Sas => BusKind::Sata,
        _ if removable => BusKind::Usb,
        _ => BusKind::Sata,
    }
}

fn media_kind(d: &DeviceDescriptor) -> MediaKind {
    match d.bus_type {
        BusType::Image | BusType::Virtual => MediaKind::Image,
        _ if d.is_optical => MediaKind::Optical,
        BusType::Sd | BusType::Mmc => MediaKind::Flash,
        BusType::Usb if d.is_removable && d.is_ssd => MediaKind::Flash,
        _ if d.is_ssd => MediaKind::Ssd,
        _ => MediaKind::Hdd,
    }
}

const SYSTEM_MOUNTS: [&str; 7] = [
    "/",
    "/boot",
    "/boot/efi",
    "/System/Volumes/Data",
    "/System/Volumes/Preboot",
    "C:\\",
    "C:",
];

fn is_system_mount(m: &str) -> bool {
    SYSTEM_MOUNTS.iter().any(|s| s.eq_ignore_ascii_case(m))
}

pub fn trim_advisory() -> Advisory {
    Advisory {
        code: AdvisoryCode::Trim,
        level: AdvisoryLevel::Caution,
        title: "TRIM is on for this SSD".into(),
        body: "SSDs with TRIM usually erase deleted files' blocks within minutes. BringItBack \
               still rebuilds names, folders and history from metadata and checks every file's \
               content, but files whose blocks were erased read back as zeros and can't be \
               recovered."
            .into(),
    }
}

pub fn system_advisory() -> Advisory {
    Advisory {
        code: AdvisoryCode::SystemVolume,
        level: AdvisoryLevel::Caution,
        title: "This is your startup disk".into(),
        body: "Everything your computer does writes to this disk and can overwrite deleted \
               files. Recover to a different drive, and avoid installing or downloading \
               anything here until you're done."
            .into(),
    }
}

pub fn image_advisory() -> Advisory {
    Advisory {
        code: AdvisoryCode::ImageReadOnly,
        level: AdvisoryLevel::Info,
        title: "Opened read-only".into(),
        body: "BringItBack only reads this disk image; it never changes it.".into(),
    }
}

pub fn optical_advisory() -> Advisory {
    Advisory {
        code: AdvisoryCode::OpticalMedia,
        level: AdvisoryLevel::Info,
        title: "Optical disc drive".into(),
        body: "Scratched or aging CDs and DVDs can struggle with repeated reads. If the disc is \
               scratched, create a disc image first so BringItBack can rescue it once and scan \
               the copy."
            .into(),
    }
}

pub fn smart_advisory(h: &SmartHealth) -> Advisory {
    Advisory {
        code: AdvisoryCode::SmartWarning,
        level: AdvisoryLevel::Caution,
        title: if h.status == IoSmartStatus::Failing {
            "Drive is failing — image this drive first".into()
        } else {
            "Drive health warning — image this drive first".into()
        },
        body: h.summary.clone(),
    }
}

pub fn smart_info(h: &SmartHealth) -> Option<SmartInfo> {
    let status = match h.status {
        IoSmartStatus::Healthy => WireSmartStatus::Healthy,
        IoSmartStatus::Warning => WireSmartStatus::Warning,
        IoSmartStatus::Failing => WireSmartStatus::Failing,
        IoSmartStatus::Unknown => WireSmartStatus::Unknown,
    };
    if status == WireSmartStatus::Unknown
        && h.temperature_c.is_none()
        && h.power_on_hours.is_none()
        && !h.is_smr
    {
        return None;
    }
    Some(SmartInfo {
        status,
        recommend_image_first: h.recommend_image_first,
        temperature_c: h.temperature_c,
        power_on_hours: h.power_on_hours,
        summary: h.summary.clone(),
        is_smr: h.is_smr.then_some(true),
        smr_reason: h.smr_reason.clone(),
    })
}

/// A physical drive reported by the operating system.
pub fn physical_device(d: &DeviceDescriptor, smart: Option<&SmartHealth>) -> DeviceInfo {
    let is_system = d
        .partitions
        .iter()
        .any(|p| p.mount_point.as_deref().is_some_and(is_system_mount));
    let partitions = d.partitions.iter().map(|p| os_partition(d, p)).collect();
    let mut advisories = Vec::new();
    let effective_smart = (!d.is_optical).then_some(smart).flatten();
    if let Some(h) = effective_smart.filter(|h| h.recommend_image_first) {
        advisories.push(smart_advisory(h));
    }
    if d.is_optical {
        advisories.push(optical_advisory());
    }
    if d.trim_likely && !d.is_optical {
        advisories.push(trim_advisory());
    }
    if is_system {
        advisories.push(system_advisory());
    }
    let smr_reason = d.detect_smr(effective_smart);
    let is_smr = smr_reason.is_some().then_some(true);
    let mut wire_smart = effective_smart.and_then(smart_info);
    if let (Some(ref mut si), Some(ref reason)) = (&mut wire_smart, &smr_reason) {
        if si.is_smr.is_none() {
            si.is_smr = Some(true);
            si.smr_reason = Some(reason.clone());
        }
    }
    DeviceInfo {
        id: d.id.clone(),
        name: d.name.clone(),
        model: d.name.clone(),
        vendor: String::new(),
        node: d.path.clone(),
        bus: bus_kind(d.bus_type, d.is_removable),
        media: media_kind(d),
        size: d.size_bytes,
        sector_size: if d.sector_size == 0 {
            if d.is_optical {
                2048
            } else {
                512
            }
        } else {
            d.sector_size
        },
        is_internal: d.is_internal,
        is_removable: d.is_removable,
        is_system,
        trim: TrimInfo {
            supported: d.is_ssd && !d.is_optical,
            enabled: d.trim_likely && !d.is_optical,
        },
        smart: wire_smart,
        partitions,
        advisories,
        image_path: None,
        virtual_info: None,
        optical_summary: None,
        is_smr,
        smr_reason,
    }
}

fn is_hidden_system_partition(p: &DevicePartition) -> bool {
    if p.is_system {
        return true;
    }
    if let Some(m) = p.mount_point.as_deref() {
        if m == "/boot"
            || m == "/boot/efi"
            || m == "/efi"
            || m == "/Volumes/Recovery"
            || (m.starts_with("/System/Volumes/")
                && !m.eq_ignore_ascii_case("/System/Volumes/Data"))
        {
            return true;
        }
    }
    if let Some(t) = p.fs_type.as_deref() {
        let l = t.to_ascii_lowercase();
        if l == "efi"
            || l == "apple_apfs_isc"
            || l == "apple_apfs_recovery"
            || l == "apple_boot"
            || l == "swap"
        {
            return true;
        }
    }
    false
}

fn os_partition(d: &DeviceDescriptor, p: &DevicePartition) -> PartitionInfo {
    let fs = p
        .fs_type
        .as_deref()
        .map(fs_from_os_name)
        .unwrap_or(FilesystemKind::Unknown);
    let encryption = p
        .fs_type
        .as_deref()
        .and_then(|t| {
            let t = t.to_ascii_lowercase();
            let kind = if t.contains("luks") {
                Some(EncryptionKind::Luks)
            } else if t.contains("bitlocker") {
                Some(EncryptionKind::Bitlocker)
            } else if t.contains("zfs") && p.is_encrypted {
                Some(EncryptionKind::Zfs)
            } else if t.contains("bcachefs") && p.is_encrypted {
                Some(EncryptionKind::Bcachefs)
            } else if p.is_encrypted {
                Some(os_encryption_kind(fs))
            } else {
                None
            };
            // Mounted encrypted volumes (e.g. macOS startup FileVault) stay scannable with
            // a FileVault badge; unmounted encrypted volumes prompt to unlock first.
            kind.map(|kind| {
                let locked = p.mount_point.is_none();
                match kind {
                    EncryptionKind::Luks => {
                        let mut e = EncryptionInfo::basic(kind, locked);
                        e.accepts = vec![UnlockMethod::Password];
                        e.scheme = Some("LUKS".into());
                        e
                    }
                    EncryptionKind::Zfs | EncryptionKind::Bcachefs => {
                        native_fs_encryption(kind, locked)
                    }
                    _ => EncryptionInfo::basic(kind, locked),
                }
            })
        })
        .or_else(|| {
            // No filesystem type from the OS: guess from what was recognized (ZFS and
            // bcachefs volumes must not be badged as FileVault).
            p.is_encrypted.then(|| {
                let kind = os_encryption_kind(fs);
                let locked = p.mount_point.is_none();
                match kind {
                    EncryptionKind::Zfs | EncryptionKind::Bcachefs => {
                        native_fs_encryption(kind, locked)
                    }
                    _ => EncryptionInfo::basic(kind, locked),
                }
            })
        });
    let role = is_hidden_system_partition(p).then(|| "System".to_string());
    PartitionInfo {
        id: partition_id(&d.id, Some(p.index)),
        device_id: d.id.clone(),
        name: p
            .label
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| format!("Partition {}", p.index)),
        node: p.path.clone().unwrap_or_else(|| p.id.clone()),
        fs,
        size: p.size_bytes,
        used: p.used_bytes,
        offset: p.offset_bytes,
        mount_point: p.mount_point.clone(),
        container_id: None,
        role,
        encryption,
        advisories: Vec::new(),
        recovered: false,
    }
}

/// `"<device>:p<n>"` for a partition, `"<device>:whole"` for the whole device.
pub fn partition_id(device_id: &str, partition: Option<u32>) -> String {
    match partition {
        Some(n) => format!("{device_id}:p{n}"),
        None => format!("{device_id}:whole"),
    }
}

/// Splits a [`partition_id`] into the device id and partition number.
pub fn split_partition_id(id: &str) -> Option<(&str, Option<u32>)> {
    let (dev, part) = id.rsplit_once(':')?;
    if part == "whole" {
        return Some((dev, None));
    }
    let n = part.strip_prefix('p')?.parse().ok()?;
    Some((dev, Some(n)))
}

/// `"<device>:r<offset>-<length>"` for a partition recovered by the lost-partition
/// scanner and attached by the user.
pub fn recovered_partition_id(device_id: &str, offset: u64, length: u64) -> String {
    format!("{device_id}:r{offset}-{length}")
}

/// Splits a [`recovered_partition_id`] into the device id, offset and length.
pub fn split_recovered_partition_id(id: &str) -> Option<(&str, u64, u64)> {
    let (dev, part) = id.rsplit_once(':')?;
    let (off, len) = part.strip_prefix('r')?.split_once('-')?;
    Some((dev, off.parse().ok()?, len.parse().ok()?))
}

fn volume_name(v: &VolumeInfo) -> String {
    let fs_label = v
        .filesystem
        .as_ref()
        .and_then(|f| f.label.clone())
        .filter(|l| !l.trim().is_empty());
    let part_label = v
        .partition_info
        .as_ref()
        .and_then(|p| p.name.clone())
        .filter(|l| !l.trim().is_empty());
    fs_label
        .or(part_label)
        .unwrap_or_else(|| match v.partition {
            Some(n) => format!("Partition {n}"),
            None => "Whole disk".into(),
        })
}

fn optical_format_label(path: &std::path::Path) -> Option<String> {
    if let Ok(fmt) = bib_io::detect_image_format(path) {
        let label = match fmt {
            bib_io::ImageFormat::CueBin => Some("CUE/BIN"),
            bib_io::ImageFormat::CloneCd => Some("CloneCD"),
            bib_io::ImageFormat::NeroNrg => Some("Nero NRG"),
            bib_io::ImageFormat::RawOptical2352 => Some("Raw 2352-byte CD"),
            bib_io::ImageFormat::Raw
                if path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("iso")) =>
            {
                Some("ISO")
            }
            _ => None,
        };
        if let Some(label) = label {
            return Some(label.to_string());
        }
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "cue" | "bin" => Some("CUE/BIN".into()),
        "ccd" => Some("CloneCD".into()),
        "nrg" => Some("Nero NRG".into()),
        "iso" => Some("ISO".into()),
        _ => None,
    }
}

/// Summarizes an optical disc image's session and track layout for `DeviceInfo`.
pub fn optical_summary(layout: &bib_io::OpticalLayout, format: Option<String>) -> OpticalSummary {
    let sessions = if layout.sessions.is_empty() {
        u32::from(!layout.tracks.is_empty())
    } else {
        u32::try_from(layout.sessions.len()).unwrap_or(u32::MAX)
    };
    let data_tracks = u32::try_from(layout.tracks.iter().filter(|t| t.mode.is_data()).count())
        .unwrap_or(u32::MAX);
    let audio_tracks = u32::try_from(layout.tracks.iter().filter(|t| t.mode.is_audio()).count())
        .unwrap_or(u32::MAX);
    OpticalSummary {
        sessions,
        data_tracks,
        audio_tracks,
        format,
    }
}

/// Maps an engine history kind to its wire checkpoint kind.
pub fn checkpoint_kind(k: HistoryKind) -> CheckpointKind {
    match k {
        HistoryKind::Snapshot => CheckpointKind::Snapshot,
        HistoryKind::Session => CheckpointKind::Session,
        HistoryKind::AlternateTree => CheckpointKind::Tree,
        HistoryKind::Checkpoint | HistoryKind::Journal | HistoryKind::Generation => {
            CheckpointKind::Checkpoint
        }
    }
}

/// Converts an engine [`EngineHistory`] point into a wire [`CheckpointInfo`].
///
/// Dateless points (such as ISO 9660 bridge trees or optical sessions without recorded
/// volume timestamps) serialize an empty timestamp (`""`) instead of fabricating a scan
/// start time.
pub fn checkpoint_info(h: &EngineHistory, recoverable_count: u64) -> CheckpointInfo {
    let kind = if h.kind == HistoryKind::Snapshot
        && (h.id.to_ascii_lowercase().starts_with("vss")
            || h.label.to_ascii_lowercase().contains("shadow"))
    {
        CheckpointKind::Vss
    } else {
        checkpoint_kind(h.kind)
    };
    CheckpointInfo {
        xid: h.sequence,
        timestamp: h.timestamp.map(iso_ms).unwrap_or_default(),
        kind,
        name: (!h.label.trim().is_empty()).then(|| h.label.clone()),
        file_count: h.entry_count.unwrap_or(0),
        recoverable_count,
        valid: true,
        history_id: Some(h.id.clone()),
    }
}

/// An opened disk image with every volume probed by the engine.
pub fn image_device(
    id: &str,
    info: &SourceInfo,
    unlocked: &dyn Fn(&str) -> bool,
    crypto: &dyn Fn(Option<u32>) -> Option<bib_crypto::EncryptedContainerInfo>,
) -> DeviceInfo {
    let name = std::path::Path::new(&info.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| info.path.clone());
    let partitions = info
        .volumes
        .iter()
        .map(|v| {
            let pid = partition_id(id, v.partition);
            let fs = v
                .filesystem
                .as_ref()
                .map(|f| fs_kind(f.kind))
                .unwrap_or(FilesystemKind::Unknown);
            let role = v
                .filesystem
                .as_ref()
                .and_then(|f| f.details.get("role"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let container = v
                .filesystem
                .is_none()
                .then(|| crypto(v.partition))
                .flatten();
            PartitionInfo {
                encryption: match &container {
                    Some(c) => Some(container_encryption(c, unlocked(&pid))),
                    None => v
                        .filesystem
                        .as_ref()
                        .and_then(|f| encryption_info(f, unlocked(&pid))),
                },
                id: pid.clone(),
                device_id: id.to_string(),
                name: volume_name(v),
                node: match v.partition {
                    Some(n) => format!("{name} · partition {n}"),
                    None => format!("{name} · whole disk"),
                },
                fs,
                size: v.len_bytes,
                used: None,
                offset: v.offset_bytes,
                mount_point: None,
                container_id: (fs == FilesystemKind::Apfs).then(|| pid.clone()),
                role,
                advisories: Vec::new(),
                recovered: false,
            }
        })
        .collect();
    DeviceInfo {
        id: id.to_string(),
        name: name.clone(),
        model: "Disk image".into(),
        vendor: String::new(),
        node: info.path.clone(),
        bus: BusKind::Image,
        media: MediaKind::Image,
        size: info.size_bytes,
        sector_size: if info.descriptor.sector_size == 0 {
            512
        } else {
            info.descriptor.sector_size
        },
        is_internal: false,
        is_removable: false,
        is_system: false,
        trim: TrimInfo {
            supported: false,
            enabled: false,
        },
        smart: None,
        partitions,
        advisories: vec![image_advisory()],
        image_path: Some(info.path.clone()),
        virtual_info: None,
        optical_summary: info.optical_layout.as_ref().map(|layout| {
            optical_summary(
                layout,
                optical_format_label(std::path::Path::new(&info.path)),
            )
        }),
        is_smr: None,
        smr_reason: None,
    }
}

/* --------------------------------- entries -------------------------------- */

/// Extensions of text files the UI calls `code`.
pub const CODE_EXTENSIONS: [&str; 22] = [
    "rs", "ts", "tsx", "js", "jsx", "mjs", "py", "c", "h", "cpp", "hpp", "java", "kt", "swift",
    "go", "rb", "php", "sh", "css", "html", "htm", "sql",
];

fn is_code_extension(ext: &str) -> bool {
    CODE_EXTENSIONS.contains(&ext)
}

/// The engine category a UI category filters on (`code` is stored as text).
pub fn engine_category(c: FileCategory) -> EntryCategory {
    match c {
        FileCategory::Photo => EntryCategory::Photo,
        FileCategory::Video => EntryCategory::Video,
        FileCategory::Audio => EntryCategory::Audio,
        FileCategory::Document => EntryCategory::Document,
        FileCategory::Archive => EntryCategory::Archive,
        FileCategory::Database => EntryCategory::Database,
        FileCategory::Text | FileCategory::Code => EntryCategory::Text,
        FileCategory::Other => EntryCategory::Other,
    }
}

/// The UI category of an engine category (text and code are counted together).
pub fn ui_category(c: EntryCategory) -> FileCategory {
    match c {
        EntryCategory::Photo => FileCategory::Photo,
        EntryCategory::Video => FileCategory::Video,
        EntryCategory::Audio => FileCategory::Audio,
        EntryCategory::Document => FileCategory::Document,
        EntryCategory::Archive => FileCategory::Archive,
        EntryCategory::Database => FileCategory::Database,
        EntryCategory::Text => FileCategory::Text,
        EntryCategory::Folder | EntryCategory::Other => FileCategory::Other,
    }
}

pub fn file_category(e: &SessionEntry) -> FileCategory {
    match e.category {
        EntryCategory::Photo => FileCategory::Photo,
        EntryCategory::Video => FileCategory::Video,
        EntryCategory::Audio => FileCategory::Audio,
        EntryCategory::Document => FileCategory::Document,
        EntryCategory::Archive => FileCategory::Archive,
        EntryCategory::Database => FileCategory::Database,
        EntryCategory::Text => {
            if e.extension.as_deref().is_some_and(is_code_extension) {
                FileCategory::Code
            } else {
                FileCategory::Text
            }
        }
        EntryCategory::Folder | EntryCategory::Other => FileCategory::Other,
    }
}

/// What the preview pane can show for an extension (the webview decodes the media).
/// `true` when `ext` is a camera RAW format whose embedded JPEG preview can be
/// extracted via `bib_carver::raw_thumb`.
pub fn is_camera_raw(ext: Option<&str>) -> bool {
    matches!(
        ext.unwrap_or_default(),
        "cr2" | "cr3" | "nef" | "nrw" | "arw" | "dng" | "orf" | "pef" | "rw2" | "raf"
    )
}

pub fn preview_kind(kind: EntryKind, ext: Option<&str>) -> PreviewKind {
    if kind != EntryKind::File {
        return PreviewKind::None;
    }
    if is_camera_raw(ext) {
        return PreviewKind::Image;
    }
    match ext.unwrap_or_default() {
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "webp" | "bmp" | "svg" | "ico"
        | "avif" => PreviewKind::Image,
        // Decoded to PNG by the preview server (`needs_raster_transcode`).
        "heic" | "heif" | "hif" | "tif" | "tiff" | "psd" | "psb" | "exr" | "hdr" => {
            PreviewKind::Image
        }
        "pdf" => PreviewKind::Pdf,
        "mp4" | "m4v" | "mov" | "webm" | "mkv" => PreviewKind::Video,
        "mp3" | "m4a" | "aac" | "wav" | "flac" | "ogg" | "oga" | "opus" => PreviewKind::Audio,
        e if EntryCategory::from_extension(e) == EntryCategory::Text => PreviewKind::Text,
        _ => PreviewKind::None,
    }
}

/// Video containers remuxed on the fly into a bounded fast-start MP4 for in-app
/// playback and thumbnails (macOS `WKWebView` / AVFoundation does not support Matroska
/// natively, even though it hardware-decodes H.264/HEVC/VP9/AV1/AAC/Opus inside MP4).
pub fn needs_video_remux(ext: Option<&str>) -> bool {
    matches!(ext.unwrap_or_default(), "mkv")
}

/// Raster formats the preview server decodes to PNG (or extracts an embedded JPEG
/// thumbnail from) so they preview the same in every webview (WebView2, WebKitGTK and
/// WKWebView differ on TIFF, HEIC, WebP and AVIF; none render PSD, EXR or HDR).
pub fn needs_raster_transcode(ext: Option<&str>) -> bool {
    matches!(
        ext.unwrap_or_default(),
        "tif" | "tiff" | "psd" | "psb" | "exr" | "hdr" | "webp" | "heic" | "heif" | "hif" | "avif"
    )
}

/// MIME type for the preview protocol.
pub fn mime_type(ext: Option<&str>) -> &'static str {
    match ext.unwrap_or_default() {
        "jpg" | "jpeg" | "jpe" | "jfif" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "tif" | "tiff" => "image/tiff",
        "pdf" => "application/pdf",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mpg" | "mpeg" | "vob" | "vro" => "video/mpeg",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "txt" | "log" | "md" | "csv" | "tsv" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "html" | "htm" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn content_status(s: Option<EngineContentStatus>) -> Option<WireContentStatus> {
    match s? {
        EngineContentStatus::Verified => Some(WireContentStatus::Verified),
        EngineContentStatus::HeaderMismatch => Some(WireContentStatus::HeaderMismatch),
        EngineContentStatus::ZeroedTrim => Some(WireContentStatus::ZeroedTrim),
        EngineContentStatus::Unchecked => None,
    }
}

fn health(
    h: &RecoveryHealth,
    deleted: bool,
    status: Option<EngineContentStatus>,
) -> (RecoveryHealth2, f64) {
    if status == Some(EngineContentStatus::ZeroedTrim) {
        return (RecoveryHealth2::Overwritten, 0.0);
    }
    match h {
        RecoveryHealth::Intact => (RecoveryHealth2::Intact, 1.0),
        RecoveryHealth::Partial { intact_ratio } => (
            RecoveryHealth2::Partial,
            f64::from(*intact_ratio).clamp(0.0, 1.0),
        ),
        RecoveryHealth::Overwritten => (RecoveryHealth2::Overwritten, 0.0),
        RecoveryHealth::Unknown if !deleted => (RecoveryHealth2::Intact, 1.0),
        RecoveryHealth::Unknown => (
            RecoveryHealth2::Unknown,
            if status == Some(EngineContentStatus::Verified) {
                0.9
            } else {
                0.5
            },
        ),
    }
}

fn u64_of(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn confidence(c: &str) -> CarveConfidence {
    match c {
        "high" => CarveConfidence::High,
        "medium" => CarveConfidence::Medium,
        _ => CarveConfidence::Low,
    }
}

fn source_detail(fs: EngineFs, src: EntrySource) -> String {
    match (src, fs) {
        (EntrySource::DeletedFast, EngineFs::Ntfs) => "MFT record no longer in use".into(),
        (EntrySource::DeletedFast, EngineFs::Fat12 | EngineFs::Fat16 | EngineFs::Fat32) => {
            "Directory entry marked deleted".into()
        }
        (EntrySource::DeletedFast, EngineFs::ExFat) => "Directory entry set marked unused".into(),
        (EntrySource::DeletedFast, EngineFs::Ext2 | EngineFs::Ext3 | EngineFs::Ext4) => {
            "Deleted inode still describes the file".into()
        }
        (EntrySource::DeletedFast, _) => "Still described by current metadata".into(),
        (EntrySource::DeletedJournal, _) => "Reconstructed from the file-system journal".into(),
        (EntrySource::DeletedOrphan, EngineFs::Apfs) => {
            "Rebuilt from orphaned B-tree nodes in free space".into()
        }
        (EntrySource::DeletedOrphan, _) => "Rebuilt from orphaned metadata".into(),
        _ => String::new(),
    }
}

/// What the converter needs to know about the scanned volume.
#[derive(Debug, Clone, Copy)]
pub struct VolumeCtx {
    pub fs: EngineFs,
    /// Offset of the scanned target on the device (extents are target-relative).
    pub target_offset: u64,
}

fn entry_source(
    e: &SessionEntry,
    d: &EntryDetails,
    vol: VolumeCtx,
    view: Option<u64>,
) -> EntrySource2 {
    let meta = &d.fs_meta;
    let xid = || {
        u64_of(meta, "snapshot_xid")
            .or_else(|| u64_of(meta, "xid"))
            .or_else(|| u64_of(meta, "transid"))
            .or_else(|| u64_of(meta, "journal_tid"))
            .or(view)
            .unwrap_or(0)
    };
    match e.source {
        EntrySource::Live => EntrySource2::Live,
        EntrySource::RawCarved => match &e.carved {
            Some(c) => EntrySource2::Carved {
                signature: c.signature.clone(),
                confidence: confidence(&c.confidence),
                offset: vol.target_offset.saturating_add(c.offset),
            },
            None => EntrySource2::Orphan {
                detail: "Folder of files found by signature".into(),
            },
        },
        EntrySource::DeletedCheckpoint => EntrySource2::Checkpoint { xid: xid() },
        EntrySource::DeletedSnapshot => EntrySource2::Snapshot {
            xid: xid(),
            name: meta
                .get("snapshot_name")
                .and_then(Value::as_str)
                .unwrap_or("Snapshot")
                .to_string(),
        },
        EntrySource::DeletedOrphan => EntrySource2::Orphan {
            detail: source_detail(vol.fs, e.source),
        },
        EntrySource::DeletedFast | EntrySource::DeletedJournal => EntrySource2::DeletedRecord {
            detail: source_detail(vol.fs, e.source),
        },
    }
}

fn flag_names(meta: &Value, keys: &[(&str, &str)]) -> Vec<String> {
    keys.iter()
        .filter(|(k, _)| meta.get(*k).and_then(Value::as_bool) == Some(true))
        .map(|(_, n)| (*n).to_string())
        .collect()
}

fn ntfs_attributes(meta: &Value) -> Vec<String> {
    const BITS: [(u64, &str); 8] = [
        (0x1, "read-only"),
        (0x2, "hidden"),
        (0x4, "system"),
        (0x20, "archive"),
        (0x200, "sparse"),
        (0x400, "reparse point"),
        (0x800, "compressed"),
        (0x4000, "encrypted"),
    ];
    let mut out: Vec<String> = match u64_of(meta, "file_attributes") {
        Some(a) => BITS
            .iter()
            .filter(|(b, _)| a & b != 0)
            .map(|(_, n)| (*n).to_string())
            .collect(),
        None => Vec::new(),
    };
    if meta.get("resident").and_then(Value::as_bool) == Some(true) {
        out.push("resident data".into());
    }
    out
}

/// Driver metadata for the inspector. `parent_inode` is the parent's inode when known.
pub fn fs_meta(e: &SessionEntry, d: &EntryDetails, vol: VolumeCtx, parent_inode: u64) -> FsMeta {
    let m = &d.fs_meta;
    if let Some(c) = &e.carved {
        return FsMeta::Raw {
            signature: c.signature.clone(),
            offset: vol.target_offset.saturating_add(c.offset),
        };
    }
    let inode = u64_of(m, "inode").unwrap_or(0);
    match vol.fs {
        EngineFs::Apfs => FsMeta::Apfs {
            oid: u64_of(m, "oid").unwrap_or(inode),
            xid: u64_of(m, "xid").unwrap_or(0),
            inode,
            parent_inode,
            flags: flag_names(
                m,
                &[
                    ("compressed", "compressed"),
                    ("encrypted", "encrypted"),
                    ("orphan", "orphaned"),
                    ("stale_record", "stale record"),
                    ("content_lost", "content lost"),
                    ("size_estimated", "size estimated"),
                ],
            ),
            crypto_id: m
                .get("crypto")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get(0))
                .and_then(Value::as_u64),
        },
        EngineFs::HfsPlus => FsMeta::Hfsplus {
            cnid: u32::try_from(u64_of(m, "cnid").unwrap_or(inode)).unwrap_or(0),
            parent_cnid: u32::try_from(parent_inode).unwrap_or(0),
        },
        EngineFs::Ntfs => FsMeta::Ntfs {
            mft_record: u64_of(m, "mft_record").unwrap_or(0),
            sequence: u16::try_from(u64_of(m, "sequence").unwrap_or(0)).unwrap_or(0),
            parent_record: u64_of(m, "parent_record").unwrap_or(parent_inode),
            attributes: ntfs_attributes(m),
        },
        EngineFs::ExFat => FsMeta::Exfat {
            first_cluster: u32::try_from(u64_of(m, "first_cluster").unwrap_or(0)).unwrap_or(0),
            entry_set: u8::try_from(u64_of(m, "secondary_count").unwrap_or(0)).unwrap_or(0),
            no_fat_chain: m.get("no_fat_chain").and_then(Value::as_bool) == Some(true),
        },
        EngineFs::Fat12 | EngineFs::Fat16 | EngineFs::Fat32 => FsMeta::Fat32 {
            first_cluster: u32::try_from(u64_of(m, "first_cluster").unwrap_or(0)).unwrap_or(0),
        },
        EngineFs::Ext2 | EngineFs::Ext3 | EngineFs::Ext4 => FsMeta::Ext4 {
            inode,
            parent_inode,
            generation: u32::try_from(u64_of(m, "generation").unwrap_or(0)).unwrap_or(0),
            extents_flag: m.get("storage").and_then(Value::as_str) == Some("extents"),
        },
        EngineFs::Btrfs => FsMeta::Btrfs {
            inode,
            subvolume: match u64_of(m, "tree_id") {
                Some(5) | None => "top level".into(),
                Some(t) => format!("subvolume {t}"),
            },
            generation: u64_of(m, "transid").unwrap_or(0),
        },
        EngineFs::Xfs => FsMeta::Xfs {
            inode,
            parent_inode,
            ag_number: u64_of(m, "ag").and_then(|v| u32::try_from(v).ok()),
        },
        EngineFs::Zfs => FsMeta::Zfs {
            object: u64_of(m, "object").unwrap_or(inode),
            dataset: m
                .get("dataset")
                .and_then(Value::as_str)
                .unwrap_or("root")
                .to_string(),
            txg: u64_of(m, "txg").unwrap_or(0),
        },
        _ => FsMeta::Raw {
            signature: "metadata".into(),
            offset: 0,
        },
    }
}

/// When a deleted entry was deleted, if the filesystem recorded it (ext `dtime`).
fn deleted_at(e: &SessionEntry, d: &EntryDetails) -> Option<String> {
    if !e.deleted {
        return None;
    }
    d.fs_meta
        .get("dtime")
        .and_then(Value::as_i64)
        .filter(|t| *t > 0)
        .map(|t| iso_ms(t.saturating_mul(1000)))
}

/// Wire id of an entry: the session row id, prefixed with `x<xid>-` in history views.
pub fn entry_wire_id(view: Option<u64>, id: i64) -> String {
    match view {
        None => id.to_string(),
        Some(x) => format!("x{x}-{id}"),
    }
}

/// Splits [`entry_wire_id`].
pub fn parse_entry_id(s: &str) -> Option<(Option<u64>, i64)> {
    match s.strip_prefix('x') {
        Some(rest) => {
            let (x, id) = rest.split_once('-')?;
            Some((Some(x.parse().ok()?), id.parse().ok()?))
        }
        None => Some((None, s.parse().ok()?)),
    }
}

pub fn fs_entry(
    e: &SessionEntry,
    d: &EntryDetails,
    vol: VolumeCtx,
    view: Option<u64>,
    parent_inode: u64,
) -> FsEntry {
    let (health, recoverable) = health(&e.health, e.deleted, d.content_status);
    let kind = if e.kind == EntryKind::Directory {
        EntryKind2::Folder
    } else {
        EntryKind2::File
    };
    FsEntry {
        id: entry_wire_id(view, e.id),
        parent_id: e.parent_id.map(|p| entry_wire_id(view, p)),
        name: e.name.clone(),
        kind,
        category: file_category(e),
        size: if kind == EntryKind2::Folder {
            0
        } else {
            e.size
        },
        created: e.created.map(iso_ms),
        modified: e.modified.map(iso_ms),
        deleted_at: deleted_at(e, d),
        deleted: e.deleted,
        health,
        content_status: content_status(d.content_status),
        recoverable,
        source: entry_source(e, d, vol, view),
        preview: preview_kind(e.kind, e.extension.as_deref()),
        meta: fs_meta(e, d, vol, parent_inode),
        duration_sec: u64_of(&d.fs_meta, "duration_ms").map(|ms| ms as f64 / 1000.0),
        verify: None,
    }
}

/// `true` for entries the default (deduplicated) view hides: carved hits overlapping
/// files recovered from metadata, and cross-tier duplicates.
pub fn is_hidden_duplicate(e: &SessionEntry, d: &EntryDetails) -> bool {
    d.duplicate_of.is_some() || e.carved.as_ref().is_some_and(|c| c.overlaps_known_extent)
}

/* ------------------------- archive & Office previews ------------------------ */

/// Archive members sent to the preview pane at most.
pub const MAX_ARCHIVE_PREVIEW_ENTRIES: usize = 5_000;

/// `true` for names the engine lists as an archive or reads as an Office document
/// (`.zip`, `.tar`, `.tgz` / `.tar.gz`, `.gz`, `.docx`, `.xlsx`, `.pptx`, ...).
pub fn has_document_preview(ext: &str, name: &str) -> bool {
    let ext = ext.to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "zip"
            | "jar"
            | "apk"
            | "epub"
            | "odt"
            | "ods"
            | "pages"
            | "numbers"
            | "key"
            | "tar"
            | "tgz"
            | "gz"
            | "docx"
            | "docm"
            | "dotx"
            | "xlsx"
            | "xlsm"
            | "xltx"
            | "pptx"
            | "pptm"
            | "potx"
    ) || name.to_ascii_lowercase().ends_with(".tar.gz")
}

/// Wire payload of an engine archive listing or Office text preview.
pub fn document_preview_payload(doc: bib_engine::DocumentPreview) -> PreviewPayload {
    use bib_engine::preview::archive::ArchiveFormat;
    use bib_engine::preview::office::OfficeKind;
    match doc {
        bib_engine::DocumentPreview::Archive(a) => {
            let cut = a.entries.len() > MAX_ARCHIVE_PREVIEW_ENTRIES;
            PreviewPayload::Archive {
                format: match a.format {
                    ArchiveFormat::Zip => "zip",
                    ArchiveFormat::Tar => "tar",
                    ArchiveFormat::TarGz => "tgz",
                    ArchiveFormat::Gzip => "gzip",
                }
                .to_string(),
                total_entries: usize::try_from(a.total_entries).unwrap_or(usize::MAX),
                total_size: a.total_size,
                truncated: a.truncated || cut,
                entries: a
                    .entries
                    .into_iter()
                    .take(MAX_ARCHIVE_PREVIEW_ENTRIES)
                    .map(|e| ArchivePreviewEntry {
                        path: e.path,
                        size: e.size,
                        compressed_size: e.compressed_size,
                        is_dir: e.is_dir,
                        modified: e.modified.map(iso_ms),
                        encrypted: e.encrypted,
                    })
                    .collect(),
                warnings: a.warnings,
            }
        }
        bib_engine::DocumentPreview::Office(o) => {
            let mut sections: Vec<OfficePreviewSection> = o
                .sections
                .into_iter()
                .map(|s| OfficePreviewSection {
                    title: s.title,
                    paragraphs: s.paragraphs,
                    rows: Vec::new(),
                    truncated: false,
                })
                .collect();
            sections.extend(o.sheets.into_iter().map(|sh| OfficePreviewSection {
                title: Some(sh.name),
                paragraphs: Vec::new(),
                rows: sh.rows,
                truncated: sh.truncated,
            }));
            PreviewPayload::Office {
                format: match o.kind {
                    OfficeKind::Document => "document",
                    OfficeKind::Spreadsheet => "spreadsheet",
                    OfficeKind::Presentation => "presentation",
                }
                .to_string(),
                title: o.title,
                sections,
                truncated: o.truncated,
                warnings: o.warnings,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypted_probe(kind: EngineFs, scheme: &str, password: bool, key: bool) -> ProbeResult {
        ProbeResult {
            kind,
            encrypted: true,
            encryption_info: Some(bib_fs::EncryptionInfo {
                scheme: scheme.into(),
                unlockable_with_password: password,
                unlockable_with_recovery_key: key,
                hardware_locked_reason: None,
            }),
            ..ProbeResult::default()
        }
    }

    #[test]
    fn zfs_and_bcachefs_volumes_are_not_badged_as_filevault() {
        let zfs = encryption_info(
            &encrypted_probe(
                EngineFs::Zfs,
                "ZFS native encryption (aes-256-gcm)",
                true,
                true,
            ),
            false,
        )
        .unwrap();
        assert_eq!(zfs.kind, EncryptionKind::Zfs);
        assert!(zfs.locked);
        assert_eq!(zfs.scheme.as_deref(), Some("ZFS Native"));
        assert_eq!(zfs.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(
            zfs.accepts,
            vec![UnlockMethod::Password, UnlockMethod::RecoveryKey]
        );
        // A raw-key dataset takes the hex key only.
        let raw = encryption_info(
            &encrypted_probe(EngineFs::Zfs, "ZFS native encryption", false, true),
            false,
        )
        .unwrap();
        assert_eq!(raw.accepts, vec![UnlockMethod::RecoveryKey]);

        let bch = encryption_info(
            &encrypted_probe(
                EngineFs::Bcachefs,
                "bcachefs ChaCha20/Poly1305",
                true,
                false,
            ),
            true,
        )
        .unwrap();
        assert_eq!(bch.kind, EncryptionKind::Bcachefs);
        assert!(!bch.locked);
        assert_eq!(bch.scheme.as_deref(), Some("bcachefs"));
        assert_eq!(bch.accepts, vec![UnlockMethod::Password]);

        assert_eq!(os_encryption_kind(FilesystemKind::Zfs), EncryptionKind::Zfs);
        assert_eq!(
            os_encryption_kind(FilesystemKind::Bcachefs),
            EncryptionKind::Bcachefs
        );
        assert_eq!(
            os_encryption_kind(FilesystemKind::Apfs),
            EncryptionKind::Filevault
        );
    }

    #[test]
    fn document_previews_cover_archives_and_office_files() {
        for (ext, name) in [
            ("zip", "a.zip"),
            ("tar", "a.tar"),
            ("tgz", "a.tgz"),
            ("gz", "a.tar.gz"),
            ("gz", "log.gz"),
            ("docx", "a.docx"),
            ("XLSX", "A.XLSX"),
            ("pptx", "a.pptx"),
        ] {
            assert!(has_document_preview(ext, name), "{name}");
        }
        assert!(!has_document_preview("txt", "a.txt"));
        assert!(!has_document_preview("pdf", "a.pdf"));
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_ms(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso_ms(1_767_225_600_123), "2026-01-01T00:00:00.123Z");
        assert_eq!(iso_ms(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn ids_round_trip() {
        assert_eq!(parse_entry_id(&entry_wire_id(None, 42)), Some((None, 42)));
        assert_eq!(
            parse_entry_id(&entry_wire_id(Some(7), 42)),
            Some((Some(7), 42))
        );
        assert_eq!(parse_entry_id("x7"), None);
        assert_eq!(parse_entry_id("abc"), None);
        assert_eq!(split_partition_id("img-ab:p2"), Some(("img-ab", Some(2))));
        assert_eq!(split_partition_id("disk4:whole"), Some(("disk4", None)));
        assert_eq!(split_partition_id("disk4"), None);
    }

    #[test]
    fn os_filesystem_names() {
        assert_eq!(fs_from_os_name("apfs"), FilesystemKind::Apfs);
        assert_eq!(fs_from_os_name("vfat"), FilesystemKind::Fat32);
        assert_eq!(fs_from_os_name("exfat"), FilesystemKind::Exfat);
        assert_eq!(fs_from_os_name("ext4"), FilesystemKind::Ext4);
        assert_eq!(fs_from_os_name("NTFS"), FilesystemKind::Ntfs);
        assert_eq!(fs_from_os_name("btrfs"), FilesystemKind::Btrfs);
        assert_eq!(fs_from_os_name("xfs"), FilesystemKind::Xfs);
        assert_eq!(fs_from_os_name("zfs_member"), FilesystemKind::Zfs);
        assert_eq!(fs_from_os_name("audiocd"), FilesystemKind::AudioCd);
        assert_eq!(fs_from_os_name("swap"), FilesystemKind::Unknown);
    }

    #[test]
    fn optical_and_audio_cd_conversions() {
        assert_eq!(fs_kind(EngineFs::AudioCd), FilesystemKind::AudioCd);
        assert_eq!(fs_name(FilesystemKind::AudioCd), "Audio CD");
        assert_eq!(fs_from_hint("audiocd"), FilesystemKind::AudioCd);
        assert_eq!(fs_from_hint("CD-DA"), FilesystemKind::AudioCd);
        assert_eq!(
            serde_json::to_value(FilesystemKind::AudioCd).unwrap(),
            "audiocd"
        );
        assert_eq!(serde_json::to_value(MediaKind::Optical).unwrap(), "optical");
        assert_eq!(
            serde_json::to_value(AdvisoryCode::OpticalMedia).unwrap(),
            "opticalMedia"
        );
        assert_eq!(
            serde_json::to_value(CheckpointKind::Session).unwrap(),
            "session"
        );
        assert_eq!(serde_json::to_value(CheckpointKind::Tree).unwrap(), "tree");

        // Physical optical drive: MediaKind::Optical, OpticalMedia advisory, no SMART.
        let odd = DeviceDescriptor {
            id: "sr0".into(),
            path: "/dev/sr0".into(),
            name: "USB DVD-RW".into(),
            size_bytes: 700 << 20,
            sector_size: 2048,
            is_removable: true,
            is_internal: false,
            is_ssd: false,
            is_optical: true,
            trim_likely: false,
            bus_type: BusType::Usb,
            disk_uuid: None,
            partitions: Vec::new(),
        };
        let fake_smart = SmartHealth {
            status: IoSmartStatus::Warning,
            recommend_image_first: true,
            temperature_c: Some(45),
            power_on_hours: Some(100),
            summary: "warn".into(),
            ..SmartHealth::default()
        };
        let dev = physical_device(&odd, Some(&fake_smart));
        assert_eq!(dev.media, MediaKind::Optical);
        assert_eq!(dev.sector_size, 2048);
        assert!(dev.smart.is_none());
        assert!(dev
            .advisories
            .iter()
            .any(|a| a.code == AdvisoryCode::OpticalMedia && a.level == AdvisoryLevel::Info));
        assert!(!dev
            .advisories
            .iter()
            .any(|a| a.code == AdvisoryCode::SmartWarning));

        // Optical disc image: stays MediaKind::Image, populates optical_summary.
        let layout = bib_io::OpticalLayout {
            disc_title: Some("Mixed CD".into()),
            disc_performer: None,
            total_sectors: 200,
            sessions: vec![
                bib_io::OpticalSession {
                    number: 1,
                    start_lba: 0,
                    sector_count: 100,
                    first_track: 1,
                    last_track: 1,
                },
                bib_io::OpticalSession {
                    number: 2,
                    start_lba: 100,
                    sector_count: 100,
                    first_track: 2,
                    last_track: 3,
                },
            ],
            tracks: vec![
                bib_io::OpticalTrack {
                    number: 1,
                    session: 1,
                    mode: bib_io::TrackMode::Mode1,
                    start_lba: 0,
                    sector_count: 100,
                    pregap_sectors: 0,
                    raw_sector_size: 2352,
                    data_offset: 16,
                    user_sector_size: 2048,
                    file_index: 0,
                    file_byte_offset: 0,
                    title: None,
                    performer: None,
                },
                bib_io::OpticalTrack {
                    number: 2,
                    session: 2,
                    mode: bib_io::TrackMode::Audio,
                    start_lba: 100,
                    sector_count: 50,
                    pregap_sectors: 0,
                    raw_sector_size: 2352,
                    data_offset: 0,
                    user_sector_size: 2352,
                    file_index: 0,
                    file_byte_offset: 100 * 2352,
                    title: Some("Track 2".into()),
                    performer: None,
                },
                bib_io::OpticalTrack {
                    number: 3,
                    session: 2,
                    mode: bib_io::TrackMode::Audio,
                    start_lba: 150,
                    sector_count: 50,
                    pregap_sectors: 0,
                    raw_sector_size: 2352,
                    data_offset: 0,
                    user_sector_size: 2352,
                    file_index: 0,
                    file_byte_offset: 150 * 2352,
                    title: Some("Track 3".into()),
                    performer: None,
                },
            ],
        };
        let img_desc = DeviceDescriptor {
            id: "img-1".into(),
            path: "/tmp/disc.cue".into(),
            name: "disc.cue".into(),
            size_bytes: 200 * 2048,
            sector_size: 2048,
            is_removable: false,
            is_internal: false,
            is_ssd: false,
            is_optical: true,
            trim_likely: false,
            bus_type: BusType::Image,
            disk_uuid: None,
            partitions: Vec::new(),
        };
        let info = SourceInfo {
            path: "/tmp/disc.cue".into(),
            origin: bib_engine::SourceOrigin::ImageFile(std::path::PathBuf::from("/tmp/disc.cue")),
            descriptor: img_desc,
            size_bytes: 200 * 2048,
            scheme: bib_partitions::PartitionScheme::None,
            disk_id: None,
            volumes: Vec::new(),
            optical_layout: Some(layout),
            warnings: Vec::new(),
        };
        let img_dev = image_device("img-1", &info, &|_| false, &|_| None);
        assert_eq!(img_dev.media, MediaKind::Image);
        let summary = img_dev.optical_summary.expect("optical_summary");
        assert_eq!(summary.sessions, 2);
        assert_eq!(summary.data_tracks, 1);
        assert_eq!(summary.audio_tracks, 2);
        assert_eq!(summary.format.as_deref(), Some("CUE/BIN"));

        // HistoryKind -> CheckpointInfo mapping (Session, AlternateTree, Checkpoint, Snapshot).
        let sess_hp = EngineHistory {
            id: "iso-session:0".into(),
            kind: HistoryKind::Session,
            label: "Session 1".into(),
            sequence: 1,
            timestamp: Some(1_700_000_000_000),
            entry_count: Some(12),
        };
        let sess_cp = checkpoint_info(&sess_hp, 5);
        assert_eq!(sess_cp.kind, CheckpointKind::Session);
        assert_eq!(sess_cp.history_id.as_deref(), Some("iso-session:0"));
        assert_eq!(sess_cp.name.as_deref(), Some("Session 1"));
        assert_eq!(sess_cp.recoverable_count, 5);
        assert_eq!(sess_cp.timestamp, iso_ms(1_700_000_000_000));

        // Dateless optical points (ISO bridges, VAT revisions, dateless sessions) must
        // serialize an empty timestamp instead of fabricating a scan-start time.
        let tree_hp = EngineHistory {
            id: "iso-bridge:0".into(),
            kind: HistoryKind::AlternateTree,
            label: "ISO 9660 (bridge)".into(),
            sequence: 2,
            timestamp: None,
            entry_count: None,
        };
        let tree_cp = checkpoint_info(&tree_hp, 0);
        assert_eq!(tree_cp.kind, CheckpointKind::Tree);
        assert_eq!(tree_cp.history_id.as_deref(), Some("iso-bridge:0"));
        assert_eq!(tree_cp.name.as_deref(), Some("ISO 9660 (bridge)"));
        assert_eq!(tree_cp.timestamp, "");
        let tree_json = serde_json::to_value(&tree_cp).unwrap();
        assert_eq!(tree_json["timestamp"], "");

        let apfs_cp = checkpoint_info(
            &EngineHistory {
                id: "checkpoint:42".into(),
                kind: HistoryKind::Checkpoint,
                label: "Checkpoint 42".into(),
                sequence: 42,
                timestamp: None,
                entry_count: Some(3),
            },
            1,
        );
        assert_eq!(apfs_cp.kind, CheckpointKind::Checkpoint);
        assert_eq!(apfs_cp.history_id.as_deref(), Some("checkpoint:42"));
        assert_eq!(apfs_cp.timestamp, "");

        let snap_cp = checkpoint_info(
            &EngineHistory {
                id: "snapshot:0:99".into(),
                kind: HistoryKind::Snapshot,
                label: "com.apple.TimeMachine.2026".into(),
                sequence: 99,
                timestamp: None,
                entry_count: Some(4),
            },
            2,
        );
        assert_eq!(snap_cp.kind, CheckpointKind::Snapshot);
        assert_eq!(snap_cp.name.as_deref(), Some("com.apple.TimeMachine.2026"));
        assert_eq!(snap_cp.timestamp, "");

        // Preview classification: WAV is Audio, MPEG-2 optical files stay None (safe for webview).
        assert_eq!(
            preview_kind(EntryKind::File, Some("wav")),
            PreviewKind::Audio
        );
        assert_eq!(mime_type(Some("wav")), "audio/wav");
        for ext in ["vob", "vro", "mpg", "mpeg"] {
            assert_eq!(preview_kind(EntryKind::File, Some(ext)), PreviewKind::None);
            assert_eq!(mime_type(Some(ext)), "video/mpeg");
        }
    }
}
