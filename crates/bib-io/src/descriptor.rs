//! Cross-platform metadata about disks, partitions and image files.
//!
//! Platform enumeration code (IOKit, SetupAPI/IOCTL, sysfs/udev) fills these types; the
//! UI and engine only ever see this serializable form.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::smart::{detect_smr_model, SmartHealth};

/// How a storage device is attached to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BusType {
    /// Serial ATA.
    Sata,
    /// Parallel ATA / IDE.
    Ata,
    /// NVM Express (PCIe).
    Nvme,
    /// USB mass storage (including UAS).
    Usb,
    /// Thunderbolt-attached storage.
    Thunderbolt,
    /// SCSI.
    Scsi,
    /// Serial Attached SCSI.
    Sas,
    /// SD card reader.
    Sd,
    /// eMMC / MMC.
    Mmc,
    /// FireWire / IEEE 1394.
    FireWire,
    /// A virtual disk (VM disk, RAM disk, loop device, mounted disk image).
    Virtual,
    /// A disk image file opened directly by BringItBack.
    Image,
    /// Unknown attachment.
    #[default]
    Unknown,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// A partition as reported by the operating system (not parsed by BringItBack).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DevicePartition {
    /// Platform identifier (e.g. `disk2s1`, `sda1`, `\\?\Volume{...}`).
    pub id: String,
    /// Device node path for opening the partition directly, if any.
    pub path: Option<String>,
    /// 1-based partition number as reported by the OS.
    pub index: u32,
    /// Byte offset of the partition on its parent device.
    pub offset_bytes: u64,
    /// Partition size in bytes.
    pub size_bytes: u64,
    /// Bytes currently used on this volume, if reported by the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    /// Volume label, if known.
    pub label: Option<String>,
    /// File system type reported by the OS (e.g. `apfs`, `ntfs`, `ext4`), if known.
    pub fs_type: Option<String>,
    /// Current mount point, if mounted.
    pub mount_point: Option<String>,
    /// `true` for OS-internal, firmware, EFI, recovery or swap partitions that are
    /// hidden behind a secondary toggle in the UI by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_system: bool,
    /// `true` when the OS reports the volume as encrypted (FileVault, BitLocker, LUKS).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_encrypted: bool,
    /// Unique partition GUID (GPT `DiskUUID` / `PARTUUID` / `Partition.Guid`), if reported by the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_uuid: Option<String>,
    /// Filesystem or APFS container UUID, if reported by the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_uuid: Option<String>,
}

/// Metadata about one recoverable source: a physical disk, a partition or an image file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceDescriptor {
    /// Stable platform identifier (e.g. `disk2`, `sda`, `\\.\PhysicalDrive1`, or the
    /// canonical path of an image file).
    pub id: String,
    /// Path to open for raw, read-only access (e.g. `/dev/rdisk2`, `/dev/sda`,
    /// `\\.\PhysicalDrive1`, `/path/to/image.img`).
    pub path: String,
    /// Human-readable name (model or file name).
    pub name: String,
    /// Total size in bytes.
    pub size_bytes: u64,
    /// Logical sector size in bytes.
    pub sector_size: u32,
    /// Removable media (USB sticks, SD cards, external drives).
    pub is_removable: bool,
    /// Internal (built-in) device.
    pub is_internal: bool,
    /// Solid-state storage (SSD, NVMe, flash).
    pub is_ssd: bool,
    /// `true` when the device is an optical disc drive or optical disc image (CD, DVD, Blu-ray).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_optical: bool,
    /// `true` when the device is an SSD that very likely honours TRIM/UNMAP, in which
    /// case the contents of deleted files have probably been discarded by the controller
    /// and recovery expectations should be lowered.
    pub trim_likely: bool,
    /// How the device is attached.
    pub bus_type: BusType,
    /// Persistent disk identifier reported by the OS (GPT disk GUID / MBR signature), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_uuid: Option<String>,
    /// Partitions reported by the operating system.
    pub partitions: Vec<DevicePartition>,
}

impl DeviceDescriptor {
    /// Describes a disk image file (raw `.img`, `.dd`, `.bin`, ...).
    pub fn for_image_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref();
        let meta = std::fs::metadata(path)?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
        Ok(Self {
            id: canonical.to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
            name,
            size_bytes: meta.len(),
            sector_size: 512,
            is_removable: false,
            is_internal: false,
            is_ssd: false,
            is_optical: false,
            trim_likely: false,
            bus_type: BusType::Image,
            disk_uuid: None,
            partitions: Vec::new(),
        })
    }

    /// Detects whether this device is a Shingled Magnetic Recording (SMR) drive using its
    /// model name, optional [`SmartHealth`] telemetry, and rotational-HDD TRIM cues.
    pub fn detect_smr(&self, smart: Option<&SmartHealth>) -> Option<String> {
        if self.is_optical || matches!(self.bus_type, BusType::Image | BusType::Virtual) {
            return None;
        }
        if let Some(reason) = detect_smr_model(&self.name, smart) {
            return Some(reason);
        }
        if !self.is_ssd && self.trim_likely {
            return Some(
                "Rotational HDD reports TRIM/UNMAP support, indicating Drive-Managed SMR (DM-SMR)"
                    .into(),
            );
        }
        None
    }

    /// `true` when [`DeviceDescriptor::detect_smr`] flags this device as SMR.
    pub fn is_smr(&self, smart: Option<&SmartHealth>) -> bool {
        self.detect_smr(smart).is_some()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_round_trips_through_json() {
        let d = DeviceDescriptor {
            id: "disk2".into(),
            path: "/dev/rdisk2".into(),
            name: "Samsung T7".into(),
            size_bytes: 1 << 40,
            sector_size: 512,
            is_removable: true,
            is_internal: false,
            is_ssd: true,
            is_optical: false,
            trim_likely: false,
            bus_type: BusType::Usb,
            disk_uuid: None,
            partitions: vec![DevicePartition {
                id: "disk2s1".into(),
                path: Some("/dev/rdisk2s1".into()),
                index: 1,
                offset_bytes: 20480,
                size_bytes: 209_715_200,
                label: Some("EFI".into()),
                fs_type: Some("msdos".into()),
                mount_point: None,
                ..DevicePartition::default()
            }],
        };
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains("\"bus_type\":\"usb\""));
        assert!(!json.contains("is_optical"));
        let back: DeviceDescriptor = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);

        let mut opt = d;
        opt.is_optical = true;
        let opt_json = serde_json::to_string(&opt).unwrap();
        assert!(opt_json.contains("\"is_optical\":true"));
        let opt_back: DeviceDescriptor = serde_json::from_str(&opt_json).unwrap();
        assert_eq!(opt_back, opt);
    }

    #[test]
    fn image_file_descriptor() {
        let dir = std::env::temp_dir().join(format!("bib-io-desc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disk.img");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let d = DeviceDescriptor::for_image_file(&path).unwrap();
        assert_eq!(d.size_bytes, 4096);
        assert_eq!(d.name, "disk.img");
        assert_eq!(d.bus_type, BusType::Image);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn descriptor_smr_detection() {
        let smr_hdd = DeviceDescriptor {
            id: "sdb".into(),
            path: "/dev/sdb".into(),
            name: "ST4000DM004-2CV104".into(),
            size_bytes: 4 << 40,
            sector_size: 512,
            bus_type: BusType::Sata,
            ..DeviceDescriptor::default()
        };
        assert!(smr_hdd.is_smr(None));
        assert!(smr_hdd.detect_smr(None).unwrap().contains("ST4000DM004"));

        // Rotational HDD with trim_likely=true also flags DM-SMR.
        let trim_hdd = DeviceDescriptor {
            id: "sdc".into(),
            path: "/dev/sdc".into(),
            name: "Generic 2TB HDD".into(),
            is_ssd: false,
            trim_likely: true,
            bus_type: BusType::Sata,
            ..DeviceDescriptor::default()
        };
        assert!(trim_hdd.is_smr(None));

        // SSD with trim_likely=true is NOT flagged as SMR.
        let ssd = DeviceDescriptor {
            id: "nvme0n1".into(),
            path: "/dev/nvme0n1".into(),
            name: "Samsung 980 PRO".into(),
            is_ssd: true,
            trim_likely: true,
            bus_type: BusType::Nvme,
            ..DeviceDescriptor::default()
        };
        assert!(!ssd.is_smr(None));
    }
}
