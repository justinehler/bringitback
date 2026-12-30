//! macOS drive enumeration from `diskutil list -plist` and `diskutil info -plist`.
//!
//! macOS lists both physical disks (`disk0`, `disk8`) and synthesized APFS containers
//! (`disk1`, `disk2`, `disk3`, `disk9`) in `diskutil list -plist`. We fold each
//! synthesized APFS container back onto its backing physical partition (`disk0s2`,
//! `disk8s2`, ...) so each physical drive appears once with human-readable volume names,
//! mount points, usage and FileVault state, while still targeting the real physical disk
//! and GPT partition index when scanning.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use bib_io::{BusType, DeviceDescriptor, DevicePartition};
use plist::{Dictionary, Value};

use crate::util::run_command;

const TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) fn diskutil_info(id: &str) -> Option<Dictionary> {
    let out = run_command("diskutil", &["info", "-plist", id], TIMEOUT)?;
    parse_dict(&out)
}

/// Returns `true` when `diskutil info -plist` describes an optical disc or 2048-byte
/// sector optical medium.
pub(crate) fn is_optical_info(info: &Dictionary) -> bool {
    s(info, "OpticalDeviceType").is_some()
        || s(info, "OpticalMediaType").is_some()
        || b(info, "OpticalMedia").unwrap_or(false)
        || matches!(
            s(info, "Content"),
            Some("CD_partition_scheme" | "DVD_partition_scheme")
        )
        || u(info, "DeviceBlockSize") == Some(2048)
}

pub(crate) fn parse_dict(bytes: &[u8]) -> Option<Dictionary> {
    Value::from_reader(std::io::Cursor::new(bytes))
        .ok()?
        .into_dictionary()
}

pub(crate) fn list() -> Vec<DeviceDescriptor> {
    let Some(listing) = run_command("diskutil", &["list", "-plist"], TIMEOUT)
        .as_deref()
        .and_then(parse_dict)
    else {
        return Vec::new();
    };
    list_from_listing(&listing, diskutil_info)
}

fn s<'a>(d: &'a Dictionary, k: &str) -> Option<&'a str> {
    d.get(k)
        .and_then(Value::as_string)
        .filter(|s| !s.trim().is_empty())
}

fn u(d: &Dictionary, k: &str) -> Option<u64> {
    d.get(k).and_then(Value::as_unsigned_integer)
}

fn b(d: &Dictionary, k: &str) -> Option<bool> {
    d.get(k).and_then(Value::as_boolean)
}

#[derive(Debug, Clone)]
struct ListedPart {
    id: String,
    content: Option<String>,
    volume_name: Option<String>,
    mount_point: Option<String>,
    size: u64,
    os_internal: bool,
}

#[derive(Debug, Clone)]
struct ListedDisk {
    id: String,
    content: Option<String>,
    os_internal: bool,
    physical_stores: Vec<String>,
    partitions: Vec<ListedPart>,
    apfs_volumes: Vec<ListedPart>,
}

impl ListedDisk {
    fn is_synthesized_apfs(&self) -> bool {
        !self.physical_stores.is_empty()
            || matches!(
                self.content.as_deref(),
                Some("Apple_APFS_Container" | "EF57347C-0000-11AA-AA11-00306543ECAC")
            )
    }
}

#[derive(Debug, Clone)]
struct FoldedApfs {
    label: Option<String>,
    mount_point: Option<String>,
    used_bytes: Option<u64>,
    is_system: bool,
    is_encrypted: bool,
    volume_uuid: Option<String>,
}

fn parse_listed_part(d: &Dictionary) -> Option<ListedPart> {
    Some(ListedPart {
        id: s(d, "DeviceIdentifier")?.to_string(),
        content: s(d, "Content").map(str::to_string),
        volume_name: s(d, "VolumeName").map(str::to_string),
        mount_point: s(d, "MountPoint").map(str::to_string),
        size: u(d, "Size").unwrap_or(0),
        os_internal: b(d, "OSInternal").unwrap_or(false),
    })
}

fn parse_listing(listing: &Dictionary) -> Vec<ListedDisk> {
    listing
        .get("AllDisksAndPartitions")
        .and_then(Value::as_array)
        .map(|disks| {
            disks
                .iter()
                .filter_map(Value::as_dictionary)
                .filter_map(|d| {
                    let id = s(d, "DeviceIdentifier")?.to_string();
                    let physical_stores = physical_stores(d);
                    let partitions = d
                        .get("Partitions")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_dictionary)
                                .filter_map(parse_listed_part)
                                .collect()
                        })
                        .unwrap_or_default();
                    let apfs_volumes = d
                        .get("APFSVolumes")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_dictionary)
                                .filter_map(parse_listed_part)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(ListedDisk {
                        id,
                        content: s(d, "Content").map(str::to_string),
                        os_internal: b(d, "OSInternal").unwrap_or(false),
                        physical_stores,
                        partitions,
                        apfs_volumes,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Returns `true` for APFS snapshot identifiers like `disk3s1s1` (two `s` segments).
fn is_apfs_snapshot_id(id: &str) -> bool {
    id.strip_prefix("disk")
        .map(|rest| rest.matches('s').count() >= 2)
        .unwrap_or(false)
}

/// Returns `true` for macOS system/firmware/auxiliary APFS volumes that should not be
/// chosen as the user-facing name of a container when a real user volume exists.
fn is_os_apfs_volume(v: &ListedPart, has_data_volume: bool) -> bool {
    if v.os_internal || is_apfs_snapshot_id(&v.id) {
        return true;
    }
    if let Some(m) = v.mount_point.as_deref() {
        if m == "/" || m == "/Volumes/Recovery" {
            return true;
        }
        if m.starts_with("/System/Volumes/") && !m.eq_ignore_ascii_case("/System/Volumes/Data") {
            return true;
        }
    }
    if let Some(name) = v.volume_name.as_deref() {
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "preboot" | "recovery" | "vm" | "update" | "iscpreboot" | "xart" | "hardware"
        ) {
            return true;
        }
        // Sealed read-only macOS system root paired with `<Name> - Data`.
        if has_data_volume && v.mount_point.is_none() && !name.ends_with(" - Data") {
            return true;
        }
    }
    false
}

fn is_system_partition_content(content: Option<&str>, label: Option<&str>) -> bool {
    if let Some(c) = content {
        if matches!(
            c,
            "EFI"
                | "Apple_APFS_ISC"
                | "Apple_APFS_Recovery"
                | "Apple_Boot"
                | "Microsoft Reserved"
                | "Windows_Recovery"
        ) {
            return true;
        }
    }
    label.is_some_and(|l| l.eq_ignore_ascii_case("EFI"))
}

fn summarize_container<F>(container: &ListedDisk, info_fn: &F) -> FoldedApfs
where
    F: Fn(&str) -> Option<Dictionary>,
{
    let non_snaps: Vec<&ListedPart> = container
        .apfs_volumes
        .iter()
        .filter(|v| !is_apfs_snapshot_id(&v.id))
        .collect();
    let has_data = non_snaps.iter().any(|v| {
        v.mount_point
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("/System/Volumes/Data"))
            || v.volume_name
                .as_deref()
                .is_some_and(|n| n.ends_with(" - Data"))
    });
    let user_vols: Vec<&ListedPart> = non_snaps
        .iter()
        .copied()
        .filter(|v| !is_os_apfs_volume(v, has_data))
        .collect();

    let container_uuid = info_fn(&container.id)
        .as_ref()
        .and_then(|d| s(d, "APFSContainerUUID").or_else(|| s(d, "DiskUUID")))
        .map(str::to_string);

    if container.os_internal || user_vols.is_empty() {
        let label = non_snaps
            .first()
            .and_then(|v| v.volume_name.clone())
            .or_else(|| container.content.clone());
        return FoldedApfs {
            label,
            mount_point: non_snaps.first().and_then(|v| v.mount_point.clone()),
            used_bytes: None,
            is_system: true,
            is_encrypted: false,
            volume_uuid: container_uuid,
        };
    }

    // Prefer the macOS Data volume, then any mounted volume, then the first user volume.
    let Some(primary) = user_vols
        .iter()
        .copied()
        .find(|v| {
            v.mount_point
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("/System/Volumes/Data"))
        })
        .or_else(|| user_vols.iter().copied().find(|v| v.mount_point.is_some()))
        .or_else(|| user_vols.first().copied())
    else {
        return FoldedApfs {
            label: None,
            mount_point: None,
            used_bytes: None,
            is_system: true,
            is_encrypted: false,
            volume_uuid: container_uuid,
        };
    };

    let info = info_fn(&primary.id);
    let base_name = info
        .as_ref()
        .and_then(|d| s(d, "VolumeName").map(str::to_string))
        .or_else(|| primary.volume_name.clone());
    let label = match (base_name, user_vols.len().saturating_sub(1)) {
        (Some(name), 0) => Some(name),
        (Some(name), extra) => Some(format!("{name} (+{extra} more)")),
        (None, _) => None,
    };
    let mount_point = info
        .as_ref()
        .and_then(|d| s(d, "MountPoint").map(str::to_string))
        .or_else(|| primary.mount_point.clone());
    let used_bytes = info.as_ref().and_then(|d| u(d, "CapacityInUse"));
    let is_encrypted = info
        .as_ref()
        .is_some_and(|d| b(d, "FileVault").unwrap_or(false) || b(d, "Encryption").unwrap_or(false));
    // For APFS, `fs-apfs` reports the container UUID (`nx_uuid`), which macOS exposes on
    // the synthesized container disk (`DiskUUID`), NOT the individual APFS volume's
    // `VolumeUUID`.
    let volume_uuid = container_uuid.or_else(|| {
        info.as_ref()
            .and_then(|d| s(d, "APFSContainerUUID"))
            .map(str::to_string)
    });

    FoldedApfs {
        label,
        mount_point,
        used_bytes,
        is_system: false,
        is_encrypted,
        volume_uuid,
    }
}

pub(crate) fn list_from_listing<F>(listing: &Dictionary, info_fn: F) -> Vec<DeviceDescriptor>
where
    F: Fn(&str) -> Option<Dictionary>,
{
    let listed = parse_listing(listing);
    let mut backing_parts: HashSet<String> = HashSet::new();
    for d in &listed {
        if !d.is_synthesized_apfs() {
            for p in &d.partitions {
                backing_parts.insert(p.id.clone());
            }
        }
    }

    // Fold every synthesized APFS container onto its backing physical partition(s).
    let mut folded_by_store: HashMap<String, FoldedApfs> = HashMap::new();
    let mut folded_containers: HashSet<String> = HashSet::new();
    for d in &listed {
        if !d.is_synthesized_apfs() {
            continue;
        }
        let matching: Vec<&String> = d
            .physical_stores
            .iter()
            .filter(|st| backing_parts.contains(st.as_str()))
            .collect();
        if matching.is_empty() {
            continue;
        }
        let summary = summarize_container(d, &info_fn);
        for st in matching {
            folded_by_store.insert(st.clone(), summary.clone());
        }
        folded_containers.insert(d.id.clone());
    }

    let mut out = Vec::new();
    for d in listed {
        if folded_containers.contains(&d.id) {
            continue;
        }
        let Some(info) = info_fn(&d.id) else {
            continue;
        };
        let raw_parts: Vec<ListedPart> = if d.partitions.is_empty() {
            d.apfs_volumes.clone()
        } else {
            d.partitions.clone()
        };
        let part_infos: Vec<(ListedPart, Option<Dictionary>, Option<FoldedApfs>)> = raw_parts
            .into_iter()
            .filter(|p| !is_apfs_snapshot_id(&p.id))
            .map(|p| {
                let fold = folded_by_store.get(&p.id).cloned();
                let pi = info_fn(&p.id);
                (p, pi, fold)
            })
            .collect();
        out.push(build_descriptor(&d.id, &info, &part_infos));
    }
    out
}

/// Builds a descriptor from `diskutil info -plist` of a whole disk and its partitions.
fn build_descriptor(
    disk: &str,
    info: &Dictionary,
    parts: &[(ListedPart, Option<Dictionary>, Option<FoldedApfs>)],
) -> DeviceDescriptor {
    let protocol = s(info, "BusProtocol").unwrap_or_default();
    let virtual_disk = s(info, "VirtualOrPhysical") == Some("Virtual");
    let bus = match protocol {
        "USB" => BusType::Usb,
        "PCI-Express" | "PCI" | "NVMe" | "Apple Fabric" => BusType::Nvme,
        "SATA" => BusType::Sata,
        "ATA" => BusType::Ata,
        "Thunderbolt" => BusType::Thunderbolt,
        "FireWire" => BusType::FireWire,
        "SAS" => BusType::Sas,
        "Secure Digital" | "SD" => BusType::Sd,
        "Disk Image" => BusType::Virtual,
        _ if virtual_disk => BusType::Virtual,
        _ => BusType::Unknown,
    };
    let is_optical = s(info, "OpticalDeviceType").is_some()
        || s(info, "OpticalMediaType").is_some()
        || b(info, "OpticalMedia").unwrap_or(false)
        || matches!(
            s(info, "Content"),
            Some("CD_partition_scheme" | "DVD_partition_scheme")
        );
    let removable = is_optical
        || b(info, "Removable").unwrap_or(false)
        || b(info, "RemovableMedia").unwrap_or(false)
        || b(info, "Ejectable").unwrap_or(false) && bus != BusType::Virtual;
    let internal = b(info, "Internal").unwrap_or(false) && bus != BusType::Virtual;
    let ssd = !is_optical && b(info, "SolidState").unwrap_or(false);
    let size = u(info, "TotalSize")
        .or_else(|| u(info, "Size"))
        .unwrap_or(0);
    let partitions = parts
        .iter()
        .enumerate()
        .map(|(i, (listed, pi, fold))| {
            let pi = pi.as_ref();
            let size_bytes = pi
                .and_then(|d| u(d, "TotalSize").or_else(|| u(d, "Size")))
                .unwrap_or(listed.size);
            let content = pi
                .and_then(|d| s(d, "Content"))
                .or(listed.content.as_deref());
            let base_label = pi
                .and_then(|d| s(d, "VolumeName").map(str::to_string))
                .or_else(|| listed.volume_name.clone());
            let base_mount = pi
                .and_then(|d| s(d, "MountPoint").map(str::to_string))
                .or_else(|| listed.mount_point.clone());
            let base_used = pi.and_then(|d| {
                u(d, "CapacityInUse").or_else(|| {
                    let free = u(d, "FreeSpace")?;
                    size_bytes.checked_sub(free)
                })
            });
            let (label, mount_point, fs_type, used_bytes, is_system, is_encrypted) =
                if let Some(f) = fold {
                    let sys =
                        f.is_system || is_system_partition_content(content, f.label.as_deref());
                    (
                        f.label.clone().or(base_label),
                        f.mount_point.clone().or(base_mount),
                        Some("apfs".to_string()),
                        f.used_bytes.or(base_used),
                        sys,
                        f.is_encrypted,
                    )
                } else {
                    let fs_type = pi
                        .and_then(|d| s(d, "FilesystemType").or_else(|| s(d, "Content")))
                        .or(listed.content.as_deref())
                        .map(str::to_string);
                    let sys = listed.os_internal
                        || is_system_partition_content(content, base_label.as_deref());
                    let enc = pi.is_some_and(|d| {
                        b(d, "FileVault").unwrap_or(false) || b(d, "Encryption").unwrap_or(false)
                    });
                    (base_label, base_mount, fs_type, base_used, sys, enc)
                };
            let partition_uuid = pi.and_then(|d| s(d, "DiskUUID")).map(str::to_string);
            let volume_uuid = fold
                .as_ref()
                .and_then(|f| f.volume_uuid.clone())
                .or_else(|| {
                    pi.and_then(|d| s(d, "APFSContainerUUID").or_else(|| s(d, "VolumeUUID")))
                        .map(str::to_string)
                });
            DevicePartition {
                id: listed.id.clone(),
                path: Some(format!("/dev/r{}", listed.id)),
                index: u32::try_from(i + 1).unwrap_or(u32::MAX),
                offset_bytes: pi
                    .and_then(|d| u(d, "PartitionMapPartitionOffset"))
                    .unwrap_or(0),
                size_bytes,
                used_bytes,
                label,
                fs_type,
                mount_point,
                is_system,
                is_encrypted,
                partition_uuid,
                volume_uuid,
            }
        })
        .collect();
    let disk_uuid = s(info, "DiskUUID")
        .or_else(|| s(info, "MediaUUID"))
        .map(str::to_string);
    DeviceDescriptor {
        id: disk.to_string(),
        path: format!("/dev/r{disk}"),
        name: s(info, "MediaName")
            .or_else(|| s(info, "IORegistryEntryName"))
            .unwrap_or(disk)
            .trim()
            .to_string(),
        size_bytes: size,
        sector_size: u(info, "DeviceBlockSize")
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(if is_optical { 2048 } else { 512 }),
        is_removable: removable,
        is_internal: internal,
        is_ssd: ssd,
        is_optical,
        // macOS enables TRIM on internal Apple SSDs unconditionally; external SSDs only
        // with `trimforce`, whose state is not reported per disk.
        trim_likely: !is_optical && ssd && internal,
        bus_type: bus,
        disk_uuid,
        partitions,
    }
}

/// The APFS physical stores (`disk0s2`) listed in a `diskutil` dictionary
/// (handles both `diskutil info`'s `APFSPhysicalStore` and `diskutil list`'s `DeviceIdentifier`).
fn physical_stores(info: &Dictionary) -> Vec<String> {
    info.get("APFSPhysicalStores")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_dictionary)
                .filter_map(|d| {
                    s(d, "APFSPhysicalStore")
                        .or_else(|| s(d, "DeviceIdentifier"))
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whole physical disks (`disk0`) behind a macOS device identifier: its parent whole
/// disk and, for APFS volumes and synthesized container disks, the whole disks holding
/// the container's physical stores.
pub(crate) fn physical_disks(id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(info) = diskutil_info(id) else {
        return out;
    };
    let mut stores = physical_stores(&info);
    if let Some(whole) = s(&info, "ParentWholeDisk") {
        out.push(whole.to_string());
        if whole != id {
            if let Some(wi) = diskutil_info(whole) {
                stores.extend(physical_stores(&wi));
            }
        }
    }
    for store in stores {
        if let Some(w) =
            diskutil_info(&store).and_then(|pi| s(&pi, "ParentWholeDisk").map(str::to_string))
        {
            out.push(w);
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const APPLE_SILICON_LIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AllDisksAndPartitions</key><array>
 <dict>
  <key>Content</key><string>GUID_partition_scheme</string>
  <key>DeviceIdentifier</key><string>disk0</string>
  <key>OSInternal</key><false/>
  <key>Partitions</key><array>
   <dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>Size</key><integer>524288000</integer></dict>
   <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>Size</key><integer>494384795648</integer></dict>
   <dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>Size</key><integer>5368664064</integer></dict>
  </array>
  <key>Size</key><integer>500277792768</integer>
 </dict>
 <dict>
  <key>Content</key><string>Apple_APFS_Container</string>
  <key>DeviceIdentifier</key><string>disk1</string>
  <key>OSInternal</key><true/>
  <key>APFSPhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s1</string></dict></array>
  <key>APFSVolumes</key><array>
   <dict><key>DeviceIdentifier</key><string>disk1s1</string><key>OSInternal</key><true/><key>VolumeName</key><string>iSCPreboot</string><key>MountPoint</key><string>/System/Volumes/iSCPreboot</string></dict>
  </array>
 </dict>
 <dict>
  <key>Content</key><string>Apple_APFS_Container</string>
  <key>DeviceIdentifier</key><string>disk3</string>
  <key>OSInternal</key><false/>
  <key>APFSPhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s2</string></dict></array>
  <key>APFSVolumes</key><array>
   <dict><key>DeviceIdentifier</key><string>disk3s1</string><key>OSInternal</key><false/><key>VolumeName</key><string>Macintosh HD</string></dict>
   <dict><key>DeviceIdentifier</key><string>disk3s1s1</string><key>OSInternal</key><false/><key>VolumeName</key><string>Macintosh HD</string><key>MountPoint</key><string>/</string></dict>
   <dict><key>DeviceIdentifier</key><string>disk3s2</string><key>OSInternal</key><false/><key>VolumeName</key><string>Preboot</string><key>MountPoint</key><string>/System/Volumes/Preboot</string></dict>
   <dict><key>DeviceIdentifier</key><string>disk3s5</string><key>OSInternal</key><false/><key>VolumeName</key><string>Macintosh HD - Data</string><key>MountPoint</key><string>/System/Volumes/Data</string></dict>
   <dict><key>DeviceIdentifier</key><string>disk3s6</string><key>OSInternal</key><false/><key>VolumeName</key><string>VM</string><key>MountPoint</key><string>/System/Volumes/VM</string></dict>
  </array>
 </dict>
 <dict>
  <key>Content</key><string>GUID_partition_scheme</string>
  <key>DeviceIdentifier</key><string>disk8</string>
  <key>OSInternal</key><false/>
  <key>Partitions</key><array>
   <dict><key>Content</key><string>EFI</string><key>DeviceIdentifier</key><string>disk8s1</string><key>VolumeName</key><string>EFI</string><key>Size</key><integer>209715200</integer></dict>
   <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk8s2</string><key>Size</key><integer>11999928868864</integer></dict>
  </array>
  <key>Size</key><integer>12000138625024</integer>
 </dict>
 <dict>
  <key>Content</key><string>Apple_APFS_Container</string>
  <key>DeviceIdentifier</key><string>disk9</string>
  <key>OSInternal</key><false/>
  <key>APFSPhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk8s2</string></dict></array>
  <key>APFSVolumes</key><array>
   <dict><key>DeviceIdentifier</key><string>disk9s1</string><key>OSInternal</key><false/><key>VolumeName</key><string>12TB WD Red</string><key>MountPoint</key><string>/Volumes/12TB WD Red</string></dict>
  </array>
 </dict>
</array></dict></plist>"#;

    fn mock_info(id: &str) -> Option<Dictionary> {
        let xml = match id {
            "disk0" => {
                r#"<plist version="1.0"><dict>
                <key>BusProtocol</key><string>Apple Fabric</string>
                <key>Internal</key><true/><key>SolidState</key><true/>
                <key>MediaName</key><string>APPLE SSD AP0512Z</string>
                <key>TotalSize</key><integer>500277792768</integer>
                <key>DeviceBlockSize</key><integer>4096</integer>
                <key>VirtualOrPhysical</key><string>Physical</string>
            </dict></plist>"#
            }
            "disk0s1" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>Apple_APFS_ISC</string>
                <key>TotalSize</key><integer>524288000</integer>
            </dict></plist>"#
            }
            "disk0s2" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>Apple_APFS</string>
                <key>PartitionMapPartitionOffset</key><integer>524312576</integer>
                <key>TotalSize</key><integer>494384795648</integer>
            </dict></plist>"#
            }
            "disk0s3" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>Apple_APFS_Recovery</string>
                <key>TotalSize</key><integer>5368664064</integer>
            </dict></plist>"#
            }
            "disk3s5" => {
                r#"<plist version="1.0"><dict>
                <key>VolumeName</key><string>Macintosh HD - Data</string>
                <key>MountPoint</key><string>/System/Volumes/Data</string>
                <key>CapacityInUse</key><integer>344275480576</integer>
                <key>FileVault</key><true/>
            </dict></plist>"#
            }
            "disk8" => {
                r#"<plist version="1.0"><dict>
                <key>BusProtocol</key><string>USB</string>
                <key>Internal</key><false/><key>SolidState</key><false/><key>Ejectable</key><true/>
                <key>MediaName</key><string>1KFBX-68EF5N</string>
                <key>TotalSize</key><integer>12000138625024</integer>
                <key>DeviceBlockSize</key><integer>512</integer>
                <key>VirtualOrPhysical</key><string>Physical</string>
            </dict></plist>"#
            }
            "disk8s1" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>EFI</string>
                <key>VolumeName</key><string>EFI</string>
                <key>TotalSize</key><integer>209715200</integer>
            </dict></plist>"#
            }
            "disk8s2" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>Apple_APFS</string>
                <key>DiskUUID</key><string>D0CF0072-E6A7-4A09-926C-0D45DB73674A</string>
                <key>PartitionMapPartitionOffset</key><integer>209735680</integer>
                <key>TotalSize</key><integer>11999928868864</integer>
            </dict></plist>"#
            }
            "disk9" => {
                r#"<plist version="1.0"><dict>
                <key>Content</key><string>EF57347C-0000-11AA-AA11-00306543ECAC</string>
                <key>DiskUUID</key><string>0566202C-171B-4A75-8357-E8AB8C504587</string>
                <key>TotalSize</key><integer>11999928868864</integer>
            </dict></plist>"#
            }
            "disk9s1" => {
                r#"<plist version="1.0"><dict>
                <key>VolumeName</key><string>12TB WD Red</string>
                <key>VolumeUUID</key><string>024D4819-2DE5-467B-80B3-C8AE8EA86466</string>
                <key>MountPoint</key><string>/Volumes/12TB WD Red</string>
                <key>CapacityInUse</key><integer>2738211221504</integer>
                <key>FileVault</key><false/>
            </dict></plist>"#
            }
            _ => return None,
        };
        parse_dict(xml.as_bytes())
    }

    #[test]
    fn folds_synthesized_apfs_containers_onto_physical_disks() {
        let listing = parse_dict(APPLE_SILICON_LIST.as_bytes()).unwrap();
        let devices = list_from_listing(&listing, mock_info);
        // disk1, disk3, disk9 are folded onto disk0 and disk8!
        assert_eq!(devices.len(), 2);

        let internal = &devices[0];
        assert_eq!(internal.id, "disk0");
        assert!(internal.is_internal && internal.is_ssd && internal.trim_likely);
        assert_eq!(internal.partitions.len(), 3);
        assert!(internal.partitions[0].is_system); // Apple_APFS_ISC
        assert!(!internal.partitions[1].is_system);
        assert_eq!(
            internal.partitions[1].label.as_deref(),
            Some("Macintosh HD - Data")
        );
        assert_eq!(
            internal.partitions[1].mount_point.as_deref(),
            Some("/System/Volumes/Data")
        );
        assert_eq!(internal.partitions[1].used_bytes, Some(344_275_480_576));
        assert!(internal.partitions[1].is_encrypted);
        assert!(internal.partitions[2].is_system); // Apple_APFS_Recovery

        let external = &devices[1];
        assert_eq!(external.id, "disk8");
        assert!(!external.is_internal && external.is_removable);
        assert_eq!(external.partitions.len(), 2);
        assert!(external.partitions[0].is_system); // EFI
        assert!(!external.partitions[1].is_system);
        assert_eq!(external.partitions[1].label.as_deref(), Some("12TB WD Red"));
        assert_eq!(
            external.partitions[1].mount_point.as_deref(),
            Some("/Volumes/12TB WD Red")
        );
        assert_eq!(external.partitions[1].used_bytes, Some(2_738_211_221_504));
        assert!(!external.partitions[1].is_encrypted);
        assert_eq!(
            external.partitions[1].partition_uuid.as_deref(),
            Some("D0CF0072-E6A7-4A09-926C-0D45DB73674A")
        );
        // Must expose the APFS container UUID (`disk9` DiskUUID), not `disk9s1`'s VolumeUUID.
        assert_eq!(
            external.partitions[1].volume_uuid.as_deref(),
            Some("0566202C-171B-4A75-8357-E8AB8C504587")
        );
    }

    #[test]
    fn detects_optical_disc_from_diskutil_plist() {
        let list_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>AllDisksAndPartitions</key><array>
 <dict>
  <key>Content</key><string>CD_partition_scheme</string>
  <key>DeviceIdentifier</key><string>disk4</string>
  <key>OSInternal</key><false/>
  <key>Size</key><integer>734003200</integer>
 </dict>
</array></dict></plist>"#;
        let info_xml = r#"<plist version="1.0"><dict>
            <key>BusProtocol</key><string>USB</string>
            <key>Content</key><string>CD_partition_scheme</string>
            <key>OpticalDeviceType</key><string>CD-ROM, CD-R, CD-RW, DVD-ROM</string>
            <key>OpticalMediaType</key><string>CD-R</string>
            <key>OpticalMedia</key><true/>
            <key>Internal</key><false/>
            <key>SolidState</key><false/>
            <key>MediaName</key><string>Apple USB SuperDrive</string>
            <key>TotalSize</key><integer>734003200</integer>
            <key>DeviceBlockSize</key><integer>2048</integer>
            <key>VirtualOrPhysical</key><string>Physical</string>
        </dict></plist>"#;
        let listing = parse_dict(list_xml.as_bytes()).unwrap();
        let devices = list_from_listing(&listing, |id| {
            (id == "disk4")
                .then(|| parse_dict(info_xml.as_bytes()))
                .flatten()
        });
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.id, "disk4");
        assert_eq!(d.path, "/dev/rdisk4");
        assert_eq!(d.name, "Apple USB SuperDrive");
        assert_eq!(d.sector_size, 2048);
        assert_eq!(d.size_bytes, 734_003_200);
        assert!(d.is_optical);
        assert!(d.is_removable);
        assert!(!d.is_internal);
        assert!(!d.is_ssd);
        assert!(!d.trim_likely);
    }
}
