//! macOS drive enumeration from `diskutil list -plist` and `diskutil info -plist`.

use std::time::Duration;

use bib_io::{BusType, DeviceDescriptor, DevicePartition};
use plist::{Dictionary, Value};

use crate::util::run_command;

const TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) fn diskutil_info(id: &str) -> Option<Dictionary> {
    let out = run_command("diskutil", &["info", "-plist", id], TIMEOUT)?;
    parse_dict(&out)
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
    whole_disks(&listing)
        .into_iter()
        .filter_map(|(disk, parts)| {
            let info = diskutil_info(&disk)?;
            let part_infos: Vec<(String, Option<Dictionary>)> = parts
                .into_iter()
                .map(|p| {
                    let i = diskutil_info(&p);
                    (p, i)
                })
                .collect();
            Some(descriptor(&disk, &info, &part_infos))
        })
        .collect()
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

/// `(whole disk id, partition or APFS volume ids)` from `diskutil list -plist`.
pub(crate) fn whole_disks(listing: &Dictionary) -> Vec<(String, Vec<String>)> {
    listing
        .get("AllDisksAndPartitions")
        .and_then(Value::as_array)
        .map(|disks| {
            disks
                .iter()
                .filter_map(Value::as_dictionary)
                .filter_map(|d| {
                    let id = s(d, "DeviceIdentifier")?.to_string();
                    let mut parts: Vec<String> = Vec::new();
                    for key in ["Partitions", "APFSVolumes"] {
                        if let Some(a) = d.get(key).and_then(Value::as_array) {
                            for p in a.iter().filter_map(Value::as_dictionary) {
                                if let Some(pid) = s(p, "DeviceIdentifier") {
                                    if !parts.iter().any(|x| x == pid) {
                                        parts.push(pid.to_string());
                                    }
                                }
                            }
                        }
                    }
                    Some((id, parts))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Builds a descriptor from `diskutil info -plist` of a whole disk and its partitions.
pub(crate) fn descriptor(
    disk: &str,
    info: &Dictionary,
    parts: &[(String, Option<Dictionary>)],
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
    let removable = b(info, "Removable").unwrap_or(false)
        || b(info, "RemovableMedia").unwrap_or(false)
        || b(info, "Ejectable").unwrap_or(false) && bus != BusType::Virtual;
    let internal = b(info, "Internal").unwrap_or(false) && !virtual_disk;
    let ssd = b(info, "SolidState").unwrap_or(false);
    let size = u(info, "TotalSize")
        .or_else(|| u(info, "Size"))
        .unwrap_or(0);
    let partitions = parts
        .iter()
        .enumerate()
        .map(|(i, (id, pi))| {
            let pi = pi.as_ref();
            DevicePartition {
                id: id.clone(),
                path: Some(format!("/dev/r{id}")),
                index: u32::try_from(i + 1).unwrap_or(u32::MAX),
                offset_bytes: pi
                    .and_then(|d| u(d, "PartitionMapPartitionOffset"))
                    .unwrap_or(0),
                size_bytes: pi
                    .and_then(|d| u(d, "TotalSize").or_else(|| u(d, "Size")))
                    .unwrap_or(0),
                label: pi.and_then(|d| s(d, "VolumeName")).map(str::to_string),
                fs_type: pi
                    .and_then(|d| s(d, "FilesystemType").or_else(|| s(d, "Content")))
                    .map(str::to_string),
                mount_point: pi.and_then(|d| s(d, "MountPoint")).map(str::to_string),
            }
        })
        .collect();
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
            .unwrap_or(512),
        is_removable: removable,
        is_internal: internal,
        is_ssd: ssd,
        // macOS enables TRIM on internal Apple SSDs unconditionally; external SSDs only
        // with `trimforce`, whose state is not reported per disk.
        trim_likely: ssd && internal,
        bus_type: bus,
        partitions,
    }
}

/// The APFS physical stores (`disk0s2`) listed in a `diskutil info` dictionary.
fn physical_stores(info: &Dictionary) -> Vec<String> {
    info.get("APFSPhysicalStores")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_dictionary)
                .filter_map(|d| s(d, "APFSPhysicalStore").map(str::to_string))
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

    const LIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AllDisksAndPartitions</key><array>
 <dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk4</string>
  <key>Partitions</key><array>
   <dict><key>DeviceIdentifier</key><string>disk4s1</string><key>Size</key><integer>209715200</integer></dict>
   <dict><key>DeviceIdentifier</key><string>disk4s2</string><key>Size</key><integer>1000000000</integer></dict>
  </array><key>Size</key><integer>1000204886016</integer></dict>
 <dict><key>Content</key><string>EF57347C-0000-11AA-AA11-00306543ECAC</string><key>DeviceIdentifier</key><string>disk5</string>
  <key>APFSVolumes</key><array>
   <dict><key>DeviceIdentifier</key><string>disk5s1</string><key>Size</key><integer>1000000000</integer></dict>
  </array><key>Size</key><integer>1000000000</integer></dict>
</array></dict></plist>"#;

    const INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>BusProtocol</key><string>USB</string><key>DeviceBlockSize</key><integer>512</integer>
<key>Internal</key><false/><key>MediaName</key><string>Samsung PSSD T7</string>
<key>RemovableMedia</key><false/><key>Removable</key><false/><key>Ejectable</key><true/>
<key>SolidState</key><true/><key>TotalSize</key><integer>1000204886016</integer>
<key>VirtualOrPhysical</key><string>Physical</string>
</dict></plist>"#;

    const PART: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PartitionMapPartitionOffset</key><integer>209735680</integer>
<key>TotalSize</key><integer>1000000000</integer><key>VolumeName</key><string>T7</string>
<key>FilesystemType</key><string>apfs</string><key>MountPoint</key><string>/Volumes/T7</string>
</dict></plist>"#;

    #[test]
    fn parses_diskutil_plists() {
        let listing = parse_dict(LIST.as_bytes()).unwrap();
        let disks = whole_disks(&listing);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].0, "disk4");
        assert_eq!(disks[0].1, vec!["disk4s1", "disk4s2"]);
        assert_eq!(disks[1].0, "disk5");
        assert_eq!(disks[1].1, vec!["disk5s1"]);
        let info = parse_dict(INFO.as_bytes()).unwrap();
        let part = parse_dict(PART.as_bytes()).unwrap();
        let d = descriptor(
            "disk4",
            &info,
            &[("disk4s1".into(), None), ("disk4s2".into(), Some(part))],
        );
        assert_eq!(d.path, "/dev/rdisk4");
        assert_eq!(d.name, "Samsung PSSD T7");
        assert_eq!(d.bus_type, BusType::Usb);
        assert!(d.is_ssd && d.is_removable && !d.is_internal && !d.trim_likely);
        assert_eq!(d.partitions[1].offset_bytes, 209735680);
        assert_eq!(d.partitions[1].mount_point.as_deref(), Some("/Volumes/T7"));
        assert_eq!(d.partitions[1].fs_type.as_deref(), Some("apfs"));
    }
}
