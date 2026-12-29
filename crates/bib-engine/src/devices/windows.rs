//! Windows drive enumeration through PowerShell storage cmdlets (`Get-Disk`,
//! `Get-PhysicalDisk`, `Get-Partition`, `Get-Volume`) emitting JSON.

use std::collections::HashMap;
use std::time::Duration;

use bib_io::{BusType, DeviceDescriptor, DevicePartition};
use serde_json::Value;

use crate::util::run_command;

const SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';\
[pscustomobject]@{\
disks=@(Get-Disk | Select-Object Number,FriendlyName,Size,BusType,LogicalSectorSize,IsBoot,IsSystem,Guid,Signature);\
physical=@(Get-PhysicalDisk | Select-Object DeviceId,MediaType,BusType);\
partitions=@(Get-Partition | Select-Object DiskNumber,PartitionNumber,Offset,Size,DriveLetter,Type,Guid);\
volumes=@(Get-Volume | Select-Object DriveLetter,FileSystemLabel,FileSystem);\
optical=@(Get-CimInstance Win32_CDROMDrive | Select-Object DeviceID,Drive,Name,Size,MediaLoaded,VolumeName)\
} | ConvertTo-Json -Depth 4 -Compress";

pub(crate) fn run_powershell(script: &str) -> Option<Vec<u8>> {
    run_command(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        Duration::from_secs(30),
    )
}

pub(crate) fn list() -> Vec<DeviceDescriptor> {
    run_powershell(SCRIPT)
        .map(|out| parse(&out))
        .unwrap_or_default()
}

/// `ConvertTo-Json` emits a bare object for one-element arrays.
fn items(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(o @ Value::Object(_)) => vec![o],
        _ => Vec::new(),
    }
}

fn num(v: &Value, k: &str) -> Option<u64> {
    let x = v.get(k)?;
    x.as_u64()
        .or_else(|| x.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
        .or_else(|| x.as_str()?.trim().parse().ok())
}

fn text<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "\u{0}")
}

/// Drive letter as emitted by `ConvertTo-Json` (a one-char string, `"\u0000"` for none,
/// or a UTF-16 code unit number on older PowerShell).
fn drive_letter(v: &Value) -> Option<char> {
    let x = v.get("DriveLetter")?;
    let c = match x {
        Value::String(s) => s.chars().next()?,
        Value::Number(n) => char::from_u32(u32::try_from(n.as_u64()?).ok()?)?,
        _ => return None,
    };
    c.is_ascii_alphabetic().then(|| c.to_ascii_uppercase())
}

/// `MSFT_Disk.BusType` as a number or a string.
fn bus(v: Option<&Value>) -> BusType {
    let Some(v) = v else {
        return BusType::Unknown;
    };
    if let Some(n) = v.as_u64() {
        return match n {
            1 => BusType::Scsi,
            2 | 3 => BusType::Ata,
            4 => BusType::FireWire,
            7 => BusType::Usb,
            10 => BusType::Sas,
            11 => BusType::Sata,
            12 => BusType::Sd,
            13 => BusType::Mmc,
            14..=16 => BusType::Virtual,
            17 => BusType::Nvme,
            _ => BusType::Unknown,
        };
    }
    match v.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("scsi") => BusType::Scsi,
        Some("atapi" | "ata") => BusType::Ata,
        Some("1394") => BusType::FireWire,
        Some("usb") => BusType::Usb,
        Some("sas") => BusType::Sas,
        Some("sata") => BusType::Sata,
        Some("sd") => BusType::Sd,
        Some("mmc") => BusType::Mmc,
        Some("virtual" | "file backed virtual" | "spaces") => BusType::Virtual,
        Some("nvme") => BusType::Nvme,
        _ => BusType::Unknown,
    }
}

/// `MSFT_PhysicalDisk.MediaType`: SSD (4) or SCM (5).
fn is_ssd_media(v: Option<&Value>) -> Option<bool> {
    let v = v?;
    if let Some(n) = v.as_u64() {
        return match n {
            3 => Some(false),
            4 | 5 => Some(true),
            _ => None,
        };
    }
    match v.as_str()?.to_ascii_uppercase().as_str() {
        "SSD" | "SCM" => Some(true),
        "HDD" => Some(false),
        _ => None,
    }
}

/// Parses the JSON document produced by [`SCRIPT`].
pub(crate) fn parse(json: &[u8]) -> Vec<DeviceDescriptor> {
    let Ok(root) = serde_json::from_slice::<Value>(json) else {
        return Vec::new();
    };
    let mut volumes: HashMap<char, (Option<String>, Option<String>)> = HashMap::new();
    for v in items(root.get("volumes")) {
        if let Some(l) = drive_letter(v) {
            volumes.insert(
                l,
                (
                    text(v, "FileSystemLabel").map(str::to_string),
                    text(v, "FileSystem").map(str::to_string),
                ),
            );
        }
    }
    let mut media: HashMap<u64, bool> = HashMap::new();
    for p in items(root.get("physical")) {
        if let (Some(id), Some(ssd)) = (num(p, "DeviceId"), is_ssd_media(p.get("MediaType"))) {
            media.insert(id, ssd);
        }
    }
    let mut parts: HashMap<u64, Vec<DevicePartition>> = HashMap::new();
    for p in items(root.get("partitions")) {
        let Some(disk) = num(p, "DiskNumber") else {
            continue;
        };
        let index = num(p, "PartitionNumber").unwrap_or(0);
        let letter = drive_letter(p);
        let vol = letter.and_then(|l| volumes.get(&l));
        let ptype = text(p, "Type");
        let is_system = letter.is_none()
            && ptype.is_some_and(|t| {
                let l = t.to_ascii_lowercase();
                l.contains("system")
                    || l.contains("reserved")
                    || l.contains("recovery")
                    || l.contains("efi")
            });
        parts.entry(disk).or_default().push(DevicePartition {
            id: format!("Disk {disk} Partition {index}"),
            path: letter.map(|l| format!("\\\\.\\{l}:")),
            index: u32::try_from(index).unwrap_or(0),
            offset_bytes: num(p, "Offset").unwrap_or(0),
            size_bytes: num(p, "Size").unwrap_or(0),
            used_bytes: None,
            label: vol.and_then(|v| v.0.clone()),
            fs_type: vol
                .and_then(|v| v.1.clone())
                .or_else(|| ptype.map(str::to_string)),
            mount_point: letter.map(|l| format!("{l}:\\")),
            is_system,
            is_encrypted: false,
            partition_uuid: text(p, "Guid")
                .map(|g| g.trim_matches(|c| c == '{' || c == '}').to_string())
                .filter(|g| !g.is_empty()),
            volume_uuid: None,
        });
    }
    let mut out: Vec<DeviceDescriptor> = items(root.get("disks"))
        .into_iter()
        .filter_map(|d| {
            let number = num(d, "Number")?;
            let bus = bus(d.get("BusType"));
            let removable = matches!(bus, BusType::Usb | BusType::Sd | BusType::Mmc);
            let ssd = media.get(&number).copied().unwrap_or(bus == BusType::Nvme);
            let mut partitions = parts.remove(&number).unwrap_or_default();
            partitions.sort_by_key(|p| p.index);
            let disk_uuid = text(d, "Guid")
                .map(|g| g.trim_matches(|c| c == '{' || c == '}').to_string())
                .filter(|g| !g.is_empty())
                .or_else(|| {
                    num(d, "Signature")
                        .filter(|&sig| sig != 0 && sig <= u64::from(u32::MAX))
                        .map(|sig| format!("{sig:08x}"))
                });
            Some(DeviceDescriptor {
                id: format!("PhysicalDrive{number}"),
                path: format!("\\\\.\\PhysicalDrive{number}"),
                name: text(d, "FriendlyName").unwrap_or("Disk").to_string(),
                size_bytes: num(d, "Size").unwrap_or(0),
                sector_size: num(d, "LogicalSectorSize")
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(512),
                is_removable: removable,
                is_internal: !removable && !matches!(bus, BusType::FireWire | BusType::Virtual),
                is_ssd: ssd,
                is_optical: false,
                // Windows sends TRIM to SATA/NVMe SSDs by default (DisableDeleteNotify=0).
                trim_likely: ssd && !matches!(bus, BusType::Usb | BusType::Virtual),
                bus_type: bus,
                disk_uuid,
                partitions,
            })
        })
        .collect();
    out.sort_by_key(|d| {
        d.id.strip_prefix("PhysicalDrive")
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(u64::MAX)
    });
    for (idx, o) in items(root.get("optical")).into_iter().enumerate() {
        let size_bytes = num(o, "Size").unwrap_or(0);
        let media_loaded = o
            .get("MediaLoaded")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !media_loaded && size_bytes == 0 {
            continue;
        }
        let path = text(o, "Drive")
            .and_then(|drive| {
                let bytes = drive.as_bytes();
                (bytes.len() == 2
                    && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                    && bytes.get(1) == Some(&b':'))
                .then(|| format!(r"\\.\{}", drive.to_ascii_uppercase()))
            })
            .unwrap_or_else(|| format!(r"\\.\CdRom{idx}"));
        let name = match (text(o, "Name"), text(o, "VolumeName")) {
            (Some(drive_name), Some(vol)) => format!("{drive_name} ({vol})"),
            (Some(drive_name), None) => drive_name.to_string(),
            (None, Some(vol)) => vol.to_string(),
            (None, None) => "Optical Drive".to_string(),
        };
        out.push(DeviceDescriptor {
            id: format!("cdrom{idx}"),
            path,
            name,
            size_bytes,
            sector_size: 2048,
            is_removable: true,
            is_internal: false,
            is_ssd: false,
            is_optical: true,
            trim_likely: false,
            bus_type: BusType::Unknown,
            disk_uuid: None,
            partitions: Vec::new(),
        });
    }
    out
}

/// The physical disk number holding drive `letter`, via `Get-Partition`.
pub(crate) fn disk_number_for_letter(letter: char) -> Option<u64> {
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let script = format!("(Get-Partition -DriveLetter {letter}).DiskNumber");
    let out = run_powershell(&script)?;
    String::from_utf8_lossy(&out).trim().parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_powershell_json() {
        let json = br#"{"disks":[{"Number":0,"FriendlyName":"Samsung SSD 980 PRO","Size":1000204886016,"BusType":17,"LogicalSectorSize":512,"IsBoot":true,"IsSystem":true},
            {"Number":1,"FriendlyName":"SanDisk Ultra","Size":62742792192,"BusType":"USB","LogicalSectorSize":512}],
            "physical":{"DeviceId":"0","MediaType":4,"BusType":17},
            "partitions":[{"DiskNumber":0,"PartitionNumber":2,"Offset":105906176,"Size":16777216,"DriveLetter":"\u0000","Type":"Reserved"},
                          {"DiskNumber":0,"PartitionNumber":3,"Offset":122683392,"Size":999000000000,"DriveLetter":"C","Type":"Basic"},
                          {"DiskNumber":1,"PartitionNumber":1,"Offset":1048576,"Size":62741741568,"DriveLetter":69,"Type":"IFS"}],
            "volumes":[{"DriveLetter":"C","FileSystemLabel":"Windows","FileSystem":"NTFS"},{"DriveLetter":"E","FileSystemLabel":"STICK","FileSystem":"exFAT"}]}"#;
        let d = parse(json);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].path, r"\\.\PhysicalDrive0");
        assert_eq!(d[0].bus_type, BusType::Nvme);
        assert!(d[0].is_ssd && d[0].trim_likely && d[0].is_internal);
        assert_eq!(d[0].partitions.len(), 2);
        assert_eq!(d[0].partitions[1].label.as_deref(), Some("Windows"));
        assert_eq!(d[0].partitions[1].mount_point.as_deref(), Some("C:\\"));
        assert_eq!(d[0].partitions[0].mount_point, None);
        assert_eq!(d[1].bus_type, BusType::Usb);
        assert!(d[1].is_removable && !d[1].is_internal && !d[1].trim_likely);
        assert_eq!(d[1].partitions[0].fs_type.as_deref(), Some("exFAT"));
    }

    #[test]
    fn parses_optical_cdrom_drives() {
        let json = br#"{
            "disks": [],
            "optical": [
                {"DeviceID": "SCSI\\CDROM0", "Drive": "D:", "Name": "HL-DT-ST BD-RE", "Size": 4700372992, "MediaLoaded": true, "VolumeName": "BACKUP_2009"},
                {"DeviceID": "SCSI\\CDROM1", "Drive": "E:", "Name": "Empty DVD", "Size": null, "MediaLoaded": false, "VolumeName": null},
                {"DeviceID": "SCSI\\CDROM2", "Drive": null, "Name": "USB CD-RW", "Size": 681574400, "MediaLoaded": true, "VolumeName": ""}
            ]
        }"#;
        let d = parse(json);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].id, "cdrom0");
        assert_eq!(d[0].path, r"\\.\D:");
        assert_eq!(d[0].name, "HL-DT-ST BD-RE (BACKUP_2009)");
        assert_eq!(d[0].size_bytes, 4_700_372_992);
        assert_eq!(d[0].sector_size, 2048);
        assert!(
            d[0].is_optical
                && d[0].is_removable
                && !d[0].is_internal
                && !d[0].is_ssd
                && !d[0].trim_likely
        );

        assert_eq!(d[1].id, "cdrom2");
        assert_eq!(d[1].path, r"\\.\CdRom2");
        assert_eq!(d[1].name, "USB CD-RW");
        assert_eq!(d[1].size_bytes, 681_574_400);
        assert!(d[1].is_optical);
    }
}
