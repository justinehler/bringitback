//! Linux drive enumeration from sysfs (`/sys/block`), enriched by `lsblk -J -b`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bib_io::{BusType, DeviceDescriptor, DevicePartition};
use serde_json::Value;

use crate::util::run_command;

/// Optional per-device details from `lsblk`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LsblkInfo {
    pub label: Option<String>,
    pub fs_type: Option<String>,
    pub model: Option<String>,
    pub tran: Option<String>,
    pub mount_point: Option<String>,
    pub ptuuid: Option<String>,
    pub partuuid: Option<String>,
    pub uuid: Option<String>,
}

pub(crate) fn list() -> Vec<DeviceDescriptor> {
    let lsblk = run_command(
        "lsblk",
        &[
            "-J",
            "-b",
            "-o",
            "NAME,LABEL,FSTYPE,MODEL,TRAN,MOUNTPOINT,PTUUID,PARTUUID,UUID",
        ],
        Duration::from_secs(10),
    )
    .map(|out| parse_lsblk(&out))
    .unwrap_or_default();
    let mounts = std::fs::read_to_string("/proc/self/mounts")
        .map(|s| parse_mounts(&s))
        .unwrap_or_default();
    list_from_sysfs(Path::new("/sys/block"), Path::new("/dev"), &mounts, &lsblk)
}

fn read_trimmed(path: &Path) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

fn read_u64(path: &Path) -> Option<u64> {
    read_trimmed(path)?.parse().ok()
}

/// Builds descriptors from a sysfs `block` directory (`/sys/block`, or a fake tree in
/// tests). Device nodes are reported under `dev_dir`.
pub(crate) fn list_from_sysfs(
    sys_block: &Path,
    dev_dir: &Path,
    mounts: &HashMap<String, String>,
    lsblk: &HashMap<String, LsblkInfo>,
) -> Vec<DeviceDescriptor> {
    let Ok(rd) = std::fs::read_dir(sys_block) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        // Loop devices are disk images (snap packages, mounted .img files): open the
        // image file directly instead.
        if ["ram", "zram", "fd", "nbd", "loop"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let dir = sys_block.join(&name);
        let sectors = read_u64(&dir.join("size")).unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let info = lsblk.get(&name).cloned().unwrap_or_default();
        let real = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        let bus = bus_type(&name, &real, &dir, info.tran.as_deref());
        let is_optical = name.starts_with("sr") || read_u64(&dir.join("device/type")) == Some(5);
        // Many Linux kernels/drives report sentinel sizes for empty optical trays
        // (0x1fffff = 2_097_151 sectors ~= 1 GiB, or <= 4 sectors such as 2 sectors = 1 KiB).
        if is_optical && (sectors <= 4 || sectors == 2_097_151) {
            continue;
        }
        let removable = is_optical
            || read_u64(&dir.join("removable")) == Some(1)
            || matches!(bus, BusType::Usb | BusType::Sd);
        let rotational = read_u64(&dir.join("queue/rotational")) == Some(1);
        let discard = read_u64(&dir.join("queue/discard_max_bytes")).unwrap_or(0) > 0;
        let is_ssd = !is_optical && !rotational && !matches!(bus, BusType::Virtual);
        let model = read_trimmed(&dir.join("device/model")).or(info.model.clone());
        let partitions = partitions(&dir, &name, dev_dir, mounts, lsblk);
        let dev_path = join_linux_dev(dev_dir, &name);
        let sector_size = read_u64(&dir.join("queue/logical_block_size"))
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(if is_optical { 2048 } else { 512 });
        out.push(DeviceDescriptor {
            id: name.clone(),
            path: dev_path,
            name: model.unwrap_or_else(|| name.clone()),
            size_bytes: sectors.saturating_mul(512),
            sector_size,
            is_removable: removable,
            is_internal: !removable
                && !matches!(
                    bus,
                    BusType::Usb | BusType::Thunderbolt | BusType::FireWire | BusType::Virtual
                ),
            is_ssd,
            is_optical,
            trim_likely: !is_optical && is_ssd && discard,
            bus_type: bus,
            disk_uuid: info.ptuuid,
            partitions,
        });
    }
    out
}

fn join_linux_dev(dev_dir: &Path, name: &str) -> String {
    let base = dev_dir.to_string_lossy();
    let base = base.trim_end_matches(['/', '\\']);
    if base.is_empty() {
        format!("/{name}")
    } else {
        format!("{base}/{name}")
    }
}

fn partitions(
    dir: &Path,
    disk: &str,
    dev_dir: &Path,
    mounts: &HashMap<String, String>,
    lsblk: &HashMap<String, LsblkInfo>,
) -> Vec<DevicePartition> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut parts: Vec<DevicePartition> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let sub = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with(disk) {
                return None;
            }
            let index = u32::try_from(read_u64(&sub.join("partition"))?).ok()?;
            let info = lsblk.get(&name).cloned().unwrap_or_default();
            let path = join_linux_dev(dev_dir, &name);
            let mount_point = mounts.get(&path).cloned().or(info.mount_point);
            let is_system = mount_point
                .as_deref()
                .is_some_and(|m| m == "/boot/efi" || m == "/efi" || m == "/boot")
                || info
                    .fs_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("swap"));
            let is_encrypted = info
                .fs_type
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains("luks"));
            Some(DevicePartition {
                id: name,
                index,
                offset_bytes: read_u64(&sub.join("start"))
                    .unwrap_or(0)
                    .saturating_mul(512),
                size_bytes: read_u64(&sub.join("size")).unwrap_or(0).saturating_mul(512),
                used_bytes: None,
                label: info.label,
                fs_type: info.fs_type,
                mount_point,
                path: Some(path),
                is_system,
                is_encrypted,
                partition_uuid: info.partuuid,
                volume_uuid: info.uuid,
            })
        })
        .collect();
    parts.sort_by_key(|p| p.index);
    parts
}

fn bus_type(name: &str, real: &Path, dir: &Path, tran: Option<&str>) -> BusType {
    match tran.map(str::to_ascii_lowercase).as_deref() {
        Some("usb") => return BusType::Usb,
        Some("nvme") => return BusType::Nvme,
        Some("sata") => return BusType::Sata,
        Some("ata") => return BusType::Ata,
        Some("sas") => return BusType::Sas,
        Some("ieee1394") => return BusType::FireWire,
        Some("mmc") => {}
        _ => {}
    }
    let p = real.to_string_lossy();
    if p.contains("/usb") {
        BusType::Usb
    } else if p.contains("thunderbolt") {
        BusType::Thunderbolt
    } else if name.starts_with("nvme") {
        BusType::Nvme
    } else if name.starts_with("mmcblk") {
        match read_trimmed(&dir.join("device/type")).as_deref() {
            Some("SD") => BusType::Sd,
            _ => BusType::Mmc,
        }
    } else if p.contains("/virtual/")
        || name.starts_with("loop")
        || name.starts_with("dm-")
        || name.starts_with("md")
        || p.contains("virtio")
    {
        BusType::Virtual
    } else if p.contains("/ata") {
        BusType::Sata
    } else if p.contains("firewire") || p.contains("ieee1394") {
        BusType::FireWire
    } else if p.contains("/sas") || p.contains("end_device") {
        BusType::Sas
    } else if p.contains("/host") {
        BusType::Scsi
    } else {
        BusType::Unknown
    }
}

/// Parses `lsblk -J` output into a name → info map (children included).
pub(crate) fn parse_lsblk(json: &[u8]) -> HashMap<String, LsblkInfo> {
    let mut out = HashMap::new();
    let Ok(v) = serde_json::from_slice::<Value>(json) else {
        return out;
    };
    let mut stack: Vec<&Value> = v
        .get("blockdevices")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let mut guard = 0usize;
    while let Some(d) = stack.pop() {
        guard += 1;
        if guard > 100_000 {
            break;
        }
        let s = |k: &str| {
            d.get(k)
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let mount_point = s("mountpoint").or_else(|| {
            d.get("mountpoints")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().find_map(Value::as_str))
                .map(str::to_string)
        });
        if let Some(name) = s("name") {
            out.insert(
                name,
                LsblkInfo {
                    label: s("label"),
                    fs_type: s("fstype"),
                    model: s("model"),
                    tran: s("tran"),
                    mount_point,
                    ptuuid: s("ptuuid"),
                    partuuid: s("partuuid"),
                    uuid: s("uuid"),
                },
            );
        }
        if let Some(children) = d.get("children").and_then(Value::as_array) {
            stack.extend(children.iter());
        }
    }
    out
}

/// Parses `/proc/self/mounts` into a device path → first mount point map.
pub(crate) fn parse_mounts(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(dev), Some(mp)) = (it.next(), it.next()) else {
            continue;
        };
        if dev.starts_with('/') {
            out.entry(unescape_mount(dev))
                .or_insert_with(|| unescape_mount(mp));
        }
    }
    out
}

/// Mount points longest-first: `(mount point, source device)`, from `/proc/self/mounts`.
pub(crate) fn mount_table(text: &str) -> Vec<(PathBuf, String)> {
    let mut v: Vec<(PathBuf, String)> = text
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let dev = unescape_mount(it.next()?);
            let mp = PathBuf::from(unescape_mount(it.next()?));
            Some((mp, dev))
        })
        .collect();
    // Later mounts shadow earlier ones at the same point; keep the last.
    v.reverse();
    v.sort_by_key(|(mp, _)| std::cmp::Reverse(mp.components().count()));
    v
}

/// Like [`mount_table`], with each mount's filesystem type: `(mount point, source,
/// fstype)`, longest mount point first.
pub(crate) fn mount_table_with_types(text: &str) -> Vec<(PathBuf, String, String)> {
    let mut v: Vec<(PathBuf, String, String)> = text
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let dev = unescape_mount(it.next()?);
            let mp = PathBuf::from(unescape_mount(it.next()?));
            let fstype = it.next().unwrap_or_default().to_string();
            Some((mp, dev, fstype))
        })
        .collect();
    v.reverse();
    v.sort_by_key(|(mp, _, _)| std::cmp::Reverse(mp.components().count()));
    v
}

/// Decodes the octal escapes (`\040` for space) used in `/proc/mounts`.
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            if let Some(oct) = b.get(i + 1..i + 4) {
                if oct.iter().all(|d| (b'0'..=b'7').contains(d)) {
                    let v = oct
                        .iter()
                        .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
                    if let Ok(byte) = u8::try_from(v) {
                        out.push(byte);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Linux `dev_t` → (major, minor), glibc encoding.
pub(crate) fn split_dev(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// The whole-disk sysfs directories backing block device `major:minor`, following
/// partitions up to their disk, device-mapper / md devices down to their members, loop
/// devices to the disks of the filesystem holding their backing file, and members of a
/// multi-device btrfs filesystem to every other member.
///
/// Returns an empty list when any part of the chain cannot be resolved (a loop device
/// whose backing file is gone, for instance): callers must then refuse rather than
/// guess.
pub(crate) fn backing_disks(sys_dev_block: &Path, major: u64, minor: u64) -> Vec<PathBuf> {
    // `/sys/dev/block` -> `/sys/fs/btrfs`.
    let sys_fs_btrfs = sys_dev_block
        .parent()
        .and_then(Path::parent)
        .map(|sys| sys.join("fs/btrfs"))
        .unwrap_or_else(|| PathBuf::from("/sys/fs/btrfs"));
    backing_disks_with(sys_dev_block, &sys_fs_btrfs, major, minor, &|file| {
        host_block_devices(sys_dev_block, file)
    })
}

/// Resolves the `major:minor` of the block devices holding a file.
pub(crate) type HostDevicesFn<'a> = &'a dyn Fn(&Path) -> Option<Vec<(u64, u64)>>;

/// [`backing_disks`] with the btrfs sysfs folder and the resolver of the block devices
/// holding a (loop backing) file supplied by the caller.
pub(crate) fn backing_disks_with(
    sys_dev_block: &Path,
    sys_fs_btrfs: &Path,
    major: u64,
    minor: u64,
    host_devices: HostDevicesFn<'_>,
) -> Vec<PathBuf> {
    let Ok(start) = std::fs::canonicalize(sys_dev_block.join(format!("{major}:{minor}"))) else {
        return Vec::new();
    };
    let btrfs = btrfs_members(sys_fs_btrfs);
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut stack = vec![start];
    let mut guard = 0usize;
    while let Some(dir) = stack.pop() {
        guard += 1;
        if guard > 1024 {
            break;
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        // Every member of a multi-device btrfs filesystem holds part of it.
        if let Some(members) = btrfs.get(&dir) {
            stack.extend(members.iter().filter(|m| **m != dir).cloned());
        }
        let disk = if dir.join("partition").exists() {
            dir.parent().map(Path::to_path_buf).unwrap_or(dir.clone())
        } else {
            dir.clone()
        };
        if let Ok(text) = std::fs::read_to_string(disk.join("loop/backing_file")) {
            let file = text.trim_end_matches('\n');
            if file.is_empty() || file.ends_with(" (deleted)") {
                return Vec::new();
            }
            let Some(devs) = host_devices(Path::new(file)) else {
                return Vec::new();
            };
            let mut resolved = false;
            for (maj, min) in devs {
                if let Ok(d) = std::fs::canonicalize(sys_dev_block.join(format!("{maj}:{min}"))) {
                    stack.push(d);
                    resolved = true;
                }
            }
            if !resolved {
                return Vec::new();
            }
            continue;
        }
        let slaves: Vec<PathBuf> = std::fs::read_dir(disk.join("slaves"))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| std::fs::canonicalize(e.path()).ok())
                    .collect()
            })
            .unwrap_or_default();
        if slaves.is_empty() {
            if !out.contains(&disk) {
                out.push(disk);
            }
        } else {
            stack.extend(slaves);
        }
    }
    out
}

/// Member block devices (canonical sysfs folders) of each btrfs filesystem, keyed by
/// each member: `/sys/fs/btrfs/<fsid>/devices/<name>` links to the member's folder.
fn btrfs_members(sys_fs_btrfs: &Path) -> HashMap<PathBuf, Vec<PathBuf>> {
    let mut map = HashMap::new();
    let Ok(fss) = std::fs::read_dir(sys_fs_btrfs) else {
        return map;
    };
    for fs in fss.filter_map(|e| e.ok()) {
        let Ok(devs) = std::fs::read_dir(fs.path().join("devices")) else {
            continue;
        };
        let members: Vec<PathBuf> = devs
            .filter_map(|e| e.ok())
            .filter_map(|e| std::fs::canonicalize(e.path()).ok())
            .collect();
        if members.len() > 1 {
            for m in &members {
                map.insert(m.clone(), members.clone());
            }
        }
    }
    map
}

/// `major:minor` of the block device(s) holding `file`. Filesystems with an anonymous
/// device number (btrfs, for instance) are resolved through the mount table; their
/// other members are found by [`backing_disks_with`].
#[cfg(unix)]
fn host_block_devices(sys_dev_block: &Path, file: &Path) -> Option<Vec<(u64, u64)>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::metadata(file).ok()?;
    let (maj, min) = split_dev(m.dev());
    if sys_dev_block.join(format!("{maj}:{min}")).exists() {
        return Some(vec![(maj, min)]);
    }
    let canon = std::fs::canonicalize(file).ok()?;
    let mounts = std::fs::read_to_string("/proc/self/mounts").ok()?;
    let table = mount_table(&mounts);
    let (_, src) = table.iter().find(|(mp, _)| canon.starts_with(mp))?;
    if !src.starts_with("/dev/") {
        return None;
    }
    let sm = std::fs::metadata(src).ok()?;
    if !sm.file_type().is_block_device() {
        return None;
    }
    Some(vec![split_dev(sm.rdev())])
}

#[cfg(not(unix))]
fn host_block_devices(_sys_dev_block: &Path, _file: &Path) -> Option<Vec<(u64, u64)>> {
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn write(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    #[test]
    fn sysfs_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = tmp.path().join("block");
        let sda = sb.join("sda");
        write(&sda.join("size"), "1000215216\n");
        write(&sda.join("removable"), "0\n");
        write(&sda.join("queue/rotational"), "0\n");
        write(&sda.join("queue/discard_max_bytes"), "2147450880\n");
        write(&sda.join("queue/logical_block_size"), "512\n");
        write(&sda.join("device/model"), "Samsung SSD 870  \n");
        write(&sda.join("sda1/partition"), "1\n");
        write(&sda.join("sda1/start"), "2048\n");
        write(&sda.join("sda1/size"), "1048576\n");
        write(&sda.join("sda2/partition"), "2\n");
        write(&sda.join("sda2/start"), "1050624\n");
        write(&sda.join("sda2/size"), "999164592\n");
        let usb = sb.join("sdb");
        write(&usb.join("size"), "60437492\n");
        write(&usb.join("removable"), "1\n");
        write(&usb.join("queue/rotational"), "1\n");
        write(&sb.join("loop0/size"), "0\n");
        write(&sb.join("zram0/size"), "100\n");
        let mounts =
            parse_mounts("/dev/sda2 /mnt/my\\040data ext4 rw 0 0\nproc /proc proc rw 0 0\n");
        let lsblk = parse_lsblk(
            br#"{"blockdevices":[{"name":"sdb","label":null,"fstype":null,"model":"Flash","tran":"usb","mountpoint":null,
                 "children":[{"name":"sdb1","label":"STICK","fstype":"vfat","model":null,"tran":null,"mountpoints":["/media/stick"]}]}]}"#,
        );
        let devs = list_from_sysfs(&sb, Path::new("/dev"), &mounts, &lsblk);
        assert_eq!(devs.len(), 2);
        let a = &devs[0];
        assert_eq!(a.path, "/dev/sda");
        assert_eq!(a.name, "Samsung SSD 870");
        assert_eq!(a.size_bytes, 1000215216 * 512);
        assert!(a.is_ssd && a.trim_likely && a.is_internal && !a.is_removable);
        assert_eq!(a.partitions.len(), 2);
        assert_eq!(a.partitions[1].offset_bytes, 1050624 * 512);
        assert_eq!(a.partitions[1].mount_point.as_deref(), Some("/mnt/my data"));
        let b = &devs[1];
        assert_eq!(b.bus_type, BusType::Usb);
        assert!(b.is_removable && !b.is_internal && !b.is_ssd && !b.trim_likely);
        assert_eq!(b.name, "Flash");
        assert_eq!(lsblk["sdb1"].mount_point.as_deref(), Some("/media/stick"));
    }

    #[cfg(unix)]
    #[test]
    fn backing_disks_follow_loop_files_and_btrfs_members() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let block = tmp.path().join("devices/block");
        let dev_block = tmp.path().join("dev/block");
        let btrfs = tmp.path().join("fs/btrfs");
        write(&block.join("sda/sda1/partition"), "1\n");
        write(&block.join("sdb/sdb1/partition"), "1\n");
        write(&block.join("sdc/size"), "1\n");
        write(&block.join("loop0/loop/backing_file"), "/images/disk.img\n");
        write(
            &block.join("loop1/loop/backing_file"),
            "/gone.img (deleted)\n",
        );
        std::fs::create_dir_all(&dev_block).unwrap();
        for (num, target) in [
            ("8:1", "sda/sda1"),
            ("8:17", "sdb/sdb1"),
            ("8:32", "sdc"),
            ("7:0", "loop0"),
            ("7:1", "loop1"),
        ] {
            symlink(block.join(target), dev_block.join(num)).unwrap();
        }
        std::fs::create_dir_all(btrfs.join("f00d/devices")).unwrap();
        symlink(block.join("sda/sda1"), btrfs.join("f00d/devices/sda1")).unwrap();
        symlink(block.join("sdb/sdb1"), btrfs.join("f00d/devices/sdb1")).unwrap();

        let canon = |p: &str| std::fs::canonicalize(block.join(p)).unwrap();
        let hosts = |f: &Path| (f == Path::new("/images/disk.img")).then(|| vec![(8, 32)]);
        let sorted = |mut v: Vec<PathBuf>| {
            v.sort();
            v
        };
        // A plain disk.
        assert_eq!(
            backing_disks_with(&dev_block, &btrfs, 8, 32, &hosts),
            vec![canon("sdc")]
        );
        // A btrfs member resolves to every member's disk.
        assert_eq!(
            sorted(backing_disks_with(&dev_block, &btrfs, 8, 1, &hosts)),
            sorted(vec![canon("sda"), canon("sdb")])
        );
        // A loop device resolves to the disk holding its backing file...
        assert_eq!(
            backing_disks_with(&dev_block, &btrfs, 7, 0, &hosts),
            vec![canon("sdc")]
        );
        // ...and is unresolvable (empty: callers refuse) when the file is gone.
        assert!(backing_disks_with(&dev_block, &btrfs, 7, 1, &hosts).is_empty());
        let none = |_: &Path| None;
        assert!(backing_disks_with(&dev_block, &btrfs, 7, 0, &none).is_empty());
    }

    #[test]
    fn sysfs_optical_drives_skip_empty_trays() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = tmp.path().join("block");
        // Loaded optical disc on sr0 without queue/logical_block_size (defaults to 2048).
        let sr0 = sb.join("sr0");
        write(&sr0.join("size"), "1433600\n");
        write(&sr0.join("removable"), "1\n");
        write(&sr0.join("queue/rotational"), "0\n");
        write(&sr0.join("queue/discard_max_bytes"), "4096\n");
        write(&sr0.join("device/type"), "5\n");
        write(&sr0.join("device/model"), "HL-DT-ST DVDRAM  \n");
        // Empty optical trays must be skipped:
        // - sr1: kernel sentinel 0x1fffff (2_097_151 sectors ~= 1 GiB)
        // - sr2: small sentinel <= 4 sectors (2 sectors = 1 KiB)
        // - sr3: 0 sectors
        for (name, sectors) in [("sr1", "2097151\n"), ("sr2", "2\n"), ("sr3", "0\n")] {
            let sr = sb.join(name);
            write(&sr.join("size"), sectors);
            write(&sr.join("removable"), "1\n");
            write(&sr.join("device/type"), "5\n");
            write(&sr.join("device/model"), "Empty DVD Drive\n");
        }

        let devs = list_from_sysfs(&sb, Path::new("/dev"), &HashMap::new(), &HashMap::new());
        assert_eq!(devs.len(), 1);
        let d = &devs[0];
        assert_eq!(d.id, "sr0");
        assert_eq!(d.path, "/dev/sr0");
        assert_eq!(d.name, "HL-DT-ST DVDRAM");
        assert_eq!(d.size_bytes, 1_433_600 * 512);
        assert_eq!(d.sector_size, 2048);
        assert!(d.is_optical);
        assert!(d.is_removable);
        assert!(!d.is_internal);
        assert!(!d.is_ssd);
        assert!(!d.trim_likely);
    }

    #[test]
    fn dev_numbers_and_mount_table() {
        assert_eq!(split_dev((8 << 8) | 2), (8, 2));
        assert_eq!(split_dev((259 << 8) | 5), (259, 5));
        let t = mount_table("/dev/sda2 / ext4 rw 0 0\n/dev/sdb1 /media/a vfat rw 0 0\n");
        assert_eq!(t[0].0, PathBuf::from("/media/a"));
        assert_eq!(t[1].1, "/dev/sda2");
    }
}
