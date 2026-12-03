import type { Advisory, DeviceInfo, PartitionInfo } from "../types";

const GB = 1_000_000_000;
const TB = 1_000_000_000_000;

const TRIM_ADVISORY: Advisory = {
  code: "trim",
  level: "caution",
  title: "Deleted files on this SSD are usually unrecoverable",
  body:
    "This internal SSD has TRIM enabled. After a file is deleted, macOS tells the drive those blocks are free and the drive erases them in the background, often within minutes. BringItBack can still find files kept in APFS snapshots and recent checkpoints, and anything not yet erased. Stop using the Mac as much as possible until the scan finishes.",
};

const SYSTEM_ADVISORY: Advisory = {
  code: "systemVolume",
  level: "info",
  title: "Signed system volume",
  body: "This read-only volume holds macOS itself. Your own files live on the Data volume.",
};

const QUICK_FORMAT_ADVISORY: Advisory = {
  code: "quickFormatted",
  level: "info",
  title: "Card was formatted in camera on Nov 29",
  body:
    "A quick format only clears the file table; the photos themselves are usually still on the card. Run Deep Scan & Carve to find them, and don't take new pictures on this card until you're done.",
};

function part(p: Omit<PartitionInfo, "advisories" | "encryption"> & Partial<Pick<PartitionInfo, "advisories" | "encryption">>): PartitionInfo {
  return { advisories: [], encryption: null, ...p };
}

export function initialDevices(): DeviceInfo[] {
  return [
    {
      id: "dev-t7",
      name: "Samsung T7 Shield",
      model: "PSSD T7 Shield",
      vendor: "Samsung",
      serial: "S6SKNS0W412873J",
      node: "/dev/disk4",
      bus: "usb",
      media: "ssd",
      size: 2_000_398_934_016,
      sectorSize: 512,
      isInternal: false,
      isRemovable: true,
      isSystem: false,
      trim: { supported: true, enabled: false },
      advisories: [],
      partitions: [
        part({
          id: "t7-media",
          deviceId: "dev-t7",
          name: "Media Archive",
          node: "disk5s1",
          fs: "apfs",
          size: 2_000_189_177_856,
          used: 1_214_882_150_400,
          offset: 20_480 * 10,
          mountPoint: "/Volumes/Media Archive",
          containerId: "disk5",
        }),
        part({
          id: "t7-vault",
          deviceId: "dev-t7",
          name: "Encrypted Vault",
          node: "disk5s2",
          fs: "apfs",
          size: 2_000_189_177_856,
          used: 182_331_604_992,
          offset: 20_480 * 10,
          mountPoint: null,
          containerId: "disk5",
          encryption: { kind: "filevault", locked: true, accepts: ["password", "recoveryKey"], hint: "Usual vault passphrase" },
        }),
      ],
    },
    {
      id: "dev-sd",
      name: "SanDisk Extreme PRO",
      model: "SDXC UHS-I 128GB",
      vendor: "SanDisk",
      node: "/dev/disk6",
      bus: "sd",
      media: "flash",
      size: 127_865_454_592,
      sectorSize: 512,
      isInternal: false,
      isRemovable: true,
      isSystem: false,
      trim: { supported: false, enabled: false },
      advisories: [],
      partitions: [
        part({
          id: "sd-card",
          deviceId: "dev-sd",
          name: "Untitled",
          node: "disk6s1",
          fs: "exfat",
          size: 127_848_677_376,
          used: 412_090_368,
          offset: 4_194_304,
          mountPoint: "/Volumes/Untitled",
          advisories: [QUICK_FORMAT_ADVISORY],
        }),
      ],
    },
    {
      id: "dev-wd",
      name: "WD Elements",
      model: "WDBWLG0040HBK",
      vendor: "Western Digital",
      node: "/dev/disk7",
      bus: "usb",
      media: "hdd",
      size: 4_000_787_030_016,
      sectorSize: 4096,
      isInternal: false,
      isRemovable: true,
      isSystem: false,
      trim: { supported: false, enabled: false },
      advisories: [],
      partitions: [
        part({
          id: "wd-ntfs",
          deviceId: "dev-wd",
          name: "WD Backup",
          node: "disk7s1",
          fs: "ntfs",
          size: 2_400 * GB,
          used: 1_630 * GB,
          offset: 1_048_576,
          mountPoint: "/Volumes/WD Backup",
        }),
        part({
          id: "wd-ext4",
          deviceId: "dev-wd",
          name: "linux-home",
          node: "disk7s2",
          fs: "ext4",
          size: 1 * TB,
          used: 412 * GB,
          offset: 2_400 * GB + 1_048_576,
          mountPoint: null,
        }),
        part({
          id: "wd-btrfs",
          deviceId: "dev-wd",
          name: "snapshots",
          node: "disk7s3",
          fs: "btrfs",
          size: 600 * GB,
          used: 238 * GB,
          offset: 3_400 * GB + 1_048_576,
          mountPoint: null,
        }),
      ],
    },
    {
      id: "dev-internal",
      name: "Apple SSD AP1024Z",
      model: "AP1024Z",
      vendor: "Apple",
      node: "/dev/disk0",
      bus: "nvme",
      media: "ssd",
      size: 1_000_555_581_440,
      sectorSize: 4096,
      isInternal: true,
      isRemovable: false,
      isSystem: true,
      trim: { supported: true, enabled: true },
      advisories: [TRIM_ADVISORY],
      partitions: [
        part({
          id: "int-data",
          deviceId: "dev-internal",
          name: "Macintosh HD - Data",
          node: "disk3s5",
          fs: "apfs",
          size: 994_662_584_320,
          used: 611_870_412_800,
          offset: 524_288_000,
          mountPoint: "/System/Volumes/Data",
          containerId: "disk3",
          role: "Data",
          encryption: { kind: "filevault", locked: false, accepts: ["password", "recoveryKey"] },
        }),
        part({
          id: "int-system",
          deviceId: "dev-internal",
          name: "Macintosh HD",
          node: "disk3s1s1",
          fs: "apfs",
          size: 994_662_584_320,
          used: 11_200_000_000,
          offset: 524_288_000,
          mountPoint: "/",
          containerId: "disk3",
          role: "System",
          advisories: [SYSTEM_ADVISORY],
        }),
      ],
    },
  ];
}

export function imageDevice(path: string): DeviceInfo {
  const file = path.split(/[\\/]/).pop() ?? path;
  return {
    id: "img-macbook",
    name: file,
    model: "Disk image",
    vendor: "",
    node: path,
    bus: "image",
    media: "image",
    size: 251_000_193_024,
    sectorSize: 4096,
    isInternal: false,
    isRemovable: false,
    isSystem: false,
    trim: { supported: false, enabled: false },
    imagePath: path,
    advisories: [
      {
        code: "imageReadOnly",
        level: "info",
        title: "Opened read-only",
        body: "Scanning an image never changes the original drive. This is the safest way to work on a failing disk.",
      },
    ],
    partitions: [
      part({
        id: "img-data",
        deviceId: "img-macbook",
        name: "Macintosh HD - Data",
        node: "image s2",
        fs: "apfs",
        size: 250_685_575_168,
        used: 198_402_000_000,
        offset: 209_735_680,
        mountPoint: null,
        containerId: "img-c",
        role: "Data",
      }),
    ],
  };
}
