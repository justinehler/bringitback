---
title: "Software RAID & multi-disk pools"
category: "damaged-encrypted"
order: 4
summary: "How to probe and assemble Linux mdadm, LVM2, AppleRAID/Core Storage, Windows LDM/Storage Spaces, Btrfs multi-device, and ZFS multi-vdev pools read-only."
---

# Software RAID & multi-disk pools

When a RAID array or volume pool won't mount — because one disk failed, metadata got out of sync, or you pulled the drives out of a dead NAS — you don't have to rebuild the array live (which risks triggering a destructive resync). BringItBack probes member disks and reconstructs arrays **strictly read-only**.

If any member drive has bad sectors or S.M.A.R.T. warnings, image that drive first with `bib image` and pass the `.img` file instead of the failing disk.

## Supported RAID & pool layouts

| Stack | Supported layouts & capabilities |
| --- | --- |
| **Linux `mdadm`** | Linear, RAID 0, RAID 1, RAID 4, RAID 5, RAID 6, and RAID 10 (`n2`, `f2`, `o2` near/far/offset copies). Supports **degraded parity rebuilds** (1 missing disk on RAID 4/5; up to 2 missing disks on RAID 6). |
| **Linux LVM2** | Physical volumes (PVs), volume groups (VGs), and linear/striped logical volumes (LVs). |
| **Apple** | AppleRAID (concat, stripe, mirror) and Core Storage physical volumes. |
| **Windows** | Windows LDM (dynamic disks) and Storage Spaces pools. |
| **Btrfs multi-device** | Multi-disk Btrfs filesystems with single, DUP, RAID 0, RAID 1, RAID 10, RAID 5, and RAID 6 profiles (with parity fallback). |
| **ZFS multi-vdev** | Multi-vdev pools, mirrors, and RAID-Z layouts, plus vdev label fallback and uberblock `txg` time-travel. |

## Probing member disks

Start by probing your drives or disk images together. BringItBack inspects both the whole device and every partition on each disk to identify array members, UUIDs, stripe geometry, and missing slots.

```sh
bib raid probe disk1.img disk2.img disk3.img
bib raid probe /dev/sdb /dev/sdc /dev/sdd --json
```

In the desktop app, open **RAID & Multi-Disk Assembly**, add the member drives or images, and click **Probe**.

## Auto-assembling an array

Once `probe` recognizes the array, `bib raid assemble` reconstructs it read-only. Without `-o`, it inspects the assembled volume and shows the partitions and filesystems inside. With `-o`, it copies the reconstructed volume to a flat raw image (with optional `--mapfile` resume support) that you can then scan with `bib scan`.

```sh
# Inspect an auto-assembled array (e.g. a degraded 3-disk RAID 5 with 2 disks present)
bib raid assemble disk1.img disk2.img

# Export the reconstructed array to a raw image on another drive
bib raid assemble disk1.img disk2.img -o /Volumes/Backup/array.img --mapfile /Volumes/Backup/array.map

# Then scan the reconstructed image normally
bib scan /Volumes/Backup/array.img -m full -s /Volumes/Backup/array.bibscan
```

If probing found multiple arrays or logical volumes, select the one you want with `-v <name-or-number>` (from `bib raid probe`).

## Manual assembly (when metadata is wiped)

If the `mdadm` superblocks were overwritten but you know (or have deduced) the RAID parameters, pass `--level` to assemble manually without on-disk metadata. List disks in array order and use the literal word `missing` for an absent member:

```sh
bib raid assemble disk1.img missing disk3.img \
  --level raid5 \
  --chunk 512K \
  --layout left-symmetric \
  --data-offset 1M \
  -o /Volumes/Backup/rebuilt.img
```

Manual assembly flags:

- `--level`: `linear`, `raid0`, `raid1`, `raid4`, `raid5`, `raid6`, `raid10`
- `--chunk`: Stripe unit size (default `512K`)
- `--layout`: Parity layout for RAID 4/5/6 (`left-asymmetric`, `right-asymmetric`, `left-symmetric`, `right-symmetric`, `parity-first`, `parity-last`)
- `--raid10-layout`: RAID 10 copy layout (`n2`, `f2`, `o2`, etc.; default `n2`)
- `--data-offset`: Byte offset of array data on each member (default `0`)
- `--member-size`: Bytes of array data per member (default: full device)

## Btrfs and ZFS pools

Btrfs multi-device filesystems and ZFS multi-vdev pools manage their own block layout inside the filesystem driver rather than presenting a single flat block device like `mdadm`. BringItBack's `fs-btrfs` and `fs-zfs` drivers handle multi-device stripe/mirror/RAID-Z reads, backup roots, and snapshots directly — including native ZFS encryption when credentials are supplied.
