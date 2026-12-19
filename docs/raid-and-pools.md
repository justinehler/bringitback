---
title: "Software RAID & multi-disk pools"
category: "damaged-encrypted"
order: 4
summary: "Probe, auto-detect wiped RAID geometry, and assemble mdadm, full LVM2, AppleRAID/Core Storage, Windows LDM/Storage Spaces, multi-device Btrfs, and multi-vdev ZFS pools read-only."
---

# Software RAID & multi-disk pools

When a RAID array or volume pool won't mount — because one disk failed, metadata got out of sync, or you pulled the drives out of a dead NAS — you don't have to rebuild the array live (which risks triggering a destructive resync). BringItBack probes member disks and reconstructs arrays **strictly read-only**.

If any member drive has bad sectors or S.M.A.R.T. warnings, image that drive first with `bib image` and pass the `.img` file instead of the failing disk.

## Supported RAID & pool layouts

| Stack | Supported layouts & capabilities |
| --- | --- |
| **Linux `mdadm`** | Linear, RAID 0, RAID 1, RAID 4, RAID 5, RAID 6, and RAID 10 (`n2`, `f2`, `o2` near/far/offset copies). Supports **degraded parity rebuilds** (1 missing disk on RAID 4/5; up to 2 missing disks on RAID 6) plus **automated RAID parameter detection** when superblocks are wiped. |
| **Linux LVM2** | Physical volumes (PVs), volume groups (VGs), and full LV segment support: `linear`, `striped`, `zero`, `thin-pool` / `thin` (via kernel `dm-thin` superblock and two-level `dm-btree`, including thin snapshots and external origins), `raid0`/`raid1`/`raid4`/`raid5`/`raid6`/`raid10`, `mirror`, `snapshot` (classic `dm-snap` persistent COW exception store), and `cache` (origin LV with writeback dirty-block warning). |
| **Apple** | AppleRAID (concat, stripe, mirror) and **auto-assembled Core Storage** (single-PV volumes, 2-disk Fusion Drives, and **HFS+ FileVault 2** unlock via passphrase or Personal Recovery Key). |
| **Windows** | Windows LDM (dynamic disks) and **auto-assembled Storage Spaces** (`SPACEDB` / `SDBC` / `SDBB`: Simple, 2/3-way Mirror with failover, Single Parity XOR, Dual Parity GF(2^8) P+Q reconstruction, and thin-provisioned sparse slabs). |
| **Btrfs multi-device** | Multi-disk Btrfs pools across `SINGLE`, `DUP`, `RAID0`, `RAID1`, `RAID1C3`, `RAID1C4`, `RAID10`, `RAID5` (P-parity), and `RAID6` (GF(2^8) Reed-Solomon P+Q reconstruction), with `CSUM_TREE` checksum-verified failover and silent-bitrot healing. |
| **ZFS multi-vdev** | Multi-vdev and multi-disk ZFS pools across stripe (`disk`), `mirror`, and `RAID-Z1` / `RAID-Z2` / `RAID-Z3` with OpenZFS GF(2^8) Reed-Solomon degraded reconstruction and combinatorial silent-bitrot healing, plus vdev label fallback, uberblock `txg` time-travel, snapshots, and native encryption. |

## Probing member disks

Start by probing your drives or disk images together. BringItBack inspects both the whole device and every partition on each disk to identify array members, UUIDs, stripe geometry, and missing slots.

```sh
bib raid probe disk1.img disk2.img disk3.img
bib raid probe /dev/sdb /dev/sdc /dev/sdd --json
```

In the desktop app, open **RAID & Multi-Disk Assembly**, add the member drives or images, and click **Probe**.

## Auto-assembling an array

Once `probe` recognizes the array (including `mdadm`, LVM2, AppleRAID, Core Storage / Fusion Drive, Windows LDM, and Storage Spaces), `bib raid assemble` reconstructs it read-only. Without `-o`, it inspects the assembled volume and shows the partitions and filesystems inside. With `-o`, it copies the reconstructed volume to a flat raw image (with optional `--mapfile` resume support) that you can then scan with `bib scan`.

```sh
# Inspect an auto-assembled array (e.g. a degraded 3-disk RAID 5 with 2 disks present)
bib raid assemble disk1.img disk2.img

# Export the reconstructed array to a raw image on another drive
bib raid assemble disk1.img disk2.img -o /Volumes/Backup/array.img --mapfile /Volumes/Backup/array.map

# Unlock an encrypted Apple Core Storage (HFS+ FileVault 2) volume or Fusion Drive
bib raid assemble ssd.img hdd.img --ask-password -o /Volumes/Backup/fusion.img
bib raid assemble cs_pv.img --recovery-key "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"

# Then scan the reconstructed image normally
bib scan /Volumes/Backup/array.img -m full -s /Volumes/Backup/array.bibscan
```

If probing found multiple arrays or logical volumes, select the one you want with `-v <name-or-number>` (from `bib raid probe`). For encrypted Core Storage volumes, pass credentials with `--password-file`, `--ask-password`, `BIB_PASSWORD`, or `--recovery-key` / `BIB_RECOVERY_KEY`.

## Automated RAID Parameter Finder (wiped superblocks)

When on-disk RAID metadata (`mdadm`, hardware RAID controller tables, NAS headers) has been wiped or overwritten, you don't have to guess chunk sizes and disk permutations by hand. BringItBack's **Automated RAID Parameter Finder** solves for RAID level, parity/copy layout, stripe size, data offset, and member disk order using parity/syndrome filtering (XOR for RAID 5, GF(2^8) Reed-Solomon P+Q for RAID 6, mirror matching for RAID 10), partition/filesystem signature verification, and cross-stripe byte-continuity scoring.

```sh
# Rank candidate RAID geometries for disks whose superblocks are missing
bib raid detect disk0.img disk1.img disk2.img
bib raid detect disk0.img disk1.img disk2.img --max-results 5 --json
```

In the desktop app, open **RAID & Multi-Disk Assembly**, add the member drives or images, and click **Auto-Detect Parameters** to populate the RAID Builder with the highest-scoring candidate.

## Manual assembly

Once `bib raid detect` identifies the geometry — or if you already know the exact parameters — pass `--level` to assemble manually without on-disk metadata. List disks in array order and use the literal word `missing` for an absent member:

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

## Multi-device Btrfs and ZFS pools

Btrfs multi-device filesystems and ZFS multi-vdev pools manage their own block allocation and checksum trees inside the filesystem driver rather than exposing a single flat block device like `mdadm`. Pass the first pool member as the primary source and attach the remaining drives or images with repeatable `--pool` flags (or select multiple members together in the desktop app):

```sh
# Scan a 3-disk ZFS RAID-Z1 pool (or 2 surviving disks of a degraded pool)
bib scan disk1.img --pool disk2.img --pool disk3.img -m deep -s /Volumes/Backup/zfs.bibscan

# Scan a multi-device Btrfs RAID5/RAID6 pool with automatic parity & CSUM_TREE healing
bib scan btrfs1.img --pool btrfs2.img --pool btrfs3.img --pool btrfs4.img -m full -s /Volumes/Backup/btrfs.bibscan
```

Both drivers verify block checksums during reads, automatically fail over to mirror copies or reconstruct damaged/missing stripes via parity (RAID-Z1/Z2/Z3 on ZFS; RAID5/RAID6 on Btrfs), and support snapshots, historical roots/uberblocks, and native ZFS encryption.
