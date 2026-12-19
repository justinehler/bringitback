---
title: "First steps after data loss"
category: "start-here"
order: 1
summary: "What to do (and stop doing) right after you delete files, format a drive, or hear a disk start to fail."
---

# First steps after data loss

What you do in the first few minutes matters more than which recovery tool you pick. When a file is deleted, the operating system usually removes its directory entry and marks its space as free, while the actual data sits on disk until something else overwrites it.

## 1. Stop writing to the affected drive

Every write to that drive risks overwriting the exact blocks you want back.

- **External drive, SD card, or USB stick:** Unplug it or unmount it right away, and don't save anything new to it. If it's an SD card with a physical lock switch, flip it to read-only.
- **Your main OS drive:** Avoid installing software, downloading large files, emptying caches, or running system updates on that drive. If you can, install BringItBack on another machine, or boot from another drive and attach the affected disk externally.
- **Don't run disk repair tools first:** `fsck`, `chkdsk`, or Disk Utility First Aid can repair a live filesystem, but they rewrite metadata and often wipe out the deleted entries and journal records recovery depends on. Scan or image the drive first.

## 2. Never recover files back onto the same disk

BringItBack opens source drives strictly read-only, and it blocks exporting files back onto the same physical disk by default. Have a second drive ready — an external USB drive, a network share, or a different internal disk — with enough free space for what you plan to recover.

The same rule applies to `.bibscan` session files and disk images: save them on a different drive, not the one you're trying to recover from.

## 3. SSDs and TRIM: a quick reality check

On traditional spinning hard drives (HDDs) and most SD cards or USB flash drives, deleted data stays readable until new data overwrites those sectors.

On modern internal SSDs (and many USB-C NVMe enclosures), the operating system sends a **TRIM** (or **UNMAP**) command shortly after you empty the Trash or format the drive. Once the SSD processes TRIM, those blocks return zeros — no software tool can bring them back from the drive itself.

What still works on an SSD:

- **Snapshots and checkpoints:** APFS snapshots, Time Machine local snapshots, offline Windows VSS shadow copies, Btrfs snapshots, and ZFS snapshots/uberblocks keep older blocks pinned so TRIM doesn't touch them.
- **Deleted files before TRIM ran:** Sometimes TRIM is delayed, disabled (common on older USB bridges or certain external enclosures), or a file was only partially trimmed.
- **Backups and other copies:** Check cloud sync trash, Time Machine, or Volume Shadow Copies before assuming a file is gone.

BringItBack flags drives where TRIM is likely active and lets you verify deleted files during or after a scan so you can see right away whether a file is intact or zeroed.

## 4. When to image the drive first

If a drive shows any sign of hardware trouble, **do not run a normal scan directly on it**. Scanning jumps around the disk and can push a dying drive over the edge.

Image the drive first if you notice:

- Clicking, grinding, or repeated spin-up/spin-down noises
- Sudden slowdowns, freezes, or I/O errors in Finder, Explorer, or `dmesg`
- S.M.A.R.T. warnings (reallocated sectors, pending sectors, or offline uncorrectable counts)
- A drive that disconnects after a few minutes of reading

Use BringItBack's disk imager (or `bib image` with a resumable `--mapfile`) to copy healthy sectors first and work around bad areas safely, then scan the resulting `.img` file instead of the failing hardware. See [Failing drives & disk imaging](failing-drives-and-imaging.md) for the step-by-step workflow.

If the drive isn't recognized by the OS at all, makes loud mechanical noises, or has physical/water damage, power it down and consider a professional data recovery lab rather than retrying at home.

## Next steps

- Install BringItBack and grant read-only disk access: [Installing & permissions](install-and-permissions.md)
- Walk through your first scan and export: [Quick start: recover deleted files](quick-start.md)
