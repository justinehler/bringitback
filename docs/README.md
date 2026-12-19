# BringItBack Documentation

Practical guides for recovering deleted files, lost partitions, encrypted volumes, software RAID arrays, and failing drives with BringItBack (desktop app and `bib` CLI).

## Start here

- [First steps after data loss](first-steps.md) — What to stop doing right away, SSD TRIM realities, and when to image a drive first.
- [Installing & permissions](install-and-permissions.md) — Installing on macOS, Windows, and Linux, granting read-only raw disk access, and setting up the `bib` CLI.
- [Quick start: recover deleted files](quick-start.md) — Standard end-to-end walkthrough from picking a drive to safe manifest-backed export.

## Scanning & recovery

- [Scan modes & sessions](scan-modes-and-sessions.md) — Quick, Deep, Full, and Carved modes, live streaming with auto-freeze, checkpoints/snapshots (incl. offline Windows VSS), Checkpoint Diff, full-decode verification, carved metadata auto-naming, and resuming `.bibscan` sessions.
- [Browsing, previews & timeline](browsing-previews-timeline.md) — Smart views, filters, Checkpoint Diff, the Timeline scrubber, inline previews (photos, camera RAWs, video thumbnails, archives, Office docs, SQLite deleted rows, nested disk images), media repair/video reassembly, and exact + perceptual deduplication.
- [Safe export, resume & Backup Diff](safe-export-and-backup-diff.md) — Same-device guard, conflict policies, SHA-256 verification manifests, resuming interrupted copies, and recovering only what's missing from an existing backup.
- [Virtual read-only mount](virtual-mount.md) — Browsing recovered files directly in Finder, Linux file managers, or Windows File Explorer via loopback NFSv3 (macOS/Linux) or driver-free loopback WebDAV (Windows, or any OS with `--webdav`).
- [Supported formats & custom carving](supported-formats.md) — All 20 filesystems (including NTFS WOF/VSS/ESD-USB/CHK, multi-device Btrfs/ZFS, and optical UDF/ISO 9660/Audio CD), VM differencing chains & encrypted disk images, encryption schemes, RAID layouts, 60+ built-in carved formats, and custom TOML carving rules.

## Damaged, encrypted & multi-disk drives

- [Failing drives & disk imaging](failing-drives-and-imaging.md) — 60-second pre-scan triage, S.M.A.R.T. checks, multi-pass `ddrescue`-style imaging with slow-read skipping and latency-cliff auto-pause, and mapfile-to-file health attribution & targeted sector retry.
- [Lost & formatted partitions](lost-partitions.md) — Primary/backup GPT, MBR/EBR, APM, Smart vs. Deep signature scanning, interrupted partition move/resize stitching, `ESD-USB` partial-overwrite reconstruction, and `chkdsk` `FOUND.000`/`.CHK` recovery.
- [Encrypted volumes](encrypted-volumes.md) — Read-only unlock for APFS & Core Storage FileVault, BitLocker (incl. interrupted conversion stitching), LUKS1/2, VeraCrypt/TrueCrypt, WD USB-bridge hardware encryption, encrypted DMG/`.sparsebundle`/QCOW2-LUKS images, and native ZFS/bcachefs.
- [Software RAID & multi-disk pools](raid-and-pools.md) — Probing, automated RAID parameter detection, and read-only assembly for Linux `mdadm`, full LVM2 (incl. thin/raid/snapshot/cache), AppleRAID & Core Storage (Fusion Drive / FileVault 2), Windows LDM & Storage Spaces, multi-device Btrfs, and multi-vdev ZFS pools.

## CLI & troubleshooting

- [CLI reference (`bib`)](cli.md) — All subcommands, flags, exit codes, `--json` automation, shell completions, and man pages.
- [Troubleshooting & FAQ](troubleshooting.md) — TRIM-zeroed SSDs, `SD_ERASE` & fake SD cards, OneDrive stubs, verification verdicts, permission denied errors, hardware-locked & WD-bridge drives, and exporting HTML recovery reports.
- [Architecture](architecture.md) — Workspace crate breakdown across block I/O, filesystems, carving, engine, CLI, and desktop UI.
