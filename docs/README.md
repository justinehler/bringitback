# BringItBack Documentation

Practical guides for recovering deleted files, lost partitions, encrypted volumes, software RAID arrays, and failing drives with BringItBack (desktop app and `bib` CLI).

## Start here

- [First steps after data loss](first-steps.md) — What to stop doing right away, SSD TRIM realities, and when to image a drive first.
- [Installing & permissions](install-and-permissions.md) — Installing on macOS, Windows, and Linux, granting read-only raw disk access, and setting up the `bib` CLI.
- [Quick start: recover deleted files](quick-start.md) — Standard end-to-end walkthrough from picking a drive to safe manifest-backed export.

## Scanning & recovery

- [Scan modes & sessions](scan-modes-and-sessions.md) — Quick, Deep, Full, and Carved modes, live streaming with auto-freeze, checkpoints/snapshots, and resuming `.bibscan` sessions.
- [Browsing, previews & timeline](browsing-previews-timeline.md) — Smart views, filters, the Timeline scrubber, inline previews (photos, camera RAWs, video thumbnails, archives, Office docs, SQLite deleted rows), and deduplication.
- [Safe export, resume & Backup Diff](safe-export-and-backup-diff.md) — Same-device guard, conflict policies, SHA-256 verification manifests, resuming interrupted copies, and recovering only what's missing from an existing backup.
- [Virtual read-only mount](virtual-mount.md) — Browsing recovered files in Finder or your Linux file manager over loopback NFSv3 without copying everything first.
- [Supported formats & custom carving](supported-formats.md) — All 20 filesystems (including optical UDF/ISO 9660/Audio CD), disk & optical image containers, encryption schemes, RAID layouts, 60+ built-in carved formats, and custom TOML carving rules.

## Damaged, encrypted & multi-disk drives

- [Failing drives & disk imaging](failing-drives-and-imaging.md) — S.M.A.R.T. health warnings and multi-pass `ddrescue`-style imaging with resumable mapfiles.
- [Lost & formatted partitions](lost-partitions.md) — Primary/backup GPT, MBR/EBR, APM, and Smart vs. Deep signature-based lost partition recovery.
- [Encrypted volumes](encrypted-volumes.md) — Read-only unlock for APFS FileVault, BitLocker, LUKS1/2, VeraCrypt/TrueCrypt, native ZFS, and native bcachefs.
- [Software RAID & multi-disk pools](raid-and-pools.md) — Probing and assembling Linux `mdadm` (including degraded parity rebuilds), LVM2, AppleRAID/Core Storage, Windows LDM/Storage Spaces, Btrfs multi-device, and ZFS pools.

## CLI & troubleshooting

- [CLI reference (`bib`)](cli.md) — All subcommands, flags, exit codes, `--json` automation, shell completions, and man pages.
- [Troubleshooting & FAQ](troubleshooting.md) — TRIM-zeroed files, health indicators, permission denied errors, hardware-locked drives, and exporting HTML recovery reports.
- [Architecture](architecture.md) — Workspace crate breakdown across block I/O, filesystems, carving, engine, CLI, and desktop UI.
