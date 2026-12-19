---
title: "CLI reference (bib)"
category: "cli-troubleshooting"
order: 1
summary: "Complete reference for the bib command-line tool: subcommands, flags, exit codes, JSON automation, and shell completions."
---

# BringItBack CLI (`bib`) Reference

`bib` is BringItBack's strictly read-only command-line tool for recovering deleted files, lost partitions, encrypted volumes, software RAID/LVM arrays, optical discs, and failing drives — across raw disks, optical drives, and disk image containers (`.img`, `.dd`, `.iso`, `.bin`/`.cue`, `.ccd`/`.img`, `.nrg`, `.dmg`, `.sparsebundle`, `.sparseimage`, `.vdi`, `.vmdk`, `.vhd`, `.vhdx`, `.qcow2` including differencing chains and encrypted DMG/`.sparsebundle`/QCOW2-LUKS, `.E01`, `.aff4`).

- **Strictly read-only on sources:** `bib` never modifies source drives or disk images.
- **Same-device write guard:** `recover` (`export`), `diff-backup -o`, `report`, `image`, `unlock -o`, `raid assemble -o`, `video-reassemble -o`, `chk -o`, `esd -o`, and `mount` refuse to write onto the same physical disk as the source unless you explicitly pass `--allow-same-device`.
- **Clean stdout/stderr split:** Pass `--json` to any command for valid JSON on `stdout`. Progress updates and errors stay on `stderr` (and progress lines are suppressed when `stderr` is not a terminal).
- **Safe secrets:** Pass credentials via `--password-file`, `--ask-password`, `BIB_PASSWORD`, or `BIB_RECOVERY_KEY` rather than `--password` on the command line so secrets don't leak into shell history or process lists.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed cleanly. |
| `1` | Fatal error (unreadable source, bad password, permission denied, same-device guard triggered). |
| `2` | Invalid command-line arguments (usage error). |
| `3` | Partial or no-op completion (scan stopped early, some recovered files were skipped or failed, backup walk was truncated, image has unreadable sectors, or `bib repair` found nothing to fix). |

## Commands at a Glance

| Command | What it does |
| --- | --- |
| `bib devices [--smart] [--json]` | List physical drives and partitions (with optional S.M.A.R.T. health). |
| `bib triage <source> [--flash] [--time-budget-ms MS] [--json]` | Run fast 60-second non-invasive pre-scan triage (TRIM, Sony `SD_ERASE`, fake SD cards, DM-SMR, latency cliff, WD bridge, `ESD-USB`, interrupted partition moves, OneDrive stubs). |
| `bib inspect <source> [unlock flags] [--json]` | Inspect partition table, filesystems, encrypted containers, and checkpoints/snapshots/VSS shadow copies. |
| `bib partitions <source> [--deep] [--step N] [--include-live] [--start N] [--end N] [--json]` | Scan a wiped or damaged disk for lost partitions by filesystem signature. |
| `bib unlock <source> [-p N \| --whole] [unlock flags] [-o out.img]` | Unlock LUKS1/2, BitLocker (incl. interrupted conversions), or VeraCrypt volumes to inspect or image plaintext. |
| `bib scan <source> [-p N \| --whole] [-m fast\|deep\|full\|carve] [--history ID] [--verify] [--text] [--auto-name] [--rules FILE] [--pool MEMBER]... [--wd-bridge] [--stitch] [-s file.bibscan] [--new]` | Scan a drive, image, multi-device ZFS/Btrfs pool, WD-bridge disk, or stitched partition into a resumable SQLite `.bibscan` session. |
| `bib list <session.bibscan> [--deleted-only] [--raw] [-q TEXT] [--category CAT] [--duplicates] [--sort path\|name\|size\|modified] [--desc] [--folders] [-n N] [--offset N]` | Query and filter entries in a saved session without touching the source drive. |
| `bib diff <session.bibscan> [--from HISTORY_ID] [--to HISTORY_ID] [--json]` | Compare two history points (checkpoints, snapshots, offline Windows VSS, or live tree) in a saved session. |
| `bib recover <session-or-source> -o <dest> [--id ...] [--path ...] [--full-paths] [--conflict keep-both\|skip\|overwrite] [--manifest] [--resume]` | Export recovered files (alias: `bib export`). Supports resuming interrupted exports and SHA-256 verification manifests. |
| `bib mount <session-or-source> [mountpoint] [--webdav] [--no-mount] [--allow-other] [--allow-same-device] [--port N]` | Browse a scan as a read-only folder or drive via loopback NFSv3 (macOS/Linux) or driver-free loopback WebDAV (Windows default, or any OS with `--webdav`). |
| `bib diff-backup <session.bibscan> <backup-dir> [--deleted-only] [-o <dest>] [--manifest] [--resume] [-n N]` | Compare a session against an existing backup folder by content and optionally recover only missing files. |
| `bib report <session.bibscan> [-o out.html] [--title TEXT] [--smart] [--folders N] [--overwrite]` | Generate a self-contained offline HTML health and recoverability report. |
| `bib image <source> <dest.img> [--optical] [--mapfile file.map] [--map bad.json] [--retries N] [--chunk-size BYTES] [--skip-size BYTES] [--min-read-rate BYTES_PER_SEC] [--slow-timeout-ms MS] [--pause-on-cliff] [--reverse] [--no-retry]` | Copy a failing drive or scratched optical disc using a resumable multi-pass `ddrescue`-style rescue strategy with slow-read skipping and latency-cliff auto-pause. |
| `bib mapfile health <session> --mapfile PATH [--partition-offset BYTES] [--damaged-only] [--json]` | Attribute bad/unreadable mapfile sectors to individual files in a scan session. |
| `bib mapfile domain <session> --mapfile PATH --ids ID,... -o DOMAIN_MAP [--partition-offset BYTES] [--bad-only] [--json]` | Export a GNU `ddrescue -m` domain mapfile covering selected session entries (or only their bad ranges). |
| `bib mapfile retry <source> --image DEST_IMG --mapfile PATH --session SESSION --ids ID,... [--retries N] [--partition-offset BYTES] [--json]` | Re-image ONLY the unreadable sectors of selected files from the original drive, patching the image and mapfile atomically. |
| `bib search <source> <pattern> [--encoding utf8\|utf16le\|utf16be\|hex] [-i] [-n N] [--context N]` | Search raw disk sectors for UTF-8, UTF-16LE/BE, or hex byte patterns. |
| `bib raid probe <disks...> [--json]` | Auto-detect Linux `mdadm`, full LVM2, AppleRAID, Core Storage, Windows LDM, and Storage Spaces members. |
| `bib raid detect <disks...> [--max-results N] [--json]` | Automatically detect RAID level, parity layout, chunk size, data offset, and disk order when superblocks are missing or wiped. |
| `bib raid assemble <disks...> [-v VOL] [--level ...] [unlock flags] [-o out.img] [--mapfile file.map]` | Assemble a software RAID/LVM/Storage Spaces/Core Storage array (including degraded RAID 5/6 parity rebuilds, FileVault 2 unlock, or manual geometry). |
| `bib video-reassemble <source> [--mode auto\|camera\|mpeg] [--reference DONOR_MP4] [-o DIR] [--cluster-size BYTES] [--max-clips N] [--json]` | Reassemble fragmented camera MP4/MOV clips (including missing-`moov` GoPro/DJI/Insta360/Sony/Canon) and legacy MPEG-1/2 camcorder clips. |
| `bib sqlite-carve <source> [--wal WAL_FILE] [-n N] [--offset BYTES] [--length BYTES] [--json]` | Carve deleted rows from a SQLite database, `-wal` journal, or raw disk image. |
| `bib chk <source> [-p N \| --whole] [-o DIR] [--json]` | Split concatenated NTFS `FOUND.000/*.CHK` files and correlate them against `$UsnJrnl`/`$LogFile`/`INDX` for original names. |
| `bib esd <source> [-o DIR] [--json]` | Detect and reconstruct NTFS volumes partially overwritten by Windows Media Creation Tool (`ESD-USB`). |
| `bib dedup <session.bibscan> [--perceptual] [--max-distance N] [--max-images N] [--deleted-only] [--raw] [-q TEXT] [--category CAT] [-n N]` | Find byte-identical (SHA-256) or visually near-duplicate (`--perceptual` dHash/pHash) files in a saved session. |
| `bib repair <in> -o <out> [--reference DONOR] [--format jpeg\|heic\|mp4] [--overwrite]` | Repair truncated/header-damaged JPEG or HEIC photos (with optional `--reference` donor) or rebuild unfinalized MP4/MOV videos with audio preservation. |
| `bib sessions list\|prune [-d DIR] [--resumable] [--json]` | List or prune recent and crash-interrupted resumable `.bibscan` sessions. |
| `bib completions <shell>` | Print shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`). |
| `bib man [-o <dir>]` | Generate Unix man pages (`bib.1` and `bib-<subcommand>.1`). |

Run `bib <command> --help` for every flag and default value.

## Common Workflows

### 1. Standard File Recovery (Two-Step, Resumable)

```sh
# 1. See connected drives and run a quick pre-scan triage
bib devices --smart
bib triage /dev/disk4

# 2. Inspect partitions, filesystems, and available checkpoints/snapshots/VSS
bib inspect /dev/disk4

# 3. Scan into a resumable session (full-decode --verify + metadata --auto-name)
bib scan /dev/disk4 -p 2 -m full --verify --auto-name -s /Volumes/Backup/drive4.bibscan

# 4. Browse or filter deleted photos
bib list /Volumes/Backup/drive4.bibscan --deleted-only --category photo

# 5. Recover to a DIFFERENT drive with SHA-256 verification manifest (add --resume if interrupted)
bib recover /Volumes/Backup/drive4.bibscan --deleted-only --category photo --manifest -o /Volumes/Backup/Recovered
```

### 2. Virtual Mount, Checkpoint Diff, Backup Diff & HTML Report

```sh
# Browse recovered files read-only (NFSv3 on macOS/Linux; WebDAV on Windows or with --webdav)
bib mount /Volumes/Backup/drive4.bibscan ~/Recovered-view
bib mount /Volumes/Backup/drive4.bibscan --webdav

# Compare a checkpoint, snapshot, or offline Windows VSS shadow copy against the live tree
bib diff /Volumes/Backup/drive4.bibscan --from snap-1

# Recover only files missing from an existing backup folder
bib diff-backup /Volumes/Backup/drive4.bibscan /Volumes/TimeMachine/Latest \
  --deleted-only --manifest -o /Volumes/Backup/MissingOnly

# Generate a self-contained HTML health and recoverability report
bib report /Volumes/Backup/drive4.bibscan --smart -o /Volumes/Backup/drive4-report.html
```

### 3. Failing / Clicking Drive (Image First, Mapfile Attribution & Targeted Retry)

```sh
# Pass 1+: rescues healthy regions fast, skipping slow zones and pausing on latency cliffs
bib image /dev/disk4 /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map \
  --min-read-rate 1M --pause-on-cliff --retries 2

# If paused or interrupted, run the exact same command again to resume
bib image /dev/disk4 /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map \
  --min-read-rate 1M --pause-on-cliff --retries 2

# Scan the image, see which files hit bad sectors, and retry ONLY those files' sectors
bib scan /Volumes/Backup/failing.img -m full -s /Volumes/Backup/failing.bibscan
bib mapfile health /Volumes/Backup/failing.bibscan --mapfile /Volumes/Backup/failing.map --damaged-only
bib mapfile retry /dev/disk4 --image /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map --session /Volumes/Backup/failing.bibscan --ids 42,99 --retries 5
```

### 4. Encrypted Volumes & Specialized NTFS / Partition Recovery

```sh
# Password file (works for FileVault, LUKS1/2, native ZFS, native bcachefs, encrypted DMG/QCOW2)
bib inspect /dev/disk4 --password-file /path/to/pass.txt
bib scan /dev/disk4 -p 2 -m full --password-file /path/to/pass.txt -s /Volumes/Backup/unlocked.bibscan

# BitLocker 48-digit recovery password (also stitches interrupted BitLocker encryption/decryption)
BIB_RECOVERY_KEY="123456-123456-123456-123456-123456-123456-123456-123456" \
  bib scan /dev/disk4 -p 1 -s /Volumes/Backup/bitlocker.bibscan

# Shucked Western Digital USB-bridge drive (factory default empty password, or add --ask-password)
bib scan shucked-wd.img --wd-bridge -m full -s /Volumes/Backup/wd.bibscan

# VeraCrypt volume with custom PIM (add --hidden for hidden volumes)
BIB_PASSWORD="secret" bib unlock container.vc --pim 485 -o /Volumes/Backup/plaintext.img

# Interrupted partition move/resize, ESD-USB partial overwrite, and chkdsk FOUND.000/*.CHK
bib scan /dev/disk4 --stitch -m full -s /Volumes/Backup/stitched.bibscan
bib esd esd-usb.img -o /Volumes/Backup/ESD-Recovered
bib chk ntfs.img -o /Volumes/Backup/CHK-Recovered
```

### 5. Software RAID, Multi-Device Pools, Dedup, Media Repair & SQLite Carving

```sh
# Probe drives, auto-detect wiped RAID geometry, or assemble arrays (incl. Core Storage FileVault 2)
bib raid probe disk1.img disk2.img disk3.img --json
bib raid detect disk0.img disk1.img disk2.img --json
bib raid assemble disk1.img disk2.img -o /Volumes/Backup/array.img --mapfile /Volumes/Backup/array.map

# Scan multi-device ZFS or Btrfs pools directly
bib scan zfs1.img --pool zfs2.img --pool zfs3.img -m deep -s /Volumes/Backup/zfs.bibscan

# Find exact SHA-256 duplicates or visually near-duplicate photos (dHash + pHash)
bib dedup /Volumes/Backup/drive4.bibscan --json
bib dedup /Volumes/Backup/drive4.bibscan --perceptual --max-distance 8 --json

# Repair truncated/header-damaged JPEG or HEIC, rebuild audio+video MP4, or reassemble fragmented camera video
bib repair broken.jpg --reference healthy.jpg -o fixed.jpg
bib repair broken.heic --reference healthy.heic -o fixed.heic
bib repair broken.mp4 --reference healthy_from_same_camera.mp4 -o playable.mp4
bib video-reassemble sdcard.img --reference healthy_from_same_camera.mp4 -o /Volumes/Backup/Videos

# Carve deleted rows from a SQLite database (auto-detects sibling -wal) or disk image
bib sqlite-carve messages.db --json
```

## Using `bib` from Scripts & AI Agents

1. **Always pass `--json`** on any subcommand. Output on `stdout` is strictly valid JSON; status and progress stay on `stderr`.
2. **Use non-interactive credentials:** Set `BIB_PASSWORD` or `BIB_RECOVERY_KEY` in the environment, or pass `--password-file <FILE>`, so `bib` never blocks waiting for a TTY prompt.
3. **Prefer session files (`-s`):** Run `bib scan` once to produce a `.bibscan` SQLite session, then run as many `bib list --json`, `bib dedup --json`, `bib diff-backup --json`, `bib report --json`, and `bib recover --json` queries as needed without re-scanning the drive.
4. **Check exit codes:** `0` = complete success, `1` = hard error, `2` = usage error, `3` = partial result. With `--json`, errors are also printed on `stdout` as `{"error": "...", "exitCode": N}`.

## Installing Man Pages & Shell Completions

```sh
# Generate man pages (bib.1 and bib-<subcommand>.1)
bib man -o /usr/local/share/man/man1
man bib
man bib-scan

# Shell completions
bib completions zsh > "${fpath[1]}/_bib"
bib completions bash > /usr/local/etc/bash_completion.d/bib
bib completions fish > ~/.config/fish/completions/bib.fish
```
