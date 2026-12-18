---
title: "CLI reference (bib)"
category: "cli-troubleshooting"
order: 1
summary: "Complete reference for the bib command-line tool: subcommands, flags, exit codes, JSON automation, and shell completions."
---

# BringItBack CLI (`bib`) Reference

`bib` is BringItBack's strictly read-only command-line tool for recovering deleted files, lost partitions, encrypted volumes, software RAID/LVM arrays, optical discs, and failing drives — across raw disks, optical drives, and disk image containers (`.img`, `.dd`, `.iso`, `.bin`/`.cue`, `.ccd`/`.img`, `.nrg`, `.dmg`, `.sparsebundle`, `.sparseimage`, `.vdi`, `.vmdk`, `.vhd`, `.vhdx`, `.qcow2`, `.E01`, `.aff4`).

- **Strictly read-only on sources:** `bib` never modifies source drives or disk images.
- **Same-device write guard:** `recover` (`export`), `diff-backup -o`, `report`, `image`, `unlock -o`, and `raid assemble -o` refuse to write onto the same physical disk as the source unless you explicitly pass `--allow-same-device`.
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
| `bib inspect <source> [unlock flags] [--json]` | Inspect partition table, filesystems, encrypted containers, and checkpoints/snapshots. |
| `bib partitions <source> [--deep] [--step N] [--include-live] [--start N] [--end N] [--json]` | Scan a wiped or damaged disk for lost partitions by filesystem signature. |
| `bib unlock <source> [-p N \| --whole] [unlock flags] [-o out.img]` | Unlock LUKS1/2, BitLocker, or VeraCrypt volumes to inspect or image plaintext. |
| `bib scan <source> [-p N \| --whole] [-m fast\|deep\|full\|carve] [--history-id ID] [--verify] [--text] [--rules FILE] [-s file.bibscan] [--new]` | Scan a drive or image into a resumable SQLite `.bibscan` session. |
| `bib list <session.bibscan> [--deleted-only] [--raw] [-q TEXT] [--category CAT] [--duplicates] [--sort path\|name\|size\|modified] [--desc] [--folders] [-n N] [--offset N]` | Query and filter entries in a saved session without touching the source drive. |
| `bib recover <session-or-source> -o <dest> [--id ...] [--path ...] [--full-paths] [--conflict keep-both\|skip\|overwrite] [--manifest] [--resume]` | Export recovered files (alias: `bib export`). Supports resuming interrupted exports and SHA-256 verification manifests. |
| `bib mount <session-or-source> <mountpoint> [--no-mount] [--allow-other] [--port N]` | Browse a scan as a read-only folder via loopback NFSv3 (no kernel extension or FUSE needed). |
| `bib diff-backup <session.bibscan> <backup-dir> [--deleted-only] [-o <dest>] [--manifest] [--resume] [-n N]` | Compare a session against an existing backup folder by content and optionally recover only missing files. |
| `bib report <session.bibscan> [-o out.html] [--title TEXT] [--smart] [--folders N] [--overwrite]` | Generate a self-contained offline HTML health and recoverability report. |
| `bib image <source> <dest.img> [--optical] [--mapfile file.map] [--map bad.json] [--retries N] [--chunk-size BYTES] [--skip-size BYTES] [--reverse] [--no-retry]` | Copy a failing drive or scratched optical disc using a resumable multi-pass `ddrescue`-style rescue strategy. |
| `bib search <source> <pattern> [--encoding utf8\|utf16le\|utf16be\|hex] [-i] [-n N] [--context N]` | Search raw disk sectors for UTF-8, UTF-16LE/BE, or hex byte patterns. |
| `bib raid probe <disks...> [--json]` | Auto-detect Linux `mdadm`, LVM2, AppleRAID, Core Storage, Windows LDM, and Storage Spaces. |
| `bib raid assemble <disks...> [-v VOL] [--level ...] [-o out.img] [--mapfile file.map]` | Assemble a software RAID/LVM array (including degraded RAID 5/6 parity rebuilds or manual geometry). |
| `bib dedup <session.bibscan> [--deleted-only] [--raw] [-q TEXT] [--category CAT] [-n N]` | Find byte-identical duplicate files across live, checkpoint, and carved results. |
| `bib repair <in> -o <out> [--reference ref.mp4] [--format jpeg\|mp4] [--overwrite]` | Repair truncated JPEGs or unfinalized MP4/MOV camera recordings. |
| `bib sessions list\|prune [-d DIR] [--resumable] [--json]` | List or prune recent and crash-interrupted resumable `.bibscan` sessions. |
| `bib completions <shell>` | Print shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`). |
| `bib man [-o <dir>]` | Generate Unix man pages (`bib.1` and `bib-<subcommand>.1`). |

Run `bib <command> --help` for every flag and default value.

## Common Workflows

### 1. Standard File Recovery (Two-Step, Resumable)

```sh
# 1. See connected drives and check S.M.A.R.T. health first
bib devices --smart

# 2. Inspect partitions, filesystems, and available checkpoints/snapshots
bib inspect /dev/disk4

# 3. Scan into a resumable session (add --verify to probe deleted blocks for TRIM/overwrites)
bib scan /dev/disk4 -p 2 -m full --verify -s /Volumes/Backup/drive4.bibscan

# 4. Browse or filter deleted photos
bib list /Volumes/Backup/drive4.bibscan --deleted-only --category photo

# 5. Recover to a DIFFERENT drive with SHA-256 verification manifest (add --resume if interrupted)
bib recover /Volumes/Backup/drive4.bibscan --deleted-only --category photo --manifest -o /Volumes/Backup/Recovered
```

### 2. Virtual Mount, Backup Diff & HTML Report

```sh
# Browse recovered files read-only in Finder or your file manager
bib mount /Volumes/Backup/drive4.bibscan ~/Recovered-view

# Recover only files missing from an existing backup folder
bib diff-backup /Volumes/Backup/drive4.bibscan /Volumes/TimeMachine/Latest \
  --deleted-only --manifest -o /Volumes/Backup/MissingOnly

# Generate a self-contained HTML health and recoverability report
bib report /Volumes/Backup/drive4.bibscan --smart -o /Volumes/Backup/drive4-report.html
```

### 3. Failing / Clicking Drive (Image First, Scan the Image)

```sh
# Pass 1+: rescues healthy regions fast (skipping past bad zones), then trims, splits, and retries
bib image /dev/disk4 /Volumes/Backup/failing.img --mapfile /Volumes/Backup/failing.map --retries 2

# If interrupted, run the exact same command again to resume without re-reading rescued sectors
bib image /dev/disk4 /Volumes/Backup/failing.img --mapfile /Volumes/Backup/failing.map --retries 2

# Scan the finished image safely
bib scan /Volumes/Backup/failing.img -m full -s /Volumes/Backup/failing.bibscan
```

### 4. Encrypted Volumes (FileVault, LUKS1/2, BitLocker, VeraCrypt, ZFS, bcachefs)

```sh
# Password file (recommended — works for FileVault, LUKS1/2, native ZFS, and native bcachefs)
bib inspect /dev/disk4 --password-file /path/to/pass.txt
bib scan /dev/disk4 -p 2 -m full --password-file /path/to/pass.txt -s /Volumes/Backup/unlocked.bibscan

# BitLocker 48-digit recovery password (or ZFS 64-hex wrapping key / FileVault PRK) via env var
BIB_RECOVERY_KEY="123456-123456-123456-123456-123456-123456-123456-123456" \
  bib scan /dev/disk4 -p 1 -s /Volumes/Backup/bitlocker.bibscan

# VeraCrypt volume with custom PIM (add --hidden for hidden volumes)
BIB_PASSWORD="secret" bib unlock container.vc --pim 485 -o /Volumes/Backup/plaintext.img
```

### 5. Software RAID, Deduplication & Media Repair

```sh
# Probe drives or images to identify mdadm / LVM2 / AppleRAID / Core Storage / LDM / Storage Spaces
bib raid probe disk1.img disk2.img disk3.img --json
bib raid assemble disk1.img disk2.img -o /Volumes/Backup/array.img --mapfile /Volumes/Backup/array.map

# Find byte-identical duplicates across checkpoints, snapshots, and carved hits
bib dedup /Volumes/Backup/drive4.bibscan --json

# Repair a truncated JPEG or rebuild an unfinalized MP4/MOV with a same-camera reference clip
bib repair partial.jpg -o repaired.jpg
bib repair broken.mp4 --reference healthy_from_same_camera.mp4 -o playable.mp4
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
