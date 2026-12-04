# BringItBack CLI (`bib`) Reference

`bib` is BringItBack's strictly read-only command-line tool for recovering deleted files, lost partitions, encrypted volumes, software RAID/LVM arrays, and failing drives.

It is designed for both interactive terminal use and automated workflows (shell scripts, CI pipelines, and AI agents):

- **Strictly read-only on sources:** `bib` never modifies source drives or disk images.
- **Same-device write guard:** `recover`, `image`, `unlock -o`, and `raid assemble` refuse to write onto the same physical disk as the source unless you explicitly pass `--allow-same-device`.
- **Clean stdout/stderr split:** pass `--json` to any command for valid JSON on `stdout`. Progress updates and errors always go to `stderr` (and progress lines are suppressed when `stderr` is not a terminal).
- **Safe secrets:** pass credentials via `--password-file`, `BIB_PASSWORD`, or `BIB_RECOVERY_KEY` rather than command-line flags so secrets don't show up in shell history or process lists.

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed cleanly. |
| `1` | Fatal error (unreadable source, bad password, permission denied, same-device guard triggered). |
| `2` | Invalid command-line arguments (usage error). |
| `3` | Partial or no-op completion (scan stopped early, some recovered files were skipped or failed, image has unreadable sectors, or `bib repair` found nothing to fix). |

---

## Commands at a Glance

| Command | What it does |
| --- | --- |
| `bib devices [--smart] [--json]` | List physical drives and partitions (with optional S.M.A.R.T. health). |
| `bib inspect <source> [--json]` | Inspect partition table, filesystems, encrypted containers, and checkpoints/snapshots. |
| `bib partitions <source> [--deep] [--json]` | Scan a wiped or damaged disk for lost partitions by filesystem signature. |
| `bib unlock <source> [-p N] [-o out.img]` | Unlock LUKS1/2, BitLocker, or VeraCrypt volumes to inspect or image plaintext. |
| `bib scan <source> [-m fast\|deep\|full\|carve] [-s file.bibscan]` | Scan a drive or image into a resumable SQLite `.bibscan` session. |
| `bib list <session.bibscan> [filters] [--json]` | Query and filter entries in a saved session without touching the source drive. |
| `bib recover <session-or-source> -o <dest>` | Export recovered files (with optional `--manifest` SHA-256 report). |
| `bib image <source> <dest.img> [--mapfile file.map]` | Copy a failing drive using a resumable multi-pass `ddrescue`-style rescue strategy. |
| `bib search <source> <pattern> [--utf16\|--hex]` | Search raw disk sectors for UTF-8, UTF-16, or hex byte patterns. |
| `bib raid probe <disks...>` | Auto-detect Linux `mdadm`, LVM2, AppleRAID, Core Storage, Windows LDM, and Storage Spaces. |
| `bib raid assemble <disks...> -o <out.img>` | Assemble a software RAID/LVM array (including degraded RAID 5/6 parity rebuilds). |
| `bib dedup <session.bibscan> [--json]` | Find byte-identical duplicate files across live, checkpoint, and carved results. |
| `bib repair <in> -o <out> [--reference ref.mp4]` | Repair truncated JPEGs or unfinalized MP4/MOV camera recordings. |
| `bib sessions list\|prune` | List recent or crash-interrupted resumable `.bibscan` sessions. |
| `bib completions <shell>` | Print shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`). |
| `bib man [-o <dir>]` | Generate Unix man pages (`bib.1` and `bib-<subcommand>.1`). |

Run `bib <command> --help` for every flag and default value.

---

## Common Workflows

### 1. Standard File Recovery (Two-Step, Resumable)

```sh
# 1. See connected drives and check S.M.A.R.T. health first
bib devices --smart

# 2. Inspect partitions, filesystems, and available checkpoints/snapshots
bib inspect /dev/disk4

# 3. Scan into a resumable session (fast = live + recent deleted, deep = + history/orphans, full = + signature carving)
bib scan /dev/disk4 -p 2 -m full -s drive4.bibscan

# 4. Browse or filter deleted photos
bib list drive4.bibscan --deleted-only --category photo

# 5. Recover to a DIFFERENT drive with SHA-256 verification manifest
bib recover drive4.bibscan --deleted-only --category photo --manifest -o /Volumes/Backup/Recovered
```

### 2. Failing / Clicking Drive (Image First, Scan the Image)

Never run a deep scan directly against a drive with failing sectors. Clone it with a resumable mapfile first:

```sh
# Pass 1+: rescues healthy regions fast (skipping past bad zones), then trims, splits, and retries
bib image /dev/disk4 /Volumes/Backup/failing.img --mapfile /Volumes/Backup/failing.map --retries 2

# If interrupted, run the exact same command again to resume without re-reading rescued sectors
bib image /dev/disk4 /Volumes/Backup/failing.img --mapfile /Volumes/Backup/failing.map --retries 2

# Scan the finished image safely
bib scan /Volumes/Backup/failing.img -m full -s failing.bibscan
```

### 3. Wiped Partition Table

```sh
# Fast alignment-aware scan (1 MiB / backup GPT / post-partition boundaries)
bib partitions /dev/disk4 --json

# Exhaustive sector/block scan if fast mode misses a shifted partition
bib partitions /dev/disk4 --deep --json
```

### 4. Encrypted Volumes (APFS FileVault, LUKS1/2, BitLocker, VeraCrypt)

```sh
# Using a password file (recommended — never leaks in shell history or `ps`)
bib inspect /dev/disk4 --password-file /path/to/pass.txt
bib scan /dev/disk4 -p 2 -m full --password-file /path/to/pass.txt -s unlocked.bibscan

# BitLocker 48-digit recovery password via environment variable
BIB_RECOVERY_KEY="123456-123456-123456-123456-123456-123456-123456-123456" \
  bib scan /dev/disk4 -p 1 -s bitlocker.bibscan

# VeraCrypt volume with custom PIM (add --hidden for hidden volumes)
BIB_PASSWORD="secret" bib unlock container.vc --pim 485 -o /Volumes/Backup/plaintext.img
```

### 5. Software RAID & LVM Recovery (Including Degraded Arrays)

```sh
# Probe drives or images to identify mdadm / LVM2 / AppleRAID / LDM members
bib raid probe disk1.img disk2.img disk3.img --json

# Auto-assemble and export the reconstructed array (rebuilds missing RAID 5/6 parity automatically)
bib raid assemble disk1.img disk2.img -o /Volumes/Backup/array.img
```

### 6. Deduplication & Media Repair

```sh
# Find byte-identical files across checkpoints, snapshots, and raw carved hits
bib dedup drive4.bibscan --json

# Fix a truncated JPEG so standard viewers can open the intact top portion
bib repair partial.jpg -o repaired.jpg

# Rebuild an unfinalized MP4/MOV using a healthy reference clip from the same camera
bib repair broken.mp4 --reference healthy_from_same_camera.mp4 -o playable.mp4
```

---

## Using `bib` from Scripts & AI Agents

1. **Always pass `--json`** on `devices`, `inspect`, `partitions`, `scan`, `list`, `recover`, `image`, `search`, `raid`, `dedup`, `repair`, and `sessions`. Output on `stdout` is strictly valid JSON; status/progress never pollutes `stdout`.
2. **Use non-interactive credentials:** set `BIB_PASSWORD` or `BIB_RECOVERY_KEY` in the environment, or pass `--password-file <path>`, so `bib` never blocks waiting for a TTY prompt.
3. **Prefer session files (`-s`):** run `bib scan` once to produce a `.bibscan` SQLite session, then run as many `bib list --json`, `bib dedup --json`, and `bib recover --json` queries as needed without re-scanning the drive.
4. **Check exit codes:** `0` = complete success, `1` = hard error, `2` = usage error, `3` = partial result (parse the JSON payload for exact `skipped` / `errors` / `cancelled` details). With `--json`, errors are also printed on `stdout` as `{"error", "exitCode"}`.
5. **Discover flags dynamically:** every subcommand supports `--help` with complete flag names, accepted enum values, and defaults.

---

## Installing Man Pages & Shell Completions

Release archives for macOS and Linux bundle generated man pages under `man/`. You can also generate them at any time with `bib`:

```sh
# Generate man pages (bib.1 and bib-<subcommand>.1)
bib man -o /usr/local/share/man/man1
man bib
man bib-scan

# Zsh completions
bib completions zsh > "${fpath[1]}/_bib"

# Bash completions
bib completions bash > /usr/local/etc/bash_completion.d/bib

# Fish completions
bib completions fish > ~/.config/fish/completions/bib.fish
```
