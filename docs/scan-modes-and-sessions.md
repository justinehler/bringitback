---
title: "Scan modes & sessions"
category: "scanning-recovery"
order: 1
summary: "How Quick, Deep, Full, and Carved scans differ, how live streaming and checkpoints work, and how to pause and resume .bibscan sessions."
---

# Scan modes & sessions

BringItBack separates scanning from exporting. A scan reads the drive once and writes an index into a SQLite `.bibscan` session file (on another drive). From there you can browse, filter, preview, deduplicate, mount, or export as many times as you like without re-scanning the disk.

## Scan modes

| Mode | CLI flag | What it reads | When to use it |
| --- | --- | --- | --- |
| **Quick (Fast)** | `-m fast` | Current live filesystem tree and recently deleted directory/MFT/inode entries. | First try after emptying the Trash or deleting a folder. Usually takes seconds. |
| **Deep** | `-m deep` | Everything in Quick, plus filesystem journals (`$UsnJrnl`/`$LogFile`, `jbd2`, HFS+ journal), older APFS checkpoints, snapshots, backup superblocks, and orphaned folders. | When Quick missed the files, a folder was deleted a while ago, or filesystem metadata is damaged. |
| **Full (Deep + Carved)** | `-m full` | Everything in Deep, plus single-pass raw signature carving across unallocated space. | After a quick format, or when directory metadata is gone and you need to recover files by their headers. |
| **Carved only** | `-m carve` | Skips filesystem parsing and runs raw signature carving across the whole partition or device. | Heavily corrupted volumes, unknown filesystems, or raw partitions with no readable superblock. |

During a **Full** scan, BringItBack automatically folds carved hits that match the exact blocks of a file already recovered by name, so you don't have to wade through duplicates unless you ask to see them (`--duplicates` in the CLI).

## Live streaming and mid-scan auto-freeze

On large drives, a Deep or Full scan can take minutes or hours. You don't have to wait for it to finish before exploring:

- **Incremental folder streaming:** Folders and files appear in the tree as drivers discover them (including orphaned directories reconstructed during deep sweeps).
- **Mid-scan auto-freeze:** As soon as you scroll past the top of the file list (more than 40 px down) while a scan is still running, the desktop UI automatically freezes the visible list so rows don't jump out from under your cursor. A small counter shows how many new items have arrived in the background; click to refresh whenever you're ready.

## Checkpoints and snapshots

Copy-on-write filesystems keep older states of the filesystem tree on disk until those blocks are overwritten:

- **APFS:** Checkpoints (older transaction IDs / `xid`s) and named snapshots (including Time Machine local snapshots).
- **Btrfs:** Subvolumes, snapshots, and backup tree roots.
- **ZFS:** Named snapshots and older uberblock transaction groups (`txg` time-travel).
- **ReFS & bcachefs:** Checkpoints and CoW generations.
- **UDF & ISO 9660 (optical discs):** Earlier burned sessions on multi-session CDs/DVDs, historical UDF Virtual Allocation Table (VAT) revisions (including unfinalized discs), and the alternate ISO 9660 tree on UDF/ISO bridge discs.

In the desktop app, pick a specific checkpoint, snapshot, session, or bridge tree from the history bar. From the CLI, list available history points with `bib inspect` and pass one to `bib scan --history-id <id>` (or `--history <id>`):

```sh
bib inspect /dev/disk4
bib scan /dev/disk4 -p 2 -m deep --history <checkpoint-id> -s /Volumes/Backup/older.bibscan
```

## Resumable `.bibscan` sessions

Every scan writes progress and discovered entries to a `.bibscan` SQLite database.

- **Pause and resume:** If you stop a scan early — or if a laptop goes to sleep or crashes — re-running `bib scan` with the same `-s` session file (or reopening the session from the desktop app's **Recent Sessions** list) picks up from the last saved offset without re-reading already scanned regions.
- **Start fresh:** Pass `--new` on the CLI to overwrite an existing session file instead of resuming it.
- **Keep sessions off the source drive:** If you don't specify `-s`, `bib` defaults to `<source>.bibscan` in the current folder — unless the current folder is on the drive you're scanning, in which case it automatically puts the session in your per-user cache folder instead.

### Managing sessions from the CLI

```sh
# See recent and interrupted scans in the current folder (or pass -d <path>)
bib sessions list
bib sessions list --resumable

# Remove index entries whose .bibscan file was deleted
bib sessions prune
```

## Optional content verification (`--verify`)

Filesystem metadata can still point to blocks that an SSD has already TRIM-zeroed or another file has overwritten. Running with verification enabled (`--verify` in the CLI, or the verify option in the desktop app) probes deleted file extents and updates each entry's health status (**Intact**, **Partial**, or **Overwritten**) before you spend time exporting dead files.
