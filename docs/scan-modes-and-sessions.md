---
title: "Scan modes & sessions"
category: "scanning-recovery"
order: 1
summary: "How Quick, Deep, Full, and Carved scans differ, how live streaming, checkpoints/VSS, Checkpoint Diff, full-decode verification, and carved auto-naming work, and how to resume .bibscan sessions."
---

# Scan modes & sessions

BringItBack separates scanning from exporting. A scan reads the drive once and writes an index into a SQLite `.bibscan` session file (on another drive). From there you can browse, filter, preview, diff checkpoints, deduplicate, mount, or export as many times as you like without re-scanning the disk.

## Scan modes

| Mode | CLI flag | What it reads | When to use it |
| --- | --- | --- | --- |
| **Quick (Fast)** | `-m fast` | Current live filesystem tree and recently deleted directory/MFT/inode entries. | First try after emptying the Trash or deleting a folder. Usually takes seconds. |
| **Deep** | `-m deep` | Everything in Quick, plus filesystem journals (`$UsnJrnl` & `$LogFile` `RSTR`/`RCRD` transactions on NTFS, `jbd2` on ext, HFS+ journal), older APFS checkpoints, snapshots (including offline Windows VSS shadow copies), backup superblocks, and orphaned folders. | When Quick missed the files, a folder was deleted a while ago, or filesystem metadata is damaged. |
| **Full (Deep + Carved)** | `-m full` | Everything in Deep, plus single-pass raw signature carving across unallocated space. | After a quick format, or when directory metadata is gone and you need to recover files by their headers. |
| **Carved only** | `-m carve` | Skips filesystem parsing and runs raw signature carving across the whole partition or device. | Heavily corrupted volumes, unknown filesystems, or raw partitions with no readable superblock. |

During a **Full** scan, BringItBack automatically folds carved hits that match the exact blocks of a file already recovered by name, so you don't have to wade through duplicates unless you ask to see them (`--duplicates` in the CLI).

Additional source flags on `bib scan`:

- `--pool <MEMBER>` (repeatable) — Attach additional member drives/images to scan a multi-device ZFS or Btrfs pool directly.
- `--wd-bridge` — Virtually decrypt a Western Digital USB-bridge encrypted drive (`My Book`, `My Passport`) read-only before scanning.
- `--stitch` — Detect and virtually stitch an interrupted partition move/resize before scanning.

## Live streaming and mid-scan auto-freeze

On large drives, a Deep or Full scan can take minutes or hours. You don't have to wait for it to finish before exploring:

- **Incremental folder streaming:** Folders and files appear in the tree as drivers discover them (including orphaned directories reconstructed during deep sweeps).
- **Mid-scan auto-freeze:** As soon as you scroll past the top of the file list (more than 40 px down) while a scan is still running, the desktop UI automatically freezes the visible list so rows don't jump out from under your cursor. A small counter shows how many new items have arrived in the background; click to refresh whenever you're ready.

## Checkpoints, snapshots & offline Windows VSS

Copy-on-write filesystems and Windows Volume Shadow Copies keep older states of the filesystem tree on disk until those blocks are overwritten:

- **APFS:** Checkpoints (older transaction IDs / `xid`s) and named snapshots (including Time Machine local snapshots).
- **NTFS (offline Windows VSS):** Parses the VSS Volume Header (`0x1E00`), Catalog Blocks, and Store Blocklists inside `System Volume Information` strictly read-only — even when the Windows drive is attached to macOS, Linux, or another Windows PC — and surfaces each shadow copy in the history bar (`CheckpointBar`).
- **Btrfs:** Subvolumes, snapshots, and backup tree roots.
- **ZFS:** Named snapshots and older uberblock transaction groups (`txg` time-travel).
- **ReFS & bcachefs:** Checkpoints and CoW generations.
- **UDF & ISO 9660 (optical discs):** Earlier burned sessions on multi-session CDs/DVDs, historical UDF Virtual Allocation Table (VAT) revisions (including unfinalized discs), and the alternate ISO 9660 tree on UDF/ISO bridge discs.

In the desktop app, pick a specific checkpoint, snapshot, VSS shadow copy, optical session, or bridge tree from the **CheckpointBar** — and toggle **Only changes** to see a **Checkpoint Diff** (added, modified, and deleted files relative to another history point or the live tree). From the CLI:

```sh
# List available checkpoints, snapshots, and VSS shadow copies
bib inspect /dev/disk4

# Scan a specific history point
bib scan /dev/disk4 -p 2 -m deep --history <checkpoint-id> -s /Volumes/Backup/older.bibscan

# Diff two history points (or a history point vs. the live tree) inside a session
bib diff /Volumes/Backup/drive4.bibscan --from snap-1
bib diff /Volumes/Backup/drive4.bibscan --from snap-1 --to snap-2 --json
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

## Full-decode verification (`--verify`)

Filesystem metadata can still point to blocks that an SSD has already TRIM-zeroed or another file has overwritten, and raw signature carving can match a valid header followed by reused clusters. Running with verification enabled (`--verify` in the CLI, or the verify option in the desktop app) probes deleted extents and runs **full-decode structural payload validation** (JPEG scans, PNG zlib streams, ISOBMFF box/offset chains, PDF xref tables, ZIP/OOXML member CRCs, SQLite schemas) to classify each verified file as:

- **Intact:** Payload decoded and verified cleanly.
- **Repairable:** Container or header damage that can likely be repaired (for example, a truncated JPEG or unfinalized MP4/MOV).
- **Truncated:** Valid start, but cut short before the expected end; partial content may still be viewable.
- **Corrupt:** Internal structure failed decoding (clusters were likely overwritten or fragmented).
- **TRIM-Zeroed:** Blocks read back as all zeros (or flash erase pattern), indicating TRIM/UNMAP cleared the data.

## Metadata auto-naming for carved files (`--auto-name`)

Raw carved files have no filesystem directory entry, so they normally receive generic names like `carved_000412.jpg`. Pass `--auto-name` (or enable carved auto-naming in scan settings) to inspect bounded embedded metadata headers and derive clean filenames and virtual folders automatically:

- **Photos / RAW / HEIC:** EXIF `DateTimeOriginal` / `Make` / `Model` → `Photos/2024-07/2024-07-14_152301_iPhone_15_Pro.jpg`
- **Audio:** ID3v2, FLAC `VORBIS_COMMENT`, Ogg Vorbis/Opus, and MP4 `ilst` tags → `Audio/Artist/Artist - Title.mp3`
- **Office documents:** OOXML `docProps/core.xml` and ODF `meta.xml` → `Documents/Author/Q3_Budget_2025.xlsx`
- **PDFs:** `/Info` dictionary `/Title`, `/Author`, `/CreationDate` → `Documents/Author/Tax_Return_2024.pdf`
- **Videos (MP4/MOV):** `mvhd` creation time and `udta`/`meta` camera model or title → `Videos/2024-08/2024-08-03_110422_GoPro.mp4`

All generated names and folder segments are sanitized against path traversal and reserved OS filenames.
