---
title: "Safe export, resume & Backup Diff"
category: "scanning-recovery"
order: 3
summary: "How BringItBack protects your source drive during export, verifies files with SHA-256 manifests, resumes interrupted copies, and compares scans against an existing backup."
---

# Safe export, resume & Backup Diff

Exporting is the only step where BringItBack writes files — and it has several built-in guardrails to keep you from accidentally overwriting the drive you're recovering from or losing progress halfway through a large copy.

## Same-device write guard

BringItBack checks the physical disk behind your destination folder before writing a single byte. If the destination is on the same physical drive as the source (even on a different partition of that same disk), the export is refused.

- **Always export to a separate physical drive** (an external SSD/HDD, another internal disk, or a network share).
- On the CLI, `--allow-same-device` exists for edge cases (like testing with a disk image stored on your main drive), but never use it when recovering from a live physical disk.

## Conflict policies

When exporting into a folder that already has files, or when a scan contains two deleted versions of the same path, pick one of three policies (`--conflict` on the CLI):

- **Keep both (`keep-both`, default):** Appends a numeric suffix (`photo (1).jpg`) so nothing is lost.
- **Skip (`skip`):** Leaves the existing file untouched and skips the new copy.
- **Overwrite (`overwrite`):** Replaces the existing file on disk.

Pass `--full-paths` on the CLI (or keep folder structure in the desktop app) to recreate the original directory hierarchy inside your destination folder — including virtual metadata folders (`Photos/2024-07`, `Audio/Artist`, `Documents/Author`, `Videos/2024-08`) when carved files were scanned with `--auto-name`.

Before exporting a large recovery, you can filter out **Overwritten** and **TRIM-Zeroed** entries (using `--verify` full-decode validation) and trim redundant copies with exact SHA-256 deduplication (`bib dedup`) or perceptual photo near-duplicate grouping (`bib dedup --perceptual`).

## SHA-256 verification manifests

Enable **Write verification manifest** (CLI: `--manifest`) to write two files into the root of your output folder alongside the recovered data:

- `recovery-manifest.sha256` — Standard SHA-256 checksums for every exported file, compatible with `shasum -a 256 -c` / `sha256sum -c`.
- `recovery-report.json` — Machine-readable summary of exported files, sizes, skipped entries, and any read errors encountered on the source drive.

```sh
bib recover drive4.bibscan --deleted-only --manifest -o /Volumes/Backup/Recovered
```

Note that `bib export` is an alias for `bib recover` and accepts the exact same flags.

## Resuming interrupted exports

Large recoveries over USB can get interrupted by a bumped cable, a reboot, or a full destination disk. Instead of wiping the destination folder and starting over, re-run the export into the **same folder** with resume enabled (`--resume`):

```sh
bib recover drive4.bibscan --deleted-only --manifest --resume -o /Volumes/Backup/Recovered
```

How resume decides what to keep:

- If a file already exists at the destination and matches its recorded SHA-256 (when a manifest is present) or its expected size and content samples, BringItBack skips it cleanly.
- If a file is truncated or partially written from the interrupted run, BringItBack rewrites it cleanly.

## Backup Diff: recover only what's missing

If you already have an older backup (a Time Machine copy, a folder synced to an external drive, or a NAS share), you don't need to recover 500 GB of files you already have just to find the 3 GB that changed since your last backup.

**Backup Diff** compares your scan session against an existing backup folder **by content** (matching sizes first, then hashing candidates with SHA-256 — filenames and folder moves don't fool it). The backup folder is opened strictly read-only.

### In the desktop app

1. Open your finished `.bibscan` session.
2. Open **Backup Diff** and select your existing backup folder.
3. Review the list of files present in the scan that aren't in your backup, then export just the missing ones.

### From the CLI

```sh
# Compare only (shows counts and up to 20 missing files by default)
bib diff-backup drive4.bibscan /Volumes/TimeMachine/Latest

# Compare and immediately export only the missing files to a third folder
bib diff-backup drive4.bibscan /Volumes/TimeMachine/Latest \
  --deleted-only --manifest -o /Volumes/Recovery/MissingOnly
```

Useful `bib diff-backup` flags:

- `--deleted-only` — Only check deleted files from the session.
- `-o <dir>` — Export missing files directly (supports `--manifest`, `--resume`, and `--allow-same-device`).
- `-n <limit>` — Number of missing files to print (default `20`).
- `--json` — Machine-readable diff and export report on `stdout`.

> **Tip:** Looking to compare two history points *on the same drive* (such as an offline Windows VSS shadow copy or APFS snapshot vs. the live tree) instead of an external backup folder? Use **Checkpoint Diff** (`bib diff session.bibscan --from <id>` or the **Only changes** toggle in `CheckpointBar`).
