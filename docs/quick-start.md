---
title: "Quick start: recover deleted files"
category: "start-here"
order: 3
summary: "A short walkthrough of the standard BringItBack recovery flow: pick a drive or image, scan, preview, and export safely."
---

# Quick start: recover deleted files

This is the standard workflow for recovering deleted files from a healthy drive, memory card, or disk image. If the drive is clicking, disconnecting, or throwing read errors, stop and read [Failing drives & disk imaging](failing-drives-and-imaging.md) first.

## Step 1: Pick a drive or disk image

Open BringItBack. On the home screen you'll see connected physical drives, their partitions, and basic health indicators (including S.M.A.R.T. status and whether TRIM is likely active on an SSD).

- Select the **partition** where the files lived if it still shows up.
- Select the **whole drive** if the partition is missing or you formatted the disk.
- Or click **Open Disk Image** to scan a `.img`, `.dd`, `.dmg`, `.sparsebundle`, `.vmdk`, `.vhdx`, `.qcow2`, `.vdi`, `.E01`, or `.aff4` file directly.

If the volume is encrypted (FileVault, BitLocker, LUKS, VeraCrypt, native ZFS, or native bcachefs), BringItBack prompts you for the passphrase or recovery key and decrypts it read-only in memory.

## Step 2: Choose a scan mode and start

Pick how deep you want to look:

- **Quick (Fast):** Reads the current filesystem tree and recently deleted metadata. Usually finishes in seconds. Start here if you just emptied the Trash.
- **Deep:** Adds filesystem journals, older APFS checkpoints, snapshots, backup superblocks, and orphaned folders.
- **Full (Deep + Carved):** Runs a deep metadata scan plus raw signature carving across unallocated space. Use this after a quick format or when filenames are gone.

Results stream into the folder tree live as the scan runs — you don't have to wait for a multi-terabyte scan to finish before browsing what's already been found. Every scan saves to a resumable `.bibscan` session so you can pause and come back later without starting over.

See [Scan modes & sessions](scan-modes-and-sessions.md) for more detail on modes, checkpoints, and resuming.

## Step 3: Browse, filter, and preview

Use the sidebar smart views (**Deleted**, **Photos**, **Videos**, **Documents**, etc.), the search bar, or the **Timeline** scrubber to narrow down what you're looking for.

Click any file to open the inline preview before exporting it. BringItBack previews:

- Common photos and camera RAWs (via embedded previews and raster decoding)
- Temporary video frame thumbnails
- Text, PDFs, Office documents (`.docx`, `.xlsx`, `.pptx`, `.odt`), and archive contents (`.zip`, `.tar`, `.7z`, `.rar`)
- SQLite databases, including carved deleted rows

Checking a few previews is the fastest way to confirm that a file's contents are intact rather than overwritten or TRIM-zeroed.

## Step 4: Export to a different drive

1. Check the files or folders you want to recover.
2. Click **Recover** and pick a destination folder on a **different physical drive**.
3. Choose how to handle filename collisions (**Keep both**, **Skip**, or **Overwrite**).
4. Enable **Write verification manifest** if you want `recovery-manifest.sha256` and `recovery-report.json` saved alongside your recovered files.

If an export is interrupted (for example, a USB cable gets bumped), you can run it again into the same folder with resume enabled — BringItBack verifies files already on disk and skips them instead of starting from scratch.

## Doing the same thing from the CLI

```sh
# 1. Inspect the drive and partitions
bib inspect /dev/disk4

# 2. Scan partition 2 into a resumable session
bib scan /dev/disk4 -p 2 -m deep --verify -s /Volumes/Backup/drive4.bibscan

# 3. Check what was found
bib list /Volumes/Backup/drive4.bibscan --deleted-only --category photo

# 4. Recover to another drive with a SHA-256 manifest
bib recover /Volumes/Backup/drive4.bibscan --deleted-only --category photo --manifest -o /Volumes/Backup/Recovered
```

## Where to go next

- Want to browse recovered files in Finder, Windows File Explorer, or your Linux file manager before copying? See [Virtual read-only mount](virtual-mount.md).
- Already have an older backup and only want what's missing from it? See [Safe export, resume & Backup Diff](safe-export-and-backup-diff.md).
