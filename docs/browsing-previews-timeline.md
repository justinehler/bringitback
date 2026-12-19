---
title: "Browsing, previews & timeline"
category: "scanning-recovery"
order: 2
summary: "How to filter scan results, compare checkpoints, narrow files by date with the Timeline scrubber, preview files and nested disk images, repair media, and deduplicate exact or visually similar photos."
---

# Browsing, previews & timeline

A deep scan on a big drive can turn up hundreds of thousands of entries. BringItBack gives you filters, smart views, checkpoint diffing, a timeline scrubber, and read-only inline previews so you can confirm you have the right files before copying anything.

## Smart views and filters

In the desktop app, the left sidebar groups results into quick views:

- **All files / Deleted only / Raw carved:** Narrow down to deleted items or signature-carved files (with readable auto-named folders when `--auto-name` is enabled).
- **Categories:** `photo`, `video`, `audio`, `document`, `archive`, `database`, `text`, and `other`.
- **Search:** Filter by filename, or include a `/` to match against the full path.
- **Health & verification verdicts:** Filter out **Overwritten** or **TRIM-Zeroed** entries when you only want **Intact**, **Repairable**, or **Partial** files. On NTFS volumes, BringItBack also flags **OneDrive / Cloud Files online-only placeholder stubs** (reparse points with no local data blocks) so you don't mistake cloud-only placeholders for corrupted local files.
- **Duplicates:** Carved copies that match an already-named file are folded by default; toggle duplicates on if you want to inspect both.

On the CLI, `bib list` supports the same filters (`--deleted-only`, `--raw`, `-q <search>`, `--category <cat>`, `--duplicates`, `--sort path|name|size|modified`, `--desc`).

## CheckpointBar & Checkpoint Diff ("Only changes")

When a drive contains multiple history points — such as **APFS checkpoints/snapshots**, **offline Windows VSS shadow copies** on NTFS, **Btrfs/ZFS snapshots**, or **multi-session optical discs** — the **CheckpointBar** lets you switch between them read-only.

Toggle **Only changes** (CLI: `bib diff session.bibscan --from <id> [--to <id>]`) to compare two history points (or a shadow copy/snapshot against the live tree) and view only the files that were added, modified, or deleted between them.

## Interactive Timeline scrubber

When you know roughly *when* a file was modified or deleted — say, "the photos from last Tuesday" or "everything deleted during that bad cleanup script" — the **Timeline** scrubber is usually faster than digging through folders.

- The histogram automatically picks a bucket size (`day`, `week`, `month`, or `year`) based on the date span of the current listing.
- Switch the date basis between **Modified** and **Deleted** (where the filesystem records deletion timestamps).
- Drag across the bars to set a start and end range. The histogram stays anchored to the full listing so you can slide or widen the window without losing context.

Files with missing or out-of-range timestamps (common for raw carved hits without EXIF/metadata dates) aren't plotted on the histogram, so clear the timeline range if you're looking for carved files.

## Inline previews & nested disk images

Clicking a file reads just enough bytes from the source drive or image (on demand, strictly read-only) to render a preview. Nothing is written to the source.

What BringItBack can preview inline:

- **Photos & camera RAWs:** Standard raster formats (JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC/HEIF, PSD, EXR) plus camera RAW formats (`CR2`, `CR3`, `NEF`, `ARW`, `DNG`, `RAF`, `ORF`, `RW2`, `PEF`, `SRW`, `3FR`, `ERF`, `MEF`) via embedded JPEG previews and raster decoding.
- **Video thumbnails:** Extracts temporary frame thumbnails for video files (MP4, MOV, MKV, WebM, AVI, etc.) so you can tell clips apart without exporting multi-gigabyte files first.
- **Documents & text:** Plain text, code, logs, PDFs, and extracted text/structure previews for Office documents (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`). On NTFS volumes, **CompactOS / WOF-compressed** files (`XPRESS4K`/`8K`/`16K` and `LZX`) are decompressed transparently on read.
- **Archives:** Lists the files and folder tree inside `.zip`, `.tar`, `.7z`, and `.rar` archives without extracting them.
- **SQLite databases:** Inspects tables and rows — and can carve **deleted rows** directly out of SQLite free pages, freelist trunks, and `-wal` journals (also available on the CLI via `bib sqlite-carve`).
- **Contextual "Inspect inside disk image":** When you select a recovered VM or Apple disk image (`.vhdx`, `.vmdk`, `.qcow2`, `.vdi`, `.dmg`, `.sparsebundle`, `.img`) in scan results, you can inspect and browse the filesystem inside that image directly without exporting it first.

### Broken previews, media repair & fragmented video reassembly

If a photo preview shows half an image with gray blocks, or a video fails to play, BringItBack includes built-in local repair and reassembly tools (no cloud upload required):

- **Truncated or header-damaged JPEG & HEIC photos:** Salvage a truncated JPEG directly, or transplant missing headers/tables (`SOF`/`DQT`/`DHT` for JPEG; `ftyp`/`meta`/`iloc` for HEIC) from a healthy photo taken by the same camera:
  ```sh
  bib repair partial.jpg -o repaired.jpg
  bib repair broken.jpg --reference healthy_same_camera.jpg -o repaired.jpg
  bib repair broken.heic --reference healthy_same_camera.heic -o repaired.heic
  ```
- **Audio-preserving MP4/MOV repair:** Rebuilds a missing `moov` atom from an unfinalized recording using a short healthy reference clip from the same camera — preserving both H.264/HEVC video and audio tracks (**AAC**, **LPCM**, **AC-3**, **E-AC-3**, **u-law**, **A-law**):
  ```sh
  bib repair broken.mp4 --reference healthy_same_camera.mp4 -o playable.mp4
  ```
- **Fragmented & missing-`moov` camera video reassembly:** Action cameras and drones (**GoPro**, **DJI**, **Insta360** dual-lens `.insv`, **Sony XAVC**, **Canon**) interleave main video, `.LRV` proxy clips, audio, and telemetry across FAT32/exFAT cards. `bib video-reassemble` reconstructs fragmented MP4/MOV streams even when `moov` is missing (and also handles legacy MPEG-1/2 camcorder `.VRO`/`.VOB`/`.DAT` clips):
  ```sh
  bib video-reassemble sdcard.img --reference healthy_same_camera.mp4 -o /Volumes/Backup/Videos
  ```
- **TRIM-zeroed SSD files:** If a file previews as blank/corrupt and reports **TRIM-Zeroed** or **Overwritten** after `--verify`, TRIM likely erased its flash blocks.

## Exact & perceptual deduplication

Deep scans across multiple checkpoints, snapshots, and raw carved hits often turn up duplicate files — both byte-identical copies and visually near-identical thumbnails or re-saved versions of the same photo.

- **Exact SHA-256 deduplication (`bib dedup session.bibscan`):** Groups byte-identical files across live, checkpoint, and carved results so you don't export the same multi-gigabyte file multiple times.
- **Perceptual photo deduplication (`bib dedup session.bibscan --perceptual`):** Uses perceptual image hashing (**dHash + pHash**) to cluster visually near-duplicate photos (thumbnails, resized previews, re-compressed JPEGs) with configurable Hamming distance (`--max-distance`, default `8`) so you can keep the highest-resolution original.
