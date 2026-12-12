---
title: "Browsing, previews & timeline"
category: "scanning-recovery"
order: 2
summary: "How to filter scan results, narrow files by date with the Timeline scrubber, and inspect inline previews before recovering."
---

# Browsing, previews & timeline

A deep scan on a big drive can turn up hundreds of thousands of entries. BringItBack gives you filters, smart views, a timeline scrubber, and read-only inline previews so you can confirm you have the right files before copying anything.

## Smart views and filters

In the desktop app, the left sidebar groups results into quick views:

- **All files / Deleted only / Raw carved:** Narrow down to deleted items or signature-carved files without names.
- **Categories:** `photo`, `video`, `audio`, `document`, `archive`, `database`, `text`, and `other`.
- **Search:** Filter by filename, or include a `/` to match against the full path.
- **Health status:** Filter out **Overwritten** entries when you only want **Intact** or **Partial** files.
- **Duplicates:** Carved copies that match an already-named file are folded by default; toggle duplicates on if you want to inspect both.

On the CLI, `bib list` supports the same filters (`--deleted-only`, `--raw`, `-q <search>`, `--category <cat>`, `--duplicates`, `--sort path|name|size|modified`, `--desc`).

## Interactive Timeline scrubber

When you know roughly *when* a file was modified or deleted — say, "the photos from last Tuesday" or "everything deleted during that bad cleanup script" — the **Timeline** scrubber is usually faster than digging through folders.

- The histogram automatically picks a bucket size (`day`, `week`, `month`, or `year`) based on the date span of the current listing.
- Switch the date basis between **Modified** and **Deleted** (where the filesystem records deletion timestamps).
- Drag across the bars to set a start and end range. The histogram stays anchored to the full listing so you can slide or widen the window without losing context.

Files with missing or out-of-range timestamps (common for raw carved hits, which don't have filesystem metadata) aren't plotted on the histogram, so clear the timeline range if you're looking for carved files.

## Inline previews

Clicking a file reads just enough bytes from the source drive or image (on demand, strictly read-only) to render a preview. Nothing is written to the source.

What BringItBack can preview inline:

- **Photos & camera RAWs:** Standard raster formats (JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC/HEIF, PSD, EXR) plus camera RAW formats (`CR2`, `CR3`, `NEF`, `ARW`, `DNG`, `RAF`, `ORF`, `RW2`, `PEF`, `SRW`, `3FR`, `ERF`, `MEF`) via embedded JPEG previews and raster decoding.
- **Video thumbnails:** Extracts temporary frame thumbnails for video files (MP4, MOV, MKV, WebM, AVI, etc.) so you can tell clips apart without exporting multi-gigabyte files first.
- **Documents & text:** Plain text, code, logs, PDFs, and extracted text/structure previews for Office documents (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`).
- **Archives:** Lists the files and folder tree inside `.zip`, `.tar`, `.7z`, and `.rar` archives without extracting them.
- **SQLite databases:** Inspects tables and rows — and can carve **deleted rows** directly out of SQLite free pages and freelist trunks (useful for recovering deleted messages, notes, or app records).

### What a broken preview tells you

If a photo preview shows half an image with gray blocks, or fails to decode completely, that's a real signal — not necessarily a viewer bug:

- For a **truncated JPEG**, you may still be able to salvage the intact top portion with `bib repair partial.jpg -o repaired.jpg`.
- For an **unfinalized MP4/MOV** (camera died mid-recording or carved without a `moov` atom), try `bib repair broken.mp4 --reference healthy_same_camera.mp4 -o playable.mp4`.
- If a file from an SSD previews as blank/corrupt and reports **Overwritten** or zeroed after `--verify`, TRIM likely erased its blocks.

## Deduplicating before you export

Deep scans across multiple checkpoints, snapshots, and raw carved hits often find multiple identical copies of the same file. Use **Deduplicate** in the desktop app — or `bib dedup session.bibscan` on the CLI — to group byte-identical files by SHA-256 hash so you don't waste space exporting the same 4 GB video three times.
