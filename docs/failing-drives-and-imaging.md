---
title: "Failing drives & disk imaging"
category: "damaged-encrypted"
order: 1
summary: "How to spot a failing drive with S.M.A.R.T. checks and clone it safely using BringItBack's multi-pass ddrescue-style disk imager before scanning."
---

# Failing drives & disk imaging

If a drive has bad sectors or failing heads, running a file-recovery scan directly against it is a gamble. Filesystem recovery seeks back and forth across the disk, and every retry on a bad sector adds heat and wear. The right move is to **image the drive once** to a healthy destination, then unplug the failing drive and run all your scans against the image file.

## Check S.M.A.R.T. health first

BringItBack reads S.M.A.R.T. attributes automatically on the home screen, or from the CLI with:

```sh
bib devices --smart
```

When BringItBack sees `WARNING` or `FAILING` status — reallocated sectors, pending sectors, uncorrectable errors, or critical SSD wear — it recommends imaging the drive first.

**Stop and call a lab instead** if the drive is making loud metallic clicking/scraping sounds, doesn't spin up, or disappears from the OS immediately after power-on. Software imaging cannot fix mechanical head failure, and repeated power cycles can scratch the platters.

## How multi-pass (`ddrescue`-style) imaging works

Ordinary tools like `dd` or Finder copy either abort on the first read error or hammer a single bad sector until the drive locks up. BringItBack's disk imager uses a four-phase rescue strategy:

1. **Copying:** Reads large healthy regions quickly. When it hits consecutive read errors, it skips forward (backing off up to `--skip-size`, e.g. `64M`) so it rescues as much good data as possible while the drive is still alive.
2. **Trimming:** Walks inward from the edges of skipped zones to narrow down where the actual bad sectors start and end.
3. **Splitting:** Subdivides remaining unreadable areas down to individual sectors.
4. **Retrying:** Optionally re-reads bad sectors (`--retries N`) to squeeze out marginally readable blocks.

Every rescued range is recorded in a **mapfile** (GNU `ddrescue` format by default, or JSON if the filename ends in `.json`).

## Creating a resumable disk image

Make sure your destination drive has at least as much free space as the **total capacity** of the failing drive (a 2 TB drive produces a 2 TB `.img` file).

### In the desktop app

1. Select the failing drive and choose **Create Disk Image**.
2. Pick a destination `.img` file and a mapfile path on a **different, healthy drive**.
3. Start the copy. Once it finishes, open the `.img` file as your scan source.

### From the CLI

```sh
# Standard rescue pass with mapfile and 2 retry passes
bib image /dev/disk4 /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map \
  --retries 2
```

If the drive overheats, disconnects, or you stop the job early, let it cool down and run the **exact same command** again. Because `--mapfile` already exists, `bib image` resumes right where it left off and never re-reads sectors it already rescued.

### Useful imaging flags for dying drives

| Flag | When to use it |
| --- | --- |
| `--no-retry` | Copy healthy regions only — skip trimming, splitting, and retries. Fastest way to grab good data off a drive that only stays online for a few minutes. You can run a second pass later without `--no-retry` using the same `--mapfile`. |
| `--reverse` | Run the first copying pass backwards from the end of the disk. Helpful if the failing head/platter damage is concentrated near the start of the drive. |
| `--skip-size 64M` | Control the maximum jump after consecutive errors (`0` disables skipping). |
| `--map bad-ranges.json` | Write a JSON summary of unreadable byte ranges when done. |
| `--optical` | Apply optical rescue defaults (2048-byte sectors, 64 KiB chunks, 1 MiB radial-scratch skip-ahead, 2 retries). Enabled automatically when imaging a physical CD/DVD/Blu-ray drive or optical image. |

## Optical discs (CD / DVD / Blu-ray)

Scratched CDs, DVDs, and unfinalized camcorder mini-DVDs benefit from the same image-first workflow. When you pick a physical optical drive in **Create Disk Image** (or run `bib image` against `/dev/sr0`, `\\.\CdRom0`, or a macOS optical `/dev/rdiskN`), BringItBack automatically switches to 2048-byte sector alignment, 64 KiB chunks, 1 MiB skip-ahead, and 2 retry passes, and saves to `.iso` by default. Note that on severe scratches, the operating system's own drive controller may still spend several seconds retrying a bad sector before reporting an I/O error.

## After imaging

Once the image is done, disconnect the failing drive and scan the image file directly:

```sh
bib inspect /Volumes/Backup/failing.img
bib scan /Volumes/Backup/failing.img -m full -s /Volumes/Backup/failing.bibscan
```

Exit code `3` from `bib image` means the copy finished, but some bad sectors remained unreadable (those gaps are zero-filled in the `.img` file). You can still scan the image normally — intact files in the healthy regions will recover cleanly.
