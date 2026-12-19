---
title: "Failing drives & disk imaging"
category: "damaged-encrypted"
order: 1
summary: "60-second pre-scan triage, S.M.A.R.T. checks, multi-pass ddrescue-style imaging with slow-read skipping and latency-cliff pause, and mapfile-to-file health attribution and targeted retry."
---

# Failing drives & disk imaging

If a drive has bad sectors or failing heads, running a file-recovery scan directly against it is a gamble. Filesystem recovery seeks back and forth across the disk, and every retry on a bad sector adds heat and wear. The right move is to **triage the drive first**, **image it once** to a healthy destination, then unplug the failing drive and run all your scans against the image file.

## 60-second pre-scan triage (`bib triage`)

Before committing to a multi-hour scan or imaging pass, run BringItBack's non-invasive pre-scan triage (available automatically in the desktop UI or via `bib triage`):

```sh
bib triage /dev/disk4
bib triage sdcard.img --flash --json
```

Within a bounded read-only budget (under 60 seconds), triage samples the drive and flags common failure traps upfront:

- **Zero-byte / No Media flash controllers:** Controller reports `0 Bytes` or fails immediately (requires lab-level NAND/chip-off recovery).
- **S.M.A.R.T. health & Drive-Managed SMR (DM-SMR) risk:** Flags reallocated/pending/uncorrectable sectors, critical SSD wear, and SMR drives where background TRIM/garbage collection can wipe deleted sectors while powered on.
- **TRIM-zeroed SSDs & Sony/flash `CMD38` `SD_ERASE`:** Samples unallocated regions for uniform `0x00` or `0xFF` erase fills so you know early if flash blocks were already cleared.
- **Counterfeit / capacity-spoofed SD cards & USB sticks:** Checks standard power-of-two NAND boundaries (`4`–`256 GiB`) for wrap-around mirrors or sharp zero/`0xFF` tails.
- **Rolling read-latency cliffs & read errors:** Tracks read-latency percentiles (`p50` vs. `p99`) and consecutive slow reads to spot thermal throttling or failing heads before they lock up.
- **Encryption & WD USB-bridge enclosures:** Detects high-entropy encrypted regions and Western Digital USB-to-SATA hardware bridge key sectors (`My Book` / `My Passport`).
- **Specialized NTFS & partition hazards:** Detects Windows Media Creation Tool `ESD-USB` partial overwrites (`bib esd`), interrupted partition moves/resizes (`bib scan --stitch`), and OneDrive / Cloud Files online-only placeholder stubs.

## Check S.M.A.R.T. health

BringItBack also reads S.M.A.R.T. attributes directly on the home screen, or from the CLI with:

```sh
bib devices --smart
```

When BringItBack sees `WARNING` or `FAILING` status — reallocated sectors, pending sectors, uncorrectable errors, or critical SSD wear — it recommends imaging the drive first.

**Stop and call a lab instead** if the drive is making loud metallic clicking/scraping sounds, doesn't spin up, reports `0 Bytes / No Media`, or disappears from the OS immediately after power-on. Software imaging cannot fix mechanical head failure, and repeated power cycles can scratch the platters.

## How multi-pass (`ddrescue`-style) imaging works

Ordinary tools like `dd` or Finder copy either abort on the first read error or hammer a single bad sector until the drive locks up. BringItBack's disk imager uses a four-phase rescue strategy:

1. **Copying:** Reads large healthy regions quickly. When it hits consecutive read errors — or slow regions below `--min-read-rate` / slower than `--slow-timeout-ms` — it skips forward (backing off up to `--skip-size`, e.g. `64M`) so it rescues as much good data as possible while the drive is still alive. With `--pause-on-cliff`, it automatically checkpoints the mapfile and pauses cleanly if rolling read latency spikes sharply.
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
# Standard rescue pass with mapfile, latency-cliff auto-pause, and 2 retry passes
bib image /dev/disk4 /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map \
  --min-read-rate 1M \
  --pause-on-cliff \
  --retries 2
```

If the drive overheats, trips `--pause-on-cliff`, disconnects, or you stop the job early, let it cool down and run the **exact same command** again. Because `--mapfile` already exists, `bib image` resumes right where it left off and never re-reads sectors it already rescued.

### Useful imaging flags for dying drives

| Flag | When to use it |
| --- | --- |
| `--no-retry` | Copy healthy regions only — skip trimming, splitting, and retries. Fastest way to grab good data off a drive that only stays online for a few minutes. You can run a second pass later without `--no-retry` using the same `--mapfile`. |
| `--reverse` | Run the first copying pass backwards from the end of the disk. Helpful if the failing head/platter damage is concentrated near the start of the drive. |
| `--skip-size 64M` | Control the maximum jump after consecutive errors (`0` disables skipping). |
| `--min-read-rate 1M` | Skip ahead over slow/struggling regions during copying when throughput drops below the given bytes/sec threshold. |
| `--slow-timeout-ms 2500` | Trigger skip-ahead during copying when a single read chunk exceeds this latency threshold in milliseconds. |
| `--pause-on-cliff` | Automatically pause and checkpoint the mapfile when a rolling read-latency cliff is detected, so a thermally stressed or degrading drive can rest. |
| `--map bad-ranges.json` | Write a JSON summary of unreadable byte ranges when done. |
| `--optical` | Apply optical rescue defaults (2048-byte sectors, 64 KiB chunks, 1 MiB radial-scratch skip-ahead, 2 retries). Enabled automatically when imaging a physical CD/DVD/Blu-ray drive or optical image. |

## Optical discs (CD / DVD / Blu-ray)

Scratched CDs, DVDs, and unfinalized camcorder mini-DVDs benefit from the same image-first workflow. When you pick a physical optical drive in **Create Disk Image** (or run `bib image` against `/dev/sr0`, `\\.\CdRom0`, or a macOS optical `/dev/rdiskN`), BringItBack automatically switches to 2048-byte sector alignment, 64 KiB chunks, 1 MiB skip-ahead, and 2 retry passes, and saves to `.iso` by default. Note that on severe scratches, the operating system's own drive controller may still spend several seconds retrying a bad sector before reporting an I/O error.

## After imaging: mapfile-aware recovery & targeted sector retry

Once the image is done, disconnect the failing drive and scan the `.img` file normally:

```sh
bib inspect /Volumes/Backup/failing.img
bib scan /Volumes/Backup/failing.img -m full -s /Volumes/Backup/failing.bibscan
```

Exit code `3` from `bib image` means the copy finished, but some bad sectors remained unreadable (those gaps are zero-filled in the `.img` file). Instead of guessing which files were affected — or wasting a dying drive's remaining hours re-imaging empty free space — use BringItBack's **mapfile overlay** (`bib mapfile` or the mapfile overlay panel in the desktop app):

1. **Attribute bad sectors to exact files (`bib mapfile health`):** Cross-references every file's physical extents in the `.bibscan` session against the GNU `ddrescue` or JSON mapfile to list clean vs. damaged files and exact unreadable byte counts.
2. **Export a GNU `ddrescue -m` domain map (`bib mapfile domain`):** Writes a standard domain mapfile covering only the files you actually care about (add `--bad-only` to target only their unreadable ranges) so you can feed it straight into `ddrescue -m`.
3. **1-click / targeted sector re-imaging (`bib mapfile retry`):** Re-reads **only** the unreadable sectors of your selected files directly from the original failing drive, patching the existing `.img` and updating the mapfile atomically.

```sh
# 1. See which files in the scan overlap unreadable sectors in failing.map
bib mapfile health /Volumes/Backup/failing.bibscan --mapfile /Volumes/Backup/failing.map --damaged-only

# 2. Export a GNU ddrescue (-m) domain mapfile for just the bad sectors of entry IDs 42 and 99
bib mapfile domain /Volumes/Backup/failing.bibscan --mapfile /Volumes/Backup/failing.map \
  --ids 42,99 --bad-only -o /Volumes/Backup/priority.domain.map

# 3. Or let BringItBack re-image ONLY those files' unreadable sectors directly into failing.img
bib mapfile retry /dev/disk4 \
  --image /Volumes/Backup/failing.img \
  --mapfile /Volumes/Backup/failing.map \
  --session /Volumes/Backup/failing.bibscan \
  --ids 42,99 --retries 5
```
