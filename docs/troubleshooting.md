---
title: "Troubleshooting & FAQ"
category: "cli-troubleshooting"
order: 2
summary: "Answers to common recovery issues: TRIM-zeroed SSDs, SD_ERASE and counterfeit SD cards, OneDrive stubs, verification verdicts, permissions, locked/WD-bridge drives, and HTML reports."
---

# Troubleshooting & FAQ

## Why did my deleted file recover as all zeros or fail to open?

There are four common hardware and OS reasons a deleted file reads back as zeros or empty — run `bib triage <source>` first to identify which one you're dealing with:

- **SSD TRIM / UNMAP (or DM-SMR background TRIM):** On internal NVMe/SATA SSDs, modern USB-C enclosures, and Drive-Managed SMR (DM-SMR) hard drives, the OS sends TRIM/UNMAP after deletion. Once processed, those blocks return zeros at the firmware level. Check `bib inspect <source>` for **checkpoints, snapshots, or offline Windows VSS shadow copies** — blocks pinned by a snapshot are protected from TRIM.
- **Sony cameras & flash `CMD38` (`SD_ERASE`):** Some cameras (notably Sony Alpha bodies during in-camera format) issue SD `CMD38` erase commands that clear flash blocks to `0x00` or `0xFF`. Triage (`bib triage <source> --flash`) detects uniform erase fills in seconds.
- **Counterfeit / capacity-spoofed SD cards & USB sticks:** Fake cards advertise e.g. 128 GB or 512 GB while having only 8–32 GB of real NAND, wrapping or zeroing writes past the real boundary. `bib triage --flash` probes standard power-of-two NAND boundaries and warns you immediately.
- **OneDrive / Cloud Files online-only stubs (NTFS):** Windows Files On-Demand placeholders have a filename and reported size in `$MFT`, but carry a Cloud Files reparse tag (`0x9000_*1A`) and zero local data blocks. BringItBack flags these stubs directly so you know to check OneDrive/iCloud/Dropbox cloud trash instead of trying to recover empty local extents.

If the file is **not** zeroed, just truncated or unfinalized (for example, a camera battery died mid-recording or a JPEG lost its header), try `bib repair` (including `--reference` for JPEG, HEIC, or audio-preserving MP4/MOV repair) or `bib video-reassemble`.

## What do the health statuses & verification verdicts mean?

BringItBack scores each file's recovery health from filesystem allocation bitmaps and (with `--verify`) full-decode structural payload validation:

- **Intact:** Every block of the file is still free (not reused) and, when verified, its payload decoded cleanly.
- **Repairable:** Container or header damage was detected (such as a truncated JPEG or missing-`moov` MP4/MOV) that can likely be repaired with `bib repair` or `bib video-reassemble`.
- **Truncated / Partial:** Some blocks were reused, overwritten, or cut short; partial content (text, logs, top portion of a JPEG, or earlier video frames) may still be salvageable, whereas compressed archives (`.zip`, `.7z`) and encrypted files generally require all blocks.
- **Corrupt / Overwritten:** Internal decoding failed because the file's original blocks were overwritten by newer data.
- **TRIM-Zeroed:** Blocks read back as all zeros (or flash erase pattern), indicating TRIM/UNMAP or `SD_ERASE` cleared the data.
- **Unknown:** The filesystem or raw carving pass didn't have enough allocation information to score the blocks — run `--verify` or check the inline preview to be sure.

If you imaged a failing drive with a mapfile, run `bib mapfile health <session> --mapfile <file.map>` to see exactly which files overlap unreadable sectors, and `bib mapfile retry` to re-image only those sectors.

## "Permission denied" or "Access is denied" when opening a drive

Reading raw physical disks requires elevated permissions on every OS:

- **macOS:** Grant **Full Disk Access** in System Settings → Privacy & Security, and approve the read-only helper prompt when selecting a physical drive. Note that macOS SIP restricts raw access to the live internal boot volume on Apple Silicon Macs.
- **Windows:** Right-click BringItBack (or your terminal for `bib`) and choose **Run as administrator**. If it still fails, check whether third-party antivirus or ransomware protection is blocking raw disk reads.
- **Linux:** Use the desktop app's polkit prompt, or run `sudo bib ...` from the terminal.

See [Installing & permissions](install-and-permissions.md) for full platform setup.

## Why does BringItBack say a drive is "hardware-locked" or won't unlock?

- **Macs with T2 or Apple Silicon:** The internal SSD is encrypted by hardware keys bound to the Mac's Secure Enclave. A raw image of that SSD cannot be decrypted on another computer.
- **Shucked Western Digital external drives (`My Book`, `My Passport`):** Many WD USB enclosures encrypt every sector with a bridge key even if you never set a password. Run `bib triage` to confirm the bridge chipset, then scan with `bib scan <source> --wd-bridge` (add `--ask-password` only if you set a WD password).
- **VeraCrypt / TrueCrypt:** These volumes intentionally have no plaintext signature on disk. On the CLI, pass `--veracrypt` (or `--pim <N>` / `--hidden`) so BringItBack knows to try VeraCrypt decryption.
- **BitLocker (including interrupted encryption/decryption):** Make sure you're entering the 48-digit recovery password (`123456-123456-...`) via `--recovery-key` or `BIB_RECOVERY_KEY` (or the volume passphrase via `--password-file` / `--ask-password`). Interrupted BitLocker conversions are stitched automatically once valid credentials are supplied.
- **Encrypted disk images:** Pass `--password-file` or `--ask-password` to unlock encrypted Apple DMG v2 (`encrcdsa`), encrypted `.sparsebundle`, or encrypted QCOW2-LUKS images.

## "Destination is on the same physical disk as the source"

BringItBack blocks writing recovered files, disk images, reports, or decrypted images back onto the same physical disk you're reading from — even to a different partition on that disk. Pick a folder on a separate external drive, second internal disk, or network share.

If you're working purely with a disk image file (`.img`, `.dmg`) stored on your main drive and want to export recovered files to another folder on that same drive, you can override the guard on the CLI with `--allow-same-device`. Never use that flag on a live physical drive you're recovering from.

## My drive disconnects, slows to a crawl, or throws I/O errors mid-scan

Stop scanning the drive directly. Those are classic signs of failing sectors, thermal throttling, or a dying USB bridge. Image the drive first with `bib image <source> <dest.img> --mapfile rescue.map --min-read-rate 1M --pause-on-cliff` (add `--no-retry` on the first pass if the drive keeps dropping offline), then scan the resulting `.img` file and use `bib mapfile retry` only on the specific files you need. See [Failing drives & disk imaging](failing-drives-and-imaging.md).

## Exporting HTML recovery reports & diagnostics

If you need a shareable summary of what was found — for yourself, a client, or a bug report — you can generate a self-contained offline HTML health and recoverability report from any saved `.bibscan` session:

```sh
bib report /Volumes/Backup/drive4.bibscan --smart -o /Volumes/Backup/drive4-report.html
```

The HTML report includes file/size recoverability totals, top folders (configurable with `--folders N`), and optional S.M.A.R.T. health — with no external network requests or tracking.

When filing an issue on [GitHub Issues](https://github.com/justinehler/bringitback/issues), include your OS version, `bib --version`, the output of `bib inspect <source> --json` (remove any personal volume labels you don't want public), and the exact error message.
