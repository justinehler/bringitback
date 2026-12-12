---
title: "Troubleshooting & FAQ"
category: "cli-troubleshooting"
order: 2
summary: "Answers to common recovery issues: TRIM-zeroed SSD files, Partial/Overwritten health indicators, permission denied errors, locked drives, and exporting diagnostics or HTML reports."
---

# Troubleshooting & FAQ

## Why did my deleted file recover as all zeros or fail to open?

If the file lived on an **SSD** (especially an internal NVMe/SATA SSD or a modern USB-C enclosure), the operating system almost certainly sent a **TRIM/UNMAP** command after deletion. Once the drive processes TRIM, its controller returns zeros for those blocks — the original data is gone at the flash level.

To check before exporting:

- Run your scan with `--verify` (or enable content verification in the desktop app) so BringItBack probes deleted extents and flags zeroed or overwritten files.
- Check whether your filesystem has **checkpoints or snapshots** (`bib inspect <source>`). Blocks referenced by an APFS, Btrfs, or ZFS snapshot are protected from TRIM.
- If the file is a truncated JPEG or an unfinalized MP4/MOV camera recording (not zeroed, just missing its end/index), try `bib repair`.

## What do Intact, Partial, Overwritten, and Unknown mean?

BringItBack scores each file's recovery health based on the filesystem's allocation bitmap and optional `--verify` block probes:

- **Intact:** Every block of the file is still free (not reused by another live file) and, when verified, has readable non-zero content.
- **Partial:** Some blocks have been reused or overwritten; the intact percentage shows roughly how much of the file is still there. Text, logs, and some JPEGs/videos may still be partly salvageable; compressed archives (`.zip`, `.7z`) and encrypted files usually won't open if blocks are missing.
- **Overwritten:** All of the file's original blocks have been reused by other data or TRIM-zeroed.
- **Unknown:** The filesystem or raw carving pass didn't have enough allocation information to score the blocks — check the inline preview to be sure.

## "Permission denied" or "Access is denied" when opening a drive

Reading raw physical disks requires elevated permissions on every OS:

- **macOS:** Grant **Full Disk Access** in System Settings → Privacy & Security, and approve the read-only helper prompt when selecting a physical drive. Note that macOS SIP restricts raw access to the live internal boot volume on Apple Silicon Macs.
- **Windows:** Right-click BringItBack (or your terminal for `bib`) and choose **Run as administrator**. If it still fails, check whether third-party antivirus or ransomware protection is blocking raw disk reads.
- **Linux:** Use the desktop app's polkit prompt, or run `sudo bib ...` from the terminal.

See [Installing & permissions](install-and-permissions.md) for full platform setup.

## Why does BringItBack say a drive is "hardware-locked" or won't unlock?

- **Macs with T2 or Apple Silicon:** The internal SSD is encrypted by hardware keys bound to the Mac's Secure Enclave. A raw image of that SSD cannot be decrypted on another computer.
- **VeraCrypt / TrueCrypt:** These volumes intentionally have no plaintext signature on disk. On the CLI, pass `--veracrypt` (or `--pim <N>` / `--hidden`) so BringItBack knows to try VeraCrypt decryption.
- **BitLocker:** Make sure you're entering the 48-digit recovery password (`123456-123456-...`) via `--recovery-key` or `BIB_RECOVERY_KEY` (or the volume passphrase via `--password-file` / `--ask-password`).

## "Destination is on the same physical disk as the source"

BringItBack blocks writing recovered files, disk images, reports, or decrypted images back onto the same physical disk you're reading from — even to a different partition on that disk. Pick a folder on a separate external drive, second internal disk, or network share.

If you're working purely with a disk image file (`.img`, `.dmg`) stored on your main drive and want to export recovered files to another folder on that same drive, you can override the guard on the CLI with `--allow-same-device`. Never use that flag on a live physical drive you're recovering from.

## My drive disconnects, slows to a crawl, or throws I/O errors mid-scan

Stop scanning the drive directly. Those are classic signs of failing sectors or a dying USB bridge. Image the drive first with `bib image <source> <dest.img> --mapfile rescue.map` (use `--no-retry` on the first pass if the drive keeps dropping offline), then scan the resulting `.img` file. See [Failing drives & disk imaging](failing-drives-and-imaging.md).

## Exporting HTML recovery reports & diagnostics

If you need a shareable summary of what was found — for yourself, a client, or a bug report — you can generate a self-contained offline HTML health and recoverability report from any saved `.bibscan` session:

```sh
bib report /Volumes/Backup/drive4.bibscan --smart -o /Volumes/Backup/drive4-report.html
```

The HTML report includes file/size recoverability totals, top folders (configurable with `--folders N`), and optional S.M.A.R.T. health — with no external network requests or tracking.

When filing an issue on [GitHub Issues](https://github.com/justinehler/bringitback/issues), include your OS version, `bib --version`, the output of `bib inspect <source> --json` (remove any personal volume labels you don't want public), and the exact error message.
