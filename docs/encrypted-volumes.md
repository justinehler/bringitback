---
title: "Encrypted volumes"
category: "damaged-encrypted"
order: 3
summary: "How BringItBack unlocks FileVault, BitLocker, LUKS1/2, VeraCrypt/TrueCrypt, native ZFS, and native bcachefs volumes strictly read-only."
---

# Encrypted volumes

BringItBack can inspect, scan, and recover files from encrypted drives and disk images as long as you have the password, passphrase, or recovery key. Decryption happens strictly **read-only in memory** — nothing is written to the source disk, and credentials are wiped from memory when the command finishes.

BringItBack does **not** bypass or crack encryption. Without valid credentials, encrypted sectors look like random noise and neither filesystem recovery nor raw carving can read them.

## Supported encryption schemes

| Scheme | Accepted credentials | Notes |
| --- | --- | --- |
| **APFS FileVault** | User password or Personal Recovery Key (PRK) | Unlocks software-wrapped FileVault volumes. See note below on Apple Silicon / T2 hardware-bound keys. |
| **BitLocker** | Passphrase or 48-digit recovery password (`123456-...`) | Reads FVE metadata and key protectors read-only. You can pass the 48-digit key via `--recovery-key` or `BIB_RECOVERY_KEY`. |
| **LUKS1 / LUKS2** | Passphrase (PBKDF2 and Argon2id keyslots) | Automatically detects LUKS headers and unlocks the inner filesystem (ext4, Btrfs, XFS, LVM, etc.) transparently. |
| **VeraCrypt / TrueCrypt** | Passphrase + optional `--pim` and `--hidden` | Because VeraCrypt/TrueCrypt headers have no plaintext signature, tell BringItBack explicitly (`--veracrypt`, `--pim <N>`, or `--hidden`). |
| **Native ZFS encryption** | Passphrase (`keyformat=passphrase`), 64-hex key (`keyformat=hex`), or raw 32-byte key | Pass the 64-hex wrapping key via `--recovery-key` or `--password-file` / `--password`. |
| **Native bcachefs encryption** | Passphrase | Unlocks encrypted bcachefs superblocks and extents transparently during `inspect` and `scan`. |

## Hardware-locked Mac drives (T2 & Apple Silicon)

On Macs with a T2 chip or Apple Silicon, the internal SSD is hardware-encrypted by the Secure Enclave / UID key even when FileVault is turned off. A raw disk image taken from that internal SSD cannot be decrypted on another machine.

When BringItBack detects a hardware-locked APFS volume, `bib inspect` and the desktop UI report the exact reason upfront instead of failing with a cryptic error. On the same Mac, you can still scan mounted external FileVault drives or software-encrypted APFS disk images normally.

## Passing credentials safely on the CLI

Avoid typing passwords directly after `--password` on the command line — shell history and `ps` can expose them to other local users. Use one of these instead:

1. **`--password-file <FILE>`** — Reads the passphrase from the first line of a local file.
2. **`--ask-password`** — Prompts interactively on the terminal with echo disabled.
3. **Environment variables** — `BIB_PASSWORD` for passphrases, `BIB_RECOVERY_KEY` for BitLocker 48-digit recovery keys, FileVault PRKs, or ZFS 64-hex wrapping keys.

## CLI examples

### Inspect and scan an encrypted partition directly

```sh
# APFS FileVault, LUKS1/2, native ZFS, or native bcachefs using a password file
bib inspect /dev/disk4 --password-file /path/to/pass.txt
bib scan /dev/disk4 -p 2 -m deep --password-file /path/to/pass.txt -s /Volumes/Backup/unlocked.bibscan
```

### BitLocker with a 48-digit recovery password

```sh
BIB_RECOVERY_KEY="123456-123456-123456-123456-123456-123456-123456-123456" \
  bib scan /dev/disk4 -p 1 -m full -s /Volumes/Backup/bitlocker.bibscan
```

### VeraCrypt / TrueCrypt (including PIM and hidden volumes)

```sh
# Standard VeraCrypt volume with custom PIM
bib scan container.vc --whole --veracrypt --pim 485 --ask-password -s /Volumes/Backup/vc.bibscan

# Hidden volume inside a VeraCrypt container
bib scan container.vc --whole --hidden --ask-password -s /Volumes/Backup/vc-hidden.bibscan
```

### Export a decrypted plaintext image (`bib unlock -o`)

If you want to decrypt a LUKS, BitLocker, or VeraCrypt container once into a raw plaintext image (for example, to inspect it with another tool), use `bib unlock`:

```sh
bib unlock /dev/disk4 -p 1 --password-file /path/to/pass.txt -o /Volumes/Backup/plaintext.img
```

Keep in mind that `plaintext.img` is **unencrypted** on disk — store it somewhere safe and delete it when your recovery is done. Like `bib recover` and `bib image`, `bib unlock -o` enforces the same-device guard so it won't write back onto the source drive.
