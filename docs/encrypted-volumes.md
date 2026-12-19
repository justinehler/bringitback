---
title: "Encrypted volumes"
category: "damaged-encrypted"
order: 3
summary: "Read-only unlock for FileVault (APFS & Core Storage), BitLocker (incl. interrupted conversion), LUKS1/2, VeraCrypt/TrueCrypt, WD USB-bridge enclosures, encrypted disk images, and native ZFS/bcachefs."
---

# Encrypted volumes

BringItBack can inspect, scan, and recover files from encrypted drives and disk images as long as you have the password, passphrase, or recovery key (or, for Western Digital USB-bridge enclosures with no user password set, the bridge's factory default key). Decryption happens strictly **read-only in memory** — nothing is written to the source disk, and credentials are wiped from memory when the command finishes.

BringItBack does **not** bypass or crack encryption. Without valid credentials, encrypted sectors look like random noise and neither filesystem recovery nor raw carving can read them.

## Supported encryption schemes

| Scheme | Accepted credentials | Notes |
| --- | --- | --- |
| **APFS FileVault** | User password or Personal Recovery Key (PRK) | Unlocks software-wrapped FileVault volumes. See note below on Apple Silicon / T2 hardware-bound keys. |
| **Apple Core Storage (HFS+ FileVault 2)** | User passphrase or Personal Recovery Key (`XXXX-XXXX-...`) | Auto-assembles single-PV and 2-disk Fusion Drive Core Storage groups and unlocks FileVault 2 logical volumes via `bib raid assemble` or the RAID Builder. |
| **BitLocker** | Passphrase or 48-digit recovery password (`123456-...`) | Reads FVE metadata and key protectors read-only (including BitLocker To Go and **interrupted encryption/decryption boundary stitching**). Pass the 48-digit key via `--recovery-key` or `BIB_RECOVERY_KEY`. |
| **LUKS1 / LUKS2** | Passphrase (PBKDF2 and Argon2id keyslots) | Automatically detects LUKS headers and unlocks the inner filesystem (ext4, Btrfs, XFS, LVM, etc.) transparently. |
| **VeraCrypt / TrueCrypt** | Passphrase + optional `--pim` and `--hidden` | Because VeraCrypt/TrueCrypt headers have no plaintext signature, tell BringItBack explicitly (`--veracrypt`, `--pim <N>`, or `--hidden`). |
| **Western Digital USB-bridge** | Empty default password (no user password set) or user password | Virtual decryption for shucked or imaged `My Book` / `My Passport` drives (`JMS538S`, `INIC-1607E`, `SW6316`, `OXUF934DS`, `JMS567`/XTS). Mapfile-aware so zeroed bad sectors aren't turned into noise. |
| **Encrypted disk images** | Passphrase | Supports encrypted Apple **DMG v2 (`encrcdsa`)**, encrypted Apple **`.sparsebundle`**, and encrypted **QCOW2 (`QCOW_CRYPT_LUKS`)**. |
| **Native ZFS encryption** | Passphrase (`keyformat=passphrase`), 64-hex key (`keyformat=hex`), or raw 32-byte key | Pass the 64-hex wrapping key via `--recovery-key` or `--password-file` / `--password`. |
| **Native bcachefs encryption** | Passphrase | Unlocks encrypted bcachefs superblocks and extents transparently during `inspect` and `scan`. |

## Western Digital USB-bridge decryption (`--wd-bridge`)

Many Western Digital external enclosures (`My Book`, `My Passport`) transparently encrypt every sector with an AES key stored in a hidden key sector near the end of the physical disk — even if you never configured a password (the bridge wraps the Data Encryption Key with an empty factory password). If the USB bridge fails and you shuck the bare SATA drive or image it directly, the disk looks completely scrambled.

BringItBack detects and virtually decrypts five WD bridge controller families read-only:

- **JMicron JMS538S / JMS538** (`0x01 0x57 0x44` / `WDv1`, AES-256-ECB with 32-bit word swap)
- **Initio INIC-1607E** (`WD\x01\x14`, AES-256-ECB / AES-128-ECB)
- **Symwave SW6316** (`WMYS`, AES-256-XTS / AES-256-ECB)
- **Oxford / PLX OXUF934DS** (`OXFD`, AES-128-ECB with 32-bit word swap)
- **JMicron JMS567 / JMS579 & newer XTS bridges** (`WDX1` / `WDv2`, IEEE P1619 AES-256-XTS)

**Mapfile-aware decryption:** When a damaged WD drive is imaged with `bib image` or GNU `ddrescue`, unreadable sectors are zero-filled in the raw `.img`. Decrypting an all-zero sector blindly would turn it into high-entropy garbage. BringItBack preserves flagged bad ranges and zeroed sectors as zeros so filesystem parsers and carvers don't choke on them.

```sh
# Triage automatically detects WD bridge key sectors
bib triage shucked-wd.img

# Scan a shucked WD drive with factory default (no user password)
bib scan shucked-wd.img --wd-bridge -m full -s /Volumes/Backup/wd.bibscan

# Scan a password-protected WD drive
bib scan shucked-wd.img --wd-bridge --ask-password -m full -s /Volumes/Backup/wd.bibscan
```

## Interrupted BitLocker encryption or decryption

If power failed or a drive was unplugged while Windows was midway through turning BitLocker on or off, only part of the volume is encrypted while the rest remains plaintext. With your valid passphrase or 48-digit recovery password, BringItBack reads the BitLocker FVE conversion metadata (`PAUSED_ENCRYPTING`, `PAUSED_DECRYPTING`, `SWITCHING`, `DECRYPTING`), maps relocated volume-header sectors back in place, decrypts the encrypted range, and passes through plaintext sectors beyond the conversion boundary automatically.

## Encrypted disk images (DMG, `.sparsebundle`, QCOW2-LUKS)

BringItBack unlocks encrypted container images strictly read-only in memory and hands the decrypted virtual block device straight to its partition and filesystem drivers:

- **Apple DMG v2 (`encrcdsa`)** — PBKDF2-HMAC-SHA1 key derivation with 3DES-EDE3-CBC or AES-128/256-CBC keyblob unwrapping and per-chunk AES-CBC decryption.
- **Encrypted Apple `.sparsebundle`** — parses `token` (`encrcdsa` v2) and `Info.plist` (falling back to `Info.bckup`) and decrypts `bands/<hex>` chunks while preserving sparse holes.
- **Encrypted QCOW2 (`QCOW_CRYPT_LUKS`)** — unlocks the embedded LUKS header and decrypts allocated clusters using QEMU host-offset sector IVs.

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
