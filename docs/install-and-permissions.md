---
title: "Installing & permissions"
category: "start-here"
order: 2
summary: "How to install the BringItBack desktop app and bib CLI on macOS, Windows, and Linux, and grant read-only access to raw drives."
---

# Installing & permissions

Prebuilt installers for the desktop app and standalone archives for the `bib` CLI are published on the [GitHub Releases](https://github.com/justinehler/bringitback/releases) page, along with SHA-256 checksums (`checksums.txt`).

Reading raw block devices (`/dev/rdisk*`, `\\.\PhysicalDrive*`, `/dev/sd*`) requires elevated permissions on every operating system. BringItBack only ever opens drives **read-only**, and if you're scanning a disk image file (`.img`, `.dmg`, `.vmdk`, `.E01`, etc.), you don't need elevated privileges at all.

## macOS

1. Download the universal `.dmg` (Apple Silicon + Intel, signed and notarized).
2. Open the `.dmg` and drag **BringItBack** into `/Applications`.
3. Launch the app.

### Permissions on macOS

- **Full Disk Access (recommended):** Open **System Settings → Privacy & Security → Full Disk Access** and enable BringItBack. This lets the app read protected locations and disk metadata without extra prompts.
- **Elevated read-only helper:** Reading raw physical drives (`/dev/rdisk*`) requires root privileges on macOS. When you pick a physical drive, BringItBack asks macOS to authorize its read-only helper (`bib helper --read-only`). The helper only serves read requests over stdin/stdout and rejects any write operation.
- **APFS system volumes and SIP:** On Apple Silicon Macs, macOS System Integrity Protection restricts raw reads on the live internal boot volume (`disk0`/`disk3`). You can still scan external drives, disk images, and mounted snapshots normally.

## Windows

1. Download the `.msi` or `.exe` installer from Releases and run it.
2. When you need to scan a physical drive or partition (`\\.\PhysicalDrive0`, `\\.\D:`), run BringItBack **as Administrator** (right-click → *Run as administrator*), or approve the UAC prompt when scanning a raw disk.

Notes for Windows:

- Disk image files don't require Administrator rights.
- Some third-party antivirus suites flag raw disk reads; if a scan gets `Access is denied` even as Administrator, check your security software's ransomware or disk-protection logs.

## Linux

Packages are available as `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL/openSUSE), and `.tar.gz` archives:

```sh
# Debian / Ubuntu
sudo apt install ./bringitback_*.deb

# Fedora / RHEL
sudo dnf install ./bringitback-*.rpm
```

### Raw device permissions on Linux

By default, block devices like `/dev/sda` or `/dev/nvme0n1` are owned by `root:disk` (`0660`). You have two clean options:

1. **Polkit / elevated helper (recommended):** When you open a raw drive in the desktop app, BringItBack invokes its read-only helper with `pkexec` so the desktop UI itself stays unprivileged.
2. **`disk` group (for frequent CLI use):** Adding your user to the `disk` group lets `bib` read raw drives without `sudo`, though note that `disk` group membership is effectively root-equivalent on Linux. For one-off CLI runs, `sudo bib ...` is safer.

```sh
sudo bib devices --smart
sudo bib scan /dev/sdb -m deep -s /mnt/backup/sdb.bibscan
```

If you run `sudo bib scan`, remember that the `.bibscan` session file will be owned by `root` unless you `chown` it afterward (or pass `-s` in a folder you own).

## Installing the `bib` CLI

Standalone `bib` binaries are included in the platform archives on the Releases page. Extract the archive and place `bib` somewhere on your `PATH` (for example `/usr/local/bin/bib` on macOS/Linux, or a folder on `PATH` on Windows):

```sh
bib --version
bib --help
```

You can also install shell completions and man pages directly from `bib`:

```sh
# Generate man pages
sudo bib man -o /usr/local/share/man/man1

# Shell completions (bash, zsh, fish, powershell, elvish)
bib completions zsh > "${fpath[1]}/_bib"
```

See the full [CLI Reference](cli.md) for all subcommands and scripting flags.
