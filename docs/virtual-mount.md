---
title: "Virtual read-only mount"
category: "scanning-recovery"
order: 4
summary: "Browse a scan session directly in Finder or your Linux file manager as a read-only folder — without copying everything to another drive first."
---

# Virtual read-only mount

Sometimes you don't want to export 200 GB of recovered files just to figure out which project folder or video clip is the right one. BringItBack's **Virtual Mount** exposes a scan session as a normal read-only folder on your computer so you can browse it in Finder, Spotlight/Quick Look, VLC, Lightroom, or any terminal tool.

## How it works (no kernel extensions needed)

BringItBack runs a small, strictly read-only **NFSv3 + MOUNTv3** server bound to `127.0.0.1` (loopback only) on an ephemeral TCP port, and mounts it using your operating system's built-in NFS client.

- **No macFUSE, FUSE-T, or kernel extensions required** on macOS, and no FUSE setup on Linux.
- **Strictly read-only:** Every write/delete/rename RPC returns `NFS3ERR_ROFS`. Reads go straight to the source drive or disk image on demand — nothing is copied or cached to disk.
- **Loopback & owner-restricted by default:** The server refuses non-loopback connections and restricts reads to the owner of the mount folder (and root) unless you pass `--allow-other`.
- **Safe names:** Colliding siblings (such as a live file and its deleted versions) get deterministic ` (1)`, ` (2)` suffixes, and symlinks/special files are omitted.

## Platform support

- **macOS:** Supported out of the box via `/sbin/mount_nfs`.
- **Linux:** Supported via `mount -t nfs` (requires `nfs-common` / `nfs-utils` if not already installed, and typically `sudo` to mount).
- **Windows:** Automatic OS mounting of the loopback NFS server is currently supported on macOS and Linux. On Windows, you can still use the desktop app's built-in browser and previews, or start the server with `--no-mount` if you use an external NFSv3 client.

## Mounting from the desktop app

1. Open a completed `.bibscan` session.
2. Click **Mount Read-Only** and pick an empty folder as the mount point.
3. Browse the mounted folder in Finder or your file manager.
4. Click **Unmount** when you're done (close any apps holding files open in that folder first).

## Mounting from the CLI

```sh
# Mount a saved session on an empty folder (created automatically if missing)
bib mount drive4.bibscan ~/Recovered-view

# Or scan and mount a disk image in one step
bib mount /path/to/disk.img ~/Recovered-view -m deep
```

Press `Ctrl+C` (or `Enter` in an interactive terminal) to cleanly unmount and shut down the loopback server.

### Useful flags

| Flag | What it does |
| --- | --- |
| `--no-mount` | Start the loopback NFSv3 server and print the exact OS mount command instead of running `mount` automatically. |
| `--port <N>` | Bind a specific TCP port on `127.0.0.1` instead of choosing a free ephemeral port. |
| `--allow-other` | Allow other local users on the machine to read the mounted files (default: mount folder owner and root only). |
| `--json` | Print server address, port, export path, and mount command as JSON once ready. |

### Manual mount commands (`--no-mount`)

If you run `bib mount --no-mount session.bibscan ~/Recovered-view` (for example on Linux when you want to run `sudo mount` yourself), `bib` generates a unique per-mount export path (`/bib-<32-hex-token>`) and prints the exact command with the active port and token:

```sh
# macOS example
/sbin/mount_nfs -o rdonly,nolocks,vers=3,tcp,soft,intr,timeo=10,retrans=3,rsize=65536,port=54321,mountport=54321 127.0.0.1:/bib-<token> ~/Recovered-view

# Linux example
sudo mount -t nfs -o ro,nolock,vers=3,proto=tcp,mountproto=tcp,soft,timeo=50,retrans=3,rsize=65536,port=54321,mountport=54321 127.0.0.1:/bib-<token> ~/Recovered-view
```

When finished, unmount with `umount ~/Recovered-view` (or `diskutil unmount ~/Recovered-view` on macOS) before stopping `bib mount`.
