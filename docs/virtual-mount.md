---
title: "Virtual read-only mount"
category: "scanning-recovery"
order: 4
summary: "Browse a scan session directly in Finder, Linux file managers, or Windows File Explorer as a read-only folder via loopback NFSv3 or driver-free loopback WebDAV."
---

# Virtual read-only mount

Sometimes you don't want to export 200 GB of recovered files just to figure out which project folder or video clip is the right one. BringItBack's **Virtual Mount** exposes a scan session as a normal read-only folder or drive letter on your computer so you can browse it in Finder, Windows File Explorer, Spotlight/Quick Look, VLC, Lightroom, or any terminal tool.

## How it works (no kernel extensions or FUSE drivers needed)

BringItBack runs a small, strictly read-only loopback server bound to `127.0.0.1` on an ephemeral TCP port and mounts it using your operating system's built-in client:

- **macOS & Linux (default: loopback NFSv3 + MOUNTv3):** Uses `/sbin/mount_nfs` (macOS) or `mount -t nfs` (Linux) — no macFUSE, FUSE-T, or kernel extensions required.
- **Windows (default: driver-free loopback WebDAV) — or any OS with `--webdav`:** Runs an HTTP/1.1 + RFC 4918 WebDAV server at `http://127.0.0.1:<port>/bib-<token>/` and maps a drive letter via Windows' built-in `WebClient` Mini-Redirector (`net use`) — no WinFsp, Dokany, or third-party kernel driver required.
- **Strictly read-only:** Every write/delete/rename request is rejected (`NFS3ERR_ROFS` on NFSv3; `403 Forbidden` on WebDAV). Reads stream straight from the source drive or disk image on demand — nothing is copied or cached to disk.
- **Loopback & private by default:** Both servers refuse non-loopback connections and generate an unguessable per-mount `/bib-<32-hex-token>` path. On Unix NFSv3 mounts, reads are also restricted to the owner of the mount folder (and root) unless you pass `--allow-other`.
- **Safe names:** Colliding siblings (such as a live file and its deleted versions) get deterministic ` (1)`, ` (2)` suffixes, symlinks/special files are omitted, and path traversal segments are rejected.

## Platform support

- **macOS:** Loopback NFSv3 out of the box via `/sbin/mount_nfs` (or pass `--webdav` to serve a WebDAV URL for Finder's *Connect to Server*).
- **Linux:** Loopback NFSv3 via `mount -t nfs` (requires `nfs-common` / `nfs-utils` if not already installed, and typically `sudo` to mount), or `--webdav` for `davfs2` / file manager WebDAV clients.
- **Windows:** Driver-free loopback WebDAV out of the box via `net use` (`WebClient` service). Pick a drive letter (e.g. `Z:`) or let Windows choose the next free letter (`*`, the default).

## Mounting from the desktop app

1. Open a completed `.bibscan` session.
2. Click **Mount Read-Only** and pick an empty folder (macOS/Linux) or drive letter (Windows).
3. Browse the mounted folder or drive in Finder, File Explorer, or your file manager.
4. Click **Unmount** when you're done (close any apps holding files open in that folder first).

## Mounting from the CLI

```sh
# macOS / Linux: mount a saved session on an empty folder via loopback NFSv3
bib mount drive4.bibscan ~/Recovered-view

# Windows: mount a saved session on a drive letter via driver-free loopback WebDAV
bib mount drive4.bibscan Z:
bib mount drive4.bibscan          # defaults to '*' (next free drive letter) on Windows

# Any OS: serve via loopback WebDAV URL (mountpoint optional on macOS/Linux)
bib mount drive4.bibscan --webdav

# Or scan and mount a disk image in one step
bib mount /path/to/disk.img ~/Recovered-view -m deep
```

Press `Enter` (or close standard input / `Ctrl+C`) to cleanly unmount and shut down the loopback server.

### Useful flags

| Flag | What it does |
| --- | --- |
| `--webdav` | Serve via loopback read-only WebDAV (`http://127.0.0.1:<port>/bib-<token>/`) on any OS (default on Windows; NFSv3 is default on macOS/Linux). |
| `--no-mount` | Start the loopback server and print the exact OS mount command or WebDAV URL instead of mounting automatically. |
| `--port <N>` | Bind a specific TCP port on `127.0.0.1` instead of choosing a free ephemeral port. |
| `--allow-other` | On Unix NFSv3 mounts, allow other local users on the machine to read the mounted files (default: mount folder owner and root only). |
| `--allow-same-device` | Allow creating the mount folder on the source drive (unsafe; only for disk images). |
| `--json` | Print server address, port, protocol (`nfs` or `webdav`), export path, WebDAV URL, and mount command as JSON once ready. |

### Manual mount commands (`--no-mount`)

If you run `bib mount --no-mount session.bibscan ~/Recovered-view` (for example on Linux when you want to run `sudo mount` yourself, or on Windows when mapping manually), `bib` generates a unique per-mount export path (`/bib-<32-hex-token>`) and prints the exact command with the active port and token:

```sh
# macOS NFSv3 example
/sbin/mount_nfs -o rdonly,nolocks,vers=3,tcp,soft,intr,timeo=10,retrans=3,rsize=65536,port=54321,mountport=54321 127.0.0.1:/bib-<token> ~/Recovered-view

# Linux NFSv3 example
sudo mount -t nfs -o ro,nolock,vers=3,proto=tcp,mountproto=tcp,soft,timeo=50,retrans=3,rsize=65536,port=54321,mountport=54321 127.0.0.1:/bib-<token> ~/Recovered-view

# Windows WebDAV example
net use Z: http://127.0.0.1:54321/bib-<token>/
```

When finished, unmount with `umount ~/Recovered-view` (Linux), `diskutil unmount ~/Recovered-view` (macOS), or `net use Z: /delete` (Windows) before stopping `bib mount`.
