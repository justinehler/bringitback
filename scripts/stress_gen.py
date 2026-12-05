#!/usr/bin/env python3
"""Shared stress-test fixture generator, SHA-256 recovery verifier, and CI scorecard emitter.

Pure Python 3 standard library (runs on Linux, macOS, and Windows GitHub Actions runners).

Usage examples:
  # Generate a mixed-fragmented workload across 5 rounds with manifest:
  python3 scripts/stress_gen.py \
      --target /mnt/vol \
      --profile mixed-fragmented \
      --count 8000 \
      --rounds 5 \
      --out-manifest /tmp/manifest.json

  # Verify recovered files byte-for-byte and emit a GitHub Actions scorecard row:
  python3 scripts/stress_gen.py \
      --verify-recovery /tmp/recovered \
      --manifest /tmp/manifest.json \
      --mode live-and-deleted \
      --scenario "macos-apfs-fragmented" \
      --image-path /tmp/apfs.img \
      --scan-mode deep \
      --wall-secs 12.4 \
      --min-mb-s 20.0 \
      --scan-json /tmp/scan.json
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import struct
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Fast deterministic payload builders (pure stdlib)
# ---------------------------------------------------------------------------

def build_prng_pool(seed: int, pool_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Build a deterministic non-compressible byte pool using SHA-256 counter mode."""
    # Expand a 64 KiB seed block via blake2b/sha256, then mix slices quickly.
    chunks: list[bytes] = []
    # 4 MiB = 65536 * 64-byte blake2b digests -> ~25ms in CPython
    key = struct.pack("<Q", seed)
    n_blocks = (pool_bytes + 63) // 64
    for i in range(n_blocks):
        chunks.append(hashlib.blake2b(struct.pack("<Q", i), key=key, digest_size=64).digest())
    return b"".join(chunks)[:pool_bytes]


def make_valid_png(tag: str, width: int = 96, height: int = 64) -> bytes:
    """Create a structurally valid RGB PNG with valid CRCs and unique tag."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    seed = int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:4], "little")
    r_mul = (seed % 11) + 3
    g_mul = ((seed >> 4) % 13) + 5
    b_mul = ((seed >> 8) % 17) + 7
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type None
        for x in range(width):
            raw.append((x * r_mul + y * 3 + seed) & 0xFF)
            raw.append((y * g_mul + x * 2 + (seed >> 3)) & 0xFF)
            raw.append(((x + y) * b_mul + (seed >> 6)) & 0xFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    text_data = b"Comment\x00BringItBack stress sentinel " + tag.encode("utf-8")
    idat = zlib.compress(bytes(raw), 6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"tEXt", text_data)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def make_valid_jpeg(tag: str, payload_size: int = 24 * 1024) -> bytes:
    """Create a structurally valid JPEG (SOI, APP0, COM, DQT, SOF0, DHT, SOS, stuffed entropy, EOI).

    Matches bib-carver's JPEG detector (High confidence, exact EOI termination).
    """
    # SOI
    out = bytearray(b"\xFF\xD8")

    # APP0 JFIF
    jfif = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    out.extend(b"\xFF\xE0" + struct.pack(">H", len(jfif) + 2) + jfif)

    # COM marker with unique tag
    com = f"BringItBack stress JPEG {tag}".encode("utf-8")
    out.extend(b"\xFF\xFE" + struct.pack(">H", len(com) + 2) + com)

    # DQT (64-byte quantization table, id 0)
    dqt = bytes([0x00] + [16] * 64)
    out.extend(b"\xFF\xDB" + struct.pack(">H", len(dqt) + 2) + dqt)

    # SOF0 (Baseline DCT, 8-bit, 128x96, 3 components -> length = 8 + 3*3 = 17)
    sof0 = struct.pack(">BHHB", 8, 96, 128, 3) + bytes([
        1, 0x11, 0,
        2, 0x11, 0,
        3, 0x11, 0,
    ])
    out.extend(b"\xFF\xC0" + struct.pack(">H", len(sof0) + 2) + sof0)

    # DHT (minimal DC table, class 0 id 0)
    dht = bytes([0x00] + [0, 1] + [0] * 14 + [0x00])
    out.extend(b"\xFF\xC4" + struct.pack(">H", len(dht) + 2) + dht)

    # SOS (3 components -> length = 6 + 2*3 = 12)
    sos = bytes([3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0])
    out.extend(b"\xFF\xDA" + struct.pack(">H", len(sos) + 2) + sos)

    # Entropy-coded data with 0xFF byte-stuffing (0xFF -> 0xFF 0x00)
    h = hashlib.sha256(tag.encode("utf-8")).digest()
    target_entropy = max(1024, payload_size - len(out) - 2)
    entropy = bytearray()
    ctr = 0
    while len(entropy) < target_entropy:
        block = hashlib.blake2b(struct.pack("<I", ctr), key=h, digest_size=64).digest()
        # Replace 0xFF with 0xFE so entropy never has accidental markers
        entropy.extend(block.replace(b"\xFF", b"\xFE"))
        ctr += 1
    out.extend(entropy[:target_entropy])

    # EOI
    out.extend(b"\xFF\xD9")
    return bytes(out)


def make_valid_pdf(tag: str, body_size: int = 16 * 1024) -> bytes:
    """Create a structurally valid PDF-1.4 document with xref, startxref, and %%EOF."""
    padding_lines = []
    seed_hash = hashlib.sha256(tag.encode("utf-8")).hexdigest()
    target = max(1024, body_size)
    acc = 0
    line_no = 0
    while acc < target:
        line = f"({tag} line {line_no:04d} {seed_hash}) Tj T*\n"
        padding_lines.append(line)
        acc += len(line)
        line_no += 1
    stream_body = ("BT /F1 10 Tf 36 750 Td 12 TL\n" + "".join(padding_lines) + "ET\n").encode("ascii")

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
    offsets: list[int] = [0]

    def write_obj(num: int, content: bytes) -> None:
        offsets.append(buf.tell())
        buf.write(f"{num} 0 obj\n".encode("ascii"))
        buf.write(content)
        buf.write(b"\nendobj\n")

    write_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    write_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    write_obj(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    )
    write_obj(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    write_obj(
        5,
        f"<< /Length {len(stream_body)} >>\nstream\n".encode("ascii")
        + stream_body
        + b"endstream",
    )

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


def make_valid_zip(tag: str, pool: bytes, payload_size: int = 20 * 1024) -> bytes:
    """Create a valid ZIP archive using Python's zipfile module."""
    buf = io.BytesIO()
    seed = int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:4], "little")
    off = seed % max(1, len(pool) - payload_size)
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"tag": tag, "tool": "BringItBack"}, indent=2))
        zf.writestr("notes.txt", f"BringItBack ZIP sentinel {tag}\n" * 16)
        zf.writestr("payload.bin", pool[off : off + payload_size])
    return buf.getvalue()


def make_mp4_box_header(tag: str, total_size: int) -> tuple[bytes, bytes]:
    """Return (prefix_ftyp_and_mdat_header, suffix_moov) for a valid-looking MP4 box stream."""
    ftyp = struct.pack(">I4s4sI4s4s", 24, b"ftyp", b"isom", 512, b"isom", b"mp41")
    moov_body = b"mvhd" + struct.pack(">I", 0) + tag.encode("utf-8").ljust(96, b"\x00")
    moov = struct.pack(">I4s", 8 + len(moov_body), b"moov") + moov_body
    mdat_size = max(16, total_size - len(ftyp) - len(moov))
    mdat_hdr = struct.pack(">I4s", mdat_size, b"mdat")
    return ftyp + mdat_hdr, moov


def make_utf8_doc(tag: str, ext: str, size: int) -> bytes:
    """Generate realistic UTF-8 text, JSON, or CSV content."""
    if ext == ".json":
        rec = {
            "id": tag,
            "service": "bringitback-stress",
            "status": "active",
            "notes": f"Deterministic JSON record for {tag}",
        }
        base = (json.dumps(rec) + "\n").encode("utf-8")
    elif ext == ".csv":
        base = f"{tag},2026-04-01T12:00:00Z,ok,bringitback-stress-row\n".encode("utf-8")
    else:
        base = f"# BringItBack Stress Document {tag}\nLine payload for verification.\n".encode("utf-8")
    reps = max(1, (size + len(base) - 1) // len(base))
    return (base * reps)[:size]


# ---------------------------------------------------------------------------
# Workload generator
# ---------------------------------------------------------------------------

def sync_fs() -> None:
    if hasattr(os, "sync"):
        os.sync()


def write_bytes_and_hash(path: Path, data: bytes) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return len(data), hashlib.sha256(data).hexdigest()


def write_large_media_and_hash(path: Path, tag: str, size_bytes: int, pool: bytes, seed: int) -> tuple[int, str]:
    """Stream a multi-MiB MP4-like media file directly to disk while hashing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix, suffix = make_mp4_box_header(tag, size_bytes)
    h = hashlib.sha256()
    written = 0
    pool_len = len(pool)
    chunk_size = 512 * 1024
    body_target = max(0, size_bytes - len(prefix) - len(suffix))

    with open(path, "wb") as f:
        f.write(prefix)
        h.update(prefix)
        written += len(prefix)

        rem = body_target
        off = (seed * 65537) % pool_len
        while rem > 0:
            take = min(rem, chunk_size, pool_len - off)
            view = memoryview(pool)[off : off + take]
            f.write(view)
            h.update(view)
            written += take
            rem -= take
            off = (off + take + 4093) % pool_len

        f.write(suffix)
        h.update(suffix)
        written += len(suffix)
    return written, h.hexdigest()


def run_generate(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    root = Path(args.target).resolve()
    if not root.exists():
        print(f"error: target directory does not exist: {root}", file=sys.stderr)
        return 1

    rng = random.Random(args.seed)
    pool = build_prng_pool(args.seed)

    profile: str = args.profile
    total_count: int = args.count
    rounds: int = max(1, args.rounds)
    delete_ratio: float = 0.0 if args.no_delete else args.delete_ratio
    sentinel_count: int = args.sentinel_count
    large_mb: int = args.large_mb

    # Build directory tree
    if profile == "tiny-many":
        dir_count = 200
        dirs = [
            f"tree/d{i // 20:02d}/sub{i % 20:02d}/leaf{i:03d}"
            for i in range(dir_count)
        ]
    else:
        dirs = [
            "Documents/Reports/2026/Q1",
            "Documents/Reports/2026/Q2/Drafts",
            "Documents/Notes/Deep/Nested/Level4/Level5",
            "Media/Photos/Vacation",
            "Media/Videos/Raw",
            "Archives/Backups",
            "Projects/BringItBack/src/core",
            "Workspace/Logs/Daily",
            "TrashQueue/BatchA",
            "TrashQueue/BatchB",
        ]
        if args.unicode:
            dirs.extend([
                "Unicode/Café_Ünïcödé",
                "Unicode/日本語_データ",
            ])

    for d in dirs:
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "Sentinels/Live").mkdir(parents=True, exist_ok=True)
    (root / "Sentinels/Deleted").mkdir(parents=True, exist_ok=True)

    # Track all created entries: rel_path -> record dict
    records: dict[str, dict[str, Any]] = {}
    sentinels: list[dict[str, Any]] = []
    total_bytes = 0

    def add_record(rel: str, size: int, sha: str, kind: str, state: str = "live", sentinel: bool = False) -> None:
        nonlocal total_bytes
        rec = {
            "path": rel.replace("\\", "/"),
            "size": size,
            "sha256": sha,
            "kind": kind,
            "state": state,
            "sentinel": sentinel,
        }
        records[rec["path"]] = rec
        if sentinel:
            sentinels.append(rec)
        total_bytes += size

    # 1. Write live + soon-to-be-deleted carvable sentinels (JPEG, PNG, PDF, ZIP)
    sentinel_kinds = ["jpeg", "png", "pdf", "zip"]
    for sk in sentinel_kinds:
        # 2 live sentinels per kind
        for idx in range(2):
            tag = f"{profile}-live-{sk}-{idx}"
            ext = "jpg" if sk == "jpeg" else sk
            rel = f"Sentinels/Live/sentinel-{sk}-{idx:02d}.{ext}"
            data = _make_sentinel_bytes(sk, tag, pool, idx)
            sz, sha = write_bytes_and_hash(root / rel, data)
            add_record(rel, sz, sha, sk, state="live", sentinel=True)

        # sentinel_count deleted sentinels per kind (placed in Sentinels/Deleted)
        for idx in range(sentinel_count):
            tag = f"{profile}-del-{sk}-{idx}"
            ext = "jpg" if sk == "jpeg" else sk
            rel = f"Sentinels/Deleted/deleted-{sk}-{idx:02d}.{ext}"
            data = _make_sentinel_bytes(sk, tag, pool, idx + 100)
            sz, sha = write_bytes_and_hash(root / rel, data)
            add_record(rel, sz, sha, sk, state="live", sentinel=True)

    # 2. Write large multi-MiB live media files (for mixed-fragmented & large-media)
    if profile in ("mixed-fragmented", "large-media") and large_mb > 0:
        n_large = 3 if profile == "mixed-fragmented" else max(4, large_mb // 20)
        each_mb = max(8, large_mb // n_large)
        for i in range(n_large):
            rel = f"Media/Videos/Raw/clip_{i:02d}_{each_mb}mb.mp4"
            sz, sha = write_large_media_and_hash(
                root / rel,
                f"media-{i}",
                each_mb * 1024 * 1024,
                pool,
                args.seed + i * 97,
            )
            add_record(rel, sz, sha, "mp4", state="live", sentinel=False)

    # 3. Optional Windows NTFS resident (<400 B) + compressed directory
    if args.windows_resident_and_compressed:
        res_dir = root / "WindowsSpecial/Resident"
        cmp_dir = root / "WindowsSpecial/Compressed"
        res_dir.mkdir(parents=True, exist_ok=True)
        cmp_dir.mkdir(parents=True, exist_ok=True)
        for i in range(60):
            rel = f"WindowsSpecial/Resident/tiny_{i:03d}.txt"
            data = f"NTFS resident file #{i:03d} seed={args.seed}\n".encode("utf-8")
            sz, sha = write_bytes_and_hash(root / rel, data)
            add_record(rel, sz, sha, "text", state="live")
        for i in range(40):
            rel = f"WindowsSpecial/Compressed/comp_{i:03d}.txt"
            data = (f"Compressible NTFS line #{i:03d} — bringitback stress test payload.\n" * 400).encode("utf-8")
            sz, sha = write_bytes_and_hash(root / rel, data)
            add_record(rel, sz, sha, "text", state="live")
        if os.name == "nt":
            subprocess.run(["compact", "/c", "/s:" + str(cmp_dir), "/q"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 4. Multi-round write / sync / delete / rewrite loop to create real fragmentation & CoW checkpoints
    per_round = max(1, total_count // rounds)
    file_seq = 0
    pool_len = len(pool)

    for r in range(1, rounds + 1):
        round_created: list[str] = []
        for _ in range(per_round):
            file_seq += 1
            d = dirs[file_seq % len(dirs)]
            # Pick file kind & size according to profile
            if profile == "tiny-many":
                size = rng.randint(512, 8192)
                roll = file_seq % 5
                if roll == 0:
                    ext, kind = ".txt", "text"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                elif roll == 1:
                    ext, kind = ".json", "json"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                elif roll == 2:
                    ext, kind = ".csv", "csv"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                else:
                    ext, kind = ".bin", "bin"
                    off = (file_seq * 4099) % (pool_len - size)
                    hdr = f"BIB-TINY:{r}:{file_seq}\n".encode("ascii")
                    data = hdr + pool[off : off + size - len(hdr)]
            elif profile == "large-media":
                size = rng.randint(64 * 1024, 512 * 1024)
                ext, kind = ".bin", "bin"
                off = (file_seq * 16381) % (pool_len - size)
                hdr = f"BIB-MEDIA:{r}:{file_seq}\n".encode("ascii")
                data = hdr + pool[off : off + size - len(hdr)]
            else:
                # mixed-fragmented: mix of 4-32 KiB files + occasional 64-128 KiB files
                if file_seq % 40 == 0:
                    size = rng.randint(64 * 1024, 128 * 1024)
                else:
                    size = rng.randint(4096, 32768)
                roll = file_seq % 6
                if roll == 0:
                    ext, kind = ".txt", "text"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                elif roll == 1:
                    ext, kind = ".json", "json"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                elif roll == 2:
                    ext, kind = ".csv", "csv"
                    data = make_utf8_doc(f"r{r}-f{file_seq}", ext, size)
                else:
                    ext, kind = ".dat", "bin"
                    off = (file_seq * 8191) % (pool_len - size)
                    hdr = f"BIB-FRAG:{r}:{file_seq}\n".encode("ascii")
                    data = hdr + pool[off : off + size - len(hdr)]

            if args.unicode and file_seq % 250 == 0:
                fname = f"café_r{r}_{file_seq:06d}{ext}"
            else:
                fname = f"r{r}_f{file_seq:06d}{ext}"
            rel = f"{d}/{fname}"
            sz, sha = write_bytes_and_hash(root / rel, data)
            add_record(rel, sz, sha, kind, state="live")
            round_created.append(rel.replace("\\", "/"))

        sync_fs()

        # Optional hook between rounds (e.g., Btrfs snapshot before deleting!)
        if args.between_rounds_cmd:
            cmd = args.between_rounds_cmd.replace("{round}", str(r))
            env = os.environ.copy()
            env["STRESS_ROUND"] = str(r)
            subprocess.run(cmd, shell=True, check=True, env=env)

        # Delete a slice of this round's files to create fragmented free gaps for the next round
        if delete_ratio > 0.0:
            n_del = int(len(round_created) * delete_ratio)
            # Delete evenly spaced files to maximize fragmentation gaps
            step = max(1, len(round_created) // max(1, n_del))
            deleted_this_round = round_created[::step][:n_del]
            for rel in deleted_this_round:
                p = root / rel
                try:
                    p.unlink()
                    records[rel]["state"] = "deleted"
                    records[rel]["deleted_round"] = r
                except FileNotFoundError:
                    pass
            sync_fs()

    # Delete the designated deleted sentinels right at the end (after a sync so CoW/journal sees them cleanly)
    if not args.no_delete:
        sync_fs()
        time.sleep(0.5)
        for rec in sentinels:
            if rec["path"].startswith("Sentinels/Deleted/"):
                p = root / rec["path"]
                if p.exists():
                    p.unlink()
                rec["state"] = "deleted"
                rec["deleted_round"] = rounds
        sync_fs()

    live_recs = [r for r in records.values() if r["state"] == "live"]
    del_recs = [r for r in records.values() if r["state"] == "deleted"]
    # Identify final-round deleted files (least likely to be overwritten by subsequent rounds)
    final_round_del = [r for r in del_recs if r.get("deleted_round") == rounds]

    manifest = {
        "profile": profile,
        "seed": args.seed,
        "rounds": rounds,
        "total_files_created": len(records),
        "live_count": len(live_recs),
        "deleted_count": len(del_recs),
        "final_round_deleted_count": len(final_round_del),
        "sentinel_count": len(sentinels),
        "total_bytes_written": total_bytes,
        "sentinels": sentinels,
        "live": live_recs,
        "deleted": del_recs,
    }

    out_path = Path(args.out_manifest)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f)

    elapsed = time.monotonic() - t0
    print(
        f"[stress_gen] profile={profile} created={len(records)} "
        f"(live={len(live_recs)}, deleted={len(del_recs)}, sentinels={len(sentinels)}) "
        f"bytes={total_bytes / (1024*1024):.1f} MiB in {elapsed:.2f}s -> {out_path}"
    )
    return 0


def _make_sentinel_bytes(kind: str, tag: str, pool: bytes, idx: int) -> bytes:
    if kind == "jpeg":
        return make_valid_jpeg(tag, payload_size=24 * 1024 + (idx % 5) * 4096)
    if kind == "png":
        return make_valid_png(tag, width=96 + (idx % 4) * 16, height=64 + (idx % 3) * 16)
    if kind == "pdf":
        return make_valid_pdf(tag, body_size=16 * 1024 + (idx % 4) * 4096)
    if kind == "zip":
        return make_valid_zip(tag, pool, payload_size=20 * 1024 + (idx % 4) * 4096)
    raise ValueError(f"unknown sentinel kind: {kind}")


# ---------------------------------------------------------------------------
# SHA-256 recovery verifier + GitHub Actions scorecard emitter
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(128 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_recovered_hashes(rec_dir: Path, wanted_sizes: set[int]) -> tuple[set[str], int]:
    """Hash only recovered files whose size matches a manifest file size."""
    found_hashes: set[str] = set()
    total_recovered_files = 0
    if not rec_dir.exists():
        return found_hashes, 0
    for dirpath, _dirnames, filenames in os.walk(rec_dir):
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                st = p.stat()
            except OSError:
                continue
            total_recovered_files += 1
            if st.st_size in wanted_sizes:
                try:
                    found_hashes.add(sha256_file(p))
                except OSError:
                    continue
    return found_hashes, total_recovered_files


def fmt_bytes(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GiB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.1f} MiB"
    if n >= 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n} B"


def run_verify(args: argparse.Namespace) -> int:
    with open(args.manifest, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    mode: str = args.mode
    rec_dirs = [Path(p) for p in args.verify_recovery]

    live_recs: list[dict[str, Any]] = manifest.get("live", [])
    del_recs: list[dict[str, Any]] = manifest.get("deleted", [])
    sentinels: list[dict[str, Any]] = manifest.get("sentinels", [])

    live_sentinels = [s for s in sentinels if s.get("state") == "live"]
    del_sentinels = [s for s in sentinels if s.get("state") == "deleted"]
    all_sentinels = sentinels

    # Collect all candidate sizes from the manifest so hashing is O(matching files)
    wanted_sizes: set[int] = set()
    for r in live_recs:
        wanted_sizes.add(int(r["size"]))
    for r in del_recs:
        wanted_sizes.add(int(r["size"]))
    for s in all_sentinels:
        wanted_sizes.add(int(s["size"]))

    found_hashes: set[str] = set()
    recovered_count = 0
    for rd in rec_dirs:
        hset, cnt = collect_recovered_hashes(rd, wanted_sizes)
        found_hashes.update(hset)
        recovered_count += cnt

    live_ok = sum(1 for r in live_recs if r["sha256"] in found_hashes)
    del_ok = sum(1 for r in del_recs if r["sha256"] in found_hashes)
    live_sent_ok = sum(1 for s in live_sentinels if s["sha256"] in found_hashes)
    del_sent_ok = sum(1 for s in del_sentinels if s["sha256"] in found_hashes)
    all_sent_ok = sum(1 for s in all_sentinels if s["sha256"] in found_hashes)

    live_pct = (100.0 * live_ok / len(live_recs)) if live_recs else 100.0
    del_pct = (100.0 * del_ok / len(del_recs)) if del_recs else 100.0

    # For carved-only (e.g. quick-format where all files were wiped), all sentinels are targets
    if mode == "carved-only":
        sent_target = all_sentinels
        sent_ok = all_sent_ok
    else:
        sent_target = del_sentinels if del_sentinels else all_sentinels
        sent_ok = del_sent_ok if del_sentinels else all_sent_ok
    sent_pct = (100.0 * sent_ok / len(sent_target)) if sent_target else 100.0

    # Parse optional bib scan --json stats
    scan_live = live_ok
    scan_del = del_ok
    scan_carved = 0
    scan_elapsed_s = args.wall_secs
    if args.scan_json and Path(args.scan_json).exists():
        try:
            with open(args.scan_json, "r", encoding="utf-8") as sf:
                sdata = json.load(sf)
            stats = sdata.get("stats", {})
            summary = sdata.get("summary", {})
            scan_live = int(stats.get("files", scan_live)) - int(stats.get("deleted_files", 0))
            scan_del = int(stats.get("deleted_files", scan_del))
            scan_carved = int(stats.get("carved_files", 0))
            if scan_elapsed_s is None and "elapsed_ms" in summary:
                scan_elapsed_s = float(summary["elapsed_ms"]) / 1000.0
        except Exception as exc:
            print(f"[stress_gen] warning: could not parse scan json {args.scan_json}: {exc}", file=sys.stderr)

    image_bytes = args.image_bytes
    if image_bytes is None and args.image_path and Path(args.image_path).exists():
        image_bytes = Path(args.image_path).stat().st_size
    image_bytes = image_bytes or 0

    wall_s = scan_elapsed_s if (scan_elapsed_s is not None and scan_elapsed_s > 0.0) else 0.001
    throughput_mbs = (image_bytes / (1024 * 1024)) / wall_s if image_bytes > 0 else 0.0

    # Evaluate assertions
    failures: list[str] = []
    if args.min_mb_s > 0.0 and image_bytes > 0 and throughput_mbs < args.min_mb_s:
        failures.append(
            f"throughput cliff: {throughput_mbs:.1f} MB/s < required {args.min_mb_s:.1f} MB/s"
        )

    if mode in ("live-and-deleted", "live-only"):
        if live_recs and live_pct < args.min_live_pct:
            failures.append(
                f"live SHA-256 verification {live_ok}/{len(live_recs)} ({live_pct:.1f}%) < {args.min_live_pct:.1f}%"
            )
    if mode in ("live-and-deleted", "deleted-only"):
        if del_recs and args.min_deleted_pct > 0.0 and del_pct < args.min_deleted_pct:
            failures.append(
                f"deleted SHA-256 verification {del_ok}/{len(del_recs)} ({del_pct:.1f}%) < {args.min_deleted_pct:.1f}%"
            )
    if mode in ("live-and-deleted", "deleted-only", "carved-only"):
        if sent_target and args.min_sentinel_pct > 0.0 and sent_pct < args.min_sentinel_pct:
            failures.append(
                f"sentinel SHA-256 verification {sent_ok}/{len(sent_target)} ({sent_pct:.1f}%) < {args.min_sentinel_pct:.1f}%"
            )

    status = "PASS" if not failures else "FAIL"
    verified_str = (
        f"sent:{sent_ok}/{len(sent_target)} ({sent_pct:.0f}%)"
        if mode == "carved-only"
        else f"live:{live_ok}/{len(live_recs)} del:{del_ok}/{len(del_recs)} sent:{sent_ok}/{len(sent_target)}"
    )
    row = (
        f"| {args.scenario} | {fmt_bytes(image_bytes)} | {manifest.get('total_files_created', 0):,} "
        f"| `{args.scan_mode}` | {wall_s:.2f}s | {throughput_mbs:.1f} MB/s "
        f"| {scan_live:,}/{scan_del:,}/{scan_carved:,} | {verified_str} | **{status}** |"
    )

    print("")
    print("| Scenario | Image Size | Files | Mode | Wall Time | Throughput | Live/Del/Carved | Verified | Status |")
    print("| --- | ---: | ---: | :---: | ---: | ---: | :---: | --- | :---: |")
    print(row)
    print(f"  recovered_files_scanned={recovered_count} unique_manifest_hashes_matched={len(found_hashes)}")

    # Append to GitHub Actions step summary if configured
    summary_path = args.summary_file or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        sp = Path(summary_path)
        sp.parent.mkdir(parents=True, exist_ok=True)
        needs_header = (not sp.exists()) or sp.stat().st_size == 0
        with open(sp, "a", encoding="utf-8") as sf:
            if needs_header:
                sf.write("### BringItBack Stress & Scale Scorecard\n\n")
                sf.write("| Scenario | Image Size | Files | Mode | Wall Time | Throughput | Live/Del/Carved | Verified | Status |\n")
                sf.write("| --- | ---: | ---: | :---: | ---: | ---: | :---: | --- | :---: |\n")
            sf.write(row + "\n")

    if failures:
        print(f"\nFAIL [{args.scenario}]:", file=sys.stderr)
        for msg in failures:
            print(f"  - {msg}", file=sys.stderr)
        return 1

    print(f"  OK [{args.scenario}]: {verified_str} @ {throughput_mbs:.1f} MB/s")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="BringItBack stress fixture generator & SHA-256 recovery verifier"
    )
    # Generation arguments
    p.add_argument("--target", help="Mounted volume root directory to populate")
    p.add_argument(
        "--profile",
        choices=["mixed-fragmented", "tiny-many", "large-media"],
        default="mixed-fragmented",
    )
    p.add_argument("--count", type=int, default=4000, help="Number of files to generate")
    p.add_argument("--rounds", type=int, default=4, help="Write/delete fragmentation rounds")
    p.add_argument("--delete-ratio", type=float, default=0.25, help="Fraction of files deleted per round")
    p.add_argument("--sentinel-count", type=int, default=6, help="Deleted sentinels per format (JPEG/PNG/PDF/ZIP)")
    p.add_argument("--large-mb", type=int, default=48, help="Total MiB of large multi-MiB media files")
    p.add_argument("--seed", type=int, default=202604, help="Deterministic PRNG seed")
    p.add_argument("--no-unicode", dest="unicode", action="store_false", default=True)
    p.add_argument("--no-delete", action="store_true", help="Do not delete files (for quick-format tests)")
    p.add_argument("--windows-resident-and-compressed", action="store_true")
    p.add_argument("--between-rounds-cmd", help="Shell command to execute after each round's writes ({round})")
    p.add_argument("--out-manifest", help="Output manifest JSON path")

    # Verification arguments
    p.add_argument(
        "--verify-recovery",
        nargs="+",
        help="One or more recovered output directories to verify against --manifest",
    )
    p.add_argument("--manifest", help="Manifest JSON path for verification")
    p.add_argument(
        "--mode",
        choices=["live-and-deleted", "live-only", "deleted-only", "carved-only"],
        default="live-and-deleted",
    )
    p.add_argument("--scenario", default="stress-scenario", help="Scenario name for scorecard")
    p.add_argument("--image-path", help="Disk image path (used to compute throughput)")
    p.add_argument("--image-bytes", type=int, help="Explicit image size in bytes")
    p.add_argument("--scan-mode", default="deep", help="Scan mode label (fast/deep/full/carve)")
    p.add_argument("--wall-secs", type=float, help="Measured wall-clock scan duration in seconds")
    p.add_argument("--scan-json", help="Path to bib scan --json output")
    p.add_argument("--min-mb-s", type=float, default=0.0, help="Fail if throughput < min-mb-s")
    p.add_argument("--min-live-pct", type=float, default=95.0, help="Min percent of live files verified")
    p.add_argument("--min-deleted-pct", type=float, default=0.0, help="Min percent of deleted files verified")
    p.add_argument("--min-sentinel-pct", type=float, default=50.0, help="Min percent of carvable sentinels verified")
    p.add_argument("--summary-file", help="Optional path to append Markdown scorecard row")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.verify_recovery:
        if not args.manifest:
            print("error: --manifest is required with --verify-recovery", file=sys.stderr)
            return 2
        return run_verify(args)
    if args.target:
        if not args.out_manifest:
            print("error: --out-manifest is required with --target", file=sys.stderr)
            return 2
        return run_generate(args)
    print("error: specify either --target (generate) or --verify-recovery (verify)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
