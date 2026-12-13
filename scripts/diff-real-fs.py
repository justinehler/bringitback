#!/usr/bin/env python3
"""Seeded randomized real-OS filesystem differential oracle for BringItBack (`bib`).

Runs in two phases around a real OS mount/unmount cycle:

1. `--phase populate`:
   Deterministically generates a rich tree (~30 live files + selective deletes) inside
   `--mountpoint` from `--seed`: empty files, small inline/resident files, interleaved
   fragmented multi-block files, sparse files, >64 KiB identical-prefix pairs (differing
   in the middle/tail), Unicode/spaces filenames, hardlinks (where supported), renames,
   overwrites, and selective deletes. Writes ground-truth SHA-256 + sizes to
   `--work/oracle.json`.

2. `--phase verify`:
   After the caller unmounts the real OS filesystem, runs `bib scan -m full`,
   `bib recover --full-paths --manifest`, fault-injected `--resume` verification
   (deleted, truncated, middle-byte corrupted >128 KiB file, untouched foreign user file,
   and idempotent second `--resume` pass), `bib diff-backup --json` (renamed ~50% subset
   + identical-size/first-64KiB-prefix trap file), and optionally `--test-nfs` read-only
   kernel NFSv3 mount verification via `bib mount --json`.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import random
import select
import shutil
import struct
import tempfile
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

IGNORED_ROOT_ENTRIES = {
    "lost+found",
    ".Trashes",
    ".Trash",
    ".Trash-0",
    ".Trash-1000",
    ".Spotlight-V100",
    ".fseventsd",
    ".TemporaryItems",
    "System Volume Information",
    "$RECYCLE.BIN",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def det_bytes(tag: str, size: int, seed: int) -> bytes:
    """Fast, deterministic, incompressible pseudo-random bytes."""
    if size <= 0:
        return b""
    key = f"{seed}:{tag}:".encode("utf-8")
    out = bytearray()
    ctr = 0
    while len(out) < size:
        out.extend(hashlib.sha256(key + ctr.to_bytes(4, "little")).digest())
        ctr += 1
    return bytes(out[:size])


def make_valid_png(seed: int) -> bytes:
    """Deterministic valid 64x64 RGB PNG (carvable deleted test artifact)."""
    w, h = 64, 64

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    s = seed & 0xFF
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(((x * 4 + s) & 255, (y * 4 + s) & 255, ((x + y) * 2 + s) & 255))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(data)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass


def write_sparse_file(path: Path, segments: list[tuple[int, bytes]], total_size: int) -> None:
    """Write a file with zero holes via seek/truncate (real sparse extents where supported)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        for offset, data in segments:
            f.seek(offset)
            f.write(data)
        f.truncate(total_size)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass


def sync_fs() -> None:
    if hasattr(os, "sync"):
        os.sync()


def populate_phase(args: argparse.Namespace) -> None:
    if not args.mountpoint:
        sys.exit("error: --mountpoint is required for --phase populate")
    mnt = Path(args.mountpoint).resolve()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    if not mnt.is_dir():
        sys.exit(f"error: mountpoint does not exist or is not a directory: {mnt}")

    seed = int(args.seed)
    rng = random.Random(seed)
    tags_by_rel: dict[str, list[str]] = {}
    deleted_records: dict[str, dict[str, Any]] = {}
    identical_prefix_pairs: list[list[str]] = []
    capabilities = {"hardlinks": False, "unicode": False}

    def tag(rel: str, *names: str) -> None:
        tags_by_rel.setdefault(rel, [])
        for n in names:
            if n not in tags_by_rel[rel]:
                tags_by_rel[rel].append(n)

    # Create nested directory layout.
    subdirs = [
        "alpha/sub1",
        "alpha/sub2/deep",
        "beta/docs",
        "beta/media",
        "gamma/pairs",
        "delta/ops",
        "deleted_zone",
    ]
    for sd in subdirs:
        (mnt / sd).mkdir(parents=True, exist_ok=True)

    # 1. Empty files (2)
    for idx, rel in enumerate(["alpha/empty-0.dat", "beta/docs/empty-1.txt"]):
        write_bytes(mnt / rel, b"")
        tag(rel, "empty")

    # 2. Small inline / resident files (5: 1 B to 512 B)
    small_sizes = [1, 17, 63, 199, 512]
    for idx, sz in enumerate(small_sizes):
        rel = f"beta/docs/small-{idx}.txt"
        if idx % 2 == 0:
            payload = (f"BringItBack small inline #{idx} seed={seed}\n" * 40).encode("utf-8")[:sz]
        else:
            payload = det_bytes(f"small-{idx}", sz, seed)
        write_bytes(mnt / rel, payload)
        tag(rel, "small")

    # 3. Multi-block fragmented files (4 files, 48 KiB - 192 KiB) written interleaved with spacers
    frag_specs = [
        ("beta/media/frag-0.bin", rng.randint(52_000, 72_000)),
        ("beta/media/frag-1.bin", rng.randint(88_000, 120_000)),
        ("alpha/sub2/deep/frag-2.bin", rng.randint(136_000, 168_000)),
        ("alpha/sub2/deep/frag-3.bin", rng.randint(150_000, 192_000)),
    ]
    frag_payloads = {rel: det_bytes(f"frag:{rel}", sz, seed) for rel, sz in frag_specs}
    frag_offsets = {rel: 0 for rel, _ in frag_specs}
    spacer_rels: list[str] = []
    chunk_size = 16_384
    round_idx = 0
    while any(frag_offsets[rel] < len(frag_payloads[rel]) for rel, _ in frag_specs):
        for rel, _ in frag_specs:
            off = frag_offsets[rel]
            data = frag_payloads[rel]
            if off >= len(data):
                continue
            piece = data[off : off + chunk_size]
            mode = "wb" if off == 0 else "ab"
            with (mnt / rel).open(mode) as f:
                f.write(piece)
                f.flush()
            frag_offsets[rel] = off + len(piece)
        # Write a temporary spacer file between rounds to encourage real extent fragmentation
        if round_idx < 3:
            sp_rel = f"deleted_zone/spacer-{round_idx}.tmp"
            sp_data = det_bytes(f"spacer-{round_idx}", 24_576, seed)
            write_bytes(mnt / sp_rel, sp_data)
            spacer_rels.append(sp_rel)
        round_idx += 1
    for rel, _ in frag_specs:
        tag(rel, "fragmented")

    # 4. Sparse files (3 files, 128 KiB - 256 KiB)
    sparse_specs = [
        (
            "alpha/sub1/sparse-0.bin",
            160 * 1024,
            [
                (0, det_bytes("sp0-head", 4096, seed)),
                (96 * 1024, det_bytes("sp0-mid", 8192, seed)),
                (156 * 1024, det_bytes("sp0-tail", 4096, seed)),
            ],
        ),
        (
            "alpha/sub1/sparse-1.bin",
            224 * 1024,
            [
                (0, det_bytes("sp1-head", 2048, seed)),
                (128 * 1024, det_bytes("sp1-mid", 4096, seed)),
                (220 * 1024, det_bytes("sp1-tail", 4096, seed)),
            ],
        ),
        (
            "beta/media/sparse-2.bin",
            144 * 1024,
            [
                (64 * 1024, det_bytes("sp2-mid", 6144, seed)),
            ],
        ),
    ]
    for rel, total_sz, segs in sparse_specs:
        write_sparse_file(mnt / rel, segs, total_sz)
        tag(rel, "sparse")

    # 5. >64 KiB identical-prefix pairs (3 pairs = 6 files, all >128 KiB)
    #    Pair 0 & 1 share exact first 68 KiB (>64 KiB) and differ in middle + tail.
    #    Pair 2 shares exact first 68 KiB AND exact last 68 KiB, differing ONLY in the middle!
    for pair_idx in range(3):
        size = 152 * 1024 + pair_idx * 16 * 1024  # 152 KiB, 168 KiB, 184 KiB (all >128 KiB)
        prefix_len = 68 * 1024
        base = bytearray(det_bytes(f"pair-{pair_idx}-base", size, seed))
        alt = bytearray(base)
        if pair_idx == 2:
            # Identical first 68 KiB AND identical last 68 KiB; differ only in middle window
            mid_start = prefix_len + 1024
            mid_len = size - 2 * prefix_len - 2048
            assert mid_len >= 4096
            alt[mid_start : mid_start + mid_len] = det_bytes(
                f"pair-{pair_idx}-mid-alt", mid_len, seed
            )
        else:
            # Identical first 68 KiB; differ in middle and tail
            alt[prefix_len:] = det_bytes(f"pair-{pair_idx}-tail-alt", size - prefix_len, seed)
        rel_a = f"gamma/pairs/pair-{pair_idx}-a.bin"
        rel_b = f"gamma/pairs/pair-{pair_idx}-b.bin"
        write_bytes(mnt / rel_a, bytes(base))
        write_bytes(mnt / rel_b, bytes(alt))
        tag(rel_a, "identical_prefix", "gt128k")
        tag(rel_b, "identical_prefix", "gt128k")
        identical_prefix_pairs.append([rel_a, rel_b])

    # 6. Unicode / spaces filenames (3 files)
    unicode_candidates = [
        ("unicode dir/café résumé.txt", "spaces dir/cafe resume.txt", 3_117),
        ("unicode dir/space name (1).bin", "spaces dir/space name (1).bin", 36_864),
        ("unicode dir/über naïve — report.dat", "spaces dir/uber naive report.dat", 12_288),
    ]
    unicode_ok = True
    for idx, (uni_rel, ascii_rel, sz) in enumerate(unicode_candidates):
        data = det_bytes(f"unicode-{idx}", sz, seed)
        try:
            write_bytes(mnt / uni_rel, data)
            tag(uni_rel, "unicode_spaces")
        except OSError:
            unicode_ok = False
            write_bytes(mnt / ascii_rel, data)
            tag(ascii_rel, "spaces_fallback")
    capabilities["unicode"] = unicode_ok

    # 7. Hardlink pair (where supported by target filesystem)
    hl_orig = "alpha/sub1/hardlink-orig.bin"
    hl_link = "alpha/sub2/hardlink-link.bin"
    write_bytes(mnt / hl_orig, det_bytes("hardlink-payload", 28_672, seed))
    tag(hl_orig, "hardlink_orig")
    try:
        os.link(mnt / hl_orig, mnt / hl_link)
        tag(hl_link, "hardlink_link")
        capabilities["hardlinks"] = True
    except OSError:
        capabilities["hardlinks"] = False

    # 8. Renames (3 files, including cross-directory rename)
    rename_specs = [
        ("delta/ops/tmp-ren-0.dat", "delta/ops/renamed-0.dat", 4_096),
        ("delta/ops/tmp-ren-1.dat", "alpha/sub2/renamed-cross-1.bin", 45_056),
        ("beta/docs/tmp-ren-2.txt", "beta/docs/renamed-2.txt", 1_536),
    ]
    for src_rel, dst_rel, sz in rename_specs:
        write_bytes(mnt / src_rel, det_bytes(f"rename:{dst_rel}", sz, seed))
        sync_fs()
        os.replace(mnt / src_rel, mnt / dst_rel)
        tag(dst_rel, "renamed")

    # 9. Overwrites (3 files: grown, shrunk, same-size modified)
    overwrite_specs = [
        ("delta/ops/overwrite-grow.bin", 4_096, 49_152),
        ("delta/ops/overwrite-shrink.bin", 65_536, 2_048),
        ("delta/ops/overwrite-same.bin", 32_768, 32_768),
    ]
    for rel, sz_before, sz_after in overwrite_specs:
        write_bytes(mnt / rel, det_bytes(f"ow-before:{rel}", sz_before, seed))
        sync_fs()
        write_bytes(mnt / rel, det_bytes(f"ow-after:{rel}", sz_after, seed))
        tag(rel, "overwritten")

    # 10. Extra deterministic files to round out ~30 live files
    for idx in range(2):
        rel = f"delta/extra-{idx}.bin"
        sz = rng.randint(8_192, 40_960)
        write_bytes(mnt / rel, det_bytes(f"extra-{idx}", sz, seed))
        tag(rel, "extra")

    # 11. Selective deletes (text, binary, valid PNG, plus fragmentation spacers)
    explicit_deletes = [
        ("deleted_zone/deleted-note.txt", f"Deleted note seed={seed} fs={args.fs}\n".encode("utf-8"), ["deleted_text"]),
        ("deleted_zone/deleted-blob.bin", det_bytes("deleted-blob", 98_304, seed), ["deleted_bin"]),
        ("deleted_zone/deleted-photo.png", make_valid_png(seed), ["deleted_png"]),
    ]
    for rel, data, dtags in explicit_deletes:
        write_bytes(mnt / rel, data)
        deleted_records[rel] = {
            "sha256": sha256_bytes(data),
            "size": len(data),
            "tags": dtags,
        }
    for sp_rel in spacer_rels:
        sp_path = mnt / sp_rel
        deleted_records[sp_rel] = {
            "sha256": sha256_file(sp_path),
            "size": sp_path.stat().st_size,
            "tags": ["deleted_spacer"],
        }

    sync_fs()
    for rel in list(deleted_records.keys()):
        (mnt / rel).unlink()
    sync_fs()

    # Walk mountpoint to compute authoritative live ground truth (and detect hardlink groups)
    live_records: dict[str, dict[str, Any]] = {}
    by_inode: dict[tuple[int, int], list[str]] = {}
    for root, dirs, files in os.walk(mnt):
        rel_root = Path(root).relative_to(mnt)
        if rel_root == Path("."):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_ROOT_ENTRIES)
        else:
            dirs.sort()
        for name in sorted(files):
            if rel_root == Path(".") and name in IGNORED_ROOT_ENTRIES:
                continue
            full = Path(root) / name
            if not full.is_file() or full.is_symlink():
                continue
            st = full.stat()
            rel_posix = full.relative_to(mnt).as_posix()
            live_records[rel_posix] = {
                "sha256": sha256_file(full),
                "size": st.st_size,
                "tags": tags_by_rel.get(rel_posix, []),
            }
            if st.st_nlink > 1:
                by_inode.setdefault((st.st_dev, st.st_ino), []).append(rel_posix)

    hardlink_groups = [sorted(paths) for paths in by_inode.values() if len(paths) > 1]
    hardlink_groups.sort()

    oracle = {
        "version": 1,
        "seed": seed,
        "fs": args.fs,
        "live": live_records,
        "deleted": deleted_records,
        "hardlink_groups": hardlink_groups,
        "identical_prefix_pairs": identical_prefix_pairs,
        "capabilities": capabilities,
    }
    oracle_path = work / "oracle.json"
    oracle_path.write_text(json.dumps(oracle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(oracle_path, 0o644)
    except OSError:
        pass

    print(
        f"OK [populate:{args.fs}] seed={seed}: "
        f"{len(live_records)} live files, {len(deleted_records)} deleted files, "
        f"hardlinks={capabilities['hardlinks']}, unicode={capabilities['unicode']}"
    )


def run_bib(
    bib: Path,
    bib_args: list[str],
    allowed_rcs: tuple[int, ...] = (0,),
    expect_json: bool = False,
) -> tuple[int, str, str, Any]:
    cmd = [str(bib), *bib_args]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in allowed_rcs:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    parsed = None
    if expect_json:
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"invalid JSON from {' '.join(cmd)}: {exc}\n"
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            ) from exc
    return proc.returncode, proc.stdout, proc.stderr, parsed


def index_tree_files(root: Path, ignore_names: set[str] | None = None) -> dict[str, Path]:
    """Map relative POSIX path -> absolute Path for all regular files under root."""
    out: dict[str, Path] = {}
    ignore = ignore_names or set()
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if rel in ignore:
                continue
            if full.is_file() and not full.is_symlink():
                out[rel] = full
    return out


def locate_recovered_file(rec_root: Path, rec_index: dict[str, Path], rel_path: str) -> Path | None:
    """Locate a live file inside the recovered tree by exact path or volume-prefixed suffix."""
    direct = rec_root / rel_path
    if direct.is_file():
        return direct
    suffix = "/" + rel_path
    matches = [p for k, p in rec_index.items() if k == rel_path or k.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        # Prefer shortest matching path
        matches.sort(key=lambda p: len(p.as_posix()))
        return matches[0]
    return None


def verify_all_live_recovered(
    rec_root: Path,
    live: dict[str, dict[str, Any]],
    hardlink_groups: list[list[str]],
    label: str,
) -> dict[str, Path]:
    """Verify every ground-truth live file exists in rec_root with exact size & SHA-256.

    Because `bib` deduplicates entries by inode (`fs_id UNIQUE`), a hardlinked inode may
    appear under one (or all) of its hardlink paths: every unique inode must be recovered
    byte-for-byte, and any recovered hardlink path must match its ground-truth SHA-256.
    """
    ignore = {"recovery-manifest.sha256", "recovery-report.json", "foreign-keep.txt"}
    rec_index = index_tree_files(rec_root, ignore_names=ignore)
    hardlink_members = {p for grp in hardlink_groups for p in grp}

    resolved: dict[str, Path] = {}
    failures: list[str] = []

    def check_one(rel: str, found: Path) -> bool:
        meta = live[rel]
        got_size = found.stat().st_size
        got_sha = sha256_file(found)
        if got_size != meta["size"] or got_sha != meta["sha256"]:
            failures.append(
                f"MISMATCH {rel} -> {found.relative_to(rec_root).as_posix()}: "
                f"size got={got_size} want={meta['size']}, "
                f"sha got={got_sha[:12]} want={meta['sha256'][:12]}"
            )
            return False
        resolved[rel] = found
        return True

    # Non-hardlinked live files: every single path must be present & exact
    for rel in sorted(live.keys()):
        if rel in hardlink_members:
            continue
        meta = live[rel]
        found = locate_recovered_file(rec_root, rec_index, rel)
        if found is None:
            failures.append(f"MISSING {rel} (size={meta['size']}, sha256={meta['sha256'][:12]}...)")
            continue
        check_one(rel, found)

    # Hardlink groups: at least one alias per inode must be recovered, and every present alias must match
    for grp in hardlink_groups:
        present = [(rel, locate_recovered_file(rec_root, rec_index, rel)) for rel in grp]
        hits = [(rel, p) for rel, p in present if p is not None]
        if not hits:
            meta = live[grp[0]]
            failures.append(
                f"MISSING hardlink group {grp} (size={meta['size']}, sha256={meta['sha256'][:12]}...)"
            )
            continue
        for rel, found in hits:
            check_one(rel, found)

    if failures:
        sample = "\n  ".join(failures[:20])
        raise AssertionError(
            f"FAIL [{label}]: {len(failures)} live verification failure(s):\n  {sample}"
        )
    return resolved


def load_entry_ids_from_report(rec_root: Path, resolved: dict[str, Path]) -> dict[str, int]:
    """Map live oracle rel_path -> session entry_id using recovery-report.json."""
    report_path = rec_root / "recovery-report.json"
    if not report_path.is_file():
        raise AssertionError(f"recovery-report.json missing at {report_path}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    files_list = report.get("files", [])
    by_rel_path: dict[str, int] = {}
    for item in files_list:
        p = item.get("path", "").replace("\\", "/").lstrip("./")
        eid = item.get("entry_id")
        if p and isinstance(eid, int):
            by_rel_path[p] = eid

    live_entry_ids: dict[str, int] = {}
    for rel, abs_path in resolved.items():
        rec_rel = abs_path.relative_to(rec_root).as_posix()
        eid = by_rel_path.get(rec_rel)
        if eid is None:
            raise AssertionError(
                f"could not find entry_id for recovered live file {rel!r} (rec path {rec_rel!r}) "
                f"in {report_path}"
            )
        live_entry_ids[rel] = eid
    return live_entry_ids


def verify_resume(
    bib: Path,
    session: Path,
    rec_root: Path,
    live: dict[str, dict[str, Any]],
    hardlink_groups: list[list[str]],
    resolved: dict[str, Path],
    fs_label: str,
) -> None:
    """Fault-inject recovered tree and verify `--resume` repairs damage & preserves foreign files."""
    active_live = {rel: live[rel] for rel in resolved.keys()}

    # Pick 1 >128 KiB file for middle-byte corruption, 1 >=4 KiB file for truncation, and 2 files to delete.
    gt128k = [rel for rel, m in sorted(active_live.items()) if m["size"] > 131_072]
    if not gt128k:
        raise AssertionError("oracle has no >128 KiB live file for middle-byte corruption check")
    big_rel = gt128k[0]

    trunc_candidates = [
        rel for rel, m in sorted(active_live.items()) if rel != big_rel and m["size"] >= 4096
    ]
    if not trunc_candidates:
        raise AssertionError("oracle has no >=4 KiB live file for truncation check")
    trunc_rel = trunc_candidates[0]

    del_candidates = [
        rel for rel in sorted(active_live.keys()) if rel not in (big_rel, trunc_rel)
    ]
    if len(del_candidates) < 2:
        raise AssertionError("oracle has fewer than 2 remaining live files for delete check")
    del_rel_1, del_rel_2 = del_candidates[0], del_candidates[1]

    # 1. Delete 2 recovered files
    resolved[del_rel_1].unlink()
    resolved[del_rel_2].unlink()

    # 2. Truncate 1 recovered file
    trunc_path = resolved[trunc_rel]
    orig_trunc_size = active_live[trunc_rel]["size"]
    new_trunc_size = min(1024, orig_trunc_size // 2)
    with trunc_path.open("r+b") as f:
        f.truncate(new_trunc_size)
    assert trunc_path.stat().st_size == new_trunc_size

    # 3. Corrupt middle byte of >128 KiB file (preserving size + first 64 KiB + last 64 KiB)
    big_path = resolved[big_rel]
    big_size = active_live[big_rel]["size"]
    mid_off = big_size // 2
    assert mid_off > 65_536 and (big_size - mid_off) > 65_536
    with big_path.open("r+b") as f:
        f.seek(mid_off)
        b = f.read(1)
        assert len(b) == 1
        f.seek(mid_off)
        f.write(bytes([b[0] ^ 0xFF]))
        f.flush()
    assert sha256_file(big_path) != active_live[big_rel]["sha256"]

    # 4. Plant unrelated foreign user file
    foreign_path = rec_root / "foreign-keep.txt"
    foreign_bytes = b"User's unrelated file that bib recover --resume MUST NEVER touch.\n"
    foreign_path.write_bytes(foreign_bytes)
    foreign_sha = sha256_bytes(foreign_bytes)

    # 5. Re-run `bib recover --full-paths --manifest --resume --allow-same-device --json`
    _, _, _, res1 = run_bib(
        bib,
        [
            "recover",
            str(session),
            "--full-paths",
            "--manifest",
            "--resume",
            "--allow-same-device",
            "--json",
            "-o",
            str(rec_root),
        ],
        allowed_rcs=(0, 3),
        expect_json=True,
    )
    verify_all_live_recovered(rec_root, live, hardlink_groups, f"{fs_label}:resume-pass1")
    if not foreign_path.is_file() or sha256_file(foreign_path) != foreign_sha:
        raise AssertionError("FAIL [resume]: foreign-keep.txt was modified or removed!")
    if res1.get("files_recovered", 0) < 4:
        raise AssertionError(
            f"FAIL [resume-pass1]: expected files_recovered >= 4 (2 deleted + 1 truncated + 1 corrupted), got {res1}"
        )
    expected_min_resumed = max(0, len(active_live) - 4)
    if res1.get("resumed", 0) < expected_min_resumed:
        raise AssertionError(
            f"FAIL [resume-pass1]: expected resumed >= {expected_min_resumed}, got {res1}"
        )
    print(
        f"  OK [{fs_label} resume pass 1]: restored 2 deleted + 1 truncated + 1 middle-corrupted >128KiB; "
        f"resumed={res1['resumed']} files_recovered={res1['files_recovered']}; foreign-keep.txt untouched"
    )

    # 6. Second `--resume` run: all files intact => resumed >= len(active_live), files_recovered == 0
    _, _, _, res2 = run_bib(
        bib,
        [
            "recover",
            str(session),
            "--full-paths",
            "--manifest",
            "--resume",
            "--allow-same-device",
            "--json",
            "-o",
            str(rec_root),
        ],
        allowed_rcs=(0, 3),
        expect_json=True,
    )
    if res2.get("resumed", 0) < len(active_live) or res2.get("files_recovered", -1) != 0:
        raise AssertionError(
            f"FAIL [resume-pass2]: expected resumed >= {len(active_live)} and files_recovered == 0, got {res2}"
        )
    if not foreign_path.is_file() or sha256_file(foreign_path) != foreign_sha:
        raise AssertionError("FAIL [resume-pass2]: foreign-keep.txt was modified or removed!")
    print(
        f"  OK [{fs_label} resume pass 2]: idempotent resumed={res2['resumed']} files_recovered=0"
    )


def verify_diff_backup(
    bib: Path,
    session: Path,
    work: Path,
    live: dict[str, dict[str, Any]],
    deleted: dict[str, dict[str, Any]],
    resolved: dict[str, Path],
    live_entry_ids: dict[str, int],
    seed: int,
    fs_label: str,
) -> None:
    """Verify `bib diff-backup --json` on ~50% renamed subset + identical-64KiB-prefix trap."""
    backup_dir = work / "backup"
    if backup_dir.exists():
        shutil.rmtree(backup_dir)
    backup_dir.mkdir(parents=True)

    # Group recovered live files by content SHA-256 (diff-backup matches by content).
    active_live = {rel: live[rel] for rel in resolved.keys()}
    by_sha: dict[str, list[str]] = {}
    for rel, meta in sorted(active_live.items()):
        by_sha.setdefault(meta["sha256"], []).append(rel)

    all_oracle_shas = set(by_sha.keys()) | {m["sha256"] for m in deleted.values()}

    # Choose a unique >64 KiB live file to stay MISSING and serve as the prefix-trap target.
    # Prefer an identical-prefix pair member (e.g. pair-0-a.bin) so both its twin and the
    # synthetic tail-flipped trap exercise full-content hashing.
    trap_candidates = [
        rel
        for rel, meta in sorted(active_live.items())
        if meta["size"] > 65_536
        and len(by_sha[meta["sha256"]]) == 1
        and "identical_prefix" in meta.get("tags", [])
    ] or [
        rel
        for rel, meta in sorted(active_live.items())
        if meta["size"] > 65_536 and len(by_sha[meta["sha256"]]) == 1
    ]
    if not trap_candidates:
        raise AssertionError("no unique >64 KiB live file available for diff-backup prefix trap")
    trap_rel = trap_candidates[0]
    trap_sha = active_live[trap_rel]["sha256"]

    other_shas = sorted(s for s in by_sha.keys() if s != trap_sha)
    rng = random.Random(seed ^ 0x5A5A_1234)
    rng.shuffle(other_shas)
    half = max(1, len(other_shas) // 2)
    backed_up_shas = set(other_shas[:half])

    # Copy backed-up subset under renamed paths across subdirectories
    for idx, sha in enumerate(sorted(backed_up_shas)):
        src_rel = by_sha[sha][0]
        src_path = resolved[src_rel]
        sub = f"tier-{idx % 3}"
        dst = backup_dir / sub / f"renamed-{idx:03d}.bak"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, dst)

    # Plant 1 trap file sharing EXACT size & first 64 KiB prefix of trap_rel, differing in tail
    trap_data = bytearray(resolved[trap_rel].read_bytes())
    assert len(trap_data) > 65_536
    for i in range(len(trap_data) - 32, len(trap_data)):
        trap_data[i] ^= 0xFF
    trap_file_sha = sha256_bytes(bytes(trap_data))
    assert trap_file_sha not in all_oracle_shas
    (backup_dir / "trap-same-prefix-64k.bak").write_bytes(bytes(trap_data))

    _, _, _, diff_out = run_bib(
        bib,
        ["diff-backup", str(session), str(backup_dir), "--json"],
        allowed_rcs=(0,),
        expect_json=True,
    )
    diff = diff_out["diff"]
    matched_ids = set(diff["matched_entry_ids"])
    missing_ids = set(diff["missing_entry_ids"])

    # Assert exact match/missing classification for EVERY recovered live file
    errors: list[str] = []
    backed_count = 0
    missing_count = 0
    for rel, meta in sorted(active_live.items()):
        eid = live_entry_ids[rel]
        in_backup = meta["sha256"] in backed_up_shas
        if in_backup:
            backed_count += 1
            if eid not in matched_ids or eid in missing_ids:
                errors.append(f"expected BACKED-UP entry {eid} ({rel}) in matched_entry_ids")
        else:
            missing_count += 1
            if eid not in missing_ids or eid in matched_ids:
                errors.append(f"expected MISSING entry {eid} ({rel}) in missing_entry_ids")

    trap_eid = live_entry_ids[trap_rel]
    if trap_eid in matched_ids or trap_eid not in missing_ids:
        errors.append(
            f"TRAP FAILED: {trap_rel} (id={trap_eid}) was falsely matched by same-size/64KiB-prefix trap!"
        )

    if errors:
        raise AssertionError(
            f"FAIL [{fs_label} diff-backup]:\n  " + "\n  ".join(errors[:20])
        )
    print(
        f"  OK [{fs_label} diff-backup]: {backed_count} backed-up live files matched, "
        f"{missing_count} missing live files flagged (incl. 64KiB-prefix trap target {trap_rel})"
    )


def has_nfs_client() -> bool:
    if sys.platform == "darwin":
        return True
    if sys.platform.startswith("linux"):
        return bool(
            shutil.which("mount.nfs")
            or os.path.exists("/sbin/mount.nfs")
            or os.path.exists("/usr/sbin/mount.nfs")
        )
    return False


def verify_nfs_mount(
    bib: Path,
    session: Path,
    work: Path,
    live: dict[str, dict[str, Any]],
    hardlink_groups: list[list[str]],
    fs_label: str,
) -> None:
    """Mount session read-only via `bib mount --json` over clean stdin pipe and verify readback + EROFS."""
    if not has_nfs_client():
        print(f"  SKIP [{fs_label} nfs]: NFS client (mount.nfs) not installed")
        return

    mnt_nfs = Path(tempfile.mkdtemp(prefix="bib-diff-nfs-"))

    use_sudo = sys.platform.startswith("linux") and os.geteuid() != 0
    cmd: list[str] = []
    if use_sudo:
        cmd.append("sudo")
    cmd.extend([str(bib), "mount", str(session), str(mnt_nfs)])
    if sys.platform.startswith("linux"):
        cmd.append("--allow-other")
    cmd.append("--json")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def force_unmount() -> None:
        umount_cmd = (
            (["sudo"] if use_sudo else []) + ["umount", "-lf", str(mnt_nfs)]
            if sys.platform.startswith("linux")
            else ["umount", "-f", str(mnt_nfs)]
        )
        subprocess.run(umount_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def force_kill() -> None:
        if proc.poll() is not None:
            return
        if use_sudo:
            subprocess.run(
                ["sudo", "kill", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            if use_sudo:
                subprocess.run(
                    ["sudo", "kill", "-9", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                proc.kill()
            proc.wait(timeout=3)

    mounted = False
    try:
        # Read pretty-printed JSON from stdout incrementally without blocking for EOF
        raw_out = bytearray()
        mount_info: dict[str, Any] | None = None
        deadline = time.monotonic() + 15.0
        out_fd = proc.stdout.fileno()
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([out_fd], [], [], 0.25)
            if rlist:
                chunk = os.read(out_fd, 4096)
                if not chunk:
                    break
                raw_out.extend(chunk)
                text = raw_out.decode("utf-8", errors="replace").strip()
                if text.endswith("}"):
                    try:
                        mount_info = json.loads(text)
                        break
                    except json.JSONDecodeError:
                        pass
            if proc.poll() is not None:
                break

        if mount_info is None:
            err_text = proc.stderr.read().decode("utf-8", errors="replace")
            raise AssertionError(
                f"FAIL [{fs_label} nfs]: bib mount did not emit ready JSON within 15s.\n"
                f"stdout={raw_out.decode('utf-8', errors='replace')!r}\nstderr={err_text!r}"
            )
        if mount_info.get("mounted") is not True:
            raise AssertionError(f"FAIL [{fs_label} nfs]: mount failed: {mount_info}")
        mounted = True

        # Verify every live inode is readable through the kernel NFSv3 client with exact SHA-256
        nfs_resolved = verify_all_live_recovered(mnt_nfs, live, hardlink_groups, f"{fs_label}:nfs-readback")

        # Verify write fails with EROFS
        probe = mnt_nfs / "should-fail-ro"
        try:
            with probe.open("wb") as f:
                f.write(b"nope")
        except OSError as exc:
            if exc.errno != errno.EROFS:
                raise AssertionError(
                    f"FAIL [{fs_label} nfs read-only]: expected EROFS ({errno.EROFS}), "
                    f"got errno={exc.errno} ({exc})"
                ) from exc
        else:
            raise AssertionError(f"FAIL [{fs_label} nfs read-only]: write succeeded on RO NFS mount!")

        # Clean teardown: write newline & close stdin, assert exit within 10s
        try:
            proc.stdin.write(b"\n")
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        proc.stdin.close()
        try:
            rc = proc.wait(timeout=10.0)
        except subprocess.TimeoutExpired as exc:
            force_kill()
            force_unmount()
            raise AssertionError(
                f"FAIL [{fs_label} nfs teardown]: bib mount did not unmount & exit within 10s"
            ) from exc
        mounted = False
        if rc != 0:
            err_text = proc.stderr.read().decode("utf-8", errors="replace")
            raise AssertionError(
                f"FAIL [{fs_label} nfs teardown]: bib mount exited with rc={rc}\nstderr={err_text}"
            )
        print(
            f"  OK [{fs_label} nfs]: mounted on port {mount_info.get('port')}, "
            f"{len(nfs_resolved)} live files SHA-256 verified, write refused with EROFS, clean exit"
        )
    finally:
        try:
            if not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            force_kill()
        if mounted:
            force_unmount()
        shutil.rmtree(mnt_nfs, ignore_errors=True)


def verify_phase(args: argparse.Namespace) -> None:
    if not args.bib:
        sys.exit("error: --bib is required for --phase verify")
    if not args.image:
        sys.exit("error: --image is required for --phase verify")

    bib = Path(args.bib).resolve()
    image = Path(args.image).resolve()
    work = Path(args.work).resolve()
    oracle_path = work / "oracle.json"
    if not oracle_path.is_file():
        sys.exit(f"error: oracle manifest not found at {oracle_path} (run --phase populate first)")

    oracle = json.loads(oracle_path.read_text(encoding="utf-8"))
    live: dict[str, dict[str, Any]] = oracle["live"]
    deleted: dict[str, dict[str, Any]] = oracle["deleted"]
    hardlink_groups: list[list[str]] = oracle.get("hardlink_groups", [])
    seed = int(oracle["seed"])
    fs_label = args.fs or oracle.get("fs", "generic")

    if len(live) < 20:
        raise AssertionError(f"expected rich live tree (>=20 files), found only {len(live)}")

    session = work / f"{fs_label}.bibscan"
    rec_root = work / f"rec-{fs_label}"
    if rec_root.exists():
        shutil.rmtree(rec_root)
    rec_root.mkdir(parents=True)

    print(f"==> Verifying differential oracle [{fs_label}] seed={seed} ({len(live)} live, {len(deleted)} deleted)")

    # 1. bib scan -m full
    run_bib(bib, ["scan", "-m", "full", "-s", str(session), str(image)], allowed_rcs=(0,))
    print(f"  OK [{fs_label} scan]: full scan saved to {session.name}")

    # 2. bib recover --full-paths --manifest --allow-same-device
    _, _, _, rec_report = run_bib(
        bib,
        [
            "recover",
            str(session),
            "--full-paths",
            "--manifest",
            "--allow-same-device",
            "--json",
            "-o",
            str(rec_root),
        ],
        allowed_rcs=(0, 3),
        expect_json=True,
    )
    resolved = verify_all_live_recovered(rec_root, live, hardlink_groups, f"{fs_label}:initial-recover")
    live_entry_ids = load_entry_ids_from_report(rec_root, resolved)
    print(
        f"  OK [{fs_label} recover]: {len(resolved)} live files verified byte-for-byte "
        f"(total recovered={rec_report.get('files_recovered')})"
    )

    # 3. Interrupted --resume verification
    verify_resume(bib, session, rec_root, live, hardlink_groups, resolved, fs_label)

    # 4. bib diff-backup verification
    verify_diff_backup(bib, session, work, live, deleted, resolved, live_entry_ids, seed, fs_label)

    # 5. Optional NFSv3 loopback mount verification
    if args.test_nfs:
        verify_nfs_mount(bib, session, work, live, hardlink_groups, fs_label)

    print(f"DIFF ORACLE PASSED [{fs_label}] seed={seed}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Seeded randomized real-OS filesystem differential oracle for BringItBack (bib)."
    )
    p.add_argument(
        "--phase",
        choices=("populate", "verify"),
        required=True,
        help="Execution phase: populate mounted FS or verify after unmount.",
    )
    p.add_argument("--bib", help="Path to bib CLI binary (required for --phase verify).")
    p.add_argument(
        "--mountpoint",
        help="Path to mounted real-OS filesystem directory (required for --phase populate).",
    )
    p.add_argument(
        "--image",
        help="Path to backing disk image or device (required for --phase verify).",
    )
    p.add_argument(
        "--work",
        required=True,
        help="Scratch working directory (stores oracle.json, scan session, recovery, backup).",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=1337,
        help="Deterministic PRNG seed (default: 1337).",
    )
    p.add_argument(
        "--fs",
        default="generic",
        help="Filesystem label for logs and filenames (e.g. ext4, exfat, btrfs, fat32).",
    )
    p.add_argument(
        "--test-nfs",
        action="store_true",
        help="Also verify read-only loopback NFSv3 mount via `bib mount --json`.",
    )
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.phase == "populate":
        populate_phase(args)
    else:
        verify_phase(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
