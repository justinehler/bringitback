#!/usr/bin/env bash
# End-to-end real Linux kernel filesystem recovery tests using `bib`.
#
# Creates real disk images, formats them with OS mkfs tools, mounts them through the
# Linux kernel (`mount -o loop`), writes files with known SHA-256 digests, deletes
# target files with `rm`, unmounts cleanly, and verifies that `bib` recovers both live
# and deleted files byte-for-byte.
#
# Requires root / passwordless sudo (available on GitHub Actions ubuntu-latest) and:
#   e2fsprogs, btrfs-progs, dosfstools, exfatprogs, ntfs-3g
set -euo pipefail

BIB="${1:-target/release/bib}"
if [[ ! -x "$BIB" ]]; then
  echo "error: bib binary not found or not executable at '$BIB'" >&2
  exit 1
fi
BIB="$(cd "$(dirname "$BIB")" && pwd)/$(basename "$BIB")"

WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/bib-real-linux.XXXXXX")"
MOUNTED=()

cleanup() {
  local m
  for m in "${MOUNTED[@]+"${MOUNTED[@]}"}"; do
    [[ -n "$m" ]] && sudo umount -lf "$m" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

sha256_file() {
  sha256sum "$1" | awk '{print $1}'
}

# Deterministic binary payload (non-compressible, non-zero)
make_payload() { # make_payload <seed> <size_bytes> <dest>
  python3 - "$1" "$2" "$3" <<'PY'
import hashlib, sys
seed = sys.argv[1].encode()
size = int(sys.argv[2])
out = bytearray()
ctr = 0
while len(out) < size:
    out.extend(hashlib.sha256(seed + ctr.to_bytes(4, "little")).digest())
    ctr += 1
with open(sys.argv[3], "wb") as f:
    f.write(out[:size])
PY
}

# Valid 64x64 RGB PNG image (for quick-format signature carving verification)
make_valid_png() { # make_valid_png <dest>
  python3 - "$1" <<'PY'
import struct, zlib, sys
w, h = 64, 64
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
raw = bytearray()
for y in range(h):
    raw.append(0)
    for x in range(w):
        raw.extend(((x * 4) & 255, (y * 4) & 255, ((x + y) * 2) & 255))
png = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
    + chunk(b"IEND", b"")
)
with open(sys.argv[1], "wb") as f:
    f.write(png)
PY
}

# Assert that at least one file under $1 has exact SHA-256 $2 (and print its path)
assert_recovered_sha() { # assert_recovered_sha <dir> <expected_sha> <label>
  local dir="$1" expected="$2" label="$3"
  local match="" f
  while IFS= read -r -d '' f; do
    if [[ "$(sha256_file "$f")" == "$expected" ]]; then
      match="$f"
      break
    fi
  done < <(find "$dir" -type f -print0)
  if [[ -z "$match" ]]; then
    echo "FAIL [$label]: expected SHA-256 $expected not found in $dir" >&2
    echo "Files recovered in $dir:" >&2
    find "$dir" -type f -exec ls -la {} + >&2 || true
    exit 1
  fi
  echo "  OK [$label]: verified SHA-256 $expected -> ${match#"$dir"/}"
}

run_fs_case() { # run_fs_case <fs_name> <size_mb> <mkfs_cmd> <mount_opts>
  local fs="$1" size_mb="$2" mkfs_cmd="$3" mount_opts="$4"
  echo ""
  echo "================================================================"
  echo "==> Testing real Linux kernel $fs (${size_mb} MiB)"
  echo "================================================================"

  local img="$WORK/images/${fs}.img"
  local mnt="$WORK/mnt-${fs}"
  local sess="$WORK/sessions/${fs}.bibscan"
  local out_all="$WORK/recovered/${fs}-all"
  local out_del="$WORK/recovered/${fs}-del"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt" "$out_all" "$out_del"

  truncate -s "${size_mb}M" "$img"
  eval "$mkfs_cmd \"\$img\"" >/dev/null

  if [[ -n "$mount_opts" ]]; then
    sudo mount -o "loop,$mount_opts" "$img" "$mnt"
  else
    sudo mount -o loop "$img" "$mnt"
  fi
  MOUNTED+=("$mnt")
  sudo chmod 777 "$mnt" || true

  # Populate live & soon-to-be-deleted files
  sudo mkdir -p "$mnt/Documents/Notes" "$mnt/Media" "$mnt/Trash"
  local live_txt="$WORK/${fs}-live.txt"
  local live_bin="$WORK/${fs}-live.bin"
  local del_small="$WORK/${fs}-del-small.txt"
  local del_large="$WORK/${fs}-del-large.bin"
  local del_png="$WORK/${fs}-del-photo.png"

  printf 'BringItBack real %s live text file.\nLine two.\n' "$fs" > "$live_txt"
  make_payload "${fs}-live" 98304 "$live_bin"
  printf 'Deleted small file on real %s volume.\n' "$fs" > "$del_small"
  make_payload "${fs}-deleted" 163840 "$del_large"
  make_valid_png "$del_png"

  local sha_live_txt sha_live_bin sha_del_small sha_del_large sha_del_png
  sha_live_txt="$(sha256_file "$live_txt")"
  sha_live_bin="$(sha256_file "$live_bin")"
  sha_del_small="$(sha256_file "$del_small")"
  sha_del_large="$(sha256_file "$del_large")"
  sha_del_png="$(sha256_file "$del_png")"

  sudo cp "$live_txt" "$mnt/Documents/Notes/readme.txt"
  sudo cp "$live_bin" "$mnt/Media/archive-live.bin"
  sudo cp "$del_small" "$mnt/Documents/deleted-note.txt"
  sudo cp "$del_large" "$mnt/Trash/deleted-payload.bin"
  sudo cp "$del_png" "$mnt/Media/deleted-photo.png"
  sync

  # For Btrfs, force a clean commit generation before deletion so CoW backup_roots /
  # orphaned leaves retain the pre-deletion tree.
  if [[ "$fs" == "btrfs" ]]; then
    sudo btrfs filesystem sync "$mnt" >/dev/null 2>&1 || sync
    sleep 1
  fi

  # Delete target files through the real OS kernel
  sudo rm -f \
    "$mnt/Documents/deleted-note.txt" \
    "$mnt/Trash/deleted-payload.bin" \
    "$mnt/Media/deleted-photo.png"
  sync

  if [[ "$fs" == "btrfs" ]]; then
    sudo btrfs filesystem sync "$mnt" >/dev/null 2>&1 || sync
  fi

  sudo umount "$mnt"
  # Remove from MOUNTED list
  MOUNTED=("${MOUNTED[@]/$mnt}")

  echo "  Running: bib inspect $img"
  "$BIB" inspect "$img"

  local scan_mode="deep"
  if [[ "$fs" == "ext2" || "$fs" == "xfs" ]]; then
    # ext2 zeroes i_block/i_size on unlink (no journal); XFS zeroes deleted file size
    # (block-rounded metadata recovery), while -m full also validates exact PNG carving.
    scan_mode="full"
  fi

  echo "  Running: bib scan -m $scan_mode $img"
  "$BIB" scan -m "$scan_mode" -s "$sess" "$img"

  echo "  Running: bib recover (all + deleted-only)"
  "$BIB" recover "$sess" --full-paths -o "$out_all"
  "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"

  # Verify live files
  assert_recovered_sha "$out_all" "$sha_live_txt" "$fs live text"
  assert_recovered_sha "$out_all" "$sha_live_bin" "$fs live binary"

  # Verify deleted files
  assert_recovered_sha "$out_del" "$sha_del_png" "$fs deleted PNG"
  if [[ "$fs" != "ext2" && "$fs" != "xfs" ]]; then
    # Modern Linux kernels zero ext2 i_block on unlink (no journal) and clear XFS inode
    # forks on clean unmount inactivation, so arbitrary binary recovery requires carving.
    assert_recovered_sha "$out_del" "$sha_del_large" "$fs deleted 160 KiB binary"
    assert_recovered_sha "$out_del" "$sha_del_small" "$fs deleted small text"
  fi
}

run_quick_format_carve_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real Linux FAT32 -> Quick Format -> Full Carve Recovery"
  echo "================================================================"
  local img="$WORK/images/quickformat-fat32.img"
  local mnt="$WORK/mnt-qf"
  local sess="$WORK/sessions/qf.bibscan"
  local out="$WORK/recovered/qf"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt" "$out"

  truncate -s 64M "$img"
  mkfs.fat -F 32 -n "OLDVOL" "$img" >/dev/null
  sudo mount -o loop "$img" "$mnt"
  MOUNTED+=("$mnt")

  local png="$WORK/qf-photo.png"
  make_valid_png "$png"
  local sha_png
  sha_png="$(sha256_file "$png")"

  sudo cp "$png" "$mnt/precious-photo.png"
  sync
  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")

  # Quick-format the volume as a brand new FAT32 filesystem (wiping root & FAT tables)
  mkfs.fat -F 32 -n "NEWEMPTY" "$img" >/dev/null

  "$BIB" inspect "$img"
  "$BIB" scan -m full -s "$sess" "$img"
  "$BIB" recover "$sess" --deleted-only -o "$out"
  assert_recovered_sha "$out" "$sha_png" "FAT32 quick-format carved PNG"
}

run_fs_case "ext4"  "32"  "mkfs.ext4 -q -F -L BIB_EXT4"    ""
run_fs_case "ext3"  "32"  "mkfs.ext3 -q -F -L BIB_EXT3"    ""
run_fs_case "ext2"  "32"  "mkfs.ext2 -q -F -L BIB_EXT2"    ""
run_fs_case "btrfs" "160" "mkfs.btrfs -q -f -L BIB_BTRFS"  ""
run_fs_case "xfs"   "320" "mkfs.xfs -q -f -L BIB_XFS"      ""
run_fs_case "fat32" "64"  "mkfs.fat -F 32 -n BIBFAT32"     ""
run_fs_case "exfat" "32"  "mkfs.exfat -q -L BIBEXFAT"      ""
run_fs_case "ntfs"  "32"  "mkfs.ntfs -q -F -f -L BIB_NTFS" "rw"
run_quick_format_carve_case

echo ""
echo "ALL REAL LINUX KERNEL FILESYSTEM RECOVERY TESTS PASSED!"
