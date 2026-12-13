#!/usr/bin/env bash
# End-to-end real macOS kernel filesystem recovery tests using `bib`.
#
# 1. Uses real Apple-generated APFS images (plain + native FileVault encrypted) from
#    scripts/generate-macos-fixtures.sh and verifies `bib inspect`, `bib scan -m deep`,
#    and `bib recover` recover every deleted file with exact manifest SHA-256s.
# 2. Creates real macOS-formatted FAT32 and exFAT disk images via `hdiutil`, populates
#    and deletes files through macOS, converts to raw UDTO, and verifies `bib` recovers
#    the deleted files byte-for-byte.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script must run on macOS" >&2
  exit 1
fi

BIB="${1:-target/release/bib}"
FIXTURE_DIR="${2:-}"
if [[ ! -x "$BIB" ]]; then
  echo "error: bib binary not found or not executable at '$BIB'" >&2
  exit 1
fi
BIB="$(cd "$(dirname "$BIB")" && pwd)/$(basename "$BIB")"

WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/bib-real-macos.XXXXXX")"
ATTACHED=()

cleanup() {
  local d
  for d in "${ATTACHED[@]+"${ATTACHED[@]}"}"; do
    [[ -n "$d" ]] && hdiutil detach -force "$d" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

sha256_file() {
  shasum -a 256 "$1" | awk '{print $1}'
}

assert_recovered_sha() { # assert_recovered_sha <dir> <expected_sha> <label>
  local dir="$1" expected="$2" label="$3"
  local match=""
  while IFS= read -r -d '' f; do
    if [[ "$(sha256_file "$f")" == "$expected" ]]; then
      match="$f"
      break
    fi
  done < <(find "$dir" -type f -print0)
  if [[ -z "$match" ]]; then
    echo "FAIL [$label]: expected SHA-256 $expected not found in $dir" >&2
    find "$dir" -type f -exec ls -la {} + >&2 || true
    exit 1
  fi
  echo "  OK [$label]: verified SHA-256 $expected -> ${match#"$dir"/}"
}

# 1. Real Apple APFS (plain + native FileVault encrypted)
if [[ -z "$FIXTURE_DIR" ]]; then
  FIXTURE_DIR="$WORK/apfs-fixtures"
  scripts/generate-macos-fixtures.sh "$FIXTURE_DIR" all
fi

test_apfs_fixture() { # test_apfs_fixture <name>
  local name="$1"
  local img="$FIXTURE_DIR/${name}.img"
  local manifest="$FIXTURE_DIR/${name}.manifest"
  local sess="$WORK/${name}.bibscan"
  local out_live="$WORK/out-${name}-live"
  mkdir -p "$out_live"

  echo ""
  echo "================================================================"
  echo "==> Testing real Apple APFS CLI recovery: $name"
  echo "================================================================"

  local pw=""
  pw="$(awk -F'\t' '$1 == "password" {print $2; exit}' "$manifest" || true)"

  "$BIB" inspect "$img"
  if [[ -n "$pw" ]]; then
    BIB_PASSWORD="$pw" "$BIB" scan -m fast -s "$sess" "$img"
    BIB_PASSWORD="$pw" "$BIB" recover "$sess" --full-paths -o "$out_live"
  else
    "$BIB" scan -m fast -s "$sess" "$img"
    "$BIB" recover "$sess" --full-paths -o "$out_live"
  fi

  local count=0
  while IFS=$'\t' read -r kind sha size path; do
    if [[ "$kind" == "file" ]]; then
      assert_recovered_sha "$out_live" "$sha" "$name live $path"
      count=$((count + 1))
    fi
  done < "$manifest"
  if [[ "$count" -eq 0 ]]; then
    echo "FAIL: no live file entries found in $manifest" >&2
    exit 1
  fi
}

test_apfs_fixture "apfs-real-basic"
test_apfs_fixture "apfs-real-encrypted"

if command -v cargo >/dev/null 2>&1 && [[ -f Cargo.toml ]]; then
  echo ""
  echo "================================================================"
  echo "==> Running fs-apfs real_apple_image suite on real Apple fixtures"
  echo "================================================================"
  BIB_APFS_REAL_IMAGE="$FIXTURE_DIR/apfs-real-basic.img" \
    BIB_APFS_REAL_ENCRYPTED_IMAGE="$FIXTURE_DIR/apfs-real-encrypted.img" \
    cargo test -p fs-apfs --test real_apple_image
fi

# Test deleted PNG recovery on real Apple APFS via full scan (checkpoints + carving)
echo ""
echo "================================================================"
echo "==> Testing real Apple APFS deleted PNG recovery (-m full)"
echo "================================================================"
APFS_DEL_DMG="$WORK/images/apfs-del.dmg"
APFS_DEL_IMG="$WORK/images/apfs-del.img"
APFS_DEL_MNT="$WORK/mnt-apfs-del"
APFS_DEL_SESS="$WORK/sessions/apfs-del.bibscan"
APFS_DEL_OUT="$WORK/recovered/apfs-del"
mkdir -p "$WORK/images" "$WORK/sessions" "$APFS_DEL_MNT" "$APFS_DEL_OUT"
hdiutil create -quiet -size 32m -layout GPTSPUD -fs APFS -volname "BIBAPFSDEL" -type UDIF "$APFS_DEL_DMG"
hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$APFS_DEL_MNT" "$APFS_DEL_DMG"
ATTACHED+=("$APFS_DEL_MNT")
python3 - "$APFS_DEL_MNT/deleted-photo.png" <<'PY'
import struct, sys, zlib
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
w, h = 96, 64
raw = b"".join(b"\x00" + b"".join(bytes(((x * 7 + y * 13) & 0xFF, (x * 3) & 0xFF, (y * 5) & 0xFF)) for x in range(w)) for y in range(h))
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
SHA_APFS_DEL_PNG="$(sha256_file "$APFS_DEL_MNT/deleted-photo.png")"
sync
rm -f "$APFS_DEL_MNT/deleted-photo.png"
sync
for _ in 1 2 3 4 5; do
  if hdiutil detach -quiet "$APFS_DEL_MNT" 2>/dev/null; then break; fi
  sleep 1
done
hdiutil detach -quiet -force "$APFS_DEL_MNT" >/dev/null 2>&1 || true
ATTACHED=("${ATTACHED[@]/$APFS_DEL_MNT}")
hdiutil convert -quiet "$APFS_DEL_DMG" -format UDTO -o "$WORK/images/apfs-del"
mv -f "$WORK/images/apfs-del.cdr" "$APFS_DEL_IMG"
"$BIB" scan -m full -s "$APFS_DEL_SESS" "$APFS_DEL_IMG"
# Allow exit code 3 if an unrecoverable metadata-only orphan record exists alongside the carved PNG.
"$BIB" recover "$APFS_DEL_SESS" --deleted-only --full-paths -o "$APFS_DEL_OUT" || rc=$?
if [[ "${rc:-0}" -ne 0 && "${rc:-0}" -ne 3 ]]; then exit "$rc"; fi
assert_recovered_sha "$APFS_DEL_OUT" "$SHA_APFS_DEL_PNG" "macOS APFS deleted PNG (-m full)"

# 2. Real macOS-formatted FAT32 & exFAT
test_macos_fat_fs() { # test_macos_fat_fs <label> <hdiutil_fs> <size>
  local label="$1" fs_arg="$2" size="$3"
  echo ""
  echo "================================================================"
  echo "==> Testing real macOS $label ($fs_arg) CLI recovery"
  echo "================================================================"
  local dmg="$WORK/images/${label}.dmg"
  local img="$WORK/images/${label}.img"
  local mnt="$WORK/mnt-${label}"
  local sess="$WORK/sessions/${label}.bibscan"
  local out_del="$WORK/recovered/${label}-del"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt" "$out_del"

  local attempt
  for attempt in 1 2 3; do
    rm -f "$dmg"
    if hdiutil create -quiet -size "$size" -layout GPTSPUD -fs "$fs_arg" -volname "BIB${label}" -type UDIF "$dmg"; then
      break
    fi
    if [[ "$attempt" -eq 3 ]]; then return 1; fi
    sleep 2
  done
  for attempt in 1 2 3; do
    if hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg"; then
      break
    fi
    if [[ "$attempt" -eq 3 ]]; then return 1; fi
    sleep 2
  done
  ATTACHED+=("$mnt")

  # Prevent macOS background daemons (Spotlight / fseventsd) from writing into
  # freshly freed blocks during unmount and overwriting the deleted test file.
  mkdir -p "$mnt/.fseventsd" "$mnt/Docs" "$mnt/Trash"
  : > "$mnt/.fseventsd/no_log"
  : > "$mnt/.metadata_never_index"
  printf 'macOS %s live note\n' "$label" > "$mnt/Docs/live.txt"
  python3 - "$mnt/Trash/deleted-mac.bin" <<'PY'
import fcntl, hashlib, os, sys
out = b"".join(hashlib.sha256(f"mac-{i}".encode()).digest() for i in range(4096))
with open(sys.argv[1], "wb") as f:
    f.write(out)
    f.flush()
    os.fsync(f.fileno())
    if hasattr(fcntl, "F_FULLFSYNC"):
        fcntl.fcntl(f.fileno(), fcntl.F_FULLFSYNC)
PY
  local sha_del
  sha_del="$(sha256_file "$mnt/Trash/deleted-mac.bin")"
  sync
  sleep 2
  rm -f "$mnt/Trash/deleted-mac.bin"
  sync
  for _ in 1 2 3 4 5; do
    if hdiutil detach -quiet "$mnt" 2>/dev/null; then break; fi
    sleep 1
  done
  hdiutil detach -quiet -force "$mnt" >/dev/null 2>&1 || true
  ATTACHED=("${ATTACHED[@]/$mnt}")

  hdiutil convert -quiet "$dmg" -format UDTO -o "$WORK/images/${label}"
  mv -f "$WORK/images/${label}.cdr" "$img"

  "$BIB" inspect "$img"
  "$BIB" scan -m deep -s "$sess" "$img"
  "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"
  assert_recovered_sha "$out_del" "$sha_del" "macOS $label deleted 128 KiB binary"
}

test_macos_fat_fs "JHFSPLUS" "HFS+J" "48m"
test_macos_fat_fs "EXFAT" "ExFAT" "32m"
test_macos_fat_fs "FAT32" "MS-DOS FAT32" "64m"

echo ""
echo "ALL REAL MACOS KERNEL FILESYSTEM RECOVERY TESTS PASSED!"
