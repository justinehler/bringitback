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
  local out_del="$WORK/out-${name}-del"
  mkdir -p "$out_del"

  echo ""
  echo "================================================================"
  echo "==> Testing real Apple APFS CLI recovery: $name"
  echo "================================================================"

  local pw=""
  pw="$(awk -F'\t' '$1 == "password" {print $2; exit}' "$manifest" || true)"

  "$BIB" inspect "$img"
  if [[ -n "$pw" ]]; then
    BIB_PASSWORD="$pw" "$BIB" scan -m deep -s "$sess" "$img"
    BIB_PASSWORD="$pw" "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"
  else
    "$BIB" scan -m deep -s "$sess" "$img"
    "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"
  fi

  local count=0
  while IFS=$'\t' read -r kind sha size path; do
    if [[ "$kind" == "deleted" ]]; then
      assert_recovered_sha "$out_del" "$sha" "$name deleted $path"
      count=$((count + 1))
    fi
  done < "$manifest"
  if [[ "$count" -eq 0 ]]; then
    echo "FAIL: no deleted entries found in $manifest" >&2
    exit 1
  fi
}

test_apfs_fixture "apfs-real-basic"
test_apfs_fixture "apfs-real-encrypted"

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

  hdiutil create -quiet -size "$size" -layout GPTSPUD -fs "$fs_arg" -volname "BIB${label}" -type UDIF "$dmg"
  hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg"
  ATTACHED+=("$mnt")

  mkdir -p "$mnt/Docs" "$mnt/Trash"
  printf 'macOS %s live note\n' "$label" > "$mnt/Docs/live.txt"
  python3 - "$mnt/Trash/deleted-mac.bin" <<'PY'
import hashlib, sys
out = b"".join(hashlib.sha256(f"mac-{i}".encode()).digest() for i in range(4096))
open(sys.argv[1], "wb").write(out)
PY
  local sha_del
  sha_del="$(sha256_file "$mnt/Trash/deleted-mac.bin")"
  sync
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
