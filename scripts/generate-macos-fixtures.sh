#!/usr/bin/env bash
# Generate small, real Apple-created APFS disk images for BringItBack tests.
#
# Must run on macOS (uses hdiutil, diskutil and ditto; no root required).
#
#   scripts/generate-macos-fixtures.sh [OUTPUT_DIR]
#
# Produces in OUTPUT_DIR (default /tmp/bib-apfs-fixtures):
#   apfs-real-basic.img       raw (UDTO) GPT disk image holding one unencrypted APFS volume
#   apfs-real-basic.manifest  TSV manifest describing the expected contents
#   apfs-real-basic.info.txt  hdiutil / diskutil diagnostics captured at creation time
#
# The images are test fixtures only: never commit them. Point the integration test at
# them with BIB_APFS_REAL_IMAGE=/path/to/apfs-real-basic.img (the manifest is found
# next to the image).
#
# Manifest lines (tab separated):
#   volume   <name>
#   dir      <path>
#   file     <sha256>  <size>  <path>
#   symlink  <target>  <path>
#   hardlink <path>    <other-path>
#   xattr    <sha256>  <size>  <path>  <name>
#   compressed <path>
#   sparse   <path>
#   deleted  <sha256>  <size>  <path>
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script must run on macOS" >&2
  exit 1
fi

OUT="${1:-/tmp/bib-apfs-fixtures}"
NAME="apfs-real-basic"
VOLNAME="BringItBackTest"
SIZE="32m"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
WORK="$(mktemp -d "$OUT/work.XXXXXX")"
MNT="$WORK/mnt"
mkdir -p "$MNT"

cleanup() {
  if mount | grep -q " on $MNT "; then
    hdiutil detach -force "$MNT" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# Deterministic pseudo-random bytes: AES-128-CTR keystream over zeros, keyed by a seed.
prng() { # prng <seed> <bytes>
  local key
  key="$(printf '%s' "$1" | shasum -a 256 | cut -c1-32)"
  head -c "$2" /dev/zero | openssl enc -aes-128-ctr -nosalt -K "$key" -iv 00000000000000000000000000000000
}

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fsize() { stat -f %z "$1"; }

echo "==> creating $SIZE GPT disk image with APFS volume '$VOLNAME'"
hdiutil create -quiet -size "$SIZE" -layout GPTSPUD -fs APFS -volname "$VOLNAME" -type UDIF "$WORK/$NAME.dmg"
hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$MNT" "$WORK/$NAME.dmg"
touch "$MNT/.metadata_never_index"
mdutil -i off "$MNT" >/dev/null 2>&1 || true

echo "==> populating volume"
cd "$MNT"
mkdir -p Documents/Projects/alpha Documents/Projects/beta/deep/deeper/deepest Media Compressed "Unicode Names" Trash/deleted-dir

printf 'BringItBack real-image fixture.\nThis file is plain text.\n' > Documents/readme.txt
printf '# Alpha notes\n\n- item one\n- item two\n' > Documents/Projects/alpha/notes.md
prng alpha 1048576 > Documents/Projects/alpha/data.bin
printf 'deepest leaf\n' > Documents/Projects/beta/deep/deeper/deepest/leaf.txt
prng photo 3145728 > Media/photo.raw
: > empty.txt
printf 'unicode name test\n' > "Unicode Names/café ünïcödé.txt"
printf 'snowman\n' > "Unicode Names/☃ snow.txt"

# Fragmented files: interleave synced appends to two files so allocations interleave.
for i in $(seq 1 24); do
  prng "fragA$i" 65536 >> Media/fragmented-a.bin
  sync
  prng "fragB$i" 65536 >> Media/fragmented-b.bin
  sync
done

# Sparse file: two data islands separated by holes.
prng sparse1 16384 > "$WORK/sparse-src1"
prng sparse2 8192 > "$WORK/sparse-src2"
dd if="$WORK/sparse-src1" of=sparse.dat bs=4096 seek=64 conv=notrunc 2>/dev/null
dd if="$WORK/sparse-src2" of=sparse.dat bs=4096 seek=512 conv=notrunc 2>/dev/null

# Symlink, hard link and extended attributes.
ln -s Documents/readme.txt link-to-readme
ln Documents/readme.txt Documents/readme-hardlink.txt
xattr -w com.apfsrescue.small "hello extended attribute" Documents/readme.txt
BIGX="$(prng bigxattr 6000 | base64 | tr -d '\n' | head -c 8000)"
xattr -w com.apfsrescue.big "$BIGX" Media/photo.raw

# Transparently compressed files (decmpfs) via ditto.
{ for i in $(seq 1 4000); do printf 'line %05d: the quick brown fox jumps over the lazy dog\n' "$i"; done; } > "$WORK/compressible-large.txt"
printf 'small compressible text small compressible text small compressible text\n%.0s' $(seq 1 20) > "$WORK/compressible-small.txt"
ditto --hfsCompression "$WORK/compressible-large.txt" Compressed/large.txt
ditto --hfsCompression "$WORK/compressible-small.txt" Compressed/small.txt

# Files that will be deleted just before unmount (so older checkpoints may still hold them).
prng deleted1 524288 > Trash/deleted-1.bin
printf 'this file will be deleted\n' > Trash/deleted-dir/deleted-2.txt
DEL1_SHA="$(sha Trash/deleted-1.bin)"; DEL1_SIZE="$(fsize Trash/deleted-1.bin)"
DEL2_SHA="$(sha Trash/deleted-dir/deleted-2.txt)"; DEL2_SIZE="$(fsize Trash/deleted-dir/deleted-2.txt)"

echo "==> writing manifest"
MANIFEST="$WORK/$NAME.manifest"
EXCLUDE=(! -path './.fseventsd*' ! -path './.Spotlight*' ! -path './.Trashes*' ! -path './Trash/*')
{
  printf 'volume\t%s\n' "$VOLNAME"
  find . -mindepth 1 -type d "${EXCLUDE[@]}" | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r p; do
    printf 'dir\t%s\n' "$p"
  done
  find . -type f "${EXCLUDE[@]}" ! -name .metadata_never_index | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r p; do
    printf 'file\t%s\t%s\t%s\n' "$(sha "$p")" "$(fsize "$p")" "$p"
  done
  printf 'symlink\t%s\t%s\n' "$(readlink link-to-readme)" link-to-readme
  printf 'hardlink\t%s\t%s\n' Documents/readme.txt Documents/readme-hardlink.txt
  printf 'xattr\t%s\t%s\t%s\t%s\n' "$(printf 'hello extended attribute' | shasum -a 256 | cut -d' ' -f1)" 24 Documents/readme.txt com.apfsrescue.small
  printf 'xattr\t%s\t%s\t%s\t%s\n' "$(printf '%s' "$BIGX" | shasum -a 256 | cut -d' ' -f1)" "${#BIGX}" Media/photo.raw com.apfsrescue.big
  for p in Compressed/large.txt Compressed/small.txt; do
    if ls -lO "$p" | grep -q compressed; then printf 'compressed\t%s\n' "$p"; fi
  done
  printf 'sparse\t%s\n' sparse.dat
  printf 'deleted\t%s\t%s\t%s\n' "$DEL1_SHA" "$DEL1_SIZE" Trash/deleted-1.bin
  printf 'deleted\t%s\t%s\t%s\n' "$DEL2_SHA" "$DEL2_SIZE" Trash/deleted-dir/deleted-2.txt
} > "$MANIFEST"

cd "$WORK"
{
  echo "# generated $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m)"
  DEV="$(mount | awk -v m="$MNT" '$3 == m {print $1}')"
  diskutil info "$DEV" || true
  diskutil apfs list "$(diskutil info "$DEV" | awk -F': *' '/APFS Container:/ {print $2}')" || true
  ls -lO "$MNT/Compressed" || true
} > "$WORK/$NAME.info.txt" 2>&1

# Flush everything (a checkpoint that still contains the soon-deleted files), then delete
# them and unmount right away.
sync
sleep 2
cd "$MNT"
rm -rf Trash/deleted-1.bin Trash/deleted-dir
cd "$WORK"

echo "==> detaching and converting to raw image"
hdiutil detach -quiet "$MNT"
hdiutil convert -quiet "$WORK/$NAME.dmg" -format UDTO -o "$WORK/$NAME"
mv -f "$WORK/$NAME.cdr" "$OUT/$NAME.img"
mv -f "$MANIFEST" "$OUT/$NAME.manifest"
mv -f "$WORK/$NAME.info.txt" "$OUT/$NAME.info.txt"
hdiutil imageinfo "$WORK/$NAME.dmg" >> "$OUT/$NAME.info.txt" 2>&1 || true

echo "==> done"
ls -l "$OUT/$NAME.img" "$OUT/$NAME.manifest" "$OUT/$NAME.info.txt"
shasum -a 256 "$OUT/$NAME.img"
