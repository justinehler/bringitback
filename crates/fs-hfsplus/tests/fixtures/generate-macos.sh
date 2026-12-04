#!/usr/bin/env bash
# Builds a real Journaled HFS+ image with Apple's own implementation, for
# `tests/real_macos.rs`. Must run on macOS (hdiutil, ditto; no root needed).
#
#   bash generate-macos.sh [OUT_DIR]        (default /tmp/bib-hfs-real)
#
# Produces OUT_DIR/hfs-real.img (raw, no partition map) and hfs-real.manifest:
#   live <sha256> <path>       files present on the volume
#   deleted <sha256> <path>    files deleted before the image was detached
#   symlink <target> <path>
# Images are test inputs only and are never committed.
set -euo pipefail

OUT="${1:-/tmp/bib-hfs-real}"
WORK="$(mktemp -d /tmp/bib-hfs-work.XXXXXX)"
MNT="$WORK/mnt"
NAME="hfs-real"
mkdir -p "$OUT" "$MNT"

cleanup() {
  hdiutil detach -quiet -force "$MNT" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

hdiutil create -quiet -size 48m -layout NONE -fs "Journaled HFS+" -volname "RealHFS" \
  -type UDIF "$WORK/$NAME.dmg"
hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$MNT" "$WORK/$NAME.dmg"

MANIFEST="$WORK/$NAME.manifest"
: > "$MANIFEST"
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

cd "$MNT"
mkdir -p Docs/Sub Many Compressed "Gone/Inner Folder"
printf 'hello from macOS\n' > Docs/a.txt
printf 'caf\xc3\xa9\n' > "Docs/Café.txt"
head -c 300000 /dev/urandom > Docs/Sub/random.bin
for i in $(seq 1 300); do printf 'file number %d\n' "$i" > "Many/f$i.txt"; done

# Transparent compression (decmpfs; ditto writes LZVN or zlib into the resource fork,
# small files inline).
# (`yes` dies of SIGPIPE, which pipefail would report.)
yes "The quick brown fox jumps over the lazy dog." | head -c 400000 > "$WORK/big.txt" || true
yes "small compressible text" | head -c 20000 > "$WORK/small.txt" || true
ditto --hfsCompression "$WORK/big.txt" Compressed/big.txt
ditto --hfsCompression "$WORK/small.txt" Compressed/small.txt

ln -s Docs/a.txt link
ln Docs/a.txt Docs/hardlink.txt

# Interleaved appends with syncs to fragment two files.
for i in $(seq 1 48); do
  head -c 4096 /dev/urandom >> frag1.bin; sync
  head -c 4096 /dev/urandom >> frag2.bin; sync
done

# Files to delete.
head -c 50000 /dev/urandom > "Gone/Inner Folder/deleted.bin"
printf 'gone note\n' > Gone/note.txt
printf 'deleted at top level\n' > deleted_top.txt
sync
for f in "Gone/Inner Folder/deleted.bin" Gone/note.txt deleted_top.txt; do
  echo "deleted $(sha "$f") /$f" >> "$MANIFEST"
done
sleep 2
rm -rf Gone deleted_top.txt
sync

find Docs Many Compressed frag1.bin frag2.bin -type f | while IFS= read -r f; do
  echo "live $(sha "$f") /$f" >> "$MANIFEST"
done
echo "symlink Docs/a.txt /link" >> "$MANIFEST"
cd /

for _ in 1 2 3 4 5; do
  if hdiutil detach -quiet "$MNT" 2>/dev/null; then break; fi
  sleep 1
done
hdiutil detach -quiet -force "$MNT" >/dev/null 2>&1 || true
hdiutil convert -quiet "$WORK/$NAME.dmg" -format UDTO -o "$WORK/$NAME"
mv "$WORK/$NAME.cdr" "$OUT/$NAME.img"
mv "$MANIFEST" "$OUT/$NAME.manifest"
echo "wrote $OUT/$NAME.img"
