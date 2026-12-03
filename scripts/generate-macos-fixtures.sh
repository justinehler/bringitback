#!/usr/bin/env bash
# Generate small, real Apple-created APFS disk images for BringItBack tests.
#
# Must run on macOS (uses hdiutil, diskutil and ditto; no root required).
#
#   scripts/generate-macos-fixtures.sh [OUTPUT_DIR] [basic|encrypted|all]
#
# Produces in OUTPUT_DIR (default /tmp/bib-apfs-fixtures):
#   apfs-real-basic.img           raw (UDTO) GPT disk image holding one unencrypted APFS volume
#   apfs-real-basic.manifest      TSV manifest describing the expected contents
#   apfs-real-basic.info.txt      hdiutil / diskutil diagnostics captured at creation time
#   apfs-real-encrypted.img       ~24 MB raw GPT disk image holding one APFS volume with
#                                 native (FileVault, software-key) encryption
#   apfs-real-encrypted.manifest  manifest of the encrypted volume (with its test password)
#   apfs-real-encrypted.info.txt  diagnostics for the encrypted image
#
# The images are test fixtures only: never commit them. Point the integration tests at
# them with BIB_APFS_REAL_IMAGE=/path/to/apfs-real-basic.img and
# BIB_APFS_REAL_ENCRYPTED_IMAGE=/path/to/apfs-real-encrypted.img (each manifest is found
# next to its image). The encrypted image's password is a throwaway test value recorded
# in its manifest; it protects nothing.
#
# Manifest lines (tab separated):
#   volume   <name>
#   password <test password>            (encrypted image only)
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
WHAT="${2:-all}"
case "$WHAT" in
  basic|encrypted|all) ;;
  *) echo "error: unknown fixture set '$WHAT' (basic, encrypted or all)" >&2; exit 2 ;;
esac

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
WORK="$(mktemp -d "$OUT/work.XXXXXX")"
ATTACHED=()

cleanup() {
  local d
  for d in "${ATTACHED[@]+"${ATTACHED[@]}"}"; do
    hdiutil detach -force "$d" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

detach_retry() {
  local target="$1" i
  for i in 1 2 3 4 5; do
    if hdiutil detach -quiet "$target" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  hdiutil detach -quiet -force "$target"
}

# Deterministic pseudo-random bytes: AES-128-CTR keystream over zeros, keyed by a seed.
prng() { # prng <seed> <bytes>
  local key
  key="$(printf '%s' "$1" | shasum -a 256 | cut -c1-32)"
  head -c "$2" /dev/zero | openssl enc -aes-128-ctr -nosalt -K "$key" -iv 00000000000000000000000000000000
}

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fsize() { stat -f %z "$1"; }

# Writes the dir/file manifest lines for the volume mounted at the current directory.
manifest_tree() {
  local exclude=(! -path './.fseventsd*' ! -path './.Spotlight*' ! -path './.Trashes*' ! -path './Trash/*')
  find . -mindepth 1 -type d "${exclude[@]}" | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r p; do
    printf 'dir\t%s\n' "$p"
  done
  find . -type f "${exclude[@]}" ! -name .metadata_never_index | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r p; do
    printf 'file\t%s\t%s\t%s\n' "$(sha "$p")" "$(fsize "$p")" "$p"
  done
}

diagnostics() { # diagnostics <device> <mountpoint>
  echo "# generated $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m)"
  diskutil info "$1" || true
  diskutil apfs list "$(diskutil info "$1" | awk -F': *' '/APFS Container:/ {print $2}')" || true
  ls -lO "$2/Compressed" || true
}

# ---------------------------------------------------------------------------------------
# Unencrypted fixture
# ---------------------------------------------------------------------------------------
make_basic() {
  local NAME="apfs-real-basic" VOLNAME="BringItBackTest" SIZE="64m"
  local MNT="$WORK/mnt-basic"
  mkdir -p "$MNT"

  echo "==> creating $SIZE GPT disk image with APFS volume '$VOLNAME'"
  hdiutil create -quiet -size "$SIZE" -layout GPTSPUD -fs APFS -volname "$VOLNAME" -type UDIF "$WORK/$NAME.dmg"
  hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$MNT" "$WORK/$NAME.dmg"
  ATTACHED+=("$MNT")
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
  local BIGX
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
  local DEL1_SHA DEL1_SIZE DEL2_SHA DEL2_SIZE
  DEL1_SHA="$(sha Trash/deleted-1.bin)"; DEL1_SIZE="$(fsize Trash/deleted-1.bin)"
  DEL2_SHA="$(sha Trash/deleted-dir/deleted-2.txt)"; DEL2_SIZE="$(fsize Trash/deleted-dir/deleted-2.txt)"

  echo "==> writing manifest"
  local MANIFEST="$WORK/$NAME.manifest"
  {
    printf 'volume\t%s\n' "$VOLNAME"
    manifest_tree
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
  diagnostics "$(mount | awk -v m="$MNT" '$3 == m {print $1}')" "$MNT" > "$WORK/$NAME.info.txt" 2>&1

  # Flush everything (a checkpoint that still contains the soon-deleted files), then
  # delete them and unmount right away.
  sync
  sleep 2
  cd "$MNT"
  rm -rf Trash/deleted-1.bin Trash/deleted-dir
  cd "$WORK"

  echo "==> detaching and converting to raw image"
  detach_retry "$MNT"
  hdiutil convert -quiet "$WORK/$NAME.dmg" -format UDTO -o "$WORK/$NAME"
  mv -f "$WORK/$NAME.cdr" "$OUT/$NAME.img"
  mv -f "$MANIFEST" "$OUT/$NAME.manifest"
  mv -f "$WORK/$NAME.info.txt" "$OUT/$NAME.info.txt"
  hdiutil imageinfo "$WORK/$NAME.dmg" >> "$OUT/$NAME.info.txt" 2>&1 || true
  rm -f "$WORK/$NAME.dmg"
}

# ---------------------------------------------------------------------------------------
# Encrypted fixture: APFS native encryption with a password-wrapped (software) KEK, as
# created for external disks by Finder / Disk Utility. This is NOT an hdiutil-encrypted
# (UDIF AES) image: the raw image holds the real APFS keybags and encrypted metadata.
# ---------------------------------------------------------------------------------------
make_encrypted() {
  local NAME="apfs-real-encrypted" VOLNAME="BringItBackSecret" SIZE="24m"
  local PASSWORD="BringItBack-test-pw"

  echo "==> creating $SIZE GPT disk image with encrypted APFS volume '$VOLNAME'"
  hdiutil create -quiet -size "$SIZE" -layout GPTSPUD -fs APFS -volname Placeholder -type UDIF "$WORK/$NAME.dmg"
  local ATTACH WHOLE CONT VOLDEV MNT
  ATTACH="$(hdiutil attach -nobrowse -noautoopen -nomount "$WORK/$NAME.dmg" 2>/dev/null)"
  WHOLE="$(printf '%s\n' "$ATTACH" | awk '/GUID_partition_scheme/ {print $1; exit}')"
  CONT="$(printf '%s\n' "$ATTACH" | awk '/EF57347C-0000-11AA/ {print $1; exit}')"
  if [[ -z "$WHOLE" || -z "$CONT" ]]; then
    echo "error: could not identify the attached image's devices:" >&2
    printf '%s\n' "$ATTACH" >&2
    exit 1
  fi
  ATTACHED+=("$WHOLE")
  VOLDEV="${CONT}s1"
  # Recreate the volume with native encryption ("disk" user + password-wrapped KEK).
  printf '%s' "$PASSWORD" | diskutil apfs eraseVolume "$VOLDEV" -name "$VOLNAME" -stdinpassphrase >/dev/null
  MNT="$(diskutil info "$VOLDEV" | awk -F': *' '/Mount Point/ {print $2}')"
  if [[ -z "$MNT" || ! -d "$MNT" ]]; then
    echo "error: encrypted volume $VOLDEV is not mounted" >&2
    exit 1
  fi
  if ! diskutil apfs list "$CONT" | grep -q 'FileVault:.*Yes'; then
    echo "error: volume $VOLDEV is not encrypted" >&2
    exit 1
  fi
  touch "$MNT/.metadata_never_index"
  mdutil -i off "$MNT" >/dev/null 2>&1 || true

  echo "==> populating encrypted volume"
  cd "$MNT"
  mkdir -p Documents/nested/deep Media Compressed Trash
  printf 'Top secret BringItBack fixture.\nEncrypted with APFS native encryption.\n' > Documents/secret.txt
  prng enc-data 1048576 > Documents/nested/deep/data.bin
  prng enc-photo 307200 > Media/photo.raw
  for i in $(seq 1 8); do
    prng "enc-fragA$i" 32768 >> Media/fragmented.bin
    sync
    prng "enc-filler$i" 4096 > "Media/filler-$i.bin"
    sync
  done
  : > empty.txt
  ln -s Documents/secret.txt link-to-secret
  { for i in $(seq 1 3000); do printf 'secret line %05d: pack my box with five dozen liquor jugs\n' "$i"; done; } > "$WORK/enc-compressible.txt"
  ditto --hfsCompression "$WORK/enc-compressible.txt" Compressed/large.txt
  prng enc-deleted 262144 > Trash/deleted-secret.bin
  local DEL_SHA DEL_SIZE
  DEL_SHA="$(sha Trash/deleted-secret.bin)"; DEL_SIZE="$(fsize Trash/deleted-secret.bin)"

  echo "==> writing manifest"
  local MANIFEST="$WORK/$NAME.manifest"
  {
    printf 'volume\t%s\n' "$VOLNAME"
    printf 'password\t%s\n' "$PASSWORD"
    manifest_tree
    printf 'symlink\t%s\t%s\n' "$(readlink link-to-secret)" link-to-secret
    if ls -lO Compressed/large.txt | grep -q compressed; then printf 'compressed\t%s\n' Compressed/large.txt; fi
    printf 'deleted\t%s\t%s\t%s\n' "$DEL_SHA" "$DEL_SIZE" Trash/deleted-secret.bin
  } > "$MANIFEST"

  cd "$WORK"
  {
    diagnostics "$VOLDEV" "$MNT"
    diskutil apfs listUsers "$VOLDEV" || true
    diskutil apfs listCryptoUsers "$VOLDEV" || true
  } > "$WORK/$NAME.info.txt" 2>&1

  sync
  sleep 2
  rm -f "$MNT/Trash/deleted-secret.bin"

  echo "==> detaching and converting to raw image"
  diskutil unmount force "$VOLDEV" >/dev/null 2>&1 || diskutil unmount "$VOLDEV" >/dev/null 2>&1 || true
  detach_retry "$WHOLE"
  hdiutil convert -quiet "$WORK/$NAME.dmg" -format UDTO -o "$WORK/$NAME"
  mv -f "$WORK/$NAME.cdr" "$OUT/$NAME.img"
  mv -f "$MANIFEST" "$OUT/$NAME.manifest"
  mv -f "$WORK/$NAME.info.txt" "$OUT/$NAME.info.txt"
  hdiutil imageinfo "$WORK/$NAME.dmg" >> "$OUT/$NAME.info.txt" 2>&1 || true
  rm -f "$WORK/$NAME.dmg"
}

if [[ "$WHAT" == basic || "$WHAT" == all ]]; then
  make_basic
fi
if [[ "$WHAT" == encrypted || "$WHAT" == all ]]; then
  make_encrypted
fi

echo "==> done"
for n in apfs-real-basic apfs-real-encrypted; do
  if [[ -f "$OUT/$n.img" ]]; then
    ls -l "$OUT/$n.img" "$OUT/$n.manifest" "$OUT/$n.info.txt"
    shasum -a 256 "$OUT/$n.img"
  fi
done
