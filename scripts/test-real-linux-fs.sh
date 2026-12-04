#!/usr/bin/env bash
# End-to-end real Linux kernel filesystem recovery tests using `bib`.
#
# Creates real disk images, formats them with OS mkfs tools, mounts them through the
# Linux kernel (`mount -o loop`), writes files with known SHA-256 digests, deletes
# target files with `rm`, unmounts cleanly, and verifies that `bib` recovers both live
# and deleted files byte-for-byte.
#
# Requires root / passwordless sudo (available on GitHub Actions ubuntu-latest) and:
#   e2fsprogs, btrfs-progs, xfsprogs, dosfstools, exfatprogs, ntfs-3g,
#   f2fs-tools, udftools, genisoimage, cryptsetup, mdadm, lvm2, gdisk, ewf-tools
set -euo pipefail

BIB="${1:-target/release/bib}"
if [[ ! -x "$BIB" ]]; then
  echo "error: bib binary not found or not executable at '$BIB'" >&2
  exit 1
fi
BIB="$(cd "$(dirname "$BIB")" && pwd)/$(basename "$BIB")"

WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/bib-real-linux.XXXXXX")"
MOUNTED=()
VG_ACTIVE=()
CRYPT_OPEN=()
MD_ARRAYS=()
LOOP_DEVS=()

cleanup() {
  local x
  for x in "${MOUNTED[@]+"${MOUNTED[@]}"}"; do
    [[ -n "$x" ]] && sudo umount -lf "$x" >/dev/null 2>&1 || true
  done
  for x in "${VG_ACTIVE[@]+"${VG_ACTIVE[@]}"}"; do
    [[ -n "$x" ]] && sudo vgchange -an "$x" >/dev/null 2>&1 || true
  done
  for x in "${CRYPT_OPEN[@]+"${CRYPT_OPEN[@]}"}"; do
    [[ -n "$x" ]] && sudo cryptsetup close "$x" >/dev/null 2>&1 || true
  done
  for x in "${MD_ARRAYS[@]+"${MD_ARRAYS[@]}"}"; do
    [[ -n "$x" ]] && sudo mdadm --stop "$x" >/dev/null 2>&1 || true
  done
  for x in "${LOOP_DEVS[@]+"${LOOP_DEVS[@]}"}"; do
    [[ -n "$x" ]] && sudo losetup -d "$x" >/dev/null 2>&1 || true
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
  if [[ "$fs" == "ext2" || "$fs" == "xfs" || "$fs" == "f2fs" || "$fs" == "udf" ]]; then
    # ext2/XFS/F2FS/UDF may clear or reuse extent pointers on clean unmount after unlink,
    # so -m full validates both filesystem metadata recovery and exact PNG carving.
    scan_mode="full"
  fi

  echo "  Running: bib scan -m $scan_mode $img"
  "$BIB" scan -m "$scan_mode" -s "$sess" "$img"

  echo "  Running: bib recover (all + deleted-only)"
  "$BIB" recover "$sess" --full-paths -o "$out_all"
  local rc=0
  "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del" || rc=$?
  if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi

  # Verify live files
  assert_recovered_sha "$out_all" "$sha_live_txt" "$fs live text"
  assert_recovered_sha "$out_all" "$sha_live_bin" "$fs live binary"

  # Verify deleted files
  assert_recovered_sha "$out_del" "$sha_del_png" "$fs deleted PNG"
  if [[ "$fs" != "ext2" && "$fs" != "xfs" && "$fs" != "f2fs" && "$fs" != "udf" ]]; then
    # Modern Linux kernels zero ext2 i_block on unlink (no journal) and clear XFS/F2FS
    # inode extents on clean unmount, so arbitrary binary recovery requires carving.
    assert_recovered_sha "$out_del" "$sha_del_large" "$fs deleted 160 KiB binary"
    assert_recovered_sha "$out_del" "$sha_del_small" "$fs deleted small text"
  fi
}

run_iso9660_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real ISO 9660 (Joliet + Rock Ridge) recovery"
  echo "================================================================"
  local src="$WORK/iso-src"
  local img="$WORK/images/disc.iso"
  local sess="$WORK/sessions/iso.bibscan"
  local out="$WORK/recovered/iso"
  mkdir -p "$src/Documents/Notes" "$src/Media" "$WORK/images" "$WORK/sessions" "$out"

  local txt="$src/Documents/Notes/Long Mixed-Case Report (2026).txt"
  local bin="$src/Media/iso-payload.bin"
  printf 'BringItBack real ISO 9660 + Joliet + Rock Ridge test.\n' > "$txt"
  make_payload "iso9660-live" 131072 "$bin"
  local sha_txt sha_bin
  sha_txt="$(sha256_file "$txt")"
  sha_bin="$(sha256_file "$bin")"

  genisoimage -quiet -R -J -V "BIB_ISO" -o "$img" "$src"

  "$BIB" inspect "$img"
  "$BIB" scan -m fast -s "$sess" "$img"
  "$BIB" recover "$sess" --full-paths -o "$out"
  assert_recovered_sha "$out" "$sha_txt" "ISO9660 long mixed-case text"
  assert_recovered_sha "$out" "$sha_bin" "ISO9660 128 KiB binary"
}

run_luks_case() { # run_luks_case <1|2>
  local ver="$1"
  echo ""
  echo "================================================================"
  echo "==> Testing real cryptsetup LUKS${ver} + ext4 recovery"
  echo "================================================================"
  local img="$WORK/images/luks${ver}.img"
  local pwfile="$WORK/luks${ver}.pw"
  local mapper="bib_luks${ver}_$$"
  local mnt="$WORK/mnt-luks${ver}"
  local sess="$WORK/sessions/luks${ver}.bibscan"
  local out_all="$WORK/recovered/luks${ver}-all"
  local out_del="$WORK/recovered/luks${ver}-del"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt" "$out_all" "$out_del"

  # No trailing newline so cryptsetup --key-file and bib --password-file read identical bytes.
  printf '%s' "bringitback-luks${ver}-secret-2026" > "$pwfile"
  truncate -s 48M "$img"

  if [[ "$ver" == "2" ]]; then
    # Real LUKS2 Argon2id (bounded memory so CI stays fast)
    sudo cryptsetup luksFormat --batch-mode --type luks2 \
      --pbkdf argon2id --pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 100 \
      --label "BIB_LUKS2" --key-file "$pwfile" "$img"
  else
    sudo cryptsetup luksFormat --batch-mode --type luks1 \
      --iter-time 100 --key-file "$pwfile" "$img"
  fi

  sudo cryptsetup open --key-file "$pwfile" "$img" "$mapper"
  CRYPT_OPEN+=("$mapper")

  sudo mkfs.ext4 -q -F -L "BIB_LUKS${ver}_FS" "/dev/mapper/$mapper" >/dev/null
  sudo mount "/dev/mapper/$mapper" "$mnt"
  MOUNTED+=("$mnt")

  local live_txt="$WORK/luks${ver}-live.txt"
  local del_bin="$WORK/luks${ver}-del.bin"
  printf 'Inside real cryptsetup LUKS%s ext4 volume.\n' "$ver" > "$live_txt"
  make_payload "luks${ver}-del" 131072 "$del_bin"
  local sha_live sha_del
  sha_live="$(sha256_file "$live_txt")"
  sha_del="$(sha256_file "$del_bin")"

  sudo mkdir -p "$mnt/Secrets"
  sudo cp "$live_txt" "$mnt/Secrets/live.txt"
  sudo cp "$del_bin" "$mnt/Secrets/deleted.bin"
  sync
  sudo rm -f "$mnt/Secrets/deleted.bin"
  sync

  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")
  sudo cryptsetup close "$mapper"
  CRYPT_OPEN=("${CRYPT_OPEN[@]/$mapper}")

  "$BIB" unlock --password-file "$pwfile" "$img"
  "$BIB" scan -m deep --password-file "$pwfile" -s "$sess" "$img"
  "$BIB" recover "$sess" --password-file "$pwfile" --full-paths -o "$out_all"
  "$BIB" recover "$sess" --password-file "$pwfile" --deleted-only --full-paths -o "$out_del"
  assert_recovered_sha "$out_all" "$sha_live" "LUKS${ver} live text"
  assert_recovered_sha "$out_del" "$sha_del" "LUKS${ver} deleted 128 KiB binary"
}

run_mdadm_raid5_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real mdadm RAID 5 (complete + degraded parity rebuild)"
  echo "================================================================"
  local d0="$WORK/images/raid5-d0.img"
  local d1="$WORK/images/raid5-d1.img"
  local d2="$WORK/images/raid5-d2.img"
  local md="/dev/md126"
  local mnt="$WORK/mnt-raid5"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt"

  truncate -s 32M "$d0" "$d1" "$d2"
  local lo0 lo1 lo2
  lo0="$(sudo losetup -f --show "$d0")"; LOOP_DEVS+=("$lo0")
  lo1="$(sudo losetup -f --show "$d1")"; LOOP_DEVS+=("$lo1")
  lo2="$(sudo losetup -f --show "$d2")"; LOOP_DEVS+=("$lo2")

  sudo mdadm --create "$md" --level=5 --raid-devices=3 --metadata=1.2 --chunk=64 \
    --assume-clean --run "$lo0" "$lo1" "$lo2" >/dev/null 2>&1
  MD_ARRAYS+=("$md")

  sudo mkfs.ext4 -q -F -L BIB_RAID5 "$md" >/dev/null
  sudo mount "$md" "$mnt"
  MOUNTED+=("$mnt")

  local live_bin="$WORK/raid5-live.bin"
  local del_bin="$WORK/raid5-del.bin"
  make_payload "raid5-live" 196608 "$live_bin"
  make_payload "raid5-del" 163840 "$del_bin"
  local sha_live sha_del
  sha_live="$(sha256_file "$live_bin")"
  sha_del="$(sha256_file "$del_bin")"

  sudo mkdir -p "$mnt/ArrayData"
  sudo cp "$live_bin" "$mnt/ArrayData/live-192k.bin"
  sudo cp "$del_bin" "$mnt/ArrayData/deleted-160k.bin"
  sync
  sudo rm -f "$mnt/ArrayData/deleted-160k.bin"
  sync

  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")
  sudo mdadm --stop "$md" >/dev/null
  MD_ARRAYS=("${MD_ARRAYS[@]/$md}")
  sudo losetup -d "$lo0" "$lo1" "$lo2"
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo0}")
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo1}")
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo2}")

  # 1. Probe & assemble complete 3-disk array
  "$BIB" raid probe "$d0" "$d1" "$d2"
  local img_full="$WORK/images/raid5-assembled-full.img"
  local sess_full="$WORK/sessions/raid5-full.bibscan"
  local out_full_all="$WORK/recovered/raid5-full-all"
  local out_full_del="$WORK/recovered/raid5-full-del"
  mkdir -p "$out_full_all" "$out_full_del"
  "$BIB" raid assemble "$d0" "$d1" "$d2" -o "$img_full" --overwrite --allow-same-device
  "$BIB" scan -m deep -s "$sess_full" "$img_full"
  "$BIB" recover "$sess_full" --full-paths -o "$out_full_all"
  "$BIB" recover "$sess_full" --deleted-only --full-paths -o "$out_full_del"
  assert_recovered_sha "$out_full_all" "$sha_live" "mdadm RAID5 complete live 192 KiB"
  assert_recovered_sha "$out_full_del" "$sha_del" "mdadm RAID5 complete deleted 160 KiB"

  # 2. Degraded 2-of-3 parity rebuild (d1 missing!)
  "$BIB" raid probe "$d0" "$d2"
  local img_deg="$WORK/images/raid5-assembled-degraded.img"
  local sess_deg="$WORK/sessions/raid5-deg.bibscan"
  local out_deg_all="$WORK/recovered/raid5-deg-all"
  local out_deg_del="$WORK/recovered/raid5-deg-del"
  mkdir -p "$out_deg_all" "$out_deg_del"
  "$BIB" raid assemble "$d0" "$d2" -o "$img_deg" --overwrite --allow-same-device
  "$BIB" scan -m deep -s "$sess_deg" "$img_deg"
  "$BIB" recover "$sess_deg" --full-paths -o "$out_deg_all"
  "$BIB" recover "$sess_deg" --deleted-only --full-paths -o "$out_deg_del"
  assert_recovered_sha "$out_deg_all" "$sha_live" "mdadm RAID5 DEGRADED live 192 KiB"
  assert_recovered_sha "$out_deg_del" "$sha_del" "mdadm RAID5 DEGRADED deleted 160 KiB"
}

run_lvm2_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real Linux LVM2 PV/VG/LV recovery"
  echo "================================================================"
  local img="$WORK/images/lvm2.img"
  local vg="bib_test_vg_$$"
  local mnt="$WORK/mnt-lvm2"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt"

  truncate -s 64M "$img"
  local lo
  lo="$(sudo losetup -f --show "$img")"; LOOP_DEVS+=("$lo")

  sudo pvcreate -ff -y -q "$lo" >/dev/null
  sudo vgcreate -q "$vg" "$lo" >/dev/null
  VG_ACTIVE+=("$vg")
  sudo lvcreate -y -q -L 40M -n data_lv "$vg" >/dev/null

  sudo mkfs.ext4 -q -F -L BIB_LVM2 "/dev/$vg/data_lv" >/dev/null
  sudo mount "/dev/$vg/data_lv" "$mnt"
  MOUNTED+=("$mnt")

  local live_txt="$WORK/lvm2-live.txt"
  local del_bin="$WORK/lvm2-del.bin"
  printf 'Inside real Linux LVM2 logical volume.\n' > "$live_txt"
  make_payload "lvm2-del" 131072 "$del_bin"
  local sha_live sha_del
  sha_live="$(sha256_file "$live_txt")"
  sha_del="$(sha256_file "$del_bin")"

  sudo cp "$live_txt" "$mnt/lvm-live.txt"
  sudo cp "$del_bin" "$mnt/lvm-deleted.bin"
  sync
  sudo rm -f "$mnt/lvm-deleted.bin"
  sync

  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")
  sudo vgchange -an -q "$vg" >/dev/null
  VG_ACTIVE=("${VG_ACTIVE[@]/$vg}")
  sudo losetup -d "$lo"
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo}")

  "$BIB" raid probe "$img"
  local out_img="$WORK/images/lvm2-lv.img"
  local sess="$WORK/sessions/lvm2.bibscan"
  local out_all="$WORK/recovered/lvm2-all"
  local out_del="$WORK/recovered/lvm2-del"
  mkdir -p "$out_all" "$out_del"
  "$BIB" raid assemble "$img" -o "$out_img" --overwrite --allow-same-device
  "$BIB" scan -m deep -s "$sess" "$out_img"
  "$BIB" recover "$sess" --full-paths -o "$out_all"
  "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"
  assert_recovered_sha "$out_all" "$sha_live" "LVM2 live text"
  assert_recovered_sha "$out_del" "$sha_del" "LVM2 deleted 128 KiB binary"
}

run_lost_partition_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real GPT deleted partition discovery (bib partitions)"
  echo "================================================================"
  local img="$WORK/images/lost-gpt.img"
  local mnt="$WORK/mnt-lost"
  mkdir -p "$WORK/images" "$mnt"

  truncate -s 96M "$img"
  sgdisk -Z -n 1:2048:+32M -t 1:0700 -n 2:67584:+40M -t 2:8300 "$img" >/dev/null
  local lo
  lo="$(sudo losetup -f -P --show "$img")"; LOOP_DEVS+=("$lo")
  sudo mkfs.fat -F 32 -n "KEEPFAT" "${lo}p1" >/dev/null
  sudo mkfs.ext4 -q -F -L "LOSTEXT4" "${lo}p2" >/dev/null
  sudo mount "${lo}p2" "$mnt"
  MOUNTED+=("$mnt")
  printf 'File inside deleted GPT partition.\n' | sudo tee "$mnt/hello.txt" >/dev/null
  sync
  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")
  sudo losetup -d "$lo"
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo}")

  # Delete partition 2 from the GPT table
  sgdisk -d 2 "$img" >/dev/null

  local json
  json="$("$BIB" partitions --json "$img")"
  python3 - "$json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
found = data.get("partitions", data) if isinstance(data, dict) else data
expected_offset = 67584 * 512
matches = [p for p in found if p.get("offset_bytes", p.get("offset")) == expected_offset]
if not matches:
    print("FAIL [GPT lost partition]: expected offset", expected_offset, "not found in:", json.dumps(data, indent=2), file=sys.stderr)
    sys.exit(1)
print(f"  OK [GPT lost partition]: found {matches[0].get('kind', matches[0].get('filesystem'))} at offset {expected_offset} (label={matches[0].get('label')})")
PY
}

run_e01_forensic_case() {
  echo ""
  echo "================================================================"
  echo "==> Testing real ewfacquire multi-segment E01 forensic image"
  echo "================================================================"
  local raw="$WORK/images/e01-src.img"
  local mnt="$WORK/mnt-e01"
  local e01_prefix="$WORK/images/evidence"
  local sess="$WORK/sessions/e01.bibscan"
  local out_all="$WORK/recovered/e01-all"
  local out_del="$WORK/recovered/e01-del"
  mkdir -p "$WORK/images" "$WORK/sessions" "$mnt" "$out_all" "$out_del"

  truncate -s 32M "$raw"
  mkfs.ext4 -q -F -L BIB_E01 "$raw" >/dev/null
  sudo mount -o loop "$raw" "$mnt"
  MOUNTED+=("$mnt")

  local live_txt="$WORK/e01-live.txt"
  local del_bin="$WORK/e01-del.bin"
  printf 'Inside real ewfacquire E01 forensic image.\n' > "$live_txt"
  make_payload "e01-del" 131072 "$del_bin"
  local sha_live sha_del
  sha_live="$(sha256_file "$live_txt")"
  sha_del="$(sha256_file "$del_bin")"

  sudo cp "$live_txt" "$mnt/evidence-live.txt"
  sudo cp "$del_bin" "$mnt/evidence-deleted.bin"
  sync
  sudo rm -f "$mnt/evidence-deleted.bin"
  sync
  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")

  ewfacquire -q -u -t "$e01_prefix" -c fast -S 16M "$raw" >/dev/null
  ls -lh "${e01_prefix}".E*

  "$BIB" inspect "${e01_prefix}.E01"
  "$BIB" scan -m deep -s "$sess" "${e01_prefix}.E01"
  "$BIB" recover "$sess" --full-paths -o "$out_all"
  "$BIB" recover "$sess" --deleted-only --full-paths -o "$out_del"
  assert_recovered_sha "$out_all" "$sha_live" "E01 forensic live text"
  assert_recovered_sha "$out_del" "$sha_del" "E01 forensic deleted 128 KiB binary"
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

run_fs_case "ext4"  "32"  "mkfs.ext4 -q -F -L BIB_EXT4"                                  ""
run_fs_case "ext3"  "32"  "mkfs.ext3 -q -F -L BIB_EXT3"                                  ""
run_fs_case "ext2"  "32"  "mkfs.ext2 -q -F -L BIB_EXT2"                                  ""
run_fs_case "btrfs" "160" "mkfs.btrfs -q -f -L BIB_BTRFS"                                ""
run_fs_case "xfs"   "320" "mkfs.xfs -q -f -L BIB_XFS"                                    ""
run_fs_case "f2fs"  "128" "mkfs.f2fs -f -q -l BIB_F2FS"                                  "nodiscard"
run_fs_case "udf"   "64"  "mkudffs --media-type=hd --blocksize=2048 --lvid=BIB_UDF --vid=BIB_UDF" ""
run_fs_case "fat32" "64"  "mkfs.fat -F 32 -n BIBFAT32"                                   ""
run_fs_case "exfat" "32"  "mkfs.exfat -q -L BIBEXFAT"                                    ""
run_fs_case "ntfs"  "32"  "mkfs.ntfs -q -F -f -L BIB_NTFS"                               "rw"
run_iso9660_case
run_quick_format_carve_case
run_luks_case "1"
run_luks_case "2"
run_mdadm_raid5_case
run_lvm2_case
run_lost_partition_case
run_e01_forensic_case

echo ""
echo "ALL REAL LINUX KERNEL FILESYSTEM, RAID, LVM, LUKS & E01 RECOVERY TESTS PASSED!"
