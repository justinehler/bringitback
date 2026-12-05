#!/usr/bin/env bash
# Multi-GB real Linux kernel filesystem, RAID, LUKS2, and E01 stress & scale suite for `bib`.
#
# Designed to run either a single matrix scenario (for parallel GitHub Actions jobs) or all
# scenarios sequentially. Produces Markdown scorecard rows on stdout and $GITHUB_STEP_SUMMARY,
# failing loudly on SHA-256 recovery regressions or throughput cliffs.
#
# Usage:
#   bash scripts/stress-linux.sh --bib target/release/bib --scenario linux-ext4-fragmented --scale standard
#
# Scenarios:
#   linux-ext4-fragmented
#   linux-btrfs-snapshots
#   linux-xfs-f2fs
#   linux-ntfs-exfat-fat32
#   linux-crypto-raid-e01
#   all
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="$SCRIPT_DIR/stress_gen.py"

BIB="target/release/bib"
SCENARIO="all"
SCALE="standard"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bib) BIB="$2"; shift 2 ;;
    --scenario) SCENARIO="$2"; shift 2 ;;
    --scale) SCALE="$2"; shift 2 ;;
    *) echo "error: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

if [[ ! -x "$BIB" ]]; then
  echo "error: bib binary not found or not executable at '$BIB'" >&2
  exit 1
fi
BIB="$(cd "$(dirname "$BIB")" && pwd)/$(basename "$BIB")"

case "$SCALE" in
  standard|extreme) ;;
  *) echo "error: --scale must be standard or extreme (got '$SCALE')" >&2; exit 2 ;;
esac

WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/bib-stress-linux.XXXXXX")"
MOUNTED=()
CRYPT_OPEN=()
MD_ARRAYS=()
LOOP_DEVS=()

cleanup() {
  local x
  for x in "${MOUNTED[@]+"${MOUNTED[@]}"}"; do
    [[ -n "$x" ]] && sudo umount -lf "$x" >/dev/null 2>&1 || true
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

now_secs() {
  python3 -c 'import time; print(f"{time.monotonic():.6f}")'
}

elapsed_secs() {
  python3 -c "print(f'{max(0.001, float($2) - float($1)):.4f}')"
}

unmount_clean() {
  local mnt="$1"
  sync
  sudo umount "$mnt"
  MOUNTED=("${MOUNTED[@]/$mnt}")
}

# Run bib scan + recover + stress_gen.py verification & scorecard emission.
# Args: <label> <img> <scan_mode> <manifest> <verify_mode> <min_mb_s> <min_live_pct> <min_del_pct> <min_sent_pct> [extra_bib_args...]
scan_recover_verify() {
  local label="$1" img="$2" scan_mode="$3" manifest="$4" verify_mode="$5"
  local min_mb_s="$6" min_live="$7" min_del="$8" min_sent="$9"
  shift 9
  local extra_args=("$@")

  local slug
  slug="$(printf '%s-%s' "$label" "$scan_mode" | tr ' /' '__' | tr -cd 'A-Za-z0-9._-')"
  local sess="$WORK/sessions/${slug}.bibscan"
  local scan_json="$WORK/sessions/${slug}.scan.json"
  local out_all="$WORK/recovered/${slug}-all"
  local out_del="$WORK/recovered/${slug}-del"
  mkdir -p "$WORK/sessions" "$out_all" "$out_del"

  echo "  -> [$label] bib scan -m $scan_mode (scale=$SCALE)"
  local t0 t1 wall
  t0="$(now_secs)"
  "$BIB" scan -m "$scan_mode" -s "$sess" --new --json "${extra_args[@]}" "$img" > "$scan_json"
  t1="$(now_secs)"
  wall="$(elapsed_secs "$t0" "$t1")"

  local rec_dirs=()
  if [[ "$verify_mode" == "carved-only" || "$verify_mode" == "deleted-only" ]]; then
    local rc=0
    "$BIB" recover "$sess" --deleted-only --full-paths --allow-same-device "${extra_args[@]}" -o "$out_del" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_del")
  elif [[ "$verify_mode" == "live-only" ]]; then
    local rc=0
    "$BIB" recover "$sess" --full-paths --allow-same-device "${extra_args[@]}" -o "$out_all" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_all")
  else
    local rc=0
    "$BIB" recover "$sess" --full-paths --allow-same-device "${extra_args[@]}" -o "$out_all" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rc=0
    "$BIB" recover "$sess" --deleted-only --full-paths --allow-same-device "${extra_args[@]}" -o "$out_del" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_all" "$out_del")
  fi

  local img_size_args=(--image-path "$img")
  if [[ -n "${IMAGE_BYTES_OVERRIDE:-}" ]]; then
    img_size_args=(--image-bytes "$IMAGE_BYTES_OVERRIDE")
  fi

  python3 "$GEN" \
    --verify-recovery "${rec_dirs[@]}" \
    --manifest "$manifest" \
    --mode "$verify_mode" \
    --scenario "$label" \
    "${img_size_args[@]}" \
    --scan-mode "$scan_mode" \
    --wall-secs "$wall" \
    --scan-json "$scan_json" \
    --min-mb-s "$min_mb_s" \
    --min-live-pct "$min_live" \
    --min-deleted-pct "$min_del" \
    --min-sentinel-pct "$min_sent"

  # Free recovered files promptly to keep runner disk usage low on multi-GB images
  rm -rf "$out_all" "$out_del"
}

# Test mid-scan interruption + automatic session resume (running `bib scan` with the same `-s`).
test_scan_resume() { # test_scan_resume <label> <img> <manifest>
  local label="$1" img="$2" manifest="$3"
  local sess="$WORK/sessions/resume-${label}.bibscan"
  local scan_json="$WORK/sessions/resume-${label}.scan.json"
  local out_dir="$WORK/recovered/resume-${label}"
  mkdir -p "$WORK/sessions" "$out_dir"

  echo "  -> [$label] Testing mid-scan stop + session resume"
  "$BIB" scan -m full -s "$sess" --new "$img" >/dev/null 2>&1 &
  local pid=$!
  sleep 0.6
  if kill -0 "$pid" 2>/dev/null; then
    kill -INT "$pid" 2>/dev/null || true
  fi
  wait "$pid" || true

  local t0 t1 wall
  t0="$(now_secs)"
  # Resume by invoking bib scan on the same session without --new
  "$BIB" scan -m full -s "$sess" --json "$img" > "$scan_json"
  t1="$(now_secs)"
  wall="$(elapsed_secs "$t0" "$t1")"

  local rc=0
  "$BIB" recover "$sess" --full-paths --allow-same-device -o "$out_dir" >/dev/null || rc=$?
  if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi

  python3 "$GEN" \
    --verify-recovery "$out_dir" \
    --manifest "$manifest" \
    --mode live-only \
    --scenario "${label}-resume" \
    --image-path "$img" \
    --scan-mode "full(resume)" \
    --wall-secs "$wall" \
    --scan-json "$scan_json" \
    --min-mb-s 10.0 \
    --min-live-pct 95.0 \
    --min-sentinel-pct 0.0

  rm -rf "$out_dir"
}

# ---------------------------------------------------------------------------
# Scenario 1: linux-ext4-fragmented (2 GB / 4 GB ext4 + 512 MB ext4 bigalloc)
# ---------------------------------------------------------------------------
scenario_ext4_fragmented() {
  local size_mb=2048 count=10000 large_mb=64
  if [[ "$SCALE" == "extreme" ]]; then
    size_mb=4096 count=25000 large_mb=128
  fi

  echo ""
  echo "================================================================"
  echo "==> [linux-ext4-fragmented] ext4 ${size_mb} MiB (${count} files) + bigalloc 512 MiB"
  echo "================================================================"

  local img="$WORK/images/ext4-frag.img"
  local mnt="$WORK/mnt-ext4-frag"
  local manifest="$WORK/manifests/ext4-frag.json"
  mkdir -p "$WORK/images" "$WORK/manifests" "$mnt"

  truncate -s "${size_mb}M" "$img"
  mkfs.ext4 -q -F -L BIB_EXT4_STRESS "$img" >/dev/null
  sudo mount -o loop "$img" "$mnt"
  MOUNTED+=("$mnt")
  sudo chmod 777 "$mnt"

  python3 "$GEN" \
    --target "$mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 5 \
    --large-mb "$large_mb" \
    --out-manifest "$manifest"

  unmount_clean "$mnt"

  "$BIB" inspect "$img" >/dev/null
  scan_recover_verify "linux-ext4-frag" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-ext4-frag" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 15.0 60.0
  test_scan_resume "linux-ext4-frag" "$img" "$manifest"
  rm -f "$img"

  # 512 MB ext4 bigalloc
  local ba_img="$WORK/images/ext4-bigalloc.img"
  local ba_mnt="$WORK/mnt-ext4-ba"
  local ba_manifest="$WORK/manifests/ext4-ba.json"
  mkdir -p "$ba_mnt"

  truncate -s 512M "$ba_img"
  mkfs.ext4 -q -F -O bigalloc -C 16384 -L BIB_BIGALLOC "$ba_img" >/dev/null
  sudo mount -o loop "$ba_img" "$ba_mnt"
  MOUNTED+=("$ba_mnt")
  sudo chmod 777 "$ba_mnt"

  python3 "$GEN" \
    --target "$ba_mnt" \
    --profile mixed-fragmented \
    --count 3000 \
    --rounds 4 \
    --large-mb 24 \
    --out-manifest "$ba_manifest"

  unmount_clean "$ba_mnt"

  "$BIB" inspect "$ba_img" >/dev/null
  scan_recover_verify "linux-ext4-bigalloc" "$ba_img" "fast" "$ba_manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-ext4-bigalloc" "$ba_img" "deep" "$ba_manifest" "live-and-deleted" 20.0 95.0 10.0 50.0
  rm -f "$ba_img"
}

# ---------------------------------------------------------------------------
# Scenario 2: linux-btrfs-snapshots (2 GB / 4 GB Btrfs + 6 snapshot rounds)
# ---------------------------------------------------------------------------
scenario_btrfs_snapshots() {
  local size_mb=2048 count=6000 large_mb=48
  if [[ "$SCALE" == "extreme" ]]; then
    size_mb=4096 count=15000 large_mb=96
  fi

  echo ""
  echo "================================================================"
  echo "==> [linux-btrfs-snapshots] Btrfs ${size_mb} MiB (${count} files, 6 snapshots)"
  echo "================================================================"

  local img="$WORK/images/btrfs-snaps.img"
  local mnt="$WORK/mnt-btrfs"
  local manifest="$WORK/manifests/btrfs.json"
  mkdir -p "$WORK/images" "$WORK/manifests" "$mnt"

  truncate -s "${size_mb}M" "$img"
  mkfs.btrfs -q -f -L BIB_BTRFS_SNAP "$img" >/dev/null
  sudo mount -o loop "$img" "$mnt"
  MOUNTED+=("$mnt")
  sudo btrfs subvolume create "$mnt/active" >/dev/null
  sudo chmod 777 "$mnt/active"

  python3 "$GEN" \
    --target "$mnt/active" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 6 \
    --large-mb "$large_mb" \
    --between-rounds-cmd "sudo btrfs filesystem sync '$mnt' && sudo btrfs subvolume snapshot -r '$mnt/active' '$mnt/snap-r{round}'" \
    --out-manifest "$manifest"

  sudo btrfs filesystem sync "$mnt" >/dev/null 2>&1 || sync
  unmount_clean "$mnt"

  "$BIB" inspect "$img" >/dev/null
  scan_recover_verify "linux-btrfs-snaps" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-btrfs-snaps" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 30.0 60.0
  rm -f "$img"
}

# ---------------------------------------------------------------------------
# Scenario 3: linux-xfs-f2fs (1.5 GB XFS + 1.5 GB F2FS nodiscard)
# ---------------------------------------------------------------------------
scenario_xfs_f2fs() {
  local size_mb=1536 xfs_count=6000 f2fs_count=5000 large_mb=48
  if [[ "$SCALE" == "extreme" ]]; then
    size_mb=3072 xfs_count=12000 f2fs_count=10000 large_mb=96
  fi

  echo ""
  echo "================================================================"
  echo "==> [linux-xfs-f2fs] XFS ${size_mb} MiB + F2FS ${size_mb} MiB"
  echo "================================================================"

  # XFS
  local xfs_img="$WORK/images/xfs.img"
  local xfs_mnt="$WORK/mnt-xfs"
  local xfs_manifest="$WORK/manifests/xfs.json"
  mkdir -p "$WORK/images" "$WORK/manifests" "$xfs_mnt"

  truncate -s "${size_mb}M" "$xfs_img"
  mkfs.xfs -q -f -L BIB_XFS_STR "$xfs_img" >/dev/null
  sudo mount -o loop "$xfs_img" "$xfs_mnt"
  MOUNTED+=("$xfs_mnt")
  sudo chmod 777 "$xfs_mnt"

  python3 "$GEN" \
    --target "$xfs_mnt" \
    --profile mixed-fragmented \
    --count "$xfs_count" \
    --rounds 4 \
    --large-mb "$large_mb" \
    --out-manifest "$xfs_manifest"

  unmount_clean "$xfs_mnt"

  "$BIB" inspect "$xfs_img" >/dev/null
  scan_recover_verify "linux-xfs" "$xfs_img" "fast" "$xfs_manifest" "live-only" 20.0 95.0 0.0 0.0
  # XFS clears inode extents on clean unmount after unlink; -m full validates live + carved sentinels
  scan_recover_verify "linux-xfs" "$xfs_img" "full" "$xfs_manifest" "live-and-deleted" 10.0 95.0 0.0 60.0
  rm -f "$xfs_img"

  # F2FS (nodiscard)
  local f2fs_img="$WORK/images/f2fs.img"
  local f2fs_mnt="$WORK/mnt-f2fs"
  local f2fs_manifest="$WORK/manifests/f2fs.json"
  mkdir -p "$f2fs_mnt"

  truncate -s "${size_mb}M" "$f2fs_img"
  mkfs.f2fs -f -q -l BIB_F2FS_STRESS "$f2fs_img" >/dev/null
  sudo mount -o loop,nodiscard "$f2fs_img" "$f2fs_mnt"
  MOUNTED+=("$f2fs_mnt")
  sudo chmod 777 "$f2fs_mnt"

  python3 "$GEN" \
    --target "$f2fs_mnt" \
    --profile mixed-fragmented \
    --count "$f2fs_count" \
    --rounds 4 \
    --large-mb "$large_mb" \
    --out-manifest "$f2fs_manifest"

  unmount_clean "$f2fs_mnt"

  "$BIB" inspect "$f2fs_img" >/dev/null
  scan_recover_verify "linux-f2fs" "$f2fs_img" "fast" "$f2fs_manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-f2fs" "$f2fs_img" "full" "$f2fs_manifest" "live-and-deleted" 10.0 95.0 0.0 60.0
  rm -f "$f2fs_img"
}

# ---------------------------------------------------------------------------
# Scenario 4: linux-ntfs-exfat-fat32 (1.5 GB NTFS + 1 GB exFAT + 1 GB FAT32 + quick-format carve)
# ---------------------------------------------------------------------------
scenario_ntfs_exfat_fat32() {
  local ntfs_mb=1536 fat_mb=1024 count=4000 large_mb=32
  if [[ "$SCALE" == "extreme" ]]; then
    ntfs_mb=3072 fat_mb=2048 count=8000 large_mb=64
  fi

  echo ""
  echo "================================================================"
  echo "==> [linux-ntfs-exfat-fat32] NTFS ${ntfs_mb} MiB + exFAT ${fat_mb} MiB + FAT32 ${fat_mb} MiB"
  echo "================================================================"

  mkdir -p "$WORK/images" "$WORK/manifests"

  # NTFS
  local ntfs_img="$WORK/images/ntfs.img"
  local ntfs_mnt="$WORK/mnt-ntfs"
  local ntfs_manifest="$WORK/manifests/ntfs.json"
  mkdir -p "$ntfs_mnt"
  truncate -s "${ntfs_mb}M" "$ntfs_img"
  mkfs.ntfs -q -F -f -L BIB_NTFS "$ntfs_img" >/dev/null
  sudo mount -o loop,rw "$ntfs_img" "$ntfs_mnt"
  MOUNTED+=("$ntfs_mnt")
  sudo chmod 777 "$ntfs_mnt" || true
  python3 "$GEN" \
    --target "$ntfs_mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 4 \
    --large-mb "$large_mb" \
    --out-manifest "$ntfs_manifest"
  unmount_clean "$ntfs_mnt"
  "$BIB" inspect "$ntfs_img" >/dev/null
  scan_recover_verify "linux-ntfs" "$ntfs_img" "fast" "$ntfs_manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-ntfs" "$ntfs_img" "deep" "$ntfs_manifest" "live-and-deleted" 20.0 95.0 20.0 60.0
  rm -f "$ntfs_img"

  # exFAT
  local exfat_img="$WORK/images/exfat.img"
  local exfat_mnt="$WORK/mnt-exfat"
  local exfat_manifest="$WORK/manifests/exfat.json"
  mkdir -p "$exfat_mnt"
  truncate -s "${fat_mb}M" "$exfat_img"
  mkfs.exfat -q -L BIBEXFAT "$exfat_img" >/dev/null
  sudo mount -o "loop,uid=$(id -u),gid=$(id -g)" "$exfat_img" "$exfat_mnt"
  MOUNTED+=("$exfat_mnt")
  python3 "$GEN" \
    --target "$exfat_mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 4 \
    --large-mb "$large_mb" \
    --out-manifest "$exfat_manifest"
  unmount_clean "$exfat_mnt"
  "$BIB" inspect "$exfat_img" >/dev/null
  scan_recover_verify "linux-exfat" "$exfat_img" "fast" "$exfat_manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-exfat" "$exfat_img" "deep" "$exfat_manifest" "live-and-deleted" 20.0 95.0 20.0 60.0
  rm -f "$exfat_img"

  # FAT32 + quick-format raw carve
  local fat_img="$WORK/images/fat32.img"
  local fat_mnt="$WORK/mnt-fat32"
  local fat_manifest="$WORK/manifests/fat32.json"
  mkdir -p "$fat_mnt"
  truncate -s "${fat_mb}M" "$fat_img"
  mkfs.fat -F 32 -n BIBFAT32 "$fat_img" >/dev/null
  sudo mount -o "loop,uid=$(id -u),gid=$(id -g)" "$fat_img" "$fat_mnt"
  MOUNTED+=("$fat_mnt")
  python3 "$GEN" \
    --target "$fat_mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 4 \
    --large-mb "$large_mb" \
    --out-manifest "$fat_manifest"
  unmount_clean "$fat_mnt"
  "$BIB" inspect "$fat_img" >/dev/null
  scan_recover_verify "linux-fat32" "$fat_img" "fast" "$fat_manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "linux-fat32" "$fat_img" "deep" "$fat_manifest" "live-and-deleted" 20.0 95.0 20.0 60.0

  # Quick-format FAT32 and verify raw signature carving of JPEG/PNG/PDF/ZIP sentinels
  echo "  -> Quick-formatting FAT32 image for raw carve verification"
  mkfs.fat -F 32 -n NEWEMPTY "$fat_img" >/dev/null
  scan_recover_verify "linux-fat32-qf-carve" "$fat_img" "full" "$fat_manifest" "carved-only" 10.0 0.0 0.0 70.0
  rm -f "$fat_img"
}

# ---------------------------------------------------------------------------
# Scenario 5: linux-crypto-raid-e01 (LUKS2 4K + degraded RAID 5 + multi-segment E01)
# ---------------------------------------------------------------------------
scenario_crypto_raid_e01() {
  local luks_mb=1024 raid_disk_mb=512 e01_mb=512 count=3000 e01_count=2000
  if [[ "$SCALE" == "extreme" ]]; then
    luks_mb=2048 raid_disk_mb=1024 e01_mb=1024 count=6000 e01_count=4000
  fi

  echo ""
  echo "================================================================"
  echo "==> [linux-crypto-raid-e01] LUKS2 (${luks_mb} MiB) + RAID5 (3x${raid_disk_mb} MiB) + E01 (${e01_mb} MiB)"
  echo "================================================================"

  mkdir -p "$WORK/images" "$WORK/manifests"

  # 1. LUKS2 with 4096-byte sectors
  local luks_img="$WORK/images/luks2.img"
  local pwfile="$WORK/luks2.pw"
  local mapper="bib_stress_luks2_$$"
  local luks_mnt="$WORK/mnt-luks2"
  local luks_manifest="$WORK/manifests/luks2.json"
  mkdir -p "$luks_mnt"

  printf '%s' "bringitback-stress-luks2-2026" > "$pwfile"
  truncate -s "${luks_mb}M" "$luks_img"
  sudo cryptsetup luksFormat --batch-mode --type luks2 --sector-size 4096 \
    --pbkdf argon2id --pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 100 \
    --label "BIB_LUKS2_STRESS" --key-file "$pwfile" "$luks_img"
  sudo cryptsetup open --key-file "$pwfile" "$luks_img" "$mapper"
  CRYPT_OPEN+=("$mapper")

  sudo mkfs.ext4 -q -F -L BIB_LUKS2_FS "/dev/mapper/$mapper" >/dev/null
  sudo mount "/dev/mapper/$mapper" "$luks_mnt"
  MOUNTED+=("$luks_mnt")
  sudo chmod 777 "$luks_mnt"

  python3 "$GEN" \
    --target "$luks_mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 4 \
    --large-mb 32 \
    --out-manifest "$luks_manifest"

  unmount_clean "$luks_mnt"
  sudo cryptsetup close "$mapper"
  CRYPT_OPEN=("${CRYPT_OPEN[@]/$mapper}")

  "$BIB" unlock --password-file "$pwfile" "$luks_img" >/dev/null
  scan_recover_verify "linux-luks2-4k" "$luks_img" "deep" "$luks_manifest" "live-and-deleted" 15.0 95.0 15.0 60.0 --password-file "$pwfile"
  rm -f "$luks_img"

  # 2. Degraded mdadm RAID 5 (2 of 3 disks)
  local d0="$WORK/images/raid5-d0.img"
  local d1="$WORK/images/raid5-d1.img"
  local d2="$WORK/images/raid5-d2.img"
  local md="/dev/md125"
  local raid_mnt="$WORK/mnt-raid5"
  local raid_manifest="$WORK/manifests/raid5.json"
  mkdir -p "$raid_mnt"

  truncate -s "${raid_disk_mb}M" "$d0" "$d1" "$d2"
  local lo0 lo1 lo2
  lo0="$(sudo losetup -f --show "$d0")"; LOOP_DEVS+=("$lo0")
  lo1="$(sudo losetup -f --show "$d1")"; LOOP_DEVS+=("$lo1")
  lo2="$(sudo losetup -f --show "$d2")"; LOOP_DEVS+=("$lo2")

  sudo mdadm --create "$md" --level=5 --raid-devices=3 --metadata=1.2 --chunk=64 \
    --assume-clean --run "$lo0" "$lo1" "$lo2" >/dev/null 2>&1
  MD_ARRAYS+=("$md")

  sudo mkfs.ext4 -q -F -L BIB_RAID5_STRESS "$md" >/dev/null
  sudo mount "$md" "$raid_mnt"
  MOUNTED+=("$raid_mnt")
  sudo chmod 777 "$raid_mnt"

  python3 "$GEN" \
    --target "$raid_mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 4 \
    --large-mb 32 \
    --out-manifest "$raid_manifest"

  unmount_clean "$raid_mnt"
  sudo mdadm --stop "$md" >/dev/null
  MD_ARRAYS=("${MD_ARRAYS[@]/$md}")
  sudo losetup -d "$lo0" "$lo1" "$lo2"
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo0}")
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo1}")
  LOOP_DEVS=("${LOOP_DEVS[@]/$lo2}")

  # Assemble degraded (d1 missing!) and scan
  "$BIB" raid probe "$d0" "$d2" >/dev/null
  local deg_img="$WORK/images/raid5-degraded.img"
  "$BIB" raid assemble "$d0" "$d2" -o "$deg_img" --overwrite --allow-same-device >/dev/null
  scan_recover_verify "linux-raid5-degraded" "$deg_img" "deep" "$raid_manifest" "live-and-deleted" 15.0 95.0 15.0 60.0
  rm -f "$d0" "$d1" "$d2" "$deg_img"

  # 3. Multi-segment ewfacquire E01 forensic image
  local e01_raw="$WORK/images/e01-src.img"
  local e01_mnt="$WORK/mnt-e01"
  local e01_prefix="$WORK/images/stress_evidence"
  local e01_manifest="$WORK/manifests/e01.json"
  mkdir -p "$e01_mnt"

  truncate -s "${e01_mb}M" "$e01_raw"
  mkfs.ext4 -q -F -L BIB_E01_STRESS "$e01_raw" >/dev/null
  sudo mount -o loop "$e01_raw" "$e01_mnt"
  MOUNTED+=("$e01_mnt")
  sudo chmod 777 "$e01_mnt"

  python3 "$GEN" \
    --target "$e01_mnt" \
    --profile mixed-fragmented \
    --count "$e01_count" \
    --rounds 4 \
    --large-mb 24 \
    --out-manifest "$e01_manifest"

  unmount_clean "$e01_mnt"

  ewfacquire -q -u -t "$e01_prefix" -c fast -S 128M "$e01_raw" >/dev/null
  rm -f "$e01_raw"
  ls -lh "${e01_prefix}".E*

  "$BIB" inspect "${e01_prefix}.E01" >/dev/null
  IMAGE_BYTES_OVERRIDE=$((e01_mb * 1024 * 1024)) \
    scan_recover_verify "linux-e01-multiseg" "${e01_prefix}.E01" "deep" "$e01_manifest" "live-and-deleted" 10.0 95.0 15.0 60.0
  rm -f "${e01_prefix}".E*
}

case "$SCENARIO" in
  linux-ext4-fragmented)  scenario_ext4_fragmented ;;
  linux-btrfs-snapshots)  scenario_btrfs_snapshots ;;
  linux-xfs-f2fs)         scenario_xfs_f2fs ;;
  linux-ntfs-exfat-fat32) scenario_ntfs_exfat_fat32 ;;
  linux-crypto-raid-e01)  scenario_crypto_raid_e01 ;;
  all)
    scenario_ext4_fragmented
    scenario_btrfs_snapshots
    scenario_xfs_f2fs
    scenario_ntfs_exfat_fat32
    scenario_crypto_raid_e01
    ;;
  *)
    echo "error: unknown scenario '$SCENARIO'" >&2
    exit 2
    ;;
esac

echo ""
echo "LINUX STRESS SCENARIO '$SCENARIO' (scale=$SCALE) PASSED!"
