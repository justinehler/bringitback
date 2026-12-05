#!/usr/bin/env bash
# Multi-GB real macOS kernel filesystem (APFS, FileVault APFS, HFS+J, exFAT, FAT32)
# stress & scale suite for `bib`.
#
# Designed to run either a single matrix scenario (for parallel GitHub Actions jobs) or all
# scenarios sequentially. Produces Markdown scorecard rows on stdout and $GITHUB_STEP_SUMMARY,
# failing loudly on SHA-256 recovery regressions or throughput cliffs.
#
# Usage:
#   bash scripts/stress-macos.sh --bib target/release/bib --scenario macos-apfs-fragmented --scale standard
#
# Scenarios:
#   macos-apfs-fragmented
#   macos-apfs-tiny-many
#   macos-apfs-filevault-and-carve
#   macos-hfsplus-exfat-fat32
#   all
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script must run on macOS" >&2
  exit 1
fi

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

WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/bib-stress-macos.XXXXXX")"
ATTACHED=()

cleanup() {
  local status=$?
  local d
  for d in ${ATTACHED[@]+"${ATTACHED[@]}"}; do
    [[ -n "$d" ]] && hdiutil detach -force "$d" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

now_secs() {
  python3 -c 'import time; print(f"{time.monotonic():.6f}")'
}

elapsed_secs() {
  python3 -c "print(f'{max(0.001, float($2) - float($1)):.4f}')"
}

detach_retry() {
  local target="$1" i
  sync
  for i in 1 2 3 4 5; do
    if hdiutil detach -quiet "$target" 2>/dev/null; then
      ATTACHED=("${ATTACHED[@]/$target}")
      return 0
    fi
    sleep 1
  done
  hdiutil detach -quiet -force "$target" >/dev/null 2>&1 || true
  ATTACHED=("${ATTACHED[@]/$target}")
}

quiet_volume_daemons() {
  local mnt="$1"
  mkdir -p "$mnt/.fseventsd"
  : > "$mnt/.fseventsd/no_log"
  : > "$mnt/.metadata_never_index"
  mdutil -i off "$mnt" >/dev/null 2>&1 || true
}

dmg_to_raw() { # dmg_to_raw <dmg> <dest_img>
  local dmg="$1" dest="$2"
  local stem="${dest%.img}"
  hdiutil convert -quiet "$dmg" -format UDTO -o "$stem"
  mv -f "${stem}.cdr" "$dest"
  rm -f "$dmg"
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
  "$BIB" scan -m "$scan_mode" -s "$sess" --new --json ${extra_args[@]+"${extra_args[@]}"} "$img" > "$scan_json"
  t1="$(now_secs)"
  wall="$(elapsed_secs "$t0" "$t1")"

  local rec_dirs=()
  if [[ "$verify_mode" == "carved-only" || "$verify_mode" == "deleted-only" ]]; then
    local rc=0
    "$BIB" recover "$sess" --deleted-only --full-paths --allow-same-device ${extra_args[@]+"${extra_args[@]}"} -o "$out_del" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_del")
  elif [[ "$verify_mode" == "live-only" ]]; then
    local rc=0
    "$BIB" recover "$sess" --full-paths --allow-same-device ${extra_args[@]+"${extra_args[@]}"} -o "$out_all" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_all")
  else
    local rc=0
    "$BIB" recover "$sess" --full-paths --allow-same-device ${extra_args[@]+"${extra_args[@]}"} -o "$out_all" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rc=0
    "$BIB" recover "$sess" --deleted-only --full-paths --allow-same-device ${extra_args[@]+"${extra_args[@]}"} -o "$out_del" >/dev/null || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 3 ]]; then exit "$rc"; fi
    rec_dirs=("$out_all" "$out_del")
  fi

  python3 "$GEN" \
    --verify-recovery "${rec_dirs[@]}" \
    --manifest "$manifest" \
    --mode "$verify_mode" \
    --scenario "$label" \
    --image-path "$img" \
    --scan-mode "$scan_mode" \
    --wall-secs "$wall" \
    --scan-json "$scan_json" \
    --min-mb-s "$min_mb_s" \
    --min-live-pct "$min_live" \
    --min-deleted-pct "$min_del" \
    --min-sentinel-pct "$min_sent"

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
# Scenario 1: macos-apfs-fragmented (2 GB / 4 GB APFS + 5 CoW rounds + resume)
# ---------------------------------------------------------------------------
scenario_apfs_fragmented() {
  local size_mb=2048 count=6000 large_mb=60
  if [[ "$SCALE" == "extreme" ]]; then
    size_mb=4096 count=15000 large_mb=120
  fi

  echo ""
  echo "================================================================"
  echo "==> [macos-apfs-fragmented] APFS ${size_mb} MiB (${count} files, 5 CoW rounds)"
  echo "================================================================"

  local dmg="$WORK/images/apfs-frag.dmg"
  local img="$WORK/images/apfs-frag.img"
  local mnt="$WORK/mnt-apfs-frag"
  local manifest="$WORK/manifests/apfs-frag.json"
  mkdir -p "$WORK/images" "$WORK/manifests" "$mnt"

  hdiutil create -quiet -size "${size_mb}m" -layout GPTSPUD -fs APFS -volname "BIBAPFSFRAG" -type UDIF "$dmg"
  hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg"
  ATTACHED+=("$mnt")
  quiet_volume_daemons "$mnt"

  python3 "$GEN" \
    --target "$mnt" \
    --profile mixed-fragmented \
    --count "$count" \
    --rounds 5 \
    --large-mb "$large_mb" \
    --between-rounds-cmd "sync; sleep 1" \
    --out-manifest "$manifest"

  detach_retry "$mnt"
  dmg_to_raw "$dmg" "$img"

  "$BIB" inspect "$img" >/dev/null
  scan_recover_verify "macos-apfs-frag" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "macos-apfs-frag" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 5.0 40.0
  scan_recover_verify "macos-apfs-frag" "$img" "full" "$manifest" "live-and-deleted" 20.0 95.0 5.0 40.0
  test_scan_resume "macos-apfs-frag" "$img" "$manifest"
  rm -f "$img"
}

# ---------------------------------------------------------------------------
# Scenario 2: macos-apfs-tiny-many (1.5 GB / 3 GB APFS + 12k–25k tiny files)
# ---------------------------------------------------------------------------
scenario_apfs_tiny_many() {
  local size_mb=1536 count=12000
  if [[ "$SCALE" == "extreme" ]]; then
    size_mb=3072 count=25000
  fi

  echo ""
  echo "================================================================"
  echo "==> [macos-apfs-tiny-many] APFS ${size_mb} MiB (${count} tiny files across 200 folders)"
  echo "================================================================"

  local dmg="$WORK/images/apfs-tiny.dmg"
  local img="$WORK/images/apfs-tiny.img"
  local mnt="$WORK/mnt-apfs-tiny"
  local manifest="$WORK/manifests/apfs-tiny.json"
  mkdir -p "$WORK/images" "$WORK/manifests" "$mnt"

  hdiutil create -quiet -size "${size_mb}m" -layout GPTSPUD -fs APFS -volname "BIBAPFSTINY" -type UDIF "$dmg"
  hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg"
  ATTACHED+=("$mnt")
  quiet_volume_daemons "$mnt"

  python3 "$GEN" \
    --target "$mnt" \
    --profile tiny-many \
    --count "$count" \
    --rounds 4 \
    --large-mb 0 \
    --between-rounds-cmd "sync; sleep 1" \
    --out-manifest "$manifest"

  detach_retry "$mnt"
  dmg_to_raw "$dmg" "$img"

  "$BIB" inspect "$img" >/dev/null
  scan_recover_verify "macos-apfs-tiny" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
  scan_recover_verify "macos-apfs-tiny" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 5.0 40.0
  scan_recover_verify "macos-apfs-tiny" "$img" "full" "$manifest" "live-and-deleted" 20.0 95.0 5.0 40.0
  rm -f "$img"
}

# ---------------------------------------------------------------------------
# Scenario 3: macos-apfs-filevault-and-carve (1.5 GB FileVault APFS + APFS reformat carve)
# ---------------------------------------------------------------------------
scenario_apfs_filevault_and_carve() {
  local fv_mb=1536 carve_mb=1024 fv_count=4000 carve_count=2000
  if [[ "$SCALE" == "extreme" ]]; then
    fv_mb=3072 carve_mb=2048 fv_count=8000 carve_count=4000
  fi

  echo ""
  echo "================================================================"
  echo "==> [macos-apfs-filevault-and-carve] FileVault APFS ${fv_mb} MiB + Reformat Carve ${carve_mb} MiB"
  echo "================================================================"

  mkdir -p "$WORK/images" "$WORK/manifests"

  # Part A: Native FileVault-encrypted APFS
  local fv_dmg="$WORK/images/apfs-fv.dmg"
  local fv_img="$WORK/images/apfs-fv.img"
  local fv_manifest="$WORK/manifests/apfs-fv.json"
  local pw="BringItBack-Stress-FV-2026"

  hdiutil create -quiet -size "${fv_mb}m" -layout GPTSPUD -fs APFS -volname Placeholder -type UDIF "$fv_dmg"
  local attach whole cont voldev fv_mnt
  attach="$(hdiutil attach -nobrowse -noautoopen -nomount "$fv_dmg" 2>/dev/null)"
  whole="$(printf '%s\n' "$attach" | awk '/GUID_partition_scheme/ {print $1; exit}')"
  cont="$(printf '%s\n' "$attach" | awk '/EF57347C-0000-11AA/ {print $1; exit}')"
  if [[ -z "$whole" || -z "$cont" ]]; then
    echo "error: failed to locate APFS container devices for FileVault stress image" >&2
    printf '%s\n' "$attach" >&2
    exit 1
  fi
  ATTACHED+=("$whole")
  voldev="${cont}s1"
  printf '%s' "$pw" | diskutil apfs eraseVolume "$voldev" -name "BIBFVSTRESS" -stdinpassphrase >/dev/null
  fv_mnt="$(diskutil info "$voldev" | awk -F': *' '/Mount Point/ {print $2}')"
  if [[ -z "$fv_mnt" || ! -d "$fv_mnt" ]]; then
    echo "error: encrypted volume $voldev is not mounted" >&2
    exit 1
  fi
  quiet_volume_daemons "$fv_mnt"

  python3 "$GEN" \
    --target "$fv_mnt" \
    --profile mixed-fragmented \
    --count "$fv_count" \
    --rounds 4 \
    --large-mb 32 \
    --between-rounds-cmd "sync; sleep 1" \
    --out-manifest "$fv_manifest"

  sync
  diskutil unmount force "$voldev" >/dev/null 2>&1 || diskutil unmount "$voldev" >/dev/null 2>&1 || true
  detach_retry "$whole"
  dmg_to_raw "$fv_dmg" "$fv_img"

  "$BIB" inspect "$fv_img" >/dev/null
  scan_recover_verify "macos-apfs-filevault" "$fv_img" "fast" "$fv_manifest" "live-only" 15.0 95.0 0.0 0.0 --password "$pw"
  scan_recover_verify "macos-apfs-filevault" "$fv_img" "deep" "$fv_manifest" "live-and-deleted" 15.0 95.0 5.0 40.0 --password "$pw"
  rm -f "$fv_img"

  # Part B: APFS reformat / quick-format raw signature carving
  local qf_dmg="$WORK/images/apfs-carve.dmg"
  local qf_img="$WORK/images/apfs-carve.img"
  local qf_manifest="$WORK/manifests/apfs-carve.json"

  hdiutil create -quiet -size "${carve_mb}m" -layout GPTSPUD -fs APFS -volname "BIBCARVEOLD" -type UDIF "$qf_dmg"
  attach="$(hdiutil attach -nobrowse -noautoopen "$qf_dmg" 2>/dev/null)"
  whole="$(printf '%s\n' "$attach" | awk '/GUID_partition_scheme/ {print $1; exit}')"
  cont="$(printf '%s\n' "$attach" | awk '/EF57347C-0000-11AA/ {print $1; exit}')"
  voldev="${cont}s1"
  ATTACHED+=("$whole")
  local qf_mnt
  qf_mnt="$(diskutil info "$voldev" | awk -F': *' '/Mount Point/ {print $2}')"
  quiet_volume_daemons "$qf_mnt"

  python3 "$GEN" \
    --target "$qf_mnt" \
    --profile mixed-fragmented \
    --count "$carve_count" \
    --rounds 2 \
    --large-mb 16 \
    --sentinel-count 8 \
    --no-delete \
    --out-manifest "$qf_manifest"

  sync
  sleep 1
  # Reformat the APFS volume in place (wipes volume metadata, leaving raw data extents for carving)
  diskutil apfs eraseVolume "$voldev" -name "BIBCARVENEW" >/dev/null
  sync
  diskutil unmount force "$voldev" >/dev/null 2>&1 || true
  detach_retry "$whole"
  dmg_to_raw "$qf_dmg" "$qf_img"

  scan_recover_verify "macos-apfs-reformat-carve" "$qf_img" "full" "$qf_manifest" "carved-only" 10.0 0.0 0.0 60.0
  rm -f "$qf_img"
}

# ---------------------------------------------------------------------------
# Scenario 4: macos-hfsplus-exfat-fat32 (1.5 GB HFS+J + 1 GB exFAT + 1 GB FAT32 + QF carve)
# ---------------------------------------------------------------------------
scenario_hfsplus_exfat_fat32() {
  local hfs_mb=1536 fat_mb=1024 hfs_count=5000 fat_count=4000 large_mb=32
  if [[ "$SCALE" == "extreme" ]]; then
    hfs_mb=3072 fat_mb=2048 hfs_count=10000 fat_count=8000 large_mb=64
  fi

  echo ""
  echo "================================================================"
  echo "==> [macos-hfsplus-exfat-fat32] HFS+J ${hfs_mb} MiB + exFAT ${fat_mb} MiB + FAT32 ${fat_mb} MiB"
  echo "================================================================"

  mkdir -p "$WORK/images" "$WORK/manifests"

  run_hdiutil_fs() { # run_hdiutil_fs <tag> <fs_arg> <size_mb> <count> <do_qf_carve>
    local tag="$1" fs_arg="$2" sz="$3" cnt="$4" do_qf="$5"
    local dmg="$WORK/images/${tag}.dmg"
    local img="$WORK/images/${tag}.img"
    local mnt="$WORK/mnt-${tag}"
    local manifest="$WORK/manifests/${tag}.json"
    mkdir -p "$mnt"

    hdiutil create -quiet -size "${sz}m" -layout GPTSPUD -fs "$fs_arg" -volname "BIB${tag}" -type UDIF "$dmg"
    hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg"
    ATTACHED+=("$mnt")
    quiet_volume_daemons "$mnt"

    python3 "$GEN" \
      --target "$mnt" \
      --profile mixed-fragmented \
      --count "$cnt" \
      --rounds 4 \
      --large-mb "$large_mb" \
      --out-manifest "$manifest"

    detach_retry "$mnt"

    if [[ "$do_qf" == "yes" ]]; then
      # Keep dmg copy for quick-format test after normal deep scan
      local qf_dmg="$WORK/images/${tag}-qf.dmg"
      cp "$dmg" "$qf_dmg"
      dmg_to_raw "$dmg" "$img"
      "$BIB" inspect "$img" >/dev/null
      scan_recover_verify "macos-${tag}" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
      scan_recover_verify "macos-${tag}" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 15.0 50.0
      rm -f "$img"

      # Quick-format FAT32 in place via newfs_msdos on the attached partition
      local attach whole part
      attach="$(hdiutil attach -nobrowse -noautoopen -nomount "$qf_dmg" 2>/dev/null)"
      whole="$(printf '%s\n' "$attach" | awk '/GUID_partition_scheme/ {print $1; exit}')"
      part="$(printf '%s\n' "$attach" | awk '/Microsoft Basic Data|DOS_FAT_32/ {print $1; exit}')"
      ATTACHED+=("$whole")
      if [[ -n "$part" ]]; then
        newfs_msdos -F 32 -v "NEWEMPTY" "$part" >/dev/null
      fi
      detach_retry "$whole"
      local qf_img="$WORK/images/${tag}-qf.img"
      dmg_to_raw "$qf_dmg" "$qf_img"
      scan_recover_verify "macos-${tag}-qf-carve" "$qf_img" "full" "$manifest" "carved-only" 10.0 0.0 0.0 70.0
      rm -f "$qf_img"
    else
      dmg_to_raw "$dmg" "$img"
      "$BIB" inspect "$img" >/dev/null
      scan_recover_verify "macos-${tag}" "$img" "fast" "$manifest" "live-only" 20.0 95.0 0.0 0.0
      if [[ "$tag" == "HFSPLUS" ]]; then
        # At extreme scale (10k+ files), HFS+J's fixed-size journal ring buffer wraps past
        # Round-1 sentinels while retaining thousands of newer deleted catalog records; verify
        # journal recovery in `deep` and full free-space sentinel carving in `full`.
        scan_recover_verify "macos-${tag}" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 15.0 0.0
        scan_recover_verify "macos-${tag}" "$img" "full" "$manifest" "live-and-deleted" 20.0 95.0 15.0 60.0
      else
        scan_recover_verify "macos-${tag}" "$img" "deep" "$manifest" "live-and-deleted" 20.0 95.0 15.0 50.0
      fi
      rm -f "$img"
    fi
  }

  run_hdiutil_fs "HFSPLUS" "HFS+J" "$hfs_mb" "$hfs_count" "no"
  run_hdiutil_fs "EXFAT" "ExFAT" "$fat_mb" "$fat_count" "no"
  run_hdiutil_fs "FAT32" "MS-DOS FAT32" "$fat_mb" "$fat_count" "yes"
}

case "$SCENARIO" in
  macos-apfs-fragmented)          scenario_apfs_fragmented ;;
  macos-apfs-tiny-many)           scenario_apfs_tiny_many ;;
  macos-apfs-filevault-and-carve) scenario_apfs_filevault_and_carve ;;
  macos-hfsplus-exfat-fat32)      scenario_hfsplus_exfat_fat32 ;;
  all)
    scenario_apfs_fragmented
    scenario_apfs_tiny_many
    scenario_apfs_filevault_and_carve
    scenario_hfsplus_exfat_fat32
    ;;
  *)
    echo "error: unknown scenario '$SCENARIO'" >&2
    exit 2
    ;;
esac

echo ""
echo "MACOS STRESS SCENARIO '$SCENARIO' (scale=$SCALE) PASSED!"
