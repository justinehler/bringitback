//! Wave 5 specialized recovery operations:
//! - Non-invasive pre-scan triage (`run_prescan_triage`)
//! - Automated RAID parameter detection (`detect_raid_parameters`)
//! - Mapfile-aware file health, domain map export, and targeted bad-sector retry
//! - Checkpoint / snapshot / VSS diffing (`diff_checkpoints`)
//! - Perceptual photo near-duplicate detection (`find_perceptual_duplicates`)
//! - Reference-guided JPEG / HEIC photo repair (`repair_photo_with_reference`)
//! - `chkdsk` `FOUND.xxx` / `.CHK` forensic analysis (`analyze_chk_files`)
//! - Nested virtual disk image inspection (`inspect_nested_image`)

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_carver::repair::{repair_heic_with_reference, repair_jpeg_with_reference};
use bib_engine::{
    auto_discover_mapfile, find_perceptual_duplicates as engine_find_perceptual_duplicates,
    retry_entries_from_source_guarded, run_prescan_triage as engine_prescan_triage, CheckpointDiff,
    CheckpointDiffEntry, CheckpointDiffKind, MapfileOverlay, ScanSession as EngineSession, Source,
    TargetChoice, TriageOptions,
};
use bib_fs::{EntryKind, ExtentRun, FilesystemDriver};
use bib_io::{BlockDevice, ImagingMap};
use bib_raid::{find_raid_parameters, FinderOptions, ParityLayout, Raid10Layout, RaidLevel};

use super::convert::{entry_wire_id, parse_entry_id};
use super::virtual_dev::{hash_id, parse_slice_path};
use super::{absolute, lock, write_atomic, Backend, ScanHandle, View};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

/// Largest photo read into memory for reference-guided repair (64 MiB).
const MAX_PHOTO_REPAIR_BYTES: u64 = 64 << 20;
/// Largest nested disk image extracted into the scratch folder (512 MiB).
const MAX_NESTED_IMAGE_BYTES: u64 = 512 << 20;
/// Maximum files extracted for a nested `.sparsebundle` directory.
const MAX_SPARSEBUNDLE_FILES: usize = 4096;
/// Maximum directory depth traversed inside a nested `.sparsebundle`.
const MAX_SPARSEBUNDLE_DEPTH: usize = 8;
/// Maximum images hashed in a single perceptual duplicate pass.
const MAX_PERCEPTUAL_IMAGES: usize = 10_000;

fn serde_enum_str<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|val| val.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn wire_raid_level(l: RaidLevel) -> RaidLevelWire {
    match l {
        RaidLevel::Linear => RaidLevelWire::Linear,
        RaidLevel::Raid0 => RaidLevelWire::Raid0,
        RaidLevel::Raid1 => RaidLevelWire::Raid1,
        RaidLevel::Raid4 => RaidLevelWire::Raid4,
        RaidLevel::Raid5 => RaidLevelWire::Raid5,
        RaidLevel::Raid6 => RaidLevelWire::Raid6,
        RaidLevel::Raid10 => RaidLevelWire::Raid10,
        _ => RaidLevelWire::Raid5,
    }
}

fn parity_layout_str(p: ParityLayout) -> &'static str {
    match p {
        ParityLayout::LeftSymmetric => "left-symmetric",
        ParityLayout::LeftAsymmetric => "left-asymmetric",
        ParityLayout::RightSymmetric => "right-symmetric",
        ParityLayout::RightAsymmetric => "right-asymmetric",
        ParityLayout::ParityFirst => "parity-first",
        ParityLayout::ParityLast => "parity-last",
    }
}

fn raid10_layout_str(r: Raid10Layout) -> String {
    if r.offset {
        format!("o{}", r.far.max(r.near))
    } else if r.far > 1 {
        format!("f{}", r.far)
    } else {
        format!("n{}", r.near.max(1))
    }
}

fn slice_base_offset(path: &Path) -> u64 {
    let mut cur = path.to_string_lossy().into_owned();
    let mut total = 0u64;
    while let Some((off, _, parent)) = parse_slice_path(&cur) {
        total = total.saturating_add(off);
        cur = parent.to_string();
    }
    total
}

fn entry_extents_with_carved(
    e: &bib_engine::SessionEntry,
    d: &bib_engine::EntryDetails,
) -> Vec<ExtentRun> {
    if !d.extents.is_empty() {
        return d.extents.clone();
    }
    if let Some(c) = &e.carved {
        if e.size > 0 {
            return vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(c.offset),
                len: e.size,
            }];
        }
    }
    Vec::new()
}

fn convert_diff(
    diff: CheckpointDiff,
    base_xid: Option<u64>,
    tgt_xid: Option<u64>,
    baseline_modified_ids: Vec<String>,
) -> CheckpointDiffDto {
    let map_entry = |view_xid: Option<u64>, e: CheckpointDiffEntry| CheckpointDiffEntryDto {
        kind: match e.kind {
            CheckpointDiffKind::Added => "added",
            CheckpointDiffKind::Deleted => "deleted",
            CheckpointDiffKind::Modified => "modified",
        }
        .to_string(),
        path: e.path,
        entry_id: entry_wire_id(view_xid, e.entry_id),
        baseline_size: e.baseline_size,
        current_size: e.current_size,
    };
    let added_ids: Vec<i64> = diff.added.iter().map(|e| e.entry_id).collect();
    let deleted_ids: Vec<i64> = diff.deleted.iter().map(|e| e.entry_id).collect();
    let modified_ids: Vec<i64> = diff.modified.iter().map(|e| e.entry_id).collect();
    let total_changes = added_ids.len() + deleted_ids.len() + modified_ids.len();
    CheckpointDiffDto {
        baseline_history_id: diff.baseline_history_id,
        target_history_id: diff.target_history_id,
        added_ids,
        deleted_ids,
        modified_ids,
        baseline_modified_ids,
        total_changes,
        added: diff
            .added
            .into_iter()
            .map(|e| map_entry(tgt_xid, e))
            .collect(),
        deleted: diff
            .deleted
            .into_iter()
            .map(|e| map_entry(base_xid, e))
            .collect(),
        modified: diff
            .modified
            .into_iter()
            .map(|e| map_entry(tgt_xid, e))
            .collect(),
    }
}

struct SparsebundlePlan {
    dirs: Vec<PathBuf>,
    files: Vec<(i64, PathBuf)>,
}

fn collect_sparsebundle_tree<'a>(
    entries: impl IntoIterator<Item = &'a bib_engine::SessionEntry>,
    root_id: i64,
    bundle_dir: &Path,
) -> BridgeResult<SparsebundlePlan> {
    let mut children: HashMap<i64, Vec<&bib_engine::SessionEntry>> = HashMap::new();
    for e in entries {
        if let Some(pid) = e.parent_id {
            children.entry(pid).or_default().push(e);
        }
    }
    let mut visited: HashSet<i64> = HashSet::new();
    visited.insert(root_id);
    let mut queue: Vec<(i64, PathBuf, usize)> = vec![(root_id, bundle_dir.to_path_buf(), 0)];
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<(i64, PathBuf)> = Vec::new();
    while let Some((dir_id, dir_path, depth)) = queue.pop() {
        if depth >= MAX_SPARSEBUNDLE_DEPTH {
            continue;
        }
        if let Some(list) = children.get(&dir_id) {
            for child in list {
                let Some(comp) = sanitize_rel_component(&child.name) else {
                    continue;
                };
                let child_path = dir_path.join(comp);
                if child.kind == EntryKind::Directory {
                    if !visited.insert(child.id) {
                        continue;
                    }
                    let next_depth = depth + 1;
                    if next_depth > MAX_SPARSEBUNDLE_DEPTH {
                        continue;
                    }
                    dirs.push(child_path.clone());
                    queue.push((child.id, child_path, next_depth));
                } else {
                    if !visited.insert(child.id) {
                        continue;
                    }
                    files.push((child.id, child_path));
                    if files.len() > MAX_SPARSEBUNDLE_FILES {
                        return Err(BridgeError::InvalidInput(
                            "This .sparsebundle has too many bands for nested inspection; \
                             recover it to a folder first."
                                .into(),
                        ));
                    }
                }
            }
        }
    }
    Ok(SparsebundlePlan { dirs, files })
}

fn is_heic_bytes(data: &[u8]) -> bool {
    if data.len() < 12 || data.get(4..8) != Some(b"ftyp") {
        return false;
    }
    let Some(brand) = data.get(8..12) else {
        return false;
    };
    matches!(
        brand,
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" | b"heim" | b"heis"
    )
}

fn sanitize_nested_ext(name: &str) -> String {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| {
            s.chars()
                .filter(char::is_ascii_alphanumeric)
                .take(16)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if ext.is_empty() {
        "img".to_string()
    } else {
        ext
    }
}

fn sanitize_rel_component(s: &str) -> Option<String> {
    let clean: String = s
        .chars()
        .filter(|&c| c != '/' && c != '\\' && c != '\0')
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        None
    } else {
        Some(clean)
    }
}

impl Backend {
    /* --------------------------- pre-scan triage ---------------------------- */

    /// Runs bounded, read-only pre-scan triage against `device_id` (and optional
    /// `partition_id`) to catch failing media, SMR drives, TRIM/CMD38 erasure, fake-SD
    /// capacity spoofing, WD Bridge encryption, ESD-USB overwrites, and interrupted
    /// partition moves before a full scan begins.
    pub fn run_prescan_triage(
        &self,
        device_id: &str,
        partition_id: Option<&str>,
    ) -> BridgeResult<TriageReportDto> {
        let resolved = self.resolve_target(device_id, partition_id)?;
        let source = self.open_source(&resolved.source_path)?;
        let target = match resolved.target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0,
            TargetChoice::WholeDevice => source.target(None)?,
            TargetChoice::Partition(n) => source.target(Some(n))?,
        };
        let phys = self
            .physical_cached()
            .into_iter()
            .find(|d| d.id == device_id);
        let is_removable_flash = phys.as_ref().is_some_and(|d| {
            d.is_removable
                && (d.is_ssd
                    || matches!(
                        d.bus_type,
                        bib_io::BusType::Sd | bib_io::BusType::Mmc | bib_io::BusType::Usb
                    ))
        });
        let smart = phys.as_ref().map(|d| {
            let cached = lock(&self.inner.smart_cache)
                .get(&d.path)
                .map(|(_, h)| h.clone());
            let mut h = cached.unwrap_or_else(|| bib_engine::devices::read_device_smart_health(d));
            h.enrich_smr(&d.name);
            h
        });
        let report = engine_prescan_triage(
            target.device.as_ref(),
            smart.as_ref(),
            is_removable_flash,
            &TriageOptions::default(),
        );
        let findings = report
            .findings
            .iter()
            .map(|f| TriageFindingDto {
                code: serde_enum_str(&f.code),
                severity: serde_enum_str(&f.severity),
                title: f.title.clone(),
                detail: f.detail.clone(),
                recommendation: f.recommendation.clone(),
            })
            .collect();
        let sample_stats = TriageSampleStatsDto {
            samples_taken: report.sample_stats.samples_taken,
            zero_fraction: report.sample_stats.zero_fraction,
            ff_fraction: report.sample_stats.ff_fraction,
            mean_entropy: report.sample_stats.mean_entropy,
            read_errors: report.sample_stats.read_errors,
            p50_ms: report.sample_stats.p50_ms,
            p99_ms: report.sample_stats.p99_ms,
        };
        let latency_cliff = report.latency_cliff.map(|lc| LatencyCliffInfo {
            baseline_p50_ms: lc.baseline_p50_ms,
            recent_p99_ms: lc.recent_p99_ms,
            consecutive_slow: lc.consecutive_slow,
            recommendation: lc.recommendation,
        });
        let wd_bridge = report.wd_bridge.as_ref().map(|w| WdBridgeSummaryDto {
            chipset: w.chipset.name().to_string(),
            cipher_mode: w.cipher_mode.name().to_string(),
            password_required: w.user_password_required,
        });
        Ok(TriageReportDto {
            severity: serde_enum_str(&report.severity),
            recommended_action: serde_enum_str(&report.recommended_action),
            elapsed_ms: report.elapsed_ms,
            findings,
            sample_stats,
            has_interrupted_move: !report.interrupted_moves.is_empty(),
            has_esd_overwrite: report.esd_overwrite.is_some(),
            has_wd_bridge: report.wd_bridge.is_some(),
            latency_cliff,
            wd_bridge,
        })
    }

    /* ----------------------- automated RAID finder -------------------------- */

    /// Infers missing RAID geometry (level, parity/copy layout, stripe size, data offset,
    /// and member disk order) for arrays whose superblocks were wiped or overwritten.
    pub fn detect_raid_parameters(
        &self,
        device_ids: &[String],
        max_results: Option<usize>,
    ) -> BridgeResult<Vec<RaidCandidateDto>> {
        let (opened, _) = self.open_members(device_ids)?;
        if opened.len() < 2 {
            return Err(BridgeError::InvalidInput(
                "Select at least two drives or partitions to detect RAID parameters.".into(),
            ));
        }
        let devs: Vec<Arc<dyn BlockDevice>> =
            opened.iter().map(|(_, b)| Arc::clone(&b.device)).collect();
        let opts = FinderOptions {
            max_results: max_results.unwrap_or(10).clamp(1, 50),
            ..FinderOptions::default()
        };
        let candidates = find_raid_parameters(&devs, &opts);
        Ok(candidates
            .into_iter()
            .map(|c| {
                let layout = match c.geometry.level {
                    RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6 => {
                        Some(parity_layout_str(c.geometry.parity).to_string())
                    }
                    RaidLevel::Raid10 => Some(raid10_layout_str(c.geometry.raid10)),
                    _ => None,
                };
                let member_order: Vec<Option<String>> = c
                    .disk_order
                    .iter()
                    .map(|&idx| opened.get(idx).map(|(id, _)| id.clone()))
                    .collect();
                RaidCandidateDto {
                    level: wire_raid_level(c.geometry.level),
                    parity_layout: layout.clone(),
                    layout,
                    stripe_size: c.geometry.chunk_size,
                    chunk_size: c.geometry.chunk_size,
                    data_offset: c.data_offset,
                    disk_order: c.disk_order,
                    member_order,
                    confidence: c.confidence,
                    parity_match_rate: c.parity_match_rate,
                    fs_signature_hits: c.fs_signature_hits,
                    continuity_score: c.continuity_score,
                    summary: c.summary,
                }
            })
            .collect())
    }

    /* ------------------- mapfile health & targeted retry -------------------- */

    fn resolve_session_mapfile(
        &self,
        h: &ScanHandle,
        mapfile_path: Option<&str>,
    ) -> BridgeResult<Option<PathBuf>> {
        if let Some(p) = mapfile_path.map(str::trim).filter(|s| !s.is_empty()) {
            let p = absolute(p)?;
            if !p.is_file() {
                return Err(BridgeError::NotFound(format!(
                    "Rescue mapfile “{}” doesn't exist.",
                    p.display()
                )));
            }
            return Ok(Some(p));
        }
        if let Some(found) = auto_discover_mapfile(&h.source_path()) {
            return Ok(Some(found));
        }
        for root in self.source_roots(&h.source_path()) {
            if let Some(found) = auto_discover_mapfile(&root) {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn collect_entry_extents(
        &self,
        h: &ScanHandle,
        entry_ids: &[EntryIdArg],
    ) -> BridgeResult<(u64, u64, Vec<Vec<ExtentRun>>)> {
        if entry_ids.is_empty() {
            return Err(BridgeError::InvalidInput(
                "Select at least one file.".into(),
            ));
        }
        let mut by_view: HashMap<Option<u64>, Vec<i64>> = HashMap::new();
        for arg in entry_ids {
            let (xid, id) = parse_entry_id(arg.as_str()).ok_or_else(|| {
                BridgeError::InvalidInput(format!("Unknown file “{}”.", arg.as_str()))
            })?;
            h.view_for(xid)?;
            by_view.entry(xid).or_default().push(id);
        }
        let creds = h.creds();
        let meta = h
            .main
            .with_session(&self.inner, creds.as_ref(), |s| Ok(s.scan_meta()?))?;
        let part_offset = slice_base_offset(&h.source_path())
            .saturating_add(meta.as_ref().map_or(0, |m| m.target.offset_bytes));
        let source_size = meta.as_ref().map_or(0, |m| {
            m.source_size
                .max(m.target.offset_bytes + m.target.len_bytes)
        });
        let mut extents_list = Vec::with_capacity(entry_ids.len());
        for (xid, ids) in by_view {
            let view = h.view_for(xid)?;
            let rows =
                view.with_session(&self.inner, creds.as_ref(), |s| Ok(s.entries_by_ids(&ids)?))?;
            if rows.is_empty() {
                return Err(BridgeError::NotFound(
                    "One or more selected files were not found in this scan.".into(),
                ));
            }
            for (e, d) in rows {
                extents_list.push(entry_extents_with_carved(&e, &d));
            }
        }
        Ok((part_offset, source_size, extents_list))
    }

    /// Computes per-file mapfile rescue health for one entry against an explicit or
    /// auto-discovered sibling `ddrescue` / BringItBack mapfile.
    ///
    /// Returns `Ok(None)` when `mapfile_path` is `None` and no sibling mapfile exists.
    pub fn get_entry_mapfile_health(
        &self,
        session_id: &str,
        entry_id: impl Into<EntryIdArg>,
        mapfile_path: Option<&str>,
    ) -> BridgeResult<Option<MapfileFileHealthDto>> {
        let h = self.handle(session_id)?;
        let Some(map_path) = self.resolve_session_mapfile(&h, mapfile_path)? else {
            return Ok(None);
        };
        let arg = entry_id.into();
        let (part_offset, _, mut extents_list) = self.collect_entry_extents(&h, &[arg])?;
        let extents = extents_list.pop().unwrap_or_default();
        let overlay = MapfileOverlay::load(&map_path, part_offset, 512)?;
        let health = overlay.entry_health(&extents);
        Ok(Some(MapfileFileHealthDto {
            mapfile_path: map_path.to_string_lossy().into_owned(),
            total_bytes: health.total_bytes,
            finished_bytes: health.finished_bytes,
            bad_bytes: health.bad_bytes,
            non_tried_bytes: health.non_tried_bytes,
            bad_sector_count: health.bad_sector_count,
            bad_ranges: health.bad_ranges,
            is_clean: health.is_clean,
        }))
    }

    /// Exports a GNU `ddrescue -m` / OpenSuperClone domain mapfile covering either all
    /// extents of `entry_ids` or only their bad / unrescued ranges (`bad_only = true`).
    pub fn export_entry_domain_map(
        &self,
        session_id: &str,
        entry_ids: &[EntryIdArg],
        out_path: &str,
        bad_only: bool,
        mapfile_path: Option<&str>,
    ) -> BridgeResult<DomainMapExportResult> {
        let out = absolute(out_path)?;
        if out.parent().is_none_or(|p| !p.is_dir()) {
            return Err(BridgeError::InvalidInput(
                "The folder for the domain map doesn't exist.".into(),
            ));
        }
        let h = self.handle(session_id)?;
        self.guard_output_file(&h.source_path(), &out)?;
        let (part_offset, source_size, extents_list) = self.collect_entry_extents(&h, entry_ids)?;
        let overlay = match self.resolve_session_mapfile(&h, mapfile_path)? {
            Some(mp) => MapfileOverlay::load(&mp, part_offset, 512)?,
            None if bad_only => {
                return Err(BridgeError::NotFound(
                    "No rescue mapfile was found for this scan; choose a mapfile to export \
                     bad-sector ranges."
                        .into(),
                ));
            }
            None => {
                let map_len = source_size.max(
                    extents_list
                        .iter()
                        .flatten()
                        .filter_map(|e| {
                            e.phys_offset
                                .map(|p| part_offset.saturating_add(p).saturating_add(e.len))
                        })
                        .max()
                        .unwrap_or(512),
                );
                MapfileOverlay::from_map(ImagingMap::new(map_len), part_offset, 512)
            }
        };
        let domain_text = if bad_only {
            overlay.export_bad_domain_map_for_entries(&extents_list)
        } else {
            overlay.export_domain_map_for_entries(&extents_list)
        };
        let range_count = domain_text
            .lines()
            .filter(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with('#') && t.ends_with('+')
            })
            .count();
        write_atomic(&out, domain_text.as_bytes())?;
        Ok(DomainMapExportResult {
            path: out.to_string_lossy().into_owned(),
            range_count,
        })
    }

    /// Re-reads only the unrescued / bad sectors belonging to `entry_ids` from
    /// `source_device_id`, patching `dest_image_path` in place and updating `mapfile_path`
    /// atomically.
    pub fn retry_entry_bad_sectors(
        &self,
        session_id: &str,
        entry_ids: &[EntryIdArg],
        source_device_id: &str,
        dest_image_path: &str,
        mapfile_path: Option<&str>,
        max_retries: Option<u32>,
    ) -> BridgeResult<TargetedRetryResult> {
        if source_device_id.trim().is_empty() {
            return Err(BridgeError::InvalidInput(
                "Choose the original source drive to re-read unreadable sectors from.".into(),
            ));
        }
        if dest_image_path.trim().is_empty() {
            return Err(BridgeError::InvalidInput(
                "Retrying unreadable sectors requires a rescued disk image destination.".into(),
            ));
        }
        let dest = absolute(dest_image_path)?;
        let map_path = match mapfile_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => absolute(p)?,
            None => auto_discover_mapfile(&dest).ok_or_else(|| {
                BridgeError::NotFound("No rescue mapfile was found next to that disk image.".into())
            })?,
        };
        let h = self.handle(session_id)?;
        let (part_offset, _, extents_list) = self.collect_entry_extents(&h, entry_ids)?;
        let (src_path, _) = self.device_path(source_device_id)?;
        let same_image = src_path == dest
            || std::fs::canonicalize(&src_path)
                .ok()
                .zip(std::fs::canonicalize(&dest).ok())
                .is_some_and(|(s, d)| s == d);
        if same_image {
            return Err(BridgeError::InvalidInput(
                "Choose the original source drive rather than the rescued disk image being \
                 patched."
                    .into(),
            ));
        }
        self.guard_output_file(&src_path, &dest)?;
        self.guard_output_file(&src_path, &map_path)?;
        let source = self.open_source(&src_path)?;
        let raw_dev = source.raw_device();
        let sector_size = u64::from(raw_dev.block_size().max(512));

        let before_overlay = MapfileOverlay::load(&map_path, part_offset, raw_dev.block_size())?;
        let retried_bytes: u64 = before_overlay
            .bad_disk_ranges_for_entries(&extents_list)
            .iter()
            .map(|&(_, len)| len)
            .sum();

        let retries = max_retries.unwrap_or(2).min(16);
        let stats = retry_entries_from_source_guarded(
            raw_dev.as_ref(),
            Some(&src_path),
            &dest,
            &map_path,
            part_offset,
            &extents_list,
            retries,
            None,
            &mut |_| {},
        )?;

        let after_overlay = MapfileOverlay::load(&map_path, part_offset, raw_dev.block_size())?;
        let after_entry_bad: u64 = after_overlay
            .bad_disk_ranges_for_entries(&extents_list)
            .iter()
            .map(|&(_, len)| len)
            .sum();
        let recovered_bytes = retried_bytes.saturating_sub(after_entry_bad);
        let remaining_bad_sectors = after_entry_bad.div_ceil(sector_size);

        Ok(TargetedRetryResult {
            rescued_bytes: stats.rescued_bytes,
            bad_bytes: stats.bad_bytes,
            retried_bytes,
            recovered_bytes,
            remaining_bad_bytes: after_entry_bad,
            remaining_bad_sectors,
            mapfile_path: Some(map_path.to_string_lossy().into_owned()),
        })
    }

    /* -------------------------- checkpoint diffing -------------------------- */

    fn find_history_xid(h: &ScanHandle, hid: &str) -> Option<u64> {
        let live = lock(&h.live);
        live.history
            .iter()
            .find(|p| p.id == hid || p.sequence.to_string() == hid)
            .map(|p| p.sequence)
    }

    fn resolve_diff_view(
        &self,
        h: &Arc<ScanHandle>,
        hid: Option<&str>,
    ) -> BridgeResult<Option<Arc<View>>> {
        let Some(id) = hid.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let Some(xid) = Self::find_history_xid(h, id) else {
            return Ok(None);
        };
        if let Some(v) = lock(&h.views).get(&xid).cloned() {
            return Ok(Some(v));
        }
        Ok(Some(self.history_view(h, xid)?))
    }

    /// Compares two history points (checkpoints, snapshots, VSS shadow copies, or the
    /// live tree when `None`) in a scan session and returns added, deleted, and modified
    /// entries.
    pub fn diff_checkpoints(
        &self,
        session_id: &str,
        baseline_history_id: Option<&str>,
        target_history_id: Option<&str>,
    ) -> BridgeResult<CheckpointDiffDto> {
        let h = self.handle(session_id)?;
        let base_id = baseline_history_id.map(str::trim).filter(|s| !s.is_empty());
        let tgt_id = target_history_id.map(str::trim).filter(|s| !s.is_empty());
        let creds = h.creds();

        let base_needs_view =
            base_id.is_some() && Self::find_history_xid(&h, base_id.unwrap_or_default()).is_some();
        let tgt_needs_view =
            tgt_id.is_some() && Self::find_history_xid(&h, tgt_id.unwrap_or_default()).is_some();

        // Prefer per-checkpoint scanned views when a requested history point maps to a
        // browsable checkpoint view (`x{xid}-{id}` wire ids match `list_entries` /
        // `query_viewport` when viewing that checkpoint).
        if base_needs_view || tgt_needs_view {
            let views_res = (|| -> BridgeResult<CheckpointDiffDto> {
                let base_view = self
                    .resolve_diff_view(&h, base_id)?
                    .unwrap_or_else(|| Arc::clone(&h.main));
                let tgt_view = self
                    .resolve_diff_view(&h, tgt_id)?
                    .unwrap_or_else(|| Arc::clone(&h.main));
                let base_sess = EngineSession::open(&base_view.path)?;
                let tgt_sess = EngineSession::open(&tgt_view.path)?;
                let mut diff = base_sess.diff_with_session(&tgt_sess)?;
                if diff.baseline_history_id.is_none() {
                    diff.baseline_history_id = base_id.map(str::to_string);
                }
                if diff.target_history_id.is_none() {
                    diff.target_history_id = tgt_id.map(str::to_string);
                }
                let baseline_modified_ids = if diff.modified.is_empty() {
                    Vec::new()
                } else {
                    tgt_sess
                        .diff_with_session(&base_sess)?
                        .modified
                        .into_iter()
                        .map(|e| entry_wire_id(base_view.xid, e.entry_id))
                        .collect()
                };
                Ok(convert_diff(
                    diff,
                    base_view.xid,
                    tgt_view.xid,
                    baseline_modified_ids,
                ))
            })();
            if let Ok(dto) = views_res {
                return Ok(dto);
            }
        }

        // Fall back to in-session history diffing (when entries carry history_id metadata
        // directly in the main session database).
        let (in_session, baseline_modified_ids) =
            h.main.with_session(&self.inner, creds.as_ref(), |s| {
                let diff = s.diff_history_points(base_id, tgt_id)?;
                let base_mods = if diff.modified.is_empty() {
                    Vec::new()
                } else {
                    s.diff_history_points(tgt_id, base_id)?
                        .modified
                        .into_iter()
                        .map(|e| entry_wire_id(None, e.entry_id))
                        .collect()
                };
                Ok((diff, base_mods))
            })?;
        Ok(convert_diff(in_session, None, None, baseline_modified_ids))
    }

    /* ---------------------- perceptual image dedup -------------------------- */

    /// Groups visually near-duplicate images (e.g. full-resolution photos and their
    /// thumbnails or re-saved copies) using dHash + pHash perceptual hashing.
    pub fn find_perceptual_duplicates(
        &self,
        session_id: &str,
        max_distance: Option<u32>,
    ) -> BridgeResult<Vec<PerceptualGroupDto>> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let creds = h.creds();
        let threshold = max_distance.unwrap_or(10).min(64);
        let groups = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let _io = self.inner.io_priority.enter(&h.source_path());
            Ok(engine_find_perceptual_duplicates(
                ctx.session(),
                ctx,
                threshold,
                MAX_PERCEPTUAL_IMAGES,
            )?)
        })?;
        Ok(groups
            .into_iter()
            .map(|g| PerceptualGroupDto {
                primary_id: entry_wire_id(view.xid, g.primary_id),
                duplicate_ids: g
                    .duplicate_ids
                    .into_iter()
                    .map(|id| entry_wire_id(view.xid, id))
                    .collect(),
                max_distance: g.max_distance,
            })
            .collect())
    }

    /* ------------------ reference-guided photo repair ----------------------- */

    /// Repairs a damaged JPEG or HEIC entry from a scan session using a healthy
    /// same-camera reference photo, writing the repaired copy to `out_path` (never onto
    /// the scanned drive).
    pub fn repair_photo_with_reference(
        &self,
        session_id: &str,
        entry_id: impl Into<EntryIdArg>,
        reference_path: &str,
        out_path: &str,
    ) -> BridgeResult<PhotoRepairDto> {
        let ref_p = absolute(reference_path)?;
        let out_p = absolute(out_path)?;
        if out_p.parent().is_none_or(|p| !p.is_dir()) {
            return Err(BridgeError::InvalidInput(
                "The destination folder for the repaired photo doesn't exist.".into(),
            ));
        }
        let ref_meta = std::fs::metadata(&ref_p)
            .map_err(|_| BridgeError::InvalidInput("The reference photo doesn't exist.".into()))?;
        if !ref_meta.is_file() {
            return Err(BridgeError::InvalidInput(
                "The reference photo path isn't a regular file.".into(),
            ));
        }
        if ref_meta.len() == 0 || ref_meta.len() > MAX_PHOTO_REPAIR_BYTES {
            return Err(BridgeError::InvalidInput(
                "The reference photo must be between 1 byte and 64 MiB.".into(),
            ));
        }

        let arg = entry_id.into();
        let (h, view, id) = self.entry_view(session_id, arg.as_str())?;
        self.guard_output_file(&h.source_path(), &out_p)?;
        let (entry, _) = self.details(&h, &view, id)?;
        if entry.kind != EntryKind::File || entry.size == 0 {
            return Err(BridgeError::InvalidInput(
                "Choose a non-empty photo file to repair.".into(),
            ));
        }
        if entry.size > MAX_PHOTO_REPAIR_BYTES {
            return Err(BridgeError::InvalidInput(
                "This file is larger than the 64 MiB photo repair limit.".into(),
            ));
        }

        let creds = h.creds();
        let broken = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let _io = self.inner.io_priority.enter(&h.source_path());
            let mut reader = ctx.open_entry_reader(id)?;
            let cap = usize::try_from(entry.size).unwrap_or(0);
            let mut buf = Vec::with_capacity(cap);
            reader.read_to_end(&mut buf)?;
            Ok(buf)
        })?;
        let reference = std::fs::read(&ref_p)?;

        let ext_lower = entry
            .extension
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let is_heic = matches!(ext_lower.as_str(), "heic" | "heif" | "hif")
            || is_heic_bytes(&reference)
            || is_heic_bytes(&broken);

        let mut repaired_bytes = Vec::new();
        let (format, report) = if is_heic {
            let rep = repair_heic_with_reference(&broken, &reference, &mut repaired_bytes)
                .map_err(|e| BridgeError::Engine(format!("Couldn't repair HEIC photo: {e}")))?;
            ("heic".to_string(), rep)
        } else {
            let rep = repair_jpeg_with_reference(&broken, &reference, &mut repaired_bytes)
                .map_err(|e| BridgeError::Engine(format!("Couldn't repair JPEG photo: {e}")))?;
            ("jpeg".to_string(), rep)
        };

        let mut out_file = bib_engine::open_output_file(&out_p, bib_engine::OutputMode::Truncate)?;
        out_file.write_all(&repaired_bytes)?;
        out_file.sync_all()?;

        Ok(PhotoRepairDto {
            ok: true,
            out_path: out_p.to_string_lossy().into_owned(),
            format,
            actions: report.actions.iter().map(ToString::to_string).collect(),
            bytes_written: report.bytes_written,
            header_transplanted: report.header_transplanted,
            tables_injected: report.tables_injected,
            width: report.width,
            height: report.height,
        })
    }

    /* ----------------------- CHK forensic analysis -------------------------- */

    /// Analyzes `chkdsk` `FOUND.xxx` / `.CHK` files on an NTFS volume, splitting
    /// concatenated files and correlating filenames against NTFS journals and orphaned
    /// directory indexes.
    pub fn analyze_chk_files(
        &self,
        device_id: &str,
        partition_id: Option<&str>,
    ) -> BridgeResult<Vec<ChkEntryDto>> {
        let resolved = self.resolve_target(device_id, partition_id)?;
        let source = self.open_source(&resolved.source_path)?;
        let vol_dev: Arc<dyn BlockDevice> = if partition_id.is_some() {
            match resolved.target {
                TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0.device,
                TargetChoice::WholeDevice => source.target(None)?.device,
                TargetChoice::Partition(n) => source.target(Some(n))?.device,
            }
        } else {
            // Whole device given: prefer an NTFS whole-disk volume, else the first NTFS partition.
            let whole = source.target(None)?.device;
            if fs_ntfs::NtfsDriver.probe(whole.as_ref()).is_some() {
                whole
            } else {
                let mut found = None;
                for p in &source.partition_table().partitions {
                    if let Ok(t) = source.target(Some(p.index)) {
                        if fs_ntfs::NtfsDriver.probe(t.device.as_ref()).is_some() {
                            found = Some(t.device);
                            break;
                        }
                    }
                }
                found.unwrap_or(whole)
            }
        };

        let recovered = fs_ntfs::chk_recovery::analyze_chk_files_on_volume(vol_dev)
            .map_err(|e| BridgeError::Engine(format!("Couldn't analyze .CHK files: {e}")))?;

        let mut per_source_idx: HashMap<String, usize> = HashMap::new();
        Ok(recovered
            .into_iter()
            .map(|r| {
                let sub_index = {
                    let slot = per_source_idx.entry(r.source_chk_path.clone()).or_insert(0);
                    let cur = *slot;
                    *slot += 1;
                    cur
                };
                ChkEntryDto {
                    source_file: r.source_chk_path.clone(),
                    source_chk_path: r.source_chk_path,
                    source_entry_id: r.source_entry_id.map(|id| id.to_string()),
                    sub_index,
                    format: r.format.description.to_string(),
                    extension: r.format.extension.to_string(),
                    suggested_name: r.proposed_name.clone(),
                    proposed_name: r.proposed_name,
                    proposed_path: r.proposed_path,
                    offset: r.slice_offset,
                    slice_offset: r.slice_offset,
                    size: r.slice_len,
                    slice_len: r.slice_len,
                    confidence: r.confidence,
                    match_reasons: r.match_reasons,
                }
            })
            .collect())
    }

    /* ---------------------- nested disk image inspect ----------------------- */

    /// Extracts a recovered virtual disk image entry (`.vhdx`, `.vmdk`, `.qcow2`, `.dmg`,
    /// `.sparsebundle`, `.iso`, `.img`, ...) into a bounded scratch path, opens it read-only
    /// via [`Source::open`], registers it as a virtual source in [`Backend`], and returns
    /// its [`DeviceInfo`].
    pub fn inspect_nested_image(
        &self,
        session_id: &str,
        entry_id: impl Into<EntryIdArg>,
    ) -> BridgeResult<DeviceInfo> {
        let arg = entry_id.into();
        let (h, view, id) = self.entry_view(session_id, arg.as_str())?;
        let (entry, _) = self.details(&h, &view, id)?;
        let wire_id = entry_wire_id(view.xid, id);
        let vdev_id = hash_id("vnest", &[&h.id, &wire_id]);
        let scratch_dir = self.inner.work_dir.join("nested");
        self.guard_destination(&h.source_path(), &scratch_dir)?;
        std::fs::create_dir_all(&scratch_dir)?;

        let creds = h.creds();
        let temp_path = if entry.kind == EntryKind::Directory {
            if !entry.name.to_ascii_lowercase().ends_with(".sparsebundle") {
                return Err(BridgeError::InvalidInput(
                    "Only disk image files or .sparsebundle folders can be inspected as nested \
                     images."
                        .into(),
                ));
            }
            let bundle_dir = scratch_dir.join(format!("{vdev_id}.sparsebundle"));
            self.guard_destination(&h.source_path(), &bundle_dir)?;
            if bundle_dir.exists() {
                let _ = std::fs::remove_dir_all(&bundle_dir);
            }
            std::fs::create_dir_all(&bundle_dir)?;
            let res = self.materialize_sparsebundle(&h, &view, id, &bundle_dir);
            if let Err(e) = res {
                let _ = std::fs::remove_dir_all(&bundle_dir);
                return Err(e);
            }
            bundle_dir
        } else {
            if entry.size == 0 {
                return Err(BridgeError::InvalidInput(
                    "This disk image entry is empty.".into(),
                ));
            }
            if entry.size > MAX_NESTED_IMAGE_BYTES {
                return Err(BridgeError::InvalidInput(format!(
                    "This disk image ({}) exceeds the {} nested inspection limit. Recover it to \
                     a folder first and open it from disk.",
                    bib_engine::format_bytes(entry.size),
                    bib_engine::format_bytes(MAX_NESTED_IMAGE_BYTES),
                )));
            }
            let ext = sanitize_nested_ext(&entry.name);
            let out_file = scratch_dir.join(format!("{vdev_id}.{ext}"));
            self.guard_output_file(&h.source_path(), &out_file)?;
            let write_res = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
                let _io = self.inner.io_priority.enter(&h.source_path());
                let mut reader = ctx.open_entry_reader(id)?;
                let mut f = std::fs::File::create(&out_file)?;
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_NESTED_IMAGE_BYTES {
                        return Err(BridgeError::InvalidInput(
                            "Nested disk image exceeded the 512 MiB extraction limit.".into(),
                        ));
                    }
                    if let Some(chunk) = buf.get(..n) {
                        f.write_all(chunk)?;
                    }
                }
                f.sync_all()?;
                Ok(())
            });
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&out_file);
                return Err(e);
            }
            out_file
        };

        let source = match Source::open(&temp_path) {
            Ok(s) => s,
            Err(e) => {
                super::virtual_dev::cleanup_temp_path(Some(&temp_path));
                return Err(e.into());
            }
        };
        let detail = format!(
            "Nested image from {} · {}",
            h.source_label(),
            bib_engine::format_bytes(source.len())
        );
        let roots = self.source_roots(&h.source_path());
        self.register_standalone_virtual(super::virtual_dev::StandaloneVirtualSpec {
            id: vdev_id,
            name: entry.name,
            model: "Nested disk image".into(),
            detail,
            source,
            roots,
            temp_path: Some(temp_path),
        })
    }

    fn materialize_sparsebundle(
        &self,
        h: &ScanHandle,
        view: &View,
        root_id: i64,
        bundle_dir: &Path,
    ) -> BridgeResult<()> {
        let creds = h.creds();
        let rows = self.view_rows(h, view)?;
        let plan = collect_sparsebundle_tree(rows.iter().map(|(e, _)| e), root_id, bundle_dir)?;
        for dir_path in plan.dirs {
            std::fs::create_dir_all(&dir_path)?;
        }
        view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let _io = self.inner.io_priority.enter(&h.source_path());
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            for (fid, path) in plan.files {
                let mut reader = ctx.open_entry_reader(fid)?;
                let mut f = std::fs::File::create(&path)?;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_NESTED_IMAGE_BYTES {
                        return Err(BridgeError::InvalidInput(
                            "This .sparsebundle exceeds the 512 MiB nested inspection limit."
                                .into(),
                        ));
                    }
                    if let Some(chunk) = buf.get(..n) {
                        f.write_all(chunk)?;
                    }
                }
                f.sync_all()?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::NullSink;
    use apfs_testgen::{BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
    use bib_engine::{EntryCategory, SessionEntry};
    use bib_fs::{EntrySource, RecoveryHealth};
    use std::time::Duration;

    fn fake_entry(id: i64, parent_id: Option<i64>, name: &str, kind: EntryKind) -> SessionEntry {
        SessionEntry {
            id,
            parent_id,
            name: name.to_string(),
            path: format!("/{name}"),
            kind,
            category: EntryCategory::Other,
            extension: None,
            size: if kind == EntryKind::File { 128 } else { 0 },
            created: None,
            modified: Some(1_700_000_000),
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            carved: None,
        }
    }

    #[test]
    fn collect_sparsebundle_tree_breaks_cycles_and_caps_depth() {
        let root_dir = Path::new("/tmp/test.sparsebundle");

        // Cyclic parent_id graph: root (1) -> dirA (2) -> dirB (3) -> dirA (2), plus
        // self-loop dirC (4 -> 4) and back-edge to root (5 -> 1).
        let cyclic_rows = vec![
            fake_entry(1, None, "test.sparsebundle", EntryKind::Directory),
            fake_entry(2, Some(1), "bands", EntryKind::Directory),
            fake_entry(3, Some(2), "sub", EntryKind::Directory),
            // Duplicate child edges creating cycles 3 -> 2 and 3 -> 1.
            fake_entry(2, Some(3), "bands", EntryKind::Directory),
            fake_entry(1, Some(3), "root-loop", EntryKind::Directory),
            fake_entry(4, Some(4), "self-loop", EntryKind::Directory),
            fake_entry(10, Some(1), "Info.plist", EntryKind::File),
            fake_entry(11, Some(2), "0", EntryKind::File),
            fake_entry(12, Some(3), "1", EntryKind::File),
        ];
        let plan = collect_sparsebundle_tree(&cyclic_rows, 1, root_dir).unwrap();
        assert_eq!(plan.dirs.len(), 2);
        assert_eq!(plan.files.len(), 3);

        // Deep chain exceeding MAX_SPARSEBUNDLE_DEPTH (8).
        let mut deep_rows = vec![fake_entry(
            1,
            None,
            "deep.sparsebundle",
            EntryKind::Directory,
        )];
        for depth in 1..=15i64 {
            deep_rows.push(fake_entry(
                depth + 1,
                Some(depth),
                &format!("d{depth}"),
                EntryKind::Directory,
            ));
            deep_rows.push(fake_entry(
                100 + depth,
                Some(depth + 1),
                &format!("f{depth}.bin"),
                EntryKind::File,
            ));
        }
        let deep_plan = collect_sparsebundle_tree(&deep_rows, 1, root_dir).unwrap();
        assert!(deep_plan.dirs.len() <= MAX_SPARSEBUNDLE_DEPTH);
        for (_, p) in &deep_plan.files {
            let rel = p.strip_prefix(root_dir).unwrap();
            assert!(
                rel.components().count() <= MAX_SPARSEBUNDLE_DEPTH,
                "file path {} exceeded max depth {}",
                p.display(),
                MAX_SPARSEBUNDLE_DEPTH
            );
        }
    }

    #[test]
    fn diff_checkpoints_emits_matching_per_checkpoint_wire_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mut cb = ContainerBuilder::new(BuilderOptions {
            block_count: 1024,
            ..Default::default()
        });
        let mut v = VolumeBuilder::new(&mut cb, "DiffVol", true);
        v.add_file(&mut cb, "same.txt", b"unchanged", Layout::Contiguous);
        v.add_file(&mut cb, "gone.txt", b"deleted later", Layout::Contiguous);
        v.add_file(&mut cb, "changed.txt", b"version one", Layout::Contiguous);
        cb.commit(&mut [&mut v]);

        v.remove(&mut cb, "gone.txt");
        v.remove(&mut cb, "changed.txt");
        v.add_file(
            &mut cb,
            "changed.txt",
            b"version two is longer",
            Layout::Contiguous,
        );
        v.add_file(&mut cb, "added.txt", b"brand new file", Layout::Contiguous);
        cb.commit(&mut [&mut v]);

        let img = dir.path().join("diff-wire.img");
        std::fs::write(
            &img,
            apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Wire-Diff-000001", *b"Wire-Diff-Part01"),
        )
        .unwrap();

        let backend = Backend::new(dir.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Deep,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();
        assert_eq!(done.state, ScanState::Done);
        let cp = done
            .checkpoints
            .iter()
            .min_by_key(|c| c.xid)
            .expect("expected baseline APFS checkpoint");
        let xid = cp.xid;
        let baseline_id = cp.history_id.as_deref().expect("history_id");

        // Switch the active view to the baseline checkpoint so `get_entries` and
        // `query_viewport` emit `x{xid}-{id}` wire IDs.
        let switched = backend.set_checkpoint(&done.id, Some(xid)).unwrap();
        assert_eq!(switched.active_checkpoint, Some(xid));

        let diff = backend
            .diff_checkpoints(&done.id, Some(baseline_id), None)
            .unwrap();
        let gone = diff
            .deleted
            .iter()
            .find(|e| e.path.ends_with("gone.txt"))
            .expect("gone.txt in deleted");
        let added = diff
            .added
            .iter()
            .find(|e| e.path.ends_with("added.txt"))
            .expect("added.txt in added");
        let modified = diff
            .modified
            .iter()
            .find(|e| e.path.ends_with("changed.txt"))
            .expect("changed.txt in modified");

        let prefix = format!("x{xid}-");
        assert!(
            gone.entry_id.starts_with(&prefix),
            "deleted entry must carry baseline prefix {prefix}: {:?}",
            gone.entry_id
        );
        assert!(
            !added.entry_id.starts_with('x'),
            "added entry must carry live wire id: {:?}",
            added.entry_id
        );
        assert!(
            !modified.entry_id.starts_with('x'),
            "modified entry must carry live wire id: {:?}",
            modified.entry_id
        );
        assert!(
            !diff.baseline_modified_ids.is_empty()
                && diff
                    .baseline_modified_ids
                    .iter()
                    .all(|id| id.starts_with(&prefix)),
            "baseline_modified_ids must carry baseline prefix {prefix}: {:?}",
            diff.baseline_modified_ids
        );

        // Verify emitted baseline wire IDs match `get_entries` AND `query_viewport`
        // for the active checkpoint view.
        let cp_entries = backend.get_entries(&done.id).unwrap();
        let cp_ids: HashSet<String> = cp_entries.into_iter().map(|e| e.id).collect();
        assert!(cp_ids.contains(&gone.entry_id));
        for id in &diff.baseline_modified_ids {
            assert!(cp_ids.contains(id), "missing baseline modified id {id}");
        }

        let mut req = ViewportRequest::new(ViewportScope::All, ViewportSort::Name);
        let mut only_ids: Vec<String> = diff.deleted.iter().map(|e| e.entry_id.clone()).collect();
        only_ids.extend(diff.baseline_modified_ids.iter().cloned());
        req.only_ids = Some(only_ids);
        let page = backend.query_viewport(&done.id, req).unwrap();
        let page_names: HashSet<String> = page.entries.into_iter().map(|e| e.name).collect();
        assert!(page_names.contains("gone.txt"));
        assert!(page_names.contains("changed.txt"));
    }

    #[test]
    fn inspect_nested_image_refuses_when_work_dir_is_on_scanned_source_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mut cb = ContainerBuilder::new(BuilderOptions {
            block_count: 512,
            ..Default::default()
        });
        let mut v = VolumeBuilder::new(&mut cb, "Outer", true);
        v.add_file(&mut cb, "nested.img", &vec![0u8; 4096], Layout::Contiguous);
        cb.commit(&mut [&mut v]);

        // Place source.img directly inside work_dir so `work_dir/nested` is guarded.
        let source_img = dir.path().join("source.img");
        std::fs::write(
            &source_img,
            apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Nest-Guard-00001", *b"Nest-Guard-Part1"),
        )
        .unwrap();

        let backend = Backend::new(dir.path().to_path_buf(), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend
            .open_disk_image(source_img.to_str().unwrap())
            .unwrap();
        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();
        let nested = backend
            .get_entries(&done.id)
            .unwrap()
            .into_iter()
            .find(|e| e.name == "nested.img")
            .expect("nested.img entry");

        let err = backend
            .inspect_nested_image(&done.id, nested.id)
            .unwrap_err();
        assert!(
            matches!(err, BridgeError::SameDevice(_)),
            "expected SameDevice error when work_dir is in scanned image folder, got {err:?}"
        );
    }

    #[test]
    fn retry_entry_bad_sectors_reports_entry_remaining_not_whole_image_bad() {
        let dir = tempfile::tempdir().unwrap();
        let mut cb = ContainerBuilder::new(BuilderOptions {
            block_count: 512,
            ..Default::default()
        });
        let mut v = VolumeBuilder::new(&mut cb, "RetryVol", true);
        let payload = vec![0xABu8; 8192];
        v.add_file(&mut cb, "target.bin", &payload, Layout::Contiguous);
        cb.commit(&mut [&mut v]);

        let disk_bytes =
            apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Retry-Test-00001", *b"Retry-Test-Part1");
        let src_dir = dir.path().join("src");
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let src_img = src_dir.join("source.img");
        let rescued_img = out_dir.join("rescued.img");
        let map_path = out_dir.join("rescued.img.map");
        std::fs::write(&src_img, &disk_bytes).unwrap();
        // Start with a copy of the disk image whose bytes will be patched.
        let mut rescued = disk_bytes.clone();

        let backend = Backend::new(dir.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(src_img.to_str().unwrap()).unwrap();
        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();
        let target = backend
            .get_entries(&done.id)
            .unwrap()
            .into_iter()
            .find(|e| e.name == "target.bin")
            .expect("target.bin entry");
        let extents = backend.get_extents(&done.id, &target.id).unwrap();
        assert!(!extents.is_empty());
        let entry_phys = extents[0].physical_offset;
        let entry_len = extents[0].length;
        assert!(entry_len >= 4096);

        // Zero out the entry's blocks in the rescued image and construct a rescue mapfile
        // marking BOTH the target entry's first 4096 bytes AND an unrelated 16 KiB tail
        // region as bad ('-').
        let unrelated_off = (disk_bytes.len() as u64).saturating_sub(32 * 1024);
        let unrelated_len = 16 * 1024u64;
        assert!(unrelated_off > entry_phys + entry_len);
        for b in &mut rescued[entry_phys as usize..(entry_phys as usize + 4096)] {
            *b = 0;
        }
        std::fs::write(&rescued_img, &rescued).unwrap();

        let total_len = disk_bytes.len() as u64;
        let map = ImagingMap::from_blocks(
            total_len,
            [
                bib_io::MapBlock {
                    pos: 0,
                    size: entry_phys,
                    status: bib_io::BlockStatus::Finished,
                },
                bib_io::MapBlock {
                    pos: entry_phys,
                    size: 4096,
                    status: bib_io::BlockStatus::BadSector,
                },
                bib_io::MapBlock {
                    pos: entry_phys + 4096,
                    size: unrelated_off - (entry_phys + 4096),
                    status: bib_io::BlockStatus::Finished,
                },
                bib_io::MapBlock {
                    pos: unrelated_off,
                    size: unrelated_len,
                    status: bib_io::BlockStatus::BadSector,
                },
                bib_io::MapBlock {
                    pos: unrelated_off + unrelated_len,
                    size: total_len - (unrelated_off + unrelated_len),
                    status: bib_io::BlockStatus::Finished,
                },
            ],
        )
        .unwrap();
        map.save(&map_path).unwrap();

        let res = backend
            .retry_entry_bad_sectors(
                &done.id,
                &[EntryIdArg(target.id.clone())],
                &dev.id,
                rescued_img.to_str().unwrap(),
                Some(map_path.to_str().unwrap()),
                Some(1),
            )
            .unwrap();

        assert_eq!(res.retried_bytes, 4096);
        assert_eq!(res.recovered_bytes, 4096);
        // Entry-specific remaining bad counts must be 0, NOT the whole-image 16 KiB!
        assert_eq!(res.remaining_bad_bytes, 0);
        assert_eq!(res.remaining_bad_sectors, 0);
        // Whole-image bad total still reflects the untouched 16 KiB unrelated region.
        assert_eq!(res.bad_bytes, unrelated_len);
    }
}
