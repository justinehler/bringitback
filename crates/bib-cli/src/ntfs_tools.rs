//! `bib chk` and `bib esd`: specialized NTFS recovery tools for `FOUND.000/*.CHK` files
//! and Windows Media Creation Tool (`ESD-USB`) partial overwrites.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bib_engine::{default_registry, EngineError, Source};
use bib_fs::{
    EntryKind, FilesystemDriver, FilesystemKind, FsEntry, RecoveryHealth, ScanEvent, ScanMode,
    ScanOptions,
};
use bib_io::{BlockDevice, SliceBlockDevice};
use clap::Args;
use fs_ntfs::chk_recovery::{analyze_chk_files_on_volume, RecoveredChkEntry};
use fs_ntfs::esd_recovery::{
    detect_esd_overwrite, reconstruct_esd_ntfs, EsdOverwriteInfo, EsdRecoveredFile,
    EsdRecoverySource, MaskedBlockDevice,
};
use fs_ntfs::NtfsDriver;
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

const COPY_BUF_BYTES: usize = 256 * 1024;

// ------------------------------------------------------------------ bib chk

#[derive(Args)]
pub struct ChkArgs {
    /// NTFS disk image or device containing `FOUND.000/*.CHK` files
    source: PathBuf,
    /// Partition number to inspect (default: first NTFS partition, or whole device)
    #[arg(long, short = 'p', conflicts_with = "whole")]
    partition: Option<u32>,
    /// Inspect the whole device as an NTFS volume
    #[arg(long)]
    whole: bool,
    /// Extract split and renamed files into this directory
    #[arg(long, short = 'o', value_name = "DIR")]
    out: Option<PathBuf>,
    /// Allow writing to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct ChkMetaJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    camera_model: Option<String>,
}

#[derive(Serialize)]
struct ChkEntryJson {
    source_chk_path: String,
    source_entry_id: Option<u64>,
    slice_offset: u64,
    slice_len: u64,
    first_lcn: Option<u64>,
    extension: &'static str,
    mime: &'static str,
    description: &'static str,
    proposed_name: String,
    proposed_path: Option<String>,
    confidence: f32,
    match_reasons: Vec<String>,
    embedded_meta: ChkMetaJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    extracted_path: Option<PathBuf>,
}

#[derive(Serialize)]
struct ChkReport {
    source: PathBuf,
    entries: Vec<ChkEntryJson>,
    extracted_files: usize,
}

fn select_ntfs_volume(
    source: &Source,
    partition: Option<u32>,
    whole: bool,
) -> CliResult<Arc<dyn BlockDevice>> {
    let dev = source.device();
    if whole {
        return Ok(dev);
    }
    let parts = &source.partition_table().partitions;
    if let Some(n) = partition {
        let part = parts
            .iter()
            .find(|p| p.index == n)
            .ok_or_else(|| EngineError::NotFound(format!("no partition #{n} (see bib inspect)")))?;
        return Ok(Arc::new(SliceBlockDevice::new(
            dev,
            part.offset_bytes,
            part.len_bytes,
        )));
    }
    if !parts.is_empty() {
        let info = source.inspect(&default_registry());
        if let Some(vol) = info.volumes.iter().find(|v| {
            v.filesystem
                .as_ref()
                .is_some_and(|fs| fs.kind == FilesystemKind::Ntfs)
        }) {
            return Ok(Arc::new(SliceBlockDevice::new(
                dev,
                vol.offset_bytes,
                vol.len_bytes,
            )));
        }
    }
    Ok(dev)
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(raw.trim_start_matches(['/', '\\'])).components() {
        if let Component::Normal(part) = comp {
            let clean = part.to_string_lossy().replace(['\\', ':'], "_");
            if !clean.is_empty() && clean != "." && clean != ".." {
                out.push(clean);
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("recovered.bin")
    } else {
        out
    }
}

fn unique_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = base
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    for n in 1u32..=100_000 {
        let cand = parent.join(format!("{stem}_{n}{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    base.to_path_buf()
}

pub fn chk(a: ChkArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    if let Some(out) = &a.out {
        bib_engine::check_destination(&source, out, a.allow_same_device)?;
    }
    let vol_dev = select_ntfs_volume(&source, a.partition, a.whole)?;
    let recovered = analyze_chk_files_on_volume(Arc::clone(&vol_dev))?;

    let mut extracted_paths: Vec<Option<PathBuf>> = vec![None; recovered.len()];
    let mut extracted_files = 0usize;

    if let Some(out_dir) = &a.out {
        std::fs::create_dir_all(out_dir)?;
        let mounted = NtfsDriver.open(Arc::clone(&vol_dev))?;
        let mut by_id: HashMap<u64, FsEntry> = HashMap::new();
        mounted.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                for e in batch {
                    if e.kind == EntryKind::File {
                        by_id.insert(e.id, e);
                    }
                }
            }
        })?;

        let mut buf = vec![0u8; COPY_BUF_BYTES];
        for (idx, item) in recovered.iter().enumerate() {
            let Some(entry_id) = item.source_entry_id else {
                continue;
            };
            let Some(fs_entry) = by_id.get(&entry_id) else {
                continue;
            };
            let rel = item
                .proposed_path
                .as_deref()
                .map(sanitize_rel_path)
                .unwrap_or_else(|| sanitize_rel_path(&item.proposed_name));
            let dest = unique_path(&out_dir.join(rel));
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut w = BufWriter::new(File::create(&dest)?);
            let mut done = 0u64;
            while done < item.slice_len {
                let take =
                    usize::try_from((item.slice_len - done).min(buf.len() as u64)).unwrap_or(0);
                let Some(slot) = buf.get_mut(..take) else {
                    break;
                };
                let got = mounted.read_entry_at(
                    fs_entry,
                    item.slice_offset.saturating_add(done),
                    slot,
                )?;
                if got == 0 {
                    break;
                }
                if let Some(bytes) = slot.get(..got) {
                    w.write_all(bytes)?;
                }
                done = done.saturating_add(got as u64);
            }
            let f = w
                .into_inner()
                .map_err(|e| EngineError::Io(e.into_error()))?;
            f.sync_all()?;
            if let Some(slot) = extracted_paths.get_mut(idx) {
                *slot = Some(dest);
            }
            extracted_files += 1;
        }
    }

    let entries: Vec<ChkEntryJson> = recovered
        .into_iter()
        .zip(extracted_paths)
        .map(|(e, extracted_path)| chk_entry_json(e, extracted_path))
        .collect();

    let report = ChkReport {
        source: a.source.clone(),
        entries,
        extracted_files,
    };

    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    if report.entries.is_empty() {
        println!("No FOUND.xxx/*.CHK files found on {}.", a.source.display());
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Analyzed {} split/correlated CHK file(s) on {}:",
        report.entries.len(),
        a.source.display()
    );
    for e in &report.entries {
        let name = e.proposed_path.as_deref().unwrap_or(&e.proposed_name);
        println!(
            "  {:<32} {:>10}  {:<5} {:>4.0}%  {}  (from {} +{})",
            fmt::ellipsize(name, 32),
            fmt::bytes(e.slice_len),
            e.extension,
            f64::from(e.confidence) * 100.0,
            e.description,
            e.source_chk_path,
            e.slice_offset
        );
        if !e.match_reasons.is_empty() {
            println!("    evidence: {}", e.match_reasons.join("; "));
        }
        if let Some(p) = &e.extracted_path {
            println!("    -> {}", p.display());
        }
    }

    if let Some(out) = &a.out {
        println!(
            "\nExtracted {} file(s) to {}.",
            report.extracted_files,
            out.display()
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn chk_entry_json(e: RecoveredChkEntry, extracted_path: Option<PathBuf>) -> ChkEntryJson {
    ChkEntryJson {
        source_chk_path: e.source_chk_path,
        source_entry_id: e.source_entry_id,
        slice_offset: e.slice_offset,
        slice_len: e.slice_len,
        first_lcn: e.first_lcn,
        extension: e.format.extension,
        mime: e.format.mime,
        description: e.format.description,
        proposed_name: e.proposed_name,
        proposed_path: e.proposed_path,
        confidence: e.confidence,
        match_reasons: e.match_reasons,
        embedded_meta: ChkMetaJson {
            title: e.embedded_meta.title,
            author: e.embedded_meta.author,
            date: e.embedded_meta.date,
            camera_model: e.embedded_meta.camera_model,
        },
        extracted_path,
    }
}

// ------------------------------------------------------------------ bib esd

#[derive(Args)]
pub struct EsdArgs {
    /// Disk image or device overwritten by Windows Media Creation Tool (`ESD-USB`)
    source: PathBuf,
    /// Extract surviving non-overwritten NTFS files into this directory
    #[arg(long, short = 'o', value_name = "DIR")]
    out: Option<PathBuf>,
    /// Allow writing to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct EsdInfoJson {
    fat_label: String,
    fat_partition_offset: u64,
    fat_partition_size: u64,
    overwritten_end: u64,
    ntfs_volume_offset: u64,
    cluster_size: u32,
    mft_record_size: u32,
    index_record_size: u32,
    has_backup_ntfs_boot: bool,
    indicators: Vec<String>,
}

#[derive(Serialize)]
struct EsdFileJson {
    path: String,
    name: String,
    mft_record: Option<u64>,
    is_dir: bool,
    size: u64,
    health: RecoveryHealth,
    source: &'static str,
    created: Option<i64>,
    modified: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extracted_path: Option<PathBuf>,
}

#[derive(Serialize)]
struct EsdReport {
    source: PathBuf,
    detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    info: Option<EsdInfoJson>,
    mft_records_found: usize,
    indx_entries_found: usize,
    usn_records_found: usize,
    logfile_names_found: usize,
    vss_catalog_blocks_found: usize,
    recovered_files: Vec<EsdFileJson>,
    extracted_files: usize,
    warnings: Vec<String>,
}

fn esd_source_label(s: EsdRecoverySource) -> &'static str {
    match s {
        EsdRecoverySource::SurvivingMft => "surviving_mft",
        EsdRecoverySource::SurvivingIndx => "surviving_indx",
        EsdRecoverySource::SurvivingJournal => "surviving_journal",
    }
}

fn health_label(h: RecoveryHealth) -> String {
    match h {
        RecoveryHealth::Intact => "intact".into(),
        RecoveryHealth::Partial { intact_ratio } => {
            format!("partial {:.0}%", intact_ratio * 100.0)
        }
        RecoveryHealth::Overwritten => "overwritten".into(),
        RecoveryHealth::Unknown => "unknown".into(),
    }
}

fn extract_esd_file(
    masked: &MaskedBlockDevice<Arc<dyn BlockDevice>>,
    file: &EsdRecoveredFile,
    out_dir: &Path,
) -> CliResult<Option<PathBuf>> {
    if file.is_dir || matches!(file.health, RecoveryHealth::Overwritten) {
        return Ok(None);
    }
    if file.resident_data.is_none() && file.extents.is_empty() && file.size > 0 {
        return Ok(None);
    }
    let rel = sanitize_rel_path(&file.path);
    let dest = unique_path(&out_dir.join(rel));
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(File::create(&dest)?);
    if let Some(res) = &file.resident_data {
        let len = usize::try_from(file.size)
            .unwrap_or(res.len())
            .min(res.len());
        if let Some(bytes) = res.get(..len) {
            w.write_all(bytes)?;
        }
    } else {
        let mut remaining = file.size;
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        for ext in &file.extents {
            if remaining == 0 {
                break;
            }
            let run_len = ext.len.min(remaining);
            match ext.phys_offset {
                Some(phys) => {
                    let mut done = 0u64;
                    while done < run_len {
                        let take =
                            usize::try_from((run_len - done).min(buf.len() as u64)).unwrap_or(0);
                        let Some(slot) = buf.get_mut(..take) else {
                            break;
                        };
                        let got = masked.read_at(phys.saturating_add(done), slot)?;
                        if got == 0 {
                            // Zero-fill any truncated tail.
                            let zero_len = take;
                            if let Some(z) = buf.get_mut(..zero_len) {
                                z.fill(0);
                                w.write_all(z)?;
                            }
                            done = done.saturating_add(zero_len as u64);
                        } else {
                            if let Some(bytes) = slot.get(..got) {
                                w.write_all(bytes)?;
                            }
                            done = done.saturating_add(got as u64);
                        }
                    }
                }
                None => {
                    let mut done = 0u64;
                    while done < run_len {
                        let take =
                            usize::try_from((run_len - done).min(buf.len() as u64)).unwrap_or(0);
                        if let Some(slot) = buf.get_mut(..take) {
                            slot.fill(0);
                            w.write_all(slot)?;
                        }
                        done = done.saturating_add(take as u64);
                    }
                }
            }
            remaining = remaining.saturating_sub(run_len);
        }
    }
    let f = w
        .into_inner()
        .map_err(|e| EngineError::Io(e.into_error()))?;
    f.sync_all()?;
    Ok(Some(dest))
}

fn esd_info_json(info: &EsdOverwriteInfo) -> EsdInfoJson {
    EsdInfoJson {
        fat_label: info.fat_label.clone(),
        fat_partition_offset: info.fat_partition_offset,
        fat_partition_size: info.fat_partition_size,
        overwritten_end: info.overwritten_end,
        ntfs_volume_offset: info.ntfs_volume_offset,
        cluster_size: info.cluster_size,
        mft_record_size: info.mft_record_size,
        index_record_size: info.index_record_size,
        has_backup_ntfs_boot: info.backup_ntfs_boot.is_some(),
        indicators: info.indicators.clone(),
    }
}

pub fn esd(a: EsdArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    if let Some(out) = &a.out {
        bib_engine::check_destination(&source, out, a.allow_same_device)?;
    }
    let dev = source.device();
    let Some(info) = detect_esd_overwrite(dev.as_ref()) else {
        let report = EsdReport {
            source: a.source.clone(),
            detected: false,
            info: None,
            mft_records_found: 0,
            indx_entries_found: 0,
            usn_records_found: 0,
            logfile_names_found: 0,
            vss_catalog_blocks_found: 0,
            recovered_files: Vec::new(),
            extracted_files: 0,
            warnings: Vec::new(),
        };
        if a.json {
            print_json(&report)?;
        } else {
            println!(
                "No ESD-USB / Media Creation Tool partial overwrite detected on {}.",
                a.source.display()
            );
        }
        return Ok(crate::partial_exit());
    };

    let result = reconstruct_esd_ntfs(Arc::clone(&dev), &info)?;
    let vol_mask_end = info.overwritten_end.saturating_sub(info.ntfs_volume_offset);
    let masked = MaskedBlockDevice::new(Arc::clone(&dev), info.ntfs_volume_offset, vol_mask_end);

    if let Some(out_dir) = &a.out {
        std::fs::create_dir_all(out_dir)?;
    }

    let mut extracted_files = 0usize;
    let mut files_json = Vec::with_capacity(result.recovered_files.len());
    for f in &result.recovered_files {
        let extracted_path = match &a.out {
            Some(out_dir) => {
                let p = extract_esd_file(&masked, f, out_dir)?;
                if p.is_some() {
                    extracted_files += 1;
                }
                p
            }
            None => None,
        };
        files_json.push(EsdFileJson {
            path: f.path.clone(),
            name: f.name.clone(),
            mft_record: f.mft_record,
            is_dir: f.is_dir,
            size: f.size,
            health: f.health,
            source: esd_source_label(f.source),
            created: f.created,
            modified: f.modified,
            extracted_path,
        });
    }

    let report = EsdReport {
        source: a.source.clone(),
        detected: true,
        info: Some(esd_info_json(&result.info)),
        mft_records_found: result.mft_records_found,
        indx_entries_found: result.indx_entries_found,
        usn_records_found: result.usn_records_found,
        logfile_names_found: result.logfile_names_found,
        vss_catalog_blocks_found: result.vss_catalog_blocks_found,
        recovered_files: files_json,
        extracted_files,
        warnings: result.warnings,
    };

    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "ESD-USB overwrite detected on {}: FAT32 \"{}\" overwrote first {} (NTFS offset {}, cluster {} B)",
        a.source.display(),
        info.fat_label,
        fmt::bytes(info.overwritten_end),
        info.ntfs_volume_offset,
        info.cluster_size
    );
    for ind in &info.indicators {
        println!("  indicator: {ind}");
    }
    println!(
        "Surviving NTFS structures: {} MFT record(s), {} INDX entr(ies), {} USN record(s), {} LogFile name(s), {} VSS block(s)",
        report.mft_records_found,
        report.indx_entries_found,
        report.usn_records_found,
        report.logfile_names_found,
        report.vss_catalog_blocks_found
    );

    if report.recovered_files.is_empty() {
        println!("No surviving files reconstructed past the overwritten zone.");
    } else {
        println!(
            "\nReconstructed entries ({}):",
            report.recovered_files.len()
        );
        for f in &report.recovered_files {
            let size = if f.is_dir {
                "<dir>".into()
            } else {
                fmt::bytes(f.size)
            };
            println!(
                "  {:>10}  {:<13} {:<16} {}",
                size,
                health_label(f.health),
                f.source,
                f.path
            );
            if let Some(p) = &f.extracted_path {
                println!("             -> {}", p.display());
            }
        }
    }

    if let Some(out) = &a.out {
        println!(
            "\nExtracted {} surviving file(s) to {}.",
            report.extracted_files,
            out.display()
        );
    }
    for w in &report.warnings {
        println!("warning: {w}");
    }

    Ok(ExitCode::SUCCESS)
}
