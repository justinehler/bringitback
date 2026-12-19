//! `bib triage`: fast, non-invasive pre-scan triage and failing-drive guardrails.

use std::path::PathBuf;
use std::process::ExitCode;

use bib_engine::{
    run_prescan_triage, Source, SourceOrigin, TriageAction, TriageOptions, TriageSeverity,
};
use bib_io::read_smart_health;
use clap::Args;

use crate::{fmt, print_json, CliResult};

#[derive(Args)]
pub struct TriageArgs {
    /// Disk image or device to triage
    source: PathBuf,
    /// Treat the source as removable flash / SD media (checks CMD38 SD_ERASE and fake
    /// capacity boundaries even for disk images)
    #[arg(long)]
    flash: bool,
    /// Soft wall-clock time budget for triage probes, in milliseconds
    #[arg(long, value_name = "MS")]
    time_budget_ms: Option<u64>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

fn severity_label(s: TriageSeverity) -> &'static str {
    match s {
        TriageSeverity::Info => "INFO",
        TriageSeverity::Warning => "WARNING",
        TriageSeverity::Critical => "CRITICAL",
    }
}

fn action_label(a: TriageAction) -> &'static str {
    match a {
        TriageAction::Proceed => "proceed with scanning",
        TriageAction::ImageFirst => "image drive first (`bib image`)",
        TriageAction::StopConsultLab => "stop software attempts and consult a recovery lab",
        TriageAction::CheckCloudBackup => "check cloud or external backups",
        TriageAction::UnlockEncryption => "unlock encryption before scanning",
        TriageAction::UseSpecializedRecovery => {
            "use specialized recovery (`bib esd`, `bib scan --stitch`, etc.)"
        }
    }
}

pub fn triage(a: TriageArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    let desc = source.descriptor();
    let smart = if matches!(source.origin(), SourceOrigin::RawDevice(_)) && !desc.is_optical {
        Some(read_smart_health(&desc.path))
    } else {
        None
    };
    let is_flash = a.flash || (desc.is_removable && !desc.is_optical);
    let mut opts = TriageOptions::default();
    if let Some(budget) = a.time_budget_ms {
        opts.time_budget_ms = budget;
    }

    let report = run_prescan_triage(
        source.raw_device().as_ref(),
        smart.as_ref(),
        is_flash,
        &opts,
    );
    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Triage: {} ({}) — {} in {} ms",
        a.source.display(),
        fmt::bytes(source.raw_device().len()),
        severity_label(report.severity),
        report.elapsed_ms
    );
    println!(
        "Recommended action: {}",
        action_label(report.recommended_action)
    );
    let st = &report.sample_stats;
    println!(
        "Samples: {} taken, {} read error(s) · {:.1}% zero · {:.1}% 0xFF · entropy {:.2} b/B · p50 {} ms / p99 {} ms",
        st.samples_taken,
        st.read_errors,
        f64::from(st.zero_fraction) * 100.0,
        f64::from(st.ff_fraction) * 100.0,
        st.mean_entropy,
        st.p50_ms,
        st.p99_ms
    );

    if report.findings.is_empty() {
        println!("\nNo blocking hazards detected.");
    } else {
        println!("\nFindings ({}):", report.findings.len());
        for f in &report.findings {
            println!(
                "  [{}] {:?}: {}",
                severity_label(f.severity),
                f.code,
                f.title
            );
            println!("    {}", f.detail);
            println!("    -> {}", f.recommendation);
        }
    }

    if let Some(wd) = &report.wd_bridge {
        println!(
            "\nWD bridge detected: {} ({}, key sector LBA {})",
            wd.chipset.name(),
            wd.cipher_mode.name(),
            wd.key_sector_lba
        );
    }
    if let Some(esd) = &report.esd_overwrite {
        println!(
            "\nESD-USB overwrite detected: FAT32 \"{}\" overwrote first {}; try `bib esd {}`",
            esd.fat_label,
            fmt::bytes(esd.overwritten_end),
            a.source.display()
        );
    }
    if !report.interrupted_moves.is_empty() {
        println!(
            "\nInterrupted partition move(s) detected: {} candidate(s); try `bib scan --stitch {}`",
            report.interrupted_moves.len(),
            a.source.display()
        );
    }
    if let Some(cliff) = &report.latency_cliff {
        println!(
            "\nLatency cliff: baseline p50 {} ms -> recent p99 {} ms ({} slow reads) — {}",
            cliff.baseline_p50_ms,
            cliff.recent_p99_ms,
            cliff.consecutive_slow,
            cliff.recommendation
        );
    }

    Ok(ExitCode::SUCCESS)
}
