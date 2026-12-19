//! `bib raid`: software RAID, LVM2, AppleRAID/Core Storage and Windows LDM/Storage
//! Spaces members, probed and assembled read-only.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bib_engine::{default_registry, EngineError, Source, SourceInfo};
use bib_io::{BlockDevice, ImagingOptions, SliceBlockDevice};
use bib_raid::{
    apple, assemble_all, find_raid_parameters, ldm, lvm, md, probe_member, spaces, AssembledVolume,
    ConcatPart, CoreStorageCredential, FinderOptions, LinearDevice, MemberKind, ParityLayout,
    Raid10Layout, RaidArrayDevice, RaidCandidate, RaidGeometry, RaidLevel, RaidMember,
};
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::imaging::{ImageJsonOwned, RescueJob};
use crate::{fmt, print_json, print_source_info, CliResult};

#[derive(Subcommand)]
pub enum RaidCmd {
    /// Find RAID, LVM, AppleRAID, Core Storage, LDM and Storage Spaces members and show
    /// the arrays and volumes they assemble into
    Probe(ProbeArgs),
    /// Automatically detect RAID level, parity layout, stripe size, data offset and disk
    /// order when superblocks are missing or wiped
    Detect(DetectArgs),
    /// Assemble an array or volume (automatically, or from manual parameters) and
    /// inspect it or copy it to an image
    Assemble(Box<AssembleArgs>),
}

#[derive(Args)]
pub struct DetectArgs {
    /// Member drives or disk images to analyze (at least 2)
    #[arg(required = true)]
    disks: Vec<PathBuf>,
    /// Maximum ranked candidate solutions to return
    #[arg(long, default_value_t = 10)]
    max_results: usize,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct ProbeArgs {
    /// Member drives or images (each whole device and each of its partitions is probed)
    #[arg(required = true)]
    disks: Vec<PathBuf>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum LevelArg {
    Linear,
    Raid0,
    Raid1,
    Raid4,
    Raid5,
    Raid6,
    Raid10,
}

impl From<LevelArg> for RaidLevel {
    fn from(l: LevelArg) -> Self {
        match l {
            LevelArg::Linear => RaidLevel::Linear,
            LevelArg::Raid0 => RaidLevel::Raid0,
            LevelArg::Raid1 => RaidLevel::Raid1,
            LevelArg::Raid4 => RaidLevel::Raid4,
            LevelArg::Raid5 => RaidLevel::Raid5,
            LevelArg::Raid6 => RaidLevel::Raid6,
            LevelArg::Raid10 => RaidLevel::Raid10,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum LayoutArg {
    LeftAsymmetric,
    RightAsymmetric,
    LeftSymmetric,
    RightSymmetric,
    ParityFirst,
    ParityLast,
}

impl From<LayoutArg> for ParityLayout {
    fn from(l: LayoutArg) -> Self {
        match l {
            LayoutArg::LeftAsymmetric => ParityLayout::LeftAsymmetric,
            LayoutArg::RightAsymmetric => ParityLayout::RightAsymmetric,
            LayoutArg::LeftSymmetric => ParityLayout::LeftSymmetric,
            LayoutArg::RightSymmetric => ParityLayout::RightSymmetric,
            LayoutArg::ParityFirst => ParityLayout::ParityFirst,
            LayoutArg::ParityLast => ParityLayout::ParityLast,
        }
    }
}

/// `n2`, `f2`, `o2` (md RAID 10 near/far/offset copies).
fn parse_raid10(s: &str) -> Result<Raid10Layout, String> {
    let bad = || format!("invalid RAID 10 layout {s:?} (use n2, f2 or o2)");
    // Split after the first character (not byte: `"é2"` must not panic).
    let mut chars = s.chars();
    let kind = chars.next().map(String::from).unwrap_or_default();
    let n: u32 = chars.as_str().parse().map_err(|_| bad())?;
    if n < 2 {
        return Err(bad());
    }
    Ok(match kind.as_str() {
        "n" => Raid10Layout {
            near: n,
            far: 1,
            offset: false,
        },
        "f" => Raid10Layout {
            near: 1,
            far: n,
            offset: false,
        },
        "o" => Raid10Layout {
            near: 1,
            far: n,
            offset: true,
        },
        _ => return Err(bad()),
    })
}

#[derive(Args)]
pub struct AssembleArgs {
    /// Member drives or images. With --level, give them in array order and use the word
    /// `missing` for an absent member
    #[arg(required = true)]
    disks: Vec<String>,
    /// Which assembled volume to use when several are found (name or number from
    /// `bib raid probe`)
    #[arg(long, short = 'v')]
    volume: Option<String>,
    /// Manual assembly: RAID level (ignores on-disk metadata)
    #[arg(long, value_enum)]
    level: Option<LevelArg>,
    /// Manual assembly: chunk (stripe unit) size
    #[arg(long, value_parser = fmt::parse_size, default_value = "512K", requires = "level")]
    chunk: u64,
    /// Manual assembly: RAID 5/6 parity layout (default left-symmetric; RAID 4 parity-last)
    #[arg(long, value_enum, requires = "level")]
    layout: Option<LayoutArg>,
    /// Manual assembly: RAID 10 copies (n2, f2 or o2)
    #[arg(long, value_parser = parse_raid10, default_value = "n2", requires = "level")]
    raid10_layout: Raid10Layout,
    /// Manual assembly: offset of the array data on every member
    #[arg(long, value_parser = fmt::parse_size, default_value = "0", requires = "level")]
    data_offset: u64,
    /// Manual assembly: bytes of array data on each member (default: all)
    #[arg(long, value_parser = fmt::parse_size, requires = "level")]
    member_size: Option<u64>,
    /// Copy the assembled volume to this raw image (resumable with --mapfile)
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// Resumable rescue map for --output
    #[arg(long, requires = "output")]
    mapfile: Option<PathBuf>,
    /// Replace an existing --output file
    #[arg(long, requires = "output")]
    overwrite: bool,
    /// Allow writing the image to one of the member drives (unsafe)
    #[arg(long, requires = "output")]
    allow_same_device: bool,
    /// Passphrase to unlock an encrypted Apple Core Storage (FileVault 2) logical volume
    #[arg(long, alias = "password", env = "BIB_PASSWORD", hide_env_values = true)]
    passphrase: Option<String>,
    /// Read the FileVault 2 passphrase from the first line of this file
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// Prompt for the FileVault 2 passphrase on the terminal (typing is not echoed)
    #[arg(long)]
    ask_password: bool,
    /// Personal Recovery Key (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) for encrypted Core Storage
    /// (FileVault 2) volumes
    #[arg(long, env = "BIB_RECOVERY_KEY", hide_env_values = true)]
    recovery_key: Option<String>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

pub fn raid(cmd: RaidCmd) -> CliResult {
    match cmd {
        RaidCmd::Probe(a) => probe(a),
        RaidCmd::Detect(a) => detect(a),
        RaidCmd::Assemble(a) => assemble(*a),
    }
}

// ------------------------------------------------------------------ members

fn kind_name(k: MemberKind) -> &'static str {
    match k {
        MemberKind::Md => "Linux md RAID",
        MemberKind::LvmPv => "LVM2 PV",
        MemberKind::AppleRaid => "AppleRAID",
        MemberKind::CoreStorage => "Core Storage PV",
        MemberKind::Ldm => "Windows LDM (dynamic disk)",
        MemberKind::StorageSpaces => "Storage Spaces",
        _ => "multi-device member",
    }
}

fn level_name(l: RaidLevel) -> &'static str {
    match l {
        RaidLevel::Linear => "linear",
        RaidLevel::Raid0 => "RAID 0",
        RaidLevel::Raid1 => "RAID 1",
        RaidLevel::Raid4 => "RAID 4",
        RaidLevel::Raid5 => "RAID 5",
        RaidLevel::Raid6 => "RAID 6",
        RaidLevel::Raid10 => "RAID 10",
        _ => "RAID",
    }
}

/// One detected member.
#[derive(Serialize)]
struct MemberReport {
    /// `disk.img` or `disk.img #2`.
    device: String,
    path: String,
    partition: Option<u32>,
    offset_bytes: u64,
    size_bytes: u64,
    kind: MemberKind,
    /// Human-readable details (level, role, UUIDs, ...).
    details: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    md: Option<md::MdSuperblock>,
}

struct Member {
    report: MemberReport,
    dev: Arc<dyn BlockDevice>,
}

fn md_details(sb: &md::MdSuperblock) -> String {
    let level = sb
        .raid_level()
        .map(level_name)
        .unwrap_or("unsupported level");
    let role = sb
        .role
        .map_or_else(|| "spare".into(), |r| format!("role {r}"));
    format!(
        "{level}, {role} of {}, {} chunks, array {}{}, events {}",
        sb.raid_disks,
        fmt::bytes(sb.chunk_size),
        sb.array_uuid,
        if sb.name.is_empty() {
            String::new()
        } else {
            format!(" \"{}\"", sb.name)
        },
        sb.events
    )
}

fn member_details(kind: MemberKind, dev: &dyn BlockDevice) -> (String, Option<md::MdSuperblock>) {
    match kind {
        MemberKind::Md => match md::read_md_superblock(dev) {
            Some(sb) => (md_details(&sb), Some(sb)),
            None => (String::new(), None),
        },
        MemberKind::LvmPv => (
            lvm::read_pv_label(dev)
                .map(|pv| format!("PV {}", pv.uuid))
                .unwrap_or_default(),
            None,
        ),
        MemberKind::AppleRaid => (
            apple::read_apple_raid_member(dev)
                .map(|m| {
                    format!(
                        "set \"{}\" ({:?}), {} member(s), set {}",
                        m.set_name,
                        m.level,
                        m.members.len(),
                        m.set_uuid
                    )
                })
                .unwrap_or_default(),
            None,
        ),
        MemberKind::CoreStorage => (
            apple::read_corestorage_pv(dev)
                .map(|pv| format!("PV {}, group {}", pv.pv_uuid, pv.lvg_uuid))
                .unwrap_or_default(),
            None,
        ),
        MemberKind::Ldm => (
            ldm::read_privhead(dev)
                .map(|p| format!("disk group \"{}\" {}", p.group_name, p.group_guid))
                .unwrap_or_default(),
            None,
        ),
        MemberKind::StorageSpaces => (
            spaces::read_spacedb_header(dev)
                .map(|h| format!("pool {}, disk {}", h.pool_guid, h.disk_guid))
                .unwrap_or_default(),
            None,
        ),
        _ => (String::new(), None),
    }
}

/// Probes each disk: partitions first (members usually live in one), the whole device
/// when no partition is a member (whole-disk md/LVM members, LDM disks).
fn find_members(sources: &[(String, Source)]) -> Vec<Member> {
    let mut out = Vec::new();
    for (path, src) in sources {
        let whole = src.device();
        let mut found_part = false;
        for p in &src.partition_table().partitions {
            let dev: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(
                Arc::clone(&whole),
                p.offset_bytes,
                p.len_bytes,
            ));
            if let Some(kind) = probe_member(dev.as_ref()) {
                found_part = true;
                let (details, md) = member_details(kind, dev.as_ref());
                out.push(Member {
                    report: MemberReport {
                        device: format!("{path} #{}", p.index),
                        path: path.clone(),
                        partition: Some(p.index),
                        offset_bytes: p.offset_bytes,
                        size_bytes: dev.len(),
                        kind,
                        details,
                        md,
                    },
                    dev,
                });
            }
        }
        let whole_kind = if found_part {
            ldm::read_privhead(whole.as_ref()).map(|_| MemberKind::Ldm)
        } else {
            probe_member(whole.as_ref())
        };
        if let Some(kind) = whole_kind {
            let (details, md) = member_details(kind, whole.as_ref());
            out.push(Member {
                report: MemberReport {
                    device: path.clone(),
                    path: path.clone(),
                    partition: None,
                    offset_bytes: 0,
                    size_bytes: whole.len(),
                    kind,
                    details,
                    md,
                },
                dev: Arc::clone(&whole),
            });
        }
    }
    out
}

fn open_all(paths: &[PathBuf]) -> CliResult<Vec<(String, Source)>> {
    paths
        .iter()
        .map(|p| Ok((p.display().to_string(), Source::open(p)?)))
        .collect()
}

// ------------------------------------------------------------------ volumes

/// One assembled array or volume.
#[derive(Serialize)]
struct VolumeReport {
    kind: MemberKind,
    name: String,
    uuid: String,
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    warnings: Vec<String>,
    /// What the assembled volume holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    contents: Option<SourceInfo>,
}

fn volume_report(v: &AssembledVolume, inspect: bool) -> VolumeReport {
    let (size, error, contents) = match &v.device {
        Ok(d) => {
            let contents = inspect
                .then(|| Source::from_device(v.name.clone(), Arc::clone(d)).ok())
                .flatten()
                .map(|s| s.inspect(&default_registry()));
            (Some(d.len()), None, contents)
        }
        Err(e) => (None, Some(e.clone()), None),
    };
    VolumeReport {
        kind: v.kind,
        name: v.name.clone(),
        uuid: v.uuid.clone(),
        available: v.device.is_ok(),
        size_bytes: size,
        error,
        warnings: v.warnings.clone(),
        contents,
    }
}

fn contents_summary(info: &SourceInfo) -> Vec<String> {
    let mut out = Vec::new();
    for v in &info.volumes {
        let name = v
            .partition
            .map_or_else(|| "whole".into(), |n| format!("#{n}"));
        match &v.filesystem {
            Some(fs) => out.push(format!(
                "{name} {}{} ({} at {})",
                fs.kind.display_name(),
                fs.label
                    .as_deref()
                    .map(|l| format!(" \"{l}\""))
                    .unwrap_or_default(),
                fmt::bytes(v.len_bytes),
                v.offset_bytes
            )),
            None if info.volumes.len() > 1 => {
                out.push(format!(
                    "{name} no filesystem ({})",
                    fmt::bytes(v.len_bytes)
                ));
            }
            None => {}
        }
    }
    if out.is_empty() {
        out.push("no recognized filesystem (try bib scan --mode carve on an image of it)".into());
    }
    out
}

fn print_volume(i: usize, v: &VolumeReport) {
    let size = v.size_bytes.map(fmt::bytes).unwrap_or_else(|| "-".into());
    println!(
        "{:>3}  {:<28} {:>10}  {:<26} {}",
        i + 1,
        v.name,
        size,
        kind_name(v.kind),
        if v.uuid.is_empty() { "-" } else { &v.uuid }
    );
    if let Some(e) = &v.error {
        println!("       unavailable: {e}");
    }
    for w in &v.warnings {
        println!("       warning: {w}");
    }
    if let Some(c) = &v.contents {
        for line in contents_summary(c) {
            println!("       {line}");
        }
    }
}

#[derive(Serialize)]
struct ProbeReport {
    members: Vec<MemberReport>,
    volumes: Vec<VolumeReport>,
    notes: Vec<String>,
}

fn manual_map_note(volumes: &[VolumeReport]) -> Vec<String> {
    let mut notes = Vec::new();
    if volumes.iter().any(|v| {
        v.kind == MemberKind::CoreStorage
            && !v.available
            && v.error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("encrypt"))
    }) {
        notes.push(
            "Encrypted Core Storage (FileVault 2) volumes can be unlocked with \
             `bib raid assemble <disks…> --passphrase <pw>` or `--recovery-key <key>`"
                .into(),
        );
    }
    notes
}

fn probe(a: ProbeArgs) -> CliResult {
    let sources = open_all(&a.disks)?;
    let members = find_members(&sources);
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| Arc::clone(&m.dev)).collect();
    let volumes: Vec<VolumeReport> = assemble_all(&devs)
        .iter()
        .map(|v| volume_report(v, true))
        .collect();
    let notes = manual_map_note(&volumes);
    let report = ProbeReport {
        members: members.into_iter().map(|m| m.report).collect(),
        volumes,
        notes,
    };
    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    if report.members.is_empty() {
        println!("No RAID, LVM, AppleRAID, Core Storage, LDM or Storage Spaces metadata found.");
        println!(
            "If the metadata is lost, assemble manually: bib raid assemble <disks…> --level raid5 --chunk 64K"
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("Members:");
    for m in &report.members {
        println!(
            "  {:<28} {:>10}  {:<26} {}",
            m.device,
            fmt::bytes(m.size_bytes),
            kind_name(m.kind),
            m.details
        );
    }
    if report.volumes.is_empty() {
        println!("No complete array or volume could be assembled from these members.");
    } else {
        println!("Arrays and volumes:");
        for (i, v) in report.volumes.iter().enumerate() {
            print_volume(i, v);
        }
        println!(
            "Next: bib raid assemble {} --output <image.raw>{}",
            a.disks
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" "),
            if report.volumes.len() > 1 {
                " --volume <number>"
            } else {
                ""
            }
        );
    }
    for n in &report.notes {
        println!("note: {n}");
    }
    Ok(ExitCode::SUCCESS)
}

// ------------------------------------------------------------------ detect

fn parity_layout_name(l: ParityLayout) -> &'static str {
    match l {
        ParityLayout::LeftAsymmetric => "left-asymmetric",
        ParityLayout::RightAsymmetric => "right-asymmetric",
        ParityLayout::LeftSymmetric => "left-symmetric",
        ParityLayout::RightSymmetric => "right-symmetric",
        ParityLayout::ParityFirst => "parity-first",
        ParityLayout::ParityLast => "parity-last",
    }
}

fn layout_description(g: &RaidGeometry) -> String {
    match g.level {
        RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6 => {
            parity_layout_name(g.parity).to_string()
        }
        RaidLevel::Raid10 => {
            if g.raid10.offset {
                format!("o{}", g.raid10.far)
            } else if g.raid10.far > 1 {
                format!("f{}", g.raid10.far)
            } else {
                format!("n{}", g.raid10.near)
            }
        }
        _ => "-".into(),
    }
}

#[derive(Serialize)]
struct DetectReport {
    disks: Vec<String>,
    candidates: Vec<RaidCandidate>,
}

fn detect(a: DetectArgs) -> CliResult {
    if a.disks.len() < 2 {
        return Err(EngineError::InvalidArgument(
            "RAID detection requires at least 2 member disks or images".into(),
        ));
    }
    let sources = open_all(&a.disks)?;
    let disk_names: Vec<String> = sources.iter().map(|(name, _)| name.clone()).collect();
    let devs: Vec<Arc<dyn BlockDevice>> = sources.iter().map(|(_, s)| s.device()).collect();
    let opts = FinderOptions {
        max_results: a.max_results.max(1),
        ..FinderOptions::default()
    };
    let candidates = find_raid_parameters(&devs, &opts);
    let report = DetectReport {
        disks: disk_names,
        candidates,
    };
    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    if report.candidates.is_empty() {
        println!(
            "No likely RAID parameter candidates found across {} disks.",
            report.disks.len()
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Detected {} RAID candidate(s) across {} disk(s):",
        report.candidates.len(),
        report.disks.len()
    );
    for (idx, c) in report.candidates.iter().enumerate() {
        let order: Vec<String> = c
            .disk_order
            .iter()
            .map(|&i| {
                report
                    .disks
                    .get(i)
                    .map(|p| format!("[{i}] {p}"))
                    .unwrap_or_else(|| format!("[{i}]"))
            })
            .collect();
        let parity = c
            .parity_match_rate
            .map(|r| format!("  parity {:.1}%", f64::from(r) * 100.0))
            .unwrap_or_default();
        println!(
            "\n#{:<2} {:<8} layout {:<16} stripe {:>8}  offset {}  confidence {:>5.1}%{parity}",
            idx + 1,
            level_name(c.geometry.level),
            layout_description(&c.geometry),
            fmt::bytes(c.geometry.chunk_size),
            c.data_offset,
            f64::from(c.confidence) * 100.0
        );
        println!("    order: {}", order.join(" -> "));
        if !c.fs_signature_hits.is_empty() {
            println!("    signatures: {}", c.fs_signature_hits.join(", "));
        }
        println!(
            "    continuity: {:.1}%  summary: {}",
            f64::from(c.continuity_score) * 100.0,
            c.summary
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ------------------------------------------------------------------ assemble

/// Builds an array from manually entered parameters (`missing` = absent member).
fn manual(a: &AssembleArgs, level: LevelArg) -> CliResult<(Vec<Source>, AssembledVolume)> {
    let mut sources = Vec::new();
    let mut slots: Vec<Option<Arc<dyn BlockDevice>>> = Vec::new();
    for d in &a.disks {
        if d.eq_ignore_ascii_case("missing") {
            slots.push(None);
        } else {
            let s = Source::open(d)?;
            slots.push(Some(s.device()));
            sources.push(s);
        }
    }
    let level: RaidLevel = level.into();
    let n = u32::try_from(slots.len())
        .map_err(|_| EngineError::InvalidArgument("too many members".into()))?;
    let device: Result<Arc<dyn BlockDevice>, String> = if level == RaidLevel::Linear {
        let parts = slots
            .iter()
            .map(|s| {
                s.as_ref().map(|dev| -> ConcatPart {
                    (
                        Arc::clone(dev),
                        a.data_offset,
                        a.member_size
                            .unwrap_or_else(|| dev.len().saturating_sub(a.data_offset)),
                    )
                })
            })
            .collect();
        LinearDevice::concat(parts)
            .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
            .map_err(|e| e.to_string())
    } else {
        let mut geom = RaidGeometry::new(level, n, a.chunk).with_raid10(a.raid10_layout);
        if let Some(l) = a.layout {
            geom = geom.with_parity(l.into());
        }
        if let Some(s) = a.member_size {
            geom = geom.with_member_size(s);
        }
        let members = slots
            .iter()
            .map(|s| {
                s.as_ref().map(|dev| RaidMember {
                    dev: Arc::clone(dev),
                    data_offset: a.data_offset,
                    data_size: a.member_size,
                })
            })
            .collect();
        RaidArrayDevice::new(geom, members)
            .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
            .map_err(|e| e.to_string())
    };
    let missing = slots.iter().filter(|s| s.is_none()).count();
    Ok((
        sources,
        AssembledVolume {
            kind: MemberKind::Md,
            name: format!("manual {} ({n} members)", level_name(level)),
            uuid: String::new(),
            device,
            warnings: if missing > 0 {
                vec![format!("{missing} member(s) missing: running degraded")]
            } else {
                Vec::new()
            },
        },
    ))
}

fn resolve_corestorage_credentials(a: &AssembleArgs) -> CliResult<Vec<CoreStorageCredential>> {
    let mut creds = Vec::new();
    let passphrase = if let Some(path) = &a.password_file {
        let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            EngineError::InvalidArgument(format!(
                "cannot read the password file {}: {e}",
                path.display()
            ))
        })?);
        let first = text.lines().next().unwrap_or("");
        if first.is_empty() {
            return Err(EngineError::InvalidArgument(format!(
                "the password file {} is empty",
                path.display()
            )));
        }
        Some(first.to_string())
    } else if a.ask_password {
        Some(crate::crypto::prompt_secret("FileVault 2 passphrase: ")?.to_string())
    } else {
        a.passphrase.clone()
    };
    if let Some(pw) = passphrase {
        creds.push(CoreStorageCredential::passphrase(pw));
    }
    if let Some(rk) = &a.recovery_key {
        creds.push(CoreStorageCredential::recovery_key(rk.clone()));
    }
    Ok(creds)
}

fn auto(a: &AssembleArgs) -> CliResult<(Vec<Source>, AssembledVolume)> {
    let paths: Vec<PathBuf> = a.disks.iter().map(PathBuf::from).collect();
    let sources = open_all(&paths)?;
    let members = find_members(&sources);
    if members.is_empty() {
        return Err(EngineError::NotFound(
            "no RAID/LVM/AppleRAID/Core Storage/LDM/Storage Spaces metadata on these disks; \
             try `bib raid detect` or assemble manually with --level"
                .into(),
        ));
    }
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| Arc::clone(&m.dev)).collect();
    let mut volumes = assemble_all(&devs);
    let cs_creds = resolve_corestorage_credentials(a)?;
    if !cs_creds.is_empty()
        && members
            .iter()
            .any(|m| m.report.kind == MemberKind::CoreStorage)
    {
        let plain: Vec<Arc<dyn BlockDevice>> = devs
            .iter()
            .filter(|d| md::read_md_superblock(d.as_ref()).is_none())
            .cloned()
            .collect();
        let cs_vols = apple::assemble_corestorage(&plain);
        for vol in &mut volumes {
            if vol.kind != MemberKind::CoreStorage || vol.device.is_ok() {
                continue;
            }
            if let Some(cs) = cs_vols
                .iter()
                .find(|c| c.lv_uuid == vol.uuid && c.encrypted)
            {
                let mut unlocked = None;
                let mut last_err = None;
                for cred in &cs_creds {
                    match cs.unlock(cred) {
                        Ok(d) => {
                            unlocked = Some(d);
                            break;
                        }
                        Err(e) => last_err = Some(e.to_string()),
                    }
                }
                match unlocked {
                    Some(dev) => vol.device = Ok(dev),
                    None => {
                        if let Some(err) = last_err {
                            vol.device = Err(format!("could not unlock FileVault 2 volume: {err}"));
                        }
                    }
                }
            }
        }
    }
    let pick = match &a.volume {
        Some(v) => match v.parse::<usize>() {
            Ok(i) if (1..=volumes.len()).contains(&i) => i - 1,
            _ => volumes.iter().position(|x| &x.name == v).ok_or_else(|| {
                EngineError::NotFound(format!(
                    "no assembled volume named {v:?} (see bib raid probe)"
                ))
            })?,
        },
        None => match volumes.len() {
            0 => {
                return Err(EngineError::NotFound(
                    "no array or volume could be assembled (see bib raid probe)".into(),
                ))
            }
            1 => 0,
            _ => {
                let names: Vec<String> = volumes
                    .iter()
                    .enumerate()
                    .map(|(i, v)| format!("{} = {}", i + 1, v.name))
                    .collect();
                return Err(EngineError::InvalidArgument(format!(
                    "several volumes found ({}); choose one with --volume",
                    names.join(", ")
                )));
            }
        },
    };
    let chosen = volumes.swap_remove(pick);
    Ok((sources.into_iter().map(|(_, s)| s).collect(), chosen))
}

#[derive(Serialize)]
struct AssembleReport {
    volume: VolumeReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<ImageJsonOwned>,
}

fn assemble(a: AssembleArgs) -> CliResult {
    let (sources, vol) = match a.level {
        Some(level) => manual(&a, level)?,
        None => auto(&a)?,
    };
    let dev = vol.device.as_ref().map(Arc::clone).map_err(|e| {
        EngineError::InvalidArgument(format!("{} cannot be assembled: {e}", vol.name))
    })?;
    let mut image = None;
    if let Some(out) = &a.output {
        for s in &sources {
            bib_engine::guard_output_file(s, out, a.allow_same_device)?;
            if let Some(m) = &a.mapfile {
                bib_engine::guard_output_file(s, m, a.allow_same_device)?;
            }
        }
        let outcome = RescueJob {
            dest: out,
            mapfile: a.mapfile.as_deref(),
            report_path: None,
            opts: ImagingOptions {
                overwrite: a.overwrite,
                ..ImagingOptions::default()
            },
            reverse: false,
            quiet: a.json,
        }
        .run(dev.as_ref())?;
        image = Some(ImageJsonOwned::new(outcome, out));
    }
    let report = AssembleReport {
        volume: volume_report(&vol, image.is_none()),
        image,
    };
    let ok = report.image.as_ref().is_none_or(|i| i.report.completed);
    if a.json {
        print_json(&report)?;
    } else {
        print_volume(0, &report.volume);
        if let Some(c) = &report.volume.contents {
            println!();
            print_source_info(c, "");
        }
        if let Some(i) = &report.image {
            println!(
                "Wrote {} to {}{}",
                fmt::bytes(i.report.rescued_bytes),
                i.path.display(),
                if i.report.bad_bytes > 0 {
                    format!(
                        " ({} unreadable, written as zeros)",
                        fmt::bytes(i.report.bad_bytes)
                    )
                } else {
                    String::new()
                }
            );
            println!("Next: bib inspect {0}   ·   bib scan {0}", i.path.display());
        }
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        crate::partial_exit()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raid10_layouts() {
        assert_eq!(
            parse_raid10("n2"),
            Ok(Raid10Layout {
                near: 2,
                far: 1,
                offset: false
            })
        );
        assert_eq!(parse_raid10("o3").map(|l| (l.far, l.offset)), Ok((3, true)));
        assert!(parse_raid10("x2").is_err());
        assert!(parse_raid10("n1").is_err());
        assert!(parse_raid10("").is_err());
    }
}
