//! `bib`: the BringItBack command-line recovery tool.
//!
//! Every command reads sources strictly read-only. `--json` switches any command to
//! machine-readable output on stdout; progress goes to stderr only on a terminal.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

mod backup;
mod crypto;
mod dedup;
mod fmt;
mod imaging;
mod mount;
mod ntfs_tools;
mod partitions;
mod raid;
mod repair;
mod report;
mod sessions;
mod sqlite;
mod triage;
mod video;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_carver::custom_rules::compile_custom_rules;
use bib_carver::search::{search_raw, SearchOptions, SearchQuery};
use bib_engine::helper::{serve, HelperPolicy};
use bib_engine::scanner::describe_target;
use bib_engine::verify::verify_deleted;
use bib_engine::{
    default_registry, export_entries, ConflictPolicy, EngineError, EngineEvent, EntryCategory,
    ExportOptions, RecoveryContext, ScanConfig, ScanMode, ScanSession, ScanStatus, Scanner,
    SessionEntry, SessionFilter, SortKey, Source, SourceInfo, TargetChoice, UnlockCredentials,
};
use bib_fs::{EntryKind, EntrySource, RecoveryHealth};
use bib_io::{read_smart_health, BusType, DeviceDescriptor, SmartHealth, SmartStatus};
use bib_partitions::PartitionScheme;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use serde::Serialize;

use crate::crypto::{ContainerReport, OpenedSource, Selection, UnlockArgs};

#[derive(Parser)]
#[command(
    name = "bib",
    version,
    about = "BringItBack — read-only file, partition, RAID, and disk recovery",
    long_about = "BringItBack (bib) recovers deleted files, lost partitions, encrypted volumes (LUKS, BitLocker, VeraCrypt, FileVault 2, WD USB-bridge), software RAID arrays (with automated parameter detection, Storage Spaces, Core Storage, LVM, LDM, AppleRAID), fragmented camera/MPEG videos, deleted SQLite rows, NTFS CHK/ESD-USB volumes, and optical discs across APFS, HFS+, Classic HFS, NTFS, ReFS, exFAT, FAT, ext2/3/4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS, UDF/ISO 9660, and Audio CD.\n\nIncludes pre-scan triage, ddrescue-style multi-pass imaging with mapfile attribution & targeted sector retry, reference-guided JPEG/HEIC/MP4 repair, exact & perceptual deduplication, checkpoint diffing, and loopback NFSv3/WebDAV read-only mounting.\n\nEvery command opens source drives and disk images strictly read-only. Recovery refuses to write back onto the source drive unless explicitly overridden.",
    after_long_help = "AUTOMATION & SCRIPTING:\n  --json              Emit machine-readable JSON on stdout (progress stays on stderr)\n  BIB_PASSWORD        Passphrase for FileVault, LUKS, BitLocker, VeraCrypt or WD bridge (or use --password-file)\n  BIB_RECOVERY_KEY    Recovery key for FileVault or 48-digit BitLocker recovery password\n\nEXIT CODES:\n  0  Success\n  1  Error (I/O error, unreadable source, bad credentials, same-device guard)\n  2  Invalid command-line arguments (usage error)\n  3  Partial or no-op outcome (e.g. scan stopped early, some files skipped/failed, or nothing to repair)\n\nWith --json, an error is also reported on stdout as {\"error\": \"...\", \"exitCode\": N}.\n\nEXAMPLES:\n  bib devices --smart --json\n  bib triage /dev/disk4 --json\n  bib inspect /dev/disk4 --json\n  bib scan /dev/disk4 -m full --auto-name -s drive.bibscan\n  bib list drive.bibscan --deleted-only --category photo --json\n  bib recover drive.bibscan --deleted-only --manifest -o /Volumes/Backup/Recovered\n  bib diff drive.bibscan --from snap-1 --json\n  bib mount drive.bibscan ~/Recovered-view\n  bib raid detect disk0.img disk1.img disk2.img --json\n  bib video-reassemble card.img --reference healthy.mp4 -o /Volumes/Backup/Videos\n  bib sqlite-carve messages.db --json\n  bib repair broken.heic --reference donor.heic -o fixed.heic\n  bib chk ntfs.img -o /Volumes/Backup/CHK\n  bib esd esd-usb.img -o /Volumes/Backup/ESD\n  bib image /dev/disk4 /Volumes/Backup/failing.img --mapfile failing.map --pause-on-cliff\n  bib mapfile health drive.bibscan --mapfile failing.map --json\n\nRun `bib <command> --help` for full options on any subcommand.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List drives and partitions
    Devices {
        /// Also query read-only SMART health for each drive
        #[arg(long)]
        smart: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run fast non-invasive pre-scan triage (TRIM, SD_ERASE, fake SD, SMR, latency cliff,
    /// WD bridge, ESD-USB, interrupted partition move)
    Triage(triage::TriageArgs),
    /// Show partitions, filesystems, encrypted containers and checkpoints
    Inspect(InspectArgs),
    /// Find lost or deleted partitions by their filesystem signatures
    Partitions(partitions::PartitionsArgs),
    /// Unlock a LUKS, BitLocker or VeraCrypt container and show (or image) its contents
    Unlock(UnlockCmdArgs),
    /// Scan a drive or image and save the results to a session
    Scan(ScanArgs),
    /// List the contents of a saved session
    List(ListArgs),
    /// Compare two history points (checkpoints, snapshots, VSS, or live tree) in a session
    Diff(sessions::DiffArgs),
    /// Recover files from a session (or scan a source and recover in one step)
    #[command(visible_alias = "export")]
    Recover(RecoverArgs),
    /// Browse a scan as a read-only folder (loopback NFSv3 on macOS/Linux; loopback WebDAV
    /// on Windows or with --webdav — no kernel extension needed)
    Mount(mount::MountArgs),
    /// Compare a session with a backup folder by content; recover only what is missing
    DiffBackup(backup::DiffBackupArgs),
    /// Write an offline HTML health and recoverability report of a session
    Report(report::ReportArgs),
    /// Copy a failing drive to an image with resumable multi-pass bad-sector rescue
    Image(imaging::ImageArgs),
    /// Mapfile-to-file health attribution, ddrescue domain export, and targeted sector retry
    #[command(subcommand)]
    Mapfile(imaging::MapfileCmd),
    /// Search raw disk bytes for UTF-8, UTF-16 or hex patterns
    Search(SearchArgs),
    /// Software RAID, automated RAID detection, LVM, AppleRAID, Core Storage, LDM and
    /// Storage Spaces
    #[command(subcommand)]
    Raid(raid::RaidCmd),
    /// Reassemble fragmented camera MP4/MOV (including missing-moov) and MPEG-1/2 clips
    VideoReassemble(video::VideoReassembleArgs),
    /// Carve deleted rows from a SQLite database, -wal journal, or disk image
    SqliteCarve(sqlite::SqliteCarveArgs),
    /// Split and journal-correlate NTFS FOUND.000/*.CHK files
    Chk(ntfs_tools::ChkArgs),
    /// Detect and reconstruct NTFS volumes partially overwritten by Windows Media Creation
    /// Tool (ESD-USB)
    Esd(ntfs_tools::EsdArgs),
    /// Find byte-identical or visually near-duplicate files in a saved session
    Dedup(dedup::DedupArgs),
    /// Repair a damaged JPEG/HEIC photo or an unfinalized MP4/MOV video
    Repair(repair::RepairArgs),
    /// Recent and resumable scan sessions
    #[command(subcommand)]
    Sessions(sessions::SessionsCmd),
    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish)
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Generate Unix man pages (bib.1 and one page per subcommand)
    Man {
        /// Write bib.1 and bib-<subcommand>.1 into this directory (default: print bib.1 to stdout)
        #[arg(long, short = 'o')]
        out_dir: Option<PathBuf>,
    },
    /// Serve read-only device access over stdin/stdout (used by the desktop app)
    #[command(hide = true)]
    Helper {
        /// Required: the helper only ever runs read-only
        #[arg(long, required = true)]
        read_only: bool,
        /// Also serve regular files, not just device nodes
        #[arg(long)]
        allow_files: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    /// Live files and recently deleted ones (seconds)
    Fast,
    /// Adds checkpoints, snapshots and journals
    Deep,
    /// Deep plus signature carving of the whole volume
    Full,
    /// Signature carving only
    Carve,
}

impl From<ModeArg> for ScanMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Fast => ScanMode::FastOnly,
            ModeArg::Deep => ScanMode::DeepMetadata,
            ModeArg::Full => ScanMode::FullWithCarve,
            ModeArg::Carve => ScanMode::CarveOnly,
        }
    }
}

#[derive(Args)]
struct InspectArgs {
    /// Disk image or device
    source: PathBuf,
    /// Credentials to look inside encrypted containers
    #[command(flatten)]
    unlock: UnlockArgs,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct UnlockCmdArgs {
    /// Disk image or device
    source: PathBuf,
    /// Partition holding the container (default: auto-detect)
    #[arg(long, short = 'p', conflicts_with = "whole")]
    partition: Option<u32>,
    /// The container is the whole device
    #[arg(long)]
    whole: bool,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// Write the decrypted volume to this raw image (contains plaintext: keep it safe)
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// Replace an existing --output file
    #[arg(long, requires = "output")]
    overwrite: bool,
    /// Allow writing the image to the source drive (unsafe)
    #[arg(long, requires = "output")]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args, Clone)]
struct TargetArgs {
    /// Partition number to scan (default: the first with a filesystem). An encrypted
    /// partition (LUKS, BitLocker, VeraCrypt) is unlocked and scanned inside
    #[arg(long, short = 'p', conflicts_with = "whole")]
    partition: Option<u32>,
    /// Scan the whole device instead of a partition
    #[arg(long)]
    whole: bool,
    /// Scan depth
    #[arg(long, short = 'm', value_enum, default_value = "fast")]
    mode: ModeArg,
    /// Scan this checkpoint, snapshot, optical session, or alternate tree (id from `bib inspect`)
    #[arg(long, alias = "history-id")]
    history: Option<String>,
    /// Also carve plain-text files
    #[arg(long)]
    text: bool,
    /// Derive human-readable filenames and virtual folders for carved files from embedded
    /// EXIF, ID3, PDF, OOXML and MP4 metadata
    #[arg(long)]
    auto_name: bool,
    /// Load extra carving rules from a TOML file
    #[arg(long)]
    rules: Option<PathBuf>,
}

impl TargetArgs {
    fn selection(&self) -> Selection {
        Selection::new(self.partition, self.whole)
    }

    /// The scan configuration; inside an unlocked container the partition choice was
    /// used to find the container, so the plaintext is scanned automatically.
    fn config(
        &self,
        creds: Option<UnlockCredentials>,
        in_container: bool,
    ) -> CliResult<ScanConfig> {
        let custom_rules = match &self.rules {
            Some(path) => {
                let text = std::fs::read_to_string(path)?;
                compile_custom_rules(&text)
                    .map_err(|e| EngineError::InvalidArgument(format!("bad rules file: {e}")))?
            }
            None => Vec::new(),
        };
        Ok(ScanConfig {
            target: match (self.partition, self.whole) {
                _ if in_container => TargetChoice::Auto,
                (Some(n), _) => TargetChoice::Partition(n),
                (None, true) => TargetChoice::WholeDevice,
                (None, false) => TargetChoice::Auto,
            },
            mode: self.mode.into(),
            credentials: creds,
            history_id: self.history.clone(),
            carve_text: self.text,
            auto_name_carved: self.auto_name,
            custom_rules,
            ..ScanConfig::default()
        })
    }
}

#[derive(Args)]
struct ScanArgs {
    /// Disk image or device
    source: PathBuf,
    /// Extra pool member drive(s) or image(s) for multi-device ZFS / Btrfs pools
    /// (repeatable)
    #[arg(long = "pool", value_name = "MEMBER", action = clap::ArgAction::Append)]
    pool: Vec<PathBuf>,
    /// Unlock a Western Digital USB-to-SATA hardware bridge encrypted drive (`My Book`,
    /// `My Passport`) using --password (or factory default empty password)
    #[arg(long, conflicts_with_all = ["pool", "stitch"])]
    wd_bridge: bool,
    /// Auto-detect and virtually stitch an interrupted partition move/resize before
    /// scanning
    #[arg(long, conflicts_with_all = ["pool", "wd_bridge"])]
    stitch: bool,
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// Session file (default: <source name>.bibscan in the current folder, or in a
    /// per-user cache folder when the current folder is on the drive being scanned)
    #[arg(long, short = 's')]
    session: Option<PathBuf>,
    /// Start over instead of resuming an existing session
    #[arg(long)]
    new: bool,
    /// Allow the --session file to be on the drive being scanned (writing there can
    /// overwrite the deleted files being recovered; unsafe)
    #[arg(long, requires = "session")]
    allow_same_device: bool,
    /// Probe deleted files to detect TRIM-zeroed or overwritten blocks
    #[arg(long)]
    verify: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum SortArg {
    Path,
    Name,
    Size,
    Modified,
}

#[derive(Args)]
struct FilterArgs {
    /// Only deleted files (including carved ones)
    #[arg(long)]
    deleted_only: bool,
    /// Only raw carved files
    #[arg(long)]
    raw: bool,
    /// Name contains (path, if it contains '/')
    #[arg(long, short = 'q')]
    search: Option<String>,
    /// photo, video, audio, document, archive, database, text, other
    #[arg(long, value_parser = parse_category)]
    category: Option<EntryCategory>,
    /// Include carved copies of files that were also found by name
    #[arg(long)]
    duplicates: bool,
}

pub(crate) fn parse_category(s: &str) -> Result<EntryCategory, String> {
    EntryCategory::parse(s).ok_or_else(|| format!("unknown category {s:?}"))
}

impl FilterArgs {
    fn filter(&self) -> SessionFilter {
        SessionFilter {
            search: self.search.clone(),
            deleted_only: self.deleted_only,
            source: self.raw.then_some(EntrySource::RawCarved),
            category: self.category,
            hide_duplicates: !self.duplicates,
            ..SessionFilter::default()
        }
    }
}

#[derive(Args)]
struct ListArgs {
    /// Session file
    session: PathBuf,
    #[command(flatten)]
    filter: FilterArgs,
    /// Sort order
    #[arg(long, value_enum, default_value = "path")]
    sort: SortArg,
    /// Sort descending
    #[arg(long)]
    desc: bool,
    /// Skip this many rows
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Rows to show
    #[arg(long, short = 'n', default_value_t = 100)]
    limit: u64,
    /// Include folders
    #[arg(long)]
    folders: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum ConflictArg {
    KeepBoth,
    Skip,
    Overwrite,
}

impl From<ConflictArg> for ConflictPolicy {
    fn from(c: ConflictArg) -> Self {
        match c {
            ConflictArg::KeepBoth => ConflictPolicy::KeepBoth,
            ConflictArg::Skip => ConflictPolicy::Skip,
            ConflictArg::Overwrite => ConflictPolicy::Overwrite,
        }
    }
}

#[derive(Args)]
struct RecoverArgs {
    /// Session file, or a disk image / device to scan first
    input: PathBuf,
    /// Destination folder (must be on another drive)
    #[arg(long, short = 'o')]
    out: PathBuf,
    /// Entry ids to recover (from `bib list`)
    #[arg(long = "id", num_args = 1..)]
    ids: Vec<i64>,
    /// Paths to recover (files or whole folders)
    #[arg(long = "path", num_args = 1..)]
    paths: Vec<String>,
    #[command(flatten)]
    filter: FilterArgs,
    /// Recreate full paths for selected entries
    #[arg(long)]
    full_paths: bool,
    /// Replace a leading `.` with `_` on restored folder names (e.g. `.Trashes` -> `_Trashes`)
    /// so recovered files stay visible in Finder and file managers
    #[arg(long)]
    unhide_dot_folders: bool,
    /// When a file exists
    #[arg(long, value_enum, default_value = "keep-both")]
    conflict: ConflictArg,
    /// Allow writing to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// Write recovery-manifest.sha256 and recovery-report.json to the output folder
    #[arg(long)]
    manifest: bool,
    /// Resume an interrupted recovery into the same folder: files already there are
    /// kept once verified (recorded SHA-256, or size and content samples), partial
    /// ones are rewritten
    #[arg(long)]
    resume: bool,
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum SearchEncoding {
    Utf8,
    Utf16le,
    Utf16be,
    Hex,
}

#[derive(Args)]
struct SearchArgs {
    /// Disk image or device to search
    source: PathBuf,
    /// Text or hex pattern to find
    pattern: String,
    /// Pattern encoding
    #[arg(long, value_enum, default_value = "utf8")]
    encoding: SearchEncoding,
    /// Case-insensitive text search
    #[arg(long, short = 'i')]
    ignore_case: bool,
    /// Stop after this many matches
    #[arg(long, short = 'n', default_value_t = 100)]
    limit: u64,
    /// Bytes of context on each side of a match
    #[arg(long, default_value_t = 24)]
    context: usize,
    /// JSON output
    #[arg(long)]
    json: bool,
}

pub(crate) type CliResult<T = ExitCode> = Result<T, EngineError>;

/// Exit status of a hard error (I/O, unreadable source, bad credentials, same-device
/// guard).
pub(crate) const EXIT_ERROR: u8 = 1;
/// Exit status of invalid command-line arguments (clap's usage-error convention).
pub(crate) const EXIT_USAGE: u8 = 2;
/// Exit status of a partial or no-op outcome: a scan stopped early, some files were
/// skipped or failed, an image has unreadable sectors, or there was nothing to repair.
/// Scripts treat it as "check the report" rather than as a failure.
pub(crate) const EXIT_PARTIAL: u8 = 3;

/// [`EXIT_PARTIAL`] as an [`ExitCode`].
pub(crate) fn partial_exit() -> ExitCode {
    ExitCode::from(EXIT_PARTIAL)
}

/// `true` when `--json` was passed to any (sub)command, before a `--` terminator.
fn json_requested(args: &[std::ffi::OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|a| a.as_os_str() != "--")
        .any(|a| a.as_os_str() == "--json")
}

/// Reports a failure as JSON on stdout (for `--json` consumers, who would otherwise
/// see an empty stdout); the human-readable message still goes to stderr.
fn print_json_error(message: &str, exit_code: u8) {
    let v = serde_json::json!({ "error": message, "exitCode": exit_code });
    if let Ok(text) = serde_json::to_string_pretty(&v) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
    }
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let json = json_requested(&args);
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // `--help` / `--version` go to stdout and are not errors.
            if !e.use_stderr() {
                return ExitCode::SUCCESS;
            }
            if json {
                let rendered = e.render().to_string();
                let first = rendered.lines().next().unwrap_or("invalid arguments");
                print_json_error(first.trim_start_matches("error: ").trim(), EXIT_USAGE);
            }
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let result = match cli.cmd {
        Cmd::Devices { smart, json } => devices(smart, json),
        Cmd::Triage(a) => triage::triage(a),
        Cmd::Inspect(a) => inspect(a),
        Cmd::Partitions(a) => partitions::partitions(a),
        Cmd::Unlock(a) => unlock_cmd(a),
        Cmd::Scan(a) => scan(a),
        Cmd::List(a) => list(a),
        Cmd::Diff(a) => sessions::diff(a),
        Cmd::Recover(a) => recover(a),
        Cmd::Mount(a) => mount::mount_cmd(a),
        Cmd::DiffBackup(a) => backup::diff_backup_cmd(a),
        Cmd::Report(a) => report::report_cmd(a),
        Cmd::Image(a) => imaging::image(a),
        Cmd::Mapfile(c) => imaging::mapfile(c),
        Cmd::Search(a) => search_cmd(a),
        Cmd::Raid(c) => raid::raid(c),
        Cmd::VideoReassemble(a) => video::video_reassemble(a),
        Cmd::SqliteCarve(a) => sqlite::sqlite_carve(a),
        Cmd::Chk(a) => ntfs_tools::chk(a),
        Cmd::Esd(a) => ntfs_tools::esd(a),
        Cmd::Dedup(a) => dedup::dedup(a),
        Cmd::Repair(a) => repair::repair(a),
        Cmd::Sessions(c) => sessions::sessions(c),
        Cmd::Completions { shell } => completions(shell),
        Cmd::Man { out_dir } => generate_man(out_dir),
        Cmd::Helper {
            read_only,
            allow_files,
        } => helper(read_only, allow_files),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("bib: {e}");
            if json {
                print_json_error(&e.to_string(), EXIT_ERROR);
            }
            ExitCode::from(EXIT_ERROR)
        }
    }
}

pub(crate) fn print_json<T: Serialize>(v: &T) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, v)?;
    writeln!(out)?;
    Ok(())
}

// ---------------------------------------------------------------- devices / inspect

pub(crate) fn scheme_name(s: PartitionScheme) -> &'static str {
    match s {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Apm => "Apple Partition Map",
        PartitionScheme::OpticalToc => "Optical TOC",
        _ => "no partition table",
    }
}

fn track_mode_name(m: bib_io::TrackMode) -> &'static str {
    match m {
        bib_io::TrackMode::Mode1 => "Mode 1 (2048)",
        bib_io::TrackMode::Mode2Form1 => "Mode 2/Form 1",
        bib_io::TrackMode::Mode2Form2 => "Mode 2/Form 2",
        bib_io::TrackMode::Audio => "Audio (CD-DA)",
        bib_io::TrackMode::Raw => "Raw (2352)",
    }
}

fn history_kind_name(k: bib_fs::HistoryKind) -> &'static str {
    match k {
        bib_fs::HistoryKind::Checkpoint => "checkpoint",
        bib_fs::HistoryKind::Snapshot => "snapshot",
        bib_fs::HistoryKind::Journal => "journal",
        bib_fs::HistoryKind::Generation => "generation",
        bib_fs::HistoryKind::Session => "session",
        bib_fs::HistoryKind::AlternateTree => "alternate tree",
    }
}

/// Prints the optical disc session/track table, each line prefixed with `indent`.
pub(crate) fn print_optical_layout(layout: &bib_io::OpticalLayout, indent: &str) {
    let mut header = format!(
        "{indent}Optical layout: {} session(s), {} track(s), {} sector(s)",
        layout.sessions.len(),
        layout.tracks.len(),
        layout.total_sectors
    );
    match (&layout.disc_title, &layout.disc_performer) {
        (Some(title), Some(perf)) => header.push_str(&format!(" — \"{title}\" by {perf}")),
        (Some(title), None) => header.push_str(&format!(" — \"{title}\"")),
        (None, Some(perf)) => header.push_str(&format!(" — {perf}")),
        (None, None) => {}
    }
    println!("{header}");
    for s in &layout.sessions {
        let end = s.start_lba.saturating_add(s.sector_count);
        println!(
            "{indent}  Session {:>2}: tracks {:02}–{:02}  LBA {}..{} ({} sectors)",
            s.number, s.first_track, s.last_track, s.start_lba, end, s.sector_count
        );
    }
    for t in &layout.tracks {
        let mut meta = String::new();
        match (&t.title, &t.performer) {
            (Some(title), Some(perf)) => meta.push_str(&format!("  \"{title}\" — {perf}")),
            (Some(title), None) => meta.push_str(&format!("  \"{title}\"")),
            (None, Some(perf)) => meta.push_str(&format!("  {perf}")),
            (None, None) => {}
        }
        println!(
            "{indent}  Track {:02} (S{})  {:<13}  LBA {}..{} ({} sectors){meta}",
            t.number,
            t.session,
            track_mode_name(t.mode),
            t.start_lba,
            t.end_lba(),
            t.sector_count
        );
    }
}

fn device_flags(d: &DeviceDescriptor) -> String {
    if d.bus_type == BusType::Virtual {
        return "virtual".into();
    }
    let mut f = vec![if d.is_internal {
        "internal"
    } else {
        "external"
    }];
    if d.is_removable {
        f.push("removable");
    }
    if d.is_optical {
        f.push("optical");
    } else {
        f.push(if d.is_ssd { "SSD" } else { "HDD" });
        if d.trim_likely {
            f.push("TRIM");
        }
    }
    f.join(", ")
}

#[derive(Serialize)]
struct DeviceWithSmart<'a> {
    #[serde(flatten)]
    device: &'a DeviceDescriptor,
    #[serde(skip_serializing_if = "Option::is_none")]
    smart: Option<SmartHealth>,
}

fn smart_label(s: SmartStatus) -> &'static str {
    match s {
        SmartStatus::Healthy => "healthy",
        SmartStatus::Warning => "WARNING",
        SmartStatus::Failing => "FAILING",
        SmartStatus::Unknown => "unavailable",
    }
}

fn devices(smart: bool, json: bool) -> CliResult {
    let devs = bib_engine::list_devices()?;
    let smart_map: Vec<Option<SmartHealth>> = if smart {
        devs.iter()
            .map(|d| {
                if d.is_optical || bib_engine::devices::is_optical_device_path(Path::new(&d.path)) {
                    None
                } else {
                    Some(read_smart_health(&d.path))
                }
            })
            .collect()
    } else {
        vec![None; devs.len()]
    };
    if json {
        if smart {
            let enriched: Vec<DeviceWithSmart<'_>> = devs
                .iter()
                .zip(smart_map)
                .map(|(device, smart)| DeviceWithSmart { device, smart })
                .collect();
            print_json(&enriched)?;
        } else {
            print_json(&devs)?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if devs.is_empty() {
        println!("No drives found. Disk images can be opened directly: bib inspect <image>");
        return Ok(ExitCode::SUCCESS);
    }
    for (d, sh) in devs.iter().zip(smart_map.iter()) {
        let badge = if d.is_optical { " [optical]" } else { "" };
        println!(
            "{:<22} {:>9}  {:<11} {}{badge}  ({})",
            d.path,
            fmt::bytes(d.size_bytes),
            format!("{:?}", d.bus_type).to_ascii_uppercase(),
            d.name,
            device_flags(d)
        );
        if let Some(h) = sh {
            println!("  SMART: {} — {}", smart_label(h.status), h.summary);
            if h.recommend_image_first {
                println!(
                    "  Recommend imaging first: bib image {} <image.img>",
                    d.path
                );
            }
        }
        for p in &d.partitions {
            let fs = p.fs_type.as_deref().unwrap_or("");
            let label = p
                .label
                .as_deref()
                .map(|l| format!("\"{l}\""))
                .unwrap_or_default();
            let mp = p
                .mount_point
                .as_deref()
                .map(|m| format!("on {m}"))
                .unwrap_or_default();
            println!(
                "  {:<20} {:>9}  {:<11} {label} {mp}",
                p.path.as_deref().unwrap_or(&p.id),
                fmt::bytes(p.size_bytes),
                fs
            );
        }
    }
    if devs.iter().any(|d| d.trim_likely) {
        println!(
            "\nNote: TRIM is likely active on marked SSDs. Deleted files may already be zeroed."
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Prints the partitions and filesystems of `info`, each line prefixed with `indent`.
pub(crate) fn print_source_info(info: &SourceInfo, indent: &str) {
    println!(
        "{indent}{} — {}, {}",
        info.path,
        fmt::bytes(info.size_bytes),
        scheme_name(info.scheme)
    );
    if info.descriptor.trim_likely {
        println!("{indent}TRIM is likely enabled: deleted file contents may already be erased.");
    }
    if let Some(layout) = &info.optical_layout {
        print_optical_layout(layout, indent);
    }
    for v in &info.volumes {
        let name = match v.partition {
            Some(n) => format!("#{n}"),
            None => "whole".into(),
        };
        let part = v
            .partition_info
            .as_ref()
            .map(|p| format!("{:?}", p.type_hint))
            .unwrap_or_default();
        match &v.filesystem {
            Some(fs) => {
                let label = fs
                    .label
                    .as_deref()
                    .map(|l| format!(" \"{l}\""))
                    .unwrap_or_default();
                println!(
                    "{indent}  {name:<6} {:<6}{label}  {} at {}  {part}",
                    fs.kind.display_name(),
                    fmt::bytes(v.len_bytes),
                    v.offset_bytes
                );
                if let Some(enc) = fs.encryption_info.as_ref().filter(|_| fs.encrypted) {
                    let mut line = format!("{indent}         encrypted ({})", enc.scheme);
                    if let Some(r) = &enc.hardware_locked_reason {
                        line.push_str(&format!(": {r}"));
                    } else {
                        line.push_str(
                            ": unlock with --password-file, --ask-password or --recovery-key",
                        );
                    }
                    println!("{line}");
                } else if fs.encrypted {
                    println!(
                        "{indent}         encrypted: unlock with --password-file, --ask-password or --recovery-key"
                    );
                }
            }
            None => println!(
                "{indent}  {name:<6} {:<6}  {} at {}  {part}",
                "-",
                fmt::bytes(v.len_bytes),
                v.offset_bytes
            ),
        }
        if !v.history_points.is_empty() {
            let has_optical_history = v.history_points.iter().any(|h| {
                matches!(
                    h.kind,
                    bib_fs::HistoryKind::Session | bib_fs::HistoryKind::AlternateTree
                )
            });
            if has_optical_history {
                println!(
                    "{indent}         {} history point(s) (pass --history-id <id> to `bib scan`):",
                    v.history_points.len()
                );
                for h in &v.history_points {
                    println!(
                        "{indent}           [{}] {}  (--history-id {})",
                        history_kind_name(h.kind),
                        h.label,
                        h.id
                    );
                }
            } else {
                let latest = v
                    .history_points
                    .iter()
                    .map(|h| h.sequence)
                    .max()
                    .unwrap_or(0);
                println!(
                    "{indent}         {} history point(s), newest #{latest}: {}",
                    v.history_points.len(),
                    v.history_points
                        .iter()
                        .map(|h| h.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        if let Some(e) = &v.open_error {
            println!("{indent}         could not open: {e}");
        }
    }
    for w in &info.warnings {
        println!("{indent}warning: {w}");
    }
}

/// Prints an encrypted container and, once unlocked, what it holds.
fn print_container(c: &ContainerReport, source: &Path) {
    let mut line = format!("  {}", c.title());
    if let Some(cipher) = &c.info.cipher {
        line.push_str(&format!(", {cipher}"));
    }
    if let Some(label) = &c.info.label {
        line.push_str(&format!(", \"{label}\""));
    }
    if let Some(uuid) = &c.info.uuid {
        line.push_str(&format!(", {uuid}"));
    }
    println!("{line}");
    let active: Vec<&str> = c
        .info
        .key_slots
        .iter()
        .filter(|k| k.active)
        .map(|k| k.kind.as_str())
        .collect();
    if !active.is_empty() {
        println!(
            "         {} key slot(s): {}",
            active.len(),
            active.join(", ")
        );
    }
    for w in &c.info.warnings {
        println!("         note: {w}");
    }
    if let Some(e) = &c.unlock_error {
        println!("         could not unlock: {e}");
    }
    match &c.contents {
        Some(inner) => {
            println!(
                "         unlocked{}: {} of plaintext",
                c.volume
                    .map(|v| format!(" ({v} volume)"))
                    .unwrap_or_default(),
                fmt::bytes(c.plaintext_bytes.unwrap_or(0))
            );
            print_source_info(inner, "         ");
        }
        None if c.unlock_error.is_none() => {
            let sel = c
                .location
                .partition
                .map_or_else(String::new, |n| format!(" -p {n}"));
            println!(
                "         unlock: bib unlock {}{sel} --ask-password{}",
                source.display(),
                if c.info.certain { "" } else { " --veracrypt" }
            );
        }
        None => {}
    }
}

#[derive(Serialize)]
struct InspectReport {
    #[serde(flatten)]
    info: SourceInfo,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    encrypted_containers: Vec<ContainerReport>,
}

fn inspect(a: InspectArgs) -> CliResult {
    let registry = default_registry();
    let source = Source::open(&a.source)?;
    let info = source.inspect(&registry);
    let secrets = a.unlock.secrets(&a.source.display().to_string())?;
    let containers = crypto::inspect_containers(&source, &a.unlock, &secrets, &registry);
    if a.json {
        print_json(&InspectReport {
            info,
            encrypted_containers: containers,
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    print_source_info(&info, "");
    if !containers.is_empty() {
        println!("Encrypted containers:");
        for c in &containers {
            print_container(c, &a.source);
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct UnlockReport {
    container: ContainerReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<imaging::ImageJsonOwned>,
}

fn unlock_cmd(a: UnlockCmdArgs) -> CliResult {
    let registry = default_registry();
    let sel = Selection::new(a.partition, a.whole);
    let outer = Source::open(&a.source)?;
    if let Some(out) = &a.output {
        bib_engine::guard_output_file(&outer, out, a.allow_same_device)?;
    }
    let OpenedSource {
        source, container, ..
    } = crypto::open_for_scan(outer, sel, &a.unlock, true)?;
    let Some(mut container) = container else {
        let hint = if a.unlock.wants_veracrypt() {
            ""
        } else {
            " (VeraCrypt/TrueCrypt volumes have no signature: add --veracrypt)"
        };
        return Err(EngineError::NotFound(format!(
            "no encrypted container found on {}{hint}",
            a.source.display()
        )));
    };
    let mut image = None;
    if let Some(out) = &a.output {
        let dev = source.device();
        let outcome = imaging::RescueJob {
            dest: out,
            mapfile: None,
            report_path: None,
            opts: bib_io::ImagingOptions {
                overwrite: a.overwrite,
                ..bib_io::ImagingOptions::default()
            },
            reverse: false,
            quiet: a.json,
        }
        .run(dev.as_ref())?;
        image = Some(imaging::ImageJsonOwned::new(outcome, out));
    } else {
        container.contents = Some(source.inspect(&registry));
    }
    let ok = image.as_ref().is_none_or(|i| i.report.completed);
    if a.json {
        print_json(&UnlockReport { container, image })?;
    } else {
        println!(
            "Unlocked the {}{} — {} of plaintext",
            container.title(),
            container
                .volume
                .map(|v| format!(" ({v} volume)"))
                .unwrap_or_default(),
            fmt::bytes(container.plaintext_bytes.unwrap_or(0))
        );
        if let Some(inner) = &container.contents {
            print_source_info(inner, "  ");
        }
        if let Some(i) = &image {
            println!(
                "Wrote the decrypted volume ({}) to {} — it holds plaintext, keep it safe",
                fmt::bytes(i.report.rescued_bytes),
                i.path.display()
            );
        }
        let sel = container
            .location
            .partition
            .map_or_else(String::new, |n| format!(" -p {n}"));
        println!(
            "Next: bib scan {}{sel} <same credentials>",
            a.source.display()
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        partial_exit()
    })
}

// ---------------------------------------------------------------- scan

/// `<source name>.bibscan`.
fn session_file_name(source: &Path) -> String {
    let stem = source
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "scan".into());
    format!("{stem}.bibscan")
}

/// Per-user folders a session can fall back to, most specific first.
fn fallback_session_dirs() -> Vec<PathBuf> {
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let mut dirs = Vec::new();
    if cfg!(windows) {
        if let Some(d) = env_dir("LOCALAPPDATA") {
            dirs.push(d.join("BringItBack").join("sessions"));
        }
    } else if cfg!(target_os = "macos") {
        if let Some(h) = env_dir("HOME") {
            dirs.push(h.join("Library/Caches/BringItBack/sessions"));
        }
    } else if let Some(d) = env_dir("XDG_CACHE_HOME") {
        dirs.push(d.join("bringitback/sessions"));
    } else if let Some(h) = env_dir("HOME") {
        dirs.push(h.join(".cache/bringitback/sessions"));
    }
    dirs.push(std::env::temp_dir().join("bringitback-sessions"));
    dirs
}

/// Where `bib scan` keeps its session when `--session` is omitted: `<source name>.bibscan`
/// in the current folder, unless that folder is on the drive being scanned (for example
/// `cd /Volumes/USB && bib scan /dev/disk4s1`): writing there could overwrite the very
/// files being recovered, so the session goes to a per-user cache folder on another
/// drive instead, with a notice. When no such folder exists the scan is refused.
fn default_session_path(outer: &Source, source_path: &Path) -> CliResult<PathBuf> {
    let name = session_file_name(source_path);
    let cwd = std::env::current_dir()?;
    // Disk images are only read: a session next to one cannot overwrite its contents.
    if !matches!(outer.origin(), bib_engine::SourceOrigin::RawDevice(_))
        || bib_engine::check_destination(outer, &cwd, false).is_ok()
    {
        return Ok(PathBuf::from(name));
    }
    for dir in fallback_session_dirs() {
        // Check before creating anything, so nothing is written to the source drive.
        if bib_engine::check_destination(outer, &dir, false).is_err()
            || std::fs::create_dir_all(&dir).is_err()
        {
            continue;
        }
        let path = dir.join(&name);
        eprintln!(
            "bib: the current folder is on the drive being scanned, so the session is saved \
             to {} instead (pass --session to choose another file; list it with \
             `bib sessions list --dir {}`)",
            path.display(),
            sessions::shell_quote(&dir.to_string_lossy())
        );
        return Ok(path);
    }
    Err(EngineError::SameDevice(format!(
        "refusing to save the scan session in {}: it is on the drive being scanned, and \
         writing there can overwrite the files you are trying to get back. Pass \
         --session <file> on another drive",
        cwd.display()
    )))
}

/// Refuses an explicit `--session` file on the drive being scanned (a raw device;
/// sessions next to an image file are fine), unless `allow` is set, which only warns.
fn check_session_location(outer: &Source, session: &Path, allow: bool) -> CliResult<()> {
    if !matches!(outer.origin(), bib_engine::SourceOrigin::RawDevice(_)) {
        return Ok(());
    }
    let Err(e) = bib_engine::check_destination(outer, session, false) else {
        return Ok(());
    };
    if allow {
        eprintln!(
            "bib: warning: the session file {} may be on the drive being scanned; writing \
             there can overwrite deleted files",
            session.display()
        );
        return Ok(());
    }
    Err(EngineError::SameDevice(format!(
        "refusing to save the scan session at {}: {e}. Writing to the drive being scanned \
         can overwrite the files you are trying to get back; choose a session file on \
         another drive (or pass --allow-same-device)",
        session.display()
    )))
}

fn remove_session(path: &Path) -> CliResult<()> {
    if path.exists() {
        if !ScanSession::is_session_file(path) {
            return Err(EngineError::InvalidArgument(format!(
                "{} exists and is not a scan session; not replacing it",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }
    for ext in ["-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(ext);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    Ok(())
}

/// Runs a scan with live progress on stderr.
fn run_scan(
    source: &Source,
    config: &ScanConfig,
    session: &mut ScanSession,
    quiet: bool,
) -> CliResult<bib_engine::ScanSummary> {
    let mut progress = fmt::Progress::new(quiet);
    let mut phase = String::new();
    let mut entries = 0u64;
    let mut carved = 0u64;
    let mut warnings = Vec::new();
    let summary =
        Scanner::new(default_registry()).run(source, config, session, &mut |ev| match ev {
            EngineEvent::Started(s) => {
                if !quiet {
                    let fs = s
                        .filesystem
                        .as_ref()
                        .map(|f| f.kind.display_name())
                        .unwrap_or("no filesystem");
                    eprintln!(
                        "{} {} ({fs}, {}){}",
                        if s.resumed { "Resuming" } else { "Scanning" },
                        describe_target(&s.target),
                        fmt::bytes(s.target.len_bytes),
                        if config.mode.carves() {
                            ", carving"
                        } else {
                            ""
                        }
                    );
                }
            }
            EngineEvent::PhaseChanged { phase: p } => phase = p,
            EngineEvent::Progress(p) => {
                entries = p.entries_found;
                carved = p.carved_found;
                let label = if p.phase.is_empty() { &phase } else { &p.phase };
                let size = if p.phase == "carving" {
                    format!(
                        " {} / {}",
                        fmt::bytes(p.bytes_done),
                        fmt::bytes(p.bytes_total)
                    )
                } else {
                    String::new()
                };
                progress.update(
                    &format!(
                        "{label:<12} {}{size} · {} files · {} carved",
                        fmt::percent(p.bytes_done, p.bytes_total),
                        fmt::count(entries),
                        fmt::count(carved)
                    ),
                    false,
                );
            }
            EngineEvent::EntriesBatch(b) => entries += b.len() as u64,
            EngineEvent::Warning(w) => warnings.push(w),
            _ => {}
        });
    progress.finish();
    if !quiet {
        for w in warnings.iter().take(20) {
            eprintln!("warning: {w}");
        }
        if warnings.len() > 20 {
            eprintln!("… {} more warnings in the session", warnings.len() - 20);
        }
    }
    summary
}

#[derive(Serialize)]
struct ScanReport {
    summary: bib_engine::ScanSummary,
    stats: bib_engine::SessionStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<bib_engine::VerifyReport>,
}

fn scan(a: ScanArgs) -> CliResult {
    let outer = Source::open(&a.source)?;
    let path = match &a.session {
        Some(p) => {
            check_session_location(&outer, p, a.allow_same_device)?;
            p.clone()
        }
        None => default_session_path(&outer, &a.source)?,
    };

    let (source, in_container, creds) = if !a.pool.is_empty() {
        let mut devs = vec![outer.device()];
        for extra in &a.pool {
            let member = Source::open(extra)?;
            if let Some(p) = &a.session {
                check_session_location(&member, p, a.allow_same_device)?;
            }
            devs.push(member.device());
        }
        let reg = default_registry();
        let label = format!("{} (+{} pool member(s))", a.source.display(), a.pool.len());
        let pool_src = Source::open_multi_pool(devs, label, &reg)?;
        let creds = a
            .unlock
            .secrets(&a.source.display().to_string())?
            .engine_credentials();
        (pool_src, false, creds)
    } else if a.wd_bridge {
        let secrets = a.unlock.secrets(&a.source.display().to_string())?;
        let reg = default_registry();
        let unlocked = Source::open_wd_bridge(outer.device(), secrets.passphrase_str(), &reg)?;
        if !a.json {
            eprintln!("Unlocked WD USB bridge on {}", a.source.display());
        }
        (unlocked, false, None)
    } else if a.stitch {
        let layouts = bib_io::scan_for_interrupted_moves(outer.device().as_ref());
        let layout = layouts.first().ok_or_else(|| {
            EngineError::NotFound(format!(
                "no interrupted partition move detected on {}",
                a.source.display()
            ))
        })?;
        let reg = default_registry();
        let stitched = Source::open_stitched(outer.device(), layout, &reg)?;
        if !a.json {
            eprintln!(
                "Stitched interrupted {} partition move ({}) on {}",
                layout.fs_hint,
                fmt::bytes(layout.total_len),
                a.source.display()
            );
        }
        let OpenedSource {
            source,
            container,
            engine_credentials,
        } = crypto::open_for_scan(stitched, a.target.selection(), &a.unlock, a.json)?;
        (source, container.is_some(), engine_credentials)
    } else {
        let OpenedSource {
            source,
            container,
            engine_credentials,
        } = crypto::open_for_scan(outer, a.target.selection(), &a.unlock, a.json)?;
        (source, container.is_some(), engine_credentials)
    };

    if a.new {
        remove_session(&path)?;
    }
    let mut session = ScanSession::open_or_create(&path)?;
    let config = a.target.config(creds.clone(), in_container)?;
    let summary = run_scan(&source, &config, &mut session, a.json);
    sessions::register(&path, &session);
    let summary = summary?;
    let verified = if a.verify && summary.status == ScanStatus::Completed {
        let reg = default_registry();
        let ctx = RecoveryContext::with_source(&reg, session, source, creds.as_ref())?;
        let r = verify_deleted(&ctx, 50_000, &|| false)?;
        let stats = ctx.session().get_stats()?;
        return finish_scan(a.json, &path, &config, summary, stats, Some(r));
    } else {
        None
    };
    let stats = session.get_stats()?;
    finish_scan(a.json, &path, &config, summary, stats, verified)
}

fn finish_scan(
    json: bool,
    path: &Path,
    config: &ScanConfig,
    summary: bib_engine::ScanSummary,
    stats: bib_engine::SessionStats,
    verified: Option<bib_engine::VerifyReport>,
) -> CliResult {
    let code = match summary.status {
        ScanStatus::Completed => ExitCode::SUCCESS,
        _ => partial_exit(),
    };
    if json {
        print_json(&ScanReport {
            summary,
            stats,
            verified,
        })?;
        return Ok(code);
    }
    let status = match summary.status {
        ScanStatus::Completed => "Scan complete",
        ScanStatus::Cancelled => "Scan stopped (resume with the same command)",
        ScanStatus::Failed => "Scan failed (resume with the same command)",
        ScanStatus::Running => "Scan interrupted",
    };
    println!("{status} in {:.1}s", summary.elapsed_ms as f64 / 1000.0);
    println!(
        "  {} files ({}), {} deleted ({})",
        fmt::count(stats.files),
        fmt::bytes(stats.total_bytes),
        fmt::count(stats.deleted_files),
        fmt::bytes(stats.deleted_bytes)
    );
    if stats.carved_files > 0 || config.mode.carves() {
        println!(
            "  {} carved files, {} duplicates of files found by name",
            fmt::count(stats.carved_files),
            fmt::count(stats.carved_duplicates)
        );
    }
    if let Some(v) = verified {
        println!(
            "  verified {} deleted: {} intact, {} zeroed (TRIM), {} mismatched",
            fmt::count(v.checked),
            fmt::count(v.verified),
            fmt::count(v.zeroed),
            fmt::count(v.mismatched)
        );
    }
    if let Some(e) = &summary.error {
        println!("  error: {e}");
    }
    println!("Session saved to {}", path.display());
    println!(
        "Next: bib list {0}   ·   bib recover {0} --out <folder on another drive>",
        path.display()
    );
    Ok(code)
}

// ---------------------------------------------------------------- list

fn status_of(e: &SessionEntry) -> String {
    if let Some(c) = &e.carved {
        return if c.overlaps_known_extent {
            "carved*".into()
        } else {
            "carved".into()
        };
    }
    let base = if e.deleted { "deleted" } else { "live" };
    match e.health {
        RecoveryHealth::Partial { intact_ratio } if e.deleted => {
            format!("{base} {:.0}%", intact_ratio * 100.0)
        }
        RecoveryHealth::Overwritten if e.deleted => format!("{base}, overwritten"),
        _ => base.into(),
    }
}

fn list(a: ListArgs) -> CliResult {
    let session = ScanSession::open(&a.session)?;
    let mut filter = a.filter.filter();
    if !a.folders {
        filter.kind = Some(EntryKind::File);
    }
    filter.sort = match a.sort {
        SortArg::Path => SortKey::Path,
        SortArg::Name => SortKey::Name,
        SortArg::Size => SortKey::Size,
        SortArg::Modified => SortKey::Modified,
    };
    filter.descending = a.desc;
    filter.offset = a.offset;
    filter.limit = a.limit.max(1);
    let page = session.query_entries(&filter)?;
    if a.json {
        print_json(&page)?;
        return Ok(ExitCode::SUCCESS);
    }
    if page.entries.is_empty() {
        println!("No matching entries.");
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:>8}  {:>9}  {:<16}  {:<10}  PATH",
        "ID", "SIZE", "MODIFIED", "STATUS"
    );
    for e in &page.entries {
        let size = if e.kind == EntryKind::Directory {
            "-".into()
        } else {
            fmt::bytes(e.size)
        };
        println!(
            "{:>8}  {:>9}  {:<16}  {:<10}  {}",
            e.id,
            size,
            fmt::date(e.modified),
            status_of(e),
            e.path
        );
    }
    let first = page.offset + 1;
    let last = page.offset + page.entries.len() as u64;
    println!(
        "Showing {}–{} of {}{}",
        fmt::count(first),
        fmt::count(last),
        fmt::count(page.total),
        if last < page.total {
            format!(" (next: --offset {last})")
        } else {
            String::new()
        }
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- recover

/// Opens a saved session for reading file contents, unlocking the encrypted container it
/// scanned if there was one (returned as the outer source, for destination checks).
pub(crate) fn open_context(
    session_path: &Path,
    unlock: &UnlockArgs,
) -> CliResult<(RecoveryContext, Option<Source>)> {
    let registry = default_registry();
    let session = ScanSession::open(session_path)?;
    let meta = session
        .scan_meta()?
        .ok_or_else(|| EngineError::InvalidArgument("the session holds no scan".into()))?;
    match crypto::reopen_session_source(&meta.source_path, unlock)? {
        Some((outer, inner)) => Ok((
            RecoveryContext::with_source(&registry, session, inner, None)?,
            Some(outer),
        )),
        None => {
            let creds = unlock.secrets(&meta.source_path)?.engine_credentials();
            Ok((
                RecoveryContext::open(&registry, session, creds.as_ref())?,
                None,
            ))
        }
    }
}

fn select_ids(ctx: &RecoveryContext, a: &RecoverArgs) -> CliResult<(Vec<i64>, bool)> {
    let session = ctx.session();
    if !a.ids.is_empty() || !a.paths.is_empty() {
        let mut ids = a.ids.clone();
        for p in &a.paths {
            let p = if p.starts_with('/') {
                p.trim_end_matches('/').to_string()
            } else {
                format!("/{}", p.trim_end_matches('/'))
            };
            let found = session.find_by_path(&p)?;
            if found.is_empty() {
                return Err(EngineError::NotFound(format!(
                    "no entry at {p} (see bib list)"
                )));
            }
            ids.extend(found.iter().map(|e| e.id));
        }
        return Ok((ids, a.full_paths));
    }
    // Everything matching the filters, with full paths.
    let mut filter = a.filter.filter();
    filter.kind = Some(EntryKind::File);
    filter.limit = bib_engine::session::MAX_PAGE;
    let mut ids = Vec::new();
    loop {
        let page = session.query_entries(&filter)?;
        let n = page.entries.len() as u64;
        ids.extend(page.entries.into_iter().map(|e| e.id));
        filter.offset += n;
        if n == 0 || filter.offset >= page.total {
            break;
        }
    }
    Ok((ids, true))
}

fn recover(a: RecoverArgs) -> CliResult {
    let registry = default_registry();
    let ctx = if ScanSession::is_session_file(&a.input) {
        let (ctx, outer) = open_context(&a.input, &a.unlock)?;
        if let Some(outer) = &outer {
            // The plaintext source cannot tell where it lives: check the outer one.
            bib_engine::check_destination(outer, &a.out, a.allow_same_device)?;
        }
        ctx
    } else {
        let outer = Source::open(&a.input)?;
        // Refuse a bad destination before spending time on the scan.
        bib_engine::check_destination(&outer, &a.out, a.allow_same_device)?;
        let OpenedSource {
            source,
            container,
            engine_credentials: creds,
        } = crypto::open_for_scan(outer, a.target.selection(), &a.unlock, a.json)?;
        let mut session = ScanSession::in_memory()?;
        let summary = run_scan(
            &source,
            &a.target.config(creds.clone(), container.is_some())?,
            &mut session,
            a.json,
        )?;
        if summary.status != ScanStatus::Completed {
            return Err(EngineError::InvalidArgument(format!(
                "the scan did not complete: {}",
                summary.error.unwrap_or_else(|| "stopped".into())
            )));
        }
        RecoveryContext::with_source(&registry, session, source, creds.as_ref())?
    };
    let (ids, preserve_paths) = select_ids(&ctx, &a)?;
    if ids.is_empty() {
        if a.json {
            print_json(&bib_engine::ExportReport::default())?;
        } else {
            println!("Nothing to recover with these filters.");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let opts = ExportOptions {
        conflict: a.conflict.into(),
        allow_same_device: a.allow_same_device,
        preserve_paths,
        unhide_dot_folders: a.unhide_dot_folders,
        deleted_only: a.filter.deleted_only,
        write_manifest: a.manifest,
        resume: a.resume,
        ..ExportOptions::default()
    };
    let mut progress = fmt::Progress::new(a.json);
    let report = export_entries(&ctx, &ids, &a.out, &opts, &mut |p| {
        progress.update(
            &format!(
                "Recovering {}/{} files · {} / {}",
                fmt::count(p.files_done),
                fmt::count(p.files_total),
                fmt::bytes(p.bytes_done),
                fmt::bytes(p.bytes_total)
            ),
            false,
        );
    })?;
    progress.finish();
    let code = if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        partial_exit()
    };
    if a.json {
        print_json(&report)?;
        return Ok(code);
    }
    println!(
        "Recovered {} files ({}) to {}",
        fmt::count(report.files_recovered),
        fmt::bytes(report.bytes_written),
        report.out_dir
    );
    if report.resumed > 0 {
        println!(
            "  {} already there from an earlier run (verified)",
            fmt::count(report.resumed)
        );
    }
    if !report.skipped.is_empty() {
        println!("  {} skipped", fmt::count(report.skipped.len() as u64));
    }
    if let Some(m) = &report.manifest_path {
        println!("  manifest: {m}");
    }
    if !opts.unhide_dot_folders {
        let mut hidden_dirs: Vec<String> = Vec::new();
        for f in &report.files {
            for seg in f.path.split('/').rev().skip(1) {
                if seg.starts_with('.') && !hidden_dirs.iter().any(|h| h == seg) {
                    hidden_dirs.push(seg.to_string());
                }
            }
        }
        if !hidden_dirs.is_empty() {
            let sample: Vec<&str> = hidden_dirs.iter().take(3).map(String::as_str).collect();
            let suffix = if hidden_dirs.len() > 3 { ", …" } else { "" };
            println!(
                "  note: some files were restored inside hidden folder(s) ({}{suffix}); \
                 re-run with --unhide-dot-folders to rename leading-dot folders for visibility in Finder/file managers",
                sample.join(", ")
            );
        }
    }
    for e in report.errors.iter().take(20) {
        println!("  failed: {} — {}", e.path, e.reason);
    }
    if report.errors.len() > 20 {
        println!("  … {} more failures", report.errors.len() - 20);
    }
    Ok(code)
}

// ---------------------------------------------------------------- search

#[derive(Serialize)]
struct SearchHitJson {
    offset: u64,
    length: usize,
    context_offset: u64,
    preview: String,
}

#[derive(Serialize)]
struct SearchReportJson {
    hits: Vec<SearchHitJson>,
    total_hits: u64,
    bytes_scanned: u64,
    hit_limit_reached: bool,
    unreadable_bytes: u64,
}

fn ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7F).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn search_cmd(a: SearchArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    let query = match a.encoding {
        SearchEncoding::Utf8 => SearchQuery::Utf8 {
            text: a.pattern,
            case_insensitive: a.ignore_case,
        },
        SearchEncoding::Utf16le => SearchQuery::Utf16Le {
            text: a.pattern,
            case_insensitive: a.ignore_case,
        },
        SearchEncoding::Utf16be => SearchQuery::Utf16Be {
            text: a.pattern,
            case_insensitive: a.ignore_case,
        },
        SearchEncoding::Hex => SearchQuery::parse_hex(&a.pattern)
            .map_err(|e| EngineError::InvalidArgument(e.to_string()))?,
    };
    let opts = SearchOptions {
        max_hits: a.limit.max(1),
        context_bytes: a.context,
        ..SearchOptions::default()
    };
    let dev = source.raw_device();
    let mut hits = Vec::new();
    let summary = search_raw(&dev, &query, &opts, |h| {
        hits.push(SearchHitJson {
            offset: h.offset,
            length: h.length,
            context_offset: h.context_offset,
            preview: ascii_preview(&h.context),
        });
    })?;
    if a.json {
        print_json(&SearchReportJson {
            hits,
            total_hits: summary.hits,
            bytes_scanned: summary.bytes_scanned,
            hit_limit_reached: summary.hit_limit_reached,
            unreadable_bytes: summary.unreadable_bytes,
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    if hits.is_empty() {
        println!(
            "No matches in {} ({}).",
            a.source.display(),
            fmt::bytes(summary.bytes_scanned)
        );
        return Ok(ExitCode::SUCCESS);
    }
    for h in &hits {
        println!("{:#014x}  {:>4} B  {}", h.offset, h.length, h.preview);
    }
    println!(
        "{} match(es) across {}{}",
        fmt::count(summary.hits),
        fmt::bytes(summary.bytes_scanned),
        if summary.hit_limit_reached {
            " (limit reached; pass --limit to see more)"
        } else {
            ""
        }
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- completions / man

fn completions(shell: Shell) -> CliResult {
    let mut cmd = Cli::command();
    let mut out = std::io::stdout().lock();
    clap_complete::generate(shell, &mut cmd, "bib", &mut out);
    Ok(ExitCode::SUCCESS)
}

fn generate_man(out_dir: Option<PathBuf>) -> CliResult {
    let cmd = Cli::command();
    match out_dir {
        None => {
            let mut out = std::io::stdout().lock();
            clap_mangen::Man::new(cmd).render(&mut out)?;
        }
        Some(dir) => {
            std::fs::create_dir_all(&dir)?;
            let mut buf = Vec::new();
            clap_mangen::Man::new(cmd.clone()).render(&mut buf)?;
            std::fs::write(dir.join("bib.1"), &buf)?;
            for sub in cmd.get_subcommands() {
                if sub.is_hide_set() {
                    continue;
                }
                let name = format!("bib-{}", sub.get_name());
                let mut page = Vec::new();
                clap_mangen::Man::new(sub.clone())
                    .title(name.to_ascii_uppercase())
                    .render(&mut page)?;
                std::fs::write(dir.join(format!("{name}.1")), &page)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- helper

fn helper(read_only: bool, allow_files: bool) -> CliResult {
    if !read_only {
        return Err(EngineError::InvalidArgument(
            "the helper only runs with --read-only".into(),
        ));
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(
        &mut stdin.lock(),
        &mut stdout.lock(),
        &HelperPolicy {
            allow_regular_files: allow_files,
        },
    )?;
    Ok(ExitCode::SUCCESS)
}
