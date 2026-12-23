//! Safe recovery export.
//!
//! [`export_entries`] copies files, lists of entries or whole folder trees out of a scan
//! to a destination folder, preserving the folder hierarchy and modification times.
//!
//! Safety rules:
//!
//! * **Never onto the source.** [`check_destination`] refuses a destination on the same
//!   physical disk as a raw-device source (resolved through partitions, device-mapper,
//!   md and APFS containers), or inside the folder holding a source image, unless
//!   [`ExportOptions::allow_same_device`] is set. Symbolic links on the way, even
//!   dangling ones, are resolved first. When the check cannot be completed for a raw
//!   device (FUSE, bind mounts, shares served by this machine, ...), the export is
//!   refused too. Single output files go through [`guard_output_file`] and
//!   [`open_output_file`].
//! * **Untrusted names.** Every path component comes from on-disk metadata and is
//!   sanitized (no separators, `..`, control or reserved characters, Windows device
//!   names); paths are built component by component under the destination, so nothing
//!   can escape it. Existing symbolic links in the way are never followed.
//! * Symbolic links in the scan are reported as skipped rather than recreated.
//! * **Atomic files.** Every file is written to a new temporary sibling, flushed to
//!   disk (`fsync`) and only then published under its name, so a crash, a quit or a
//!   read error never leaves a truncated file behind. With
//!   [`ConflictPolicy::Overwrite`] the published file replaces an existing one by
//!   rename (replacing a symbolic link planted in the way instead of following it);
//!   otherwise it is linked in without ever replacing anything.
//! * **No clobbering.** Two entries of the same export that map to the same name, even
//!   differing only in case (APFS, NTFS and exFAT ignore case), are never written over
//!   each other: the second gets a numbered name, as with [`ConflictPolicy::KeepBoth`].
//! * **Source order.** Files are read in the order their content lies on the source
//!   (fewer seeks on hard disks), and reading the next file overlaps with hashing and
//!   writing the current one.
//!
//! With [`ExportOptions::write_manifest`], every recovered file is hashed while it is
//! written and the destination receives `recovery-manifest.sha256` (`sha256sum -c`
//! format: `<sha256>  <relative path>`) and `recovery-report.json` (what was recovered,
//! from where, and what was skipped or failed).
//!
//! With [`ExportOptions::resume`], an interrupted export into the same folder carries
//! on where it stopped: a file already at its destination is kept (and counted in
//! [`ExportReport::resumed`]) only once verified, against the SHA-256 recorded by the
//! earlier run's own `recovery-report.json` / `recovery-manifest.sha256` (other
//! checksum lists are never trusted), or, when nothing was recorded, by comparing its
//! entire content with the source. A file the earlier run recorded that no longer
//! matches is rewritten (atomically); any other existing file, whether empty, a prefix
//! of the content or something else of the user's, is never replaced because of
//! `resume`: the conflict policy applies to it as usual.
//!
//! The manifest (`# bib-provenance: <hex>` header line, a comment to `sha256sum -c`) and
//! the report (`provenance`) record a fingerprint of the source they were recovered
//! from ([`provenance_of`]). `resume` only trusts what an earlier run recorded when that
//! fingerprint matches the current source, so resuming a different drive into a folder
//! holding another drive's recovery never treats that recovery's files as stale (and
//! never rewrites them): they are left alone like any other existing file.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bib_fs::{EntryKind, EntrySource, RecoveryHealth};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::devices::{Source, SourceOrigin};
use crate::error::{EngineError, Result};
use crate::preview::{ContentReader, RecoveryContext};
use crate::session::{ContentLocation, SessionEntry};

/// What to do when a destination file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Write `name (1).ext`, `name (2).ext`, ...
    #[default]
    KeepBoth,
    /// Leave a file that existed before the export and report the entry as skipped
    /// (two entries of the same export never skip each other: the second gets a
    /// numbered name).
    Skip,
    /// Replace the existing file (never through a symbolic link).
    Overwrite,
}

impl ConflictPolicy {
    /// Parses `keep-both`, `skip` or `overwrite`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "keep-both" | "keepboth" | "rename" => Some(ConflictPolicy::KeepBoth),
            "skip" => Some(ConflictPolicy::Skip),
            "overwrite" | "replace" => Some(ConflictPolicy::Overwrite),
            _ => None,
        }
    }
}

/// Options of [`export_entries`].
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Name conflicts.
    pub conflict: ConflictPolicy,
    /// Allow writing to the source disk (or the folder of a source image). Off by
    /// default: writing there can overwrite the very data being recovered.
    pub allow_same_device: bool,
    /// Recreate each entry's full path under the destination instead of placing the
    /// selected entries at its top level.
    pub preserve_paths: bool,
    /// Replace a leading `.` with `_` on recreated directory components (e.g. `.Trashes`
    /// → `_Trashes`) so recovered folders stay visible in Finder and file managers and
    /// cannot collide with a destination volume's system dot-folders. Filenames (e.g.
    /// `.env`) and `RecoveredFile::original_path` are untouched.
    pub unhide_dot_folders: bool,
    /// When expanding folders, only export deleted files.
    pub deleted_only: bool,
    /// Include partially overwritten files (default `true`). When `false`, files with
    /// `RecoveryHealth::Partial` or `Overwritten` are skipped even inside expanded folders.
    pub include_partial: bool,
    /// Restore modification times.
    pub set_times: bool,
    /// Cooperative cancellation.
    pub stop_flag: Arc<AtomicBool>,
    /// Hash every recovered file and write [`MANIFEST_NAME`] and [`REPORT_NAME`] into
    /// the destination folder.
    pub write_manifest: bool,
    /// Resume an interrupted export into the same destination: keep files already
    /// there once verified, rewrite partial ones (see the [module documentation](self)).
    pub resume: bool,
}

/// File name of the SHA-256 manifest written by [`ExportOptions::write_manifest`].
pub const MANIFEST_NAME: &str = "recovery-manifest.sha256";
/// File name of the JSON report written by [`ExportOptions::write_manifest`].
pub const REPORT_NAME: &str = "recovery-report.json";

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            conflict: ConflictPolicy::KeepBoth,
            allow_same_device: false,
            preserve_paths: false,
            unhide_dot_folders: false,
            deleted_only: false,
            include_partial: true,
            set_times: true,
            stop_flag: Arc::new(AtomicBool::new(false)),
            write_manifest: false,
            resume: false,
        }
    }
}

/// Progress of an export.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExportProgress {
    /// Files finished (recovered, skipped or failed).
    pub files_done: u64,
    /// Files to export.
    pub files_total: u64,
    /// Bytes written so far.
    pub bytes_done: u64,
    /// Bytes to export.
    pub bytes_total: u64,
    /// Path of the entry being exported.
    pub current: String,
}

/// An entry that was skipped or failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportIssue {
    /// Session id.
    pub entry_id: i64,
    /// Entry path in the scan.
    pub path: String,
    /// What happened.
    pub reason: String,
}

/// Outcome of [`export_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExportReport {
    /// Destination folder.
    pub out_dir: String,
    /// Files written completely.
    pub files_recovered: u64,
    /// Subset of `files_recovered` whose recorded health was partial.
    pub partial_recovered: u64,
    /// Folders created.
    pub dirs_created: u64,
    /// Bytes written.
    pub bytes_written: u64,
    /// Entries not exported by policy (conflicts, symbolic links, ...).
    pub skipped: Vec<ExportIssue>,
    /// Entries that failed.
    pub errors: Vec<ExportIssue>,
    /// `true` when stopped through the stop flag.
    pub cancelled: bool,
    /// Every file written. `sha256` is filled in only with
    /// [`ExportOptions::write_manifest`] (empty otherwise).
    pub files: Vec<RecoveredFile>,
    /// The manifest written, if any.
    pub manifest_path: Option<String>,
    /// The JSON report written, if any.
    pub report_path: Option<String>,
    /// Files already present and verified at their destination
    /// ([`ExportOptions::resume`]): kept as they were, listed in `files`, and not
    /// counted in `files_recovered`.
    #[serde(default)]
    pub resumed: u64,
}

/// One file written by an export.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecoveredFile {
    /// Path relative to the destination folder, `/`-separated.
    pub path: String,
    /// Lowercase hex SHA-256 of the written bytes (empty when no manifest was asked for).
    pub sha256: String,
    /// Bytes written.
    pub size: u64,
    /// Session id of the entry.
    pub entry_id: i64,
    /// Path of the entry in the scan.
    pub original_path: String,
    /// How the entry was found.
    pub source: EntrySource,
    /// Health state recorded by the scan (`intact`, `partial`, ...).
    pub health: String,
}

#[derive(Serialize)]
struct ReportDoc<'a> {
    tool: &'static str,
    version: &'static str,
    generated_at_ms: i64,
    source: String,
    session: Option<String>,
    provenance: &'a str,
    out_dir: &'a str,
    files_recovered: u64,
    resumed: u64,
    bytes_written: u64,
    cancelled: bool,
    manifest: String,
    files: &'a [RecoveredFile],
    skipped: &'a [ExportIssue],
    errors: &'a [ExportIssue],
}

fn health_name(h: &RecoveryHealth) -> String {
    match h {
        RecoveryHealth::Intact => "intact".into(),
        RecoveryHealth::Partial { .. } => "partial".into(),
        RecoveryHealth::Overwritten => "overwritten".into(),
        RecoveryHealth::Unknown => "unknown".into(),
    }
}

use bib_io::bytes::to_hex as hex;

/// `/`-separated path of `path` below `root`.
fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Writes the manifest and the JSON report into `root` (never replacing a recovered
/// file of the same name: a numbered name is used instead).
fn write_manifest_files(
    ctx: &RecoveryContext,
    root: &Path,
    report: &mut ExportReport,
    names: &mut DestNames,
    policy: ConflictPolicy,
    provenance: &str,
) -> std::io::Result<()> {
    let mut text = format!("{PROVENANCE_PREFIX}{provenance}\n");
    for r in &report.files {
        text.push_str(&r.sha256);
        text.push_str("  ");
        text.push_str(&r.path);
        text.push('\n');
    }
    let manifest = TmpFile::create(root, names)?
        .write_and_publish(text.as_bytes(), MANIFEST_NAME, policy, names)?
        .ok_or_else(|| std::io::Error::other("manifest name unavailable"))?;
    report.manifest_path = Some(manifest.to_string_lossy().into_owned());
    let manifest_name = manifest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| MANIFEST_NAME.to_string());
    let doc = ReportDoc {
        tool: "BringItBack",
        version: env!("CARGO_PKG_VERSION"),
        generated_at_ms: crate::util::now_ms(),
        source: ctx.source().origin().display(),
        session: ctx
            .session()
            .path()
            .map(|p| p.to_string_lossy().into_owned()),
        provenance,
        out_dir: &report.out_dir,
        files_recovered: report.files_recovered,
        resumed: report.resumed,
        bytes_written: report.bytes_written,
        cancelled: report.cancelled,
        manifest: manifest_name,
        files: &report.files,
        skipped: &report.skipped,
        errors: &report.errors,
    };
    let json = serde_json::to_vec_pretty(&doc).map_err(std::io::Error::other)?;
    let path = TmpFile::create(root, names)?
        .write_and_publish(&json, REPORT_NAME, policy, names)?
        .ok_or_else(|| std::io::Error::other("report name unavailable"))?;
    report.report_path = Some(path.to_string_lossy().into_owned());
    Ok(())
}

// ---------------------------------------------------------------------- names

const RESERVED: [&str; 24] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$",
    "CONOUT$",
];

/// Removes the trailing dots and spaces Windows strips from names.
fn trim_trailing_dots(s: &mut String) {
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
}

/// Makes an on-disk name safe as a single path component on every platform.
pub fn sanitize_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    trim_trailing_dots(&mut s);
    if s.is_empty() || s.chars().all(|c| c == '.') {
        return "_".into();
    }
    let stem = s.split('.').next().unwrap_or_default().trim_end();
    if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
        s.insert(0, '_');
    }
    // Keep names within the common 255-byte limit, preserving a short extension.
    if s.len() > 240 {
        let ext = s
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| e.len() <= 16 && !e.is_empty())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let mut cut = 240 - ext.len();
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str(&ext);
        // The cut may have landed just after a dot or a space.
        trim_trailing_dots(&mut s);
        if s.is_empty() {
            return "_".into();
        }
    }
    s
}

fn sanitize_dir_component(name: &str, unhide_dot_folders: bool) -> String {
    let mut s = sanitize_component(name);
    if unhide_dot_folders && s.starts_with('.') {
        s.replace_range(0..1, "_");
    }
    s
}

fn path_components(path: &str, is_dir: bool, unhide_dot_folders: bool) -> Vec<String> {
    let raw: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let last = raw.len().saturating_sub(1);
    raw.into_iter()
        .enumerate()
        .map(|(i, c)| {
            if is_dir || i < last {
                sanitize_dir_component(c, unhide_dot_folders)
            } else {
                sanitize_component(c)
            }
        })
        .collect()
}

fn numbered(name: &str, n: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

fn ms_to_time(ms: i64) -> Option<SystemTime> {
    if ms >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_millis(ms.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_millis(ms.unsigned_abs()))
    }
}

// ---------------------------------------------------------------------- same-device guard

/// Most symbolic links followed while resolving one destination.
const MAX_SYMLINKS: u32 = 40;

/// Canonical form of `p`, which may not exist yet. Every existing component is
/// resolved one at a time with `symlink_metadata` / `read_link`, so a symbolic link,
/// even a dangling one (`/other/link -> /mnt/source/newdir`), resolves to where a
/// write would actually land. The deepest existing folder is then canonicalized and
/// the missing rest appended (`..` in the missing part is rejected).
fn canonical_destination(p: &Path) -> Result<PathBuf> {
    // Join with cwd directly instead of calling `std::path::absolute`, because Windows's
    // `GetFullPathNameW` collapses `missing/..` lexically before we can reject it.
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let owned = |c: Component<'_>| c.as_os_str().to_os_string();
    let mut pending: std::collections::VecDeque<std::ffi::OsString> =
        raw.components().map(owned).collect();
    let mut existing = PathBuf::new();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut links = 0u32;
    while let Some(raw_comp) = pending.pop_front() {
        let comp_path = PathBuf::from(&raw_comp);
        let Some(comp) = comp_path.components().next() else {
            continue;
        };
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                if rest.is_empty() {
                    existing.push(comp.as_os_str());
                }
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                if !rest.is_empty() {
                    return Err(EngineError::InvalidArgument(format!(
                        "destination {} contains '..' in a folder that does not exist yet",
                        p.display()
                    )));
                }
                // `existing` is fully resolved (no links), so its parent is the real one.
                existing.pop();
                continue;
            }
            Component::Normal(name) => {
                if !rest.is_empty() {
                    rest.push(name.to_os_string());
                    continue;
                }
                let candidate = existing.join(name);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(m) if m.file_type().is_symlink() => {
                        links += 1;
                        if links > MAX_SYMLINKS {
                            return Err(EngineError::InvalidArgument(format!(
                                "destination {} has too many levels of symbolic links",
                                p.display()
                            )));
                        }
                        let target = std::fs::read_link(&candidate)?;
                        // Resolve the link's target in place of this component.
                        if target.is_absolute() {
                            existing = PathBuf::new();
                        }
                        for c in target.components().rev() {
                            pending.push_front(owned(c));
                        }
                    }
                    Ok(_) => existing = candidate,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        rest.push(name.to_os_string());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    let mut out = std::fs::canonicalize(&existing)?;
    for name in rest {
        out.push(name);
    }
    Ok(out)
}

/// Whether the filesystem holding `dest` lives on the physical disk of raw device
/// `dev`: `Some(true)` / `Some(false)`, or `None` when it cannot be determined.
fn same_physical_device(dev: &Path, dest: &Path) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        linux_same_device(dev, dest)
    }
    #[cfg(target_os = "macos")]
    {
        macos_same_device(dev, dest)
    }
    #[cfg(windows)]
    {
        windows_same_device(dev, dest)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (dev, dest);
        None
    }
}

/// `true` for host names that designate this machine (`localhost`, loopback
/// addresses, `local_names` such as the computer name), compared case-insensitively.
#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux", test)),
    allow(dead_code)
)]
fn is_local_host(host: &str, local_names: &[String]) -> bool {
    let h = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    // `user@host`, `host@SSL`, `host@8080` (WebDAV) and `host$` variants.
    let h = h.rsplit_once('@').map_or(h.as_str(), |(u, rest)| {
        if rest.chars().all(|c| c.is_ascii_digit()) || rest == "ssl" {
            u
        } else {
            rest
        }
    });
    let h = h.trim_end_matches('$');
    let short = h.split('.').next().unwrap_or(h);
    h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h == "."
        || h == "?"
        || h == "::1"
        || h == "0:0:0:0:0:0:0:1"
        || h == "0.0.0.0"
        || h.starts_with("127.")
        || h.starts_with("::ffff:127.")
        || local_names
            .iter()
            .any(|n| !n.is_empty() && (n.eq_ignore_ascii_case(h) || n.eq_ignore_ascii_case(short)))
}

/// What the filesystem source of a mount (`/proc/self/mounts` device field or the
/// first `df` column) says about where its data lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", test)),
    allow(dead_code)
)]
enum MountSourceKind {
    /// A share served by another machine: never on the source disk.
    Remote,
    /// Memory-backed (tmpfs, ramfs, ...): never on a disk.
    Memory,
    /// Unknown or possibly local (FUSE, bind mounts, ZFS datasets, loopback shares).
    Unknown,
}

/// Classifies a mount source that is not a `/dev/` node. `fstype` is the filesystem
/// type when known (Linux). Only clearly remote shares (NFS `host:/path`, SMB
/// `//host/share`, a network filesystem type) and memory filesystems are trusted;
/// shares served by this machine, FUSE, ZFS datasets and anything else are unknown.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", test)),
    allow(dead_code)
)]
fn classify_mount_source(
    src: &str,
    fstype: Option<&str>,
    local_names: &[String],
) -> MountSourceKind {
    const MEMORY: [&str; 6] = ["tmpfs", "ramfs", "proc", "sysfs", "devtmpfs", "devfs"];
    const NETWORK: [&str; 10] = [
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "afpfs", "webdav", "9p", "ncpfs", "ceph",
    ];
    if fstype.is_some_and(|t| MEMORY.contains(&t)) || (fstype.is_none() && MEMORY.contains(&src)) {
        return MountSourceKind::Memory;
    }
    if fstype.is_some_and(|t| t.starts_with("fuse") || t == "zfs" || t == "overlay") {
        return MountSourceKind::Unknown;
    }
    // `//[user@]host/share` (SMB, AFP, WebDAV on macOS).
    let host = if let Some(rest) = src.strip_prefix("//") {
        rest.split('/').next()
    } else if let Some((host, path)) = src
        .strip_prefix('[')
        .and_then(|r| r.split_once("]:"))
        .or_else(|| src.split_once(':'))
    {
        // NFS `host:/export` (IPv6 hosts are bracketed); anything else with a colon
        // (`fuse:foo`, `pool:data`) is not a recognizable share.
        (path.starts_with('/') && !host.is_empty() && !host.contains('/')).then_some(host)
    } else {
        None
    };
    let network_type = fstype.is_none_or(|t| NETWORK.contains(&t));
    match host {
        Some(h) if network_type && !is_local_host(h, local_names) => MountSourceKind::Remote,
        _ => MountSourceKind::Unknown,
    }
}

/// This machine's names (for recognizing shares it serves to itself).
#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
fn local_host_names() -> Vec<String> {
    let mut out = Vec::new();
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(var) {
            out.push(v.trim().to_string());
        }
    }
    #[cfg(unix)]
    for file in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(v) = std::fs::read_to_string(file) {
            out.push(v.trim().to_string());
        }
    }
    #[cfg(target_os = "macos")]
    for key in ["ComputerName", "LocalHostName", "HostName"] {
        if let Some(v) =
            crate::util::run_command("/usr/sbin/scutil", &["--get", key], Duration::from_secs(5))
        {
            out.push(String::from_utf8_lossy(&v).trim().to_string());
        }
    }
    out.retain(|n| !n.is_empty());
    out
}

#[cfg(target_os = "linux")]
fn linux_same_device(dev: &Path, dest: &Path) -> Option<bool> {
    use crate::devices::linux::{backing_disks, mount_table_with_types, split_dev};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let sys = Path::new("/sys/dev/block");
    let disks_of = |p: &Path| -> Option<Vec<PathBuf>> {
        let m = std::fs::metadata(p).ok()?;
        if !m.file_type().is_block_device() {
            return None;
        }
        let (maj, min) = split_dev(m.rdev());
        let d = backing_disks(sys, maj, min);
        (!d.is_empty()).then_some(d)
    };
    let src = disks_of(dev)?;
    let mounts = std::fs::read_to_string("/proc/self/mounts").ok()?;
    let table = mount_table_with_types(&mounts);
    let (_, mount_src, fstype) = table.iter().find(|(mp, _, _)| dest.starts_with(mp))?;
    if !mount_src.starts_with("/dev/") {
        return match classify_mount_source(mount_src, Some(fstype), &local_host_names()) {
            MountSourceKind::Remote | MountSourceKind::Memory => Some(false),
            MountSourceKind::Unknown => None,
        };
    }
    let dst = disks_of(Path::new(mount_src))?;
    Some(src.iter().any(|d| dst.contains(d)))
}

#[cfg(target_os = "macos")]
fn macos_same_device(dev: &Path, dest: &Path) -> Option<bool> {
    use crate::devices::macos::physical_disks;
    let id_of = |p: &str| -> Option<String> {
        let s = p.strip_prefix("/dev/")?;
        Some(s.strip_prefix('r').unwrap_or(s).to_string())
    };
    let src = physical_disks(&id_of(&dev.to_string_lossy())?);
    let existing = dest.ancestors().find(|a| a.exists())?;
    let out = crate::util::run_command(
        "df",
        &["-P", &existing.to_string_lossy()],
        Duration::from_secs(10),
    )?;
    let text = String::from_utf8_lossy(&out);
    let mount_dev = text.lines().nth(1)?.split_whitespace().next()?.to_string();
    if !mount_dev.starts_with("/dev/") {
        // FUSE, bindfs, `map auto_home` and shares served by this Mac itself may all
        // sit on the source disk: only a clearly remote share is trusted.
        return match classify_mount_source(&mount_dev, None, &local_host_names()) {
            MountSourceKind::Remote | MountSourceKind::Memory => Some(false),
            MountSourceKind::Unknown => None,
        };
    }
    let dst = physical_disks(&id_of(&mount_dev)?);
    if src.is_empty() || dst.is_empty() {
        return None;
    }
    Some(src.iter().any(|d| dst.contains(d)))
}

/// Where a Windows destination path lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
enum WinDest {
    /// On drive letter `X:`.
    Letter(char),
    /// A share on another machine.
    Remote,
    /// Unknown (volume GUID paths, `\\?\GLOBALROOT`, shares served by this machine).
    Unknown,
}

/// The drive letter of `X:` / `X:\...` (exactly a letter and a colon), if any.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn drive_letter_of(rest: &str) -> Option<char> {
    let b = rest.as_bytes();
    match (b.first(), b.get(1)) {
        (Some(&c), Some(&b':'))
            if c.is_ascii_alphabetic() && matches!(b.get(2), None | Some(b'\\') | Some(b'/')) =>
        {
            Some(char::from(c).to_ascii_uppercase())
        }
        _ => None,
    }
}

/// Classifies an (uppercased) Windows destination path.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn classify_windows_dest(s: &str, local_names: &[String]) -> WinDest {
    let s = s.replace('/', "\\");
    let unc_host = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        Some(rest)
    } else if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        None
    } else {
        s.strip_prefix(r"\\")
    };
    if let Some(rest) = unc_host {
        let host = rest.split('\\').next().unwrap_or_default();
        return if is_local_host(host, local_names) {
            WinDest::Unknown
        } else {
            WinDest::Remote
        };
    }
    let rest = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\\.\"))
        .unwrap_or(&s);
    match drive_letter_of(rest) {
        Some(c) => WinDest::Letter(c),
        None => WinDest::Unknown,
    }
}

#[cfg(windows)]
fn windows_same_device(dev: &Path, dest: &Path) -> Option<bool> {
    use crate::devices::windows::disk_number_for_letter;
    let d = dev.to_string_lossy().to_ascii_uppercase();
    let src = if let Some(n) = d.strip_prefix(r"\\.\PHYSICALDRIVE") {
        n.parse::<u64>().ok()?
    } else {
        let rest = d
            .strip_prefix(r"\\.\")
            .or_else(|| d.strip_prefix(r"\\?\"))?;
        // `\\?\Volume{...}` and `\\?\GLOBALROOT\...` carry no drive letter.
        disk_number_for_letter(drive_letter_of(rest)?)?
    };
    let s = dest.to_string_lossy().to_ascii_uppercase();
    match classify_windows_dest(&s, &local_host_names()) {
        WinDest::Remote => Some(false),
        WinDest::Unknown => None,
        WinDest::Letter(letter) => Some(disk_number_for_letter(letter)? == src),
    }
}

/// Refuses destinations that could overwrite the source: on the same physical disk as
/// a raw-device source, or inside the folder that holds a source image. Returns
/// [`EngineError::SameDevice`] unless `allow_same_device` is set.
pub fn check_destination(source: &Source, dest: &Path, allow_same_device: bool) -> Result<()> {
    if allow_same_device {
        return Ok(());
    }
    let dest_c = canonical_destination(dest)?;
    origins_of(source)
        .iter()
        .try_for_each(|o| check_origin(o, &dest_c))
}

/// The physical origins of `source` to protect.
fn origins_of(source: &Source) -> Vec<SourceOrigin> {
    match source.origin() {
        // A caller-supplied device (RAID, decrypted volume, ...) is checked against the
        // physical origins it was built from, when the caller named them.
        SourceOrigin::Provided(_) => source.backing().to_vec(),
        origin => vec![origin.clone()],
    }
}

/// Like [`check_destination`] for a source known only by the path a session recorded,
/// without opening it: `stat` decides whether it is a raw device (block or character
/// node) or an image file, so an unprivileged process, or a session of an unlocked
/// container (`<outer>::luks2@p1`, checked against `<outer>`), is still guarded. A
/// source that no longer exists at that path cannot be written to through it and is
/// not checked.
pub fn check_destination_for_source_path(
    source_path: &Path,
    dest: &Path,
    allow_same_device: bool,
) -> Result<()> {
    if allow_same_device {
        return Ok(());
    }
    let text = source_path.to_string_lossy();
    let outer = match text.rsplit_once("::") {
        Some((outer, tag)) if tag.contains('@') => Path::new(outer).to_path_buf(),
        _ => source_path.to_path_buf(),
    };
    let dest_c = canonical_destination(dest)?;
    let Ok(meta) = std::fs::metadata(&outer) else {
        return Ok(());
    };
    let origin = if crate::devices::is_raw_device_path(&outer) {
        SourceOrigin::RawDevice(outer)
    } else if meta.is_file() || meta.is_dir() {
        SourceOrigin::ImageFile(outer)
    } else {
        return Err(EngineError::SameDevice(format!(
            "could not verify that {} is on a different disk than {}",
            dest_c.display(),
            outer.display()
        )));
    };
    check_origin(&origin, &dest_c)
}

/// Guards a single output FILE (an image, a decrypted volume, a report): its folder
/// must pass [`check_destination`], it must not be (or replace) a source image itself,
/// and anything already at `dest_file` must be a plain regular file, never a symbolic
/// link, device or folder. Open it with [`open_output_file`] afterwards.
pub fn guard_output_file(source: &Source, dest_file: &Path, allow_same_device: bool) -> Result<()> {
    let parent = dest_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_destination(source, parent, allow_same_device)?;
    guard_output_target(&origins_of(source), dest_file)
}

/// [`guard_output_file`] for a source known only by its recorded path (see
/// [`check_destination_for_source_path`]).
pub fn guard_output_file_for_source_path(
    source_path: &Path,
    dest_file: &Path,
    allow_same_device: bool,
) -> Result<()> {
    let parent = dest_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_destination_for_source_path(source_path, parent, allow_same_device)?;
    let text = source_path.to_string_lossy();
    let outer = match text.rsplit_once("::") {
        Some((outer, tag)) if tag.contains('@') => PathBuf::from(outer),
        _ => source_path.to_path_buf(),
    };
    guard_output_target(&[SourceOrigin::ImageFile(outer)], dest_file)
}

fn guard_output_target(origins: &[SourceOrigin], dest_file: &Path) -> Result<()> {
    let dest_meta = match std::fs::symlink_metadata(dest_file) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(EngineError::InvalidArgument(format!(
                "{} is a symbolic link; refusing to write through it",
                dest_file.display()
            )))
        }
        Ok(m) if !m.is_file() => {
            return Err(EngineError::InvalidArgument(format!(
                "{} exists and is not a regular file",
                dest_file.display()
            )))
        }
        Ok(m) => Some(m),
        Err(_) => None,
    };
    let dest_c = canonical_destination(dest_file)?;
    let dest_c_meta = std::fs::metadata(&dest_c).ok();
    for o in origins {
        let p = match o {
            SourceOrigin::ImageFile(p) | SourceOrigin::RawDevice(p) => p,
            SourceOrigin::Provided(_) => continue,
        };
        if std::fs::canonicalize(p).is_ok_and(|c| c == dest_c)
            || same_file_identity(p, dest_meta.as_ref(), dest_c_meta.as_ref())
        {
            return Err(EngineError::SameDevice(format!(
                "refusing to write over the source {} itself",
                p.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn same_inode(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn same_file_identity(
    source: &Path,
    dest_direct: Option<&std::fs::Metadata>,
    dest_resolved: Option<&std::fs::Metadata>,
) -> bool {
    #[cfg(unix)]
    {
        let Ok(src_meta) = std::fs::metadata(source) else {
            return false;
        };
        dest_direct.is_some_and(|m| same_inode(&src_meta, m))
            || dest_resolved.is_some_and(|m| same_inode(&src_meta, m))
    }
    #[cfg(not(unix))]
    {
        let _ = (source, dest_direct, dest_resolved);
        false
    }
}

/// How [`open_output_file`] treats an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Fail if anything exists at the path.
    CreateNew,
    /// Create, or truncate an existing regular file.
    Truncate,
    /// Open an existing regular file for writing (resuming), never creating one.
    Existing,
}

/// Opens an output file for writing without ever following a symbolic link at its
/// last component (`O_NOFOLLOW` on Unix) and checks that what was opened is a regular
/// file (not a device or FIFO swapped in).
pub fn open_output_file(path: &Path, mode: OutputMode) -> std::io::Result<File> {
    let mut oo = OpenOptions::new();
    oo.write(true);
    match mode {
        OutputMode::CreateNew => {
            oo.create_new(true);
        }
        OutputMode::Truncate => {
            oo.create(true);
        }
        OutputMode::Existing => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if mode != OutputMode::CreateNew
        && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(std::io::Error::other(format!(
            "{} is a symbolic link; not following it",
            path.display()
        )));
    }
    let file = oo.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if mode == OutputMode::Truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

fn check_origin(origin: &SourceOrigin, dest_c: &Path) -> Result<()> {
    match origin {
        SourceOrigin::Provided(_) => Ok(()),
        SourceOrigin::ImageFile(img) => {
            let img_c = std::fs::canonicalize(img)?;
            if let Some(dir) = img_c.parent() {
                if dest_c.starts_with(dir) {
                    return Err(EngineError::SameDevice(format!(
                        "refusing to recover into {}: it is in the folder holding the source \
                         image. Choose another folder or drive (or pass --allow-same-device)",
                        dest_c.display()
                    )));
                }
            }
            if same_file_identity(img, None, std::fs::metadata(dest_c).ok().as_ref()) {
                return Err(EngineError::SameDevice(format!(
                    "refusing to write over the source {} itself",
                    img.display()
                )));
            }
            Ok(())
        }
        SourceOrigin::RawDevice(dev) => match same_physical_device(dev, dest_c) {
            Some(false) => Ok(()),
            Some(true) => Err(EngineError::SameDevice(format!(
                "refusing to recover onto the disk being recovered ({}): writing there can \
                 overwrite the files you are trying to get back. Choose a destination on \
                 another drive (or pass --allow-same-device)",
                dev.display()
            ))),
            None => Err(EngineError::SameDevice(format!(
                "could not verify that {} is on a different disk than {}; choose a \
                 destination on another drive (or pass --allow-same-device)",
                dest_c.display(),
                dev.display()
            ))),
        },
    }
}

// ---------------------------------------------------------------------- export

struct Item {
    entry: SessionEntry,
    rel: Vec<String>,
}

/// Maximum entries expanded from folders in one export (a guard against cyclic trees).
const MAX_ITEMS: usize = 50_000_000;

fn plan(
    ctx: &RecoveryContext,
    ids: &[i64],
    opts: &ExportOptions,
    report: &mut ExportReport,
) -> Result<Vec<Item>> {
    let session = ctx.session();
    let mut items = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for &id in ids {
        let Some(entry) = session.get_entry(id)? else {
            report.errors.push(ExportIssue {
                entry_id: id,
                path: String::new(),
                reason: "no such entry in the scan".into(),
            });
            continue;
        };
        let mut rel = if opts.preserve_paths {
            path_components(
                &entry.path,
                entry.kind == EntryKind::Directory,
                opts.unhide_dot_folders,
            )
        } else if entry.kind == EntryKind::Directory {
            vec![sanitize_dir_component(&entry.name, opts.unhide_dot_folders)]
        } else {
            vec![sanitize_component(&entry.name)]
        };
        if rel.is_empty() {
            rel.push("root".into());
        }
        if entry.kind != EntryKind::Directory {
            if !opts.include_partial
                && matches!(
                    entry.health,
                    RecoveryHealth::Partial { .. } | RecoveryHealth::Overwritten
                )
            {
                report.skipped.push(ExportIssue {
                    entry_id: entry.id,
                    path: entry.path,
                    reason: "partial or overwritten file skipped by options".into(),
                });
                continue;
            }
            if seen.insert(entry.id) {
                items.push(Item { entry, rel });
            }
            continue;
        }
        let mut stack = vec![(entry, rel)];
        while let Some((dir, rel)) = stack.pop() {
            if !seen.insert(dir.id) {
                continue;
            }
            if items.len() >= MAX_ITEMS {
                return Err(EngineError::InvalidArgument(
                    "too many entries to export".into(),
                ));
            }
            let children = session.children(dir.id)?;
            if !opts.deleted_only {
                items.push(Item {
                    entry: dir,
                    rel: rel.clone(),
                });
            }
            for child in children.into_iter().rev() {
                let mut crel = rel.clone();
                crel.push(if child.kind == EntryKind::Directory {
                    sanitize_dir_component(&child.name, opts.unhide_dot_folders)
                } else {
                    sanitize_component(&child.name)
                });
                if child.kind == EntryKind::Directory {
                    stack.push((child, crel));
                } else if !opts.include_partial
                    && matches!(
                        child.health,
                        RecoveryHealth::Partial { .. } | RecoveryHealth::Overwritten
                    )
                {
                    if (!opts.deleted_only || child.deleted) && seen.insert(child.id) {
                        report.skipped.push(ExportIssue {
                            entry_id: child.id,
                            path: child.path,
                            reason: "partial or overwritten file skipped by options".into(),
                        });
                    }
                } else if (!opts.deleted_only || child.deleted) && seen.insert(child.id) {
                    if items.len() >= MAX_ITEMS {
                        return Err(EngineError::InvalidArgument(
                            "too many entries to export".into(),
                        ));
                    }
                    items.push(Item {
                        entry: child,
                        rel: crel,
                    });
                }
            }
        }
    }
    Ok(items)
}

/// Creates `root/comps...` one component at a time, never through symbolic links.
/// Directories already verified or created during this export are cached in `verified`
/// so exporting thousands of files into the same folder avoids redundant `lstat` calls.
fn ensure_dir(
    root: &Path,
    comps: &[String],
    created: &mut Vec<(PathBuf, Option<i64>)>,
    verified: &mut HashSet<PathBuf>,
    mtime: Option<i64>,
) -> std::io::Result<PathBuf> {
    if comps.is_empty() {
        return Ok(root.to_path_buf());
    }
    let mut full = root.to_path_buf();
    for c in comps {
        full.push(c);
    }
    if verified.contains(&full) {
        return Ok(full);
    }
    let mut path = root.to_path_buf();
    let last = comps.len();
    for (i, c) in comps.iter().enumerate() {
        path.push(c);
        if verified.contains(&path) {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => {
                verified.insert(path.clone());
            }
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::other(format!(
                    "{} is a symbolic link; not following it",
                    path.display()
                )))
            }
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "{} exists and is not a folder",
                    path.display()
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        created.push((path.clone(), if i + 1 == last { mtime } else { None }));
                        verified.insert(path.clone());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let m = std::fs::symlink_metadata(&path)?;
                        if !m.is_dir() {
                            return Err(std::io::Error::other(format!(
                                "{} exists and is not a folder",
                                path.display()
                            )));
                        }
                        verified.insert(path.clone());
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(path)
}

/// Destination names handed out during one export run.
#[derive(Debug, Default)]
struct DestNames {
    /// Final paths written in this run, case-folded (APFS, NTFS and exFAT are case
    /// insensitive): never overwritten by a later entry.
    written: HashSet<String>,
    /// Next ` (n)` suffix to try per destination path, so N same-named files cost O(N)
    /// probes in total instead of O(N²).
    next_suffix: HashMap<PathBuf, u32>,
    /// Sequence number of temporary files.
    tmp_seq: u64,
}

/// Case-folded key of a destination path.
fn fold(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

impl DestNames {
    fn is_written(&self, p: &Path) -> bool {
        self.written.contains(&fold(p))
    }

    fn mark_written(&mut self, p: &Path) {
        self.written.insert(fold(p));
    }
}

/// Prefix of the temporary files an export writes before publishing them.
const TMP_PREFIX: &str = ".bib-recover-";

/// A file being written: always a new temporary sibling, published under its final
/// name only once complete and flushed to disk, so a crash, a quit or a read error never
/// leaves a truncated file under a real name.
#[derive(Debug)]
struct TmpFile {
    file: File,
    dir: PathBuf,
    tmp: PathBuf,
}

impl TmpFile {
    fn create(dir: &Path, names: &mut DestNames) -> std::io::Result<Self> {
        loop {
            names.tmp_seq += 1;
            let tmp = dir.join(format!(
                "{TMP_PREFIX}{}-{}.tmp",
                std::process::id(),
                names.tmp_seq
            ));
            // `create_new` (O_EXCL) never follows a link planted at that name.
            match OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        dir: dir.to_path_buf(),
                        tmp,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Drops the partial content.
    fn discard(self) {
        let TmpFile { file, tmp, .. } = self;
        drop(file);
        let _ = std::fs::remove_file(tmp);
    }

    /// Flushes the content to stable storage (restoring `mtime` first).
    fn finish(&mut self, mtime: Option<SystemTime>) -> std::io::Result<()> {
        self.file.flush()?;
        if let Some(t) = mtime {
            let _ = self.file.set_modified(t);
        }
        self.file.sync_all()
    }

    /// Publishes the finished file as `name` according to `policy`; `Ok(None)` when it
    /// was skipped (`Skip` and the name exists). A failure leaves nothing behind.
    fn publish(
        self,
        name: &str,
        policy: ConflictPolicy,
        names: &mut DestNames,
    ) -> std::io::Result<Option<PathBuf>> {
        let path = self.dir.join(name);
        let res = match policy {
            // A name already written by this export is never replaced: the second entry
            // gets a numbered name instead.
            ConflictPolicy::Overwrite if names.is_written(&path) => {
                self.publish_numbered(name, names).map(Some)
            }
            ConflictPolicy::Overwrite => {
                if let Ok(m) = std::fs::symlink_metadata(&path) {
                    if !m.is_file() && !m.file_type().is_symlink() {
                        self.discard();
                        return Err(std::io::Error::other(format!(
                            "{} exists and is not a regular file",
                            path.display()
                        )));
                    }
                }
                // Close before renaming: Windows cannot rename an open file. The rename
                // replaces whatever is at `path` (even a symbolic link) without
                // following it.
                let TmpFile { file, tmp, .. } = self;
                drop(file);
                match std::fs::rename(&tmp, &path) {
                    Ok(()) => Ok(Some(path)),
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        Err(e)
                    }
                }
            }
            ConflictPolicy::Skip if names.is_written(&path) => {
                self.publish_numbered(name, names).map(Some)
            }
            ConflictPolicy::Skip => {
                let TmpFile { file, tmp, .. } = self;
                drop(file);
                match link_no_replace(&tmp, &path) {
                    Ok(()) => Ok(Some(path)),
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            Ok(None)
                        } else {
                            Err(e)
                        }
                    }
                }
            }
            ConflictPolicy::KeepBoth => self.publish_numbered(name, names).map(Some),
        };
        if let Ok(Some(p)) = &res {
            names.mark_written(p);
        }
        res
    }

    /// Publishes as `name`, or the first free `name (n)`, never replacing anything.
    fn publish_numbered(self, name: &str, names: &mut DestNames) -> std::io::Result<PathBuf> {
        let TmpFile { file, dir, tmp } = self;
        drop(file);
        let key = dir.join(name);
        let start = names.next_suffix.get(&key).copied().unwrap_or(0);
        for n in start..=u32::MAX {
            let candidate = if n == 0 {
                key.clone()
            } else {
                dir.join(numbered(name, n))
            };
            if names.is_written(&candidate) {
                continue;
            }
            match link_no_replace(&tmp, &candidate) {
                Ok(()) => {
                    names.next_suffix.insert(key, n.saturating_add(1));
                    return Ok(candidate);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
        Err(std::io::Error::other(format!(
            "too many files named {name} in {}",
            dir.display()
        )))
    }

    /// Writes `data` and publishes it (manifest and report files).
    fn write_and_publish(
        mut self,
        data: &[u8],
        name: &str,
        policy: ConflictPolicy,
        names: &mut DestNames,
    ) -> std::io::Result<Option<PathBuf>> {
        if let Err(e) = self.file.write_all(data).and_then(|()| self.finish(None)) {
            self.discard();
            return Err(e);
        }
        self.publish(name, policy, names)
    }
}

/// Moves the complete file `tmp` to `dest` unless something already exists there
/// (`AlreadyExists`), atomically where the filesystem supports hard links (no window in
/// which another writer's file could be replaced). On success `tmp` is gone.
fn link_no_replace(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => {
            // FAT/exFAT and some network shares have no hard links: reserve the name
            // with an exclusive create, then rename the complete file over the
            // reservation (ours, just created).
            OpenOptions::new().write(true).create_new(true).open(dest)?;
            std::fs::rename(tmp, dest).inspect_err(|_| {
                let _ = std::fs::remove_file(dest);
            })
        }
    }
}

/// Removes temporary files an earlier, interrupted export left in `dir`.
fn remove_stale_tmp(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(TMP_PREFIX)
            && name.ends_with(".tmp")
            && ent.file_type().is_ok_and(|t| t.is_file())
        {
            let _ = std::fs::remove_file(ent.path());
        }
    }
}

const CHUNK: usize = 4 << 20;
/// Content buffers in flight between the reader thread and the writer.
const PIPELINE_BUFFERS: usize = 3;
const PROGRESS_EVERY: Duration = Duration::from_millis(50);

// ---------------------------------------------------------------------- resume

/// Largest manifest or report read back when resuming.
const MAX_PRIOR_FILE: u64 = 1 << 30;
/// Numbered variants (`name (n)`) of a destination name looked at when resuming.
const MAX_RESUME_VARIANTS: u32 = 10_000;

/// Header line of the manifest naming the source it was recovered from.
pub const PROVENANCE_PREFIX: &str = "# bib-provenance: ";
/// Bytes sampled from each end of the target for [`provenance_of`].
const PROVENANCE_SAMPLE: u64 = 64 << 10;

/// A fingerprint of the source `ctx` recovers from: its size, the partition (offset and
/// length) and the content of the first and last 64 KiB of that partition, where
/// filesystems keep their identity (boot sector, superblock, volume serial/UUID, backup
/// headers). Two different cards of the same size at the same device path get different
/// fingerprints; the same card scanned again (or reopened from a saved session at a
/// different path) gets the same one. Lowercase hex SHA-256.
pub fn provenance_of(ctx: &RecoveryContext) -> String {
    let target = ctx.target();
    let mut h = Sha256::new();
    h.update(b"bib-provenance-v1");
    h.update(ctx.source().len().to_le_bytes());
    h.update(target.spec.partition.unwrap_or(0).to_le_bytes());
    h.update(target.spec.offset_bytes.to_le_bytes());
    h.update(target.spec.len_bytes.to_le_bytes());
    let len = target.device.len();
    let head = PROVENANCE_SAMPLE.min(len);
    let tail_start = len.saturating_sub(PROVENANCE_SAMPLE).max(head);
    let mut buf = vec![0u8; PROVENANCE_SAMPLE as usize];
    for (start, end) in [(0, head), (tail_start, len)] {
        let n = usize::try_from(end - start).unwrap_or(0).min(buf.len());
        let Some(dst) = buf.get_mut(..n) else {
            continue;
        };
        let mut done = 0usize;
        while done < n {
            let Some(rest) = dst.get_mut(done..) else {
                break;
            };
            match target.device.read_at(start + done as u64, rest) {
                Ok(0) | Err(_) => break,
                Ok(k) => done += k,
            }
        }
        // Unreadable bytes stay zero; the count read is part of the fingerprint.
        if let Some(rest) = dst.get_mut(done..) {
            rest.fill(0);
        }
        h.update((done as u64).to_le_bytes());
        h.update(&*dst);
    }
    hex(&h.finalize())
}

/// What an earlier export into the same folder recorded (only BringItBack's own
/// [`MANIFEST_NAME`] and [`REPORT_NAME`] are trusted, never other checksum lists, and
/// only when their provenance matches the current source).
#[derive(Debug, Default)]
struct PriorExport {
    /// The manifest or the report was written for this very source.
    trusted: bool,
    /// Relative path → lowercase SHA-256 (from the manifest).
    hashes: HashMap<String, String>,
    /// Entry id → (relative path, original path, lowercase SHA-256) from the report.
    by_entry: HashMap<i64, (String, String, String)>,
}

#[derive(Deserialize)]
struct PriorReportDoc {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    provenance: String,
    #[serde(default)]
    files: Vec<RecoveredFile>,
}

/// Reads a small regular file of `root` (never through a symbolic link).
fn read_prior(root: &Path, name: &str) -> Option<Vec<u8>> {
    let path = root.join(name);
    let m = std::fs::symlink_metadata(&path).ok()?;
    if !m.is_file() || m.len() > MAX_PRIOR_FILE {
        return None;
    }
    std::fs::read(path).ok()
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads what an earlier run recorded in `root`, trusting a manifest or report only
/// when it names `provenance` (the current source); anything else counts as absent.
fn load_prior(root: &Path, provenance: &str) -> PriorExport {
    let mut prior = PriorExport::default();
    let matches = |p: &str| !provenance.is_empty() && constant_eq_str(p.trim(), provenance);
    if let Some(text) = read_prior(root, MANIFEST_NAME) {
        let text = String::from_utf8_lossy(&text);
        let header = text
            .lines()
            .find_map(|l| l.strip_prefix(PROVENANCE_PREFIX))
            .unwrap_or("");
        let same_source = matches(header);
        prior.trusted |= same_source;
        for line in text.lines().filter(|_| same_source) {
            if line.starts_with('#') {
                continue;
            }
            // `<hash>  <path>` (text mode) or `<hash> *<path>` (binary mode).
            let Some((hash, rest)) = line.split_once(' ') else {
                continue;
            };
            let path = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'));
            let Some(path) = path.map(|p| p.strip_prefix("./").unwrap_or(p)) else {
                continue;
            };
            if is_sha256_hex(hash) && !path.is_empty() {
                prior
                    .hashes
                    .entry(path.to_string())
                    .or_insert_with(|| hash.to_ascii_lowercase());
            }
        }
    }
    if let Some(json) = read_prior(root, REPORT_NAME) {
        if let Ok(doc) = serde_json::from_slice::<PriorReportDoc>(&json) {
            if doc.tool == "BringItBack" && matches(&doc.provenance) {
                prior.trusted = true;
                for f in doc.files {
                    if is_sha256_hex(&f.sha256) {
                        prior.by_entry.insert(
                            f.entry_id,
                            (f.path, f.original_path, f.sha256.to_ascii_lowercase()),
                        );
                    }
                }
            }
        }
    }
    prior
}

fn constant_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// SHA-256 and length of a destination file (`None` when it is not a regular file).
fn hash_dest(path: &Path, buf: &mut [u8]) -> Option<(String, u64)> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.is_file() {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = f.read(buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n)?);
        total += n as u64;
    }
    Some((hex(&h.finalize()), total))
}

/// Reads exactly `dst.len()` bytes of an entry at `offset` (`false` if it ends early).
fn read_source_exact(
    ctx: &RecoveryContext,
    loc: &crate::session::ContentLocation,
    offset: u64,
    dst: &mut [u8],
) -> Result<bool> {
    let mut done = 0usize;
    while done < dst.len() {
        let Some(rest) = dst.get_mut(done..) else {
            break;
        };
        let n = ctx.read_location(loc, offset.saturating_add(done as u64), rest)?;
        if n == 0 {
            return Ok(false);
        }
        done += n;
    }
    Ok(true)
}

/// Compares the whole of `path` (exactly `size` bytes) with the entry's content,
/// returning the file's SHA-256 when they are identical.
fn full_content_matches(
    ctx: &RecoveryContext,
    loc: &crate::session::ContentLocation,
    path: &Path,
    size: u64,
    buf: &mut [u8],
) -> Option<String> {
    use std::io::Read;
    let mut file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let half = buf.len() / 2;
    let (ours, theirs) = buf.split_at_mut(half.max(1));
    let mut h = Sha256::new();
    let mut off = 0u64;
    while off < size {
        let n = usize::try_from(size - off)
            .unwrap_or(usize::MAX)
            .min(ours.len())
            .min(theirs.len());
        let (a, b) = (ours.get_mut(..n)?, theirs.get_mut(..n)?);
        file.read_exact(a).ok()?;
        if !matches!(read_source_exact(ctx, loc, off, b), Ok(true)) || a != b {
            return None;
        }
        h.update(&*a);
        off += n as u64;
    }
    // Nothing may follow.
    let mut one = [0u8; 1];
    if file.read(&mut one).ok()? != 0 {
        return None;
    }
    Some(hex(&h.finalize()))
}

/// How an existing destination file relates to the entry being resumed.
#[derive(Debug)]
enum ResumeCheck {
    /// Complete and verified: keep it (with its SHA-256).
    Verified { sha256: String },
    /// Recorded by an earlier run's manifest but no longer matching it: rewrite it.
    Stale,
    /// Nothing there, or a file this export cannot prove it wrote: never replaced
    /// because of `resume`.
    Absent,
}

/// Where the earlier run may have put entry `e` (in the planned folder `dir`), with the
/// hash it recorded: the exact file named by its report, or else `name` and the
/// numbered variants (`name (1)`, ...) that exist, in order.
fn prior_targets(
    root: &Path,
    dir: &Path,
    name: &str,
    e: &SessionEntry,
    prior: &PriorExport,
) -> Vec<(PathBuf, Option<String>)> {
    let dir_rel = relative(root, dir);
    if let Some((rel, original, sha)) = prior.by_entry.get(&e.id) {
        if original == &e.path {
            let (parent, file) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
            // Only a plain name in the very folder this export plans to write.
            let plain = !file.is_empty() && file != "." && file != ".." && !file.contains('\\');
            if plain && parent == dir_rel && sanitize_component(file) == file {
                return vec![(dir.join(file), Some(sha.clone()))];
            }
        }
    }
    let mut out = Vec::new();
    for n in 0..=MAX_RESUME_VARIANTS {
        let path = if n == 0 {
            dir.join(name)
        } else {
            dir.join(numbered(name, n))
        };
        if n > 0 && std::fs::symlink_metadata(&path).is_err() {
            break;
        }
        let sha = prior.hashes.get(&relative(root, &path)).cloned();
        out.push((path, sha));
    }
    out
}

fn resume_check(
    ctx: &RecoveryContext,
    e: &SessionEntry,
    path: &Path,
    recorded: Option<&str>,
    buf: &mut [u8],
) -> ResumeCheck {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ResumeCheck::Absent;
    };
    if !meta.is_file() {
        return ResumeCheck::Absent;
    }
    if let Some(sha) = recorded {
        // Recorded by an earlier run: its hash decides. Exports publish only complete
        // files, so an empty file where content was recorded was emptied by someone
        // else: leave it alone.
        if meta.len() == 0 && e.size > 0 {
            return ResumeCheck::Absent;
        }
        if meta.len() != e.size {
            return ResumeCheck::Stale;
        }
        return match hash_dest(path, buf) {
            Some((h, n)) if n == e.size && h == sha => ResumeCheck::Verified { sha256: h },
            _ => ResumeCheck::Stale,
        };
    }
    // Nothing recorded: only a byte-for-byte identical copy counts. Anything else
    // (empty, a prefix, a different file of the user's) is left untouched.
    if meta.len() != e.size {
        return ResumeCheck::Absent;
    }
    let Ok(loc) = ctx.session().content_location(e.id) else {
        return ResumeCheck::Absent;
    };
    match full_content_matches(ctx, &loc, path, e.size, buf) {
        Some(sha256) => ResumeCheck::Verified { sha256 },
        None => ResumeCheck::Absent,
    }
}

/// Destination write errors that affect every remaining file and should stop the export
/// immediately rather than generating thousands of identical failures.
fn is_fatal_source_error(err: &EngineError) -> bool {
    match err {
        EngineError::Io(io_err) => bib_io::device::is_fatal_device_error(io_err),
        EngineError::Fs(bib_fs::BibFsError::Io(io_err)) => {
            bib_io::device::is_fatal_device_error(io_err)
        }
        _ => false,
    }
}

fn is_fatal_dest_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::ReadOnlyFilesystem
    ) || matches!(err.raw_os_error(), Some(28 | 30 | 112 | 39))
}

/// Orders files by where their content starts on the source (directories first, in
/// plan order), so a spinning disk reads them in one sweep instead of seeking back
/// and forth. Ties and files without a known location keep the plan order.
fn sort_by_lba(ctx: &RecoveryContext, items: &mut [Item]) -> Result<()> {
    let ids: Vec<i64> = items
        .iter()
        .filter(|i| i.entry.kind == EntryKind::File)
        .map(|i| i.entry.id)
        .collect();
    if ids.len() < 2 {
        return Ok(());
    }
    let phys = ctx.session().first_phys_offsets(&ids)?;
    items.sort_by_key(|i| match i.entry.kind {
        EntryKind::Directory => (0u8, 0u64),
        _ => (1, phys.get(&i.entry.id).copied().unwrap_or(u64::MAX)),
    });
    Ok(())
}

/// A content read for the reader thread.
struct ReadJob {
    seq: u64,
    loc: Arc<ContentLocation>,
    size: u64,
}

/// What the reader thread sends back, in order, for each job.
enum Chunk {
    /// `len` bytes of job `seq` in `buf` (`0`: the content ended early).
    Data { seq: u64, buf: Vec<u8>, len: usize },
    /// The read failed.
    Failed {
        seq: u64,
        buf: Vec<u8>,
        err: EngineError,
    },
    /// No more chunks for job `seq`.
    End { seq: u64 },
}

/// Reads jobs' content ahead of the writer (overlapping source reads with hashing and
/// destination writes). Stops reading a job once `abandon >= seq`.
fn reader_loop(
    reader: &ContentReader,
    jobs: mpsc::Receiver<ReadJob>,
    out: mpsc::SyncSender<Chunk>,
    pool: mpsc::Receiver<Vec<u8>>,
    abandon: &AtomicU64,
    stop: &AtomicBool,
) {
    for job in jobs {
        let mut off = 0u64;
        while off < job.size {
            if stop.load(Ordering::Relaxed) || abandon.load(Ordering::Relaxed) >= job.seq {
                break;
            }
            let Ok(mut buf) = pool.recv() else {
                return;
            };
            let want = usize::try_from(job.size - off)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            let res = match buf.get_mut(..want) {
                Some(dst) => reader.read_location(&job.loc, off, dst),
                None => Ok(0),
            };
            match res {
                Ok(n) => {
                    off += n as u64;
                    let ended = n == 0;
                    if out
                        .send(Chunk::Data {
                            seq: job.seq,
                            buf,
                            len: n,
                        })
                        .is_err()
                    {
                        return;
                    }
                    if ended {
                        break;
                    }
                }
                Err(err) => {
                    if out
                        .send(Chunk::Failed {
                            seq: job.seq,
                            buf,
                            err,
                        })
                        .is_err()
                    {
                        return;
                    }
                    break;
                }
            }
        }
        if out.send(Chunk::End { seq: job.seq }).is_err() {
            return;
        }
    }
}

/// A file whose content is being read ahead.
struct Prepared {
    entry: SessionEntry,
    tmp: TmpFile,
    name: String,
    policy: ConflictPolicy,
    seq: u64,
}

/// What a [`Prepared`] file's export ended with.
enum Consumed {
    Done,
    /// Stop the export (cancelled or a fatal error).
    Stop,
}

struct Exporter<'a, 'p> {
    ctx: &'a RecoveryContext,
    opts: &'a ExportOptions,
    root: PathBuf,
    report: ExportReport,
    prog: ExportProgress,
    progress: &'a mut (dyn FnMut(&ExportProgress) + 'p),
    last_progress: Instant,
    created: Vec<(PathBuf, Option<i64>)>,
    verified_dirs: HashSet<PathBuf>,
    cleaned_dirs: HashSet<PathBuf>,
    names: DestNames,
    prior: Option<PriorExport>,
    buf: Vec<u8>,
    seq: u64,
    jobs: Option<mpsc::Sender<ReadJob>>,
    chunks: &'a mpsc::Receiver<Chunk>,
    pool: &'a mpsc::Sender<Vec<u8>>,
    abandon: &'a AtomicU64,
}

impl Exporter<'_, '_> {
    fn tick(&mut self, current: &str) {
        if self.last_progress.elapsed() >= PROGRESS_EVERY {
            self.prog.current = current.to_string();
            (self.progress)(&self.prog);
            self.last_progress = Instant::now();
        }
    }

    fn issue(e: &SessionEntry, reason: String) -> ExportIssue {
        ExportIssue {
            entry_id: e.id,
            path: e.path.clone(),
            reason,
        }
    }

    /// One file finished without content being written (skipped, failed, resumed).
    fn file_done(&mut self, e: &SessionEntry) {
        self.prog.files_done += 1;
        self.tick(&e.path);
    }

    /// Decides where file `e` goes and starts reading it; `Ok(None)` when it needs no
    /// content (resumed, skipped or failed). `Err(())` stops the export.
    fn prepare(
        &mut self,
        e: SessionEntry,
        rel: &[String],
    ) -> std::result::Result<Option<Prepared>, ()> {
        let Some((name, parent)) = rel.split_last() else {
            return Ok(None);
        };
        let dir = match ensure_dir(
            &self.root,
            parent,
            &mut self.created,
            &mut self.verified_dirs,
            None,
        ) {
            Ok(d) => d,
            Err(err) => {
                let fatal = is_fatal_dest_error(&err);
                self.report.errors.push(Self::issue(&e, err.to_string()));
                self.file_done(&e);
                return if fatal { Err(()) } else { Ok(None) };
            }
        };
        if self.opts.resume && self.cleaned_dirs.insert(dir.clone()) {
            remove_stale_tmp(&dir);
        }
        // Resume: keep a verified file, rewrite one the earlier run recorded but that no
        // longer matches its manifest.
        let mut target_name = name.clone();
        let mut policy = self.opts.conflict;
        if let Some(prior) = self.prior.as_ref() {
            let targets = prior_targets(&self.root, &dir, name, &e, prior);
            if self.buf.is_empty() {
                self.buf = vec![0u8; CHUNK];
            }
            for (path, recorded) in targets {
                if self.names.is_written(&path) {
                    continue;
                }
                match resume_check(self.ctx, &e, &path, recorded.as_deref(), &mut self.buf) {
                    ResumeCheck::Verified { sha256 } => {
                        self.names.mark_written(&path);
                        self.report.resumed += 1;
                        self.report.files.push(RecoveredFile {
                            path: relative(&self.root, &path),
                            sha256: if self.opts.write_manifest {
                                sha256
                            } else {
                                String::new()
                            },
                            size: e.size,
                            entry_id: e.id,
                            original_path: e.path.clone(),
                            source: e.source,
                            health: health_name(&e.health),
                        });
                        self.prog.bytes_done += e.size;
                        self.file_done(&e);
                        return Ok(None);
                    }
                    ResumeCheck::Stale => {
                        target_name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| name.clone());
                        policy = ConflictPolicy::Overwrite;
                        break;
                    }
                    ResumeCheck::Absent => {}
                }
            }
        }
        // `Skip`: do not read content that cannot be written. Only a file that was
        // there before this run is skipped; a name this run already wrote gets a
        // numbered name instead (no same-run data loss).
        if policy == ConflictPolicy::Skip {
            let path = dir.join(&target_name);
            if !self.names.is_written(&path) && std::fs::symlink_metadata(&path).is_ok() {
                self.report
                    .skipped
                    .push(Self::issue(&e, "already exists".into()));
                self.file_done(&e);
                return Ok(None);
            }
        }
        let loc = match self.ctx.session().content_location(e.id) {
            Ok(l) => Arc::new(l),
            Err(err) => {
                self.report.errors.push(Self::issue(&e, err.to_string()));
                self.file_done(&e);
                return Ok(None);
            }
        };
        let tmp = match TmpFile::create(&dir, &mut self.names) {
            Ok(t) => t,
            Err(err) => {
                let fatal = is_fatal_dest_error(&err);
                self.report.errors.push(Self::issue(&e, err.to_string()));
                self.file_done(&e);
                return if fatal { Err(()) } else { Ok(None) };
            }
        };
        self.seq += 1;
        let seq = self.seq;
        let sent = self.jobs.as_ref().is_some_and(|j| {
            j.send(ReadJob {
                seq,
                loc,
                size: e.size,
            })
            .is_ok()
        });
        if !sent {
            tmp.discard();
            self.report
                .errors
                .push(Self::issue(&e, "the content reader stopped".into()));
            self.file_done(&e);
            return Err(());
        }
        Ok(Some(Prepared {
            entry: e,
            tmp,
            name: target_name,
            policy,
            seq,
        }))
    }

    /// Writes (and hashes) the content of `p` as the reader delivers it, then publishes
    /// the file.
    fn consume(&mut self, p: Prepared) -> Consumed {
        let Prepared {
            entry: e,
            mut tmp,
            name,
            policy,
            seq,
        } = p;
        let mut hasher = self.opts.write_manifest.then(Sha256::new);
        let mut offset = 0u64;
        let mut failure: Option<(String, bool)> = None;
        let mut short = false;
        loop {
            let Ok(chunk) = self.chunks.recv() else {
                failure.get_or_insert(("the content reader stopped".into(), true));
                break;
            };
            match chunk {
                Chunk::End { seq: s } if s == seq => break,
                Chunk::End { .. } => {}
                // Leftovers of an earlier, abandoned job.
                Chunk::Data { seq: s, buf, .. } | Chunk::Failed { seq: s, buf, .. } if s != seq => {
                    let _ = self.pool.send(buf);
                }
                Chunk::Data { buf, len, .. } => {
                    if len == 0 {
                        short = true;
                    } else if failure.is_none() {
                        let data = buf.get(..len).unwrap_or_default();
                        match tmp.file.write_all(data) {
                            Ok(()) => {
                                if let Some(h) = hasher.as_mut() {
                                    h.update(data);
                                }
                                offset += len as u64;
                                self.prog.bytes_done += len as u64;
                                self.report.bytes_written += len as u64;
                                self.tick(&e.path);
                            }
                            Err(err) => {
                                let fatal = is_fatal_dest_error(&err);
                                failure = Some((err.to_string(), fatal));
                                self.abandon.fetch_max(seq, Ordering::Relaxed);
                            }
                        }
                    }
                    let _ = self.pool.send(buf);
                }
                Chunk::Failed { buf, err, .. } => {
                    let _ = self.pool.send(buf);
                    if failure.is_none() {
                        failure = Some((err.to_string(), is_fatal_source_error(&err)));
                    }
                }
            }
        }
        if self.opts.stop_flag.load(Ordering::Relaxed) && offset < e.size && failure.is_none() {
            tmp.discard();
            self.report.bytes_written = self.report.bytes_written.saturating_sub(offset);
            self.report.cancelled = true;
            return Consumed::Stop;
        }
        if failure.is_none() && (short || offset < e.size) {
            failure = Some((
                format!("content ended at byte {offset} of {}", e.size),
                false,
            ));
        }
        if let Some((reason, fatal)) = failure {
            tmp.discard();
            self.report.bytes_written = self.report.bytes_written.saturating_sub(offset);
            self.report.errors.push(Self::issue(&e, reason));
            self.file_done(&e);
            return if fatal {
                Consumed::Stop
            } else {
                Consumed::Done
            };
        }
        let mtime = if self.opts.set_times {
            e.modified.and_then(ms_to_time)
        } else {
            None
        };
        let published = match tmp.finish(mtime) {
            Ok(()) => tmp.publish(&name, policy, &mut self.names),
            Err(err) => {
                tmp.discard();
                Err(err)
            }
        };
        let mut stop = false;
        match published {
            Err(err) => {
                stop = is_fatal_dest_error(&err);
                self.report.bytes_written = self.report.bytes_written.saturating_sub(offset);
                self.report.errors.push(Self::issue(&e, err.to_string()));
            }
            Ok(None) => {
                self.report.bytes_written = self.report.bytes_written.saturating_sub(offset);
                self.report
                    .skipped
                    .push(Self::issue(&e, "already exists".into()));
            }
            Ok(Some(path)) => {
                self.report.files_recovered += 1;
                if matches!(e.health, RecoveryHealth::Partial { .. }) {
                    self.report.partial_recovered += 1;
                }
                // Every written file is listed (callers mark them recovered or
                // post-process them); the hash is only computed for the manifest.
                self.report.files.push(RecoveredFile {
                    path: relative(&self.root, &path),
                    sha256: hasher.map(|h| hex(&h.finalize())).unwrap_or_default(),
                    size: offset,
                    entry_id: e.id,
                    original_path: e.path.clone(),
                    source: e.source,
                    health: health_name(&e.health),
                });
            }
        }
        self.file_done(&e);
        if stop {
            Consumed::Stop
        } else {
            Consumed::Done
        }
    }

    /// Runs the plan. Returns when every item is done or the export stops.
    fn run(&mut self, items: Vec<Item>) {
        let mut queue: VecDeque<Prepared> = VecDeque::new();
        let mut stopped = false;
        for item in items {
            if self.opts.stop_flag.load(Ordering::Relaxed) {
                self.report.cancelled = true;
                break;
            }
            let Item { entry: e, rel } = item;
            match e.kind {
                EntryKind::Directory => {
                    if let Err(err) = ensure_dir(
                        &self.root,
                        &rel,
                        &mut self.created,
                        &mut self.verified_dirs,
                        e.modified,
                    ) {
                        self.report.errors.push(Self::issue(&e, err.to_string()));
                    }
                    continue;
                }
                EntryKind::Symlink | EntryKind::Other => {
                    let reason = match e.kind {
                        EntryKind::Symlink => "symbolic link (not recreated)".into(),
                        _ => "special file (device, FIFO or socket)".into(),
                    };
                    self.report.skipped.push(Self::issue(&e, reason));
                    self.file_done(&e);
                    continue;
                }
                EntryKind::File => {}
            }
            match self.prepare(e, &rel) {
                Ok(Some(p)) => queue.push_back(p),
                Ok(None) => {}
                Err(()) => {
                    stopped = true;
                    break;
                }
            }
            // One file being written while the next one is read ahead.
            if queue.len() >= 2 {
                if let Some(p) = queue.pop_front() {
                    if let Consumed::Stop = self.consume(p) {
                        stopped = true;
                        break;
                    }
                }
            }
        }
        if !stopped {
            while let Some(p) = queue.pop_front() {
                if self.opts.stop_flag.load(Ordering::Relaxed) {
                    self.report.cancelled = true;
                    queue.push_front(p);
                    break;
                }
                if let Consumed::Stop = self.consume(p) {
                    break;
                }
            }
        }
        if self.opts.stop_flag.load(Ordering::Relaxed) {
            self.report.cancelled = true;
        }
        // Whatever was read ahead but not written is dropped.
        for p in queue {
            p.tmp.discard();
        }
    }
}

/// Recovers entries `ids` (files, or folders with all their descendants) into
/// `out_dir`. See the [module documentation](self) for the safety rules.
///
/// Per-entry problems are collected in the report; `Err` is returned only when the
/// export cannot start (destination refused or not creatable).
pub fn export_entries(
    ctx: &RecoveryContext,
    ids: &[i64],
    out_dir: &Path,
    opts: &ExportOptions,
    progress: &mut dyn FnMut(&ExportProgress),
) -> Result<ExportReport> {
    check_destination(ctx.source(), out_dir, opts.allow_same_device)?;
    std::fs::create_dir_all(out_dir)?;
    let root = std::fs::canonicalize(out_dir)?;
    let mut report = ExportReport {
        out_dir: root.to_string_lossy().into_owned(),
        ..ExportReport::default()
    };
    let mut items = plan(ctx, ids, opts, &mut report)?;
    sort_by_lba(ctx, &mut items)?;
    let prog = ExportProgress {
        files_total: items
            .iter()
            .filter(|i| i.entry.kind != EntryKind::Directory)
            .count() as u64,
        bytes_total: items
            .iter()
            .filter(|i| i.entry.kind == EntryKind::File)
            .map(|i| i.entry.size)
            .sum(),
        ..ExportProgress::default()
    };
    progress(&prog);
    let mut verified_dirs = HashSet::new();
    verified_dirs.insert(root.clone());
    let provenance = if opts.resume || opts.write_manifest {
        provenance_of(ctx)
    } else {
        String::new()
    };
    let prior = opts.resume.then(|| load_prior(&root, &provenance));
    // Only a manifest and report this source wrote are replaced by a resumed run.
    let replace_manifest = prior.as_ref().is_some_and(|p| p.trusted);
    let reader = ctx.content_reader();
    let abandon = AtomicU64::new(0);
    let (job_tx, job_rx) = mpsc::channel::<ReadJob>();
    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Chunk>(PIPELINE_BUFFERS);
    let (pool_tx, pool_rx) = mpsc::channel::<Vec<u8>>();
    for _ in 0..PIPELINE_BUFFERS {
        let _ = pool_tx.send(vec![0u8; CHUNK]);
    }
    let (mut report, created, mut names) = std::thread::scope(|s| {
        let reader_ref = &reader;
        let abandon_ref = &abandon;
        let stop = &opts.stop_flag;
        s.spawn(move || reader_loop(reader_ref, job_rx, chunk_tx, pool_rx, abandon_ref, stop));
        let mut ex = Exporter {
            ctx,
            opts,
            root: root.clone(),
            report,
            prog,
            progress,
            last_progress: Instant::now(),
            created: Vec::new(),
            verified_dirs,
            cleaned_dirs: HashSet::new(),
            names: DestNames::default(),
            prior,
            buf: Vec::new(),
            seq: 0,
            jobs: Some(job_tx),
            chunks: &chunk_rx,
            pool: &pool_tx,
            abandon: &abandon,
        };
        ex.run(items);
        // Stop the reader and drain what it already sent, so it can finish.
        abandon.store(u64::MAX, Ordering::Relaxed);
        ex.jobs = None;
        for c in chunk_rx.iter() {
            match c {
                Chunk::Data { buf, .. } | Chunk::Failed { buf, .. } => {
                    let _ = pool_tx.send(buf);
                }
                Chunk::End { .. } => {}
            }
        }
        (ex.progress)(&ex.prog);
        (ex.report, ex.created, ex.names)
    });
    report.dirs_created = created.len() as u64;
    if opts.write_manifest {
        // A resumed export replaces the earlier run's manifest and report of the same
        // source (they now list every file); otherwise an existing file is never
        // replaced (another drive's recovery keeps its own manifest).
        let policy = if replace_manifest {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::KeepBoth
        };
        if let Err(err) =
            write_manifest_files(ctx, &root, &mut report, &mut names, policy, &provenance)
        {
            report.errors.push(ExportIssue {
                entry_id: 0,
                path: MANIFEST_NAME.into(),
                reason: format!("could not write the recovery manifest: {err}"),
            });
        }
    }
    if opts.set_times {
        for (dir, mtime) in created.iter().rev() {
            if let Some(t) = mtime.and_then(ms_to_time) {
                // Opening a folder for writing times is not possible everywhere
                // (Windows); this is best effort.
                if let Ok(f) = File::open(dir) {
                    let _ = f.set_modified(t);
                }
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_component(".."), "_");
        assert_eq!(sanitize_component("."), "_");
        assert_eq!(sanitize_component(""), "_");
        assert_eq!(sanitize_component("a/b\\c"), "a_b_c");
        assert_eq!(sanitize_component("x\0y\n"), "x_y_");
        assert_eq!(sanitize_component("CON"), "_CON");
        assert_eq!(sanitize_component("con.txt"), "_con.txt");
        assert_eq!(sanitize_component("ok. . "), "ok");
        assert_eq!(sanitize_component("what?.txt"), "what_.txt");
        let long = format!("{}.jpeg", "é".repeat(200));
        let s = sanitize_component(&long);
        assert!(s.len() <= 240 && s.ends_with(".jpeg"));
        assert_eq!(
            path_components("/Vol/../a//b", false, false),
            vec!["Vol", "_", "a", "b"]
        );
        assert_eq!(
            path_components("/Vol/.Trashes/501/.env", false, true),
            vec!["Vol", "_Trashes", "501", ".env"]
        );
        assert_eq!(
            path_components("/Vol/.Trashes", true, true),
            vec!["Vol", "_Trashes"]
        );
        assert_eq!(sanitize_dir_component(".Trashes", true), "_Trashes");
        assert_eq!(sanitize_dir_component(".Trashes", false), ".Trashes");
        assert_eq!(sanitize_dir_component("...", true), "_");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered(".hidden", 1), ".hidden (1)");
        assert_eq!(
            ConflictPolicy::parse("keep-both"),
            Some(ConflictPolicy::KeepBoth)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_guard_resolves_the_disk_holding_a_folder() {
        use crate::devices::linux::{backing_disks, mount_table, split_dev};
        use std::os::unix::fs::MetadataExt;
        let here = std::fs::canonicalize(".").unwrap();
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let table = mount_table(&mounts);
        let Some((_, src)) = table.iter().find(|(mp, _)| here.starts_with(mp)) else {
            return;
        };
        let Ok(meta) = std::fs::metadata(src) else {
            return; // overlay / container roots have no device node to compare
        };
        // The partition (or device) holding this folder is "the same device"...
        assert_eq!(linux_same_device(Path::new(src), &here), Some(true));
        // ...and so is its whole disk.
        let (maj, min) = split_dev(meta.rdev());
        for disk in backing_disks(Path::new("/sys/dev/block"), maj, min) {
            let dev = Path::new("/dev").join(disk.file_name().unwrap());
            if dev.exists() {
                assert_eq!(
                    linux_same_device(&dev, &here),
                    Some(true),
                    "{}",
                    dev.display()
                );
            }
        }
        // A tmpfs destination is never on a disk.
        if let Some((mp, _)) = table.iter().find(|(_, s)| s == "tmpfs") {
            assert_eq!(linux_same_device(Path::new(src), mp), Some(false));
        }
    }

    #[test]
    fn truncation_never_leaves_a_trailing_dot_or_space() {
        // No usable extension (too long), and the 240-byte cut lands right after a dot.
        let name = format!("{}.{}", "a".repeat(239), "b".repeat(20));
        let s = sanitize_component(&name);
        assert_eq!(s, "a".repeat(239));
        let name = format!("{} {}", "a".repeat(239), "b".repeat(20));
        assert_eq!(sanitize_component(&name), "a".repeat(239));
        assert_eq!(sanitize_component("CONIN$"), "_CONIN$");
        assert_eq!(sanitize_component("conout$.txt"), "_conout$.txt");
    }

    /// A context over a memory image holding carved hits `(offset, size, name)`.
    fn carved_ctx(img: Vec<u8>, hits: &[(u64, u64, &str)]) -> (RecoveryContext, Vec<i64>) {
        use crate::scanner::{ScanMode, ScanStatus};
        use crate::session::{ScanMeta, ScanSession};
        use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};

        let source =
            Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: "mem".into(),
                source_size: source.len(),
                target: spec,
                mode: ScanMode::CarveOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 0,
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        let carved: Vec<(CarvedFile, u64)> = hits
            .iter()
            .enumerate()
            .map(|(i, &(offset, size, name))| {
                (
                    CarvedFile {
                        id: i as u64 + 1,
                        kind: SignatureKind::Jpeg,
                        category: FileCategory::Photo,
                        extension: "jpg",
                        mime_type: "image/jpeg",
                        offset,
                        size,
                        confidence: Confidence::High,
                        size_validated: true,
                        suggested_name: name.to_string(),
                        overlaps_known_extent: false,
                        known_extent_overlap_bytes: 0,
                    },
                    0,
                )
            })
            .collect();
        let ids = session
            .insert_carved(&carved)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.id)
            .collect();
        let ctx = RecoveryContext::with_source(&crate::default_registry(), session, source, None)
            .unwrap();
        (ctx, ids)
    }

    fn overwrite_opts() -> ExportOptions {
        ExportOptions {
            conflict: ConflictPolicy::Overwrite,
            allow_same_device: true,
            set_times: false,
            ..ExportOptions::default()
        }
    }

    /// C-H3: two entries of one export mapping to the same name must not overwrite each
    /// other (losing the first and counting it twice).
    #[test]
    fn overwrite_never_replaces_a_file_written_by_the_same_export() {
        let mut img = vec![0u8; 64 << 10];
        img[4096..8192].fill(b'A');
        img[16384..20480].fill(b'B');
        let (ctx, ids) = carved_ctx(img, &[(4096, 4096, "same.jpg"), (16384, 4096, "same.jpg")]);
        assert_eq!(ids.len(), 2);
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("same.jpg"), b"old").unwrap();
        let report =
            export_entries(&ctx, &ids, out.path(), &overwrite_opts(), &mut |_| {}).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.files_recovered, 2);
        let paths: HashSet<&str> = report.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, HashSet::from(["same.jpg", "same (1).jpg"]));
        // The pre-existing file was replaced once; both recovered contents survive.
        let a = std::fs::read(out.path().join("same.jpg")).unwrap();
        let b = std::fs::read(out.path().join("same (1).jpg")).unwrap();
        assert_eq!(a, vec![b'A'; 4096]);
        assert_eq!(b, vec![b'B'; 4096]);
        // No temporary files are left behind.
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 2);
    }

    /// C-L5: a failed read (or a cancel) under `Overwrite` leaves an existing file
    /// untouched.
    #[test]
    fn overwrite_keeps_the_existing_file_when_the_read_fails() {
        // The hit runs past the end of the image, so its content ends early.
        let (ctx, ids) = carved_ctx(vec![7u8; 16 << 10], &[(8192, 64 << 10, "photo.jpg")]);
        let out = tempfile::tempdir().unwrap();
        let existing = out.path().join("photo.jpg");
        std::fs::write(&existing, b"precious").unwrap();
        let report =
            export_entries(&ctx, &ids, out.path(), &overwrite_opts(), &mut |_| {}).unwrap();
        assert_eq!(report.files_recovered, 0);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(std::fs::read(&existing).unwrap(), b"precious");
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 1);

        // Cancelled before anything is read: same guarantee.
        let (ctx, ids) = carved_ctx(vec![7u8; 16 << 10], &[(0, 4096, "photo.jpg")]);
        let opts = overwrite_opts();
        let report = export_entries(&ctx, &ids, out.path(), &opts, &mut |p| {
            if p.files_total > 0 {
                opts.stop_flag.store(true, Ordering::Relaxed);
            }
        })
        .unwrap();
        assert!(report.cancelled);
        assert_eq!(std::fs::read(&existing).unwrap(), b"precious");
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 1);
    }

    #[test]
    fn keep_both_numbers_many_same_named_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut names = DestNames::default();
        for n in 0..50u32 {
            let path = TmpFile::create(dir.path(), &mut names)
                .unwrap()
                .write_and_publish(b"x", "x.txt", ConflictPolicy::KeepBoth, &mut names)
                .unwrap()
                .unwrap();
            let want = if n == 0 {
                "x.txt".to_string()
            } else {
                numbered("x.txt", n)
            };
            assert_eq!(path, dir.path().join(want));
        }
        // The next free suffix is remembered: no re-probing from (1).
        assert_eq!(names.next_suffix.get(&dir.path().join("x.txt")), Some(&50));
        // Only the published files: no temporary files are left.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 50);
    }

    /// Two names differing only in case never overwrite each other under `Overwrite`
    /// (they are one file on case-insensitive volumes), and `Skip` keeps what exists.
    #[test]
    fn same_run_collisions_ignore_case() {
        let dir = tempfile::tempdir().unwrap();
        let mut names = DestNames::default();
        let first = TmpFile::create(dir.path(), &mut names)
            .unwrap()
            .write_and_publish(b"A", "Photo.JPG", ConflictPolicy::Overwrite, &mut names)
            .unwrap()
            .unwrap();
        let second = TmpFile::create(dir.path(), &mut names)
            .unwrap()
            .write_and_publish(b"B", "photo.jpg", ConflictPolicy::Overwrite, &mut names)
            .unwrap()
            .unwrap();
        assert_eq!(first, dir.path().join("Photo.JPG"));
        assert_eq!(second, dir.path().join("photo (1).jpg"));
        assert_eq!(std::fs::read(&first).unwrap(), b"A");
        std::fs::write(dir.path().join("keep.txt"), b"mine").unwrap();
        let skipped = TmpFile::create(dir.path(), &mut names)
            .unwrap()
            .write_and_publish(b"new", "keep.txt", ConflictPolicy::Skip, &mut names)
            .unwrap();
        assert!(skipped.is_none());
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"mine");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    /// C-M2: a provided device (RAID, decrypted volume) is checked against the image
    /// files and raw devices it was built from.
    #[test]
    fn provided_sources_are_checked_against_their_backing_origins() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("member0.img");
        std::fs::write(&img, b"x").unwrap();
        let dev = || -> Arc<dyn bib_io::BlockDevice> {
            Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 4096]))
        };
        let plain = Source::from_device("raid", dev()).unwrap();
        assert!(plain.backing().is_empty());
        assert!(check_destination(&plain, &tmp.path().join("out"), false).is_ok());
        let backed = Source::from_device_with_backing(
            "raid",
            dev(),
            [
                SourceOrigin::Provided("ignored".into()),
                SourceOrigin::ImageFile(img.clone()),
            ],
        )
        .unwrap();
        assert_eq!(backed.backing(), &[SourceOrigin::ImageFile(img)]);
        assert!(matches!(
            check_destination(&backed, &tmp.path().join("out"), false),
            Err(EngineError::SameDevice(_))
        ));
        assert!(check_destination(&backed, &tmp.path().join("out"), true).is_ok());
        let elsewhere = tempfile::tempdir().unwrap();
        assert!(check_destination(&backed, elsewhere.path(), false).is_ok());
    }

    fn resume_image() -> (Vec<u8>, [(u64, u64, &'static str); 4]) {
        let img: Vec<u8> = (0..256usize << 10).map(|i| (i * 7 % 251) as u8).collect();
        let hits = [
            (4096, 20_000, "a.jpg"),
            (32_768, 150_000, "b.jpg"),
            (196_608, 30_000, "c.jpg"),
            (229_376, 10_000, "a.jpg"),
        ];
        (img, hits)
    }

    fn sha_hex(data: &[u8]) -> String {
        hex(&Sha256::digest(data))
    }

    /// Every listed file exists, hashes to its manifest entry and equals the source.
    fn assert_parity(out: &Path, report: &ExportReport, img: &[u8], hits: &[(u64, u64, &str)]) {
        let manifest = std::fs::read_to_string(out.join(MANIFEST_NAME)).unwrap();
        assert!(manifest.starts_with(PROVENANCE_PREFIX));
        assert_eq!(
            manifest.lines().filter(|l| !l.starts_with('#')).count(),
            report.files.len()
        );
        for f in &report.files {
            let data = std::fs::read(out.join(&f.path)).unwrap();
            assert_eq!(sha_hex(&data), f.sha256, "{}", f.path);
            assert!(manifest.contains(&format!("{}  {}", f.sha256, f.path)));
            assert_eq!(data.len() as u64, f.size);
            let found = hits
                .iter()
                .any(|&(o, sz, _)| sz == f.size && img[o as usize..(o + sz) as usize] == data[..]);
            assert!(found, "{} does not match the source", f.path);
        }
    }

    #[test]
    fn resume_skips_verified_files_and_rewrites_damaged_ones() {
        let (img, hits) = resume_image();
        let (ctx, ids) = carved_ctx(img.clone(), &hits);
        assert_eq!(ids.len(), 4);
        let out = tempfile::tempdir().unwrap();
        let opts = ExportOptions {
            allow_same_device: true,
            set_times: false,
            write_manifest: true,
            ..ExportOptions::default()
        };
        let first = export_entries(&ctx, &ids, out.path(), &opts, &mut |_| {}).unwrap();
        assert_eq!(first.files_recovered, 4);
        assert_eq!(first.resumed, 0);
        let names: HashSet<&str> = first.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            names,
            HashSet::from(["a.jpg", "a (1).jpg", "b.jpg", "c.jpg"])
        );

        // Simulate an interrupted / damaged destination.
        let b = out.path().join("b.jpg");
        let full_b = std::fs::read(&b).unwrap();
        std::fs::write(&b, &full_b[..1000]).unwrap(); // truncated
        let c = out.path().join("c.jpg");
        let mut bad_c = std::fs::read(&c).unwrap();
        bad_c[15_000] ^= 0xFF; // same size, one flipped byte
        std::fs::write(c, bad_c).unwrap();
        std::fs::remove_file(out.path().join("a (1).jpg")).unwrap(); // never written

        let resume = ExportOptions {
            resume: true,
            ..opts.clone()
        };
        let second = export_entries(&ctx, &ids, out.path(), &resume, &mut |_| {}).unwrap();
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert!(second.skipped.is_empty(), "{:?}", second.skipped);
        assert_eq!(second.resumed, 1, "only a.jpg was intact");
        assert_eq!(second.files_recovered, 3);
        assert_eq!(second.files.len(), 4);
        let names: HashSet<&str> = second.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            names,
            HashSet::from(["a.jpg", "a (1).jpg", "b.jpg", "c.jpg"])
        );
        assert_eq!(std::fs::read(&b).unwrap(), full_b);
        // The manifest and report were replaced, not duplicated; no temporary files.
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 6);
        assert_parity(out.path(), &second, &img, &hits);
        // The same hashes as the uninterrupted run.
        for f in &second.files {
            let orig = first.files.iter().find(|o| o.path == f.path).unwrap();
            assert_eq!(orig.sha256, f.sha256);
        }

        // A third run finds everything verified and writes nothing.
        let third = export_entries(&ctx, &ids, out.path(), &resume, &mut |_| {}).unwrap();
        assert_eq!(third.resumed, 4);
        assert_eq!(third.files_recovered, 0);
        assert_eq!(third.bytes_written, 0);
        assert_parity(out.path(), &third, &img, &hits);
    }

    #[test]
    fn resume_without_a_manifest_compares_content_and_keeps_foreign_files() {
        let (img, hits) = resume_image();
        let (ctx, ids) = carved_ctx(img.clone(), &hits);
        let out = tempfile::tempdir().unwrap();
        let plain = ExportOptions {
            allow_same_device: true,
            set_times: false,
            ..ExportOptions::default()
        };
        let first = export_entries(&ctx, &ids, out.path(), &plain, &mut |_| {}).unwrap();
        assert_eq!(first.files_recovered, 4);
        assert!(!out.path().join(MANIFEST_NAME).exists());

        // A prefix of b.jpg, an empty a-like file and a middle-corrupted copy are
        // nothing an export leaves behind (it publishes complete files only): they are
        // the user's and must survive; c.jpg is a file of the user's too.
        let b = out.path().join("b.jpg");
        let full_b = std::fs::read(&b).unwrap();
        std::fs::write(&b, &full_b[..1000]).unwrap();
        let c = out.path().join("c.jpg");
        std::fs::write(&c, b"the user's own c.jpg").unwrap();
        // A leftover temporary file of an interrupted run is cleaned up.
        std::fs::write(out.path().join(".bib-recover-1-1.tmp"), b"partial").unwrap();

        let resume = ExportOptions {
            resume: true,
            write_manifest: true,
            ..plain.clone()
        };
        let second = export_entries(&ctx, &ids, out.path(), &resume, &mut |_| {}).unwrap();
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        // a.jpg and "a (1).jpg" verified by their entire content.
        assert_eq!(second.resumed, 2);
        assert_eq!(second.files_recovered, 2);
        assert_eq!(
            std::fs::read(&b).unwrap(),
            &full_b[..1000],
            "never replaced"
        );
        assert_eq!(std::fs::read(&c).unwrap(), b"the user's own c.jpg");
        assert!(!out.path().join(".bib-recover-1-1.tmp").exists());
        let names: HashSet<&str> = second.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            names,
            HashSet::from(["a.jpg", "a (1).jpg", "b (1).jpg", "c (1).jpg"])
        );
        // Resumed files are hashed for the new manifest too: 100% parity.
        assert!(second.files.iter().all(|f| f.sha256.len() == 64));
        assert_parity(out.path(), &second, &img, &hits);
    }

    #[test]
    fn resume_ignores_foreign_checksum_lists() {
        let dir = tempfile::tempdir().unwrap();
        let h = "ab".repeat(32);
        std::fs::write(
            dir.path().join("SHA256SUMS.txt"),
            format!("{h}  ./x/a.jpg\n{h} *b.jpg\n"),
        )
        .unwrap();
        std::fs::write(dir.path().join("SHA256SUMS"), format!("{h}  c.jpg\n")).unwrap();
        let prov = "cd".repeat(32);
        assert!(load_prior(dir.path(), &prov).hashes.is_empty());
        // Our own manifest is read (both text and binary forms).
        std::fs::write(
            dir.path().join(MANIFEST_NAME),
            format!("{PROVENANCE_PREFIX}{prov}\n{h}  ./x/a.jpg\n{h} *b.jpg\nnot-a-hash  c.jpg\n"),
        )
        .unwrap();
        let p = load_prior(dir.path(), &prov);
        assert!(p.trusted);
        assert_eq!(p.hashes.get("x/a.jpg"), Some(&h));
        assert_eq!(p.hashes.get("b.jpg"), Some(&h));
        assert_eq!(p.hashes.len(), 2);
        // A report not written by BringItBack is ignored.
        std::fs::write(
            dir.path().join(REPORT_NAME),
            format!(r#"{{"tool":"other","files":[{{"path":"z","sha256":"{h}","size":1,"entry_id":7,"original_path":"/z","source":"live","health":"intact"}}]}}"#),
        )
        .unwrap();
        assert!(load_prior(dir.path(), &prov).by_entry.is_empty());
        // Our own report is read only for the same source.
        let doc = |p: &str| {
            format!(
                r#"{{"tool":"BringItBack","provenance":"{p}","files":[{{"path":"z","sha256":"{h}","size":1,"entry_id":7,"original_path":"/z","source":"live","health":"intact"}}]}}"#
            )
        };
        std::fs::write(dir.path().join(REPORT_NAME), doc(&prov)).unwrap();
        assert_eq!(load_prior(dir.path(), &prov).by_entry.len(), 1);
        std::fs::write(dir.path().join(REPORT_NAME), doc("")).unwrap();
        assert!(load_prior(dir.path(), &prov).by_entry.is_empty());
        // Another source's (or an unlabelled) manifest and report are not trusted.
        let other = "ef".repeat(32);
        std::fs::write(dir.path().join(REPORT_NAME), doc(&other)).unwrap();
        let p = load_prior(dir.path(), &other.replace('e', "0"));
        assert!(!p.trusted && p.hashes.is_empty() && p.by_entry.is_empty());
        std::fs::write(dir.path().join(MANIFEST_NAME), format!("{h}  b.jpg\n")).unwrap();
        let p = load_prior(dir.path(), &prov);
        assert!(p.hashes.is_empty() && !p.trusted);
        // An empty current provenance never matches.
        assert!(!load_prior(dir.path(), "").trusted);
    }

    /// Audit R2 H3: resuming drive B into a folder holding drive A's recovery must never
    /// treat A's files as stale and overwrite them.
    #[test]
    fn resume_never_overwrites_another_drives_recovery() {
        let img_a: Vec<u8> = (0..256usize << 10).map(|i| (i * 7 % 251) as u8).collect();
        let img_b: Vec<u8> = (0..256usize << 10).map(|i| (i * 13 % 241) as u8).collect();
        // Same device name and size; same planned names; different file sizes.
        let hits_a = [(4096u64, 20_000u64, "DCIM/IMG_0001.JPG")];
        let hits_b = [(8192u64, 30_000u64, "DCIM/IMG_0001.JPG")];
        let (ctx_a, ids_a) = carved_ctx(img_a.clone(), &hits_a);
        let (ctx_b, ids_b) = carved_ctx(img_b.clone(), &hits_b);
        assert_ne!(provenance_of(&ctx_a), provenance_of(&ctx_b));
        assert_eq!(provenance_of(&ctx_a), provenance_of(&ctx_a));
        let out = tempfile::tempdir().unwrap();
        let opts = ExportOptions {
            allow_same_device: true,
            set_times: false,
            write_manifest: true,
            ..ExportOptions::default()
        };
        let a = export_entries(&ctx_a, &ids_a, out.path(), &opts, &mut |_| {}).unwrap();
        assert_eq!(a.files_recovered, 1);
        let a_path = out.path().join(&a.files[0].path);
        let a_bytes = std::fs::read(&a_path).unwrap();
        assert_eq!(a_bytes, &img_a[4096..24_096]);
        let a_manifest = std::fs::read(out.path().join(MANIFEST_NAME)).unwrap();
        let a_report = std::fs::read(out.path().join(REPORT_NAME)).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&a_report).unwrap();
        assert_eq!(json["provenance"], provenance_of(&ctx_a));

        for policy in [ConflictPolicy::KeepBoth, ConflictPolicy::Skip] {
            let resume = ExportOptions {
                resume: true,
                conflict: policy,
                ..opts.clone()
            };
            let b = export_entries(&ctx_b, &ids_b, out.path(), &resume, &mut |_| {}).unwrap();
            assert!(b.errors.is_empty(), "{:?}", b.errors);
            // Nothing of drive A's is ever taken as already recovered.
            assert!(b.files.iter().all(|f| f.path != a.files[0].path));
            assert_eq!(std::fs::read(&a_path).unwrap(), a_bytes, "{policy:?}");
            // Drive A's manifest and report are kept too.
            assert_eq!(
                std::fs::read(out.path().join(MANIFEST_NAME)).unwrap(),
                a_manifest
            );
            assert_eq!(
                std::fs::read(out.path().join(REPORT_NAME)).unwrap(),
                a_report
            );
            match policy {
                ConflictPolicy::KeepBoth => {
                    assert_eq!(b.resumed, 0);
                    assert_eq!(b.files_recovered, 1);
                    assert_ne!(b.files[0].path, a.files[0].path);
                    let got = std::fs::read(out.path().join(&b.files[0].path)).unwrap();
                    assert_eq!(got, &img_b[8192..38_192]);
                }
                _ => {
                    // The KeepBoth run's own copy of B's file is verified by content.
                    assert_eq!(b.files_recovered, 0);
                    assert_eq!(b.resumed, 1);
                    let got = std::fs::read(out.path().join(&b.files[0].path)).unwrap();
                    assert_eq!(got, &img_b[8192..38_192]);
                }
            }
        }
        // Drive A itself still resumes against its own records.
        let resume = ExportOptions {
            resume: true,
            ..opts.clone()
        };
        let again = export_entries(&ctx_a, &ids_a, out.path(), &resume, &mut |_| {}).unwrap();
        assert_eq!(again.resumed, 1);
        assert_eq!(again.files_recovered, 0);
        assert_eq!(std::fs::read(&a_path).unwrap(), a_bytes);
    }

    /// A middle-corrupted file of the right size is not taken as already recovered.
    #[test]
    fn resume_without_a_manifest_rejects_middle_corruption() {
        let (img, hits) = resume_image();
        let (ctx, ids) = carved_ctx(img.clone(), &hits);
        let out = tempfile::tempdir().unwrap();
        let plain = ExportOptions {
            allow_same_device: true,
            set_times: false,
            ..ExportOptions::default()
        };
        export_entries(&ctx, &ids, out.path(), &plain, &mut |_| {}).unwrap();
        let b = out.path().join("b.jpg");
        let mut bad = std::fs::read(&b).unwrap();
        bad[75_000] ^= 0x55; // far from both 64 KiB ends
        std::fs::write(&b, &bad).unwrap();
        let resume = ExportOptions {
            resume: true,
            ..plain
        };
        let second = export_entries(&ctx, &ids, out.path(), &resume, &mut |_| {}).unwrap();
        assert_eq!(second.resumed, 3);
        assert_eq!(second.files_recovered, 1);
        assert!(second.files.iter().any(|f| f.path == "b (1).jpg"));
        assert_eq!(std::fs::read(&b).unwrap(), bad, "the user's file is kept");
    }

    #[test]
    fn canonical_destination_handles_missing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("a/b/c");
        let c = canonical_destination(&p).unwrap();
        assert!(c.ends_with("a/b/c"));
        assert!(canonical_destination(&tmp.path().join("x/../y")).is_err());
    }

    /// A destination reached through a symbolic link (even a dangling one) resolves to
    /// where the write would land, so it is checked against the real folder.
    #[cfg(unix)]
    #[test]
    fn canonical_destination_follows_dangling_links() {
        let src_dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(src_dir.path()).unwrap();
        let link = other.path().join("link");
        std::os::unix::fs::symlink(real.join("newdir"), &link).unwrap();
        let c = canonical_destination(&link).unwrap();
        assert_eq!(c, real.join("newdir"));
        let c = canonical_destination(&link.join("deeper")).unwrap();
        assert_eq!(c, real.join("newdir/deeper"));
        // A relative link through an existing folder.
        std::fs::create_dir(real.join("sub")).unwrap();
        let rel = other.path().join("rel");
        std::os::unix::fs::symlink("../", &rel).unwrap();
        let c = canonical_destination(&rel.join("x")).unwrap();
        assert_eq!(
            c,
            std::fs::canonicalize(other.path().join(".."))
                .unwrap()
                .join("x")
        );
        // Loops are bounded.
        let a = other.path().join("a");
        let b = other.path().join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert!(canonical_destination(&a.join("x")).is_err());

        // The image guard sees through the link.
        let img = real.join("disk.img");
        std::fs::write(&img, vec![0u8; 4096]).unwrap();
        let source = Source::open(&img).unwrap();
        assert!(matches!(
            check_destination(&source, &link, false),
            Err(EngineError::SameDevice(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn output_files_are_guarded() {
        let src_dir = tempfile::tempdir().unwrap();
        let img = src_dir.path().join("disk.img");
        std::fs::write(&img, vec![0u8; 4096]).unwrap();
        let source = Source::open(&img).unwrap();
        let out = tempfile::tempdir().unwrap();
        let target = out.path().join("out.img");
        assert!(guard_output_file(&source, &target, false).is_ok());
        // Into the image's folder: refused (allowed with allow_same_device).
        assert!(guard_output_file(&source, &src_dir.path().join("x.img"), false).is_err());
        assert!(guard_output_file(&source, &src_dir.path().join("x.img"), true).is_ok());
        // Over the source image itself: refused even with allow_same_device.
        assert!(matches!(
            guard_output_file(&source, &img, true),
            Err(EngineError::SameDevice(_))
        ));
        // A symbolic link at the target is refused, and never opened through.
        let victim = out.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        assert!(guard_output_file(&source, &target, false).is_err());
        assert!(open_output_file(&target, OutputMode::Truncate).is_err());
        assert!(open_output_file(&target, OutputMode::Existing).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        // A folder is not a file.
        assert!(guard_output_file(&source, out.path(), false).is_err());
        // Regular files open; CreateNew refuses an existing one.
        let plain = out.path().join("plain");
        open_output_file(&plain, OutputMode::CreateNew).unwrap();
        assert!(open_output_file(&plain, OutputMode::CreateNew).is_err());
        std::fs::write(&plain, b"12345").unwrap();
        open_output_file(&plain, OutputMode::Truncate).unwrap();
        assert_eq!(std::fs::metadata(&plain).unwrap().len(), 0);

        // The path-only guard (bib report) works without opening the source, and
        // strips a container suffix.
        let recorded = format!("{}::luks2@p1", img.display());
        assert!(matches!(
            check_destination_for_source_path(Path::new(&recorded), src_dir.path(), false),
            Err(EngineError::SameDevice(_))
        ));
        assert!(check_destination_for_source_path(Path::new(&recorded), out.path(), false).is_ok());
        assert!(guard_output_file_for_source_path(Path::new(&recorded), &img, true).is_err());
        assert!(
            check_destination_for_source_path(Path::new("/no/such/source"), out.path(), false)
                .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_to_source_image_in_another_dir_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let src_dir = root.path().join("src");
        let other_dir = root.path().join("other");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        let img = src_dir.join("disk.img");
        std::fs::write(&img, vec![0xABu8; 4096]).unwrap();
        let link = other_dir.join("alias.img");
        std::fs::hard_link(&img, &link).unwrap();

        let source = Source::open(&img).unwrap();
        assert!(matches!(
            guard_output_file(&source, &link, false),
            Err(EngineError::SameDevice(_))
        ));
        assert!(matches!(
            guard_output_file(&source, &link, true),
            Err(EngineError::SameDevice(_))
        ));
        assert!(matches!(
            guard_output_file_for_source_path(&img, &link, false),
            Err(EngineError::SameDevice(_))
        ));
        assert!(matches!(
            guard_output_file_for_source_path(&img, &link, true),
            Err(EngineError::SameDevice(_))
        ));
        assert!(matches!(
            check_destination(&source, &link, false),
            Err(EngineError::SameDevice(_))
        ));
        // An unrelated regular file in the other directory is still allowed.
        let unrelated = other_dir.join("copy.img");
        std::fs::write(&unrelated, vec![0u8; 4096]).unwrap();
        assert!(guard_output_file(&source, &unrelated, false).is_ok());
    }

    #[test]
    fn mount_sources_fail_closed() {
        let local = vec!["mybox".to_string()];
        use MountSourceKind::*;
        let c = |s: &str, t: Option<&str>| classify_mount_source(s, t, &local);
        assert_eq!(c("server:/export", Some("nfs")), Remote);
        assert_eq!(c("[fe80::1]:/export", Some("nfs4")), Remote);
        assert_eq!(c("127.0.0.1:/export", Some("nfs")), Unknown);
        assert_eq!(c("localhost:/export", Some("nfs")), Unknown);
        assert_eq!(c("mybox.lan:/export", Some("nfs")), Unknown);
        assert_eq!(c("//server/share", Some("cifs")), Remote);
        assert_eq!(c("//user@localhost/share", None), Unknown);
        assert_eq!(c("//user@server/share", None), Remote);
        assert_eq!(c("fuse:foo", Some("fuse")), Unknown);
        assert_eq!(c("pool/data", Some("zfs")), Unknown);
        assert_eq!(c("pool:data", Some("zfs")), Unknown);
        assert_eq!(c("user@host:/home", Some("fuse.sshfs")), Unknown);
        assert_eq!(c("bindfs", None), Unknown);
        assert_eq!(c("map auto_home", None), Unknown);
        assert_eq!(c("tmpfs", Some("tmpfs")), Memory);
        assert_eq!(c("overlay", Some("overlay")), Unknown);
    }

    #[test]
    fn windows_destinations_are_classified_strictly() {
        let local = vec!["MYPC".to_string()];
        let c = |s: &str| classify_windows_dest(&s.to_ascii_uppercase(), &local);
        assert_eq!(c(r"D:\Recovered"), WinDest::Letter('D'));
        assert_eq!(c(r"\\?\E:\x"), WinDest::Letter('E'));
        assert_eq!(c(r"\\server\share\x"), WinDest::Remote);
        assert_eq!(c(r"\\?\UNC\server\share"), WinDest::Remote);
        for local_share in [
            r"\\localhost\C$\x",
            r"\\127.0.0.1\c$",
            r"\\[::1]\share",
            r"\\::1\share",
            r"\\MYPC\share",
            r"\\mypc.corp.example\share",
            r"\\?\UNC\localhost\C$",
        ] {
            assert_eq!(c(local_share), WinDest::Unknown, "{local_share}");
        }
        // Volume GUID and GLOBALROOT paths are not drive letters.
        assert_eq!(
            c(r"\\?\Volume{0b4b6a2d-0000-0000-0000-100000000000}\x"),
            WinDest::Unknown
        );
        assert_eq!(
            c(r"\\?\GLOBALROOT\Device\HarddiskVolume3\x"),
            WinDest::Unknown
        );
        assert_eq!(drive_letter_of("C:"), Some('C'));
        assert_eq!(drive_letter_of("VOLUME{"), None);
        assert_eq!(drive_letter_of("GLOBALROOT"), None);
        assert_eq!(drive_letter_of("CC:"), None);
    }

    #[test]
    fn unhide_dot_folders_renames_directories_only_and_supports_resume() {
        use crate::scanner::{ScanMode, ScanStatus};
        use crate::session::{ScanMeta, ScanSession};
        use bib_fs::{
            read_from_extents, AllocationBitmap, BibFsError, DriverRegistry, EntryKind,
            EntrySource, ExtentRun, FilesystemDriver, FilesystemKind, FsEntry, HistoryPoint,
            MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent, ScanOptions,
            UnlockCredentials,
        };

        fn test_probe(len: u64) -> ProbeResult {
            ProbeResult {
                kind: FilesystemKind::Apfs,
                confidence: ProbeConfidence::Definite,
                label: Some("MyDrive".into()),
                block_size: 512,
                total_bytes: len,
                ..ProbeResult::default()
            }
        }

        struct ExtentFs(Arc<dyn bib_io::BlockDevice>);
        impl MountedFs for ExtentFs {
            fn info(&self) -> ProbeResult {
                test_probe(self.0.len())
            }
            fn unlock(
                &mut self,
                _creds: &UnlockCredentials,
            ) -> std::result::Result<(), BibFsError> {
                Ok(())
            }
            fn history_points(&self) -> std::result::Result<Vec<HistoryPoint>, BibFsError> {
                Ok(Vec::new())
            }
            fn scan(
                &self,
                _opts: &ScanOptions,
                _emit: &mut dyn FnMut(ScanEvent),
            ) -> std::result::Result<(), BibFsError> {
                Ok(())
            }
            fn allocation_bitmap(
                &self,
            ) -> std::result::Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
                Ok(None)
            }
            fn read_entry_at(
                &self,
                entry: &FsEntry,
                offset: u64,
                buf: &mut [u8],
            ) -> std::result::Result<usize, BibFsError> {
                Ok(read_from_extents(
                    self.0.as_ref(),
                    &entry.extents,
                    entry.size,
                    offset,
                    buf,
                )?)
            }
            fn read_raw_bytes(
                &self,
                phys_offset: u64,
                buf: &mut [u8],
            ) -> std::result::Result<usize, BibFsError> {
                Ok(self.0.read_at(phys_offset, buf)?)
            }
        }
        struct ExtentDriver;
        impl FilesystemDriver for ExtentDriver {
            fn kind(&self) -> FilesystemKind {
                FilesystemKind::Apfs
            }
            fn supported_kinds(&self) -> &'static [FilesystemKind] {
                &[FilesystemKind::Apfs]
            }
            fn probe(&self, dev: &dyn bib_io::BlockDevice) -> Option<ProbeResult> {
                Some(test_probe(dev.len()))
            }
            fn open(
                &self,
                dev: Arc<dyn bib_io::BlockDevice>,
            ) -> std::result::Result<Box<dyn MountedFs>, BibFsError> {
                Ok(Box::new(ExtentFs(dev)))
            }
        }

        let img = b"PHOTO-BYTES-1234567890DOTENV=1".to_vec();
        let source =
            Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: "mem".into(),
                source_size: source.len(),
                target: spec,
                mode: ScanMode::FastOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 0,
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: false,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        session.set_volume(&test_probe(source.len())).unwrap();
        let entries = vec![
            FsEntry {
                id: 1,
                parent_id: None,
                name: "MyDrive".into(),
                path: "/MyDrive".into(),
                kind: EntryKind::Directory,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                deleted: false,
                source: EntrySource::Live,
                health: RecoveryHealth::Intact,
                extents: Vec::new(),
                fs_meta: serde_json::Value::Null,
            },
            FsEntry {
                id: 2,
                parent_id: Some(1),
                name: ".Trashes".into(),
                path: "/MyDrive/.Trashes".into(),
                kind: EntryKind::Directory,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                deleted: false,
                source: EntrySource::Live,
                health: RecoveryHealth::Intact,
                extents: Vec::new(),
                fs_meta: serde_json::Value::Null,
            },
            FsEntry {
                id: 3,
                parent_id: Some(2),
                name: "501".into(),
                path: "/MyDrive/.Trashes/501".into(),
                kind: EntryKind::Directory,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                deleted: false,
                source: EntrySource::Live,
                health: RecoveryHealth::Intact,
                extents: Vec::new(),
                fs_meta: serde_json::Value::Null,
            },
            FsEntry {
                id: 4,
                parent_id: Some(3),
                name: "photo.jpg".into(),
                path: "/MyDrive/.Trashes/501/photo.jpg".into(),
                kind: EntryKind::File,
                size: 22,
                created: None,
                modified: None,
                accessed: None,
                deleted: true,
                source: EntrySource::DeletedFast,
                health: RecoveryHealth::Intact,
                extents: vec![ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(0),
                    len: 22,
                }],
                fs_meta: serde_json::Value::Null,
            },
            FsEntry {
                id: 5,
                parent_id: Some(3),
                name: ".env".into(),
                path: "/MyDrive/.Trashes/501/.env".into(),
                kind: EntryKind::File,
                size: 8,
                created: None,
                modified: None,
                accessed: None,
                deleted: true,
                source: EntrySource::DeletedFast,
                health: RecoveryHealth::Intact,
                extents: vec![ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(22),
                    len: 8,
                }],
                fs_meta: serde_json::Value::Null,
            },
            FsEntry {
                id: 6,
                parent_id: Some(1),
                name: ".HiddenEmpty".into(),
                path: "/MyDrive/.HiddenEmpty".into(),
                kind: EntryKind::Directory,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                deleted: false,
                source: EntrySource::Live,
                health: RecoveryHealth::Intact,
                extents: Vec::new(),
                fs_meta: serde_json::Value::Null,
            },
        ];
        let inserted = session.insert_fs_entries(&entries).unwrap();
        let id_of = |path: &str| inserted.iter().find(|e| e.path == path).unwrap().id;
        let photo_id = id_of("/MyDrive/.Trashes/501/photo.jpg");
        let env_id = id_of("/MyDrive/.Trashes/501/.env");
        let empty_dir_id = id_of("/MyDrive/.HiddenEmpty");
        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(ExtentDriver));
        let ctx = RecoveryContext::with_source(&registry, session, source, None).unwrap();

        // 1. Default (`unhide_dot_folders: false`): preserves exact `.Trashes` directory name.
        let out_exact = tempfile::tempdir().unwrap();
        let opts_exact = ExportOptions {
            preserve_paths: true,
            allow_same_device: true,
            set_times: false,
            ..ExportOptions::default()
        };
        let rep_exact = export_entries(
            &ctx,
            &[photo_id, env_id, empty_dir_id],
            out_exact.path(),
            &opts_exact,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rep_exact.files_recovered, 2);
        assert!(out_exact
            .path()
            .join("MyDrive/.Trashes/501/photo.jpg")
            .is_file());
        assert!(out_exact.path().join("MyDrive/.Trashes/501/.env").is_file());
        assert!(out_exact.path().join("MyDrive/.HiddenEmpty").is_dir());

        // 2. With `unhide_dot_folders: true`: renames leading-dot directory components only
        //    (`.Trashes` -> `_Trashes`, `.HiddenEmpty` -> `_HiddenEmpty`), keeps dot-filenames
        //    (`.env`), records original paths, and resumes cleanly on a second pass.
        let out_vis = tempfile::tempdir().unwrap();
        let opts_vis = ExportOptions {
            preserve_paths: true,
            unhide_dot_folders: true,
            write_manifest: true,
            allow_same_device: true,
            set_times: false,
            ..ExportOptions::default()
        };
        let rep_vis = export_entries(
            &ctx,
            &[photo_id, env_id, empty_dir_id],
            out_vis.path(),
            &opts_vis,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rep_vis.files_recovered, 2);
        assert!(!out_vis.path().join("MyDrive/.Trashes").exists());
        assert!(!out_vis.path().join("MyDrive/.HiddenEmpty").exists());
        assert!(out_vis.path().join("MyDrive/_HiddenEmpty").is_dir());
        assert_eq!(
            std::fs::read(out_vis.path().join("MyDrive/_Trashes/501/photo.jpg")).unwrap(),
            b"PHOTO-BYTES-1234567890"
        );
        assert_eq!(
            std::fs::read(out_vis.path().join("MyDrive/_Trashes/501/.env")).unwrap(),
            b"DOTENV=1"
        );
        let photo_rec = rep_vis
            .files
            .iter()
            .find(|f| f.entry_id == photo_id)
            .unwrap();
        assert_eq!(photo_rec.path, "MyDrive/_Trashes/501/photo.jpg");
        assert_eq!(photo_rec.original_path, "/MyDrive/.Trashes/501/photo.jpg");

        let opts_resume = ExportOptions {
            resume: true,
            ..opts_vis
        };
        let rep_resume = export_entries(
            &ctx,
            &[photo_id, env_id, empty_dir_id],
            out_vis.path(),
            &opts_resume,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rep_resume.files_recovered, 0);
        assert_eq!(rep_resume.resumed, 2);
    }
}
