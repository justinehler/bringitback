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
//!   [`ExportOptions::allow_same_device`] is set. When the check cannot be completed for
//!   a raw device, the export is refused too.
//! * **Untrusted names.** Every path component comes from on-disk metadata and is
//!   sanitized (no separators, `..`, control or reserved characters, Windows device
//!   names); paths are built component by component under the destination, so nothing
//!   can escape it. Existing symbolic links in the way are never followed.
//! * Symbolic links in the scan are reported as skipped rather than recreated.
//! * **No clobbering.** With [`ConflictPolicy::Overwrite`], content is written to a new
//!   temporary file next to the destination and renamed over it only once it is
//!   complete, so a read error or a cancel leaves an existing file untouched (and the
//!   rename replaces a symbolic link planted in the way instead of following it). Two
//!   entries of the same export that map to the same name are never written over each
//!   other: the second gets a numbered name, as with [`ConflictPolicy::KeepBoth`].
//!
//! With [`ExportOptions::write_manifest`], every recovered file is hashed while it is
//! written and the destination receives `recovery-manifest.sha256` (`sha256sum -c`
//! format: `<sha256>  <relative path>`) and `recovery-report.json` (what was recovered,
//! from where, and what was skipped or failed).
//!
//! With [`ExportOptions::resume`], an interrupted export into the same folder carries
//! on where it stopped: a file already at its destination is kept (and counted in
//! [`ExportReport::resumed`]) only once verified, against the SHA-256 recorded by the
//! earlier run's `recovery-report.json` / manifest (or a `SHA256SUMS.txt`), or, when
//! nothing was recorded (a crash before the manifest was written), by its exact size
//! plus its first and last 64 KiB compared with the source. A truncated or corrupted
//! file left by the earlier run is rewritten through a temporary file and an atomic
//! rename; a file that was not written by an export is never replaced because of
//! `resume` (the conflict policy still applies to it).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bib_fs::{EntryKind, EntrySource, RecoveryHealth};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::devices::{Source, SourceOrigin};
use crate::error::{EngineError, Result};
use crate::preview::RecoveryContext;
use crate::session::SessionEntry;

/// What to do when a destination file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Write `name (1).ext`, `name (2).ext`, ...
    #[default]
    KeepBoth,
    /// Leave the existing file and report the entry as skipped.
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

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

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
) -> std::io::Result<()> {
    let out = create_file(root, MANIFEST_NAME, policy, names)?
        .ok_or_else(|| std::io::Error::other("manifest name unavailable"))?;
    let mut text = String::new();
    for r in &report.files {
        text.push_str(&r.sha256);
        text.push_str("  ");
        text.push_str(&r.path);
        text.push('\n');
    }
    let manifest = out.write_all_and_commit(text.as_bytes(), names)?;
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
    let out = create_file(root, REPORT_NAME, policy, names)?
        .ok_or_else(|| std::io::Error::other("report name unavailable"))?;
    let path = out.write_all_and_commit(&json, names)?;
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

fn path_components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty())
        .map(sanitize_component)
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

/// Canonical form of `p`, which may not exist yet: its nearest existing ancestor is
/// canonicalized and the rest appended (`..` in the missing part is rejected).
fn canonical_destination(p: &Path) -> Result<PathBuf> {
    // Join with cwd directly instead of calling `std::path::absolute`, because Windows's
    // `GetFullPathNameW` collapses `missing/..` lexically before we can reject it.
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut existing = PathBuf::new();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut missing = false;
    for comp in raw.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                existing.push(comp.as_os_str());
                continue;
            }
            _ => {}
        }
        if !missing {
            let candidate = existing.join(comp.as_os_str());
            if candidate.exists() {
                existing = candidate;
                continue;
            }
            missing = true;
        }
        match comp {
            Component::ParentDir => {
                return Err(EngineError::InvalidArgument(format!(
                    "destination {} contains '..' in a folder that does not exist yet",
                    p.display()
                )));
            }
            Component::CurDir => {}
            Component::Normal(name) => rest.push(name.to_os_string()),
            Component::RootDir | Component::Prefix(_) => {}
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

#[cfg(target_os = "linux")]
fn linux_same_device(dev: &Path, dest: &Path) -> Option<bool> {
    use crate::devices::linux::{backing_disks, mount_table, split_dev};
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
    let table = mount_table(&mounts);
    let (_, mount_src) = table.iter().find(|(mp, _)| dest.starts_with(mp))?;
    if !mount_src.starts_with("/dev/") {
        // tmpfs, network shares and other non-disk filesystems cannot be on `dev`;
        // anything else (overlay, fuse, ...) is unknown.
        let virtual_fs = ["tmpfs", "ramfs", "proc", "sysfs", "devtmpfs"];
        let network = mount_src.contains(':') || mount_src.starts_with("//");
        return (virtual_fs.contains(&mount_src.as_str()) || network).then_some(false);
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
        return Some(false);
    }
    let dst = physical_disks(&id_of(&mount_dev)?);
    if src.is_empty() || dst.is_empty() {
        return None;
    }
    Some(src.iter().any(|d| dst.contains(d)))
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
        disk_number_for_letter(rest.chars().next()?)?
    };
    let s = dest.to_string_lossy().to_ascii_uppercase();
    if s.starts_with(r"\\?\UNC\") || (s.starts_with(r"\\") && !s.starts_with(r"\\?\")) {
        return Some(false);
    }
    let rest = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let letter = rest.chars().next().filter(|c| c.is_ascii_alphabetic())?;
    Some(disk_number_for_letter(letter)? == src)
}

/// Refuses destinations that could overwrite the source: on the same physical disk as
/// a raw-device source, or inside the folder that holds a source image. Returns
/// [`EngineError::SameDevice`] unless `allow_same_device` is set.
pub fn check_destination(source: &Source, dest: &Path, allow_same_device: bool) -> Result<()> {
    if allow_same_device {
        return Ok(());
    }
    let dest_c = canonical_destination(dest)?;
    match source.origin() {
        // A caller-supplied device (RAID, decrypted volume, ...) is checked against the
        // physical origins it was built from, when the caller named them.
        SourceOrigin::Provided(_) => source
            .backing()
            .iter()
            .try_for_each(|o| check_origin(o, &dest_c)),
        origin => check_origin(origin, &dest_c),
    }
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
            path_components(&entry.path)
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
                crel.push(sanitize_component(&child.name));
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
    /// Final paths written in this run: never overwritten by a later entry.
    written: HashSet<PathBuf>,
    /// Next ` (n)` suffix to try per destination path, so N same-named files cost O(N)
    /// probes in total instead of O(N²).
    next_suffix: HashMap<PathBuf, u32>,
    /// Sequence number of temporary files.
    tmp_seq: u64,
}

/// A destination file being written.
#[derive(Debug)]
struct OutFile {
    file: File,
    /// Where the content ends up.
    path: PathBuf,
    /// The temporary sibling written instead of `path` (overwrite), renamed over it by
    /// [`OutFile::commit`].
    tmp: Option<PathBuf>,
}

impl OutFile {
    /// Drops the partial content. An existing file at `path` is left untouched when a
    /// temporary file was used.
    fn discard(self) {
        let OutFile { file, path, tmp } = self;
        drop(file);
        let _ = std::fs::remove_file(tmp.as_ref().unwrap_or(&path));
    }

    /// Finishes the file (renaming a temporary file over the destination) and returns
    /// its final path.
    fn commit(self, names: &mut DestNames) -> std::io::Result<PathBuf> {
        let OutFile { file, path, tmp } = self;
        // Close before renaming: Windows cannot rename an open file.
        drop(file);
        if let Some(t) = tmp {
            if let Err(e) = std::fs::rename(&t, &path) {
                let _ = std::fs::remove_file(&t);
                return Err(e);
            }
        }
        names.written.insert(path.clone());
        Ok(path)
    }

    fn write_all_and_commit(
        mut self,
        data: &[u8],
        names: &mut DestNames,
    ) -> std::io::Result<PathBuf> {
        if let Err(e) = self.file.write_all(data).and_then(|()| self.file.flush()) {
            self.discard();
            return Err(e);
        }
        self.commit(names)
    }
}

/// Opens the destination file according to `policy`; `None` means skip.
fn create_file(
    dir: &Path,
    name: &str,
    policy: ConflictPolicy,
    names: &mut DestNames,
) -> std::io::Result<Option<OutFile>> {
    let path = dir.join(name);
    let plain = |file: File, path: PathBuf| {
        Some(OutFile {
            file,
            path,
            tmp: None,
        })
    };
    match policy {
        // A name already written by this export is never replaced: the second entry
        // gets a numbered name instead.
        ConflictPolicy::Overwrite if names.written.contains(&path) => {
            create_numbered(dir, name, names).map(|(f, p)| plain(f, p))
        }
        ConflictPolicy::Overwrite => {
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                if !m.is_file() {
                    return Err(std::io::Error::other(format!(
                        "{} exists and is not a regular file",
                        path.display()
                    )));
                }
            }
            // Write a new sibling and rename it over `path` once complete. Creating it
            // with `create_new` never follows a link, and the rename replaces whatever
            // is at `path` (even a symbolic link swapped in meanwhile) without
            // following it.
            loop {
                names.tmp_seq += 1;
                let tmp = dir.join(format!(
                    ".bib-recover-{}-{}.tmp",
                    std::process::id(),
                    names.tmp_seq
                ));
                match OpenOptions::new().write(true).create_new(true).open(&tmp) {
                    Ok(file) => {
                        return Ok(Some(OutFile {
                            file,
                            path,
                            tmp: Some(tmp),
                        }))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        ConflictPolicy::Skip => match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => Ok(plain(f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
            Err(e) => Err(e),
        },
        ConflictPolicy::KeepBoth => create_numbered(dir, name, names).map(|(f, p)| plain(f, p)),
    }
}

/// Creates `name`, or the first free `name (n)`, in `dir`.
fn create_numbered(
    dir: &Path,
    name: &str,
    names: &mut DestNames,
) -> std::io::Result<(File, PathBuf)> {
    let key = dir.join(name);
    let start = names.next_suffix.get(&key).copied().unwrap_or(0);
    for n in start..=u32::MAX {
        let candidate = if n == 0 {
            key.clone()
        } else {
            dir.join(numbered(name, n))
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                names.next_suffix.insert(key, n.saturating_add(1));
                return Ok((f, candidate));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(format!(
        "too many files named {name} in {}",
        dir.display()
    )))
}

const CHUNK: usize = 4 << 20;
const PROGRESS_EVERY: Duration = Duration::from_millis(50);

// ---------------------------------------------------------------------- resume

/// Checksum list written by common tools (`sha256sum > SHA256SUMS.txt`), also read
/// when resuming.
const SHA256SUMS_NAMES: [&str; 2] = ["SHA256SUMS.txt", "SHA256SUMS"];
/// Largest manifest or report read back when resuming.
const MAX_PRIOR_FILE: u64 = 1 << 30;
/// Bytes compared at each end of a file when no hash was recorded.
const SAMPLE: usize = 64 << 10;
/// Numbered variants (`name (n)`) of a destination name looked at when resuming.
const MAX_RESUME_VARIANTS: u32 = 10_000;

/// What an earlier export into the same folder recorded.
#[derive(Debug, Default)]
struct PriorExport {
    /// Relative path → lowercase SHA-256 (manifests and checksum lists).
    hashes: HashMap<String, String>,
    /// Entry id → (relative path, original path, lowercase SHA-256) from the report.
    by_entry: HashMap<i64, (String, String, String)>,
}

#[derive(Deserialize)]
struct PriorReportDoc {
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

fn load_prior(root: &Path) -> PriorExport {
    let mut prior = PriorExport::default();
    let lists = std::iter::once(MANIFEST_NAME).chain(SHA256SUMS_NAMES);
    for name in lists {
        let Some(text) = read_prior(root, name) else {
            continue;
        };
        for line in String::from_utf8_lossy(&text).lines() {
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
    prior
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

/// Compares `len` bytes of `file` at `offset` with the entry's content.
fn window_matches(
    ctx: &RecoveryContext,
    loc: &crate::session::ContentLocation,
    file: &mut File,
    offset: u64,
    len: usize,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut ours = vec![0u8; len];
    let mut theirs = vec![0u8; len];
    if file.seek(SeekFrom::Start(offset)).is_err() || file.read_exact(&mut ours).is_err() {
        return false;
    }
    matches!(read_source_exact(ctx, loc, offset, &mut theirs), Ok(true)) && ours == theirs
}

/// How an existing destination file relates to the entry being resumed.
#[derive(Debug)]
enum ResumeCheck {
    /// Complete and verified: keep it (`sha256` filled when it was hashed).
    Verified { sha256: String },
    /// Written by an earlier run of this export but truncated or corrupt: rewrite it.
    Stale,
    /// Nothing there, or a file this export did not write.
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
    want_hash: bool,
    buf: &mut [u8],
) -> ResumeCheck {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ResumeCheck::Absent;
    };
    if !meta.is_file() {
        return ResumeCheck::Absent;
    }
    if let Some(sha) = recorded {
        // Recorded by an earlier run: its hash decides.
        if meta.len() != e.size {
            return ResumeCheck::Stale;
        }
        return match hash_dest(path, buf) {
            Some((h, n)) if n == e.size && h == sha => ResumeCheck::Verified { sha256: h },
            _ => ResumeCheck::Stale,
        };
    }
    // Nothing recorded (interrupted before the manifest was written): compare the
    // size and both ends with the source.
    let Ok(loc) = ctx.session().content_location(e.id) else {
        return ResumeCheck::Absent;
    };
    let Ok(mut file) = File::open(path) else {
        return ResumeCheck::Absent;
    };
    let len = meta.len();
    if len > e.size {
        return ResumeCheck::Absent;
    }
    let head = usize::try_from(len.min(SAMPLE as u64)).unwrap_or(SAMPLE);
    let head_ok = window_matches(ctx, &loc, &mut file, 0, head);
    if len < e.size {
        // A prefix of the content: the earlier run was cut off while writing it.
        return if head_ok {
            ResumeCheck::Stale
        } else {
            ResumeCheck::Absent
        };
    }
    let tail = usize::try_from(len.min(SAMPLE as u64)).unwrap_or(SAMPLE);
    if !head_ok || !window_matches(ctx, &loc, &mut file, len - tail as u64, tail) {
        return ResumeCheck::Absent;
    }
    let sha256 = if want_hash {
        match hash_dest(path, buf) {
            Some((h, n)) if n == e.size => h,
            _ => return ResumeCheck::Absent,
        }
    } else {
        String::new()
    };
    ResumeCheck::Verified { sha256 }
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
    let items = plan(ctx, ids, opts, &mut report)?;
    let mut prog = ExportProgress {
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
    let mut last_progress = Instant::now();
    let mut created: Vec<(PathBuf, Option<i64>)> = Vec::new();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    verified_dirs.insert(root.clone());
    let mut names = DestNames::default();
    let mut buf = vec![0u8; CHUNK];
    let prior = opts.resume.then(|| load_prior(&root));
    'items: for item in items {
        if opts.stop_flag.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let e = &item.entry;
        let issue = |reason: String| ExportIssue {
            entry_id: e.id,
            path: e.path.clone(),
            reason,
        };
        match e.kind {
            EntryKind::Directory => {
                if let Err(err) = ensure_dir(
                    &root,
                    &item.rel,
                    &mut created,
                    &mut verified_dirs,
                    e.modified,
                ) {
                    report.errors.push(issue(err.to_string()));
                }
                continue;
            }
            EntryKind::Symlink | EntryKind::Other => {
                report.skipped.push(issue(match e.kind {
                    EntryKind::Symlink => "symbolic link (not recreated)".into(),
                    _ => "special file (device, FIFO or socket)".into(),
                }));
                prog.files_done += 1;
                if last_progress.elapsed() >= PROGRESS_EVERY {
                    prog.current = e.path.clone();
                    progress(&prog);
                    last_progress = Instant::now();
                }
                continue;
            }
            EntryKind::File => {}
        }
        let (parent, name) = match item.rel.split_last() {
            Some((name, parent)) => (parent, name),
            None => continue,
        };
        let dir = match ensure_dir(&root, parent, &mut created, &mut verified_dirs, None) {
            Ok(d) => d,
            Err(err) => {
                let fatal = is_fatal_dest_error(&err);
                report.errors.push(issue(err.to_string()));
                prog.files_done += 1;
                if fatal {
                    break 'items;
                }
                continue;
            }
        };
        // Resume: keep a verified file, rewrite one the earlier run left incomplete.
        let mut target_name = name.as_str();
        let mut policy = opts.conflict;
        let resume_name;
        if let Some(prior) = prior.as_ref() {
            for (path, recorded) in prior_targets(&root, &dir, name, e, prior) {
                if names.written.contains(&path) {
                    continue;
                }
                match resume_check(
                    ctx,
                    e,
                    &path,
                    recorded.as_deref(),
                    opts.write_manifest,
                    &mut buf,
                ) {
                    ResumeCheck::Verified { sha256 } => {
                        names.written.insert(path.clone());
                        report.resumed += 1;
                        report.files.push(RecoveredFile {
                            path: relative(&root, &path),
                            sha256: if opts.write_manifest {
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
                        prog.files_done += 1;
                        prog.bytes_done += e.size;
                        if last_progress.elapsed() >= PROGRESS_EVERY {
                            prog.current = e.path.clone();
                            progress(&prog);
                            last_progress = Instant::now();
                        }
                        continue 'items;
                    }
                    ResumeCheck::Stale => {
                        resume_name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| name.clone());
                        target_name = resume_name.as_str();
                        policy = ConflictPolicy::Overwrite;
                        break;
                    }
                    ResumeCheck::Absent => {}
                }
            }
        }
        let mut out = match create_file(&dir, target_name, policy, &mut names) {
            Ok(Some(f)) => f,
            Ok(None) => {
                report.skipped.push(issue("already exists".into()));
                prog.files_done += 1;
                if last_progress.elapsed() >= PROGRESS_EVERY {
                    prog.current = e.path.clone();
                    progress(&prog);
                    last_progress = Instant::now();
                }
                continue;
            }
            Err(err) => {
                let fatal = is_fatal_dest_error(&err);
                report.errors.push(issue(err.to_string()));
                prog.files_done += 1;
                if fatal {
                    break 'items;
                }
                continue;
            }
        };
        let loc = match ctx.session().content_location(e.id) {
            Ok(l) => l,
            Err(err) => {
                out.discard();
                report.errors.push(issue(err.to_string()));
                prog.files_done += 1;
                continue;
            }
        };
        let mut hasher = opts.write_manifest.then(Sha256::new);
        let mut offset = 0u64;
        while offset < e.size {
            if opts.stop_flag.load(Ordering::Relaxed) {
                out.discard();
                report.bytes_written = report.bytes_written.saturating_sub(offset);
                report.cancelled = true;
                break 'items;
            }
            let read_res = ctx.read_location(&loc, offset, &mut buf);
            let n = match read_res {
                Ok(0) => {
                    out.discard();
                    report.bytes_written = report.bytes_written.saturating_sub(offset);
                    report.errors.push(issue(format!(
                        "content ended at byte {offset} of {}",
                        e.size
                    )));
                    prog.files_done += 1;
                    continue 'items;
                }
                Ok(n) => n,
                Err(err) => {
                    let fatal = is_fatal_source_error(&err);
                    out.discard();
                    report.bytes_written = report.bytes_written.saturating_sub(offset);
                    report.errors.push(issue(err.to_string()));
                    prog.files_done += 1;
                    if fatal {
                        break 'items;
                    }
                    continue 'items;
                }
            };
            let chunk = buf.get(..n).unwrap_or_default();
            if let Err(err) = out.file.write_all(chunk) {
                let fatal = is_fatal_dest_error(&err);
                out.discard();
                report.bytes_written = report.bytes_written.saturating_sub(offset);
                report.errors.push(issue(err.to_string()));
                prog.files_done += 1;
                if fatal {
                    break 'items;
                }
                continue 'items;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(chunk);
            }
            offset += n as u64;
            prog.bytes_done += n as u64;
            report.bytes_written += n as u64;
            if last_progress.elapsed() >= PROGRESS_EVERY {
                prog.current = e.path.clone();
                progress(&prog);
                last_progress = Instant::now();
            }
        }
        if opts.set_times {
            if let Some(t) = e.modified.and_then(ms_to_time) {
                let _ = out.file.set_modified(t);
            }
        }
        let committed = match out.file.flush() {
            Ok(()) => out.commit(&mut names),
            Err(err) => {
                out.discard();
                Err(err)
            }
        };
        match committed {
            Err(err) => {
                let fatal = is_fatal_dest_error(&err);
                report.bytes_written = report.bytes_written.saturating_sub(offset);
                report.errors.push(issue(err.to_string()));
                if fatal {
                    prog.files_done += 1;
                    break 'items;
                }
            }
            Ok(path) => {
                report.files_recovered += 1;
                if matches!(e.health, RecoveryHealth::Partial { .. }) {
                    report.partial_recovered += 1;
                }
                // Every written file is listed (callers mark them recovered or post-process
                // them); the hash is only computed for the manifest.
                report.files.push(RecoveredFile {
                    path: relative(&root, &path),
                    sha256: hasher.map(|h| hex(&h.finalize())).unwrap_or_default(),
                    size: offset,
                    entry_id: e.id,
                    original_path: e.path.clone(),
                    source: e.source,
                    health: health_name(&e.health),
                });
            }
        }
        prog.files_done += 1;
        if last_progress.elapsed() >= PROGRESS_EVERY {
            prog.current = e.path.clone();
            progress(&prog);
            last_progress = Instant::now();
        }
    }
    progress(&prog);
    report.dirs_created = created.len() as u64;
    if opts.write_manifest {
        // A resumed export replaces the earlier run's manifest and report (they now
        // list every file); a fresh one never replaces an existing file.
        let policy = if opts.resume {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::KeepBoth
        };
        if let Err(err) = write_manifest_files(ctx, &root, &mut report, &mut names, policy) {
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
        assert_eq!(path_components("/Vol/../a//b"), vec!["Vol", "_", "a", "b"]);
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
            let out = create_file(dir.path(), "x.txt", ConflictPolicy::KeepBoth, &mut names)
                .unwrap()
                .unwrap();
            let want = if n == 0 {
                "x.txt".to_string()
            } else {
                numbered("x.txt", n)
            };
            assert_eq!(out.path, dir.path().join(want));
            out.commit(&mut names).unwrap();
        }
        // The next free suffix is remembered: no re-probing from (1).
        assert_eq!(names.next_suffix.get(&dir.path().join("x.txt")), Some(&50));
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
        assert_eq!(manifest.lines().count(), report.files.len());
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
    fn resume_without_a_manifest_samples_content_and_keeps_foreign_files() {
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

        // A crash mid-write left a prefix of b.jpg; c.jpg is a file of the user's.
        let b = out.path().join("b.jpg");
        let full_b = std::fs::read(&b).unwrap();
        std::fs::write(&b, &full_b[..1000]).unwrap();
        let c = out.path().join("c.jpg");
        std::fs::write(&c, b"the user's own c.jpg").unwrap();

        let resume = ExportOptions {
            resume: true,
            write_manifest: true,
            ..plain.clone()
        };
        let second = export_entries(&ctx, &ids, out.path(), &resume, &mut |_| {}).unwrap();
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        // a.jpg and "a (1).jpg" verified by size and content samples.
        assert_eq!(second.resumed, 2);
        assert_eq!(second.files_recovered, 2);
        assert_eq!(std::fs::read(&b).unwrap(), full_b, "rewritten in place");
        assert_eq!(std::fs::read(&c).unwrap(), b"the user's own c.jpg");
        let names: HashSet<&str> = second.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            names,
            HashSet::from(["a.jpg", "a (1).jpg", "b.jpg", "c (1).jpg"])
        );
        // Resumed files are hashed for the new manifest too: 100% parity.
        assert!(second.files.iter().all(|f| f.sha256.len() == 64));
        assert_parity(out.path(), &second, &img, &hits);
    }

    #[test]
    fn resume_reads_sha256sums_lists() {
        let dir = tempfile::tempdir().unwrap();
        let h = "ab".repeat(32);
        std::fs::write(
            dir.path().join("SHA256SUMS.txt"),
            format!("{h}  ./x/a.jpg\n{h} *b.jpg\nnot-a-hash  c.jpg\n"),
        )
        .unwrap();
        let p = load_prior(dir.path());
        assert_eq!(p.hashes.get("x/a.jpg"), Some(&h));
        assert_eq!(p.hashes.get("b.jpg"), Some(&h));
        assert_eq!(p.hashes.len(), 2);
    }

    #[test]
    fn canonical_destination_handles_missing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("a/b/c");
        let c = canonical_destination(&p).unwrap();
        assert!(c.ends_with("a/b/c"));
        assert!(canonical_destination(&tmp.path().join("x/../y")).is_err());
    }
}
