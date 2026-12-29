//! Custom carving rules, the recent-sessions registry, recovered-entry marks, the update
//! check, the offline HTML health report and the sanitized diagnostics report.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use bib_carver::custom_rules::{compile_custom_rules, parse_custom_rules, CompiledRule};
use bib_engine::{
    looks_like_raw_device_path, match_physical_device, DeviceMatch, RecentSession,
    ScanSession as EngineSession, ScanStatus, SessionDeviceQuery, SourceIdentity,
};
use bib_io::DeviceDescriptor;
use serde_json::json;

use super::convert::{self, entry_wire_id, iso_ms};
use super::virtual_dev::{parse_slice_path, VIRTUAL_PREFIX};
use super::{absolute, display_name, lock, write_atomic, Backend};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

const RULES_FILE: &str = "custom-rules.toml";
/// Largest custom-rules file accepted.
const MAX_RULES_BYTES: usize = 256 * 1024;
const RELEASES_URL: &str = "https://api.github.com/repos/justinehler/bringitback/releases/latest";

/// Where the user's carving rules live: next to the sessions folder.
pub(super) fn rules_path(work_dir: &Path) -> PathBuf {
    work_dir
        .parent()
        .map_or_else(|| work_dir.join(RULES_FILE), |p| p.join(RULES_FILE))
}

/// Compiled rules from disk (empty when missing or invalid).
pub(super) fn load_rules(work_dir: &Path) -> Vec<CompiledRule> {
    std::fs::read_to_string(rules_path(work_dir))
        .ok()
        .and_then(|t| compile_custom_rules(&t).ok())
        .unwrap_or_default()
}

fn rules_state(toml: String) -> CustomRulesState {
    match parse_custom_rules(&toml).and_then(|rules| {
        rules.iter().try_for_each(|r| r.compile().map(|_| ()))?;
        Ok(rules)
    }) {
        Ok(rules) => CustomRulesState {
            parsed_count: u32::try_from(rules.len()).unwrap_or(u32::MAX),
            rules: rules
                .iter()
                .map(|r| CustomRuleSummary {
                    name: r.name.clone(),
                    extension: r.extension.clone(),
                    category: format!("{:?}", r.category).to_ascii_lowercase(),
                })
                .collect(),
            toml,
            error: None,
        },
        Err(e) => CustomRulesState {
            toml,
            parsed_count: 0,
            rules: Vec::new(),
            error: Some(e.to_string()),
        },
    }
}

fn status_of(r: &RecentSession, open: bool) -> RecentStatus {
    if r.interrupted {
        return RecentStatus::Interrupted;
    }
    match r.status {
        ScanStatus::Completed => RecentStatus::Done,
        ScanStatus::Failed => RecentStatus::Failed,
        ScanStatus::Running if open => RecentStatus::Running,
        ScanStatus::Running => RecentStatus::Interrupted,
        ScanStatus::Cancelled => RecentStatus::Paused,
    }
}

/// `v1.2.3-beta.1+build` -> (`[1, 2, 3]`, `["beta", "1"]`); build metadata is ignored.
fn version_parts(v: &str) -> (Vec<u64>, Vec<String>) {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split_once('+').map_or(v, |(core, _)| core);
    let (core, pre) = match v.split_once('-') {
        Some((core, pre)) => (core, pre.split('.').map(str::to_string).collect()),
        None => (v, Vec::new()),
    };
    let core = core.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    (core, pre)
}

/// SemVer 2.0 precedence of two pre-release identifier lists (both non-empty or both
/// empty; a release is handled by the caller).
fn cmp_prerelease(a: &[String], b: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    for (x, y) in a.iter().zip(b) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            // Numeric identifiers sort before alphanumeric ones.
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// `true` when `latest` has higher SemVer precedence than `current`; a pre-release
/// sorts below its release (`0.1.0-beta.1` < `0.1.0`), so testers are told when the
/// final version ships.
fn newer(latest: &str, current: &str) -> bool {
    use std::cmp::Ordering;
    let ((mut a, pa), (mut b, pb)) = (version_parts(latest), version_parts(current));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    let ord = a
        .cmp(&b)
        .then_with(|| match (pa.is_empty(), pb.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => cmp_prerelease(&pa, &pb),
        });
    ord == Ordering::Greater
}

impl Backend {
    /* ----------------------------- custom rules ------------------------------ */

    /// The user's custom carving rules (TOML) and whether they parse.
    pub fn get_custom_rules(&self) -> BridgeResult<CustomRulesState> {
        let toml = match std::fs::read_to_string(&self.inner.rules_path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(rules_state(toml))
    }

    /// Validates and saves custom carving rules; scans started afterwards use them.
    pub fn save_custom_rules(&self, toml: &str) -> BridgeResult<CustomRulesState> {
        if toml.len() > MAX_RULES_BYTES {
            return Err(BridgeError::InvalidInput(
                "The rules file is too large (256 KiB at most).".into(),
            ));
        }
        let compiled = compile_custom_rules(toml)
            .map_err(|e| BridgeError::InvalidInput(format!("The rules couldn't be saved: {e}")))?;
        if toml.trim().is_empty() {
            match std::fs::remove_file(&self.inner.rules_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        } else {
            if let Some(dir) = self.inner.rules_path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            write_atomic(&self.inner.rules_path, toml.as_bytes())?;
        }
        *lock(&self.inner.custom_rules) = compiled;
        Ok(rules_state(toml.to_string()))
    }

    /// The compiled rules handed to every carving pass.
    pub(super) fn compiled_rules(&self) -> Vec<CompiledRule> {
        lock(&self.inner.custom_rules).clone()
    }

    /* ---------------------------- recent sessions ---------------------------- */

    /// Refreshes the recent-sessions record of a session file (best effort).
    pub(super) fn checkpoint_recent_with(&self, session: &EngineSession) {
        if let Some(r) = &self.inner.recent {
            let _ = r.upsert_from_session(session);
        }
    }

    /// Like [`Self::checkpoint_recent_with`], using live counters to avoid running a
    /// full-table `COUNT(*)` on the SQLite writer thread during an active scan.
    pub(super) fn checkpoint_recent_with_counts(
        &self,
        session: &EngineSession,
        entries_found: u64,
        carved_found: u64,
    ) {
        if let Some(r) = &self.inner.recent {
            let _ = r.upsert_from_session_with_counts(session, Some((entries_found, carved_found)));
        }
    }

    /// Refreshes the recent-sessions record of the session file at `path`.
    pub(super) fn checkpoint_recent(&self, path: &Path) {
        if self.inner.recent.is_some() {
            if let Ok(s) = EngineSession::open(path) {
                self.checkpoint_recent_with(&s);
            }
        }
    }

    fn recent_match(r: &RecentSession, physical: &[DeviceDescriptor]) -> (String, bool) {
        let src = r.source_path.as_str();
        let path = Path::new(src);
        let (base, available) = if src.starts_with(VIRTUAL_PREFIX) {
            (
                "Unlocked or assembled drive".to_string(),
                false, // caller overrides via `self.source_available`
            )
        } else if let Some((_, _, parent)) = parse_slice_path(src) {
            (
                format!("Recovered partition on {}", display_name(Path::new(parent))),
                false,
            )
        } else if looks_like_raw_device_path(path) {
            let id = SourceIdentity {
                disk_id: r.disk_id.clone(),
                partition_guid: r.partition_guid.clone(),
                device_name: r.device_name.clone(),
            };
            let query = SessionDeviceQuery {
                recorded_path: src,
                source_size: r.source_size,
                target: r.target,
                volume_label: r.volume_label.as_deref(),
                volume_uuid: r.volume_uuid.as_deref(),
                fs_kind: r.fs_kind.as_deref(),
                identity: (!id.is_empty()).then_some(&id),
            };
            match match_physical_device(&query, physical) {
                DeviceMatch::Matched(d) => (d.name.clone(), true),
                DeviceMatch::Ambiguous(list) => (
                    r.device_name
                        .clone()
                        .or_else(|| list.first().map(|d| d.name.clone()))
                        .unwrap_or_else(|| display_name(path)),
                    true,
                ),
                DeviceMatch::NotFound => (
                    r.device_name.clone().unwrap_or_else(|| display_name(path)),
                    physical.is_empty() && bib_engine::devices::is_raw_device_path(path),
                ),
            }
        } else {
            let known = physical
                .iter()
                .find(|d| d.path == src && d.size_bytes == r.source_size)
                .map(|d| d.name.clone());
            (
                known
                    .or_else(|| r.device_name.clone())
                    .unwrap_or_else(|| display_name(path)),
                false,
            )
        };
        let label = match r.volume_label.as_deref().filter(|l| !l.trim().is_empty()) {
            Some(l) => format!("{l} on {base}"),
            None => base,
        };
        (label, available)
    }

    /// Scans recorded in the work folder (auto-checkpointed while they run), newest
    /// first. Interrupted and paused scans can be reopened with `load_session` and
    /// resumed.
    pub fn list_recent_sessions(&self) -> BridgeResult<Vec<RecentSessionInfo>> {
        let Some(reg) = &self.inner.recent else {
            return Ok(Vec::new());
        };
        let _ = reg.prune_missing();
        let open: Vec<(PathBuf, String)> = lock(&self.inner.sessions)
            .values()
            .map(|h| {
                (
                    std::fs::canonicalize(&h.main.path).unwrap_or_else(|_| h.main.path.clone()),
                    h.id.clone(),
                )
            })
            .collect();
        let mut list = reg.list_recent()?;
        // Checkpoint/snapshot views of a scan (`scan-<id>-x<xid>-<ms>.bibscan`) are
        // working files of their parent scan, not scans of their own.
        list.retain(|r| {
            let history_view = r
                .session_path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("scan-"))
                .is_some_and(|rest| rest.contains("-x"));
            if history_view {
                let _ = reg.remove(&r.session_path);
            }
            !history_view
        });
        let physical = self.physical_cached();
        Ok(list
            .iter()
            .map(|r| {
                let open_id = open
                    .iter()
                    .find(|(p, _)| *p == r.session_path)
                    .map(|(_, id)| id.clone());
                let status = status_of(r, open_id.is_some());
                let src_path = Path::new(&r.source_path);
                let (source_label, raw_avail) = Self::recent_match(r, &physical);
                let source_available = if looks_like_raw_device_path(src_path) {
                    raw_avail
                } else {
                    self.source_available(src_path)
                };
                RecentSessionInfo {
                    path: r.session_path.to_string_lossy().into_owned(),
                    source_label,
                    source_available,
                    fs: r
                        .fs_kind
                        .as_deref()
                        .and_then(|k| {
                            bib_fs::FilesystemKind::ALL
                                .iter()
                                .find(|f| f.as_str() == k)
                                .copied()
                        })
                        .map_or(FilesystemKind::Unknown, convert::fs_kind),
                    volume_label: r.volume_label.clone(),
                    mode: match r.mode {
                        bib_engine::ScanMode::FastOnly => ScanMode::Quick,
                        _ => ScanMode::Deep,
                    },
                    status,
                    resumable: r.is_resumable() && status != RecentStatus::Done,
                    entries_found: r.entries_found,
                    carved_found: r.carved_found,
                    bytes_scanned: r.bytes_scanned,
                    bytes_total: r.bytes_total,
                    started_at: iso_ms(r.started_at),
                    updated_at: iso_ms(r.updated_at),
                    error: r.error.clone(),
                    open_session_id: open_id,
                }
            })
            .collect())
    }

    /// Forgets a recent session; with `delete_file`, also deletes its `.bibscan` file
    /// (closing it first if it is open).
    pub fn remove_recent_session(&self, path: &str, delete_file: bool) -> BridgeResult<()> {
        let p = absolute(path)?;
        if let Some(reg) = &self.inner.recent {
            reg.remove(&p)?;
        }
        if !delete_file {
            return Ok(());
        }
        if !p.exists() {
            return Ok(());
        }
        if !EngineSession::is_session_file(&p) {
            return Err(BridgeError::InvalidInput(format!(
                "“{}” isn't a BringItBack scan, so it wasn't deleted.",
                display_name(&p)
            )));
        }
        let canonical = std::fs::canonicalize(&p)?;
        let open: Vec<String> = lock(&self.inner.sessions)
            .values()
            .filter(|h| std::fs::canonicalize(&h.main.path).ok().as_ref() == Some(&canonical))
            .map(|h| h.id.clone())
            .collect();
        for id in open {
            let h = self.handle(&id)?;
            self.close_session(&id)?;
            let worker = lock(&h.worker).take();
            if let Some(t) = worker {
                let _ = t.join();
            }
        }
        std::fs::remove_file(&canonical)?;
        for suffix in ["-wal", "-shm"] {
            let mut side = canonical.as_os_str().to_owned();
            side.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(side));
        }
        Ok(())
    }

    /* --------------------------- recovered marks ----------------------------- */

    /// Entries of a scan already recovered (in this or an earlier run), as UI ids.
    pub fn get_recovered_ids(&self, session_id: &str) -> BridgeResult<Vec<String>> {
        let h = self.handle(session_id)?;
        let creds = h.creds();
        let mut out: Vec<String> = h
            .main
            .with_session(
                &self.inner,
                creds.as_ref(),
                |s| Ok(s.recovered_entry_ids()?),
            )?
            .into_iter()
            .map(|id| entry_wire_id(None, id))
            .collect();
        let views: Vec<_> = lock(&h.views).values().cloned().collect();
        for v in views {
            if let Ok(ids) =
                v.with_session(
                    &self.inner,
                    creds.as_ref(),
                    |s| Ok(s.recovered_entry_ids()?),
                )
            {
                out.extend(ids.into_iter().map(|id| entry_wire_id(v.xid, id)));
            }
        }
        out.sort();
        Ok(out)
    }

    /* ------------------------------ update check ------------------------------ */

    /// Asks GitHub for the latest release (short timeout; `error` is set when offline).
    pub fn check_for_updates(&self) -> UpdateCheckResult {
        let current = env!("CARGO_PKG_VERSION").to_string();
        let mut out = UpdateCheckResult {
            current_version: current.clone(),
            latest_version: None,
            release_url: None,
            update_available: false,
            notes: None,
            error: None,
        };
        match fetch_latest_release() {
            Ok(v) => {
                let tag = v
                    .get("tag_name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if tag.is_empty() {
                    out.error = Some("The release information was incomplete.".into());
                    return out;
                }
                let latest = tag.trim_start_matches(['v', 'V']).to_string();
                out.update_available = newer(&latest, &current);
                out.latest_version = Some(latest);
                out.release_url = v
                    .get("html_url")
                    .and_then(serde_json::Value::as_str)
                    .filter(|u| u.starts_with("https://github.com/"))
                    .map(str::to_string);
                out.notes = v
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .map(|b| b.chars().take(4000).collect());
            }
            Err(e) => out.error = Some(e),
        }
        out
    }

    /* ------------------------------ health report ----------------------------- */

    /// Writes a self-contained, offline HTML health & recoverability report of a scan
    /// (its current view) and returns the file written. `destination` is the `.html`
    /// file to write, or a folder to write `BringItBack report.html` into. Never writes
    /// onto the scanned drive (or into a source image's folder). With `include_smart`,
    /// the drive's SMART health is read and included.
    pub fn export_health_report(
        &self,
        session_id: &str,
        destination: &str,
        include_smart: bool,
    ) -> BridgeResult<String> {
        let h = self.handle(session_id)?;
        let dest = absolute(destination)?;
        let file = if dest.is_dir() {
            let first = dest.join("BringItBack report.html");
            if first.exists() {
                (2..10_000)
                    .map(|n| dest.join(format!("BringItBack report ({n}).html")))
                    .find(|p| !p.exists())
                    .unwrap_or(first)
            } else {
                first
            }
        } else if dest.extension().is_none() {
            dest.with_extension("html")
        } else {
            dest
        };
        if file.parent().is_none_or(|p| !p.is_dir()) {
            return Err(BridgeError::InvalidInput(format!(
                "The folder for “{destination}” doesn't exist."
            )));
        }
        if std::fs::symlink_metadata(&file).is_ok_and(|m| !m.is_file()) {
            return Err(BridgeError::InvalidInput(format!(
                "“{}” already exists and isn't a file.",
                file.display()
            )));
        }
        // Never onto the scanned drive, nor over a source image or through a symbolic
        // link, checked from the recorded source path even when the drive isn't open
        // right now (a reopened scan of a locked or disconnected source).
        let source_path = h.source_path();
        self.guard_output_file(&source_path, &file)?;
        let smart = if include_smart {
            self.source_roots(&source_path)
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .find(|r| bib_engine::devices::is_raw_device_path(Path::new(r)))
                .map(|path| {
                    let cached = lock(&self.inner.smart_cache)
                        .get(&path)
                        .map(|(_, s)| s.clone());
                    cached.unwrap_or_else(|| bib_io::read_smart_health(&path))
                })
        } else {
            None
        };
        let view = h.active_view();
        let session = EngineSession::open(&view.path)?;
        let opts = bib_engine::ReportOptions {
            title: Some(format!("Recovery report — {}", h.source_label())),
            smart,
            ..bib_engine::ReportOptions::default()
        };
        bib_engine::write_report(&session, &opts, &file)?;
        Ok(file.to_string_lossy().into_owned())
    }

    /* ------------------------------ diagnostics ------------------------------ */

    /// The sanitized diagnostics report: versions, platform, drivers, device and scan
    /// health counts. No file names, paths, serial numbers, labels or secrets.
    pub fn diagnostics_report(&self) -> serde_json::Value {
        let drivers: Vec<&str> = self
            .inner
            .registry
            .drivers()
            .iter()
            .map(|d| d.kind().display_name())
            .collect();
        let physical = self.physical_cached();
        let smart = self.smart_for_devices(&physical);
        let mut smart_counts = std::collections::BTreeMap::<&str, u64>::new();
        for d in &physical {
            let key = match smart.get(&d.path).map(|h| h.status) {
                Some(bib_io::SmartStatus::Healthy) => "healthy",
                Some(bib_io::SmartStatus::Warning) => "warning",
                Some(bib_io::SmartStatus::Failing) => "failing",
                _ => "unknown",
            };
            *smart_counts.entry(key).or_default() += 1;
        }
        let devices: Vec<serde_json::Value> = physical
            .iter()
            .map(|d| {
                json!({
                    "bus": format!("{:?}", convert::bus_kind(d.bus_type, d.is_removable)).to_ascii_lowercase(),
                    "sizeBytes": d.size_bytes,
                    "sectorSize": d.sector_size,
                    "ssd": d.is_ssd,
                    "removable": d.is_removable,
                    "internal": d.is_internal,
                    "partitions": d.partitions.len(),
                    "smart": smart.get(&d.path).map(|h| format!("{:?}", h.status).to_ascii_lowercase()),
                    "recommendImageFirst": smart.get(&d.path).is_some_and(|h| h.recommend_image_first),
                })
            })
            .collect();
        let sessions: Vec<serde_json::Value> = lock(&self.inner.sessions)
            .values()
            .map(|h| {
                let live = lock(&h.live);
                json!({
                    "state": format!("{:?}", live.state).to_ascii_lowercase(),
                    "mode": format!("{:?}", h.mode).to_ascii_lowercase(),
                    "fs": convert::fs_name(live.fs),
                    "phase": format!("{:?}", live.phase).to_ascii_lowercase(),
                    "bytesScanned": live.bytes_done,
                    "bytesTotal": live.bytes_total,
                    "found": live.counts.found,
                    "deleted": live.counts.deleted,
                    "carved": live.counts.carved,
                    "checkpoints": live.counts.checkpoints,
                    "warnings": live.warnings.len(),
                    "failed": live.error.is_some(),
                    "virtualSource": super::virtual_dev::is_virtual_path(&h.source_path()),
                })
            })
            .collect();
        let recent = self
            .inner
            .recent
            .as_ref()
            .and_then(|r| r.list_recent().ok())
            .unwrap_or_default();
        let jobs = self.list_jobs(None);
        let job_summary: Vec<serde_json::Value> = jobs
            .iter()
            .map(|j| {
                json!({
                    "kind": format!("{:?}", j.kind),
                    "state": format!("{:?}", j.state).to_ascii_lowercase(),
                })
            })
            .collect();
        json!({
            "report": "BringItBack diagnostics",
            "format": 1,
            "generatedAt": iso_ms(convert::now_ms()),
            "app": { "version": env!("CARGO_PKG_VERSION") },
            "platform": {
                "os": std::env::consts::OS,
                "family": std::env::consts::FAMILY,
                "arch": std::env::consts::ARCH,
            },
            "filesystemDrivers": drivers,
            "devices": {
                "physicalCount": physical.len(),
                "imageCount": lock(&self.inner.images).len(),
                "virtualCount": lock(&self.inner.virtuals).len(),
                "attachedRecoveredPartitions": lock(&self.inner.attached).len(),
                "smartSummary": smart_counts,
                "physical": devices,
            },
            "privilegedHelperActive": self.inner.helper.active().is_some(),
            "customRules": lock(&self.inner.custom_rules).len(),
            "sessions": sessions,
            "recentSessions": {
                "count": recent.len(),
                "interrupted": recent.iter().filter(|r| r.interrupted).count(),
                "completed": recent.iter().filter(|r| r.status == ScanStatus::Completed).count(),
            },
            "jobs": job_summary,
            "activeJobs": lock(&self.inner.jobs).values().filter(|j| !j.stop.load(Ordering::Relaxed)).count(),
        })
    }

    /// Writes [`Backend::diagnostics_report`] as JSON to `path`.
    pub fn export_diagnostics(&self, path: &str) -> BridgeResult<()> {
        let dest = absolute(path)?;
        if dest.parent().is_none_or(|p| !p.is_dir()) {
            return Err(BridgeError::InvalidInput(
                "The folder for the report doesn't exist.".into(),
            ));
        }
        let json = serde_json::to_vec_pretty(&self.diagnostics_report())
            .map_err(|e| BridgeError::Engine(e.to_string()))?;
        write_atomic(&dest, &json)?;
        Ok(())
    }
}

/// Runs `curl` (shipped with macOS, Windows 10+ and nearly every Linux) with a short
/// timeout, so the app needs no TLS stack of its own. No user data is sent.
fn fetch_latest_release() -> Result<serde_json::Value, String> {
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--fail",
        "--location",
        "--max-time",
        "8",
        "--connect-timeout",
        "5",
        "--proto",
        "=https",
        // Redirects (GitHub API -> CDN) must stay on HTTPS too.
        "--proto-redir",
        "=https",
        "--max-filesize",
        "2000000",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        concat!("User-Agent: BringItBack/", env!("CARGO_PKG_VERSION")),
        RELEASES_URL,
    ])
    .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console flashes up.
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .map_err(|_| "Couldn't check for updates: curl isn't available.".to_string())?;
    if !out.status.success() {
        return Err(
            "Couldn't reach GitHub to check for updates. Check your internet connection."
                .to_string(),
        );
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| "The update server sent an unexpected reply.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(newer("0.0.10", "0.0.9"));
        assert!(newer("v1.0.0", "0.9.9"));
        assert!(!newer("0.0.3", "0.0.3"));
        assert!(!newer("0.0.3-beta", "0.0.3"));
        assert!(!newer("0.0.2", "0.0.3"));
    }

    #[test]
    fn prereleases_follow_semver_precedence() {
        // Testers on a pre-release hear about the final release.
        assert!(newer("0.1.0", "0.1.0-beta.1"));
        assert!(newer("v0.1.0", "0.1.0-rc.2"));
        assert!(!newer("0.1.0-beta.1", "0.1.0"));
        assert!(newer("0.1.0-beta.2", "0.1.0-beta.1"));
        assert!(newer("0.1.0-beta.11", "0.1.0-beta.2"));
        assert!(newer("0.1.0-rc.1", "0.1.0-beta.9"));
        assert!(newer("0.1.0-beta", "0.1.0-alpha.3"));
        assert!(newer("0.1.0-alpha.1", "0.1.0-alpha"));
        assert!(newer("0.1.0-alpha.beta", "0.1.0-alpha.1"));
        assert!(!newer("0.1.0-beta.1", "0.1.0-beta.1"));
        // Build metadata doesn't count.
        assert!(!newer("0.1.0+build.7", "0.1.0"));
        assert!(newer("0.1.1-beta.1", "0.1.0"));
    }
}
