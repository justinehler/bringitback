//! IPC commands invoked from `src/api/bridge.ts`. Each one runs the matching
//! [`Backend`] method on a blocking thread so slow drives never stall the UI.

use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::backend::{absolute, Backend, EventSink};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;
use crate::preview::{
    is_authorized_for_entry, is_authorized_for_session, preview_label, preview_session_prefix,
    MAIN_WINDOW,
};

/// Emits bridge events as Tauri events (`bib://scan/<id>`, `bib://recovery/<id>`,
/// `bib://imaging/<id>`, ..., `bib://backup-diff`), the names `bridge.ts` listens on.
pub struct TauriSink {
    app: AppHandle,
}

impl TauriSink {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl EventSink for TauriSink {
    fn scan_event(&self, session_id: &str, event: &ScanEvent) {
        let _ = self.app.emit(&format!("bib://scan/{session_id}"), event);
    }

    fn recovery_progress(&self, progress: &RecoveryProgress) {
        let _ = self
            .app
            .emit(&format!("bib://recovery/{}", progress.job_id), progress);
    }

    fn imaging_progress(&self, progress: &ImagingProgress) {
        let _ = self
            .app
            .emit(&format!("bib://imaging/{}", progress.job_id), progress);
    }

    fn partition_scan_progress(&self, progress: &PartitionScanProgress) {
        let _ = self
            .app
            .emit(&format!("bib://partscan/{}", progress.job_id), progress);
    }

    fn raw_search_progress(&self, progress: &RawSearchProgress) {
        let _ = self
            .app
            .emit(&format!("bib://search/{}", progress.job_id), progress);
    }

    fn video_rebuild_progress(&self, progress: &VideoRebuildProgress) {
        let _ = self
            .app
            .emit(&format!("bib://videorebuild/{}", progress.job_id), progress);
    }

    fn duplicate_scan_progress(&self, progress: &DuplicateScanProgress) {
        let _ = self
            .app
            .emit(&format!("bib://dedup/{}", progress.job_id), progress);
    }

    fn backup_diff_progress(&self, progress: &BackupDiffProgress) {
        // One channel for every diff (the payload carries `jobId`), plus a per-job one
        // like the other jobs.
        let _ = self.app.emit("bib://backup-diff", progress);
        let _ = self
            .app
            .emit(&format!("bib://backup-diff/{}", progress.job_id), progress);
    }
}

async fn blocking<T, F>(backend: &State<'_, Backend>, f: F) -> BridgeResult<T>
where
    T: Send + 'static,
    F: FnOnce(Backend) -> BridgeResult<T> + Send + 'static,
{
    let b = backend.inner().clone();
    tauri::async_runtime::spawn_blocking(move || f(b))
        .await
        .map_err(|e| BridgeError::Engine(format!("The operation stopped unexpectedly: {e}")))?
}

/// Refuses a command unless it comes from the main window. Pop-out preview windows
/// only show one file: they never unlock, scan, image, mount, export or change
/// sessions, so a compromised preview can't drive the rest of the app.
fn require_main(window: &tauri::WebviewWindow) -> BridgeResult<()> {
    if window.label() == MAIN_WINDOW {
        Ok(())
    } else {
        Err(BridgeError::Unsupported(
            "This can only be done from the main BringItBack window.".into(),
        ))
    }
}

/// Refuses an entry-inspection command unless it comes from the main window or the
/// pop-out preview window specifically opened for `(session_id, entry_id)`.
fn require_main_or_preview(
    window: &tauri::WebviewWindow,
    session_id: &str,
    entry_id: &str,
) -> BridgeResult<()> {
    if is_authorized_for_entry(window.label(), session_id, entry_id) {
        Ok(())
    } else {
        Err(BridgeError::Unsupported(
            "This preview window can only inspect its own file.".into(),
        ))
    }
}

/* ------------------------------- sources -------------------------------- */

#[tauri::command]
pub async fn list_devices(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
) -> BridgeResult<Vec<DeviceInfo>> {
    require_main(&window)?;
    blocking(&state, |b| b.list_devices()).await
}

#[tauri::command]
pub async fn unlock_volume(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: UnlockRequest,
) -> BridgeResult<Vec<DeviceInfo>> {
    require_main(&window)?;
    blocking(&state, move |b| b.unlock_volume(req)).await
}

#[tauri::command]
pub async fn open_disk_image(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
) -> BridgeResult<DeviceInfo> {
    require_main(&window)?;
    blocking(&state, move |b| b.open_disk_image(&path)).await
}

#[tauri::command]
pub async fn open_full_disk_access_settings(window: tauri::WebviewWindow) -> BridgeResult<()> {
    require_main(&window)?;
    crate::elevation::open_full_disk_access_settings()
}

/* ------------------------------- scanning ------------------------------- */

#[tauri::command]
pub async fn start_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: StartScanRequest,
) -> BridgeResult<ScanSession> {
    require_main(&window)?;
    blocking(&state, move |b| b.start_scan(req)).await
}

#[tauri::command]
pub async fn pause_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.pause_scan(&session_id)).await
}

#[tauri::command]
pub async fn resume_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.resume_scan(&session_id)).await
}

#[tauri::command]
pub async fn cancel_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.cancel_scan(&session_id)).await
}

#[tauri::command]
pub async fn close_session(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    let prefix = preview_session_prefix(&session_id);
    for (label, win) in app.webview_windows() {
        if label.starts_with(&prefix) {
            let _ = win.close();
        }
    }
    blocking(&state, move |b| b.close_session(&session_id)).await
}

#[tauri::command]
pub async fn save_session(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    path: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.save_session(&session_id, &path)).await
}

#[tauri::command]
pub async fn load_session(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
) -> BridgeResult<ScanSession> {
    require_main(&window)?;
    blocking(&state, move |b| b.load_session(&path)).await
}

#[tauri::command]
pub async fn get_entries(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<Vec<FsEntry>> {
    require_main(&window)?;
    blocking(&state, move |b| b.get_entries(&session_id)).await
}

#[tauri::command]
pub async fn get_entries_page(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    after_id: i64,
    limit: u32,
) -> BridgeResult<EntriesPage> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.get_entries_page(&session_id, after_id, limit)
    })
    .await
}

#[tauri::command]
pub async fn query_viewport(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    req: ViewportRequest,
) -> BridgeResult<ViewportResult> {
    require_main(&window)?;
    blocking(&state, move |b| b.query_viewport(&session_id, req)).await
}

/// Every row of a viewport query (ids and the little needed to select and recover
/// them), for Select All and range selection over lists too large for the webview.
#[tauri::command]
pub async fn query_viewport_ids(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    req: ViewportRequest,
) -> BridgeResult<ViewportIdsResult> {
    require_main(&window)?;
    blocking(&state, move |b| b.query_viewport_ids(&session_id, req)).await
}

#[tauri::command]
pub async fn query_viewport_groups(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    req: ViewportRequest,
    by: ViewportGroupBy,
) -> BridgeResult<Vec<ViewportGroup>> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.query_viewport_groups(&session_id, req, by)
    })
    .await
}

#[tauri::command]
pub async fn query_viewport_timeline(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    req: ViewportTimelineRequest,
) -> BridgeResult<ViewportTimelineResult> {
    require_main(&window)?;
    blocking(&state, move |b| b.query_viewport_timeline(&session_id, req)).await
}

#[tauri::command]
pub async fn get_view_summary(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<ViewSummary> {
    require_main(&window)?;
    blocking(&state, move |b| b.get_view_summary(&session_id)).await
}

#[tauri::command]
pub async fn set_checkpoint(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    xid: Option<u64>,
) -> BridgeResult<ScanSession> {
    require_main(&window)?;
    blocking(&state, move |b| b.set_checkpoint(&session_id, xid)).await
}

/* ------------------------------ inspection ------------------------------ */

#[tauri::command]
pub async fn get_entry(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<FsEntry> {
    require_main_or_preview(&window, &session_id, &entry_id)?;
    blocking(&state, move |b| b.get_entry(&session_id, &entry_id)).await
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tauri::command]
pub async fn open_preview_window(
    window: tauri::WebviewWindow,
    app: AppHandle,
    session_id: String,
    entry_id: String,
    title: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    let label = preview_label(&session_id, &entry_id);
    if let Some(existing) = app.get_webview_window(&label) {
        let _ = existing.unminimize();
        let _ = existing.set_focus();
        return Ok(());
    }
    let open_previews = app
        .webview_windows()
        .keys()
        .filter(|k| k.starts_with("preview-"))
        .count();
    let url = format!(
        "index.html?preview=1&session={}&entry={}",
        pct_encode(&session_id),
        pct_encode(&entry_id)
    );
    let win_title = if title.trim().is_empty() {
        "Preview — BringItBack".to_string()
    } else {
        format!("{title} — BringItBack")
    };
    let mut builder = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(PathBuf::from(url)))
        .title(&win_title)
        .inner_size(960.0, 740.0)
        .min_inner_size(520.0, 420.0)
        .resizable(true);
    if open_previews == 0 {
        builder = builder.center();
    } else {
        let step = ((open_previews % 8) as f64) * 28.0;
        builder = builder.position(120.0 + step, 90.0 + step);
    }
    builder
        .build()
        .map_err(|e| BridgeError::Engine(format!("Couldn't open preview window: {e}")))?;
    Ok(())
}

#[tauri::command]
pub async fn get_preview(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<PreviewPayload> {
    require_main_or_preview(&window, &session_id, &entry_id)?;
    blocking(&state, move |b| b.get_preview(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn get_history(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<Vec<HistoryPoint>> {
    require_main_or_preview(&window, &session_id, &entry_id)?;
    blocking(&state, move |b| b.get_history(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn get_extents(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<Vec<ExtentRun>> {
    require_main_or_preview(&window, &session_id, &entry_id)?;
    blocking(&state, move |b| b.get_extents(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn read_hex(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
    offset: u64,
    length: u64,
) -> BridgeResult<HexBlock> {
    require_main_or_preview(&window, &session_id, &entry_id)?;
    blocking(&state, move |b| {
        b.read_hex(&session_id, &entry_id, offset, length)
    })
    .await
}

/* ------------------------------- recovery ------------------------------- */

#[tauri::command]
pub async fn describe_path(
    state: State<'_, Backend>,
    path: String,
) -> BridgeResult<DestinationInfo> {
    blocking(&state, move |b| b.describe_path(&path)).await
}

#[tauri::command]
pub async fn check_destination(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
    session_id: String,
) -> BridgeResult<DestinationCheck> {
    if !is_authorized_for_session(window.label(), &session_id) {
        return Err(BridgeError::Unsupported(
            "This preview window can only check destinations for its own scan.".into(),
        ));
    }
    blocking(&state, move |b| b.check_destination(&path, &session_id)).await
}

#[tauri::command]
pub async fn start_recovery(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    plan: RecoveryPlan,
) -> BridgeResult<String> {
    // A pop-out preview may recover only the one file it shows.
    let own_entry = matches!(plan.entry_ids.as_slice(), [e] if window.label() == preview_label(&plan.session_id, e));
    if !own_entry {
        require_main(&window)?;
    }
    let preview_dest = if own_entry {
        Some(absolute(&plan.destination)?)
    } else {
        None
    };
    let job_id = blocking(&state, move |b| b.start_recovery(plan)).await?;
    if let Some(dest) = preview_dest {
        state.inner().allow_preview_reveal(window.label(), dest);
    }
    Ok(job_id)
}

#[tauri::command]
pub async fn reveal_path(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, Backend>,
    path: String,
) -> BridgeResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let p = absolute(&path)?;
    if window.label() != MAIN_WINDOW && !state.inner().is_preview_reveal_allowed(window.label(), &p)
    {
        return Err(BridgeError::Unsupported(
            "This preview window can only reveal folders it recovered into.".into(),
        ));
    }
    app.opener()
        .reveal_item_in_dir(p)
        .map_err(|e| BridgeError::InvalidInput(format!("Couldn't show “{path}”: {e}")))
}

#[tauri::command]
pub async fn open_external_url(
    window: tauri::WebviewWindow,
    app: AppHandle,
    url: String,
) -> BridgeResult<()> {
    use tauri_plugin_opener::OpenerExt;
    require_main(&window)?;
    if !url.starts_with("https://") {
        return Err(BridgeError::InvalidInput(
            "Only HTTPS links can be opened in the browser.".into(),
        ));
    }
    app.opener()
        .open_url(&url, None::<&str>)
        .map_err(|e| BridgeError::InvalidInput(format!("Couldn't open “{url}”: {e}")))
}

/* -------------------------------- imaging ------------------------------- */

#[tauri::command]
pub async fn check_image_destination(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
    device_id: String,
    mapfile_path: Option<String>,
) -> BridgeResult<DestinationCheck> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.check_image_destination(&path, &device_id, mapfile_path.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn create_disk_image(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: ImagingRequest,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| b.create_disk_image(req)).await
}

/* --------------------------- lost partitions ---------------------------- */

#[tauri::command]
pub async fn start_partition_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
    deep: bool,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| b.start_partition_scan(&device_id, deep)).await
}

#[tauri::command]
pub async fn add_recovered_partition(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
    offset: u64,
    length: u64,
    label: Option<String>,
    fs_hint: Option<String>,
) -> BridgeResult<DeviceInfo> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.add_recovered_partition(&device_id, offset, length, label, fs_hint)
    })
    .await
}

#[tauri::command]
pub async fn remove_recovered_partition(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    partition_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.remove_recovered_partition(&partition_id)).await
}

/* ------------------------------ RAID / LVM ------------------------------ */

#[tauri::command]
pub async fn probe_raid_members(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_ids: Vec<String>,
) -> BridgeResult<Vec<RaidCandidateInfo>> {
    require_main(&window)?;
    blocking(&state, move |b| b.probe_raid_members(&device_ids)).await
}

#[tauri::command]
pub async fn assemble_virtual_array(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: AssembleArrayRequest,
) -> BridgeResult<Vec<DeviceInfo>> {
    require_main(&window)?;
    blocking(&state, move |b| b.assemble_virtual_array(req)).await
}

#[tauri::command]
pub async fn remove_virtual_device(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.remove_virtual_device(&device_id)).await
}

/* ------------------------------ raw search ------------------------------ */

#[tauri::command]
pub async fn start_raw_search(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: RawSearchRequest,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| b.start_raw_search(req)).await
}

/* ------------------------- camera video rebuild ------------------------- */

#[tauri::command]
pub async fn start_video_reassembly(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    req: VideoReassemblyRequest,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| b.start_video_reassembly(req)).await
}

#[tauri::command]
pub async fn export_reassembled_video(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    job_id: String,
    clip_id: String,
    dest_path: String,
) -> BridgeResult<ExportedClipInfo> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.export_reassembled_video(&job_id, &clip_id, &dest_path)
    })
    .await
}

/* ----------------------------- custom rules ----------------------------- */

#[tauri::command]
pub async fn get_custom_rules(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
) -> BridgeResult<CustomRulesState> {
    require_main(&window)?;
    blocking(&state, |b| b.get_custom_rules()).await
}

#[tauri::command]
pub async fn save_custom_rules(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    toml: String,
) -> BridgeResult<CustomRulesState> {
    require_main(&window)?;
    blocking(&state, move |b| b.save_custom_rules(&toml)).await
}

/* ---------------------------- recent sessions --------------------------- */

#[tauri::command]
pub async fn list_recent_sessions(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
) -> BridgeResult<Vec<RecentSessionInfo>> {
    require_main(&window)?;
    blocking(&state, |b| b.list_recent_sessions()).await
}

#[tauri::command]
pub async fn remove_recent_session(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
    delete_file: Option<bool>,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.remove_recent_session(&path, delete_file.unwrap_or(false))
    })
    .await
}

/* ---------------------- recovered marks, jobs, dedup --------------------- */

#[tauri::command]
pub async fn get_recovered_ids(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<Vec<String>> {
    require_main(&window)?;
    blocking(&state, move |b| b.get_recovered_ids(&session_id)).await
}

#[tauri::command]
pub async fn list_jobs(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    kind: Option<JobKind>,
) -> BridgeResult<Vec<JobInfo>> {
    require_main(&window)?;
    blocking(&state, move |b| Ok(b.list_jobs(kind))).await
}

/// Stops any background job (recovery, imaging, partition scan, raw search, video
/// reassembly, duplicate scan, backup diff) by id.
#[tauri::command]
pub async fn cancel_job(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    job_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.cancel_job(&job_id)).await
}

#[tauri::command]
pub async fn start_duplicate_scan(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| b.start_duplicate_scan(&session_id)).await
}

/* --------------------------- virtual NFS mount --------------------------- */

#[tauri::command]
pub async fn mount_session(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    mountpoint: Option<String>,
    allow_other: Option<bool>,
) -> BridgeResult<MountStatus> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.mount_session(
            &session_id,
            mountpoint.as_deref(),
            allow_other.unwrap_or(false),
        )
    })
    .await
}

#[tauri::command]
pub async fn unmount_session(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.unmount_session(&session_id)).await
}

#[tauri::command]
pub async fn get_mount_status(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<Option<MountStatus>> {
    require_main(&window)?;
    blocking(&state, move |b| Ok(b.get_mount_status(&session_id))).await
}

/* ------------------------------ backup diff ------------------------------ */

#[tauri::command]
pub async fn start_backup_diff(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    backup_dir: String,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.start_backup_diff(&session_id, &backup_dir)
    })
    .await
}

/* ------------------------- updates and diagnostics ------------------------ */

#[tauri::command]
pub async fn check_for_updates(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
) -> BridgeResult<UpdateCheckResult> {
    require_main(&window)?;
    blocking(&state, |b| Ok(b.check_for_updates())).await
}

#[tauri::command]
pub async fn export_diagnostics(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    path: String,
) -> BridgeResult<()> {
    require_main(&window)?;
    blocking(&state, move |b| b.export_diagnostics(&path)).await
}

#[tauri::command]
pub async fn export_health_report(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    destination: String,
    include_smart: Option<bool>,
) -> BridgeResult<String> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.export_health_report(&session_id, &destination, include_smart.unwrap_or(false))
    })
    .await
}

/* ------------------------- signed native updater ------------------------- */

/// The updater's signing key from `plugins.updater.pubkey` (empty when unconfigured).
fn updater_pubkey(app: &AppHandle) -> String {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|u| u.get("pubkey"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn native_update_unsupported(current: String, reason: String) -> NativeUpdateInfo {
    NativeUpdateInfo {
        supported: false,
        available: false,
        current_version: current,
        latest_version: None,
        notes: None,
        reason: Some(reason),
    }
}

/// Fetches the signed update manifest, or explains why in-app updates aren't possible.
async fn fetch_native_update(
    app: &AppHandle,
) -> Result<Option<tauri_plugin_updater::Update>, NativeUpdateInfo> {
    use tauri_plugin_updater::UpdaterExt;
    let current = app.package_info().version.to_string();
    if updater_pubkey(app).is_empty() {
        return Err(native_update_unsupported(
            current,
            "In-app updates aren't set up for this build (no signing key). Download new \
             versions from the releases page instead."
                .into(),
        ));
    }
    let updater = app.updater().map_err(|e| {
        native_update_unsupported(
            current.clone(),
            format!("In-app updates aren't available on this system: {e}"),
        )
    })?;
    updater.check().await.map_err(|e| {
        use tauri_plugin_updater::Error as E;
        let supported = !matches!(
            e,
            E::UnsupportedOs
                | E::UnsupportedArch
                | E::TargetNotFound(_)
                | E::TargetsNotFound(_)
                | E::InvalidUpdaterFormat
        );
        NativeUpdateInfo {
            supported,
            available: false,
            current_version: current.clone(),
            latest_version: None,
            notes: None,
            reason: Some(if supported {
                format!("Couldn't check for updates: {e}")
            } else {
                format!("In-app updates aren't available for this install: {e}")
            }),
        }
    })
}

/// Checks the signed update feed (`plugins.updater.endpoints`). Never fails: problems
/// come back as `supported: false` (or `available: false`) with a `reason`.
#[tauri::command]
pub async fn check_native_update(
    window: tauri::WebviewWindow,
    app: AppHandle,
) -> BridgeResult<NativeUpdateInfo> {
    require_main(&window)?;
    let current = app.package_info().version.to_string();
    Ok(match fetch_native_update(&app).await {
        Err(info) => info,
        Ok(None) => NativeUpdateInfo {
            supported: true,
            available: false,
            current_version: current,
            latest_version: None,
            notes: None,
            reason: None,
        },
        Ok(Some(u)) => NativeUpdateInfo {
            supported: true,
            available: true,
            current_version: current,
            latest_version: Some(u.version.clone()),
            notes: u.body.clone().map(|b| b.chars().take(4000).collect()),
            reason: None,
        },
    })
}

/// Downloads the update, verifies its signature against the configured key, installs it
/// and restarts the app. Fails (without changing anything) when no update is available
/// or the signature doesn't match.
#[tauri::command]
pub async fn install_native_update(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
) -> BridgeResult<()> {
    require_main(&window)?;
    state.inner().ensure_no_active_write_jobs()?;
    let update = match fetch_native_update(&app).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return Err(BridgeError::InvalidInput(
                "BringItBack is already up to date.".into(),
            ))
        }
        Err(info) => {
            return Err(BridgeError::Unsupported(
                info.reason
                    .unwrap_or_else(|| "In-app updates aren't available.".into()),
            ))
        }
    };
    state.inner().ensure_no_active_write_jobs()?;
    // `download_and_install` verifies the minisign signature before installing.
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| BridgeError::Engine(format!("The update couldn't be installed: {e}")))?;
    // Stop scans, jobs and mounts cleanly and wait for them to flush before relaunching.
    let b = state.inner().clone();
    let _ = tauri::async_runtime::spawn_blocking(move || {
        b.shutdown_and_wait(std::time::Duration::from_secs(5))
    })
    .await;
    app.restart()
}

/* --------------------- Wave 5 specialized commands ----------------------- */

#[tauri::command]
pub async fn run_prescan_triage(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
    partition_id: Option<String>,
) -> BridgeResult<TriageReportDto> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.run_prescan_triage(&device_id, partition_id.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn detect_raid_parameters(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_ids: Vec<String>,
    max_results: Option<usize>,
) -> BridgeResult<Vec<RaidCandidateDto>> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.detect_raid_parameters(&device_ids, max_results)
    })
    .await
}

#[tauri::command]
pub async fn get_entry_mapfile_health(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: EntryIdArg,
    mapfile_path: Option<String>,
) -> BridgeResult<Option<MapfileFileHealthDto>> {
    require_main_or_preview(&window, &session_id, entry_id.as_str())?;
    blocking(&state, move |b| {
        b.get_entry_mapfile_health(&session_id, entry_id, mapfile_path.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn export_entry_domain_map(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_ids: Vec<EntryIdArg>,
    out_path: String,
    bad_only: Option<bool>,
    mapfile_path: Option<String>,
) -> BridgeResult<DomainMapExportResult> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.export_entry_domain_map(
            &session_id,
            &entry_ids,
            &out_path,
            bad_only.unwrap_or(false),
            mapfile_path.as_deref(),
        )
    })
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn retry_entry_bad_sectors(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_ids: Vec<EntryIdArg>,
    source_device_id: String,
    dest_image_path: String,
    mapfile_path: Option<String>,
    max_retries: Option<u32>,
) -> BridgeResult<TargetedRetryResult> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.retry_entry_bad_sectors(
            &session_id,
            &entry_ids,
            &source_device_id,
            &dest_image_path,
            mapfile_path.as_deref(),
            max_retries,
        )
    })
    .await
}

#[tauri::command]
pub async fn diff_checkpoints(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    baseline_history_id: Option<String>,
    target_history_id: Option<String>,
) -> BridgeResult<CheckpointDiffDto> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.diff_checkpoints(
            &session_id,
            baseline_history_id.as_deref(),
            target_history_id.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub async fn find_perceptual_duplicates(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    max_distance: Option<u32>,
) -> BridgeResult<Vec<PerceptualGroupDto>> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.find_perceptual_duplicates(&session_id, max_distance)
    })
    .await
}

#[tauri::command]
pub async fn repair_photo_with_reference(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: EntryIdArg,
    reference_path: String,
    out_path: String,
) -> BridgeResult<PhotoRepairDto> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.repair_photo_with_reference(&session_id, entry_id, &reference_path, &out_path)
    })
    .await
}

#[tauri::command]
pub async fn analyze_chk_files(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
    partition_id: Option<String>,
) -> BridgeResult<Vec<ChkEntryDto>> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.analyze_chk_files(&device_id, partition_id.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn inspect_nested_image(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    session_id: String,
    entry_id: EntryIdArg,
) -> BridgeResult<DeviceInfo> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.inspect_nested_image(&session_id, entry_id)
    })
    .await
}

#[tauri::command]
pub async fn unlock_corestorage(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    volume_id: String,
    passphrase: Option<String>,
    recovery_key: Option<String>,
) -> BridgeResult<DeviceInfo> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.unlock_corestorage(&volume_id, passphrase.as_deref(), recovery_key.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn unlock_wd_bridge(
    window: tauri::WebviewWindow,
    state: State<'_, Backend>,
    device_id: String,
    password: Option<String>,
) -> BridgeResult<DeviceInfo> {
    require_main(&window)?;
    blocking(&state, move |b| {
        b.unlock_wd_bridge(&device_id, password.as_deref())
    })
    .await
}
