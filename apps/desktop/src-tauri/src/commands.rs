//! IPC commands invoked from `src/api/bridge.ts`. Each one runs the matching
//! [`Backend`] method on a blocking thread so slow drives never stall the UI.

use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::backend::{absolute, Backend, EventSink};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

/// Emits bridge events as Tauri events (`bib://scan/<id>`, `bib://recovery/<id>`,
/// `bib://imaging/<id>`), the names `bridge.ts` listens on.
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

/* ------------------------------- sources -------------------------------- */

#[tauri::command]
pub async fn list_devices(state: State<'_, Backend>) -> BridgeResult<Vec<DeviceInfo>> {
    blocking(&state, |b| b.list_devices()).await
}

#[tauri::command]
pub async fn unlock_volume(
    state: State<'_, Backend>,
    req: UnlockRequest,
) -> BridgeResult<Vec<DeviceInfo>> {
    blocking(&state, move |b| b.unlock_volume(req)).await
}

#[tauri::command]
pub async fn open_disk_image(state: State<'_, Backend>, path: String) -> BridgeResult<DeviceInfo> {
    blocking(&state, move |b| b.open_disk_image(&path)).await
}

#[tauri::command]
pub async fn open_full_disk_access_settings() -> BridgeResult<()> {
    crate::elevation::open_full_disk_access_settings()
}

/* ------------------------------- scanning ------------------------------- */

#[tauri::command]
pub async fn start_scan(
    state: State<'_, Backend>,
    req: StartScanRequest,
) -> BridgeResult<ScanSession> {
    blocking(&state, move |b| b.start_scan(req)).await
}

#[tauri::command]
pub async fn pause_scan(state: State<'_, Backend>, session_id: String) -> BridgeResult<()> {
    blocking(&state, move |b| b.pause_scan(&session_id)).await
}

#[tauri::command]
pub async fn resume_scan(state: State<'_, Backend>, session_id: String) -> BridgeResult<()> {
    blocking(&state, move |b| b.resume_scan(&session_id)).await
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, Backend>, session_id: String) -> BridgeResult<()> {
    blocking(&state, move |b| b.cancel_scan(&session_id)).await
}

#[tauri::command]
pub async fn close_session(
    app: AppHandle,
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<()> {
    let prefix = format!("preview-{:x}-", fnv1a(&session_id));
    for (label, win) in app.webview_windows() {
        if label.starts_with(&prefix) {
            let _ = win.close();
        }
    }
    blocking(&state, move |b| b.close_session(&session_id)).await
}

#[tauri::command]
pub async fn save_session(
    state: State<'_, Backend>,
    session_id: String,
    path: String,
) -> BridgeResult<()> {
    blocking(&state, move |b| b.save_session(&session_id, &path)).await
}

#[tauri::command]
pub async fn load_session(state: State<'_, Backend>, path: String) -> BridgeResult<ScanSession> {
    blocking(&state, move |b| b.load_session(&path)).await
}

#[tauri::command]
pub async fn get_entries(
    state: State<'_, Backend>,
    session_id: String,
) -> BridgeResult<Vec<FsEntry>> {
    blocking(&state, move |b| b.get_entries(&session_id)).await
}

#[tauri::command]
pub async fn get_entries_page(
    state: State<'_, Backend>,
    session_id: String,
    after_id: i64,
    limit: u32,
) -> BridgeResult<EntriesPage> {
    blocking(&state, move |b| {
        b.get_entries_page(&session_id, after_id, limit)
    })
    .await
}

#[tauri::command]
pub async fn set_checkpoint(
    state: State<'_, Backend>,
    session_id: String,
    xid: Option<u64>,
) -> BridgeResult<ScanSession> {
    blocking(&state, move |b| b.set_checkpoint(&session_id, xid)).await
}

/* ------------------------------ inspection ------------------------------ */

#[tauri::command]
pub async fn get_entry(
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<FsEntry> {
    blocking(&state, move |b| b.get_entry(&session_id, &entry_id)).await
}

fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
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
    app: AppHandle,
    session_id: String,
    entry_id: String,
    title: String,
) -> BridgeResult<()> {
    let label = format!("preview-{:x}-{:x}", fnv1a(&session_id), fnv1a(&entry_id));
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
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<PreviewPayload> {
    blocking(&state, move |b| b.get_preview(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn get_history(
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<Vec<HistoryPoint>> {
    blocking(&state, move |b| b.get_history(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn get_extents(
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
) -> BridgeResult<Vec<ExtentRun>> {
    blocking(&state, move |b| b.get_extents(&session_id, &entry_id)).await
}

#[tauri::command]
pub async fn read_hex(
    state: State<'_, Backend>,
    session_id: String,
    entry_id: String,
    offset: u64,
    length: u64,
) -> BridgeResult<HexBlock> {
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
    state: State<'_, Backend>,
    path: String,
    session_id: String,
) -> BridgeResult<DestinationCheck> {
    blocking(&state, move |b| b.check_destination(&path, &session_id)).await
}

#[tauri::command]
pub async fn start_recovery(state: State<'_, Backend>, plan: RecoveryPlan) -> BridgeResult<String> {
    blocking(&state, move |b| b.start_recovery(plan)).await
}

#[tauri::command]
pub async fn cancel_recovery(state: State<'_, Backend>, job_id: String) -> BridgeResult<()> {
    blocking(&state, move |b| b.cancel_recovery(&job_id)).await
}

#[tauri::command]
pub async fn reveal_path(app: AppHandle, path: String) -> BridgeResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let p = absolute(&path)?;
    app.opener()
        .reveal_item_in_dir(p)
        .map_err(|e| BridgeError::InvalidInput(format!("Couldn't show “{path}”: {e}")))
}

/* -------------------------------- imaging ------------------------------- */

#[tauri::command]
pub async fn check_image_destination(
    state: State<'_, Backend>,
    path: String,
    device_id: String,
) -> BridgeResult<DestinationCheck> {
    blocking(&state, move |b| {
        b.check_image_destination(&path, &device_id)
    })
    .await
}

#[tauri::command]
pub async fn create_disk_image(
    state: State<'_, Backend>,
    req: ImagingRequest,
) -> BridgeResult<String> {
    blocking(&state, move |b| b.create_disk_image(req)).await
}

#[tauri::command]
pub async fn cancel_imaging(state: State<'_, Backend>, job_id: String) -> BridgeResult<()> {
    blocking(&state, move |b| b.cancel_imaging(&job_id)).await
}
