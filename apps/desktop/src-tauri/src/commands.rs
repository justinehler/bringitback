//! IPC commands invoked from `src/api/bridge.ts`.
//!
//! The recovery engine (`bib-engine`) is developed in a separate lane. Until
//! it is wired in, engine-backed commands return `BridgeError::EngineUnavailable`
//! so the UI shows an honest message instead of fake data. Commands that need
//! no engine (describing a destination folder, revealing a path) are real.

use std::path::{Path, PathBuf};

use tauri::AppHandle;

use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

/// Largest hex-viewer read the UI may request in one call.
pub const MAX_HEX_READ: u64 = 64 * 1024;

fn not_wired<T>() -> BridgeResult<T> {
    Err(BridgeError::EngineUnavailable)
}

/// Rejects relative paths and anything that isn't valid UTF-8 before it reaches the engine.
fn absolute(path: &str) -> BridgeResult<PathBuf> {
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return Err(BridgeError::InvalidInput(format!(
            "“{path}” is not a full path."
        )));
    }
    Ok(p)
}

/* ------------------------------- sources -------------------------------- */

#[tauri::command]
pub async fn list_devices() -> BridgeResult<Vec<DeviceInfo>> {
    not_wired()
}

#[tauri::command]
pub async fn unlock_volume(req: UnlockRequest) -> BridgeResult<Vec<DeviceInfo>> {
    // The secret is dropped here; the engine will take ownership and zeroize it.
    drop(req);
    not_wired()
}

#[tauri::command]
pub async fn open_disk_image(path: String) -> BridgeResult<DeviceInfo> {
    let p = absolute(&path)?;
    if !p.is_file() {
        return Err(BridgeError::InvalidInput(format!(
            "“{path}” isn't a disk image file."
        )));
    }
    not_wired()
}

/* ------------------------------- scanning ------------------------------- */

#[tauri::command]
pub async fn start_scan(req: StartScanRequest) -> BridgeResult<ScanSession> {
    let _ = req;
    not_wired()
}

#[tauri::command]
pub async fn pause_scan(session_id: String) -> BridgeResult<()> {
    let _ = session_id;
    not_wired()
}

#[tauri::command]
pub async fn resume_scan(session_id: String) -> BridgeResult<()> {
    let _ = session_id;
    not_wired()
}

#[tauri::command]
pub async fn cancel_scan(session_id: String) -> BridgeResult<()> {
    let _ = session_id;
    not_wired()
}

#[tauri::command]
pub async fn save_session(session_id: String, path: String) -> BridgeResult<()> {
    let _ = (session_id, absolute(&path)?);
    not_wired()
}

#[tauri::command]
pub async fn load_session(path: String) -> BridgeResult<ScanSession> {
    let _ = absolute(&path)?;
    not_wired()
}

#[tauri::command]
pub async fn get_entries(session_id: String) -> BridgeResult<Vec<FsEntry>> {
    let _ = session_id;
    not_wired()
}

#[tauri::command]
pub async fn set_checkpoint(session_id: String, xid: Option<u64>) -> BridgeResult<ScanSession> {
    let _ = (session_id, xid);
    not_wired()
}

/* ------------------------------ inspection ------------------------------ */

#[tauri::command]
pub async fn get_preview(session_id: String, entry_id: String) -> BridgeResult<PreviewPayload> {
    let _ = (session_id, entry_id);
    not_wired()
}

#[tauri::command]
pub async fn get_history(session_id: String, entry_id: String) -> BridgeResult<Vec<HistoryPoint>> {
    let _ = (session_id, entry_id);
    not_wired()
}

#[tauri::command]
pub async fn get_extents(session_id: String, entry_id: String) -> BridgeResult<Vec<ExtentRun>> {
    let _ = (session_id, entry_id);
    not_wired()
}

#[tauri::command]
pub async fn read_hex(
    session_id: String,
    entry_id: String,
    offset: u64,
    length: u64,
) -> BridgeResult<HexBlock> {
    if length == 0 || length > MAX_HEX_READ {
        return Err(BridgeError::InvalidInput(format!(
            "Hex reads must be between 1 and {MAX_HEX_READ} bytes."
        )));
    }
    let _ = (session_id, entry_id, offset);
    not_wired()
}

/* ------------------------------- recovery ------------------------------- */

/// Describes a folder the user picked. Free space and the owning device come
/// from the engine's volume table once it is wired in.
#[tauri::command]
pub async fn describe_path(path: String) -> BridgeResult<DestinationInfo> {
    let p = absolute(&path)?;
    let (dir, label) = if p.is_dir() {
        (p.clone(), display_name(&p))
    } else {
        // A save-dialog target that doesn't exist yet: describe its parent folder.
        let parent = p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| p.clone());
        (parent, display_name(&p))
    };
    let meta = std::fs::metadata(&dir)?;
    Ok(DestinationInfo {
        path,
        label,
        device_id: None,
        device_name: None,
        free_bytes: None,
        writable: meta.is_dir() && !meta.permissions().readonly(),
    })
}

fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

#[tauri::command]
pub async fn check_destination(path: String, session_id: String) -> BridgeResult<DestinationCheck> {
    let _ = (absolute(&path)?, session_id);
    // The same-device guard needs the engine's mapping from paths to physical
    // devices; refusing here is safer than guessing.
    not_wired()
}

#[tauri::command]
pub async fn start_recovery(plan: RecoveryPlan) -> BridgeResult<String> {
    let _ = absolute(&plan.destination)?;
    not_wired()
}

#[tauri::command]
pub async fn cancel_recovery(job_id: String) -> BridgeResult<()> {
    let _ = job_id;
    not_wired()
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
    path: String,
    device_id: String,
) -> BridgeResult<DestinationCheck> {
    let _ = (absolute(&path)?, device_id);
    not_wired()
}

#[tauri::command]
pub async fn create_disk_image(req: ImagingRequest) -> BridgeResult<String> {
    let _ = absolute(&req.destination)?;
    not_wired()
}

#[tauri::command]
pub async fn cancel_imaging(job_id: String) -> BridgeResult<()> {
    let _ = job_id;
    not_wired()
}
