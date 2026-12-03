//! BringItBack desktop shell: window, IPC commands and the preview protocol.
//!
//! The engine bridge ([`backend`]) and the preview server core ([`preview`]) are plain
//! Rust with no Tauri types, so they build and test anywhere (`--no-default-features`).
//! The `desktop` feature adds the Tauri shell around them.

pub mod backend;
pub mod error;
pub mod models;
pub mod preview;

#[cfg(feature = "desktop")]
mod commands;

#[cfg(feature = "desktop")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use std::sync::Arc;
    use tauri::Manager;

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .register_asynchronous_uri_scheme_protocol(preview::SCHEME, preview::handle)
        .setup(|app| {
            let work_dir = app
                .path()
                .app_cache_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("BringItBack"))
                .join("sessions");
            let sink = Arc::new(commands::TauriSink::new(app.handle().clone()));
            app.manage(backend::Backend::new(work_dir, sink));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_devices,
            commands::unlock_volume,
            commands::open_disk_image,
            commands::start_scan,
            commands::pause_scan,
            commands::resume_scan,
            commands::cancel_scan,
            commands::save_session,
            commands::load_session,
            commands::get_entries,
            commands::set_checkpoint,
            commands::get_preview,
            commands::get_history,
            commands::get_extents,
            commands::read_hex,
            commands::describe_path,
            commands::check_destination,
            commands::start_recovery,
            commands::cancel_recovery,
            commands::reveal_path,
            commands::check_image_destination,
            commands::create_disk_image,
            commands::cancel_imaging,
        ])
        .run(tauri::generate_context!())
        .expect("error while running BringItBack");
}
