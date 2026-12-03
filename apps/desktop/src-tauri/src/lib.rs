//! BringItBack desktop shell: window, IPC commands and the preview protocol.

mod commands;
mod error;
pub mod models;
mod preview;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .register_asynchronous_uri_scheme_protocol(preview::SCHEME, preview::handle)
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
