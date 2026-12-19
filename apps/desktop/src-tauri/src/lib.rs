//! BringItBack desktop shell: window, IPC commands and the preview protocol.
//!
//! The engine bridge ([`backend`]) and the preview server core ([`preview`]) are plain
//! Rust with no Tauri types, so they build and test anywhere (`--no-default-features`).
//! The `desktop` feature adds the Tauri shell around them.

#![forbid(unsafe_code)]

pub mod backend;
pub mod elevation;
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
        // Signed in-app updates (`plugins.updater` in tauri.conf.json) and relaunch after
        // installing one, driven by `check_native_update` / `install_native_update`; see
        // packaging/README.md.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .register_asynchronous_uri_scheme_protocol(preview::SCHEME, preview::handle)
        .setup(|app| {
            let work_dir = app
                .path()
                .app_cache_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("BringItBack"))
                .join("sessions");
            let sink = Arc::new(commands::TauriSink::new(app.handle().clone()));
            app.manage(backend::Backend::new_pull_mode(work_dir, sink));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_devices,
            commands::unlock_volume,
            commands::open_disk_image,
            commands::open_full_disk_access_settings,
            commands::start_scan,
            commands::pause_scan,
            commands::resume_scan,
            commands::cancel_scan,
            commands::close_session,
            commands::save_session,
            commands::load_session,
            commands::get_entries,
            commands::get_entries_page,
            commands::query_viewport,
            commands::query_viewport_ids,
            commands::query_viewport_groups,
            commands::query_viewport_timeline,
            commands::get_view_summary,
            commands::set_checkpoint,
            commands::get_entry,
            commands::open_preview_window,
            commands::get_preview,
            commands::get_history,
            commands::get_extents,
            commands::read_hex,
            commands::describe_path,
            commands::check_destination,
            commands::start_recovery,
            commands::reveal_path,
            commands::open_external_url,
            commands::check_image_destination,
            commands::create_disk_image,
            commands::start_partition_scan,
            commands::add_recovered_partition,
            commands::remove_recovered_partition,
            commands::probe_raid_members,
            commands::assemble_virtual_array,
            commands::remove_virtual_device,
            commands::start_raw_search,
            commands::start_video_reassembly,
            commands::export_reassembled_video,
            commands::get_custom_rules,
            commands::save_custom_rules,
            commands::list_recent_sessions,
            commands::remove_recent_session,
            commands::get_recovered_ids,
            commands::list_jobs,
            commands::cancel_job,
            commands::start_duplicate_scan,
            commands::check_for_updates,
            commands::export_diagnostics,
            commands::mount_session,
            commands::unmount_session,
            commands::get_mount_status,
            commands::start_backup_diff,
            commands::export_health_report,
            commands::check_native_update,
            commands::install_native_update,
            commands::run_prescan_triage,
            commands::detect_raid_parameters,
            commands::get_entry_mapfile_health,
            commands::export_entry_domain_map,
            commands::retry_entry_bad_sectors,
            commands::diff_checkpoints,
            commands::find_perceptual_duplicates,
            commands::repair_photo_with_reference,
            commands::analyze_chk_files,
            commands::inspect_nested_image,
            commands::unlock_corestorage,
            commands::unlock_wd_bridge,
        ])
        .build(tauri::generate_context!())
        .expect("error while building BringItBack")
        .run(|app, event| match event {
            // Quitting (last window closed, Cmd+Q, or the OS ending the session): stop
            // scans, jobs, mounts and the helper, and give them a moment to leave their
            // databases, rescue maps and manifests consistent.
            tauri::RunEvent::ExitRequested { .. } => {
                if let Some(b) = app.try_state::<backend::Backend>() {
                    b.shutdown_and_wait(std::time::Duration::from_secs(3));
                }
            }
            tauri::RunEvent::Exit => {
                if let Some(b) = app.try_state::<backend::Backend>() {
                    b.shutdown();
                }
            }
            _ => {}
        });
}
