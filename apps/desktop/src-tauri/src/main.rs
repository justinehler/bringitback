// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

fn main() {
    if bringitback_desktop_lib::elevation::maybe_run_helper() {
        return;
    }
    bringitback_desktop_lib::run();
}
