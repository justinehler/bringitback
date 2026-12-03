fn main() {
    // The Tauri build step (context generation, capabilities, icons) only applies to
    // the desktop shell; the engine bridge builds and tests without it.
    #[cfg(feature = "desktop")]
    tauri_build::build()
}
