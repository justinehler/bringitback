//! On-demand read-only privilege elevation for raw disk access.
//!
//! Instead of running the entire desktop app (including its webview) as root/Administrator,
//! BringItBack re-invokes its own executable with `--bib-helper --read-only` elevated once
//! per session when opening a raw block device fails with `PermissionDenied`.
//!
//! - **macOS**: uses `osascript` (`with administrator privileges`) to pop the native
//!   Touch ID / admin password dialog and launches the helper connected back over a
//!   user-private (`0700`) Unix domain socket authenticated with a 256-bit one-time token
//!   stored in a `0600` file (deleted immediately on read, never passed on the command line).
//! - **Linux**: launches the helper directly via `pkexec` over stdin/stdout pipes.
//! - **Windows**: launches the helper via UAC (`Start-Process -Verb RunAs`) connected back
//!   over a loopback TCP socket (`127.0.0.1`) authenticated with a 256-bit one-time token.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(any(target_os = "macos", windows))]
use std::time::{Duration, Instant};

use bib_engine::helper::{self, HelperClient, HelperPolicy};
use bib_engine::EngineError;
use bib_io::BlockDevice;

use crate::error::{BridgeError, BridgeResult};

/// Entry point checked at the very top of `main()` before Tauri or any GUI framework
/// initializes. Returns `true` if this invocation ran in helper mode and should exit now.
pub fn maybe_run_helper() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("--bib-helper") {
        return false;
    }
    let mut read_only = false;
    let mut connect_unix: Option<PathBuf> = None;
    let mut connect_tcp: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--read-only" => read_only = true,
            "--connect" => {
                i += 1;
                connect_unix = args.get(i).map(PathBuf::from);
            }
            "--connect-tcp" => {
                i += 1;
                connect_tcp = args.get(i).cloned();
            }
            "--token-file" => {
                i += 1;
                token_file = args.get(i).map(PathBuf::from);
            }
            _ => {}
        }
        i += 1;
    }

    if !read_only {
        eprintln!("bib-helper: refusing to run without --read-only");
        std::process::exit(2);
    }

    let policy = HelperPolicy {
        allow_regular_files: false,
    };

    let result = if let Some(sock) = connect_unix {
        #[cfg(unix)]
        {
            match token_file {
                Some(tf) => helper::connect_and_serve_unix(&sock, &tf, &policy),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "missing --token-file",
                )),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = sock;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix sockets are not supported on this platform",
            ))
        }
    } else if let Some(addr) = connect_tcp {
        match token_file {
            Some(tf) => helper::connect_and_serve_tcp(&addr, &tf, &policy),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "missing --token-file",
            )),
        }
    } else {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut r = stdin.lock();
        let mut w = stdout.lock();
        helper::serve(&mut r, &mut w, &policy)
    };

    if let Err(e) = result {
        eprintln!("bib-helper: {e}");
        std::process::exit(1);
    }
    true
}

/// Manages a single on-demand elevated read-only helper for the lifetime of the app.
#[derive(Default)]
pub struct HelperManager {
    client: Mutex<Option<Arc<HelperClient>>>,
}

impl HelperManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the active helper client if one has already been started and is still alive.
    pub fn active(&self) -> Option<Arc<HelperClient>> {
        self.client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .filter(|c| !c.is_dead())
            .cloned()
    }

    /// Opens a raw disk device through the elevated read-only helper, prompting for
    /// administrator credentials once per session if the helper is not running yet.
    pub fn open_device(&self, path: &Path) -> BridgeResult<Arc<dyn BlockDevice>> {
        let path_str = path.to_string_lossy().into_owned();
        let mut guard = self.client.lock().unwrap_or_else(|p| p.into_inner());

        if let Some(client) = guard.as_ref() {
            if client.is_dead() {
                *guard = None;
            } else {
                match client.open_device(&path_str) {
                    Ok(dev) => return Ok(Arc::new(dev)),
                    Err(e) if client.is_dead() || is_transport_failure(&e) => {
                        *guard = None;
                    }
                    Err(e) => return Err(classify_helper_open_error(e, &path_str)),
                }
            }
        }

        let client = Arc::new(spawn_elevated_helper()?);
        let dev = client
            .open_device(&path_str)
            .map_err(|e| classify_helper_open_error(e, &path_str))?;
        *guard = Some(client);
        Ok(Arc::new(dev))
    }

    /// Drops the cached helper connection (if any), asking the helper to exit cleanly.
    pub fn shutdown(&self) {
        if let Ok(mut g) = self.client.lock() {
            *g = None;
        }
    }
}

fn is_transport_failure(e: &EngineError) -> bool {
    match e {
        EngineError::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

fn classify_helper_open_error(e: EngineError, path: &str) -> BridgeError {
    match &e {
        EngineError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(target_os = "macos")]
            {
                let _ = path;
                return BridgeError::FullDiskAccess(
                    "macOS blocked access to this drive even with administrator permission. \
                     Enable Full Disk Access for BringItBack in System Settings and try again."
                        .into(),
                );
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                BridgeError::from(e)
            }
        }
        EngineError::Io(io) if io.kind() == std::io::ErrorKind::ResourceBusy => {
            BridgeError::Busy(format!(
                "“{path}” is currently busy because macOS/OS has one of its volumes mounted \
                 exclusively. Unmount its volumes (without ejecting) and try again."
            ))
        }
        _ => BridgeError::from(e),
    }
}

#[cfg(any(target_os = "macos", windows))]
fn random_hex_token() -> BridgeResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| BridgeError::Engine(format!("Couldn't generate helper session token: {e}")))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let token = random_hex_token()?;
    let dir = std::env::temp_dir().join(format!("bib-h-{}-{}", std::process::id(), &token[..12]));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(BridgeError::Io)?;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());

    let sock_path = dir.join("h.sock");
    let tok_path = dir.join("tok");

    let listener = UnixListener::bind(&sock_path).map_err(BridgeError::Io)?;
    listener.set_nonblocking(true).map_err(BridgeError::Io)?;

    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tok_path)
            .map_err(BridgeError::Io)?;
        f.write_all(token.as_bytes()).map_err(BridgeError::Io)?;
        f.flush().map_err(BridgeError::Io)?;
    }

    let shell_cmd = format!(
        "{} --bib-helper --read-only --connect {} --token-file {} </dev/null >/dev/null 2>&1 &",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(&sock_path.to_string_lossy()),
        shell_quote(&tok_path.to_string_lossy()),
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"BringItBack needs read-only access to scan raw drives.\"",
        applescript_escape(&shell_cmd),
    );

    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(BridgeError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            return Err(BridgeError::ElevationCancelled);
        }
        return Err(BridgeError::Engine(format!(
            "Couldn't start the read-only disk helper: {}",
            stderr.trim()
        )));
    }

    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).map_err(BridgeError::Io)?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let reader = stream.try_clone().map_err(BridgeError::Io)?;
                match helper::accept_authenticated(
                    reader,
                    stream.try_clone().map_err(BridgeError::Io)?,
                    &token,
                ) {
                    Ok(client) => {
                        let _ = stream.set_read_timeout(None);
                        let _ = stream.set_write_timeout(None);
                        return Ok(client);
                    }
                    Err(_) if Instant::now() < deadline => continue,
                    Err(e) => return Err(BridgeError::from(e)),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(BridgeError::Engine(
                        "Timed out waiting for the read-only disk helper to connect.".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(BridgeError::Io(e)),
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let exe_str = exe.to_string_lossy().into_owned();
    let mut cmd = std::process::Command::new("pkexec");
    cmd.arg(&exe_str).arg("--bib-helper").arg("--read-only");
    match HelperClient::spawn(cmd) {
        Ok(client) => Ok(client),
        Err(EngineError::Io(ref io))
            if matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Err(BridgeError::ElevationCancelled)
        }
        Err(e) => Err(BridgeError::Engine(format!(
            "Couldn't start the read-only disk helper via pkexec: {e}"
        ))),
    }
}

#[cfg(windows)]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::process::Command;

    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let token = random_hex_token()?;
    let dir = std::env::temp_dir().join(format!("bib-h-{}-{}", std::process::id(), &token[..12]));
    std::fs::create_dir_all(&dir).map_err(BridgeError::Io)?;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());

    let tok_path = dir.join("tok");
    {
        let mut f = std::fs::File::create(&tok_path).map_err(BridgeError::Io)?;
        f.write_all(token.as_bytes()).map_err(BridgeError::Io)?;
        f.flush().map_err(BridgeError::Io)?;
    }

    let listener = TcpListener::bind("127.0.0.1:0").map_err(BridgeError::Io)?;
    let addr = listener.local_addr().map_err(BridgeError::Io)?;
    listener.set_nonblocking(true).map_err(BridgeError::Io)?;

    // Quote arguments containing spaces for Windows Start-Process -ArgumentList.
    let ps_quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let win_arg = |s: &str| {
        let escaped = s.replace('"', "\\\"");
        ps_quote(&format!("\"{escaped}\""))
    };
    let script = format!(
        "Start-Process -Verb RunAs -WindowStyle Hidden -FilePath {} -ArgumentList @('--bib-helper','--read-only','--connect-tcp',{},'--token-file',{})",
        ps_quote(&exe.to_string_lossy()),
        win_arg(&addr.to_string()),
        win_arg(&tok_path.to_string_lossy()),
    );

    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(BridgeError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_ascii_lowercase().contains("canceled")
            || stderr.to_ascii_lowercase().contains("cancelled")
            || stderr.contains("1223")
        {
            return Err(BridgeError::ElevationCancelled);
        }
        return Err(BridgeError::Engine(format!(
            "Couldn't start the elevated disk helper: {}",
            stderr.trim()
        )));
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                stream.set_nonblocking(false).map_err(BridgeError::Io)?;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let reader = stream.try_clone().map_err(BridgeError::Io)?;
                let writer = stream.try_clone().map_err(BridgeError::Io)?;
                match helper::accept_authenticated(reader, writer, &token) {
                    Ok(client) => {
                        let _ = stream.set_read_timeout(None);
                        let _ = stream.set_write_timeout(None);
                        return Ok(client);
                    }
                    Err(_) if Instant::now() < deadline => continue,
                    Err(e) => return Err(BridgeError::from(e)),
                }
            }
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(BridgeError::Engine(
                        "Timed out waiting for the elevated disk helper to connect.".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(BridgeError::Io(e)),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    Err(BridgeError::Unsupported(
        "Automatic privilege elevation isn't available on this operating system.".into(),
    ))
}

/// Opens macOS System Settings directly to Privacy & Security → Full Disk Access.
pub fn open_full_disk_access_settings() -> BridgeResult<()> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
            .status()
            .map_err(BridgeError::Io)?;
        if !status.success() {
            return Err(BridgeError::Engine(
                "Couldn't open System Settings. Open Privacy & Security → Full Disk Access manually."
                    .into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(BridgeError::Unsupported(
            "Full Disk Access settings are only on macOS.".into(),
        ))
    }
}
