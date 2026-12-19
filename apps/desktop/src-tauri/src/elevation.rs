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
//! - **Linux**: launches the helper directly via `pkexec` over stdin/stdout pipes (only
//!   the launching process holds them, so no handshake is needed).
//! - **Windows**: launches the helper via UAC (`Start-Process -Verb RunAs`) connected back
//!   over a loopback TCP socket (`127.0.0.1`) authenticated with a 256-bit one-time token.
//!
//! Reverse-connected helpers (macOS, Windows) authenticate both ways: the helper proves
//! it read the one-time token, then the app proves it launched the helper by revealing a
//! 256-bit secret kept only in this process's memory, whose SHA-256 commitment was passed
//! as `--app-commit`. The helper serves nothing until that commitment matches (compared
//! in constant time), so another local process that wins the race to the socket or reads
//! the token can't drive the elevated helper.
//!
//! On both macOS and Windows the app also refuses to reveal that secret until the
//! connecting peer proves it runs elevated: the helper creates a unique elevated-owned
//! proof directory (`--root-proof-dir`, directly inside root-owned sticky `/private/tmp`
//! on macOS, or Administrators-owned under `%ProgramData%` on Windows) containing
//! `helper.commit` = SHA-256 of a fresh nonce, and sends the nonce after the token. A
//! same-user process that stole the token can neither create an elevated-owned proof nor
//! invert the commitment, so it never sees `app_secret`. The helper removes the proof
//! once the app has answered.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::time::Duration;
#[cfg(any(target_os = "macos", windows))]
use std::time::Instant;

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
    let mut app_commit: Option<String> = None;
    let mut token_owner_uid: Option<u32> = None;
    let mut root_proof_dir: Option<PathBuf> = None;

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
            "--app-commit" => {
                i += 1;
                app_commit = args.get(i).cloned();
            }
            "--token-owner" => {
                i += 1;
                token_owner_uid = args.get(i).and_then(|u| u.parse().ok());
            }
            "--root-proof-dir" => {
                i += 1;
                root_proof_dir = args.get(i).map(PathBuf::from);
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

    // A reverse-connected helper must be told how to recognise the app that launched
    // it; without the commitment it refuses to connect at all.
    let reverse = connect_unix.is_some() || connect_tcp.is_some();
    let auth = match app_commit.as_deref().map(helper::parse_app_commit) {
        Some(Some(commit)) => Some(helper::HelperMutualAuth {
            app_commit: commit,
            token_owner_uid,
            root_proof_dir,
        }),
        Some(None) => {
            eprintln!("bib-helper: invalid --app-commit");
            std::process::exit(2);
        }
        None if reverse => {
            eprintln!("bib-helper: refusing to connect without --app-commit");
            std::process::exit(2);
        }
        None => None,
    };
    let missing =
        |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, what.to_string());

    let result = match (connect_unix, connect_tcp, token_file, auth.as_ref()) {
        (Some(sock), _, Some(tf), Some(auth)) => {
            #[cfg(unix)]
            {
                helper::connect_and_serve_unix_mutual(&sock, &tf, &policy, auth)
            }
            #[cfg(not(unix))]
            {
                let _ = (sock, tf, auth);
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix sockets are not supported on this platform",
                ))
            }
        }
        (None, Some(addr), Some(tf), Some(auth)) => {
            helper::connect_and_serve_tcp_mutual(&addr, &tf, &policy, auth)
        }
        (Some(_), _, None, _) | (None, Some(_), None, _) => Err(missing("missing --token-file")),
        (Some(_), _, _, None) | (None, Some(_), _, None) => Err(missing("missing --app-commit")),
        (None, None, _, _) => {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let mut r = stdin.lock();
            let mut w = stdout.lock();
            helper::serve(&mut r, &mut w, &policy)
        }
    };

    if let Err(e) = result {
        eprintln!("bib-helper: {e}");
        std::process::exit(1);
    }
    true
}

/// Manages a single on-demand elevated read-only helper for the lifetime of the app.
///
/// Two locks, never nested: `client` guards the cached connection and is only ever held
/// for a few instructions; `spawning` serializes elevation prompts. Starting the helper
/// blocks for as long as the Touch ID / pkexec / UAC prompt is open, so it runs with
/// only `spawning` held: [`HelperManager::active`] (device listing, diagnostics) and
/// [`HelperManager::shutdown`] never wait for a prompt.
#[derive(Default)]
pub struct HelperManager {
    client: Mutex<Option<Arc<HelperClient>>>,
    spawning: Mutex<()>,
    shut_down: AtomicBool,
}

impl HelperManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the active helper client if one has already been started and is still
    /// alive. Never blocks (a momentarily busy slot reads as "no helper").
    pub fn active(&self) -> Option<Arc<HelperClient>> {
        let guard = match self.client.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        guard.as_ref().filter(|c| !c.is_dead()).cloned()
    }

    /// The cached client if alive (a dead one is dropped).
    fn current(&self) -> Option<Arc<HelperClient>> {
        let mut guard = self.client.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|c| c.is_dead()) {
            *guard = None;
        }
        guard.clone()
    }

    /// Forgets `client` if it is still the cached one.
    fn forget(&self, client: &Arc<HelperClient>) {
        let mut guard = self.client.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, client)) {
            *guard = None;
        }
    }

    /// Opens `path` through `client`; `None` when the connection broke (start anew).
    fn open_with(
        &self,
        client: &Arc<HelperClient>,
        path: &str,
    ) -> Option<BridgeResult<Arc<dyn BlockDevice>>> {
        match client.open_device(path) {
            Ok(dev) => Some(Ok(Arc::new(dev))),
            Err(e) if client.is_dead() || is_transport_failure(&e) => {
                self.forget(client);
                None
            }
            Err(e) => Some(Err(classify_helper_open_error(e, path))),
        }
    }

    /// Opens a raw disk device through the elevated read-only helper, prompting for
    /// administrator credentials once per session if the helper is not running yet.
    pub fn open_device(&self, path: &Path) -> BridgeResult<Arc<dyn BlockDevice>> {
        let path_str = path.to_string_lossy().into_owned();
        if let Some(client) = self.current() {
            if let Some(result) = self.open_with(&client, &path_str) {
                return result;
            }
        }
        // One elevation prompt at a time; whoever waited here reuses the helper the
        // previous prompt started.
        let _spawning = self.spawning.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(client) = self.current() {
            if let Some(result) = self.open_with(&client, &path_str) {
                return result;
            }
        }
        if self.shut_down.load(Ordering::Acquire) {
            return Err(BridgeError::Unsupported(
                "BringItBack is shutting down.".into(),
            ));
        }
        let client = Arc::new(spawn_elevated_helper()?);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(BridgeError::Unsupported(
                "BringItBack is shutting down.".into(),
            ));
        }
        let opened = client
            .open_device(&path_str)
            .map(|dev| Arc::new(dev) as Arc<dyn BlockDevice>)
            .map_err(|e| classify_helper_open_error(e, &path_str));
        // Keep a live helper even when this device failed (busy, missing...), so the
        // next attempt doesn't prompt again.
        if !client.is_dead() {
            *self.client.lock().unwrap_or_else(|p| p.into_inner()) = Some(client);
        }
        opened
    }

    /// Drops the cached helper connection (if any), asking the helper to exit cleanly.
    /// Never waits for an elevation prompt: one still open is discarded when it ends.
    pub fn shutdown(&self) {
        self.shut_down.store(true, Ordering::Release);
        let taken = match self.client.try_lock() {
            Ok(mut g) => g.take(),
            Err(TryLockError::Poisoned(p)) => p.into_inner().take(),
            // Held for a few instructions at most: the flag above covers the race.
            Err(TryLockError::WouldBlock) => None,
        };
        drop(taken);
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
                BridgeError::FullDiskAccess(
                    "macOS blocked access to this drive even with administrator permission. \
                     Enable Full Disk Access for BringItBack in System Settings and try again."
                        .into(),
                )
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

/// A fresh in-memory app secret and its commitment as 64 hex digits (`--app-commit`).
#[cfg(any(target_os = "macos", windows))]
fn app_secret_and_commit() -> ([u8; helper::APP_SECRET_LEN], String) {
    let secret = helper::generate_app_secret();
    let commit = helper::app_commit_for(&secret);
    let mut hex = String::with_capacity(64);
    for b in commit {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    (secret, hex)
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
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let token = random_hex_token()?;
    let (app_secret, app_commit) = app_secret_and_commit();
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

    // The helper (running as root) only accepts a token file owned by this user, and
    // creates its root-owned proof directly inside root-owned sticky `/private/tmp` so
    // no same-user process can swap an intermediate parent directory with a symlink.
    let owner = std::fs::metadata(&tok_path).map_err(BridgeError::Io)?.uid();
    let proof_dir = PathBuf::from("/private/tmp").join(format!(
        "bib-rp-{}-{}",
        std::process::id(),
        &token[..16]
    ));
    let shell_cmd = format!(
        "{} --bib-helper --read-only --connect {} --token-file {} --token-owner {owner} \
         --app-commit {app_commit} --root-proof-dir {} </dev/null >/dev/null 2>&1 &",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(&sock_path.to_string_lossy()),
        shell_quote(&tok_path.to_string_lossy()),
        shell_quote(&proof_dir.to_string_lossy()),
    );
    let root_proof = helper::RootProof {
        dir: proof_dir,
        require_root_owner: true,
    };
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
                match helper::accept_authenticated_mutual_with_proof(
                    reader,
                    stream.try_clone().map_err(BridgeError::Io)?,
                    &token,
                    &app_secret,
                    &root_proof,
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

/// How long the pkexec authentication dialog may stay open before giving up.
#[cfg(target_os = "linux")]
const PKEXEC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(target_os = "linux")]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let mut child = Command::new("pkexec")
        .arg(&exe)
        .arg("--bib-helper")
        .arg("--read-only")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BridgeError::Unsupported(
                    "pkexec (polkit) isn't installed, so BringItBack can't ask for read-only \
                     disk access. Install polkit, or open a disk image instead."
                        .into(),
                )
            } else {
                BridgeError::Io(e)
            }
        })?;
    let (Some(stdin), Some(stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BridgeError::Engine(
            "The disk helper's pipes are unavailable.".into(),
        ));
    };
    // pkexec explains refusals on stderr ("Not authorized", "No authentication agent
    // found"); keep the start of it and drain the rest so the helper never blocks.
    let stderr_reader = std::thread::spawn(move || {
        let mut head = Vec::new();
        let _ = (&mut stderr).take(8 << 10).read_to_end(&mut head);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        String::from_utf8_lossy(&head).into_owned()
    });
    // The handshake blocks until the user answers the dialog: run it on its own thread
    // so it can time out.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(HelperClient::new(stdout, stdin));
    });
    let reap = |mut child: std::process::Child| {
        // Never block on a process we may not be allowed to kill (it runs as root once
        // authorized); it exits when its pipes close.
        let _ = std::thread::Builder::new()
            .name("bib-helper-reap".into())
            .spawn(move || {
                let _ = child.wait();
            });
    };
    match rx.recv_timeout(PKEXEC_HANDSHAKE_TIMEOUT) {
        Ok(Ok(client)) => {
            reap(child);
            Ok(client)
        }
        Ok(Err(e)) => {
            // pkexec exits right after a refusal; give it a moment to report why.
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => break None,
                }
            };
            let stderr_text = if status.is_some() {
                stderr_reader.join().unwrap_or_default()
            } else {
                let _ = child.kill();
                String::new()
            };
            reap(child);
            Err(classify_pkexec_failure(
                status.and_then(|s| s.code()),
                &stderr_text,
                &e.to_string(),
            ))
        }
        Err(_) => {
            let _ = child.kill();
            reap(child);
            Err(BridgeError::Engine(
                "Timed out waiting for administrator authorization. Try again and answer \
                 the authentication dialog."
                    .into(),
            ))
        }
    }
}

/// Turns a failed pkexec launch into a clear error: a dismissed dialog (exit 126) is a
/// cancellation; "not authorized" (exit 127) is either a missing polkit authentication
/// agent (nothing could ask for the password) or a refusal by policy.
#[cfg(any(target_os = "linux", test))]
fn classify_pkexec_failure(code: Option<i32>, stderr: &str, handshake: &str) -> BridgeError {
    let low = stderr.to_ascii_lowercase();
    match code {
        Some(126) => BridgeError::ElevationCancelled,
        _ if low.contains("no authentication agent") => BridgeError::Unsupported(
            "No polkit authentication agent is running, so BringItBack can't ask for your \
             password. Log in to a desktop session with a polkit agent, or run the `bib` \
             command-line tool with sudo."
                .into(),
        ),
        Some(127) | None if low.contains("not authorized") => BridgeError::Engine(
            "You aren't authorized to read raw drives (polkit refused). Ask an administrator, \
             or open a disk image instead."
                .into(),
        ),
        Some(127) => BridgeError::Engine(format!(
            "pkexec couldn't start the read-only disk helper: {}",
            first_line(stderr).unwrap_or("authorization failed")
        )),
        _ => BridgeError::Engine(format!(
            "Couldn't start the read-only disk helper via pkexec: {}",
            first_line(stderr).unwrap_or(handshake)
        )),
    }
}

#[cfg(any(target_os = "linux", test))]
fn first_line(s: &str) -> Option<&str> {
    s.lines().map(str::trim).find(|l| !l.is_empty())
}

#[cfg(windows)]
fn windows_system32_exe(rel: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(rel)
}

/// Parses the user SID (`S-1-...`) from `whoami.exe /user /fo csv /nh` output.
#[cfg(any(windows, test))]
fn parse_whoami_user_sid(csv: &str) -> Option<String> {
    let line = csv.lines().map(str::trim).find(|l| !l.is_empty())?;
    // Format: "DOMAIN\User","S-1-5-21-..."
    let (_, rest) = line.rsplit_once(',')?;
    let sid = rest.trim().trim_matches('"').trim();
    if sid.starts_with("S-1-")
        && sid.len() >= 6
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        Some(sid.to_string())
    } else {
        None
    }
}

#[cfg(windows)]
fn spawn_elevated_helper() -> BridgeResult<HelperClient> {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::process::Command;

    let exe = std::env::current_exe().map_err(BridgeError::Io)?;
    let token = random_hex_token()?;
    let (app_secret, app_commit) = app_secret_and_commit();
    let dir = std::env::temp_dir().join(format!("bib-h-{}-{}", std::process::id(), &token[..12]));
    std::fs::create_dir(&dir).map_err(BridgeError::Io)?;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());

    // Harden the session directory ACL before creating the token file so the token
    // inherits SYSTEM + Administrators + current-user Full Control only.
    let whoami = windows_system32_exe("whoami.exe");
    let whoami_out = Command::new(&whoami)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(BridgeError::Io)?;
    let user_sid = if whoami_out.status.success() {
        parse_whoami_user_sid(&String::from_utf8_lossy(&whoami_out.stdout))
    } else {
        None
    }
    .ok_or_else(|| {
        BridgeError::Engine(
            "Couldn't determine the current Windows user SID to secure the helper token.".into(),
        )
    })?;
    let icacls = windows_system32_exe("icacls.exe");
    let user_grant = format!("*{user_sid}:(OI)(CI)F");
    let acl_out = Command::new(&icacls)
        .arg(&dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &user_grant,
            "/L",
        ])
        .output()
        .map_err(BridgeError::Io)?;
    if !acl_out.status.success() {
        return Err(BridgeError::Engine(format!(
            "Couldn't secure helper session directory permissions: {}",
            String::from_utf8_lossy(&acl_out.stderr).trim()
        )));
    }

    let tok_path = dir.join("tok");
    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tok_path)
            .map_err(BridgeError::Io)?;
        f.write_all(token.as_bytes()).map_err(BridgeError::Io)?;
        f.flush().map_err(BridgeError::Io)?;
    }

    // Elevated-owned proof directory: placed under %ProgramData% when available (where
    // standard users lack DELETE_CHILD on admin-owned directories), falling back to %TEMP%.
    let proof_parent = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let proof_dir = proof_parent.join(format!("bib-rp-{}-{}", std::process::id(), &token[..16]));
    let root_proof = helper::RootProof {
        dir: proof_dir.clone(),
        require_root_owner: true,
    };

    let listener = TcpListener::bind("127.0.0.1:0").map_err(BridgeError::Io)?;
    let addr = listener.local_addr().map_err(BridgeError::Io)?;
    listener.set_nonblocking(true).map_err(BridgeError::Io)?;

    // Quote arguments containing spaces for Windows Start-Process -ArgumentList.
    let win_arg = |s: &str| {
        let escaped = s.replace('"', "\\\"");
        ps_quote(&format!("\"{escaped}\""))
    };
    let script = format!(
        "Start-Process -Verb RunAs -WindowStyle Hidden -FilePath {} -ArgumentList @('--bib-helper','--read-only','--connect-tcp',{},'--token-file',{},'--app-commit',{},'--root-proof-dir',{})",
        ps_quote(&exe.to_string_lossy()),
        win_arg(&addr.to_string()),
        win_arg(&tok_path.to_string_lossy()),
        win_arg(&app_commit),
        win_arg(&proof_dir.to_string_lossy()),
    );

    let ps = windows_system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(&ps)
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
                match helper::accept_authenticated_mutual_with_proof(
                    reader,
                    writer,
                    &token,
                    &app_secret,
                    &root_proof,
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

/// A PowerShell single-quoted string literal. PowerShell treats the typographic single
/// quotes U+2018..U+201B like `'`, so each of them is doubled too (a path holding one
/// would otherwise end the literal and inject the rest as script).
#[cfg(any(windows, test))]
fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whoami_csv_sid_parser_accepts_valid_sids_and_rejects_junk() {
        assert_eq!(
            parse_whoami_user_sid(
                "\"DESKTOP-ABC\\Justin Ehler\",\"S-1-5-21-123456-789012-345678-1001\"\r\n"
            ),
            Some("S-1-5-21-123456-789012-345678-1001".to_string())
        );
        assert_eq!(parse_whoami_user_sid(""), None);
        assert_eq!(parse_whoami_user_sid("\"user\",\"not-a-sid\""), None);
        assert_eq!(parse_whoami_user_sid("\"user\",\"S-1-5-21;calc\""), None);
    }

    #[test]
    fn powershell_quotes_escape_typographic_single_quotes() {
        assert_eq!(
            ps_quote(r"C:\Program Files\bib.exe"),
            r"'C:\Program Files\bib.exe'"
        );
        assert_eq!(ps_quote("it's"), "'it''s'");
        for q in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            let quoted = ps_quote(&format!("a{q}; calc; {q}b"));
            assert_eq!(quoted, format!("'a{q}{q}; calc; {q}{q}b'"));
        }
    }

    #[test]
    fn pkexec_failures_are_told_apart() {
        assert!(matches!(
            classify_pkexec_failure(Some(126), "", "eof"),
            BridgeError::ElevationCancelled
        ));
        assert!(matches!(
            classify_pkexec_failure(
                Some(127),
                "Error executing command as another user: No authentication agent found.",
                "eof"
            ),
            BridgeError::Unsupported(_)
        ));
        assert!(matches!(
            classify_pkexec_failure(
                Some(127),
                "Error executing command as another user: Not authorized",
                "eof"
            ),
            BridgeError::Engine(m) if m.contains("aren't authorized")
        ));
        assert!(matches!(
            classify_pkexec_failure(Some(1), "", "unexpected end of file"),
            BridgeError::Engine(m) if m.contains("unexpected end of file")
        ));
    }

    #[test]
    fn active_and_shutdown_never_block_on_a_busy_slot() {
        let m = HelperManager::new();
        assert!(m.active().is_none());
        let held = m.client.lock().unwrap();
        // Another thread holding the slot (or an open prompt) never blocks these.
        assert!(m.active().is_none());
        m.shutdown();
        drop(held);
        assert!(m.shut_down.load(Ordering::Acquire));
        // An open elevation prompt (the spawning lock) doesn't block them either.
        let _prompt = m.spawning.lock().unwrap();
        assert!(m.active().is_none());
        m.shutdown();
    }
}
