//! Virtual read-only mount: a loopback NFSv3 + MOUNTv3 server (macOS/Linux) and a
//! loopback read-only WebDAV server (Windows, and available everywhere via
//! [`MountServer::start_webdav`]) over a scan session.
//!
//! [`MountServer::start`] serves the files and folders of a [`RecoveryContext`] over
//! ONC RPC on `127.0.0.1` on macOS and Linux (an ephemeral TCP port by default), or over
//! HTTP/1.1 + RFC 4918 WebDAV on Windows (via [`crate::webdav::WebDavServer`]), so the
//! operating system's own client can mount the scan as an ordinary read-only folder or
//! drive letter with no kernel driver, macFUSE, FUSE-T, or Dokan/WinFsp needed.
//!
//! * **Loopback only.** The listener refuses to bind anything but a loopback address
//!   and drops connections from any other peer. On Linux, with an
//!   [owner](MountOptions::owner) restriction, connections must also come from a
//!   reserved (privileged) source port by default, as the kernel NFS client's do, so an
//!   unprivileged local process cannot forge an `AUTH_SYS` credential (see
//!   [`MountOptions::require_reserved_port`]). On macOS, `require_reserved_port`
//!   defaults to `false` so unprivileged `/sbin/mount_nfs` works without root; that
//!   assumes a single-user trust model unless `require_reserved_port` is enabled with a
//!   privileged `mount_nfs -o resvport`.
//! * **Read-only.** Only the read subset of NFSv3 is implemented (`NULL`, `GETATTR`,
//!   `LOOKUP`, `ACCESS`, `READ`, `READDIR`, `READDIRPLUS`, `FSSTAT`, `FSINFO`,
//!   `PATHCONF`); every procedure that would change something answers `NFS3ERR_ROFS`.
//!   MOUNTv3 offers `NULL`, `MNT`, `DUMP`, `UMNT`, `UMNTALL` and `EXPORT`. Both programs
//!   share one port, so no portmapper is needed (`port=` and `mountport=` are equal).
//! * **Unforgeable handles.** A file handle is 16 bytes: the big-endian session entry id
//!   (`0` is the virtual root holding the session's top-level entries) followed by a
//!   64-bit MAC keyed with a random per-server secret. Every call verifies it, so
//!   handles cannot be guessed or carried over from another server instance.
//! * **Content on demand.** Reads go straight to the source through the mounted
//!   filesystem driver or, for carved hits, the raw target, exactly as previews do,
//!   without holding the server's session lock during the disk I/O. Nothing is cached
//!   on disk.
//! * **Bounded.** Records, fragments, directory replies and idle or stalled
//!   connections are all capped, so a misbehaving client cannot exhaust memory or keep
//!   every connection slot.
//! * **Safe names.** Names from disk metadata are made valid NFS names (no `/` or NUL,
//!   never `.` or `..`, at most 255 bytes) and colliding siblings (a live file and its
//!   deleted versions, carved hits) get deterministic ` (n)` suffixes. A scan whose
//!   only top-level entry is the volume root folder `/` is served flattened: its
//!   children appear directly at the mount root.
//! * Symbolic links and special files are not exposed (as in exports).
//! * Served via loopback NFSv3 on macOS and Linux, and via loopback read-only WebDAV on
//!   Windows (`net use` + Windows WebClient).
//!
//! [`MountHandle::shutdown`] (or dropping the handle) stops the server; unmount first
//! with [`unmount`] so the client does not wait for a server that is gone.

use std::collections::{HashMap, VecDeque};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::AtomicBool;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::thread::JoinHandle;
use std::time::Duration;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::Instant;

use bib_fs::EntryKind;

use crate::error::{EngineError, Result};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::preview::ContentReader;
use crate::preview::RecoveryContext;
use crate::session::{ContentLocation, SessionEntry, SessionFilter};
use crate::webdav::{WebDavOptions, WebDavServer};

/// ONC RPC program number of NFS.
pub const NFS_PROGRAM: u32 = 100_003;
/// ONC RPC program number of MOUNT.
pub const MOUNT_PROGRAM: u32 = 100_005;

/// Largest RPC record accepted from a client (a WRITE of `wtmax` plus headers).
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_RECORD: usize = 2 << 20;
/// Largest READ served in one call.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const RTMAX: u32 = 1 << 20;
/// Preferred READ size.
const RTPREF: u32 = 64 << 10;
/// Advertised WRITE limits (every write is refused anyway).
#[cfg(any(target_os = "macos", target_os = "linux"))]
const WTMAX: u32 = 64 << 10;
/// Cached directory listings are dropped past this many entries in total.
const MAX_CACHED_ENTRIES: usize = 2_000_000;
/// Entries listed per directory at most.
const MAX_DIR_ENTRIES: usize = 2_000_000;
/// How often blocked threads look at the stop flag.
const POLL: Duration = Duration::from_millis(100);
/// A record that stops arriving midway is dropped after this long.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// An idle connection (no call at all) is closed after this long; the kernel client
/// reconnects transparently.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Writing one reply may block at most this long.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Consecutive empty non-final fragments tolerated in one record.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_EMPTY_FRAGMENTS: u32 = 16;
/// Largest READDIR / READDIRPLUS reply built, whatever the client asks for.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_DIR_REPLY: u32 = 1 << 20;
/// Bytes of a file handle: entry id + MAC.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const FH_LEN: usize = 16;
/// Content locations of recently read files kept resolved (per server).
const LOC_CACHE: usize = 64;
/// ` (n)` suffixes tried for a colliding name before falling back to the entry id.
const MAX_SUFFIX_TRIES: u64 = 4096;
/// Longest name served (bytes).
const NAME_MAX: usize = 255;

// NFSv3 status codes (RFC 1813).
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3_OK: u32 = 0;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_NOENT: u32 = 2;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_IO: u32 = 5;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_ACCES: u32 = 13;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_NOTDIR: u32 = 20;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_ISDIR: u32 = 21;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_INVAL: u32 = 22;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_ROFS: u32 = 30;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_NAMETOOLONG: u32 = 63;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_STALE: u32 = 70;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_BADHANDLE: u32 = 10001;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_BAD_COOKIE: u32 = 10003;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_TOOSMALL: u32 = 10005;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const NFS3ERR_SERVERFAULT: u32 = 10006;

// MOUNTv3 status codes.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MNT3_OK: u32 = 0;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MNT3ERR_NOENT: u32 = 2;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MNT3ERR_ACCES: u32 = 13;

// ACCESS bits.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const ACCESS3_READ: u32 = 0x0001;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const ACCESS3_LOOKUP: u32 = 0x0002;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const ACCESS3_EXECUTE: u32 = 0x0020;

/// Options of [`MountServer::start`].
#[derive(Debug, Clone)]
pub struct MountOptions {
    /// Address to listen on. Must be a loopback address; the default is
    /// `127.0.0.1:0` (an ephemeral port).
    pub bind: SocketAddr,
    /// Path of the single export (the default is `/`). Any other path is a secret
    /// capability (see [`random_export_path`]):
    /// only that exact path mounts, `/` and other guesses are refused with
    /// `MNT3ERR_ACCES`, and `EXPORT` lists nothing so the path is never advertised.
    pub export_path: String,
    /// Owner reported for every file and folder, and the only non-root user allowed
    /// to read them (`(uid, gid)`). `None`: everything is world-readable and reported
    /// as owned by the calling user.
    pub owner: Option<(u32, u32)>,
    /// Concurrent client connections served at most.
    pub max_connections: usize,
    /// With an [`owner`](Self::owner) restriction, refuse connections whose source
    /// port is not reserved (below 1024) on Unix. On Linux, `mount -t nfs` runs as root
    /// and binds a reserved port (`resvport`), so an unprivileged local process cannot
    /// impersonate another user with a forged `AUTH_SYS` credential. On macOS,
    /// unprivileged `/sbin/mount_nfs` cannot bind ports below 1024 (`EPERM`), so this
    /// defaults to `true` on Linux and `false` on macOS. Because `AUTH_SYS` UIDs are
    /// self-asserted over loopback without a reserved port, `owner` on macOS assumes a
    /// single-user trust model and does not isolate against other local users on a
    /// shared host unless this option is set to `true` with privileged
    /// `mount_nfs -o resvport`.
    pub require_reserved_port: bool,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            export_path: "/".into(),
            owner: None,
            max_connections: 32,
            // Linux `mount -t nfs` runs as root and binds a reserved source port (< 1024).
            // On macOS, `/sbin/mount_nfs` runs unprivileged and the kernel denies `resvport`
            // with EPERM to non-root callers, so only Linux enables this by default.
            require_reserved_port: cfg!(target_os = "linux"),
        }
    }
}

/// Counters of a running server.
#[derive(Debug, Default)]
pub struct MountStats {
    /// RPC calls answered.
    pub calls: std::sync::atomic::AtomicU64,
    /// File bytes served by READ.
    pub bytes_read: std::sync::atomic::AtomicU64,
    /// Calls refused because they would modify the filesystem.
    pub rofs_refusals: std::sync::atomic::AtomicU64,
}

/// Entry point of the loopback virtual read-only mount server (NFSv3 on macOS/Linux,
/// WebDAV on Windows, or WebDAV on any platform via [`MountServer::start_webdav`]).
#[derive(Debug)]
pub struct MountServer;

#[derive(Debug)]
enum HandleBackend {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Nfs {
        stop: Arc<AtomicBool>,
        stats: Arc<MountStats>,
        acceptor: Option<JoinHandle<()>>,
    },
    WebDav {
        server: WebDavServer,
        mounted_drive: Mutex<Option<String>>,
    },
}

/// A running server: stop it with [`MountHandle::shutdown`] (or by dropping it).
#[derive(Debug)]
pub struct MountHandle {
    addr: SocketAddr,
    export_path: String,
    backend: HandleBackend,
}

impl MountHandle {
    /// Wraps a running [`WebDavServer`] as a [`MountHandle`].
    pub fn from_webdav(server: WebDavServer) -> Self {
        let addr = server.local_addr();
        let export_path = server.mount_path().to_string();
        Self {
            addr,
            export_path,
            backend: HandleBackend::WebDav {
                server,
                mounted_drive: Mutex::new(None),
            },
        }
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The TCP port (both `port=` and `mountport=` for NFS, or HTTP port for WebDAV).
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The export path to mount (`127.0.0.1:<export>` for NFS, or `/bib-<token>` for
    /// WebDAV).
    pub fn export_path(&self) -> &str {
        &self.export_path
    }

    /// The root WebDAV URL (`http://127.0.0.1:<port>/bib-<token>/`) when backed by the
    /// WebDAV server, or `None` for the NFSv3 server.
    pub fn url(&self) -> Option<String> {
        match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { .. } => None,
            HandleBackend::WebDav { server, .. } => Some(server.url()),
        }
    }

    /// The Windows drive letter currently mapped to this handle (e.g. `"Z:"`), if any.
    pub fn mounted_drive(&self) -> Option<String> {
        match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { .. } => None,
            HandleBackend::WebDav { mounted_drive, .. } => lock(mounted_drive).clone(),
        }
    }

    /// The flag that stops the server when set.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { stop, .. } => Arc::clone(stop),
            HandleBackend::WebDav { server, .. } => server.stop_flag(),
        }
    }

    /// Live counters.
    pub fn stats(&self) -> &MountStats {
        match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { stats, .. } => stats,
            HandleBackend::WebDav { server, .. } => server.stats(),
        }
    }

    /// `true` once the server has stopped.
    pub fn is_stopped(&self) -> bool {
        match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { stop, acceptor, .. } => {
                stop.load(Ordering::Relaxed) || acceptor.as_ref().is_none_or(|t| t.is_finished())
            }
            HandleBackend::WebDav { server, .. } => server.is_stopped(),
        }
    }

    /// The command (program and arguments) that mounts this server at `mountpoint` on
    /// the current platform.
    pub fn mount_command(&self, mountpoint: &Path) -> Result<Vec<String>> {
        mount_command(self.addr, &self.export_path, mountpoint)
    }

    /// Mounts this server at `mountpoint` on the current platform (folder on macOS/Linux;
    /// drive letter or auto-assigned `*` via `net use` on Windows).
    pub fn mount(&self, mountpoint: &Path) -> Result<()> {
        mount(self, mountpoint)
    }

    /// On Windows, maps this WebDAV server to a drive letter (`Some("Z:")` or `None` to
    /// auto-assign via `net use * ... /persistent:no`) and returns the assigned drive
    /// letter (e.g. `"Z:"`). Automatically unmounted on [`Self::unmount`] or [`Drop`].
    pub fn mount_drive(&self, drive: Option<&str>) -> Result<String> {
        #[cfg(windows)]
        {
            let target_drive = match drive {
                Some(d) => normalize_windows_drive(d).ok_or_else(|| {
                    EngineError::InvalidArgument(format!(
                        "invalid Windows drive specification: {d}"
                    ))
                })?,
                None => "*".to_string(),
            };
            let live_url = self
                .url()
                .unwrap_or_else(|| format!("http://{}{}/", self.addr, self.export_path));
            let net_url = live_url.trim_end_matches('/');
            let out = run_windows_net(&["use", &target_drive, net_url, "/persistent:no"])?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(EngineError::Io(std::io::Error::other(
                    format_webclient_error(&live_url, &stderr, &stdout),
                )));
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let assigned =
                parse_net_use_drive(&stdout, &target_drive).unwrap_or_else(|| target_drive.clone());
            let HandleBackend::WebDav { mounted_drive, .. } = &self.backend;
            *lock(mounted_drive) = Some(assigned.clone());
            Ok(assigned)
        }
        #[cfg(not(windows))]
        {
            let _ = drive;
            Err(EngineError::Unsupported(
                "drive-letter WebDAV mounting is only supported on Windows".into(),
            ))
        }
    }

    /// Unmounts any Windows drive letter mapped through [`Self::mount_drive`] or
    /// [`Self::mount`]. No-op if no drive letter is mapped.
    pub fn unmount(&self) -> Result<()> {
        let drive = match &self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { .. } => None,
            HandleBackend::WebDav { mounted_drive, .. } => lock(mounted_drive).take(),
        };
        if let Some(d) = drive {
            #[cfg(windows)]
            {
                let out = run_windows_net(&["use", &d, "/delete", "/y"])?;
                if !out.status.success() {
                    return Err(EngineError::Io(std::io::Error::other(format!(
                        "net use {d} /delete /y failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))));
                }
            }
            #[cfg(not(windows))]
            {
                let _ = d;
            }
        }
        Ok(())
    }

    /// Stops accepting connections, unmounts any mapped Windows drive, closes open
    /// connections, and waits for every server thread to finish.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    /// Blocks until the server stops (another thread set the stop flag).
    pub fn wait(mut self) {
        match &mut self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { acceptor, .. } => {
                if let Some(t) = acceptor.take() {
                    let _ = t.join();
                }
            }
            HandleBackend::WebDav { server, .. } => {
                while !server.is_stopped() {
                    std::thread::sleep(POLL);
                }
            }
        }
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        let _ = self.unmount();
        match &mut self.backend {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            HandleBackend::Nfs { stop, acceptor, .. } => {
                stop.store(true, Ordering::Relaxed);
                if let Some(t) = acceptor.take() {
                    let _ = t.join();
                }
            }
            HandleBackend::WebDav { server, .. } => {
                server.stop();
            }
        }
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

impl MountServer {
    /// Starts a loopback read-only WebDAV server for `ctx` on any platform.
    ///
    /// If `opts.export_path` is `"/"` or empty, a fresh unguessable `/bib-<token>` prefix
    /// is generated automatically.
    pub fn start_webdav(ctx: RecoveryContext, opts: MountOptions) -> Result<WebDavServer> {
        let norm = normalize_export(&opts.export_path);
        let mount_path = if norm == "/" {
            random_export_path()
        } else {
            norm
        };
        WebDavServer::start_with_options(
            ctx,
            WebDavOptions {
                bind: opts.bind,
                mount_path,
                max_connections: opts.max_connections,
            },
        )
    }

    /// Starts serving `ctx` read-only on a loopback TCP port. See the
    /// [module documentation](self). Uses loopback NFSv3 on macOS and Linux, and loopback
    /// read-only WebDAV on Windows.
    pub fn start(ctx: RecoveryContext, opts: MountOptions) -> Result<MountHandle> {
        #[cfg(windows)]
        {
            let server = Self::start_webdav(ctx, opts)?;
            Ok(MountHandle::from_webdav(server))
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if !opts.bind.ip().is_loopback() {
                return Err(EngineError::InvalidArgument(format!(
                    "the mount server only listens on loopback addresses, not {}",
                    opts.bind.ip()
                )));
            }
            let export_path = normalize_export(&opts.export_path);
            let default_time = ctx
                .session()
                .scan_meta()?
                .map(|m| m.started_at)
                .unwrap_or(0);
            let total_entries = ctx.session().get_stats()?.total_entries;
            let target_bytes = ctx.target().spec.len_bytes;
            let reader = ctx.content_reader();
            let backend = Backend::new(ctx)?;
            let listener = TcpListener::bind(opts.bind)?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let stop = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(MountStats::default());
            let fsid = {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(backend.ctx.source().origin().display().as_bytes());
                h.update(addr.port().to_be_bytes());
                let d = h.finalize();
                let mut b = [0u8; 8];
                b.copy_from_slice(d.get(..8).unwrap_or(&[0u8; 8]));
                u64::from_be_bytes(b)
            };
            let started = crate::util::now_ms();
            let shared = Arc::new(Shared {
                backend: Mutex::new(backend),
                reader,
                locs: Mutex::new(LocCache::default()),
                secret: crate::util::random_bytes::<32>(),
                export_path: export_path.clone(),
                owner: opts.owner,
                require_reserved_port: opts.require_reserved_port && opts.owner.is_some(),
                fsid,
                default_time,
                total_entries,
                target_bytes,
                verifier: u64::try_from(started).unwrap_or(1).max(1).to_be_bytes(),
                stats: Arc::clone(&stats),
            });
            let stop_t = Arc::clone(&stop);
            let max_conn = opts.max_connections.max(1);
            let acceptor = std::thread::Builder::new()
                .name("bib-nfs-accept".into())
                .spawn(move || accept_loop(listener, shared, stop_t, max_conn))?;
            Ok(MountHandle {
                addr,
                export_path,
                backend: HandleBackend::Nfs {
                    stop,
                    stats,
                    acceptor: Some(acceptor),
                },
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (ctx, opts);
            Err(EngineError::Unsupported(
                "the read-only mount is available on macOS, Linux, and Windows only".into(),
            ))
        }
    }
}

/// The session id of the volume root folder when it is the scan's only top-level
/// entry (named `/` or empty): its children are then served at the mount root.
pub(crate) fn root_alias(ctx: &RecoveryContext) -> Result<Option<u64>> {
    let page = ctx.session().query_entries(&SessionFilter {
        roots_only: true,
        limit: 2,
        ..SessionFilter::default()
    })?;
    if page.total != 1 {
        return Ok(None);
    }
    Ok(page
        .entries
        .first()
        .filter(|e| e.kind == EntryKind::Directory)
        .filter(|e| e.name.is_empty() || e.name.chars().all(|c| c == '/'))
        .and_then(|e| u64::try_from(e.id).ok())
        .filter(|&id| id > 0))
}

/// A fresh unguessable export path (`/bib-<32 hex digits>`) for
/// [`MountOptions::export_path`], so only the process that started the server (and
/// hands the path to `mount`) can mount it.
pub fn random_export_path() -> String {
    format!(
        "/bib-{}",
        bib_io::bytes::to_hex(&crate::util::random_bytes::<16>())
    )
}

pub(crate) fn normalize_export(p: &str) -> String {
    let t = p.trim().trim_end_matches('/');
    if t.is_empty() {
        "/".into()
    } else if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{t}")
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Normalizes a Windows drive letter (`"Z:"`, `"z:\\"`, `"Z"`) or wildcard (`"*"`).
fn normalize_windows_drive(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    if trimmed == "*" {
        return Some("*".into());
    }
    let bytes = trimmed.as_bytes();
    let letter = match bytes {
        [c] if c.is_ascii_alphabetic() => *c,
        [c, b':'] if c.is_ascii_alphabetic() => *c,
        _ => return None,
    };
    Some(format!("{}:", char::from(letter.to_ascii_uppercase())))
}

/// Builds the Windows `net use` command for a loopback WebDAV server.
fn windows_mount_command(addr: SocketAddr, export: &str, mountpoint: &Path) -> Vec<String> {
    let mp = mountpoint.to_string_lossy();
    let drive = normalize_windows_drive(&mp).unwrap_or_else(|| "*".into());
    let url = format!("http://{}{}", addr, normalize_export(export));
    vec![
        "net".into(),
        "use".into(),
        drive,
        url,
        "/persistent:no".into(),
    ]
}

#[cfg(any(windows, test))]
/// Parses the assigned Windows drive letter (e.g. `"Z:"`) from `net use * ...` output.
fn parse_net_use_drive(stdout: &str, requested: &str) -> Option<String> {
    if requested != "*" {
        if let Some(d) = normalize_windows_drive(requested) {
            return Some(d);
        }
    }
    for tok in stdout.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':');
        let bytes = cleaned.as_bytes();
        if let [c, b':'] = bytes {
            if c.is_ascii_alphabetic() {
                return Some(format!("{}:", char::from(c.to_ascii_uppercase())));
            }
        }
    }
    None
}

#[cfg(any(windows, test))]
/// Formats a helpful error when Windows `net use` fails (commonly because the built-in
/// `WebClient` service is stopped — `System error 67`), always including the live local
/// WebDAV URL so the user can open it directly or retry after starting `WebClient`.
fn format_webclient_error(url: &str, stderr: &str, stdout: &str) -> String {
    let details = [stderr.trim(), stdout.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let err67_hint = if details.contains("67") {
        " (System error 67 usually means the Windows WebClient service is stopped)"
    } else {
        ""
    };
    if details.is_empty() {
        format!(
            "could not map a Windows drive letter via `net use`{err67_hint}. \
             Ensure the Windows WebClient service is running (`net start WebClient` as \
             Administrator), or open the live local WebDAV server directly at {url}"
        )
    } else {
        format!(
            "could not map a Windows drive letter via `net use`{err67_hint}: {details}. \
             Ensure the Windows WebClient service is running (`net start WebClient` as \
             Administrator), or open the live local WebDAV server directly at {url}"
        )
    }
}

#[cfg(windows)]
fn run_windows_net(args: &[&str]) -> Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("net")
        .args(args)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(out)
}

/// The mount command for the current platform (program first).
pub fn mount_command(addr: SocketAddr, export: &str, mountpoint: &Path) -> Result<Vec<String>> {
    let port = addr.port();
    let remote = format!("{}:{}", addr.ip(), normalize_export(export));
    let mp = mountpoint.to_string_lossy().into_owned();
    if cfg!(target_os = "macos") {
        Ok(vec![
            "/sbin/mount_nfs".into(),
            "-o".into(),
            format!(
                "rdonly,nolocks,vers=3,tcp,soft,intr,timeo=10,retrans=3,\
                 rsize={RTPREF},port={port},mountport={port}"
            ),
            remote,
            mp,
        ])
    } else if cfg!(target_os = "linux") {
        Ok(vec![
            "mount".into(),
            "-t".into(),
            "nfs".into(),
            "-o".into(),
            format!(
                "ro,nolock,vers=3,proto=tcp,mountproto=tcp,soft,timeo=50,retrans=3,\
                 rsize={RTPREF},port={port},mountport={port}"
            ),
            remote,
            mp,
        ])
    } else if cfg!(target_os = "windows") {
        Ok(windows_mount_command(addr, export, mountpoint))
    } else {
        Err(EngineError::Unsupported(
            "mounting the loopback server is supported on macOS, Linux, and Windows".into(),
        ))
    }
}

/// Runs the platform mount command for `handle` at `mountpoint` (which must be an
/// existing folder on macOS/Linux, or a drive letter like `Z:` / `*` on Windows). On
/// Linux this normally needs administrator rights.
pub fn mount(handle: &MountHandle, mountpoint: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let mp = mountpoint.to_string_lossy();
        let drive = normalize_windows_drive(&mp);
        handle.mount_drive(drive.as_deref())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let meta = std::fs::metadata(mountpoint)?;
        if !meta.is_dir() {
            return Err(EngineError::InvalidArgument(format!(
                "{} is not a folder",
                mountpoint.display()
            )));
        }
        let cmd = handle.mount_command(mountpoint)?;
        run(&cmd)
    }
}

/// Unmounts `mountpoint` (`umount`, then a forced or lazy unmount if it is busy on
/// macOS/Linux; `net use <drive> /delete /y` on Windows).
pub fn unmount(mountpoint: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let mp = mountpoint.to_string_lossy();
        let drive = normalize_windows_drive(&mp)
            .filter(|d| d != "*")
            .ok_or_else(|| {
                EngineError::InvalidArgument(format!(
                    "{} is not a Windows drive letter (expected e.g. Z:)",
                    mountpoint.display()
                ))
            })?;
        let out = run_windows_net(&["use", &drive, "/delete", "/y"])?;
        if out.status.success() {
            return Ok(());
        }
        Err(EngineError::Io(std::io::Error::other(format!(
            "net use {drive} /delete /y failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))))
    }
    #[cfg(not(windows))]
    {
        let mp = mountpoint.to_string_lossy().into_owned();
        let first = run(&["umount".to_string(), mp.clone()]);
        if first.is_ok() {
            return Ok(());
        }
        let fallback: Vec<String> = if cfg!(target_os = "macos") {
            vec![
                "/usr/sbin/diskutil".into(),
                "unmount".into(),
                "force".into(),
                mp,
            ]
        } else {
            vec!["umount".into(), "-f".into(), "-l".into(), mp]
        };
        run(&fallback).or(first)
    }
}

#[cfg(not(windows))]
fn run(cmd: &[String]) -> Result<()> {
    let (prog, args) = cmd
        .split_first()
        .ok_or_else(|| EngineError::InvalidArgument("empty command".into()))?;
    let out = std::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(EngineError::Io(std::io::Error::other(format!(
            "{} failed: {}",
            cmd.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))))
    }
}

// ---------------------------------------------------------------------- state

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Dir,
    File,
}

/// One served file or folder.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    /// Handle id (`0`: the virtual root, otherwise the session entry id).
    pub(crate) id: u64,
    /// Parent handle id.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub(crate) parent: u64,
    /// Name as served (sanitized and de-duplicated among siblings).
    pub(crate) name: String,
    pub(crate) kind: NodeKind,
    pub(crate) size: u64,
    pub(crate) mtime: Option<i64>,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub(crate) atime: Option<i64>,
    pub(crate) ctime: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct Listing {
    pub(crate) entries: Vec<Node>,
    pub(crate) by_name: HashMap<String, usize>,
}

pub(crate) struct Backend {
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub(crate) ctx: RecoveryContext,
    cache: HashMap<u64, Arc<Listing>>,
    cached_entries: usize,
    /// The volume root folder served as the mount root (see [`root_alias`]).
    root_alias: Option<u64>,
}

/// Resolved content locations of the files read most recently (bounded LRU), so
/// streaming a large file does not look its location up in SQLite for every READ.
#[derive(Debug, Default)]
pub(crate) struct LocCache {
    entries: VecDeque<(u64, Arc<ContentLocation>)>,
}

impl LocCache {
    pub(crate) fn get(&mut self, id: u64) -> Option<Arc<ContentLocation>> {
        let pos = self.entries.iter().position(|(i, _)| *i == id)?;
        let hit = self.entries.remove(pos)?;
        let loc = Arc::clone(&hit.1);
        self.entries.push_front(hit);
        Some(loc)
    }

    pub(crate) fn put(&mut self, id: u64, loc: Arc<ContentLocation>) {
        self.entries.retain(|(i, _)| *i != id);
        self.entries.push_front((id, loc));
        self.entries.truncate(LOC_CACHE);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Shared {
    backend: Mutex<Backend>,
    /// Reads content without the backend lock.
    reader: ContentReader,
    locs: Mutex<LocCache>,
    /// Key of the file handle MACs (random per server).
    secret: [u8; 32],
    export_path: String,
    owner: Option<(u32, u32)>,
    require_reserved_port: bool,
    fsid: u64,
    default_time: i64,
    total_entries: u64,
    target_bytes: u64,
    verifier: [u8; 8],
    stats: Arc<MountStats>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Shared {
    fn mac(&self, id: u64) -> [u8; 8] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"bib-nfs-fh-v1");
        h.update(self.secret);
        h.update(id.to_be_bytes());
        let d = h.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(d.get(..8).unwrap_or(&[0u8; 8]));
        out
    }

    /// The opaque handle of node `id`.
    fn handle(&self, id: u64) -> [u8; FH_LEN] {
        let mut fh = [0u8; FH_LEN];
        let (head, tail) = fh.split_at_mut(8);
        head.copy_from_slice(&id.to_be_bytes());
        tail.copy_from_slice(&self.mac(id));
        fh
    }

    /// The node id of handle `fh`: `Err(BADHANDLE)` for a malformed handle,
    /// `Err(STALE)` for one this server did not issue.
    fn decode_handle(&self, fh: &[u8]) -> std::result::Result<u64, u32> {
        if fh.len() != FH_LEN {
            return Err(NFS3ERR_BADHANDLE);
        }
        let (head, tail) = fh.split_at(8);
        let id = u64::from_be_bytes(<[u8; 8]>::try_from(head).map_err(|_| NFS3ERR_BADHANDLE)?);
        if crate::util::ct_eq(tail, &self.mac(id)) {
            Ok(id)
        } else {
            Err(NFS3ERR_STALE)
        }
    }

    /// The content location of file `id`, from the LRU or looked up (briefly holding
    /// the backend lock).
    fn location(&self, id: u64) -> Option<Arc<ContentLocation>> {
        if let Some(loc) = lock(&self.locs).get(id) {
            return Some(loc);
        }
        let loc = Arc::new(lock(&self.backend).location(id).ok()?);
        lock(&self.locs).put(id, Arc::clone(&loc));
        Some(loc)
    }
}

/// Removes trailing bytes so that `s` is at most `max` bytes, on a char boundary.
fn truncate_bytes(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

/// A short extension of `name` (`.ext`, at most 16 bytes after the dot) worth keeping
/// when the name must be shortened, and the stem before it.
fn split_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 16 => {
            let dot = stem.len();
            (stem, name.get(dot..).unwrap_or_default())
        }
        _ => (name, ""),
    }
}

/// An NFS-safe single name component.
fn safe_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        s = "_".into();
    }
    if s.len() > NAME_MAX {
        s = with_suffix(&s, "");
    }
    s
}

/// `name` with `suffix` inserted before its extension, the stem shortened first so the
/// result fits in [`NAME_MAX`] bytes with the suffix and extension intact.
fn with_suffix(name: &str, suffix: &str) -> String {
    let (stem, ext) = split_ext(name);
    let room = NAME_MAX.saturating_sub(ext.len() + suffix.len());
    let mut out = stem.to_string();
    truncate_bytes(&mut out, room);
    out.push_str(suffix);
    out.push_str(ext);
    // Only possible with an absurdly long suffix: keep the bound regardless.
    truncate_bytes(&mut out, NAME_MAX);
    out
}

/// `name` numbered ` (n)` (before the extension), always within [`NAME_MAX`] bytes.
fn numbered(name: &str, n: u64) -> String {
    with_suffix(name, &format!(" ({n})"))
}

/// A sibling name not in `taken`, derived from `base`: `base` itself, then ` (n)`
/// suffixes from `next` on, then (after [`MAX_SUFFIX_TRIES`]) a suffix built from the
/// entry id. Always terminates; `None` only if even those are taken.
fn unique_name(
    base: &str,
    next: &mut u64,
    id: i64,
    taken: &HashMap<String, usize>,
) -> Option<String> {
    if !taken.contains_key(base) {
        return Some(base.to_string());
    }
    for _ in 0..MAX_SUFFIX_TRIES {
        let cand = numbered(base, *next);
        *next = next.saturating_add(1);
        if !taken.contains_key(&cand) {
            return Some(cand);
        }
    }
    (0..16u32)
        .map(|k| with_suffix(base, &format!(" (#{id}-{k})")))
        .find(|c| !taken.contains_key(c))
}

fn node_of(e: &SessionEntry, parent: u64, name: String) -> Option<Node> {
    let kind = match e.kind {
        EntryKind::Directory => NodeKind::Dir,
        EntryKind::File => NodeKind::File,
        EntryKind::Symlink | EntryKind::Other => return None,
    };
    Some(Node {
        id: u64::try_from(e.id).ok().filter(|&i| i > 0)?,
        parent,
        name,
        kind,
        size: if kind == NodeKind::Dir { 0 } else { e.size },
        mtime: e.modified,
        atime: e.accessed,
        ctime: e.created,
    })
}

impl Backend {
    pub(crate) fn new(ctx: RecoveryContext) -> Result<Self> {
        let root_alias = root_alias(&ctx)?;
        Ok(Self {
            ctx,
            cache: HashMap::new(),
            cached_entries: 0,
            root_alias,
        })
    }

    pub(crate) fn root(&self) -> Node {
        Node {
            id: 0,
            parent: 0,
            name: String::new(),
            kind: NodeKind::Dir,
            size: 0,
            mtime: None,
            atime: None,
            ctime: None,
        }
    }

    /// The served id of session folder `id` (the aliased volume root is the root).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn served(&self, id: u64) -> u64 {
        if Some(id) == self.root_alias {
            0
        } else {
            id
        }
    }

    /// The node behind a handle id (`Ok(None)`: stale or not served).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn node(&self, id: u64) -> Result<Option<Node>> {
        if id == 0 || Some(id) == self.root_alias {
            return Ok(Some(self.root()));
        }
        let Ok(eid) = i64::try_from(id) else {
            return Ok(None);
        };
        let Some(e) = self.ctx.session().get_entry(eid)? else {
            return Ok(None);
        };
        let parent = e
            .parent_id
            .and_then(|p| u64::try_from(p).ok())
            .map_or(0, |p| self.served(p));
        Ok(node_of(&e, parent, e.name.clone()))
    }

    /// The resolved content location of file `id`.
    pub(crate) fn location(&self, id: u64) -> Result<ContentLocation> {
        let eid = i64::try_from(id).map_err(|_| EngineError::NotFound(format!("entry {id}")))?;
        self.ctx.session().content_location(eid)
    }

    /// The (cached) listing of folder `id`.
    pub(crate) fn listing(&mut self, id: u64) -> Result<Arc<Listing>> {
        if let Some(l) = self.cache.get(&id) {
            return Ok(Arc::clone(l));
        }
        let session = self.ctx.session();
        let source_id = if id == 0 { self.root_alias } else { Some(id) };
        let raw: Vec<SessionEntry> = match source_id {
            None => {
                let mut out = Vec::new();
                let mut filter = SessionFilter {
                    roots_only: true,
                    limit: crate::session::MAX_PAGE,
                    ..SessionFilter::default()
                };
                loop {
                    let page = session.query_entries(&filter)?;
                    let n = page.entries.len() as u64;
                    out.extend(page.entries);
                    filter.offset += n;
                    if n == 0 || filter.offset >= page.total || out.len() >= MAX_DIR_ENTRIES {
                        break;
                    }
                }
                out
            }
            Some(dir) => {
                let eid = i64::try_from(dir)
                    .map_err(|_| EngineError::NotFound(format!("folder {dir}")))?;
                session.children(eid)?
            }
        };
        let mut entries = Vec::with_capacity(raw.len().min(MAX_DIR_ENTRIES));
        let mut by_name: HashMap<String, usize> = HashMap::with_capacity(raw.len());
        let mut next_suffix: HashMap<String, u64> = HashMap::new();
        for e in raw.iter().take(MAX_DIR_ENTRIES) {
            let eid = u64::try_from(e.id).ok();
            // A folder listing itself or the root (corrupt metadata) would loop clients.
            if eid == Some(id) || eid == source_id || (eid.is_some() && eid == self.root_alias) {
                continue;
            }
            let base = safe_name(&e.name);
            let mut next = next_suffix.get(&base).copied().unwrap_or(1);
            let Some(name) = unique_name(&base, &mut next, e.id, &by_name) else {
                continue;
            };
            if name != base {
                next_suffix.insert(base, next);
            }
            if let Some(node) = node_of(e, id, name.clone()) {
                by_name.insert(name, entries.len());
                entries.push(node);
            }
        }
        let listing = Arc::new(Listing { entries, by_name });
        if self.cached_entries + listing.entries.len() > MAX_CACHED_ENTRIES {
            self.cache.clear();
            self.cached_entries = 0;
        }
        self.cached_entries += listing.entries.len();
        self.cache.insert(id, Arc::clone(&listing));
        Ok(listing)
    }
}

// ---------------------------------------------------------------------- XDR

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug)]
struct XdrReader<'a> {
    data: &'a [u8],
    pos: usize,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl<'a> XdrReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.data.get(self.pos..self.pos + 4)?.try_into().ok()?;
        self.pos += 4;
        Some(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Option<u64> {
        let b: [u8; 8] = self.data.get(self.pos..self.pos + 8)?.try_into().ok()?;
        self.pos += 8;
        Some(u64::from_be_bytes(b))
    }

    fn fixed(&mut self, n: usize) -> Option<&'a [u8]> {
        let padded = n.checked_add(3)? & !3;
        let out = self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.data.get(self.pos..self.pos.checked_add(padded)?)?;
        self.pos += padded;
        Some(out)
    }

    fn opaque(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        if n > max {
            return None;
        }
        self.fixed(n)
    }

    fn string(&mut self, max: usize) -> Option<&'a [u8]> {
        self.opaque(max)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Default)]
struct XdrWriter {
    buf: Vec<u8>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl XdrWriter {
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn bool(&mut self, v: bool) {
        self.u32(u32::from(v));
    }

    fn fixed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let pad = (4 - data.len() % 4) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn opaque(&mut self, data: &[u8]) {
        self.u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
        self.fixed(data);
    }
}

/// XDR-encoded size of an opaque of `n` bytes (length word + padded data).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn opaque_len(n: usize) -> usize {
    4 + n.div_ceil(4) * 4
}

// ---------------------------------------------------------------------- RPC

/// Caller identity from the credential.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone, Copy, Default)]
struct Caller {
    uid: Option<u32>,
    gid: Option<u32>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn accept_loop(listener: TcpListener, shared: Arc<Shared>, stop: Arc<AtomicBool>, max: usize) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                workers.retain(|w| !w.is_finished());
                if !peer.ip().is_loopback()
                    || !port_allowed(&shared, peer)
                    || active.load(Ordering::Relaxed) >= max
                {
                    drop(stream);
                    continue;
                }
                // macOS (BSD) hands out accepted sockets with the listener's
                // O_NONBLOCK; the connection loop relies on blocking reads with a
                // timeout.
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let shared = Arc::clone(&shared);
                let stop = Arc::clone(&stop);
                let active_c = Arc::clone(&active);
                active.fetch_add(1, Ordering::Relaxed);
                let spawned = std::thread::Builder::new()
                    .name("bib-nfs-conn".into())
                    .spawn(move || {
                        serve_connection(stream, &shared, &stop);
                        active_c.fetch_sub(1, Ordering::Relaxed);
                    });
                match spawned {
                    Ok(h) => workers.push(h),
                    Err(_) => {
                        active.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(POLL / 4),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(POLL),
        }
    }
    for w in workers {
        let _ = w.join();
    }
}

/// With an owner restriction (Unix), only reserved source ports may connect.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn port_allowed(shared: &Shared, peer: SocketAddr) -> bool {
    !(cfg!(unix) && shared.require_reserved_port && peer.port() >= 1024)
}

/// Reads exactly `buf.len()` bytes; `Ok(false)` at end of stream, stop or timeout.
/// `idle` is the time allowed before the first byte arrives, after which
/// [`STALL_TIMEOUT`] applies between bytes.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_full(
    s: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
    idle: Duration,
) -> std::io::Result<bool> {
    let mut done = 0usize;
    let mut last = Instant::now();
    while done < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let limit = if done == 0 { idle } else { STALL_TIMEOUT };
        if last.elapsed() >= limit {
            return Ok(false);
        }
        let Some(dst) = buf.get_mut(done..) else {
            break;
        };
        match s.read(dst) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                done += n;
                last = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// One RPC record (all fragments); `Ok(None)` at end of stream, stop or timeout.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_record(s: &mut TcpStream, stop: &AtomicBool) -> std::io::Result<Option<Vec<u8>>> {
    let mut rec = Vec::new();
    let mut empty = 0u32;
    let mut first = true;
    loop {
        let mut hdr = [0u8; 4];
        let idle = if first { IDLE_TIMEOUT } else { STALL_TIMEOUT };
        first = false;
        if !read_full(s, &mut hdr, stop, idle)? {
            return Ok(None);
        }
        let h = u32::from_be_bytes(hdr);
        let len = usize::try_from(h & 0x7FFF_FFFF).unwrap_or(usize::MAX);
        let last = h & 0x8000_0000 != 0;
        if len == 0 && !last {
            empty += 1;
            if empty > MAX_EMPTY_FRAGMENTS {
                return Err(std::io::Error::other("too many empty RPC fragments"));
            }
            continue;
        }
        empty = 0;
        let start = rec.len();
        if start.saturating_add(len) > MAX_RECORD {
            return Err(std::io::Error::other("RPC record too large"));
        }
        rec.resize(start + len, 0);
        let Some(dst) = rec.get_mut(start..) else {
            return Ok(None);
        };
        if !read_full(s, dst, stop, STALL_TIMEOUT)? {
            return Ok(None);
        }
        if last {
            return Ok(Some(rec));
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn serve_connection(mut s: TcpStream, shared: &Shared, stop: &AtomicBool) {
    let _ = s.set_read_timeout(Some(POLL));
    let _ = s.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = s.set_nodelay(true);
    while let Ok(Some(rec)) = read_record(&mut s, stop) {
        let Some(reply) = handle_call(shared, &rec) else {
            break;
        };
        shared.stats.calls.fetch_add(1, Ordering::Relaxed);
        // Replies are bounded well below the 31-bit record-marking limit.
        let Ok(len) = u32::try_from(reply.len()) else {
            break;
        };
        if len > 0x7FFF_FFFF {
            break;
        }
        let mut out = Vec::with_capacity(reply.len() + 4);
        out.extend_from_slice(&(0x8000_0000 | len).to_be_bytes());
        out.extend_from_slice(&reply);
        if s.write_all(&out).is_err() {
            break;
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn reply_header(xid: u32, accept_stat: u32) -> XdrWriter {
    let mut w = XdrWriter::default();
    w.u32(xid);
    w.u32(1); // REPLY
    w.u32(0); // MSG_ACCEPTED
    w.u32(0); // verifier: AUTH_NONE
    w.u32(0);
    w.u32(accept_stat);
    w
}

/// Handles one RPC call record; `None` drops the connection (not an RPC call).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn handle_call(shared: &Shared, rec: &[u8]) -> Option<Vec<u8>> {
    let mut r = XdrReader::new(rec);
    let xid = r.u32()?;
    if r.u32()? != 0 {
        return None; // not a CALL
    }
    let rpcvers = r.u32()?;
    if rpcvers != 2 {
        let mut w = XdrWriter::default();
        w.u32(xid);
        w.u32(1);
        w.u32(1); // MSG_DENIED
        w.u32(0); // RPC_MISMATCH
        w.u32(2);
        w.u32(2);
        return Some(w.buf);
    }
    let prog = r.u32()?;
    let vers = r.u32()?;
    let proc_ = r.u32()?;
    let cred_flavor = r.u32()?;
    let cred = r.opaque(400)?;
    let _verf_flavor = r.u32()?;
    let _verf = r.opaque(400)?;
    let mut caller = Caller::default();
    if cred_flavor == 1 {
        // AUTH_SYS: stamp, machine name, uid, gid, gids.
        let mut c = XdrReader::new(cred);
        let _ = c.u32();
        let _ = c.string(255);
        caller.uid = c.u32();
        caller.gid = c.u32();
    }
    let args = rec.get(r.pos..).unwrap_or_default();
    type RpcHandler = fn(&Shared, u32, &[u8], Caller) -> Option<XdrWriter>;
    let (expected_vers, handler): (u32, RpcHandler) = match prog {
        MOUNT_PROGRAM => (3, mount_proc),
        NFS_PROGRAM => (3, nfs_proc),
        _ => return Some(reply_header(xid, 1).buf), // PROG_UNAVAIL
    };
    if vers != expected_vers {
        let mut w = reply_header(xid, 2); // PROG_MISMATCH
        w.u32(expected_vers);
        w.u32(expected_vers);
        return Some(w.buf);
    }
    let mut w = reply_header(xid, 0);
    match handler(shared, proc_, args, caller) {
        Some(body) => {
            w.buf.extend_from_slice(&body.buf);
            Some(w.buf)
        }
        None => {
            // Undecodable arguments or an unknown procedure.
            let stat =
                if (prog == NFS_PROGRAM && proc_ <= 21) || (prog == MOUNT_PROGRAM && proc_ <= 5) {
                    4 // GARBAGE_ARGS
                } else {
                    3 // PROC_UNAVAIL
                };
            Some(reply_header(xid, stat).buf)
        }
    }
}

// ---------------------------------------------------------------------- MOUNT

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn mount_proc(shared: &Shared, proc_: u32, args: &[u8], _caller: Caller) -> Option<XdrWriter> {
    let mut w = XdrWriter::default();
    let mut r = XdrReader::new(args);
    match proc_ {
        0 | 4 => {}
        1 => {
            let path = String::from_utf8_lossy(r.string(1024)?).into_owned();
            let p = normalize_export(&path);
            if crate::helper::constant_time_eq(p.as_bytes(), shared.export_path.as_bytes()) {
                w.u32(MNT3_OK);
                w.opaque(&shared.handle(0));
                w.u32(1); // one flavor
                w.u32(1); // AUTH_SYS
            } else if p == "/" {
                w.u32(MNT3ERR_ACCES);
            } else {
                w.u32(MNT3ERR_NOENT);
            }
        }
        2 => w.bool(false), // DUMP: no mount list kept
        3 => {
            r.string(1024)?;
        }
        5 => {
            // A secret export path is never advertised.
            if shared.export_path == "/" {
                w.bool(true);
                w.opaque(shared.export_path.as_bytes());
                w.bool(false); // no group restrictions
            }
            w.bool(false);
        }
        _ => return None,
    }
    Some(w)
}

// ---------------------------------------------------------------------- NFS

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn ms_to_nfstime(ms: i64) -> (u32, u32) {
    if ms <= 0 {
        return (0, 0);
    }
    let secs = u32::try_from(ms / 1000).unwrap_or(u32::MAX);
    let nsec = u32::try_from((ms % 1000) * 1_000_000).unwrap_or(0);
    (secs, nsec)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Shared {
    fn put_fattr(&self, w: &mut XdrWriter, n: &Node, caller: Caller) {
        let (uid, gid, dir_mode, file_mode) = match self.owner {
            Some((u, g)) => (u, g, 0o500, 0o400),
            None => (
                caller.uid.unwrap_or(0),
                caller.gid.unwrap_or(0),
                0o555,
                0o444,
            ),
        };
        match n.kind {
            NodeKind::Dir => {
                w.u32(2); // NF3DIR
                w.u32(dir_mode);
                w.u32(2);
            }
            NodeKind::File => {
                w.u32(1); // NF3REG
                w.u32(file_mode);
                w.u32(1);
            }
        }
        w.u32(uid);
        w.u32(gid);
        let size = if n.kind == NodeKind::Dir {
            4096
        } else {
            n.size
        };
        w.u64(size);
        w.u64(size.div_ceil(4096).saturating_mul(4096));
        w.u32(0); // rdev
        w.u32(0);
        w.u64(self.fsid);
        w.u64(n.id.saturating_add(1)); // fileid: never 0
        for t in [n.atime, n.mtime, n.ctime.or(n.mtime)] {
            let (s, ns) = ms_to_nfstime(t.unwrap_or(self.default_time));
            w.u32(s);
            w.u32(ns);
        }
    }

    fn post_op_attr(&self, w: &mut XdrWriter, n: Option<&Node>, caller: Caller) {
        match n {
            Some(n) => {
                w.bool(true);
                self.put_fattr(w, n, caller);
            }
            None => w.bool(false),
        }
    }

    /// `true` when `caller` may read (always without an owner restriction).
    fn allowed(&self, caller: Caller) -> bool {
        match (self.owner, caller.uid) {
            (None, _) => true,
            (Some(_), Some(0)) => true,
            (Some((u, _)), Some(c)) => u == c,
            (Some(_), None) => false,
        }
    }
}

/// A file handle (see [`Shared::decode_handle`]).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_fh(shared: &Shared, r: &mut XdrReader<'_>) -> Option<std::result::Result<u64, u32>> {
    let fh = r.opaque(64)?;
    Some(shared.decode_handle(fh))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn empty_wcc(w: &mut XdrWriter) {
    w.bool(false);
    w.bool(false);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn nfs_proc(shared: &Shared, proc_: u32, args: &[u8], caller: Caller) -> Option<XdrWriter> {
    let mut w = XdrWriter::default();
    let mut r = XdrReader::new(args);
    // Write procedures: read-only filesystem.
    match proc_ {
        0 => return Some(w),
        2 | 7..=13 | 21 => {
            shared.stats.rofs_refusals.fetch_add(1, Ordering::Relaxed);
            w.u32(NFS3ERR_ROFS);
            empty_wcc(&mut w);
            return Some(w);
        }
        14 => {
            shared.stats.rofs_refusals.fetch_add(1, Ordering::Relaxed);
            w.u32(NFS3ERR_ROFS);
            empty_wcc(&mut w);
            empty_wcc(&mut w);
            return Some(w);
        }
        15 => {
            shared.stats.rofs_refusals.fetch_add(1, Ordering::Relaxed);
            w.u32(NFS3ERR_ROFS);
            w.bool(false);
            empty_wcc(&mut w);
            return Some(w);
        }
        1 | 3..=6 | 16..=20 => {}
        _ => return None,
    }
    let fh = read_fh(shared, &mut r)?;
    let id = match fh {
        Ok(id) => id,
        Err(code) => {
            w.u32(code);
            if proc_ != 1 {
                w.bool(false);
            }
            return Some(w);
        }
    };
    let mut be = lock(&shared.backend);
    let node = match be.node(id) {
        Ok(Some(n)) => n,
        Ok(None) => {
            w.u32(NFS3ERR_STALE);
            if proc_ != 1 {
                w.bool(false);
            }
            return Some(w);
        }
        Err(_) => {
            w.u32(NFS3ERR_SERVERFAULT);
            if proc_ != 1 {
                w.bool(false);
            }
            return Some(w);
        }
    };
    let denied = !shared.allowed(caller);
    match proc_ {
        1 => {
            // GETATTR
            if denied {
                w.u32(NFS3ERR_ACCES);
                return Some(w);
            }
            w.u32(NFS3_OK);
            shared.put_fattr(&mut w, &node, caller);
        }
        3 => {
            // LOOKUP
            let name = String::from_utf8_lossy(r.string(1024)?).into_owned();
            if node.kind != NodeKind::Dir {
                w.u32(NFS3ERR_NOTDIR);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            if denied {
                w.u32(NFS3ERR_ACCES);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            if name.len() > 255 {
                w.u32(NFS3ERR_NAMETOOLONG);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            let found = match name.as_str() {
                "." => Some(node.clone()),
                ".." => be.node(node.parent).ok().flatten(),
                _ => match be.listing(node.id) {
                    Ok(l) => l
                        .by_name
                        .get(&name)
                        .and_then(|&i| l.entries.get(i))
                        .cloned(),
                    Err(_) => {
                        w.u32(NFS3ERR_IO);
                        shared.post_op_attr(&mut w, Some(&node), caller);
                        return Some(w);
                    }
                },
            };
            match found {
                Some(obj) => {
                    w.u32(NFS3_OK);
                    w.opaque(&shared.handle(obj.id));
                    shared.post_op_attr(&mut w, Some(&obj), caller);
                    shared.post_op_attr(&mut w, Some(&node), caller);
                }
                None => {
                    w.u32(NFS3ERR_NOENT);
                    shared.post_op_attr(&mut w, Some(&node), caller);
                }
            }
        }
        4 => {
            // ACCESS
            let want = r.u32()?;
            let granted = if denied {
                0
            } else {
                match node.kind {
                    NodeKind::Dir => ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE,
                    NodeKind::File => ACCESS3_READ,
                }
            };
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.u32(want & granted);
        }
        5 => {
            // READLINK: no symbolic links are served.
            w.u32(NFS3ERR_INVAL);
            shared.post_op_attr(&mut w, Some(&node), caller);
        }
        6 => {
            // READ
            let offset = r.u64()?;
            let count = r.u32()?.min(RTMAX);
            if node.kind == NodeKind::Dir {
                w.u32(NFS3ERR_ISDIR);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            if denied {
                w.u32(NFS3ERR_ACCES);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            drop(be);
            let want = node.size.saturating_sub(offset).min(u64::from(count));
            let mut data = vec![0u8; usize::try_from(want).unwrap_or(0)];
            let mut done = 0usize;
            let mut failed = false;
            if !data.is_empty() {
                match shared.location(node.id) {
                    Some(loc) => {
                        // The disk I/O runs without any server lock held.
                        while done < data.len() {
                            let Some(dst) = data.get_mut(done..) else {
                                break;
                            };
                            match shared.reader.read_location(
                                &loc,
                                offset.saturating_add(done as u64),
                                dst,
                            ) {
                                Ok(0) => break,
                                Ok(n) => done += n,
                                Err(_) => {
                                    failed = true;
                                    break;
                                }
                            }
                        }
                    }
                    None => failed = true,
                }
            }
            if failed && done == 0 {
                w.u32(NFS3ERR_IO);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            data.truncate(done);
            shared
                .stats
                .bytes_read
                .fetch_add(done as u64, Ordering::Relaxed);
            let eof = offset.saturating_add(done as u64) >= node.size;
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.u32(u32::try_from(done).unwrap_or(0));
            w.bool(eof);
            w.opaque(&data);
        }
        16 | 17 => {
            // READDIR / READDIRPLUS
            let plus = proc_ == 17;
            let cookie = r.u64()?;
            let verf = r.fixed(8)?;
            let (dircount, maxcount) = if plus {
                let d = r.u32()?;
                (d.min(MAX_DIR_REPLY), r.u32()?.min(MAX_DIR_REPLY))
            } else {
                let c = r.u32()?.min(MAX_DIR_REPLY);
                (c, c)
            };
            if node.kind != NodeKind::Dir {
                w.u32(NFS3ERR_NOTDIR);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            if denied {
                w.u32(NFS3ERR_ACCES);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            if cookie != 0 && verf != [0u8; 8] && verf != shared.verifier {
                w.u32(NFS3ERR_BAD_COOKIE);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            let listing = match be.listing(node.id) {
                Ok(l) => l,
                Err(_) => {
                    w.u32(NFS3ERR_IO);
                    shared.post_op_attr(&mut w, Some(&node), caller);
                    return Some(w);
                }
            };
            let parent = if node.id == 0 {
                Some(node.clone())
            } else {
                be.node(node.parent).ok().flatten()
            };
            drop(be);
            let total = listing.entries.len() as u64 + 2;
            if cookie > total {
                w.u32(NFS3ERR_BAD_COOKIE);
                shared.post_op_attr(&mut w, Some(&node), caller);
                return Some(w);
            }
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.fixed(&shared.verifier);
            // Header so far plus the final `false` and eof words.
            let mut used = w.buf.len() + 8 + 24;
            let mut dir_used = 0usize;
            let max_total = usize::try_from(maxcount).unwrap_or(usize::MAX);
            let max_dir = usize::try_from(dircount).unwrap_or(usize::MAX);
            let mut pos = cookie;
            let mut emitted = 0usize;
            while pos < total {
                let (name, entry): (&str, Option<&Node>) = match pos {
                    0 => (".", Some(&node)),
                    1 => ("..", parent.as_ref()),
                    p => {
                        let e = usize::try_from(p - 2)
                            .ok()
                            .and_then(|i| listing.entries.get(i));
                        (e.map(|n| n.name.as_str()).unwrap_or("_"), e)
                    }
                };
                let Some(entry) = entry else {
                    pos += 1;
                    continue;
                };
                let base = 4 + 8 + opaque_len(name.len()) + 8;
                let need = if plus {
                    base + 4 + 84 + 4 + opaque_len(FH_LEN)
                } else {
                    base
                };
                if used + need > max_total || (plus && dir_used + base > max_dir) {
                    break;
                }
                used += need;
                dir_used += base;
                w.bool(true);
                w.u64(entry.id.saturating_add(1));
                w.opaque(name.as_bytes());
                w.u64(pos + 1);
                if plus {
                    shared.post_op_attr(&mut w, Some(entry), caller);
                    w.bool(true);
                    w.opaque(&shared.handle(entry.id));
                }
                emitted += 1;
                pos += 1;
            }
            if emitted == 0 && pos < total {
                let mut e = XdrWriter::default();
                e.u32(NFS3ERR_TOOSMALL);
                shared.post_op_attr(&mut e, Some(&node), caller);
                return Some(e);
            }
            w.bool(false);
            w.bool(pos >= total);
        }
        18 => {
            // FSSTAT
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.u64(shared.target_bytes); // tbytes
            w.u64(0); // fbytes
            w.u64(0); // abytes
            w.u64(shared.total_entries); // tfiles
            w.u64(0);
            w.u64(0);
            w.u32(3600); // invarsec
        }
        19 => {
            // FSINFO
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.u32(RTMAX);
            w.u32(RTPREF);
            w.u32(4096);
            w.u32(WTMAX);
            w.u32(WTMAX);
            w.u32(4096);
            w.u32(RTPREF); // dtpref
            w.u64(u64::MAX); // maxfilesize
            w.u32(0); // time_delta: 1 ms
            w.u32(1_000_000);
            w.u32(0x0008); // FSF3_HOMOGENEOUS
        }
        20 => {
            // PATHCONF
            w.u32(NFS3_OK);
            shared.post_op_attr(&mut w, Some(&node), caller);
            w.u32(1); // linkmax
            w.u32(255); // name_max
            w.bool(true); // no_trunc
            w.bool(true); // chown_restricted
            w.bool(false); // case_insensitive
            w.bool(true); // case_preserving
        }
        _ => return None,
    }
    Some(w)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe() {
        assert_eq!(safe_name("a/b"), "a_b");
        assert_eq!(safe_name(".."), "_");
        assert_eq!(safe_name(""), "_");
        let long = format!("{}.jpeg", "é".repeat(200));
        let s = safe_name(&long);
        assert!(s.len() <= 255 && s.ends_with(".jpeg"));
        assert_eq!(numbered("x.tar.gz", 2), "x.tar (2).gz");
        // Numbering a maximal name keeps the suffix (it used to be cut off again, so
        // the de-duplication loop never found a free name).
        for base in [
            "a".repeat(255),
            format!("{}.jpeg", "b".repeat(250)),
            "é".repeat(127),
        ] {
            let base = safe_name(&base);
            let n1 = numbered(&base, 1);
            assert!(n1.len() <= 255, "{}", n1.len());
            assert_ne!(n1, base);
            assert!(n1.contains(" (1)"));
            assert_ne!(numbered(&base, 2), n1);
        }
        // unique_name always terminates, even when every numbered name is taken.
        let base = "x".repeat(255);
        let mut taken: HashMap<String, usize> = HashMap::new();
        taken.insert(base.clone(), 0);
        for n in 1..=MAX_SUFFIX_TRIES + 1 {
            taken.insert(numbered(&base, n), 0);
        }
        let mut next = 1;
        let got = unique_name(&base, &mut next, 42, &taken).unwrap();
        assert!(!taken.contains_key(&got) && got.len() <= 255 && got.contains("#42"));
        assert_eq!(normalize_export("bib/"), "/bib");
        assert_eq!(ms_to_nfstime(1500), (1, 500_000_000));
        assert_eq!(ms_to_nfstime(-5), (0, 0));
    }

    #[test]
    fn windows_webdav_helpers_and_start_webdav_work_cross_platform() {
        assert_eq!(normalize_windows_drive("z:"), Some("Z:".into()));
        assert_eq!(normalize_windows_drive("z:\\"), Some("Z:".into()));
        assert_eq!(normalize_windows_drive("Y"), Some("Y:".into()));
        assert_eq!(normalize_windows_drive("*"), Some("*".into()));
        assert_eq!(normalize_windows_drive("C:\\Users\\foo"), None);

        assert_eq!(
            parse_net_use_drive(
                "Drive Z: is now connected to http://127.0.0.1:5000/bib-1.",
                "*"
            ),
            Some("Z:".into())
        );
        assert_eq!(
            parse_net_use_drive(
                "Laufwerk X: ist jetzt mit http://127.0.0.1:5000/bib-1 verbunden.",
                "*"
            ),
            Some("X:".into())
        );
        assert_eq!(parse_net_use_drive("", "W:"), Some("W:".into()));

        let addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(
            windows_mount_command(addr, "/bib-abc", Path::new("Z:")),
            vec![
                "net",
                "use",
                "Z:",
                "http://127.0.0.1:54321/bib-abc",
                "/persistent:no"
            ]
        );
        assert_eq!(
            windows_mount_command(addr, "/bib-abc", Path::new("C:\\mnt")),
            vec![
                "net",
                "use",
                "*",
                "http://127.0.0.1:54321/bib-abc",
                "/persistent:no"
            ]
        );

        let err = format_webclient_error(
            "http://127.0.0.1:54321/bib-abc/",
            "System error 67 has occurred.",
            "",
        );
        assert!(err.contains("WebClient"));
        assert!(err.contains("http://127.0.0.1:54321/bib-abc/"));
        assert!(err.contains("67"));

        // Start WebDAV via MountServer::start_webdav on any platform and wrap in MountHandle.
        let source = crate::devices::Source::from_device(
            "mem",
            Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 4096])),
        )
        .unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = crate::session::ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&crate::session::ScanMeta {
                source_path: "mem".into(),
                source_size: source.len(),
                target: spec,
                mode: crate::scanner::ScanMode::CarveOnly,
                history_id: None,
                status: crate::scanner::ScanStatus::Completed,
                started_at: 1_700_000_000_000,
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        let ctx = RecoveryContext::with_source(&crate::default_registry(), session, source, None)
            .unwrap();
        let srv = MountServer::start_webdav(ctx, MountOptions::default()).unwrap();
        assert!(srv.mount_path().starts_with("/bib-"));
        assert_eq!(
            srv.url(),
            format!("http://127.0.0.1:{}{}/", srv.port(), srv.mount_path())
        );
        let handle = MountHandle::from_webdav(srv);
        assert!(handle.url().is_some());
        assert!(handle.export_path().starts_with("/bib-"));
        assert!(!handle.is_stopped());
        handle.shutdown();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    mod server_tests {
        use super::*;
        use crate::devices::Source;
        use crate::scanner::{ScanConfig, ScanMode, ScanStatus, Scanner};
        use crate::session::{ScanMeta, ScanSession};

        /// A minimal ONC RPC client over TCP.
        struct Client {
            s: TcpStream,
            xid: u32,
            uid: u32,
        }

        impl Client {
            fn connect(h: &MountHandle) -> Self {
                let s = TcpStream::connect(h.local_addr()).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                Self {
                    s,
                    xid: 1,
                    uid: 501,
                }
            }

            /// Sends a call and returns (accept_stat, body after it).
            fn call(&mut self, prog: u32, vers: u32, proc_: u32, args: &[u8]) -> (u32, Vec<u8>) {
                self.xid += 1;
                let mut w = XdrWriter::default();
                w.u32(self.xid);
                w.u32(0);
                w.u32(2);
                w.u32(prog);
                w.u32(vers);
                w.u32(proc_);
                // AUTH_SYS credential.
                let mut cred = XdrWriter::default();
                cred.u32(0);
                cred.opaque(b"localhost");
                cred.u32(self.uid);
                cred.u32(20);
                cred.u32(0);
                w.u32(1);
                w.opaque(&cred.buf);
                w.u32(0);
                w.u32(0);
                w.buf.extend_from_slice(args);
                // Split into two fragments to exercise record marking.
                let half = w.buf.len() / 2;
                let mut out = Vec::new();
                out.extend((half as u32).to_be_bytes());
                out.extend(&w.buf[..half]);
                out.extend((0x8000_0000u32 | (w.buf.len() - half) as u32).to_be_bytes());
                out.extend(&w.buf[half..]);
                self.s.write_all(&out).unwrap();
                let mut body = Vec::new();
                loop {
                    let mut hdr = [0u8; 4];
                    self.s.read_exact(&mut hdr).unwrap();
                    let h = u32::from_be_bytes(hdr);
                    let mut frag = vec![0u8; (h & 0x7FFF_FFFF) as usize];
                    self.s.read_exact(&mut frag).unwrap();
                    body.extend(frag);
                    if h & 0x8000_0000 != 0 {
                        break;
                    }
                }
                let mut r = XdrReader::new(&body);
                assert_eq!(r.u32(), Some(self.xid));
                assert_eq!(r.u32(), Some(1));
                assert_eq!(r.u32(), Some(0), "accepted");
                r.u32();
                r.opaque(400);
                let stat = r.u32().unwrap();
                (stat, body[r.pos..].to_vec())
            }

            fn nfs(&mut self, proc_: u32, args: &[u8]) -> Vec<u8> {
                let (stat, body) = self.call(NFS_PROGRAM, 3, proc_, args);
                assert_eq!(stat, 0);
                body
            }

            fn mnt(&mut self) -> Vec<u8> {
                let mut a = XdrWriter::default();
                a.opaque(b"/");
                let (stat, body) = self.call(MOUNT_PROGRAM, 3, 1, &a.buf);
                assert_eq!(stat, 0);
                let mut r = XdrReader::new(&body);
                assert_eq!(r.u32(), Some(MNT3_OK));
                let fh = r.opaque(64).unwrap().to_vec();
                assert_eq!(r.u32(), Some(1));
                assert_eq!(r.u32(), Some(1));
                fh
            }

            fn lookup(
                &mut self,
                dir: &[u8],
                name: &str,
            ) -> std::result::Result<(Vec<u8>, Fattr), u32> {
                let mut a = XdrWriter::default();
                a.opaque(dir);
                a.opaque(name.as_bytes());
                let body = self.nfs(3, &a.buf);
                let mut r = XdrReader::new(&body);
                let status = r.u32().unwrap();
                if status != NFS3_OK {
                    return Err(status);
                }
                let fh = r.opaque(64).unwrap().to_vec();
                assert_eq!(r.u32(), Some(1));
                let attr = Fattr::read(&mut r);
                Ok((fh, attr))
            }

            fn getattr(&mut self, fh: &[u8]) -> Fattr {
                let mut a = XdrWriter::default();
                a.opaque(fh);
                let body = self.nfs(1, &a.buf);
                let mut r = XdrReader::new(&body);
                assert_eq!(r.u32(), Some(NFS3_OK));
                Fattr::read(&mut r)
            }

            fn read(&mut self, fh: &[u8], offset: u64, count: u32) -> (Vec<u8>, bool) {
                let mut a = XdrWriter::default();
                a.opaque(fh);
                a.u64(offset);
                a.u32(count);
                let body = self.nfs(6, &a.buf);
                let mut r = XdrReader::new(&body);
                assert_eq!(r.u32(), Some(NFS3_OK));
                assert_eq!(r.u32(), Some(1));
                Fattr::read(&mut r);
                let n = r.u32().unwrap();
                let eof = r.u32().unwrap() != 0;
                let data = r.opaque(RTMAX as usize).unwrap().to_vec();
                assert_eq!(data.len(), n as usize);
                (data, eof)
            }

            fn read_all(&mut self, fh: &[u8], size: u64) -> Vec<u8> {
                let mut out = Vec::new();
                loop {
                    let (d, eof) = self.read(fh, out.len() as u64, 7000);
                    out.extend(d);
                    if eof {
                        break;
                    }
                    assert!(out.len() as u64 <= size);
                }
                out
            }

            /// READDIRPLUS through every page: (name, fileid, handle, attr).
            fn readdirplus(
                &mut self,
                dir: &[u8],
                maxcount: u32,
            ) -> Vec<(String, u64, Vec<u8>, Fattr)> {
                let mut out = Vec::new();
                let mut cookie = 0u64;
                let mut verf = [0u8; 8];
                loop {
                    let mut a = XdrWriter::default();
                    a.opaque(dir);
                    a.u64(cookie);
                    a.fixed(&verf);
                    a.u32(maxcount);
                    a.u32(maxcount);
                    let body = self.nfs(17, &a.buf);
                    let mut r = XdrReader::new(&body);
                    assert_eq!(r.u32(), Some(NFS3_OK));
                    assert_eq!(r.u32(), Some(1));
                    Fattr::read(&mut r);
                    verf.copy_from_slice(r.fixed(8).unwrap());
                    while r.u32() == Some(1) {
                        let fileid = r.u64().unwrap();
                        let name = String::from_utf8(r.opaque(255).unwrap().to_vec()).unwrap();
                        cookie = r.u64().unwrap();
                        assert_eq!(r.u32(), Some(1));
                        let attr = Fattr::read(&mut r);
                        assert_eq!(r.u32(), Some(1));
                        let fh = r.opaque(64).unwrap().to_vec();
                        out.push((name, fileid, fh, attr));
                    }
                    if r.u32() == Some(1) {
                        return out;
                    }
                }
            }
        }

        #[derive(Debug, Clone, Copy)]
        struct Fattr {
            ftype: u32,
            mode: u32,
            uid: u32,
            size: u64,
            fileid: u64,
            mtime: u32,
        }

        impl Fattr {
            fn read(r: &mut XdrReader<'_>) -> Self {
                let ftype = r.u32().unwrap();
                let mode = r.u32().unwrap();
                r.u32();
                let uid = r.u32().unwrap();
                r.u32();
                let size = r.u64().unwrap();
                r.u64();
                r.u64();
                r.u64();
                let fileid = r.u64().unwrap();
                r.u64();
                let mtime = r.u32().unwrap();
                r.u32();
                r.u64();
                Self {
                    ftype,
                    mode,
                    uid,
                    size,
                    fileid,
                    mtime,
                }
            }
        }

        /// A scanned synthetic APFS image and its fixture.
        fn apfs_ctx() -> (RecoveryContext, apfs_testgen::fixtures::Fixture) {
            let f = apfs_testgen::fixtures::standard();
            let source = Source::from_device(
                "apfs.img",
                Arc::new(bib_io::MemoryBlockDevice::new(f.image.clone())),
            )
            .unwrap();
            let mut session = ScanSession::in_memory().unwrap();
            let summary = Scanner::new(crate::default_registry())
                .run(
                    &source,
                    &ScanConfig {
                        mode: ScanMode::FastOnly,
                        ..ScanConfig::default()
                    },
                    &mut session,
                    &mut |_| {},
                )
                .unwrap();
            assert_eq!(summary.status, ScanStatus::Completed);
            let ctx =
                RecoveryContext::with_source(&crate::default_registry(), session, source, None)
                    .unwrap();
            (ctx, f)
        }

        #[test]
        fn mounts_looks_up_lists_and_reads_a_scanned_volume() {
            let (ctx, f) = apfs_ctx();
            let h = MountServer::start(ctx, MountOptions::default()).unwrap();
            assert!(h.local_addr().ip().is_loopback());
            assert_ne!(h.port(), 0);
            let mut c = Client::connect(&h);

            // NULL on both programs.
            assert_eq!(c.call(MOUNT_PROGRAM, 3, 0, &[]).0, 0);
            assert_eq!(c.call(NFS_PROGRAM, 3, 0, &[]).0, 0);
            // Wrong version / program.
            assert_eq!(c.call(NFS_PROGRAM, 4, 0, &[]).0, 2);
            assert_eq!(c.call(100_021, 4, 0, &[]).0, 1);

            // EXPORT lists "/".
            let (_, body) = c.call(MOUNT_PROGRAM, 3, 5, &[]);
            let mut r = XdrReader::new(&body);
            assert_eq!(r.u32(), Some(1));
            assert_eq!(r.opaque(1024), Some(&b"/"[..]));

            let root = c.mnt();
            assert_eq!(root.len(), FH_LEN);
            assert_eq!(&root[..8], &0u64.to_be_bytes());
            let ra = c.getattr(&root);
            assert_eq!(ra.ftype, 2);
            assert_eq!(ra.mode, 0o555);
            assert_eq!(ra.uid, 501);

            // Walk to a known file component by component.
            let (vol, va) = c.lookup(&root, &f.volume_name).unwrap();
            assert_eq!(va.ftype, 2);
            let (docs, _) = c.lookup(&vol, "Documents").unwrap();
            let want = f.files.get("Documents/readme.txt").expect("fixture file");
            let (fh, fa) = c.lookup(&docs, "readme.txt").unwrap();
            assert_eq!(fa.ftype, 1);
            assert_eq!(fa.mode, 0o444);
            assert_eq!(fa.size, want.len() as u64);
            assert!(fa.fileid > 1);
            assert!(fa.mtime > 0);
            assert_eq!(c.getattr(&fh).size, want.len() as u64);
            assert_eq!(&c.read_all(&fh, fa.size), want);
            // Reads past the end are empty with eof set.
            let (d, eof) = c.read(&fh, fa.size + 10, 100);
            assert!(d.is_empty() && eof);
            assert_eq!(c.lookup(&docs, "no-such-file").unwrap_err(), NFS3ERR_NOENT);
            assert_eq!(c.lookup(&fh, "x").unwrap_err(), NFS3ERR_NOTDIR);
            assert_eq!(c.lookup(&docs, "..").unwrap().0, vol);

            // READDIRPLUS (small pages force several round trips) matches the session.
            let listed = c.readdirplus(&docs, 600);
            let names: Vec<&str> = listed.iter().map(|(n, ..)| n.as_str()).collect();
            assert_eq!(names[0], ".");
            assert_eq!(names[1], "..");
            assert!(names.contains(&"readme.txt"));
            let rd = listed.iter().find(|(n, ..)| n == "readme.txt").unwrap();
            assert_eq!(rd.2, fh);
            assert_eq!(rd.3.size, want.len() as u64);
            // Names are unique, every READDIRPLUS handle is what LOOKUP returns, and every
            // file reads back like the fixture.
            let unique: std::collections::HashSet<&str> = names.iter().copied().collect();
            assert_eq!(unique.len(), names.len());
            for (name, fileid, child, attr) in &listed[2..] {
                let (looked, la) = c.lookup(&docs, name).unwrap();
                assert_eq!(&looked, child, "{name}");
                assert_eq!(la.fileid, *fileid, "{name}");
                if attr.ftype == 1 {
                    if let Some(bytes) = f.files.get(&format!("Documents/{name}")) {
                        assert_eq!(&c.read_all(child, attr.size), bytes, "{name}");
                    }
                }
            }

            // Writes are refused as a read-only filesystem.
            let mut a = XdrWriter::default();
            a.opaque(&docs);
            a.opaque(b"new.txt");
            a.u32(0); // UNCHECKED
            a.buf.extend([0u8; 24]); // empty sattr3
            let body = c.nfs(8, &a.buf);
            assert_eq!(&body[..4], &NFS3ERR_ROFS.to_be_bytes());
            let mut a = XdrWriter::default();
            a.opaque(&docs);
            a.opaque(b"readme.txt");
            let body = c.nfs(12, &a.buf);
            assert_eq!(&body[..4], &NFS3ERR_ROFS.to_be_bytes());
            assert_eq!(body.len(), 12);
            // The file is untouched.
            assert_eq!(c.lookup(&docs, "readme.txt").unwrap().0, fh);
            assert!(h.stats().rofs_refusals.load(Ordering::Relaxed) >= 2);

            // Bad and stale handles.
            let mut a = XdrWriter::default();
            a.opaque(&[1, 2, 3]);
            let body = c.nfs(1, &a.buf);
            assert_eq!(&body[..4], &NFS3ERR_BADHANDLE.to_be_bytes());
            // A bare entry id (the old 8-byte format) is malformed...
            let mut a = XdrWriter::default();
            a.opaque(&(1u64 << 40).to_be_bytes());
            let body = c.nfs(1, &a.buf);
            assert_eq!(&body[..4], &NFS3ERR_BADHANDLE.to_be_bytes());
            // ...and a guessed or tampered 16-byte handle fails its MAC.
            let mut forged = fh.clone();
            forged[7] ^= 1;
            let mut a = XdrWriter::default();
            a.opaque(&forged);
            let body = c.nfs(1, &a.buf);
            assert_eq!(&body[..4], &NFS3ERR_STALE.to_be_bytes());
            let mut a = XdrWriter::default();
            a.opaque(&[0u8; FH_LEN]);
            let body = c.nfs(6, &a.buf[..]);
            assert_eq!(&body[..4], &NFS3ERR_STALE.to_be_bytes());

            // FSINFO / FSSTAT / PATHCONF / ACCESS answer.
            for p in [18, 19, 20] {
                let mut a = XdrWriter::default();
                a.opaque(&root);
                assert_eq!(&c.nfs(p, &a.buf)[..4], &[0, 0, 0, 0]);
            }
            let mut a = XdrWriter::default();
            a.opaque(&fh);
            a.u32(0x3F);
            let body = c.nfs(4, &a.buf);
            let mut r = XdrReader::new(&body);
            assert_eq!(r.u32(), Some(NFS3_OK));
            assert_eq!(r.u32(), Some(1));
            Fattr::read(&mut r);
            assert_eq!(r.u32(), Some(ACCESS3_READ));

            drop(c);
            h.shutdown();
        }

        fn carved_ctx(hits: &[(u64, u64, &str)], img: Vec<u8>) -> RecoveryContext {
            use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
            let source =
                Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
            let spec = source.target(None).unwrap().spec;
            let mut session = ScanSession::in_memory().unwrap();
            session
                .put_scan_meta(&ScanMeta {
                    source_path: "mem".into(),
                    source_size: source.len(),
                    target: spec,
                    mode: ScanMode::CarveOnly,
                    history_id: None,
                    status: ScanStatus::Completed,
                    started_at: 1_700_000_000_000,
                    updated_at: 0,
                    finished_at: None,
                    metadata_mode: None,
                    carve_done: true,
                    carve_checkpoint: 0,
                    carve_total: 0,
                    error: None,
                })
                .unwrap();
            let carved: Vec<(CarvedFile, u64)> = hits
                .iter()
                .enumerate()
                .map(|(i, &(offset, size, name))| {
                    (
                        CarvedFile {
                            id: i as u64 + 1,
                            kind: SignatureKind::Jpeg,
                            category: FileCategory::Photo,
                            extension: "jpg",
                            mime_type: "image/jpeg",
                            offset,
                            size,
                            confidence: Confidence::High,
                            size_validated: true,
                            suggested_name: name.to_string(),
                            overlaps_known_extent: false,
                            known_extent_overlap_bytes: 0,
                        },
                        0,
                    )
                })
                .collect();
            session.insert_carved(&carved).unwrap();
            RecoveryContext::with_source(&crate::default_registry(), session, source, None).unwrap()
        }

        #[test]
        fn colliding_names_are_deduplicated_and_owner_is_enforced() {
            let mut img = vec![0u8; 64 << 10];
            img[4096..8192].fill(b'A');
            img[16384..20480].fill(b'B');
            img[24576..24676].fill(b'C');
            let ctx = carved_ctx(
                &[
                    (4096, 4096, "same.jpg"),
                    (16384, 4096, "same.jpg"),
                    (24576, 100, "we/ird.jpg"),
                ],
                img,
            );
            let h = MountServer::start(
                ctx,
                MountOptions {
                    owner: Some((501, 20)),
                    // The test client cannot bind a reserved port.
                    require_reserved_port: false,
                    ..MountOptions::default()
                },
            )
            .unwrap();
            let mut c = Client::connect(&h);
            let root = c.mnt();
            // Find the folder holding the carved files.
            let mut dir = root;
            loop {
                let l = c.readdirplus(&dir, 8192);
                let sub = l.iter().skip(2).find(|(_, _, _, a)| a.ftype == 2);
                match sub {
                    Some((_, _, fh, _)) => dir = fh.clone(),
                    None => break,
                }
            }
            let listed = c.readdirplus(&dir, 8192);
            let mut names: Vec<&str> = listed.iter().skip(2).map(|(n, ..)| n.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, vec!["same (1).jpg", "same.jpg", "we_ird.jpg"]);
            let (a, aa) = c.lookup(&dir, "same.jpg").unwrap();
            let (b, _) = c.lookup(&dir, "same (1).jpg").unwrap();
            assert_ne!(a, b);
            assert_eq!(aa.mode, 0o400);
            assert_eq!(aa.uid, 501);
            let ca = c.read_all(&a, 4096);
            let cb = c.read_all(&b, 4096);
            assert!(ca.iter().all(|&x| x == ca[0]) && cb.iter().all(|&x| x == cb[0]));
            assert_ne!(ca[0], cb[0]);
            // Another user is refused.
            c.uid = 777;
            assert_eq!(c.lookup(&dir, "same.jpg").unwrap_err(), NFS3ERR_ACCES);
            // GETATTR is refused too.
            let mut g = XdrWriter::default();
            g.opaque(&a);
            assert_eq!(&c.nfs(1, &g.buf)[..4], &NFS3ERR_ACCES.to_be_bytes());
            let mut a2 = XdrWriter::default();
            a2.opaque(&a);
            a2.u64(0);
            a2.u32(10);
            assert_eq!(&c.nfs(6, &a2.buf)[..4], &NFS3ERR_ACCES.to_be_bytes());
            // Root is allowed.
            c.uid = 0;
            assert!(c.lookup(&dir, "same.jpg").is_ok());

            // TOOSMALL when not even one entry fits.
            let mut a3 = XdrWriter::default();
            a3.opaque(&dir);
            a3.u64(0);
            a3.fixed(&[0u8; 8]);
            a3.u32(50);
            let body = c.nfs(16, &a3.buf);
            assert_eq!(&body[..4], &NFS3ERR_TOOSMALL.to_be_bytes());
            drop(c);
            h.shutdown();
        }

        #[test]
        fn refuses_non_loopback_binds_and_shuts_down_cleanly() {
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let opts = MountOptions {
                bind: "0.0.0.0:0".parse().unwrap(),
                ..MountOptions::default()
            };
            assert!(matches!(
                MountServer::start(ctx, opts),
                Err(EngineError::InvalidArgument(_))
            ));
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let h = MountServer::start(ctx, MountOptions::default()).unwrap();
            let addr = h.local_addr();
            let _idle = TcpStream::connect(addr).unwrap();
            let stop = h.stop_flag();
            stop.store(true, Ordering::Relaxed);
            h.wait();
            // Nothing listens any more.
            assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err());
            let cmd = mount_command(addr, "/", Path::new("/tmp/mnt point"));
            if cfg!(any(target_os = "linux", target_os = "macos")) {
                let cmd = cmd.unwrap();
                assert!(cmd
                    .iter()
                    .any(|a| a.contains(&format!("port={}", addr.port()))));
                assert_eq!(cmd.last().map(String::as_str), Some("/tmp/mnt point"));
            }
        }

        #[test]
        fn garbage_is_rejected_without_panicking() {
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let h = MountServer::start(ctx, MountOptions::default()).unwrap();
            let mut c = Client::connect(&h);
            // A long run of empty non-final fragments closes the connection.
            let mut s0 = TcpStream::connect(h.local_addr()).unwrap();
            s0.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            for _ in 0..(MAX_EMPTY_FRAGMENTS + 2) {
                let _ = s0.write_all(&0u32.to_be_bytes());
            }
            let mut b0 = [0u8; 4];
            assert!(matches!(s0.read(&mut b0), Ok(0) | Err(_)));
            // A READDIR asking for a 4 GiB reply is answered within the cap.
            let root = c.mnt();
            let mut a = XdrWriter::default();
            a.opaque(&root);
            a.u64(0);
            a.fixed(&[0u8; 8]);
            a.u32(u32::MAX);
            a.u32(u32::MAX);
            let (stat, body) = c.call(NFS_PROGRAM, 3, 17, &a.buf);
            assert_eq!(stat, 0);
            assert_eq!(&body[..4], &[0, 0, 0, 0]);
            assert!(body.len() <= MAX_DIR_REPLY as usize);
            // Truncated GETATTR arguments: GARBAGE_ARGS.
            assert_eq!(c.call(NFS_PROGRAM, 3, 1, &[0, 0]).0, 4);
            // Unknown procedure: PROC_UNAVAIL.
            assert_eq!(c.call(NFS_PROGRAM, 3, 99, &[]).0, 3);
            // An oversized record closes the connection instead of allocating.
            let mut s = TcpStream::connect(h.local_addr()).unwrap();
            s.write_all(&(0x8000_0000u32 | 0x7FFF_FFFF).to_be_bytes())
                .unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut b = [0u8; 4];
            assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
            // The server still answers others.
            assert_eq!(c.call(NFS_PROGRAM, 3, 0, &[]).0, 0);
            h.shutdown();
        }

        /// MOUNT `path`: (status, root handle on success).
        fn mnt_path(c: &mut Client, path: &str) -> (u32, Option<Vec<u8>>) {
            let mut a = XdrWriter::default();
            a.opaque(path.as_bytes());
            let (stat, body) = c.call(MOUNT_PROGRAM, 3, 1, &a.buf);
            assert_eq!(stat, 0);
            let mut r = XdrReader::new(&body);
            let status = r.u32().unwrap();
            let fh = (status == MNT3_OK).then(|| r.opaque(64).unwrap().to_vec());
            (status, fh)
        }

        #[test]
        fn secret_export_paths_are_neither_advertised_nor_guessable() {
            let secret = random_export_path();
            assert!(secret.starts_with("/bib-") && secret.len() == 5 + 32);
            assert_ne!(secret, random_export_path());
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let h = MountServer::start(
                ctx,
                MountOptions {
                    export_path: secret.clone(),
                    ..MountOptions::default()
                },
            )
            .unwrap();
            assert_eq!(h.export_path(), secret);
            let mut c = Client::connect(&h);
            // EXPORT: an empty list (no entry follows), never the secret path.
            let (stat, body) = c.call(MOUNT_PROGRAM, 3, 5, &[]);
            assert_eq!(stat, 0);
            assert_eq!(body, 0u32.to_be_bytes());
            assert!(!body.windows(5).any(|w| w == b"/bib-"));
            // `/` and wrong guesses are refused.
            assert_eq!(mnt_path(&mut c, "/"), (MNT3ERR_ACCES, None));
            assert_eq!(mnt_path(&mut c, "").0, MNT3ERR_ACCES);
            assert_eq!(mnt_path(&mut c, "/bib-0000").0, MNT3ERR_NOENT);
            let mut wrong = secret.clone();
            wrong.pop();
            wrong.push(if secret.ends_with('0') { '1' } else { '0' });
            assert_eq!(mnt_path(&mut c, &wrong).0, MNT3ERR_NOENT);
            // The exact secret mounts (a trailing slash is tolerated).
            let (status, fh) = mnt_path(&mut c, &secret);
            assert_eq!(status, MNT3_OK);
            assert!(fh.is_some());
            assert_eq!(mnt_path(&mut c, &format!("{secret}/")).0, MNT3_OK);
            drop(c);
            h.shutdown();

            // The default open export still mounts `/` and lists it.
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let h = MountServer::start(ctx, MountOptions::default()).unwrap();
            let mut c = Client::connect(&h);
            assert_eq!(mnt_path(&mut c, "/").0, MNT3_OK);
            let (_, body) = c.call(MOUNT_PROGRAM, 3, 5, &[]);
            let mut r = XdrReader::new(&body);
            assert_eq!(r.u32(), Some(1));
            assert_eq!(r.opaque(64), Some(&b"/"[..]));
            drop(c);
            h.shutdown();
        }

        #[cfg(unix)]
        #[test]
        fn owner_restricted_servers_refuse_unprivileged_source_ports() {
            let ctx = carved_ctx(&[(0, 10, "a.jpg")], vec![1u8; 4096]);
            let h = MountServer::start(
                ctx,
                MountOptions {
                    owner: Some((501, 20)),
                    require_reserved_port: true,
                    ..MountOptions::default()
                },
            )
            .unwrap();
            // This test process binds an ephemeral (unreserved) port: the server drops it
            // before reading anything, so no forged AUTH_SYS credential is ever looked at.
            let mut s = TcpStream::connect(h.local_addr()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = s.write_all(&(0x8000_0000u32 | 40).to_be_bytes());
            let mut b = [0u8; 4];
            assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
            h.shutdown();
        }

        #[test]
        fn a_lone_volume_root_folder_is_flattened_into_the_mount_root() {
            use bib_fs::{EntrySource, FsEntry, RecoveryHealth};
            let img = vec![0u8; 64 << 10];
            let source =
                Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
            let mut session = ScanSession::in_memory().unwrap();
            let spec = source.target(None).unwrap().spec;
            session
                .put_scan_meta(&ScanMeta {
                    source_path: "mem".into(),
                    source_size: source.len(),
                    target: spec,
                    mode: ScanMode::FastOnly,
                    history_id: None,
                    status: ScanStatus::Completed,
                    started_at: 1_700_000_000_000,
                    updated_at: 0,
                    finished_at: None,
                    metadata_mode: None,
                    carve_done: false,
                    carve_checkpoint: 0,
                    carve_total: 0,
                    error: None,
                })
                .unwrap();
            let e =
                |id: u64, parent: Option<u64>, name: &str, path: &str, kind: EntryKind| FsEntry {
                    id,
                    parent_id: parent,
                    name: name.into(),
                    path: path.into(),
                    kind,
                    size: 0,
                    created: None,
                    modified: None,
                    accessed: None,
                    deleted: false,
                    source: EntrySource::Live,
                    health: RecoveryHealth::Intact,
                    extents: Vec::new(),
                    fs_meta: serde_json::Value::Null,
                };
            session
                .insert_fs_entries(&[
                    e(2, None, "/", "/", EntryKind::Directory),
                    e(10, Some(2), "Users", "/Users", EntryKind::Directory),
                    e(11, Some(2), "notes.txt", "/notes.txt", EntryKind::File),
                ])
                .unwrap();
            let ctx =
                RecoveryContext::with_source(&crate::default_registry(), session, source, None)
                    .unwrap();
            let h = MountServer::start(ctx, MountOptions::default()).unwrap();
            let mut c = Client::connect(&h);
            let root = c.mnt();
            let listed = c.readdirplus(&root, 8192);
            let mut names: Vec<&str> = listed.iter().skip(2).map(|(n, ..)| n.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, vec!["Users", "notes.txt"]);
            let (users, _) = c.lookup(&root, "Users").unwrap();
            // ".." of a top-level folder is the mount root itself.
            assert_eq!(c.lookup(&users, "..").unwrap().0, root);
            assert_eq!(c.lookup(&root, "_").unwrap_err(), NFS3ERR_NOENT);
            drop(c);
            h.shutdown();
        }
    }
}
