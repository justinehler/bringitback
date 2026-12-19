//! Loopback-only, read-only WebDAV server for driver-free virtual mounting.
//!
//! [`WebDavServer`] serves a [`RecoveryContext`] over HTTP/1.1 + RFC 4918 WebDAV on
//! `127.0.0.1` (an ephemeral port by default) under an unguessable per-mount
//! `/bib-<token>` prefix. Windows' built-in `WebClient` Mini-Redirector (via `net use`),
//! macOS Finder, `davfs2`, and standard HTTP/WebDAV tools can browse and stream recovered
//! files directly from the source drive without writing anything to disk or installing a
//! kernel driver.
//!
//! Security & resource bounds:
//! * **Loopback only.** Refuses to bind non-loopback addresses and drops connections from
//!   non-loopback peers.
//! * **Unguessable mount prefix.** Every request must target `/bib-<token>` (checked in
//!   constant time); requests outside the prefix receive `404 Not Found`.
//! * **Read-only.** All mutating HTTP/WebDAV methods (`PUT`, `POST`, `DELETE`, `MKCOL`,
//!   `COPY`, `MOVE`, `PROPPATCH`, `LOCK`, `UNLOCK`, `PATCH`) are rejected with
//!   `403 Forbidden`.
//! * **Traversal rejection.** Any request path containing `..`, `.`, `\`, or NUL bytes
//!   (raw or percent-encoded) is rejected with `403 Forbidden`.
//! * **Bounded.** Request headers are capped at 64 KiB, `PROPFIND` bodies at 64 KiB,
//!   connections have 30-second idle/stall/write timeouts, concurrent worker threads are
//!   bounded, and file downloads stream in 64 KiB chunks directly from [`ContentReader`].

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::error::{EngineError, Result};
use crate::mount::{
    lock, normalize_export, random_export_path, Backend, LocCache, MountStats, Node, NodeKind,
};
use crate::preview::{ContentReader, RecoveryContext};
use crate::session::ContentLocation;

/// Maximum HTTP request header block size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP request header line count.
const MAX_HEADERS: usize = 128;
/// Maximum `PROPFIND` request body size drained on keep-alive connections (64 KiB).
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Streaming chunk size for `GET` responses (64 KiB).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Poll interval for checking the shutdown flag while waiting for network I/O.
const POLL: Duration = Duration::from_millis(100);
/// Idle timeout waiting for the next request on a keep-alive connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Stall timeout waiting for bytes within an in-progress request.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Write timeout for sending response headers/chunks.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Options for [`WebDavServer::start_with_options`].
#[derive(Debug, Clone)]
pub struct WebDavOptions {
    /// Address to listen on. Must be a loopback address; defaults to `127.0.0.1:0`.
    pub bind: SocketAddr,
    /// Per-mount unguessable URL prefix (e.g., `/bib-<32 hex digits>`). If `"/"` or
    /// empty, a fresh random `/bib-<token>` prefix is generated automatically.
    pub mount_path: String,
    /// Maximum number of concurrent client connection worker threads.
    pub max_connections: usize,
}

impl Default for WebDavOptions {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mount_path: random_export_path(),
            max_connections: 32,
        }
    }
}

/// A running loopback-only, read-only WebDAV server.
///
/// Stop the server explicitly with [`WebDavServer::stop`] or [`WebDavServer::shutdown`],
/// or let [`Drop`] shut it down cleanly.
pub struct WebDavServer {
    addr: SocketAddr,
    mount_path: String,
    stop: Arc<AtomicBool>,
    stats: Arc<MountStats>,
    acceptor: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for WebDavServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavServer")
            .field("addr", &self.addr)
            .field("mount_path", &self.mount_path)
            .field("stopped", &self.is_stopped())
            .field("stats", &self.stats)
            .finish()
    }
}

impl WebDavServer {
    /// Starts a loopback read-only WebDAV server for `ctx` with default options
    /// (`127.0.0.1:0` and a fresh random `/bib-<token>` prefix).
    pub fn start(ctx: RecoveryContext) -> Result<Self> {
        Self::start_with_options(ctx, WebDavOptions::default())
    }

    /// Starts a loopback read-only WebDAV server for `ctx` with the given `opts`.
    pub fn start_with_options(ctx: RecoveryContext, opts: WebDavOptions) -> Result<Self> {
        if !opts.bind.ip().is_loopback() {
            return Err(EngineError::InvalidArgument(format!(
                "the WebDAV server only listens on loopback addresses, not {}",
                opts.bind.ip()
            )));
        }
        let mount_path = normalize_mount_path(&opts.mount_path);
        let mount_segment = mount_path.trim_start_matches('/').to_string();
        let default_time = ctx
            .session()
            .scan_meta()?
            .map(|m| m.started_at)
            .unwrap_or(0);
        let reader = ctx.content_reader();
        let backend = Backend::new(ctx)?;
        let listener = TcpListener::bind(opts.bind)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(MountStats::default());
        let shared = Arc::new(Shared {
            backend: Mutex::new(backend),
            reader,
            locs: Mutex::new(LocCache::default()),
            mount_path: mount_path.clone(),
            mount_segment,
            default_time,
            stats: Arc::clone(&stats),
        });
        let stop_t = Arc::clone(&stop);
        let max_conn = opts.max_connections.max(1);
        let acceptor = std::thread::Builder::new()
            .name("bib-webdav-accept".into())
            .spawn(move || accept_loop(listener, shared, stop_t, max_conn))?;
        Ok(Self {
            addr,
            mount_path,
            stop,
            stats,
            acceptor: Mutex::new(Some(acceptor)),
        })
    }

    /// The bound loopback socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The bound loopback TCP port.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The normalized mount path prefix without a trailing slash (e.g. `/bib-<token>`).
    pub fn mount_path(&self) -> &str {
        &self.mount_path
    }

    /// The full root WebDAV URL (`http://127.0.0.1:<port>/bib-<token>/`).
    pub fn url(&self) -> String {
        format!("http://{}{}/", self.addr, self.mount_path)
    }

    /// The flag that stops the server when set to `true`.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Live request/byte/refusal counters.
    pub fn stats(&self) -> &MountStats {
        &self.stats
    }

    /// `true` once the server has stopped or been signaled to stop.
    pub fn is_stopped(&self) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return true;
        }
        lock(&self.acceptor)
            .as_ref()
            .is_none_or(|t| t.is_finished())
    }

    /// Stops accepting connections, signals active workers to exit, and waits for all
    /// server threads to finish. Safe to call multiple times.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let handle = lock(&self.acceptor).take();
        if let Some(t) = handle {
            let _ = t.join();
        }
    }

    /// Consumes the server and stops it cleanly.
    pub fn shutdown(self) {
        self.stop();
    }

    /// Blocks until the server stops (after another thread sets [`Self::stop_flag`]).
    pub fn wait(self) {
        let handle = lock(&self.acceptor).take();
        if let Some(t) = handle {
            let _ = t.join();
        }
    }
}

impl Drop for WebDavServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Ensures the WebDAV mount path is always a single non-empty token segment like
/// `/bib-<token>` containing only RFC 3986 unreserved characters (`[A-Za-z0-9._~-]`,
/// never bare `/`, `.`, or `..`) so it can never inject XML or path metacharacters.
fn normalize_mount_path(raw: &str) -> String {
    let norm = normalize_export(raw);
    let trimmed = norm.trim_start_matches('/');
    let all_unreserved = trimmed.bytes().all(|b| {
        matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'~' | b'-'
        )
    });
    if trimmed.is_empty() || !all_unreserved || trimmed == "." || trimmed == ".." {
        random_export_path()
    } else {
        format!("/{trimmed}")
    }
}

struct Shared {
    backend: Mutex<Backend>,
    reader: ContentReader,
    locs: Mutex<LocCache>,
    mount_path: String,
    mount_segment: String,
    default_time: i64,
    stats: Arc<MountStats>,
}

impl Shared {
    fn location(&self, id: u64) -> Option<Arc<ContentLocation>> {
        if let Some(loc) = lock(&self.locs).get(id) {
            return Some(loc);
        }
        let loc = Arc::new(lock(&self.backend).location(id).ok()?);
        lock(&self.locs).put(id, Arc::clone(&loc));
        Some(loc)
    }

    fn resolve_path(&self, rel_segments: &[String]) -> Result<Option<(Node, Vec<String>)>> {
        let mut be = lock(&self.backend);
        let mut current = be.root();
        let mut canonical = Vec::with_capacity(rel_segments.len());
        for seg in rel_segments {
            if current.kind != NodeKind::Dir {
                return Ok(None);
            }
            let listing = be.listing(current.id)?;
            let Some(&idx) = listing.by_name.get(seg) else {
                return Ok(None);
            };
            let Some(child) = listing.entries.get(idx).cloned() else {
                return Ok(None);
            };
            canonical.push(child.name.clone());
            current = child;
        }
        Ok(Some((current, canonical)))
    }

    fn list_dir(&self, id: u64) -> Result<Vec<Node>> {
        let mut be = lock(&self.backend);
        let listing = be.listing(id)?;
        Ok(listing.entries.clone())
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>, stop: Arc<AtomicBool>, max: usize) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                workers.retain(|w| !w.is_finished());
                if !peer.ip().is_loopback() || active.load(Ordering::Relaxed) >= max {
                    drop(stream);
                    continue;
                }
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let shared = Arc::clone(&shared);
                let stop = Arc::clone(&stop);
                let active_c = Arc::clone(&active);
                active.fetch_add(1, Ordering::Relaxed);
                let spawned = std::thread::Builder::new()
                    .name("bib-webdav-conn".into())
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

// ---------------------------------------------------------------------- HTTP/1.1

#[derive(Debug)]
struct HttpRequest {
    method: String,
    target: String,
    keep_alive: bool,
    depth: Option<String>,
    range: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

enum ReadOutcome {
    Request(HttpRequest),
    Eof,
    ErrorResponse(&'static str),
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_more(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    stop: &AtomicBool,
    last_activity: &mut Instant,
    timeout: Duration,
) -> std::io::Result<usize> {
    let mut tmp = [0u8; 4096];
    loop {
        if stop.load(Ordering::Relaxed) || last_activity.elapsed() >= timeout {
            return Ok(0);
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Ok(0),
            Ok(n) => {
                if let Some(slice) = tmp.get(..n) {
                    buf.extend_from_slice(slice);
                }
                *last_activity = Instant::now();
                return Ok(n);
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
}

fn read_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    stop: &AtomicBool,
) -> std::io::Result<ReadOutcome> {
    let mut last = Instant::now();
    let header_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(ReadOutcome::ErrorResponse(
                "431 Request Header Fields Too Large",
            ));
        }
        let timeout = if buf.is_empty() {
            IDLE_TIMEOUT
        } else {
            STALL_TIMEOUT
        };
        let n = read_more(stream, buf, stop, &mut last, timeout)?;
        if n == 0 {
            return Ok(ReadOutcome::Eof);
        }
    };
    if header_end > MAX_HEADER_BYTES {
        return Ok(ReadOutcome::ErrorResponse(
            "431 Request Header Fields Too Large",
        ));
    }
    let header_bytes: Vec<u8> = buf.drain(..header_end + 4).collect();
    let header_slice = header_bytes.get(..header_end).unwrap_or_default();
    let Ok(header_str) = std::str::from_utf8(header_slice) else {
        return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
    };
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
    };
    let mut parts = req_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
    };
    let http_1_1 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Ok(ReadOutcome::ErrorResponse("505 HTTP Version Not Supported"));
        }
    };
    let mut keep_alive = http_1_1;
    let mut depth = None;
    let mut range = None;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Ok(ReadOutcome::ErrorResponse(
                "431 Request Header Fields Too Large",
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match name_lower.as_str() {
            "connection" => {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        keep_alive = false;
                    } else if t.eq_ignore_ascii_case("keep-alive") && !http_1_1 {
                        keep_alive = true;
                    }
                }
            }
            "depth" => {
                depth = Some(val.to_string());
            }
            "range" => {
                range = Some(val.to_string());
            }
            "content-length" => {
                let Ok(len) = val.parse::<u64>() else {
                    return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
                };
                if let Some(prev) = content_length {
                    if prev != len {
                        return Ok(ReadOutcome::ErrorResponse("400 Bad Request"));
                    }
                }
                content_length = Some(len);
            }
            "transfer-encoding"
                if val
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("chunked")) =>
            {
                chunked = true;
            }
            _ => {}
        }
    }
    Ok(ReadOutcome::Request(HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        keep_alive,
        depth,
        range,
        content_length,
        chunked,
    }))
}

/// Drains a fixed-length body (bounded by `MAX_BODY_BYTES`) so keep-alive stays aligned.
fn drain_fixed_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    len: usize,
    stop: &AtomicBool,
) -> std::io::Result<bool> {
    let mut remaining = len;
    let mut last = Instant::now();
    while remaining > 0 {
        if !buf.is_empty() {
            let take = remaining.min(buf.len());
            buf.drain(..take);
            remaining -= take;
            continue;
        }
        let n = read_more(stream, buf, stop, &mut last, STALL_TIMEOUT)?;
        if n == 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Drains a chunked request body up to `MAX_BODY_BYTES`. Returns `Ok(Some(true))` on clean
/// completion, `Ok(Some(false))` if the cap is exceeded, and `Ok(None)` on EOF/syntax error.
fn drain_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    stop: &AtomicBool,
) -> std::io::Result<Option<bool>> {
    let mut total = 0usize;
    let mut last = Instant::now();
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > MAX_HEADER_BYTES {
                return Ok(None);
            }
            if read_more(stream, buf, stop, &mut last, STALL_TIMEOUT)? == 0 {
                return Ok(None);
            }
        };
        let line_bytes: Vec<u8> = buf.drain(..line_end + 2).collect();
        let line_str = std::str::from_utf8(line_bytes.get(..line_end).unwrap_or_default())
            .ok()
            .and_then(|s| s.split(';').next())
            .map(str::trim);
        let Some(size_hex) = line_str else {
            return Ok(None);
        };
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return Ok(None);
        };
        if chunk_len == 0 {
            // Drain trailing CRLF (or trailer headers ending with CRLFCRLF).
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    return Ok(Some(true));
                }
                if let Some(pos) = find_header_end(buf) {
                    buf.drain(..pos + 4);
                    return Ok(Some(true));
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Ok(None);
                }
                if read_more(stream, buf, stop, &mut last, STALL_TIMEOUT)? == 0 {
                    return Ok(None);
                }
            }
        }
        total = total.saturating_add(chunk_len);
        if total > MAX_BODY_BYTES {
            return Ok(Some(false));
        }
        let need = chunk_len.saturating_add(2);
        if !drain_fixed_body(stream, buf, need, stop)? {
            return Ok(None);
        }
    }
}

fn serve_connection(mut stream: TcpStream, shared: &Shared, stop: &AtomicBool) {
    let _ = stream.set_read_timeout(Some(POLL));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(4096);
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let req = match read_request(&mut stream, &mut buf, stop) {
            Ok(ReadOutcome::Request(r)) => r,
            Ok(ReadOutcome::Eof) | Err(_) => break,
            Ok(ReadOutcome::ErrorResponse(status)) => {
                let _ = write_simple(&mut stream, status, false, &[], b"");
                break;
            }
        };
        shared.stats.calls.fetch_add(1, Ordering::Relaxed);
        let keep_alive = handle_request(&mut stream, &mut buf, shared, &req, stop).unwrap_or(false);
        if !keep_alive {
            break;
        }
    }
}

fn is_mutating_method(method: &str) -> bool {
    matches!(
        method,
        "PUT"
            | "POST"
            | "DELETE"
            | "MKCOL"
            | "COPY"
            | "MOVE"
            | "PROPPATCH"
            | "LOCK"
            | "UNLOCK"
            | "PATCH"
    )
}

fn handle_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    shared: &Shared,
    req: &HttpRequest,
    stop: &AtomicBool,
) -> std::io::Result<bool> {
    if is_mutating_method(&req.method) {
        shared.stats.rofs_refusals.fetch_add(1, Ordering::Relaxed);
        let has_body = req.chunked || req.content_length.unwrap_or(0) > 0;
        let ka = req.keep_alive && !has_body;
        write_simple(
            stream,
            "403 Forbidden",
            ka,
            &[("Allow", "OPTIONS, GET, HEAD, PROPFIND")],
            b"Read-only recovery mount\n",
        )?;
        return Ok(ka);
    }

    if !matches!(req.method.as_str(), "OPTIONS" | "PROPFIND" | "GET" | "HEAD") {
        let has_body = req.chunked || req.content_length.unwrap_or(0) > 0;
        let ka = req.keep_alive && !has_body;
        write_simple(
            stream,
            "405 Method Not Allowed",
            ka,
            &[("Allow", "OPTIONS, GET, HEAD, PROPFIND")],
            b"",
        )?;
        return Ok(ka);
    }

    // Drain any small request body (e.g. PROPFIND XML) to keep HTTP/1.1 framing aligned.
    if req.chunked {
        match drain_chunked_body(stream, buf, stop)? {
            Some(true) => {}
            Some(false) => {
                write_simple(stream, "413 Payload Too Large", false, &[], b"")?;
                return Ok(false);
            }
            None => {
                write_simple(stream, "400 Bad Request", false, &[], b"")?;
                return Ok(false);
            }
        }
    } else if let Some(cl) = req.content_length {
        if cl > MAX_BODY_BYTES as u64 {
            write_simple(stream, "413 Payload Too Large", false, &[], b"")?;
            return Ok(false);
        }
        let cl_usize = usize::try_from(cl).unwrap_or(usize::MAX);
        if cl_usize > 0 && !drain_fixed_body(stream, buf, cl_usize, stop)? {
            return Ok(false);
        }
    }

    let rel_segments = match parse_request_path(&req.target, &shared.mount_segment) {
        Ok(segs) => segs,
        Err(PathError::BadRequest) => {
            write_simple(stream, "400 Bad Request", false, &[], b"")?;
            return Ok(false);
        }
        Err(PathError::Forbidden) => {
            write_simple(stream, "403 Forbidden", req.keep_alive, &[], b"")?;
            return Ok(req.keep_alive);
        }
        Err(PathError::NotFound) => {
            write_simple(stream, "404 Not Found", req.keep_alive, &[], b"")?;
            return Ok(req.keep_alive);
        }
    };

    match req.method.as_str() {
        "OPTIONS" => {
            // Confirm the path exists within the mount before answering 200 OK.
            match shared.resolve_path(&rel_segments) {
                Ok(Some(_)) => {
                    write_simple(
                        stream,
                        "200 OK",
                        req.keep_alive,
                        &[
                            ("DAV", "1, 2"),
                            ("MS-Author-Via", "DAV"),
                            ("Allow", "OPTIONS, GET, HEAD, PROPFIND"),
                            ("Accept-Ranges", "bytes"),
                        ],
                        b"",
                    )?;
                    Ok(req.keep_alive)
                }
                Ok(None) => {
                    write_simple(stream, "404 Not Found", req.keep_alive, &[], b"")?;
                    Ok(req.keep_alive)
                }
                Err(_) => {
                    write_simple(
                        stream,
                        "500 Internal Server Error",
                        req.keep_alive,
                        &[],
                        b"",
                    )?;
                    Ok(req.keep_alive)
                }
            }
        }
        "PROPFIND" => handle_propfind(stream, shared, req, &rel_segments),
        "GET" => handle_get_or_head(stream, shared, req, &rel_segments, false, stop),
        "HEAD" => handle_get_or_head(stream, shared, req, &rel_segments, true, stop),
        _ => {
            write_simple(
                stream,
                "405 Method Not Allowed",
                req.keep_alive,
                &[("Allow", "OPTIONS, GET, HEAD, PROPFIND")],
                b"",
            )?;
            Ok(req.keep_alive)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Depth {
    Zero,
    One,
}

fn parse_depth(raw: Option<&str>) -> std::result::Result<Depth, &'static str> {
    match raw.map(str::trim) {
        Some("0") => Ok(Depth::Zero),
        Some("1") | None => Ok(Depth::One),
        Some(v) if v.eq_ignore_ascii_case("infinity") => Err("403 Forbidden"),
        Some(_) => Err("400 Bad Request"),
    }
}

fn handle_propfind(
    stream: &mut TcpStream,
    shared: &Shared,
    req: &HttpRequest,
    rel_segments: &[String],
) -> std::io::Result<bool> {
    let depth = match parse_depth(req.depth.as_deref()) {
        Ok(d) => d,
        Err(status) => {
            write_simple(stream, status, req.keep_alive, &[], b"")?;
            return Ok(req.keep_alive);
        }
    };
    let (node, canonical) = match shared.resolve_path(rel_segments) {
        Ok(Some(v)) => v,
        Ok(None) => {
            write_simple(stream, "404 Not Found", req.keep_alive, &[], b"")?;
            return Ok(req.keep_alive);
        }
        Err(_) => {
            write_simple(
                stream,
                "500 Internal Server Error",
                req.keep_alive,
                &[],
                b"",
            )?;
            return Ok(req.keep_alive);
        }
    };

    let mut xml = String::with_capacity(512);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
    xml.push_str("<D:multistatus xmlns:D=\"DAV:\">");
    append_propfind_response(
        &mut xml,
        &shared.mount_path,
        &canonical,
        &node,
        shared.default_time,
    );
    if depth == Depth::One && node.kind == NodeKind::Dir {
        let children = match shared.list_dir(node.id) {
            Ok(c) => c,
            Err(_) => {
                write_simple(
                    stream,
                    "500 Internal Server Error",
                    req.keep_alive,
                    &[],
                    b"",
                )?;
                return Ok(req.keep_alive);
            }
        };
        let mut child_path = canonical;
        for child in &children {
            child_path.push(child.name.clone());
            append_propfind_response(
                &mut xml,
                &shared.mount_path,
                &child_path,
                child,
                shared.default_time,
            );
            child_path.pop();
        }
    }
    xml.push_str("</D:multistatus>");

    write_simple(
        stream,
        "207 Multi-Status",
        req.keep_alive,
        &[("Content-Type", "application/xml; charset=\"utf-8\"")],
        xml.as_bytes(),
    )?;
    Ok(req.keep_alive)
}

fn append_propfind_response(
    out: &mut String,
    mount_path: &str,
    segments: &[String],
    node: &Node,
    default_time: i64,
) {
    let href = build_href(mount_path, segments, node.kind == NodeKind::Dir);
    let display_name = if node.id == 0 {
        "BringItBack"
    } else {
        node.name.as_str()
    };
    let mtime = node.mtime.unwrap_or(default_time);
    let ctime = node.ctime.or(node.mtime).unwrap_or(default_time);
    let last_mod = format_http_date(mtime);
    let created = format_rfc3339(ctime);
    let etag = build_etag(node, default_time);

    out.push_str("<D:response>");
    out.push_str("<D:href>");
    xml_escape_into(&href, out);
    out.push_str("</D:href>");
    out.push_str("<D:propstat><D:prop>");
    out.push_str("<D:displayname>");
    xml_escape_into(display_name, out);
    out.push_str("</D:displayname>");
    match node.kind {
        NodeKind::Dir => {
            out.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
            out.push_str("<D:getcontentlength>0</D:getcontentlength>");
        }
        NodeKind::File => {
            out.push_str("<D:resourcetype/>");
            out.push_str("<D:getcontentlength>");
            out.push_str(&node.size.to_string());
            out.push_str("</D:getcontentlength>");
            out.push_str("<D:getcontenttype>");
            out.push_str(mime_for_name(&node.name));
            out.push_str("</D:getcontenttype>");
        }
    }
    out.push_str("<D:getlastmodified>");
    out.push_str(&last_mod);
    out.push_str("</D:getlastmodified>");
    out.push_str("<D:creationdate>");
    out.push_str(&created);
    out.push_str("</D:creationdate>");
    out.push_str("<D:getetag>");
    xml_escape_into(&etag, out);
    out.push_str("</D:getetag>");
    out.push_str("<D:isreadonly>true</D:isreadonly>");
    out.push_str("</D:prop>");
    out.push_str("<D:status>HTTP/1.1 200 OK</D:status>");
    out.push_str("</D:propstat></D:response>");
}

fn handle_get_or_head(
    stream: &mut TcpStream,
    shared: &Shared,
    req: &HttpRequest,
    rel_segments: &[String],
    head_only: bool,
    stop: &AtomicBool,
) -> std::io::Result<bool> {
    let (node, _) = match shared.resolve_path(rel_segments) {
        Ok(Some(v)) => v,
        Ok(None) => {
            write_simple(stream, "404 Not Found", req.keep_alive, &[], b"")?;
            return Ok(req.keep_alive);
        }
        Err(_) => {
            write_simple(
                stream,
                "500 Internal Server Error",
                req.keep_alive,
                &[],
                b"",
            )?;
            return Ok(req.keep_alive);
        }
    };

    let mtime = node.mtime.unwrap_or(shared.default_time);
    let last_mod = format_http_date(mtime);
    let etag = build_etag(&node, shared.default_time);

    if node.kind == NodeKind::Dir {
        write_simple(
            stream,
            "200 OK",
            req.keep_alive,
            &[
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Accept-Ranges", "bytes"),
                ("ETag", &etag),
                ("Last-Modified", &last_mod),
            ],
            b"",
        )?;
        return Ok(req.keep_alive);
    }

    let range = match req.range.as_deref() {
        Some(r) => parse_range(r, node.size),
        None => RangeOutcome::Full,
    };

    let (status, start, len, content_range) = match range {
        RangeOutcome::Full => ("200 OK", 0u64, node.size, None),
        RangeOutcome::Partial { start, end } => {
            let len = end.saturating_sub(start).saturating_add(1);
            (
                "206 Partial Content",
                start,
                len,
                Some(format!("bytes {start}-{end}/{}", node.size)),
            )
        }
        RangeOutcome::Unsatisfiable => {
            let cr = format!("bytes */{}", node.size);
            write_simple(
                stream,
                "416 Range Not Satisfiable",
                req.keep_alive,
                &[("Content-Range", &cr), ("Accept-Ranges", "bytes")],
                b"",
            )?;
            return Ok(req.keep_alive);
        }
    };

    // Resolve the content location before writing headers when we will stream bytes.
    let loc = if !head_only && len > 0 {
        match shared.location(node.id) {
            Some(l) => Some(l),
            None => {
                write_simple(
                    stream,
                    "500 Internal Server Error",
                    req.keep_alive,
                    &[],
                    b"",
                )?;
                return Ok(req.keep_alive);
            }
        }
    } else {
        None
    };

    let mime = mime_for_name(&node.name);
    let conn = if req.keep_alive {
        "keep-alive"
    } else {
        "close"
    };
    let mut header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {mime}\r\n\
         Content-Length: {len}\r\n\
         Accept-Ranges: bytes\r\n\
         ETag: {etag}\r\n\
         Last-Modified: {last_mod}\r\n\
         Connection: {conn}\r\n"
    );
    if let Some(cr) = &content_range {
        header.push_str("Content-Range: ");
        header.push_str(cr);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;

    if head_only || len == 0 {
        return Ok(req.keep_alive);
    }

    let Some(loc) = loc else {
        return Ok(false);
    };

    let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
    let mut offset = start;
    let mut remaining = len;
    while remaining > 0 {
        if stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let want = usize::try_from(remaining.min(STREAM_CHUNK_SIZE as u64)).unwrap_or(0);
        let Some(dst) = chunk.get_mut(..want) else {
            return Ok(false);
        };
        match shared.reader.read_location(&loc, offset, dst) {
            Ok(0) => {
                // Early EOF after headers were already sent: close connection so client
                // doesn't wait forever for remaining bytes.
                return Ok(false);
            }
            Ok(n) => {
                let Some(written) = chunk.get(..n) else {
                    return Ok(false);
                };
                stream.write_all(written)?;
                shared
                    .stats
                    .bytes_read
                    .fetch_add(n as u64, Ordering::Relaxed);
                offset = offset.saturating_add(n as u64);
                remaining = remaining.saturating_sub(n as u64);
            }
            Err(_) => {
                return Ok(false);
            }
        }
    }
    Ok(req.keep_alive)
}

fn write_simple(
    stream: &mut TcpStream,
    status: &str,
    keep_alive: bool,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut out = String::with_capacity(256);
    out.push_str("HTTP/1.1 ");
    out.push_str(status);
    out.push_str("\r\n");
    for &(k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("Content-Length: ");
    out.push_str(&body.len().to_string());
    out.push_str("\r\nConnection: ");
    out.push_str(conn);
    out.push_str("\r\n\r\n");
    stream.write_all(out.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------- URI, Range, XML, Dates

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathError {
    BadRequest,
    Forbidden,
    NotFound,
}

/// Parses and validates an HTTP request-target against the required per-mount token
/// segment. Returns the decoded path segments relative to the mount root.
fn parse_request_path(
    target: &str,
    mount_segment: &str,
) -> std::result::Result<Vec<String>, PathError> {
    if target.is_empty() || target.len() > 8192 {
        return Err(PathError::BadRequest);
    }
    // Strip query string / fragment if present.
    let without_query = target.split(['?', '#']).next().unwrap_or(target);

    // Support absolute-URI form (`http://127.0.0.1:port/bib-token/...`) used by some
    // WebDAV clients, while rejecting non-http schemes.
    let raw_path = if without_query.starts_with('/') {
        without_query
    } else if let Some(rest) = without_query
        .strip_prefix("http://")
        .or_else(|| without_query.strip_prefix("HTTP://"))
    {
        match rest.find('/') {
            Some(idx) => rest.get(idx..).ok_or(PathError::BadRequest)?,
            None => "/",
        }
    } else {
        return Err(PathError::BadRequest);
    };

    // Reject raw backslashes and NULs immediately (before prefix check).
    if raw_path.contains('\\') || raw_path.contains('\0') {
        return Err(PathError::Forbidden);
    }

    let mut decoded_segments = Vec::new();
    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = percent_decode_segment(raw_seg)?;
        if seg == "."
            || seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
            || seg.contains('\0')
        {
            return Err(PathError::Forbidden);
        }
        decoded_segments.push(seg);
    }

    let Some((first, rest)) = decoded_segments.split_first() else {
        return Err(PathError::NotFound);
    };
    if !crate::util::ct_eq(first.as_bytes(), mount_segment.as_bytes()) {
        return Err(PathError::NotFound);
    }
    Ok(rest.to_vec())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_segment(raw: &str) -> std::result::Result<String, PathError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_val);
            let lo = bytes.get(i + 2).copied().and_then(hex_val);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(PathError::BadRequest);
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PathError::BadRequest)
}

fn percent_encode_segment(seg: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in seg.as_bytes() {
        if matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
        }
    }
}

fn build_href(mount_path: &str, segments: &[String], is_dir: bool) -> String {
    let mut out = String::with_capacity(mount_path.len() + segments.len() * 16 + 2);
    for seg in mount_path.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        percent_encode_segment(seg, &mut out);
    }
    for seg in segments {
        out.push('/');
        percent_encode_segment(seg, &mut out);
    }
    if out.is_empty() || (is_dir && !out.ends_with('/')) {
        out.push('/');
    }
    out
}

fn xml_escape_into(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t'
            | '\n'
            | '\r'
            | '\u{20}'..='\u{D7FF}'
            | '\u{E000}'..='\u{FFFD}'
            | '\u{10000}'..='\u{10FFFF}' => out.push(c),
            _ => out.push('\u{FFFD}'),
        }
    }
}

fn build_etag(node: &Node, default_time: i64) -> String {
    let mtime_s = node.mtime.unwrap_or(default_time).max(0) / 1000;
    format!("\"bib-{:x}-{:x}-{:x}\"", node.id, node.size, mtime_s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeOutcome {
    Full,
    Partial { start: u64, end: u64 },
    Unsatisfiable,
}

fn parse_range(header: &str, file_size: u64) -> RangeOutcome {
    let trimmed = header.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return RangeOutcome::Full;
    };
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return RangeOutcome::Full;
    }
    let Some(spec) = trimmed.get(6..).map(str::trim) else {
        return RangeOutcome::Full;
    };
    if spec.is_empty() || spec.contains(',') {
        return RangeOutcome::Full;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeOutcome::Full;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return RangeOutcome::Full;
    }
    if file_size == 0 {
        return RangeOutcome::Unsatisfiable;
    }
    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u64>() else {
            return RangeOutcome::Full;
        };
        if suffix == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = file_size.saturating_sub(suffix);
        return RangeOutcome::Partial {
            start,
            end: file_size - 1,
        };
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    if start >= file_size {
        return RangeOutcome::Unsatisfiable;
    }
    if end_s.is_empty() {
        return RangeOutcome::Partial {
            start,
            end: file_size - 1,
        };
    }
    let Ok(end) = end_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    if start > end {
        return RangeOutcome::Unsatisfiable;
    }
    RangeOutcome::Partial {
        start,
        end: end.min(file_size - 1),
    }
}

/// Decomposes Unix epoch milliseconds into `(year, month 1..=12, day 1..=31, hour, min,
/// sec, weekday 0=Sun..=6=Sat)`.
fn civil_utc_from_ms(ms: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let secs = u64::try_from(ms.max(0) / 1000).unwrap_or(0);
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let hour = u32::try_from(rem / 3600).unwrap_or(0);
    let min = u32::try_from((rem % 3600) / 60).unwrap_or(0);
    let sec = u32::try_from(rem % 60).unwrap_or(0);
    // 1970-01-01 was Thursday (4 with Sun=0).
    let wday = usize::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = y + i64::from(month <= 2);
    (year, month, day, hour, min, sec, wday)
}

/// Formats epoch milliseconds as an RFC 1123 HTTP-date (`Thu, 01 Jan 1970 00:00:00 GMT`).
fn format_http_date(ms: i64) -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, hour, min, sec, wday) = civil_utc_from_ms(ms);
    let wd = WDAYS.get(wday).copied().unwrap_or("Thu");
    let mon = MONS
        .get(usize::try_from(month.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{wd}, {day:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

/// Formats epoch milliseconds as an RFC 3339 UTC timestamp (`1970-01-01T00:00:00Z`).
fn format_rfc3339(ms: i64) -> String {
    let (year, month, day, hour, min, sec, _) = civil_utc_from_ms(ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn mime_for_name(name: &str) -> &'static str {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "xml" => "application/xml",
        "json" => "application/json",
        "csv" => "text/csv; charset=utf-8",
        "pdf" => "application/pdf",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::devices::Source;
    use crate::scanner::{ScanMode, ScanStatus};
    use crate::session::{ScanMeta, ScanSession};
    use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
    use bib_fs::{EntryKind, EntrySource, FsEntry, RecoveryHealth};

    /// Raw TCP HTTP/1.1 helper response.
    struct HttpResponse {
        status_line: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl HttpResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }

        fn body_str(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
    }

    fn send_raw(addr: SocketAddr, req: &str) -> HttpResponse {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(e) => {
                    assert!(
                        e.kind() == std::io::ErrorKind::ConnectionAborted,
                        "read error: {e}"
                    );
                    break;
                }
            }
        }
        parse_response(&raw)
    }

    fn parse_response(raw: &[u8]) -> HttpResponse {
        let end = find_header_end(raw).expect("response missing CRLFCRLF");
        let head = std::str::from_utf8(&raw[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap().to_string();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let body = raw[end + 4..].to_vec();
        HttpResponse {
            status_line,
            headers,
            body,
        }
    }

    /// Builds an in-memory `RecoveryContext` containing synthetic files with Unicode and
    /// XML-special characters, nested folders, and carved files backed by real bytes.
    fn synthetic_ctx() -> RecoveryContext {
        let mut img = vec![0u8; 256 * 1024];
        let payload_a = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        img[4096..4096 + payload_a.len()].copy_from_slice(payload_a);

        // Large payload (> 64 KiB) to test multi-chunk streaming.
        let big_len = 150_000usize;
        for (i, b) in img[16384..16384 + big_len].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }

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
                started_at: 1_700_000_000_000, // 2023-11-14T22:13:20Z
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();

        let carved = vec![
            (
                CarvedFile {
                    id: 1,
                    kind: SignatureKind::Jpeg,
                    category: FileCategory::Photo,
                    extension: "txt",
                    mime_type: "text/plain",
                    offset: 4096,
                    size: payload_a.len() as u64,
                    confidence: Confidence::High,
                    size_validated: true,
                    suggested_name: "Tom & Jerry <1> café.txt".into(),
                    overlaps_known_extent: false,
                    known_extent_overlap_bytes: 0,
                },
                0,
            ),
            (
                CarvedFile {
                    id: 2,
                    kind: SignatureKind::Jpeg,
                    category: FileCategory::Photo,
                    extension: "bin",
                    mime_type: "application/octet-stream",
                    offset: 16384,
                    size: big_len as u64,
                    confidence: Confidence::High,
                    size_validated: true,
                    suggested_name: "large stream.bin".into(),
                    overlaps_known_extent: false,
                    known_extent_overlap_bytes: 0,
                },
                0,
            ),
        ];
        session.insert_carved(&carved).unwrap();

        // Also add a synthetic folder tree with an empty file.
        let fs_entry =
            |id: u64, parent: Option<u64>, name: &str, path: &str, kind: EntryKind| FsEntry {
                id,
                parent_id: parent,
                name: name.into(),
                path: path.into(),
                kind,
                size: 0,
                created: Some(1_700_000_000_000),
                modified: Some(1_700_000_000_000),
                accessed: None,
                deleted: false,
                source: EntrySource::Live,
                health: RecoveryHealth::Intact,
                extents: Vec::new(),
                fs_meta: serde_json::Value::Null,
            };
        session
            .insert_fs_entries(&[
                fs_entry(
                    100,
                    None,
                    "My Docs & Notes",
                    "/My Docs & Notes",
                    EntryKind::Directory,
                ),
                fs_entry(
                    101,
                    Some(100),
                    "empty <0>.txt",
                    "/My Docs & Notes/empty <0>.txt",
                    EntryKind::File,
                ),
            ])
            .unwrap();

        RecoveryContext::with_source(&crate::default_registry(), session, source, None).unwrap()
    }

    #[test]
    fn date_and_range_and_escaping_helpers() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_http_date(1_700_000_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
        assert_eq!(format_rfc3339(1_700_000_000_000), "2023-11-14T22:13:20Z");
        // Leap day 2024-02-29T12:34:56Z = 1_709_210_096_000 ms
        assert_eq!(
            format_http_date(1_709_210_096_000),
            "Thu, 29 Feb 2024 12:34:56 GMT"
        );
        assert_eq!(format_rfc3339(1_709_210_096_000), "2024-02-29T12:34:56Z");

        assert_eq!(
            parse_range("bytes=10-25", 100),
            RangeOutcome::Partial { start: 10, end: 25 }
        );
        assert_eq!(
            parse_range("bytes=90-500", 100),
            RangeOutcome::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=50-", 100),
            RangeOutcome::Partial { start: 50, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=-10", 100),
            RangeOutcome::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=-500", 100),
            RangeOutcome::Partial { start: 0, end: 99 }
        );
        assert_eq!(parse_range("bytes=-0", 100), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=100-", 100), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=50-10", 100), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-0", 0), RangeOutcome::Unsatisfiable);

        let mut esc = String::new();
        xml_escape_into("Tom & Jerry <1> \"hi\" 'ok'\x01", &mut esc);
        assert_eq!(
            esc,
            "Tom &amp; Jerry &lt;1&gt; &quot;hi&quot; &apos;ok&apos;\u{FFFD}"
        );

        let href = build_href("/bib-abc", &["Tom & Jerry <1> café.txt".into()], false);
        assert_eq!(href, "/bib-abc/Tom%20%26%20Jerry%20%3C1%3E%20caf%C3%A9.txt");
    }

    #[test]
    fn options_and_propfind_and_security_enforcement() {
        let server = WebDavServer::start(synthetic_ctx()).unwrap();
        assert!(server.local_addr().ip().is_loopback());
        assert_ne!(server.port(), 0);
        assert!(server.mount_path().starts_with("/bib-"));
        assert_eq!(
            server.url(),
            format!("http://127.0.0.1:{}{}/", server.port(), server.mount_path())
        );

        let prefix = server.mount_path();

        // OPTIONS on mount root
        let resp = send_raw(
            server.local_addr(),
            &format!("OPTIONS {prefix}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 200 OK");
        assert_eq!(resp.header("DAV"), Some("1, 2"));
        assert_eq!(resp.header("MS-Author-Via"), Some("DAV"));
        assert_eq!(resp.header("Allow"), Some("OPTIONS, GET, HEAD, PROPFIND"));
        assert_eq!(resp.header("Content-Length"), Some("0"));

        // PROPFIND Depth: 0 on root
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "PROPFIND {prefix}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 207 Multi-Status");
        let xml0 = resp.body_str();
        assert!(xml0.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        assert_eq!(xml0.matches("<D:response>").count(), 1);
        assert!(xml0.contains(&format!("<D:href>{prefix}/</D:href>")));
        assert!(xml0.contains("<D:collection/>"));
        assert!(xml0.contains("<D:isreadonly>true</D:isreadonly>"));
        assert!(
            xml0.contains("<D:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</D:getlastmodified>")
        );
        assert!(xml0.contains("<D:creationdate>2023-11-14T22:13:20Z</D:creationdate>"));

        // PROPFIND Depth: 1 on root includes direct children (both carved folder & My Docs & Notes)
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "PROPFIND {prefix}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 1\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 207 Multi-Status");
        let xml1 = resp.body_str();
        assert!(xml1.matches("<D:response>").count() >= 3);
        assert!(xml1.contains("<D:displayname>My Docs &amp; Notes</D:displayname>"));
        assert!(xml1.contains(&format!(
            "<D:href>{prefix}/My%20Docs%20%26%20Notes/</D:href>"
        )));

        // PROPFIND Depth: 1 on subdirectory with spaces & '&'
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "PROPFIND {prefix}/My%20Docs%20%26%20Notes/ HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 1\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 207 Multi-Status");
        let sub_xml = resp.body_str();
        assert_eq!(sub_xml.matches("<D:response>").count(), 2);
        assert!(sub_xml.contains("<D:displayname>empty &lt;0&gt;.txt</D:displayname>"));
        assert!(sub_xml.contains("<D:resourcetype/>"));

        // PROPFIND Depth: infinity -> 403 Forbidden
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "PROPFIND {prefix}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: infinity\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 403 Forbidden");

        // Non-existent path -> 404 Not Found
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "PROPFIND {prefix}/does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 404 Not Found");

        // Wrong token prefix and bare `/` -> 404 Not Found
        for bad_path in [
            "/",
            "/bib-00000000000000000000000000000000/",
            &format!("{prefix}extra/"),
        ] {
            let resp = send_raw(
                server.local_addr(),
                &format!(
                    "PROPFIND {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 0\r\nConnection: close\r\n\r\n"
                ),
            );
            assert_eq!(resp.status_line, "HTTP/1.1 404 Not Found", "{bad_path}");
        }

        // Path traversal (`..`, encoded `%2e%2e`, backslash, NUL) -> 403 Forbidden
        for bad_path in [
            format!("{prefix}/../etc/passwd"),
            format!("{prefix}/My%20Docs%20%26%20Notes/%2e%2e/secret"),
            format!("{prefix}/foo\\bar"),
            format!("{prefix}/foo%5Cbar"),
            format!("{prefix}/foo%00bar"),
        ] {
            let resp = send_raw(
                server.local_addr(),
                &format!("GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
            );
            assert_eq!(resp.status_line, "HTTP/1.1 403 Forbidden", "{bad_path}");
        }

        server.stop();
        assert!(server.is_stopped());
    }

    #[test]
    fn get_head_range_streaming_and_unicode_filenames() {
        let server = WebDavServer::start(synthetic_ctx()).unwrap();
        let prefix = server.mount_path();

        // Discover the carved folder path via PROPFIND Depth: 1 on root, then walk down.
        let mut dir_href = format!("{prefix}/");
        let file_href = loop {
            let resp = send_raw(
                server.local_addr(),
                &format!(
                    "PROPFIND {dir_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 1\r\nConnection: close\r\n\r\n"
                ),
            );
            assert_eq!(resp.status_line, "HTTP/1.1 207 Multi-Status");
            let xml = resp.body_str();
            if xml.contains("Tom%20%26%20Jerry%20%3C1%3E%20caf%C3%A9.txt") {
                assert!(xml
                    .contains("<D:displayname>Tom &amp; Jerry &lt;1&gt; café.txt</D:displayname>"));
                break format!("{dir_href}Tom%20%26%20Jerry%20%3C1%3E%20caf%C3%A9.txt");
            }
            // Find a child collection href that isn't dir_href or My Docs.
            let next = xml
                .split("<D:href>")
                .skip(1)
                .filter_map(|s| s.split("</D:href>").next())
                .find(|h| *h != dir_href && h.ends_with('/') && !h.contains("My%20Docs"))
                .expect("expected carved subfolder")
                .to_string();
            dir_href = next;
        };

        let expected = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

        // Full GET
        let resp = send_raw(
            server.local_addr(),
            &format!("GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 200 OK");
        assert_eq!(resp.header("Accept-Ranges"), Some("bytes"));
        assert_eq!(resp.header("Content-Length"), Some("62"));
        assert_eq!(resp.body.as_slice(), expected);

        // HEAD returns headers and zero body bytes
        let resp = send_raw(
            server.local_addr(),
            &format!("HEAD {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 200 OK");
        assert_eq!(resp.header("Content-Length"), Some("62"));
        assert!(resp.body.is_empty());

        // Single byte range: bytes=10-25
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=10-25\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 206 Partial Content");
        assert_eq!(resp.header("Content-Range"), Some("bytes 10-25/62"));
        assert_eq!(resp.header("Content-Length"), Some("16"));
        assert_eq!(resp.body.as_slice(), &expected[10..=25]);

        // Open-ended range: bytes=52-
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=52-\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 206 Partial Content");
        assert_eq!(resp.header("Content-Range"), Some("bytes 52-61/62"));
        assert_eq!(resp.body.as_slice(), &expected[52..]);

        // Suffix range: bytes=-10
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=-10\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 206 Partial Content");
        assert_eq!(resp.header("Content-Range"), Some("bytes 52-61/62"));
        assert_eq!(resp.body.as_slice(), &expected[52..]);

        // Unsatisfiable range -> 416
        let resp = send_raw(
            server.local_addr(),
            &format!(
                "GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=999-1000\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 416 Range Not Satisfiable");
        assert_eq!(resp.header("Content-Range"), Some("bytes */62"));

        // Large file (> 64 KiB) streams across multiple chunks cleanly
        let big_href = format!("{dir_href}large%20stream.bin");
        let resp = send_raw(
            server.local_addr(),
            &format!("GET {big_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(resp.status_line, "HTTP/1.1 200 OK");
        assert_eq!(resp.body.len(), 150_000);
        for (i, &b) in resp.body.iter().enumerate() {
            assert_eq!(b, (i % 251) as u8, "mismatch at byte {i}");
        }

        // HTTP/1.1 keep-alive handles two requests over a single TCP connection
        let mut s = TcpStream::connect(server.local_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let pipelined = format!(
            "HEAD {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n\
             GET {file_href} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n"
        );
        s.write_all(pipelined.as_bytes()).unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        let text = String::from_utf8_lossy(&all);
        assert!(text.contains("HTTP/1.1 200 OK"));
        assert!(text.contains("HTTP/1.1 206 Partial Content"));
        assert!(text.ends_with("01234"));

        server.shutdown();
    }

    #[test]
    fn mutating_methods_are_rejected_and_non_loopback_bind_refused() {
        let bad_opts = WebDavOptions {
            bind: "0.0.0.0:0".parse().unwrap(),
            ..WebDavOptions::default()
        };
        assert!(matches!(
            WebDavServer::start_with_options(synthetic_ctx(), bad_opts),
            Err(EngineError::InvalidArgument(_))
        ));

        let server = WebDavServer::start(synthetic_ctx()).unwrap();
        let prefix = server.mount_path();

        for method in [
            "PUT",
            "POST",
            "DELETE",
            "MKCOL",
            "COPY",
            "MOVE",
            "PROPPATCH",
            "LOCK",
            "UNLOCK",
        ] {
            let resp = send_raw(
                server.local_addr(),
                &format!(
                    "{method} {prefix}/new.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                ),
            );
            assert_eq!(resp.status_line, "HTTP/1.1 403 Forbidden", "{method}");
        }
        assert!(server.stats().rofs_refusals.load(Ordering::Relaxed) >= 9);

        // Oversized header (> 64 KiB) is rejected cleanly.
        let huge_hdr = format!(
            "GET {prefix}/ HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            "A".repeat(MAX_HEADER_BYTES + 1024)
        );
        let resp = send_raw(server.local_addr(), &huge_hdr);
        assert_eq!(
            resp.status_line,
            "HTTP/1.1 431 Request Header Fields Too Large"
        );

        // Clean Drop shutdown closes the listener.
        let addr = server.local_addr();
        drop(server);
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err());
    }

    #[test]
    fn mount_path_rejects_xml_metacharacters_and_build_href_percent_encodes_mount_path() {
        // Safe unreserved characters are preserved.
        assert_eq!(normalize_mount_path("/bib-test_1.0~ok"), "/bib-test_1.0~ok");
        assert_eq!(normalize_mount_path("recovery-share"), "/recovery-share");

        // Any XML/URI metacharacter, space, or traversal falls back to a safe random `/bib-...` path.
        for bad in [
            "/bib<script>",
            "/a&b",
            "/foo\"bar",
            "/foo'bar",
            "/foo bar",
            "/a/b",
            "/.",
            "/..",
            "/",
            "",
        ] {
            let norm = normalize_mount_path(bad);
            assert!(
                norm.starts_with("/bib-"),
                "unsafe mount_path {bad:?} normalized to {norm:?}"
            );
            assert!(!norm.contains('<') && !norm.contains('&') && !norm.contains('"'));
        }

        // Even if `build_href` is called directly with an unnormalized mount path, every
        // non-unreserved byte is percent-encoded so raw XML characters never appear.
        let href = build_href(
            "/evil<tag>&\"'",
            &["dir 1".to_string(), "a&b.txt".to_string()],
            false,
        );
        assert_eq!(href, "/evil%3Ctag%3E%26%22%27/dir%201/a%26b.txt");
        assert!(!href.contains('<') && !href.contains('>') && !href.contains('&'));
    }
}
