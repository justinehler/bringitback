//! The read-only block-reader helper protocol.
//!
//! Raw disks need administrator rights. Rather than running the whole app elevated, the
//! desktop app starts `bib helper --read-only` elevated and reads sectors through it over
//! stdin/stdout. The helper:
//!
//! * opens targets with read access only (no write, create or truncate flags) and has
//!   no request that writes anything except responses to stdout;
//! * only opens disk and partition device nodes (see
//!   [`is_disk_device_path`](crate::devices::is_disk_device_path)), so an elevated helper
//!   cannot be used to read protected files or devices such as `/dev/mem`; regular image
//!   files are served only when started with `--allow-files`. On Unix the path is
//!   resolved first and then opened with `O_NOFOLLOW`, and the type of what was actually
//!   opened is checked again, so a symbolic link swapped in between the check and the
//!   open cannot redirect it;
//! * bounds every request (header size, read size, open handles).
//!
//! # Wire format
//!
//! Every message is a frame: a little-endian `u32` length followed by that many bytes
//! of UTF-8 JSON (at most [`MAX_HEADER`]). Requests look like
//! `{"id": 7, "op": "read", "handle": 1, "offset": 4096, "len": 65536}`; responses echo
//! the `id`, carry `"ok"`, and when `"data_len": n` is present exactly `n` raw bytes
//! follow the frame. Operations: `hello`, `open {path}`, `read {handle, offset, len}`,
//! `close {handle}`, `list_devices`, `bye`.
//!
//! [`HelperClient`] speaks the protocol and [`HelperDevice`] exposes an opened device
//! as a [`BlockDevice`], so a helper-backed disk scans like any other source.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bib_io::{BlockDevice, CachedBlockDevice, DeviceDescriptor};
use serde::{Deserialize, Serialize};

#[cfg(not(unix))]
use crate::devices::open_read_only;
use crate::devices::{is_disk_device_path, list_devices, preferred_device_path, raw_device_size};
use crate::error::{EngineError, Result};

/// Protocol version reported by `hello`.
pub const PROTOCOL_VERSION: u32 = 1;
/// Largest JSON frame.
pub const MAX_HEADER: usize = 1 << 20;
/// Largest single read.
pub const MAX_READ: u64 = 16 << 20;
/// Most devices open at once.
pub const MAX_HANDLES: usize = 64;

/// A helper request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Version handshake.
    Hello,
    /// Opens a device read-only.
    Open {
        /// Device path.
        path: String,
    },
    /// Reads bytes.
    Read {
        /// Handle from `open`.
        handle: u64,
        /// Byte offset.
        offset: u64,
        /// Bytes wanted (at most [`MAX_READ`]).
        len: u64,
    },
    /// Closes a handle.
    Close {
        /// Handle from `open`.
        handle: u64,
    },
    /// Lists attached drives.
    ListDevices,
    /// Ends the session.
    Bye,
}

/// A request with its correlation id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFrame {
    /// Echoed in the response.
    pub id: u64,
    /// The request.
    #[serde(flatten)]
    pub request: Request,
}

/// An error reported by the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperError {
    /// Machine-readable code (`not_allowed`, `io`, `bad_request`, ...).
    pub code: String,
    /// Description.
    pub message: String,
}

/// A helper response (fields depend on the request).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Response {
    /// Id of the request.
    pub id: u64,
    /// Success.
    pub ok: bool,
    /// Failure details.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<HelperError>,
    /// `hello`: protocol version.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<u32>,
    /// `hello`: always `true`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub read_only: Option<bool>,
    /// `open`: new handle.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub handle: Option<u64>,
    /// `open`: device size in bytes.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub len: Option<u64>,
    /// `open`: preferred I/O size.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub block_size: Option<u32>,
    /// `read`: number of raw bytes following this frame.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub data_len: Option<u64>,
    /// `list_devices`: the drives.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub devices: Option<Vec<DeviceDescriptor>>,
}

/// Writes one frame into `scratch` (prefix + JSON) and sends it in a single `write_all`.
fn write_frame_coalesced(
    w: &mut dyn Write,
    scratch: &mut Vec<u8>,
    payload: &[u8],
    trailing: Option<&[u8]>,
) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|l| (*l as usize) <= MAX_HEADER)
        .ok_or_else(|| bib_io::invalid_input("frame too large"))?;
    // Inline small read payloads (<= 64 KiB) into the same socket/pipe write as the header
    // frame so each small metadata read takes a single write syscall instead of three.
    const INLINE_TRAIL_MAX: usize = 64 << 10;
    scratch.clear();
    scratch.extend_from_slice(&len.to_le_bytes());
    scratch.extend_from_slice(payload);
    match trailing {
        Some(t) if t.len() <= INLINE_TRAIL_MAX => {
            scratch.extend_from_slice(t);
            w.write_all(scratch)?;
        }
        Some(t) => {
            w.write_all(scratch)?;
            w.write_all(t)?;
        }
        None => {
            w.write_all(scratch)?;
        }
    }
    Ok(())
}

/// Reads one frame into a reusable `buf`; returns `Ok(false)` at a clean end of stream.
fn read_frame_into(r: &mut dyn Read, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_HEADER {
        return Err(bib_io::invalid_input(format!(
            "frame of {len} bytes is too large"
        )));
    }
    buf.resize(len, 0);
    r.read_exact(buf)?;
    Ok(true)
}

/// Writes one frame.
pub fn write_frame(w: &mut dyn Write, payload: &[u8]) -> std::io::Result<()> {
    let mut scratch = Vec::with_capacity(4 + payload.len());
    write_frame_coalesced(w, &mut scratch, payload, None)
}

/// Reads one frame; `None` at a clean end of stream.
pub fn read_frame(r: &mut dyn Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    if read_frame_into(r, &mut buf)? {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

/// What the helper server may open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HelperPolicy {
    /// Also serve regular files (disk images). Off by default so an elevated helper only
    /// exposes raw devices.
    pub allow_regular_files: bool,
}

fn fail(id: u64, code: &str, message: impl Into<String>) -> Response {
    Response {
        id,
        ok: false,
        error: Some(HelperError {
            code: code.into(),
            message: message.into(),
        }),
        ..Response::default()
    }
}

fn io_error_code(e: &std::io::Error) -> &'static str {
    #[cfg(unix)]
    if e.raw_os_error() == Some(1) {
        return "operation_not_permitted";
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(16) {
        return "resource_busy";
    }
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::ResourceBusy => "resource_busy",
        std::io::ErrorKind::NotFound => "not_found",
        _ => "io",
    }
}

/// Constant-time byte slice equality for helper handshake tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_and_unlink_token(token_file: &Path) -> std::io::Result<String> {
    let raw = std::fs::read_to_string(token_file)?;
    let _ = std::fs::remove_file(token_file);
    let token = raw.trim().to_string();
    if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bib_io::invalid_input("invalid helper auth token"));
    }
    Ok(token)
}

/// Connects to a Unix domain socket created by the desktop app, authenticates with the
/// one-time token in `token_file` (deleting the file immediately), and serves read-only
/// helper requests until `bye` or disconnect.
#[cfg(unix)]
pub fn connect_and_serve_unix(
    socket_path: &Path,
    token_file: &Path,
    policy: &HelperPolicy,
) -> std::io::Result<()> {
    use std::os::unix::net::UnixStream;
    let token = read_and_unlink_token(token_file)?;
    let mut stream = UnixStream::connect(socket_path)?;
    stream.write_all(token.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = stream.try_clone()?;
    serve(&mut reader, &mut stream, policy)
}

/// Connects to a loopback TCP address (`127.0.0.1:<port>`) created by the desktop app,
/// authenticates with the one-time token in `token_file` (deleting the file immediately),
/// and serves read-only helper requests until `bye` or disconnect.
pub fn connect_and_serve_tcp(
    addr: &str,
    token_file: &Path,
    policy: &HelperPolicy,
) -> std::io::Result<()> {
    use std::net::{SocketAddr, TcpStream};
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|_| bib_io::invalid_input("invalid helper address"))?;
    if !parsed.ip().is_loopback() {
        return Err(bib_io::invalid_input(
            "helper TCP connections are restricted to loopback",
        ));
    }
    let token = read_and_unlink_token(token_file)?;
    let mut stream = TcpStream::connect(parsed)?;
    let _ = stream.set_nodelay(true);
    stream.write_all(token.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = stream.try_clone()?;
    serve(&mut reader, &mut stream, policy)
}

/// Reads the initial one-time authentication line from a reverse-connected helper stream
/// and returns a [`HelperClient`] if it matches `expected_token`.
pub fn accept_authenticated<R, W>(
    mut reader: R,
    writer: W,
    expected_token: &str,
) -> Result<HelperClient>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let want_len = expected_token.len() + 1;
    let mut got = vec![0u8; want_len];
    reader.read_exact(&mut got)?;
    let valid = got.last() == Some(&b'\n')
        && got
            .get(..expected_token.len())
            .is_some_and(|head| constant_time_eq(head, expected_token.as_bytes()));
    if !valid {
        return Err(EngineError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "helper authentication failed",
        )));
    }
    HelperClient::new(reader, writer)
}

/// Serves helper requests from `input` until `bye` or end of stream. Responses (and read
/// payloads) are the only bytes ever written, all to `output`.
pub fn serve(
    input: &mut dyn Read,
    output: &mut dyn Write,
    policy: &HelperPolicy,
) -> std::io::Result<()> {
    serve_with_opener(input, output, |path| {
        let p = Path::new(path);
        let allowed = is_disk_device_path(p)
            || (policy.allow_regular_files
                && std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false));
        if !allowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("not_allowed:{path} is not a disk device"),
            ));
        }
        let preferred = preferred_device_path(p);
        let files = policy.allow_regular_files;
        if preferred != p {
            match open_for_helper(&preferred, files) {
                Ok(dev) => Ok(dev),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ResourceBusy | std::io::ErrorKind::NotFound
                    ) =>
                {
                    open_for_helper(p, files)
                }
                Err(e) => Err(e),
            }
        } else {
            open_for_helper(p, files)
        }
    })
}

/// Like [`serve`], but opens targets through `opener` instead of the host filesystem
/// (useful for serving synthetic or simulated [`BlockDevice`]s over the real framed IPC
/// protocol in tests).
pub fn serve_with_opener(
    input: &mut dyn Read,
    output: &mut dyn Write,
    mut opener: impl FnMut(&str) -> std::io::Result<Arc<dyn BlockDevice>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::with_capacity(64 << 10, input);
    let mut handles: HashMap<u64, Arc<dyn BlockDevice>> = HashMap::new();
    let mut next_handle = 1u64;
    let mut data = Vec::new();
    let mut req_buf = Vec::with_capacity(512);
    let mut json_buf = Vec::with_capacity(512);
    let mut write_buf = Vec::with_capacity(68 << 10);
    while read_frame_into(&mut reader, &mut req_buf)? {
        data.clear();
        let req: RequestFrame = match serde_json::from_slice(&req_buf) {
            Ok(r) => r,
            Err(e) => {
                let resp = fail(0, "bad_request", e.to_string());
                json_buf.clear();
                serde_json::to_writer(&mut json_buf, &resp).map_err(std::io::Error::other)?;
                write_frame_coalesced(output, &mut write_buf, &json_buf, None)?;
                output.flush()?;
                continue;
            }
        };
        let id = req.id;
        let mut stop = false;
        let resp = match req.request {
            Request::Hello => Response {
                id,
                ok: true,
                version: Some(PROTOCOL_VERSION),
                read_only: Some(true),
                ..Response::default()
            },
            Request::Open { path } => {
                if handles.len() >= MAX_HANDLES {
                    fail(id, "limit", "too many open devices")
                } else {
                    match opener(&path) {
                        Ok(dev) => {
                            let handle = next_handle;
                            next_handle += 1;
                            let resp = Response {
                                id,
                                ok: true,
                                handle: Some(handle),
                                len: Some(dev.len()),
                                block_size: Some(dev.block_size()),
                                ..Response::default()
                            };
                            handles.insert(handle, dev);
                            resp
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if let Some(rest) = msg.strip_prefix("not_allowed:") {
                                fail(id, "not_allowed", rest)
                            } else {
                                fail(id, io_error_code(&e), msg)
                            }
                        }
                    }
                }
            }
            Request::Read {
                handle,
                offset,
                len,
            } => match handles.get(&handle) {
                None => fail(id, "bad_handle", format!("no open handle {handle}")),
                Some(_) if len > MAX_READ => fail(
                    id,
                    "limit",
                    format!("reads are limited to {MAX_READ} bytes"),
                ),
                Some(dev) => {
                    data.resize(usize::try_from(len).unwrap_or(0), 0);
                    let mut done = 0usize;
                    let mut err = None;
                    while done < data.len() {
                        let Some(dst) = data.get_mut(done..) else {
                            break;
                        };
                        match dev.read_at(offset.saturating_add(done as u64), dst) {
                            Ok(0) => break,
                            Ok(n) => done += n,
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) if done == 0 => {
                            data.clear();
                            fail(id, "io", e.to_string())
                        }
                        _ => {
                            data.truncate(done);
                            Response {
                                id,
                                ok: true,
                                data_len: Some(done as u64),
                                ..Response::default()
                            }
                        }
                    }
                }
            },
            Request::Close { handle } => {
                handles.remove(&handle);
                Response {
                    id,
                    ok: true,
                    ..Response::default()
                }
            }
            Request::ListDevices => Response {
                id,
                ok: true,
                devices: Some(list_devices().unwrap_or_default()),
                ..Response::default()
            },
            Request::Bye => {
                stop = true;
                Response {
                    id,
                    ok: true,
                    ..Response::default()
                }
            }
        };
        json_buf.clear();
        serde_json::to_writer(&mut json_buf, &resp).map_err(std::io::Error::other)?;
        let trailing = resp.data_len.map(|_| data.as_slice());
        write_frame_coalesced(output, &mut write_buf, &json_buf, trailing)?;
        output.flush()?;
        if stop {
            break;
        }
    }
    Ok(())
}

struct ClientIo {
    reader: BufReader<Box<dyn Read + Send>>,
    writer: Box<dyn Write + Send>,
    child: Option<Child>,
    json_buf: Vec<u8>,
    write_buf: Vec<u8>,
    resp_buf: Vec<u8>,
}

/// A connection to a helper process (or any stream speaking the protocol).
pub struct HelperClient {
    io: Mutex<ClientIo>,
    next_id: AtomicU64,
    dead: AtomicBool,
}

impl std::fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperClient").finish_non_exhaustive()
    }
}

impl HelperClient {
    /// Returns `true` if the underlying helper process or IPC stream has terminated or
    /// desynchronized and this client must be discarded.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// Connects over `reader`/`writer` and performs the `hello` handshake.
    pub fn new(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
    ) -> Result<Self> {
        Self::build(Box::new(reader), Box::new(writer), None)
    }

    /// Starts `command` (e.g. `bib helper --read-only`, possibly through an elevation
    /// tool) with piped stdin/stdout and connects to it.
    pub fn spawn(mut command: Command) -> Result<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(EngineError::Io(std::io::Error::other(
                "helper pipes unavailable",
            )));
        };
        Self::build(Box::new(stdout), Box::new(stdin), Some(child))
    }

    fn build(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        child: Option<Child>,
    ) -> Result<Self> {
        let c = Self {
            io: Mutex::new(ClientIo {
                reader: BufReader::with_capacity(64 << 10, reader),
                writer,
                child,
                json_buf: Vec::with_capacity(256),
                write_buf: Vec::with_capacity(260),
                resp_buf: Vec::with_capacity(512),
            }),
            next_id: AtomicU64::new(1),
            dead: AtomicBool::new(false),
        };
        let (r, _) = c.call(Request::Hello, None)?;
        if r.version != Some(PROTOCOL_VERSION) || r.read_only != Some(true) {
            return Err(EngineError::Unsupported(format!(
                "helper protocol {:?} (expected {PROTOCOL_VERSION}, read-only)",
                r.version
            )));
        }
        Ok(c)
    }

    /// Sends `req`; read payloads go into `data` when given.
    fn call(&self, request: Request, data: Option<&mut [u8]>) -> Result<(Response, usize)> {
        if self.is_dead() {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the helper exited",
            )));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut io_guard = self
            .io
            .lock()
            .map_err(|_| EngineError::Io(std::io::Error::other("helper connection poisoned")))?;
        let io = &mut *io_guard;
        io.json_buf.clear();
        serde_json::to_writer(&mut io.json_buf, &RequestFrame { id, request })?;
        if let Err(e) =
            write_frame_coalesced(&mut *io.writer, &mut io.write_buf, &io.json_buf, None)
                .and_then(|()| io.writer.flush())
        {
            self.dead.store(true, Ordering::Release);
            return Err(EngineError::Io(e));
        }
        match read_frame_into(&mut io.reader, &mut io.resp_buf) {
            Ok(true) => {}
            Ok(false) => {
                self.dead.store(true, Ordering::Release);
                return Err(EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the helper exited",
                )));
            }
            Err(e) => {
                self.dead.store(true, Ordering::Release);
                return Err(EngineError::Io(e));
            }
        }
        let resp: Response = match serde_json::from_slice(&io.resp_buf) {
            Ok(r) => r,
            Err(e) => {
                self.dead.store(true, Ordering::Release);
                return Err(EngineError::from(e));
            }
        };
        if resp.id != id {
            self.dead.store(true, Ordering::Release);
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "helper response out of order",
            )));
        }
        let mut got = 0usize;
        if let Some(n) = resp.data_len {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            match data {
                Some(buf) if n <= buf.len() => {
                    let dst = buf.get_mut(..n).unwrap_or_default();
                    if let Err(e) = io.reader.read_exact(dst) {
                        self.dead.store(true, Ordering::Release);
                        return Err(EngineError::Io(e));
                    }
                    got = n;
                }
                _ => {
                    self.dead.store(true, Ordering::Release);
                    return Err(EngineError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "unexpected helper payload",
                    )));
                }
            }
        }
        if !resp.ok {
            let e = resp.error.clone().unwrap_or(HelperError {
                code: "unknown".into(),
                message: "helper request failed".into(),
            });
            return Err(match e.code.as_str() {
                "not_allowed" | "bad_request" | "limit" | "bad_handle" => {
                    EngineError::InvalidArgument(e.message)
                }
                "operation_not_permitted" => EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("operation not permitted: {}", e.message),
                )),
                "permission_denied" => EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    e.message,
                )),
                "resource_busy" => EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::ResourceBusy,
                    e.message,
                )),
                "not_found" => {
                    EngineError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, e.message))
                }
                _ => EngineError::Io(std::io::Error::other(e.message)),
            });
        }
        Ok((resp, got))
    }

    /// Opens `path` read-only in the helper.
    pub fn open_device(self: &Arc<Self>, path: &str) -> Result<HelperDevice> {
        let (r, _) = self.call(
            Request::Open {
                path: path.to_string(),
            },
            None,
        )?;
        let handle = r
            .handle
            .ok_or_else(|| EngineError::Io(std::io::Error::other("helper sent no handle")))?;
        Ok(HelperDevice {
            cached: CachedBlockDevice::new(RawHelperDevice {
                client: Arc::clone(self),
                handle,
                len: r.len.unwrap_or(0),
                block_size: r.block_size.unwrap_or(512),
            }),
        })
    }

    /// Lists drives as seen by the helper.
    pub fn list_devices(&self) -> Result<Vec<DeviceDescriptor>> {
        Ok(self
            .call(Request::ListDevices, None)?
            .0
            .devices
            .unwrap_or_default())
    }
}

/// How long dropping a [`HelperClient`] waits for the helper process to exit, once
/// after closing its pipes and once more after killing it.
const HELPER_EXIT_WAIT: Duration = Duration::from_millis(500);

impl Drop for HelperClient {
    fn drop(&mut self) {
        if !self.is_dead() {
            let _ = self.call(Request::Bye, None);
        }
        let mut io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        // Close our ends of the pipes first, so a helper blocked on reading a request
        // or writing a response sees end-of-file (or a broken pipe) and exits.
        io.writer = Box::new(std::io::sink());
        io.reader = BufReader::new(Box::new(std::io::empty()));
        if let Some(mut child) = io.child.take() {
            // Never block forever: an elevated helper may not be killable by us.
            if !wait_bounded(&mut child, HELPER_EXIT_WAIT) {
                let _ = child.kill();
                let _ = wait_bounded(&mut child, HELPER_EXIT_WAIT);
            }
        }
    }
}

/// Waits up to `limit` for `child` to exit; `true` when it did.
fn wait_bounded(child: &mut Child, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(10)),
            _ => return false,
        }
    }
}

/// Opens `path` read-only for the helper and checks what was actually opened: a disk
/// device, or (with `allow_files`) a regular file. On Unix the path is resolved first
/// and the result opened with `O_NOFOLLOW`, so a symbolic link swapped in after the
/// policy check cannot redirect the open; the opened file's own type is then verified.
fn open_for_helper(path: &Path, allow_files: bool) -> std::io::Result<Arc<dyn BlockDevice>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let canonical = std::fs::canonicalize(path)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&canonical)?;
        let meta = file.metadata()?;
        let ft = meta.file_type();
        let device = ft.is_block_device() || (cfg!(target_os = "macos") && ft.is_char_device());
        if !(device || (allow_files && ft.is_file())) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a disk device", path.display()),
            ));
        }
        let alignment = if ft.is_char_device() { 4096 } else { 1 };
        let mut len = meta.len();
        if len == 0 {
            use std::io::{Seek, SeekFrom};
            let mut f = &file;
            len = f.seek(SeekFrom::End(0)).unwrap_or(0);
            let _ = f.seek(SeekFrom::Start(0));
        }
        if len == 0 {
            len = raw_device_size(&canonical);
        }
        Ok(Arc::new(NoFollowDevice {
            file,
            len,
            alignment,
        }))
    }
    #[cfg(not(unix))]
    {
        let _ = allow_files;
        let dev = open_read_only(path)?;
        let dev = if dev.len() == 0 {
            match raw_device_size(path) {
                0 => dev,
                sz => dev.with_len(sz),
            }
        } else {
            dev
        };
        Ok(Arc::new(dev))
    }
}

/// A device opened by [`open_for_helper`] on Unix: positional, read-only reads, widened
/// to whole aligned sectors for character devices (macOS `/dev/rdiskN`).
#[cfg(unix)]
#[derive(Debug)]
struct NoFollowDevice {
    file: std::fs::File,
    len: u64,
    alignment: u32,
}

#[cfg(unix)]
impl NoFollowDevice {
    fn read_full(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let Some(rest) = buf.get_mut(done..) else {
                break;
            };
            match self.file.read_at(rest, offset.saturating_add(done as u64)) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
}

#[cfg(unix)]
impl BlockDevice for NoFollowDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from((buf.len() as u64).min(self.len - offset)).unwrap_or(0);
        let Some(buf) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let align = u64::from(self.alignment);
        if align <= 1
            || (offset.checked_rem(align) == Some(0) && (want as u64).checked_rem(align) == Some(0))
        {
            return self.read_full(offset, buf);
        }
        let start = offset - offset % align;
        let end = offset
            .checked_add(want as u64)
            .and_then(|e| e.checked_add(align - 1))
            .map(|e| e - e % align)
            .ok_or_else(|| bib_io::invalid_input("read range overflows"))?;
        let span =
            usize::try_from(end - start).map_err(|_| bib_io::invalid_input("read too large"))?;
        let mut bounce = vec![0u8; span];
        let got = self.read_full(start, &mut bounce)?;
        let skip = usize::try_from(offset - start).unwrap_or(0);
        let avail = got.saturating_sub(skip).min(want);
        if let (Some(d), Some(s)) = (buf.get_mut(..avail), bounce.get(skip..skip + avail)) {
            d.copy_from_slice(s);
        }
        Ok(avail)
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.alignment.max(512)
    }
}

struct RawHelperDevice {
    client: Arc<HelperClient>,
    handle: u64,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for RawHelperDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawHelperDevice")
            .field("handle", &self.handle)
            .field("len", &self.len)
            .finish()
    }
}

impl BlockDevice for RawHelperDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset).min(MAX_READ);
        let want = usize::try_from(want).unwrap_or(0);
        let Some(dst) = buf.get_mut(..want) else {
            return Ok(0);
        };
        self.client
            .call(
                Request::Read {
                    handle: self.handle,
                    offset,
                    len: want as u64,
                },
                Some(dst),
            )
            .map(|(_, n)| n)
            .map_err(|e| match e {
                EngineError::Io(io) => io,
                other => std::io::Error::other(other.to_string()),
            })
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

impl Drop for RawHelperDevice {
    fn drop(&mut self) {
        if self.client.is_dead() {
            return;
        }
        let _ = self.client.call(
            Request::Close {
                handle: self.handle,
            },
            None,
        );
    }
}

/// A device opened through a helper, fronted by a bounded 32 MiB metadata block cache
/// (large sequential reads bypass the cache directly).
pub struct HelperDevice {
    cached: CachedBlockDevice<RawHelperDevice>,
}

impl std::fmt::Debug for HelperDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperDevice")
            .field("handle", &self.cached.inner().handle)
            .field("len", &self.cached.len())
            .finish()
    }
}

impl BlockDevice for HelperDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.cached.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.cached.len()
    }

    fn block_size(&self) -> u32 {
        self.cached.block_size()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn connect(policy: HelperPolicy) -> (Arc<HelperClient>, std::thread::JoinHandle<()>) {
        let (mut req_r, req_w) = std::io::pipe().unwrap();
        let (resp_r, mut resp_w) = std::io::pipe().unwrap();
        let server = std::thread::spawn(move || {
            serve(&mut req_r, &mut resp_w, &policy).unwrap();
        });
        (Arc::new(HelperClient::new(resp_r, req_w).unwrap()), server)
    }

    #[test]
    fn serves_files_only_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let content: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        let p = path.to_string_lossy().into_owned();

        let (client, server) = connect(HelperPolicy::default());
        let err = client.open_device(&p).unwrap_err();
        assert!(err.to_string().contains("not a disk device"), "{err}");
        // Character devices that are not disks are refused even when they exist.
        #[cfg(unix)]
        for dev in ["/dev/null", "/dev/zero", "/dev/mem", "/dev/port"] {
            if Path::new(dev).exists() {
                assert!(client.open_device(dev).is_err(), "{dev}");
            }
        }
        drop(client);
        server.join().unwrap();

        let (client, server) = connect(HelperPolicy {
            allow_regular_files: true,
        });
        let dev = client.open_device(&p).unwrap();
        assert_eq!(dev.len(), content.len() as u64);
        let mut buf = vec![0u8; 5000];
        assert_eq!(dev.read_at(99_000, &mut buf).unwrap(), 1000);
        assert_eq!(&buf[..1000], &content[99_000..]);
        dev.read_exact_at(12_345, &mut buf).unwrap();
        assert_eq!(&buf[..], &content[12_345..17_345]);
        drop(dev);
        drop(client);
        server.join().unwrap();
    }

    /// D-M1: what was actually opened is checked, not just the path.
    #[cfg(unix)]
    #[test]
    fn helper_open_checks_the_opened_file_type() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.img");
        std::fs::write(&img, vec![7u8; 8192]).unwrap();
        // A regular file only with `allow_files`.
        assert!(open_for_helper(&img, false).is_err());
        let dev = open_for_helper(&img, true).unwrap();
        assert_eq!(dev.len(), 8192);
        // Folders and non-disk character devices never.
        assert!(open_for_helper(dir.path(), true).is_err());
        #[cfg(target_os = "linux")]
        assert!(open_for_helper(Path::new("/dev/null"), true).is_err());
        // A link is resolved before the policy-checked open (never followed by it).
        let link = dir.path().join("link.img");
        std::os::unix::fs::symlink(&img, &link).unwrap();
        assert_eq!(open_for_helper(&link, true).unwrap().len(), 8192);
    }

    /// D-L2: waiting for a helper process is bounded.
    #[cfg(unix)]
    #[test]
    fn helper_exit_wait_is_bounded() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let start = Instant::now();
        assert!(!wait_bounded(&mut child, Duration::from_millis(100)));
        assert!(start.elapsed() < Duration::from_secs(5));
        child.kill().unwrap();
        assert!(wait_bounded(&mut child, Duration::from_secs(5)));
    }

    #[test]
    fn rejects_bad_frames() {
        let mut out = Vec::new();
        let mut input = Vec::new();
        write_frame(&mut input, b"not json").unwrap();
        write_frame(
            &mut input,
            br#"{"id":3,"op":"read","handle":9,"offset":0,"len":1}"#,
        )
        .unwrap();
        serve(&mut input.as_slice(), &mut out, &HelperPolicy::default()).unwrap();
        let mut r = out.as_slice();
        let a: Response = serde_json::from_slice(&read_frame(&mut r).unwrap().unwrap()).unwrap();
        assert!(!a.ok);
        let b: Response = serde_json::from_slice(&read_frame(&mut r).unwrap().unwrap()).unwrap();
        assert_eq!(b.id, 3);
        assert_eq!(b.error.unwrap().code, "bad_handle");
        let huge = (MAX_HEADER as u32 + 1).to_le_bytes();
        assert!(read_frame(&mut huge.as_slice()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_auth_serves_and_unlinks_token() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let tok_file = dir.path().join("tok");
        let img = dir.path().join("disk.img");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&img, &data).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(&tok_file, token).unwrap();

        let listener = UnixListener::bind(&sock).unwrap();
        let sock_bg = sock.clone();
        let tok_bg = tok_file.clone();
        let server = std::thread::spawn(move || {
            connect_and_serve_unix(
                &sock_bg,
                &tok_bg,
                &HelperPolicy {
                    allow_regular_files: true,
                },
            )
            .unwrap();
        });

        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        let client = Arc::new(accept_authenticated(reader, stream, token).unwrap());
        assert!(!tok_file.exists(), "token file must be unlinked on read");

        let dev = client.open_device(&img.to_string_lossy()).unwrap();
        let mut buf = vec![0u8; 4096];
        dev.read_exact_at(2048, &mut buf).unwrap();
        assert_eq!(&buf[..], &data[2048..6144]);
        drop(dev);
        drop(client);
        server.join().unwrap();
    }
}
