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
//!   files are served only when started with `--allow-files`;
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
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bib_io::{BlockDevice, DeviceDescriptor};
use serde::{Deserialize, Serialize};

use crate::devices::{is_disk_device_path, list_devices, open_read_only};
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

/// Writes one frame.
pub fn write_frame(w: &mut dyn Write, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|l| (*l as usize) <= MAX_HEADER)
        .ok_or_else(|| bib_io::invalid_input("frame too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

/// Reads one frame; `None` at a clean end of stream.
pub fn read_frame(r: &mut dyn Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_HEADER {
        return Err(bib_io::invalid_input(format!(
            "frame of {len} bytes is too large"
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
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

/// Serves helper requests from `input` until `bye` or end of stream. Responses (and read
/// payloads) are the only bytes ever written, all to `output`.
pub fn serve(
    input: &mut dyn Read,
    output: &mut dyn Write,
    policy: &HelperPolicy,
) -> std::io::Result<()> {
    let mut handles: HashMap<u64, Arc<dyn BlockDevice>> = HashMap::new();
    let mut next_handle = 1u64;
    let mut data = Vec::new();
    while let Some(frame) = read_frame(input)? {
        data.clear();
        let req: RequestFrame = match serde_json::from_slice(&frame) {
            Ok(r) => r,
            Err(e) => {
                let resp = fail(0, "bad_request", e.to_string());
                write_frame(
                    output,
                    &serde_json::to_vec(&resp).map_err(std::io::Error::other)?,
                )?;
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
                let p = Path::new(&path);
                let allowed = is_disk_device_path(p)
                    || (policy.allow_regular_files
                        && std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false));
                if !allowed {
                    fail(id, "not_allowed", format!("{path} is not a disk device"))
                } else if handles.len() >= MAX_HANDLES {
                    fail(id, "limit", "too many open devices")
                } else {
                    match open_read_only(p) {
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
                            handles.insert(handle, Arc::new(dev));
                            resp
                        }
                        Err(e) => fail(id, "io", e.to_string()),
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
        write_frame(
            output,
            &serde_json::to_vec(&resp).map_err(std::io::Error::other)?,
        )?;
        if resp.data_len.is_some() {
            output.write_all(&data)?;
        }
        output.flush()?;
        if stop {
            break;
        }
    }
    Ok(())
}

struct ClientIo {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Option<Child>,
}

/// A connection to a helper process (or any stream speaking the protocol).
pub struct HelperClient {
    io: Mutex<ClientIo>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperClient").finish_non_exhaustive()
    }
}

impl HelperClient {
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
                reader,
                writer,
                child,
            }),
            next_id: AtomicU64::new(1),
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
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut io = self
            .io
            .lock()
            .map_err(|_| EngineError::Io(std::io::Error::other("helper connection poisoned")))?;
        let frame = serde_json::to_vec(&RequestFrame { id, request })?;
        write_frame(&mut io.writer, &frame)?;
        io.writer.flush()?;
        let resp = read_frame(&mut io.reader)?
            .ok_or_else(|| EngineError::Io(std::io::Error::other("the helper exited")))?;
        let resp: Response = serde_json::from_slice(&resp)?;
        if resp.id != id {
            return Err(EngineError::Io(std::io::Error::other(
                "helper response out of order",
            )));
        }
        let mut got = 0usize;
        if let Some(n) = resp.data_len {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            match data {
                Some(buf) if n <= buf.len() => {
                    let dst = buf.get_mut(..n).unwrap_or_default();
                    io.reader.read_exact(dst)?;
                    got = n;
                }
                _ => {
                    return Err(EngineError::Io(std::io::Error::other(
                        "unexpected helper payload",
                    )))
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
            client: Arc::clone(self),
            handle,
            len: r.len.unwrap_or(0),
            block_size: r.block_size.unwrap_or(512),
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

impl Drop for HelperClient {
    fn drop(&mut self) {
        let _ = self.call(Request::Bye, None);
        if let Ok(mut io) = self.io.lock() {
            if let Some(mut child) = io.child.take() {
                let _ = child.wait();
            }
        }
    }
}

/// A device opened through a helper.
pub struct HelperDevice {
    client: Arc<HelperClient>,
    handle: u64,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for HelperDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperDevice")
            .field("handle", &self.handle)
            .field("len", &self.len)
            .finish()
    }
}

impl BlockDevice for HelperDevice {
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

impl Drop for HelperDevice {
    fn drop(&mut self) {
        let _ = self.client.call(
            Request::Close {
                handle: self.handle,
            },
            None,
        );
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
}
