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
use std::path::{Path, PathBuf};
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

/// Largest token file read (the token itself is 32+ hex digits).
const MAX_TOKEN_FILE: u64 = 4096;
/// Bytes of the desktop app's secret proven to a mutually authenticating helper.
pub const APP_SECRET_LEN: usize = 32;

/// Mutual authentication of a reverse-connected helper (see
/// [`connect_and_serve_unix_mutual`]): the helper proves it read the one-time token,
/// and the app then proves it is the process that launched the helper by revealing a
/// secret whose SHA-256 (`app_commit`) was handed to the helper at launch. The secret
/// itself never touches the disk or the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperMutualAuth {
    /// SHA-256 of the app's in-memory secret ([`app_commit_for`]).
    pub app_commit: [u8; 32],
    /// When known, the user id that must own the token file (Unix).
    pub token_owner_uid: Option<u32>,
    /// When set (reverse-connected helpers on macOS and Windows), the uncreated leaf
    /// directory that the helper creates to prove it runs elevated before the app reveals
    /// its secret: it creates this directory and [`ROOT_PROOF_FILE`] inside it holding
    /// [`helper_nonce_commit`] of a fresh nonce, and sends that nonce after the token.
    /// See [`RootProof`].
    pub root_proof_dir: Option<PathBuf>,
}

/// Bytes of the helper's per-session nonce (see [`HelperMutualAuth::root_proof_dir`]).
pub const HELPER_NONCE_LEN: usize = 32;
/// Legacy default leaf directory name for root-proof directories in tests/callers.
pub const ROOT_PROOF_SUBDIR: &str = "root";
/// Elevated-owned commitment file inside the proof directory.
pub const ROOT_PROOF_FILE: &str = "helper.commit";

/// The commitment a helper writes for its nonce (SHA-256, domain separated).
pub fn helper_nonce_commit(nonce: &[u8; HELPER_NONCE_LEN]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"bib-helper-root-nonce-v1");
    h.update(nonce);
    h.finalize().into()
}

/// What the app checks before revealing its secret to a reverse-connected helper.
///
/// A same-user process can read the one-time token and race the real helper to the
/// socket, but it cannot create a file owned by root/Administrators inside a safe
/// directory, cannot replace one inside an elevated-owned read-only directory, and
/// cannot invert the SHA-256 commitment. So the app requires the connecting peer to
/// send a nonce whose commitment sits in an elevated-owned proof directory before
/// `app_secret` ever leaves the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootProof {
    /// The uncreated leaf proof directory passed to the helper as `--root-proof-dir`.
    pub dir: PathBuf,
    /// Require the proof directory and file to be owned by root (Unix uid 0) or
    /// `BUILTIN\Administrators` / `NT AUTHORITY\SYSTEM` (Windows). Always on in the
    /// app; unit tests that run unprivileged turn it off.
    pub require_root_owner: bool,
}

/// Handle to a proof directory created by [`create_root_proof`], carrying identity
/// metadata so [`remove_root_proof`] never removes a swapped-in directory or symlink.
struct CreatedRootProof {
    nonce: [u8; HELPER_NONCE_LEN],
    dir: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    uid: u32,
}

fn proof_denied(why: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("helper root proof rejected: {why}"),
    )
}

/// Rejects relative paths or paths containing `..` components.
fn check_proof_path_shape(dir: &Path) -> std::io::Result<&Path> {
    if !dir.is_absolute() {
        return Err(proof_denied("proof path must be absolute"));
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(proof_denied("proof path contains parent traversal"));
    }
    dir.parent()
        .ok_or_else(|| proof_denied("proof path has no parent"))
}

/// On Unix, verifies that the parent directory is not a symbolic link, and when
/// `require_root_ancestors` is true verifies that every ancestor from `parent` up to
/// `/` is a non-symlink directory owned by uid 0 that is either non-group/world-writable
/// or sticky (such as `/private/tmp`).
#[cfg(unix)]
fn check_unix_proof_ancestors(dir: &Path, require_root_ancestors: bool) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = check_proof_path_shape(dir)?;
    let pm = std::fs::symlink_metadata(parent).map_err(|_| proof_denied("missing parent"))?;
    if pm.file_type().is_symlink() {
        return Err(proof_denied("parent is a symbolic link"));
    }
    if !pm.is_dir() {
        return Err(proof_denied("parent is not a directory"));
    }
    if !require_root_ancestors {
        return Ok(());
    }
    let mut cur = Some(parent);
    while let Some(anc) = cur {
        let m = std::fs::symlink_metadata(anc).map_err(|_| proof_denied("missing ancestor"))?;
        if m.file_type().is_symlink() {
            return Err(proof_denied("ancestor is a symbolic link"));
        }
        if !m.is_dir() {
            return Err(proof_denied("ancestor is not a directory"));
        }
        if m.uid() != 0 {
            return Err(proof_denied("ancestor is not owned by root"));
        }
        let mode = m.mode();
        if (mode & 0o022 != 0) && (mode & 0o1000 == 0) {
            return Err(proof_denied("ancestor is writable without sticky bit"));
        }
        cur = anc.parent().filter(|p| *p != anc);
    }
    Ok(())
}

#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn is_windows_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink()
        || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(windows)]
fn windows_system32_exe(rel: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(rel)
}

/// Windows `FileSystemRights` bits that allow modifying data, attributes, permissions,
/// ownership, or deleting files/subdirectories.
#[cfg(any(windows, test))]
const WIN_WRITE_OR_ADMIN_RIGHTS: u32 = 0x500D_0156;

/// Verifies the `OWNER=<SID>` and `ACE=<Type>;<SID>;<rights>` output emitted by
/// PowerShell `Get-Acl` for a Windows elevated proof directory or file.
#[cfg(any(windows, test))]
fn parse_and_verify_windows_acl_output(
    output: &str,
    require_admin_owner: bool,
) -> std::io::Result<()> {
    let mut owner: Option<&str> = None;
    let mut saw_allow_ace = false;
    let is_privileged_sid = |sid: &str| matches!(sid, "S-1-5-32-544" | "S-1-5-18");

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("OWNER=") {
            owner = Some(val.trim());
        } else if let Some(rest) = line.strip_prefix("ACE=") {
            let mut parts = rest.splitn(3, ';');
            let access_type = parts.next().unwrap_or("").trim();
            let sid = parts.next().unwrap_or("").trim();
            let rights_str = parts.next().unwrap_or("").trim();
            let rights: u32 = rights_str
                .parse()
                .map_err(|_| proof_denied("malformed Windows ACL rights"))?;
            if access_type.eq_ignore_ascii_case("Allow") {
                saw_allow_ace = true;
                if require_admin_owner
                    && !is_privileged_sid(sid)
                    && (rights & WIN_WRITE_OR_ADMIN_RIGHTS) != 0
                {
                    return Err(proof_denied("writable by non-administrator"));
                }
            }
        }
    }

    if require_admin_owner {
        let Some(owner_sid) = owner else {
            return Err(proof_denied("missing Windows owner SID"));
        };
        if !is_privileged_sid(owner_sid) {
            return Err(proof_denied("not owned by Administrators or SYSTEM"));
        }
        if !saw_allow_ace {
            return Err(proof_denied("missing Windows DACL entries"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_acl(path: &Path, require_admin_owner: bool) -> std::io::Result<()> {
    if !require_admin_owner {
        return Ok(());
    }
    let ps = windows_system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
    let script = r#"
$ErrorActionPreference = 'Stop'
$p = $env:BIB_PROOF_PATH
$acl = Get-Acl -LiteralPath $p
$owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
Write-Output "OWNER=$owner"
foreach ($r in $acl.Access) {
    $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    $type = $r.AccessControlType.ToString()
    $rights = [uint32]$r.FileSystemRights
    Write-Output "ACE=$type;$sid;$rights"
}
"#;
    let out = Command::new(&ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("BIB_PROOF_PATH", path)
        .output()
        .map_err(|_| proof_denied("failed to inspect Windows ACL"))?;
    if !out.status.success() {
        return Err(proof_denied("Windows ACL query failed"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_and_verify_windows_acl_output(&stdout, require_admin_owner)
}

/// Creates the root proof directory `dir` and its commitment file for a fresh nonce
/// (helper side). `dir` itself is created atomically (never reused or followed if a
/// symlink exists), and the file is created with `create_new(true)` (`O_CREAT|O_EXCL|O_NOFOLLOW`
/// on Unix), so nothing planted beforehand is followed or trusted.
#[cfg(unix)]
fn create_root_proof(
    dir: &Path,
    require_root_ancestors: bool,
) -> std::io::Result<CreatedRootProof> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    check_unix_proof_ancestors(dir, require_root_ancestors)?;
    let nonce = crate::util::random_bytes::<HELPER_NONCE_LEN>();
    std::fs::DirBuilder::new().mode(0o755).create(dir)?;

    let result: std::io::Result<CreatedRootProof> = (|| {
        // Set modes through the opened handles (fchmod), never by path, so nothing
        // swapped in meanwhile is changed.
        let d = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY)
            .open(dir)?;
        d.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        let d_meta = d.metadata()?;
        let s_meta = std::fs::symlink_metadata(dir)?;
        if s_meta.file_type().is_symlink()
            || !s_meta.is_dir()
            || d_meta.dev() != s_meta.dev()
            || d_meta.ino() != s_meta.ino()
        {
            return Err(proof_denied("proof directory changed during creation"));
        }
        // If we are running as root (uid 0), always enforce safe root-owned ancestors
        // even if the caller did not specify `--token-owner`.
        if d_meta.uid() == 0 {
            check_unix_proof_ancestors(dir, true)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir.join(ROOT_PROOF_FILE))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(&helper_nonce_commit(&nonce))?;
        f.flush()?;
        Ok(CreatedRootProof {
            nonce,
            dir: dir.to_path_buf(),
            dev: d_meta.dev(),
            ino: d_meta.ino(),
            uid: d_meta.uid(),
        })
    })();

    if result.is_err() {
        // Clean up only if `dir` is still a real directory we just created.
        if let Ok(m) = std::fs::symlink_metadata(dir) {
            if !m.file_type().is_symlink() && m.is_dir() {
                let _ = std::fs::remove_file(dir.join(ROOT_PROOF_FILE));
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
    result
}

#[cfg(windows)]
fn create_root_proof(dir: &Path, require_privileged: bool) -> std::io::Result<CreatedRootProof> {
    let parent = check_proof_path_shape(dir)?;
    let pm = std::fs::symlink_metadata(parent).map_err(|_| proof_denied("missing parent"))?;
    if is_windows_reparse_or_symlink(&pm) || !pm.is_dir() {
        return Err(proof_denied("parent is not a real directory"));
    }
    let nonce = crate::util::random_bytes::<HELPER_NONCE_LEN>();
    std::fs::create_dir(dir)?;

    let result: std::io::Result<CreatedRootProof> = (|| {
        let dm = std::fs::symlink_metadata(dir)?;
        if is_windows_reparse_or_symlink(&dm) || !dm.is_dir() {
            return Err(proof_denied("proof directory is a reparse point"));
        }
        if require_privileged {
            let icacls = windows_system32_exe("icacls.exe");
            // Set owner to BUILTIN\Administrators (*S-1-5-32-544) without following links.
            let st_owner = Command::new(&icacls)
                .arg(dir)
                .args(["/setowner", "*S-1-5-32-544", "/L"])
                .output()?;
            if !st_owner.status.success() {
                return Err(proof_denied("failed to set proof directory owner"));
            }
            // Strip inherited ACLs: SYSTEM & Administrators Full, Authenticated Users Read-only.
            let st_dacl = Command::new(&icacls)
                .arg(dir)
                .args([
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:(OI)(CI)F",
                    "*S-1-5-32-544:(OI)(CI)F",
                    "*S-1-5-11:(OI)(CI)R",
                    "/L",
                ])
                .output()?;
            if !st_dacl.status.success() {
                return Err(proof_denied("failed to set proof directory ACL"));
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(ROOT_PROOF_FILE))?;
        f.write_all(&helper_nonce_commit(&nonce))?;
        f.flush()?;
        Ok(CreatedRootProof {
            nonce,
            dir: dir.to_path_buf(),
        })
    })();

    if result.is_err() {
        if let Ok(m) = std::fs::symlink_metadata(dir) {
            if !is_windows_reparse_or_symlink(&m) && m.is_dir() {
                let _ = std::fs::remove_file(dir.join(ROOT_PROOF_FILE));
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
    result
}

#[cfg(not(any(unix, windows)))]
fn create_root_proof(_dir: &Path, _require_privileged: bool) -> std::io::Result<CreatedRootProof> {
    Err(proof_denied("root proof is not supported on this platform"))
}

/// Removes what [`create_root_proof`] created after verifying it is not a symbolic link
/// and (on Unix) still matches the `(dev, ino, uid)` that was created.
fn remove_root_proof(created: &CreatedRootProof) {
    let Ok(dm) = std::fs::symlink_metadata(&created.dir) else {
        return;
    };
    if dm.file_type().is_symlink() || !dm.is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dm.dev() != created.dev || dm.ino() != created.ino || dm.uid() != created.uid {
            return;
        }
    }
    #[cfg(windows)]
    if is_windows_reparse_or_symlink(&dm) {
        return;
    }
    let file = created.dir.join(ROOT_PROOF_FILE);
    if let Ok(fm) = std::fs::symlink_metadata(&file) {
        let safe_file = !fm.file_type().is_symlink() && fm.is_file();
        #[cfg(windows)]
        let safe_file = safe_file && !is_windows_reparse_or_symlink(&fm);
        if safe_file {
            let _ = std::fs::remove_file(&file);
        }
    }
    let _ = std::fs::remove_dir(&created.dir);
}

/// Verifies (app side) that `nonce` matches a commitment in the proof directory
/// `proof.dir`. Symbolic links, reparse points, group/world-writable entries, wrong
/// owners/ACLs, and non-matching digests are all rejected.
fn verify_root_proof(proof: &RootProof, nonce: &[u8; HELPER_NONCE_LEN]) -> std::io::Result<()> {
    let denied = proof_denied;
    let _parent = check_proof_path_shape(&proof.dir)?;
    #[cfg(unix)]
    check_unix_proof_ancestors(&proof.dir, proof.require_root_owner)?;
    #[cfg(not(unix))]
    {
        let pm = std::fs::symlink_metadata(_parent).map_err(|_| denied("missing parent"))?;
        if pm.file_type().is_symlink() || !pm.is_dir() {
            return Err(denied("parent is not a real directory"));
        }
        #[cfg(windows)]
        if is_windows_reparse_or_symlink(&pm) {
            return Err(denied("parent is a reparse point"));
        }
    }

    let sub = &proof.dir;
    let file = sub.join(ROOT_PROOF_FILE);
    let check = |path: &Path, want_dir: bool| -> std::io::Result<std::fs::Metadata> {
        let m = std::fs::symlink_metadata(path).map_err(|_| denied("missing"))?;
        if m.file_type().is_symlink() {
            return Err(denied("symbolic link"));
        }
        #[cfg(windows)]
        if is_windows_reparse_or_symlink(&m) {
            return Err(denied("reparse point"));
        }
        let right_type = if want_dir { m.is_dir() } else { m.is_file() };
        if !right_type {
            return Err(denied("wrong file type"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if m.mode() & 0o022 != 0 {
                return Err(denied("writable by other users"));
            }
            if proof.require_root_owner && m.uid() != 0 {
                return Err(denied("not owned by root"));
            }
        }
        #[cfg(windows)]
        verify_windows_acl(path, proof.require_root_owner)?;
        #[cfg(not(any(unix, windows)))]
        if proof.require_root_owner {
            return Err(denied("ownership cannot be verified on this platform"));
        }
        Ok(m)
    };
    check(sub, true)?;
    let meta = check(&file, false)?;
    if meta.len() != 32 {
        return Err(denied("wrong size"));
    }
    let mut oo = std::fs::OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let mut f = oo.open(&file).map_err(|_| denied("unreadable"))?;
    // The file must still be the one checked above.
    let opened = f.metadata()?;
    if !opened.is_file() {
        return Err(denied("wrong file type"));
    }
    #[cfg(windows)]
    if is_windows_reparse_or_symlink(&opened) {
        return Err(denied("reparse point"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.ino() != meta.ino() || opened.dev() != meta.dev() {
            return Err(denied("replaced while checking"));
        }
        if proof.require_root_owner && opened.uid() != 0 {
            return Err(denied("not owned by root"));
        }
    }
    let mut digest = [0u8; 32];
    f.read_exact(&mut digest)?;
    if !constant_time_eq(&digest, &helper_nonce_commit(nonce)) {
        return Err(denied("nonce does not match the commitment"));
    }
    Ok(())
}

/// A fresh random app secret for [`HelperMutualAuth`] (keep it in memory only).
pub fn generate_app_secret() -> [u8; APP_SECRET_LEN] {
    crate::util::random_bytes::<APP_SECRET_LEN>()
}

/// The commitment to `secret` given to the helper (`--app-commit <hex>`).
pub fn app_commit_for(secret: &[u8; APP_SECRET_LEN]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"bib-helper-app-secret-v1");
    h.update(secret);
    h.finalize().into()
}

/// Parses a 64-digit hex commitment (as passed on the helper's command line).
pub fn parse_app_commit(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Reads the one-time token file and deletes it. On Unix it is opened without
/// following a symbolic link, must be a regular file (not a FIFO or device) that no
/// other user can write, and, when `owner_uid` is given, owned by that user.
fn read_and_unlink_token(token_file: &Path, owner_uid: Option<u32>) -> std::io::Result<String> {
    let result = read_token_checked(token_file, owner_uid);
    let _ = std::fs::remove_file(token_file);
    let raw = result?;
    let token = raw.trim().to_string();
    if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bib_io::invalid_input("invalid helper auth token"));
    }
    Ok(token)
}

fn read_token_checked(token_file: &Path, owner_uid: Option<u32>) -> std::io::Result<String> {
    let denied = |why: &str| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("helper token file rejected: {why}"),
        )
    };
    let mut oo = std::fs::OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO planted in its place must not hang.
        oo.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        let sm = std::fs::symlink_metadata(token_file)?;
        if is_windows_reparse_or_symlink(&sm) {
            return Err(denied("symbolic link or reparse point"));
        }
    }
    let file = oo.open(token_file)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(denied("not a regular file"));
    }
    #[cfg(windows)]
    if is_windows_reparse_or_symlink(&meta) {
        return Err(denied("symbolic link or reparse point"));
    }
    if meta.len() > MAX_TOKEN_FILE {
        return Err(denied("too large"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o002 != 0 {
            return Err(denied("writable by every user"));
        }
        if let Some(uid) = owner_uid {
            if meta.uid() != uid {
                return Err(denied("owned by another user"));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = owner_uid;
    let mut raw = String::new();
    file.take(MAX_TOKEN_FILE).read_to_string(&mut raw)?;
    Ok(raw)
}

/// Sends the token line, then (with `auth`) reads the app's secret line and verifies it
/// against the commitment before anything is served.
fn helper_handshake(
    stream: &mut (impl Read + Write),
    token: &str,
    auth: Option<&HelperMutualAuth>,
    nonce: Option<&[u8; HELPER_NONCE_LEN]>,
) -> std::io::Result<()> {
    let mut first = token.as_bytes().to_vec();
    first.push(b'\n');
    if let Some(nonce) = nonce {
        first.extend_from_slice(bib_io::bytes::to_hex(nonce).as_bytes());
        first.push(b'\n');
    }
    stream.write_all(&first)?;
    stream.flush()?;
    let Some(auth) = auth else {
        return Ok(());
    };
    // `<64 hex digits>\n`, read byte by byte so nothing past it is consumed.
    let mut line = Vec::with_capacity(APP_SECRET_LEN * 2 + 1);
    let mut b = [0u8; 1];
    while line.len() <= APP_SECRET_LEN * 2 {
        stream.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let fail = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the app did not prove its identity to the helper",
        )
    };
    let text = std::str::from_utf8(&line).map_err(|_| fail())?;
    let secret: [u8; APP_SECRET_LEN] = parse_app_commit(text).ok_or_else(fail)?;
    if !constant_time_eq(&app_commit_for(&secret), &auth.app_commit) {
        return Err(fail());
    }
    Ok(())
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
    connect_unix(socket_path, token_file, policy, None)
}

/// Like [`connect_and_serve_unix`], and also requires the app to prove it launched the
/// helper ([`HelperMutualAuth`]) before serving anything.
#[cfg(unix)]
pub fn connect_and_serve_unix_mutual(
    socket_path: &Path,
    token_file: &Path,
    policy: &HelperPolicy,
    auth: &HelperMutualAuth,
) -> std::io::Result<()> {
    connect_unix(socket_path, token_file, policy, Some(auth))
}

#[cfg(unix)]
fn connect_unix(
    socket_path: &Path,
    token_file: &Path,
    policy: &HelperPolicy,
    auth: Option<&HelperMutualAuth>,
) -> std::io::Result<()> {
    use std::os::unix::net::UnixStream;
    let token = read_and_unlink_token(token_file, auth.and_then(|a| a.token_owner_uid))?;
    let proof_dir = auth.and_then(|a| a.root_proof_dir.as_deref());
    let require_root_ancestors = auth.and_then(|a| a.token_owner_uid).is_some();
    let created = match proof_dir {
        Some(dir) => Some(create_root_proof(dir, require_root_ancestors)?),
        None => None,
    };
    let nonce = created.as_ref().map(|c| c.nonce);
    let handshake = UnixStream::connect(socket_path).and_then(|mut stream| {
        helper_handshake(&mut stream, &token, auth, nonce.as_ref()).map(|()| stream)
    });
    // The proof has served its purpose once the app answered (or failed to): remove
    // it cleanly before serving.
    if let Some(c) = created {
        remove_root_proof(&c);
    }
    let mut stream = handshake?;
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
    connect_tcp(addr, token_file, policy, None)
}

/// Like [`connect_and_serve_tcp`], and also requires the app to prove it launched the
/// helper ([`HelperMutualAuth`]) before serving anything.
pub fn connect_and_serve_tcp_mutual(
    addr: &str,
    token_file: &Path,
    policy: &HelperPolicy,
    auth: &HelperMutualAuth,
) -> std::io::Result<()> {
    connect_tcp(addr, token_file, policy, Some(auth))
}

fn connect_tcp(
    addr: &str,
    token_file: &Path,
    policy: &HelperPolicy,
    auth: Option<&HelperMutualAuth>,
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
    let token = read_and_unlink_token(token_file, auth.and_then(|a| a.token_owner_uid))?;
    let proof_dir = auth.and_then(|a| a.root_proof_dir.as_deref());
    let require_privileged = cfg!(windows) || auth.and_then(|a| a.token_owner_uid).is_some();
    let created = match proof_dir {
        Some(dir) => Some(create_root_proof(dir, require_privileged)?),
        None => None,
    };
    let nonce = created.as_ref().map(|c| c.nonce);
    let handshake = TcpStream::connect(parsed).and_then(|mut stream| {
        let _ = stream.set_nodelay(true);
        helper_handshake(&mut stream, &token, auth, nonce.as_ref()).map(|()| stream)
    });
    if let Some(c) = created {
        remove_root_proof(&c);
    }
    let mut stream = handshake?;
    let mut reader = stream.try_clone()?;
    serve(&mut reader, &mut stream, policy)
}

/// Reads the initial one-time authentication line from a reverse-connected helper stream
/// and returns a [`HelperClient`] if it matches `expected_token`.
pub fn accept_authenticated<R, W>(
    reader: R,
    writer: W,
    expected_token: &str,
) -> Result<HelperClient>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    accept_inner(reader, writer, expected_token, None, None)
}

/// Like [`accept_authenticated`], then proves the app's identity to a helper started
/// with [`HelperMutualAuth`] by sending `app_secret` (whose [`app_commit_for`] the
/// helper was given).
pub fn accept_authenticated_mutual<R, W>(
    reader: R,
    writer: W,
    expected_token: &str,
    app_secret: &[u8; APP_SECRET_LEN],
) -> Result<HelperClient>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    accept_inner(reader, writer, expected_token, Some(app_secret), None)
}

/// Like [`accept_authenticated_mutual`], but before revealing `app_secret` also reads
/// the helper's nonce (sent after the token) and requires it to match the elevated-owned
/// commitment described by `proof` ([`RootProof`]). A peer that only stole the token
/// never receives the secret.
pub fn accept_authenticated_mutual_with_proof<R, W>(
    reader: R,
    writer: W,
    expected_token: &str,
    app_secret: &[u8; APP_SECRET_LEN],
    proof: &RootProof,
) -> Result<HelperClient>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    accept_inner(
        reader,
        writer,
        expected_token,
        Some(app_secret),
        Some(proof),
    )
}

/// Alias for [`accept_authenticated_mutual_with_proof`].
pub fn accept_authenticated_mutual_root<R, W>(
    reader: R,
    writer: W,
    expected_token: &str,
    app_secret: &[u8; APP_SECRET_LEN],
    proof: &RootProof,
) -> Result<HelperClient>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    accept_authenticated_mutual_with_proof(reader, writer, expected_token, app_secret, proof)
}

fn accept_inner<R, W>(
    mut reader: R,
    mut writer: W,
    expected_token: &str,
    app_secret: Option<&[u8; APP_SECRET_LEN]>,
    proof: Option<&RootProof>,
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
    if let Some(proof) = proof {
        // `<64 hex digits>\n`: the helper's nonce.
        let mut line = [0u8; HELPER_NONCE_LEN * 2 + 1];
        reader.read_exact(&mut line)?;
        let nonce = line
            .split_last()
            .filter(|(nl, _)| **nl == b'\n')
            .and_then(|(_, hex)| std::str::from_utf8(hex).ok())
            .and_then(parse_app_commit);
        let Some(nonce) = nonce else {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "helper root proof rejected: malformed nonce",
            )));
        };
        verify_root_proof(proof, &nonce)?;
    }
    if let Some(secret) = app_secret {
        let mut line = bib_io::bytes::to_hex(secret).into_bytes();
        line.push(b'\n');
        writer.write_all(&line)?;
        writer.flush()?;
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
/// device, or (with `allow_files`) a regular file. On Unix the path is resolved ONCE;
/// that exact canonical path is what is validated (on macOS it must name a
/// `/dev/diskN…` or `/dev/rdiskN…` node) and what is opened, with `O_NOFOLLOW`, so a
/// symbolic link swapped in after the check cannot redirect the open; the opened
/// file's own type is then verified.
fn open_for_helper(path: &Path, allow_files: bool) -> std::io::Result<Arc<dyn BlockDevice>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let canonical = std::fs::canonicalize(path)?;
        let disk_name =
            !cfg!(target_os = "macos") || crate::devices::is_macos_disk_node_name(&canonical);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&canonical)?;
        let meta = file.metadata()?;
        let ft = meta.file_type();
        let device = disk_name
            && (ft.is_block_device() || (cfg!(target_os = "macos") && ft.is_char_device()));
        if !(device || (allow_files && ft.is_file())) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a disk device", path.display()),
            ));
        }
        let alignment = if device {
            crate::devices::device_read_alignment(&canonical)
        } else {
            1
        };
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

    #[cfg(unix)]
    #[test]
    fn mutual_auth_requires_the_apps_secret() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.img");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&img, &data).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret = generate_app_secret();
        assert_ne!(secret, generate_app_secret());
        let auth = HelperMutualAuth {
            app_commit: app_commit_for(&secret),
            token_owner_uid: None,
            root_proof_dir: None,
        };
        let commit_hex = bib_io::bytes::to_hex(&auth.app_commit);
        assert_eq!(parse_app_commit(&commit_hex), Some(auth.app_commit));
        assert_eq!(parse_app_commit("zz"), None);

        for (n, good) in [(0, true), (1, false)] {
            let sock = dir.path().join(format!("h{n}.sock"));
            let tok_file = dir.path().join(format!("tok{n}"));
            std::fs::write(&tok_file, token).unwrap();
            let listener = UnixListener::bind(&sock).unwrap();
            let (sock_bg, tok_bg) = (sock.clone(), tok_file.clone());
            let auth_bg = auth.clone();
            let server = std::thread::spawn(move || {
                connect_and_serve_unix_mutual(
                    &sock_bg,
                    &tok_bg,
                    &HelperPolicy {
                        allow_regular_files: true,
                    },
                    &auth_bg,
                )
            });
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            let sent = if good { secret } else { [7u8; APP_SECRET_LEN] };
            let accepted = accept_authenticated_mutual(reader, stream, token, &sent);
            if good {
                let client = Arc::new(accepted.unwrap());
                let dev = client.open_device(&img.to_string_lossy()).unwrap();
                let mut buf = vec![0u8; 4096];
                dev.read_exact_at(0, &mut buf).unwrap();
                assert_eq!(&buf[..], &data[..4096]);
                drop(dev);
                drop(client);
                server.join().unwrap().unwrap();
            } else {
                // The helper refuses before serving anything.
                let err = server.join().unwrap().unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                // The app side may already see the connection closed.
                if let Ok(client) = accepted {
                    assert!(Arc::new(client)
                        .open_device(&img.to_string_lossy())
                        .is_err());
                }
            }
            assert!(!tok_file.exists());
        }
    }

    /// A writer whose bytes the test can inspect after handing it to the client.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn root_proof_handshake_serves_and_cleans_up() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let proof_dir = dir.path().join("proof");
        let img = dir.path().join("disk.img");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&img, &data).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret = generate_app_secret();
        let auth = HelperMutualAuth {
            app_commit: app_commit_for(&secret),
            token_owner_uid: None,
            root_proof_dir: Some(proof_dir.clone()),
        };
        let sock = dir.path().join("h.sock");
        let tok_file = dir.path().join("tok");
        std::fs::write(&tok_file, token).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        let (sock_bg, tok_bg) = (sock.clone(), tok_file.clone());
        let server = std::thread::spawn(move || {
            connect_and_serve_unix_mutual(
                &sock_bg,
                &tok_bg,
                &HelperPolicy {
                    allow_regular_files: true,
                },
                &auth,
            )
        });
        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        // Tests run unprivileged, so the owner check is off; everything else applies.
        let proof = RootProof {
            dir: proof_dir.clone(),
            require_root_owner: false,
        };
        let client = Arc::new(
            accept_authenticated_mutual_with_proof(reader, stream, token, &secret, &proof).unwrap(),
        );
        let dev = client.open_device(&img.to_string_lossy()).unwrap();
        let mut buf = vec![0u8; 4096];
        dev.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf[..], &data[..4096]);
        // The helper removed its proof once the app answered.
        assert!(!proof_dir.exists());
        drop(dev);
        drop(client);
        server.join().unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tcp_mutual_auth_with_proof_serves_and_cleans_up() {
        use std::net::TcpListener;
        let dir = tempfile::tempdir().unwrap();
        let proof_dir = dir.path().join("tcp-proof");
        let img = dir.path().join("disk.img");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&img, &data).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret = generate_app_secret();
        let auth = HelperMutualAuth {
            app_commit: app_commit_for(&secret),
            token_owner_uid: None,
            root_proof_dir: Some(proof_dir.clone()),
        };
        let tok_file = dir.path().join("tok");
        std::fs::write(&tok_file, token).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let tok_bg = tok_file.clone();
        let server = std::thread::spawn(move || {
            connect_and_serve_tcp_mutual(
                &addr,
                &tok_bg,
                &HelperPolicy {
                    allow_regular_files: true,
                },
                &auth,
            )
        });
        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        let proof = RootProof {
            dir: proof_dir.clone(),
            require_root_owner: false,
        };
        let client = Arc::new(
            accept_authenticated_mutual_with_proof(reader, stream, token, &secret, &proof).unwrap(),
        );
        let dev = client.open_device(&img.to_string_lossy()).unwrap();
        let mut buf = vec![0u8; 4096];
        dev.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf[..], &data[..4096]);
        assert!(!proof_dir.exists());
        drop(dev);
        drop(client);
        server.join().unwrap().unwrap();
    }

    /// Plants a proof directory/file for `nonce` and returns `(temp_parent, proof_dir)`.
    fn plant_proof(nonce: &[u8; HELPER_NONCE_LEN]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join(ROOT_PROOF_SUBDIR);
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(ROOT_PROOF_FILE), helper_nonce_commit(nonce)).unwrap();
        #[cfg(unix)]
        {
            // Independent of the test runner's umask: what a root helper creates.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(
                sub.join(ROOT_PROOF_FILE),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        (dir, sub)
    }

    /// Runs the app side against a peer that sends `token` and `nonce_line`; returns
    /// whether it succeeded and everything the app wrote to the peer.
    fn app_side(
        proof: &RootProof,
        nonce_line: &[u8],
        secret: &[u8; APP_SECRET_LEN],
    ) -> (bool, Vec<u8>) {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut incoming = format!("{token}\n").into_bytes();
        incoming.extend_from_slice(nonce_line);
        let sink = Sink::default();
        let r = accept_authenticated_mutual_with_proof(
            std::io::Cursor::new(incoming),
            sink.clone(),
            token,
            secret,
            proof,
        );
        let written = sink.0.lock().unwrap().clone();
        (r.is_ok(), written)
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn token_thief_without_root_proof_never_gets_the_app_secret() {
        let secret = generate_app_secret();
        let secret_hex = bib_io::bytes::to_hex(&secret).into_bytes();
        let real_nonce = [0x5au8; HELPER_NONCE_LEN];
        let (_tmp, proof_dir) = plant_proof(&real_nonce);
        let proof = RootProof {
            dir: proof_dir,
            require_root_owner: false,
        };
        let line = |n: &[u8; HELPER_NONCE_LEN]| {
            let mut l = bib_io::bytes::to_hex(n).into_bytes();
            l.push(b'\n');
            l
        };

        // The matching nonce gets the secret (the fake stream then ends, so the hello
        // that follows fails, which is fine: only what was written matters here).
        let (_, written) = app_side(&proof, &line(&real_nonce), &secret);
        assert!(contains(&written, &secret_hex));

        // A wrong nonce, a malformed one, or none at all: the secret is never written.
        for bad in [
            line(&[0x11u8; HELPER_NONCE_LEN]),
            b"not-hex\n".to_vec(),
            Vec::new(),
        ] {
            let (ok, written) = app_side(&proof, &bad, &secret);
            assert!(!ok);
            assert!(!contains(&written, &secret_hex), "secret leaked");
            assert!(written.is_empty());
        }

        // Missing commitment.
        let empty = tempfile::tempdir().unwrap();
        let missing = RootProof {
            dir: empty.path().join("missing"),
            require_root_owner: false,
        };
        let (ok, written) = app_side(&missing, &line(&real_nonce), &secret);
        assert!(!ok && written.is_empty());

        // A commitment for a different nonce.
        let (_other_tmp, other_dir) = plant_proof(&[0x22u8; HELPER_NONCE_LEN]);
        let mismatch = RootProof {
            dir: other_dir,
            require_root_owner: false,
        };
        let (ok, written) = app_side(&mismatch, &line(&real_nonce), &secret);
        assert!(!ok && written.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn root_proof_rejects_links_loose_modes_and_non_root_owners() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let nonce = [0x33u8; HELPER_NONCE_LEN];
        let secret = generate_app_secret();
        let mut nl = bib_io::bytes::to_hex(&nonce).into_bytes();
        nl.push(b'\n');
        let proof_for = |d: &Path, root: bool| RootProof {
            dir: d.to_path_buf(),
            require_root_owner: root,
        };

        // A symbolic link in place of the commitment file (pointing at a valid one).
        let (_real_tmp, real_dir) = plant_proof(&nonce);
        let linked = tempfile::tempdir().unwrap();
        let sub = linked.path().join(ROOT_PROOF_SUBDIR);
        std::fs::create_dir(&sub).unwrap();
        std::os::unix::fs::symlink(real_dir.join(ROOT_PROOF_FILE), sub.join(ROOT_PROOF_FILE))
            .unwrap();
        assert!(!app_side(&proof_for(&sub, false), &nl, &secret).0);

        // A symbolic link in place of the proof directory.
        let dlink = tempfile::tempdir().unwrap();
        let linked_proof_dir = dlink.path().join(ROOT_PROOF_SUBDIR);
        std::os::unix::fs::symlink(&real_dir, &linked_proof_dir).unwrap();
        assert!(!app_side(&proof_for(&linked_proof_dir, false), &nl, &secret).0);

        // A symbolic link in place of the parent directory of the proof directory.
        let parent_link_holder = tempfile::tempdir().unwrap();
        let parent_symlink = parent_link_holder.path().join("swapped-parent");
        std::os::unix::fs::symlink(_real_tmp.path(), &parent_symlink).unwrap();
        let via_linked_parent = parent_symlink.join(ROOT_PROOF_SUBDIR);
        assert!(!app_side(&proof_for(&via_linked_parent, false), &nl, &secret).0);

        // A group/world-writable proof directory.
        let (_loose_tmp, loose_dir) = plant_proof(&nonce);
        std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!app_side(&proof_for(&loose_dir, false), &nl, &secret).0);

        // Owned by this (non-root) user: refused when root ownership is required.
        let (_mine_tmp, mine_dir) = plant_proof(&nonce);
        assert!(!app_side(&proof_for(&mine_dir, false), &nl, &secret)
            .1
            .is_empty());
        let uid = std::fs::metadata(&mine_dir).unwrap().uid();
        if uid != 0 {
            let (ok, written) = app_side(&proof_for(&mine_dir, true), &nl, &secret);
            assert!(!ok && written.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn helper_refuses_pre_existing_and_symlinked_proof_directories() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        assert!(create_root_proof(&existing, false).is_err());

        // Symlinked leaf proof directory: rejected, and target is untouched.
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let sentinel = target.join("keep");
        std::fs::write(&sentinel, b"important").unwrap();
        let leaf_link = dir.path().join("leaf-link");
        std::os::unix::fs::symlink(&target, &leaf_link).unwrap();
        assert!(create_root_proof(&leaf_link, false).is_err());
        assert!(sentinel.exists());

        // Symlinked parent directory: rejected before mkdir.
        let parent_link = dir.path().join("parent-link");
        std::os::unix::fs::symlink(&target, &parent_link).unwrap();
        assert!(create_root_proof(&parent_link.join("child"), false).is_err());
        assert!(!target.join("child").exists());

        // Relative or parent-traversal paths are rejected.
        assert!(create_root_proof(Path::new("relative/proof"), false).is_err());
        assert!(create_root_proof(&dir.path().join("..").join("proof"), false).is_err());

        // Normal unprivileged creation, verification, and cleanup.
        let fresh = tempfile::tempdir().unwrap();
        let proof_dir = fresh.path().join("bib-rp-test");
        let created = create_root_proof(&proof_dir, false).unwrap();
        let proof = RootProof {
            dir: proof_dir.clone(),
            require_root_owner: false,
        };
        verify_root_proof(&proof, &created.nonce).unwrap();
        remove_root_proof(&created);
        assert!(!proof_dir.exists());
    }

    #[test]
    fn windows_acl_parser_enforces_admin_owner_and_denies_non_admin_write() {
        // Valid: BUILTIN\Administrators owner, SYSTEM + Administrators Full, Auth Users Read.
        let valid_admin = "\
OWNER=S-1-5-32-544
ACE=Allow;S-1-5-18;2032127
ACE=Allow;S-1-5-32-544;2032127
ACE=Allow;S-1-5-11;1179817
";
        assert!(parse_and_verify_windows_acl_output(valid_admin, true).is_ok());

        // Valid: NT AUTHORITY\SYSTEM owner.
        let valid_system = "\
OWNER=S-1-5-18
ACE=Allow;S-1-5-18;2032127
ACE=Allow;S-1-5-11;1179817
";
        assert!(parse_and_verify_windows_acl_output(valid_system, true).is_ok());

        // Rejected: owned by a regular user SID.
        let non_admin_owner = "\
OWNER=S-1-5-21-100-200-300-1001
ACE=Allow;S-1-5-32-544;2032127
ACE=Allow;S-1-5-11;1179817
";
        assert!(parse_and_verify_windows_acl_output(non_admin_owner, true).is_err());

        // Rejected: non-admin has WriteData (0x2) or FullControl (2032127).
        let non_admin_write = "\
OWNER=S-1-5-32-544
ACE=Allow;S-1-5-32-544;2032127
ACE=Allow;S-1-5-21-100-200-300-1001;1179819
";
        assert!(parse_and_verify_windows_acl_output(non_admin_write, true).is_err());

        // Rejected: missing owner or empty output.
        assert!(parse_and_verify_windows_acl_output("", true).is_err());
        assert!(parse_and_verify_windows_acl_output("OWNER=S-1-5-32-544\n", true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn token_files_must_be_private_regular_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        let real = dir.path().join("real");
        std::fs::write(&real, token).unwrap();
        // A symbolic link is never followed (and is removed).
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_and_unlink_token(&link, None).is_err());
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert!(real.exists());
        // World-writable: rejected.
        let ww = dir.path().join("ww");
        std::fs::write(&ww, token).unwrap();
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_and_unlink_token(&ww, None).is_err());
        // Wrong owner: rejected; right owner: accepted.
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&real).unwrap().uid();
        let other = dir.path().join("other");
        std::fs::write(&other, token).unwrap();
        assert!(read_and_unlink_token(&other, Some(uid.wrapping_add(1))).is_err());
        assert_eq!(read_and_unlink_token(&real, Some(uid)).unwrap(), token);
        assert!(!real.exists());
    }

    #[test]
    fn macos_disk_node_names_are_exact() {
        for ok in [
            "/dev/disk4",
            "/dev/rdisk4",
            "/dev/disk4s2",
            "/dev/rdisk10s2s1",
        ] {
            assert!(
                crate::devices::is_macos_disk_node_name(Path::new(ok)),
                "{ok}"
            );
        }
        for bad in [
            "/dev/mem",
            "/dev/disk",
            "/dev/disks",
            "/dev/disk4s",
            "/dev/disk4x",
            "/dev/rdisk/../mem",
            "/tmp/dev/disk4",
            "/dev/disk4/..",
            "/dev/klog",
        ] {
            assert!(
                !crate::devices::is_macos_disk_node_name(Path::new(bad)),
                "{bad}"
            );
        }
    }
}
