//! Reading recovered content: byte-range previews, a streaming reader and the hex view.
//!
//! A [`RecoveryContext`] pairs a [`ScanSession`] with its reopened source and mounted
//! filesystem. Reads go straight to the source: filesystem entries through the driver's
//! [`MountedFs::read_entry_at`] (decompressing as needed), carved hits from the scanned
//! target at the hit's offset. Nothing is copied to a cache first.
//!
//! [`RecoveryContext::document_preview`] (and [`extract_document_preview`] for bytes
//! already in memory) turns archives and Office documents into structured, bounded
//! previews: ZIP / TAR / gzip listings ([`archive`]) and Word paragraphs, Excel sheet
//! tables or PowerPoint slide text ([`office`]).

pub mod archive;
pub mod office;

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use bib_fs::{BlockDevice, DriverRegistry, EntryKind, MountedFs, UnlockCredentials};
use serde::{Deserialize, Serialize};

use self::archive::{list_gzip, list_tar, list_zip, looks_like_tar, ArchivePreview, MAX_INPUT};
use self::office::{extract_office, is_office_package, OfficePreview};

use crate::devices::{open_volume, Source, Target};
use crate::error::{EngineError, Result};
use crate::scanner::describe_target;
use crate::session::{ContentLocation, ScanSession};

/// Largest single [`RecoveryContext::read_entry_range`] (64 MiB).
pub const MAX_RANGE: usize = 64 << 20;
/// Largest single [`RecoveryContext::read_hex_block`] (1 MiB).
pub const MAX_HEX: usize = 1 << 20;

/// Reusable opened source and mounted filesystem shared across multiple
/// [`RecoveryContext`] handles (each with its own [`ScanSession`] SQLite connection),
/// avoiding redundant partition discovery and filesystem mounts on slow drives.
#[derive(Clone)]
pub struct RecoveryTarget {
    source: Source,
    target: Target,
    fs: Option<Arc<dyn MountedFs>>,
    fs_error: Option<String>,
}

impl std::fmt::Debug for RecoveryTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryTarget")
            .field("source", &self.source)
            .field("target", &self.target)
            .finish()
    }
}

/// A scan session with its source reopened, ready to preview and export.
pub struct RecoveryContext {
    session: ScanSession,
    source: Source,
    target: Target,
    fs: Option<Arc<dyn MountedFs>>,
    fs_error: Option<String>,
}

impl std::fmt::Debug for RecoveryContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryContext")
            .field("session", &self.session)
            .field("source", &self.source)
            .field("target", &self.target)
            .finish()
    }
}

impl RecoveryContext {
    /// Reopens the source recorded in `session` (read-only) and mounts its filesystem.
    pub fn open(
        registry: &DriverRegistry,
        session: ScanSession,
        credentials: Option<&UnlockCredentials>,
    ) -> Result<Self> {
        let meta = session
            .scan_meta()?
            .ok_or_else(|| EngineError::InvalidArgument("the session holds no scan".into()))?;
        let source_path = std::path::Path::new(&meta.source_path);
        let source = if crate::devices::looks_like_raw_device_path(source_path) {
            let volume = session.volume()?;
            let identity = session.source_identity()?;
            let devices = crate::devices::list_devices().unwrap_or_default();
            let query = crate::devices::SessionDeviceQuery {
                recorded_path: &meta.source_path,
                source_size: meta.source_size,
                target: meta.target,
                volume_label: volume.as_ref().and_then(|v| v.label.as_deref()),
                volume_uuid: volume.as_ref().and_then(|v| v.uuid.as_deref()),
                fs_kind: volume.as_ref().map(|v| v.kind.as_str()),
                identity: identity.as_ref(),
            };
            match crate::devices::match_physical_device(&query, &devices) {
                crate::devices::DeviceMatch::Matched(desc) => {
                    Source::open_with_descriptor(&desc.path, desc.clone())?
                }
                crate::devices::DeviceMatch::Ambiguous(_) => {
                    return Err(EngineError::InvalidArgument(
                        "multiple connected drives match this scan session".into(),
                    ));
                }
                crate::devices::DeviceMatch::NotFound => {
                    if devices.is_empty() && crate::devices::is_raw_device_path(source_path) {
                        Source::open(source_path)?
                    } else {
                        return Err(EngineError::NotFound(format!(
                            "the scanned drive ({}) is not connected",
                            meta.source_path
                        )));
                    }
                }
            }
        } else {
            Source::open(&meta.source_path).map_err(|e| {
                EngineError::NotFound(format!(
                    "the scanned source {} is not available ({e})",
                    meta.source_path
                ))
            })?
        };
        Self::with_source(registry, session, source, credentials)
    }

    /// Uses an already-open `source` (it must be the one the session scanned).
    pub fn with_source(
        registry: &DriverRegistry,
        session: ScanSession,
        source: Source,
        credentials: Option<&UnlockCredentials>,
    ) -> Result<Self> {
        let meta = session
            .scan_meta()?
            .ok_or_else(|| EngineError::InvalidArgument("the session holds no scan".into()))?;
        if meta.source_size != source.len() {
            return Err(EngineError::InvalidArgument(format!(
                "{} is {} bytes but the session scanned {} bytes",
                source.origin().display(),
                source.len(),
                meta.source_size
            )));
        }
        let target = source.target(meta.target.partition)?;
        if target.spec != meta.target {
            return Err(EngineError::InvalidArgument(format!(
                "{} no longer matches the session",
                describe_target(&meta.target)
            )));
        }
        if let Some(id) = session.source_identity()? {
            if let (Some(want), Some(got)) = (
                id.disk_id.as_deref(),
                source.partition_table().disk_id.as_deref(),
            ) {
                if !crate::devices::ids_equal(want, got) {
                    return Err(EngineError::InvalidArgument(
                        "this session belongs to a different disk (disk identifier mismatch)"
                            .into(),
                    ));
                }
            }
            if let Some(want) = id.partition_guid.as_deref() {
                let got = meta.target.partition.and_then(|part_idx| {
                    source
                        .partition_table()
                        .partitions
                        .iter()
                        .find(|p| p.index == part_idx)
                        .and_then(|p| p.guid.as_deref())
                });
                if let Some(got) = got {
                    if !crate::devices::ids_equal(want, got) {
                        return Err(EngineError::InvalidArgument(
                            "this session belongs to a different partition (partition GUID mismatch)"
                                .into(),
                        ));
                    }
                }
            }
        }
        let mut fs: Option<Arc<dyn MountedFs>> = None;
        let mut fs_error = None;
        if let Some(vol) = session.volume()? {
            // Open the recorded driver directly instead of probing all 9 filesystem
            // drivers from disk every time a preview or recovery context opens.
            if let Some(drv) = registry.driver_for(vol.kind) {
                let opened = if target.is_multi_device() {
                    drv.open_multi(target.all_devices())
                } else {
                    drv.open(Arc::clone(&target.device))
                };
                match opened {
                    Ok(mut f) => {
                        if let Some(c) = credentials {
                            if f.info().encrypted {
                                f.unlock(c)?;
                            }
                        }
                        fs = Some(Arc::from(f));
                    }
                    Err(e) => fs_error = Some(e.to_string()),
                }
            } else {
                match registry.best_match(target.device.as_ref()) {
                    Some(m) => {
                        let opened = if target.is_multi_device() {
                            m.driver
                                .open_multi(target.all_devices())
                                .map_err(|e| e.to_string())
                        } else {
                            open_volume(&m, Arc::clone(&target.device))
                        };
                        match opened {
                            Ok(mut f) => {
                                if let Some(c) = credentials {
                                    if f.info().encrypted {
                                        f.unlock(c)?;
                                    }
                                }
                                fs = Some(Arc::from(f));
                            }
                            Err(e) => fs_error = Some(e),
                        }
                    }
                    None => fs_error = Some("the filesystem is no longer recognized".into()),
                }
            }
        }
        Ok(Self {
            session,
            source,
            target,
            fs,
            fs_error,
        })
    }

    /// Reuses an already-opened [`RecoveryTarget`] with a fresh [`ScanSession`] connection,
    /// performing zero disk reads.
    pub fn from_target(session: ScanSession, shared: RecoveryTarget) -> Self {
        Self {
            session,
            source: shared.source,
            target: shared.target,
            fs: shared.fs,
            fs_error: shared.fs_error,
        }
    }

    /// Clones a cheap handle to this context's opened source and mounted filesystem so
    /// additional [`RecoveryContext`] instances can share it without re-reading the drive.
    pub fn share_target(&self) -> RecoveryTarget {
        RecoveryTarget {
            source: self.source.clone(),
            target: self.target.clone(),
            fs: self.fs.clone(),
            fs_error: self.fs_error.clone(),
        }
    }

    /// The session.
    pub fn session(&self) -> &ScanSession {
        &self.session
    }

    /// The reopened source.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The scanned target (hex offsets are relative to it).
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Gives the session back.
    pub fn into_session(self) -> ScanSession {
        self.session
    }

    pub(crate) fn read_location(
        &self,
        loc: &ContentLocation,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        read_location_with(
            &self.target.device,
            self.fs.as_ref(),
            self.fs_error.as_deref(),
            loc,
            offset,
            buf,
        )
    }

    /// A thread-safe reader of this context's content (no session access), so content
    /// can be read without holding a lock around the whole context.
    pub(crate) fn content_reader(&self) -> ContentReader {
        ContentReader {
            device: Arc::clone(&self.target.device),
            fs: self.fs.clone(),
            fs_error: self.fs_error.clone(),
        }
    }

    /// Reads `len` bytes (fewer at the end) of entry `entry_id` starting at `offset`,
    /// directly from the source. At most [`MAX_RANGE`] bytes per call.
    pub fn read_entry_range(&self, entry_id: i64, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_RANGE {
            return Err(EngineError::InvalidArgument(format!(
                "range of {len} bytes exceeds the {MAX_RANGE}-byte limit"
            )));
        }
        let loc = self.session.content_location(entry_id)?;
        let mut out = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let Some(dst) = out.get_mut(done..) else {
                break;
            };
            let n = self.read_location(&loc, offset.saturating_add(done as u64), dst)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        out.truncate(done);
        Ok(out)
    }

    /// Raw bytes of the scanned target at `phys_offset` (relative to the target, as are
    /// carved offsets and extents), for the hex viewer. At most [`MAX_HEX`] bytes; fewer
    /// at the end of the target.
    pub fn read_hex_block(&self, phys_offset: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_HEX {
            return Err(EngineError::InvalidArgument(format!(
                "hex block of {len} bytes exceeds the {MAX_HEX}-byte limit"
            )));
        }
        let dev = &self.target.device;
        let avail = dev.len().saturating_sub(phys_offset).min(len as u64);
        let mut out = vec![0u8; usize::try_from(avail).unwrap_or(0)];
        dev.read_exact_at(phys_offset, &mut out)?;
        Ok(out)
    }

    /// A streaming [`Read`] + [`Seek`] view of entry `entry_id` (for players, hashing and
    /// export).
    pub fn open_entry_reader(&self, entry_id: i64) -> Result<EntryReader<'_>> {
        let entry = self
            .session
            .get_entry(entry_id)?
            .ok_or_else(|| EngineError::NotFound(format!("entry {entry_id}")))?;
        let loc = self.session.content_location(entry_id)?;
        Ok(EntryReader {
            ctx: self,
            loc,
            size: entry.size,
            pos: 0,
        })
    }
}

/// Reads entry content from an already-resolved [`ContentLocation`]: the scanned
/// target and mounted filesystem of a [`RecoveryContext`], without its (single-thread)
/// session connection. Cheap to clone and `Send + Sync`.
#[derive(Clone)]
pub(crate) struct ContentReader {
    device: Arc<dyn bib_io::BlockDevice>,
    fs: Option<Arc<dyn MountedFs>>,
    fs_error: Option<String>,
}

impl std::fmt::Debug for ContentReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentReader")
            .field("len", &self.device.len())
            .field("fs", &self.fs.is_some())
            .finish()
    }
}

impl ContentReader {
    /// Reads up to `buf.len()` bytes of the content at `loc` from `offset` (`0` at the
    /// end).
    pub(crate) fn read_location(
        &self,
        loc: &ContentLocation,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        read_location_with(
            &self.device,
            self.fs.as_ref(),
            self.fs_error.as_deref(),
            loc,
            offset,
            buf,
        )
    }
}

fn read_location_with(
    device: &Arc<dyn bib_io::BlockDevice>,
    fs: Option<&Arc<dyn MountedFs>>,
    fs_error: Option<&str>,
    loc: &ContentLocation,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize> {
    match loc {
        ContentLocation::Carved {
            offset: start,
            size,
        } => {
            if offset >= *size || buf.is_empty() {
                return Ok(0);
            }
            let pos = start
                .checked_add(offset)
                .ok_or_else(|| EngineError::InvalidArgument("offset overflows".into()))?;
            let dev_avail = device.len().saturating_sub(pos);
            let want = (*size - offset).min(buf.len() as u64).min(dev_avail);
            let n = usize::try_from(want).unwrap_or(0);
            if n == 0 {
                return Ok(0);
            }
            let Some(dst) = buf.get_mut(..n) else {
                return Ok(0);
            };
            let mut done = 0usize;
            while done < n {
                let Some(rem) = dst.get_mut(done..) else {
                    break;
                };
                let k = device.read_at(pos.saturating_add(done as u64), rem)?;
                if k == 0 {
                    break;
                }
                done += k;
            }
            Ok(done)
        }
        ContentLocation::Fs(entry) => {
            let fs = fs.ok_or_else(|| {
                EngineError::Unsupported(format!(
                    "the filesystem cannot be read: {}",
                    fs_error.unwrap_or("not opened")
                ))
            })?;
            Ok(fs.read_entry_at(entry, offset, buf)?)
        }
    }
}

/// A structured inline preview of an archive or an Office document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DocumentPreview {
    /// The listing of a ZIP, TAR, `.tar.gz` or `.gz` archive.
    Archive(ArchivePreview),
    /// The text of a Word, Excel or PowerPoint document.
    Office(OfficePreview),
}

const OFFICE_EXTS: [&str; 9] = [
    "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm", "potx",
];
const ZIP_EXTS: [&str; 6] = ["zip", "jar", "apk", "epub", "odt", "ods"];

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_zip_magic(data: &[u8]) -> bool {
    matches!(data.get(..4), Some(b"PK\x03\x04" | b"PK\x05\x06"))
}

fn is_gzip_magic(data: &[u8]) -> bool {
    data.get(..2) == Some([0x1f, 0x8b].as_slice())
}

/// Builds the preview of a whole archive or document held in `data` (at most
/// [`archive::MAX_INPUT`] bytes); `name` picks the format when the magic bytes do not.
/// `Ok(None)` means the content is neither an archive nor an Office document.
pub fn extract_document_preview(name: &str, data: &[u8]) -> Result<Option<DocumentPreview>> {
    if data.len() > MAX_INPUT {
        return Err(EngineError::InvalidArgument(format!(
            "{} bytes exceeds the {MAX_INPUT}-byte preview limit",
            data.len()
        )));
    }
    let ext = extension(name);
    let lower = name.to_ascii_lowercase();
    let zip_like = is_zip_magic(data);
    if zip_like && (OFFICE_EXTS.contains(&ext.as_str()) || is_office_package(data)) {
        match extract_office(data) {
            Ok(p) => return Ok(Some(DocumentPreview::Office(p))),
            Err(e) => {
                // Still show what the package holds.
                let mut listing = list_zip(data, 0)?;
                listing
                    .warnings
                    .push(format!("the document text cannot be read: {e}"));
                return Ok(Some(DocumentPreview::Archive(listing)));
            }
        }
    }
    if zip_like || (ZIP_EXTS.contains(&ext.as_str()) && !data.is_empty()) {
        return list_zip(data, 0).map(|p| Some(DocumentPreview::Archive(p)));
    }
    if is_gzip_magic(data) {
        return list_gzip(data, name).map(|p| Some(DocumentPreview::Archive(p)));
    }
    if ext == "tar" || looks_like_tar(data) {
        return list_tar(data).map(|p| Some(DocumentPreview::Archive(p)));
    }
    if lower.ends_with(".tgz") || lower.ends_with(".gz") {
        return Err(EngineError::InvalidArgument(
            "the content is not a gzip stream".into(),
        ));
    }
    Ok(None)
}

impl RecoveryContext {
    /// A structured preview of entry `entry_id` when it is an archive (ZIP, TAR,
    /// `.tar.gz`, `.gz`) or an Office Open XML document; `Ok(None)` for anything else.
    ///
    /// At most [`archive::MAX_INPUT`] bytes are read from the source. A larger ZIP is
    /// listed from its central directory at the end of the file; a larger TAR or
    /// gzip is listed as far as its first 16 MiB go (marked truncated).
    pub fn document_preview(&self, entry_id: i64) -> Result<Option<DocumentPreview>> {
        let entry = self
            .session
            .get_entry(entry_id)?
            .ok_or_else(|| EngineError::NotFound(format!("entry {entry_id}")))?;
        if entry.kind != EntryKind::File || entry.size == 0 {
            return Ok(None);
        }
        let cap = MAX_INPUT as u64;
        if entry.size <= cap {
            let data = self.read_entry_range(entry_id, 0, MAX_INPUT)?;
            return extract_document_preview(&entry.name, &data);
        }
        let head = self.read_entry_range(entry_id, 0, 512)?;
        let ext = extension(&entry.name);
        if is_zip_magic(&head)
            || OFFICE_EXTS.contains(&ext.as_str())
            || ZIP_EXTS.contains(&ext.as_str())
        {
            let base = entry.size - cap;
            let tail = self.read_entry_range(entry_id, base, MAX_INPUT)?;
            let mut listing = list_zip(&tail, base)?;
            if OFFICE_EXTS.contains(&ext.as_str()) {
                listing
                    .warnings
                    .push("the document is too large for a text preview".into());
            }
            return Ok(Some(DocumentPreview::Archive(listing)));
        }
        if is_gzip_magic(&head) || ext == "tar" || looks_like_tar(&head) {
            let data = self.read_entry_range(entry_id, 0, MAX_INPUT)?;
            let mut preview = if is_gzip_magic(&data) {
                list_gzip(&data, &entry.name)?
            } else {
                list_tar(&data)?
            };
            preview.truncated = true;
            return Ok(Some(DocumentPreview::Archive(preview)));
        }
        Ok(None)
    }
}

/// A [`Read`] + [`Seek`] stream over one entry's content.
pub struct EntryReader<'a> {
    ctx: &'a RecoveryContext,
    loc: ContentLocation,
    size: u64,
    pos: u64,
}

impl std::fmt::Debug for EntryReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryReader")
            .field("size", &self.size)
            .field("pos", &self.pos)
            .finish()
    }
}

impl EntryReader<'_> {
    /// Total length of the entry in bytes.
    pub fn len(&self) -> u64 {
        self.size
    }

    /// `true` when the entry has zero bytes.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Reads up to `buf.len()` bytes at `offset` without re-querying SQLite for the
    /// entry's content location.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let max_len = usize::try_from(self.size - offset)
            .unwrap_or(usize::MAX)
            .min(buf.len())
            .min(MAX_RANGE);
        let Some(dst) = buf.get_mut(..max_len) else {
            return Ok(0);
        };
        let mut done = 0usize;
        while done < max_len {
            let Some(rem) = dst.get_mut(done..) else {
                break;
            };
            let n = self
                .ctx
                .read_location(&self.loc, offset.saturating_add(done as u64), rem)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

impl EntryReader<'_> {
    /// Logical size of the entry.
    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Read for EntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let n = self
            .ctx
            .read_location(&self.loc, self.pos, buf)
            .map_err(|e| match e {
                EngineError::Io(io) => io,
                other => std::io::Error::other(other.to_string()),
            })?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for EntryReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        }
        .ok_or_else(|| bib_io::invalid_input("seek before the start of the entry"))?;
        self.pos = new;
        Ok(new)
    }
}
