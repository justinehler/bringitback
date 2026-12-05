//! Reading recovered content: byte-range previews, a streaming reader and the hex view.
//!
//! A [`RecoveryContext`] pairs a [`ScanSession`] with its reopened source and mounted
//! filesystem. Reads go straight to the source: filesystem entries through the driver's
//! [`MountedFs::read_entry_at`] (decompressing as needed), carved hits from the scanned
//! target at the hit's offset. Nothing is copied to a cache first.

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use bib_fs::{BlockDevice, DriverRegistry, MountedFs, UnlockCredentials};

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
        let source = Source::open(&meta.source_path).map_err(|e| {
            EngineError::NotFound(format!(
                "the scanned source {} is not available ({e})",
                meta.source_path
            ))
        })?;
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
        let mut fs: Option<Arc<dyn MountedFs>> = None;
        let mut fs_error = None;
        if let Some(vol) = session.volume()? {
            // Open the recorded driver directly instead of probing all 9 filesystem
            // drivers from disk every time a preview or recovery context opens.
            if let Some(drv) = registry.driver_for(vol.kind) {
                match drv.open(Arc::clone(&target.device)) {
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
                    Some(m) => match open_volume(&m, Arc::clone(&target.device)) {
                        Ok(mut f) => {
                            if let Some(c) = credentials {
                                if f.info().encrypted {
                                    f.unlock(c)?;
                                }
                            }
                            fs = Some(Arc::from(f));
                        }
                        Err(e) => fs_error = Some(e),
                    },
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

    /// Reads up to `buf.len()` bytes of entry `entry_id` at `offset`. Returns `0` at the
    /// end of the entry.
    pub fn read_entry_into(&self, entry_id: i64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let loc = self.session.content_location(entry_id)?;
        self.read_location(&loc, offset, buf)
    }

    pub(crate) fn read_location(
        &self,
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
                let dev_avail = self.target.device.len().saturating_sub(pos);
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
                    let k = self
                        .target
                        .device
                        .read_at(pos.saturating_add(done as u64), rem)?;
                    if k == 0 {
                        break;
                    }
                    done += k;
                }
                Ok(done)
            }
            ContentLocation::Fs(entry) => {
                let fs = self.fs.as_ref().ok_or_else(|| {
                    EngineError::Unsupported(format!(
                        "the filesystem cannot be read: {}",
                        self.fs_error.as_deref().unwrap_or("not opened")
                    ))
                })?;
                Ok(fs.read_entry_at(entry, offset, buf)?)
            }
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
