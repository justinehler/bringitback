//! BringItBack driver: [`BcachefsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory (inode 4096 of subvolume 1) is not emitted; its children are
//! `/name` with no parent. Live entry ids are inode numbers; inodes outside the live
//! tree get [`crate::scan::TAG_INODE`] ids and deleted names without an inode
//! [`crate::scan::TAG_DIRENT`] ids. Hard links appear once.
//!
//! Compressed extents are listed in `fs_meta.compressed` and decompressed by
//! [`MountedFs::read_entry_at`]; inline-data extents are carried as inline segments.
//! Deleted entries are scored against an allocation map derived from the live
//! metadata. Encrypted volumes (ChaCha20/Poly1305) are locked until
//! [`MountedFs::unlock`] gets the passphrase (scrypt); then btree nodes and journal
//! entries are decrypted as they are read and encrypted extents (listed in
//! `fs_meta.compressed` with their nonce and MAC) are authenticated and decrypted by
//! [`MountedFs::read_entry_at`].

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

use bib_crypto::zeroize::Zeroizing;

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, EncryptionInfo, EntryKind,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence,
    ProbeResult, ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::{json, Value};

use crate::compress::decompress;
use crate::crypt::Key;
use crate::fs::{BcachefsFs, Model};
use crate::sb::{find_superblock, Superblock, SB_SECTOR};
use bib_fs::tree::{read_entry, read_raw, Emitter};

/// The bcachefs driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct BcachefsDriver;

impl BcachefsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Bcachefs];
/// Largest compressed extent decompressed for a read.
const MAX_EXTENT_BYTES: u64 = 16 << 20;

fn encryption(sb: &Superblock) -> Option<EncryptionInfo> {
    sb.crypt.map(|c| EncryptionInfo {
        scheme: "bcachefs ChaCha20/Poly1305".into(),
        unlockable_with_password: c.passphrase,
        unlockable_with_recovery_key: false,
        hardware_locked_reason: None,
    })
}

fn info(sb: &Superblock, dev_len: u64, details: Value) -> ProbeResult {
    let confidence = match (sb.csum_ok, sb.offset == SB_SECTOR * 512) {
        (Some(true), true) => ProbeConfidence::Definite,
        (Some(true), false) | (None, true) => ProbeConfidence::High,
        (None, false) => ProbeConfidence::Medium,
        (Some(false), _) => ProbeConfidence::Low,
    };
    let total = match sb.device_bytes() {
        0 => dev_len,
        n => n,
    };
    let mut details = details;
    if let (Some(c), Value::Object(map)) = (sb.crypt, &mut details) {
        map.insert(
            "encryption".into(),
            json!({
                "cipher": "ChaCha20/Poly1305",
                "kdf": if c.kdf == 0 { "scrypt" } else { "unknown" },
                "scrypt_n_log2": c.scrypt.0,
                "scrypt_r_log2": c.scrypt.1,
                "scrypt_p_log2": c.scrypt.2,
                "passphrase_protected": c.passphrase,
            }),
        );
    }
    ProbeResult {
        kind: FilesystemKind::Bcachefs,
        confidence,
        label: (!sb.label.is_empty()).then(|| sb.label.clone()),
        uuid: Some(sb.uuid_string()),
        block_size: u32::from(sb.block_size) * 512,
        total_bytes: total,
        encrypted: sb.crypt.is_some(),
        encryption_info: encryption(sb),
        details,
    }
}

fn sb_details(sb: &Superblock) -> Value {
    json!({
        "version": sb.version_string(),
        "superblock_offset": sb.offset,
        "superblock_checksum": match sb.csum_ok { Some(true) => "ok", Some(false) => "bad", None => "unverified" },
        "btree_node_size": sb.btree_node_sectors() * 512,
        "bucket_size": sb.bucket_sectors() * 512,
        "devices": sb.nr_devices,
        "clean": sb.clean_flag() && sb.clean.is_some(),
        "fields": sb.field_names(),
    })
}

impl FilesystemDriver for BcachefsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Bcachefs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let sb = find_superblock(dev)?;
        Some(info(&sb, dev.len(), sb_details(&sb)))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = BcachefsFs::open(dev)?;
        Ok(Box::new(BcachefsMounted {
            fs,
            model: OnceLock::new(),
            bitmap: OnceLock::new(),
            cache: Mutex::new(ExtentCache::default()),
        }))
    }
}

/// An opened bcachefs filesystem.
#[derive(Debug)]
pub struct BcachefsMounted {
    fs: BcachefsFs,
    model: OnceLock<Result<Arc<Model>, String>>,
    bitmap: OnceLock<Result<Arc<BlockBitmap>, String>>,
    cache: Mutex<ExtentCache>,
}

impl BcachefsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &BcachefsFs {
        &self.fs
    }

    fn locked(&self) -> BibFsError {
        BibFsError::Locked(
            "bcachefs volume is encrypted (ChaCha20/Poly1305); unlock it with its passphrase"
                .into(),
        )
    }

    fn model(&self, cancelled: &dyn Fn() -> bool) -> Result<Arc<Model>, BibFsError> {
        if let Some(m) = self.model.get() {
            return m.clone().map_err(BibFsError::Corrupt);
        }
        match self.fs.load(cancelled) {
            Ok(m) => Ok(Arc::clone(
                self.model
                    .get_or_init(|| Ok(Arc::new(m)))
                    .as_ref()
                    .map_err(|e| BibFsError::Corrupt(e.clone()))?,
            )),
            // A cancelled load is not cached.
            Err(BibFsError::Cancelled) => Err(BibFsError::Cancelled),
            Err(e) => {
                let s = e.to_string();
                let _ = self.model.set(Err(s.clone()));
                Err(BibFsError::Corrupt(s))
            }
        }
    }

    fn bitmap(&self) -> Result<Arc<BlockBitmap>, BibFsError> {
        if self.fs.locked() {
            return Err(self.locked());
        }
        self.bitmap
            .get_or_init(|| {
                self.model(&|| false)
                    .and_then(|m| self.fs.build_bitmap(&m))
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .clone()
            .map_err(BibFsError::Corrupt)
    }

    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if opts.history_id.is_some() {
            return Err(BibFsError::NotFound(
                "bcachefs history points are not supported".into(),
            ));
        }
        if self.fs.locked() {
            return Err(self.locked());
        }
        let mut em = Emitter::new(emit);
        em.phase("btrees");
        let m = self.model(&|| opts.is_cancelled())?;
        let bm = self.bitmap().ok();
        let sweep = if opts.mode == ScanMode::FastOnly {
            None
        } else {
            sweep
        };
        crate::scan::scan(&self.fs, &m, bm.as_deref(), opts, &mut em, sweep)
    }
}

/// Authenticates and decrypts the stored bytes of an encrypted extent listed as `c`.
fn decrypt_extent(
    c: &Value,
    key: Option<&Key>,
    raw: &mut [u8],
    logical: u64,
) -> Result<(), BibFsError> {
    if c.get("nonce").and_then(Value::as_array).is_none() {
        return Ok(());
    }
    let key = key.ok_or_else(|| {
        BibFsError::Locked("bcachefs extent is encrypted; unlock the volume first".into())
    })?;
    let n = nonce_of(c);
    let g = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
    let ty = u8::try_from(g("csum_type")).unwrap_or(u8::MAX);
    if key.verify(ty, n, raw, g("csum_lo"), g("csum_hi")) != Some(true) {
        return Err(BibFsError::Corrupt(format!(
            "bcachefs extent at file byte {logical} failed its Poly1305 MAC"
        )));
    }
    key.crypt(n, raw);
    Ok(())
}

/// Most decompressed extents kept by [`ExtentCache`].
const CACHE_ENTRIES: usize = 64;
/// Most decompressed bytes kept by [`ExtentCache`].
const CACHE_BYTES: usize = 64 << 20;

/// Identity of a stored extent: device offset, stored and uncompressed sizes, codec,
/// and the nonce and MAC of an encrypted one.
type ExtentId = (u64, u64, u64, u8, [u32; 4], u64, u64);

/// A small LRU of decompressed (and decrypted) extents, so sequential reads of a
/// compressed file decompress each extent once instead of once per read call.
/// Plaintext is wiped when evicted and when the filesystem is dropped.
#[derive(Default)]
struct ExtentCache {
    map: HashMap<ExtentId, Arc<Zeroizing<Vec<u8>>>>,
    order: VecDeque<ExtentId>,
    bytes: usize,
}

impl std::fmt::Debug for ExtentCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtentCache")
            .field("entries", &self.map.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl ExtentCache {
    fn get(&mut self, id: &ExtentId) -> Option<Arc<Zeroizing<Vec<u8>>>> {
        let v = Arc::clone(self.map.get(id)?);
        if let Some(pos) = self.order.iter().position(|x| x == id) {
            self.order.remove(pos);
        }
        self.order.push_back(*id);
        Some(v)
    }

    fn put(&mut self, id: ExtentId, v: Arc<Zeroizing<Vec<u8>>>) {
        if v.len() > CACHE_BYTES || self.map.contains_key(&id) {
            return;
        }
        while self.map.len() >= CACHE_ENTRIES || self.bytes + v.len() > CACHE_BYTES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(o) = self.map.remove(&old) {
                self.bytes -= o.len();
            }
        }
        self.bytes += v.len();
        self.order.push_back(id);
        self.map.insert(id, v);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.bytes = 0;
    }
}

fn nonce_of(c: &Value) -> [u32; 4] {
    let mut n = [0u32; 4];
    if let Some(nonce) = c.get("nonce").and_then(Value::as_array) {
        for (d, s) in n.iter_mut().zip(nonce) {
            *d = s.as_u64().and_then(|x| u32::try_from(x).ok()).unwrap_or(0);
        }
    }
    n
}

/// Fails when `[offset, end)` overlaps a range listed in `fs_meta.unreadable` (content
/// that exists but cannot be served: never return zeros for it).
fn check_unreadable(meta: &Value, offset: u64, end: u64) -> Result<(), BibFsError> {
    let Some(list) = meta.get("unreadable").and_then(Value::as_array) else {
        return Ok(());
    };
    for u in list {
        let g = |k: &str| u.get(k).and_then(Value::as_u64).unwrap_or(0);
        let (logical, len) = (g("logical"), g("len"));
        if logical < end && offset < logical.saturating_add(len) {
            let reason = u
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unreadable");
            return Err(BibFsError::Corrupt(format!(
                "bcachefs file bytes {logical}..{} cannot be read: {reason}",
                logical.saturating_add(len)
            )));
        }
    }
    Ok(())
}

impl BcachefsMounted {
    /// The plaintext of the compressed / encrypted extent listed as `c`: read whole,
    /// authenticated, decrypted and decompressed (cached).
    fn extent_plain(&self, c: &Value, logical: u64) -> Result<Arc<Zeroizing<Vec<u8>>>, BibFsError> {
        let g = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
        let (phys, csize, usz) = (g("phys"), g("csize"), g("usize"));
        let codec = u8::try_from(g("codec")).unwrap_or(u8::MAX);
        let id: ExtentId = (
            phys,
            csize,
            usz,
            codec,
            nonce_of(c),
            g("csum_lo"),
            g("csum_hi"),
        );
        if let Some(v) = self.lock_cache().get(&id) {
            return Ok(v);
        }
        if csize > MAX_EXTENT_BYTES || usz > MAX_EXTENT_BYTES {
            return Err(BibFsError::Unsupported(format!(
                "bcachefs extent at file byte {logical} is larger than {MAX_EXTENT_BYTES} bytes"
            )));
        }
        let dev = self.fs.dev();
        let end = phys.checked_add(csize).filter(|&e| e <= dev.len());
        if end.is_none() {
            return Err(BibFsError::Corrupt(format!(
                "bcachefs extent at file byte {logical} lies past the end of the device"
            )));
        }
        let mut raw = Zeroizing::new(vec![0u8; csize as usize]);
        dev.read_exact_at(phys, &mut raw)?;
        decrypt_extent(c, self.fs.key(), &mut raw, logical)?;
        let plain = decompress(codec, &raw, usz as usize).map_err(|e| {
            BibFsError::Corrupt(format!(
                "bcachefs extent at file byte {logical} does not decompress: {e}"
            ))
        })?;
        let plain = Arc::new(Zeroizing::new(plain));
        self.lock_cache().put(id, Arc::clone(&plain));
        Ok(plain)
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, ExtentCache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Overlays the compressed (and encrypted) extents listed in `fs_meta.compressed`
    /// on `buf` (the bytes of the entry at `offset`). Any extent that cannot be read,
    /// authenticated or decompressed is an error, never silent zeros.
    fn overlay_compressed(
        &self,
        meta: &Value,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), BibFsError> {
        let end = offset.saturating_add(buf.len() as u64);
        check_unreadable(meta, offset, end)?;
        let Some(list) = meta.get("compressed").and_then(Value::as_array) else {
            return Ok(());
        };
        for c in list {
            let g = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
            let (logical, len, skip) = (g("logical"), g("len"), g("skip"));
            let lo = logical.max(offset);
            let hi = logical.saturating_add(len).min(end);
            if lo >= hi {
                continue;
            }
            let plain = self.extent_plain(c, logical)?;
            let (Ok(src), Ok(dst), Ok(n)) = (
                usize::try_from(skip.saturating_add(lo - logical)),
                usize::try_from(lo - offset),
                usize::try_from(hi - lo),
            ) else {
                return Err(BibFsError::Corrupt(format!(
                    "bcachefs extent at file byte {logical}: offsets out of range"
                )));
            };
            let s = plain.get(src..src.saturating_add(n)).ok_or_else(|| {
                BibFsError::Corrupt(format!(
                    "bcachefs extent at file byte {logical} decompressed to {} bytes, \
                     shorter than its live part",
                    plain.len()
                ))
            })?;
            if let Some(d) = buf.get_mut(dst..dst.saturating_add(n)) {
                d.copy_from_slice(s);
            }
        }
        Ok(())
    }
}

impl MountedFs for BcachefsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.sb(), self.fs.dev().len(), self.fs.summary())
    }

    fn unlock(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError> {
        if !self.fs.locked() {
            return Ok(());
        }
        let pass = creds
            .password
            .as_deref()
            .ok_or(BibFsError::BadCredentials)?;
        self.fs.unlock(pass)?;
        // Nothing was read while locked, but never reuse a model built without the key.
        self.model = OnceLock::new();
        self.bitmap = OnceLock::new();
        self.lock_cache().clear();
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.run(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        self.run(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(Some(Box::new(self.bitmap()?)))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if self.fs.locked() && entry.kind != EntryKind::Directory {
            return Err(self.locked());
        }
        let n = read_entry(self.fs.dev(), entry, offset, buf)?;
        if let Some(b) = buf.get_mut(..n) {
            self.overlay_compressed(&entry.fs_meta, offset, b)?;
        }
        Ok(n)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.fs.dev(), phys_offset, buf)
    }
}
