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
//! metadata. Encrypted volumes (ChaCha20/Poly1305) are reported with their key
//! parameters but cannot be read.

use std::sync::{Arc, OnceLock};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, EncryptionInfo, EntryKind,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence,
    ProbeResult, ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::{json, Value};

use crate::compress::decompress;
use crate::fs::{BcachefsFs, Model};
use crate::sb::{find_superblock, Superblock, SB_SECTOR};
use crate::tree::{read_entry, read_raw, Emitter};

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
        }))
    }
}

/// An opened bcachefs filesystem.
#[derive(Debug)]
pub struct BcachefsMounted {
    fs: BcachefsFs,
    model: OnceLock<Result<Arc<Model>, String>>,
    bitmap: OnceLock<Result<Arc<BlockBitmap>, String>>,
}

impl BcachefsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &BcachefsFs {
        &self.fs
    }

    fn locked(&self) -> BibFsError {
        BibFsError::Locked(
            "bcachefs volume is encrypted (ChaCha20/Poly1305); its btrees cannot be read without decryption".into(),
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
        if self.fs.encrypted() {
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
        if self.fs.encrypted() {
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

/// Overlays the compressed extents listed in `fs_meta.compressed` on `buf` (the bytes
/// of the entry at `offset`).
fn overlay_compressed(dev: &dyn BlockDevice, meta: &Value, offset: u64, buf: &mut [u8]) {
    let Some(list) = meta.get("compressed").and_then(Value::as_array) else {
        return;
    };
    let end = offset.saturating_add(buf.len() as u64);
    for c in list {
        let g = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
        let (logical, len, phys, csize, usz, skip) = (
            g("logical"),
            g("len"),
            g("phys"),
            g("csize"),
            g("usize"),
            g("skip"),
        );
        let codec = u8::try_from(g("codec")).unwrap_or(u8::MAX);
        let lo = logical.max(offset);
        let hi = logical.saturating_add(len).min(end);
        if lo >= hi || csize > MAX_EXTENT_BYTES || usz > MAX_EXTENT_BYTES {
            continue;
        }
        let Some(raw) =
            crate::bytes::read_vec(dev, phys, csize as usize, MAX_EXTENT_BYTES as usize)
        else {
            continue;
        };
        let Ok(plain) = decompress(codec, &raw, usz as usize) else {
            continue;
        };
        let (Ok(src), Ok(dst), Ok(n)) = (
            usize::try_from(skip.saturating_add(lo - logical)),
            usize::try_from(lo - offset),
            usize::try_from(hi - lo),
        ) else {
            continue;
        };
        if let Some(d) = buf.get_mut(dst..dst.saturating_add(n)) {
            for (k, slot) in d.iter_mut().enumerate() {
                *slot = plain.get(src + k).copied().unwrap_or(0);
            }
        }
    }
}

impl MountedFs for BcachefsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.sb(), self.fs.dev().len(), self.fs.summary())
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        if self.fs.encrypted() {
            return Err(BibFsError::Unsupported(
                "decrypting bcachefs (scrypt + ChaCha20/Poly1305) is not supported".into(),
            ));
        }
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
        if self.fs.encrypted() && entry.kind != EntryKind::Directory {
            return Err(self.locked());
        }
        let n = read_entry(self.fs.dev(), entry, offset, buf)?;
        if let Some(b) = buf.get_mut(..n) {
            overlay_compressed(self.fs.dev(), &entry.fs_meta, offset, b);
        }
        Ok(n)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.fs.dev(), phys_offset, buf)
    }
}
