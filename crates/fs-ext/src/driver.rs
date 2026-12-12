//! BringItBack driver: [`ExtDriver`] implements [`bib_fs::FilesystemDriver`] for ext2,
//! ext3 and ext4.
//!
//! # Entry ids
//!
//! * inode `n` of the mounted filesystem: `n`;
//! * an older journal version of inode `n` whose number is in use again today:
//!   `1 << 62 | tid << 32 | n`;
//! * an orphaned extent-tree leaf in free space at block `b`: `2 << 62 | b`;
//! * inode `n` of an earlier filesystem (foreign backup superblock `i`):
//!   `3 << 62 | i << 40 | n`.
//!
//! The root directory is `/` (id 2). Hard links are reported once, at the first path
//! reached breadth first.
//!
//! # What a scan finds
//!
//! * [`ScanMode::FastOnly`]: the live tree, deleted names in directory `rec_len` slack,
//!   released inodes in the inode tables (named when a slack entry points at them, else
//!   under `/$Orphans/#<inode>`) and the contents of deleted directories
//!   ([`DeletedFast`](bib_fs::EntrySource::DeletedFast)); allocated inodes no directory
//!   reaches any more (lost files behind a damaged directory) are reported as
//!   [`DeletedOrphan`](bib_fs::EntrySource::DeletedOrphan).
//! * [`ScanMode::DeepMetadata`] / [`ScanMode::FullWithCarve`]: additionally JBD2
//!   journal mining — pre-deletion inode-table and directory blocks that ext4 no
//!   longer has on disk ([`DeletedJournal`](bib_fs::EntrySource::DeletedJournal)) —
//!   and a sweep of free blocks for orphaned directory blocks and extent-tree leaves
//!   ([`DeletedOrphan`](bib_fs::EntrySource::DeletedOrphan)).
//!
//! History points: every committed journal transaction ([`HistoryKind::Journal`],
//! `journal:<tid>`), scanned through an overlay of the newest journal copy of each
//! block, and earlier filesystems found through backup superblocks with another UUID
//! or geometry ([`HistoryKind::Generation`], `superblock:<byte offset>`), e.g. after a
//! quick format.

use std::sync::{Arc, Mutex};

use bib_fs::stream::Emitter;
use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockSweep, EncryptionInfo, EntryKind,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs,
    ProbeConfidence, ProbeResult, ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use bib_io::BlockDevice;
use serde_json::json;

use crate::fs::ExtFs;
use crate::journal::Journal;
use crate::scan;
use crate::superblock::{
    self, compat, incompat, ro_compat, Superblock, SuperblockSource, SUPERBLOCK_OFFSET,
};
use bib_io::bytes::from_hex;

/// Prefix of journal-transaction history ids.
const JOURNAL_PREFIX: &str = "journal:";
/// Prefix of earlier-filesystem history ids.
const SUPERBLOCK_PREFIX: &str = "superblock:";

/// The ext2 / ext3 / ext4 filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtDriver;

impl ExtDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[
    FilesystemKind::Ext4,
    FilesystemKind::Ext3,
    FilesystemKind::Ext2,
];

impl FilesystemDriver for ExtDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Ext4
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let primary = Superblock::read_at(dev, SUPERBLOCK_OFFSET);
        if let Some(sb) = &primary {
            if sb.validate().is_ok() {
                let confidence = match sb.checksum_valid() {
                    Some(true) => ProbeConfidence::Definite,
                    Some(false) => ProbeConfidence::Medium,
                    None => ProbeConfidence::High,
                };
                return Some(probe_result(sb, SuperblockSource::Primary, confidence));
            }
        }
        // Damaged or wiped primary: a few backup locations.
        if let Some((sb, source)) = superblock::find_backups(dev, 1, 3).into_iter().next() {
            return Some(probe_result(&sb, source, ProbeConfidence::Medium));
        }
        // Magic only: a damaged ext filesystem we cannot open.
        let sb = primary.filter(|sb| sb.magic == superblock::EXT_MAGIC)?;
        let mut r = probe_result(&sb, SuperblockSource::Primary, ProbeConfidence::Low);
        if let (Some(obj), Err(e)) = (r.details.as_object_mut(), sb.validate()) {
            obj.insert("error".into(), json!(e));
        }
        Some(r)
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = ExtFs::open(dev)?;
        let foreign = fs.foreign_superblocks();
        let confidence = match (fs.superblock_source(), fs.superblock().checksum_valid()) {
            (SuperblockSource::Primary, Some(true)) => ProbeConfidence::Definite,
            (SuperblockSource::Primary, None) => ProbeConfidence::High,
            _ => ProbeConfidence::Medium,
        };
        let mut info = probe_result(fs.superblock(), fs.superblock_source(), confidence);
        if let Some(obj) = info.details.as_object_mut() {
            obj.insert("groups".into(), json!(fs.groups().len()));
            obj.insert(
                "damaged_groups".into(),
                json!(fs.groups().iter().filter(|g| !g.valid).count()),
            );
            obj.insert("open_warnings".into(), json!(fs.warnings()));
            obj.insert(
                "earlier_filesystems".into(),
                json!(foreign
                    .iter()
                    .map(|(sb, src)| json!({
                        "kind": sb.kind().as_str(),
                        "uuid": sb.uuid_string(),
                        "label": sb.volume_name,
                        "offset": src.offset(),
                        "block_size": sb.block_size(),
                    }))
                    .collect::<Vec<_>>()),
            );
        }
        Ok(Box::new(ExtMounted {
            fs,
            info,
            foreign,
            journal: Mutex::new(None),
        }))
    }
}

fn feature_names(sb: &Superblock) -> Vec<&'static str> {
    let mut v = Vec::new();
    let c = [
        (compat::HAS_JOURNAL, "has_journal"),
        (compat::EXT_ATTR, "ext_attr"),
        (compat::RESIZE_INODE, "resize_inode"),
        (compat::DIR_INDEX, "dir_index"),
        (compat::SPARSE_SUPER2, "sparse_super2"),
        (compat::ORPHAN_FILE, "orphan_file"),
    ];
    let i = [
        (incompat::FILETYPE, "filetype"),
        (incompat::RECOVER, "needs_recovery"),
        (incompat::META_BG, "meta_bg"),
        (incompat::EXTENTS, "extent"),
        (incompat::BIT64, "64bit"),
        (incompat::MMP, "mmp"),
        (incompat::FLEX_BG, "flex_bg"),
        (incompat::EA_INODE, "ea_inode"),
        (incompat::CSUM_SEED, "metadata_csum_seed"),
        (incompat::LARGEDIR, "large_dir"),
        (incompat::INLINE_DATA, "inline_data"),
        (incompat::ENCRYPT, "encrypt"),
        (incompat::CASEFOLD, "casefold"),
    ];
    let r = [
        (ro_compat::SPARSE_SUPER, "sparse_super"),
        (ro_compat::LARGE_FILE, "large_file"),
        (ro_compat::HUGE_FILE, "huge_file"),
        (ro_compat::GDT_CSUM, "uninit_bg"),
        (ro_compat::DIR_NLINK, "dir_nlink"),
        (ro_compat::EXTRA_ISIZE, "extra_isize"),
        (ro_compat::QUOTA, "quota"),
        (ro_compat::BIGALLOC, "bigalloc"),
        (ro_compat::METADATA_CSUM, "metadata_csum"),
    ];
    v.extend(
        c.iter()
            .filter(|(b, _)| sb.feature_compat & b != 0)
            .map(|x| x.1),
    );
    v.extend(
        i.iter()
            .filter(|(b, _)| sb.feature_incompat & b != 0)
            .map(|x| x.1),
    );
    v.extend(
        r.iter()
            .filter(|(b, _)| sb.feature_ro_compat & b != 0)
            .map(|x| x.1),
    );
    v
}

fn probe_result(
    sb: &Superblock,
    source: SuperblockSource,
    confidence: ProbeConfidence,
) -> ProbeResult {
    let encrypted = sb.has_incompat(incompat::ENCRYPT);
    let ms = |s: u32| (s != 0).then(|| i64::from(s) * 1000);
    ProbeResult {
        kind: sb.kind(),
        confidence,
        label: (!sb.volume_name.is_empty()).then(|| sb.volume_name.clone()),
        uuid: Some(sb.uuid_string()),
        block_size: sb.block_size(),
        total_bytes: sb.blocks_count.saturating_mul(u64::from(sb.block_size())),
        encrypted,
        encryption_info: encrypted.then(|| EncryptionInfo {
            scheme: "fscrypt".into(),
            unlockable_with_password: true,
            unlockable_with_recovery_key: false,
            hardware_locked_reason: None,
        }),
        details: json!({
            "features": feature_names(sb),
            "superblock": match source {
                SuperblockSource::Primary => json!("primary"),
                SuperblockSource::Backup { group, offset } =>
                    json!({"backup_group": group, "offset": offset}),
            },
            "checksum_valid": sb.checksum_valid(),
            "inode_size": sb.inode_size(),
            "inodes_count": sb.inodes_count,
            "free_inodes": sb.free_inodes_count,
            "free_blocks": sb.free_blocks_count,
            "blocks_per_group": sb.blocks_per_group,
            "inodes_per_group": sb.inodes_per_group,
            "state_clean": sb.state & 1 != 0,
            "state_errors": sb.state & 2 != 0,
            "last_mounted": sb.last_mounted,
            "mkfs_time": ms(sb.mkfs_time),
            "last_write_time": ms(sb.wtime),
            "last_mount_time": ms(sb.mtime),
            "journal_inode": sb.journal_inum,
            "creator_os": sb.creator_os,
        }),
    }
}

/// An opened ext2/3/4 filesystem.
struct ExtMounted {
    fs: ExtFs,
    info: ProbeResult,
    foreign: Vec<(Superblock, SuperblockSource)>,
    journal: Mutex<Option<Arc<Journal>>>,
}

impl ExtMounted {
    /// [`MountedFs::scan`] and [`MountedFs::scan_with_sweep`]: a deep scan of the
    /// current state hunts free blocks inside `sweep` when one is offered.
    fn scan_inner(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let mut em = Emitter::new(emit);
        let cancelled = || opts.is_cancelled();
        match opts.history_id.as_deref() {
            None => {
                for w in self.fs.warnings() {
                    em.warn(w.clone());
                }
                if !self.foreign.is_empty() {
                    em.warn(format!(
                        "{} backup superblock(s) describe an earlier filesystem; scan their \
                         history points to recover it",
                        self.foreign.len()
                    ));
                }
                let journal = if opts.mode != ScanMode::FastOnly && self.has_journal() {
                    em.phase("journal");
                    match self.journal(&cancelled) {
                        Ok(j) => {
                            for w in &j.warnings {
                                em.warn(format!("journal: {w}"));
                            }
                            Some(j)
                        }
                        Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                        Err(e) => {
                            em.warn(format!("journal unavailable: {e}"));
                            None
                        }
                    }
                } else {
                    None
                };
                if opts.mode != ScanMode::FastOnly {
                    em.event(ScanEvent::HistoryPoints(self.history_points()?));
                }
                scan::scan_current(&self.fs, opts, &mut em, journal.as_deref(), sweep)
            }
            Some(h) => {
                if let Some(tid) = h
                    .strip_prefix(JOURNAL_PREFIX)
                    .and_then(|t| t.parse::<u32>().ok())
                {
                    let j = self.journal(&cancelled)?;
                    if !j.transactions.get(&tid).is_some_and(|t| t.committed) {
                        return Err(BibFsError::NotFound(format!("history point {h:?}")));
                    }
                    return scan::scan_journal_state(&self.fs, opts, &mut em, &j, tid);
                }
                if let Some(off) = h
                    .strip_prefix(SUPERBLOCK_PREFIX)
                    .and_then(|t| t.parse::<u64>().ok())
                {
                    let (index, (sb, src)) = self
                        .foreign
                        .iter()
                        .enumerate()
                        .find(|(_, (_, s))| s.offset() == off)
                        .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?;
                    let earlier = ExtFs::open_with(Arc::clone(self.fs.device()), sb.clone(), *src)?;
                    return scan::scan_foreign(&self.fs, &earlier, index, opts, &mut em);
                }
                Err(BibFsError::NotFound(format!("history point {h:?}")))
            }
        }
    }

    fn has_journal(&self) -> bool {
        let sb = self.fs.superblock();
        sb.has_compat(compat::HAS_JOURNAL) && sb.journal_inum != 0
    }

    /// The mined journal (cached).
    fn journal(&self, cancelled: &dyn Fn() -> bool) -> Result<Arc<Journal>, BibFsError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| BibFsError::Other("journal cache poisoned".into()))?;
        if let Some(j) = guard.as_ref() {
            return Ok(Arc::clone(j));
        }
        let j = Arc::new(self.fs.mine_journal(cancelled)?);
        *guard = Some(Arc::clone(&j));
        Ok(j)
    }

    fn journal_points(&self) -> Vec<HistoryPoint> {
        if !self.has_journal() {
            return Vec::new();
        }
        let Ok(j) = self.journal(&|| false) else {
            return Vec::new();
        };
        j.transactions
            .values()
            .filter(|t| t.committed && t.blocks > 0)
            .map(|t| HistoryPoint {
                id: format!("{JOURNAL_PREFIX}{}", t.tid),
                kind: HistoryKind::Journal,
                label: format!("Journal transaction {}", t.tid),
                sequence: u64::from(t.tid),
                timestamp: t.commit_time,
                entry_count: None,
            })
            .collect()
    }
}

impl MountedFs for ExtMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError> {
        if !self.info.encrypted {
            return Ok(());
        }
        if creds.password.is_none() && creds.recovery_key.is_none() {
            return Err(BibFsError::InvalidArgument(
                "a password or recovery key is required".into(),
            ));
        }
        Err(BibFsError::Unsupported(
            "fscrypt unlocking is not implemented yet".into(),
        ))
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let mut out: Vec<HistoryPoint> = self
            .foreign
            .iter()
            .map(|(sb, src)| {
                let group = match src {
                    SuperblockSource::Backup { group, .. } => *group,
                    SuperblockSource::Primary => 0,
                };
                HistoryPoint {
                    id: format!("{SUPERBLOCK_PREFIX}{}", src.offset()),
                    kind: HistoryKind::Generation,
                    label: format!(
                        "Earlier {} filesystem {} (backup superblock in group {group})",
                        sb.kind(),
                        sb.uuid_string()
                    ),
                    sequence: 0,
                    timestamp: [sb.wtime, sb.mkfs_time]
                        .into_iter()
                        .find(|&t| t != 0)
                        .map(|t| i64::from(t) * 1000),
                    entry_count: None,
                }
            })
            .collect();
        out.extend(self.journal_points());
        Ok(out)
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.scan_inner(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        if opts.mode == ScanMode::FastOnly || opts.history_id.is_some() {
            return self.scan(opts, emit);
        }
        self.scan_inner(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(Some(Box::new(self.fs.allocation_bitmap()?)))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if entry.kind == EntryKind::Directory {
            return Err(BibFsError::InvalidArgument(
                "directories have no content".into(),
            ));
        }
        if let Some(hex) = entry
            .fs_meta
            .get("inline_data_hex")
            .and_then(|v| v.as_str())
        {
            let data = from_hex(hex)
                .ok_or_else(|| BibFsError::InvalidArgument("bad inline data".into()))?;
            let size = usize::try_from(entry.size)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let src = data.get(start..size).unwrap_or_default();
            let n = src.len().min(buf.len());
            if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                d.copy_from_slice(s);
            }
            return Ok(n);
        }
        if entry.fs_meta.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
            return Err(BibFsError::Locked(format!(
                "{} is encrypted with fscrypt",
                entry.path
            )));
        }
        Ok(read_from_extents(
            self.fs.device().as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.fs.device().read_at(phys_offset, buf)?)
    }
}
