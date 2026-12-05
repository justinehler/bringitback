//! BringItBack driver: [`FatDriver`] implements [`bib_fs::FilesystemDriver`] for FAT12,
//! FAT16, FAT32 and exFAT.
//!
//! # Entry ids
//!
//! The id of a file or directory is the device byte offset of its directory entry (the
//! 8.3 slot on FAT, the File entry on exFAT), which is stable across scans. The root
//! directory is not emitted: top-level entries have no parent. Synthetic entries
//! ([`bib_fs::ORPHAN_DIR`] and the folders standing in for orphaned directories) have
//! the top bit set.
//!
//! # Scan phases
//!
//! 1. `live tree`: the live tree, with deleted entries found in live directories
//!    ([`bib_fs::EntrySource::DeletedFast`]). Live entries are emitted as soon as the phase ends.
//! 2. `deleted entries`: deleted directories are descended recursively; deleted files get
//!    extents from an intact (orphaned) chain or from contiguous clusters, and a health
//!    score against the allocation map.
//! 3. `orphan sweep` ([`ScanMode::DeepMetadata`] and above): free clusters are searched
//!    for orphaned directories and lost boot sectors ([`bib_fs::EntrySource::DeletedOrphan`]).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockSweep, EntryKind, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeResult, ScanEvent, ScanMode,
    ScanOptions, UnlockCredentials, DEFAULT_BATCH_SIZE,
};
use bib_io::BlockDevice;
use serde_json::json;

use crate::bpb::format_serial;
use crate::geometry::RootLocation;
use crate::le::read_exact;
use crate::scan::Walker;
use crate::sweep;
use crate::volume::{detect, probe_confidence, Flavor, Volume};

const KINDS: &[FilesystemKind] = &[
    FilesystemKind::Fat12,
    FilesystemKind::Fat16,
    FilesystemKind::Fat32,
    FilesystemKind::ExFat,
];

/// The FAT12 / FAT16 / FAT32 / exFAT filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct FatDriver;

impl FatDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

/// `true` if the first FAT entry of a FAT volume matches its media byte.
fn fat_header_ok(dev: &dyn BlockDevice, flavor: &Flavor) -> bool {
    let Flavor::Fat(b) = flavor else {
        return false;
    };
    read_exact(dev, b.geometry.fat_offset, 2).is_some_and(|h| h.first() == Some(&b.media))
}

fn build_info(vol: &Volume) -> ProbeResult {
    let geo = vol.geometry();
    let mut details = json!({
        "bytes_per_sector": geo.bytes_per_sector,
        "cluster_size": geo.cluster_size,
        "cluster_count": geo.declared_cluster_count,
        "clusters_on_device": geo.cluster_count,
        "fat_count": geo.num_fats,
        "fat_offset": geo.fat_offset,
        "data_offset": geo.data_offset,
        "boot_sector_source": if vol.from_backup() { "backup" } else { "primary" },
        "fat_copy_in_use": vol.fat().map(|f| f.copy() + 1),
        "allocation_map": vol.allocation_source(),
        "warnings": vol.warnings(),
    });
    let extra = match vol.flavor() {
        Flavor::Fat(b) => json!({
            "oem_name": b.oem_name,
            "media": b.media,
            "reserved_sectors": b.reserved_sectors,
            "sectors_per_fat": b.sectors_per_fat,
            "hidden_sectors": b.hidden_sectors,
            "fs_type_label": b.fs_type,
            "root_cluster": match geo.root { RootLocation::Cluster(c) => Some(c), RootLocation::Fixed { .. } => None },
            "root_entries": match geo.root { RootLocation::Fixed { entries, .. } => Some(entries), RootLocation::Cluster(_) => None },
            "fsinfo_free_clusters": vol.fsinfo().map(|f| f.free_count).filter(|&f| f != u32::MAX),
            "backup_boot_sector": b.backup_boot_sector,
        }),
        Flavor::ExFat(b) => json!({
            "revision": format!("{}.{}", b.revision >> 8, b.revision & 0xFF),
            "volume_flags": b.volume_flags,
            "percent_in_use": b.percent_in_use,
            "boot_checksum_valid": b.checksum_valid,
            "partition_offset_sectors": b.partition_offset,
            "upcase_checksum_valid": vol.upcase_valid(),
        }),
    };
    if let (Some(d), Some(e)) = (details.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            d.insert(k.clone(), v.clone());
        }
    }
    ProbeResult {
        kind: vol.kind(),
        confidence: vol.confidence_with(fat_header_ok(vol.device().as_ref(), vol.flavor())),
        label: vol.label().map(str::to_string),
        uuid: vol.serial().map(format_serial),
        block_size: geo.cluster_size,
        total_bytes: geo.total_bytes,
        encrypted: false,
        encryption_info: None,
        details,
    }
}

impl FilesystemDriver for FatDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Fat32
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let det = detect(dev, 0)?;
        let header_ok = fat_header_ok(dev, &det.flavor);
        let geo = det.flavor.geometry();
        let (label, serial) = match &det.flavor {
            Flavor::Fat(b) => (b.label.clone(), b.serial),
            Flavor::ExFat(b) => (None, Some(b.serial)),
        };
        Some(ProbeResult {
            kind: geo.kind,
            confidence: probe_confidence(&det.flavor, det.from_backup, header_ok),
            label,
            uuid: serial.map(format_serial),
            block_size: geo.cluster_size,
            total_bytes: geo.total_bytes,
            encrypted: false,
            encryption_info: None,
            details: json!({
                "cluster_count": geo.declared_cluster_count,
                "boot_sector_source": if det.from_backup { "backup" } else { "primary" },
            }),
        })
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let vol = Volume::open(dev)?;
        let info = build_info(&vol);
        Ok(Box::new(FatMounted { vol, info }))
    }
}

/// An opened FAT or exFAT volume.
struct FatMounted {
    vol: Volume,
    info: ProbeResult,
}

/// Batches entries for [`ScanEvent::EntriesBatch`].
struct Emitter<'a> {
    emit: &'a mut dyn FnMut(ScanEvent),
    found: u64,
}

impl Emitter<'_> {
    fn phase(&mut self, phase: &str) {
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    fn entries(&mut self, list: Vec<FsEntry>, opts: &ScanOptions) -> Result<(), BibFsError> {
        let mut it = list.into_iter();
        loop {
            opts.check_cancelled()?;
            let batch: Vec<FsEntry> = it.by_ref().take(DEFAULT_BATCH_SIZE).collect();
            if batch.is_empty() {
                break;
            }
            self.found += batch.len() as u64;
            (self.emit)(ScanEvent::EntriesBatch(batch));
        }
        Ok(())
    }

    fn progress(&mut self, phase: &str, opts: &ScanOptions) -> Result<(), BibFsError> {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: self.found,
            bytes_total: 0,
            entries_found: self.found,
        });
        opts.check_cancelled()
    }
}

impl FatMounted {
    fn scan_inner(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if let Some(h) = &opts.history_id {
            return Err(BibFsError::NotFound(format!(
                "history point {h:?} (FAT and exFAT keep no history)"
            )));
        }
        let mut out = Emitter { emit, found: 0 };
        for w in self.vol.warnings() {
            (out.emit)(ScanEvent::Warning(w.clone()));
        }
        let mut walker = Walker::new(&self.vol, opts);

        out.phase("live tree");
        walker.walk_live()?;
        let mut emitted: HashSet<u64> = HashSet::new();
        if opts.include_live {
            let live: Vec<FsEntry> = walker
                .entries
                .iter()
                .filter(|e| !e.deleted)
                .cloned()
                .collect();
            emitted.extend(live.iter().map(|e| e.id));
            out.entries(live, opts)?;
        }
        out.progress("live tree", opts)?;

        out.phase("deleted entries");
        walker.walk_deleted()?;
        let mut sweep_cancelled = false;
        if opts.mode != ScanMode::FastOnly {
            if let Some(sweep) = sweep {
                sweep_cancelled = sweep::run_with_sweep(&mut walker, out.emit, sweep)?;
            } else {
                out.phase("orphan sweep");
                sweep::run(&mut walker, out.emit)?;
            }
        }
        walker.finalize();
        for w in std::mem::take(&mut walker.warnings) {
            (out.emit)(ScanEvent::Warning(w));
        }

        // Remaining entries: deleted ones, plus (when live entries are not wanted) the
        // live directories needed to place them.
        let entries = std::mem::take(&mut walker.entries);
        let mut needed: HashSet<u64> = HashSet::new();
        if !opts.include_live {
            let by_id: HashMap<u64, &FsEntry> = entries.iter().map(|e| (e.id, e)).collect();
            for e in entries.iter().filter(|e| e.deleted) {
                let mut cur = e.parent_id;
                let mut guard = 0;
                while let Some(p) = cur {
                    guard += 1;
                    if guard > 4096 || !needed.insert(p) {
                        break;
                    }
                    cur = by_id.get(&p).and_then(|x| x.parent_id);
                }
            }
        }
        let rest: Vec<FsEntry> = entries
            .into_iter()
            .filter(|e| !emitted.contains(&e.id) && (e.deleted || needed.contains(&e.id)))
            .collect();
        // Needed live ancestors come first (they precede their deleted children in
        // discovery order already, but deleted entries of the live phase may precede
        // later live directories).
        let (live, deleted): (Vec<FsEntry>, Vec<FsEntry>) =
            rest.into_iter().partition(|e| !e.deleted);
        if sweep_cancelled {
            // Emit whatever was discovered before cancellation without checking the
            // stop flag again, then report Cancelled so the metadata pass is not marked done.
            for batch in live.chunks(DEFAULT_BATCH_SIZE) {
                (out.emit)(ScanEvent::EntriesBatch(batch.to_vec()));
            }
            for batch in deleted.chunks(DEFAULT_BATCH_SIZE) {
                (out.emit)(ScanEvent::EntriesBatch(batch.to_vec()));
            }
            return Err(BibFsError::Cancelled);
        }
        out.entries(live, opts)?;
        out.entries(deleted, opts)?;
        out.progress("complete", opts)
    }
}

impl MountedFs for FatMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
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
        self.scan_inner(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(self
            .vol
            .allocation()
            .cloned()
            .map(|b| Box::new(b) as Box<dyn AllocationBitmap>))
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
        Ok(read_from_extents(
            self.vol.device().as_ref(),
            &entry.extents,
            entry.size,
            offset,
            buf,
        )?)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.vol.device().read_at(phys_offset, buf)?)
    }
}
