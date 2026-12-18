//! BringItBack driver: [`UdfDriver`] implements [`bib_fs::FilesystemDriver`] for UDF
//! and ISO 9660.
//!
//! # Namespace and ids
//!
//! The root directory is not emitted. UDF live ids are the ICB address
//! (`partition_ref << 32 | block`); deleted FIDs and swept File Entries get
//! [`crate::scan::TAG_FID`] / [`crate::scan::TAG_SWEEP`] ids. ISO 9660 ids are the
//! byte offset of the entry's (first) directory record.
//!
//! UDF deleted entries are scored against the partitions' Space Bitmap Descriptors;
//! ISO 9660 has no free space to score against.

use std::sync::{Arc, OnceLock};

use bib_fs::tree::{read_entry, read_raw, Emitter};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, EntrySource,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs,
    ProbeConfidence, ProbeResult, ScanEvent, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::cdda::{cdda_entries, is_cdda_entry, read_cdda_entry_at};
use crate::iso::IsoVolume;
use crate::scan::{scan_iso, scan_iso_mode, scan_udf, scan_udf_history};
use crate::udf::{PartMap, UdfMeta, UdfVolume};

/// The UDF / ISO 9660 driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct UdfDriver;

impl UdfDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Udf, FilesystemKind::Iso9660];

fn audio_track_count(dev: &dyn BlockDevice) -> usize {
    dev.optical_layout()
        .map_or(0, |l| l.tracks.iter().filter(|t| t.mode.is_audio()).count())
}

fn udf_info(
    v: &UdfVolume<'_>,
    iso_sessions: usize,
    udf_sessions: usize,
    audio_tracks: usize,
) -> ProbeResult {
    let nsr = v.vrs.iter().any(|s| s == "NSR02" || s == "NSR03");
    let confidence = match (nsr, v.anchor.crc_ok, v.file_set().is_some()) {
        (true, true, true) => ProbeConfidence::Definite,
        (true, _, true) | (false, true, true) => ProbeConfidence::High,
        _ => ProbeConfidence::Medium,
    };
    let fs = v.file_set();
    let label = [v.vds.lv_id.clone(), v.vds.volume_id.clone()]
        .into_iter()
        .find(|s| !s.trim().is_empty());
    let rev = v.vds.udf_revision;
    let partitions: Vec<_> = v
        .vds
        .partitions
        .iter()
        .map(|p| {
            json!({"number": p.number, "start": p.start, "length": p.length,
                   "contents": p.contents, "access_type": p.access_type,
                   "space_bitmap": p.bitmap.is_some()})
        })
        .collect();
    let maps: Vec<String> = v
        .vds
        .maps
        .iter()
        .map(|m| match m {
            PartMap::Physical { .. } => "physical".to_string(),
            PartMap::Sparable { .. } => "sparable".to_string(),
            PartMap::Virtual { .. } => "virtual".to_string(),
            PartMap::Metadata { .. } => "metadata".to_string(),
            PartMap::Unsupported { ident } => format!("unsupported ({ident})"),
        })
        .collect();
    ProbeResult {
        kind: FilesystemKind::Udf,
        confidence,
        label,
        uuid: Some(v.vds.volume_set_id.clone()).filter(|s| !s.is_empty()),
        block_size: v.block_size() as u32,
        total_bytes: v.dev().len(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "udf_revision": format!("{}.{:02x}", rev >> 8, rev & 0xFF),
            "domain": v.vds.domain,
            "volume_identifier": v.vds.volume_id,
            "file_set_identifier": fs.as_ref().map(|f| f.1.clone()),
            "recognition_sequence": v.vrs,
            "anchor_sector": v.anchor.location,
            "sector_size": v.block_size(),
            "partitions": partitions,
            "partition_maps": maps,
            "recorded": v.vds.recorded,
            "iso9660_bridge": iso_sessions > 0,
            "iso9660_sessions": iso_sessions,
            "session_count": udf_sessions.max(1),
            "vat_revisions": v.vat_history.len(),
            "sparing_entries": v.sparing_map.len(),
            "audio_tracks": audio_tracks,
        }),
    }
}

fn iso_info(v: &IsoVolume, len: u64, iso_sessions: usize, audio_tracks: usize) -> ProbeResult {
    let names = if v.rock_ridge.is_some() {
        "rock_ridge"
    } else if v.joliet.is_some() {
        "joliet"
    } else {
        "iso9660"
    };
    let label = v
        .joliet
        .as_ref()
        .map(|j| j.volume_id.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(v.pvd.volume_id.clone()).filter(|s| !s.is_empty()));
    ProbeResult {
        kind: FilesystemKind::Iso9660,
        confidence: ProbeConfidence::High,
        label,
        uuid: None,
        block_size: u32::from(v.pvd.block_size),
        total_bytes: (u64::from(v.pvd.volume_space) * u64::from(v.pvd.block_size)).min(len.max(1)),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "names": names,
            "joliet": v.joliet.is_some(),
            "rock_ridge": v.rock_ridge.is_some(),
            "bootable": v.bootable,
            "system_identifier": v.pvd.system_id,
            "created": v.pvd.created,
            "modified": v.pvd.modified,
            "session_start_lba": v.session_start_lba,
            "session_count": iso_sessions.max(1),
            "audio_tracks": audio_tracks,
        }),
    }
}

impl FilesystemDriver for UdfDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Udf
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let iso_sessions = IsoVolume::discover_sessions(dev);
        let udf_sessions = UdfMeta::discover_sessions(dev);
        let audio_tracks = audio_track_count(dev);
        if let Some((_, latest_udf)) = udf_sessions.last() {
            return Some(udf_info(
                &UdfVolume {
                    dev,
                    meta: latest_udf,
                },
                iso_sessions.len(),
                udf_sessions.len(),
                audio_tracks,
            ));
        }
        iso_sessions
            .last()
            .map(|v| iso_info(v, dev.len(), iso_sessions.len(), audio_tracks))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let iso_sessions = IsoVolume::discover_sessions(dev.as_ref());
        let udf_sessions = UdfMeta::discover_sessions(dev.as_ref());
        if let Some((_, latest_udf)) = udf_sessions.last().cloned() {
            return Ok(Box::new(UdfMounted {
                vol: Vol::Udf(Box::new(latest_udf)),
                udf_sessions,
                iso_sessions,
                dev,
                bitmap: OnceLock::new(),
            }));
        }
        if let Some(latest_iso) = iso_sessions.last().cloned() {
            return Ok(Box::new(UdfMounted {
                vol: Vol::Iso(Box::new(latest_iso)),
                udf_sessions: Vec::new(),
                iso_sessions,
                dev,
                bitmap: OnceLock::new(),
            }));
        }
        Err(BibFsError::NotFound("no UDF or ISO 9660 volume".into()))
    }
}

#[derive(Debug)]
enum Vol {
    Udf(Box<UdfMeta>),
    Iso(Box<IsoVolume>),
}

/// An opened UDF or ISO 9660 volume (with optional multi-session, VAT history, ISO bridge
/// trees, and mixed-mode CD-DA audio tracks).
#[derive(Debug)]
pub struct UdfMounted {
    vol: Vol,
    udf_sessions: Vec<(u64, UdfMeta)>,
    iso_sessions: Vec<IsoVolume>,
    dev: Arc<dyn BlockDevice>,
    bitmap: OnceLock<Option<Arc<BlockBitmap>>>,
}

impl UdfMounted {
    fn udf<'a>(&'a self, meta: &'a UdfMeta) -> UdfVolume<'a> {
        UdfVolume {
            dev: self.dev.as_ref(),
            meta,
        }
    }

    /// The Space Bitmap Descriptors' allocation map, read once and shared by
    /// [`MountedFs::allocation_bitmap`] and the scans.
    fn bitmap(&self) -> Option<&Arc<BlockBitmap>> {
        self.bitmap
            .get_or_init(|| match &self.vol {
                Vol::Udf(m) => self.udf(m).bitmap().map(Arc::new),
                Vol::Iso(_) => None,
            })
            .as_ref()
    }

    fn scan_history(
        &self,
        hid: &str,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        if let Some(sec_str) = hid.strip_prefix("vat:") {
            let icb_sector: u32 = sec_str
                .parse()
                .map_err(|_| BibFsError::NotFound(format!("invalid VAT history id `{hid}`")))?;
            let Vol::Udf(m) = &self.vol else {
                return Err(BibFsError::NotFound(format!(
                    "VAT history point `{hid}` not available on non-UDF volume"
                )));
            };
            let hist_meta = m
                .with_vat(icb_sector)
                .ok_or_else(|| BibFsError::NotFound(format!("VAT revision `{hid}` not found")))?;
            let is_active = m.active_vat_sector == Some(icb_sector);
            let (deleted, source) = if is_active {
                (false, EntrySource::Live)
            } else {
                (true, EntrySource::DeletedCheckpoint)
            };
            return scan_udf_history(&self.udf(&hist_meta), opts, em, deleted, source);
        }

        if let Some(lba_str) = hid.strip_prefix("udf-session:") {
            let start_lba: u64 = lba_str.parse().map_err(|_| {
                BibFsError::NotFound(format!("invalid UDF session history id `{hid}`"))
            })?;
            let (idx, (_, sess_meta)) = self
                .udf_sessions
                .iter()
                .enumerate()
                .find(|(_, (s, _))| *s == start_lba)
                .ok_or_else(|| BibFsError::NotFound(format!("UDF session `{hid}` not found")))?;
            let is_latest = idx + 1 == self.udf_sessions.len();
            let (deleted, source) = if is_latest {
                (false, EntrySource::Live)
            } else {
                (true, EntrySource::DeletedCheckpoint)
            };
            return scan_udf_history(&self.udf(sess_meta), opts, em, deleted, source);
        }

        if let Some(lba_str) = hid.strip_prefix("iso-session:") {
            let start_lba: u64 = lba_str.parse().map_err(|_| {
                BibFsError::NotFound(format!("invalid ISO session history id `{hid}`"))
            })?;
            let (idx, iso) = self
                .iso_sessions
                .iter()
                .enumerate()
                .find(|(_, v)| v.session_start_lba == start_lba)
                .ok_or_else(|| BibFsError::NotFound(format!("ISO session `{hid}` not found")))?;
            let is_latest = matches!(&self.vol, Vol::Iso(_)) && idx + 1 == self.iso_sessions.len();
            let (deleted, source) = if is_latest {
                (false, EntrySource::Live)
            } else {
                (true, EntrySource::DeletedCheckpoint)
            };
            return scan_iso_mode(self.dev.as_ref(), iso, opts, em, deleted, source);
        }

        if let Some(lba_str) = hid.strip_prefix("iso-bridge:") {
            let start_lba: u64 = lba_str.parse().map_err(|_| {
                BibFsError::NotFound(format!("invalid ISO bridge history id `{hid}`"))
            })?;
            if !matches!(&self.vol, Vol::Udf(_)) {
                return Err(BibFsError::NotFound(format!(
                    "ISO bridge `{hid}` not available on non-UDF volume"
                )));
            }
            let iso = self
                .iso_sessions
                .iter()
                .find(|v| v.session_start_lba == start_lba)
                .ok_or_else(|| BibFsError::NotFound(format!("ISO bridge `{hid}` not found")))?;
            return scan_iso_mode(self.dev.as_ref(), iso, opts, em, false, EntrySource::Live);
        }

        Err(BibFsError::NotFound(format!(
            "unknown history point `{hid}`"
        )))
    }

    /// Runs a scan; `sweep` is the engine's combined block sweep, if offered (only
    /// the UDF deep scan uses it).
    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let mut em = Emitter::new(emit);
        if let Some(hid) = opts.history_id.as_deref() {
            return self.scan_history(hid, opts, &mut em);
        }
        let points = self.history_points()?;
        if !points.is_empty() {
            em.event(ScanEvent::HistoryPoints(points));
        }
        match &self.vol {
            Vol::Udf(m) => {
                let bm = self.bitmap().map(|b| b.as_ref() as &dyn AllocationBitmap);
                scan_udf(&self.udf(m), bm, opts, &mut em, sweep)?;
            }
            Vol::Iso(v) => scan_iso(self.dev.as_ref(), v, opts, &mut em)?,
        }
        if opts.include_live {
            if let Some(layout) = self.dev.optical_layout() {
                if layout.has_audio_tracks() {
                    em.phase("audio tracks");
                    em.extend(cdda_entries(layout, Some("Audio Tracks")), opts)?;
                    em.flush();
                }
            }
        }
        Ok(())
    }
}

impl MountedFs for UdfMounted {
    fn info(&self) -> ProbeResult {
        let audio_tracks = audio_track_count(self.dev.as_ref());
        match &self.vol {
            Vol::Udf(m) => udf_info(
                &self.udf(m),
                self.iso_sessions.len(),
                self.udf_sessions.len(),
                audio_tracks,
            ),
            Vol::Iso(v) => iso_info(v, self.dev.len(), self.iso_sessions.len(), audio_tracks),
        }
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let mut points = Vec::new();
        let mut next_seq = 1u64;

        match &self.vol {
            Vol::Udf(m) => {
                // 1. Historical UDF VAT revisions (all except the active live revision).
                for rev in &m.vat_history {
                    if Some(rev.icb_sector) == m.active_vat_sector {
                        continue;
                    }
                    points.push(HistoryPoint {
                        id: format!("vat:{}", rev.icb_sector),
                        kind: HistoryKind::Checkpoint,
                        label: format!("VAT #{} (sector {})", rev.revision_num, rev.icb_sector),
                        sequence: next_seq,
                        timestamp: rev.timestamp,
                        entry_count: None,
                    });
                    next_seq = next_seq.saturating_add(1);
                }

                // 2. Earlier UDF sessions (all except the latest active session).
                if self.udf_sessions.len() > 1 {
                    let earlier = self.udf_sessions.len().saturating_sub(1);
                    for (idx, (start_lba, sess_meta)) in
                        self.udf_sessions.iter().take(earlier).enumerate()
                    {
                        points.push(HistoryPoint {
                            id: format!("udf-session:{start_lba}"),
                            kind: HistoryKind::Session,
                            label: format!("UDF Session {}", idx + 1),
                            sequence: next_seq,
                            timestamp: sess_meta.vds.recorded,
                            entry_count: None,
                        });
                        next_seq = next_seq.saturating_add(1);
                    }
                }

                // 3. ISO 9660 bridge tree(s) alongside UDF.
                for (idx, iso) in self.iso_sessions.iter().enumerate() {
                    let label = if self.iso_sessions.len() == 1 {
                        "ISO 9660 (bridge)".to_string()
                    } else {
                        format!("ISO 9660 · Session {} (bridge)", idx + 1)
                    };
                    points.push(HistoryPoint {
                        id: format!("iso-bridge:{}", iso.session_start_lba),
                        kind: HistoryKind::AlternateTree,
                        label,
                        sequence: next_seq,
                        timestamp: iso.pvd.modified.or(iso.pvd.created),
                        entry_count: None,
                    });
                    next_seq = next_seq.saturating_add(1);
                }
            }
            Vol::Iso(_) => {
                // Earlier ISO 9660 sessions (all except the latest active session).
                if self.iso_sessions.len() > 1 {
                    let earlier = self.iso_sessions.len().saturating_sub(1);
                    for (idx, iso) in self.iso_sessions.iter().take(earlier).enumerate() {
                        points.push(HistoryPoint {
                            id: format!("iso-session:{}", iso.session_start_lba),
                            kind: HistoryKind::Session,
                            label: format!("Session {}", idx + 1),
                            sequence: next_seq,
                            timestamp: iso.pvd.modified.or(iso.pvd.created),
                            entry_count: None,
                        });
                        next_seq = next_seq.saturating_add(1);
                    }
                }
            }
        }

        Ok(points)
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
        Ok(self
            .bitmap()
            .map(|b| Box::new(Arc::clone(b)) as Box<dyn AllocationBitmap>))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if is_cdda_entry(entry) {
            return read_cdda_entry_at(self.dev.as_ref(), entry, offset, buf);
        }
        read_entry(self.dev.as_ref(), entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.dev.as_ref(), phys_offset, buf)
    }
}
