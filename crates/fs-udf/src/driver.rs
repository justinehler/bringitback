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
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, ScanEvent,
    ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::iso::IsoVolume;
use crate::scan::{scan_iso, scan_udf};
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

fn udf_info(v: &UdfVolume<'_>, iso: bool) -> ProbeResult {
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
            "iso9660_bridge": iso,
        }),
    }
}

fn iso_info(v: &IsoVolume, len: u64) -> ProbeResult {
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
        let iso = IsoVolume::open(dev);
        if let Ok(m) = UdfMeta::open(dev) {
            return Some(udf_info(&UdfVolume { dev, meta: &m }, iso.is_some()));
        }
        iso.map(|v| iso_info(&v, dev.len()))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let iso = IsoVolume::open(dev.as_ref());
        match UdfMeta::open(dev.as_ref()) {
            Ok(v) => Ok(Box::new(UdfMounted {
                vol: Vol::Udf(Box::new(v)),
                iso_bridge: iso.is_some(),
                dev,
                bitmap: OnceLock::new(),
            })),
            Err(e) => match iso {
                Some(i) => Ok(Box::new(UdfMounted {
                    vol: Vol::Iso(Box::new(i)),
                    iso_bridge: false,
                    dev,
                    bitmap: OnceLock::new(),
                })),
                None => Err(BibFsError::NotFound(format!(
                    "no UDF ({e}) or ISO 9660 volume"
                ))),
            },
        }
    }
}

#[derive(Debug)]
enum Vol {
    Udf(Box<UdfMeta>),
    Iso(Box<IsoVolume>),
}

/// An opened UDF or ISO 9660 volume.
#[derive(Debug)]
pub struct UdfMounted {
    vol: Vol,
    iso_bridge: bool,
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

    /// Runs a scan; `sweep` is the engine's combined block sweep, if offered (only
    /// the UDF deep scan uses it).
    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if opts.history_id.is_some() {
            return Err(BibFsError::NotFound("no history points".into()));
        }
        let mut em = Emitter::new(emit);
        match &self.vol {
            Vol::Udf(m) => {
                let bm = self.bitmap().map(|b| b.as_ref() as &dyn AllocationBitmap);
                scan_udf(&self.udf(m), bm, opts, &mut em, sweep)
            }
            Vol::Iso(v) => scan_iso(self.dev.as_ref(), v, opts, &mut em),
        }
    }
}

impl MountedFs for UdfMounted {
    fn info(&self) -> ProbeResult {
        match &self.vol {
            Vol::Udf(m) => udf_info(&self.udf(m), self.iso_bridge),
            Vol::Iso(v) => iso_info(v, self.dev.len()),
        }
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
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
        read_entry(self.dev.as_ref(), entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.dev.as_ref(), phys_offset, buf)
    }
}
