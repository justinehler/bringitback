//! An opened FAT12/16/32 or exFAT volume: boot sector, FAT, allocation map and root
//! metadata, plus bounded cluster readers.

use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, FilesystemKind, ProbeConfidence};
use bib_io::BlockDevice;

use crate::bpb::{parse_fat_boot, parse_fsinfo, FatBoot, FsInfo, DEFAULT_BACKUP_SECTOR};
use crate::exfat_boot::{read_exfat_boot, ExFatBoot, EXFAT_NAME};
use crate::exfat_dir::{self, ExMeta, Upcase};
use crate::fat_dir;
use crate::geometry::{Geometry, RootLocation};
use crate::le::{read_exact, read_lenient};
use crate::table::{load_best, ChainEnd, FatTable};

/// Largest directory read in one piece.
pub const MAX_DIR_BYTES: u64 = 32 << 20;
/// Largest up-case table accepted.
const MAX_UPCASE_BYTES: u64 = 1 << 20;

/// The boot sector of either flavour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flavor {
    /// FAT12 / FAT16 / FAT32.
    Fat(FatBoot),
    /// exFAT.
    ExFat(ExFatBoot),
}

impl Flavor {
    /// The geometry described by the boot sector.
    pub fn geometry(&self) -> &Geometry {
        match self {
            Flavor::Fat(b) => &b.geometry,
            Flavor::ExFat(b) => &b.geometry,
        }
    }
}

/// A recognized boot sector and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// The boot sector.
    pub flavor: Flavor,
    /// It came from the backup boot sector / region.
    pub from_backup: bool,
}

fn fat_backup(dev: &dyn BlockDevice, base: u64) -> Option<FatBoot> {
    for bps in [512u64, 4096, 1024, 2048] {
        let at = base.checked_add(u64::from(DEFAULT_BACKUP_SECTOR) * bps)?;
        let Some(s) = read_exact(dev, at, 512) else {
            continue;
        };
        if let Some(b) = parse_fat_boot(&s, base) {
            if b.geometry.kind == FilesystemKind::Fat32
                && u64::from(b.geometry.bytes_per_sector) == bps
            {
                return Some(b);
            }
        }
    }
    None
}

/// Finds a FAT or exFAT boot sector for a volume starting at device byte `base`,
/// falling back to the FAT32 backup boot sector and the exFAT backup boot region.
pub fn detect(dev: &dyn BlockDevice, base: u64) -> Option<Detected> {
    let s0 = read_exact(dev, base, 512);
    let looks_exfat = s0
        .as_ref()
        .is_some_and(|s| s.get(3..11) == Some(&EXFAT_NAME[..]));
    if !looks_exfat {
        if let Some(b) = s0.as_ref().and_then(|s| parse_fat_boot(s, base)) {
            return Some(Detected {
                flavor: Flavor::Fat(b),
                from_backup: false,
            });
        }
    }
    if let Some(b) = read_exfat_boot(dev, base) {
        return Some(Detected {
            from_backup: b.from_backup,
            flavor: Flavor::ExFat(b),
        });
    }
    fat_backup(dev, base).map(|b| Detected {
        flavor: Flavor::Fat(b),
        from_backup: true,
    })
}

/// Bytes read from a list of clusters (or a fixed region), with their device locations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirData {
    /// The data.
    pub bytes: Vec<u8>,
    /// `(logical offset, device offset, length)` of each contiguous run.
    pub runs: Vec<(usize, u64, usize)>,
    /// Clusters read (empty for the fixed FAT12/16 root).
    pub clusters: Vec<u32>,
}

impl DirData {
    /// Device offset of byte `off` of the data.
    pub fn phys(&self, off: usize) -> Option<u64> {
        let i = self.runs.partition_point(|r| r.0 + r.2 <= off);
        let (l, p, len) = *self.runs.get(i)?;
        (off >= l && off < l + len).then(|| p + (off - l) as u64)
    }
}

/// An opened volume.
pub struct Volume {
    dev: Arc<dyn BlockDevice>,
    geo: Geometry,
    flavor: Flavor,
    from_backup: bool,
    fat: Option<FatTable>,
    alloc: Option<BlockBitmap>,
    alloc_source: &'static str,
    upcase: Option<Upcase>,
    upcase_ok: Option<bool>,
    label: Option<String>,
    fsinfo: Option<FsInfo>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Volume")
            .field("geometry", &self.geo)
            .field("from_backup", &self.from_backup)
            .field("label", &self.label)
            .finish()
    }
}

impl Volume {
    /// Opens the volume on `dev` (which starts at the volume's first byte).
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let det = detect(dev.as_ref(), 0).ok_or_else(|| {
            BibFsError::Corrupt("no FAT12/16/32 or exFAT boot sector (primary or backup)".into())
        })?;
        Ok(Self::open_detected(dev, det))
    }

    /// Opens a volume from an already detected boot sector.
    pub fn open_detected(dev: Arc<dyn BlockDevice>, det: Detected) -> Self {
        let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::new(dev));
        let mut geo = det.flavor.geometry().clone();
        geo.clamp_to_device(dev.len());
        let mut warnings = Vec::new();
        if det.from_backup {
            warnings.push(match det.flavor {
                Flavor::Fat(_) => {
                    "primary boot sector is damaged; using the FAT32 backup boot sector".to_string()
                }
                Flavor::ExFat(_) => {
                    "main boot region is damaged; using the exFAT backup boot region".to_string()
                }
            });
        }
        if let Flavor::ExFat(b) = &det.flavor {
            if b.checksum_valid == Some(false) {
                warnings.push("exFAT boot checksum does not match".into());
            }
        }
        if geo.cluster_count < geo.declared_cluster_count {
            warnings.push(format!(
                "device is shorter than the volume: {} of {} clusters are present",
                geo.cluster_count, geo.declared_cluster_count
            ));
        }
        let (preferred, media) = match &det.flavor {
            Flavor::Fat(b) => (b.active_fat().unwrap_or(0), Some(b.media)),
            Flavor::ExFat(b) => (b.active_fat(), None),
        };
        let (fat, w) = load_best(&dev, &geo, preferred, media);
        warnings.extend(w);
        let fsinfo = match &det.flavor {
            Flavor::Fat(b) => b.fsinfo_sector.and_then(|s| {
                let at = u64::from(s) * u64::from(geo.bytes_per_sector);
                read_exact(dev.as_ref(), at, 512).and_then(|x| parse_fsinfo(&x))
            }),
            Flavor::ExFat(_) => None,
        };
        let mut vol = Self {
            dev,
            geo,
            flavor: det.flavor,
            from_backup: det.from_backup,
            fat,
            alloc: None,
            alloc_source: "none",
            upcase: None,
            upcase_ok: None,
            label: None,
            fsinfo,
            warnings,
        };
        vol.load_metadata();
        vol
    }

    fn load_metadata(&mut self) {
        let root = match self.read_root() {
            Ok(r) => Some(r),
            Err(e) => {
                self.warnings
                    .push(format!("root directory unreadable: {e}"));
                None
            }
        };
        match &self.flavor {
            Flavor::Fat(b) => {
                let bpb_label = b.label.clone();
                let opts = self.fat_parse_options(&self.geo, false);
                self.label = root
                    .as_ref()
                    .and_then(|r| fat_dir::parse_dir(&r.bytes, &opts).volume_label)
                    .map(|l| l.trim_end().to_string())
                    .filter(|l| !l.is_empty())
                    .or(bpb_label);
                self.alloc = self.fat_bitmap();
                if self.alloc.is_some() {
                    self.alloc_source = "fat";
                }
            }
            Flavor::ExFat(b) => {
                let active = b.active_fat();
                let opts = exfat_dir::ParseOptions {
                    max_cluster: self.geo.max_cluster(),
                    include_deleted: false,
                    strict: false,
                };
                let meta = root
                    .as_ref()
                    .map(|r| exfat_dir::parse_dir(&r.bytes, &opts, None).meta)
                    .unwrap_or_default();
                let mut bitmap = None;
                let mut upcase = None;
                for m in &meta {
                    match m {
                        ExMeta::Label(l) => self.label = Some(l.clone()).filter(|l| !l.is_empty()),
                        ExMeta::Bitmap {
                            index,
                            first_cluster,
                            length,
                        } if *index == active || bitmap.is_none() => {
                            bitmap = Some((*first_cluster, *length));
                        }
                        ExMeta::Upcase {
                            checksum,
                            first_cluster,
                            length,
                        } => upcase = Some((*checksum, *first_cluster, *length)),
                        ExMeta::Bitmap { .. } => {}
                    }
                }
                if let Some((first, len)) = bitmap {
                    let need = u64::from(self.geo.cluster_count).div_ceil(8);
                    match self.read_stream(first, len.min(need.max(1)), false) {
                        Some(d) => {
                            match BlockBitmap::from_lsb_bytes(
                                self.geo.data_offset,
                                self.geo.cluster_size,
                                u64::from(self.geo.cluster_count),
                                &d.bytes,
                            ) {
                                Ok(bm) => {
                                    self.alloc = Some(bm);
                                    self.alloc_source = "exfat_bitmap";
                                }
                                Err(e) => self.warnings.push(format!("allocation bitmap: {e}")),
                            }
                        }
                        None => self
                            .warnings
                            .push("exFAT allocation bitmap is unreadable".into()),
                    }
                } else {
                    self.warnings
                        .push("exFAT allocation bitmap entry not found in the root".into());
                }
                if self.alloc.is_none() {
                    self.alloc = self.fat_bitmap();
                    if self.alloc.is_some() {
                        self.alloc_source = "fat";
                        self.warnings.push(
                            "using the FAT as allocation map; contiguous (NoFatChain) files will look free"
                                .into(),
                        );
                    }
                }
                if let Some((cs, first, len)) = upcase {
                    if len > 0 && len <= MAX_UPCASE_BYTES {
                        if let Some(d) = self.read_stream(first, len, false) {
                            let mut t = Upcase::parse(&d.bytes);
                            let ok = t.checksum == cs;
                            if !ok {
                                self.warnings
                                    .push("exFAT up-case table checksum does not match".into());
                                // A damaged table: hash names with Unicode rules instead.
                                t = Upcase::fallback();
                            }
                            self.upcase_ok = Some(ok);
                            self.upcase = Some(t);
                        }
                    }
                }
                if self.upcase.is_none() {
                    self.upcase = Some(Upcase::fallback());
                }
            }
        }
    }

    fn fat_bitmap(&self) -> Option<BlockBitmap> {
        let fat = self.fat.as_ref()?;
        let mut bm = BlockBitmap::new(
            self.geo.data_offset,
            self.geo.cluster_size,
            u64::from(self.geo.cluster_count),
            false,
        )
        .ok()?;
        let mut run_start: Option<u32> = None;
        let max = self.geo.max_cluster();
        for c in 2..=max.saturating_add(1) {
            let used = c <= max && fat.is_allocated(c);
            match (used, run_start) {
                (true, None) => run_start = Some(c),
                (false, Some(s)) => {
                    bm.set_range(u64::from(s - 2), u64::from(c - s), true);
                    run_start = None;
                }
                _ => {}
            }
        }
        Some(bm)
    }

    /// The device.
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// Geometry (clamped to the device).
    pub fn geometry(&self) -> &Geometry {
        &self.geo
    }

    /// Boot sector.
    pub fn flavor(&self) -> &Flavor {
        &self.flavor
    }

    /// The boot sector came from a backup copy.
    pub fn from_backup(&self) -> bool {
        self.from_backup
    }

    /// The FAT in use.
    pub fn fat(&self) -> Option<&FatTable> {
        self.fat.as_ref()
    }

    /// Current allocation map (one bit per cluster).
    pub fn allocation(&self) -> Option<&BlockBitmap> {
        self.alloc.as_ref()
    }

    /// Where the allocation map came from (`"fat"`, `"exfat_bitmap"`, `"none"`).
    pub fn allocation_source(&self) -> &'static str {
        self.alloc_source
    }

    /// exFAT up-case table.
    pub fn upcase(&self) -> Option<&Upcase> {
        self.upcase.as_ref()
    }

    /// Whether the exFAT up-case table checksum verified.
    pub fn upcase_valid(&self) -> Option<bool> {
        self.upcase_ok
    }

    /// Volume label.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// FAT32 FSInfo.
    pub fn fsinfo(&self) -> Option<FsInfo> {
        self.fsinfo
    }

    /// Warnings collected while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Filesystem kind.
    pub fn kind(&self) -> FilesystemKind {
        self.geo.kind
    }

    /// Volume serial number.
    pub fn serial(&self) -> Option<u32> {
        match &self.flavor {
            Flavor::Fat(b) => b.serial,
            Flavor::ExFat(b) => Some(b.serial),
        }
    }

    /// How sure we are this is the filesystem, given whether the first FAT entry
    /// matches the media byte.
    pub fn confidence_with(&self, fat_header_ok: bool) -> ProbeConfidence {
        probe_confidence(&self.flavor, self.from_backup, fat_header_ok)
    }

    /// FAT 8.3 parser options for `geo`.
    pub fn fat_parse_options(&self, geo: &Geometry, strict: bool) -> fat_dir::ParseOptions {
        fat_dir::ParseOptions {
            use_high_cluster: geo.uses_high_cluster(),
            max_cluster: geo.max_cluster(),
            include_deleted: true,
            strict,
        }
    }

    /// Reads `clusters` of `geo`, at most `max_bytes`.
    pub fn read_clusters(
        &self,
        geo: &Geometry,
        clusters: &[u32],
        max_bytes: u64,
    ) -> std::io::Result<DirData> {
        let cs = geo.cluster_size as usize;
        let max_clusters = usize::try_from(max_bytes.div_ceil(u64::from(geo.cluster_size.max(1))))
            .unwrap_or(usize::MAX)
            .max(1);
        let clusters = clusters
            .get(..clusters.len().min(max_clusters))
            .unwrap_or_default();
        // Coalesce contiguous clusters into physical runs first.
        let mut plan: Vec<(usize, u64, usize)> = Vec::new();
        let mut total_bytes = 0usize;
        let mut i = 0usize;
        while i < clusters.len() {
            let Some(&start) = clusters.get(i) else {
                break;
            };
            let mut n = 1usize;
            while clusters
                .get(i + n)
                .is_some_and(|&c| Some(c) == start.checked_add(n as u32))
            {
                n += 1;
            }
            let Some(phys) = geo.cluster_offset(start) else {
                break;
            };
            let len = n * cs;
            plan.push((total_bytes, phys, len));
            total_bytes += len;
            i += n;
        }
        // Elevator-sort fragmented directory reads by ascending physical offset to
        // eliminate backward HDD seeks, while preserving exact logical byte order.
        let mut read_order: Vec<usize> = (0..plan.len()).collect();
        if read_order.len() > 1 {
            read_order.sort_by_key(|&idx| plan.get(idx).map_or(u64::MAX, |r| r.1));
        }
        let mut bytes = vec![0u8; total_bytes];
        let mut actual_lens = vec![0usize; plan.len()];
        for idx in read_order {
            let Some(&(logical_off, phys, len)) = plan.get(idx) else {
                continue;
            };
            let (buf, _) = read_lenient(self.dev.as_ref(), phys, len)?;
            let got = buf.len().min(len);
            if let (Some(dst), Some(src)) = (
                bytes.get_mut(logical_off..logical_off + got),
                buf.get(..got),
            ) {
                dst.copy_from_slice(src);
            }
            if let Some(slot) = actual_lens.get_mut(idx) {
                *slot = got;
            }
        }
        let mut data = DirData {
            bytes: Vec::with_capacity(total_bytes),
            runs: Vec::with_capacity(plan.len()),
            clusters: clusters.to_vec(),
        };
        for ((logical_off, phys, _), got) in plan.into_iter().zip(actual_lens) {
            data.runs.push((data.bytes.len(), phys, got));
            if let Some(src) = bytes.get(logical_off..logical_off + got) {
                data.bytes.extend_from_slice(src);
            }
        }
        Ok(data)
    }

    /// Reads a fixed device region as directory data.
    pub fn read_region(&self, offset: u64, len: usize) -> std::io::Result<DirData> {
        let (buf, _) = read_lenient(self.dev.as_ref(), offset, len)?;
        Ok(DirData {
            runs: vec![(0, offset, buf.len())],
            bytes: buf,
            clusters: Vec::new(),
        })
    }

    /// Clusters of the FAT chain from `first`, up to `max_bytes`.
    pub fn chain_clusters(&self, first: u32, max_bytes: u64) -> Option<(Vec<u32>, ChainEnd)> {
        let fat = self.fat.as_ref()?;
        let limit = usize::try_from(max_bytes.div_ceil(u64::from(self.geo.cluster_size.max(1))))
            .unwrap_or(usize::MAX)
            .max(1);
        let ch = fat.chain(first, limit);
        Some((ch.clusters, ch.end))
    }

    /// Reads a live directory or metadata stream of `len` bytes from `first`: contiguous
    /// when `contiguous`, else by FAT chain (falling back to contiguous clusters when the
    /// chain is broken).
    pub fn read_stream(&self, first: u32, len: u64, contiguous: bool) -> Option<DirData> {
        let cs = u64::from(self.geo.cluster_size.max(1));
        let len = len.min(
            MAX_DIR_BYTES
                .max(MAX_UPCASE_BYTES)
                .max(u64::from(self.geo.cluster_count).div_ceil(8)),
        );
        let n = usize::try_from(len.div_ceil(cs)).ok()?.max(1);
        let clusters = if contiguous {
            contiguous_clusters(&self.geo, first, n)
        } else {
            match self.chain_clusters(first, len.max(cs)) {
                Some((c, _)) if c.len() >= n => c,
                _ => contiguous_clusters(&self.geo, first, n),
            }
        };
        let mut d = self.read_clusters(&self.geo, &clusters, len.max(cs)).ok()?;
        d.bytes.truncate(usize::try_from(len).ok()?);
        Some(d)
    }

    /// Reads the root directory.
    pub fn read_root(&self) -> std::io::Result<DirData> {
        match self.geo.root {
            RootLocation::Fixed { offset, entries } => {
                self.read_region(offset, entries as usize * fat_dir::ENTRY_SIZE)
            }
            RootLocation::Cluster(c) => {
                let clusters = match self.chain_clusters(c, MAX_DIR_BYTES) {
                    Some((cl, _)) if !cl.is_empty() => cl,
                    _ => vec![c],
                };
                self.read_clusters(&self.geo, &clusters, MAX_DIR_BYTES)
            }
        }
    }
}

/// `n` consecutive clusters from `first`, clamped to the volume.
pub fn contiguous_clusters(geo: &Geometry, first: u32, n: usize) -> Vec<u32> {
    (0..n)
        .map_while(|k| {
            let c = first.checked_add(u32::try_from(k).ok()?)?;
            geo.is_valid_cluster(c).then_some(c)
        })
        .collect()
}

/// Probe confidence for a detected boot sector.
pub fn probe_confidence(
    flavor: &Flavor,
    from_backup: bool,
    fat_header_ok: bool,
) -> ProbeConfidence {
    match flavor {
        Flavor::ExFat(b) => match (b.checksum_valid, from_backup) {
            (Some(true), false) => ProbeConfidence::Definite,
            (Some(true), true) => ProbeConfidence::High,
            _ => ProbeConfidence::Medium,
        },
        Flavor::Fat(b) => match (from_backup, b.has_signature && fat_header_ok) {
            (false, true) => ProbeConfidence::High,
            (true, true) | (false, false) => ProbeConfidence::Medium,
            (true, false) => ProbeConfidence::Low,
        },
    }
}
