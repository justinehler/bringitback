//! BringItBack driver: [`HfsPlusDriver`] implements [`bib_fs::FilesystemDriver`] for
//! HFS+ and HFSX (also when embedded in an HFS wrapper) and for pure classic HFS
//! ("Mac OS Standard", see [`crate::classic`]) volumes, so one registration covers the
//! whole family.
//!
//! # Entry ids
//!
//! * a catalog item (live, or deleted with a CNID not in use today): its CNID;
//! * a deleted item whose CNID now belongs to a *different* item (an earlier
//!   generation of the volume, e.g. before a quick format, or a reused CNID):
//!   `1 << 63 | (create_date & 0x7FFF_FFFF) << 32 | cnid`;
//! * a deleted folder rebuilt from a thread record whose CNID is live elsewhere:
//!   `1 << 62 | cnid`;
//! * `/$Orphans`: `1 << 62`.
//!
//! The root folder (CNID 2) is `/`. Hard links are reported at every link path, with
//! the content of their `iNode<n>` target; the private folders holding hard-link
//! targets are not listed.
//!
//! # What a scan finds
//!
//! * [`ScanMode::FastOnly`]: the live catalog tree, plus deleted folder / file
//!   records surviving in the free space of live catalog leaf nodes
//!   ([`DeletedFast`](bib_fs::EntrySource::DeletedFast)).
//! * [`ScanMode::DeepMetadata`] / [`ScanMode::FullWithCarve`]: additionally
//!   - journal mining: every catalog, extents-overflow and attributes leaf node in
//!     the journal buffer, including checkpointed transactions the log has not yet
//!     overwritten ([`DeletedJournal`](bib_fs::EntrySource::DeletedJournal));
//!   - unreachable / freed nodes of the catalog, extents and attributes files and a
//!     sweep of free allocation blocks for orphaned leaf nodes — e.g. the old catalog
//!     of a quick-formatted volume ([`DeletedOrphan`](bib_fs::EntrySource::DeletedOrphan)),
//!     with lost `H+` / `HX` / `BD` volume headers reported. Everything the metadata
//!     gives is sent first; the free-space hunt then runs inside the engine's fused
//!     block sweep when offered ([`MountedFs::scan_with_sweep`]) and streams what it
//!     recovers in incremental flushes (early first flush, then every 2048 nodes or
//!     15 s), re-sending orphans whose placement improved.
//!
//! Deleted entries are placed under their recovered or live parent folders; when the
//! chain is lost they go to `/$Orphans`.
//!
//! History points: each journal transaction that touches the catalog
//! ([`HistoryKind::Journal`], `journal:<sequence>`), scanned through an overlay of the
//! journaled catalog nodes up to that transaction.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use bib_fs::stream::FlushPolicy;
use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind,
    EntrySource, FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs,
    ProbeConfidence, ProbeResult, ScanEvent, ScanMode, ScanOptions, SweepObserver,
    UnlockCredentials,
};
use bib_io::BlockDevice;
use fs_apfs::lru::Lru;
use serde_json::json;

use crate::btree::{HeaderRec, Node, Overlay, NODE_DESC_SIZE};
use crate::bytes::from_hex;
use crate::catalog::{CatalogKey, CatalogRecord, CNID_ROOT_PARENT};
use crate::classic::mounted::lost_header;
use crate::classic::{self, mounted::ClassicMounted, ClassicVolume};
use crate::compress;
use crate::fs::{trim_runs, Geometry, HfsVolume};
use crate::journal::{Journal, JournalBlock};
use crate::recover::{
    candidate_node_sizes, looks_like_leaf, read_free_space, NodeHunter, Recovered, Tally,
};
use crate::scan::{emit_recovered, emit_view, runs_from_json, Ctx, Emitter, Index, Paths};
use crate::volume::{self, HeaderSource, Located, VolumeHeader};

/// Prefix of journal-transaction history ids.
const JOURNAL_PREFIX: &str = "journal:";

/// The HFS+ / HFSX filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct HfsPlusDriver;

impl HfsPlusDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::HfsPlus, FilesystemKind::Hfs];

fn four_cc(v: u32) -> String {
    let b = v.to_be_bytes();
    if b.iter().all(|c| c.is_ascii_graphic()) {
        String::from_utf8_lossy(&b).into_owned()
    } else {
        format!("{v:#010x}")
    }
}

/// The volume name, read cheaply (catalog header node + first leaf) for probing.
fn probe_label(dev: &dyn BlockDevice, loc: &Located) -> Option<String> {
    let h = &loc.header;
    let geo = Geometry {
        base: loc.base,
        block_size: h.block_size,
        total_blocks: h.total_blocks,
    };
    let mut runs = Vec::new();
    geo.push_runs(&h.catalog_file.extents, 0, &mut runs);
    let size = h.catalog_file.logical_size;
    let runs = trim_runs(runs, size);
    let mut head = [0u8; 512];
    read_from_extents(dev, &runs, size, 0, &mut head).ok()?;
    let hdr = HeaderRec::parse(head.get(NODE_DESC_SIZE..)?)?;
    hdr.validate().ok()?;
    let ns = usize::from(hdr.node_size);
    let mut leaf = vec![0u8; ns];
    let off = u64::from(hdr.first_leaf) * ns as u64;
    if read_from_extents(dev, &runs, size, off, &mut leaf).ok()? != ns {
        return None;
    }
    let node = Node::parse(&leaf).ok()?;
    for i in 0..node.len().min(4) {
        let (k, d) = crate::btree::split_record(node.record(i)?, None)?;
        let (key, _) = CatalogKey::parse(k)?;
        if key.parent_id == CNID_ROOT_PARENT {
            if let Some(CatalogRecord::Folder(_)) = CatalogRecord::parse(d) {
                return Some(key.display_name());
            }
        }
    }
    None
}

fn header_details(h: &VolumeHeader) -> serde_json::Value {
    let ts = |s: u32| (s != 0).then(|| bib_fs::time::from_hfs_secs(s)).flatten();
    json!({
        "signature": if h.is_hfsx() { "HX" } else { "H+" },
        "version": h.version,
        "journaled": h.is_journaled(),
        "clean_unmount": h.attributes & volume::attr::UNMOUNTED != 0,
        "software_lock": h.attributes & volume::attr::SOFTWARE_LOCK != 0,
        "cnids_reused": h.attributes & volume::attr::CNIDS_REUSED != 0,
        "last_mounted_version": four_cc(h.last_mounted_version),
        "file_count": h.file_count,
        "folder_count": h.folder_count,
        "free_blocks": h.free_blocks,
        "total_blocks": h.total_blocks,
        "next_catalog_id": h.next_catalog_id,
        "write_count": h.write_count,
        // The header's creation date is local time; the others are UTC.
        "create_date_local": ts(h.create_date),
        "modify_date": ts(h.modify_date),
        "backup_date": ts(h.backup_date),
        "checked_date": ts(h.checked_date),
    })
}

fn probe_result(loc: &Located, label: Option<String>, confidence: ProbeConfidence) -> ProbeResult {
    let h = &loc.header;
    let mut details = header_details(h);
    if let Some(obj) = details.as_object_mut() {
        obj.insert(
            "volume_header".into(),
            match loc.source {
                HeaderSource::Primary => json!("primary"),
                HeaderSource::Alternate { offset } => json!({"alternate": offset}),
            },
        );
        if let Some(e) = &loc.primary_error {
            obj.insert("primary_header_error".into(), json!(e));
        }
        if let Some(w) = &loc.wrapper {
            obj.insert(
                "hfs_wrapper".into(),
                json!({"name": w.name, "embed_offset": w.embed_offset, "embed_len": w.embed_len}),
            );
        }
    }
    ProbeResult {
        kind: FilesystemKind::HfsPlus,
        confidence,
        label,
        uuid: h.volume_id().map(|id| format!("{id:016X}")),
        block_size: h.block_size,
        total_bytes: h.volume_bytes(),
        encrypted: false,
        encryption_info: None,
        details,
    }
}

impl FilesystemDriver for HfsPlusDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::HfsPlus
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        // A pure classic HFS volume (an MDB that does not wrap an HFS+ volume).
        if classic::primary_is_classic(dev) {
            return classic::mounted::probe(dev);
        }
        if let Some(loc) = volume::locate(dev) {
            let label = probe_label(dev, &loc);
            let confidence = match (loc.source, label.is_some()) {
                (HeaderSource::Primary, true) => ProbeConfidence::High,
                (HeaderSource::Primary, false) | (HeaderSource::Alternate { .. }, true) => {
                    ProbeConfidence::Medium
                }
                (HeaderSource::Alternate { .. }, false) => ProbeConfidence::Low,
            };
            return Some(probe_result(&loc, label, confidence));
        }
        if let Some(r) = classic::mounted::probe(dev) {
            return Some(r);
        }
        // Signature only: a damaged HFS+ volume we cannot open.
        let h = volume::raw_primary(dev)?;
        let err = h.validate(dev.len()).err();
        let loc = Located {
            header: h,
            source: HeaderSource::Primary,
            base: 0,
            wrapper: None,
            primary_error: err,
        };
        Some(probe_result(&loc, None, ProbeConfidence::Low))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        if classic::primary_is_classic(dev.as_ref()) {
            let vol = ClassicVolume::open(dev)?;
            return Ok(Box::new(ClassicMounted::new(vol)));
        }
        let vol = match HfsVolume::open(Arc::clone(&dev)) {
            Ok(v) => v,
            Err(e) => {
                // A classic volume whose primary MDB is damaged (alternate copy).
                return match ClassicVolume::open(dev) {
                    Ok(v) => Ok(Box::new(ClassicMounted::new(v))),
                    Err(_) => Err(e),
                };
            }
        };
        let label = vol.volume_name();
        let confidence = match vol.located().source {
            HeaderSource::Primary => ProbeConfidence::High,
            HeaderSource::Alternate { .. } => ProbeConfidence::Medium,
        };
        let mut info = probe_result(vol.located(), label, confidence);
        if let Some(obj) = info.details.as_object_mut() {
            let cat = vol.catalog().header;
            obj.insert("catalog_node_size".into(), json!(cat.node_size));
            obj.insert("catalog_leaf_records".into(), json!(cat.leaf_records));
            obj.insert(
                "case_sensitive".into(),
                json!(vol.header().is_hfsx() && cat.key_compare_type == 0xBC),
            );
            obj.insert("open_warnings".into(), json!(vol.warnings()));
        }
        Ok(Box::new(HfsMounted {
            vol,
            info,
            journal: Mutex::new(None),
            compressed: Lru::default(),
        }))
    }
}

/// The mined journal and what its nodes hold.
struct JournalState {
    journal: Option<Journal>,
    rec: Recovered,
    tally: Tally,
    error: Option<String>,
}

/// An opened HFS+ volume.
struct HfsMounted {
    vol: HfsVolume,
    info: ProbeResult,
    journal: Mutex<Option<Arc<JournalState>>>,
    /// Open compressed files (decoded inline data, chunk tables, last decoded chunk),
    /// keyed by entry id and a hash of the decmpfs attribute and resource fork, so the
    /// engine's 64 KiB reads don't re-decode the file each time.
    compressed: Lru<(u64, u64), compress::CompressedFile>,
}

impl HfsMounted {
    /// Catalog nodes held by a journaled block: `(node, offset in block)`.
    fn catalog_nodes_of(&self, b: &JournalBlock) -> Vec<(u32, usize)> {
        let cat = self.vol.catalog();
        let ns = cat.node_size();
        let mut bases = vec![b.dev_offset];
        if self.vol.base() != 0 {
            bases.push(b.dev_offset.saturating_add(self.vol.base()));
        }
        for start in bases {
            let v: Vec<(u32, usize)> = (0..b.len as usize / ns.max(1))
                .filter_map(|k| {
                    cat.node_at_phys(start.saturating_add((k * ns) as u64))
                        .map(|n| (n, k * ns))
                })
                .collect();
            if !v.is_empty() {
                return v;
            }
        }
        Vec::new()
    }

    /// The mined journal (cached).
    fn journal_state(&self, cancelled: &dyn Fn() -> bool) -> Result<Arc<JournalState>, BibFsError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| BibFsError::Other("journal cache poisoned".into()))?;
        if let Some(j) = guard.as_ref() {
            return Ok(Arc::clone(j));
        }
        let mut st = JournalState {
            journal: None,
            rec: Recovered::default(),
            tally: Tally::default(),
            error: None,
        };
        match Journal::open(&self.vol, cancelled) {
            Ok(j) => st.journal = j,
            Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
            Err(e) => st.error = Some(e.to_string()),
        }
        if let Some(j) = &st.journal {
            let p = self.vol.plausibility();
            let dev = self.vol.device().as_ref();
            let mut sizes: Vec<usize> = vec![self.vol.catalog().node_size()];
            for t in [self.vol.extents_tree(), self.vol.attributes_tree()]
                .into_iter()
                .flatten()
            {
                if !sizes.contains(&t.node_size()) {
                    sizes.push(t.node_size());
                }
            }
            let mut n = 0u64;
            for t in &j.transactions {
                let origin = format!("{JOURNAL_PREFIX}{}", t.seq);
                for b in &t.blocks {
                    n += 1;
                    if n.is_multiple_of(256) && cancelled() {
                        return Err(BibFsError::Cancelled);
                    }
                    let Ok(bytes) = j.read_block(dev, b) else {
                        continue;
                    };
                    for &ns in &sizes {
                        if bytes.len() % ns != 0 {
                            continue;
                        }
                        for chunk in bytes.chunks_exact(ns) {
                            if !looks_like_leaf(chunk) {
                                continue;
                            }
                            let x = st.rec.add_node(
                                chunk,
                                &p,
                                EntrySource::DeletedJournal,
                                &origin,
                                t.seq,
                            );
                            st.tally.catalog += x.catalog;
                            st.tally.overflow += x.overflow;
                            st.tally.decmpfs += x.decmpfs;
                        }
                    }
                }
            }
        }
        let st = Arc::new(st);
        *guard = Some(Arc::clone(&st));
        Ok(st)
    }

    fn journal_points(&self, js: &JournalState) -> Vec<HistoryPoint> {
        let Some(j) = &js.journal else {
            return Vec::new();
        };
        j.transactions
            .iter()
            .filter_map(|t| {
                let nodes: usize = t
                    .blocks
                    .iter()
                    .map(|b| self.catalog_nodes_of(b).len())
                    .sum();
                (nodes > 0).then(|| HistoryPoint {
                    id: format!("{JOURNAL_PREFIX}{}", t.seq),
                    kind: HistoryKind::Journal,
                    label: format!(
                        "Journal transaction {}{} ({nodes} catalog node{})",
                        t.seq,
                        if t.active {
                            ", not yet checkpointed"
                        } else {
                            ""
                        },
                        if nodes == 1 { "" } else { "s" }
                    ),
                    sequence: t.seq,
                    timestamp: None,
                    entry_count: None,
                })
            })
            .collect()
    }

    /// Catalog overlay holding the newest journaled copy of each node up to `seq`.
    fn overlay_until(&self, j: &Journal, seq: u64) -> Overlay {
        let dev = self.vol.device().as_ref();
        let ns = self.vol.catalog().node_size();
        let mut map = HashMap::new();
        for t in j.transactions.iter().filter(|t| t.seq <= seq) {
            for b in &t.blocks {
                let nodes = self.catalog_nodes_of(b);
                if nodes.is_empty() {
                    continue;
                }
                let Ok(bytes) = j.read_block(dev, b) else {
                    continue;
                };
                for (n, off) in nodes {
                    if let Some(chunk) = bytes.get(off..off + ns) {
                        map.insert(n, Arc::<[u8]>::from(chunk));
                    }
                }
            }
        }
        Arc::new(map)
    }

    fn bitmap(&self, em: &mut Emitter<'_>) -> Option<Arc<BlockBitmap>> {
        match self.vol.allocation_bitmap() {
            Ok(b) => Some(b),
            Err(e) => {
                em.warn(format!("allocation file unusable: {e}"));
                None
            }
        }
    }

    /// Leaf-looking nodes of `tree` outside `live`, added to `rec`.
    /// Carves the free (non-live) leaf-looking nodes of `tree` into `rec`, reading the
    /// tree file sequentially in large chunks. `live` is the tree's live leaf list when
    /// already known (the catalog's, from [`Index::load`]), so the index is not walked
    /// again.
    #[allow(clippy::too_many_arguments)]
    fn sweep_tree(
        &self,
        tree: &crate::btree::BTree,
        live: Option<&[u32]>,
        what: &str,
        rec: &mut Recovered,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<Tally, BibFsError> {
        let live: HashSet<u32> = match live {
            Some(l) => l.iter().copied().collect(),
            None => tree.leaf_nodes(&mut Vec::new()).into_iter().collect(),
        };
        let p = self.vol.plausibility();
        let mut tally = Tally::default();
        let slots = tree.node_slots();
        tree.for_each_node(1..slots, &mut |n, bytes| {
            if n % 256 == 0 {
                opts.check_cancelled()?;
                em.progress("free b-tree nodes", u64::from(n), u64::from(slots));
            }
            if live.contains(&n) || !looks_like_leaf(bytes) {
                return Ok(true);
            }
            let t = rec.add_node(
                bytes,
                &p,
                EntrySource::DeletedOrphan,
                &format!("{what} free node {n}"),
                0,
            );
            tally.catalog += t.catalog;
            tally.overflow += t.overflow;
            tally.decmpfs += t.decmpfs;
            Ok(true)
        })?;
        Ok(tally)
    }

    fn scan_current(
        &self,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let vol = &self.vol;
        let cancelled = || opts.is_cancelled();
        em.phase("catalog");
        for w in vol.warnings() {
            em.warn(w.clone());
        }
        let plaus = vol.plausibility();
        let mut rec = Recovered::default();
        let index = Index::load(
            vol.catalog(),
            None,
            Some((&mut rec, &plaus)),
            opts.include_live,
            opts,
            em,
            "catalog",
        )?;
        for w in &index.warnings {
            em.warn(w.clone());
        }
        let bitmap = self.bitmap(em);
        let label = vol.volume_name();
        let mut paths = Paths::default();
        if opts.include_live {
            em.phase("live tree");
            let ctx = Ctx {
                vol,
                index: &index,
                rec: None,
                bitmap: bitmap.as_deref(),
            };
            emit_view(
                &ctx,
                vol.catalog(),
                &mut paths,
                None,
                EntrySource::Live,
                label.as_deref(),
                opts,
                em,
            )?;
        }
        if opts.mode != ScanMode::FastOnly {
            if vol.header().is_journaled() {
                em.phase("journal");
                match self.journal_state(&cancelled) {
                    Ok(js) => {
                        if let Some(e) = &js.error {
                            em.warn(format!("journal unavailable: {e}"));
                        }
                        if let Some(j) = &js.journal {
                            for w in &j.warnings {
                                em.warn(format!("journal: {w}"));
                            }
                        }
                        merge(&mut rec, &js.rec);
                        em.event(ScanEvent::HistoryPoints(self.journal_points(&js)));
                    }
                    Err(BibFsError::Cancelled) => return Err(BibFsError::Cancelled),
                    Err(e) => em.warn(format!("journal unavailable: {e}")),
                }
            }
            em.phase("free b-tree nodes");
            self.sweep_tree(
                vol.catalog(),
                Some(&index.leaves),
                "catalog",
                &mut rec,
                opts,
                em,
            )?;
            if let Some(t) = vol.extents_tree() {
                self.sweep_tree(t, None, "extents", &mut rec, opts, em)?;
            }
            if let Some(t) = vol.attributes_tree() {
                self.sweep_tree(t, None, "attributes", &mut rec, opts, em)?;
            }
        }
        em.phase("deleted entries");
        let ctx = Ctx {
            vol,
            index: &index,
            rec: Some(&rec),
            bitmap: bitmap.as_deref(),
        };
        emit_recovered(&ctx, &rec, &mut paths, None, opts, em)?;
        em.flush();
        if opts.mode == ScanMode::FastOnly {
            return Ok(());
        }
        if bitmap.is_none() && sweep.is_none() {
            em.warn("free-space sweep skipped: no allocation bitmap");
            return Ok(());
        }
        self.sweep_free_space(&index, bitmap.as_deref(), rec, paths, opts, em, sweep)
    }

    /// Hunts free allocation blocks for orphaned B-tree leaf nodes (e.g. the catalog of
    /// a quick-formatted volume) and lost volume headers — inside the engine's fused
    /// block sweep when offered, else by reading the free space — and streams what it
    /// recovers in incremental flushes while the sweep runs.
    #[allow(clippy::too_many_arguments)]
    fn sweep_free_space(
        &self,
        index: &Index,
        bitmap: Option<&BlockBitmap>,
        mut rec: Recovered,
        mut paths: Paths,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let vol = &self.vol;
        em.phase("free space");
        em.set_incremental();
        let mut sizes = vec![vol.catalog().node_size()];
        if let Some(t) = vol.extents_tree() {
            sizes.push(t.node_size());
        }
        if let Some(t) = vol.attributes_tree() {
            sizes.push(t.node_size());
        }
        let sizes = candidate_node_sizes(&sizes);
        let window = sizes.iter().copied().max().unwrap_or(4096);
        let mut hunt = HfsHunt {
            vol,
            index,
            bitmap,
            hunter: NodeHunter::new(vol.geometry(), bitmap, window),
            sizes,
            plaus: vol.plausibility(),
            rec: &mut rec,
            paths: &mut paths,
            em,
            opts,
            policy: FlushPolicy::default(),
            pending_nodes: 0,
            nodes_found: 0,
            lost: Vec::new(),
            lost_seen: HashSet::new(),
            reported: 0,
            error: None,
        };
        let outcome = match sweep {
            Some(s) => match s.run(&mut hunt) {
                Ok(r) if r.complete => Ok(()),
                Ok(_) => Err(BibFsError::Cancelled),
                Err(e) => Err(e),
            },
            None => {
                let geo = vol.geometry();
                let mut on_chunk = |off: u64, data: &[u8]| hunt.on_chunk(off, data);
                let mut progress = |_: u64, _: u64| !opts.is_cancelled();
                read_free_space(
                    vol.device().as_ref(),
                    &geo,
                    bitmap,
                    &mut on_chunk,
                    &mut progress,
                )
            }
        };
        hunt.finish();
        // A stopped sweep still places what it found (the bytes already read are not
        // read again when the scan resumes), so the last flush ignores the stop flag.
        let final_opts = ScanOptions {
            stop_flag: Arc::new(AtomicBool::new(false)),
            ..opts.clone()
        };
        let finished = hunt.flush(true, &final_opts);
        let outcome = match (hunt.error.take(), finished) {
            (Some(e), _) | (None, Err(e)) => Err(e),
            (None, Ok(())) => outcome,
        };
        let (found, flushes) = (hunt.nodes_found, hunt.policy.flushes());
        drop(hunt);
        if found > 0 {
            em.warn(format!(
                "{found} orphaned B-tree nodes recovered from free space ({flushes} incremental flushes)"
            ));
        }
        em.flush();
        outcome
    }

    fn scan_journal_view(
        &self,
        seq: u64,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
    ) -> Result<(), BibFsError> {
        let cancelled = || opts.is_cancelled();
        let js = self.journal_state(&cancelled)?;
        let j = js
            .journal
            .as_ref()
            .ok_or_else(|| BibFsError::NotFound(format!("journal transaction {seq}")))?;
        if !j.transactions.iter().any(|t| t.seq == seq) {
            return Err(BibFsError::NotFound(format!("journal transaction {seq}")));
        }
        em.phase("journal view");
        let overlay = self.overlay_until(j, seq);
        let tree = self.vol.catalog_with(Some(overlay))?;
        let now = Index::load(
            self.vol.catalog(),
            None,
            None,
            false,
            opts,
            em,
            "live catalog",
        )?;
        let view = Index::load(
            &tree,
            Some(&now.ids),
            None,
            true,
            opts,
            em,
            "journal catalog",
        )?;
        for w in &view.warnings {
            em.warn(format!("journal view: {w}"));
        }
        let bitmap = self.bitmap(em);
        let ctx = Ctx {
            vol: &self.vol,
            index: &view,
            rec: Some(&js.rec),
            bitmap: bitmap.as_deref(),
        };
        let label = self.vol.volume_name();
        emit_view(
            &ctx,
            &tree,
            &mut Paths::default(),
            Some(&now.ids),
            EntrySource::DeletedJournal,
            label.as_deref(),
            opts,
            em,
        )
    }
}

/// Adds `src` to `dst`.
fn merge(dst: &mut Recovered, src: &Recovered) {
    for f in src.items.values().flatten() {
        dst.add(f.clone());
    }
    for (k, v) in &src.threads {
        dst.threads.entry(*k).or_insert_with(|| v.clone());
    }
    for (k, v) in &src.overflow {
        let e = dst.overflow.entry(*k).or_default();
        for (s, x) in v {
            e.entry(*s).or_insert_with(|| x.clone());
        }
    }
    for (k, v) in &src.decmpfs {
        dst.decmpfs.entry(*k).or_insert_with(|| v.clone());
    }
}

impl MountedFs for HfsMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        // HFS+ has no native encryption (FileVault 2 on HFS+ is CoreStorage, a layer
        // below the file system).
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        if !self.vol.header().is_journaled() {
            return Ok(Vec::new());
        }
        let js = self.journal_state(&|| false)?;
        Ok(self.journal_points(&js))
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        let mut em = Emitter::new(emit);
        let r = match opts.history_id.as_deref() {
            None => self.scan_current(opts, &mut em, None),
            Some(h) => match h
                .strip_prefix(JOURNAL_PREFIX)
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(seq) => self.scan_journal_view(seq, opts, &mut em),
                None => Err(BibFsError::NotFound(format!("history point {h:?}"))),
            },
        };
        em.flush();
        r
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
        let mut em = Emitter::new(emit);
        let r = self.scan_current(opts, &mut em, Some(sweep));
        em.flush();
        r
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        let bm = self.vol.allocation_bitmap()?;
        Ok(Some(Box::new((*bm).clone())))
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
        let dev = self.vol.device().as_ref();
        if let Some(c) = entry.fs_meta.get("compression") {
            let attr = c
                .get("attr_hex")
                .and_then(|v| v.as_str())
                .and_then(from_hex)
                .ok_or_else(|| BibFsError::InvalidArgument("bad compression metadata".into()))?;
            let rsrc = runs_from_json(entry.fs_meta.get("rsrc_extents").unwrap_or(&json!([])));
            let rsrc_size = entry
                .fs_meta
                .get("rsrc_size")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            // Keyed by id, attribute and resource fork so a stale reader is never reused.
            let key = (
                entry.id,
                bib_io::bytes::fnv64(&[
                    &attr,
                    &rsrc_size.to_le_bytes(),
                    entry
                        .fs_meta
                        .get("rsrc_extents")
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                        .as_bytes(),
                ]),
            );
            let file = self.compressed.get_or_try_insert(key, || {
                let f = compress::CompressedFile::open(dev, &attr, &rsrc, rsrc_size)?;
                let weight = f.cached_bytes();
                Ok::<_, BibFsError>((f, weight))
            })?;
            return file.read_at(dev, offset, buf);
        }
        Ok(read_from_extents(
            dev,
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

/// Most lost volume headers reported.
const MAX_LOST_HEADERS: usize = 64;

/// The free-space hunt of a deep HFS+ scan, fed by the engine's fused sweep (as a
/// [`SweepObserver`]) or by the driver's own read loop.
struct HfsHunt<'a, 'e> {
    vol: &'a HfsVolume,
    index: &'a Index,
    bitmap: Option<&'a BlockBitmap>,
    hunter: NodeHunter<'a>,
    sizes: Vec<usize>,
    plaus: crate::catalog::Plausibility,
    rec: &'a mut Recovered,
    paths: &'a mut Paths,
    em: &'a mut Emitter<'e>,
    opts: &'a ScanOptions,
    policy: FlushPolicy,
    pending_nodes: usize,
    nodes_found: usize,
    lost: Vec<String>,
    lost_seen: HashSet<u64>,
    reported: usize,
    /// First mid-sweep flush failure (other than cancellation), reported at the end.
    error: Option<BibFsError>,
}

/// Most CNIDs re-placed by one incremental flush before it re-places everything.
const MAX_AFFECTED: usize = 1 << 20;

/// Adds the leaf node at the start of `bytes` (trying each node size) to `rec`;
/// returns the size of the node that held records.
fn take_node(
    rec: &mut Recovered,
    sizes: &[usize],
    plaus: &crate::catalog::Plausibility,
    pos: u64,
    bytes: &[u8],
) -> Option<usize> {
    for &ns in sizes {
        let Some(node) = bytes.get(..ns) else {
            continue;
        };
        if Node::parse(node).is_err() {
            continue;
        }
        let origin = format!("free space @{pos}");
        let t = rec.add_node(node, plaus, EntrySource::DeletedOrphan, &origin, 0);
        if t != Tally::default() {
            return Some(ns);
        }
    }
    None
}

impl HfsHunt<'_, '_> {
    fn inspect(&mut self, offset: u64, data: &[u8]) {
        let Self {
            hunter,
            sizes,
            plaus,
            rec,
            pending_nodes,
            nodes_found,
            lost,
            lost_seen,
            ..
        } = self;
        hunter.feed(offset, data, &mut |pos, bytes| {
            if looks_like_leaf(bytes) {
                let hit = take_node(rec, sizes, plaus, pos, bytes);
                if hit.is_some() {
                    *pending_nodes += 1;
                    *nodes_found += 1;
                }
                return hit;
            }
            if lost.len() < MAX_LOST_HEADERS && lost_seen.insert(pos) {
                if let Some(msg) = lost_header(pos, bytes) {
                    lost.push(msg);
                }
            }
            None
        });
    }

    fn finish(&mut self) {
        let Self {
            hunter,
            sizes,
            plaus,
            rec,
            pending_nodes,
            nodes_found,
            ..
        } = self;
        hunter.finish(&mut |pos, bytes| {
            if looks_like_leaf(bytes) && take_node(rec, sizes, plaus, pos, bytes).is_some() {
                *pending_nodes += 1;
                *nodes_found += 1;
            }
            None
        });
    }

    /// Sends what is due (everything with `force`). A mid-sweep flush re-places only
    /// the items whose records changed since the last flush and the items below them
    /// (`O(Δ)`); the final (`force`) flush re-places everything.
    fn flush(&mut self, force: bool, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.policy.add(std::mem::take(&mut self.pending_nodes));
        let new_lost = self.lost.len() > self.reported;
        if !force && !new_lost && !self.policy.due(self.nodes_found) {
            return Ok(());
        }
        for w in self.lost.iter().skip(self.reported) {
            self.em.warn(w.clone());
        }
        self.reported = self.lost.len();
        let mut result = Ok(());
        if self.policy.pending() > 0 || force {
            let affected = self.rec.take_affected(MAX_AFFECTED);
            let only = if force { None } else { affected.as_ref() };
            let ctx = Ctx {
                vol: self.vol,
                index: self.index,
                rec: Some(&*self.rec),
                bitmap: self.bitmap,
            };
            result = emit_recovered(&ctx, self.rec, self.paths, only, opts, self.em);
        }
        self.policy.flushed();
        result
    }
}

impl SweepObserver for HfsHunt<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.error.is_none() {
            let opts = self.opts;
            match self.flush(false, opts) {
                Ok(()) | Err(BibFsError::Cancelled) => {}
                Err(e) => self.error = Some(e),
            }
        }
    }
}
