//! Scanning: cataloguing the MFT, sweeping raw space for orphaned `FILE` records and
//! rebuilding the directory tree.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::stream::{content_fingerprint, Emitter, FlushPolicy, PlaceSig, SentTracker};
use bib_fs::{
    score_extents, BibFsError, BlockBitmap, BlockSweep, EntryKind, EntrySource, FsEntry,
    RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver, ORPHAN_DIR,
};
use serde_json::{json, Map, Value};

use crate::attr::{
    cloud_provider_name, is_cloud_only_stub, FileName, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK,
};
use crate::catalog::{merge_file, sequence_matches, FileInfo, RecordLoc, Stream};
use crate::driver::{
    rec, NtfsMounted, JOURNAL_HISTORY_ID, KEY_MASK, MAX_STREAM_ENTRIES, STREAM_SHIFT, SWEEP_FLAG,
    VSS_HISTORY_PREFIX,
};
use crate::logfile::LogFileAnalysis;
use crate::record::{flags, ref_record, ref_sequence, MftRecord, ParseOptions, FILE_MAGIC};
use crate::usn::Journal;
use crate::util::{filetime_ms, sanitize_name, Result};
use crate::wof::WOF_STREAM_NAME;

/// Records read per MFT chunk.
const MFT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Bytes read per sweep chunk.
const SWEEP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Sweep granularity: records are aligned to at least one 512-byte sector.
const SWEEP_STEP: usize = 512;
/// Most records kept by one sweep.
const MAX_SWEEP_RECORDS: usize = 1 << 20;
/// Longest parent chain followed.
const MAX_DEPTH: usize = 4096;
/// Individual warnings emitted per kind of problem before summarizing.
const WARN_SAMPLES: usize = 16;

/// Sends `list` whole (so the sent-signature bookkeeping never claims an entry that
/// was dropped), then reports cancellation.
fn send_all(em: &mut Emitter<'_>, list: Vec<FsEntry>, opts: &ScanOptions) -> Result<()> {
    em.extend(list, &ScanOptions::default())?;
    em.flush();
    opts.check_cancelled()
}

/// Every base record of the mounted MFT, merged with its extensions.
pub(crate) struct Catalog {
    pub(crate) files: BTreeMap<u64, FileInfo>,
}

pub(crate) fn scan(
    fs: &NtfsMounted,
    opts: &ScanOptions,
    emit: &mut dyn FnMut(ScanEvent),
    sweep: Option<&mut dyn BlockSweep>,
) -> Result<()> {
    opts.check_cancelled()?;
    let journal_view = match opts.history_id.as_deref() {
        None => false,
        Some(JOURNAL_HISTORY_ID) => true,
        Some(h) if h.starts_with(VSS_HISTORY_PREFIX) => {
            let idx_str = h.strip_prefix(VSS_HISTORY_PREFIX).unwrap_or("");
            let snap_idx: usize = idx_str
                .parse()
                .map_err(|_| BibFsError::NotFound(format!("history point {h:?}")))?;
            return scan_vss_snapshot(fs, snap_idx, opts, emit);
        }
        Some(h) => return Err(BibFsError::NotFound(format!("history point {h:?}"))),
    };
    let mut em = Emitter::new(emit);
    em.phase("mft");
    for w in &fs.mft.warnings {
        em.warn(w.clone());
    }
    let cat = catalog_mft(fs, opts, &mut em)?;

    let bitmap = match fs.bitmap() {
        Ok(b) => Some(b),
        Err(e) => {
            em.warn(format!(
                "$Bitmap unusable, deleted files cannot be scored: {e}"
            ));
            None
        }
    };

    em.phase("usn journal");
    // The `$Extend` index already named `$UsnJrnl` at mount time; only when it did
    // not is the catalog searched for it.
    let hint = fs
        .usn_record
        .is_none()
        .then(|| {
            cat.files
                .values()
                .find(|f| {
                    f.in_use()
                        && f.best_name().is_some_and(|n| {
                            n.name.eq_ignore_ascii_case("$UsnJrnl")
                                && ref_record(n.parent_ref) == rec::EXTEND
                        })
                })
                .map(|f| f.record)
        })
        .flatten();
    let journal = match fs.load_journal(hint) {
        Ok(j) => j,
        Err(e) => {
            em.warn(format!("$UsnJrnl unreadable: {e}"));
            None
        }
    };
    let logfile = match fs.load_logfile() {
        Ok(lf) => lf,
        Err(e) => {
            em.warn(format!("$LogFile unreadable: {e}"));
            None
        }
    };
    if opts.history_id.is_none() {
        let mut points = fs.vss_history_points();
        if let Some(j) = &journal {
            points.push(fs.journal_point(j));
        }
        if !points.is_empty() {
            em.event(ScanEvent::HistoryPoints(points));
        }
    }
    if journal_view && journal.is_none() {
        return Err(BibFsError::NotFound(
            "the volume has no readable USN journal".into(),
        ));
    }

    opts.check_cancelled()?;
    // The tree the MFT describes (live and deleted records) goes out before any sweep.
    em.phase("tree");
    let ctx = TreeContext {
        fs,
        bitmap: bitmap.as_deref(),
        journal: journal.as_ref(),
        logfile: logfile.as_ref(),
        include_live: opts.include_live,
        journal_view,
    };
    let mut sent = SentTracker::new();
    let (entries, cloud_stubs) = build_tree(&ctx, &cat, &[], Select::All, &mut |_, _| true);
    fs.set_cloud_stub_count(cloud_stubs);
    if cloud_stubs > 0 {
        em.warn(format!(
            "detected {cloud_stubs} OneDrive/Cloud Files online-only placeholder stub(s) with no \
             local data extents (cloud placeholders, not deleted or TRIMmed)"
        ));
    }
    for (e, content) in &entries {
        sent.record_sig(e.id, PlaceSig::new(&e.path, e.parent_id, *content));
    }
    send_all(&mut em, entries.into_iter().map(|(e, _)| e).collect(), opts)?;

    if opts.mode != ScanMode::FastOnly && !journal_view {
        em.phase("orphan sweep");
        let mut hunt = RecordHunt::new(fs, &cat, &ctx, &mut em, opts, sent);
        let outcome = match sweep {
            Some(s) => match s.run(&mut hunt) {
                Ok(r) if r.complete => Ok(()),
                Ok(_) => Err(BibFsError::Cancelled),
                Err(e) => Err(e),
            },
            None => hunt.read_device(),
        };
        // A stopped sweep still places what it found (the bytes already swept are not
        // read again when the scan resumes).
        let finished = hunt.flush(true);
        hunt.summary();
        if let Some(e) = hunt.error.take() {
            return Err(e);
        }
        finished?;
        outcome?;
    }
    let found = em.found();
    em.progress("tree", found, found);
    em.flush();
    Ok(())
}

/// Scans an offline Volume Shadow Copy snapshot (`"vss:<snap_idx>"`) through its
/// [`crate::vss::VssOverlayDevice`], tagging each entry so `read_entry_at` on the parent
/// [`NtfsMounted`] reads transparently from the snapshot overlay.
fn scan_vss_snapshot(
    fs: &NtfsMounted,
    snap_idx: usize,
    opts: &ScanOptions,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<()> {
    let snap_fs = fs.open_vss_snapshot(snap_idx)?;
    let snap_opts = ScanOptions {
        mode: ScanMode::FastOnly,
        include_live: opts.include_live,
        history_id: None,
        stop_flag: Arc::clone(&opts.stop_flag),
    };
    scan(
        snap_fs.as_ref(),
        &snap_opts,
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(mut batch) => {
                for entry in &mut batch {
                    if let Value::Object(ref mut map) = entry.fs_meta {
                        map.insert("vss_snapshot".into(), json!(snap_idx));
                        if !entry.extents.is_empty() {
                            let encoded: Vec<Value> = entry
                                .extents
                                .iter()
                                .map(|x| json!([x.logical_offset, x.phys_offset, x.len]))
                                .collect();
                            map.insert("vss_extents".into(), Value::Array(encoded));
                            entry.extents.clear();
                        }
                    }
                }
                emit(ScanEvent::EntriesBatch(batch));
            }
            ScanEvent::HistoryPoints(_) => {
                // Do not re-emit nested history points when scanning inside a snapshot.
            }
            other => emit(other),
        },
        None,
    )
}

/// Reads every MFT record and merges base records with their extensions.
fn catalog_mft(fs: &NtfsMounted, opts: &ScanOptions, em: &mut Emitter<'_>) -> Result<Catalog> {
    let dev = fs.dev.as_ref();
    let rs = fs.mft.record_size as usize;
    let count = fs.mft.record_count();
    let total = fs.mft.size;
    let chunk_records = (MFT_CHUNK_BYTES / rs).max(1) as u64;
    let mut buf = vec![0u8; chunk_records as usize * rs];
    // Base and extension records apart, so bases can be released as they are merged.
    let mut bases: BTreeMap<u64, MftRecord> = BTreeMap::new();
    let mut exts: HashMap<u64, MftRecord> = HashMap::new();
    let mut ext_by_base: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut damaged = 0usize;
    let mut misnumbered = 0usize;
    let mut first = 0u64;
    while first < count {
        opts.check_cancelled()?;
        // Holes in the map hold no records.
        let Some(next) = fs.mft.next_mapped_record(first) else {
            break;
        };
        first = next;
        let n = (count - first).min(chunk_records);
        let Some(chunk) = buf.get_mut(..n as usize * rs) else {
            break;
        };
        if let Err(e) = fs.mft.read_chunk(dev, first, chunk) {
            if let BibFsError::Io(ref io_err) = e {
                if bib_io::device::is_fatal_device_error(io_err) {
                    return Err(e);
                }
            }
            em.warn(format!(
                "MFT records {first}..{}: {e}; reading them one by one",
                first + n
            ));
            for (i, slot) in chunk.chunks_exact_mut(rs).enumerate() {
                opts.check_cancelled()?;
                match fs.mft.read_raw(dev, first + i as u64) {
                    Ok(r) if r.len() == slot.len() => slot.copy_from_slice(&r),
                    Err(BibFsError::Io(io_err))
                        if bib_io::device::is_fatal_device_error(&io_err) =>
                    {
                        return Err(BibFsError::Io(io_err));
                    }
                    _ => slot.fill(0),
                }
            }
        }
        for (i, raw) in chunk.chunks_exact_mut(rs).enumerate() {
            let idx = first + i as u64;
            let magic = raw.get(..4).unwrap_or_default();
            if magic != FILE_MAGIC && magic != b"BAAD" {
                continue; // never used, or wiped
            }
            match MftRecord::parse(raw, ParseOptions::LEAN) {
                Ok(r) => {
                    if r.header.record_number.is_some_and(|n| u64::from(n) != idx) {
                        misnumbered += 1;
                    }
                    if r.header.is_extension() {
                        ext_by_base
                            .entry(ref_record(r.header.base_ref))
                            .or_default()
                            .push(idx);
                        exts.insert(idx, r);
                    } else {
                        bases.insert(idx, r);
                    }
                }
                Err(e) => {
                    damaged += 1;
                    if damaged <= WARN_SAMPLES {
                        em.warn(format!("MFT record {idx} skipped: {e}"));
                    }
                }
            }
        }
        first += n;
        em.progress("mft", first.saturating_mul(rs as u64).min(total), total);
    }
    if damaged > WARN_SAMPLES {
        em.warn(format!("{damaged} damaged MFT records skipped in total"));
    }
    if misnumbered > 0 {
        em.warn(format!(
            "{misnumbered} MFT records carry another slot's record number"
        ));
    }
    let mut files = BTreeMap::new();
    let mut merged = 0usize;
    while let Some((idx, r)) = bases.pop_first() {
        merged += 1;
        if merged.is_multiple_of(4096) {
            opts.check_cancelled()?;
        }
        let known = ext_by_base.get(&idx).map(Vec::as_slice).unwrap_or_default();
        let mut fetch = |n: u64| exts.get(&n).cloned().map(|r| (RecordLoc::Index(n), r));
        let mut read_list = |nr: &crate::record::NonResident| fs.read_small_non_resident(nr);
        files.insert(
            idx,
            merge_file(
                &r,
                idx,
                RecordLoc::Index(idx),
                &mut fetch,
                known,
                &mut read_list,
            ),
        );
    }
    Ok(Catalog { files })
}

/// Record number used for sweep records whose header does not carry one.
const NO_RECORD: u64 = u64::MAX;

/// Content fingerprint of a node, known before its entries are built: its log
/// sequence number, sequence number and flags, and the size and runs of every stream,
/// so an early placeholder is re-sent when a fuller or newer copy of its record turns
/// up.
fn node_content(f: &FileInfo) -> u64 {
    let mut words = vec![u64::from(f.sequence), u64::from(f.flags)];
    for st in &f.streams {
        words.push(st.size);
        words.push(st.runs.len() as u64);
        for r in st.runs.iter().take(64) {
            words.push(
                r.vcn ^ r.clusters.rotate_left(24) ^ r.lcn.map_or(u64::MAX, |l| l.rotate_left(40)),
            );
        }
    }
    content_fingerprint(0, &[], bib_io::bytes::fnv64_words(&words) ^ f.lsn)
}

/// The stable key of a swept base record: its record and sequence numbers (so a newer
/// copy of the same record found elsewhere on the device replaces the entry instead
/// of adding a second one), or its device offset when the header carries no record
/// number (bit 47 tells the two apart).
///
/// Bits 32..47 hold the low 15 bits of the sequence number and bit 31 its top bit, so
/// every sequence number of a record (below 2^31: an MFT of more records would be
/// 2 TiB) gets its own key; two incarnations whose sequence numbers differ only in the
/// top bit used to share one id.
fn sweep_key(f: &FileInfo, phys: u64) -> u64 {
    const BY_OFFSET: u64 = 1 << 47;
    if f.record != NO_RECORD && f.record < 1 << 31 {
        let seq = u64::from(f.sequence);
        ((seq & 0x7FFF) << 32) | ((seq >> 15) << 31) | f.record
    } else {
        BY_OFFSET | ((phys / 512) & (BY_OFFSET - 1))
    }
}

/// Finds `FILE` records outside the mounted MFT in the chunks of a sweep (the engine's
/// fused sweep, or [`RecordHunt::read_device`]) and streams the hierarchies they
/// rebuild in incremental flushes, re-sending orphans whose parent turned up later.
struct RecordHunt<'a, 'e> {
    fs: &'a NtfsMounted,
    cat: &'a Catalog,
    ctx: &'a TreeContext<'a>,
    em: &'a mut Emitter<'e>,
    opts: &'a ScanOptions,
    sent: SentTracker,
    excluded: Vec<(u64, u64)>,
    record_size: usize,
    found: Vec<(u64, MftRecord)>,
    /// Index in `found` of the newest copy of each `(record number, sequence,
    /// extension)`: older copies elsewhere on the device are not kept at all.
    newest: HashMap<(u32, u16, bool), usize>,
    /// Merged base records by device offset, with the extension count they had.
    merged: HashMap<u64, (usize, FileInfo)>,
    policy: FlushPolicy,
    read_errors: usize,
    capped: bool,
    /// First mid-sweep flush failure (other than cancellation), reported at the end.
    error: Option<BibFsError>,
}

impl<'a, 'e> RecordHunt<'a, 'e> {
    fn new(
        fs: &'a NtfsMounted,
        cat: &'a Catalog,
        ctx: &'a TreeContext<'a>,
        em: &'a mut Emitter<'e>,
        opts: &'a ScanOptions,
        sent: SentTracker,
    ) -> Self {
        let rs = fs.boot.mft_record_size as usize;
        let cs = u64::from(fs.boot.cluster_size);
        let mut excluded: Vec<(u64, u64)> = fs
            .mft
            .physical_ranges()
            .into_iter()
            .map(|(o, l)| (o, o.saturating_add(l)))
            .collect();
        if let Some(mirr) = fs.boot.cluster_offset(fs.boot.mftmirr_lcn) {
            excluded.push((mirr, mirr.saturating_add(cs.max(4 * rs as u64))));
        }
        excluded.sort_unstable();
        // Merge overlaps so a binary search finds the one range covering an offset.
        let mut merged_ranges: Vec<(u64, u64)> = Vec::with_capacity(excluded.len());
        for (s0, e0) in excluded {
            match merged_ranges.last_mut() {
                Some(last) if s0 <= last.1 => last.1 = last.1.max(e0),
                _ => merged_ranges.push((s0, e0)),
            }
        }
        Self {
            fs,
            cat,
            ctx,
            em,
            opts,
            sent,
            excluded: merged_ranges,
            record_size: rs,
            found: Vec::new(),
            newest: HashMap::new(),
            merged: HashMap::new(),
            policy: FlushPolicy::new(),
            read_errors: 0,
            capped: false,
            error: None,
        }
    }

    fn is_excluded(&self, o: u64) -> bool {
        let i = self.excluded.partition_point(|&(s, _)| s <= o);
        i > 0 && self.excluded.get(i - 1).is_some_and(|&(_, e)| o < e)
    }

    /// Inspects one chunk at every 512-byte step.
    fn inspect(&mut self, off: u64, chunk: &[u8]) {
        let rs = self.record_size;
        let n = chunk.len();
        let rem = off % SWEEP_STEP as u64;
        let mut i = if rem == 0 {
            0
        } else {
            (SWEEP_STEP as u64 - rem) as usize
        };
        while i + 4 <= n {
            if chunk.get(i..i + 4) == Some(&FILE_MAGIC[..]) && !self.is_excluded(off + i as u64) {
                let phys = off + i as u64;
                let mut rbuf = match chunk.get(i..i + rs) {
                    Some(r) => r.to_vec(),
                    None => {
                        // A record straddling the chunk end: read it whole.
                        let mut r = vec![0u8; rs];
                        if self.fs.dev.read_exact_at(phys, &mut r).is_err() {
                            i += SWEEP_STEP;
                            continue;
                        }
                        r
                    }
                };
                if let Ok(r) = MftRecord::parse(&mut rbuf, ParseOptions::STRICT_LEAN) {
                    self.keep(phys, r);
                }
            }
            i += SWEEP_STEP;
        }
    }

    /// Keeps a swept record unless it is a copy of what the mounted MFT holds or an
    /// older copy of a record already kept (the newest log sequence number wins; the
    /// first one found on a tie), so the record cap counts distinct records.
    fn keep(&mut self, phys: u64, r: MftRecord) {
        let ext = r.header.is_extension();
        let Some(num) = r.header.record_number else {
            self.push_found(phys, r);
            return;
        };
        let seq = r.header.sequence;
        if !ext
            && self
                .cat
                .files
                .get(&u64::from(num))
                .is_some_and(|f| f.sequence == seq && f.in_use() == r.header.in_use())
        {
            return;
        }
        match self.newest.get(&(num, seq, ext)).copied() {
            Some(i) => {
                if let Some(slot) = self.found.get_mut(i) {
                    // Newest copy wins; equal LSNs go to the lowest device offset, so
                    // the choice does not depend on the order chunks arrive in.
                    if (r.header.lsn, std::cmp::Reverse(phys))
                        > (slot.1.header.lsn, std::cmp::Reverse(slot.0))
                    {
                        *slot = (phys, r);
                        self.policy.add(1);
                    }
                }
            }
            None => {
                if self.push_found(phys, r) {
                    self.newest.insert((num, seq, ext), self.found.len() - 1);
                }
            }
        }
    }

    fn push_found(&mut self, phys: u64, r: MftRecord) -> bool {
        if self.found.len() < MAX_SWEEP_RECORDS {
            self.found.push((phys, r));
            self.policy.add(1);
            return true;
        }
        if !self.capped {
            self.capped = true;
            self.em.warn(format!(
                "sweep: {MAX_SWEEP_RECORDS} distinct orphaned FILE records kept; later ones \
                 are skipped"
            ));
        }
        false
    }

    /// The driver's own sweep of the whole device (no fused sweep offered).
    fn read_device(&mut self) -> Result<()> {
        let dev = Arc::clone(&self.fs.dev);
        let end = dev.len();
        let mut buf = vec![0u8; SWEEP_CHUNK_BYTES];
        let mut off = 0u64;
        while off < end {
            self.opts.check_cancelled()?;
            let n = usize::try_from((end - off).min(SWEEP_CHUNK_BYTES as u64)).unwrap_or(0);
            let Some(chunk) = buf.get_mut(..n) else {
                break;
            };
            if let Err(e) = dev.read_exact_at(off, chunk) {
                self.read_errors += 1;
                if self.read_errors <= WARN_SAMPLES {
                    self.em
                        .warn(format!("sweep: {n} bytes at {off} unreadable: {e}"));
                }
                off += n as u64;
                continue;
            }
            self.on_chunk(off, chunk);
            off += n as u64;
            self.em.progress("orphan sweep", off, end);
        }
        Ok(())
    }

    /// Rebuilds the swept hierarchies and sends what is new, better placed or changed.
    /// A mid-sweep flush re-places only the swept records that changed since the last
    /// flush and the records below them (`O(Δ)`); the last flush re-checks the whole
    /// tree, so anything a swept record moved is sent once more.
    fn flush(&mut self, last: bool) -> Result<()> {
        if self.policy.pending() == 0 && !(last && self.policy.flushes() == 0) {
            return Ok(());
        }
        let (infos, changed) = merge_records(self.fs, self.cat, &self.found, &mut self.merged);
        let select = if last {
            Select::All
        } else {
            Select::Swept(&changed)
        };
        let sent = &self.sent;
        let (entries, _) = build_tree(self.ctx, self.cat, &infos, select, &mut |id, sig| {
            !sent.is_current(id, sig)
        });
        for (e, content) in &entries {
            self.sent
                .record_sig(e.id, PlaceSig::new(&e.path, e.parent_id, *content));
        }
        let list = entries.into_iter().map(|(e, _)| e).collect();
        // The last flush places even when the scan was stopped.
        let opts = if last {
            &ScanOptions::default()
        } else {
            self.opts
        };
        let result = send_all(self.em, list, opts);
        self.policy.flushed();
        result
    }

    fn summary(&mut self) {
        if self.read_errors > WARN_SAMPLES {
            self.em.warn(format!(
                "sweep: {} unreadable regions in total",
                self.read_errors
            ));
        }
        let n = self.merged.len();
        if n > 0 {
            self.em.warn(format!(
                "sweep: {n} orphaned FILE records found outside the MFT ({} incremental flushes)",
                self.policy.flushes()
            ));
        }
    }
}

impl SweepObserver for RecordHunt<'_, '_> {
    fn on_chunk(&mut self, offset: u64, data: &[u8]) {
        self.inspect(offset, data);
        if !self.opts.is_cancelled() && self.error.is_none() && self.policy.due(self.found.len()) {
            match self.flush(false) {
                Ok(()) | Err(BibFsError::Cancelled) => {}
                Err(e) => self.error = Some(e),
            }
        }
    }
}

/// Turns swept records into files: drops copies of records the mounted MFT already
/// describes, keeps the newest copy (highest LSN) of each (record number, sequence)
/// and merges base records with their swept extensions. Merged bases are cached in
/// `cache` (by device offset) and redone only when new extensions turned up.
fn merge_records(
    fs: &NtfsMounted,
    cat: &Catalog,
    found: &[(u64, MftRecord)],
    cache: &mut HashMap<u64, (usize, FileInfo)>,
) -> (Vec<FileInfo>, HashSet<u64>) {
    let mut best: HashMap<(u64, u16), usize> = HashMap::new();
    let mut keep = vec![true; found.len()];
    for (i, (phys, r)) in found.iter().enumerate() {
        let Some(num) = r.header.record_number.map(u64::from) else {
            continue;
        };
        let seq = r.header.sequence;
        if !r.header.is_extension()
            && cat
                .files
                .get(&num)
                .is_some_and(|f| f.sequence == seq && f.in_use() == r.header.in_use())
        {
            if let Some(k) = keep.get_mut(i) {
                *k = false;
            }
            continue;
        }
        match best.get(&(num, seq)).copied() {
            Some(j) => {
                // Newest copy wins; equal LSNs go to the lowest device offset.
                let newer = found.get(j).is_none_or(|(o_phys, o)| {
                    (r.header.lsn, std::cmp::Reverse(*phys))
                        > (o.header.lsn, std::cmp::Reverse(*o_phys))
                });
                let drop = if newer { j } else { i };
                if newer {
                    best.insert((num, seq), i);
                }
                if let Some(k) = keep.get_mut(drop) {
                    *k = false;
                }
            }
            None => {
                best.insert((num, seq), i);
            }
        }
    }
    let kept: Vec<usize> = (0..found.len())
        .filter(|&i| keep.get(i).copied().unwrap_or(false))
        .collect();
    let mut exts: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut ext_by_base: HashMap<u64, Vec<u64>> = HashMap::new();
    for &i in &kept {
        let Some((_, r)) = found.get(i) else { continue };
        if let (true, Some(num)) = (r.header.is_extension(), r.header.record_number) {
            exts.entry(u64::from(num)).or_default().push(i);
            ext_by_base
                .entry(ref_record(r.header.base_ref))
                .or_default()
                .push(u64::from(num));
        }
    }
    let mut out = Vec::new();
    let mut changed: HashSet<u64> = HashSet::new();
    let mut live_keys: HashSet<u64> = HashSet::new();
    for &i in &kept {
        let Some((phys, r)) = found.get(i) else {
            continue;
        };
        if r.header.is_extension() {
            continue;
        }
        live_keys.insert(*phys);
        let number = r.header.record_number.map_or(NO_RECORD, u64::from);
        let known = if number == NO_RECORD {
            &[][..]
        } else {
            ext_by_base
                .get(&number)
                .map(Vec::as_slice)
                .unwrap_or_default()
        };
        if let Some((n, info)) = cache.get(phys) {
            if *n == known.len() {
                out.push(info.clone());
                continue;
            }
        }
        let mut fetch = |n: u64| {
            exts.get(&n)?.iter().find_map(|&i| {
                let (p, e) = found.get(i)?;
                (ref_record(e.header.base_ref) == number)
                    .then(|| (RecordLoc::Offset(*p), e.clone()))
            })
        };
        let mut read_list = |nr: &crate::record::NonResident| fs.read_small_non_resident(nr);
        let info = merge_file(
            r,
            number,
            RecordLoc::Offset(*phys),
            &mut fetch,
            known,
            &mut read_list,
        );
        cache.insert(*phys, (known.len(), info.clone()));
        changed.insert(*phys);
        out.push(info);
    }
    cache.retain(|k, _| live_keys.contains(k));
    (out, changed)
}

/// Which nodes [`build_tree`] produces entries for (with the directories needed to
/// place them).
#[derive(Clone, Copy)]
enum Select<'s> {
    /// Everything the options ask for.
    All,
    /// Swept records at these device offsets, and every swept record below them.
    Swept(&'s HashSet<u64>),
}

/// Everything the tree builder needs besides the records.
struct TreeContext<'a> {
    fs: &'a NtfsMounted,
    bitmap: Option<&'a BlockBitmap>,
    journal: Option<&'a Journal>,
    logfile: Option<&'a LogFileAnalysis>,
    include_live: bool,
    journal_view: bool,
}

/// One candidate entry.
struct Node<'a> {
    info: &'a FileInfo,
    id: u64,
    source: EntrySource,
    /// Physical offset of a swept record.
    swept_at: Option<u64>,
}

impl Node<'_> {
    fn deleted(&self) -> bool {
        self.source != EntrySource::Live
    }
}

/// Where a node ended up in the tree.
#[derive(Clone)]
struct Placed {
    name: String,
    path: String,
    parent: Option<usize>,
    depth: u32,
}

fn join(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn has_content(f: &FileInfo) -> bool {
    !f.names.is_empty() || !f.streams.is_empty()
}

/// Builds the entries of the tree the MFT and the swept records describe. `want(id,
/// path, parent id)` selects the nodes whose entries are produced (all of them for a
/// one-shot scan; new or re-placed ones for an incremental flush). Also returns the number
/// of OneDrive/Cloud Files online-only stubs detected.
fn build_tree(
    ctx: &TreeContext<'_>,
    cat: &Catalog,
    sweep: &[FileInfo],
    select: Select<'_>,
    want: &mut dyn FnMut(u64, &PlaceSig) -> bool,
) -> (Vec<(FsEntry, u64)>, usize) {
    // Node 0 is always the root directory.
    let synthetic_root = FileInfo {
        record: rec::ROOT,
        loc: RecordLoc::Index(rec::ROOT),
        sequence: 0,
        flags: flags::IN_USE | flags::DIRECTORY,
        link_count: 0,
        lsn: 0,
        names: Vec::new(),
        si: None,
        streams: Vec::new(),
        reparse: None,
        extensions: Vec::new(),
        problems: vec!["root directory record unreadable".into()],
    };
    let root_info = cat
        .files
        .get(&rec::ROOT)
        .filter(|f| f.is_dir())
        .unwrap_or(&synthetic_root);
    let mut nodes: Vec<Node<'_>> = vec![Node {
        info: root_info,
        id: rec::ROOT,
        source: EntrySource::Live,
        swept_at: None,
    }];
    let mut mft_index: HashMap<u64, usize> = HashMap::new();
    mft_index.insert(rec::ROOT, 0);
    for (&n, f) in &cat.files {
        if n == rec::ROOT || !has_content(f) {
            continue;
        }
        mft_index.insert(n, nodes.len());
        nodes.push(Node {
            info: f,
            id: n & KEY_MASK,
            source: if f.in_use() {
                EntrySource::Live
            } else {
                EntrySource::DeletedFast
            },
            swept_at: None,
        });
    }
    let mut sweep_index: HashMap<u64, Vec<usize>> = HashMap::new();
    for f in sweep {
        let RecordLoc::Offset(phys) = f.loc else {
            continue;
        };
        if f.record == rec::ROOT || !has_content(f) {
            continue; // the old root is today's root
        }
        if f.record != NO_RECORD {
            sweep_index.entry(f.record).or_default().push(nodes.len());
        }
        nodes.push(Node {
            info: f,
            id: SWEEP_FLAG | (sweep_key(f, phys) & KEY_MASK),
            source: EntrySource::DeletedOrphan,
            swept_at: Some(phys),
        });
    }

    // Parents (consulting $LogFile and $UsnJrnl when $FILE_NAME was wiped or lost).
    let parents: Vec<Option<usize>> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if i == 0 {
                return None;
            }
            let parent_ref = if let Some(fname) = n.info.best_name() {
                fname.parent_ref
            } else if let Some(lf) = ctx.logfile.and_then(|l| {
                (n.info.record != NO_RECORD)
                    .then(|| l.best_name_for_record(n.info.record))
                    .flatten()
            }) {
                lf.file_name.parent_ref
            } else {
                let h = ctx.journal.and_then(|j| {
                    (n.info.record != NO_RECORD)
                        .then(|| j.lookup(n.info.record, n.info.sequence, n.info.in_use()))
                        .flatten()
                })?;
                h.last_parent_ref
            };
            let pr = ref_record(parent_ref);
            if pr == n.info.record && n.swept_at.is_none() {
                return None;
            }
            if pr == rec::ROOT {
                return Some(0);
            }
            let dir_ok = |j: usize| {
                nodes.get(j).is_some_and(|p| {
                    p.info.is_dir()
                        && sequence_matches(parent_ref, p.info.sequence, p.info.in_use())
                })
            };
            if n.swept_at.is_some() {
                if let Some(&j) = sweep_index
                    .get(&pr)
                    .and_then(|v| v.iter().find(|&&j| j != i && dir_ok(j)))
                {
                    return Some(j);
                }
            }
            mft_index.get(&pr).copied().filter(|&j| j != i && dir_ok(j))
        })
        .collect();

    // Metadata files and everything below them stay hidden.
    let mut hidden: Vec<Option<bool>> = vec![None; nodes.len()];
    for start in 0..nodes.len() {
        let mut chain = Vec::new();
        let mut cur = Some(start);
        let mut result = false;
        while let Some(c) = cur {
            if let Some(Some(h)) = hidden.get(c) {
                result = *h;
                break;
            }
            let rec_no = nodes.get(c).map_or(0, |n| n.info.record);
            if c != 0 && rec_no < rec::FIRST_USER {
                result = true;
                chain.push(c);
                break;
            }
            if chain.len() > MAX_DEPTH || chain.contains(&c) {
                break;
            }
            chain.push(c);
            cur = parents.get(c).copied().flatten();
        }
        for c in chain {
            if let Some(h) = hidden.get_mut(c) {
                *h = Some(result);
            }
        }
    }
    let hidden: Vec<bool> = hidden.into_iter().map(|h| h.unwrap_or(false)).collect();

    // Selection: what the options ask for, plus the directories needed to place it.
    let in_journal = |n: &Node<'_>| {
        ctx.journal.is_some_and(|j| {
            n.info.record != NO_RECORD
                && j.lookup(n.info.record, n.info.sequence, n.info.in_use())
                    .is_some()
        })
    };
    // Swept nodes at a changed offset or below one (memoized up the parent chain).
    let mut dirty: Vec<Option<bool>> = Vec::new();
    if let Select::Swept(changed) = select {
        dirty = vec![None; nodes.len()];
        for start in 0..nodes.len() {
            let mut chain = Vec::new();
            let mut cur = Some(start);
            let mut result = false;
            while let Some(c) = cur {
                if let Some(Some(d)) = dirty.get(c) {
                    result = *d;
                    break;
                }
                let Some(at) = nodes.get(c).and_then(|n| n.swept_at) else {
                    break; // the MFT's tree is unchanged
                };
                chain.push(c);
                if changed.contains(&at) {
                    result = true;
                    break;
                }
                if chain.len() > MAX_DEPTH {
                    break;
                }
                cur = parents.get(c).copied().flatten();
                if cur.is_some_and(|p| chain.contains(&p)) {
                    break;
                }
            }
            for c in chain {
                if let Some(d) = dirty.get_mut(c) {
                    *d = Some(result);
                }
            }
        }
    }
    let chosen = |i: usize| match select {
        Select::All => true,
        Select::Swept(_) => dirty.get(i).copied().flatten().unwrap_or(false),
    };
    let mut selected = vec![false; nodes.len()];
    let mut included = vec![false; nodes.len()];
    for (i, n) in nodes.iter().enumerate() {
        let wanted =
            chosen(i) && (ctx.include_live || n.deleted()) && (!ctx.journal_view || in_journal(n));
        if i == 0 || hidden.get(i).copied().unwrap_or(true) || !wanted {
            continue;
        }
        if let Some(s) = selected.get_mut(i) {
            *s = true;
        }
        let mut cur = Some(i);
        let mut steps = 0;
        while let Some(c) = cur {
            match included.get_mut(c) {
                Some(inc) if !*inc => *inc = true,
                _ => break,
            }
            steps += 1;
            if steps > MAX_DEPTH {
                break;
            }
            cur = parents.get(c).copied().flatten();
        }
    }
    if ctx.include_live && !ctx.journal_view && matches!(select, Select::All) {
        if let Some(r) = included.get_mut(0) {
            *r = true;
        }
    }

    // Paths.
    let mut placed: Vec<Option<Placed>> = vec![None; nodes.len()];
    let mut live_paths: HashSet<String> = HashSet::new();
    for i in 0..nodes.len() {
        if included.get(i).copied().unwrap_or(false) {
            place(ctx, i, &nodes, &parents, &mut placed, &mut live_paths);
        }
    }

    // Entries, parents first, each with its node's content fingerprint.
    let mut out: Vec<(u32, FsEntry, u64)> = Vec::new();
    let mut cloud_stubs = 0usize;
    for (i, n) in nodes.iter().enumerate() {
        if !included.get(i).copied().unwrap_or(false) {
            continue;
        }
        let Some(Some(p)) = placed.get(i) else {
            continue;
        };
        let parent_id = p.parent.and_then(|j| nodes.get(j)).map(|pn| pn.id);
        let content = node_content(n.info);
        if !want(n.id, &PlaceSig::new(&p.path, parent_id, content)) {
            continue;
        }
        let streams = i != 0 && selected.get(i).copied().unwrap_or(false);
        let (node_entries, is_stub) = make_entries(ctx, n, p, parent_id, i == 0, streams);
        if is_stub {
            cloud_stubs += 1;
        }
        for e in node_entries {
            out.push((p.depth, e, content));
        }
    }
    out.sort_by_key(|(d, e, _)| (*d, e.id));
    (
        out.into_iter().map(|(_, e, c)| (e, c)).collect(),
        cloud_stubs,
    )
}

/// Computes the path of node `start` (and of every unplaced ancestor).
fn place(
    ctx: &TreeContext<'_>,
    start: usize,
    nodes: &[Node<'_>],
    parents: &[Option<usize>],
    placed: &mut [Option<Placed>],
    live_paths: &mut HashSet<String>,
) {
    let mut chain: Vec<usize> = Vec::new();
    let mut on_chain: HashSet<usize> = HashSet::new();
    let mut cur = start;
    let top = loop {
        if placed.get(cur).is_some_and(Option::is_some) {
            break Some(cur);
        }
        if cur == 0 {
            if let Some(slot) = placed.get_mut(0) {
                *slot = Some(Placed {
                    name: String::new(),
                    path: "/".into(),
                    parent: None,
                    depth: 0,
                });
            }
            live_paths.insert("/".into());
            break Some(0);
        }
        if chain.len() >= MAX_DEPTH || !on_chain.insert(cur) {
            break None; // cycle or runaway chain: the topmost node becomes an orphan
        }
        chain.push(cur);
        match parents.get(cur).copied().flatten() {
            Some(p) => cur = p,
            None => break None,
        }
    };
    let mut parent = top;
    for &n in chain.iter().rev() {
        let Some(node) = nodes.get(n) else {
            continue;
        };
        let (ppath, pdepth) = match parent.and_then(|p| placed.get(p)).and_then(Option::as_ref) {
            Some(pp) => (pp.path.clone(), pp.depth),
            None => (ORPHAN_DIR.to_string(), 0),
        };
        let base = node_name(ctx, node);
        let mut name = base.clone();
        let mut path = join(&ppath, &name);
        if !node.deleted() && !live_paths.insert(path.clone()) {
            name = format!("{base}~{}", node.id);
            path = join(&ppath, &name);
            live_paths.insert(path.clone());
        }
        if let Some(slot) = placed.get_mut(n) {
            *slot = Some(Placed {
                name,
                path,
                parent,
                depth: pdepth + 1,
            });
        }
        parent = Some(n);
    }
}

fn node_name(ctx: &TreeContext<'_>, n: &Node<'_>) -> String {
    let fallback = match (n.info.record, n.swept_at) {
        (NO_RECORD, Some(o)) => format!("#@{o:x}"),
        (r, _) => format!("#{r}"),
    };
    if let Some(f) = n.info.best_name() {
        return sanitize_name(&f.name, &fallback);
    }
    if n.info.record != NO_RECORD {
        if let Some(lf) = ctx
            .logfile
            .and_then(|l| l.best_name_for_record(n.info.record))
        {
            return sanitize_name(&lf.file_name.name, &fallback);
        }
        if let Some(h) = ctx
            .journal
            .and_then(|j| j.lookup(n.info.record, n.info.sequence, n.info.in_use()))
        {
            if !h.last_name.is_empty() {
                return sanitize_name(&h.last_name, &fallback);
            }
        }
    }
    fallback
}

fn times_json(created: u64, modified: u64, mft_modified: u64, accessed: u64) -> Value {
    json!({
        "created": created,
        "modified": modified,
        "mft_modified": mft_modified,
        "accessed": accessed,
    })
}

fn fn_json(f: &FileName) -> Value {
    json!({
        "name": f.name,
        "namespace": f.namespace,
        "parent_record": ref_record(f.parent_ref),
        "parent_sequence": ref_sequence(f.parent_ref),
    })
}

/// Content description of a stream: extents for direct reads plus `fs_meta` fields.
fn stream_fields(
    fs: &NtfsMounted,
    s: &Stream,
    meta: &mut Map<String, Value>,
) -> (Vec<bib_fs::ExtentRun>, Vec<bib_fs::ExtentRun>) {
    meta.insert("resident".into(), json!(s.resident));
    meta.insert("allocated_size".into(), json!(s.allocated));
    meta.insert("initialized_size".into(), json!(s.initialized));
    meta.insert("attr_id".into(), json!(s.attr_id));
    match s.data_record {
        RecordLoc::Index(n) => meta.insert("data_record".into(), json!(n)),
        RecordLoc::Offset(o) => meta.insert("data_record_offset".into(), json!(o)),
    };
    if s.sparse() {
        meta.insert("sparse".into(), json!(true));
    }
    if s.encrypted() {
        meta.insert("encrypted".into(), json!(true));
    }
    if let Some(e) = &s.runs_error {
        meta.insert("runs_error".into(), json!(e));
    }
    if s.resident {
        return (Vec::new(), Vec::new());
    }
    let map = fs.stream_map(s);
    if map.invalid_runs > 0 {
        meta.insert("invalid_runs".into(), json!(map.invalid_runs));
    }
    if s.compressed() {
        meta.insert("compressed".into(), json!(true));
        meta.insert("compression_unit".into(), json!(s.compression_unit));
        meta.insert(
            "runs".into(),
            Value::Array(
                s.runs
                    .iter()
                    .map(|r| json!([r.vcn, r.clusters, r.lcn]))
                    .collect(),
            ),
        );
        return (Vec::new(), map.extents);
    }
    if s.encrypted() {
        return (Vec::new(), map.extents);
    }
    (map.extents.clone(), map.extents)
}

/// Recovery health of content at `scored`. `stale_in_use` marks swept records that were
/// still in use: their clusters being allocated may mean they still own them (a broken
/// MFT) rather than reuse (a reformat), so anything short of intact is unknown.
fn health(
    ctx: &TreeContext<'_>,
    deleted: bool,
    stale_in_use: bool,
    scored: &[bib_fs::ExtentRun],
) -> RecoveryHealth {
    if !deleted || scored.iter().all(|e| e.phys_offset.is_none()) {
        return RecoveryHealth::Intact;
    }
    match ctx.bitmap.map(|b| score_extents(b, scored)) {
        Some(RecoveryHealth::Intact) => RecoveryHealth::Intact,
        Some(_) if stale_in_use => RecoveryHealth::Unknown,
        Some(h) => h,
        None => RecoveryHealth::Unknown,
    }
}

fn make_entries(
    ctx: &TreeContext<'_>,
    n: &Node<'_>,
    p: &Placed,
    parent_id: Option<u64>,
    is_root: bool,
    with_streams: bool,
) -> (Vec<FsEntry>, bool) {
    let f = n.info;
    let deleted = n.deleted();
    let stale_in_use = n.swept_at.is_some() && f.in_use();
    let fname = f.best_name();
    let lf_name = (f.record != NO_RECORD)
        .then(|| ctx.logfile.and_then(|l| l.best_name_for_record(f.record)))
        .flatten();
    let si = f.si;
    let (created, modified, accessed) = match (si, fname, lf_name) {
        (Some(s), _, _) => (s.created, s.modified, s.accessed),
        (None, Some(x), _) => (x.created, x.modified, x.accessed),
        (None, None, Some(lf)) => (
            lf.file_name.created,
            lf.file_name.modified,
            lf.file_name.accessed,
        ),
        (None, None, None) => (0, 0, 0),
    };
    let link = f.reparse.as_ref().and_then(|r| {
        matches!(r.tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
            .then(|| r.target.clone())
            .flatten()
    });
    let kind = if f.is_dir() {
        EntryKind::Directory
    } else if link.is_some() {
        EntryKind::Symlink
    } else {
        EntryKind::File
    };
    let mut meta = Map::new();
    meta.insert(
        "mft_record".into(),
        if f.record == NO_RECORD {
            Value::Null
        } else {
            json!(f.record)
        },
    );
    meta.insert("sequence".into(), json!(f.sequence));
    meta.insert("record_flags".into(), json!(f.flags));
    meta.insert("hard_links".into(), json!(f.link_count));
    meta.insert("lsn".into(), json!(f.lsn));
    meta.insert(
        "recovered_from".into(),
        json!(if n.swept_at.is_some() {
            "mft_sweep"
        } else if fname.is_none() && lf_name.is_some() {
            "logfile"
        } else {
            "mft"
        }),
    );
    if let Some(o) = n.swept_at {
        meta.insert("record_offset".into(), json!(o));
    }
    if let Some(s) = si {
        meta.insert("file_attributes".into(), json!(s.file_attributes));
        meta.insert(
            "si_filetimes".into(),
            times_json(s.created, s.modified, s.mft_modified, s.accessed),
        );
    }
    if let Some(x) = fname {
        meta.insert("namespace".into(), json!(x.namespace));
        meta.insert("parent_record".into(), json!(ref_record(x.parent_ref)));
        meta.insert("parent_sequence".into(), json!(ref_sequence(x.parent_ref)));
        meta.insert(
            "fn_filetimes".into(),
            times_json(x.created, x.modified, x.mft_modified, x.accessed),
        );
    }
    let others: Vec<Value> = f
        .names
        .iter()
        .filter(|x| Some(*x) != fname)
        .map(fn_json)
        .collect();
    if !others.is_empty() {
        meta.insert("other_names".into(), Value::Array(others));
    }
    if let Some(r) = &f.reparse {
        meta.insert("reparse_tag".into(), json!(r.tag));
    }
    if let Some(t) = &link {
        meta.insert("link_target".into(), json!(t));
    }
    if !f.extensions.is_empty() {
        meta.insert("extension_records".into(), json!(f.extensions));
    }
    if !f.problems.is_empty() {
        meta.insert("problems".into(), json!(f.problems));
    }
    if let Some(h) = ctx.journal.and_then(|j| {
        (f.record != NO_RECORD)
            .then(|| j.lookup(f.record, f.sequence, f.in_use()))
            .flatten()
    }) {
        meta.insert("usn".into(), h.to_json());
    }
    if let Some(lf) = lf_name {
        meta.insert("logfile".into(), lf.to_json());
    }

    // OneDrive / Cloud Files online-only reparse stub detection.
    let file_attrs = si.map_or(0, |s| s.file_attributes) | fname.map_or(0, |x| x.flags);
    let has_local_data = f.default_stream().is_some_and(|s| {
        if s.resident {
            s.size > 0
        } else {
            s.runs.iter().any(|r| r.lcn.is_some())
        }
    });
    let cloud_stub =
        !f.is_dir() && is_cloud_only_stub(f.reparse.as_ref(), file_attrs, has_local_data);
    if cloud_stub {
        meta.insert("cloud_stub".into(), json!(true));
        if let Some(prov) = f.reparse.as_ref().and_then(|r| cloud_provider_name(r.tag)) {
            meta.insert("cloud_provider".into(), json!(prov));
        }
    }

    let base_meta = meta.clone();

    // WOF (CompactOS / System-Compressed) detection: IO_REPARSE_TAG_WOF + WofCompressedData ADS.
    let wof_info = f.reparse.as_ref().and_then(|r| r.wof);
    let wof_stream = wof_info.and_then(|_| {
        f.streams
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(WOF_STREAM_NAME))
    });

    let (size, extents, scored) = match (kind, f.default_stream(), wof_info, wof_stream) {
        (EntryKind::File, Some(def_s), Some(wi), Some(ws)) => {
            meta.insert("stream".into(), Value::Null);
            meta.insert("wof_compressed".into(), json!(true));
            meta.insert("wof_algorithm".into(), json!(wi.algorithm.as_str()));
            let mut wof_obj = Map::new();
            wof_obj.insert("algorithm".into(), json!(wi.algorithm as u32));
            wof_obj.insert("stream_size".into(), json!(ws.size));
            wof_obj.insert("initialized_size".into(), json!(ws.initialized));
            wof_obj.insert("resident".into(), json!(ws.resident));
            wof_obj.insert("attr_id".into(), json!(ws.attr_id));
            match ws.data_record {
                RecordLoc::Index(num) => wof_obj.insert("data_record".into(), json!(num)),
                RecordLoc::Offset(o) => wof_obj.insert("data_record_offset".into(), json!(o)),
            };
            let scored = if ws.resident {
                Vec::new()
            } else {
                wof_obj.insert(
                    "runs".into(),
                    Value::Array(
                        ws.runs
                            .iter()
                            .map(|r| json!([r.vcn, r.clusters, r.lcn]))
                            .collect(),
                    ),
                );
                ctx.fs.stream_map(ws).extents
            };
            meta.insert("wof".into(), Value::Object(wof_obj));
            (def_s.size, Vec::new(), scored)
        }
        (EntryKind::File, Some(s), _, _) => {
            meta.insert("stream".into(), Value::Null);
            let (ext, scored) = stream_fields(ctx.fs, s, &mut meta);
            (s.size, ext, scored)
        }
        (EntryKind::Symlink, _, _, _) => (
            link.as_ref().map_or(0, |t| t.len() as u64),
            Vec::new(),
            Vec::new(),
        ),
        _ => (0, Vec::new(), Vec::new()),
    };
    let ms = filetime_ms;
    let main = FsEntry {
        id: n.id,
        parent_id,
        name: p.name.clone(),
        path: p.path.clone(),
        kind,
        size,
        created: ms(created),
        modified: ms(modified),
        accessed: ms(accessed),
        deleted,
        source: n.source,
        health: health(ctx, deleted, stale_in_use, &scored),
        extents,
        fs_meta: Value::Object(meta),
    };
    let mut out = vec![main];
    if !with_streams || is_root {
        return (out, cloud_stub);
    }
    // Alternate data streams sit next to their file as `name:stream`.
    let dir_path = match p.path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => p.path.get(..i).unwrap_or("/").to_string(),
        None => "/".to_string(),
    };
    for (k, s) in f
        .streams
        .iter()
        .filter(|s| !s.name.is_empty())
        .take(MAX_STREAM_ENTRIES as usize)
        .enumerate()
    {
        let mut m = base_meta.clone();
        m.insert("stream".into(), json!(s.name));
        let (ext, scored) = stream_fields(ctx.fs, s, &mut m);
        let name = format!("{}:{}", p.name, sanitize_name(&s.name, "_"));
        out.push(FsEntry {
            id: n.id | ((k as u64 + 1) << STREAM_SHIFT),
            parent_id,
            path: join(&dir_path, &name),
            name,
            kind: EntryKind::File,
            size: s.size,
            created: ms(created),
            modified: ms(modified),
            accessed: ms(accessed),
            deleted,
            source: n.source,
            health: health(ctx, deleted, stale_in_use, &scored),
            extents: ext,
            fs_meta: Value::Object(m),
        });
    }
    (out, cloud_stub)
}
