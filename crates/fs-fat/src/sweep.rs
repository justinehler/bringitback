//! The deep metadata sweep: scans free clusters for orphaned directory clusters (FAT
//! `.`/`..` pairs and directory fragments, exFAT checksummed entry sets) and for lost
//! boot sectors of earlier formats, then rebuilds the orphaned trees under `/$Orphans`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::stream::{Emitter, FlushPolicy, PlaceSig, SentTracker};
use bib_fs::{BibFsError, BlockSweep, FilesystemKind, FsEntry, ScanOptions, SweepObserver};
use serde_json::json;

use crate::bpb::parse_fat_boot;
use crate::exfat_boot::parse_exfat_boot_sector;
use crate::exfat_dir;
use crate::fat_dir;
use crate::geometry::{Geometry, RootLocation};
use crate::le::read_lenient;
use crate::scan::{DirLoc, Walker};

/// Bytes read per sweep step.
const CHUNK: u64 = 1 << 20;
/// Most dot candidates used for geometry inference.
const MAX_INFER: usize = 4096;
/// Neighbours compared per candidate during inference.
const INFER_WINDOW: usize = 32;
/// Most lost boot sectors kept.
const MAX_VBRS: usize = 64;

/// A subdirectory start found in free space.
#[derive(Debug, Clone, Copy)]
struct DotCandidate {
    offset: u64,
    self_cluster: u32,
    parent_cluster: u32,
}

/// A boot sector found outside its expected place.
#[derive(Debug, Clone)]
struct LostVbr {
    offset: u64,
    geometry: Geometry,
}

/// Results of reading free space.
#[derive(Debug, Default)]
struct Found {
    dots: Vec<DotCandidate>,
    fragments: Vec<u32>,
    exfat: BTreeMap<u32, Vec<u32>>,
    vbrs: Vec<LostVbr>,
}

fn same_layout(a: &Geometry, b: &Geometry) -> bool {
    a.data_offset == b.data_offset && a.cluster_size == b.cluster_size
}

fn check_vbr(sector: &[u8], offset: u64, active: &Geometry, found: &mut Found) {
    if found.vbrs.len() >= MAX_VBRS
        || crate::le::u8_at(sector, 510) != 0x55
        || crate::le::u8_at(sector, 511) != 0xAA
    {
        return;
    }
    let mut geos = Vec::new();
    if let Some(b) = parse_fat_boot(sector, offset) {
        if b.geometry.kind == FilesystemKind::Fat32 {
            // It may be the backup copy at sector 6 of a volume starting earlier.
            let back = 6 * u64::from(b.geometry.bytes_per_sector);
            if let Some(base) = offset.checked_sub(back) {
                if let Some(b2) = parse_fat_boot(sector, base) {
                    geos.push(b2.geometry);
                }
            }
        }
        geos.push(b.geometry);
    } else if let Some(b) = parse_exfat_boot_sector(sector, offset) {
        geos.push(b.geometry);
    }
    // The active volume's own (backup) boot sector.
    if geos.iter().any(|g| same_layout(g, active)) {
        return;
    }
    for g in geos {
        {
            found.vbrs.push(LostVbr {
                offset,
                geometry: g,
            });
        }
    }
}

/// Runs of free, unvisited clusters of the active geometry.
fn free_runs(w: &Walker<'_>) -> Vec<(u32, u32)> {
    let geo = w.vol.geometry();
    let alloc = w.vol.allocation();
    let mut runs = Vec::new();
    let mut start: Option<u32> = None;
    let max = geo.max_cluster();
    for c in 2..=max.saturating_add(1) {
        let free = c <= max
            && alloc.is_none_or(|b| !b.is_allocated(u64::from(c - 2)))
            && geo.cluster_offset(c).is_some_and(|o| !w.seen.contains(&o));
        match (free, start) {
            (true, None) => start = Some(c),
            (false, Some(s)) => {
                runs.push((s, c - s));
                start = None;
            }
            _ => {}
        }
    }
    runs
}

/// Device offset of cluster `c` in `geo`, honouring FAT12/16's 16-bit cluster fields.
fn dot_offset(geo: &Geometry, c: u32) -> Option<u64> {
    let c = if geo.uses_high_cluster() {
        c
    } else {
        c & 0xFFFF
    };
    geo.cluster_offset(c)
}

/// Infers a cluster geometry from `.` self-references of unmatched candidates.
fn infer_geometry(cands: &[DotCandidate], dev_len: u64, kind: FilesystemKind) -> Option<Geometry> {
    let mut votes: HashMap<(u64, u64), usize> = HashMap::new();
    let list = cands.get(..cands.len().min(MAX_INFER)).unwrap_or_default();
    for (i, a) in list.iter().enumerate() {
        for b in list.iter().skip(i + 1).take(INFER_WINDOW) {
            if a.self_cluster == b.self_cluster {
                continue;
            }
            let d_off = i128::from(b.offset) - i128::from(a.offset);
            let d_c = i128::from(b.self_cluster) - i128::from(a.self_cluster);
            if d_c == 0 || d_off % d_c != 0 {
                continue;
            }
            let cs = d_off / d_c;
            if !(512..=(1 << 25)).contains(&cs) || (cs & (cs - 1)) != 0 {
                continue;
            }
            let data = i128::from(a.offset) - (i128::from(a.self_cluster) - 2) * cs;
            if data < 0 {
                continue;
            }
            let (Ok(cs), Ok(data)) = (u64::try_from(cs), u64::try_from(data)) else {
                continue;
            };
            *votes.entry((cs, data)).or_default() += 1;
        }
    }
    let ((cs, data), _) = votes
        .into_iter()
        .max_by_key(|&((cs, data), n)| (n, std::cmp::Reverse(data), cs))?;
    let cluster_size = u32::try_from(cs).ok()?;
    let count = u32::try_from(dev_len.saturating_sub(data) / cs).unwrap_or(u32::MAX);
    let kind = if kind == FilesystemKind::ExFat {
        FilesystemKind::Fat32
    } else {
        kind
    };
    Some(Geometry {
        kind,
        base: data,
        bytes_per_sector: 512,
        cluster_size,
        fat_offset: 0,
        fat_size: 0,
        num_fats: 0,
        data_offset: data,
        cluster_count: count,
        declared_cluster_count: count,
        root: RootLocation::Cluster(2),
        total_bytes: dev_len,
    })
}

/// Picks the geometry for a directory fragment at device `offset`: the one under which
/// most of its subdirectory entries point at clusters starting with a matching `.`
/// entry (the active geometry when none do). Returns the geometry index and the
/// fragment's cluster number in it.
fn fragment_geometry(w: &Walker<'_>, offset: u64) -> Option<(usize, u32, usize)> {
    let active = w.vol.geometry();
    let (buf, _) = read_lenient(
        w.vol.device().as_ref(),
        offset,
        active.cluster_size as usize,
    )
    .ok()?;
    let mut best: Option<(usize, u32, usize)> = None;
    for (gi, g) in w.geos.iter().enumerate() {
        if g.is_exfat() {
            continue;
        }
        let Some(gc) = g
            .cluster_at(offset)
            .filter(|&c| g.cluster_offset(c) == Some(offset))
        else {
            continue;
        };
        let opts = w.vol.fat_parse_options(g, true);
        let parsed = fat_dir::parse_dir(&buf, &opts);
        let hits = parsed
            .entries
            .iter()
            .filter(|e| e.is_dir() && !e.is_dot())
            .filter(|e| {
                g.cluster_offset(e.first_cluster).is_some_and(|o| {
                    read_lenient(w.vol.device().as_ref(), o, 64)
                        .ok()
                        .and_then(|(b, _)| fat_dir::dot_pair(&b, g.uses_high_cluster()))
                        .is_some_and(|d| d.self_cluster == e.first_cluster)
                })
            })
            .count();
        if best.is_none_or(|(_, _, h)| hits > h) {
            best = Some((gi, gc, hits));
        }
    }
    best
}

/// Walks one directory fragment `(offset, geometry, cluster, hits)`.
fn walk_fragment(w: &mut Walker<'_>, f: (u64, usize, u32, usize)) -> Result<(), BibFsError> {
    let (off, g, gc, _) = f;
    if w.seen.contains(&off) {
        return Ok(());
    }
    let label = w.geo_labels.get(g).cloned().unwrap_or_default();
    let name = if g == 0 {
        format!("Fragment_{gc}")
    } else {
        format!("Fragment_{gc}@{off:x}")
    };
    w.walk_orphan(
        &name,
        off,
        DirLoc::FatRecovered { first: gc },
        g,
        true,
        json!({
            "orphan": true,
            "fragment": true,
            "first_cluster": gc,
            "offset": off,
            "geometry": label,
        }),
    )
}

/// Incremental emission of the walker's entries: what is new since the last call,
/// with the live ancestors deleted entries need (when live entries are not wanted),
/// then entries whose placement or content changed since they were sent (adopted
/// orphan subtrees).
#[derive(Debug, Default)]
pub(crate) struct Stream {
    next: usize,
    sent: SentTracker,
    index: HashMap<u64, usize>,
    indexed: usize,
    include_live: bool,
}

impl Stream {
    pub(crate) fn new(include_live: bool) -> Self {
        Self {
            include_live,
            ..Self::default()
        }
    }

    /// Records entries sent by the caller.
    pub(crate) fn mark_emitted(&mut self, entries: &[FsEntry]) {
        self.sent.record_all(entries);
    }

    /// Entries to send now.
    pub(crate) fn take(&mut self, w: &mut Walker<'_>) -> Vec<FsEntry> {
        let len = w.entries.len();
        for i in self.indexed..len {
            if let Some(e) = w.entries.get(i) {
                self.index.insert(e.id, i);
            }
        }
        self.indexed = len;
        let mut out = Vec::new();
        let mut round: HashSet<u64> = HashSet::new();
        for i in self.next..len {
            let Some(e) = w.entries.get(i) else { break };
            if !e.deleted || self.sent.contains(e.id) {
                continue;
            }
            if !self.include_live {
                let mut chain = Vec::new();
                let mut cur = e.parent_id;
                let mut guard = 0;
                while let Some(p) = cur {
                    guard += 1;
                    if guard > 4096 || self.sent.contains(p) {
                        break;
                    }
                    let Some(pe) = self.index.get(&p).and_then(|&x| w.entries.get(x)) else {
                        break;
                    };
                    if pe.deleted {
                        break;
                    }
                    chain.push(pe.clone());
                    cur = pe.parent_id;
                }
                for a in chain.into_iter().rev() {
                    if !self.sent.contains(a.id) {
                        self.sent.record(&a);
                        round.insert(a.id);
                        out.push(a);
                    }
                }
            }
            self.sent.record(e);
            round.insert(e.id);
            out.push(e.clone());
        }
        self.next = len;
        // Changed entries already sent: re-sent only when their place or content moved
        // on (never back from the tree to the orphan folder).
        for i in std::mem::take(&mut w.dirty) {
            let Some(e) = w.entries.get(i) else { continue };
            if !round.insert(e.id) || !self.sent.contains(e.id) {
                continue;
            }
            let sig = PlaceSig::of_entry(e);
            if !self.sent.is_current(e.id, &sig) {
                self.sent.record_sig(e.id, sig);
                out.push(e.clone());
            }
        }
        out
    }
}

/// Sends `list` in batches without checking the stop flag (a stopped sweep still
/// places what it found).
pub(crate) fn send(em: &mut Emitter<'_>, list: Vec<FsEntry>) {
    // Uncancellable options never fail.
    let _ = em.extend(list, &ScanOptions::default());
    em.flush();
}

/// What the sweep found and has not walked yet.
#[derive(Debug, Default)]
struct Pending {
    found: Found,
    /// Dot candidates not walked yet (waiting for their parent or a geometry).
    waiting: Vec<DotCandidate>,
    /// exFAT entry-set clusters seen so far (with their subdirectory clusters).
    exfat_all: BTreeMap<u32, Vec<u32>>,
    /// Lost boot sectors reported so far.
    vbrs_done: usize,
}

struct FatSweepObserver<'a, 'w, 'e> {
    w: &'a mut Walker<'w>,
    em: &'a mut Emitter<'e>,
    stream: &'a mut Stream,
    geo: Geometry,
    fat_opts: fat_dir::ParseOptions,
    ex_opts: exfat_dir::ParseOptions,
    bps: u64,
    first_reserved: u64,
    fat_limit: u64,
    pending: Pending,
    /// Directory clusters found, and when to walk them.
    policy: FlushPolicy,
    /// Directory clusters found so far.
    units: usize,
    /// End of the last chunk seen.
    swept: u64,
    /// First mid-sweep flush failure (other than cancellation), reported at the end.
    error: Option<BibFsError>,
    /// Pending partial cluster straddling the previous chunk's end when `data_offset`
    /// is not aligned to `cluster_size`.
    carry: Option<(u32, u64, Vec<u8>)>,
}

impl<'a, 'w, 'e> FatSweepObserver<'a, 'w, 'e> {
    fn new(w: &'a mut Walker<'w>, em: &'a mut Emitter<'e>, stream: &'a mut Stream) -> Self {
        let geo = w.vol.geometry().clone();
        let bps = u64::from(geo.bytes_per_sector).max(512);
        let first_reserved = if geo.is_exfat() { 24 * bps } else { bps };
        let fat_limit = geo.fat_offset.min(64 << 20);
        let fat_opts = w.vol.fat_parse_options(&geo, true);
        let ex_opts = exfat_dir::ParseOptions {
            max_cluster: geo.max_cluster(),
            include_deleted: true,
            strict: true,
        };
        Self {
            w,
            em,
            stream,
            geo,
            fat_opts,
            ex_opts,
            bps,
            first_reserved,
            fat_limit,
            pending: Pending::default(),
            policy: FlushPolicy::new(),
            units: 0,
            swept: 0,
            error: None,
            carry: None,
        }
    }

    fn is_free_unvisited(&self, cluster: u32, phys: u64) -> bool {
        cluster >= 2
            && cluster <= self.geo.max_cluster()
            && self
                .w
                .vol
                .allocation()
                .is_none_or(|b| !b.is_allocated(u64::from(cluster - 2)))
            && !self.w.seen.contains(&phys)
    }

    fn inspect_free_cluster(&mut self, cluster: u32, phys: u64, cl: &[u8]) {
        let found = &mut self.pending.found;
        for (k, sector) in cl.chunks(self.bps as usize).enumerate() {
            let so = phys + k as u64 * self.bps;
            if sector.len() < 512 {
                break;
            }
            check_vbr(sector, so, &self.geo, found);
            if let Some(dp) = fat_dir::dot_pair(sector, true) {
                found.dots.push(DotCandidate {
                    offset: so,
                    self_cluster: dp.self_cluster,
                    parent_cluster: dp.parent_cluster,
                });
                self.units += 1;
                self.policy.add(1);
            }
        }
        if self.geo.is_exfat() {
            let p = exfat_dir::parse_dir(cl, &self.ex_opts, self.w.vol.upcase());
            if !p.sets.is_empty() {
                let kids = p
                    .sets
                    .iter()
                    .filter(|s| s.is_dir())
                    .map(|s| s.first_cluster)
                    .collect();
                found.exfat.insert(cluster, kids);
                self.units += 1;
                self.policy.add(1);
            }
        } else if fat_dir::dot_pair(cl, self.geo.uses_high_cluster()).is_none() {
            let (valid, invalid, _) = fat_dir::directory_likeness(cl, &self.fat_opts);
            if valid >= 2 && invalid == 0 {
                found.fragments.push(cluster);
            }
        }
    }

    /// `true` when a flush is due (any lost boot sector flushes at once).
    fn due(&self) -> bool {
        self.pending.found.vbrs.len() > self.pending.vbrs_done || self.policy.due(self.units)
    }

    /// Walks what is ready and sends the new entries. A mid-sweep failure is kept and
    /// stops further mid-sweep flushes; the last flush always places what was found
    /// and then reports the first failure.
    fn flush(&mut self, last: bool) -> Result<(), BibFsError> {
        let swept = if last { u64::MAX } else { self.swept };
        // The last flush places everything found even when the scan was stopped (the
        // bytes already swept are not read again when it resumes).
        self.w.ignore_stop = last;
        let r = rebuild(self.w, &mut self.pending, self.em, swept, last);
        self.w.ignore_stop = false;
        let r = match r {
            Err(e) if !last => {
                if !matches!(e, BibFsError::Cancelled) {
                    self.error.get_or_insert(e);
                }
                return Ok(());
            }
            r => r,
        };
        self.w.finalize();
        for w in std::mem::take(&mut self.w.warnings) {
            self.em.warn(w);
        }
        let list = self.stream.take(self.w);
        send(self.em, list);
        self.policy.flushed();
        match self.error.take() {
            Some(e) if last => Err(e),
            Some(e) => {
                self.error = Some(e);
                Ok(())
            }
            None if last => r,
            None => Ok(()),
        }
    }

    /// Reports sweep progress (own read loop only).
    fn progress(&mut self, done: u64, total: u64) {
        self.em.progress("orphan sweep", done, total);
    }
}

impl SweepObserver for FatSweepObserver<'_, '_, '_> {
    fn on_chunk(&mut self, phys_offset: u64, data: &[u8]) {
        self.observe(phys_offset, data);
        self.swept = self
            .swept
            .max(phys_offset.saturating_add(data.len() as u64));
        if !self.w.opts.is_cancelled() && self.error.is_none() && self.due() {
            // Mid-sweep failures are kept in `self.error`.
            let _ = self.flush(false);
        }
    }
}

impl FatSweepObserver<'_, '_, '_> {
    fn observe(&mut self, phys_offset: u64, data: &[u8]) {
        let chunk_start = phys_offset;
        let chunk_end = phys_offset.saturating_add(data.len() as u64);
        let cs = u64::from(self.geo.cluster_size);
        if cs == 0 || data.is_empty() {
            return;
        }

        // Complete any boundary-straddling cluster from the immediately preceding chunk.
        if let Some((c, c_phys, mut buf)) = self.carry.take() {
            let expected = c_phys + buf.len() as u64;
            if expected == chunk_start {
                let need = (cs as usize).saturating_sub(buf.len());
                let take = need.min(data.len());
                if let Some(head) = data.get(..take) {
                    buf.extend_from_slice(head);
                }
                if buf.len() == cs as usize {
                    self.inspect_free_cluster(c, c_phys, &buf);
                } else {
                    self.carry = Some((c, c_phys, buf));
                }
            }
        }

        // Reserved sectors (FAT) / sectors after boot regions (exFAT) for lost VBRs.
        if chunk_start < self.fat_limit && chunk_end > self.first_reserved {
            let mut off = chunk_start.max(self.first_reserved);
            let rem = off % self.bps;
            if rem != 0 {
                off = off.saturating_add(self.bps - rem);
            }
            let hi = chunk_end.min(self.fat_limit);
            while off + 512 <= hi {
                let rel = (off - chunk_start) as usize;
                if let Some(sec) = data.get(rel..rel + 512) {
                    check_vbr(sec, off, &self.geo, &mut self.pending.found);
                }
                off = off.saturating_add(self.bps);
            }
        }

        // Free, unvisited data-area clusters overlapping this chunk.
        if chunk_end <= self.geo.data_offset {
            return;
        }
        let lo = chunk_start.max(self.geo.data_offset);
        let first_idx = (lo - self.geo.data_offset).div_ceil(cs);
        let max_c = self.geo.max_cluster();
        let mut c = match u32::try_from(first_idx).ok().and_then(|x| x.checked_add(2)) {
            Some(v) => v,
            None => return,
        };
        while c <= max_c {
            let Some(c_phys) = self.geo.cluster_offset(c) else {
                break;
            };
            if c_phys >= chunk_end {
                break;
            }
            let rel = (c_phys - chunk_start) as usize;
            let avail = data.len().saturating_sub(rel);
            if self.is_free_unvisited(c, c_phys) {
                if avail >= cs as usize {
                    if let Some(cl) = data.get(rel..rel + cs as usize) {
                        self.inspect_free_cluster(c, c_phys, cl);
                    }
                } else if let Some(tail) = data.get(rel..) {
                    self.carry = Some((c, c_phys, tail.to_vec()));
                }
            }
            c += 1;
        }
    }
}

/// Reads the reserved sectors and the free clusters itself, feeding the observer
/// (used when the engine offers no fused sweep).
fn read_free_space(o: &mut FatSweepObserver<'_, '_, '_>) -> Result<(), BibFsError> {
    let geo = o.geo.clone();
    let dev = Arc::clone(o.w.vol.device());
    let cs = u64::from(geo.cluster_size);
    // Reserved sectors (FAT) / sectors after the boot regions (exFAT).
    if o.fat_limit > o.first_reserved {
        let len = usize::try_from(o.fat_limit - o.first_reserved).unwrap_or(0);
        if let Ok((buf, got)) = read_lenient(dev.as_ref(), o.first_reserved, len) {
            o.observe(o.first_reserved, buf.get(..got).unwrap_or_default());
        }
    }
    let runs = free_runs(o.w);
    let total: u64 = runs.iter().map(|r| u64::from(r.1) * cs).sum();
    let mut done = 0u64;
    let per_chunk = u32::try_from((CHUNK / cs).max(1)).unwrap_or(1);
    let mut last_progress = 0u64;
    for (start, count) in runs {
        let mut c = start;
        let end = start + count;
        while c < end {
            o.w.opts.check_cancelled()?;
            let n = per_chunk.min(end - c);
            let Some(phys) = geo.cluster_offset(c) else {
                break;
            };
            let len = usize::try_from(u64::from(n) * cs).unwrap_or(0);
            match read_lenient(dev.as_ref(), phys, len) {
                Ok((buf, got)) => {
                    let buf = buf.get(..got).unwrap_or_default();
                    o.on_chunk(phys, buf);
                }
                Err(e) => o.em.warn(format!(
                    "orphan sweep: unreadable clusters {c}..{}: {e}",
                    c + n
                )),
            }
            done += u64::from(n) * cs;
            c += n;
            if done - last_progress >= 64 << 20 || done == total {
                last_progress = done;
                o.progress(done, total);
            }
        }
    }
    Ok(())
}

/// Runs the sweep itself, walking orphaned directories and streaming them as they are
/// found.
pub(crate) fn run(
    w: &mut Walker<'_>,
    em: &mut Emitter<'_>,
    stream: &mut Stream,
) -> Result<(), BibFsError> {
    let mut o = FatSweepObserver::new(w, em, stream);
    let r = read_free_space(&mut o);
    let placed = o.flush(true);
    r.and(placed)
}

/// Runs the engine's fused sweep shared with the carver, walking and streaming
/// orphaned directories mid-sweep. Returns `Ok(true)` if the sweep was cancelled
/// before reaching the end.
pub(crate) fn run_with_sweep(
    w: &mut Walker<'_>,
    em: &mut Emitter<'_>,
    sweep: &mut dyn BlockSweep,
    stream: &mut Stream,
) -> Result<bool, BibFsError> {
    let mut o = FatSweepObserver::new(w, em, stream);
    let report = sweep.run(&mut o);
    o.flush(true)?;
    Ok(!report?.complete)
}

/// Walks what is ready of the pending finds. Dot candidates wait until their parent
/// cluster can no longer turn up later in the sweep (`swept` is past it, or it is not
/// free), so subtrees stay attached; fragments and unmatched candidates wait for the
/// end (`last`). Folders walked before their parent are adopted by it later.
fn rebuild(
    w: &mut Walker<'_>,
    p: &mut Pending,
    em: &mut Emitter<'_>,
    swept: u64,
    last: bool,
) -> Result<(), BibFsError> {
    let active = w.vol.geometry().clone();
    let dev_len = w.vol.device().len();
    let found = std::mem::take(&mut p.found);

    for v in found.vbrs.iter().skip(p.vbrs_done) {
        em.warn(format!(
            "lost {} boot sector at byte {} (volume start {}, {} byte clusters)",
            v.geometry.kind, v.offset, v.geometry.base, v.geometry.cluster_size
        ));
        if !v.geometry.is_exfat() && !w.geos.iter().any(|g| same_layout(g, &v.geometry)) {
            let mut g = v.geometry.clone();
            g.clamp_to_device(dev_len);
            w.geos.push(g);
            w.geo_labels.push(format!("lost_boot_sector@{}", v.offset));
        }
    }
    p.vbrs_done = found.vbrs.len();
    p.found.vbrs = found.vbrs;

    // ---- FAT `.`/`..` candidates: match each to a geometry.
    let mut matched: Vec<(DotCandidate, usize)> = Vec::new();
    let mut unmatched: Vec<DotCandidate> = Vec::new();
    let match_geo = |w: &Walker<'_>, d: &DotCandidate| {
        w.geos.iter().enumerate().position(|(i, g)| {
            !(i == 0 && active.is_exfat())
                && !g.is_exfat()
                && dot_offset(g, d.self_cluster) == Some(d.offset)
        })
    };
    let mut all = std::mem::take(&mut p.waiting);
    all.extend(found.dots);
    for d in all {
        match match_geo(w, &d) {
            Some(g) => matched.push((d, g)),
            None => unmatched.push(d),
        }
    }
    for _ in 0..4 {
        if unmatched.len() < 2 {
            break;
        }
        let Some(g) = infer_geometry(&unmatched, dev_len, active.kind) else {
            break;
        };
        em.warn(format!(
            "inferred an earlier FAT layout from orphaned directories: {} byte clusters, data area at byte {}",
            g.cluster_size, g.data_offset
        ));
        w.geos.push(g);
        w.geo_labels.push("inferred".into());
        let before = unmatched.len();
        let mut rest = Vec::new();
        for d in unmatched {
            match match_geo(w, &d) {
                Some(g) => matched.push((d, g)),
                None => rest.push(d),
            }
        }
        unmatched = rest;
        if unmatched.len() == before {
            break;
        }
    }

    let mut fragments = std::mem::take(&mut p.found.fragments);
    fragments.extend(found.fragments);
    let frags: Vec<(u64, usize, u32, usize)> = if !last || active.is_exfat() {
        Vec::new()
    } else {
        fragments
            .iter()
            .filter_map(|&c| active.cluster_offset(c))
            .filter_map(|off| fragment_geometry(w, off).map(|(g, gc, h)| (off, g, gc, h)))
            .collect()
    };
    if !last {
        p.found.fragments = fragments;
    }
    // Directory clusters without `.`/`..` whose subdirectories validate (typically an
    // earlier format's root directory) go first, so their subtrees stay attached.
    for f in frags.iter().filter(|f| f.3 > 0) {
        walk_fragment(w, *f)?;
    }

    // Roots first: candidates whose parent is not itself a candidate.
    let keys: HashSet<(usize, u32)> = matched.iter().map(|(d, g)| (*g, d.self_cluster)).collect();
    matched.sort_by_key(|(d, g)| {
        let has_parent =
            d.parent_cluster != d.self_cluster && keys.contains(&(*g, d.parent_cluster));
        (has_parent, d.offset)
    });
    for (d, g) in matched {
        if w.seen.contains(&d.offset) {
            continue;
        }
        if !last && !parent_settled(w, &d, g, swept, &keys) {
            p.waiting.push(d);
            continue;
        }
        let label = w.geo_labels.get(g).cloned().unwrap_or_default();
        let name = if g == 0 {
            format!("Folder_{}", d.self_cluster)
        } else {
            format!("Folder_{}@{:x}", d.self_cluster, d.offset)
        };
        w.walk_orphan(
            &name,
            d.offset,
            DirLoc::FatRecovered {
                first: d.self_cluster,
            },
            g,
            true,
            json!({
                "orphan": true,
                "first_cluster": d.self_cluster,
                "parent_cluster": d.parent_cluster,
                "offset": d.offset,
                "geometry": label,
            }),
        )?;
    }
    if !last {
        p.waiting.extend(unmatched);
    } else {
        // Directory starts with no usable geometry: list their first cluster only.
        for d in &unmatched {
            if w.seen.contains(&d.offset) {
                continue;
            }
            w.walk_orphan(
                &format!("Folder@{:x}", d.offset),
                d.offset,
                DirLoc::Raw {
                    offset: d.offset,
                    len: active.cluster_size.max(512),
                },
                0,
                false,
                json!({
                    "orphan": true,
                    "first_cluster": d.self_cluster,
                    "parent_cluster": d.parent_cluster,
                    "offset": d.offset,
                    "geometry": "unknown",
                }),
            )?;
        }
        // Directory clusters without `.`/`..` (continuations whose start is gone).
        for f in frags.iter().filter(|f| f.3 == 0) {
            walk_fragment(w, *f)?;
        }
    }

    // ---- exFAT entry-set clusters: unreferenced ones (roots) as they turn up, the
    // rest (normally reached through their parent) at the end.
    if active.is_exfat() {
        p.exfat_all.extend(found.exfat);
        let referenced: HashSet<u32> = p.exfat_all.values().flatten().copied().collect();
        let mut order: Vec<u32> = p
            .exfat_all
            .keys()
            .copied()
            .filter(|c| !referenced.contains(c))
            .collect();
        if last {
            order.extend(
                p.exfat_all
                    .keys()
                    .copied()
                    .filter(|c| referenced.contains(c)),
            );
        }
        for c in order {
            let Some(off) = active.cluster_offset(c) else {
                continue;
            };
            if w.seen.contains(&off) {
                continue;
            }
            w.walk_orphan(
                &format!("Folder_{c}"),
                off,
                DirLoc::ExOrphan { first: c },
                0,
                true,
                json!({ "orphan": true, "first_cluster": c, "offset": off, "geometry": "active" }),
            )?;
        }
    }
    Ok(())
}

/// `true` when the parent directory of candidate `d` can no longer be found later in
/// the sweep: it is the root, itself, already walked, a candidate of this round, not
/// free in the active volume, or already swept past.
fn parent_settled(
    w: &Walker<'_>,
    d: &DotCandidate,
    g: usize,
    swept: u64,
    keys: &HashSet<(usize, u32)>,
) -> bool {
    if d.parent_cluster < 2 || d.parent_cluster == d.self_cluster {
        return true;
    }
    if keys.contains(&(g, d.parent_cluster)) {
        return true;
    }
    let Some(geo) = w.geos.get(g) else {
        return true;
    };
    let Some(off) = dot_offset(geo, d.parent_cluster) else {
        return true;
    };
    if off < swept || w.seen.contains(&off) {
        return true;
    }
    if g == 0 {
        let alloc = w.vol.allocation();
        return alloc.is_some_and(|b| b.is_allocated(u64::from(d.parent_cluster - 2)));
    }
    false
}
