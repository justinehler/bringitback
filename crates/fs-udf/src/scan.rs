//! Recovery scans of UDF and ISO 9660 volumes.
//!
//! UDF:
//! * Live tree: breadth-first from the File Set Descriptor's root ICB.
//! * Deleted names ([`ScanMode::FastOnly`] and up): FIDs with the *deleted*
//!   characteristic. Their ICB usually still points at the old (Extended) File Entry,
//!   which is used when it validates (tag, checksum, recorded location) and is not
//!   live; deleted directories are listed recursively.
//! * [`ScanMode::DeepMetadata`]: a sweep of every partition for File Entries no
//!   directory references; orphaned directories name their children and find their
//!   parent through the parent FID.
//!
//! ISO 9660 is write-once: the scan lists the tree (Rock Ridge, Joliet or primary).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockDevice, EntryKind, EntrySource, RecoveryHealth, ScanMode,
    ScanOptions,
};
use serde_json::{json, Map};

use crate::bytes::{display_bytes, read_vec};
use crate::desc::{tag, LbAddr, Tag};
use crate::iso::{self, flags, IsoVolume};
use crate::tree::{emit_nodes, fnv64, push_run, Emitter, Node, MAX_DEPTH};
use crate::udf::{decode_symlink, file_type, parse_fids, Fid, FileEntry, UdfVolume};

/// Id tag of deleted FIDs.
pub const TAG_FID: u64 = 1 << 63;
/// Id tag of File Entries found by the partition sweep.
pub const TAG_SWEEP: u64 = 1 << 62;
const PAYLOAD: u64 = (1 << 62) - 1;
/// Largest directory read.
pub const MAX_DIR_BYTES: u64 = 64 << 20;
/// Largest symlink read.
pub const MAX_SYMLINK: u64 = 64 << 10;
/// Most entries collected.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Most bytes swept in [`ScanMode::DeepMetadata`] (unlimited in
/// [`ScanMode::FullWithCarve`]).
pub const DEEP_SWEEP_LIMIT: u64 = 8 << 30;

fn fe_kind(fe: &FileEntry) -> EntryKind {
    match fe.file_type {
        file_type::DIRECTORY | file_type::STREAM_DIR => EntryKind::Directory,
        file_type::FILE | 0 => EntryKind::File,
        file_type::SYMLINK => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

#[allow(clippy::too_many_arguments)]
fn fe_node(
    vol: &UdfVolume<'_>,
    fe: &FileEntry,
    id: u64,
    parent: Option<u64>,
    name: &str,
    deleted: bool,
    source: EntrySource,
) -> Node {
    let kind = fe_kind(fe);
    let mut meta = Map::new();
    meta.insert("icb_block".into(), json!(fe.addr.lbn));
    meta.insert("partition_ref".into(), json!(fe.addr.part));
    meta.insert("extended_file_entry".into(), json!(fe.extended));
    meta.insert("file_type".into(), json!(fe.file_type));
    meta.insert("unique_id".into(), json!(fe.unique_id));
    meta.insert("permissions".into(), json!(fe.permissions));
    meta.insert("uid".into(), json!(fe.uid));
    meta.insert("gid".into(), json!(fe.gid));
    meta.insert("link_count".into(), json!(fe.link_count));
    meta.insert("ad_type".into(), json!(fe.ad_flavour()));
    meta.insert("attr_time_ms".into(), json!(fe.attr_time));
    if !fe.crc_ok {
        meta.insert("descriptor_crc_ok".into(), json!(false));
    }
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink => {
            let raw = vol.read_content(fe, MAX_SYMLINK);
            let target = decode_symlink(&raw);
            meta.insert("symlink_target".into(), json!(display_bytes(&target)));
            inline = Some(target);
        }
        _ if fe.is_embedded() => {
            let n = usize::try_from(fe.info_len)
                .unwrap_or(0)
                .min(fe.ad_bytes.len());
            inline = Some(fe.ad_bytes.get(..n).unwrap_or_default().to_vec());
            meta.insert("storage".into(), json!("embedded"));
        }
        _ => {
            let (ext, damaged) = vol.extents(fe);
            if damaged > 0 {
                meta.insert("ad_damaged".into(), json!(damaged));
            }
            extents = ext;
        }
    }
    let size = match kind {
        EntryKind::Directory => 0,
        EntryKind::Symlink => inline.as_ref().map_or(0, |v| v.len() as u64),
        _ => fe.info_len,
    };
    Node {
        id,
        parent,
        orphan: false,
        name: name.to_string(),
        kind,
        size,
        created: fe.ctime,
        modified: fe.mtime,
        accessed: fe.atime,
        deleted,
        source,
        health: None,
        extents,
        inline,
        meta,
    }
}

struct PendingFid {
    fid: Fid,
    dir: LbAddr,
    parent_id: Option<u64>,
    depth: usize,
}

fn fid_kind(f: &Fid) -> EntryKind {
    if f.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

/// Scans a UDF volume.
pub fn scan_udf(
    vol: &UdfVolume<'_>,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    for w in &vol.warnings {
        em.warn(w.clone());
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut live: HashSet<LbAddr> = HashSet::new();
    let mut live_dirs: HashMap<LbAddr, Option<u64>> = HashMap::new();
    let mut pending: VecDeque<PendingFid> = VecDeque::new();
    let mut root_addr = None;

    em.phase("live tree");
    match vol
        .file_set()
        .and_then(|(r, _, _)| Some((r, vol.read_fe(r)?)))
    {
        None => em.warn("root directory unreadable (File Set Descriptor or root ICB damaged)"),
        Some((root, rfe)) => {
            root_addr = Some(root);
            live.insert(root);
            live_dirs.insert(root, None);
            let mut queue = VecDeque::from([(rfe, None::<u64>, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, dir_id, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let content = vol.read_content(&dir, MAX_DIR_BYTES);
                for fid in parse_fids(&content) {
                    if fid.is_parent() {
                        continue;
                    }
                    if fid.is_deleted() {
                        pending.push_back(PendingFid {
                            fid,
                            dir: dir.addr,
                            parent_id: dir_id,
                            depth: 0,
                        });
                        continue;
                    }
                    let a = fid.icb.loc;
                    if nodes.len() >= MAX_ENTRIES || !live.insert(a) {
                        continue;
                    }
                    match vol.read_fe(a) {
                        Some(fe) => {
                            let n = fe_node(
                                vol,
                                &fe,
                                a.key(),
                                dir_id,
                                &fid.name,
                                false,
                                EntrySource::Live,
                            );
                            if fe.is_dir() && depth < MAX_DEPTH {
                                live_dirs.insert(a, Some(a.key()));
                                queue.push_back((fe, Some(a.key()), depth + 1));
                            }
                            nodes.push(n);
                        }
                        None => {
                            em.warn(format!(
                                "file entry of {:?} (block {}) unreadable",
                                fid.name, a.lbn
                            ));
                            let mut meta = Map::new();
                            meta.insert("icb_block".into(), json!(a.lbn));
                            meta.insert("file_entry_unreadable".into(), json!(true));
                            nodes.push(Node {
                                id: a.key(),
                                parent: dir_id,
                                name: fid.name.clone(),
                                kind: fid_kind(&fid),
                                source: EntrySource::Live,
                                health: Some(RecoveryHealth::Unknown),
                                meta,
                                ..Node::default()
                            });
                        }
                    }
                }
            }
        }
    }

    em.phase("deleted entries");
    let mut claimed: HashSet<LbAddr> = HashSet::new();
    let mut steps = 0usize;
    while let Some(p) = pending.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        if nodes.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let f = &p.fid;
        let id = TAG_FID
            | (fnv64(&[
                &p.dir.key().to_le_bytes(),
                &f.offset.to_le_bytes(),
                f.name.as_bytes(),
            ]) & PAYLOAD);
        let a = f.icb.loc;
        let fe = if f.icb.len == 0 && a.lbn == 0 || live.contains(&a) || claimed.contains(&a) {
            None
        } else {
            vol.read_fe(a)
        };
        match fe {
            Some(fe) => {
                claimed.insert(a);
                let mut n = fe_node(
                    vol,
                    &fe,
                    id,
                    p.parent_id,
                    &f.name,
                    true,
                    EntrySource::DeletedFast,
                );
                n.meta.insert("fid_offset".into(), json!(f.offset));
                if fe.is_dir() && p.depth < MAX_DEPTH {
                    let content = vol.read_content(&fe, MAX_DIR_BYTES);
                    for c in parse_fids(&content) {
                        if !c.is_parent() {
                            pending.push_back(PendingFid {
                                fid: c,
                                dir: a,
                                parent_id: Some(id),
                                depth: p.depth + 1,
                            });
                        }
                    }
                }
                nodes.push(n);
            }
            None => {
                let mut meta = Map::new();
                meta.insert("icb_block".into(), json!(a.lbn));
                meta.insert("file_entry_recovered".into(), json!(false));
                if live.contains(&a) {
                    meta.insert("icb_now_live".into(), json!(true));
                }
                meta.insert("fid_offset".into(), json!(f.offset));
                nodes.push(Node {
                    id,
                    parent: p.parent_id,
                    name: f.name.clone(),
                    kind: fid_kind(f),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }

    if opts.mode != ScanMode::FastOnly {
        em.phase("file entry sweep");
        let limit = if opts.mode == ScanMode::FullWithCarve {
            u64::MAX
        } else {
            DEEP_SWEEP_LIMIT
        };
        let cands = sweep(vol, &live, &claimed, limit, opts, em)?;
        let cand_set: HashSet<LbAddr> = cands.iter().map(|f| f.addr).collect();
        let mut names: HashMap<LbAddr, (String, LbAddr)> = HashMap::new();
        let mut parents: HashMap<LbAddr, LbAddr> = HashMap::new();
        for d in cands.iter().filter(|f| f.is_dir()) {
            let content = vol.read_content(d, 1 << 20);
            for fid in parse_fids(&content) {
                if fid.is_parent() {
                    parents.insert(d.addr, fid.icb.loc);
                } else if cand_set.contains(&fid.icb.loc) {
                    names
                        .entry(fid.icb.loc)
                        .or_insert((fid.name.clone(), d.addr));
                }
            }
        }
        for fe in &cands {
            let (name, parent, orphan) = match names.get(&fe.addr) {
                Some((n, d)) => (n.clone(), Some(TAG_SWEEP | d.key()), false),
                None => {
                    let name = format!("fe_{}_{}", fe.addr.part, fe.addr.lbn);
                    match parents.get(&fe.addr) {
                        Some(p) if Some(*p) == root_addr => (name, None, false),
                        Some(p) if live_dirs.contains_key(p) => (name, Some(p.key()), false),
                        Some(p) if cand_set.contains(p) => (name, Some(TAG_SWEEP | p.key()), false),
                        _ => (name, None, true),
                    }
                }
            };
            let mut n = fe_node(
                vol,
                fe,
                TAG_SWEEP | fe.addr.key(),
                parent,
                &name,
                true,
                EntrySource::DeletedOrphan,
            );
            n.orphan = orphan;
            n.meta.insert("found_by".into(), json!("file entry sweep"));
            nodes.push(n);
        }
    }

    em.phase("emit");
    emit_nodes(nodes, bitmap, opts, em)
}

/// Sweeps every readable partition for File Entries not in `live` / `claimed`.
fn sweep(
    vol: &UdfVolume<'_>,
    live: &HashSet<LbAddr>,
    claimed: &HashSet<LbAddr>,
    limit: u64,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<Vec<FileEntry>, BibFsError> {
    let bs = vol.block_size();
    let mut out = Vec::new();
    let mut done = 0u64;
    let total: u64 = vol
        .readable_parts()
        .iter()
        .map(|&(_, n)| n.saturating_mul(bs))
        .sum();
    for (part, len) in vol.readable_parts() {
        let mut lbn = 0u64;
        while lbn < len {
            opts.check_cancelled()?;
            if done >= limit {
                em.warn(format!(
                    "file entry sweep stopped after {} MiB",
                    limit >> 20
                ));
                return Ok(out);
            }
            let Ok(l32) = u32::try_from(lbn) else { break };
            let a = LbAddr { lbn: l32, part };
            // Read a window of physically contiguous blocks.
            let window = 256u64.min(len - lbn);
            let first = vol.sector_of(a);
            let contiguous = first.is_some_and(|s| {
                vol.sector_of(LbAddr {
                    lbn: l32.saturating_add(window as u32 - 1),
                    part,
                }) == Some(s + window - 1)
            });
            let blocks: Vec<(u32, Vec<u8>)> = match (first, contiguous) {
                (Some(s), true) => read_vec(
                    vol.dev(),
                    s * bs,
                    (window * bs) as usize,
                    (window * bs) as usize,
                )
                .map(|data| {
                    data.chunks(bs as usize)
                        .enumerate()
                        .map(|(i, c)| (l32 + i as u32, c.to_vec()))
                        .collect()
                })
                .unwrap_or_default(),
                _ => (0..window as u32)
                    .filter_map(|i| {
                        let b = vol.read_block(LbAddr { lbn: l32 + i, part })?;
                        Some((l32 + i, b))
                    })
                    .collect(),
            };
            for (lb, b) in blocks {
                let Some(t) = Tag::parse(&b) else { continue };
                if !(t.id == tag::FE || t.id == tag::EFE) || t.location != lb {
                    continue;
                }
                let a = LbAddr { lbn: lb, part };
                if live.contains(&a) || claimed.contains(&a) {
                    continue;
                }
                if let Some(fe) = FileEntry::parse(&b, a) {
                    let internal = matches!(fe.file_type, 248..=252);
                    if !internal && out.len() < MAX_ENTRIES {
                        out.push(fe);
                    }
                }
            }
            done += window * bs;
            lbn += window;
            em.progress("file entry sweep", done, total.min(limit));
        }
    }
    Ok(out)
}

/// Scans an ISO 9660 volume.
pub fn scan_iso(
    dev: &dyn BlockDevice,
    vol: &IsoVolume,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let (vd, rr_skip) = match (&vol.joliet, vol.rock_ridge) {
        (_, Some(skip)) => (&vol.pvd, Some(skip)),
        (Some(j), None) => (j, None),
        (None, None) => (&vol.pvd, None),
    };
    let bs = u64::from(vd.block_size);
    let mut nodes: Vec<Node> = Vec::new();
    em.phase("directory tree");
    let mut visited: HashSet<u32> = HashSet::from([vd.root.extent]);
    let mut queue = VecDeque::from([(vd.root.extent, vd.root.size, None::<u64>, 0usize)]);
    let mut steps = 0usize;
    while let Some((extent, size, parent, depth)) = queue.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        let recs = iso::read_dir(dev, bs, extent, size, MAX_DIR_BYTES);
        let mut group: Vec<iso::DirRecord> = Vec::new();
        for r in recs {
            if r.is_dot() {
                continue;
            }
            let more = r.flags & flags::MULTI_EXTENT != 0;
            group.push(r);
            if more && group.len() < 4096 {
                continue;
            }
            let parts = std::mem::take(&mut group);
            let Some(first) = parts.first() else { continue };
            let rr = rr_skip.map(|skip| iso::rock_ridge(dev, bs, &first.system_use, skip));
            if rr.as_ref().is_some_and(|r| r.relocated) {
                continue;
            }
            let name = rr
                .as_ref()
                .and_then(|r| r.name.as_ref())
                .map(|n| display_bytes(n))
                .unwrap_or_else(|| iso::record_name(&first.ident, vd.joliet));
            let mode = rr.as_ref().and_then(|r| r.mode);
            let symlink = rr.as_ref().and_then(|r| r.symlink.clone());
            let child_link = rr.as_ref().and_then(|r| r.child_link);
            let is_dir = first.is_dir() || child_link.is_some();
            let kind = if symlink.is_some() || mode.is_some_and(|m| m & 0o170_000 == 0o120_000) {
                EntryKind::Symlink
            } else if is_dir {
                EntryKind::Directory
            } else if mode.is_some_and(|m| {
                let t = m & 0o170_000;
                t != 0 && t != 0o100_000
            }) {
                EntryKind::Other
            } else {
                EntryKind::File
            };
            let id = first.offset;
            let mut meta = Map::new();
            meta.insert("extent".into(), json!(first.extent));
            meta.insert("flags".into(), json!(first.flags));
            if first.flags & flags::HIDDEN != 0 {
                meta.insert("hidden".into(), json!(true));
            }
            if parts.len() > 1 {
                meta.insert("extents".into(), json!(parts.len()));
            }
            if first.unit_size != 0 {
                meta.insert("interleaved".into(), json!(true));
            }
            if let Some(r) = &rr {
                meta.insert("mode".into(), json!(r.mode));
                meta.insert("uid".into(), json!(r.uid));
                meta.insert("gid".into(), json!(r.gid));
            }
            let mut extents = Vec::new();
            let mut size = 0u64;
            let mut inline = None;
            match kind {
                EntryKind::Directory => {
                    let (ext, sz) = match child_link {
                        Some(cl) => {
                            let dot = iso::read_dir(dev, bs, cl, vd.block_size.into(), bs)
                                .into_iter()
                                .next();
                            (cl, dot.map_or(0, |d| d.size))
                        }
                        None => (first.extent, first.size),
                    };
                    if depth < MAX_DEPTH && visited.insert(ext) {
                        queue.push_back((ext, sz, Some(id), depth + 1));
                    }
                }
                EntryKind::Symlink => {
                    let t = symlink.unwrap_or_default();
                    meta.insert("symlink_target".into(), json!(display_bytes(&t)));
                    size = t.len() as u64;
                    inline = Some(t);
                }
                _ => {
                    for p in &parts {
                        let start = u64::from(p.extent) + u64::from(p.ext_attr_len);
                        push_run(&mut extents, size, Some(start * bs), u64::from(p.size));
                        size += u64::from(p.size);
                    }
                }
            }
            nodes.push(Node {
                id,
                parent,
                orphan: false,
                name,
                kind,
                size,
                created: rr.as_ref().and_then(|r| r.created),
                modified: rr.as_ref().and_then(|r| r.modified).or(first.recorded),
                accessed: rr.as_ref().and_then(|r| r.accessed),
                deleted: false,
                source: EntrySource::Live,
                health: Some(RecoveryHealth::Intact),
                extents,
                inline,
                meta,
            });
            if nodes.len() >= MAX_ENTRIES {
                em.warn("entry limit reached");
                break;
            }
        }
    }
    em.phase("emit");
    emit_nodes(nodes, None, opts, em)
}
