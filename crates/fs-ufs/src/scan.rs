//! The recovery scan.
//!
//! * Live tree: breadth-first from inode 2.
//! * Deleted names ([`ScanMode::FastOnly`] and up): records left in directory slack and
//!   zero-inode chunk heads. The named inode is used when it is not live and still
//!   describes a file of the recorded type (FreeBSD clears freed inodes, so on most
//!   volumes only the name survives; other implementations and crashes leave the block
//!   pointers intact). Deleted directories are listed recursively.
//! * [`ScanMode::DeepMetadata`]: every initialised inode of every cylinder group:
//!   in-use inodes no directory reaches (unlinked while open, lost by a crash) and
//!   freed inodes that still describe a file. Orphaned directories are listed to name
//!   their children and find their parent through `..`.
//!
//!
//! Entries stream out phase by phase (live tree first) through a
//! [`TreeStream`](crate::tree::TreeStream). The inode-table pass reads only the
//! cylinder groups' inode blocks (a small part of the device), so it is not fused with
//! the engine's block sweep.
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata

use std::collections::{HashMap, HashSet, VecDeque};

use bib_fs::{
    AllocationBitmap, BibFsError, EntryKind, EntrySource, RecoveryHealth, ScanMode, ScanOptions,
};
use serde_json::{json, Map};

use crate::bytes::display_bytes;
use crate::cg::CylGroup;
use crate::dir::{dtype, parse_chunk, Direct, DIRBLKSIZ};
use crate::fs::{UfsFs, MAX_DIR_BYTES, MAX_SYMLINK, ROOT_INO};
use crate::inode::Dinode;
use crate::tree::{fnv64, Emitter, Node, TreeStream, MAX_DEPTH};

/// Id tag of deleted directory records.
pub const TAG_DIRENT: u64 = 1 << 63;
/// Id tag of inodes found by the inode-table sweep.
pub const TAG_INODE: u64 = 1 << 62;
const PAYLOAD: u64 = (1 << 62) - 1;
/// Most entries collected.
pub const MAX_ENTRIES: usize = 1 << 22;

fn kind_of(d: &Dinode) -> EntryKind {
    if d.is_dir() {
        EntryKind::Directory
    } else if d.is_reg() {
        EntryKind::File
    } else if d.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn kind_of_dtype(t: u8) -> EntryKind {
    match t {
        dtype::DIR => EntryKind::Directory,
        dtype::LNK => EntryKind::Symlink,
        dtype::REG | dtype::UNKNOWN => EntryKind::File,
        _ => EntryKind::Other,
    }
}

fn dtype_matches(t: u8, d: &Dinode) -> bool {
    t == dtype::UNKNOWN || u16::from(t) == d.fmt() >> 12
}

/// Lists directory `d`: every record (live, deleted, `.` and `..`).
fn list_dir(fs: &UfsFs, d: &Dinode, deleted: bool) -> Vec<Direct> {
    list_dir_max(fs, d, deleted, MAX_DIR_BYTES)
}

/// Most bytes read from an orphaned directory found by the inode sweep.
const MAX_ORPHAN_DIR_BYTES: u64 = 1 << 20;

fn list_dir_max(fs: &UfsFs, d: &Dinode, deleted: bool, max: u64) -> Vec<Direct> {
    let data = fs.read_content(d, max);
    let e = fs.sb().endian;
    data.chunks(DIRBLKSIZ)
        .enumerate()
        .flat_map(|(i, c)| parse_chunk(c, e, (i * DIRBLKSIZ) as u64, deleted))
        .collect()
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// Builds the entry of an inode.
#[allow(clippy::too_many_arguments)]
fn inode_node(
    fs: &UfsFs,
    d: &Dinode,
    id: u64,
    parent: Option<u64>,
    name: &[u8],
    deleted: bool,
    source: EntrySource,
    used: Option<bool>,
) -> Node {
    let kind = kind_of(d);
    let mut meta = Map::new();
    meta.insert("inode".into(), json!(d.ino));
    meta.insert("mode".into(), json!(d.mode));
    meta.insert("nlink".into(), json!(d.nlink));
    meta.insert("uid".into(), json!(d.uid));
    meta.insert("gid".into(), json!(d.gid));
    meta.insert("generation".into(), json!(d.gen));
    meta.insert("flags".into(), json!(d.flags));
    meta.insert("blocks_512".into(), json!(d.blocks));
    meta.insert("ctime_ms".into(), json!(d.ctime.ms()));
    if let Some(u) = used {
        meta.insert("inode_in_use".into(), json!(u));
    }
    let mut extents = Vec::new();
    let mut inline = None;
    match kind {
        EntryKind::Directory => {}
        EntryKind::Symlink if d.is_fast_symlink(fs.sb()) => {
            inline = Some(d.fast_symlink_target());
            meta.insert("fast_symlink".into(), json!(true));
        }
        EntryKind::Symlink => {
            inline = Some(fs.read_content(d, MAX_SYMLINK));
        }
        _ => {
            let map = fs.map(d);
            if map.damaged > 0 {
                meta.insert("map_damaged".into(), json!(map.damaged));
            }
            if map.truncated {
                meta.insert("map_truncated".into(), json!(true));
            }
            extents = fs.extents(d, &map);
        }
    }
    if let Some(t) = inline.as_ref().filter(|_| kind == EntryKind::Symlink) {
        meta.insert("symlink_target".into(), json!(display_bytes(t)));
    }
    Node {
        id,
        parent,
        orphan: false,
        name: display_bytes(name),
        kind,
        size: if kind == EntryKind::Directory {
            0
        } else {
            d.size
        },
        created: d.birthtime.and_then(|t| t.ms()),
        modified: d.mtime.ms(),
        accessed: d.atime.ms(),
        deleted,
        source,
        health: None,
        extents,
        inline,
        meta,
    }
}

/// Cylinder groups read on demand.
struct Cgs<'a> {
    fs: &'a UfsFs,
    cache: HashMap<u32, Option<CylGroup>>,
}

impl Cgs<'_> {
    fn get(&mut self, c: u32) -> Option<&CylGroup> {
        let fs = self.fs;
        self.cache
            .entry(c)
            .or_insert_with(|| fs.read_cg(c).ok())
            .as_ref()
    }

    fn used(&mut self, ino: u64) -> Option<bool> {
        let ipg = u64::from(self.fs.sb().ipg);
        let c = u32::try_from(ino / ipg).ok()?;
        let fs = self.fs;
        self.get(c).map(|g| fs.inode_used(ino, g))
    }
}

/// A deleted record waiting to be resolved.
struct Pending {
    rec: Direct,
    parent_ino: u64,
    parent_id: Option<u64>,
    depth: usize,
}

/// Runs the scan.
pub fn scan(
    fs: &UfsFs,
    bitmap: Option<&dyn AllocationBitmap>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let deep = opts.mode != ScanMode::FastOnly;
    let mut cgs = Cgs {
        fs,
        cache: HashMap::new(),
    };
    let mut nodes: Vec<Node> = Vec::new();

    // Live tree.
    em.phase("live tree");
    let mut live: HashSet<u64> = HashSet::from([ROOT_INO]);
    let mut live_dirs: HashSet<u64> = HashSet::from([ROOT_INO]);
    let mut pending: VecDeque<Pending> = VecDeque::new();
    match fs.read_inode(ROOT_INO).filter(Dinode::is_dir) {
        None => em.warn("root inode 2 is not a readable directory"),
        Some(root) => {
            let mut queue = VecDeque::from([(root, 0usize)]);
            let mut steps = 0usize;
            while let Some((dir, depth)) = queue.pop_front() {
                steps += 1;
                if steps & 0xFF == 0 {
                    opts.check_cancelled()?;
                }
                let parent_id = (dir.ino != ROOT_INO).then_some(dir.ino);
                for rec in list_dir(fs, &dir, true) {
                    if is_dot(&rec.name) {
                        continue;
                    }
                    if !rec.live {
                        pending.push_back(Pending {
                            rec,
                            parent_ino: dir.ino,
                            parent_id,
                            depth: 0,
                        });
                        continue;
                    }
                    let ino = u64::from(rec.ino);
                    if nodes.len() >= MAX_ENTRIES || !live.insert(ino) {
                        continue;
                    }
                    let Some(d) = fs.read_inode(ino) else {
                        em.warn(format!("inode {ino} is outside the volume"));
                        continue;
                    };
                    if d.is_dir() && depth < MAX_DEPTH {
                        live_dirs.insert(ino);
                        queue.push_back((d.clone(), depth + 1));
                    }
                    nodes.push(inode_node(
                        fs,
                        &d,
                        ino,
                        parent_id,
                        &rec.name,
                        false,
                        EntrySource::Live,
                        None,
                    ));
                }
            }
        }
    }

    // The live tree goes out before the recovery phases.
    let mut ts = TreeStream::default();
    ts.add(std::mem::take(&mut nodes));
    ts.flush(bitmap, opts, em, false)?;

    // Deleted records (recursively into deleted directories).
    em.phase("deleted entries");
    let mut claimed: HashSet<u64> = HashSet::new();
    let mut steps = 0usize;
    while let Some(p) = pending.pop_front() {
        steps += 1;
        if steps & 0xFF == 0 {
            opts.check_cancelled()?;
        }
        if ts.len() + nodes.len() >= MAX_ENTRIES {
            em.warn("entry limit reached; remaining deleted names skipped");
            break;
        }
        let rec = &p.rec;
        let id = TAG_DIRENT
            | (fnv64(&[
                &p.parent_ino.to_le_bytes(),
                &rec.offset.to_le_bytes(),
                &rec.name,
            ]) & PAYLOAD);
        let ino = u64::from(rec.ino);
        let inode = if ino == 0 || live.contains(&ino) || claimed.contains(&ino) {
            None
        } else {
            fs.read_inode(ino)
                .filter(|d| d.has_valid_type() && dtype_matches(rec.dtype, d))
        };
        match inode {
            Some(d) => {
                claimed.insert(ino);
                let used = cgs.used(ino);
                let mut n = inode_node(
                    fs,
                    &d,
                    id,
                    p.parent_id,
                    &rec.name,
                    true,
                    EntrySource::DeletedFast,
                    used,
                );
                n.meta.insert("dirent_offset".into(), json!(rec.offset));
                if d.is_dir() && p.depth < MAX_DEPTH {
                    for c in list_dir(fs, &d, true) {
                        if !is_dot(&c.name) {
                            pending.push_back(Pending {
                                rec: c,
                                parent_ino: ino,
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
                meta.insert("inode".into(), json!(ino));
                meta.insert("inode_recovered".into(), json!(false));
                if live.contains(&ino) {
                    meta.insert("inode_now_live".into(), json!(true));
                }
                meta.insert("dirent_offset".into(), json!(rec.offset));
                nodes.push(Node {
                    id,
                    parent: p.parent_id,
                    name: display_bytes(&rec.name),
                    kind: kind_of_dtype(rec.dtype),
                    deleted: true,
                    source: EntrySource::DeletedFast,
                    health: Some(RecoveryHealth::Unknown),
                    meta,
                    ..Node::default()
                });
            }
        }
    }

    ts.add(std::mem::take(&mut nodes));
    ts.flush(bitmap, opts, em, false)?;

    if deep {
        em.phase("inode tables");
        let sb = fs.sb();
        let inode_size = sb.inode_size() as usize;
        let mut cands: Vec<(Dinode, bool)> = Vec::new();
        for c in 0..sb.ncg {
            opts.check_cancelled()?;
            em.progress("inode tables", u64::from(c), u64::from(sb.ncg));
            let Some(cg) = cgs.get(c).cloned() else {
                em.warn(format!(
                    "cylinder group {c} unreadable; its inodes are skipped"
                ));
                continue;
            };
            let limit = cg.initediblk.min(sb.ipg);
            let per_block = sb.inopb;
            let mut i = 0u32;
            while i < limit {
                let ino0 = u64::from(c) * u64::from(sb.ipg) + u64::from(i);
                let Some(off) = sb.inode_offset(ino0) else {
                    break;
                };
                let n = per_block.min(limit - i);
                let Some(b) =
                    crate::bytes::read_vec(fs.dev(), off, n as usize * inode_size, 1 << 20)
                else {
                    i += n;
                    continue;
                };
                for k in 0..n {
                    let ino = ino0 + u64::from(k);
                    if ino <= ROOT_INO || live.contains(&ino) || claimed.contains(&ino) {
                        continue;
                    }
                    let raw = crate::bytes::slice(&b, k as usize * inode_size, inode_size);
                    if raw.iter().all(|&x| x == 0) {
                        continue;
                    }
                    let d = Dinode::parse(raw, sb, ino);
                    let used = cg.inode_used(i + k);
                    let plausible = d.has_valid_type()
                        && (used || d.has_pointers() || d.is_fast_symlink(sb))
                        && d.size <= sb.total_bytes().saturating_mul(1 << 10);
                    if plausible && cands.len() < MAX_ENTRIES {
                        cands.push((d, used));
                    }
                }
                i += n;
            }
        }
        // Orphaned directories name their children and point at their parent.
        let cand_set: HashSet<u64> = cands.iter().map(|(d, _)| d.ino).collect();
        let mut names: HashMap<u64, (Vec<u8>, u64)> = HashMap::new();
        let mut dotdot: HashMap<u64, u64> = HashMap::new();
        for (d, _) in cands.iter().filter(|(d, _)| d.is_dir()) {
            for rec in list_dir_max(fs, d, false, MAX_ORPHAN_DIR_BYTES) {
                let child = u64::from(rec.ino);
                if rec.name == b".." {
                    dotdot.insert(d.ino, child);
                } else if rec.name != b"." && cand_set.contains(&child) {
                    names.entry(child).or_insert((rec.name, d.ino));
                }
            }
        }
        for (d, used) in &cands {
            let (name, parent, orphan) = match names.get(&d.ino) {
                Some((n, p)) => (n.clone(), Some(TAG_INODE | p), false),
                None => {
                    let name = format!("inode_{}", d.ino).into_bytes();
                    match dotdot.get(&d.ino) {
                        Some(&p) if p == ROOT_INO => (name, None, false),
                        Some(&p) if live_dirs.contains(&p) => (name, Some(p), false),
                        Some(&p) if cand_set.contains(&p) => (name, Some(TAG_INODE | p), false),
                        _ => (name, None, true),
                    }
                }
            };
            let mut n = inode_node(
                fs,
                d,
                TAG_INODE | (d.ino & PAYLOAD),
                parent,
                &name,
                true,
                EntrySource::DeletedOrphan,
                Some(*used),
            );
            n.orphan = orphan;
            n.meta.insert(
                "found_by".into(),
                json!(if *used {
                    "allocated, unreachable"
                } else {
                    "freed inode"
                }),
            );
            nodes.push(n);
        }
    }

    em.phase("emit");
    ts.add(nodes);
    ts.flush(bitmap, opts, em, true)
}
