//! Turning catalog records (live, from a journal view, or recovered) into
//! [`FsEntry`]s: path resolution, orphan placement, forks, compression and hard links.

use std::collections::{BTreeMap, HashMap, HashSet};

use bib_fs::stream::{content_fingerprint, Emitter as SharedEmitter, PlaceSig, SentTracker};
use bib_fs::{
    score_extents, BibFsError, BlockBitmap, EntryKind, EntrySource, ExtentRun, FsEntry,
    RecoveryHealth, ScanEvent, ScanOptions, ORPHAN_DIR,
};
use serde_json::{json, Map, Value};

use crate::btree::{BTree, Node, KIND_LEAF};
use crate::bytes::{join, to_hex, LiveNames};
use crate::catalog::{
    encode_name, parse_record_at, CatalogRecord, FileRec, FolderRec, Plausibility, ThreadRec,
    CNID_ROOT, CNID_ROOT_PARENT, PRIVATE_DIR_NAME,
};
use crate::compress;
use crate::fs::{HfsVolume, DECMPFS_ATTR, FORK_DATA, FORK_RSRC};
use crate::recover::{Found, Recovered};
use crate::volume::Extent;

/// Folders nested deeper than this below `/` are re-rooted under `/$Orphans`.
const MAX_DEPTH: usize = 256;
/// Longest folder path built before re-rooting under `/$Orphans`.
const MAX_PATH_BYTES: usize = 4096;
/// Id of the synthetic `/$Orphans` directory.
pub(crate) const ORPHAN_ID: u64 = 1 << 62;
/// Directory hard link file type (`'fdrp'`) and creator (`'MACS'`).
const FDRP_TYPE: u32 = 0x6664_7270;
const MACS_CREATOR: u32 = 0x4D41_4353;
/// Longest parent chain followed.
const MAX_CHAIN: usize = 4096;

/// Id of an item whose CNID is used by a *different* live item (another generation of
/// the volume, or a reused CNID).
pub(crate) fn gen_id(cnid: u32, create: u32) -> u64 {
    (1 << 63) | (u64::from(create & 0x7FFF_FFFF) << 32) | u64::from(cnid)
}

/// Id of a folder synthesized from a thread record whose CNID is live elsewhere.
pub(crate) fn thread_id(cnid: u32) -> u64 {
    ORPHAN_ID | u64::from(cnid)
}

/// HFS seconds → contract milliseconds (`0` means unset).
pub(crate) fn ts(secs: u32) -> Option<i64> {
    (secs != 0)
        .then(|| bib_fs::time::from_hfs_secs(secs))
        .flatten()
}

pub(crate) fn four_cc(v: u32) -> Value {
    let b = v.to_be_bytes();
    if v != 0 && b.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
        json!(String::from_utf8_lossy(&b))
    } else {
        json!(v)
    }
}

/// The re-send signature of a placement: path and parent, plus a content fingerprint
/// (which also records whether the entry is a synthetic placeholder).
pub(crate) fn place_sig(
    path: &str,
    parent: Option<u64>,
    synthetic: bool,
    content: u64,
) -> PlaceSig {
    PlaceSig::new(
        path,
        parent,
        bib_io::bytes::fnv64_words(&[content, u64::from(synthetic)]),
    )
}

/// Content fingerprint of a recovered file record known before its entry is built:
/// logical sizes, the inline extents of both forks, the journal recency of the copy
/// (`order`), and `hint` (recovered overflow / decmpfs records), so a placeholder is
/// re-sent when a fuller or newer copy of the record arrives.
pub(crate) fn fork_content<'a>(
    forks: impl IntoIterator<Item = (u64, &'a [Extent])>,
    order: u64,
    hint: u64,
) -> u64 {
    let mut words = Vec::with_capacity(24);
    let mut size = 0u64;
    for (logical, extents) in forks {
        size = size.wrapping_add(logical);
        words.push(logical);
        words.extend(
            extents
                .iter()
                .map(|e| u64::from(e.start_block) << 32 | u64::from(e.block_count)),
        );
    }
    content_fingerprint(
        size,
        &[],
        bib_io::bytes::fnv64_words(&words) ^ order.rotate_left(17) ^ hint,
    )
}

fn entry_sig(e: &FsEntry, content: u64) -> PlaceSig {
    let synthetic = e
        .fs_meta
        .get("synthetic")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    place_sig(&e.path, e.parent_id, synthetic, content)
}

/// Batching emitter (the shared [`bib_fs::stream::Emitter`] plus a [`SentTracker`]).
///
/// Each id is emitted once, except in *incremental* mode (fused sweeps flushing
/// recovered entries several times): an orphan ([`EntrySource::DeletedOrphan`])
/// whose placement or content changed since it was sent is sent again (never moved
/// back under `/$Orphans`), and the engine upgrades it in place.
pub(crate) struct Emitter<'a> {
    inner: SharedEmitter<'a>,
    sent: SentTracker,
    pass: HashSet<u64>,
    incremental: bool,
}

impl<'a> Emitter<'a> {
    pub(crate) fn new(emit: &'a mut dyn FnMut(ScanEvent)) -> Self {
        Self {
            inner: SharedEmitter::new(emit),
            sent: SentTracker::new(),
            pass: HashSet::new(),
            incremental: false,
        }
    }

    /// Allows orphans to be re-sent when their placement improves.
    pub(crate) fn set_incremental(&mut self) {
        self.incremental = true;
    }

    /// Starts a new emission pass (an id is sent at most once per pass).
    pub(crate) fn begin_pass(&mut self) {
        self.pass.clear();
    }

    pub(crate) fn event(&mut self, ev: ScanEvent) {
        self.inner.event(ev);
    }

    pub(crate) fn phase(&mut self, phase: &str) {
        self.inner.phase(phase);
    }

    pub(crate) fn warn(&mut self, msg: impl Into<String>) {
        self.inner.warn(msg);
    }

    pub(crate) fn progress(&mut self, phase: &str, done: u64, total: u64) {
        self.inner.progress(phase, done, total);
    }

    /// `true` if an entry with `id` was already emitted in this scan.
    pub(crate) fn emitted(&self, id: u64) -> bool {
        self.sent.contains(id)
    }

    /// `true` if emitting an entry `id` with signature `sig` would send nothing new
    /// (so the caller can skip building it).
    pub(crate) fn is_current(&self, id: u64, sig: &PlaceSig) -> bool {
        (self.incremental && self.pass.contains(&id))
            || (self.sent.contains(id) && (!self.incremental || self.sent.is_current(id, sig)))
    }

    /// Queues `e` unless its id was already emitted (see the type docs).
    pub(crate) fn push(&mut self, e: FsEntry, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.push_extra(e, 0, opts)
    }

    /// [`push`](Self::push) with a content fingerprint folded into the signature.
    pub(crate) fn push_extra(
        &mut self,
        e: FsEntry,
        content: u64,
        opts: &ScanOptions,
    ) -> Result<(), BibFsError> {
        if self.incremental && !self.pass.insert(e.id) {
            return Ok(());
        }
        let sig = entry_sig(&e, content);
        if self.sent.contains(e.id)
            && (!self.incremental
                || e.source != EntrySource::DeletedOrphan
                || self.sent.is_current(e.id, &sig))
        {
            return Ok(());
        }
        self.sent.record_sig(e.id, sig);
        self.inner.push(e, opts)
    }

    pub(crate) fn flush(&mut self) {
        self.inner.flush();
    }
}

/// CNID → `(creation date, is a folder)` of every item of a catalog view. CNID,
/// creation date and kind together identify an item across versions of its record.
pub(crate) type ItemIds = HashMap<u32, (u32, bool)>;

/// `(id, deleted)` of an item in a view, relative to the live items `now` (`None`:
/// the view *is* the live state).
fn classify(now: Option<&ItemIds>, cnid: u32, create: u32, folder: bool) -> (u64, bool) {
    match now {
        None => (u64::from(cnid), false),
        Some(m) => match m.get(&cnid) {
            Some(&c) if c == (create, folder) || cnid == CNID_ROOT => (u64::from(cnid), false),
            Some(_) => (gen_id(cnid, create), true),
            None => (u64::from(cnid), true),
        },
    }
}

/// A folder of a catalog view.
#[derive(Debug, Clone)]
pub(crate) struct FolderInfo {
    pub parent: u32,
    pub name: String,
    pub rec: FolderRec,
    pub synthesized: bool,
    pub id: u64,
    pub deleted: bool,
}

/// Most file records buffered during [`Index::load`] so [`emit_view`] can emit them
/// without a second pass over the catalog leaves. Larger catalogs drop the buffer and
/// stream files in a coalesced leaf pass so memory stays bounded.
const MAX_BUFFERED_FILES: usize = 65_536;

/// A file record buffered during [`Index::load`].
#[derive(Debug, Clone)]
pub(crate) struct IndexedFile {
    pub parent_id: u32,
    pub name: String,
    pub rec: FileRec,
}

/// What one pass over a catalog view's leaves learned.
#[derive(Debug, Default)]
pub(crate) struct Index {
    pub folders: HashMap<u32, FolderInfo>,
    pub threads: HashMap<u32, ThreadRec>,
    /// Identity of every folder and file.
    pub ids: ItemIds,
    /// `iNode<n>` hard-link targets: n → (parent, record).
    pub inodes: HashMap<u32, (u32, FileRec)>,
    pub file_parents: HashSet<u32>,
    /// Parents of items deleted relative to the live state (history views).
    pub deleted_parents: HashSet<u32>,
    pub hidden: HashSet<u32>,
    pub leaves: Vec<u32>,
    /// Buffered file records when requested and within [`MAX_BUFFERED_FILES`].
    pub files: Option<Vec<IndexedFile>>,
    pub warnings: Vec<String>,
}

impl Index {
    /// Reads every leaf of `tree` once in coalesced chunks. With `slack`, deleted
    /// records surviving in leaf slack are carved into it. With `keep_files`, file
    /// records up to [`MAX_BUFFERED_FILES`] are retained so [`emit_view`] can avoid
    /// re-reading the catalog leaves.
    pub(crate) fn load(
        tree: &BTree,
        now: Option<&ItemIds>,
        mut slack: Option<(&mut Recovered, &Plausibility)>,
        keep_files: bool,
        opts: &ScanOptions,
        em: &mut Emitter<'_>,
        phase: &str,
    ) -> Result<Self, BibFsError> {
        opts.check_cancelled()?;
        let mut ix = Index::default();
        if keep_files {
            ix.files = Some(Vec::new());
        }
        let private: Vec<u16> = encode_name(PRIVATE_DIR_NAME);
        let mut tree_warnings = Vec::new();
        let mut visited = 0u64;
        ix.leaves = tree.for_each_leaf(&mut tree_warnings, &mut |n, bytes| {
            if visited.is_multiple_of(64) {
                opts.check_cancelled()?;
                em.progress(phase, visited, 0);
            }
            visited += 1;
            let node = match Node::parse(bytes) {
                Ok(x) if x.desc.kind == KIND_LEAF => x,
                Ok(_) => return Ok(true),
                Err(e) => {
                    ix.warnings.push(format!("catalog node {n}: {e}"));
                    return Ok(true);
                }
            };
            for r in 0..node.len() {
                let Some((key, rec, _)) = node.record(r).and_then(|b| parse_record_at(b, 0)) else {
                    ix.warnings
                        .push(format!("catalog node {n}: unreadable record {r}"));
                    continue;
                };
                match rec {
                    CatalogRecord::Folder(f) => {
                        let cnid = f.folder_id;
                        if cnid < CNID_ROOT
                            || (key.parent_id == CNID_ROOT_PARENT) != (cnid == CNID_ROOT)
                        {
                            continue;
                        }
                        let create = f.dates.create;
                        let (id, deleted) = classify(now, cnid, create, true);
                        if deleted {
                            ix.deleted_parents.insert(key.parent_id);
                        }
                        if key.parent_id == CNID_ROOT && key.name == private {
                            ix.hidden.insert(cnid);
                        }
                        ix.ids.insert(cnid, (create, true));
                        ix.folders.insert(
                            cnid,
                            FolderInfo {
                                parent: key.parent_id,
                                name: key.display_name(),
                                rec: f,
                                synthesized: false,
                                id,
                                deleted,
                            },
                        );
                    }
                    CatalogRecord::File(f) => {
                        let (_, deleted) = classify(now, f.file_id, f.dates.create, false);
                        if deleted {
                            ix.deleted_parents.insert(key.parent_id);
                        }
                        ix.ids.insert(f.file_id, (f.dates.create, false));
                        ix.file_parents.insert(key.parent_id);
                        let name = key.display_name();
                        if let Some(num) = name
                            .strip_prefix("iNode")
                            .and_then(|d| d.parse::<u32>().ok())
                        {
                            ix.inodes.insert(num, (key.parent_id, f.clone()));
                        }
                        if let Some(files) = ix.files.as_mut() {
                            if f.file_id >= CNID_ROOT && (opts.include_live || deleted) {
                                if files.len() < MAX_BUFFERED_FILES {
                                    files.push(IndexedFile {
                                        parent_id: key.parent_id,
                                        name,
                                        rec: f,
                                    });
                                } else {
                                    ix.files = None;
                                }
                            }
                        }
                    }
                    CatalogRecord::Thread(t) => {
                        if t.folder {
                            ix.threads.insert(key.parent_id, t);
                        }
                    }
                }
            }
            if let Some((rec, p)) = slack.as_mut() {
                let (_, s) = node.slack();
                rec.carve_slack(
                    s,
                    p,
                    EntrySource::DeletedFast,
                    &format!("catalog node {n} slack"),
                    0,
                );
            }
            Ok(true)
        })?;
        ix.warnings.splice(0..0, tree_warnings);
        em.progress(phase, visited, visited);
        // Hard-link targets must live in the private folder.
        let hidden = ix.hidden.clone();
        ix.inodes.retain(|_, (p, _)| hidden.contains(p));
        ix.synthesize_from_threads(now);
        Ok(ix)
    }

    /// Folders referenced as parents but missing (damaged node) are rebuilt from their
    /// thread records.
    fn synthesize_from_threads(&mut self, now: Option<&ItemIds>) {
        let mut work: Vec<u32> = self
            .file_parents
            .iter()
            .copied()
            .chain(self.folders.values().map(|f| f.parent))
            .collect();
        let mut steps = 0usize;
        while let Some(p) = work.pop() {
            steps += 1;
            if steps > 1 << 20 {
                break;
            }
            if p < CNID_ROOT || self.folders.contains_key(&p) {
                continue;
            }
            let Some(t) = self.threads.get(&p) else {
                continue;
            };
            let (id, deleted) = match now {
                None => (u64::from(p), false),
                Some(m) => (u64::from(p), !m.contains_key(&p)),
            };
            self.folders.insert(
                p,
                FolderInfo {
                    parent: t.parent_id,
                    name: crate::catalog::decode_name(&t.name),
                    rec: FolderRec {
                        folder_id: p,
                        ..FolderRec::default()
                    },
                    synthesized: true,
                    id,
                    deleted,
                },
            );
            self.warnings.push(format!(
                "folder record of CNID {p} missing; rebuilt from its thread record"
            ));
            work.push(t.parent_id);
        }
    }
}

/// Where a folder sits.
#[derive(Debug, Clone)]
pub(crate) struct Placed {
    pub path: String,
    pub parent_id: Option<u64>,
    /// The name it is emitted under (`name~id` when another live item got there
    /// first, see [`LiveNames`]).
    pub name: String,
}

/// Path resolution over one [`Index`].
#[derive(Debug, Default)]
pub(crate) struct Paths {
    memo: HashMap<u32, Placed>,
    /// Depth below `/` of each placed folder (`/$Orphans` is depth 1).
    depth: HashMap<u32, usize>,
    live: LiveNames,
    pub orphan_used: bool,
}

impl Paths {
    /// Places folder `cnid` (root: `/`); `None` if it is unknown or hidden.
    ///
    /// A folder deeper than [`MAX_DEPTH`] or whose path would exceed
    /// [`MAX_PATH_BYTES`] is re-rooted under `/$Orphans`, so a crafted chain of nested
    /// folders cannot grow path strings, and the memory they hold, quadratically.
    pub(crate) fn place_folder(&mut self, ix: &Index, cnid: u32) -> Option<Placed> {
        if cnid == CNID_ROOT {
            return Some(Placed {
                path: "/".into(),
                parent_id: None,
                name: String::new(),
            });
        }
        if ix.hidden.contains(&cnid) || !ix.folders.contains_key(&cnid) {
            return None;
        }
        if let Some(p) = self.memo.get(&cnid) {
            return Some(p.clone());
        }
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = cnid;
        let (mut base_path, mut base_id, mut base_depth) = loop {
            if cur == CNID_ROOT {
                break ("/".to_string(), Some(u64::from(CNID_ROOT)), 0);
            }
            if let Some(p) = self.memo.get(&cur) {
                let id = ix.folders.get(&cur).map(|f| f.id);
                let depth = self.depth.get(&cur).copied().unwrap_or(MAX_DEPTH);
                break (p.path.clone(), id, depth);
            }
            let f = match ix.folders.get(&cur) {
                Some(f) if !ix.hidden.contains(&cur) => f,
                _ => {
                    self.orphan_used = true;
                    break (ORPHAN_DIR.to_string(), Some(ORPHAN_ID), 1);
                }
            };
            if !seen.insert(cur) || chain.len() > MAX_CHAIN {
                self.orphan_used = true;
                break (ORPHAN_DIR.to_string(), Some(ORPHAN_ID), 1);
            }
            chain.push(cur);
            cur = f.parent;
        };
        for c in chain.into_iter().rev() {
            let Some(f) = ix.folders.get(&c) else { break };
            if base_depth >= MAX_DEPTH || base_path.len() + 1 + f.name.len() > MAX_PATH_BYTES {
                self.orphan_used = true;
                base_path = ORPHAN_DIR.to_string();
                base_id = Some(ORPHAN_ID);
                base_depth = 1;
            }
            let (name, path) = if f.deleted {
                (f.name.clone(), join(&base_path, &f.name))
            } else {
                self.live.claim(&base_path, &f.name, f.id)
            };
            self.memo.insert(
                c,
                Placed {
                    path: path.clone(),
                    parent_id: base_id,
                    name,
                },
            );
            self.depth.insert(c, base_depth + 1);
            base_path = path;
            base_id = Some(f.id);
            base_depth += 1;
        }
        self.memo.get(&cnid).cloned()
    }

    /// `(parent path, parent id)` for a child of `parent`.
    pub(crate) fn place_parent(&mut self, ix: &Index, parent: u32) -> (String, u64) {
        if parent == CNID_ROOT {
            return ("/".into(), u64::from(CNID_ROOT));
        }
        match (self.place_folder(ix, parent), ix.folders.get(&parent)) {
            (Some(p), Some(f)) => (p.path, f.id),
            _ => {
                self.orphan_used = true;
                (ORPHAN_DIR.into(), ORPHAN_ID)
            }
        }
    }

    /// `(name, path)` of live file `id` in folder `parent` (see [`LiveNames`]).
    pub(crate) fn claim_file(&mut self, parent: &str, name: &str, id: u64) -> (String, String) {
        self.live.claim(parent, name, id)
    }
}

/// Shared inputs for building file entries.
pub(crate) struct Ctx<'a> {
    pub vol: &'a HfsVolume,
    pub index: &'a Index,
    pub rec: Option<&'a Recovered>,
    pub bitmap: Option<&'a BlockBitmap>,
}

fn bsd_meta(m: &mut Map<String, Value>, cnid: u32, parent: u32, bsd: &crate::catalog::BsdInfo) {
    m.insert("cnid".into(), json!(cnid));
    m.insert("parent_cnid".into(), json!(parent));
    m.insert("mode".into(), json!(bsd.file_mode));
    m.insert("uid".into(), json!(bsd.owner_id));
    m.insert("gid".into(), json!(bsd.group_id));
    m.insert("owner_flags".into(), json!(bsd.owner_flags));
    m.insert("admin_flags".into(), json!(bsd.admin_flags));
}

pub(crate) fn runs_json(runs: &[ExtentRun]) -> Value {
    json!(runs
        .iter()
        .map(|r| json!([r.logical_offset, r.phys_offset, r.len]))
        .collect::<Vec<_>>())
}

/// Parses `rsrc_extents` written by [`runs_json`].
pub(crate) fn runs_from_json(v: &Value) -> Vec<ExtentRun> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(ExtentRun {
                        logical_offset: r.get(0)?.as_u64()?,
                        phys_offset: r.get(1)?.as_u64(),
                        len: r.get(2)?.as_u64()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Arguments of [`folder_entry`] / [`file_entry`].
pub(crate) struct Args<'a> {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub parent_cnid: u32,
    pub name: String,
    pub path: String,
    pub deleted: bool,
    pub source: EntrySource,
    /// Look the item up in the live extents / attributes trees (false for items of
    /// another generation, whose CNID now belongs to someone else).
    pub use_live_trees: bool,
    pub extra: Vec<(&'a str, Value)>,
}

pub(crate) fn folder_entry(a: Args<'_>, f: &FolderRec) -> FsEntry {
    let mut m = Map::new();
    bsd_meta(&mut m, f.folder_id, a.parent_cnid, &f.bsd);
    m.insert("valence".into(), json!(f.valence));
    m.insert("create_hfs".into(), json!(f.dates.create));
    for (k, v) in a.extra {
        m.insert(k.into(), v);
    }
    FsEntry {
        id: a.id,
        parent_id: a.parent_id,
        name: a.name,
        path: a.path,
        kind: EntryKind::Directory,
        size: 0,
        created: ts(f.dates.create),
        modified: ts(f.dates.content_mod),
        accessed: ts(f.dates.access),
        deleted: a.deleted,
        source: a.source,
        health: RecoveryHealth::Intact,
        extents: Vec::new(),
        fs_meta: Value::Object(m),
    }
}

pub(crate) fn file_entry(ctx: &Ctx<'_>, a: Args<'_>, f: &FileRec) -> FsEntry {
    let vol = ctx.vol;
    let mut m = Map::new();
    bsd_meta(&mut m, f.file_id, a.parent_cnid, &f.bsd);
    m.insert("file_type".into(), four_cc(f.file_type));
    m.insert("creator".into(), four_cc(f.creator));
    m.insert("create_hfs".into(), json!(f.dates.create));
    // A file hard link: the content belongs to an iNode<n> file in the private folder.
    let mut content = f;
    if f.is_hard_link() {
        m.insert("hard_link_inode".into(), json!(f.bsd.special));
        if let Some((_, t)) = ctx.index.inodes.get(&f.bsd.special) {
            content = t;
        } else {
            m.insert("hard_link_target_missing".into(), json!(true));
        }
    }
    let ccnid = content.file_id;
    let kind = if f.is_symlink() {
        EntryKind::Symlink
    } else if f.file_type == FDRP_TYPE && f.creator == MACS_CREATOR {
        m.insert("directory_hard_link".into(), json!(f.bsd.special));
        EntryKind::Other
    } else {
        EntryKind::File
    };
    let tree = if a.use_live_trees {
        vol.extents_tree()
    } else {
        None
    };
    let empty = BTreeMap::new();
    let extra = |fork: u8| -> &BTreeMap<u32, Vec<Extent>> {
        ctx.rec
            .and_then(|r| r.overflow.get(&(ccnid, fork)))
            .unwrap_or(&empty)
    };
    let geo = vol.geometry();
    let mut incomplete = false;
    let mut known_intact = false;
    let (size, extents, scored) = if content.is_compressed() {
        let live_attr = if a.use_live_trees {
            vol.attribute(ccnid, DECMPFS_ATTR).ok().flatten()
        } else {
            None
        };
        let attr = live_attr
            .filter(|v| v.starts_with(b"fpmc"))
            .or_else(|| ctx.rec.and_then(|r| r.decmpfs.get(&ccnid).cloned()));
        match attr.and_then(|v| compress::header(&v).ok().map(|h| (v, h))) {
            Some((v, h)) => {
                m.insert(
                    "compression".into(),
                    json!({"type": h.compression_type, "attr_hex": to_hex(&v)}),
                );
                if h.compression().uses_resource_fork() {
                    let (runs, w) =
                        geo.fork_runs(tree, ccnid, FORK_RSRC, &content.rsrc, extra(FORK_RSRC));
                    incomplete |= !w.is_empty();
                    m.insert("rsrc_extents".into(), runs_json(&runs));
                    m.insert("rsrc_size".into(), json!(content.rsrc.logical_size));
                    (h.uncompressed_size, Vec::new(), runs)
                } else {
                    known_intact = true;
                    (h.uncompressed_size, Vec::new(), Vec::new())
                }
            }
            None => {
                m.insert("decmpfs_missing".into(), json!(true));
                let (runs, w) =
                    geo.fork_runs(tree, ccnid, FORK_DATA, &content.data, extra(FORK_DATA));
                incomplete |= !w.is_empty();
                (content.data.logical_size, runs.clone(), runs)
            }
        }
    } else {
        let (runs, w) = geo.fork_runs(tree, ccnid, FORK_DATA, &content.data, extra(FORK_DATA));
        incomplete |= !w.is_empty();
        if content.rsrc.logical_size > 0 {
            m.insert("rsrc_size".into(), json!(content.rsrc.logical_size));
        }
        (content.data.logical_size, runs.clone(), runs)
    };
    if incomplete {
        m.insert("extents_incomplete".into(), json!(true));
    }
    if kind == EntryKind::Symlink && size <= 1024 && !extents.is_empty() {
        let mut b = vec![0u8; size as usize];
        if bib_fs::read_from_extents(vol.device().as_ref(), &extents, size, 0, &mut b).is_ok() {
            m.insert("link_target".into(), json!(String::from_utf8_lossy(&b)));
        }
    }
    let health = if !a.deleted || size == 0 || known_intact {
        RecoveryHealth::Intact
    } else {
        ctx.bitmap
            .map(|bm| score_extents(bm, &scored))
            .unwrap_or_default()
    };
    for (k, v) in a.extra {
        m.insert(k.into(), v);
    }
    FsEntry {
        id: a.id,
        parent_id: a.parent_id,
        name: a.name,
        path: a.path,
        kind,
        size,
        created: ts(f.dates.create),
        modified: ts(f.dates.content_mod),
        accessed: ts(f.dates.access),
        deleted: a.deleted,
        source: a.source,
        health,
        extents,
        fs_meta: Value::Object(m),
    }
}

/// The root directory entry.
pub(crate) fn root_entry(ix: &Index, label: Option<&str>) -> FsEntry {
    let rec = ix
        .folders
        .get(&CNID_ROOT)
        .map(|f| f.rec.clone())
        .unwrap_or_default();
    let mut extra = Vec::new();
    if let Some(l) = label {
        extra.push(("volume_name", json!(l)));
    }
    folder_entry(
        Args {
            id: u64::from(CNID_ROOT),
            parent_id: None,
            parent_cnid: CNID_ROOT_PARENT,
            name: String::new(),
            path: "/".into(),
            deleted: false,
            source: EntrySource::Live,
            use_live_trees: true,
            extra,
        },
        &FolderRec {
            folder_id: CNID_ROOT,
            ..rec
        },
    )
}

pub(crate) fn orphan_entry() -> FsEntry {
    FsEntry {
        id: ORPHAN_ID,
        parent_id: None,
        name: ORPHAN_DIR.trim_start_matches('/').into(),
        path: ORPHAN_DIR.into(),
        kind: EntryKind::Directory,
        health: RecoveryHealth::Unknown,
        fs_meta: json!({"synthetic": true}),
        ..FsEntry::default()
    }
}

/// Emits the folders and files of one catalog view. `now` is `None` for the live
/// state; for a history view, items absent from `now` are reported deleted with
/// `deleted_source`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_view(
    ctx: &Ctx<'_>,
    tree: &BTree,
    paths: &mut Paths,
    now: Option<&ItemIds>,
    deleted_source: EntrySource,
    label: Option<&str>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let ix = ctx.index;
    let history = now.is_some();
    // Which folders to emit.
    let mut wanted: HashSet<u32> = HashSet::new();
    if opts.include_live {
        wanted.extend(ix.folders.keys().copied());
    } else {
        let mut starts: Vec<u32> = ix.deleted_parents.iter().copied().collect();
        starts.extend(
            ix.folders
                .iter()
                .filter(|(_, f)| f.deleted)
                .map(|(c, _)| *c),
        );
        for s in starts {
            let mut cur = s;
            let mut steps = 0;
            while cur != CNID_ROOT && steps < MAX_CHAIN && wanted.insert(cur) {
                steps += 1;
                match ix.folders.get(&cur) {
                    Some(f) => cur = f.parent,
                    None => break,
                }
            }
        }
    }
    // Real folder records before ones rebuilt from thread records, then by CNID: when
    // two live folders collide on one path, the plain name goes to the same one on
    // every scan.
    let mut wanted: Vec<u32> = wanted.into_iter().collect();
    wanted.sort_by_key(|c| (ix.folders.get(c).is_none_or(|f| f.synthesized), *c));
    let mut placed: Vec<(usize, String, u32, Placed)> = Vec::new();
    for c in wanted {
        if c == CNID_ROOT {
            continue;
        }
        if let Some(p) = paths.place_folder(ix, c) {
            placed.push((p.path.matches('/').count(), p.path.clone(), c, p));
        }
    }
    let unknown_file_parent = ix
        .file_parents
        .iter()
        .any(|&p| p != CNID_ROOT && !ix.hidden.contains(&p) && !ix.folders.contains_key(&p));
    em.push(root_entry(ix, label), opts)?;
    if paths.orphan_used || unknown_file_parent {
        em.push(orphan_entry(), opts)?;
    }
    placed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, path, c, p) in placed {
        let Some(f) = ix.folders.get(&c) else {
            continue;
        };
        let mut extra = Vec::new();
        if f.synthesized {
            extra.push(("from_thread", json!(true)));
        }
        let deleted = history && f.deleted;
        em.push(
            folder_entry(
                Args {
                    id: f.id,
                    parent_id: p.parent_id,
                    parent_cnid: f.parent,
                    name: p.name,
                    path,
                    deleted,
                    source: if deleted {
                        deleted_source
                    } else {
                        EntrySource::Live
                    },
                    use_live_trees: true,
                    extra,
                },
                &f.rec,
            ),
            opts,
        )?;
    }
    // Files: emit directly from the buffered records when they fit in memory, else
    // stream them in a single coalesced pass over the leaves.
    if let Some(files) = &ix.files {
        let total = files.len() as u64;
        for (i, item) in files.iter().enumerate() {
            if i.is_multiple_of(256) {
                opts.check_cancelled()?;
                em.progress("files", i as u64, total);
            }
            emit_view_file(
                ctx,
                paths,
                now,
                deleted_source,
                opts,
                em,
                item.parent_id,
                &item.name,
                &item.rec,
            )?;
        }
        em.progress("files", total, total);
    } else {
        let total = ix.leaves.len() as u64;
        let mut visited = 0u64;
        tree.for_each_selected_node(&ix.leaves, &mut |_n, bytes| {
            if visited.is_multiple_of(64) {
                opts.check_cancelled()?;
                em.progress("files", visited, total);
            }
            visited += 1;
            let Ok(node) = Node::parse(bytes) else {
                return Ok(true);
            };
            if node.desc.kind != KIND_LEAF {
                return Ok(true);
            }
            for r in 0..node.len() {
                let Some((key, CatalogRecord::File(f), _)) =
                    node.record(r).and_then(|b| parse_record_at(b, 0))
                else {
                    continue;
                };
                let name = key.display_name();
                emit_view_file(
                    ctx,
                    paths,
                    now,
                    deleted_source,
                    opts,
                    em,
                    key.parent_id,
                    &name,
                    &f,
                )?;
            }
            Ok(true)
        })?;
        em.progress("files", total, total);
    }
    em.flush();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_view_file(
    ctx: &Ctx<'_>,
    paths: &mut Paths,
    now: Option<&ItemIds>,
    deleted_source: EntrySource,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
    parent_id: u32,
    raw_name: &str,
    f: &FileRec,
) -> Result<(), BibFsError> {
    let ix = ctx.index;
    if ix.hidden.contains(&parent_id) || f.file_id < CNID_ROOT {
        return Ok(());
    }
    let (id, deleted) = classify(now, f.file_id, f.dates.create, false);
    if !opts.include_live && !deleted {
        return Ok(());
    }
    let (ppath, pid) = paths.place_parent(ix, parent_id);
    let (name, path) = if deleted {
        let path = join(&ppath, raw_name);
        (raw_name.to_string(), path)
    } else {
        paths.claim_file(&ppath, raw_name, id)
    };
    let e = file_entry(
        ctx,
        Args {
            id,
            parent_id: Some(pid),
            parent_cnid: parent_id,
            name,
            path,
            deleted,
            source: if deleted {
                deleted_source
            } else {
                EntrySource::Live
            },
            use_live_trees: id == u64::from(f.file_id),
            extra: Vec::new(),
        },
        f,
    );
    em.push(e, opts)
}

/// A recovered item chosen for emission.
struct Del<'a> {
    id: u64,
    found: &'a Found,
    old_gen: bool,
}

/// A recovered folder (or one rebuilt from a thread record).
#[derive(Debug, Clone)]
struct DelFolder {
    id: u64,
    parent: u32,
    name: String,
    rec: FolderRec,
    source: EntrySource,
    origin: String,
    from_thread: bool,
    old_gen: bool,
}

/// Emits recovered (deleted) items of the current state, with any live ancestors and
/// `/$Orphans` they need.
///
/// With `only`, files are (re-)placed only when their CNID is in it (the CNIDs changed
/// since the last flush and everything below them, see [`Recovered::take_affected`]),
/// so an incremental flush costs `O(Δ)` file placements; folders are always indexed
/// (files under unchanged folders still need their paths).
pub(crate) fn emit_recovered(
    ctx: &Ctx<'_>,
    rec: &Recovered,
    paths: &mut Paths,
    only: Option<&HashSet<u32>>,
    opts: &ScanOptions,
    em: &mut Emitter<'_>,
) -> Result<(), BibFsError> {
    let ix = ctx.index;
    let next_cnid = ctx.vol.header().next_catalog_id;
    let mut dels: Vec<Del<'_>> = Vec::new();
    let hidden = |p: u32| ix.hidden.contains(&p);
    for (&(key_cnid, _), copies) in &rec.items {
        let is_folder = copies
            .first()
            .is_some_and(|f| matches!(f.rec, CatalogRecord::Folder(_)));
        if !is_folder && only.is_some_and(|o| !o.contains(&key_cnid)) {
            continue;
        }
        let Some(f) = Recovered::best(copies, &hidden) else {
            continue;
        };
        let cnid = f.cnid();
        if cnid == CNID_ROOT {
            continue;
        }
        let create = f.create_date();
        let folder = matches!(f.rec, CatalogRecord::Folder(_));
        let distinct = match ix.ids.get(&cnid) {
            Some(&c) if c == (create, folder) => continue, // a stale copy of a live item
            Some(_) => true,
            None => false,
        };
        dels.push(Del {
            id: if distinct {
                gen_id(cnid, create)
            } else {
                u64::from(cnid)
            },
            found: f,
            old_gen: distinct || cnid >= next_cnid,
        });
    }
    if dels.is_empty() {
        return Ok(());
    }
    // Two earlier generations of one CNID share an id: keep the newest copy, so the
    // choice does not depend on hash order (and stays stable across incremental
    // flushes).
    dels.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| b.found.rank().cmp(&a.found.rank()))
            .then_with(|| a.found.key.name.cmp(&b.found.key.name))
            .then_with(|| a.found.key.parent_id.cmp(&b.found.key.parent_id))
    });
    dels.dedup_by_key(|d| d.id);
    em.begin_pass();
    // Recovered folders by CNID (current-generation copies win).
    let mut dfolders: HashMap<u32, DelFolder> = HashMap::new();
    for d in &dels {
        if let CatalogRecord::Folder(fr) = &d.found.rec {
            let df = DelFolder {
                id: d.id,
                parent: d.found.key.parent_id,
                name: d.found.key.display_name(),
                rec: fr.clone(),
                source: d.found.source,
                origin: d.found.origin.clone(),
                from_thread: false,
                old_gen: d.old_gen,
            };
            match dfolders.get(&fr.folder_id) {
                Some(old) if !old.old_gen || d.old_gen => {}
                _ => {
                    dfolders.insert(fr.folder_id, df);
                }
            }
        }
    }
    // Parents known only through thread records.
    let live_folder =
        |c: u32| c == CNID_ROOT || (ix.folders.contains_key(&c) && !ix.hidden.contains(&c));
    let mut work: Vec<u32> = dels.iter().map(|d| d.found.key.parent_id).collect();
    let mut steps = 0usize;
    while let Some(p) = work.pop() {
        steps += 1;
        if steps > 1 << 20 {
            break;
        }
        if p < CNID_ROOT || live_folder(p) || ix.hidden.contains(&p) || dfolders.contains_key(&p) {
            continue;
        }
        let Some(t) = rec.threads.get(&p).or_else(|| ix.threads.get(&p)) else {
            continue;
        };
        dfolders.insert(
            p,
            DelFolder {
                id: if ix.ids.contains_key(&p) {
                    thread_id(p)
                } else {
                    u64::from(p)
                },
                parent: t.parent_id,
                name: crate::catalog::decode_name(&t.name),
                rec: FolderRec {
                    folder_id: p,
                    ..FolderRec::default()
                },
                source: EntrySource::DeletedOrphan,
                origin: "thread record".into(),
                from_thread: true,
                old_gen: false,
            },
        );
        work.push(t.parent_id);
    }
    // Place recovered folders.
    let mut placer = DelPlacer {
        ix,
        dfolders: &dfolders,
        memo: HashMap::new(),
        visiting: HashSet::new(),
        live_needed: Vec::new(),
        orphan: false,
    };
    let mut folder_out: Vec<(usize, String, u32, u64)> = Vec::new();
    for &c in dfolders.keys() {
        if only.is_some_and(|o| !o.contains(&c)) {
            continue;
        }
        let (path, pid) = placer.place(paths, c, 0);
        folder_out.push((path.matches('/').count(), path, c, pid.unwrap_or(ORPHAN_ID)));
    }
    let mut file_out: Vec<(String, u64, &Del<'_>)> = Vec::new();
    for d in &dels {
        if let CatalogRecord::File(_) = d.found.rec {
            let (pp, pid) = placer.parent(paths, d.found.key.parent_id, d.old_gen, 0);
            file_out.push((join(&pp, &d.found.key.display_name()), pid, d));
        }
    }
    // Live ancestors and /$Orphans first.
    if !em.emitted(u64::from(CNID_ROOT)) {
        em.push(root_entry(ix, None), opts)?;
    }
    if (placer.orphan || paths.orphan_used) && !em.emitted(ORPHAN_ID) {
        em.push(orphan_entry(), opts)?;
    }
    let live_needed = std::mem::take(&mut placer.live_needed);
    let mut chain_out: Vec<(usize, String, u32, Placed)> = Vec::new();
    let mut in_chain: HashSet<u32> = HashSet::new();
    for c in live_needed {
        let mut cur = c;
        let mut steps = 0;
        while cur != CNID_ROOT && steps < MAX_CHAIN {
            steps += 1;
            let Some(f) = ix.folders.get(&cur) else { break };
            if em.emitted(f.id) || in_chain.contains(&cur) {
                break;
            }
            let Some(p) = paths.place_folder(ix, cur) else {
                break;
            };
            in_chain.insert(cur);
            chain_out.push((p.path.matches('/').count(), p.path.clone(), cur, p));
            cur = f.parent;
        }
    }
    if paths.orphan_used && !em.emitted(ORPHAN_ID) {
        em.push(orphan_entry(), opts)?;
    }
    chain_out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, path, c, p) in chain_out {
        let Some(f) = ix.folders.get(&c) else {
            continue;
        };
        em.push(
            folder_entry(
                Args {
                    id: f.id,
                    parent_id: p.parent_id,
                    parent_cnid: f.parent,
                    name: p.name,
                    path,
                    deleted: false,
                    source: EntrySource::Live,
                    use_live_trees: true,
                    extra: Vec::new(),
                },
                &f.rec,
            ),
            opts,
        )?;
    }
    folder_out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, path, c, pid) in folder_out {
        let Some(df) = dfolders.get(&c) else { continue };
        if em.is_current(df.id, &place_sig(&path, Some(pid), df.from_thread, 0)) {
            continue;
        }
        let mut extra = vec![("origin", json!(df.origin))];
        if df.from_thread {
            extra.push(("from_thread", json!(true)));
            // A placeholder: the folder record itself may still turn up.
            extra.push(("synthetic", json!(true)));
        }
        if df.old_gen {
            extra.push(("earlier_generation", json!(true)));
        }
        em.push(
            folder_entry(
                Args {
                    id: df.id,
                    parent_id: Some(pid),
                    parent_cnid: df.parent,
                    name: df.name.clone(),
                    path,
                    deleted: true,
                    source: df.source,
                    use_live_trees: false,
                    extra,
                },
                &df.rec,
            ),
            opts,
        )?;
    }
    for (path, pid, d) in file_out {
        let CatalogRecord::File(fr) = &d.found.rec else {
            continue;
        };
        let content = fork_content(
            [
                (fr.data.logical_size, &fr.data.extents[..]),
                (fr.rsrc.logical_size, &fr.rsrc.extents[..]),
            ],
            d.found.order,
            overflow_hint(rec, fr.file_id),
        );
        if em.is_current(d.id, &place_sig(&path, Some(pid), false, content)) {
            continue;
        }
        let mut extra = vec![("origin", json!(d.found.origin))];
        if d.old_gen {
            extra.push(("earlier_generation", json!(true)));
        }
        let e = file_entry(
            ctx,
            Args {
                id: d.id,
                parent_id: Some(pid),
                parent_cnid: d.found.key.parent_id,
                name: d.found.key.display_name(),
                path,
                deleted: true,
                source: d.found.source,
                use_live_trees: d.id == u64::from(fr.file_id),
                extra,
            },
            fr,
        );
        em.push_extra(e, content, opts)?;
    }
    em.flush();
    Ok(())
}

/// Recovered extents-overflow / decmpfs records known for a file (content may improve
/// when more of them turn up during a sweep): their start blocks and extents, hashed.
fn overflow_hint(rec: &Recovered, cnid: u32) -> u64 {
    let mut words = Vec::new();
    for fork in [FORK_DATA, FORK_RSRC] {
        for (start, extents) in rec.overflow.get(&(cnid, fork)).into_iter().flatten() {
            words.push(u64::from(fork) << 32 | u64::from(*start));
            words.extend(
                extents
                    .iter()
                    .map(|e| u64::from(e.start_block) << 32 | u64::from(e.block_count)),
            );
        }
    }
    if let Some(d) = rec.decmpfs.get(&cnid) {
        words.push(bib_io::bytes::fnv64(&[d]));
    }
    bib_io::bytes::fnv64_words(&words)
}

/// Places recovered folders, preferring live parents for current-generation items and
/// recovered parents for items of an earlier generation.
struct DelPlacer<'a> {
    ix: &'a Index,
    dfolders: &'a HashMap<u32, DelFolder>,
    memo: HashMap<u32, (String, Option<u64>)>,
    visiting: HashSet<u32>,
    live_needed: Vec<u32>,
    orphan: bool,
}

impl DelPlacer<'_> {
    /// `(path, parent id)` of recovered folder `c`.
    fn place(&mut self, paths: &mut Paths, c: u32, depth: usize) -> (String, Option<u64>) {
        if let Some(x) = self.memo.get(&c) {
            return x.clone();
        }
        let Some(df) = self.dfolders.get(&c) else {
            self.orphan = true;
            return (ORPHAN_DIR.into(), Some(ORPHAN_ID));
        };
        self.visiting.insert(c);
        let (pp, pid) = self.parent(paths, df.parent, df.old_gen, depth + 1);
        self.visiting.remove(&c);
        let out = (join(&pp, &df.name), Some(pid));
        if pid == ORPHAN_ID {
            self.orphan = true;
        }
        self.memo.insert(c, out.clone());
        out
    }

    /// `(path, id)` of the parent folder `p` of a recovered item.
    fn parent(&mut self, paths: &mut Paths, p: u32, old_gen: bool, depth: usize) -> (String, u64) {
        if p == CNID_ROOT {
            return ("/".into(), u64::from(CNID_ROOT));
        }
        if depth > 256 {
            self.orphan = true;
            return (ORPHAN_DIR.into(), ORPHAN_ID);
        }
        let live = !self.ix.hidden.contains(&p) && self.ix.folders.contains_key(&p);
        let dead = self.dfolders.contains_key(&p);
        let use_dead = dead && (old_gen || !live);
        if use_dead && self.visiting.contains(&p) {
            // A cycle among recovered folders.
            self.orphan = true;
            return (ORPHAN_DIR.into(), ORPHAN_ID);
        }
        if use_dead {
            let (path, _) = self.place(paths, p, depth);
            let id = self.dfolders.get(&p).map(|d| d.id).unwrap_or(ORPHAN_ID);
            return (path, id);
        }
        if live {
            if let (Some(pl), Some(f)) = (paths.place_folder(self.ix, p), self.ix.folders.get(&p)) {
                self.live_needed.push(p);
                return (pl.path, f.id);
            }
        }
        self.orphan = true;
        (ORPHAN_DIR.into(), ORPHAN_ID)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A live chain `/name/name/...` of `n` folders, CNIDs 16.., each inside the last.
    fn chain(n: u32, name: &str) -> Index {
        let mut ix = Index::default();
        for i in 0..n {
            let c = 16 + i;
            ix.folders.insert(
                c,
                FolderInfo {
                    parent: if i == 0 { CNID_ROOT } else { c - 1 },
                    name: name.to_string(),
                    rec: FolderRec::default(),
                    synthesized: false,
                    id: u64::from(c),
                    deleted: false,
                },
            );
        }
        ix
    }

    #[test]
    fn deep_folder_chains_are_re_rooted_and_bounded() {
        // Short names: the depth limit re-roots under /$Orphans.
        let ix = chain(300, "d");
        let mut paths = Paths::default();
        for i in 0..300u32 {
            let p = paths.place_folder(&ix, 16 + i).unwrap();
            let depth = p.path.matches('/').count();
            assert!(depth <= MAX_DEPTH + 1, "{depth}");
            if i < MAX_DEPTH as u32 {
                assert!(!p.path.starts_with(ORPHAN_DIR), "{i}: {}", p.path);
                assert_eq!(depth, i as usize + 1);
            }
            if i == MAX_DEPTH as u32 {
                assert_eq!(p.path, format!("{ORPHAN_DIR}/d"));
                assert_eq!(p.parent_id, Some(ORPHAN_ID));
            }
        }
        assert!(paths.orphan_used);

        // Long names, placed deepest first: every path stays under MAX_PATH_BYTES, so
        // the memo grows linearly, not quadratically.
        let n = 6000u32;
        let name = "x".repeat(31);
        let ix = chain(n, &name);
        let mut paths = Paths::default();
        for c in (16..16 + n).rev().chain(16..16 + n) {
            let p = paths.place_folder(&ix, c).unwrap();
            assert!(p.path.len() <= MAX_PATH_BYTES, "{} bytes", p.path.len());
        }
        let total: usize = paths.memo.values().map(|p| p.path.len()).sum();
        assert!(paths.depth.values().all(|d| *d <= MAX_DEPTH));
        assert!(total <= n as usize * MAX_PATH_BYTES);
    }
}
