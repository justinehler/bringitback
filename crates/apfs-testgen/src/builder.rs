//! Container-level image builder: block allocation, B-tree writing, object maps,
//! space manager and the checkpoint descriptor / data rings.

use std::collections::{BTreeMap, BTreeSet};

use fs_apfs::types::{
    obj_type, BTREE_PHYSICAL, BTREE_SEQUENTIAL_INSERT, CHECKPOINT_MAP_LAST, NX_INCOMPAT_VERSION2,
    NX_MAGIC, NX_MAX_FILE_SYSTEMS, OID_NX_SUPERBLOCK,
};

use crate::encode::{
    encode_node, finish_object, node_bytes_needed, node_capacity, put_bytes, put_obj_header,
    put_u16, put_u32, put_u64, NodeMeta, TreeParams, TreeStats,
};
use crate::fs::{EncryptionModel, VolumeBuilder};

/// Key/value pairs of one B-tree node.
type Entries = Vec<(Vec<u8>, Vec<u8>)>;
/// A node waiting to be serialized: (entries, level, oid, paddr, is_root).
type PendingNode = (Entries, u16, u64, u64, bool);

/// Ephemeral oid of the space manager.
pub const SPACEMAN_OID: u64 = 1024;
/// Ephemeral oid of the reaper.
pub const REAPER_OID: u64 = 1025;
/// First virtual oid handed out.
pub const FIRST_VIRTUAL_OID: u64 = 1026;

/// Geometry and layout options for a container.
#[derive(Debug, Clone)]
pub struct BuilderOptions {
    /// Block size (only 4096 is exercised).
    pub block_size: u32,
    /// Number of blocks in the container.
    pub block_count: u64,
    /// Blocks in the checkpoint descriptor ring (2 per checkpoint).
    pub desc_blocks: u32,
    /// Blocks in the checkpoint data ring (2 per checkpoint).
    pub data_blocks: u32,
    /// Container UUID.
    pub uuid: [u8; 16],
    /// Maximum entries per object-map leaf (forces multi-level object maps when small).
    pub omap_max_leaf_entries: usize,
    /// Keep superseded container object-map entries (as if retained by a snapshot).
    pub keep_omap_history: bool,
}

impl Default for BuilderOptions {
    fn default() -> Self {
        Self {
            block_size: 4096,
            block_count: 4096,
            desc_blocks: 8,
            data_blocks: 16,
            uuid: *b"APFSRescue-Cntnr",
            omap_max_leaf_entries: usize::MAX,
            keep_omap_history: false,
        }
    }
}

/// Where the nodes of a tree written in a commit live.
#[derive(Debug, Clone, Default)]
pub struct TreeLayout {
    /// Object id of the root.
    pub root_oid: u64,
    /// `(oid, paddr, level)` of every node, root last.
    pub nodes: Vec<(u64, u64, u16)>,
    /// Leaf nodes: `(oid, paddr, keys in the leaf)`.
    pub leaves: Vec<(u64, u64, Vec<Vec<u8>>)>,
}

/// Record of one commit (checkpoint).
#[derive(Debug, Clone, Default)]
pub struct CommitInfo {
    /// Transaction id.
    pub xid: u64,
    /// Physical blocks of metadata written by this commit.
    pub metadata_blocks: Vec<u64>,
    /// Per-volume file-system tree layouts (by volume oid).
    pub fs_trees: BTreeMap<u64, TreeLayout>,
    /// Per-volume object-map tree layouts.
    pub volume_omaps: BTreeMap<u64, TreeLayout>,
    /// Per-volume `omap_phys_t` address.
    pub volume_omap_phys: BTreeMap<u64, u64>,
    /// Per-volume superblock address.
    pub volume_superblocks: BTreeMap<u64, u64>,
    /// Container object-map tree layout.
    pub container_omap: TreeLayout,
    /// Container `omap_phys_t` address.
    pub container_omap_phys: u64,
    /// Descriptor slot of the checkpoint superblock.
    pub desc_slot: u32,
    /// Space-manager bitmap blocks written by this commit (one per chunk).
    pub bitmap_blocks: Vec<u64>,
}

/// Builds an APFS container image in memory.
#[derive(Debug, Clone)]
pub struct ContainerBuilder {
    pub(crate) opts: BuilderOptions,
    pub(crate) bytes: Vec<u8>,
    allocated: Vec<bool>,
    next_block: u64,
    pub(crate) next_oid: u64,
    next_xid: u64,
    desc_next: u32,
    data_next: u32,
    prev_metadata: Vec<u64>,
    container_omap_history: Vec<(u64, u64, u64)>,
    commits: Vec<CommitInfo>,
    pinned: BTreeSet<u64>,
    keybags: Option<KeybagBlocks>,
}

/// Where the keybags of an encrypted container live.
#[derive(Debug, Clone)]
struct KeybagBlocks {
    container: u64,
    volumes: BTreeMap<[u8; 16], u64>,
}

impl ContainerBuilder {
    /// Creates an empty (all-zero) container.
    pub fn new(opts: BuilderOptions) -> Self {
        let bs = opts.block_size as usize;
        let count = opts.block_count as usize;
        let mut allocated = vec![false; count];
        let fixed = 1 + opts.desc_blocks as usize + opts.data_blocks as usize;
        for a in allocated.iter_mut().take(fixed) {
            *a = true;
        }
        Self {
            bytes: vec![0u8; bs * count],
            allocated,
            next_block: fixed as u64,
            next_oid: FIRST_VIRTUAL_OID,
            next_xid: 1,
            desc_next: 0,
            data_next: 0,
            prev_metadata: Vec::new(),
            container_omap_history: Vec::new(),
            commits: Vec::new(),
            pinned: BTreeSet::new(),
            keybags: None,
            opts,
        }
    }

    /// Creates a new, empty container written over the bytes of an existing image, as
    /// a quick format (`newfs_apfs` / Disk Utility "Erase") does: the new container
    /// allocates from the start of the disk and leaves everything else untouched.
    pub fn new_over(opts: BuilderOptions, mut old: Vec<u8>) -> Self {
        let mut cb = Self::new(opts);
        old.resize(cb.bytes.len(), 0);
        // newfs zeroes the superblock and checkpoint areas only.
        let fixed = (1 + cb.opts.desc_blocks as usize + cb.opts.data_blocks as usize)
            * cb.opts.block_size as usize;
        if let Some(head) = old.get_mut(..fixed) {
            head.fill(0);
        }
        cb.bytes = old;
        cb
    }

    /// The next block the allocator will hand out.
    pub fn high_water(&self) -> u64 {
        self.next_block
    }

    /// Frees blocks and rewrites the last commit's allocation bitmaps to match, as if the
    /// space manager had already processed the deletion.
    pub fn free_blocks_now(&mut self, start: u64, n: u64) {
        self.free_blocks(start, n);
        let Some(last) = self.commits.last().cloned() else {
            return;
        };
        let bs = self.opts.block_size as usize;
        let per_chunk = (bs * 8) as u64;
        for (i, &bm) in last.bitmap_blocks.iter().enumerate() {
            let first = i as u64 * per_chunk;
            let count = per_chunk.min(self.opts.block_count - first);
            let mut bitmap = vec![0u8; bs];
            for b in 0..count {
                if self.is_allocated(first + b) {
                    bitmap[(b / 8) as usize] |= 1 << (b % 8);
                }
            }
            self.write_at_block(bm, &bitmap);
        }
    }

    /// Block size.
    pub fn block_size(&self) -> u32 {
        self.opts.block_size
    }

    /// Commits made so far.
    pub fn commits(&self) -> &[CommitInfo] {
        &self.commits
    }

    /// Transaction id the next commit will use.
    pub fn next_xid(&self) -> u64 {
        self.next_xid
    }

    /// Allocates a fresh virtual object id.
    pub fn alloc_oid(&mut self) -> u64 {
        let o = self.next_oid;
        self.next_oid += 1;
        o
    }

    /// Allocates `n` contiguous blocks (never reusing freed space, so old data stays
    /// intact on disk).
    pub fn alloc_blocks(&mut self, n: u64) -> u64 {
        let start = self.next_block;
        assert!(
            start + n <= self.opts.block_count,
            "container full: need {n} blocks at {start}"
        );
        for b in start..start + n {
            self.allocated[b as usize] = true;
        }
        self.next_block += n;
        start
    }

    /// Leaves `n` blocks unallocated (creates fragmentation gaps).
    pub fn skip_blocks(&mut self, n: u64) {
        self.next_block += n;
    }

    /// Marks blocks as free in the allocation bitmap (contents are left untouched).
    pub fn free_blocks(&mut self, start: u64, n: u64) {
        for b in start..start + n {
            if let Some(a) = self.allocated.get_mut(b as usize) {
                *a = false;
            }
        }
    }

    /// `true` if the block is currently allocated.
    pub fn is_allocated(&self, block: u64) -> bool {
        self.allocated.get(block as usize).copied().unwrap_or(false)
    }

    /// Writes data at block `paddr` (may span several blocks).
    pub fn write_at_block(&mut self, paddr: u64, data: &[u8]) {
        let off = (paddr * u64::from(self.opts.block_size)) as usize;
        put_bytes(&mut self.bytes, off, data);
    }

    /// Mutable access to the container bytes (for corruption fixtures).
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Container bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn alloc_meta(&mut self, list: &mut Vec<u64>) -> u64 {
        let b = self.alloc_blocks(1);
        list.push(b);
        b
    }

    /// Writes a B-tree. Virtual trees get fresh oids for non-root nodes (the root keeps
    /// `root_oid`) and their `(oid, paddr)` pairs are returned for the object map.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_tree(
        &mut self,
        params: &TreeParams,
        xid: u64,
        root_oid: Option<u64>,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        max_leaf_entries: usize,
        max_index_entries: usize,
        meta: &mut Vec<u64>,
    ) -> TreeLayout {
        let physical = params.storage == obj_type::OBJ_PHYSICAL;
        let mut layout = TreeLayout::default();
        let stats_base = TreeStats {
            longest_key: entries
                .iter()
                .map(|(k, _)| k.len() as u32)
                .max()
                .unwrap_or(0),
            longest_val: entries
                .iter()
                .map(|(_, v)| v.len() as u32)
                .max()
                .unwrap_or(0),
            key_count: entries.len() as u64,
            node_count: 0,
        };
        // Pack the current level into node-sized groups.
        let pack = |items: &[(Vec<u8>, Vec<u8>)],
                    max: usize,
                    root_fits: bool,
                    leaf: bool|
         -> Vec<std::ops::Range<usize>> {
            if root_fits {
                return std::iter::once(0..items.len()).collect();
            }
            let mut groups = Vec::new();
            let mut start = 0;
            while start < items.len() {
                let mut end = start;
                while end < items.len()
                    && end - start < max
                    && node_bytes_needed(params, &items[start..=end], leaf)
                        <= node_capacity(params, false)
                {
                    end += 1;
                }
                assert!(end > start, "B-tree entry too large for a node");
                groups.push(start..end);
                start = end;
            }
            groups
        };
        let mut level: u16 = 0;
        let mut items = entries;
        let mut all_nodes: Vec<PendingNode> = Vec::new();
        loop {
            let max = if level == 0 {
                max_leaf_entries
            } else {
                max_index_entries
            };
            let root_fits = items.len() <= max
                && node_bytes_needed(params, &items, level == 0) <= node_capacity(params, true);
            let groups = pack(&items, max, root_fits, level == 0);
            let is_root_level = groups.len() == 1;
            let mut next = Vec::new();
            for g in groups {
                let group: Vec<_> = items[g].to_vec();
                let paddr = self.alloc_meta(meta);
                let oid = if is_root_level {
                    root_oid.unwrap_or(paddr)
                } else if physical {
                    paddr
                } else {
                    self.alloc_oid()
                };
                let first_key = group.first().map(|(k, _)| k.clone()).unwrap_or_default();
                next.push((first_key, oid.to_le_bytes().to_vec()));
                all_nodes.push((group, level, oid, paddr, is_root_level));
            }
            if is_root_level {
                break;
            }
            items = next;
            level += 1;
        }
        let node_count = all_nodes.len() as u64;
        for (group, lvl, oid, paddr, is_root) in all_nodes {
            let stats = TreeStats {
                node_count,
                ..stats_base
            };
            let p = if lvl > 0 && params.fixed.is_some() {
                // Index nodes of fixed-size trees hold 8-byte child oids.
                TreeParams {
                    fixed: params.fixed.map(|(k, _)| (k, 8)),
                    ..*params
                }
            } else {
                *params
            };
            let block = encode_node(
                &p,
                NodeMeta {
                    oid,
                    xid,
                    level: lvl,
                    is_root,
                },
                &group,
                Some(stats),
            );
            // btree_info_t must describe leaf value sizes even when the root is an index.
            let mut block = block;
            if is_root && params.fixed.is_some() {
                let info = block.len() - fs_apfs::types::BTREE_INFO_SIZE;
                put_u32(
                    &mut block,
                    info + 12,
                    params.fixed.map(|(_, v)| v as u32).unwrap_or(0),
                );
                finish_object(&mut block);
            }
            self.write_at_block(paddr, &block);
            if lvl == 0 {
                layout
                    .leaves
                    .push((oid, paddr, group.iter().map(|(k, _)| k.clone()).collect()));
            }
            layout.nodes.push((oid, paddr, lvl));
            if is_root {
                layout.root_oid = oid;
            }
        }
        layout
    }

    /// Writes an object map (`omap_phys_t` + tree) holding `entries` `(oid, xid, paddr)`.
    pub(crate) fn write_omap(
        &mut self,
        xid: u64,
        entries: Vec<(u64, u64, u64)>,
        max_leaf_entries: usize,
        meta: &mut Vec<u64>,
    ) -> (u64, TreeLayout) {
        self.write_omap_flags(xid, entries, max_leaf_entries, 0, meta)
    }

    /// Like [`write_omap`](Self::write_omap), with `ov_flags` on every mapping.
    pub(crate) fn write_omap_flags(
        &mut self,
        xid: u64,
        mut entries: Vec<(u64, u64, u64)>,
        max_leaf_entries: usize,
        val_flags: u32,
        meta: &mut Vec<u64>,
    ) -> (u64, TreeLayout) {
        entries.sort();
        entries.dedup_by_key(|e| (e.0, e.1));
        let kv: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|&(oid, x, paddr)| {
                let mut k = vec![0u8; 16];
                put_u64(&mut k, 0, oid);
                put_u64(&mut k, 8, x);
                let mut v = vec![0u8; 16];
                put_u32(&mut v, 0, val_flags);
                put_u32(&mut v, 4, self.opts.block_size);
                put_u64(&mut v, 8, paddr);
                (k, v)
            })
            .collect();
        let params = TreeParams {
            storage: obj_type::OBJ_PHYSICAL,
            subtype: obj_type::OMAP,
            // As written by Apple's implementation for object maps.
            tree_flags: BTREE_PHYSICAL | BTREE_SEQUENTIAL_INSERT,
            fixed: Some((16, 16)),
            block_size: self.opts.block_size as usize,
        };
        let layout = self.write_tree(&params, xid, None, kv, max_leaf_entries, 64, meta);
        let phys = self.alloc_meta(meta);
        let mut b = vec![0u8; self.opts.block_size as usize];
        put_obj_header(
            &mut b,
            phys,
            xid,
            obj_type::OMAP | obj_type::OBJ_PHYSICAL,
            0,
        );
        put_u32(&mut b, 40, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u32(&mut b, 44, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u64(&mut b, 48, layout.root_oid);
        finish_object(&mut b);
        self.write_at_block(phys, &b);
        (phys, layout)
    }

    /// Writes a physical, variable-size B-tree (extent-reference and snapshot trees)
    /// holding `entries` sorted by key.
    pub(crate) fn write_physical_tree(
        &mut self,
        xid: u64,
        subtype: u32,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        meta: &mut Vec<u64>,
    ) -> u64 {
        let params = TreeParams {
            storage: obj_type::OBJ_PHYSICAL,
            subtype,
            tree_flags: BTREE_PHYSICAL,
            fixed: None,
            block_size: self.opts.block_size as usize,
        };
        self.write_tree(&params, xid, None, entries, usize::MAX, 64, meta)
            .root_oid
    }

    /// Keeps the metadata blocks of the last commit allocated forever (a snapshot
    /// references them).
    pub fn pin_last_commit(&mut self) {
        let blocks = self
            .commits
            .last()
            .map(|c| c.metadata_blocks.clone())
            .unwrap_or_default();
        for b in blocks {
            if let Some(a) = self.allocated.get_mut(b as usize) {
                *a = true;
            }
            self.pinned.insert(b);
        }
    }

    /// Writes a new checkpoint containing `volumes` and returns its transaction id.
    pub fn commit(&mut self, volumes: &mut [&mut VolumeBuilder]) -> u64 {
        let xid = self.next_xid;
        self.next_xid += 1;
        let bs = self.opts.block_size as usize;
        // Metadata of the previous checkpoint is released once this one is written.
        let prev = std::mem::take(&mut self.prev_metadata);
        for b in prev {
            if !self.pinned.contains(&b) {
                self.free_blocks(b, 1);
            }
        }
        let mut meta = Vec::new();
        let mut info = CommitInfo {
            xid,
            ..Default::default()
        };
        let mut nx_omap_entries = Vec::new();
        let mut fs_oids = Vec::new();
        for vol in volumes.iter_mut() {
            let w = vol.write(self, xid, &mut meta);
            nx_omap_entries.push((vol.vol_oid, xid, w.superblock_paddr));
            fs_oids.push(vol.vol_oid);
            info.fs_trees.insert(vol.vol_oid, w.fs_tree);
            info.volume_omaps.insert(vol.vol_oid, w.omap_tree);
            info.volume_omap_phys.insert(vol.vol_oid, w.omap_phys);
            info.volume_superblocks
                .insert(vol.vol_oid, w.superblock_paddr);
        }
        let encrypted: Vec<([u8; 16], EncryptionModel)> = volumes
            .iter()
            .filter_map(|v| v.encryption().map(|e| (v.uuid, e.clone())))
            .collect();
        let keylocker = self.write_keybags(xid, &encrypted);
        if self.opts.keep_omap_history {
            self.container_omap_history
                .extend(nx_omap_entries.iter().copied());
            nx_omap_entries = self.container_omap_history.clone();
        }
        let (omap_phys, omap_layout) = self.write_omap(
            xid,
            nx_omap_entries,
            self.opts.omap_max_leaf_entries,
            &mut meta,
        );
        info.container_omap = omap_layout;
        info.container_omap_phys = omap_phys;

        // Space manager: one chunk-info block plus one bitmap block per chunk.
        let blocks_per_chunk = (bs * 8) as u64;
        let chunk_count = self.opts.block_count.div_ceil(blocks_per_chunk);
        let cib = self.alloc_meta(&mut meta);
        let bitmaps: Vec<u64> = (0..chunk_count)
            .map(|_| self.alloc_meta(&mut meta))
            .collect();
        let mut cib_block = vec![0u8; bs];
        put_obj_header(
            &mut cib_block,
            cib,
            xid,
            obj_type::SPACEMAN_CIB | obj_type::OBJ_PHYSICAL,
            0,
        );
        put_u32(&mut cib_block, 32, 0);
        put_u32(&mut cib_block, 36, chunk_count as u32);
        let mut total_free = 0u64;
        for (i, &bm) in bitmaps.iter().enumerate() {
            let start = i as u64 * blocks_per_chunk;
            let count = blocks_per_chunk.min(self.opts.block_count - start);
            let mut bitmap = vec![0u8; bs];
            let mut free = 0u32;
            for b in 0..count {
                if self.is_allocated(start + b) {
                    bitmap[(b / 8) as usize] |= 1 << (b % 8);
                } else {
                    free += 1;
                }
            }
            total_free += u64::from(free);
            self.write_at_block(bm, &bitmap);
            let e = 40 + i * 32;
            put_u64(&mut cib_block, e, xid);
            put_u64(&mut cib_block, e + 8, start);
            put_u32(&mut cib_block, e + 16, count as u32);
            put_u32(&mut cib_block, e + 20, free);
            put_u64(&mut cib_block, e + 24, bm);
        }
        finish_object(&mut cib_block);
        self.write_at_block(cib, &cib_block);

        let addr_offset = 0x400u32;
        let mut sm = vec![0u8; bs];
        put_obj_header(
            &mut sm,
            SPACEMAN_OID,
            xid,
            obj_type::SPACEMAN | obj_type::OBJ_EPHEMERAL,
            0,
        );
        put_u32(&mut sm, 32, bs as u32);
        put_u32(&mut sm, 36, blocks_per_chunk as u32);
        put_u32(&mut sm, 40, ((bs - 40) / 32) as u32);
        put_u32(&mut sm, 44, ((bs - 40) / 8) as u32);
        put_u64(&mut sm, 48, self.opts.block_count);
        put_u64(&mut sm, 56, chunk_count);
        put_u32(&mut sm, 64, 1);
        put_u32(&mut sm, 68, 0);
        put_u64(&mut sm, 72, total_free);
        put_u32(&mut sm, 80, addr_offset);
        put_u32(&mut sm, 340, 0x400);
        put_u64(&mut sm, addr_offset as usize, cib);
        finish_object(&mut sm);

        let mut reaper = vec![0u8; bs];
        put_obj_header(
            &mut reaper,
            REAPER_OID,
            xid,
            obj_type::NX_REAPER | obj_type::OBJ_EPHEMERAL,
            0,
        );
        put_u64(&mut reaper, 32, 1); // nr_next_reap_id
        put_u32(&mut reaper, 64, 1); // nr_flags = NR_BHM_FLAG
        finish_object(&mut reaper);

        // Checkpoint data ring.
        let data_base = 1 + u64::from(self.opts.desc_blocks);
        let data_index = self.data_next;
        let sm_paddr = data_base + u64::from(self.data_next);
        self.data_next = (self.data_next + 1) % self.opts.data_blocks;
        let reaper_paddr = data_base + u64::from(self.data_next);
        self.data_next = (self.data_next + 1) % self.opts.data_blocks;
        self.write_at_block(sm_paddr, &sm);
        self.write_at_block(reaper_paddr, &reaper);

        // Checkpoint descriptor ring: one map block followed by the superblock.
        let desc_index = self.desc_next;
        let map_paddr = 1 + u64::from(self.desc_next);
        self.desc_next = (self.desc_next + 1) % self.opts.desc_blocks;
        let sb_slot = self.desc_next;
        let sb_paddr = 1 + u64::from(self.desc_next);
        self.desc_next = (self.desc_next + 1) % self.opts.desc_blocks;
        let mut map = vec![0u8; bs];
        put_obj_header(
            &mut map,
            map_paddr,
            xid,
            obj_type::CHECKPOINT_MAP | obj_type::OBJ_PHYSICAL,
            0,
        );
        put_u32(&mut map, 32, CHECKPOINT_MAP_LAST);
        put_u32(&mut map, 36, 2);
        for (i, (t, oid, paddr)) in [
            (obj_type::SPACEMAN, SPACEMAN_OID, sm_paddr),
            (obj_type::NX_REAPER, REAPER_OID, reaper_paddr),
        ]
        .into_iter()
        .enumerate()
        {
            let e = 40 + i * 40;
            put_u32(&mut map, e, t | obj_type::OBJ_EPHEMERAL);
            put_u32(&mut map, e + 8, bs as u32);
            put_u64(&mut map, e + 24, oid);
            put_u64(&mut map, e + 32, paddr);
        }
        finish_object(&mut map);
        self.write_at_block(map_paddr, &map);

        let mut nx = vec![0u8; bs];
        put_obj_header(
            &mut nx,
            OID_NX_SUPERBLOCK,
            xid,
            obj_type::NX_SUPERBLOCK | obj_type::OBJ_EPHEMERAL,
            0,
        );
        put_u32(&mut nx, 32, NX_MAGIC);
        put_u32(&mut nx, 36, bs as u32);
        put_u64(&mut nx, 40, self.opts.block_count);
        put_u64(&mut nx, 64, NX_INCOMPAT_VERSION2);
        put_bytes(&mut nx, 72, &self.opts.uuid);
        put_u64(&mut nx, 88, self.next_oid);
        // nx_ephemeral_info[0]: minimum block count, max ephemeral structures per volume,
        // version (same encoding as newfs_apfs).
        put_u64(&mut nx, 1312, (3 << 32) | (4 << 16) | 1);
        put_u64(&mut nx, 96, self.next_xid);
        put_u32(&mut nx, 104, self.opts.desc_blocks);
        put_u32(&mut nx, 108, self.opts.data_blocks);
        put_u64(&mut nx, 112, 1);
        put_u64(&mut nx, 120, data_base);
        put_u32(&mut nx, 128, self.desc_next);
        put_u32(&mut nx, 132, self.data_next);
        put_u32(&mut nx, 136, desc_index);
        put_u32(&mut nx, 140, 2);
        put_u32(&mut nx, 144, data_index);
        put_u32(&mut nx, 148, 2);
        put_u64(&mut nx, 152, SPACEMAN_OID);
        put_u64(&mut nx, 160, omap_phys);
        put_u64(&mut nx, 168, REAPER_OID);
        put_u32(&mut nx, 180, NX_MAX_FILE_SYSTEMS as u32);
        for (i, oid) in fs_oids.iter().enumerate() {
            put_u64(&mut nx, 184 + i * 8, *oid);
        }
        if let Some(kb) = keylocker {
            put_u64(&mut nx, 1264, fs_apfs::types::NX_CRYPTO_SW);
            put_u64(&mut nx, 1296, kb);
            put_u64(&mut nx, 1304, 1);
        }
        finish_object(&mut nx);
        self.write_at_block(sb_paddr, &nx);
        self.write_at_block(0, &nx);

        info.metadata_blocks = meta.clone();
        info.desc_slot = sb_slot;
        info.bitmap_blocks = bitmaps.clone();
        self.prev_metadata = meta;
        self.commits.push(info.clone());
        xid
    }

    /// Writes the container keybag (wrapped VEKs, volume keybag locations) and one
    /// volume keybag (password / recovery-key KEK records) per encrypted volume, each
    /// encrypted with AES-XTS keyed by the container or volume UUID. Returns the
    /// container keybag's block.
    fn write_keybags(&mut self, xid: u64, vols: &[([u8; 16], EncryptionModel)]) -> Option<u64> {
        use fs_apfs::crypto::{aes_wrap, pbkdf2_sha256};
        use fs_apfs::keybag::{
            encode_key_blob, KeyBlob, KB_TAG_VOLUME_KEY, KB_TAG_VOLUME_PASSPHRASE_HINT,
            KB_TAG_VOLUME_UNLOCK_RECORDS, PERSONAL_RECOVERY_KEY_UUID,
        };
        if vols.is_empty() {
            return None;
        }
        let container_kb = match &self.keybags {
            Some(k) => k.container,
            None => {
                let c = self.alloc_blocks(1);
                self.keybags = Some(KeybagBlocks {
                    container: c,
                    volumes: BTreeMap::new(),
                });
                c
            }
        };
        let kek_blob = |user: [u8; 16], secret: &str, e: &EncryptionModel, seed: u64| {
            let salt = crate::random_bytes(seed, 16);
            let mut dk = [0u8; 32];
            pbkdf2_sha256(secret.as_bytes(), &salt, e.iterations, &mut dk).expect("pbkdf2");
            let blob = KeyBlob {
                uuid: user,
                flags: [0; 8],
                wrapped: aes_wrap(&dk, &e.kek).expect("wrap KEK"),
                iterations: e.iterations,
                kdf_salt: salt,
                hmac_valid: true,
            };
            encode_key_blob(&blob, &[0x5A; 8], true)
        };
        let mut container_entries = Vec::new();
        for (n, (uuid, e)) in vols.iter().enumerate() {
            let existing = self
                .keybags
                .as_ref()
                .and_then(|k| k.volumes.get(uuid))
                .copied();
            let vol_kb = match existing {
                Some(p) => p,
                None => {
                    let p = self.alloc_blocks(1);
                    if let Some(k) = self.keybags.as_mut() {
                        k.volumes.insert(*uuid, p);
                    }
                    p
                }
            };
            let mut entries: Vec<([u8; 16], u16, Vec<u8>)> = Vec::new();
            if e.hardware_bound {
                // Wrapped by a Secure Enclave key: no PBKDF2 parameters at all.
                let blob = KeyBlob {
                    uuid: e.user_uuid,
                    flags: [0x10, 0, 0, 0, 0, 0, 0, 0],
                    wrapped: crate::random_bytes(0xAAAA + n as u64, 40),
                    iterations: 0,
                    kdf_salt: Vec::new(),
                    hmac_valid: true,
                };
                entries.push((
                    e.user_uuid,
                    KB_TAG_VOLUME_UNLOCK_RECORDS,
                    encode_key_blob(&blob, &[0x5A; 8], false),
                ));
            } else {
                entries.push((
                    e.user_uuid,
                    KB_TAG_VOLUME_UNLOCK_RECORDS,
                    kek_blob(e.user_uuid, &e.password, e, 0x5A17 + n as u64),
                ));
                if let Some(prk) = &e.recovery_key {
                    entries.push((
                        PERSONAL_RECOVERY_KEY_UUID,
                        KB_TAG_VOLUME_UNLOCK_RECORDS,
                        kek_blob(PERSONAL_RECOVERY_KEY_UUID, prk, e, 0x9E3 + n as u64),
                    ));
                }
            }
            if let Some(h) = &e.hint {
                entries.push((
                    e.user_uuid,
                    KB_TAG_VOLUME_PASSPHRASE_HINT,
                    h.as_bytes().to_vec(),
                ));
            }
            self.write_keybag(vol_kb, xid, obj_type::VOLUME_KEYBAG, uuid, &entries);
            let vek = KeyBlob {
                uuid: *uuid,
                flags: [0; 8],
                wrapped: aes_wrap(&e.kek, &e.vek).expect("wrap VEK"),
                iterations: 0,
                kdf_salt: Vec::new(),
                hmac_valid: true,
            };
            container_entries.push((
                *uuid,
                KB_TAG_VOLUME_KEY,
                encode_key_blob(&vek, &[0x3C; 8], false),
            ));
            let mut range = vec![0u8; 16];
            put_u64(&mut range, 0, vol_kb);
            put_u64(&mut range, 8, 1);
            container_entries.push((*uuid, KB_TAG_VOLUME_UNLOCK_RECORDS, range));
        }
        let cuuid = self.opts.uuid;
        self.write_keybag(
            container_kb,
            xid,
            obj_type::CONTAINER_KEYBAG,
            &cuuid,
            &container_entries,
        );
        Some(container_kb)
    }

    fn write_keybag(
        &mut self,
        paddr: u64,
        xid: u64,
        otype: u32,
        uuid: &[u8; 16],
        entries: &[([u8; 16], u16, Vec<u8>)],
    ) {
        let bs = self.opts.block_size as usize;
        let mut b = vec![0u8; bs];
        put_obj_header(&mut b, paddr, xid, otype, 0);
        put_u16(&mut b, 32, fs_apfs::keybag::APFS_KEYBAG_VERSION);
        put_u16(&mut b, 34, entries.len() as u16);
        let mut off = 48;
        for (u, tag, data) in entries {
            put_bytes(&mut b, off, u);
            put_u16(&mut b, off + 16, *tag);
            put_u16(&mut b, off + 18, data.len() as u16);
            put_bytes(&mut b, off + 24, data);
            off = (off + 24 + data.len()).div_ceil(16) * 16;
        }
        put_u32(&mut b, 36, (off - 48) as u32);
        finish_object(&mut b);
        fs_apfs::crypto::XtsKey::from_uuid(uuid)
            .expect("UUID key")
            .encrypt(&mut b, paddr * (bs as u64 / 512))
            .expect("block-sized keybag");
        self.write_at_block(paddr, &b);
    }
}
