//! Ready-made synthetic APFS scenarios with their expected contents.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use fs_apfs::types::JKey;
use fs_apfs::MemoryBlockDevice;

use crate::builder::{BuilderOptions, CommitInfo, ContainerBuilder};
use crate::encode::random_bytes;
use crate::fs::{CompressionAlgo, ExtentModel, Layout, VolumeBuilder};
use crate::gpt::{wrap_in_gpt, PARTITION_START_LBA, SECTOR};

/// Name of the volume in every fixture.
pub const VOLUME_NAME: &str = "RescueTest";
/// Password of the encrypted fixtures.
pub const PASSWORD: &str = "correct horse battery staple";
/// Personal recovery key of the encrypted fixture.
pub const RECOVERY_KEY: &str = "QWER-TYUI-OPAS-DFGH-JKLZ-XCVB";

/// A generated image plus everything a test needs to know about it.
#[derive(Debug, Clone)]
pub struct Fixture {
    /// Disk image bytes (GPT disk, or bare container when `container_offset == 0`).
    pub image: Vec<u8>,
    /// Byte offset of the container within `image`.
    pub container_offset: u64,
    /// Container size in bytes.
    pub container_len: u64,
    /// Block size.
    pub block_size: u32,
    /// Volume name.
    pub volume_name: String,
    /// Regular files expected in the newest checkpoint (path -> contents).
    pub files: BTreeMap<String, Vec<u8>>,
    /// Directories expected in the newest checkpoint.
    pub dirs: BTreeSet<String>,
    /// Symbolic links expected in the newest checkpoint (path -> target).
    pub symlinks: BTreeMap<String, String>,
    /// Hard links `(path, other path)` expected to share an inode.
    pub hardlinks: Vec<(String, String)>,
    /// Extended attributes `(path, name) -> value`.
    pub xattrs: BTreeMap<(String, String), Vec<u8>>,
    /// Files that were deleted (path -> contents at deletion time).
    pub deleted: BTreeMap<String, Vec<u8>>,
    /// Physical extents of deleted files (container block numbers).
    pub deleted_extents: BTreeMap<String, Vec<ExtentModel>>,
    /// Physical extents of live files.
    pub extents: BTreeMap<String, Vec<ExtentModel>>,
    /// Every commit, oldest first.
    pub commits: Vec<CommitInfo>,
    /// Orphaned fs-tree leaf blocks (container block numbers) holding deleted records.
    pub orphan_leaf_blocks: Vec<u64>,
    /// Blocks deliberately corrupted (container block numbers).
    pub corrupted_blocks: Vec<u64>,
    /// Simulated unreadable byte ranges within `image`.
    pub bad_ranges: Vec<Range<u64>>,
    /// Transaction id the reader is expected to mount.
    pub expected_xid: u64,
    /// Password of an encrypted volume.
    pub password: Option<String>,
    /// Personal recovery key of an encrypted volume.
    pub recovery_key: Option<String>,
    /// Snapshots `(name, xid)`.
    pub snapshots: Vec<(String, u64)>,
    /// Files only recoverable from orphaned metadata (path -> contents), in
    /// `recovered_volume` (or the fixture's volume).
    pub recovered: BTreeMap<String, Vec<u8>>,
    /// Name of a volume that only survives as orphaned metadata.
    pub recovered_volume: Option<String>,
}

impl Fixture {
    /// The container bytes (a partition image).
    pub fn container_bytes(&self) -> &[u8] {
        let s = self.container_offset as usize;
        &self.image[s..s + self.container_len as usize]
    }

    /// An in-memory device over the whole image.
    pub fn device(&self) -> MemoryBlockDevice {
        MemoryBlockDevice::new(self.image.clone())
    }

    /// Absolute byte offset of container block `block` within the image.
    pub fn block_offset(&self, block: u64) -> u64 {
        self.container_offset + block * u64::from(self.block_size)
    }

    /// Writes the image to `path` (for manual inspection).
    pub fn write_to(&self, path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
        std::fs::write(path, &self.image)
    }
}

struct Expect {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    symlinks: BTreeMap<String, String>,
    hardlinks: Vec<(String, String)>,
    xattrs: BTreeMap<(String, String), Vec<u8>>,
}

impl Expect {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            symlinks: BTreeMap::new(),
            hardlinks: Vec::new(),
            xattrs: BTreeMap::new(),
        }
    }

    fn dir(&mut self, v: &mut VolumeBuilder, path: &str) {
        v.mkdir(path);
        let mut acc = String::new();
        for c in path.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(c);
            self.dirs.insert(acc.clone());
        }
    }

    fn file(
        &mut self,
        cb: &mut ContainerBuilder,
        v: &mut VolumeBuilder,
        path: &str,
        data: Vec<u8>,
        layout: Layout,
    ) {
        if let Some((d, _)) = path.rsplit_once('/') {
            self.dir(v, d);
        }
        v.add_file(cb, path, &data, layout);
        self.files.insert(path.to_owned(), data);
    }
}

fn text(seed: u64, lines: usize) -> Vec<u8> {
    let mut s = String::new();
    for i in 0..lines {
        s.push_str(&format!(
            "line {i:05} of document {seed}: the quick brown fox jumps over the lazy dog\n"
        ));
    }
    s.into_bytes()
}

fn new_builder(block_count: u64) -> (ContainerBuilder, VolumeBuilder) {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, VOLUME_NAME, true);
    v.max_leaf_records = 12;
    v.max_index_records = 6;
    v.omap_max_leaf_entries = 8;
    (cb, v)
}

/// Populates the standard tree: nested folders, contiguous / fragmented / sparse /
/// compressed / empty files, Unicode names, a symlink, a hard link and xattrs.
fn populate_standard(cb: &mut ContainerBuilder, v: &mut VolumeBuilder) -> Expect {
    let mut e = Expect::new();
    e.dir(v, "Empty Folder");
    e.file(
        cb,
        v,
        "Documents/readme.txt",
        b"APFS Rescue synthetic fixture.\nPlain text.\n".to_vec(),
        Layout::Contiguous,
    );
    e.file(
        cb,
        v,
        "Documents/Projects/alpha/notes.md",
        b"# Alpha\n\n- one\n- two\n".to_vec(),
        Layout::Contiguous,
    );
    e.file(
        cb,
        v,
        "Documents/Projects/alpha/data.bin",
        random_bytes(1, 200 * 1024),
        Layout::Contiguous,
    );
    e.file(
        cb,
        v,
        "Documents/Projects/beta/deep/deeper/deepest/leaf.txt",
        b"deepest leaf\n".to_vec(),
        Layout::Contiguous,
    );
    e.file(
        cb,
        v,
        "Media/fragmented.bin",
        random_bytes(2, 300 * 1024 + 123),
        Layout::Fragmented(7),
    );
    e.file(
        cb,
        v,
        "Media/photo.raw",
        random_bytes(3, 64 * 1024),
        Layout::Fragmented(3),
    );
    e.file(cb, v, "empty.txt", Vec::new(), Layout::Contiguous);
    e.file(
        cb,
        v,
        "Unicode Names/café ünïcödé.txt",
        "unicode name\n".as_bytes().to_vec(),
        Layout::Contiguous,
    );
    for i in 0..40 {
        e.file(
            cb,
            v,
            &format!("Many/file-{i:03}.txt"),
            text(100 + i, 1 + (i as usize % 5)),
            Layout::Contiguous,
        );
    }
    // Sparse: 1 MiB with data at 64 KiB and 512 KiB.
    let c1 = random_bytes(4, 8192);
    let c2 = random_bytes(5, 5000);
    let size = 1 << 20;
    let mut expected = vec![0u8; size as usize];
    expected[65536..65536 + c1.len()].copy_from_slice(&c1);
    expected[524288..524288 + c2.len()].copy_from_slice(&c2);
    e.dir(v, "Media");
    v.add_sparse_file(cb, "Media/sparse.img", size, &[(65536, c1), (524288, c2)]);
    e.files.insert("Media/sparse.img".into(), expected);
    // decmpfs (zlib): inline and resource fork.
    e.dir(v, "Compressed");
    let small = b"compressible compressible compressible compressible\n".repeat(20);
    v.add_compressed_file(cb, "Compressed/inline.txt", &small);
    e.files.insert("Compressed/inline.txt".into(), small);
    let large = text(7, 3000);
    v.add_compressed_file(cb, "Compressed/large.txt", &large);
    e.files.insert("Compressed/large.txt".into(), large);
    // decmpfs (LZFSE): inline (type 11) and resource fork (type 12).
    let lz_small = b"lzfse lzfse lzfse lzfse lzfse lzfse lzfse lzfse\n".repeat(30);
    v.add_compressed_file_with(
        cb,
        "Compressed/lzfse-inline.txt",
        &lz_small,
        CompressionAlgo::Lzfse,
    );
    e.files
        .insert("Compressed/lzfse-inline.txt".into(), lz_small);
    let lz_large = text(11, 2500);
    v.add_compressed_file_with(
        cb,
        "Compressed/lzfse-large.txt",
        &lz_large,
        CompressionAlgo::Lzfse,
    );
    e.files
        .insert("Compressed/lzfse-large.txt".into(), lz_large);
    // Links and attributes.
    v.symlink(cb, "link-to-readme", "Documents/readme.txt");
    e.symlinks
        .insert("link-to-readme".into(), "Documents/readme.txt".into());
    v.hardlink("Documents/readme.txt", "Documents/readme-hardlink.txt");
    let readme = e.files["Documents/readme.txt"].clone();
    e.files
        .insert("Documents/readme-hardlink.txt".into(), readme);
    e.hardlinks.push((
        "Documents/readme.txt".into(),
        "Documents/readme-hardlink.txt".into(),
    ));
    v.set_xattr(
        cb,
        "Documents/readme.txt",
        "com.example.small",
        b"hello xattr",
    );
    e.xattrs.insert(
        ("Documents/readme.txt".into(), "com.example.small".into()),
        b"hello xattr".to_vec(),
    );
    let big = random_bytes(6, 6000);
    v.set_xattr(cb, "Media/photo.raw", "com.example.big", &big);
    e.xattrs
        .insert(("Media/photo.raw".into(), "com.example.big".into()), big);
    e
}

fn finish(cb: ContainerBuilder, v: &VolumeBuilder, e: Expect, gpt: bool) -> Fixture {
    let mut extents = BTreeMap::new();
    for p in e.files.keys() {
        extents.insert(p.clone(), v.file_extents(p));
    }
    let container = cb.bytes().to_vec();
    let container_len = container.len() as u64;
    let (image, container_offset) = if gpt {
        (
            wrap_in_gpt(&container, *b"APFSRescue-Disk!", *b"APFSRescue-Part!"),
            PARTITION_START_LBA * SECTOR,
        )
    } else {
        (container, 0)
    };
    let commits = cb.commits().to_vec();
    Fixture {
        image,
        container_offset,
        container_len,
        block_size: cb.block_size(),
        volume_name: v.name.clone(),
        files: e.files,
        dirs: e.dirs,
        symlinks: e.symlinks,
        hardlinks: e.hardlinks,
        xattrs: e.xattrs,
        deleted: BTreeMap::new(),
        deleted_extents: BTreeMap::new(),
        extents,
        expected_xid: commits.last().map(|c| c.xid).unwrap_or(0),
        commits,
        orphan_leaf_blocks: Vec::new(),
        corrupted_blocks: Vec::new(),
        bad_ranges: Vec::new(),
        password: None,
        recovery_key: None,
        snapshots: Vec::new(),
        recovered: BTreeMap::new(),
        recovered_volume: None,
    }
}

/// Standard GPT disk: an empty format checkpoint (xid 1) followed by a checkpoint
/// (xid 2) holding nested folders, multi-extent fragmented files, a sparse file,
/// zlib-compressed files, a symlink, a hard link and inline + stream xattrs, in
/// multi-level fs-tree and object-map B-trees.
pub fn standard() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    cb.commit(&mut [&mut v]);
    let e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    finish(cb, &v, e, true)
}

/// Same contents as [`standard`] but as a bare container (partition) image.
pub fn standard_raw_container() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    let e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    finish(cb, &v, e, false)
}

/// Multi-checkpoint container: base content at xid 1, a `Projects` tree created at
/// xid 2 and deleted at xid 3. All three checkpoints remain in the descriptor ring and
/// the object maps keep historical `(oid, xid)` entries (as a snapshot would).
pub fn multi_checkpoint() -> Fixture {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, VOLUME_NAME, true);
    v.max_leaf_records = 8;
    v.max_index_records = 4;
    v.keep_omap_history = true;
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "Base/keep.txt",
        b"present in every checkpoint\n".to_vec(),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    let mut created = BTreeMap::new();
    for (p, d) in [
        ("Projects/notes.txt", b"created at xid 2\n".to_vec()),
        ("Projects/Secret/plan.txt", text(9, 40)),
        ("Projects/Secret/budget.bin", random_bytes(10, 40_000)),
    ] {
        v.add_file(&mut cb, p, &d, Layout::Fragmented(2));
        created.insert(p.to_owned(), d);
    }
    let mut deleted_extents = BTreeMap::new();
    for p in created.keys() {
        deleted_extents.insert(p.clone(), v.file_extents(p));
    }
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Projects");
    cb.commit(&mut [&mut v]);
    let mut f = finish(cb, &v, e, true);
    f.deleted = created;
    f.deleted_extents = deleted_extents;
    f
}

/// Container whose deleted files survive only as orphaned fs-tree leaf nodes in
/// unallocated space: `Doomed/` is created at xid 1, deleted at xid 2, and five more
/// checkpoints push xid 1 out of the descriptor ring.
pub fn orphaned_leaves() -> Fixture {
    orphaned_leaves_with_id().0
}

/// [`orphaned_leaves`] plus the inode number of the `Doomed` directory.
fn orphaned_leaves_with_id() -> (Fixture, u64) {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, VOLUME_NAME, true);
    v.max_leaf_records = 6;
    v.max_index_records = 4;
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "Keep/a.txt",
        b"kept file\n".to_vec(),
        Layout::Contiguous,
    );
    e.file(
        &mut cb,
        &mut v,
        "Keep/b.bin",
        random_bytes(20, 9000),
        Layout::Contiguous,
    );
    let mut doomed = BTreeMap::new();
    for (p, d) in [
        ("Doomed/report.txt", text(21, 30)),
        ("Doomed/image.bin", random_bytes(22, 20_000)),
        ("Doomed/Sub/inner.txt", b"inner doomed file\n".to_vec()),
    ] {
        v.add_file(&mut cb, p, &d, Layout::Contiguous);
        doomed.insert(p.to_owned(), d);
    }
    let mut doomed_ids = BTreeSet::new();
    for p in ["Doomed", "Doomed/Sub"]
        .iter()
        .copied()
        .chain(doomed.keys().map(|s| s.as_str()))
    {
        if let Some(id) = v.lookup(p) {
            doomed_ids.insert(id);
        }
    }
    let mut deleted_extents = BTreeMap::new();
    for p in doomed.keys() {
        deleted_extents.insert(p.clone(), v.file_extents(p));
    }
    cb.commit(&mut [&mut v]);
    let first = cb.commits()[0].clone();
    v.remove(&mut cb, "Doomed");
    for _ in 0..6 {
        cb.commit(&mut [&mut v]);
    }
    let mut orphans = Vec::new();
    for layout in first.fs_trees.values() {
        for (_, paddr, keys) in &layout.leaves {
            let holds_doomed = keys.iter().any(|k| {
                JKey::parse(k)
                    .map(|h| doomed_ids.contains(&h.obj_id))
                    .unwrap_or(false)
            });
            if holds_doomed {
                orphans.push(*paddr);
            }
        }
    }
    let doomed_dir = doomed_ids.iter().copied().min().unwrap_or(0);
    let mut f = finish(cb, &v, e, true);
    f.deleted = doomed;
    f.deleted_extents = deleted_extents;
    f.orphan_leaf_blocks = orphans;
    (f, doomed_dir)
}

/// Quick-formatted disk: the GPT (primary and backup) and container block 0 are wiped,
/// while the checkpoint descriptor ring and all trees later on disk are intact.
pub fn quick_formatted() -> Fixture {
    let mut f = standard();
    let start = f.container_offset as usize;
    f.image[..start].fill(0);
    let n = f.image.len();
    f.image[n - 33 * SECTOR as usize..].fill(0);
    f.image[start..start + f.block_size as usize].fill(0);
    f.corrupted_blocks = vec![0];
    f
}

/// The newest checkpoint's container object map root is corrupted (bad checksum), so a
/// reader must fall back to the previous checkpoint (xid 1), which lacks one file.
pub fn corrupted_container_omap() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    let mut e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    v.add_file(
        &mut cb,
        "added-at-xid2.txt",
        b"only in xid 2\n",
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    let root = cb.commits()[1].container_omap.root_oid;
    let bs = cb.block_size() as usize;
    let off = root as usize * bs;
    cb.bytes_mut()[off + 200] ^= 0xFF;
    e.files.remove("added-at-xid2.txt");
    let mut f = finish(cb, &v, e, true);
    f.corrupted_blocks = vec![root];
    f.expected_xid = 1;
    f
}

/// One leaf of the newest volume object map is corrupted, so some fs-tree nodes cannot
/// be resolved. Readers must report errors (never panic) and still reach intact nodes.
pub fn corrupted_volume_omap() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    v.omap_max_leaf_entries = 4;
    let e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    let layout = cb.commits()[0]
        .volume_omaps
        .values()
        .next()
        .cloned()
        .unwrap_or_default();
    // Corrupt the last leaf (keeps the fs-tree root mapping, which sorts first, intact).
    let (_, paddr, _) = layout.leaves.last().cloned().expect("omap has leaves");
    let bs = cb.block_size() as usize;
    let off = paddr as usize * bs;
    cb.bytes_mut()[off + 100] ^= 0x5A;
    let mut f = finish(cb, &v, e, true);
    f.corrupted_blocks = vec![paddr];
    f
}

/// Standard disk with simulated bad sectors: one 512-byte sector inside the second
/// extent of `Media/fragmented.bin`, and the whole block of the last fs-tree leaf.
/// Use with [`crate::FaultyBlockDevice`] and `fs_apfs::TolerantBlockDevice`.
pub fn bad_sectors() -> Fixture {
    let mut f = standard();
    let ext = f.extents["Media/fragmented.bin"][1];
    let sector = f.block_offset(ext.phys) + 4096 + 512;
    let leaf = f
        .commits
        .last()
        .and_then(|c| c.fs_trees.values().next())
        .and_then(|t| t.leaves.last())
        .map(|l| l.1)
        .expect("fs-tree leaf");
    let leaf_off = f.block_offset(leaf);
    f.bad_ranges = vec![
        sector..sector + 512,
        leaf_off..leaf_off + u64::from(f.block_size),
    ];
    f.corrupted_blocks = vec![leaf];
    f
}

/// Removes every record whose key matches `doomed` from the table of contents of the
/// last commit's file-system leaves, leaving the key and value bytes behind as free
/// space: exactly what APFS does when it deletes records from a node in place.
fn drop_records_in_place(cb: &mut ContainerBuilder, doomed: &dyn Fn(&[u8]) -> bool) -> Vec<u64> {
    let bs = cb.block_size() as usize;
    let leaves: Vec<u64> = cb
        .commits()
        .last()
        .map(|c| {
            c.fs_trees
                .values()
                .flat_map(|t| t.leaves.iter().map(|l| l.1))
                .collect()
        })
        .unwrap_or_default();
    let mut touched = Vec::new();
    for paddr in leaves {
        let off = paddr as usize * bs;
        let mut node = cb.bytes()[off..off + bs].to_vec();
        let nkeys = u32::from_le_bytes(node[36..40].try_into().unwrap()) as usize;
        let toc_off = u16::from_le_bytes(node[40..42].try_into().unwrap()) as usize;
        let toc_len = u16::from_le_bytes(node[42..44].try_into().unwrap()) as usize;
        let toc = 56 + toc_off;
        let key_start = toc + toc_len;
        let mut kept: Vec<[u8; 8]> = Vec::new();
        for i in 0..nkeys {
            let e: [u8; 8] = node[toc + i * 8..toc + i * 8 + 8].try_into().unwrap();
            let k_off = u16::from_le_bytes([e[0], e[1]]) as usize;
            let k_len = u16::from_le_bytes([e[2], e[3]]) as usize;
            let key = &node[key_start + k_off..key_start + k_off + k_len];
            if !doomed(key) {
                kept.push(e);
            }
        }
        if kept.len() == nkeys {
            continue;
        }
        for i in 0..nkeys {
            let e = kept.get(i).copied().unwrap_or([0; 8]);
            node[toc + i * 8..toc + i * 8 + 8].copy_from_slice(&e);
        }
        node[36..40].copy_from_slice(&(kept.len() as u32).to_le_bytes());
        fs_apfs::checksum::set_block_checksum(&mut node);
        cb.write_at_block(paddr, &node);
        touched.push(paddr);
    }
    touched
}

/// Snapshot recovery: `Photos/` exists at xid 1, a snapshot captures it, then it is
/// deleted and five more checkpoints push xid 1 out of the checkpoint ring. Only the
/// snapshot (which pins the old tree, object-map entries and data) still holds it.
pub fn snapshots() -> Fixture {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, VOLUME_NAME, true);
    v.max_leaf_records = 8;
    v.max_index_records = 4;
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "Base/keep.txt",
        b"kept across the snapshot\n".to_vec(),
        Layout::Contiguous,
    );
    let mut photos = BTreeMap::new();
    for (p, d) in [
        ("Photos/2025/beach.raw", random_bytes(40, 30_000)),
        ("Photos/2025/notes.txt", text(41, 20)),
        ("Photos/cover.raw", random_bytes(42, 9_000)),
    ] {
        v.add_file(&mut cb, p, &d, Layout::Fragmented(2));
        photos.insert(p.to_owned(), d);
    }
    cb.commit(&mut [&mut v]);
    let name = "com.apple.TimeMachine.2026-01-01-120000.local";
    let snap_xid = v.snapshot(&mut cb, name);
    v.remove(&mut cb, "Photos");
    e.file(
        &mut cb,
        &mut v,
        "Base/after.txt",
        b"written after the snapshot\n".to_vec(),
        Layout::Contiguous,
    );
    for _ in 0..5 {
        cb.commit(&mut [&mut v]);
    }
    let mut f = finish(cb, &v, e, true);
    f.deleted = photos;
    f.snapshots = vec![(name.to_owned(), snap_xid)];
    f
}

/// A volume with native encryption (password + personal recovery key): the standard
/// tree (zlib and LZFSE files included), plus `Secret/deleted.bin`, deleted at xid 3 and
/// then pushed out of the checkpoint ring so only its encrypted orphaned leaves remain.
pub fn encrypted() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    v.encrypt(PASSWORD, Some(RECOVERY_KEY));
    let mut e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    let secret = random_bytes(50, 50_000);
    v.add_file(&mut cb, "Secret/deleted.bin", &secret, Layout::Contiguous);
    e.file(
        &mut cb,
        &mut v,
        "Secret/plan.txt",
        b"the plan stays\n".to_vec(),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Secret/deleted.bin");
    for _ in 0..5 {
        cb.commit(&mut [&mut v]);
    }
    let mut f = finish(cb, &v, e, true);
    f.password = Some(PASSWORD.into());
    f.recovery_key = Some(RECOVERY_KEY.into());
    f.deleted.insert("Secret/deleted.bin".into(), secret);
    f
}

/// An encrypted volume whose key-encryption keys are wrapped by Secure Enclave
/// hardware (as on an Apple silicon Mac's internal disk): no password can unlock it.
pub fn hardware_locked() -> Fixture {
    let (mut cb, mut v) = new_builder(1024);
    v.encrypt_hardware_bound();
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "Users/me/secret.txt",
        b"sealed by the Secure Enclave\n".to_vec(),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    finish(cb, &v, e, true)
}

/// A quick-formatted disk: the standard container was erased by writing a brand-new,
/// empty container (new UUID, volume `Fresh`) over it. The old volume superblock,
/// object map and trees are still on disk after the new container's few blocks, and
/// the old files whose blocks were not reused are recoverable.
pub fn reformatted() -> Fixture {
    let (mut old_cb, mut old_v) = new_builder(4096);
    let old = populate_standard(&mut old_cb, &mut old_v);
    old_cb.commit(&mut [&mut old_v]);
    let old_bytes = old_cb.bytes().to_vec();
    let mut cb = ContainerBuilder::new_over(
        BuilderOptions {
            block_count: 4096,
            uuid: *b"BIB-Reformatted!",
            ..Default::default()
        },
        old_bytes,
    );
    let mut v = VolumeBuilder::new(&mut cb, "Fresh", true);
    // Formatting generates new UUIDs.
    v.uuid = *b"BIB-Fresh-Volume";
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "welcome.txt",
        b"a brand new volume\n".to_vec(),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    let reused = cb.high_water();
    let mut recovered = BTreeMap::new();
    for (p, data) in &old.files {
        let ext = old_v.file_extents(p);
        let plain = !ext.is_empty() && ext.iter().all(|x| x.phys == 0 || x.phys >= reused);
        if plain && !p.starts_with("Compressed/") && !old.hardlinks.iter().any(|(_, b)| b == p) {
            recovered.insert(p.clone(), data.clone());
        }
    }
    let mut f = finish(cb, &v, e, true);
    f.recovered = recovered;
    f.recovered_volume = Some(VOLUME_NAME.into());
    f
}

/// The container object map is destroyed in every checkpoint, so no volume can be
/// found through it. The volume superblock, its object map and its tree are intact:
/// a deep scan re-opens the volume from its carved superblock.
pub fn lost_container_omap() -> Fixture {
    let (mut cb, mut v) = new_builder(4096);
    let e = populate_standard(&mut cb, &mut v);
    cb.commit(&mut [&mut v]);
    cb.commit(&mut [&mut v]);
    let bs = cb.block_size() as usize;
    let mut corrupted = Vec::new();
    for c in cb.commits().to_vec() {
        let paddr = c.container_omap_phys;
        let off = paddr as usize * bs;
        cb.bytes_mut()[off + 64..off + 72].fill(0xEE);
        corrupted.push(paddr);
    }
    let mut f = finish(cb, &v, e, true);
    f.recovered = f.files.clone();
    f.recovered.remove("Documents/readme-hardlink.txt");
    f.recovered_volume = Some(VOLUME_NAME.into());
    f.corrupted_blocks = corrupted;
    f
}

/// `Notes/gone.txt` was deleted in place: its records were dropped from the newest
/// leaves' tables of contents (their bytes linger as free space) and its blocks were
/// freed. Nothing but those stale bytes and the extent-reference tree remembers it.
pub fn stale_records() -> Fixture {
    let (mut cb, mut v) = new_builder(2048);
    let mut e = Expect::new();
    e.file(
        &mut cb,
        &mut v,
        "Notes/keep.txt",
        b"still here\n".to_vec(),
        Layout::Contiguous,
    );
    let gone = text(60, 120);
    let gone_id = v.add_file(&mut cb, "Notes/gone.txt", &gone, Layout::Fragmented(2));
    let gone_ext = v.file_extents("Notes/gone.txt");
    let notes = v.lookup("Notes").expect("Notes exists");
    cb.commit(&mut [&mut v]);
    drop_records_in_place(&mut cb, &|key: &[u8]| {
        let Ok(h) = fs_apfs::types::JKey::parse(key) else {
            return false;
        };
        let is_drec = h.obj_id == notes
            && h.kind == fs_apfs::types::j_type::DIR_REC
            && key.windows(8).any(|w| w == b"gone.txt");
        h.obj_id == gone_id || is_drec
    });
    for x in &gone_ext {
        cb.free_blocks_now(x.phys, x.len.div_ceil(4096));
    }
    let mut f = finish(cb, &v, e, true);
    f.files.remove("Notes/gone.txt");
    f.deleted.insert("Notes/gone.txt".into(), gone);
    f.deleted_extents.insert("Notes/gone.txt".into(), gone_ext);
    f
}

/// Like [`orphaned_leaves`], but the orphaned leaf holding the `Doomed` directory's own
/// inode record is gone too: the surviving children must be placed under the orphan
/// directory, grouped by their lost parent and keeping the `Sub/inner.txt` structure.
pub fn orphaned_lost_parent() -> Fixture {
    let (mut f, doomed_dir) = orphaned_leaves_with_id();
    let first = f.commits.first().cloned().unwrap_or_default();
    let bs = f.block_size as usize;
    let mut wiped = Vec::new();
    for layout in first.fs_trees.values() {
        for (_, paddr, keys) in &layout.leaves {
            let holds_dir_inode = keys.iter().any(|k| {
                fs_apfs::types::JKey::parse(k).is_ok_and(|h| {
                    h.obj_id == doomed_dir && h.kind == fs_apfs::types::j_type::INODE
                })
            });
            if holds_dir_inode {
                let off = f.container_offset as usize + *paddr as usize * bs;
                f.image[off..off + bs].fill(0);
                wiped.push(*paddr);
            }
        }
    }
    assert!(!wiped.is_empty(), "the Doomed inode record was in a leaf");
    f.orphan_leaf_blocks.retain(|b| !wiped.contains(b));
    f.corrupted_blocks = wiped;
    f
}
