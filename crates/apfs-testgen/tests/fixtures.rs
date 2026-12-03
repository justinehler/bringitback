//! Integration tests of fs-apfs against every synthetic fixture.

mod common;

use std::sync::Arc;

use apfs_testgen::{fixtures, FaultyBlockDevice};
use common::{open, verify_live_contents, volume};
use fs_apfs::btree::BTreeNode;
use fs_apfs::checksum::verify_block_checksum;
use fs_apfs::container::{ContainerLocation, OpenOptions};
use fs_apfs::gpt;
use fs_apfs::types::{obj_type, FsRecord, ObjPhys};
use fs_apfs::{ApfsContainer, BlockDevice, Error, MemoryBlockDevice, TolerantBlockDevice, Walk};

#[test]
fn standard_gpt_disk() {
    let f = fixtures::standard();
    let c = open(f.device());
    assert!(matches!(
        c.location(),
        ContainerLocation::GptPartition {
            index: 0,
            sector_size: 512,
            ..
        }
    ));
    assert_eq!(c.offset(), f.container_offset);
    let xids: Vec<u64> = c.checkpoints().iter().map(|cp| cp.xid).collect();
    assert_eq!(xids, vec![1, 2]);
    assert!(c
        .checkpoints()
        .iter()
        .all(|cp| cp.maps_valid && cp.mappings.len() == 2));
    assert_eq!(c.xid(), 2);
    assert!(verify_block_checksum(&c.read_block(0).unwrap()));

    let v = volume(&c, &f);
    verify_live_contents(&v, &f);

    // Multi-level trees.
    let fs = v.fs_tree().unwrap();
    assert!(
        fs.root().level() >= 2,
        "fs-tree depth {}",
        fs.root().level()
    );
    assert!(v.omap().unwrap().tree().root().level() >= 1);
    let mut nodes = 0;
    let errs = fs
        .for_each_node(|n| {
            assert!(verify_block_checksum(n.bytes()));
            nodes += 1;
            Ok(Walk::Continue)
        })
        .unwrap();
    assert!(errs.is_empty());
    assert_eq!(nodes as u64, fs.info().node_count);

    // Fragmented file: 7 non-contiguous extents, all allocated.
    let frag = v.resolve_path("Media/fragmented.bin").unwrap().unwrap();
    let ext = v.extents(frag.private_id).unwrap();
    assert_eq!(ext.len(), 7);
    let sm = c.spaceman().unwrap();
    for w in ext.windows(2) {
        let end = w[0].phys_block_num + w[0].len / 4096;
        assert!(w[1].phys_block_num > end, "extents are not contiguous");
        for gap in end..w[1].phys_block_num {
            assert!(!sm.is_allocated(gap).unwrap(), "gap block {gap} is free");
        }
    }
    for e in &ext {
        for b in 0..e.len / 4096 {
            assert!(sm.is_allocated(e.phys_block_num + b).unwrap());
        }
    }
    // Sparse file: explicit hole extent plus a missing-extent hole.
    let sparse = v.resolve_path("Media/sparse.img").unwrap().unwrap();
    let ext = v.extents(sparse.private_id).unwrap();
    assert_eq!(ext[0].phys_block_num, 0);
    assert!(sparse.sparse_bytes().unwrap() > 0);
    // Compression.
    for p in ["Compressed/inline.txt", "Compressed/large.txt"] {
        let i = v.resolve_path(p).unwrap().unwrap();
        assert!(i.is_compressed());
        assert!(v.open_inode(&i).unwrap().is_compressed());
    }
    // Case-insensitive and normalization-insensitive lookups.
    assert!(v
        .resolve_path("documents/PROJECTS/Alpha/NOTES.md")
        .unwrap()
        .is_some());
    let nfd = "Unicode Names/cafe\u{301} u\u{308}ni\u{308}co\u{308}de\u{301}.txt";
    assert!(v.resolve_path(nfd).unwrap().is_some());
    assert!(v.resolve_path("Documents/nope.txt").unwrap().is_none());
    assert_eq!(v.path_of(frag.id).unwrap(), "/Media/fragmented.bin");

    // Object maps: every entry resolves, historical listing works.
    for m in v.omap().unwrap().entries().unwrap() {
        assert_eq!(
            v.omap()
                .unwrap()
                .lookup(m.oid, m.xid)
                .unwrap()
                .unwrap()
                .paddr,
            m.paddr
        );
    }
    // The older checkpoint (xid 1) holds the empty, freshly formatted volume.
    let old = c.at_checkpoint(1).unwrap();
    let ov = old.volume(0).unwrap();
    assert_eq!(ov.read_dir(2).unwrap().len(), 0);
    assert!(ov.resolve_path("Documents").unwrap().is_none());
}

#[test]
fn standard_raw_container_and_partition_slice() {
    let f = fixtures::standard_raw_container();
    let c = open(f.device());
    assert_eq!(c.location(), ContainerLocation::Raw);
    verify_live_contents(&volume(&c, &f), &f);

    // The GPT fixture's partition, sliced out, opens as a raw container too.
    let g = fixtures::standard();
    let slice = MemoryBlockDevice::new(g.container_bytes().to_vec());
    let c = open(slice);
    assert_eq!(c.location(), ContainerLocation::Raw);
    verify_live_contents(&volume(&c, &g), &g);
}

#[test]
fn multi_checkpoint_history() {
    let f = fixtures::multi_checkpoint();
    let c = open(f.device());
    let xids: Vec<u64> = c.checkpoints().iter().map(|cp| cp.xid).collect();
    assert_eq!(xids, vec![1, 2, 3]);
    assert_eq!(c.xid(), 3);
    let v = volume(&c, &f);
    verify_live_contents(&v, &f);
    assert!(
        v.resolve_path("Projects").unwrap().is_none(),
        "deleted at xid 3"
    );

    // xid 2 still has the deleted tree, with intact contents.
    let c2 = c.at_checkpoint(2).unwrap();
    let v2 = volume(&c2, &f);
    for (p, data) in &f.deleted {
        let i = v2
            .resolve_path(p)
            .unwrap()
            .unwrap_or_else(|| panic!("{p} at xid 2"));
        assert_eq!(&v2.read_file(i.id, 1 << 30).unwrap(), data);
    }
    // xid 1 predates it.
    let v1 = volume(&c.at_checkpoint(1).unwrap(), &f);
    assert!(v1.resolve_path("Projects").unwrap().is_none());
    assert!(v1.resolve_path("Base/keep.txt").unwrap().is_some());
    // Explicit checkpoint selection.
    let c2b = ApfsContainer::open_with(
        Arc::new(f.device()),
        OpenOptions {
            checkpoint_xid: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(c2b.xid(), 2);

    // Historical object-map entries: the fs-tree root has one version per transaction.
    let root = v.superblock().root_tree_oid;
    let versions = v.omap().unwrap().versions(root).unwrap();
    assert_eq!(
        versions.iter().map(|m| m.xid).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(v.omap().unwrap().lookup(root, 2).unwrap().unwrap().xid, 2);
    assert!(v.omap().unwrap().lookup(root, 0).unwrap().is_none());
    let vol_versions = c.omap().unwrap().versions(v.fs_oid()).unwrap();
    assert_eq!(vol_versions.len(), 3);

    // Deleted data blocks are free at xid 3 but still hold the old bytes.
    let sm = c.spaceman().unwrap();
    for (p, exts) in &f.deleted_extents {
        let data = &f.deleted[p];
        for e in exts {
            assert!(!sm.is_allocated(e.phys).unwrap());
            let raw = c.read_block(e.phys).unwrap();
            let n = (data.len() - e.logical as usize).min(4096);
            assert_eq!(&raw[..n], &data[e.logical as usize..e.logical as usize + n]);
        }
    }
}

#[test]
fn orphaned_fstree_leaves_in_free_space() {
    let f = fixtures::orphaned_leaves();
    let c = open(f.device());
    let xids: Vec<u64> = c.checkpoints().iter().map(|cp| cp.xid).collect();
    assert_eq!(
        xids,
        vec![4, 5, 6, 7],
        "xid 1-3 rolled out of the descriptor ring"
    );
    for cp in c.checkpoints() {
        let v = volume(&c.at_checkpoint(cp.xid).unwrap(), &f);
        assert!(v.resolve_path("Doomed").unwrap().is_none());
        verify_live_contents(&v, &f);
    }
    assert!(!f.orphan_leaf_blocks.is_empty());
    let sm = c.spaceman().unwrap();
    let mut names = Vec::new();
    for &b in &f.orphan_leaf_blocks {
        assert!(
            !sm.is_allocated(b).unwrap(),
            "orphan leaf {b} is in free space"
        );
        let raw = c.read_block(b).unwrap();
        assert!(verify_block_checksum(&raw));
        let o = ObjPhys::parse(&raw).unwrap();
        assert!(o.is_virtual() && o.is_btree_node());
        assert_eq!(o.subtype, obj_type::FSTREE);
        let node = BTreeNode::parse(raw, b, None).unwrap();
        assert!(node.is_leaf());
        for i in 0..node.len() {
            let (k, v) = node.entry(i).unwrap();
            match FsRecord::parse(k, v.unwrap(), None).unwrap() {
                FsRecord::Inode(_, val) => names.extend(val.name()),
                FsRecord::DirRec(key, _) => names.push(key.name().to_owned()),
                _ => {}
            }
        }
    }
    for n in ["report.txt", "image.bin", "inner.txt"] {
        assert!(
            names.iter().any(|x| x == n),
            "orphan leaves mention {n}: {names:?}"
        );
    }
    for (p, exts) in &f.deleted_extents {
        for e in exts {
            assert!(!sm.is_allocated(e.phys).unwrap(), "data of {p} is free");
            let raw = c.read_block(e.phys).unwrap();
            let data = &f.deleted[p];
            let n = (data.len() - e.logical as usize).min(4096);
            assert_eq!(&raw[..n], &data[e.logical as usize..e.logical as usize + n]);
        }
    }
}

#[test]
fn quick_formatted_disk_is_found_by_signature() {
    let f = fixtures::quick_formatted();
    let dev = f.device();
    assert!(gpt::read_gpt(&dev).unwrap().is_none());
    let found = gpt::scan_for_containers(&dev, Default::default()).unwrap();
    assert_eq!(found[0].offset, f.container_offset);
    assert!(!found[0].has_block_zero);
    let c = open(dev);
    assert_eq!(c.location(), ContainerLocation::Discovered);
    assert_eq!(c.offset(), f.container_offset);
    assert!(c.block_zero().is_none());
    assert_eq!(c.xid(), 2);
    verify_live_contents(&volume(&c, &f), &f);
    // Without signature scanning the container cannot be found.
    let err = ApfsContainer::open_with(
        Arc::new(f.device()),
        OpenOptions {
            allow_signature_scan: false,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::NotFound(_)));
}

#[test]
fn corrupted_container_omap_falls_back_to_older_checkpoint() {
    let f = fixtures::corrupted_container_omap();
    let c = open(f.device());
    assert_eq!(c.xid(), f.expected_xid);
    assert_eq!(c.checkpoints().len(), 2);
    let v = volume(&c, &f);
    verify_live_contents(&v, &f);
    assert!(v.resolve_path("added-at-xid2.txt").unwrap().is_none());
    let err = ApfsContainer::open_with(
        Arc::new(f.device()),
        OpenOptions {
            checkpoint_xid: Some(2),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.is_corruption(), "{err}");
    // With checksum verification off the damaged root is parsed but yields bad data;
    // it must still not panic.
    let _ = ApfsContainer::open_with(
        Arc::new(f.device()),
        OpenOptions {
            checkpoint_xid: Some(2),
            verify_checksums: false,
            ..Default::default()
        },
    )
    .map(|c| {
        c.volume(0)
            .map(|v| v.for_each_record_tolerant(|_| Ok(Walk::Continue)))
    });
}

#[test]
fn corrupted_volume_omap_is_reported_not_fatal() {
    let f = fixtures::corrupted_volume_omap();
    let c = open(f.device());
    let v = volume(&c, &f);
    assert!(v.for_each_record(|_| Ok(Walk::Continue)).is_err());
    let mut records = 0;
    let errors = v
        .for_each_record_tolerant(|_| {
            records += 1;
            Ok(Walk::Continue)
        })
        .unwrap();
    assert!(!errors.is_empty());
    assert!(records > 0);
    let (entries, omap_errors) = v.omap().unwrap().entries_tolerant().unwrap();
    assert!(!entries.is_empty() && !omap_errors.is_empty());
    let (mut ok, mut failed) = (0, 0);
    for (p, data) in &f.files {
        match v.resolve_path(p).and_then(|i| match i {
            Some(i) => v.read_file(i.id, 1 << 30),
            None => Err(Error::NotFound(p.clone())),
        }) {
            Ok(got) => {
                assert_eq!(&got, data, "{p} read back wrong data");
                ok += 1;
            }
            Err(_) => failed += 1,
        }
    }
    assert!(ok > 0 && failed > 0, "ok {ok}, failed {failed}");
}

#[test]
fn bad_sectors_are_zero_filled_by_tolerant_device() {
    let f = fixtures::bad_sectors();
    let faulty = FaultyBlockDevice::new(f.image.clone(), f.bad_ranges.clone());
    // Strict device: the damaged file cannot be read.
    let c = open(faulty.clone());
    let v = volume(&c, &f);
    let frag = v.resolve_path("Media/fragmented.bin").unwrap().unwrap();
    assert!(matches!(v.read_file(frag.id, 1 << 30), Err(Error::Io(_))));

    // Tolerant device: unreadable sectors become zeros and are recorded.
    let tolerant = Arc::new(TolerantBlockDevice::with_sector_size(faulty, 512));
    let c = ApfsContainer::open_with(
        tolerant.clone() as Arc<dyn BlockDevice>,
        OpenOptions::default(),
    )
    .unwrap();
    let v = volume(&c, &f);
    let frag = v.resolve_path("Media/fragmented.bin").unwrap().unwrap();
    let got = v.read_file(frag.id, 1 << 30).unwrap();
    let want = &f.files["Media/fragmented.bin"];
    let bad = f.bad_ranges[0].clone();
    let ext = f.extents["Media/fragmented.bin"][1];
    let logical = (ext.logical + 4096 + 512) as usize;
    assert!(got[logical..logical + 512].iter().all(|&b| b == 0));
    assert_eq!(&got[..logical], &want[..logical]);
    assert_eq!(&got[logical + 512..], &want[logical + 512..]);
    assert!(tolerant.bad_sectors().contains(&bad.start));
    // The zero-filled fs-tree leaf fails its checksum; the tolerant walk skips it.
    let mut records = 0;
    let errors = v
        .for_each_record_tolerant(|_| {
            records += 1;
            Ok(Walk::Continue)
        })
        .unwrap();
    assert!(errors
        .iter()
        .any(|(_, e)| matches!(e, Error::BadChecksum { .. })));
    assert!(records > 0);
}

#[test]
fn backup_gpt_is_used_when_primary_is_damaged() {
    let f = fixtures::standard();
    let mut img = f.image.clone();
    img[512 + 60] ^= 0xFF; // disk GUID byte: primary header CRC no longer matches
    let dev = MemoryBlockDevice::new(img);
    let table = gpt::read_gpt(&dev).unwrap().expect("backup GPT");
    assert!(table.from_backup);
    assert_eq!(table.apfs_partitions().count(), 1);
    let c = open(dev);
    assert!(matches!(
        c.location(),
        ContainerLocation::GptPartition {
            from_backup: true,
            ..
        }
    ));
    verify_live_contents(&volume(&c, &f), &f);
}

#[test]
fn checksum_verification_catches_silent_corruption() {
    let f = fixtures::standard_raw_container();
    let c = open(f.device());
    let v = volume(&c, &f);
    // Flip one byte inside a leaf of the fs-tree: with verification the leaf is rejected.
    let leaf = f
        .commits
        .last()
        .unwrap()
        .fs_trees
        .values()
        .next()
        .unwrap()
        .leaves[0]
        .1;
    let mut img = f.image.clone();
    img[leaf as usize * 4096 + 4000] ^= 1;
    let c2 = open(MemoryBlockDevice::new(img));
    let v2 = volume(&c2, &f);
    let errs = v2.for_each_record_tolerant(|_| Ok(Walk::Continue)).unwrap();
    assert!(errs
        .iter()
        .any(|(_, e)| matches!(e, Error::BadChecksum { .. })));
    // The intact image has no errors at all.
    assert!(v
        .for_each_record_tolerant(|_| Ok(Walk::Continue))
        .unwrap()
        .is_empty());
}

#[test]
fn lzfse_files_use_decmpfs_types_11_and_12() {
    let f = fixtures::standard();
    let c = open(f.device());
    let v = volume(&c, &f);
    for (p, kind) in [
        ("Compressed/lzfse-inline.txt", 11u32),
        ("Compressed/lzfse-large.txt", 12),
    ] {
        let i = v.resolve_path(p).unwrap().unwrap();
        assert!(i.is_compressed());
        let hdr = v
            .read_xattr(i.id, fs_apfs::types::DECMPFS_EA_NAME, 4096)
            .unwrap()
            .unwrap();
        assert_eq!(
            fs_apfs::decmpfs::DecmpfsHeader::parse(&hdr)
                .unwrap()
                .compression_type,
            kind,
            "{p}"
        );
        let data = v.read_file(i.id, 1 << 24).unwrap();
        assert_eq!(data, f.files[p], "{p}");
    }
}

#[test]
fn snapshot_view_reads_files_deleted_after_it() {
    let f = fixtures::snapshots();
    let c = open(f.device());
    let v = volume(&c, &f);
    let snaps = v.snapshot_list().unwrap();
    assert_eq!(snaps.len(), 1);
    let (name, xid) = &f.snapshots[0];
    assert_eq!(&snaps[0].name, name);
    assert_eq!(snaps[0].xid, *xid);
    assert_eq!(v.snapshots().unwrap(), vec![(*xid, name.clone())]);
    let sv = v.open_snapshot(*xid).unwrap();
    assert_eq!(sv.snapshot_info().unwrap().name, *name);
    assert_eq!(sv.tree_xid(), *xid);
    for (p, data) in &f.deleted {
        assert!(v.resolve_path(p).unwrap().is_none(), "{p} deleted live");
        let i = sv.resolve_path(p).unwrap().unwrap();
        assert_eq!(&sv.read_file(i.id, 1 << 24).unwrap(), data, "{p}");
    }
    assert!(sv.resolve_path("Base/after.txt").unwrap().is_none());
    assert!(v.open_snapshot(xid + 99).is_err());
}

#[test]
fn encrypted_container_keybags_and_unlock() {
    use fs_apfs::keybag::PERSONAL_RECOVERY_KEY_UUID;
    let f = fixtures::encrypted();
    let c = open(f.device());
    let locked = c.volume(0).unwrap();
    assert!(locked.is_encrypted() && !locked.is_unlocked());
    assert!(matches!(locked.fs_tree().unwrap_err(), Error::Locked(_)));
    let enc = c.volume_encryption(&locked.uuid());
    assert!(enc.problem.is_none(), "{:?}", enc.problem);
    assert!(enc.vek.as_ref().unwrap().hmac_valid);
    assert_eq!(enc.records.len(), 2);
    assert!(enc.records.iter().all(|r| r.kek.hmac_valid));
    assert!(enc
        .records
        .iter()
        .any(|r| r.is_recovery_key && r.user_uuid == PERSONAL_RECOVERY_KEY_UUID));
    assert_eq!(enc.hint.as_deref(), Some("the usual"));
    assert!(enc.unlockable_with_password() && enc.unlockable_with_recovery_key());
    assert!(matches!(
        c.unlock_volume(&locked.uuid(), "nope", false),
        Err(Error::BadCredentials)
    ));
    c.unlock_volume(&locked.uuid(), f.recovery_key.as_deref().unwrap(), true)
        .unwrap();
    // Existing handles re-open with the key; new ones get it automatically.
    assert!(locked.reopen().fs_tree().is_ok());
    let v = volume(&c, &f);
    assert!(v.is_unlocked());
    verify_live_contents(&v, &f);
    // Clones of the container (and so older checkpoints) share the key.
    let older = c.at_checkpoint(c.checkpoints()[0].xid).unwrap();
    assert!(older.volume(0).unwrap().is_unlocked());
}

#[test]
fn hardware_bound_keys_cannot_be_unlocked() {
    let f = fixtures::hardware_locked();
    let c = open(f.device());
    let v = c.volume(0).unwrap();
    let enc = c.volume_encryption(&v.uuid());
    assert!(!enc.unlockable_with_password());
    assert!(enc.hardware_locked_reason().is_some());
    assert!(matches!(
        c.unlock_volume(&v.uuid(), "anything", false),
        Err(Error::Locked(_))
    ));
}

#[test]
fn carving_finds_orphaned_leaves_superblocks_and_extent_refs() {
    use fs_apfs::carve::{carve, CarveOptions};
    let f = fixtures::orphaned_leaves();
    let c = open(f.device());
    let r = carve(
        c.device().as_ref(),
        c.block_size(),
        &CarveOptions {
            first_block: 0,
            block_count: c.block_count(),
            keys: Vec::new(),
            live_nodes: Default::default(),
            should_stop: &|| false,
        },
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(r.blocks_scanned, c.block_count());
    for b in &f.orphan_leaf_blocks {
        assert!(
            r.leaves.iter().any(|l| l.paddr == *b),
            "orphan leaf {b} carved"
        );
    }
    assert!(r.superblocks.len() >= f.commits.len());
    assert!(!r.extent_refs.is_empty());
    for exts in f.deleted_extents.values() {
        for x in exts {
            assert!(
                r.extent_refs.iter().any(|e| e.start == x.phys),
                "extent at {} referenced",
                x.phys
            );
        }
    }
}
