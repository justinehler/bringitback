//! Deep-recovery tests: the engine's fused sweep with incremental emission, orphaned
//! uberblocks, ditto-copy fallback, native encryption and vdev diagnostics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bib_fs::{
    BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FsEntry,
    MountedFs, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, SweepObserver, SweepReport,
};
use bib_io::MemoryBlockDevice;
use common::{build, phys, Options, Tag, BASE_TIME, FINAL_TXG, POOL_GUID, VDEV_GUID};
use fs_zfs::blkptr::VDEV_LABEL_START;
use fs_zfs::bytes::Endian;
use fs_zfs::label::{self, Uberblock};
use fs_zfs::nvlist::{NvList, NvValue};
use fs_zfs::ZfsDriver;

fn device(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

/// The engine's carving sweep, simulated in fixed chunks; records how far it had got
/// when each batch was emitted.
struct TestSweep {
    dev: Arc<dyn BlockDevice>,
    chunk: usize,
    pos: Arc<Mutex<u64>>,
    limit: u64,
}

impl BlockSweep for TestSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        let end = self.dev.len().min(self.limit);
        let mut buf = vec![0u8; self.chunk];
        let mut off = 0u64;
        while off < end {
            let n = (end - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            *self.pos.lock().unwrap() = off + n as u64;
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: off,
            complete: off >= self.dev.len(),
        })
    }
}

struct Fused {
    emitted: Vec<(u64, FsEntry)>,
    warnings: Vec<String>,
    result: Result<(), BibFsError>,
}

fn fused_scan(fs: &dyn MountedFs, dev: Arc<dyn BlockDevice>, chunk: usize, limit: u64) -> Fused {
    let pos = Arc::new(Mutex::new(0u64));
    let mut sweep = TestSweep {
        dev,
        chunk,
        pos: Arc::clone(&pos),
        limit,
    };
    let mut emitted = Vec::new();
    let mut warnings = Vec::new();
    let result = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => {
                let at = *pos.lock().unwrap();
                emitted.extend(b.into_iter().map(|e| (at, e)));
            }
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        },
        &mut sweep,
    );
    // Parents always precede their children.
    let mut seen = std::collections::HashSet::new();
    for (_, e) in &emitted {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} emitted before its parent", e.path);
        }
        seen.insert(e.id);
    }
    Fused {
        emitted,
        warnings,
        result,
    }
}

/// Last emission per id wins (as the engine stores upgrades).
fn final_state(emitted: &[(u64, FsEntry)]) -> HashMap<String, FsEntry> {
    let mut by_id: HashMap<u64, FsEntry> = HashMap::new();
    for (_, e) in emitted {
        by_id.insert(e.id, e.clone());
    }
    by_id.into_values().map(|e| (e.path.clone(), e)).collect()
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 3333];
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn fused_sweep_streams_swept_files_before_the_sweep_ends() {
    let f = build(Options::default());
    let dev = device(f.image.clone());
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let r = fused_scan(fs.as_ref(), Arc::clone(&dev), 256 << 10, u64::MAX);
    r.result.unwrap();
    let len = f.image.len() as u64;
    let (at, ancient) = r
        .emitted
        .iter()
        .find(|(_, e)| e.path == "/tank/ancient.txt")
        .cloned()
        .expect("ancient.txt recovered by the sweep");
    assert!(
        at < len - (2 << 20),
        "emitted at {at} of {len}: not mid-sweep"
    );
    assert_eq!(ancient.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), &ancient), f.ancient);
    // Every other tier is still there, exactly once.
    let m = final_state(&r.emitted);
    for path in f.deleted.keys().filter(|p| p.starts_with('/')) {
        assert!(m[path.as_str()].deleted, "{path}");
    }
    let mut ids = std::collections::HashSet::new();
    assert!(r.emitted.iter().all(|(_, e)| ids.insert(e.id)));
}

#[test]
fn stopped_fused_sweep_returns_cancelled_after_reporting() {
    let f = build(Options::default());
    let dev = device(f.image.clone());
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let r = fused_scan(fs.as_ref(), dev, 1 << 20, 10 << 20);
    assert!(matches!(r.result, Err(BibFsError::Cancelled)));
    // The metadata tiers were reported before the sweep.
    let m = final_state(&r.emitted);
    assert!(m["/tank/docs/old/nested.bin"].deleted);
}

/// An uberblock left mid-disk (an old label from before the partition grew) holds
/// txg 3, which every label ring has forgotten: the sweep finds it and recovers its
/// state with names and paths, upgrading the nameless dnode-sweep find.
#[test]
fn orphaned_uberblock_restores_a_forgotten_txg() {
    let f = build(Options::default());
    let mut img = f.image.clone();
    let used_end = f.allocs.iter().map(|(o, l, _)| o + l).max().unwrap();
    let at = (VDEV_LABEL_START + used_end).div_ceil(1 << 16) * (1 << 16) + (128 << 10);
    assert!(at + 1024 < img.len() as u64 - 4 * label::LABEL_SIZE);
    let ub = Uberblock {
        label: 0,
        slot: 0,
        offset: at,
        endian: Endian::Little,
        version: 5000,
        txg: 3,
        guid_sum: POOL_GUID.wrapping_add(VDEV_GUID),
        timestamp: BASE_TIME + 3 * 3600,
        rootbp: f.roots[&3],
        checkpoint_txg: 0,
    };
    img[at as usize..at as usize + 1024].copy_from_slice(&label::encode_uberblock(&ub, 1024, at));
    // An uberblock of another pool is ignored.
    let mut alien = ub.clone();
    alien.guid_sum ^= 0xFFFF;
    alien.txg = 2;
    let at2 = at + 4096;
    alien.offset = at2;
    img[at2 as usize..at2 as usize + 1024]
        .copy_from_slice(&label::encode_uberblock(&alien, 1024, at2));
    let dev = device(img);
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    // The rings do not know txg 3.
    assert!(!fs.history_points().unwrap().iter().any(|h| h.id == "txg:3"));
    let r = fused_scan(fs.as_ref(), dev, 1 << 20, u64::MAX);
    r.result.unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("orphaned uberblock (txg 3)")),
        "{:?}",
        r.warnings
    );
    assert!(r.warnings.iter().any(|w| w.contains("another pool")));
    let m = final_state(&r.emitted);
    let ancient = &m["/tank/ancient.txt"];
    assert_eq!(ancient.source, EntrySource::DeletedCheckpoint);
    assert_eq!(ancient.fs_meta["found_in"], "txg:3");
    assert_eq!(ancient.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), ancient), f.ancient);
}

#[test]
fn ditto_copies_rescue_every_damaged_primary_metadata_block() {
    let f = build(Options::default());
    let mut img = f.image.clone();
    // Metadata of the final txg is written twice, back to back: damage every first copy.
    let mut damaged = 0;
    let mut i = 0;
    while i + 1 < f.allocs.len() {
        let ((o1, l1, t1), (o2, l2, t2)) = (f.allocs[i], f.allocs[i + 1]);
        let a = (VDEV_LABEL_START + o1) as usize;
        let b = (VDEV_LABEL_START + o2) as usize;
        if t1 == t2
            && l1 == l2
            && matches!(t1, Tag::Meta(_, FINAL_TXG))
            && img[a..a + l1 as usize] == img[b..b + l2 as usize]
        {
            img[a..a + 64].fill(0x77);
            damaged += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    assert!(damaged > 10, "{damaged}");
    let dev = device(img);
    let fs = ZfsDriver.open(dev).unwrap();
    assert_eq!(fs.info().details["txg"], FINAL_TXG);
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(
        &ScanOptions::new(ScanMode::DeepMetadata),
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => entries.extend(b),
            ScanEvent::Warning(w) => warnings.push(w),
            _ => {}
        },
    )
    .unwrap();
    assert!(
        !warnings.iter().any(|w| w.contains("checksum")),
        "{warnings:?}"
    );
    let m: HashMap<&str, &FsEntry> = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
    assert!(m["/tank/docs/old/nested.bin"].deleted);
    // The damaged MOS root itself also falls back.
    let root = f.roots[&FINAL_TXG];
    assert!(!root.dva(1).is_empty());
    let _ = phys(&root, 1);
}

#[test]
fn encrypted_datasets_are_detected_and_never_listed_as_garbage() {
    let f = build(Options {
        encrypted_dataset: true,
        ..Options::default()
    });
    let dev = device(f.image.clone());
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let info = fs.info();
    assert!(info.encrypted);
    assert_eq!(
        info.details["encrypted_datasets"],
        serde_json::json!(["tank/secret", "tank/vault"])
    );
    let plain = info.details["unencrypted_datasets"].as_array().unwrap();
    assert!(plain.iter().any(|d| d == "tank"));
    let r = fused_scan(fs.as_ref(), dev, 1 << 20, u64::MAX);
    r.result.unwrap();
    let m = final_state(&r.emitted);
    let secret = &m["/tank/secret"];
    assert_eq!(secret.kind, EntryKind::Directory);
    assert_eq!(secret.fs_meta["encrypted"], true);
    // Stale dnodes of the encrypted dataset are counted, not listed.
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("natively encrypted datasets")),
        "{:?}",
        r.warnings
    );
    let swept: Vec<&String> = m
        .values()
        .filter(|e| e.fs_meta.get("dnode_offset").is_some())
        .map(|e| &e.path)
        .collect();
    assert_eq!(swept, vec!["/tank/ancient.txt"]);
    // Unencrypted datasets alongside it are complete.
    assert_eq!(
        read_all(fs.as_ref(), &m["/tank/docs/readme.txt"]),
        f.live["/tank/docs/readme.txt"]
    );
    assert_eq!(read_all(fs.as_ref(), &m["/tank/ancient.txt"]), f.ancient);
    // Nothing of the encrypted datasets was listed while they were locked.
    assert!(!m
        .keys()
        .any(|p| p.starts_with("/tank/secret/") || p.starts_with("/tank/vault/")));
}

#[test]
fn unlocked_encrypted_datasets_are_recovered_by_the_fused_scan() {
    let f = build(Options {
        encrypted_dataset: true,
        ..Options::default()
    });
    let dev = device(f.image.clone());
    let mut fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    fs.unlock(&bib_fs::UnlockCredentials {
        password: Some(common::SECRET_PASSPHRASE.into()),
        recovery_key: Some(common::VAULT_KEY_HEX.into()),
    })
    .unwrap();
    let r = fused_scan(fs.as_ref(), dev, 1 << 20, u64::MAX);
    r.result.unwrap();
    let m = final_state(&r.emitted);
    for (path, content) in &f.encrypted {
        assert_eq!(&read_all(fs.as_ref(), &m[path.as_str()]), content, "{path}");
    }
    assert_eq!(read_all(fs.as_ref(), &m["/tank/ancient.txt"]), f.ancient);
}

/// With uncompressed metadata the dnode sweep meets stale copies of `/ancient.txt`'s
/// dnode block before any directory naming it; the orphaned txg-3 uberblock found
/// later re-emits the file under the same id, so it is listed once, by name.
#[test]
fn swept_files_are_upgraded_in_place_not_duplicated() {
    let f = build(Options {
        fuzzable: true,
        ..Options::default()
    });
    let mut img = f.image.clone();
    let used_end = f.allocs.iter().map(|(o, l, _)| o + l).max().unwrap();
    let at = (VDEV_LABEL_START + used_end).div_ceil(1 << 16) * (1 << 16) + (128 << 10);
    let ub = Uberblock {
        label: 0,
        slot: 0,
        offset: at,
        endian: Endian::Little,
        version: 5000,
        txg: 3,
        guid_sum: POOL_GUID.wrapping_add(VDEV_GUID),
        timestamp: BASE_TIME + 3 * 3600,
        rootbp: f.roots[&3],
        checkpoint_txg: 0,
    };
    img[at as usize..at as usize + 1024].copy_from_slice(&label::encode_uberblock(&ub, 1024, at));
    let dev = device(img);
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let r = fused_scan(fs.as_ref(), dev, 64 << 10, u64::MAX);
    r.result.unwrap();
    let m = final_state(&r.emitted);
    let ancient = &m["/tank/ancient.txt"];
    assert_eq!(ancient.fs_meta["found_in"], "txg:3");
    assert_eq!(read_all(fs.as_ref(), ancient), f.ancient);
    // Exactly one final entry holds its content.
    let copies = m
        .values()
        .filter(|e| e.kind == EntryKind::File && e.size == f.ancient.len() as u64)
        .filter(|e| read_all(fs.as_ref(), e) == f.ancient)
        .count();
    assert_eq!(copies, 1, "{:?}", m.keys().collect::<Vec<_>>());
    // The nameless sweep find and the named re-emission share one id.
    let ids: std::collections::HashSet<u64> = r
        .emitted
        .iter()
        .filter(|(_, e)| {
            e.path == "/tank/ancient.txt"
                || (e.path.contains("dnode sweep") && e.size == f.ancient.len() as u64)
        })
        .map(|(_, e)| e.id)
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
}

/// Rewrites the configuration of all four labels.
fn relabel(img: &mut [u8], edit: impl Fn(NvList) -> NvList) {
    for off in label::label_offsets(img.len() as u64).into_iter().flatten() {
        let dev = MemoryBlockDevice::new(img.to_vec());
        let cfg = label::read_label_config(&dev, 0, off).unwrap().config;
        let region = label::encode_label_config(&edit(cfg), off, Endian::Little);
        let at = (off + label::NVLIST_OFFSET) as usize;
        img[at..at + region.len()].copy_from_slice(&region);
    }
}

fn replace(list: NvList, name: &str, v: NvValue) -> NvList {
    let mut out = NvList::default();
    for n in list.names() {
        if n == name {
            continue;
        }
        out = out.with(&n, list.get(&n).unwrap().clone());
    }
    out.with(name, v)
}

#[test]
fn mirror_members_read_fully_and_multi_vdev_pools_explain_what_is_missing() {
    let f = build(Options::default());
    // This disk is the second side of a two-way mirror.
    let mut img = f.image.clone();
    relabel(&mut img, |cfg| {
        let vt = cfg.list("vdev_tree").unwrap().clone();
        let kids = vec![
            NvList::default()
                .with("guid", NvValue::U64(1))
                .with("path", NvValue::Str("/dev/sda1".into())),
            NvList::default()
                .with("guid", NvValue::U64(VDEV_GUID))
                .with("path", NvValue::Str("/dev/sdb1".into())),
        ];
        let vt = replace(vt, "type", NvValue::Str("mirror".into()));
        let vt = replace(vt, "children", NvValue::ListArray(kids));
        replace(cfg, "vdev_tree", NvValue::List(vt))
    });
    let fs = ZfsDriver.open(device(img)).unwrap();
    let v = &fs.info().details["vdev"];
    assert_eq!(v["type"], "mirror");
    assert_eq!(v["member_index"], 1);
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b)
        }
    })
    .unwrap();
    let m: HashMap<&str, &FsEntry> = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
    // A pool striped over three top-level vdevs: this disk (vdev 0) still opens, and
    // says which members are missing.
    let mut img = f.image.clone();
    relabel(&mut img, |cfg| {
        replace(cfg, "vdev_children", NvValue::U64(3))
    });
    let fs = ZfsDriver.open(device(img)).unwrap();
    let warnings = fs.info().details["warnings"].clone();
    assert!(
        warnings
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("3 top-level vdevs")),
        "{warnings}"
    );
    assert_eq!(fs.info().details["vdev"]["top_level_vdevs"], 3);
}

/// Pausing (or cancelling) during the fused sweep still sends what the sweep already
/// found (swept dnodes, queued orphaned uberblocks) before `Cancelled`.
#[test]
fn paused_sweep_still_sends_what_it_found() {
    let f = build(Options::default());
    let dev = device(f.image.clone());
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    for stop_early in [false, true] {
        let opts = ScanOptions::new(ScanMode::FullWithCarve);
        let mut sweep = TestSweep {
            dev: Arc::clone(&dev),
            chunk: 1 << 20,
            pos: Arc::new(Mutex::new(0)),
            // Incomplete (the engine stopped early) or complete.
            limit: if stop_early {
                dev.len() - 4096
            } else {
                u64::MAX
            },
        };
        let flag = Arc::clone(&opts.stop_flag);
        struct Pausing<'a>(&'a mut TestSweep, Arc<std::sync::atomic::AtomicBool>);
        impl BlockSweep for Pausing<'_> {
            fn run(&mut self, o: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
                // Paused as the sweep starts: nothing is flushed while it runs, so all
                // finds are still buffered when it returns.
                self.1.store(true, std::sync::atomic::Ordering::Relaxed);
                self.0.run(o)
            }
        }
        let mut entries: Vec<FsEntry> = Vec::new();
        let r = fs.scan_with_sweep(
            &opts,
            &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    entries.extend(b);
                }
            },
            &mut Pausing(&mut sweep, flag),
        );
        assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
        let swept: Vec<&FsEntry> = entries
            .iter()
            .filter(|e| e.fs_meta["found_in"] == "dnode sweep")
            .collect();
        assert!(
            swept.iter().any(
                |e| bib_fs::conformance::read_all(fs.as_ref(), e).is_ok_and(|d| d == f.ancient)
            ),
            "stop_early={stop_early}: ancient.txt not sent ({} swept)",
            swept.len()
        );
    }
}

#[test]
fn sweep_chunking_does_not_change_results() {
    let f = build(Options::default());
    let dev = device(f.image.clone());
    let fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    bib_fs::conformance::assert_sweep_chunk_invariance(
        fs.as_ref(),
        dev.as_ref(),
        &bib_fs::conformance::SweepCheck {
            reference_mode: ScanMode::FullWithCarve,
            rounds: 1,
            ..bib_fs::conformance::SweepCheck::default()
        },
    );
}
