//! Deterministic property suite of scan sessions and deduplication (Track A2): the
//! orphan upgrade order, convergence of re-emitted entries, parent resolution, the
//! cross-tier and content deduplicators, and the browsing viewport against a
//! brute-force model.
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod prop_support;

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::AtomicBool;

use bib_engine::dedup::{group_content_duplicates, ContentCandidate};
use bib_engine::session::{DEFAULT_PAGE, MAX_PAGE};
use bib_engine::{
    deduplicate_session, testing, EntryCategory, HealthState, ScanSession, SessionEntry,
    SessionFilter, ViewScope, ViewSortKey, ViewportQuery,
};
use bib_fs::{EntryKind, EntrySource, ExtentRun, FsEntry, RecoveryHealth, ORPHAN_DIR};
use prop_support::{carved_file, Rng};
use serde_json::json;
use sha2::{Digest, Sha256};

const SOURCES: [EntrySource; 6] = [
    EntrySource::Live,
    EntrySource::DeletedFast,
    EntrySource::DeletedCheckpoint,
    EntrySource::DeletedSnapshot,
    EntrySource::DeletedJournal,
    EntrySource::DeletedOrphan,
];

fn random_health(rng: &mut Rng) -> RecoveryHealth {
    match rng.below(4) {
        0 => RecoveryHealth::Intact,
        1 => RecoveryHealth::Partial { intact_ratio: 0.5 },
        2 => RecoveryHealth::Overwritten,
        _ => RecoveryHealth::Unknown,
    }
}

fn dir_entry(id: u64, parent: Option<u64>, name: &str, path: &str) -> FsEntry {
    FsEntry {
        id,
        parent_id: parent,
        name: name.into(),
        path: path.into(),
        kind: EntryKind::Directory,
        size: 0,
        created: None,
        modified: None,
        accessed: None,
        deleted: false,
        source: EntrySource::Live,
        health: RecoveryHealth::Intact,
        extents: Vec::new(),
        fs_meta: serde_json::Value::Null,
    }
}

fn file_entry(id: u64, parent: Option<u64>, name: &str, path: &str, size: u64) -> FsEntry {
    FsEntry {
        kind: EntryKind::File,
        size,
        ..dir_entry(id, parent, name, path)
    }
}

// ------------------------------------------------------------------ orphan order

/// A random version of file `id`: the fields the orphan upgrade order looks at.
fn orphan_version(rng: &mut Rng, id: u64, parents: &[u64]) -> FsEntry {
    let mut meta = serde_json::Map::new();
    for key in ["synthetic", "stale_record", "content_lost"] {
        if rng.chance(1, 3) {
            meta.insert(key.into(), json!(rng.chance(1, 2)));
        }
    }
    if rng.chance(2, 3) {
        meta.insert("xid".into(), json!(rng.below(4)));
    }
    let mut extents = Vec::new();
    let mut logical = 0u64;
    for _ in 0..rng.below(3) {
        let len = 4096 * rng.range(1, 3);
        extents.push(ExtentRun {
            logical_offset: logical,
            phys_offset: Some(4096 * rng.range(1, 6)),
            len,
        });
        logical += len;
    }
    let placeholder = rng.chance(1, 3);
    let name = if placeholder {
        format!("#{id}")
    } else {
        rng.pick(&["report.pdf", "photo.jpg"]).to_string()
    };
    let depth = rng.below(3) as usize;
    let mut path = if rng.chance(1, 2) {
        ORPHAN_DIR.to_string()
    } else {
        "/docs".to_string()
    };
    for d in 0..depth {
        path.push_str(&format!("/#{}", 50 + d));
    }
    path.push('/');
    path.push_str(&name);
    let parent = if rng.chance(1, 3) || parents.is_empty() {
        None
    } else {
        Some(*rng.pick(parents))
    };
    FsEntry {
        source: EntrySource::DeletedOrphan,
        deleted: true,
        health: random_health(rng),
        extents,
        fs_meta: if meta.is_empty() && rng.chance(1, 2) {
            serde_json::Value::Null
        } else {
            serde_json::Value::Object(meta)
        },
        ..file_entry(id, parent, &name, &path, logical.max(1))
    }
}

#[test]
fn orphan_upgrade_order_is_a_strict_order() {
    let mut rng = Rng::new(0xA2_0001);
    let parents = [1u64, 2, 3];
    for _ in 0..40 {
        let vs: Vec<FsEntry> = (0..14)
            .map(|_| orphan_version(&mut rng, 1000, &parents))
            .collect();
        let wins = |a: &FsEntry, b: &FsEntry| testing::orphan_upgrade_wins(a, b);
        for a in &vs {
            assert!(!wins(a, a), "irreflexive: {a:?}");
            for b in &vs {
                // `wins(existing, incoming)`: incoming strictly better.
                if wins(a, b) {
                    assert!(!wins(b, a), "asymmetric:\n{a:?}\n{b:?}");
                }
                for c in &vs {
                    if wins(a, b) && wins(b, c) {
                        assert!(wins(a, c), "transitive:\n{a:?}\n{b:?}\n{c:?}");
                    }
                }
            }
            // Any other tier always replaces an orphan.
            for s in &SOURCES[..5] {
                let other = FsEntry {
                    source: *s,
                    ..a.clone()
                };
                assert!(wins(a, &other));
            }
        }
    }
}

// ------------------------------------------------------------------ convergence

/// The stored row of `id` as the entry it now represents.
fn stored(s: &ScanSession, id: i64, dir_fs: &HashMap<i64, u64>) -> (SessionEntry, FsEntry) {
    let e = s.get_entry(id).unwrap().unwrap();
    let d = s.entry_details(id).unwrap().unwrap();
    let fs = FsEntry {
        id: 1000,
        parent_id: e.parent_id.and_then(|p| dir_fs.get(&p).copied()),
        name: e.name.clone(),
        path: e.path.clone(),
        kind: e.kind,
        size: e.size,
        created: e.created,
        modified: e.modified,
        accessed: e.accessed,
        deleted: e.deleted,
        source: e.source,
        health: e.health,
        extents: d.extents,
        fs_meta: d.fs_meta,
    };
    (e, fs)
}

/// A session holding live folders `/d1`..`/d4` (driver ids 1..=4); returns their
/// session id → driver id map.
fn session_with_dirs() -> (ScanSession, HashMap<i64, u64>) {
    let mut s = ScanSession::in_memory().unwrap();
    let dirs: Vec<FsEntry> = (1..=4u64)
        .map(|i| dir_entry(i, None, &format!("d{i}"), &format!("/d{i}")))
        .collect();
    let out = testing::insert_fs_entries(&mut s, &dirs).unwrap();
    let map = out
        .entries
        .iter()
        .map(|e| (e.id, e.name[1..].parse::<u64>().unwrap()))
        .collect();
    (s, map)
}

#[test]
fn any_insertion_order_converges_without_regressing() {
    let mut rng = Rng::new(0xA2_0002);
    for trial in 0..60 {
        let k = rng.range(2, 7) as usize;
        let mut versions: Vec<FsEntry> = (0..k)
            .map(|_| orphan_version(&mut rng, 1000, &[1, 2, 3, 4]))
            .collect();
        // Sometimes a better tier shows up too.
        if rng.chance(1, 3) {
            let i = rng.usize(k);
            versions[i].source = *rng.pick(&SOURCES[..5]);
        }
        rng.shuffle(&mut versions);
        let (mut s, dir_fs) = session_with_dirs();
        let mut row: Option<i64> = None;
        let mut prev: Option<(SessionEntry, FsEntry)> = None;
        let mut i = 0;
        while i < versions.len() {
            let n = rng.range(1, 2).min((versions.len() - i) as u64) as usize;
            let batch = &versions[i..i + n];
            let out = testing::insert_fs_entries(&mut s, batch).unwrap();
            if row.is_none() {
                row = out.entries.first().map(|e| e.id);
            }
            testing::resolve_parents(&mut s).unwrap();
            i += n;
            let now = stored(&s, row.unwrap(), &dir_fs);
            let msg = format!("trial {trial} after {i}: {versions:#?}");
            if let Some((pe, pf)) = &prev {
                if pe.source != EntrySource::DeletedOrphan {
                    assert_eq!(&now.0, pe, "a non-orphan row changed: {msg}");
                }
                if !pf.extents.is_empty() {
                    assert!(!now.1.extents.is_empty(), "extents dropped: {msg}");
                }
                if pe.parent_id.is_some() {
                    assert!(now.0.parent_id.is_some(), "re-orphaned: {msg}");
                }
                if now.1.source == EntrySource::DeletedOrphan {
                    assert!(
                        !testing::orphan_upgrade_wins(&now.1, pf),
                        "regressed: {msg}"
                    );
                }
            }
            prev = Some(now);
        }
        let (fe, ff) = prev.unwrap();
        assert_eq!(s.get_stats().unwrap().total_entries, 5, "one row per id");
        match versions
            .iter()
            .find(|v| v.source != EntrySource::DeletedOrphan)
        {
            // The first better tier to arrive wins for good.
            Some(first) => assert_eq!(fe.source, first.source, "trial {trial}"),
            // No version could still upgrade the final row.
            None => {
                for v in &versions {
                    assert!(
                        !testing::orphan_upgrade_wins(&ff, v),
                        "trial {trial}: {v:?} beats final {ff:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn resolved_children_are_never_reorphaned_by_unresolvable_versions() {
    let mut rng = Rng::new(0xA2_0003);
    for trial in 0..60 {
        let (mut s, dir_fs) = session_with_dirs();
        // Folder 99 is never stored.
        let mut versions: Vec<FsEntry> = (0..rng.range(2, 6))
            .map(|_| orphan_version(&mut rng, 1000, &[1, 2, 99]))
            .collect();
        rng.shuffle(&mut versions);
        let mut row = None;
        let mut linked = false;
        for v in &versions {
            let out = testing::insert_fs_entries(&mut s, std::slice::from_ref(v)).unwrap();
            row = row.or(out.entries.first().map(|e| e.id));
            testing::resolve_parents(&mut s).unwrap();
            let (e, _) = stored(&s, row.unwrap(), &dir_fs);
            if linked {
                assert!(e.parent_id.is_some(), "trial {trial}: {versions:#?}");
            }
            linked |= e.parent_id.is_some();
        }
    }
}

// ------------------------------------------------------------------ parent resolution

#[test]
fn parent_resolution_never_makes_loops_or_file_parents() {
    let mut rng = Rng::new(0xA2_0004);
    for trial in 0..40 {
        let dirs = rng.range(2, 10);
        let files = rng.range(1, 12);
        let dir_ids: Vec<u64> = (1..=dirs).collect();
        let file_ids: Vec<u64> = (100..100 + files).collect();
        let mut declared: HashMap<u64, Option<u64>> = HashMap::new();
        let mut entries = Vec::new();
        for &id in dir_ids.iter().chain(&file_ids) {
            let parent = match rng.below(6) {
                0 => None,
                1 => Some(id),                   // itself
                2 => Some(*rng.pick(&file_ids)), // a file
                3 => Some(555),                  // never stored
                _ => Some(*rng.pick(&dir_ids)),  // a folder (cycles possible)
            };
            declared.insert(id, parent);
            let name = format!("n{id}");
            entries.push(if id < 100 {
                dir_entry(id, parent, &name, &format!("/{name}"))
            } else {
                file_entry(id, parent, &name, &format!("/{name}"), 10)
            });
        }
        rng.shuffle(&mut entries);
        let reopen = trial % 3 == 0;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("s.bibscan");
        let mut s = if reopen {
            ScanSession::create(&path).unwrap()
        } else {
            ScanSession::in_memory().unwrap()
        };
        let mut i = 0;
        while i < entries.len() {
            let n = (rng.range(1, 4) as usize).min(entries.len() - i);
            testing::insert_fs_entries(&mut s, &entries[i..i + n]).unwrap();
            if rng.chance(1, 2) {
                testing::resolve_parents(&mut s).unwrap();
            }
            i += n;
        }
        if reopen {
            // A process that stopped before linking: the next open links everything.
            drop(s);
            s = ScanSession::open(&path).unwrap();
        }
        testing::resolve_parents(&mut s).unwrap();
        let all = s
            .query_entries(&SessionFilter {
                limit: MAX_PAGE,
                ..SessionFilter::default()
            })
            .unwrap()
            .entries;
        assert_eq!(all.len() as u64, dirs + files, "trial {trial}");
        let by_id: HashMap<i64, &SessionEntry> = all.iter().map(|e| (e.id, e)).collect();
        let sid: HashMap<u64, i64> = all
            .iter()
            .map(|e| (e.name[1..].parse::<u64>().unwrap(), e.id))
            .collect();
        for e in &all {
            let fs_id: u64 = e.name[1..].parse().unwrap();
            if let Some(p) = e.parent_id {
                assert_ne!(p, e.id, "self parent");
                assert_eq!(by_id[&p].kind, EntryKind::Directory, "file as parent");
            }
            // Walking up always ends.
            let mut cur = e.parent_id;
            let mut steps = 0;
            while let Some(p) = cur {
                steps += 1;
                assert!(
                    steps <= all.len(),
                    "trial {trial}: cycle through {}",
                    e.name
                );
                cur = by_id[&p].parent_id;
            }
            // A file whose folder is stored is always linked to exactly that folder,
            // and so is a folder whose declared ancestry never comes back to it.
            let Some(Some(p)) = declared.get(&fs_id) else {
                continue;
            };
            if *p == fs_id || !dir_ids.contains(p) {
                assert_eq!(e.parent_id, None, "trial {trial}: {} linked", e.name);
                continue;
            }
            // The declared ancestry of the parent: it may loop among other folders
            // (the visited set stops there) without ever coming back to this one.
            let mut acyclic = true;
            let mut up = Some(*p);
            let mut visited = HashSet::new();
            while let Some(u) = up {
                if u == fs_id {
                    acyclic = false;
                    break;
                }
                if !visited.insert(u) {
                    break;
                }
                up = declared
                    .get(&u)
                    .copied()
                    .flatten()
                    .filter(|x| dir_ids.contains(x) && *x != u);
            }
            if e.kind == EntryKind::File || acyclic {
                assert_eq!(e.parent_id, Some(sid[p]), "trial {trial}: {}", e.name);
            }
        }
    }
}

// ------------------------------------------------------------------ deduplication

fn health_rank(h: HealthState, source: EntrySource) -> u8 {
    let h = if source == EntrySource::Live && h == HealthState::Unknown {
        HealthState::Intact
    } else {
        h
    };
    match h {
        HealthState::Intact => 0,
        HealthState::Partial => 1,
        HealthState::Unknown => 2,
        HealthState::Overwritten => 3,
    }
}

fn tier(source: EntrySource, carved: bool) -> u8 {
    if carved {
        6
    } else {
        bib_engine::dedup::tier_rank(source)
    }
}

#[test]
fn content_duplicates_need_equal_full_hashes_and_keep_the_healthiest() {
    let mut rng = Rng::new(0xA2_0005);
    for trial in 0..6 {
        let mut contents: Vec<Vec<u8>> = Vec::new();
        let mut cands = Vec::new();
        let size = 140 * 1024 + rng.below(4096) as usize;
        let base = rng.bytes(size);
        for id in 1..=rng.range(6, 14) as i64 {
            let data = match rng.below(3) {
                // An exact copy.
                0 => base.clone(),
                // Same size, same first and last 64 KiB, one byte changed in the middle.
                1 => {
                    let mut d = base.clone();
                    let at = (64 << 10) + rng.usize(size - (128 << 10));
                    d[at] ^= 1 + rng.below(255) as u8;
                    d
                }
                // Something else of the same size.
                _ => rng.bytes(size),
            };
            contents.push(data);
            let source = *rng.pick(&SOURCES);
            let carved = rng.chance(1, 6);
            cands.push(ContentCandidate {
                id,
                size: size as u64,
                source: if carved {
                    EntrySource::RawCarved
                } else {
                    source
                },
                health: HealthState::of(&random_health(&mut rng)),
                path: format!("{}/f{id}", if carved { "/$Carved" } else { "/docs" }),
                carved,
            });
        }
        let mut read = |id: i64, off: u64, buf: &mut [u8]| -> bib_engine::Result<usize> {
            let d = &contents[(id - 1) as usize];
            let off = (off as usize).min(d.len());
            let n = buf.len().min(d.len() - off);
            buf[..n].copy_from_slice(&d[off..off + n]);
            Ok(n)
        };
        let groups =
            group_content_duplicates(&cands, &mut read, &AtomicBool::new(false), &mut |_, _| {})
                .unwrap();
        let hash = |id: i64| Sha256::digest(&contents[(id - 1) as usize]).to_vec();
        let mut expected: HashMap<Vec<u8>, Vec<i64>> = HashMap::new();
        for c in &cands {
            expected.entry(hash(c.id)).or_default().push(c.id);
        }
        let by_id: HashMap<i64, &ContentCandidate> = cands.iter().map(|c| (c.id, c)).collect();
        let mut seen = 0;
        for g in &groups {
            let mut ids = g.duplicate_ids.clone();
            ids.push(g.canonical_id);
            ids.sort_unstable();
            let h = hash(g.canonical_id);
            assert_eq!(bib_io::bytes::to_hex(&h), g.sha256);
            let mut want = expected[&h].clone();
            want.sort_unstable();
            assert_eq!(
                ids, want,
                "trial {trial}: a group must be exactly one content"
            );
            let k = by_id[&g.canonical_id];
            for d in &g.duplicate_ids {
                let c = by_id[d];
                let kr = (health_rank(k.health, k.source), tier(k.source, k.carved));
                let cr = (health_rank(c.health, c.source), tier(c.source, c.carved));
                assert!(kr <= cr, "trial {trial}: kept {k:?} over {c:?}");
            }
            seen += 1;
        }
        assert_eq!(seen, expected.values().filter(|v| v.len() >= 2).count());
    }
}

#[test]
fn cross_tier_dedup_never_folds_same_tier_or_unproven_copies() {
    let mut rng = Rng::new(0xA2_0006);
    for trial in 0..25 {
        let mut s = ScanSession::in_memory().unwrap();
        let mut entries = Vec::new();
        let mut info: HashMap<u64, (EntrySource, Vec<ExtentRun>)> = HashMap::new();
        let mut carved = Vec::new();
        let mut id = 1u64;
        for g in 0..rng.range(1, 5) {
            let phys = 1 << 20 | (g << 16);
            let size = 8192 + 4096 * rng.below(3);
            let shared = vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(phys),
                len: size,
            }];
            for _ in 0..rng.range(2, 6) {
                // Same first byte and size; the rest of the extent list may differ.
                let extents = if rng.chance(2, 3) {
                    shared.clone()
                } else {
                    vec![
                        ExtentRun {
                            logical_offset: 0,
                            phys_offset: Some(phys),
                            len: 4096,
                        },
                        ExtentRun {
                            logical_offset: 4096,
                            phys_offset: Some((8 << 20) + 4096 * rng.below(64)),
                            len: size - 4096,
                        },
                    ]
                };
                let source = *rng.pick(&SOURCES);
                info.insert(id, (source, extents.clone()));
                entries.push(FsEntry {
                    source,
                    deleted: source != EntrySource::Live,
                    health: random_health(&mut rng),
                    extents,
                    ..file_entry(
                        id,
                        None,
                        &format!("f{id}.bin"),
                        &format!("/f{id}.bin"),
                        size,
                    )
                });
                id += 1;
            }
            if rng.chance(1, 2) {
                carved.push((
                    carved_file(carved.len(), phys, size, &format!("c{g}.jpg")),
                    0,
                ));
            }
        }
        testing::insert_fs_entries(&mut s, &entries).unwrap();
        testing::insert_carved(&mut s, &carved).unwrap();
        deduplicate_session(&s).unwrap();
        let links = s.duplicate_links().unwrap();
        let rows: HashMap<i64, SessionEntry> = s
            .query_entries(&SessionFilter {
                limit: MAX_PAGE,
                ..SessionFilter::default()
            })
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.id, e))
            .collect();
        let fs_of = |e: &SessionEntry| -> Option<u64> {
            e.name.strip_prefix('f')?.strip_suffix(".bin")?.parse().ok()
        };
        for (dup, canon) in &links {
            let (d, c) = (&rows[dup], &rows[canon]);
            assert!(!links.contains_key(canon), "trial {trial}: chained link");
            assert!(
                !c.is_carved() || d.is_carved(),
                "metadata hidden behind a carved hit"
            );
            if d.is_carved() {
                continue;
            }
            let (ds, de) = &info[&fs_of(d).unwrap()];
            let (cs, ce) = &info[&fs_of(c).unwrap()];
            assert_ne!(ds, cs, "trial {trial}: same-tier copies folded");
            assert_eq!(de, ce, "trial {trial}: folded without identical extents");
            let dr = health_rank(HealthState::of(&d.health), d.source);
            let cr = health_rank(HealthState::of(&c.health), c.source);
            assert!(
                (cr, tier(c.source, false)) <= (dr, tier(d.source, false)),
                "trial {trial}: kept {c:?} over {d:?}"
            );
        }
        // Idempotent.
        deduplicate_session(&s).unwrap();
        assert_eq!(s.duplicate_links().unwrap(), links);
    }
}

// ------------------------------------------------------------------ viewport model

const NAME_PIECES: [&str; 14] = [
    "ab", "AB", "Ab", "x", "report", "Rep", "%", "_", " ", "-", "1", "22", "日本", "q",
];
const EXTS: [&str; 7] = [".jpg", ".txt", ".pdf", ".mp4", ".zip", "", ".JPG"];

fn random_file_name(rng: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..rng.range(1, 4) {
        s.push_str(rng.pick_str(&NAME_PIECES));
    }
    s.push_str(rng.pick_str(&EXTS));
    s
}

/// A session with folders, files of every tier and health, carved hits and dedup
/// links.
fn viewport_session(rng: &mut Rng) -> ScanSession {
    let mut s = ScanSession::in_memory().unwrap();
    let mut entries = vec![dir_entry(1, None, "d1", "/d1")];
    let mut dirs = vec![(1u64, "/d1".to_string())];
    for id in 2..=6u64 {
        let (p, pp) = rng.pick(&dirs).clone();
        let name = format!("{}{id}", rng.pick(&["Sub", "sub", "Old"]));
        let path = format!("{pp}/{name}");
        let mut d = dir_entry(id, Some(p), &name, &path);
        d.deleted = rng.chance(1, 3);
        entries.push(d);
        dirs.push((id, path));
    }
    for id in 100..100 + rng.range(30, 70) {
        let (p, pp) = rng.pick(&dirs).clone();
        let name = random_file_name(rng);
        let source = *rng.pick(&SOURCES);
        let size = *rng.pick(&[0u64, 1, 4096, 4096, 12_288, 1 << 20]);
        let phys = 4096 * rng.range(1, 12);
        entries.push(FsEntry {
            source,
            deleted: source != EntrySource::Live,
            health: random_health(rng),
            modified: match rng.below(4) {
                0 => None,
                1 => Some(0),
                _ => Some(rng.range(1_500_000_000_000, 1_750_000_000_000) as i64),
            },
            extents: if size > 0 && rng.chance(2, 3) {
                vec![ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(phys),
                    len: size,
                }]
            } else {
                Vec::new()
            },
            ..file_entry(id, Some(p), &name, &format!("{pp}/{name}"), size)
        });
    }
    rng.shuffle(&mut entries);
    testing::insert_fs_entries(&mut s, &entries).unwrap();
    testing::resolve_parents(&mut s).unwrap();
    let carved: Vec<_> = (0..rng.range(3, 12))
        .map(|i| {
            let off = 4096 * rng.range(1, 12) + i;
            let size = *rng.pick(&[4096u64, 12_288, 777]);
            let overlap = if rng.chance(1, 3) { size } else { 0 };
            (
                carved_file(i as usize, off, size, &random_file_name(rng)),
                overlap,
            )
        })
        .collect();
    testing::insert_carved(&mut s, &carved).unwrap();
    deduplicate_session(&s).unwrap();
    s
}

fn health_order(e: &SessionEntry) -> u8 {
    match HealthState::of(&e.health) {
        HealthState::Intact => 0,
        HealthState::Partial => 1,
        HealthState::Unknown => 2,
        HealthState::Overwritten => 3,
    }
}

fn nocase(s: &str) -> Vec<u8> {
    s.to_ascii_lowercase().into_bytes()
}

/// The page [`ScanSession::query_viewport`] must return, by brute force.
fn model(all: &[SessionEntry], dups: &HashSet<i64>, q: &ViewportQuery) -> (u64, Vec<i64>) {
    let text = q.search.as_deref().map(str::trim).filter(|t| !t.is_empty());
    let mut rows: Vec<&SessionEntry> = all
        .iter()
        .filter(|e| match q.scope {
            ViewScope::All => e.kind != EntryKind::Directory,
            ViewScope::Deleted => e.kind != EntryKind::Directory && e.deleted,
            ViewScope::Carved => e.carved.is_some(),
            ViewScope::Folder { parent_id } => e.parent_id == parent_id,
        })
        .filter(|e| {
            text.is_none_or(|t| {
                let hay = if t.contains('/') { &e.path } else { &e.name };
                hay.to_ascii_lowercase().contains(&t.to_ascii_lowercase())
            })
        })
        .filter(|e| q.categories.is_empty() || q.categories.contains(&e.category))
        .filter(|e| q.health.is_empty() || q.health.contains(&HealthState::of(&e.health)))
        .filter(|e| {
            !q.hide_duplicates
                || !(e.carved.as_ref().is_some_and(|c| c.overlap_bytes > 0) || dups.contains(&e.id))
        })
        .collect();
    let folder = matches!(q.scope, ViewScope::Folder { .. });
    rows.sort_by(|a, b| {
        let dirs_first = if folder {
            (b.kind == EntryKind::Directory).cmp(&(a.kind == EntryKind::Directory))
        } else {
            Ordering::Equal
        };
        let primary = match q.sort {
            ViewSortKey::Name => nocase(&a.name).cmp(&nocase(&b.name)),
            ViewSortKey::Size => a.size.cmp(&b.size),
            ViewSortKey::Modified => a.modified.cmp(&b.modified),
            ViewSortKey::Health => health_order(a).cmp(&health_order(b)),
            ViewSortKey::Category => a.category.as_str().cmp(b.category.as_str()),
        };
        let primary = if q.descending {
            primary.reverse()
        } else {
            primary
        };
        let by_name = if q.sort == ViewSortKey::Name {
            Ordering::Equal
        } else {
            nocase(&a.name).cmp(&nocase(&b.name))
        };
        dirs_first.then(primary).then(by_name).then(a.id.cmp(&b.id))
    });
    let limit = match q.limit {
        0 => DEFAULT_PAGE,
        n => n.min(MAX_PAGE),
    } as usize;
    let total = rows.len() as u64;
    let page = rows
        .into_iter()
        .skip(q.offset as usize)
        .take(limit)
        .map(|e| e.id)
        .collect();
    (total, page)
}

fn random_search(rng: &mut Rng, all: &[SessionEntry]) -> Option<String> {
    match rng.below(7) {
        0 => None,
        1 => Some(rng.pick(&NAME_PIECES).to_string()),
        // A slice of a real name, with its case flipped and spaces around it.
        2 | 3 => {
            let e = rng.pick(all);
            let chars: Vec<char> = e.name.chars().collect();
            let a = rng.usize(chars.len());
            let b = (a + 1 + rng.usize(5)).min(chars.len());
            let mut t: String = chars[a..b].iter().collect();
            if rng.chance(1, 2) {
                t = t.to_ascii_uppercase();
            }
            Some(format!(
                "{}{t}{}",
                " ".repeat(rng.usize(2)),
                " ".repeat(rng.usize(2))
            ))
        }
        // A path search.
        4 => Some(rng.pick(&["/d1/", "/D1/sub", "$Carved/", "/"]).to_string()),
        5 => Some(
            rng.pick(&["%", "_", "%_", "a%b", "日本", "   "])
                .to_string(),
        ),
        _ => Some(
            rng.pick(&["rep", "REPORT", "ab.jpg", "x.t", "zzz-none"])
                .to_string(),
        ),
    }
}

fn random_query(rng: &mut Rng, all: &[SessionEntry]) -> ViewportQuery {
    let folders: Vec<i64> = all
        .iter()
        .filter(|e| e.kind == EntryKind::Directory)
        .map(|e| e.id)
        .collect();
    let scope = match rng.below(5) {
        0 => ViewScope::All,
        1 => ViewScope::Deleted,
        2 => ViewScope::Carved,
        3 => ViewScope::Folder { parent_id: None },
        _ => ViewScope::Folder {
            parent_id: Some(*rng.pick(&folders)),
        },
    };
    let cats = [
        EntryCategory::Photo,
        EntryCategory::Document,
        EntryCategory::Video,
        EntryCategory::Archive,
        EntryCategory::Other,
        EntryCategory::Folder,
    ];
    let healths = [
        HealthState::Intact,
        HealthState::Partial,
        HealthState::Overwritten,
        HealthState::Unknown,
    ];
    ViewportQuery {
        scope,
        search: random_search(rng, all),
        categories: cats.iter().copied().filter(|_| rng.chance(1, 4)).collect(),
        health: healths
            .iter()
            .copied()
            .filter(|_| rng.chance(1, 4))
            .collect(),
        hide_duplicates: rng.chance(1, 2),
        sort: *rng.pick(&[
            ViewSortKey::Name,
            ViewSortKey::Size,
            ViewSortKey::Modified,
            ViewSortKey::Health,
            ViewSortKey::Category,
        ]),
        descending: rng.chance(1, 2),
        offset: *rng.pick(&[0u64, 0, 1, 3, 10, 1000]),
        limit: *rng.pick(&[0u64, 1, 3, 7, 50]),
    }
}

#[test]
fn viewport_pages_and_counts_match_a_brute_force_model() {
    let mut rng = Rng::new(0xA2_0007);
    for trial in 0..4 {
        let s = viewport_session(&mut rng);
        let all = s
            .query_entries(&SessionFilter {
                limit: MAX_PAGE,
                ..SessionFilter::default()
            })
            .unwrap()
            .entries;
        let dups: HashSet<i64> = s.duplicate_links().unwrap().into_keys().collect();
        for indexed in [false, true] {
            if indexed {
                s.ensure_query_indexes().unwrap();
                assert!(s.search_index_ready());
            }
            for _ in 0..150 {
                let q = random_query(&mut rng, &all);
                let page = s.query_viewport(&q).unwrap();
                let (total, ids) = model(&all, &dups, &q);
                let got: Vec<i64> = page.entries.iter().map(|e| e.id).collect();
                assert_eq!(
                    (page.total, &got),
                    (total, &ids),
                    "trial {trial} indexed {indexed}: {q:?}"
                );
                let text = q.search.as_deref().map(str::trim).unwrap_or("");
                let fts = indexed && !text.contains('/') && text.chars().count() >= 3;
                assert_eq!(page.search_indexed, fts, "{q:?}");
            }
        }
        // Sidebar counts.
        let c = s.view_summary_counts().unwrap();
        let files: Vec<&SessionEntry> = all
            .iter()
            .filter(|e| e.kind != EntryKind::Directory)
            .collect();
        assert_eq!(c.files, files.len() as u64);
        assert_eq!(c.bytes, files.iter().map(|e| e.size).sum::<u64>());
        assert_eq!(
            c.deleted_files,
            files.iter().filter(|e| e.deleted).count() as u64
        );
        assert_eq!(
            c.deleted_bytes,
            files
                .iter()
                .filter(|e| e.deleted)
                .map(|e| e.size)
                .sum::<u64>()
        );
        assert_eq!(
            c.carved_files,
            files.iter().filter(|e| e.is_carved()).count() as u64
        );
        assert_eq!(
            c.carved_bytes,
            files
                .iter()
                .filter(|e| e.is_carved())
                .map(|e| e.size)
                .sum::<u64>()
        );
        assert_eq!(c.folders, (all.len() - files.len()) as u64);
        let mut by_cat: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
        let mut by_health: HashMap<String, u64> = HashMap::new();
        let mut months: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        for e in &files {
            let t = by_cat.entry(e.category.as_str()).or_default();
            t.0 += 1;
            t.1 += u64::from(e.deleted);
            t.2 += e.size;
            let h = match HealthState::of(&e.health) {
                HealthState::Intact => "intact",
                HealthState::Partial => "partial",
                HealthState::Overwritten => "overwritten",
                HealthState::Unknown => "unknown",
            };
            *by_health.entry(h.into()).or_default() += 1;
            if let Some(ms) = e.modified.filter(|&m| m > 0) {
                let (y, m, _) = bib_io::bytes::civil_from_days((ms / 1000).div_euclid(86_400));
                let t = months.entry(format!("{y:04}-{m:02}")).or_default();
                t.0 += 1;
                t.1 += u64::from(e.deleted);
                t.2 += e.size;
            }
        }
        let mut want_cats: Vec<(&str, (u64, u64, u64))> = by_cat.into_iter().collect();
        want_cats.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(b.0)));
        let got_cats: Vec<(&str, (u64, u64, u64))> = c
            .by_category
            .iter()
            .map(|x| (x.category.as_str(), (x.files, x.deleted_files, x.bytes)))
            .collect();
        assert_eq!(got_cats, want_cats, "trial {trial}");
        assert_eq!(c.by_health, by_health);
        let got_months: Vec<(String, (u64, u64, u64))> = c
            .timeline
            .iter()
            .map(|b| (b.month.clone(), (b.files, b.deleted_files, b.bytes)))
            .collect();
        assert_eq!(got_months, months.into_iter().collect::<Vec<_>>());
    }
}
