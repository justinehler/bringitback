//! The desktop bridge end to end, without a webview: open a synthetic APFS disk image,
//! scan it, list entries, preview through the `bib-preview` Range handler, read hex,
//! check destinations, recover with a SHA-256 manifest, save/load the session, switch
//! checkpoints and image the partition.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::models::*;
use bringitback_desktop_lib::preview::{serve, PreviewRequest};
use sha2::{Digest, Sha256};

const BLOCK: u64 = 4096;
/// The container partition starts at LBA 40 of the GPT disk.
const PART_OFFSET: u64 = 40 * 512;

fn sha256(d: &[u8]) -> String {
    Sha256::digest(d)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A structurally valid 64x48 PNG with a random IDAT payload.
fn png(seed: u64, idat: usize) -> Vec<u8> {
    let chunk = |out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let c = crc32(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    };
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = 64u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&48u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut v, b"IHDR", &ihdr);
    chunk(&mut v, b"IDAT", &random_bytes(seed, idat));
    chunk(&mut v, b"IEND", &[]);
    v
}

/// A JPEG whose start-of-frame says 640x480.
fn jpeg(seed: u64, len: usize) -> Vec<u8> {
    let mut v = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
    v.extend_from_slice(
        b"\xFF\xC0\x00\x11\x08\x01\xE0\x02\x80\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01",
    );
    v.extend(
        random_bytes(seed, len)
            .into_iter()
            .map(|b| if b == 0xFF { 0xFE } else { b }),
    );
    v.extend_from_slice(b"\xFF\xD9");
    v
}

struct Disk {
    image: Vec<u8>,
    photo: Vec<u8>,
    notes: Vec<u8>,
    lost: Vec<u8>,
    photo_phys: u64,
}

/// Live: `Pictures/photo.png`, `Pictures/shot.jpg`, `Docs/notes.md`. `Old/lost.png` and
/// `Old/trimmed.jpg` exist at the first checkpoint and are deleted afterwards; the
/// blocks of `trimmed.jpg` are then zeroed, as an SSD does after TRIM.
fn disk() -> Disk {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Desk", true);
    v.keep_omap_history = true;
    let photo = png(1, 30_000);
    let shot = jpeg(2, 12_000);
    let notes = b"# Notes\n\nRecovered by BringItBack.\n".repeat(20);
    let lost = png(3, 9_000);
    v.add_file(&mut cb, "Pictures/photo.png", &photo, Layout::Contiguous);
    v.add_file(&mut cb, "Pictures/shot.jpg", &shot, Layout::Contiguous);
    v.add_file(&mut cb, "Docs/notes.md", &notes, Layout::Contiguous);
    v.add_file(&mut cb, "Old/lost.png", &lost, Layout::Contiguous);
    v.add_file(
        &mut cb,
        "Old/trimmed.jpg",
        &jpeg(4, 20_000),
        Layout::Contiguous,
    );
    let trimmed = v.file_extents("Old/trimmed.jpg");
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Old");
    cb.commit(&mut [&mut v]);
    for e in trimmed {
        cb.write_at_block(e.phys, &vec![0u8; e.len as usize]);
    }
    let photo_phys = v.file_extents("Pictures/photo.png")[0].phys * BLOCK;
    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Desktop-Disk-001", *b"Desktop-Part-001");
    Disk {
        image,
        photo,
        notes,
        lost,
        photo_phys,
    }
}

#[derive(Default)]
struct Collect {
    scan: Mutex<Vec<(String, ScanEvent)>>,
    recovery: Mutex<Vec<RecoveryProgress>>,
    imaging: Mutex<Vec<ImagingProgress>>,
}

impl EventSink for Collect {
    fn scan_event(&self, id: &str, e: &ScanEvent) {
        self.scan.lock().unwrap().push((id.to_string(), e.clone()));
    }
    fn recovery_progress(&self, p: &RecoveryProgress) {
        self.recovery.lock().unwrap().push(p.clone());
    }
    fn imaging_progress(&self, p: &ImagingProgress) {
        self.imaging.lock().unwrap().push(p.clone());
    }
}

fn wait_job<T: Clone>(list: &Mutex<Vec<T>>, done: impl Fn(&T) -> bool) -> T {
    let start = Instant::now();
    loop {
        if let Some(x) = list.lock().unwrap().iter().find(|x| done(x)) {
            return x.clone();
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "job did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn find<'a>(entries: &'a [FsEntry], name: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not listed"))
}

fn get(
    b: &Backend,
    path: &str,
    range: Option<&str>,
    method: &str,
) -> bringitback_desktop_lib::preview::PreviewResponse {
    serve(
        b,
        PreviewRequest {
            method,
            path,
            query: None,
            range,
            origin: Some("tauri://localhost"),
        },
    )
}

/// The path `convertFileSrc` produces for a `bib-preview:` URL (percent-encoded).
fn protocol_path(url: &str) -> String {
    let rest = url.strip_prefix("bib-preview:").unwrap();
    let enc: String = rest
        .bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (c as char).to_string()
            }
            _ => format!("%{c:02X}"),
        })
        .collect();
    format!("/{enc}")
}

struct Setup {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    img: PathBuf,
    disk: Disk,
    sink: Arc<Collect>,
    backend: Backend,
}

fn setup() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let images = root.join("images");
    std::fs::create_dir_all(&images).unwrap();
    let disk = disk();
    let img = images.join("desk.img");
    std::fs::write(&img, &disk.image).unwrap();
    let sink = Arc::new(Collect::default());
    let backend = Backend::new(root.join("work"), sink.clone()).with_job_delay(Duration::ZERO);
    Setup {
        _tmp: tmp,
        root,
        img,
        disk,
        sink,
        backend,
    }
}

fn scan(s: &Setup, mode: ScanMode) -> (DeviceInfo, ScanSession) {
    let dev = s.backend.open_disk_image(s.img.to_str().unwrap()).unwrap();
    let part = dev.partitions[0].clone();
    let started = s
        .backend
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    assert_eq!(started.state, ScanState::Running);
    let done = s
        .backend
        .wait_for_scan(&started.id, Duration::from_secs(60))
        .unwrap();
    (dev, done)
}

#[test]
fn open_scan_preview_hex_recover_save_and_reload() {
    let s = setup();
    let b = &s.backend;
    assert!(b.open_disk_image("relative.img").is_err());
    assert!(b.open_disk_image(s.root.to_str().unwrap()).is_err());

    // Open: GPT disk with one APFS partition, probed by the engine.
    let (dev, session) = scan(&s, ScanMode::Deep);
    assert_eq!(dev.bus, BusKind::Image);
    assert_eq!(dev.media, MediaKind::Image);
    assert_eq!(
        dev.image_path.as_deref(),
        Some(std::fs::canonicalize(&s.img).unwrap().to_str().unwrap())
    );
    assert_eq!(dev.size, s.disk.image.len() as u64);
    assert!(dev
        .advisories
        .iter()
        .any(|a| a.code == AdvisoryCode::ImageReadOnly));
    assert_eq!(dev.partitions.len(), 1);
    let part = &dev.partitions[0];
    assert_eq!(part.fs, FilesystemKind::Apfs);
    assert_eq!(part.offset, PART_OFFSET);
    assert!(part.encryption.is_none());
    assert!(b.list_devices().unwrap().iter().any(|d| d.id == dev.id));
    let json = serde_json::to_value(&dev).unwrap();
    assert_eq!(json["partitions"][0]["fs"], "apfs");
    assert_eq!(json["imagePath"], dev.image_path.clone().unwrap());

    // Scan finished: counts, history points and streamed events.
    assert_eq!(session.state, ScanState::Done, "{session:?}");
    assert_eq!(session.fs, FilesystemKind::Apfs);
    assert_eq!(session.mode, ScanMode::Deep);
    assert_eq!(session.bytes_scanned, session.bytes_total);
    assert!(session.counts.found >= 5);
    assert!(session.counts.deleted >= 2);
    assert!(session.counts.folders >= 3);
    assert!(!session.checkpoints.is_empty());
    assert_eq!(session.map.hits.len(), session.map.buckets as usize);
    assert!(session.map.hits.iter().sum::<u32>() > 0);
    {
        let events = s.sink.scan.lock().unwrap();
        assert!(events.iter().all(|(id, _)| id == &session.id));
        assert!(events
            .iter()
            .any(|(_, e)| matches!(e, ScanEvent::Entries { entries, .. } if !entries.is_empty())));
        assert!(events
            .iter()
            .any(|(_, e)| matches!(e, ScanEvent::Reset { .. })));
        let last = events
            .iter()
            .rev()
            .find_map(|(_, e)| match e {
                ScanEvent::Progress { session } => Some(session.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(last.state, ScanState::Done);
        let wire = serde_json::to_value(&events[0].1).unwrap();
        assert_eq!(wire["type"], "progress");
        assert!(wire["session"]["startedAt"]
            .as_str()
            .unwrap()
            .ends_with('Z'));
    }

    // Entries: one clean copy of each file; carved copies of known files are hidden.
    let entries = b.get_entries(&session.id).unwrap();
    let photo = find(&entries, "photo.png");
    assert_eq!(photo.size, s.disk.photo.len() as u64);
    assert_eq!(photo.preview, PreviewKind::Image);
    assert_eq!(photo.category, FileCategory::Photo);
    assert!(matches!(photo.source, EntrySource::Live));
    assert!(matches!(photo.meta, FsMeta::Apfs { inode, .. } if inode > 0));
    assert_eq!(photo.health, RecoveryHealth::Intact);
    assert!(photo.parent_id.is_some());
    assert_eq!(entries.iter().filter(|e| e.name == "photo.png").count(), 1);
    let lost = find(&entries, "lost.png");
    assert!(lost.deleted);
    assert!(matches!(lost.source, EntrySource::Checkpoint { .. }));
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.name.ends_with(".png") && e.size == s.disk.lost.len() as u64)
            .count(),
        1
    );
    // TRIM: the zeroed JPEG is known by name but its content is gone.
    let trimmed = find(&entries, "trimmed.jpg");
    assert!(trimmed.deleted);
    assert_eq!(trimmed.health, RecoveryHealth::Overwritten);
    assert_eq!(trimmed.content_status, Some(ContentStatus::ZeroedTrim));
    assert_eq!(trimmed.recoverable, 0.0);
    let notes = find(&entries, "notes.md");
    assert_eq!(notes.preview, PreviewKind::Text);
    let ids: std::collections::HashSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    assert!(entries
        .iter()
        .filter_map(|e| e.parent_id.as_deref())
        .all(|p| ids.contains(p)));
    let wire = serde_json::to_value(photo).unwrap();
    assert_eq!(wire["source"]["tier"], "live");
    assert_eq!(wire["meta"]["fs"], "apfs");
    assert!(wire["meta"]["parentInode"].as_u64().unwrap() > 0);

    // Previews: image metadata + protocol URL, inline text, honest TRIM message.
    let url = match b.get_preview(&session.id, &photo.id).unwrap() {
        PreviewPayload::Image {
            url,
            width,
            height,
            format,
            ..
        } => {
            assert_eq!((width, height, format.as_str()), (64, 48, "PNG"));
            assert_eq!(url, format!("bib-preview:file/{}/{}", session.id, photo.id));
            url
        }
        p => panic!("{p:?}"),
    };
    let shot = find(&entries, "shot.jpg");
    match b.get_preview(&session.id, &shot.id).unwrap() {
        PreviewPayload::Image {
            width,
            height,
            format,
            ..
        } => {
            assert_eq!((width, height, format.as_str()), (640, 480, "JPEG"));
        }
        p => panic!("{p:?}"),
    }
    match b.get_preview(&session.id, &notes.id).unwrap() {
        PreviewPayload::Text {
            language,
            text,
            truncated,
        } => {
            assert_eq!(language, TextLanguage::Markdown);
            assert_eq!(text.as_bytes(), s.disk.notes.as_slice());
            assert!(!truncated);
        }
        p => panic!("{p:?}"),
    }
    match b.get_preview(&session.id, &trimmed.id).unwrap() {
        PreviewPayload::None { reason } => assert!(reason.contains("TRIM"), "{reason}"),
        p => panic!("{p:?}"),
    }
    let folder = entries
        .iter()
        .find(|e| e.kind == EntryKind::Folder)
        .unwrap();
    assert!(matches!(
        b.get_preview(&session.id, &folder.id).unwrap(),
        PreviewPayload::None { .. }
    ));

    // The bib-preview protocol streams straight from the image, with real Range support.
    let path = protocol_path(&url);
    let size = s.disk.photo.len();
    let r = get(b, &path, Some("bytes=0-99"), "GET");
    assert_eq!(r.status, 206);
    assert_eq!(r.body, s.disk.photo[..100]);
    assert_eq!(
        r.header("Content-Range"),
        Some(format!("bytes 0-99/{size}").as_str())
    );
    assert_eq!(r.header("Content-Length"), Some("100"));
    assert_eq!(r.header("Accept-Ranges"), Some("bytes"));
    assert_eq!(r.header("Content-Type"), Some("image/png"));
    let r = get(b, &path, Some("bytes=1000-"), "GET");
    assert_eq!(r.status, 206);
    assert_eq!(r.body, s.disk.photo[1000..]);
    let r = get(b, &path, Some("bytes=-16"), "GET");
    assert_eq!(r.body, s.disk.photo[size - 16..]);
    assert_eq!(
        r.header("Content-Range"),
        Some(format!("bytes {}-{}/{size}", size - 16, size - 1).as_str())
    );
    let r = get(b, &path, None, "GET");
    assert_eq!(r.status, 200);
    assert_eq!(sha256(&r.body), sha256(&s.disk.photo));
    let r = get(b, &path, None, "HEAD");
    assert!(r.body.is_empty());
    assert_eq!(r.header("Content-Length"), Some(size.to_string().as_str()));
    assert_eq!(
        get(b, &path, Some(&format!("bytes={size}-")), "GET").status,
        416
    );
    assert_eq!(get(b, &path, None, "OPTIONS").status, 204);
    assert_eq!(get(b, &path, None, "POST").status, 405);
    let thumb = protocol_path(&format!(
        "bib-preview:thumb/{}/{}?size=128",
        session.id, photo.id
    ));
    let t = get(b, &thumb, None, "GET");
    assert_eq!(t.status, 200);
    assert_eq!(t.body, s.disk.photo);
    assert_eq!(
        get(
            b,
            &protocol_path(&format!("bib-preview:thumb/{}/{}", session.id, notes.id)),
            None,
            "GET"
        )
        .status,
        404
    );
    assert_eq!(get(b, "/file%2Fnope%2F1", None, "GET").status, 404);
    assert_eq!(
        get(
            b,
            &protocol_path(&format!("bib-preview:file/{}/{}", session.id, folder.id)),
            None,
            "GET"
        )
        .status,
        404
    );
    // A deleted file streams from its old blocks too.
    let lost_url = format!("bib-preview:file/{}/{}", session.id, lost.id);
    assert_eq!(
        get(b, &protocol_path(&lost_url), None, "GET").body,
        s.disk.lost
    );

    // Hex and extents: file bytes with their physical location on the disk.
    let phys = PART_OFFSET + s.disk.photo_phys;
    let hex = b.read_hex(&session.id, &photo.id, 0, 64).unwrap();
    assert_eq!(hex.bytes, s.disk.photo[..64]);
    assert_eq!(hex.physical_offset, Some(phys));
    assert_eq!(hex.file_size, size as u64);
    let hex = b.read_hex(&session.id, &photo.id, 4096 + 7, 32).unwrap();
    assert_eq!(hex.bytes, s.disk.photo[4103..4135]);
    assert_eq!(hex.physical_offset, Some(phys + 4103));
    assert!(b.read_hex(&session.id, &photo.id, 0, 0).is_err());
    assert!(b.read_hex(&session.id, &photo.id, 0, 1 << 20).is_err());
    let ext = b.get_extents(&session.id, &photo.id).unwrap();
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].physical_offset, phys);
    assert_eq!(ext[0].logical_offset, 0);
    assert_eq!(ext[0].state, ExtentState::Intact);
    let ext = b.get_extents(&session.id, &trimmed.id).unwrap();
    assert!(ext.iter().all(|x| x.state == ExtentState::Overwritten));
    let history = b.get_history(&session.id, &photo.id).unwrap();
    assert!(!history.is_empty());
    assert!(history.iter().all(|h| h.name == "photo.png"));

    // Destinations: the folder holding the image is refused, another folder is fine.
    let check = b
        .check_destination(
            s.img.parent().unwrap().join("out").to_str().unwrap(),
            &session.id,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(check.same_device);
    let out = s.root.join("recovered");
    std::fs::create_dir_all(&out).unwrap();
    let check = b
        .check_destination(out.to_str().unwrap(), &session.id)
        .unwrap();
    assert!(!check.same_device);
    assert!(check.info.writable);
    assert!(check.info.free_bytes.is_some_and(|f| f > 0));
    let wire = serde_json::to_value(&check).unwrap();
    assert_eq!(wire["sameDevice"], false);
    assert!(wire["path"].is_string(), "flattened DestinationInfo");

    // Recovery: refused into the image's folder, byte-exact elsewhere with a manifest.
    let plan = |dest: &Path, ids: Vec<String>, include_partial: bool| RecoveryPlan {
        session_id: session.id.clone(),
        entry_ids: ids,
        destination: dest.to_string_lossy().into_owned(),
        conflict: ConflictStrategy::KeepBoth,
        preserve_hierarchy: false,
        unhide_dot_folders: false,
        preserve_timestamps: true,
        include_partial,
        write_manifest: true,
        repair_media: false,
        reference_video_path: None,
        resume: false,
    };
    let err = b
        .start_recovery(plan(
            &s.img.parent().unwrap().join("x"),
            vec![photo.id.clone()],
            false,
        ))
        .unwrap_err();
    assert_eq!(err.code(), "sameDevice");
    let job = b
        .start_recovery(plan(
            &out,
            vec![
                photo.id.clone(),
                notes.id.clone(),
                lost.id.clone(),
                trimmed.id.clone(),
            ],
            false,
        ))
        .unwrap();
    let fin = wait_job(&s.sink.recovery, |p: &RecoveryProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{fin:?}");
    assert_eq!(fin.recovered, 3);
    assert_eq!(fin.skipped, 1, "the TRIM-zeroed file is left out");
    assert!(fin.failed.is_empty(), "{:?}", fin.failed);
    assert_eq!(fin.bytes_done, fin.bytes_total);
    for (name, data) in [
        ("photo.png", &s.disk.photo),
        ("notes.md", &s.disk.notes),
        ("lost.png", &s.disk.lost),
    ] {
        assert_eq!(
            sha256(&std::fs::read(out.join(name)).unwrap()),
            sha256(data),
            "{name}"
        );
    }
    assert!(!out.join("trimmed.jpg").exists());
    let manifest = std::fs::read_to_string(out.join("recovery-manifest.sha256")).unwrap();
    let lines: BTreeMap<&str, &str> = manifest
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let (h, p) = l.split_once("  ").unwrap();
            (p, h)
        })
        .collect();
    assert_eq!(lines.len(), 3);
    for (p, h) in &lines {
        assert_eq!(&sha256(&std::fs::read(out.join(p)).unwrap()), h);
    }
    assert_eq!(lines["photo.png"], sha256(&s.disk.photo));
    assert!(out.join("recovery-report.json").is_file());

    // Save, then reload in the same app: same entries, previews still stream.
    let saved = s.root.join("saved.bibscan");
    b.save_session(&session.id, saved.to_str().unwrap())
        .unwrap();
    assert_eq!(
        b.session(&session.id).unwrap().saved_path.as_deref(),
        Some(saved.to_str().unwrap())
    );
    let loaded = b.load_session(saved.to_str().unwrap()).unwrap();
    assert_ne!(loaded.id, session.id);
    assert_eq!(loaded.state, ScanState::Done);
    assert_eq!(loaded.device_id, dev.id);
    assert_eq!(loaded.counts.found, session.counts.found);
    let again = b.get_entries(&loaded.id).unwrap();
    assert_eq!(again.len(), entries.len());
    let photo2 = find(&again, "photo.png");
    let r = get(
        b,
        &protocol_path(&format!("bib-preview:file/{}/{}", loaded.id, photo2.id)),
        Some("bytes=0-9"),
        "GET",
    );
    assert_eq!(r.body, s.disk.photo[..10]);
    // Loading the same file twice returns the open session.
    assert_eq!(
        b.load_session(saved.to_str().unwrap()).unwrap().id,
        loaded.id
    );
    let junk = s.root.join("junk.bibscan");
    std::fs::write(&junk, b"not a scan").unwrap();
    assert_eq!(
        b.load_session(junk.to_str().unwrap()).unwrap_err().code(),
        "invalidInput"
    );

    // Not running any more: pausing is refused, cancelling is a no-op.
    assert!(b.pause_scan(&session.id).is_err());
    assert!(b.resume_scan(&session.id).is_err());
    b.cancel_scan(&session.id).unwrap();
    assert!(b.get_entries("nope").is_err());
}

#[test]
fn checkpoints_switch_the_visible_tree() {
    let s = setup();
    let b = &s.backend;
    let (_, session) = scan(&s, ScanMode::Quick);
    assert_eq!(session.state, ScanState::Done);
    let latest = b.get_entries(&session.id).unwrap();
    assert!(
        latest.iter().all(|e| e.name != "lost.png"),
        "quick scans don't read history"
    );
    // The oldest checkpoint still holds the deleted folder.
    let oldest = session.checkpoints.iter().map(|c| c.xid).min().unwrap();
    let switched = b.set_checkpoint(&session.id, Some(oldest)).unwrap();
    assert_eq!(switched.active_checkpoint, Some(oldest));
    let cp = switched
        .checkpoints
        .iter()
        .find(|c| c.xid == oldest)
        .unwrap();
    assert!(cp.recoverable_count >= 2, "{cp:?}");
    let old = b.get_entries(&session.id).unwrap();
    let lost = find(&old, "lost.png");
    assert!(lost.id.starts_with(&format!("x{oldest}-")));
    assert_eq!(
        b.read_entry(&session.id, &lost.id, 0, s.disk.lost.len())
            .unwrap(),
        s.disk.lost
    );
    assert!(matches!(
        b.get_preview(&session.id, &lost.id).unwrap(),
        PreviewPayload::Image { .. }
    ));
    assert!(s
        .sink
        .scan
        .lock()
        .unwrap()
        .iter()
        .any(|(_, e)| matches!(e, ScanEvent::Reset { entries, .. } if entries.iter().any(|x| x.id == lost.id))));
    // Recover straight from the checkpoint view.
    let out = s.root.join("from-checkpoint");
    let job = b
        .start_recovery(RecoveryPlan {
            session_id: session.id.clone(),
            entry_ids: vec![lost.id.clone()],
            destination: out.to_string_lossy().into_owned(),
            conflict: ConflictStrategy::KeepBoth,
            preserve_hierarchy: true,
            unhide_dot_folders: false,
            preserve_timestamps: false,
            include_partial: true,
            write_manifest: true,
            repair_media: false,
            reference_video_path: None,
            resume: false,
        })
        .unwrap();
    let fin = wait_job(&s.sink.recovery, |p: &RecoveryProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{fin:?}");
    assert_eq!(fin.recovered, 1);
    assert_eq!(
        std::fs::read(out.join("Desk/Old/lost.png")).unwrap(),
        s.disk.lost
    );
    // Back to the latest view.
    let back = b.set_checkpoint(&session.id, None).unwrap();
    assert_eq!(back.active_checkpoint, None);
    assert_eq!(b.get_entries(&session.id).unwrap().len(), latest.len());
    assert!(b.set_checkpoint(&session.id, Some(999_999)).is_err());

    // Checkpoint databases are scratch files of this run: closing the scan removes them.
    let scratch = |id: &str| -> Vec<PathBuf> {
        std::fs::read_dir(s.root.join("work"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("{id}-x")))
            })
            .collect()
    };
    assert!(!scratch(&session.id).is_empty());
    b.close_session(&session.id).unwrap();
    assert_eq!(scratch(&session.id), Vec::<PathBuf>::new());
}

#[test]
fn disk_imaging_copies_the_partition_and_guards_the_source() {
    let s = setup();
    let b = &s.backend;
    let dev = b.open_disk_image(s.img.to_str().unwrap()).unwrap();
    let part = dev.partitions[0].clone();
    let dest = s.root.join("copy.img");
    let check = b
        .check_image_destination(dest.to_str().unwrap(), &dev.id, None)
        .unwrap();
    assert!(!check.same_device);
    assert_eq!(check.enough_space, Some(true));
    let same = b
        .check_image_destination(s.img.to_str().unwrap(), &dev.id, None)
        .unwrap();
    assert!(same.same_device);
    let req = |d: &Path| ImagingRequest {
        device_id: dev.id.clone(),
        partition_id: Some(part.id.clone()),
        destination: d.to_string_lossy().into_owned(),
        format: ImageFormat::Raw,
        skip_bad_sectors: false,
        read_retries: 1,
        mapfile_path: None,
        max_retries: None,
        skip_size: None,
        reverse: None,
        optical_profile: None,
        min_read_rate_bps: None,
        slow_read_timeout_ms: None,
        pause_on_latency_cliff: None,
    };
    assert_eq!(
        b.create_disk_image(req(&s.img)).unwrap_err().code(),
        "sameDevice"
    );
    assert!(b
        .create_disk_image(req(&s.root.join("missing/dir/x.img")))
        .is_err());
    let job = b.create_disk_image(req(&dest)).unwrap();
    let fin = wait_job(&s.sink.imaging, |p: &ImagingProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done);
    assert_eq!(fin.bad_sectors, 0);
    assert_eq!(fin.bytes_done, part.size);
    let copy = std::fs::read(&dest).unwrap();
    let start = part.offset as usize;
    assert_eq!(
        sha256(&copy),
        sha256(&s.disk.image[start..start + part.size as usize])
    );
    // The copy is itself a scannable APFS volume.
    let opened = b.open_disk_image(dest.to_str().unwrap()).unwrap();
    assert_eq!(opened.partitions[0].fs, FilesystemKind::Apfs);
    assert_eq!(opened.partitions[0].id, format!("{}:whole", opened.id));
    // Unlocking an unencrypted volume is refused with a clear message.
    let err = b
        .unlock_volume(UnlockRequest {
            partition_id: part.id.clone(),
            method: UnlockMethod::Password,
            secret: "x".into(),
            pim: None,
            hidden: None,
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalidInput");
}

#[test]
fn encrypted_volumes_unlock_with_password_and_scan() {
    let f = apfs_testgen::fixtures::encrypted();
    let tmp = tempfile::tempdir().unwrap();
    let images = tmp.path().join("images");
    std::fs::create_dir_all(&images).unwrap();
    let img = images.join("enc.img");
    std::fs::write(&img, &f.image).unwrap();
    let sink = Arc::new(Collect::default());
    let b = Backend::new(tmp.path().join("work"), sink);
    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let part = dev.partitions[0].clone();
    let enc = part.encryption.clone().expect("encrypted volume");
    assert!(enc.locked);
    assert_eq!(enc.kind, EncryptionKind::Filevault);
    assert!(enc.accepts.contains(&UnlockMethod::Password));
    let wrong = b
        .unlock_volume(UnlockRequest {
            partition_id: part.id.clone(),
            method: UnlockMethod::Password,
            secret: "wrong".into(),
            pim: None,
            hidden: None,
        })
        .unwrap_err();
    assert_eq!(wrong.code(), "badCredentials");
    let devices = b
        .unlock_volume(UnlockRequest {
            partition_id: part.id.clone(),
            method: UnlockMethod::Password,
            secret: f.password.clone().unwrap(),
            pim: None,
            hidden: None,
        })
        .unwrap();
    let unlocked = devices.iter().find(|d| d.id == dev.id).unwrap();
    assert!(!unlocked.partitions[0].encryption.as_ref().unwrap().locked);
    let s = b
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Quick,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    let done = b.wait_for_scan(&s.id, Duration::from_secs(60)).unwrap();
    assert_eq!(done.state, ScanState::Done);
    let entries = b.get_entries(&s.id).unwrap();
    let readme = find(&entries, "readme.txt");
    let want = &f.files["Documents/readme.txt"];
    assert_eq!(
        b.read_entry(&s.id, &readme.id, 0, want.len()).unwrap(),
        *want
    );
}

#[test]
fn pull_mode_pages_entries_without_push_flood_and_dedups_active_scans() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let d = disk();
    let img = root.join("disk.img");
    std::fs::write(&img, &d.image).unwrap();
    let sink = Arc::new(Collect::default());
    let b =
        Backend::new_pull_mode(root.join("sessions"), sink.clone()).with_job_delay(Duration::ZERO);
    let dev = b.open_disk_image(&img.to_string_lossy()).unwrap();
    let part = &dev.partitions[0];

    let s1 = b
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Quick,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    // A second immediate start_scan on the same target while running reuses s1.
    let s2 = b
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Quick,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    let done = b.wait_for_scan(&s1.id, Duration::from_secs(60)).unwrap();
    assert_eq!(done.state, ScanState::Done);
    if s2.state == ScanState::Running {
        assert_eq!(s1.id, s2.id);
    }

    // Pull mode must not push ScanEvent::Entries over IPC events.
    let events = sink.scan.lock().unwrap();
    assert!(
        events
            .iter()
            .all(|(_, e)| !matches!(e, ScanEvent::Entries { .. })),
        "pull mode should not push entry batches over IPC events"
    );
    drop(events);

    // Page through all entries with tiny page size = 2 and verify exact match with get_entries.
    let mut pulled = Vec::new();
    let mut cursor = 0i64;
    loop {
        let page = b.get_entries_page(&s1.id, cursor, 2).unwrap();
        pulled.extend(page.entries);
        cursor = page.next_cursor;
        if !page.has_more {
            break;
        }
    }
    let all = b.get_entries(&s1.id).unwrap();
    assert_eq!(pulled.len(), all.len());
    assert!(!pulled.is_empty());
}

#[test]
fn quitting_stops_a_running_scan_within_the_grace_period() {
    let s = setup();
    let b = &s.backend;
    let dev = b.open_disk_image(s.img.to_str().unwrap()).unwrap();
    let started = b
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(dev.partitions[0].id.clone()),
            mode: ScanMode::Deep,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    assert!(b.shutdown_and_wait(Duration::from_secs(20)));
    let after = b.session(&started.id).unwrap();
    assert_ne!(after.state, ScanState::Running, "{after:?}");
    // Idempotent: nothing left to wait for.
    assert!(b.shutdown_and_wait(Duration::from_millis(10)));
}

#[test]
fn viewport_pages_match_the_listing_and_the_summary_counts_it() {
    let s = setup();
    let b = &s.backend;
    let (_, session) = scan(&s, ScanMode::Deep);
    let listed = b.get_entries(&session.id).unwrap();
    let files: Vec<&FsEntry> = listed
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .collect();
    let req = |scope: ViewportScope| ViewportRequest::new(scope, ViewportSort::Name);

    // Every listed file, in name order, with the same wire ids and fields.
    let all = b
        .query_viewport(&session.id, req(ViewportScope::All))
        .unwrap();
    assert_eq!(all.total as usize, files.len());
    let mut names: Vec<String> = files.iter().map(|e| e.name.to_lowercase()).collect();
    names.sort();
    let got: Vec<String> = all.entries.iter().map(|e| e.name.to_lowercase()).collect();
    assert_eq!(got, names);
    for e in &all.entries {
        let same = listed.iter().find(|l| l.id == e.id).expect("listed id");
        assert_eq!(
            (same.size, same.deleted, same.health),
            (e.size, e.deleted, e.health)
        );
    }

    // Paging: two pages of one row each cover the first two rows.
    let mut one = req(ViewportScope::All);
    one.limit = 1;
    one.offset = 1;
    let p = b.query_viewport(&session.id, one).unwrap();
    assert_eq!((p.total, p.offset, p.limit), (all.total, 1, 1));
    assert_eq!(p.entries[0].id, all.entries[1].id);

    // Deleted files only, largest first.
    let mut del = req(ViewportScope::Deleted);
    del.sort = ViewportSort::Size;
    del.descending = true;
    let d = b.query_viewport(&session.id, del).unwrap();
    assert!(d.total >= 2);
    assert!(d.entries.iter().all(|e| e.deleted));
    assert!(d.entries.windows(2).all(|w| w[0].size >= w[1].size));

    // A name search and a category filter.
    let mut found = req(ViewportScope::All);
    found.search = Some("PHOTO".into());
    let f = b.query_viewport(&session.id, found).unwrap();
    assert!(f.entries.iter().any(|e| e.name == "photo.png"));
    assert!(f
        .entries
        .iter()
        .all(|e| e.name.to_lowercase().contains("photo")));
    let mut docs = req(ViewportScope::All);
    docs.categories = vec![FileCategory::Text, FileCategory::Code];
    let t = b.query_viewport(&session.id, docs).unwrap();
    assert!(t.entries.iter().any(|e| e.name == "notes.md"));
    assert!(t
        .entries
        .iter()
        .all(|e| matches!(e.category, FileCategory::Text | FileCategory::Code)));

    // One folder's children, folders first; unknown folders are refused.
    let pictures = listed.iter().find(|e| e.name == "Pictures").unwrap();
    let kids = b
        .query_viewport(
            &session.id,
            req(ViewportScope::Folder {
                parent_id: Some(pictures.id.clone()),
            }),
        )
        .unwrap();
    let kid_names: Vec<&str> = kids.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(kid_names, ["photo.png", "shot.jpg"]);
    let top = b
        .query_viewport(&session.id, req(ViewportScope::Folder { parent_id: None }))
        .unwrap();
    assert!(top.total >= 1);
    assert!(b
        .query_viewport(
            &session.id,
            req(ViewportScope::Folder {
                parent_id: Some("x999-1".into())
            })
        )
        .is_err());

    // Every filter the paged browser sends narrows exactly like the in-memory listing.
    let ids_of = |r: &ViewportRequest| -> Vec<String> {
        let page = b
            .query_viewport(
                &session.id,
                ViewportRequest {
                    limit: 10_000,
                    ..r.clone()
                },
            )
            .unwrap();
        let ids = b.query_viewport_ids(&session.id, r.clone()).unwrap();
        let got: Vec<String> = page.entries.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.ids, got, "{r:?}");
        assert_eq!(ids.total, page.total, "{r:?}");
        assert_eq!(ids.names.len(), ids.ids.len());
        for (i, e) in page.entries.iter().enumerate() {
            assert_eq!(
                (
                    &ids.names[i],
                    ids.sizes[i],
                    ids.health[i],
                    ids.parent_ids[i].as_ref()
                ),
                (&e.name, e.size, e.health, e.parent_id.as_ref()),
                "{r:?}"
            );
        }
        let mut sorted = got;
        sorted.sort();
        sorted
    };
    let model = |keep: &dyn Fn(&FsEntry) -> bool| -> Vec<String> {
        let mut v: Vec<String> = files
            .iter()
            .filter(|e| keep(e))
            .map(|e| e.id.clone())
            .collect();
        v.sort();
        v
    };
    let ext = |e: &FsEntry| {
        e.name
            .rsplit_once('.')
            .filter(|(stem, x)| !stem.is_empty() && !x.is_empty())
            .map(|(_, x)| x.to_lowercase())
            .unwrap_or_default()
    };
    let tier = |e: &FsEntry| match e.source {
        EntrySource::Live => SourceTier::Live,
        EntrySource::DeletedRecord { .. } => SourceTier::DeletedRecord,
        EntrySource::Checkpoint { .. } => SourceTier::Checkpoint,
        EntrySource::Snapshot { .. } => SourceTier::Snapshot,
        EntrySource::Orphan { .. } => SourceTier::Orphan,
        EntrySource::Carved { .. } => SourceTier::Carved,
    };
    let base = req(ViewportScope::All);
    type Keep<'a> = Box<dyn Fn(&FsEntry) -> bool + 'a>;
    let checks: Vec<(ViewportRequest, Keep<'_>)> = vec![
        (
            ViewportRequest {
                only_deleted: true,
                ..base.clone()
            },
            Box::new(|e: &FsEntry| e.deleted),
        ),
        (
            ViewportRequest {
                min_size: Some(10),
                max_size: Some(1_000_000),
                ..base.clone()
            },
            Box::new(|e: &FsEntry| (10..=1_000_000).contains(&e.size)),
        ),
        (
            ViewportRequest {
                extensions: vec![".PNG".into(), "md".into()],
                ..base.clone()
            },
            Box::new(move |e: &FsEntry| ext(e) == "png" || ext(e) == "md"),
        ),
        (
            ViewportRequest {
                sources: vec![SourceTier::Carved, SourceTier::DeletedRecord],
                ..base.clone()
            },
            Box::new(move |e: &FsEntry| {
                matches!(tier(e), SourceTier::Carved | SourceTier::DeletedRecord)
            }),
        ),
        (
            ViewportRequest {
                categories: vec![FileCategory::Code],
                ..base.clone()
            },
            Box::new(|e: &FsEntry| e.category == FileCategory::Code),
        ),
        (
            ViewportRequest {
                categories: vec![FileCategory::Text],
                ..base.clone()
            },
            Box::new(|e: &FsEntry| e.category == FileCategory::Text),
        ),
        (
            ViewportRequest {
                health: vec![RecoveryHealth::Intact],
                ..base.clone()
            },
            Box::new(|e: &FsEntry| e.health == RecoveryHealth::Intact),
        ),
        (
            ViewportRequest {
                only_ids: Some(vec![all.entries[0].id.clone(), "x999-1".into()]),
                ..base.clone()
            },
            Box::new(|e: &FsEntry| e.id == all.entries[0].id),
        ),
        (
            ViewportRequest {
                fold_duplicates: true,
                ..base.clone()
            },
            Box::new(|_: &FsEntry| true),
        ),
    ];
    for (r, keep) in &checks {
        assert_eq!(ids_of(r), model(keep.as_ref()), "{r:?}");
    }
    let mut rev = ViewportRequest {
        sort: ViewportSort::Source,
        descending: true,
        ..base.clone()
    };
    assert_eq!(ids_of(&rev), model(&|_| true));
    rev.offset = 1;
    rev.limit = 1;
    let one_id = b.query_viewport_ids(&session.id, rev).unwrap();
    assert_eq!((one_id.offset, one_id.ids.len()), (1, 1));

    // A folder's files at any depth, and the folder tree.
    let root = listed
        .iter()
        .find(|e| e.parent_id.is_none() && e.kind == EntryKind::Folder)
        .unwrap();
    let under = ids_of(&req(ViewportScope::Subtree {
        root_id: root.id.clone(),
    }));
    let below = |e: &FsEntry| {
        let mut p = e.parent_id.clone();
        while let Some(id) = p {
            if id == root.id {
                return true;
            }
            p = listed
                .iter()
                .find(|l| l.id == id)
                .and_then(|l| l.parent_id.clone());
        }
        false
    };
    assert_eq!(under, model(&below));
    let folders = b
        .query_viewport(
            &session.id,
            ViewportRequest {
                limit: 10_000,
                search: Some("no such name".into()),
                ..req(ViewportScope::Folders)
            },
        )
        .unwrap();
    assert_eq!(folders.total, folders.folder_total);
    assert_eq!(
        folders.total as usize,
        listed
            .iter()
            .filter(|e| e.kind == EntryKind::Folder)
            .count()
    );

    // Per-folder and per-extension totals, and the date histogram.
    let by_parent = b
        .query_viewport_groups(&session.id, base.clone(), ViewportGroupBy::Parent)
        .unwrap();
    for g in &by_parent {
        let kids: Vec<&&FsEntry> = files.iter().filter(|e| e.parent_id == g.key).collect();
        assert_eq!(g.files as usize, kids.len(), "{g:?}");
        assert_eq!(g.bytes, kids.iter().map(|e| e.size).sum::<u64>(), "{g:?}");
    }
    assert_eq!(
        by_parent.iter().map(|g| g.files).sum::<u64>(),
        files.len() as u64
    );
    let by_ext = b
        .query_viewport_groups(&session.id, base.clone(), ViewportGroupBy::Extension)
        .unwrap();
    assert_eq!(
        by_ext.iter().map(|g| g.files).sum::<u64>(),
        files.len() as u64
    );
    assert!(by_ext.iter().any(|g| g.key.as_deref() == Some("png")));
    let tl = b
        .query_viewport_timeline(
            &session.id,
            ViewportTimelineRequest {
                query: base.clone(),
                valid_from_ms: 0,
                valid_to_ms: i64::MAX,
                edges: vec![0],
            },
        )
        .unwrap();
    assert_eq!(tl.dated + tl.undated, files.len() as u64);
    assert_eq!(tl.counts, vec![tl.dated]);
    assert!(b
        .query_viewport_timeline(
            &session.id,
            ViewportTimelineRequest {
                query: base.clone(),
                valid_from_ms: 0,
                valid_to_ms: 1,
                edges: vec![2, 1],
            },
        )
        .is_err());

    // The summary counts every file of the view (hidden duplicates included).
    let sum = b.get_view_summary(&session.id).unwrap();
    assert!(sum.files >= all.total);
    assert!(sum.deleted_files >= d.total);
    assert!(sum.folders >= 3);
    assert_eq!(
        sum.by_category.iter().map(|c| c.files).sum::<u64>(),
        sum.files
    );
    assert_eq!(sum.by_health.values().sum::<u64>(), sum.files);
    assert!(sum.timeline.iter().map(|m| m.files).sum::<u64>() <= sum.files);
}
