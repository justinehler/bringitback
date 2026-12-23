//! Desktop bridge wiring of the Wave 2 engine features: backup diff, resumable
//! recovery, the loopback NFS mount, the offline health report, archive previews and
//! disk-image validation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::error::BridgeError;
use bringitback_desktop_lib::models::*;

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

/// A stored (uncompressed) ZIP of `(name, data)` members; names ending in `/` are
/// folders.
fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in members {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let mut common = Vec::new();
        common.extend_from_slice(&20u16.to_le_bytes()); // version needed
        common.extend_from_slice(&0u16.to_le_bytes()); // flags
        common.extend_from_slice(&0u16.to_le_bytes()); // stored
        common.extend_from_slice(&0u16.to_le_bytes()); // time
        common.extend_from_slice(&0x21u16.to_le_bytes()); // date: 1980-01-01
        common.extend_from_slice(&crc.to_le_bytes());
        common.extend_from_slice(&len.to_le_bytes());
        common.extend_from_slice(&len.to_le_bytes());
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&common);
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        let ext: u32 = if name.ends_with('/') { 0x10 } else { 0 };
        central.extend_from_slice(&ext.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

struct Files {
    photo: Vec<u8>,
    notes: Vec<u8>,
    report: Vec<u8>,
}

/// A GPT disk image with one APFS volume: a photo, notes, a report and a ZIP.
fn disk() -> (Vec<u8>, Files) {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Wave", true);
    let mut photo = b"\x89PNG\r\n\x1a\n".to_vec();
    photo.extend(random_bytes(11, 40_000));
    let notes = b"# Notes\n\nKeep these.\n".repeat(40);
    let report = b"Quarterly report, final.\n".repeat(60);
    let archive = zip(&[
        ("a.txt", b"hello"),
        ("dir/", b""),
        ("dir/b.txt", b"from the archive"),
    ]);
    v.add_file(&mut cb, "Pictures/photo.png", &photo, Layout::Contiguous);
    v.add_file(&mut cb, "Docs/notes.md", &notes, Layout::Contiguous);
    v.add_file(&mut cb, "Docs/report.txt", &report, Layout::Contiguous);
    v.add_file(&mut cb, "Docs/bundle.zip", &archive, Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Wave2-Disk-00001", *b"Wave2-Part-00001");
    (
        image,
        Files {
            photo,
            notes,
            report,
        },
    )
}

#[derive(Default)]
struct Collect {
    recovery: Mutex<Vec<RecoveryProgress>>,
    backup: Mutex<Vec<BackupDiffProgress>>,
}

impl EventSink for Collect {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, p: &RecoveryProgress) {
        self.recovery.lock().unwrap().push(p.clone());
    }
    fn imaging_progress(&self, _: &ImagingProgress) {}
    fn backup_diff_progress(&self, p: &BackupDiffProgress) {
        self.backup.lock().unwrap().push(p.clone());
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

struct Setup {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    img: PathBuf,
    files: Files,
    sink: Arc<Collect>,
    backend: Backend,
    session: ScanSession,
    entries: Vec<FsEntry>,
}

fn scanned() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let images = root.join("images");
    std::fs::create_dir_all(&images).unwrap();
    let (image, files) = disk();
    let img = images.join("wave.img");
    std::fs::write(&img, &image).unwrap();
    let sink = Arc::new(Collect::default());
    let backend = Backend::new(root.join("work"), sink.clone()).with_job_delay(Duration::ZERO);
    let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
    let part = dev.partitions[0].clone();
    let started = backend
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Quick,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    let session = backend
        .wait_for_scan(&started.id, Duration::from_secs(60))
        .unwrap();
    let entries = backend.get_entries(&session.id).unwrap();
    Setup {
        _tmp: tmp,
        root,
        img,
        files,
        sink,
        backend,
        session,
        entries,
    }
}

fn find<'a>(entries: &'a [FsEntry], name: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not listed"))
}

fn plan(s: &Setup, dest: &Path, ids: Vec<String>, resume: bool) -> RecoveryPlan {
    RecoveryPlan {
        session_id: s.session.id.clone(),
        entry_ids: ids,
        destination: dest.to_string_lossy().into_owned(),
        conflict: ConflictStrategy::KeepBoth,
        preserve_hierarchy: false,
        unhide_dot_folders: false,
        preserve_timestamps: false,
        include_partial: true,
        write_manifest: true,
        repair_media: false,
        reference_video_path: None,
        resume,
    }
}

#[test]
fn backup_diff_reports_only_what_the_backup_lacks() {
    let s = scanned();
    let photo = find(&s.entries, "photo.png").id.clone();
    let notes = find(&s.entries, "notes.md").id.clone();
    let report = find(&s.entries, "report.txt").id.clone();

    // The backup holds the photo under another name and folder, and an edited copy of
    // the notes with the same size.
    let backup = s.root.join("backup");
    std::fs::create_dir_all(backup.join("2024/Camera")).unwrap();
    std::fs::write(backup.join("2024/Camera/IMG_0001.png"), &s.files.photo).unwrap();
    let mut edited = s.files.notes.clone();
    edited[3] ^= 0x20;
    std::fs::write(backup.join("notes.md"), &edited).unwrap();

    assert!(matches!(
        s.backend
            .start_backup_diff(&s.session.id, s.img.to_str().unwrap()),
        Err(BridgeError::InvalidInput(_))
    ));
    let job = s
        .backend
        .start_backup_diff(&s.session.id, backup.to_str().unwrap())
        .unwrap();
    let fin = wait_job(&s.sink.backup, |p: &BackupDiffProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(fin.phase, "done");
    assert_eq!(fin.session_id, s.session.id);
    assert!(!fin.missing_entry_ids.contains(&photo));
    assert!(fin.missing_entry_ids.contains(&notes));
    assert!(fin.missing_entry_ids.contains(&report));
    assert!(fin.already_in_backup >= 1);
    // notes.md: a same-size file with other content; report.txt: nothing that size.
    assert!(fin.size_or_hash_mismatch >= 1);
    assert!(fin.only_in_session >= 1);
    assert_eq!(
        fin.only_in_session + fin.size_or_hash_mismatch,
        fin.missing_entry_ids.len() as u64
    );
    assert_eq!(
        fin.files_total,
        fin.already_in_backup + fin.missing_entry_ids.len() as u64
    );
    assert_eq!(fin.files_checked, fin.files_total);
    assert!(fin.missing_bytes >= (s.files.notes.len() + s.files.report.len()) as u64);
    // Every id is one the UI lists, so it can be selected and recovered directly.
    for id in &fin.missing_entry_ids {
        assert!(s.entries.iter().any(|e| &e.id == id), "unknown id {id}");
    }
    let listed = s.backend.list_jobs(Some(JobKind::BackupDiff));
    assert!(listed.iter().any(|j| j.job_id == job));
}

#[test]
fn resumed_recovery_keeps_verified_files() {
    let s = scanned();
    let ids = vec![
        find(&s.entries, "photo.png").id.clone(),
        find(&s.entries, "notes.md").id.clone(),
    ];
    let dest = s.root.join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let first = s
        .backend
        .start_recovery(plan(&s, &dest, ids.clone(), false))
        .unwrap();
    let done = wait_job(&s.sink.recovery, |p: &RecoveryProgress| {
        p.job_id == first && p.state != JobState::Running
    });
    assert_eq!(done.state, JobState::Done);
    assert_eq!(done.resumed, 0);

    let again = s
        .backend
        .start_recovery(plan(&s, &dest, ids, true))
        .unwrap();
    let done = wait_job(&s.sink.recovery, |p: &RecoveryProgress| {
        p.job_id == again && p.state != JobState::Running
    });
    assert_eq!(done.state, JobState::Done);
    assert_eq!(done.resumed, 2);
    assert!(!dest.join("photo (2).png").exists());
    assert_eq!(
        std::fs::read(dest.join("photo.png")).unwrap(),
        s.files.photo
    );
}

#[test]
fn mount_session_serves_on_loopback_and_stops_cleanly() {
    let s = scanned();
    let id = &s.session.id;
    assert!(s.backend.get_mount_status(id).is_none());

    if !cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )) {
        assert!(matches!(
            s.backend.mount_session(id, None, false),
            Err(BridgeError::Unsupported(_))
        ));
        return;
    }

    let st = s.backend.mount_session(id, None, false).unwrap();
    assert!(st.active);
    assert!(!st.mounted);
    assert!(st.port > 0);
    assert!(st.note.is_some());
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let cmd = st.manual_command.clone().expect("a manual mount command");
        assert!(cmd.contains(&format!("port={}", st.port)), "{cmd}");
        assert!(cmd.contains("127.0.0.1:/"), "{cmd}");
    }
    // Strictly loopback.
    std::net::TcpStream::connect(("127.0.0.1", st.port)).unwrap();
    assert_eq!(s.backend.get_mount_status(id).unwrap().port, st.port);
    // Serving again without a folder keeps the same server.
    assert_eq!(
        s.backend.mount_session(id, None, false).unwrap().port,
        st.port
    );

    // A folder that isn't empty is refused (mounting would hide its files).
    let busy = s.root.join("busy");
    std::fs::create_dir_all(&busy).unwrap();
    std::fs::write(busy.join("keep.txt"), b"x").unwrap();
    assert!(matches!(
        s.backend
            .mount_session(id, Some(busy.to_str().unwrap()), false),
        Err(BridgeError::InvalidInput(_))
    ));

    // A folder beside the source image (on the drive being recovered) is refused before
    // anything is created there.
    let beside = s.img.parent().unwrap().join("mnt").join("deeper");
    assert!(matches!(
        s.backend
            .mount_session(id, Some(beside.to_str().unwrap()), false),
        Err(BridgeError::SameDevice(_))
    ));
    assert!(!beside.exists());
    assert!(!s.img.parent().unwrap().join("mnt").exists());

    s.backend.unmount_session(id).unwrap();
    assert!(s.backend.get_mount_status(id).is_none());
    // Unmounting twice is harmless.
    s.backend.unmount_session(id).unwrap();

    // Closing the scan stops its server too.
    let st = s.backend.mount_session(id, None, true).unwrap();
    assert!(st.active);
    s.backend.close_session(id).unwrap();
    assert!(s.backend.get_mount_status(id).is_none());
}

#[test]
fn health_report_is_written_offline_and_never_onto_the_source() {
    let s = scanned();
    let out = s.root.join("reports");
    std::fs::create_dir_all(&out).unwrap();
    let written = s
        .backend
        .export_health_report(&s.session.id, out.to_str().unwrap(), false)
        .unwrap();
    let html = std::fs::read_to_string(&written).unwrap();
    assert!(Path::new(&written).starts_with(&out));
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("<script"));

    // A file name without an extension gets `.html`.
    let named = s
        .backend
        .export_health_report(
            &s.session.id,
            out.join("drive-health").to_str().unwrap(),
            false,
        )
        .unwrap();
    assert!(named.ends_with("drive-health.html"));

    // Never next to the source image.
    let beside_source = s.img.parent().unwrap().join("report.html");
    assert!(matches!(
        s.backend
            .export_health_report(&s.session.id, beside_source.to_str().unwrap(), false),
        Err(BridgeError::SameDevice(_))
    ));
    assert!(!beside_source.exists());
}

#[test]
fn archive_previews_list_zip_members() {
    let s = scanned();
    let zip = find(&s.entries, "bundle.zip");
    match s.backend.get_preview(&s.session.id, &zip.id).unwrap() {
        PreviewPayload::Archive {
            format,
            entries,
            total_entries,
            truncated,
            ..
        } => {
            assert_eq!(format, "zip");
            assert_eq!(total_entries, 3);
            assert!(!truncated);
            let a = entries.iter().find(|e| e.path == "a.txt").unwrap();
            assert_eq!(a.size, 5);
            assert!(!a.is_dir);
            assert!(entries.iter().any(|e| e.is_dir));
        }
        other => panic!("expected an archive listing, got {other:?}"),
    }
    let json =
        serde_json::to_value(s.backend.get_preview(&s.session.id, &zip.id).unwrap()).unwrap();
    assert_eq!(json["kind"], "archive");
    assert!(json["totalEntries"].is_number());
    assert!(json["entries"][0]["isDir"].is_boolean());
}

#[test]
fn disk_images_must_be_files_or_sparse_bundles() {
    let s = scanned();
    let folder = s.root.join("not-an-image");
    std::fs::create_dir_all(&folder).unwrap();
    assert!(matches!(
        s.backend.open_disk_image(folder.to_str().unwrap()),
        Err(BridgeError::InvalidInput(_))
    ));
    // A folder named like a bundle but without its bands is refused too.
    let fake = s.root.join("fake.sparsebundle");
    std::fs::create_dir_all(&fake).unwrap();
    assert!(matches!(
        s.backend.open_disk_image(fake.to_str().unwrap()),
        Err(BridgeError::InvalidInput(_))
    ));
}

#[test]
fn new_wire_fields_are_camel_case() {
    let st = MountStatus {
        session_id: "s".into(),
        active: true,
        port: 2049,
        mountpoint: None,
        mounted: false,
        manual_command: Some("mount".into()),
        note: None,
    };
    let v = serde_json::to_value(&st).unwrap();
    for k in [
        "sessionId",
        "active",
        "port",
        "mountpoint",
        "mounted",
        "manualCommand",
        "note",
    ] {
        assert!(v.get(k).is_some(), "{k} missing");
    }
    let info = NativeUpdateInfo {
        supported: false,
        available: false,
        current_version: "1.0.0".into(),
        latest_version: None,
        notes: None,
        reason: Some("no key".into()),
    };
    let v = serde_json::to_value(&info).unwrap();
    assert_eq!(v["currentVersion"], "1.0.0");
    assert!(v["latestVersion"].is_null());
    assert_eq!(
        serde_json::to_value(EncryptionKind::Zfs).unwrap(),
        serde_json::json!("zfs")
    );
    assert_eq!(
        serde_json::to_value(VirtualKind::BtrfsPool).unwrap(),
        serde_json::json!("btrfsPool")
    );
    let plan: RecoveryPlan = serde_json::from_value(serde_json::json!({
        "sessionId": "s", "entryIds": [], "destination": "/x", "conflict": "skip",
        "preserveHierarchy": false, "preserveTimestamps": false, "includePartial": false
    }))
    .unwrap();
    assert!(!plan.resume);
}
