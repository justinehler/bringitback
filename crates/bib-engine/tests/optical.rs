//! End-to-end engine tests for Optical Disc & Legacy Media Rescue:
//! - Pure Audio CD `.bin`/`.cue` (inspect, scan, verify, export exact RIFF/WAVE + PCM)
//! - Multi-session ISO 9660 `.bin`/`.cue` (Session history point scan & export)
//! - Mixed-mode `.bin`/`.cue` (ISO 9660 data + `/Audio Tracks/*.wav` CD-DA tracks)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::Path;

use bib_engine::verify::{verify_entry_content, ContentStatus};
use bib_engine::{
    default_registry, export_entries, ExportOptions, RecoveryContext, ScanConfig, ScanMode,
    ScanSession, ScanStatus, Scanner, SessionFilter, Source,
};
use bib_fs::{EntrySource, FilesystemKind, HistoryKind};
use bib_io::images::optical::CD_SYNC_PATTERN;
use bib_partitions::PartitionScheme;

const SS: usize = 2048;

fn both16(v: u16) -> [u8; 4] {
    let mut b = [0u8; 4];
    b[0..2].copy_from_slice(&v.to_le_bytes());
    b[2..4].copy_from_slice(&v.to_be_bytes());
    b
}

fn both32(v: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&v.to_le_bytes());
    b[4..8].copy_from_slice(&v.to_be_bytes());
    b
}

fn iso_rec(lba: u32, len: u32, flags: u8, name: &[u8]) -> Vec<u8> {
    let rec_len = (33 + name.len() + ((33 + name.len()) & 1)) as u8;
    let mut r = vec![0u8; rec_len as usize];
    r[0] = rec_len;
    r[2..10].copy_from_slice(&both32(lba));
    r[10..18].copy_from_slice(&both32(len));
    r[18..25].copy_from_slice(&[124, 6, 15, 12, 0, 0, 0]);
    r[25] = flags;
    r[28..32].copy_from_slice(&both16(1));
    r[32] = name.len() as u8;
    r[33..33 + name.len()].copy_from_slice(name);
    r
}

fn write_iso_pvd(img: &mut [u8], sector: usize, volume_space: u32, root: &[u8], label: &str) {
    let mut pvd = vec![0u8; SS];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    let lb = label.as_bytes();
    let n = lb.len().min(32);
    pvd[40..40 + n].copy_from_slice(&lb[..n]);
    pvd[40 + n..72].fill(b' ');
    pvd[80..88].copy_from_slice(&both32(volume_space));
    pvd[128..132].copy_from_slice(&both16(SS as u16));
    pvd[156..156 + root.len()].copy_from_slice(root);
    img[sector * SS..(sector + 1) * SS].copy_from_slice(&pvd);

    let mut term = vec![0u8; SS];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;
    img[(sector + 1) * SS..(sector + 2) * SS].copy_from_slice(&term);
}

fn write_iso_dir(img: &mut [u8], sector: usize, records: &[Vec<u8>]) {
    let mut off = 0usize;
    for rec in records {
        img[sector * SS + off..sector * SS + off + rec.len()].copy_from_slice(rec);
        off += rec.len();
    }
}

fn wrap_mode1_2352(user_2048: &[u8]) -> [u8; 2352] {
    let mut raw = [0u8; 2352];
    raw[0..12].copy_from_slice(&CD_SYNC_PATTERN);
    raw[15] = 1;
    raw[16..16 + SS].copy_from_slice(&user_2048[..SS]);
    raw
}

fn to_mode1_bin(logical: &[u8]) -> Vec<u8> {
    assert_eq!(logical.len() % SS, 0);
    let mut out = Vec::with_capacity((logical.len() / SS) * 2352);
    for sec in logical.as_chunks::<SS>().0 {
        out.extend_from_slice(&wrap_mode1_2352(sec));
    }
    out
}

fn pcm_pattern(seed: u8, sectors: usize) -> Vec<u8> {
    let len = sectors * 2352;
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

fn expected_wav(pcm: &[u8]) -> Vec<u8> {
    let data_size = u32::try_from(pcm.len()).unwrap();
    let riff_size = data_size + 36;
    let mut wav = Vec::with_capacity(44 + pcm.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&44_100u32.to_le_bytes());
    wav.extend_from_slice(&176_400u32.to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_size.to_le_bytes());
    wav.extend_from_slice(pcm);
    wav
}

fn write_single_session_iso(label: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let total_sectors = 48usize;
    let mut img = vec![0u8; total_sectors * SS];
    let root_lba = 20u32;
    let root = iso_rec(root_lba, SS as u32, 2, &[0]);
    let mut recs = vec![root.clone(), iso_rec(root_lba, SS as u32, 2, &[1])];
    for (idx, (name, data)) in files.iter().enumerate() {
        let lba = 30u32 + idx as u32;
        img[lba as usize * SS..lba as usize * SS + data.len()].copy_from_slice(data);
        let iso_name = format!("{};1", name.to_ascii_uppercase());
        recs.push(iso_rec(lba, data.len() as u32, 0, iso_name.as_bytes()));
    }
    write_iso_dir(&mut img, root_lba as usize, &recs);
    write_iso_pvd(&mut img, 16, total_sectors as u32, &root, label);
    img
}

fn write_multisession_iso_cue(dir: &Path) -> std::path::PathBuf {
    let s1_sectors = 64usize;
    let pregap = 150u32;
    let s2_start = s1_sectors as u32 + pregap;
    let total = s2_start as usize + 64;
    let mut full = vec![0u8; total * SS];

    let old_data = b"only in session 1";
    let shared_data = b"shared across sessions";
    let new_data = b"added in session 2";

    full[39 * SS..39 * SS + old_data.len()].copy_from_slice(old_data);
    full[40 * SS..40 * SS + shared_data.len()].copy_from_slice(shared_data);
    let s1_root = iso_rec(20, SS as u32, 2, &[0]);
    write_iso_dir(
        &mut full,
        20,
        &[
            s1_root.clone(),
            iso_rec(20, SS as u32, 2, &[1]),
            iso_rec(39, old_data.len() as u32, 0, b"OLD.TXT;1"),
            iso_rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1"),
        ],
    );
    write_iso_pvd(&mut full, 16, s1_sectors as u32, &s1_root, "SESSION1");

    let new_lba = s2_start + 30;
    let s2_root_lba = s2_start + 20;
    full[new_lba as usize * SS..new_lba as usize * SS + new_data.len()].copy_from_slice(new_data);
    let s2_root = iso_rec(s2_root_lba, SS as u32, 2, &[0]);
    write_iso_dir(
        &mut full,
        s2_root_lba as usize,
        &[
            s2_root.clone(),
            iso_rec(s2_root_lba, SS as u32, 2, &[1]),
            iso_rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1"),
            iso_rec(new_lba, new_data.len() as u32, 0, b"NEW.TXT;1"),
        ],
    );
    write_iso_pvd(
        &mut full,
        s2_start as usize + 16,
        total as u32,
        &s2_root,
        "SESSION2",
    );

    let mut bin = to_mode1_bin(&full[0..s1_sectors * SS]);
    bin.extend_from_slice(&to_mode1_bin(
        &full[s2_start as usize * SS..(s2_start as usize + 64) * SS],
    ));

    let img_dir = dir.join("images");
    std::fs::create_dir_all(&img_dir).unwrap();
    std::fs::write(img_dir.join("multi.bin"), &bin).unwrap();
    let cue = format!(
        "FILE \"multi.bin\" BINARY\n\
         REM SESSION 1\n\
         TRACK 01 MODE1/2352\n\
         INDEX 01 00:00:00\n\
         REM SESSION 2\n\
         TRACK 02 MODE1/2352\n\
         PREGAP 00:02:00\n\
         INDEX 01 00:00:{s1_sectors:02}\n"
    );
    let cue_path = img_dir.join("multi.cue");
    std::fs::write(&cue_path, cue).unwrap();
    cue_path
}

#[test]
fn audio_cd_bin_cue_inspect_scan_verify_and_export_wav() {
    let tmp = tempfile::tempdir().unwrap();
    let img_dir = tmp.path().join("images");
    std::fs::create_dir_all(&img_dir).unwrap();

    let pcm1 = pcm_pattern(0x11, 3);
    let pcm2 = pcm_pattern(0x55, 4);
    let mut bin = Vec::with_capacity(pcm1.len() + pcm2.len());
    bin.extend_from_slice(&pcm1);
    bin.extend_from_slice(&pcm2);
    std::fs::write(img_dir.join("album.bin"), &bin).unwrap();
    let cue_path = img_dir.join("album.cue");
    std::fs::write(
        &cue_path,
        "TITLE \"Test Album\"\n\
         PERFORMER \"Test Artist\"\n\
         FILE \"album.bin\" BINARY\n\
           TRACK 01 AUDIO\n\
             TITLE \"Opening\"\n\
             INDEX 01 00:00:00\n\
           TRACK 02 AUDIO\n\
             TITLE \"Finale\"\n\
             INDEX 01 00:00:03\n",
    )
    .unwrap();

    let reg = default_registry();
    let source = Source::open(&cue_path).unwrap();
    assert!(source.descriptor().is_optical);
    assert!(source.optical_layout().is_some());

    let info = source.inspect(&reg);
    assert_eq!(info.scheme, PartitionScheme::OpticalToc);
    let layout = info.optical_layout.as_ref().expect("optical_layout");
    assert_eq!(layout.disc_title.as_deref(), Some("Test Album"));
    assert_eq!(layout.tracks.len(), 2);
    assert_eq!(info.volumes.len(), 1);
    let fs = info.volumes[0].filesystem.as_ref().expect("AudioCd fs");
    assert_eq!(fs.kind, FilesystemKind::AudioCd);
    assert_eq!(fs.label.as_deref(), Some("Test Album"));

    let mut session = ScanSession::in_memory().unwrap();
    let scanner = Scanner::new(default_registry());
    let cfg = ScanConfig {
        mode: ScanMode::FastOnly,
        ..ScanConfig::default()
    };
    let summary = scanner
        .run(&source, &cfg, &mut session, &mut |_| {})
        .unwrap();
    assert_eq!(summary.status, ScanStatus::Completed);

    let entries = session
        .query_entries(&SessionFilter {
            sort: bib_engine::SortKey::Path,
            limit: 50,
            ..SessionFilter::default()
        })
        .unwrap();
    assert_eq!(entries.total, 2);
    assert_eq!(entries.entries[0].path, "/01 - Opening.wav");
    assert_eq!(entries.entries[1].path, "/02 - Finale.wav");

    let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
    for entry in &entries.entries {
        let status = verify_entry_content(&ctx, entry);
        assert_eq!(status, ContentStatus::Verified);
    }

    let out_dir = tmp.path().join("recovered");
    let ids: Vec<i64> = entries.entries.iter().map(|e| e.id).collect();
    let report =
        export_entries(&ctx, &ids, &out_dir, &ExportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(report.files_recovered, 2);
    assert!(report.errors.is_empty());

    assert_eq!(
        std::fs::read(out_dir.join("01 - Opening.wav")).unwrap(),
        expected_wav(&pcm1)
    );
    assert_eq!(
        std::fs::read(out_dir.join("02 - Finale.wav")).unwrap(),
        expected_wav(&pcm2)
    );
}

#[test]
fn multisession_iso_history_id_recovers_earlier_session() {
    let tmp = tempfile::tempdir().unwrap();
    let cue_path = write_multisession_iso_cue(tmp.path());

    let reg = default_registry();
    let source = Source::open(&cue_path).unwrap();
    assert!(source.descriptor().is_optical);
    let info = source.inspect(&reg);
    assert_eq!(info.scheme, PartitionScheme::OpticalToc);
    assert_eq!(
        info.volumes[0].filesystem.as_ref().unwrap().kind,
        FilesystemKind::Iso9660
    );
    let hp = &info.volumes[0].history_points;
    assert_eq!(hp.len(), 1);
    assert_eq!(hp[0].id, "iso-session:0");
    assert_eq!(hp[0].kind, HistoryKind::Session);

    let mut session = ScanSession::in_memory().unwrap();
    let scanner = Scanner::new(default_registry());
    let cfg = ScanConfig {
        mode: ScanMode::FastOnly,
        history_id: Some("iso-session:0".into()),
        ..ScanConfig::default()
    };
    let summary = scanner
        .run(&source, &cfg, &mut session, &mut |_| {})
        .unwrap();
    assert_eq!(summary.status, ScanStatus::Completed);

    let page = session
        .query_entries(&SessionFilter {
            sort: bib_engine::SortKey::Path,
            limit: 50,
            ..SessionFilter::default()
        })
        .unwrap();
    let old = page
        .entries
        .iter()
        .find(|e| e.path == "/OLD.TXT")
        .expect("OLD.TXT from session 1");
    assert_eq!(old.source, EntrySource::DeletedCheckpoint);

    let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
    let out_dir = tmp.path().join("out_s1");
    let report = export_entries(
        &ctx,
        &[old.id],
        &out_dir,
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.files_recovered, 1);
    assert_eq!(
        std::fs::read(out_dir.join("OLD.TXT")).unwrap(),
        b"only in session 1"
    );
}

#[test]
fn mixed_mode_bin_cue_recovers_data_and_audio_tracks() {
    let tmp = tempfile::tempdir().unwrap();
    let img_dir = tmp.path().join("images");
    std::fs::create_dir_all(&img_dir).unwrap();

    let readme = b"Hello from mixed-mode data track!";
    let iso_logical = write_single_session_iso("MIXEDDISC", &[("README.TXT", readme)]);
    let data_sectors = iso_logical.len() / SS;
    let pcm = pcm_pattern(0x7A, 3);

    let mut bin = to_mode1_bin(&iso_logical);
    bin.extend_from_slice(&pcm);
    std::fs::write(img_dir.join("mixed.bin"), &bin).unwrap();
    let cue_path = img_dir.join("mixed.cue");
    std::fs::write(
        &cue_path,
        format!(
            "FILE \"mixed.bin\" BINARY\n\
               TRACK 01 MODE1/2352\n\
                 INDEX 01 00:00:00\n\
               TRACK 02 AUDIO\n\
                 TITLE \"Bonus Track\"\n\
                 INDEX 01 00:00:{data_sectors:02}\n"
        ),
    )
    .unwrap();

    let reg = default_registry();
    let source = Source::open(&cue_path).unwrap();
    let info = source.inspect(&reg);
    assert_eq!(
        info.volumes[0].filesystem.as_ref().unwrap().kind,
        FilesystemKind::Iso9660
    );
    assert_eq!(info.optical_layout.as_ref().unwrap().tracks.len(), 2);

    let mut session = ScanSession::in_memory().unwrap();
    let scanner = Scanner::new(default_registry());
    let summary = scanner
        .run(
            &source,
            &ScanConfig {
                mode: ScanMode::FastOnly,
                ..ScanConfig::default()
            },
            &mut session,
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(summary.status, ScanStatus::Completed);

    let page = session
        .query_entries(&SessionFilter {
            sort: bib_engine::SortKey::Path,
            limit: 50,
            ..SessionFilter::default()
        })
        .unwrap();
    let readme_entry = page
        .entries
        .iter()
        .find(|e| e.path == "/README.TXT")
        .expect("README.TXT");
    let audio_entry = page
        .entries
        .iter()
        .find(|e| e.path == "/Audio Tracks/02 - Bonus Track.wav")
        .expect("mixed-mode audio track");

    let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
    let out_dir = tmp.path().join("out_mixed");
    let opts = ExportOptions {
        preserve_paths: true,
        ..ExportOptions::default()
    };
    let report = export_entries(
        &ctx,
        &[readme_entry.id, audio_entry.id],
        &out_dir,
        &opts,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.files_recovered, 2);
    assert!(report.errors.is_empty());

    assert_eq!(std::fs::read(out_dir.join("README.TXT")).unwrap(), readme);
    assert_eq!(
        std::fs::read(out_dir.join("Audio Tracks/02 - Bonus Track.wav")).unwrap(),
        expected_wav(&pcm)
    );
}
