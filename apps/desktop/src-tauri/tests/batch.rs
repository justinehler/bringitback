//! The Batch 1 engine capabilities through the desktop bridge, without a webview:
//! lost-partition scan and attach, LUKS1 and VeraCrypt unlock, md and manual RAID
//! assembly, raw search, custom carving rules, the multi-pass imager, recent sessions,
//! recovered marks, duplicate folding, raster preview transcoding and the diagnostics
//! report.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::models::*;
use bringitback_desktop_lib::preview::{serve, PreviewRequest};

/// The container partition of `wrap_in_gpt` starts at LBA 40.
const PART_OFFSET: u64 = 40 * 512;
const MIB: usize = 1024 * 1024;

/* ------------------------------------------------------------------------ */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------ */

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

fn tiff() -> Vec<u8> {
    let img = image::RgbImage::from_fn(40, 30, |x, y| image::Rgb([x as u8 * 6, y as u8 * 8, 90]));
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Tiff).unwrap();
    out.into_inner()
}

const NOTES: &[u8] = b"# Field notes\n\nThe needle-in-a-haystack marker: BIB-SEARCH-TOKEN-7731.\n";

struct Volume {
    /// The bare APFS container.
    container: Vec<u8>,
    photo: Vec<u8>,
}

/// An APFS container with a photo, an identical copy, notes and a TIFF.
fn volume() -> Volume {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Batch", true);
    let photo = png(11, 40_000);
    v.add_file(&mut cb, "Pictures/photo.png", &photo, Layout::Contiguous);
    v.add_file(&mut cb, "Backup/photo-copy.png", &photo, Layout::Contiguous);
    v.add_file(&mut cb, "Docs/notes.md", NOTES, Layout::Contiguous);
    v.add_file(&mut cb, "Pictures/scan.tif", &tiff(), Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    Volume {
        container: cb.bytes().to_vec(),
        photo,
    }
}

fn gpt_disk(container: &[u8]) -> Vec<u8> {
    apfs_testgen::gpt::wrap_in_gpt(container, *b"Batch-Disk-00001", *b"Batch-Part-00001")
}

fn aes256(key: &[u8]) -> aes::Aes256 {
    aes::Aes256::new_from_slice(key).unwrap()
}

fn encrypt_block(c: &aes::Aes256, b: &mut [u8]) {
    c.encrypt_block(GenericArray::from_mut_slice(b));
}

/// AES-256-CBC with the dm-crypt `plain64` IV (little-endian sector number).
fn cbc_plain64(key: &[u8], data: &mut [u8], first_sector: u64) {
    let c = aes256(key);
    for (i, sector) in data.chunks_mut(512).enumerate() {
        let mut prev = [0u8; 16];
        prev[..8].copy_from_slice(&(first_sector + i as u64).to_le_bytes());
        for block in sector.chunks_mut(16) {
            for (x, p) in block.iter_mut().zip(prev) {
                *x ^= p;
            }
            encrypt_block(&c, block);
            prev.copy_from_slice(block);
        }
    }
}

/// XTS-AES-256 (64-byte key) of one data unit.
fn xts_unit(key: &[u8; 64], data: &mut [u8], unit: u64) {
    let (k1, k2) = key.split_at(32);
    let (data_c, tweak_c) = (aes256(k1), aes256(k2));
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&unit.to_le_bytes());
    encrypt_block(&tweak_c, &mut t);
    for block in data.chunks_mut(16) {
        for (x, k) in block.iter_mut().zip(t) {
            *x ^= k;
        }
        encrypt_block(&data_c, block);
        for (x, k) in block.iter_mut().zip(t) {
            *x ^= k;
        }
        let mut carry = 0u8;
        for b in t.iter_mut() {
            let next = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            t[0] ^= 0x87;
        }
    }
}

fn pbkdf2_sha256(pass: &[u8], salt: &[u8], iters: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass, salt, iters, &mut out);
    out
}

fn pbkdf2_sha512(pass: &[u8], salt: &[u8], iters: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pass, salt, iters, &mut out);
    out
}

/// A LUKS1 container (`aes-cbc-plain64`, SHA-256, one keyslot, one AF stripe).
fn luks1(pass: &str, plain: &[u8]) -> Vec<u8> {
    let mk = random_bytes(101, 32);
    let payload_sectors = 4096u32;
    let mut d = vec![0u8; payload_sectors as usize * 512 + plain.len()];
    {
        let h = &mut d[..592];
        h[..6].copy_from_slice(b"LUKS\xba\xbe");
        h[6..8].copy_from_slice(&1u16.to_be_bytes());
        h[8..11].copy_from_slice(b"aes");
        h[40..51].copy_from_slice(b"cbc-plain64");
        h[72..78].copy_from_slice(b"sha256");
        h[104..108].copy_from_slice(&payload_sectors.to_be_bytes());
        h[108..112].copy_from_slice(&32u32.to_be_bytes());
        let mk_salt = random_bytes(102, 32);
        h[132..164].copy_from_slice(&mk_salt);
        h[164..168].copy_from_slice(&1000u32.to_be_bytes());
        h[112..132].copy_from_slice(&pbkdf2_sha256(&mk, &mk_salt, 1000, 20));
        h[168..204].copy_from_slice(b"0b5e1c1e-5a1e-4c1a-9d1e-c0ffee000001");
        let salt = random_bytes(103, 32);
        for i in 0..8usize {
            let o = 208 + i * 48;
            let active: u32 = if i == 0 { 0x00AC_71F3 } else { 0x0000_DEAD };
            h[o..o + 4].copy_from_slice(&active.to_be_bytes());
            h[o + 4..o + 8].copy_from_slice(&2000u32.to_be_bytes());
            h[o + 8..o + 40].copy_from_slice(&salt);
            h[o + 40..o + 44].copy_from_slice(&(8 + i as u32 * 8).to_be_bytes());
            h[o + 44..o + 48].copy_from_slice(&1u32.to_be_bytes());
        }
        // Keyslot 0: with one stripe the AF material is the master key itself.
        let dk = pbkdf2_sha256(pass.as_bytes(), &salt, 2000, 32);
        let mut km = vec![0u8; 512];
        km[..32].copy_from_slice(&mk);
        cbc_plain64(&dk, &mut km, 0);
        d[8 * 512..9 * 512].copy_from_slice(&km);
    }
    let base = payload_sectors as usize * 512;
    d[base..].copy_from_slice(plain);
    cbc_plain64(&mk, &mut d[base..], 0);
    d
}

/// A VeraCrypt volume (AES, PBKDF2-SHA-512, custom PIM) holding `plain`.
fn veracrypt(pass: &str, pim: u32, plain: &[u8]) -> Vec<u8> {
    const DATA_OFFSET: usize = 131_072;
    let keys: [u8; 64] = random_bytes(201, 64).try_into().unwrap();
    let salt = random_bytes(202, 64);
    let total = DATA_OFFSET + plain.len() + DATA_OFFSET;
    let mut d = random_bytes(203, total);
    let mut h = vec![0u8; 512];
    h[..64].copy_from_slice(&salt);
    h[64..68].copy_from_slice(b"VERA");
    h[68..70].copy_from_slice(&5u16.to_be_bytes());
    h[70..72].copy_from_slice(&0x010Bu16.to_be_bytes());
    h[100..108].copy_from_slice(&(plain.len() as u64).to_be_bytes());
    h[108..116].copy_from_slice(&(DATA_OFFSET as u64).to_be_bytes());
    h[116..124].copy_from_slice(&(plain.len() as u64).to_be_bytes());
    h[128..132].copy_from_slice(&512u32.to_be_bytes());
    h[256..320].copy_from_slice(&keys);
    let c1 = crc32(&h[256..512]);
    h[72..76].copy_from_slice(&c1.to_be_bytes());
    let c2 = crc32(&h[64..252]);
    h[252..256].copy_from_slice(&c2.to_be_bytes());
    let dk: [u8; 64] = pbkdf2_sha512(pass.as_bytes(), &salt, 15_000 + pim * 1000, 64)
        .try_into()
        .unwrap();
    xts_unit(&dk, &mut h[64..512], 0);
    d[..512].copy_from_slice(&h);
    d[DATA_OFFSET..DATA_OFFSET + plain.len()].copy_from_slice(plain);
    for (i, unit) in d[DATA_OFFSET..DATA_OFFSET + plain.len()]
        .chunks_mut(512)
        .enumerate()
    {
        xts_unit(&keys, unit, (DATA_OFFSET / 512 + i) as u64);
    }
    d
}

fn fold(sum: u64) -> u32 {
    ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32
}

/// An md 1.2 member (superblock at 4 KiB, data at 1 MiB).
fn md_member(uuid: [u8; 16], level: i32, chunk: u64, n: u32, role: u16, data: &[u8]) -> Vec<u8> {
    let data_offset = MIB;
    let mut d = vec![0u8; data_offset + data.len()];
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(&0xA92B_4EFCu32.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[16..32].copy_from_slice(&uuid);
    b[32..44].copy_from_slice(b"batch:mirror");
    b[72..76].copy_from_slice(&(level as u32).to_le_bytes());
    b[80..88].copy_from_slice(&(data.len() as u64 / 512).to_le_bytes());
    b[88..92].copy_from_slice(&((chunk / 512) as u32).to_le_bytes());
    b[92..96].copy_from_slice(&n.to_le_bytes());
    b[128..136].copy_from_slice(&(data_offset as u64 / 512).to_le_bytes());
    b[136..144].copy_from_slice(&(data.len() as u64 / 512).to_le_bytes());
    b[144..152].copy_from_slice(&8u64.to_le_bytes());
    b[160..164].copy_from_slice(&u32::from(role).to_le_bytes());
    b[168..184].copy_from_slice(&[role as u8 + 0x10; 16]);
    b[200..208].copy_from_slice(&7u64.to_le_bytes());
    b[220..224].copy_from_slice(&n.to_le_bytes());
    for i in 0..n as usize {
        b[256 + i * 2..258 + i * 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    let len = 256 + n as usize * 2;
    let mut sum = 0u64;
    for w in b[..len].as_chunks::<4>().0 {
        sum += u64::from(u32::from_le_bytes(*w));
    }
    if len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes([b[len - 2], b[len - 1]]));
    }
    b[216..220].copy_from_slice(&fold(sum).to_le_bytes());
    d[4096..8192].copy_from_slice(&b);
    d[data_offset..].copy_from_slice(data);
    d
}

/* ------------------------------------------------------------------------ */
/* Harness                                                                   */
/* ------------------------------------------------------------------------ */

#[derive(Default)]
struct Collect {
    recovery: Mutex<Vec<RecoveryProgress>>,
    imaging: Mutex<Vec<ImagingProgress>>,
    partscan: Mutex<Vec<PartitionScanProgress>>,
    search: Mutex<Vec<RawSearchProgress>>,
    video: Mutex<Vec<VideoRebuildProgress>>,
    dedup: Mutex<Vec<DuplicateScanProgress>>,
}

impl EventSink for Collect {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, p: &RecoveryProgress) {
        self.recovery.lock().unwrap().push(p.clone());
    }
    fn imaging_progress(&self, p: &ImagingProgress) {
        self.imaging.lock().unwrap().push(p.clone());
    }
    fn partition_scan_progress(&self, p: &PartitionScanProgress) {
        self.partscan.lock().unwrap().push(p.clone());
    }
    fn raw_search_progress(&self, p: &RawSearchProgress) {
        self.search.lock().unwrap().push(p.clone());
    }
    fn video_rebuild_progress(&self, p: &VideoRebuildProgress) {
        self.video.lock().unwrap().push(p.clone());
    }
    fn duplicate_scan_progress(&self, p: &DuplicateScanProgress) {
        self.dedup.lock().unwrap().push(p.clone());
    }
}

fn wait_job<T: Clone>(list: &Mutex<Vec<T>>, done: impl Fn(&T) -> bool) -> T {
    let start = Instant::now();
    loop {
        if let Some(x) = list.lock().unwrap().iter().find(|x| done(x)) {
            return x.clone();
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "job did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Setup {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    sink: Arc<Collect>,
    backend: Backend,
}

fn setup() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::create_dir_all(root.join("images")).unwrap();
    let sink = Arc::new(Collect::default());
    let backend = Backend::new(root.join("work"), sink.clone()).with_job_delay(Duration::ZERO);
    Setup {
        _tmp: tmp,
        root,
        sink,
        backend,
    }
}

impl Setup {
    fn image(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.root.join("images").join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn open(&self, p: &Path) -> DeviceInfo {
        self.backend.open_disk_image(p.to_str().unwrap()).unwrap()
    }

    fn scan(&self, device_id: &str, partition_id: Option<&str>, mode: ScanMode) -> ScanSession {
        let started = self
            .backend
            .start_scan(StartScanRequest {
                device_id: device_id.to_string(),
                partition_id: partition_id.map(str::to_string),
                mode,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = self
            .backend
            .wait_for_scan(&started.id, Duration::from_secs(120))
            .unwrap();
        assert_eq!(done.state, ScanState::Done, "{:?}", done.error);
        done
    }

    fn recover(
        &self,
        session: &str,
        ids: Vec<String>,
        dest: &Path,
        repair: bool,
    ) -> RecoveryProgress {
        let job = self
            .backend
            .start_recovery(RecoveryPlan {
                session_id: session.to_string(),
                entry_ids: ids,
                destination: dest.to_string_lossy().into_owned(),
                conflict: ConflictStrategy::KeepBoth,
                preserve_hierarchy: true,
                unhide_dot_folders: false,
                preserve_timestamps: false,
                include_partial: true,
                write_manifest: false,
                repair_media: repair,
                reference_video_path: None,
                resume: false,
            })
            .unwrap();
        wait_job(&self.sink.recovery, |p: &RecoveryProgress| {
            p.job_id == job && p.state != JobState::Running
        })
    }
}

fn find<'a>(entries: &'a [FsEntry], name: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not listed"))
}

fn unlock(
    b: &Backend,
    pid: &str,
    secret: &str,
    pim: Option<u32>,
) -> Result<Vec<DeviceInfo>, String> {
    b.unlock_volume(UnlockRequest {
        partition_id: pid.to_string(),
        method: UnlockMethod::Password,
        secret: secret.to_string(),
        pim,
        hidden: None,
    })
    .map_err(|e| e.code().to_string())
}

/* ------------------------------------------------------------------------ */
/* Tests                                                                     */
/* ------------------------------------------------------------------------ */

#[test]
fn new_filesystem_kinds_serialize_for_the_ui() {
    for (k, wire) in [
        (FilesystemKind::Refs, "\"refs\""),
        (FilesystemKind::F2fs, "\"f2fs\""),
        (FilesystemKind::Udf, "\"udf\""),
        (FilesystemKind::Iso9660, "\"iso9660\""),
        (FilesystemKind::Ufs, "\"ufs\""),
    ] {
        assert_eq!(serde_json::to_string(&k).unwrap(), wire);
    }
    // Requests from older UIs (without the new optional fields) still parse.
    let img: ImagingRequest = serde_json::from_str(
        r#"{"deviceId":"d","partitionId":null,"destination":"/x.img","format":"raw","skipBadSectors":false,"readRetries":1}"#,
    )
    .unwrap();
    assert!(img.mapfile_path.is_none() && img.reverse.is_none());
    let plan: RecoveryPlan = serde_json::from_str(
        r#"{"sessionId":"s","entryIds":[],"destination":"/d","conflict":"skip","preserveHierarchy":true,"preserveTimestamps":true,"includePartial":false}"#,
    )
    .unwrap();
    assert!(!plan.repair_media && plan.write_manifest);
    let unlock: UnlockRequest = serde_json::from_str(
        r#"{"partitionId":"p","method":"password","secret":"hunter2","pim":485,"hidden":true}"#,
    )
    .unwrap();
    let dbg = format!("{unlock:?}");
    assert!(!dbg.contains("hunter2") && !dbg.contains("485"), "{dbg}");
}

#[test]
fn lost_partition_is_found_attached_scanned_and_reopened() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let mut disk = gpt_disk(&vol.container);
    // Wipe both GPTs (and the protective MBR): the partition is "lost".
    disk[..PART_OFFSET as usize].fill(0);
    let n = disk.len();
    disk[n - 33 * 512..].fill(0);
    let img = s.image("wiped.img", &disk);
    let dev = s.open(&img);
    assert!(dev
        .partitions
        .iter()
        .all(|p| p.fs == FilesystemKind::Unknown));

    let job = b.start_partition_scan(&dev.id, true).unwrap();
    let fin = wait_job(&s.sink.partscan, |p: &PartitionScanProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(fin.bytes_done, fin.bytes_total);
    let apfs = fin
        .found
        .iter()
        .find(|p| p.fs == FilesystemKind::Apfs)
        .unwrap_or_else(|| panic!("APFS not found: {:?}", fin.found));
    assert_eq!(apfs.offset, PART_OFFSET);
    assert_eq!(apfs.length, vol.container.len() as u64);
    assert!(!apfs.attached);
    assert!(b
        .list_jobs(Some(JobKind::PartitionScan))
        .iter()
        .any(|j| j.job_id == job && j.state == JobState::Done));

    // Out-of-range attaches are refused.
    assert!(b
        .add_recovered_partition(&dev.id, disk.len() as u64 - 4096, 1 << 20, None, None)
        .is_err());
    let updated = b
        .add_recovered_partition(
            &dev.id,
            apfs.offset,
            apfs.length,
            Some("Found it".into()),
            Some("apfs".into()),
        )
        .unwrap();
    let part = updated
        .partitions
        .iter()
        .find(|p| p.recovered)
        .expect("attached partition listed")
        .clone();
    assert_eq!(part.fs, FilesystemKind::Apfs);
    assert_eq!(part.name, "Found it");
    assert_eq!(part.offset, PART_OFFSET);
    // It stays attached in later listings.
    assert!(b
        .list_devices()
        .unwrap()
        .iter()
        .any(|d| d.partitions.iter().any(|p| p.id == part.id)));

    let session = s.scan(&dev.id, Some(&part.id), ScanMode::Quick);
    assert_eq!(session.partition_id.as_deref(), Some(part.id.as_str()));
    assert_eq!(session.fs, FilesystemKind::Apfs);
    let entries = b.get_entries(&session.id).unwrap();
    let photo = find(&entries, "photo.png");
    assert_eq!(
        b.read_entry(&session.id, &photo.id, 0, vol.photo.len())
            .unwrap(),
        vol.photo
    );
    // Recovery from the attached partition, guarded like any other source.
    assert!(
        b.check_destination(s.root.join("images").to_str().unwrap(), &session.id)
            .unwrap()
            .same_device
    );
    let out = s.root.join("out-lost");
    std::fs::create_dir_all(&out).unwrap();
    let fin = s.recover(&session.id, vec![photo.id.clone()], &out, false);
    assert_eq!(fin.state, JobState::Done, "{fin:?}");
    assert_eq!(fin.recovered, 1);

    // Saved and reopened by a fresh backend (new run): the slice source reopens.
    let saved = s.root.join("lost.bibscan");
    b.save_session(&session.id, saved.to_str().unwrap())
        .unwrap();
    let b2 = Backend::new(s.root.join("work2"), Arc::new(Collect::default()))
        .with_job_delay(Duration::ZERO);
    let reopened = b2.load_session(saved.to_str().unwrap()).unwrap();
    assert_eq!(reopened.partition_id.as_deref(), Some(part.id.as_str()));
    let again = b2.get_entries(&reopened.id).unwrap();
    let photo2 = find(&again, "photo.png");
    assert_eq!(
        b2.read_entry(&reopened.id, &photo2.id, 0, 64).unwrap(),
        vol.photo[..64]
    );
    b.remove_recovered_partition(&part.id).unwrap();
    assert!(!b
        .list_devices()
        .unwrap()
        .iter()
        .flat_map(|d| d.partitions.iter())
        .any(|p| p.id == part.id));
}

#[test]
fn luks_container_unlocks_and_scans_its_inner_filesystem() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let img = s.image("luks.img", &luks1("correct horse", &vol.container));
    let dev = s.open(&img);
    let part = dev.partitions[0].clone();
    let enc = part.encryption.clone().expect("LUKS detected");
    assert_eq!(enc.kind, EncryptionKind::Luks);
    assert_eq!(enc.scheme.as_deref(), Some("LUKS1"));
    assert_eq!(enc.cipher.as_deref(), Some("aes-cbc-plain64"));
    assert!(enc.locked);
    assert_eq!(enc.accepts, vec![UnlockMethod::Password]);

    assert_eq!(
        unlock(b, &part.id, "wrong horse", None).unwrap_err(),
        "badCredentials"
    );
    let devices = unlock(b, &part.id, "correct horse", None).unwrap();
    let p = devices
        .iter()
        .flat_map(|d| d.partitions.iter())
        .find(|p| p.id == part.id)
        .unwrap();
    assert_eq!(p.fs, FilesystemKind::Apfs, "inner filesystem shown");
    assert!(!p.encryption.as_ref().unwrap().locked);

    let session = s.scan(&dev.id, Some(&part.id), ScanMode::Quick);
    assert_eq!(session.fs, FilesystemKind::Apfs);
    let entries = b.get_entries(&session.id).unwrap();
    let photo = find(&entries, "photo.png");
    assert_eq!(
        b.read_entry(&session.id, &photo.id, 0, vol.photo.len())
            .unwrap(),
        vol.photo
    );
    // Writing next to the encrypted image is refused through the decrypted layer.
    assert!(
        b.check_destination(s.root.join("images").to_str().unwrap(), &session.id)
            .unwrap()
            .same_device
    );
    // Previewing caches the (small) decrypted file in memory...
    assert!(!matches!(
        b.get_preview(&session.id, &photo.id).unwrap(),
        PreviewPayload::None { .. }
    ));
    assert!(b.read_entry(&session.id, &photo.id, 0, 16).is_ok());
    // ...and locking again makes the session's source unavailable (and the badge
    // locked), with no decrypted bytes left to serve from that cache.
    b.remove_virtual_device(&part.id).unwrap();
    let relocked = b.list_devices().unwrap();
    let p = relocked
        .iter()
        .flat_map(|d| d.partitions.iter())
        .find(|p| p.id == part.id)
        .unwrap();
    assert!(p.encryption.as_ref().unwrap().locked);
    assert!(b.read_entry(&session.id, &photo.id, 0, 16).is_err());
}

#[test]
fn veracrypt_volume_unlocks_with_pim() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let img = s.image("vc.hc", &veracrypt("tr0ub4dor", 3, &vol.container));
    let dev = s.open(&img);
    let part = dev.partitions[0].clone();
    let enc = part
        .encryption
        .clone()
        .expect("possible VeraCrypt volume flagged");
    assert_eq!(enc.kind, EncryptionKind::Veracrypt);
    assert!(enc.uncertain && enc.supports_pim && enc.supports_hidden);
    // Asking for a hidden volume with the outer password is refused.
    let hidden = b.unlock_volume(UnlockRequest {
        partition_id: part.id.clone(),
        method: UnlockMethod::Password,
        secret: "tr0ub4dor".into(),
        pim: Some(3),
        hidden: Some(true),
    });
    assert_eq!(hidden.unwrap_err().code(), "invalidInput");
    let devices = unlock(b, &part.id, "tr0ub4dor", Some(3)).unwrap();
    let p = devices
        .iter()
        .flat_map(|d| d.partitions.iter())
        .find(|p| p.id == part.id)
        .unwrap();
    assert_eq!(p.fs, FilesystemKind::Apfs);
    let session = s.scan(&dev.id, Some(&part.id), ScanMode::Quick);
    let entries = b.get_entries(&session.id).unwrap();
    assert_eq!(find(&entries, "notes.md").size, NOTES.len() as u64);
}

#[test]
fn md_mirror_auto_assembles_and_manual_raid0_reassembles() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    // md RAID 1 from two members (superblock 1.2).
    let uuid = [0x42; 16];
    let m0 = s.image("md0.img", &md_member(uuid, 1, 0, 2, 0, &vol.container));
    let m1 = s.image("md1.img", &md_member(uuid, 1, 0, 2, 1, &vol.container));
    let (d0, d1) = (s.open(&m0), s.open(&m1));
    let ids = vec![d0.id.clone(), d1.id.clone()];
    let cands = b.probe_raid_members(&ids).unwrap();
    let md = cands
        .iter()
        .find(|c| c.kind == VirtualKind::Md)
        .unwrap_or_else(|| panic!("{cands:?}"));
    assert!(md.available, "{md:?}");
    assert_eq!(md.fs, FilesystemKind::Apfs);
    assert_eq!(md.members.len(), 2);
    assert!(md.members[0].detail.as_deref().unwrap().contains("RAID 1"));
    let arrays = b
        .assemble_virtual_array(AssembleArrayRequest {
            device_ids: ids.clone(),
            candidate_ids: Some(vec![md.id.clone()]),
            manual: None,
            name: None,
        })
        .unwrap();
    assert_eq!(arrays.len(), 1);
    let arr = &arrays[0];
    assert_eq!(arr.virtual_info.as_ref().unwrap().kind, VirtualKind::Md);
    assert!(b.list_devices().unwrap().iter().any(|d| d.id == arr.id));
    let apfs = arr
        .partitions
        .iter()
        .find(|p| p.fs == FilesystemKind::Apfs)
        .unwrap();
    let session = s.scan(&arr.id, Some(&apfs.id), ScanMode::Quick);
    let entries = b.get_entries(&session.id).unwrap();
    let photo = find(&entries, "photo.png");
    assert_eq!(
        b.read_entry(&session.id, &photo.id, 0, vol.photo.len())
            .unwrap(),
        vol.photo
    );
    // The member images' folder is guarded.
    assert!(
        b.check_destination(s.root.join("images").to_str().unwrap(), &session.id)
            .unwrap()
            .same_device
    );
    // The array images like a drive.
    let dest = s.root.join("array.img");
    let job = b
        .create_disk_image(ImagingRequest {
            device_id: arr.id.clone(),
            partition_id: None,
            destination: dest.to_string_lossy().into_owned(),
            format: ImageFormat::Raw,
            skip_bad_sectors: false,
            read_retries: 0,
            mapfile_path: None,
            max_retries: None,
            skip_size: None,
            reverse: None,
            optical_profile: None,
            min_read_rate_bps: None,
            slow_read_timeout_ms: None,
            pause_on_latency_cliff: None,
        })
        .unwrap();
    let fin = wait_job(&s.sink.imaging, |p: &ImagingProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(std::fs::read(&dest).unwrap(), vol.container);

    // Manual RAID 0 (64 KiB chunks) with no metadata at all.
    let chunk = 64 * 1024;
    let mut stripes = [Vec::new(), Vec::new()];
    for (i, c) in vol.container.chunks(chunk).enumerate() {
        stripes[i % 2].extend_from_slice(c);
    }
    let r0 = s.open(&s.image("r0.img", &stripes[0]));
    let r1 = s.open(&s.image("r1.img", &stripes[1]));
    let manual = b
        .assemble_virtual_array(AssembleArrayRequest {
            device_ids: Vec::new(),
            candidate_ids: None,
            manual: Some(ManualRaidParams {
                level: RaidLevelWire::Raid0,
                chunk_size: Some(chunk as u64),
                layout: None,
                member_order: vec![Some(r0.id.clone()), Some(r1.id.clone())],
                data_offset: None,
                member_size: None,
            }),
            name: Some("Old NAS".into()),
        })
        .unwrap();
    let m = &manual[0];
    assert_eq!(m.name, "Old NAS");
    assert_eq!(
        m.virtual_info.as_ref().unwrap().kind,
        VirtualKind::ManualRaid
    );
    assert!(m.partitions.iter().any(|p| p.fs == FilesystemKind::Apfs));
    // Too many missing members for RAID 0 is a clear error.
    let err = b
        .assemble_virtual_array(AssembleArrayRequest {
            device_ids: Vec::new(),
            candidate_ids: None,
            manual: Some(ManualRaidParams {
                level: RaidLevelWire::Raid0,
                chunk_size: Some(chunk as u64),
                layout: None,
                member_order: vec![Some(r0.id.clone()), None],
                data_offset: None,
                member_size: None,
            }),
            name: None,
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalidInput");
    b.remove_virtual_device(&m.id).unwrap();
    assert!(!b.list_devices().unwrap().iter().any(|d| d.id == m.id));
}

#[test]
fn raw_search_finds_text_utf16_and_hex() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let mut disk = gpt_disk(&vol.container);
    // A UTF-16LE string in the gap between the GPT entries and the partition.
    let marker: Vec<u8> = "Wide Marker"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    disk[18_432..18_432 + marker.len()].copy_from_slice(&marker);
    let dev = s.open(&s.image("search.img", &disk));
    let run = |req: RawSearchRequest| {
        let job = b.start_raw_search(req).unwrap();
        let fin = wait_job(&s.sink.search, |p: &RawSearchProgress| {
            p.job_id == job && p.state != JobState::Running
        });
        let hits: Vec<RawSearchHit> = s
            .sink
            .search
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.job_id == job)
            .flat_map(|p| p.hits.clone())
            .collect();
        (fin, hits)
    };
    let req = |q: &str, mode: SearchMode, case: bool| RawSearchRequest {
        session_id: None,
        device_id: Some(dev.id.clone()),
        partition_id: None,
        query: q.into(),
        mode,
        case_sensitive: case,
        max_hits: None,
    };
    let (fin, hits) = run(req("bib-search-token-7731", SearchMode::Utf8, false));
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(fin.bytes_done, fin.bytes_total);
    assert!(fin.total_hits >= 1);
    assert_eq!(hits.len() as u64, fin.total_hits);
    let h = &hits[0];
    assert_eq!(h.matched_text, "BIB-SEARCH-TOKEN-7731");
    assert!(h.context_ascii.contains("BIB-SEARCH-TOKEN-7731"));
    assert_eq!(h.device_offset, h.offset);
    assert_eq!(
        &disk[h.offset as usize..h.offset as usize + 21],
        b"BIB-SEARCH-TOKEN-7731"
    );
    // Case-sensitive search misses the lowercase query.
    let (fin, _) = run(req("bib-search-token-7731", SearchMode::Utf8, true));
    assert_eq!(fin.total_hits, 0);
    let (fin, hits) = run(req("wide marker", SearchMode::Utf16, false));
    assert_eq!(fin.total_hits, 1);
    assert_eq!(hits[0].offset, 18_432);
    assert_eq!(hits[0].matched_text, "Wide Marker");
    let (fin, hits) = run(RawSearchRequest {
        max_hits: Some(1),
        ..req("89 50 4E 47 0D 0A 1A 0A", SearchMode::Hex, false)
    });
    assert_eq!(fin.total_hits, 1);
    assert!(fin.hit_limit_reached);
    assert_eq!(hits[0].matched_text, "89 50 4e 47 0d 0a 1a 0a");
    assert!(b
        .start_raw_search(req("zz", SearchMode::Hex, false))
        .is_err());
    assert!(b
        .start_raw_search(req("", SearchMode::Utf8, false))
        .is_err());
}

#[test]
fn custom_rules_validate_persist_and_carve() {
    let s = setup();
    let b = &s.backend;
    assert_eq!(b.get_custom_rules().unwrap().parsed_count, 0);
    let bad = b.save_custom_rules("[[rule]]\nname = \"x\"\nheader_hex = \"zz\"\n");
    assert_eq!(bad.unwrap_err().code(), "invalidInput");
    let toml = r#"
# A made-up lab instrument format.
[[rule]]
name = "Batch lab capture"
extension = "bibx"
category = "document"
mime_type = "application/x-bibx"
header_hex = "42 49 42 58 ?? 01"
footer_hex = "58 45 4E 44 21"
max_size = "1 MiB"
"#;
    let saved = b.save_custom_rules(toml).unwrap();
    assert_eq!(saved.parsed_count, 1);
    assert_eq!(saved.rules[0].extension, "bibx");
    assert!(saved.error.is_none());
    // Persisted for the next run.
    let b2 = Backend::new(s.root.join("work"), Arc::new(Collect::default()));
    assert_eq!(b2.get_custom_rules().unwrap().parsed_count, 1);

    // A raw image (no filesystem) holding one capture: a quick scan carves it.
    let mut raw = vec![0u8; 2 * MIB];
    let mut blob = b"BIBX\x07\x01".to_vec();
    blob.extend(random_bytes(9, 6000).into_iter().map(|x| x | 0x80));
    blob.extend_from_slice(b"XEND!");
    raw[65_536..65_536 + blob.len()].copy_from_slice(&blob);
    let dev = s.open(&s.image("lab.img", &raw));
    let session = s.scan(&dev.id, None, ScanMode::Quick);
    let entries = b.get_entries(&session.id).unwrap();
    let hit = entries
        .iter()
        .find(|e| e.name.ends_with(".bibx"))
        .unwrap_or_else(|| panic!("custom rule not carved: {entries:?}"));
    assert_eq!(hit.size, blob.len() as u64);
    assert_eq!(
        b.read_entry(&session.id, &hit.id, 0, blob.len()).unwrap(),
        blob
    );
    // Clearing the rules removes the file.
    assert_eq!(b.save_custom_rules("").unwrap().parsed_count, 0);
    assert!(!s.root.join("custom-rules.toml").exists());
}

#[test]
fn multi_pass_imager_reports_phases_and_honours_the_map() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let disk = gpt_disk(&vol.container);
    let dev = s.open(&s.image("src.img", &disk));
    let part = dev.partitions[0].clone();
    let dest = s.root.join("rescued.img");
    let map = s.root.join("rescued.mapfile");
    let req = ImagingRequest {
        device_id: dev.id.clone(),
        partition_id: Some(part.id.clone()),
        destination: dest.to_string_lossy().into_owned(),
        format: ImageFormat::Raw,
        skip_bad_sectors: false,
        read_retries: 1,
        mapfile_path: Some(map.to_string_lossy().into_owned()),
        max_retries: Some(2),
        skip_size: Some(1 << 20),
        reverse: Some(true),
        optical_profile: None,
        min_read_rate_bps: None,
        slow_read_timeout_ms: None,
        pause_on_latency_cliff: None,
    };
    let job = b.create_disk_image(req.clone()).unwrap();
    let fin = wait_job(&s.sink.imaging, |p: &ImagingProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(fin.phase, ImagingPhase::Done);
    assert_eq!(fin.rescued_bytes, part.size);
    assert_eq!(fin.non_tried_bytes, 0);
    assert_eq!(fin.bad_bytes, 0);
    assert_eq!(fin.bad_areas, 0);
    assert_eq!(fin.mapfile_path.as_deref(), Some(map.to_str().unwrap()));
    assert_eq!(std::fs::read(&dest).unwrap(), vol.container);
    // The explicit ddrescue map is kept and records a finished rescue.
    let text = std::fs::read_to_string(&map).unwrap();
    assert!(text.lines().any(|l| l.trim_end().ends_with('+')), "{text}");
    let events: Vec<ImagingProgress> = s
        .sink
        .imaging
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.job_id == job)
        .cloned()
        .collect();
    assert!(events.iter().any(|p| p.phase == ImagingPhase::Copying));
    // Default map (no explicit path) is removed after a clean run.
    let dest2 = s.root.join("plain.img");
    let job = b
        .create_disk_image(ImagingRequest {
            destination: dest2.to_string_lossy().into_owned(),
            mapfile_path: None,
            reverse: None,
            ..req
        })
        .unwrap();
    let fin = wait_job(&s.sink.imaging, |p: &ImagingProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done);
    assert!(fin.mapfile_path.is_none());
    assert!(!s.root.join("plain.img.map").exists());
    assert!(b
        .list_jobs(Some(JobKind::Imaging))
        .iter()
        .all(|j| j.state == JobState::Done));
}

#[test]
fn recent_sessions_marks_dedup_repair_preview_and_diagnostics() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let img = s.image("desk.img", &gpt_disk(&vol.container));
    let dev = s.open(&img);
    let part = dev.partitions[0].clone();
    let session = s.scan(&dev.id, Some(&part.id), ScanMode::Quick);

    // The scan was checkpointed into the recent list automatically.
    let recent = b.list_recent_sessions().unwrap();
    let r = recent
        .iter()
        .find(|r| r.open_session_id.as_deref() == Some(session.id.as_str()))
        .unwrap_or_else(|| panic!("{recent:?}"));
    assert_eq!(r.status, RecentStatus::Done);
    assert!(r.entries_found >= 4);
    assert!(r.source_available);
    assert_eq!(r.fs, FilesystemKind::Apfs);

    // Duplicate folding: the photo and its backup copy.
    let job = b.start_duplicate_scan(&session.id).unwrap();
    let fin = wait_job(&s.sink.dedup, |p: &DuplicateScanProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert_eq!(fin.groups.len(), 1, "{:?}", fin.groups);
    let g = &fin.groups[0];
    assert_eq!(g.size, vol.photo.len() as u64);
    assert_eq!(g.duplicate_ids.len(), 1);
    assert_eq!(fin.redundant_bytes, vol.photo.len() as u64);

    // Recovery marks entries recovered (repair on: intact files are left alone).
    let entries = b.get_entries(&session.id).unwrap();
    let photo = find(&entries, "photo.png").id.clone();
    let notes = find(&entries, "notes.md").id.clone();
    assert!(b.get_recovered_ids(&session.id).unwrap().is_empty());
    let out = s.root.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let fin = s.recover(&session.id, vec![photo.clone(), notes.clone()], &out, true);
    assert_eq!(fin.state, JobState::Done, "{fin:?}");
    assert_eq!(fin.recovered, 2);
    assert_eq!(fin.repaired, 0);
    assert!(fin.failed.is_empty(), "{:?}", fin.failed);
    let mut marked = b.get_recovered_ids(&session.id).unwrap();
    marked.sort();
    let mut want = vec![photo.clone(), notes];
    want.sort();
    assert_eq!(marked, want);
    assert!(b
        .list_jobs(Some(JobKind::Recovery))
        .iter()
        .any(|j| j.state == JobState::Done && j.kind == JobKind::Recovery));

    // TIFF previews are decoded to PNG for every webview.
    let tif = find(&entries, "scan.tif");
    match b.get_preview(&session.id, &tif.id).unwrap() {
        PreviewPayload::Image {
            width, height, url, ..
        } => {
            assert_eq!((width, height), (40, 30));
            let path = format!("/{}", url.strip_prefix("bib-preview:").unwrap());
            let resp = serve(
                b,
                PreviewRequest {
                    method: "GET",
                    path: &path,
                    query: None,
                    range: None,
                    origin: None,
                },
            );
            assert_eq!(resp.status, 200);
            assert_eq!(resp.header("Content-Type"), Some("image/png"));
            assert_eq!(&resp.body[..8], b"\x89PNG\r\n\x1a\n");
        }
        other => panic!("{other:?}"),
    }

    // Grid thumbnails are decoded and re-encoded server-side as a small JPEG, never
    // the original; sizes are clamped to 64..=512 and images are never upscaled.
    let thumb = serve(
        b,
        PreviewRequest {
            method: "GET",
            path: &format!("/thumb/{}/{}", session.id, tif.id),
            query: Some("size=8"),
            range: None,
            origin: None,
        },
    );
    assert_eq!(thumb.status, 200);
    assert_eq!(thumb.header("Content-Type"), Some("image/jpeg"));
    assert_eq!(thumb.header("Cache-Control"), Some("no-store"));
    let decoded = image::load_from_memory(&thumb.body).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (40, 30));

    // Diagnostics: counts and versions, nothing identifying.
    let report = s.root.join("diag.json");
    b.export_diagnostics(report.to_str().unwrap()).unwrap();
    let text = std::fs::read_to_string(&report).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["app"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(v["filesystemDrivers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "APFS"));
    assert_eq!(v["devices"]["imageCount"], 1);
    assert_eq!(v["sessions"].as_array().unwrap().len(), 1);
    let root = s.root.to_string_lossy();
    for secret in [
        root.as_ref(),
        "desk.img",
        "photo",
        "notes",
        "Batch",
        "images",
    ] {
        assert!(!text.contains(secret), "diagnostics leak “{secret}”");
    }

    // Forget the recent entry (file kept), then delete a saved copy through it.
    b.remove_recent_session(&r.path, false).unwrap();
    assert!(Path::new(&r.path).exists());
    let saved = s.root.join("keep.bibscan");
    b.save_session(&session.id, saved.to_str().unwrap())
        .unwrap();
    let canonical = std::fs::canonicalize(&saved).unwrap();
    assert!(b
        .list_recent_sessions()
        .unwrap()
        .iter()
        .any(|r| Path::new(&r.path) == canonical));
    b.remove_recent_session(canonical.to_str().unwrap(), true)
        .unwrap();
    assert!(!saved.exists());
}

#[test]
fn video_reassembly_runs_and_reports_no_clips_on_a_photo_volume() {
    let s = setup();
    let b = &s.backend;
    let vol = volume();
    let dev = s.open(&s.image("cam.img", &gpt_disk(&vol.container)));
    let job = b
        .start_video_reassembly(VideoReassemblyRequest {
            session_id: None,
            device_id: Some(dev.id.clone()),
            partition_id: Some(dev.partitions[0].id.clone()),
            cluster_size: None,
            reference_path: None,
        })
        .unwrap();
    let fin = wait_job(&s.sink.video, |p: &VideoRebuildProgress| {
        p.job_id == job && p.state != JobState::Running
    });
    assert_eq!(fin.state, JobState::Done, "{:?}", fin.error);
    assert!(fin.clips.is_empty());
    assert_eq!(fin.bytes_done, fin.bytes_total);
    let err = b
        .export_reassembled_video(&job, "clip-1", s.root.to_str().unwrap())
        .unwrap_err();
    assert_eq!(err.code(), "notFound");
}
