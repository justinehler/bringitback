//! Realistic drive-physics, multi-permutation, and large-scale engine stress test suite.
//!
//! Exercises:
//! - Deterministic `SimulatedDriveDevice` physics (7200 RPM USB-3 HDD, slow/failing USB-2.0
//!   SMR HDD with scattered EIO & fatal disconnect, NVMe SSD, and Unix Helper IPC).
//! - APFS multi-permutation stress (15,000+ small fragmented files, 30+ true-CoW checkpoints,
//!   snapshots, mixed media 4 KiB–16 MiB live extents, FileVault encrypted variant, cancel +
//!   resume parity, all scan modes on simulated HDD and Unix Helper IPC).
//! - Cross-filesystem scale & fragmentation stress (pure-Rust synthetic images for NTFS,
//!   FAT32, exFAT, ext4, Btrfs, HFS+, XFS, ZFS, F2FS) measuring HDD seeks, read amplification,
//!   and SHA-256 recovery correctness across standard deletion and quick-format carving.
//! - Adversarial carving stress (dense false-positive headers across all signature families,
//!   random / 0xFF / TRIMmed 0x00 slabs, 8 MiB chunk-boundary straddling, custom TOML rules,
//!   and 4-stage crash/resume bit-exact parity).
//! - Failing-drive bad-sector & fatal-disconnect stress (APFS, FAT32, carving, `DiskImager`,
//!   `export_entries`) + stacked LUKS2 over degraded RAID 5 backed by E01 & VMDK images.
//!
//! Run with:
//!   cargo test --release -p bib-engine --test drive_stress -- --nocapture

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_arguments,
    dead_code
)]

#[path = "../../fs-fat/tests/common/fat.rs"]
mod fat_gen;

#[path = "../../fs-fat/tests/common/exfat.rs"]
mod exfat_gen;

#[path = "../../fs-ntfs/tests/common/mod.rs"]
mod ntfs_gen;

#[path = "../../fs-hfsplus/tests/common/mod.rs"]
mod hfs_gen;

#[path = "../../fs-btrfs/tests/common/mod.rs"]
mod btrfs_gen;

#[path = "../../fs-xfs/tests/common/mod.rs"]
mod xfs_gen;

#[path = "../../fs-zfs/tests/common/mod.rs"]
mod zfs_gen;

#[path = "../../fs-f2fs/tests/common/mod.rs"]
mod f2fs_gen;

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use apfs_testgen::{BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use base64::Engine as _;
use bib_carver::{CarveConfig, Carver, CategorySet};
use bib_crypto::luks;
use bib_engine::{
    default_registry, export_entries, ExportOptions, RecoveryContext, ScanConfig,
    ScanMode as EngineScanMode, ScanSession, ScanStatus, Scanner, Source, TargetChoice,
    UnlockCredentials,
};
use bib_fs::{FilesystemDriver, ScanEvent, ScanMode as FsScanMode, ScanOptions};
use bib_io::{open_device_auto, BlockDevice, DiskImager, ImagingOptions, MemoryBlockDevice};
use bib_raid::{ParityLayout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember};
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::types::BTREE_NODE_HEADER_SIZE;
use fs_btrfs::BtrfsDriver;
use fs_ext::ExtDriver;
use fs_f2fs::F2fsDriver;
use fs_fat::FatDriver;
use fs_hfsplus::HfsPlusDriver;
use fs_ntfs::NtfsDriver;
use fs_xfs::XfsDriver;
use fs_zfs::ZfsDriver;
use hmac::Hmac;
use sha2::{Digest, Sha256};

// ============================================================================
// 1. SimulatedDriveDevice: Deterministic Drive-Physics Wrapper
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct DriveProfile {
    name: &'static str,
    seek_ms: f64,
    seq_bytes_per_sec: f64,
    sector_size: u32,
}

impl DriveProfile {
    const fn hdd_7200_usb3() -> Self {
        Self {
            name: "7200RPM-USB3-HDD",
            seek_ms: 10.0,
            seq_bytes_per_sec: 150_000_000.0,
            sector_size: 4096,
        }
    }

    const fn slow_failing_usb2_smr() -> Self {
        Self {
            name: "USB2-SMR-Failing",
            seek_ms: 25.0,
            seq_bytes_per_sec: 30_000_000.0,
            sector_size: 4096,
        }
    }

    const fn nvme_ssd() -> Self {
        Self {
            name: "NVMe-SSD",
            seek_ms: 0.05,
            seq_bytes_per_sec: 3_000_000_000.0,
            sector_size: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DriveMetrics {
    read_calls: u64,
    bytes_read: u64,
    seeks: u64,
    small_reads: u64,
    max_single_read: usize,
    simulated_time_ms: f64,
    injected_eio_count: u64,
}

impl DriveMetrics {
    fn effective_mb_s(&self, logical_bytes: u64) -> f64 {
        if self.simulated_time_ms <= 0.0 {
            return 0.0;
        }
        (logical_bytes as f64 / (1024.0 * 1024.0)) / (self.simulated_time_ms / 1000.0)
    }

    fn read_amp(&self, logical_bytes: u64) -> f64 {
        if logical_bytes == 0 {
            return 0.0;
        }
        self.bytes_read as f64 / logical_bytes as f64
    }
}

#[derive(Debug, Default)]
struct PhysicsState {
    prev_end: Option<u64>,
    metrics: DriveMetrics,
}

/// Deterministic drive-physics wrapper around any [`BlockDevice`].
#[derive(Debug)]
struct SimulatedDriveDevice<D> {
    inner: D,
    profile: DriveProfile,
    state: Mutex<PhysicsState>,
    bad_ranges: Vec<(u64, u64)>,
    disconnected: Arc<AtomicBool>,
    disconnect_after_reads: Option<u64>,
}

impl<D: BlockDevice> SimulatedDriveDevice<D> {
    fn new(inner: D, profile: DriveProfile) -> Self {
        Self {
            inner,
            profile,
            state: Mutex::new(PhysicsState::default()),
            bad_ranges: Vec::new(),
            disconnected: Arc::new(AtomicBool::new(false)),
            disconnect_after_reads: None,
        }
    }

    fn with_bad_ranges(mut self, ranges: Vec<(u64, u64)>) -> Self {
        self.bad_ranges = ranges;
        self
    }

    fn with_disconnect_after(mut self, reads: u64) -> Self {
        self.disconnect_after_reads = Some(reads);
        self
    }

    fn disconnect_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.disconnected)
    }

    fn reset(&self) {
        let mut st = self.state.lock().unwrap();
        *st = PhysicsState::default();
    }

    fn metrics(&self) -> DriveMetrics {
        self.state.lock().unwrap().metrics
    }

    fn profile(&self) -> DriveProfile {
        self.profile
    }

    fn set_disconnected(&self, disconnected: bool) {
        self.disconnected.store(disconnected, Ordering::Relaxed);
    }
}

fn eio_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(5) // EIO
    }
    #[cfg(not(unix))]
    {
        io::Error::other("simulated bad sector (EIO)")
    }
}

fn fatal_disconnect_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(6) // ENXIO
    }
    #[cfg(not(unix))]
    {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated fatal drive disconnect",
        )
    }
}

impl<D: BlockDevice> BlockDevice for SimulatedDriveDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let req_len = buf.len();
        let mut st = self.state.lock().unwrap();
        st.metrics.read_calls += 1;
        if req_len <= 65_536 {
            st.metrics.small_reads += 1;
        }
        if req_len > st.metrics.max_single_read {
            st.metrics.max_single_read = req_len;
        }
        if let Some(prev_end) = st.prev_end {
            if offset != prev_end && offset.abs_diff(prev_end) > 65_536 {
                st.metrics.seeks += 1;
                st.metrics.simulated_time_ms += self.profile.seek_ms;
            }
        }

        let is_disc = self.disconnected.load(Ordering::Relaxed)
            || self
                .disconnect_after_reads
                .is_some_and(|limit| st.metrics.read_calls > limit);
        if is_disc {
            st.metrics.simulated_time_ms += self.profile.seek_ms;
            return Err(fatal_disconnect_error());
        }

        let end = offset.saturating_add(req_len as u64);
        if self
            .bad_ranges
            .iter()
            .any(|&(bs, be)| offset < be && end > bs)
        {
            st.metrics.injected_eio_count += 1;
            // Failing sector triggers seek/retry latency on a real drive.
            st.metrics.simulated_time_ms += self.profile.seek_ms;
            st.prev_end = Some(end);
            return Err(eio_error());
        }

        let n = self.inner.read_at(offset, buf)?;
        st.metrics.bytes_read += n as u64;
        st.metrics.simulated_time_ms += (n as f64 / self.profile.seq_bytes_per_sec) * 1000.0;
        st.prev_end = Some(offset.saturating_add(n as u64));
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.profile.sector_size
    }
}

fn print_metric_row(
    scenario: &str,
    profile: &str,
    wall_ms: f64,
    logical_bytes: u64,
    m: DriveMetrics,
    note: &str,
) {
    println!(
        "  {scenario:<34} | {profile:<16} | wall={wall_ms:7.1}ms | sim={:8.1}ms | eff={:6.1}MiB/s | reads={:<6} small={:<6} seeks={:<5} read={:6.1}MiB maxR={:5}KiB | {note}",
        m.simulated_time_ms,
        m.effective_mb_s(logical_bytes),
        m.read_calls,
        m.small_reads,
        m.seeks,
        m.bytes_read as f64 / (1024.0 * 1024.0),
        m.max_single_read / 1024,
    );
}

#[cfg(unix)]
fn with_unix_helper<T>(
    sim: Arc<SimulatedDriveDevice<MemoryBlockDevice>>,
    f: impl FnOnce(Arc<dyn BlockDevice>) -> T,
) -> T {
    use std::os::unix::net::UnixStream;

    use bib_engine::helper::{serve_with_opener, HelperClient};

    let (mut s_sock, c_sock) = UnixStream::pair().unwrap();
    let mut s_read = s_sock.try_clone().unwrap();
    let dev_for_srv: Arc<dyn BlockDevice> = sim;
    let srv = std::thread::spawn(move || {
        let _ = serve_with_opener(&mut s_read, &mut s_sock, move |_path| {
            Ok(Arc::clone(&dev_for_srv))
        });
    });

    let c_read = c_sock.try_clone().unwrap();
    let client = Arc::new(HelperClient::new(c_read, c_sock).unwrap());
    let helper_dev = Arc::new(client.open_device("/dev/sim0").unwrap()) as Arc<dyn BlockDevice>;
    let out = f(helper_dev);
    drop(client);
    let _ = srv.join();
    out
}

// ============================================================================
// 2. Deterministic Hashing & Valid Carved Payload Generators
// ============================================================================

fn session_carved_ranges(session: &ScanSession) -> Vec<(i64, u64, u64)> {
    let mut out = Vec::new();
    let mut after = 0i64;
    loop {
        let page = session.entries_after(after, 8000).unwrap();
        if page.is_empty() {
            break;
        }
        after = page.last().unwrap().0.id;
        for (se, _) in page {
            if let Some(ci) = se.carved {
                out.push((se.id, ci.offset, se.size));
            }
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn crc32_ieee(data: &[u8]) -> u32 {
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

fn det_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

/// Valid minimal JPEG that passes `bib-carver`'s structural JPEG validator.
fn valid_jpeg(seed: u8, body_len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(body_len + 128);
    // SOI
    v.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 JFIF
    v.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // DQT
    v.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    v.extend(std::iter::repeat_n(16u8, 64));
    // SOF0 (8-bit, 16x16, 1 component)
    v.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
    ]);
    // SOS
    v.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    // Entropy-coded data (avoid 0xFF markers)
    for i in 0..body_len.max(32) {
        let b = ((i as u8).wrapping_mul(31).wrapping_add(seed)) & 0x7F;
        v.push(b);
    }
    // EOI
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

/// Valid PNG with real CRC-32 checksums on IHDR, IDAT, IEND.
fn valid_png(seed: u8, idat_len: usize) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let push_chunk = |out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let crc_start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let crc = crc32_ieee(&out[crc_start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    };
    // IHDR: 16x16, 8-bit RGB
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&16u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&16u32.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    push_chunk(&mut v, b"IHDR", &ihdr);
    let raw_scanlines = vec![seed; idat_len.max(64)];
    let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw_scanlines, 1);
    push_chunk(&mut v, b"IDAT", &z);
    push_chunk(&mut v, b"IEND", &[]);
    v
}

/// Valid PDF document with `xref`, `startxref`, `%%EOF`.
fn valid_pdf(tag: &str, pad_bytes: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"%PDF-1.7\n");
    let o1 = v.len();
    v.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let o2 = v.len();
    let pad = "A".repeat(pad_bytes);
    v.extend_from_slice(
        format!("2 0 obj\n<< /Type /Pages /Count 0 /Tag ({tag}) /Pad ({pad}) >>\nendobj\n")
            .as_bytes(),
    );
    let xref = v.len();
    v.extend_from_slice(
        format!(
            "xref\n0 3\n0000000000 65535 f \n{o1:010} 00000 n \n{o2:010} 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    v
}

/// Valid stored ZIP archive with local header, central directory, and EOCD.
fn valid_zip(name: &str, payload: &[u8]) -> Vec<u8> {
    let crc = crc32_ieee(payload);
    let nlen = name.len() as u16;
    let plen = payload.len() as u32;
    let mut v = Vec::new();
    // Local file header
    v.extend_from_slice(b"PK\x03\x04");
    v.extend_from_slice(&20u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes()); // store
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&crc.to_le_bytes());
    v.extend_from_slice(&plen.to_le_bytes());
    v.extend_from_slice(&plen.to_le_bytes());
    v.extend_from_slice(&nlen.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(payload);
    let cd_off = v.len() as u32;
    // Central directory header
    v.extend_from_slice(b"PK\x01\x02");
    v.extend_from_slice(&20u16.to_le_bytes());
    v.extend_from_slice(&20u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&crc.to_le_bytes());
    v.extend_from_slice(&plen.to_le_bytes());
    v.extend_from_slice(&plen.to_le_bytes());
    v.extend_from_slice(&nlen.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    let cd_size = (v.len() as u32) - cd_off;
    // EOCD
    v.extend_from_slice(b"PK\x05\x06");
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&cd_size.to_le_bytes());
    v.extend_from_slice(&cd_off.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v
}

/// Valid MP4 ISOBMFF file (`ftyp` + `moov` + `mdat`).
fn valid_mp4(seed: u64, mdat_len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    // ftyp box (24 bytes)
    v.extend_from_slice(&24u32.to_be_bytes());
    v.extend_from_slice(b"ftypisom");
    v.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    v.extend_from_slice(b"isommp41");
    // moov box with mvhd (116 bytes)
    let mut mvhd = vec![0u8; 108];
    mvhd[0..4].copy_from_slice(&108u32.to_be_bytes());
    mvhd[4..8].copy_from_slice(b"mvhd");
    mvhd[20..24].copy_from_slice(&1000u32.to_be_bytes());
    let moov_len = (8 + mvhd.len()) as u32;
    v.extend_from_slice(&moov_len.to_be_bytes());
    v.extend_from_slice(b"moov");
    v.extend_from_slice(&mvhd);
    // mdat box
    let mdat_payload = det_bytes(seed, mdat_len.max(64));
    let mdat_len_total = (8 + mdat_payload.len()) as u32;
    v.extend_from_slice(&mdat_len_total.to_be_bytes());
    v.extend_from_slice(b"mdat");
    v.extend_from_slice(&mdat_payload);
    v
}

// ============================================================================
// 3. APFS True-CoW + Snapshot + Fragmented Builder Helpers
// ============================================================================

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

struct ApfsStressFixture {
    image: Vec<u8>,
    live_hashes: HashMap<String, String>,
    snap_deleted_hashes: HashMap<String, String>,
    cow_deleted_min: usize,
    carved_payloads: Vec<(String, u64, String)>, // (ext, offset, sha256)
}

/// Builds a 15,000+ small-file APFS container with deep nested folders, snapshots,
/// 30+ true CoW checkpoints, fragmented small live extents, and planted carved files
/// in free space.
fn build_apfs_many_small_fragmented() -> ApfsStressFixture {
    let bs = 4096usize;
    let num_files = 15_000usize;
    let num_cow_checkpoints = 32usize;
    let desc_blocks = ((num_cow_checkpoints + 8) * 2) as u32;
    let data_blocks = desc_blocks;

    // 32,768 blocks = 128 MiB container (plenty of room for 15k small files + metadata + free space)
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: bs as u32,
        block_count: 32_768,
        desc_blocks,
        data_blocks,
        omap_max_leaf_entries: 16,
        keep_omap_history: false,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "SmallFragVol", false);
    vol.max_leaf_records = 32;
    vol.max_index_records = 32;
    vol.keep_omap_history = true;

    // Deep nested folders: 5 groups x 5 subgroups x 2 leaf dirs = 50 folders (depth 4)
    let mut leaf_dirs = Vec::new();
    for g in 0..5 {
        vol.mkdir(&format!("/g{g}"));
        for s in 0..5 {
            vol.mkdir(&format!("/g{g}/s{s}"));
            for l in 0..2 {
                let p = format!("/g{g}/s{s}/d{l}");
                vol.mkdir(&p);
                leaf_dirs.push(p);
            }
        }
    }

    let mut live_hashes = HashMap::new();
    let mut snap_deleted_hashes = HashMap::new();

    // 10 snapshot-deleted files with unique SHA-256 content
    let mut snap_paths = Vec::new();
    for i in 0..10usize {
        let data = det_bytes(0x5A00 + i as u64, 4096 * (1 + (i % 3)));
        let path = format!("{}/snap_del_{i:02}.bin", leaf_dirs[i % leaf_dirs.len()]);
        let full = format!("/SmallFragVol{path}");
        vol.add_file(&mut cb, &path, &data, Layout::Contiguous);
        snap_deleted_hashes.insert(full, sha256_hex(&data));
        snap_paths.push(path);
    }

    // 15,000 small 1–16 KiB files (mix of 1 KiB, 4 KiB, 8 KiB, 12 KiB, 16 KiB; some fragmented!)
    // Use shared block-sized deterministic buffers for speed, while keeping sampled files unique.
    let base_1k = det_bytes(1001, 1024);
    let base_4k = det_bytes(1002, 4096);
    let base_8k = det_bytes(1003, 8192);
    for i in 0..num_files {
        let dir = &leaf_dirs[i % leaf_dirs.len()];
        let path = format!("{dir}/f_{i:05}.dat");
        if i < 60 {
            let sz = match i % 4 {
                0 => 1500,
                1 => 4096,
                2 => 8192,
                _ => 12_288,
            };
            let data = det_bytes(0xA000 + i as u64, sz);
            let layout = if sz >= 8192 && i % 2 == 0 {
                Layout::Fragmented(2)
            } else {
                Layout::Contiguous
            };
            vol.add_file(&mut cb, &path, &data, layout);
            live_hashes.insert(format!("/SmallFragVol{path}"), sha256_hex(&data));
        } else {
            let (payload, layout) = match i % 5 {
                0 => (&base_1k[..], Layout::Contiguous),
                1 | 2 => (&base_4k[..], Layout::Contiguous),
                3 => (
                    &base_8k[..],
                    if i % 25 == 3 {
                        Layout::Fragmented(2)
                    } else {
                        Layout::Contiguous
                    },
                ),
                _ => (&base_4k[..], Layout::Contiguous),
            };
            vol.add_file(&mut cb, &path, payload, layout);
        }
    }

    // Commit 1 + snapshot, then remove the 10 snapshot-deleted files and commit 2.
    cb.commit(&mut [&mut vol]);
    vol.snapshot(&mut cb, "pre_delete_snap");
    for p in &snap_paths {
        vol.remove(&mut cb, p);
    }
    let vol_oid = vol.vol_oid;
    let xid_base = cb.commit(&mut [&mut vol]);
    let c_base = cb.commits().last().unwrap().clone();
    let fs_tree = c_base.fs_trees[&vol_oid].clone();
    let vol_omap = c_base.volume_omaps[&vol_oid].clone();
    let mut cur_vol_omap_phys = c_base.volume_omap_phys[&vol_oid];
    let mut cur_vol_sb_paddr = c_base.volume_superblocks[&vol_oid];
    let mut cur_nx_omap_phys = c_base.container_omap_phys;
    let mut cur_nx_omap_root = c_base.container_omap.root_oid;
    let mut cur_omap_leaves: Vec<u64> = vol_omap.leaves.iter().map(|l| l.1).collect();
    let mut cur_omap_root_paddr = vol_omap.root_oid;

    let read_blk = |bytes: &[u8], paddr: u64| -> Vec<u8> {
        let o = (paddr as usize) * bs;
        bytes[o..o + bs].to_vec()
    };

    // Collect editable catalog leaves for 32 true-CoW checkpoints
    let mut leaf_edits: Vec<(u64, u64, u32)> = Vec::new();
    for &(oid, paddr, _) in &fs_tree.leaves {
        let blk = read_blk(cb.bytes(), paddr);
        let nkeys = le_u32(&blk, 36) as usize;
        if nkeys < 4 {
            continue;
        }
        let toc_off = le_u16(&blk, 40) as usize;
        let toc_len = le_u16(&blk, 42) as usize;
        let key_area = BTREE_NODE_HEADER_SIZE + toc_off + toc_len;
        for back in 1..=4.min(nkeys - 1) {
            let idx = nkeys - back;
            let t = BTREE_NODE_HEADER_SIZE + toc_off + idx * 8;
            let koff = le_u16(&blk, t) as usize;
            let klen = le_u16(&blk, t + 2) as usize;
            if klen >= 8 {
                let hdr = le_u64(&blk, key_area + koff);
                let jtype = ((hdr >> 60) & 0xF) as u8;
                let obj_id = hdr & 0x0FFF_FFFF_FFFF_FFFF;
                // Pick high-numbered inodes (> 200) so our 60 sampled live files stay live.
                if jtype == 3 && obj_id >= 200 {
                    leaf_edits.push((oid, paddr, idx as u32));
                    break;
                }
            }
        }
    }
    assert!(
        leaf_edits.len() >= num_cow_checkpoints,
        "found only {} editable leaves",
        leaf_edits.len()
    );

    let mut cur_xid = xid_base;
    let mut desc_next = (c_base.desc_slot + 1) % desc_blocks;
    let mut last_nx = read_blk(cb.bytes(), 0);
    let last_map_paddr = 1 + u64::from(c_base.desc_slot.wrapping_sub(1));
    let last_map = read_blk(cb.bytes(), last_map_paddr);
    let mut cow_deleted_min = 0usize;

    let omap_root_lvl = le_u16(&cb.bytes()[(cur_omap_root_paddr as usize) * bs..], 34);
    if omap_root_lvl == 1 {
        for &(target_oid, old_leaf_paddr, new_nkeys) in leaf_edits.iter().take(num_cow_checkpoints)
        {
            cur_xid += 1;
            let new_leaf_paddr = cb.alloc_blocks(1);
            let mut leaf_blk = read_blk(cb.bytes(), old_leaf_paddr);
            put_u64(&mut leaf_blk, 16, cur_xid);
            put_u32(&mut leaf_blk, 36, new_nkeys);
            set_block_checksum(&mut leaf_blk);
            cb.write_at_block(new_leaf_paddr, &leaf_blk);
            cow_deleted_min += 1;

            let mut updated = None;
            let mut new_omap_leaf_paddr = 0u64;
            for (li, &omap_leaf_p) in cur_omap_leaves.iter().enumerate() {
                let mut ob = read_blk(cb.bytes(), omap_leaf_p);
                let nkeys = le_u32(&ob, 36) as usize;
                let toc_off = le_u16(&ob, 40) as usize;
                let toc_len = le_u16(&ob, 42) as usize;
                let key_area = BTREE_NODE_HEADER_SIZE + toc_off + toc_len;
                let mut found = false;
                for i in 0..nkeys {
                    let t = BTREE_NODE_HEADER_SIZE + toc_off + i * 4;
                    let koff = le_u16(&ob, t) as usize;
                    let voff = le_u16(&ob, t + 2) as usize;
                    if le_u64(&ob, key_area + koff) == target_oid {
                        put_u64(&mut ob, key_area + koff + 8, cur_xid);
                        put_u64(&mut ob, bs - voff + 8, new_leaf_paddr);
                        found = true;
                        break;
                    }
                }
                if found {
                    new_omap_leaf_paddr = cb.alloc_blocks(1);
                    put_u64(&mut ob, 8, new_omap_leaf_paddr);
                    put_u64(&mut ob, 16, cur_xid);
                    set_block_checksum(&mut ob);
                    cb.write_at_block(new_omap_leaf_paddr, &ob);
                    updated = Some((li, omap_leaf_p));
                    break;
                }
            }
            let (li, old_omap_leaf_p) = updated.expect("oid in omap");
            cur_omap_leaves[li] = new_omap_leaf_paddr;

            let new_omap_root_paddr = cb.alloc_blocks(1);
            let mut oroot = read_blk(cb.bytes(), cur_omap_root_paddr);
            let rnkeys = le_u32(&oroot, 36) as usize;
            let rtoc_off = le_u16(&oroot, 40) as usize;
            let rtoc_len = le_u16(&oroot, 42) as usize;
            let rkey_area = BTREE_NODE_HEADER_SIZE + rtoc_off + rtoc_len;
            let rval_end = bs - fs_apfs::types::BTREE_INFO_SIZE;
            for i in 0..rnkeys {
                let t = BTREE_NODE_HEADER_SIZE + rtoc_off + i * 4;
                let voff = le_u16(&oroot, t + 2) as usize;
                if le_u64(&oroot, rval_end - voff) == old_omap_leaf_p {
                    put_u64(&mut oroot, rval_end - voff, new_omap_leaf_paddr);
                    let koff = le_u16(&oroot, t) as usize;
                    if le_u64(&oroot, rkey_area + koff) == target_oid {
                        put_u64(&mut oroot, rkey_area + koff + 8, cur_xid);
                    }
                    break;
                }
            }
            put_u64(&mut oroot, 8, new_omap_root_paddr);
            put_u64(&mut oroot, 16, cur_xid);
            set_block_checksum(&mut oroot);
            cb.write_at_block(new_omap_root_paddr, &oroot);
            cur_omap_root_paddr = new_omap_root_paddr;

            let new_vol_omap_phys = cb.alloc_blocks(1);
            let mut vop = read_blk(cb.bytes(), cur_vol_omap_phys);
            put_u64(&mut vop, 8, new_vol_omap_phys);
            put_u64(&mut vop, 16, cur_xid);
            put_u64(&mut vop, 48, new_omap_root_paddr);
            set_block_checksum(&mut vop);
            cb.write_at_block(new_vol_omap_phys, &vop);
            cur_vol_omap_phys = new_vol_omap_phys;

            let new_vol_sb = cb.alloc_blocks(1);
            let mut vsb = read_blk(cb.bytes(), cur_vol_sb_paddr);
            put_u64(&mut vsb, 16, cur_xid);
            put_u64(&mut vsb, 128, new_vol_omap_phys);
            set_block_checksum(&mut vsb);
            cb.write_at_block(new_vol_sb, &vsb);
            cur_vol_sb_paddr = new_vol_sb;

            let new_nx_omap_root = cb.alloc_blocks(1);
            let mut nxor = read_blk(cb.bytes(), cur_nx_omap_root);
            let nnkeys = le_u32(&nxor, 36) as usize;
            let ntoc_off = le_u16(&nxor, 40) as usize;
            let ntoc_len = le_u16(&nxor, 42) as usize;
            let nkey_area = BTREE_NODE_HEADER_SIZE + ntoc_off + ntoc_len;
            let nval_end = bs - fs_apfs::types::BTREE_INFO_SIZE;
            for i in 0..nnkeys {
                let t = BTREE_NODE_HEADER_SIZE + ntoc_off + i * 4;
                let koff = le_u16(&nxor, t) as usize;
                let voff = le_u16(&nxor, t + 2) as usize;
                if le_u64(&nxor, nkey_area + koff) == vol_oid {
                    put_u64(&mut nxor, nkey_area + koff + 8, cur_xid);
                    put_u64(&mut nxor, nval_end - voff + 8, new_vol_sb);
                    break;
                }
            }
            put_u64(&mut nxor, 8, new_nx_omap_root);
            put_u64(&mut nxor, 16, cur_xid);
            set_block_checksum(&mut nxor);
            cb.write_at_block(new_nx_omap_root, &nxor);
            cur_nx_omap_root = new_nx_omap_root;

            let new_nx_omap_phys = cb.alloc_blocks(1);
            let mut nxop = read_blk(cb.bytes(), cur_nx_omap_phys);
            put_u64(&mut nxop, 8, new_nx_omap_phys);
            put_u64(&mut nxop, 16, cur_xid);
            put_u64(&mut nxop, 48, new_nx_omap_root);
            set_block_checksum(&mut nxop);
            cb.write_at_block(new_nx_omap_phys, &nxop);
            cur_nx_omap_phys = new_nx_omap_phys;

            let map_slot = desc_next;
            let map_paddr = 1 + u64::from(map_slot);
            desc_next = (desc_next + 1) % desc_blocks;
            let sb_slot = desc_next;
            let sb_paddr = 1 + u64::from(sb_slot);
            desc_next = (desc_next + 1) % desc_blocks;

            let mut cmap = last_map.clone();
            put_u64(&mut cmap, 8, map_paddr);
            put_u64(&mut cmap, 16, cur_xid);
            set_block_checksum(&mut cmap);
            cb.write_at_block(map_paddr, &cmap);

            put_u64(&mut last_nx, 16, cur_xid);
            put_u64(&mut last_nx, 96, cur_xid + 1);
            put_u32(&mut last_nx, 128, desc_next);
            put_u32(&mut last_nx, 136, map_slot);
            put_u64(&mut last_nx, 160, new_nx_omap_phys);
            set_block_checksum(&mut last_nx);
            cb.write_at_block(sb_paddr, &last_nx);
            cb.write_at_block(0, &last_nx);
        }
    }

    let mut image = cb.bytes().to_vec();
    // Plant 5 valid carved payloads in the tail free space of the container (near 120 MiB)
    let free_base = 30_000 * bs;
    let payloads: Vec<(&str, Vec<u8>)> = vec![
        ("jpg", valid_jpeg(11, 2048)),
        ("png", valid_png(22, 1024)),
        ("pdf", valid_pdf("apfs-carve-1", 512)),
        (
            "zip",
            valid_zip("recovered.txt", b"BringItBack APFS free-space zip"),
        ),
        ("mp4", valid_mp4(0x4444, 4096)),
    ];
    let mut carved_payloads = Vec::new();
    for (idx, (ext, data)) in payloads.into_iter().enumerate() {
        let off = free_base + idx * 65_536;
        image[off..off + data.len()].copy_from_slice(&data);
        carved_payloads.push((ext.to_string(), off as u64, sha256_hex(&data)));
    }

    ApfsStressFixture {
        image,
        live_hashes,
        snap_deleted_hashes,
        cow_deleted_min,
        carved_payloads,
    }
}

// ============================================================================
// 4. Pure-Rust Synthetic ext4 Builder (Cross-Platform)
// ============================================================================

struct Ext4Fixture {
    image: Vec<u8>,
    live_hashes: HashMap<String, String>,
    deleted_hashes: HashMap<String, String>,
}

fn build_synthetic_ext4(num_live: usize, num_deleted: usize) -> Ext4Fixture {
    const BS: usize = 4096;
    const INODE_SIZE: usize = 256;
    const GROUPS: usize = 8;
    const BPG: usize = 1024; // 4 MiB per group -> 32 MiB image
    const IPG: usize = 512; // 4096 total inodes across 8 groups
    const TOTAL_BLOCKS: usize = GROUPS * BPG;
    const TOTAL_INODES: usize = GROUPS * IPG;
    const ITABLE_BLOCKS: usize = (IPG * INODE_SIZE) / BS; // 32 blocks per group

    let mut img = vec![0u8; TOTAL_BLOCKS * BS];
    let mut block_bitmap = vec![false; TOTAL_BLOCKS];
    let mut group_meta_end = [0usize; GROUPS];

    // Layout per group g:
    //   g == 0: block 0 (boot + SB at 1024), block 1 (GDT), block 2 (block bitmap),
    //           block 3 (inode bitmap), blocks 4..36 (inode table)
    //   g > 0:  base + 0 (block bitmap), base + 1 (inode bitmap), base + 2..34 (inode table)
    let mut g_bmap = [0usize; GROUPS];
    let mut g_imap = [0usize; GROUPS];
    let mut g_itab = [0usize; GROUPS];
    for g in 0..GROUPS {
        let base = g * BPG;
        let (bm, im, it) = if g == 0 {
            (2, 3, 4)
        } else {
            (base, base + 1, base + 2)
        };
        g_bmap[g] = bm;
        g_imap[g] = im;
        g_itab[g] = it;
        let end = it + ITABLE_BLOCKS;
        group_meta_end[g] = end;
        block_bitmap[base..end].fill(true);
    }

    let mut next_block = group_meta_end;
    let mut alloc_blk = |g_hint: usize, mark_live: bool| -> usize {
        for off in 0..GROUPS {
            let g = (g_hint + off) % GROUPS;
            let limit = (g + 1) * BPG;
            if next_block[g] < limit {
                let b = next_block[g];
                next_block[g] += 1;
                if mark_live {
                    block_bitmap[b] = true;
                }
                return b;
            }
        }
        panic!("ext4 test image out of blocks");
    };

    let write_inode = |img: &mut [u8],
                       ino: u32,
                       mode: u16,
                       size: u64,
                       links: u16,
                       dtime: u32,
                       ext_blk: Option<u64>,
                       ext_len: u16| {
        let g = ((ino - 1) as usize) / IPG;
        let idx = ((ino - 1) as usize) % IPG;
        let off = g_itab[g] * BS + idx * INODE_SIZE;
        let s = &mut img[off..off + INODE_SIZE];
        s[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
        s[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
        s[0x08..0x0C].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // atime
        s[0x0C..0x10].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // ctime
        s[0x10..0x14].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // mtime
        s[0x14..0x18].copy_from_slice(&dtime.to_le_bytes());
        s[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
        let sectors = (u32::from(ext_len) * (BS as u32 / 512)).to_le_bytes();
        s[0x1C..0x20].copy_from_slice(&sectors);
        // i_flags = EXT4_EXTENTS_FL (0x80000)
        s[0x20..0x24].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        s[0x64..0x68].copy_from_slice(&1u32.to_le_bytes()); // generation
        s[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        // Extent header in i_block (0x28..0x64)
        let ib = &mut s[0x28..0x64];
        ib[0..2].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
        let entries: u16 = if ext_blk.is_some() && ext_len > 0 {
            1
        } else {
            0
        };
        ib[2..4].copy_from_slice(&entries.to_le_bytes());
        ib[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max
        ib[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0 (leaf)
        if let Some(pblk) = ext_blk {
            if ext_len > 0 {
                ib[12..16].copy_from_slice(&0u32.to_le_bytes()); // ee_block
                ib[16..18].copy_from_slice(&ext_len.to_le_bytes()); // ee_len
                ib[18..20].copy_from_slice(&((pblk >> 32) as u16).to_le_bytes());
                ib[20..24].copy_from_slice(&(pblk as u32).to_le_bytes());
            }
        }
    };

    // Pack directory entries into 4 KiB blocks (supporting live + deleted slack entries).
    let write_dir_blocks = |img: &mut [u8],
                            blocks: &[usize],
                            entries: &[(u32, u8, String, bool)]| {
        let mut bi = 0usize;
        let mut pos = 0usize;
        let mut prev_live_pos: Option<usize> = None;
        for (ino, ftype, name, deleted) in entries {
            let nlen = name.len();
            let need = (8 + nlen).div_ceil(4) * 4;
            if pos + need > BS {
                // Close current block
                if let Some(p) = prev_live_pos {
                    let b_off = blocks[bi] * BS;
                    let rec_len = (BS - p) as u16;
                    img[b_off + p + 4..b_off + p + 6].copy_from_slice(&rec_len.to_le_bytes());
                }
                bi += 1;
                pos = 0;
                prev_live_pos = None;
            }
            let b_off = blocks[bi] * BS;
            let rec_len = if *deleted {
                need as u16
            } else {
                (BS - pos) as u16
            };
            if *deleted {
                // Keep preceding live entry absorbing this deleted entry into its slack!
                if let Some(p) = prev_live_pos {
                    let cur_prev_len =
                        u16::from_le_bytes(img[b_off + p + 4..b_off + p + 6].try_into().unwrap())
                            as usize;
                    let new_prev_len = (cur_prev_len + need) as u16;
                    img[b_off + p + 4..b_off + p + 6].copy_from_slice(&new_prev_len.to_le_bytes());
                }
                let e = &mut img[b_off + pos..b_off + pos + need];
                e[0..4].copy_from_slice(&ino.to_le_bytes());
                e[4..6].copy_from_slice(&(need as u16).to_le_bytes());
                e[6] = nlen as u8;
                e[7] = *ftype;
                e[8..8 + nlen].copy_from_slice(name.as_bytes());
                pos += need;
            } else {
                if let Some(p) = prev_live_pos {
                    let exact = (pos - p) as u16;
                    img[b_off + p + 4..b_off + p + 6].copy_from_slice(&exact.to_le_bytes());
                }
                let e = &mut img[b_off + pos..b_off + pos + need];
                e[0..4].copy_from_slice(&ino.to_le_bytes());
                e[4..6].copy_from_slice(&rec_len.to_le_bytes());
                e[6] = nlen as u8;
                e[7] = *ftype;
                e[8..8 + nlen].copy_from_slice(name.as_bytes());
                prev_live_pos = Some(pos);
                pos += need;
            }
        }
    };

    // Create 16 subdirectories under root (ino 2), inodes 12..28
    let num_dirs = 16usize;
    let mut root_entries = vec![
        (2u32, 2u8, ".".to_string(), false),
        (2u32, 2u8, "..".to_string(), false),
    ];
    let mut dir_inodes = Vec::new();
    for d in 0..num_dirs {
        let ino = (12 + d) as u32;
        dir_inodes.push(ino);
        root_entries.push((ino, 2, format!("dir_{d:02}"), false));
    }
    let root_blk = alloc_blk(0, true);
    write_dir_blocks(&mut img, &[root_blk], &root_entries);
    write_inode(
        &mut img,
        2,
        0x41ED,
        BS as u64,
        2 + num_dirs as u16,
        0,
        Some(root_blk as u64),
        1,
    );

    let mut dir_entries: Vec<Vec<(u32, u8, String, bool)>> = (0..num_dirs)
        .map(|d| {
            vec![
                (dir_inodes[d], 2u8, ".".to_string(), false),
                (2u32, 2u8, "..".to_string(), false),
            ]
        })
        .collect();

    let mut live_hashes = HashMap::new();
    let mut deleted_hashes = HashMap::new();

    // Spread file inodes across ALL 8 groups so directory traversal hits scattered inode tables!
    let mut next_ino_in_group: Vec<u32> = (0..GROUPS)
        .map(|g| {
            if g == 0 {
                (12 + num_dirs) as u32
            } else {
                (g * IPG + 1) as u32
            }
        })
        .collect();

    let total_files = num_live + num_deleted;
    for i in 0..total_files {
        let g = i % GROUPS;
        let ino = next_ino_in_group[g];
        next_ino_in_group[g] += 1;
        let d = i % num_dirs;
        let is_del = i >= num_live;
        let name = if is_del {
            format!("del_{i:05}.bin")
        } else {
            format!("live_{i:05}.bin")
        };
        let blk = alloc_blk(g, !is_del);
        let content_len = if i < 40 || is_del { 2048 } else { 512 };
        let data = det_bytes(0xE400 + i as u64, content_len);
        img[blk * BS..blk * BS + data.len()].copy_from_slice(&data);
        if is_del {
            write_inode(
                &mut img,
                ino,
                0x81A4,
                data.len() as u64,
                0,
                1_700_000_500,
                Some(blk as u64),
                1,
            );
            deleted_hashes.insert(format!("/dir_{d:02}/{name}"), sha256_hex(&data));
        } else {
            write_inode(
                &mut img,
                ino,
                0x81A4,
                data.len() as u64,
                1,
                0,
                Some(blk as u64),
                1,
            );
            if i < 40 {
                live_hashes.insert(format!("/dir_{d:02}/{name}"), sha256_hex(&data));
            }
        }
        dir_entries[d].push((ino, 1, name, is_del));
    }

    // Write each subdir's blocks (contiguous run per dir)
    for d in 0..num_dirs {
        let need_blocks = (dir_entries[d].len() * 32).div_ceil(BS).max(1);
        let mut blks = Vec::with_capacity(need_blocks);
        for _ in 0..need_blocks {
            blks.push(alloc_blk(d % GROUPS, true));
        }
        // Make sure dir blocks are contiguous by allocating from one group's cursor
        write_dir_blocks(&mut img, &blks, &dir_entries[d]);
        write_inode(
            &mut img,
            dir_inodes[d],
            0x41ED,
            (blks.len() * BS) as u64,
            2,
            0,
            Some(blks[0] as u64),
            blks.len() as u16,
        );
    }

    // Write block bitmaps
    for g in 0..GROUPS {
        let bm_off = g_bmap[g] * BS;
        for b_in_g in 0..BPG {
            if block_bitmap[g * BPG + b_in_g] {
                img[bm_off + b_in_g / 8] |= 1 << (b_in_g % 8);
            }
        }
    }

    // Write Group Descriptor Table at block 1 (32-byte descriptors)
    for g in 0..GROUPS {
        let off = BS + g * 32;
        img[off..off + 4].copy_from_slice(&(g_bmap[g] as u32).to_le_bytes());
        img[off + 4..off + 8].copy_from_slice(&(g_imap[g] as u32).to_le_bytes());
        img[off + 8..off + 12].copy_from_slice(&(g_itab[g] as u32).to_le_bytes());
    }

    // Write Superblock at offset 1024
    let sb = &mut img[1024..2048];
    sb[0x00..0x04].copy_from_slice(&(TOTAL_INODES as u32).to_le_bytes());
    sb[0x04..0x08].copy_from_slice(&(TOTAL_BLOCKS as u32).to_le_bytes());
    sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // first_data_block = 0 (4 KiB)
    sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_block_size = 2 -> 4096
    sb[0x20..0x24].copy_from_slice(&(BPG as u32).to_le_bytes());
    sb[0x24..0x28].copy_from_slice(&(BPG as u32).to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&(IPG as u32).to_le_bytes());
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
    sb[0x3A..0x3C].copy_from_slice(&1u16.to_le_bytes()); // clean
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // rev_level = 1 (DYNAMIC_REV)
    sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes()); // first_ino
    sb[0x58..0x5A].copy_from_slice(&(INODE_SIZE as u16).to_le_bytes());
    sb[0x60..0x64].copy_from_slice(&(0x0002u32 | 0x0040u32).to_le_bytes()); // FILETYPE | EXTENTS
    sb[0x68..0x78].copy_from_slice(b"BringItBackExt4!");
    sb[0x78..0x82].copy_from_slice(b"EXT4STRESS");

    Ext4Fixture {
        image: img,
        live_hashes,
        deleted_hashes,
    }
}

// ============================================================================
// 5. LUKS2 + E01 + VMDK Builders for Stacked Storage Stress
// ============================================================================

fn aes256_xts_encrypt_sector(key: &[u8], sector: u64, buf: &mut [u8]) {
    let k1 = Aes256::new_from_slice(&key[..32]).unwrap();
    let k2 = Aes256::new_from_slice(&key[32..64]).unwrap();
    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&sector.to_le_bytes());
    k2.encrypt_block((&mut tweak).into());
    for blk in buf.as_chunks_mut::<16>().0 {
        let mut x = [0u8; 16];
        for i in 0..16 {
            x[i] = blk[i] ^ tweak[i];
        }
        k1.encrypt_block((&mut x).into());
        for i in 0..16 {
            blk[i] = x[i] ^ tweak[i];
        }
        // GF(2^128) multiply by alpha (x)
        let mut carry = 0u8;
        for b in &mut tweak {
            let next = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            tweak[0] ^= 0x87;
        }
    }
}

fn af_diffuse_sha256(buf: &mut [u8]) {
    let blocks = buf.len().div_ceil(32);
    for i in 0..blocks {
        let s = i * 32;
        let e = (s + 32).min(buf.len());
        let mut h = Sha256::new();
        h.update((i as u32).to_be_bytes());
        h.update(&buf[s..e]);
        let d = h.finalize();
        buf[s..e].copy_from_slice(&d[..e - s]);
    }
}

fn build_luks2_container(pass: &str, plain: &[u8]) -> Vec<u8> {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let mk = det_bytes(0x1010, 64);
    let stripes = 1000usize;
    let area_off = 32_768usize;
    let area_size = (64 * stripes).div_ceil(4096) * 4096;
    let seg_off = 1 << 20;
    let salt = det_bytes(0x2020, 32);
    let mut dk = [0u8; 64];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(pass.as_bytes(), &salt, 1000, &mut dk).unwrap();

    let dsalt = det_bytes(0x3030, 32);
    let mut digest = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(&mk, &dsalt, 1000, &mut digest).unwrap();

    let sector_size = 4096usize;
    let json = format!(
        r#"{{"keyslots":{{"0":{{"type":"luks2","key_size":64,"af":{{"type":"luks1","stripes":{stripes},"hash":"sha256"}},"area":{{"type":"raw","offset":"{area_off}","size":"{area_size}","encryption":"aes-xts-plain64","key_size":64}},"kdf":{{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"{}"}}}}}},"tokens":{{}},"segments":{{"0":{{"type":"crypt","offset":"{seg_off}","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":{sector_size}}}}},"digests":{{"0":{{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":1000,"salt":"{}","digest":"{}"}}}},"config":{{"json_size":"12288","keyslots_size":"{}"}}}}"#,
        b64(&salt),
        b64(&dsalt),
        b64(&digest),
        seg_off - area_off
    );

    let mut d = vec![0u8; seg_off + plain.len()];
    for (off, magic) in [(0usize, *b"LUKS\xBA\xBE"), (16_384, *b"SKUL\xBA\xBE")] {
        let mut h = vec![0u8; 16_384];
        h[..6].copy_from_slice(&magic);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&16_384u64.to_be_bytes());
        h[16..24].copy_from_slice(&1u64.to_be_bytes());
        h[24..34].copy_from_slice(b"STACKLUKS2");
        h[72..78].copy_from_slice(b"sha256");
        h[104..168].copy_from_slice(&det_bytes(0x4040 + off as u64, 64));
        h[168..204].copy_from_slice(b"11111111-2222-3333-4444-555555555555");
        h[256..264].copy_from_slice(&(off as u64).to_be_bytes());
        h[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
        let sum = Sha256::digest(&h);
        h[448..480].copy_from_slice(&sum);
        d[off..off + 16_384].copy_from_slice(&h);
    }

    // AF split master key
    let mut af = vec![0u8; 64 * stripes];
    let mut acc = vec![0u8; 64];
    for s in 0..stripes - 1 {
        let r = det_bytes(0x5050 + s as u64, 64);
        af[s * 64..(s + 1) * 64].copy_from_slice(&r);
        for i in 0..64 {
            acc[i] ^= r[i];
        }
        af_diffuse_sha256(&mut acc);
    }
    for i in 0..64 {
        af[(stripes - 1) * 64 + i] = acc[i] ^ mk[i];
    }
    af.resize(af.len().div_ceil(512) * 512, 0);
    for (i, sec) in af.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes256_xts_encrypt_sector(&dk, i as u64, sec);
    }
    d[area_off..area_off + af.len()].copy_from_slice(&af);

    d[seg_off..].copy_from_slice(plain);
    let iv_step = (sector_size / 512) as u64;
    for (i, sec) in d[seg_off..].chunks_exact_mut(sector_size).enumerate() {
        aes256_xts_encrypt_sector(&mk, i as u64 * iv_step, sec);
    }
    d
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn build_e01_image(data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % 512, 0);
    let spc = 64u32; // 32 KiB chunks
    let chunk_len = (spc as usize) * 512;
    let chunks: Vec<&[u8]> = data.chunks(chunk_len).collect();

    let push_section = |out: &mut Vec<u8>, typ: &str, body: &[u8], last: bool| {
        let start = out.len() as u64;
        let size = 76 + body.len() as u64;
        let mut desc = vec![0u8; 76];
        desc[..typ.len()].copy_from_slice(typ.as_bytes());
        let next = if last { start } else { start + size };
        desc[16..24].copy_from_slice(&next.to_le_bytes());
        desc[24..32].copy_from_slice(&size.to_le_bytes());
        let csum = adler32(&desc[..72]);
        desc[72..76].copy_from_slice(&csum.to_le_bytes());
        out.extend_from_slice(&desc);
        out.extend_from_slice(body);
    };

    let mut volume = vec![0u8; 1052];
    volume[0] = 0x01;
    volume[4..8].copy_from_slice(&(chunks.len() as u32).to_le_bytes());
    volume[8..12].copy_from_slice(&spc.to_le_bytes());
    volume[12..16].copy_from_slice(&512u32.to_le_bytes());
    volume[16..24].copy_from_slice(&((data.len() / 512) as u64).to_le_bytes());
    let vcsum = adler32(&volume[..1048]);
    volume[1048..1052].copy_from_slice(&vcsum.to_le_bytes());

    let mut seg = b"EVF\x09\x0d\x0a\xff\x00".to_vec();
    seg.push(1);
    seg.extend_from_slice(&1u16.to_le_bytes());
    seg.extend_from_slice(&[0, 0]);
    push_section(&mut seg, "volume", &volume, false);

    let sectors_at = seg.len() as u64;
    let mut stored = Vec::new();
    let mut entries = Vec::new();
    for c in &chunks {
        let at = sectors_at + 76 + stored.len() as u64;
        let z = miniz_oxide::deflate::compress_to_vec_zlib(c, 1);
        if z.len() < c.len() {
            entries.push((at as u32) | 0x8000_0000);
            stored.extend_from_slice(&z);
        } else {
            entries.push(at as u32);
            stored.extend_from_slice(c);
            stored.extend_from_slice(&adler32(c).to_le_bytes());
        }
    }
    push_section(&mut seg, "sectors", &stored, false);
    let mut table = vec![0u8; 24];
    table[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    let tcsum = adler32(&table[..20]);
    table[20..24].copy_from_slice(&tcsum.to_le_bytes());
    let mut raw_entries = Vec::with_capacity(entries.len() * 4);
    for e in &entries {
        raw_entries.extend_from_slice(&e.to_le_bytes());
    }
    table.extend_from_slice(&raw_entries);
    table.extend_from_slice(&adler32(&raw_entries).to_le_bytes());
    push_section(&mut seg, "table", &table, false);
    push_section(&mut seg, "done", &[], true);
    seg
}

fn build_vmdk_sparse_image(data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % 65_536, 0);
    let grain_sectors = 128u64; // 64 KiB grains
    let gtes_per_gt = 512u32;
    let capacity_sectors = (data.len() / 512) as u64;
    let num_grains = data.len() / 65_536;
    let num_gts = num_grains.div_ceil(gtes_per_gt as usize);

    let gd_sector = 1u64;
    let gd_sectors = (num_gts * 4).div_ceil(512) as u64;
    let gt_start_sector = gd_sector + gd_sectors;
    let gt_sectors_each = ((gtes_per_gt as usize) * 4 / 512) as u64;
    let data_start_sector = gt_start_sector + (num_gts as u64) * gt_sectors_each;

    let mut img = vec![0u8; (data_start_sector as usize) * 512];
    // Header at sector 0
    img[0..4].copy_from_slice(b"KDMV");
    img[4..8].copy_from_slice(&1u32.to_le_bytes());
    img[8..12].copy_from_slice(&3u32.to_le_bytes());
    img[12..20].copy_from_slice(&capacity_sectors.to_le_bytes());
    img[20..28].copy_from_slice(&grain_sectors.to_le_bytes());
    img[44..48].copy_from_slice(&gtes_per_gt.to_le_bytes());
    img[56..64].copy_from_slice(&gd_sector.to_le_bytes());

    for g in 0..num_gts {
        let gts = (gt_start_sector + (g as u64) * gt_sectors_each) as u32;
        let off = (gd_sector as usize) * 512 + g * 4;
        img[off..off + 4].copy_from_slice(&gts.to_le_bytes());
    }

    for i in 0..num_grains {
        let grain = &data[i * 65_536..(i + 1) * 65_536];
        if grain.iter().all(|&b| b == 0) {
            continue;
        }
        let sector = (img.len() / 512) as u32;
        img.extend_from_slice(grain);
        let gt_idx = i / (gtes_per_gt as usize);
        let gte_idx = i % (gtes_per_gt as usize);
        let gt_off = (gt_start_sector as usize + gt_idx * gt_sectors_each as usize) * 512;
        img[gt_off + gte_idx * 4..gt_off + gte_idx * 4 + 4].copy_from_slice(&sector.to_le_bytes());
    }
    img
}

// ============================================================================
// TEST 1: APFS 15,000+ Small Fragmented Files + 32 CoW Checkpoints + Snapshots
// ============================================================================

#[test]
fn stress_apfs_many_small_fragmented() {
    println!("\n=== STRESS 1: APFS Many Small Fragmented (15,000 files, 32 CoW checkpoints, snapshot, carved) ===");
    let t_build = Instant::now();
    let fix = build_apfs_many_small_fragmented();
    let img_len = fix.image.len() as u64;
    println!(
        "  built {:.1} MiB APFS image in {:.1}ms (sampled_live={}, snap_del={}, cow_del>={}, carved={})",
        img_len as f64 / (1024.0 * 1024.0),
        t_build.elapsed().as_secs_f64() * 1000.0,
        fix.live_hashes.len(),
        fix.snap_deleted_hashes.len(),
        fix.cow_deleted_min,
        fix.carved_payloads.len(),
    );

    let img_arc: Arc<[u8]> = Arc::from(fix.image);

    for mode in [
        EngineScanMode::FastOnly,
        EngineScanMode::DeepMetadata,
        EngineScanMode::FullWithCarve,
    ] {
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(Arc::clone(&img_arc), 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let source = Source::from_device("apfs-small-hdd", sim.clone()).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        let cfg = ScanConfig {
            target: TargetChoice::WholeDevice,
            mode,
            skip_live_extents: true,
            ..ScanConfig::default()
        };
        sim.reset();
        let t0 = Instant::now();
        let summary = Scanner::with_default_drivers()
            .run(&source, &cfg, &mut session, &mut |_| {})
            .unwrap();
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let m = sim.metrics();
        print_metric_row(
            &format!("APFS-15k {}", mode.short_name()),
            sim.profile().name,
            wall_ms,
            img_len,
            m,
            &format!(
                "entries={} del={} carved={}",
                summary.entries_found, summary.deleted_found, summary.carved_found
            ),
        );
        assert_eq!(summary.status, ScanStatus::Completed);
        assert!(summary.entries_found >= 15_000, "expected >=15,000 entries");

        if mode == EngineScanMode::DeepMetadata {
            assert!(
                summary.deleted_found
                    >= (fix.cow_deleted_min + fix.snap_deleted_hashes.len()) as u64,
                "expected >={} deleted, got {}",
                fix.cow_deleted_min + fix.snap_deleted_hashes.len(),
                summary.deleted_found
            );
            // Bounded CoW checkpoint seeks (must NOT re-walk untouched catalog leaves 32x!)
            assert!(
                m.seeks < 2500,
                "APFS DeepMetadata CoW checkpoint seek storm: {} seeks",
                m.seeks
            );
        }

        if mode == EngineScanMode::FullWithCarve {
            // Hard SLO: zero seek storm during carving — simulated HDD throughput must stay high!
            let eff = m.effective_mb_s(img_len);
            assert!(
                eff >= 4.0,
                "APFS FullWithCarve HDD effective throughput collapsed to {eff:.2} MiB/s (seeks={})",
                m.seeks
            );
            assert!(
                m.seeks < 2600,
                "APFS FullWithCarve fragmented seek storm: {} seeks",
                m.seeks
            );

            // Verify exact SHA-256 recovery of sampled live, snapshot-deleted, and carved files!
            let tmp = tempfile::tempdir().unwrap();
            let out_dir = tmp.path().join("recovered");
            let reg = default_registry();
            let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
            let mut all_rows = Vec::new();
            let mut after = 0i64;
            loop {
                let page = ctx.session().entries_after(after, 8000).unwrap();
                if page.is_empty() {
                    break;
                }
                after = page.last().unwrap().0.id;
                all_rows.extend(page);
            }

            let mut export_ids = Vec::new();
            let mut expected_by_id: HashMap<i64, (String, String)> = HashMap::new();
            let mut found_carved_offsets = HashSet::new();

            for (se, _carved) in &all_rows {
                if let Some(h) = fix.live_hashes.get(&se.path) {
                    export_ids.push(se.id);
                    expected_by_id.insert(se.id, (se.path.clone(), h.clone()));
                } else if se.deleted {
                    if let Some(h) = fix.snap_deleted_hashes.get(&se.path) {
                        export_ids.push(se.id);
                        expected_by_id.insert(se.id, (se.path.clone(), h.clone()));
                    }
                }
                if let Some(ci) = &se.carved {
                    for (ext, off, h) in &fix.carved_payloads {
                        if ci.offset == *off {
                            found_carved_offsets.insert(*off);
                            export_ids.push(se.id);
                            expected_by_id
                                .insert(se.id, (format!("carved_{ext}@{off}"), h.clone()));
                        }
                    }
                }
            }
            assert_eq!(
                found_carved_offsets.len(),
                fix.carved_payloads.len(),
                "missing carved free-space payloads: found {}/{}",
                found_carved_offsets.len(),
                fix.carved_payloads.len()
            );

            let opts = ExportOptions {
                write_manifest: true,
                allow_same_device: true,
                preserve_paths: true,
                ..ExportOptions::default()
            };
            let report = export_entries(&ctx, &export_ids, &out_dir, &opts, &mut |_| {}).unwrap();
            assert_eq!(report.errors.len(), 0, "export errors: {:?}", report.errors);
            let mut matched = 0usize;
            for rf in &report.files {
                if let Some((label, exp_sha)) = expected_by_id.get(&rf.entry_id) {
                    assert_eq!(
                        &rf.sha256, exp_sha,
                        "SHA-256 mismatch for recovered {label}"
                    );
                    matched += 1;
                }
            }
            assert_eq!(
                matched,
                fix.live_hashes.len() + fix.snap_deleted_hashes.len() + fix.carved_payloads.len(),
                "expected every live, snapshot-deleted, and carved file to match SHA-256"
            );
        }
    }

    // Also run FullWithCarve over real Unix-socket Helper IPC wrapping SimulatedDriveDevice!
    #[cfg(unix)]
    {
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(Arc::clone(&img_arc), 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        with_unix_helper(Arc::clone(&sim), |helper_dev| {
            let source = Source::from_device("apfs-small-helper", helper_dev).unwrap();
            let mut session = ScanSession::in_memory().unwrap();
            let cfg = ScanConfig {
                target: TargetChoice::WholeDevice,
                mode: EngineScanMode::FullWithCarve,
                skip_live_extents: true,
                ..ScanConfig::default()
            };
            sim.reset();
            let t0 = Instant::now();
            let summary = Scanner::with_default_drivers()
                .run(&source, &cfg, &mut session, &mut |_| {})
                .unwrap();
            let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let m = sim.metrics();
            print_metric_row(
                "APFS-15k full (Helper IPC)",
                "UnixIPC+32MiBCache",
                wall_ms,
                img_len,
                m,
                &format!(
                    "entries={} del={} carved={}",
                    summary.entries_found, summary.deleted_found, summary.carved_found
                ),
            );
            assert_eq!(summary.status, ScanStatus::Completed);
            assert!(summary.entries_found >= 15_000);
            assert!(
                m.seeks < 2600,
                "APFS Helper IPC seek storm: {} seeks",
                m.seeks
            );
        });
    }
}

// ============================================================================
// TEST 2: APFS Mixed Media (4 KiB–16 MiB Live) + FileVault Encrypted Variant
// ============================================================================

#[test]
fn stress_apfs_mixed_media_and_filevault() {
    println!("\n=== STRESS 2: APFS Mixed Media (4 KiB–16 MiB) + FileVault Encrypted ===");
    let bs = 4096usize;

    // 2A: Plaintext mixed media (16 MiB + 8 MiB + 4 MiB live media + 200 small 4 KiB docs + carved)
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_size: bs as u32,
        block_count: 16_384, // 64 MiB container
        desc_blocks: 16,
        data_blocks: 16,
        ..Default::default()
    });
    let mut vol = VolumeBuilder::new(&mut cb, "MixedMedia", false);
    vol.mkdir("/docs");
    vol.mkdir("/video");
    let mut expected_hashes: HashMap<String, String> = HashMap::new();

    for i in 0..200usize {
        let d = det_bytes(0x7000 + i as u64, 4096);
        let p = format!("/docs/doc_{i:03}.txt");
        vol.add_file(&mut cb, &p, &d, Layout::Contiguous);
        if i < 10 {
            expected_hashes.insert(format!("/MixedMedia{p}"), sha256_hex(&d));
        }
    }
    for (name, sz_mb) in [
        ("clip_16m.mov", 16usize),
        ("clip_8m.mov", 8),
        ("clip_4m.mov", 4),
    ] {
        let d = det_bytes(0x8000 + sz_mb as u64, sz_mb << 20);
        let p = format!("/video/{name}");
        vol.add_file(&mut cb, &p, &d, Layout::Contiguous);
        expected_hashes.insert(format!("/MixedMedia{p}"), sha256_hex(&d));
    }
    cb.commit(&mut [&mut vol]);
    let mut img = cb.bytes().to_vec();
    let img_len = img.len() as u64;
    // Plant 5 valid carved payloads in free space
    let free_off = 52 << 20;
    let carved_specs: Vec<(&str, Vec<u8>)> = vec![
        ("jpg", valid_jpeg(77, 4096)),
        ("png", valid_png(88, 2048)),
        ("pdf", valid_pdf("mixed-carve", 1024)),
        ("zip", valid_zip("hello.bin", &det_bytes(0x9999, 2048))),
        ("mp4", valid_mp4(0xAAAA, 8192)),
    ];
    let mut carved_offs = Vec::new();
    for (i, (ext, data)) in carved_specs.iter().enumerate() {
        let off = free_off + i * 65_536;
        img[off..off + data.len()].copy_from_slice(data);
        carved_offs.push((*ext, off as u64, sha256_hex(data)));
    }

    let sim = Arc::new(SimulatedDriveDevice::new(
        MemoryBlockDevice::with_block_size(img, 4096),
        DriveProfile::hdd_7200_usb3(),
    ));
    let source = Source::from_device("apfs-mixed", sim.clone()).unwrap();
    let mut session = ScanSession::in_memory().unwrap();
    let cfg = ScanConfig {
        target: TargetChoice::WholeDevice,
        mode: EngineScanMode::FullWithCarve,
        skip_live_extents: true,
        ..ScanConfig::default()
    };
    sim.reset();
    let t0 = Instant::now();
    let summary = Scanner::with_default_drivers()
        .run(&source, &cfg, &mut session, &mut |_| {})
        .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let m = sim.metrics();
    print_metric_row(
        "APFS mixed-media full (skip live)",
        sim.profile().name,
        wall_ms,
        img_len,
        m,
        &format!(
            "entries={} carved={} read_amp={:.2}x",
            summary.entries_found,
            summary.carved_found,
            m.read_amp(img_len)
        ),
    );
    assert_eq!(summary.status, ScanStatus::Completed);
    // With 28 MiB of large live media skipped at I/O layer, bytes_read must be well below 64 MiB!
    assert!(
        m.bytes_read < 48 << 20,
        "expected skip_live_extents to skip 28 MiB of large live media, but read {:.1} MiB",
        m.bytes_read as f64 / (1024.0 * 1024.0)
    );
    assert!(
        m.seeks < 150,
        "too many seeks on mixed media APFS: {}",
        m.seeks
    );
    // Confirm all 5 carved files found!
    let carved_rows = session_carved_ranges(&session);
    for (ext, off, _) in &carved_offs {
        assert!(
            carved_rows.iter().any(|(_, o, _)| o == off),
            "missed carved {ext} at {off}"
        );
    }

    // 2B: FileVault Encrypted APFS Container (live + checkpoint-deleted + snapshot-deleted)
    let pass = "bringitback-stress-pw";
    let mut ecb = ContainerBuilder::new(BuilderOptions {
        block_size: bs as u32,
        block_count: 8192, // 32 MiB
        desc_blocks: 20,
        data_blocks: 20,
        ..Default::default()
    });
    let mut evol = VolumeBuilder::new(&mut ecb, "VaultVol", false);
    evol.encrypt(pass, None);
    evol.keep_omap_history = true;
    evol.mkdir("/secrets");
    let live_secret = det_bytes(0xF101, 256 << 10);
    let cp_secret = det_bytes(0xF102, 64 << 10);
    let snap_secret = det_bytes(0xF103, 64 << 10);
    evol.add_file(
        &mut ecb,
        "/secrets/live.bin",
        &live_secret,
        Layout::Contiguous,
    );
    evol.add_file(
        &mut ecb,
        "/secrets/cp_del.bin",
        &cp_secret,
        Layout::Contiguous,
    );
    evol.add_file(
        &mut ecb,
        "/secrets/snap_del.bin",
        &snap_secret,
        Layout::Contiguous,
    );
    ecb.commit(&mut [&mut evol]);
    evol.snapshot(&mut ecb, "vault_snap");
    evol.remove(&mut ecb, "/secrets/cp_del.bin");
    evol.remove(&mut ecb, "/secrets/snap_del.bin");
    ecb.commit(&mut [&mut evol]);

    let fv_img = ecb.bytes().to_vec();
    let fv_len = fv_img.len() as u64;
    let fv_sim = Arc::new(SimulatedDriveDevice::new(
        MemoryBlockDevice::with_block_size(fv_img, 4096),
        DriveProfile::hdd_7200_usb3(),
    ));
    let fv_source = Source::from_device("apfs-filevault", fv_sim.clone()).unwrap();
    let mut fv_session = ScanSession::in_memory().unwrap();
    let fv_creds = UnlockCredentials {
        password: Some(pass.into()),
        recovery_key: None,
    };
    let fv_cfg = ScanConfig {
        target: TargetChoice::WholeDevice,
        mode: EngineScanMode::FullWithCarve,
        credentials: Some(fv_creds.clone()),
        skip_live_extents: true,
        ..ScanConfig::default()
    };
    fv_sim.reset();
    let t0 = Instant::now();
    let fv_sum = Scanner::with_default_drivers()
        .run(&fv_source, &fv_cfg, &mut fv_session, &mut |_| {})
        .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let m = fv_sim.metrics();
    print_metric_row(
        "APFS FileVault full",
        fv_sim.profile().name,
        wall_ms,
        fv_len,
        m,
        &format!(
            "entries={} del={}",
            fv_sum.entries_found, fv_sum.deleted_found
        ),
    );
    assert_eq!(fv_sum.status, ScanStatus::Completed);
    // Verify decrypted SHA-256 of live, checkpoint-deleted, and snapshot-deleted files!
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("fv_out");
    let reg = default_registry();
    let ctx = RecoveryContext::with_source(&reg, fv_session, fv_source, Some(&fv_creds)).unwrap();
    let rows = ctx.session().entries_after(0, 1000).unwrap();
    let want: HashMap<&str, String> = HashMap::from([
        ("/VaultVol/secrets/live.bin", sha256_hex(&live_secret)),
        ("/VaultVol/secrets/cp_del.bin", sha256_hex(&cp_secret)),
        ("/VaultVol/secrets/snap_del.bin", sha256_hex(&snap_secret)),
    ]);
    let ids: Vec<i64> = rows
        .iter()
        .filter(|(e, _)| want.contains_key(e.path.as_str()))
        .map(|(e, _)| e.id)
        .collect();
    assert!(
        ids.len() >= 3,
        "expected live + cp_del + snap_del in FileVault scan"
    );
    let rep = export_entries(
        &ctx,
        &ids,
        &out_dir,
        &ExportOptions {
            write_manifest: true,
            allow_same_device: true,
            ..ExportOptions::default()
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(
        rep.errors.len(),
        0,
        "FileVault export errors: {:?}",
        rep.errors
    );
    for (p, exp) in &want {
        assert!(
            rep.files
                .iter()
                .any(|f| f.original_path == *p && &f.sha256 == exp),
            "FileVault SHA-256 mismatch or missing for {p}"
        );
    }
}

// ============================================================================
// TEST 3: Cross-Filesystem Scale & Fragmentation Permutations (All Pure Rust!)
// ============================================================================

#[test]
fn stress_cross_fs_hdd_physics() {
    println!(
        "\n=== STRESS 3: Cross-Filesystem HDD Physics & Seek-Storm Audit (7200 RPM USB-3 HDD) ==="
    );
    let mut slo_failures: Vec<String> = Vec::new();
    let mut check_slo = |cond: bool, msg: String| {
        if !cond {
            println!("  [SLO FAIL] {msg}");
            slo_failures.push(msg);
        }
    };

    // ---- 3A: NTFS (4,000 live+deleted files, fragmented MFT, metadata vs quick-format carve) ----
    {
        let total_clusters = 8192u64; // 32 MiB
                                      // Fragmented MFT in 2 runs: 600 clusters at LCN 100 (2400 recs), 600 clusters at LCN 1200 (2400 recs)
        let mut vol =
            ntfs_gen::Volume::new(total_clusters, vec![(0, 100, 2400), (2400, 1200, 2400)]);
        let mft_size = vol.mft_records() * ntfs_gen::RS as u64;
        let mft_runs = vol.mft_runs();
        vol.put(
            ntfs_gen::Rec::new(0, 1, true, false)
                .si(ntfs_gen::T0)
                .name(ntfs_gen::fref(5, 1), "$MFT", 3, ntfs_gen::T0)
                .data_runs("", mft_runs, mft_size, 0),
        );
        let bm_bytes = total_clusters.div_ceil(8);
        vol.mark(10, 1, true);
        vol.put(
            ntfs_gen::Rec::new(6, 1, true, false)
                .si(ntfs_gen::T0)
                .name(ntfs_gen::fref(5, 1), "$Bitmap", 3, ntfs_gen::T0)
                .data_runs("", vec![ntfs_gen::run(0, 1, Some(10))], bm_bytes, 0),
        );
        // Root dir (record 5) + 10 subdirs (records 40..50)
        vol.put(ntfs_gen::Rec::new(5, 1, true, true).si(ntfs_gen::T0).name(
            ntfs_gen::fref(5, 1),
            ".",
            3,
            ntfs_gen::T0,
        ));
        for d in 0..10u64 {
            let rec_no = 40 + d;
            vol.put(
                ntfs_gen::Rec::new(rec_no, 1, true, true)
                    .si(ntfs_gen::T0)
                    .name(
                        ntfs_gen::fref(5, 1),
                        &format!("ntfs_dir_{d:02}"),
                        3,
                        ntfs_gen::T0,
                    ),
            );
        }
        let mut next_lcn = 2000u64;
        let mut expected_del: HashMap<String, String> = HashMap::new();
        for i in 0..4000u64 {
            let rec_no = 60 + i;
            let parent = ntfs_gen::fref(40 + (i % 10), 1);
            let deleted = i % 5 == 0;
            let name = format!("f_{i:05}.bin");
            if i < 200 {
                let data = det_bytes(0x1100 + i, 4096);
                let lcn = next_lcn;
                next_lcn += 1;
                vol.write(lcn, &data);
                vol.mark(lcn, 1, !deleted);
                vol.put(
                    ntfs_gen::Rec::new(rec_no, 1, !deleted, false)
                        .si(ntfs_gen::T0)
                        .name(parent, &name, 3, ntfs_gen::T0)
                        .data_runs(
                            "",
                            vec![ntfs_gen::run(0, 1, Some(lcn))],
                            data.len() as u64,
                            0,
                        ),
                );
                if deleted && i < 25 {
                    expected_del
                        .insert(format!("/ntfs_dir_{:02}/{name}", i % 10), sha256_hex(&data));
                }
            } else {
                let small = det_bytes(0x1200 + i, 128);
                vol.put(
                    ntfs_gen::Rec::new(rec_no, 1, !deleted, false)
                        .si(ntfs_gen::T0)
                        .name(parent, &name, 3, ntfs_gen::T0)
                        .resident_data("", &small),
                );
            }
        }
        let mut img = vol.finish(10);
        // Plant carved JPEG in free space
        let jpg = valid_jpeg(5, 4096);
        let carve_off = 28 << 20;
        img[carve_off..carve_off + jpg.len()].copy_from_slice(&jpg);
        let img_len = img.len() as u64;

        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img.clone(), 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let fs = NtfsDriver::new().open(sim.clone()).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        })
        .unwrap();
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let m = sim.metrics();
        print_metric_row(
            "NTFS 4k files fast",
            sim.profile().name,
            wall_ms,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(entries.len() >= 4000);
        assert!(
            m.seeks < 50,
            "NTFS fragmented MFT seek storm: {} seeks",
            m.seeks
        );
        for (p, exp) in &expected_del {
            let e = entries.iter().find(|e| e.path == *p && e.deleted).unwrap();
            let mut buf = vec![0u8; e.size as usize];
            fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&sha256_hex(&buf), exp, "NTFS SHA-256 mismatch for {p}");
        }

        // Quick-format raw carving permutation (wipe first 64 KiB boot/MFT header)
        let mut qf = img;
        qf[..65_536].fill(0);
        let qf_sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(qf, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let src = Source::from_device("ntfs-qf", qf_sim.clone()).unwrap();
        let mut sess = ScanSession::in_memory().unwrap();
        qf_sim.reset();
        let t0 = Instant::now();
        let sum = Scanner::with_default_drivers()
            .run(
                &src,
                &ScanConfig {
                    target: TargetChoice::WholeDevice,
                    mode: EngineScanMode::CarveOnly,
                    ..ScanConfig::default()
                },
                &mut sess,
                &mut |_| {},
            )
            .unwrap();
        let m = qf_sim.metrics();
        print_metric_row(
            "NTFS quick-format carve",
            qf_sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("carved={}", sum.carved_found),
        );
        assert!(session_carved_ranges(&sess)
            .iter()
            .any(|(_, o, _)| *o == carve_off as u64));
        check_slo(
            m.seeks < 20,
            format!("quick-format carve seek storm: {} seeks", m.seeks),
        );
    }

    // ---- 3B: FAT32 (3,000 files across 30 dirs + fragmented chains + deleted files) ----
    {
        let mut b = fat_gen::FatImage::new(fat_gen::FatParams {
            fat_type: fat_gen::FatType::Fat32,
            total_sectors: 70_000,  // ~35 MiB, ~68,000 clusters (valid FAT32)
            sectors_per_cluster: 1, // 512 B clusters -> multi-cluster chains!
            reserved: 32,
            num_fats: 2,
            root_entries: 0,
            media: 0xF8,
            label: "FAT32STRESS",
            serial: 0x3232_1111,
        });
        let mut dirs = Vec::new();
        for d in 0..30 {
            dirs.push(b.mkdir(fat_gen::ROOT, &format!("Folder_{d:02}")));
        }
        let mut del_checks = Vec::new();
        let mut to_delete = Vec::new();
        let payload = det_bytes(0xF32, 4096);
        for i in 0..3000usize {
            let d = dirs[i % dirs.len()].dir();
            let name = format!("file_{i:04}.dat");
            if i < 20 {
                let unique = det_bytes(0xF320 + i as u64, 4096);
                let h = b.add_file(d, &name, &unique);
                to_delete.push(h);
                del_checks.push((
                    format!("/Folder_{:02}/{name}", i % dirs.len()),
                    sha256_hex(&unique),
                ));
            } else {
                b.add_file(d, &name, &payload);
            }
        }
        for h in to_delete {
            b.delete(&h);
        }
        let img = b.finish();
        let img_len = img.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = FatDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "FAT32 3k files fast",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(entries.len() >= 3000);
        check_slo(
            m.seeks < 200,
            format!("FAT32 seek storm: {} seeks", m.seeks),
        );
        for (p, exp) in &del_checks {
            let e = entries
                .iter()
                .find(|e| e.path.ends_with(&p[2..]) && e.deleted)
                .unwrap();
            let mut buf = vec![0u8; e.size as usize];
            fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&sha256_hex(&buf), exp);
        }
    }

    // ---- 3C: exFAT (3,000 files across 20 dirs + deleted files) ----
    {
        let mut b = exfat_gen::ExFatImage::new(exfat_gen::ExFatParams {
            total_sectors: 72_000,
            spc_shift: 3, // 4 KiB clusters
            label: "EXFATSTRESS",
            serial: 0xEF00_1234,
        });
        let mut dirs = Vec::new();
        for d in 0..20 {
            dirs.push(b.mkdir(exfat_gen::ROOT, &format!("ExDir_{d:02}"), 4));
        }
        let payload = det_bytes(0xEFA, 4096);
        let mut del_checks = Vec::new();
        let mut to_delete = Vec::new();
        for i in 0..3000usize {
            let d = dirs[i % dirs.len()].dir();
            let name = format!("ex_{i:04}.dat");
            if i < 20 {
                let unique = det_bytes(0xEFA0 + i as u64, 4096);
                let h = b.add_file(d, &name, &unique);
                to_delete.push(h);
                del_checks.push((
                    format!("/ExDir_{:02}/{name}", i % dirs.len()),
                    sha256_hex(&unique),
                ));
            } else {
                b.add_file(d, &name, &payload);
            }
        }
        for h in to_delete {
            b.delete(&h);
        }
        let img = b.finish();
        let img_len = img.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = FatDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "exFAT 3k files fast",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(entries.len() >= 3000);
        check_slo(
            m.seeks < 200,
            format!("exFAT seek storm: {} seeks", m.seeks),
        );
        for (p, exp) in &del_checks {
            let e = entries.iter().find(|e| e.path == *p && e.deleted).unwrap();
            let mut buf = vec![0u8; e.size as usize];
            fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&sha256_hex(&buf), exp);
        }
    }

    // ---- 3D: ext4 (3,000 live + 200 deleted files across 8 block groups) ----
    {
        let fix = build_synthetic_ext4(3000, 200);
        let img_len = fix.image.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(fix.image, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = ExtDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "ext4 3.2k files (8 groups) fast",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(
            entries.len() >= 3200,
            "ext4 got only {} entries",
            entries.len()
        );
        // Verify SHA-256 of sampled live & deleted files
        for (p, exp) in fix.live_hashes.iter().take(10) {
            let e = entries.iter().find(|e| e.path == *p && !e.deleted).unwrap();
            let mut buf = vec![0u8; e.size as usize];
            fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&sha256_hex(&buf), exp);
        }
        for (p, exp) in fix.deleted_hashes.iter().take(10) {
            let e = entries.iter().find(|e| e.path == *p && e.deleted).unwrap();
            let mut buf = vec![0u8; e.size as usize];
            fs.read_entry_at(e, 0, &mut buf).unwrap();
            assert_eq!(&sha256_hex(&buf), exp);
        }
        // HARD SLO: ext4 must NOT issue 3,000 uncached random 256-byte inode reads!
        check_slo(
            m.read_calls < 300 && m.seeks < 250,
            format!(
                "ext4 inode-table read/seek storm detected: {} reads ({} small, {} seeks)!",
                m.read_calls, m.small_reads, m.seeks
            ),
        );
    }

    // ---- 3E: HFS+ (300 files across multi-leaf catalog B-tree + deleted slack) ----
    {
        let mut v = hfs_gen::Vol::new(8_192, "HfsStress");
        v.trace = hfs_gen::Trace::FreedNode;
        let mut dirs = Vec::new();
        for d in 0..10 {
            dirs.push(v.folder(2, &format!("hdir_{d:02}")));
        }
        let payload = det_bytes(0x4F5, 4096);
        let mut del_checks = Vec::new();
        let mut to_delete = Vec::new();
        for i in 0..300usize {
            let p = dirs[i % dirs.len()];
            let name = format!("hfile_{i:04}.dat");
            if i < 15 {
                let u = det_bytes(0x4F50 + i as u64, 4096);
                let cnid = v.file(p, &name, &u);
                to_delete.push(cnid);
                del_checks.push((
                    format!("/hdir_{:02}/{name}", i % dirs.len()),
                    sha256_hex(&u),
                ));
            } else {
                v.file(p, &name, &payload);
            }
        }
        for cnid in to_delete {
            v.delete(cnid);
        }
        let img = v.finish();
        let img_len = img.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = HfsPlusDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "HFS+ 300 files fast",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(entries.len() >= 290, "HFS+ entries={}", entries.len());
        // HARD SLO: HFS+ must NOT re-read every catalog leaf 4 times with uncoalesced small reads!
        check_slo(
            m.read_calls <= 35,
            format!(
                "HFS+ catalog B-tree read amplification storm: {} reads ({} seeks)!",
                m.read_calls, m.seeks
            ),
        );
        check_slo(
            m.seeks < 100,
            format!("HFS+ catalog B-tree seek storm: {} seeks!", m.seeks),
        );
    }

    // ---- 3F: Btrfs (2,000 files + backup generation CoW deleted files) ----
    {
        let mut img_b = btrfs_gen::Image::new(fs_btrfs::checksum::CsumType::Crc32c);
        let mut tree = btrfs_gen::Tree::new(10);
        let mut dirs = Vec::new();
        for d in 0..10 {
            dirs.push(tree.mkdir(256, &format!("bdir_{d:02}"), 10));
        }
        let payload = det_bytes(0xB7F, 4096);
        let mut del_ids = Vec::new();
        for i in 0..2000usize {
            let p = dirs[i % dirs.len()];
            let name = format!("bf_{i:04}.bin");
            let (ino, _) = img_b.add_file(
                &mut tree,
                p,
                &name,
                &payload,
                btrfs_gen::Layout::Extents(4096),
                10,
            );
            if i < 15 {
                del_ids.push(ino);
            }
        }
        img_b.commit(&[btrfs_gen::Subvol::top(&tree)]);
        for ino in del_ids {
            tree.remove(ino);
        }
        img_b.commit(&[btrfs_gen::Subvol::top(&tree)]);
        let img = img_b.finish();
        let img_len = img.len() as u64;

        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = BtrfsDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::DeepMetadata), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        let del_cnt = entries.iter().filter(|e| e.deleted).count();
        print_metric_row(
            "Btrfs 2k files deep",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={} del={del_cnt}", entries.len()),
        );
        assert!(entries.len() >= 2000);
        assert!(del_cnt >= 15, "expected >=15 CoW deleted files on Btrfs");
        check_slo(
            m.seeks < 300,
            format!("Btrfs seek storm: {} seeks", m.seeks),
        );
    }

    // ---- 3G: XFS (1,200 files across 4 AGs) ----
    {
        let mut xb = xfs_gen::Builder::new(xfs_gen::Ver::V5);
        let mut root_ents = Vec::new();
        let mut dir_inos = Vec::new();
        for d in 0..8usize {
            let dino = xb.alloc_inode((d % 4) as u32);
            dir_inos.push(dino);
            root_ents.push(xfs_gen::ent(&format!("xdir_{d:02}"), dino, 2u8));
        }
        let mut per_dir: Vec<Vec<xfs_gen::Ent>> = vec![Vec::new(); 8];
        let payload = det_bytes(0x8F5, 2048);
        for i in 0..1200usize {
            let ag = (i % 4) as u32;
            let (ino, _) = xb.file(ag, &payload, 1);
            per_dir[i % 8].push(xfs_gen::ent(&format!("xf_{i:04}.bin"), ino, 1));
        }
        for d in 0..8 {
            xb.dir_blocks(dir_inos[d], xb.rootino, (d % 4) as u32, &per_dir[d], 64);
        }
        xb.dir_blocks(xb.rootino, xb.rootino, 0, &root_ents, 64);
        let img = xb.finish();
        let img_len = img.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = XfsDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::FastOnly), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "XFS 1.2k files (4 AGs) fast",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={}", entries.len()),
        );
        assert!(entries.len() >= 1200);
        // HARD SLO: XFS must NOT issue 1,200 uncached random 512-byte inode reads!
        check_slo(
            m.seeks < 200,
            format!(
                "XFS inode seek storm detected: {} seeks ({} small reads)!",
                m.seeks, m.small_reads
            ),
        );
    }

    // ---- 3H: ZFS (multi-txg + snapshot pool on 7200 RPM HDD) ----
    {
        let zfix = zfs_gen::build(zfs_gen::Options::default());
        let img_len = zfix.image.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(zfix.image, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let cached: Arc<dyn BlockDevice> = Arc::new(bib_io::CachedBlockDevice::with_capacity(
            sim.clone(),
            bib_io::DEFAULT_CACHE_BYTES,
        ));
        let fs = ZfsDriver::new().open(cached).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let mut entries = Vec::new();
        fs.scan(&ScanOptions::new(FsScanMode::DeepMetadata), &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                entries.extend(batch);
            }
        })
        .unwrap();
        let m = sim.metrics();
        let del_cnt = entries.iter().filter(|e| e.deleted).count();
        print_metric_row(
            "ZFS multi-txg+snap deep",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={} del={del_cnt}", entries.len()),
        );
        assert!(del_cnt >= 3);
        check_slo(m.seeks < 400, format!("ZFS seek storm: {} seeks", m.seeks));
    }

    // ---- 3I: F2FS (SIT bitmap read amplification check) ----
    {
        let ffix = f2fs_gen::standard();
        let img = ffix.image;
        let img_len = img.len() as u64;
        let sim = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(img, 4096),
            DriveProfile::hdd_7200_usb3(),
        ));
        let fs = F2fsDriver::new().open(sim.clone()).unwrap();
        sim.reset();
        let t0 = Instant::now();
        let _bm = fs.allocation_bitmap().unwrap();
        let m = sim.metrics();
        print_metric_row(
            "F2FS allocation_bitmap (SIT)",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("sit_reads={}", m.read_calls),
        );
        // 6 main segments all live in 1 SIT block — must NOT re-read that block 6x (or 55x per block)!
        check_slo(
            m.read_calls <= 2,
            format!(
                "F2FS SIT bitmap re-read amplification: {} reads for 1 SIT block!",
                m.read_calls
            ),
        );
    }

    assert!(
        slo_failures.is_empty(),
        "Cross-FS HDD SLO failures:\n  - {}",
        slo_failures.join("\n  - ")
    );
}

// ============================================================================
// TEST 4: Adversarial Carving, Slabs, Chunk Boundaries, Custom Rules & Resume
// ============================================================================

#[test]
fn stress_carver_adversarial_and_resume() {
    println!("\n=== STRESS 4: Adversarial Carving, Slabs, Chunk Boundaries & Crash/Resume ===");
    let carver = Carver::new();

    // 4A: Dense false-positive headers across ALL 21+ signature families every 4 KiB over 64 MiB!
    let slab_size = 64 << 20;
    let fp_magics: &[&[u8]] = &[
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
        b"GIF89a\x10\x00\x10\x00\x80\x00\x00",
        b"RIFF\x20\x00\x00\x00WEBPVP8 ",
        b"RIFF\x20\x00\x00\x00AVI LIST",
        b"RIFF\x20\x00\x00\x00WAVEfmt ",
        b"BM\x36\x04\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00",
        b"II*\x00\x08\x00\x00\x00\x01\x00",
        b"FUJIFILMCCD-RAW 0201",
        b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03",
        b"\x76\x2F\x31\x01\x02\x00\x00\x00channels\0",
        b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isom",
        b"\x1aE\xdf\xa3\x9f\x42\x86\x81\x01",
        b"%PDF-1.7\n1 0 obj\n",
        b"PK\x03\x04\x14\x00\x08\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00a.txt",
        b"7z\xBC\xAF\x27\x1C\x00\x04",
        b"Rar!\x1A\x07\x01\x00",
        b"\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\x03",
        b"\x28\xB5\x2F\xFD\x04\x00",
        b"\xFD7zXZ\x00\x00\x01\x69\x22\xDE\x36\x00",
        b"BZh91AY&SY",
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        b"!BDN\x00\x00\x00\x00SM\x17\x00",
        b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5\x01\x00\x04\x00",
        b"bplist00\xD1\x01\x02\x51a\x00\x00\x00\x00\x00\x00\x02",
        b"{\\rtf1\\ansi ",
        b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20",
        b"fLaC\x00\x00\x00\x22",
        b"OggS\x00\x02",
        b"-----BEGIN PGP MESSAGE-----\n\n",
        b"ID3\x03\x00\x00\x00\x00\x00\x10",
        b"From alice@example.com Mon Jan  1 00:00:00 2024\n",
    ];
    let mut fp_slab = det_bytes(0xDEAD_BEEF, slab_size);
    for (idx, blk) in fp_slab.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
        let m = fp_magics[idx % fp_magics.len()];
        blk[..m.len()].copy_from_slice(m);
    }
    let fp_dev = Arc::new(SimulatedDriveDevice::new(
        MemoryBlockDevice::with_block_size(fp_slab, 4096),
        DriveProfile::nvme_ssd(),
    ));
    let cfg_all = CarveConfig {
        block_size: 4096,
        enabled_categories: CategorySet::all(),
        ..CarveConfig::default()
    };
    let t0 = Instant::now();
    let mut fp_hits = 0usize;
    let sum_fp = carver
        .carve_stream(
            fp_dev.as_ref() as &dyn BlockDevice,
            &cfg_all,
            |_| fp_hits += 1,
            |_| {},
        )
        .unwrap();
    let secs = t0.elapsed().as_secs_f64();
    let cpu_mb_s = (sum_fp.bytes_scanned as f64 / (1024.0 * 1024.0)) / secs;
    let m = fp_dev.metrics();
    print_metric_row(
        "Carver 64M dense FP (all fams)",
        "CPU/NVMe",
        secs * 1000.0,
        slab_size as u64,
        m,
        &format!(
            "cpu={cpu_mb_s:.1}MiB/s read_amp={:.2}x hits={fp_hits}",
            m.read_amp(slab_size as u64)
        ),
    );
    // Guard against the historical O(N^2) dense false-positive hang (<0.6 MiB/s) while
    // leaving headroom for shared CI runner VM jitter and debug-mode `cargo test`.
    let min_fp_cpu_mb_s = if cfg!(debug_assertions) { 20.0 } else { 100.0 };
    assert!(
        cpu_mb_s >= min_fp_cpu_mb_s,
        "dense false-positive carver CPU cliff: {cpu_mb_s:.1} MiB/s (SLO >= {min_fp_cpu_mb_s:.0} MiB/s)!"
    );
    assert!(
        m.read_amp(slab_size as u64) <= 2.5,
        "dense false-positive validator read amplification explosion: {:.2}x!",
        m.read_amp(slab_size as u64)
    );

    // 4B: Random 64M, 0xFF 64M, TRIMmed 0x00 64M slabs on NVMe SSD profile
    for (label, buf) in [
        ("Carver 64M high-entropy rand", det_bytes(0x5555, slab_size)),
        ("Carver 64M 0xFF slab", vec![0xFFu8; slab_size]),
        ("Carver 64M TRIMmed 0x00 slab", vec![0x00u8; slab_size]),
    ] {
        let dev = Arc::new(SimulatedDriveDevice::new(
            MemoryBlockDevice::with_block_size(buf, 4096),
            DriveProfile::nvme_ssd(),
        ));
        let t0 = Instant::now();
        let mut hits = 0usize;
        let sum = carver
            .carve_stream(
                dev.as_ref() as &dyn BlockDevice,
                &CarveConfig::default(),
                |_| hits += 1,
                |_| {},
            )
            .unwrap();
        let secs = t0.elapsed().as_secs_f64();
        let cpu_mb_s = (sum.bytes_scanned as f64 / (1024.0 * 1024.0)) / secs;
        print_metric_row(
            label,
            dev.profile().name,
            secs * 1000.0,
            slab_size as u64,
            dev.metrics(),
            &format!("cpu={cpu_mb_s:.1}MiB/s hits={hits}"),
        );
        assert!(cpu_mb_s >= 300.0, "{label} too slow: {cpu_mb_s:.1} MiB/s");
    }

    // 4C: Files straddling 8 MiB chunk boundaries + Custom TOML rules
    let mut boundary_slab = vec![0u8; 24 << 20];
    let straddlers: Vec<(&str, usize, Vec<u8>)> = vec![
        ("jpg", (8 << 20) - 4096, valid_jpeg(1, 16_384)),
        ("png", (16 << 20) - 4096, valid_png(2, 16_384)),
        ("pdf", (8 << 20) + 65_536, valid_pdf("boundary", 12_000)),
        (
            "zip",
            (16 << 20) + 65_536,
            valid_zip("straddle.bin", &det_bytes(3, 12_000)),
        ),
        ("mp4", (12 << 20) - 4096, valid_mp4(4, 16_384)),
    ];
    for (_, off, data) in &straddlers {
        boundary_slab[*off..*off + data.len()].copy_from_slice(data);
    }
    // Custom TOML payload straddling 20 MiB boundary
    let custom_off = (20 << 20) - 4096;
    let mut custom_payload = b"BIBCUSTOMHDR".to_vec();
    custom_payload.extend(det_bytes(99, 8192));
    custom_payload.extend_from_slice(b"BIBCUSTOMEND");
    boundary_slab[custom_off..custom_off + custom_payload.len()].copy_from_slice(&custom_payload);

    let toml = r#"
[[rule]]
name = "BringItBack Custom"
extension = "bibc"
category = "document"
mime_type = "application/x-bibc"
header_hex = "424942435553544F4D484452"
footer_hex = "424942435553544F4D454E44"
max_size = 65536
"#;
    let rules = bib_carver::custom_rules::compile_custom_rules(toml).unwrap();
    let cfg_boundary = CarveConfig {
        block_size: 4096,
        custom_rules: rules,
        ..CarveConfig::default()
    };
    let mut found = Vec::new();
    let boundary_dev = MemoryBlockDevice::with_block_size(boundary_slab, 4096);
    carver
        .carve_stream(
            &boundary_dev as &dyn BlockDevice,
            &cfg_boundary,
            |h| found.push(h),
            |_| {},
        )
        .unwrap();
    for (ext, off, data) in &straddlers {
        let hit = found
            .iter()
            .find(|h| h.offset == *off as u64 && h.extension == *ext)
            .unwrap_or_else(|| panic!("missed boundary-straddling {ext} at {off}"));
        assert_eq!(
            hit.size,
            data.len() as u64,
            "wrong size for straddling {ext}"
        );
    }
    let ch = found
        .iter()
        .find(|h| h.offset == custom_off as u64 && h.extension == "bibc")
        .expect("missed custom TOML rule hit straddling boundary");
    assert_eq!(ch.size, custom_payload.len() as u64);

    // 4D: Multi-point crash/resume (stop at 15%, 45%, 75%, resume to 100%) bit-exact parity!
    let resume_len = 32 << 20;
    let mut resume_slab = vec![0u8; resume_len];
    for i in 0..40usize {
        let off = (i * (768 << 10)) + 4096;
        let payload = match i % 5 {
            0 => valid_jpeg(i as u8, 2048),
            1 => valid_png(i as u8, 1024),
            2 => valid_pdf(&format!("r{i}"), 512),
            3 => valid_zip(&format!("z{i}.txt"), &det_bytes(i as u64, 1024)),
            _ => valid_mp4(i as u64, 2048),
        };
        if off + payload.len() < resume_len {
            resume_slab[off..off + payload.len()].copy_from_slice(&payload);
        }
    }
    let resume_arc: Arc<[u8]> = Arc::from(resume_slab);
    let src_base = Source::from_device(
        "resume-base",
        Arc::new(MemoryBlockDevice::with_block_size(
            Arc::clone(&resume_arc),
            4096,
        )),
    )
    .unwrap();
    let mut sess_base = ScanSession::in_memory().unwrap();
    Scanner::with_default_drivers()
        .run(
            &src_base,
            &ScanConfig {
                target: TargetChoice::WholeDevice,
                mode: EngineScanMode::CarveOnly,
                ..ScanConfig::default()
            },
            &mut sess_base,
            &mut |_| {},
        )
        .unwrap();
    let baseline: Vec<(u64, u64)> = {
        let mut r: Vec<(u64, u64)> = session_carved_ranges(&sess_base)
            .into_iter()
            .map(|(_, off, sz)| (off, sz))
            .collect();
        r.sort_unstable();
        r
    };
    assert_eq!(
        baseline.len(),
        40,
        "expected all 40 carved files in baseline"
    );

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("resume.bibscan");
    let src_res = Source::from_device(
        "resume-multi",
        Arc::new(MemoryBlockDevice::with_block_size(resume_arc, 4096)),
    )
    .unwrap();
    for pct in [15u64, 45, 75, 100] {
        let mut sess = if db_path.exists() {
            ScanSession::open(&db_path).unwrap()
        } else {
            ScanSession::create(&db_path).unwrap()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_cb = Arc::clone(&stop);
        let threshold = (resume_len as u64 * pct) / 100;
        let sum = Scanner::with_default_drivers()
            .run(
                &src_res,
                &ScanConfig {
                    target: TargetChoice::WholeDevice,
                    mode: EngineScanMode::CarveOnly,
                    stop_flag: stop,
                    ..ScanConfig::default()
                },
                &mut sess,
                &mut |ev| {
                    if pct < 100 {
                        if let bib_engine::EngineEvent::Progress(p) = ev {
                            if p.bytes_done >= threshold {
                                stop_cb.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                },
            )
            .unwrap();
        if pct == 100 {
            assert_eq!(sum.status, ScanStatus::Completed);
        }
    }
    let final_sess = ScanSession::open(&db_path).unwrap();
    let resumed: Vec<(u64, u64)> = {
        let mut r: Vec<(u64, u64)> = session_carved_ranges(&final_sess)
            .into_iter()
            .map(|(_, off, sz)| (off, sz))
            .collect();
        r.sort_unstable();
        r
    };
    assert_eq!(
        resumed, baseline,
        "4-stage crash/resume carved hits diverged from single-pass baseline!"
    );
    println!(
        "  4-stage crash/resume (15%/45%/75%/100%) parity: EXACT MATCH ({} hits)",
        resumed.len()
    );
}

// ============================================================================
// TEST 5: Failing-Drive Bad Sectors (EIO), Fatal Disconnect & DiskImager
// ============================================================================

#[test]
fn stress_failing_drive_bad_sectors_and_disconnect() {
    println!("\n=== STRESS 5: Failing USB-2.0 SMR HDD (Scattered EIO + Fatal Disconnect + DiskImager) ===");

    // Build a 16 MiB FAT16 volume with healthy files + a damaged region + carved files
    let mut b = fat_gen::FatImage::new(fat_gen::FatParams {
        fat_type: fat_gen::FatType::Fat16,
        total_sectors: 32_768,  // 16 MiB
        sectors_per_cluster: 4, // 2 KiB clusters (~8k clusters -> valid FAT16)
        reserved: 4,
        num_fats: 2,
        root_entries: 512,
        media: 0xF8,
        label: "FAILING",
        serial: 0xBAD0_5EC7,
    });
    let mut healthy_files = HashMap::new();
    for i in 0..20usize {
        let d = det_bytes(0xFA11 + i as u64, 8192);
        let name = format!("good_{i:02}.bin");
        b.add_file(fat_gen::ROOT, &name, &d);
        healthy_files.insert(format!("/{name}"), sha256_hex(&d));
    }
    let mut img = b.finish();
    let img_len = img.len() as u64;
    // Plant a carved JPEG at 12 MiB (far from bad sectors)
    let jpg = valid_jpeg(33, 4096);
    img[12 << 20..(12 << 20) + jpg.len()].copy_from_slice(&jpg);

    // Scattered bad sectors: 3 isolated 4 KiB bad sectors inside unused space (at 4 MiB, 8 MiB + 16 KiB, 14 MiB)
    let bad_ranges = vec![
        (4 << 20, (4 << 20) + 4096),
        ((8 << 20) + 16_384, (8 << 20) + 20_480),
        (14 << 20, (14 << 20) + 4096),
    ];

    // 5A: FullWithCarve scan + export_entries on failing drive
    {
        let sim = Arc::new(
            SimulatedDriveDevice::new(
                MemoryBlockDevice::with_block_size(img.clone(), 4096),
                DriveProfile::slow_failing_usb2_smr(),
            )
            .with_bad_ranges(bad_ranges.clone()),
        );
        let source = Source::from_device("failing-fat32", sim.clone()).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        sim.reset();
        let t0 = Instant::now();
        let summary = Scanner::with_default_drivers()
            .run(
                &source,
                &ScanConfig {
                    target: TargetChoice::WholeDevice,
                    mode: EngineScanMode::FullWithCarve,
                    ..ScanConfig::default()
                },
                &mut session,
                &mut |_| {},
            )
            .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "Failing FAT32 FullWithCarve",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!(
                "eio={} bad_secs={} carved={}",
                m.injected_eio_count,
                source.unreadable_sectors().len(),
                summary.carved_found
            ),
        );
        assert_eq!(summary.status, ScanStatus::Completed);
        assert_eq!(
            source.unreadable_sectors().len(),
            3,
            "expected exact 3 bad 4 KiB sectors reported"
        );
        // HARD SLO: Isolating 3 single bad sectors inside 2x 8 MiB carving chunks MUST NOT
        // fall back to 4,096 single-sector reads! Binary subdivision takes ~15 reads per bad sector!
        assert!(
            m.read_calls < 150,
            "TolerantBlockDevice bad-sector read storm: {} read calls for 3 bad sectors!",
            m.read_calls
        );

        // Export all healthy files & verify SHA-256
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("healthy_out");
        let reg = default_registry();
        let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
        let rows = ctx.session().entries_after(0, 1000).unwrap();
        let ids: Vec<i64> = rows
            .iter()
            .filter(|(e, _)| healthy_files.contains_key(&e.path))
            .map(|(e, _)| e.id)
            .collect();
        let rep = export_entries(
            &ctx,
            &ids,
            &out_dir,
            &ExportOptions {
                write_manifest: true,
                allow_same_device: true,
                ..ExportOptions::default()
            },
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rep.files_recovered, healthy_files.len() as u64);
        for rf in &rep.files {
            assert_eq!(rf.sha256, healthy_files[&rf.original_path]);
        }
    }

    // 5B: DiskImager ddrescue-style imaging on failing drive
    {
        let sim = Arc::new(
            SimulatedDriveDevice::new(
                MemoryBlockDevice::with_block_size(img.clone(), 4096),
                DriveProfile::slow_failing_usb2_smr(),
            )
            .with_bad_ranges(bad_ranges.clone()),
        );
        let tmp = tempfile::tempdir().unwrap();
        let out_img = tmp.path().join("rescued.img");
        let map_path = tmp.path().join("rescued.map");
        let opts = ImagingOptions {
            chunk_size: 1 << 20,
            sector_size: 4096,
            retry_bad_sectors: true,
            trim: true,
            split: true,
            max_retries: 1,
            mapfile_path: Some(map_path),
            ..ImagingOptions::default()
        };
        sim.reset();
        let t0 = Instant::now();
        let rep = DiskImager::new(opts)
            .image_to_path(sim.as_ref(), &out_img, &mut |_| {})
            .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "DiskImager ddrescue (3 bad secs)",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!(
                "rescued={:.1}MiB bad_bytes={} ranges={}",
                rep.rescued_bytes as f64 / (1024.0 * 1024.0),
                rep.bad_bytes,
                rep.bad_ranges.len()
            ),
        );
        assert!(rep.completed);
        assert_eq!(rep.bad_bytes, 3 * 4096);
        assert_eq!(rep.bad_ranges.len(), 3);
        assert_eq!(rep.rescued_bytes, img_len - 3 * 4096);
        // Authentic ddrescue trim_phase trims both edges of each 1 MiB failing chunk sequentially
        // (up to 256 sectors per failing chunk -> ~790 sequential reads, <= 40 seeks!).
        assert!(
            m.read_calls < 1000 && m.seeks < 40,
            "DiskImager excessive reads/seeks: {} reads, {} seeks",
            m.read_calls,
            m.seeks
        );
    }

    // 5C: Fatal disconnect (ENXIO/BrokenPipe) during CarveOnly — MUST abort immediately!
    {
        let sim = Arc::new(
            SimulatedDriveDevice::new(
                MemoryBlockDevice::with_block_size(vec![0x55u8; 32 << 20], 4096),
                DriveProfile::slow_failing_usb2_smr(),
            )
            .with_disconnect_after(2),
        );
        let source = Source::from_device("unplugged-usb", sim.clone()).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        sim.reset();
        let t0 = Instant::now();
        let sum = Scanner::with_default_drivers()
            .run(
                &source,
                &ScanConfig {
                    target: TargetChoice::WholeDevice,
                    mode: EngineScanMode::CarveOnly,
                    ..ScanConfig::default()
                },
                &mut session,
                &mut |_| {},
            )
            .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "Fatal disconnect mid-carve",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            32 << 20,
            m,
            &format!("status={:?} err={:?}", sum.status, sum.error.is_some()),
        );
        // MUST fail immediately without looping over thousands of 4 KiB blocks!
        assert_eq!(
            sum.status,
            ScanStatus::Failed,
            "carving on an unplugged device must report ScanStatus::Failed, not Completed!"
        );
        assert!(
            m.read_calls <= 16,
            "fatal disconnect read storm: carver issued {} reads after unplug!",
            m.read_calls
        );
    }

    // 5D: Scattered EIO during APFS FullWithCarve + export_entries, plus 5E: Fatal disconnect mid-export!
    {
        let mut cb = ContainerBuilder::new(BuilderOptions {
            block_size: 4096,
            block_count: 4096, // 16 MiB
            desc_blocks: 16,
            data_blocks: 16,
            ..Default::default()
        });
        let mut vol = VolumeBuilder::new(&mut cb, "FailApfs", false);
        let mut expected = HashMap::new();
        for i in 0..40usize {
            let data = det_bytes(0x5D00 + i as u64, 8192);
            let path = format!("/apfs_res_{i:02}.bin");
            vol.add_file(&mut cb, &path, &data, Layout::Contiguous);
            expected.insert(format!("/FailApfs{path}"), sha256_hex(&data));
        }
        cb.commit(&mut [&mut vol]);
        let img = cb.bytes().to_vec();
        let img_len = img.len() as u64;
        // Inject 3 scattered bad 4 KiB sectors in the upper free-space region
        let bad_sectors = vec![
            (9 << 20, (9 << 20) + 4096),
            (12 << 20, (12 << 20) + 4096),
            (14 << 20, (14 << 20) + 4096),
        ];
        let sim = Arc::new(
            SimulatedDriveDevice::new(
                MemoryBlockDevice::with_block_size(img, 4096),
                DriveProfile::slow_failing_usb2_smr(),
            )
            .with_bad_ranges(bad_sectors),
        );
        let tolerant = Arc::new(bib_io::TolerantBlockDevice::new(sim.clone()));
        let source = Source::from_device("failing-apfs", tolerant).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        sim.reset();
        let t0 = Instant::now();
        let sum = Scanner::with_default_drivers()
            .run(
                &source,
                &ScanConfig {
                    target: TargetChoice::WholeDevice,
                    mode: EngineScanMode::FullWithCarve,
                    skip_live_extents: true,
                    ..ScanConfig::default()
                },
                &mut session,
                &mut |_| {},
            )
            .unwrap();
        let m = sim.metrics();
        print_metric_row(
            "Failing APFS FullWithCarve",
            sim.profile().name,
            t0.elapsed().as_secs_f64() * 1000.0,
            img_len,
            m,
            &format!("entries={} eio={}", sum.entries_found, m.injected_eio_count),
        );
        assert_eq!(sum.status, ScanStatus::Completed);
        assert!(sum.entries_found >= 40);
        assert!(
            m.read_calls < 200,
            "Failing APFS bad-sector read storm: {} reads!",
            m.read_calls
        );

        // Verify healthy APFS files export with exact SHA-256
        let tmp = tempfile::tempdir().unwrap();
        let reg = default_registry();
        let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
        let rows = ctx.session().entries_after(0, 1000).unwrap();
        let ids: Vec<i64> = rows
            .iter()
            .filter(|(e, _)| expected.contains_key(&e.path))
            .map(|(e, _)| e.id)
            .collect();
        let rep = export_entries(
            &ctx,
            &ids,
            &tmp.path().join("apfs_ok"),
            &ExportOptions {
                write_manifest: true,
                allow_same_device: true,
                ..ExportOptions::default()
            },
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rep.files_recovered, 40);
        for rf in &rep.files {
            assert_eq!(rf.sha256, expected[&rf.original_path]);
        }

        // 5E: Now pull the USB cable (fatal ENXIO/BrokenPipe) and call export_entries on 40 files:
        // export_entries MUST break on the very first fatal error instead of hammering 40 files!
        sim.set_disconnected(true);
        sim.reset();
        let rep_disc = export_entries(
            &ctx,
            &ids,
            &tmp.path().join("apfs_unplugged"),
            &ExportOptions {
                write_manifest: false,
                allow_same_device: true,
                ..ExportOptions::default()
            },
            &mut |_| {},
        )
        .unwrap();
        let m_disc = sim.metrics();
        println!(
            "  Fatal disconnect mid-export        | USB2-SMR-Failing | reads={} errors={} recovered={}",
            m_disc.read_calls,
            rep_disc.errors.len(),
            rep_disc.files_recovered
        );
        assert_eq!(
            rep_disc.errors.len(),
            1,
            "export_entries must break immediately on fatal source disconnect, got {} errors",
            rep_disc.errors.len()
        );
        assert!(
            m_disc.read_calls <= 4,
            "fatal disconnect export read storm: {} reads!",
            m_disc.read_calls
        );
    }
}

// ============================================================================
// TEST 6: Stacked Storage — LUKS2 + Degraded RAID 5 + E01/VMDK on HDD
// ============================================================================

#[test]
fn stress_stacked_luks2_degraded_raid5_e01_vmdk() {
    println!("\n=== STRESS 6: Stacked LUKS2 + Degraded RAID 5 + E01 & VMDK on 7200 RPM HDD ===");

    // 1. Build an 8 MiB FAT16 volume with known files + carved PNG
    let mut b = fat_gen::FatImage::new(fat_gen::FatParams {
        fat_type: fat_gen::FatType::Fat16,
        total_sectors: 16_384,  // 8 MiB
        sectors_per_cluster: 2, // 1 KiB clusters (~8k clusters -> valid FAT16)
        reserved: 4,
        num_fats: 2,
        root_entries: 512,
        media: 0xF8,
        label: "STACKVOL",
        serial: 0x57AC_0001,
    });
    let mut expected = HashMap::new();
    for i in 0..30usize {
        let data = det_bytes(0x6000 + i as u64, 16_384);
        let name = format!("stack_{i:02}.bin");
        b.add_file(fat_gen::ROOT, &name, &data);
        expected.insert(format!("/{name}"), sha256_hex(&data));
    }
    let mut fat_img = b.finish();
    let png = valid_png(42, 4096);
    let png_off = 6 << 20;
    fat_img[png_off..png_off + png.len()].copy_from_slice(&png);

    // 2. Encrypt inside a LUKS2 container (1 MiB header + 8 MiB payload = 9 MiB)
    let pass = "stacked-raid-luks2";
    let mut luks_img = build_luks2_container(pass, &fat_img);
    // Pad to a multiple of RAID 5 stripe size (2 data chunks x 64 KiB = 128 KiB)
    let chunk_sz = 65_536usize;
    let stripe_data = 2 * chunk_sz;
    let padded_len = luks_img.len().div_ceil(stripe_data) * stripe_data;
    luks_img.resize(padded_len, 0);

    // 3. Stripe across 3-disk RAID 5 (LeftSymmetric, 64 KiB chunks)
    let num_stripes = padded_len / stripe_data;
    let member_len = num_stripes * chunk_sz;
    let mut disks = [
        vec![0u8; member_len],
        vec![0u8; member_len],
        vec![0u8; member_len],
    ];
    for s in 0..num_stripes {
        let p = 2 - (s % 3);
        let d0 = (p + 1) % 3;
        let d1 = (p + 2) % 3;
        let c0 = &luks_img[s * stripe_data..s * stripe_data + chunk_sz];
        let c1 = &luks_img[s * stripe_data + chunk_sz..(s + 1) * stripe_data];
        disks[d0][s * chunk_sz..(s + 1) * chunk_sz].copy_from_slice(c0);
        disks[d1][s * chunk_sz..(s + 1) * chunk_sz].copy_from_slice(c1);
        for i in 0..chunk_sz {
            disks[p][s * chunk_sz + i] = c0[i] ^ c1[i];
        }
    }

    // 4. Wrap disk 0 in E01, disk 1 in VMDK sparse, drop disk 2 (degraded RAID 5!)
    let e01_bytes = build_e01_image(&disks[0]);
    let vmdk_bytes = build_vmdk_sparse_image(&disks[1]);

    let sim_e01 = Arc::new(SimulatedDriveDevice::new(
        MemoryBlockDevice::with_block_size(e01_bytes, 4096),
        DriveProfile::hdd_7200_usb3(),
    ));
    let sim_vmdk = Arc::new(SimulatedDriveDevice::new(
        MemoryBlockDevice::with_block_size(vmdk_bytes, 4096),
        DriveProfile::hdd_7200_usb3(),
    ));

    let (dev0, fmt0) = open_device_auto(sim_e01.clone()).unwrap();
    let (dev1, fmt1) = open_device_auto(sim_vmdk.clone()).unwrap();
    assert_eq!(fmt0, bib_io::ImageFormat::E01);
    assert_eq!(fmt1, bib_io::ImageFormat::Vmdk);

    let geom = RaidGeometry::new(RaidLevel::Raid5, 3, chunk_sz as u64)
        .with_parity(ParityLayout::LeftSymmetric);
    let raid = Arc::new(
        RaidArrayDevice::new(
            geom,
            vec![
                Some(RaidMember::new(dev0, 0)),
                Some(RaidMember::new(dev1, 0)),
                None, // Disk 2 FAILED/MISSING -> degraded RAID 5!
            ],
        )
        .unwrap(),
    );

    let unlocked = Arc::new(luks::unlock(raid, pass.as_bytes()).unwrap());
    let source = Source::from_device("stacked-luks-raid5", unlocked).unwrap();
    let mut session = ScanSession::in_memory().unwrap();

    sim_e01.reset();
    sim_vmdk.reset();
    let t0 = Instant::now();
    let summary = Scanner::with_default_drivers()
        .run(
            &source,
            &ScanConfig {
                target: TargetChoice::WholeDevice,
                mode: EngineScanMode::FullWithCarve,
                ..ScanConfig::default()
            },
            &mut session,
            &mut |_| {},
        )
        .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let m0 = sim_e01.metrics();
    let m1 = sim_vmdk.metrics();
    let combined = DriveMetrics {
        read_calls: m0.read_calls + m1.read_calls,
        bytes_read: m0.bytes_read + m1.bytes_read,
        seeks: m0.seeks + m1.seeks,
        small_reads: m0.small_reads + m1.small_reads,
        max_single_read: m0.max_single_read.max(m1.max_single_read),
        simulated_time_ms: m0.simulated_time_ms.max(m1.simulated_time_ms),
        injected_eio_count: 0,
    };
    let logical_bytes = fat_img.len() as u64;
    print_metric_row(
        "LUKS2+DegRAID5+E01/VMDK full",
        "2x 7200RPM HDD",
        wall_ms,
        logical_bytes,
        combined,
        &format!(
            "entries={} carved={} amp={:.2}x",
            summary.entries_found,
            summary.carved_found,
            combined.read_amp(logical_bytes)
        ),
    );
    assert_eq!(summary.status, ScanStatus::Completed);
    assert!(session_carved_ranges(&session)
        .iter()
        .any(|(_, o, _)| *o == png_off as u64));

    // Export & verify SHA-256 of all 30 files through LUKS2 -> Degraded RAID 5 -> E01/VMDK!
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("stacked_out");
    let reg = default_registry();
    let ctx = RecoveryContext::with_source(&reg, session, source, None).unwrap();
    let rows = ctx.session().entries_after(0, 1000).unwrap();
    let ids: Vec<i64> = rows
        .iter()
        .filter(|(e, _)| expected.contains_key(&e.path))
        .map(|(e, _)| e.id)
        .collect();
    let rep = export_entries(
        &ctx,
        &ids,
        &out_dir,
        &ExportOptions {
            write_manifest: true,
            allow_same_device: true,
            ..ExportOptions::default()
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(rep.files_recovered, expected.len() as u64);
    for rf in &rep.files {
        assert_eq!(rf.sha256, expected[&rf.original_path]);
    }
    // HARD SLO: Degraded RAID 5 must NOT double-read surviving members on every stripe!
    assert!(
        combined.read_amp(logical_bytes) < 1.8,
        "Stacked LUKS2+Degraded RAID 5 read amplification explosion: {:.2}x (disk0={:.1}MiB, disk1={:.1}MiB)!",
        combined.read_amp(logical_bytes),
        m0.bytes_read as f64 / (1024.0 * 1024.0),
        m1.bytes_read as f64 / (1024.0 * 1024.0),
    );
}
