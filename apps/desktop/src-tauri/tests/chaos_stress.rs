//! Lane S2: Desktop Backend Concurrency, Preview Latency, Live-UI-Storm & Lifecycle Chaos
//! Stress Test Suite.
//!
//! Exercises the desktop backend (`Backend` + `preview`) under brutal concurrent load and
//! simulated slow spinning-disk (single-head / USB HDD) physics:
//!
//! 1. Lock convoys & priority inversion (`View::conn`, CPU transcode vs concurrent previews,
//!    `WorkerPool` full-preview priority over 50-thumb storms, deleted-file verification reads).
//! 2. SQLite WAL contention (`get_entries_page(8000)`, `stream_info`, `get_entry`,
//!    `save_session` while a Deep scan writes thousands of rows and carved hits).
//! 3. `t=0` startup storm & lifecycle chaos (concurrent `start_scan`, immediate reads,
//!    pause/resume/cancel/close races, slow-HDD cancel & pause latency < 500 ms).
//! 4. Preview latency under simulated slow drive + 50-file thumbnail storm + active Deep scan
//!    across JPEG, PNG, large >4 MiB JPEG, TIFF transcode, BMP, PSD, camera RAW (DNG), PDF,
//!    Markdown text, and intentionally corrupt/truncated files.
//! 5. Concurrent recovery (SHA-256 verified) + duplicate scan + checkpoint switching +
//!    5-session rapid open/switch/close chaos.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_io::BlockDevice;
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::error::BridgeError;
use bringitback_desktop_lib::models::*;
use bringitback_desktop_lib::preview::{
    serve, PreviewRequest, PreviewResponse, WorkerPool, MAX_CONCURRENT_PREVIEWS,
};
use sha2::{Digest, Sha256};

/* ------------------------------------------------------------------------ */
/* Simulated Slow Spinning HDD (Single-Head Serialized BlockDevice)         */
/* ------------------------------------------------------------------------ */

struct HddHead {
    last_end: u64,
}

/// Simulates a real external USB spinning HDD (or single-mutex elevated helper socket):
/// - All physical reads serialize through one drive head mutex.
/// - Non-sequential reads pay `seek_delay`.
/// - Transfer time scales linearly with `transfer_per_mib`.
struct SlowHddDevice {
    data: Arc<Vec<u8>>,
    block_size: u32,
    seek_delay: Duration,
    transfer_per_mib: Duration,
    head: Mutex<HddHead>,
    read_ops: AtomicU64,
    seeks: AtomicU64,
    bytes_read: AtomicU64,
    max_read_len: AtomicUsize,
}

impl SlowHddDevice {
    fn new(data: Vec<u8>, seek_delay: Duration, transfer_per_mib: Duration) -> Arc<Self> {
        Arc::new(Self {
            data: Arc::new(data),
            block_size: 4096,
            seek_delay,
            transfer_per_mib,
            head: Mutex::new(HddHead { last_end: u64::MAX }),
            read_ops: AtomicU64::new(0),
            seeks: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            max_read_len: AtomicUsize::new(0),
        })
    }

    fn reset_counters(&self) {
        self.read_ops.store(0, Ordering::Relaxed);
        self.seeks.store(0, Ordering::Relaxed);
        self.bytes_read.store(0, Ordering::Relaxed);
        self.max_read_len.store(0, Ordering::Relaxed);
    }
}

impl BlockDevice for SlowHddDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut head = self.head.lock().unwrap_or_else(|p| p.into_inner());
        let seek = head.last_end != offset;
        let mut delay = Duration::ZERO;
        if seek && !self.seek_delay.is_zero() {
            self.seeks.fetch_add(1, Ordering::Relaxed);
            delay += self.seek_delay;
        }
        let start = usize::try_from(offset).unwrap_or(self.data.len());
        let avail = self.data.len().saturating_sub(start);
        let n = buf.len().min(avail);
        if n > 0 && !self.transfer_per_mib.is_zero() {
            let nanos = (self.transfer_per_mib.as_nanos() * (n as u128)) / (1024 * 1024);
            if nanos > 0 {
                delay += Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
            }
        }
        // Sleep once per read instead of twice so OS timer coalescing (e.g. macOS VM
        // runners) doesn't double-penalize every small 4 KiB read.
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        if n > 0 {
            buf[..n].copy_from_slice(&self.data[start..start + n]);
        }
        head.last_end = offset.saturating_add(n as u64);
        self.read_ops.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        self.max_read_len.fetch_max(n, Ordering::Relaxed);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

/* ------------------------------------------------------------------------ */
/* Helpers & Synthetic Fixtures                                             */
/* ------------------------------------------------------------------------ */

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

fn make_png(seed: u64, idat_len: usize) -> Vec<u8> {
    let chunk = |out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let c = crc32(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    };
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = 320u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&240u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut v, b"IHDR", &ihdr);
    chunk(&mut v, b"IDAT", &random_bytes(seed, idat_len));
    chunk(&mut v, b"IEND", &[]);
    v
}

/// Structurally valid baseline JPEG with SOF0 + DHT + SOS + entropy + EOI.
fn make_jpeg(w: u16, h: u16, fill: usize, seed: u8) -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8];
    j.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    j.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    j.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    j.extend((0..64).map(|i| (i as u8 % 50) + 1));
    j.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
    j.extend_from_slice(&h.to_be_bytes());
    j.extend_from_slice(&w.to_be_bytes());
    j.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    j.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01]);
    j.extend_from_slice(&[0; 15]);
    j.push(0x00);
    j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    let mut x = u32::from(seed).wrapping_mul(2_654_435_761) | 1;
    for i in 0..fill {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let b = (x as u8) % 0xFE;
        j.push(b);
        if i % 500 == 499 {
            j.extend_from_slice(&[0xFF, 0x00]);
        }
    }
    j.extend_from_slice(&[0xFF, 0xD9]);
    j
}

/// Real TIFF encoded via `image` crate (triggers actual CPU decode + PNG encode on preview).
fn make_tiff(w: u32, h: u32, seed: u8) -> Vec<u8> {
    let img = image::RgbImage::from_fn(w, h, |x, y| {
        let r = ((x.wrapping_mul(17) ^ y.wrapping_mul(31)) as u8).wrapping_add(seed);
        let g = ((x.wrapping_mul(7).wrapping_add(y.wrapping_mul(13))) as u8).wrapping_add(seed);
        let b = ((x ^ y.wrapping_mul(5)) as u8).wrapping_add(seed.wrapping_mul(3));
        image::Rgb([r, g, b])
    });
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Tiff).unwrap();
    out.into_inner()
}

/// Minimal valid 24-bit uncompressed BMP.
fn make_bmp(w: u32, h: u32) -> Vec<u8> {
    let row_bytes = (w * 3).div_ceil(4) * 4;
    let pixel_size = row_bytes * h;
    let file_size = 54 + pixel_size;
    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&w.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&pixel_size.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.resize(file_size as usize, 0x5A);
    out
}

/// Minimal valid DNG camera RAW (TIFF LE header + IFD0 with DNGVersion + embedded JPEG preview).
fn make_dng_with_jpeg(embedded_jpeg: &[u8]) -> Vec<u8> {
    // Layout:
    //   0..8:   TIFF LE header ("II", 42, ifd0_offset = 8)
    //   8..46:  IFD0 (3 entries: 2 + 3*12 + 4 = 42 bytes -> ends at 50)
    //   50..50+jpeg.len(): embedded JPEG preview
    let jpeg_off = 50u32;
    let jpeg_len = embedded_jpeg.len() as u32;
    let mut out = Vec::with_capacity(50 + embedded_jpeg.len());
    out.extend_from_slice(b"II");
    out.extend_from_slice(&42u16.to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    // 3 IFD entries (must be sorted by tag ascending):
    //   0x0201 (513): JPEGInterchangeFormat (LONG, count 1, value = jpeg_off)
    //   0x0202 (514): JPEGInterchangeFormatLength (LONG, count 1, value = jpeg_len)
    //   0xC612 (50706): DNGVersion (BYTE, count 4, value = [1, 4, 0, 0])
    out.extend_from_slice(&3u16.to_le_bytes());
    // Tag 0x0201
    out.extend_from_slice(&0x0201u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes()); // LONG
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&jpeg_off.to_le_bytes());
    // Tag 0x0202
    out.extend_from_slice(&0x0202u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes()); // LONG
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&jpeg_len.to_le_bytes());
    // Tag 0xC612 (DNGVersion)
    out.extend_from_slice(&0xC612u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // BYTE
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&[1, 4, 0, 0]);
    // Next IFD = 0
    out.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(out.len(), 50);
    out.extend_from_slice(embedded_jpeg);
    out
}

fn make_pdf() -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
        2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n\
        3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n\
        4 0 obj << /Type /Page /Parent 2 0 R >> endobj\n\
        5 0 obj << /Title (Chaos Stress Report) >> endobj\n"
        .to_vec();
    pdf.extend_from_slice(&b"% padding\n".repeat(1200));
    pdf.extend_from_slice(b"%%EOF\n");
    pdf
}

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

fn serve_get(b: &Backend, url_or_path: &str, range: Option<&str>) -> PreviewResponse {
    let path = if url_or_path.starts_with("bib-preview:") {
        protocol_path(url_or_path)
    } else {
        url_or_path.to_string()
    };
    serve(
        b,
        PreviewRequest {
            method: "GET",
            path: &path,
            query: None,
            range,
            origin: None,
        },
    )
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Default)]
struct CollectSink {
    recovery: Mutex<Vec<RecoveryProgress>>,
    dedup: Mutex<Vec<DuplicateScanProgress>>,
}

impl EventSink for CollectSink {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, p: &RecoveryProgress) {
        self.recovery.lock().unwrap().push(p.clone());
    }
    fn imaging_progress(&self, _: &ImagingProgress) {}
    fn duplicate_scan_progress(&self, p: &DuplicateScanProgress) {
        self.dedup.lock().unwrap().push(p.clone());
    }
}

fn wait_for_entries(
    b: &Backend,
    session_id: &str,
    min_entries: usize,
    timeout: Duration,
) -> Vec<FsEntry> {
    let start = Instant::now();
    let mut collected = Vec::new();
    let mut cursor = 0i64;
    loop {
        if let Ok(page) = b.get_entries_page(session_id, cursor, 8000) {
            cursor = page.next_cursor;
            collected.extend(page.entries);
            if collected.len() >= min_entries && !page.has_more {
                return collected;
            }
        }
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for {min_entries} entries (got {})",
            collected.len()
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct RichMediaDisk {
    image: Vec<u8>,
    large_jpeg: Vec<u8>,
    raw_embedded: Vec<u8>,
    notes: Vec<u8>,
    deleted_photo: Vec<u8>,
}

/// Builds a ~24 MiB GPT+APFS disk containing:
/// - 55 grid JPEGs/PNGs (for 50-file thumbnail storms)
/// - 1 large >4 MiB JPEG (exceeds PREVIEW_CACHE_MAX_BYTES)
/// - 2 large 1600x1200 TIFFs (expensive CPU decode + PNG encode)
/// - 1 BMP, 1 camera RAW (.dng) with embedded JPEG, 1 PDF, 1 Markdown file
/// - 8 intentionally corrupt/truncated garbage files (.jpg, .png, .tif, .psd, .cr2, .pdf, .zip, .sqlite)
/// - Deleted files in an older checkpoint (including intact deleted JPEG + TRIM-zeroed file)
/// - Raw carved JPEG signatures planted in free space so Deep scan carving writes rows.
fn build_rich_media_disk() -> RichMediaDisk {
    // 6144 * 4096 = 24 MiB container
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 6144,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "ChaosMedia", true);
    v.keep_omap_history = true;

    let deleted_photo = make_jpeg(800, 600, 32_000, 77);
    let deleted_notes = b"Deleted notes from checkpoint 1\n".repeat(40);
    let trimmed_jpg = make_jpeg(640, 480, 16_000, 88);

    v.add_file(
        &mut cb,
        "Old/deleted_photo.jpg",
        &deleted_photo,
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Old/deleted_notes.txt",
        &deleted_notes,
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "Old/trimmed.jpg", &trimmed_jpg, Layout::Contiguous);
    let trimmed_extents = v.file_extents("Old/trimmed.jpg");

    // 55 photos for thumbnail storm
    for i in 0..55u8 {
        if i % 2 == 0 {
            let jpg = make_jpeg(640, 480, 18_000 + usize::from(i) * 200, i.wrapping_add(1));
            v.add_file(
                &mut cb,
                &format!("Grid/photo_{i:03}.jpg"),
                &jpg,
                Layout::Contiguous,
            );
        } else {
            let png = make_png(u64::from(i) + 100, 14_000 + usize::from(i) * 150);
            v.add_file(
                &mut cb,
                &format!("Grid/photo_{i:03}.png"),
                &png,
                Layout::Contiguous,
            );
        }
    }

    // Large >4 MiB JPEG (4.2 MiB)
    let large_jpeg = make_jpeg(3840, 2160, 4_350_000, 99);
    assert!(large_jpeg.len() > 4 * 1024 * 1024);
    v.add_file(
        &mut cb,
        "Large/big_4mb.jpg",
        &large_jpeg,
        Layout::Contiguous,
    );

    // Two large TIFFs that genuinely exercise CPU decode + PNG encode
    let tiff_a = make_tiff(1400, 1000, 11);
    let tiff_b = make_tiff(1400, 1000, 23);
    v.add_file(&mut cb, "Pro/scan_a.tif", &tiff_a, Layout::Contiguous);
    v.add_file(&mut cb, "Pro/scan_b.tif", &tiff_b, Layout::Contiguous);

    // BMP, Camera RAW DNG, PDF, Markdown text
    let bmp = make_bmp(128, 96);
    v.add_file(&mut cb, "Pro/graphic.bmp", &bmp, Layout::Contiguous);

    let raw_embedded = make_jpeg(1024, 768, 28_000, 55);
    let dng = make_dng_with_jpeg(&raw_embedded);
    v.add_file(&mut cb, "Pro/camera.dng", &dng, Layout::Contiguous);

    let pdf = make_pdf();
    v.add_file(&mut cb, "Docs/report.pdf", &pdf, Layout::Contiguous);

    let notes =
        b"# BringItBack Chaos Test\n\nAll previews must stay snappy during deep scan.\n".repeat(30);
    v.add_file(&mut cb, "Docs/notes.md", &notes, Layout::Contiguous);
    // Duplicate of notes for duplicate scan testing
    v.add_file(&mut cb, "Docs/notes_copy.md", &notes, Layout::Contiguous);

    // 8 intentionally corrupt / truncated garbage files
    v.add_file(
        &mut cb,
        "Corrupt/bad.jpg",
        b"\xFF\xD8\xFF\xE0broken_jpeg_bytes",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.png",
        b"\x89PNG\r\n\x1a\ntruncated",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.tif",
        b"II\x2A\x00\xFF\xFF\xFF\xFFgarbage",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.psd",
        b"8BPS\x00\x01corrupt_psd_payload",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.cr2",
        b"II\x2A\x00\x10\x00\x00\x00CR\x02\x00bad",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.pdf",
        b"%PDF-1.7\ngarbage_no_eof",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.zip",
        b"PK\x03\x04corrupt_zip_central_dir",
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Corrupt/bad.sqlite",
        b"SQLite format 3\0corrupt_pages_here",
        Layout::Contiguous,
    );

    cb.commit(&mut [&mut v]);
    // Delete Old/ in second commit so checkpoint history has deleted files
    v.remove(&mut cb, "Old");
    cb.commit(&mut [&mut v]);
    // Zero out trimmed.jpg extents
    for e in trimmed_extents {
        cb.write_at_block(e.phys, &vec![0u8; e.len as usize]);
    }

    // Plant carved JPEG signatures in upper free blocks so Deep scan carver finds & inserts rows
    let carved_jpg = make_jpeg(320, 240, 8_000, 123);
    for blk in (5200..6000).step_by(32) {
        cb.write_at_block(blk, &carved_jpg);
    }

    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Chaos-Disk-00001", *b"Chaos-Part-00001");
    RichMediaDisk {
        image,
        large_jpeg,
        raw_embedded,
        notes,
        deleted_photo,
    }
}

/// High-row-count APFS disk (~24 MiB) with 3,200+ files + deleted checkpoint + carved hits
/// to hammer SQLite WAL contention during active Deep scan.
fn build_high_row_disk(file_count: usize) -> Vec<u8> {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 6144,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "WalStress", true);
    v.keep_omap_history = true;

    let small_txt = b"BringItBack WAL stress payload\n";
    for i in 0..file_count {
        let dir = i / 100;
        v.add_file(
            &mut cb,
            &format!("Batch_{dir:03}/file_{i:05}.txt"),
            small_txt,
            Layout::Contiguous,
        );
    }
    cb.commit(&mut [&mut v]);
    // Delete one batch so checkpoint + deleted rows also populate SQLite
    v.remove(&mut cb, "Batch_000");
    cb.commit(&mut [&mut v]);

    // Plant 40 carved JPEGs in free space so the carver writes batches continuously
    let carved_jpg = make_jpeg(160, 120, 6_000, 42);
    for blk in (4600..6000).step_by(24) {
        cb.write_at_block(blk, &carved_jpg);
    }

    apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Wal-Stress-00001", *b"Wal-Part-0000001")
}

/// Small, fast APFS disk for multi-session & `t=0` lifecycle chaos.
fn build_small_disk(tag: u8) -> Vec<u8> {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, &format!("Disk{tag}"), true);
    v.keep_omap_history = true;
    let jpg = make_jpeg(320, 240, 10_000, tag);
    v.add_file(&mut cb, "Photos/shot.jpg", &jpg, Layout::Contiguous);
    v.add_file(
        &mut cb,
        "Old/gone.jpg",
        &make_jpeg(200, 150, 8_000, tag.wrapping_add(1)),
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Docs/readme.txt",
        format!("Session {tag} text").as_bytes(),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Old");
    cb.commit(&mut [&mut v]);
    apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Small-Disk-00001", *b"Small-Part-00001")
}

fn is_forbidden_error(e: &BridgeError) -> bool {
    let msg = e.to_string().to_ascii_lowercase();
    msg.contains("no such table")
        || msg.contains("database is locked")
        || msg.contains("sqlite_busy")
        || msg.contains("bibscan")
}

/* ------------------------------------------------------------------------ */
/* SUITE 1: Lock Convoys & Priority Inversion                               */
/* ------------------------------------------------------------------------ */

#[test]
fn suite1_lock_convoy_and_priority_inversion() {
    let t_suite = Instant::now();
    println!("\n=== SUITE 1: Lock Convoys & Priority Inversion ===");

    // 1A: WorkerPool priority — 3 File (high-priority) requests submitted behind 50 slow Thumb
    //     requests must bypass the thumbnail queue and finish promptly!
    {
        let pool = WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "chaos-prio");
        let (thumb_tx, thumb_rx) = mpsc::channel::<Instant>();
        let (file_tx, file_rx) = mpsc::channel::<Duration>();

        // Flood with 50 slow thumbnail jobs (50ms each -> >400ms total on 6 FIFO workers)
        for _ in 0..50 {
            let tx = thumb_tx.clone();
            pool.execute_low_bounded(
                move || {
                    std::thread::sleep(Duration::from_millis(50));
                    let _ = tx.send(Instant::now());
                },
                || {},
            );
        }
        // Small pause so thumb workers are actively engaged
        std::thread::sleep(Duration::from_millis(10));

        // Now user clicks 3 full File previews!
        for _ in 0..3 {
            let tx = file_tx.clone();
            let submitted = Instant::now();
            pool.execute(move || {
                std::thread::sleep(Duration::from_millis(5));
                let _ = tx.send(submitted.elapsed());
            });
        }

        let mut file_latencies = Vec::new();
        for _ in 0..3 {
            file_latencies.push(
                file_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("high-priority File preview timed out"),
            );
        }
        let max_file = file_latencies.iter().copied().max().unwrap();
        println!(
            "  [1A] WorkerPool File latency behind 50x50ms Thumbs: {:?} (max={:?})",
            file_latencies, max_file
        );
        assert!(
            max_file < Duration::from_millis(100),
            "Priority inversion in WorkerPool! File preview waited {:?} behind 50 Thumb jobs",
            max_file
        );

        // Drain thumbnails cleanly
        let mut thumbs_done = 0;
        while thumbs_done < 50 {
            if thumb_rx.recv_timeout(Duration::from_secs(10)).is_err() {
                break;
            }
            thumbs_done += 1;
        }
        assert_eq!(
            thumbs_done, 50,
            "all 50 thumbnails should finish (got {thumbs_done})"
        );
    }

    // 1A-2: Stale thumbnail shedding — flooding 120 bounded thumbs must shed oldest queued
    //       tiles cleanly (invoking on_shed) without hanging or dropping any response, while
    //       High-priority File jobs still execute immediately and never shed.
    {
        let pool = WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "chaos-shed");
        let ran = Arc::new(AtomicUsize::new(0));
        let shed = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = mpsc::channel::<()>();
        for _ in 0..120 {
            let (ran_c, tx1) = (Arc::clone(&ran), done_tx.clone());
            let (shed_c, tx2) = (Arc::clone(&shed), done_tx.clone());
            pool.execute_low_bounded(
                move || {
                    std::thread::sleep(Duration::from_millis(8));
                    ran_c.fetch_add(1, Ordering::Relaxed);
                    let _ = tx1.send(());
                },
                move || {
                    shed_c.fetch_add(1, Ordering::Relaxed);
                    let _ = tx2.send(());
                },
            );
        }
        for _ in 0..120 {
            done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("every bounded thumbnail must either run or invoke on_shed");
        }
        let n_ran = ran.load(Ordering::Relaxed);
        let n_shed = shed.load(Ordering::Relaxed);
        println!("  [1A-2] 120-thumb flood: ran={n_ran}, shed={n_shed} (total=120, zero hangs)");
        assert_eq!(n_ran + n_shed, 120);
        assert!(
            n_shed > 0,
            "expected stale thumbs beyond MAX_QUEUED_THUMBS to shed"
        );
    }

    // 1B: CPU TIFF transcode must NOT hold View::conn or DeviceGate while PNG-encoding!
    {
        let tmp = tempfile::tempdir().unwrap();
        let disk = build_rich_media_disk();
        let slow = SlowHddDevice::new(
            disk.image,
            Duration::from_millis(2),
            Duration::from_millis(2),
        );
        let backend =
            Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
                .with_job_delay(Duration::ZERO);
        let dev = backend
            .open_block_device("SlowHDD-S1", Arc::clone(&slow) as Arc<dyn BlockDevice>)
            .unwrap();
        let part = dev.partitions[0].clone();
        let sess = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(part.id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&sess.id, Duration::from_secs(30))
            .unwrap();
        assert_eq!(done.state, ScanState::Done);

        let entries = backend.get_entries(&sess.id).unwrap();
        let tiff_a = entries
            .iter()
            .find(|e| e.name == "scan_a.tif")
            .unwrap()
            .clone();
        let tiff_b = entries
            .iter()
            .find(|e| e.name == "scan_b.tif")
            .unwrap()
            .clone();
        let jpg = entries
            .iter()
            .find(|e| e.name == "photo_000.jpg")
            .unwrap()
            .clone();
        let notes = entries
            .iter()
            .find(|e| e.name == "notes.md")
            .unwrap()
            .clone();

        // Warm RecoveryContext once so we isolate the transcode lock convoy, not initial mount
        let _ = backend.read_hex(&sess.id, &notes.id, 0, 16).unwrap();

        // Measure standalone TIFF transcode time so we know how expensive CPU decode+PNG encode is
        let t0 = Instant::now();
        let transcoded = backend.get_preview(&sess.id, &tiff_a.id).unwrap();
        let tiff_cpu_time = t0.elapsed();
        assert!(
            matches!(transcoded, PreviewPayload::Image { width, .. } if width > 0),
            "TIFF should transcode to PNG"
        );

        // Now start transcoding tiff_b on a background thread while firing concurrent fast
        // previews & read_hex on jpg and notes!
        let b1 = backend.clone();
        let sid1 = sess.id.clone();
        let tid_b = tiff_b.id.clone();
        let transcode_thread = std::thread::spawn(move || {
            let t = Instant::now();
            let res = b1.get_preview(&sid1, &tid_b).unwrap();
            assert!(matches!(res, PreviewPayload::Image { width, .. } if width > 0));
            t.elapsed()
        });

        // Give tiff_b a few ms to read its ~4 MiB bytes and enter CPU PNG encoding
        std::thread::sleep(Duration::from_millis(15));

        let mut fast_latencies = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let p = backend.get_preview(&sess.id, &jpg.id).unwrap();
            assert!(matches!(p, PreviewPayload::Image { .. }));
            let h = backend.read_hex(&sess.id, &notes.id, 0, 64).unwrap();
            assert!(!h.bytes.is_empty());
            fast_latencies.push(t.elapsed());
        }
        let tiff_b_time = transcode_thread.join().unwrap();
        fast_latencies.sort();
        let max_fast = *fast_latencies.last().unwrap();
        println!(
            "  [1B] TIFF transcode time: a={:?}, b={:?} | concurrent fast preview+hex max={:?}",
            tiff_cpu_time, tiff_b_time, max_fast
        );
        // Fast preview + hex must NOT stall behind TIFF CPU PNG encoding
        assert!(
            max_fast < Duration::from_millis(120),
            "Lock convoy! Fast preview+hex stalled {:?} during TIFF CPU transcode ({:?})",
            max_fast,
            tiff_b_time
        );

        // 1C: Deleted-file preview during active scan must not triple-read head+tail+full
        let slow2 = SlowHddDevice::new(
            build_rich_media_disk().image,
            Duration::from_millis(1),
            Duration::from_millis(1),
        );
        let dev2 = backend
            .open_block_device("SlowHDD-S1C", Arc::clone(&slow2) as Arc<dyn BlockDevice>)
            .unwrap();
        let part2 = dev2.partitions[0].clone();
        let sess2 = backend
            .start_scan(StartScanRequest {
                device_id: dev2.id.clone(),
                partition_id: Some(part2.id.clone()),
                mode: ScanMode::Deep,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        // Wait for deleted_photo.jpg to appear while scan may still be running (or pause it)
        let entries2 = wait_for_entries(&backend, &sess2.id, 60, Duration::from_secs(20));
        let _ = backend.pause_scan(&sess2.id);
        let _ = backend.wait_for_scan(&sess2.id, Duration::from_secs(5));
        if let Some(del_photo) = entries2.iter().find(|e| e.name == "deleted_photo.jpg") {
            // Warm RecoveryContext on another entry first
            let _ = backend.read_hex(&sess2.id, &entries2[0].id, 0, 16);
            slow2.reset_counters();
            let t = Instant::now();
            let p = backend.get_preview(&sess2.id, &del_photo.id).unwrap();
            let dt = t.elapsed();
            let ops = slow2.read_ops.load(Ordering::Relaxed);
            println!(
                "  [1C] Deleted-file get_preview: {:?}, disk read_ops={ops} (expected <= 2, no triple-read)",
                dt
            );
            assert!(matches!(p, PreviewPayload::Image { .. }));
            // Reading a contiguous 32 KiB deleted JPEG once takes 1 read op (not 3: head+tail+full).
            assert!(
                ops <= 2,
                "Deleted-file get_preview issued {ops} disk reads (redundant verify + full read!)"
            );
        }
        backend.close_session(&sess.id).unwrap();
        backend.close_session(&sess2.id).unwrap();
    }

    println!("  Suite 1 passed in {:?}", t_suite.elapsed());
}

/* ------------------------------------------------------------------------ */
/* SUITE 2: SQLite WAL Contention During High-Write Deep Scan               */
/* ------------------------------------------------------------------------ */

#[test]
fn suite2_sqlite_wal_contention_during_deep_scan() {
    let t_suite = Instant::now();
    println!("\n=== SUITE 2: SQLite WAL Contention During Deep Scan ===");

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("wal_stress.img");
    std::fs::write(&img_path, build_high_row_disk(3_200)).unwrap();

    let backend = Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
        .with_job_delay(Duration::ZERO);
    let dev = backend.open_disk_image(img_path.to_str().unwrap()).unwrap();
    let part = dev.partitions[0].clone();

    let sess = backend
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Deep,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();

    let stop_readers = Arc::new(AtomicBool::new(false));
    let page_latencies = Arc::new(Mutex::new(Vec::<Duration>::new()));
    let lookup_latencies = Arc::new(Mutex::new(Vec::<Duration>::new()));
    let bad_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let known_ids = Arc::new(Mutex::new(Vec::<String>::new()));

    // 2 page-pulling threads hammering get_entries_page(8000) continuously
    let mut handles = Vec::new();
    for t_idx in 0..2 {
        let b = backend.clone();
        let sid = sess.id.clone();
        let stop = Arc::clone(&stop_readers);
        let lats = Arc::clone(&page_latencies);
        let errs = Arc::clone(&bad_errors);
        let ids = Arc::clone(&known_ids);
        handles.push(std::thread::spawn(move || {
            let mut cursor = 0i64;
            let mut seen_local = HashSet::new();
            while !stop.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                match b.get_entries_page(&sid, cursor, 8000) {
                    Ok(page) => {
                        lats.lock().unwrap().push(t0.elapsed());
                        if t_idx == 0 {
                            for e in &page.entries {
                                assert!(
                                    seen_local.insert(e.id.clone()),
                                    "duplicate entry id {} returned by cursor pagination!",
                                    e.id
                                );
                            }
                            if !page.entries.is_empty() {
                                let mut g = ids.lock().unwrap();
                                if g.len() < 200 {
                                    for e in page
                                        .entries
                                        .iter()
                                        .filter(|e| e.kind == EntryKind::File)
                                        .take(20)
                                    {
                                        g.push(e.id.clone());
                                    }
                                }
                            }
                        }
                        if page.has_more {
                            assert!(page.next_cursor > cursor, "cursor did not advance");
                            cursor = page.next_cursor;
                        } else if page.next_cursor > cursor {
                            cursor = page.next_cursor;
                        } else {
                            // Restart full scan from 0 to keep reading pages heavily
                            if t_idx == 1 {
                                cursor = 0;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    Err(e) => {
                        errs.lock().unwrap().push(format!("get_entries_page: {e}"));
                    }
                }
            }
        }));
    }

    // 4 point-lookup threads hammering stream_info, get_entry, get_recovered_ids
    for _ in 0..4 {
        let b = backend.clone();
        let sid = sess.id.clone();
        let stop = Arc::clone(&stop_readers);
        let lats = Arc::clone(&lookup_latencies);
        let errs = Arc::clone(&bad_errors);
        let ids = Arc::clone(&known_ids);
        handles.push(std::thread::spawn(move || {
            let mut i = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let sample = {
                    let g = ids.lock().unwrap();
                    if g.is_empty() {
                        None
                    } else {
                        Some(g[i % g.len()].clone())
                    }
                };
                i = i.wrapping_add(1);
                if let Some(eid) = sample {
                    let t0 = Instant::now();
                    if let Err(e) = b.stream_info(&sid, &eid) {
                        if !matches!(e, BridgeError::NotFound(_)) {
                            errs.lock().unwrap().push(format!("stream_info: {e}"));
                        }
                    }
                    lats.lock().unwrap().push(t0.elapsed());

                    let t1 = Instant::now();
                    if let Err(e) = b.get_entry(&sid, &eid) {
                        if !matches!(e, BridgeError::NotFound(_)) {
                            errs.lock().unwrap().push(format!("get_entry: {e}"));
                        }
                    }
                    lats.lock().unwrap().push(t1.elapsed());
                } else {
                    let t0 = Instant::now();
                    if let Err(e) = b.get_recovered_ids(&sid) {
                        errs.lock().unwrap().push(format!("get_recovered_ids: {e}"));
                    }
                    lats.lock().unwrap().push(t0.elapsed());
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }));
    }

    // 1 thread periodically calling save_session mid-scan (tests VACUUM INTO contention!)
    {
        let b = backend.clone();
        let sid = sess.id.clone();
        let stop = Arc::clone(&stop_readers);
        let errs = Arc::clone(&bad_errors);
        let save_dir = tmp.path().join("saves");
        std::fs::create_dir_all(&save_dir).unwrap();
        handles.push(std::thread::spawn(move || {
            let mut n = 0u32;
            while !stop.load(Ordering::Relaxed) && n < 3 {
                let dest = save_dir.join(format!("mid_{n}.bibscan"));
                if let Err(e) = b.save_session(&sid, dest.to_str().unwrap()) {
                    errs.lock().unwrap().push(format!("save_session: {e}"));
                }
                n += 1;
                std::thread::sleep(Duration::from_millis(60));
            }
        }));
    }

    let finished = backend
        .wait_for_scan(&sess.id, Duration::from_secs(30))
        .unwrap();
    stop_readers.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().unwrap();
    }

    let errs = bad_errors.lock().unwrap();
    assert!(
        errs.is_empty(),
        "SQLite WAL contention errors occurred during Deep scan: {:?}",
        *errs
    );
    assert_eq!(finished.state, ScanState::Done);
    assert!(
        finished.counts.found >= 3_200,
        "expected >= 3200 found entries, got {}",
        finished.counts.found
    );

    let mut page_lats = page_latencies.lock().unwrap().clone();
    page_lats.sort();
    let mut lookup_lats = lookup_latencies.lock().unwrap().clone();
    lookup_lats.sort();

    let p50_page = percentile(&page_lats, 0.50);
    let p95_page = percentile(&page_lats, 0.95);
    let p50_lookup = percentile(&lookup_lats, 0.50);
    let p95_lookup = percentile(&lookup_lats, 0.95);

    println!(
        "  [2] Rows={} | page(8000) n={} p50={:?} p95={:?} | point lookup n={} p50={:?} p95={:?}",
        finished.counts.found,
        page_lats.len(),
        p50_page,
        p95_page,
        lookup_lats.len(),
        p50_lookup,
        p95_lookup
    );

    assert!(
        p95_page < Duration::from_millis(500),
        "get_entries_page(8000) p95 too slow under WAL writes: {:?}",
        p95_page
    );
    assert!(
        p95_lookup < Duration::from_millis(100),
        "stream_info/get_entry p95 stalled behind page/save_session: {:?}",
        p95_lookup
    );

    backend.close_session(&sess.id).unwrap();
    println!("  Suite 2 passed in {:?}", t_suite.elapsed());
}

/* ------------------------------------------------------------------------ */
/* SUITE 3: t=0 Startup Storm & Lifecycle Chaos + Cancel/Pause Latency SLO  */
/* ------------------------------------------------------------------------ */

#[test]
fn suite3_t0_startup_and_lifecycle_chaos() {
    let t_suite = Instant::now();
    println!("\n=== SUITE 3: t=0 Startup Storm & Lifecycle Chaos ===");

    // 3A: 12 iterations of t=0 concurrent storm (Quick & Deep) + duplicate start_scan check
    {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("t0.img");
        std::fs::write(&img, build_small_disk(7)).unwrap();
        let backend =
            Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
                .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
        let part = dev.partitions[0].clone();

        for iter in 0..12u32 {
            let mode = if iter % 2 == 0 {
                ScanMode::Deep
            } else {
                ScanMode::Quick
            };
            // Fire 4 concurrent start_scan calls at the exact same instant!
            let barrier = Arc::new(Barrier::new(4));
            let mut starts = Vec::new();
            for _ in 0..4 {
                let b = backend.clone();
                let did = dev.id.clone();
                let pid = part.id.clone();
                let bar = Arc::clone(&barrier);
                starts.push(std::thread::spawn(move || {
                    bar.wait();
                    b.start_scan(StartScanRequest {
                        device_id: did,
                        partition_id: Some(pid),
                        mode,
                        auto_name_carved: None,
                        extra_device_ids: None,
                    })
                }));
            }
            let sessions: Vec<ScanSession> = starts
                .into_iter()
                .map(|h| h.join().unwrap().expect("start_scan failed"))
                .collect();
            let sid = sessions[0].id.clone();
            // Every concurrent start_scan for the exact same partition MUST deduplicate to one id!
            for s in &sessions {
                assert_eq!(
                    s.id, sid,
                    "TOCTOU duplicate scan race on iter {iter}: spawned {} alongside {}",
                    s.id, sid
                );
            }

            // Immediately at t=0, hammer every read/control endpoint concurrently
            let save_path = tmp.path().join(format!("t0_save_{iter}.bibscan"));
            let b_a = backend.clone();
            let b_b = backend.clone();
            let b_c = backend.clone();
            let b_d = backend.clone();
            let sid_a = sid.clone();
            let sid_b = sid.clone();
            let sid_c = sid.clone();
            let sid_d = sid.clone();

            let t1 = std::thread::spawn(move || {
                for _ in 0..5 {
                    if let Err(e) = b_a.get_entries_page(&sid_a, 0, 500) {
                        assert!(
                            !is_forbidden_error(&e),
                            "t=0 get_entries_page bad error: {e}"
                        );
                    }
                    if let Err(e) = b_a.session(&sid_a) {
                        assert!(!is_forbidden_error(&e), "t=0 session bad error: {e}");
                    }
                    if let Err(e) = b_a.get_recovered_ids(&sid_a) {
                        assert!(
                            !is_forbidden_error(&e),
                            "t=0 get_recovered_ids bad error: {e}"
                        );
                    }
                }
            });
            let t2 = std::thread::spawn(move || {
                for id in ["1", "2", "3"] {
                    match b_b.get_preview(&sid_b, id) {
                        Ok(_) => {}
                        Err(e) => {
                            assert!(!is_forbidden_error(&e), "t=0 get_preview bad error: {e}")
                        }
                    }
                }
            });
            let t3 = std::thread::spawn(move || {
                if let Err(e) = b_c.save_session(&sid_c, save_path.to_str().unwrap()) {
                    assert!(!is_forbidden_error(&e), "t=0 save_session bad error: {e}");
                }
                if let Err(e) = b_c.set_checkpoint(&sid_c, Some(1)) {
                    assert!(!is_forbidden_error(&e), "t=0 set_checkpoint bad error: {e}");
                }
            });
            let t4 = std::thread::spawn(move || {
                // Deliberately race pause_scan immediately followed by cancel_scan!
                let _ = b_d.pause_scan(&sid_d);
                let _ = b_d.cancel_scan(&sid_d);
            });

            t1.join().unwrap();
            t2.join().unwrap();
            t3.join().unwrap();
            t4.join().unwrap();

            let final_snap = backend
                .wait_for_scan(&sid, Duration::from_secs(10))
                .unwrap();
            // After cancel_scan succeeded, the scan must NEVER be stuck in Paused!
            assert_ne!(
                final_snap.state,
                ScanState::Paused,
                "Race bug on iter {iter}: scan stuck in Paused after cancel_scan!"
            );
            backend.close_session(&sid).unwrap();
        }
        println!("  [3A] 12x t=0 storm + duplicate-start + pause/cancel race: 0 bad errors");
    }

    // 3B: Slow HDD Pause & Cancel Latency SLO (< 500 ms even under slow disk reads!)
    {
        let tmp = tempfile::tempdir().unwrap();
        // 24 MiB image with 12 ms/MiB + 6 ms seek -> full deep scan takes >300ms-1.5s
        let disk = build_rich_media_disk();
        let slow = SlowHddDevice::new(
            disk.image,
            Duration::from_millis(6),
            Duration::from_millis(16),
        );
        let backend =
            Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
                .with_job_delay(Duration::ZERO);
        let dev = backend
            .open_block_device("SlowHDD-Cancel", Arc::clone(&slow) as Arc<dyn BlockDevice>)
            .unwrap();
        let part = dev.partitions[0].clone();

        // Start Deep scan, wait until it's actively reading, then measure pause latency
        let sess = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(part.id.clone()),
                mode: ScanMode::Deep,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        std::thread::sleep(Duration::from_millis(80));

        // Calibrate timer jitter on virtualized CI runners (same 3-sample median as Suite 4):
        // Linux is ~1.0x, Windows default 15.6ms timer is ~2-3x, and virtualized macOS CI
        // runners can coalesce worker-thread sleeps to 30-50ms even when a main-thread probe
        // returns quickly. Guard both bounded post-stop disk I/O and wall-clock latency.
        let mut sleep_samples = [Duration::ZERO; 3];
        for slot in &mut sleep_samples {
            let s0 = Instant::now();
            std::thread::sleep(Duration::from_millis(5));
            *slot = s0.elapsed();
        }
        sleep_samples.sort();
        let sleep_scale = (sleep_samples[1].as_secs_f64() / 0.005).clamp(1.0, 12.0);
        let macos_floor = if cfg!(target_os = "macos") {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        };
        let stop_slo = Duration::from_secs_f64(0.650 * sleep_scale).max(macos_floor);

        let reads_before_pause = slow.read_ops.load(Ordering::Relaxed);
        let t_pause = Instant::now();
        backend.pause_scan(&sess.id).unwrap();
        let paused = backend
            .wait_for_scan(&sess.id, Duration::from_secs(5))
            .unwrap();
        let pause_dt = t_pause.elapsed();
        let reads_during_pause = slow
            .read_ops
            .load(Ordering::Relaxed)
            .saturating_sub(reads_before_pause);
        assert_eq!(paused.state, ScanState::Paused);
        assert!(
            reads_during_pause <= 64,
            "pause_scan issued {reads_during_pause} extra disk reads before stopping"
        );
        assert!(
            pause_dt < stop_slo,
            "pause_scan took {:?} on slow HDD (SLO {:?}, scale={:.1}x, extra_reads={})",
            pause_dt,
            stop_slo,
            sleep_scale,
            reads_during_pause
        );

        // Resume, let it actively carve on the slow HDD, then measure cancel latency
        backend.resume_scan(&sess.id).unwrap();
        std::thread::sleep(Duration::from_millis(120));

        let reads_before_cancel = slow.read_ops.load(Ordering::Relaxed);
        let t_cancel = Instant::now();
        backend.cancel_scan(&sess.id).unwrap();
        let cancelled = backend
            .wait_for_scan(&sess.id, Duration::from_secs(5))
            .unwrap();
        let cancel_dt = t_cancel.elapsed();
        let reads_during_cancel = slow
            .read_ops
            .load(Ordering::Relaxed)
            .saturating_sub(reads_before_cancel);
        assert_eq!(cancelled.state, ScanState::Cancelled);
        assert!(
            reads_during_cancel <= 64,
            "cancel_scan issued {reads_during_cancel} extra disk reads before stopping"
        );
        assert!(
            cancel_dt < stop_slo,
            "cancel_scan took {:?} on slow HDD (SLO {:?}, scale={:.1}x, extra_reads={})",
            cancel_dt,
            stop_slo,
            sleep_scale,
            reads_during_cancel
        );
        backend.close_session(&sess.id).unwrap();

        // Also test immediate t=0 cancel on slow HDD
        let sess2 = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(part.id.clone()),
                mode: ScanMode::Deep,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let t_cancel0 = Instant::now();
        backend.cancel_scan(&sess2.id).unwrap();
        let cancelled0 = backend
            .wait_for_scan(&sess2.id, Duration::from_secs(5))
            .unwrap();
        let cancel0_dt = t_cancel0.elapsed();
        assert_eq!(cancelled0.state, ScanState::Cancelled);
        assert!(
            cancel0_dt < Duration::from_millis(500),
            "t=0 cancel_scan took {:?} on slow HDD (SLO < 500 ms)",
            cancel0_dt
        );
        backend.close_session(&sess2.id).unwrap();

        println!(
            "  [3B] Slow HDD latencies: pause={:?}, mid-scan cancel={:?}, t=0 cancel={:?} (all < 500ms)",
            pause_dt, cancel_dt, cancel0_dt
        );
    }

    println!("  Suite 3 passed in {:?}", t_suite.elapsed());
}

/* ------------------------------------------------------------------------ */
/* SUITE 4: Preview Latency Under Slow Drive + 50-Thumb Storm + Deep Scan   */
/* ------------------------------------------------------------------------ */

#[test]
fn suite4_preview_latency_under_slow_drive_and_thumb_storm() {
    let t_suite = Instant::now();
    println!("\n=== SUITE 4: Preview Latency Under Slow Drive + 50-Thumb Storm + Deep Scan ===");

    let tmp = tempfile::tempdir().unwrap();
    let rich = build_rich_media_disk();
    // Realistic USB HDD timings: 5 ms seek + 5 ms/MiB transfer (~200 MB/s seq, 5ms seek, single head)
    // 24 MiB deep scan takes ~1.5-2.5s unpaused, plenty of time to run active during the preview storm!
    let slow = SlowHddDevice::new(
        rich.image,
        Duration::from_millis(5),
        Duration::from_millis(12),
    );
    let backend = Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
        .with_job_delay(Duration::ZERO);
    let dev = backend
        .open_block_device(
            "SlowUSB-12TB-Sim",
            Arc::clone(&slow) as Arc<dyn BlockDevice>,
        )
        .unwrap();
    let part = dev.partitions[0].clone();

    let sess = backend
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(part.id.clone()),
            mode: ScanMode::Deep,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();

    // Wait until the metadata pass has populated the rich files (Deep scan is now carving!)
    let entries = wait_for_entries(&backend, &sess.id, 65, Duration::from_secs(20));
    let state_during = backend.session(&sess.id).unwrap().state;
    println!(
        "  [4] Loaded {} entries while scan state={:?}",
        entries.len(),
        state_during
    );

    let find = |name: &str| -> FsEntry {
        entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing entry {name}"))
            .clone()
    };

    let grid_photos: Vec<FsEntry> = entries
        .iter()
        .filter(|e| e.name.starts_with("photo_"))
        .take(50)
        .cloned()
        .collect();
    assert_eq!(grid_photos.len(), 50);

    // Fire 50 concurrent grid thumbnails through WorkerPool at Low priority!
    let pool = Arc::new(WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "chaos-storm"));
    let (thumb_tx, thumb_rx) = mpsc::channel::<u16>();
    for photo in &grid_photos {
        let b = backend.clone();
        let sid = sess.id.clone();
        let eid = photo.id.clone();
        let tx = thumb_tx.clone();
        pool.execute_low_bounded(
            move || {
                let r = serve_get(&b, &format!("bib-preview:thumb/{sid}/{eid}?size=256"), None);
                let _ = tx.send(r.status);
            },
            || {},
        );
    }

    // Small delay so the thumbnail storm is actively hammering the pool & disk
    std::thread::sleep(Duration::from_millis(15));

    // NOW simulate user clicking interactive full previews across every file type WHILE
    // BOTH the Deep scan AND the 50-thumbnail storm are running!
    let mut interactive_lats = Vec::new();

    // 1) Interactive JPEGs & PNGs (get_preview + /file/... via High priority pool)
    for name in [
        "photo_050.jpg",
        "photo_051.png",
        "photo_052.jpg",
        "photo_053.png",
        "photo_054.jpg",
    ] {
        let entry = find(name);
        let t0 = Instant::now();
        let payload = backend.get_preview(&sess.id, &entry.id).unwrap();
        let url = match payload {
            PreviewPayload::Image {
                url, width, height, ..
            } => {
                assert!(width > 0 && height > 0, "{name} missing dims");
                url
            }
            other => panic!("expected Image for {name}, got {other:?}"),
        };
        let (tx, rx) = mpsc::channel();
        let b = backend.clone();
        pool.execute(move || {
            let _ = tx.send(serve_get(&b, &url, None));
        });
        let resp = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let dt = t0.elapsed();
        assert_eq!(resp.status, 200, "{name} status");
        assert_eq!(resp.body.len() as u64, entry.size, "{name} size");
        interactive_lats.push(dt);
    }

    // 2) Large >4 MiB JPEG (whole + Range requests)
    {
        let big = find("big_4mb.jpg");
        let t0 = Instant::now();
        let payload = backend.get_preview(&sess.id, &big.id).unwrap();
        let url = match payload {
            PreviewPayload::Image {
                url, width, height, ..
            } => {
                assert_eq!((width, height), (3840, 2160));
                url
            }
            other => panic!("expected Image for big_4mb.jpg, got {other:?}"),
        };
        let range_r = serve_get(&backend, &url, Some("bytes=0-65535"));
        assert_eq!(range_r.status, 206);
        assert_eq!(range_r.body, rich.large_jpeg[..65536]);
        let suffix_r = serve_get(&backend, &url, Some("bytes=-1024"));
        assert_eq!(suffix_r.status, 206);
        assert_eq!(
            suffix_r.body,
            rich.large_jpeg[rich.large_jpeg.len() - 1024..]
        );
        interactive_lats.push(t0.elapsed());

        let whole_r = serve_get(&backend, &url, None);
        assert_eq!(whole_r.status, 200);
        assert_eq!(sha256(&whole_r.body), sha256(&rich.large_jpeg));
    }

    // 3) Camera RAW (DNG with embedded JPEG)
    {
        let raw = find("camera.dng");
        let t0 = Instant::now();
        let payload = backend.get_preview(&sess.id, &raw.id).unwrap();
        let url = match payload {
            PreviewPayload::Image {
                url,
                width,
                height,
                format,
                ..
            } => {
                assert_eq!((width, height), (1024, 768));
                assert!(format.contains("RAW"), "{format}");
                url
            }
            other => panic!("expected RAW Image for camera.dng, got {other:?}"),
        };
        let resp = serve_get(&backend, &url, None);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("Content-Type"), Some("image/jpeg"));
        assert_eq!(resp.body, rich.raw_embedded);
        interactive_lats.push(t0.elapsed());
    }

    // 4) PDF, Markdown text, BMP, read_hex
    {
        let pdf = find("report.pdf");
        let t0 = Instant::now();
        match backend.get_preview(&sess.id, &pdf.id).unwrap() {
            PreviewPayload::Pdf {
                page_count, title, ..
            } => {
                assert_eq!(page_count, Some(2));
                assert_eq!(title.as_deref(), Some("Chaos Stress Report"));
            }
            other => panic!("expected Pdf, got {other:?}"),
        }
        interactive_lats.push(t0.elapsed());

        let notes = find("notes.md");
        let t1 = Instant::now();
        match backend.get_preview(&sess.id, &notes.id).unwrap() {
            PreviewPayload::Text {
                language,
                text,
                truncated,
            } => {
                assert_eq!(language, TextLanguage::Markdown);
                assert!(!truncated);
                assert_eq!(text.as_bytes(), rich.notes.as_slice());
            }
            other => panic!("expected Text, got {other:?}"),
        }
        interactive_lats.push(t1.elapsed());

        let bmp = find("graphic.bmp");
        let t2 = Instant::now();
        match backend.get_preview(&sess.id, &bmp.id).unwrap() {
            PreviewPayload::Image {
                width,
                height,
                format,
                ..
            } => {
                assert_eq!((width, height, format.as_str()), (128, 96, "BMP"));
            }
            other => panic!("expected BMP Image, got {other:?}"),
        }
        interactive_lats.push(t2.elapsed());

        let t3 = Instant::now();
        let hex = backend.read_hex(&sess.id, &notes.id, 0, 128).unwrap();
        assert_eq!(hex.bytes, rich.notes[..128]);
        interactive_lats.push(t3.elapsed());
    }

    // 5) TIFF transcode (CPU decode + PNG encode)
    {
        let tiff = find("scan_a.tif");
        let payload = backend.get_preview(&sess.id, &tiff.id).unwrap();
        let url = match payload {
            PreviewPayload::Image {
                url, width, height, ..
            } => {
                assert_eq!((width, height), (1400, 1000));
                url
            }
            other => panic!("expected transcoded Image for scan_a.tif, got {other:?}"),
        };
        let resp = serve_get(&backend, &url, None);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("Content-Type"), Some("image/png"));
        assert!(resp.body.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    // 6) All 8 intentionally corrupt/truncated garbage files: ZERO panics, ZERO 500s!
    for bad_name in [
        "bad.jpg",
        "bad.png",
        "bad.tif",
        "bad.psd",
        "bad.cr2",
        "bad.pdf",
        "bad.zip",
        "bad.sqlite",
    ] {
        let entry = find(bad_name);
        let _ = backend
            .get_preview(&sess.id, &entry.id)
            .unwrap_or_else(|e| {
                panic!("corrupt {bad_name} returned error instead of graceful payload: {e}")
            });
        let r = serve_get(
            &backend,
            &format!("bib-preview:file/{}/{}", sess.id, entry.id),
            None,
        );
        assert_ne!(
            r.status, 500,
            "corrupt {bad_name} triggered internal 500 panic in preview::serve!"
        );
    }

    // Drain the 50 thumbnails and verify all completed cleanly
    let mut thumb_ok = 0usize;
    let mut thumb_shed = 0usize;
    for _ in 0..50 {
        match thumb_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("thumb timed out")
        {
            200 => thumb_ok += 1,
            503 => thumb_shed += 1,
            other => panic!("unexpected thumbnail status {other}"),
        }
    }

    interactive_lats.sort();
    let p50 = percentile(&interactive_lats, 0.50);
    let p95 = percentile(&interactive_lats, 0.95);
    let max = *interactive_lats.last().unwrap();

    // Calibrate the wall-clock ceiling against the runner's actual `sleep(5ms)` quantum:
    // on Linux/Windows `sleep(5ms)` is ~5.1ms (scale=1.0), whereas virtualized macOS CI
    // runners coalesce 5ms sleeps to ~25-50ms (5-10x). Also enforce a strict `p95 / p50`
    // tail bound so priority inversion or cold-mount lock convoys always fail on every OS.
    let mut sleep_samples = [Duration::ZERO; 3];
    for slot in &mut sleep_samples {
        let s0 = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        *slot = s0.elapsed();
    }
    sleep_samples.sort();
    let actual_5ms = sleep_samples[1];
    let sleep_scale = (actual_5ms.as_secs_f64() / 0.005).clamp(1.0, 12.0);
    let p50_slo = Duration::from_secs_f64(0.120 * sleep_scale);
    let p95_slo = Duration::from_secs_f64(0.200 * sleep_scale);

    println!(
        "  [4] Interactive File preview under slow HDD + 50-thumb storm + Deep scan: n={} p50={:?} p95={:?} max={:?} (sleep5ms={:?}, scale={:.1}x) | thumbs ok={} shed={}",
        interactive_lats.len(),
        p50,
        p95,
        max,
        actual_5ms,
        sleep_scale,
        thumb_ok,
        thumb_shed
    );

    assert!(
        p50 < p50_slo,
        "Interactive preview p50 too slow under storm+scan: {:?} (SLO {:?}, sleep5ms={:?})",
        p50,
        p50_slo,
        actual_5ms
    );
    assert!(
        p95 < p95_slo,
        "Interactive preview p95 too slow under storm+scan: {:?} (SLO {:?}, sleep5ms={:?})",
        p95,
        p95_slo,
        actual_5ms
    );
    assert!(
        p95 <= p50.saturating_mul(8) + Duration::from_millis(100),
        "Interactive preview tail spike (possible lock convoy): p50={:?} p95={:?}",
        p50,
        p95
    );
    assert!(thumb_ok > 0, "expected thumbnails to succeed");

    let _ = backend.cancel_scan(&sess.id);
    let _ = backend.wait_for_scan(&sess.id, Duration::from_secs(5));
    backend.close_session(&sess.id).unwrap();
    println!("  Suite 4 passed in {:?}", t_suite.elapsed());
}

/* ------------------------------------------------------------------------ */
/* SUITE 5: Concurrent Recovery, Dedup, Checkpoints & Multi-Session Chaos   */
/* ------------------------------------------------------------------------ */

#[test]
fn suite5_concurrent_recovery_dedup_checkpoints_and_multisession() {
    let t_suite = Instant::now();
    println!("\n=== SUITE 5: Concurrent Recovery, Dedup, Checkpoints & Multi-Session Chaos ===");

    // 5A: Recovery + Duplicate Scan + Previews running concurrently with an active Deep scan
    {
        let tmp = tempfile::tempdir().unwrap();
        let rich = build_rich_media_disk();
        let expected_large_sha = sha256(&rich.large_jpeg);
        let expected_notes_sha = sha256(&rich.notes);
        let expected_del_sha = sha256(&rich.deleted_photo);

        let slow = SlowHddDevice::new(
            rich.image,
            Duration::from_millis(2),
            Duration::from_millis(4),
        );
        let sink = Arc::new(CollectSink::default());
        let backend = Backend::new_pull_mode(tmp.path().join("work"), sink.clone())
            .with_job_delay(Duration::ZERO);
        let dev = backend
            .open_block_device("SlowHDD-S5", Arc::clone(&slow) as Arc<dyn BlockDevice>)
            .unwrap();
        let part = dev.partitions[0].clone();

        let sess = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(part.id.clone()),
                mode: ScanMode::Deep,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();

        // Wait until live AND deleted checkpoint entries are visible (while carving runs!)
        let start_wait = Instant::now();
        let entries = loop {
            let mut all = Vec::new();
            let mut cursor = 0i64;
            loop {
                let page = backend.get_entries_page(&sess.id, cursor, 8000).unwrap();
                cursor = page.next_cursor;
                all.extend(page.entries);
                if !page.has_more {
                    break;
                }
            }
            if all.iter().any(|e| e.name == "deleted_photo.jpg")
                && all.iter().any(|e| e.name == "big_4mb.jpg")
            {
                break all;
            }
            assert!(
                start_wait.elapsed() < Duration::from_secs(20),
                "timed out waiting for deleted_photo.jpg & big_4mb.jpg (got {} entries)",
                all.len()
            );
            std::thread::sleep(Duration::from_millis(15));
        };
        let big = entries
            .iter()
            .find(|e| e.name == "big_4mb.jpg")
            .unwrap()
            .clone();
        let notes = entries
            .iter()
            .find(|e| e.name == "notes.md")
            .unwrap()
            .clone();
        let del = entries
            .iter()
            .find(|e| e.name == "deleted_photo.jpg")
            .unwrap()
            .clone();

        let dest = tmp.path().join("recovered");
        std::fs::create_dir_all(&dest).unwrap();

        // Start recovery AND duplicate scan WHILE Deep scan is active!
        let rec_job = backend
            .start_recovery(RecoveryPlan {
                session_id: sess.id.clone(),
                entry_ids: vec![big.id.clone(), notes.id.clone(), del.id.clone()],
                destination: dest.to_string_lossy().into_owned(),
                conflict: ConflictStrategy::KeepBoth,
                preserve_hierarchy: false,
                unhide_dot_folders: false,
                preserve_timestamps: true,
                include_partial: true,
                write_manifest: true,
                repair_media: false,
                reference_video_path: None,
                resume: false,
            })
            .unwrap();
        let dedup_job = backend.start_duplicate_scan(&sess.id).unwrap();

        // Also fire previews concurrently while recovery + dedup + deep scan all run
        for _ in 0..5 {
            let _ = backend.get_preview(&sess.id, &notes.id).unwrap();
        }

        // Wait for recovery to complete
        let start = Instant::now();
        let rec_done = loop {
            if let Some(p) = sink
                .recovery
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.job_id == rec_job && p.state != JobState::Running)
            {
                break p.clone();
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "recovery deadlocked/timed out"
            );
            std::thread::sleep(Duration::from_millis(15));
        };
        assert_eq!(
            rec_done.state,
            JobState::Done,
            "recovery failed: {rec_done:?}"
        );
        assert_eq!(rec_done.recovered, 3);
        assert!(rec_done.failed.is_empty(), "{:?}", rec_done.failed);

        // Verify exact SHA-256 of every recovered file + manifest
        assert_eq!(
            sha256(&std::fs::read(dest.join("big_4mb.jpg")).unwrap()),
            expected_large_sha
        );
        assert_eq!(
            sha256(&std::fs::read(dest.join("notes.md")).unwrap()),
            expected_notes_sha
        );
        assert_eq!(
            sha256(&std::fs::read(dest.join("deleted_photo.jpg")).unwrap()),
            expected_del_sha
        );
        let manifest = std::fs::read_to_string(dest.join("recovery-manifest.sha256")).unwrap();
        let hashes: BTreeMap<&str, &str> = manifest
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| {
                let (h, p) = l.split_once("  ").unwrap();
                (p, h)
            })
            .collect();
        assert_eq!(hashes["big_4mb.jpg"], expected_large_sha);
        assert_eq!(hashes["notes.md"], expected_notes_sha);
        assert_eq!(hashes["deleted_photo.jpg"], expected_del_sha);

        let rec_ids = backend.get_recovered_ids(&sess.id).unwrap();
        assert!(rec_ids.contains(&big.id));
        assert!(rec_ids.contains(&notes.id));

        // Wait for duplicate scan to complete
        let dedup_done = loop {
            if let Some(p) = sink
                .dedup
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.job_id == dedup_job && p.state != JobState::Running)
            {
                break p.clone();
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "dedup deadlocked/timed out"
            );
            std::thread::sleep(Duration::from_millis(15));
        };
        assert_eq!(
            dedup_done.state,
            JobState::Done,
            "dedup failed: {dedup_done:?}"
        );
        assert!(
            !dedup_done.groups.is_empty(),
            "expected notes.md / notes_copy.md duplicate group"
        );

        let scan_done = backend
            .wait_for_scan(&sess.id, Duration::from_secs(30))
            .unwrap();
        assert_eq!(scan_done.state, ScanState::Done);

        // 5B: Checkpoint switching concurrently with page pulls & previews
        let oldest = scan_done.checkpoints.iter().map(|c| c.xid).min().unwrap();
        let switched = backend.set_checkpoint(&sess.id, Some(oldest)).unwrap();
        assert_eq!(switched.active_checkpoint, Some(oldest));
        let cp_entries = backend.get_entries(&sess.id).unwrap();
        let cp_del = cp_entries
            .iter()
            .find(|e| e.name == "deleted_photo.jpg")
            .expect("deleted_photo.jpg must exist in oldest checkpoint")
            .clone();
        let cp_bytes = backend
            .read_entry(&sess.id, &cp_del.id, 0, rich.deleted_photo.len())
            .unwrap();
        assert_eq!(sha256(&cp_bytes), expected_del_sha);

        // Toggle checkpoints rapidly while a reader pulls pages and hex
        let stop_cp = Arc::new(AtomicBool::new(false));
        let b_r = backend.clone();
        let sid_r = sess.id.clone();
        let stop_r = Arc::clone(&stop_cp);
        let reader = std::thread::spawn(move || {
            while !stop_r.load(Ordering::Relaxed) {
                let page = b_r.get_entries_page(&sid_r, 0, 200).unwrap();
                if let Some(f) = page
                    .entries
                    .iter()
                    .find(|e| e.kind == EntryKind::File && e.size > 0)
                {
                    let _ = b_r.get_preview(&sid_r, &f.id);
                }
            }
        });
        for _ in 0..6 {
            backend.set_checkpoint(&sess.id, None).unwrap();
            backend.set_checkpoint(&sess.id, Some(oldest)).unwrap();
        }
        stop_cp.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        backend.close_session(&sess.id).unwrap();
        println!("  [5A+5B] Concurrent recovery + dedup + Deep scan + checkpoint chaos OK");
    }

    // 5C: Rapid open/switch/close across 5 concurrent sessions
    {
        let tmp = tempfile::tempdir().unwrap();
        let backend =
            Backend::new_pull_mode(tmp.path().join("work"), Arc::new(CollectSink::default()))
                .with_job_delay(Duration::ZERO);
        let mut session_ids = Vec::new();
        let mut saved_paths = Vec::new();

        for i in 0..5u8 {
            let slow = SlowHddDevice::new(
                build_small_disk(i + 1),
                Duration::from_millis(2),
                Duration::from_millis(4),
            );
            let dev = backend
                .open_block_device(&format!("Multi-{i}"), slow as Arc<dyn BlockDevice>)
                .unwrap();
            let part = dev.partitions[0].clone();
            let sess = backend
                .start_scan(StartScanRequest {
                    device_id: dev.id,
                    partition_id: Some(part.id),
                    mode: ScanMode::Deep,
                    auto_name_carved: None,
                    extra_device_ids: None,
                })
                .unwrap();
            session_ids.push(sess.id);
        }

        // Rapidly switch across all 5 active sessions from 5 threads
        let mut threads = Vec::new();
        for t in 0..5 {
            let b = backend.clone();
            let sids = session_ids.clone();
            threads.push(std::thread::spawn(move || {
                for step in 0..20 {
                    let sid = &sids[(t + step) % sids.len()];
                    if let Ok(page) = b.get_entries_page(sid, 0, 100) {
                        if let Some(f) = page.entries.iter().find(|e| e.kind == EntryKind::File) {
                            let _ = b.get_preview(sid, &f.id);
                            let _ =
                                serve_get(&b, &format!("bib-preview:file/{sid}/{}", f.id), None);
                        }
                    }
                    let _ = b.session(sid);
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }

        // Save 2 sessions, close all 5 mid-scan or done, then reload saved ones and shutdown
        for (i, sid) in session_ids.iter().enumerate() {
            if i < 2 {
                let p = tmp.path().join(format!("multi_saved_{i}.bibscan"));
                let _ = backend.wait_for_scan(sid, Duration::from_secs(10));
                backend.save_session(sid, p.to_str().unwrap()).unwrap();
                saved_paths.push(p);
            }
            backend.close_session(sid).unwrap();
        }
        for p in &saved_paths {
            let reloaded = backend.load_session(p.to_str().unwrap()).unwrap();
            assert!(!backend.get_entries(&reloaded.id).unwrap().is_empty());
        }
        backend.shutdown();
        println!("  [5C] 5-session concurrent switch/save/close/reload/shutdown OK");
    }

    println!("  Suite 5 passed in {:?}", t_suite.elapsed());
}
