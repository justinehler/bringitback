//! End-to-end Wave 2 tests covering `$LogFile` mining, WOF (XPRESS4K + LZX) transparent
//! decompression, OneDrive / Cloud Files stub detection, offline VSS snapshots via
//! `history_points()`, ESD-USB partial-overwrite reconstruction, and `FOUND.000` / `.CHK`
//! splitting + journal correlation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;

use bib_fs::{
    conformance, FilesystemDriver, FsEntry, HistoryKind, MountedFs, RecoveryHealth, ScanEvent,
    ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::layout::*;
use common::*;
use fs_ntfs::attr::{
    WofAlgorithm, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_PROVIDER_VERSION_1, IO_REPARSE_TAG_CLOUD_2, IO_REPARSE_TAG_ONEDRIVE, IO_REPARSE_TAG_WOF,
    WOF_PROVIDER_FILE, WOF_VERSION_1,
};
use fs_ntfs::chk_recovery::analyze_chk_files_on_volume;
use fs_ntfs::esd_recovery::{detect_esd_overwrite, reconstruct_esd_ntfs};
use fs_ntfs::fixup::protect;
use fs_ntfs::logfile::{
    op as log_op, LFS_RECORD_HEADER_SIZE, LFS_RECORD_TYPE_CLIENT, RCRD_MAGIC, RSTR_MAGIC,
};
use fs_ntfs::vss::{
    catalog_entry_type, record_type as vss_rt, VSS_BLOCK_HEADER_SIZE, VSS_BLOCK_SIZE,
    VSS_CATALOG_ENTRY_SIZE, VSS_IDENTIFIER, VSS_VOLUME_HEADER_OFFSET,
};
use fs_ntfs::wof::{lzx_e8_preprocess, LZX_E8_FILESIZE, WOF_STREAM_NAME};
use fs_ntfs::{NtfsDriver, NtfsFs};

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 777];
    loop {
        let n = fs
            .read_entry_at(e, out.len() as u64, &mut buf)
            .expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, e.size);
    out
}

fn scan_entries(fs: &dyn MountedFs, opts: &ScanOptions) -> (Vec<FsEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    (entries, warnings)
}

fn wof_reparse_value(algo: WofAlgorithm) -> Vec<u8> {
    let mut v = vec![0u8; 24];
    v[0..4].copy_from_slice(&IO_REPARSE_TAG_WOF.to_le_bytes());
    v[4..6].copy_from_slice(&16u16.to_le_bytes());
    v[8..12].copy_from_slice(&WOF_VERSION_1.to_le_bytes());
    v[12..16].copy_from_slice(&WOF_PROVIDER_FILE.to_le_bytes());
    v[16..20].copy_from_slice(&FILE_PROVIDER_VERSION_1.to_le_bytes());
    v[20..24].copy_from_slice(&(algo as u32).to_le_bytes());
    v
}

/// Minimal valid XPRESS Huffman encoder (fixed 9-bit canonical codewords, RLE matches).
fn encode_xpress_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x99u8; 256];
    let mut tokens: Vec<(u32, u32, Option<u8>)> = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if i > 0 {
            let prev = data[i - 1];
            let mut run = 0usize;
            while i + run < data.len() && data[i + run] == prev && run < 200 {
                run += 1;
            }
            if run >= 3 {
                let rem = run - 3;
                if rem < 15 {
                    tokens.push((256 + rem as u32, 9, None));
                } else {
                    tokens.push((256 + 15, 9, Some((rem - 15) as u8)));
                }
                i += run;
                continue;
            }
        }
        tokens.push((u32::from(data[i]), 9, None));
        i += 1;
    }
    tokens.push((256, 9, None));

    let mut word_slots: Vec<usize> = Vec::new();
    let mut word_vals: Vec<u16> = Vec::new();
    let mut bits: u64 = 0;
    let mut nbits: u32 = 0;
    let mut extra: i32 = 16;

    for (val, count, raw_byte) in tokens {
        while word_slots.len() < 2 {
            word_slots.push(out.len());
            out.extend_from_slice(&[0, 0]);
        }
        bits = (bits << count) | u64::from(val & ((1u32 << count) - 1));
        nbits += count;
        while nbits >= 16 {
            nbits -= 16;
            word_vals.push((bits >> nbits) as u16);
        }
        extra -= count as i32;
        while extra < 0 {
            word_slots.push(out.len());
            out.extend_from_slice(&[0, 0]);
            extra += 16;
        }
        if let Some(b) = raw_byte {
            out.push(b);
        }
    }
    if nbits > 0 {
        word_vals.push((bits << (16 - nbits)) as u16);
    }
    while word_vals.len() > word_slots.len() {
        word_slots.push(out.len());
        out.extend_from_slice(&[0, 0]);
    }
    for (slot, val) in word_slots.iter().zip(word_vals.iter()) {
        out[*slot..*slot + 2].copy_from_slice(&val.to_le_bytes());
    }
    out
}

/// Minimal valid LZX verbatim-block chunk encoder (32 KiB chunk with E8 preprocessing).
fn encode_lzx_verbatim_chunk(plain: &[u8]) -> Vec<u8> {
    let mut data = plain.to_vec();
    lzx_e8_preprocess(&mut data, LZX_E8_FILESIZE);

    struct W {
        out: Vec<u8>,
        bitbuf: u32,
        nbits: u32,
    }
    impl W {
        fn write_bits(&mut self, val: u32, n: u32) {
            if n == 0 {
                return;
            }
            self.bitbuf = (self.bitbuf << n) | (val & ((1u32 << n) - 1));
            self.nbits += n;
            while self.nbits >= 16 {
                self.nbits -= 16;
                let w = ((self.bitbuf >> self.nbits) & 0xFFFF) as u16;
                self.out.extend_from_slice(&w.to_le_bytes());
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.nbits > 0 {
                let pad = 16 - self.nbits;
                self.write_bits(0, pad);
            }
            self.out
        }
    }

    let mut w = W {
        out: Vec::new(),
        bitbuf: 0,
        nbits: 0,
    };
    w.write_bits(1, 3); // verbatim
    if data.len() == 32_768 {
        w.write_bits(1, 1); // default 32768 size
    } else {
        w.write_bits(0, 1);
        w.write_bits(data.len() as u32, 16);
    }
    let write_pretree = |w: &mut W| {
        for s in 0..20 {
            w.write_bits(if s < 12 { 4 } else { 5 }, 4);
        }
    };
    let write_presym = |w: &mut W, sym: u32| {
        if sym < 12 {
            w.write_bits(sym, 4);
        } else {
            w.write_bits(24 + (sym - 12), 5);
        }
    };
    write_pretree(&mut w);
    for _ in 0..256 {
        write_presym(&mut w, 8);
    }
    write_pretree(&mut w);
    for _ in 0..224 {
        write_presym(&mut w, 8);
    }
    for _ in 0..16 {
        write_presym(&mut w, 9);
    }
    write_pretree(&mut w);
    for _ in 0..242 {
        write_presym(&mut w, 9);
    }
    for _ in 0..7 {
        write_presym(&mut w, 10);
    }

    let mut i = 0usize;
    while i < data.len() {
        if i > 0 {
            let prev = data[i - 1];
            let mut run = 0usize;
            while i + run < data.len() && data[i + run] == prev && run < 250 {
                run += 1;
            }
            if run >= 3 {
                if run - 2 < 7 {
                    w.write_bits(32 + 256 + (run - 2) as u32, 9);
                } else {
                    w.write_bits(32 + 256 + 7, 9);
                    let extra = (run - 9) as u32;
                    if extra < 242 {
                        w.write_bits(14 + extra, 8);
                    } else {
                        w.write_bits(extra - 242, 7);
                    }
                }
                i += run;
                continue;
            }
        }
        w.write_bits(32 + u32::from(data[i]), 9);
        i += 1;
    }
    w.finish()
}

fn build_wof_stream_bytes(algo: WofAlgorithm, plain: &[u8]) -> Vec<u8> {
    let cs = algo.chunk_size();
    let n = plain.len().div_ceil(cs);
    let mut chunks = Vec::new();
    for i in 0..n {
        let s = i * cs;
        let e = (s + cs).min(plain.len());
        let part = &plain[s..e];
        let c = match algo {
            WofAlgorithm::Xpress4K | WofAlgorithm::Xpress8K | WofAlgorithm::Xpress16K => {
                encode_xpress_chunk(part)
            }
            WofAlgorithm::Lzx => encode_lzx_verbatim_chunk(part),
        };
        chunks.push(if c.len() < part.len() {
            c
        } else {
            part.to_vec()
        });
    }
    let mut table = Vec::new();
    let mut cur = 0u32;
    for c in chunks.iter().take(n.saturating_sub(1)) {
        cur += c.len() as u32;
        table.extend_from_slice(&cur.to_le_bytes());
    }
    let mut stream = table;
    for c in chunks {
        stream.extend_from_slice(&c);
    }
    stream
}

// ---------------------------------------------------------------------------
// 1. $LogFile transaction mining recovers nameless deleted record's filename & parent
// ---------------------------------------------------------------------------

#[test]
fn logfile_recovers_deleted_filename_and_parent() {
    let mut v = standard_builder();

    // Build a 6-page (24 KiB) $LogFile at LCN 600..606.
    let ps = 4096usize;
    let mut lf = vec![0u8; 6 * ps];
    // RSTR page 0
    lf[0..4].copy_from_slice(RSTR_MAGIC);
    lf[4..6].copy_from_slice(&0x1Eu16.to_le_bytes());
    lf[6..8].copy_from_slice(&9u16.to_le_bytes());
    lf[0x10..0x14].copy_from_slice(&(ps as u32).to_le_bytes());
    lf[0x14..0x18].copy_from_slice(&(ps as u32).to_le_bytes());
    lf[0x18..0x1A].copy_from_slice(&0x38u16.to_le_bytes());
    lf[0x38..0x40].copy_from_slice(&0x5000u64.to_le_bytes());
    lf[0x38 + 0x24..0x38 + 0x26].copy_from_slice(&(LFS_RECORD_HEADER_SIZE as u16).to_le_bytes());
    lf[0x38 + 0x26..0x38 + 0x28].copy_from_slice(&0x40u16.to_le_bytes());
    protect(&mut lf[0..ps], 0x11).unwrap();

    // RCRD page 4: DeleteIndexEntryAllocation undo payload for MFT record 45 in /Documents!
    let p4 = 4 * ps;
    lf[p4..p4 + 4].copy_from_slice(RCRD_MAGIC);
    lf[p4 + 4..p4 + 6].copy_from_slice(&0x28u16.to_le_bytes());
    lf[p4 + 6..p4 + 8].copy_from_slice(&9u16.to_le_bytes());
    lf[p4 + 0x10..p4 + 0x14].copy_from_slice(&1u32.to_le_bytes());

    let fnb = file_name_value(
        fref(DOCUMENTS, 1),
        "recovered_via_logfile.txt",
        3,
        T0,
        27,
        0,
    );
    let ie_len = (0x10 + fnb.len()).div_ceil(8) * 8;
    let mut ie = vec![0u8; ie_len];
    ie[0..8].copy_from_slice(&fref(45, 1).to_le_bytes());
    ie[8..10].copy_from_slice(&(ie_len as u16).to_le_bytes());
    ie[10..12].copy_from_slice(&(fnb.len() as u16).to_le_bytes());
    ie[0x10..0x10 + fnb.len()].copy_from_slice(&fnb);

    let mut ntfs_pl = vec![0u8; 0x28 + ie.len()];
    ntfs_pl[0..2].copy_from_slice(&log_op::DELETE_INDEX_ENTRY_ALLOCATION.to_le_bytes());
    ntfs_pl[2..4].copy_from_slice(&log_op::ADD_INDEX_ENTRY_ALLOCATION.to_le_bytes());
    ntfs_pl[8..10].copy_from_slice(&0x28u16.to_le_bytes()); // undo_offset
    ntfs_pl[10..12].copy_from_slice(&(ie.len() as u16).to_le_bytes()); // undo_length
    ntfs_pl[0x28..0x28 + ie.len()].copy_from_slice(&ie);

    let r0 = p4 + 0x40;
    lf[r0..r0 + 8].copy_from_slice(&0x5050u64.to_le_bytes());
    lf[r0 + 0x18..r0 + 0x1C].copy_from_slice(&(ntfs_pl.len() as u32).to_le_bytes());
    lf[r0 + 0x20..r0 + 0x24].copy_from_slice(&LFS_RECORD_TYPE_CLIENT.to_le_bytes());
    lf[r0 + LFS_RECORD_HEADER_SIZE..r0 + LFS_RECORD_HEADER_SIZE + ntfs_pl.len()]
        .copy_from_slice(&ntfs_pl);
    protect(&mut lf[p4..p4 + ps], 0x22).unwrap();

    v.write(600, &lf);
    v.mark(600, 6, true);
    // Replace MFT record 2 ($LogFile) with non-resident $DATA pointing to LCN 600..606.
    v.put(
        Rec::new(2, 2, true, false)
            .si(T0)
            .name(fref(ROOT, ROOT as u16), "$LogFile", 3, T0)
            .data_runs("", vec![run(0, 6, Some(600))], lf.len() as u64, 0),
    );

    // MFT record 45: deleted, NO $FILE_NAME attribute (wiped), only resident $DATA!
    let secret = b"saved by $LogFile recovery!";
    v.put(
        Rec::new(45, 2, false, false)
            .si(T0)
            .resident_data("", secret),
    );

    let img = v.finish(BITMAP_LCN);
    let fs = NtfsDriver
        .open(Arc::new(MemoryBlockDevice::new(img)))
        .expect("open");
    let (entries, _) = scan_entries(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    let e = entries
        .iter()
        .find(|e| e.path == "/Documents/recovered_via_logfile.txt")
        .expect("filename & parent recovered from $LogFile");
    assert!(e.deleted);
    assert_eq!(e.fs_meta["recovered_from"], "logfile");
    assert_eq!(e.fs_meta["logfile"]["name"], "recovered_via_logfile.txt");
    assert_eq!(read_all(fs.as_ref(), e), secret);
}

// ---------------------------------------------------------------------------
// 2. WOF CompactOS transparent decompression via NtfsFs::read_entry_at
// ---------------------------------------------------------------------------

#[test]
fn wof_compactos_reads_transparently_through_driver() {
    let mut v = standard_builder();

    // Compress a 2-chunk (6000-byte) file with XPRESS4K!
    let mut plain_x4k = Vec::new();
    plain_x4k.extend_from_slice(b"CompactOS XPRESS4K header -> ");
    plain_x4k.extend(std::iter::repeat_n(b'K', 3000));
    plain_x4k.extend_from_slice(b" <- chunk boundary -> ");
    plain_x4k.extend(std::iter::repeat_n(b'M', 2949));
    assert_eq!(plain_x4k.len(), 6000);
    let wof_x4k_stream = build_wof_stream_bytes(WofAlgorithm::Xpress4K, &plain_x4k);
    assert!(wof_x4k_stream.len() < plain_x4k.len());

    let x4k_clusters = (wof_x4k_stream.len() as u64).div_ceil(CS as u64);
    v.write(620, &wof_x4k_stream);
    v.mark(620, x4k_clusters, true);

    v.put(
        Rec::new(46, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "compact_xpress4k.txt", 3, T0)
            // Sparse unnamed $DATA carrying logical uncompressed size = 6000!
            .data_runs("", vec![run(0, 2, None)], plain_x4k.len() as u64, 0x8000)
            .attr(
                0xC0,
                "",
                0,
                Body::Resident(wof_reparse_value(WofAlgorithm::Xpress4K)),
            )
            .data_runs(
                WOF_STREAM_NAME,
                vec![run(0, x4k_clusters, Some(620))],
                wof_x4k_stream.len() as u64,
                0,
            ),
    );

    // Also compress a 40 KiB (2-chunk: 32 KiB + 8 KiB) file with LZX!
    let mut plain_lzx = vec![b'L'; 40 * 1024];
    plain_lzx[64] = 0xE8;
    plain_lzx[65..69].copy_from_slice(&0x0000_0400i32.to_le_bytes());
    plain_lzx[32_760..32_780].copy_from_slice(b"CROSS-32K-LZX-BOUND!");
    let wof_lzx_stream = build_wof_stream_bytes(WofAlgorithm::Lzx, &plain_lzx);
    assert!(wof_lzx_stream.len() < plain_lzx.len());
    let lzx_clusters = (wof_lzx_stream.len() as u64).div_ceil(CS as u64);
    v.write(630, &wof_lzx_stream);
    v.mark(630, lzx_clusters, true);

    v.put(
        Rec::new(52, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "compact_lzx.bin", 3, T0)
            .data_runs("", vec![run(0, 10, None)], plain_lzx.len() as u64, 0x8000)
            .attr(
                0xC0,
                "",
                0,
                Body::Resident(wof_reparse_value(WofAlgorithm::Lzx)),
            )
            .data_runs(
                WOF_STREAM_NAME,
                vec![run(0, lzx_clusters, Some(630))],
                wof_lzx_stream.len() as u64,
                0,
            ),
    );

    let img = v.finish(BITMAP_LCN);
    let fs = NtfsDriver
        .open(Arc::new(MemoryBlockDevice::new(img)))
        .expect("open");
    let (entries, _) = scan_entries(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));

    let x4k = entries
        .iter()
        .find(|e| e.path == "/Documents/compact_xpress4k.txt")
        .expect("WOF XPRESS4K file present");
    assert_eq!(x4k.size, plain_x4k.len() as u64);
    assert!(x4k.extents.is_empty());
    assert_eq!(x4k.fs_meta["wof_compressed"], true);
    assert_eq!(x4k.fs_meta["wof_algorithm"], "xpress4k");
    assert_eq!(read_all(fs.as_ref(), x4k), plain_x4k);

    let lzx = entries
        .iter()
        .find(|e| e.path == "/Documents/compact_lzx.bin")
        .expect("WOF LZX file present");
    assert_eq!(lzx.size, plain_lzx.len() as u64);
    assert!(lzx.extents.is_empty());
    assert_eq!(lzx.fs_meta["wof_compressed"], true);
    assert_eq!(lzx.fs_meta["wof_algorithm"], "lzx");
    assert_eq!(read_all(fs.as_ref(), lzx), plain_lzx);
}

// ---------------------------------------------------------------------------
// 3. OneDrive / Cloud Files reparse stub detection & warning
// ---------------------------------------------------------------------------

#[test]
fn onedrive_cloud_stubs_detected_and_warned() {
    let mut v = standard_builder();

    let mut cloud_si = si_value(T0);
    cloud_si[0x20..0x24]
        .copy_from_slice(&(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | 0x20).to_le_bytes());
    let mut cloud_rp = vec![0u8; 16];
    cloud_rp[0..4].copy_from_slice(&IO_REPARSE_TAG_CLOUD_2.to_le_bytes());
    v.put(
        Rec::new(47, 1, true, false)
            .attr(0x10, "", 0, Body::Resident(cloud_si))
            .name(fref(DOCUMENTS, 1), "cloud_only_deck.pptx", 3, T0)
            .data_runs("", vec![run(0, 4, None)], 16_384, 0x8000)
            .attr(0xC0, "", 0, Body::Resident(cloud_rp)),
    );

    let mut od_si = si_value(T0);
    od_si[0x20..0x24].copy_from_slice(&(FILE_ATTRIBUTE_OFFLINE | 0x20).to_le_bytes());
    let mut od_rp = vec![0u8; 16];
    od_rp[0..4].copy_from_slice(&IO_REPARSE_TAG_ONEDRIVE.to_le_bytes());
    v.put(
        Rec::new(48, 1, true, false)
            .attr(0x10, "", 0, Body::Resident(od_si))
            .name(fref(DOCUMENTS, 1), "legacy_onedrive.docx", 3, T0)
            .data_runs("", vec![run(0, 1, None)], 4096, 0x8000)
            .attr(0xC0, "", 0, Body::Resident(od_rp)),
    );

    // Hydrated local Cloud Files file (has real allocated cluster & no recall/offline bits).
    let mut hyd_rp = vec![0u8; 16];
    hyd_rp[0..4].copy_from_slice(&IO_REPARSE_TAG_CLOUD_2.to_le_bytes());
    v.write(640, &pattern(0x33, 4096));
    v.mark(640, 1, true);
    v.put(
        Rec::new(49, 1, true, false)
            .si(T0)
            .name(fref(DOCUMENTS, 1), "hydrated_local.txt", 3, T0)
            .data_runs("", vec![run(0, 1, Some(640))], 4096, 0)
            .attr(0xC0, "", 0, Body::Resident(hyd_rp)),
    );

    let img = v.finish(BITMAP_LCN);
    let fs = NtfsFs::open(Arc::new(MemoryBlockDevice::new(img))).expect("open");
    let (entries, warnings) = scan_entries(&fs, &ScanOptions::new(ScanMode::FastOnly));

    assert_eq!(fs.cloud_stub_count(), 2);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("2 OneDrive/Cloud Files online-only placeholder stub")),
        "expected cloud stub warning, got {warnings:?}"
    );
    let deck = entries
        .iter()
        .find(|e| e.path == "/Documents/cloud_only_deck.pptx")
        .unwrap();
    assert_eq!(deck.fs_meta["cloud_stub"], true);
    assert_eq!(deck.fs_meta["cloud_provider"], "cloud_files");

    let legacy = entries
        .iter()
        .find(|e| e.path == "/Documents/legacy_onedrive.docx")
        .unwrap();
    assert_eq!(legacy.fs_meta["cloud_stub"], true);
    assert_eq!(legacy.fs_meta["cloud_provider"], "onedrive");

    let hydrated = entries
        .iter()
        .find(|e| e.path == "/Documents/hydrated_local.txt")
        .unwrap();
    assert!(hydrated.fs_meta.get("cloud_stub").is_none());
}

// ---------------------------------------------------------------------------
// 4. Offline VSS snapshots exposed in history_points() and scannable/readable
// ---------------------------------------------------------------------------

#[test]
fn offline_vss_snapshot_scanned_via_history_points() {
    // Snapshot 0 volume state: /Documents/notes.txt has "HISTORICAL VSS VERSION 1"
    let snap_text = b"HISTORICAL VSS VERSION 1";
    let mut snap_vol = standard_builder();
    snap_vol.put(
        Rec::new(NOTES, 1, true, false)
            .si(T0 + 1)
            .name(fref(DOCUMENTS, 1), "notes.txt", 3, T0)
            .resident_data("", snap_text),
    );
    let snap_img = snap_vol.finish(BITMAP_LCN);

    // Live volume state: /Documents/notes.txt has the standard NOTES_TEXT ("hello from a resident...").
    let mut live_img = standard_volume();
    // Both images are 4 MiB; MFT fragment B starts at cluster 200 (byte offset 200 * 4096 = 819200 = 50 * 16 KiB).
    let mft_b_block_off =
        (MFT_B_LCN as usize * CS) / (VSS_BLOCK_SIZE as usize) * (VSS_BLOCK_SIZE as usize);
    let bs = VSS_BLOCK_SIZE as usize;

    // Place VSS metadata in free space at clusters 700..720 (block-aligned: 704 * 4096 = 176 * 16 KiB).
    let cat_off = 704 * CS;
    let bl_off = cat_off + bs;
    let cow_data_off = bl_off + bs;

    // Save the historical 16 KiB block covering MFT fragment B into the VSS CoW store area!
    live_img[cow_data_off..cow_data_off + bs]
        .copy_from_slice(&snap_img[mft_b_block_off..mft_b_block_off + bs]);

    // Write VSS Volume Header at 0x1E00.
    let vh = VSS_VOLUME_HEADER_OFFSET as usize;
    live_img[vh..vh + 16].copy_from_slice(&VSS_IDENTIFIER);
    live_img[vh + 0x10..vh + 0x14].copy_from_slice(&2u32.to_le_bytes());
    live_img[vh + 0x14..vh + 0x18].copy_from_slice(&vss_rt::VOLUME_HEADER.to_le_bytes());
    live_img[vh + 0x18..vh + 0x20].copy_from_slice(&VSS_VOLUME_HEADER_OFFSET.to_le_bytes());
    live_img[vh + 0x30..vh + 0x38].copy_from_slice(&(cat_off as u64).to_le_bytes());

    // Write VSS Catalog Block (type 0x02) with Store 0 info (type 0x02) + blocklist (type 0x03).
    let store_guid = [0x42u8; 16];
    live_img[cat_off..cat_off + 16].copy_from_slice(&VSS_IDENTIFIER);
    live_img[cat_off + 0x10..cat_off + 0x14].copy_from_slice(&1u32.to_le_bytes());
    live_img[cat_off + 0x14..cat_off + 0x18].copy_from_slice(&vss_rt::CATALOG_BLOCK.to_le_bytes());
    let live_len = live_img.len() as u64;
    let e0 = cat_off + VSS_BLOCK_HEADER_SIZE;
    live_img[e0..e0 + 8].copy_from_slice(&catalog_entry_type::STORE_INFO.to_le_bytes());
    live_img[e0 + 8..e0 + 16].copy_from_slice(&live_len.to_le_bytes());
    live_img[e0 + 16..e0 + 32].copy_from_slice(&store_guid);
    live_img[e0 + 32..e0 + 40].copy_from_slice(&1u64.to_le_bytes());
    live_img[e0 + 48..e0 + 56].copy_from_slice(&T0.to_le_bytes());

    let e1 = e0 + VSS_CATALOG_ENTRY_SIZE;
    live_img[e1..e1 + 8].copy_from_slice(&catalog_entry_type::STORE_BLOCKLIST.to_le_bytes());
    live_img[e1 + 8..e1 + 16].copy_from_slice(&(bl_off as u64).to_le_bytes());
    live_img[e1 + 16..e1 + 32].copy_from_slice(&store_guid);

    // Write Store Blocklist (type 0x04) redirecting mft_b_block_off -> cow_data_off.
    live_img[bl_off..bl_off + 16].copy_from_slice(&VSS_IDENTIFIER);
    live_img[bl_off + 0x10..bl_off + 0x14].copy_from_slice(&1u32.to_le_bytes());
    live_img[bl_off + 0x14..bl_off + 0x18].copy_from_slice(&vss_rt::STORE_BLOCK_LIST.to_le_bytes());
    let d0 = bl_off + VSS_BLOCK_HEADER_SIZE;
    live_img[d0..d0 + 8].copy_from_slice(&(mft_b_block_off as u64).to_le_bytes());
    live_img[d0 + 16..d0 + 24].copy_from_slice(&(cow_data_off as u64).to_le_bytes());

    let fs = NtfsDriver
        .open(Arc::new(MemoryBlockDevice::new(live_img)))
        .expect("open");
    let points = fs.history_points().expect("history_points");
    let vss_pt = points
        .iter()
        .find(|p| p.id == "vss:0")
        .expect("vss:0 snapshot exposed in history_points()");
    assert_eq!(vss_pt.kind, HistoryKind::Snapshot);
    assert!(vss_pt.timestamp.is_some());

    // Live scan sees current notes.txt.
    let (live_entries, _) = scan_entries(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    let live_notes = live_entries
        .iter()
        .find(|e| e.path == "/Documents/notes.txt")
        .unwrap();
    assert_eq!(read_all(fs.as_ref(), live_notes), NOTES_TEXT);

    // Snapshot scan ("vss:0") sees historical notes.txt AND reads it cleanly via parent fs!
    let mut snap_opts = ScanOptions::new(ScanMode::FastOnly);
    snap_opts.history_id = Some("vss:0".into());
    let (snap_entries, _) = scan_entries(fs.as_ref(), &snap_opts);
    let snap_notes = snap_entries
        .iter()
        .find(|e| e.path == "/Documents/notes.txt")
        .unwrap();
    assert_eq!(snap_notes.fs_meta["vss_snapshot"], 0);
    assert_eq!(read_all(fs.as_ref(), snap_notes), snap_text);
}

// ---------------------------------------------------------------------------
// 5. ESD-USB overwrite over real synthetic NTFS standard_volume()
// ---------------------------------------------------------------------------

#[test]
fn esd_usb_reconstructs_standard_volume_past_fat32_prefix() {
    let mut img = standard_volume();
    // Overwrite first 512 KiB (128 clusters) with an ESD-USB FAT32 partition.
    // Note: MFT fragment B sits at cluster 200 (800 KiB), and user data sits at clusters 300+!
    img[0..512 * 1024].fill(0);
    let mut b = [0u8; 512];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"MSDOS5.0");
    b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    b[0x0D] = 8; // 4 KiB clusters
    b[0x0E..0x10].copy_from_slice(&32u16.to_le_bytes());
    b[0x10] = 2;
    b[0x20..0x24].copy_from_slice(&1024u32.to_le_bytes()); // 512 KiB FAT32 partition
    b[0x24..0x28].copy_from_slice(&4u32.to_le_bytes()); // 4 sectors per FAT
    b[0x47..0x52].copy_from_slice(b"ESD-USB    ");
    b[0x52..0x5A].copy_from_slice(b"FAT32   ");
    b[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
    img[0..512].copy_from_slice(&b);
    // Mark clusters 2..=60 in FAT1 (at sector 32 = 16384).
    for c in 2..=60usize {
        img[32 * 512 + c * 4..32 * 512 + c * 4 + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    }

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let info = detect_esd_overwrite(dev.as_ref()).expect("ESD overwrite detected");
    assert_eq!(info.fat_label, "ESD-USB");
    assert!(info.backup_ntfs_boot.is_some());

    let res = reconstruct_esd_ntfs(dev, &info).expect("reconstruct");
    let big = res
        .recovered_files
        .iter()
        .find(|f| f.path == "/Documents/big.bin")
        .expect("big.bin recovered past ESD-USB prefix");
    assert_eq!(big.size, BIG_SIZE as u64);
    assert_eq!(big.health, RecoveryHealth::Intact);
}

// ---------------------------------------------------------------------------
// 6. chkdsk FOUND.000 / FILE0000.CHK end-to-end on NTFS volume
// ---------------------------------------------------------------------------

#[test]
fn chkdsk_found000_end_to_end_split_and_correlate() {
    let mut v = standard_builder();

    // Build concatenated PNG + PDF inside /FOUND.000/FILE0000.CHK (2 clusters = 8 KiB).
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0u8; 17]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);

    let pdf = b"%PDF-1.7\n<< /Title (TaxSummary) >>\n%%EOF\n";

    let mut blob = vec![0u8; 2 * CS];
    blob[..png.len()].copy_from_slice(&png);
    blob[CS..CS + pdf.len()].copy_from_slice(pdf);

    v.write(660, &blob);
    v.mark(660, 2, true);

    v.put(
        Rec::new(50, 1, true, true)
            .si(T0)
            .name(fref(ROOT, ROOT as u16), "FOUND.000", 3, T0),
    );
    v.put(
        Rec::new(51, 1, true, false)
            .si(T0)
            .name(fref(50, 1), "FILE0000.CHK", 3, T0)
            .data_runs("", vec![run(0, 2, Some(660))], blob.len() as u64, 0),
    );

    let img = v.finish(BITMAP_LCN);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let recovered = analyze_chk_files_on_volume(dev).expect("analyze_chk_files_on_volume");
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0].source_chk_path, "/FOUND.000/FILE0000.CHK");
    assert_eq!(recovered[0].format.extension, "png");
    assert_eq!(recovered[0].slice_offset, 0);
    assert_eq!(recovered[1].format.extension, "pdf");
    assert_eq!(recovered[1].slice_offset, CS as u64);
    assert_eq!(recovered[1].proposed_name, "TaxSummary.pdf");
}
