//! MPEG-1 / MPEG-2 Program Stream detector (`.mpg`, `.vob`, `.vro`, VCD `.dat`).
//!
//! Validates the Pack Start Code (`00 00 01 BA`) and all ISO/IEC 11172-1 /
//! ISO/IEC 13818-1 marker bits, confirms embedded system/PES packet structure,
//! and walks contiguous 2048-byte, 2324-byte, or variable-length packs (also
//! bridging up to 16 KiB of all-zero scratched sectors on 2048-byte optical
//! disc boundaries) until the stream ends or `00 00 01 B9` (program end code)
//! is reached.

use super::{Detection, Detector, Format, Lead, be16};
use crate::mpeg_video::{
    DVD_SECTOR_SIZE, VCD_PACK_SIZE, is_media_pes_stream_id, is_valid_ps_pes_stream_id,
    parse_mpeg_pack_header,
};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct MpegPs;

const MPG: Format = Format::new(FileCategory::Video, "mpg", "video/mpeg");
const VOB: Format = Format::new(FileCategory::Video, "vob", "video/dvd");

/// Maximum PES packets walked inside a single pack.
const MAX_PES_PER_PACK: usize = 64;
/// Maximum consecutive all-zero 2048-byte sectors bridged inside a scratched optical dump (16 KiB).
const MAX_ZERO_GAP_SECTORS: u64 = 8;
/// Maximum pack iterations per candidate to guarantee bounded runtime on hostile inputs.
const MAX_PACK_ITERATIONS: u64 = 32_000_000;
/// Maximum number of tiny non-sector-aligned (`< 512` byte) packs accepted per candidate
/// so crafted dummy-pack streams cannot spin millions of iterations.
const MAX_SMALL_PACKS: u64 = 65_536;
/// Pack span threshold below which packs count toward [`MAX_SMALL_PACKS`].
const SMALL_PACK_THRESHOLD: u64 = 512;

/// Returns `true` if every byte in `[start, end)` is `0x00` or `0xFF` (sector padding).
fn range_is_padding(src: &mut Src<'_>, start: u64, end: u64) -> bool {
    if end <= start {
        return true;
    }
    let len = end - start;
    if len > VCD_PACK_SIZE {
        return false;
    }
    let mut pos = start;
    while pos < end {
        let want = (end - pos) as usize;
        let v = src.view(pos, want);
        if v.is_empty() {
            return false;
        }
        if !v.iter().all(|&b| b == 0x00 || b == 0xFF) {
            return false;
        }
        pos += v.len() as u64;
    }
    true
}

/// Returns `true` if every byte in `[start, end)` is `0x00`.
fn range_is_zero(src: &mut Src<'_>, start: u64, end: u64) -> bool {
    if end <= start {
        return false;
    }
    let mut pos = start;
    while pos < end {
        let want = (end - pos).min(DVD_SECTOR_SIZE) as usize;
        let v = src.view(pos, want);
        if v.is_empty() {
            return false;
        }
        if !v.iter().all(|&b| b == 0x00) {
            return false;
        }
        pos += v.len() as u64;
    }
    true
}

/// Checks whether a valid MPEG-1/2 pack header begins at `pos`.
fn peek_pack_header(src: &mut Src<'_>, pos: u64) -> Option<crate::mpeg_video::PackHeaderInfo> {
    let mut hdr_buf = [0u8; 24];
    let n = src.read(pos, &mut hdr_buf);
    parse_mpeg_pack_header(&hdr_buf[..n])
}

impl Detector for MpegPs {
    fn kind(&self) -> SignatureKind {
        SignatureKind::MpegPs
    }

    fn lead(&self) -> Lead<'_> {
        // Match byte 3 (`0xBA`) of `00 00 01 BA` so `0x00` stays cold for fast zero-skipping.
        Lead::At {
            offset: 3,
            bytes: &[0xBA],
        }
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Video]
    }

    fn probe(&self, head: &[u8]) -> bool {
        parse_mpeg_pack_header(head).is_some()
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        let first_hdr = parse_mpeg_pack_header(head)?;
        let limit = src.limit();
        if limit < first_hdr.header_len as u64 + 4 {
            return None;
        }

        let mut pos = 0u64;
        let mut last_valid_end = 0u64;
        let mut pack_count = 0u64;
        let mut small_pack_count = 0u64;
        let mut has_media_pes = false;
        let mut has_dvd_nav = false;
        let mut saw_program_end = false;
        let mut clamped = false;
        let mut detected_stride: Option<u64> = None;

        while pos < limit && pack_count < MAX_PACK_ITERATIONS && small_pack_count < MAX_SMALL_PACKS
        {
            if pack_count.is_multiple_of(256) && src.cancelled() {
                return None;
            }
            let Some(hdr) = peek_pack_header(src, pos) else {
                break;
            };
            if pack_count > 0 && hdr.standard != first_hdr.standard {
                break;
            }
            let pack_start = pos;
            let Some(mut cur) = pack_start.checked_add(hdr.header_len as u64) else {
                break;
            };
            if cur > limit {
                clamped = true;
                break;
            }

            let mut pack_has_sys = false;
            let mut pack_has_valid_pes = false;
            let mut pack_has_media_pes = false;
            let mut pack_bf_count = 0u32;
            let mut pack_has_pci = false;
            let mut pack_has_dsi = false;
            let mut pack_unbounded_pes = false;

            for _ in 0..MAX_PES_PER_PACK {
                if cur + 4 > limit {
                    break;
                }
                let Some(prefix) = src.array::<4>(cur) else {
                    break;
                };
                if prefix[0] != 0x00 || prefix[1] != 0x00 || prefix[2] != 0x01 {
                    break;
                }
                let stream_id = prefix[3];
                if stream_id == 0xBA {
                    break;
                }
                if stream_id == 0xB9 {
                    cur = cur.saturating_add(4);
                    saw_program_end = true;
                    break;
                }
                if stream_id == 0xBB {
                    let Some(len_bytes) = src.array::<2>(cur + 4) else {
                        break;
                    };
                    let sys_len = u64::from(be16(&len_bytes));
                    if !(6..=1024).contains(&sys_len) {
                        break;
                    }
                    let Some(next_cur) = cur.checked_add(6).and_then(|v| v.checked_add(sys_len))
                    else {
                        break;
                    };
                    if next_cur > limit {
                        clamped = true;
                        cur = limit;
                        break;
                    }
                    pack_has_sys = true;
                    cur = next_cur;
                    continue;
                }
                if !is_valid_ps_pes_stream_id(stream_id) {
                    break;
                }
                let Some(len_bytes) = src.array::<2>(cur + 4) else {
                    break;
                };
                let pes_len = u64::from(be16(&len_bytes));
                pack_has_valid_pes = true;
                if is_media_pes_stream_id(stream_id) {
                    pack_has_media_pes = true;
                }
                if stream_id == 0xBF {
                    pack_bf_count = pack_bf_count.saturating_add(1);
                    let sub = src.u8(cur + 6);
                    if pes_len == 0x03D4 && sub == Some(0x00) {
                        pack_has_pci = true;
                    } else if pes_len == 0x03FA && sub == Some(0x01) {
                        pack_has_dsi = true;
                    }
                }
                if pes_len == 0 {
                    pack_unbounded_pes = true;
                    break;
                }
                let Some(next_cur) = cur.checked_add(6).and_then(|v| v.checked_add(pes_len)) else {
                    break;
                };
                if next_cur > limit {
                    clamped = true;
                    cur = limit;
                    break;
                }
                cur = next_cur;
            }

            if !(pack_has_sys || pack_has_valid_pes || saw_program_end) {
                break;
            }

            has_media_pes |= pack_has_media_pes;
            if (pack_has_pci && pack_has_dsi) || pack_bf_count >= 2 || pack_has_pci {
                has_dvd_nav = true;
            }
            pack_count = pack_count.saturating_add(1);

            if saw_program_end {
                last_valid_end = cur;
                break;
            }
            if clamped {
                last_valid_end = limit;
                break;
            }

            // 1. Direct next pack immediately at `cur` (covers exact 2048, 2324, and variable packs).
            if cur > pack_start && !pack_unbounded_pes {
                let pack_span = cur - pack_start;
                if pack_span == DVD_SECTOR_SIZE {
                    detected_stride.get_or_insert(DVD_SECTOR_SIZE);
                } else if pack_span == VCD_PACK_SIZE {
                    detected_stride.get_or_insert(VCD_PACK_SIZE);
                }
                if peek_pack_header(src, cur).is_some_and(|nh| nh.standard == first_hdr.standard) {
                    if pack_span < SMALL_PACK_THRESHOLD {
                        small_pack_count = small_pack_count.saturating_add(1);
                    }
                    last_valid_end = cur;
                    pos = cur;
                    continue;
                }
                if cur + 4 <= limit && src.array::<4>(cur) == Some([0x00, 0x00, 0x01, 0xB9]) {
                    last_valid_end = cur + 4;
                    saw_program_end = true;
                    break;
                }
            }

            // 2. Check 2048-byte or 2324-byte sector-padded pack boundaries.
            let mut pack_end = cur;
            let mut advanced = false;
            for stride in [DVD_SECTOR_SIZE, VCD_PACK_SIZE] {
                let Some(sector_end) = pack_start.checked_add(stride) else {
                    continue;
                };
                if sector_end > limit || cur > sector_end {
                    continue;
                }
                if cur < sector_end
                    && !pack_unbounded_pes
                    && !range_is_padding(src, cur, sector_end)
                {
                    continue;
                }
                if peek_pack_header(src, sector_end)
                    .is_some_and(|nh| nh.standard == first_hdr.standard)
                {
                    detected_stride.get_or_insert(stride);
                    last_valid_end = sector_end;
                    pos = sector_end;
                    advanced = true;
                    break;
                }
                if sector_end + 4 <= limit
                    && src.array::<4>(sector_end) == Some([0x00, 0x00, 0x01, 0xB9])
                {
                    last_valid_end = sector_end + 4;
                    saw_program_end = true;
                    advanced = true;
                    break;
                }
                if detected_stride == Some(stride) && !pack_unbounded_pes {
                    pack_end = sector_end;
                }
            }
            if saw_program_end {
                break;
            }
            if advanced {
                continue;
            }

            // 3. Bridge small all-zero scratched-sector gaps (up to 16 KiB) on 2048-byte boundaries.
            if pack_end > pack_start && pack_end.is_multiple_of(DVD_SECTOR_SIZE) {
                let mut bridged = None;
                for g in 1..=MAX_ZERO_GAP_SECTORS {
                    let gap_prev = pack_end.saturating_add((g - 1) * DVD_SECTOR_SIZE);
                    let gap_next = pack_end.saturating_add(g * DVD_SECTOR_SIZE);
                    if gap_next > limit {
                        break;
                    }
                    if !range_is_zero(src, gap_prev, gap_next) {
                        break;
                    }
                    if peek_pack_header(src, gap_next)
                        .is_some_and(|nh| nh.standard == first_hdr.standard)
                    {
                        bridged = Some(gap_next);
                        break;
                    }
                }
                if let Some(resume_pos) = bridged {
                    last_valid_end = resume_pos;
                    pos = resume_pos;
                    continue;
                }
            }

            last_valid_end = pack_end;
            break;
        }

        // Require at least 2 consecutive valid packs with media payload, or 1 valid pack
        // containing media payload terminated by MPEG program end code `00 00 01 B9`.
        let accepted = has_media_pes && (pack_count >= 2 || (pack_count == 1 && saw_program_end));
        if !accepted || last_valid_end == 0 {
            return None;
        }

        let format = if has_dvd_nav { VOB } else { MPG };
        if clamped {
            format.partial(limit)
        } else if saw_program_end {
            format.validated(last_valid_end, Confidence::High)
        } else {
            format.validated(last_valid_end, Confidence::Medium)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::mpeg_video::test_builders::*;
    use crate::{CarveConfig, Carver, Confidence, SignatureKind};

    #[test]
    fn carver_carves_mpeg2_mpg_and_vob_with_exact_size() {
        // Build a 4-pack .mpg file (variable-length packs + 00 00 01 B9 end code).
        let mut mpg = Vec::new();
        for i in 0..4u64 {
            let mut p = mpeg2_pack_header(i * 9000, 25_200, 0);
            let payload = if i == 0 {
                video_seq_header(720, 480, 4, true)
            } else {
                vec![0x11, 0x22, 0x33, 0x44]
            };
            p.extend_from_slice(&mpeg2_pes(0xE0, &payload, 0, Some(i * 9000), 1000));
            mpg.extend_from_slice(&p);
        }
        mpg.extend_from_slice(&[0x00, 0x00, 0x01, 0xB9]);

        // Build a 4-pack DVD .vob file (nav pack + 3 media packs, 2048-byte sectors).
        let mut vob = Vec::new();
        vob.extend_from_slice(&dvd_nav_pack(0));
        vob.extend_from_slice(&mpeg2_video_pack_2048(9000, Some((720, 480, 4)), 0));
        vob.extend_from_slice(&mpeg2_ac3_pack_2048(18_000, 0));
        vob.extend_from_slice(&mpeg2_video_pack_2048(27_000, None, 0));

        let mut disk = vec![0u8; 64 * 1024];
        let mpg_off = 4096usize;
        disk[mpg_off..mpg_off + mpg.len()].copy_from_slice(&mpg);
        let vob_off = 32_768usize;
        disk[vob_off..vob_off + vob.len()].copy_from_slice(&vob);

        let carver = Carver::new();
        let mut hits = Vec::new();
        carver
            .carve_stream(
                disk.as_slice(),
                &CarveConfig::default(),
                |h| hits.push(h),
                |_| {},
            )
            .unwrap();

        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].kind, SignatureKind::MpegPs);
        assert_eq!(hits[0].extension, "mpg");
        assert_eq!(hits[0].offset, mpg_off as u64);
        assert_eq!(hits[0].size, mpg.len() as u64);
        assert_eq!(hits[0].confidence, Confidence::High);
        assert!(hits[0].size_validated);

        assert_eq!(hits[1].kind, SignatureKind::MpegPs);
        assert_eq!(hits[1].extension, "vob");
        assert_eq!(hits[1].offset, vob_off as u64);
        assert_eq!(hits[1].size, vob.len() as u64);
        assert_eq!(hits[1].confidence, Confidence::Medium);
        assert!(hits[1].size_validated);
    }

    #[test]
    fn carver_bridges_small_zero_sector_gap_in_scratched_vob() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&dvd_nav_pack(0));
        stream.extend_from_slice(&mpeg2_video_pack_2048(9000, Some((720, 480, 4)), 0));
        // 3 zero-filled bad sectors (6 KiB <= 16 KiB tolerance)
        stream.extend_from_slice(&vec![0u8; 3 * 2048]);
        stream.extend_from_slice(&mpeg2_video_pack_2048(27_000, None, 0));
        stream.extend_from_slice(&mpeg2_ac3_pack_2048(36_000, 0));

        let mut disk = vec![0u8; 32 * 1024];
        disk[4096..4096 + stream.len()].copy_from_slice(&stream);

        let hits = Carver::new()
            .carve(disk.as_slice(), &CarveConfig::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, SignatureKind::MpegPs);
        assert_eq!(hits[0].extension, "vob");
        assert_eq!(hits[0].offset, 4096);
        assert_eq!(hits[0].size, stream.len() as u64);
    }

    #[test]
    fn carver_accepts_single_pack_with_program_end_code_and_mpeg1_vcd() {
        // Single MPEG-2 pack ending with 00 00 01 B9.
        let mut single = mpeg2_pack_header(0, 25_200, 0);
        single.extend_from_slice(&mpeg2_pes(
            0xE0,
            &video_seq_header(720, 480, 4, true),
            0,
            Some(9000),
            512,
        ));
        single.extend_from_slice(&[0x00, 0x00, 0x01, 0xB9]);

        // 3-pack MPEG-1 2324-byte VCD stream.
        let mut vcd = Vec::new();
        for i in 0..3u64 {
            vcd.extend_from_slice(&mpeg1_vcd_pack_2324(
                i * 9000,
                (i == 0).then_some((352, 240, 4)),
                i == 2,
            ));
        }

        let mut disk = vec![0u8; 32 * 1024];
        disk[4096..4096 + single.len()].copy_from_slice(&single);
        disk[12_288..12_288 + vcd.len()].copy_from_slice(&vcd);

        let hits = Carver::new()
            .carve(disk.as_slice(), &CarveConfig::default())
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].kind, SignatureKind::MpegPs);
        assert_eq!(hits[0].extension, "mpg");
        assert_eq!(hits[0].offset, 4096);
        assert_eq!(hits[0].size, single.len() as u64);
        assert_eq!(hits[0].confidence, Confidence::High);

        assert_eq!(hits[1].kind, SignatureKind::MpegPs);
        assert_eq!(hits[1].extension, "mpg");
        assert_eq!(hits[1].offset, 12_288);
        assert_eq!(hits[1].size, vcd.len() as u64);
        assert_eq!(hits[1].confidence, Confidence::Medium);
    }

    #[test]
    fn carver_rejects_stray_pack_start_codes() {
        let mut disk = vec![0u8; 32 * 1024];
        // Random data with stray 00 00 01 BA and even one valid pack header with no PES / no 2nd pack.
        disk[4096..4100].copy_from_slice(&[0x00, 0x00, 0x01, 0xBA]);
        let single_hdr = mpeg2_pack_header(0, 25_200, 0);
        disk[8192..8192 + single_hdr.len()].copy_from_slice(&single_hdr);
        let single_pack = mpeg2_video_pack_2048(0, Some((720, 480, 4)), 0);
        disk[16_384..16_384 + single_pack.len()].copy_from_slice(&single_pack);

        let hits = Carver::new()
            .carve(disk.as_slice(), &CarveConfig::default())
            .unwrap();
        assert!(hits.is_empty(), "unexpected false positive hits: {hits:?}");
    }

    #[test]
    fn carver_caps_tiny_dummy_pack_streams() {
        use super::MAX_SMALL_PACKS;

        // Build a 20-byte MPEG-1 dummy pack (12-byte header + 8-byte video PES).
        let mut dummy_pack = mpeg1_pack_header(0, 3528);
        dummy_pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x02, 0x0F, 0xAA]);
        assert_eq!(dummy_pack.len(), 20);

        let extra_packs = 256u64;
        let total_packs = (MAX_SMALL_PACKS + extra_packs) as usize;
        let mut hostile = Vec::with_capacity(total_packs * dummy_pack.len());
        for _ in 0..total_packs {
            hostile.extend_from_slice(&dummy_pack);
        }

        let hits = Carver::new()
            .carve(hostile.as_slice(), &CarveConfig::default())
            .unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].kind, SignatureKind::MpegPs);
        assert_eq!(hits[0].offset, 0);
        assert_eq!(hits[0].size, MAX_SMALL_PACKS * dummy_pack.len() as u64);
    }
}
