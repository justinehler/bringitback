//! Red Book Audio CD (CD-DA) driver and mixed-mode audio track helpers.
//!
//! Pure Audio CDs (only CD-DA audio tracks, no data tracks) are handled by
//! [`AudioCdDriver`], producing [`bib_fs::FilesystemKind::AudioCd`]. Mixed-mode discs
//! (data tracks plus CD-DA audio tracks) are handled by [`crate::UdfDriver`], which
//! reuses [`cdda_entries`] and [`read_cdda_entry_at`] to expose the audio tracks under
//! `"/Audio Tracks/"`.

use std::collections::HashSet;
use std::sync::Arc;

use bib_fs::tree::{read_raw, Emitter};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockDevice, EntryKind, EntrySource, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, RecoveryHealth,
    ScanEvent, ScanOptions, UnlockCredentials,
};
use bib_io::images::{OpticalLayout, OpticalTrack};
use serde_json::{json, Value};

/// Id tag reserved for synthesized CD-DA audio entries (disjoint from UDF live/FID/sweep
/// IDs and ISO 9660 byte-offset IDs).
pub const TAG_CDDA: u64 = 1 << 61;

/// Synthetic directory id for `"/Audio Tracks"` on mixed-mode discs.
pub const CDDA_DIR_ID: u64 = TAG_CDDA;

/// Canonical RIFF/WAVE PCM header size in bytes.
pub const WAV_HEADER_LEN: usize = 44;

/// Bytes per Red Book CD-DA audio sector (44.1 kHz, 16-bit stereo PCM, 1/75 second).
pub const CDDA_SECTOR_BYTES: u64 = 2352;

/// CD-DA frames (sectors) per second.
const CDDA_FRAMES_PER_SEC: u64 = 75;

const KINDS: &[FilesystemKind] = &[FilesystemKind::AudioCd];

/// Red Book Audio CD-DA filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct AudioCdDriver;

impl AudioCdDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

/// Builds a canonical 44-byte RIFF/WAVE PCM header (44,100 Hz, 2 channels, 16-bit LE PCM).
pub fn wav_header(pcm_bytes: u64) -> [u8; WAV_HEADER_LEN] {
    let data_size = u32::try_from(pcm_bytes).unwrap_or(u32::MAX);
    let riff_size = data_size.saturating_add(36);
    let mut h = [0u8; WAV_HEADER_LEN];
    let put = |dst: &mut [u8], off: usize, src: &[u8]| {
        if let Some(slot) = dst.get_mut(off..off.saturating_add(src.len())) {
            slot.copy_from_slice(src);
        }
    };
    put(&mut h, 0, b"RIFF");
    put(&mut h, 4, &riff_size.to_le_bytes());
    put(&mut h, 8, b"WAVE");
    put(&mut h, 12, b"fmt ");
    put(&mut h, 16, &16u32.to_le_bytes()); // PCM fmt chunk size
    put(&mut h, 20, &1u16.to_le_bytes()); // AudioFormat = 1 (PCM)
    put(&mut h, 22, &2u16.to_le_bytes()); // NumChannels = 2 (stereo)
    put(&mut h, 24, &44_100u32.to_le_bytes()); // SampleRate = 44,100 Hz
    put(&mut h, 28, &176_400u32.to_le_bytes()); // ByteRate = 44100 * 2 * 2
    put(&mut h, 32, &4u16.to_le_bytes()); // BlockAlign = 2 * 2
    put(&mut h, 34, &16u16.to_le_bytes()); // BitsPerSample = 16
    put(&mut h, 36, b"data");
    put(&mut h, 40, &data_size.to_le_bytes());
    h
}

/// Sanitizes a track title for safe use inside a filename.
fn sanitize_title(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if matches!(
            ch,
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
        ) || ch.is_control()
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    trimmed.to_string()
}

/// Formats the `.wav` filename for an audio track (`Track 01.wav` or `01 - Title.wav`).
pub fn track_filename(track: &OpticalTrack) -> String {
    if let Some(title) = track.title.as_deref() {
        let clean = sanitize_title(title);
        if !clean.is_empty() {
            return format!("{:02} - {clean}.wav", track.number);
        }
    }
    format!("Track {:02}.wav", track.number)
}

/// Returns `true` if `entry` is a synthesized CD-DA audio track entry.
pub fn is_cdda_entry(entry: &FsEntry) -> bool {
    entry
        .fs_meta
        .get("cdda_track")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Builds [`FsEntry`] items for every CD-DA audio track in `layout`.
///
/// When `prefix` is `Some("Audio Tracks")` (for mixed-mode discs), a parent directory
/// entry `"/Audio Tracks"` is emitted first, followed by each track under it. When
/// `prefix` is `None` (pure Audio CD), tracks are emitted directly at `"/"`.
pub fn cdda_entries(layout: &OpticalLayout, prefix: Option<&str>) -> Vec<FsEntry> {
    let audio_tracks: Vec<&OpticalTrack> =
        layout.tracks.iter().filter(|t| t.mode.is_audio()).collect();
    if audio_tracks.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(audio_tracks.len() + usize::from(prefix.is_some()));
    let parent_id = if let Some(dir_name) = prefix {
        let clean_dir = dir_name.trim_matches('/');
        out.push(FsEntry {
            id: CDDA_DIR_ID,
            parent_id: None,
            name: clean_dir.to_string(),
            path: format!("/{clean_dir}"),
            kind: EntryKind::Directory,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            extents: Vec::new(),
            fs_meta: json!({
                "cdda_directory": true,
                "track_count": audio_tracks.len(),
            }),
        });
        Some(CDDA_DIR_ID)
    } else {
        None
    };

    let mut used_ids: HashSet<u64> = HashSet::with_capacity(audio_tracks.len() + 1);
    used_ids.insert(CDDA_DIR_ID);
    let mut used_paths: HashSet<String> = HashSet::with_capacity(audio_tracks.len());

    for (idx, track) in audio_tracks.iter().enumerate() {
        let mut id = TAG_CDDA | u64::from(track.number.max(1));
        if !used_ids.insert(id) {
            // Disambiguate malformed sheets with duplicate track numbers.
            id = TAG_CDDA | (1u64 << 32) | ((idx as u64) + 1);
            used_ids.insert(id);
        }

        let base_name = track_filename(track);
        let mut name = base_name;
        let make_path = |n: &str| match prefix {
            Some(dir_name) => format!("/{}/{n}", dir_name.trim_matches('/')),
            None => format!("/{n}"),
        };
        let mut path = make_path(&name);
        if !used_paths.insert(path.clone()) {
            let stem = name.strip_suffix(".wav").unwrap_or(&name);
            name = format!("{stem}~{}.wav", idx + 1);
            path = make_path(&name);
            used_paths.insert(path.clone());
        }

        let pcm_bytes = track.sector_count.saturating_mul(CDDA_SECTOR_BYTES);
        let wav_size = (WAV_HEADER_LEN as u64).saturating_add(pcm_bytes);
        let duration_ms = track
            .sector_count
            .saturating_mul(1000)
            .checked_div(CDDA_FRAMES_PER_SEC)
            .unwrap_or(0);

        out.push(FsEntry {
            id,
            parent_id,
            name,
            path,
            kind: EntryKind::File,
            size: wav_size,
            created: None,
            modified: None,
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            extents: Vec::new(),
            fs_meta: json!({
                "cdda_track": true,
                "track_number": track.number,
                "start_lba": track.start_lba,
                "sector_count": track.sector_count,
                "duration_ms": duration_ms,
                "title": track.title,
                "performer": track.performer,
                "pcm_bytes": pcm_bytes,
            }),
        });
    }

    out
}

/// Reads bytes from a synthesized CD-DA `.wav` entry: bytes `0..44` come from the
/// RIFF/WAVE header, and bytes `44..` come from exact 2352-byte raw optical sectors via
/// [`BlockDevice::read_raw_optical_sector`]. Unreadable non-fatal sectors are zero-filled.
pub fn read_cdda_entry_at(
    dev: &dyn BlockDevice,
    entry: &FsEntry,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, BibFsError> {
    if entry.kind == EntryKind::Directory || buf.is_empty() {
        return Ok(0);
    }
    let start_lba = entry
        .fs_meta
        .get("start_lba")
        .and_then(Value::as_u64)
        .ok_or_else(|| BibFsError::Corrupt("CD-DA entry missing start_lba".into()))?;
    let sector_count = entry
        .fs_meta
        .get("sector_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pcm_bytes = entry
        .fs_meta
        .get("pcm_bytes")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| sector_count.saturating_mul(CDDA_SECTOR_BYTES));
    let total_size = entry
        .size
        .min((WAV_HEADER_LEN as u64).saturating_add(pcm_bytes));

    if offset >= total_size {
        return Ok(0);
    }
    let want = usize::try_from((total_size - offset).min(buf.len() as u64)).unwrap_or(buf.len());
    let mut done = 0usize;

    // 1. Synthesized 44-byte RIFF/WAVE header.
    if offset < WAV_HEADER_LEN as u64 {
        let hdr = wav_header(pcm_bytes);
        let h_start = offset as usize;
        let h_take = (WAV_HEADER_LEN - h_start).min(want);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(..h_take),
            hdr.get(h_start..h_start.saturating_add(h_take)),
        ) {
            dst.copy_from_slice(src);
        }
        done = done.saturating_add(h_take);
    }

    // 2. Raw 2352-byte CD-DA PCM frames.
    let mut sector_buf = [0u8; 2352];
    while done < want {
        let pos = offset.saturating_add(done as u64);
        let pcm_off = pos.saturating_sub(WAV_HEADER_LEN as u64);
        let rel_sector = pcm_off / CDDA_SECTOR_BYTES;
        let within = (pcm_off % CDDA_SECTOR_BYTES) as usize;
        let take = (CDDA_SECTOR_BYTES as usize - within).min(want - done);

        let lba = start_lba.saturating_add(rel_sector);
        let dst = buf.get_mut(done..done.saturating_add(take));
        match dev.read_raw_optical_sector(lba, &mut sector_buf) {
            Some(Ok(())) => {
                if let (Some(d), Some(s)) =
                    (dst, sector_buf.get(within..within.saturating_add(take)))
                {
                    d.copy_from_slice(s);
                }
            }
            Some(Err(e)) if bib_io::device::is_fatal_device_error(&e) => {
                return Err(BibFsError::Io(e));
            }
            Some(Err(_)) | None => {
                if let Some(d) = dst {
                    d.fill(0);
                }
            }
        }
        done = done.saturating_add(take);
    }

    Ok(done)
}

fn audio_cd_info(layout: &OpticalLayout) -> Option<ProbeResult> {
    if !layout.has_audio_tracks() || layout.has_data_tracks() {
        return None;
    }
    let audio_tracks: Vec<&OpticalTrack> =
        layout.tracks.iter().filter(|t| t.mode.is_audio()).collect();
    let total_sectors: u64 = audio_tracks
        .iter()
        .map(|t| t.sector_count)
        .fold(0u64, u64::saturating_add);
    let total_audio_bytes: u64 = audio_tracks
        .iter()
        .map(|t| {
            (WAV_HEADER_LEN as u64).saturating_add(t.sector_count.saturating_mul(CDDA_SECTOR_BYTES))
        })
        .fold(0u64, u64::saturating_add);
    let total_duration_ms = total_sectors
        .saturating_mul(1000)
        .checked_div(CDDA_FRAMES_PER_SEC)
        .unwrap_or(0);
    let tracks_json: Vec<Value> = audio_tracks
        .iter()
        .map(|t| {
            let pcm_bytes = t.sector_count.saturating_mul(CDDA_SECTOR_BYTES);
            let duration_ms = t
                .sector_count
                .saturating_mul(1000)
                .checked_div(CDDA_FRAMES_PER_SEC)
                .unwrap_or(0);
            json!({
                "number": t.number,
                "start_lba": t.start_lba,
                "sector_count": t.sector_count,
                "duration_ms": duration_ms,
                "pcm_bytes": pcm_bytes,
                "wav_size": (WAV_HEADER_LEN as u64).saturating_add(pcm_bytes),
                "title": t.title,
                "performer": t.performer,
                "filename": track_filename(t),
            })
        })
        .collect();

    Some(ProbeResult {
        kind: FilesystemKind::AudioCd,
        confidence: ProbeConfidence::Definite,
        label: layout.disc_title.clone(),
        uuid: None,
        block_size: CDDA_SECTOR_BYTES as u32,
        total_bytes: total_audio_bytes,
        encrypted: false,
        encryption_info: None,
        details: json!({
            "track_count": audio_tracks.len(),
            "total_duration_ms": total_duration_ms,
            "disc_performer": layout.disc_performer,
            "tracks": tracks_json,
        }),
    })
}

impl FilesystemDriver for AudioCdDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::AudioCd
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let layout = dev.optical_layout()?;
        audio_cd_info(layout)
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let info = dev
            .optical_layout()
            .and_then(audio_cd_info)
            .ok_or_else(|| BibFsError::NotFound("no pure Audio CD-DA tracks".into()))?;
        Ok(Box::new(AudioCdMounted { dev, info }))
    }
}

/// An opened Red Book Audio CD-DA volume.
#[derive(Debug)]
pub struct AudioCdMounted {
    dev: Arc<dyn BlockDevice>,
    info: ProbeResult,
}

impl MountedFs for AudioCdMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        if opts.history_id.is_some() {
            return Err(BibFsError::NotFound("no history points".into()));
        }
        let mut em = Emitter::new(emit);
        em.phase("audio tracks");
        if opts.include_live {
            if let Some(layout) = self.dev.optical_layout() {
                let entries = cdda_entries(layout, None);
                em.extend(entries, opts)?;
            }
        }
        em.flush();
        Ok(())
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(None)
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        read_cdda_entry_at(self.dev.as_ref(), entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.dev.as_ref(), phys_offset, buf)
    }
}
