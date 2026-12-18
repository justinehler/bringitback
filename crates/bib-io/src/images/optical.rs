//! Optical disc image containers and track/session layouts:
//!
//! - `.bin` + `.cue` (single-BIN multi-track and multi-BIN CUE sheets, `BINARY` / `WAVE` /
//!   `MOTOROLA`, `PREGAP`, `INDEX 00`/`01`, `REM SESSION N`);
//! - `.ccd` + `.img` (CloneCD INI descriptor + raw 2352-byte sector image, multi-session);
//! - `.nrg` (Nero Burning ROM v1 `NERO` and v2 `NER5` with `DAOI`/`DAOX`, `ETNF`/`ETN2`,
//!   `SINF`, `CUEX`/`CUES`, `END!`);
//! - Raw 2352-byte CD-ROM `.bin` auto-detection (CD-ROM 12-byte sync pattern across
//!   consecutive sectors).
//!
//! [`OpticalBlockDevice`] exposes the disc's logical 2048-byte sector address space via
//! [`BlockDevice`], while preserving the full [`OpticalLayout`] and raw 2352-byte sector
//! access via [`BlockDevice::optical_layout`] and [`BlockDevice::read_raw_optical_sector`].

use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::util::{
    add, be_u32, be_u64, corrupt, mul, read_head, read_mapped, read_vec, sub, unsupported,
};
use crate::{invalid_input, BlockDevice, FileBlockDevice, Result};

/// Standard 12-byte CD-ROM sector sync header (`00 FF .. FF 00`).
pub const CD_SYNC_PATTERN: [u8; 12] = [
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
];

/// Standard logical user-data sector size for data optical discs (CD/DVD/Blu-ray).
pub const OPTICAL_LOGICAL_SECTOR_SIZE: u32 = 2048;

/// Standard raw CD sector frame size (sync + header + data + EDC/ECC, or CD-DA PCM).
pub const OPTICAL_RAW_SECTOR_SIZE: u32 = 2352;

/// Maximum size of a text descriptor file (`.cue` or `.ccd`) read into memory.
const MAX_SHEET_BYTES: u64 = 4 << 20;

/// Maximum number of Nero `.nrg` metadata chunks parsed from a single image.
const MAX_NRG_CHUNKS: usize = 1024;

/// Maximum payload size of a single Nero `.nrg` metadata chunk.
const MAX_NRG_CHUNK_BYTES: u64 = 16 << 20;

/// Maximum number of tracks accepted in a single optical disc layout.
const MAX_TRACKS: usize = 1024;

/// Data or audio mode of an optical disc track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackMode {
    /// Yellow Book CD-ROM Mode 1 (2048-byte user data per sector).
    Mode1,
    /// CD-ROM XA Mode 2 Form 1 (2048-byte user data with XA subheader).
    Mode2Form1,
    /// CD-ROM XA Mode 2 Form 2 (2324-byte user data, e.g. Video CD / SVCD).
    Mode2Form2,
    /// Red Book CD-DA audio (2352-byte 16-bit 44.1 kHz stereo PCM).
    Audio,
    /// Unspecified raw 2352-byte sector track.
    Raw,
}

impl TrackMode {
    /// Returns `true` if this track carries addressable filesystem/data payload.
    pub fn is_data(self) -> bool {
        matches!(
            self,
            TrackMode::Mode1 | TrackMode::Mode2Form1 | TrackMode::Mode2Form2
        )
    }

    /// Returns `true` if this track carries CD-DA audio PCM.
    pub fn is_audio(self) -> bool {
        matches!(self, TrackMode::Audio)
    }
}

/// Physical-to-logical sector geometry for a track's backing storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SectorGeometry {
    /// Bytes per sector in the backing image (e.g. 2048, 2324, 2336, or 2352).
    pub sector_size: u32,
    /// Byte offset of user data within each backing sector.
    pub data_offset: u32,
    /// Number of user-data bytes per sector (2048, 2324, or 2352).
    pub user_size: u32,
}

impl SectorGeometry {
    /// Standard geometry for `(mode, raw_sector_size)`, if valid.
    pub fn for_mode(mode: TrackMode, raw_sector_size: u32) -> Option<Self> {
        let (data_offset, user_size) = match (mode, raw_sector_size) {
            (TrackMode::Mode1, 2048) => (0, 2048),
            (TrackMode::Mode1, 2352) => (16, 2048),
            (TrackMode::Mode2Form1, 2048) => (0, 2048),
            (TrackMode::Mode2Form1, 2336) => (8, 2048),
            (TrackMode::Mode2Form1, 2352) => (24, 2048),
            (TrackMode::Mode2Form2, 2324) => (0, 2324),
            (TrackMode::Mode2Form2, 2336) => (8, 2324),
            (TrackMode::Mode2Form2, 2352) => (24, 2324),
            (TrackMode::Audio, 2352) | (TrackMode::Raw, 2352) => (0, 2352),
            _ => return None,
        };
        Some(Self {
            sector_size: raw_sector_size,
            data_offset,
            user_size,
        })
    }
}

/// One track on an optical disc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalTrack {
    /// 1-based track number.
    pub number: u32,
    /// 1-based session number.
    pub session: u32,
    /// Data or audio mode of this track.
    pub mode: TrackMode,
    /// Disc-absolute logical block address (LBA) where `INDEX 01` begins.
    pub start_lba: u64,
    /// Number of sectors in this track starting at `start_lba`.
    pub sector_count: u64,
    /// Number of pregap sectors preceding `INDEX 01`.
    pub pregap_sectors: u64,
    /// Backing sector size in bytes (2048, 2324, 2336, or 2352).
    pub raw_sector_size: u32,
    /// Byte offset of user data within each backing sector.
    pub data_offset: u32,
    /// User payload size in bytes per sector (2048, 2324, or 2352).
    pub user_sector_size: u32,
    /// Index into the backing file table of [`OpticalBlockDevice`].
    pub file_index: usize,
    /// Byte offset in the backing file where `start_lba` begins.
    pub file_byte_offset: u64,
    /// Track title (e.g. from CUE `TITLE`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Track performer (e.g. from CUE `PERFORMER`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performer: Option<String>,
}

impl OpticalTrack {
    /// Returns this track's [`SectorGeometry`].
    pub fn geometry(&self) -> SectorGeometry {
        SectorGeometry {
            sector_size: self.raw_sector_size,
            data_offset: self.data_offset,
            user_size: self.user_sector_size,
        }
    }

    /// Disc-absolute LBA one past the last sector of this track.
    pub fn end_lba(&self) -> u64 {
        self.start_lba.saturating_add(self.sector_count)
    }
}

/// One session on a single-session or multi-session optical disc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalSession {
    /// 1-based session number.
    pub number: u32,
    /// Disc-absolute LBA of the start of this session.
    pub start_lba: u64,
    /// Total sector span of this session.
    pub sector_count: u64,
    /// 1-based number of the first track in this session.
    pub first_track: u32,
    /// 1-based number of the last track in this session.
    pub last_track: u32,
}

/// Session and track table of an optical disc image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalLayout {
    /// Disc-level title (e.g. from CUE `TITLE`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disc_title: Option<String>,
    /// Disc-level performer (e.g. from CUE `PERFORMER`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disc_performer: Option<String>,
    /// Total addressable logical sectors on the disc.
    pub total_sectors: u64,
    /// Sessions on the disc, ordered by session number.
    pub sessions: Vec<OpticalSession>,
    /// Tracks on the disc, ordered by disc position.
    pub tracks: Vec<OpticalTrack>,
}

impl OpticalLayout {
    /// Returns `true` if the disc contains at least one data track.
    pub fn has_data_tracks(&self) -> bool {
        self.tracks.iter().any(|t| t.mode.is_data())
    }

    /// Returns `true` if the disc contains at least one CD-DA audio track.
    pub fn has_audio_tracks(&self) -> bool {
        self.tracks.iter().any(|t| t.mode.is_audio())
    }

    /// Returns the starting LBA of the first data track in each session that contains
    /// data tracks, in session order (for multi-session ISO 9660 / UDF probing).
    pub fn data_session_start_lbas(&self) -> Vec<u64> {
        let mut lbas = Vec::new();
        if self.sessions.is_empty() {
            if let Some(first) = self.tracks.iter().find(|t| t.mode.is_data()) {
                lbas.push(first.start_lba);
            }
            return lbas;
        }
        for session in &self.sessions {
            if let Some(track) = self
                .tracks
                .iter()
                .find(|t| t.session == session.number && t.mode.is_data())
            {
                if !lbas.contains(&track.start_lba) {
                    lbas.push(track.start_lba);
                }
            }
        }
        lbas
    }

    /// Returns the track covering disc-absolute `lba`, or `None` if `lba` falls in a
    /// pregap, inter-session gap, or past the end of the disc.
    pub fn track_for_lba(&self, lba: u64) -> Option<&OpticalTrack> {
        self.tracks
            .iter()
            .find(|t| lba >= t.start_lba && lba < t.end_lba())
    }
}

/// Builds session summaries from a list of tracks grouped by `track.session`.
fn build_sessions(tracks: &[OpticalTrack]) -> Vec<OpticalSession> {
    let mut by_session: BTreeMap<u32, (u64, u64, u32, u32)> = BTreeMap::new();
    for track in tracks {
        let start = track.start_lba;
        let end = track.end_lba();
        by_session
            .entry(track.session)
            .and_modify(|(s_start, s_end, first, last)| {
                *s_start = (*s_start).min(start);
                *s_end = (*s_end).max(end);
                *first = (*first).min(track.number);
                *last = (*last).max(track.number);
            })
            .or_insert((start, end, track.number, track.number));
    }
    by_session
        .into_iter()
        .map(
            |(number, (start_lba, end_lba, first_track, last_track))| OpticalSession {
                number,
                start_lba,
                sector_count: end_lba.saturating_sub(start_lba),
                first_track,
                last_track,
            },
        )
        .collect()
}

/// Returns `true` if a raw 2352-byte Mode 2 sector's XA subheader (byte 18, bit 5)
/// indicates Form 2 (2324-byte user data) rather than Form 1 (2048-byte user data).
pub fn is_mode2_form2_sector(raw_sector: &[u8; 2352]) -> bool {
    raw_sector.get(15) == Some(&2) && raw_sector.get(18).is_some_and(|&b| (b & 0x20) != 0)
}

// ------------------------------------------------------------------ CUE / BIN

/// Backing file format declared on a CUE `FILE` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CueFileKind {
    /// Raw little-endian binary track image (`BINARY`).
    Binary,
    /// Raw big-endian binary track image (`MOTOROLA`).
    Motorola,
    /// RIFF/WAVE PCM audio track (`WAVE`).
    Wave,
}

/// One `FILE` entry parsed from a CUE sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CueFile {
    /// Companion file name as written in the CUE sheet.
    pub name: String,
    /// Backing file kind.
    pub kind: CueFileKind,
}

/// One `TRACK` entry parsed from a CUE sheet before resolving backing file sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CueTrack {
    /// 1-based track number.
    pub number: u32,
    /// 1-based session number (from `REM SESSION N`, default 1).
    pub session: u32,
    /// Track mode.
    pub mode: TrackMode,
    /// Sector geometry for this track.
    pub geometry: SectorGeometry,
    /// Index into [`ParsedCue::files`].
    pub file_index: usize,
    /// Virtual pregap sectors from `PREGAP MM:SS:FF`.
    pub pregap: u64,
    /// Virtual postgap sectors from `POSTGAP MM:SS:FF`.
    pub postgap: u64,
    /// File-relative frame offset of `INDEX 00`, if present.
    pub index0: Option<u64>,
    /// File-relative frame offset of `INDEX 01`.
    pub index1: u64,
    /// Track title, if present.
    pub title: Option<String>,
    /// Track performer, if present.
    pub performer: Option<String>,
}

/// A parsed CUE sheet before resolving backing file sizes on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCue {
    /// Disc-level title, if present.
    pub disc_title: Option<String>,
    /// Disc-level performer, if present.
    pub disc_performer: Option<String>,
    /// Backing files referenced by the sheet.
    pub files: Vec<CueFile>,
    /// Tracks listed in the sheet.
    pub tracks: Vec<CueTrack>,
}

impl ParsedCue {
    /// Resolves this CUE sheet into an [`OpticalLayout`] given the byte length of each
    /// backing file (with data starting at byte offset 0 in each file).
    pub fn build_layout(&self, file_sizes: &[u64]) -> Result<OpticalLayout> {
        let spans: Vec<(u64, u64)> = file_sizes.iter().map(|&len| (0u64, len)).collect();
        self.build_layout_with_spans(&spans)
    }

    /// Resolves this CUE sheet into an [`OpticalLayout`] given `(data_start, data_len)`
    /// for each backing file (allowing RIFF/WAVE headers to be skipped cleanly).
    pub fn build_layout_with_spans(&self, file_spans: &[(u64, u64)]) -> Result<OpticalLayout> {
        if file_spans.len() != self.files.len() {
            return Err(invalid_input(format!(
                "CUE sheet references {} file(s) but {} size(s) were provided",
                self.files.len(),
                file_spans.len()
            )));
        }
        if self.tracks.is_empty() {
            return Err(corrupt("CUE sheet defines no tracks"));
        }

        let mut tracks = Vec::with_capacity(self.tracks.len());
        let mut disc_lba = 0u64;
        let mut prev_file_index: Option<usize> = None;
        let mut file_byte_cursor = 0u64;
        let mut prev_file_frame = 0u64;

        for (i, ct) in self.tracks.iter().enumerate() {
            let &(data_start, data_len) = file_spans
                .get(ct.file_index)
                .ok_or_else(|| corrupt("CUE track references missing file index"))?;
            let data_end = add(data_start, data_len)?;
            let sec_bytes = u64::from(ct.geometry.sector_size);

            let same_file_as_prev = prev_file_index == Some(ct.file_index);
            if !same_file_as_prev {
                file_byte_cursor = data_start;
                prev_file_frame = 0;
            }

            let earliest_idx = ct.index0.unwrap_or(ct.index1);
            if same_file_as_prev && earliest_idx < prev_file_frame {
                return Err(corrupt(format!(
                    "CUE track {} index ({earliest_idx}) precedes previous track offset ({prev_file_frame})",
                    ct.number
                )));
            }

            let in_file_pregap = if let Some(i0) = ct.index0 {
                let lead_gap = i0.saturating_sub(prev_file_frame);
                let pregap_frames = ct.index1.saturating_sub(i0);
                // Advance past any unindexed gap + INDEX 00..INDEX 01 frames in the file.
                let advance_frames = add(lead_gap, pregap_frames)?;
                file_byte_cursor = add(file_byte_cursor, mul(advance_frames, sec_bytes)?)?;
                if i > 0 {
                    disc_lba = add(disc_lba, lead_gap)?;
                }
                pregap_frames
            } else {
                let lead_frames = ct.index1.saturating_sub(prev_file_frame);
                file_byte_cursor = add(file_byte_cursor, mul(lead_frames, sec_bytes)?)?;
                lead_frames
            };

            let total_pregap = add(ct.pregap, in_file_pregap)?;
            // Track 1 INDEX 01 always starts at disc LBA 0 (its pregap sits in the
            // negative 00:00:00..00:02:00 lead-in window). Only subsequent tracks'
            // pregaps advance the logical disc LBA cursor.
            if i > 0 {
                disc_lba = add(disc_lba, total_pregap)?;
            }

            if file_byte_cursor > data_end {
                return Err(corrupt(format!(
                    "CUE track {} byte offset {file_byte_cursor} exceeds backing file size {data_end}",
                    ct.number
                )));
            }

            let next_in_same_file = self
                .tracks
                .get(i + 1)
                .filter(|next| next.file_index == ct.file_index);

            let sector_count = if let Some(next) = next_in_same_file {
                let next_start_frame = next.index0.unwrap_or(next.index1);
                if next_start_frame < ct.index1 {
                    return Err(corrupt(format!(
                        "CUE track {} starts before track {} INDEX 01",
                        next.number, ct.number
                    )));
                }
                let count = next_start_frame - ct.index1;
                let track_bytes = mul(count, sec_bytes)?;
                if add(file_byte_cursor, track_bytes)? > data_end {
                    return Err(corrupt(format!(
                        "CUE track {} extends past the end of its backing file",
                        ct.number
                    )));
                }
                count
            } else {
                (data_end - file_byte_cursor) / sec_bytes
            };

            let file_byte_offset = file_byte_cursor;
            let start_lba = disc_lba;

            file_byte_cursor = add(file_byte_cursor, mul(sector_count, sec_bytes)?)?;
            prev_file_frame = add(ct.index1, sector_count)?;
            prev_file_index = Some(ct.file_index);

            disc_lba = add(disc_lba, sector_count)?;
            disc_lba = add(disc_lba, ct.postgap)?;

            tracks.push(OpticalTrack {
                number: ct.number,
                session: ct.session,
                mode: ct.mode,
                start_lba,
                sector_count,
                pregap_sectors: total_pregap,
                raw_sector_size: ct.geometry.sector_size,
                data_offset: ct.geometry.data_offset,
                user_sector_size: ct.geometry.user_size,
                file_index: ct.file_index,
                file_byte_offset,
                title: ct.title.clone(),
                performer: ct.performer.clone(),
            });
        }

        let total_sectors = tracks
            .iter()
            .map(OpticalTrack::end_lba)
            .max()
            .unwrap_or(0)
            .max(disc_lba);
        let sessions = build_sessions(&tracks);
        Ok(OpticalLayout {
            disc_title: self.disc_title.clone(),
            disc_performer: self.disc_performer.clone(),
            total_sectors,
            sessions,
            tracks,
        })
    }
}

/// Parses an `MM:SS:FF` CUE timestamp into frames (75 frames/second).
fn parse_msf(token: &str) -> Result<u64> {
    let mut parts = token.split(':');
    let mm_str = parts
        .next()
        .ok_or_else(|| corrupt(format!("invalid MSF timestamp `{token}`")))?;
    let ss_str = parts
        .next()
        .ok_or_else(|| corrupt(format!("invalid MSF timestamp `{token}`")))?;
    let ff_str = parts
        .next()
        .ok_or_else(|| corrupt(format!("invalid MSF timestamp `{token}`")))?;
    if parts.next().is_some() {
        return Err(corrupt(format!("invalid MSF timestamp `{token}`")));
    }
    let mm: u64 = mm_str
        .parse()
        .map_err(|_| corrupt(format!("invalid MSF minutes in `{token}`")))?;
    let ss: u64 = ss_str
        .parse()
        .map_err(|_| corrupt(format!("invalid MSF seconds in `{token}`")))?;
    let ff: u64 = ff_str
        .parse()
        .map_err(|_| corrupt(format!("invalid MSF frames in `{token}`")))?;
    if ss >= 60 || ff >= 75 {
        return Err(corrupt(format!("MSF timestamp `{token}` out of range")));
    }
    let total_secs = mm
        .checked_mul(60)
        .and_then(|m| m.checked_add(ss))
        .ok_or_else(|| corrupt("MSF timestamp overflows"))?;
    total_secs
        .checked_mul(75)
        .and_then(|s| s.checked_add(ff))
        .ok_or_else(|| corrupt("MSF timestamp overflows"))
}

/// Parses either a `"quoted string"` (returning the inner text and the remainder after the
/// closing quote) or an unquoted whitespace-delimited token.
fn parse_cue_arg(s: &str) -> Result<(String, &str)> {
    let s = s.trim_start();
    if let Some(after_open) = s.strip_prefix('"') {
        let close = after_open
            .find('"')
            .ok_or_else(|| corrupt("unterminated quoted string in CUE sheet"))?;
        let val = after_open.get(..close).unwrap_or_default().to_string();
        let rest = after_open.get(close + 1..).unwrap_or_default();
        Ok((val, rest))
    } else {
        let mut parts = s.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or_default();
        if first.is_empty() {
            return Err(corrupt("missing argument in CUE sheet"));
        }
        let rest = parts.next().unwrap_or_default();
        Ok((first.to_string(), rest))
    }
}

/// Parses a CUE `TITLE` or `PERFORMER` value (quoted, or the rest of the line unquoted).
fn parse_cue_string_rest(s: &str) -> Result<String> {
    let s = s.trim();
    if s.starts_with('"') {
        let (val, _) = parse_cue_arg(s)?;
        Ok(val)
    } else if s.is_empty() {
        Err(corrupt("empty string value in CUE sheet"))
    } else {
        Ok(s.to_string())
    }
}

fn parse_cue_track_mode(mode_str: &str) -> Result<(TrackMode, SectorGeometry)> {
    let upper = mode_str.to_ascii_uppercase();
    let (mode, size) = match upper.as_str() {
        "MODE1/2352" => (TrackMode::Mode1, 2352),
        "MODE1/2048" => (TrackMode::Mode1, 2048),
        "MODE2/2352" | "CDI/2352" => (TrackMode::Mode2Form1, 2352),
        "MODE2/2336" | "CDI/2336" => (TrackMode::Mode2Form1, 2336),
        "MODE2/2324" => (TrackMode::Mode2Form2, 2324),
        "MODE2/2048" => (TrackMode::Mode2Form1, 2048),
        "AUDIO" => (TrackMode::Audio, 2352),
        other => {
            return Err(unsupported(format!("unsupported CUE track mode `{other}`")));
        }
    };
    let geometry = SectorGeometry::for_mode(mode, size)
        .ok_or_else(|| corrupt(format!("invalid CUE track geometry for `{upper}`")))?;
    Ok((mode, geometry))
}

/// Parses a `.cue` sheet from text into a [`ParsedCue`].
pub fn parse_cue(text: &str) -> Result<ParsedCue> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut disc_title: Option<String> = None;
    let mut disc_performer: Option<String> = None;
    let mut files: Vec<CueFile> = Vec::new();
    let mut tracks: Vec<CueTrack> = Vec::new();

    struct PendingTrack {
        number: u32,
        session: u32,
        mode: TrackMode,
        geometry: SectorGeometry,
        file_index: usize,
        pregap: u64,
        postgap: u64,
        index0: Option<u64>,
        index1: Option<u64>,
        title: Option<String>,
        performer: Option<String>,
    }

    let mut current_session: u32 = 1;
    let mut current_file: Option<usize> = None;
    let mut current_track: Option<PendingTrack> = None;

    let flush_track = |pending: &mut Option<PendingTrack>, out: &mut Vec<CueTrack>| -> Result<()> {
        if let Some(t) = pending.take() {
            let index1 = t
                .index1
                .ok_or_else(|| corrupt(format!("CUE track {} is missing INDEX 01", t.number)))?;
            if let Some(i0) = t.index0 {
                if i0 > index1 {
                    return Err(corrupt(format!(
                        "CUE track {} has INDEX 00 ({i0}) after INDEX 01 ({index1})",
                        t.number
                    )));
                }
            }
            if out.len() >= MAX_TRACKS {
                return Err(corrupt("CUE sheet exceeds maximum track limit"));
            }
            out.push(CueTrack {
                number: t.number,
                session: t.session,
                mode: t.mode,
                geometry: t.geometry,
                file_index: t.file_index,
                pregap: t.pregap,
                postgap: t.postgap,
                index0: t.index0,
                index1,
                title: t.title,
                performer: t.performer,
            });
        }
        Ok(())
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (cmd, rest) = match line.find(char::is_whitespace) {
            Some(pos) => (
                line.get(..pos).unwrap_or_default(),
                line.get(pos..).unwrap_or_default().trim_start(),
            ),
            None => (line, ""),
        };
        match cmd.to_ascii_uppercase().as_str() {
            "REM" => {
                let mut words = rest.split_whitespace();
                if let Some(subcmd) = words.next() {
                    if subcmd.eq_ignore_ascii_case("SESSION") {
                        if let Some(num_str) = words.next() {
                            let sess: u32 = num_str.parse().map_err(|_| {
                                corrupt(format!("invalid REM SESSION number `{num_str}`"))
                            })?;
                            if sess == 0 {
                                return Err(corrupt("REM SESSION number must be >= 1"));
                            }
                            current_session = sess;
                        }
                    }
                }
            }
            "TITLE" => {
                let val = parse_cue_string_rest(rest)?;
                if let Some(t) = current_track.as_mut() {
                    t.title = Some(val);
                } else {
                    disc_title = Some(val);
                }
            }
            "PERFORMER" => {
                let val = parse_cue_string_rest(rest)?;
                if let Some(t) = current_track.as_mut() {
                    t.performer = Some(val);
                } else {
                    disc_performer = Some(val);
                }
            }
            "FILE" => {
                flush_track(&mut current_track, &mut tracks)?;
                let (name, after_name) = parse_cue_arg(rest)?;
                let kind_token = after_name
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| corrupt(format!("CUE FILE `{name}` is missing file type")))?;
                let kind = match kind_token.to_ascii_uppercase().as_str() {
                    "BINARY" => CueFileKind::Binary,
                    "MOTOROLA" => CueFileKind::Motorola,
                    "WAVE" => CueFileKind::Wave,
                    other => {
                        return Err(unsupported(format!("unsupported CUE FILE type `{other}`")));
                    }
                };
                if files.len() >= MAX_TRACKS {
                    return Err(corrupt("CUE sheet exceeds maximum file limit"));
                }
                files.push(CueFile { name, kind });
                current_file = Some(files.len() - 1);
            }
            "TRACK" => {
                flush_track(&mut current_track, &mut tracks)?;
                let file_index = current_file
                    .ok_or_else(|| corrupt("CUE TRACK appeared before any FILE directive"))?;
                let mut words = rest.split_whitespace();
                let num_str = words
                    .next()
                    .ok_or_else(|| corrupt("CUE TRACK is missing track number"))?;
                let mode_str = words
                    .next()
                    .ok_or_else(|| corrupt("CUE TRACK is missing track mode"))?;
                let number: u32 = num_str
                    .parse()
                    .map_err(|_| corrupt(format!("invalid CUE track number `{num_str}`")))?;
                if number == 0 {
                    return Err(corrupt("CUE track number must be >= 1"));
                }
                let (mode, geometry) = parse_cue_track_mode(mode_str)?;
                current_track = Some(PendingTrack {
                    number,
                    session: current_session,
                    mode,
                    geometry,
                    file_index,
                    pregap: 0,
                    postgap: 0,
                    index0: None,
                    index1: None,
                    title: None,
                    performer: None,
                });
            }
            "PREGAP" => {
                let t = current_track
                    .as_mut()
                    .ok_or_else(|| corrupt("CUE PREGAP appeared outside a TRACK"))?;
                let msf = rest
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| corrupt("CUE PREGAP is missing MSF value"))?;
                t.pregap = add(t.pregap, parse_msf(msf)?)?;
            }
            "POSTGAP" => {
                let t = current_track
                    .as_mut()
                    .ok_or_else(|| corrupt("CUE POSTGAP appeared outside a TRACK"))?;
                let msf = rest
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| corrupt("CUE POSTGAP is missing MSF value"))?;
                t.postgap = add(t.postgap, parse_msf(msf)?)?;
            }
            "INDEX" => {
                let t = current_track
                    .as_mut()
                    .ok_or_else(|| corrupt("CUE INDEX appeared outside a TRACK"))?;
                let mut words = rest.split_whitespace();
                let idx_str = words
                    .next()
                    .ok_or_else(|| corrupt("CUE INDEX is missing index number"))?;
                let msf_str = words
                    .next()
                    .ok_or_else(|| corrupt("CUE INDEX is missing MSF timestamp"))?;
                let idx: u32 = idx_str
                    .parse()
                    .map_err(|_| corrupt(format!("invalid CUE INDEX number `{idx_str}`")))?;
                let frames = parse_msf(msf_str)?;
                match idx {
                    0 => t.index0 = Some(frames),
                    1 => t.index1 = Some(frames),
                    _ => {}
                }
            }
            // Standard informational directives we accept and ignore.
            "CATALOG" | "CDTEXTFILE" | "FLAGS" | "ISRC" | "SONGWRITER" => {}
            _ => {}
        }
    }

    flush_track(&mut current_track, &mut tracks)?;
    if files.is_empty() || tracks.is_empty() {
        return Err(corrupt(
            "CUE sheet must contain at least one FILE and one TRACK",
        ));
    }
    Ok(ParsedCue {
        disc_title,
        disc_performer,
        files,
        tracks,
    })
}

/// Checks if `path` contains a valid CUE sheet.
pub(crate) fn looks_like_cue_file(path: &Path) -> Result<bool> {
    let file = FileBlockDevice::open(path)?;
    if file.len() == 0 || file.len() > MAX_SHEET_BYTES {
        return Ok(false);
    }
    let raw = read_vec(&file, 0, file.len(), MAX_SHEET_BYTES, "CUE sheet")?;
    let text = String::from_utf8_lossy(&raw);
    Ok(parse_cue(&text).is_ok())
}

// ------------------------------------------------------------------ CloneCD (.ccd + .img)

fn parse_ccd_i64(val: &str) -> Option<i64> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn parse_ccd_u32(val: &str) -> Option<u32> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Checks if `text` starts with a `[CloneCD]` INI header (ignoring leading whitespace/BOM).
pub(crate) fn is_ccd_text(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with(';') && !l.starts_with('#'))
        .is_some_and(|first| first.eq_ignore_ascii_case("[CloneCD]"))
}

/// Checks if `path` starts with a `[CloneCD]` header.
pub(crate) fn looks_like_ccd_file(path: &Path) -> Result<bool> {
    let file = FileBlockDevice::open(path)?;
    if file.len() == 0 || file.len() > MAX_SHEET_BYTES {
        return Ok(false);
    }
    let head: [u8; 512] = read_head(&file, 0)?;
    let valid_len = usize::try_from(file.len().min(512)).unwrap_or(512);
    let text = String::from_utf8_lossy(head.get(..valid_len).unwrap_or_default());
    Ok(is_ccd_text(&text))
}

/// Parses a CloneCD `.ccd` INI descriptor given the byte length of its companion `.img`
/// file.
pub fn parse_ccd(text: &str, img_len: u64) -> Result<OpticalLayout> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !is_ccd_text(text) {
        return Err(corrupt(
            "not a CloneCD .ccd descriptor (missing [CloneCD] header)",
        ));
    }

    #[derive(Default)]
    struct CcdEntry {
        session: Option<u32>,
        point: Option<u32>,
        control: Option<u32>,
        plba: Option<i64>,
        pmin: Option<i64>,
        psec: Option<i64>,
        pframe: Option<i64>,
    }

    impl CcdEntry {
        fn resolved_lba(&self) -> Option<i64> {
            if let Some(lba) = self.plba {
                return Some(lba);
            }
            let (m, s, f) = (self.pmin?, self.psec?, self.pframe?);
            if !(0..60).contains(&s) || !(0..75).contains(&f) || m < 0 {
                return None;
            }
            m.checked_mul(60)?
                .checked_add(s)?
                .checked_mul(75)?
                .checked_add(f)?
                .checked_sub(150)
        }
    }

    #[derive(Default)]
    struct CcdTrackSection {
        mode: Option<u32>,
        index0: Option<u64>,
        index1: Option<u64>,
    }

    enum SectionKind {
        Other,
        Entry(usize),
        Track(u32),
    }

    let mut entries: Vec<CcdEntry> = Vec::new();
    let mut track_sections: BTreeMap<u32, CcdTrackSection> = BTreeMap::new();
    let mut cur_section = SectionKind::Other;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let header = inner.trim();
            let mut words = header.split_whitespace();
            let first = words.next().unwrap_or_default();
            let second = words.next();
            if first.eq_ignore_ascii_case("Entry") && second.is_some() {
                if entries.len() < MAX_TRACKS * 4 {
                    entries.push(CcdEntry::default());
                    cur_section = SectionKind::Entry(entries.len() - 1);
                } else {
                    cur_section = SectionKind::Other;
                }
            } else if first.eq_ignore_ascii_case("TRACK") {
                if let Some(num) = second.and_then(parse_ccd_u32).filter(|&n| n >= 1) {
                    if track_sections.len() < MAX_TRACKS || track_sections.contains_key(&num) {
                        track_sections.entry(num).or_default();
                        cur_section = SectionKind::Track(num);
                    } else {
                        cur_section = SectionKind::Other;
                    }
                } else {
                    cur_section = SectionKind::Other;
                }
            } else {
                cur_section = SectionKind::Other;
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match cur_section {
            SectionKind::Entry(idx) => {
                if let Some(entry) = entries.get_mut(idx) {
                    if key.eq_ignore_ascii_case("Session") {
                        entry.session = parse_ccd_u32(val);
                    } else if key.eq_ignore_ascii_case("Point") {
                        entry.point = parse_ccd_u32(val);
                    } else if key.eq_ignore_ascii_case("Control") {
                        entry.control = parse_ccd_u32(val);
                    } else if key.eq_ignore_ascii_case("PLBA") {
                        entry.plba = parse_ccd_i64(val);
                    } else if key.eq_ignore_ascii_case("PMin") {
                        entry.pmin = parse_ccd_i64(val);
                    } else if key.eq_ignore_ascii_case("PSec") {
                        entry.psec = parse_ccd_i64(val);
                    } else if key.eq_ignore_ascii_case("PFrame") {
                        entry.pframe = parse_ccd_i64(val);
                    }
                }
            }
            SectionKind::Track(num) => {
                if let Some(ts) = track_sections.get_mut(&num) {
                    if key.eq_ignore_ascii_case("MODE") {
                        ts.mode = parse_ccd_u32(val);
                    } else if key.eq_ignore_ascii_case("INDEX 0") {
                        ts.index0 = parse_ccd_i64(val).and_then(|v| u64::try_from(v).ok());
                    } else if key.eq_ignore_ascii_case("INDEX 1") {
                        ts.index1 = parse_ccd_i64(val).and_then(|v| u64::try_from(v).ok());
                    }
                }
            }
            SectionKind::Other => {}
        }
    }

    // Collect TOC entry info per track (Point 0x01..=0x63) and session lead-outs (Point 0xa2).
    let mut entry_by_track: BTreeMap<u32, (u32, Option<u64>, Option<u32>)> = BTreeMap::new();
    let mut session_leadout: BTreeMap<u32, u64> = BTreeMap::new();
    for entry in &entries {
        let session = entry.session.unwrap_or(1).max(1);
        match entry.point {
            Some(p @ 1..=99) => {
                let plba = entry.resolved_lba().and_then(|v| u64::try_from(v).ok());
                entry_by_track.insert(p, (session, plba, entry.control));
            }
            Some(0xa2) => {
                if let Some(lba) = entry.resolved_lba().and_then(|v| u64::try_from(v).ok()) {
                    session_leadout.insert(session, lba);
                }
            }
            _ => {}
        }
    }

    // Union of track numbers from [TRACK N] and [Entry N].
    let mut track_numbers: Vec<u32> = track_sections
        .keys()
        .chain(entry_by_track.keys())
        .copied()
        .collect();
    track_numbers.sort_unstable();
    track_numbers.dedup();

    if track_numbers.is_empty() {
        return Err(corrupt("CloneCD .ccd descriptor contains no tracks"));
    }

    struct RawCcdTrack {
        number: u32,
        session: u32,
        mode: TrackMode,
        geometry: SectorGeometry,
        start_lba: u64,
        index0: Option<u64>,
    }

    let mut raw_tracks: Vec<RawCcdTrack> = Vec::with_capacity(track_numbers.len());
    for num in track_numbers {
        let ts = track_sections.get(&num);
        let te = entry_by_track.get(&num);
        let session = te.map(|&(s, _, _)| s).unwrap_or(1);
        let mode = match ts.and_then(|t| t.mode) {
            Some(0) => TrackMode::Audio,
            Some(1) => TrackMode::Mode1,
            Some(2) => TrackMode::Mode2Form1,
            Some(other) => {
                return Err(unsupported(format!(
                    "unsupported CloneCD track {num} MODE={other}"
                )));
            }
            None => match te.and_then(|&(_, _, ctrl)| ctrl) {
                Some(c) if (c & 0x04) != 0 => TrackMode::Mode1,
                _ => TrackMode::Audio,
            },
        };
        let geometry = SectorGeometry::for_mode(mode, OPTICAL_RAW_SECTOR_SIZE)
            .ok_or_else(|| corrupt("invalid CloneCD sector geometry"))?;
        let start_lba = ts
            .and_then(|t| t.index1)
            .or_else(|| te.and_then(|&(_, plba, _)| plba))
            .unwrap_or(0);
        let index0 = ts.and_then(|t| t.index0);
        raw_tracks.push(RawCcdTrack {
            number: num,
            session,
            mode,
            geometry,
            start_lba,
            index0,
        });
    }

    let img_sectors = img_len / u64::from(OPTICAL_RAW_SECTOR_SIZE);
    let mut tracks: Vec<OpticalTrack> = Vec::with_capacity(raw_tracks.len());
    for (i, rt) in raw_tracks.iter().enumerate() {
        let next = raw_tracks.get(i + 1);
        let end_lba = match next {
            Some(n) if n.session == rt.session => n.index0.unwrap_or(n.start_lba),
            Some(n) => session_leadout
                .get(&rt.session)
                .copied()
                .filter(|&lo| lo >= rt.start_lba)
                .unwrap_or_else(|| n.index0.unwrap_or(n.start_lba)),
            None => session_leadout
                .get(&rt.session)
                .copied()
                .filter(|&lo| lo >= rt.start_lba && lo <= img_sectors)
                .unwrap_or(img_sectors),
        };
        let end_lba = end_lba.min(img_sectors);
        let sector_count = end_lba.saturating_sub(rt.start_lba);
        let pregap_sectors = rt
            .index0
            .filter(|&i0| i0 < rt.start_lba)
            .map(|i0| rt.start_lba - i0)
            .unwrap_or(0);
        let file_byte_offset = mul(rt.start_lba, u64::from(OPTICAL_RAW_SECTOR_SIZE))?;

        tracks.push(OpticalTrack {
            number: rt.number,
            session: rt.session,
            mode: rt.mode,
            start_lba: rt.start_lba,
            sector_count,
            pregap_sectors,
            raw_sector_size: rt.geometry.sector_size,
            data_offset: rt.geometry.data_offset,
            user_sector_size: rt.geometry.user_size,
            file_index: 0,
            file_byte_offset,
            title: None,
            performer: None,
        });
    }

    let total_sectors = tracks.iter().map(OpticalTrack::end_lba).max().unwrap_or(0);
    let sessions = build_sessions(&tracks);
    Ok(OpticalLayout {
        disc_title: None,
        disc_performer: None,
        total_sectors,
        sessions,
        tracks,
    })
}

// ------------------------------------------------------------------ Nero (.nrg)

/// Returns `true` if `tag` is a known Nero `.nrg` metadata chunk identifier.
pub(crate) fn is_known_nrg_chunk_tag(tag: &[u8]) -> bool {
    matches!(
        tag,
        b"CUEX"
            | b"CUES"
            | b"DAOX"
            | b"DAOI"
            | b"ETN2"
            | b"ETNF"
            | b"SINF"
            | b"CDTX"
            | b"MTYP"
            | b"END!"
    )
}

/// Detects a Nero `.nrg` v1 (`NERO` + u32 BE) or v2 (`NER5` + u64 BE) footer in `tail`
/// (the last bytes of a `len`-byte file).
pub(crate) fn looks_like_nrg_footer(tail: &[u8], len: u64) -> bool {
    let Some((chunk_offset, _footer_offset)) = parse_nrg_footer_from_tail(tail, len) else {
        return false;
    };
    let valid_len = len.min(tail.len() as u64);
    let tail_start = len.saturating_sub(valid_len);
    if chunk_offset >= tail_start {
        if let Ok(rel) = usize::try_from(chunk_offset - tail_start) {
            if let Some(tag) = tail.get(rel..rel + 4) {
                return is_known_nrg_chunk_tag(tag);
            }
        }
    }
    true
}

/// Verifies that `dev` has a valid Nero `.nrg` footer AND that the 4 bytes at
/// `chunk_offset` match a known Nero chunk tag.
pub(crate) fn looks_like_nrg_device(dev: &dyn BlockDevice, tail: &[u8]) -> Result<bool> {
    let Some((chunk_offset, _footer_offset)) = parse_nrg_footer_from_tail(tail, dev.len()) else {
        return Ok(false);
    };
    let mut tag = [0u8; 4];
    dev.read_exact_at(chunk_offset, &mut tag)?;
    Ok(is_known_nrg_chunk_tag(&tag))
}

/// Returns `(chunk_offset, footer_offset)` if `tail` ends with a valid `NER5` or `NERO`
/// footer.
fn parse_nrg_footer_from_tail(tail: &[u8], len: u64) -> Option<(u64, u64)> {
    let valid_len = if len < tail.len() as u64 {
        usize::try_from(len).ok()?
    } else {
        tail.len()
    };
    let slice = tail.get(..valid_len)?;

    // Nero v2: 12-byte footer `NER5` + u64 BE chunk_offset.
    if slice.len() >= 12 && len >= 20 {
        let base = slice.len() - 12;
        if slice.get(base..base + 4) == Some(b"NER5".as_slice()) {
            let off_bytes = slice.get(base + 4..base + 12)?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(off_bytes);
            let chunk_offset = u64::from_be_bytes(arr);
            let footer_offset = len - 12;
            // Must leave room for at least an 8-byte `END!` chunk before the footer.
            if chunk_offset
                .checked_add(8)
                .is_some_and(|e| e <= footer_offset)
            {
                return Some((chunk_offset, footer_offset));
            }
        }
    }

    // Nero v1: 8-byte footer `NERO` + u32 BE chunk_offset.
    if slice.len() >= 8 && len >= 16 {
        let base = slice.len() - 8;
        if slice.get(base..base + 4) == Some(b"NERO".as_slice()) {
            let off_bytes = slice.get(base + 4..base + 8)?;
            let mut arr = [0u8; 4];
            arr.copy_from_slice(off_bytes);
            let chunk_offset = u64::from(u32::from_be_bytes(arr));
            let footer_offset = len - 8;
            if chunk_offset
                .checked_add(8)
                .is_some_and(|e| e <= footer_offset)
            {
                return Some((chunk_offset, footer_offset));
            }
        }
    }

    None
}

fn nrg_mode_to_track(
    mode_code: u8,
    hint_sector_size: Option<u16>,
) -> Result<(TrackMode, SectorGeometry)> {
    let (mode, size) = match mode_code {
        0x00 => (TrackMode::Mode1, 2048),
        0x02 => (TrackMode::Mode2Form1, 2048),
        0x03 => (TrackMode::Mode2Form1, 2336),
        0x05 => (TrackMode::Mode1, 2352),
        0x06 => (TrackMode::Mode2Form1, 2352),
        0x07 => (TrackMode::Audio, 2352),
        0x0f => (TrackMode::Mode1, 2352),
        0x10 | 0x11 => (TrackMode::Mode2Form1, 2352),
        other => match hint_sector_size {
            Some(2048) => (TrackMode::Mode1, 2048),
            Some(2336) => (TrackMode::Mode2Form1, 2336),
            Some(2324) => (TrackMode::Mode2Form2, 2324),
            Some(2352) => (TrackMode::Raw, 2352),
            _ => {
                return Err(unsupported(format!(
                    "unsupported Nero track mode code 0x{other:02x}"
                )));
            }
        },
    };
    let geometry = SectorGeometry::for_mode(mode, size).ok_or_else(|| {
        corrupt(format!(
            "invalid Nero track geometry for mode 0x{mode_code:02x}"
        ))
    })?;
    Ok((mode, geometry))
}

fn decode_bcd(b: u8) -> Option<u8> {
    let hi = b >> 4;
    let lo = b & 0x0F;
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

/// Parses a Nero Burning ROM `.nrg` image (v1 `NERO` or v2 `NER5`) from `dev`.
pub fn parse_nrg(dev: &dyn BlockDevice) -> Result<OpticalLayout> {
    let len = dev.len();
    if len < 16 {
        return Err(corrupt("file is too small to be a Nero .nrg image"));
    }
    let tail_start = len.saturating_sub(16);
    let tail_len = usize::try_from(len - tail_start).unwrap_or(16);
    let mut tail = [0u8; 16];
    let tail_buf = tail
        .get_mut(..tail_len)
        .ok_or_else(|| corrupt("internal tail slice error"))?;
    dev.read_exact_at(tail_start, tail_buf)?;

    let (chunk_offset, footer_offset) = parse_nrg_footer_from_tail(tail_buf, len)
        .ok_or_else(|| corrupt("missing valid Nero NERO/NER5 footer"))?;

    struct DaoEntry {
        number: u32,
        mode: TrackMode,
        geometry: SectorGeometry,
        index0_offset: u64,
        index1_offset: u64,
        end_offset: u64,
    }

    struct EtnEntry {
        offset: u64,
        size: u64,
        mode: TrackMode,
        geometry: SectorGeometry,
        start_lba: u64,
    }

    let mut dao_entries: Vec<DaoEntry> = Vec::new();
    let mut etn_entries: Vec<EtnEntry> = Vec::new();
    let mut sinf_counts: Vec<u32> = Vec::new();
    // Map track_number -> (index1_lba, is_data) from CUEX/CUES chunks.
    let mut cue_lbas: BTreeMap<u32, (u64, bool)> = BTreeMap::new();
    let mut cue_leadout_lba: Option<u64> = None;

    let mut pos = chunk_offset;
    let mut seen_end = false;
    for _ in 0..MAX_NRG_CHUNKS {
        if pos == footer_offset {
            break;
        }
        if add(pos, 8)? > footer_offset {
            return Err(corrupt("truncated Nero chunk header before footer"));
        }
        let mut hdr = [0u8; 8];
        dev.read_exact_at(pos, &mut hdr)?;
        let tag = sub(&hdr, 0, 4)?;
        let chunk_size = u64::from(be_u32(&hdr, 4)?);
        let payload_start = add(pos, 8)?;
        let next_pos = add(payload_start, chunk_size)?;
        if next_pos > footer_offset {
            return Err(corrupt(format!(
                "Nero chunk `{}` extends past the footer",
                String::from_utf8_lossy(tag)
            )));
        }

        if tag == b"END!" {
            seen_end = true;
            break;
        }

        let payload = read_vec(
            dev,
            payload_start,
            chunk_size,
            MAX_NRG_CHUNK_BYTES,
            "Nero metadata chunk",
        )?;

        match tag {
            b"SINF" => {
                if payload.len() >= 4 {
                    sinf_counts.push(be_u32(&payload, 0)?);
                }
            }
            b"DAOI" | b"DAOX" => {
                let is_v2 = tag == b"DAOX";
                let entry_size = if is_v2 { 42usize } else { 30usize };
                if payload.len() < 22 {
                    return Err(corrupt("truncated Nero DAOI/DAOX header"));
                }
                let first_track = u32::from(*payload.get(20).unwrap_or(&1));
                let last_track = u32::from(*payload.get(21).unwrap_or(&0));
                if first_track == 0 || last_track < first_track {
                    return Err(corrupt("invalid track range in Nero DAOI/DAOX chunk"));
                }
                let count = usize::try_from(last_track - first_track + 1)
                    .map_err(|_| corrupt("Nero track count overflows"))?;
                let mut off = 22usize;
                for idx in 0..count {
                    let entry = sub(&payload, off, entry_size)?;
                    let sec_size_bytes = sub(entry, 12, 2)?;
                    let sector_size = u16::from_be_bytes([
                        *sec_size_bytes.first().unwrap_or(&0),
                        *sec_size_bytes.get(1).unwrap_or(&0),
                    ]);
                    let mode_code = *entry.get(14).unwrap_or(&0);
                    let (mode, geometry) = nrg_mode_to_track(mode_code, Some(sector_size))?;
                    let (index0_offset, index1_offset, end_offset) = if is_v2 {
                        (be_u64(entry, 18)?, be_u64(entry, 26)?, be_u64(entry, 34)?)
                    } else {
                        (
                            u64::from(be_u32(entry, 18)?),
                            u64::from(be_u32(entry, 22)?),
                            u64::from(be_u32(entry, 26)?),
                        )
                    };
                    if index0_offset > index1_offset
                        || index1_offset > end_offset
                        || end_offset > chunk_offset
                    {
                        return Err(corrupt("Nero DAOI/DAOX track offsets out of range"));
                    }
                    if dao_entries.len() >= MAX_TRACKS {
                        return Err(corrupt("Nero image exceeds maximum track limit"));
                    }
                    dao_entries.push(DaoEntry {
                        number: first_track + idx as u32,
                        mode,
                        geometry,
                        index0_offset,
                        index1_offset,
                        end_offset,
                    });
                    off += entry_size;
                }
            }
            b"ETNF" | b"ETN2" => {
                let is_v2 = tag == b"ETN2";
                let entry_size = if is_v2 { 32usize } else { 20usize };
                let count = payload.len() / entry_size;
                for idx in 0..count {
                    let entry = sub(&payload, idx * entry_size, entry_size)?;
                    let (offset, size, mode_u32, start_lba) = if is_v2 {
                        (
                            be_u64(entry, 0)?,
                            be_u64(entry, 8)?,
                            be_u32(entry, 16)?,
                            u64::from(be_u32(entry, 20)?),
                        )
                    } else {
                        (
                            u64::from(be_u32(entry, 0)?),
                            u64::from(be_u32(entry, 4)?),
                            be_u32(entry, 8)?,
                            u64::from(be_u32(entry, 12)?),
                        )
                    };
                    if add(offset, size)? > chunk_offset {
                        return Err(corrupt("Nero ETNF/ETN2 track extends past chunk offset"));
                    }
                    let mode_code = u8::try_from(mode_u32).unwrap_or(0xFF);
                    let (mode, geometry) = nrg_mode_to_track(mode_code, None)?;
                    if etn_entries.len() >= MAX_TRACKS {
                        return Err(corrupt("Nero image exceeds maximum track limit"));
                    }
                    etn_entries.push(EtnEntry {
                        offset,
                        size,
                        mode,
                        geometry,
                        start_lba,
                    });
                }
            }
            b"CUEX" | b"CUES" => {
                let is_lba = tag == b"CUEX";
                let count = payload.len() / 8;
                for idx in 0..count {
                    let entry = sub(&payload, idx * 8, 8)?;
                    let adr_ctrl = *entry.first().unwrap_or(&0);
                    let track_bcd = *entry.get(1).unwrap_or(&0);
                    let index_bcd = *entry.get(2).unwrap_or(&0);
                    let is_data = (adr_ctrl & 0x40) != 0;
                    let lba = if is_lba {
                        let signed = be_u32(entry, 4)? as i32;
                        u64::try_from(signed).ok()
                    } else {
                        let m = decode_bcd(*entry.get(5).unwrap_or(&0)).map(u64::from);
                        let s = decode_bcd(*entry.get(6).unwrap_or(&0)).map(u64::from);
                        let f = decode_bcd(*entry.get(7).unwrap_or(&0)).map(u64::from);
                        match (m, s, f) {
                            (Some(m), Some(s), Some(f)) if s < 60 && f < 75 => {
                                ((m * 60 + s) * 75 + f).checked_sub(150)
                            }
                            _ => None,
                        }
                    };
                    if track_bcd == 0xAA {
                        if let Some(l) = lba {
                            cue_leadout_lba = Some(l);
                        }
                    } else if track_bcd != 0x00 && index_bcd == 0x01 {
                        if let (Some(tnum), Some(l)) = (decode_bcd(track_bcd), lba) {
                            if tnum >= 1 {
                                cue_lbas.insert(u32::from(tnum), (l, is_data));
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        pos = next_pos;
    }

    if !seen_end && pos != footer_offset {
        return Err(corrupt(
            "Nero image exceeded maximum chunk count before END!",
        ));
    }

    // Build tracks from DAOI/DAOX (preferred), ETNF/ETN2, or fallback CUEX/CUES.
    let mut tracks: Vec<OpticalTrack> = Vec::new();
    if !dao_entries.is_empty() {
        let mut cursor_lba = 0u64;
        for d in &dao_entries {
            let sec_bytes = u64::from(d.geometry.sector_size);
            let pregap_sectors = (d.index1_offset - d.index0_offset) / sec_bytes;
            let sector_count = (d.end_offset - d.index1_offset) / sec_bytes;
            let start_lba = cue_lbas
                .get(&d.number)
                .map(|&(lba, _)| lba)
                .unwrap_or_else(|| cursor_lba.saturating_add(pregap_sectors));
            cursor_lba = start_lba.saturating_add(sector_count);
            tracks.push(OpticalTrack {
                number: d.number,
                session: 1,
                mode: d.mode,
                start_lba,
                sector_count,
                pregap_sectors,
                raw_sector_size: d.geometry.sector_size,
                data_offset: d.geometry.data_offset,
                user_sector_size: d.geometry.user_size,
                file_index: 0,
                file_byte_offset: d.index1_offset,
                title: None,
                performer: None,
            });
        }
    } else if !etn_entries.is_empty() {
        for (idx, e) in etn_entries.iter().enumerate() {
            let sec_bytes = u64::from(e.geometry.sector_size);
            let sector_count = e.size / sec_bytes;
            tracks.push(OpticalTrack {
                number: (idx + 1) as u32,
                session: 1,
                mode: e.mode,
                start_lba: e.start_lba,
                sector_count,
                pregap_sectors: 0,
                raw_sector_size: e.geometry.sector_size,
                data_offset: e.geometry.data_offset,
                user_sector_size: e.geometry.user_size,
                file_index: 0,
                file_byte_offset: e.offset,
                title: None,
                performer: None,
            });
        }
    } else if !cue_lbas.is_empty() {
        let items: Vec<(u32, u64, bool)> = cue_lbas
            .iter()
            .map(|(&num, &(lba, is_data))| (num, lba, is_data))
            .collect();
        let data_sectors = chunk_offset / u64::from(OPTICAL_RAW_SECTOR_SIZE);
        let disc_end = cue_leadout_lba.unwrap_or(data_sectors).min(data_sectors);
        for (i, &(num, start_lba, is_data)) in items.iter().enumerate() {
            let end_lba = items
                .get(i + 1)
                .map(|&(_, next_lba, _)| next_lba)
                .unwrap_or(disc_end)
                .min(data_sectors);
            let mode = if is_data {
                TrackMode::Mode1
            } else {
                TrackMode::Audio
            };
            let geometry = SectorGeometry::for_mode(mode, OPTICAL_RAW_SECTOR_SIZE)
                .ok_or_else(|| corrupt("invalid Nero fallback geometry"))?;
            tracks.push(OpticalTrack {
                number: num,
                session: 1,
                mode,
                start_lba,
                sector_count: end_lba.saturating_sub(start_lba),
                pregap_sectors: 0,
                raw_sector_size: geometry.sector_size,
                data_offset: geometry.data_offset,
                user_sector_size: geometry.user_size,
                file_index: 0,
                file_byte_offset: mul(start_lba, u64::from(OPTICAL_RAW_SECTOR_SIZE))?,
                title: None,
                performer: None,
            });
        }
    } else {
        return Err(corrupt(
            "Nero .nrg image contains no DAOI/DAOX, ETNF/ETN2, or CUEX/CUES track tables",
        ));
    }

    // Assign sessions using SINF track counts, if present.
    if !sinf_counts.is_empty() {
        let mut track_idx = 0usize;
        for (s_idx, &count) in sinf_counts.iter().enumerate() {
            let session_num = (s_idx + 1) as u32;
            for _ in 0..count {
                let Some(track) = tracks.get_mut(track_idx) else {
                    break;
                };
                track.session = session_num;
                track_idx += 1;
            }
        }
        // Any remaining tracks past SINF total stay in the last session.
        let last_session = sinf_counts.len() as u32;
        while let Some(track) = tracks.get_mut(track_idx) {
            track.session = last_session;
            track_idx += 1;
        }
    }

    let total_sectors = tracks.iter().map(OpticalTrack::end_lba).max().unwrap_or(0);
    let sessions = build_sessions(&tracks);
    Ok(OpticalLayout {
        disc_title: None,
        disc_performer: None,
        total_sectors,
        sessions,
        tracks,
    })
}

// ------------------------------------------------------------------ Raw 2352-byte CD-ROM

/// Returns `true` if `head` and `len` match a raw 2352-byte CD-ROM image:
///
/// - `len >= 2352` and `len % 2352 == 0`;
/// - 12-byte CD-ROM sync pattern at offset 0 and mode byte (`1` or `2`) at offset 15;
/// - if `len >= 4704`, the same sync pattern at offset 2352 and mode byte (`1` or `2`) at
///   offset `2352 + 15`.
pub fn looks_like_raw_2352_cd(head: &[u8], len: u64) -> bool {
    if len < u64::from(OPTICAL_RAW_SECTOR_SIZE)
        || !len.is_multiple_of(u64::from(OPTICAL_RAW_SECTOR_SIZE))
    {
        return false;
    }
    if head.get(0..12) != Some(CD_SYNC_PATTERN.as_slice()) {
        return false;
    }
    if !matches!(head.get(15), Some(1 | 2)) {
        return false;
    }
    if len >= u64::from(OPTICAL_RAW_SECTOR_SIZE) * 2 {
        let s2 = OPTICAL_RAW_SECTOR_SIZE as usize;
        if head.get(s2..s2 + 12) != Some(CD_SYNC_PATTERN.as_slice()) {
            return false;
        }
        if !matches!(head.get(s2 + 15), Some(1 | 2)) {
            return false;
        }
    }
    true
}

// ------------------------------------------------------------------ Companion file security

/// Validates a companion filename from a `.cue` sheet, rejecting empty names, NUL bytes,
/// absolute paths, Windows drive prefixes, and `..` parent-directory traversal.
fn validate_companion_relative_path(name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains('\0') {
        return Err(invalid_input(
            "optical companion file name is empty or invalid",
        ));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(invalid_input(format!(
            "optical companion path `{name}` must be relative, not absolute"
        )));
    }
    if name.as_bytes().get(1) == Some(&b':') {
        return Err(invalid_input(format!(
            "optical companion path `{name}` must not include a drive prefix"
        )));
    }
    let mut rel = PathBuf::new();
    for segment in name.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(invalid_input(format!(
                "optical companion path `{name}` must not traverse parent directories"
            )));
        }
        rel.push(segment);
    }
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(invalid_input(format!(
            "optical companion path `{name}` is not a safe relative path"
        )));
    }
    Ok(rel)
}

/// Resolves a companion file inside `sheet_dir` safely (no traversal or symlink escape,
/// regular files only). Falls back to case-insensitive lookup within `sheet_dir` when
/// `rel` is a single filename component.
fn resolve_companion_file(sheet_dir: &Path, name: &str) -> Result<PathBuf> {
    let rel = validate_companion_relative_path(name)?;
    let base_dir = if sheet_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        sheet_dir
    };
    let mut candidate = base_dir.join(&rel);
    if !candidate.exists() && rel.components().count() == 1 {
        if let Some(target_name) = rel.file_name().and_then(|n| n.to_str()) {
            if let Ok(entries) = std::fs::read_dir(base_dir) {
                for entry in entries.flatten() {
                    if let Some(fname) = entry.file_name().to_str() {
                        if fname.eq_ignore_ascii_case(target_name) {
                            candidate = entry.path();
                            break;
                        }
                    }
                }
            }
        }
    }
    // Fail closed: canonicalize both directory and candidate, verify containment,
    // and ensure the resolved target is a regular file.
    let canon_dir = std::fs::canonicalize(base_dir).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("optical sheet directory `{}`: {e}", base_dir.display()),
        )
    })?;
    let canon_file = std::fs::canonicalize(&candidate)
        .map_err(|e| io::Error::new(e.kind(), format!("optical companion file `{name}`: {e}")))?;
    if !canon_file.starts_with(&canon_dir) {
        return Err(invalid_input(format!(
            "optical companion file `{name}` escapes the sheet directory"
        )));
    }
    let meta = std::fs::metadata(&canon_file)
        .map_err(|e| io::Error::new(e.kind(), format!("optical companion file `{name}`: {e}")))?;
    if !meta.is_file() {
        return Err(unsupported(format!(
            "optical companion file `{name}` is not a regular file"
        )));
    }
    Ok(canon_file)
}

/// Resolves the sibling `.img` (case-insensitive) for a `.ccd` descriptor.
fn resolve_ccd_companion_img(ccd_path: &Path) -> Result<PathBuf> {
    let dir = ccd_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = ccd_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| invalid_input("CloneCD .ccd path has no valid file stem"))?;
    let expected = format!("{stem}.img");
    resolve_companion_file(dir, &expected)
}

/// Locates the PCM `data` chunk inside a RIFF/WAVE file, returning `(data_offset, data_len)`.
/// If the file is not a RIFF/WAVE container, returns `(0, dev.len())`.
fn wave_data_span(dev: &dyn BlockDevice) -> Result<(u64, u64)> {
    let len = dev.len();
    if len < 12 {
        return Ok((0, len));
    }
    let head: [u8; 12] = read_head(dev, 0)?;
    if head.get(0..4) != Some(b"RIFF".as_slice()) || head.get(8..12) != Some(b"WAVE".as_slice()) {
        return Ok((0, len));
    }
    let mut pos = 12u64;
    for _ in 0..64 {
        if add(pos, 8)? > len {
            break;
        }
        let mut ch = [0u8; 8];
        dev.read_exact_at(pos, &mut ch)?;
        let id = sub(&ch, 0, 4)?;
        let size_bytes = sub(&ch, 4, 4)?;
        let size = u64::from(u32::from_le_bytes([
            *size_bytes.first().unwrap_or(&0),
            *size_bytes.get(1).unwrap_or(&0),
            *size_bytes.get(2).unwrap_or(&0),
            *size_bytes.get(3).unwrap_or(&0),
        ]));
        let data_pos = add(pos, 8)?;
        if id == b"data" {
            let avail = len.saturating_sub(data_pos).min(size);
            return Ok((data_pos, avail));
        }
        // RIFF chunks are padded to even byte boundaries.
        let padded = size.saturating_add(size & 1);
        pos = add(data_pos, padded)?;
    }
    Err(corrupt("RIFF/WAVE file is missing a `data` chunk"))
}

// ------------------------------------------------------------------ OpticalBlockDevice

struct BackingFile {
    dev: Arc<dyn BlockDevice>,
    swap_audio_bytes: bool,
}

/// A read-only [`BlockDevice`] exposing an optical disc image (`.bin`/`.cue`, `.ccd`/`.img`,
/// `.nrg`, or raw 2352-byte CD-ROM `.bin`) as a 2048-byte logical sector device while
/// retaining full session/track metadata and raw 2352-byte sector access.
pub struct OpticalBlockDevice {
    layout: OpticalLayout,
    files: Vec<BackingFile>,
}

impl std::fmt::Debug for OpticalBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpticalBlockDevice")
            .field("total_sectors", &self.layout.total_sectors)
            .field("sessions", &self.layout.sessions.len())
            .field("tracks", &self.layout.tracks.len())
            .field("files", &self.files.len())
            .finish()
    }
}

impl OpticalBlockDevice {
    /// Builds an [`OpticalBlockDevice`] from a pre-parsed [`OpticalLayout`] and its backing
    /// devices.
    pub fn from_devices(layout: OpticalLayout, files: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        let backing = files
            .into_iter()
            .map(|dev| BackingFile {
                dev,
                swap_audio_bytes: false,
            })
            .collect();
        Self::build(layout, backing)
    }

    fn build(layout: OpticalLayout, files: Vec<BackingFile>) -> Result<Self> {
        for track in &layout.tracks {
            if track.file_index >= files.len() {
                return Err(corrupt(format!(
                    "optical track {} references missing backing file {}",
                    track.number, track.file_index
                )));
            }
            if track.raw_sector_size == 0
                || track.data_offset.saturating_add(track.user_sector_size) > track.raw_sector_size
            {
                return Err(corrupt(format!(
                    "optical track {} has invalid sector geometry ({}/{}/{})",
                    track.number, track.raw_sector_size, track.data_offset, track.user_sector_size
                )));
            }
        }
        let mut dev = Self { layout, files };
        dev.refine_raw_tracks();
        dev.refine_mode2_tracks();
        Ok(dev)
    }

    /// Probes the first sector of any 2352-byte [`TrackMode::Raw`] track for a 12-byte CD-ROM
    /// sync header + mode byte so raw data tracks are classified cleanly rather than
    /// zero-filled during logical reads.
    fn refine_raw_tracks(&mut self) {
        for track in &mut self.layout.tracks {
            if track.mode != TrackMode::Raw
                || track.raw_sector_size != OPTICAL_RAW_SECTOR_SIZE
                || track.sector_count == 0
            {
                continue;
            }
            let Some(backing) = self.files.get(track.file_index) else {
                continue;
            };
            let mut hdr = [0u8; 24];
            if backing
                .dev
                .read_exact_at(track.file_byte_offset, &mut hdr)
                .is_ok()
            {
                let probed = if hdr.get(0..12) == Some(CD_SYNC_PATTERN.as_slice()) {
                    match hdr.get(15) {
                        Some(&1) => TrackMode::Mode1,
                        Some(&2) => TrackMode::Mode2Form1,
                        _ => TrackMode::Audio,
                    }
                } else {
                    TrackMode::Audio
                };
                if let Some(geom) = SectorGeometry::for_mode(probed, OPTICAL_RAW_SECTOR_SIZE) {
                    track.mode = probed;
                    track.data_offset = geom.data_offset;
                    track.user_sector_size = geom.user_size;
                }
            }
        }
    }

    /// Samples sectors across each Mode 2 / 2352 (or 2336) track to classify purely Form 2
    /// (2324-byte user payload) tracks via XA subheader bit 5 (`0x20`), while keeping mixed
    /// Form 1 + Form 2 CD-ROM XA tracks as [`TrackMode::Mode2Form1`] (2048-byte logical view).
    fn refine_mode2_tracks(&mut self) {
        for track in &mut self.layout.tracks {
            if track.mode != TrackMode::Mode2Form1 || track.sector_count == 0 {
                continue;
            }
            if track.raw_sector_size != OPTICAL_RAW_SECTOR_SIZE && track.raw_sector_size != 2336 {
                continue;
            }
            let Some(backing) = self.files.get(track.file_index) else {
                continue;
            };

            // Sample the first up to 17 sectors (covering sector 0 through ISO 9660 PVD at
            // sector 16) plus evenly spaced sectors through the end of the track.
            let mut sample_indices: Vec<u64> = (0..track.sector_count.min(17)).collect();
            if track.sector_count > 17 {
                let rem = track.sector_count - 17;
                let step = (rem / 8).max(1);
                let mut idx = 17u64;
                while idx < track.sector_count && sample_indices.len() < 25 {
                    sample_indices.push(idx);
                    idx = idx.saturating_add(step);
                }
                let last = track.sector_count - 1;
                if sample_indices.last() != Some(&last) {
                    sample_indices.push(last);
                }
            }

            let sec_bytes = u64::from(track.raw_sector_size);
            let mut saw_form1 = false;
            let mut saw_form2 = false;
            for rel_lba in sample_indices {
                let Some(sector_off) = rel_lba
                    .checked_mul(sec_bytes)
                    .and_then(|off| track.file_byte_offset.checked_add(off))
                else {
                    break;
                };
                if track.raw_sector_size == OPTICAL_RAW_SECTOR_SIZE {
                    let mut hdr = [0u8; 24];
                    if backing.dev.read_exact_at(sector_off, &mut hdr).is_ok()
                        && hdr.get(15) == Some(&2)
                    {
                        if hdr.get(18).is_some_and(|&b| (b & 0x20) != 0) {
                            saw_form2 = true;
                        } else {
                            saw_form1 = true;
                            break;
                        }
                    }
                } else {
                    let mut subhdr = [0u8; 8];
                    if backing.dev.read_exact_at(sector_off, &mut subhdr).is_ok() {
                        if subhdr.get(2).is_some_and(|&b| (b & 0x20) != 0) {
                            saw_form2 = true;
                        } else {
                            saw_form1 = true;
                            break;
                        }
                    }
                }
            }

            if saw_form2 && !saw_form1 {
                track.mode = TrackMode::Mode2Form2;
                track.user_sector_size = 2324;
            }
        }
    }

    /// Opens a `.cue` sheet and its companion `.bin`/`.wav` file(s) read-only.
    pub fn open_cue(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let sheet_file = FileBlockDevice::open(path)?;
        let raw = read_vec(
            &sheet_file,
            0,
            sheet_file.len(),
            MAX_SHEET_BYTES,
            "CUE sheet",
        )?;
        let text = String::from_utf8_lossy(&raw);
        let parsed = parse_cue(&text)?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));

        let mut backing: Vec<BackingFile> = Vec::with_capacity(parsed.files.len());
        let mut spans: Vec<(u64, u64)> = Vec::with_capacity(parsed.files.len());
        for cf in &parsed.files {
            let full = resolve_companion_file(dir, &cf.name)?;
            let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&full)?);
            let span = match cf.kind {
                CueFileKind::Wave => wave_data_span(dev.as_ref())?,
                CueFileKind::Binary | CueFileKind::Motorola => (0, dev.len()),
            };
            spans.push(span);
            backing.push(BackingFile {
                dev,
                swap_audio_bytes: cf.kind == CueFileKind::Motorola,
            });
        }
        let layout = parsed.build_layout_with_spans(&spans)?;
        Self::build(layout, backing)
    }

    /// Opens a CloneCD `.ccd` descriptor and its companion `.img` file read-only.
    pub fn open_ccd(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let sheet_file = FileBlockDevice::open(path)?;
        let raw = read_vec(
            &sheet_file,
            0,
            sheet_file.len(),
            MAX_SHEET_BYTES,
            "CloneCD .ccd descriptor",
        )?;
        let text = String::from_utf8_lossy(&raw);
        let img_path = resolve_ccd_companion_img(path)?;
        let img_dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&img_path)?);
        let layout = parse_ccd(&text, img_dev.len())?;
        Self::from_devices(layout, vec![img_dev])
    }

    /// Opens a Nero Burning ROM `.nrg` image file read-only.
    pub fn open_nrg(path: impl AsRef<Path>) -> Result<Self> {
        let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(path.as_ref())?);
        Self::from_nrg_device(dev)
    }

    /// Parses and wraps an already-open Nero `.nrg` device.
    pub fn from_nrg_device(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let layout = parse_nrg(dev.as_ref())?;
        Self::from_devices(layout, vec![dev])
    }

    /// Opens a headerless raw 2352-byte CD-ROM `.bin` image (without a `.cue` sheet).
    pub fn open_raw_2352(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let len = dev.len();
        let head: [u8; 2368] = read_head(dev.as_ref(), 0)?;
        if !looks_like_raw_2352_cd(&head, len) {
            return Err(corrupt(
                "device does not match raw 2352-byte CD-ROM sector framing",
            ));
        }
        let mode_byte = *head.get(15).unwrap_or(&1);
        let mode = match mode_byte {
            1 => TrackMode::Mode1,
            // Start as Mode2Form1; `from_devices` -> `refine_mode2_tracks` probes multiple
            // sectors so mixed Form 1 + Form 2 XA images stay Mode2Form1 while pure Form 2
            // images refine to Mode2Form2.
            2 => TrackMode::Mode2Form1,
            _ => return Err(corrupt("unsupported raw CD-ROM mode byte")),
        };
        let geometry = SectorGeometry::for_mode(mode, OPTICAL_RAW_SECTOR_SIZE)
            .ok_or_else(|| corrupt("invalid raw CD-ROM geometry"))?;
        let total_sectors = len / u64::from(OPTICAL_RAW_SECTOR_SIZE);
        let track = OpticalTrack {
            number: 1,
            session: 1,
            mode,
            start_lba: 0,
            sector_count: total_sectors,
            pregap_sectors: 0,
            raw_sector_size: geometry.sector_size,
            data_offset: geometry.data_offset,
            user_sector_size: geometry.user_size,
            file_index: 0,
            file_byte_offset: 0,
            title: None,
            performer: None,
        };
        let sessions = build_sessions(std::slice::from_ref(&track));
        let layout = OpticalLayout {
            disc_title: None,
            disc_performer: None,
            total_sectors,
            sessions,
            tracks: vec![track],
        };
        Self::from_devices(layout, vec![dev])
    }

    /// Returns the parsed [`OpticalLayout`] of this disc.
    pub fn layout(&self) -> &OpticalLayout {
        &self.layout
    }
}

fn to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

/// Synthesizes a 16-byte CD-ROM sync + MSF + mode header into `buf[0..16]`.
fn write_cd_sync_header(buf: &mut [u8; 2352], lba: u64, mode_byte: u8) {
    if let Some(sync) = buf.get_mut(0..12) {
        sync.copy_from_slice(&CD_SYNC_PATTERN);
    }
    let frames = lba.saturating_add(150);
    let f = (frames % 75) as u8;
    let total_secs = frames / 75;
    let s = (total_secs % 60) as u8;
    let m = (total_secs / 60).min(99) as u8;
    if let Some(hdr) = buf.get_mut(12..16) {
        if let Some(b) = hdr.get_mut(0) {
            *b = to_bcd(m);
        }
        if let Some(b) = hdr.get_mut(1) {
            *b = to_bcd(s);
        }
        if let Some(b) = hdr.get_mut(2) {
            *b = to_bcd(f);
        }
        if let Some(b) = hdr.get_mut(3) {
            *b = mode_byte;
        }
    }
}

impl BlockDevice for OpticalBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let logical_len = self.len();
        read_mapped(
            logical_len,
            u64::from(OPTICAL_LOGICAL_SECTOR_SIZE),
            offset,
            buf,
            |lba, within, dst| {
                let Some(track) = self.layout.track_for_lba(lba) else {
                    dst.fill(0);
                    return Ok(());
                };
                if !track.mode.is_data() {
                    dst.fill(0);
                    return Ok(());
                }
                let Some(backing) = self.files.get(track.file_index) else {
                    dst.fill(0);
                    return Ok(());
                };
                let rel_lba = lba.saturating_sub(track.start_lba);
                let sector_base = add(
                    track.file_byte_offset,
                    mul(rel_lba, u64::from(track.raw_sector_size))?,
                )?;
                let read_pos = add(add(sector_base, u64::from(track.data_offset))?, within)?;
                backing.dev.read_exact_at(read_pos, dst)
            },
        )
    }

    fn len(&self) -> u64 {
        self.layout
            .total_sectors
            .saturating_mul(u64::from(OPTICAL_LOGICAL_SECTOR_SIZE))
    }

    fn block_size(&self) -> u32 {
        OPTICAL_LOGICAL_SECTOR_SIZE
    }

    fn optical_layout(&self) -> Option<&OpticalLayout> {
        Some(&self.layout)
    }

    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        if lba >= self.layout.total_sectors {
            return Some(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "optical sector LBA {lba} is out of range (total sectors: {})",
                    self.layout.total_sectors
                ),
            )));
        }
        let Some(track) = self.layout.track_for_lba(lba) else {
            buf.fill(0);
            return Some(Ok(()));
        };
        let Some(backing) = self.files.get(track.file_index) else {
            buf.fill(0);
            return Some(Ok(()));
        };
        let rel_lba = lba.saturating_sub(track.start_lba);
        let sector_base = match mul(rel_lba, u64::from(track.raw_sector_size))
            .and_then(|off| add(track.file_byte_offset, off))
        {
            Ok(pos) => pos,
            Err(e) => return Some(Err(e)),
        };

        let res = match track.raw_sector_size {
            2352 => {
                let r = backing.dev.read_exact_at(sector_base, buf);
                if r.is_ok() && backing.swap_audio_bytes && track.mode == TrackMode::Audio {
                    for pair in buf.as_chunks_mut::<2>().0 {
                        pair.swap(0, 1);
                    }
                }
                r
            }
            2336 => {
                buf.fill(0);
                write_cd_sync_header(buf, lba, 2);
                match buf.get_mut(16..2352) {
                    Some(dst) => backing.dev.read_exact_at(sector_base, dst),
                    None => Err(corrupt("invalid 2336-byte sector slice")),
                }
            }
            2324 => {
                buf.fill(0);
                write_cd_sync_header(buf, lba, 2);
                if let Some(b) = buf.get_mut(18) {
                    *b = 0x20;
                }
                if let Some(b) = buf.get_mut(22) {
                    *b = 0x20;
                }
                match buf.get_mut(24..2348) {
                    Some(dst) => backing.dev.read_exact_at(sector_base, dst),
                    None => Err(corrupt("invalid 2324-byte sector slice")),
                }
            }
            2048 => {
                buf.fill(0);
                let (mode_byte, start) = match track.mode {
                    TrackMode::Mode2Form1 => (2u8, 24usize),
                    _ => (1u8, 16usize),
                };
                write_cd_sync_header(buf, lba, mode_byte);
                match buf.get_mut(start..start + 2048) {
                    Some(dst) => backing.dev.read_exact_at(sector_base, dst),
                    None => Err(corrupt("invalid 2048-byte sector slice")),
                }
            }
            other => Err(corrupt(format!("unsupported raw sector size {other}"))),
        };
        Some(res)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::{detect_image_format, open_device_auto, open_image, testgen, ImageFormat};
    use crate::{CachedBlockDevice, MemoryBlockDevice, SliceBlockDevice, TolerantBlockDevice};

    /// Builds a 2352-byte Mode 1 CD-ROM raw sector with `payload` (2048 bytes).
    fn make_mode1_2352_sector(lba: u64, payload: &[u8; 2048]) -> [u8; 2352] {
        let mut raw = [0u8; 2352];
        write_cd_sync_header(&mut raw, lba, 1);
        raw[16..2064].copy_from_slice(payload);
        raw
    }

    /// Builds a 2352-byte Mode 2 XA raw sector (`form2 == false` -> Form 1, `true` -> Form 2).
    fn make_mode2_2352_sector(lba: u64, form2: bool, payload: &[u8]) -> [u8; 2352] {
        let mut raw = [0u8; 2352];
        write_cd_sync_header(&mut raw, lba, 2);
        let submode = if form2 { 0x20u8 } else { 0x00u8 };
        raw[18] = submode;
        raw[22] = submode;
        let max_len = if form2 { 2324 } else { 2048 };
        let copy_len = payload.len().min(max_len);
        raw[24..24 + copy_len].copy_from_slice(&payload[..copy_len]);
        raw
    }

    /// Builds a deterministic 2048-byte payload tagged with `tag`.
    fn tagged_payload(tag: u8, lba: u64) -> [u8; 2048] {
        let mut p = [0u8; 2048];
        for (i, b) in p.iter_mut().enumerate() {
            *b = tag
                .wrapping_add((lba as u8).wrapping_mul(17))
                .wrapping_add((i % 251) as u8);
        }
        p
    }

    /// Builds a deterministic 2352-byte CD-DA audio sector.
    fn audio_sector(seed: u8) -> [u8; 2352] {
        let mut a = [0u8; 2352];
        for (i, b) in a.iter_mut().enumerate() {
            *b = seed.wrapping_add((i * 7) as u8);
        }
        a
    }

    #[test]
    fn cue_single_bin_multitrack_data_audio_mode2_and_tolerant_forwarding() {
        let dir = testgen::scratch_dir("optical-cue-single");
        let bin_path = dir.join("mixed.bin");
        let cue_path = dir.join("mixed.cue");

        // Track 1: Mode1/2352, LBA 0..4 (4 sectors)
        // Track 2: Audio/2352, INDEX 00 at 00:00:04 (2 pregap sectors), INDEX 01 at 00:00:06..00:00:10 (4 sectors)
        // Track 3: Mode2/2352 Form 1, LBA 10..12 (2 sectors)
        // Track 4: Mode2/2352 Form 2, LBA 12..14 (2 sectors, Session 2)
        let mut bin = Vec::with_capacity(14 * 2352);
        let t1_payloads: Vec<[u8; 2048]> = (0..4).map(|i| tagged_payload(0x10, i)).collect();
        for (i, p) in t1_payloads.iter().enumerate() {
            bin.extend_from_slice(&make_mode1_2352_sector(i as u64, p));
        }
        // 2 pregap sectors before Track 2 INDEX 01.
        bin.extend_from_slice(&[0u8; 2 * 2352]);
        let audio_sectors: Vec<[u8; 2352]> = (0..4).map(|i| audio_sector(0xA0 + i)).collect();
        for a in &audio_sectors {
            bin.extend_from_slice(a);
        }
        // Track 3: Mode2 Form 1 (LBA 10, 11)
        let t3_payloads: Vec<[u8; 2048]> = (10..12).map(|i| tagged_payload(0x30, i)).collect();
        for (idx, p) in t3_payloads.iter().enumerate() {
            bin.extend_from_slice(&make_mode2_2352_sector(10 + idx as u64, false, p));
        }
        // Track 4: Mode2 Form 2 (LBA 12, 13), full 2324-byte payloads
        let mut t4_payloads = Vec::new();
        for idx in 0..2u64 {
            let mut p = vec![0u8; 2324];
            for (j, b) in p.iter_mut().enumerate() {
                *b = 0x50u8.wrapping_add(idx as u8).wrapping_add((j % 199) as u8);
            }
            bin.extend_from_slice(&make_mode2_2352_sector(12 + idx, true, &p));
            t4_payloads.push(p);
        }

        let cue = "\
TITLE \"Mixed Rescue Disc\"
PERFORMER \"BringItBack Test\"
FILE \"mixed.bin\" BINARY
  TRACK 01 MODE1/2352
    TITLE \"Data Track\"
    INDEX 01 00:00:00
  TRACK 02 AUDIO
    TITLE \"Bonus Song\"
    PERFORMER \"Synth Band\"
    INDEX 00 00:00:04
    INDEX 01 00:00:06
  TRACK 03 MODE2/2352
    INDEX 01 00:00:10
  REM SESSION 2
  TRACK 04 MODE2/2352
    INDEX 01 00:00:12
";
        std::fs::write(&bin_path, &bin).unwrap();
        std::fs::write(&cue_path, cue).unwrap();

        assert_eq!(detect_image_format(&cue_path).unwrap(), ImageFormat::CueBin);
        let (dev, fmt) = open_image(&cue_path).unwrap();
        assert_eq!(fmt, ImageFormat::CueBin);
        assert_eq!(dev.block_size(), 2048);
        assert_eq!(dev.len(), 14 * 2048);

        let layout = dev.optical_layout().unwrap();
        assert_eq!(layout.disc_title.as_deref(), Some("Mixed Rescue Disc"));
        assert_eq!(layout.disc_performer.as_deref(), Some("BringItBack Test"));
        assert_eq!(layout.total_sectors, 14);
        assert!(layout.has_data_tracks());
        assert!(layout.has_audio_tracks());
        assert_eq!(layout.sessions.len(), 2);
        assert_eq!(layout.data_session_start_lbas(), vec![0, 12]);
        assert_eq!(layout.tracks.len(), 4);
        assert_eq!(layout.tracks[0].mode, TrackMode::Mode1);
        assert_eq!(layout.tracks[0].sector_count, 4);
        assert_eq!(layout.tracks[1].mode, TrackMode::Audio);
        assert_eq!(layout.tracks[1].start_lba, 6);
        assert_eq!(layout.tracks[1].pregap_sectors, 2);
        assert_eq!(layout.tracks[1].sector_count, 4);
        assert_eq!(layout.tracks[1].title.as_deref(), Some("Bonus Song"));
        assert_eq!(layout.tracks[2].mode, TrackMode::Mode2Form1);
        assert_eq!(layout.tracks[2].start_lba, 10);
        assert_eq!(layout.tracks[3].mode, TrackMode::Mode2Form2);
        assert_eq!(layout.tracks[3].user_sector_size, 2324);
        assert_eq!(layout.tracks[3].session, 2);

        // Verify 2048-byte logical reads across Mode 1, pregap, Audio, Mode 2 Form 1, Mode 2 Form 2.
        let mut sec = [0u8; 2048];
        for (i, expect) in t1_payloads.iter().enumerate() {
            dev.read_exact_at(i as u64 * 2048, &mut sec).unwrap();
            assert_eq!(&sec, expect);
        }
        // Pregap (LBA 4..6) and Audio (LBA 6..10) read as zeros in logical data view.
        for lba in 4..10u64 {
            dev.read_exact_at(lba * 2048, &mut sec).unwrap();
            assert!(sec.iter().all(|&b| b == 0), "LBA {lba} should be zero");
        }
        // Mode 2 Form 1 (LBA 10..12).
        for (i, expect) in t3_payloads.iter().enumerate() {
            dev.read_exact_at((10 + i as u64) * 2048, &mut sec).unwrap();
            assert_eq!(&sec, expect);
        }
        // Mode 2 Form 2 (LBA 12..14): logical view returns first 2048 bytes of payload.
        for (i, expect) in t4_payloads.iter().enumerate() {
            dev.read_exact_at((12 + i as u64) * 2048, &mut sec).unwrap();
            assert_eq!(&sec[..], &expect[..2048]);
        }

        // Verify raw 2352-byte sector reads for exact Audio PCM and Mode 2 Form 2 (2324 bytes).
        let mut raw = [0u8; 2352];
        for (i, expect) in audio_sectors.iter().enumerate() {
            dev.read_raw_optical_sector(6 + i as u64, &mut raw)
                .unwrap()
                .unwrap();
            assert_eq!(&raw, expect);
        }
        dev.read_raw_optical_sector(12, &mut raw).unwrap().unwrap();
        assert!(is_mode2_form2_sector(&raw));
        assert_eq!(&raw[24..2348], &t4_payloads[0][..]);

        // Verify forwarding through CachedBlockDevice, SliceBlockDevice, and TolerantBlockDevice.
        let cached = CachedBlockDevice::new(Arc::clone(&dev));
        assert_eq!(cached.optical_layout(), Some(layout));
        let mut raw2 = [0u8; 2352];
        cached
            .read_raw_optical_sector(7, &mut raw2)
            .unwrap()
            .unwrap();
        assert_eq!(&raw2, &audio_sectors[1]);

        let full_slice = SliceBlockDevice::new(Arc::clone(&dev), 0, dev.len());
        assert!(full_slice.optical_layout().is_some());
        assert!(full_slice.read_raw_optical_sector(7, &mut raw2).is_some());

        let sub_slice = SliceBlockDevice::new(Arc::clone(&dev), 2048, 4096);
        assert!(sub_slice.optical_layout().is_none());
        assert!(sub_slice.read_raw_optical_sector(0, &mut raw2).is_none());

        // Faulty backing device wrapped by OpticalBlockDevice -> TolerantBlockDevice.
        struct FaultyOpticalBacking {
            data: Vec<u8>,
            bad_byte_range: std::ops::Range<u64>,
        }
        impl BlockDevice for FaultyOpticalBacking {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let end = offset + buf.len() as u64;
                if offset < self.bad_byte_range.end && end > self.bad_byte_range.start {
                    return Err(io::Error::other("scratched optical sector"));
                }
                MemoryBlockDevice::new(self.data.clone()).read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
        }
        // Fail sector at LBA 7 (audio sector index 1 -> byte offset 7 * 2352).
        let faulty_backing = Arc::new(FaultyOpticalBacking {
            data: bin,
            bad_byte_range: (7 * 2352)..(8 * 2352),
        });
        let faulty_opt =
            OpticalBlockDevice::from_devices(layout.clone(), vec![faulty_backing]).unwrap();
        let tolerant = TolerantBlockDevice::new(faulty_opt);
        assert!(tolerant.optical_layout().is_some());
        let mut raw_bad = [0xEEu8; 2352];
        tolerant
            .read_raw_optical_sector(7, &mut raw_bad)
            .unwrap()
            .unwrap();
        assert!(raw_bad.iter().all(|&b| b == 0));
        assert_eq!(tolerant.bad_sectors(), vec![7 * 2048]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cue_multi_bin_with_pregap() {
        let dir = testgen::scratch_dir("optical-cue-multi");
        let p0 = tagged_payload(0x21, 0);
        let p1 = tagged_payload(0x22, 1);
        let mut bin1 = Vec::new();
        bin1.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        bin1.extend_from_slice(&make_mode1_2352_sector(1, &p1));

        let a0 = audio_sector(0x11);
        let a1 = audio_sector(0x22);
        let mut bin2 = Vec::new();
        bin2.extend_from_slice(&a0);
        bin2.extend_from_slice(&a1);

        std::fs::write(dir.join("track01.bin"), &bin1).unwrap();
        std::fs::write(dir.join("track02.bin"), &bin2).unwrap();
        let cue = "\
FILE \"track01.bin\" BINARY
  TRACK 01 MODE1/2352
    INDEX 01 00:00:00
FILE \"track02.bin\" BINARY
  TRACK 02 AUDIO
    PREGAP 00:02:00
    INDEX 01 00:00:00
";
        let cue_path = dir.join("multi.cue");
        std::fs::write(&cue_path, cue).unwrap();

        let dev = OpticalBlockDevice::open_cue(&cue_path).unwrap();
        let layout = dev.layout();
        assert_eq!(layout.tracks.len(), 2);
        assert_eq!(layout.tracks[0].start_lba, 0);
        assert_eq!(layout.tracks[0].sector_count, 2);
        assert_eq!(layout.tracks[1].pregap_sectors, 150);
        assert_eq!(layout.tracks[1].start_lba, 152);
        assert_eq!(layout.tracks[1].sector_count, 2);
        assert_eq!(layout.tracks[1].file_index, 1);
        assert_eq!(layout.tracks[1].file_byte_offset, 0);
        assert_eq!(layout.total_sectors, 154);

        let mut sec = [0u8; 2048];
        dev.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);

        let mut raw = [0u8; 2352];
        dev.read_raw_optical_sector(152, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &a0);
        dev.read_raw_optical_sector(153, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &a1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cue_rejects_path_traversal_and_absolute_paths() {
        let dir = testgen::scratch_dir("optical-cue-sec");
        for bad_name in [
            "../secret.bin",
            "sub/../../secret.bin",
            "..\\secret.bin",
            "/etc/passwd",
            "\\Windows\\System32\\foo.bin",
            "C:\\secret.bin",
        ] {
            let cue = format!(
                "FILE \"{bad_name}\" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n"
            );
            let cue_path = dir.join("evil.cue");
            std::fs::write(&cue_path, cue).unwrap();
            let err = OpticalBlockDevice::open_cue(&cue_path).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for `{bad_name}`, got {err:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ccd_multisession_parse_and_read() {
        let dir = testgen::scratch_dir("optical-ccd");
        // Session 1: Track 1 (Mode 1, LBA 0..3), lead-out at LBA 3
        // Gap: LBA 3..5 (2 sectors)
        // Session 2: Track 2 (Audio, LBA 5..7), Track 3 (Mode 2 Form 1, LBA 7..9)
        let mut img = Vec::with_capacity(9 * 2352);
        let s1_payloads: Vec<[u8; 2048]> = (0..3).map(|i| tagged_payload(0x40, i)).collect();
        for (i, p) in s1_payloads.iter().enumerate() {
            img.extend_from_slice(&make_mode1_2352_sector(i as u64, p));
        }
        img.extend_from_slice(&[0u8; 2 * 2352]);
        let aud0 = audio_sector(0x77);
        let aud1 = audio_sector(0x88);
        img.extend_from_slice(&aud0);
        img.extend_from_slice(&aud1);
        let s2_p0 = tagged_payload(0x90, 7);
        let s2_p1 = tagged_payload(0x91, 8);
        img.extend_from_slice(&make_mode2_2352_sector(7, false, &s2_p0));
        img.extend_from_slice(&make_mode2_2352_sector(8, false, &s2_p1));

        let ccd = "\
[CloneCD]
Version=3

[Disc]
TocEntries=6
Sessions=2

[Session 1]
PreGapMode=1

[Entry 0]
Session=1
Point=0x01
Control=0x04
PLBA=0

[Entry 1]
Session=1
Point=0xa2
Control=0x04
PLBA=3

[Session 2]
PreGapMode=2

[Entry 2]
Session=2
Point=0x02
Control=0x00
PLBA=5

[Entry 3]
Session=2
Point=0x03
Control=0x04
PLBA=7

[Entry 4]
Session=2
Point=0xa2
Control=0x04
PLBA=9

[TRACK 1]
MODE=1
INDEX 1=0

[TRACK 2]
MODE=0
INDEX 1=5

[TRACK 3]
MODE=2
INDEX 1=7
";
        let ccd_path = dir.join("backup.ccd");
        let img_path = dir.join("backup.IMG"); // Intentionally uppercase to verify case-insensitive match
        std::fs::write(&ccd_path, ccd).unwrap();
        std::fs::write(&img_path, &img).unwrap();

        assert_eq!(
            detect_image_format(&ccd_path).unwrap(),
            ImageFormat::CloneCd
        );
        let (dev, fmt) = open_image(&ccd_path).unwrap();
        assert_eq!(fmt, ImageFormat::CloneCd);
        let layout = dev.optical_layout().unwrap();
        assert_eq!(layout.sessions.len(), 2);
        assert_eq!(layout.tracks.len(), 3);
        assert_eq!(layout.data_session_start_lbas(), vec![0, 7]);
        assert_eq!(layout.tracks[0].sector_count, 3);
        assert_eq!(layout.tracks[1].mode, TrackMode::Audio);
        assert_eq!(layout.tracks[1].sector_count, 2);
        assert_eq!(layout.tracks[2].mode, TrackMode::Mode2Form1);
        assert_eq!(layout.tracks[2].sector_count, 2);

        let mut sec = [0u8; 2048];
        dev.read_exact_at(2 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &s1_payloads[2]);
        // Gap at LBA 4 reads as zeros.
        dev.read_exact_at(4 * 2048, &mut sec).unwrap();
        assert!(sec.iter().all(|&b| b == 0));
        // Session 2 Mode 2 Form 1 data track at LBA 7..9.
        dev.read_exact_at(7 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &s2_p0);
        dev.read_exact_at(8 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &s2_p1);

        // Raw audio sector at LBA 5.
        let mut raw = [0u8; 2352];
        dev.read_raw_optical_sector(5, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &aud0);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn push_nrg_chunk(buf: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        buf.extend_from_slice(tag);
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
    }

    #[test]
    fn nrg_v1_daoi_and_etnf_and_v2_daox_and_etn2() {
        let dir = testgen::scratch_dir("optical-nrg");

        // --- Case 1: Nero v1 (NERO) with DAOI + SINF (2 tracks across 2 sessions) ---
        let p0 = tagged_payload(0x61, 0);
        let p1 = tagged_payload(0x62, 1);
        let aud = audio_sector(0xB5);
        let mut nrg1 = Vec::new();
        nrg1.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        nrg1.extend_from_slice(&make_mode1_2352_sector(1, &p1));
        nrg1.extend_from_slice(&aud);
        let chunk_off_1 = nrg1.len() as u32;

        // Build DAOI (22-byte header + 2 * 30-byte track descriptors)
        let mut daoi = vec![0u8; 22 + 2 * 30];
        let daoi_len = daoi.len() as u32;
        daoi[0..4].copy_from_slice(&daoi_len.to_be_bytes());
        daoi[20] = 1; // first track
        daoi[21] = 2; // last track
                      // Track 1: Mode1/2352 (0x05), bytes 0..4704
        daoi[22 + 12..22 + 14].copy_from_slice(&2352u16.to_be_bytes());
        daoi[22 + 14] = 0x05;
        daoi[22 + 18..22 + 22].copy_from_slice(&0u32.to_be_bytes());
        daoi[22 + 22..22 + 26].copy_from_slice(&0u32.to_be_bytes());
        daoi[22 + 26..22 + 30].copy_from_slice(&(2u32 * 2352).to_be_bytes());
        // Track 2: Audio/2352 (0x07), bytes 4704..7056
        let t2 = 22 + 30;
        daoi[t2 + 12..t2 + 14].copy_from_slice(&2352u16.to_be_bytes());
        daoi[t2 + 14] = 0x07;
        daoi[t2 + 18..t2 + 22].copy_from_slice(&(2u32 * 2352).to_be_bytes());
        daoi[t2 + 22..t2 + 26].copy_from_slice(&(2u32 * 2352).to_be_bytes());
        daoi[t2 + 26..t2 + 30].copy_from_slice(&(3u32 * 2352).to_be_bytes());

        push_nrg_chunk(&mut nrg1, b"DAOI", &daoi);
        push_nrg_chunk(&mut nrg1, b"SINF", &1u32.to_be_bytes());
        push_nrg_chunk(&mut nrg1, b"SINF", &1u32.to_be_bytes());
        push_nrg_chunk(&mut nrg1, b"END!", &[]);
        nrg1.extend_from_slice(b"NERO");
        nrg1.extend_from_slice(&chunk_off_1.to_be_bytes());

        let nrg1_path = dir.join("v1_daoi.nrg");
        std::fs::write(&nrg1_path, &nrg1).unwrap();
        assert_eq!(
            detect_image_format(&nrg1_path).unwrap(),
            ImageFormat::NeroNrg
        );
        let (dev1, fmt1) = open_image(&nrg1_path).unwrap();
        assert_eq!(fmt1, ImageFormat::NeroNrg);
        let l1 = dev1.optical_layout().unwrap();
        assert_eq!(l1.sessions.len(), 2);
        assert_eq!(l1.tracks.len(), 2);
        assert_eq!(l1.tracks[0].session, 1);
        assert_eq!(l1.tracks[1].session, 2);
        assert_eq!(l1.tracks[1].mode, TrackMode::Audio);
        let mut sec = [0u8; 2048];
        dev1.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);
        let mut raw = [0u8; 2352];
        dev1.read_raw_optical_sector(2, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &aud);

        // --- Case 2: Nero v2 (NER5) with DAOX + CUEX ---
        let mut nrg2 = Vec::new();
        nrg2.extend_from_slice(&p0); // Mode1/2048 (0x00)
        nrg2.extend_from_slice(&p1);
        let chunk_off_2 = nrg2.len() as u64;
        let mut daox = vec![0u8; 22 + 42];
        let daox_len = daox.len() as u32;
        daox[0..4].copy_from_slice(&daox_len.to_be_bytes());
        daox[20] = 1;
        daox[21] = 1;
        daox[22 + 12..22 + 14].copy_from_slice(&2048u16.to_be_bytes());
        daox[22 + 14] = 0x00;
        daox[22 + 18..22 + 26].copy_from_slice(&0u64.to_be_bytes());
        daox[22 + 26..22 + 34].copy_from_slice(&0u64.to_be_bytes());
        daox[22 + 34..22 + 42].copy_from_slice(&4096u64.to_be_bytes());
        push_nrg_chunk(&mut nrg2, b"DAOX", &daox);
        push_nrg_chunk(&mut nrg2, b"SINF", &1u32.to_be_bytes());
        push_nrg_chunk(&mut nrg2, b"END!", &[]);
        nrg2.extend_from_slice(b"NER5");
        nrg2.extend_from_slice(&chunk_off_2.to_be_bytes());

        let (dev2, fmt2) = open_device_auto(Arc::new(MemoryBlockDevice::new(nrg2))).unwrap();
        assert_eq!(fmt2, ImageFormat::NeroNrg);
        assert_eq!(dev2.len(), 4096);
        dev2.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
        // Raw read of 2048-byte Mode 1 track places payload at offset 16..2064 with sync header.
        dev2.read_raw_optical_sector(1, &mut raw).unwrap().unwrap();
        assert_eq!(&raw[0..12], &CD_SYNC_PATTERN);
        assert_eq!(raw[15], 1);
        assert_eq!(&raw[16..2064], &p1);

        // --- Case 3: Nero v2 (NER5) with ETN2 (multi-session Mode1/2048 + Mode2/2336) ---
        let mut nrg3 = Vec::new();
        nrg3.extend_from_slice(&p0); // Track 1: Mode1/2048 at LBA 0
        let mut m2_2336 = [0u8; 2336];
        m2_2336[8..8 + 2048].copy_from_slice(&p1);
        nrg3.extend_from_slice(&m2_2336); // Track 2: Mode2/2336 at LBA 10
        let chunk_off_3 = nrg3.len() as u64;
        let mut etn2 = vec![0u8; 2 * 32];
        // Entry 0: offset 0, size 2048, mode 0x00, lba 0
        etn2[0..8].copy_from_slice(&0u64.to_be_bytes());
        etn2[8..16].copy_from_slice(&2048u64.to_be_bytes());
        etn2[16..20].copy_from_slice(&0x00u32.to_be_bytes());
        etn2[20..24].copy_from_slice(&0u32.to_be_bytes());
        // Entry 1: offset 2048, size 2336, mode 0x03, lba 10
        etn2[32..40].copy_from_slice(&2048u64.to_be_bytes());
        etn2[40..48].copy_from_slice(&2336u64.to_be_bytes());
        etn2[48..52].copy_from_slice(&0x03u32.to_be_bytes());
        etn2[52..56].copy_from_slice(&10u32.to_be_bytes());
        push_nrg_chunk(&mut nrg3, b"ETN2", &etn2);
        push_nrg_chunk(&mut nrg3, b"SINF", &1u32.to_be_bytes());
        push_nrg_chunk(&mut nrg3, b"SINF", &1u32.to_be_bytes());
        push_nrg_chunk(&mut nrg3, b"END!", &[]);
        nrg3.extend_from_slice(b"NER5");
        nrg3.extend_from_slice(&chunk_off_3.to_be_bytes());

        let (dev3, fmt3) = open_device_auto(Arc::new(MemoryBlockDevice::new(nrg3))).unwrap();
        assert_eq!(fmt3, ImageFormat::NeroNrg);
        let l3 = dev3.optical_layout().unwrap();
        assert_eq!(l3.data_session_start_lbas(), vec![0, 10]);
        dev3.read_exact_at(10 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);

        // --- Case 4: Nero v1 (NERO) with ETNF ---
        let mut nrg4 = Vec::new();
        nrg4.extend_from_slice(&p0);
        let chunk_off_4 = nrg4.len() as u32;
        let mut etnf = vec![0u8; 20];
        etnf[0..4].copy_from_slice(&0u32.to_be_bytes());
        etnf[4..8].copy_from_slice(&2048u32.to_be_bytes());
        etnf[8..12].copy_from_slice(&0x00u32.to_be_bytes());
        etnf[12..16].copy_from_slice(&0u32.to_be_bytes());
        push_nrg_chunk(&mut nrg4, b"ETNF", &etnf);
        push_nrg_chunk(&mut nrg4, b"END!", &[]);
        nrg4.extend_from_slice(b"NERO");
        nrg4.extend_from_slice(&chunk_off_4.to_be_bytes());
        let (dev4, fmt4) = open_device_auto(Arc::new(MemoryBlockDevice::new(nrg4))).unwrap();
        assert_eq!(fmt4, ImageFormat::NeroNrg);
        dev4.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn raw_2352_detection_and_no_false_positives_on_512_raw() {
        let dir = testgen::scratch_dir("optical-raw2352");
        let p0 = tagged_payload(0xC1, 0);
        let p1 = tagged_payload(0xC2, 1);
        let p2 = tagged_payload(0xC3, 2);
        let mut cd = Vec::with_capacity(3 * 2352);
        cd.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        cd.extend_from_slice(&make_mode1_2352_sector(1, &p1));
        cd.extend_from_slice(&make_mode1_2352_sector(2, &p2));

        let cd_path = dir.join("disc.bin");
        std::fs::write(&cd_path, &cd).unwrap();
        assert_eq!(
            detect_image_format(&cd_path).unwrap(),
            ImageFormat::RawOptical2352
        );
        let (dev, fmt) = open_image(&cd_path).unwrap();
        assert_eq!(fmt, ImageFormat::RawOptical2352);
        assert_eq!(dev.block_size(), 2048);
        assert_eq!(dev.len(), 3 * 2048);
        let mut sec = [0u8; 2048];
        dev.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
        dev.read_exact_at(2 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &p2);

        // A normal 512-byte raw image (even one whose size is a multiple of 2352 * 512!)
        // is NEVER misdetected as RawOptical2352.
        let normal_raw = vec![0x55u8; 2352 * 8];
        let raw_path = dir.join("normal.img");
        std::fs::write(&raw_path, &normal_raw).unwrap();
        assert_eq!(detect_image_format(&raw_path).unwrap(), ImageFormat::Raw);

        // Even if sector 0 happens to start with sync pattern, without sector 1 matching
        // it must NOT be misdetected.
        let mut fake = vec![0u8; 2 * 2352];
        fake[0..12].copy_from_slice(&CD_SYNC_PATTERN);
        fake[15] = 1;
        assert!(!looks_like_raw_2352_cd(&fake, fake.len() as u64));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cue_rejects_symlink_escape_and_returns_canonical_path() {
        let outer = testgen::scratch_dir("optical-symlink-outer");
        let sheet_dir = outer.join("sheet");
        std::fs::create_dir_all(&sheet_dir).unwrap();

        let p0 = tagged_payload(0xD1, 0);
        let secret_path = outer.join("secret.bin");
        std::fs::write(&secret_path, make_mode1_2352_sector(0, &p0)).unwrap();

        let escape_link = sheet_dir.join("escape.bin");
        std::os::unix::fs::symlink(&secret_path, &escape_link).unwrap();

        let cue = "FILE \"escape.bin\" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n";
        let cue_path = sheet_dir.join("escape.cue");
        std::fs::write(&cue_path, cue).unwrap();

        let err = OpticalBlockDevice::open_cue(&cue_path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // A valid companion file inside `sheet_dir` resolves to its canonical path.
        let local_bin = sheet_dir.join("local.bin");
        std::fs::write(&local_bin, make_mode1_2352_sector(0, &p0)).unwrap();
        let resolved = resolve_companion_file(&sheet_dir, "local.bin").unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&local_bin).unwrap());

        std::fs::remove_dir_all(&outer).unwrap();
    }

    #[test]
    fn nrg_v1_cues_subtracts_150_frame_lead_in() {
        let p0 = tagged_payload(0xE1, 0);
        let p1 = tagged_payload(0xE2, 1);
        let mut nrg = Vec::new();
        nrg.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        nrg.extend_from_slice(&make_mode1_2352_sector(1, &p1));
        let chunk_off = nrg.len() as u32;

        // CUES chunk: 8-byte entries [adr_ctrl, track_bcd, index_bcd, 0, 0, M_bcd, S_bcd, F_bcd]
        // Track 0x00 INDEX 00 at 00:00:00 (lead-in)
        // Track 0x01 INDEX 00 at 00:00:00 (pregap)
        // Track 0x01 INDEX 01 at 00:02:00 (150 frames -> LBA 0)
        // Track 0xAA INDEX 01 at 00:02:02 (152 frames -> LBA 2)
        let mut cues = Vec::new();
        cues.extend_from_slice(&[0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        cues.extend_from_slice(&[0x41, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        cues.extend_from_slice(&[0x41, 0x01, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00]);
        cues.extend_from_slice(&[0x41, 0xAA, 0x01, 0x00, 0x00, 0x00, 0x02, 0x02]);

        // Case A: CUES-only Nero v1 image.
        let mut nrg_cues_only = nrg.clone();
        push_nrg_chunk(&mut nrg_cues_only, b"CUES", &cues);
        push_nrg_chunk(&mut nrg_cues_only, b"END!", &[]);
        nrg_cues_only.extend_from_slice(b"NERO");
        nrg_cues_only.extend_from_slice(&chunk_off.to_be_bytes());

        let (dev_a, fmt_a) =
            open_device_auto(Arc::new(MemoryBlockDevice::new(nrg_cues_only))).unwrap();
        assert_eq!(fmt_a, ImageFormat::NeroNrg);
        let la = dev_a.optical_layout().unwrap();
        assert_eq!(la.tracks.len(), 1);
        assert_eq!(la.tracks[0].start_lba, 0);
        assert_eq!(la.tracks[0].sector_count, 2);
        let mut sec = [0u8; 2048];
        dev_a.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
        dev_a.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);

        // Case B: DAOI + CUES Nero v1 image.
        let mut nrg_daoi_cues = nrg;
        let mut daoi = vec![0u8; 22 + 30];
        let daoi_len = daoi.len() as u32;
        daoi[0..4].copy_from_slice(&daoi_len.to_be_bytes());
        daoi[20] = 1;
        daoi[21] = 1;
        daoi[22 + 12..22 + 14].copy_from_slice(&2352u16.to_be_bytes());
        daoi[22 + 14] = 0x05;
        daoi[22 + 18..22 + 22].copy_from_slice(&0u32.to_be_bytes());
        daoi[22 + 22..22 + 26].copy_from_slice(&0u32.to_be_bytes());
        daoi[22 + 26..22 + 30].copy_from_slice(&(2u32 * 2352).to_be_bytes());
        push_nrg_chunk(&mut nrg_daoi_cues, b"CUES", &cues);
        push_nrg_chunk(&mut nrg_daoi_cues, b"DAOI", &daoi);
        push_nrg_chunk(&mut nrg_daoi_cues, b"END!", &[]);
        nrg_daoi_cues.extend_from_slice(b"NERO");
        nrg_daoi_cues.extend_from_slice(&chunk_off.to_be_bytes());

        let (dev_b, fmt_b) =
            open_device_auto(Arc::new(MemoryBlockDevice::new(nrg_daoi_cues))).unwrap();
        assert_eq!(fmt_b, ImageFormat::NeroNrg);
        let lb = dev_b.optical_layout().unwrap();
        assert_eq!(lb.tracks[0].start_lba, 0);
        assert_eq!(lb.tracks[0].sector_count, 2);
        dev_b.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
    }

    #[test]
    fn nrg_raw_modes_0x0f_0x10_and_probed_raw_tracks_are_readable() {
        let p0 = tagged_payload(0x71, 0);
        let p1 = tagged_payload(0x72, 1);
        let p2 = tagged_payload(0x73, 2);
        let aud = audio_sector(0x99);

        let mut nrg = Vec::new();
        nrg.extend_from_slice(&make_mode1_2352_sector(0, &p0)); // Track 1: mode 0x0f -> Mode1/2352
        nrg.extend_from_slice(&make_mode2_2352_sector(1, false, &p1)); // Track 2: mode 0x10 -> Mode2Form1/2352
        nrg.extend_from_slice(&make_mode1_2352_sector(2, &p2)); // Track 3: unknown mode 0xFE + 2352 -> probed Mode1
        nrg.extend_from_slice(&aud); // Track 4: unknown mode 0xFE + 2352 -> probed Audio
        let chunk_off = nrg.len() as u64;

        let mut daox = vec![0u8; 22 + 4 * 42];
        let daox_len = daox.len() as u32;
        daox[0..4].copy_from_slice(&daox_len.to_be_bytes());
        daox[20] = 1;
        daox[21] = 4;

        let modes = [0x0fu8, 0x10u8, 0xfeu8, 0xfeu8];
        for (idx, &mode_code) in modes.iter().enumerate() {
            let base = 22 + idx * 42;
            let start = (idx as u64) * 2352;
            let end = ((idx + 1) as u64) * 2352;
            daox[base + 12..base + 14].copy_from_slice(&2352u16.to_be_bytes());
            daox[base + 14] = mode_code;
            daox[base + 18..base + 26].copy_from_slice(&start.to_be_bytes());
            daox[base + 26..base + 34].copy_from_slice(&start.to_be_bytes());
            daox[base + 34..base + 42].copy_from_slice(&end.to_be_bytes());
        }

        push_nrg_chunk(&mut nrg, b"DAOX", &daox);
        push_nrg_chunk(&mut nrg, b"END!", &[]);
        nrg.extend_from_slice(b"NER5");
        nrg.extend_from_slice(&chunk_off.to_be_bytes());

        let (dev, fmt) = open_device_auto(Arc::new(MemoryBlockDevice::new(nrg))).unwrap();
        assert_eq!(fmt, ImageFormat::NeroNrg);
        let layout = dev.optical_layout().unwrap();
        assert_eq!(layout.tracks.len(), 4);
        assert_eq!(layout.tracks[0].mode, TrackMode::Mode1);
        assert_eq!(layout.tracks[1].mode, TrackMode::Mode2Form1);
        assert_eq!(layout.tracks[2].mode, TrackMode::Mode1);
        assert_eq!(layout.tracks[3].mode, TrackMode::Audio);

        let mut sec = [0u8; 2048];
        dev.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
        dev.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);
        dev.read_exact_at(2 * 2048, &mut sec).unwrap();
        assert_eq!(&sec, &p2);

        let mut raw = [0u8; 2352];
        dev.read_raw_optical_sector(3, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &aud);
    }

    #[test]
    fn cue_track1_pregap_and_index00_keep_start_lba_zero() {
        let dir = testgen::scratch_dir("optical-cue-t1-pregap");

        // Case A: Track 1 with virtual PREGAP 00:02:00 + Track 2 with PREGAP 00:02:00.
        let p0 = tagged_payload(0x31, 0);
        let p1 = tagged_payload(0x32, 1);
        let mut t1_bin = Vec::new();
        t1_bin.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        t1_bin.extend_from_slice(&make_mode1_2352_sector(1, &p1));
        let a0 = audio_sector(0x44);
        std::fs::write(dir.join("t1.bin"), &t1_bin).unwrap();
        std::fs::write(dir.join("t2.bin"), a0).unwrap();

        let cue_a = "\
FILE \"t1.bin\" BINARY
  TRACK 01 MODE1/2352
    PREGAP 00:02:00
    INDEX 01 00:00:00
FILE \"t2.bin\" BINARY
  TRACK 02 AUDIO
    PREGAP 00:02:00
    INDEX 01 00:00:00
";
        let cue_a_path = dir.join("pregap.cue");
        std::fs::write(&cue_a_path, cue_a).unwrap();
        let dev_a = OpticalBlockDevice::open_cue(&cue_a_path).unwrap();
        let la = dev_a.layout();
        assert_eq!(la.tracks[0].start_lba, 0);
        assert_eq!(la.tracks[0].pregap_sectors, 150);
        assert_eq!(la.tracks[0].file_byte_offset, 0);
        assert_eq!(la.tracks[0].sector_count, 2);
        // Track 2 pregap still advances disc_lba: 2 + 150 = 152.
        assert_eq!(la.tracks[1].start_lba, 152);
        assert_eq!(la.tracks[1].pregap_sectors, 150);
        let mut sec = [0u8; 2048];
        dev_a.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);

        // Case B: Single BIN with Track 1 INDEX 00 00:00:00 + INDEX 01 00:02:00 (in-file pregap)
        // followed by Track 2 with 2-sector in-file pregap.
        let mut single_bin = vec![0u8; 150 * 2352];
        single_bin.extend_from_slice(&make_mode1_2352_sector(0, &p0));
        single_bin.extend_from_slice(&make_mode1_2352_sector(1, &p1));
        single_bin.extend_from_slice(&[0u8; 2 * 2352]); // Track 2 INDEX 00..01 pregap
        single_bin.extend_from_slice(&a0);
        std::fs::write(dir.join("in_file_pregap.bin"), &single_bin).unwrap();

        let cue_b = "\
FILE \"in_file_pregap.bin\" BINARY
  TRACK 01 MODE1/2352
    INDEX 00 00:00:00
    INDEX 01 00:02:00
  TRACK 02 AUDIO
    INDEX 00 00:02:02
    INDEX 01 00:02:04
";
        let cue_b_path = dir.join("in_file_pregap.cue");
        std::fs::write(&cue_b_path, cue_b).unwrap();
        let dev_b = OpticalBlockDevice::open_cue(&cue_b_path).unwrap();
        let lb = dev_b.layout();
        assert_eq!(lb.tracks[0].start_lba, 0);
        assert_eq!(lb.tracks[0].pregap_sectors, 150);
        assert_eq!(lb.tracks[0].file_byte_offset, 150 * 2352);
        assert_eq!(lb.tracks[0].sector_count, 2);
        // Track 2 starts at LBA 2 + 2 = 4.
        assert_eq!(lb.tracks[1].start_lba, 4);
        assert_eq!(lb.tracks[1].pregap_sectors, 2);
        assert_eq!(lb.tracks[1].sector_count, 1);

        dev_b.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec, &p0);
        dev_b.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &p1);
        let mut raw = [0u8; 2352];
        dev_b.read_raw_optical_sector(4, &mut raw).unwrap().unwrap();
        assert_eq!(&raw, &a0);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mixed_mode2_form1_and_form2_track_exposes_both_forms() {
        let mut f2_payload = vec![0u8; 2324];
        for (i, b) in f2_payload.iter_mut().enumerate() {
            *b = 0xA0u8.wrapping_add((i % 211) as u8);
        }
        let f1_payload = tagged_payload(0x55, 1);

        // Sector 0 = Form 2, Sector 1 = Form 1, Sector 2 = Form 2.
        let mut raw_img = Vec::with_capacity(3 * 2352);
        raw_img.extend_from_slice(&make_mode2_2352_sector(0, true, &f2_payload));
        raw_img.extend_from_slice(&make_mode2_2352_sector(1, false, &f1_payload));
        raw_img.extend_from_slice(&make_mode2_2352_sector(2, true, &f2_payload));

        let dev =
            OpticalBlockDevice::open_raw_2352(Arc::new(MemoryBlockDevice::new(raw_img))).unwrap();
        let layout = dev.layout();
        // Mixed track must stay Mode2Form1 (not misclassified as pure Mode2Form2 from sector 0).
        assert_eq!(layout.tracks[0].mode, TrackMode::Mode2Form1);
        assert_eq!(layout.tracks[0].user_sector_size, 2048);

        let mut sec = [0u8; 2048];
        dev.read_exact_at(2048, &mut sec).unwrap();
        assert_eq!(&sec, &f1_payload);
        dev.read_exact_at(0, &mut sec).unwrap();
        assert_eq!(&sec[..], &f2_payload[..2048]);

        let mut raw = [0u8; 2352];
        dev.read_raw_optical_sector(0, &mut raw).unwrap().unwrap();
        assert!(is_mode2_form2_sector(&raw));
        assert_eq!(&raw[24..2348], &f2_payload[..]);

        dev.read_raw_optical_sector(1, &mut raw).unwrap().unwrap();
        assert!(!is_mode2_form2_sector(&raw));
        assert_eq!(&raw[24..2072], &f1_payload[..]);
    }

    #[test]
    fn fake_nrg_footer_with_bogus_chunk_tag_is_detected_as_raw() {
        let dir = testgen::scratch_dir("optical-nrg-false-pos");

        // Case 1: NERO v1 footer whose chunk_offset points outside the last 512 bytes to bogus data.
        let mut raw1 = vec![0x42u8; 4096];
        let tail1 = raw1.len() - 8;
        raw1[tail1..tail1 + 4].copy_from_slice(b"NERO");
        raw1[tail1 + 4..tail1 + 8].copy_from_slice(&128u32.to_be_bytes());
        let path1 = dir.join("bogus_v1.img");
        std::fs::write(&path1, &raw1).unwrap();
        assert_eq!(detect_image_format(&path1).unwrap(), ImageFormat::Raw);
        let (_, fmt1) = open_device_auto(Arc::new(MemoryBlockDevice::new(raw1))).unwrap();
        assert_eq!(fmt1, ImageFormat::Raw);

        // Case 2: NER5 v2 footer whose chunk_offset points inside the last 512 bytes to bogus data.
        let mut raw2 = vec![0x33u8; 4096];
        let tail2 = raw2.len() - 12;
        let off2 = (raw2.len() - 64) as u64;
        raw2[tail2..tail2 + 4].copy_from_slice(b"NER5");
        raw2[tail2 + 4..tail2 + 12].copy_from_slice(&off2.to_be_bytes());
        let path2 = dir.join("bogus_v2.img");
        std::fs::write(&path2, &raw2).unwrap();
        assert_eq!(detect_image_format(&path2).unwrap(), ImageFormat::Raw);
        let (_, fmt2) = open_device_auto(Arc::new(MemoryBlockDevice::new(raw2))).unwrap();
        assert_eq!(fmt2, ImageFormat::Raw);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
