//! OLE2 / Compound File Binary containers: legacy Word (`.doc`), Excel
//! (`.xls`), PowerPoint (`.ppt`), Outlook messages (`.msg`) and other
//! structured storage files.
//!
//! The 512-byte header lists the first 109 FAT sectors (DIFAT); further FAT
//! sectors are found by following the DIFAT sector chain. The file ends after
//! the highest sector the FAT marks as used. The directory chain is followed
//! to classify the file by its stream names.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Ole2;

const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const DOC: Format = Format::new(FileCategory::Document, "doc", "application/msword");
const XLS: Format = Format::new(FileCategory::Document, "xls", "application/vnd.ms-excel");
const PPT: Format = Format::new(
    FileCategory::Document,
    "ppt",
    "application/vnd.ms-powerpoint",
);
const MSG: Format = Format::new(FileCategory::Document, "msg", "application/vnd.ms-outlook");
const OLE: Format = Format::new(FileCategory::Document, "ole", "application/x-ole-storage");

const FREESECT: u32 = 0xFFFF_FFFF;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const MAXREGSECT: u32 = 0xFFFF_FFFA;
/// Largest FAT loaded (in sectors); 64 MiB of FAT for 4 KiB sectors.
const MAX_FAT_SECTORS: u32 = 16 << 10;
const MAX_DIR_SECTORS: usize = 4096;

/// Classification of a compound file from its directory entry names.
pub(crate) fn classify(names: &[String]) -> Format {
    let has = |n: &str| names.iter().any(|x| x == n);
    if has("WordDocument") {
        DOC
    } else if has("Workbook") || has("Book") {
        XLS
    } else if has("PowerPoint Document") {
        PPT
    } else if names.iter().any(|x| x.starts_with("__substg1.0_")) {
        MSG
    } else {
        OLE
    }
}

impl Detector for Ole2 {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Ole2
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0xD0])
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(&MAGIC)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 64 || head[..8] != MAGIC {
            return None;
        }
        let h = src.bytes(0, 512)?;
        let major = le16(&h[26..28]);
        let shift = le16(&h[30..32]);
        if le16(&h[28..30]) != 0xFFFE
            || !matches!((major, shift), (3, 9) | (4, 12))
            || le16(&h[32..34]) != 6
            || le32(&h[56..60]) != 4096
        {
            return None;
        }
        let ssz = 1u64 << shift;
        let num_fat = le32(&h[44..48]);
        let first_dir = le32(&h[48..52]);
        let first_difat = le32(&h[68..72]);
        let num_difat = le32(&h[72..76]);
        if num_fat == 0 || num_fat > MAX_FAT_SECTORS || first_dir > MAXREGSECT {
            return None;
        }
        let limit = src.limit();
        let sector_off = |s: u32| (u64::from(s) + 1) * ssz;
        let per_sector = (ssz / 4) as usize;

        // FAT sector numbers: 109 in the header, then the DIFAT chain.
        let mut fat_sectors: Vec<u32> = h[76..512]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .take(num_fat as usize)
            .collect();
        let mut difat = first_difat;
        let mut hops = 0;
        while fat_sectors.len() < num_fat as usize && difat <= MAXREGSECT {
            if hops > num_difat || src.cancelled() {
                return None;
            }
            let Some(sec) = src.bytes(sector_off(difat), ssz as usize) else {
                return OLE.partial(limit);
            };
            let ids: Vec<u32> = sec
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            let want = num_fat as usize - fat_sectors.len();
            fat_sectors.extend(ids[..per_sector - 1].iter().take(want));
            difat = ids[per_sector - 1];
            hops += 1;
        }
        if fat_sectors.len() < num_fat as usize || fat_sectors.iter().any(|&s| s > MAXREGSECT) {
            return None;
        }

        // Load the FAT and find the highest used sector.
        let mut fat: Vec<u32> = Vec::with_capacity(fat_sectors.len() * per_sector);
        let mut truncated = false;
        for &s in &fat_sectors {
            if src.cancelled() {
                return None;
            }
            match src.bytes(sector_off(s), ssz as usize) {
                Some(sec) => fat.extend(
                    sec.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_le_bytes(*c)),
                ),
                None => {
                    truncated = true;
                    break;
                }
            }
        }
        if truncated {
            return OLE.partial(limit);
        }
        // FAT sectors must be marked FATSECT in the FAT itself.
        if fat_sectors
            .iter()
            .any(|&s| fat.get(s as usize).is_some_and(|&v| v != 0xFFFF_FFFD))
        {
            return None;
        }
        let last_used = fat.iter().rposition(|&v| v != FREESECT)? as u64;
        let end = (last_used + 2) * ssz;

        // Directory chain, for the root entry check and classification.
        let mut names = Vec::new();
        let mut sector = first_dir;
        let mut seen = 0usize;
        while sector <= MAXREGSECT && seen < MAX_DIR_SECTORS {
            let Some(sec) = src.bytes(sector_off(sector), ssz as usize) else {
                break;
            };
            for entry in sec.as_chunks::<128>().0 {
                let len = usize::from(le16(&entry[64..66])).min(64);
                if len < 2 {
                    continue;
                }
                let units: Vec<u16> = entry[..len - 2]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                names.push(String::from_utf16_lossy(&units));
            }
            seen += 1;
            sector = match fat.get(sector as usize) {
                Some(&next) if next != sector => next,
                _ => break,
            };
            if sector == ENDOFCHAIN {
                break;
            }
        }
        if names.first().map(String::as_str) != Some("Root Entry") {
            return None;
        }
        let format = classify(&names);
        if end > limit {
            return format.partial(limit);
        }
        format.validated(end, Confidence::High)
    }
}
