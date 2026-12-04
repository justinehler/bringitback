//! Read-only disk imaging with bad-sector skipping.
//!
//! [`DiskImager`] copies any [`BlockDevice`] to a raw image file, sequentially. Reads that
//! fail are retried one sector at a time; sectors that still fail are written as zeros
//! and recorded, so the image keeps the exact geometry of the source and recovery can
//! continue on the copy instead of a failing drive. A JSON map of the bad ranges is
//! written next to the image when requested.
//!
//! The source is only ever read. The destination is created with `create_new` unless
//! [`ImagingOptions::overwrite`] is set, so an existing file (or device node) is never
//! clobbered by accident.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::device::BlockDevice;
use crate::{invalid_input, Result};

/// A run of unreadable bytes on the source device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadRange {
    /// Byte offset on the source.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

/// Options for [`DiskImager`].
#[derive(Debug, Clone)]
pub struct ImagingOptions {
    /// Bytes read per I/O (default 1 MiB). Rounded up to a whole number of sectors.
    pub chunk_size: usize,
    /// Retry and bad-sector granularity in bytes; `0` uses the device block size.
    pub sector_size: u32,
    /// Retry a failed chunk sector by sector (default `true`). When `false`, the whole
    /// chunk is zero-filled and recorded as bad, which is much faster on dying media.
    pub retry_bad_sectors: bool,
    /// Allow replacing an existing destination file (default `false`).
    pub overwrite: bool,
    /// Where to write the JSON bad-sector map; `None` writes no map.
    pub mapfile: Option<PathBuf>,
    /// Cooperative cancellation: set to `true` to stop after the current chunk.
    pub stop_flag: Arc<AtomicBool>,
}

impl Default for ImagingOptions {
    fn default() -> Self {
        Self {
            chunk_size: 1 << 20,
            sector_size: 0,
            retry_bad_sectors: true,
            overwrite: false,
            mapfile: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Progress of an imaging run, reported after every chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImagingProgress {
    /// Bytes processed (copied or zero-filled) so far.
    pub bytes_done: u64,
    /// Total bytes to process.
    pub bytes_total: u64,
    /// Unreadable bytes so far.
    pub bad_bytes: u64,
    /// Number of distinct bad ranges so far.
    pub bad_ranges: u64,
}

/// Outcome of an imaging run; also the content of the JSON map file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImagingReport {
    /// Size of the source device in bytes.
    pub source_len: u64,
    /// Bad-sector granularity used.
    pub sector_size: u32,
    /// Bytes processed (written to the image, including zero-filled bad sectors).
    pub bytes_done: u64,
    /// Bytes that could not be read and were zero-filled.
    pub bad_bytes: u64,
    /// Unreadable ranges, ascending and merged.
    pub bad_ranges: Vec<BadRange>,
    /// `true` when the whole source was processed.
    pub completed: bool,
    /// `true` when the run stopped because the stop flag was set.
    pub cancelled: bool,
}

impl ImagingReport {
    fn progress(&self) -> ImagingProgress {
        ImagingProgress {
            bytes_done: self.bytes_done,
            bytes_total: self.source_len,
            bad_bytes: self.bad_bytes,
            bad_ranges: self.bad_ranges.len() as u64,
        }
    }

    fn record_bad(&mut self, offset: u64, len: u64) {
        self.bad_bytes = self.bad_bytes.saturating_add(len);
        if let Some(last) = self.bad_ranges.last_mut() {
            if last.offset.saturating_add(last.len) == offset {
                last.len = last.len.saturating_add(len);
                return;
            }
        }
        self.bad_ranges.push(BadRange { offset, len });
    }

    /// Writes this report as pretty JSON, atomically (temporary file + rename).
    pub fn write_mapfile(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }
}

/// Copies a [`BlockDevice`] to a raw image, skipping unreadable sectors.
#[derive(Debug, Clone, Default)]
pub struct DiskImager {
    opts: ImagingOptions,
}

impl DiskImager {
    /// Creates an imager with `opts`.
    pub fn new(opts: ImagingOptions) -> Self {
        Self { opts }
    }

    /// The options in use.
    pub fn options(&self) -> &ImagingOptions {
        &self.opts
    }

    /// Images `dev` into a new file at `dest`, then writes the map file if configured.
    pub fn image_to_path(
        &self,
        dev: &dyn BlockDevice,
        dest: &Path,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingReport> {
        let mut oo = std::fs::OpenOptions::new();
        oo.write(true);
        if self.opts.overwrite {
            oo.create(true).truncate(true);
        } else {
            oo.create_new(true);
        }
        let mut file = oo.open(dest)?;
        let result = self.image_to_writer(dev, &mut file, progress);
        let flushed = file.sync_all();
        let report = result?;
        flushed?;
        if let Some(map) = &self.opts.mapfile {
            report.write_mapfile(map)?;
        }
        Ok(report)
    }

    /// Images `dev` sequentially into `out` (every byte of the source is written, bad
    /// sectors as zeros). Does not write the map file.
    pub fn image_to_writer(
        &self,
        dev: &dyn BlockDevice,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingReport> {
        let sector = match self.opts.sector_size {
            0 => dev.block_size().max(1),
            s => s,
        };
        let sector64 = u64::from(sector);
        let chunk = (self.opts.chunk_size.max(1) as u64)
            .div_ceil(sector64)
            .checked_mul(sector64)
            .ok_or_else(|| invalid_input("chunk size overflows"))?;
        let chunk = usize::try_from(chunk).map_err(|_| invalid_input("chunk size too large"))?;
        let total = dev.len();
        let mut report = ImagingReport {
            source_len: total,
            sector_size: sector,
            ..ImagingReport::default()
        };
        let mut buf = vec![0u8; chunk];
        let mut pos = 0u64;
        progress(&report.progress());
        while pos < total {
            if self.opts.stop_flag.load(Ordering::Relaxed) {
                let _ = out.flush();
                report.cancelled = true;
                return Ok(report);
            }
            let want = usize::try_from((chunk as u64).min(total - pos)).unwrap_or(chunk);
            let Some(b) = buf.get_mut(..want) else {
                break;
            };
            if let Err(e) = dev.read_exact_at(pos, b) {
                if crate::device::is_fatal_device_error(&e) {
                    let _ = out.flush();
                    return Err(e);
                }
                if self.recover_chunk(dev, pos, b, sector64, &mut report)? {
                    let _ = out.flush();
                    report.cancelled = true;
                    return Ok(report);
                }
            }
            out.write_all(b)?;
            pos += want as u64;
            report.bytes_done = pos;
            progress(&report.progress());
        }
        out.flush()?;
        report.completed = true;
        Ok(report)
    }

    /// Re-reads a failed chunk sector by sector, zero-filling and recording failures.
    /// Returns `Ok(true)` if cancelled mid-chunk, or `Err` on a fatal device disconnect.
    fn recover_chunk(
        &self,
        dev: &dyn BlockDevice,
        pos: u64,
        buf: &mut [u8],
        sector: u64,
        report: &mut ImagingReport,
    ) -> Result<bool> {
        if !self.opts.retry_bad_sectors {
            buf.fill(0);
            report.record_bad(pos, buf.len() as u64);
            return Ok(false);
        }
        let len = buf.len() as u64;
        let mut off = 0u64;
        while off < len {
            if self.opts.stop_flag.load(Ordering::Relaxed) {
                return Ok(true);
            }
            // Sectors are aligned to the device, not to the chunk.
            let abs = pos + off;
            let next = (abs - abs % sector + sector).min(pos + len);
            let n = next - abs;
            let (Ok(s), Ok(e)) = (usize::try_from(off), usize::try_from(off + n)) else {
                break;
            };
            let Some(dst) = buf.get_mut(s..e) else {
                break;
            };
            if let Err(err) = dev.read_exact_at(abs, dst) {
                if crate::device::is_fatal_device_error(&err) {
                    return Err(err);
                }
                dst.fill(0);
                report.record_bad(abs, n);
            }
            off += n;
        }
        Ok(false)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::device::MemoryBlockDevice;

    struct Faulty {
        inner: MemoryBlockDevice,
        bad: std::ops::Range<u64>,
    }
    impl BlockDevice for Faulty {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("injected media error"));
            }
            self.inner.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.inner.len()
        }
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8 + 1).collect()
    }

    #[test]
    fn copies_and_maps_bad_sectors() {
        let data = pattern(10_000);
        let dev = Faulty {
            inner: MemoryBlockDevice::new(data.clone()),
            bad: 1500..2100,
        };
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            sector_size: 512,
            ..ImagingOptions::default()
        });
        let mut out = Vec::new();
        let mut calls = 0;
        let report = imager
            .image_to_writer(&dev, &mut out, &mut |_| calls += 1)
            .unwrap();
        assert!(report.completed && !report.cancelled);
        assert_eq!(out.len(), data.len());
        // Sectors 1024..1536, 1536..2048 and 2048..2560 overlap the bad range.
        assert_eq!(
            report.bad_ranges,
            vec![BadRange {
                offset: 1024,
                len: 1536
            }]
        );
        assert_eq!(report.bad_bytes, 1536);
        assert!(out[1024..2560].iter().all(|&b| b == 0));
        assert_eq!(&out[..1024], &data[..1024]);
        assert_eq!(&out[2560..], &data[2560..]);
        assert_eq!(calls, 4); // initial + 3 chunks
    }

    #[test]
    fn cancellation_stops_early() {
        let dev = MemoryBlockDevice::new(pattern(64 * 1024));
        let stop = Arc::new(AtomicBool::new(false));
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            stop_flag: Arc::clone(&stop),
            ..ImagingOptions::default()
        });
        let mut out = Vec::new();
        let report = imager
            .image_to_writer(&dev, &mut out, &mut |p| {
                if p.bytes_done >= 8192 {
                    stop.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
        assert!(report.cancelled && !report.completed);
        assert_eq!(out.len(), 8192);
    }

    #[test]
    fn image_to_path_writes_json_map_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!("bib-io-imager-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("out.img");
        let map = dir.join("out.map.json");
        let _ = std::fs::remove_file(&img);
        let data = pattern(5000);
        let dev = Faulty {
            inner: MemoryBlockDevice::new(data),
            bad: 0..10,
        };
        let imager = DiskImager::new(ImagingOptions {
            mapfile: Some(map.clone()),
            ..ImagingOptions::default()
        });
        let report = imager.image_to_path(&dev, &img, &mut |_| {}).unwrap();
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 5000);
        let parsed: ImagingReport = serde_json::from_slice(&std::fs::read(&map).unwrap()).unwrap();
        assert_eq!(parsed, report);
        assert_eq!(
            parsed.bad_ranges,
            vec![BadRange {
                offset: 0,
                len: 512
            }]
        );
        // A second run must not clobber the existing image.
        assert!(imager.image_to_path(&dev, &img, &mut |_| {}).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
