//! A block device that fails reads in configured byte ranges (simulated bad sectors).

use std::ops::Range;

use fs_apfs::{BlockDevice, MemoryBlockDevice};

/// In-memory device returning I/O errors for any read touching a bad range.
#[derive(Debug, Clone)]
pub struct FaultyBlockDevice {
    inner: MemoryBlockDevice,
    bad: Vec<Range<u64>>,
}

impl FaultyBlockDevice {
    /// Wraps `data`; reads overlapping any of `bad` (byte ranges) fail.
    pub fn new(data: Vec<u8>, bad: Vec<Range<u64>>) -> Self {
        Self {
            inner: MemoryBlockDevice::new(data),
            bad,
        }
    }
}

impl BlockDevice for FaultyBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        if self.bad.iter().any(|r| offset < r.end && end > r.start) {
            return Err(std::io::Error::other(format!(
                "simulated media error reading {} bytes at {offset}",
                buf.len()
            )));
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn block_size(&self) -> u32 {
        512
    }
}
