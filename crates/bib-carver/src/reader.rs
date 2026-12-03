//! Positional read abstraction over disks, images and buffers.

use std::fs::File;
use std::io;
use std::sync::Arc;

/// Random-access, position-independent reads.
///
/// Implementations must not depend on (or must not visibly change) a shared
/// cursor, so a source can be scanned while other readers use it.
pub trait ReadAt {
    /// Reads up to `buf.len()` bytes starting at `offset`. Returns the number
    /// of bytes read; `0` means `offset` is at or past the end of the source.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Total length of the source in bytes.
    fn len(&self) -> u64;

    /// Whether the source is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.len() as u64;
        if offset >= len {
            return Ok(0);
        }
        let start = offset as usize;
        let n = buf.len().min(self.len() - start);
        buf[..n].copy_from_slice(&self[start..start + n]);
        Ok(n)
    }

    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.as_slice().read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        (**self).len()
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Box<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        (**self).len()
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        (**self).len()
    }
}

/// Positional reads on files and raw block devices.
///
/// On Unix this uses `pread` and never moves the file cursor. On Windows it
/// uses `seek_read`, which moves the cursor as a side effect.
impl ReadAt for File {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(self, buf, offset)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_read(self, buf, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = self;
            f.seek(SeekFrom::Start(offset))?;
            f.read(buf)
        }
    }

    /// The file length. Block devices report a zero metadata length, so the
    /// length falls back to seeking to the end.
    fn len(&self) -> u64 {
        use std::io::{Seek, SeekFrom};
        match self.metadata() {
            Ok(m) if m.len() > 0 => m.len(),
            _ => {
                let mut f = self;
                f.seek(SeekFrom::End(0)).unwrap_or(0)
            }
        }
    }
}

/// Reads from a `bib-io` block device. Device reads are positional and never
/// write; I/O errors are passed through unchanged.
impl ReadAt for dyn bib_io::BlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        bib_io::BlockDevice::read_at(self, offset, buf)
    }

    fn len(&self) -> u64 {
        bib_io::BlockDevice::len(self)
    }
}

/// Adapts a concrete [`bib_io::BlockDevice`] (e.g. a `FileBlockDevice`,
/// `SliceBlockDevice` or `TolerantBlockDevice`) into a carving source.
#[derive(Debug, Clone)]
pub struct DeviceSource<D>(pub D);

impl<D: bib_io::BlockDevice> ReadAt for DeviceSource<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.0.len()
    }
}

/// Reads until `buf` is full or the source ends. Returns the number of bytes
/// read. Interrupted reads are retried; other errors are returned.
pub fn read_full_at<R: ReadAt + ?Sized>(
    reader: &R,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let Some(pos) = offset.checked_add(done as u64) else {
            break;
        };
        match reader.read_at(pos, &mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n.min(buf.len() - done),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Like [`read_full_at`], but an I/O error ends the read early instead of
/// failing it. Returns the number of bytes read before the end or the error.
pub(crate) fn read_best_effort(reader: &dyn ReadAt, offset: u64, buf: &mut [u8]) -> usize {
    let mut done = 0;
    while done < buf.len() {
        let Some(pos) = offset.checked_add(done as u64) else {
            break;
        };
        match reader.read_at(pos, &mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n.min(buf.len() - done),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_reads_are_bounded() {
        let data: Vec<u8> = (0..10).collect();
        let mut buf = [0u8; 4];
        assert_eq!(data.read_at(8, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], &[8, 9]);
        assert_eq!(data.read_at(10, &mut buf).unwrap(), 0);
        assert_eq!(data.read_at(u64::MAX, &mut buf).unwrap(), 0);
        assert_eq!(ReadAt::len(&data), 10);
        let mut big = [0u8; 32];
        assert_eq!(read_full_at(&data, 3, &mut big).unwrap(), 7);
    }

    #[test]
    fn file_reads_positionally() {
        let dir = std::env::temp_dir().join(format!("bib-carver-reader-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("data.bin");
        std::fs::write(&path, b"hello positional world").unwrap();
        let f = File::open(&path).unwrap();
        assert_eq!(ReadAt::len(&f), 22);
        let mut buf = [0u8; 10];
        assert_eq!(read_full_at(&f, 6, &mut buf).unwrap(), 10);
        assert_eq!(&buf, b"positional");
        drop(f);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
