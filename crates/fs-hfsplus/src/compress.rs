//! Reading HFS+ transparently compressed files (`com.apple.decmpfs`).
//!
//! The 16-byte decmpfs header and format are shared with APFS; decoding (zlib, LZVN,
//! LZFSE, uncompressed) reuses [`fs_apfs::decmpfs`]. On HFS+ the compressed chunks of
//! the resource-fork types (4, 8, 10, 12) live in the file's real **resource fork**.

use std::sync::{Arc, Mutex};

use bib_fs::{read_from_extents, BibFsError, ExtentRun};
use bib_io::BlockDevice;
use fs_apfs::decmpfs::{
    decode_unit, resource_fork_chunks, resource_fork_table_len, Compression, DecmpfsHeader,
    DECMPFS_CHUNK_SIZE, DECMPFS_HEADER_SIZE,
};

/// Largest inline payload decompressed in one piece.
const MAX_INLINE_OUTPUT: u64 = 64 << 20;
/// Largest compressed chunk read.
const MAX_CHUNK_INPUT: u64 = 4 << 20;
/// Most chunks a resource fork may have (1 TiB of content).
const MAX_CHUNKS: u64 = 1 << 24;

fn apfs_err(e: fs_apfs::Error) -> BibFsError {
    e.into()
}

/// Parses the decmpfs header of an attribute value.
pub fn header(attr: &[u8]) -> Result<DecmpfsHeader, BibFsError> {
    DecmpfsHeader::parse(attr).map_err(apfs_err)
}

/// The resource-fork chunk table of a compressed file: `(offset, len)` per chunk.
pub fn chunk_table(
    dev: &dyn BlockDevice,
    kind: Compression,
    size: u64,
    rsrc: &[ExtentRun],
    rsrc_size: u64,
) -> Result<Vec<(u64, u64)>, BibFsError> {
    let chunks = size.div_ceil(DECMPFS_CHUNK_SIZE);
    if chunks > MAX_CHUNKS {
        return Err(BibFsError::LimitExceeded(format!(
            "{chunks} compressed chunks"
        )));
    }
    let chunks = chunks as usize;
    let mut prefix = vec![0u8; 512];
    let n = read_from_extents(dev, rsrc, rsrc_size, 0, &mut prefix)?;
    prefix.truncate(n);
    let table_len = resource_fork_table_len(kind, chunks, &prefix).map_err(apfs_err)?;
    if table_len as u64 > rsrc_size || table_len > (MAX_CHUNKS as usize) * 8 + 4096 {
        return Err(BibFsError::Corrupt(
            "compressed chunk table larger than the resource fork".into(),
        ));
    }
    let mut table = vec![0u8; table_len];
    read_from_extents(dev, rsrc, rsrc_size, 0, &mut table)?;
    resource_fork_chunks(kind, &table, rsrc_size, chunks).map_err(apfs_err)
}

/// An opened compressed file: its decoded inline data or its resource-fork chunk
/// table, plus the chunk decoded last, so the engine's sequence of small reads decodes
/// every chunk once (cache these in a [`fs_apfs::lru::Lru`]).
#[derive(Debug)]
pub struct CompressedFile {
    kind: Compression,
    size: u64,
    /// Decoded inline payload (non-resource-fork types).
    inline: Option<Vec<u8>>,
    /// `(offset, len)` of each compressed chunk in the resource fork.
    table: Vec<(u64, u64)>,
    rsrc: Vec<ExtentRun>,
    rsrc_size: u64,
    /// The chunk decoded last: `(index, data)`.
    last: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
}

impl CompressedFile {
    /// Parses the decmpfs attribute `attr` and decodes the inline payload or reads the
    /// resource-fork chunk table.
    pub fn open(
        dev: &dyn BlockDevice,
        attr: &[u8],
        rsrc: &[ExtentRun],
        rsrc_size: u64,
    ) -> Result<Self, BibFsError> {
        let h = header(attr)?;
        let size = h.uncompressed_size;
        let kind = h.compression();
        let mut file = Self {
            kind,
            size,
            inline: None,
            table: Vec::new(),
            rsrc: rsrc.to_vec(),
            rsrc_size,
            last: Mutex::new(None),
        };
        if !kind.uses_resource_fork() {
            if size > MAX_INLINE_OUTPUT {
                return Err(BibFsError::LimitExceeded("inline compressed data".into()));
            }
            let payload = attr.get(DECMPFS_HEADER_SIZE..).unwrap_or_default();
            file.inline = Some(decode_unit(kind, payload, size as usize).map_err(apfs_err)?);
        } else if size > 0 {
            file.table = chunk_table(dev, kind, size, rsrc, rsrc_size)?;
        }
        Ok(file)
    }

    /// Uncompressed size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Approximate memory held (for cache budgeting).
    pub fn cached_bytes(&self) -> usize {
        self.inline.as_ref().map_or(0, Vec::len)
            + self.table.len() * 16
            + self.rsrc.len() * std::mem::size_of::<ExtentRun>()
            + DECMPFS_CHUNK_SIZE as usize
    }

    fn chunk(&self, dev: &dyn BlockDevice, idx: u64) -> Result<Arc<Vec<u8>>, BibFsError> {
        if let Ok(g) = self.last.lock() {
            if let Some((i, data)) = g.as_ref() {
                if *i == idx {
                    return Ok(Arc::clone(data));
                }
            }
        }
        let &(coff, clen) = usize::try_from(idx)
            .ok()
            .and_then(|i| self.table.get(i))
            .ok_or_else(|| BibFsError::Corrupt("missing compressed chunk".into()))?;
        if clen > MAX_CHUNK_INPUT {
            return Err(BibFsError::LimitExceeded(
                "compressed chunk too large".into(),
            ));
        }
        let chunk_start = idx * DECMPFS_CHUNK_SIZE;
        let expect = (self.size - chunk_start).min(DECMPFS_CHUNK_SIZE) as usize;
        let mut src = vec![0u8; clen as usize];
        let n = read_from_extents(dev, &self.rsrc, self.rsrc_size, coff, &mut src)?;
        src.truncate(n);
        let out = Arc::new(decode_unit(self.kind, &src, expect).map_err(apfs_err)?);
        if let Ok(mut g) = self.last.lock() {
            *g = Some((idx, Arc::clone(&out)));
        }
        Ok(out)
    }

    /// Reads decompressed bytes at `offset`.
    pub fn read_at(
        &self,
        dev: &dyn BlockDevice,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.size - offset).min(buf.len() as u64) as usize;
        if let Some(out) = &self.inline {
            let src = out
                .get(offset as usize..offset as usize + want)
                .ok_or_else(|| BibFsError::Corrupt("decompressed data too short".into()))?;
            if let Some(d) = buf.get_mut(..want) {
                d.copy_from_slice(src);
            }
            return Ok(want);
        }
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let idx = pos / DECMPFS_CHUNK_SIZE;
            let out = self.chunk(dev, idx)?;
            let within = (pos - idx * DECMPFS_CHUNK_SIZE) as usize;
            let take = out.len().saturating_sub(within).min(want - done);
            let (true, Some(d), Some(s)) = (
                take > 0,
                buf.get_mut(done..done + take),
                out.get(within..within + take),
            ) else {
                return Err(BibFsError::Corrupt("decompressed chunk too short".into()));
            };
            d.copy_from_slice(s);
            done += take;
        }
        Ok(done)
    }
}

/// Reads decompressed bytes at `offset` of a compressed file whose decmpfs attribute
/// is `attr` (opening it for this one read; see [`CompressedFile`] to keep it open).
pub fn read_at(
    dev: &dyn BlockDevice,
    attr: &[u8],
    rsrc: &[ExtentRun],
    rsrc_size: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, BibFsError> {
    CompressedFile::open(dev, attr, rsrc, rsrc_size)?.read_at(dev, offset, buf)
}
