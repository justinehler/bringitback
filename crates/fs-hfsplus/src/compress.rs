//! Reading HFS+ transparently compressed files (`com.apple.decmpfs`).
//!
//! The 16-byte decmpfs header and format are shared with APFS; decoding (zlib, LZVN,
//! LZFSE, uncompressed) reuses [`fs_apfs::decmpfs`]. On HFS+ the compressed chunks of
//! the resource-fork types (4, 8, 10, 12) live in the file's real **resource fork**.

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

/// Reads decompressed bytes at `offset` of a compressed file whose decmpfs attribute
/// is `attr`. `table` caches the resource-fork chunk table between calls.
pub fn read_at(
    dev: &dyn BlockDevice,
    attr: &[u8],
    rsrc: &[ExtentRun],
    rsrc_size: u64,
    table: &mut Option<Vec<(u64, u64)>>,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, BibFsError> {
    let h = header(attr)?;
    let size = h.uncompressed_size;
    if offset >= size || buf.is_empty() {
        return Ok(0);
    }
    let kind = h.compression();
    let want = (size - offset).min(buf.len() as u64) as usize;
    if !kind.uses_resource_fork() {
        if size > MAX_INLINE_OUTPUT {
            return Err(BibFsError::LimitExceeded("inline compressed data".into()));
        }
        let payload = attr.get(DECMPFS_HEADER_SIZE..).unwrap_or_default();
        let out = decode_unit(kind, payload, size as usize).map_err(apfs_err)?;
        let src = out
            .get(offset as usize..offset as usize + want)
            .ok_or_else(|| BibFsError::Corrupt("decompressed data too short".into()))?;
        if let Some(d) = buf.get_mut(..want) {
            d.copy_from_slice(src);
        }
        return Ok(want);
    }
    if table.is_none() {
        *table = Some(chunk_table(dev, kind, size, rsrc, rsrc_size)?);
    }
    let chunks = table.as_deref().unwrap_or_default();
    let mut done = 0usize;
    while done < want {
        let pos = offset + done as u64;
        let idx = pos / DECMPFS_CHUNK_SIZE;
        let &(coff, clen) = chunks
            .get(idx as usize)
            .ok_or_else(|| BibFsError::Corrupt("missing compressed chunk".into()))?;
        if clen > MAX_CHUNK_INPUT {
            return Err(BibFsError::LimitExceeded(
                "compressed chunk too large".into(),
            ));
        }
        let chunk_start = idx * DECMPFS_CHUNK_SIZE;
        let expect = (size - chunk_start).min(DECMPFS_CHUNK_SIZE) as usize;
        let mut src = vec![0u8; clen as usize];
        let n = read_from_extents(dev, rsrc, rsrc_size, coff, &mut src)?;
        src.truncate(n);
        let out = decode_unit(kind, &src, expect).map_err(apfs_err)?;
        let within = (pos - chunk_start) as usize;
        let take = (expect - within).min(want - done);
        let (Some(d), Some(s)) = (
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
