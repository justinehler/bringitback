//! A read-only, bounded ZIP / ZIP64 directory reader for AFF4 volumes.
//!
//! Members are located through the central directory (found from the end-of-central-
//! directory record, or its ZIP64 counterpart). If that is missing or damaged, as in a
//! container whose acquisition was interrupted, the local file headers are walked from
//! the start of the file instead. Only `stored` and `deflate` members are read; member
//! data is accessed in place, never copied whole unless it must be inflated.

use std::collections::HashMap;
use std::io;

use super::super::util::{
    add, corrupt, le_u16, le_u32, le_u64, read_head, read_vec, unsupported, MAX_TABLE_BYTES,
};
use crate::BlockDevice;

const LOCAL_SIG: u32 = 0x0403_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const EOCD64_SIG: u32 = 0x0606_4B50;
const LOCATOR64_SIG: u32 = 0x0706_4B50;
/// Most members accepted from one archive.
const MAX_ENTRIES: usize = 1 << 21;

/// One archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The raw member name.
    pub(crate) name: String,
    /// 0 = stored, 8 = deflate.
    pub(crate) method: u16,
    pub(crate) flags: u16,
    pub(crate) compressed_size: u64,
    pub(crate) size: u64,
    /// Offset of the local file header.
    pub(crate) local_offset: u64,
}

/// The members of a ZIP archive.
#[derive(Debug, Default)]
pub(crate) struct Archive {
    /// Members in directory order (later duplicates follow earlier ones).
    pub(crate) entries: Vec<Entry>,
    /// The archive comment (AFF4 writers store the volume URN here).
    pub(crate) comment: Vec<u8>,
    /// `true` if the central directory was unusable and local headers were scanned.
    pub(crate) recovered: bool,
}

/// Values of the ZIP64 extended-information extra field (id 1) that replace saturated
/// 32-bit fields, in their fixed order.
fn zip64_extra(extra: &[u8], size: &mut u64, csize: &mut u64, offset: Option<&mut u64>) {
    let mut i = 0usize;
    while let (Ok(id), Ok(len)) = (le_u16(extra, i), le_u16(extra, i + 2)) {
        let body = extra
            .get(i + 4..i + 4 + usize::from(len))
            .unwrap_or_default();
        if id == 1 {
            let mut at = 0usize;
            let mut take = |v: &mut u64| {
                if *v == 0xFFFF_FFFF {
                    if let Ok(x) = le_u64(body, at) {
                        *v = x;
                        at += 8;
                    }
                }
            };
            take(size);
            take(csize);
            if let Some(o) = offset {
                take(o);
            }
            return;
        }
        i += 4 + usize::from(len);
    }
}

fn find_eocd(dev: &dyn BlockDevice) -> io::Result<Option<(u64, Vec<u8>)>> {
    let len = dev.len();
    if len < 22 {
        return Ok(None);
    }
    let window = len.min(22 + 0xFFFF);
    let start = len - window;
    let tail = read_vec(dev, start, window, window, "ZIP end record search")?;
    let mut i = tail.len() - 22;
    loop {
        if le_u32(&tail, i)? == EOCD_SIG {
            let comment_len = usize::from(le_u16(&tail, i + 20)?);
            // Accept a comment that runs to (or, tolerantly, short of) the end.
            if i + 22 + comment_len <= tail.len() {
                return Ok(Some((
                    start + i as u64,
                    tail.get(i..).unwrap_or_default().to_vec(),
                )));
            }
        }
        if i == 0 {
            return Ok(None);
        }
        i -= 1;
    }
}

/// Reads the archive directory.
pub(crate) fn read(dev: &dyn BlockDevice) -> io::Result<Archive> {
    match read_central(dev) {
        Ok(Some(a)) => Ok(a),
        Ok(None) | Err(_) => {
            let entries = scan_local(dev)?;
            if entries.is_empty() {
                return Err(corrupt("no ZIP directory or members found"));
            }
            Ok(Archive {
                entries,
                comment: Vec::new(),
                recovered: true,
            })
        }
    }
}

fn read_central(dev: &dyn BlockDevice) -> io::Result<Option<Archive>> {
    let Some((eocd_pos, eocd)) = find_eocd(dev)? else {
        return Ok(None);
    };
    let comment_len = usize::from(le_u16(&eocd, 20)?);
    let comment = eocd.get(22..22 + comment_len).unwrap_or_default().to_vec();
    let mut count = u64::from(le_u16(&eocd, 10)?);
    let mut cd_size = u64::from(le_u32(&eocd, 12)?);
    let mut cd_offset = u64::from(le_u32(&eocd, 16)?);
    let mut cd_end = eocd_pos;
    if eocd_pos >= 20 {
        let loc: [u8; 20] = read_head(dev, eocd_pos - 20)?;
        if le_u32(&loc, 0)? == LOCATOR64_SIG {
            let pos = le_u64(&loc, 8)?;
            let rec: [u8; 56] = read_head(dev, pos)?;
            if le_u32(&rec, 0)? == EOCD64_SIG {
                count = le_u64(&rec, 32)?;
                cd_size = le_u64(&rec, 40)?;
                cd_offset = le_u64(&rec, 48)?;
                cd_end = pos;
            }
        }
    }
    if cd_size > MAX_TABLE_BYTES || count > MAX_ENTRIES as u64 {
        return Err(corrupt("ZIP central directory too large"));
    }
    // Data prepended to the archive shifts every offset; detect it from the gap between
    // where the directory should end and where it does.
    let mut shift = 0u64;
    let head: [u8; 4] = read_head(dev, cd_offset)?;
    if u32::from_le_bytes(head) != CENTRAL_SIG {
        let candidate = cd_end.saturating_sub(add(cd_offset, cd_size)?);
        let head: [u8; 4] = read_head(dev, add(cd_offset, candidate)?)?;
        if candidate == 0 || u32::from_le_bytes(head) != CENTRAL_SIG {
            return Err(corrupt("ZIP central directory not found"));
        }
        shift = candidate;
    }
    let cd = read_vec(
        dev,
        add(cd_offset, shift)?,
        cd_size,
        MAX_TABLE_BYTES,
        "ZIP central directory",
    )?;
    let mut entries = Vec::new();
    let mut i = 0usize;
    while entries.len() < MAX_ENTRIES && le_u32(&cd, i).is_ok_and(|s| s == CENTRAL_SIG) {
        let flags = le_u16(&cd, i + 8)?;
        let method = le_u16(&cd, i + 10)?;
        let mut csize = u64::from(le_u32(&cd, i + 20)?);
        let mut size = u64::from(le_u32(&cd, i + 24)?);
        let name_len = usize::from(le_u16(&cd, i + 28)?);
        let extra_len = usize::from(le_u16(&cd, i + 30)?);
        let comment_len = usize::from(le_u16(&cd, i + 32)?);
        let mut local = u64::from(le_u32(&cd, i + 42)?);
        let name = super::super::util::sub(&cd, i + 46, name_len)?;
        let extra = super::super::util::sub(&cd, i + 46 + name_len, extra_len)?;
        zip64_extra(extra, &mut size, &mut csize, Some(&mut local));
        entries.push(Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            method,
            flags,
            compressed_size: csize,
            size,
            local_offset: add(local, shift)?,
        });
        i += 46 + name_len + extra_len + comment_len;
    }
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(Archive {
        entries,
        comment,
        recovered: false,
    }))
}

/// Walks local file headers from the start of the archive while their sizes are known.
fn scan_local(dev: &dyn BlockDevice) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pos = 0u64;
    while entries.len() < MAX_ENTRIES {
        let hdr: [u8; 30] = read_head(dev, pos)?;
        if le_u32(&hdr, 0)? != LOCAL_SIG {
            break;
        }
        let flags = le_u16(&hdr, 6)?;
        let method = le_u16(&hdr, 8)?;
        let mut csize = u64::from(le_u32(&hdr, 18)?);
        let mut size = u64::from(le_u32(&hdr, 22)?);
        let name_len = u64::from(le_u16(&hdr, 26)?);
        let extra_len = u64::from(le_u16(&hdr, 28)?);
        let var = read_vec(
            dev,
            pos + 30,
            name_len + extra_len,
            1 << 17,
            "ZIP local header",
        )?;
        let (name, extra) = var.split_at(usize::try_from(name_len).unwrap_or(0));
        zip64_extra(extra, &mut size, &mut csize, None);
        if flags & 8 != 0 && csize == 0 {
            break; // Sizes follow the data: the member's end cannot be found.
        }
        let data = pos + 30 + name_len + extra_len;
        let end = add(data, csize)?;
        entries.push(Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            method,
            flags,
            compressed_size: csize,
            size,
            local_offset: pos,
        });
        if end > dev.len() {
            break;
        }
        pos = end;
        if flags & 8 != 0 {
            // Skip the data descriptor (optionally signed; 32- or 64-bit sizes).
            let d: [u8; 4] = read_head(dev, pos)?;
            pos += if u32::from_le_bytes(d) == 0x0807_4B50 {
                16
            } else {
                12
            };
            let sig: [u8; 4] = read_head(dev, pos)?;
            if u32::from_le_bytes(sig) != LOCAL_SIG {
                pos += 8;
            }
        }
    }
    Ok(entries)
}

/// The absolute offset of a member's data.
pub(crate) fn data_offset(dev: &dyn BlockDevice, e: &Entry) -> io::Result<u64> {
    let hdr: [u8; 30] = read_head(dev, e.local_offset)?;
    if le_u32(&hdr, 0)? != LOCAL_SIG {
        return Err(corrupt(format!(
            "ZIP member `{}`: local header missing",
            e.name
        )));
    }
    let var = u64::from(le_u16(&hdr, 26)?) + u64::from(le_u16(&hdr, 28)?);
    add(e.local_offset, 30 + var)
}

/// Checks that a member is readable and returns its data offset.
fn check(dev: &dyn BlockDevice, e: &Entry) -> io::Result<u64> {
    if e.flags & 1 != 0 {
        return Err(unsupported(format!("ZIP member `{}` is encrypted", e.name)));
    }
    data_offset(dev, e)
}

/// Reads a whole member (inflating it if needed), up to `max` bytes of output.
pub(crate) fn read_member(dev: &dyn BlockDevice, e: &Entry, max: u64) -> io::Result<Vec<u8>> {
    let off = check(dev, e)?;
    match e.method {
        0 => read_vec(dev, off, e.compressed_size, max, &e.name),
        8 => {
            let raw = read_vec(dev, off, e.compressed_size, max, &e.name)?;
            let limit = usize::try_from(max).unwrap_or(usize::MAX);
            let out =
                miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, limit).map_err(|err| {
                    corrupt(format!("ZIP member `{}`: inflate failed: {err:?}", e.name))
                })?;
            // The size is unknown (0) only for streamed members found by scanning.
            if e.size != 0 && out.len() as u64 != e.size {
                return Err(corrupt(format!(
                    "ZIP member `{}` inflated to {} bytes, expected {}",
                    e.name,
                    out.len(),
                    e.size
                )));
            }
            Ok(out)
        }
        m => Err(unsupported(format!(
            "ZIP member `{}` uses compression method {m}",
            e.name
        ))),
    }
}

/// For a stored member, its data range `(offset, length)` for in-place reads.
pub(crate) fn stored_range(dev: &dyn BlockDevice, e: &Entry) -> io::Result<(u64, u64)> {
    let off = check(dev, e)?;
    if e.method != 0 {
        return Err(unsupported(format!(
            "ZIP member `{}` is compressed (method {}); AFF4 bevies must be stored",
            e.name, e.method
        )));
    }
    Ok((off, e.compressed_size))
}

/// Decodes `%XX` escapes (AFF4 member names are URL-encoded URNs).
pub(crate) fn percent_decode(name: &str) -> String {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Members by name (later duplicates win, as in an appended-to volume).
pub(crate) fn index(entries: &[Entry]) -> HashMap<String, usize> {
    entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.name.clone(), i))
        .collect()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, mem, ZipMember};

    #[test]
    fn central_directory_zip64_and_local_scan() {
        let members = vec![
            ZipMember::stored("a.txt", b"hello".to_vec()),
            ZipMember::deflated("b.txt", b"world world world world".to_vec()),
            ZipMember::stored("aff4%3A%2F%2Fx/00000000", vec![7u8; 1000]),
        ];
        for zip64 in [false, true] {
            let z = testgen::zip(&members, b"aff4://volume", zip64);
            let a = read(mem(z.clone()).as_ref()).unwrap();
            assert!(!a.recovered);
            assert_eq!(a.comment, b"aff4://volume");
            assert_eq!(a.entries.len(), 3);
            let dev = mem(z.clone());
            assert_eq!(
                read_member(dev.as_ref(), &a.entries[1], 1 << 20).unwrap(),
                b"world world world world"
            );
            let (off, len) = stored_range(dev.as_ref(), &a.entries[2]).unwrap();
            assert_eq!(len, 1000);
            assert_eq!(z[off as usize], 7);
            assert!(stored_range(dev.as_ref(), &a.entries[1]).is_err());
            // Without its directory, the local headers still list every member.
            let cut = z.len() - 30;
            let a = read(mem(z[..cut].to_vec()).as_ref()).unwrap();
            assert!(a.recovered);
            assert_eq!(a.entries.len(), 3);
            // Data prepended to the archive (self-extractor style) is tolerated.
            let mut shifted = vec![0u8; 777];
            shifted.extend_from_slice(&z);
            if !zip64 {
                let a = read(mem(shifted.clone()).as_ref()).unwrap();
                assert!(!a.recovered);
                let dev = mem(shifted);
                assert_eq!(
                    read_member(dev.as_ref(), &a.entries[0], 100).unwrap(),
                    b"hello"
                );
            }
        }
        assert_eq!(
            percent_decode("aff4%3A%2F%2Fab/00%zz%4"),
            "aff4://ab/00%zz%4"
        );
    }

    #[test]
    fn hostile_archives_fail_cleanly() {
        let z = testgen::zip(&[ZipMember::stored("a", vec![1; 64])], b"", true);
        for cut in 0..z.len() {
            if let Ok(a) = read(mem(z[..cut].to_vec()).as_ref()) {
                for e in &a.entries {
                    let _ = read_member(mem(z[..cut].to_vec()).as_ref(), e, 1 << 16);
                }
            }
        }
        // Flip every byte of the trailer region in turn.
        for i in z.len().saturating_sub(120)..z.len() {
            let mut bad = z.clone();
            bad[i] ^= 0xFF;
            if let Ok(a) = read(mem(bad.clone()).as_ref()) {
                for e in &a.entries {
                    let _ = read_member(mem(bad.clone()).as_ref(), e, 1 << 16);
                }
            }
        }
        assert!(read(mem(vec![0u8; 100]).as_ref()).is_err());
    }
}
