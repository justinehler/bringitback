//! The F2FS CRC-32 and the TEA-based dentry hash.

/// The F2FS magic, also the seed of every F2FS CRC.
pub const F2FS_MAGIC: u32 = 0xF2F5_2010;

#[allow(clippy::indexing_slicing)] // const fn over a fixed 256-entry table
const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = make_table();

/// `f2fs_cal_crc32`: reflected CRC-32 (polynomial `0xEDB88320`) with seed `crc` and
/// no final inversion.
pub fn f2fs_crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// The F2FS checksum of `data` (seed [`F2FS_MAGIC`]).
pub fn checksum(data: &[u8]) -> u32 {
    f2fs_crc32(F2FS_MAGIC, data)
}

fn tea_transform(buf: &mut [u32; 4], input: &[u32; 4]) {
    let mut sum = 0u32;
    let (mut b0, mut b1) = (buf[0], buf[1]);
    let [a, b, c, d] = *input;
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            (b1 << 4).wrapping_add(a) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(b),
        );
        b1 = b1.wrapping_add(
            (b0 << 4).wrapping_add(c) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(d),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn str2hashbuf(msg: &[u8], len: usize) -> [u32; 4] {
    let mut out = [0u32; 4];
    let mut pad = (len as u32) | ((len as u32) << 8);
    pad |= pad << 16;
    let mut val = pad;
    let take = len.min(16);
    let mut w = 0usize;
    for i in 0..take {
        if i & 3 == 0 {
            val = pad;
        }
        val = u32::from(msg.get(i).copied().unwrap_or(0)).wrapping_add(val << 8);
        if i & 3 == 3 {
            if let Some(s) = out.get_mut(w) {
                *s = val;
            }
            w += 1;
            val = pad;
        }
    }
    if w < 4 {
        if let Some(s) = out.get_mut(w) {
            *s = val;
        }
        w += 1;
    }
    while w < 4 {
        if let Some(s) = out.get_mut(w) {
            *s = pad;
        }
        w += 1;
    }
    out
}

/// `f2fs_dentry_hash` of a (case-sensitive) name; `0` for `.` and `..`.
pub fn dentry_hash(name: &[u8]) -> u32 {
    if name == b"." || name == b".." {
        return 0;
    }
    let mut buf = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    let mut p = name;
    let mut len = name.len();
    loop {
        let input = str2hashbuf(p, len);
        tea_transform(&mut buf, &input);
        if len <= 16 {
            break;
        }
        len -= 16;
        p = p.get(16..).unwrap_or_default();
    }
    buf[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_is_raw_reflected_crc32() {
        // Standard CRC-32 is the same register with ~0 seed and final inversion.
        assert_eq!(!f2fs_crc32(!0, b"123456789"), 0xCBF4_3926);
        assert_ne!(checksum(b"abc"), checksum(b"abd"));
    }

    #[test]
    fn hash_basics() {
        assert_eq!(dentry_hash(b"."), 0);
        assert_eq!(dentry_hash(b".."), 0);
        assert_ne!(dentry_hash(b"a"), dentry_hash(b"b"));
        // Long names fold 16 bytes at a time.
        let long = [b'x'; 40];
        assert_ne!(dentry_hash(&long), dentry_hash(&long[..39]));
    }
}
