//! CRC-32C (Castagnoli), as used by ext4 `metadata_csum` and JBD2 checksums.

const POLY: u32 = 0x82F6_3B78;

#[allow(clippy::indexing_slicing)] // const fn over a fixed 256-entry table
const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = make_table();

/// The raw CRC-32C update used by the kernel (`crc32c_le`): no initial or final
/// inversion. ext4 stores `update(!0, data)`.
pub fn update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// The standard CRC-32C of `data` (initial value and final XOR `0xFFFFFFFF`).
pub fn checksum(data: &[u8]) -> u32 {
    !update(!0, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(checksum(b"123456789"), 0xE306_9283);
        assert_eq!(checksum(b""), 0);
        assert_eq!(update(!0, b"123456789"), !0xE306_9283);
    }
}
