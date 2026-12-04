//! Table-driven CRCs used by format validators.

const fn reflected_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn msb_table32(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn msb_table16(poly: u16) -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u16) << 8;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn msb_table8(poly: u8) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u8;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_IEEE: [u32; 256] = reflected_table(0xEDB8_8320);
static CRC32_OGG: [u32; 256] = msb_table32(0x04C1_1DB7);
static CRC16_FLAC: [u16; 256] = msb_table16(0x8005);
static CRC8_FLAC: [u8; 256] = msb_table8(0x07);

/// CRC-32/ISO-HDLC as used by PNG and ZIP.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Raw reflected CRC-32 (polynomial 0xEDB88320) register update, without
/// the initial or final inversion. `crc32` is `!crc32_update(!0, data)`;
/// the Outlook PST header CRC is `crc32_update(0, data)`.
pub(crate) fn crc32_update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c = CRC32_IEEE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// CRC-32 used by Ogg pages (MSB-first, polynomial 0x04C11DB7, zero init).
#[derive(Default)]
pub(crate) struct OggCrc(u32);

impl OggCrc {
    pub(crate) fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for &b in data {
            c = (c << 8) ^ CRC32_OGG[(((c >> 24) as u8) ^ b) as usize];
        }
        self.0 = c;
    }

    pub(crate) fn value(&self) -> u32 {
        self.0
    }
}

/// CRC-8 of a FLAC frame header (polynomial 0x07, zero init).
pub(crate) fn flac_crc8(data: &[u8]) -> u8 {
    let mut c = 0u8;
    for &b in data {
        c = CRC8_FLAC[(c ^ b) as usize];
    }
    c
}

/// CRC-16 of a FLAC frame (polynomial 0x8005, zero init). Feeding a frame
/// including its trailing big-endian CRC yields zero.
#[derive(Default)]
pub(crate) struct FlacCrc16(u16);

impl FlacCrc16 {
    #[inline]
    pub(crate) fn update_byte(&mut self, b: u8) {
        self.0 = (self.0 << 8) ^ CRC16_FLAC[(((self.0 >> 8) as u8) ^ b) as usize];
    }

    pub(crate) fn value(&self) -> u16 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let split = crc32_update(crc32_update(!0, b"1234"), b"56789");
        assert_eq!(!split, 0xCBF4_3926);
        let mut ogg = OggCrc::default();
        ogg.update(b"123456789");
        assert_eq!(ogg.value(), 0x89A1_897F);
        assert_eq!(flac_crc8(b"123456789"), 0xF4);
        let mut c = FlacCrc16::default();
        for &b in b"123456789" {
            c.update_byte(b);
        }
        assert_eq!(c.value(), 0xFEE8);
        let v = c.value().to_be_bytes();
        c.update_byte(v[0]);
        c.update_byte(v[1]);
        assert_eq!(c.value(), 0);
    }
}
