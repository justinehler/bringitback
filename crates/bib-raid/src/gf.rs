//! GF(2^8) arithmetic for RAID 6 (polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11D,
//! generator 2), as used by Linux md and most hardware RAID 6 implementations.

#[allow(clippy::indexing_slicing)] // const fn; indices are bounded by the loop
const fn tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = tables();

fn exp_t(i: usize) -> u8 {
    TABLES.0.get(i).copied().unwrap_or(0)
}

fn log_t(v: u8) -> usize {
    usize::from(TABLES.1.get(usize::from(v)).copied().unwrap_or(0))
}

/// g^i.
pub(crate) fn exp(i: usize) -> u8 {
    exp_t(i % 255)
}

/// a · b.
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        exp_t(log_t(a) + log_t(b))
    }
}

/// a⁻¹ (0 maps to 0).
pub(crate) fn inv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        exp_t(255 - log_t(a))
    }
}

/// dst ^= src.
pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// dst ^= c · src.
pub(crate) fn mul_xor_into(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 1 {
        return xor_into(dst, src);
    }
    let row: Vec<u8> = (0..=255u8).map(|v| mul(v, c)).collect();
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= row.get(usize::from(*s)).copied().unwrap_or(0);
    }
}

/// buf *= c.
pub(crate) fn scale(buf: &mut [u8], c: u8) {
    let row: Vec<u8> = (0..=255u8).map(|v| mul(v, c)).collect();
    for b in buf.iter_mut() {
        *b = row.get(usize::from(*b)).copied().unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_axioms() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
        assert_eq!(exp(0), 1);
        assert_eq!(exp(1), 2);
        assert_eq!(exp(8), 0x1D);
        assert_eq!(mul(0x80, 2), 0x1D);
    }
}
