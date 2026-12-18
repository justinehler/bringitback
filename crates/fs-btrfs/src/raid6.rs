//! Linux-compatible RAID6 GF(2^8) Reed-Solomon parity generation and recovery.
//!
//! Matches Linux `lib/raid6/` (`mktables.c`, `int.uc`, `recov.c`) and
//! `fs/btrfs/raid56.c`:
//!
//! * Field: $\mathrm{GF}(2^8)$ with irreducible polynomial
//!   $x^8 + x^4 + x^3 + x^2 + 1$ (`0x11d`).
//! * Generator: $g = 2$ (`0x02`).
//! * For data stripes $D_0, D_1, \dots, D_{m-1}$ (ordered by ascending logical offset
//!   within the full-stripe row, $1 \le m \le 255$):
//!   * $P = \bigoplus_{i=0}^{m-1} D_i$
//!   * $Q = \bigoplus_{i=0}^{m-1} g^i \cdot D_i$
//!
//! Supports reconstructing any 1 or 2 missing/unreadable stripes:
//! * 1 data stripe using $P$ (covers single data failure and $D + Q$)
//! * 1 data stripe using $Q$ (covers $D + P$)
//! * 2 data stripes using $P$ and $Q$ (covers $D_a + D_b$)

use std::sync::OnceLock;

/// Maximum number of data stripes supported in GF(2^8) (since $g^{255} = g^0 = 1$).
pub(crate) const MAX_DATA_STRIPES: usize = 255;

/// Irreducible reduction byte (`0x11d & 0xff`).
const POLY: u8 = 0x1d;

/// Multiplication by generator $g = 2$ in $\mathrm{GF}(2^8)$.
const fn gf_mul2(x: u8) -> u8 {
    if x & 0x80 != 0 {
        (x << 1) ^ POLY
    } else {
        x << 1
    }
}

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

/// Lazily builds exponential (`exp[i] = 2^(i % 255)`) and discrete logarithm tables.
fn tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut cur = 1u8;
        for i in 0usize..255 {
            if let Some(slot) = exp.get_mut(i) {
                *slot = cur;
            }
            if let Some(slot) = exp.get_mut(i + 255) {
                *slot = cur;
            }
            if let Some(slot) = log.get_mut(usize::from(cur)) {
                *slot = i as u8;
            }
            cur = gf_mul2(cur);
        }
        let e0 = exp.first().copied().unwrap_or(1);
        let e1 = exp.get(1).copied().unwrap_or(2);
        if let Some(s) = exp.get_mut(510) {
            *s = e0;
        }
        if let Some(s) = exp.get_mut(511) {
            *s = e1;
        }
        GfTables { exp, log }
    })
}

/// Multiplies `a` and `b` in $\mathrm{GF}(2^8)$.
#[inline]
pub(crate) fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    let la = usize::from(t.log.get(usize::from(a)).copied().unwrap_or(0));
    let lb = usize::from(t.log.get(usize::from(b)).copied().unwrap_or(0));
    t.exp.get(la + lb).copied().unwrap_or(0)
}

/// Multiplicative inverse in $\mathrm{GF}(2^8)$ (`0` maps to `0`).
#[inline]
pub(crate) fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let t = tables();
    let la = usize::from(t.log.get(usize::from(a)).copied().unwrap_or(0));
    t.exp.get(255 - la).copied().unwrap_or(0)
}

/// Returns $g^{\text{exp}} = 2^{\text{exp}}$ in $\mathrm{GF}(2^8)$.
#[inline]
pub(crate) fn gf_pow2(exp: usize) -> u8 {
    tables().exp.get(exp % 255).copied().unwrap_or(0)
}

/// Computes RAID6 $P$ and $Q$ syndromes from `data` stripes (`D_0 .. D_{m-1}`).
///
/// All slices must have the same length as `p` and `q`; `data.len()` must be in
/// `1..=MAX_DATA_STRIPES`. Returns `false` if preconditions are not met.
#[cfg(test)]
pub(crate) fn gen_pq(data: &[&[u8]], p: &mut [u8], q: &mut [u8]) -> bool {
    let len = p.len();
    if data.is_empty()
        || data.len() > MAX_DATA_STRIPES
        || q.len() != len
        || data.iter().any(|d| d.len() != len)
    {
        return false;
    }
    p.fill(0);
    q.fill(0);
    // Horner's method matching Linux `lib/raid6/int.uc`:
    // iterate from highest data stripe down to 0 so Q = sum(D_i * 2^i).
    for stripe in data.iter().rev() {
        for ((pb, qb), &db) in p.iter_mut().zip(q.iter_mut()).zip(stripe.iter()) {
            *pb ^= db;
            *qb = gf_mul2(*qb) ^ db;
        }
    }
    true
}

/// Reconstructs a single missing data stripe using $P$ parity:
/// $D_x = P \oplus \bigoplus_{i \ne x} D_i$.
pub(crate) fn recover_from_p(other_data: &[&[u8]], p: &[u8], out: &mut [u8]) -> bool {
    let len = out.len();
    if p.len() != len || other_data.iter().any(|d| d.len() != len) {
        return false;
    }
    out.copy_from_slice(p);
    for d in other_data {
        for (o, &b) in out.iter_mut().zip(d.iter()) {
            *o ^= b;
        }
    }
    true
}

/// Reconstructs a single missing data stripe `missing_idx` using $Q$ parity
/// (e.g., when both $D_{\text{missing\_idx}}$ and $P$ are unavailable):
///
/// $$D_x = g^{-x} \cdot \left(Q \oplus \bigoplus_{i \ne x} g^i \cdot D_i\right)$$
pub(crate) fn recover_from_q(
    data: &[Option<&[u8]>],
    missing_idx: usize,
    q: &[u8],
    out: &mut [u8],
) -> bool {
    let m = data.len();
    let len = out.len();
    if m == 0 || m > MAX_DATA_STRIPES || missing_idx >= m || q.len() != len {
        return false;
    }
    for (i, slot) in data.iter().enumerate() {
        if i == missing_idx {
            continue;
        }
        let Some(s) = slot else {
            return false;
        };
        if s.len() != len {
            return false;
        }
    }
    // Compute Q_x = sum_{i != missing_idx} g^i * D_i via Horner's method.
    out.fill(0);
    for (i, slot) in data.iter().enumerate().rev() {
        if i == missing_idx {
            for b in out.iter_mut() {
                *b = gf_mul2(*b);
            }
        } else if let Some(s) = slot {
            for (o, &d) in out.iter_mut().zip(s.iter()) {
                *o = gf_mul2(*o) ^ d;
            }
        }
    }
    let inv_gx = gf_inv(gf_pow2(missing_idx));
    for (o, &qb) in out.iter_mut().zip(q.iter()) {
        *o = gf_mul(inv_gx, *o ^ qb);
    }
    true
}

/// Reconstructs two missing data stripes `fail_a < fail_b` using $P$ and $Q$:
///
/// $$\Delta P = P \oplus P_{ab} = D_a \oplus D_b$$
/// $$\Delta Q = Q \oplus Q_{ab} = g^a D_a \oplus g^b D_b$$
/// $$D_a = (g^a \oplus g^b)^{-1} \cdot (g^b \Delta P \oplus \Delta Q), \quad D_b = \Delta P \oplus D_a$$
pub(crate) fn recover_two_data(
    data: &[Option<&[u8]>],
    fail_a: usize,
    fail_b: usize,
    p: &[u8],
    q: &[u8],
    out_a: &mut [u8],
    out_b: &mut [u8],
) -> bool {
    let m = data.len();
    let len = out_a.len();
    if !(2..=MAX_DATA_STRIPES).contains(&m)
        || fail_a >= fail_b
        || fail_b >= m
        || p.len() != len
        || q.len() != len
        || out_b.len() != len
    {
        return false;
    }
    for (i, slot) in data.iter().enumerate() {
        if i == fail_a || i == fail_b {
            continue;
        }
        let Some(s) = slot else {
            return false;
        };
        if s.len() != len {
            return false;
        }
    }
    // Use out_a to accumulate P_ab and out_b to accumulate Q_ab.
    out_a.fill(0);
    out_b.fill(0);
    for (i, slot) in data.iter().enumerate().rev() {
        if i == fail_a || i == fail_b {
            for qb in out_b.iter_mut() {
                *qb = gf_mul2(*qb);
            }
        } else if let Some(s) = slot {
            for ((pb, qb), &db) in out_a.iter_mut().zip(out_b.iter_mut()).zip(s.iter()) {
                *pb ^= db;
                *qb = gf_mul2(*qb) ^ db;
            }
        }
    }
    let ga = gf_pow2(fail_a);
    let gb = gf_pow2(fail_b);
    let denom = ga ^ gb;
    if denom == 0 {
        return false;
    }
    let inv_denom = gf_inv(denom);
    let coeff_p = gf_mul(gb, inv_denom);
    let coeff_q = inv_denom;
    for (((oa, ob), &pb), &qb) in out_a
        .iter_mut()
        .zip(out_b.iter_mut())
        .zip(p.iter())
        .zip(q.iter())
    {
        let dp = *oa ^ pb;
        let dq = *ob ^ qb;
        let da = gf_mul(coeff_p, dp) ^ gf_mul(coeff_q, dq);
        let db = dp ^ da;
        *oa = da;
        *ob = db;
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn gf256_field_properties() {
        // Generator 2 has full multiplicative order 255 under 0x11d.
        let mut seen = [false; 256];
        for i in 0..255 {
            let v = gf_pow2(i);
            assert_ne!(v, 0);
            assert!(!seen[usize::from(v)], "duplicate power at {i}");
            seen[usize::from(v)] = true;
        }
        assert_eq!(gf_pow2(0), 1);
        assert_eq!(gf_pow2(1), 2);
        assert_eq!(gf_pow2(8), 0x1d);
        assert_eq!(gf_pow2(255), 1);
        // Multiplicative inverse for every non-zero element.
        assert_eq!(gf_inv(0), 0);
        for x in 1u8..=255 {
            assert_eq!(gf_mul(x, gf_inv(x)), 1, "inv failed for {x}");
        }
    }

    #[test]
    fn raid6_all_recovery_modes_across_multiple_widths() {
        for m in [2usize, 3, 4, 6] {
            let len = 512usize;
            let stripes: Vec<Vec<u8>> = (0..m)
                .map(|i| {
                    (0..len)
                        .map(|j| ((i * 73 + j * 19 + i * j * 3 + 11) & 0xff) as u8)
                        .collect()
                })
                .collect();
            let refs: Vec<&[u8]> = stripes.iter().map(Vec::as_slice).collect();
            let mut p = vec![0u8; len];
            let mut q = vec![0u8; len];
            assert!(gen_pq(&refs, &mut p, &mut q));

            // Verify explicit Q = sum(D_i * 2^i) matches Horner's method.
            for j in 0..len {
                let mut exp_p = 0u8;
                let mut exp_q = 0u8;
                for (i, s) in stripes.iter().enumerate() {
                    exp_p ^= s[j];
                    exp_q ^= gf_mul(gf_pow2(i), s[j]);
                }
                assert_eq!(p[j], exp_p);
                assert_eq!(q[j], exp_q);
            }

            // 1-data via P and 1-data via Q (D + P missing).
            for x in 0..m {
                let other: Vec<&[u8]> = stripes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != x)
                    .map(|(_, s)| s.as_slice())
                    .collect();
                let mut rec_p = vec![0u8; len];
                assert!(recover_from_p(&other, &p, &mut rec_p));
                assert_eq!(rec_p, stripes[x], "m={m} P-recov x={x}");

                let opt: Vec<Option<&[u8]>> = stripes
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (i != x).then_some(s.as_slice()))
                    .collect();
                let mut rec_q = vec![0u8; len];
                assert!(recover_from_q(&opt, x, &q, &mut rec_q));
                assert_eq!(rec_q, stripes[x], "m={m} Q-recov x={x}");
            }

            // Every pair of 2 missing data stripes via P + Q.
            for a in 0..m {
                for b in (a + 1)..m {
                    let opt: Vec<Option<&[u8]>> = stripes
                        .iter()
                        .enumerate()
                        .map(|(i, s)| (i != a && i != b).then_some(s.as_slice()))
                        .collect();
                    let mut out_a = vec![0u8; len];
                    let mut out_b = vec![0u8; len];
                    assert!(recover_two_data(&opt, a, b, &p, &q, &mut out_a, &mut out_b));
                    assert_eq!(out_a, stripes[a], "m={m} 2-recov a={a} b={b}");
                    assert_eq!(out_b, stripes[b], "m={m} 2-recov a={a} b={b}");
                }
            }
        }
    }
}
