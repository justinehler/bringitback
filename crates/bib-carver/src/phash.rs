//! Pure-Rust perceptual image hashing (`dHash` + 2D-DCT `pHash`) and fast
//! near-duplicate clustering.
//!
//! Recovered drives frequently hold multiple visual copies of the same photo:
//! the original high-resolution JPEG, an embedded camera/OS thumbnail, and
//! re-saved or downscaled social/messaging copies. Exact cryptographic hashing
//! (BLAKE3/SHA-256) cannot link them because their byte streams differ.
//!
//! This module computes two complementary 64-bit perceptual fingerprints for
//! any `image`-supported format (JPEG, PNG, BMP, WebP, TIFF, HDR, EXR) with
//! strict dimension and memory bounds:
//!
//! * **`dHash`** — 64-bit horizontal gradient difference hash over a `9×8`
//!   downsampled luma grid.
//! * **`pHash`** — 64-bit 2D Type-II DCT perceptual hash over a `32×32` luma
//!   grid, comparing the top-left `8×8` low-frequency AC coefficients against
//!   their median (invariant to brightness shifts, resizing, and JPEG
//!   re-compression).
//!
//! [`group_near_duplicates`] clusters matching items using exact pigeonhole
//! multi-index banding (for small Hamming thresholds) and an iterative BK-tree
//! (for larger thresholds) with Union-Find connected components, and always
//! selects the highest-priority primary (`is_intact` > pixel area > `is_named`
//! > `size`).

use std::cmp::Reverse;
use std::collections::HashMap;
use std::f64::consts::PI;
use std::io::Cursor;

use image::imageops::FilterType;
use image::{ImageReader, Limits};

/// Maximum source pixel count (`width * height`) allowed when decoding for
/// perceptual hashing.
pub const MAX_PHASH_PIXELS: u64 = 64_000_000;
/// Maximum decoder allocation budget (256 MiB).
const MAX_PHASH_ALLOC: u64 = 256 << 20;

/// Dual 64-bit perceptual fingerprint (`dHash` + 2D-DCT `pHash`) of a decoded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PerceptualHash {
    /// 64-bit horizontal gradient difference hash (`9×8` luma grid).
    pub dhash: u64,
    /// 64-bit 2D-DCT perceptual hash (`32×32` luma → top-left `8×8` low-frequency AC vs median).
    pub phash: u64,
    /// Source image width in pixels.
    pub width: u32,
    /// Source image height in pixels.
    pub height: u32,
}

impl PerceptualHash {
    /// Combined Chebyshev (L∞) Hamming distance `max(H(dhash), H(phash))`.
    ///
    /// This satisfies the triangle inequality and is a true metric over
    /// `(dhash, phash)` pairs.
    #[inline]
    pub const fn distance(self, other: Self) -> u32 {
        let d = hamming_distance(self.dhash, other.dhash);
        let p = hamming_distance(self.phash, other.phash);
        if d > p { d } else { p }
    }
}

/// An image candidate submitted to [`group_near_duplicates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerceptualItem {
    /// Caller-assigned unique identifier (for example, carved file ID).
    pub id: u64,
    /// Perceptual fingerprint and source dimensions.
    pub hash: PerceptualHash,
    /// Encoded file size in bytes.
    pub size: u64,
    /// Whether the item has a recovered or metadata-derived filename.
    pub is_named: bool,
    /// Whether the item passed full-decode integrity verification.
    pub is_intact: bool,
}

/// A cluster of visually near-duplicate images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerceptualGroup {
    /// Highest-priority item chosen as the representative primary
    /// (`is_intact` > pixel area > `is_named` > `size`).
    pub primary_id: u64,
    /// Identifiers of all other near-duplicate items in this cluster.
    pub duplicate_ids: Vec<u64>,
    /// Maximum combined Hamming distance from `primary_id` to any duplicate in
    /// the group.
    pub max_distance: u32,
}

/// Hamming distance (number of differing bits) between two 64-bit hashes.
#[inline]
pub const fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

fn decode_limits() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(65_536);
    l.max_image_height = Some(65_536);
    l.max_alloc = Some(MAX_PHASH_ALLOC);
    l
}

/// Decodes an image from `bytes` (JPEG, PNG, BMP, WebP, TIFF, HDR, EXR) under
/// strict dimension and allocation bounds and computes both its 64-bit `dHash`
/// and 64-bit 2D-DCT `pHash`.
///
/// Returns `None` if the bytes cannot be decoded, dimensions are zero, or the
/// image exceeds [`MAX_PHASH_PIXELS`].
pub fn compute_perceptual_hash(bytes: &[u8]) -> Option<PerceptualHash> {
    if bytes.is_empty() {
        return None;
    }

    let mut probe = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let format = probe.format()?;
    probe.limits(decode_limits());
    let (width, height) = probe.into_dimensions().ok()?;
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_PHASH_PIXELS {
        return None;
    }

    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(decode_limits());
    let img = reader.decode().ok()?;
    let luma = img.to_luma8();

    let dhash = compute_dhash(&luma);
    let phash = compute_phash(&luma);

    Some(PerceptualHash {
        dhash,
        phash,
        width,
        height,
    })
}

/// Computes a 64-bit horizontal gradient `dHash` on a `9×8` resized luma image.
fn compute_dhash(luma: &image::GrayImage) -> u64 {
    let small = image::imageops::resize(luma, 9, 8, FilterType::Triangle);
    let mut hash = 0u64;
    let mut bit = 0u32;
    for y in 0..8 {
        for x in 0..8 {
            let left = small.get_pixel(x, y).0[0];
            let right = small.get_pixel(x + 1, y).0[0];
            if left > right {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

/// Computes a 64-bit 2D Type-II DCT `pHash` on a `32×32` resized luma image,
/// thresholding the top-left `8×8` low-frequency AC coefficients against their
/// median.
fn compute_phash(luma: &image::GrayImage) -> u64 {
    const N: usize = 32;
    const K: usize = 8;

    let small = image::imageops::resize(luma, N as u32, N as u32, FilterType::Triangle);

    // Precompute cosine table C[u][x] = alpha(u) * cos((2x + 1) * u * pi / (2N))
    // for u in 0..8, x in 0..32.
    let inv_sqrt2 = std::f64::consts::FRAC_1_SQRT_2;
    let mut cos_tbl = [[0.0f64; N]; K];
    for (u, row) in cos_tbl.iter_mut().enumerate() {
        let alpha = if u == 0 { inv_sqrt2 } else { 1.0 };
        for (x, slot) in row.iter_mut().enumerate() {
            *slot = alpha * (((2 * x + 1) as f64) * (u as f64) * PI / (2.0 * N as f64)).cos();
        }
    }

    // Separable 2D DCT:
    // Step 1: 1D DCT along each row y in 0..32, keeping only v in 0..8.
    let mut tmp = [[0.0f64; K]; N];
    for (y, tmp_row) in tmp.iter_mut().enumerate() {
        for (v, out) in tmp_row.iter_mut().enumerate() {
            let mut sum = 0.0f64;
            for (x, &c) in cos_tbl[v].iter().enumerate() {
                let px = f64::from(small.get_pixel(x as u32, y as u32).0[0]);
                sum += px * c;
            }
            *out = sum;
        }
    }

    // Step 2: 1D DCT along each column v in 0..8, keeping u in 0..8.
    let mut dct = [0.0f64; K * K];
    for u in 0..K {
        for v in 0..K {
            let mut sum = 0.0f64;
            for (y, tmp_row) in tmp.iter().enumerate() {
                sum += tmp_row[v] * cos_tbl[u][y];
            }
            dct[u * K + v] = sum;
        }
    }

    // Compute median of the 63 AC coefficients (excluding DC at index 0).
    let mut ac = [0.0f64; K * K - 1];
    ac.copy_from_slice(&dct[1..]);
    ac.sort_by(f64::total_cmp);
    let median = ac[ac.len() / 2];

    let mut hash = 0u64;
    for (idx, &coeff) in dct.iter().enumerate().skip(1) {
        if coeff > median {
            hash |= 1u64 << idx;
        }
    }
    hash
}

// ----------------------------------------- Near-duplicate clustering engine --

/// Priority ordering for selecting the primary image in a near-duplicate group:
/// `is_intact` > pixel area (`width * height`) > `is_named` > `size` > lowest `id`.
fn priority_key(item: &PerceptualItem) -> (bool, u64, bool, u64, Reverse<u64>) {
    let area = u64::from(item.hash.width) * u64::from(item.hash.height);
    (
        item.is_intact,
        area,
        item.is_named,
        item.size,
        Reverse(item.id),
    )
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let p = self.parent[x];
            self.parent[x] = self.parent[p];
            x = p;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] = self.rank[ra].saturating_add(1);
        }
    }
}

/// Arena-backed, iterative BK-tree over `PerceptualHash::distance`.
struct BkNode {
    hash: PerceptualHash,
    members: Vec<usize>,
    children: Vec<(u32, usize)>,
}

struct BkTree {
    nodes: Vec<BkNode>,
}

impl BkTree {
    fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    fn insert(&mut self, hash: PerceptualHash, idx: usize) {
        if self.nodes.is_empty() {
            self.nodes.push(BkNode {
                hash,
                members: vec![idx],
                children: Vec::new(),
            });
            return;
        }
        let mut cur = 0usize;
        loop {
            let d = self.nodes[cur].hash.distance(hash);
            if d == 0 {
                self.nodes[cur].members.push(idx);
                return;
            }
            if let Some(&(_, next)) = self.nodes[cur].children.iter().find(|&&(cd, _)| cd == d) {
                cur = next;
            } else {
                let child_idx = self.nodes.len();
                self.nodes.push(BkNode {
                    hash,
                    members: vec![idx],
                    children: Vec::new(),
                });
                self.nodes[cur].children.push((d, child_idx));
                return;
            }
        }
    }

    fn query_into(&self, target: PerceptualHash, max_dist: u32, out: &mut Vec<usize>) {
        if self.nodes.is_empty() {
            return;
        }
        let mut stack = vec![0usize];
        while let Some(ni) = stack.pop() {
            let node = &self.nodes[ni];
            let d = node.hash.distance(target);
            if d <= max_dist {
                out.extend_from_slice(&node.members);
            }
            let lo = d.saturating_sub(max_dist);
            let hi = d.saturating_add(max_dist);
            for &(cd, child) in &node.children {
                if cd >= lo && cd <= hi {
                    stack.push(child);
                }
            }
        }
    }
}

/// Groups visually near-duplicate images whose combined perceptual Hamming
/// distance (`max(H(dHash), H(pHash))`) is at most `max_distance`.
///
/// Only clusters with at least two items (one primary + one or more duplicates)
/// are returned. Within every group, the primary is chosen strictly by:
/// `is_intact` > pixel area (`width * height`) > `is_named` > largest `size`.
pub fn group_near_duplicates(items: &[PerceptualItem], max_distance: u32) -> Vec<PerceptualGroup> {
    let n = items.len();
    if n < 2 {
        return Vec::new();
    }

    let mut uf = UnionFind::new(n);

    if max_distance == 0 {
        let mut exact: HashMap<(u64, u64), usize> = HashMap::with_capacity(n);
        for (i, item) in items.iter().enumerate() {
            let key = (item.hash.dhash, item.hash.phash);
            if let Some(&first) = exact.get(&key) {
                uf.union(first, i);
            } else {
                exact.insert(key, i);
            }
        }
    } else if max_distance <= 3 {
        // Pigeonhole principle: 4 disjoint 16-bit bands guarantee at least one
        // exact 16-bit band match in `phash` when hamming <= 3.
        let mut bands: [HashMap<u16, Vec<usize>>; 4] = Default::default();
        for (i, item) in items.iter().enumerate() {
            let p = item.hash.phash;
            for (b, table) in bands.iter_mut().enumerate() {
                let key = ((p >> (b * 16)) & 0xFFFF) as u16;
                if let Some(bucket) = table.get(&key) {
                    for &j in bucket {
                        if items[j].hash.distance(item.hash) <= max_distance {
                            uf.union(j, i);
                        }
                    }
                }
                table.entry(key).or_default().push(i);
            }
        }
    } else if max_distance <= 7 {
        // Pigeonhole principle: 8 disjoint 8-bit bands guarantee at least one
        // exact 8-bit band match in `phash` when hamming <= 7.
        let mut bands: [Vec<Vec<usize>>; 8] = std::array::from_fn(|_| vec![Vec::new(); 256]);
        for (i, item) in items.iter().enumerate() {
            let p = item.hash.phash;
            for (b, table) in bands.iter_mut().enumerate() {
                let key = ((p >> (b * 8)) & 0xFF) as usize;
                let bucket = &mut table[key];
                for &j in bucket.iter() {
                    if items[j].hash.distance(item.hash) <= max_distance {
                        uf.union(j, i);
                    }
                }
                bucket.push(i);
            }
        }
    } else if max_distance == 8 {
        // Pigeonhole principle: 9 disjoint bands (eight 7-bit + one 8-bit = 64 bits)
        // guarantee at least one exact band match in `phash` when hamming <= 8.
        let mut bands7: [Vec<Vec<usize>>; 8] = std::array::from_fn(|_| vec![Vec::new(); 128]);
        let mut band8: Vec<Vec<usize>> = vec![Vec::new(); 256];
        for (i, item) in items.iter().enumerate() {
            let p = item.hash.phash;
            for (b, table) in bands7.iter_mut().enumerate() {
                let key = ((p >> (b * 7)) & 0x7F) as usize;
                let bucket = &mut table[key];
                for &j in bucket.iter() {
                    if items[j].hash.distance(item.hash) <= max_distance {
                        uf.union(j, i);
                    }
                }
                bucket.push(i);
            }
            let key8 = ((p >> 56) & 0xFF) as usize;
            let bucket8 = &mut band8[key8];
            for &j in bucket8.iter() {
                if items[j].hash.distance(item.hash) <= max_distance {
                    uf.union(j, i);
                }
            }
            bucket8.push(i);
        }
    } else {
        // General threshold (> 8): exact iterative BK-tree over the L∞ metric.
        let mut tree = BkTree::new();
        let mut matches = Vec::new();
        for (i, item) in items.iter().enumerate() {
            matches.clear();
            tree.query_into(item.hash, max_distance, &mut matches);
            for &j in &matches {
                uf.union(j, i);
            }
            tree.insert(item.hash, i);
        }
    }

    // Collect connected components.
    let mut components: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let root = uf.find(i);
        components.entry(root).or_default().push(i);
    }

    let mut groups = Vec::new();
    for mut idxs in components.into_values() {
        if idxs.len() < 2 {
            continue;
        }
        // Choose highest-priority primary: is_intact > pixel area > is_named > size > lowest id.
        idxs.sort_by(|&a, &b| priority_key(&items[b]).cmp(&priority_key(&items[a])));
        let primary = items[idxs[0]];
        let mut duplicate_ids = Vec::with_capacity(idxs.len() - 1);
        let mut max_dist = 0u32;
        for &di in &idxs[1..] {
            let dup = items[di];
            duplicate_ids.push(dup.id);
            let d = primary.hash.distance(dup.hash);
            if d > max_dist {
                max_dist = d;
            }
        }
        groups.push(PerceptualGroup {
            primary_id: primary.id,
            duplicate_ids,
            max_distance: max_dist,
        });
    }

    groups.sort_by_key(|g| g.primary_id);
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageFormat, Rgb, RgbImage};

    fn encode(img: &DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, format).unwrap();
        buf.into_inner()
    }

    /// Generates a rich synthetic landscape-like photo with smooth gradients,
    /// horizon, sun disc, and mountain silhouettes.
    fn photo_scene_a(w: u32, h: u32) -> DynamicImage {
        let img = RgbImage::from_fn(w, h, |x, y| {
            let fx = x as f64 / w as f64;
            let fy = y as f64 / h as f64;
            let mountain = 0.55 - 0.22 * (fx * 4.5).sin().abs() - 0.08 * (fx * 11.0).cos();
            let dx = fx - 0.75;
            let dy = fy - 0.22;
            let sun = (dx * dx + dy * dy).sqrt() < 0.11;
            if sun {
                Rgb([255, 240, 170])
            } else if fy < mountain {
                // Sky gradient
                let r = (30.0 + 170.0 * fy) as u8;
                let g = (80.0 + 130.0 * fy) as u8;
                let b = (210.0 - 50.0 * fy) as u8;
                Rgb([r, g, b])
            } else {
                // Foreground terrain
                let shade = ((fy - mountain) * 280.0).clamp(0.0, 180.0);
                let r = (25.0 + shade * 0.4 + 20.0 * (fx * 9.0).sin().abs()) as u8;
                let g = (55.0 + shade * 0.6) as u8;
                let b = (30.0 + shade * 0.2) as u8;
                Rgb([r, g, b])
            }
        });
        DynamicImage::ImageRgb8(img)
    }

    /// Generates a visually distinct geometric / striped architectural scene.
    fn photo_scene_b(w: u32, h: u32) -> DynamicImage {
        let img = RgbImage::from_fn(w, h, |x, y| {
            let fx = x as f64 / w as f64;
            let fy = y as f64 / h as f64;
            let checker = ((fx * 6.0).floor() as i32 + (fy * 5.0).floor() as i32) % 2 == 0;
            let diag = ((fx + fy) * 14.0).sin() > 0.0;
            match (checker, diag) {
                (true, true) => Rgb([235, 35, 45]),
                (true, false) => Rgb([20, 20, 30]),
                (false, true) => Rgb([245, 245, 250]),
                (false, false) => Rgb([30, 160, 220]),
            }
        });
        DynamicImage::ImageRgb8(img)
    }

    #[test]
    fn resized_thumbnail_and_jpeg_reencode_match_and_select_intact_highres_primary() {
        let orig = photo_scene_a(256, 256);
        let orig_png = encode(&orig, ImageFormat::Png);

        // Downsampled 64x64 thumbnail.
        let thumb = orig.resize_exact(64, 64, FilterType::Triangle);
        let thumb_png = encode(&thumb, ImageFormat::Png);

        // JPEG re-encoded copy (lossy compression).
        let reencoded_jpg = encode(&orig, ImageFormat::Jpeg);

        let h_orig = compute_perceptual_hash(&orig_png).unwrap();
        let h_thumb = compute_perceptual_hash(&thumb_png).unwrap();
        let h_jpg = compute_perceptual_hash(&reencoded_jpg).unwrap();

        assert_eq!((h_orig.width, h_orig.height), (256, 256));
        assert_eq!((h_thumb.width, h_thumb.height), (64, 64));
        assert_eq!((h_jpg.width, h_jpg.height), (256, 256));

        let d_thumb_dhash = hamming_distance(h_orig.dhash, h_thumb.dhash);
        let d_thumb_phash = hamming_distance(h_orig.phash, h_thumb.phash);
        let d_jpg_dhash = hamming_distance(h_orig.dhash, h_jpg.dhash);
        let d_jpg_phash = hamming_distance(h_orig.phash, h_jpg.phash);

        assert!(
            d_thumb_dhash <= 8 && d_thumb_phash <= 8,
            "thumbnail distances too large: dhash={d_thumb_dhash}, phash={d_thumb_phash}"
        );
        assert!(
            d_jpg_dhash <= 8 && d_jpg_phash <= 8,
            "jpeg re-encode distances too large: dhash={d_jpg_dhash}, phash={d_jpg_phash}"
        );

        let items = vec![
            PerceptualItem {
                id: 10,
                hash: h_thumb,
                size: thumb_png.len() as u64,
                is_named: true,
                is_intact: true,
            },
            PerceptualItem {
                id: 20,
                hash: h_jpg,
                size: reencoded_jpg.len() as u64,
                is_named: false,
                is_intact: false, // damaged copy should lose to intact original
            },
            PerceptualItem {
                id: 30,
                hash: h_orig,
                size: orig_png.len() as u64,
                is_named: false,
                is_intact: true, // highest-res intact original!
            },
        ];

        let groups = group_near_duplicates(&items, 8);
        assert_eq!(groups.len(), 1, "{groups:?}");
        assert_eq!(groups[0].primary_id, 30);
        assert_eq!(groups[0].duplicate_ids.len(), 2);
        assert!(groups[0].duplicate_ids.contains(&10));
        assert!(groups[0].duplicate_ids.contains(&20));
        assert!(groups[0].max_distance <= 8);
    }

    #[test]
    fn visually_distinct_images_never_merge() {
        let a = encode(&photo_scene_a(128, 128), ImageFormat::Png);
        let b = encode(&photo_scene_b(128, 128), ImageFormat::Png);

        let ha = compute_perceptual_hash(&a).unwrap();
        let hb = compute_perceptual_hash(&b).unwrap();

        let d_dhash = hamming_distance(ha.dhash, hb.dhash);
        let d_phash = hamming_distance(ha.phash, hb.phash);
        assert!(
            d_dhash > 12 && d_phash > 12,
            "distinct images unexpectedly close: dhash={d_dhash}, phash={d_phash}"
        );

        let items = vec![
            PerceptualItem {
                id: 1,
                hash: ha,
                size: a.len() as u64,
                is_named: true,
                is_intact: true,
            },
            PerceptualItem {
                id: 2,
                hash: hb,
                size: b.len() as u64,
                is_named: true,
                is_intact: true,
            },
        ];
        assert!(group_near_duplicates(&items, 8).is_empty());
    }

    #[test]
    fn primary_priority_order_and_large_scale_clustering() {
        let base_hash = PerceptualHash {
            dhash: 0x1234_5678_9ABC_DEF0,
            phash: 0x0FED_CBA9_8765_4321,
            width: 1000,
            height: 1000,
        };
        // Verify tie-breaking order: is_intact > pixel area > is_named > size.
        let items = vec![
            PerceptualItem {
                id: 1,
                hash: PerceptualHash {
                    width: 4000,
                    height: 3000,
                    ..base_hash
                },
                size: 5_000_000,
                is_named: true,
                is_intact: false, // NOT intact -> loses to smaller intact image
            },
            PerceptualItem {
                id: 2,
                hash: base_hash,
                size: 500_000,
                is_named: false,
                is_intact: true,
            },
            PerceptualItem {
                id: 3,
                hash: PerceptualHash {
                    phash: base_hash.phash ^ 0b1010, // distance 2
                    ..base_hash
                },
                size: 400_000,
                is_named: true, // named beats unnamed at equal intact+area
                is_intact: true,
            },
        ];
        let groups = group_near_duplicates(&items, 4);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].primary_id, 3);
        assert_eq!(groups[0].duplicate_ids, vec![2, 1]);

        // Verify BK-tree path (max_distance > 8) and 2,000-item performance.
        let mut rng = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut next = || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let mut bulk = Vec::with_capacity(2005);
        for id in 0..2000u64 {
            bulk.push(PerceptualItem {
                id,
                hash: PerceptualHash {
                    dhash: next(),
                    phash: next(),
                    width: 640,
                    height: 480,
                },
                size: 10_000,
                is_named: false,
                is_intact: true,
            });
        }
        // Inject one deliberate near-duplicate of item 42 at distance 6.
        let dup_hash = PerceptualHash {
            dhash: bulk[42].hash.dhash ^ 0b11_1111,
            phash: bulk[42].hash.phash ^ 0b1010_1010_1010,
            width: 1920,
            height: 1080,
        };
        bulk.push(PerceptualItem {
            id: 9999,
            hash: dup_hash,
            size: 500_000,
            is_named: true,
            is_intact: true,
        });

        let fast_groups = group_near_duplicates(&bulk, 8);
        assert_eq!(fast_groups.len(), 1);
        assert_eq!(fast_groups[0].primary_id, 9999);
        assert_eq!(fast_groups[0].duplicate_ids, vec![42]);

        // Also exercise BK-tree (> 8) path cleanly.
        let bk_groups = group_near_duplicates(&bulk[..50], 10);
        assert!(bk_groups.is_empty());
    }

    #[test]
    fn invalid_and_empty_inputs_return_none() {
        assert!(compute_perceptual_hash(&[]).is_none());
        assert!(compute_perceptual_hash(b"not an image at all").is_none());
    }
}
