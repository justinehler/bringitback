//! Extent deduplication against files already recovered from APFS metadata.

/// A byte range `[offset, offset + len)` on the source device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtentRange {
    /// First byte.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

impl ExtentRange {
    /// Creates a range.
    pub const fn new(offset: u64, len: u64) -> Self {
        ExtentRange { offset, len }
    }

    /// One past the last byte (saturating).
    pub const fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }
}

/// A sorted, coalesced set of known extents supporting fast overlap queries.
///
/// Overlapping and adjacent ranges are merged on construction, so queries are
/// a binary search plus a walk over the ranges that actually intersect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtentIndex {
    /// Disjoint, non-adjacent ranges sorted by offset, stored as `(start, end)`.
    ranges: Vec<(u64, u64)>,
}

impl ExtentIndex {
    /// Builds an index from arbitrary (unsorted, overlapping) ranges. Empty
    /// ranges are ignored.
    pub fn new<I: IntoIterator<Item = ExtentRange>>(ranges: I) -> Self {
        let mut index = ExtentIndex::default();
        index.extend(ranges);
        index
    }

    /// Adds ranges and re-coalesces the index.
    pub fn extend<I: IntoIterator<Item = ExtentRange>>(&mut self, ranges: I) {
        self.ranges.extend(
            ranges
                .into_iter()
                .filter(|r| r.len > 0)
                .map(|r| (r.offset, r.end())),
        );
        self.ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.ranges.len());
        for &(s, e) in &self.ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.ranges = merged;
    }

    /// Number of disjoint ranges after coalescing.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Whether the index has no ranges.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Total bytes covered.
    pub fn covered_bytes(&self) -> u64 {
        self.ranges.iter().map(|(s, e)| e - s).sum()
    }

    /// The coalesced ranges, sorted by offset.
    pub fn ranges(&self) -> impl Iterator<Item = ExtentRange> + '_ {
        self.ranges.iter().map(|&(s, e)| ExtentRange::new(s, e - s))
    }

    /// Whether `offset` lies inside a known extent.
    pub fn contains(&self, offset: u64) -> bool {
        let i = self.ranges.partition_point(|&(_, e)| e <= offset);
        self.ranges.get(i).is_some_and(|&(s, _)| s <= offset)
    }

    /// Returns the coalesced `(start, end)` extent covering `offset`, if any.
    pub fn containing_range(&self, offset: u64) -> Option<(u64, u64)> {
        let i = self.ranges.partition_point(|&(_, e)| e <= offset);
        self.ranges.get(i).copied().filter(|&(s, _)| s <= offset)
    }

    /// Returns the first coalesced `(start, end)` extent with `end > offset`, if any.
    pub fn next_range_from(&self, offset: u64) -> Option<(u64, u64)> {
        let i = self.ranges.partition_point(|&(_, e)| e <= offset);
        self.ranges.get(i).copied()
    }

    /// Returns the first coalesced `(start, end)` extent starting before `limit` with
    /// `end > offset` and length `end - start >= min_len`, if any.
    pub fn next_range_of_min_len_before(
        &self,
        offset: u64,
        limit: u64,
        min_len: u64,
    ) -> Option<(u64, u64)> {
        let first = self.ranges.partition_point(|&(_, e)| e <= offset);
        for &(s, e) in self.ranges.get(first..)? {
            if s >= limit {
                break;
            }
            if e.saturating_sub(s) >= min_len {
                return Some((s, e));
            }
        }
        None
    }

    /// Number of bytes of `[offset, offset + len)` covered by known extents.
    pub fn overlap_bytes(&self, offset: u64, len: u64) -> u64 {
        let end = offset.saturating_add(len);
        let first = self.ranges.partition_point(|&(_, e)| e <= offset);
        self.ranges[first..]
            .iter()
            .take_while(|&&(s, _)| s < end)
            .map(|&(s, e)| e.min(end) - s.max(offset))
            .sum()
    }

    /// Whether `[offset, offset + len)` intersects any known extent.
    pub fn overlaps(&self, offset: u64, len: u64) -> bool {
        let end = offset.saturating_add(len);
        let first = self.ranges.partition_point(|&(_, e)| e <= offset);
        self.ranges.get(first).is_some_and(|&(s, _)| s < end)
    }

    /// Fraction (0.0 to 1.0) of `[offset, offset + len)` covered.
    pub fn overlap_fraction(&self, offset: u64, len: u64) -> f64 {
        if len == 0 {
            0.0
        } else {
            self.overlap_bytes(offset, len) as f64 / len as f64
        }
    }
}

impl FromIterator<ExtentRange> for ExtentIndex {
    fn from_iter<I: IntoIterator<Item = ExtentRange>>(iter: I) -> Self {
        ExtentIndex::new(iter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_and_queries() {
        let idx = ExtentIndex::new([
            ExtentRange::new(100, 50),
            ExtentRange::new(0, 10),
            ExtentRange::new(140, 20), // overlaps the first
            ExtentRange::new(160, 5),  // adjacent
            ExtentRange::new(500, 0),  // empty
            ExtentRange::new(1000, 100),
        ]);
        let r: Vec<_> = idx.ranges().collect();
        assert_eq!(
            r,
            vec![
                ExtentRange::new(0, 10),
                ExtentRange::new(100, 65),
                ExtentRange::new(1000, 100)
            ]
        );
        assert_eq!(idx.covered_bytes(), 175);
        assert!(idx.contains(0) && idx.contains(164) && !idx.contains(165) && !idx.contains(10));
        assert_eq!(idx.overlap_bytes(5, 995), 5 + 65);
        assert_eq!(idx.overlap_bytes(5, 996), 5 + 65 + 1);
        assert_eq!(idx.overlap_bytes(10, 90), 0);
        assert!(!idx.overlaps(10, 90));
        assert!(idx.overlaps(10, 91));
        assert_eq!(idx.overlap_bytes(1050, 10), 10);
        assert!((idx.overlap_fraction(90, 20) - 0.5).abs() < 1e-12);
        assert_eq!(idx.overlap_bytes(u64::MAX - 5, 100), 0);
    }

    #[test]
    fn matches_brute_force() {
        let mut state = 42u64;
        let mut rnd = |m: u64| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) % m
        };
        let ranges: Vec<_> = (0..40)
            .map(|_| ExtentRange::new(rnd(2000), rnd(60)))
            .collect();
        let idx: ExtentIndex = ranges.iter().copied().collect();
        let covered = |b: u64| ranges.iter().any(|r| r.offset <= b && b < r.end());
        for _ in 0..500 {
            let (o, l) = (rnd(2100), rnd(200));
            let brute = (o..o + l).filter(|&b| covered(b)).count() as u64;
            assert_eq!(idx.overlap_bytes(o, l), brute);
            assert_eq!(idx.overlaps(o, l), brute > 0);
        }
    }
}
