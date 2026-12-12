//! Raw text and hex search over a disk, image or buffer.
//!
//! [`search_raw`] streams the source in large chunks, reading a small overlap
//! past each chunk so matches that straddle a chunk edge are never missed,
//! and reports every hit with its absolute offset and surrounding context.
//! Candidate positions are located with `memchr`/`memmem`, so the search runs
//! at close to sequential read speed.
//!
//! ```
//! use bib_carver::search::{SearchOptions, SearchQuery, search_raw};
//!
//! let disk = b"....Hello, World....hello again".to_vec();
//! let query = SearchQuery::Utf8 { text: "hello".into(), case_insensitive: true };
//! let mut hits = Vec::new();
//! let summary = search_raw(&disk, &query, &SearchOptions::default(), |h| hits.push(h)).unwrap();
//! assert_eq!(summary.hits, 2);
//! assert_eq!(hits[0].offset, 4);
//! assert_eq!(hits[1].offset, 20);
//! ```

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::reader::{ReadAt, read_full_at};
use crate::util::read_upto_vec;

/// What to search for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchQuery {
    /// UTF-8 text.
    Utf8 {
        /// The text to find.
        text: String,
        /// Match regardless of letter case.
        case_insensitive: bool,
    },
    /// UTF-16 little-endian text (Windows, NTFS, many app databases).
    Utf16Le {
        /// The text to find.
        text: String,
        /// Match regardless of letter case.
        case_insensitive: bool,
    },
    /// UTF-16 big-endian text.
    Utf16Be {
        /// The text to find.
        text: String,
        /// Match regardless of letter case.
        case_insensitive: bool,
    },
    /// An exact byte sequence.
    HexBytes(Vec<u8>),
}

impl SearchQuery {
    /// Parses a hex byte string such as `"DE AD be ef"`, `"0xDEADBEEF"` or
    /// `"de:ad:be:ef"` into a [`SearchQuery::HexBytes`] query.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for an empty pattern, an odd
    /// number of digits or a non-hex character.
    pub fn parse_hex(s: &str) -> io::Result<SearchQuery> {
        parse_hex_bytes(s).map(SearchQuery::HexBytes)
    }
}

/// Parses a hex string into bytes, ignoring whitespace, `:`/`-`/`,`
/// separators and `0x` prefixes.
pub(crate) fn parse_hex_bytes(s: &str) -> io::Result<Vec<u8>> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let mut digits = Vec::new();
    for token in s.split(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | ',' | '_')) {
        let t = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        for c in t.chars() {
            let d = c
                .to_digit(16)
                .ok_or_else(|| invalid("hex pattern contains a non-hex character"))?;
            digits.push(d as u8);
        }
    }
    if digits.is_empty() {
        return Err(invalid("hex pattern is empty"));
    }
    if digits.len() % 2 != 0 {
        return Err(invalid("hex pattern has an odd number of digits"));
    }
    Ok(digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Search tuning.
#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// First byte of the search range.
    pub start_offset: u64,
    /// One past the last byte of the search range, or `None` for the end of
    /// the source. Matches must lie entirely inside the range.
    pub end_offset: Option<u64>,
    /// Bytes read per sequential chunk (default 4 MiB).
    pub chunk_size: usize,
    /// Bytes of context returned on each side of a hit (default 32).
    pub context_bytes: usize,
    /// Stop after this many hits (default 10 000).
    pub max_hits: u64,
    /// Report overlapping matches (`"aa"` in `"aaa"` twice). Off by default.
    pub allow_overlapping: bool,
    /// Cooperative cancellation flag, checked per chunk and per hit.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            start_offset: 0,
            end_offset: None,
            chunk_size: 4 << 20,
            context_bytes: 32,
            max_hits: 10_000,
            allow_overlapping: false,
            stop_flag: None,
        }
    }
}

/// One match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    /// Absolute offset of the first matched byte.
    pub offset: u64,
    /// Length of the match in bytes.
    pub length: usize,
    /// Absolute offset of `context[0]`.
    pub context_offset: u64,
    /// The match plus up to [`SearchOptions::context_bytes`] on each side.
    pub context: Vec<u8>,
}

impl SearchHit {
    /// The matched bytes, taken from the context.
    pub fn matched(&self) -> &[u8] {
        let s = (self.offset - self.context_offset) as usize;
        let e = (s + self.length).min(self.context.len());
        self.context.get(s..e).unwrap_or(&[])
    }
}

/// Totals for a finished search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchSummary {
    /// Hits delivered to the callback.
    pub hits: u64,
    /// Bytes of the range scanned.
    pub bytes_scanned: u64,
    /// The stop flag ended the search early.
    pub cancelled: bool,
    /// [`SearchOptions::max_hits`] ended the search early.
    pub hit_limit_reached: bool,
    /// Bytes that could not be read and were skipped (treated as zeros).
    pub unreadable_bytes: u64,
}

/// Searches `reader` for `query`, delivering each hit to `on_hit` in offset
/// order.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] for an empty query. Read errors
/// do not fail the search: unreadable regions are skipped and counted in
/// [`SearchSummary::unreadable_bytes`].
pub fn search_raw(
    reader: &dyn ReadAt,
    query: &SearchQuery,
    opts: &SearchOptions,
    mut on_hit: impl FnMut(SearchHit),
) -> io::Result<SearchSummary> {
    let matcher = Matcher::compile(query)?;
    let plen = matcher.len();
    let dev_len = reader.len();
    let start = opts.start_offset.min(dev_len);
    let end = opts.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
    let chunk = opts.chunk_size.clamp(4096, 1 << 30).max(plen * 2);
    // Context is sliced from the resident chunk: the read covers this much
    // past the chunk, and the tail of the previous chunk is kept.
    let ctx_keep = opts.context_bytes.min(MAX_RESIDENT_CONTEXT);
    let mut buf = vec![0u8; chunk + plen + ctx_keep];
    let mut prev_tail: Vec<u8> = Vec::with_capacity(ctx_keep);
    let mut summary = SearchSummary::default();
    let stopped = || {
        opts.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    };
    let mut pos = start;
    // Earliest offset at which the next (non-overlapping) hit may start.
    let mut next_allowed = start;
    if opts.max_hits == 0 {
        summary.hit_limit_reached = true;
        return Ok(summary);
    }
    while pos < end {
        if stopped() {
            summary.cancelled = true;
            break;
        }
        let chunk_end = pos.saturating_add(chunk as u64).min(end);
        let want = (chunk_end - pos + (plen - 1 + ctx_keep) as u64).min(end - pos) as usize;
        let (filled, bad) = read_tolerant(reader, pos, &mut buf[..want], chunk_end - pos);
        summary.unreadable_bytes += bad;
        let data = &buf[..filled];
        let mut from = 0usize;
        while let Some(rel) = matcher.find(data, from) {
            let off = pos + rel as u64;
            if off >= chunk_end {
                break;
            }
            from = rel + 1;
            if off < next_allowed {
                continue;
            }
            next_allowed = if opts.allow_overlapping {
                off + 1
            } else {
                off + plen as u64
            };
            let ctx_start = off.saturating_sub(opts.context_bytes as u64).max(start);
            let ctx_end = (off + plen as u64)
                .saturating_add(opts.context_bytes as u64)
                .min(end);
            let data_end = pos + data.len() as u64;
            let tail_start = pos - prev_tail.len() as u64;
            let context = if ctx_start >= tail_start && ctx_end <= data_end {
                let mut c = Vec::with_capacity((ctx_end - ctx_start) as usize);
                if ctx_start < pos {
                    c.extend_from_slice(&prev_tail[(ctx_start - tail_start) as usize..]);
                }
                let from = ctx_start.max(pos) - pos;
                c.extend_from_slice(&data[from as usize..(ctx_end - pos) as usize]);
                c
            } else {
                read_upto_vec(reader, ctx_start, (ctx_end - ctx_start) as usize)
            };
            on_hit(SearchHit {
                offset: off,
                length: plen,
                context_offset: ctx_start,
                context,
            });
            summary.hits += 1;
            if summary.hits >= opts.max_hits {
                summary.hit_limit_reached = true;
                summary.bytes_scanned = (off + plen as u64).min(end) - start;
                return Ok(summary);
            }
            if stopped() {
                summary.cancelled = true;
                summary.bytes_scanned = off - start;
                return Ok(summary);
            }
        }
        let main = ((chunk_end - pos) as usize).min(data.len());
        prev_tail.clear();
        prev_tail.extend_from_slice(&data[main.saturating_sub(ctx_keep)..main]);
        pos = chunk_end;
        summary.bytes_scanned = pos - start;
    }
    Ok(summary)
}

/// Most context bytes per side served from the resident chunk (larger
/// requests read the context from the source).
const MAX_RESIDENT_CONTEXT: usize = 64 << 10;
/// Unreadable 4 KiB pieces in a row after which the rest of a failing span is
/// zero-filled without further reads.
const MAX_CONSECUTIVE_BAD: usize = 32;

/// Progress of [`read_tolerant`].
struct Tolerant {
    filled: usize,
    bad: u64,
    consecutive_bad: usize,
    eof: bool,
}

/// Reads a chunk, zero-filling unreadable 4 KiB pieces. Returns the bytes
/// filled and the unreadable count within the first `main_len` bytes.
///
/// A failed read is split in halves recursively, so one bad sector costs
/// about `2 * log2(len / 4 KiB)` reads instead of one read per 4 KiB piece.
fn read_tolerant(reader: &dyn ReadAt, offset: u64, buf: &mut [u8], main_len: u64) -> (usize, u64) {
    if let Ok(n) = read_full_at(reader, offset, buf) {
        return (n, 0);
    }
    let mut st = Tolerant {
        filled: 0,
        bad: 0,
        consecutive_bad: 0,
        eof: false,
    };
    subdivide(reader, offset, 0, buf, main_len, true, &mut st);
    (st.filled, st.bad)
}

fn subdivide(
    reader: &dyn ReadAt,
    base: u64,
    rel: usize,
    dst: &mut [u8],
    main_len: u64,
    already_failed: bool,
    st: &mut Tolerant,
) {
    const PIECE: usize = 4096;
    if dst.is_empty() || st.eof {
        return;
    }
    let give_up = |dst: &mut [u8], st: &mut Tolerant| {
        dst.fill(0);
        st.bad += (dst.len() as u64).min(main_len.saturating_sub(rel as u64));
        st.filled = st.filled.max(rel + dst.len());
    };
    if st.consecutive_bad >= MAX_CONSECUTIVE_BAD {
        give_up(dst, st);
        return;
    }
    if !already_failed && let Ok(got) = read_full_at(reader, base + rel as u64, dst) {
        st.consecutive_bad = 0;
        st.filled = st.filled.max(rel + got);
        st.eof = got < dst.len();
        return;
    }
    if dst.len() <= PIECE {
        give_up(dst, st);
        st.consecutive_bad += 1;
        return;
    }
    let split = ((dst.len() / 2) / PIECE).max(1) * PIECE;
    let (left, right) = dst.split_at_mut(split.min(dst.len() - 1));
    let right_rel = rel + left.len();
    subdivide(reader, base, rel, left, main_len, false, st);
    subdivide(reader, base, right_rel, right, main_len, false, st);
}

/// A compiled pattern: one set of acceptable bytes per position, with an
/// optional exact fast path and a verification step for case-insensitive
/// non-ASCII text (where per-byte classes may over-match).
struct Matcher {
    classes: Vec<Vec<u8>>,
    exact: Option<memmem::Finder<'static>>,
    anchor: usize,
    verify: Option<Verify>,
}

struct Verify {
    folded: String,
    encoding: Encoding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl Encoding {
    fn encode(self, c: char, out: &mut Vec<u8>) {
        match self {
            Encoding::Utf8 => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
            Encoding::Utf16Le | Encoding::Utf16Be => {
                let mut u = [0u16; 2];
                for unit in c.encode_utf16(&mut u).iter() {
                    if self == Encoding::Utf16Le {
                        out.extend_from_slice(&unit.to_le_bytes());
                    } else {
                        out.extend_from_slice(&unit.to_be_bytes());
                    }
                }
            }
        }
    }

    fn decode(self, b: &[u8]) -> Option<String> {
        match self {
            Encoding::Utf8 => std::str::from_utf8(b).ok().map(str::to_owned),
            Encoding::Utf16Le | Encoding::Utf16Be => {
                if !b.len().is_multiple_of(2) {
                    return None;
                }
                let units = b.chunks(2).map(|p| {
                    if self == Encoding::Utf16Le {
                        u16::from_le_bytes([p[0], p[1]])
                    } else {
                        u16::from_be_bytes([p[0], p[1]])
                    }
                });
                char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .ok()
            }
        }
    }
}

fn fold(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// Case variants of `c` whose encoding has the same length as `c`'s.
fn case_variants(c: char) -> Vec<char> {
    let mut v = vec![c];
    let mut push_single = |it: &mut dyn Iterator<Item = char>| {
        let all: Vec<char> = it.collect();
        if let [one] = all[..]
            && one.len_utf8() == c.len_utf8()
            && one.len_utf16() == c.len_utf16()
            && !v.contains(&one)
        {
            v.push(one);
        }
    };
    push_single(&mut c.to_lowercase());
    push_single(&mut c.to_uppercase());
    let lower: Vec<char> = c.to_lowercase().collect();
    if let [l] = lower[..] {
        push_single(&mut l.to_uppercase());
    }
    v
}

impl Matcher {
    fn compile(query: &SearchQuery) -> io::Result<Matcher> {
        let empty = || io::Error::new(io::ErrorKind::InvalidInput, "search pattern is empty");
        let (text, ci, enc) = match query {
            SearchQuery::HexBytes(bytes) => {
                if bytes.is_empty() {
                    return Err(empty());
                }
                return Ok(Matcher::exact(bytes.clone()));
            }
            SearchQuery::Utf8 {
                text,
                case_insensitive,
            } => (text, *case_insensitive, Encoding::Utf8),
            SearchQuery::Utf16Le {
                text,
                case_insensitive,
            } => (text, *case_insensitive, Encoding::Utf16Le),
            SearchQuery::Utf16Be {
                text,
                case_insensitive,
            } => (text, *case_insensitive, Encoding::Utf16Be),
        };
        if text.is_empty() {
            return Err(empty());
        }
        if !ci {
            let mut bytes = Vec::new();
            for c in text.chars() {
                enc.encode(c, &mut bytes);
            }
            return Ok(Matcher::exact(bytes));
        }
        let mut classes: Vec<Vec<u8>> = Vec::new();
        for c in text.chars() {
            let variants = case_variants(c);
            let mut encoded: Vec<Vec<u8>> = Vec::new();
            for v in &variants {
                let mut b = Vec::new();
                enc.encode(*v, &mut b);
                encoded.push(b);
            }
            let n = encoded[0].len();
            for i in 0..n {
                let mut class: Vec<u8> = encoded.iter().filter_map(|e| e.get(i).copied()).collect();
                class.sort_unstable();
                class.dedup();
                classes.push(class);
            }
        }
        let verify = (!text.is_ascii()).then(|| Verify {
            folded: fold(text),
            encoding: enc,
        });
        if classes.iter().all(|c| c.len() == 1) && verify.is_none() {
            return Ok(Matcher::exact(classes.iter().map(|c| c[0]).collect()));
        }
        let anchor = classes
            .iter()
            .enumerate()
            .min_by_key(|(i, c)| (c.len(), *i))
            .map_or(0, |(i, _)| i);
        Ok(Matcher {
            classes,
            exact: None,
            anchor,
            verify,
        })
    }

    fn exact(bytes: Vec<u8>) -> Matcher {
        let classes = bytes.iter().map(|b| vec![*b]).collect();
        Matcher {
            classes,
            exact: Some(memmem::Finder::new(&bytes).into_owned()),
            anchor: 0,
            verify: None,
        }
    }

    fn len(&self) -> usize {
        self.classes.len()
    }

    fn matches_at(&self, data: &[u8], at: usize) -> bool {
        let Some(window) = data.get(at..at + self.classes.len()) else {
            return false;
        };
        if !window
            .iter()
            .zip(&self.classes)
            .all(|(b, class)| class.contains(b))
        {
            return false;
        }
        match &self.verify {
            None => true,
            Some(v) => v
                .encoding
                .decode(window)
                .is_some_and(|s| fold(&s) == v.folded),
        }
    }

    /// First match starting at or after `from`.
    fn find(&self, data: &[u8], from: usize) -> Option<usize> {
        if from >= data.len() {
            return None;
        }
        if let Some(f) = &self.exact {
            return f.find(&data[from..]).map(|i| from + i);
        }
        let a = self.anchor;
        let class = &self.classes[a];
        let mut search = from + a;
        while search < data.len() {
            let hay = &data[search..];
            let rel = match class[..] {
                [x] => memchr::memchr(x, hay),
                [x, y] => memchr::memchr2(x, y, hay),
                [x, y, z] => memchr::memchr3(x, y, z, hay),
                _ => hay.iter().position(|b| class.contains(b)),
            }?;
            let at = search + rel - a;
            if self.matches_at(data, at) {
                return Some(at);
            }
            search += rel + 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(data: &[u8], q: SearchQuery, opts: &SearchOptions) -> (Vec<SearchHit>, SearchSummary) {
        let mut hits = Vec::new();
        let s = search_raw(&data, &q, opts, |h| hits.push(h)).unwrap();
        (hits, s)
    }

    fn utf8(t: &str, ci: bool) -> SearchQuery {
        SearchQuery::Utf8 {
            text: t.into(),
            case_insensitive: ci,
        }
    }

    #[test]
    fn utf8_exact_and_case_insensitive() {
        let data = b"xxNeedle yy needle zz NEEDLE".to_vec();
        let (hits, _) = run(&data, utf8("needle", false), &SearchOptions::default());
        assert_eq!(hits.iter().map(|h| h.offset).collect::<Vec<_>>(), vec![12]);
        let (hits, s) = run(&data, utf8("needle", true), &SearchOptions::default());
        assert_eq!(
            hits.iter().map(|h| h.offset).collect::<Vec<_>>(),
            vec![2, 12, 22]
        );
        assert_eq!(s.hits, 3);
        assert_eq!(hits[0].matched(), b"Needle");
        assert_eq!(hits[0].context_offset, 0);
    }

    #[test]
    fn non_ascii_case_insensitive() {
        let data = "--ÉCOLE--école--Ecole".as_bytes().to_vec();
        let (hits, _) = run(&data, utf8("École", true), &SearchOptions::default());
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].matched(), "ÉCOLE".as_bytes());
        assert_eq!(hits[1].matched(), "école".as_bytes());
    }

    #[test]
    fn utf16_both_endians() {
        let text = "Report.docx";
        let mut le: Vec<u8> = vec![0xAA; 7];
        for u in "report.DOCX".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        let mut be: Vec<u8> = vec![0x55; 3];
        for u in text.encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        let q = SearchQuery::Utf16Le {
            text: text.into(),
            case_insensitive: true,
        };
        let (hits, _) = run(&le, q, &SearchOptions::default());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 7);
        assert_eq!(hits[0].length, 22);
        let q = SearchQuery::Utf16Be {
            text: text.into(),
            case_insensitive: false,
        };
        let (hits, _) = run(&be, q, &SearchOptions::default());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 3);
    }

    #[test]
    fn hex_and_parse() {
        let q = SearchQuery::parse_hex("0xDE ad:BE-ef").unwrap();
        assert_eq!(q, SearchQuery::HexBytes(vec![0xde, 0xad, 0xbe, 0xef]));
        assert!(SearchQuery::parse_hex("abc").is_err());
        assert!(SearchQuery::parse_hex("zz").is_err());
        assert!(SearchQuery::parse_hex("  ").is_err());
        let mut data = vec![0u8; 100];
        data[40..44].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let (hits, _) = run(&data, q, &SearchOptions::default());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 40);
        assert!(
            search_raw(
                &data,
                &SearchQuery::HexBytes(vec![]),
                &SearchOptions::default(),
                |_| {}
            )
            .is_err()
        );
    }

    #[test]
    fn matches_straddling_chunk_edges_are_found() {
        let chunk = 4096;
        let mut data = vec![b'.'; chunk * 4];
        // Straddle every chunk boundary, for both exact and class matchers.
        let needle = b"BoundaryToken";
        for k in 1..4 {
            let at = k * chunk - 5;
            data[at..at + needle.len()].copy_from_slice(needle);
        }
        let opts = SearchOptions {
            chunk_size: chunk,
            ..SearchOptions::default()
        };
        for ci in [false, true] {
            let (hits, s) = run(&data, utf8("BoundaryToken", ci), &opts);
            assert_eq!(
                hits.iter().map(|h| h.offset as usize).collect::<Vec<_>>(),
                vec![chunk - 5, 2 * chunk - 5, 3 * chunk - 5],
                "case_insensitive={ci}"
            );
            assert_eq!(s.bytes_scanned, data.len() as u64);
        }
    }

    #[test]
    fn range_limits_overlap_and_caps() {
        let data = b"aaaaaaaa".to_vec();
        let (hits, _) = run(&data, utf8("aa", false), &SearchOptions::default());
        assert_eq!(hits.len(), 4);
        let opts = SearchOptions {
            allow_overlapping: true,
            ..SearchOptions::default()
        };
        let (hits, _) = run(&data, utf8("aa", false), &opts);
        assert_eq!(hits.len(), 7);
        let opts = SearchOptions {
            start_offset: 3,
            end_offset: Some(7),
            ..SearchOptions::default()
        };
        let (hits, _) = run(&data, utf8("aa", false), &opts);
        assert_eq!(
            hits.iter().map(|h| h.offset).collect::<Vec<_>>(),
            vec![3, 5]
        );
        let opts = SearchOptions {
            max_hits: 2,
            ..SearchOptions::default()
        };
        let (hits, s) = run(&data, utf8("aa", false), &opts);
        assert_eq!(hits.len(), 2);
        assert!(s.hit_limit_reached);
    }

    #[test]
    fn cancellation_stops_the_search() {
        let mut data = vec![0u8; 1 << 20];
        for i in (0..data.len()).step_by(1000) {
            data[i] = b'Z';
        }
        let flag = Arc::new(AtomicBool::new(false));
        let opts = SearchOptions {
            chunk_size: 4096,
            stop_flag: Some(Arc::clone(&flag)),
            ..SearchOptions::default()
        };
        let mut n = 0;
        let s = search_raw(&data, &SearchQuery::HexBytes(vec![b'Z']), &opts, |_| {
            n += 1;
            if n == 5 {
                flag.store(true, Ordering::Relaxed);
            }
        })
        .unwrap();
        assert!(s.cancelled);
        assert_eq!(s.hits, 5);
        assert!(s.bytes_scanned < data.len() as u64);

        flag.store(true, Ordering::Relaxed);
        let s = search_raw(&data, &SearchQuery::HexBytes(vec![b'Z']), &opts, |_| {}).unwrap();
        assert!(s.cancelled);
        assert_eq!(s.hits, 0);
    }

    #[test]
    fn unreadable_regions_are_skipped() {
        struct Flaky(Vec<u8>);
        impl ReadAt for Flaky {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                let end = offset + buf.len() as u64;
                if offset < 8192 && end > 4096 {
                    return Err(io::Error::other("bad sector"));
                }
                self.0.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.0.len() as u64
            }
        }
        let mut data = vec![0u8; 16384];
        data[100..103].copy_from_slice(b"abc");
        data[5000..5003].copy_from_slice(b"abc");
        data[10000..10003].copy_from_slice(b"abc");
        let flaky = Flaky(data);
        let mut hits = Vec::new();
        let s = search_raw(
            &flaky,
            &utf8("abc", false),
            &SearchOptions::default(),
            |h| hits.push(h.offset),
        )
        .unwrap();
        assert_eq!(hits, vec![100, 10000]);
        assert_eq!(s.unreadable_bytes, 4096);
    }

    /// Counts reads and fails those touching `bad`.
    struct Counting {
        data: Vec<u8>,
        bad: Option<std::ops::Range<u64>>,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl ReadAt for Counting {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let end = offset + buf.len() as u64;
            if let Some(b) = &self.bad
                && offset < b.end
                && end > b.start
            {
                return Err(io::Error::other("bad sector"));
            }
            self.data.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn context_comes_from_the_resident_chunk() {
        let chunk = 4096;
        let mut data: Vec<u8> = (0..chunk * 6).map(|i| b'a' + (i % 26) as u8).collect();
        // Hits near both edges of chunks, so their context spans chunks.
        let needle = b"NEEDLE";
        let spots = [
            3usize,
            chunk - 2,
            chunk + 10,
            2 * chunk - 30,
            3 * chunk,
            6 * chunk - 6,
        ];
        for &at in &spots {
            data[at..at + needle.len()].copy_from_slice(needle);
        }
        let dev = Counting {
            data: data.clone(),
            bad: None,
            reads: Default::default(),
        };
        for context_bytes in [0usize, 16, 40, 5000, 200_000] {
            dev.reads.store(0, Ordering::Relaxed);
            let opts = SearchOptions {
                chunk_size: chunk,
                context_bytes,
                ..SearchOptions::default()
            };
            let mut hits = Vec::new();
            search_raw(&dev, &SearchQuery::HexBytes(needle.to_vec()), &opts, |h| {
                hits.push(h)
            })
            .unwrap();
            assert_eq!(hits.len(), spots.len());
            for h in &hits {
                let s = h.offset.saturating_sub(context_bytes as u64) as usize;
                let e = (h.offset as usize + needle.len() + context_bytes).min(data.len());
                assert_eq!(h.context_offset, s as u64);
                assert_eq!(
                    h.context,
                    &data[s..e],
                    "context {context_bytes} at {}",
                    h.offset
                );
                assert_eq!(h.matched(), needle);
            }
            let reads = dev.reads.load(Ordering::Relaxed);
            if context_bytes <= chunk {
                // One read per chunk: no per-hit reads (a context wider than a
                // whole chunk is read from the source).
                assert_eq!(reads, 6, "context {context_bytes}");
            }
        }
    }

    #[test]
    fn one_bad_sector_costs_few_reads() {
        let len = 4 << 20;
        let mut data = vec![0u8; len];
        data[100..103].copy_from_slice(b"abc");
        data[len - 50..len - 47].copy_from_slice(b"abc");
        let dev = Counting {
            data,
            bad: Some(1_000_000..1_000_512),
            reads: Default::default(),
        };
        let opts = SearchOptions {
            chunk_size: len,
            ..SearchOptions::default()
        };
        let mut hits = Vec::new();
        let s = search_raw(&dev, &utf8("abc", false), &opts, |h| hits.push(h.offset)).unwrap();
        assert_eq!(hits, vec![100, len as u64 - 50]);
        assert_eq!(s.unreadable_bytes, 4096);
        // Binary subdivision instead of 1024 piecewise 4 KiB reads.
        let reads = dev.reads.load(Ordering::Relaxed);
        assert!(reads < 50, "{reads} reads");
    }
}
