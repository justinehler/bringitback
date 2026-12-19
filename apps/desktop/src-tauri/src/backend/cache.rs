//! A small byte- and count-bounded LRU cache, used for the preview caches (raw bytes of
//! small files, decoded raster previews, camera RAW previews and grid thumbnails).
//!
//! The caches hold at most a few hundred entries, so a `VecDeque` scanned linearly is
//! faster and simpler than a hash map plus linked list. Values are expected to be cheap
//! to clone (`Arc`s), so a hit never copies multi-megabyte buffers.

use std::collections::VecDeque;

/// Least-recently-used cache of at most `max_entries` values weighing at most
/// `max_bytes` in total (by `weigh`). The most recently used entry is at the back.
pub(super) struct LruCache<K, V> {
    entries: VecDeque<(K, V)>,
    max_entries: usize,
    max_bytes: usize,
    total: usize,
    weigh: fn(&V) -> usize,
}

impl<K: PartialEq, V: Clone> LruCache<K, V> {
    /// An empty cache. A value heavier than `max_bytes` is never stored.
    pub(super) fn new(max_entries: usize, max_bytes: usize, weigh: fn(&V) -> usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries: max_entries.max(1),
            max_bytes,
            total: 0,
            weigh,
        }
    }

    /// A count-bounded cache (every value weighs nothing).
    #[cfg(test)]
    pub(super) fn with_entries(max_entries: usize) -> Self {
        Self::new(max_entries, usize::MAX, |_| 0)
    }

    /// The value for `key`, marked most recently used.
    pub(super) fn get(&mut self, key: &K) -> Option<V> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        let item = self.entries.remove(pos)?;
        let value = item.1.clone();
        self.entries.push_back(item);
        Some(value)
    }

    /// Stores `value` under `key` (replacing any previous value), evicting the least
    /// recently used entries until both bounds hold.
    pub(super) fn insert(&mut self, key: K, value: V) {
        let weight = (self.weigh)(&value);
        self.remove(&key);
        if weight > self.max_bytes {
            return;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total.saturating_add(weight) > self.max_bytes)
        {
            if let Some((_, old)) = self.entries.pop_front() {
                self.total = self.total.saturating_sub((self.weigh)(&old));
            }
        }
        self.total = self.total.saturating_add(weight);
        self.entries.push_back((key, value));
    }

    /// Forgets `key`.
    pub(super) fn remove(&mut self, key: &K) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == key) {
            if let Some((_, old)) = self.entries.remove(pos) {
                self.total = self.total.saturating_sub((self.weigh)(&old));
            }
        }
    }

    /// Keeps only the entries whose key passes `keep`.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        let weigh = self.weigh;
        let mut total = 0usize;
        self.entries.retain(|(k, v)| {
            let kept = keep(k);
            if kept {
                total = total.saturating_add(weigh(v));
            }
            kept
        });
        self.total = total;
    }

    /// Entries held.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Total weight held.
    #[cfg(test)]
    pub(super) fn weight(&self) -> usize {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn bytes(c: &mut LruCache<u32, Arc<[u8]>>, k: u32, n: usize) {
        c.insert(k, Arc::from(vec![0u8; n]));
    }

    #[test]
    fn evicts_least_recently_used_by_count_and_bytes() {
        let mut c: LruCache<u32, Arc<[u8]>> = LruCache::new(3, 100, |v| v.len());
        bytes(&mut c, 1, 10);
        bytes(&mut c, 2, 10);
        bytes(&mut c, 3, 10);
        assert!(c.get(&1).is_some()); // 1 is now the most recent
        bytes(&mut c, 4, 10); // count bound: evicts 2
        assert!(c.get(&2).is_none());
        assert_eq!(c.len(), 3);
        bytes(&mut c, 5, 85); // byte bound: evicts 3 and 1 (the oldest), keeps 4
        assert!(c.get(&3).is_none() && c.get(&1).is_none());
        assert!(c.get(&4).is_some() && c.get(&5).is_some());
        assert_eq!(c.weight(), 95);
        bytes(&mut c, 6, 101); // heavier than the whole budget: never stored
        assert!(c.get(&6).is_none());
        assert_eq!(c.weight(), 95);
    }

    #[test]
    fn replacing_and_retaining_keep_the_weight_exact() {
        let mut c: LruCache<(String, String), Arc<[u8]>> = LruCache::new(8, 1 << 20, |v| v.len());
        let k = |s: &str, e: &str| (s.to_string(), e.to_string());
        c.insert(k("a", "1"), Arc::from(vec![1u8; 40]));
        c.insert(k("a", "1"), Arc::from(vec![1u8; 30]));
        c.insert(k("b", "1"), Arc::from(vec![1u8; 20]));
        assert_eq!((c.len(), c.weight()), (2, 50));
        c.retain(|(s, _)| s != "a");
        assert_eq!((c.len(), c.weight()), (1, 20));
        c.remove(&k("b", "1"));
        assert_eq!((c.len(), c.weight()), (0, 0));
        let mut counted: LruCache<u8, u8> = LruCache::with_entries(2);
        for i in 0..5 {
            counted.insert(i, i);
        }
        assert_eq!(counted.len(), 2);
        assert_eq!(counted.get(&4), Some(4));
    }
}
