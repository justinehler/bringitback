//! A small, thread-safe LRU of decoded or opened objects, bounded both by entry count
//! and by an approximate byte weight.
//!
//! Drivers keep open compressed-file readers here so a stream of small `read_at` calls
//! (the engine reads in 64 KiB pieces) does not re-open, re-parse and re-decode the
//! file every time. The cache holds `Arc`s: an evicted value stays alive while a reader
//! still uses it, and everything is released when the cache (its mounted filesystem)
//! is dropped.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

/// Default number of cached values.
pub const DEFAULT_ENTRIES: usize = 16;
/// Default total weight (bytes) of cached values.
pub const DEFAULT_BYTES: usize = 16 << 20;

struct Slot<V> {
    value: Arc<V>,
    weight: usize,
    used: u64,
}

struct Inner<K, V> {
    map: HashMap<K, Slot<V>>,
    tick: u64,
    bytes: usize,
}

/// A bounded least-recently-used cache.
pub struct Lru<K, V> {
    inner: Mutex<Inner<K, V>>,
    max_entries: usize,
    max_bytes: usize,
}

impl<K, V> std::fmt::Debug for Lru<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (len, bytes) = self
            .inner
            .lock()
            .map(|g| (g.map.len(), g.bytes))
            .unwrap_or_default();
        f.debug_struct("Lru")
            .field("len", &len)
            .field("bytes", &bytes)
            .field("max_entries", &self.max_entries)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl<K: Eq + Hash + Clone, V> Default for Lru<K, V> {
    fn default() -> Self {
        Self::new(DEFAULT_ENTRIES, DEFAULT_BYTES)
    }
}

impl<K: Eq + Hash + Clone, V> Lru<K, V> {
    /// A cache of at most `max_entries` values weighing at most `max_bytes` in total.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                tick: 0,
                bytes: 0,
            }),
            max_entries: max_entries.max(1),
            max_bytes,
        }
    }

    /// The cached value of `key`, marking it most recently used.
    pub fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut g = self.inner.lock().ok()?;
        g.tick += 1;
        let tick = g.tick;
        let slot = g.map.get_mut(key)?;
        slot.used = tick;
        Some(Arc::clone(&slot.value))
    }

    /// Caches `value` (weighing `weight` bytes) under `key`, evicting the least
    /// recently used values to stay within both bounds. A value heavier than the whole
    /// budget is not cached.
    pub fn insert(&self, key: K, value: Arc<V>, weight: usize) {
        if weight > self.max_bytes {
            return;
        }
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if let Some(old) = g.map.remove(&key) {
            g.bytes -= old.weight;
        }
        while !g.map.is_empty()
            && (g.map.len() >= self.max_entries || g.bytes + weight > self.max_bytes)
        {
            let Some(victim) = g
                .map
                .iter()
                .min_by_key(|(_, s)| s.used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(old) = g.map.remove(&victim) {
                g.bytes -= old.weight;
            }
        }
        g.tick += 1;
        let used = g.tick;
        g.bytes += weight;
        g.map.insert(
            key,
            Slot {
                value,
                weight,
                used,
            },
        );
    }

    /// The cached value of `key`, or the one `make` builds (cached when it succeeds).
    pub fn get_or_try_insert<E>(
        &self,
        key: K,
        make: impl FnOnce() -> Result<(V, usize), E>,
    ) -> Result<Arc<V>, E> {
        if let Some(v) = self.get(&key) {
            return Ok(v);
        }
        let (value, weight) = make()?;
        let value = Arc::new(value);
        self.insert(key, Arc::clone(&value), weight);
        Ok(value)
    }

    /// Drops every cached value.
    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.map.clear();
            g.bytes = 0;
        }
    }

    /// Number of cached values.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.map.len()).unwrap_or(0)
    }

    /// `true` when nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total weight of the cached values.
    pub fn bytes(&self) -> usize {
        self.inner.lock().map(|g| g.bytes).unwrap_or(0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used_by_count_and_weight() {
        let lru: Lru<u32, u32> = Lru::new(2, 100);
        lru.insert(1, Arc::new(10), 10);
        lru.insert(2, Arc::new(20), 10);
        assert_eq!(lru.get(&1).as_deref(), Some(&10)); // 1 is now the most recent
        lru.insert(3, Arc::new(30), 10);
        assert!(lru.get(&2).is_none());
        assert!(lru.get(&1).is_some() && lru.get(&3).is_some());
        // Weight bound: a 95-byte value evicts everything else.
        lru.insert(4, Arc::new(40), 95);
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.bytes(), 95);
        // Too heavy to cache at all.
        lru.insert(5, Arc::new(50), 101);
        assert!(lru.get(&5).is_none());
        // Replacing a key keeps the weight accounting right.
        lru.insert(4, Arc::new(41), 5);
        assert_eq!(lru.bytes(), 5);
        let v = lru.get_or_try_insert::<()>(6, || Ok((60, 1))).unwrap();
        assert_eq!(*v, 60);
        assert_eq!(*lru.get_or_try_insert::<()>(6, || Err(())).unwrap(), 60);
        assert!(lru
            .get_or_try_insert(7, || Err::<(u32, usize), _>("no"))
            .is_err());
        lru.clear();
        assert!(lru.is_empty());
        assert_eq!(lru.bytes(), 0);
    }
}
