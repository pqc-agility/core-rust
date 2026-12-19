//! A small time-bounded cache shared by the resolver and the engine.
//!
//! Entries live for the configured key-cache lifetime (`key_cache_ttl_seconds`); a lifetime of 0
//! disables caching. Only values that exist in the stores are cached, so the size is bounded by
//! the registered data; expired entries are swept once the map grows past [`SWEEP_AT`].

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::crypto_core::CoreResult;

/// Map size above which an insert first removes expired entries.
const SWEEP_AT: usize = 1024;

pub(crate) struct TtlCache<K, V> {
    map: Mutex<HashMap<K, (V, u64)>>,
    ttl_ms: u64,
}

impl<K: Eq + Hash, V: Clone> TtlCache<K, V> {
    pub(crate) fn new(ttl_ms: u64) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            ttl_ms,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, (V, u64)>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, key: &K, now_ms: u64) -> Option<V> {
        self.lock()
            .get(key)
            .filter(|(_, expires)| now_ms < *expires)
            .map(|(v, _)| v.clone())
    }

    pub(crate) fn insert(&self, key: K, value: V, now_ms: u64) {
        if self.ttl_ms == 0 {
            return;
        }
        let mut map = self.lock();
        if map.len() >= SWEEP_AT {
            map.retain(|_, (_, expires)| now_ms < *expires);
        }
        map.insert(key, (value, now_ms.saturating_add(self.ttl_ms)));
    }

    /// The cached value, or `load()` cached when it returns `Some`. `None` is not cached.
    pub(crate) fn get_or_load(
        &self,
        key: K,
        now_ms: u64,
        load: impl FnOnce() -> CoreResult<Option<V>>,
    ) -> CoreResult<Option<V>> {
        if let Some(v) = self.get(&key, now_ms) {
            return Ok(Some(v));
        }
        let loaded = load()?;
        if let Some(v) = &loaded {
            self.insert(key, v.clone(), now_ms);
        }
        Ok(loaded)
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.lock().retain(|k, (v, _)| keep(k, v));
    }

    pub(crate) fn remove(&self, key: &K) {
        self.lock().remove(key);
    }

    pub(crate) fn clear(&self) {
        self.lock().clear();
    }
}
