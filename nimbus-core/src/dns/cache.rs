// =============================================================================
// DNS answer cache
// =============================================================================

use std::borrow::Borrow;
use std::collections::VecDeque;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use foldhash::fast::RandomState;
use parking_lot::Mutex;
use tracing::{debug, trace};

use crate::dns::wire::Answer;

/// Minimum spacing between full expired-entry scans of a full cache.
const PURGE_INTERVAL: Duration = Duration::from_secs(1);
/// How long an expired entry is kept to be served when upstreams fail
/// (RFC 8767 suggests one to three days).
const STALE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// After a failed refresh, the stale entry is served without asking the
/// upstreams again for this long (RFC 8767 §5: no more than every 30 s).
const FAILURE_RECHECK: Duration = Duration::from_secs(30);

/// A key made by `wire::Query::key`, shared by the maps that hold it. Looked
/// up by its bytes, so a lookup allocates nothing.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey(Arc<[u8]>);

impl From<&[u8]> for CacheKey {
    fn from(key: &[u8]) -> Self {
        Self(key.into())
    }
}

impl Borrow<[u8]> for CacheKey {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for CacheKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// A cached answer.
#[derive(Debug)]
pub struct Entry {
    pub answer: Arc<Answer>,
    cached_at: Instant,
    /// Whether someone is already fetching a newer answer.
    refreshing: AtomicBool,
    /// When refreshing this entry from upstream last failed.
    refresh_failed_at: Option<Instant>,
}

impl Entry {
    fn new(answer: Arc<Answer>, cached_at: Instant) -> Self {
        Self { answer, cached_at, refreshing: AtomicBool::new(false), refresh_failed_at: None }
    }

    fn ttl(&self) -> Duration {
        Duration::from_secs(self.answer.ttl.into())
    }

    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.cached_at)
    }

    /// How long ago this entry expired; `None` while it is fresh.
    pub fn expired_for(&self, now: Instant) -> Option<Duration> {
        self.age(now).checked_sub(self.ttl()).filter(|d| !d.is_zero())
    }

    /// Too old even to be served as a stale answer.
    fn is_dead(&self, now: Instant) -> bool {
        self.expired_for(now).is_some_and(|d| d > STALE_WINDOW)
    }

    pub fn refresh_failed_recently(&self, now: Instant) -> bool {
        self.refresh_failed_at.is_some_and(|t| now.saturating_duration_since(t) < FAILURE_RECHECK)
    }

    /// Whether the caller should fetch a newer answer now: the entry is in
    /// the last tenth of its life (or past it) and nobody else is on it.
    pub fn claim_refresh(&self, now: Instant) -> bool {
        self.age(now) * 10 >= self.ttl() * 9
            && !self.refreshing.load(Ordering::Relaxed)
            && !self.refresh_failed_recently(now)
            && !self.refreshing.swap(true, Ordering::Relaxed)
    }
}

/// Insertion order of the entries, oldest first.
type Order = VecDeque<(CacheKey, Instant)>;

/// Lookups only touch the sharded map; inserts (one per upstream answer) are
/// serialized by `order`, which keeps the capacity exact and makes eviction
/// oldest-first.
pub struct DnsCache {
    entries: DashMap<CacheKey, Entry, RandomState>,
    max_entries: usize,
    /// May hold keys that were replaced or purged since; those are skipped.
    order: Mutex<Order>,
    /// When a full cache last scanned for expired entries (None: never).
    last_purge: Mutex<Option<Instant>>,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        debug!("DNS cache initialized (max {} entries)", max_entries);
        Self {
            entries: DashMap::default(),
            max_entries,
            order: Mutex::default(),
            last_purge: Mutex::new(None),
        }
    }

    /// Call `f` with the entry for `key`, fresh or expired, unless it is past
    /// the stale window. The entry is locked meanwhile.
    pub fn with<T>(&self, key: &[u8], now: Instant, f: impl FnOnce(&Entry) -> T) -> Option<T> {
        let entry = self.entries.get(key)?;
        (!entry.is_dead(now)).then(|| f(&entry))
    }

    /// Note that upstreams could not refresh this entry.
    pub fn mark_refresh_failed(&self, key: &[u8]) {
        if let Some(mut entry) = self.entries.get_mut(key) {
            entry.refresh_failed_at = Some(Instant::now());
            *entry.refreshing.get_mut() = false;
        }
    }

    /// Store an answer, evicting the oldest ones if at capacity. One that may
    /// not be cached only replaces what was there.
    pub fn insert(&self, key: CacheKey, answer: Arc<Answer>) {
        if answer.ttl == 0 {
            self.entries.remove(&key);
            return;
        }
        self.insert_at(key, answer, Instant::now());
    }

    fn insert_at(&self, key: CacheKey, answer: Arc<Answer>, now: Instant) {
        if self.max_entries == 0 {
            return;
        }
        let mut order = self.order.lock();
        if !self.entries.contains_key(&key) {
            // Reclaim expired entries before evicting anything still live.
            if self.entries.len() >= self.max_entries && self.purge_due() {
                self.purge(|e| e.expired_for(now).is_some());
            }
            while self.entries.len() >= self.max_entries {
                let Some((oldest, at)) = order.pop_front() else { break };
                self.entries.remove_if(&oldest, |_, v| v.cached_at == at);
            }
        }
        order.push_back((key.clone(), now));
        self.entries.insert(key, Entry::new(answer, now));

        // Drop keys that are gone or were refreshed once they outnumber the
        // real ones: O(n), at most once every `max_entries` inserts.
        if order.len() > self.max_entries.saturating_mul(2).saturating_add(64) {
            order.retain(|(k, at)| self.entries.get(k).is_some_and(|e| e.cached_at == *at));
        }
    }

    /// Whether a full cache may scan for expired entries now. The scan is
    /// O(n) and locks every shard; a cache full of live entries would
    /// otherwise rescan on every miss without freeing anything, so it runs
    /// at most once per PURGE_INTERVAL (oldest-first eviction covers the rest).
    fn purge_due(&self) -> bool {
        let mut last = self.last_purge.lock();
        let now = Instant::now();
        if last.is_some_and(|t| now.duration_since(t) < PURGE_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// Drop every entry too old to serve even as stale. Returns how many.
    pub fn purge_dead(&self) -> usize {
        let now = Instant::now();
        self.purge(|e| e.is_dead(now))
    }

    fn purge(&self, drop: impl Fn(&Entry) -> bool) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| !drop(v));
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            trace!("Purged {} cache entries", removed);
        }
        removed
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> CacheKey {
        name.as_bytes().into()
    }

    /// An answer with one record of that TTL.
    fn answer(ttl: u32) -> Arc<Answer> {
        let mut msg = vec![0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        msg.extend_from_slice(&ttl.to_be_bytes());
        msg.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        Arc::new(Answer::new(msg).unwrap())
    }

    fn put(cache: &DnsCache, name: &str, ttl: u32) {
        cache.insert(key(name), answer(ttl));
    }

    /// Whether the entry is there and fresh.
    fn fresh(cache: &DnsCache, name: &str) -> bool {
        let now = Instant::now();
        cache.with(name.as_bytes(), now, |e| e.expired_for(now).is_none()).unwrap_or(false)
    }

    #[test]
    fn test_insert_and_expire() {
        let cache = DnsCache::new(10);
        put(&cache, "a", 60);
        assert!(fresh(&cache, "a"));
        assert!(!fresh(&cache, "b"));
        let later = Instant::now() + Duration::from_secs(100);
        let expired = cache.with(b"a", later, |e| e.expired_for(later)).unwrap().unwrap();
        assert!((39..=41).contains(&expired.as_secs()), "still there as a stale answer");
        assert!(cache.with(b"a", later + STALE_WINDOW, |_| ()).is_none());
    }

    #[test]
    fn test_uncacheable_answer_replaces_the_old_one() {
        let cache = DnsCache::new(10);
        put(&cache, "a", 60);
        put(&cache, "a", 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_refresh_is_claimed_once_near_expiry() {
        let cache = DnsCache::new(10);
        put(&cache, "a", 100);
        let start = Instant::now();
        let claim = |secs| {
            let now = start + Duration::from_secs(secs);
            cache.with(b"a", now, |e| e.claim_refresh(now)).unwrap()
        };
        assert!(!claim(80));
        assert!(claim(95));
        assert!(!claim(95), "someone is on it");
        assert!(!claim(200));
        // It failed: the entry is left alone for a while, then tried again.
        cache.mark_refresh_failed(b"a");
        assert!(!claim(5) && !claim(20));
        assert!(claim(200));
        // A new answer starts over.
        put(&cache, "a", 100);
        assert!(!claim(50));
        assert!(claim(99));
    }

    #[test]
    fn test_zero_capacity() {
        let cache = DnsCache::new(0);
        put(&cache, "a", 60);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_eviction_is_oldest_first() {
        let cache = DnsCache::new(100);
        for i in 0..1000 {
            put(&cache, &format!("h{i}"), 300);
        }
        assert_eq!(cache.len(), 100);
        for i in 900..1000 {
            assert!(fresh(&cache, &format!("h{i}")), "h{i} evicted early");
        }
    }

    #[test]
    fn test_concurrent_inserts_never_exceed_capacity() {
        let cache = DnsCache::new(32);
        std::thread::scope(|s| {
            for t in 0..8 {
                let cache = &cache;
                s.spawn(move || {
                    for i in 0..200 {
                        put(cache, &format!("t{t}-i{i}"), 60);
                    }
                });
            }
        });
        // Not checked in between: `len` adds up the shards one by one.
        assert_eq!(cache.len(), 32);
    }

    #[test]
    fn test_order_queue_is_bounded() {
        let cache = DnsCache::new(10);
        for i in 0..10_000 {
            put(&cache, &format!("h{}", i % 5), 300);
        }
        assert!(cache.order.lock().len() <= 2 * 10 + 64);
        assert_eq!(cache.len(), 5);
    }

    #[test]
    fn test_full_cache_evicts_expired_before_live() {
        let cache = DnsCache::new(4);
        put(&cache, "live1", 300);
        put(&cache, "live2", 300);
        let Some(past) = Instant::now().checked_sub(Duration::from_secs(5)) else { return };
        cache.insert_at(key("old1"), answer(1), past);
        cache.insert_at(key("old2"), answer(1), past);
        put(&cache, "new", 300);
        assert_eq!(cache.len(), 3);
        for live in ["live1", "live2", "new"] {
            assert!(fresh(&cache, live), "{live} must survive");
        }
    }

    #[test]
    fn test_purge_dead() {
        let cache = DnsCache::new(10);
        put(&cache, "live", 300);
        assert_eq!(cache.purge_dead(), 0);
        // `Instant` can't go back past boot on every machine.
        let Some(past) = Instant::now().checked_sub(STALE_WINDOW + Duration::from_secs(10)) else { return };
        cache.insert_at(key("dead"), answer(5), past);
        assert_eq!(cache.purge_dead(), 1);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_purge_scan_is_rate_limited() {
        let cache = DnsCache::new(2);
        assert!(cache.purge_due(), "first scan is allowed");
        assert!(!cache.purge_due(), "an immediate second scan is skipped");
        *cache.last_purge.lock() = Some(Instant::now() - PURGE_INTERVAL);
        assert!(cache.purge_due(), "allowed again after the interval");
    }
}
