// =============================================================================
// DNS Response Cache - TTL-based expiration with O(1) get
// =============================================================================

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tracing::{debug, trace};

/// Minimum spacing between full expired-entry scans of a full cache.
const PURGE_INTERVAL: Duration = Duration::from_secs(1);
/// How long an expired entry is kept to be served when upstreams fail
/// (RFC 8767 suggests one to three days).
const STALE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// After a failed refresh, the stale entry is served without asking the
/// upstreams again for this long (RFC 8767 §5: no more than every 30 s).
const FAILURE_RECHECK: Duration = Duration::from_secs(30);

/// A cached DNS response (cheap to clone: the bytes are shared)
#[derive(Debug, Clone)]
pub struct CachedResponse {
    /// The raw DNS response bytes
    pub data: Arc<[u8]>,
    /// Where the record TTLs are in `data` (see `wire::ttl_offsets`)
    pub ttl_offsets: Arc<[u16]>,
    /// When this entry was cached
    pub cached_at: Instant,
    /// Seconds the entry is fresh for
    pub ttl: u32,
    /// When refreshing this entry from upstream last failed
    pub refresh_failed_at: Option<Instant>,
}

impl CachedResponse {
    pub fn new(data: Arc<[u8]>, ttl_offsets: Arc<[u16]>, ttl: u32) -> Self {
        Self { data, ttl_offsets, cached_at: Instant::now(), ttl, refresh_failed_at: None }
    }

    pub fn is_expired(&self) -> bool {
        self.cached_at.elapsed() > Duration::from_secs(self.ttl as u64)
    }

    /// Too old even to be served as a stale answer.
    fn is_dead(&self) -> bool {
        self.cached_at.elapsed() > Duration::from_secs(self.ttl as u64) + STALE_WINDOW
    }

    /// Whole seconds spent in the cache.
    pub fn age_secs(&self) -> u32 {
        u32::try_from(self.cached_at.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    pub fn refresh_failed_recently(&self) -> bool {
        self.refresh_failed_at.is_some_and(|t| t.elapsed() < FAILURE_RECHECK)
    }
}

/// DNS cache key
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,
    /// CD bit: such answers may hold data that failed DNSSEC validation, so
    /// they must not be given to clients that did not ask for it.
    pub checking_disabled: bool,
}

/// Insertion order of the entries, oldest first.
type Order = VecDeque<(CacheKey, Instant)>;

/// DNS cache with TTL-based expiration and O(1) get. Lookups only touch the
/// sharded map; inserts (one per upstream answer) are serialized by `order`,
/// which keeps the capacity exact and makes eviction oldest-first.
pub struct DnsCache {
    entries: DashMap<CacheKey, CachedResponse>,
    max_entries: usize,
    /// May hold keys that were replaced or purged since; those are skipped.
    order: Mutex<Order>,
    /// When a full cache last scanned for expired entries (None: never).
    last_purge: Mutex<Option<Instant>>,
    total_hits: AtomicU64,
    total_misses: AtomicU64,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        debug!("DNS cache initialized (max {} entries, TTL eviction)", max_entries);
        Self {
            entries: DashMap::new(),
            max_entries,
            order: Mutex::default(),
            last_purge: Mutex::new(None),
            total_hits: AtomicU64::new(0),
            total_misses: AtomicU64::new(0),
        }
    }

    /// A fresh entry. An expired one stays in the map for `get_stale`.
    pub fn get(&self, key: &CacheKey) -> Option<CachedResponse> {
        let entry = self.entries.get(key)?;
        if entry.is_expired() {
            self.total_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.total_hits.fetch_add(1, Ordering::Relaxed);
        Some(entry.value().clone())
    }

    /// An entry whether fresh or expired, unless it is past the stale window.
    pub fn get_stale(&self, key: &CacheKey) -> Option<CachedResponse> {
        self.entries.get(key).filter(|e| !e.is_dead()).map(|e| e.value().clone())
    }

    /// Note that upstreams could not refresh this entry.
    pub fn mark_refresh_failed(&self, key: &CacheKey) {
        if let Some(mut entry) = self.entries.get_mut(key) {
            entry.refresh_failed_at = Some(Instant::now());
        }
    }

    /// Insert a new entry, evicting the oldest ones if at capacity.
    pub fn insert(&self, key: CacheKey, response: CachedResponse) {
        if self.max_entries == 0 {
            return;
        }
        let mut order = self.order.lock();
        if !self.entries.contains_key(&key) {
            // Reclaim expired entries before evicting anything still live.
            if self.entries.len() >= self.max_entries && self.purge_due() {
                self.purge(CachedResponse::is_expired);
            }
            while self.entries.len() >= self.max_entries {
                let Some((oldest, at)) = order.pop_front() else { break };
                self.entries.remove_if(&oldest, |_, v| v.cached_at == at);
            }
        }
        order.push_back((key.clone(), response.cached_at));
        self.entries.insert(key, response);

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
        self.purge(CachedResponse::is_dead)
    }

    fn purge(&self, drop: impl Fn(&CachedResponse) -> bool) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| !drop(v));
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            trace!("Purged {} cache entries", removed);
        }
        removed
    }

    /// Remove all cache entries for a domain. Both the key and the argument
    /// are normalized (trailing dot stripped) so "example.com" and
    /// "example.com." match (C5).
    pub fn remove_domain(&self, domain: &str) -> usize {
        let needle = domain.trim_end_matches('.');
        let keys: Vec<CacheKey> = self.entries.iter()
            .filter(|e| e.key().domain.trim_end_matches('.') == needle)
            .map(|e| e.key().clone())
            .collect();
        let count = keys.len();
        for key in keys {
            self.entries.remove(&key);
        }
        count
    }

    pub fn clear(&self) {
        let mut order = self.order.lock();
        order.clear();
        self.entries.clear();
        debug!("DNS cache cleared");
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            hits: self.total_hits.load(Ordering::Relaxed),
            misses: self.total_misses.load(Ordering::Relaxed),
            max_entries: self.max_entries,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub max_entries: usize,
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn make_key(domain: &str) -> CacheKey {
        CacheKey {
            domain: domain.to_string(),
            qtype: 1,   // A
            qclass: 1,  // IN
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    fn make_response(ttl: u32) -> CachedResponse {
        CachedResponse::new(Arc::from(vec![0u8; 16]), Arc::from([]), ttl)
    }

    /// An entry cached `age` seconds ago.
    fn aged(ttl: u32, age: u64) -> CachedResponse {
        CachedResponse { cached_at: Instant::now() - Duration::from_secs(age), ..make_response(ttl) }
    }

    // ── Test 14: insert → get hit, hits counter increments ──────────────
    #[test]
    fn test_insert_get_hit() {
        let cache = DnsCache::new(10);
        let key = make_key("example.com");
        let resp = make_response(60);
        cache.insert(key.clone(), resp);
        let got = cache.get(&key);
        assert!(got.is_some());
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);
    }

    // ── Test 15: miss on missing key → None ─────────────────────────────
    #[test]
    fn test_miss() {
        let cache = DnsCache::new(10);
        let key = make_key("missing.com");
        let got = cache.get(&key);
        assert!(got.is_none());
        let stats = cache.stats();
        assert_eq!(stats.hits, 0);
        // Misses only increment for expired entries, not non-existent keys
        assert_eq!(stats.misses, 0);
    }

    // ── Test 16: an expired entry is only available as stale ────────────
    #[test]
    fn test_expired_is_a_miss_but_stays_as_stale() {
        let cache = DnsCache::new(10);
        let key = make_key("gone.com");
        cache.insert(key.clone(), aged(5, 10));
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.stats().misses, 1);
        let stale = cache.get_stale(&key).expect("kept for serve-stale");
        assert!(!stale.refresh_failed_recently());
        cache.mark_refresh_failed(&key);
        assert!(cache.get_stale(&key).unwrap().refresh_failed_recently());
        // A successful refresh clears the mark.
        cache.insert(key.clone(), make_response(60));
        assert!(!cache.get(&key).unwrap().refresh_failed_recently());
    }

    // ── Test 17: a cache of size 0 stores nothing (and must not hang) ───
    #[test]
    fn test_zero_capacity() {
        let cache = DnsCache::new(0);
        cache.insert(make_key("a.com"), make_response(60));
        assert!(cache.is_empty());
    }

    // ── Test 18: max_entries=2, insert 3 → oldest evicted, len ≤ 2 ─────
    #[test]
    fn test_max_entries_eviction() {
        let cache = DnsCache::new(2);
        let k1 = make_key("first.com");
        let k2 = make_key("second.com");
        let k3 = make_key("third.com");

        cache.insert(k1.clone(), make_response(60));
        cache.insert(k2.clone(), make_response(60));
        assert_eq!(cache.len(), 2);

        cache.insert(k3.clone(), make_response(60));
        // Should have evicted one (oldest) to stay at 2
        assert!(cache.len() <= 2);
        // third.com must be present
        assert!(cache.get(&k3).is_some());
    }

    // ── Test 19: remove_domain matches and returns count ────────────────
    #[test]
    fn test_remove_domain() {
        let cache = DnsCache::new(10);
        cache.insert(make_key("test.com"), make_response(60));
        cache.insert(make_key("test.com"), make_response(60)); // same key (A + IN)
        cache.insert(make_key("other.com"), make_response(60));
        // test.com has 1 unique key (second insert overwrites)
        assert_eq!(cache.len(), 2);
        let removed = cache.remove_domain("test.com");
        assert_eq!(removed, 1);
        assert_eq!(cache.len(), 1);
    }

    // ── Test 20: same key twice → single entry, last data wins ─────────
    #[test]
    fn test_reinsert_same_key() {
        let cache = DnsCache::new(10);
        let key = make_key("dup.com");

        let r1 = CachedResponse {
            data: Arc::from(b"first response".to_vec()),
            ..make_response(60)
        };
        cache.insert(key.clone(), r1);

        let r2 = CachedResponse {
            data: Arc::from(b"second response".to_vec()),
            ..make_response(60)
        };
        cache.insert(key.clone(), r2);

        assert_eq!(cache.len(), 1);
        let got = cache.get(&key).unwrap();
        assert_eq!(&*got.data, b"second response");
    }

    // ── Test 21: eviction never drops the newest ────────────
    #[test]
    fn test_eviction_keeps_newest() {
        // With a small cache, inserting many entries must never drop the newest
        let cache = DnsCache::new(4);
        for i in 0..50 {
            cache.insert(make_key(&format!("h{i}.com")), make_response(60));
        }
        // Newest entry must be present
        assert!(cache.get(&make_key("h49.com")).is_some());
        // Cache must never exceed capacity
        assert!(cache.len() <= 4);
    }

    // ── Test 22: eviction on a single-entry cache stays within capacity ──
    #[test]
    fn test_eviction_single_entry_capacity() {
        // max_entries = 1: inserting N entries must never exceed 1
        let cache = DnsCache::new(1);
        for i in 0..10 {
            cache.insert(make_key(&format!("s{i}.com")), make_response(60));
        }
        assert!(cache.len() <= 1);
        // Newest entry must be present
        assert!(cache.get(&make_key("s9.com")).is_some());
    }

    // ── Test 23: concurrent inserts never exceed capacity ────────────────
    #[test]
    fn test_eviction_concurrent_inserts_never_exceed_capacity() {
        use std::sync::Arc;
        let cache = Arc::new(DnsCache::new(32));
        let mut handles = Vec::new();
        for t in 0..8 {
            let cache = cache.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..200 {
                    cache.insert(make_key(&format!("t{t}-i{i}.com")), make_response(60));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(
            cache.len() <= 32,
            "concurrent inserts exceeded capacity: {} > 32",
            cache.len()
        );
    }

    // ── Test 24: remove_domain matches trailing dot (C5) ─────────────────
    #[test]
    fn test_remove_domain_trailing_dot() {
        let cache = DnsCache::new(10);
        // Key stored as "example.com." (as resolved from a query)
        cache.insert(CacheKey {
            domain: "example.com.".to_string(),
            qtype: 1,
            qclass: 1,
            dnssec_ok: false,
            checking_disabled: false,
        }, make_response(60));
        cache.insert(make_key("other.com"), make_response(60));
        assert_eq!(cache.len(), 2);

        // Removal with or without trailing dot must both match
        let removed = cache.remove_domain("example.com");
        assert_eq!(removed, 1, "remove_domain must normalize trailing dot");
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&make_key("other.com")).is_some());
    }

    // ── Test 25: the sweep keeps stale entries, drops dead ones ──────────
    #[test]
    fn test_purge_dead() {
        let cache = DnsCache::new(10);
        cache.insert(make_key("live.com"), make_response(300));
        cache.insert(make_key("stale.com"), aged(5, 3600));
        assert_eq!(cache.purge_dead(), 0);
        // `Instant` can't go back past boot on every machine.
        let Some(long_ago) = Instant::now().checked_sub(STALE_WINDOW + Duration::from_secs(10)) else { return };
        cache.insert(make_key("dead.com"), CachedResponse { cached_at: long_ago, ..make_response(5) });
        assert!(cache.get_stale(&make_key("dead.com")).is_none());
        assert_eq!(cache.purge_dead(), 1);
        assert_eq!(cache.len(), 2);
    }

    // ── Eviction is oldest-first across the whole cache ──────────────────
    #[test]
    fn test_eviction_is_oldest_first() {
        let cache = DnsCache::new(100);
        for i in 0..1000 {
            cache.insert(make_key(&format!("h{i}.com")), make_response(300));
        }
        assert_eq!(cache.len(), 100);
        for i in 900..1000 {
            assert!(cache.get(&make_key(&format!("h{i}.com"))).is_some(), "h{i} evicted early");
        }
    }

    // ── Refreshing the same names must not grow the order queue ──────────
    #[test]
    fn test_order_queue_is_bounded() {
        let cache = DnsCache::new(10);
        for i in 0..10_000 {
            cache.insert(make_key(&format!("h{}.com", i % 5)), make_response(300));
        }
        assert!(cache.order.lock().len() <= 2 * 10 + 64);
        assert_eq!(cache.len(), 5);
    }

    // ── Test 26: a full cache reclaims expired entries before live ones ──
    #[test]
    fn test_full_cache_evicts_expired_before_live() {
        let cache = DnsCache::new(4);
        cache.insert(make_key("live1.com"), make_response(300));
        cache.insert(make_key("live2.com"), make_response(300));
        cache.insert(make_key("dead1.com"), make_response(0));
        cache.insert(make_key("dead2.com"), make_response(0));
        std::thread::sleep(std::time::Duration::from_millis(5));

        cache.insert(make_key("new.com"), make_response(300));

        assert_eq!(cache.len(), 3);
        for live in ["live1.com", "live2.com", "new.com"] {
            assert!(cache.get(&make_key(live)).is_some(), "{live} must survive");
        }
    }

    // ── A full cache of live entries must not rescan on every insert ─────
    #[test]
    fn test_purge_scan_is_rate_limited() {
        let cache = DnsCache::new(2);
        assert!(cache.purge_due(), "first scan is allowed");
        assert!(!cache.purge_due(), "an immediate second scan is skipped");
        *cache.last_purge.lock() = Some(Instant::now() - PURGE_INTERVAL);
        assert!(cache.purge_due(), "allowed again after the interval");
    }
}
