// =============================================================================
// Resolver - cache, shared upstream lookups and stale answers
// =============================================================================
//   - Identical questions asked at the same time share one upstream lookup
//   - A lookup runs in its own task, so it still fills the cache when the
//     client that started it has been answered or is gone
//   - When upstreams fail or are slow, an expired answer is served instead
//     of an error (RFC 8767)

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::sync::watch;
use tracing::debug;

use crate::config::DnsUpstream;
use crate::dns::cache::{CacheKey, CachedResponse, DnsCache};
use crate::dns::forwarder::DnsForwarder;
use crate::dns::wire::{self, Ttl};

/// Overall budget for answering one query from upstream (all upstreams).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Most any one upstream may take before the next is tried. Must be well
/// below DEFAULT_TIMEOUT: when it was equal, an upstream that timed out used
/// the whole budget and failover to the next upstream never happened.
const UPSTREAM_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a client waits for a fresh answer when a stale one is at hand
/// (RFC 8767 §5 recommends 1.8 s: clients give up at around 2).
const STALE_ANSWER_DELAY: Duration = Duration::from_millis(1800);
/// TTL of the records in a stale answer (RFC 8767 §4).
const STALE_TTL: u32 = 30;

/// Time limits of one lookup (shorter in tests).
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub per_attempt: Duration,
    pub overall: Duration,
    pub stale_delay: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            per_attempt: UPSTREAM_ATTEMPT_TIMEOUT,
            overall: DEFAULT_TIMEOUT,
            stale_delay: STALE_ANSWER_DELAY,
        }
    }
}

/// Where an answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Cache,
    Upstream,
    Stale,
}

/// An encoded response shared by every client waiting for it.
#[derive(Debug, Clone)]
pub struct Shared {
    data: Arc<[u8]>,
    ttl_offsets: Arc<[u16]>,
}

/// Result of a finished lookup; `None` when no upstream answered.
type Outcome = Option<Shared>;

pub struct Resolver {
    cache: Arc<DnsCache>,
    forwarder: DnsForwarder,
    timing: Timing,
    in_flight: DashMap<CacheKey, watch::Receiver<Option<Outcome>>>,
}

/// Removes the in-flight entry when the lookup ends, even by panic:
/// otherwise the name could never be looked up again.
struct InFlight {
    resolver: Arc<Resolver>,
    key: CacheKey,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.resolver.in_flight.remove(&self.key);
    }
}

impl Resolver {
    pub fn new(cache: Arc<DnsCache>, forwarder: DnsForwarder, timing: Timing) -> Self {
        Self { cache, forwarder, timing, in_flight: DashMap::new() }
    }

    /// Answer `query` from the cache or from `upstreams`. Returns `None` when
    /// nothing can be answered (the caller sends SERVFAIL).
    pub async fn resolve(
        self: &Arc<Self>,
        key: CacheKey,
        query: &Message,
        upstreams: impl FnOnce() -> Vec<DnsUpstream>,
    ) -> Option<(Vec<u8>, Source)> {
        if let Some(hit) = self.cache.get(&key) {
            return Some((render(&hit, query, Ttl::Aged(hit.age_secs())), Source::Cache));
        }

        let stale = self.cache.get_stale(&key);
        if let Some(stale) = &stale
            && stale.refresh_failed_recently()
        {
            // Upstreams just failed for this name: don't make every client
            // wait for them to fail again.
            return Some((render(stale, query, Ttl::Fixed(STALE_TTL)), Source::Stale));
        }

        let mut rx = self.lookup(key, query, upstreams);
        let finished = async move {
            // An error means the lookup task died without a result.
            rx.wait_for(|v| v.is_some()).await.ok().and_then(|v| v.clone().flatten())
        };

        let Some(stale) = stale else {
            return finished.await.map(|s| (s.for_client(query), Source::Upstream));
        };
        match tokio::time::timeout(self.timing.stale_delay, finished).await {
            Ok(Some(fresh)) if !fresh.is_failure() => Some((fresh.for_client(query), Source::Upstream)),
            _ => Some((render(&stale, query, Ttl::Fixed(STALE_TTL)), Source::Stale)),
        }
    }

    /// Join the running lookup for `key`, or start one.
    fn lookup(
        self: &Arc<Self>,
        key: CacheKey,
        query: &Message,
        upstreams: impl FnOnce() -> Vec<DnsUpstream>,
    ) -> watch::Receiver<Option<Outcome>> {
        let slot = match self.in_flight.entry(key.clone()) {
            Entry::Occupied(running) => return running.get().clone(),
            Entry::Vacant(slot) => slot,
        };
        let (tx, rx) = watch::channel(None);
        slot.insert(rx.clone());

        let guard = InFlight { resolver: self.clone(), key };
        let mut query = query.clone();
        // The lookup is shared, so nothing in it may depend on who asked
        // first: a fresh random ID (which is also harder to spoof than one a
        // client chose) and always a recursive query.
        query.metadata.id = Message::query().metadata.id;
        query.metadata.recursion_desired = true;
        let upstreams = upstreams();
        tokio::spawn(async move {
            let outcome = guard.resolver.ask_upstreams(&guard.key, &query, upstreams).await;
            // The answer is in the cache before the entry goes away, so a
            // query arriving in between finds one or the other.
            drop(guard);
            let _ = tx.send(Some(outcome));
        });
        rx
    }

    /// Ask upstream and store the answer.
    async fn ask_upstreams(&self, key: &CacheKey, query: &Message, upstreams: Vec<DnsUpstream>) -> Outcome {
        let response = self
            .forward_attempt(query, upstreams, self.timing.per_attempt, self.timing.overall)
            .await;
        let shared = response.and_then(|mut response| {
            // We answer as a recursive forwarder: recursion is available here
            // (whatever the upstream says) and the answer is not authoritative.
            response.metadata.recursion_available = true;
            response.metadata.authoritative = false;
            let data: Arc<[u8]> = response.to_vec().ok()?.into();
            let ttl_offsets: Arc<[u16]> = wire::ttl_offsets(&data)?.into();
            // Min answer TTL, SOA TTL on negative responses (RFC 2308), or 0
            // (don't cache) on SERVFAIL.
            let ttl = cache_ttl_secs(&response);
            if ttl > 0 {
                self.cache.insert(key.clone(), CachedResponse::new(data.clone(), ttl_offsets.clone(), ttl));
            }
            Some(Shared { data, ttl_offsets })
        });
        if shared.as_ref().is_none_or(Shared::is_failure) {
            self.cache.mark_refresh_failed(key);
        }
        shared
    }

    /// Try every configured upstream for `query`, returning the first usable
    /// answer. SERVFAIL and REFUSED are one upstream's problem, not an answer
    /// about the name, so the next upstream is asked too; if none does better
    /// the last such response is returned.
    ///
    /// The whole attempt is bounded by an `overall` deadline so per-attempt
    /// UDP→TCP fallback and multiple upstreams cannot compound the worst-case
    /// latency when upstreams are slow or failing. Each upstream gets at most
    /// `per_attempt` (capped by the remaining overall budget), so a slow or
    /// failing upstream still leaves time for the next one; the last upstream
    /// gets whatever budget remains.
    async fn forward_attempt(
        &self,
        query: &Message,
        upstreams: Vec<DnsUpstream>,
        per_attempt: Duration,
        overall: Duration,
    ) -> Option<Message> {
        let start = Instant::now();
        let deadline = start + overall;
        let last = upstreams.len().saturating_sub(1);
        let mut failure = None;
        for (i, upstream) in upstreams.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let budget = if i == last { remaining } else { per_attempt.min(remaining) };
            // The timeout here is the hard cap; cancelling a forward is safe:
            // sockets and streams are closed on drop, and a DoT query left in
            // the pipeline is swept by its stale-pending timer.
            let answer = tokio::time::timeout(budget, self.forwarder.forward(query, upstream, budget)).await;
            match answer {
                Ok(Ok(response)) if is_failure_code(response.metadata.response_code) => {
                    debug!("Upstream {} answered {} in {:?}",
                        upstream_label(upstream), response.metadata.response_code, start.elapsed());
                    failure = Some(response);
                }
                Ok(Ok(response)) => {
                    debug!("Upstream {} answered in {:?}", upstream_label(upstream), start.elapsed());
                    return Some(response);
                }
                Ok(Err(e)) => {
                    debug!("Upstream {} failed: {} ({:?})", upstream_label(upstream), e, start.elapsed());
                }
                Err(_) => {
                    debug!("Upstream {} timed out ({:?})", upstream_label(upstream), start.elapsed());
                }
            }
        }
        failure
    }
}

impl Shared {
    /// Whether this is an upstream's SERVFAIL/REFUSED rather than an answer.
    fn is_failure(&self) -> bool {
        self.data.get(3).is_some_and(|flags| is_failure_code(ResponseCode::from_low(flags & 0x0F)))
    }

    fn for_client(&self, query: &Message) -> Vec<u8> {
        patch(&self.data, &self.ttl_offsets, query, Ttl::Aged(0))
    }
}

fn render(cached: &CachedResponse, query: &Message, ttl: Ttl) -> Vec<u8> {
    patch(&cached.data, &cached.ttl_offsets, query, ttl)
}

fn patch(data: &[u8], offsets: &[u16], query: &Message, ttl: Ttl) -> Vec<u8> {
    match query.queries.first() {
        Some(q) => wire::for_client(
            data, offsets, query.metadata.id, query.metadata.recursion_desired, q.name(), ttl,
        ),
        None => data.to_vec(),
    }
}

fn is_failure_code(code: ResponseCode) -> bool {
    matches!(code, ResponseCode::ServFail | ResponseCode::Refused)
}

/// Compute the cache TTL (seconds) for an upstream response.
/// - Positive answers: min TTL across answers.
/// - Negative responses (NXDOMAIN/NODATA): SOA TTL from authority (RFC 2308).
/// - SERVFAIL/REFUSED: 0 (must not be cached — a transient upstream failure
///   should not be served to clients for 60s).
fn cache_ttl_secs(response: &Message) -> u32 {
    if is_failure_code(response.metadata.response_code) {
        return 0;
    }
    if !response.answers.is_empty() {
        return response.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
    }
    // Negative response: use SOA TTL (or 0 if absent → don't cache)
    response.authorities.iter()
        .filter(|r| r.record_type() == RecordType::SOA)
        .map(|r| r.ttl)
        .min()
        .unwrap_or(0)
}

fn upstream_label(upstream: &DnsUpstream) -> String {
    match upstream {
        DnsUpstream::Plain { address, port } => format!("{}:{}", address, port),
        DnsUpstream::Tls { address, port, hostname } => format!("tls://{}:{}#{}", address, port, hostname),
    }
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use hickory_proto::op::OpCode;
    use hickory_proto::rr::{Name, RData, Record};
    use tokio::net::UdpSocket;

    use crate::dns::dot::DotManager;

    fn soa_record(ttl: u32) -> hickory_proto::rr::Record {
        use hickory_proto::rr::rdata::SOA;
        use hickory_proto::rr::{Name as RrName, RData};
        hickory_proto::rr::Record::from_rdata(
            RrName::from_utf8("example.com").unwrap(),
            ttl,
            RData::SOA(SOA::new(
                RrName::from_utf8("ns1.example.com").unwrap(),
                RrName::from_utf8("hostmaster.example.com").unwrap(),
                1, 3600, 600, 86400, ttl,
            )),
        )
    }

    // ── Test: negative responses use SOA TTL (RFC 2308) ─────────────────
    #[test]
    fn test_cache_ttl_uses_soa_on_negative() {
        // NXDOMAIN with SOA (TTL=300) in authority
        let mut msg = Message::response(1, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NXDomain;
        msg.add_authority(soa_record(300));
        assert_eq!(cache_ttl_secs(&msg), 300, "NXDOMAIN should use SOA TTL");

        // NODATA (NoError, no answers) with SOA (TTL=120)
        let mut nodata = Message::response(1, OpCode::Query);
        nodata.metadata.response_code = ResponseCode::NoError;
        nodata.add_authority(soa_record(120));
        assert_eq!(cache_ttl_secs(&nodata), 120, "NODATA should use SOA TTL");
    }

    // ── Test: SERVFAIL must not be cached ────────────────────────────────
    #[test]
    fn test_cache_ttl_servfail_not_cached() {
        let mut msg = Message::response(1, OpCode::Query);
        msg.metadata.response_code = ResponseCode::ServFail;
        assert_eq!(cache_ttl_secs(&msg), 0, "SERVFAIL must not be cached");
    }

    // ── Test: positive answers use min answer TTL ────────────────────────
    #[test]
    fn test_cache_ttl_positive_uses_min_answer() {
        use hickory_proto::rr::RData;
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(hickory_proto::rr::Record::from_rdata(
            Name::from_utf8("example.com").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A::new(1, 2, 3, 4)),
        ));
        msg.add_answer(hickory_proto::rr::Record::from_rdata(
            Name::from_utf8("example.com").unwrap(),
            120,
            RData::A(hickory_proto::rr::rdata::A::new(5, 6, 7, 8)),
        ));
        assert_eq!(cache_ttl_secs(&msg), 120, "min answer TTL wins");
    }

    // ── Test: empty response without SOA → no cache ─────────────────────
    #[test]
    fn test_cache_ttl_negative_without_soa_not_cached() {
        let mut msg = Message::response(1, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(cache_ttl_secs(&msg), 0, "negative response without SOA must not be cached");
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Mode { Answer, ServFail, Silent }

    /// A UDP upstream whose behaviour can be switched while it runs.
    struct Fake {
        addr: SocketAddr,
        asked: Arc<AtomicUsize>,
        mode: Arc<parking_lot::Mutex<(Mode, Duration)>>,
        ttl: Arc<AtomicU32>,
    }

    impl Fake {
        async fn start(mode: Mode, delay: Duration) -> Self {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let fake = Fake {
                addr: sock.local_addr().unwrap(),
                asked: Arc::default(),
                mode: Arc::new(parking_lot::Mutex::new((mode, delay))),
                ttl: Arc::new(AtomicU32::new(300)),
            };
            let (asked, mode, ttl) = (fake.asked.clone(), fake.mode.clone(), fake.ttl.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let q = Message::from_vec(&buf[..n]).unwrap();
                    let (mode, delay) = *mode.lock();
                    let ttl = ttl.load(Ordering::SeqCst);
                    let sock = sock.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let mut r = Message::response(q.metadata.id, OpCode::Query);
                        r.add_query(q.queries[0].clone());
                        match mode {
                            Mode::Silent => return,
                            Mode::ServFail => r.metadata.response_code = ResponseCode::ServFail,
                            Mode::Answer => {
                                r.add_answer(Record::from_rdata(
                                    q.queries[0].name().clone(), ttl, RData::A("10.9.9.9".parse().unwrap()),
                                ));
                            }
                        }
                        let _ = sock.send_to(&r.to_vec().unwrap(), from).await;
                    });
                }
            });
            fake
        }
        fn set(&self, mode: Mode, delay: Duration) { *self.mode.lock() = (mode, delay); }
        fn asked(&self) -> usize { self.asked.load(Ordering::SeqCst) }
        fn upstream(&self) -> DnsUpstream {
            DnsUpstream::Plain { address: self.addr.ip(), port: self.addr.port() }
        }
    }

    const MS: Duration = Duration::from_millis(1);

    fn resolver(per_attempt: u32, overall: u32, stale_delay: u32) -> Arc<Resolver> {
        Arc::new(Resolver::new(
            Arc::new(DnsCache::new(100)),
            DnsForwarder::new(Arc::new(DotManager::new())),
            Timing { per_attempt: MS * per_attempt, overall: MS * overall, stale_delay: MS * stale_delay },
        ))
    }

    fn query(id: u16, name: &str) -> Message {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(hickory_proto::op::Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        m
    }

    fn key(name: &str) -> CacheKey {
        CacheKey { domain: name.to_lowercase(), qtype: 1, qclass: 1, dnssec_ok: false, checking_disabled: false }
    }

    async fn ask(r: &Arc<Resolver>, id: u16, name: &str, ups: &[DnsUpstream]) -> Option<(Message, Source)> {
        let ups = ups.to_vec();
        r.resolve(key(name), &query(id, name), || ups).await
            .map(|(b, s)| (Message::from_vec(&b).unwrap(), s))
    }

    #[tokio::test]
    async fn test_identical_queries_share_one_lookup() {
        let up = Fake::start(Mode::Answer, MS * 100).await;
        let r = resolver(1000, 2000, 500);
        let tasks: Vec<_> = (0..50u16).map(|i| {
            let (r, ups) = (r.clone(), vec![up.upstream()]);
            // Every client spells the name its own way and has its own ID.
            let name = if i % 2 == 0 { "Shared.Test." } else { "sHARED.tEST." };
            tokio::spawn(async move { (i, name, ask(&r, i, name, &ups).await.unwrap()) })
        }).collect();
        for t in tasks {
            let (i, name, (m, source)) = t.await.unwrap();
            assert_eq!((m.metadata.id, m.answers.len(), source), (i, 1, Source::Upstream));
            assert_eq!(m.queries[0].name().to_ascii(), name);
        }
        assert_eq!(up.asked(), 1);
        assert!(r.in_flight.is_empty());
        assert_eq!(ask(&r, 9, "shared.test.", &[up.upstream()]).await.unwrap().1, Source::Cache);
        assert_eq!(up.asked(), 1);
    }

    #[tokio::test]
    async fn test_lookup_finishes_when_the_client_is_gone() {
        let up = Fake::start(Mode::Answer, MS * 100).await;
        let r = resolver(1000, 2000, 500);
        let ups = [up.upstream()];
        assert!(tokio::time::timeout(MS * 20, ask(&r, 1, "gone.test.", &ups)).await.is_err());
        tokio::time::sleep(MS * 300).await;
        assert_eq!(ask(&r, 2, "gone.test.", &ups).await.unwrap().1, Source::Cache);
    }

    /// Cache an answer, then let it expire.
    async fn cached_then_expired(r: &Arc<Resolver>, up: &Fake) {
        up.ttl.store(1, Ordering::SeqCst);
        ask(r, 1, "stale.test.", &[up.upstream()]).await.unwrap();
        tokio::time::sleep(MS * 1100).await;
    }

    #[tokio::test]
    async fn test_stale_answer_when_upstreams_fail() {
        let up = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(200, 400, 1000);
        cached_then_expired(&r, &up).await;

        up.set(Mode::ServFail, Duration::ZERO);
        let (m, source) = ask(&r, 5, "stale.test.", &[up.upstream()]).await.unwrap();
        assert_eq!((source, m.metadata.id, m.answers[0].ttl), (Source::Stale, 5, STALE_TTL));

        // Upstreams just failed: the next client is answered without them.
        let asked = up.asked();
        assert_eq!(ask(&r, 6, "stale.test.", &[up.upstream()]).await.unwrap().1, Source::Stale);
        assert_eq!(up.asked(), asked);

        // A name never seen before has nothing to fall back on.
        let (m, _) = ask(&r, 7, "new.test.", &[up.upstream()]).await.unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        up.set(Mode::Silent, Duration::ZERO);
        assert!(ask(&r, 8, "new.test.", &[up.upstream()]).await.is_none());
    }

    #[tokio::test]
    async fn test_slow_upstream_serves_stale_then_refreshes() {
        let up = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(1000, 2000, 100);
        cached_then_expired(&r, &up).await;

        up.set(Mode::Answer, MS * 300);
        up.ttl.store(300, Ordering::SeqCst);
        let start = Instant::now();
        assert_eq!(ask(&r, 2, "stale.test.", &[up.upstream()]).await.unwrap().1, Source::Stale);
        assert!(start.elapsed() < MS * 250, "took {:?}", start.elapsed());
        // The lookup went on in the background and refreshed the cache.
        tokio::time::sleep(MS * 400).await;
        assert_eq!(ask(&r, 3, "stale.test.", &[up.upstream()]).await.unwrap().1, Source::Cache);
    }

    #[tokio::test]
    async fn test_expired_answer_is_refreshed_when_upstream_works() {
        let up = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(1000, 2000, 500);
        cached_then_expired(&r, &up).await;
        assert_eq!(ask(&r, 2, "stale.test.", &[up.upstream()]).await.unwrap().1, Source::Upstream);
    }

    #[tokio::test]
    async fn test_servfail_moves_on_to_the_next_upstream() {
        let bad = Fake::start(Mode::ServFail, Duration::ZERO).await;
        let good = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(500, 1000, 500);
        let (m, _) = ask(&r, 1, "next.test.", &[bad.upstream(), good.upstream()]).await.unwrap();
        assert_eq!((m.metadata.response_code, m.answers.len()), (ResponseCode::NoError, 1));
        // When no upstream does better, the client gets the failure.
        let (m, _) = ask(&r, 2, "all.test.", &[bad.upstream(), bad.upstream()]).await.unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
    }

    // A silent upstream (whose TCP port may be silent too) must leave time
    // for the next one, and all together must respect the overall deadline.
    #[tokio::test]
    async fn test_silent_upstream_fails_over_within_budget() {
        let dead = Fake::start(Mode::Silent, Duration::ZERO).await;
        let good = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(200, 2000, 500);
        assert!(ask(&r, 1, "failover.test.", &[dead.upstream(), good.upstream()]).await.is_some());

        let r = resolver(1000, 300, 500);
        let start = Instant::now();
        assert!(ask(&r, 1, "deadline.test.", &[dead.upstream(), dead.upstream()]).await.is_none());
        assert!(start.elapsed() < MS * 900, "took {:?}", start.elapsed());
    }
}
