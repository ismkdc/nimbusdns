// =============================================================================
// Query Router - decides how each query is answered
// =============================================================================
// Most queries (blocked, cached) are answered by `Batch::answer`, which never
// waits. The rest go through `QueryRouter::look_up`.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use foldhash::fast::RandomState;
use parking_lot::RwLockReadGuard;
use tracing::{debug, warn};

use crate::AppState;
use crate::blocking::{BlockingEngine, BlockingLists};
use crate::config::{BlockingMode, DnsUpstream};
use crate::database::{QueryStatus, StoredQuery};
use crate::dns::cache::DnsCache;
use crate::dns::dot::DotManager;
use crate::dns::forwarder::DnsForwarder;
use crate::dns::resolver::{Resolver, Source, Timing};
use crate::dns::wire::{self, Invalid, Query};
use crate::over_time::Counts;

/// How a query reached us; decides how long the answer may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    fn limit(self, query: &Query) -> usize {
        match self {
            Self::Udp => query.udp_limit(),
            Self::Tcp => u16::MAX as usize,
        }
    }
}

/// What `Batch::answer` did with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The answer is in the buffer.
    Answered,
    /// No answer must be sent.
    Ignored,
    /// Only `QueryRouter::look_up` can answer it.
    NeedsLookup,
}

/// Routes and processes DNS queries
pub struct QueryRouter {
    state: Arc<AppState>,
    resolver: Arc<Resolver>,
    rate_limiter: RateLimiter,
    blocking: Arc<BlockingEngine>,
    /// Queries that did not fit into the query log since the last warning.
    unlogged: AtomicU64,
}

/// Settings that can change at runtime, read once per batch.
#[derive(Clone, Copy)]
struct Settings {
    blocking_mode: BlockingMode,
    blocking_ip: IpAddr,
    rate_limit: u32,
    serve_stale: Duration,
    query_log: bool,
}

/// Queries that arrived together. Locks, clocks and counters are dealt with
/// once for all of them. Must not be kept across an await.
pub struct Batch<'a> {
    router: &'a QueryRouter,
    settings: Settings,
    lists: RwLockReadGuard<'a, BlockingLists>,
    now: Instant,
    timestamp: i64,
    counts: Counts,
}

impl QueryRouter {
    pub fn new(
        state: Arc<AppState>,
        cache: Arc<DnsCache>,
        dot_manager: Arc<DotManager>,
        blocking: Arc<BlockingEngine>,
    ) -> Self {
        let forwarder = DnsForwarder::new(dot_manager);
        Self {
            state,
            resolver: Arc::new(Resolver::new(cache, forwarder, Timing::default())),
            rate_limiter: RateLimiter::default(),
            blocking,
            unlogged: AtomicU64::new(0),
        }
    }

    pub fn batch(&self) -> Batch<'_> {
        let settings = {
            let dns = &self.state.config.read().dns;
            Settings {
                blocking_mode: dns.blocking_mode,
                blocking_ip: dns.blocking_ip,
                rate_limit: dns.rate_limit,
                serve_stale: Duration::from_secs(dns.serve_stale),
                query_log: dns.query_log,
            }
        };
        Batch {
            router: self,
            settings,
            lists: self.blocking.read(),
            now: Instant::now(),
            timestamp: chrono::Utc::now().timestamp(),
            counts: Counts::default(),
        }
    }

    fn upstreams(&self) -> Vec<DnsUpstream> {
        self.state.config.read().dns.upstreams.clone()
    }

    /// Answer a packet for which `Batch::answer` said `NeedsLookup`.
    pub async fn look_up(&self, packet: &[u8], client: IpAddr, transport: Transport) -> Vec<u8> {
        let start = Instant::now();
        let mut out = Vec::with_capacity(512);
        let Ok(query) = Query::parse(packet) else { return out };
        let key = query.key();
        let status = match self.resolver.resolve(&key, || self.upstreams()).await {
            Some((answer, ttl, source)) => {
                answer.write_for(&query, ttl, transport.limit(&query), &mut out);
                if source == Source::Upstream { QueryStatus::Forwarded } else { QueryStatus::Cached }
            }
            None => {
                warn!("All upstreams failed for {} from {}", wire::key_domain(&key, &mut [0; 255]), client);
                query.reply(wire::SERVFAIL, None, &mut out);
                QueryStatus::Servfail
            }
        };
        let timestamp = chrono::Utc::now().timestamp();
        let mut counts = Counts::default();
        counts.add(status);
        self.state.over_time.record(timestamp, &counts);
        if self.state.config.read().dns.query_log {
            self.log(timestamp, &key, client, status, start.elapsed());
        }
        out
    }

    fn log(&self, timestamp: i64, key: &[u8], client: IpAddr, status: QueryStatus, elapsed: Duration) {
        let Some(writer) = &self.state.db_writer else { return };
        // Under more load than the database can take, entries are dropped
        // rather than slowing down answers.
        let stored = writer.store(|| StoredQuery {
            timestamp,
            domain: format!("{}.", wire::key_domain(key, &mut [0; 255])),
            client: Some(client.to_string()),
            forward: None,
            query_type: i32::from(u16::from_be_bytes([key[0], key[1]])),
            status,
            reply_time: None,
            reply_type: 0,
            flags: 0,
            interface: None,
            elapsed_ms: Some(elapsed.as_millis() as i64),
            adlist_id: None,
            cache_id: None,
            regex_id: None,
            upstream_id: None,
        });
        if !stored {
            self.unlogged.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Periodic upkeep (every minute).
    pub fn maintain(&self) {
        self.rate_limiter.cleanup(Instant::now());
        let unlogged = self.unlogged.swap(0, Ordering::Relaxed);
        if unlogged > 0 {
            warn!("{} queries are missing from the query log: more than the database can store", unlogged);
        }
    }
}

impl Batch<'_> {
    /// Answer `packet` into `out` (which must be empty), if that is possible
    /// without waiting.
    pub fn answer(&mut self, packet: &[u8], client: IpAddr, transport: Transport, out: &mut Vec<u8>) -> Outcome {
        let query = match Query::parse(packet) {
            Ok(query) => query,
            Err(Invalid::Ignore) => return Outcome::Ignored,
            Err(Invalid::Answer(rcode)) => {
                wire::header_only(packet, rcode, out);
                return Outcome::Answered;
            }
        };
        let key = query.key();
        let settings = &self.settings;

        match self.router.rate_limiter.check(client, self.now, settings.rate_limit) {
            RateDecision::Allowed => {}
            limited => {
                query.reply(wire::REFUSED, None, out);
                // Count and log only the first refused query of each window.
                // With all of them, one flooding client would push hundreds
                // of thousands of rows a second into the query log, which is
                // the load rate limiting exists to shed.
                if limited == RateDecision::LimitedFirst {
                    debug!("Rate limited: {}", client);
                    self.record(&key, client, QueryStatus::RateLimited);
                }
                return Outcome::Answered;
            }
        }

        if settings.blocking_mode != BlockingMode::Disabled
            && self.lists.is_blocked(wire::key_domain(&key, &mut [0; 255]))
        {
            let (rcode, address) = match settings.blocking_mode {
                BlockingMode::Null => (0, query.blocked_address(None)),
                BlockingMode::Ip => (0, query.blocked_address(Some(settings.blocking_ip))),
                BlockingMode::Nxdomain => (wire::NXDOMAIN, None),
                BlockingMode::Refused => (wire::REFUSED, None),
                BlockingMode::Nodata | BlockingMode::Disabled => (0, None),
            };
            query.reply(rcode, address, out);
            self.record(&key, client, QueryStatus::Blocked);
            return Outcome::Answered;
        }

        let (router, limit) = (self.router, transport.limit(&query));
        let cached = router.resolver.answer_from_cache(&key, &query, self.now, settings.serve_stale, limit, out);
        if let Some(refresh) = cached {
            if refresh {
                router.resolver.refresh(&key, || router.upstreams());
            }
            self.record(&key, client, QueryStatus::Cached);
            return Outcome::Answered;
        }
        Outcome::NeedsLookup
    }

    fn record(&mut self, key: &[u8], client: IpAddr, status: QueryStatus) {
        self.counts.add(status);
        if self.settings.query_log {
            self.router.log(self.timestamp, key, client, status, Duration::ZERO);
        }
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        self.router.state.over_time.record(self.timestamp, &self.counts);
    }
}

// =============================================================================
// Rate Limiter
// =============================================================================

/// Counts the queries of each client in windows of one second.
#[derive(Default)]
struct RateLimiter {
    clients: DashMap<IpAddr, (u32, Instant), RandomState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateDecision {
    Allowed,
    /// First query refused in this window (log it).
    LimitedFirst,
    /// Further refused queries in the same window (don't log).
    Limited,
}

impl RateLimiter {
    fn check(&self, client: IpAddr, now: Instant, max_qps: u32) -> RateDecision {
        let mut entry = self.clients.entry(client).or_insert((0, now));
        let (count, since) = &mut *entry;
        if now.saturating_duration_since(*since) > Duration::from_secs(1) {
            (*count, *since) = (0, now);
        }
        *count = count.saturating_add(1);
        match (*count).cmp(&max_qps.saturating_add(1)) {
            std::cmp::Ordering::Less => RateDecision::Allowed,
            std::cmp::Ordering::Equal => RateDecision::LimitedFirst,
            std::cmp::Ordering::Greater => RateDecision::Limited,
        }
    }

    fn cleanup(&self, now: Instant) {
        self.clients.retain(|_, (_, since)| now.saturating_duration_since(*since) < Duration::from_secs(2));
    }
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::config::{Config, DatabaseConfig, DnsConfig};
    use hickory_proto::op::{Message, OpCode, Query as Question, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::SocketAddr;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// Answers `10.9.9.9` with the flags of an authoritative server.
    async fn fake_upstream() -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let Ok(q) = Message::from_vec(&buf[..n]) else { continue };
                let mut r = Message::response(q.metadata.id, OpCode::Query);
                r.metadata.authoritative = true; // the router must clear this
                for query in &q.queries {
                    r.add_query(query.clone());
                    r.add_answer(Record::from_rdata(query.name().clone(), 300, RData::A("10.9.9.9".parse().unwrap())));
                }
                let _ = sock.send_to(&r.to_vec().unwrap(), from).await;
            }
        });
        addr
    }

    pub async fn test_router(change: impl FnOnce(&mut DnsConfig)) -> Arc<QueryRouter> {
        let up = fake_upstream().await;
        let mut dns = DnsConfig {
            upstreams: vec![DnsUpstream::Plain { address: up.ip(), port: up.port() }],
            ..Default::default()
        };
        change(&mut dns);
        let cfg = Config {
            dns,
            database: DatabaseConfig {
                gravity_db: ":memory:".into(),
                nimbus_db: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let db = crate::database::Database::open(&cfg.database).unwrap();
        db.gravity.add_gravity_domain("ads.example.com").unwrap();
        let state = Arc::new(AppState::new(cfg, db));
        let blocking = Arc::new(BlockingEngine::load(&state.database.gravity, &state.config.read()).unwrap());
        Arc::new(QueryRouter::new(state, Arc::new(DnsCache::new(100)), Arc::new(DotManager::new()), blocking))
    }

    pub fn query_wire(name: &str, id: u16) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(Question::query(Name::from_ascii(name).unwrap(), RecordType::A));
        m.to_vec().unwrap()
    }

    fn answer_now(router: &QueryRouter, packet: &[u8]) -> (Outcome, Option<Message>) {
        let mut out = Vec::new();
        let outcome = router.batch().answer(packet, CLIENT, Transport::Udp, &mut out);
        (outcome, Message::from_vec(&out).ok())
    }

    #[tokio::test]
    async fn test_forwarded_answers_are_recursive_not_authoritative() {
        // As a forwarder we must report RA=1 and AA=0 whatever the upstream
        // says, also when the answer comes from cache.
        let router = test_router(|_| {}).await;
        let packet = query_wire("flags.example.", 11);
        assert_eq!(answer_now(&router, &packet).0, Outcome::NeedsLookup);
        let first = Message::from_vec(&router.look_up(&packet, CLIENT, Transport::Udp).await).unwrap();
        let (outcome, cached) = answer_now(&router, &packet);
        assert_eq!(outcome, Outcome::Answered);
        for r in [first, cached.unwrap()] {
            assert!(r.metadata.recursion_available && !r.metadata.authoritative);
            assert_eq!((r.metadata.id, r.answers.len()), (11, 1));
        }
        let snap = router.state.over_time.get_snapshot();
        assert_eq!((snap.total_queries, snap.forwarded_queries, snap.cached_queries), (2, 1, 1));
    }

    #[tokio::test]
    async fn test_blocking_modes() {
        let ip = "192.0.2.1";
        for (mode, code, address) in [
            (BlockingMode::Null, ResponseCode::NoError, Some("0.0.0.0")),
            (BlockingMode::Ip, ResponseCode::NoError, Some(ip)),
            (BlockingMode::Nxdomain, ResponseCode::NXDomain, None),
            (BlockingMode::Refused, ResponseCode::Refused, None),
            (BlockingMode::Nodata, ResponseCode::NoError, None),
        ] {
            let router = test_router(|dns| {
                dns.blocking_mode = mode;
                dns.blocking_ip = ip.parse().unwrap();
            })
            .await;
            let (outcome, m) = answer_now(&router, &query_wire("Ads.Example.com.", 1));
            let m = m.unwrap();
            assert_eq!((outcome, m.metadata.response_code), (Outcome::Answered, code), "{mode:?}");
            assert_eq!(m.answers.first().map(|r| r.data.to_string()).as_deref(), address, "{mode:?}");
            assert_eq!(router.state.over_time.get_snapshot().blocked_queries, 1);
            // Turned off at runtime, it takes effect at once.
            router.state.config.write().dns.blocking_mode = BlockingMode::Disabled;
            assert_eq!(answer_now(&router, &query_wire("ads.example.com.", 1)).0, Outcome::NeedsLookup);
        }
    }

    #[tokio::test]
    async fn test_responses_are_ignored_and_bad_queries_refused() {
        let router = test_router(|_| {}).await;
        let mut packet = query_wire("x.example.", 1);
        packet[2] |= 0x80;
        assert_eq!(answer_now(&router, &packet).0, Outcome::Ignored);
        let (_, m) = answer_now(&router, &query_wire("x.example.", 1)[..20]);
        assert_eq!(m.unwrap().metadata.response_code, ResponseCode::FormErr);
    }

    #[tokio::test]
    async fn test_rate_limit_can_change_at_runtime() {
        let router = test_router(|dns| dns.rate_limit = 2).await;
        let packet = query_wire("ads.example.com.", 1);
        let code = || answer_now(&router, &packet).1.unwrap().metadata.response_code;
        assert_eq!([code(), code()], [ResponseCode::NoError; 2]);
        assert_eq!([code(), code()], [ResponseCode::Refused; 2]);
        assert_eq!(router.state.over_time.get_snapshot().total_queries, 3, "refusals count once");
        router.state.config.write().dns.rate_limit = 100;
        assert_eq!(code(), ResponseCode::NoError);
    }

    #[test]
    fn test_rate_limiter() {
        let limiter = RateLimiter::default();
        let now = Instant::now();
        let decisions: Vec<_> = (0..1000).map(|_| limiter.check(CLIENT, now, 3)).collect();
        assert_eq!(decisions[..3], [RateDecision::Allowed; 3]);
        assert_eq!(decisions[3], RateDecision::LimitedFirst);
        assert!(decisions[4..].iter().all(|d| *d == RateDecision::Limited));
        // Other clients and the next second are not affected.
        assert_eq!(limiter.check([10, 0, 0, 2].into(), now, 3), RateDecision::Allowed);
        let later = now + Duration::from_millis(1100);
        let decisions: Vec<_> = (0..4).map(|_| limiter.check(CLIENT, later, 3)).collect();
        assert_eq!(decisions[2..], [RateDecision::Allowed, RateDecision::LimitedFirst]);
        limiter.cleanup(later + Duration::from_secs(1));
        assert_eq!(limiter.clients.len(), 1);
    }
}
