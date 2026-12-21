// =============================================================================
// Resolver - cache, shared upstream lookups and stale answers
// =============================================================================
//   - Identical questions asked at the same time share one upstream lookup
//   - Answers about to expire are refreshed in the background when used
//   - When upstreams fail or are slow, an expired answer is served instead
//     of an error (RFC 8767)

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use foldhash::fast::RandomState;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tracing::debug;

use crate::config::DnsUpstream;
use crate::dns::cache::{CacheKey, DnsCache};
use crate::dns::forwarder::DnsForwarder;
use crate::dns::wire::{self, Answer, Query, Ttl};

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
/// The same while a newer answer is on its way: soon asked for again.
const REFRESHING_TTL: u32 = 5;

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
    #[cfg(test)]
    Cache,
    Upstream,
    Stale,
}

/// Result of a finished lookup; `None` when no upstream answered.
type Outcome = Option<Arc<Answer>>;

pub struct Resolver {
    cache: Arc<DnsCache>,
    forwarder: DnsForwarder,
    timing: Timing,
    in_flight: DashMap<CacheKey, watch::Receiver<Option<Outcome>>, RandomState>,
    /// Lookups may be started from threads outside the runtime.
    runtime: Handle,
}

/// A lookup others can wait for.
struct Lookup {
    guard: InFlight,
    result: watch::Sender<Option<Outcome>>,
}

enum Joined {
    Running(watch::Receiver<Option<Outcome>>),
    New(Lookup),
}

impl Lookup {
    async fn run(self, upstreams: Vec<DnsUpstream>) -> Outcome {
        let outcome = self.guard.resolver.ask_upstreams(&self.guard.key, upstreams).await;
        // The answer is in the cache before the entry goes away, so a query
        // arriving in between finds one or the other.
        drop(self.guard);
        let _ = self.result.send(Some(outcome.clone()));
        outcome
    }
}

/// An error, as when the lookup died without a result, counts as no answer.
async fn wait_for(mut result: watch::Receiver<Option<Outcome>>) -> Outcome {
    result.wait_for(|v| v.is_some()).await.ok().and_then(|v| v.clone().flatten())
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
    /// Must be called within a tokio runtime.
    pub fn new(cache: Arc<DnsCache>, forwarder: DnsForwarder, timing: Timing) -> Self {
        Self { cache, forwarder, timing, in_flight: DashMap::default(), runtime: Handle::current() }
    }

    /// Append the answer to `query` to `out` if the cache has one: a fresh
    /// one, or one that expired no longer than `serve_stale` ago or could not
    /// be refreshed just now. Returns `None` if there was none, else whether
    /// the caller should `refresh` it.
    pub fn answer_from_cache(
        &self,
        key: &[u8],
        query: &Query,
        now: Instant,
        serve_stale: Duration,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Option<bool> {
        self.cache.with(key, now, |entry| {
            let ttl = match entry.expired_for(now) {
                None => Ttl::Aged(entry.age(now).as_secs() as u32),
                Some(late) if late <= serve_stale => Ttl::Fixed(REFRESHING_TTL),
                // Upstreams just failed for this name: don't make every
                // client wait for them to fail again.
                Some(_) if entry.refresh_failed_recently(now) => Ttl::Fixed(STALE_TTL),
                Some(_) => return None,
            };
            entry.answer.write_for(query, ttl, limit, out);
            Some(entry.claim_refresh(now))
        })?
    }

    /// Fetch a newer answer in the background.
    pub fn refresh(self: &Arc<Self>, key: &[u8], upstreams: impl FnOnce() -> Vec<DnsUpstream>) {
        if let Joined::New(lookup) = self.join_lookup(key.into()) {
            self.runtime.spawn(lookup.run(upstreams()));
        }
    }

    /// Ask `upstreams`, waiting for the answer. Returns `None` when nothing
    /// can be answered (the caller sends SERVFAIL). Run this in a task of its
    /// own: other clients may be waiting for the same lookup.
    pub async fn resolve(
        self: &Arc<Self>,
        key: &[u8],
        upstreams: impl FnOnce() -> Vec<DnsUpstream>,
    ) -> Option<(Arc<Answer>, Ttl, Source)> {
        let stale = self.cache.with(key, Instant::now(), |entry| entry.answer.clone());
        let lookup = self.join_lookup(key.into());
        let Some(stale) = stale else {
            let answer = match lookup {
                Joined::Running(result) => wait_for(result).await,
                Joined::New(lookup) => lookup.run(upstreams()).await,
            };
            return answer.map(|a| (a, Ttl::Aged(0), Source::Upstream));
        };
        let result = match lookup {
            Joined::Running(result) => result,
            Joined::New(lookup) => {
                let result = lookup.result.subscribe();
                self.runtime.spawn(lookup.run(upstreams()));
                result
            }
        };
        match tokio::time::timeout(self.timing.stale_delay, wait_for(result)).await {
            Ok(Some(fresh)) if !fresh.is_failure() => Some((fresh, Ttl::Aged(0), Source::Upstream)),
            _ => Some((stale, Ttl::Fixed(STALE_TTL), Source::Stale)),
        }
    }

    /// The running lookup for `key`, or a new one, which the caller must run.
    fn join_lookup(self: &Arc<Self>, key: CacheKey) -> Joined {
        match self.in_flight.entry(key.clone()) {
            Entry::Occupied(running) => Joined::Running(running.get().clone()),
            Entry::Vacant(slot) => {
                let (result, receiver) = watch::channel(None);
                slot.insert(receiver);
                Joined::New(Lookup { guard: InFlight { resolver: self.clone(), key }, result })
            }
        }
    }

    /// Ask upstream and store the answer.
    async fn ask_upstreams(&self, key: &CacheKey, upstreams: Vec<DnsUpstream>) -> Outcome {
        // The ID is random: that is what makes answers hard to spoof.
        let query = wire::upstream_query(key, rand::random());
        let answer = self.forward_attempt(&query, upstreams, self.timing.per_attempt, self.timing.overall).await;
        match &answer {
            Some(answer) if !answer.is_failure() => self.cache.insert(key.clone(), answer.clone()),
            _ => self.cache.mark_refresh_failed(key),
        }
        answer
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
        query: &[u8],
        upstreams: Vec<DnsUpstream>,
        per_attempt: Duration,
        overall: Duration,
    ) -> Outcome {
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
            match answer.map(|r| r.map(Answer::new)) {
                Ok(Ok(Some(answer))) if answer.is_failure() => {
                    debug!("Upstream {} answered with a failure in {:?}", upstream_label(upstream), start.elapsed());
                    failure = Some(Arc::new(answer));
                }
                Ok(Ok(Some(answer))) => {
                    debug!("Upstream {} answered in {:?}", upstream_label(upstream), start.elapsed());
                    return Some(Arc::new(answer));
                }
                Ok(Ok(None)) => {
                    debug!("Upstream {} sent a malformed answer", upstream_label(upstream));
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

    use hickory_proto::op::{Message, OpCode, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use tokio::net::UdpSocket;

    use crate::dns::dot::DotManager;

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

    async fn ask_with(
        r: &Arc<Resolver>, id: u16, name: &str, ups: &[DnsUpstream], serve_stale: Duration,
    ) -> Option<(Message, Source)> {
        let msg = query(id, name).to_vec().unwrap();
        let q = Query::parse(&msg).unwrap();
        let mut out = Vec::new();
        let ups = || ups.to_vec();
        let cached = r.answer_from_cache(&q.key(), &q, Instant::now(), serve_stale, 4096, &mut out);
        let source = if let Some(refresh) = cached {
            if refresh {
                r.refresh(&q.key(), ups);
            }
            Source::Cache
        } else {
            let (answer, ttl, source) = r.resolve(&q.key(), ups).await?;
            answer.write_for(&q, ttl, 4096, &mut out);
            source
        };
        Some((Message::from_vec(&out).unwrap(), source))
    }

    async fn ask(r: &Arc<Resolver>, id: u16, name: &str, ups: &[DnsUpstream]) -> Option<(Message, Source)> {
        ask_with(r, id, name, ups, Duration::ZERO).await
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
    async fn test_aborted_lookup_does_not_block_the_name() {
        let up = Fake::start(Mode::Answer, MS * 100).await;
        let r = resolver(1000, 2000, 500);
        let ups = [up.upstream()];
        assert!(tokio::time::timeout(MS * 20, ask(&r, 1, "gone.test.", &ups)).await.is_err());
        assert!(r.in_flight.is_empty());
        assert_eq!(ask(&r, 2, "gone.test.", &ups).await.unwrap().1, Source::Upstream);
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
        let (m, _) = ask(&r, 6, "stale.test.", &[up.upstream()]).await.unwrap();
        assert_eq!((m.answers[0].ttl, up.asked()), (STALE_TTL, asked));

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

    #[tokio::test]
    async fn test_expired_answer_is_served_while_it_is_refreshed() {
        let up = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(1000, 2000, 500);
        cached_then_expired(&r, &up).await;
        up.set(Mode::Answer, MS * 100);
        up.ttl.store(300, Ordering::SeqCst);

        let hour = Duration::from_secs(3600);
        let start = Instant::now();
        for i in 0..20 {
            let (m, source) = ask_with(&r, i, "stale.test.", &[up.upstream()], hour).await.unwrap();
            assert_eq!((source, m.answers[0].ttl), (Source::Cache, REFRESHING_TTL));
        }
        assert!(start.elapsed() < MS * 90, "nobody waited for the upstream");
        tokio::time::sleep(MS * 250).await;
        assert_eq!(up.asked(), 2, "one refresh for all of them");
        let (m, _) = ask_with(&r, 1, "stale.test.", &[up.upstream()], hour).await.unwrap();
        assert!(m.answers[0].ttl > 200);
    }

    #[tokio::test]
    async fn test_popular_answer_is_refreshed_before_it_expires() {
        let up = Fake::start(Mode::Answer, Duration::ZERO).await;
        let r = resolver(1000, 2000, 500);
        up.ttl.store(2, Ordering::SeqCst);
        let ups = [up.upstream()];
        ask(&r, 1, "popular.test.", &ups).await.unwrap();
        tokio::time::sleep(MS * 1850).await;
        assert_eq!(up.asked(), 1);
        assert_eq!(ask(&r, 2, "popular.test.", &ups).await.unwrap().1, Source::Cache);
        // Past the first answer's life, the second one is there already.
        tokio::time::sleep(MS * 300).await;
        assert_eq!(ask(&r, 3, "popular.test.", &ups).await.unwrap().1, Source::Cache);
        assert_eq!(up.asked(), 2);
    }
}
