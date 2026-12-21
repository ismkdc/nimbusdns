// =============================================================================
// Query Router
// =============================================================================

use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{
    Message, OpCode, ResponseCode,
};
use hickory_proto::rr::{RecordType, RData};
use tracing::{warn, debug};

use crate::AppState;
use crate::config::BlockingMode;
use crate::blocking::BlockingEngine;
use crate::database::StoredQuery;

use crate::dns::cache::{CacheKey, DnsCache};
use crate::dns::dot::DotManager;
use crate::dns::forwarder::DnsForwarder;
use crate::dns::resolver::{Resolver, Source, Timing};

/// Query result
#[derive(Debug)]
pub enum QueryResult {
    Response(Vec<u8>),
    ServerFailure,
    Refused,
}

/// Routes and processes DNS queries
pub struct QueryRouter {
    state: Arc<AppState>,
    resolver: Arc<Resolver>,
    rate_limiter: RateLimiter,
    blocking: Arc<BlockingEngine>,
}

impl QueryRouter {
    pub fn new(
        state: Arc<AppState>,
        cache: Arc<DnsCache>,
        dot_manager: Arc<DotManager>,
        blocking: Arc<BlockingEngine>,
    ) -> Self {
        let rate_limit = state.config.read().dns.rate_limit;
        let forwarder = DnsForwarder::new(dot_manager);
        Self {
            state,
            resolver: Arc::new(Resolver::new(cache, forwarder, Timing::default())),
            rate_limiter: RateLimiter::new(rate_limit),
            blocking,
        }
    }

    pub async fn route(&self, query: Message, client_addr: std::net::SocketAddr) -> QueryResult {
        let start = Instant::now();
        let id = query.metadata.id;

        let question = match query.queries.first() {
            Some(q) => q,
            None => return make_error_response(id, &query, ResponseCode::FormErr),
        };

        let domain = question.name().to_utf8();
        let qtype = question.query_type();

        debug!("Query: {} {} from {} (id={})", domain, qtype, client_addr, id);

        // Snapshot the live config values once per query — one read lock
        // instead of a separate read per lookup below. Values are still read
        // fresh on every query, so runtime changes (API / SIGHUP) take effect.
        let (blocking_mode, blocking_ip, query_log) = {
            let cfg = self.state.config.read();
            (cfg.dns.blocking_mode, cfg.dns.blocking_ip, cfg.dns.query_log)
        };

        // 1. Rate limiting
        match self.rate_limiter.check(&client_addr) {
            RateDecision::Allowed => {}
            limited => {
                debug!("Rate limited: {} from {}", domain, client_addr);
                // Log only the first refused query of each window (status 7,
                // so stats still show the client was limited). Logging every
                // refused query would let one flooding client push hundreds
                // of thousands of rows a second into the query log, which is
                // exactly the load rate limiting exists to shed.
                if limited == RateDecision::LimitedFirst {
                    self.log_query(query_log, id, &domain, qtype, &client_addr, 7, start.elapsed());
                }
                return make_error_response(id, &query, ResponseCode::Refused);
            }
        }

        // 2. Blocking check - in-memory (no SQLite per query)
        // Skip entirely when blocking is disabled (mode == Disabled)
        if blocking_applies(blocking_mode) && self.blocking.is_blocked(&domain) {
            debug!("Blocked: {}", domain);
            let response = make_blocked_response(id, &query, blocking_mode, qtype, blocking_ip);
            self.log_query(query_log, id, &domain, qtype, &client_addr, 1, start.elapsed());
            return response;
        }

        // 3. Cache, then upstream
        let key = CacheKey {
            domain: domain.to_lowercase(),
            qtype: qtype.into(),
            qclass: question.query_class().into(),
            dnssec_ok: query.edns.as_ref().map(|e| e.flags().dnssec_ok).unwrap_or(false),
            checking_disabled: query.metadata.checking_disabled,
        };
        let upstreams = || self.state.config.read().dns.upstreams.clone();
        match self.resolver.resolve(key, &query, upstreams).await {
            Some((bytes, source)) => {
                debug!("Answered {} {} from {:?} in {:?}", domain, qtype, source, start.elapsed());
                let status = if source == Source::Upstream { 3 } else { 2 };
                self.log_query(query_log, id, &domain, qtype, &client_addr, status, start.elapsed());
                QueryResult::Response(bytes)
            }
            None => {
                warn!("All upstreams failed for {} {} from {}", domain, qtype, client_addr);
                self.log_query(query_log, id, &domain, qtype, &client_addr, 5, start.elapsed());
                make_error_response(id, &query, ResponseCode::ServFail)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn log_query(&self, query_log: bool, _id: u16, domain: &str, qtype: RecordType, client: &std::net::SocketAddr, status: i32, elapsed: Duration) {
        let stored = StoredQuery {
            timestamp: chrono::Utc::now().timestamp(),
            domain: domain.to_string(),
            client: Some(client.ip().to_string()),
            forward: None,
            query_type: u16::from(qtype) as i32, // Fix: was `id as i32` (wrong!)
            status: crate::database::QueryStatus::from_i32(status),
            reply_time: None,
            reply_type: 0,
            flags: 0,
            interface: None,
            elapsed_ms: Some(elapsed.as_millis() as i64),
            adlist_id: None,
            cache_id: None,
            regex_id: None,
            upstream_id: None,
        };
        // Store query via background writer (if query_log is enabled)
        if query_log {
            if let Some(ref writer) = self.state.db_writer {
                if let Err(e) = writer.store(stored) {
                    // Queue full (backpressure) or writer stopped — the query
                    // log entry is dropped. Warn (not debug) so silent data
                    // loss under high QPS is visible in logs.
                    warn!("Failed to queue query (dropped from log): {}", e);
                }
            } else {
                // Fallback: direct DB write (blocking)
                if let Err(e) = self.state.database.nimbus_db.store_query(stored) {
                    warn!("Failed to store query: {}", e);
                }
            }
        }

        // Record in overTime for real-time stats
        let qs = crate::database::QueryStatus::from_i32(status);
        self.state.over_time.record_query(
            chrono::Utc::now().timestamp(),
            Some(&client.ip().to_string()),
            qs,
        );
    }
}

/// Whether blocking should be applied for the given mode.
/// When `Disabled`, blocked domains are forwarded normally instead of
/// being answered with a blocking response.
fn blocking_applies(mode: BlockingMode) -> bool {
    mode != BlockingMode::Disabled
}

fn make_blocked_response(id: u16, query: &Message, mode: BlockingMode, qtype: RecordType, blocking_ip: std::net::IpAddr) -> QueryResult {
    let mut response = Message::error_msg(id, OpCode::Query, ResponseCode::NoError);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;

    for q in &query.queries {
        response.add_query(q.clone());
    }

    let domain_name = query.queries.first().map(|q| q.name().clone());

    let make_a_record = |name: hickory_proto::rr::Name| -> hickory_proto::rr::Record {
        hickory_proto::rr::Record::from_rdata(name, 2, RData::A(hickory_proto::rr::rdata::A::new(0, 0, 0, 0)))
    };
    let make_aaaa_record = |name: hickory_proto::rr::Name| -> hickory_proto::rr::Record {
        hickory_proto::rr::Record::from_rdata(name, 2, RData::AAAA(
            hickory_proto::rr::rdata::AAAA::new(0, 0, 0, 0, 0, 0, 0, 0),
        ))
    };

    match mode {
        BlockingMode::Null => {
            if qtype == RecordType::A {
                if let Some(ref name) = domain_name {
                    response.add_answer(make_a_record(name.clone()));
                }
            } else if qtype == RecordType::AAAA
                && let Some(ref name) = domain_name {
                    response.add_answer(make_aaaa_record(name.clone()));
                }
        }
        BlockingMode::Nxdomain => {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        BlockingMode::Refused => {
            response.metadata.response_code = ResponseCode::Refused;
        }
        BlockingMode::Nodata => {}
        BlockingMode::Ip => {
            if (qtype == RecordType::A || qtype == RecordType::AAAA)
                && let Some(ref name) = domain_name {
                    if qtype == RecordType::A {
                        match blocking_ip {
                            std::net::IpAddr::V4(ipv4) => {
                                let octets = ipv4.octets();
                                response.add_answer(hickory_proto::rr::Record::from_rdata(
                                    name.clone(), 2,
                                    RData::A(hickory_proto::rr::rdata::A::new(octets[0], octets[1], octets[2], octets[3])),
                                ));
                            }
                            std::net::IpAddr::V6(_) => {
                                // IPv6 blocking IP for A query - use NULL
                                response.add_answer(make_a_record(name.clone()));
                            }
                        }
                    } else {
                        match blocking_ip {
                            std::net::IpAddr::V6(ipv6) => {
                                let segments = ipv6.segments();
                                response.add_answer(hickory_proto::rr::Record::from_rdata(
                                    name.clone(), 2,
                                    RData::AAAA(hickory_proto::rr::rdata::AAAA::new(
                                        segments[0], segments[1], segments[2], segments[3],
                                        segments[4], segments[5], segments[6], segments[7],
                                    )),
                                ));
                            }
                            std::net::IpAddr::V4(_) => {
                                // IPv4 blocking IP for AAAA query - use NULL
                                response.add_answer(make_aaaa_record(name.clone()));
                            }
                        }
                    }
                }
        }
        BlockingMode::Disabled => {}
    }

    // Add EDNS0 OPT pseudo-record for DNSSEC OK and UDP payload size
    add_edns0(&mut response);

    match response.to_vec() {
        Ok(bytes) => QueryResult::Response(bytes),
        Err(_) => make_error_response(id, query, ResponseCode::ServFail),
    }
}

fn make_error_response(id: u16, query: &Message, rcode: ResponseCode) -> QueryResult {
    let mut response = Message::error_msg(id, OpCode::Query, rcode);
    // Echo the question(s) back so strict clients can match the response
    // (RFC 1035 §4.1.3 — the response question must mirror the query).
    for q in &query.queries {
        response.add_query(q.clone());
    }
    // Add EDNS0 OPT pseudo-record
    add_edns0(&mut response);
    match response.to_vec() {
        Ok(bytes) => QueryResult::Response(bytes),
        Err(_) => QueryResult::ServerFailure,
    }
}

/// If a response exceeds the client's max UDP payload, truncate it with TC
/// bit set. `client_max_payload` is the payload size the CLIENT advertised in
/// its EDNS OPT record (or 512 if it sent none, per RFC 6891). Using the
/// response's own EDNS value would be wrong: a client with a 512-byte buffer
/// would receive an oversized datagram that its kernel silently truncates,
/// producing a broken (non-TC) DNS response.
/// Uses hickory-proto's built-in `Message::truncate()` which keeps questions
/// and sets the TC (Truncated) bit. The client will retry over TCP.
pub fn truncate_if_needed(msg: &Message, client_max_payload: usize) -> Option<Vec<u8>> {
    let max_size = client_max_payload.max(512);
    if let Ok(bytes) = msg.to_vec()
        && bytes.len() <= max_size {
            return None; // No truncation needed
        }
    // Use hickory-proto's built-in truncation (sets TC bit, keeps questions)
    let truncated = msg.truncate();
    truncated.to_vec().ok()
}

/// Add EDNS0 OPT pseudo-record to a DNS message.
/// Sets DNSSEC OK bit and maximum UDP payload size (4096 bytes).
fn add_edns0(msg: &mut Message) {
    use hickory_proto::op::Edns;
    let mut edns = Edns::new();
    // Set maximum UDP payload size (RFC 6891)
    edns.set_max_payload(4096);
    // Set DNSSEC OK (DO) bit
    edns.set_dnssec_ok(true);
    // Set version to 0
    edns.set_version(0);
    msg.set_edns(edns);
}

// =============================================================================
// Rate Limiter
// =============================================================================

use dashmap::DashMap;

struct RateLimiter {
    max_qps: u32,
    clients: DashMap<std::net::IpAddr, (u32, Instant)>,
    /// Last cleanup time - stale entries removed periodically
    last_cleanup: parking_lot::Mutex<Instant>,
}

impl RateLimiter {
    fn new(max_qps: u32) -> Self {
        Self {
            max_qps,
            clients: DashMap::new(),
            last_cleanup: parking_lot::Mutex::new(Instant::now()),
        }
    }
    /// Whether `client` may send another query in the current one-second
    /// window. The first query over the limit in a window is reported as
    /// `LimitedFirst` so callers can log it once instead of per packet.
    fn check(&self, client: &std::net::SocketAddr) -> RateDecision {
        let ip = client.ip();
        let now = Instant::now();

        // Periodic cleanup of stale entries (every 60s)
        {
            let mut last = self.last_cleanup.lock();
            if now.duration_since(*last) > Duration::from_secs(60) {
                self.clients.retain(|_ip, (_count, seen)| {
                    now.duration_since(*seen) < Duration::from_secs(2)
                });
                *last = now;
            }
        }

        let mut entry = self.clients.entry(ip).or_insert_with(|| (0, now));
        if now.duration_since(entry.1) > Duration::from_secs(1) {
            *entry = (1, now);
            return RateDecision::Allowed;
        }
        entry.0 = entry.0.saturating_add(1);
        match entry.0.cmp(&(self.max_qps.saturating_add(1))) {
            std::cmp::Ordering::Less => RateDecision::Allowed,
            std::cmp::Ordering::Equal => RateDecision::LimitedFirst,
            std::cmp::Ordering::Greater => RateDecision::Limited,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateDecision {
    Allowed,
    /// First query refused in this window (log it).
    LimitedFirst,
    /// Further refused queries in the same window (don't log).
    Limited,
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::{Name, RecordType};

    fn query_a(domain: &str) -> Message {
        let mut msg = Message::query();
        msg.add_query(hickory_proto::op::Query::query(
            Name::from_utf8(domain).unwrap(),
            RecordType::A,
        ));
        msg
    }

    fn query_aaaa(domain: &str) -> Message {
        let mut msg = Message::query();
        msg.add_query(hickory_proto::op::Query::query(
            Name::from_utf8(domain).unwrap(),
            RecordType::AAAA,
        ));
        msg
    }

    fn decode_response(result: QueryResult) -> Message {
        match result {
            QueryResult::Response(bytes) => Message::from_vec(&bytes).unwrap(),
            _ => panic!("expected Response, got {:?}", result),
        }
    }

    // ── Test: blocking_applies respects Disabled mode ────────────────────
    #[test]
    fn test_blocking_applies_mode() {
        assert!(blocking_applies(BlockingMode::Null));
        assert!(blocking_applies(BlockingMode::Nxdomain));
        assert!(blocking_applies(BlockingMode::Refused));
        assert!(blocking_applies(BlockingMode::Nodata));
        assert!(blocking_applies(BlockingMode::Ip));
        assert!(!blocking_applies(BlockingMode::Disabled));
    }

    // ── Test: error responses echo the question (B13) ────────────────────
    #[test]
    fn test_error_response_echoes_question() {
        let q = query_a("echo.example.com");
        let result = make_error_response(42, &q, ResponseCode::ServFail);
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(resp.queries.len(), 1, "error response must echo the question");
        assert_eq!(
            resp.queries[0].name().to_utf8().trim_end_matches('.'),
            "echo.example.com"
        );
    }

    // ── Test: null + A → 0.0.0.0, NoError ────────────────────────────
    #[test]
    fn test_null_a() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1234, &q, BlockingMode::Null, RecordType::A,
            "0.0.0.0".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        // Should have one A answer with 0.0.0.0
        assert_eq!(resp.answers.len(), 1);
        let ans = &resp.answers[0];
        assert_eq!(ans.record_type(), RecordType::A);
        if let RData::A(a) = &ans.data {
            assert_eq!(a.0, std::net::Ipv4Addr::new(0, 0, 0, 0));
        } else {
            panic!("expected A record");
        }
    }

    // ── Test 27: Null + AAAA → :: ────────────────────────────────────────
    #[test]
    fn test_null_aaaa() {
        let q = query_aaaa("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Null, RecordType::AAAA,
            "::".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].record_type(), RecordType::AAAA);
    }

    // ── Test 28: NXDOMAIN code ───────────────────────────────────────────
    #[test]
    fn test_nxdomain() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Nxdomain, RecordType::A,
            "0.0.0.0".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(resp.answers.len(), 0);
    }

    // ── Test 29: Refused code ────────────────────────────────────────────
    #[test]
    fn test_refused() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Refused, RecordType::A,
            "0.0.0.0".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
    }

    // ── Test 30: Nodata → no answers, NoError ────────────────────────────
    #[test]
    fn test_nodata() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Nodata, RecordType::A,
            "0.0.0.0".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 0);
    }

    // ── Test 31: IP mode + A + v4 IP → that IP ──────────────────────────
    #[test]
    fn test_ip_a_v4() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Ip, RecordType::A,
            "192.0.2.1".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        if let RData::A(a) = &resp.answers[0].data {
            assert_eq!(a.0, std::net::Ipv4Addr::new(192, 0, 2, 1));
        } else {
            panic!("expected A record");
        }
    }

    // ── Test 32: IP mode + AAAA + v6 IP → that IP ─────────────────────────
    #[test]
    fn test_ip_aaaa_v6() {
        let q = query_aaaa("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Ip, RecordType::AAAA,
            "2001:db8::1".parse().unwrap(),
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        if let RData::AAAA(a) = &resp.answers[0].data {
            assert_eq!(a.0, std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        } else {
            panic!("expected AAAA record");
        }
    }

    // ── Test 33: IP mode + family mismatch (A query + v6 IP) → NULL ──────
    #[test]
    fn test_ip_family_mismatch_a_v6() {
        let q = query_a("blocked.test");
        let result = make_blocked_response(
            1, &q, BlockingMode::Ip, RecordType::A,
            "2001:db8::1".parse().unwrap(), // v6 IP, but query is A (v4)
        );
        let resp = decode_response(result);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        // Should fall back to NULL (0.0.0.0)
        assert_eq!(resp.answers.len(), 1);
        if let RData::A(a) = &resp.answers[0].data {
            assert_eq!(a.0, std::net::Ipv4Addr::new(0, 0, 0, 0));
        } else {
            panic!("expected A record (NULL fallback)");
        }
    }

    // ── RateLimiter: per-client QPS window ────────────────────────────────

    #[test]
    fn test_rate_limiter_allows_then_blocks_per_client() {
        let limiter = RateLimiter::new(2);
        let client: std::net::SocketAddr = "10.0.0.1:1234".parse().unwrap();
        assert_eq!(limiter.check(&client), RateDecision::Allowed, "1st within window");
        assert_eq!(limiter.check(&client), RateDecision::Allowed, "2nd within window");
        assert_ne!(limiter.check(&client), RateDecision::Allowed, "3rd within window must be limited");
        // A different client is not affected
        let other: std::net::SocketAddr = "10.0.0.2:1234".parse().unwrap();
        assert_eq!(limiter.check(&other), RateDecision::Allowed);
    }

    #[test]
    fn test_rate_limiter_single_slot() {
        // max_qps = 1 → the 2nd call in the same window is limited
        let limiter = RateLimiter::new(1);
        let client: std::net::SocketAddr = "10.0.0.1:1234".parse().unwrap();
        assert_eq!(limiter.check(&client), RateDecision::Allowed);
        assert_ne!(limiter.check(&client), RateDecision::Allowed);
    }

    #[test]
    fn test_rate_limiter_reports_only_first_refusal_per_window() {
        // A flooding client must produce one "log this" decision per window,
        // not one per packet (the query log is what rate limiting protects).
        let limiter = RateLimiter::new(3);
        let client: std::net::SocketAddr = "10.0.0.9:53".parse().unwrap();
        let decisions: Vec<_> = (0..1000).map(|_| limiter.check(&client)).collect();
        assert_eq!(decisions.iter().filter(|d| **d == RateDecision::Allowed).count(), 3);
        assert_eq!(decisions.iter().filter(|d| **d == RateDecision::LimitedFirst).count(), 1);
        assert_eq!(decisions[3], RateDecision::LimitedFirst);
        assert_eq!(decisions.iter().filter(|d| **d == RateDecision::Limited).count(), 996);
    }
}
