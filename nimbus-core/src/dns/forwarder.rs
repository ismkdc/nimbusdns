// =============================================================================
// DNS Forwarder - per-query ephemeral sockets to avoid race conditions
// =============================================================================

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::warn;

use crate::config::DnsUpstream;

const MAX_DNS_SIZE: usize = 4096;
/// Idle UDP sockets kept for reuse; a burst may open more for a moment.
const MAX_IDLE_SOCKETS: usize = 64;

/// A small pool of ephemeral UDP sockets. Sockets are bound once and reused
/// (avoiding a `bind(0.0.0.0:0)` syscall per query); each socket is checked
/// out to at most one in-flight query at a time, so DNS IDs cannot collide
/// across concurrent queries sharing a socket.
struct SocketPool {
    idle: parking_lot::Mutex<std::collections::VecDeque<UdpSocket>>,
}

impl SocketPool {
    fn new() -> Self {
        Self { idle: parking_lot::Mutex::new(std::collections::VecDeque::new()) }
    }

    /// Take an idle socket, or bind a fresh ephemeral one if none available.
    async fn acquire(&self) -> Result<UdpSocket, std::io::Error> {
        if let Some(sock) = self.idle.lock().pop_front() {
            return Ok(sock);
        }
        UdpSocket::bind("0.0.0.0:0").await
    }

    /// Return a socket to the pool for reuse. Only for a socket whose query
    /// was answered: on any other, the late answer would still arrive and be
    /// read as the reply to the next query.
    fn release(&self, sock: UdpSocket) {
        let mut idle = self.idle.lock();
        if idle.len() < MAX_IDLE_SOCKETS {
            idle.push_back(sock);
        }
    }
}

/// Sends queries upstream over UDP (falling back to TCP) or DoT
pub struct DnsForwarder {
    dot_manager: Arc<super::dot::DotManager>,
    udp_pool: SocketPool,
}

impl DnsForwarder {
    pub fn new(dot_manager: Arc<super::dot::DotManager>) -> Self {
        Self { dot_manager, udp_pool: SocketPool::new() }
    }

    pub async fn forward(
        &self,
        query: &Message,
        upstream: &DnsUpstream,
        timeout_duration: Duration,
    ) -> Result<Message, ForwardError> {
        let query_bytes = query.to_vec().map_err(|e| ForwardError::Encode(e.to_string()))?;

        let response = match upstream {
            DnsUpstream::Plain { address, port } => {
                self.forward_plain(&query_bytes, *address, *port, timeout_duration).await?
            }
            DnsUpstream::Tls { .. } => {
                self.forward_tls(&query_bytes, upstream, timeout_duration).await?
            }
        };

        // Validate that the response question matches the query question
        // to prevent a mismatched response (e.g. from an ID collision) from
        // being cached or returned to the client.
        validate_response_question(query, &response)?;

        Ok(response)
    }

    /// Each query gets its own ephemeral UDP socket - eliminates ID collision race
    async fn forward_plain(
        &self,
        query_bytes: &[u8],
        address: std::net::IpAddr,
        port: u16,
        timeout_duration: Duration,
    ) -> Result<Message, ForwardError> {
        let remote = SocketAddr::new(address, port);
        // Take a pooled socket (reused — no bind syscall per query) or bind
        // a fresh ephemeral one if the pool is empty.
        let socket = self.udp_pool.acquire().await
            .map_err(ForwardError::Io)?;

        // UDP gets half the budget: with all of it, the TCP retry below never
        // had time to run within the caller's deadline.
        let result = timeout(timeout_duration / 2, async {
            socket.send_to(query_bytes, remote).await?;
            let mut buf = vec![0u8; MAX_DNS_SIZE];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await?;
                // Ignore anything that is not this query's answer (a late or
                // spoofed datagram) and keep waiting for the real one.
                if from == remote && len >= 2 && buf[..2] == query_bytes[..2] {
                    buf.truncate(len);
                    return Ok::<_, std::io::Error>(buf);
                }
            }
        }).await;

        if matches!(result, Ok(Ok(_))) {
            self.udp_pool.release(socket);
        }

        match result {
            Ok(Ok(response_bytes)) => {
                match Message::from_vec(&response_bytes) {
                    Ok(msg) if response_has_tc(&msg) => {
                        // TC bit set: response was too large for UDP — retry
                        // over TCP (RFC 5966) instead of returning a partial
                        // or truncated answer.
                        warn!("UDP query to {} returned TC, retrying over TCP", remote);
                        self.forward_tcp(query_bytes, remote, timeout_duration).await
                    }
                    Ok(msg) => Ok(msg),
                    Err(e) => {
                        // Undecodable from UDP (e.g. oversized datagram) —
                        // retry over TCP before giving up.
                        warn!("UDP query to {} returned undecodable response ({}), retrying over TCP", remote, e);
                        self.forward_tcp(query_bytes, remote, timeout_duration).await
                    }
                }
            }
            Ok(Err(e)) => {
                // UDP failed, try TCP
                warn!("UDP query to {} failed: {}, trying TCP", remote, e);
                self.forward_tcp(query_bytes, remote, timeout_duration).await
            }
            Err(_) => {
                // UDP timeout — try TCP once before giving up
                warn!("UDP query to {} timed out, trying TCP", remote);
                self.forward_tcp(query_bytes, remote, timeout_duration).await
            }
        }
    }

    async fn forward_tcp(
        &self,
        query_bytes: &[u8],
        remote: SocketAddr,
        timeout_duration: Duration,
    ) -> Result<Message, ForwardError> {
        timeout(timeout_duration, async {
            let mut stream = tokio::net::TcpStream::connect(remote).await
                .map_err(ForwardError::Io)?;

            let len = (query_bytes.len() as u16).to_be_bytes();
            let mut wire = Vec::with_capacity(2 + query_bytes.len());
            wire.extend_from_slice(&len);
            wire.extend_from_slice(query_bytes);

            use tokio::io::AsyncWriteExt;
            stream.write_all(&wire).await.map_err(ForwardError::Io)?;

            use tokio::io::AsyncReadExt;
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.map_err(ForwardError::Io)?;
            let response_len = u16::from_be_bytes(len_buf) as usize;

            let mut response_buf = vec![0u8; response_len];
            stream.read_exact(&mut response_buf).await.map_err(ForwardError::Io)?;

            Message::from_vec(&response_buf)
                .map_err(|e| ForwardError::Decode(e.to_string()))
        }).await
        .map_err(|_| ForwardError::Timeout)?
    }

    async fn forward_tls(
        &self,
        query_bytes: &[u8],
        upstream: &DnsUpstream,
        timeout_duration: Duration,
    ) -> Result<Message, ForwardError> {
        let response_bytes = self.dot_manager
            .send_query(upstream, query_bytes, timeout_duration)
            .await
            .map_err(|e| ForwardError::Dot(e.to_string()))?;

        Message::from_vec(&response_bytes)
            .map_err(|e| ForwardError::Decode(e.to_string()))
    }
}

/// Whether a DNS message has the TC (truncation) bit set — an indication
/// the response was too large for UDP and the client should retry over TCP
/// (RFC 5966). The forwarder uses this to transparently retry over TCP.
fn response_has_tc(msg: &Message) -> bool {
    msg.metadata.truncation
}

/// Validate that the response matches the query: the transaction ID, and the
/// first question's name, record type and class. This prevents a mismatched
/// or spoofed response (e.g. from an ID collision in DoT, or an off-path
/// datagram that happens to share the question) from being cached or
/// returned to the client (C4).
fn validate_response_question(query: &Message, response: &Message) -> Result<(), ForwardError> {
    if query.metadata.id != response.metadata.id {
        return Err(ForwardError::ResponseMismatch);
    }
    let q = query.queries.first().ok_or(ForwardError::ResponseMismatch)?;
    let r = response.queries.first().ok_or(ForwardError::ResponseMismatch)?;
    if q.name() != r.name()
        || q.query_type() != r.query_type()
        || q.query_class() != r.query_class() {
            return Err(ForwardError::ResponseMismatch);
        }
    Ok(())
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message as HickoryMessage, OpCode};
    use hickory_proto::rr::{Name, RecordType};

    fn make_query(name: &str, qtype: RecordType) -> HickoryMessage {
        let mut msg = HickoryMessage::query();
        msg.add_query(hickory_proto::op::Query::query(
            Name::from_utf8(name).unwrap(),
            qtype,
        ));
        msg
    }

    fn make_response_like(query: &HickoryMessage) -> HickoryMessage {
        // Echo the query's question back (like a real response would)
        let mut msg = HickoryMessage::response(query.metadata.id, OpCode::Query);
        for q in &query.queries {
            msg.add_query(q.clone());
        }
        msg
    }

    // ── Test 1: matching name+type → Ok ───────────────────────────────────
    #[test]
    fn test_question_match_ok() {
        let q = make_query("example.com", RecordType::A);
        let r = make_response_like(&q);
        assert!(validate_response_question(&q, &r).is_ok());
    }

    // ── Test 2: different name → ResponseMismatch ─────────────────────────
    #[test]
    fn test_question_mismatch_name() {
        let q = make_query("example.com", RecordType::A);
        let mut r = make_response_like(&q);
        // Replace response question with a different name
        r.queries.clear();
        r.add_query(hickory_proto::op::Query::query(
            Name::from_utf8("other.com").unwrap(),
            RecordType::A,
        ));
        assert_eq!(
            validate_response_question(&q, &r).unwrap_err().to_string(),
            "Response question does not match query"
        );
    }

    // ── Test 3: A vs AAAA (type mismatch) → ResponseMismatch ─────────────
    #[test]
    fn test_question_mismatch_type() {
        let q = make_query("example.com", RecordType::A);
        let mut r = make_response_like(&q);
        r.queries.clear();
        r.add_query(hickory_proto::op::Query::query(
            Name::from_utf8("example.com").unwrap(),
            RecordType::AAAA,
        ));
        assert!(validate_response_question(&q, &r).is_err());
    }

    // ── Test 4: query has no question → ResponseMismatch ─────────────────
    #[test]
    fn test_query_no_question() {
        let q = HickoryMessage::query(); // empty query
        let r = make_response_like(&make_query("x.com", RecordType::A));
        assert!(validate_response_question(&q, &r).is_err());
    }

    // ── Test 5: response has no question → ResponseMismatch ──────────────
    #[test]
    fn test_response_no_question() {
        let q = make_query("x.com", RecordType::A);
        let r = HickoryMessage::response(0, OpCode::Query); // no questions
        assert!(validate_response_question(&q, &r).is_err());
    }

    // ── Test 6: CNAME response (question echoes qname) → Ok ──────────────
    #[test]
    fn test_cname_response_ok() {
        // CNAME responses still echo the original question's qname
        let q = make_query("example.com", RecordType::A);
        let r = make_response_like(&q);
        assert!(validate_response_question(&q, &r).is_ok());
    }

    // ── Test 7: TC bit detection for TCP fallback ─────────────────────────
    #[test]
    fn test_response_has_tc_bit_detection() {
        let q = make_query("example.com", RecordType::A);
        let r = make_response_like(&q);
        // Normal response: no TC
        assert!(!response_has_tc(&r));
        // Round-trip through bytes preserves TC (unset here)
        let bytes = r.to_vec().unwrap();
        let parsed = HickoryMessage::from_vec(&bytes).unwrap();
        assert!(!response_has_tc(&parsed));
        // After truncation: TC bit must be set
        let truncated = r.truncate();
        assert!(response_has_tc(&truncated));
    }

    // ── Test: response ID must match query ID (C4) ───────────────────────
    #[test]
    fn test_response_mismatched_id_rejected() {
        let mut q = make_query("example.com", RecordType::A);
        q.metadata.id = 0x1234;
        let r = make_response_like(&q);
        // Matching ID → OK
        assert!(validate_response_question(&q, &r).is_ok());
        // Different ID → rejected (prevents spoofed/collided response)
        let mut bad = r.clone();
        bad.metadata.id = 0x9999;
        assert!(validate_response_question(&q, &bad).is_err());
    }

    // ── Test: response qclass must match query qclass (C4) ───────────────
    #[test]
    fn test_response_mismatched_qclass_rejected() {
        let mut q = make_query("example.com", RecordType::A);
        q.queries[0].set_query_class(hickory_proto::rr::DNSClass::IN);
        let r = make_response_like(&q);
        // Matching class → OK
        assert!(validate_response_question(&q, &r).is_ok());
        // Different class → rejected
        let mut bad = r.clone();
        bad.queries[0].set_query_class(hickory_proto::rr::DNSClass::CH);
        assert!(validate_response_question(&q, &bad).is_err());
    }

    // ── Test 8: SocketPool reuses sockets (no bind per query) ────────────
    #[tokio::test]
    async fn test_socket_pool_reuses_sockets() {
        let pool = SocketPool::new();
        let s1 = pool.acquire().await.unwrap();
        let addr1 = s1.local_addr().unwrap();
        // Release, then acquire again — must get the SAME socket back
        pool.release(s1);
        let s2 = pool.acquire().await.unwrap();
        assert_eq!(s2.local_addr().unwrap(), addr1, "socket should be reused from pool");
    }

    #[tokio::test]
    async fn test_socket_pool_bounds_concurrent() {
        let pool = SocketPool::new();
        // Two concurrent acquires without release → two distinct sockets
        let a = pool.acquire().await.unwrap();
        let b = pool.acquire().await.unwrap();
        assert_ne!(a.local_addr().unwrap(), b.local_addr().unwrap());
        // Releasing both back allows reuse
        let addr_a = a.local_addr().unwrap();
        pool.release(a);
        pool.release(b);
        let c = pool.acquire().await.unwrap();
        assert_eq!(c.local_addr().unwrap(), addr_a, "pool should hand back a released socket");
    }

    // ── forward_tcp: length-prefixed framing round-trip ──────────────────
    #[tokio::test]
    async fn test_forward_tcp_framing_roundtrip() {
        use hickory_proto::op::{Message as HickoryMessage, Query};
        use hickory_proto::rr::{Name, RecordType};

        // Local fake server: reads a length-prefixed message, echoes it back
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await.unwrap();
            // Echo the raw bytes back (length-prefixed)
            stream.write_all(&len_buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });

        let mut query = HickoryMessage::query();
        query.metadata.id = 0x1234;
        query.add_query(Query::query(
            Name::from_utf8("tcp.example.com").unwrap(),
            RecordType::A,
        ));
        let query_bytes = query.to_vec().unwrap();

        let forwarder = DnsForwarder {
            dot_manager: Arc::new(crate::dns::dot::DotManager::new()),
            udp_pool: SocketPool::new(),
        };
        let result = forwarder.forward_tcp(&query_bytes, addr, Duration::from_secs(5)).await;
        server.await.unwrap();
        let msg = result.expect("echoed response must parse");
        assert_eq!(msg.metadata.id, 0x1234, "response ID must survive the round-trip");
    }

    // ── A late or foreign datagram must not be taken for the answer ──────
    #[tokio::test]
    async fn test_late_answer_does_not_reach_the_next_query() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let q = HickoryMessage::from_vec(&buf[..n]).unwrap();
                let mut r = HickoryMessage::response(q.metadata.id ^ 1, OpCode::Query);
                r.add_query(q.queries[0].clone());
                // First a datagram with the wrong ID, then the real answer.
                server.send_to(&r.to_vec().unwrap(), from).await.unwrap();
                r.metadata.id = q.metadata.id;
                server.send_to(&r.to_vec().unwrap(), from).await.unwrap();
            }
        });
        let fwd = DnsForwarder::new(Arc::new(crate::dns::dot::DotManager::new()));
        let up = DnsUpstream::Plain { address: addr.ip(), port: addr.port() };
        for i in 0..5 {
            let q = make_query(&format!("q{i}.example.com."), RecordType::A);
            let r = fwd.forward(&q, &up, Duration::from_secs(2)).await.unwrap();
            assert_eq!(r.metadata.id, q.metadata.id);
        }
        assert_eq!(fwd.udp_pool.idle.lock().len(), 1, "answered sockets are reused");

        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let up = DnsUpstream::Plain { address: silent.ip(), port: silent.port() };
        let _ = fwd.forward(&make_query("x.", RecordType::A), &up, Duration::from_millis(100)).await;
        assert_eq!(fwd.udp_pool.idle.lock().len(), 0, "an unanswered socket is dropped");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("Query encoding failed: {0}")]
    Encode(String),
    #[error("Response decoding failed: {0}")]
    Decode(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Timeout")]
    Timeout,
    #[error("DoT error: {0}")]
    Dot(String),
    #[error("Forwarder not initialized")]
    NotInitialized,
    #[error("Response question does not match query")]
    ResponseMismatch,
}
