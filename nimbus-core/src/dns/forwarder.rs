// =============================================================================
// DNS Forwarder - sends queries upstream over UDP, TCP or DNS-over-TLS
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::config::DnsUpstream;
use crate::dns::dot::{DotError, DotManager};
use crate::dns::wire;

/// Room for a UDP answer. We announce less than this (see `wire`).
const MAX_UDP_ANSWER: usize = 4096;
/// Idle UDP sockets kept per upstream; a burst may open more for a moment.
const MAX_IDLE_SOCKETS: usize = 256;

/// Idle UDP sockets, connected to their upstream. The kernel then drops
/// datagrams from anyone else, and reports an upstream that is not there.
/// A socket serves one query at a time.
#[derive(Default)]
struct SocketPool {
    idle: Mutex<HashMap<SocketAddr, VecDeque<UdpSocket>>>,
}

impl SocketPool {
    async fn acquire(&self, remote: SocketAddr) -> std::io::Result<UdpSocket> {
        if let Some(socket) = self.idle.lock().get_mut(&remote).and_then(VecDeque::pop_front) {
            return Ok(socket);
        }
        let any: SocketAddr = match remote {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(any).await?;
        socket.connect(remote).await?;
        Ok(socket)
    }

    /// Keep a socket for reuse. Only for a socket whose query was answered:
    /// on any other, the late answer would still arrive.
    fn release(&self, remote: SocketAddr, socket: UdpSocket) {
        let mut idle = self.idle.lock();
        let idle = idle.entry(remote).or_default();
        if idle.len() < MAX_IDLE_SOCKETS {
            idle.push_back(socket);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Timeout")]
    Timeout,
    #[error("DoT error: {0}")]
    Dot(#[from] DotError),
    #[error("Response does not match query")]
    ResponseMismatch,
}

/// Sends queries upstream over UDP (falling back to TCP) or DoT
pub struct DnsForwarder {
    dot_manager: Arc<DotManager>,
    udp_pool: SocketPool,
}

impl DnsForwarder {
    pub fn new(dot_manager: Arc<DotManager>) -> Self {
        Self { dot_manager, udp_pool: SocketPool::default() }
    }

    /// Send `query` (from `wire::upstream_query`) and return the answer to it.
    pub async fn forward(
        &self,
        query: &[u8],
        upstream: &DnsUpstream,
        budget: Duration,
    ) -> Result<Vec<u8>, ForwardError> {
        let response = match upstream {
            DnsUpstream::Plain { address, port } => {
                self.forward_plain(query, SocketAddr::new(*address, *port), budget).await?
            }
            DnsUpstream::Tls { .. } => self.dot_manager.send_query(upstream, query, budget).await?,
        };
        // A mismatched response must never be cached or reach a client.
        if wire::is_answer_to(&response, query) { Ok(response) } else { Err(ForwardError::ResponseMismatch) }
    }

    async fn forward_plain(&self, query: &[u8], remote: SocketAddr, budget: Duration) -> Result<Vec<u8>, ForwardError> {
        // UDP gets half the budget: with all of it, the TCP retry below never
        // had time to run within the caller's deadline.
        match timeout(budget / 2, self.forward_udp(query, remote)).await {
            Ok(Ok(response)) if !wire::is_truncated(&response) => return Ok(response),
            Ok(Ok(_)) => debug!("Answer from {} is too long for UDP, retrying over TCP", remote),
            Ok(Err(e)) => warn!("UDP query to {} failed: {}, trying TCP", remote, e),
            Err(_) => warn!("UDP query to {} timed out, trying TCP", remote),
        }
        timeout(budget, forward_tcp(query, remote)).await.map_err(|_| ForwardError::Timeout)?
    }

    async fn forward_udp(&self, query: &[u8], remote: SocketAddr) -> std::io::Result<Vec<u8>> {
        let socket = self.udp_pool.acquire(remote).await?;
        socket.send(query).await?;
        let mut buf = Vec::with_capacity(MAX_UDP_ANSWER);
        loop {
            buf.clear();
            socket.recv_buf(&mut buf).await?;
            // Ignore anything that is not this query's answer (a late or
            // spoofed datagram) and keep waiting for the real one.
            if wire::is_answer_to(&buf, query) {
                self.udp_pool.release(remote, socket);
                return Ok(buf);
            }
        }
    }
}

async fn forward_tcp(query: &[u8], remote: SocketAddr) -> Result<Vec<u8>, ForwardError> {
    let mut stream = TcpStream::connect(remote).await?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;

    let len = stream.read_u16().await?;
    let mut response = vec![0; len as usize];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn query(name: &str, id: u16) -> Vec<u8> {
        let mut key = vec![0, 1, 0, 1, 0];
        for label in name.split('.') {
            key.push(label.len() as u8);
            key.extend_from_slice(label.as_bytes());
        }
        key.push(0);
        wire::upstream_query(&key, id)
    }

    fn respond(query: &[u8], flags: u8) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80 | flags;
        r
    }

    fn forwarder() -> DnsForwarder {
        DnsForwarder::new(Arc::new(DotManager::new()))
    }

    fn plain(addr: SocketAddr) -> DnsUpstream {
        DnsUpstream::Plain { address: addr.ip(), port: addr.port() }
    }

    fn idle(f: &DnsForwarder) -> usize {
        f.udp_pool.idle.lock().values().map(VecDeque::len).sum()
    }

    // ── A late or foreign datagram must not be taken for the answer ──────
    #[tokio::test]
    async fn test_late_answer_does_not_reach_the_next_query() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                // First datagrams with the wrong ID and the wrong name.
                let right = respond(&buf[..n], 0);
                for at in [0, 13] {
                    let mut wrong = right.clone();
                    wrong[at] ^= 1;
                    server.send_to(&wrong, from).await.unwrap();
                }
                server.send_to(&right, from).await.unwrap();
            }
        });
        let fwd = forwarder();
        for i in 0..5 {
            let q = query(&format!("q{i}.example.com"), i);
            let r = fwd.forward(&q, &plain(addr), Duration::from_secs(2)).await.unwrap();
            assert_eq!(r, respond(&q, 0));
        }
        assert_eq!(idle(&fwd), 1, "answered sockets are reused");
    }

    #[tokio::test]
    async fn test_unanswered_socket_is_dropped() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fwd = forwarder();
        let up = plain(silent.local_addr().unwrap());
        assert!(fwd.forward(&query("x", 1), &up, Duration::from_millis(100)).await.is_err());
        assert_eq!(idle(&fwd), 0);
    }

    #[tokio::test]
    async fn test_truncated_answer_is_fetched_over_tcp() {
        // Some port may be taken on the other protocol: try a few.
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("[::1]:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&respond(&buf[..n], 0x02), from).await.unwrap();
        });
        tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut q = vec![0; len as usize];
            stream.read_exact(&mut q).await.unwrap();
            stream.write_u16(len).await.unwrap();
            stream.write_all(&respond(&q, 0)).await.unwrap();
        });
        let q = query("long.example.com", 0x1234);
        let r = forwarder().forward(&q, &plain(addr), Duration::from_secs(5)).await.unwrap();
        assert_eq!(r, respond(&q, 0));
    }

    #[tokio::test]
    async fn test_absent_upstream_fails_at_once() {
        let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let start = std::time::Instant::now();
        assert!(forwarder().forward(&query("x", 1), &plain(gone), Duration::from_secs(10)).await.is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
