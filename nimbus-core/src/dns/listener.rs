// =============================================================================
// DNS Listener
// =============================================================================
// UDP is served by threads of its own, one per CPU, each with its own socket:
// the kernel spreads clients over them. They answer what they can on the spot
// and leave queries that need an upstream to the async runtime.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use foldhash::fast::RandomState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, error, info, warn};

use crate::dns::router::{Outcome, QueryRouter, Transport};
use crate::dns::udp::Batch;

/// Largest query accepted over TCP.
const MAX_QUERY: usize = 4096;
/// Pause after a socket-level recv/accept error before trying again. Errors
/// such as ENOBUFS or EMFILE are transient; exiting the loop instead would
/// leave the process running with DNS silently dead.
const SOCKET_ERROR_BACKOFF: Duration = Duration::from_millis(50);
/// How long a TCP client may be idle before its connection is dropped.
/// Prevents a client that connects and sends nothing from holding a
/// spawned task + fd open indefinitely (resource-exhaustion DoS).
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most threads serving UDP. Each can answer hundreds of thousands of queries
/// a second.
const MAX_UDP_THREADS: usize = 8;
/// Room for datagrams that arrive in a burst. The kernel may grant less.
const SOCKET_BUFFER: usize = 4 << 20;

/// Bounds in-flight queries, globally and per client IP.
///
/// The global cap stops a flood from spawning unbounded tokio tasks (the
/// `max_concurrent_queries` knob). The per-client cap stops one client from
/// taking every slot: a query to an upstream that never answers holds its
/// slot for the whole upstream timeout, so without it a few hundred such
/// queries from one device left no slots for anyone else on the network.
#[derive(Clone)]
pub struct QueryLimiter {
    sem: Arc<Semaphore>,
    per_client: usize,
    in_flight: Arc<DashMap<IpAddr, usize, RandomState>>,
}

/// One reserved query slot; releases the global and per-client counts on drop.
pub struct QueryPermit {
    _global: OwnedSemaphorePermit,
    ip: IpAddr,
    in_flight: Arc<DashMap<IpAddr, usize, RandomState>>,
}

impl Drop for QueryPermit {
    fn drop(&mut self) {
        // Decrement, and drop the entry at zero so the map only holds
        // clients with queries in flight.
        self.in_flight.remove_if_mut(&self.ip, |_, n| {
            *n -= 1;
            *n == 0
        });
    }
}

impl QueryLimiter {
    fn new(max_concurrent: usize, per_client: usize) -> Self {
        // `max(1)` so a zero/disabled limit never deadlocks the server to 0.
        Self {
            sem: Arc::new(Semaphore::new(max_concurrent.max(1))),
            per_client: per_client.max(1),
            in_flight: Arc::default(),
        }
    }

    /// Try to reserve a slot for a query from `ip`. Returns `None` when the
    /// server or that client is at capacity; the caller should drop the
    /// request rather than queue it unboundedly.
    fn try_acquire(&self, ip: IpAddr) -> Option<QueryPermit> {
        {
            let mut n = self.in_flight.entry(ip).or_insert(0);
            if *n >= self.per_client {
                return None;
            }
            *n += 1;
        }
        match self.sem.clone().try_acquire_owned() {
            Ok(global) => Some(QueryPermit { _global: global, ip, in_flight: self.in_flight.clone() }),
            Err(_) => {
                self.in_flight.remove_if_mut(&ip, |_, n| {
                    *n -= 1;
                    *n == 0
                });
                None
            }
        }
    }
}

fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Start the DNS listener on the given address
pub async fn start(
    bind_addr: SocketAddr,
    router: Arc<QueryRouter>,
    max_concurrent_queries: usize,
    max_concurrent_per_client: usize,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    // First, because this fails if another server has the port; the UDP
    // sockets are made to share it.
    let tcp_listener = TcpListener::bind(bind_addr).await?;
    info!("DNS TCP listener bound to {}", bind_addr);

    // Only Linux spreads datagrams over sockets that share a port.
    let threads = if cfg!(target_os = "linux") {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(MAX_UDP_THREADS))
    } else {
        1
    };
    let limiter = QueryLimiter::new(max_concurrent_queries, max_concurrent_per_client);
    let stopping = Arc::new(AtomicBool::new(false));
    let sockets: Vec<_> = (0..threads).map(|_| bind_udp(bind_addr).map(Arc::new)).collect::<Result<_, _>>()?;
    for (i, socket) in sockets.iter().enumerate() {
        let (socket, router, limiter, stopping) = (socket.clone(), router.clone(), limiter.clone(), stopping.clone());
        let runtime = Handle::current();
        std::thread::Builder::new()
            .name(format!("dns-udp-{i}"))
            .spawn(move || serve_udp(&socket, &router, &limiter, &runtime, &stopping))?;
    }
    info!("DNS UDP listener bound to {} ({} threads)", bind_addr, threads);

    tokio::spawn(async move {
        tokio::select! {
            _ = handle_tcp(tcp_listener, router, limiter) => {}
            _ = shutdown_rx.changed() => {}
        }
        info!("DNS listener shutting down");
        stopping.store(true, Ordering::Relaxed);
        for socket in sockets {
            // Wakes up the thread that waits on it. Reports "not connected"
            // even so; where it does not work the threads end with the process.
            let _ = socket2::SockRef::from(&*socket).shutdown(std::net::Shutdown::Both);
        }
    });
    Ok(())
}

/// Serve one UDP socket until shutdown.
fn serve_udp(
    socket: &Arc<UdpSocket>,
    router: &Arc<QueryRouter>,
    limiter: &QueryLimiter,
    runtime: &Handle,
    stopping: &AtomicBool,
) {
    while !stopping.load(Ordering::Relaxed) {
        // A bug that one query triggers must not end this thread: its share
        // of the clients would get no answers any more.
        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut batch = Batch::new();
            while !stopping.load(Ordering::Relaxed) {
                match batch.recv(socket) {
                    Ok(packets) => answer_batch(packets, socket, router, limiter, runtime),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if !stopping.load(Ordering::Relaxed) {
                            error!("UDP recv error (retrying): {}", e);
                            std::thread::sleep(SOCKET_ERROR_BACKOFF);
                        }
                        continue;
                    }
                }
                batch.send(socket);
            }
        }));
        if served.is_err() {
            error!("A DNS query caused a panic; going on with the next one");
        }
    }
}

/// Answer what can be answered now and start lookups for the rest.
fn answer_batch(
    packets: &mut [crate::dns::udp::Packet],
    socket: &Arc<UdpSocket>,
    router: &Arc<QueryRouter>,
    limiter: &QueryLimiter,
    runtime: &Handle,
) {
    let mut queries = router.batch();
    for packet in packets {
        let (data, from, reply) = packet.parts();
        let client = from.ip().to_canonical();
        if queries.answer(data, client, Transport::Udp, reply) != Outcome::NeedsLookup {
            continue;
        }
        // Under extreme load the query is dropped instead of piling up.
        let Some(permit) = limiter.try_acquire(client) else {
            debug!("Concurrency limit reached, dropping UDP query from {}", from);
            continue;
        };
        let (data, socket, router) = (data.to_vec(), socket.clone(), router.clone());
        runtime.spawn(async move {
            let reply = router.look_up(&data, client, Transport::Udp).await;
            if let Err(e) = socket.send_to(&reply, from) {
                debug!("Answer to {} not sent: {}", from, e);
            }
            drop(permit);
        });
    }
}

async fn handle_tcp(listener: TcpListener, router: Arc<QueryRouter>, limiter: QueryLimiter) {
    loop {
        match listener.accept().await {
            Ok((stream, src)) => {
                // Bound concurrent connections: at capacity the new
                // connection is dropped (TCP clients will retry).
                let client = src.ip().to_canonical();
                let Some(permit) = limiter.try_acquire(client) else {
                    debug!("Concurrency limit reached, dropping TCP connection from {}", src);
                    continue;
                };
                let router = router.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_tcp(stream, client, &router, IDLE_TIMEOUT).await {
                        debug!("TCP connection from {}: {}", src, e);
                    }
                    drop(permit);
                });
            }
            Err(e) => {
                warn!("TCP accept error (retrying): {}", e);
                tokio::time::sleep(SOCKET_ERROR_BACKOFF).await;
            }
        }
    }
}

/// Split the first length-prefixed message off `buf`; `None` if it is not
/// there completely.
fn next_message(buf: &[u8]) -> io::Result<Option<(&[u8], &[u8])>> {
    let Some((len, rest)) = buf.split_first_chunk() else { return Ok(None) };
    let len = u16::from_be_bytes(*len) as usize;
    if len == 0 || len > MAX_QUERY {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS message length"));
    }
    Ok(rest.split_at_checked(len))
}

/// Answer queries on one TCP connection until the client closes it or goes
/// idle. Clients may send many at once (RFC 7766 §6.2.1.1); all that have
/// arrived are worked on together and answered in order.
async fn serve_tcp(
    mut stream: TcpStream,
    client: IpAddr,
    router: &Arc<QueryRouter>,
    idle: Duration,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(2 * (MAX_QUERY + 2));
    let mut out = Vec::new();
    loop {
        let read = tokio::time::timeout(idle, stream.read_buf(&mut buf));
        if read.await.map_err(|_| io::ErrorKind::TimedOut)?? == 0 {
            return Ok(());
        }

        let mut replies = Vec::new();
        let mut rest = &buf[..];
        {
            let mut queries = router.batch();
            while let Some((data, after)) = next_message(rest)? {
                rest = after;
                let mut reply = Vec::new();
                match queries.answer(data, client, Transport::Tcp, &mut reply) {
                    Outcome::Answered => replies.push(Reply::Ready(reply)),
                    Outcome::Ignored => {}
                    Outcome::NeedsLookup => {
                        let (data, router) = (data.to_vec(), router.clone());
                        replies.push(Reply::Pending(tokio::spawn(async move {
                            router.look_up(&data, client, Transport::Tcp).await
                        })));
                    }
                }
            }
        }
        let used = buf.len() - rest.len();
        buf.drain(..used);
        buf.reserve(MAX_QUERY + 2);

        out.clear();
        for reply in replies {
            let reply = match reply {
                Reply::Ready(reply) => reply,
                Reply::Pending(lookup) => lookup.await.map_err(io::Error::other)?,
            };
            out.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            out.extend_from_slice(&reply);
        }
        if !out.is_empty() {
            tokio::time::timeout(idle, stream.write_all(&out)).await.map_err(|_| io::ErrorKind::TimedOut)??;
        }
    }
}

enum Reply {
    Ready(Vec<u8>),
    Pending(tokio::task::JoinHandle<Vec<u8>>),
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── QueryLimiter: bounds concurrent in-flight queries ───────────────

    #[test]
    fn test_query_limiter_bounds_concurrency() {
        let limiter = QueryLimiter::new(2, 10);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        let p1 = limiter.try_acquire(ip).expect("first permit");
        let p2 = limiter.try_acquire(other).expect("second permit");
        // Third acquire must be rejected while two permits are held
        assert!(limiter.try_acquire(ip).is_none(), "global limit of 2 must be enforced");
        drop(p1);
        // One permit released → acquire succeeds again
        assert!(limiter.try_acquire(ip).is_some());
        drop(p2);
    }

    #[test]
    fn test_query_limiter_zero_becomes_one() {
        // A zero/disabled limit must still allow queries (never deadlock to 0)
        let limiter = QueryLimiter::new(0, 0);
        assert!(limiter.try_acquire("10.0.0.1".parse().unwrap()).is_some());
    }

    #[test]
    fn test_query_limiter_caps_each_client() {
        // One client filling its share must not use up the global slots.
        let limiter = QueryLimiter::new(100, 3);
        let greedy: IpAddr = "10.0.0.66".parse().unwrap();
        let polite: IpAddr = "10.0.0.7".parse().unwrap();
        let held: Vec<_> = (0..3).map(|_| limiter.try_acquire(greedy).expect("within share")).collect();
        assert!(limiter.try_acquire(greedy).is_none(), "4th from the same client is refused");
        assert!(limiter.try_acquire(polite).is_some(), "another client still gets a slot");
        drop(held);
        assert!(limiter.try_acquire(greedy).is_some(), "share is released with the permits");
    }

    #[test]
    fn test_query_limiter_releases_per_client_count_when_global_is_full() {
        // A refusal by the global cap must not leak the client's count.
        let limiter = QueryLimiter::new(1, 5);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let held = limiter.try_acquire(a).unwrap();
        for _ in 0..20 {
            assert!(limiter.try_acquire(b).is_none());
        }
        drop(held);
        assert!(limiter.in_flight.is_empty(), "no stale per-client entries: {:?}", limiter.in_flight);
        let _ = (0..5).map(|_| limiter.try_acquire(b)).collect::<Vec<_>>();
    }

    // ── The running server ──────────────────────────────────────────────

    use crate::dns::router::tests::{query_wire, test_router};
    use hickory_proto::op::{Message, ResponseCode};

    const BRIEF: Duration = Duration::from_millis(300);

    /// A server on a port of its own; it stops when the sender is dropped.
    async fn server() -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
        let router = test_router(|_| {}).await;
        loop {
            let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let (stop, stopped) = tokio::sync::watch::channel(false);
            if start(addr, router.clone(), 1000, 1000, stopped).await.is_ok() {
                return (addr, stop);
            }
        }
    }

    async fn udp_client(server: SocketAddr) -> tokio::net::UdpSocket {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server).await.unwrap();
        client
    }

    async fn ask_udp(client: &tokio::net::UdpSocket, packet: &[u8]) -> Option<Message> {
        client.send(packet).await.unwrap();
        let mut buf = [0; 4096];
        let n = tokio::time::timeout(10 * BRIEF, client.recv(&mut buf)).await.ok()?.ok()?;
        Message::from_vec(&buf[..n]).ok()
    }

    #[tokio::test]
    async fn test_udp_end_to_end() {
        let (addr, _stop) = server().await;
        // Many clients, so that every thread gets some.
        for i in 0..40u16 {
            let client = udp_client(addr).await;
            let m = ask_udp(&client, &query_wire("Same.example.", i)).await.expect("answer");
            assert_eq!((m.metadata.id, m.answers[0].data.to_string().as_str()), (i, "10.9.9.9"));
            assert_eq!(m.queries[0].name().to_ascii(), "Same.example.");
            let m = ask_udp(&client, &query_wire("ads.example.com.", i)).await.expect("answer");
            assert_eq!((m.metadata.id, m.answers[0].data.to_string().as_str()), (i, "0.0.0.0"));
        }
    }

    #[tokio::test]
    async fn test_udp_response_packets_are_ignored() {
        let (addr, _stop) = server().await;
        let client = udp_client(addr).await;
        let mut response = query_wire("loop.example.", 9);
        response[2] |= 0x80;
        client.send(&response).await.unwrap();
        assert!(tokio::time::timeout(BRIEF, client.recv(&mut [0; 512])).await.is_err(), "a QR=1 packet must get no reply");
        assert_eq!(ask_udp(&client, &query_wire("ok.example.", 10)).await.unwrap().metadata.id, 10);
        let m = ask_udp(&client, &query_wire("bad.example.", 11)[..15]).await.unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::FormErr);
    }

    #[tokio::test]
    async fn test_shutdown_frees_the_port() {
        let (addr, stop) = server().await;
        assert!(ask_udp(&udp_client(addr).await, &query_wire("x.example.", 1)).await.is_some());
        drop(stop);
        tokio::time::sleep(BRIEF).await;
        assert!(std::net::TcpListener::bind(addr).is_ok());
        if cfg!(target_os = "linux") {
            assert!(UdpSocket::bind(addr).is_ok(), "the threads have ended");
        }
    }

    fn framed(msgs: &[Vec<u8>]) -> Vec<u8> {
        msgs.iter().flat_map(|m| [&(m.len() as u16).to_be_bytes()[..], m].concat()).collect()
    }

    async fn read_framed(stream: &mut TcpStream) -> Option<Message> {
        let read = async {
            let mut body = vec![0; stream.read_u16().await.ok()? as usize];
            stream.read_exact(&mut body).await.ok()?;
            Message::from_vec(&body).ok()
        };
        tokio::time::timeout(10 * BRIEF, read).await.ok()?
    }

    #[tokio::test]
    async fn test_tcp_pipelined_queries_are_all_answered_in_order() {
        let (addr, _stop) = server().await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        // glibc sends A and AAAA back to back on one connection. Mix ones
        // that need a lookup, blocked ones and a response to be ignored.
        let mut msgs: Vec<_> = (0..50u16).map(|i| match i % 3 {
            0 => query_wire("ads.example.com.", i),
            _ => query_wire(&format!("pipe{i}.example."), i),
        }).collect();
        msgs[7][2] |= 0x80;
        let bytes = framed(&msgs);
        // The last message arrives in two pieces.
        let (first, second) = bytes.split_at(bytes.len() - 9);
        c.write_all(first).await.unwrap();
        tokio::time::sleep(BRIEF / 3).await;
        c.write_all(second).await.unwrap();
        for i in (0..50u16).filter(|i| *i != 7) {
            let r = read_framed(&mut c).await.unwrap_or_else(|| panic!("answer {i} missing"));
            assert_eq!((r.metadata.id, r.answers.len()), (i, 1), "answers come back in order");
        }
        // The connection stays usable.
        c.write_all(&framed(&[query_wire("later.example.", 99)])).await.unwrap();
        assert_eq!(read_framed(&mut c).await.expect("answer").metadata.id, 99);
    }

    #[test]
    fn test_next_message() {
        let bytes = framed(&[vec![1, 2], vec![3]]);
        let (first, rest) = next_message(&bytes).unwrap().unwrap();
        assert_eq!((first, next_message(rest).unwrap().unwrap()), (&[1, 2][..], (&[3][..], &[][..])));
        for incomplete in [&bytes[..0], &bytes[..1], &bytes[..3]] {
            assert!(next_message(incomplete).unwrap().is_none());
        }
        assert!(next_message(&[0, 0]).is_err(), "empty message");
        assert!(next_message(&[0xFF, 0xFF]).is_err(), "too long");
    }

    #[tokio::test]
    async fn test_silent_tcp_client_is_dropped() {
        let router = test_router(|_| {}).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, src) = listener.accept().await.unwrap();
        let e = serve_tcp(stream, src.ip(), &router, BRIEF / 3).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
