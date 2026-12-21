// =============================================================================
// DNS-over-TLS (DoT) - RFC 7858 Implementation
// =============================================================================
// TLS connection per upstream with ID-multiplexed pipelining.
//   - One tokio task per upstream manages the TLS connection lifecycle
//   - Queries are sent concurrently on the same connection
//   - Responses matched to pending queries by DNS transaction ID
//   - Connects on demand; closes idle (NAT-prone) connections and ones
//     that stop answering (confirmed with a `. NS` probe)
//   - In-flight queries at disconnect fail with ConnectionClosed and are
//     resent once on the next connection before failing over

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::config::DnsUpstream;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP connect timeout. Without it a blackholed SYN blocks the connection
/// task for the kernel's full SYN retry period (~2 minutes on Linux).
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CHANNEL_BOUND: usize = 1024;
/// Queries waiting at the same time go out in one write (and TLS record).
const MAX_WRITE_BATCH: usize = 64;
const READ_BUFFER: usize = 16 * 1024;
/// Close a connection that has carried no traffic for this long. NATs
/// (CGNAT in particular) silently drop idle TCP mappings, so a connection
/// kept open across a quiet period is often dead by the time the next query
/// is written to it. The next query opens a fresh connection instead.
const IDLE_CLOSE: Duration = Duration::from_secs(20);
/// A connection on which a query has been outstanding this long without any
/// response arriving since is suspected dead (blackholed: writes succeed,
/// nothing comes back, and TCP would take ~15 minutes to give up).
const STALL_TIMEOUT: Duration = Duration::from_millis(2000);
/// A suspected connection is probed with a `. NS` query; no response of any
/// kind within this long means it is dead. Upstreams silently drop some
/// individual queries (Google Public DNS drops names with certain binary
/// labels), so one unanswered query alone must not tear down a healthy
/// connection.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// How often the connection task checks for idle / stalled connections and
/// sweeps abandoned pending entries.
const MAINTENANCE_TICK: Duration = Duration::from_millis(500);
/// Connect-failure backoff bounds.
const BACKOFF_MIN: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(10);
/// Times a query is resent after the connection it was written to closed.
const MAX_CLOSED_RETRIES: usize = 1;

/// A query in the DoT pipeline
struct DotQuery {
    /// Wire-format query ([2-byte len][DNS message])
    data: Vec<u8>,
    /// Send response back to caller
    reply_tx: tokio::sync::oneshot::Sender<Result<Vec<u8>, DotError>>,
}

/// DoT error types
#[derive(Debug, thiserror::Error)]
pub enum DotError {
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Connection closed")]
    ConnectionClosed,
    #[error("Timeout")]
    Timeout,
    #[error("Queue full")]
    QueueFull,
    #[error("Upstream unavailable (reconnecting)")]
    Unavailable,
}

/// Manages all DoT upstream connections
pub struct DotManager {
    /// Per-upstream bounded channel senders
    upstreams: Mutex<HashMap<SocketAddr, mpsc::Sender<DotQuery>>>,
    tls_config: Arc<ClientConfig>,
}

impl Default for DotManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DotManager {
    pub fn new() -> Self {
        let tls_config = Self::build_tls_config();
        Self {
            upstreams: Mutex::new(HashMap::new()),
            tls_config: Arc::new(tls_config),
        }
    }

    /// Create a DotManager with a custom TLS config (e.g. for tests with
    /// a self-signed CA). Takes ownership of the given `ClientConfig`.
    pub fn with_tls_config(tls_config: ClientConfig) -> Self {
        Self {
            upstreams: Mutex::new(HashMap::new()),
            tls_config: Arc::new(tls_config),
        }
    }

    fn build_tls_config() -> ClientConfig {
        let mut root_store = rustls::RootCertStore::empty();
        load_native_roots(&mut root_store);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth()
    }

    /// Send a DNS query via DoT. Blocks until response or timeout.
    pub async fn send_query(
        &self,
        upstream: &DnsUpstream,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DotError> {
        match upstream {
            DnsUpstream::Tls { address, port, hostname } => {
                let addr = SocketAddr::new(*address, *port);
                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();

                // Build wire format: [2-byte length][DNS message]
                let len = query.len() as u16;
                let mut wire = Vec::with_capacity(2 + query.len());
                wire.extend_from_slice(&len.to_be_bytes());
                wire.extend_from_slice(query);

                let dot_query = DotQuery {
                    data: wire.clone(),
                    reply_tx,
                };

                // Get or create the channel sender for this upstream
                let sender = {
                    let mut upstreams = self.upstreams.lock();
                    match upstreams.get(&addr) {
                        Some(tx) => tx.clone(),
                        None => {
                            let (tx, rx) = mpsc::channel::<DotQuery>(CHANNEL_BOUND);
                            upstreams.insert(addr, tx.clone());
                            let cfg = self.tls_config.clone();
                            let srv_name = ServerName::try_from(hostname.to_string())
                                .unwrap_or_else(|_| ServerName::IpAddress(
                                    rustls::pki_types::IpAddr::from(addr.ip())
                                ));
                            tokio::spawn(async move {
                                tls_connection_task(cfg, srv_name, addr, rx).await;
                            });
                            tx
                        }
                    }
                };

                let deadline = tokio::time::Instant::now() + timeout;
                let mut pending = Some((dot_query, reply_rx));

                // A query written to a connection that then turns out to be
                // dead (NAT mapping dropped, server closed it) fails with
                // ConnectionClosed. DNS queries are idempotent, so resend it
                // once on the fresh connection the task opens, instead of
                // surfacing a SERVFAIL for what is just a stale socket.
                for attempt in 0..=MAX_CLOSED_RETRIES {
                    let (dot_query, reply_rx) = match pending.take() {
                        Some(p) => p,
                        None => {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            (DotQuery { data: wire.clone(), reply_tx }, reply_rx)
                        }
                    };

                    // Send query to the connection task (bounded channel).
                    // Timeout the send so a full queue can't exceed the caller's
                    // overall timeout (C3). If the send fails (channel closed
                    // because the task died), drop the stale sender from the map
                    // so the next attempt spawns a fresh connection instead of
                    // returning QueueFull forever (B12).
                    match tokio::time::timeout_at(deadline, sender.send(dot_query)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(_)) => {
                            self.upstreams.lock().remove(&addr);
                            return Err(DotError::QueueFull);
                        }
                        Err(_) => {
                            // Queue stayed full for the whole timeout
                            return Err(DotError::Timeout);
                        }
                    }

                    // Wait for response with timeout
                    let result = tokio::time::timeout_at(deadline, reply_rx)
                        .await
                        .map_err(|_| DotError::Timeout)?
                        .map_err(|_| DotError::ConnectionClosed)
                        .and_then(|r| r);
                    match result {
                        Err(DotError::ConnectionClosed) if attempt < MAX_CLOSED_RETRIES => {
                            debug!("DoT connection to {} closed under query, retrying", addr);
                        }
                        other => return other,
                    }
                }
                Err(DotError::ConnectionClosed)
            }
            DnsUpstream::Plain { .. } => {
                Err(DotError::TlsHandshake("Not a TLS upstream".into()))
            }
        }
    }
}

/// Per-connection atomic ID generator for unique transaction IDs.
/// Shared across all connections; a single monotonically increasing counter
/// means freshly reconnected connections never reuse an ID that a previous
/// connection on the same upstream still has in-flight.
static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);

/// Allocate a DNS transaction ID that is not currently in-flight on this
/// connection. The u16 counter wraps after 65,535 queries; skipping IDs that
/// still have a pending entry prevents a wrapped ID from clobbering the
/// pending entry (and its caller) of the still-in-flight query that owns it.
fn unique_conn_id(
    pending: &HashMap<u16, PendingEntry>,
    counter: &std::sync::atomic::AtomicU16,
) -> u16 {
    loop {
        let id = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if !pending.contains_key(&id) {
            return id;
        }
    }
}

/// Shared pending map between reader and writer tasks
/// A pending query: sender to reply to caller + original DNS ID to restore
struct PendingEntry {
    reply_tx: tokio::sync::oneshot::Sender<Result<Vec<u8>, DotError>>,
    original_dns_id: u16,
    /// When the query was written to the connection (stall detection).
    sent_at: Instant,
}

type PendingMap = Arc<Mutex<HashMap<u16, PendingEntry>>>;

/// Fail every pending query on a connection that is going away. Callers see
/// ConnectionClosed and resend once on the next connection.
fn fail_all_pending(pending: &PendingMap) {
    for (_id, entry) in pending.lock().drain() {
        let _ = entry.reply_tx.send(Err(DotError::ConnectionClosed));
    }
}

/// Owns one upstream: opens a TLS connection when there is a query to send,
/// pipelines queries on it (matched to responses by a per-connection ID),
/// and closes it when it goes idle, stalls, or the peer closes it.
async fn tls_connection_task(
    tls_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    address: SocketAddr,
    mut query_rx: mpsc::Receiver<DotQuery>,
) {
    info!("DoT task started for {}", address);
    let mut backoff = BACKOFF_MIN;
    // A query received while a connection was being torn down, not yet sent.
    let mut carry: Option<DotQuery> = None;

    loop {
        // Connect lazily: only when a query is waiting. A connection kept
        // open through a quiet period is the one most likely to be dead.
        let first = match carry.take() {
            Some(q) => q,
            None => match query_rx.recv().await {
                Some(q) => q,
                None => {
                    info!("DoT task channel closed for {}", address);
                    return;
                }
            },
        };
        if first.reply_tx.is_closed() {
            continue; // caller already gave up
        }

        let tls = match connect_tls(&tls_config, &server_name, &address).await {
            Ok(t) => {
                backoff = BACKOFF_MIN;
                t
            }
            Err(e) => {
                warn!("DoT connect failed for {}: {}, retrying in {:?}", address, e, backoff);
                let _ = first.reply_tx.send(Err(e));
                // While backing off, fail queued queries at once so callers
                // move on to the next upstream instead of waiting out their
                // whole timeout on an upstream we know is unreachable.
                let until = tokio::time::Instant::now() + backoff;
                loop {
                    match tokio::time::timeout_at(until, query_rx.recv()).await {
                        Ok(Some(q)) => {
                            let _ = q.reply_tx.send(Err(DotError::Unavailable));
                        }
                        Ok(None) => {
                            info!("DoT task channel closed for {}", address);
                            return;
                        }
                        Err(_) => break,
                    }
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };

        // Each connection gets its own pending map, so a stale reader can
        // never drain the next connection's in-flight queries.
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let last_read = Arc::new(Mutex::new(Instant::now()));

        // The reader owns the read half in its own task and is never
        // cancelled mid-message, which would desync the TLS stream.
        let (reader, mut writer) = tokio::io::split(tls);
        let mut reader = BufReader::with_capacity(READ_BUFFER, reader);
        let pending_rd = pending.clone();
        let last_read_rd = last_read.clone();
        let mut reader_handle = tokio::spawn(async move {
            loop {
                match read_dns_response(&mut reader).await {
                    Ok(mut response) => {
                        *last_read_rd.lock() = Instant::now();
                        if response.len() < 2 {
                            continue;
                        }
                        let resp_id = u16::from_be_bytes([response[0], response[1]]);
                        let entry = pending_rd.lock().remove(&resp_id);
                        if let Some(entry) = entry {
                            // Restore original DNS ID before sending to caller
                            response[0] = (entry.original_dns_id >> 8) as u8;
                            response[1] = entry.original_dns_id as u8;
                            let _ = entry.reply_tx.send(Ok(response));
                            debug!("DoT matched response id={} from {}", resp_id, address);
                        } else {
                            debug!("DoT unmatched response id={} from {}, discarding", resp_id, address);
                        }
                    }
                    Err(e) => {
                        debug!("DoT reader {}: {}", address, e);
                        break;
                    }
                }
            }
        });

        let mut tick = tokio::time::interval(MAINTENANCE_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_write = Instant::now();
        // When the liveness probe was written, while one is unanswered.
        let mut probe_sent: Option<Instant> = None;
        let mut next = Some(first);
        let mut batch = Vec::new();

        let reason = loop {
            let query = match next.take() {
                Some(q) => q,
                None => tokio::select! {
                    _ = tick.tick() => {
                        let read_at = *last_read.lock();
                        // A probe is answered by any response arriving after
                        // it was sent; none within PROBE_TIMEOUT means dead.
                        // Judged on its own, so it still counts after the
                        // stuck query's caller has given up and been swept.
                        if let Some(sent) = probe_sent {
                            if read_at >= sent {
                                probe_sent = None;
                            } else if sent.elapsed() >= PROBE_TIMEOUT {
                                break STALLED;
                            }
                        }
                        // Suspect: the oldest outstanding query has waited
                        // STALL_TIMEOUT and nothing at all has been read
                        // since it was sent. Checked before the sweep, which
                        // would otherwise drop entries whose callers left.
                        let probe_wire = {
                            let mut map = pending.lock();
                            let suspect = map.values().map(|e| e.sent_at).min()
                                .is_some_and(|oldest| oldest.elapsed() >= STALL_TIMEOUT && read_at < oldest);
                            let wire = (suspect && probe_sent.is_none()).then(|| {
                                let id = unique_conn_id(&map, &NEXT_ID);
                                // Nobody awaits the probe's answer: the receiver
                                // is dropped, so the sweep below reclaims the
                                // entry; the reader still records the read.
                                let (reply_tx, _) = tokio::sync::oneshot::channel();
                                map.insert(id, PendingEntry { reply_tx, original_dns_id: id, sent_at: Instant::now() });
                                probe_query(id)
                            });
                            sweep_stale_pending(&mut map);
                            if wire.is_none() && probe_sent.is_none() && map.is_empty() && last_write.elapsed() >= IDLE_CLOSE {
                                break "idle";
                            }
                            wire
                        };
                        if let Some(wire) = probe_wire {
                            debug!("DoT query to {} unanswered for {:?}, probing the connection", address, STALL_TIMEOUT);
                            if let Err(e) = writer.write_all(&wire).await {
                                debug!("DoT probe write failed for {}: {}", address, e);
                                break "write failed";
                            }
                            probe_sent = Some(Instant::now());
                        }
                        continue;
                    }
                    q = query_rx.recv() => match q {
                        Some(q) => q,
                        None => {
                            info!("DoT task channel closed for {}", address);
                            reader_handle.abort();
                            fail_all_pending(&pending);
                            return;
                        }
                    },
                    _ = &mut reader_handle => break "closed by peer",
                },
            };

            batch.clear();
            {
                let mut map = pending.lock();
                let mut query = Some(query);
                let mut count = 0;
                while let Some(q) = query.take() {
                    // Registered BEFORE writing, so a very fast response
                    // still finds its entry.
                    enqueue(q, &mut map, &mut batch);
                    count += 1;
                    if count < MAX_WRITE_BATCH {
                        query = query_rx.try_recv().ok();
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            let written = async {
                writer.write_all(&batch).await?;
                writer.flush().await
            };
            if let Err(e) = written.await {
                // The entries stay pending and are failed with ConnectionClosed
                // below, so the callers resend them on a fresh connection.
                debug!("DoT write failed for {}: {}", address, e);
                break "write failed";
            }
            last_write = Instant::now();
        };

        debug!("DoT connection to {} closed: {}", address, reason);
        if reason == STALLED {
            warn!("DoT connection to {} stopped responding (probe unanswered), reconnecting", address);
        }
        reader_handle.abort();
        fail_all_pending(&pending);
    }
}

/// Register `query` as pending and append it to `out` under an ID that is
/// unique on this connection.
fn enqueue(query: DotQuery, pending: &mut HashMap<u16, PendingEntry>, out: &mut Vec<u8>) {
    // Wire format: [2-byte length][DNS message]; DNS ID at bytes 2-3
    let Some(&[_, _, hi, lo]) = query.data.first_chunk() else { return };
    if query.reply_tx.is_closed() {
        return; // caller gave up while the query was queued
    }
    // Skip IDs still in flight so a wrapped counter can never clobber a live
    // entry.
    let id = unique_conn_id(pending, &NEXT_ID);
    out.extend_from_slice(&query.data);
    let at = out.len() - query.data.len() + 2;
    out[at..at + 2].copy_from_slice(&id.to_be_bytes());
    pending.insert(id, PendingEntry {
        reply_tx: query.reply_tx,
        original_dns_id: u16::from_be_bytes([hi, lo]),
        sent_at: Instant::now(),
    });
}

/// Reason a connection is torn down after an unanswered liveness probe.
const STALLED: &str = "stalled (probe unanswered)";

/// Wire-format liveness probe: `. IN NS` with RD set, length-prefixed for
/// TCP. Every recursive resolver answers it, from cache, at once.
fn probe_query(id: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(19);
    msg.extend_from_slice(&17u16.to_be_bytes()); // length of the DNS message
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; QDCOUNT=1
    msg.extend_from_slice(&[0x00, 0x00, 0x02, 0x00, 0x01]); // root, NS, IN
    msg
}

/// Load the system native CA store into `root_store`, tolerating individual
/// unparseable certificates. A failure to load the store at all is logged and
/// leaves the store empty — DoT certificate verification then fails
/// per-connection instead of panicking the whole daemon at startup.
fn load_native_roots(root_store: &mut rustls::RootCertStore) {
    let result = rustls_native_certs::load_native_certs();
    let mut added = 0usize;
    for cert in result.certs {
        if root_store.add(cert).is_ok() {
            added += 1;
        }
    }
    if !result.errors.is_empty() {
        warn!(
            "Failed to load {} native CA certificates: {:?} (DoT verification may fail)",
            result.errors.len(),
            result.errors
        );
    }
    debug!("Loaded {added} native CA certificates");
}

/// Connect TCP + perform TLS handshake
async fn connect_tls(
    tls_config: &Arc<ClientConfig>,
    server_name: &ServerName<'static>,
    address: &SocketAddr,
) -> Result<tokio_rustls::TlsStream<TcpStream>, DotError> {
    let tcp = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| DotError::Timeout)??;
    // Queries are small and pipelined: don't let Nagle hold one back
    // waiting for the ACK of the previous one.
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(tls_config.clone());
    let tls = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        connector.connect(server_name.clone(), tcp),
    )
    .await
    .map_err(|_| DotError::TlsHandshake("timeout".into()))?
    .map_err(|e| DotError::TlsHandshake(e.to_string()))?;

    debug!("DoT connected to {}", address);
    Ok(tokio_rustls::TlsStream::Client(tls))
}

/// Read a DNS response from TLS stream: [2-byte len][payload]
async fn read_dns_response(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<u8>, DotError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let response_len = u16::from_be_bytes(len_buf) as usize;

    // Any other length is valid: refusing a large answer here would close the
    // connection and fail every other query on it.
    if response_len == 0 {
        return Err(DotError::ConnectionClosed);
    }

    let mut response = vec![0u8; response_len];
    reader.read_exact(&mut response).await?;

    Ok(response)
}

/// Remove pending entries whose caller timed out (oneshot receiver dropped).
/// Called periodically from the writer loop so entries can't leak when
/// traffic is low (previously only swept every 64 writes — B12).
fn sweep_stale_pending(pending: &mut HashMap<u16, PendingEntry>) {
    pending.retain(|_id, entry| !entry.reply_tx.is_closed());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending_entry() -> PendingEntry {
        let (reply_tx, _rx) = tokio::sync::oneshot::channel();
        PendingEntry { reply_tx, original_dns_id: 7, sent_at: Instant::now() }
    }

    #[test]
    fn test_sweep_removes_closed_callers() {
        let mut map = HashMap::new();
        // Entry 1: caller alive (receiver held)
        let (tx1, _rx1) = tokio::sync::oneshot::channel();
        map.insert(1, PendingEntry { reply_tx: tx1, original_dns_id: 1, sent_at: Instant::now() });
        // Entry 2: caller timed out (receiver dropped → sender closed)
        map.insert(2, pending_entry());
        // Entry 3: also closed
        map.insert(3, pending_entry());

        sweep_stale_pending(&mut map);

        assert!(map.contains_key(&1), "live caller must be retained");
        assert!(!map.contains_key(&2), "timed-out caller must be swept");
        assert!(!map.contains_key(&3), "timed-out caller must be swept");
        assert_eq!(map.len(), 1);
    }

    // ── unique_conn_id: never reuses an ID still pending on this conn ─────

    #[test]
    fn test_unique_conn_id_skips_pending_collision() {
        // Counter is about to yield 5, but 5 is still in-flight (pending).
        // The ID allocator must skip 5 and take the next free value.
        let counter = std::sync::atomic::AtomicU16::new(5);
        let mut pending = HashMap::new();
        pending.insert(5, pending_entry());
        pending.insert(6, pending_entry());

        let id = unique_conn_id(&pending, &counter);

        assert_eq!(id, 7, "pending IDs 5 and 6 must be skipped");
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 8);
    }

    #[test]
    fn test_unique_conn_id_wraps_around_without_hitting_pending() {
        // u16 counter wrapped to 0; 0 must not be reused while a stale entry
        // with ID 0 exists, and subsequent IDs must keep advancing.
        let counter = std::sync::atomic::AtomicU16::new(0);
        let mut pending = HashMap::new();
        pending.insert(0, pending_entry());

        let id = unique_conn_id(&pending, &counter);
        assert_eq!(id, 1);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    // ── probe_query: a valid length-prefixed `. IN NS` query ─────────────
    #[test]
    fn test_probe_query_is_valid_root_ns_query() {
        let wire = probe_query(0xBEEF);
        let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        assert_eq!(len, wire.len() - 2);
        let msg = hickory_proto::op::Message::from_vec(&wire[2..]).unwrap();
        assert_eq!(msg.metadata.id, 0xBEEF);
        assert!(msg.metadata.recursion_desired);
        let q = msg.queries.first().unwrap();
        assert!(q.name().is_root());
        assert_eq!(q.query_type(), hickory_proto::rr::RecordType::NS);
    }

    // ── load_native_roots: must never panic on a failing native store ─────

    #[test]
    fn test_load_native_roots_does_not_panic() {
        // Regression: `load_native_certs().expect(...)` panicked the whole
        // daemon at startup if the native store could not be loaded. The
        // loader must tolerate a missing/unreadable store and just leave the
        // root store empty (DoT verification fails per-connection instead).
        let mut root_store = rustls::RootCertStore::empty();
        load_native_roots(&mut root_store); // must not panic
        // The store may be empty or populated depending on the host; the
        // invariant is only that loading never panics.
    }
}
