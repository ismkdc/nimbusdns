//! A fake upstream for load tests: answers every query with `10.9.9.9`,
//! TTL 300, over UDP and DNS-over-TLS on the same port.
//!
//!   cargo run --release --example bench_upstream -- 127.0.0.1:5301 [delay-ms] [cert.pem]
//!
//! The self-signed certificate (for `bench.test`) is written to `cert.pem`;
//! start nimbusdns with `SSL_CERT_FILE=cert.pem` to trust it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Header and question of `query` plus one A record; `None` if malformed.
fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let mut end = 12;
    while *query.get(end)? != 0 {
        end += 1 + query[end] as usize;
    }
    end += 5;
    let mut r = query.get(..end)?.to_vec();
    r[2] |= 0x80;
    r[3] = 0x80;
    r[4..12].copy_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
    r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 10, 9, 9, 9]);
    Some(r)
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let addr: SocketAddr = args.next().expect("address").parse().unwrap();
    let delay = Duration::from_millis(args.next().map_or(0, |d| d.parse().unwrap()));
    let cert_path = args.next().unwrap_or_else(|| "cert.pem".into());

    let ca = rcgen::generate_simple_self_signed(vec!["bench.test".into()]).unwrap();
    std::fs::write(cert_path, ca.cert.pem()).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ca.signing_key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ca.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

    for _ in 0..2 {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        s.set_reuse_port(true).unwrap();
        let _ = s.set_recv_buffer_size(4 << 20);
        s.set_nonblocking(true).unwrap();
        s.bind(&addr.into()).unwrap();
        let sock = Arc::new(UdpSocket::from_std(s.into()).unwrap());
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
                let Some(r) = answer(&buf[..n]) else { continue };
                if delay.is_zero() {
                    let _ = sock.send_to(&r, from).await;
                } else {
                    let sock = sock.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = sock.send_to(&r, from).await;
                    });
                }
            }
        });
    }

    let listener = TcpListener::bind(addr).await.unwrap();
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let (rd, mut wr) = tokio::io::split(tls);
            let mut rd = tokio::io::BufReader::with_capacity(64 << 10, rd);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            tokio::spawn(async move {
                let mut out = Vec::new();
                while let Some(first) = rx.recv().await {
                    out.clear();
                    let mut next = Some(first);
                    while let Some(m) = next {
                        out.extend_from_slice(&(m.len() as u16).to_be_bytes());
                        out.extend_from_slice(&m);
                        next = rx.try_recv().ok();
                    }
                    if wr.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
            while let Ok(len) = rd.read_u16().await {
                let mut q = vec![0u8; len as usize];
                if rd.read_exact(&mut q).await.is_err() {
                    return;
                }
                let Some(r) = answer(&q) else { return };
                if delay.is_zero() {
                    let _ = tx.send(r);
                } else {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = tx.send(r);
                    });
                }
            }
        });
    }
}
