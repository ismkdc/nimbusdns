// =============================================================================
// UDP batches - many datagrams per system call
// =============================================================================
// On Linux a batch is read with one recvmmsg and answered with one sendmmsg.
// Elsewhere a batch is a single datagram.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Most datagrams handled at once.
const BATCH: usize = if cfg!(target_os = "linux") { 32 } else { 1 };
/// Largest query accepted.
const MAX_QUERY: usize = 4096;

/// A received datagram and the answer to it.
pub struct Packet {
    data: Box<[u8; MAX_QUERY]>,
    len: usize,
    from: SocketAddr,
    /// Sent back by `Batch::send` unless empty.
    pub reply: Vec<u8>,
}

impl Packet {
    pub fn parts(&mut self) -> (&[u8], SocketAddr, &mut Vec<u8>) {
        (&self.data[..self.len], self.from, &mut self.reply)
    }
}

pub struct Batch {
    packets: Vec<Packet>,
    received: usize,
}

impl Batch {
    pub fn new() -> Self {
        let packet = || Packet {
            data: Box::new([0; MAX_QUERY]),
            len: 0,
            from: SocketAddr::from(([0; 4], 0)),
            reply: Vec::with_capacity(512),
        };
        Self { packets: std::iter::repeat_with(packet).take(BATCH).collect(), received: 0 }
    }

    /// Wait for a datagram, then take along whatever else is there.
    pub fn recv(&mut self, socket: &UdpSocket) -> io::Result<&mut [Packet]> {
        self.received = 0;
        self.received = imp::recv(socket, &mut self.packets)?;
        let received = &mut self.packets[..self.received];
        for packet in received.iter_mut() {
            packet.reply.clear();
        }
        Ok(received)
    }

    /// Send the replies. One that can't be sent (its client is gone, say)
    /// does not hold up the others.
    pub fn send(&self, socket: &UdpSocket) {
        imp::send(socket, &self.packets[..self.received]);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{BATCH, Packet};
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::AsRawFd;

    /// Large enough for, and aligned as, both address families.
    #[repr(C)]
    #[derive(Clone, Copy)]
    union Address {
        family: libc::sa_family_t,
        v4: libc::sockaddr_in,
        v6: libc::sockaddr_in6,
    }

    fn decode(a: &Address) -> Option<SocketAddr> {
        // SAFETY: every bit pattern is valid for these integer-only structs,
        // and the address was fully initialised (zeroed, then written to by
        // the kernel).
        unsafe {
            match i32::from(a.family) {
                libc::AF_INET => Some(SocketAddr::V4(SocketAddrV4::new(
                    a.v4.sin_addr.s_addr.to_ne_bytes().into(),
                    u16::from_be(a.v4.sin_port),
                ))),
                libc::AF_INET6 => Some(SocketAddr::V6(SocketAddrV6::new(
                    a.v6.sin6_addr.s6_addr.into(),
                    u16::from_be(a.v6.sin6_port),
                    a.v6.sin6_flowinfo,
                    a.v6.sin6_scope_id,
                ))),
                _ => None,
            }
        }
    }

    fn encode(addr: SocketAddr) -> (Address, libc::socklen_t) {
        // SAFETY: all-zero is a valid value of these C structs.
        let mut a: Address = unsafe { zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                a.v4 = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) },
                    sin_zero: [0; 8],
                };
                (a, size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            SocketAddr::V6(v6) => {
                a.v6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                    sin6_scope_id: v6.scope_id(),
                };
                (a, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    }

    pub fn recv(socket: &UdpSocket, packets: &mut [Packet]) -> io::Result<usize> {
        let count = packets.len().min(BATCH);
        // SAFETY: all-zero is a valid value of these C structs.
        let (mut addrs, mut iovs, mut msgs): ([Address; BATCH], [libc::iovec; BATCH], [libc::mmsghdr; BATCH]) =
            unsafe { (zeroed(), zeroed(), zeroed()) };
        for i in 0..count {
            iovs[i].iov_base = packets[i].data.as_mut_ptr().cast();
            iovs[i].iov_len = packets[i].data.len();
            let hdr = &mut msgs[i].msg_hdr;
            hdr.msg_name = (&raw mut addrs[i]).cast();
            hdr.msg_namelen = size_of::<Address>() as libc::socklen_t;
            hdr.msg_iov = &raw mut iovs[i];
            hdr.msg_iovlen = 1;
        }
        // SAFETY: the first `count` headers point to buffers and addresses of
        // the lengths given, all of which outlive the call.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_WAITFORONE as _,
                std::ptr::null_mut(),
            )
        };
        let received = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
        for i in 0..received {
            // A datagram without a sender can't be answered: length 0 makes
            // it an invalid query.
            let from = decode(&addrs[i]);
            packets[i].len = if from.is_some() { msgs[i].msg_len as usize } else { 0 };
            packets[i].from = from.unwrap_or(packets[i].from);
        }
        Ok(received)
    }

    pub fn send(socket: &UdpSocket, packets: &[Packet]) {
        // SAFETY: all-zero is a valid value of these C structs.
        let (mut addrs, mut iovs, mut msgs): ([Address; BATCH], [libc::iovec; BATCH], [libc::mmsghdr; BATCH]) =
            unsafe { (zeroed(), zeroed(), zeroed()) };
        let mut count = 0;
        for packet in packets.iter().filter(|p| !p.reply.is_empty()).take(BATCH) {
            let (addr, addr_len) = encode(packet.from);
            addrs[count] = addr;
            // sendmmsg only reads the data; the C type is just not const.
            iovs[count].iov_base = packet.reply.as_ptr().cast_mut().cast();
            iovs[count].iov_len = packet.reply.len();
            let hdr = &mut msgs[count].msg_hdr;
            hdr.msg_name = (&raw mut addrs[count]).cast();
            hdr.msg_namelen = addr_len;
            hdr.msg_iov = &raw mut iovs[count];
            hdr.msg_iovlen = 1;
            count += 1;
        }
        let mut next = 0;
        while next < count {
            // SAFETY: headers `next..count` were filled in above and point to
            // data that outlives the call.
            let sent = unsafe {
                libc::sendmmsg(socket.as_raw_fd(), msgs.as_mut_ptr().add(next), (count - next) as libc::c_uint, 0)
            };
            match usize::try_from(sent) {
                Ok(sent) if sent > 0 => next += sent,
                _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                // The error is about the first message: go on after it.
                _ => next += 1,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::Packet;
    use std::io;
    use std::net::UdpSocket;

    pub fn recv(socket: &UdpSocket, packets: &mut [Packet]) -> io::Result<usize> {
        let packet = &mut packets[0];
        (packet.len, packet.from) = socket.recv_from(&mut packet.data[..])?;
        Ok(1)
    }

    pub fn send(socket: &UdpSocket, packets: &[Packet]) {
        for packet in packets.iter().filter(|p| !p.reply.is_empty()) {
            let _ = socket.send_to(&packet.reply, packet.from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn roundtrip(bind: &str) {
        let server = UdpSocket::bind(bind).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let clients: Vec<_> = (0..50u8)
            .map(|i| {
                let c = UdpSocket::bind(bind).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                c.send_to(&vec![i; 1 + i as usize * 20], server.local_addr().unwrap()).unwrap();
                c
            })
            .collect();
        let mut batch = Batch::new();
        let mut seen = 0;
        while seen < clients.len() {
            let packets = batch.recv(&server).unwrap();
            assert!(!packets.is_empty());
            seen += packets.len();
            for packet in packets {
                let (data, from, reply) = packet.parts();
                assert_eq!(data.len(), 1 + data[0] as usize * 20);
                assert!(clients.iter().any(|c| c.local_addr().unwrap() == from));
                assert!(reply.is_empty(), "left over from the batch before");
                // Every third gets no answer.
                if !data[0].is_multiple_of(3) {
                    reply.extend_from_slice(data);
                    reply.push(99);
                }
            }
            batch.send(&server);
        }
        for (i, client) in clients.iter().enumerate() {
            if i % 3 == 0 {
                client.set_nonblocking(true).unwrap();
            }
            let mut buf = [0; 2048];
            match client.recv(&mut buf) {
                Ok(n) => assert_eq!((i % 3 != 0, n, buf[0] as usize, buf[n - 1]), (true, 2 + i * 20, i, 99)),
                Err(_) => assert_eq!(i % 3, 0),
            }
        }
    }

    #[test]
    fn test_batches_ipv4() {
        roundtrip("127.0.0.1:0");
    }

    #[test]
    fn test_batches_ipv6() {
        roundtrip("[::1]:0");
    }

    #[test]
    fn test_unsendable_reply_does_not_hold_up_others() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut batch = Batch::new();
        for packet in &mut batch.packets {
            packet.from = client.local_addr().unwrap();
            packet.reply = b"ok".to_vec();
        }
        batch.received = batch.packets.len();
        if batch.received > 1 {
            batch.packets[0].from = "127.0.0.1:0".parse().unwrap(); // no such port
        }
        batch.send(&server);
        for _ in 0..batch.received.saturating_sub(1).max(1) {
            assert_eq!(client.recv(&mut [0; 16]).unwrap(), 2);
        }
    }
}
