// =============================================================================
// Wire format - DNS messages as bytes
// =============================================================================
// Queries and answers are read and written in place. The server never needs a
// decoded message: it looks at the question, and hands on an upstream's answer
// with a different ID, spelling of the name and TTLs.

use std::net::IpAddr;
use std::ops::{Deref, Range};

const HEADER_LEN: usize = 12;
const MAX_NAME: usize = 255;

const TYPE_A: u16 = 1;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;

pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

// Flags in header bytes 2 and 3.
const QR: u8 = 0x80;
const AA: u8 = 0x04;
const TC: u8 = 0x02;
const RD: u8 = 0x01;
const RA: u8 = 0x80;
const CD: u8 = 0x10;

const OPT_LEN: usize = 11;
/// UDP payload size we announce to clients.
const OUR_PAYLOAD: u16 = 4096;
/// UDP payload size we announce to upstreams: the largest that is never
/// fragmented (DNS flag day 2020). Longer answers come over TCP.
const UPSTREAM_PAYLOAD: u16 = 1232;
/// TTL of the address in a blocked answer.
const BLOCKED_TTL: u32 = 2;

fn read_u16(msg: &[u8], pos: usize) -> Option<u16> {
    msg.get(pos..)?.first_chunk().map(|b| u16::from_be_bytes(*b))
}

fn read_u32(msg: &[u8], pos: usize) -> Option<u32> {
    msg.get(pos..)?.first_chunk().map(|b| u32::from_be_bytes(*b))
}

/// Position just after the name that starts at `pos`.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        match len {
            0 => return Some(pos + 1),
            1..=63 => pos += 1 + len,
            // A compression pointer (two bytes) always ends a name.
            l if l & 0xC0 == 0xC0 => return Some(pos + 2),
            _ => return None,
        }
    }
}

// -----------------------------------------------------------------------------
// Queries
// -----------------------------------------------------------------------------

/// EDNS data of a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    pub payload: u16,
    pub dnssec_ok: bool,
}

/// A valid query with one question.
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    id: [u8; 2],
    flags: [u8; 2],
    /// Name, type and class.
    question: &'a [u8],
    pub edns: Option<Edns>,
}

/// Why a packet is not a query we can work on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Too short, or itself a response. A server must not answer responses:
    /// that is how two servers end up bouncing packets at each other forever.
    Ignore,
    /// Answer with this code (see `header_only`).
    Answer(u8),
}

impl<'a> Query<'a> {
    pub fn parse(msg: &'a [u8]) -> Result<Self, Invalid> {
        if msg.len() < HEADER_LEN || msg[2] & QR != 0 {
            return Err(Invalid::Ignore);
        }
        if msg[2] & 0x78 != 0 {
            return Err(Invalid::Answer(NOTIMP)); // not a standard query
        }
        Self::parse_body(msg).ok_or(Invalid::Answer(FORMERR))
    }

    fn parse_body(msg: &'a [u8]) -> Option<Self> {
        if read_u16(msg, 4)? != 1 {
            return None;
        }
        // The name of the first question has nothing to point back to.
        let mut end = HEADER_LEN;
        loop {
            match *msg.get(end)? as usize {
                0 => break,
                len @ 1..=63 => end += 1 + len,
                _ => return None,
            }
        }
        end += 1;
        if end - HEADER_LEN > MAX_NAME {
            return None;
        }
        end += 4;
        let question = msg.get(HEADER_LEN..end)?;

        let records = (6..12).step_by(2).map(|at| read_u16(msg, at).unwrap_or(0) as usize).sum();
        let mut edns = None;
        let mut pos = end;
        for _ in 0..records {
            let fixed = skip_name(msg, pos)?;
            if read_u16(msg, fixed)? == TYPE_OPT {
                edns = Some(Edns {
                    payload: read_u16(msg, fixed + 2)?,
                    dnssec_ok: *msg.get(fixed + 6)? & 0x80 != 0,
                });
            }
            pos = fixed + 10 + read_u16(msg, fixed + 8)? as usize;
            if pos > msg.len() {
                return None;
            }
        }
        Some(Self { id: [msg[0], msg[1]], flags: [msg[2], msg[3]], question, edns })
    }

    pub fn qtype(&self) -> u16 {
        read_u16(self.question, self.question.len() - 4).unwrap_or(0)
    }

    /// The largest answer this client takes over UDP (RFC 6891). Capped: a
    /// client may claim up to 65535, but a datagram that large is refused by
    /// the kernel or lost in fragments.
    pub fn udp_limit(&self) -> usize {
        self.edns.map_or(512, |e| e.payload.clamp(512, OUR_PAYLOAD)) as usize
    }

    pub fn key(&self) -> KeyBuf {
        let (name, type_class) = self.question.split_at(self.question.len() - 4);
        let mut bytes = [0; KEY_NAME + MAX_NAME];
        bytes[..4].copy_from_slice(type_class);
        bytes[4] = self.flags[1] & CD | u8::from(self.edns.is_some_and(|e| e.dnssec_ok));
        let len = KEY_NAME + name.len();
        bytes[KEY_NAME..len].copy_from_slice(name);
        // Also covers the length bytes: they are below any letter.
        bytes[KEY_NAME..len].make_ascii_lowercase();
        KeyBuf { bytes, len }
    }

    /// Write our header and the question; returns where the message starts.
    fn begin(&self, out: &mut Vec<u8>, flags: u8, rcode: u8, answers: u8) {
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&[QR | flags | self.flags[0] & RD, RA | self.flags[1] & CD | rcode]);
        out.extend_from_slice(&[0, 1, 0, answers, 0, 0, 0, u8::from(self.edns.is_some())]);
        out.extend_from_slice(self.question);
    }

    /// Our OPT record, for a client that sent one.
    fn push_opt(&self, out: &mut Vec<u8>) {
        if let Some(edns) = self.edns {
            push_opt(out, OUR_PAYLOAD, edns.dnssec_ok);
        }
    }

    /// Append an answer of our own to `out`: a bare code, or `address` for a
    /// question of that address type.
    pub fn reply(&self, rcode: u8, address: Option<IpAddr>, out: &mut Vec<u8>) {
        self.begin(out, 0, rcode, u8::from(address.is_some()));
        if let Some(address) = address {
            out.extend_from_slice(&[0xC0, HEADER_LEN as u8]);
            out.extend_from_slice(&self.question[self.question.len() - 4..]);
            out.extend_from_slice(&BLOCKED_TTL.to_be_bytes());
            match address {
                IpAddr::V4(ip) => {
                    out.extend_from_slice(&[0, 4]);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.extend_from_slice(&[0, 16]);
                    out.extend_from_slice(&ip.octets());
                }
            }
        }
        self.push_opt(out);
    }

    /// The address a blocked name resolves to for this question, if it asks
    /// for one: `ip` when it is of the right family, else the null address.
    pub fn blocked_address(&self, ip: Option<IpAddr>) -> Option<IpAddr> {
        match (self.qtype(), ip) {
            (TYPE_A, Some(ip @ IpAddr::V4(_))) | (TYPE_AAAA, Some(ip @ IpAddr::V6(_))) => Some(ip),
            (TYPE_A, _) => Some(IpAddr::from([0; 4])),
            (TYPE_AAAA, _) => Some(IpAddr::from([0; 16])),
            _ => None,
        }
    }
}

/// Append an answer with nothing but a header, for a query whose question
/// could not be read.
pub fn header_only(query: &[u8], rcode: u8, out: &mut Vec<u8>) {
    if let Some(header) = query.first_chunk::<HEADER_LEN>() {
        out.extend_from_slice(&header[..2]);
        out.extend_from_slice(&[QR | header[2] & (0x78 | RD), RA | rcode]);
        out.extend_from_slice(&[0; 8]);
    }
}

fn push_opt(out: &mut Vec<u8>, payload: u16, dnssec_ok: bool) {
    let [hi, lo] = payload.to_be_bytes();
    let flags = if dnssec_ok { 0x80 } else { 0 };
    let opt: [u8; OPT_LEN] = [0, 0, TYPE_OPT as u8, hi, lo, 0, 0, flags, 0, 0, 0];
    out.extend_from_slice(&opt);
}

// -----------------------------------------------------------------------------
// Keys
// -----------------------------------------------------------------------------

/// Where the name starts in a key.
const KEY_NAME: usize = 5;

/// Identifies an answer: type, class, a flag byte (DO, CD) and the name in
/// lower case. Answers to CD queries may hold data that failed DNSSEC
/// validation, so they are kept apart from the others.
#[derive(Clone, Copy)]
pub struct KeyBuf {
    bytes: [u8; KEY_NAME + MAX_NAME],
    len: usize,
}

impl Deref for KeyBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The name in `key` as text without a final dot, for matching and logs.
/// Bytes that would be ambiguous there show up as `?`.
pub fn key_domain<'b>(key: &[u8], buf: &'b mut [u8; MAX_NAME]) -> &'b str {
    let name = key.get(KEY_NAME..).unwrap_or_default();
    let mut pos = 0;
    while let Some(&len @ 1..) = name.get(pos) {
        let label = pos + 1..(pos + 1 + len as usize).min(name.len());
        for i in label.clone() {
            buf[i - 1] = match name[i] {
                b'.' | b'\\' | 0..0x20 | 0x7F.. => b'?',
                b => b,
            };
        }
        pos = label.end;
        buf[pos - 1] = b'.';
    }
    str::from_utf8(&buf[..pos.saturating_sub(1)]).unwrap_or_default()
}

/// The query to send upstream for `key`. It is shared by every client asking
/// for the same thing, so it says nothing about any of them.
pub fn upstream_query(key: &[u8], id: u16) -> Vec<u8> {
    let (head, name) = key.split_at(KEY_NAME);
    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 4 + OPT_LEN);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[RD, head[4] & CD, 0, 1, 0, 0, 0, 0, 0, 1]);
    out.extend_from_slice(name);
    out.extend_from_slice(&head[..4]);
    push_opt(&mut out, UPSTREAM_PAYLOAD, head[4] & 1 != 0);
    out
}

// -----------------------------------------------------------------------------
// Answers
// -----------------------------------------------------------------------------

/// Whether `response` answers `query` (one made by `upstream_query`): same
/// ID and question. Anything else is a late answer or a spoofed one.
pub fn is_answer_to(response: &[u8], query: &[u8]) -> bool {
    let question = HEADER_LEN..query.len().saturating_sub(OPT_LEN);
    response.len() >= question.end
        && response[2] & QR != 0
        && response[..2] == query[..2]
        && response[4..6] == [0, 1]
        && response[question.clone()].eq_ignore_ascii_case(&query[question])
}

/// Whether an answer was cut short to fit a datagram.
pub fn is_truncated(response: &[u8]) -> bool {
    response.get(2).is_some_and(|flags| flags & TC != 0)
}

/// An upstream's answer, ready to be sent to any number of clients.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// The message without its OPT record, which only concerns one hop.
    data: Box<[u8]>,
    ttl_offsets: Box<[u16]>,
    /// Seconds it may be cached for; 0 means not at all.
    pub ttl: u32,
}

/// What the TTLs of an answer sent to a client should say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    /// The original TTLs minus the seconds spent in the cache.
    Aged(u32),
    /// The same TTL for every record (stale answers, RFC 8767).
    Fixed(u32),
}

#[derive(Default)]
struct Scan {
    ttl_offsets: Vec<u16>,
    min_answer_ttl: Option<u32>,
    soa_ttl: Option<u32>,
    opt: Option<Range<usize>>,
    end: usize,
}

fn scan(msg: &[u8]) -> Option<Scan> {
    let mut scan = Scan::default();
    let mut pos = HEADER_LEN;
    for _ in 0..read_u16(msg, 4)? {
        pos = skip_name(msg, pos)? + 4;
    }
    for section in 0..3 {
        for _ in 0..read_u16(msg, 6 + 2 * section)? {
            let fixed = skip_name(msg, pos)?;
            let rtype = read_u16(msg, fixed)?;
            // A TTL with the top bit set counts as zero (RFC 2181 §8).
            let ttl = read_u32(msg, fixed + 4).map(|t| if t >> 31 == 0 { t } else { 0 })?;
            let end = fixed + 10 + read_u16(msg, fixed + 8)? as usize;
            if end > msg.len() {
                return None;
            }
            if rtype == TYPE_OPT {
                scan.opt = Some(pos..end);
            } else {
                scan.ttl_offsets.push(u16::try_from(fixed + 4).ok()?);
            }
            let lower = |old: Option<u32>, new: u32| Some(old.map_or(new, |o| o.min(new)));
            if section == 0 {
                scan.min_answer_ttl = lower(scan.min_answer_ttl, ttl);
            } else if section == 1 && rtype == TYPE_SOA {
                // Negative answers live for the lower of the SOA's own TTL and
                // its last field (RFC 2308 §5).
                scan.soa_ttl = lower(scan.soa_ttl, ttl.min(read_u32(msg, end - 4)?));
            }
            pos = end;
        }
    }
    scan.end = pos;
    Some(scan)
}

impl Answer {
    /// Take in a response from upstream; `None` if it is malformed.
    pub fn new(mut msg: Vec<u8>) -> Option<Self> {
        let mut found = scan(&msg)?;
        msg.truncate(found.end);
        if let Some(opt) = found.opt.clone() {
            if opt.end == msg.len() {
                msg.truncate(opt.start);
                let additional = read_u16(&msg, 10)? - 1;
                msg[10..12].copy_from_slice(&additional.to_be_bytes());
            } else {
                // Names after the record may point past it: write the
                // message anew without it.
                let mut decoded = hickory_proto::op::Message::from_vec(&msg).ok()?;
                decoded.edns = None;
                msg = decoded.to_vec().ok()?;
                found = scan(&msg)?;
            }
        }
        // We answer as a recursive forwarder: recursion is available here
        // (whatever the upstream says) and the answer is not authoritative.
        msg[2] &= !AA;
        msg[3] |= RA;
        let mut answer = Self { data: msg.into(), ttl_offsets: found.ttl_offsets.into(), ttl: 0 };
        if !answer.is_failure() && !is_truncated(&answer.data) {
            answer.ttl = found.min_answer_ttl.or(found.soa_ttl).unwrap_or(0);
        }
        Some(answer)
    }

    /// Whether this is an upstream's own trouble (or refusal) rather than an
    /// answer about the name.
    pub fn is_failure(&self) -> bool {
        matches!(self.data[3] & 0x0F, FORMERR | SERVFAIL | NOTIMP | REFUSED)
    }

    /// Append this answer to `out` for one client: its ID, flags and spelling
    /// of the name (clients that randomise case, "0x20", drop an answer that
    /// spells it differently), and TTLs per `ttl`. If that is longer than
    /// `limit` the client gets a truncated answer and will retry over TCP.
    pub fn write_for(&self, query: &Query, ttl: Ttl, limit: usize, out: &mut Vec<u8>) {
        let opt_len = if query.edns.is_some() { OPT_LEN } else { 0 };
        if self.data.len() + opt_len > limit {
            query.begin(out, TC, self.data[3] & 0x0F, 0);
            query.push_opt(out);
            return;
        }
        let start = out.len();
        out.extend_from_slice(&self.data);
        let msg = &mut out[start..];
        msg[..2].copy_from_slice(&query.id);
        msg[2] = msg[2] & !RD | query.flags[0] & RD;
        // `is_answer_to` made sure that only the spelling can differ.
        if let Some(question) = msg.get_mut(HEADER_LEN..HEADER_LEN + query.question.len()) {
            question.copy_from_slice(query.question);
        }
        if ttl != Ttl::Aged(0) {
            for &at in &self.ttl_offsets {
                if let Some(field) = msg.get_mut(at as usize..).and_then(|m| m.first_chunk_mut()) {
                    *field = match ttl {
                        Ttl::Aged(secs) => u32::from_be_bytes(*field).saturating_sub(secs),
                        Ttl::Fixed(secs) => secs,
                    }
                    .to_be_bytes();
                }
            }
        }
        if query.edns.is_some() {
            let additional = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
            msg[10..12].copy_from_slice(&additional.to_be_bytes());
            query.push_opt(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns as HickoryEdns, Message, OpCode, Query as Question, ResponseCode};
    use hickory_proto::rr::rdata::{A, NS, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn query_msg(domain: &str, qtype: RecordType, edns: Option<(u16, bool)>) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = 0xABCD;
        m.metadata.recursion_desired = true;
        m.add_query(Question::query(name(domain), qtype));
        if let Some((payload, dnssec_ok)) = edns {
            let mut e = HickoryEdns::new();
            e.set_max_payload(payload).set_dnssec_ok(dnssec_ok);
            m.set_edns(e);
        }
        m.to_vec().unwrap()
    }

    /// Answers, authority, additional and an OPT record.
    fn response() -> Message {
        let mut m = Message::response(7, OpCode::Query);
        m.metadata.authoritative = true;
        m.add_query(Question::query(name("www.example.com."), RecordType::A));
        m.add_answer(Record::from_rdata(name("www.example.com."), 300, RData::A(A::new(192, 0, 2, 1))));
        m.add_answer(Record::from_rdata(name("www.example.com."), 60, RData::A(A::new(192, 0, 2, 2))));
        m.add_authority(Record::from_rdata(name("example.com."), 3600, RData::NS(NS(name("ns1.example.com.")))));
        m.add_additional(Record::from_rdata(name("ns1.example.com."), 100, RData::A(A::new(192, 0, 2, 3))));
        let mut e = HickoryEdns::new();
        e.set_max_payload(1232).set_dnssec_ok(true);
        m.set_edns(e);
        m
    }

    fn write(answer: &Answer, query: &[u8], ttl: Ttl, limit: usize) -> Message {
        // Whatever is in the buffer already must stay.
        let mut out = b"xx".to_vec();
        answer.write_for(&Query::parse(query).unwrap(), ttl, limit, &mut out);
        assert!(out.starts_with(b"xx"));
        Message::from_vec(&out[2..]).unwrap()
    }

    fn ttls(m: &Message) -> Vec<u32> {
        m.answers.iter().chain(&m.authorities).chain(&m.additionals).map(|r| r.ttl).collect()
    }

    #[test]
    fn test_parse_query() {
        let msg = query_msg("Www.Example.com.", RecordType::AAAA, Some((1400, true)));
        let q = Query::parse(&msg).unwrap();
        assert_eq!((q.qtype(), q.udp_limit()), (28, 1400));
        assert_eq!(q.edns, Some(Edns { payload: 1400, dnssec_ok: true }));
        let plain = query_msg("a.", RecordType::A, None);
        assert_eq!(Query::parse(&plain).unwrap().udp_limit(), 512);
        for (claimed, used) in [(100, 512), (65535, 4096)] {
            let msg = query_msg("a.", RecordType::A, Some((claimed, false)));
            assert_eq!(Query::parse(&msg).unwrap().udp_limit(), used);
        }
    }

    #[test]
    fn test_parse_rejects_what_is_not_a_query() {
        let good = query_msg("www.example.com.", RecordType::A, Some((1232, false)));
        assert_eq!(Query::parse(&good[..11]).unwrap_err(), Invalid::Ignore);
        let with = |at: usize, value: u8| {
            let mut m = good.clone();
            m[at] = value;
            Query::parse(&m).map(|_| ()).unwrap_err()
        };
        assert_eq!(with(2, 0x81), Invalid::Ignore, "a response");
        assert_eq!(with(2, 0x20), Invalid::Answer(NOTIMP), "NOTIFY");
        assert_eq!(with(5, 0), Invalid::Answer(FORMERR), "no question");
        assert_eq!(with(5, 2), Invalid::Answer(FORMERR), "two questions");
        assert_eq!(with(12, 0xC0), Invalid::Answer(FORMERR), "compressed question");
        // Cut anywhere, it is malformed and never a panic.
        for len in 12..good.len() {
            assert_eq!(Query::parse(&good[..len]).unwrap_err(), Invalid::Answer(FORMERR), "{len} bytes");
        }
        let mut out = Vec::new();
        header_only(&good, FORMERR, &mut out);
        let m = Message::from_vec(&out).unwrap();
        assert_eq!((m.metadata.id, m.metadata.response_code), (0xABCD, ResponseCode::FormErr));
    }

    #[test]
    fn test_key_ignores_case_only() {
        let key = |d: &str, t, e| Query::parse(&query_msg(d, t, e)).unwrap().key().to_vec();
        let base = key("www.example.com.", RecordType::A, None);
        assert_eq!(base, key("WWW.eXample.com.", RecordType::A, Some((1232, false))));
        assert_ne!(base, key("www.example.org.", RecordType::A, None));
        assert_ne!(base, key("www.example.com.", RecordType::AAAA, None));
        assert_ne!(base, key("www.example.com.", RecordType::A, Some((1232, true))));
        let mut cd = query_msg("www.example.com.", RecordType::A, None);
        cd[3] |= CD;
        assert_ne!(base, Query::parse(&cd).unwrap().key().to_vec());
    }

    #[test]
    fn test_key_domain() {
        let text = |msg: &[u8]| {
            key_domain(&Query::parse(msg).unwrap().key(), &mut [0; MAX_NAME]).to_string()
        };
        assert_eq!(text(&query_msg("Ads.Example.com.", RecordType::A, None)), "ads.example.com");
        assert_eq!(text(&query_msg(".", RecordType::NS, None)), "");
        assert_eq!(text(&query_msg("xn--bcher-kva.example.", RecordType::A, None)), "xn--bcher-kva.example");
        // The longest name there is, and bytes that are not plain text.
        let long = [["a".repeat(63).as_str(); 3].join("."), "b".repeat(61)].join(".");
        assert_eq!(text(&query_msg(&format!("{long}."), RecordType::A, None)), long);
        let mut odd = query_msg("abcd.example.", RecordType::A, None);
        odd[13..17].copy_from_slice(b"a.\xFF\\");
        assert_eq!(text(&odd), "a???.example");
    }

    #[test]
    fn test_upstream_query() {
        let msg = query_msg("Www.Example.com.", RecordType::AAAA, Some((4000, true)));
        let up = upstream_query(&Query::parse(&msg).unwrap().key(), 77);
        let m = Message::from_vec(&up).unwrap();
        assert_eq!((m.metadata.id, m.metadata.recursion_desired, m.queries.len()), (77, true, 1));
        assert_eq!(m.queries[0].name().to_ascii(), "www.example.com.");
        assert_eq!(m.queries[0].query_type(), RecordType::AAAA);
        let edns = m.edns.as_ref().unwrap();
        assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, true));

        // Its answer is told apart from anything else.
        let mut r = Message::response(77, OpCode::Query);
        r.add_query(m.queries[0].clone());
        let good = r.to_vec().unwrap();
        assert!(is_answer_to(&good, &up));
        assert!(!is_answer_to(&up, &up), "a query is not an answer");
        for (at, what) in [(1, "ID"), (13, "name"), (good.len() - 3, "type"), (good.len() - 1, "class")] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(!is_answer_to(&bad, &up), "other {what}");
        }
        assert!(!is_answer_to(&good[..12], &up));
    }

    #[test]
    fn test_answer_for_client() {
        let answer = Answer::new(response().to_vec().unwrap()).unwrap();
        assert_eq!(answer.ttl, 60, "lowest answer TTL");
        let plain = query_msg("wWw.ExAmple.cOm.", RecordType::A, None);
        let m = write(&answer, &plain, Ttl::Aged(100), 512);
        assert_eq!(m.metadata.id, 0xABCD);
        assert!(m.metadata.recursion_available && !m.metadata.authoritative && m.metadata.recursion_desired);
        assert_eq!(m.queries[0].name().to_ascii(), "wWw.ExAmple.cOm.");
        assert_eq!(ttls(&m), [200, 0, 3500, 0]);
        assert!(m.edns.is_none(), "the client sent no EDNS");

        let edns = query_msg("www.example.com.", RecordType::A, Some((1232, false)));
        let m = write(&answer, &edns, Ttl::Fixed(30), 1232);
        assert_eq!(ttls(&m), [30; 4]);
        assert!(!m.edns.unwrap().flags().dnssec_ok);
    }

    #[test]
    fn test_answer_too_long_is_truncated() {
        let answer = Answer::new(response().to_vec().unwrap()).unwrap();
        let q = query_msg("www.example.com.", RecordType::A, Some((512, false)));
        assert!(!write(&answer, &q, Ttl::Aged(0), answer.data.len() + OPT_LEN).metadata.truncation);
        let m = write(&answer, &q, Ttl::Aged(0), answer.data.len() + OPT_LEN - 1);
        assert!(m.metadata.truncation && m.answers.is_empty() && m.edns.is_some());
        assert_eq!(m.queries.len(), 1);
    }

    #[test]
    fn test_opt_record_before_others_is_removed() {
        let mut bytes = response().to_vec().unwrap();
        // Append a record after OPT.
        bytes.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4]);
        bytes[11] += 1;
        let answer = Answer::new(bytes).unwrap();
        let m = Message::from_vec(&answer.data).unwrap();
        assert!(m.edns.is_none());
        assert_eq!(m.additionals.len(), 2);
    }

    #[test]
    fn test_ttl_of_negative_answers_and_failures() {
        let soa = |ttl, minimum| {
            let mut m = Message::response(1, OpCode::Query);
            m.metadata.response_code = ResponseCode::NXDomain;
            m.add_query(Question::query(name("no.example.com."), RecordType::A));
            m.add_authority(Record::from_rdata(name("example.com."), ttl, RData::SOA(SOA::new(
                name("ns1.example.com."), name("host.example.com."), 1, 3600, 600, 86400, minimum,
            ))));
            m
        };
        let ttl = |m: &Message| Answer::new(m.to_vec().unwrap()).unwrap().ttl;
        assert_eq!(ttl(&soa(300, 900)), 300);
        assert_eq!(ttl(&soa(3600, 120)), 120, "SOA minimum");
        let mut nodata = soa(300, 300);
        nodata.metadata.response_code = ResponseCode::NoError;
        assert_eq!(ttl(&nodata), 300);
        let mut bare = soa(300, 300);
        bare.authorities.clear();
        assert_eq!(ttl(&bare), 0, "no SOA: not cached");
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let mut failed = response();
            failed.metadata.response_code = code;
            let answer = Answer::new(failed.to_vec().unwrap()).unwrap();
            assert!(answer.is_failure());
            assert_eq!(answer.ttl, 0);
        }
    }

    #[test]
    fn test_malformed_answers() {
        let good = response().to_vec().unwrap();
        for len in 0..good.len() {
            assert_eq!(Answer::new(good[..len].to_vec()), None, "{len} bytes");
        }
        // Any single damaged byte may give nonsense, but never a panic.
        let query = query_msg("www.example.com.", RecordType::A, Some((1232, false)));
        let query = Query::parse(&query).unwrap();
        for at in 0..good.len() {
            for value in [0, 1, 0x3F, 0x80, 0xC0, 0xFF] {
                let mut bad = good.clone();
                bad[at] = value;
                if let Some(answer) = Answer::new(bad) {
                    answer.write_for(&query, Ttl::Aged(5), 1232, &mut Vec::new());
                }
            }
        }
    }

    #[test]
    fn test_own_replies() {
        let ip4 = Some("192.0.2.1".parse().unwrap());
        let ip6 = Some("2001:db8::1".parse().unwrap());
        for (qtype, configured, expected) in [
            (RecordType::A, None, Some("0.0.0.0")),
            (RecordType::AAAA, None, Some("::")),
            (RecordType::A, ip4, Some("192.0.2.1")),
            (RecordType::AAAA, ip6, Some("2001:db8::1")),
            (RecordType::A, ip6, Some("0.0.0.0")),
            (RecordType::AAAA, ip4, Some("::")),
            (RecordType::HTTPS, ip4, None),
        ] {
            let msg = query_msg("Blocked.test.", qtype, Some((1232, true)));
            let q = Query::parse(&msg).unwrap();
            let mut out = Vec::new();
            q.reply(0, q.blocked_address(configured), &mut out);
            let m = Message::from_vec(&out).unwrap();
            let got: Vec<_> = m.answers.iter().map(|r| (r.name.to_ascii(), r.data.to_string(), r.ttl)).collect();
            let expected: Vec<_> = expected.iter().map(|e| ("Blocked.test.".into(), e.to_string(), 2)).collect();
            assert_eq!(got, expected, "{qtype}");
            assert!(m.edns.unwrap().flags().dnssec_ok);
        }
        let msg = query_msg("echo.example.com.", RecordType::A, None);
        let mut out = Vec::new();
        Query::parse(&msg).unwrap().reply(SERVFAIL, None, &mut out);
        let m = Message::from_vec(&out).unwrap();
        assert_eq!((m.metadata.id, m.metadata.response_code), (0xABCD, ResponseCode::ServFail));
        assert_eq!(m.queries[0].name().to_ascii(), "echo.example.com.");
        assert!(m.edns.is_none());
    }
}
