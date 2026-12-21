// =============================================================================
// Wire-format helpers - adapt one stored response to many clients
// =============================================================================
// A cached (or shared in-flight) response is stored once, as bytes. Each
// client needs its own transaction ID, its own spelling of the name and
// current TTLs. Patching those bytes in place avoids decoding and encoding
// the whole message on every cache hit.

use hickory_proto::rr::Name;

const HEADER_LEN: usize = 12;
const TYPE_OPT: u16 = 41;

/// What the TTLs of a response sent to a client should say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    /// The stored TTLs minus the seconds spent in the cache.
    Aged(u32),
    /// The same TTL for every record (stale answers, RFC 8767).
    Fixed(u32),
}

fn read_u16(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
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

/// Byte offsets of every record TTL in `msg`, skipping the OPT record (its
/// TTL field holds EDNS flags). `None` if the message is malformed.
pub fn ttl_offsets(msg: &[u8]) -> Option<Vec<u16>> {
    let questions = read_u16(msg, 4)?;
    let records = read_u16(msg, 6)? as usize + read_u16(msg, 8)? as usize + read_u16(msg, 10)? as usize;

    let mut pos = HEADER_LEN;
    for _ in 0..questions {
        pos = skip_name(msg, pos)? + 4;
    }
    let mut offsets = Vec::new();
    for _ in 0..records {
        let fixed = skip_name(msg, pos)?;
        let rtype = read_u16(msg, fixed)?;
        let rdlen = read_u16(msg, fixed + 8)? as usize;
        if rtype != TYPE_OPT {
            offsets.push(u16::try_from(fixed + 4).ok()?);
        }
        pos = fixed + 10 + rdlen;
        if pos > msg.len() {
            return None;
        }
    }
    Some(offsets)
}

/// A copy of `stored` for one client: its ID and RD bit, its spelling of the
/// question name (clients that randomise case, "0x20", drop an answer that
/// spells it differently) and TTLs per `ttl`.
pub fn for_client(stored: &[u8], offsets: &[u16], id: u16, rd: bool, name: &Name, ttl: Ttl) -> Vec<u8> {
    let mut out = stored.to_vec();
    if out.len() < HEADER_LEN {
        return out;
    }
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2] = (out[2] & !1) | u8::from(rd);

    let mut wire_name = Vec::with_capacity(name.len() + 1);
    for label in name.iter() {
        wire_name.push(label.len() as u8);
        wire_name.extend_from_slice(label);
    }
    wire_name.push(0);
    // Only ever change the case of letters, never the name itself.
    if let Some(question) = out.get_mut(HEADER_LEN..HEADER_LEN + wire_name.len())
        && question.eq_ignore_ascii_case(&wire_name)
    {
        question.copy_from_slice(&wire_name);
    }

    if ttl != Ttl::Aged(0) {
        for &at in offsets {
            let at = at as usize;
            if let Some(field) = out.get_mut(at..at + 4) {
                let stored = u32::from_be_bytes([field[0], field[1], field[2], field[3]]);
                let new = match ttl {
                    Ttl::Aged(secs) => stored.saturating_sub(secs),
                    Ttl::Fixed(secs) => secs,
                };
                field.copy_from_slice(&new.to_be_bytes());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, Message, OpCode, Query};
    use hickory_proto::rr::rdata::{A, NS};
    use hickory_proto::rr::{RData, Record, RecordType};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    /// Answers, authority, additional and an OPT record.
    fn stored() -> Vec<u8> {
        let mut m = Message::response(7, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(name("www.example.com."), RecordType::A));
        m.add_answer(Record::from_rdata(name("www.example.com."), 100, RData::A(A::new(1, 2, 3, 4))));
        m.add_answer(Record::from_rdata(name("www.example.com."), 20, RData::A(A::new(1, 2, 3, 5))));
        m.add_authority(Record::from_rdata(name("example.com."), 200, RData::NS(NS(name("ns.example.com.")))));
        m.add_additional(Record::from_rdata(name("ns.example.com."), 300, RData::A(A::new(5, 6, 7, 8))));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(true);
        m.set_edns(edns);
        m.to_vec().unwrap()
    }

    #[test]
    fn test_ages_every_section_but_not_opt() {
        let wire = stored();
        let offsets = ttl_offsets(&wire).unwrap();
        assert_eq!(offsets.len(), 4, "OPT must be skipped");

        let out = for_client(&wire, &offsets, 0xBEEF, false, &name("www.example.com."), Ttl::Aged(30));
        let m = Message::from_vec(&out).unwrap();
        assert_eq!(m.metadata.id, 0xBEEF);
        assert!(!m.metadata.recursion_desired);
        assert_eq!(m.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(), [70, 0]);
        assert_eq!(m.authorities[0].ttl, 170);
        assert_eq!(m.additionals[0].ttl, 270);
        let edns = m.edns.as_ref().unwrap();
        assert!(edns.flags().dnssec_ok, "EDNS flags must survive");
        assert_eq!(edns.max_payload(), 1232);
    }

    #[test]
    fn test_fixed_ttl() {
        let wire = stored();
        let out = for_client(&wire, &ttl_offsets(&wire).unwrap(), 1, true, &name("www.example.com."), Ttl::Fixed(30));
        let m = Message::from_vec(&out).unwrap();
        assert!(m.answers.iter().chain(&m.authorities).chain(&m.additionals).all(|r| r.ttl == 30));
    }

    #[test]
    fn test_echoes_the_clients_spelling() {
        let wire = stored();
        let out = for_client(&wire, &[], 1, true, &name("wWw.ExAmple.COM."), Ttl::Aged(0));
        let m = Message::from_vec(&out).unwrap();
        assert_eq!(m.queries[0].name().to_ascii(), "wWw.ExAmple.COM.");
        assert_eq!(m.answers.len(), 2);
        // A different name of any length must never be written.
        for other in ["www.example.org.", "a.b.", "."] {
            assert_eq!(for_client(&wire, &[], 7, true, &name(other), Ttl::Aged(0)), wire);
        }
    }

    #[test]
    fn test_malformed_input_never_panics() {
        let wire = stored();
        for cut in 0..wire.len() {
            let _ = ttl_offsets(&wire[..cut]);
            let _ = for_client(&wire[..cut], &[60000, 3], 1, true, &name("www.example.com."), Ttl::Fixed(1));
        }
        assert_eq!(ttl_offsets(&wire[..wire.len() - 1]), None);
    }
}
