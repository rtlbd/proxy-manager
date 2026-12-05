//! The few pieces of the DNS wire format (RFC 1035) the forwarder needs:
//! the header, skipping names and records, EDNS buffer size, SERVFAIL and
//! truncated answers. Nothing here panics on malformed input.

pub const HEADER_LEN: usize = 12;
/// Default UDP payload limit without EDNS (RFC 1035).
pub const CLASSIC_UDP_LIMIT: usize = 512;
const TYPE_OPT: u16 = 41;
const FLAG_QR: u8 = 0x80;
const FLAG_TC: u8 = 0x02;
pub const RCODE_SERVFAIL: u8 = 2;

fn u16_at(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

fn count(msg: &[u8], index: usize) -> u16 {
    u16_at(msg, 4 + index * 2).unwrap_or(0)
}

pub fn id(msg: &[u8]) -> u16 {
    u16_at(msg, 0).unwrap_or(0)
}

pub fn set_id(msg: &mut [u8], id: u16) {
    if msg.len() >= 2 {
        msg[..2].copy_from_slice(&id.to_be_bytes());
    }
}

/// A message with a full header and the QR bit clear.
pub fn is_query(msg: &[u8]) -> bool {
    msg.len() >= HEADER_LEN && msg[2] & FLAG_QR == 0
}

/// A message with a full header and the QR bit set.
pub fn is_response(msg: &[u8]) -> bool {
    msg.len() >= HEADER_LEN && msg[2] & FLAG_QR != 0
}

pub fn is_truncated(msg: &[u8]) -> bool {
    msg.len() >= HEADER_LEN && msg[2] & FLAG_TC != 0
}

/// The response code (low 4 bits of the header): 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED.
pub fn rcode(msg: &[u8]) -> Option<u8> {
    (msg.len() >= HEADER_LEN).then(|| msg[3] & 0x0F)
}

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

pub fn rcode_name(code: u8) -> String {
    match code {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE {other}"),
    }
}

/// A recursive query for `name` (A record), as sent by health checks.
/// `None` when the name is not a valid DNS name.
pub fn build_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut msg = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // RD
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..=63).contains(l))?;
        msg.push(len);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    Some(msg)
}

/// Returns the position just after the (possibly compressed) name at `pos`.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *msg.get(pos)?;
        match len {
            0 => return Some(pos + 1),
            l if l & 0xC0 == 0xC0 => {
                msg.get(pos + 1)?;
                return Some(pos + 2);
            }
            l if l & 0xC0 != 0 => return None, // reserved label types
            l => pos += 1 + usize::from(l),
        }
    }
    None
}

/// End of the question section.
fn questions_end(msg: &[u8]) -> Option<usize> {
    let mut pos = HEADER_LEN;
    if msg.len() < pos {
        return None;
    }
    for _ in 0..count(msg, 0) {
        pos = skip_name(msg, pos)? + 4;
        if pos > msg.len() {
            return None;
        }
    }
    Some(pos)
}

/// Skips one resource record; returns (type, class, end position).
fn skip_record(msg: &[u8], pos: usize) -> Option<(u16, u16, usize)> {
    let pos = skip_name(msg, pos)?;
    let rtype = u16_at(msg, pos)?;
    let class = u16_at(msg, pos + 2)?;
    let rdlen = usize::from(u16_at(msg, pos + 8)?);
    let end = pos + 10 + rdlen;
    (end <= msg.len()).then_some((rtype, class, end))
}

/// The largest UDP answer the client said it accepts (EDNS OPT record),
/// or 512 bytes when it did not say.
pub fn udp_limit(query: &[u8]) -> usize {
    let Some(mut pos) = questions_end(query) else {
        return CLASSIC_UDP_LIMIT;
    };
    let records = usize::from(count(query, 1)) + usize::from(count(query, 2));
    for _ in 0..records {
        match skip_record(query, pos) {
            Some((_, _, end)) => pos = end,
            None => return CLASSIC_UDP_LIMIT,
        }
    }
    for _ in 0..count(query, 3) {
        match skip_record(query, pos) {
            Some((TYPE_OPT, class, _)) => {
                return usize::from(class).max(CLASSIC_UDP_LIMIT);
            }
            Some((_, _, end)) => pos = end,
            None => break,
        }
    }
    CLASSIC_UDP_LIMIT
}

/// Builds a header-plus-question answer to `query` with the given flags.
fn reply_with_question(query: &[u8], flags_hi: u8, flags_lo: u8) -> Vec<u8> {
    let (question, qdcount) = match questions_end(query) {
        Some(end) => (&query[HEADER_LEN..end], count(query, 0)),
        None => (&[][..], 0),
    };
    let mut out = Vec::with_capacity(HEADER_LEN + question.len());
    out.extend_from_slice(&id(query).to_be_bytes());
    out.push(flags_hi);
    out.push(flags_lo);
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&[0; 6]); // no answer, authority or additional records
    out.extend_from_slice(question);
    out
}

/// A SERVFAIL answer to `query`, used when the upstream cannot be reached.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    let opcode_rd = query.get(2).copied().unwrap_or(0) & 0x79; // opcode + RD
    // QR=1, RA=1, RCODE=SERVFAIL
    reply_with_question(query, FLAG_QR | opcode_rd, 0x80 | RCODE_SERVFAIL)
}

/// An empty answer with the TC bit set, telling a UDP client to retry over TCP.
pub fn truncated(query: &[u8], response: &[u8]) -> Vec<u8> {
    let hi = response.get(2).copied().unwrap_or(FLAG_QR) | FLAG_QR | FLAG_TC;
    let lo = response.get(3).copied().unwrap_or(0);
    reply_with_question(query, hi, lo)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A query for `name` (type A), optionally with an EDNS OPT record.
    pub(crate) fn query(id: u16, name: &str, edns: Option<u16>) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00]); // RD
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[0, 0, 0, 0]);
        q.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]);
        if let Some(size) = edns {
            q.push(0); // root name
            q.extend_from_slice(&TYPE_OPT.to_be_bytes());
            q.extend_from_slice(&size.to_be_bytes());
            q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        q
    }

    /// An answer to `q` with `n` A records, using a compression pointer.
    pub(crate) fn answer(q: &[u8], n: u16) -> Vec<u8> {
        let end = questions_end(q).unwrap();
        let mut r = q[..end].to_vec();
        r[2] |= FLAG_QR;
        r[3] = 0x80;
        r[6..8].copy_from_slice(&n.to_be_bytes());
        r[10..12].copy_from_slice(&[0, 0]);
        for i in 0..n {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&[10, 0, (i >> 8) as u8, i as u8]);
        }
        r
    }

    #[test]
    fn header_helpers() {
        let mut q = query(0xBEEF, "example.com", None);
        assert_eq!(id(&q), 0xBEEF);
        assert!(is_query(&q) && !is_response(&q));
        set_id(&mut q, 7);
        assert_eq!(id(&q), 7);
        let r = answer(&q, 1);
        assert!(is_response(&r) && !is_truncated(&r));
        assert!(!is_query(&[0u8; 5]));
    }

    #[test]
    fn health_check_query() {
        let q = build_query(0x1234, "Example.COM.").unwrap();
        assert_eq!(q, query(0x1234, "Example.COM", None));
        assert!(is_query(&q));
        assert_eq!(rcode(&answer(&q, 1)), Some(RCODE_NOERROR));
        assert_eq!(rcode(&servfail(&q)), Some(RCODE_SERVFAIL));
        assert_eq!(rcode(&[0u8; 4]), None);
        assert!(build_query(1, "").is_none());
        assert!(build_query(1, "a..b").is_none());
        assert!(build_query(1, &format!("{}.com", "x".repeat(64))).is_none());
        assert!(build_query(1, &"a.".repeat(130)).is_none());
    }

    #[test]
    fn edns_limit() {
        assert_eq!(udp_limit(&query(1, "example.com", None)), 512);
        assert_eq!(udp_limit(&query(1, "example.com", Some(1232))), 1232);
        assert_eq!(udp_limit(&query(1, "example.com", Some(100))), 512);
        assert_eq!(udp_limit(&[0u8; 3]), 512);
    }

    #[test]
    fn servfail_keeps_question() {
        let q = query(42, "a.example.com", Some(1232));
        let s = servfail(&q);
        assert_eq!(id(&s), 42);
        assert!(is_response(&s));
        assert_eq!(s[3] & 0x0F, RCODE_SERVFAIL);
        assert_eq!(count(&s, 0), 1);
        assert_eq!(count(&s, 3), 0);
        assert_eq!(&s[HEADER_LEN..], &q[HEADER_LEN..questions_end(&q).unwrap()]);
        assert_eq!(s[2] & 0x01, 0x01, "RD copied");
    }

    #[test]
    fn truncation() {
        let q = query(9, "big.example.com", None);
        let r = answer(&q, 100);
        assert!(r.len() > 512);
        let t = truncated(&q, &r);
        assert!(t.len() <= 512);
        assert!(is_response(&t) && is_truncated(&t));
        assert_eq!(id(&t), 9);
        assert_eq!(count(&t, 1), 0);
    }

    #[test]
    fn malformed_input_does_not_panic() {
        let q = query(1, "example.com", Some(4096));
        for cut in 0..q.len() {
            let _ = udp_limit(&q[..cut]);
            let _ = servfail(&q[..cut]);
            let _ = truncated(&q[..cut], &q[..cut]);
        }
        // A pointer loop is bounded.
        let mut looped = query(1, "a", None);
        looped.truncate(HEADER_LEN);
        looped.extend_from_slice(&[0x01, b'a', 0x01, b'b']);
        let _ = servfail(&looped);
    }
}
