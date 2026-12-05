//! DNS lookups for the tools page: builds a query for any record type and
//! decodes the whole answer, as `dig` shows it. Nothing here panics on a
//! malformed answer.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::Serialize;

const HEADER_LEN: usize = 12;
const TYPE_OPT: u16 = 41;
/// EDNS buffer size we advertise (the DNS flag day 2020 value).
const EDNS_SIZE: u16 = 1232;
const EDE_OPTION: u16 = 15;

/// Record types that can be looked up. `ANY` is left out on purpose: its
/// large answers are what amplification attacks use.
pub const QUERY_TYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("AAAA", 28),
    ("CNAME", 5),
    ("MX", 15),
    ("TXT", 16),
    ("NS", 2),
    ("SOA", 6),
    ("CAA", 257),
    ("SRV", 33),
    ("PTR", 12),
    ("DS", 43),
    ("DNSKEY", 48),
    ("HTTPS", 65),
];

/// Names of types that may appear in answers.
fn type_name(code: u16) -> String {
    let known = match code {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        39 => "DNAME",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        257 => "CAA",
        _ => return format!("TYPE{code}"),
    };
    known.to_string()
}

pub fn query_type(name: &str) -> Option<u16> {
    let upper = name.trim().to_ascii_uppercase();
    QUERY_TYPES
        .iter()
        .find(|(n, _)| *n == upper)
        .map(|(_, code)| *code)
}

/// The name to look up: IDN names become punycode, an IP address becomes its
/// reverse name (for PTR). Returns (name, is_reverse).
pub fn normalize_name(input: &str) -> Result<(String, bool), String> {
    let raw = input.trim();
    let bare = raw
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok((reverse_name(ip), true));
    }
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("Enter a domain name".into());
    }
    if trimmed.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(format!("'{raw}' is not a valid domain name"));
    }
    // The URL parser applies IDNA (punycode) and lower-cases the name.
    let ascii = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        let url = reqwest::Url::parse(&format!("http://{trimmed}/"))
            .map_err(|_| format!("'{raw}' is not a valid domain name"))?;
        match url.host_str() {
            Some(h) if url.path() == "/" && url.port().is_none() => h.to_string(),
            _ => return Err(format!("'{raw}' is not a valid domain name")),
        }
    };
    if ascii.len() > 253
        || ascii
            .split('.')
            .any(|l| l.is_empty() || l.len() > 63 || !l.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(format!("'{raw}' is not a valid domain name"));
    }
    Ok((ascii, false))
}

/// `4.3.2.1.in-addr.arpa` for 1.2.3.4; nibbles under `ip6.arpa` for IPv6.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                let _ = write!(out, "{:x}.{:x}.", byte & 0x0F, byte >> 4);
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

/// A query for `name` (already normalized) with an EDNS record. `recursion`
/// sets RD; `dnssec` sets the DO bit so signatures are returned.
pub fn build_query(id: u16, name: &str, qtype: u16, recursion: bool, dnssec: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(HEADER_LEN + name.len() + 2 + 4 + 11);
    q.extend_from_slice(&id.to_be_bytes());
    q.push(if recursion { 0x01 } else { 0x00 });
    q.push(0x00);
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // 1 question, 1 additional (OPT)
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]); // IN
    // OPT: root name, type, UDP size, extended RCODE 0, version 0, flags, no options
    q.push(0);
    q.extend_from_slice(&TYPE_OPT.to_be_bytes());
    q.extend_from_slice(&EDNS_SIZE.to_be_bytes());
    q.extend_from_slice(&[0, 0, if dnssec { 0x80 } else { 0x00 }, 0, 0, 0]);
    q
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub class: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct Edns {
    pub udp_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
    /// Extended DNS errors (RFC 8914), e.g. "6 (DNSSEC Bogus): ..."
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Answer {
    pub id: u16,
    pub rcode: String,
    /// Set header flags: qr aa tc rd ra ad cd
    pub flags: Vec<&'static str>,
    pub question: Vec<Record>,
    pub answer: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub edns: Option<Edns>,
    pub size: usize,
}

struct Reader<'a> {
    msg: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u8_at(&self, pos: usize) -> Option<u8> {
        self.msg.get(pos).copied()
    }

    fn u16_at(&self, pos: usize) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8_at(pos)?, self.u8_at(pos + 1)?]))
    }

    fn u32_at(&self, pos: usize) -> Option<u32> {
        Some(u32::from_be_bytes([
            self.u8_at(pos)?,
            self.u8_at(pos + 1)?,
            self.u8_at(pos + 2)?,
            self.u8_at(pos + 3)?,
        ]))
    }

    fn slice(&self, start: usize, end: usize) -> Option<&'a [u8]> {
        self.msg.get(start..end)
    }

    /// Reads a (possibly compressed) name; returns it with a trailing dot
    /// and the position just after it where it started.
    fn name(&self, start: usize) -> Option<(String, usize)> {
        let mut out = String::new();
        let mut pos = start;
        let mut end = None;
        for _ in 0..128 {
            let len = self.u8_at(pos)?;
            match len {
                0 => {
                    if out.is_empty() {
                        out.push('.');
                    }
                    return Some((out, end.unwrap_or(pos + 1)));
                }
                l if l & 0xC0 == 0xC0 => {
                    let target = usize::from(u16::from_be_bytes([l & 0x3F, self.u8_at(pos + 1)?]));
                    end.get_or_insert(pos + 2);
                    // Pointers must go backwards; this also stops loops.
                    if target >= pos {
                        return None;
                    }
                    pos = target;
                }
                l if l & 0xC0 != 0 => return None,
                l => {
                    let label = self.slice(pos + 1, pos + 1 + usize::from(l))?;
                    escape_label(label, &mut out);
                    out.push('.');
                    if out.len() > 1024 {
                        return None;
                    }
                    pos += 1 + usize::from(l);
                }
            }
        }
        None
    }
}

/// Writes a label as `dig` does: `.` and `\` escaped, other bytes outside
/// printable ASCII as `\DDD`.
fn escape_label(label: &[u8], out: &mut String) {
    for &b in label {
        match b {
            b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                out.push('\\');
                out.push(b as char);
            }
            0x21..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{b:03}");
            }
        }
    }
}

/// A character-string in quotes, as in TXT and CAA records.
fn quoted(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    for &b in bytes {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{b:03}");
            }
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// `YYYYMMDDHHMMSS` for an RRSIG time.
fn sig_time(secs: u32) -> String {
    chrono::DateTime::from_timestamp(i64::from(secs), 0)
        .map(|t| t.format("%Y%m%d%H%M%S").to_string())
        .unwrap_or_else(|| secs.to_string())
}

/// The RFC 3597 form for data we do not decode.
fn unknown(data: &[u8]) -> String {
    if data.is_empty() {
        "\\# 0".into()
    } else {
        format!("\\# {} {}", data.len(), hex(data))
    }
}

fn class_name(class: u16) -> String {
    match class {
        1 => "IN".into(),
        3 => "CH".into(),
        4 => "HS".into(),
        255 => "ANY".into(),
        c => format!("CLASS{c}"),
    }
}

/// SVCB/HTTPS parameters: alpn, port, ipv4hint, ipv6hint, others in hex.
fn svc_params(data: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let key = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]);
        let len = usize::from(u16::from_be_bytes([
            *data.get(pos + 2)?,
            *data.get(pos + 3)?,
        ]));
        let value = data.get(pos + 4..pos + 4 + len)?;
        pos += 4 + len;
        let text = match key {
            1 => {
                let mut ids = Vec::new();
                let mut i = 0;
                while i < value.len() {
                    let l = usize::from(value[i]);
                    let id = value.get(i + 1..i + 1 + l)?;
                    ids.push(String::from_utf8_lossy(id).into_owned());
                    i += 1 + l;
                }
                format!("alpn={}", ids.join(","))
            }
            2 => "no-default-alpn".into(),
            3 if len == 2 => format!("port={}", u16::from_be_bytes([value[0], value[1]])),
            4 if len % 4 == 0 => {
                let ips: Vec<String> = value
                    .chunks(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                    .collect();
                format!("ipv4hint={}", ips.join(","))
            }
            6 if len % 16 == 0 => {
                let ips: Vec<String> = value
                    .chunks(16)
                    .map(|c| {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(c);
                        Ipv6Addr::from(o).to_string()
                    })
                    .collect();
                format!("ipv6hint={}", ips.join(","))
            }
            5 => format!("ech={}", B64.encode(value)),
            _ if value.is_empty() => format!("key{key}"),
            _ => format!("key{key}={}", hex(value)),
        };
        parts.push(text);
    }
    Some(parts.join(" "))
}

/// The data of a record as text, or `None` when it is malformed.
fn rdata(r: &Reader, rtype: u16, start: usize, end: usize) -> Option<String> {
    let data = r.slice(start, end)?;
    let name_in = |pos: usize| -> Option<String> {
        let (n, after) = r.name(pos)?;
        (after <= end).then_some(n)
    };
    Some(match rtype {
        1 if data.len() == 4 => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        28 if data.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(data);
            Ipv6Addr::from(o).to_string()
        }
        2 | 5 | 12 | 39 => name_in(start)?,
        15 => format!("{} {}", r.u16_at(start)?, name_in(start + 2)?),
        16 | 99 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let l = usize::from(data[i]);
                parts.push(quoted(data.get(i + 1..i + 1 + l)?));
                i += 1 + l;
            }
            parts.join(" ")
        }
        6 => {
            let (mname, after) = r.name(start)?;
            let (rname, after) = r.name(after)?;
            if after + 20 != end {
                return None;
            }
            format!(
                "{mname} {rname} {} {} {} {} {}",
                r.u32_at(after)?,
                r.u32_at(after + 4)?,
                r.u32_at(after + 8)?,
                r.u32_at(after + 12)?,
                r.u32_at(after + 16)?
            )
        }
        33 => format!(
            "{} {} {} {}",
            r.u16_at(start)?,
            r.u16_at(start + 2)?,
            r.u16_at(start + 4)?,
            name_in(start + 6)?
        ),
        257 => {
            let flags = *data.first()?;
            let tag_len = usize::from(*data.get(1)?);
            let tag = data.get(2..2 + tag_len)?;
            let value = data.get(2 + tag_len..)?;
            format!("{flags} {} {}", String::from_utf8_lossy(tag), quoted(value))
        }
        43 if data.len() >= 4 => format!(
            "{} {} {} {}",
            u16::from_be_bytes([data[0], data[1]]),
            data[2],
            data[3],
            hex(&data[4..])
        ),
        48 if data.len() >= 4 => format!(
            "{} {} {} {}",
            u16::from_be_bytes([data[0], data[1]]),
            data[2],
            data[3],
            B64.encode(&data[4..])
        ),
        46 if data.len() >= 18 => {
            let (signer, after) = r.name(start + 18)?;
            if after > end {
                return None;
            }
            format!(
                "{} {} {} {} {} {} {} {signer} {}",
                type_name(u16::from_be_bytes([data[0], data[1]])),
                data[2],
                data[3],
                r.u32_at(start + 4)?,
                sig_time(r.u32_at(start + 8)?),
                sig_time(r.u32_at(start + 12)?),
                r.u16_at(start + 16)?,
                B64.encode(r.slice(after, end)?)
            )
        }
        64 | 65 => {
            let priority = r.u16_at(start)?;
            let (target, after) = r.name(start + 2)?;
            if after > end {
                return None;
            }
            let params = svc_params(r.slice(after, end)?)?;
            if params.is_empty() {
                format!("{priority} {target}")
            } else {
                format!("{priority} {target} {params}")
            }
        }
        _ => unknown(data),
    })
}

const EDE_NAMES: &[&str] = &[
    "Other",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDOMAIN Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
];

fn edns_errors(options: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 4 <= options.len() {
        let code = u16::from_be_bytes([options[pos], options[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([options[pos + 2], options[pos + 3]]));
        let Some(value) = options.get(pos + 4..pos + 4 + len) else {
            break;
        };
        pos += 4 + len;
        if code == EDE_OPTION && value.len() >= 2 {
            let info = u16::from_be_bytes([value[0], value[1]]);
            let name = EDE_NAMES
                .get(usize::from(info))
                .copied()
                .unwrap_or("Unknown");
            let text = String::from_utf8_lossy(&value[2..]);
            let text = text.trim_matches(char::from(0));
            if text.is_empty() {
                out.push(format!("{info} ({name})"));
            } else {
                out.push(format!("{info} ({name}): {}", super::clip(text, 200)));
            }
        }
    }
    out
}

fn rcode_name(code: u16) -> String {
    match code {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        6 => "YXDOMAIN".into(),
        7 => "YXRRSET".into(),
        8 => "NXRRSET".into(),
        9 => "NOTAUTH".into(),
        10 => "NOTZONE".into(),
        16 => "BADVERS".into(),
        c => format!("RCODE{c}"),
    }
}

/// Decodes a whole DNS answer. `None` when it is not a well-formed message.
pub fn parse(msg: &[u8]) -> Option<Answer> {
    let r = Reader { msg };
    if msg.len() < HEADER_LEN {
        return None;
    }
    let flags_hi = msg[2];
    let flags_lo = msg[3];
    let mut flags = Vec::new();
    for (bit, name) in [(0x80u8, "qr"), (0x04, "aa"), (0x02, "tc"), (0x01, "rd")] {
        if flags_hi & bit != 0 {
            flags.push(name);
        }
    }
    for (bit, name) in [(0x80u8, "ra"), (0x20, "ad"), (0x10, "cd")] {
        if flags_lo & bit != 0 {
            flags.push(name);
        }
    }
    let counts = [r.u16_at(4)?, r.u16_at(6)?, r.u16_at(8)?, r.u16_at(10)?];
    let mut pos = HEADER_LEN;

    let mut question = Vec::new();
    for _ in 0..counts[0] {
        let (name, after) = r.name(pos)?;
        question.push(Record {
            name,
            rtype: type_name(r.u16_at(after)?),
            class: class_name(r.u16_at(after + 2)?),
            ttl: 0,
            data: String::new(),
        });
        pos = after + 4;
    }

    let mut sections: [Vec<Record>; 3] = Default::default();
    let mut edns = None;
    let mut ext_rcode = 0u16;
    for (i, section) in sections.iter_mut().enumerate() {
        for _ in 0..counts[i + 1] {
            let (name, after) = r.name(pos)?;
            let rtype = r.u16_at(after)?;
            let class = r.u16_at(after + 2)?;
            let ttl = r.u32_at(after + 4)?;
            let len = usize::from(r.u16_at(after + 8)?);
            let start = after + 10;
            let end = start + len;
            if end > msg.len() {
                return None;
            }
            pos = end;
            if rtype == TYPE_OPT && i == 2 {
                let [ext, version, do_hi, _] = ttl.to_be_bytes();
                ext_rcode = u16::from(ext) << 4;
                edns = Some(Edns {
                    udp_size: class,
                    version,
                    dnssec_ok: do_hi & 0x80 != 0,
                    errors: edns_errors(r.slice(start, end)?),
                });
                continue;
            }
            let data = rdata(&r, rtype, start, end).unwrap_or_else(|| {
                // Keep the record even when its data is malformed.
                unknown(r.slice(start, end).unwrap_or_default())
            });
            section.push(Record {
                name,
                rtype: type_name(rtype),
                class: class_name(class),
                ttl,
                data,
            });
        }
    }
    let [answer, authority, additional] = sections;
    Some(Answer {
        id: r.u16_at(0)?,
        rcode: rcode_name(ext_rcode | u16::from(flags_lo & 0x0F)),
        flags,
        question,
        answer,
        authority,
        additional,
        edns,
        size: msg.len(),
    })
}

/// The first `nameserver` in resolv.conf text.
pub fn first_nameserver(resolv_conf: &str) -> Option<IpAddr> {
    resolv_conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next()? != "nameserver" {
            return None;
        }
        // A link-local address with a zone (fe80::1%eth0) cannot be used here.
        let addr = words.next()?;
        if addr.contains('%') {
            return None;
        }
        addr.parse().ok()
    })
}

/// The resolver this server uses (from /etc/resolv.conf).
pub fn system_nameserver() -> Result<IpAddr, String> {
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("Could not read /etc/resolv.conf: {e}"))?;
    first_nameserver(&text).ok_or_else(|| "No nameserver in /etc/resolv.conf".into())
}

/// Where a lookup is sent.
#[derive(Debug, Clone)]
pub enum Server {
    /// The resolver in /etc/resolv.conf, over UDP.
    System,
    Upstream(crate::forward::UpstreamConfig),
}

impl Server {
    /// What the user sees, e.g. `udp://1.1.1.1:53` or `system (127.0.0.11)`.
    pub fn label(&self) -> String {
        match self {
            Server::System => match system_nameserver() {
                Ok(ip) => format!("system ({ip})"),
                Err(_) => "system".into(),
            },
            Server::Upstream(u) => u.label(),
        }
    }

    fn upstream(&self) -> Result<crate::forward::dns::Upstream, String> {
        match self {
            Server::System => Ok(crate::forward::dns::Upstream::udp(
                &system_nameserver()?.to_string(),
                53,
            )),
            Server::Upstream(u) => u.build(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Lookup {
    pub server: String,
    #[serde(rename = "type")]
    pub qtype: String,
    pub elapsed_ms: f64,
    pub answer: Option<Answer>,
    pub error: Option<String>,
}

/// Sends one query and decodes the answer.
pub async fn lookup(
    server: &Server,
    name: &str,
    qtype: u16,
    recursion: bool,
    dnssec: bool,
    limit: std::time::Duration,
) -> Lookup {
    let mut out = Lookup {
        server: server.label(),
        qtype: type_name(qtype),
        elapsed_ms: 0.0,
        answer: None,
        error: None,
    };
    let upstream = match server.upstream() {
        Ok(u) => u,
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    let id: u16 = rand::random();
    let query = build_query(id, name, qtype, recursion, dnssec);
    let started = tokio::time::Instant::now();
    // false: a truncated UDP answer is asked again over TCP, as dig does.
    let result = upstream.query_within(&query, false, limit).await;
    out.elapsed_ms = super::port::ms(started.elapsed());
    match result {
        Ok(msg) => match parse(&msg) {
            Some(a) => out.answer = Some(a),
            None => out.error = Some("The server sent an answer that could not be decoded".into()),
        },
        Err(e) => out.error = Some(e.to_string()),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer to `q` with the given records (name pointer to the question).
    fn answer_to(q: &[u8], rcode: u8, records: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
        // Question ends before the OPT record (11 bytes).
        let qend = q.len() - 11;
        let mut r = q[..qend].to_vec();
        r[2] |= 0x80;
        r[3] = 0x80 | rcode;
        r[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        r[10..12].copy_from_slice(&[0, 0]);
        for (rtype, ttl, data) in records {
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&rtype.to_be_bytes());
            r.extend_from_slice(&[0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&(data.len() as u16).to_be_bytes());
            r.extend_from_slice(data);
        }
        r
    }

    fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.split('.').filter(|l| !l.is_empty()) {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(
            normalize_name(" Example.COM. ").unwrap(),
            ("example.com".into(), false)
        );
        assert_eq!(
            normalize_name("1.2.3.4").unwrap(),
            ("4.3.2.1.in-addr.arpa".into(), true)
        );
        assert_eq!(
            normalize_name("2001:db8::1").unwrap().0,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert_eq!(normalize_name("bücher.de").unwrap().0, "xn--bcher-kva.de");
        assert_eq!(
            normalize_name("_dmarc.example.com").unwrap().0,
            "_dmarc.example.com"
        );
        for bad in [
            "",
            ".",
            "a b.com",
            "a..b",
            &"x".repeat(64),
            &"a.".repeat(130),
            "ü/x",
        ] {
            assert!(normalize_name(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn query_layout() {
        let q = build_query(0xABCD, "example.com", 28, true, true);
        assert_eq!(&q[..2], &[0xAB, 0xCD]);
        assert_eq!(q[2], 0x01, "RD");
        assert_eq!(&q[4..12], &[0, 1, 0, 0, 0, 0, 0, 1]);
        let qend = HEADER_LEN + name_bytes("example.com").len();
        assert_eq!(&q[qend..qend + 4], &[0, 28, 0, 1]);
        // OPT: size 1232, DO bit
        assert_eq!(&q[qend + 4..], &[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        let q = build_query(1, "example.com", 1, false, false);
        assert_eq!(q[2], 0x00);
        assert_eq!(q[q.len() - 4], 0x00, "no DO bit");
        // The query parses back.
        let parsed = parse(&q).unwrap();
        assert_eq!(parsed.question[0].name, "example.com.");
        assert_eq!(parsed.question[0].rtype, "A");
        assert_eq!(parsed.edns.unwrap().udp_size, 1232);
    }

    #[test]
    fn decodes_common_records() {
        let q = build_query(7, "example.com", 1, true, false);
        let mut soa = name_bytes("ns1.example.com");
        soa.extend_from_slice(&[0xC0, 0x0C]); // rname: pointer to example.com
        for n in [2024010101u32, 7200, 3600, 1209600, 300] {
            soa.extend_from_slice(&n.to_be_bytes());
        }
        let mut mx = vec![0, 10];
        mx.extend_from_slice(&name_bytes("mail.example.com"));
        let txt = b"\x0bv=spf1 -all\x05a\"b\\c".to_vec();
        let mut srv = vec![0, 5, 0, 10, 0x13, 0xC4];
        srv.extend_from_slice(&name_bytes("sip.example.com"));
        let mut caa = vec![0, 5];
        caa.extend_from_slice(b"issueletsencrypt.org");
        let mut https = vec![0, 1, 0];
        https.extend_from_slice(&[0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3']);
        https.extend_from_slice(&[0, 4, 0, 4, 1, 2, 3, 4]);
        let ds = vec![0x30, 0x39, 13, 2, 0xAB, 0xCD];
        let records = vec![
            (1, 300, vec![93, 184, 216, 34]),
            (
                28,
                60,
                vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (6, 3600, soa),
            (15, 60, mx),
            (16, 60, txt),
            (33, 60, srv),
            (257, 60, caa),
            (65, 60, https),
            (43, 60, ds),
            (5, 60, vec![0xC0, 0x0C]),
            (999, 1, vec![1, 2]),
        ];
        let a = parse(&answer_to(&q, 0, &records)).unwrap();
        assert_eq!(a.rcode, "NOERROR");
        assert_eq!(a.flags, vec!["qr", "rd", "ra"]);
        let data: Vec<&str> = a.answer.iter().map(|r| r.data.as_str()).collect();
        assert_eq!(
            data,
            vec![
                "93.184.216.34",
                "2001:db8::1",
                "ns1.example.com. example.com. 2024010101 7200 3600 1209600 300",
                "10 mail.example.com.",
                "\"v=spf1 -all\" \"a\\\"b\\\\c\"",
                "5 10 5060 sip.example.com.",
                "0 issue \"letsencrypt.org\"",
                "1 . alpn=h2,h3 ipv4hint=1.2.3.4",
                "12345 13 2 ABCD",
                "example.com.",
                "\\# 2 0102",
            ]
        );
        assert_eq!(a.answer[0].name, "example.com.");
        assert_eq!(a.answer[0].rtype, "A");
        assert_eq!(a.answer[0].class, "IN");
        assert_eq!(a.answer[0].ttl, 300);
        assert_eq!(a.answer[10].rtype, "TYPE999");
    }

    #[test]
    fn rcode_edns_and_errors() {
        let q = build_query(9, "bogus.example", 1, true, true);
        let mut r = answer_to(&q, 2, &[]);
        r[10..12].copy_from_slice(&[0, 1]);
        // OPT with extended error 6 (DNSSEC Bogus) and a text
        let text = b"sig expired";
        let mut opt = vec![0, 0, 41, 4, 208, 0, 0, 0x80, 0];
        let opt_data_len = 4 + 2 + text.len();
        opt.extend_from_slice(&[0, opt_data_len as u8]);
        opt.extend_from_slice(&[0, 15, 0, (2 + text.len()) as u8, 0, 6]);
        opt.extend_from_slice(text);
        r.extend_from_slice(&opt);
        let a = parse(&r).unwrap();
        assert_eq!(a.rcode, "SERVFAIL");
        let edns = a.edns.unwrap();
        assert!(edns.dnssec_ok);
        assert_eq!(edns.errors, vec!["6 (DNSSEC Bogus): sig expired"]);
        assert!(
            a.additional.is_empty(),
            "OPT is shown as EDNS, not as a record"
        );

        let nx = parse(&answer_to(&q, 3, &[])).unwrap();
        assert_eq!(nx.rcode, "NXDOMAIN");
    }

    #[test]
    fn escapes_odd_names() {
        let mut q = build_query(1, "x", 16, true, false);
        // Replace the label "x" with "a.b" containing a dot and a byte 7.
        q.splice(12..14, [4u8, b'a', b'.', 7, b'b']);
        let a = parse(&q).unwrap();
        assert_eq!(a.question[0].name, "a\\.\\007b.");
    }

    #[test]
    fn malformed_answers_do_not_panic() {
        let q = build_query(3, "example.com", 1, true, true);
        let full = answer_to(&q, 0, &[(1, 1, vec![1, 2, 3, 4]), (6, 1, vec![0xC0, 0x0C])]);
        assert!(parse(&full).is_some());
        for cut in 0..full.len() {
            let _ = parse(&full[..cut]);
        }
        // Pointer loops and forward pointers are refused.
        let mut looped = full[..HEADER_LEN].to_vec();
        looped.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(parse(&looped).is_none());
        let mut forward = full[..HEADER_LEN].to_vec();
        forward.extend_from_slice(&[0xC0, 0x20, 0, 1, 0, 1]);
        assert!(parse(&forward).is_none());
        // Random bytes.
        let mut seed = 0x1234_5678u32;
        for _ in 0..2000 {
            let len = (seed % 300) as usize;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                buf.push(seed as u8);
            }
            let _ = parse(&buf);
        }
    }

    #[test]
    fn resolv_conf() {
        let text = "# comment\nsearch lan\nnameserver fe80::1%eth0\nnameserver 1.1.1.1\n";
        assert_eq!(first_nameserver(text), Some("1.1.1.1".parse().unwrap()));
        assert_eq!(
            first_nameserver("nameserver 127.0.0.11\n"),
            Some("127.0.0.11".parse().unwrap())
        );
        assert_eq!(first_nameserver("options ndots:0\n"), None);
    }

    #[test]
    fn query_types() {
        assert_eq!(query_type("aaaa"), Some(28));
        assert_eq!(query_type("ANY"), None);
        assert_eq!(type_name(65), "HTTPS");
    }
}
