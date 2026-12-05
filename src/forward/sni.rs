//! Reading the server name (SNI) from a TLS ClientHello without terminating TLS,
//! and matching it against `example.com` / `*.example.com` patterns.

use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

/// Largest ClientHello we are willing to buffer before giving up on finding a name.
const MAX_HELLO_BYTES: usize = 64 * 1024;
/// Largest TLS record payload allowed by RFC 8446 (plus room for expansion).
const MAX_RECORD_LEN: usize = 16 * 1024 + 2048;
const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const NAME_TYPE_HOST: u8 = 0x00;

/// Result of looking at the first bytes of a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// More bytes are needed to decide.
    Incomplete,
    /// Decided: the server name, or `None` if this is not TLS or carries no name.
    Done(Option<String>),
}

/// Parses as much of a TLS ClientHello as `buf` holds.
pub fn parse(buf: &[u8]) -> Hello {
    if buf.is_empty() {
        return Hello::Incomplete;
    }
    if buf[0] != CONTENT_HANDSHAKE {
        return Hello::Done(None);
    }

    // The handshake message may be split over several records.
    let mut handshake: Vec<u8> = Vec::new();
    let mut pos = 0;
    loop {
        let Some(header) = buf.get(pos..pos + 5) else {
            return Hello::Incomplete;
        };
        if header[0] != CONTENT_HANDSHAKE || header[1] != 3 {
            return Hello::Done(None);
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len == 0 || len > MAX_RECORD_LEN {
            return Hello::Done(None);
        }
        let Some(payload) = buf.get(pos + 5..pos + 5 + len) else {
            return Hello::Incomplete;
        };
        handshake.extend_from_slice(payload);
        pos += 5 + len;

        if handshake.len() >= 4 {
            if handshake[0] != HANDSHAKE_CLIENT_HELLO {
                return Hello::Done(None);
            }
            let body_len = (usize::from(handshake[1]) << 16)
                | (usize::from(handshake[2]) << 8)
                | usize::from(handshake[3]);
            if body_len > MAX_HELLO_BYTES {
                return Hello::Done(None);
            }
            if handshake.len() >= 4 + body_len {
                return Hello::Done(server_name(&handshake[4..4 + body_len]));
            }
        }
    }
}

/// A tiny bounds-checked reader over a byte slice.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// Finds the host name in a ClientHello body (after the 4-byte handshake header).
fn server_name(body: &[u8]) -> Option<String> {
    let mut c = Cursor::new(body);
    c.take(2)?; // legacy_version
    c.take(32)?; // random
    let session_id_len = usize::from(c.u8()?);
    c.take(session_id_len)?;
    let suites_len = usize::from(c.u16()?);
    c.take(suites_len)?;
    let compression_len = usize::from(c.u8()?);
    c.take(compression_len)?;
    if c.remaining() == 0 {
        return None; // no extensions
    }
    let ext_len = usize::from(c.u16()?);
    let mut exts = Cursor::new(c.take(ext_len)?);
    while exts.remaining() >= 4 {
        let ext_type = exts.u16()?;
        let len = usize::from(exts.u16()?);
        let data = exts.take(len)?;
        if ext_type != EXT_SERVER_NAME {
            continue;
        }
        let mut list = Cursor::new(data);
        let list_len = usize::from(list.u16()?);
        let mut names = Cursor::new(list.take(list_len)?);
        while names.remaining() >= 3 {
            let name_type = names.u8()?;
            let name_len = usize::from(names.u16()?);
            let name = names.take(name_len)?;
            if name_type == NAME_TYPE_HOST {
                return std::str::from_utf8(name).ok().and_then(normalize_host);
            }
        }
        return None;
    }
    None
}

/// Lower-cases a host name and checks that it only uses DNS name characters.
pub fn normalize_host(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let labels_ok = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    labels_ok.then_some(name)
}

/// Checks an SNI pattern: `example.com` or `*.example.com`. Returns it lower-cased.
pub fn normalize_pattern(pattern: &str) -> Result<String, String> {
    let pattern = pattern.trim();
    let (wildcard, rest) = match pattern.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    match normalize_host(rest) {
        Some(host) if wildcard => Ok(format!("*.{host}")),
        Some(host) => Ok(host),
        None => Err(format!(
            "'{pattern}' is not a valid server name (use example.com or *.example.com)"
        )),
    }
}

/// What the first bytes of a connection told us.
pub struct ReadHello {
    /// Everything read so far; it must be sent on to the upstream first.
    pub buf: Vec<u8>,
    /// The requested server name, if any.
    pub sni: Option<String>,
    /// The client closed the connection (or reading failed).
    pub closed: bool,
}

/// Reads from `reader` until the ClientHello is complete, it is clear that
/// there is no server name, or `wait` runs out.
pub async fn read_client_hello<R: AsyncRead + Unpin>(reader: &mut R, wait: Duration) -> ReadHello {
    let deadline = Instant::now() + wait;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        if let Hello::Done(sni) = parse(&buf) {
            return ReadHello {
                buf,
                sni,
                closed: false,
            };
        }
        if buf.len() >= MAX_HELLO_BYTES {
            break;
        }
        match timeout_at(deadline, reader.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                return ReadHello {
                    buf,
                    sni: None,
                    closed: true,
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break, // timed out
        }
    }
    ReadHello {
        buf,
        sni: None,
        closed: false,
    }
}

/// Routes a server name to a value. Exact names win over wildcards, and a longer
/// wildcard wins over a shorter one. `*.example.com` matches any name below
/// `example.com` (`a.example.com`, `a.b.example.com`) but not `example.com` itself.
#[derive(Debug, Clone)]
pub struct SniRouter<T> {
    exact: HashMap<String, T>,
    /// (".example.com", value), longest suffix first.
    wildcards: Vec<(String, T)>,
}

impl<T> Default for SniRouter<T> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcards: Vec::new(),
        }
    }
}

impl<T> SniRouter<T> {
    /// Builds a router from already-normalized patterns.
    pub fn new(routes: impl IntoIterator<Item = (String, T)>) -> Self {
        let mut router = Self::default();
        for (pattern, value) in routes {
            match pattern.strip_prefix('*') {
                Some(suffix) => router.wildcards.push((suffix.to_string(), value)),
                None => {
                    router.exact.insert(pattern, value);
                }
            }
        }
        router
            .wildcards
            .sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        router
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcards.is_empty()
    }

    pub fn lookup(&self, host: &str) -> Option<&T> {
        if let Some(v) = self.exact.get(host) {
            return Some(v);
        }
        self.wildcards
            .iter()
            .find(|(suffix, _)| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
            .map(|(_, v)| v)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a TLS 1.2-style ClientHello record with an optional server name.
    pub(crate) fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        // An unrelated extension first (supported_groups), to exercise skipping.
        exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
        if let Some(name) = sni {
            let name = name.as_bytes();
            let entry_len = 3 + name.len();
            exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
            exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
            exts.push(NAME_TYPE_HOST);
            exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
            exts.extend_from_slice(name);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]); // random
        body.push(32); // session id
        body.extend_from_slice(&[9u8; 32]);
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![HANDSHAKE_CLIENT_HELLO];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        record(&hs)
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![CONTENT_HANDSHAKE, 0x03, 0x01];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn finds_server_name() {
        let hello = client_hello(Some("App.Bka.SH."));
        assert_eq!(parse(&hello), Hello::Done(Some("app.bka.sh".into())));
    }

    #[test]
    fn no_server_name() {
        assert_eq!(parse(&client_hello(None)), Hello::Done(None));
    }

    #[test]
    fn needs_more_bytes_until_complete() {
        let hello = client_hello(Some("example.com"));
        for cut in 1..hello.len() {
            assert_eq!(parse(&hello[..cut]), Hello::Incomplete, "cut at {cut}");
        }
    }

    #[test]
    fn handshake_split_over_records() {
        let hello = client_hello(Some("split.example.com"));
        let hs = &hello[5..];
        let (a, b) = hs.split_at(20);
        let mut two = record(a);
        two.extend_from_slice(&record(b));
        assert_eq!(parse(&two), Hello::Done(Some("split.example.com".into())));
    }

    #[test]
    fn not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Hello::Done(None));
        assert_eq!(parse(b"SSH-2.0-OpenSSH"), Hello::Done(None));
        // DNS over TCP starts with a length, not 0x16
        assert_eq!(parse(&[0x00, 0x1d, 0xab, 0xcd]), Hello::Done(None));
    }

    #[test]
    fn rejects_garbage_names() {
        let hello = client_hello(Some("bad name"));
        assert_eq!(parse(&hello), Hello::Done(None));
    }

    #[test]
    fn truncated_lengths_do_not_panic() {
        let hello = client_hello(Some("example.com"));
        // Corrupt every byte in turn: parsing must never panic.
        for i in 0..hello.len() {
            let mut bad = hello.clone();
            bad[i] = 0xff;
            let _ = parse(&bad);
        }
    }

    #[test]
    fn patterns() {
        assert_eq!(normalize_pattern(" *.Bka.sh ").unwrap(), "*.bka.sh");
        assert_eq!(normalize_pattern("bka.sh").unwrap(), "bka.sh");
        assert!(normalize_pattern("*").is_err());
        assert!(normalize_pattern("a.*.com").is_err());
        assert!(normalize_pattern("**.com").is_err());
        assert!(normalize_pattern("").is_err());
    }

    #[test]
    fn router_matching() {
        let r = SniRouter::new([
            ("*.bka.sh".to_string(), 1),
            ("pay.bka.sh".to_string(), 2),
            ("*.api.bka.sh".to_string(), 3),
        ]);
        assert_eq!(r.lookup("pay.bka.sh"), Some(&2));
        assert_eq!(r.lookup("www.bka.sh"), Some(&1));
        assert_eq!(r.lookup("a.b.bka.sh"), Some(&1));
        assert_eq!(r.lookup("v1.api.bka.sh"), Some(&3));
        assert_eq!(r.lookup("bka.sh"), None);
        assert_eq!(r.lookup("xbka.sh"), None);
        assert_eq!(r.lookup("example.com"), None);
    }

    #[tokio::test]
    async fn reads_hello_from_stream() {
        let hello = client_hello(Some("stream.example.com"));
        let (mut client, mut server) = tokio::io::duplex(64);
        let to_send = hello.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for chunk in to_send.chunks(7) {
                client.write_all(chunk).await.unwrap();
            }
            // keep the connection open
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let got = read_client_hello(&mut server, Duration::from_secs(2)).await;
        assert_eq!(got.sni.as_deref(), Some("stream.example.com"));
        assert_eq!(got.buf, hello);
        assert!(!got.closed);
    }

    #[tokio::test]
    async fn read_times_out_when_client_is_silent() {
        let (_client, mut server) = tokio::io::duplex(64);
        let got = read_client_hello(&mut server, Duration::from_millis(100)).await;
        assert!(got.sni.is_none() && got.buf.is_empty() && !got.closed);
    }
}
