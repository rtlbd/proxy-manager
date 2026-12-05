//! HTTP tester: sends one request (HTTP/1.1), times each step and follows
//! redirects if asked. Each hop opens its own connection, so the timing
//! includes DNS, TCP and TLS.

use super::port::{connect, error_kind, ms, resolve};
use super::tls::{self, CertInfo};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout};

pub const MAX_REDIRECTS: usize = 10;
/// Body bytes kept for the preview.
pub const BODY_PREVIEW: usize = 64 * 1024;
pub const MAX_REQUEST_BODY: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 30;
pub const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

/// Where to connect instead of what DNS says, for one host. With `port`,
/// only requests to that port of the host go to `addrs` (like
/// `curl --connect-to`); without it, requests to any port of the host go to
/// the same addresses on the request's port (like `curl --resolve`), so a
/// redirect from http to https on the same host stays on them.
#[derive(Debug, Clone)]
pub struct ConnectTo {
    pub host: String,
    pub port: Option<u16>,
    pub addrs: Vec<SocketAddr>,
}

impl ConnectTo {
    /// The addresses for a request to `host:port`, if this applies to it.
    pub fn addrs_for(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        if !self.host.eq_ignore_ascii_case(host) {
            return None;
        }
        match self.port {
            Some(p) if p == port => Some(self.addrs.clone()),
            Some(_) => None,
            None => Some(
                self.addrs
                    .iter()
                    .map(|a| SocketAddr::new(a.ip(), port))
                    .collect(),
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub url: reqwest::Url,
    pub method: Method,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub connect_to: Option<ConnectTo>,
    pub follow_redirects: bool,
    pub verify_tls: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Timing {
    pub dns_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    /// From sending the request to the response headers.
    pub wait_ms: Option<f64>,
    /// Reading the body.
    pub body_ms: Option<f64>,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsSummary {
    pub protocol: String,
    pub cipher: String,
    pub trusted: bool,
    pub verify_error: Option<String>,
    pub certificate: Option<CertInfo>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Hop {
    pub url: String,
    pub method: String,
    pub address: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub version: Option<String>,
    pub headers: Vec<(String, String)>,
    pub tls: Option<TlsSummary>,
    pub timing: Timing,
    /// Body text, when it is text (up to `BODY_PREVIEW` bytes).
    pub body: Option<String>,
    /// Body bytes received (counted up to the preview limit).
    pub body_bytes: usize,
    pub body_truncated: bool,
    /// The body is binary or compressed and is not shown.
    pub body_binary: bool,
    pub redirect_to: Option<String>,
    pub error: Option<String>,
    /// "refused", "timeout", "unreachable", "tls", "dns" or "error" when it failed.
    pub error_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpReport {
    pub hops: Vec<Hop>,
    /// Stopped because `MAX_REDIRECTS` were followed.
    pub too_many_redirects: bool,
}

fn is_text(content_type: Option<&str>, encoded: bool, body: &[u8]) -> bool {
    if encoded {
        return false;
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let texty = ct.starts_with("text/")
        || [
            "json",
            "xml",
            "javascript",
            "html",
            "x-www-form-urlencoded",
            "yaml",
            "csv",
        ]
        .iter()
        .any(|k| ct.contains(k));
    if !ct.is_empty() && !texty {
        return false;
    }
    !body.contains(&0) && (std::str::from_utf8(body).is_ok() || texty)
}

/// The method and body for the next hop of a redirect, as browsers do it.
fn redirected(status: u16, method: &Method, body: &Bytes) -> (Method, Bytes) {
    match status {
        303 if *method != Method::HEAD => (Method::GET, Bytes::new()),
        301 | 302 if *method == Method::POST => (Method::GET, Bytes::new()),
        _ => (method.clone(), body.clone()),
    }
}

fn default_port(url: &reqwest::Url) -> u16 {
    url.port_or_known_default().unwrap_or(80)
}

/// One request on its own connection.
async fn hop(req: &HttpRequest, url: &reqwest::Url, method: &Method, body: &Bytes) -> Hop {
    let started = Instant::now();
    let mut out = Hop {
        url: url.to_string(),
        method: method.to_string(),
        ..Hop::default()
    };
    let work = run_hop(req, url, method, body, &mut out);
    if timeout(req.timeout, work).await.is_err() {
        out.error = Some(format!(
            "No complete answer within {}s",
            req.timeout.as_secs()
        ));
        out.error_kind = Some("timeout".into());
    }
    out.timing.total_ms = ms(started.elapsed());
    out
}

async fn run_hop(
    req: &HttpRequest,
    url: &reqwest::Url,
    method: &Method,
    body: &Bytes,
    out: &mut Hop,
) {
    let Some(host) = url
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
    else {
        out.error = Some("The URL has no host".into());
        out.error_kind = Some("error".into());
        return;
    };
    let port = default_port(url);
    let https = url.scheme() == "https";

    // 1. Addresses
    let addrs = match req
        .connect_to
        .as_ref()
        .and_then(|c| c.addrs_for(&host, port))
    {
        Some(addrs) => addrs,
        None => match resolve(&host, port, req.timeout).await {
            Ok((addrs, t)) => {
                out.timing.dns_ms = t.map(ms);
                addrs
            }
            Err(e) => {
                out.error = Some(e);
                out.error_kind = Some("dns".into());
                return;
            }
        },
    };

    // 2. TCP
    let mut tcp = None;
    let mut errors = Vec::new();
    let connect_started = Instant::now();
    for addr in addrs.iter().take(super::port::MAX_ADDRESSES) {
        let (result, _) = connect(*addr, req.timeout).await;
        match result {
            Ok(t) => {
                out.address = Some(addr.to_string());
                tcp = Some(t);
                break;
            }
            Err(e) => {
                out.error_kind = Some(error_kind(&e).into());
                errors.push(format!("{addr}: {e}"));
            }
        }
    }
    out.timing.connect_ms = Some(ms(connect_started.elapsed()));
    let Some(tcp) = tcp else {
        out.error = Some(format!("Could not connect: {}", errors.join("; ")));
        return;
    };
    out.error_kind = None;
    let _ = tcp.set_nodelay(true);

    // 3. TLS
    let conn: Box<dyn Conn> = if https {
        let tls_started = Instant::now();
        let connector = match tls::connector(b"\x08http/1.1") {
            Ok(c) => c,
            Err(e) => {
                out.error = Some(e);
                out.error_kind = Some("tls".into());
                return;
            }
        };
        let stream = match tls::handshake(&connector, tcp, &host).await {
            Ok(s) => s,
            Err(e) => {
                out.timing.tls_ms = Some(ms(tls_started.elapsed()));
                out.error = Some(e);
                out.error_kind = Some("tls".into());
                return;
            }
        };
        out.timing.tls_ms = Some(ms(tls_started.elapsed()));
        let (trusted, verify_error, _, chain) = tls::verdict(&stream, &host);
        let ssl = stream.ssl();
        out.tls = Some(TlsSummary {
            protocol: ssl.version_str().to_string(),
            cipher: ssl
                .current_cipher()
                .map(|c| c.name().to_string())
                .unwrap_or_default(),
            trusted,
            verify_error: verify_error.clone(),
            certificate: chain.into_iter().next(),
        });
        if req.verify_tls && !trusted {
            out.error = Some(format!(
                "The certificate is not trusted: {}",
                verify_error.unwrap_or_default()
            ));
            out.error_kind = Some("tls".into());
            return;
        }
        Box::new(stream)
    } else {
        Box::new(tcp)
    };

    // 4. Request
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(conn)).await {
            Ok(pair) => pair,
            Err(e) => {
                out.error = Some(format!("HTTP setup failed: {e}"));
                out.error_kind = Some("error".into());
                return;
            }
        };
    let driver = tokio::spawn(connection);
    let target = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut builder = Request::builder().method(method.clone()).uri(target);
    let same_host = req.url.host_str() == url.host_str();
    // After a redirect to another host, the Host header, credentials and
    // cookies typed for the first host are not sent; nor is Content-Type
    // once a redirect dropped the body.
    let body_dropped = body.is_empty() && !req.body.is_empty();
    let skip = |name: &HeaderName| {
        (!same_host && (name == "host" || name == "authorization" || name == "cookie"))
            || (body_dropped && name == "content-type")
    };
    let user_set = |name: &str| {
        req.headers
            .iter()
            .any(|(n, _)| n.as_str() == name && !skip(n))
    };
    if !user_set("host") {
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        builder = builder.header("host", authority);
    }
    if !user_set("user-agent") {
        builder = builder.header(
            "user-agent",
            concat!("proxy-manager-tools/", env!("CARGO_PKG_VERSION")),
        );
    }
    if !user_set("accept") {
        builder = builder.header("accept", "*/*");
    }
    for (name, value) in req.headers.iter().filter(|(n, _)| !skip(n)) {
        builder = builder.header(name, value);
    }
    let request = match builder.body(Full::new(body.clone())) {
        Ok(r) => r,
        Err(e) => {
            out.error = Some(format!("Invalid request: {e}"));
            out.error_kind = Some("error".into());
            driver.abort();
            return;
        }
    };
    let sent = Instant::now();
    let response = match sender.send_request(request).await {
        Ok(r) => r,
        Err(e) => {
            out.timing.wait_ms = Some(ms(sent.elapsed()));
            out.error = Some(format!("No valid HTTP answer: {e}"));
            out.error_kind = Some("error".into());
            driver.abort();
            return;
        }
    };
    out.timing.wait_ms = Some(ms(sent.elapsed()));
    out.status = Some(response.status().as_u16());
    out.reason = response.status().canonical_reason().map(str::to_string);
    out.version = Some(format!("{:?}", response.version()));
    out.headers = response
        .headers()
        .iter()
        .map(|(n, v)| {
            (
                n.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if response.status().is_redirection()
        && let Some(location) = response.headers().get("location")
    {
        let location = String::from_utf8_lossy(location.as_bytes()).into_owned();
        out.redirect_to = Some(
            url.join(&location)
                .map(|u| u.to_string())
                .unwrap_or(location),
        );
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let encoded = response
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.eq_ignore_ascii_case("identity"));

    // 5. Body (up to the preview limit)
    let body_started = Instant::now();
    let mut body_in = response.into_body();
    let mut data: Vec<u8> = Vec::new();
    let mut truncated = false;
    while let Some(frame) = body_in.frame().await {
        match frame {
            Ok(frame) => {
                if let Some(chunk) = frame.data_ref() {
                    let room = BODY_PREVIEW - data.len();
                    if chunk.len() > room {
                        data.extend_from_slice(&chunk[..room]);
                        truncated = true;
                        break;
                    }
                    data.extend_from_slice(chunk);
                }
            }
            Err(e) => {
                out.error = Some(format!("The body was cut off: {e}"));
                out.error_kind = Some("error".into());
                break;
            }
        }
    }
    driver.abort();
    out.timing.body_ms = Some(ms(body_started.elapsed()));
    out.body_bytes = data.len();
    out.body_truncated = truncated;
    if is_text(content_type.as_deref(), encoded, &data) {
        // A cut can split a character; drop the broken end.
        out.body = Some(match String::from_utf8(data) {
            Ok(s) => s,
            Err(e) => {
                let valid = e.utf8_error().valid_up_to();
                let mut bytes = e.into_bytes();
                bytes.truncate(valid);
                String::from_utf8(bytes).unwrap_or_default()
            }
        });
    } else {
        out.body_binary = out.body_bytes > 0;
    }
}

pub async fn run(req: HttpRequest) -> HttpReport {
    let mut hops = Vec::new();
    let mut url = req.url.clone();
    let mut method = req.method.clone();
    let mut body = req.body.clone();
    loop {
        let hop = hop(&req, &url, &method, &body).await;
        let next = hop.redirect_to.clone();
        let status = hop.status.unwrap_or(0);
        let failed = hop.error.is_some();
        hops.push(hop);
        if failed || !req.follow_redirects {
            break;
        }
        let Some(next) = next.and_then(|n| reqwest::Url::parse(&n).ok()) else {
            break;
        };
        if !matches!(next.scheme(), "http" | "https") {
            break;
        }
        if hops.len() > MAX_REDIRECTS {
            return HttpReport {
                hops,
                too_many_redirects: true,
            };
        }
        (method, body) = redirected(status, &method, &body);
        url = next;
    }
    HttpReport {
        hops,
        too_many_redirects: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// An HTTP server that answers each request by its path:
    /// `/redirect` -> 302 to `/final`, `/loop` -> 301 to `/loop`,
    /// `/bin` -> binary, `/big` -> 100 KB, anything else -> 200 with the
    /// request line and headers echoed.
    async fn server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut n = 0;
                    loop {
                        let m = tcp.read(&mut buf[n..]).await.unwrap_or(0);
                        if m == 0 {
                            return;
                        }
                        n += m;
                        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let reply: Vec<u8> = match path.as_str() {
                        "/redirect" => b"HTTP/1.1 302 Found\r\nLocation: /final?x=1\r\nContent-Length: 0\r\n\r\n".to_vec(),
                        "/see-other" => b"HTTP/1.1 303 See Other\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_vec(),
                        "/loop" => b"HTTP/1.1 301 Moved\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_vec(),
                        "/elsewhere" => format!(
                            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://localhost:{port}/final\r\nContent-Length: 0\r\n\r\n"
                        )
                        .into_bytes(),
                        "/bin" => b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\n\x89PNG".to_vec(),
                        "/big" => {
                            let mut r = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 102400\r\n\r\n".to_vec();
                            r.extend(std::iter::repeat_n(b'a', 102_400));
                            r
                        }
                        _ => {
                            let body = head.replace("\r\n", "\n");
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: yes\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                    };
                    let _ = tcp.write_all(&reply).await;
                    let _ = tcp.shutdown().await;
                });
            }
        });
        port
    }

    fn request(url: &str) -> HttpRequest {
        HttpRequest {
            url: reqwest::Url::parse(url).unwrap(),
            method: Method::GET,
            headers: vec![],
            body: Bytes::new(),
            connect_to: None,
            follow_redirects: true,
            verify_tls: true,
            timeout: Duration::from_secs(3),
        }
    }

    #[tokio::test]
    async fn get_with_headers_and_timing() {
        let port = server().await;
        let mut req = request(&format!("http://127.0.0.1:{port}/hello?a=b"));
        req.headers.push((
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("1"),
        ));
        let r = run(req).await;
        assert_eq!(r.hops.len(), 1);
        let h = &r.hops[0];
        assert_eq!(h.error, None);
        assert_eq!(h.status, Some(200));
        assert_eq!(h.version.as_deref(), Some("HTTP/1.1"));
        assert_eq!(h.address, Some(format!("127.0.0.1:{port}")));
        assert!(h.headers.iter().any(|(n, v)| n == "x-test" && v == "yes"));
        let body = h.body.as_deref().unwrap();
        assert!(body.starts_with("GET /hello?a=b HTTP/1.1\n"), "{body}");
        assert!(body.contains(&format!("host: 127.0.0.1:{port}")), "{body}");
        assert!(body.contains("x-custom: 1"), "{body}");
        assert!(body.contains("user-agent: proxy-manager-tools/"), "{body}");
        assert_eq!(h.timing.dns_ms, None, "IP address, no lookup");
        assert!(h.timing.connect_ms.is_some() && h.timing.wait_ms.is_some());
        assert!(h.timing.tls_ms.is_none());
    }

    #[tokio::test]
    async fn follows_redirects() {
        let port = server().await;
        let r = run(request(&format!("http://127.0.0.1:{port}/redirect"))).await;
        assert_eq!(r.hops.len(), 2);
        assert_eq!(r.hops[0].status, Some(302));
        assert_eq!(
            r.hops[0].redirect_to,
            Some(format!("http://127.0.0.1:{port}/final?x=1"))
        );
        assert_eq!(r.hops[1].status, Some(200));
        assert!(!r.too_many_redirects);

        // Not following: one hop.
        let mut req = request(&format!("http://127.0.0.1:{port}/redirect"));
        req.follow_redirects = false;
        assert_eq!(run(req).await.hops.len(), 1);

        // 303 turns a POST into a GET without the body.
        let mut req = request(&format!("http://127.0.0.1:{port}/see-other"));
        req.method = Method::POST;
        req.body = Bytes::from_static(b"data");
        let r = run(req).await;
        assert_eq!(r.hops[0].method, "POST");
        assert_eq!(r.hops[1].method, "GET");
        assert!(r.hops[1].body.as_deref().unwrap().starts_with("GET /final"));

        // To another host: the Host header, credentials and cookies typed
        // for the first host stay behind.
        let mut req = request(&format!("http://127.0.0.1:{port}/elsewhere"));
        for (n, v) in [
            ("host", "site.example"),
            ("authorization", "Bearer x"),
            ("cookie", "a=1"),
            ("x-keep", "1"),
        ] {
            req.headers
                .push((HeaderName::from_static(n), HeaderValue::from_static(v)));
        }
        let r = run(req).await;
        let first = r.hops[0].status;
        assert_eq!(first, Some(307));
        let echoed = r.hops[1].body.clone().unwrap();
        assert!(
            echoed.contains(&format!("host: localhost:{port}")),
            "{echoed}"
        );
        assert!(!echoed.contains("site.example"), "{echoed}");
        assert!(!echoed.contains("authorization"), "{echoed}");
        assert!(!echoed.contains("cookie"), "{echoed}");
        assert!(echoed.contains("x-keep: 1"), "{echoed}");

        // Content-Type goes with the body, and a 303 drops both.
        let json_post = |path: &str| {
            let mut req = request(&format!("http://127.0.0.1:{port}{path}"));
            req.method = Method::POST;
            req.body = Bytes::from_static(b"{}");
            req.headers.push((
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            ));
            req
        };
        let r = run(json_post("/echo")).await;
        assert!(
            r.hops[0]
                .body
                .as_deref()
                .unwrap()
                .contains("content-type: application/json")
        );
        let r = run(json_post("/see-other")).await;
        assert_eq!(r.hops[1].method, "GET");
        assert!(!r.hops[1].body.as_deref().unwrap().contains("content-type"));

        let r = run(request(&format!("http://127.0.0.1:{port}/loop"))).await;
        assert!(r.too_many_redirects);
        assert_eq!(r.hops.len(), MAX_REDIRECTS + 1);
    }

    #[tokio::test]
    async fn bodies() {
        let port = server().await;
        let r = run(request(&format!("http://127.0.0.1:{port}/bin"))).await;
        assert!(r.hops[0].body_binary);
        assert_eq!(r.hops[0].body, None);
        assert_eq!(r.hops[0].body_bytes, 4);

        let r = run(request(&format!("http://127.0.0.1:{port}/big"))).await;
        let h = &r.hops[0];
        assert!(h.body_truncated);
        assert_eq!(h.body_bytes, BODY_PREVIEW);
        assert_eq!(h.body.as_ref().unwrap().len(), BODY_PREVIEW);

        let mut req = request(&format!("http://127.0.0.1:{port}/"));
        req.method = Method::HEAD;
        let r = run(req).await;
        assert_eq!(r.hops[0].status, Some(200));
        assert_eq!(r.hops[0].body_bytes, 0);
    }

    #[tokio::test]
    async fn connect_to_overrides_dns() {
        let port = server().await;
        let mut req = request(&format!("http://app.example.invalid:{port}/x"));
        req.connect_to = Some(ConnectTo {
            host: "app.example.invalid".into(),
            port: Some(port),
            addrs: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        });
        let r = run(req).await;
        let h = &r.hops[0];
        assert_eq!(h.status, Some(200), "{:?}", h.error);
        assert!(
            h.body
                .as_deref()
                .unwrap()
                .contains(&format!("host: app.example.invalid:{port}"))
        );
    }

    #[test]
    fn connect_to_ports() {
        let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
        // An address and port: only that port of the host.
        let fixed = ConnectTo {
            host: "site.example".into(),
            port: Some(80),
            addrs: vec![a("10.0.0.5:8080")],
        };
        assert_eq!(
            fixed.addrs_for("SITE.example", 80),
            Some(vec![a("10.0.0.5:8080")])
        );
        assert_eq!(fixed.addrs_for("site.example", 443), None);
        assert_eq!(fixed.addrs_for("other.example", 80), None);
        // An address alone: every port of the host, on that port.
        let any = ConnectTo {
            host: "site.example".into(),
            port: None,
            addrs: vec![a("10.0.0.5:80"), a("[::1]:80")],
        };
        assert_eq!(
            any.addrs_for("site.example", 443),
            Some(vec![a("10.0.0.5:443"), a("[::1]:443")])
        );
        assert_eq!(any.addrs_for("other.example", 443), None);
    }

    #[tokio::test]
    async fn failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let r = run(request(&format!("http://127.0.0.1:{port}/"))).await;
        assert_eq!(r.hops[0].error_kind.as_deref(), Some("refused"));

        let r = run(request("http://name.invalid/")).await;
        assert_eq!(r.hops[0].error_kind.as_deref(), Some("dns"));
    }

    #[tokio::test]
    async fn https_trust() {
        let (cert, key) = tls::tests::self_signed(&["localhost"], 10);
        let port = tls::tests::tls_server(cert, key).await;
        // Verifying: a self-signed certificate stops the request.
        let r = run(request(&format!("https://localhost:{port}/"))).await;
        let h = &r.hops[0];
        assert_eq!(h.error_kind.as_deref(), Some("tls"), "{:?}", h.error);
        assert!(h.tls.as_ref().is_some_and(|t| !t.trusted));
        // Not verifying: the request goes through.
        let mut req = request(&format!("https://localhost:{port}/"));
        req.verify_tls = false;
        let r = run(req).await;
        let h = &r.hops[0];
        assert_eq!(h.status, Some(200), "{:?}", h.error);
        assert!(h.timing.tls_ms.is_some());
        assert_eq!(h.body.as_deref(), Some("ok"));
    }

    #[test]
    fn text_detection() {
        assert!(is_text(Some("text/html; charset=utf-8"), false, b"<p>"));
        assert!(is_text(Some("application/json"), false, b"{}"));
        assert!(!is_text(Some("image/png"), false, b"abc"));
        assert!(!is_text(Some("text/html"), true, b"abc"));
        assert!(is_text(None, false, b"plain"));
        assert!(!is_text(None, false, b"\x00\x01"));
    }
}
